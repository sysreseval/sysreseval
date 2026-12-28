"""Linux administration 1: the shell, finding your way and finding things.

Two machines on ``lan``, both on the Debian 13 base image (no systemd):

- ``explore`` holds what the students read and search: home directories of a few users, documents
  under ``/srv`` (a manual, releases behind a symbolic link, reports of various dates), an archive
  tree of about 150 files under ``/srv/archive`` (one big file, ``.conf`` files among decoys, one recent
  file, one owned by a user, one writable by everybody, a gzip file disguised as text, one holding a
  code word), the logs of a web server, of sshd and of an application, and ``/var/lib/inventory``
  whose sub-directories have different disk usages.  Parts 1 to 4 are forms whose answers come from
  the data drawn at start.
- ``workbench``: the students build things there: a directory tree, copies, moves, links, deletions
  (part 5), redirections and a first shell script (part 6), compressing with ``find -exec`` the logs
  older than a number of days drawn per instance (bonus).  Graded on the files themselves; the
  script is run by the grader on directories it creates at each evaluation, and on a regular file
  (the bonus: it must refuse it).

Points: part 1 = 6, part 2 = 8, part 3 = 8, part 4 = 5 (forms), part 5 = 12, part 6 = 12, bonus 4
(51 + 4).  The bonus builds on part 6: its first item extends the script ``count-files``.

The files of both machines are written by one generator script (``lib/sysadmin.py``,
``install_tree``) from a specification computed from ``Data.seed``.  The state ``final`` (and one
``solve_<part>`` state per part: ``solve_part1`` to ``solve_part6``, ``solve_bonus``) applies the
reference solution; every question ends with its solution, shown to the instructor only.
"""

import hashlib
import random
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Network
from typing import Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from fakelog import fakelog_content
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from rsyslog import http_scan_lines, merge_by_time, requests_by_ip
from sysadmin import (
    LOGIN_SHELL,
    install_tree,
    lock_root_password,
    marked_cmd,
    norm,
    parse_marked,
    same,
    snapshot,
    tree_entry,
    tree_snapshot,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Linux shell: finding your way and finding things",
           fr="Le shell Linux : se repérer et trouver")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("explore", "workbench")
NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter")
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "obsidian", "orchid",
         "pebble", "pepper", "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit",
         "thistle", "tundra", "umber", "valley", "walnut", "willow", "yarrow", "zephyr")
SHELLS = ("/bin/sh", "/usr/sbin/nologin", "/bin/false")
CODENAME = "trixie"
# explore
HIDDEN_FILE = ".project-notes"
MANUAL = "/srv/docs/install.txt"
CURRENT = "/srv/current"
REPORTS = "/srv/reports"
BLOB = "/srv/docs/blob.bin"
BUDGET = "/srv/docs/budget.ods"
ARCHIVE = "/srv/archive"
NOTES = "/srv/archive/notes"
ACCESS_LOG = "/var/log/nginx/access.log"
AUTH_LOG = "/var/log/auth.log"
APP_LOG = "/var/log/app/app.log"
INVENTORY = "/var/lib/inventory"
INVENTORY_DIRS = ("hosts", "switches", "printers", "phones", "licenses")
# workbench
WORK = "/srv/work"
INBOX = f"{WORK}/inbox"
SITE = f"{WORK}/site"
LINK = f"{WORK}/current"
HARDLINK = f"{WORK}/notes-link.txt"
LISTS = f"{WORK}/lists"
DATA = "/srv/data"
NOWHERE = "/srv/nowhere"
SCRIPT = "/usr/local/bin/count-files"
OLDLOGS = f"{WORK}/oldlogs"
CF_ROOT = "/tmp/sre-count-files"  # where the grader builds the directories it gives the script
CF_FILE = "/tmp/sre-count-files-file"  # the outputs of the script given a regular file (the bonus)
NOT_A_DIRECTORY = "/etc/passwd"  # the regular file the grader gives the script (the bonus)
# the age, in days, of the logs the bonus compresses: never 7 nor 30, the examples of the course
OLD_LOG_DAYS = (5, 6, 8, 9, 10, 12, 14)
# what the grader reads when the script refused the regular file; also the placeholder of that test,
# so that an archive recorded before the test existed keeps its grade
REFUSED_FILE_OUTPUT = "status=1\nout=0 err=1\n"


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _words(rnd: random.Random, n: int) -> str:
    return " ".join(rnd.choice(WORDS) for _ in range(n))


def _syslog_stamp(dt: datetime) -> str:
    months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    return f"{months[dt.month - 1]} {dt.day:2d} {dt:%H:%M:%S}"


# ---------------------------------------------------------------------------
# the logs of explore (deterministic from Data)
# ---------------------------------------------------------------------------


def _window(d):
    return datetime.fromisoformat(d.log_start), datetime.fromisoformat(d.log_end)


def access_log(d) -> str:
    start, end = _window(d)
    background, _ = fakelog_content(count=3000, start=start, end=end, server="nginx", hostname="explore",
                                    seed=d.seed)
    burst_start = start + (end - start) * 0.4
    burst = http_scan_lines(d.top_client, d.scan_burst, burst_start, burst_start + timedelta(minutes=25), d.seed + 1)
    return merge_by_time(background, burst, clf=True)


def auth_log(d) -> str:
    start, end = _window(d)
    background, _ = fakelog_content(count=2500, start=start, end=end, server="auth", hostname="explore",
                                    seed=d.seed + 2)
    rnd = _rnd(d, "auth-burst")
    burst_start = start + (end - start) * 0.65
    lines = []
    for i in range(d.auth_burst):
        dt = burst_start + timedelta(seconds=7 * i + rnd.randint(0, 5))
        ip = f"198.51.100.{rnd.randint(2, 254)}"
        lines.append(f"{_syslog_stamp(dt)} explore sshd[{rnd.randint(600, 30000)}]: Failed password for "
                     f"{d.failed_user} from {ip} port {rnd.randint(1024, 65535)} ssh2")
    return merge_by_time(background, lines)


def app_log(d) -> str:
    rnd = _rnd(d, "app")
    start, end = _window(d)
    messages = {
        "DEBUG": ("cache lookup for key {w}", "worker {n} idle", "parsed {n} records"),
        "INFO": ("request {n} served in {n} ms", "user {w} logged in", "job {w} finished", "config reloaded"),
        "WARNING": ("slow query on table {w} ({n} ms)", "disk usage at {n} %", "retrying connection to {w}"),
        "ERROR": ("cannot open /data/{w}.db", "timeout while calling {w}-service", "invalid token for user {w}"),
    }
    levels = ["DEBUG"] * 3 + ["INFO"] * 8 + ["WARNING"] * 2
    lines = ["ERROR"] * d.error_count + [rnd.choice(levels) for _ in range(900)]
    rnd.shuffle(lines)
    span = (end - start).total_seconds()
    stamps = sorted(start + timedelta(seconds=rnd.uniform(0, span)) for _ in lines)
    out = []
    for dt, level in zip(stamps, lines):
        text = rnd.choice(messages[level]).replace("{w}", rnd.choice(WORDS), 1).replace("{w}", rnd.choice(WORDS))
        text = text.replace("{n}", str(rnd.randint(2, 900)), 1).replace("{n}", str(rnd.randint(2, 900)))
        out.append(f"{dt:%Y-%m-%dT%H:%M:%S} [{level}] {text}")
    return "\n".join(out) + "\n"


def count_404(text: str) -> int:
    return len(re.findall(r'" 404 ', text))


def failed_by_user(text: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for m in re.finditer(r"Failed password for (?:invalid user )?(\S+) from", text):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


# ---------------------------------------------------------------------------
# the files of explore and workbench (deterministic from Data)
# ---------------------------------------------------------------------------


def manual_lines(d) -> List[str]:
    rnd = _rnd(d, "manual")
    verbs = ("check", "connect", "install", "label", "test", "update", "replace", "secure", "document", "clean")
    things = ("the power supply", "the uplink cable", "the rack rails", "the console port", "the fan tray",
              "the spare disk", "the patch panel", "the firmware", "the backup battery", "the asset tag")
    return [f"step {i}: {rnd.choice(verbs)} {rnd.choice(things)} of unit {rnd.choice(WORDS)}-{rnd.randint(10, 99)}"
            for i in range(1, d.manual_size + 1)]


def releases(d) -> List[str]:
    rnd = _rnd(d, "releases")
    out = set()
    while len(out) < 4:
        out.add(f"v{rnd.randint(1, 4)}.{rnd.randint(0, 9)}.{rnd.randint(0, 19)}")
    return sorted(out)


def report_names(d) -> List[str]:
    rnd = _rnd(d, "reports")
    return [f"report-{w}.pdf" for w in rnd.sample(WORDS, 8)]


def archive_layout(d) -> Dict[str, list]:
    """The paths of /srv/archive: ``plain`` (path, age_days, size), the ``.conf`` files, the decoys."""
    rnd = _rnd(d, "archive")
    years = ("2021", "2022", "2023", "2024", "2025")
    projects = rnd.sample(WORDS, 5)
    kinds = ("docs", "data", "scripts", "misc")
    exts = (".txt", ".csv", ".md", ".log", ".json", ".sh", ".xml")
    plain = []
    used = set()
    while len(plain) < 130:
        path = (f"{ARCHIVE}/{rnd.choice(years)}/{rnd.choice(projects)}/{rnd.choice(kinds)}/"
                f"{rnd.choice(WORDS)}-{rnd.randint(1, 99)}{rnd.choice(exts)}")
        if path not in used:
            used.add(path)
            plain.append([path, rnd.randint(30, 900), rnd.randint(200, 2 * 1024 * 1024)])
    confs = []
    while len(confs) < d.conf_count:
        path = f"{ARCHIVE}/{rnd.choice(years)}/{rnd.choice(projects)}/{rnd.choice(('etc', 'config', 'docs'))}/" \
               f"{rnd.choice(WORDS)}.conf"
        if path not in used:
            used.add(path)
            confs.append(path)
    decoys = []
    for name in ("nginx.conf.bak", "app.conf.orig", "readme.conf.txt", "conf", "old-conf.d"):
        path = f"{ARCHIVE}/{rnd.choice(years)}/{rnd.choice(projects)}/config/{name}"
        if path not in used:
            used.add(path)
            decoys.append(path)
    decoy_dir = f"{ARCHIVE}/{rnd.choice(years)}/{rnd.choice(projects)}/config/legacy.conf"
    return {"plain": plain, "confs": confs, "decoys": decoys, "decoy_dir": [decoy_dir]}


def notes_names(d) -> List[str]:
    rnd = _rnd(d, "notes")
    return sorted(f"{w}.txt" for w in rnd.sample(WORDS, 10))


def inventory_sizes(d) -> Dict[str, List[int]]:
    """Sizes in KiB of the files of each sub-directory of /var/lib/inventory: the largest total
    (``d.largest_dir``) is made of many small files, another one holds the biggest single file."""
    rnd = _rnd(d, "inventory")
    others = [x for x in INVENTORY_DIRS if x != d.largest_dir]
    single = rnd.choice(others)
    sizes = {}
    for name in INVENTORY_DIRS:
        if name == d.largest_dir:
            sizes[name] = [rnd.randint(40, 60) for _ in range(40)]       # ~2 MiB in 40 files
        elif name == single:
            sizes[name] = [rnd.randint(1100, 1300)] + [rnd.randint(4, 12) for _ in range(5)]  # ~1.2 MiB, one file
        else:
            sizes[name] = [rnd.randint(20, 80) for _ in range(rnd.randint(3, 10))]
    return sizes


def explore_entries(d) -> list:
    rnd = _rnd(d, "explore")
    entries = []
    # part 1
    entries.append(tree_entry(f"/home/{d.hidden_user}/{HIDDEN_FILE}", owner=d.hidden_user, mode=0o600,
                              content=f"Remember for the audit: the code word is {d.hidden_token}\n"))
    for user in d.users:
        entries.append(tree_entry(f"/home/{user}/todo.txt", owner=user, mode=0o644,
                                  content=f"- {_words(rnd, 4)}\n- {_words(rnd, 3)}\n"))
    entries.append(tree_entry(MANUAL, content="\n".join(manual_lines(d)) + "\n", age_days=12))
    for version in releases(d):
        entries.append(tree_entry(f"/srv/releases/{version}/VERSION", content=version + "\n", age_days=20))
    entries.append(tree_entry(CURRENT, "symlink", target=f"releases/{d.current_release}"))
    names = report_names(d)
    ages = rnd.sample(range(2, 60), len(names))
    for name, age in zip(names, ages):
        if name == d.newest_report:
            age = 0.6
        entries.append(tree_entry(f"{REPORTS}/{name}", content=f"%PDF-1.4 {name}\n", age_days=age))
    entries.append(tree_entry(BLOB, size=d.blob_size, age_days=5))
    entries.append(tree_entry(BUDGET, content="budget\n", owner=d.budget_owner, mode=0o640, age_days=9))
    # part 2
    layout = archive_layout(d)
    seen_dirs = set()
    for path, age, size in layout["plain"]:
        seen_dirs.add(path.rsplit("/", 1)[0])
        special = {d.big_file: {"size": d.big_size},
                   d.recent_file: {"age_days": 0.5},
                   d.owned_file: {"owner": d.owner_user},
                   d.writable_file: {"mode": 0o666},
                   d.token_file: {"content": f"meeting notes\nproject code: {d.token_word}\nnext steps: tbd\n"}
                   }.get(path, {})
        entries.append(tree_entry(path, content=special.get("content", f"{_words(rnd, 2 + size % 9)}\n"),
                                  size=special.get("size"), sparse=True, mode=special.get("mode", 0o644),
                                  owner=special.get("owner"), age_days=special.get("age_days", age)))
    for path in layout["confs"]:
        seen_dirs.add(path.rsplit("/", 1)[0])
        entries.append(tree_entry(path, content=f"# {path.rsplit('/', 1)[1]}\nenabled = yes\n",
                                  age_days=rnd.randint(30, 900)))
    for path in layout["decoys"]:
        seen_dirs.add(path.rsplit("/", 1)[0])
        entries.append(tree_entry(path, content="# not a .conf file\n", age_days=rnd.randint(30, 900)))
    for path in layout["decoy_dir"]:
        entries.append(tree_entry(path, "dir", age_days=rnd.randint(30, 900)))
    for name in notes_names(d):
        path = f"{NOTES}/{name}"
        entries.append(tree_entry(path, content=f"{_words(rnd, 12)}\n{_words(rnd, 9)}\n", gzip=(path == d.disguised),
                                  age_days=rnd.randint(30, 900)))
    seen_dirs.add(NOTES)
    for path in sorted(seen_dirs):  # parents first, dated after their content
        while path.startswith(ARCHIVE + "/"):
            entries.append(tree_entry(path, "dir", age_days=rnd.randint(30, 900)))
            path = path.rsplit("/", 1)[0]
    entries.append(tree_entry(ARCHIVE, "dir", age_days=31))
    # part 3
    entries.append(tree_entry(ACCESS_LOG, content=access_log(d), mode=0o640, group="adm"))
    entries.append(tree_entry(AUTH_LOG, content=auth_log(d), mode=0o640, group="adm"))
    entries.append(tree_entry(APP_LOG, content=app_log(d), mode=0o640))
    # part 4
    for name, sizes in inventory_sizes(d).items():
        for i, kib in enumerate(sizes):
            entries.append(tree_entry(f"{INVENTORY}/{name}/item-{i:02d}.dat", size=kib * 1024, age_days=3))
    return entries


def inbox_names(d) -> Dict[str, List[str]]:
    rnd = _rnd(d, "inbox")
    tmp = [f"cache-{n}.tmp" for n in rnd.sample(range(100, 999), d.tmp_count)]
    keep = ["readme.md", "photo.tmp.jpg", "notes.tmp.txt", "report.tmpl"] + \
           [f"data-{n}.csv" for n in rnd.sample(range(10, 99), 3)]
    return {"tmp": tmp, "keep": keep}


def word_list(d) -> List[str]:
    rnd = _rnd(d, "wordlist")
    picked = rnd.sample(WORDS, 18)
    lines = picked + rnd.choices(picked, k=12)
    rnd.shuffle(lines)
    return lines


def data_files(d) -> List[str]:
    rnd = _rnd(d, "data")
    out = []
    for sub in ("2024", "2025", "2025/q4"):
        for w in rnd.sample(WORDS, 3):
            out.append(f"{DATA}/{sub}/{w}.csv")
    return sorted(set(out))


def oldlogs(d) -> Dict[str, List[str]]:
    rnd = _rnd(d, "oldlogs")
    names = [f"{w}.log" for w in rnd.sample(WORDS, 7)]
    return {"old": names[:4], "recent": names[4:]}


def oldlog_content(d, name: str) -> str:
    rnd = _rnd(d, "oldlog-" + name)
    return "".join(f"{_words(rnd, 7)}\n" for _ in range(30))


def draft_content(d) -> str:
    return f"<html><body><h1>{d.draft_title}</h1></body></html>\n"


def workbench_entries(d) -> list:
    rnd = _rnd(d, "workbench")
    entries = [tree_entry(f"{INBOX}/logo.png", content="\x89PNG fake image " + d.logo_text,
                          age_days=200),
               tree_entry(f"{INBOX}/{d.draft}", content=draft_content(d), age_days=15),
               tree_entry(f"{INBOX}/notes.txt", content=f"notes of the week: {_words(rnd, 6)}\n", age_days=4)]
    names = inbox_names(d)
    for name in names["tmp"] + names["keep"]:
        entries.append(tree_entry(f"{INBOX}/{name}", content=f"{name}: {_words(rnd, 3)}\n", age_days=rnd.randint(1, 30)))
    entries.append(tree_entry(f"{LISTS}/words.txt", content="\n".join(word_list(d)) + "\n"))
    for path in data_files(d):
        entries.append(tree_entry(path, content="id,value\n1,42\n"))
    logs = oldlogs(d)
    for name in logs["old"]:  # at least 3 days beyond the threshold, the recent ones below 3.2 days
        entries.append(tree_entry(f"{OLDLOGS}/{name}", content=oldlog_content(d, name),
                                  age_days=rnd.randint(d.old_log_days + 3, d.old_log_days + 53)))
    for name in logs["recent"]:
        entries.append(tree_entry(f"{OLDLOGS}/{name}", content=oldlog_content(d, name),
                                  age_days=rnd.randint(0, 3) + 0.2))
    return entries


def count_files_tree(d, which: str) -> list:
    """The directory the grader gives the script: d.cf_counts[which] regular files (hidden ones
    included, in sub-directories too), plus directories and a symbolic link that are no files."""
    n = d.cf_counts[which]
    rnd = _rnd(d, "cf-" + which)
    root = f"{CF_ROOT}/{which}"
    dirs = [root, f"{root}/sub", f"{root}/sub/deeper", f"{root}/empty"]
    files = []
    for i in range(n):
        base = rnd.choice(dirs[:3])
        name = f".hidden-{i}" if i % 5 == 0 else f"file-{i}.txt"
        files.append(f"{base}/{name}")
    return dirs, files


def count_files_setup_cmd(d) -> str:
    parts = [f"rm -rf {CF_ROOT}"]
    for which in ("a", "b"):
        dirs, files = count_files_tree(d, which)
        parts.append("mkdir -p " + " ".join(dirs))
        parts.append("touch " + " ".join(files))
        parts.append(f"ln -s {files[0]} {CF_ROOT}/{which}/link-to-a-file")
    return " && ".join(parts)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    users: List[str] = field(default_factory=list)
    uids: List[int] = field(default_factory=list)
    shells: List[str] = field(default_factory=list)
    log_start: str = ""
    log_end: str = ""
    # part 1
    hidden_user: str = ""
    hidden_token: str = ""
    manual_size: int = 0
    manual_line_no: int = 0
    current_release: str = ""
    newest_report: str = ""
    blob_size: int = 0
    budget_owner: str = ""
    # part 2
    big_file: str = ""
    big_size: int = 0
    conf_count: int = 0
    recent_file: str = ""
    owned_file: str = ""
    owner_user: str = ""
    writable_file: str = ""
    disguised: str = ""
    # part 3
    top_client: str = ""
    scan_burst: int = 0
    count_404: int = 0
    failed_user: str = ""
    auth_burst: int = 0
    token_word: str = ""
    token_file: str = ""
    error_count: int = 0
    # part 4
    largest_dir: str = ""
    uid_user: str = ""
    shell_user: str = ""
    # parts 5 and 6
    draft: str = ""
    draft_title: str = ""
    logo_text: str = ""
    tmp_count: int = 0
    cf_counts: Dict[str, int] = field(default_factory=dict)
    # drawn since 2026-12-19; the default is the fixed value of before, for the projects already running
    old_log_days: int = 7

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.users = rnd.sample(NAMES, 5)
        d.uids = rnd.sample(range(2001, 2999), 5)
        d.shells = ["/bin/bash", "/bin/bash", "/bin/bash", rnd.choice(SHELLS), "/bin/bash"]
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        d.log_start = (today - timedelta(days=1)).isoformat()
        d.log_end = (today - timedelta(minutes=1)).isoformat()
        # part 1
        d.hidden_user = d.users[1]
        d.hidden_token = f"{rnd.choice(WORDS)}-{rnd.randint(1000, 9999)}"
        d.manual_size = rnd.randint(60, 90)
        d.manual_line_no = rnd.randint(21, d.manual_size - 6)
        d.current_release = rnd.choice(releases(d)[:-1])  # not the highest version: ls alone does not tell
        d.newest_report = rnd.choice(report_names(d))
        d.blob_size = rnd.randint(10000, 99999)
        d.budget_owner = d.users[2]
        # part 2
        d.conf_count = rnd.randint(5, 12)
        plain = [p for p, _, _ in archive_layout(d)["plain"]]
        d.big_file, d.recent_file, d.owned_file, d.writable_file, d.token_file = rnd.sample(plain, 5)
        d.big_size = rnd.randint(7, 9) * 1024 * 1024 + rnd.randint(1, 1000)
        d.owner_user = d.users[3]
        d.disguised = f"{NOTES}/{rnd.choice(notes_names(d))}"
        # part 3
        d.top_client = f"203.0.113.{rnd.randint(10, 250)}"
        d.scan_burst = rnd.randint(300, 450)
        while True:  # the scanner must lead clearly
            counts = requests_by_ip(access_log(d))
            others = max([n for ip, n in counts.items() if ip != d.top_client] or [0])
            if counts.get(d.top_client, 0) >= 1.5 * others:
                break
            d.scan_burst += 50
        d.count_404 = count_404(access_log(d))
        d.failed_user = rnd.choice(("backup", "deploy", "git", "mysql", "postgres", "nagios"))
        d.auth_burst = rnd.randint(120, 180)
        while True:
            counts = failed_by_user(auth_log(d))
            others = max([n for u, n in counts.items() if u != d.failed_user] or [0])
            if counts.get(d.failed_user, 0) >= 1.5 * others:
                break
            d.auth_burst += 30
        d.token_word = f"PROJECT-{rnd.choice(WORDS).upper()}-{rnd.randint(1000, 9999)}"
        d.error_count = rnd.randint(25, 70)
        # part 4
        d.largest_dir = rnd.choice(INVENTORY_DIRS)
        d.uid_user = d.users[4]
        d.shell_user = d.users[3]
        # parts 5 and 6
        d.draft = f"draft-{rnd.choice(WORDS)}.html"
        d.draft_title = f"Welcome to {rnd.choice(WORDS).title()} {rnd.choice(WORDS).title()}"
        d.logo_text = secrets.token_hex(16)
        d.tmp_count = rnd.randint(4, 8)
        d.cf_counts = {"a": rnd.randint(6, 14), "b": rnd.randint(17, 29)}
        d.old_log_days = rnd.choice(OLD_LOG_DAYS)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.explore, d.ips.workbench = random_ipv4s(d.nets.lan, 2)
        return d

    # derived answers ---------------------------------------------------------

    def uid_of(self, user: str) -> int:
        return self.uids[self.users.index(user)]

    def shell_of(self, user: str) -> str:
        return self.shells[self.users.index(user)]

    def manual_line(self) -> str:
        return manual_lines(self)[self.manual_line_no - 1]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "explore": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "workbench": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"mode": "cable", "color": "lightyellow"}}
    _topology = {"lan": {"explore": 0, "workbench": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("The shell"), tag="shell")
            + tr("""

A terminal runs a **shell**, here `bash`: it prints a prompt (`admin@explore:~$`, `$` for an
ordinary user, `#` for root), reads a command line, runs it and waits for the next one. A command line is a
**command**, its **options** (`-l`, `--all`) and its **arguments** (often file names):

```
ls -l -a /etc          # the same as: ls -la /etc
```

- `man ls` shows the manual of a command (`/word` searches, `q` quits); most commands also accept
  `--help`;
- the **Tab** key completes a command or a file name, twice it lists the possibilities;
- the up and down arrows walk the **history** (`history` lists it, `Ctrl-R` searches it);
- `Ctrl-C` interrupts the running command, `Ctrl-D` ends the input (and the shell at the prompt),
  `Ctrl-L` (or `clear`) clears the screen.

The shell expands some characters before running the command (**globbing**): `*` stands for any
characters, `?` for one character, `[abc]` for one of a set; a pattern that matches no file stays as it
is. The **braces** are another expansion, made whether the files exist or not: `{a,b}` gives the two
words (`mkdir -p www/{fonts,media}` creates two directories). Quotes stop the expansions: `'*.txt'` is
the word `*.txt` itself. `echo` shows what a pattern becomes: `echo /etc/*.conf`.
""")
            + info_subtitle(tr("The file tree"), tag="tree")
            + tr("""

There is a single tree, starting at the **root** `/`; disks and other file systems are attached
(mounted) on directories of it. The main directories:

| directory | contents |
|-----------|----------|
| `/etc` | the configuration of the system and of the services (text files) |
| `/home` | the home directories of the users (`/root` for root) |
| `/var` | data that changes: logs (`/var/log`), spools, databases (`/var/lib`) |
| `/srv` | data served by the machine (sites, shares) |
| `/usr` | the installed programs (`/usr/bin`, `/usr/lib`, `/usr/share`); `/usr/local` for the local ones |
| `/tmp` | temporary files, cleaned regularly |
| `/proc`, `/sys` | views of the kernel (processes, devices), not real files |

A path is **absolute** when it starts with `/` (`/var/log/syslog`), **relative** to the current
directory otherwise (`log/syslog` from `/var`). `.` is the current directory, `..` its parent, `~` the
home directory (`~zoe` that of zoe).

- `pwd` prints the current directory, `cd dir` changes it (`cd` alone: home, `cd -`: the previous one);
- `ls` lists a directory: `-l` long format (type and permissions, links, owner, group, size, date,
  name), `-a` the **hidden** files too (names starting with a dot), `-h` readable sizes, `-t` sorted by
  date (newest first), `-r` reversed, `-S` by size, `-d` the directory itself, `-R` recursive;
- `tree -a dir` draws a tree; `ls -l` shows the target of a **symbolic link**: `current -> releases/v2`.
""")
            + info_subtitle(tr("Reading files"), tag="read")
            + tr("""

| command | what it does |
|---------|--------------|
| `cat file` | prints the whole file |
| `less file` | pages through it (`Space`, `b`, `/word`, `n`, `G`, `q`) |
| `head -n 20 file`, `tail -n 20 file` | the first / last 20 lines (10 by default) |
| `tail -f file` | follows a growing file (a log); `Ctrl-C` to stop |
| `wc -l file` | counts lines (`-w` words, `-c` bytes) |
| `file name` | guesses the type from the content (text, gzip, image...), whatever the name |
| `stat file` | everything the system knows about a file: size, owner, permissions, dates, inode |
| `zcat`, `zless`, `zgrep` | the same as `cat`, `less`, `grep` on a gzip file |

To print one line: `sed -n 7p file`, or `head -n 7 file | tail -n 1`; with its number:
`cat -n file`. A file name does not decide its type: a `.txt` file may hold compressed data, which
`file` reveals.
""")
            + info_subtitle(tr("Handling files"), tag="handle")
            + tr("""

| command | what it does |
|---------|--------------|
| `mkdir dir`, `mkdir -p a/b/c` | creates a directory (`-p`: the parents too, no error if it exists) |
| `touch file` | creates an empty file, or updates its date |
| `cp src dst` | copies (`-r` a directory, `-p` keeps the dates, the mode and the owner, `-a` keeps everything) |
| `mv src dst` | moves or renames (same file system: instantaneous) |
| `rm file`, `rm -r dir` | removes, **without trash**; `-i` asks, `-f` never asks |
| `rmdir dir` | removes an empty directory |
| `ln -s target name` | creates a **symbolic link** `name` pointing to `target` |
| `ln target name` | creates a **hard link**: a second name for the same file |

A file is an **inode** (its content and attributes) reached through one or several names (hard
links); `ls -li` shows the inode number and the number of names. Removing a name removes the file only
when it was the last one. A symbolic link is a small file holding a path: it may point to a directory
or to another file system, and it breaks when its target goes away. A relative target is resolved
from the directory of the link: `ln -s www /var/web/live` makes `live` point to
`/var/web/www`. `readlink -f name` gives the final target.

Before a removal with a pattern, check what it matches: `ls /tmp/build/*.o`, then
`rm /tmp/build/*.o`.
""")
            + info_subtitle(tr("Finding files"), tag="find")
            + tr("""

`find` walks a tree and keeps the entries that pass every test, then prints them (or runs an action):

```
find /srv -name '*.conf'               # by name (quoted: the shell must not expand it); -iname: any case
find /srv -type f                      # f file, d directory, l symbolic link
find /srv -size +5M                    # more than 5 MiB (k, M, G; rounded up to the unit: -size -10k is 9 KiB or less)
find /srv -mtime -7                    # modified less than 7 days ago (in whole days: +30 is 31 days or more)
find /srv -mmin -60                    # modified less than 60 minutes ago
find /srv -user zoe                    # owned by zoe (-group, -nouser: an owner that no longer exists)
find /srv -perm -o=w                   # writable by everybody (-perm -4000: the setuid bit)
find /srv/www -type f -name '*.html' -exec chmod 644 {} \\;   # an action on each result
find /tmp/build -name '*.o' -delete    # removes what it finds (print first, delete after)
```

Tests placed one after the other must all pass (and); `-o` means or, `!` negates
(`find . -type f ! -name '*.txt'`). `find ... | wc -l` counts the results. `2>/dev/null` hides the
"Permission denied" messages of the directories you cannot read.
""")
            + info_subtitle(tr("Searching inside files"), tag="grep")
            + tr("""

`grep pattern file...` prints the lines that contain the pattern:

| option | effect |
|--------|--------|
| `-i` | ignores the case |
| `-v` | the lines that do **not** match |
| `-c` | counts the matching lines instead of printing them |
| `-n` | prints the line numbers |
| `-r` | searches every file of a tree (`-l`: only the file names) |
| `-w` | the pattern as a whole word |
| `-E` | extended regular expressions (`a|b`, `x+`, `(ab){2}`) |
| `-o` | prints only the matching part |

The pattern is a **regular expression**: `.` any character, `*` the previous item repeated (zero or
more), `^` the beginning of the line, `$` the end, `[0-9]` a digit, `\\.` a literal dot. Quote it:
`grep -E '^[0-9]+ ' file`. `grep -r -l word /srv` finds the files that contain a word.
""")
            + info_subtitle(tr("Pipelines and redirections"), tag="pipes")
            + tr("""

Every command reads its **standard input** (0) and writes to its **standard output** (1) and its
**error output** (2). The shell can redirect them:

| syntax | effect |
|--------|--------|
| `cmd > file` | the output into a file (replaced) |
| `cmd >> file` | appended at the end of the file |
| `cmd 2> file` | the errors into a file |
| `cmd > out 2> err` | each into its own file |
| `cmd > file 2>&1` | both into the same file |
| `cmd 2>/dev/null` | the errors thrown away |
| `cmd < file` | the input read from a file |
| `cmd1 | cmd2` | a **pipe**: the output of cmd1 is the input of cmd2 |

Small tools combined in a pipeline answer most questions about a text file:

| command | what it does |
|---------|--------------|
| `sort` | sorts the lines (`-n` numerically, `-r` reversed, `-u` without duplicates, `-k2` on the 2nd field) |
| `uniq -c` | counts the **consecutive** identical lines: sort first |
| `cut -d: -f1` | the 1st field of each line, fields separated by `:` (`-d' '` a space) |
| `awk '{print $1}'` | the 1st field, fields separated by blanks |
| `tr a-z A-Z` | translates characters |
| `head -n 3` | keeps the first lines |

The most frequent first words of a file, most frequent first:

```
awk '{print $1}' file | sort | uniq -c | sort -rn | head -n 5
```

Each command of a pipeline can be tried alone first, then the next one added.
""")
            + info_subtitle(tr("Disk usage and system information"), tag="system")
            + tr("""

| command | what it shows |
|---------|---------------|
| `df -h` | each mounted file system: size, used, available, where it is mounted |
| `du -sh dir` | the space used by a directory and everything below it |
| `du -sh /var/lib/*` or `du -h -d1 /var/lib` | the space of each sub-directory |
| `uname -a` | the kernel (name, release, architecture) |
| `cat /etc/os-release` | the distribution, its version and its code name |
| `hostname` | the name of the machine |
| `id`, `id zoe` | the user and group numbers (UID, GID) and the groups of a user |
| `getent passwd zoe` | the account of zoe: name, UID, GID, home, **login shell** |
| `free -h` | the memory |

The size of a file (`ls -l`) and the space it takes on the disk (`du`) differ: blocks are allocated
whole, and a *sparse* file has holes that take no space. `du` counts what the disk really holds. In a
container `df` shows the file systems of the host.
""")
            + info_subtitle(tr("A first shell script"), tag="script")
            + tr("""

A script is a text file of commands. Its first line, the **shebang**, names the interpreter; it must
be executable to be run by its name:

```
#!/bin/bash
# count-lines: the number of lines of each file given
if [ $# -eq 0 ]; then
    echo "usage: count-lines FILE..." >&2      # a message on the error output
    exit 1                                    # a non-zero exit status: failure
fi
for f in "$@"; do
    n=$(wc -l < "$f")                         # $(...) is replaced by the output of the command
    echo "$f: $n"
done
```

```
chmod +x /usr/local/bin/count-lines         # executable
count-lines /etc/passwd /etc/group          # /usr/local/bin is in the PATH
```

- `$1`, `$2`... are the arguments, `$#` their number, `"$@"` all of them (quoted: names with spaces
  stay whole), `$?` the exit status of the last command (0 = success);
- `var=value` (no spaces around `=`), then `"$var"`; always quote variables;
- `[ -d "$dir" ]` tests a directory (`-f` a file, `-z` an empty string, `-eq` / `-lt` numbers);
- `echo ... >&2` writes to the error output; `exit N` ends the script with status N;
- `bash -n script` checks the syntax, `bash -x script` shows each command as it runs.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| where am I, what is here | `pwd`, `ls -la` |
| the target of a link | `ls -l link`, `readlink -f link` |
| line 7 of a file | `sed -n 7p file` |
| the newest files first | `ls -lt` |
| files by name, size, date, owner | `find dir -name ... -size ... -mtime ... -user ...` |
| the type of a file | `file name` |
| files that contain a word | `grep -rl word dir` |
| count matching lines | `grep -c pattern file` |
| most frequent values | `... | sort | uniq -c | sort -rn | head` |
| space used per directory | `du -sh dir/*` |
| the release of the system | `cat /etc/os-release` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
        for user, uid, shell in zip(d.users, d.uids, d.shells):
            self.cmd("explore", f"useradd -m -u {uid} -s {shell} {user}")
        install_tree(self, "explore", explore_entries(d), name="explore", step=2)
        install_tree(self, "workbench", workbench_entries(d), name="workbench")
        self.cmd("workbench", f"chown -R admin:admin {WORK}", step=2)  # the students work as admin

    # the reference solution, one state per part (final applies all of them)

    def _solve_part5(self):
        d = self.data
        names = inbox_names(d)
        self.cmd("workbench", f"mkdir -p {SITE}/css {SITE}/js {SITE}/img")
        self.cmd("workbench", f"cp -p {INBOX}/logo.png {SITE}/img/logo.png")
        self.cmd("workbench", f"mv {INBOX}/{d.draft} {SITE}/index.html")
        self.cmd("workbench", f"ln -sfn site {LINK}")
        self.cmd("workbench", f"ln -f {INBOX}/notes.txt {HARDLINK}")
        self.cmd("workbench", "rm -f " + " ".join(f"{INBOX}/{n}" for n in names["tmp"]))

    def _solve_part6(self):
        self.cmd("workbench", f"sort -u {LISTS}/words.txt > {LISTS}/words-sorted.txt")
        self.cmd("workbench", f"find {DATA} {NOWHERE} -name '*.csv' > {LISTS}/found.txt 2> {LISTS}/errors.txt; true")
        self.file("workbench", SCRIPT, SCRIPT_PART6, permissions=0o755)

    def _solve_bonus(self):
        self.file("workbench", SCRIPT, SCRIPT_SOLUTION, permissions=0o755)
        self.cmd("workbench", f"find {OLDLOGS} -type f -name '*.log' -mtime +{self.data.old_log_days} "
                              f"-exec gzip {{}} \\;")

    @sre_state(user_allowed=False, description=tr("Part 1: nothing to do on the machines (form filled).",
                                                  fr="Partie 1 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part1(self):
        self.cmd("explore", "true")

    @sre_state(user_allowed=False, description=tr("Part 2: nothing to do on the machines (form filled).",
                                                  fr="Partie 2 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part2(self):
        self.cmd("explore", "true")

    @sre_state(user_allowed=False, description=tr("Part 3: nothing to do on the machines (form filled).",
                                                  fr="Partie 3 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part3(self):
        self.cmd("explore", "true")

    @sre_state(user_allowed=False, description=tr("Part 4: nothing to do on the machines (form filled).",
                                                  fr="Partie 4 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part4(self):
        self.cmd("explore", "true")

    @sre_state(user_allowed=False, description=tr("Part 5: solution (tree, copy, move, links, deletion).",
                                                  fr="Partie 5 : solution (arborescence, copie, déplacement, liens, suppression)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (redirections, the count-files script).",
                                                  fr="Partie 6 : solution (redirections, le script count-files)."))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (script errors, old logs compressed).",
                                                  fr="Bonus : solution (erreurs du script, anciens journaux compressés)."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


SCRIPT_PART6 = """#!/bin/bash
# count-files DIR: the number of regular files below DIR (hidden ones included)
find "$1" -type f | wc -l
"""
# the bonus: the same script refusing a missing argument or one that is not a directory
SCRIPT_SOLUTION = """#!/bin/bash
# count-files DIR: the number of regular files below DIR (hidden ones included)
if [ $# -ne 1 ] || [ ! -d "$1" ]; then
    echo "usage: count-files DIRECTORY" >&2
    exit 1
fi
find "$1" -type f | wc -l
"""


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _form_elements(self, part, typed: dict, expected: dict, points: dict, descriptions: dict, paths=()):
        for name, value in expected.items():
            ok = same(typed.get(name), value, path=name in paths)
            self.add_grade_element(title=no_tr(f"answer_{name}"), max_grade=points.get(name, 1), grade_part=part,
                                   grade=points.get(name, 1) * int(ok), description=descriptions[name])

    def grade(self):
        d = self.get_data()
        names = inbox_names(d)
        logs = oldlogs(d)

        # ---------------------------------------------------------------------
        # the commands (every test registered on every pass)
        # ---------------------------------------------------------------------
        site = tree_snapshot(self, "workbench", WORK, hashes=True, max_depth=3)
        contents, _ = self.test("workbench", marked_cmd({
            "sorted": f"cat {LISTS}/words-sorted.txt",
            "found": f"cat {LISTS}/found.txt",
            "errors": f"cat {LISTS}/errors.txt",
            "link": f"readlink -f {LINK}",
            "shebang": f"head -c 2 {SCRIPT}",
        }), allow_error=True)
        contents = parse_marked(contents)
        script_runs, _ = self.test("workbench", count_files_setup_cmd(d) + "; " + marked_cmd({
            "a": f"{SCRIPT} {CF_ROOT}/a",
            "b": f"{SCRIPT} {CF_ROOT}/b",
            "noarg": f"{SCRIPT} > {CF_ROOT}/noarg.out 2> {CF_ROOT}/noarg.err; echo status=$?; "
                     f"echo out=$(wc -c < {CF_ROOT}/noarg.out) err=$(wc -c < {CF_ROOT}/noarg.err)",
            "clean": f"rm -rf {CF_ROOT}",
        }), allow_error=True)
        script_runs = parse_marked(script_runs)
        refused_file, _ = self.test("workbench", f"{SCRIPT} {NOT_A_DIRECTORY} > {CF_FILE}.out 2> {CF_FILE}.err; "
                                    f"echo status=$?; echo out=$(wc -c < {CF_FILE}.out) err=$(wc -c < {CF_FILE}.err); "
                                    f"rm -f {CF_FILE}.out {CF_FILE}.err",
                                    default_value=REFUSED_FILE_OUTPUT, allow_error=True)
        old = tree_snapshot(self, "workbench", OLDLOGS, hashes=True, max_depth=1)
        old_gz, _ = self.test("workbench", "; ".join(
            f"echo {n}: $(zcat {OLDLOGS}/{n}.gz 2>/dev/null | sha256sum | cut -c1-64)" for n in logs["old"]),
            allow_error=True)

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="fa4034fbdb99a274",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (the shell, the file tree, reading,
handling and finding files, searching inside them, pipelines and redirections, disk usage, a first
script). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. Here, root is needed to read the home directories of the other users and the logs of `explore`, and to
write in `/usr/local/bin`; `/srv/work` belongs to `admin`. The hints say when a root shell is needed. Nobody
can log in as root here: its password is locked.

| machine | address | role |
|---------|---------|------|
| `explore` | {explore} | a server full of files to read and search: home directories, documents in `/srv`, an archive tree in `/srv/archive`, logs in `/var/log`, an inventory in `/var/lib/inventory` (parts 1 to 4) |
| `workbench` | {workbench} | where you build things: files in `/srv/work`, a script in `/usr/local/bin` (parts 5, 6 and the bonus) |

Parts 1 to 4 are **forms**: type each answer exactly (a path is always absolute, from `/`) and save
the form. Do not change the files of `explore`: the answers come from them. Parts 5 and 6 are graded
on the files of `workbench` themselves.

Use the evaluation button to see your progress. Each evaluation of part 6 runs your script on
directories it creates in `{cf_root}` (and removes them afterwards).
""").format(explore=d.ips.explore.ip, workbench=d.ips.workbench.ip, cf_root=CF_ROOT)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` builds the expected files of `workbench` (parts 5, 6 and the bonus) and
fills the forms; `solve_part1` to `solve_part6` and `solve_bonus` do it one part at a time (parts 1 to
4: the form only). The bonus builds on part 6: its first item extends the script `count-files`, so
`solve_bonus` writes the whole script and fills part 6 too. The files of `explore` and `workbench` are written at start by one generator script
(`/usr/local/sbin/sre_tree_builder.py`) from a specification it then deletes.
""")),
        )

        # =====================================================================
        # Part 1: finding your way
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Finding your way and reading files"))
        q1_answers = {"token": d.hidden_token, "line": d.manual_line(), "release": d.current_release,
                      "newest": d.newest_report, "size": str(d.blob_size), "owner": d.budget_owner}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Finding your way and reading files"),
            hash="ba91c75e6cecf8ee",
            description=tr("""
Sections @@ref:shell@@ to @@ref:read@@ of the Informations tab. On `explore`:

1. list the home directories (`/home`) and their content, hidden files included: one of them holds a
   hidden file with a code word;
2. read the manual `{manual}`;
3. `/srv/current` is a link to one of the releases of `/srv/releases`;
4. find the newest report of `{reports}`, the size of `{blob}` and the owner of `{budget}`.

Answer below.
""").format(manual=MANUAL, reports=REPORTS, blob=BLOB, budget=BUDGET)
            + hint(tr("""
**Hint 1.** The options of `ls` (hidden files, long format, sort by date) and the arrow of a
symbolic link are in section @@ref:tree@@; printing one line of a file is at the end of section
@@ref:read@@.
"""))
            + hint(tr("""
**Hint 2.**

- `Permission denied`: a home directory is closed to the other users, only its owner and root may open it.
- `ls` alone does not show the names that start with a dot. Every home directory also holds
  `.bashrc`, `.profile` and `.bash_logout`, which are normal: look for a hidden file that only one
  of them has.
- In `ls -l`, the third column is the owner, the fourth the group, the fifth the size in bytes. With
  `-h` the size is rounded: it is no longer the exact number.
- `ls -lt` puts the newest file first, `ls -ltr` last. The names of the reports tell nothing about
  their dates.
- `cat -n` prints the line numbers in front of the lines: the number is not a part of the line.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `explore`, in a root shell (`sudo -i`):

```
ls -la /home/*
sed -n {n}p {manual}
ls -l /srv/current
ls -lt {reports} | head -n 2
ls -l {blob} {budget}
```

then `cat` on the hidden file that the first command shows in one home directory only (its full
path, for example `cat /home/zoe/.name`).
""").format(n=d.manual_line_no, manual=MANUAL, reports=REPORTS, blob=BLOB, budget=BUDGET), level=3)
            + instructor(tr("""
**Solution.** In a root shell, `ls -la /home/*` shows `/home/{user}/{hidden}`, read with `cat`; `sed -n {n}p {manual}`;
`ls -l /srv/current` (or `readlink /srv/current`); `ls -lt {reports} | head -n 2`; `ls -l {blob}` or
`stat -c %s {blob}`; `ls -l {budget}`.
""").format(user=d.hidden_user, hidden=HIDDEN_FILE, n=d.manual_line_no, manual=MANUAL, reports=REPORTS,
            blob=BLOB, budget=BUDGET))
            + tr("""
- the code word of the hidden file: @@{{token:.+}}@@
- line {n} of `{manual}` (copy it whole): @@{{line:.+}}@@
- the release `/srv/current` points to (its directory name, like `v7.1.0`): @@{{release:.+}}@@
- the name of the newest report of `{reports}`: @@{{newest:.+}}@@
- the size of `{blob}` in bytes: @@{{size:[0-9]+}}@@
- the owner (login) of `{budget}`: @@{{owner:.+}}@@
""").format(n=d.manual_line_no, manual=MANUAL, reports=REPORTS, blob=BLOB, budget=BUDGET)
            + hint(tr("""
**Hint 1.**

- The code word: the last word of the hidden file.
- The line of `{manual}`: `sed -n` with its number and `p` prints it alone, ready to be copied
  whole.
- The release: what `ls -l /srv/current` writes after the arrow `->`, without `releases/`.
- The newest report: the first file of `ls -lt`.
- The size and the owner: the fifth and the third columns of `ls -l`.
""").format(manual=MANUAL))
            + instructor(tr("""
**Answers.** `{token}`; `{line}`; `{release}`; `{newest}`; {size}; `{owner}`.
""").format(**q1_answers)),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        typed_release = norm(q1.get("release")).rstrip("/").rsplit("/", 1)[-1]
        typed_newest = norm(q1.get("newest")).rstrip("/").rsplit("/", 1)[-1]  # a path is accepted too
        self._form_elements(part1, dict(q1, release=typed_release, newest=typed_newest), q1_answers, {},
                            {"token": tr("the code word of the hidden file"), "line": tr("a line of the manual"),
                             "release": tr("the target of the link"), "newest": tr("the newest report"),
                             "size": tr("the size of a file"), "owner": tr("the owner of a file")})

        # =====================================================================
        # Part 2: finding files
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Finding files"))
        q2_answers = {"big": d.big_file, "confs": str(d.conf_count), "recent": d.recent_file, "owned": d.owned_file,
                      "writable": d.writable_file, "disguised": d.disguised}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Finding files with find"),
            hash="ff979ce7e7db73f9",
            description=tr("""
Section @@ref:find@@. On `explore`, the archive `{archive}` holds about 150 files spread over many
directories: looking at them one by one would take too long, `find` does it. Answer with absolute
paths.
""").format(archive=ARCHIVE)
            + hint(tr("""
**Hint 1.** Section @@ref:find@@ has one example for each test (name, type, size, date, owner,
permissions); the command that tells the type of a file from its content is in the table of section
@@ref:read@@.
"""))
            + hint(tr("""
**Hint 2.**

- One question, one `find`: its first argument is the directory to walk, then come the tests.
- The sign counts: `+` means more than, `-` less than, a number without a sign exactly that number.
- Directories have a name and a date too, and may pass the same test: when files are asked for, add
  `-type f`.
- Quote the pattern of `-name`. Without quotes the shell may replace it first, and `find` then
  answers `paths must precede expression`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `explore`, one command per answer, in the order of the form:

```
find {archive} -type f -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -type f -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""").format(archive=ARCHIVE, user=d.owner_user, notes=NOTES), level=3)
            + instructor(tr("""
**Solution.**

```
find {archive} -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""").format(archive=ARCHIVE, user=d.owner_user, notes=NOTES))
            + tr("""
- the only file larger than 5 MiB: @@{{big:/.+}}@@
- how many **files** whose name ends with `.conf` it holds: @@{{confs:[0-9]+}}@@
- the only file modified in the 7 days before the project started: @@{{recent:/.+}}@@
- the only file that belongs to the user `{user}`: @@{{owned:/.+}}@@
- the only file that everybody may write: @@{{writable:/.+}}@@
- among the `.txt` files of `{notes}`, the one that is really a compressed file: @@{{disguised:/.+}}@@
""").format(user=d.owner_user, notes=NOTES)
            + hint(tr("""
**Hint 1.**

- The files: when the tests are right, `find` prints a single line, the absolute path to copy.
  Several lines mean that a test is missing (`-type f`) or that its sign is wrong.
- The number: add `| wc -l` to the command instead of counting by hand.
- The compressed file: `file` prints one line per name; look for the one that does not say `text`,
  and write its full path.
"""))
            + instructor(tr("""
**Answers.** `{big}`; {confs}; `{recent}`; `{owned}`; `{writable}`; `{disguised}`.
""").format(**q2_answers)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        self._form_elements(part2, q2, q2_answers, {"confs": 2, "disguised": 2},
                            {"big": tr("by size"), "confs": tr("by name, counted"), "recent": tr("by date"),
                             "owned": tr("by owner"), "writable": tr("by permissions"),
                             "disguised": tr("by content type")},
                            paths=("big", "recent", "owned", "writable", "disguised"))

        # =====================================================================
        # Part 3: searching inside files
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Searching inside files, pipelines"))
        q3_answers = {"client": d.top_client, "notfound": str(d.count_404), "failed": d.failed_user,
                      "codefile": d.token_file, "errors": str(d.error_count)}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Searching inside files"),
            hash="e3382341c92eed9a",
            description=tr("""
Sections @@ref:grep@@ and @@ref:pipes@@. On `explore`:

- `{access}` is the access log of a web server: one line per request, the client address first, the
  status code after the request (`"GET /index.html HTTP/1.1" 200 ...`);
- `{auth}` holds the ssh logins (`Accepted password for ...`, `Failed password for ...`; a login name
  that does not exist on the machine is written `Failed password for invalid user ...`);
- `{app}` is the log of an application, one level per line (`[INFO]`, `[ERROR]`...);
- somewhere below `{archive}` one file mentions the code `{word}`.

Build each answer with a command or a pipeline (try it step by step).
""").format(access=ACCESS_LOG, auth=AUTH_LOG, app=APP_LOG, archive=ARCHIVE, word=d.token_word)
            + hint(tr("""
**Hint 1.** The options of `grep` that count and that search a whole tree are in section
@@ref:grep@@, with the characters that have a special meaning in a pattern. The pipeline that gives
the most frequent values is at the end of section @@ref:pipes@@.
"""))
            + hint(tr("""
**Hint 2.**

- `Permission denied`: these logs are not for everybody. Only root may read the three of them.
- `uniq -c` only counts **consecutive** identical lines. Without a `sort` before it, the same
  address comes back on several lines, each with a small count.
- `grep -c 404` counts too many lines: 404 may also be a part of the size that follows (`14041`).
  Search for the status with what surrounds it in the line, the quote and the space before, the
  space after.
- For the failed logins, the account is the word after `for`, except in `for invalid user ...`:
  remove these two words first, or a false account named `invalid` comes out on top.
- In a pattern, `[ERROR]` means one letter among E, R and O: `grep -c '[ERROR]' {app}` counts nearly
  every line. Write a backslash before each bracket.
""").format(app=APP_LOG), level=2)
            + hint(tr("""
**Hint 3.** On `explore`, in a root shell (`sudo -i`), one command per answer, in the order of the form:

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed 's/invalid user //' | awk '{{print $9}}' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```

In the third one, `sed` removes the two words `invalid user`: the account is then always the 9th
field.
""").format(access=ACCESS_LOG, auth=AUTH_LOG, app=APP_LOG, archive=ARCHIVE, word=d.token_word), level=3)
            + instructor(tr("""
**Solution.** On `explore`, in a root shell (`sudo -i`), one pipeline per answer:

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed -E 's/.*for (invalid user )?([^ ]+) from.*/\\2/' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```
""").format(access=ACCESS_LOG, auth=AUTH_LOG, app=APP_LOG, archive=ARCHIVE, word=d.token_word))
            + tr("""
- the client address that sent the most requests: @@{{client:[0-9.]+}}@@
- the number of requests answered with the status 404: @@{{notfound:[0-9]+}}@@
- the account with the most failed password attempts: @@{{failed:.+}}@@
- the file that mentions `{word}`: @@{{codefile:/.+}}@@
- the number of `[ERROR]` lines of `{app}`: @@{{errors:[0-9]+}}@@
""").format(word=d.token_word, app=APP_LOG)
            + hint(tr("""
**Hint 1.**

- The address and the account: the first line of the sorted pipeline, its second column (the first
  one is the count).
- The two numbers: what `grep -c` prints.
- The file: what `grep -rl` prints, an absolute path if you gave it an absolute directory.
"""))
            + instructor(tr("""
**Answers.** `{client}`; {notfound}; `{failed}`; `{codefile}`; {errors}.
""").format(**q3_answers)),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        self._form_elements(part3, q3, q3_answers, {"client": 2, "notfound": 2, "failed": 2},
                            {"client": tr("the busiest client"), "notfound": tr("404 responses counted"),
                             "failed": tr("the most attacked account"), "codefile": tr("a word found in a tree"),
                             "errors": tr("error lines counted")},
                            paths=("codefile",))

        # =====================================================================
        # Part 4: disk usage and system information
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Disk usage and system information"))
        q4_answers = {"largest": d.largest_dir, "codename": CODENAME, "uid": str(d.uid_of(d.uid_user)),
                      "shell": d.shell_of(d.shell_user)}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Disk usage and system information"),
            hash="04837ece9e295005",
            description=tr("""
Section @@ref:system@@. On `explore`:

- `{inventory}` has five sub-directories: which one takes the most space on the disk?
- what is the code name of the Debian release of the machine?
- what is the UID of the user `{uid_user}`, and the login shell of `{shell_user}`?

Answer below.
""").format(inventory=INVENTORY, uid_user=d.uid_user, shell_user=d.shell_user)
            + hint(tr("""
**Hint 1.** The table of section @@ref:system@@ has a command for each of these questions.
"""))
            + hint(tr("""
**Hint 2.**

- `ls -l` does not tell what a directory holds: it shows the size of the directory itself. One big
  file may also weigh less than many small ones. `du -s` adds up everything below the directory.
- With `du -h`, look at the unit before the number: `1.1M` is more than `900K`.
- `getent passwd` prints one line of seven fields separated by `:`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `explore`:

```
du -sh {inventory}/*
cat /etc/os-release
id {uid_user}
getent passwd {shell_user}
```
""").format(inventory=INVENTORY, uid_user=d.uid_user, shell_user=d.shell_user), level=3)
            + instructor(tr("""
**Solution.** `du -sh {inventory}/*` (not `ls -l`: the directory with the biggest single file is not
the one that takes the most space); `grep CODENAME /etc/os-release`; `id {uid_user}`;
`getent passwd {shell_user}` (the last field).
""").format(inventory=INVENTORY, uid_user=d.uid_user, shell_user=d.shell_user))
            + tr("""
- the sub-directory of `{inventory}` that takes the most space (its name): @@{{largest:.+}}@@
- the code name of the release: @@{{codename:.+}}@@
- the UID of `{uid_user}`: @@{{uid:[0-9]+}}@@
- the login shell of `{shell_user}` (a path): @@{{shell:/.+}}@@
""").format(inventory=INVENTORY, uid_user=d.uid_user, shell_user=d.shell_user)
            + hint(tr("""
**Hint 1.**

- The sub-directory: the name at the end of the line of `du -sh` with the largest size.
- The code name: the value of the line `VERSION_CODENAME` of `/etc/os-release`.
- The UID: the number after `uid=` in the output of `id`.
- The login shell: the last field of the line of `getent passwd`.
"""))
            + instructor(tr("""
**Answers.** `{largest}`; `{codename}`; {uid}; `{shell}`.
""").format(**q4_answers)),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        typed_largest = norm(q4.get("largest")).rstrip("/").rsplit("/", 1)[-1]
        self._form_elements(part4, dict(q4, largest=typed_largest), q4_answers, {"largest": 2},
                            {"largest": tr("the largest directory"), "codename": tr("the release"),
                             "uid": tr("a user's UID"), "shell": tr("a user's login shell")},
                            paths=("shell",))

        # =====================================================================
        # Part 5: handling files
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Handling files"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Building, copying, moving, linking, removing"),
            hash="8fc4fe948364563e",
            description=tr("""
Section @@ref:handle@@. On `workbench`, in `{work}` (the files to use are in `{inbox}`):

1. create the directories `{site}/css`, `{site}/js` and `{site}/img` (one command is enough);
2. copy `{inbox}/logo.png` into `{site}/img/` **keeping its modification date** (the original stays
   in the inbox);
3. move `{inbox}/{draft}` to `{site}/index.html`;
4. create a symbolic link `{link}` that points to the directory `{site}`;
5. create `{hardlink}`, a **hard** link to `{inbox}/notes.txt`;
6. remove every file of `{inbox}` whose name **ends** with `.tmp`, and only those.

Check each step with `ls -l`, `ls -li` (inode numbers) and `ls -la --time-style=long-iso`.
""").format(work=WORK, inbox=INBOX, site=SITE, draft=d.draft, link=LINK, hardlink=HARDLINK)
            + hint(tr("""
**Hint 1.** The commands and their options are in the table of section @@ref:handle@@, the two
kinds of links below it; creating several directories with one pair of braces is at the end of
section @@ref:shell@@.
"""))
            + hint(tr("""
**Hint 2.**

- `cp` alone gives the copy the date of now. If you forgot the option, run the command again with
  it.
- `readlink -f {link}` must print the full path of the directory of the site. Do not run `ln -s` a
  second time when the link exists: it follows the link and creates another link **inside** the
  directory. Remove the first one before (`rm {link}`, without a final `/`).
- `ls -li {inbox}/notes.txt {hardlink}` must show the same inode number twice, and `2` as the number
  of links. A copy or a symbolic link has another inode number.
- `ls {inbox}/*.tmp` before `rm`: `*.tmp*` or `*tmp*` would also match files that must stay.
""").format(link=LINK, inbox=INBOX, hardlink=HARDLINK), level=2)
            + hint(tr("""
**Hint 3.** On `workbench`:

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current
ln inbox/notes.txt notes-link.txt
rm inbox/*.tmp
```
""").format(work=WORK, draft=d.draft), level=3)
            + instructor(tr("""
**Solution.**

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current            # or: ln -s {site} {link}
ln inbox/notes.txt notes-link.txt
ls inbox/*.tmp && rm inbox/*.tmp
```

`photo.tmp.jpg` and `notes.tmp.txt` do not end with `.tmp`: they stay.
""").format(work=WORK, draft=d.draft, site=SITE, link=LINK)),
        )
        rel = site
        dirs_ok = all(rel.get(f"site/{x}") is not None and rel[f"site/{x}"].is_dir for x in ("css", "js", "img"))
        self.add_grade_element(title=no_tr("directories"), max_grade=2, grade_part=part5, grade=2 * int(dirs_ok),
                               description=tr("the three directories of the site"))
        logo, copy = rel.get("inbox/logo.png"), rel.get("site/img/logo.png")
        copy_ok = (logo is not None and copy is not None and copy.is_file and logo.sha256 == copy.sha256
                   and logo.inode != copy.inode and abs(copy.mtime - logo.mtime) < 1)
        self.add_grade_element(title=no_tr("copy_with_date"), max_grade=2, grade_part=part5, grade=2 * int(copy_ok),
                               description=tr("the logo copied with its date, the original kept"))
        index = rel.get("site/index.html")
        moved_ok = (index is not None and index.is_file and f"inbox/{d.draft}" not in rel
                    and index.sha256 == _sha(draft_content(d)))
        self.add_grade_element(title=no_tr("move"), max_grade=2, grade_part=part5, grade=2 * int(moved_ok),
                               description=tr("the draft moved and renamed"))
        link = rel.get("current")
        link_ok = link is not None and link.is_link and norm(contents.get("link", ("", 1))[0]) == SITE
        self.add_grade_element(title=no_tr("symlink"), max_grade=2, grade_part=part5, grade=2 * int(link_ok),
                               description=tr("the symbolic link to the site"))
        notes, hard = rel.get("inbox/notes.txt"), rel.get("notes-link.txt")
        hard_ok = notes is not None and hard is not None and hard.is_file and hard.inode == notes.inode
        self.add_grade_element(title=no_tr("hardlink"), max_grade=2, grade_part=part5, grade=2 * int(hard_ok),
                               description=tr("the hard link to the notes"))
        tmp_gone = not any(f"inbox/{n}" in rel for n in names["tmp"])
        kept = all(f"inbox/{n}" in rel for n in names["keep"])
        self.add_grade_element(title=no_tr("tmp_removed"), max_grade=2, grade_part=part5,
                               grade=2 * int(tmp_gone and kept),
                               description=tr("the .tmp files removed, the others kept"))

        # =====================================================================
        # Part 6: redirections and a first script
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Redirections and a first script"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Redirections and a first script"),
            hash="5219f44908555c4b",
            description=tr("""
Sections @@ref:pipes@@ and @@ref:script@@. On `workbench`:

1. write into `{lists}/words-sorted.txt` the lines of `{lists}/words.txt` sorted, each one once;
2. run `find {data} {nowhere} -name '*.csv'`: `{nowhere}` does not exist. Keep its normal output in
   `{lists}/found.txt` and its error messages in `{lists}/errors.txt`, each in its own file;
3. write the script `{script}`: given **one directory**, it prints the number of **regular files** in
   it and in all its sub-directories, hidden files included (directories and symbolic links are not
   counted), nothing else. Example: `count-files /etc/apt` prints a number. It must run by its name
   alone: `count-files /some/dir`.

Each evaluation runs your script on two directories of its own.
""").format(lists=LISTS, data=DATA, nowhere=NOWHERE, script=SCRIPT)
            + hint(tr("""
**Hint 1.** The redirections of the output and of the errors, and the options of `sort`, are in
the two tables of section @@ref:pipes@@; the shebang, `$1` and `chmod +x` in section @@ref:script@@;
the test on the type of a file in section @@ref:find@@.
"""))
            + hint(tr("""
**Hint 2.**

- `>` alone only takes the normal output: the message `No such file or directory` still shows on the
  screen. When both redirections are right the command prints nothing, and that message is in
  `{lists}/errors.txt`.
- `ls` cannot count here: it does not go down the sub-directories, and it counts the directories
  too. Write the `find` command in the terminal for `/etc/apt` first, then put it in the script with
  `"$1"` in the place of the directory.
- `Permission denied` when you run the script by its name: it is not executable.
- Test it on a directory of your own that holds a hidden file, a sub-directory with a file in it and
  a symbolic link: the answer must be 2.
""").format(lists=LISTS), level=2)
            + hint(tr("""
**Hint 3.** On `workbench`:

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

In a root shell (`sudo -i`), in the file `{script}` (`nano {script}`):

```
{solution}```

then `chmod +x {script}`.
""").format(lists=LISTS, data=DATA, nowhere=NOWHERE, script=SCRIPT, solution=SCRIPT_PART6), level=3)
            + instructor(tr("""
**Solution.**

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

In a root shell (`sudo -i`), `{script}` (then `chmod +x {script}`):

```
{solution}```
""").format(lists=LISTS, data=DATA, nowhere=NOWHERE, script=SCRIPT, solution=SCRIPT_PART6)),
        )
        expected_sorted = sorted(set(word_list(d)))
        sorted_out, sorted_rc = contents.get("sorted", ("", 1))
        sorted_ok = sorted_rc == 0 and sorted_out.splitlines() == expected_sorted
        self.add_grade_element(title=no_tr("sorted_unique"), max_grade=2, grade_part=part6, grade=2 * int(sorted_ok),
                               description=tr("the words sorted, without duplicates"))
        found_out, found_rc = contents.get("found", ("", 1))
        found_ok = found_rc == 0 and sorted(l.strip() for l in found_out.splitlines() if l.strip()) == data_files(d)
        self.add_grade_element(title=no_tr("found_output"), max_grade=2, grade_part=part6, grade=2 * int(found_ok),
                               description=tr("the normal output in its file, without the errors"))
        errors_out, errors_rc = contents.get("errors", ("", 1))
        errors_ok = (errors_rc == 0 and NOWHERE in errors_out and "No such file" in errors_out
                     and not any(p in errors_out for p in data_files(d)))
        self.add_grade_element(title=no_tr("error_output"), max_grade=2, grade_part=part6, grade=2 * int(errors_ok),
                               description=tr("the error messages in their file"))
        script_info = snapshot(self, "workbench", [SCRIPT])
        info = script_info.get(SCRIPT)
        runnable = (info is not None and info.is_file and info.mode & 0o111 != 0
                    and contents.get("shebang", ("", 1))[0].startswith("#!"))
        self.add_grade_element(title=no_tr("script_runnable"), max_grade=2, grade_part=part6, grade=2 * int(runnable),
                               description=tr("the script is executable and starts with a shebang"))
        counts_ok = all(norm(script_runs.get(w, ("", 1))[0]) == str(d.cf_counts[w])
                        and script_runs.get(w, ("", 1))[1] == 0 for w in ("a", "b"))
        self.add_grade_element(title=no_tr("script_counts"), max_grade=4, grade_part=part6, grade=4 * int(counts_ok),
                               description=tr("the script counts the files of two directories"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a careful script, old logs compressed"),
            hash="624ff2a69c2c8416",
            description=tr("""
1. Run without argument (or with something that is not a directory), `count-files` must print **nothing**
   on its standard output, a **usage message** on its error output, and end with a **non-zero** exit
   status.
2. On `workbench`, `{oldlogs}` holds logs of various ages: compress with `gzip`, in **one** `find`
   command, every `.log` file modified more than {days} days ago; the recent ones stay as they are.
""").format(oldlogs=OLDLOGS, days=d.old_log_days)
            + hint(tr("""
**Hint 1.** The number of arguments, the test of a directory, the message on the error output and
the exit status are in section @@ref:script@@; the test on the date and the action on each result
(`-exec`) in section @@ref:find@@.
"""))
            + hint(tr("""
**Hint 2.**

- The check goes **before** the `find` of the script, and it must end the script: without `exit`,
  the `find` below still prints a number.
- Two different cases: no argument at all, and an argument that is a file. Try
  `count-files > /tmp/out` and `count-files /etc/passwd > /tmp/out`: the message must still show on
  the screen, `/tmp/out` must be empty, and `echo $?` typed just after must not print 0.
- Run the `find` command without `-exec` first: the list must hold only the old logs.
- `-exec` ends with `{}` and `\\;`: the message `find: missing argument to` means that `\\;` is
  missing.
- `gzip` replaces `x.log` by `x.log.gz`; if you compressed a recent log by mistake,
  `gunzip x.log.gz` gives it back.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `workbench`, in a root shell (`sudo -i`), the whole file `{script}`:

```
{solution}```

Then:

```
chmod +x {script}
find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;
```
""").format(script=SCRIPT, solution=SCRIPT_SOLUTION, oldlogs=OLDLOGS, days=d.old_log_days), level=3)
            + instructor(tr("""
**Solution.** The script of part 6 gets a test of its argument before `find` (`{script}`, written
in a root shell, still executable):

```
{solution}```

Then `find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;` (check first with
`find {oldlogs} -type f -name '*.log' -mtime +{days}`).
""").format(oldlogs=OLDLOGS, script=SCRIPT, solution=SCRIPT_SOLUTION, days=d.old_log_days)),
        )
        careful = _refused(script_runs.get("noarg", ("", 1))[0]) and _refused(refused_file) and counts_ok
        self.add_grade_element(title=no_tr("script_usage"), max_grade=2, grade_part=bonus, grade=2 * int(careful),
                               bonus=True, description=tr("the script refuses a missing argument or a file properly"))
        expected_sha = {n: _sha(oldlog_content(d, n)) for n in logs["old"] + logs["recent"]}
        gz_sha = dict(line.split(": ", 1) for line in (old_gz or "").splitlines() if ": " in line)
        old_ok = all(f"{n}.gz" in old and n not in old and gz_sha.get(n) == expected_sha[n] for n in logs["old"])
        recent_ok = all(n in old and old[n].sha256 == expected_sha[n] for n in logs["recent"])
        self.add_grade_element(title=no_tr("old_logs"), max_grade=2, grade_part=bonus,
                               grade=2 * int(old_ok and recent_ok), bonus=True,
                               description=tr("the old logs compressed, the recent ones untouched"))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _refused(output) -> bool:
    """Whether a run of the script measured as "status=N out=BYTES err=BYTES" refused properly: a non-zero
    status, nothing on the standard output, something on the error output."""
    m = re.search(r"status=(\d+) out=\s*(\d+) err=\s*(\d+)", norm(output))
    return bool(m) and m.group(1) != "0" and m.group(2) == "0" and m.group(3) != "0"


_TRANSLATIONS = {'fr': {
    "Linux shell: finding your way and finding things": "Le shell Linux : se repérer et trouver",
    """**Contents**
""": """**Sommaire**
""",
    "The shell": "Le shell",
    """

A terminal runs a **shell**, here `bash`: it prints a prompt (`admin@explore:~$`, `$` for an
ordinary user, `#` for root), reads a command line, runs it and waits for the next one. A command line is a
**command**, its **options** (`-l`, `--all`) and its **arguments** (often file names):

```
ls -l -a /etc          # the same as: ls -la /etc
```

- `man ls` shows the manual of a command (`/word` searches, `q` quits); most commands also accept
  `--help`;
- the **Tab** key completes a command or a file name, twice it lists the possibilities;
- the up and down arrows walk the **history** (`history` lists it, `Ctrl-R` searches it);
- `Ctrl-C` interrupts the running command, `Ctrl-D` ends the input (and the shell at the prompt),
  `Ctrl-L` (or `clear`) clears the screen.

The shell expands some characters before running the command (**globbing**): `*` stands for any
characters, `?` for one character, `[abc]` for one of a set; a pattern that matches no file stays as it
is. The **braces** are another expansion, made whether the files exist or not: `{a,b}` gives the two
words (`mkdir -p www/{fonts,media}` creates two directories). Quotes stop the expansions: `'*.txt'` is
the word `*.txt` itself. `echo` shows what a pattern becomes: `echo /etc/*.conf`.
""": """

Un terminal exécute un **shell**, ici `bash` : il affiche une invite (`admin@explore:~$`, `$` pour un
utilisateur ordinaire, `#` pour root), lit une ligne de commande, l'exécute et attend la suivante. Une ligne de
commande est faite d'une **commande**, de ses **options** (`-l`, `--all`) et de ses **arguments** (souvent des
noms de fichiers) :

```
ls -l -a /etc          # la même chose que : ls -la /etc
```

- `man ls` affiche le manuel d'une commande (`/mot` cherche, `q` quitte) ; la plupart des commandes acceptent
  aussi `--help` ;
- la touche **Tab** complète une commande ou un nom de fichier ; deux fois, elle liste les possibilités ;
- les flèches haut et bas parcourent l'**historique** (`history` le liste, `Ctrl-R` y cherche) ;
- `Ctrl-C` interrompt la commande en cours, `Ctrl-D` termine l'entrée (et le shell, à l'invite),
  `Ctrl-L` (ou `clear`) efface l'écran.

Le shell développe certains caractères avant d'exécuter la commande (**globbing**) : `*` remplace n'importe
quels caractères, `?` un seul caractère, `[abc]` un caractère d'un ensemble ; un motif qui ne désigne aucun
fichier reste tel quel. Les **accolades** sont un autre développement, fait que les fichiers existent ou
non : `{a,b}` donne les deux mots (`mkdir -p www/{fonts,media}` crée deux répertoires). Les guillemets
arrêtent les développements : `'*.txt'` est le mot `*.txt` lui-même. `echo` montre ce que devient un motif :
`echo /etc/*.conf`.
""",
    "The file tree": "L'arborescence des fichiers",
    """

There is a single tree, starting at the **root** `/`; disks and other file systems are attached
(mounted) on directories of it. The main directories:

| directory | contents |
|-----------|----------|
| `/etc` | the configuration of the system and of the services (text files) |
| `/home` | the home directories of the users (`/root` for root) |
| `/var` | data that changes: logs (`/var/log`), spools, databases (`/var/lib`) |
| `/srv` | data served by the machine (sites, shares) |
| `/usr` | the installed programs (`/usr/bin`, `/usr/lib`, `/usr/share`); `/usr/local` for the local ones |
| `/tmp` | temporary files, cleaned regularly |
| `/proc`, `/sys` | views of the kernel (processes, devices), not real files |

A path is **absolute** when it starts with `/` (`/var/log/syslog`), **relative** to the current
directory otherwise (`log/syslog` from `/var`). `.` is the current directory, `..` its parent, `~` the
home directory (`~zoe` that of zoe).

- `pwd` prints the current directory, `cd dir` changes it (`cd` alone: home, `cd -`: the previous one);
- `ls` lists a directory: `-l` long format (type and permissions, links, owner, group, size, date,
  name), `-a` the **hidden** files too (names starting with a dot), `-h` readable sizes, `-t` sorted by
  date (newest first), `-r` reversed, `-S` by size, `-d` the directory itself, `-R` recursive;
- `tree -a dir` draws a tree; `ls -l` shows the target of a **symbolic link**: `current -> releases/v2`.
""": """

Il n'y a qu'une seule arborescence, qui part de la **racine** `/` ; les disques et les autres systèmes de
fichiers y sont attachés (montés) sur des répertoires. Les principaux répertoires :

| répertoire | contenu |
|-----------|----------|
| `/etc` | la configuration du système et des services (fichiers texte) |
| `/home` | les répertoires personnels des utilisateurs (`/root` pour root) |
| `/var` | les données qui changent : journaux (`/var/log`), files d'attente, bases de données (`/var/lib`) |
| `/srv` | les données servies par la machine (sites, partages) |
| `/usr` | les programmes installés (`/usr/bin`, `/usr/lib`, `/usr/share`) ; `/usr/local` pour ceux installés localement |
| `/tmp` | les fichiers temporaires, nettoyés régulièrement |
| `/proc`, `/sys` | des vues du noyau (processus, périphériques), pas de vrais fichiers |

Un chemin est **absolu** quand il commence par `/` (`/var/log/syslog`), **relatif** au répertoire courant
sinon (`log/syslog` depuis `/var`). `.` est le répertoire courant, `..` son parent, `~` le répertoire
personnel (`~zoe` celui de zoe).

- `pwd` affiche le répertoire courant, `cd rep` le change (`cd` seul : le répertoire personnel, `cd -` : le
  précédent) ;
- `ls` liste un répertoire : `-l` format long (type et permissions, liens, propriétaire, groupe, taille, date,
  nom), `-a` les fichiers **cachés** aussi (noms commençant par un point), `-h` des tailles lisibles, `-t` tri
  par date (le plus récent d'abord), `-r` ordre inverse, `-S` par taille, `-d` le répertoire lui-même, `-R`
  récursif ;
- `tree -a rep` dessine une arborescence ; `ls -l` montre la cible d'un **lien symbolique** :
  `current -> releases/v2`.
""",
    "Reading files": "Lire des fichiers",
    """

| command | what it does |
|---------|--------------|
| `cat file` | prints the whole file |
| `less file` | pages through it (`Space`, `b`, `/word`, `n`, `G`, `q`) |
| `head -n 20 file`, `tail -n 20 file` | the first / last 20 lines (10 by default) |
| `tail -f file` | follows a growing file (a log); `Ctrl-C` to stop |
| `wc -l file` | counts lines (`-w` words, `-c` bytes) |
| `file name` | guesses the type from the content (text, gzip, image...), whatever the name |
| `stat file` | everything the system knows about a file: size, owner, permissions, dates, inode |
| `zcat`, `zless`, `zgrep` | the same as `cat`, `less`, `grep` on a gzip file |

To print one line: `sed -n 7p file`, or `head -n 7 file | tail -n 1`; with its number:
`cat -n file`. A file name does not decide its type: a `.txt` file may hold compressed data, which
`file` reveals.
""": """

| commande | ce qu'elle fait |
|---------|--------------|
| `cat fichier` | affiche tout le fichier |
| `less fichier` | le fait défiler page par page (`Espace`, `b`, `/mot`, `n`, `G`, `q`) |
| `head -n 20 fichier`, `tail -n 20 fichier` | les 20 premières / dernières lignes (10 par défaut) |
| `tail -f fichier` | suit un fichier qui grandit (un journal) ; `Ctrl-C` pour arrêter |
| `wc -l fichier` | compte les lignes (`-w` les mots, `-c` les octets) |
| `file nom` | devine le type d'après le contenu (texte, gzip, image...), quel que soit le nom |
| `stat fichier` | tout ce que le système sait d'un fichier : taille, propriétaire, permissions, dates, inode |
| `zcat`, `zless`, `zgrep` | comme `cat`, `less`, `grep`, sur un fichier gzip |

Pour afficher une ligne : `sed -n 7p fichier`, ou `head -n 7 fichier | tail -n 1` ; avec son numéro :
`cat -n fichier`. Le nom d'un fichier ne décide pas de son type : un fichier `.txt` peut contenir des données
compressées, ce que `file` révèle.
""",
    "Handling files": "Manipuler des fichiers",
    """

| command | what it does |
|---------|--------------|
| `mkdir dir`, `mkdir -p a/b/c` | creates a directory (`-p`: the parents too, no error if it exists) |
| `touch file` | creates an empty file, or updates its date |
| `cp src dst` | copies (`-r` a directory, `-p` keeps the dates, the mode and the owner, `-a` keeps everything) |
| `mv src dst` | moves or renames (same file system: instantaneous) |
| `rm file`, `rm -r dir` | removes, **without trash**; `-i` asks, `-f` never asks |
| `rmdir dir` | removes an empty directory |
| `ln -s target name` | creates a **symbolic link** `name` pointing to `target` |
| `ln target name` | creates a **hard link**: a second name for the same file |

A file is an **inode** (its content and attributes) reached through one or several names (hard
links); `ls -li` shows the inode number and the number of names. Removing a name removes the file only
when it was the last one. A symbolic link is a small file holding a path: it may point to a directory
or to another file system, and it breaks when its target goes away. A relative target is resolved
from the directory of the link: `ln -s www /var/web/live` makes `live` point to
`/var/web/www`. `readlink -f name` gives the final target.

Before a removal with a pattern, check what it matches: `ls /tmp/build/*.o`, then
`rm /tmp/build/*.o`.
""": """

| commande | ce qu'elle fait |
|---------|--------------|
| `mkdir rep`, `mkdir -p a/b/c` | crée un répertoire (`-p` : les parents aussi, pas d'erreur s'il existe) |
| `touch fichier` | crée un fichier vide, ou met à jour sa date |
| `cp src dst` | copie (`-r` un répertoire, `-p` garde les dates, le mode et le propriétaire, `-a` garde tout) |
| `mv src dst` | déplace ou renomme (sur le même système de fichiers : instantané) |
| `rm fichier`, `rm -r rep` | supprime, **sans corbeille** ; `-i` demande, `-f` ne demande jamais |
| `rmdir rep` | supprime un répertoire vide |
| `ln -s cible nom` | crée un **lien symbolique** `nom` qui pointe vers `cible` |
| `ln cible nom` | crée un **lien physique** : un deuxième nom pour le même fichier |

Un fichier est un **inode** (son contenu et ses attributs) atteint par un ou plusieurs noms (liens
physiques) ; `ls -li` montre le numéro d'inode et le nombre de noms. Supprimer un nom ne supprime le fichier
que si c'était le dernier. Un lien symbolique est un petit fichier qui contient un chemin : il peut pointer
vers un répertoire ou vers un autre système de fichiers, et il est cassé quand sa cible disparaît. Une cible
relative est résolue à partir du répertoire du lien : `ln -s www /var/web/live` fait pointer `live`
vers `/var/web/www`. `readlink -f nom` donne la cible finale.

Avant une suppression avec un motif, vérifiez ce qu'il désigne : `ls /tmp/build/*.o`, puis
`rm /tmp/build/*.o`.
""",
    "Finding files": "Trouver des fichiers",
    """

`find` walks a tree and keeps the entries that pass every test, then prints them (or runs an action):

```
find /srv -name '*.conf'               # by name (quoted: the shell must not expand it); -iname: any case
find /srv -type f                      # f file, d directory, l symbolic link
find /srv -size +5M                    # more than 5 MiB (k, M, G; rounded up to the unit: -size -10k is 9 KiB or less)
find /srv -mtime -7                    # modified less than 7 days ago (in whole days: +30 is 31 days or more)
find /srv -mmin -60                    # modified less than 60 minutes ago
find /srv -user zoe                    # owned by zoe (-group, -nouser: an owner that no longer exists)
find /srv -perm -o=w                   # writable by everybody (-perm -4000: the setuid bit)
find /srv/www -type f -name '*.html' -exec chmod 644 {} \\;   # an action on each result
find /tmp/build -name '*.o' -delete    # removes what it finds (print first, delete after)
```

Tests placed one after the other must all pass (and); `-o` means or, `!` negates
(`find . -type f ! -name '*.txt'`). `find ... | wc -l` counts the results. `2>/dev/null` hides the
"Permission denied" messages of the directories you cannot read.
""": """

`find` parcourt une arborescence et garde les entrées qui passent tous les tests, puis les affiche (ou
exécute une action) :

```
find /srv -name '*.conf'               # par nom (entre guillemets : le shell ne doit pas le développer) ; -iname : casse indifférente
find /srv -type f                      # f fichier, d répertoire, l lien symbolique
find /srv -size +5M                    # plus de 5 Mio (k, M, G ; arrondi à l'unité supérieure : -size -10k veut dire 9 Kio ou moins)
find /srv -mtime -7                    # modifié il y a moins de 7 jours (en jours entiers : +30 veut dire 31 jours ou plus)
find /srv -mmin -60                    # modifié il y a moins de 60 minutes
find /srv -user zoe                    # appartenant à zoe (-group, -nouser : un propriétaire qui n'existe plus)
find /srv -perm -o=w                   # modifiable par tout le monde (-perm -4000 : le bit setuid)
find /srv/www -type f -name '*.html' -exec chmod 644 {} \\;   # une action sur chaque résultat
find /tmp/build -name '*.o' -delete    # supprime ce qu'il trouve (afficher d'abord, supprimer ensuite)
```

Des tests placés l'un après l'autre doivent tous être vrais (et) ; `-o` signifie ou, `!` est la négation
(`find . -type f ! -name '*.txt'`). `find ... | wc -l` compte les résultats. `2>/dev/null` cache les messages
« Permission denied » des répertoires que vous ne pouvez pas lire.
""",
    "Searching inside files": "Chercher dans les fichiers",
    """

`grep pattern file...` prints the lines that contain the pattern:

| option | effect |
|--------|--------|
| `-i` | ignores the case |
| `-v` | the lines that do **not** match |
| `-c` | counts the matching lines instead of printing them |
| `-n` | prints the line numbers |
| `-r` | searches every file of a tree (`-l`: only the file names) |
| `-w` | the pattern as a whole word |
| `-E` | extended regular expressions (`a|b`, `x+`, `(ab){2}`) |
| `-o` | prints only the matching part |

The pattern is a **regular expression**: `.` any character, `*` the previous item repeated (zero or
more), `^` the beginning of the line, `$` the end, `[0-9]` a digit, `\\.` a literal dot. Quote it:
`grep -E '^[0-9]+ ' file`. `grep -r -l word /srv` finds the files that contain a word.
""": """

`grep motif fichier...` affiche les lignes qui contiennent le motif :

| option | effet |
|--------|--------|
| `-i` | ignore la casse |
| `-v` | les lignes qui ne correspondent **pas** |
| `-c` | compte les lignes qui correspondent au lieu de les afficher |
| `-n` | affiche les numéros de ligne |
| `-r` | cherche dans tous les fichiers d'une arborescence (`-l` : seulement les noms de fichiers) |
| `-w` | le motif comme un mot entier |
| `-E` | expressions régulières étendues (`a|b`, `x+`, `(ab){2}`) |
| `-o` | n'affiche que la partie qui correspond |

Le motif est une **expression régulière** : `.` n'importe quel caractère, `*` l'élément précédent répété
(zéro fois ou plus), `^` le début de la ligne, `$` la fin, `[0-9]` un chiffre, `\\.` un point littéral.
Mettez-le entre guillemets : `grep -E '^[0-9]+ ' fichier`. `grep -r -l mot /srv` trouve les fichiers qui
contiennent un mot.
""",
    "Pipelines and redirections": "Tubes et redirections",
    """

Every command reads its **standard input** (0) and writes to its **standard output** (1) and its
**error output** (2). The shell can redirect them:

| syntax | effect |
|--------|--------|
| `cmd > file` | the output into a file (replaced) |
| `cmd >> file` | appended at the end of the file |
| `cmd 2> file` | the errors into a file |
| `cmd > out 2> err` | each into its own file |
| `cmd > file 2>&1` | both into the same file |
| `cmd 2>/dev/null` | the errors thrown away |
| `cmd < file` | the input read from a file |
| `cmd1 | cmd2` | a **pipe**: the output of cmd1 is the input of cmd2 |

Small tools combined in a pipeline answer most questions about a text file:

| command | what it does |
|---------|--------------|
| `sort` | sorts the lines (`-n` numerically, `-r` reversed, `-u` without duplicates, `-k2` on the 2nd field) |
| `uniq -c` | counts the **consecutive** identical lines: sort first |
| `cut -d: -f1` | the 1st field of each line, fields separated by `:` (`-d' '` a space) |
| `awk '{print $1}'` | the 1st field, fields separated by blanks |
| `tr a-z A-Z` | translates characters |
| `head -n 3` | keeps the first lines |

The most frequent first words of a file, most frequent first:

```
awk '{print $1}' file | sort | uniq -c | sort -rn | head -n 5
```

Each command of a pipeline can be tried alone first, then the next one added.
""": """

Chaque commande lit son **entrée standard** (0) et écrit sur sa **sortie standard** (1) et sur sa **sortie
d'erreur** (2). Le shell peut les rediriger :

| syntaxe | effet |
|--------|--------|
| `cmd > fichier` | la sortie dans un fichier (remplacé) |
| `cmd >> fichier` | ajoutée à la fin du fichier |
| `cmd 2> fichier` | les erreurs dans un fichier |
| `cmd > out 2> err` | chacune dans son propre fichier |
| `cmd > fichier 2>&1` | les deux dans le même fichier |
| `cmd 2>/dev/null` | les erreurs jetées |
| `cmd < fichier` | l'entrée lue dans un fichier |
| `cmd1 | cmd2` | un **tube** : la sortie de cmd1 est l'entrée de cmd2 |

De petits outils combinés dans un tube répondent à la plupart des questions sur un fichier texte :

| commande | ce qu'elle fait |
|---------|--------------|
| `sort` | trie les lignes (`-n` numériquement, `-r` en ordre inverse, `-u` sans doublons, `-k2` sur le 2e champ) |
| `uniq -c` | compte les lignes identiques **consécutives** : triez d'abord |
| `cut -d: -f1` | le 1er champ de chaque ligne, champs séparés par `:` (`-d' '` une espace) |
| `awk '{print $1}'` | le 1er champ, champs séparés par des blancs |
| `tr a-z A-Z` | transforme des caractères |
| `head -n 3` | garde les premières lignes |

Les premiers mots les plus fréquents d'un fichier, le plus fréquent d'abord :

```
awk '{print $1}' fichier | sort | uniq -c | sort -rn | head -n 5
```

Chaque commande d'un tube peut d'abord être essayée seule, puis la suivante ajoutée.
""",
    "Disk usage and system information": "Occupation du disque et informations système",
    """

| command | what it shows |
|---------|---------------|
| `df -h` | each mounted file system: size, used, available, where it is mounted |
| `du -sh dir` | the space used by a directory and everything below it |
| `du -sh /var/lib/*` or `du -h -d1 /var/lib` | the space of each sub-directory |
| `uname -a` | the kernel (name, release, architecture) |
| `cat /etc/os-release` | the distribution, its version and its code name |
| `hostname` | the name of the machine |
| `id`, `id zoe` | the user and group numbers (UID, GID) and the groups of a user |
| `getent passwd zoe` | the account of zoe: name, UID, GID, home, **login shell** |
| `free -h` | the memory |

The size of a file (`ls -l`) and the space it takes on the disk (`du`) differ: blocks are allocated
whole, and a *sparse* file has holes that take no space. `du` counts what the disk really holds. In a
container `df` shows the file systems of the host.
""": """

| commande | ce qu'elle montre |
|---------|---------------|
| `df -h` | chaque système de fichiers monté : taille, utilisé, disponible, point de montage |
| `du -sh rep` | l'espace occupé par un répertoire et tout ce qu'il contient |
| `du -sh /var/lib/*` ou `du -h -d1 /var/lib` | l'espace de chaque sous-répertoire |
| `uname -a` | le noyau (nom, version, architecture) |
| `cat /etc/os-release` | la distribution, sa version et son nom de code |
| `hostname` | le nom de la machine |
| `id`, `id zoe` | les numéros d'utilisateur et de groupe (UID, GID) et les groupes d'un utilisateur |
| `getent passwd zoe` | le compte de zoe : nom, UID, GID, répertoire personnel, **shell de connexion** |
| `free -h` | la mémoire |

La taille d'un fichier (`ls -l`) et la place qu'il prend sur le disque (`du`) diffèrent : les blocs sont
alloués entiers, et un fichier *creux* (sparse) a des trous qui ne prennent pas de place. `du` compte ce que
le disque contient vraiment. Dans un conteneur, `df` montre les systèmes de fichiers de l'hôte.
""",
    "A first shell script": "Un premier script shell",
    """

A script is a text file of commands. Its first line, the **shebang**, names the interpreter; it must
be executable to be run by its name:

```
#!/bin/bash
# count-lines: the number of lines of each file given
if [ $# -eq 0 ]; then
    echo "usage: count-lines FILE..." >&2      # a message on the error output
    exit 1                                    # a non-zero exit status: failure
fi
for f in "$@"; do
    n=$(wc -l < "$f")                         # $(...) is replaced by the output of the command
    echo "$f: $n"
done
```

```
chmod +x /usr/local/bin/count-lines         # executable
count-lines /etc/passwd /etc/group          # /usr/local/bin is in the PATH
```

- `$1`, `$2`... are the arguments, `$#` their number, `"$@"` all of them (quoted: names with spaces
  stay whole), `$?` the exit status of the last command (0 = success);
- `var=value` (no spaces around `=`), then `"$var"`; always quote variables;
- `[ -d "$dir" ]` tests a directory (`-f` a file, `-z` an empty string, `-eq` / `-lt` numbers);
- `echo ... >&2` writes to the error output; `exit N` ends the script with status N;
- `bash -n script` checks the syntax, `bash -x script` shows each command as it runs.
""": """

Un script est un fichier texte de commandes. Sa première ligne, le **shebang**, nomme l'interpréteur ; il
doit être exécutable pour être lancé par son nom :

```
#!/bin/bash
# count-lines : le nombre de lignes de chaque fichier donné
if [ $# -eq 0 ]; then
    echo "usage: count-lines FILE..." >&2      # un message sur la sortie d'erreur
    exit 1                                    # un code de retour non nul : échec
fi
for f in "$@"; do
    n=$(wc -l < "$f")                         # $(...) est remplacé par la sortie de la commande
    echo "$f: $n"
done
```

```
chmod +x /usr/local/bin/count-lines         # exécutable
count-lines /etc/passwd /etc/group          # /usr/local/bin est dans le PATH
```

- `$1`, `$2`... sont les arguments, `$#` leur nombre, `"$@"` tous les arguments (entre guillemets : les noms
  avec des espaces restent entiers), `$?` le code de retour de la dernière commande (0 = succès) ;
- `var=valeur` (pas d'espace autour de `=`), puis `"$var"` ; mettez toujours les variables entre guillemets ;
- `[ -d "$dir" ]` teste un répertoire (`-f` un fichier, `-z` une chaîne vide, `-eq` / `-lt` des nombres) ;
- `echo ... >&2` écrit sur la sortie d'erreur ; `exit N` termine le script avec le code N ;
- `bash -n script` vérifie la syntaxe, `bash -x script` affiche chaque commande au moment où elle s'exécute.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| where am I, what is here | `pwd`, `ls -la` |
| the target of a link | `ls -l link`, `readlink -f link` |
| line 7 of a file | `sed -n 7p file` |
| the newest files first | `ls -lt` |
| files by name, size, date, owner | `find dir -name ... -size ... -mtime ... -user ...` |
| the type of a file | `file name` |
| files that contain a word | `grep -rl word dir` |
| count matching lines | `grep -c pattern file` |
| most frequent values | `... | sort | uniq -c | sort -rn | head` |
| space used per directory | `du -sh dir/*` |
| the release of the system | `cat /etc/os-release` |
""": """

| but | commande |
|------|---------|
| où suis-je, qu'y a-t-il ici | `pwd`, `ls -la` |
| la cible d'un lien | `ls -l lien`, `readlink -f lien` |
| la ligne 7 d'un fichier | `sed -n 7p fichier` |
| les fichiers les plus récents d'abord | `ls -lt` |
| des fichiers par nom, taille, date, propriétaire | `find rep -name ... -size ... -mtime ... -user ...` |
| le type d'un fichier | `file nom` |
| les fichiers qui contiennent un mot | `grep -rl mot rep` |
| compter les lignes qui correspondent | `grep -c motif fichier` |
| les valeurs les plus fréquentes | `... | sort | uniq -c | sort -rn | head` |
| l'espace occupé par répertoire | `du -sh rep/*` |
| la version du système | `cat /etc/os-release` |
""",
    "Part 1: nothing to do on the machines (form filled).": "Partie 1 : rien à faire sur les machines (formulaire rempli).",
    "Part 2: nothing to do on the machines (form filled).": "Partie 2 : rien à faire sur les machines (formulaire rempli).",
    "Part 3: nothing to do on the machines (form filled).": "Partie 3 : rien à faire sur les machines (formulaire rempli).",
    "Part 4: nothing to do on the machines (form filled).": "Partie 4 : rien à faire sur les machines (formulaire rempli).",
    "Part 5: solution (tree, copy, move, links, deletion).": "Partie 5 : solution (arborescence, copie, déplacement, liens, suppression).",
    "Part 6: solution (redirections, the count-files script).": "Partie 6 : solution (redirections, le script count-files).",
    "Bonus: solution (script errors, old logs compressed).": "Bonus : solution (erreurs du script, anciens journaux compressés).",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (the shell, the file tree, reading,
handling and finding files, searching inside them, pipelines and redirections, disk usage, a first
script). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. Here, root is needed to read the home directories of the other users and the logs of `explore`, and to
write in `/usr/local/bin`; `/srv/work` belongs to `admin`. The hints say when a root shell is needed. Nobody
can log in as root here: its password is locked.

| machine | address | role |
|---------|---------|------|
| `explore` | {explore} | a server full of files to read and search: home directories, documents in `/srv`, an archive tree in `/srv/archive`, logs in `/var/log`, an inventory in `/var/lib/inventory` (parts 1 to 4) |
| `workbench` | {workbench} | where you build things: files in `/srv/work`, a script in `/usr/local/bin` (parts 5, 6 and the bonus) |

Parts 1 to 4 are **forms**: type each answer exactly (a path is always absolute, from `/`) and save
the form. Do not change the files of `explore`: the answers come from them. Parts 5 and 6 are graded
on the files of `workbench` themselves.

Use the evaluation button to see your progress. Each evaluation of part 6 runs your script on
directories it creates in `{cf_root}` (and removes them afterwards).
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (le shell, l'arborescence des fichiers,
lire, manipuler et trouver des fichiers, chercher dedans, tubes et redirections, occupation du disque, un
premier script). Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. Ici, root est nécessaire pour lire les répertoires personnels des autres
utilisateurs et les journaux d'`explore`, et pour écrire dans `/usr/local/bin` ; `/srv/work` appartient à
`admin`. Les indices disent quand un shell root est nécessaire. Personne ne peut se connecter en root ici :
son mot de passe est verrouillé.

| machine | adresse | rôle |
|---------|---------|------|
| `explore` | {explore} | un serveur plein de fichiers à lire et à fouiller : répertoires personnels, documents dans `/srv`, une arborescence d'archives dans `/srv/archive`, des journaux dans `/var/log`, un inventaire dans `/var/lib/inventory` (parties 1 à 4) |
| `workbench` | {workbench} | là où vous construisez : des fichiers dans `/srv/work`, un script dans `/usr/local/bin` (parties 5, 6 et le bonus) |

Les parties 1 à 4 sont des **formulaires** : tapez chaque réponse exactement (un chemin est toujours absolu,
depuis `/`) et enregistrez le formulaire. Ne modifiez pas les fichiers d'`explore` : les réponses en
viennent. Les parties 5 et 6 sont évaluées sur les fichiers de `workbench` eux-mêmes.

Utilisez le bouton d'évaluation pour voir votre progression. Chaque évaluation de la partie 6 lance votre
script sur des répertoires qu'elle crée dans `{cf_root}` (et qu'elle supprime ensuite).
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` builds the expected files of `workbench` (parts 5, 6 and the bonus) and
fills the forms; `solve_part1` to `solve_part6` and `solve_bonus` do it one part at a time (parts 1 to
4: the form only). The bonus builds on part 6: its first item extends the script `count-files`, so
`solve_bonus` writes the whole script and fills part 6 too. The files of `explore` and `workbench` are written at start by one generator script
(`/usr/local/sbin/sre_tree_builder.py`) from a specification it then deletes.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
L'état `final` construit les fichiers attendus de `workbench` (parties 5, 6 et le bonus) et remplit les
formulaires ; `solve_part1` à `solve_part6` et `solve_bonus` le font une partie à la fois (parties 1 à
4 : le formulaire seulement). Le bonus s'appuie sur la partie 6 : son premier point complète le script
`count-files`, si bien que `solve_bonus` écrit le script entier et remplit aussi la partie 6. Les fichiers d'`explore` et de `workbench` sont écrits au démarrage par un seul script générateur
(`/usr/local/sbin/sre_tree_builder.py`) à partir d'une spécification qu'il supprime ensuite.
""",
    "Part 1 - Finding your way and reading files": "Partie 1 - Se repérer et lire des fichiers",
    "Finding your way and reading files": "Se repérer et lire des fichiers",
    """
Sections @@ref:shell@@ to @@ref:read@@ of the Informations tab. On `explore`:

1. list the home directories (`/home`) and their content, hidden files included: one of them holds a
   hidden file with a code word;
2. read the manual `{manual}`;
3. `/srv/current` is a link to one of the releases of `/srv/releases`;
4. find the newest report of `{reports}`, the size of `{blob}` and the owner of `{budget}`.

Answer below.
""": """
Sections @@ref:shell@@ à @@ref:read@@ de l'onglet Informations. Sur `explore` :

1. listez les répertoires personnels (`/home`) et leur contenu, fichiers cachés compris : l'un d'eux contient
   un fichier caché avec un mot de code ;
2. lisez le manuel `{manual}` ;
3. `/srv/current` est un lien vers l'une des versions de `/srv/releases` ;
4. trouvez le rapport le plus récent de `{reports}`, la taille de `{blob}` et le propriétaire de `{budget}`.

Répondez ci-dessous.
""",
    """
**Hint 1.** The options of `ls` (hidden files, long format, sort by date) and the arrow of a
symbolic link are in section @@ref:tree@@; printing one line of a file is at the end of section
@@ref:read@@.
""": """
**Indice 1.** Les options de `ls` (fichiers cachés, format long, tri par date) et la flèche d'un
lien symbolique sont dans la section @@ref:tree@@ ; l'affichage d'une seule ligne d'un fichier est à
la fin de la section @@ref:read@@.
""",
    """
**Hint 2.**

- `Permission denied`: a home directory is closed to the other users, only its owner and root may open it.
- `ls` alone does not show the names that start with a dot. Every home directory also holds
  `.bashrc`, `.profile` and `.bash_logout`, which are normal: look for a hidden file that only one
  of them has.
- In `ls -l`, the third column is the owner, the fourth the group, the fifth the size in bytes. With
  `-h` the size is rounded: it is no longer the exact number.
- `ls -lt` puts the newest file first, `ls -ltr` last. The names of the reports tell nothing about
  their dates.
- `cat -n` prints the line numbers in front of the lines: the number is not a part of the line.
""": """
**Indice 2.**

- `Permission denied` : un répertoire personnel est fermé aux autres utilisateurs, seuls son propriétaire et root
  peuvent l'ouvrir.
- `ls` seul ne montre pas les noms qui commencent par un point. Chaque répertoire personnel contient
  aussi `.bashrc`, `.profile` et `.bash_logout`, qui sont normaux : cherchez un fichier caché que
  l'un d'eux est le seul à avoir.
- Dans `ls -l`, la troisième colonne est le propriétaire, la quatrième le groupe, la cinquième la
  taille en octets. Avec `-h`, la taille est arrondie : ce n'est plus le nombre exact.
- `ls -lt` met le fichier le plus récent en premier, `ls -ltr` en dernier. Les noms des rapports ne
  disent rien de leurs dates.
- `cat -n` affiche les numéros devant les lignes : le numéro ne fait pas partie de la ligne.
""",
    """
**Hint 3.** On `explore`, in a root shell (`sudo -i`):

```
ls -la /home/*
sed -n {n}p {manual}
ls -l /srv/current
ls -lt {reports} | head -n 2
ls -l {blob} {budget}
```

then `cat` on the hidden file that the first command shows in one home directory only (its full
path, for example `cat /home/zoe/.name`).
""": """
**Indice 3.** Sur `explore`, dans un shell root (`sudo -i`) :

```
ls -la /home/*
sed -n {n}p {manual}
ls -l /srv/current
ls -lt {reports} | head -n 2
ls -l {blob} {budget}
```

puis `cat` sur le fichier caché que la première commande ne montre que dans un seul répertoire
personnel (son chemin complet, par exemple `cat /home/zoe/.nom`).
""",
    """
**Solution.** In a root shell, `ls -la /home/*` shows `/home/{user}/{hidden}`, read with `cat`; `sed -n {n}p {manual}`;
`ls -l /srv/current` (or `readlink /srv/current`); `ls -lt {reports} | head -n 2`; `ls -l {blob}` or
`stat -c %s {blob}`; `ls -l {budget}`.
""": """
**Solution.** Dans un shell root, `ls -la /home/*` montre `/home/{user}/{hidden}`, lu avec `cat` ;
`sed -n {n}p {manual}` ; `ls -l /srv/current` (ou `readlink /srv/current`) ; `ls -lt {reports} | head -n 2` ;
`ls -l {blob}` ou `stat -c %s {blob}` ; `ls -l {budget}`.
""",
    """
- the code word of the hidden file: @@{{token:.+}}@@
- line {n} of `{manual}` (copy it whole): @@{{line:.+}}@@
- the release `/srv/current` points to (its directory name, like `v7.1.0`): @@{{release:.+}}@@
- the name of the newest report of `{reports}`: @@{{newest:.+}}@@
- the size of `{blob}` in bytes: @@{{size:[0-9]+}}@@
- the owner (login) of `{budget}`: @@{{owner:.+}}@@
""": """
- le mot de code du fichier caché : @@{{token:.+}}@@
- la ligne {n} de `{manual}` (copiez-la entière) : @@{{line:.+}}@@
- la version vers laquelle pointe `/srv/current` (le nom de son répertoire, comme `v7.1.0`) : @@{{release:.+}}@@
- le nom du rapport le plus récent de `{reports}` : @@{{newest:.+}}@@
- la taille de `{blob}` en octets : @@{{size:[0-9]+}}@@
- le propriétaire (identifiant) de `{budget}` : @@{{owner:.+}}@@
""",
    """
**Hint 1.**

- The code word: the last word of the hidden file.
- The line of `{manual}`: `sed -n` with its number and `p` prints it alone, ready to be copied
  whole.
- The release: what `ls -l /srv/current` writes after the arrow `->`, without `releases/`.
- The newest report: the first file of `ls -lt`.
- The size and the owner: the fifth and the third columns of `ls -l`.
""": """
**Indice 1.**

- Le mot de code : le dernier mot du fichier caché.
- La ligne de `{manual}` : `sed -n` avec son numéro et `p` l'affiche seule, prête à être copiée
  entière.
- La version : ce que `ls -l /srv/current` écrit après la flèche `->`, sans `releases/`.
- Le rapport le plus récent : le premier fichier de `ls -lt`.
- La taille et le propriétaire : la cinquième et la troisième colonnes de `ls -l`.
""",
    """
**Answers.** `{token}`; `{line}`; `{release}`; `{newest}`; {size}; `{owner}`.
""": """
**Réponses.** `{token}` ; `{line}` ; `{release}` ; `{newest}` ; {size} ; `{owner}`.
""",
    "the code word of the hidden file": "le mot de code du fichier caché",
    "a line of the manual": "une ligne du manuel",
    "the target of the link": "la cible du lien",
    "the newest report": "le rapport le plus récent",
    "the size of a file": "la taille d'un fichier",
    "the owner of a file": "le propriétaire d'un fichier",
    "Part 2 - Finding files": "Partie 2 - Trouver des fichiers",
    "Finding files with find": "Trouver des fichiers avec find",
    """
Section @@ref:find@@. On `explore`, the archive `{archive}` holds about 150 files spread over many
directories: looking at them one by one would take too long, `find` does it. Answer with absolute
paths.
""": """
Section @@ref:find@@. Sur `explore`, l'archive `{archive}` contient environ 150 fichiers répartis dans de
nombreux répertoires : les regarder un par un serait trop long, `find` le fait. Répondez avec des chemins
absolus.
""",
    """
**Hint 1.** Section @@ref:find@@ has one example for each test (name, type, size, date, owner,
permissions); the command that tells the type of a file from its content is in the table of section
@@ref:read@@.
""": """
**Indice 1.** La section @@ref:find@@ a un exemple pour chaque test (nom, type, taille, date,
propriétaire, permissions) ; la commande qui donne le type d'un fichier d'après son contenu est dans
le tableau de la section @@ref:read@@.
""",
    """
**Hint 2.**

- One question, one `find`: its first argument is the directory to walk, then come the tests.
- The sign counts: `+` means more than, `-` less than, a number without a sign exactly that number.
- Directories have a name and a date too, and may pass the same test: when files are asked for, add
  `-type f`.
- Quote the pattern of `-name`. Without quotes the shell may replace it first, and `find` then
  answers `paths must precede expression`.
""": """
**Indice 2.**

- Une question, un `find` : son premier argument est le répertoire à parcourir, puis viennent les
  tests.
- Le signe compte : `+` veut dire plus de, `-` moins de, un nombre sans signe exactement ce nombre.
- Les répertoires ont aussi un nom et une date, et peuvent passer le même test : quand on demande
  des fichiers, ajoutez `-type f`.
- Mettez le motif de `-name` entre apostrophes. Sans elles, le shell peut le remplacer avant, et
  `find` répond alors `paths must precede expression`.
""",
    """
**Hint 3.** On `explore`, one command per answer, in the order of the form:

```
find {archive} -type f -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -type f -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""": """
**Indice 3.** Sur `explore`, une commande par réponse, dans l'ordre du formulaire :

```
find {archive} -type f -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -type f -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""",
    """
**Solution.**

```
find {archive} -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""": """
**Solution.** Sur `explore` :

```
find {archive} -size +5M
find {archive} -type f -name '*.conf' | wc -l
find {archive} -type f -mtime -7
find {archive} -user {user}
find {archive} -type f -perm -o=w
file {notes}/*
```
""",
    """
- the only file larger than 5 MiB: @@{{big:/.+}}@@
- how many **files** whose name ends with `.conf` it holds: @@{{confs:[0-9]+}}@@
- the only file modified in the 7 days before the project started: @@{{recent:/.+}}@@
- the only file that belongs to the user `{user}`: @@{{owned:/.+}}@@
- the only file that everybody may write: @@{{writable:/.+}}@@
- among the `.txt` files of `{notes}`, the one that is really a compressed file: @@{{disguised:/.+}}@@
""": """
- le seul fichier de plus de 5 Mio : @@{{big:/.+}}@@
- combien de **fichiers** dont le nom se termine par `.conf` elle contient : @@{{confs:[0-9]+}}@@
- le seul fichier modifié dans les 7 jours qui précèdent le démarrage du projet : @@{{recent:/.+}}@@
- le seul fichier qui appartient à l'utilisateur `{user}` : @@{{owned:/.+}}@@
- le seul fichier que tout le monde peut modifier : @@{{writable:/.+}}@@
- parmi les fichiers `.txt` de `{notes}`, celui qui est en réalité un fichier compressé : @@{{disguised:/.+}}@@
""",
    """
**Hint 1.**

- The files: when the tests are right, `find` prints a single line, the absolute path to copy.
  Several lines mean that a test is missing (`-type f`) or that its sign is wrong.
- The number: add `| wc -l` to the command instead of counting by hand.
- The compressed file: `file` prints one line per name; look for the one that does not say `text`,
  and write its full path.
""": """
**Indice 1.**

- Les fichiers : quand les tests sont justes, `find` affiche une seule ligne, le chemin absolu à
  copier. Plusieurs lignes veulent dire qu'il manque un test (`-type f`) ou que son signe est faux.
- Le nombre : ajoutez `| wc -l` à la commande au lieu de compter à la main.
- Le fichier compressé : `file` affiche une ligne par nom ; cherchez celle qui ne dit pas `text`, et
  écrivez le chemin complet du fichier.
""",
    """
**Answers.** `{big}`; {confs}; `{recent}`; `{owned}`; `{writable}`; `{disguised}`.
""": """
**Réponses.** `{big}` ; {confs} ; `{recent}` ; `{owned}` ; `{writable}` ; `{disguised}`.
""",
    "by size": "par taille",
    "by name, counted": "par nom, compté",
    "by date": "par date",
    "by owner": "par propriétaire",
    "by permissions": "par permissions",
    "by content type": "par type de contenu",
    "Part 3 - Searching inside files, pipelines": "Partie 3 - Chercher dans les fichiers, tubes",
    """
Sections @@ref:grep@@ and @@ref:pipes@@. On `explore`:

- `{access}` is the access log of a web server: one line per request, the client address first, the
  status code after the request (`"GET /index.html HTTP/1.1" 200 ...`);
- `{auth}` holds the ssh logins (`Accepted password for ...`, `Failed password for ...`; a login name
  that does not exist on the machine is written `Failed password for invalid user ...`);
- `{app}` is the log of an application, one level per line (`[INFO]`, `[ERROR]`...);
- somewhere below `{archive}` one file mentions the code `{word}`.

Build each answer with a command or a pipeline (try it step by step).
""": """
Sections @@ref:grep@@ et @@ref:pipes@@. Sur `explore` :

- `{access}` est le journal d'accès d'un serveur web : une ligne par requête, l'adresse du client d'abord, le
  code d'état après la requête (`"GET /index.html HTTP/1.1" 200 ...`) ;
- `{auth}` contient les connexions ssh (`Accepted password for ...`, `Failed password for ...` ; un
  identifiant qui n'existe pas sur la machine est écrit `Failed password for invalid user ...`) ;
- `{app}` est le journal d'une application, un niveau par ligne (`[INFO]`, `[ERROR]`...) ;
- quelque part sous `{archive}`, un fichier mentionne le code `{word}`.

Construisez chaque réponse avec une commande ou un tube (essayez-le étape par étape).
""",
    """
**Hint 1.** The options of `grep` that count and that search a whole tree are in section
@@ref:grep@@, with the characters that have a special meaning in a pattern. The pipeline that gives
the most frequent values is at the end of section @@ref:pipes@@.
""": """
**Indice 1.** Les options de `grep` qui comptent et qui cherchent dans toute une arborescence sont
dans la section @@ref:grep@@, avec les caractères qui ont un sens particulier dans un motif. Le tube
qui donne les valeurs les plus fréquentes est à la fin de la section @@ref:pipes@@.
""",
    """
**Hint 2.**

- `Permission denied`: these logs are not for everybody. Only root may read the three of them.
- `uniq -c` only counts **consecutive** identical lines. Without a `sort` before it, the same
  address comes back on several lines, each with a small count.
- `grep -c 404` counts too many lines: 404 may also be a part of the size that follows (`14041`).
  Search for the status with what surrounds it in the line, the quote and the space before, the
  space after.
- For the failed logins, the account is the word after `for`, except in `for invalid user ...`:
  remove these two words first, or a false account named `invalid` comes out on top.
- In a pattern, `[ERROR]` means one letter among E, R and O: `grep -c '[ERROR]' {app}` counts nearly
  every line. Write a backslash before each bracket.
""": """
**Indice 2.**

- `Permission denied` : ces journaux ne sont pas pour tout le monde. Seul root peut lire les trois.
- `uniq -c` ne compte que les lignes identiques **consécutives**. Sans un `sort` avant lui, la même
  adresse revient sur plusieurs lignes, chacune avec un petit nombre.
- `grep -c 404` compte trop de lignes : 404 peut aussi être un morceau de la taille qui suit
  (`14041`). Cherchez le code avec ce qui l'entoure dans la ligne, le guillemet et l'espace avant,
  l'espace après.
- Pour les connexions échouées, le compte est le mot qui suit `for`, sauf dans
  `for invalid user ...` : retirez d'abord ces deux mots, sinon un faux compte nommé `invalid`
  arrive en tête.
- Dans un motif, `[ERROR]` veut dire une lettre parmi E, R et O : `grep -c '[ERROR]' {app}` compte
  presque toutes les lignes. Mettez une barre oblique inverse devant chaque crochet.
""",
    """
**Hint 3.** On `explore`, in a root shell (`sudo -i`), one command per answer, in the order of the form:

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed 's/invalid user //' | awk '{{print $9}}' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```

In the third one, `sed` removes the two words `invalid user`: the account is then always the 9th
field.
""": """
**Indice 3.** Sur `explore`, dans un shell root (`sudo -i`), une commande par réponse, dans l'ordre du formulaire :

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed 's/invalid user //' | awk '{{print $9}}' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```

Dans la troisième, `sed` retire les deux mots `invalid user` : le compte est alors toujours le 9e
champ.
""",
    """
**Solution.** On `explore`, in a root shell (`sudo -i`), one pipeline per answer:

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed -E 's/.*for (invalid user )?([^ ]+) from.*/\\2/' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```
""": """
**Solution.** Sur `explore`, dans un shell root (`sudo -i`), un tube par réponse :

```
awk '{{print $1}}' {access} | sort | uniq -c | sort -rn | head -n 3
grep -c '" 404 ' {access}
grep 'Failed password' {auth} | sed -E 's/.*for (invalid user )?([^ ]+) from.*/\\2/' | sort | uniq -c | sort -rn | head -n 3
grep -rl {word} {archive}
grep -c '\\[ERROR\\]' {app}
```
""",
    """
- the client address that sent the most requests: @@{{client:[0-9.]+}}@@
- the number of requests answered with the status 404: @@{{notfound:[0-9]+}}@@
- the account with the most failed password attempts: @@{{failed:.+}}@@
- the file that mentions `{word}`: @@{{codefile:/.+}}@@
- the number of `[ERROR]` lines of `{app}`: @@{{errors:[0-9]+}}@@
""": """
- l'adresse du client qui a envoyé le plus de requêtes : @@{{client:[0-9.]+}}@@
- le nombre de requêtes auxquelles le serveur a répondu avec le code 404 : @@{{notfound:[0-9]+}}@@
- le compte qui a le plus de tentatives de mot de passe échouées : @@{{failed:.+}}@@
- le fichier qui mentionne `{word}` : @@{{codefile:/.+}}@@
- le nombre de lignes `[ERROR]` de `{app}` : @@{{errors:[0-9]+}}@@
""",
    """
**Hint 1.**

- The address and the account: the first line of the sorted pipeline, its second column (the first
  one is the count).
- The two numbers: what `grep -c` prints.
- The file: what `grep -rl` prints, an absolute path if you gave it an absolute directory.
""": """
**Indice 1.**

- L'adresse et le compte : la première ligne du tube trié, sa deuxième colonne (la première est le
  nombre).
- Les deux nombres : ce qu'affiche `grep -c`.
- Le fichier : ce qu'affiche `grep -rl`, un chemin absolu si vous lui avez donné un répertoire
  absolu.
""",
    """
**Answers.** `{client}`; {notfound}; `{failed}`; `{codefile}`; {errors}.
""": """
**Réponses.** `{client}` ; {notfound} ; `{failed}` ; `{codefile}` ; {errors}.
""",
    "the busiest client": "le client le plus actif",
    "404 responses counted": "les réponses 404 comptées",
    "the most attacked account": "le compte le plus attaqué",
    "a word found in a tree": "un mot trouvé dans une arborescence",
    "error lines counted": "les lignes d'erreur comptées",
    "Part 4 - Disk usage and system information": "Partie 4 - Occupation du disque et informations système",
    """
Section @@ref:system@@. On `explore`:

- `{inventory}` has five sub-directories: which one takes the most space on the disk?
- what is the code name of the Debian release of the machine?
- what is the UID of the user `{uid_user}`, and the login shell of `{shell_user}`?

Answer below.
""": """
Section @@ref:system@@. Sur `explore` :

- `{inventory}` a cinq sous-répertoires : lequel prend le plus de place sur le disque ?
- quel est le nom de code de la version de Debian de la machine ?
- quel est l'UID de l'utilisateur `{uid_user}`, et le shell de connexion de `{shell_user}` ?

Répondez ci-dessous.
""",
    """
**Hint 1.** The table of section @@ref:system@@ has a command for each of these questions.
""": """
**Indice 1.** Le tableau de la section @@ref:system@@ a une commande pour chacune de ces questions.
""",
    """
**Hint 2.**

- `ls -l` does not tell what a directory holds: it shows the size of the directory itself. One big
  file may also weigh less than many small ones. `du -s` adds up everything below the directory.
- With `du -h`, look at the unit before the number: `1.1M` is more than `900K`.
- `getent passwd` prints one line of seven fields separated by `:`.
""": """
**Indice 2.**

- `ls -l` ne dit pas ce que contient un répertoire : il montre la taille du répertoire lui-même. Un
  gros fichier peut aussi peser moins que beaucoup de petits. `du -s` additionne tout ce qui est
  sous le répertoire.
- Avec `du -h`, regardez l'unité avant le nombre : `1.1M` est plus que `900K`.
- `getent passwd` affiche une ligne de sept champs séparés par `:`.
""",
    """
**Hint 3.** On `explore`:

```
du -sh {inventory}/*
cat /etc/os-release
id {uid_user}
getent passwd {shell_user}
```
""": """
**Indice 3.** Sur `explore` :

```
du -sh {inventory}/*
cat /etc/os-release
id {uid_user}
getent passwd {shell_user}
```
""",
    """
**Solution.** `du -sh {inventory}/*` (not `ls -l`: the directory with the biggest single file is not
the one that takes the most space); `grep CODENAME /etc/os-release`; `id {uid_user}`;
`getent passwd {shell_user}` (the last field).
""": """
**Solution.** `du -sh {inventory}/*` (pas `ls -l` : le répertoire qui a le plus gros fichier n'est pas
celui qui prend le plus de place) ; `grep CODENAME /etc/os-release` ; `id {uid_user}` ;
`getent passwd {shell_user}` (le dernier champ).
""",
    """
- the sub-directory of `{inventory}` that takes the most space (its name): @@{{largest:.+}}@@
- the code name of the release: @@{{codename:.+}}@@
- the UID of `{uid_user}`: @@{{uid:[0-9]+}}@@
- the login shell of `{shell_user}` (a path): @@{{shell:/.+}}@@
""": """
- le sous-répertoire de `{inventory}` qui prend le plus de place (son nom) : @@{{largest:.+}}@@
- le nom de code de la version : @@{{codename:.+}}@@
- l'UID de `{uid_user}` : @@{{uid:[0-9]+}}@@
- le shell de connexion de `{shell_user}` (un chemin) : @@{{shell:/.+}}@@
""",
    """
**Hint 1.**

- The sub-directory: the name at the end of the line of `du -sh` with the largest size.
- The code name: the value of the line `VERSION_CODENAME` of `/etc/os-release`.
- The UID: the number after `uid=` in the output of `id`.
- The login shell: the last field of the line of `getent passwd`.
""": """
**Indice 1.**

- Le sous-répertoire : le nom à la fin de la ligne de `du -sh` qui a la plus grande taille.
- Le nom de code : la valeur de la ligne `VERSION_CODENAME` de `/etc/os-release`.
- L'UID : le nombre qui suit `uid=` dans la sortie de `id`.
- Le shell de connexion : le dernier champ de la ligne de `getent passwd`.
""",
    """
**Answers.** `{largest}`; `{codename}`; {uid}; `{shell}`.
""": """
**Réponses.** `{largest}` ; `{codename}` ; {uid} ; `{shell}`.
""",
    "the largest directory": "le plus gros répertoire",
    "the release": "la version du système",
    "a user's UID": "l'UID d'un utilisateur",
    "a user's login shell": "le shell de connexion d'un utilisateur",
    "Part 5 - Handling files": "Partie 5 - Manipuler des fichiers",
    "Building, copying, moving, linking, removing": "Créer, copier, déplacer, lier, supprimer",
    """
Section @@ref:handle@@. On `workbench`, in `{work}` (the files to use are in `{inbox}`):

1. create the directories `{site}/css`, `{site}/js` and `{site}/img` (one command is enough);
2. copy `{inbox}/logo.png` into `{site}/img/` **keeping its modification date** (the original stays
   in the inbox);
3. move `{inbox}/{draft}` to `{site}/index.html`;
4. create a symbolic link `{link}` that points to the directory `{site}`;
5. create `{hardlink}`, a **hard** link to `{inbox}/notes.txt`;
6. remove every file of `{inbox}` whose name **ends** with `.tmp`, and only those.

Check each step with `ls -l`, `ls -li` (inode numbers) and `ls -la --time-style=long-iso`.
""": """
Section @@ref:handle@@. Sur `workbench`, dans `{work}` (les fichiers à utiliser sont dans `{inbox}`) :

1. créez les répertoires `{site}/css`, `{site}/js` et `{site}/img` (une seule commande suffit) ;
2. copiez `{inbox}/logo.png` dans `{site}/img/` **en gardant sa date de modification** (l'original reste
   dans l'inbox) ;
3. déplacez `{inbox}/{draft}` vers `{site}/index.html` ;
4. créez un lien symbolique `{link}` qui pointe vers le répertoire `{site}` ;
5. créez `{hardlink}`, un lien **physique** vers `{inbox}/notes.txt` ;
6. supprimez tous les fichiers de `{inbox}` dont le nom se **termine** par `.tmp`, et seulement ceux-là.

Vérifiez chaque étape avec `ls -l`, `ls -li` (numéros d'inode) et `ls -la --time-style=long-iso`.
""",
    """
**Hint 1.** The commands and their options are in the table of section @@ref:handle@@, the two
kinds of links below it; creating several directories with one pair of braces is at the end of
section @@ref:shell@@.
""": """
**Indice 1.** Les commandes et leurs options sont dans le tableau de la section @@ref:handle@@, les
deux sortes de liens juste après ; la création de plusieurs répertoires avec une paire d'accolades
est à la fin de la section @@ref:shell@@.
""",
    """
**Hint 2.**

- `cp` alone gives the copy the date of now. If you forgot the option, run the command again with
  it.
- `readlink -f {link}` must print the full path of the directory of the site. Do not run `ln -s` a
  second time when the link exists: it follows the link and creates another link **inside** the
  directory. Remove the first one before (`rm {link}`, without a final `/`).
- `ls -li {inbox}/notes.txt {hardlink}` must show the same inode number twice, and `2` as the number
  of links. A copy or a symbolic link has another inode number.
- `ls {inbox}/*.tmp` before `rm`: `*.tmp*` or `*tmp*` would also match files that must stay.
""": """
**Indice 2.**

- `cp` seul donne à la copie la date du moment. Si vous avez oublié l'option, relancez la commande
  avec elle.
- `readlink -f {link}` doit afficher le chemin complet du répertoire du site. Ne lancez pas `ln -s`
  une deuxième fois quand le lien existe : il suit le lien et crée un autre lien **dans** le
  répertoire. Supprimez d'abord le premier (`rm {link}`, sans `/` final).
- `ls -li {inbox}/notes.txt {hardlink}` doit montrer deux fois le même numéro d'inode, et `2` comme
  nombre de liens. Une copie ou un lien symbolique a un autre numéro d'inode.
- `ls {inbox}/*.tmp` avant `rm` : `*.tmp*` ou `*tmp*` correspondraient aussi à des fichiers qui
  doivent rester.
""",
    """
**Hint 3.** On `workbench`:

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current
ln inbox/notes.txt notes-link.txt
rm inbox/*.tmp
```
""": """
**Indice 3.** Sur `workbench` :

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current
ln inbox/notes.txt notes-link.txt
rm inbox/*.tmp
```
""",
    """
**Solution.**

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current            # or: ln -s {site} {link}
ln inbox/notes.txt notes-link.txt
ls inbox/*.tmp && rm inbox/*.tmp
```

`photo.tmp.jpg` and `notes.tmp.txt` do not end with `.tmp`: they stay.
""": """
**Solution.**

```
cd {work}
mkdir -p site/{{css,js,img}}
cp -p inbox/logo.png site/img/
mv inbox/{draft} site/index.html
ln -s site current            # ou : ln -s {site} {link}
ln inbox/notes.txt notes-link.txt
ls inbox/*.tmp && rm inbox/*.tmp
```

`photo.tmp.jpg` et `notes.tmp.txt` ne se terminent pas par `.tmp` : ils restent.
""",
    "the three directories of the site": "les trois répertoires du site",
    "the logo copied with its date, the original kept": "le logo copié avec sa date, l'original gardé",
    "the draft moved and renamed": "le brouillon déplacé et renommé",
    "the symbolic link to the site": "le lien symbolique vers le site",
    "the hard link to the notes": "le lien physique vers les notes",
    "the .tmp files removed, the others kept": "les fichiers .tmp supprimés, les autres gardés",
    "Part 6 - Redirections and a first script": "Partie 6 - Redirections et un premier script",
    "Redirections and a first script": "Redirections et un premier script",
    """
Sections @@ref:pipes@@ and @@ref:script@@. On `workbench`:

1. write into `{lists}/words-sorted.txt` the lines of `{lists}/words.txt` sorted, each one once;
2. run `find {data} {nowhere} -name '*.csv'`: `{nowhere}` does not exist. Keep its normal output in
   `{lists}/found.txt` and its error messages in `{lists}/errors.txt`, each in its own file;
3. write the script `{script}`: given **one directory**, it prints the number of **regular files** in
   it and in all its sub-directories, hidden files included (directories and symbolic links are not
   counted), nothing else. Example: `count-files /etc/apt` prints a number. It must run by its name
   alone: `count-files /some/dir`.

Each evaluation runs your script on two directories of its own.
""": """
Sections @@ref:pipes@@ et @@ref:script@@. Sur `workbench` :

1. écrivez dans `{lists}/words-sorted.txt` les lignes de `{lists}/words.txt` triées, chacune une seule fois ;
2. lancez `find {data} {nowhere} -name '*.csv'` : `{nowhere}` n'existe pas. Gardez sa sortie normale dans
   `{lists}/found.txt` et ses messages d'erreur dans `{lists}/errors.txt`, chacun dans son propre fichier ;
3. écrivez le script `{script}` : avec **un répertoire** en argument, il affiche le nombre de **fichiers
   ordinaires** qu'il contient, dans tous ses sous-répertoires aussi, fichiers cachés compris (les
   répertoires et les liens symboliques ne comptent pas), et rien d'autre. Exemple : `count-files /etc/apt`
   affiche un nombre. Il doit se lancer par son seul nom : `count-files /un/rep`.

Chaque évaluation lance votre script sur deux répertoires qu'elle crée.
""",
    """
**Hint 1.** The redirections of the output and of the errors, and the options of `sort`, are in
the two tables of section @@ref:pipes@@; the shebang, `$1` and `chmod +x` in section @@ref:script@@;
the test on the type of a file in section @@ref:find@@.
""": """
**Indice 1.** Les redirections de la sortie et des erreurs, et les options de `sort`, sont dans les
deux tableaux de la section @@ref:pipes@@ ; le shebang, `$1` et `chmod +x` dans la section
@@ref:script@@ ; le test sur le type d'un fichier dans la section @@ref:find@@.
""",
    """
**Hint 2.**

- `>` alone only takes the normal output: the message `No such file or directory` still shows on the
  screen. When both redirections are right the command prints nothing, and that message is in
  `{lists}/errors.txt`.
- `ls` cannot count here: it does not go down the sub-directories, and it counts the directories
  too. Write the `find` command in the terminal for `/etc/apt` first, then put it in the script with
  `"$1"` in the place of the directory.
- `Permission denied` when you run the script by its name: it is not executable.
- Test it on a directory of your own that holds a hidden file, a sub-directory with a file in it and
  a symbolic link: the answer must be 2.
""": """
**Indice 2.**

- `>` seul ne prend que la sortie normale : le message `No such file or directory` s'affiche encore
  à l'écran. Quand les deux redirections sont justes, la commande n'affiche rien, et ce message est
  dans `{lists}/errors.txt`.
- `ls` ne peut pas compter ici : il ne descend pas dans les sous-répertoires, et il compte aussi les
  répertoires. Écrivez d'abord la commande `find` dans le terminal pour `/etc/apt`, puis mettez-la
  dans le script avec `"$1"` à la place du répertoire.
- `Permission denied` quand vous lancez le script par son nom : il n'est pas exécutable.
- Essayez-le sur un répertoire à vous qui contient un fichier caché, un sous-répertoire avec un
  fichier dedans et un lien symbolique : la réponse doit être 2.
""",
    """
**Hint 3.** On `workbench`:

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

In a root shell (`sudo -i`), in the file `{script}` (`nano {script}`):

```
{solution}```

then `chmod +x {script}`.
""": """
**Indice 3.** Sur `workbench` :

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

Dans un shell root (`sudo -i`), dans le fichier `{script}` (`nano {script}`) :

```
{solution}```

puis `chmod +x {script}`.
""",
    """
**Solution.**

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

In a root shell (`sudo -i`), `{script}` (then `chmod +x {script}`):

```
{solution}```
""": """
**Solution.**

```
sort -u {lists}/words.txt > {lists}/words-sorted.txt
find {data} {nowhere} -name '*.csv' > {lists}/found.txt 2> {lists}/errors.txt
```

Dans un shell root (`sudo -i`), `{script}` (puis `chmod +x {script}`) :

```
{solution}```
""",
    "the words sorted, without duplicates": "les mots triés, sans doublons",
    "the normal output in its file, without the errors": "la sortie normale dans son fichier, sans les erreurs",
    "the error messages in their file": "les messages d'erreur dans leur fichier",
    "the script is executable and starts with a shebang": "le script est exécutable et commence par un shebang",
    "the script counts the files of two directories": "le script compte les fichiers de deux répertoires",
    "Bonus": "Bonus",
    "Bonus: a careful script, old logs compressed": "Bonus : un script prudent, les anciens journaux compressés",
    """
1. Run without argument (or with something that is not a directory), `count-files` must print **nothing**
   on its standard output, a **usage message** on its error output, and end with a **non-zero** exit
   status.
2. On `workbench`, `{oldlogs}` holds logs of various ages: compress with `gzip`, in **one** `find`
   command, every `.log` file modified more than {days} days ago; the recent ones stay as they are.
""": """
1. Lancé sans argument (ou avec quelque chose qui n'est pas un répertoire), `count-files` ne doit **rien**
   afficher sur sa sortie standard, afficher un **message d'usage** sur sa sortie d'erreur, et se terminer
   avec un code de retour **non nul**.
2. Sur `workbench`, `{oldlogs}` contient des journaux de différents âges : compressez avec `gzip`, en **une
   seule** commande `find`, tous les fichiers `.log` modifiés il y a plus de {days} jours ; les récents
   restent tels quels.
""",
    """
**Hint 1.** The number of arguments, the test of a directory, the message on the error output and
the exit status are in section @@ref:script@@; the test on the date and the action on each result
(`-exec`) in section @@ref:find@@.
""": """
**Indice 1.** Le nombre d'arguments, le test d'un répertoire, le message sur la sortie d'erreur et
le code de retour sont dans la section @@ref:script@@ ; le test sur la date et l'action sur chaque
résultat (`-exec`) dans la section @@ref:find@@.
""",
    """
**Hint 2.**

- The check goes **before** the `find` of the script, and it must end the script: without `exit`,
  the `find` below still prints a number.
- Two different cases: no argument at all, and an argument that is a file. Try
  `count-files > /tmp/out` and `count-files /etc/passwd > /tmp/out`: the message must still show on
  the screen, `/tmp/out` must be empty, and `echo $?` typed just after must not print 0.
- Run the `find` command without `-exec` first: the list must hold only the old logs.
- `-exec` ends with `{}` and `\\;`: the message `find: missing argument to` means that `\\;` is
  missing.
- `gzip` replaces `x.log` by `x.log.gz`; if you compressed a recent log by mistake,
  `gunzip x.log.gz` gives it back.
""": """
**Indice 2.**

- La vérification se place **avant** le `find` du script, et doit terminer le script : sans `exit`,
  le `find` qui suit affiche quand même un nombre.
- Deux cas différents : aucun argument, et un argument qui est un fichier. Essayez
  `count-files > /tmp/out` et `count-files /etc/passwd > /tmp/out` : le message doit encore
  s'afficher à l'écran, `/tmp/out` doit être vide, et `echo $?` tapé juste après ne doit pas
  afficher 0.
- Lancez d'abord la commande `find` sans `-exec` : la liste ne doit contenir que les anciens
  journaux.
- `-exec` se termine par `{}` et `\\;` : le message `find: missing argument to` veut dire que `\\;`
  manque.
- `gzip` remplace `x.log` par `x.log.gz` ; si vous avez compressé un journal récent par erreur,
  `gunzip x.log.gz` le rétablit.
""",
    """
**Hint 3.** On `workbench`, in a root shell (`sudo -i`), the whole file `{script}`:

```
{solution}```

Then:

```
chmod +x {script}
find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;
```
""": """
**Indice 3.** Sur `workbench`, dans un shell root (`sudo -i`), le fichier `{script}` entier :

```
{solution}```

Puis :

```
chmod +x {script}
find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;
```
""",
    """
**Solution.** The script of part 6 gets a test of its argument before `find` (`{script}`, written
in a root shell, still executable):

```
{solution}```

Then `find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;` (check first with
`find {oldlogs} -type f -name '*.log' -mtime +{days}`).
""": """
**Solution.** Le script de la partie 6 reçoit un test de son argument avant `find` (`{script}`, écrit
dans un shell root, toujours exécutable) :

```
{solution}```

Ensuite `find {oldlogs} -type f -name '*.log' -mtime +{days} -exec gzip {{}} \\;` (vérifiez d'abord avec
`find {oldlogs} -type f -name '*.log' -mtime +{days}`).
""",
    "the script refuses a missing argument or a file properly": "le script refuse proprement un argument manquant ou un fichier",
    "the old logs compressed, the recent ones untouched": "les anciens journaux compressés, les récents intacts",
}}
