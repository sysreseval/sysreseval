"""sed 3: hold space, multi-line and scripts.

The last of three labs on sed (``sed1.py``: addresses and commands; ``sed2.py``: substitutions and in-place
editing). The students write sed scripts on three machines on the Debian 13 base image (GNU sed 4.9), each
machine holding the data of one part where it would live on a real server:

- ``logs`` (part 1, the hold space: ``h H g G x``): ``/var/log/deploy.log``, ``/var/log/kern.log``,
  ``/etc/app/app.ini`` and ``/var/log/auth.log``: ``tac.sed``, ``before.sed``, ``prefix.sed``, ``last.sed``;
- ``build`` (part 2, the multi-line pattern space and loops: ``N P D``, ``:label``, ``b``, ``t``):
  ``/srv/build/Dockerfile``, ``/srv/build/README.txt``, ``/srv/build/people.ldif`` and ``/srv/build/stats.txt``:
  ``join.sed``, ``squeeze.sed``, ``unfold.sed``, ``thousands.sed``;
- ``ops`` (part 3, sed in scripts: a shell script that writes a sed script, ``w``; and the bonus, sliding
  windows): ``/srv/deploy/vars.env`` and ``/srv/deploy/site.conf.tmpl``, ``/var/log/app/app.log``,
  ``/srv/deploy/inventory.txt`` and ``/srv/deploy/NOTES.txt``: ``/usr/local/bin/render``, ``split.sed``; bonus
  ``uniq.sed``, ``paragraphs.sed``.

The scripts go in ``/home/admin/sed`` of their machine (``render`` in ``/usr/local/bin``). ``sed-check``
(``/usr/local/bin``, written by ``initial``) runs them on the data of the machine (``timeout 5`` each) and
compares their output with the expected one, written in ``/home/admin/sed/expected``. The data of the machines hold
the edge cases of the hidden inputs, so that ``sed-check`` shows the classic mistakes: ``tac`` and ``last`` are
checked on two files each (``deploy.log`` and the one-line ``deploy.log.1``; ``auth.log`` and ``auth.log.1``,
whose last line is the last login), the other samples hold every edge of both hidden inputs in one file.

Grading: the data of the machines are never graded. At each evaluation one test per machine writes **hidden
inputs** of the same formats (two per script, drawn from ``Data.seed``, with the edge cases each question
names) into a temporary directory (``lib/program_check.py``), runs every script on both with the command line
of its question and a timeout, and compares the output, exactly, with a Python reference of the lab.
``render`` runs as ``sh /usr/local/bin/render VARS TEMPLATE`` on two pairs of files, then by its name on the
first pair (shebang and execute bit: its own element); ``split.sed`` runs in the work directory and the two
files it writes are printed. A script gets its points when both outputs are right, half when one is. Values
drawn per instance: the word of ``before.sed``, the user of ``last.sed``, the word of ``paragraphs.sed``.

Points: part 1 = 10, part 2 = 10, part 3 = 8, bonus 4 (28 + 4). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference scripts, shown to the instructor at the end of each question.
"""

import random
import re
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from ipaddress import IPv4Network
from itertools import groupby
from typing import Callable, Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import DEFAULT_TIMEOUT, CheckEntry, ProgramCase, cases_passed, check_cmd, check_script, parse_runs
from sysadmin import LOGIN_SHELL, lock_root_password

default_language = "en"
tr = make_tr(default_language)

title = tr("sed 3: hold space, multi-line and scripts", fr="sed 3 : espace de réserve, plusieurs lignes et scripts")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("logs", "build", "ops")
SED_DIR = "/home/admin/sed"
OLD_SED_DIR = "/root/sed"  # where the students of the projects started before 2026-12-28 write, as root
EXPECTED_DIR = f"{SED_DIR}/expected"
OWNER = "admin:admin"
CHECK = "/usr/local/bin/sed-check"
RENDER = "/usr/local/bin/render"
HOSTS = "/etc/hosts"
DEPLOY_LOG = "/var/log/deploy.log"
DEPLOY_LOG_OLD = "/var/log/deploy.log.1"  # a second sample for sed-check: one line
KERN_LOG = "/var/log/kern.log"
APP_INI = "/etc/app/app.ini"
AUTH_LOG = "/var/log/auth.log"
AUTH_LOG_OLD = "/var/log/auth.log.1"      # a second sample for sed-check: the last login on the last line
DOCKERFILE = "/srv/build/Dockerfile"
README = "/srv/build/README.txt"
LDIF = "/srv/build/people.ldif"
STATS = "/srv/build/stats.txt"
VARS = "/srv/deploy/vars.env"
TEMPLATE = "/srv/deploy/site.conf.tmpl"
APP_LOG = "/var/log/app/app.log"
INVENTORY = "/srv/deploy/inventory.txt"
NOTES = "/srv/deploy/NOTES.txt"
CHECK_TIMEOUT = 120  # one test per machine: every script twice, 5 s at most each

WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble",
         "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit", "thistle", "tundra",
         "walnut", "willow", "yarrow", "zephyr")
NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "wendy", "yann")
# part 1: the word of before.sed (never in the other lines of the kernel log)
WATCH_WORDS = ("segfault", "oom-kill", "hung_task", "throttled", "link is down")
# the months of a log: English whatever the locale of the process is (%b follows LC_TIME)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _stamp(t: datetime) -> str:
    """The date of a line of syslog: Jan 05 14:03:27."""
    return f"{MONTHS[t.month - 1]} {t:%d %H:%M:%S}"


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _lines(text: str) -> List[str]:
    return text.splitlines()


def _join(lines: List[str]) -> str:
    return "".join(line + "\n" for line in lines)


# ---------------------------------------------------------------------------
# part 1: the log server
# ---------------------------------------------------------------------------

SERVICES = ("web", "api", "worker", "cache", "auth", "search")


def deploy_text(rnd, days: int) -> str:
    """The deployments, oldest first, one block per day separated by an empty line (a single line when *days*
    is 0)."""
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 300), hours=9)
    version = [1, rnd.randint(0, 9), 0]
    if days == 0:
        return f"{t:%Y-%m-%d %H:%M} deployed {rnd.choice(SERVICES)} v{rnd.randint(1, 4)}.{rnd.randint(0, 9)}.0\n"
    lines = []
    for day in range(days):
        if day:
            lines.append("")
            t += timedelta(days=rnd.randint(1, 3))
        for _ in range(rnd.randint(2, 3)):
            t += timedelta(minutes=rnd.randint(5, 90))
            version[2] += 1
            lines.append(f"{t:%Y-%m-%d %H:%M} deployed {rnd.choice(SERVICES)} v{version[0]}.{version[1]}.{version[2]}"
                         f" by {rnd.choice(NAMES)}")
    return _join(lines)


def hidden_deploy(d, i: int) -> str:
    """Deployments 1: several days (empty lines between them); 2: a file of one line."""
    return deploy_text(_rnd(d, f"hidden:deploy:{i}"), 3 if i == 1 else 0)


def ref_tac(text: str, d=None) -> str:
    return _join(list(reversed(_lines(text))))


KERN_MESSAGES = ("usb 1-2: new high-speed USB device number {n}", "EXT4-fs (sda{n}): mounted filesystem",
                 "eth0: renamed from veth{n}", "audit: type=1400 apparmor=\"STATUS\" profile=\"{w}\"",
                 "nf_conntrack: table full, dropping packet", "TCP: request_sock_TCP: possible SYN flooding",
                 "systemd-journald[{n}]: Received client request to flush runtime journal",
                 "{w}[{n}]: general protection fault ip:7f{n}")


def kern_text(rnd, word: str, count: int, first: bool, last: bool) -> str:
    """A kernel log: lines holding *word* (on line 1 when *first*, on the last line when *last*), two of them
    in a row, the others apart."""
    def normal() -> str:
        return rnd.choice(KERN_MESSAGES).replace("{n}", str(rnd.randint(2, 9999))).replace("{w}", rnd.choice(WORDS))

    def watched() -> str:
        return rnd.choice((f"{rnd.choice(WORDS)}[{rnd.randint(100, 9999)}]: {word} in process",
                           f"watchdog: {word} reported on cpu{rnd.randint(0, 15)}"))

    messages = [normal() for _ in range(count)]
    pair = rnd.randint(2, count - 3)
    messages[pair:pair] = [watched(), watched()]
    messages.insert(rnd.randint(pair + 4, len(messages) - 1), watched())
    if first:
        messages.insert(0, watched())
    if last:
        messages.append(watched())
    host = f"{rnd.choice(WORDS)}01"
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 300))
    lines = []
    for message in messages:
        t += timedelta(seconds=rnd.randint(1, 600))
        lines.append(f"{_stamp(t)} {host} kernel: [{rnd.randint(10, 99999)}.{rnd.randint(0, 999999):06d}] {message}")
    return _join(lines)


def hidden_kern(d, i: int) -> str:
    """Kernel log 1: the word on line 1; 2: the word on the last line. Both: two lines in a row."""
    return kern_text(_rnd(d, f"hidden:kern:{i}"), d.word, 8 if i == 1 else 10, first=(i == 1), last=(i == 2))


def ref_before(text: str, d) -> str:
    lines, out = _lines(text), []
    for k, line in enumerate(lines):
        if d.word in line:
            if k:
                out.append(lines[k - 1])
            out.append(line)
    return _join(out)


INI_KEYS = ("host", "port", "user", "timeout", "pool_size", "log_file", "cache", "workers", "url", "retries")


def ini_text(rnd, before: bool, empty_section: bool) -> str:
    """An INI file: settings before the first section when *before*, comments (one per section, both kinds
    ; and # in every file) and empty lines, a value holding = and ], a section whose name holds a dot, an
    empty section when *empty_section*."""
    kinds = rnd.sample(("; ", "# "), 2)  # the comment of the first section drawn, then the two kinds in turn
    lines = []
    if before:
        lines += [f"{key}={rnd.randint(1, 99)}" for key in rnd.sample(INI_KEYS, 2)] + [""]
    names = rnd.sample(("database", "cache", "mail", "api", "auth", "storage"), 3)
    names.insert(rnd.randint(1, 3), f"web.{rnd.choice(('front', 'back', 'admin'))}")
    for n, name in enumerate(names):
        lines.append(f"[{name}]")
        if empty_section and n == 1:
            lines.append("")
            continue
        keys = rnd.sample(INI_KEYS, rnd.randint(2, 4))
        for key in keys:
            lines.append(f"{key}={rnd.choice(WORDS)}{rnd.randint(1, 9)}")
        if n == 0:
            lines.append(f"url=https://{rnd.choice(WORDS)}.example.net/?a=1&b=[2]")
        lines.insert(len(lines) - rnd.randint(0, 1), kinds[n % 2] + f"{rnd.choice(WORDS)} settings")
        lines.append("")
    return _join(lines[:-1])


def hidden_ini(d, i: int) -> str:
    """INI 1: settings before the first section; 2: none, an empty section."""
    return ini_text(_rnd(d, f"hidden:ini:{i}"), before=(i == 1), empty_section=(i == 2))


def ref_prefix(text: str, d=None) -> str:
    out, section = [], ""
    for line in _lines(text):
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1] + "."
            continue
        out.append(section + line)
    return _join(out)


def auth_text(rnd, user: str, last: bool) -> str:
    """An auth log of sshd: logins of the user, of other users, of a user whose name starts with the user's,
    and failed logins of the user; when *last*, the last line is an accepted login of the user, else other
    lines follow it."""
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 300))
    others = [n for n in NAMES if n != user]

    def line(text: str) -> str:
        nonlocal t
        t += timedelta(seconds=rnd.randint(10, 3000))
        return f"{_stamp(t)} {rnd.choice(WORDS)} sshd[{rnd.randint(1000, 99999)}]: {text}"

    def accepted(who: str) -> str:
        return (f"Accepted {rnd.choice(('publickey', 'password'))} for {who} from 198.51.100.{rnd.randint(2, 254)} "
                f"port {rnd.randint(1024, 65000)} ssh2")

    lines = [line(accepted(rnd.choice(others))) for _ in range(3)]
    lines += [line(accepted(user)), line(f"pam_unix(sshd:session): session opened for user {user}(uid=1001)")]
    lines += [line(accepted(rnd.choice(others))), line(accepted(user))]
    if last:
        lines += [line(f"Failed password for {user} from 203.0.113.{rnd.randint(2, 254)} port 22 ssh2"),
                  line(accepted(f"{user}{rnd.randint(2, 9)}")), line(accepted(user))]
    else:
        lines += [line(f"Failed password for {user} from 203.0.113.{rnd.randint(2, 254)} port 22 ssh2"),
                  line(accepted(f"{user}{rnd.randint(2, 9)}")), line(accepted(rnd.choice(others))),
                  line(f"Disconnected from user {user} 198.51.100.{rnd.randint(2, 254)} port 22")]
    return _join(lines)


def hidden_auth(d, i: int) -> str:
    return auth_text(_rnd(d, f"hidden:auth:{i}"), d.user, last=(i == 2))


def ref_last(text: str, d) -> str:
    pattern = re.compile(r"Accepted .* for " + re.escape(d.user) + " from ")
    found = [line for line in _lines(text) if pattern.search(line)]
    return found[-1] + "\n" if found else ""


# ---------------------------------------------------------------------------
# part 2: the build server
# ---------------------------------------------------------------------------

PACKAGES = ("curl", "git", "jq", "make", "gcc", "python3", "rsync", "unzip", "ca-certificates", "less")


def dockerfile_text(rnd, backslash_at_end: bool) -> str:
    """A Dockerfile: RUN commands continued on two to four lines (indented by spaces or tabs), a backslash
    inside a line (not at its end), and, when *backslash_at_end*, a last line that ends with a backslash."""
    packages = rnd.sample(PACKAGES, 6)
    lines = ["FROM debian:13", f"LABEL maintainer=\"{rnd.choice(NAMES)}@example.net\"",
             "RUN apt-get update && \\", f"    apt-get install -y {packages[0]} {packages[1]} \\",
             f"\t{packages[2]} {packages[3]} \\", f"      {packages[4]} && \\", "    rm -rf /var/lib/apt/lists/*",
             f"RUN printf 'a\\tb\\n' > /etc/{rnd.choice(WORDS)}.conf",
             f"ENV PATH=/opt/{rnd.choice(WORDS)}/bin:$PATH", "RUN useradd -m app && \\", "  mkdir -p /srv/app",
             "WORKDIR /srv/app"]
    if backslash_at_end:
        lines.append(f"CMD [\"/srv/app/{rnd.choice(WORDS)}\"] \\")
    else:
        lines.append(f"CMD [\"/srv/app/{rnd.choice(WORDS)}\"]")
    return _join(lines)


def hidden_dockerfile(d, i: int) -> str:
    return dockerfile_text(_rnd(d, f"hidden:dockerfile:{i}"), backslash_at_end=(i == 2))


def ref_join(text: str, d=None) -> str:
    lines, out, k = _lines(text), [], 0
    while k < len(lines):
        buffer = lines[k]
        k += 1
        while buffer.endswith("\\") and k < len(lines):
            buffer = buffer[:-1] + " " + lines[k].lstrip(" \t")
            k += 1
        out.append(buffer)
    return _join(out)


def readme_text(rnd, leading: bool, trailing: bool) -> str:
    """A text whose paragraphs are separated by runs of one to three empty lines, with a line of blanks (which
    is no empty line); empty lines first when *leading*, last when *trailing*."""
    lines = [""] * 2 if leading else []
    for n in range(rnd.randint(4, 6)):
        lines += [" ".join(rnd.choice(WORDS) for _ in range(rnd.randint(3, 8))) for _ in range(rnd.randint(1, 3))]
        lines += [""] * (n % 3 + 1)
        if n == 1:
            lines += ["   ", ""]
    if trailing:
        lines += ["", ""]
    else:
        while lines[-1] == "":
            lines.pop()
    return _join(lines)


def hidden_readme(d, i: int) -> str:
    return readme_text(_rnd(d, f"hidden:readme:{i}"), leading=(i == 1), trailing=(i == 2))


def ref_squeeze(text: str, d=None) -> str:
    out, previous_empty = [], False
    for line in _lines(text):
        if line == "" and previous_empty:
            continue
        previous_empty = line == ""
        out.append(line)
    return _join(out)


def _fold(rnd, line: str) -> List[str]:
    """An LDIF line folded at a few places (each continuation starts with one space)."""
    cuts = sorted(rnd.sample(range(10, len(line) - 2), min(2, max(1, len(line) // 30))))
    pieces = [line[a:b] for a, b in zip([0] + cuts, cuts + [len(line)])]
    return [pieces[0]] + [" " + p for p in pieces[1:]]


def ldif_text(rnd, people: int, folded_last: bool) -> str:
    """People in LDIF: long lines folded (once or twice, one fold right before a space of the value, so that
    the continuation starts with two spaces), a comment, empty lines between records; when *folded_last*, the
    last line of the file is a continuation."""
    lines = ["# people of example.net", "version: 1", ""]
    for n in range(people):
        name = rnd.choice(NAMES)
        record = [f"dn: uid={name}{n},ou=people,dc=example,dc=net", "objectClass: inetOrgPerson", f"uid: {name}{n}"]
        description = " ".join(rnd.choice(WORDS) for _ in range(rnd.randint(8, 14)))
        if n == 0:
            cut = description.index(" ", 12)
            record += [f"description: {description[:cut]}", f"  {description[cut + 1:]}"]
        elif folded_last and n == people - 1:
            record.append(f"mail: {name}@example.net")
            record += _fold(rnd, f"description: {description}")
        else:
            record += _fold(rnd, f"description: {description}")
            record.append(f"mail: {name}@example.net")
        lines += record + [""]
    return _join(lines[:-1])


def hidden_ldif(d, i: int) -> str:
    return ldif_text(_rnd(d, f"hidden:ldif:{i}"), 3 if i == 1 else 4, folded_last=(i == 2))


def ref_unfold(text: str, d=None) -> str:
    out: List[str] = []
    for line in _lines(text):
        if line.startswith(" ") and out:
            out[-1] += line[1:]
        else:
            out.append(line)
    return _join(out)


def stats_text(rnd, count: int) -> str:
    """Statistics: numbers of 1 to 10 digits, several on a line, at the start and at the end of a line, between
    parentheses, and one followed by letters (1234567th)."""
    def number():
        return str(rnd.randint(1, 9)) + "".join(str(rnd.randint(0, 9)) for _ in range(rnd.randint(0, 9)))

    lines = []
    for _ in range(count):
        lines.append(rnd.choice((
            f"requests {number()} errors {number()} bytes {number()}",
            f"{number()} packets dropped on {rnd.choice(WORDS)}",
            f"disk {rnd.choice(WORDS)}: {number()} blocks used of {number()}",
            f"total for {rnd.choice(NAMES)}: {number()}",
        )))
    lines.insert(rnd.randint(0, len(lines)), f"the {rnd.randint(1000000, 9999999)}th request took 12 ms")
    lines.insert(rnd.randint(0, len(lines)), f"peak ({rnd.randint(1000000, 9999999)}) at 123 workers")
    lines.insert(rnd.randint(0, len(lines)), f"{rnd.randint(1000000000, 9999999999)} records, 999 batches, 1000 files")
    return _join(lines)


def hidden_stats(d, i: int) -> str:
    return stats_text(_rnd(d, f"hidden:stats:{i}"), 4 if i == 1 else 6)


def _commas(digits: str) -> str:
    head = len(digits) % 3 or 3
    return digits[:head] + "".join("," + digits[k:k + 3] for k in range(head, len(digits), 3))


def ref_thousands(text: str, d=None) -> str:
    return re.sub(r"[0-9]{4,}", lambda m: _commas(m.group(0)), text)


# ---------------------------------------------------------------------------
# part 3 and bonus: the deployment server
# ---------------------------------------------------------------------------


def vars_text(rnd) -> str:
    """Variables NAME=value: comments, empty lines, values with spaces, /, &, \\, | and =; a name that starts
    another name (HOST, HOSTNAME)."""
    lines = ["# variables of the site", "", f"HOST={rnd.choice(WORDS)}.example.net",
             f"HOSTNAME={rnd.choice(WORDS)}{rnd.randint(1, 9)}", f"ROOT=/srv/www/{rnd.choice(WORDS)}",
             f"PORT={rnd.randint(8000, 8999)}", "",
             f"GREETING=Welcome to {rnd.choice(WORDS)} & {rnd.choice(WORDS)}",
             f"MATCH=^/(api|v{rnd.randint(1, 3)})/.*$", f"SHARE=\\\\{rnd.choice(WORDS)}\\public",
             f"QUERY=a={rnd.randint(1, 9)}&b={rnd.randint(1, 9)}", "# end"]
    return _join(lines)


def template_text(rnd) -> str:
    """A template: placeholders used twice on a line, an unknown placeholder, a placeholder written with blanks
    ({{ HOST }}) and with single braces ({HOST}), which are no placeholders."""
    return _join([
        "# site of {{HOST}} ({{HOSTNAME}})",
        "server {",
        "    listen {{PORT}};",
        "    server_name {{HOST}} www.{{HOST}};",
        "    root {{ROOT}};",
        "    location ~ {{MATCH}} { proxy_pass http://127.0.0.1:{{PORT}}?{{QUERY}}; }",
        "    # share: {{SHARE}}",
        '    add_header X-Greeting "{{GREETING}}";',
        "    add_header X-Build \"{{BUILD_ID}}\";",
        "    # {{ HOST }} and {HOST} stay as they are",
        "}",
    ])


def hidden_vars(d, i: int) -> str:
    return vars_text(_rnd(d, f"hidden:vars:{i}"))


def hidden_template(d, i: int) -> str:
    return template_text(_rnd(d, f"hidden:template:{i}"))


_VAR_RE = re.compile(r"([A-Z_][A-Z0-9_]*)=(.*)")


def ref_render(variables: str, template: str) -> str:
    pairs = [m.groups() for m in map(_VAR_RE.fullmatch, _lines(variables)) if m]
    out = []
    for line in _lines(template):
        for name, value in pairs:
            line = line.replace("{{" + name + "}}", value)
        out.append(line)
    return _join(out)


LEVELS = ("INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR")


def applog_text(rnd, count: int, warnings: bool) -> str:
    """An application log DATE TIME LEVEL message: INFO messages that quote the words ERROR and WARN; no WARN
    line at all when not *warnings*."""
    levels = [lv for lv in LEVELS if warnings or lv != "WARN"]
    entries = []
    for n in range(count):
        level = levels[n % len(levels)] if n < len(levels) else rnd.choice(levels)
        entries.append(f"{level} {rnd.choice(WORDS)} job {rnd.randint(100, 999)} "
                       f"{rnd.choice(('done', 'started', 'queued', 'retried', 'failed'))}")
    rnd.shuffle(entries)
    entries.insert(rnd.randint(0, len(entries)), "INFO retry after ERROR 503 from upstream")
    entries.insert(rnd.randint(0, len(entries)), f"INFO no WARN for {rnd.choice(WORDS)}")
    t = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 300))
    lines = []
    for entry in entries:
        t += timedelta(seconds=rnd.randint(1, 500))
        lines.append(f"{t:%Y-%m-%d %H:%M:%S} {entry}")
    return _join(lines)


def hidden_applog(d, i: int) -> str:
    """Log 1: every level; 2: no WARN line (warnings.log stays empty)."""
    return applog_text(_rnd(d, f"hidden:applog:{i}"), 10 if i == 1 else 12, warnings=(i == 1))


def ref_split(text: str, d=None) -> str:
    level = {name: [line for line in _lines(text) if line.split(" ")[2] == name] for name in ("ERROR", "WARN")}
    return "== errors.log\n" + _join(level["ERROR"]) + "== warnings.log\n" + _join(level["WARN"])


def inventory_text(rnd, count: int) -> str:
    """Host names, with runs of two and three identical lines (one at the end), two empty lines in a row, and
    a name that comes back later, not next to itself."""
    names = [f"{w}{rnd.randint(1, 9)}.example.net" for w in rnd.sample(WORDS, count)]
    lines = []
    for n, name in enumerate(names):
        lines += [name] * (1 + (n % 3 == 1) + (n % 4 == 2))
        if n == 2:
            lines += ["", ""]
    lines.append(names[0])
    lines += [names[1]] * 3
    return _join(lines)


def hidden_inventory(d, i: int) -> str:
    return inventory_text(_rnd(d, f"hidden:inventory:{i}"), 6 if i == 1 else 8)


def ref_uniq(text: str, d=None) -> str:
    return _join([key for key, _ in groupby(_lines(text))])


def notes_text(rnd, word: str, variant: int) -> str:
    """Paragraphs separated by one to three empty lines; the word in the first and the fourth paragraphs, the
    file ending with empty lines (variant 1), or in the second and the last one, which ends the file without
    an empty line after it, the file starting with empty lines (variant 2); variant 3 (the sample of sed-check)
    has the edges of both: empty lines first, the word in the first and the last paragraphs, which ends the
    file."""
    paragraphs = []
    for n in range(5):
        lines = [" ".join(rnd.choice([w for w in WORDS if w != word]) for _ in range(rnd.randint(3, 7)))
                 for _ in range(rnd.randint(1, 3))]
        paragraphs.append(lines)
    holding = {1: (0, 3), 2: (1, 4), 3: (0, 4)}[variant]
    for k in holding:
        paragraphs[k].insert(len(paragraphs[k]) // 2 + (k == 3), f"see {word} for the details")
    lines = ["", ""] if variant != 1 else []
    for n, paragraph in enumerate(paragraphs):
        lines += paragraph
        if variant == 1 or n < len(paragraphs) - 1:
            lines += [""] * (1 + n % 3)
    return _join(lines)


def hidden_notes(d, i: int) -> str:
    return notes_text(_rnd(d, f"hidden:notes:{i}"), d.topic, i)


def ref_paragraphs(text: str, d) -> str:
    paragraphs, current = [], []
    for line in _lines(text):
        if line == "":
            if current:
                paragraphs.append(current)
            current = []
        else:
            current.append(line)
    if current:
        paragraphs.append(current)
    return "".join("\n" + _join(p) for p in paragraphs if any(d.topic in line for line in p))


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
    executable: bool = False        # a script of its own (render), not a sed script
    work_dir: str = SED_DIR

    @property
    def path(self) -> str:
        return RENDER if self.executable else f"{self.work_dir}/{self.name}.sed"

    @property
    def key(self) -> str:
        return self.name.replace("-", "_")

    def command(self, file: str) -> str:
        return f"sed {self.options}-f {self.path} {file}"


PROGRAMS = (
    Program("tac", "logs", "part1", 2, "deploy", "", DEPLOY_LOG, ref_tac),
    Program("before", "logs", "part1", 2, "kern", "-n ", KERN_LOG, ref_before),
    Program("prefix", "logs", "part1", 4, "ini", "", APP_INI, ref_prefix),
    Program("last", "logs", "part1", 2, "auth", "-n ", AUTH_LOG, ref_last),
    Program("join", "build", "part2", 4, "dockerfile", "", DOCKERFILE, ref_join),
    Program("squeeze", "build", "part2", 2, "readme", "", README, ref_squeeze),
    Program("unfold", "build", "part2", 2, "ldif", "", LDIF, ref_unfold),
    Program("thousands", "build", "part2", 2, "stats", "", STATS, ref_thousands),
    Program("render", "ops", "part3", 4, "render", "", VARS, ref_render, executable=True),
    Program("split", "ops", "part3", 2, "applog", "-n ", APP_LOG, ref_split),
    Program("uniq", "ops", "bonus", 2, "inventory", "", INVENTORY, ref_uniq),
    Program("paragraphs", "ops", "bonus", 2, "notes", "", NOTES, ref_paragraphs),
)
PROGRAM = {p.name: p for p in PROGRAMS}
HIDDEN = {"deploy": hidden_deploy, "kern": hidden_kern, "ini": hidden_ini, "auth": hidden_auth,
          "dockerfile": hidden_dockerfile, "readme": hidden_readme, "ldif": hidden_ldif, "stats": hidden_stats,
          "applog": hidden_applog, "inventory": hidden_inventory, "notes": hidden_notes}
BY_NAME_POINTS = 2  # render run by its name (shebang and execute bit): an element of part 3 of its own
SPLIT_FILES = ("errors.log", "warnings.log")

# The reference scripts (the solve states write them; each question shows its own to the instructor).
# @W@, @U@ and @Q@ are replaced by the values of the instance.
SOLUTIONS = {
    "tac": """\
# tac.sed: the lines in reverse order
1!G
h
$!d
""",
    "before": """\
# before.sed (run with sed -n): each line holding "@W@", after the line before it
/@W@/{
    x
    1!p
    x
    p
}
h
""",
    "prefix": """\
# prefix.sed: the settings of an INI file as section.name=value
/^[;#]/d
/^$/d
/^\\[.*\\]$/{
    s/^\\[\\(.*\\)\\]$/\\1./
    h
    d
}
G
s/^\\(.*\\)\\n\\(.*\\)$/\\2\\1/
""",
    "last": """\
# last.sed (run with sed -n): the last login of @U@
/Accepted .* for @U@ from /h
${
    x
    /./p
}
""",
    "join": """\
# join.sed: the lines continued by a backslash joined
:a
/\\\\$/{
    $!N
    s/\\\\\\n[[:blank:]]*/ /
    ta
}
""",
    "squeeze": """\
# squeeze.sed: a run of empty lines becomes one empty line
/^$/N
/\\n$/D
""",
    "unfold": """\
# unfold.sed: the continuation lines of an LDIF file joined to their line
:a
$!N
s/\\n //
ta
P
D
""",
    "thousands": """\
# thousands.sed: a comma every three digits in the numbers
:a
s/\\([0-9]\\)\\([0-9]\\{3\\}\\)\\($\\|[^0-9]\\)/\\1,\\2\\3/
ta
""",
    "render": """\
#!/bin/sh
# render VARS TEMPLATE: the template with each {{NAME}} replaced by the value of NAME in VARS
# The first sed writes one s command per variable (the characters / & \\ of the value escaped),
# the second one runs them on the template (-f -: the script on the standard input).
sed -n 's/[\\/&]/\\\\&/g; s/^\\([A-Z_][A-Z0-9_]*\\)=\\(.*\\)$/s\\/{{\\1}}\\/\\2\\/g/p' "$1" | sed -f - "$2"
""",
    "split": """\
# split.sed (run with sed -n): the ERROR lines into errors.log, the WARN lines into warnings.log
/^[^ ]* [^ ]* ERROR /w errors.log
/^[^ ]* [^ ]* WARN /w warnings.log
""",
    "uniq": """\
# uniq.sed: a line identical to the line before it is not printed
$!N
/^\\(.*\\)\\n\\1$/!P
D
""",
    "paragraphs": """\
# paragraphs.sed: the paragraphs holding "@Q@", each after an empty line
/./{
    H
    $!d
}
x
/@Q@/!d
""",
}


def solution(name: str, d) -> str:
    return SOLUTIONS[name].replace("@W@", d.word).replace("@U@", d.user).replace("@Q@", d.topic)


def hidden_files(d, machine: str) -> Dict[str, str]:
    files: Dict[str, str] = {}
    for kind in sorted({p.kind for p in PROGRAMS if p.machine == machine}):
        for i in (1, 2):
            if kind == "render":
                files[f"vars.{i}"] = hidden_vars(d, i)
                files[f"template.{i}"] = hidden_template(d, i)
            else:
                files[f"{kind}.{i}"] = HIDDEN[kind](d, i)
    return files


def _split_cmd(program: Program, file: str) -> str:
    shown = " && ".join(f'echo "== {f}" && cat {f}' for f in SPLIT_FILES)
    return f"sh -c 'rm -f {' '.join(SPLIT_FILES)}; sed {program.options}-f {program.path} \"$1\" && {shown}' sh {file}"


def in_project(d, program: Program) -> Program:
    """*program* where the students of the project of *d* write it (Data.work_dir)."""
    return replace(program, work_dir=d.work_dir)


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    """The two runs of a script (render: run with sh on the two pairs of files; split: the two files it writes
    printed)."""
    program, cases = in_project(d, program), []
    for i in (1, 2):
        if program.name == "render":
            command = f"sh {RENDER} vars.{i} template.{i}"
            expected = ref_render(files[f"vars.{i}"], files[f"template.{i}"])
        else:
            name = f"{program.kind}.{i}"
            command = _split_cmd(program, name) if program.name == "split" else program.command(name)
            expected = program.reference(files[name], d)
        cases.append(ProgramCase(key=f"{program.name}.{i}", command=command, expected=expected, exact=True))
    return cases


def by_name_case(files: Dict[str, str]) -> ProgramCase:
    """render run by its name, as a command of the system, on the first pair of files."""
    return ProgramCase(key="render.name", command="render vars.1 template.1",
                       expected=ref_render(files["vars.1"], files["template.1"]), exact=True)


def machine_cases(d, machine: str):
    """The hidden files of a machine, the cases of each script, and every case of its check."""
    files = hidden_files(d, machine)
    cases = {p.name: program_cases(d, files, p) for p in PROGRAMS if p.machine == machine}
    extra = [by_name_case(files)] if machine == "ops" else []
    return files, cases, [c for cs in cases.values() for c in cs] + extra


# tac and last are checked by sed-check on two files of their machine: edges that one file cannot hold together
SECOND_SAMPLES = {"tac": DEPLOY_LOG_OLD, "last": AUTH_LOG_OLD}


def _label(path: str) -> str:
    """The name of a sample in the output of sed-check (never a path: the tests move the paths)."""
    return path.rsplit("/", 1)[1]


def check_command(program: Program) -> str:
    """What sed-check runs on the sample(s) of the machine, each sed run under timeout (a loop that never ends
    is an exit status 124, not a check that hangs): render by its name; split in a temporary directory; tac and
    last on two files, each output after a line == NAME."""
    run = f"timeout {DEFAULT_TIMEOUT} sed {program.options}-f {program.path}"
    if program.name == "render":
        return f"timeout {DEFAULT_TIMEOUT} render {VARS} {TEMPLATE}"
    if program.name == "split":
        shown = " && ".join(f'echo "== {f}" && cat {f}' for f in SPLIT_FILES)
        return (f"sh -c 'd=$(mktemp -d) && cd \"$d\" && {run} {program.sample} && "
                f"{shown}; s=$?; cd / && rm -rf \"$d\"; exit $s'")
    if program.name in SECOND_SAMPLES:
        both = " && ".join(f'echo "== {_label(f)}" && {run} {f}'
                           for f in (program.sample, SECOND_SAMPLES[program.name]))
        return f"sh -c '{both}'"
    return f"{run} {program.sample}"


def check_entries(machine: str) -> List[CheckEntry]:
    return [CheckEntry(name=p.name, program=p.path, command=check_command(p),
                       expected=f"{EXPECTED_DIR}/{p.name}.out", exact=True)
            for p in PROGRAMS if p.machine == machine]


# the samples of the machines

def samples(d) -> Dict[str, str]:
    """The data files written by initial. They hold the edge cases of the hidden inputs (both edges in one
    file where they fit, else a second file: tac and last), so that sed-check shows the classic mistakes."""
    return {
        DEPLOY_LOG: deploy_text(_rnd(d, "sample:deploy"), 5),
        DEPLOY_LOG_OLD: deploy_text(_rnd(d, "sample:deploy-old"), 0),
        KERN_LOG: kern_text(_rnd(d, "sample:kern"), d.word, 14, first=True, last=True),
        APP_INI: ini_text(_rnd(d, "sample:ini"), before=True, empty_section=True),
        AUTH_LOG: auth_text(_rnd(d, "sample:auth"), d.user, last=False),
        AUTH_LOG_OLD: auth_text(_rnd(d, "sample:auth-old"), d.user, last=True),
        DOCKERFILE: dockerfile_text(_rnd(d, "sample:dockerfile"), backslash_at_end=True),
        README: readme_text(_rnd(d, "sample:readme"), leading=True, trailing=True),
        LDIF: ldif_text(_rnd(d, "sample:ldif"), 5, folded_last=True),
        STATS: stats_text(_rnd(d, "sample:stats"), 10),
        VARS: vars_text(_rnd(d, "sample:vars")),
        TEMPLATE: template_text(_rnd(d, "sample:template")),
        APP_LOG: applog_text(_rnd(d, "sample:applog"), 20, warnings=True),
        INVENTORY: inventory_text(_rnd(d, "sample:inventory"), 10),
        NOTES: notes_text(_rnd(d, "sample:notes"), d.topic, 3),
    }


def machine_of(path: str) -> str:
    """The machine that holds a sample file."""
    if path == TEMPLATE:
        return PROGRAM["render"].machine
    second = [name for name, f in SECOND_SAMPLES.items() if f == path]
    if second:
        return PROGRAM[second[0]].machine
    return next(p.machine for p in PROGRAMS if p.sample == path)


def sample_expected(p: Program, files: Dict[str, str], d) -> str:
    """What sed-check expects of a script on the sample(s) of its machine."""
    if p.name == "render":
        return ref_render(files[VARS], files[TEMPLATE])
    if p.name in SECOND_SAMPLES:
        return "".join(f"== {_label(f)}\n" + p.reference(files[f], d) for f in (p.sample, SECOND_SAMPLES[p.name]))
    return p.reference(files[p.sample], d)


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    word: str = ""        # part 1: the word of before.sed
    user: str = ""        # part 1: the user of last.sed
    topic: str = ""       # bonus: the word of paragraphs.sed
    # /home/admin/sed since the students log in as admin; the default is the directory of before, for the projects
    # and the archives of that time
    work_dir: str = OLD_SED_DIR

    @classmethod
    def generate(cls):
        d = cls()
        d.work_dir = SED_DIR
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.word = rnd.choice(WATCH_WORDS)
        d.user = rnd.choice(NAMES)
        d.topic = rnd.choice(WORDS)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.logs, d.ips.build, d.ips.ops = random_ipv4s(d.nets.lan, 3)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "logs": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "build": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "ops": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"logs": 0, "build": 0, "ops": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Two buffers"), tag="buffers")
            + tr("""

sed 1 and sed 2 worked on one line at a time. sed has two buffers:

- the **pattern space**, where each cycle reads a line, where the commands work, and which is printed at
  the end of the cycle (unless `-n`);
- the **hold space**, empty at the start, which **keeps its content from one cycle to the next**: the
  place to remember a line, a section name, the lines seen so far.

The cycle, in full: read the next line into the pattern space (without its newline); run the script;
print the pattern space (unless `-n`); start again. Two commands read a line **in the middle** of the
script:

| command | effect |
|---------|--------|
| `n` | print the pattern space (unless `-n`), then replace it by the next line |
| `N` | append a newline and the next line to the pattern space |

At the end of the input, there is no next line. GNU `n` then stops sed, the pattern space printed
(unless `-n`), and the rest of the script is not run. GNU `N` on the last line prints the pattern space
and stops; POSIX seds (and GNU sed with `POSIXLY_CORRECT` set) stop **without printing it**: `$!N` (read
a line unless this is the last one) works the same everywhere.

```
printf '1\\n2\\n3\\n4\\n' | sed -n 'n;p'          # 2 4: every second line
printf '1\\n2\\n3\\n4\\n' | sed 'N;s/\\n/-/'      # 1-2 3-4: the lines two by two
```
""")
            + info_subtitle(tr("The hold space"), tag="hold")
            + tr("""

| command | effect |
|---------|--------|
| `h` | copy the pattern space to the hold space (replacing it) |
| `H` | append a newline and the pattern space to the hold space |
| `g` | copy the hold space to the pattern space (replacing it) |
| `G` | append a newline and the hold space to the pattern space |
| `x` | exchange the two |

Classic uses:

```
sed -n '$!{h;d};x;p' file            # the line before the last one
sed -n '/^Disk /h;${x;p}' report     # the last line that starts with "Disk " (an empty line if none)
sed '/^Host /h;/^ *Port /{G;s/\\n/ of /}'  # each Port line followed by the Host it belongs to
```

- The hold space starts **empty**: `x` on line 1 puts an empty pattern space (an empty line is printed),
  `G` on line 1 appends a newline and nothing. Guard with an address (`1!G`, `1!p`) or test the content
  (`/./p` prints only a non-empty pattern space).
- `H` always adds a newline **before** what it appends: after `H` on every line, the hold space starts
  with a newline.
- To carry a value from line to line (a section, a host name), keep it in the hold space with `h` on the
  line that sets it, and fetch it with `G` on the lines that need it; then rearrange the two parts with a
  substitution, `\\n` matching the newline between them: `s/\\(.*\\)\\n\\(.*\\)/\\2 \\1/` swaps them.
""")
            + info_subtitle(tr("Several lines in the pattern space"), tag="multiline")
            + tr("""

Once `N` has joined lines, the pattern space holds newlines, and:

| command | effect |
|---------|--------|
| `\\n` in a regex | matches a newline |
| `P` | print the pattern space up to its first newline |
| `D` | delete the pattern space up to its first newline, then start the next cycle **without reading a new line** (no newline in the pattern space: as `d`) |
| `s/^x/y/M` | **GNU**: `^` and `$` match at each line of the pattern space |

`$!N`, a test, then `P;D` is a **sliding window** of two lines: each cycle looks at a line and the next
one, prints the first, and keeps the second for the next cycle.

```
sed '$!N;/\\n *$/!P;D' file               # the lines followed by an empty (or blank) line are not printed
sed '$!N;s/^\\(# .*\\)\\n\\(.*\\)$/\\2  \\1/;P;D'   # a comment line moved to the end of the line below it
```

**GNU** `-z` reads records separated by NUL bytes instead of lines: a text file without NUL is then one
record, newlines included. `sed -z 's/\\n/,/g'` joins all the lines, the last newline too (`a,b,c,` with no
final newline); `sed -z 's/\\n/,/g;s/,$/\\n/'` puts the final newline back (`a,b,c`).
""")
            + info_subtitle(tr("Branches and loops"), tag="branch")
            + tr("""

| command | effect |
|---------|--------|
| `:LABEL` | a label (a place in the script) |
| `b LABEL` | go to the label (`b` alone: to the end of the script, the end of the cycle) |
| `t LABEL` | go to the label if a substitution was made since the last line was read or the last `t` was taken |
| `T LABEL` | **GNU**: go to the label if **no** substitution was made |

A label and `t` make a **loop**: repeat a substitution as long as it changes something, for the changes
that a single `s///g` cannot make (each `g` match starts after the previous one; a loop starts again from
the beginning of the result):

```
:a
s/^\\(\\([^ ]*\\) \\)\\2 /\\1/
ta
```

removes a word repeated at the start of a line (`go go go now` becomes `go now`). And `N` in a loop
gathers lines as long as a condition holds:

```
:a
/,$/{
    N
    s/,\\n/, /
    ba
}
```

joins each line that ends with a comma to the next one. When the condition may hold on the last line,
write the `N` as `$!N` **and loop with `t`, not `b`**: on the last line `$!N` reads nothing, the `s` fails
and `t` leaves the loop; with `b` the loop never ends (GNU's plain `N`, as above, prints the pattern space
and stops there). A loop whose substitution always matches never ends: run the first tries with
`timeout 5 sed ...`.

GNU sed accepts `:a;N;$!ba` on one line; POSIX seds want a newline after a label and after a `b` or `t`
with a label.
""")
            + info_subtitle(tr("Reading and writing files"), tag="files")
            + tr("""

| command | effect |
|---------|--------|
| `r FILE` | at the end of the cycle, print the content of FILE (a missing FILE is silently ignored) |
| `R FILE` | **GNU**: print the next line of FILE (one more at each use) |
| `w FILE` | write the pattern space to FILE |
| `W FILE` | **GNU**: write the first line of the pattern space to FILE |
| `s/.../.../w FILE` | write the pattern space to FILE when the substitution was made |
| `F` | **GNU**: print the name of the input file |
| `e COMMAND`, flag `e` of `s` | **GNU**: run a command of the shell (never on data you do not trust) |

Every FILE of a `w` is **created empty when sed starts**, before any line is read, even when no line is
ever written to it; a relative name is relative to the current directory. `/dev/stdout` and
`/dev/stderr` are special names.

```
sed -n '/ sshd/w sshd.log' /var/log/syslog          # the lines of sshd into sshd.log
sed '/^<\\/main>/r footer.html' page.html           # footer.html inserted after the line </main>
```
""")
            + info_subtitle(tr("sed in scripts"), tag="scripts")
            + tr("""

**An executable sed script** starts with a shebang naming sed and `-f` (the kernel adds the name of the
script after it): `#!/usr/bin/sed -f`, or `#!/usr/bin/sed -nf` for a script that needs `-n`. Made
executable (`chmod +x`), it runs as a command: `./clean.sed data.txt`. In a script file, a first line of
exactly `#n` also means `-n`.

**A shell script that calls sed** passes its arguments quoted: `sed -f prog.sed "$1"`. A command that the
system finds by its name lives in a directory of `$PATH` (`/usr/local/bin` for the administrator's own),
starts with `#!/bin/sh` and has the execute bit.

**A sed script written by sed.** When the changes come from data (a list of renames, the variables of a
template), one sed can write the commands that another one runs; `sed -f -` reads the script from its
standard input:

```
# renames.txt: lines OLD NEW (plain words)
sed 's/^\\([^ ]*\\) \\(.*\\)$/s|\\\\b\\1\\\\b|\\2|g/' renames.txt | sed -f - report.txt
```

The text that goes into the generated commands must be **escaped**:

- in a **replacement**, three characters are special: `\\`, `&` and the delimiter; put a backslash
  before each: `s/[\\/&]/\\\\&/g` (in a bracket expression, `\\` is a plain character, so `[\\/&]` is the
  set of the three);
- in a **regex**, more: `.` `*` `[` `]` `^` `$` `\\` and the delimiter (`s/[]\\/.*^$[]/\\\\&/g`);
- a newline cannot be written this way: such data needs another method.

Check a generated script by printing it (`sed -n '...' vars | cat -A`) before running it.
""")
            + info_subtitle(tr("Portability (going further)"), tag="portability")
            + tr("""

- **GNU** only: `T`, `R`, `W`, `F`, `e`, the flag `M`, `-z`, `-f -` on some systems, labels followed by `;`
  on the same line, and the printing `N` at the end of the input.
- macOS and BSD sed want each label, and each `b` / `t` with a label, at the end of a line (`-e ':a' -e
  'N' -e 'ba'`), and the text of `a`, `i`, `c` on the next line.
- busybox sed (BusyBox 1.37, run as `busybox sed` on the machines of this lab) has `N P D h H g G x b t`,
  `T`, `-E`, the flag `I` and the printing `N` at the end of the input; it has neither `R`, `W`, `F`, `e`,
  `Q`, the flag `M`, `-z` nor `--debug`, and `0,/re/` changes nothing there.
""")
            + info_subtitle(tr("Working method"), tag="method")
            + tr("""

- Draw the two buffers on paper for the first three lines of the data: what each command leaves in the
  pattern space and in the hold space.
- `sed --debug` prints each command with the pattern space after it, and the hold space when a command
  changed it (`HOLD:`); `l` shows the newlines inside the pattern space as `\\n`.
- Test the edges: the first line (the hold space is empty), the last line (`$!N`), a file of one line, an
  empty file, empty lines at the start and at the end.
- `timeout 5 sed ...` stops a loop that never ends.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine and compares what
  they print with the expected output; `sed-check NAME` checks one script.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | sed |
|------|-----|
| the line after each match | `/re/{n;p}` (with `-n`) |
| the first line matching, then stop | `/re/{p;q}` (with `-n`) |
| the number of each matching line | `/re/=` (with `-n`) |
| the last two lines (as `tail -n 2`) | `$!N;$!D` |
| join the lines two by two | `$!N;s/\\n/ /` |
| join all the lines | `:a;$!N;s/\\n/ /;ta`, or **GNU** `sed -z 's/\\n/ /g;s/ $/\\n/'` |
| a window of two lines | `$!N; ...; P;D` |
| repeat until nothing changes | `:a;s/.../.../;ta` |
| write lines to a file | `/re/w FILE` |
| a script run as a command | `#!/usr/bin/sed -f` and `chmod +x` |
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
                self.file(p.machine, in_project(self.data, p).path, solution(p.name, self.data),
                          permissions=0o755 if p.executable else 0o644,  # render is a command, root's
                          owner="root:root" if p.executable else OWNER)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four scripts of logs).",
                                                  fr="Partie 1 : solution (les quatre scripts de la machine logs)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the four scripts of build).",
                                                  fr="Partie 2 : solution (les quatre scripts de la machine build)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (render and split.sed on ops).",
                                                  fr="Partie 3 : solution (render et split.sed sur ops)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two scripts of the bonus on ops).",
                                                  fr="Bonus : solution (les deux scripts du bonus sur ops)."))
    def solve_bonus(self):
        self._solve_programs("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every script of every part and of the bonus.",
                                                  fr="Solution de référence : tous les scripts de toutes les parties et du bonus."))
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
            files, machine_cases_of, every = machine_cases(d, m)
            cases.update(machine_cases_of)
            output, _ = self.test(m, check_cmd(files, every), timeout=CHECK_TIMEOUT, allow_error=True)
            runs[m] = parse_runs(output)
        by_name = by_name_case(hidden_files(d, "ops"))

        def element(name, part, description):
            p = PROGRAM[name]
            self._program_element(p, part, runs[p.machine], cases[name], description)

        def sol(name):
            return solution(name, d)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="9e4b2c07d1f5a863",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Only the script `render` of part 3 needs root here, to be written in `/usr/local/bin`. Nobody can log in as
root here: its password is locked.

In each part you write **sed scripts**, in files of `/home/admin/sed` on the machine of the part (and one shell
script, `/usr/local/bin/render`):

| machine | address | data | scripts |
|---------|---------|------|---------|
| `logs` | {logs} | `/var/log/deploy.log` and `deploy.log.1`, `/var/log/kern.log`, `/etc/app/app.ini`, `/var/log/auth.log` and `auth.log.1` | part 1: `tac.sed`, `before.sed`, `prefix.sed`, `last.sed` |
| `build` | {build} | `/srv/build/Dockerfile`, `/srv/build/README.txt`, `/srv/build/people.ldif`, `/srv/build/stats.txt` | part 2: `join.sed`, `squeeze.sed`, `unfold.sed`, `thousands.sed` |
| `ops` | {ops} | `/srv/deploy/vars.env`, `/srv/deploy/site.conf.tmpl`, `/var/log/app/app.log`, `/srv/deploy/inventory.txt`, `/srv/deploy/NOTES.txt` | part 3: `/usr/local/bin/render`, `split.sed`; bonus: `uniq.sed`, `paragraphs.sed` |

Each question gives the command line that runs the script, what it must print and the cases it must
handle. On each machine, `sed-check` runs your scripts on the data of the machine, which hold these
cases, and compares what they print with the expected output (in `/home/admin/sed/expected`); `sed-check tac`
checks one script. It runs `tac.sed` and `last.sed` on two files each (`deploy.log` and `deploy.log.1`,
`auth.log` and `auth.log.1`), and stops a script after 5 seconds (exit status 124: a loop that never
ends).

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is.

The values of your session: `before.sed` looks for `{word}`; `last.sed` for the logins of `{user}`;
`paragraphs.sed` for `{topic}`.
""").format(logs=d.ips.logs.ip, build=d.ips.build.ip, ops=d.ips.ops.ip, word=d.word, user=d.user, topic=d.topic)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part (render
with mode 755), `final` all of them. Each evaluation runs one test per machine: it writes two hidden
inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases each
question names), runs every script on both with `timeout 5` and the command line of its question,
compares the output exactly with the Python reference of the lab and removes the directory. `render` runs
as `sh /usr/local/bin/render` on two pairs of files, then as `render` on the first pair (its own element,
2 points); `split.sed` runs in the work directory, which then shows the two files it wrote.
""")),
        )

        # =====================================================================
        # Part 1: the hold space (logs)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - The hold space"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The hold space (on logs)"),
            hash="1a6f3d9c08e2b475",
            description=tr("""
Sections @@ref:buffers@@ and @@ref:hold@@ of the Informations tab. On `logs`, write the four scripts below in
`/home/admin/sed`, then check them with `sed-check`.
""")
            + hint(tr("""
**Hint 1.** The cycle and the two buffers are in section @@ref:buffers@@, `h`, `H`, `g`, `G` and `x`
with their classic uses in section @@ref:hold@@, the ways to see the buffers in section @@ref:method@@.
The outputs to obtain are in `/home/admin/sed/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- Write on paper what the pattern space and the hold space hold after each command, for the first three
  lines of the file.
- An empty line too many at the start or at the end of the output comes from line 1, where the hold
  space is still empty.
- `tac.sed` and `prefix.sed` run without `-n`: what you do not delete is printed. `before.sed` and
  `last.sed` run with `-n`: only `p` prints.
- `sed --debug` prints the pattern space after `PATTERN:` and, when a command has changed it, the hold
  space after `HOLD:`.
"""), level=2)
            + hint(tr("""
**Hint 3.** Look at the buffers on a file of three lines; `l` shows a newline as `\\n` and the end as
`$`:

```
printf 'a\\nb\\nc\\n' > /tmp/abc
sed -n 'x;l' /tmp/abc
sed -n 'H;${x;l}' /tmp/abc
sed --debug -n 'x;l' /tmp/abc
```

The second command shows the line before each line (nothing on line 1), the third one the lines
gathered, each after a newline. Then, after each script, `sed-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `logs`: two deployment logs (`tac`: several days, then one
line), two kernel logs (`before`: the word on line 1, then on the last line; two lines in a row in both),
two INI files (`prefix`: settings before the first section, then an empty section), two auth logs
(`last`: other lines after the last login, then the last login on the last line; a user whose name starts
with `{user}`).
""").format(user=d.user)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("tac.sed: the newest first"),
            hash="c8e05b1a7d93f264",
            description=tr("""
Command: `sed -f /home/admin/sed/tac.sed FILE`, `FILE` a log such as `/var/log/deploy.log`, oldest line first.

Print the lines of the file in **reverse order**, the last one first, as the command `tac` does. Empty
lines are lines like the others. One file of the evaluation has a single line.
""")
            + hint(tr("""
**Hint 1.** `G`, `h` and the way to guard a command on line 1 are in section @@ref:hold@@.
"""))
            + hint(tr("""
**Hint 2.**

- Each cycle builds "this line, then all the lines before it, the newest first": the hold space, which
  holds the lines before, is appended to the line, and the result is saved for the next cycle.
- An empty line too many at the end of the output: the hold space was appended on line 1 too, where it
  is empty.
- Every step is printed, longer and longer: delete the pattern space on every line but the last one.
  This `d` ends the cycle, so the copy to the hold space comes before it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in `/home/admin/sed/tac.sed`:

```
{program}```

then `sed-check tac`.
""").format(program=sol("tac").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** The hold space gathers the lines read so far, newest first: each line gets the hold space
appended (`G`, not on line 1, where it is empty), the result goes back to the hold space (`h`), and only
the last line, which holds them all, is printed:

```
{program}```
""").format(program=sol("tac"))),
        )
        element("tac", part1, tr("tac.sed: the lines in reverse order"))
        self.question_dummy(
            section=self.section(1),
            title=tr("before.sed: what happened just before"),
            hash="5b2d8f4e1c06a937",
            description=tr("""
Command: `sed -n -f /home/admin/sed/before.sed FILE`, `FILE` a kernel log such as `/var/log/kern.log`.

For each line that holds the text `{word}`, print **the line before it**, then the line itself. When
two such lines follow each other, the first one is printed again before the second one, as its line before;
a line of the file may be printed twice. A line `{word}` on line 1 has no line before it: it is printed
alone (no empty line before it). In the files of the evaluation, `{word}` is on line 1 in one, on the
last line in the other, and on two lines in a row in both.
""").format(word=d.word)
            + hint(tr("""
**Hint 1.** `h`, `x` and the first classic use ("the line before the last one") are in section
@@ref:hold@@.
"""))
            + hint(tr("""
**Hint 2.**

- **Every** line, not only those that match, is copied to the hold space, as the last command of the
  script: at the next cycle, the hold space is the line before.
- On a line that holds `{word}`: exchange the two spaces, print, exchange them back, print.
- An empty line at the start of the output: the first of these two prints ran on line 1.
- The line printed before a match is not the right one: a `d` or a `b` in the block has skipped the
  copy.
""").format(word=d.word), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in `/home/admin/sed/before.sed`:

```
{program}```

then `sed-check before`.
""").format(program=sol("before").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Every line goes to the hold space (`h`, last), so when a line matches, the hold space is
the line before it: exchanged, printed (not on line 1, where the hold space is empty), exchanged back,
and the line printed:

```
{program}```
""").format(program=sol("before"))),
        )
        element("before", part1, tr("before.sed: each match after the line before it"))
        self.question_dummy(
            section=self.section(1),
            title=tr("prefix.sed: flatten an INI file"),
            hash="e7a1c95f30d2b846",
            description=tr("""
Command: `sed -f /home/admin/sed/prefix.sed FILE`, `FILE` an INI file such as `/etc/app/app.ini`: settings
`name=value`, section headers `[section]`, comment lines starting with `;` or `#`, empty lines.

Print each setting prefixed by the name of its section and a dot: in the section `[cache]`,
`size=64` is printed `cache.size=64`. A setting before the first section is printed as it is. The headers,
the comments and the empty lines are not printed.

The files of the evaluation have settings before the first section (in one of them), an empty section, a
section name with a dot (`[web.front]`, printed `web.front.port=80`), and values that hold `=` and `]`.
""")
            + hint(tr("""
**Hint 1.** The last item of section @@ref:hold@@: a value carried from line to line, fetched with
`G`, and the substitution that swaps the two parts around `\\n`.
"""))
            + hint(tr("""
**Hint 2.**

- In this order: the comments (`;` **and** `#`) and the empty lines deleted; the headers; all that is
  left is a setting.
- On a header, keep only the name, **with the dot after it**, copy it to the hold space, then delete the
  line. With the dot added on the settings instead, a setting before the first section would start with
  a dot.
- After `G`, a setting is followed by a newline and the prefix: swap the two parts, without the newline.
- A header starts with `[` **and** ends with `]`: `\\[` and `\\]` in the regex. A value may hold a `]`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in `/home/admin/sed/prefix.sed`:

```
{program}```

then `sed-check prefix`.
""").format(program=sol("prefix").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A header puts `section.` in the hold space and is deleted; each setting gets the hold space
appended (`G`), and the substitution puts the part after the newline first. Before any section the hold
space is empty, so the setting stays as it is:

```
{program}```
""").format(program=sol("prefix"))),
        )
        element("prefix", part1, tr("prefix.sed: section.name=value, the section kept in the hold space"))
        self.question_dummy(
            section=self.section(1),
            title=tr("last.sed: the last login of a user"),
            hash="3f9d06b2e8a1c574",
            description=tr("""
Command: `sed -n -f /home/admin/sed/last.sed FILE`, `FILE` an auth log of sshd such as `/var/log/auth.log`.

Print the **last** line that records a login of `{user}`: a line holding `Accepted`, then later
` for {user} from ` (`... sshd[612]: Accepted publickey for {user} from 198.51.100.7 port 51234 ssh2`).
The files of the evaluation have failed logins of `{user}` (`Failed password for {user}`), logins of a user
whose name starts with `{user}`, and in one of them the last login of `{user}` is the last line of the file.
""").format(user=d.user)
            + hint(tr("""
**Hint 1.** The classic use "the last line that starts with `Disk `" of section @@ref:hold@@, and the
test `/./p` of the same section.
"""))
            + hint(tr("""
**Hint 2.**

- Each login replaces the one kept in the hold space; nothing is printed before the last line of the
  file.
- `/var/log/auth.log.1` ends with a login of `{user}`: the command that keeps a login must stand
  **before** the block of the last line.
- The address holds `Accepted`, then ` for {user} from ` with its spaces: without `Accepted`, a failed
  login is kept; without the space after the name, a user whose name starts with `{user}` is.
""").format(user=d.user), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in `/home/admin/sed/last.sed`:

```
{program}```

then `sed-check last`.
""").format(program=sol("last").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Each login of `{user}` replaces the hold space; on the last line, the hold space is
printed (`/./`: not when it is empty):

```
{program}```
""").format(user=d.user, program=sol("last"))),
        )
        element("last", part1, tr("last.sed: the last matching line"))

        # =====================================================================
        # Part 2: several lines and loops (build)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Several lines and loops"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Several lines and loops (on build)"),
            hash="b4f80e6a2d19c357",
            description=tr("""
Sections @@ref:multiline@@ and @@ref:branch@@. On `build`, write the four scripts below in `/home/admin/sed`;
each is run as `sed -f /home/admin/sed/NAME.sed FILE`.
""")
            + hint(tr("""
**Hint 1.** `N`, `P`, `D` and the sliding window are in section @@ref:multiline@@, the labels, `t` and
the loops that end in section @@ref:branch@@. The data are in `/srv/build`.
"""))
            + hint(tr("""
**Hint 2.**

- `exit status 124 (expected 0)` in `sed-check`: the script was stopped after 5 seconds, a loop never
  ends. By hand, start your tries with `timeout 5 sed ...`.
- A regex sees a newline only after `N` has put one into the pattern space: `\\n` in the regex of an `s`
  alone on a line never matches.
- Try the last line of each file: `N` has nothing to read there, `$!N` skips it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `build`, the ends of lines and the tabs of the data, then a window of two lines that
slides over three lines:

```
cat -A /srv/build/Dockerfile
cat -A /srv/build/README.txt
printf '1\\n2\\n3\\n' | sed -n '$!N;l;D'
```

The last command prints `1\\n2$`, `2\\n3$`, then `3$`. After each script, `sed-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `build`: two Dockerfiles (`join`: commands on up to five
lines, indented by spaces and tabs, a backslash inside a line, a backslash on the last line in the
second), two texts (`squeeze`: empty lines first in the first, last in the second, a line of blanks),
two LDIF files (`unfold`: two folds in a line, a continuation that starts with two spaces, the last
line a continuation in the second), two statistics files (`thousands`).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("join.sed: continued lines"),
            hash="0d6c3a8f5e2b9147",
            description=tr("""
`FILE` is a file such as `/srv/build/Dockerfile`, where a line that ends with a backslash `\\` goes on
on the next line.

Join each line that ends with `\\` to the next one: the backslash, the newline and the blanks (spaces
and tabs) at the start of the next line become **one space**; a command continued on several lines becomes
one line. `RUN a && \\` then `    b` gives `RUN a &&  b` (the space before the backslash stays).

A backslash elsewhere than at the end of a line stays, and so does a backslash at the end of the **last**
line of the file (there is no next line), which is the case in one file of the evaluation.
""")
            + hint(tr("""
**Hint 1.** The loop that joins the lines ending with a comma, and the paragraph after it on the last
line, are in section @@ref:branch@@.
"""))
            + hint(tr("""
**Hint 2.**

- In a regex, a literal backslash is `\\\\`: "ends with a backslash" is `/\\\\$/`.
- After the next line is appended, replace the backslash, the newline and the blanks that follow (spaces
  **and** tabs) by one space, then start again: the line just joined may end with a backslash too.
- Only two lines of a longer command are joined: the jump back to the label is missing.
- `exit status 124`: the `Dockerfile` ends with a backslash, where there is nothing to append. A `b`
  goes back for ever; a `t` goes back only when the `s` has changed something.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `build`, in `/home/admin/sed/join.sed`:

```
{program}```

then `sed-check join`.
""").format(program=sol("join").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A loop: while the pattern space ends with a backslash, append the next line (`$!N`: not
after the last line), replace the backslash, the newline and the blanks by a space, and start again:

```
{program}```
""").format(program=sol("join"))),
        )
        element("join", part2, tr("join.sed: N in a loop with t"))
        self.question_dummy(
            section=self.section(1),
            title=tr("squeeze.sed: one empty line at most"),
            hash="7e3b9d1f0a5c2486",
            description=tr("""
`FILE` is a text such as `/srv/build/README.txt`. Print it with each run of **empty lines** replaced by
one empty line, as `cat -s` does. An empty line has nothing on it: a line of blanks is not empty and
stays. In the files of the evaluation, one starts with empty lines, the other ends with them: there too
one empty line stays.
""")
            + hint(tr("""
**Hint 1.** `N` and `D` in the table of section @@ref:multiline@@; what `N` does on the last line in
section @@ref:buffers@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two commands are enough. An empty line takes the next line with it; when that one is empty too, the
  pattern space ends with a newline.
- `D` then drops the first empty line and starts again with the second one, without reading: a run of
  any length comes down to one line.
- `/^$/d` removes every empty line, the one to keep too.
- A line of blanks is not empty: `^$` and not `^[[:space:]]*$`. `cat -A /srv/build/README.txt` shows it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `build`, in `/home/admin/sed/squeeze.sed`:

```
{program}```

then `sed-check squeeze`.
""").format(program=sol("squeeze").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** An empty line takes the next line with it; if that one is empty too, `D` drops the first
one and starts again with the second, without reading a new line:

```
{program}```
""").format(program=sol("squeeze"))),
        )
        element("squeeze", part2, tr("squeeze.sed: N and D"))
        self.question_dummy(
            section=self.section(1),
            title=tr("unfold.sed: LDIF continuation lines"),
            hash="f1c5e8a03b7d2964",
            description=tr("""
`FILE` is an LDIF file such as `/srv/build/people.ldif`. LDIF **folds** long lines: a line that starts
with **one space** is the continuation of the line before it. Unfold them: remove the newline and that one
space, so that each attribute is on one line again. Only one space is removed: a continuation line that
starts with two spaces keeps one (`description: a long` then `  text` gives `description: a long text`).

The files of the evaluation have lines folded twice, and in one of them the last line of the file is a
continuation line.
""")
            + hint(tr("""
**Hint 1.** The sliding window `$!N`, a test, then `P;D` is in section @@ref:multiline@@, the loop
with `t` in section @@ref:branch@@.
"""))
            + hint(tr("""
**Hint 2.**

- The next line is a continuation when the newline is followed by a space: remove these two characters,
  and no more. With `\\n *`, a line that starts with two spaces loses both.
- After a join, append one more line and test again: a line may be folded twice. This is a loop with
  `t`.
- When nothing was joined, the first line is complete: print it alone and keep the rest for the next
  cycle. `p` would print the two lines of the window.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `build`, in `/home/admin/sed/unfold.sed`:

```
{program}```

then `sed-check unfold`.
""").format(program=sol("unfold").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A sliding window: the next line is appended, joined while it is a continuation (a loop for
the lines folded twice), then the first line is printed and the rest kept for the next cycle:

```
{program}```
""").format(program=sol("unfold"))),
        )
        element("unfold", part2, tr("unfold.sed: a sliding window with P and D"))
        self.question_dummy(
            section=self.section(1),
            title=tr("thousands.sed: readable numbers"),
            hash="a2e7d4b19f0c6538",
            description=tr("""
`FILE` holds statistics such as `/srv/build/stats.txt`. In every number (every run of **four digits or
more**, whatever is around it), put a comma every three digits from the right: `1234` gives `1,234`,
`9876543210` gives `9,876,543,210`; numbers of three digits or less stay. A line may hold several numbers,
at its start, at its end, between parentheses, or followed by letters (`the 1234567th request` gives
`the 1,234,567th request`).
""")
            + hint(tr("""
**Hint 1.** The loop that repeats a substitution as long as it changes something is in section
@@ref:branch@@; the script runs without `-E`, so the groups are `\\(...\\)` and the counts `\\{3\\}`.
"""))
            + hint(tr("""
**Hint 2.**

- One comma per turn, from the right: a digit, three digits, then the end of the line **or** a character
  that is no digit. The comma just added is such a character, so the next turn finds the group on its
  left.
- Three groups: the character that follows the number must come back in the replacement.
- `1234567` comes out as `1234,567`: `s///g` does not look again at what it has written; the loop does.
- `\\>` after the three digits misses `1234567th`: there is no end of word before a letter.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `build`, in `/home/admin/sed/thousands.sed`:

```
{program}```

then `sed-check thousands`.
""").format(program=sol("thousands").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** One comma per substitution, the rightmost group of three digits of a number first: a digit,
three digits, then the end of the line or a character that is no digit; the loop repeats until no comma
can be added (a single `s///g` adds one comma per number):

```
{program}```
""").format(program=sol("thousands"))),
        )
        element("thousands", part2, tr("thousands.sed: a substitution repeated with t"))

        # =====================================================================
        # Part 3: sed in scripts (ops)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - sed in scripts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("sed in scripts (on ops)"),
            hash="6c0a9f3e2b8d1475",
            description=tr("""
Sections @@ref:files@@ and @@ref:scripts@@. `ops` deploys the sites: it fills templates and sorts the logs
of the application.
""")
            + hint(tr("""
**Hint 1.** `w` and the files that it creates are in section @@ref:files@@; a command found by its
name, a sed script written by sed and the characters to escape are in section @@ref:scripts@@. The data
are in `/srv/deploy` and `/var/log/app/app.log`.
"""))
            + hint(tr("""
**Hint 2.**

- `sed-check render` runs the command by its name: `exit status 126` with `Permission denied` means that
  the file has no execute bit.
- Read a generated script before you run it: the first sed alone, its output on the screen.
- A relative name after `w` is a file of the current directory: go to a new directory
  (`cd $(mktemp -d)`) for your tries.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `ops`, the data of `render`, then two `w` commands of which the second one never
writes:

```
cat -A /srv/deploy/vars.env
cat /srv/deploy/site.conf.tmpl
cd $(mktemp -d)
printf 'a 1\\nb 2\\n' | sed -n -e '/^a/w a.log' -e '/^c/w c.log'
ls -l
```

`ls` shows both files, `c.log` empty. Then, after each script, `sed-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `ops`: two pairs of variables and templates (`render`), two
logs (`split`: every level, then no WARN line).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("render: fill a template"),
            hash="d9b1e6f4a03c7582",
            description=tr("""
Write the shell script **`/usr/local/bin/render`**, a command run as `render VARS TEMPLATE`:

- `VARS` is a file of variables such as `/srv/deploy/vars.env`: lines `NAME=value` (the name made of
  capitals, digits and `_`; the value is everything after the first `=`), comment lines starting with
  `#`, empty lines;
- `TEMPLATE` is a file such as `/srv/deploy/site.conf.tmpl`, where `{{NAME}}` stands for the value of
  the variable `NAME`.

`render` prints the template with each `{{NAME}}` of a variable of `VARS` replaced by its value. A
`{{NAME}}` that is no variable of `VARS` stays as it is, and so do `{{ NAME }}` (with blanks) and a
name between single braces. The values hold characters that are special in a replacement of `s` (`/`, `&`, `\\`), and
`|`, `=` and spaces; a name may be the start of another name (`HOST` and `HOSTNAME`).

Do it with sed: a first sed writes, from `VARS`, one `s` command per variable, and a second sed runs these
commands on the template. The script starts with `#!/bin/sh` and is executable: the evaluation runs it as
`sh /usr/local/bin/render` on two pairs of files, then as `render` (by its name) on the first pair.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:scripts@@ has all the pieces: the example `renames.txt` with `sed -f -`, the
escape of a replacement, the first line and the execute bit of a command.
"""))
            + hint(tr("""
**Hint 2.**

- Aim: from the line `HOST=a/b`, the first sed writes `s/{host}/a\\/b/g`. With its two pairs of braces,
  this command does not touch `{hostname}`.
- Two `s` in the first sed: the special characters of the line escaped **first**, then the line
  rewritten as a command. In the other order, the slashes of the command would be escaped too. `-n` and
  the flag `p` leave the comments and the empty lines out.
- `unknown option` in the message of the second sed: a `/` of a value was not escaped. `{name}` in the
  middle of a value: its `&` was not.
- No `-E` for the second sed: `{braces}` would no longer be two plain characters.
""").format(host="{{HOST}}", hostname="{{HOSTNAME}}", name="{{NAME}}", braces="{{"), level=2)
            + hint(tr("""
**Hint 3.** On `ops`, in a root shell (`sudo -i`), in `/usr/local/bin/render`:

```
{program}```

then:

```
chmod 755 /usr/local/bin/render
render /srv/deploy/vars.env /srv/deploy/site.conf.tmpl
sed-check render
```
""").format(program="".join(s for s in sol("render").splitlines(True) if not s.startswith("# "))), level=3)
            + instructor(tr("""
**Solution.** The first sed escapes `\\`, `/` and `&` (the set `[\\/&]`), then turns each line
`NAME=value` into `s/{{{{NAME}}}}/value/g`; the second one reads that script on its standard input (`-f -`).
Write it in a root shell, then `chmod 755 /usr/local/bin/render`:

```
{program}```
""").format(program=sol("render"))),
        )
        element("render", part3, tr("render: a sed script written by sed"))
        self.add_grade_element(title=no_tr("render_by_name"), max_grade=BY_NAME_POINTS, grade_part=part3,
                               grade=BY_NAME_POINTS * cases_passed(runs["ops"], [by_name]),
                               description=tr("render run by its name (#!/bin/sh and the execute bit)"))
        self.question_dummy(
            section=self.section(1),
            title=tr("split.sed: one file per level"),
            hash="4e8f2a6d0b9c1357",
            description=tr("""
Command: `sed -n -f /home/admin/sed/split.sed FILE`, `FILE` an application log such as `/var/log/app/app.log`:
lines `DATE TIME LEVEL message`.

Write the lines whose level (the third field) is `ERROR` into the file `errors.log`, and those whose level
is `WARN` into `warnings.log`, both in the **current directory**, in the order of the log; print nothing.
Both files must exist afterwards, even when no line goes into one of them (one file of the evaluation has
no WARN line). Messages of other levels may hold the words ERROR and WARN.

The evaluation runs the script in its work directory, then prints the two files.
""")
            + hint(tr("""
**Hint 1.** The command `w FILE`, and when its file is created, are in section @@ref:files@@.
"""))
            + hint(tr("""
**Hint 2.**

- The level is the third field: describe the line from its start, two fields without space, each
  followed by a space, then the level and a space. `/ERROR/` also takes the messages that hold the word.
- The name of the file goes on to the end of the line: a `;`, a `}` or a comment written after it would
  be a part of the name.
- Nothing to do for a level without any line: sed creates both files when it starts.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `ops`, in `/home/admin/sed/split.sed`:

```
{program}```

then `sed-check split`.
""").format(program=sol("split").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Two `w` commands with an address on the third field; sed creates both files when it
starts, before reading the first line, so `warnings.log` exists even when it stays empty:

```
{program}```
""").format(program=sol("split"))),
        )
        element("split", part3, tr("split.sed: w into two files"))

        # =====================================================================
        # Bonus (ops)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Sliding windows"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: sliding windows (on ops)"),
            hash="8a3c5e1f7b0d2946",
            description=tr("""
Two more scripts on `ops`, run as `sed -f /home/admin/sed/NAME.sed FILE`.

1. `uniq.sed`, on a list such as `/srv/deploy/inventory.txt`: print it without the lines that are
   identical to the line **just before** them, as the command `uniq` does (a line that comes back later,
   not next to itself, is printed again; two empty lines in a row are identical lines too).
2. `paragraphs.sed`, on a text such as `/srv/deploy/NOTES.txt`, made of **paragraphs** (runs of lines that
   are not empty) separated by one or more empty lines: print the paragraphs that hold the text `{topic}`,
   each **preceded by one empty line**, and nothing else. In one file of the evaluation `{topic}` is in the
   first paragraph; in the other one it is in the last paragraph, which ends the file without an empty line
   after it, and that file starts with empty lines.
""").format(topic=d.topic)
            + hint(tr("""
**Hint 1.** The sliding window is in section @@ref:multiline@@, `H` and the newline that it puts first
in section @@ref:hold@@. A back-reference `\\1` may stand in the regex itself, as in sed 2.
"""))
            + hint(tr("""
**Hint 2.**

- `uniq.sed`: a window of two lines; the first one is printed **unless** the window is a text, a newline
  and the same text, from `^` to `$`. `P`, not `p`: `p` prints both lines.
- `paragraphs.sed`: a line that is not empty joins the paragraph in the hold space and is deleted. An
  empty line ends the paragraph: exchange the two spaces, and delete what comes back unless it holds
  `{topic}`.
- The empty line in front of each paragraph comes from `H` itself: do not add one.
- The last paragraph of the file has no empty line after it: when it is missing, its last line was
  deleted as the others.
""").format(topic=d.topic), level=2)
            + hint(tr("""
**Hint 3.** On `ops`, in `/home/admin/sed/uniq.sed`:

```
{uniq}```

and in `/home/admin/sed/paragraphs.sed`:

```
{paragraphs}```

then `sed-check uniq paragraphs`.
""").format(uniq=sol("uniq").partition("\n")[2], paragraphs=sol("paragraphs").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `uniq.sed`: a window of two lines, the first one printed only when the second one is not the
same (the back-reference `\\1` in the regex):

```
{uniq}```

`paragraphs.sed`: the lines of a paragraph gathered in the hold space (`H`, which puts a newline before
each, hence the empty line printed first); at the empty line that ends it, or at the last line, the
paragraph comes back (`x`) and is deleted unless it holds the word:

```
{paragraphs}```
""").format(uniq=sol("uniq"), paragraphs=sol("paragraphs"))),
        )
        element("uniq", bonus, tr("uniq.sed: $!N, a back-reference, P and D"))
        element("paragraphs", bonus, tr("paragraphs.sed: paragraphs gathered with H"))


_TRANSLATIONS = {'fr': {
    "sed 3: hold space, multi-line and scripts": "sed 3 : espace de réserve, plusieurs lignes et scripts",
    "**Contents**\n": """**Sommaire**
""",
    "Two buffers": "Deux tampons",
    """

sed 1 and sed 2 worked on one line at a time. sed has two buffers:

- the **pattern space**, where each cycle reads a line, where the commands work, and which is printed at
  the end of the cycle (unless `-n`);
- the **hold space**, empty at the start, which **keeps its content from one cycle to the next**: the
  place to remember a line, a section name, the lines seen so far.

The cycle, in full: read the next line into the pattern space (without its newline); run the script;
print the pattern space (unless `-n`); start again. Two commands read a line **in the middle** of the
script:

| command | effect |
|---------|--------|
| `n` | print the pattern space (unless `-n`), then replace it by the next line |
| `N` | append a newline and the next line to the pattern space |

At the end of the input, there is no next line. GNU `n` then stops sed, the pattern space printed
(unless `-n`), and the rest of the script is not run. GNU `N` on the last line prints the pattern space
and stops; POSIX seds (and GNU sed with `POSIXLY_CORRECT` set) stop **without printing it**: `$!N` (read
a line unless this is the last one) works the same everywhere.

```
printf '1\\n2\\n3\\n4\\n' | sed -n 'n;p'          # 2 4: every second line
printf '1\\n2\\n3\\n4\\n' | sed 'N;s/\\n/-/'      # 1-2 3-4: the lines two by two
```
""": """

sed 1 et sed 2 traitaient une ligne à la fois. sed dispose de deux tampons :

- l'**espace de travail** (*pattern space*), où chaque cycle lit une ligne, où travaillent les commandes, et qui
  est affiché à la fin du cycle (sauf avec `-n`) ;
- l'**espace de réserve** (*hold space*), vide au départ, qui **garde son contenu d'un cycle au suivant** :
  l'endroit où retenir une ligne, un nom de section, les lignes vues jusque-là.

Le cycle complet : lire la ligne suivante dans l'espace de travail (sans son saut de ligne) ; exécuter le
script ; afficher l'espace de travail (sauf avec `-n`) ; recommencer. Deux commandes lisent une ligne **au
milieu** du script :

| commande | effet |
|---------|--------|
| `n` | afficher l'espace de travail (sauf avec `-n`), puis le remplacer par la ligne suivante |
| `N` | ajouter un saut de ligne et la ligne suivante à l'espace de travail |

À la fin de l'entrée, il n'y a pas de ligne suivante. Le `n` de GNU arrête alors sed, après avoir affiché
l'espace de travail (sauf avec `-n`), et le reste du script n'est pas exécuté. Le `N` de GNU sur la dernière ligne affiche
l'espace de travail et s'arrête ; les sed POSIX (et GNU sed quand `POSIXLY_CORRECT` est défini) s'arrêtent
**sans l'afficher** : `$!N` (lire une ligne, sauf sur la dernière) fonctionne de la même façon partout.

```
printf '1\\n2\\n3\\n4\\n' | sed -n 'n;p'          # 2 4 : une ligne sur deux
printf '1\\n2\\n3\\n4\\n' | sed 'N;s/\\n/-/'      # 1-2 3-4 : les lignes deux par deux
```
""",
    "The hold space": "L'espace de réserve",
    """

| command | effect |
|---------|--------|
| `h` | copy the pattern space to the hold space (replacing it) |
| `H` | append a newline and the pattern space to the hold space |
| `g` | copy the hold space to the pattern space (replacing it) |
| `G` | append a newline and the hold space to the pattern space |
| `x` | exchange the two |

Classic uses:

```
sed -n '$!{h;d};x;p' file            # the line before the last one
sed -n '/^Disk /h;${x;p}' report     # the last line that starts with "Disk " (an empty line if none)
sed '/^Host /h;/^ *Port /{G;s/\\n/ of /}'  # each Port line followed by the Host it belongs to
```

- The hold space starts **empty**: `x` on line 1 puts an empty pattern space (an empty line is printed),
  `G` on line 1 appends a newline and nothing. Guard with an address (`1!G`, `1!p`) or test the content
  (`/./p` prints only a non-empty pattern space).
- `H` always adds a newline **before** what it appends: after `H` on every line, the hold space starts
  with a newline.
- To carry a value from line to line (a section, a host name), keep it in the hold space with `h` on the
  line that sets it, and fetch it with `G` on the lines that need it; then rearrange the two parts with a
  substitution, `\\n` matching the newline between them: `s/\\(.*\\)\\n\\(.*\\)/\\2 \\1/` swaps them.
""": """

| commande | effet |
|---------|--------|
| `h` | copier l'espace de travail dans l'espace de réserve (en le remplaçant) |
| `H` | ajouter un saut de ligne et l'espace de travail à l'espace de réserve |
| `g` | copier l'espace de réserve dans l'espace de travail (en le remplaçant) |
| `G` | ajouter un saut de ligne et l'espace de réserve à l'espace de travail |
| `x` | échanger les deux |

Usages classiques :

```
sed -n '$!{h;d};x;p' file            # l'avant-dernière ligne
sed -n '/^Disk /h;${x;p}' report     # la dernière ligne qui commence par "Disk " (une ligne vide s'il n'y en a pas)
sed '/^Host /h;/^ *Port /{G;s/\\n/ of /}'  # chaque ligne Port suivie du Host auquel elle appartient
```

- L'espace de réserve est **vide** au départ : `x` sur la ligne 1 donne un espace de travail vide (une ligne
  vide est affichée), `G` sur la ligne 1 ajoute un saut de ligne et rien d'autre. Évitez ce cas par une adresse
  (`1!G`, `1!p`) ou en testant le contenu (`/./p` n'affiche qu'un espace de travail non vide).
- `H` met toujours un saut de ligne **avant** ce qu'il ajoute : après `H` sur chaque ligne, l'espace de réserve
  commence par un saut de ligne.
- Pour transporter une valeur d'une ligne à l'autre (une section, un nom d'hôte), gardez-la dans l'espace de
  réserve avec `h` sur la ligne qui la définit, et récupérez-la avec `G` sur les lignes qui en ont besoin ;
  réarrangez ensuite les deux parties par une substitution, `\\n` correspondant au saut de ligne qui les sépare :
  `s/\\(.*\\)\\n\\(.*\\)/\\2 \\1/` les échange.
""",
    "Several lines in the pattern space": "Plusieurs lignes dans l'espace de travail",
    """

Once `N` has joined lines, the pattern space holds newlines, and:

| command | effect |
|---------|--------|
| `\\n` in a regex | matches a newline |
| `P` | print the pattern space up to its first newline |
| `D` | delete the pattern space up to its first newline, then start the next cycle **without reading a new line** (no newline in the pattern space: as `d`) |
| `s/^x/y/M` | **GNU**: `^` and `$` match at each line of the pattern space |

`$!N`, a test, then `P;D` is a **sliding window** of two lines: each cycle looks at a line and the next
one, prints the first, and keeps the second for the next cycle.

```
sed '$!N;/\\n *$/!P;D' file               # the lines followed by an empty (or blank) line are not printed
sed '$!N;s/^\\(# .*\\)\\n\\(.*\\)$/\\2  \\1/;P;D'   # a comment line moved to the end of the line below it
```

**GNU** `-z` reads records separated by NUL bytes instead of lines: a text file without NUL is then one
record, newlines included. `sed -z 's/\\n/,/g'` joins all the lines, the last newline too (`a,b,c,` with no
final newline); `sed -z 's/\\n/,/g;s/,$/\\n/'` puts the final newline back (`a,b,c`).
""": """

Une fois que `N` a réuni des lignes, l'espace de travail contient des sauts de ligne, et :

| commande | effet |
|---------|--------|
| `\\n` dans une expression régulière | correspond à un saut de ligne |
| `P` | afficher l'espace de travail jusqu'à son premier saut de ligne |
| `D` | supprimer l'espace de travail jusqu'à son premier saut de ligne, puis commencer le cycle suivant **sans lire de nouvelle ligne** (sans saut de ligne dans l'espace de travail : comme `d`) |
| `s/^x/y/M` | **GNU** : `^` et `$` correspondent au début et à la fin de chaque ligne de l'espace de travail |

`$!N`, un test, puis `P;D` forment une **fenêtre glissante** de deux lignes : chaque cycle examine une ligne et
la suivante, affiche la première et garde la seconde pour le cycle suivant.

```
sed '$!N;/\\n *$/!P;D' file               # les lignes suivies d'une ligne vide (ou faite de blancs) ne sont pas affichées
sed '$!N;s/^\\(# .*\\)\\n\\(.*\\)$/\\2  \\1/;P;D'   # une ligne de commentaire déplacée à la fin de la ligne qui la suit
```

L'option `-z` de **GNU** lit des enregistrements séparés par des octets NUL au lieu de lignes : un fichier texte
sans NUL forme alors un seul enregistrement, sauts de ligne compris. `sed -z 's/\\n/,/g'` réunit toutes les
lignes, le dernier saut de ligne aussi (`a,b,c,` sans saut de ligne final) ; `sed -z 's/\\n/,/g;s/,$/\\n/'`
remet le saut de ligne final (`a,b,c`).
""",
    "Branches and loops": "Branchements et boucles",
    """

| command | effect |
|---------|--------|
| `:LABEL` | a label (a place in the script) |
| `b LABEL` | go to the label (`b` alone: to the end of the script, the end of the cycle) |
| `t LABEL` | go to the label if a substitution was made since the last line was read or the last `t` was taken |
| `T LABEL` | **GNU**: go to the label if **no** substitution was made |

A label and `t` make a **loop**: repeat a substitution as long as it changes something, for the changes
that a single `s///g` cannot make (each `g` match starts after the previous one; a loop starts again from
the beginning of the result):

```
:a
s/^\\(\\([^ ]*\\) \\)\\2 /\\1/
ta
```

removes a word repeated at the start of a line (`go go go now` becomes `go now`). And `N` in a loop
gathers lines as long as a condition holds:

```
:a
/,$/{
    N
    s/,\\n/, /
    ba
}
```

joins each line that ends with a comma to the next one. When the condition may hold on the last line,
write the `N` as `$!N` **and loop with `t`, not `b`**: on the last line `$!N` reads nothing, the `s` fails
and `t` leaves the loop; with `b` the loop never ends (GNU's plain `N`, as above, prints the pattern space
and stops there). A loop whose substitution always matches never ends: run the first tries with
`timeout 5 sed ...`.

GNU sed accepts `:a;N;$!ba` on one line; POSIX seds want a newline after a label and after a `b` or `t`
with a label.
""": """

| commande | effet |
|---------|--------|
| `:ÉTIQUETTE` | une étiquette (un endroit du script) |
| `b ÉTIQUETTE` | aller à l'étiquette (`b` seul : à la fin du script, la fin du cycle) |
| `t ÉTIQUETTE` | aller à l'étiquette si une substitution a été faite depuis la lecture de la dernière ligne ou depuis le dernier branchement effectué par un `t` |
| `T ÉTIQUETTE` | **GNU** : aller à l'étiquette si **aucune** substitution n'a été faite |

Une étiquette et `t` font une **boucle** : répéter une substitution tant qu'elle change quelque chose, pour les
modifications qu'un seul `s///g` ne peut pas faire (chaque correspondance de `g` commence après la précédente ;
une boucle repart du début du résultat) :

```
:a
s/^\\(\\([^ ]*\\) \\)\\2 /\\1/
ta
```

supprime un mot répété au début d'une ligne (`go go go now` devient `go now`). Et `N` dans une boucle rassemble
des lignes tant qu'une condition est vraie :

```
:a
/,$/{
    N
    s/,\\n/, /
    ba
}
```

joint chaque ligne qui se termine par une virgule à la suivante. Quand la condition peut être vraie sur la
dernière ligne, écrivez le `N` sous la forme `$!N` **et bouclez avec `t`, pas avec `b`** : sur la dernière ligne,
`$!N` ne lit rien, le `s` échoue et `t` sort de la boucle ; avec `b`, la boucle ne s'arrête jamais (le `N` seul
de GNU, comme ci-dessus, affiche l'espace de travail et s'arrête là). Une boucle dont la substitution réussit
toujours ne s'arrête jamais : lancez les premiers essais avec `timeout 5 sed ...`.

GNU sed accepte `:a;N;$!ba` sur une seule ligne ; les sed POSIX veulent un saut de ligne après une étiquette, et
après un `b` ou un `t` suivi d'une étiquette.
""",
    "Reading and writing files": "Lire et écrire des fichiers",
    """

| command | effect |
|---------|--------|
| `r FILE` | at the end of the cycle, print the content of FILE (a missing FILE is silently ignored) |
| `R FILE` | **GNU**: print the next line of FILE (one more at each use) |
| `w FILE` | write the pattern space to FILE |
| `W FILE` | **GNU**: write the first line of the pattern space to FILE |
| `s/.../.../w FILE` | write the pattern space to FILE when the substitution was made |
| `F` | **GNU**: print the name of the input file |
| `e COMMAND`, flag `e` of `s` | **GNU**: run a command of the shell (never on data you do not trust) |

Every FILE of a `w` is **created empty when sed starts**, before any line is read, even when no line is
ever written to it; a relative name is relative to the current directory. `/dev/stdout` and
`/dev/stderr` are special names.

```
sed -n '/ sshd/w sshd.log' /var/log/syslog          # the lines of sshd into sshd.log
sed '/^<\\/main>/r footer.html' page.html           # footer.html inserted after the line </main>
```
""": """

| commande | effet |
|---------|--------|
| `r FICHIER` | à la fin du cycle, afficher le contenu de FICHIER (un FICHIER absent est ignoré sans message) |
| `R FICHIER` | **GNU** : afficher la ligne suivante de FICHIER (une de plus à chaque utilisation) |
| `w FICHIER` | écrire l'espace de travail dans FICHIER |
| `W FICHIER` | **GNU** : écrire la première ligne de l'espace de travail dans FICHIER |
| `s/.../.../w FICHIER` | écrire l'espace de travail dans FICHIER quand la substitution a été faite |
| `F` | **GNU** : afficher le nom du fichier d'entrée |
| `e COMMANDE`, drapeau `e` de `s` | **GNU** : exécuter une commande du shell (jamais sur des données auxquelles vous ne faites pas confiance) |

Chaque FICHIER d'un `w` est **créé vide au démarrage de sed**, avant la lecture de toute ligne, même quand aucune
ligne n'y est jamais écrite ; un nom relatif part du répertoire courant. `/dev/stdout` et `/dev/stderr` sont des
noms spéciaux.

```
sed -n '/ sshd/w sshd.log' /var/log/syslog          # les lignes de sshd dans sshd.log
sed '/^<\\/main>/r footer.html' page.html           # footer.html inséré après la ligne </main>
```
""",
    "sed in scripts": "sed dans des scripts",
    """

**An executable sed script** starts with a shebang naming sed and `-f` (the kernel adds the name of the
script after it): `#!/usr/bin/sed -f`, or `#!/usr/bin/sed -nf` for a script that needs `-n`. Made
executable (`chmod +x`), it runs as a command: `./clean.sed data.txt`. In a script file, a first line of
exactly `#n` also means `-n`.

**A shell script that calls sed** passes its arguments quoted: `sed -f prog.sed "$1"`. A command that the
system finds by its name lives in a directory of `$PATH` (`/usr/local/bin` for the administrator's own),
starts with `#!/bin/sh` and has the execute bit.

**A sed script written by sed.** When the changes come from data (a list of renames, the variables of a
template), one sed can write the commands that another one runs; `sed -f -` reads the script from its
standard input:

```
# renames.txt: lines OLD NEW (plain words)
sed 's/^\\([^ ]*\\) \\(.*\\)$/s|\\\\b\\1\\\\b|\\2|g/' renames.txt | sed -f - report.txt
```

The text that goes into the generated commands must be **escaped**:

- in a **replacement**, three characters are special: `\\`, `&` and the delimiter; put a backslash
  before each: `s/[\\/&]/\\\\&/g` (in a bracket expression, `\\` is a plain character, so `[\\/&]` is the
  set of the three);
- in a **regex**, more: `.` `*` `[` `]` `^` `$` `\\` and the delimiter (`s/[]\\/.*^$[]/\\\\&/g`);
- a newline cannot be written this way: such data needs another method.

Check a generated script by printing it (`sed -n '...' vars | cat -A`) before running it.
""": """

**Un script sed exécutable** commence par un shebang qui nomme sed et `-f` (le noyau ajoute le nom du script
à la suite) : `#!/usr/bin/sed -f`, ou `#!/usr/bin/sed -nf` pour un script qui a besoin de `-n`. Rendu exécutable
(`chmod +x`), il se lance comme une commande : `./clean.sed data.txt`. Dans un fichier de script, une première
ligne valant exactement `#n` signifie aussi `-n`.

**Un script shell qui appelle sed** lui passe ses arguments entre guillemets : `sed -f prog.sed "$1"`. Une
commande que le système trouve par son nom est placée dans un répertoire de `$PATH` (`/usr/local/bin` pour
celles de l'administrateur), commence par `#!/bin/sh` et a le droit d'exécution.

**Un script sed écrit par sed.** Quand les modifications viennent de données (une liste de renommages, les
variables d'un modèle), un sed peut écrire les commandes qu'un autre exécute ; `sed -f -` lit le script sur son
entrée standard :

```
# renames.txt : des lignes ANCIEN NOUVEAU (des mots simples)
sed 's/^\\([^ ]*\\) \\(.*\\)$/s|\\\\b\\1\\\\b|\\2|g/' renames.txt | sed -f - report.txt
```

Le texte qui entre dans les commandes générées doit être **échappé** :

- dans un **remplacement**, trois caractères sont spéciaux : `\\`, `&` et le délimiteur ; mettez une barre
  oblique inverse devant chacun : `s/[\\/&]/\\\\&/g` (dans une expression entre crochets, `\\` est un caractère
  ordinaire, donc `[\\/&]` est l'ensemble des trois) ;
- dans une **expression régulière**, davantage : `.` `*` `[` `]` `^` `$` `\\` et le délimiteur
  (`s/[]\\/.*^$[]/\\\\&/g`) ;
- un saut de ligne ne peut pas s'écrire ainsi : de telles données demandent une autre méthode.

Vérifiez un script généré en l'affichant (`sed -n '...' vars | cat -A`) avant de l'exécuter.
""",
    "Portability (going further)": "Portabilité (pour aller plus loin)",
    """

- **GNU** only: `T`, `R`, `W`, `F`, `e`, the flag `M`, `-z`, `-f -` on some systems, labels followed by `;`
  on the same line, and the printing `N` at the end of the input.
- macOS and BSD sed want each label, and each `b` / `t` with a label, at the end of a line (`-e ':a' -e
  'N' -e 'ba'`), and the text of `a`, `i`, `c` on the next line.
- busybox sed (BusyBox 1.37, run as `busybox sed` on the machines of this lab) has `N P D h H g G x b t`,
  `T`, `-E`, the flag `I` and the printing `N` at the end of the input; it has neither `R`, `W`, `F`, `e`,
  `Q`, the flag `M`, `-z` nor `--debug`, and `0,/re/` changes nothing there.
""": """

- **GNU** seulement : `T`, `R`, `W`, `F`, `e`, le drapeau `M`, `-z`, `-f -` sur certains systèmes, les
  étiquettes suivies de `;` sur la même ligne, et le `N` qui affiche l'espace de travail à la fin de l'entrée.
- Le sed de macOS et des BSD veut chaque étiquette, et chaque `b` / `t` suivi d'une étiquette, en fin de ligne
  (`-e ':a' -e 'N' -e 'ba'`), et le texte de `a`, `i`, `c` sur la ligne suivante.
- Le sed de busybox (BusyBox 1.37, lancé par `busybox sed` sur les machines de ce TP) a `N P D h H g G x b t`,
  `T`, `-E`, le drapeau `I` et le `N` qui affiche l'espace de travail à la fin de l'entrée ; il n'a ni `R`, `W`,
  `F`, `e`, `Q`, ni le drapeau `M`, ni `-z`, ni `--debug`, et `0,/re/` n'y change rien.
""",
    "Working method": "Méthode de travail",
    """

- Draw the two buffers on paper for the first three lines of the data: what each command leaves in the
  pattern space and in the hold space.
- `sed --debug` prints each command with the pattern space after it, and the hold space when a command
  changed it (`HOLD:`); `l` shows the newlines inside the pattern space as `\\n`.
- Test the edges: the first line (the hold space is empty), the last line (`$!N`), a file of one line, an
  empty file, empty lines at the start and at the end.
- `timeout 5 sed ...` stops a loop that never ends.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine and compares what
  they print with the expected output; `sed-check NAME` checks one script.
""": """

- Dessinez les deux tampons sur papier pour les trois premières lignes des données : ce que chaque commande
  laisse dans l'espace de travail et dans l'espace de réserve.
- `sed --debug` affiche chaque commande avec l'espace de travail qui en résulte, et l'espace de réserve quand
  une commande l'a modifié (`HOLD:`) ; `l` montre les sauts de ligne de l'espace de travail sous la forme `\\n`.
- Testez les cas limites : la première ligne (l'espace de réserve est vide), la dernière ligne (`$!N`), un
  fichier d'une seule ligne, un fichier vide, des lignes vides au début et à la fin.
- `timeout 5 sed ...` arrête une boucle qui ne se termine jamais.
- Sur les machines de ce TP, `sed-check` lance vos scripts sur les données de la machine et compare ce qu'ils
  affichent avec la sortie attendue ; `sed-check NOM` vérifie un seul script.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | sed |
|------|-----|
| the line after each match | `/re/{n;p}` (with `-n`) |
| the first line matching, then stop | `/re/{p;q}` (with `-n`) |
| the number of each matching line | `/re/=` (with `-n`) |
| the last two lines (as `tail -n 2`) | `$!N;$!D` |
| join the lines two by two | `$!N;s/\\n/ /` |
| join all the lines | `:a;$!N;s/\\n/ /;ta`, or **GNU** `sed -z 's/\\n/ /g;s/ $/\\n/'` |
| a window of two lines | `$!N; ...; P;D` |
| repeat until nothing changes | `:a;s/.../.../;ta` |
| write lines to a file | `/re/w FILE` |
| a script run as a command | `#!/usr/bin/sed -f` and `chmod +x` |
""": """

| objectif | sed |
|------|-----|
| la ligne qui suit chaque correspondance | `/re/{n;p}` (avec `-n`) |
| la première ligne qui correspond, puis l'arrêt | `/re/{p;q}` (avec `-n`) |
| le numéro de chaque ligne qui correspond | `/re/=` (avec `-n`) |
| les deux dernières lignes (comme `tail -n 2`) | `$!N;$!D` |
| joindre les lignes deux par deux | `$!N;s/\\n/ /` |
| réunir toutes les lignes | `:a;$!N;s/\\n/ /;ta`, ou avec **GNU** `sed -z 's/\\n/ /g;s/ $/\\n/'` |
| une fenêtre de deux lignes | `$!N; ...; P;D` |
| répéter jusqu'à ce que rien ne change | `:a;s/.../.../;ta` |
| écrire des lignes dans un fichier | `/re/w FICHIER` |
| un script lancé comme une commande | `#!/usr/bin/sed -f` et `chmod +x` |
""",
    "Part 1: solution (the four scripts of logs).": "Partie 1 : solution (les quatre scripts de la machine logs).",
    "Part 2: solution (the four scripts of build).": "Partie 2 : solution (les quatre scripts de la machine build).",
    "Part 3: solution (render and split.sed on ops).": "Partie 3 : solution (render et split.sed sur ops).",
    "Bonus: solution (the two scripts of the bonus on ops).": "Bonus : solution (les deux scripts du bonus sur ops).",
    "Reference solution: every script of every part and of the bonus.": "Solution de référence : tous les scripts de toutes les parties et du bonus.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Only the script `render` of part 3 needs root here, to be written in `/usr/local/bin`. Nobody can log in as
root here: its password is locked.

In each part you write **sed scripts**, in files of `/home/admin/sed` on the machine of the part (and one shell
script, `/usr/local/bin/render`):

| machine | address | data | scripts |
|---------|---------|------|---------|
| `logs` | {logs} | `/var/log/deploy.log` and `deploy.log.1`, `/var/log/kern.log`, `/etc/app/app.ini`, `/var/log/auth.log` and `auth.log.1` | part 1: `tac.sed`, `before.sed`, `prefix.sed`, `last.sed` |
| `build` | {build} | `/srv/build/Dockerfile`, `/srv/build/README.txt`, `/srv/build/people.ldif`, `/srv/build/stats.txt` | part 2: `join.sed`, `squeeze.sed`, `unfold.sed`, `thousands.sed` |
| `ops` | {ops} | `/srv/deploy/vars.env`, `/srv/deploy/site.conf.tmpl`, `/var/log/app/app.log`, `/srv/deploy/inventory.txt`, `/srv/deploy/NOTES.txt` | part 3: `/usr/local/bin/render`, `split.sed`; bonus: `uniq.sed`, `paragraphs.sed` |

Each question gives the command line that runs the script, what it must print and the cases it must
handle. On each machine, `sed-check` runs your scripts on the data of the machine, which hold these
cases, and compares what they print with the expected output (in `/home/admin/sed/expected`); `sed-check tac`
checks one script. It runs `tac.sed` and `last.sed` on two files each (`deploy.log` and `deploy.log.1`,
`auth.log` and `auth.log.1`), and stops a script after 5 seconds (exit status 124: a loop that never
ends).

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is.

The values of your session: `before.sed` looks for `{word}`; `last.sed` for the logins of `{user}`;
`paragraphs.sed` for `{topic}`.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Seul le script `render` de la partie 3 a besoin de root ici, pour être écrit dans `/usr/local/bin`. Personne
ne peut se connecter en root ici : son mot de passe est verrouillé.

Dans chaque partie, vous écrivez des **scripts sed**, dans des fichiers de `/home/admin/sed` sur la machine de la
partie (et un script shell, `/usr/local/bin/render`) :

| machine | adresse | données | scripts |
|---------|---------|------|---------|
| `logs` | {logs} | `/var/log/deploy.log` et `deploy.log.1`, `/var/log/kern.log`, `/etc/app/app.ini`, `/var/log/auth.log` et `auth.log.1` | partie 1 : `tac.sed`, `before.sed`, `prefix.sed`, `last.sed` |
| `build` | {build} | `/srv/build/Dockerfile`, `/srv/build/README.txt`, `/srv/build/people.ldif`, `/srv/build/stats.txt` | partie 2 : `join.sed`, `squeeze.sed`, `unfold.sed`, `thousands.sed` |
| `ops` | {ops} | `/srv/deploy/vars.env`, `/srv/deploy/site.conf.tmpl`, `/var/log/app/app.log`, `/srv/deploy/inventory.txt`, `/srv/deploy/NOTES.txt` | partie 3 : `/usr/local/bin/render`, `split.sed` ; bonus : `uniq.sed`, `paragraphs.sed` |

Chaque question donne la ligne de commande qui lance le script, ce qu'il doit afficher et les cas qu'il doit
traiter. Sur chaque machine, `sed-check` lance vos scripts sur les données de la machine, qui contiennent ces
cas, et compare ce qu'ils affichent avec la sortie attendue (dans `/home/admin/sed/expected`) ; `sed-check tac`
vérifie un seul script. Il lance `tac.sed` et `last.sed` sur deux fichiers chacun (`deploy.log` et
`deploy.log.1`, `auth.log` et `auth.log.1`), et arrête un script au bout de 5 secondes (code de retour 124 :
une boucle qui ne se termine jamais).

L'évaluation n'utilise pas ces données : elle lance chaque script sur **deux autres fichiers du même format**,
écrits pour l'évaluation et supprimés ensuite, qui contiennent les cas que la question cite. La sortie est
comparée **exactement**, ligne par ligne : les lignes vides et les blancs comptent. Un script obtient ses points
quand les deux sorties sont justes, la moitié quand une seule l'est.

Les valeurs de votre session : `before.sed` cherche `{word}` ; `last.sed`, les connexions de `{user}` ;
`paragraphs.sed`, `{topic}`.
""",
    """
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part (render
with mode 755), `final` all of them. Each evaluation runs one test per machine: it writes two hidden
inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases each
question names), runs every script on both with `timeout 5` and the command line of its question,
compares the output exactly with the Python reference of the lab and removes the directory. `render` runs
as `sh /usr/local/bin/render` on two pairs of files, then as `render` on the first pair (its own element,
2 points); `split.sed` runs in the work directory, which then shows the two files it wrote.
""": """
**Pour l'enseignant.** Chaque question se termine par son script de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les scripts d'une partie (render avec
le mode 755), `final` tous les scripts. Chaque évaluation lance un test par machine : il écrit, pour chaque
script, deux fichiers cachés de l'évaluation dans `/tmp/sre-check.XXXXXX` (tirés des données du projet, avec les
cas que cite chaque question), exécute chaque script sur les deux avec `timeout 5` et la ligne de commande de sa
question, compare exactement la sortie avec la référence Python du TP et supprime le répertoire. `render` est
lancé sous la forme `sh /usr/local/bin/render` sur deux paires de fichiers, puis sous la forme `render` sur la
première paire (son propre élément, 2 points) ; `split.sed` s'exécute dans le répertoire de travail, qui montre
ensuite les deux fichiers qu'il a écrits.
""",
    "Part 1 - The hold space": "Partie 1 - L'espace de réserve",
    "The hold space (on logs)": "L'espace de réserve (sur logs)",
    """
Sections @@ref:buffers@@ and @@ref:hold@@ of the Informations tab. On `logs`, write the four scripts below in
`/home/admin/sed`, then check them with `sed-check`.
""": """
Sections @@ref:buffers@@ et @@ref:hold@@ de l'onglet Informations. Sur `logs`, écrivez les quatre scripts
ci-dessous dans `/home/admin/sed`, puis vérifiez-les avec `sed-check`.
""",
    """
**Hint 1.** The cycle and the two buffers are in section @@ref:buffers@@, `h`, `H`, `g`, `G` and `x`
with their classic uses in section @@ref:hold@@, the ways to see the buffers in section @@ref:method@@.
The outputs to obtain are in `/home/admin/sed/expected`.
""": """
**Indice 1.** Le cycle et les deux espaces sont dans la section @@ref:buffers@@, `h`, `H`, `g`, `G` et
`x` avec leurs usages classiques dans la section @@ref:hold@@, les moyens de voir les deux espaces dans
la section @@ref:method@@. Les sorties à obtenir sont dans `/home/admin/sed/expected`.
""",
    """
**Hint 2.**

- Write on paper what the pattern space and the hold space hold after each command, for the first three
  lines of the file.
- An empty line too many at the start or at the end of the output comes from line 1, where the hold
  space is still empty.
- `tac.sed` and `prefix.sed` run without `-n`: what you do not delete is printed. `before.sed` and
  `last.sed` run with `-n`: only `p` prints.
- `sed --debug` prints the pattern space after `PATTERN:` and, when a command has changed it, the hold
  space after `HOLD:`.
""": """
**Indice 2.**

- Écrivez sur papier ce que contiennent l'espace de travail et l'espace de réserve après chaque
  commande, pour les trois premières lignes du fichier.
- Une ligne vide de trop au début ou à la fin de la sortie vient de la ligne 1, où l'espace de réserve
  est encore vide.
- `tac.sed` et `prefix.sed` sont lancés sans `-n` : ce que vous ne supprimez pas s'affiche. `before.sed`
  et `last.sed` sont lancés avec `-n` : seul `p` affiche.
- `sed --debug` affiche l'espace de travail après `PATTERN:` et, quand une commande l'a changé, l'espace
  de réserve après `HOLD:`.
""",
    """
**Hint 3.** Look at the buffers on a file of three lines; `l` shows a newline as `\\n` and the end as
`$`:

```
printf 'a\\nb\\nc\\n' > /tmp/abc
sed -n 'x;l' /tmp/abc
sed -n 'H;${x;l}' /tmp/abc
sed --debug -n 'x;l' /tmp/abc
```

The second command shows the line before each line (nothing on line 1), the third one the lines
gathered, each after a newline. Then, after each script, `sed-check NAME`.
""": """
**Indice 3.** Regardez les deux espaces sur un fichier de trois lignes ; `l` montre un saut de ligne par
`\\n` et la fin par `$` :

```
printf 'a\\nb\\nc\\n' > /tmp/abc
sed -n 'x;l' /tmp/abc
sed -n 'H;${x;l}' /tmp/abc
sed --debug -n 'x;l' /tmp/abc
```

La deuxième commande montre la ligne qui précède chaque ligne (rien sur la ligne 1), la troisième les
lignes rassemblées, chacune après un saut de ligne. Ensuite, après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `logs`: two deployment logs (`tac`: several days, then one
line), two kernel logs (`before`: the word on line 1, then on the last line; two lines in a row in both),
two INI files (`prefix`: settings before the first section, then an empty section), two auth logs
(`last`: other lines after the last login, then the last login on the last line; a user whose name starts
with `{user}`).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `logs` : deux journaux de déploiement (`tac` :
plusieurs jours, puis une seule ligne), deux journaux du noyau (`before` : le mot sur la ligne 1, puis sur la
dernière ligne ; deux lignes consécutives dans les deux), deux fichiers INI (`prefix` : des paramètres avant la
première section, puis une section vide), deux journaux d'authentification (`last` : d'autres lignes après la
dernière connexion, puis la dernière connexion sur la dernière ligne ; un utilisateur dont le nom commence par
`{user}`).
""",
    "tac.sed: the newest first": "tac.sed : les plus récentes d'abord",
    """
Command: `sed -f /home/admin/sed/tac.sed FILE`, `FILE` a log such as `/var/log/deploy.log`, oldest line first.

Print the lines of the file in **reverse order**, the last one first, as the command `tac` does. Empty
lines are lines like the others. One file of the evaluation has a single line.
""": """
Commande : `sed -f /home/admin/sed/tac.sed FICHIER`, `FICHIER` étant un journal comme `/var/log/deploy.log`, la ligne la
plus ancienne en premier.

Affichez les lignes du fichier dans l'**ordre inverse**, la dernière en premier, comme le fait la commande
`tac`. Les lignes vides sont des lignes comme les autres. Un fichier de l'évaluation n'a qu'une seule ligne.
""",
    """
**Hint 1.** `G`, `h` and the way to guard a command on line 1 are in section @@ref:hold@@.
""": """
**Indice 1.** `G`, `h` et la manière d'éviter une commande sur la ligne 1 sont dans la section
@@ref:hold@@.
""",
    """
**Hint 2.**

- Each cycle builds "this line, then all the lines before it, the newest first": the hold space, which
  holds the lines before, is appended to the line, and the result is saved for the next cycle.
- An empty line too many at the end of the output: the hold space was appended on line 1 too, where it
  is empty.
- Every step is printed, longer and longer: delete the pattern space on every line but the last one.
  This `d` ends the cycle, so the copy to the hold space comes before it.
""": """
**Indice 2.**

- Chaque cycle construit « cette ligne, puis toutes celles d'avant, la plus récente en premier » :
  l'espace de réserve, qui contient les lignes d'avant, est ajouté à la ligne, et le résultat est gardé
  pour le cycle suivant.
- Une ligne vide de trop à la fin de la sortie : l'espace de réserve a été ajouté aussi sur la ligne 1,
  où il est vide.
- Toutes les étapes s'affichent, de plus en plus longues : supprimez l'espace de travail sur chaque
  ligne sauf la dernière. Ce `d` termine le cycle, la copie dans l'espace de réserve vient donc avant
  lui.
""",
    """
**Hint 3.** On `logs`, in `/home/admin/sed/tac.sed`:

```
{program}```

then `sed-check tac`.
""": """
**Indice 3.** Sur `logs`, dans `/home/admin/sed/tac.sed` :

```
{program}```

puis `sed-check tac`.
""",
    """
**Solution.** The hold space gathers the lines read so far, newest first: each line gets the hold space
appended (`G`, not on line 1, where it is empty), the result goes back to the hold space (`h`), and only
the last line, which holds them all, is printed:

```
{program}```
""": """
**Solution.** L'espace de réserve rassemble les lignes lues jusque-là, la plus récente en premier : on ajoute
l'espace de réserve à chaque ligne (`G`, sauf sur la ligne 1, où il est vide), le résultat retourne dans
l'espace de réserve (`h`), et seule la dernière ligne, qui les contient toutes, est affichée :

```
{program}```
""",
    "tac.sed: the lines in reverse order": "tac.sed : les lignes dans l'ordre inverse",
    "before.sed: what happened just before": "before.sed : ce qui s'est passé juste avant",
    """
Command: `sed -n -f /home/admin/sed/before.sed FILE`, `FILE` a kernel log such as `/var/log/kern.log`.

For each line that holds the text `{word}`, print **the line before it**, then the line itself. When
two such lines follow each other, the first one is printed again before the second one, as its line before;
a line of the file may be printed twice. A line `{word}` on line 1 has no line before it: it is printed
alone (no empty line before it). In the files of the evaluation, `{word}` is on line 1 in one, on the
last line in the other, and on two lines in a row in both.
""": """
Commande : `sed -n -f /home/admin/sed/before.sed FICHIER`, `FICHIER` étant un journal du noyau comme
`/var/log/kern.log`.

Pour chaque ligne qui contient le texte `{word}`, affichez **la ligne qui la précède**, puis la ligne
elle-même. Quand deux telles lignes se suivent, la première est affichée de nouveau avant la seconde, comme sa
ligne précédente ; une ligne du fichier peut être affichée deux fois. Si `{word}` est sur la ligne 1, celle-ci
n'a pas de ligne avant elle : elle est affichée seule (sans ligne vide avant elle). Dans
les fichiers de l'évaluation, `{word}` est sur la ligne 1 dans l'un, sur la dernière ligne dans l'autre, et
sur deux lignes consécutives dans les deux.
""",
    """
**Hint 1.** `h`, `x` and the first classic use ("the line before the last one") are in section
@@ref:hold@@.
""": """
**Indice 1.** `h`, `x` et le premier usage classique (l'avant-dernière ligne) sont dans la section
@@ref:hold@@.
""",
    """
**Hint 2.**

- **Every** line, not only those that match, is copied to the hold space, as the last command of the
  script: at the next cycle, the hold space is the line before.
- On a line that holds `{word}`: exchange the two spaces, print, exchange them back, print.
- An empty line at the start of the output: the first of these two prints ran on line 1.
- The line printed before a match is not the right one: a `d` or a `b` in the block has skipped the
  copy.
""": """
**Indice 2.**

- **Chaque** ligne, et pas seulement celles qui correspondent, est copiée dans l'espace de réserve par
  la dernière commande du script : au cycle suivant, l'espace de réserve est la ligne d'avant.
- Sur une ligne qui contient `{word}` : échangez les deux espaces, affichez, échangez-les de nouveau,
  affichez.
- Une ligne vide au début de la sortie : le premier de ces deux affichages a eu lieu sur la ligne 1.
- La ligne affichée avant une correspondance n'est pas la bonne : un `d` ou un `b` dans le bloc a fait
  sauter la copie.
""",
    """
**Hint 3.** On `logs`, in `/home/admin/sed/before.sed`:

```
{program}```

then `sed-check before`.
""": """
**Indice 3.** Sur `logs`, dans `/home/admin/sed/before.sed` :

```
{program}```

puis `sed-check before`.
""",
    """
**Solution.** Every line goes to the hold space (`h`, last), so when a line matches, the hold space is
the line before it: exchanged, printed (not on line 1, where the hold space is empty), exchanged back,
and the line printed:

```
{program}```
""": """
**Solution.** Chaque ligne va dans l'espace de réserve (`h`, en dernier), si bien que lorsqu'une ligne
correspond, l'espace de réserve contient la ligne qui la précède : il est échangé, affiché (sauf sur la ligne 1,
où l'espace de réserve est vide), échangé de nouveau, puis la ligne est affichée :

```
{program}```
""",
    "before.sed: each match after the line before it": "before.sed : chaque correspondance après la ligne qui la précède",
    "prefix.sed: flatten an INI file": "prefix.sed : aplatir un fichier INI",
    """
Command: `sed -f /home/admin/sed/prefix.sed FILE`, `FILE` an INI file such as `/etc/app/app.ini`: settings
`name=value`, section headers `[section]`, comment lines starting with `;` or `#`, empty lines.

Print each setting prefixed by the name of its section and a dot: in the section `[cache]`,
`size=64` is printed `cache.size=64`. A setting before the first section is printed as it is. The headers,
the comments and the empty lines are not printed.

The files of the evaluation have settings before the first section (in one of them), an empty section, a
section name with a dot (`[web.front]`, printed `web.front.port=80`), and values that hold `=` and `]`.
""": """
Commande : `sed -f /home/admin/sed/prefix.sed FICHIER`, `FICHIER` étant un fichier INI comme `/etc/app/app.ini` : des
paramètres `name=value`, des en-têtes de section `[section]`, des lignes de commentaire commençant par `;` ou
`#`, des lignes vides.

Affichez chaque paramètre précédé du nom de sa section et d'un point : dans la section `[cache]`, `size=64`
s'affiche `cache.size=64`. Un paramètre placé avant la première section est affiché tel quel. Les en-têtes, les
commentaires et les lignes vides ne sont pas affichés.

Les fichiers de l'évaluation ont des paramètres avant la première section (dans l'un d'eux), une section vide,
un nom de section contenant un point (`[web.front]`, affiché `web.front.port=80`), et des valeurs qui
contiennent `=` et `]`.
""",
    """
**Hint 1.** The last item of section @@ref:hold@@: a value carried from line to line, fetched with
`G`, and the substitution that swaps the two parts around `\\n`.
""": """
**Indice 1.** Le dernier point de la section @@ref:hold@@ : une valeur portée de ligne en ligne, reprise
avec `G`, et la substitution qui échange les deux parties autour de `\\n`.
""",
    """
**Hint 2.**

- In this order: the comments (`;` **and** `#`) and the empty lines deleted; the headers; all that is
  left is a setting.
- On a header, keep only the name, **with the dot after it**, copy it to the hold space, then delete the
  line. With the dot added on the settings instead, a setting before the first section would start with
  a dot.
- After `G`, a setting is followed by a newline and the prefix: swap the two parts, without the newline.
- A header starts with `[` **and** ends with `]`: `\\[` and `\\]` in the regex. A value may hold a `]`.
""": """
**Indice 2.**

- Dans cet ordre : les commentaires (`;` **et** `#`) et les lignes vides supprimés ; les en-têtes ; tout
  ce qui reste est un paramètre.
- Sur un en-tête, ne gardez que le nom, **suivi du point**, copiez-le dans l'espace de réserve, puis
  supprimez la ligne. Avec le point ajouté sur les paramètres, un paramètre placé avant la première
  section commencerait par un point.
- Après `G`, un paramètre est suivi d'un saut de ligne et du préfixe : échangez les deux parties, sans
  le saut de ligne.
- Un en-tête commence par `[` **et** se termine par `]` : `\\[` et `\\]` dans l'expression régulière. Une
  valeur peut contenir un `]`.
""",
    """
**Hint 3.** On `logs`, in `/home/admin/sed/prefix.sed`:

```
{program}```

then `sed-check prefix`.
""": """
**Indice 3.** Sur `logs`, dans `/home/admin/sed/prefix.sed` :

```
{program}```

puis `sed-check prefix`.
""",
    """
**Solution.** A header puts `section.` in the hold space and is deleted; each setting gets the hold space
appended (`G`), and the substitution puts the part after the newline first. Before any section the hold
space is empty, so the setting stays as it is:

```
{program}```
""": """
**Solution.** Un en-tête met `section.` dans l'espace de réserve et est supprimé ; on ajoute l'espace de réserve
à chaque paramètre (`G`), et la substitution place en tête la partie qui suit le saut de ligne. Avant toute
section, l'espace de réserve est vide, donc le paramètre reste tel quel :

```
{program}```
""",
    "prefix.sed: section.name=value, the section kept in the hold space": "prefix.sed : section.name=value, la section gardée dans l'espace de réserve",
    "last.sed: the last login of a user": "last.sed : la dernière connexion d'un utilisateur",
    """
Command: `sed -n -f /home/admin/sed/last.sed FILE`, `FILE` an auth log of sshd such as `/var/log/auth.log`.

Print the **last** line that records a login of `{user}`: a line holding `Accepted`, then later
` for {user} from ` (`... sshd[612]: Accepted publickey for {user} from 198.51.100.7 port 51234 ssh2`).
The files of the evaluation have failed logins of `{user}` (`Failed password for {user}`), logins of a user
whose name starts with `{user}`, and in one of them the last login of `{user}` is the last line of the file.
""": """
Commande : `sed -n -f /home/admin/sed/last.sed FICHIER`, `FICHIER` étant un journal d'authentification de sshd comme
`/var/log/auth.log`.

Affichez la **dernière** ligne qui enregistre une connexion de `{user}` : une ligne contenant `Accepted`, puis
plus loin ` for {user} from ` (`... sshd[612]: Accepted publickey for {user} from 198.51.100.7 port 51234 ssh2`).
Les fichiers de l'évaluation contiennent des connexions échouées de `{user}` (`Failed password for {user}`), des
connexions d'un utilisateur dont le nom commence par `{user}`, et dans l'un d'eux la dernière connexion de
`{user}` est la dernière ligne du fichier.
""",
    """
**Hint 1.** The classic use "the last line that starts with `Disk `" of section @@ref:hold@@, and the
test `/./p` of the same section.
""": """
**Indice 1.** L'usage classique sur la dernière ligne qui commence par `Disk ` de la section
@@ref:hold@@, et le test `/./p` de la même section.
""",
    """
**Hint 2.**

- Each login replaces the one kept in the hold space; nothing is printed before the last line of the
  file.
- `/var/log/auth.log.1` ends with a login of `{user}`: the command that keeps a login must stand
  **before** the block of the last line.
- The address holds `Accepted`, then ` for {user} from ` with its spaces: without `Accepted`, a failed
  login is kept; without the space after the name, a user whose name starts with `{user}` is.
""": """
**Indice 2.**

- Chaque connexion remplace celle que garde l'espace de réserve ; rien ne s'affiche avant la dernière
  ligne du fichier.
- `/var/log/auth.log.1` se termine par une connexion de `{user}` : la commande qui garde une connexion
  doit être **avant** le bloc de la dernière ligne.
- L'adresse contient `Accepted`, puis ` for {user} from ` avec ses espaces : sans `Accepted`, c'est un
  échec de connexion qui est gardé ; sans l'espace après le nom, un utilisateur dont le nom commence par
  `{user}`.
""",
    """
**Hint 3.** On `logs`, in `/home/admin/sed/last.sed`:

```
{program}```

then `sed-check last`.
""": """
**Indice 3.** Sur `logs`, dans `/home/admin/sed/last.sed` :

```
{program}```

puis `sed-check last`.
""",
    """
**Solution.** Each login of `{user}` replaces the hold space; on the last line, the hold space is
printed (`/./`: not when it is empty):

```
{program}```
""": """
**Solution.** Chaque connexion de `{user}` remplace l'espace de réserve ; sur la dernière ligne, l'espace de
réserve est affiché (`/./` : pas quand il est vide) :

```
{program}```
""",
    "last.sed: the last matching line": "last.sed : la dernière ligne qui correspond",
    "Part 2 - Several lines and loops": "Partie 2 - Plusieurs lignes et boucles",
    "Several lines and loops (on build)": "Plusieurs lignes et boucles (sur build)",
    """
Sections @@ref:multiline@@ and @@ref:branch@@. On `build`, write the four scripts below in `/home/admin/sed`;
each is run as `sed -f /home/admin/sed/NAME.sed FILE`.
""": """
Sections @@ref:multiline@@ et @@ref:branch@@. Sur `build`, écrivez les quatre scripts ci-dessous dans
`/home/admin/sed` ; chacun est lancé sous la forme `sed -f /home/admin/sed/NOM.sed FICHIER`.
""",
    """
**Hint 1.** `N`, `P`, `D` and the sliding window are in section @@ref:multiline@@, the labels, `t` and
the loops that end in section @@ref:branch@@. The data are in `/srv/build`.
""": """
**Indice 1.** `N`, `P`, `D` et la fenêtre glissante sont dans la section @@ref:multiline@@, les
étiquettes, `t` et les boucles qui se terminent dans la section @@ref:branch@@. Les données sont dans
`/srv/build`.
""",
    """
**Hint 2.**

- `exit status 124 (expected 0)` in `sed-check`: the script was stopped after 5 seconds, a loop never
  ends. By hand, start your tries with `timeout 5 sed ...`.
- A regex sees a newline only after `N` has put one into the pattern space: `\\n` in the regex of an `s`
  alone on a line never matches.
- Try the last line of each file: `N` has nothing to read there, `$!N` skips it.
""": """
**Indice 2.**

- `exit status 124 (expected 0)` dans `sed-check` : le script a été arrêté après 5 secondes, une boucle
  ne se termine jamais. À la main, commencez vos essais par `timeout 5 sed ...`.
- Une expression régulière ne voit un saut de ligne qu'après un `N` qui l'a mis dans l'espace de
  travail : le `\\n` d'un `s` seul sur une ligne ne correspond jamais.
- Essayez la dernière ligne de chaque fichier : `N` n'a plus rien à y lire, `$!N` le saute.
""",
    """
**Hint 3.** On `build`, the ends of lines and the tabs of the data, then a window of two lines that
slides over three lines:

```
cat -A /srv/build/Dockerfile
cat -A /srv/build/README.txt
printf '1\\n2\\n3\\n' | sed -n '$!N;l;D'
```

The last command prints `1\\n2$`, `2\\n3$`, then `3$`. After each script, `sed-check NAME`.
""": """
**Indice 3.** Sur `build`, les fins de ligne et les tabulations des données, puis une fenêtre de deux
lignes qui glisse sur trois lignes :

```
cat -A /srv/build/Dockerfile
cat -A /srv/build/README.txt
printf '1\\n2\\n3\\n' | sed -n '$!N;l;D'
```

La dernière commande affiche `1\\n2$`, `2\\n3$`, puis `3$`. Après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `build`: two Dockerfiles (`join`: commands on up to five
lines, indented by spaces and tabs, a backslash inside a line, a backslash on the last line in the
second), two texts (`squeeze`: empty lines first in the first, last in the second, a line of blanks),
two LDIF files (`unfold`: two folds in a line, a continuation that starts with two spaces, the last
line a continuation in the second), two statistics files (`thousands`).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `build` : deux Dockerfiles (`join` : des
commandes sur cinq lignes au plus, indentées par des espaces et des tabulations, une barre oblique inverse au
milieu d'une ligne, une barre oblique inverse sur la dernière ligne dans le second), deux textes (`squeeze` : des
lignes vides au début dans le premier, à la fin dans le second, une ligne de blancs), deux fichiers LDIF
(`unfold` : une ligne pliée deux fois, une continuation qui commence par deux espaces, la dernière ligne une
continuation dans le second), deux fichiers de statistiques (`thousands`).
""",
    "join.sed: continued lines": "join.sed : les lignes continuées",
    """
`FILE` is a file such as `/srv/build/Dockerfile`, where a line that ends with a backslash `\\` goes on
on the next line.

Join each line that ends with `\\` to the next one: the backslash, the newline and the blanks (spaces
and tabs) at the start of the next line become **one space**; a command continued on several lines becomes
one line. `RUN a && \\` then `    b` gives `RUN a &&  b` (the space before the backslash stays).

A backslash elsewhere than at the end of a line stays, and so does a backslash at the end of the **last**
line of the file (there is no next line), which is the case in one file of the evaluation.
""": """
`FICHIER` est un fichier comme `/srv/build/Dockerfile`, où une ligne qui se termine par une barre oblique inverse
`\\` se poursuit sur la ligne suivante.

Joignez chaque ligne qui se termine par `\\` à la suivante : la barre oblique inverse, le saut de ligne et les
blancs (espaces et tabulations) au début de la ligne suivante deviennent **une seule espace** ; une commande
poursuivie sur plusieurs lignes devient une seule ligne. `RUN a && \\` puis `    b` donne `RUN a &&  b`
(l'espace avant la barre oblique inverse reste).

Une barre oblique inverse ailleurs qu'en fin de ligne reste, de même qu'une barre oblique inverse à la fin de la
**dernière** ligne du fichier (il n'y a pas de ligne suivante), ce qui est le cas dans un fichier de
l'évaluation.
""",
    """
**Hint 1.** The loop that joins the lines ending with a comma, and the paragraph after it on the last
line, are in section @@ref:branch@@.
""": """
**Indice 1.** La boucle qui joint les lignes terminées par une virgule, et le paragraphe qui la suit sur
la dernière ligne, sont dans la section @@ref:branch@@.
""",
    """
**Hint 2.**

- In a regex, a literal backslash is `\\\\`: "ends with a backslash" is `/\\\\$/`.
- After the next line is appended, replace the backslash, the newline and the blanks that follow (spaces
  **and** tabs) by one space, then start again: the line just joined may end with a backslash too.
- Only two lines of a longer command are joined: the jump back to the label is missing.
- `exit status 124`: the `Dockerfile` ends with a backslash, where there is nothing to append. A `b`
  goes back for ever; a `t` goes back only when the `s` has changed something.
""": """
**Indice 2.**

- Dans une expression régulière, une barre oblique inverse littérale est `\\\\` : « se termine par une
  barre oblique inverse » s'écrit `/\\\\$/`.
- Une fois la ligne suivante ajoutée, remplacez la barre oblique inverse, le saut de ligne et les blancs
  qui suivent (espaces **et** tabulations) par une espace, puis recommencez : la ligne qui vient d'être
  jointe peut se terminer elle aussi par une barre oblique inverse.
- Seules deux lignes d'une commande plus longue sont jointes : il manque le retour à l'étiquette.
- `exit status 124` : le `Dockerfile` se termine par une barre oblique inverse, où il n'y a rien à
  ajouter. Un `b` y retourne sans fin ; un `t` ne retourne que si le `s` a changé quelque chose.
""",
    """
**Hint 3.** On `build`, in `/home/admin/sed/join.sed`:

```
{program}```

then `sed-check join`.
""": """
**Indice 3.** Sur `build`, dans `/home/admin/sed/join.sed` :

```
{program}```

puis `sed-check join`.
""",
    """
**Solution.** A loop: while the pattern space ends with a backslash, append the next line (`$!N`: not
after the last line), replace the backslash, the newline and the blanks by a space, and start again:

```
{program}```
""": """
**Solution.** Une boucle : tant que l'espace de travail se termine par une barre oblique inverse, ajoutez la
ligne suivante (`$!N` : pas après la dernière ligne), remplacez la barre oblique inverse, le saut de ligne et les
blancs par une espace, et recommencez :

```
{program}```
""",
    "join.sed: N in a loop with t": "join.sed : N dans une boucle avec t",
    "squeeze.sed: one empty line at most": "squeeze.sed : une ligne vide au plus",
    """
`FILE` is a text such as `/srv/build/README.txt`. Print it with each run of **empty lines** replaced by
one empty line, as `cat -s` does. An empty line has nothing on it: a line of blanks is not empty and
stays. In the files of the evaluation, one starts with empty lines, the other ends with them: there too
one empty line stays.
""": """
`FICHIER` est un texte comme `/srv/build/README.txt`. Affichez-le en remplaçant chaque suite de **lignes vides**
par une seule ligne vide, comme le fait `cat -s`. Une ligne vide ne contient rien : une ligne de blancs n'est
pas vide et reste. Dans les fichiers de l'évaluation, l'un commence par des lignes vides, l'autre se termine par
des lignes vides : là aussi, une ligne vide reste.
""",
    """
**Hint 1.** `N` and `D` in the table of section @@ref:multiline@@; what `N` does on the last line in
section @@ref:buffers@@.
""": """
**Indice 1.** `N` et `D` dans le tableau de la section @@ref:multiline@@ ; ce que fait `N` sur la
dernière ligne, dans la section @@ref:buffers@@.
""",
    """
**Hint 2.**

- Two commands are enough. An empty line takes the next line with it; when that one is empty too, the
  pattern space ends with a newline.
- `D` then drops the first empty line and starts again with the second one, without reading: a run of
  any length comes down to one line.
- `/^$/d` removes every empty line, the one to keep too.
- A line of blanks is not empty: `^$` and not `^[[:space:]]*$`. `cat -A /srv/build/README.txt` shows it.
""": """
**Indice 2.**

- Deux commandes suffisent. Une ligne vide prend avec elle la ligne suivante ; quand celle-ci est vide
  aussi, l'espace de travail se termine par un saut de ligne.
- `D` enlève alors la première ligne vide et recommence avec la seconde, sans rien lire : une suite de
  n'importe quelle longueur se réduit à une ligne.
- `/^$/d` supprime toutes les lignes vides, celle à garder aussi.
- Une ligne de blancs n'est pas vide : `^$` et non `^[[:space:]]*$`. `cat -A /srv/build/README.txt` la
  montre.
""",
    """
**Hint 3.** On `build`, in `/home/admin/sed/squeeze.sed`:

```
{program}```

then `sed-check squeeze`.
""": """
**Indice 3.** Sur `build`, dans `/home/admin/sed/squeeze.sed` :

```
{program}```

puis `sed-check squeeze`.
""",
    """
**Solution.** An empty line takes the next line with it; if that one is empty too, `D` drops the first
one and starts again with the second, without reading a new line:

```
{program}```
""": """
**Solution.** Une ligne vide emmène la ligne suivante avec elle ; si celle-ci est vide aussi, `D` supprime la
première et recommence avec la seconde, sans lire de nouvelle ligne :

```
{program}```
""",
    "squeeze.sed: N and D": "squeeze.sed : N et D",
    "unfold.sed: LDIF continuation lines": "unfold.sed : les lignes de continuation LDIF",
    """
`FILE` is an LDIF file such as `/srv/build/people.ldif`. LDIF **folds** long lines: a line that starts
with **one space** is the continuation of the line before it. Unfold them: remove the newline and that one
space, so that each attribute is on one line again. Only one space is removed: a continuation line that
starts with two spaces keeps one (`description: a long` then `  text` gives `description: a long text`).

The files of the evaluation have lines folded twice, and in one of them the last line of the file is a
continuation line.
""": """
`FICHIER` est un fichier LDIF comme `/srv/build/people.ldif`. LDIF **plie** les lignes longues : une ligne qui
commence par **une espace** est la continuation de la ligne précédente. Dépliez-les : supprimez le saut de ligne et
cette unique espace, pour que chaque attribut soit de nouveau sur une seule ligne. Une seule espace est supprimée :
une ligne de continuation qui commence par deux espaces en garde une (`description: a long` puis `  text` donne
`description: a long text`).

Les fichiers de l'évaluation ont des lignes pliées deux fois, et dans l'un d'eux la dernière ligne du fichier
est une ligne de continuation.
""",
    """
**Hint 1.** The sliding window `$!N`, a test, then `P;D` is in section @@ref:multiline@@, the loop
with `t` in section @@ref:branch@@.
""": """
**Indice 1.** La fenêtre glissante `$!N`, un test, puis `P;D` est dans la section @@ref:multiline@@, la
boucle avec `t` dans la section @@ref:branch@@.
""",
    """
**Hint 2.**

- The next line is a continuation when the newline is followed by a space: remove these two characters,
  and no more. With `\\n *`, a line that starts with two spaces loses both.
- After a join, append one more line and test again: a line may be folded twice. This is a loop with
  `t`.
- When nothing was joined, the first line is complete: print it alone and keep the rest for the next
  cycle. `p` would print the two lines of the window.
""": """
**Indice 2.**

- La ligne suivante est une continuation quand le saut de ligne est suivi d'une espace : supprimez ces
  deux caractères, et rien de plus. Avec `\\n *`, une ligne qui commence par deux espaces perd les deux.
- Après une jonction, ajoutez encore une ligne et testez de nouveau : une ligne peut être pliée deux
  fois. C'est une boucle avec `t`.
- Quand rien n'a été joint, la première ligne est complète : affichez-la seule et gardez le reste pour
  le cycle suivant. `p` afficherait les deux lignes de la fenêtre.
""",
    """
**Hint 3.** On `build`, in `/home/admin/sed/unfold.sed`:

```
{program}```

then `sed-check unfold`.
""": """
**Indice 3.** Sur `build`, dans `/home/admin/sed/unfold.sed` :

```
{program}```

puis `sed-check unfold`.
""",
    """
**Solution.** A sliding window: the next line is appended, joined while it is a continuation (a loop for
the lines folded twice), then the first line is printed and the rest kept for the next cycle:

```
{program}```
""": """
**Solution.** Une fenêtre glissante : la ligne suivante est ajoutée, jointe tant que c'est une continuation
(une boucle pour les lignes pliées deux fois), puis la première ligne est affichée et le reste gardé pour le
cycle suivant :

```
{program}```
""",
    "unfold.sed: a sliding window with P and D": "unfold.sed : une fenêtre glissante avec P et D",
    "thousands.sed: readable numbers": "thousands.sed : des nombres lisibles",
    """
`FILE` holds statistics such as `/srv/build/stats.txt`. In every number (every run of **four digits or
more**, whatever is around it), put a comma every three digits from the right: `1234` gives `1,234`,
`9876543210` gives `9,876,543,210`; numbers of three digits or less stay. A line may hold several numbers,
at its start, at its end, between parentheses, or followed by letters (`the 1234567th request` gives
`the 1,234,567th request`).
""": """
`FICHIER` contient des statistiques, comme `/srv/build/stats.txt`. Dans chaque nombre (chaque suite de **quatre
chiffres ou plus**, quoi qu'il y ait autour), mettez une virgule tous les trois chiffres en partant de la
droite : `1234` donne `1,234`, `9876543210` donne `9,876,543,210` ; les nombres de trois chiffres ou moins
restent tels quels. Une ligne peut contenir plusieurs nombres, à son début, à sa fin, entre parenthèses, ou
suivis de lettres (`the 1234567th request` donne `the 1,234,567th request`).
""",
    """
**Hint 1.** The loop that repeats a substitution as long as it changes something is in section
@@ref:branch@@; the script runs without `-E`, so the groups are `\\(...\\)` and the counts `\\{3\\}`.
""": """
**Indice 1.** La boucle qui répète une substitution tant qu'elle change quelque chose est dans la
section @@ref:branch@@ ; le script est lancé sans `-E` : les groupes s'écrivent `\\(...\\)` et les nombres
de fois `\\{3\\}`.
""",
    """
**Hint 2.**

- One comma per turn, from the right: a digit, three digits, then the end of the line **or** a character
  that is no digit. The comma just added is such a character, so the next turn finds the group on its
  left.
- Three groups: the character that follows the number must come back in the replacement.
- `1234567` comes out as `1234,567`: `s///g` does not look again at what it has written; the loop does.
- `\\>` after the three digits misses `1234567th`: there is no end of word before a letter.
""": """
**Indice 2.**

- Une virgule par tour, à partir de la droite : un chiffre, trois chiffres, puis la fin de la ligne
  **ou** un caractère qui n'est pas un chiffre. La virgule qui vient d'être ajoutée est un tel
  caractère : le tour suivant trouve donc le groupe à sa gauche.
- Trois groupes : le caractère qui suit le nombre doit revenir dans le remplacement.
- `1234567` devient `1234,567` : `s///g` ne regarde pas de nouveau ce qu'il a écrit ; la boucle, si.
- `\\>` après les trois chiffres manque `1234567th` : il n'y a pas de fin de mot avant une lettre.
""",
    """
**Hint 3.** On `build`, in `/home/admin/sed/thousands.sed`:

```
{program}```

then `sed-check thousands`.
""": """
**Indice 3.** Sur `build`, dans `/home/admin/sed/thousands.sed` :

```
{program}```

puis `sed-check thousands`.
""",
    """
**Solution.** One comma per substitution, the rightmost group of three digits of a number first: a digit,
three digits, then the end of the line or a character that is no digit; the loop repeats until no comma
can be added (a single `s///g` adds one comma per number):

```
{program}```
""": """
**Solution.** Une virgule par substitution, en commençant par le groupe de trois chiffres le plus à droite d'un
nombre : un chiffre, trois chiffres, puis la fin de la ligne ou un caractère qui n'est pas un chiffre ; la boucle
se répète jusqu'à ce qu'aucune virgule ne puisse plus être ajoutée (un seul `s///g` ajoute une virgule par
nombre) :

```
{program}```
""",
    "thousands.sed: a substitution repeated with t": "thousands.sed : une substitution répétée avec t",
    "Part 3 - sed in scripts": "Partie 3 - sed dans des scripts",
    "sed in scripts (on ops)": "sed dans des scripts (sur ops)",
    """
Sections @@ref:files@@ and @@ref:scripts@@. `ops` deploys the sites: it fills templates and sorts the logs
of the application.
""": """
Sections @@ref:files@@ et @@ref:scripts@@. `ops` déploie les sites : elle remplit des modèles et trie les
journaux de l'application.
""",
    """
**Hint 1.** `w` and the files that it creates are in section @@ref:files@@; a command found by its
name, a sed script written by sed and the characters to escape are in section @@ref:scripts@@. The data
are in `/srv/deploy` and `/var/log/app/app.log`.
""": """
**Indice 1.** `w` et les fichiers qu'il crée sont dans la section @@ref:files@@ ; une commande trouvée
par son nom, un script sed écrit par sed et les caractères à échapper sont dans la section
@@ref:scripts@@. Les données sont dans `/srv/deploy` et `/var/log/app/app.log`.
""",
    """
**Hint 2.**

- `sed-check render` runs the command by its name: `exit status 126` with `Permission denied` means that
  the file has no execute bit.
- Read a generated script before you run it: the first sed alone, its output on the screen.
- A relative name after `w` is a file of the current directory: go to a new directory
  (`cd $(mktemp -d)`) for your tries.
""": """
**Indice 2.**

- `sed-check render` lance la commande par son nom : `exit status 126` avec `Permission denied` veut
  dire que le fichier n'est pas exécutable.
- Lisez un script engendré avant de l'exécuter : le premier sed seul, sa sortie à l'écran.
- Un nom relatif après `w` est un fichier du répertoire courant : allez dans un nouveau répertoire
  (`cd $(mktemp -d)`) pour vos essais.
""",
    """
**Hint 3.** On `ops`, the data of `render`, then two `w` commands of which the second one never
writes:

```
cat -A /srv/deploy/vars.env
cat /srv/deploy/site.conf.tmpl
cd $(mktemp -d)
printf 'a 1\\nb 2\\n' | sed -n -e '/^a/w a.log' -e '/^c/w c.log'
ls -l
```

`ls` shows both files, `c.log` empty. Then, after each script, `sed-check NAME`.
""": """
**Indice 3.** Sur `ops`, les données de `render`, puis deux commandes `w` dont la seconde n'écrit
jamais :

```
cat -A /srv/deploy/vars.env
cat /srv/deploy/site.conf.tmpl
cd $(mktemp -d)
printf 'a 1\\nb 2\\n' | sed -n -e '/^a/w a.log' -e '/^c/w c.log'
ls -l
```

`ls` montre les deux fichiers, `c.log` vide. Ensuite, après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `ops`: two pairs of variables and templates (`render`), two
logs (`split`: every level, then no WARN line).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `ops` : deux paires de variables et de modèles
(`render`), deux journaux (`split` : tous les niveaux, puis aucune ligne WARN).
""",
    "render: fill a template": "render : remplir un modèle",
    """
Write the shell script **`/usr/local/bin/render`**, a command run as `render VARS TEMPLATE`:

- `VARS` is a file of variables such as `/srv/deploy/vars.env`: lines `NAME=value` (the name made of
  capitals, digits and `_`; the value is everything after the first `=`), comment lines starting with
  `#`, empty lines;
- `TEMPLATE` is a file such as `/srv/deploy/site.conf.tmpl`, where `{{NAME}}` stands for the value of
  the variable `NAME`.

`render` prints the template with each `{{NAME}}` of a variable of `VARS` replaced by its value. A
`{{NAME}}` that is no variable of `VARS` stays as it is, and so do `{{ NAME }}` (with blanks) and a
name between single braces. The values hold characters that are special in a replacement of `s` (`/`, `&`, `\\`), and
`|`, `=` and spaces; a name may be the start of another name (`HOST` and `HOSTNAME`).

Do it with sed: a first sed writes, from `VARS`, one `s` command per variable, and a second sed runs these
commands on the template. The script starts with `#!/bin/sh` and is executable: the evaluation runs it as
`sh /usr/local/bin/render` on two pairs of files, then as `render` (by its name) on the first pair.
""": """
Écrivez le script shell **`/usr/local/bin/render`**, une commande lancée sous la forme `render VARS TEMPLATE` :

- `VARS` est un fichier de variables comme `/srv/deploy/vars.env` : des lignes `NAME=value` (le nom fait de
  majuscules, de chiffres et de `_` ; la valeur est tout ce qui suit le premier `=`), des lignes de commentaire
  commençant par `#`, des lignes vides ;
- `TEMPLATE` est un fichier comme `/srv/deploy/site.conf.tmpl`, où `{{NAME}}` tient la place de la valeur de la
  variable `NAME`.

`render` affiche le modèle en remplaçant chaque `{{NAME}}` d'une variable de `VARS` par sa valeur. Un
`{{NAME}}` qui n'est pas une variable de `VARS` reste tel quel, de même que `{{ NAME }}` (avec des blancs) et un
nom entre accolades simples. Les valeurs contiennent des caractères spéciaux dans un remplacement de `s` (`/`,
`&`, `\\`), ainsi que `|`, `=` et des espaces ; un nom peut être le début d'un autre nom (`HOST` et `HOSTNAME`).

Faites-le avec sed : un premier sed écrit, à partir de `VARS`, une commande `s` par variable, et un second sed
exécute ces commandes sur le modèle. Le script commence par `#!/bin/sh` et est exécutable : l'évaluation le
lance sous la forme `sh /usr/local/bin/render` sur deux paires de fichiers, puis sous la forme `render` (par son
nom) sur la première paire.
""",
    """
**Hint 1.** Section @@ref:scripts@@ has all the pieces: the example `renames.txt` with `sed -f -`, the
escape of a replacement, the first line and the execute bit of a command.
""": """
**Indice 1.** La section @@ref:scripts@@ a tous les éléments : l'exemple `renames.txt` avec `sed -f -`,
l'échappement d'un remplacement, la première ligne d'une commande et son droit d'exécution.
""",
    """
**Hint 2.**

- Aim: from the line `HOST=a/b`, the first sed writes `s/{host}/a\\/b/g`. With its two pairs of braces,
  this command does not touch `{hostname}`.
- Two `s` in the first sed: the special characters of the line escaped **first**, then the line
  rewritten as a command. In the other order, the slashes of the command would be escaped too. `-n` and
  the flag `p` leave the comments and the empty lines out.
- `unknown option` in the message of the second sed: a `/` of a value was not escaped. `{name}` in the
  middle of a value: its `&` was not.
- No `-E` for the second sed: `{braces}` would no longer be two plain characters.
""": """
**Indice 2.**

- But : à partir de la ligne `HOST=a/b`, le premier sed écrit `s/{host}/a\\/b/g`. Avec ses deux paires
  d'accolades, cette commande ne touche pas à `{hostname}`.
- Deux `s` dans le premier sed : **d'abord** les caractères spéciaux de la ligne échappés, puis la ligne
  réécrite en commande. Dans l'autre ordre, les barres obliques de la commande seraient échappées aussi.
  `-n` et le drapeau `p` écartent les commentaires et les lignes vides.
- `unknown option` dans le message du second sed : un `/` d'une valeur n'a pas été échappé. `{name}` au
  milieu d'une valeur : c'est son `&` qui ne l'a pas été.
- Pas de `-E` pour le second sed : `{braces}` n'y serait plus deux caractères ordinaires.
""",
    """
**Hint 3.** On `ops`, in a root shell (`sudo -i`), in `/usr/local/bin/render`:

```
{program}```

then:

```
chmod 755 /usr/local/bin/render
render /srv/deploy/vars.env /srv/deploy/site.conf.tmpl
sed-check render
```
""": """
**Indice 3.** Sur `ops`, dans un shell root (`sudo -i`), dans `/usr/local/bin/render` :

```
{program}```

puis :

```
chmod 755 /usr/local/bin/render
render /srv/deploy/vars.env /srv/deploy/site.conf.tmpl
sed-check render
```
""",
    """
**Solution.** The first sed escapes `\\`, `/` and `&` (the set `[\\/&]`), then turns each line
`NAME=value` into `s/{{{{NAME}}}}/value/g`; the second one reads that script on its standard input (`-f -`).
Write it in a root shell, then `chmod 755 /usr/local/bin/render`:

```
{program}```
""": """
**Solution.** Le premier sed échappe `\\`, `/` et `&` (l'ensemble `[\\/&]`), puis transforme chaque ligne
`NAME=value` en `s/{{{{NAME}}}}/value/g` ; le second lit ce script sur son entrée standard (`-f -`). Écrivez-le
dans un shell root, puis `chmod 755 /usr/local/bin/render` :

```
{program}```
""",
    "render: a sed script written by sed": "render : un script sed écrit par sed",
    "render run by its name (#!/bin/sh and the execute bit)": "render lancé par son nom (#!/bin/sh et le droit d'exécution)",
    "split.sed: one file per level": "split.sed : un fichier par niveau",
    """
Command: `sed -n -f /home/admin/sed/split.sed FILE`, `FILE` an application log such as `/var/log/app/app.log`:
lines `DATE TIME LEVEL message`.

Write the lines whose level (the third field) is `ERROR` into the file `errors.log`, and those whose level
is `WARN` into `warnings.log`, both in the **current directory**, in the order of the log; print nothing.
Both files must exist afterwards, even when no line goes into one of them (one file of the evaluation has
no WARN line). Messages of other levels may hold the words ERROR and WARN.

The evaluation runs the script in its work directory, then prints the two files.
""": """
Commande : `sed -n -f /home/admin/sed/split.sed FICHIER`, `FICHIER` étant un journal d'application comme
`/var/log/app/app.log` : des lignes `DATE TIME LEVEL message`.

Écrivez les lignes dont le niveau (le troisième champ) est `ERROR` dans le fichier `errors.log`, et celles dont
le niveau est `WARN` dans `warnings.log`, tous deux dans le **répertoire courant**, dans l'ordre du journal ;
n'affichez rien. Les deux fichiers doivent exister ensuite, même quand aucune ligne ne va dans l'un d'eux (un
fichier de l'évaluation n'a aucune ligne WARN). Les messages des autres niveaux peuvent contenir les mots ERROR
et WARN.

L'évaluation lance le script dans son répertoire de travail, puis affiche les deux fichiers.
""",
    """
**Hint 1.** The command `w FILE`, and when its file is created, are in section @@ref:files@@.
""": """
**Indice 1.** La commande `w FICHIER`, et le moment où son fichier est créé, sont dans la section
@@ref:files@@.
""",
    """
**Hint 2.**

- The level is the third field: describe the line from its start, two fields without space, each
  followed by a space, then the level and a space. `/ERROR/` also takes the messages that hold the word.
- The name of the file goes on to the end of the line: a `;`, a `}` or a comment written after it would
  be a part of the name.
- Nothing to do for a level without any line: sed creates both files when it starts.
""": """
**Indice 2.**

- Le niveau est le troisième champ : décrivez la ligne depuis son début, deux champs sans espace, suivis
  chacun d'une espace, puis le niveau et une espace. `/ERROR/` prend aussi les messages qui contiennent
  le mot.
- Le nom du fichier va jusqu'au bout de la ligne : un `;`, un `}` ou un commentaire écrit après lui
  ferait partie du nom.
- Rien à faire pour un niveau sans aucune ligne : sed crée les deux fichiers en démarrant.
""",
    """
**Hint 3.** On `ops`, in `/home/admin/sed/split.sed`:

```
{program}```

then `sed-check split`.
""": """
**Indice 3.** Sur `ops`, dans `/home/admin/sed/split.sed` :

```
{program}```

puis `sed-check split`.
""",
    """
**Solution.** Two `w` commands with an address on the third field; sed creates both files when it
starts, before reading the first line, so `warnings.log` exists even when it stays empty:

```
{program}```
""": """
**Solution.** Deux commandes `w` avec une adresse sur le troisième champ ; sed crée les deux fichiers à son
démarrage, avant de lire la première ligne, donc `warnings.log` existe même quand il reste vide :

```
{program}```
""",
    "split.sed: w into two files": "split.sed : w dans deux fichiers",
    "Bonus - Sliding windows": "Bonus - Fenêtres glissantes",
    "Bonus: sliding windows (on ops)": "Bonus : fenêtres glissantes (sur ops)",
    """
Two more scripts on `ops`, run as `sed -f /home/admin/sed/NAME.sed FILE`.

1. `uniq.sed`, on a list such as `/srv/deploy/inventory.txt`: print it without the lines that are
   identical to the line **just before** them, as the command `uniq` does (a line that comes back later,
   not next to itself, is printed again; two empty lines in a row are identical lines too).
2. `paragraphs.sed`, on a text such as `/srv/deploy/NOTES.txt`, made of **paragraphs** (runs of lines that
   are not empty) separated by one or more empty lines: print the paragraphs that hold the text `{topic}`,
   each **preceded by one empty line**, and nothing else. In one file of the evaluation `{topic}` is in the
   first paragraph; in the other one it is in the last paragraph, which ends the file without an empty line
   after it, and that file starts with empty lines.
""": """
Deux scripts de plus sur `ops`, lancés sous la forme `sed -f /home/admin/sed/NOM.sed FICHIER`.

1. `uniq.sed`, sur une liste comme `/srv/deploy/inventory.txt` : affichez-la sans les lignes identiques à la
   ligne **juste avant** elles, comme le fait la commande `uniq` (une ligne qui revient plus loin, pas juste
   après elle-même, est affichée de nouveau ; deux lignes vides consécutives sont aussi des lignes identiques).
2. `paragraphs.sed`, sur un texte comme `/srv/deploy/NOTES.txt`, fait de **paragraphes** (des suites de lignes
   non vides) séparés par une ou plusieurs lignes vides : affichez les paragraphes qui contiennent le texte
   `{topic}`, chacun **précédé d'une ligne vide**, et rien d'autre. Dans un fichier de l'évaluation, `{topic}` est
   dans le premier paragraphe ; dans l'autre, il est dans le dernier paragraphe, qui termine le fichier sans
   ligne vide après lui, et ce fichier commence par des lignes vides.
""",
    """
**Hint 1.** The sliding window is in section @@ref:multiline@@, `H` and the newline that it puts first
in section @@ref:hold@@. A back-reference `\\1` may stand in the regex itself, as in sed 2.
""": """
**Indice 1.** La fenêtre glissante est dans la section @@ref:multiline@@, `H` et le saut de ligne qu'il
met en premier dans la section @@ref:hold@@. Une référence arrière `\\1` peut se trouver dans
l'expression régulière elle-même, comme dans le TP sed 2.
""",
    """
**Hint 2.**

- `uniq.sed`: a window of two lines; the first one is printed **unless** the window is a text, a newline
  and the same text, from `^` to `$`. `P`, not `p`: `p` prints both lines.
- `paragraphs.sed`: a line that is not empty joins the paragraph in the hold space and is deleted. An
  empty line ends the paragraph: exchange the two spaces, and delete what comes back unless it holds
  `{topic}`.
- The empty line in front of each paragraph comes from `H` itself: do not add one.
- The last paragraph of the file has no empty line after it: when it is missing, its last line was
  deleted as the others.
""": """
**Indice 2.**

- `uniq.sed` : une fenêtre de deux lignes ; la première est affichée **sauf** si la fenêtre est un
  texte, un saut de ligne et le même texte, de `^` à `$`. `P`, et non `p` : `p` affiche les deux lignes.
- `paragraphs.sed` : une ligne non vide rejoint le paragraphe dans l'espace de réserve et est supprimée.
  Une ligne vide termine le paragraphe : échangez les deux espaces, et supprimez ce qui revient sauf
  s'il contient `{topic}`.
- La ligne vide devant chaque paragraphe vient de `H` lui-même : n'en ajoutez pas.
- Le dernier paragraphe du fichier n'a pas de ligne vide après lui : quand il manque, c'est que sa
  dernière ligne a été supprimée comme les autres.
""",
    """
**Hint 3.** On `ops`, in `/home/admin/sed/uniq.sed`:

```
{uniq}```

and in `/home/admin/sed/paragraphs.sed`:

```
{paragraphs}```

then `sed-check uniq paragraphs`.
""": """
**Indice 3.** Sur `ops`, dans `/home/admin/sed/uniq.sed` :

```
{uniq}```

et dans `/home/admin/sed/paragraphs.sed` :

```
{paragraphs}```

puis `sed-check uniq paragraphs`.
""",
    """
**Solution.** `uniq.sed`: a window of two lines, the first one printed only when the second one is not the
same (the back-reference `\\1` in the regex):

```
{uniq}```

`paragraphs.sed`: the lines of a paragraph gathered in the hold space (`H`, which puts a newline before
each, hence the empty line printed first); at the empty line that ends it, or at the last line, the
paragraph comes back (`x`) and is deleted unless it holds the word:

```
{paragraphs}```
""": """
**Solution.** `uniq.sed` : une fenêtre de deux lignes, la première n'étant affichée que si la seconde est
différente (la référence arrière `\\1` dans l'expression régulière) :

```
{uniq}```

`paragraphs.sed` : les lignes d'un paragraphe rassemblées dans l'espace de réserve (`H`, qui met un saut de
ligne avant chacune, d'où la ligne vide affichée en premier) ; à la ligne vide qui le termine, ou à la dernière
ligne, le paragraphe revient (`x`) et est supprimé s'il ne contient pas le mot :

```
{paragraphs}```
""",
    "uniq.sed: $!N, a back-reference, P and D": "uniq.sed : $!N, une référence arrière, P et D",
    "paragraphs.sed: paragraphs gathered with H": "paragraphs.sed : des paragraphes rassemblés avec H",
}}
