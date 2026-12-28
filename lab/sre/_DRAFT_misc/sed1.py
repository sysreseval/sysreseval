"""sed 1: addresses and commands.

The first of three labs on sed (``sed2.py``: substitutions and in-place editing; ``sed3.py``: hold space,
multi-line and scripts). The students write sed scripts on three machines on the Debian 13 base image (GNU sed
4.9), each machine holding the data of one part where it would live on a real server:

- ``server`` (part 1, selecting lines: addresses, ranges, ``p``, ``d``, ``=``, ``q``):
  ``/etc/backup/agent.conf``, ``/etc/backup/backup.ini`` and ``/var/log/backup.log``: ``active.sed``,
  ``section.sed``, ``since.sed``, ``first-error.sed``;
- ``mail`` (part 2, ranges, nested blocks, ``I``, ``first~step``): ``/var/mail/root`` (an mbox),
  ``/srv/export/orders.csv`` and ``/etc/postfix/main.cf``: ``subjects.sed``, ``sample.sed``,
  ``block-delete.sed``;
- ``config`` (part 3, ``i``, ``a``, ``c``, ``y``, ``!``; and the bonus, ``addr,+N`` and ``l``):
  ``/etc/app/app.conf``, ``/etc/app/allowed-macs``, ``/var/log/app/worker.log`` and ``/etc/app/clients.tsv``:
  ``banner.sed``, ``setting.sed``, ``macs.sed``; bonus ``tracebacks.sed``, ``invisible.sed``.

The scripts go in ``/home/admin/sed`` of their machine. ``sed-check`` (``/usr/local/bin``, written by ``initial``)
runs them on the data of the machine (``banner.sed`` twice in a row, as the grader does) and compares their
output with the expected one, written in ``/home/admin/sed/expected``; the data hold the cases of the questions, so
that it shows the classic mistakes.

Grading: the data of the machines are never graded. At each evaluation one test per machine writes **hidden
inputs** of the same formats (two per program, drawn from ``Data.seed``, with the edge cases each question
names) into a temporary directory (``lib/program_check.py``), runs every script on both with the command line of
its question and a timeout, and compares the output, exactly (empty lines and blanks included), with a Python
reference of the lab. A script gets its points when both outputs are right, half when one is. ``banner.sed``
runs once on its first input and twice in a row on its second one (it must change nothing the second time).
Values drawn per instance: the section of part 1, its day, the step of ``sample.sed``, the managed block of
part 2, the setting and its value of part 3, the length of the tracebacks of the bonus.

Points: part 1 = 10, part 2 = 10, part 3 = 8, bonus 4 (28 + 4). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference scripts, shown to the instructor at the end of each question.
"""

import random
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

title = tr("sed 1: addresses and commands", fr="sed 1 : adresses et commandes")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("server", "mail", "config")
SED_DIR = "/home/admin/sed"
OLD_SED_DIR = "/root/sed"  # where the students of the projects started before 2026-12-28 write, as root
EXPECTED_DIR = f"{SED_DIR}/expected"
OWNER = "admin:admin"
CHECK = "/usr/local/bin/sed-check"
HOSTS = "/etc/hosts"
AGENT_CONF = "/etc/backup/agent.conf"
BACKUP_INI = "/etc/backup/backup.ini"
BACKUP_LOG = "/var/log/backup.log"
MBOX = "/var/mail/root"
ORDERS = "/srv/export/orders.csv"
MAIN_CF = "/etc/postfix/main.cf"
APP_CONF = "/etc/app/app.conf"
MACS = "/etc/app/allowed-macs"
WORKER_LOG = "/var/log/app/worker.log"
CLIENTS = "/etc/app/clients.tsv"
CHECK_TIMEOUT = 120  # one test per machine: every script twice, 5 s at most each

BANNER = "# Managed by sed - local changes will be lost"
END_MARK = "# end of managed file"

WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper",
         "kestrel", "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble",
         "quartz", "raven", "ridge", "saffron", "sequoia", "sierra", "spruce", "summit", "thistle", "tundra",
         "walnut", "willow", "yarrow", "zephyr")
NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar",
         "peggy", "trent", "victor", "walter", "wendy", "yann")
# part 1: the section of section.sed (none is a prefix of another; the course uses [global])
SECTIONS = ("mirror", "retention", "remote", "schedule", "notify", "storage", "network", "compress", "verify",
            "archive", "catalog", "encryption")
# part 2: the name of the managed block of block-delete.sed
BLOCKS = ("relay", "spamfilter", "tls", "aliases", "quota", "dkim", "transport", "rbl", "milter", "submission")
# part 3: the setting of setting.sed and the values it may get
SETTINGS = (("max_connections", ("64", "128", "256", "512")), ("worker_threads", ("4", "6", "12", "24")),
            ("cache_size_mb", ("96", "192", "384", "768")), ("log_level", ("warning", "error", "debug")),
            ("request_timeout", ("15", "45", "90", "120")), ("listen_backlog", ("511", "1024", "2048")))
OTHER_KEYS = ("bind_address", "port", "data_dir", "pid_file", "user", "group", "keepalive", "compression",
              "access_log", "error_log", "tmp_dir", "max_body_kb")


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _value(rnd) -> str:
    return rnd.choice((str(rnd.randint(2, 900)), rnd.choice(WORDS), f"/var/lib/{rnd.choice(WORDS)}",
                       rnd.choice(("yes", "no", "on", "off"))))


# ---------------------------------------------------------------------------
# part 1: the backup server
# ---------------------------------------------------------------------------

AGENT_KEYS = ("server", "port", "user", "interval", "timeout", "retries", "compress", "include", "log_file",
              "pid_file", "bandwidth_kb", "threads", "verify", "spool_dir")


def conf_text(rnd, count: int) -> str:
    """A configuration with comment lines (indented by spaces or a tab too), a lone ``#``, empty lines, lines of
    blanks, indented settings, and settings holding a ``#`` (an anchor of a URL, an end-of-line remark)."""
    keys = rnd.sample(AGENT_KEYS, count)
    lines = ["# backup agent configuration", f"# written for {rnd.choice(WORDS)}.example.net", ""]
    extra = [f"   # {rnd.choice(WORDS)} {rnd.choice(WORDS)} disabled", f"\t# {rnd.choice(WORDS)} tuning", "#",
             "   ", "\t", " \t ", "",
             f"status_url = https://{rnd.choice(WORDS)}.example.net/#/status",
             f"exclude = *.tmp # temporary files of {rnd.choice(WORDS)}"]
    rnd.shuffle(extra)
    body = []
    for n, key in enumerate(keys):
        lead = rnd.choice(("    ", "\t")) if n == count // 2 else ""
        body.append(f"{lead}{key} = {_value(rnd)}")
        if extra and rnd.random() < 0.7:
            body.append(extra.pop())
    body += extra
    if rnd.random() < 0.5:
        body.append(f"#{rnd.choice(AGENT_KEYS)} = {_value(rnd)}")
    return "\n".join(lines + body) + "\n"


def hidden_conf(d, i: int) -> str:
    return conf_text(_rnd(d, f"hidden:conf:{i}"), 7 if i == 1 else 9)


def ref_active(text: str, d=None) -> str:
    out = []
    for line in text.splitlines():
        stripped = line.strip(" \t")
        if stripped and not stripped.startswith("#"):
            out.append(line + "\n")
    return "".join(out)


def _section(rnd, name: str, keys: int, comment: str = "") -> List[str]:
    lines = [f"[{name}]"]
    for key in rnd.sample(AGENT_KEYS, keys):
        lines.append(f"{key} = {_value(rnd)}")
    if comment:
        lines.insert(rnd.randint(1, len(lines)), comment)
    if rnd.random() < 0.5:
        lines.insert(rnd.randint(1, len(lines)), rnd.choice(("; ", "# ")) + f"{rnd.choice(WORDS)} settings")
    return lines + [""]


def _with_gap(rnd, lines: List[str]) -> List[str]:
    """*lines* (a section) with an empty line between two of its settings."""
    settings = [k for k, line in enumerate(lines) if " = " in line]
    k = rnd.choice(settings[:-1])
    return lines[:k + 1] + [""] + lines[k + 1:]


def ini_text(rnd, section: str, last: bool, gap: bool = False) -> str:
    """An INI file: settings before the first section, then sections separated by an empty line. Before
    [section]: a section [section-backup] (the name of the section followed by more), and a comment quoting
    "[section]"; [section] is the last section when *last*; an empty line between two of its settings when
    *gap* (a range that ends at the first empty line stops there)."""
    others = [s for s in SECTIONS if s != section]
    names = rnd.sample(others, 4)
    lines = [f"; backup jobs of {rnd.choice(WORDS)}.example.net", f"version = {rnd.randint(2, 9)}", ""]
    lines += _section(rnd, names[0], 3)
    lines += _section(rnd, f"{section}-backup", 3)
    lines += _section(rnd, names[1], 2, comment=f"# the [{section}] section is read after this one")
    if last:
        lines += _section(rnd, names[2], 3)
        own = _section(rnd, section, 4)[:-1]
    else:
        own = _section(rnd, section, 4)
    lines += _with_gap(rnd, own) if gap else own
    if not last:
        lines += _section(rnd, names[2], 3)
        lines += _section(rnd, names[3], 2)[:-1]
    return "\n".join(lines) + "\n"


def hidden_ini(d, i: int) -> str:
    """INI 1: [section] in the middle, an empty line between two of its settings. INI 2: [section] last."""
    return ini_text(_rnd(d, f"hidden:ini:{i}"), d.section, last=(i == 2), gap=(i == 1))


def ref_section(text: str, d) -> str:
    out, inside = [], False
    for line in text.splitlines():
        if line == f"[{d.section}]":
            inside = True
        elif line.startswith("["):
            inside = False
        if inside:
            out.append(line + "\n")
    return "".join(out)


LOG_MESSAGES = (
    ("INFO", "job {w} started"), ("INFO", "job {w} finished: {n} files, {m} MB"), ("INFO", "sent {m} MB to {w}"),
    ("DEBUG", "spool {w} has {n} entries"), ("WARN", "slow transfer to {w}: {n} KB/s"),
    ("WARN", "{n} files skipped in /srv/{w}"), ("INFO", "rotated catalog {w}"), ("DEBUG", "lock /run/{w}.lock taken"),
)
ERROR_MESSAGES = ("cannot reach {w}.example.net: timeout", "disk full on /srv/{w}", "checksum mismatch in {w}.tar",
                  "permission denied: /srv/{w}/data")


def _message(rnd, template: str) -> str:
    return (template.replace("{w}", rnd.choice(WORDS)).replace("{n}", str(rnd.randint(2, 900)))
            .replace("{m}", str(rnd.randint(10, 9000))))


def _day(d) -> date:
    return date.fromisoformat(d.day)


def log_text(rnd, day: date, before: int, after: int, error_first: bool) -> str:
    """The log of the backup server from *before* days before *day* to *after* days after it: on the day before
    *day*, an INFO line quoting *day* in its message; ERROR lines (the first line of the file when
    *error_first*, else after a line whose message quotes the word ERROR)."""
    lines = []
    for k in range(-before, after + 1):
        current = day + timedelta(days=k)
        t = datetime(current.year, current.month, current.day, rnd.randint(0, 2), rnd.randint(0, 59))
        count = rnd.randint(4, 6)
        for n in range(count):
            t += timedelta(minutes=rnd.randint(7, 200), seconds=rnd.randint(0, 59))
            if t.date() != current:
                break
            level, template = rnd.choice(LOG_MESSAGES)
            if k == -1 and n == 1:
                level, template = "INFO", f"purge of the snapshots planned for {day.isoformat()} at 02:00"
            elif rnd.random() < 0.15:
                level, template = "ERROR", rnd.choice(ERROR_MESSAGES)
            lines.append(f"{t:%Y-%m-%d %H:%M:%S} {level} {_message(rnd, template)}")
    first = f"{day - timedelta(days=before):%Y-%m-%d} 00:00:{rnd.randint(10, 59)}"
    if error_first:
        lines.insert(0, f"{first} ERROR {_message(rnd, rnd.choice(ERROR_MESSAGES))}")
        if sum(" ERROR " in line for line in lines) < 2:
            lines.append(lines[-1].split()[0] + " " + lines[-1].split()[1] + " ERROR "
                         + _message(rnd, rnd.choice(ERROR_MESSAGES)))
    else:
        lines = [line for line in lines if " ERROR " not in line]
        lines.insert(0, f"{first} INFO no ERROR in the previous run")
        position = rnd.randint(4, max(5, len(lines) // 2))
        stamp = lines[position - 1].split()
        lines.insert(position, f"{stamp[0]} {stamp[1]} ERROR {_message(rnd, rnd.choice(ERROR_MESSAGES))}")
        lines.append(lines[-1].split()[0] + " " + lines[-1].split()[1] + " ERROR "
                     + _message(rnd, rnd.choice(ERROR_MESSAGES)))
    return "\n".join(lines) + "\n"


def hidden_log(d, i: int) -> str:
    """Log 1: from two days before the day to one day after it, an ERROR on line 1 and others later. Log 2:
    ending on the day, the word ERROR first in an INFO message, then two ERROR lines."""
    rnd = _rnd(d, f"hidden:log:{i}")
    if i == 1:
        return log_text(rnd, _day(d), 2, 1, error_first=True)
    return log_text(rnd, _day(d), 2, 0, error_first=False)


def ref_since(text: str, d) -> str:
    lines = text.splitlines(keepends=True)
    for k, line in enumerate(lines):
        if line.startswith(d.day + " "):
            return "".join(lines[k:])
    return ""


def ref_first_error(text: str, d=None) -> str:
    for k, line in enumerate(text.splitlines(), start=1):
        f = line.split(" ")
        if len(f) > 3 and f[2] == "ERROR":
            return f"{k}\n{line}\n"
    return ""


# ---------------------------------------------------------------------------
# part 2: the mail server
# ---------------------------------------------------------------------------

SUBJECTS = ("disk usage report", "backup of {w} failed", "new account for {n}", "certificate of {w} expires",
            "weekly statistics", "password reset for {n}", "maintenance window on {w}", "quota exceeded on {w}")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _subject(rnd) -> str:
    return rnd.choice(SUBJECTS).replace("{w}", rnd.choice(WORDS)).replace("{n}", rnd.choice(NAMES))


def _message_lines(rnd, t: datetime, subject_header: str, quoted: bool, x_original: bool) -> List[str]:
    sender = f"{rnd.choice(NAMES)}@{rnd.choice(WORDS)}.example.org"
    stamp = f"{WEEKDAYS[t.weekday()]} {MONTHS[t.month - 1]} {t.day:2d} {t:%H:%M:%S} {t.year}"
    headers = [f"Return-Path: <{sender}>", f"From: {sender.split('@')[0].title()} <{sender}>",
               "To: root@mail.example.net", f"Date: {t:%d} {MONTHS[t.month - 1]} {t:%Y %H:%M:%S} +0000",
               f"Message-ID: <{rnd.randint(10 ** 8, 10 ** 9)}@{rnd.choice(WORDS)}.example.org>"]
    if subject_header:
        headers.insert(rnd.randint(1, len(headers)), subject_header)
    if x_original:
        headers.append(f"X-Original-Subject: {_subject(rnd)}")
    body = ["Hello,", "", f"the {rnd.choice(WORDS)} job ended at {t:%H:%M}.", ""]
    if quoted:
        body += ["---------- Forwarded message ----------", f"From: {rnd.choice(NAMES)}@example.net",
                 f"Subject: {_subject(rnd)}", "", ">From the logs: nothing else.", ""]
    body += ["--", "the backup robot"]
    return [f"From {sender} {stamp}"] + headers + [""] + body + [""]


def mbox_text(rnd, count: int, start: datetime) -> str:
    """An mbox of *count* messages: the Subject header written Subject, subject or SUBJECT, a message without
    Subject, an X-Original-Subject header, bodies quoting a forwarded Subject line at the start of a line."""
    spellings = ["Subject", "subject", "SUBJECT"] + ["Subject"] * (count - 4) + [""]
    rnd.shuffle(spellings)
    lines = []
    t = start
    for n, spelling in enumerate(spellings):
        t += timedelta(minutes=rnd.randint(5, 600))
        header = f"{spelling}: {_subject(rnd)}" if spelling else ""
        lines += _message_lines(rnd, t, header, quoted=(n % 2 == 1), x_original=(n == 1))
    return "\n".join(lines) + "\n"


def hidden_mbox(d, i: int) -> str:
    rnd = _rnd(d, f"hidden:mbox:{i}")
    return mbox_text(rnd, 5 if i == 1 else 6, datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 330)))


def ref_subjects(text: str, d=None) -> str:
    out, in_headers = [], False
    for line in text.splitlines():
        if not in_headers and line.startswith("From "):
            in_headers = True
        elif in_headers and line == "":
            in_headers = False
        if in_headers and line.lower().startswith("subject:"):
            out.append(line + "\n")
    return "".join(out)


CUSTOMERS = ("Acme", "Globex", "Initech", "Umbrella", "Hooli", "Vandelay", "Stark", "Wayne", "Tyrell", "Cyberdyne")


def orders_text(rnd, records: int, start: date) -> str:
    lines = ["date,order,customer,amount"]
    number = rnd.randint(10000, 90000)
    for k in range(records):
        number += rnd.randint(1, 9)
        lines.append(f"{start + timedelta(days=k // 3)},{number},{rnd.choice(CUSTOMERS)},"
                     f"{rnd.randint(5, 4000)}.{rnd.randint(0, 99):02d}")
    return "\n".join(lines) + "\n"


def hidden_orders(d, i: int) -> str:
    """Records 1: a multiple of the step (the last line is printed); 2: not a multiple."""
    rnd = _rnd(d, f"hidden:orders:{i}")
    records = d.step * rnd.randint(3, 5) + (0 if i == 1 else rnd.randint(1, d.step - 1))
    return orders_text(rnd, records, date(2026, 1, 1) + timedelta(days=rnd.randint(0, 300)))


def ref_sample(text: str, d) -> str:
    lines = text.splitlines(keepends=True)
    return "".join(line for k, line in enumerate(lines) if k % d.step == 0)


MAIN_CF_LINES = ("smtpd_banner = $myhostname ESMTP", "biff = no", "append_dot_mydomain = no",
                 "readme_directory = no", "compatibility_level = 3.6", "inet_interfaces = all",
                 "inet_protocols = ipv4", "mailbox_size_limit = 0", "recipient_delimiter = +",
                 "alias_maps = hash:/etc/aliases", "mydestination = $myhostname, localhost")
BLOCK_LINES = ("smtpd_tls_security_level = may", "smtp_tls_loglevel = 1", "relayhost = [smtp.example.org]:587",
               "message_size_limit = 52428800", "smtpd_milters = inet:127.0.0.1:8891",
               "smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination",
               "transport_maps = hash:/etc/postfix/transport", "virtual_alias_maps = hash:/etc/postfix/virtual")


def _block(rnd, name: str) -> List[str]:
    return ([f"# BEGIN MANAGED BLOCK {name}"] + rnd.sample(BLOCK_LINES, rnd.randint(2, 3))
            + [f"# END MANAGED BLOCK {name}"])


def main_cf_text(rnd, block: str, at_end: bool) -> str:
    """A main.cf with managed blocks: the block *block*, a block whose name starts with it (*block*-relay) before
    it, and one named *block*2 after it, unless the block of *block* ends the file."""
    plain = list(MAIN_CF_LINES)
    rnd.shuffle(plain)
    lines = ["# main.cf of mail.example.net, see postconf(5)", "myhostname = mail.example.net"]
    lines += plain[:4] + [""] + _block(rnd, f"{block}-relay") + plain[4:7] + [""]
    if at_end:
        lines += plain[7:] + [""] + _block(rnd, block)
    else:
        lines += _block(rnd, block) + [""] + plain[7:] + _block(rnd, f"{block}2") + [""]
    return "\n".join(lines) + "\n"


def hidden_main_cf(d, i: int) -> str:
    return main_cf_text(_rnd(d, f"hidden:maincf:{i}"), d.block, at_end=(i == 2))


def ref_block_delete(text: str, d) -> str:
    out, inside = [], False
    for line in text.splitlines():
        if not inside and line == f"# BEGIN MANAGED BLOCK {d.block}":
            inside = True
        if not inside:
            out.append(line + "\n")
        elif line == f"# END MANAGED BLOCK {d.block}":
            inside = False
    return "".join(out)


# ---------------------------------------------------------------------------
# part 3 and bonus: the configuration of an application
# ---------------------------------------------------------------------------


def app_conf_text(rnd, d, count: int, indent: str, banner_inside: bool) -> str:
    """A configuration of the application: the setting of setting.sed active once (after *indent* and without
    spaces around = when *indent* is not empty), commented out with its default, named in a comment, and a
    setting whose name starts with it (<key>_extra); the banner copied on line 3 when *banner_inside*."""
    keys = rnd.sample(OTHER_KEYS, count)
    lines = [f"# configuration of {rnd.choice(WORDS)}", ""]
    for key in keys:
        lines.append(f"{key} = {_value(rnd)}")
    active = f"{indent}{d.key}={rnd.randint(1, 9)}" if indent else f"{d.key} = {rnd.randint(1, 9)}"
    specials = [f"#{d.key} = {rnd.randint(1, 9)}", f"# {d.key} is read at start", f"{d.key}_extra = {rnd.randint(1, 9)}"]
    for line in specials:
        lines.insert(rnd.randint(2, len(lines)), line)
    lines.insert(lines.index(specials[0]) + 1, active)
    if banner_inside:
        lines.insert(2, BANNER)
    return "\n".join(lines) + "\n"


def hidden_banner(d, i: int) -> str:
    """Banner 1: a file of one line. Banner 2: the banner copied on its line 3 (run twice by the grader)."""
    rnd = _rnd(d, f"hidden:banner:{i}")
    if i == 1:
        return f"{rnd.choice(OTHER_KEYS)} = {_value(rnd)}\n"
    return app_conf_text(rnd, d, 5, indent="", banner_inside=True)


def ref_banner(text: str, d=None) -> str:
    lines = text.splitlines()
    if lines[0] != BANNER:
        lines.insert(0, BANNER)
    if lines[-1] != END_MARK:
        lines.append(END_MARK)
    return "\n".join(lines) + "\n"


def hidden_app(d, i: int) -> str:
    """Configuration 1: the active line indented by a tab, without blanks around =. Configuration 2: not
    indented, with blanks around =."""
    return app_conf_text(_rnd(d, f"hidden:app:{i}"), d, 6 if i == 1 else 8, indent="\t" if i == 1 else "",
                         banner_inside=False)


def _is_active_setting(line: str, key: str) -> bool:
    rest = line.lstrip(" \t")
    return rest.startswith(key) and rest[len(key):].lstrip(" \t").startswith("=")


def ref_setting(text: str, d) -> str:
    return "".join((f"{d.key} = {d.value}" if _is_active_setting(line, d.key) else line) + "\n"
                   for line in text.splitlines())


def _mac(rnd, windows: bool) -> str:
    octets = [rnd.choice(("52", "02", "0A", "AC")), "54", "00"] + [f"{rnd.randint(0, 255):02X}" for _ in range(3)]
    if windows:
        return "-".join(octets)
    return ":".join(octets).lower()


def macs_text(rnd, count: int) -> str:
    """The allowed MAC addresses: Windows form (capitals, -) mostly, a few already in Linux form, comments with
    capitals and dashes, empty lines, and a line that starts like a MAC address and is none."""
    lines = [f"# allowed MAC addresses - {rnd.choice(WORDS).title()} building", ""]
    entries = [_mac(rnd, True) for _ in range(count)] + [_mac(rnd, False), _mac(rnd, False)]
    rnd.shuffle(entries)
    lines += entries[:count // 2] + ["", f"# Floor {rnd.randint(1, 5)} - PRINTERS AND AP-{rnd.randint(1, 9)}"]
    lines += entries[count // 2:]
    lines.insert(rnd.randint(3, len(lines)), f"0A-1B-{rnd.choice(('CD', 'EF'))} test bench")
    lines.insert(rnd.randint(3, len(lines)), "-".join(f"{rnd.randint(0, 255):02X}" for _ in range(5)))
    return "\n".join(lines) + "\n"


def hidden_macs(d, i: int) -> str:
    return macs_text(_rnd(d, f"hidden:macs:{i}"), 6 if i == 1 else 8)


HEX = "0123456789ABCDEF"


def _is_windows_mac(line: str) -> bool:
    parts = line.split("-")
    return len(parts) == 6 and all(len(p) == 2 and all(c in HEX for c in p) for p in parts)


def ref_macs(text: str, d=None) -> str:
    table = str.maketrans("ABCDEF-", "abcdef:")
    return "".join((line.translate(table) if _is_windows_mac(line) else line) + "\n" for line in text.splitlines())


WORKER_LINES = ("INFO worker {n} took job {w}", "INFO job {w} done in {n} ms", "DEBUG queue {w}: {n} jobs",
                "WARN job {w} retried", "INFO heartbeat from worker {n}")
TRACE_LINES = ('  File "/opt/app/{w}.py", line {n}, in handle', "    result = process(job)",
               '  File "/opt/app/{w}/core.py", line {n}, in process', "    raise ValueError(job.id)",
               "ValueError: {n}", "KeyError: '{w}'")


def worker_text(rnd, tb_lines: int, tracebacks: int) -> str:
    """A worker log with *tracebacks* tracebacks (at least *tb_lines* + 1 lines apart), of various lengths, and a
    line that names Traceback elsewhere than at its start."""
    lines, t = [], datetime(2026, 2, 1) + timedelta(days=rnd.randint(0, 300))

    def normal():
        nonlocal t
        t += timedelta(seconds=rnd.randint(3, 400))
        return f"{t:%Y-%m-%d %H:%M:%S} " + _message(rnd, rnd.choice(WORKER_LINES))

    for _ in range(tracebacks):
        lines += [normal() for _ in range(rnd.randint(2, 4))]
        lines.append("Traceback (most recent call last):")
        lines += [_message(rnd, rnd.choice(TRACE_LINES)) for _ in range(rnd.randint(tb_lines - 1, tb_lines + 2))]
        lines += [normal() for _ in range(tb_lines + 1)]
    lines.insert(rnd.randint(0, 2), normal() + " (Traceback printed to stderr)")
    return "\n".join(lines) + "\n"


def hidden_worker(d, i: int) -> str:
    return worker_text(_rnd(d, f"hidden:worker:{i}"), d.tb_lines, 2 if i == 1 else 3)


def ref_tracebacks(text: str, d) -> str:
    out, left = [], -1
    for line in text.splitlines():
        if left < 0 and line.startswith("Traceback"):
            left = d.tb_lines + 1
        if left > 0:
            out.append(line + "\n")
            left -= 1
        if left == 0:
            left = -1
    return "".join(out)


def clients_text(rnd, count: int) -> str:
    """A tab-separated table and its notes: lines with tabs, lines ending with a space or a tab, a long line with
    a tab, a backslash in a path, plain lines."""
    lines = ["# clients of the application", "name\taddress\tshare"]
    for _ in range(count):
        name = f"{rnd.choice(WORDS)}{rnd.randint(1, 99)}"
        lines.append(f"{name}\t198.51.100.{rnd.randint(2, 254)}\t/srv/{rnd.choice(WORDS)}")
    lines.insert(3, f"{rnd.choice(WORDS)}-pc\t203.0.113.{rnd.randint(2, 254)}\tC:\\{rnd.choice(WORDS)}\\share")
    notes = [f"note: {rnd.choice(WORDS)} moves next week ", f"note: {rnd.choice(WORDS)} is a laptop\t",
             "the shares are exported read-only", f"contact {rnd.choice(NAMES)} for a new share",
             "long note:\t" + " ".join(rnd.choice(WORDS) for _ in range(14))]
    rnd.shuffle(notes)
    return "\n".join(lines + [""] + notes) + "\n"


def hidden_clients(d, i: int) -> str:
    return clients_text(_rnd(d, f"hidden:clients:{i}"), 3 if i == 1 else 5)


_L_ESCAPES = {"\\": "\\\\", "\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t",
              "\v": "\\v"}


def sed_l(line: str) -> str:
    """What GNU sed's ``l 0`` prints for *line*: the escapes of C, other bytes in octal, ``$`` at the end."""
    out = []
    for ch in line:
        if ch in _L_ESCAPES:
            out.append(_L_ESCAPES[ch])
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.extend(f"\\{b:03o}" for b in ch.encode())
    return "".join(out) + "$"


def ref_invisible(text: str, d=None) -> str:
    return "".join(sed_l(line) + "\n" for line in text.splitlines() if "\t" in line or line.endswith((" ", "\t")))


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
    Program("active", "server", "part1", 2, "conf", "", AGENT_CONF, ref_active),
    Program("section", "server", "part1", 4, "ini", "-n ", BACKUP_INI, ref_section),
    Program("since", "server", "part1", 2, "log", "-n ", BACKUP_LOG, ref_since),
    Program("first-error", "server", "part1", 2, "log", "-n ", BACKUP_LOG, ref_first_error),
    Program("subjects", "mail", "part2", 4, "mbox", "-n ", MBOX, ref_subjects),
    Program("sample", "mail", "part2", 2, "orders", "-n ", ORDERS, ref_sample),
    Program("block-delete", "mail", "part2", 4, "maincf", "", MAIN_CF, ref_block_delete),
    Program("banner", "config", "part3", 4, "banner", "", APP_CONF, ref_banner),
    Program("setting", "config", "part3", 2, "app", "", APP_CONF, ref_setting),
    Program("macs", "config", "part3", 2, "macs", "", MACS, ref_macs),
    Program("tracebacks", "config", "bonus", 2, "worker", "-n ", WORKER_LOG, ref_tracebacks),
    Program("invisible", "config", "bonus", 2, "clients", "-n ", CLIENTS, ref_invisible),
)
PROGRAM = {p.name: p for p in PROGRAMS}
HIDDEN = {"conf": hidden_conf, "ini": hidden_ini, "log": hidden_log, "mbox": hidden_mbox, "orders": hidden_orders,
          "maincf": hidden_main_cf, "banner": hidden_banner, "app": hidden_app, "macs": hidden_macs,
          "worker": hidden_worker, "clients": hidden_clients}

# The reference scripts (the solve states write them; each question shows its own to the instructor).
# @S@, @D@, @N@, @B@, @K@, @V@ and @T@ are replaced by the values of the instance.
SOLUTIONS = {
    "active": """\
# active.sed: the configuration without its comment lines and its blank lines
/^[[:space:]]*#/d
/^[[:space:]]*$/d
""",
    "section": """\
# section.sed (run with sed -n): the section [@S@], from its header to the next header
/^\\[@S@\\]$/,/^\\[/{
    /^\\[@S@\\]$/p
    /^\\[/!p
}
""",
    "since": """\
# since.sed (run with sed -n): the log from the first line of @D@ to the end
/^@D@ /,$p
""",
    "first-error": """\
# first-error.sed (run with sed -n): the number and the text of the first ERROR line, then stop
/^[^ ]* [^ ]* ERROR /{
    =
    p
    q
}
""",
    "subjects": """\
# subjects.sed (run with sed -n): the Subject header of each message, in its header block only
/^From /,/^$/{
    /^subject:/Ip
}
""",
    "sample": """\
# sample.sed (run with sed -n): the header and every @N@th record
1~@N@p
""",
    "block-delete": """\
# block-delete.sed: the configuration without the managed block @B@
/^# BEGIN MANAGED BLOCK @B@$/,/^# END MANAGED BLOCK @B@$/d
""",
    "banner": """\
# banner.sed: the banner first and the end mark last, each added only when it is not there
1{
    /^# Managed by sed - local changes will be lost$/!i\\
# Managed by sed - local changes will be lost
}
${
    /^# end of managed file$/!a\\
# end of managed file
}
""",
    "setting": """\
# setting.sed: the active line of @K@ becomes "@K@ = @V@"
/^[[:space:]]*@K@[[:space:]]*=/c\\
@K@ = @V@
""",
    "macs": """\
# macs.sed: the MAC addresses in the Windows form written in the Linux form
/^[0-9A-F]\\{2\\}\\(-[0-9A-F]\\{2\\}\\)\\{5\\}$/y/ABCDEF-/abcdef:/
""",
    "tracebacks": """\
# tracebacks.sed (run with sed -n): each traceback and the @T@ lines after it
/^Traceback/,+@T@p
""",
    "invisible": """\
# invisible.sed (run with sed -n): the lines with a tab or a blank at the end, their invisible characters shown
/\\t\\|[[:blank:]]$/l 0
""",
}


def solution(name: str, d) -> str:
    return (SOLUTIONS[name].replace("@S@", d.section).replace("@D@", d.day).replace("@N@", str(d.step))
            .replace("@B@", d.block).replace("@K@", d.key).replace("@V@", d.value)
            .replace("@T@", str(d.tb_lines)))


def hidden_files(d, machine: str) -> Dict[str, str]:
    kinds = sorted({p.kind for p in PROGRAMS if p.machine == machine})
    return {f"{kind}.{i}": HIDDEN[kind](d, i) for kind in kinds for i in (1, 2)}


def twice_cmd(program: Program, file: str) -> str:
    """The script run on *file*, then on its own output (banner.sed must change nothing the second time)."""
    return f"sh -c '{program.command(chr(34) + '$1' + chr(34))} | sed -f {program.path}' sh {file}"


def in_project(d, program: Program) -> Program:
    """*program* where the students of the project of *d* write it (Data.work_dir)."""
    return replace(program, work_dir=d.work_dir)


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    """The two runs of a script (banner: the second one twice in a row, its output the same as once)."""
    program, cases = in_project(d, program), []
    for i in (1, 2):
        name = f"{program.kind}.{i}"
        command = twice_cmd(program, name) if program.name == "banner" and i == 2 else program.command(name)
        cases.append(ProgramCase(key=f"{program.name}.{i}", command=command,
                                 expected=program.reference(files[name], d), exact=True))
    return cases


def machine_of(path: str) -> str:
    """The machine that holds a sample file."""
    return next(p.machine for p in PROGRAMS if p.sample == path)


def sample_expected(p: Program, files: Dict[str, str], d) -> str:
    """What sed-check expects of a script on the sample of its machine."""
    return p.reference(files[p.sample], d)


def check_command(p: Program) -> str:
    """What sed-check runs: the script on the sample of its machine (banner.sed twice in a row, as the
    evaluation runs it on its second input)."""
    return twice_cmd(p, p.sample) if p.name == "banner" else p.command(p.sample)


def check_entries(machine: str) -> List[CheckEntry]:
    return [CheckEntry(name=p.name, program=p.path, command=check_command(p),
                       expected=f"{EXPECTED_DIR}/{p.name}.out", exact=True)
            for p in PROGRAMS if p.machine == machine]


# the samples of the machines

def samples(d) -> Dict[str, str]:
    """The data files written by initial. Each holds the cases the evaluation uses for its scripts, so that
    sed-check shows the classic mistakes: an empty line inside [section], the date and ERROR inside messages,
    the active setting indented by a tab, the banner copied on line 3 of app.conf."""
    return {
        AGENT_CONF: conf_text(_rnd(d, "sample:conf"), 12),
        BACKUP_INI: ini_text(_rnd(d, "sample:ini"), d.section, last=False, gap=True),
        BACKUP_LOG: log_text(_rnd(d, "sample:log"), _day(d), 3, 2, error_first=False),
        MBOX: mbox_text(_rnd(d, "sample:mbox"), 7, datetime.fromisoformat(d.day + "T06:00:00") - timedelta(days=4)),
        ORDERS: orders_text(_rnd(d, "sample:orders"), d.step * 8 + 2, _day(d) - timedelta(days=12)),
        MAIN_CF: main_cf_text(_rnd(d, "sample:maincf"), d.block, at_end=False),
        APP_CONF: app_conf_text(_rnd(d, "sample:app"), d, 9, indent="\t", banner_inside=True),
        MACS: macs_text(_rnd(d, "sample:macs"), 10),
        WORKER_LOG: worker_text(_rnd(d, "sample:worker"), d.tb_lines, 4),
        CLIENTS: clients_text(_rnd(d, "sample:clients"), 6),
    }


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    section: str = ""     # part 1: the section of section.sed
    day: str = ""         # part 1: the day of since.sed (YYYY-MM-DD)
    step: int = 0         # part 2: sample.sed prints every step-th record
    block: str = ""       # part 2: the managed block of block-delete.sed
    key: str = ""         # part 3: the setting of setting.sed ...
    value: str = ""       # ... and its new value
    tb_lines: int = 0     # bonus: the lines printed after each traceback
    # /home/admin/sed since the students log in as admin; the default is the directory of before, for the projects
    # and the archives of that time
    work_dir: str = OLD_SED_DIR

    @classmethod
    def generate(cls):
        d = cls()
        d.work_dir = SED_DIR
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.section = rnd.choice(SECTIONS)
        d.day = (date(2026, 1, 10) + timedelta(days=rnd.randint(0, 330))).isoformat()
        d.step = rnd.randint(3, 6)
        d.block = rnd.choice(BLOCKS)
        d.key, values = rnd.choice(SETTINGS)
        d.value = rnd.choice(values)
        d.tb_lines = rnd.randint(2, 4)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.server, d.ips.mail, d.ips.config = random_ipv4s(d.nets.lan, 3)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "server": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "mail": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "config": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"server": 0, "mail": 0, "config": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("sed, the stream editor"), tag="sed")
            + tr("""

sed reads text **one line at a time**, applies to it the commands of its **script**, and writes the result
on its standard output. It never asks anything: it is the editor of scripts and pipelines, made for the
changes that are the same on every file (comment a line out, change a value, keep a part of a log).

```
sed 'SCRIPT' file1 file2        # the files are read one after the other, as one stream
command | sed 'SCRIPT'          # without a file: the standard input
sed -f script.sed file          # the script in a file
```

The files themselves do not change: sed writes the new text on its output (redirect it to another file;
editing a file **in place** with `-i` is the subject of sed 2).

**The cycle.** For each line of input, sed:

1. reads the line into the **pattern space** (without its newline);
2. runs the commands of the script on it, in order; a command runs only on the lines its **address**
   selects;
3. at the end of the script, **prints the pattern space** (and a newline), unless sed runs with `-n`;
4. starts again with the next line.

So `sed ''` (an empty script) prints its input unchanged, `sed 'd'` prints nothing, and with `-n` only
what the commands print explicitly is written: `sed -n 'p'` prints every line once, `sed 'p'` twice.

There are several seds. Debian has **GNU sed** (4.9 in Debian 13: `sed --version`), whose extensions
this course marks **GNU**; section @@ref:portability@@ tells what changes elsewhere.
""")
            + info_subtitle(tr("Command line and scripts"), tag="cmdline")
            + tr("""

| option | meaning |
|--------|---------|
| `-n` | no automatic print: only `p`, `=`, `l`, `a`, `i`, `c`... write |
| `-e SCRIPT` | a piece of script; several `-e` are joined, one per line |
| `-f FILE` | the script is in FILE (`-f -`: on the standard input) |
| `-E` | extended regular expressions (sed 2) |
| `-s` | the files are separate streams (`$` and line numbers restart with each file) |
| `-i` | edit the files in place (sed 2) |
| `--debug` | **GNU**: print the script, then each command run and the pattern space |
| `--posix` | **GNU**: refuse the GNU extensions |

In a script, commands are separated by newlines or by `;`, blanks before a command are allowed, and `#`
starts a comment. A **script file** is the most readable form, one command per line, run with `sed -f`:

```
# clean.sed: no trailing blanks, no empty line
s/[[:blank:]]*$//
/^$/d
```

`sed -n -f prog.sed file` (or `sed -nf prog.sed file`) runs it without the automatic print; a script
whose first line is exactly `#n` behaves as with `-n`. On the command line, put the script between
**single quotes**: the shell then leaves its `$`, `*`, `!` and `\\` alone.
""")
            + info_subtitle(tr("Addresses"), tag="addresses")
            + tr("""

An **address** before a command chooses the lines it runs on; without one it runs on every line.

| address | selects |
|---------|---------|
| `5` | line 5 (counted over all the input, unless `-s`) |
| `$` | the last line |
| `/regex/` | the lines that match the regular expression |
| `\\%regex%` | the same, with `%` (or another character) as delimiter: handy when the regex holds `/` |
| `/regex/I` | **GNU**: the same, upper and lower case alike |
| `A1,A2` | a **range**: from a line A1 selects to the next line A2 selects, both included |
| `A1,+N` | **GNU**: A1 and the N lines after it |
| `A1,~N` | **GNU**: from A1 to the next line whose number is a multiple of N |
| `0,/regex/` | **GNU**: like `1,/regex/`, but the regex may already match line 1 |
| `FIRST~STEP` | **GNU**: lines FIRST, FIRST+STEP, FIRST+2×STEP... (`0~2`: the even lines) |
| `A!` | after an address: the lines it does **not** select |

```
sed -n '3,5p' /etc/passwd                     # lines 3 to 5
sed '1d' report.csv                           # all but the header
sed -n '$p' /var/log/syslog                   # the last line
sed -n '/^-----BEGIN/,/^-----END/p' bundle.pem   # every certificate of a bundle
sed -n '\\%^/dev/sd%p' /etc/fstab               # the lines that start with /dev/sd
sed '/^#/!s/^/    /' notes.txt                # indent the lines that are not comments
```

How a **range** works, line after line:

- when A1 selects a line, the range starts on it; **A2 is tested from the next line on** (so
  `/x/,/x/` goes from one `x` line to the next one);
- the range ends on the line A2 selects, included; then sed looks for A1 again: a range **restarts** as
  many times as A1 matches;
- when A2 never matches, the range goes to the end of the input; when A2 is a line number not after
  A1's line, the range is that one line.

So `1,/^$/` is the first block of a file up to its first empty line, but `1,/x/` does not stop at line 1
even when it matches `x`: `0,/x/` does.

**Blocks.** `{ ... }` groups commands under one address, and the commands inside may have their own
address: they run when both select the line.

```
/^\\[global\\]$/,/^\\[/{          # in the [global] section of smb.conf...
    /^[[:space:]]*;/d           # ...delete the comments
}
```
""")
            + info_subtitle(tr("Regular expressions"), tag="regex")
            + tr("""

sed uses **basic regular expressions** (BRE) by default:

| BRE | matches |
|-----|---------|
| `.` | any character |
| `*` | the previous item, 0 or more times |
| `^`, `$` | the start, the end of the line |
| `[abc]`, `[a-z]`, `[^,]` | a character of the set, of the range, out of the set |
| `[[:space:]]`, `[[:blank:]]`, `[[:digit:]]`, `[[:alpha:]]`, `[[:upper:]]` | a blank or newline, a space or tab, a digit, a letter, a capital |
| `\\{3\\}`, `\\{2,5\\}`, `\\{2,\\}` | the previous item 3 times, 2 to 5 times, at least twice |
| `\\(...\\)` | a group (for `\\{\\}`, `*`, and the back-references of sed 2) |
| `\\+`, `\\?`, `\\|` | **GNU**: 1 or more, 0 or 1, an alternative |
| `\\t`, `\\n` | **GNU**: a tab, a newline |

- A regex matches **anywhere** in the line: `/root/` selects `chroot` too. Anchor it (`/^root:/`) or
  write the whole field.
- A special character is made literal with `\\`: `\\.` a dot, `\\[` a bracket, `\\/` a slash inside
  `/.../`, `\\$` a dollar. In BRE, `+ ? | ( ) { }` are literal **unless** preceded by `\\`.
- `sed -E` (sed 2) switches to the extended form, where `+ ? | ( ) { }` are special without backslash.
- `/regex/I` (**GNU**) ignores the case.
""")
            + info_subtitle(tr("Commands"), tag="commands")
            + tr("""

| command | effect |
|---------|--------|
| `p` | print the pattern space now |
| `d` | delete the pattern space and start the next cycle (the rest of the script does not run on this line) |
| `q [CODE]` | print the pattern space (unless `-n`), then stop; CODE is the exit status of sed |
| `Q [CODE]` | **GNU**: stop without printing |
| `=` | print the number of the line, on its own line |
| `l [N]` | print the pattern space unambiguously: `\\t` for a tab, `\\\\` for a backslash, octal for other bytes, `$` at the end; the lines are cut at 70 characters (`l 0`: never cut) |
| `{ ... }` | a block of commands |

```
sed -n '/ssh/{=;p}' /etc/services       # the number and the text of each line that holds ssh
sed '/^$/q' message.eml                 # the headers of a mail and the empty line after them
sed '/^$/Q' message.eml                 # the headers only
sed -n '$=' /etc/passwd                 # the number of lines (as wc -l)
sed 10q big.log                         # the first 10 lines, without reading the rest (as head)
printf 'a\\tb \\n' | sed -n l          # a\\tb $
```

`q` makes sed stop reading: on a big file, `sed -n '/x/{p;q}'` gives the first match at once, where
`sed -n '/x/p'` reads everything and prints every match.
""")
            + info_subtitle(tr("Adding, changing and translating lines"), tag="text")
            + tr("""

| command | effect |
|---------|--------|
| `i\\` TEXT | print TEXT before the line (**i**nsert) |
| `a\\` TEXT | print TEXT after the line (**a**ppend), at the end of the cycle |
| `c\\` TEXT | delete the line and print TEXT instead (**c**hange) |
| `y/abc/xyz/` | replace each character of the first list by the one at the same place in the second one |

The POSIX form puts the text on the next line, and each line of a text of several lines but the last
ends with `\\`:

```
/^\\[mysqld\\]$/a\\
bind-address = 127.0.0.1\\
skip-name-resolve
```

**GNU** also accepts the text on the same line: `sed '1i # generated file'`, `sed '$a exit 0'`. Then
the blanks at the start of the text are removed; `a\\   text` keeps them. The text goes to the end of
the line: `sed '1a X; 2d'` appends `X; 2d`.

- `i\\` and `a\\` print their text even under `-n`; `a` prints it when the cycle ends, even when a later
  `d` deletes the line (but a `d` that runs **before** the `a` ends the cycle first: the `a` never runs).
- `c` on a **range** prints its text once, at the end of the range (`2,4c\\` replaces three lines by
  one); inside a block, `2,4{c\\ ...}` replaces each line. With `!`, `2,4!c\\` replaces each line
  out of the range.
- `y` needs two lists of the same length and knows no range: `y/a-f/A-F/` changes `a`, `-` and `f`
  only. It changes the whole pattern space; give it an address to choose the lines.
- To insert an empty line: `sed '3i\\\\'` on the command line, or `3i\\` followed by an empty line in a
  script file.

A change that must be made **once** (a header line, a last line) is guarded by an address with `!`:
`1{/^#!/!i\\ ...}` inserts a line before line 1 only when line 1 is not a `#!` line. Run twice, such a
script changes nothing the second time: it is **idempotent**, which is what a configuration script
must be.
""")
            + info_subtitle(tr("Portability (going further)"), tag="portability")
            + tr("""

POSIX defines `p d q = l a i c y`, the line and regex addresses, ranges, `!`, blocks, `-n -e -f`, and
BRE. Everything marked **GNU** in this course is an extension:

- `sed --posix` refuses some of them (`0,/x/` is "invalid usage of line address 0", `/x/I` an unknown
  command) and treats others as plain characters (`\\+` is a `+`, `\\U` a `U`): test a portable script
  with it.
- **macOS and the BSDs** have another sed: `-i` needs a suffix argument (`sed -i '' ...`), `a`, `i`
  and `c` need the POSIX form with the text on the next line, and `0,/x/`, `FIRST~STEP` and `Q` are not
  known (recent versions accept `\\t`, `\\+` and `I`). GNU sed is `gsed` there (Homebrew).
- **busybox sed** (Alpine containers, embedded systems; `busybox sed` on the machines of this lab) has
  some GNU extensions (`-E`, the flag `I` of `s`, `\\+ \\? \\|`, `\\t`, `A1,+N`, the text of `a`, `i`, `c`
  on the same line) and lacks others: `/x/I`, `FIRST~STEP`, `A1,~N`, `Q`, `-s`, `--debug`, `--posix`;
  `0,/x/` selects no line and `l` prints nothing.

A script for one machine may use GNU sed freely; a script shipped to many systems keeps to POSIX or says
that it needs GNU sed.
""")
            + info_subtitle(tr("Working method"), tag="method")
            + tr("""

- Look at the lines an address selects before acting on them: `sed -n '/start/,/end/p' file`, then
  replace `p` by the real command.
- Keep scripts in files (`sed -f`): no quoting problem, room for comments.
- Try the cases that break scripts: a match on the first or the last line, a range that never ends,
  a name that is the start of another name (`web` and `web2`), a regex that matches in a comment.
- `sed --debug` shows each command run and the pattern space after it.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine and compares what
  they print with the expected output; `sed-check NAME` checks one script. By hand:
  `sed -f prog.sed data > mine.out; diff expected.out mine.out`.
- A sed that seems to wait is reading its standard input: the name of the file is missing.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | sed |
|------|-----|
| some lines | `sed -n '10,20p'`, `sed -n '/re/p'` |
| all but some lines | `sed '/^#/d'`, `sed '1d'` |
| from a match to the end | `sed -n '/re/,$p'` |
| between two marks | `sed -n '/^BEGIN$/,/^END$/p'` |
| stop at the first match | `sed -n '/re/{p;q}'` |
| line numbers | `sed -n '/re/='` |
| every N-th line | `sed -n '0~N p'` (**GNU**) |
| ignore the case | `/re/I` (**GNU**) |
| add a line | `sed '1i TEXT'`, `sed '$a TEXT'` (**GNU**) |
| replace a whole line | `sed '/re/c TEXT'` (**GNU**) |
| translate characters | `sed 'y/abc/ABC/'` |
| see tabs and trailing blanks | `sed -n 'l 0'` |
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
        data = samples(d)
        for path, text in data.items():
            self.file(machine_of(path), path, text)
        for p in PROGRAMS:
            self.file(p.machine, f"{EXPECTED_DIR}/{p.name}.out", sample_expected(p, data, d))
        for m in MACHINES:
            self.cmd(m, f"chown -R {OWNER} {SED_DIR}")

    def _solve_programs(self, part: str):
        for p in PROGRAMS:
            if p.part == part:
                self.file(p.machine, in_project(self.data, p).path, solution(p.name, self.data), owner=OWNER)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four scripts of server).",
                                                  fr="Partie 1 : solution (les quatre scripts de la machine server)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three scripts of mail).",
                                                  fr="Partie 2 : solution (les trois scripts de la machine mail)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the three scripts of config).",
                                                  fr="Partie 3 : solution (les trois scripts de la machine config)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two scripts of the bonus on config).",
                                                  fr="Bonus : solution (les deux scripts du bonus sur la machine config)."))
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
            hash="6b1e09d4c27a835f",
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
| `server` | {server} | `/etc/backup/agent.conf`, `/etc/backup/backup.ini`, `/var/log/backup.log` | part 1: `active.sed`, `section.sed`, `since.sed`, `first-error.sed` |
| `mail` | {mail} | `/var/mail/root`, `/srv/export/orders.csv`, `/etc/postfix/main.cf` | part 2: `subjects.sed`, `sample.sed`, `block-delete.sed` |
| `config` | {config} | `/etc/app/app.conf`, `/etc/app/allowed-macs`, `/var/log/app/worker.log`, `/etc/app/clients.tsv` | part 3: `banner.sed`, `setting.sed`, `macs.sed`; bonus: `tracebacks.sed`, `invisible.sed` |

Each question gives the command line that runs the script (`sed -f` or `sed -n -f`), what it must print
and the cases it must handle. On each machine, `sed-check` runs your scripts on the data of the machine
and compares what they print with the expected output (in `/home/admin/sed/expected`), `banner.sed` twice in
a row as the evaluation does; `sed-check section` checks one script.

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is. Write what the question describes, not a script
that only fits the data of the machine.

The values of your session: the section of `section.sed` is `[{section}]`; the day of `since.sed` is
{day}; `sample.sed` keeps every **{step}th** record; the managed block of `block-delete.sed` is `{block}`;
`setting.sed` sets `{key}` to `{value}`; `tracebacks.sed` prints **{tb}** lines after each traceback.
""").format(server=d.ips.server.ip, mail=d.ips.mail.ip, config=d.ips.config.ip, section=d.section, day=d.day,
            step=d.step, block=d.block, key=d.key, value=d.value, tb=d.tb_lines)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part into
`/home/admin/sed` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases
each question names), runs every script on both with `timeout 5` and the command line of its question
(`banner.sed` twice in a row on its second input), compares the output exactly with the Python reference
of the lab and removes the directory.
""")),
        )

        # =====================================================================
        # Part 1: selecting lines (server)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Selecting lines"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Selecting lines (on server)"),
            hash="f2a85c3d07e194b6",
            description=tr("""
Sections @@ref:sed@@ to @@ref:commands@@ of the Informations tab. On `server`, write the four scripts
below in `/home/admin/sed`, then check them with `sed-check`. The backup service of `server` keeps its
configuration in `/etc/backup/agent.conf` and `/etc/backup/backup.ini`, and its log in
`/var/log/backup.log`.
""")
            + hint(tr("""
**Hint 1.** The cycle and what `-n` changes are in section @@ref:sed@@, the addresses and the ranges
in section @@ref:addresses@@, `p`, `d`, `=` and `q` in section @@ref:commands@@, the way to check a
script in section @@ref:method@@. The outputs to obtain are in `/home/admin/sed/expected`, one file per
script.
"""))
            + hint(tr("""
**Hint 2.**

- `active.sed` runs **without** `-n`: sed prints every line that you do not delete. The three others run
  **with** `-n`: only what you print comes out.
- Look at the data before writing: `cat -A FILE` shows a tab as `^I` and the end of each line as `$`.
- After `DIFFERENT`, `sed-check` marks with `-` the lines that your script does not print and with `+`
  those that it should not print. `exit status 1` is an error in the script: the message of sed that
  follows names its line.
"""), level=2)
            + hint(tr("""
**Hint 3.** Write one script, check it, then go on to the next one. On `server`, for the first one:

```
sed-check active
sed -f /home/admin/sed/active.sed /etc/backup/agent.conf > /tmp/mine.out
diff /home/admin/sed/expected/active.out /tmp/mine.out
```

`diff` prints nothing when the two are the same. To see each command run and the lines it changes:

```
sed --debug -f /home/admin/sed/active.sed /etc/backup/agent.conf
```
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `server`: two configurations (`active`), two INI files
(`section`: the section in the middle with an empty line between two of its settings, then last), two
logs shared by `since` and `first-error` (the first one starts with an ERROR line; in the second one an
INFO message holds the word ERROR before the first ERROR line).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("active.sed: the active lines of a configuration"),
            hash="3d9e71a05b2fc864",
            description=tr("""
Command: `sed -f /home/admin/sed/active.sed FILE`, where `FILE` is a configuration file such as
`/etc/backup/agent.conf`.

Print the file without its **comment lines** (lines whose first character that is not a blank is `#`)
and without its **empty lines** and **lines made only of blanks** (spaces and tabs). Every other line
is printed unchanged, its blanks included.

The files of the evaluation have comment lines indented by spaces or by a tab, a line holding only `#`,
lines of blanks, indented settings, and settings with a `#` inside their value
(`status_url = https://host/#/status`), which stay.
""")
            + hint(tr("""
**Hint 1.** The command `d` is in section @@ref:commands@@, the anchors and the classes such as
`[[:space:]]` in section @@ref:regex@@. The example `clean.sed` of section @@ref:cmdline@@ has the form
of the script to write.
"""))
            + hint(tr("""
**Hint 2.**

- Two deletions, one per line of the script: the comment lines, then the lines that hold nothing but
  blanks.
- `/#/d` also deletes `status_url = https://.../#/status`: only blanks may come between the start of the
  line and the `#`.
- `/^$/d` keeps the lines of blanks, which look empty on the screen: `cat -A /etc/backup/agent.conf`
  tells them apart (a tab is `^I`, the end of the line `$`).
- Do not touch the blanks of the other lines: the output is compared exactly.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/sed/active.sed`:

```
{program}```

then `sed-check active`.
""").format(program=sol("active").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Two deletions; `[[:space:]]*` covers the indentation and the lines of blanks, and the `^`
keeps the settings with a `#` inside (`/#/d` would delete them):

```
{program}```
""").format(program=sol("active"))),
        )
        element("active", part1, tr("active.sed: comments and blank lines removed"))
        self.question_dummy(
            section=self.section(1),
            title=tr("section.sed: one section of an INI file"),
            hash="a90c4e26d3f15b78",
            description=tr("""
Command: `sed -n -f /home/admin/sed/section.sed FILE`, `FILE` an INI file such as `/etc/backup/backup.ini`:
settings, then sections that start with a header line `[name]`.

Print the section **`[{section}]`**: its header line, then every line after it up to the next line that
starts with `[`, which is **not** printed, or up to the end of the file. The lines of the section are
printed as they are (comments and empty lines included).

The files of the evaluation have a section `[{section}-backup]` before `[{section}]`, a comment that
quotes `[{section}]` in another section; in one of them `[{section}]` has an empty line between two of
its settings, in the other one it is the last section of the file.
""").format(section=d.section)
            + hint(tr("""
**Hint 1.** The ranges `A1,A2`, the blocks `{ ... }` and an example on a section of `smb.conf` are in
section @@ref:addresses@@; the way to write a literal `[` is in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- A range from the header to the next line that starts with `[` also holds that next header. In a block
  on the range, print two things: the header of the section, and the lines that do **not** start with
  `[` (`!`).
- The header is written whole, `^` and `$` included: otherwise the range starts at `[{section}-backup]`
  or at the comment.
- Without a backslash, `[{section}]` means "one of these characters": the script prints nothing, without
  any error.
- Do not end the range at an empty line: a section may hold some. When the section is the last one, the
  range goes to the end of the file by itself.
""").format(section=d.section), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/sed/section.sed`:

```
{program}```

then `sed-check section`.
""").format(program=sol("section").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A range from the header to the next header; inside it, the header is printed, and every
line but a header. The anchors keep `[{section}-backup]` and the comment out (`/\\[{section}/` would start
at both):

```
{program}```
""").format(section=d.section, program=sol("section"))),
        )
        element("section", part1, tr("section.sed: one section of an INI file"))
        self.question_dummy(
            section=self.section(1),
            title=tr("since.sed: a log from a given day"),
            hash="5c27e8b14f0d96a3",
            description=tr("""
Command: `sed -n -f /home/admin/sed/since.sed FILE`, `FILE` in the format of `/var/log/backup.log`: lines
`YYYY-MM-DD HH:MM:SS LEVEL message`.

Print the log from the **first line of {day}** to the **end of the file**.

The files of the evaluation cover several days; in one of them {day} is the last day. A message of the
day before quotes the date {day}.
""").format(day=d.day)
            + hint(tr("""
**Hint 1.** A range that ends on the last line of the input: the table of section @@ref:addresses@@
and the row "from a match to the end" of section @@ref:ref@@. The anchors are in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- No date is compared: the range starts at the first line that matches, and nothing ends it before the
  last line.
- When `sed-check since` shows `+` lines of the day before, the range has started in the message that
  quotes {day}: the date of a line is at its start.
- The first line printed must be the first one of {day}, and the last one the last line of the log
  (`tail -n 1 /var/log/backup.log`).
""").format(day=d.day), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/sed/since.sed`:

```
{program}```

then `sed-check since`.
""").format(program=sol("since").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A range to `$`, its start anchored at the beginning of the line (the date in a message
must not start it):

```
{program}```
""").format(program=sol("since"))),
        )
        element("since", part1, tr("since.sed: a log from a given day to its end"))
        self.question_dummy(
            section=self.section(1),
            title=tr("first-error.sed: the first error"),
            hash="0e6b3f9a5d84c127",
            description=tr("""
Command: `sed -n -f /home/admin/sed/first-error.sed FILE`, `FILE` in the format of `/var/log/backup.log`.

Print the **number** of the first line whose level (the third field) is `ERROR`, on a line of its own,
then that line, and **stop reading** the file:

```
42
2026-02-27 03:12:51 ERROR disk full on /srv/heron
```

The files of the evaluation have several ERROR lines; in one the first line of the file is an ERROR
line, in the other a message of an INFO line holds the word `ERROR` before the first ERROR line.
""")
            + hint(tr("""
**Hint 1.** `=`, `p` and `q` are in section @@ref:commands@@, the block that groups them under one
address in section @@ref:addresses@@, the set `[^...]` in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- `/ERROR/` and `/ ERROR /` also select the INFO line whose message holds the word: it is the first line
  of `/var/log/backup.log`. Describe the line from its start: a field without blanks, a space, another
  field, a space, then the level.
- One address, one block, three commands in the order of the output; the one that stops sed comes last.
- Every ERROR line is printed: the command that stops is missing. Nothing is printed: it is outside the
  block, and stops sed on line 1.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `server`, in `/home/admin/sed/first-error.sed`:

```
{program}```

then `sed-check first-error`.
""").format(program=sol("first-error").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** The level is the third field: the address writes the two fields before it; `=` prints the
number, `p` the line, `q` stops at once (without `q` every ERROR line would be printed):

```
{program}```
""").format(program=sol("first-error"))),
        )
        element("first-error", part1, tr("first-error.sed: the first ERROR line and its number"))

        # =====================================================================
        # Part 2: ranges and blocks (mail)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Ranges and blocks"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Ranges and blocks (on mail)"),
            hash="7a3b0f61e5d2c948",
            description=tr("""
Sections @@ref:addresses@@ and @@ref:regex@@. On `mail`, write the three scripts below in `/home/admin/sed`.
""")
            + hint(tr("""
**Hint 1.** The ranges that restart, the blocks, `FIRST~STEP` and `/regex/I` are in section
@@ref:addresses@@, the anchors in section @@ref:regex@@. The data of `mail`: `/var/mail/root`,
`/srv/export/orders.csv` and `/etc/postfix/main.cf`.
"""))
            + hint(tr("""
**Hint 2.**

- Print the lines that a range selects before you act on them: `sed -n '/start/,/end/p' FILE`; the real
  command replaces `p` afterwards.
- `subjects.sed` and `sample.sed` run with `-n`, `block-delete.sed` without: there, everything you do
  not delete is printed.
- When A2 never matches, a range goes to the end of the file: lines missing at the end of the output
  come from there.
"""), level=2)
            + hint(tr("""
**Hint 3.** What to look at on `mail` before writing: the headers of the first message, the first
lines of the table with their numbers, the marks of the blocks:

```
sed -n '1,/^$/p' /var/mail/root
cat -n /srv/export/orders.csv | head
grep -n 'MANAGED BLOCK' /etc/postfix/main.cf
```

Then, after each script, `sed-check NAME`, and `sed-check` alone at the end.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `mail`: two mboxes (`subjects`: the three spellings of the
header, a message without Subject, an X-Original-Subject header, forwarded messages quoted in the
bodies), two CSV files (`sample`: a number of records that is a multiple of the step, then one that is
not), two main.cf files (`block-delete`: blocks `{block}-relay` and `{block}2` around the block, then
the block at the end).
""").format(block=d.block)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("subjects.sed: the subjects of a mailbox"),
            hash="c5f8027b3e1da694",
            description=tr("""
Command: `sed -n -f /home/admin/sed/subjects.sed FILE`, `FILE` an **mbox** such as `/var/mail/root`: each
message starts with a line `From ADDRESS DATE`, then its **header block** (one header per line, such as
`Subject: weekly statistics`), an empty line, and its body.

Print the `Subject:` header line of each message, as it is, in the order of the file. Only the lines of
the **header blocks** count: a body may quote a forwarded message whose lines start with `Subject:` too.
A header name may be written in any case (`subject:`, `SUBJECT:`), and other headers end with
`Subject:` (`X-Original-Subject:`), which are not printed. A message may have no Subject.
""")
            + hint(tr("""
**Hint 1.** A range that restarts at each message, a block inside it and the address that ignores the
case are in section @@ref:addresses@@.
"""))
            + hint(tr("""
**Hint 2.**

- A message starts with `From` followed by a **space**; `From:` is one of its headers. The header block
  ends at the first empty line, and the range restarts by itself at the next message.
- Without the range, the `Subject:` lines of the forwarded messages come out too; without `^` in the
  inner address, `X-Original-Subject:` does.
- The `I` is glued to the address, after its last `/` and before the command.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `mail`, in `/home/admin/sed/subjects.sed`:

```
{program}```

then `sed-check subjects`.
""").format(program=sol("subjects").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A range per message, from its `From ` line to the first empty line (the end of its
headers); inside it, the Subject lines, case ignored:

```
{program}```
""").format(program=sol("subjects"))),
        )
        element("subjects", part2, tr("subjects.sed: the Subject headers of a mailbox"))
        self.question_dummy(
            section=self.section(1),
            title=tr("sample.sed: a sample of a table"),
            hash="1f4d6a8c09b3e275",
            description=tr("""
Command: `sed -n -f /home/admin/sed/sample.sed FILE`, `FILE` a CSV export such as `/srv/export/orders.csv`: a
header line, then one record per line.

Print the header line, then records number {step}, {step2}, {step3}... (the line after the header is
record 1): every {step}th record, to keep a sample of the table.
""").format(step=d.step, step2=2 * d.step, step3=3 * d.step)
            + hint(tr("""
**Hint 1.** One address is enough: `FIRST~STEP` in the table of section @@ref:addresses@@.
"""))
            + hint(tr("""
**Hint 2.**

- sed counts **lines**, not records: the header is line 1, and record 1 is line 2. Write down the
  numbers of the first three lines to print, then the first one and the distance between them.
- `0~{step}` prints the wrong lines: the header is missing, and each record is the one just before the
  right one.
- `cat -n /srv/export/orders.csv` numbers the lines: compare with `/home/admin/sed/expected/sample.out`.
""").format(step=d.step), level=2)
            + hint(tr("""
**Hint 3.** On `mail`, in `/home/admin/sed/sample.sed`:

```
{program}```

then `sed-check sample`.
""").format(program=sol("sample").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** Record k is line k + 1: the lines to print are 1, {step1}, {step2}..., a step address of
GNU sed:

```
{program}```
""").format(step1=d.step + 1, step2=2 * d.step + 1, program=sol("sample"))),
        )
        element("sample", part2, tr("sample.sed: the header and every N-th record"))
        self.question_dummy(
            section=self.section(1),
            title=tr("block-delete.sed: remove a managed block"),
            hash="e4092d7c5ab1f368",
            description=tr("""
Command: `sed -f /home/admin/sed/block-delete.sed FILE`, `FILE` a configuration such as
`/etc/postfix/main.cf`, where a configuration tool wrote **managed blocks** between two marks:

```
# BEGIN MANAGED BLOCK name
...
# END MANAGED BLOCK name
```

Print the file without the block **`{block}`**, its two marks included; everything else stays, the
other blocks too. Other blocks have names that start with `{block}` (`{block}-relay`, `{block}2`), and
in one file of the evaluation the block `{block}` ends the file.
""").format(block=d.block)
            + hint(tr("""
**Hint 1.** A range between two regular expressions is in section @@ref:addresses@@, the anchors `^`
and `$` in section @@ref:regex@@, `d` in section @@ref:commands@@. This script runs without `-n`.
"""))
            + hint(tr("""
**Hint 2.**

- One command on one range, from the whole BEGIN mark to the whole END mark: sed prints the rest by
  itself.
- When the block `{block}-relay` disappears too, the first mark has no `$`: its text is also the start
  of the other marks.
- When the end of the file disappears with the block, the END mark is misspelt: the range never ends.
- On the output, `grep 'MANAGED BLOCK'` must still show two whole blocks, `{block}-relay` and
  `{block}2`.
""").format(block=d.block), level=2)
            + hint(tr("""
**Hint 3.** On `mail`, in `/home/admin/sed/block-delete.sed`:

```
{program}```

then `sed-check block-delete`.
""").format(program=sol("block-delete").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A range between the two marks, each anchored at both ends (without the `$`, the marks of
`{block}-relay` and `{block}2` would match too):

```
{program}```
""").format(block=d.block, program=sol("block-delete"))),
        )
        element("block-delete", part2, tr("block-delete.sed: a managed block removed"))

        # =====================================================================
        # Part 3: adding and changing lines (config)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Adding and changing lines"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Adding and changing lines (on config)"),
            hash="9d16b4e0a7c35f82",
            description=tr("""
Section @@ref:text@@. On `config`, write the three scripts below in `/home/admin/sed`; each is run as
`sed -f /home/admin/sed/NAME.sed FILE`.
""")
            + hint(tr("""
**Hint 1.** `i`, `a`, `c` and `y` are in section @@ref:text@@, the addresses `1`, `$` and `A!` in
section @@ref:addresses@@. The data of `config`: `/etc/app/app.conf` and `/etc/app/allowed-macs`.
"""))
            + hint(tr("""
**Hint 2.**

- In a script file, end the line of `i`, `a` or `c` with a backslash and write the text alone on the
  next line, starting in the first column.
- Everything on the line of the text belongs to the text: a `;` or a `}` written there is printed, and
  the next command goes on a line of its own.
- The three scripts run without `-n`: a line that you do not touch is printed by itself.
"""), level=2)
            + hint(tr("""
**Hint 3.** Look at the two files with their tabs (`^I`) on `config`:

```
cat -A /etc/app/app.conf
cat -A /etc/app/allowed-macs
```

A script that changes a few lines is best checked by the lines it changes, `<` before and `>` after:

```
sed -f /home/admin/sed/setting.sed /etc/app/app.conf | diff /etc/app/app.conf -
```

Then, after each script, `sed-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden inputs of `config`: for `banner`, a file of one line, then a file with
the banner on its line 3, run twice in a row; for `setting`, two configurations where the setting is
commented out with its default, named in a comment and active (indented by a tab and without blanks around `=`
in the first one), with a setting whose name starts with it (`{key}_extra`); for `macs`, two lists with comments in capitals, MAC addresses in both forms and lines that
look like one.
""").format(key=d.key)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("banner.sed: a managed file"),
            hash="b8e3d1f650a2c947",
            description=tr("""
`FILE` is a configuration such as `/etc/app/app.conf`. Print the file with:

- the line `{banner}` **before** its first line, unless its first line is already exactly that line;
- the line `{end}` **after** its last line, unless its last line is already exactly that line.

Nothing else changes. Run on its own output, the script must change nothing: the evaluation runs it on
a file of **one line**, and **twice in a row** (`sed -f banner.sed FILE | sed -f banner.sed`) on a file
whose line 3 is a copy of the banner.
""").format(banner=BANNER, end=END_MARK)
            + hint(tr("""
**Hint 1.** The commands `i` and `a`, and the last paragraph on a change that is made once, are in
section @@ref:text@@; the addresses `1` and `$`, the blocks and `!` in section @@ref:addresses@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two blocks, one on line 1 and one on the last line. In each, a regular expression for the whole mark
  followed by `!`, then `i` or `a`: the command runs only when the line is not the mark yet.
- The place counts, not the presence: a banner on line 3 says nothing about line 1.
- `unmatched` and a brace in the message of sed: the closing brace is at the end of the line of the
  text, where it is text. Give it a line of its own.
- The proof is the second run: `sed -f banner.sed FILE | sed -f banner.sed` must print the same thing as
  one run.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `config`, in `/home/admin/sed/banner.sed`:

```
{program}```

then `sed-check banner`.
""").format(program=sol("banner").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** A block on line 1 and a block on the last line; inside each, `!` runs `i` or `a` only when
the line is not already the mark. On a file of one line both blocks run:

```
{program}```
""").format(program=sol("banner"))),
        )
        element("banner", part3, tr("banner.sed: a banner and an end mark, added once"))
        self.question_dummy(
            section=self.section(1),
            title=tr("setting.sed: change a setting"),
            hash="2e7a0c95f1b4d683",
            description=tr("""
`FILE` is a configuration of lines `name = value`, such as `/etc/app/app.conf`. Replace the **active**
line of the setting `{key}` (the line whose first word is `{key}`, maybe after blanks, followed by `=`,
with or without blanks around it) by the line `{key} = {value}`. Every other line stays, among them the
commented-out line `#{key} = ...`, a comment that names `{key}`, and the setting `{key}_extra`.
""").format(key=d.key, value=d.value)
            + hint(tr("""
**Hint 1.** The command that replaces a whole line is in section @@ref:text@@; `[[:space:]]`, `*` and
`^` are in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- Describe the line from its start: blanks or nothing, the name, blanks or nothing, `=`. The `^` keeps
  out `#{key}` and the comment, the `=` after the name keeps out `{key}_extra`.
- In `/etc/app/app.conf` the active line starts with a **tab** (`cat -A` shows `^I`): a space followed
  by `*` does not match it.
- The new line replaces the old one entirely: it is not indented.
""").format(key=d.key), level=2)
            + hint(tr("""
**Hint 3.** On `config`, in `/home/admin/sed/setting.sed`:

```
{program}```

then `sed-check setting`.
""").format(program=sol("setting").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `c` replaces the whole line; the address allows blanks before the name and around `=`, and
the `=` right after the name (blanks apart) keeps `{key}_extra` out:

```
{program}```
""").format(key=d.key, program=sol("setting"))),
        )
        element("setting", part3, tr("setting.sed: the active line of a setting replaced"))
        self.question_dummy(
            section=self.section(1),
            title=tr("macs.sed: MAC addresses in the Linux form"),
            hash="64c0a9e2d7f8b135",
            description=tr("""
`FILE` is a list of MAC addresses such as `/etc/app/allowed-macs`, copied from Windows machines: an
address per line, in the form `52-54-00-AB-CD-EF`, with comments and empty lines.

Write each line that is **exactly a MAC address in the Windows form** (six pairs of hexadecimal digits in
capitals, separated by `-`) in the Linux form: the letters in lower case, `:` instead of `-`
(`52:54:00:ab:cd:ef`). Every other line stays as it is: the comments (which hold capitals and dashes),
the addresses already in the Linux form, and lines that only start like an address.
""")
            + hint(tr("""
**Hint 1.** The command `y` and its two lists are in section @@ref:text@@; the repetition of an item
or of a group, `\\{N\\}` and `\\(...\\)`, in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- `y` changes the whole line: without an address, the capitals and the dashes of the comments change
  too.
- The address describes a line from `^` to `$`: a pair of characters of `[0-9A-F]`, then five times a
  group made of a dash and a pair.
- `y` knows no range: `A-F` in its list means the three characters `A`, `-` and `F`. Write the six
  letters and the dash, and in the second list the character that replaces each one, in the same order.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `config`, in `/home/admin/sed/macs.sed`:

```
{program}```

then `sed-check macs`.
""").format(program=sol("macs").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `y` translates the characters; its address selects the whole lines that are an address,
since `y` changes the whole pattern space:

```
{program}```
""").format(program=sol("macs"))),
        )
        element("macs", part3, tr("macs.sed: y on the lines that are MAC addresses"))

        # =====================================================================
        # Bonus (config)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Ranges of N lines and invisible characters"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: ranges of N lines and invisible characters (on config)"),
            hash="d07f5e3b81a6c924",
            description=tr("""
Sections @@ref:addresses@@ and @@ref:commands@@. Two more scripts on `config`, run with
`sed -n -f /home/admin/sed/NAME.sed FILE`.

1. `tracebacks.sed`, on a log such as `/var/log/app/worker.log`: print each line that **starts** with
   `Traceback`, and the **{tb}** lines after it (a traceback is never closer than that to the next one;
   a line that names Traceback elsewhere does not start one).
2. `invisible.sed`, on a file such as `/etc/app/clients.tsv`: for each line that holds a **tab** or ends
   with a **blank** (a space or a tab), print it as the command `l` shows it, **on one line of output
   whatever its length**: `\\t` for a tab, `\\\\` for a backslash, `$` at the end. The files of the
   evaluation have a backslash in a path and a long line.
""").format(tb=d.tb_lines)
            + hint(tr("""
**Hint 1.** `A1,+N` is in the table of section @@ref:addresses@@, the command `l` and its number in
the one of section @@ref:commands@@, the tab `\\t` and the alternative `\\|` in section @@ref:regex@@.
"""))
            + hint(tr("""
**Hint 2.**

- `tracebacks.sed`: the N of `A1,+N` does not count the line `Traceback` itself. A line `+` that ends
  with `(Traceback printed to stderr)` means that the address has no `^`.
- `invisible.sed`: one address with an alternative, a tab anywhere or a blank at the end of the line.
- A line of output that ends with `\\` was cut at 70 characters by `l`: its number says how long a line
  may be.
- `l` prints by itself, even with `-n`: a `p` beside it would print the line a second time.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `config`, in `/home/admin/sed/tracebacks.sed`:

```
{tracebacks}```

and in `/home/admin/sed/invisible.sed`:

```
{invisible}```

then `sed-check tracebacks invisible`.
""").format(tracebacks=sol("tracebacks").partition("\n")[2],
                  invisible=sol("invisible").partition("\n")[2]), level=3)
            + instructor(tr("""
**Solution.** `tracebacks.sed` is a range of N lines (GNU):

```
{tracebacks}```

`invisible.sed` selects the lines with a tab anywhere or a blank at the end, and `l 0` never cuts a line
(`l` alone cuts it at 70 characters):

```
{invisible}```
""").format(tracebacks=sol("tracebacks"), invisible=sol("invisible"))),
        )
        element("tracebacks", bonus, tr("tracebacks.sed: each traceback and the N lines after it"))
        element("invisible", bonus, tr("invisible.sed: l 0 on the lines with tabs or trailing blanks"))


_TRANSLATIONS = {'fr': {
    "sed 1: addresses and commands": "sed 1 : adresses et commandes",
    "**Contents**\n": """**Sommaire**
""",
    "sed, the stream editor": "sed, l'éditeur de flux",
    """

sed reads text **one line at a time**, applies to it the commands of its **script**, and writes the result
on its standard output. It never asks anything: it is the editor of scripts and pipelines, made for the
changes that are the same on every file (comment a line out, change a value, keep a part of a log).

```
sed 'SCRIPT' file1 file2        # the files are read one after the other, as one stream
command | sed 'SCRIPT'          # without a file: the standard input
sed -f script.sed file          # the script in a file
```

The files themselves do not change: sed writes the new text on its output (redirect it to another file;
editing a file **in place** with `-i` is the subject of sed 2).

**The cycle.** For each line of input, sed:

1. reads the line into the **pattern space** (without its newline);
2. runs the commands of the script on it, in order; a command runs only on the lines its **address**
   selects;
3. at the end of the script, **prints the pattern space** (and a newline), unless sed runs with `-n`;
4. starts again with the next line.

So `sed ''` (an empty script) prints its input unchanged, `sed 'd'` prints nothing, and with `-n` only
what the commands print explicitly is written: `sed -n 'p'` prints every line once, `sed 'p'` twice.

There are several seds. Debian has **GNU sed** (4.9 in Debian 13: `sed --version`), whose extensions
this course marks **GNU**; section @@ref:portability@@ tells what changes elsewhere.
""": """

sed lit du texte **une ligne à la fois**, lui applique les commandes de son **script** et écrit le résultat sur
sa sortie standard. Il ne demande jamais rien : c'est l'éditeur des scripts et des tubes, fait pour les
modifications qui sont les mêmes sur chaque fichier (commenter une ligne, changer une valeur, garder une partie
d'un journal).

```
sed 'SCRIPT' fichier1 fichier2   # les fichiers sont lus l'un après l'autre, comme un seul flux
commande | sed 'SCRIPT'          # sans fichier : l'entrée standard
sed -f script.sed fichier        # le script dans un fichier
```

Les fichiers eux-mêmes ne changent pas : sed écrit le nouveau texte sur sa sortie (redirigez-la vers un autre
fichier ; modifier un fichier **sur place** avec `-i` est le sujet du TP sed 2).

**Le cycle.** Pour chaque ligne de l'entrée, sed :

1. lit la ligne, sans son saut de ligne, dans l'**espace de travail** (« pattern space ») ;
2. exécute sur elle les commandes du script, dans l'ordre ; une commande ne s'exécute que sur les lignes que son
   **adresse** sélectionne ;
3. à la fin du script, **affiche l'espace de travail** (et un saut de ligne), sauf si sed est lancé avec `-n` ;
4. recommence avec la ligne suivante.

Ainsi `sed ''` (un script vide) affiche son entrée inchangée, `sed 'd'` n'affiche rien, et avec `-n` seul ce que
les commandes affichent explicitement est écrit : `sed -n 'p'` affiche chaque ligne une fois, `sed 'p'` deux fois.

Il existe plusieurs sed. Debian a **GNU sed** (4.9 dans Debian 13 : `sed --version`), dont ce cours signale les
extensions par **GNU** ; la section @@ref:portability@@ indique ce qui change ailleurs.
""",
    "Command line and scripts": "Ligne de commande et scripts",
    """

| option | meaning |
|--------|---------|
| `-n` | no automatic print: only `p`, `=`, `l`, `a`, `i`, `c`... write |
| `-e SCRIPT` | a piece of script; several `-e` are joined, one per line |
| `-f FILE` | the script is in FILE (`-f -`: on the standard input) |
| `-E` | extended regular expressions (sed 2) |
| `-s` | the files are separate streams (`$` and line numbers restart with each file) |
| `-i` | edit the files in place (sed 2) |
| `--debug` | **GNU**: print the script, then each command run and the pattern space |
| `--posix` | **GNU**: refuse the GNU extensions |

In a script, commands are separated by newlines or by `;`, blanks before a command are allowed, and `#`
starts a comment. A **script file** is the most readable form, one command per line, run with `sed -f`:

```
# clean.sed: no trailing blanks, no empty line
s/[[:blank:]]*$//
/^$/d
```

`sed -n -f prog.sed file` (or `sed -nf prog.sed file`) runs it without the automatic print; a script
whose first line is exactly `#n` behaves as with `-n`. On the command line, put the script between
**single quotes**: the shell then leaves its `$`, `*`, `!` and `\\` alone.
""": """

| option | signification |
|--------|---------|
| `-n` | pas d'affichage automatique : seuls `p`, `=`, `l`, `a`, `i`, `c`... écrivent |
| `-e SCRIPT` | un morceau de script ; plusieurs `-e` sont joints, un par ligne |
| `-f FICHIER` | le script est dans FICHIER (`-f -` : sur l'entrée standard) |
| `-E` | expressions régulières étendues (TP sed 2) |
| `-s` | les fichiers sont des flux séparés (`$` et les numéros de ligne repartent à chaque fichier) |
| `-i` | modifie les fichiers sur place (TP sed 2) |
| `--debug` | **GNU** : affiche le script, puis chaque commande exécutée et l'espace de travail |
| `--posix` | **GNU** : refuse les extensions GNU |

Dans un script, les commandes sont séparées par des sauts de ligne ou par `;`, les blancs avant une commande sont
permis, et `#` commence un commentaire. Un **fichier de script** est la forme la plus lisible, une commande par
ligne, lancée avec `sed -f` :

```
# clean.sed : pas de blancs en fin de ligne, pas de ligne vide
s/[[:blank:]]*$//
/^$/d
```

`sed -n -f prog.sed fichier` (ou `sed -nf prog.sed fichier`) le lance sans l'affichage automatique ; un script
dont la première ligne est exactement `#n` se comporte comme avec `-n`. Sur la ligne de commande, mettez le script
entre **apostrophes** : le shell laisse alors tranquilles ses `$`, `*`, `!` et `\\`.
""",
    "Addresses": "Adresses",
    """

An **address** before a command chooses the lines it runs on; without one it runs on every line.

| address | selects |
|---------|---------|
| `5` | line 5 (counted over all the input, unless `-s`) |
| `$` | the last line |
| `/regex/` | the lines that match the regular expression |
| `\\%regex%` | the same, with `%` (or another character) as delimiter: handy when the regex holds `/` |
| `/regex/I` | **GNU**: the same, upper and lower case alike |
| `A1,A2` | a **range**: from a line A1 selects to the next line A2 selects, both included |
| `A1,+N` | **GNU**: A1 and the N lines after it |
| `A1,~N` | **GNU**: from A1 to the next line whose number is a multiple of N |
| `0,/regex/` | **GNU**: like `1,/regex/`, but the regex may already match line 1 |
| `FIRST~STEP` | **GNU**: lines FIRST, FIRST+STEP, FIRST+2×STEP... (`0~2`: the even lines) |
| `A!` | after an address: the lines it does **not** select |

```
sed -n '3,5p' /etc/passwd                     # lines 3 to 5
sed '1d' report.csv                           # all but the header
sed -n '$p' /var/log/syslog                   # the last line
sed -n '/^-----BEGIN/,/^-----END/p' bundle.pem   # every certificate of a bundle
sed -n '\\%^/dev/sd%p' /etc/fstab               # the lines that start with /dev/sd
sed '/^#/!s/^/    /' notes.txt                # indent the lines that are not comments
```

How a **range** works, line after line:

- when A1 selects a line, the range starts on it; **A2 is tested from the next line on** (so
  `/x/,/x/` goes from one `x` line to the next one);
- the range ends on the line A2 selects, included; then sed looks for A1 again: a range **restarts** as
  many times as A1 matches;
- when A2 never matches, the range goes to the end of the input; when A2 is a line number not after
  A1's line, the range is that one line.

So `1,/^$/` is the first block of a file up to its first empty line, but `1,/x/` does not stop at line 1
even when it matches `x`: `0,/x/` does.

**Blocks.** `{ ... }` groups commands under one address, and the commands inside may have their own
address: they run when both select the line.

```
/^\\[global\\]$/,/^\\[/{          # in the [global] section of smb.conf...
    /^[[:space:]]*;/d           # ...delete the comments
}
```
""": """

Une **adresse** placée avant une commande choisit les lignes sur lesquelles elle s'exécute ; sans adresse, elle
s'exécute sur chaque ligne.

| adresse | sélectionne |
|---------|---------|
| `5` | la ligne 5 (comptée sur toute l'entrée, sauf avec `-s`) |
| `$` | la dernière ligne |
| `/regex/` | les lignes qui correspondent à l'expression régulière |
| `\\%regex%` | la même chose, avec `%` (ou un autre caractère) comme délimiteur : pratique quand la regex contient `/` |
| `/regex/I` | **GNU** : la même chose, majuscules et minuscules confondues |
| `A1,A2` | une **plage** : d'une ligne que A1 sélectionne jusqu'à la ligne suivante que A2 sélectionne, toutes deux incluses |
| `A1,+N` | **GNU** : A1 et les N lignes suivantes |
| `A1,~N` | **GNU** : de A1 jusqu'à la ligne suivante dont le numéro est un multiple de N |
| `0,/regex/` | **GNU** : comme `1,/regex/`, mais la regex peut déjà correspondre à la ligne 1 |
| `PREMIER~PAS` | **GNU** : les lignes PREMIER, PREMIER+PAS, PREMIER+2×PAS... (`0~2` : les lignes paires) |
| `A!` | après une adresse : les lignes qu'elle ne sélectionne **pas** |

```
sed -n '3,5p' /etc/passwd                     # les lignes 3 à 5
sed '1d' report.csv                           # tout sauf l'en-tête
sed -n '$p' /var/log/syslog                   # la dernière ligne
sed -n '/^-----BEGIN/,/^-----END/p' bundle.pem   # chaque certificat d'un bundle
sed -n '\\%^/dev/sd%p' /etc/fstab               # les lignes qui commencent par /dev/sd
sed '/^#/!s/^/    /' notes.txt                # indenter les lignes qui ne sont pas des commentaires
```

Comment fonctionne une **plage**, ligne après ligne :

- quand A1 sélectionne une ligne, la plage commence sur elle ; **A2 est testée à partir de la ligne suivante**
  (ainsi `/x/,/x/` va d'une ligne `x` à la suivante) ;
- la plage se termine sur la ligne que A2 sélectionne, incluse ; puis sed cherche de nouveau A1 : une plage
  **recommence** autant de fois que A1 correspond ;
- quand A2 ne correspond jamais, la plage va jusqu'à la fin de l'entrée ; quand A2 est un numéro de ligne qui
  n'est pas après la ligne de A1, la plage se réduit à cette seule ligne.

Ainsi `1,/^$/` est le premier bloc d'un fichier jusqu'à sa première ligne vide, mais `1,/x/` ne s'arrête pas à la
ligne 1 même quand elle correspond à `x` : `0,/x/`, lui, s'y arrête.

**Blocs.** `{ ... }` regroupe des commandes sous une seule adresse, et les commandes à l'intérieur peuvent avoir
leur propre adresse : elles s'exécutent quand les deux sélectionnent la ligne.

```
/^\\[global\\]$/,/^\\[/{          # dans la section [global] de smb.conf...
    /^[[:space:]]*;/d           # ...supprimer les commentaires
}
```
""",
    "Regular expressions": "Expressions régulières",
    """

sed uses **basic regular expressions** (BRE) by default:

| BRE | matches |
|-----|---------|
| `.` | any character |
| `*` | the previous item, 0 or more times |
| `^`, `$` | the start, the end of the line |
| `[abc]`, `[a-z]`, `[^,]` | a character of the set, of the range, out of the set |
| `[[:space:]]`, `[[:blank:]]`, `[[:digit:]]`, `[[:alpha:]]`, `[[:upper:]]` | a blank or newline, a space or tab, a digit, a letter, a capital |
| `\\{3\\}`, `\\{2,5\\}`, `\\{2,\\}` | the previous item 3 times, 2 to 5 times, at least twice |
| `\\(...\\)` | a group (for `\\{\\}`, `*`, and the back-references of sed 2) |
| `\\+`, `\\?`, `\\|` | **GNU**: 1 or more, 0 or 1, an alternative |
| `\\t`, `\\n` | **GNU**: a tab, a newline |

- A regex matches **anywhere** in the line: `/root/` selects `chroot` too. Anchor it (`/^root:/`) or
  write the whole field.
- A special character is made literal with `\\`: `\\.` a dot, `\\[` a bracket, `\\/` a slash inside
  `/.../`, `\\$` a dollar. In BRE, `+ ? | ( ) { }` are literal **unless** preceded by `\\`.
- `sed -E` (sed 2) switches to the extended form, where `+ ? | ( ) { }` are special without backslash.
- `/regex/I` (**GNU**) ignores the case.
""": """

sed utilise par défaut les **expressions régulières basiques** (BRE) :

| BRE | correspond à |
|-----|---------|
| `.` | n'importe quel caractère |
| `*` | l'élément précédent, 0 fois ou plus |
| `^`, `$` | le début, la fin de la ligne |
| `[abc]`, `[a-z]`, `[^,]` | un caractère de l'ensemble, de l'intervalle, hors de l'ensemble |
| `[[:space:]]`, `[[:blank:]]`, `[[:digit:]]`, `[[:alpha:]]`, `[[:upper:]]` | un blanc ou un saut de ligne, une espace ou une tabulation, un chiffre, une lettre, une majuscule |
| `\\{3\\}`, `\\{2,5\\}`, `\\{2,\\}` | l'élément précédent 3 fois, de 2 à 5 fois, au moins deux fois |
| `\\(...\\)` | un groupe (pour `\\{\\}`, `*`, et les références arrière du TP sed 2) |
| `\\+`, `\\?`, `\\|` | **GNU** : 1 fois ou plus, 0 ou 1 fois, une alternative |
| `\\t`, `\\n` | **GNU** : une tabulation, un saut de ligne |

- Une regex correspond **n'importe où** dans la ligne : `/root/` sélectionne aussi `chroot`. Ancrez-la
  (`/^root:/`) ou écrivez le champ entier.
- Un caractère spécial devient littéral avec `\\` : `\\.` un point, `\\[` un crochet, `\\/` une barre oblique à
  l'intérieur de `/.../`, `\\$` un dollar. En BRE, `+ ? | ( ) { }` sont littéraux **sauf** s'ils sont précédés de
  `\\`.
- `sed -E` (TP sed 2) passe à la forme étendue, où `+ ? | ( ) { }` sont spéciaux sans barre oblique inverse.
- `/regex/I` (**GNU**) ignore la casse.
""",
    "Commands": "Commandes",
    """

| command | effect |
|---------|--------|
| `p` | print the pattern space now |
| `d` | delete the pattern space and start the next cycle (the rest of the script does not run on this line) |
| `q [CODE]` | print the pattern space (unless `-n`), then stop; CODE is the exit status of sed |
| `Q [CODE]` | **GNU**: stop without printing |
| `=` | print the number of the line, on its own line |
| `l [N]` | print the pattern space unambiguously: `\\t` for a tab, `\\\\` for a backslash, octal for other bytes, `$` at the end; the lines are cut at 70 characters (`l 0`: never cut) |
| `{ ... }` | a block of commands |

```
sed -n '/ssh/{=;p}' /etc/services       # the number and the text of each line that holds ssh
sed '/^$/q' message.eml                 # the headers of a mail and the empty line after them
sed '/^$/Q' message.eml                 # the headers only
sed -n '$=' /etc/passwd                 # the number of lines (as wc -l)
sed 10q big.log                         # the first 10 lines, without reading the rest (as head)
printf 'a\\tb \\n' | sed -n l          # a\\tb $
```

`q` makes sed stop reading: on a big file, `sed -n '/x/{p;q}'` gives the first match at once, where
`sed -n '/x/p'` reads everything and prints every match.
""": """

| commande | effet |
|---------|--------|
| `p` | affiche l'espace de travail tout de suite |
| `d` | supprime l'espace de travail et commence le cycle suivant (le reste du script ne s'exécute pas sur cette ligne) |
| `q [CODE]` | affiche l'espace de travail (sauf avec `-n`), puis s'arrête ; CODE est le code de retour de sed |
| `Q [CODE]` | **GNU** : s'arrête sans afficher |
| `=` | affiche le numéro de la ligne, sur une ligne à part |
| `l [N]` | affiche l'espace de travail sans ambiguïté : `\\t` pour une tabulation, `\\\\` pour une barre oblique inverse, de l'octal pour les autres octets, `$` à la fin ; les lignes sont coupées à 70 caractères (`l 0` : jamais coupées) |
| `{ ... }` | un bloc de commandes |

```
sed -n '/ssh/{=;p}' /etc/services       # le numéro et le texte de chaque ligne qui contient ssh
sed '/^$/q' message.eml                 # les en-têtes d'un mail et la ligne vide qui les suit
sed '/^$/Q' message.eml                 # les en-têtes seulement
sed -n '$=' /etc/passwd                 # le nombre de lignes (comme wc -l)
sed 10q big.log                         # les 10 premières lignes, sans lire la suite (comme head)
printf 'a\\tb \\n' | sed -n l          # a\\tb $
```

`q` fait cesser la lecture : sur un gros fichier, `sed -n '/x/{p;q}'` donne la première correspondance tout de
suite, là où `sed -n '/x/p'` lit tout et affiche chaque correspondance.
""",
    "Adding, changing and translating lines": "Ajouter, modifier et translittérer des lignes",
    """

| command | effect |
|---------|--------|
| `i\\` TEXT | print TEXT before the line (**i**nsert) |
| `a\\` TEXT | print TEXT after the line (**a**ppend), at the end of the cycle |
| `c\\` TEXT | delete the line and print TEXT instead (**c**hange) |
| `y/abc/xyz/` | replace each character of the first list by the one at the same place in the second one |

The POSIX form puts the text on the next line, and each line of a text of several lines but the last
ends with `\\`:

```
/^\\[mysqld\\]$/a\\
bind-address = 127.0.0.1\\
skip-name-resolve
```

**GNU** also accepts the text on the same line: `sed '1i # generated file'`, `sed '$a exit 0'`. Then
the blanks at the start of the text are removed; `a\\   text` keeps them. The text goes to the end of
the line: `sed '1a X; 2d'` appends `X; 2d`.

- `i\\` and `a\\` print their text even under `-n`; `a` prints it when the cycle ends, even when a later
  `d` deletes the line (but a `d` that runs **before** the `a` ends the cycle first: the `a` never runs).
- `c` on a **range** prints its text once, at the end of the range (`2,4c\\` replaces three lines by
  one); inside a block, `2,4{c\\ ...}` replaces each line. With `!`, `2,4!c\\` replaces each line
  out of the range.
- `y` needs two lists of the same length and knows no range: `y/a-f/A-F/` changes `a`, `-` and `f`
  only. It changes the whole pattern space; give it an address to choose the lines.
- To insert an empty line: `sed '3i\\\\'` on the command line, or `3i\\` followed by an empty line in a
  script file.

A change that must be made **once** (a header line, a last line) is guarded by an address with `!`:
`1{/^#!/!i\\ ...}` inserts a line before line 1 only when line 1 is not a `#!` line. Run twice, such a
script changes nothing the second time: it is **idempotent**, which is what a configuration script
must be.
""": """

| commande | effet |
|---------|--------|
| `i\\` TEXTE | affiche TEXTE avant la ligne (**i**nsert, insérer) |
| `a\\` TEXTE | affiche TEXTE après la ligne (**a**ppend, ajouter), à la fin du cycle |
| `c\\` TEXTE | supprime la ligne et affiche TEXTE à sa place (**c**hange, remplacer) |
| `y/abc/xyz/` | remplace chaque caractère de la première liste par celui qui est à la même place dans la seconde |

La forme POSIX met le texte sur la ligne suivante, et chaque ligne d'un texte de plusieurs lignes, sauf la
dernière, se termine par `\\` :

```
/^\\[mysqld\\]$/a\\
bind-address = 127.0.0.1\\
skip-name-resolve
```

**GNU** accepte aussi le texte sur la même ligne : `sed '1i # generated file'`, `sed '$a exit 0'`. Les blancs du
début du texte sont alors supprimés ; `a\\   texte` les garde. Le texte va jusqu'à la fin de la ligne :
`sed '1a X; 2d'` ajoute `X; 2d`.

- `i\\` et `a\\` affichent leur texte même avec `-n` ; `a` l'affiche à la fin du cycle, même quand un `d` placé plus
  loin supprime la ligne (mais un `d` exécuté **avant** le `a` termine d'abord le cycle : le `a` ne s'exécute
  jamais).
- `c` sur une **plage** affiche son texte une seule fois, à la fin de la plage (`2,4c\\` remplace trois lignes par
  une seule) ; dans un bloc, `2,4{c\\ ...}` remplace chaque ligne. Avec `!`, `2,4!c\\` remplace chaque ligne hors
  de la plage.
- `y` demande deux listes de même longueur et ne connaît pas les intervalles : `y/a-f/A-F/` ne change que `a`,
  `-` et `f`. Il change tout l'espace de travail ; donnez-lui une adresse pour choisir les lignes.
- Pour insérer une ligne vide : `sed '3i\\\\'` sur la ligne de commande, ou `3i\\` suivi d'une ligne vide dans un
  fichier de script.

Une modification qui doit être faite **une seule fois** (une ligne d'en-tête, une dernière ligne) est protégée par
une adresse avec `!` : `1{/^#!/!i\\ ...}` insère une ligne avant la ligne 1 seulement quand la ligne 1 n'est pas
une ligne `#!`. Lancé deux fois, un tel script ne change rien la seconde fois : il est **idempotent**, ce que doit
être un script de configuration.
""",
    "Portability (going further)": "Portabilité (pour aller plus loin)",
    """

POSIX defines `p d q = l a i c y`, the line and regex addresses, ranges, `!`, blocks, `-n -e -f`, and
BRE. Everything marked **GNU** in this course is an extension:

- `sed --posix` refuses some of them (`0,/x/` is "invalid usage of line address 0", `/x/I` an unknown
  command) and treats others as plain characters (`\\+` is a `+`, `\\U` a `U`): test a portable script
  with it.
- **macOS and the BSDs** have another sed: `-i` needs a suffix argument (`sed -i '' ...`), `a`, `i`
  and `c` need the POSIX form with the text on the next line, and `0,/x/`, `FIRST~STEP` and `Q` are not
  known (recent versions accept `\\t`, `\\+` and `I`). GNU sed is `gsed` there (Homebrew).
- **busybox sed** (Alpine containers, embedded systems; `busybox sed` on the machines of this lab) has
  some GNU extensions (`-E`, the flag `I` of `s`, `\\+ \\? \\|`, `\\t`, `A1,+N`, the text of `a`, `i`, `c`
  on the same line) and lacks others: `/x/I`, `FIRST~STEP`, `A1,~N`, `Q`, `-s`, `--debug`, `--posix`;
  `0,/x/` selects no line and `l` prints nothing.

A script for one machine may use GNU sed freely; a script shipped to many systems keeps to POSIX or says
that it needs GNU sed.
""": """

POSIX définit `p d q = l a i c y`, les adresses de ligne et de regex, les plages, `!`, les blocs, `-n -e -f` et
les BRE. Tout ce que ce cours marque **GNU** est une extension :

- `sed --posix` refuse certaines d'entre elles (`0,/x/` par « invalid usage of line address 0 », `/x/I` comme une
  commande inconnue) et traite les autres comme de simples caractères (`\\+` est un `+`, `\\U` un `U`) : testez un
  script portable avec cette option.
- **macOS et les BSD** ont un autre sed : `-i` demande un argument de suffixe (`sed -i '' ...`), `a`, `i` et `c`
  demandent la forme POSIX avec le texte sur la ligne suivante, et `0,/x/`, `PREMIER~PAS` et `Q` n'y sont
  pas connus (les versions récentes acceptent `\\t`, `\\+` et `I`). GNU sed s'y appelle `gsed` (Homebrew).
- **busybox sed** (conteneurs Alpine, systèmes embarqués ; `busybox sed` sur les machines de ce TP) a
  certaines extensions GNU (`-E`, le drapeau `I` de `s`, `\\+ \\? \\|`, `\\t`, `A1,+N`, le texte de `a`, `i`,
  `c` sur la même ligne) et pas d'autres : `/x/I`, `PREMIER~PAS`, `A1,~N`, `Q`, `-s`, `--debug`, `--posix` ;
  `0,/x/` ne sélectionne aucune ligne et `l` n'affiche rien.

Un script destiné à une seule machine peut utiliser GNU sed librement ; un script distribué sur de nombreux
systèmes s'en tient à POSIX ou indique qu'il a besoin de GNU sed.
""",
    "Working method": "Méthode de travail",
    """

- Look at the lines an address selects before acting on them: `sed -n '/start/,/end/p' file`, then
  replace `p` by the real command.
- Keep scripts in files (`sed -f`): no quoting problem, room for comments.
- Try the cases that break scripts: a match on the first or the last line, a range that never ends,
  a name that is the start of another name (`web` and `web2`), a regex that matches in a comment.
- `sed --debug` shows each command run and the pattern space after it.
- On the machines of this lab, `sed-check` runs your scripts on the data of the machine and compares what
  they print with the expected output; `sed-check NAME` checks one script. By hand:
  `sed -f prog.sed data > mine.out; diff expected.out mine.out`.
- A sed that seems to wait is reading its standard input: the name of the file is missing.
""": """

- Regardez les lignes qu'une adresse sélectionne avant d'agir sur elles : `sed -n '/start/,/end/p' fichier`, puis
  remplacez `p` par la vraie commande.
- Gardez les scripts dans des fichiers (`sed -f`) : pas de problème de guillemets, et de la place pour des
  commentaires.
- Essayez les cas qui cassent les scripts : une correspondance sur la première ou la dernière ligne, une plage qui
  ne se termine jamais, un nom qui est le début d'un autre nom (`web` et `web2`), une regex qui correspond dans un
  commentaire.
- `sed --debug` montre chaque commande exécutée et l'espace de travail après elle.
- Sur les machines de ce TP, `sed-check` lance vos scripts sur les données de la machine et compare ce qu'ils
  affichent avec la sortie attendue ; `sed-check NOM` vérifie un seul script. À la main :
  `sed -f prog.sed data > mine.out; diff expected.out mine.out`.
- Un sed qui semble attendre lit son entrée standard : il manque le nom du fichier.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | sed |
|------|-----|
| some lines | `sed -n '10,20p'`, `sed -n '/re/p'` |
| all but some lines | `sed '/^#/d'`, `sed '1d'` |
| from a match to the end | `sed -n '/re/,$p'` |
| between two marks | `sed -n '/^BEGIN$/,/^END$/p'` |
| stop at the first match | `sed -n '/re/{p;q}'` |
| line numbers | `sed -n '/re/='` |
| every N-th line | `sed -n '0~N p'` (**GNU**) |
| ignore the case | `/re/I` (**GNU**) |
| add a line | `sed '1i TEXT'`, `sed '$a TEXT'` (**GNU**) |
| replace a whole line | `sed '/re/c TEXT'` (**GNU**) |
| translate characters | `sed 'y/abc/ABC/'` |
| see tabs and trailing blanks | `sed -n 'l 0'` |
""": """

| but | sed |
|------|-----|
| certaines lignes | `sed -n '10,20p'`, `sed -n '/re/p'` |
| toutes les lignes sauf certaines | `sed '/^#/d'`, `sed '1d'` |
| d'une correspondance jusqu'à la fin | `sed -n '/re/,$p'` |
| entre deux marques | `sed -n '/^BEGIN$/,/^END$/p'` |
| s'arrêter à la première correspondance | `sed -n '/re/{p;q}'` |
| les numéros de ligne | `sed -n '/re/='` |
| une ligne sur N | `sed -n '0~N p'` (**GNU**) |
| ignorer la casse | `/re/I` (**GNU**) |
| ajouter une ligne | `sed '1i TEXTE'`, `sed '$a TEXTE'` (**GNU**) |
| remplacer une ligne entière | `sed '/re/c TEXTE'` (**GNU**) |
| translittérer des caractères | `sed 'y/abc/ABC/'` |
| voir les tabulations et les blancs en fin de ligne | `sed -n 'l 0'` |
""",
    "Part 1: solution (the four scripts of server).": "Partie 1 : solution (les quatre scripts de la machine server).",
    "Part 2: solution (the three scripts of mail).": "Partie 2 : solution (les trois scripts de la machine mail).",
    "Part 3: solution (the three scripts of config).": "Partie 3 : solution (les trois scripts de la machine config).",
    "Bonus: solution (the two scripts of the bonus on config).": "Bonus : solution (les deux scripts du bonus sur la machine config).",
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
| `server` | {server} | `/etc/backup/agent.conf`, `/etc/backup/backup.ini`, `/var/log/backup.log` | part 1: `active.sed`, `section.sed`, `since.sed`, `first-error.sed` |
| `mail` | {mail} | `/var/mail/root`, `/srv/export/orders.csv`, `/etc/postfix/main.cf` | part 2: `subjects.sed`, `sample.sed`, `block-delete.sed` |
| `config` | {config} | `/etc/app/app.conf`, `/etc/app/allowed-macs`, `/var/log/app/worker.log`, `/etc/app/clients.tsv` | part 3: `banner.sed`, `setting.sed`, `macs.sed`; bonus: `tracebacks.sed`, `invisible.sed` |

Each question gives the command line that runs the script (`sed -f` or `sed -n -f`), what it must print
and the cases it must handle. On each machine, `sed-check` runs your scripts on the data of the machine
and compares what they print with the expected output (in `/home/admin/sed/expected`), `banner.sed` twice in
a row as the evaluation does; `sed-check section` checks one script.

The evaluation does not use these data: it runs each script on **two other files of the same format**,
written for the evaluation and removed afterwards, which contain the cases the question names. The
output is compared **exactly**, line by line: empty lines and blanks count. A script gets its points
when both outputs are right, half of them when one is. Write what the question describes, not a script
that only fits the data of the machine.

The values of your session: the section of `section.sed` is `[{section}]`; the day of `since.sed` is
{day}; `sample.sed` keeps every **{step}th** record; the managed block of `block-delete.sed` is `{block}`;
`setting.sed` sets `{key}` to `{value}`; `tracebacks.sed` prints **{tb}** lines after each traceback.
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
| `server` | {server} | `/etc/backup/agent.conf`, `/etc/backup/backup.ini`, `/var/log/backup.log` | partie 1 : `active.sed`, `section.sed`, `since.sed`, `first-error.sed` |
| `mail` | {mail} | `/var/mail/root`, `/srv/export/orders.csv`, `/etc/postfix/main.cf` | partie 2 : `subjects.sed`, `sample.sed`, `block-delete.sed` |
| `config` | {config} | `/etc/app/app.conf`, `/etc/app/allowed-macs`, `/var/log/app/worker.log`, `/etc/app/clients.tsv` | partie 3 : `banner.sed`, `setting.sed`, `macs.sed` ; bonus : `tracebacks.sed`, `invisible.sed` |

Chaque question donne la ligne de commande qui lance le script (`sed -f` ou `sed -n -f`), ce qu'il doit afficher
et les cas qu'il doit traiter. Sur chaque machine, `sed-check` lance vos scripts sur les données de la machine et
compare ce qu'ils affichent avec la sortie attendue (dans `/home/admin/sed/expected`), `banner.sed` deux fois de suite
comme le fait l'évaluation ; `sed-check section` vérifie un seul script.

L'évaluation n'utilise pas ces données : elle lance chaque script sur **deux autres fichiers du même format**,
écrits pour l'évaluation et supprimés ensuite, qui contiennent les cas que nomme la question. La sortie est
comparée **exactement**, ligne par ligne : les lignes vides et les blancs comptent. Un script obtient ses points
quand les deux sorties sont justes, la moitié quand une seule l'est. Écrivez ce que décrit la question, pas un
script qui ne convient qu'aux données de la machine.

Les valeurs de votre instance : la section de `section.sed` est `[{section}]` ; le jour de `since.sed` est le
{day} ; `sample.sed` garde un enregistrement sur **{step}** ; le bloc géré de `block-delete.sed` est `{block}` ;
`setting.sed` donne à `{key}` la valeur `{value}` ; `tracebacks.sed` affiche **{tb}** lignes après chaque
traceback.
""",
    """
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the scripts of one part into
`/home/admin/sed` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
hidden inputs per script into `/tmp/sre-check.XXXXXX` (drawn from the data of the project, with the cases
each question names), runs every script on both with `timeout 5` and the command line of its question
(`banner.sed` twice in a row on its second input), compares the output exactly with the Python reference
of the lab and removes the directory.
""": """
**Pour l'enseignant.** Chaque question se termine par son script de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les scripts d'une partie dans
`/home/admin/sed` de sa machine, `final` les écrit tous. Chaque évaluation lance un test par machine : il écrit deux
fichiers cachés par script dans `/tmp/sre-check.XXXXXX` (tirés des données du projet, avec les cas que nomme
chaque question), lance chaque script sur les deux avec `timeout 5` et la ligne de commande de sa question
(`banner.sed` deux fois de suite sur son second fichier), compare exactement la sortie avec la référence Python du
TP et supprime le répertoire.
""",
    "Part 1 - Selecting lines": "Partie 1 - Sélectionner des lignes",
    "Selecting lines (on server)": "Sélectionner des lignes (sur server)",
    """
Sections @@ref:sed@@ to @@ref:commands@@ of the Informations tab. On `server`, write the four scripts
below in `/home/admin/sed`, then check them with `sed-check`. The backup service of `server` keeps its
configuration in `/etc/backup/agent.conf` and `/etc/backup/backup.ini`, and its log in
`/var/log/backup.log`.
""": """
Sections @@ref:sed@@ à @@ref:commands@@ de l'onglet Informations. Sur `server`, écrivez les quatre scripts
ci-dessous dans `/home/admin/sed`, puis vérifiez-les avec `sed-check`. Le service de sauvegarde de `server` garde sa
configuration dans `/etc/backup/agent.conf` et `/etc/backup/backup.ini`, et son journal dans
`/var/log/backup.log`.
""",
    """
**Hint 1.** The cycle and what `-n` changes are in section @@ref:sed@@, the addresses and the ranges
in section @@ref:addresses@@, `p`, `d`, `=` and `q` in section @@ref:commands@@, the way to check a
script in section @@ref:method@@. The outputs to obtain are in `/home/admin/sed/expected`, one file per
script.
""": """
**Indice 1.** Le cycle et ce que change `-n` sont dans la section @@ref:sed@@, les adresses et les
plages dans la section @@ref:addresses@@, `p`, `d`, `=` et `q` dans la section @@ref:commands@@, la
manière de vérifier un script dans la section @@ref:method@@. Les sorties à obtenir sont dans
`/home/admin/sed/expected`, un fichier par script.
""",
    """
**Hint 2.**

- `active.sed` runs **without** `-n`: sed prints every line that you do not delete. The three others run
  **with** `-n`: only what you print comes out.
- Look at the data before writing: `cat -A FILE` shows a tab as `^I` and the end of each line as `$`.
- After `DIFFERENT`, `sed-check` marks with `-` the lines that your script does not print and with `+`
  those that it should not print. `exit status 1` is an error in the script: the message of sed that
  follows names its line.
""": """
**Indice 2.**

- `active.sed` est lancé **sans** `-n` : sed affiche chaque ligne que vous ne supprimez pas. Les trois
  autres sont lancés **avec** `-n` : seul ce que vous affichez sort.
- Regardez les données avant d'écrire : `cat -A FICHIER` montre une tabulation par `^I` et la fin de
  chaque ligne par `$`.
- Après `DIFFERENT`, `sed-check` marque par `-` les lignes que votre script n'affiche pas et par `+`
  celles qu'il ne devrait pas afficher. `exit status 1` est une erreur dans le script : le message de
  sed qui suit nomme sa ligne.
""",
    """
**Hint 3.** Write one script, check it, then go on to the next one. On `server`, for the first one:

```
sed-check active
sed -f /home/admin/sed/active.sed /etc/backup/agent.conf > /tmp/mine.out
diff /home/admin/sed/expected/active.out /tmp/mine.out
```

`diff` prints nothing when the two are the same. To see each command run and the lines it changes:

```
sed --debug -f /home/admin/sed/active.sed /etc/backup/agent.conf
```
""": """
**Indice 3.** Écrivez un script, vérifiez-le, puis passez au suivant. Sur `server`, pour le premier :

```
sed-check active
sed -f /home/admin/sed/active.sed /etc/backup/agent.conf > /tmp/mine.out
diff /home/admin/sed/expected/active.out /tmp/mine.out
```

`diff` n'affiche rien quand les deux sont identiques. Pour voir chaque commande exécutée et les lignes
qu'elle change :

```
sed --debug -f /home/admin/sed/active.sed /etc/backup/agent.conf
```
""",
    """
**For the instructor.** The hidden inputs of `server`: two configurations (`active`), two INI files
(`section`: the section in the middle with an empty line between two of its settings, then last), two
logs shared by `since` and `first-error` (the first one starts with an ERROR line; in the second one an
INFO message holds the word ERROR before the first ERROR line).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `server` : deux configurations (`active`), deux
fichiers INI (`section` : la section au milieu avec une ligne vide entre deux de ses paramètres, puis en
dernier), deux journaux partagés par `since` et
`first-error` (le premier commence par une ligne ERROR ; dans le second, un message INFO contient le mot ERROR
avant la première ligne ERROR).
""",
    "active.sed: the active lines of a configuration": "active.sed : les lignes actives d'une configuration",
    """
Command: `sed -f /home/admin/sed/active.sed FILE`, where `FILE` is a configuration file such as
`/etc/backup/agent.conf`.

Print the file without its **comment lines** (lines whose first character that is not a blank is `#`)
and without its **empty lines** and **lines made only of blanks** (spaces and tabs). Every other line
is printed unchanged, its blanks included.

The files of the evaluation have comment lines indented by spaces or by a tab, a line holding only `#`,
lines of blanks, indented settings, and settings with a `#` inside their value
(`status_url = https://host/#/status`), which stay.
""": """
Commande : `sed -f /home/admin/sed/active.sed FICHIER`, où `FICHIER` est un fichier de configuration comme
`/etc/backup/agent.conf`.

Affichez le fichier sans ses **lignes de commentaire** (les lignes dont le premier caractère qui n'est pas un
blanc est `#`), sans ses **lignes vides** et sans ses **lignes faites uniquement de blancs** (espaces et
tabulations).
Toutes les autres lignes sont affichées inchangées, blancs compris.

Les fichiers de l'évaluation ont des lignes de commentaire indentées par des espaces ou par une tabulation, une
ligne qui ne contient que `#`, des lignes de blancs, des paramètres indentés, et des paramètres avec un `#` dans
leur valeur (`status_url = https://host/#/status`), qui restent.
""",
    """
**Hint 1.** The command `d` is in section @@ref:commands@@, the anchors and the classes such as
`[[:space:]]` in section @@ref:regex@@. The example `clean.sed` of section @@ref:cmdline@@ has the form
of the script to write.
""": """
**Indice 1.** La commande `d` est dans la section @@ref:commands@@, les ancres et les classes comme
`[[:space:]]` dans la section @@ref:regex@@. L'exemple `clean.sed` de la section @@ref:cmdline@@ a la
forme du script à écrire.
""",
    """
**Hint 2.**

- Two deletions, one per line of the script: the comment lines, then the lines that hold nothing but
  blanks.
- `/#/d` also deletes `status_url = https://.../#/status`: only blanks may come between the start of the
  line and the `#`.
- `/^$/d` keeps the lines of blanks, which look empty on the screen: `cat -A /etc/backup/agent.conf`
  tells them apart (a tab is `^I`, the end of the line `$`).
- Do not touch the blanks of the other lines: the output is compared exactly.
""": """
**Indice 2.**

- Deux suppressions, une par ligne du script : les lignes de commentaire, puis celles qui ne contiennent
  que des blancs.
- `/#/d` supprime aussi `status_url = https://.../#/status` : entre le début de la ligne et le `#`, il
  ne doit y avoir que des blancs.
- `/^$/d` garde les lignes de blancs, qui semblent vides à l'écran : `cat -A /etc/backup/agent.conf` les
  distingue (une tabulation est `^I`, la fin de la ligne `$`).
- Ne touchez pas aux blancs des autres lignes : la sortie est comparée exactement.
""",
    """
**Hint 3.** On `server`, in `/home/admin/sed/active.sed`:

```
{program}```

then `sed-check active`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/sed/active.sed` :

```
{program}```

puis `sed-check active`.
""",
    """
**Solution.** Two deletions; `[[:space:]]*` covers the indentation and the lines of blanks, and the `^`
keeps the settings with a `#` inside (`/#/d` would delete them):

```
{program}```
""": """
**Solution.** Deux suppressions ; `[[:space:]]*` couvre l'indentation et les lignes de blancs, et le `^` garde
les paramètres qui ont un `#` à l'intérieur (`/#/d` les supprimerait) :

```
{program}```
""",
    "active.sed: comments and blank lines removed": "active.sed : commentaires et lignes vides ou de blancs supprimés",
    "section.sed: one section of an INI file": "section.sed : une section d'un fichier INI",
    """
Command: `sed -n -f /home/admin/sed/section.sed FILE`, `FILE` an INI file such as `/etc/backup/backup.ini`:
settings, then sections that start with a header line `[name]`.

Print the section **`[{section}]`**: its header line, then every line after it up to the next line that
starts with `[`, which is **not** printed, or up to the end of the file. The lines of the section are
printed as they are (comments and empty lines included).

The files of the evaluation have a section `[{section}-backup]` before `[{section}]`, a comment that
quotes `[{section}]` in another section; in one of them `[{section}]` has an empty line between two of
its settings, in the other one it is the last section of the file.
""": """
Commande : `sed -n -f /home/admin/sed/section.sed FICHIER`, `FICHIER` étant un fichier INI comme
`/etc/backup/backup.ini` : des paramètres, puis des sections qui commencent par une ligne d'en-tête `[nom]`.

Affichez la section **`[{section}]`** : sa ligne d'en-tête, puis chaque ligne qui la suit jusqu'à la prochaine
ligne qui commence par `[`, laquelle n'est **pas** affichée, ou jusqu'à la fin du fichier. Les lignes de la
section sont affichées telles quelles (commentaires et lignes vides compris).

Les fichiers de l'évaluation ont une section `[{section}-backup]` avant `[{section}]`, un commentaire qui cite
`[{section}]` dans une autre section ; dans l'un d'eux, `[{section}]` a une ligne vide entre deux de ses
paramètres, dans l'autre c'est la dernière section du fichier.
""",
    """
**Hint 1.** The ranges `A1,A2`, the blocks `{ ... }` and an example on a section of `smb.conf` are in
section @@ref:addresses@@; the way to write a literal `[` is in section @@ref:regex@@.
""": """
**Indice 1.** Les plages `A1,A2`, les blocs `{ ... }` et un exemple sur une section de `smb.conf` sont
dans la section @@ref:addresses@@ ; la manière d'écrire un `[` littéral est dans la section
@@ref:regex@@.
""",
    """
**Hint 2.**

- A range from the header to the next line that starts with `[` also holds that next header. In a block
  on the range, print two things: the header of the section, and the lines that do **not** start with
  `[` (`!`).
- The header is written whole, `^` and `$` included: otherwise the range starts at `[{section}-backup]`
  or at the comment.
- Without a backslash, `[{section}]` means "one of these characters": the script prints nothing, without
  any error.
- Do not end the range at an empty line: a section may hold some. When the section is the last one, the
  range goes to the end of the file by itself.
""": """
**Indice 2.**

- Une plage de l'en-tête à la prochaine ligne qui commence par `[` contient aussi cet en-tête suivant.
  Dans un bloc sur la plage, affichez deux choses : l'en-tête de la section, et les lignes qui ne
  commencent **pas** par `[` (`!`).
- L'en-tête s'écrit en entier, `^` et `$` compris : sinon la plage commence à `[{section}-backup]` ou au
  commentaire.
- Sans barre oblique inverse, `[{section}]` veut dire « un de ces caractères » : le script n'affiche
  rien, sans aucune erreur.
- Ne terminez pas la plage à une ligne vide : une section peut en contenir. Quand la section est la
  dernière, la plage va d'elle-même jusqu'à la fin du fichier.
""",
    """
**Hint 3.** On `server`, in `/home/admin/sed/section.sed`:

```
{program}```

then `sed-check section`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/sed/section.sed` :

```
{program}```

puis `sed-check section`.
""",
    """
**Solution.** A range from the header to the next header; inside it, the header is printed, and every
line but a header. The anchors keep `[{section}-backup]` and the comment out (`/\\[{section}/` would start
at both):

```
{program}```
""": """
**Solution.** Une plage de l'en-tête jusqu'à l'en-tête suivant ; à l'intérieur, l'en-tête est affiché, ainsi que
chaque ligne qui n'est pas un en-tête. Les ancres tiennent à l'écart `[{section}-backup]` et le commentaire
(`/\\[{section}/` commencerait sur les deux) :

```
{program}```
""",
    "since.sed: a log from a given day": "since.sed : un journal à partir d'un jour donné",
    """
Command: `sed -n -f /home/admin/sed/since.sed FILE`, `FILE` in the format of `/var/log/backup.log`: lines
`YYYY-MM-DD HH:MM:SS LEVEL message`.

Print the log from the **first line of {day}** to the **end of the file**.

The files of the evaluation cover several days; in one of them {day} is the last day. A message of the
day before quotes the date {day}.
""": """
Commande : `sed -n -f /home/admin/sed/since.sed FICHIER`, `FICHIER` au format de `/var/log/backup.log` : des lignes
`YYYY-MM-DD HH:MM:SS LEVEL message`.

Affichez le journal depuis la **première ligne du {day}** jusqu'à la **fin du fichier**.

Les fichiers de l'évaluation couvrent plusieurs jours ; dans l'un d'eux, le {day} est le dernier jour. Un message
de la veille cite la date {day}.
""",
    """
**Hint 1.** A range that ends on the last line of the input: the table of section @@ref:addresses@@
and the row "from a match to the end" of section @@ref:ref@@. The anchors are in section @@ref:regex@@.
""": """
**Indice 1.** Une plage qui se termine à la dernière ligne de l'entrée : le tableau de la section
@@ref:addresses@@ et la ligne sur la fin du fichier de la section @@ref:ref@@. Les ancres sont dans la
section @@ref:regex@@.
""",
    """
**Hint 2.**

- No date is compared: the range starts at the first line that matches, and nothing ends it before the
  last line.
- When `sed-check since` shows `+` lines of the day before, the range has started in the message that
  quotes {day}: the date of a line is at its start.
- The first line printed must be the first one of {day}, and the last one the last line of the log
  (`tail -n 1 /var/log/backup.log`).
""": """
**Indice 2.**

- Aucune date n'est comparée : la plage commence à la première ligne qui correspond, et rien ne la
  termine avant la dernière ligne.
- Quand `sed-check since` montre des lignes `+` de la veille, la plage a commencé dans le message qui
  cite le {day} : la date d'une ligne est à son début.
- La première ligne affichée doit être la première du {day}, et la dernière, la dernière ligne du
  journal (`tail -n 1 /var/log/backup.log`).
""",
    """
**Hint 3.** On `server`, in `/home/admin/sed/since.sed`:

```
{program}```

then `sed-check since`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/sed/since.sed` :

```
{program}```

puis `sed-check since`.
""",
    """
**Solution.** A range to `$`, its start anchored at the beginning of the line (the date in a message
must not start it):

```
{program}```
""": """
**Solution.** Une plage jusqu'à `$`, dont le début est ancré au début de la ligne (la date citée dans un message
ne doit pas la faire commencer) :

```
{program}```
""",
    "since.sed: a log from a given day to its end": "since.sed : un journal d'un jour donné jusqu'à sa fin",
    "first-error.sed: the first error": "first-error.sed : la première erreur",
    """
Command: `sed -n -f /home/admin/sed/first-error.sed FILE`, `FILE` in the format of `/var/log/backup.log`.

Print the **number** of the first line whose level (the third field) is `ERROR`, on a line of its own,
then that line, and **stop reading** the file:

```
42
2026-02-27 03:12:51 ERROR disk full on /srv/heron
```

The files of the evaluation have several ERROR lines; in one the first line of the file is an ERROR
line, in the other a message of an INFO line holds the word `ERROR` before the first ERROR line.
""": """
Commande : `sed -n -f /home/admin/sed/first-error.sed FICHIER`, `FICHIER` au format de `/var/log/backup.log`.

Affichez le **numéro** de la première ligne dont le niveau (le troisième champ) est `ERROR`, sur une ligne à part,
puis cette ligne, et **arrêtez de lire** le fichier :

```
42
2026-02-27 03:12:51 ERROR disk full on /srv/heron
```

Les fichiers de l'évaluation ont plusieurs lignes ERROR ; dans l'un, la première ligne du fichier est une ligne
ERROR, dans l'autre un message d'une ligne INFO contient le mot `ERROR` avant la première ligne ERROR.
""",
    """
**Hint 1.** `=`, `p` and `q` are in section @@ref:commands@@, the block that groups them under one
address in section @@ref:addresses@@, the set `[^...]` in section @@ref:regex@@.
""": """
**Indice 1.** `=`, `p` et `q` sont dans la section @@ref:commands@@, le bloc qui les groupe sous une
même adresse dans la section @@ref:addresses@@, l'ensemble `[^...]` dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- `/ERROR/` and `/ ERROR /` also select the INFO line whose message holds the word: it is the first line
  of `/var/log/backup.log`. Describe the line from its start: a field without blanks, a space, another
  field, a space, then the level.
- One address, one block, three commands in the order of the output; the one that stops sed comes last.
- Every ERROR line is printed: the command that stops is missing. Nothing is printed: it is outside the
  block, and stops sed on line 1.
""": """
**Indice 2.**

- `/ERROR/` et `/ ERROR /` sélectionnent aussi la ligne INFO dont le message contient le mot : c'est la
  première ligne de `/var/log/backup.log`. Décrivez la ligne depuis son début : un champ sans blanc, une
  espace, un autre champ, une espace, puis le niveau.
- Une adresse, un bloc, trois commandes dans l'ordre de la sortie ; celle qui arrête sed vient en
  dernier.
- Toutes les lignes ERROR s'affichent : la commande qui arrête manque. Rien ne s'affiche : elle est hors
  du bloc, et arrête sed à la ligne 1.
""",
    """
**Hint 3.** On `server`, in `/home/admin/sed/first-error.sed`:

```
{program}```

then `sed-check first-error`.
""": """
**Indice 3.** Sur `server`, dans `/home/admin/sed/first-error.sed` :

```
{program}```

puis `sed-check first-error`.
""",
    """
**Solution.** The level is the third field: the address writes the two fields before it; `=` prints the
number, `p` the line, `q` stops at once (without `q` every ERROR line would be printed):

```
{program}```
""": """
**Solution.** Le niveau est le troisième champ : l'adresse écrit les deux champs qui le précèdent ; `=` affiche le
numéro, `p` la ligne, `q` s'arrête aussitôt (sans `q`, chaque ligne ERROR serait affichée) :

```
{program}```
""",
    "first-error.sed: the first ERROR line and its number": "first-error.sed : la première ligne ERROR et son numéro",
    "Part 2 - Ranges and blocks": "Partie 2 - Plages et blocs",
    "Ranges and blocks (on mail)": "Plages et blocs (sur mail)",
    """
Sections @@ref:addresses@@ and @@ref:regex@@. On `mail`, write the three scripts below in `/home/admin/sed`.
""": """
Sections @@ref:addresses@@ et @@ref:regex@@. Sur `mail`, écrivez les trois scripts ci-dessous dans `/home/admin/sed`.
""",
    """
**Hint 1.** The ranges that restart, the blocks, `FIRST~STEP` and `/regex/I` are in section
@@ref:addresses@@, the anchors in section @@ref:regex@@. The data of `mail`: `/var/mail/root`,
`/srv/export/orders.csv` and `/etc/postfix/main.cf`.
""": """
**Indice 1.** Les plages qui recommencent, les blocs, `PREMIER~PAS` et `/regex/I` sont dans la section
@@ref:addresses@@, les ancres dans la section @@ref:regex@@. Les données de `mail` : `/var/mail/root`,
`/srv/export/orders.csv` et `/etc/postfix/main.cf`.
""",
    """
**Hint 2.**

- Print the lines that a range selects before you act on them: `sed -n '/start/,/end/p' FILE`; the real
  command replaces `p` afterwards.
- `subjects.sed` and `sample.sed` run with `-n`, `block-delete.sed` without: there, everything you do
  not delete is printed.
- When A2 never matches, a range goes to the end of the file: lines missing at the end of the output
  come from there.
""": """
**Indice 2.**

- Affichez les lignes qu'une plage sélectionne avant d'agir sur elles :
  `sed -n '/début/,/fin/p' FICHIER` ; la vraie commande remplace `p` ensuite.
- `subjects.sed` et `sample.sed` sont lancés avec `-n`, `block-delete.sed` sans : là, tout ce que vous
  ne supprimez pas s'affiche.
- Quand A2 ne correspond jamais, une plage va jusqu'à la fin du fichier : c'est de là que viennent des
  lignes manquantes à la fin de la sortie.
""",
    """
**Hint 3.** What to look at on `mail` before writing: the headers of the first message, the first
lines of the table with their numbers, the marks of the blocks:

```
sed -n '1,/^$/p' /var/mail/root
cat -n /srv/export/orders.csv | head
grep -n 'MANAGED BLOCK' /etc/postfix/main.cf
```

Then, after each script, `sed-check NAME`, and `sed-check` alone at the end.
""": """
**Indice 3.** Ce qu'il faut regarder sur `mail` avant d'écrire : les en-têtes du premier message, les
premières lignes de la table avec leurs numéros, les marques des blocs :

```
sed -n '1,/^$/p' /var/mail/root
cat -n /srv/export/orders.csv | head
grep -n 'MANAGED BLOCK' /etc/postfix/main.cf
```

Ensuite, après chaque script, `sed-check NOM`, et `sed-check` seul à la fin.
""",
    """
**For the instructor.** The hidden inputs of `mail`: two mboxes (`subjects`: the three spellings of the
header, a message without Subject, an X-Original-Subject header, forwarded messages quoted in the
bodies), two CSV files (`sample`: a number of records that is a multiple of the step, then one that is
not), two main.cf files (`block-delete`: blocks `{block}-relay` and `{block}2` around the block, then
the block at the end).
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `mail` : deux mbox (`subjects` : les trois graphies
de l'en-tête, un message sans Subject, un en-tête X-Original-Subject, des messages transférés cités dans les
corps), deux fichiers CSV (`sample` : un nombre d'enregistrements multiple du pas, puis un qui ne l'est pas), deux
fichiers main.cf (`block-delete` : des blocs `{block}-relay` et `{block}2` autour du bloc, puis le bloc à la fin).
""",
    "subjects.sed: the subjects of a mailbox": "subjects.sed : les sujets d'une boîte aux lettres",
    """
Command: `sed -n -f /home/admin/sed/subjects.sed FILE`, `FILE` an **mbox** such as `/var/mail/root`: each
message starts with a line `From ADDRESS DATE`, then its **header block** (one header per line, such as
`Subject: weekly statistics`), an empty line, and its body.

Print the `Subject:` header line of each message, as it is, in the order of the file. Only the lines of
the **header blocks** count: a body may quote a forwarded message whose lines start with `Subject:` too.
A header name may be written in any case (`subject:`, `SUBJECT:`), and other headers end with
`Subject:` (`X-Original-Subject:`), which are not printed. A message may have no Subject.
""": """
Commande : `sed -n -f /home/admin/sed/subjects.sed FICHIER`, `FICHIER` étant une **mbox** comme `/var/mail/root` :
chaque message commence par une ligne `From ADRESSE DATE`, puis son **bloc d'en-têtes** (un en-tête par ligne,
comme `Subject: weekly statistics`), une ligne vide et son corps.

Affichez la ligne d'en-tête `Subject:` de chaque message, telle quelle, dans l'ordre du fichier. Seules les lignes
des **blocs d'en-têtes** comptent : un corps peut citer un message transféré dont des lignes commencent aussi par
`Subject:`. Un nom d'en-tête peut être écrit avec n'importe quelle casse (`subject:`, `SUBJECT:`), et d'autres
en-têtes se terminent par `Subject:` (`X-Original-Subject:`) : ceux-là ne sont pas affichés. Un message peut
n'avoir aucun Subject.
""",
    """
**Hint 1.** A range that restarts at each message, a block inside it and the address that ignores the
case are in section @@ref:addresses@@.
""": """
**Indice 1.** Une plage qui recommence à chaque message, un bloc à l'intérieur et l'adresse qui ignore
la casse sont dans la section @@ref:addresses@@.
""",
    """
**Hint 2.**

- A message starts with `From` followed by a **space**; `From:` is one of its headers. The header block
  ends at the first empty line, and the range restarts by itself at the next message.
- Without the range, the `Subject:` lines of the forwarded messages come out too; without `^` in the
  inner address, `X-Original-Subject:` does.
- The `I` is glued to the address, after its last `/` and before the command.
""": """
**Indice 2.**

- Un message commence par `From` suivi d'une **espace** ; `From:` est l'un de ses en-têtes. Le bloc
  d'en-têtes se termine à la première ligne vide, et la plage recommence d'elle-même au message suivant.
- Sans la plage, les lignes `Subject:` des messages transférés sortent aussi ; sans `^` dans l'adresse
  intérieure, c'est `X-Original-Subject:`.
- Le `I` est collé à l'adresse, après son dernier `/` et avant la commande.
""",
    """
**Hint 3.** On `mail`, in `/home/admin/sed/subjects.sed`:

```
{program}```

then `sed-check subjects`.
""": """
**Indice 3.** Sur `mail`, dans `/home/admin/sed/subjects.sed` :

```
{program}```

puis `sed-check subjects`.
""",
    """
**Solution.** A range per message, from its `From ` line to the first empty line (the end of its
headers); inside it, the Subject lines, case ignored:

```
{program}```
""": """
**Solution.** Une plage par message, de sa ligne `From ` à la première ligne vide (la fin de ses en-têtes) ; à
l'intérieur, les lignes Subject, sans tenir compte de la casse :

```
{program}```
""",
    "subjects.sed: the Subject headers of a mailbox": "subjects.sed : les en-têtes Subject d'une boîte aux lettres",
    "sample.sed: a sample of a table": "sample.sed : un échantillon d'une table",
    """
Command: `sed -n -f /home/admin/sed/sample.sed FILE`, `FILE` a CSV export such as `/srv/export/orders.csv`: a
header line, then one record per line.

Print the header line, then records number {step}, {step2}, {step3}... (the line after the header is
record 1): every {step}th record, to keep a sample of the table.
""": """
Commande : `sed -n -f /home/admin/sed/sample.sed FICHIER`, `FICHIER` étant un export CSV comme
`/srv/export/orders.csv` : une ligne d'en-tête, puis un enregistrement par ligne.

Affichez la ligne d'en-tête, puis les enregistrements numéro {step}, {step2}, {step3}... (la ligne qui suit
l'en-tête est l'enregistrement 1) : un enregistrement sur {step}, pour garder un échantillon de la table.
""",
    """
**Hint 1.** One address is enough: `FIRST~STEP` in the table of section @@ref:addresses@@.
""": """
**Indice 1.** Une seule adresse suffit : `PREMIER~PAS`, dans le tableau de la section @@ref:addresses@@.
""",
    """
**Hint 2.**

- sed counts **lines**, not records: the header is line 1, and record 1 is line 2. Write down the
  numbers of the first three lines to print, then the first one and the distance between them.
- `0~{step}` prints the wrong lines: the header is missing, and each record is the one just before the
  right one.
- `cat -n /srv/export/orders.csv` numbers the lines: compare with `/home/admin/sed/expected/sample.out`.
""": """
**Indice 2.**

- sed compte des **lignes**, pas des enregistrements : l'en-tête est la ligne 1, et l'enregistrement 1
  la ligne 2. Notez les numéros des trois premières lignes à afficher, puis le premier et l'écart entre
  eux.
- `0~{step}` affiche les mauvaises lignes : l'en-tête manque, et chaque enregistrement est celui qui
  précède le bon.
- `cat -n /srv/export/orders.csv` numérote les lignes : comparez avec `/home/admin/sed/expected/sample.out`.
""",
    """
**Hint 3.** On `mail`, in `/home/admin/sed/sample.sed`:

```
{program}```

then `sed-check sample`.
""": """
**Indice 3.** Sur `mail`, dans `/home/admin/sed/sample.sed` :

```
{program}```

puis `sed-check sample`.
""",
    """
**Solution.** Record k is line k + 1: the lines to print are 1, {step1}, {step2}..., a step address of
GNU sed:

```
{program}```
""": """
**Solution.** L'enregistrement k est la ligne k + 1 : les lignes à afficher sont 1, {step1}, {step2}..., une
adresse à pas de GNU sed :

```
{program}```
""",
    "sample.sed: the header and every N-th record": "sample.sed : l'en-tête et un enregistrement sur N",
    "block-delete.sed: remove a managed block": "block-delete.sed : supprimer un bloc géré",
    """
Command: `sed -f /home/admin/sed/block-delete.sed FILE`, `FILE` a configuration such as
`/etc/postfix/main.cf`, where a configuration tool wrote **managed blocks** between two marks:

```
# BEGIN MANAGED BLOCK name
...
# END MANAGED BLOCK name
```

Print the file without the block **`{block}`**, its two marks included; everything else stays, the
other blocks too. Other blocks have names that start with `{block}` (`{block}-relay`, `{block}2`), and
in one file of the evaluation the block `{block}` ends the file.
""": """
Commande : `sed -f /home/admin/sed/block-delete.sed FICHIER`, `FICHIER` étant une configuration comme
`/etc/postfix/main.cf`, où un outil de configuration a écrit des **blocs gérés** entre deux marques :

```
# BEGIN MANAGED BLOCK name
...
# END MANAGED BLOCK name
```

Affichez le fichier sans le bloc **`{block}`**, ses deux marques comprises ; tout le reste demeure, les autres
blocs aussi. D'autres blocs ont des noms qui commencent par `{block}` (`{block}-relay`, `{block}2`), et dans un
fichier de l'évaluation le bloc `{block}` termine le fichier.
""",
    """
**Hint 1.** A range between two regular expressions is in section @@ref:addresses@@, the anchors `^`
and `$` in section @@ref:regex@@, `d` in section @@ref:commands@@. This script runs without `-n`.
""": """
**Indice 1.** Une plage entre deux expressions régulières est dans la section @@ref:addresses@@, les
ancres `^` et `$` dans la section @@ref:regex@@, `d` dans la section @@ref:commands@@. Ce script est
lancé sans `-n`.
""",
    """
**Hint 2.**

- One command on one range, from the whole BEGIN mark to the whole END mark: sed prints the rest by
  itself.
- When the block `{block}-relay` disappears too, the first mark has no `$`: its text is also the start
  of the other marks.
- When the end of the file disappears with the block, the END mark is misspelt: the range never ends.
- On the output, `grep 'MANAGED BLOCK'` must still show two whole blocks, `{block}-relay` and
  `{block}2`.
""": """
**Indice 2.**

- Une commande sur une plage, de la marque BEGIN entière à la marque END entière : sed affiche le reste
  de lui-même.
- Quand le bloc `{block}-relay` disparaît aussi, la première marque n'a pas de `$` : son texte est aussi
  le début des autres marques.
- Quand la fin du fichier disparaît avec le bloc, la marque END est mal écrite : la plage ne se termine
  jamais.
- Sur la sortie, `grep 'MANAGED BLOCK'` doit encore montrer deux blocs entiers, `{block}-relay` et
  `{block}2`.
""",
    """
**Hint 3.** On `mail`, in `/home/admin/sed/block-delete.sed`:

```
{program}```

then `sed-check block-delete`.
""": """
**Indice 3.** Sur `mail`, dans `/home/admin/sed/block-delete.sed` :

```
{program}```

puis `sed-check block-delete`.
""",
    """
**Solution.** A range between the two marks, each anchored at both ends (without the `$`, the marks of
`{block}-relay` and `{block}2` would match too):

```
{program}```
""": """
**Solution.** Une plage entre les deux marques, chacune ancrée à ses deux bouts (sans le `$`, les marques de
`{block}-relay` et de `{block}2` correspondraient aussi) :

```
{program}```
""",
    "block-delete.sed: a managed block removed": "block-delete.sed : un bloc géré supprimé",
    "Part 3 - Adding and changing lines": "Partie 3 - Ajouter et modifier des lignes",
    "Adding and changing lines (on config)": "Ajouter et modifier des lignes (sur config)",
    """
Section @@ref:text@@. On `config`, write the three scripts below in `/home/admin/sed`; each is run as
`sed -f /home/admin/sed/NAME.sed FILE`.
""": """
Section @@ref:text@@. Sur `config`, écrivez les trois scripts ci-dessous dans `/home/admin/sed` ; chacun est lancé par
`sed -f /home/admin/sed/NOM.sed FICHIER`.
""",
    """
**Hint 1.** `i`, `a`, `c` and `y` are in section @@ref:text@@, the addresses `1`, `$` and `A!` in
section @@ref:addresses@@. The data of `config`: `/etc/app/app.conf` and `/etc/app/allowed-macs`.
""": """
**Indice 1.** `i`, `a`, `c` et `y` sont dans la section @@ref:text@@, les adresses `1`, `$` et `A!` dans
la section @@ref:addresses@@. Les données de `config` : `/etc/app/app.conf` et `/etc/app/allowed-macs`.
""",
    """
**Hint 2.**

- In a script file, end the line of `i`, `a` or `c` with a backslash and write the text alone on the
  next line, starting in the first column.
- Everything on the line of the text belongs to the text: a `;` or a `}` written there is printed, and
  the next command goes on a line of its own.
- The three scripts run without `-n`: a line that you do not touch is printed by itself.
""": """
**Indice 2.**

- Dans un fichier de script, terminez la ligne de `i`, `a` ou `c` par une barre oblique inverse et
  écrivez le texte seul sur la ligne suivante, à partir de la première colonne.
- Tout ce qui est sur la ligne du texte fait partie du texte : un `;` ou un `}` écrit là est affiché, et
  la commande suivante va sur une ligne à part.
- Les trois scripts sont lancés sans `-n` : une ligne que vous ne touchez pas s'affiche d'elle-même.
""",
    """
**Hint 3.** Look at the two files with their tabs (`^I`) on `config`:

```
cat -A /etc/app/app.conf
cat -A /etc/app/allowed-macs
```

A script that changes a few lines is best checked by the lines it changes, `<` before and `>` after:

```
sed -f /home/admin/sed/setting.sed /etc/app/app.conf | diff /etc/app/app.conf -
```

Then, after each script, `sed-check NAME`.
""": """
**Indice 3.** Regardez les deux fichiers avec leurs tabulations (`^I`) sur `config` :

```
cat -A /etc/app/app.conf
cat -A /etc/app/allowed-macs
```

Un script qui change quelques lignes se vérifie le mieux par les lignes qu'il change, `<` avant et `>`
après :

```
sed -f /home/admin/sed/setting.sed /etc/app/app.conf | diff /etc/app/app.conf -
```

Ensuite, après chaque script, `sed-check NOM`.
""",
    """
**For the instructor.** The hidden inputs of `config`: for `banner`, a file of one line, then a file with
the banner on its line 3, run twice in a row; for `setting`, two configurations where the setting is
commented out with its default, named in a comment and active (indented by a tab and without blanks around `=`
in the first one), with a setting whose name starts with it (`{key}_extra`); for `macs`, two lists with comments in capitals, MAC addresses in both forms and lines that
look like one.
""": """
**Pour l'enseignant.** Les fichiers cachés de l'évaluation sur `config` : pour `banner`, un fichier d'une ligne,
puis un fichier avec la bannière sur sa ligne 3, lancé deux fois de suite ; pour `setting`, deux configurations
où le paramètre est commenté avec sa valeur par défaut, nommé dans un commentaire et actif (indenté par une
tabulation et sans blancs autour de `=` dans la première), avec un paramètre dont le nom commence par le sien (`{key}_extra`) ; pour `macs`, deux listes avec des commentaires en majuscules, des
adresses MAC sous les deux formes et des lignes qui ressemblent à une adresse.
""",
    "banner.sed: a managed file": "banner.sed : un fichier géré",
    """
`FILE` is a configuration such as `/etc/app/app.conf`. Print the file with:

- the line `{banner}` **before** its first line, unless its first line is already exactly that line;
- the line `{end}` **after** its last line, unless its last line is already exactly that line.

Nothing else changes. Run on its own output, the script must change nothing: the evaluation runs it on
a file of **one line**, and **twice in a row** (`sed -f banner.sed FILE | sed -f banner.sed`) on a file
whose line 3 is a copy of the banner.
""": """
`FICHIER` est une configuration comme `/etc/app/app.conf`. Affichez le fichier avec :

- la ligne `{banner}` **avant** sa première ligne, sauf si sa première ligne est déjà exactement cette ligne ;
- la ligne `{end}` **après** sa dernière ligne, sauf si sa dernière ligne est déjà exactement cette ligne.

Rien d'autre ne change. Lancé sur sa propre sortie, le script ne doit rien changer : l'évaluation le lance sur un
fichier d'**une ligne**, et **deux fois de suite** (`sed -f banner.sed FICHIER | sed -f banner.sed`) sur un
fichier dont la ligne 3 est une copie de la bannière.
""",
    """
**Hint 1.** The commands `i` and `a`, and the last paragraph on a change that is made once, are in
section @@ref:text@@; the addresses `1` and `$`, the blocks and `!` in section @@ref:addresses@@.
""": """
**Indice 1.** Les commandes `i` et `a`, et le dernier paragraphe sur une modification faite une seule
fois, sont dans la section @@ref:text@@ ; les adresses `1` et `$`, les blocs et `!` dans la section
@@ref:addresses@@.
""",
    """
**Hint 2.**

- Two blocks, one on line 1 and one on the last line. In each, a regular expression for the whole mark
  followed by `!`, then `i` or `a`: the command runs only when the line is not the mark yet.
- The place counts, not the presence: a banner on line 3 says nothing about line 1.
- `unmatched` and a brace in the message of sed: the closing brace is at the end of the line of the
  text, where it is text. Give it a line of its own.
- The proof is the second run: `sed -f banner.sed FILE | sed -f banner.sed` must print the same thing as
  one run.
""": """
**Indice 2.**

- Deux blocs, un sur la ligne 1 et un sur la dernière ligne. Dans chacun, une expression régulière pour
  la marque entière suivie de `!`, puis `i` ou `a` : la commande ne s'exécute que si la ligne n'est pas
  encore la marque.
- C'est la place qui compte, pas la présence : une bannière sur la ligne 3 ne dit rien de la ligne 1.
- `unmatched` et une accolade dans le message de sed : l'accolade fermante est au bout de la ligne du
  texte, où elle est du texte. Donnez-lui une ligne à part.
- La preuve est la deuxième exécution : `sed -f banner.sed FICHIER | sed -f banner.sed` doit afficher la
  même chose qu'une seule.
""",
    """
**Hint 3.** On `config`, in `/home/admin/sed/banner.sed`:

```
{program}```

then `sed-check banner`.
""": """
**Indice 3.** Sur `config`, dans `/home/admin/sed/banner.sed` :

```
{program}```

puis `sed-check banner`.
""",
    """
**Solution.** A block on line 1 and a block on the last line; inside each, `!` runs `i` or `a` only when
the line is not already the mark. On a file of one line both blocks run:

```
{program}```
""": """
**Solution.** Un bloc sur la ligne 1 et un bloc sur la dernière ligne ; dans chacun, `!` n'exécute `i` ou `a` que
lorsque la ligne n'est pas déjà la marque. Sur un fichier d'une ligne, les deux blocs s'exécutent :

```
{program}```
""",
    "banner.sed: a banner and an end mark, added once": "banner.sed : une bannière et une marque de fin, ajoutées une seule fois",
    "setting.sed: change a setting": "setting.sed : changer un paramètre",
    """
`FILE` is a configuration of lines `name = value`, such as `/etc/app/app.conf`. Replace the **active**
line of the setting `{key}` (the line whose first word is `{key}`, maybe after blanks, followed by `=`,
with or without blanks around it) by the line `{key} = {value}`. Every other line stays, among them the
commented-out line `#{key} = ...`, a comment that names `{key}`, and the setting `{key}_extra`.
""": """
`FICHIER` est une configuration de lignes `nom = valeur`, comme `/etc/app/app.conf`. Remplacez la ligne
**active** du paramètre `{key}` (la ligne dont le premier mot est `{key}`, éventuellement précédé de blancs, et
suivi de `=`, avec ou sans blancs autour) par la ligne `{key} = {value}`. Toutes les autres lignes restent, dont
la ligne commentée `#{key} = ...`, un commentaire qui nomme `{key}`, et le paramètre `{key}_extra`.
""",
    """
**Hint 1.** The command that replaces a whole line is in section @@ref:text@@; `[[:space:]]`, `*` and
`^` are in section @@ref:regex@@.
""": """
**Indice 1.** La commande qui remplace une ligne entière est dans la section @@ref:text@@ ;
`[[:space:]]`, `*` et `^` sont dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- Describe the line from its start: blanks or nothing, the name, blanks or nothing, `=`. The `^` keeps
  out `#{key}` and the comment, the `=` after the name keeps out `{key}_extra`.
- In `/etc/app/app.conf` the active line starts with a **tab** (`cat -A` shows `^I`): a space followed
  by `*` does not match it.
- The new line replaces the old one entirely: it is not indented.
""": """
**Indice 2.**

- Décrivez la ligne depuis son début : des blancs ou rien, le nom, des blancs ou rien, `=`. Le `^`
  écarte `#{key}` et le commentaire, le `=` après le nom écarte `{key}_extra`.
- Dans `/etc/app/app.conf`, la ligne active commence par une **tabulation** (`cat -A` montre `^I`) : une
  espace suivie de `*` ne lui correspond pas.
- La nouvelle ligne remplace entièrement l'ancienne : elle n'est pas indentée.
""",
    """
**Hint 3.** On `config`, in `/home/admin/sed/setting.sed`:

```
{program}```

then `sed-check setting`.
""": """
**Indice 3.** Sur `config`, dans `/home/admin/sed/setting.sed` :

```
{program}```

puis `sed-check setting`.
""",
    """
**Solution.** `c` replaces the whole line; the address allows blanks before the name and around `=`, and
the `=` right after the name (blanks apart) keeps `{key}_extra` out:

```
{program}```
""": """
**Solution.** `c` remplace la ligne entière ; l'adresse permet des blancs avant le nom et autour de `=`, et le `=`
juste après le nom (aux blancs près) tient `{key}_extra` à l'écart :

```
{program}```
""",
    "setting.sed: the active line of a setting replaced": "setting.sed : la ligne active d'un paramètre remplacée",
    "macs.sed: MAC addresses in the Linux form": "macs.sed : des adresses MAC sous la forme Linux",
    """
`FILE` is a list of MAC addresses such as `/etc/app/allowed-macs`, copied from Windows machines: an
address per line, in the form `52-54-00-AB-CD-EF`, with comments and empty lines.

Write each line that is **exactly a MAC address in the Windows form** (six pairs of hexadecimal digits in
capitals, separated by `-`) in the Linux form: the letters in lower case, `:` instead of `-`
(`52:54:00:ab:cd:ef`). Every other line stays as it is: the comments (which hold capitals and dashes),
the addresses already in the Linux form, and lines that only start like an address.
""": """
`FICHIER` est une liste d'adresses MAC comme `/etc/app/allowed-macs`, copiées depuis des machines Windows : une
adresse par ligne, sous la forme `52-54-00-AB-CD-EF`, avec des commentaires et des lignes vides.

Écrivez sous la forme Linux chaque ligne qui est **exactement une adresse MAC sous la forme Windows** (six paires
de chiffres hexadécimaux en majuscules, séparées par `-`) : les lettres en minuscules, `:` au lieu de `-`
(`52:54:00:ab:cd:ef`). Toutes les autres lignes restent telles quelles : les commentaires (qui contiennent des
majuscules et des tirets), les adresses déjà sous la forme Linux, et les lignes qui commencent seulement comme une
adresse.
""",
    """
**Hint 1.** The command `y` and its two lists are in section @@ref:text@@; the repetition of an item
or of a group, `\\{N\\}` and `\\(...\\)`, in section @@ref:regex@@.
""": """
**Indice 1.** La commande `y` et ses deux listes sont dans la section @@ref:text@@ ; la répétition d'un
élément ou d'un groupe, `\\{N\\}` et `\\(...\\)`, dans la section @@ref:regex@@.
""",
    """
**Hint 2.**

- `y` changes the whole line: without an address, the capitals and the dashes of the comments change
  too.
- The address describes a line from `^` to `$`: a pair of characters of `[0-9A-F]`, then five times a
  group made of a dash and a pair.
- `y` knows no range: `A-F` in its list means the three characters `A`, `-` and `F`. Write the six
  letters and the dash, and in the second list the character that replaces each one, in the same order.
""": """
**Indice 2.**

- `y` change toute la ligne : sans adresse, les majuscules et les tirets des commentaires changent
  aussi.
- L'adresse décrit une ligne de `^` à `$` : une paire de caractères de `[0-9A-F]`, puis cinq fois un
  groupe formé d'un tiret et d'une paire.
- `y` ne connaît pas les intervalles : `A-F` dans sa liste veut dire les trois caractères `A`, `-` et
  `F`. Écrivez les six lettres et le tiret, et dans la seconde liste le caractère qui remplace chacun,
  dans le même ordre.
""",
    """
**Hint 3.** On `config`, in `/home/admin/sed/macs.sed`:

```
{program}```

then `sed-check macs`.
""": """
**Indice 3.** Sur `config`, dans `/home/admin/sed/macs.sed` :

```
{program}```

puis `sed-check macs`.
""",
    """
**Solution.** `y` translates the characters; its address selects the whole lines that are an address,
since `y` changes the whole pattern space:

```
{program}```
""": """
**Solution.** `y` translittère les caractères ; son adresse sélectionne les lignes entières qui sont une adresse,
puisque `y` change tout l'espace de travail :

```
{program}```
""",
    "macs.sed: y on the lines that are MAC addresses": "macs.sed : y sur les lignes qui sont des adresses MAC",
    "Bonus - Ranges of N lines and invisible characters": "Bonus - Plages de N lignes et caractères invisibles",
    "Bonus: ranges of N lines and invisible characters (on config)": "Bonus : plages de N lignes et caractères invisibles (sur config)",
    """
Sections @@ref:addresses@@ and @@ref:commands@@. Two more scripts on `config`, run with
`sed -n -f /home/admin/sed/NAME.sed FILE`.

1. `tracebacks.sed`, on a log such as `/var/log/app/worker.log`: print each line that **starts** with
   `Traceback`, and the **{tb}** lines after it (a traceback is never closer than that to the next one;
   a line that names Traceback elsewhere does not start one).
2. `invisible.sed`, on a file such as `/etc/app/clients.tsv`: for each line that holds a **tab** or ends
   with a **blank** (a space or a tab), print it as the command `l` shows it, **on one line of output
   whatever its length**: `\\t` for a tab, `\\\\` for a backslash, `$` at the end. The files of the
   evaluation have a backslash in a path and a long line.
""": """
Sections @@ref:addresses@@ et @@ref:commands@@. Deux scripts de plus sur `config`, lancés par
`sed -n -f /home/admin/sed/NOM.sed FICHIER`.

1. `tracebacks.sed`, sur un journal comme `/var/log/app/worker.log` : affichez chaque ligne qui **commence** par
   `Traceback`, et les **{tb}** lignes qui la suivent (un traceback n'est jamais plus proche que cela du suivant ;
   une ligne qui nomme Traceback ailleurs qu'au début n'en commence pas un).
2. `invisible.sed`, sur un fichier comme `/etc/app/clients.tsv` : pour chaque ligne qui contient une
   **tabulation** ou se termine par un **blanc** (une espace ou une tabulation), affichez-la comme la commande `l`
   la montre, **sur une seule ligne de sortie quelle que soit sa longueur** : `\\t` pour une tabulation, `\\\\` pour
   une barre oblique inverse, `$` à la fin. Les fichiers de l'évaluation ont une barre oblique inverse dans un
   chemin et une longue ligne.
""",
    """
**Hint 1.** `A1,+N` is in the table of section @@ref:addresses@@, the command `l` and its number in
the one of section @@ref:commands@@, the tab `\\t` and the alternative `\\|` in section @@ref:regex@@.
""": """
**Indice 1.** `A1,+N` est dans le tableau de la section @@ref:addresses@@, la commande `l` et son nombre
dans celui de la section @@ref:commands@@, la tabulation `\\t` et l'alternative `\\|` dans la section
@@ref:regex@@.
""",
    """
**Hint 2.**

- `tracebacks.sed`: the N of `A1,+N` does not count the line `Traceback` itself. A line `+` that ends
  with `(Traceback printed to stderr)` means that the address has no `^`.
- `invisible.sed`: one address with an alternative, a tab anywhere or a blank at the end of the line.
- A line of output that ends with `\\` was cut at 70 characters by `l`: its number says how long a line
  may be.
- `l` prints by itself, even with `-n`: a `p` beside it would print the line a second time.
""": """
**Indice 2.**

- `tracebacks.sed` : le N de `A1,+N` ne compte pas la ligne `Traceback` elle-même. Une ligne `+` qui se
  termine par `(Traceback printed to stderr)` veut dire que l'adresse n'a pas de `^`.
- `invisible.sed` : une seule adresse avec une alternative, une tabulation n'importe où ou un blanc à la
  fin de la ligne.
- Une ligne de sortie qui se termine par `\\` a été coupée à 70 caractères par `l` : son nombre dit
  quelle longueur une ligne peut avoir.
- `l` affiche de lui-même, même avec `-n` : un `p` à côté afficherait la ligne une seconde fois.
""",
    """
**Hint 3.** On `config`, in `/home/admin/sed/tracebacks.sed`:

```
{tracebacks}```

and in `/home/admin/sed/invisible.sed`:

```
{invisible}```

then `sed-check tracebacks invisible`.
""": """
**Indice 3.** Sur `config`, dans `/home/admin/sed/tracebacks.sed` :

```
{tracebacks}```

et dans `/home/admin/sed/invisible.sed` :

```
{invisible}```

puis `sed-check tracebacks invisible`.
""",
    """
**Solution.** `tracebacks.sed` is a range of N lines (GNU):

```
{tracebacks}```

`invisible.sed` selects the lines with a tab anywhere or a blank at the end, and `l 0` never cuts a line
(`l` alone cuts it at 70 characters):

```
{invisible}```
""": """
**Solution.** `tracebacks.sed` est une plage de N lignes (GNU) :

```
{tracebacks}```

`invisible.sed` sélectionne les lignes qui ont une tabulation n'importe où ou un blanc à la fin, et `l 0` ne coupe
jamais une ligne (`l` seul la coupe à 70 caractères) :

```
{invisible}```
""",
    "tracebacks.sed: each traceback and the N lines after it": "tracebacks.sed : chaque traceback et les N lignes qui le suivent",
    "invisible.sed: l 0 on the lines with tabs or trailing blanks": "invisible.sed : l 0 sur les lignes avec des tabulations ou des blancs en fin de ligne",
}}
