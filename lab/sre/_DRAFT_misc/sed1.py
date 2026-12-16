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

The scripts go in ``/root/sed`` of their machine. ``sed-check`` (``/usr/local/bin``, written by ``initial``)
runs them on the data of the machine and compares their output with the expected one, written in
``/root/sed/expected``.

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
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from ipaddress import IPv4Network
from typing import Callable, Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import CheckEntry, ProgramCase, cases_passed, check_cmd, check_script, parse_runs

default_language = "en"
tr = make_tr(default_language)

title = tr("sed 1: addresses and commands")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("server", "mail", "config")
SED_DIR = "/root/sed"
EXPECTED_DIR = f"{SED_DIR}/expected"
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


def ini_text(rnd, section: str, last: bool) -> str:
    """An INI file: settings before the first section, then sections separated by an empty line. Before
    [section]: a section [section-backup] (the name of the section followed by more), and a comment quoting
    "[section]"; [section] is the last section when *last*."""
    others = [s for s in SECTIONS if s != section]
    names = rnd.sample(others, 4)
    lines = [f"; backup jobs of {rnd.choice(WORDS)}.example.net", f"version = {rnd.randint(2, 9)}", ""]
    lines += _section(rnd, names[0], 3)
    lines += _section(rnd, f"{section}-backup", 3)
    lines += _section(rnd, names[1], 2, comment=f"# the [{section}] section is read after this one")
    if last:
        lines += _section(rnd, names[2], 3)
        lines += _section(rnd, section, 4)[:-1]
    else:
        lines += _section(rnd, section, 4)
        lines += _section(rnd, names[2], 3)
        lines += _section(rnd, names[3], 2)[:-1]
    return "\n".join(lines) + "\n"


def hidden_ini(d, i: int) -> str:
    return ini_text(_rnd(d, f"hidden:ini:{i}"), d.section, last=(i == 2))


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
                level, template = "INFO", f"purge of the snapshots planned for {day.isoformat()}"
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
        lines.insert(0, f"{first} INFO previous run ended without ERROR")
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
               "To: root@mail.example.net", f"Date: {t:%d %b %Y %H:%M:%S} +0000",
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


def app_conf_text(rnd, d, count: int, indented: bool, banner_inside: bool) -> str:
    """A configuration of the application: the setting of setting.sed active once (indented and without spaces
    around = when *indented*), commented out with its default, named in a comment, and a setting whose name
    starts with it (<key>_extra); the banner copied on line 3 when *banner_inside*."""
    keys = rnd.sample(OTHER_KEYS, count)
    lines = [f"# configuration of {rnd.choice(WORDS)}", ""]
    for key in keys:
        lines.append(f"{key} = {_value(rnd)}")
    active = f"   {d.key}={rnd.randint(1, 9)}" if indented else f"{d.key} = {rnd.randint(1, 9)}"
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
    return app_conf_text(rnd, d, 5, indented=False, banner_inside=True)


def ref_banner(text: str, d=None) -> str:
    lines = text.splitlines()
    if lines[0] != BANNER:
        lines.insert(0, BANNER)
    if lines[-1] != END_MARK:
        lines.append(END_MARK)
    return "\n".join(lines) + "\n"


def hidden_app(d, i: int) -> str:
    return app_conf_text(_rnd(d, f"hidden:app:{i}"), d, 6 if i == 1 else 8, indented=(i == 1), banner_inside=False)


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

    @property
    def path(self) -> str:
        return f"{SED_DIR}/{self.name}.sed"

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


def program_cases(d, files: Dict[str, str], program: Program) -> List[ProgramCase]:
    """The two runs of a script (banner: the second one twice in a row, its output the same as once)."""
    cases = []
    for i in (1, 2):
        name = f"{program.kind}.{i}"
        command = program.command(name)
        if program.name == "banner" and i == 2:
            command = f"sh -c '{program.command(chr(34) + '$1' + chr(34))} | sed -f {program.path}' sh {name}"
        cases.append(ProgramCase(key=f"{program.name}.{i}", command=command,
                                 expected=program.reference(files[name], d), exact=True))
    return cases


def machine_of(path: str) -> str:
    """The machine that holds a sample file."""
    return next(p.machine for p in PROGRAMS if p.sample == path)


def sample_expected(p: Program, files: Dict[str, str], d) -> str:
    """What sed-check expects of a script on the sample of its machine."""
    return p.reference(files[p.sample], d)


def check_entries(machine: str) -> List[CheckEntry]:
    return [CheckEntry(name=p.name, program=p.path, command=p.command(p.sample),
                       expected=f"{EXPECTED_DIR}/{p.name}.out", exact=True)
            for p in PROGRAMS if p.machine == machine]


# the samples of the machines

def samples(d) -> Dict[str, str]:
    """The data files written by initial."""
    return {
        AGENT_CONF: conf_text(_rnd(d, "sample:conf"), 12),
        BACKUP_INI: ini_text(_rnd(d, "sample:ini"), d.section, last=False),
        BACKUP_LOG: log_text(_rnd(d, "sample:log"), _day(d), 3, 2, error_first=False),
        MBOX: mbox_text(_rnd(d, "sample:mbox"), 7, datetime.fromisoformat(d.day + "T06:00:00") - timedelta(days=4)),
        ORDERS: orders_text(_rnd(d, "sample:orders"), d.step * 8 + 2, _day(d) - timedelta(days=12)),
        MAIN_CF: main_cf_text(_rnd(d, "sample:maincf"), d.block, at_end=False),
        APP_CONF: app_conf_text(_rnd(d, "sample:app"), d, 9, indented=True, banner_inside=False),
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

    @classmethod
    def generate(cls):
        d = cls()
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
        "server": {"image": IMAGE, "color": "lightyellow"},
        "mail": {"image": IMAGE, "color": "lightblue"},
        "config": {"image": IMAGE, "color": "lightgreen"},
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
            + info_subtitle(tr("Portability"), tag="portability")
            + tr("""

POSIX defines `p d q = l a i c y`, the line and regex addresses, ranges, `!`, blocks, `-n -e -f`, and
BRE. Everything marked **GNU** in this course is an extension:

- `sed --posix` refuses some of them (`0,/x/` is "invalid usage of line address 0", `/x/I` an unknown
  command) and treats others as plain characters (`\\+` is a `+`, `\\U` a `U`): test a portable script
  with it.
- **macOS and the BSDs** have another sed: `-i` needs a suffix argument (`sed -i '' ...`), `a`, `i`
  and `c` need the POSIX form with the text on the next line, and `\\t`, `\\+`, `I` are not known. GNU
  sed is `gsed` there (Homebrew).
- **busybox sed** (Alpine containers, embedded systems) knows most GNU extensions, not all of them.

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
| add a line | `sed '1i\\ TEXT'`, `sed '$a\\ TEXT'` |
| replace a whole line | `sed '/re/c\\ TEXT'` |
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

    def _solve_programs(self, part: str):
        for p in PROGRAMS:
            if p.part == part:
                self.file(p.machine, p.path, solution(p.name, self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four scripts of server)."))
    def solve_part1(self):
        self._solve_programs("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three scripts of mail)."))
    def solve_part2(self):
        self._solve_programs("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the three scripts of config)."))
    def solve_part3(self):
        self._solve_programs("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two scripts of the bonus on config)."))
    def solve_bonus(self):
        self._solve_programs("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every script of every part and of the bonus."))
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
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine; you
work as **root**. In each part you write **sed scripts**, in files of `/root/sed` on the machine of the
part:

| machine | address | data | scripts |
|---------|---------|------|---------|
| `server` | {server} | `/etc/backup/agent.conf`, `/etc/backup/backup.ini`, `/var/log/backup.log` | part 1: `active.sed`, `section.sed`, `since.sed`, `first-error.sed` |
| `mail` | {mail} | `/var/mail/root`, `/srv/export/orders.csv`, `/etc/postfix/main.cf` | part 2: `subjects.sed`, `sample.sed`, `block-delete.sed` |
| `config` | {config} | `/etc/app/app.conf`, `/etc/app/allowed-macs`, `/var/log/app/worker.log`, `/etc/app/clients.tsv` | part 3: `banner.sed`, `setting.sed`, `macs.sed`; bonus: `tracebacks.sed`, `invisible.sed` |

Each question gives the command line that runs the script (`sed -f` or `sed -n -f`), what it must print
and the cases it must handle. On each machine, `sed-check` runs your scripts on the data of the machine
and compares what they print with the expected output (in `/root/sed/expected`); `sed-check section`
checks one script.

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
`/root/sed` of its machine, `final` all of them. Each evaluation runs one test per machine: it writes two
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
below in `/root/sed`, then check them with `sed-check`. The backup service of `server` keeps its
configuration in `/etc/backup/agent.conf` and `/etc/backup/backup.ini`, and its log in
`/var/log/backup.log`.
""")
            + instructor(tr("""
**For the instructor.** The hidden inputs of `server`: two configurations (`active`), two INI files
(`section`: the section in the middle, then last), two logs shared by `since` and `first-error` (the
first one starts with an ERROR line; in the second one an INFO message holds the word ERROR before the
first ERROR line).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("active.sed: the active lines of a configuration"),
            hash="3d9e71a05b2fc864",
            description=tr("""
Command: `sed -f /root/sed/active.sed FILE`, where `FILE` is a configuration file such as
`/etc/backup/agent.conf`.

Print the file without its **comment lines** (lines whose first character that is not a blank is `#`)
and without its **empty lines** and **lines made only of blanks** (spaces and tabs). Every other line
is printed unchanged, its blanks included.

The files of the evaluation have comment lines indented by spaces or by a tab, a line holding only `#`,
lines of blanks, indented settings, and settings with a `#` inside their value
(`status_url = https://host/#/status`), which stay.
""")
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
Command: `sed -n -f /root/sed/section.sed FILE`, `FILE` an INI file such as `/etc/backup/backup.ini`:
settings, then sections that start with a header line `[name]`.

Print the section **`[{section}]`**: its header line, then every line after it up to the next line that
starts with `[`, which is **not** printed, or up to the end of the file. The lines of the section are
printed as they are (comments and empty lines included).

The files of the evaluation have a section `[{section}-backup]` before `[{section}]`, a comment that
quotes `[{section}]` in another section, and in one of them `[{section}]` is the last section of the
file.
""").format(section=d.section)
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
Command: `sed -n -f /root/sed/since.sed FILE`, `FILE` in the format of `/var/log/backup.log`: lines
`YYYY-MM-DD HH:MM:SS LEVEL message`.

Print the log from the **first line of {day}** to the **end of the file**.

The files of the evaluation cover several days; in one of them {day} is the last day. A message of the
day before quotes the date {day}.
""").format(day=d.day)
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
Command: `sed -n -f /root/sed/first-error.sed FILE`, `FILE` in the format of `/var/log/backup.log`.

Print the **number** of the first line whose level (the third field) is `ERROR`, on a line of its own,
then that line, and **stop reading** the file:

```
42
2026-02-27 03:12:51 ERROR disk full on /srv/heron
```

The files of the evaluation have several ERROR lines; in one the first line of the file is an ERROR
line, in the other a message of an INFO line holds the word `ERROR` before the first ERROR line.
""")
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
Sections @@ref:addresses@@ and @@ref:regex@@. On `mail`, write the three scripts below in `/root/sed`.
""")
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
Command: `sed -n -f /root/sed/subjects.sed FILE`, `FILE` an **mbox** such as `/var/mail/root`: each
message starts with a line `From ADDRESS DATE`, then its **header block** (one header per line, such as
`Subject: weekly statistics`), an empty line, and its body.

Print the `Subject:` header line of each message, as it is, in the order of the file. Only the lines of
the **header blocks** count: a body may quote a forwarded message whose lines start with `Subject:` too.
A header name may be written in any case (`subject:`, `SUBJECT:`), and other headers end with
`Subject:` (`X-Original-Subject:`), which are not printed. A message may have no Subject.
""")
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
Command: `sed -n -f /root/sed/sample.sed FILE`, `FILE` a CSV export such as `/srv/export/orders.csv`: a
header line, then one record per line.

Print the header line, then records number {step}, {step2}, {step3}... (the line after the header is
record 1): every {step}th record, to keep a sample of the table.
""").format(step=d.step, step2=2 * d.step, step3=3 * d.step)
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
Command: `sed -f /root/sed/block-delete.sed FILE`, `FILE` a configuration such as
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
Section @@ref:text@@. On `config`, write the three scripts below in `/root/sed`; each is run as
`sed -f /root/sed/NAME.sed FILE`.
""")
            + instructor(tr("""
**For the instructor.** The hidden inputs of `config`: for `banner`, a file of one line, then a file with
the banner on its line 3, run twice in a row; for `setting`, two configurations with the setting
commented out, named in a comment, followed by `{key}_extra`, and active (indented without spaces in the
first one); for `macs`, two lists with comments in capitals, MAC addresses in both forms and lines that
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
Two more scripts on `config`, run with `sed -n -f /root/sed/NAME.sed FILE`.

1. `tracebacks.sed`, on a log such as `/var/log/app/worker.log`: print each line that **starts** with
   `Traceback`, and the **{tb}** lines after it (a traceback is never closer than that to the next one;
   a line that names Traceback elsewhere does not start one).
2. `invisible.sed`, on a file such as `/etc/app/clients.tsv`: for each line that holds a **tab** or ends
   with a **blank** (a space or a tab), print it as the command `l` shows it, **on one line of output
   whatever its length**: `\\t` for a tab, `\\\\` for a backslash, `$` at the end. The files of the
   evaluation have a backslash in a path and a long line.
""").format(tb=d.tb_lines)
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


_TRANSLATIONS = {}
