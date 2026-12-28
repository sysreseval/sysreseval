"""Linux administration 4: scheduled tasks and logs: cron, at, systemd timers, the journal and logrotate.

Three machines on ``lan``, each a Debian 13 machine with a genuine systemd (image init13, privileged,
``/sbin/init``):

- ``cron``: the cron daemon (stopped and disabled at start) and its tables: a user crontab, a file of
  ``/etc/cron.d``, a weekly script run by ``run-parts``, a job every minute checked by its output
  (part 1); atd and one-off jobs: one to plan, an unwanted one to remove (part 2);
- ``timers``: a calendar timer with its oneshot service (the grader starts the service once to check
  that it works), a monotonic timer checked by the last run of its service (part 3), a randomized
  delay (bonus);
- ``logs``: questions answered with ``journalctl`` on messages written at start (priorities, units,
  identifiers), the size and retention limits of the journal checked in the configuration and in what
  journald reports after its restart (part 4); a logrotate configuration for an application, checked by
  its directives and by a forced rotation of a copy of the logs in a sandbox directory (part 5), the
  application told to reopen its file (bonus).

Points: part 1 (cron) 9, part 2 (at) 6, part 3 (timers) 11, part 4 (the journal) 9, part 5 (logrotate)
6: 41, and a bonus of 4 that builds on parts 3 and 5.

The state ``final`` (and one ``solve_<part>`` state per part) applies the reference solution;
every question ends with its solution, shown to the instructor only.
"""

import random
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Network

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry
from rsyslog import block_for, logrotate_debug_cmd, logrotate_sandbox_cmd, parse_logrotate_conf, \
    parse_logrotate_debug
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from sysadmin import (
    LOGIN_SHELL,
    at_jobs_cmd,
    lock_root_password,
    marked_cmd,
    parse_at_jobs,
    parse_crontab,
    parse_marked,
    parse_snapshot,
    parse_systemctl_show,
    same,
    stat_cmd,
    systemctl_show_cmd,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Scheduled tasks and logs: cron, at, systemd timers and the journal",
           fr="Tâches planifiées et journaux : cron, at, timers systemd et le journal")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

SYSTEMD_MACHINE = {"image": sre_docker_image("init13"), "privileged": True, "entrypoint": "/sbin/init"}
MACHINES = ("cron", "timers", "logs")
# part 1
DBADMIN, MONITOR = "dbadmin", "monitor"
DB_DUMP = "/usr/local/bin/db-dump"
CLEANUP_TMP = "/usr/local/bin/cleanup-tmp"
CRON_D = "/etc/cron.d/cleanup"
WEEKLY_SCRIPT = "/usr/local/bin/rotate-reports.sh"
HEARTBEAT_DIR = "/var/log/heartbeat"
HEARTBEAT = f"{HEARTBEAT_DIR}/monitor.log"
# part 2
NOTIFY = "/usr/local/bin/notify-maintenance"
UNWANTED = "rm -rf /srv/cache"
# part 3
MAKE_REPORT = "/usr/local/bin/make-report"
REPORT_OUT = "/var/lib/reports/latest.txt"
CLEANUP_CACHE = "/usr/local/bin/cleanup-cache"
CLEANUP_STAMP = "/var/lib/cleanup/last-run"
# part 4
DISK_TAGS = ("disk-guard", "storage-mon", "fs-watch")
SIZES = ("50M", "64M", "80M", "100M")
RETENTIONS = ("1week", "2week", "1month")
JOURNALD_DROPIN = "/etc/systemd/journald.conf.d/limits.conf"
# part 5
SHOP_USER = "shop"
SHOP_DIR = "/var/log/shop"
SHOP_LOGS = ("shop.log", "error.log")
LOGROTATE_SHOP = "/etc/logrotate.d/shop"
SANDBOX = "/var/tmp/sre-rotate"
SHOPD = "/usr/local/bin/shopd"
DELAYS = ("5min", "10min", "15min", "30min")


# ---------------------------------------------------------------------------
# programs and units written on the machines
# ---------------------------------------------------------------------------

STAMP_PROGRAM = """#!/bin/sh
mkdir -p {dir}
date '+%Y-%m-%d %H:%M:%S' > {file}
"""

NOTE_PROGRAM = """#!/bin/sh
echo "{name}: done"
"""

PAYMENT_PROGRAM = """#!/bin/sh
# a nightly payment batch: systemd reads the <N> prefix of each line as its priority
echo "<6>payment batch started"
echo "<4>slow answer from the gateway, code {warn}"
echo "<3>the gateway refused the transaction, code {code}"
echo "<6>payment batch finished with errors"
"""

SYNC_PROGRAM = """#!/bin/sh
echo "sync done: $(shuf -i 10-99 -n 1) files"
"""

SHOPD_PROGRAM = """#!/bin/bash
# shopd: keeps its log open; reopens it on SIGHUP (after a rotation)
open() { exec 3>>/var/log/shop/shop.log; }
open
trap open HUP
n=0
while :; do
    n=$((n + 1))
    echo "$(date '+%F %T') order $n processed" >&3
    sleep 5 & wait $!
done
"""

SHOPD_UNIT = f"""[Unit]
Description=Shop order daemon

[Service]
User={SHOP_USER}
ExecStart={SHOPD}
ExecReload=/bin/kill -HUP $MAINPID

[Install]
WantedBy=multi-user.target
"""

CLEANUP_SERVICE = f"""[Unit]
Description=Clean the cache

[Service]
Type=oneshot
ExecStart={CLEANUP_CACHE}
"""


def oneshot_unit(description: str, exec_start: str) -> str:
    return f"[Unit]\nDescription={description}\n\n[Service]\nType=oneshot\nExecStart={exec_start}\n"


def report_service() -> str:
    return oneshot_unit("Build the daily report", MAKE_REPORT)


def report_timer(d, delay: bool = False) -> str:
    lines = ["[Unit]", "Description=Build the daily report every day", "", "[Timer]",
             f"OnCalendar=*-*-* {d.report_time}:00", "Persistent=true"]
    if delay:
        lines.append(f"RandomizedDelaySec={d.random_delay}")
    lines += ["", "[Install]", "WantedBy=timers.target", ""]
    return "\n".join(lines)


def cleanup_timer(d) -> str:
    return "\n".join(["[Unit]", "Description=Clean the cache regularly", "", "[Timer]", "OnActiveSec=10s",
                      f"OnUnitActiveSec={d.cleanup_minutes}min", "", "[Install]", "WantedBy=timers.target", ""])


def logrotate_conf(d, reload: bool = False) -> str:
    lines = [f"{SHOP_DIR}/*.log {{", f"    {d.frequency}", f"    rotate {d.rotate_count}", "    compress",
             "    delaycompress", "    missingok", "    notifempty", f"    create 0640 {SHOP_USER} adm"]
    if reload:
        lines += ["    sharedscripts", "    postrotate", "        systemctl reload shopd", "    endscript"]
    return "\n".join(lines + ["}", ""])


def shop_history(d) -> str:
    rnd = random.Random(d.seed)
    start = datetime(2026, 1, 1) + timedelta(days=rnd.randint(0, 300))
    return "".join(f"{start + timedelta(minutes=7 * i):%F %T} order {i} processed\n" for i in range(1, 200))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    dump_hour: int = 0
    dump_minute: int = 0
    cleanup_every: int = 0
    at_when: str = ""          # ISO, minutes
    report_time: str = ""      # HH:MM
    cleanup_minutes: int = 0
    random_delay: str = ""
    payment_code: str = ""
    warning_code: str = ""
    decoy_code: str = ""
    disk_tag: str = ""
    sync_runs: int = 0
    max_use: str = ""
    retention: str = ""
    frequency: str = ""
    rotate_count: int = 0

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        d.dump_hour, d.dump_minute = random.randint(1, 5), random.choice(range(5, 60, 5))
        d.cleanup_every = random.choice((10, 15, 20, 30))
        when = datetime.now().replace(second=0, microsecond=0) + timedelta(days=random.randint(2, 5))
        d.at_when = when.replace(hour=random.randint(18, 23), minute=random.choice((0, 15, 30, 45))).isoformat()
        d.report_time = f"{random.randint(1, 5):02d}:{random.choice(range(0, 60, 5)):02d}"
        d.cleanup_minutes = random.choice((2, 3, 4))
        d.random_delay = random.choice(DELAYS)
        codes = random.sample(range(1000, 9999), 3)
        d.payment_code, d.warning_code, d.decoy_code = f"E{codes[0]}", f"W{codes[1]}", f"E{codes[2]}"
        d.disk_tag = random.choice(DISK_TAGS)
        d.sync_runs = random.randint(3, 7)
        d.max_use = random.choice(SIZES)
        d.retention = random.choice(RETENTIONS)
        d.frequency = random.choice(("daily", "weekly"))
        d.rotate_count = random.choice((4, 7, 10, 14, 30))
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.cron, d.ips.timers, d.ips.logs = random_ipv4s(d.nets.lan, 3)
        return d

    def at_datetime(self) -> datetime:
        return datetime.fromisoformat(self.at_when)

    def at_text(self) -> str:
        """The time as at reads it: HH:MM YYYY-MM-DD."""
        return f"{self.at_datetime():%H:%M %Y-%m-%d}"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "cron": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "timers": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "logs": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"cron": 0, "timers": 0, "logs": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Running tasks at given times"), tag="scheduling")
            + tr("""

A server runs many tasks on a schedule: backups at night, cleaning every few minutes, reports every
Monday. Three tools do it on Debian:

| tool | for | where |
|------|-----|-------|
| **cron** | repeated tasks (minutes, hours, days, months, weekdays) | `crontab -e`, `/etc/cron.d/`, `/etc/cron.daily/`... |
| **at** | a task to run **once**, later | `at`, `atq`, `atrm` |
| **systemd timers** | repeated tasks run as systemd units (logs in the journal, dependencies, catch-up after a shutdown) | `NAME.timer` + `NAME.service` |

Each needs its daemon: `cron`, `atd`, or systemd itself. `systemctl enable --now cron atd` starts
them and keeps them at boot. The output of a task goes nowhere visible (cron mails it, if a mail
system exists): redirect it to a file, or use a timer whose output goes to the journal.
""")
            + info_subtitle(tr("cron"), tag="cron")
            + tr("""

A crontab line has five time fields, then the command:

```
# minute hour day-of-month month day-of-week   command
# every day at 23:45:
  45     23   *            *     *             /usr/local/bin/backup-home
# every 12 minutes:
  */12   *    *            *     *             /usr/local/bin/check-queue
# weekdays at 08:00:
  0      8    *            *     1-5           /usr/local/bin/send-summary
# the 1st day of every 3rd month:
  0      0    1            */3   *             /usr/local/bin/quarterly
```

`*` is every value, `a-b` a range, `a,b` a list, `*/n` every n. Days of week: 0 (or 7) is Sunday.
`@daily`, `@hourly`, `@weekly`, `@reboot` are shortcuts. A comment is a line of its own starting with
`#`. https://crontab.guru explains a line.

| where | who runs the command | how |
|-------|----------------------|-----|
| user crontab | the user | `crontab -e` (as the user) or `crontab -e -u alice` (root); `crontab -l [-u alice]` lists |
| `/etc/cron.d/NAME` | the user named in a **sixth field** before the command | a file written by hand or by a package |
| `/etc/crontab` | idem | the system table (do not edit: use `/etc/cron.d/`) |
| `/etc/cron.hourly/`, `cron.daily/`, `cron.weekly/`, `cron.monthly/` | root | an executable script, run by `run-parts` |

`run-parts` ignores files whose name holds a dot (`backup.sh` is never run!) or that are not
executable; `run-parts --test /etc/cron.weekly` lists what would run. The environment of a job is
minimal (`PATH=/usr/bin:/bin`, no profile): use absolute paths, and test the command with
`env -i sh -c '...'`. A `%` in a crontab line must be written `\\%`. cron also ignores the files of
`/etc/cron.d/` whose name holds a dot. The journal shows when cron starts a job: `journalctl -u cron`.
""")
            + info_subtitle(tr("at"), tag="at")
            + tr("""

```
echo "/usr/local/bin/restart-proxy" | at 07:20 2027-03-14    # or: at 07:20 tomorrow, at now + 2 hours
at 09:00 next monday                                         # then type the commands, Ctrl-D
atq                                                          # the queue: number, date, queue, user
at -c 3                                                      # the full script of job 3 (its end: the commands)
atrm 3                                                       # removes job 3
```

The job runs as the user who planned it, and an ordinary user sees only their own jobs in `atq`: for a job of
root, plan it in a root shell. It keeps the current directory and environment of the moment it was created;
`atd` must run for it to be executed. Times like `07:20 2027-03-14`, `teatime`, `midnight + 1 day` are understood.
""")
            + info_subtitle(tr("systemd timers"), tag="timers")
            + tr("""

A timer `NAME.timer` starts the unit `NAME.service` (or the one given by `Unit=`). The service is
usually `Type=oneshot`: it runs and ends.

```
# /etc/systemd/system/backup.service
[Unit]
Description=Nightly backup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/backup

# /etc/systemd/system/backup.timer
[Unit]
Description=Nightly backup at 23:45

[Timer]
# realtime: a calendar expression
OnCalendar=*-*-* 23:45:00
# run at boot if the machine was off at the planned time
Persistent=true
# a random delay, so that many machines do not start together
RandomizedDelaySec=45min

[Install]
WantedBy=timers.target
```

A comment is a line of its own starting with `#`: after a value (`Persistent=true  # ...`) it becomes
part of the value, and systemd ignores the line. Then `systemctl daemon-reload`, `systemctl enable
--now backup.timer` (the **timer**, not the service). Calendar expressions: `daily`, `weekly`, `Mon
*-*-* 08:00`, `*:0/15` (every 15 minutes); `systemd-analyze calendar '*-*-* 23:45'` shows the next time
(`--iterations=5` the next five).

Monotonic timers count from an event instead: `OnBootSec=90s` (after the boot), `OnActiveSec=` (after
the timer is started), `OnUnitActiveSec=1h` (one hour after the last start of the service),
`OnUnitInactiveSec=1h` (one hour after the service last ended: for a oneshot, nearly the same).
`OnBootSec=90s` with `OnUnitActiveSec=1h` gives "90 seconds after boot, then every hour".

`systemctl list-timers` shows every timer, its next and last run; `systemctl start backup.service`
runs the task now (to test it); `journalctl -u backup.service` shows its output.

**Going further.** To group the wake-ups of the machine, systemd may start a timer up to
`AccuracySec=` after its time (1 minute by default): write `AccuracySec=1s` in `[Timer]` when the
time must be exact.
""")
            + info_subtitle(tr("The journal"), tag="journal")
            + tr("""

`systemd-journald` collects the messages of the kernel, of the services (their standard output and
errors), and of `syslog()` / `logger`. Each entry has fields: the unit, the program name
(`SYSLOG_IDENTIFIER`), the PID, the **priority** (0 `emerg` ... 3 `err`, 4 `warning`, 5 `notice`, 6
`info`, 7 `debug`). An ordinary user sees only their own messages, sometimes none at all: read the journal of the
system as root.

| command | shows |
|---------|-------|
| `journalctl -e` | the end of the journal (`-f` follows it) |
| `journalctl -u nginx` | the messages of a unit (`-u` several times for several units) |
| `journalctl -t sshd` | the messages of a program name (identifier) |
| `journalctl -p err` | priority `err` and more urgent (`-p warning..err` a range) |
| `journalctl -b` | since the last boot (`-b -1` the previous one, `--list-boots`) |
| `journalctl --since "2026-11-12 08:00" --until "1 hour ago"` | a time window |
| `journalctl -g 'timeout.*backend'` | messages matching a pattern |
| `journalctl -o cat` / `-o verbose` / `-o json` | the message only / every field / JSON |
| `journalctl --disk-usage` | the space the journal takes |

`logger -p user.warning -t mytag "message"` writes an entry. A service may set the priority of a line
it prints with a prefix: `<3>` for `err`, `<4>` for `warning`.

The journal is kept in `/var/log/journal/` (persistent) or `/run/log/journal/` (lost at reboot),
depending on `Storage=` and on the directory existing. Its limits are set in
`/etc/systemd/journald.conf` or better in a drop-in `/etc/systemd/journald.conf.d/NAME.conf` (the
directory may not exist yet: `mkdir -p /etc/systemd/journald.conf.d`):

```
[Journal]
# at most 200 MiB on the disk
SystemMaxUse=200M
# nothing older than three months
MaxRetentionSec=3month
```

then `systemctl restart systemd-journald`. As in a unit, a comment is a line of its own: journald
ignores a value followed by `# ...`. `systemd-analyze cat-config systemd/journald.conf` shows the
configuration with its drop-ins. At start, journald logs the limits it uses:
`journalctl -t systemd-journald -b | grep 'System Journal'` (its `max` may be lower than
`SystemMaxUse` when the disk is nearly full: journald also leaves free space, `SystemKeepFree=`).
""")
            + info_subtitle(tr("logrotate"), tag="logrotate")
            + tr("""

The applications that write their own files fill the disk if nobody cuts them. **logrotate** (run
every day by a timer, `logrotate.timer`) renames a log (`app.log` → `app.log.1` → `app.log.2.gz`...),
starts a new one, compresses and deletes the old ones. One file per application in
`/etc/logrotate.d/`:

```
/var/log/app/*.log {
    # or daily, weekly; size 100M: when bigger
    monthly
    # keep 12 old files
    rotate 12
    # gzip the old files
    compress
    # ... but not the most recent one (the program may still write to it)
    delaycompress
    # no error if the log is missing
    missingok
    # do not rotate an empty log
    notifempty
    # the new log: mode, owner, group
    create 0640 app adm
    # run the scripts once for all the files of the block
    sharedscripts
    postrotate
        # tell the program to reopen its file
        systemctl reload app
    endscript
}
```

A comment is a line of its own: `rotate 12  # ...` is refused ("bad rotation count").

A program that keeps its log open goes on writing into the renamed file until it reopens it: the
`postrotate` script tells it (a signal, often `HUP`, or `systemctl reload`). `copytruncate` (copy, then
empty the file) avoids that, at the risk of losing lines.

`logrotate -d /etc/logrotate.d/app` shows what it would do without doing it; `logrotate -f FILE` forces
a rotation; the dates of the last rotations are in `/var/lib/logrotate/status`.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| start the daemons | `systemctl enable --now cron atd` |
| a user's table | `crontab -e -u USER`, `crontab -l -u USER` |
| a system job | `/etc/cron.d/NAME`: `m h dom mon dow USER command` |
| what run-parts would run | `run-parts --test /etc/cron.weekly` |
| a one-off job | `echo cmd | at HH:MM YYYY-MM-DD`, `atq`, `at -c N`, `atrm N` |
| a timer | `NAME.timer` + `NAME.service`, `systemctl enable --now NAME.timer` |
| timers and their next run | `systemctl list-timers` |
| logs of a unit, by priority | `journalctl -u UNIT -p err` |
| logs of a program name | `journalctl -t NAME` |
| journal limits | `/etc/systemd/journald.conf.d/*.conf`, `systemctl restart systemd-journald` |
| test a rotation | `logrotate -d /etc/logrotate.d/NAME`, `logrotate -f ...` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.cmd(m, "systemctl disable isc-dhcp-server >/dev/null 2>&1; systemctl reset-failed; true")
        # cron: users, programs, the daemons stopped, an unwanted at job
        self.cmd("cron", f"useradd -m -s /bin/bash {DBADMIN} && useradd -m -s /bin/bash {MONITOR}")
        self.cmd("cron", f"install -d -o {MONITOR} -g {MONITOR} -m 755 {HEARTBEAT_DIR}")
        for path in (DB_DUMP, CLEANUP_TMP, NOTIFY):
            self.file("cron", path, NOTE_PROGRAM.format(name=path.rsplit("/", 1)[1]), permissions=0o755)
        self.file("cron", WEEKLY_SCRIPT, NOTE_PROGRAM.format(name="rotate-reports"), permissions=0o755)
        self.cmd("cron", "systemctl disable --now cron atd >/dev/null 2>&1; true")
        self.cmd("cron", f"echo '{UNWANTED}' | at now + 3 days >/dev/null 2>&1; true", step=2)
        # timers: the programs, the service of the monotonic timer
        self.file("timers", MAKE_REPORT, STAMP_PROGRAM.format(dir="/var/lib/reports", file=REPORT_OUT),
                  permissions=0o755)
        self.file("timers", CLEANUP_CACHE, STAMP_PROGRAM.format(dir="/var/lib/cleanup", file=CLEANUP_STAMP),
                  permissions=0o755)
        self.file("timers", "/etc/systemd/system/cleanup.service", CLEANUP_SERVICE)
        self.cmd("timers", "systemctl daemon-reload")
        # logs: messages in the journal, the shop daemon and its logs
        self.file("logs", "/usr/local/bin/payment-batch", PAYMENT_PROGRAM.format(warn=d.warning_code,
                                                                                 code=d.payment_code),
                  permissions=0o755)
        self.file("logs", "/etc/systemd/system/payment.service",
                  oneshot_unit("Nightly payment batch", "/usr/local/bin/payment-batch"))
        self.file("logs", "/usr/local/bin/sync-job", SYNC_PROGRAM, permissions=0o755)
        self.file("logs", "/etc/systemd/system/sync-job.service", oneshot_unit("Synchronise the catalogue",
                                                                               "/usr/local/bin/sync-job"))
        self.cmd("logs", "systemctl daemon-reload && systemctl start payment")
        self.cmd("logs", " && ".join(["systemctl start sync-job"] * d.sync_runs))
        self.cmd("logs", f"logger -p err -t billing 'invoice export failed, code {d.decoy_code}'; "
                         f"logger -p info -t {d.disk_tag} 'disk usage of /srv: 41%'; "
                         f"logger -p warning -t {d.disk_tag} 'disk almost full on /var (93%)'; "
                         f"logger -p info -t backup 'disk almost full is not a problem for backups'")
        self.cmd("logs", f"useradd --system -s /usr/sbin/nologin {SHOP_USER}")
        for name in SHOP_LOGS:
            self.file("logs", f"{SHOP_DIR}/{name}", shop_history(d) if name == "shop.log" else "", permissions=0o640,
                      owner=f"{SHOP_USER}:adm", step=2)
        self.file("logs", SHOPD, SHOPD_PROGRAM, permissions=0o755)
        self.file("logs", "/etc/systemd/system/shopd.service", SHOPD_UNIT)
        self.cmd("logs", "systemctl daemon-reload && systemctl enable --now shopd 2>/dev/null", step=3)
        for m in MACHINES:
            # the sysv start of isc-dhcp-server can fail after the reset of step 1 (as in linux-processes): once
            # systemd has finished booting, it is stopped, masked and its failure cleared
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=45, step=3)
            self.cmd(m, "systemctl stop isc-dhcp-server >/dev/null 2>&1; systemctl mask isc-dhcp-server >/dev/null "
                        "2>&1; systemctl reset-failed isc-dhcp-server >/dev/null 2>&1; true", step=3)

    # the reference solution, one state per part (final applies all of them)

    def _solve_part1(self):
        d = self.data
        # the tables first: cron reads them when it starts (a table changed in the minute cron starts may
        # wait for the next one)
        self.cmd("cron", f"echo '{d.dump_minute} {d.dump_hour} * * * {DB_DUMP}' | crontab -u {DBADMIN} -")
        self.file("cron", CRON_D, f"*/{d.cleanup_every} * * * * root {CLEANUP_TMP}\n")
        self.cmd("cron", f"ln -sf {WEEKLY_SCRIPT} /etc/cron.weekly/rotate-reports")
        self.cmd("cron", f"echo '* * * * * date >> {HEARTBEAT}' | crontab -u {MONITOR} -")
        self.cmd("cron", "systemctl enable --now cron 2>/dev/null")

    def _solve_part2(self):
        d = self.data
        self.cmd("cron", "systemctl enable --now atd 2>/dev/null")
        self.cmd("cron", f"for j in $(atq | cut -f1); do at -c $j | grep -q '{UNWANTED}' && atrm $j; done; "
                         f"echo '{NOTIFY}' | at {d.at_text()} 2>/dev/null")

    def _solve_part3(self, delay=False):
        d = self.data
        self.file("timers", "/etc/systemd/system/report.service", report_service())
        self.file("timers", "/etc/systemd/system/report.timer", report_timer(d, delay=delay))
        self.file("timers", "/etc/systemd/system/cleanup.timer", cleanup_timer(d))
        self.cmd("timers", "systemctl daemon-reload && systemctl enable --now report.timer cleanup.timer 2>/dev/null")

    def _solve_part4(self):
        d = self.data
        self.file("logs", JOURNALD_DROPIN, f"[Journal]\nSystemMaxUse={d.max_use}\nMaxRetentionSec={d.retention}\n")
        self.cmd("logs", "systemctl restart systemd-journald")

    def _solve_part5(self, reload=False):
        self.file("logs", LOGROTATE_SHOP, logrotate_conf(self.data, reload=reload))

    def _wait_for_the_jobs(self):
        # the job of every minute writes once, the monotonic timer runs once
        self.cmd("cron", "sleep 65", step=2, timeout=90)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (cron and its tables; about a minute).",
                                                  fr="Partie 1 : solution (cron et ses tables ; environ une minute)."))
    def solve_part1(self):
        self._solve_part1()
        self._wait_for_the_jobs()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (atd, a job planned, the unwanted job removed).",
                                                  fr="Partie 2 : solution (atd, une tâche planifiée, la tâche indésirable supprimée)."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (two timers; about a minute).",
                                                  fr="Partie 3 : solution (deux timers ; environ une minute)."))
    def solve_part3(self):
        self._solve_part3()
        self._wait_for_the_jobs()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (journal limits; form filled).",
                                                  fr="Partie 4 : solution (limites du journal ; formulaire rempli)."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the logrotate file of the shop).",
                                                  fr="Partie 5 : solution (le fichier logrotate de la boutique)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (randomized delay, postrotate reload; about a "
                                                  "minute).",
                                                  fr="Bonus : solution (délai aléatoire, rechargement en postrotate ; environ une minute)."))
    def solve_bonus(self):
        self._solve_part3(delay=True)
        self._solve_part5(reload=True)
        self._wait_for_the_jobs()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled (about "
                                                  "a minute).",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis (environ une minute)."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3(delay=True)
        self._solve_part4()
        self._solve_part5(reload=True)
        self._wait_for_the_jobs()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _last_assignment(text: str, key: str) -> str:
    values = re.findall(rf"^\s*{key}\s*=\s*(\S*)\s*$", text or "", re.M)
    return values[-1] if values else ""


_SPAN_UNITS = {"s": 1, "sec": 1, "second": 1, "seconds": 1, "m": 60, "min": 60, "minute": 60, "minutes": 60,
               "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400,
               "w": 604800, "week": 604800, "weeks": 604800, "M": 2629800, "month": 2629800, "months": 2629800,
               "y": 31557600, "year": 31557600, "years": 31557600}


def _seconds(span: str):
    """A systemd time span (``2week``, ``14d``, ``1month 2d``) in seconds, None when unreadable."""
    parts = re.findall(r"(\d+)\s*([A-Za-z]+)", span or "")
    if not parts or re.sub(r"[\d\sA-Za-z]", "", span):
        return None
    total = 0
    for number, unit in parts:
        factor = _SPAN_UNITS.get(unit) or _SPAN_UNITS.get(unit.lower() if unit != "M" else unit)
        if factor is None:
            return None
        total += int(number) * factor
    return total


def _bytes(size: str):
    """A journald size (``64M``, ``64MiB``, ``1G``) in bytes (base 1024), None when unreadable."""
    m = re.fullmatch(r"(\d+)\s*([KMGT]?)(?:i?B)?", (size or "").strip())
    if not m:
        return None
    return int(m.group(1)) * 1024 ** " KMGT".index(m.group(2) or " ")


def _journal_max(line: str):
    """The size after ``max`` in journald's ``System Journal (...) is 8M, max 80M, 72M free.`` (``560.4M``,
    ``4.0G``) in bytes (base 1024), None when absent."""
    m = re.search(r"\bmax (\d+(?:\.\d+)?)([KMGTPE]?)B?,", line or "")
    if not m:
        return None
    return float(m.group(1)) * 1024 ** " KMGTPE".index(m.group(2) or " ")


_CRON_EVERY = (frozenset(range(0, 60)), frozenset(range(0, 24)), frozenset(range(1, 32)), frozenset(range(1, 13)),
               frozenset(range(0, 7)))


def _every(entry, *fields) -> bool:
    """Whether the crontab *entry* holds every value in each of the time *fields* (0 minute ... 4 day of
    week)."""
    return all(entry.values(i) == _CRON_EVERY[i] for i in fields)


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False, scope=params.BOTH_EVAL_SCOPE):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=scope)

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # the commands (every test registered on every pass)
        # ---------------------------------------------------------------------
        cron_units = parse_systemctl_show(self.test("cron", systemctl_show_cmd(
            ["cron.service", "atd.service"], ("ActiveState", "UnitFileState")), allow_error=True)[0])
        cron = parse_marked(self.test("cron", marked_cmd({
            "dbadmin": f"crontab -l -u {DBADMIN}",
            "monitor": f"crontab -l -u {MONITOR}",
            "crond": "cat /etc/cron.d/* 2>/dev/null",
            "weekly": "run-parts --test /etc/cron.weekly",
            "weekly_content": "for f in $(run-parts --test /etc/cron.weekly); do readlink -f \"$f\"; cat \"$f\"; done",
            "age": f"echo $(( $(date +%s) - $(stat -c %Y {HEARTBEAT}) )) $(stat -c %U {HEARTBEAT}) "
                   f"$(wc -l < {HEARTBEAT})",
        }), allow_error=True)[0])
        at_jobs, at_scripts = parse_at_jobs(self.test("cron", at_jobs_cmd(), allow_error=True)[0])
        timers = parse_systemctl_show(self.test("timers", systemctl_show_cmd(
            ["report.timer", "report.service", "cleanup.timer"],
            ("ActiveState", "UnitFileState", "TimersCalendar", "TimersMonotonic", "Persistent", "RandomizedDelayUSec",
             "Type", "Unit")), allow_error=True)[0])
        report_run = parse_marked(self.test("timers", marked_cmd({
            "start": f"rm -f {REPORT_OUT}; timeout 20 systemctl start report.service",
            "age": f"echo $(( $(date +%s) - $(stat -c %Y {REPORT_OUT}) ))",
            "cleanup_age": f"echo $(( $(date +%s) - $(stat -c %Y {CLEANUP_STAMP}) ))",
        }), timeout=40, allow_error=True)[0])
        journald = parse_marked(self.test("logs", marked_cmd({
            "config": "systemd-analyze cat-config systemd/journald.conf",
            "started": "journalctl -b -t systemd-journald -o cat --no-pager | grep '^System Journal' | tail -n 1",
        }), allow_error=True)[0])
        rotate_text, _ = self.test("logs", f"cat {LOGROTATE_SHOP}", allow_error=True)
        rotate_debug = parse_logrotate_debug(self.test("logs", logrotate_debug_cmd(LOGROTATE_SHOP),
                                                       allow_error=True)[0])
        sandbox, _ = self.test("logs", f"rm -rf {SANDBOX} && install -d -m 700 {SANDBOX} && "
                                       f"cp -p {SHOP_DIR}/*.log {SANDBOX}/ 2>/dev/null; "
                                       + logrotate_sandbox_cmd(LOGROTATE_SHOP, SANDBOX) + "; "
                                       + stat_cmd([f"{SANDBOX}/{n}{suffix}" for n in SHOP_LOGS
                                                   for suffix in ("", ".1", ".1.gz")]),
                               timeout=30, allow_error=True)
        sandbox_files = parse_snapshot(sandbox)

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="6cc23d32c4cac66b",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (cron, at, systemd timers, the
journal, logrotate). Open a terminal on each machine. Every machine runs a real systemd.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. The hints say when a root shell is needed. Nobody can log in as root here: its password is locked.

| machine | address | parts | theme |
|---------|---------|-------|-------|
| `cron` | {cron} | 1, 2 | cron and at (both daemons are stopped and disabled) |
| `timers` | {timers} | 3, bonus | systemd timers |
| `logs` | {logs} | 4, 5, bonus | the journal and logrotate |

The parts can be done in any order. The evaluation reads the tables and the units, starts your
`report.service` once to check that it works, and runs your logrotate file on a **copy** of the logs
in `{sandbox}` (your logs are not rotated). A job that runs every minute needs a minute before it
can be seen: evaluate again a little later. Use the evaluation button to see your progress.
""").format(cron=d.ips.cron.ip, timers=d.ips.timers.ip, logs=d.ips.logs.ip, sandbox=SANDBOX)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus, fills the form and waits a minute (the
job of every minute, the first run of the monotonic timer); `solve_part1` to `solve_part5` and
`solve_bonus` do it one part at a time. The bonus builds on parts 3 and 5 (it changes `report.timer`
and the logrotate file of the shop): `solve_bonus` writes those files whole, so it fills parts 3 and 5
too.
""")),
        )

        # =====================================================================
        # Part 1: cron
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - cron"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Repeated tasks with cron"),
            hash="65a069b3b0cf1452",
            description=tr("""
Sections @@ref:scheduling@@ and @@ref:cron@@. On `cron`:

1. start the cron daemon, and make it start at every boot;
2. the user `{dbadmin}` must run `{dump}` every day at **{hour:02d}:{minute:02d}** (in **its own**
   crontab);
3. in the file `{crond}`, run `{cleanup}` **as root** every **{every}** minutes;
4. `{weekly}` must be run every week by the weekly cron jobs of the system (`/etc/cron.weekly`);
5. the user `{monitor}` must append the current date (the command `date`) to `{heartbeat}` **every
   minute**.
""").format(dbadmin=DBADMIN, dump=DB_DUMP, hour=d.dump_hour, minute=d.dump_minute, crond=CRON_D, cleanup=CLEANUP_TMP,
            every=d.cleanup_every, weekly=WEEKLY_SCRIPT, monitor=MONITOR, heartbeat=HEARTBEAT)
            + hint(tr("""
**Hint 1.** Section @@ref:cron@@: the five time fields with their examples, then the table that tells
what changes between a user's crontab and a file of `/etc/cron.d/`. The paragraph under that table says
which files `run-parts` skips. The fields are also described in `man 5 crontab`.
"""))
            + hint(tr("""
**Hint 2.**

- The **minute** comes first, then the hour. `crontab -l -u USER` shows the table that cron has kept.
- In `/etc/cron.d/`, cron refuses the whole file when a line has no user before the command:
  `this crontab file will be ignored` in `journalctl -u cron`.
- `run-parts --test /etc/cron.weekly` must name your script: if it does not, look at the name you gave
  it in that directory.
- The job of every minute is seen after a minute, in `journalctl -u cron` and by `ls -l {heartbeat}`:
  the file must belong to `{monitor}`, not to root.
""").format(heartbeat=HEARTBEAT, monitor=MONITOR), level=2)
            + hint(tr("""
**Hint 3.** On `cron`, in a root shell (`sudo -i`), the line to add with `crontab -e -u {dbadmin}`:

```
{minute} {hour} * * * {dump}
```

the file `{crond}`:

```
*/{every} * * * * root {cleanup}
```

the line to add with `crontab -e -u {monitor}`:

```
* * * * * date >> {heartbeat}
```

then:

```
ln -s {weekly} /etc/cron.weekly/rotate-reports
systemctl enable --now cron
```
""").format(dbadmin=DBADMIN, minute=d.dump_minute, hour=d.dump_hour, dump=DB_DUMP,
                  every=d.cleanup_every, cleanup=CLEANUP_TMP, crond=CRON_D, weekly=WEEKLY_SCRIPT,
                  monitor=MONITOR, heartbeat=HEARTBEAT), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
systemctl enable --now cron
crontab -e -u {dbadmin}        # {minute} {hour} * * * {dump}
echo '*/{every} * * * * root {cleanup}' > {crond}
ln -s {weekly} /etc/cron.weekly/rotate-reports    # no dot in the name: run-parts skips rotate-reports.sh
run-parts --test /etc/cron.weekly
crontab -e -u {monitor}        # * * * * * date >> {heartbeat}
```
""").format(dbadmin=DBADMIN, minute=d.dump_minute, hour=d.dump_hour, dump=DB_DUMP, every=d.cleanup_every,
            cleanup=CLEANUP_TMP, crond=CRON_D, weekly=WEEKLY_SCRIPT, monitor=MONITOR, heartbeat=HEARTBEAT)),
        )
        crond_unit = cron_units.get("cron.service", {})
        self._element("cron_running", 1, part1, crond_unit.get("ActiveState") == "active"
                      and crond_unit.get("UnitFileState") == "enabled", tr("cron runs and starts at boot"))
        dump = parse_crontab(cron.get("dbadmin", ("", 1))[0])
        dump_ok = any(DB_DUMP in e.command and e.values(0) == {d.dump_minute} and e.values(1) == {d.dump_hour}
                      and e.values(2) == frozenset(range(1, 32)) and e.values(3) == frozenset(range(1, 13))
                      and e.values(4) == frozenset(range(0, 7)) for e in dump)
        self._element("user_crontab", 2, part1, dump_ok, tr("the daily dump in the crontab of {u}").format(u=DBADMIN))
        system = parse_crontab(cron.get("crond", ("", 1))[0], system=True)
        every = frozenset(range(0, 60, d.cleanup_every))
        crond_ok = any(CLEANUP_TMP in e.command and e.user == "root" and e.values(0) == every
                       and _every(e, 1, 2, 3, 4) for e in system)
        self._element("cron_d", 2, part1, crond_ok, tr("the cleaning in /etc/cron.d, as root"))
        weekly_out, weekly_rc = cron.get("weekly", ("", 1))
        weekly_content = cron.get("weekly_content", ("", 1))[0]
        weekly_ok = weekly_rc == 0 and any(line.startswith("/etc/cron.weekly/") for line in weekly_out.splitlines()) \
            and (WEEKLY_SCRIPT in weekly_content or "rotate-reports: done" in weekly_content)
        self._element("weekly", 2, part1, weekly_ok, tr("the weekly script run by run-parts"))
        age = cron.get("age", ("", 1))[0].split()
        planned_minutely = any(_every(e, 0, 1, 2, 3, 4) and "monitor.log" in e.command
                               for e in parse_crontab(cron.get("monitor", ("", 1))[0])) \
            or any(e.user == MONITOR and _every(e, 0, 1, 2, 3, 4) and "monitor.log" in e.command for e in system)
        fresh = len(age) == 3 and age[0].isdigit() and int(age[0]) < 150 and age[1] == MONITOR \
            and age[2].isdigit() and int(age[2]) >= 1 and planned_minutely
        self._element("every_minute", 2, part1, fresh, tr("the job of every minute writes as {u}").format(u=MONITOR))

        # =====================================================================
        # Part 2: at
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - One-off jobs with at"))
        self.question_dummy(
            section=self.section(0),
            title=tr("One-off jobs with at"),
            hash="ee40d8e6a64f56f1",
            description=tr("""
Section @@ref:at@@. On `cron`:

1. start `atd` and make it start at boot;
2. plan **one** run of `{notify}` on **{when}** (as root);
3. somebody queued a job that would destroy a cache directory: find it and remove it from the queue.
""").format(notify=NOTIFY, when=d.at_text())
            + hint(tr("""
**Hint 1.** The example of section @@ref:at@@ holds the commands you need: plan a job, list the queue,
read a job, remove it. `man at` describes the ways to write a time and a date.
"""))
            + hint(tr("""
**Hint 2.**

- `at` accepts a job even when `atd` is stopped, with only a warning (`No atd running?`): the job would
  never run.
- `atq` typed as `admin` shows the jobs of `admin` only: look at the queue in a root shell.
- `atq` shows the number, the date and the user of each job, not what it does: `at -c N` prints its
  whole script, the environment first and the commands on the last lines.
- A job is not modified: planned at the wrong time, remove it and plan it again. At the end, `atq` must
  show one job only, yours.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `cron`, in a root shell (`sudo -i`), `systemctl enable --now atd`, then:

```
echo '{notify}' | at {when}
atq
```

For each number N of the first column of `atq`, `at -c N | tail -n 3` shows the command: remove with
`atrm N` the job that runs `{unwanted}`.
""").format(notify=NOTIFY, when=d.at_text(), unwanted=UNWANTED), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
systemctl enable --now atd
echo '{notify}' | at {when}
atq; at -c N | tail     # the job holding: {unwanted}
atrm N
```
""").format(notify=NOTIFY, when=d.at_text(), unwanted=UNWANTED)),
        )
        atd_unit = cron_units.get("atd.service", {})
        self._element("atd_running", 1, part2, atd_unit.get("ActiveState") == "active"
                      and atd_unit.get("UnitFileState") == "enabled", tr("atd runs and starts at boot"))
        planned = [j for j in at_jobs if j.when == d.at_datetime()]
        self._element("at_time", 2, part2, bool(planned), tr("a job planned at the right time"))
        self._element("at_command", 1, part2, any(NOTIFY in at_scripts.get(j.number, "") and j.user == "root"
                                                  for j in planned), tr("the job runs the right command"))
        unwanted = [n for n, script in at_scripts.items() if UNWANTED in script]
        # gated on atd running (stopped at start): an untouched project whose job could not be queued at start
        # scores nothing
        self._element("unwanted_removed", 2, part2, atd_unit.get("ActiveState") == "active" and not unwanted,
                      tr("the dangerous job removed"))

        # =====================================================================
        # Part 3: timers
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - systemd timers"))
        self.question_dummy(
            section=self.section(0),
            title=tr("systemd timers"),
            hash="975f29d97c777bff",
            description=tr("""
Section @@ref:timers@@. On `timers`:

1. write `report.service`, a **oneshot** service that runs `{make_report}`, and `report.timer`, which
   starts it every day at **{time}**, and also at boot when the machine was off at that time; enable
   the timer;
2. `cleanup.service` exists already: write `cleanup.timer`, which starts it **{minutes} minutes after
   each of its runs** (and a first time a few seconds after the timer starts); enable it.

Check with `systemctl list-timers` and `journalctl -u cleanup.service`. systemd may start a timer up to
a minute after its time (`AccuracySec=`, 1 minute by default): do not expect the runs to the second.
""").format(make_report=MAKE_REPORT, time=d.report_time, minutes=d.cleanup_minutes)
            + hint(tr("""
**Hint 1.** Section @@ref:timers@@: `backup.service` and `backup.timer` are the model of the first pair,
and the paragraph on the monotonic timers gives the directives of `cleanup.timer`. The files go into
`/etc/systemd/system/`; `man systemd.timer` describes every directive.
"""))
            + hint(tr("""
**Hint 2.**

- Try the service before its timer: `systemctl start report.service`, then `cat {out}` must show the
  time of now.
- `systemctl list-timers` must give a date in the `NEXT` column for both timers. `OnUnitActiveSec=`
  alone counts from a run that never took place: `cleanup.timer` also needs a directive for its first
  run.
- Enable the **timers**: neither service has an `[Install]` section, and `systemctl enable` on them only
  answers that they have `no installation config`.
- After each change of a file: `systemctl daemon-reload`, then `systemctl restart` of the timer.
""").format(out=REPORT_OUT), level=2)
            + hint(tr("""
**Hint 3.** On `timers`, in a root shell (`sudo -i`), `/etc/systemd/system/report.service`:

```
{service}```

`/etc/systemd/system/report.timer`:

```
{timer}```

`/etc/systemd/system/cleanup.timer`:

```
{cleanup}```

then:

```
systemctl daemon-reload
systemctl enable --now report.timer cleanup.timer
```

The first cleaning comes within about a minute: wait for it before you evaluate.
""").format(service=report_service(), timer=report_timer(d), cleanup=cleanup_timer(d)), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`), `/etc/systemd/system/report.service`:

```
{service}```

`/etc/systemd/system/report.timer`:

```
{timer}```

`/etc/systemd/system/cleanup.timer`:

```
{cleanup}```

then `systemctl daemon-reload` and `systemctl enable --now report.timer cleanup.timer`.
""").format(service=report_service(), timer=report_timer(d), cleanup=cleanup_timer(d))),
        )
        rtimer, rservice, ctimer = (timers.get(u, {}) for u in ("report.timer", "report.service", "cleanup.timer"))
        self._element("report_timer_on", 2, part3, rtimer.get("ActiveState") == "active"
                      and rtimer.get("UnitFileState") == "enabled" and rtimer.get("Unit") == "report.service",
                      tr("report.timer enabled and running"))
        calendar = rtimer.get("TimersCalendar", "")
        self._element("report_schedule", 2, part3, f"OnCalendar=*-*-* {d.report_time}:00 " in calendar,
                      tr("every day at {t}").format(t=d.report_time))
        self._element("report_persistent", 1, part3, rtimer.get("Persistent") == "yes", tr("caught up after a shutdown"))
        start_rc = report_run.get("start", ("", 1))[1]
        report_age = report_run.get("age", ("", 1))[0].strip()
        self._element("report_service", 2, part3, rservice.get("Type") == "oneshot" and start_rc == 0
                      and report_age.isdigit() and int(report_age) < 60, tr("report.service is a oneshot that works"))
        monotonic = ctimer.get("TimersMonotonic", "")
        self._element("cleanup_timer", 2, part3, ctimer.get("ActiveState") == "active"
                      and ctimer.get("UnitFileState") == "enabled"
                      and any(f"{key}={d.cleanup_minutes}min" in monotonic
                              for key in ("OnUnitActiveUSec", "OnUnitInactiveUSec")),
                      tr("cleanup.timer every {m} minutes after each run").format(m=d.cleanup_minutes))
        # N min + 30 s is enough although a timer starts up to AccuracySec= (1 min) late (runs every N min + 0 to
        # 50 s measured on x06, 2026-12-19): the first test on timers, `systemctl show`, is a call into PID 1, and
        # PID 1 starts an overdue timer at that call (the stamp written 60 ms later), before the `stat` of report_run.
        # Keep that test first on timers.
        cleanup_age = report_run.get("cleanup_age", ("", 1))[0].strip()
        self._element("cleanup_ran", 2, part3, cleanup_age.isdigit() and int(cleanup_age) < 60 * d.cleanup_minutes + 30,
                      tr("the cleaning ran recently"))

        # =====================================================================
        # Part 4: the journal
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - The journal"))
        q4_answers = {"code": d.payment_code, "tag": d.disk_tag, "runs": str(d.sync_runs)}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Reading and limiting the journal"),
            hash="b35cffac453d9133",
            description=tr("""
Section @@ref:journal@@. On `logs`, answer with `journalctl`:

- the unit `payment.service` ran and logged several codes: which code did it log at the priority
  **err**?
- a program warned that a disk is almost full: under which **identifier** (program name)?
- how many times did `sync-job.service` run?

Then limit the journal of `logs` to **{max_use}** on the disk and to messages of at most
**{retention}**, in a drop-in of `/etc/systemd/journald.conf.d/`, and make journald use these limits.
""").format(max_use=d.max_use, retention=d.retention)
            + hint(tr("""
**Hint 1.** The table of section @@ref:journal@@ has one line per filter: by unit, by priority, by
pattern. The two limits and the drop-in are in the example that follows it; `man journald.conf`
describes them.
"""))
            + hint(tr("""
**Hint 2.**

- `No journal files were found` or a line `Hint: You are currently not seeing messages from other users and the
  system`: you are not root.
- The filters add up: a unit **and** a priority on the same command leave only the lines that satisfy
  both.
- Two programs write about an almost full disk, but only one of them **warns**: filter by priority too.
- One run of `sync-job.service` logs several lines (the start, the message of the program, the end):
  count only one line per run.
- The drop-in needs its `[Journal]` line and a name ending with `.conf`. After the restart, the last
  `System Journal` line of journald gives the limit in use after `max`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in a root shell (`sudo -i`), the messages to read:

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'
journalctl -u sync-job -o cat | grep 'sync done'
```

For the limits, `mkdir -p /etc/systemd/journald.conf.d`, then the file `{dropin}`:

```
[Journal]
SystemMaxUse={max_use}
MaxRetentionSec={retention}
```

and `systemctl restart systemd-journald`.
""").format(max_use=d.max_use, retention=d.retention, dropin=JOURNALD_DROPIN), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'     # the identifier is shown before the PID
journalctl -u sync-job -o cat | grep -c 'sync done'
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\\nSystemMaxUse={max_use}\\nMaxRetentionSec={retention}\\n' > {dropin}
systemctl restart systemd-journald
journalctl -t systemd-journald -b | grep 'System Journal'
```
""").format(max_use=d.max_use, retention=d.retention, dropin=JOURNALD_DROPIN))
            + tr("""
- the code logged at the priority err by `payment.service`: @@{code:[A-Za-z0-9]+}@@
- the identifier of the program that warned about the disk: @@{tag:.+}@@
- the number of runs of `sync-job.service`: @@{runs:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** The code ends the message that `journalctl` leaves for this unit at this priority. In each
line of `journalctl`, the identifier is the word before the PID in brackets, after the date and the name
of the machine. The number of runs is counted in the messages of `sync-job.service` (section
@@ref:journal@@).
"""))
            + instructor(tr("""
**Answers.** `{code}`; `{tag}`; {runs}.
""").format(**q4_answers)),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        self._element("answer_code", 2, part4, same(q4.get("code"), d.payment_code), tr("filtered by unit and priority"))
        self._element("answer_tag", 1, part4, same(q4.get("tag"), d.disk_tag), tr("the identifier of a message"))
        self._element("answer_runs", 2, part4, same(q4.get("runs"), str(d.sync_runs)), tr("the runs of a unit"))
        config = journald.get("config", ("", 1))[0]
        limits = (_bytes(_last_assignment(config, "SystemMaxUse")) == _bytes(d.max_use)
                  and _seconds(_last_assignment(config, "MaxRetentionSec")) == _seconds(d.retention))
        self._element("journal_limits", 2, part4, limits, tr("the limits in the configuration"))
        # journald prints the smaller of SystemMaxUse and what the free space allows (SystemKeepFree=)
        started_max = _journal_max(journald.get("started", ("", 1))[0])
        self._element("journal_restarted", 2, part4, limits and started_max is not None
                      and started_max <= _bytes(d.max_use), tr("journald restarted with them"))

        # =====================================================================
        # Part 5: logrotate
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - logrotate"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Rotating the logs of the shop"),
            hash="ea236acf0db3833d",
            description=tr("""
Section @@ref:logrotate@@. On `logs`, the daemon `shopd` writes its logs in `{dir}` (`shop.log`,
`error.log`). Write `{conf}` so that every `.log` file of that directory is rotated **{frequency}**,
**{count}** old files are kept, the old files are compressed (except the most recent one), a missing
or empty log is no problem, and the new log is created with the mode `0640`, the owner `{user}` and
the group `adm` (without `dateext`: the old files are numbered `.1`, `.2.gz`...). Check it with
`logrotate -d`; on a machine where logrotate never ran, it counts every log as just rotated:
`logrotate -d -f {conf}` shows the rotation it would do (`-d`: nothing is done).
""").format(dir=SHOP_DIR, conf=LOGROTATE_SHOP, frequency=d.frequency, count=d.rotate_count, user=SHOP_USER)
            + hint(tr("""
**Hint 1.** The commented example of section @@ref:logrotate@@ has one directive for each demand of the
task; `man logrotate` describes them all.
"""))
            + hint(tr("""
**Hint 2.**

- One block is enough for the two logs: a pattern on the files of `{dir}`, then the directives between
  braces, one per line, without a comment after a value (`bad rotation count`).
- `delaycompress` does nothing alone: it delays what `compress` asks for.
- The order after `create` is the mode, the owner, the group.
- In the output of `logrotate -d -f {conf}`, no line may start with `error:`, and `shop.log` must be
  renamed to `shop.log.1`, then created again.
""").format(dir=SHOP_DIR, conf=LOGROTATE_SHOP), level=2)
            + hint(tr("""
**Hint 3.** On `logs`, in a root shell (`sudo -i`), the file `{conf}`:

```
{content}```

There is nothing to restart: `logrotate -d -f {conf}` checks it.
""").format(conf=LOGROTATE_SHOP, content=logrotate_conf(d)), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`), `{conf}`:

```
{content}```

then `logrotate -d -f {conf}` (the rotation it would do).
""").format(conf=LOGROTATE_SHOP, content=logrotate_conf(d))),
        )
        blocks = parse_logrotate_conf(rotate_text)
        block = block_for(blocks, f"{SHOP_DIR}/shop.log")
        valid = block is not None and rotate_debug.get("ran") and rotate_debug.get("rc") == 0 \
            and not rotate_debug.get("errors")
        self._element("rotate_file", 1, part5, valid, tr("a valid logrotate file for the shop logs"))
        self._element("rotate_schedule", 2, part5, valid and block.has(d.frequency)
                      and block.value("rotate") == str(d.rotate_count),
                      tr("{f}, {n} old files").format(f=d.frequency, n=d.rotate_count))
        self._element("rotate_options", 1, part5, valid and all(block.has(x) for x in
                                                                ("compress", "delaycompress", "missingok", "notifempty")),
                      tr("compressed later, missing and empty logs accepted"))
        new_log = sandbox_files.get(f"{SANDBOX}/shop.log")
        rotated = any(f"{SANDBOX}/shop.log{s}" in sandbox_files for s in (".1", ".1.gz"))
        created = (new_log is not None and new_log.mode == 0o640 and (new_log.owner, new_log.group) == (SHOP_USER, "adm")
                   and new_log.size == 0)
        self._element("rotate_works", 2, part5, valid and rotated and created,
                      tr("a forced rotation creates the new log with its mode and owner"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a random delay, a reopened log"),
            hash="83ef536049dd4fed",
            description=tr("""
1. On `timers`, many machines would build their report at the same minute: make `report.timer` wait a
   random delay of up to **{delay}**.
2. On `logs`, `shopd` keeps `shop.log` open: after a rotation it would go on writing into the renamed
   file. Make logrotate tell it to reopen its log once the files are rotated (`shopd.service` reloads
   with `systemctl reload`, which sends it HUP).
""").format(delay=d.random_delay)
            + hint(tr("""
**Hint 1.** The random delay is one of the directives of the `[Timer]` example of section
@@ref:timers@@; the script run after a rotation is at the end of the example of section
@@ref:logrotate@@.
"""))
            + hint(tr("""
**Hint 2.**

- systemd goes on with the old timer until `systemctl daemon-reload`:
  `systemctl show report.timer -p RandomizedDelayUSec` gives the delay in use, `0` when there is none.
- `postrotate` and `endscript` are each alone on their line, **inside** the block of the shop logs,
  before its closing brace.
- Without `sharedscripts`, the script would run once for each log. `logrotate -d -f {conf}` shows the
  script it would run.
""").format(conf=LOGROTATE_SHOP), level=2)
            + hint(tr("""
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in the `[Timer]` section of
`/etc/systemd/system/report.timer`, add:

```
RandomizedDelaySec={delay}
```

then:

```
systemctl daemon-reload
systemctl restart report.timer
```

On `logs`, in a root shell too, in the block of `{conf}`, before the closing brace, add:

```
    sharedscripts
    postrotate
        systemctl reload shopd
    endscript
```
""").format(delay=d.random_delay, conf=LOGROTATE_SHOP), level=3)
            + instructor(tr("""
**Solution.** In root shells: `RandomizedDelaySec={delay}` in the `[Timer]` section, `daemon-reload`, `restart
report.timer`; in the block of `{conf}`: `sharedscripts`, then `postrotate` / `systemctl reload shopd` /
`endscript`.
""").format(delay=d.random_delay, conf=LOGROTATE_SHOP)),
        )
        self._element("random_delay", 2, bonus, rtimer.get("RandomizedDelayUSec") == d.random_delay,
                      tr("report.timer waits a random delay"), bonus=True)
        script = (block.scripts.get("postrotate", "") if block is not None else "")
        reload_ok = valid and "shopd" in script and re.search(r"\breload\b|HUP|-1\b", script) is not None
        self._element("postrotate", 2, bonus, reload_ok, tr("shopd reopens its log after the rotation"), bonus=True)


_TRANSLATIONS = {'fr': {
    "Scheduled tasks and logs: cron, at, systemd timers and the journal": "Tâches planifiées et journaux : cron, at, timers systemd et le journal",
    """**Contents**
""": """**Sommaire**
""",
    "Running tasks at given times": "Lancer des tâches à heure donnée",
    """

A server runs many tasks on a schedule: backups at night, cleaning every few minutes, reports every
Monday. Three tools do it on Debian:

| tool | for | where |
|------|-----|-------|
| **cron** | repeated tasks (minutes, hours, days, months, weekdays) | `crontab -e`, `/etc/cron.d/`, `/etc/cron.daily/`... |
| **at** | a task to run **once**, later | `at`, `atq`, `atrm` |
| **systemd timers** | repeated tasks run as systemd units (logs in the journal, dependencies, catch-up after a shutdown) | `NAME.timer` + `NAME.service` |

Each needs its daemon: `cron`, `atd`, or systemd itself. `systemctl enable --now cron atd` starts
them and keeps them at boot. The output of a task goes nowhere visible (cron mails it, if a mail
system exists): redirect it to a file, or use a timer whose output goes to the journal.
""": """

Un serveur exécute beaucoup de tâches selon un calendrier : des sauvegardes la nuit, un nettoyage toutes les
quelques minutes, des rapports chaque lundi. Trois outils le font sous Debian :

| outil | pour | où |
|------|-----|-------|
| **cron** | des tâches répétées (minutes, heures, jours, mois, jours de la semaine) | `crontab -e`, `/etc/cron.d/`, `/etc/cron.daily/`... |
| **at** | une tâche à exécuter **une seule fois**, plus tard | `at`, `atq`, `atrm` |
| **timers systemd** | des tâches répétées exécutées comme des unités systemd (journaux dans le journal, dépendances, rattrapage après un arrêt) | `NOM.timer` + `NOM.service` |

Chacun a besoin de son démon : `cron`, `atd`, ou systemd lui-même. `systemctl enable --now cron atd` les
démarre et les garde au démarrage. La sortie d'une tâche ne va nulle part de visible (cron l'envoie par
courrier, s'il existe un système de messagerie) : redirigez-la vers un fichier, ou utilisez un timer, dont
la sortie va dans le journal.
""",
    "cron": "cron",
    """

A crontab line has five time fields, then the command:

```
# minute hour day-of-month month day-of-week   command
# every day at 23:45:
  45     23   *            *     *             /usr/local/bin/backup-home
# every 12 minutes:
  */12   *    *            *     *             /usr/local/bin/check-queue
# weekdays at 08:00:
  0      8    *            *     1-5           /usr/local/bin/send-summary
# the 1st day of every 3rd month:
  0      0    1            */3   *             /usr/local/bin/quarterly
```

`*` is every value, `a-b` a range, `a,b` a list, `*/n` every n. Days of week: 0 (or 7) is Sunday.
`@daily`, `@hourly`, `@weekly`, `@reboot` are shortcuts. A comment is a line of its own starting with
`#`. https://crontab.guru explains a line.

| where | who runs the command | how |
|-------|----------------------|-----|
| user crontab | the user | `crontab -e` (as the user) or `crontab -e -u alice` (root); `crontab -l [-u alice]` lists |
| `/etc/cron.d/NAME` | the user named in a **sixth field** before the command | a file written by hand or by a package |
| `/etc/crontab` | idem | the system table (do not edit: use `/etc/cron.d/`) |
| `/etc/cron.hourly/`, `cron.daily/`, `cron.weekly/`, `cron.monthly/` | root | an executable script, run by `run-parts` |

`run-parts` ignores files whose name holds a dot (`backup.sh` is never run!) or that are not
executable; `run-parts --test /etc/cron.weekly` lists what would run. The environment of a job is
minimal (`PATH=/usr/bin:/bin`, no profile): use absolute paths, and test the command with
`env -i sh -c '...'`. A `%` in a crontab line must be written `\\%`. cron also ignores the files of
`/etc/cron.d/` whose name holds a dot. The journal shows when cron starts a job: `journalctl -u cron`.
""": """

Une ligne de crontab a cinq champs de temps, puis la commande :

```
# minute heure jour-du-mois mois jour-de-la-semaine   commande
# chaque jour à 23:45 :
  45     23   *            *     *             /usr/local/bin/backup-home
# toutes les 12 minutes :
  */12   *    *            *     *             /usr/local/bin/check-queue
# en semaine à 08:00 :
  0      8    *            *     1-5           /usr/local/bin/send-summary
# le 1er jour d'un mois sur trois :
  0      0    1            */3   *             /usr/local/bin/quarterly
```

`*` est chaque valeur, `a-b` un intervalle, `a,b` une liste, `*/n` toutes les n. Jours de la semaine : 0 (ou
7) est le dimanche. `@daily`, `@hourly`, `@weekly`, `@reboot` sont des raccourcis. Un commentaire est une
ligne à part qui commence par `#`. https://crontab.guru explique une ligne.

| où | qui exécute la commande | comment |
|-------|----------------------|-----|
| crontab d'un utilisateur | l'utilisateur | `crontab -e` (en tant que l'utilisateur) ou `crontab -e -u alice` (root) ; `crontab -l [-u alice]` liste |
| `/etc/cron.d/NOM` | l'utilisateur nommé dans un **sixième champ** avant la commande | un fichier écrit à la main ou par un paquet |
| `/etc/crontab` | idem | la table du système (ne la modifiez pas : utilisez `/etc/cron.d/`) |
| `/etc/cron.hourly/`, `cron.daily/`, `cron.weekly/`, `cron.monthly/` | root | un script exécutable, lancé par `run-parts` |

`run-parts` ignore les fichiers dont le nom contient un point (`backup.sh` n'est jamais exécuté !) ou qui ne
sont pas exécutables ; `run-parts --test /etc/cron.weekly` liste ce qui serait exécuté. L'environnement d'une
tâche est minimal (`PATH=/usr/bin:/bin`, pas de profil) : utilisez des chemins absolus, et testez la
commande avec `env -i sh -c '...'`. Un `%` dans une ligne de crontab doit s'écrire `\\%`. cron ignore aussi
les fichiers de `/etc/cron.d/` dont le nom contient un point. Le journal montre quand cron lance une tâche :
`journalctl -u cron`.
""",
    "at": "at",
    """

```
echo "/usr/local/bin/restart-proxy" | at 07:20 2027-03-14    # or: at 07:20 tomorrow, at now + 2 hours
at 09:00 next monday                                         # then type the commands, Ctrl-D
atq                                                          # the queue: number, date, queue, user
at -c 3                                                      # the full script of job 3 (its end: the commands)
atrm 3                                                       # removes job 3
```

The job runs as the user who planned it, and an ordinary user sees only their own jobs in `atq`: for a job of
root, plan it in a root shell. It keeps the current directory and environment of the moment it was created;
`atd` must run for it to be executed. Times like `07:20 2027-03-14`, `teatime`, `midnight + 1 day` are understood.
""": """

```
echo "/usr/local/bin/restart-proxy" | at 07:20 2027-03-14    # ou : at 07:20 tomorrow, at now + 2 hours
at 09:00 next monday                                         # puis tapez les commandes, Ctrl-D
atq                                                          # la file : numéro, date, file, utilisateur
at -c 3                                                      # le script complet de la tâche 3 (sa fin : les commandes)
atrm 3                                                       # supprime la tâche 3
```

La tâche s'exécute sous le compte de qui l'a planifiée, et un utilisateur ordinaire ne voit que ses propres tâches
dans `atq` : pour une tâche de root, planifiez-la dans un shell root. Elle garde le répertoire courant et
l'environnement du moment où elle a été créée ; `atd` doit tourner pour qu'elle soit exécutée. Des heures
comme `07:20 2027-03-14`, `teatime`, `midnight + 1 day` sont comprises.
""",
    "systemd timers": "Les timers systemd",
    """

A timer `NAME.timer` starts the unit `NAME.service` (or the one given by `Unit=`). The service is
usually `Type=oneshot`: it runs and ends.

```
# /etc/systemd/system/backup.service
[Unit]
Description=Nightly backup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/backup

# /etc/systemd/system/backup.timer
[Unit]
Description=Nightly backup at 23:45

[Timer]
# realtime: a calendar expression
OnCalendar=*-*-* 23:45:00
# run at boot if the machine was off at the planned time
Persistent=true
# a random delay, so that many machines do not start together
RandomizedDelaySec=45min

[Install]
WantedBy=timers.target
```

A comment is a line of its own starting with `#`: after a value (`Persistent=true  # ...`) it becomes
part of the value, and systemd ignores the line. Then `systemctl daemon-reload`, `systemctl enable
--now backup.timer` (the **timer**, not the service). Calendar expressions: `daily`, `weekly`, `Mon
*-*-* 08:00`, `*:0/15` (every 15 minutes); `systemd-analyze calendar '*-*-* 23:45'` shows the next time
(`--iterations=5` the next five).

Monotonic timers count from an event instead: `OnBootSec=90s` (after the boot), `OnActiveSec=` (after
the timer is started), `OnUnitActiveSec=1h` (one hour after the last start of the service),
`OnUnitInactiveSec=1h` (one hour after the service last ended: for a oneshot, nearly the same).
`OnBootSec=90s` with `OnUnitActiveSec=1h` gives "90 seconds after boot, then every hour".

`systemctl list-timers` shows every timer, its next and last run; `systemctl start backup.service`
runs the task now (to test it); `journalctl -u backup.service` shows its output.

**Going further.** To group the wake-ups of the machine, systemd may start a timer up to
`AccuracySec=` after its time (1 minute by default): write `AccuracySec=1s` in `[Timer]` when the
time must be exact.
""": """

Un timer `NOM.timer` démarre l'unité `NOM.service` (ou celle donnée par `Unit=`). Le service est en général
`Type=oneshot` : il s'exécute et se termine.

```
# /etc/systemd/system/backup.service
[Unit]
Description=Nightly backup

[Service]
Type=oneshot
ExecStart=/usr/local/bin/backup

# /etc/systemd/system/backup.timer
[Unit]
Description=Nightly backup at 23:45

[Timer]
# temps réel : une expression de calendrier
OnCalendar=*-*-* 23:45:00
# exécuter au démarrage si la machine était éteinte à l'heure prévue
Persistent=true
# un délai aléatoire, pour que beaucoup de machines ne démarrent pas ensemble
RandomizedDelaySec=45min

[Install]
WantedBy=timers.target
```

Un commentaire est une ligne à part qui commence par `#` : après une valeur (`Persistent=true  # ...`), il
fait partie de la valeur, et systemd ignore la ligne. Puis `systemctl daemon-reload`, `systemctl enable
--now backup.timer` (le **timer**, pas le service). Expressions de calendrier : `daily`, `weekly`, `Mon
*-*-* 08:00`, `*:0/15` (toutes les 15 minutes) ; `systemd-analyze calendar '*-*-* 23:45'` montre la
prochaine échéance (`--iterations=5` les cinq prochaines).

Les timers monotones comptent plutôt à partir d'un événement : `OnBootSec=90s` (après le démarrage),
`OnActiveSec=` (après le démarrage du timer), `OnUnitActiveSec=1h` (une heure après le dernier démarrage du
service), `OnUnitInactiveSec=1h` (une heure après la dernière fin du service : pour un oneshot, presque la
même chose). `OnBootSec=90s` avec `OnUnitActiveSec=1h` donne « 90 secondes après le démarrage, puis toutes
les heures ».

`systemctl list-timers` montre chaque timer, sa prochaine et sa dernière exécution ;
`systemctl start backup.service` exécute la tâche maintenant (pour la tester) ;
`journalctl -u backup.service` montre sa sortie.

**Pour aller plus loin.** Pour regrouper les réveils de la machine, systemd peut démarrer un timer jusqu'à
`AccuracySec=` après son heure (1 minute par défaut) : écrivez `AccuracySec=1s` dans `[Timer]` quand l'heure
doit être exacte.
""",
    "The journal": "Le journal",
    """

`systemd-journald` collects the messages of the kernel, of the services (their standard output and
errors), and of `syslog()` / `logger`. Each entry has fields: the unit, the program name
(`SYSLOG_IDENTIFIER`), the PID, the **priority** (0 `emerg` ... 3 `err`, 4 `warning`, 5 `notice`, 6
`info`, 7 `debug`). An ordinary user sees only their own messages, sometimes none at all: read the journal of the
system as root.

| command | shows |
|---------|-------|
| `journalctl -e` | the end of the journal (`-f` follows it) |
| `journalctl -u nginx` | the messages of a unit (`-u` several times for several units) |
| `journalctl -t sshd` | the messages of a program name (identifier) |
| `journalctl -p err` | priority `err` and more urgent (`-p warning..err` a range) |
| `journalctl -b` | since the last boot (`-b -1` the previous one, `--list-boots`) |
| `journalctl --since "2026-11-12 08:00" --until "1 hour ago"` | a time window |
| `journalctl -g 'timeout.*backend'` | messages matching a pattern |
| `journalctl -o cat` / `-o verbose` / `-o json` | the message only / every field / JSON |
| `journalctl --disk-usage` | the space the journal takes |

`logger -p user.warning -t mytag "message"` writes an entry. A service may set the priority of a line
it prints with a prefix: `<3>` for `err`, `<4>` for `warning`.

The journal is kept in `/var/log/journal/` (persistent) or `/run/log/journal/` (lost at reboot),
depending on `Storage=` and on the directory existing. Its limits are set in
`/etc/systemd/journald.conf` or better in a drop-in `/etc/systemd/journald.conf.d/NAME.conf` (the
directory may not exist yet: `mkdir -p /etc/systemd/journald.conf.d`):

```
[Journal]
# at most 200 MiB on the disk
SystemMaxUse=200M
# nothing older than three months
MaxRetentionSec=3month
```

then `systemctl restart systemd-journald`. As in a unit, a comment is a line of its own: journald
ignores a value followed by `# ...`. `systemd-analyze cat-config systemd/journald.conf` shows the
configuration with its drop-ins. At start, journald logs the limits it uses:
`journalctl -t systemd-journald -b | grep 'System Journal'` (its `max` may be lower than
`SystemMaxUse` when the disk is nearly full: journald also leaves free space, `SystemKeepFree=`).
""": """

`systemd-journald` recueille les messages du noyau, des services (leur sortie standard et leurs erreurs), et
de `syslog()` / `logger`. Chaque entrée a des champs : l'unité, le nom du programme (`SYSLOG_IDENTIFIER`),
le PID, la **priorité** (0 `emerg` ... 3 `err`, 4 `warning`, 5 `notice`, 6 `info`, 7 `debug`).
Un utilisateur ordinaire ne voit que ses propres messages, parfois aucun : lisez le journal du système en root.

| commande | montre |
|---------|-------|
| `journalctl -e` | la fin du journal (`-f` le suit) |
| `journalctl -u nginx` | les messages d'une unité (`-u` plusieurs fois pour plusieurs unités) |
| `journalctl -t sshd` | les messages d'un nom de programme (identifiant) |
| `journalctl -p err` | la priorité `err` et les plus urgentes (`-p warning..err` un intervalle) |
| `journalctl -b` | depuis le dernier démarrage (`-b -1` le précédent, `--list-boots`) |
| `journalctl --since "2026-11-12 08:00" --until "1 hour ago"` | une fenêtre de temps |
| `journalctl -g 'timeout.*backend'` | les messages qui correspondent à un motif |
| `journalctl -o cat` / `-o verbose` / `-o json` | le message seul / tous les champs / JSON |
| `journalctl --disk-usage` | la place que prend le journal |

`logger -p user.warning -t mytag "message"` écrit une entrée. Un service peut fixer la priorité d'une ligne
qu'il affiche avec un préfixe : `<3>` pour `err`, `<4>` pour `warning`.

Le journal est gardé dans `/var/log/journal/` (persistant) ou dans `/run/log/journal/` (perdu au
redémarrage), selon `Storage=` et selon que le répertoire existe. Ses limites se fixent dans
`/etc/systemd/journald.conf` ou mieux dans un drop-in `/etc/systemd/journald.conf.d/NOM.conf` (le
répertoire n'existe peut-être pas encore : `mkdir -p /etc/systemd/journald.conf.d`) :

```
[Journal]
# au plus 200 Mio sur le disque
SystemMaxUse=200M
# rien de plus vieux que trois mois
MaxRetentionSec=3month
```

puis `systemctl restart systemd-journald`. Comme dans une unité, un commentaire est une ligne à part :
journald ignore une valeur suivie de `# ...`. `systemd-analyze cat-config systemd/journald.conf` montre la
configuration avec ses drop-ins. Au démarrage, journald journalise les limites qu'il utilise :
`journalctl -t systemd-journald -b | grep 'System Journal'` (son `max` peut être plus bas que
`SystemMaxUse` quand le disque est presque plein : journald laisse aussi de la place libre,
`SystemKeepFree=`).
""",
    "logrotate": "logrotate",
    """

The applications that write their own files fill the disk if nobody cuts them. **logrotate** (run
every day by a timer, `logrotate.timer`) renames a log (`app.log` → `app.log.1` → `app.log.2.gz`...),
starts a new one, compresses and deletes the old ones. One file per application in
`/etc/logrotate.d/`:

```
/var/log/app/*.log {
    # or daily, weekly; size 100M: when bigger
    monthly
    # keep 12 old files
    rotate 12
    # gzip the old files
    compress
    # ... but not the most recent one (the program may still write to it)
    delaycompress
    # no error if the log is missing
    missingok
    # do not rotate an empty log
    notifempty
    # the new log: mode, owner, group
    create 0640 app adm
    # run the scripts once for all the files of the block
    sharedscripts
    postrotate
        # tell the program to reopen its file
        systemctl reload app
    endscript
}
```

A comment is a line of its own: `rotate 12  # ...` is refused ("bad rotation count").

A program that keeps its log open goes on writing into the renamed file until it reopens it: the
`postrotate` script tells it (a signal, often `HUP`, or `systemctl reload`). `copytruncate` (copy, then
empty the file) avoids that, at the risk of losing lines.

`logrotate -d /etc/logrotate.d/app` shows what it would do without doing it; `logrotate -f FILE` forces
a rotation; the dates of the last rotations are in `/var/lib/logrotate/status`.
""": """

Les applications qui écrivent leurs propres fichiers remplissent le disque si personne ne les coupe.
**logrotate** (lancé chaque jour par un timer, `logrotate.timer`) renomme un journal (`app.log` →
`app.log.1` → `app.log.2.gz`...), en commence un nouveau, compresse et supprime les anciens. Un fichier par
application dans `/etc/logrotate.d/` :

```
/var/log/app/*.log {
    # ou daily, weekly ; size 100M : quand il est plus gros
    monthly
    # garder 12 anciens fichiers
    rotate 12
    # compresser les anciens fichiers avec gzip
    compress
    # ... mais pas le plus récent (le programme y écrit peut-être encore)
    delaycompress
    # pas d'erreur si le journal manque
    missingok
    # ne pas faire tourner un journal vide
    notifempty
    # le nouveau journal : mode, propriétaire, groupe
    create 0640 app adm
    # lancer les scripts une seule fois pour tous les fichiers du bloc
    sharedscripts
    postrotate
        # dire au programme de rouvrir son fichier
        systemctl reload app
    endscript
}
```

Un commentaire est une ligne à part : `rotate 12  # ...` est refusé (« bad rotation count »).

Un programme qui garde son journal ouvert continue d'écrire dans le fichier renommé jusqu'à ce qu'il le
rouvre : le script `postrotate` le lui dit (un signal, souvent `HUP`, ou `systemctl reload`).
`copytruncate` (copier, puis vider le fichier) évite cela, au risque de perdre des lignes.

`logrotate -d /etc/logrotate.d/app` montre ce qu'il ferait sans le faire ; `logrotate -f FICHIER` force une
rotation ; les dates des dernières rotations sont dans `/var/lib/logrotate/status`.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| start the daemons | `systemctl enable --now cron atd` |
| a user's table | `crontab -e -u USER`, `crontab -l -u USER` |
| a system job | `/etc/cron.d/NAME`: `m h dom mon dow USER command` |
| what run-parts would run | `run-parts --test /etc/cron.weekly` |
| a one-off job | `echo cmd | at HH:MM YYYY-MM-DD`, `atq`, `at -c N`, `atrm N` |
| a timer | `NAME.timer` + `NAME.service`, `systemctl enable --now NAME.timer` |
| timers and their next run | `systemctl list-timers` |
| logs of a unit, by priority | `journalctl -u UNIT -p err` |
| logs of a program name | `journalctl -t NAME` |
| journal limits | `/etc/systemd/journald.conf.d/*.conf`, `systemctl restart systemd-journald` |
| test a rotation | `logrotate -d /etc/logrotate.d/NAME`, `logrotate -f ...` |
""": """

| but | commande |
|------|---------|
| démarrer les démons | `systemctl enable --now cron atd` |
| la table d'un utilisateur | `crontab -e -u USER`, `crontab -l -u USER` |
| une tâche système | `/etc/cron.d/NOM` : `m h dom mon dow USER commande` |
| ce que run-parts exécuterait | `run-parts --test /etc/cron.weekly` |
| une tâche ponctuelle | `echo cmd | at HH:MM AAAA-MM-JJ`, `atq`, `at -c N`, `atrm N` |
| un timer | `NOM.timer` + `NOM.service`, `systemctl enable --now NOM.timer` |
| les timers et leur prochaine exécution | `systemctl list-timers` |
| journaux d'une unité, par priorité | `journalctl -u UNITÉ -p err` |
| journaux d'un nom de programme | `journalctl -t NOM` |
| limites du journal | `/etc/systemd/journald.conf.d/*.conf`, `systemctl restart systemd-journald` |
| tester une rotation | `logrotate -d /etc/logrotate.d/NOM`, `logrotate -f ...` |
""",
    "Part 1: solution (cron and its tables; about a minute).": "Partie 1 : solution (cron et ses tables ; environ une minute).",
    "Part 2: solution (atd, a job planned, the unwanted job removed).": "Partie 2 : solution (atd, une tâche planifiée, la tâche indésirable supprimée).",
    "Part 3: solution (two timers; about a minute).": "Partie 3 : solution (deux timers ; environ une minute).",
    "Part 4: solution (journal limits; form filled).": "Partie 4 : solution (limites du journal ; formulaire rempli).",
    "Part 5: solution (the logrotate file of the shop).": "Partie 5 : solution (le fichier logrotate de la boutique).",
    "Bonus: solution (randomized delay, postrotate reload; about a minute).": "Bonus : solution (délai aléatoire, rechargement en postrotate ; environ une minute).",
    "Reference solution: every part and the bonus, forms filled (about a minute).": "Solution de référence : toutes les parties et le bonus, formulaires remplis (environ une minute).",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (cron, at, systemd timers, the
journal, logrotate). Open a terminal on each machine. Every machine runs a real systemd.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. The hints say when a root shell is needed. Nobody can log in as root here: its password is locked.

| machine | address | parts | theme |
|---------|---------|-------|-------|
| `cron` | {cron} | 1, 2 | cron and at (both daemons are stopped and disabled) |
| `timers` | {timers} | 3, bonus | systemd timers |
| `logs` | {logs} | 4, 5, bonus | the journal and logrotate |

The parts can be done in any order. The evaluation reads the tables and the units, starts your
`report.service` once to check that it works, and runs your logrotate file on a **copy** of the logs
in `{sandbox}` (your logs are not rotated). A job that runs every minute needs a minute before it
can be seen: evaluate again a little later. Use the evaluation button to see your progress.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (cron, at, timers systemd, le journal,
logrotate). Ouvrez un terminal sur chaque machine. Chaque machine exécute un vrai systemd.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. Les indices disent quand un shell root est nécessaire. Personne ne peut se
connecter en root ici : son mot de passe est verrouillé.

| machine | adresse | parties | thème |
|---------|---------|-------|-------|
| `cron` | {cron} | 1, 2 | cron et at (les deux démons sont arrêtés et désactivés) |
| `timers` | {timers} | 3, bonus | les timers systemd |
| `logs` | {logs} | 4, 5, bonus | le journal et logrotate |

Les parties peuvent être faites dans n'importe quel ordre. L'évaluation lit les tables et les unités,
démarre une fois votre `report.service` pour vérifier qu'il fonctionne, et exécute votre fichier logrotate
sur une **copie** des journaux dans `{sandbox}` (vos journaux ne tournent pas). Une tâche qui s'exécute
chaque minute demande une minute avant de pouvoir être vue : évaluez à nouveau un peu plus tard. Utilisez le
bouton d'évaluation pour voir votre progression.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus, fills the form and waits a minute (the
job of every minute, the first run of the monotonic timer); `solve_part1` to `solve_part5` and
`solve_bonus` do it one part at a time. The bonus builds on parts 3 and 5 (it changes `report.timer`
and the logrotate file of the shop): `solve_bonus` writes those files whole, so it fills parts 3 and 5
too.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
L'état `final` applique toutes les parties et le bonus, remplit le formulaire et attend une minute (la tâche
de chaque minute, la première exécution du timer monotone) ; `solve_part1` à `solve_part5` et `solve_bonus`
le font une partie à la fois. Le bonus s'appuie sur les parties 3 et 5 (il modifie `report.timer` et le
fichier logrotate de la boutique) : `solve_bonus` écrit ces fichiers en entier, et remplit donc aussi les
parties 3 et 5.
""",
    "Part 1 - cron": "Partie 1 - cron",
    "Repeated tasks with cron": "Des tâches répétées avec cron",
    """
Sections @@ref:scheduling@@ and @@ref:cron@@. On `cron`:

1. start the cron daemon, and make it start at every boot;
2. the user `{dbadmin}` must run `{dump}` every day at **{hour:02d}:{minute:02d}** (in **its own**
   crontab);
3. in the file `{crond}`, run `{cleanup}` **as root** every **{every}** minutes;
4. `{weekly}` must be run every week by the weekly cron jobs of the system (`/etc/cron.weekly`);
5. the user `{monitor}` must append the current date (the command `date`) to `{heartbeat}` **every
   minute**.
""": """
Sections @@ref:scheduling@@ et @@ref:cron@@. Sur `cron` :

1. démarrez le démon cron, et faites-le démarrer à chaque boot ;
2. l'utilisateur `{dbadmin}` doit exécuter `{dump}` chaque jour à **{hour:02d}:{minute:02d}** (dans **sa
   propre** crontab) ;
3. dans le fichier `{crond}`, exécutez `{cleanup}` **en root** toutes les **{every}** minutes ;
4. `{weekly}` doit être exécuté chaque semaine par les tâches cron hebdomadaires du système
   (`/etc/cron.weekly`) ;
5. l'utilisateur `{monitor}` doit ajouter la date courante (la commande `date`) à la fin de `{heartbeat}`
   **chaque minute**.
""",
    """
**Hint 1.** Section @@ref:cron@@: the five time fields with their examples, then the table that tells
what changes between a user's crontab and a file of `/etc/cron.d/`. The paragraph under that table says
which files `run-parts` skips. The fields are also described in `man 5 crontab`.
""": """
**Indice 1.** Section @@ref:cron@@ : les cinq champs de temps avec leurs exemples, puis le tableau qui
dit ce qui change entre la crontab d'un utilisateur et un fichier de `/etc/cron.d/`. Le paragraphe sous
ce tableau dit quels fichiers `run-parts` ignore. Les champs sont aussi décrits dans `man 5 crontab`.
""",
    """
**Hint 2.**

- The **minute** comes first, then the hour. `crontab -l -u USER` shows the table that cron has kept.
- In `/etc/cron.d/`, cron refuses the whole file when a line has no user before the command:
  `this crontab file will be ignored` in `journalctl -u cron`.
- `run-parts --test /etc/cron.weekly` must name your script: if it does not, look at the name you gave
  it in that directory.
- The job of every minute is seen after a minute, in `journalctl -u cron` and by `ls -l {heartbeat}`:
  the file must belong to `{monitor}`, not to root.
""": """
**Indice 2.**

- La **minute** vient d'abord, puis l'heure. `crontab -l -u USER` montre la table que cron a gardée.
- Dans `/etc/cron.d/`, cron refuse tout le fichier quand une ligne n'a pas d'utilisateur avant la
  commande : `this crontab file will be ignored` dans `journalctl -u cron`.
- `run-parts --test /etc/cron.weekly` doit nommer votre script : sinon, regardez le nom que vous lui
  avez donné dans ce répertoire.
- La tâche de chaque minute se voit au bout d'une minute, dans `journalctl -u cron` et par
  `ls -l {heartbeat}` : le fichier doit appartenir à `{monitor}`, pas à root.
""",
    """
**Hint 3.** On `cron`, in a root shell (`sudo -i`), the line to add with `crontab -e -u {dbadmin}`:

```
{minute} {hour} * * * {dump}
```

the file `{crond}`:

```
*/{every} * * * * root {cleanup}
```

the line to add with `crontab -e -u {monitor}`:

```
* * * * * date >> {heartbeat}
```

then:

```
ln -s {weekly} /etc/cron.weekly/rotate-reports
systemctl enable --now cron
```
""": """
**Indice 3.** Sur `cron`, dans un shell root (`sudo -i`), la ligne à ajouter avec `crontab -e -u {dbadmin}` :

```
{minute} {hour} * * * {dump}
```

le fichier `{crond}` :

```
*/{every} * * * * root {cleanup}
```

la ligne à ajouter avec `crontab -e -u {monitor}` :

```
* * * * * date >> {heartbeat}
```

puis :

```
ln -s {weekly} /etc/cron.weekly/rotate-reports
systemctl enable --now cron
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
systemctl enable --now cron
crontab -e -u {dbadmin}        # {minute} {hour} * * * {dump}
echo '*/{every} * * * * root {cleanup}' > {crond}
ln -s {weekly} /etc/cron.weekly/rotate-reports    # no dot in the name: run-parts skips rotate-reports.sh
run-parts --test /etc/cron.weekly
crontab -e -u {monitor}        # * * * * * date >> {heartbeat}
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
systemctl enable --now cron
crontab -e -u {dbadmin}        # {minute} {hour} * * * {dump}
echo '*/{every} * * * * root {cleanup}' > {crond}
ln -s {weekly} /etc/cron.weekly/rotate-reports    # pas de point dans le nom : run-parts ignore rotate-reports.sh
run-parts --test /etc/cron.weekly
crontab -e -u {monitor}        # * * * * * date >> {heartbeat}
```
""",
    "cron runs and starts at boot": "cron tourne et démarre au boot",
    "the daily dump in the crontab of {u}": "la sauvegarde quotidienne dans la crontab de {u}",
    "the cleaning in /etc/cron.d, as root": "le nettoyage dans /etc/cron.d, en root",
    "the weekly script run by run-parts": "le script hebdomadaire exécuté par run-parts",
    "the job of every minute writes as {u}": "la tâche de chaque minute écrit en tant que {u}",
    "Part 2 - One-off jobs with at": "Partie 2 - Tâches ponctuelles avec at",
    "One-off jobs with at": "Tâches ponctuelles avec at",
    """
Section @@ref:at@@. On `cron`:

1. start `atd` and make it start at boot;
2. plan **one** run of `{notify}` on **{when}** (as root);
3. somebody queued a job that would destroy a cache directory: find it and remove it from the queue.
""": """
Section @@ref:at@@. Sur `cron` :

1. démarrez `atd` et faites-le démarrer au boot ;
2. planifiez **une** exécution de `{notify}` le **{when}** (en root) ;
3. quelqu'un a mis en file une tâche qui détruirait un répertoire de cache : trouvez-la et retirez-la de la
   file.
""",
    """
**Hint 1.** The example of section @@ref:at@@ holds the commands you need: plan a job, list the queue,
read a job, remove it. `man at` describes the ways to write a time and a date.
""": """
**Indice 1.** L'exemple de la section @@ref:at@@ contient les commandes utiles : planifier une tâche,
lister la file, lire une tâche, la retirer. `man at` décrit les façons d'écrire une heure et une date.
""",
    """
**Hint 2.**

- `at` accepts a job even when `atd` is stopped, with only a warning (`No atd running?`): the job would
  never run.
- `atq` typed as `admin` shows the jobs of `admin` only: look at the queue in a root shell.
- `atq` shows the number, the date and the user of each job, not what it does: `at -c N` prints its
  whole script, the environment first and the commands on the last lines.
- A job is not modified: planned at the wrong time, remove it and plan it again. At the end, `atq` must
  show one job only, yours.
""": """
**Indice 2.**

- `at` accepte une tâche même quand `atd` est arrêté, avec un simple avertissement (`No atd running?`) :
  la tâche ne s'exécuterait jamais.
- `atq` tapé sous le compte `admin` ne montre que les tâches d'`admin` : regardez la file dans un shell root.
- `atq` montre le numéro, la date et l'utilisateur de chaque tâche, pas ce qu'elle fait : `at -c N`
  affiche tout son script, l'environnement d'abord et les commandes sur les dernières lignes.
- Une tâche ne se modifie pas : planifiée à la mauvaise heure, retirez-la et planifiez-la à nouveau. À
  la fin, `atq` ne doit montrer qu'une seule tâche, la vôtre.
""",
    """
**Hint 3.** On `cron`, in a root shell (`sudo -i`), `systemctl enable --now atd`, then:

```
echo '{notify}' | at {when}
atq
```

For each number N of the first column of `atq`, `at -c N | tail -n 3` shows the command: remove with
`atrm N` the job that runs `{unwanted}`.
""": """
**Indice 3.** Sur `cron`, dans un shell root (`sudo -i`), `systemctl enable --now atd`, puis :

```
echo '{notify}' | at {when}
atq
```

Pour chaque numéro N de la première colonne d'`atq`, `at -c N | tail -n 3` montre la commande : retirez
avec `atrm N` la tâche qui exécute `{unwanted}`.
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
systemctl enable --now atd
echo '{notify}' | at {when}
atq; at -c N | tail     # the job holding: {unwanted}
atrm N
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
systemctl enable --now atd
echo '{notify}' | at {when}
atq; at -c N | tail     # la tâche qui contient : {unwanted}
atrm N
```
""",
    "atd runs and starts at boot": "atd tourne et démarre au boot",
    "a job planned at the right time": "une tâche planifiée à la bonne heure",
    "the job runs the right command": "la tâche exécute la bonne commande",
    "the dangerous job removed": "la tâche dangereuse supprimée",
    "Part 3 - systemd timers": "Partie 3 - Les timers systemd",
    """
Section @@ref:timers@@. On `timers`:

1. write `report.service`, a **oneshot** service that runs `{make_report}`, and `report.timer`, which
   starts it every day at **{time}**, and also at boot when the machine was off at that time; enable
   the timer;
2. `cleanup.service` exists already: write `cleanup.timer`, which starts it **{minutes} minutes after
   each of its runs** (and a first time a few seconds after the timer starts); enable it.

Check with `systemctl list-timers` and `journalctl -u cleanup.service`. systemd may start a timer up to
a minute after its time (`AccuracySec=`, 1 minute by default): do not expect the runs to the second.
""": """
Section @@ref:timers@@. Sur `timers` :

1. écrivez `report.service`, un service **oneshot** qui exécute `{make_report}`, et `report.timer`, qui le
   démarre chaque jour à **{time}**, et aussi au démarrage quand la machine était éteinte à cette heure-là ;
   activez le timer ;
2. `cleanup.service` existe déjà : écrivez `cleanup.timer`, qui le démarre **{minutes} minutes après chacune
   de ses exécutions** (et une première fois quelques secondes après le démarrage du timer) ; activez-le.

Vérifiez avec `systemctl list-timers` et `journalctl -u cleanup.service`. systemd peut démarrer un timer
jusqu'à une minute après son heure (`AccuracySec=`, 1 minute par défaut) : n'attendez pas les exécutions à la
seconde près.
""",
    """
**Hint 1.** Section @@ref:timers@@: `backup.service` and `backup.timer` are the model of the first pair,
and the paragraph on the monotonic timers gives the directives of `cleanup.timer`. The files go into
`/etc/systemd/system/`; `man systemd.timer` describes every directive.
""": """
**Indice 1.** Section @@ref:timers@@ : `backup.service` et `backup.timer` sont le modèle de la première
paire, et le paragraphe sur les timers monotones donne les directives de `cleanup.timer`. Les fichiers
vont dans `/etc/systemd/system/` ; `man systemd.timer` décrit toutes les directives.
""",
    """
**Hint 2.**

- Try the service before its timer: `systemctl start report.service`, then `cat {out}` must show the
  time of now.
- `systemctl list-timers` must give a date in the `NEXT` column for both timers. `OnUnitActiveSec=`
  alone counts from a run that never took place: `cleanup.timer` also needs a directive for its first
  run.
- Enable the **timers**: neither service has an `[Install]` section, and `systemctl enable` on them only
  answers that they have `no installation config`.
- After each change of a file: `systemctl daemon-reload`, then `systemctl restart` of the timer.
""": """
**Indice 2.**

- Essayez le service avant son timer : `systemctl start report.service`, puis `cat {out}` doit montrer
  l'heure qu'il est.
- `systemctl list-timers` doit donner une date dans la colonne `NEXT` pour les deux timers.
  `OnUnitActiveSec=` seul compte à partir d'une exécution qui n'a jamais eu lieu : `cleanup.timer` a
  aussi besoin d'une directive pour sa première exécution.
- Activez les **timers** : aucun des deux services n'a de section `[Install]`, et `systemctl enable`
  répond seulement qu'ils n'ont pas de configuration d'installation (`no installation config`).
- Après chaque changement d'un fichier : `systemctl daemon-reload`, puis `systemctl restart` du timer.
""",
    """
**Hint 3.** On `timers`, in a root shell (`sudo -i`), `/etc/systemd/system/report.service`:

```
{service}```

`/etc/systemd/system/report.timer`:

```
{timer}```

`/etc/systemd/system/cleanup.timer`:

```
{cleanup}```

then:

```
systemctl daemon-reload
systemctl enable --now report.timer cleanup.timer
```

The first cleaning comes within about a minute: wait for it before you evaluate.
""": """
**Indice 3.** Sur `timers`, dans un shell root (`sudo -i`), `/etc/systemd/system/report.service` :

```
{service}```

`/etc/systemd/system/report.timer` :

```
{timer}```

`/etc/systemd/system/cleanup.timer` :

```
{cleanup}```

puis :

```
systemctl daemon-reload
systemctl enable --now report.timer cleanup.timer
```

Le premier nettoyage vient en une minute environ : attendez-le avant d'évaluer.
""",
    """
**Solution.** In a root shell (`sudo -i`), `/etc/systemd/system/report.service`:

```
{service}```

`/etc/systemd/system/report.timer`:

```
{timer}```

`/etc/systemd/system/cleanup.timer`:

```
{cleanup}```

then `systemctl daemon-reload` and `systemctl enable --now report.timer cleanup.timer`.
""": """
**Solution.** Dans un shell root (`sudo -i`), `/etc/systemd/system/report.service` :

```
{service}```

`/etc/systemd/system/report.timer` :

```
{timer}```

`/etc/systemd/system/cleanup.timer` :

```
{cleanup}```

puis `systemctl daemon-reload` et `systemctl enable --now report.timer cleanup.timer`.
""",
    "report.timer enabled and running": "report.timer activé et en marche",
    "every day at {t}": "chaque jour à {t}",
    "caught up after a shutdown": "rattrapé après un arrêt",
    "report.service is a oneshot that works": "report.service est un oneshot qui fonctionne",
    "cleanup.timer every {m} minutes after each run": "cleanup.timer toutes les {m} minutes après chaque exécution",
    "the cleaning ran recently": "le nettoyage s'est exécuté récemment",
    "Part 4 - The journal": "Partie 4 - Le journal",
    "Reading and limiting the journal": "Lire et limiter le journal",
    """
Section @@ref:journal@@. On `logs`, answer with `journalctl`:

- the unit `payment.service` ran and logged several codes: which code did it log at the priority
  **err**?
- a program warned that a disk is almost full: under which **identifier** (program name)?
- how many times did `sync-job.service` run?

Then limit the journal of `logs` to **{max_use}** on the disk and to messages of at most
**{retention}**, in a drop-in of `/etc/systemd/journald.conf.d/`, and make journald use these limits.
""": """
Section @@ref:journal@@. Sur `logs`, répondez avec `journalctl` :

- l'unité `payment.service` s'est exécutée et a journalisé plusieurs codes : quel code a-t-elle journalisé à
  la priorité **err** ?
- un programme a averti qu'un disque est presque plein : sous quel **identifiant** (nom de programme) ?
- combien de fois `sync-job.service` s'est-il exécuté ?

Limitez ensuite le journal de `logs` à **{max_use}** sur le disque et à des messages d'au plus
**{retention}**, dans un drop-in de `/etc/systemd/journald.conf.d/`, et faites utiliser ces limites par
journald.
""",
    """
**Hint 1.** The table of section @@ref:journal@@ has one line per filter: by unit, by priority, by
pattern. The two limits and the drop-in are in the example that follows it; `man journald.conf`
describes them.
""": """
**Indice 1.** Le tableau de la section @@ref:journal@@ a une ligne par filtre : par unité, par priorité,
par motif. Les deux limites et le drop-in sont dans l'exemple qui le suit ; `man journald.conf` les
décrit.
""",
    """
**Hint 2.**

- `No journal files were found` or a line `Hint: You are currently not seeing messages from other users and the
  system`: you are not root.
- The filters add up: a unit **and** a priority on the same command leave only the lines that satisfy
  both.
- Two programs write about an almost full disk, but only one of them **warns**: filter by priority too.
- One run of `sync-job.service` logs several lines (the start, the message of the program, the end):
  count only one line per run.
- The drop-in needs its `[Journal]` line and a name ending with `.conf`. After the restart, the last
  `System Journal` line of journald gives the limit in use after `max`.
""": """
**Indice 2.**

- `No journal files were found` ou une ligne `Hint: You are currently not seeing messages from other users and
  the system` : vous n'êtes pas root.
- Les filtres s'ajoutent : une unité **et** une priorité dans la même commande ne laissent que les
  lignes qui satisfont les deux.
- Deux programmes parlent d'un disque presque plein, mais un seul **avertit** : filtrez aussi par
  priorité.
- Une exécution de `sync-job.service` journalise plusieurs lignes (le début, le message du programme, la
  fin) : ne comptez qu'une ligne par exécution.
- Le drop-in a besoin de sa ligne `[Journal]` et d'un nom qui finit par `.conf`. Après le redémarrage,
  la dernière ligne `System Journal` de journald donne la limite en service après `max`.
""",
    """
**Hint 3.** On `logs`, in a root shell (`sudo -i`), the messages to read:

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'
journalctl -u sync-job -o cat | grep 'sync done'
```

For the limits, `mkdir -p /etc/systemd/journald.conf.d`, then the file `{dropin}`:

```
[Journal]
SystemMaxUse={max_use}
MaxRetentionSec={retention}
```

and `systemctl restart systemd-journald`.
""": """
**Indice 3.** Sur `logs`, dans un shell root (`sudo -i`), les messages à lire :

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'
journalctl -u sync-job -o cat | grep 'sync done'
```

Pour les limites, `mkdir -p /etc/systemd/journald.conf.d`, puis le fichier `{dropin}` :

```
[Journal]
SystemMaxUse={max_use}
MaxRetentionSec={retention}
```

et `systemctl restart systemd-journald`.
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'     # the identifier is shown before the PID
journalctl -u sync-job -o cat | grep -c 'sync done'
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\\nSystemMaxUse={max_use}\\nMaxRetentionSec={retention}\\n' > {dropin}
systemctl restart systemd-journald
journalctl -t systemd-journald -b | grep 'System Journal'
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
journalctl -u payment -p err
journalctl -p warning -g 'disk almost full'     # l'identifiant est affiché avant le PID
journalctl -u sync-job -o cat | grep -c 'sync done'
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\\nSystemMaxUse={max_use}\\nMaxRetentionSec={retention}\\n' > {dropin}
systemctl restart systemd-journald
journalctl -t systemd-journald -b | grep 'System Journal'
```
""",
    """
- the code logged at the priority err by `payment.service`: @@{code:[A-Za-z0-9]+}@@
- the identifier of the program that warned about the disk: @@{tag:.+}@@
- the number of runs of `sync-job.service`: @@{runs:[0-9]+}@@
""": """
- le code journalisé à la priorité err par `payment.service` : @@{code:[A-Za-z0-9]+}@@
- l'identifiant du programme qui a averti à propos du disque : @@{tag:.+}@@
- le nombre d'exécutions de `sync-job.service` : @@{runs:[0-9]+}@@
""",
    """
**Hint 1.** The code ends the message that `journalctl` leaves for this unit at this priority. In each
line of `journalctl`, the identifier is the word before the PID in brackets, after the date and the name
of the machine. The number of runs is counted in the messages of `sync-job.service` (section
@@ref:journal@@).
""": """
**Indice 1.** Le code termine le message que `journalctl` laisse pour cette unité à cette priorité. Dans
chaque ligne de `journalctl`, l'identifiant est le mot qui précède le PID entre crochets, après la date
et le nom de la machine. Le nombre d'exécutions se compte dans les messages de `sync-job.service`
(section @@ref:journal@@).
""",
    """
**Answers.** `{code}`; `{tag}`; {runs}.
""": """
**Réponses.** `{code}` ; `{tag}` ; {runs}.
""",
    "filtered by unit and priority": "filtré par unité et par priorité",
    "the identifier of a message": "l'identifiant d'un message",
    "the runs of a unit": "les exécutions d'une unité",
    "the limits in the configuration": "les limites dans la configuration",
    "journald restarted with them": "journald redémarré avec elles",
    "Part 5 - logrotate": "Partie 5 - logrotate",
    "Rotating the logs of the shop": "La rotation des journaux de la boutique",
    """
Section @@ref:logrotate@@. On `logs`, the daemon `shopd` writes its logs in `{dir}` (`shop.log`,
`error.log`). Write `{conf}` so that every `.log` file of that directory is rotated **{frequency}**,
**{count}** old files are kept, the old files are compressed (except the most recent one), a missing
or empty log is no problem, and the new log is created with the mode `0640`, the owner `{user}` and
the group `adm` (without `dateext`: the old files are numbered `.1`, `.2.gz`...). Check it with
`logrotate -d`; on a machine where logrotate never ran, it counts every log as just rotated:
`logrotate -d -f {conf}` shows the rotation it would do (`-d`: nothing is done).
""": """
Section @@ref:logrotate@@. Sur `logs`, le démon `shopd` écrit ses journaux dans `{dir}` (`shop.log`,
`error.log`). Écrivez `{conf}` pour que chaque fichier `.log` de ce répertoire tourne avec la fréquence
**{frequency}**, que **{count}** anciens fichiers soient gardés, que les anciens fichiers soient compressés
(sauf le plus récent), qu'un journal manquant ou vide ne pose pas de problème, et que le nouveau journal
soit créé avec le mode `0640`, le propriétaire `{user}` et le groupe `adm` (sans `dateext` : les anciens
fichiers sont numérotés `.1`, `.2.gz`...). Vérifiez-le avec `logrotate -d` ; sur une machine où logrotate n'a
jamais tourné, il compte chaque journal comme tout juste tourné : `logrotate -d -f {conf}` montre la rotation
qu'il ferait (`-d` : rien n'est fait).
""",
    """
**Hint 1.** The commented example of section @@ref:logrotate@@ has one directive for each demand of the
task; `man logrotate` describes them all.
""": """
**Indice 1.** L'exemple commenté de la section @@ref:logrotate@@ a une directive pour chaque demande de
l'énoncé ; `man logrotate` les décrit toutes.
""",
    """
**Hint 2.**

- One block is enough for the two logs: a pattern on the files of `{dir}`, then the directives between
  braces, one per line, without a comment after a value (`bad rotation count`).
- `delaycompress` does nothing alone: it delays what `compress` asks for.
- The order after `create` is the mode, the owner, the group.
- In the output of `logrotate -d -f {conf}`, no line may start with `error:`, and `shop.log` must be
  renamed to `shop.log.1`, then created again.
""": """
**Indice 2.**

- Un seul bloc suffit pour les deux journaux : un motif sur les fichiers de `{dir}`, puis les directives
  entre accolades, une par ligne, sans commentaire après une valeur (`bad rotation count`).
- `delaycompress` ne fait rien seul : il retarde ce que demande `compress`.
- L'ordre après `create` est le mode, le propriétaire, le groupe.
- Dans la sortie de `logrotate -d -f {conf}`, aucune ligne ne doit commencer par `error:`, et `shop.log`
  doit être renommé en `shop.log.1`, puis créé à nouveau.
""",
    """
**Hint 3.** On `logs`, in a root shell (`sudo -i`), the file `{conf}`:

```
{content}```

There is nothing to restart: `logrotate -d -f {conf}` checks it.
""": """
**Indice 3.** Sur `logs`, dans un shell root (`sudo -i`), le fichier `{conf}` :

```
{content}```

Il n'y a rien à redémarrer : `logrotate -d -f {conf}` le vérifie.
""",
    """
**Solution.** In a root shell (`sudo -i`), `{conf}`:

```
{content}```

then `logrotate -d -f {conf}` (the rotation it would do).
""": """
**Solution.** Dans un shell root (`sudo -i`), `{conf}` :

```
{content}```

puis `logrotate -d -f {conf}` (la rotation qu'il ferait).
""",
    "a valid logrotate file for the shop logs": "un fichier logrotate valide pour les journaux de la boutique",
    "{f}, {n} old files": "{f}, {n} anciens fichiers",
    "compressed later, missing and empty logs accepted": "compressés plus tard, journaux manquants et vides acceptés",
    "a forced rotation creates the new log with its mode and owner": "une rotation forcée crée le nouveau journal avec son mode et son propriétaire",
    "Bonus": "Bonus",
    "Bonus: a random delay, a reopened log": "Bonus : un délai aléatoire, un journal rouvert",
    """
1. On `timers`, many machines would build their report at the same minute: make `report.timer` wait a
   random delay of up to **{delay}**.
2. On `logs`, `shopd` keeps `shop.log` open: after a rotation it would go on writing into the renamed
   file. Make logrotate tell it to reopen its log once the files are rotated (`shopd.service` reloads
   with `systemctl reload`, which sends it HUP).
""": """
1. Sur `timers`, beaucoup de machines construiraient leur rapport à la même minute : faites attendre à
   `report.timer` un délai aléatoire d'au plus **{delay}**.
2. Sur `logs`, `shopd` garde `shop.log` ouvert : après une rotation, il continuerait d'écrire dans le
   fichier renommé. Faites en sorte que logrotate lui dise de rouvrir son journal une fois les fichiers
   tournés (`shopd.service` se recharge avec `systemctl reload`, qui lui envoie HUP).
""",
    """
**Hint 1.** The random delay is one of the directives of the `[Timer]` example of section
@@ref:timers@@; the script run after a rotation is at the end of the example of section
@@ref:logrotate@@.
""": """
**Indice 1.** Le délai aléatoire est une des directives de l'exemple `[Timer]` de la section
@@ref:timers@@ ; le script exécuté après une rotation est à la fin de l'exemple de la section
@@ref:logrotate@@.
""",
    """
**Hint 2.**

- systemd goes on with the old timer until `systemctl daemon-reload`:
  `systemctl show report.timer -p RandomizedDelayUSec` gives the delay in use, `0` when there is none.
- `postrotate` and `endscript` are each alone on their line, **inside** the block of the shop logs,
  before its closing brace.
- Without `sharedscripts`, the script would run once for each log. `logrotate -d -f {conf}` shows the
  script it would run.
""": """
**Indice 2.**

- systemd garde l'ancien timer jusqu'à `systemctl daemon-reload` :
  `systemctl show report.timer -p RandomizedDelayUSec` donne le délai en service, `0` quand il n'y en a
  pas.
- `postrotate` et `endscript` sont chacun seuls sur leur ligne, **dans** le bloc des journaux de la
  boutique, avant son accolade fermante.
- Sans `sharedscripts`, le script s'exécuterait une fois pour chaque journal. `logrotate -d -f {conf}`
  montre le script qu'il exécuterait.
""",
    """
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in the `[Timer]` section of
`/etc/systemd/system/report.timer`, add:

```
RandomizedDelaySec={delay}
```

then:

```
systemctl daemon-reload
systemctl restart report.timer
```

On `logs`, in a root shell too, in the block of `{conf}`, before the closing brace, add:

```
    sharedscripts
    postrotate
        systemctl reload shopd
    endscript
```
""": """
**Indice 3.** Sur `timers`, dans un shell root (`sudo -i`), dans la section `[Timer]` de
`/etc/systemd/system/report.timer`, ajoutez :

```
RandomizedDelaySec={delay}
```

puis :

```
systemctl daemon-reload
systemctl restart report.timer
```

Sur `logs`, dans un shell root aussi, dans le bloc de `{conf}`, avant l'accolade fermante, ajoutez :

```
    sharedscripts
    postrotate
        systemctl reload shopd
    endscript
```
""",
    """
**Solution.** In root shells: `RandomizedDelaySec={delay}` in the `[Timer]` section, `daemon-reload`, `restart
report.timer`; in the block of `{conf}`: `sharedscripts`, then `postrotate` / `systemctl reload shopd` /
`endscript`.
""": """
**Solution.** Dans des shells root : `RandomizedDelaySec={delay}` dans la section `[Timer]`, `daemon-reload`, `restart
report.timer` ; dans le bloc de `{conf}` : `sharedscripts`, puis `postrotate` / `systemctl reload shopd` /
`endscript`.
""",
    "report.timer waits a random delay": "report.timer attend un délai aléatoire",
    "shopd reopens its log after the rotation": "shopd rouvre son journal après la rotation",
}}
