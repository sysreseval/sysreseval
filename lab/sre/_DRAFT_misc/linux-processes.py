"""Linux administration 3: processes, signals and systemd services.

Four machines on ``lan``, each a Debian 13 machine with a genuine systemd (image init13, privileged,
``/sbin/init``), one theme per machine so that the parts are independent:

- ``proc``: observing processes (part 1: a service listening on a port, a parent and its child, a
  token in a command line, a token in an environment, answered in a form) and controlling them
  (part 2: a rogue process that ignores SIGTERM, a process to renice, a daemon to reload with SIGHUP
  without restarting it);
- ``web``: managing services (part 3): Apache holds port 80 and must give way to nginx, a telemetry
  service must be stopped and masked; a form on a unit that failed at start and on the file of a unit;
- ``app``: writing a unit (part 4) for a given program: user, environment, restart policy, enabled;
  graded with ``systemctl show``, an HTTP request, and a ``kill -9`` of the main process followed by
  a check that systemd started it again; hardening options (bonus);
- ``legacy``: troubleshooting a failing service installed in ``/usr/lib/systemd/system`` (part 5:
  a wrong program path, a missing state directory); the fix as a drop-in that leaves the vendor unit
  untouched (bonus).

Points: part 1 7, part 2 7, part 3 8, part 4 10, part 5 5 (37 in all), bonus 4. The bonus builds on
parts 4 and 5 (the unit of part 4 hardened, part 5 repaired by a drop-in): ``solve_bonus`` fills them too.

The state ``final`` (and one ``solve_<part>`` state per part) applies the reference solution;
every question ends with its solution, shown to the instructor only.
"""

import hashlib
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from sysadmin import (
    LOGIN_SHELL,
    lock_root_password,
    marked_cmd,
    norm,
    parse_marked,
    parse_ps,
    parse_systemctl_show,
    ps_cmd,
    same,
    systemctl_show_cmd,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Linux processes and systemd services",
           fr="Les processus Linux et les services systemd")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

SYSTEMD_MACHINE = {"image": sre_docker_image("init13"), "privileged": True, "entrypoint": "/sbin/init"}
MACHINES = ("proc", "web", "app", "legacy")
LISTENERS = (("ledgerd", "ledger"), ("stockd", "stock"), ("billingd", "billing"), ("quoted", "quote"))
PARENTS = (("spoolmgr", "spool-worker"), ("jobctl", "job-runner"), ("dispatchd", "dispatch-wrk"))
CMDLINE_AGENTS = ("backup-agent", "sync-agent", "push-agent")
ENV_AGENTS = ("metrics-agent", "stats-agent", "probe-agent")
ROGUES = ("kworker-upd", "sys-cache", "dbus-helper", "netsvc-upd")
RENICE = "batch-report"
# the nice value of part 2: never 5 nor 15, the values of the course's example
NICE_VALUES = tuple(range(6, 15))
CONFD = "confd"
CONFD_CONF = "/etc/confd.conf"
CONFD_STATUS = "/run/confd.status"
CONFD_PIDFILE = "/var/lib/sre-confd/pid"
FAILING = ("inventory-sync", "license-check", "cache-warmup")
TELEMETRY = "telemetry"
INVENTORY_USER = "inventory"
INVENTORY_BIN = "/opt/inventory/inventory-api"
INVENTORY_UNIT = "/etc/systemd/system/inventory.service"
REPORT_UNIT = "/usr/lib/systemd/system/report.service"
REPORT_BIN = "/usr/local/bin/report-gen"
REPORT_WRONG_BIN = "/usr/local/bin/report-generator"
HEARTBEAT = "/var/lib/report/heartbeat"
SSH_UNIT_FILES = ("/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service")
# the page of web: /var/www/html of the image holds only an index.php, which nginx answers with 403
SITE_PAGE_FILE = "/var/www/html/index.html"
SITE_PAGE = "<!DOCTYPE html>\n<title>web</title>\n<p>The site of web.</p>\n"
SHOW_PROPS = ("ActiveState", "SubState", "UnitFileState", "LoadState", "MainPID", "User", "Restart", "Environment",
              "NoNewPrivileges", "ProtectSystem", "PrivateTmp", "NRestarts", "FragmentPath", "DropInPaths")


# ---------------------------------------------------------------------------
# programs written on the machines
# ---------------------------------------------------------------------------

LISTENER_PROGRAM = """#!/usr/bin/python3
# a small TCP service: answers one line to every connection
import os
import socket

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", int(os.environ["PORT"])))
server.listen(5)
while True:
    conn, _ = server.accept()
    conn.sendall(b"ready\\n")
    conn.close()
"""

SLEEPER = """#!/bin/bash
while :; do sleep 30 & wait $!; done
"""

PARENT = """#!/bin/bash
/usr/local/bin/{child} &
wait
"""

ROGUE = """#!/bin/bash
# ignores the polite signals
trap '' TERM INT HUP
while :; do sleep 5 & wait $!; done
"""

CONFD_PROGRAM = """#!/bin/bash
# reads its level from /etc/confd.conf at start and again on SIGHUP
load() {
    level=$(sed -n 's/^level *= *//p' /etc/confd.conf)
    echo "pid=$$ level=$level loaded=$(date +%s)" > /run/confd.status
}
load
trap load HUP
while :; do sleep 2 & wait $!; done
"""

FAILING_PROGRAM = """#!/bin/bash
echo "{name}: cannot reach the license server, giving up" >&2
exit 3
"""

INVENTORY_PROGRAM = """#!/usr/bin/python3
# inventory-api: a tiny HTTP API; its port comes from the environment variable PORT (8000 by default)
import http.server
import os
import sys

BUILD = "{build}"
port = int(os.environ.get("PORT", "8000"))
print(f"inventory-api 2.3 starting on port {{port}}, build {{BUILD}}", flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"inventory OK build {{BUILD}}\\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stdout.write("request " + fmt % args + "\\n")
        sys.stdout.flush()


http.server.HTTPServer(("0.0.0.0", port), Handler).serve_forever()
"""

REPORT_PROGRAM = """#!/bin/bash
# report-gen: writes a heartbeat into its state directory every 5 seconds
dir=/var/lib/report
if [ ! -d "$dir" ]; then
    echo "report-gen: $dir does not exist" >&2
    exit 2
fi
while :; do
    date +%s > "$dir/heartbeat" || exit 1
    sleep 5
done
"""

REPORT_VENDOR_UNIT = f"""[Unit]
Description=Nightly report generator
After=network.target

[Service]
ExecStart={REPORT_WRONG_BIN}
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
"""

REPORT_DROPIN = """[Service]
ExecStart=
ExecStart=/usr/local/bin/report-gen
StateDirectory=report
"""


def simple_unit(description: str, exec_start: str, user: str = "", environment: str = "") -> str:
    lines = ["[Unit]", f"Description={description}", "", "[Service]", f"ExecStart={exec_start}"]
    if user:
        lines.append(f"User={user}")
    if environment:
        lines.append(f"Environment={environment}")
    lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


def inventory_unit(d, hardened: bool = False) -> str:
    lines = ["[Unit]", "Description=Inventory API", "After=network.target", "", "[Service]",
             f"User={INVENTORY_USER}", f"Environment=PORT={d.inventory_port}", f"ExecStart={INVENTORY_BIN}",
             "Restart=on-failure", "RestartSec=2"]
    if hardened:
        lines += ["NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes"]
    lines += ["", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    listener: str = ""
    listener_user: str = ""
    listener_port: int = 0
    parent: str = ""
    child: str = ""
    cmdline_agent: str = ""
    cmdline_token: str = ""
    env_agent: str = ""
    env_token: str = ""
    rogue: str = ""
    confd_level: int = 0
    failing: str = ""
    inventory_port: int = 0
    inventory_build: str = ""
    nice_value: int = 10           # the value of the projects started before it was drawn

    @classmethod
    def generate(cls):
        d = cls()
        d.listener, d.listener_user = random.choice(LISTENERS)
        d.listener_port = random.randint(20000, 29999)
        d.parent, d.child = random.choice(PARENTS)
        d.cmdline_agent = random.choice(CMDLINE_AGENTS)
        d.cmdline_token = f"tk-{secrets.token_hex(5)}"
        d.env_agent = random.choice(ENV_AGENTS)
        d.env_token = secrets.token_hex(8)
        d.rogue = random.choice(ROGUES)
        d.confd_level = random.randint(2, 9)
        d.failing = random.choice(FAILING)
        d.inventory_port = random.randint(18000, 18999)
        d.inventory_build = f"b{random.randint(1000, 9999)}-{secrets.token_hex(3)}"
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.proc, d.ips.web, d.ips.app, d.ips.legacy = random_ipv4s(d.nets.lan, 4)
        # drawn last: the other values of a seed stay those of before
        d.nice_value = random.choice(NICE_VALUES)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "proc": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "web": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "app": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightgreen"},
        "legacy": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "pink"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"proc": 0, "web": 0, "app": 0, "legacy": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Processes"), tag="processes")
            + tr("""

A **process** is a running program: it has a number (**PID**), a parent (**PPID**: the process that
started it), a user and groups (its rights), a current directory, an environment (variables), open
files, a priority and a state (`R` running, `S` sleeping, `D` in uninterruptible sleep, usually
waiting for an I/O, `T` stopped, `Z` zombie). PID 1 is the first process started (`systemd`): the
services descend from it, and it adopts the orphans.

| command | what it shows |
|---------|---------------|
| `ps aux` | every process: user, PID, CPU, memory, state, start, command line |
| `ps -ef` | every process: user, PID, **PPID**, start, command line |
| `ps -eo pid,ppid,user,ni,stat,comm,args` | chosen columns (`ni`: the nice value, `comm`: the name) |
| `ps -fu alice`, `ps -fp 1234` | the processes of a user, one process |
| `pgrep -a name`, `pidof -x name` | the PIDs of the processes of a name (`pidof` finds a script only with `-x`) |
| `pstree -p` | the tree of processes with their PIDs |
| `top`, `htop` | live view (in `top`: `P` sort by CPU, `M` memory, `k` kill, `r` renice, `q` quit) |
| `ss -ltnp` | the listening TCP sockets (`-u` for UDP); as root, the process of each one too |
| `lsof -p 1234`, `lsof -i :80` | the files and sockets of a process, the process using a port |

Everything the kernel knows about a process is in **`/proc/PID/`**: `cmdline` (the arguments,
separated by NUL bytes), `environ` (the environment, also separated by NUL), `status`, `cwd`, `exe`,
`fd/`. Read the NUL-separated files with `tr '\\0' '\\n' < /proc/1234/environ`. The command line of
every process is visible to every user: never put a password in it.
""")
            + info_subtitle(tr("Signals"), tag="signals")
            + tr("""

A **signal** is a message the kernel delivers to a process. The process may catch it (run a
handler), ignore it, or let the default action happen. Two cannot be caught nor ignored: `KILL` and
`STOP`.

| signal | number | default | usual meaning |
|--------|--------|---------|---------------|
| `TERM` | 15 | end | "please stop" (the default of `kill`): the program cleans up first |
| `INT` | 2 | end | `Ctrl-C` in a terminal |
| `HUP` | 1 | end | the terminal hung up; for many daemons: **reload the configuration** without stopping |
| `KILL` | 9 | end | immediate, no clean-up: the last resort |
| `STOP` / `CONT` | 19 / 18 | pause / resume | `Ctrl-Z` sends `TSTP`, a catchable cousin of `STOP` |
| `USR1`, `USR2` | 10, 12 | end | free for the program (logs reopened, statistics...) |

```
kill 1234              # TERM
kill -HUP 1234         # or kill -1 1234: reload, the PID stays the same
kill -9 1234           # KILL, when TERM is ignored
pkill -f pattern       # by command line; killall name: by name
```

Try `TERM` first and wait a few seconds; `KILL` only if the process does not end. A process killed
leaves its children to PID 1 (their PPID becomes 1).
""")
            + info_subtitle(tr("Priorities"), tag="priority")
            + tr("""

The scheduler shares the processors according to the **nice** value of each process, from `-20`
(greedy) to `19` (nice to the others); the default is 0. Anybody may raise the value of their own
processes; lowering it needs the privilege `CAP_SYS_NICE`, which root has on an ordinary system but
lacks in some containers: there `renice` answers `Permission denied`, and a value raised too far stays.

```
nice -n 5 ./long-job           # start with nice 5
renice -n 15 -p 1234           # change a running process (renice +15 1234 works too)
ps -o pid,ni,comm -p 1234      # check
```

`renice -n` sets the value it is given, whatever the value before. The services are not started from
a shell: systemd runs them (section @@ref:systemd@@).
""")
            + info_subtitle(tr("systemd and its units"), tag="systemd")
            + tr("""

**systemd** (PID 1) starts and supervises the services. It manages **units**, described by unit
files: `.service` (a daemon or a task), `.socket`, `.timer`, `.mount`, `.target` (a group of units,
like `multi-user.target`)...

| command | what it does |
|---------|--------------|
| `systemctl status NAME` | state, main PID, the last lines of its log, the unit file |
| `systemctl start` / `stop` / `restart NAME` | now |
| `systemctl reload NAME` | asks the daemon to reread its configuration |
| `systemctl enable NAME` / `disable NAME` | at boot (or not); `enable --now` = enable + start |
| `systemctl mask NAME` / `unmask` | forbids any start, even by hand or as a dependency |
| `systemctl is-active` / `is-enabled NAME` | one word: for scripts |
| `systemctl list-units --type=service` | the loaded services; `--failed`: those that failed |
| `systemctl list-unit-files` | every unit file and its state (enabled, disabled, masked, static) |
| `systemctl cat NAME` | the unit file and its drop-ins |
| `systemctl show NAME -p MainPID -p User` | properties, as `key=value` |
| `systemctl daemon-reload` | rereads the unit files after a change (**mandatory**) |
| `systemctl get-default` | the target reached at boot |

"Enabled" and "active" are independent: a unit may run without starting at boot, or start at boot
and be stopped now. `mask` puts a link to `/dev/null` in `/etc/systemd/system/` in place of the unit:
it refuses when the unit file itself lives there. Two services cannot listen on the same port: the second one fails
(`Address already in use`).
""")
            + info_subtitle(tr("Writing a service unit"), tag="unit")
            + tr("""

The vendor units are in `/usr/lib/systemd/system/` (installed by packages: never edit them), the
administrator's in **`/etc/systemd/system/`** (they win over the vendor ones).

A comment is a line of its own that starts with `#`: never put one at the end of a setting, where
it becomes part of the value (`Restart=on-failure  # ...` is ignored, and the service is not restarted).

```
[Unit]
Description=My application
# the start order (not a dependency)
After=network.target

[Service]
# the default: the process of ExecStart is the service
Type=simple
# run as this user (Group= too)
User=myapp
WorkingDirectory=/srv/myapp
# one or more VAR=value (EnvironmentFile= reads them from a file)
Environment=MODE=production
# an absolute path, then the arguments
ExecStart=/usr/local/bin/myapp --verbose
# start it again when it fails (or always, on-abnormal...), after 2 seconds
Restart=on-failure
RestartSec=2

[Install]
# what `systemctl enable` hooks it to
WantedBy=multi-user.target
```

saved as `/etc/systemd/system/myapp.service`, then `systemctl daemon-reload`, `systemctl enable --now
myapp`, `systemctl status myapp`. `systemd-analyze verify /etc/systemd/system/myapp.service` checks a
file. The standard output and errors of the service go to the **journal**: `journalctl -u myapp` (`-f`
to follow, `-e` the end, `-b` since the boot). Read it as root: an ordinary user sees only their own messages.

`Restart=on-failure` restarts after an exit with an error code or a fatal signal (`kill -9`), not
after a clean `systemctl stop`; `systemctl show -p NRestarts` counts the restarts.
`StateDirectory=myapp` makes systemd create `/var/lib/myapp` for the service before it starts. Some
options reduce what a compromised service could do: `NoNewPrivileges=yes` (no setuid gain),
`ProtectSystem=strict` (the system read-only for it), `PrivateTmp=yes` (its own `/tmp`),
`ProtectHome=yes`.
""")
            + info_subtitle(tr("Changing a vendor unit: drop-ins"), tag="dropin")
            + tr("""

To change a unit installed by a package, add a **drop-in**: a file
`/etc/systemd/system/NAME.service.d/override.conf` holding only the lines that change. The package can
then update its unit without losing your change. `systemctl edit myapp` creates it for you (and
reloads); `systemctl cat myapp` shows the vendor file followed by the drop-ins. Without an editor (in a
script), `systemctl edit --stdin myapp` reads the drop-in on its standard input (`--drop-in=NAME` writes
`NAME.conf` instead of `override.conf`): `printf '[Service]\\nEnvironment=MODE=debug\\n' | systemctl edit
--stdin myapp`.

```
[Service]
# an empty value first: ExecStart is a list, this empties it
ExecStart=
ExecStart=/usr/local/bin/myapp --config /etc/myapp/other.conf
Environment=MODE=debug
```

`systemctl revert myapp` removes the drop-ins and the overriding copies.
""")
            + info_subtitle(tr("Troubleshooting a service"), tag="debug")
            + tr("""

1. `systemctl status NAME`: the state, the result (`exit-code`, `signal`, `timeout`), the exit status,
   and the last log lines;
2. `journalctl -u NAME -e` (or `-b`): the full messages of the service and of systemd about it;
3. the usual causes: a wrong path (status `203/EXEC`), a missing directory or file, wrong permissions
   for the `User=`, a port already in use, a syntax error in the unit (`systemd-analyze verify`), a
   change without `daemon-reload`;
4. run the `ExecStart` command by hand, as the user of the service (`runuser -u USER -- command`), to
   see its errors;
5. after the fix: `daemon-reload`, `restart`, and `systemctl reset-failed` to clear an old failure.
""")
            + info_subtitle(tr("Shell jobs, unit security, strace (going further)"), tag="further")
            + tr("""

**The jobs of an interactive shell.** `cmd &` runs a command in the background, `jobs` lists them,
`fg %1` / `bg %1` bring one to the foreground / resume it in the background, `Ctrl-Z` stops the
foreground one. When its terminal hangs up (an ssh connection that drops, for example), the shell sends
`HUP` to its jobs and they end, unless they were started with `nohup cmd &` or `setsid cmd`, or
detached with `disown %1`; a plain `exit` leaves them running (the bash option `huponexit` is off).

**Rating a unit.** `systemd-analyze security NAME` lists the protections a service uses and gives it
an exposure score, from 0 (the safest) to 10.

**Tracing a program.** `strace` shows the system calls of a process.
`strace -f -e trace=%file -o /tmp/trace.txt runuser -u USER -- /usr/local/bin/myapp` writes every file
the program and its children (`-f`) look for into `/tmp/trace.txt`, and `grep ENOENT /tmp/trace.txt`
shows those that do not exist; `strace -p PID` follows a running process.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| who listens on a port | `ss -ltnp`, `lsof -i :PORT` |
| a process tree | `pstree -p`, `ps -ef --forest` |
| the environment of a process | `tr '\\0' '\\n' < /proc/PID/environ` |
| stop a process | `kill PID`, then `kill -9 PID` |
| reload a daemon | `kill -HUP PID`, `systemctl reload NAME` |
| change the priority | `renice -n N -p PID` |
| state of a service | `systemctl status NAME`, `systemctl is-enabled NAME` |
| at boot or not | `systemctl enable --now NAME`, `systemctl disable --now NAME`, `systemctl mask NAME` |
| failed units | `systemctl --failed` |
| after editing a unit | `systemctl daemon-reload` |
| change a vendor unit | `systemctl edit NAME` |
| logs of a service | `journalctl -u NAME -e` |
""")
        )

    # -- states ------------------------------------------------------------------

    def _unit(self, machine, name, content, start=True, step=1, directory="/etc/systemd/system"):
        self.file(machine, f"{directory}/{name}.service", content, step=step)
        self.cmd(machine, f"systemctl daemon-reload && systemctl enable {'--now ' if start else ''}{name} 2>/dev/null",
                 step=step)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            # privileged: /proc/sys is writable as it is
            self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            # a failure of the image that would blur `systemctl --failed`
            self.cmd(m, "systemctl disable isc-dhcp-server >/dev/null 2>&1; systemctl reset-failed; true")
        # proc, part 1: a listening service, a parent and its child, two agents
        self.cmd("proc", f"useradd --system -s /usr/sbin/nologin {d.listener_user}")
        self.file("proc", f"/usr/local/bin/{d.listener}", LISTENER_PROGRAM, permissions=0o755)
        self._unit("proc", d.listener, simple_unit(f"{d.listener} service", f"/usr/local/bin/{d.listener}",
                                                   user=d.listener_user, environment=f"PORT={d.listener_port}"),
                   step=2)
        self.file("proc", f"/usr/local/bin/{d.child}", SLEEPER, permissions=0o755)
        self.file("proc", f"/usr/local/bin/{d.parent}", PARENT.format(child=d.child), permissions=0o755)
        self.file("proc", f"/usr/local/bin/{d.cmdline_agent}", SLEEPER, permissions=0o755)
        self.file("proc", f"/usr/local/bin/{d.env_agent}", SLEEPER, permissions=0o755)
        self.cmd("proc", f"setsid -f /usr/local/bin/{d.parent} >/dev/null 2>&1", step=2)
        self.cmd("proc", f"setsid -f /usr/local/bin/{d.cmdline_agent} --server backup.example.org --token "
                         f"{d.cmdline_token} --interval 60 >/dev/null 2>&1", step=2)
        self.cmd("proc", f"setsid -f env -i PATH=/usr/bin:/bin API_KEY={d.env_token} LOG_LEVEL=info "
                         f"/usr/local/bin/{d.env_agent} >/dev/null 2>&1", step=2)
        # proc, part 2: a rogue process, a process to renice, a daemon to reload
        self.file("proc", f"/usr/local/bin/{d.rogue}", ROGUE, permissions=0o755)
        self.file("proc", f"/usr/local/bin/{RENICE}", SLEEPER, permissions=0o755)
        self.file("proc", f"/usr/local/bin/{CONFD}", CONFD_PROGRAM, permissions=0o755)
        self.file("proc", CONFD_CONF, "# the level of detail of confd\nlevel = 1\n")
        self.cmd("proc", f"setsid -f /usr/local/bin/{d.rogue} >/dev/null 2>&1", step=2)
        self.cmd("proc", f"setsid -f /usr/local/bin/{RENICE} >/dev/null 2>&1", step=2)
        self.cmd("proc", f"setsid -f /usr/local/bin/{CONFD} >/dev/null 2>&1", step=2)
        self.cmd("proc", f"sleep 1; mkdir -p -m 700 {CONFD_PIDFILE.rsplit('/', 1)[0]}; "
                         f"pgrep -o -x {CONFD} > {CONFD_PIDFILE}", step=3)
        for m in MACHINES:
            # the sysv start of isc-dhcp-server can fail after the reset of step 1: once systemd has finished
            # booting, it is stopped, masked and its failure cleared (the failing unit of web is left alone)
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=45, step=3)
            self.cmd(m, "systemctl stop isc-dhcp-server >/dev/null 2>&1; systemctl mask isc-dhcp-server >/dev/null "
                        "2>&1; systemctl reset-failed isc-dhcp-server >/dev/null 2>&1; true", step=3)
        # web, part 3: apache2 on port 80, nginx stopped, telemetry running, a unit that fails; a page that both
        # servers answer with 200
        self.file("web", SITE_PAGE_FILE, SITE_PAGE)
        self.file("web", f"/usr/local/bin/{TELEMETRY}", SLEEPER, permissions=0o755)
        # installed like a package's unit: a unit file of /etc/systemd/system itself cannot be masked
        self._unit("web", TELEMETRY, simple_unit("Usage telemetry sent to the vendor", f"/usr/local/bin/{TELEMETRY}"),
                   directory="/usr/lib/systemd/system")
        self.file("web", f"/usr/local/bin/{d.failing}", FAILING_PROGRAM.format(name=d.failing), permissions=0o755)
        self._unit("web", d.failing, simple_unit(f"{d.failing} job", f"/usr/local/bin/{d.failing}"), start=False)
        self.cmd("web", "systemctl disable --now nginx >/dev/null 2>&1; systemctl enable --now apache2 >/dev/null 2>&1",
                 step=2)
        self.cmd("web", f"systemctl start {d.failing}; true", step=2)
        # app, part 4: the program and its user, no unit
        self.cmd("app", f"useradd --system -s /usr/sbin/nologin -d /opt/inventory {INVENTORY_USER}")
        self.file("app", INVENTORY_BIN, INVENTORY_PROGRAM.format(build=d.inventory_build), permissions=0o755)
        # legacy, part 5: the vendor unit of report-gen, broken
        self.file("legacy", REPORT_BIN, REPORT_PROGRAM, permissions=0o755)
        self.file("legacy", REPORT_UNIT, REPORT_VENDOR_UNIT)
        self.cmd("legacy", "systemctl daemon-reload && systemctl enable report 2>/dev/null; systemctl start report; true",
                 step=2)

    # the reference solution, one state per part (final applies all of them)

    def _solve_part2(self):
        d = self.data
        self.cmd("proc", f"pkill -9 -x {d.rogue}; renice -n {d.nice_value} -p $(pgrep -x {RENICE}) >/dev/null")
        self.cmd("proc", f"sed -i 's/^level *=.*/level = {d.confd_level}/' {CONFD_CONF} && "
                         f"kill -HUP $(pgrep -o -x {CONFD})")

    def _solve_part3(self):
        self.cmd("web", "systemctl disable --now apache2 2>/dev/null && systemctl enable --now nginx 2>/dev/null")
        self.cmd("web", f"systemctl mask --now {TELEMETRY} 2>/dev/null")

    def _solve_part4(self, hardened=False):
        d = self.data
        self.file("app", INVENTORY_UNIT, inventory_unit(d, hardened=hardened))
        self.cmd("app", "systemctl daemon-reload && systemctl enable inventory 2>/dev/null && systemctl restart inventory")

    def _solve_part5(self):
        """The fix in the vendor unit itself (part 5 alone; the bonus wants a drop-in)."""
        self.cmd("legacy", f"sed -i 's|^ExecStart=.*|ExecStart={REPORT_BIN}|' {REPORT_UNIT} && mkdir -p /var/lib/report "
                           f"&& systemctl daemon-reload && systemctl restart report")

    def _solve_part5_dropin(self):
        self.file("legacy", "/etc/systemd/system/report.service.d/override.conf", REPORT_DROPIN)
        self.cmd("legacy", "systemctl daemon-reload && systemctl restart report")

    @sre_state(user_allowed=False, description=tr("Part 1: nothing to do on the machines (form filled).",
                                                  fr="Partie 1 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part1(self):
        self.cmd("proc", "true")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (kill -9, renice, SIGHUP).",
                                                  fr="Partie 2 : solution (kill -9, renice, SIGHUP)."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (nginx instead of apache2, telemetry masked; form "
                                                  "filled).",
                                                  fr="Partie 3 : solution (nginx à la place d'apache2, telemetry masqué ; formulaire rempli)."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the unit of inventory-api; form filled).",
                                                  fr="Partie 4 : solution (l'unité d'inventory-api ; formulaire rempli)."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the vendor unit edited, the directory created).",
                                                  fr="Partie 5 : solution (l'unité de l'éditeur modifiée, le répertoire créé)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the fix of part 5 as a drop-in, the unit of part 4 "
                                                  "hardened).",
                                                  fr="Bonus : solution (la correction de la partie 5 en drop-in, l'unité de la partie 4 durcie)."))
    def solve_bonus(self):
        self._solve_part5_dropin()
        self._solve_part4(hardened=True)

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part2()
        self._solve_part3()
        self._solve_part4(hardened=True)
        self._solve_part5_dropin()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _show(parsed, unit):
    return parsed.get(unit, {})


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
        procs = parse_ps(self.test("proc", ps_cmd(), allow_error=True)[0])
        confd = parse_marked(self.test("proc", marked_cmd({
            "status": f"cat {CONFD_STATUS}",
            "pid": f"cat {CONFD_PIDFILE}",
        }), allow_error=True)[0])
        web = parse_systemctl_show(self.test("web", systemctl_show_cmd(
            ["nginx.service", "apache2.service", f"{TELEMETRY}.service"], SHOW_PROPS), allow_error=True)[0])
        web_http = self.test("web", "curl -s -m 5 -o /dev/null -D - http://127.0.0.1/ | grep -i '^server:'",
                             allow_error=True)[0]
        app = parse_systemctl_show(self.test("app", systemctl_show_cmd(["inventory.service"], SHOW_PROPS),
                                             allow_error=True)[0])
        app_checks = parse_marked(self.test("app", marked_cmd({
            "user": "ps -o user= -p $(systemctl show -p MainPID --value inventory)",
            "http": f"curl -s -m 5 http://127.0.0.1:{d.inventory_port}/",
        }), allow_error=True)[0])
        killed = self.test("app", "pid=$(systemctl show -p MainPID --value inventory); "
                                  "if [ \"${pid:-0}\" -gt 0 ]; then kill -9 $pid; fi; echo killed=$pid",
                           step=2, allow_error=True)[0]
        after = parse_systemctl_show(self.test("app", "sleep 5; " + systemctl_show_cmd(["inventory.service"],
                                                                                       SHOW_PROPS),
                                               step=3, timeout=30, allow_error=True)[0])
        # not graded: a service the kill -9 left dead (no Restart=) is started again, so that the next
        # evaluation finds it as the student left it
        self.test("app", "if ! systemctl is-active -q inventory && "
                         "[ \"$(systemctl show -p Result --value inventory)\" = signal ]; then "
                         "systemctl reset-failed inventory; systemctl start inventory; fi; echo restored",
                  step=4, timeout=30, allow_error=True)
        legacy = parse_systemctl_show(self.test("legacy", systemctl_show_cmd(["report.service"], SHOW_PROPS),
                                                allow_error=True)[0])
        legacy_checks = parse_marked(self.test("legacy", marked_cmd({
            "age": f"echo $(( $(date +%s) - $(stat -c %Y {HEARTBEAT}) ))",
            "cmdline": "tr '\\0' ' ' < /proc/$(systemctl show -p MainPID --value report)/cmdline",
            "vendor": f"sha256sum {REPORT_UNIT}",
        }), allow_error=True)[0])

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="6469c7491a7d761b",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (processes, signals, priorities,
systemd, unit files, drop-ins, troubleshooting). Open a terminal on each machine. Every machine runs a real
systemd.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. `admin` may read the state of the services and the list of the processes; acting on the processes of
others or on a service needs root. The hints say when a root shell is needed. Nobody can log in as root
here: its password is locked.

| machine | address | parts | theme |
|---------|---------|-------|-------|
| `proc` | {proc} | 1, 2 | processes and signals |
| `web` | {web} | 3 | managing services |
| `app` | {app} | 4, bonus | writing a service unit |
| `legacy` | {legacy} | 5, bonus | repairing a service |

Each machine has its own theme (parts 1 and 2 share `proc`, each with its own processes): the parts
can be done in any order.

The evaluation reads the processes and the state of the services. On `app`, it also **kills** the
main process of your service with `kill -9` and checks, 5 seconds later, that systemd started it
again: do not be surprised to see a restart in `systemctl status inventory`. If systemd did not, the
evaluation starts the service again after its check. Use the evaluation button to see your progress.
""").format(proc=d.ips.proc.ip, web=d.ips.web.ip, app=d.ips.app.ip, legacy=d.ips.legacy.ip)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the forms; `solve_part1` to
`solve_part5` and `solve_bonus` do it one part at a time (`solve_part5` edits the vendor unit, so
`final` uses the drop-in of the bonus instead). The bonus builds on parts 4 and 5 (it hardens the
unit of part 4 and repairs part 5 with a drop-in), so `solve_bonus` fills those two parts too, the form
of part 4 aside. The PID of `confd` at start is kept in `{pidfile}` on `proc`, to check that the
daemon was reloaded and not restarted. `initial` masks `isc-dhcp-server` (a failure of the image) once
systemd has booted, so that `systemctl --failed` on `web` lists only the unit of question 3.
""").format(pidfile=CONFD_PIDFILE)),
        )

        # =====================================================================
        # Part 1: observing processes
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Observing processes"))
        q1_answers = {"program": d.listener, "user": d.listener_user, "parent": d.parent, "token": d.cmdline_token,
                      "apikey": d.env_token}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Observing processes"),
            hash="a1ebb28f3e0bf1c5",
            description=tr("""
Section @@ref:processes@@. On `proc`, several programs are running. Find out:

- which program listens on the TCP port **{port}**, and as which user it runs;
- the name of the **parent** process of the process `{child}`;
- the token given on the command line of the process `{cmdline}`;
- the value of the variable `API_KEY` in the **environment** of the process `{env}` (it is not
  written in any file).

Answer below.
""").format(port=d.listener_port, child=d.child, cmdline=d.cmdline_agent, env=d.env_agent)
            + hint(tr("""
**Hint 1.** Each command (the listening sockets, the columns of `ps`, the tree of the processes)
is in the table of section @@ref:processes@@; the environment of a process is in the paragraph about
`/proc/PID/` just below it.
"""))
            + hint(tr("""
**Hint 2.**

- `ss -ltnp` shows the port without its program, or `/proc/PID/environ` answers `Permission denied`: these
  processes belong to other users, only root may look into them.
- Go from one number to the next: `ss -ltnp` gives a port, a name and a PID, `ps` gives the user of
  that PID.
- `ps aux` does not show the parent. In `ps -ef`, the third column is the PPID: look for the process
  that has this number as its PID. `pstree -p` shows the name of the parent on the left of
  `{child}`.
- These programs are scripts: `ps -ef` shows `/bin/bash /usr/local/bin/NAME`. The name of the
  program is the last part, not `bash`.
- `cat` on `/proc/PID/environ` prints all the variables stuck together: change the NUL bytes into
  new lines.
""").format(child=d.child), level=2)
            + hint(tr("""
**Hint 3.** On `proc`, in a root shell (`sudo -i`), one line per question; the first one shows the name of the
program and its PID:

```
ss -ltnp | grep {port}
ps -o pid,comm -p $(ps -o ppid= -p $(pgrep -x {child}))
pgrep -a {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```

then `ps -o user,pid,comm -p PID`, with the PID that `ss` shows after `pid=`.
""").format(port=d.listener_port, child=d.child, cmdline=d.cmdline_agent, env=d.env_agent), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
ss -ltnp | grep {port}
ps -o user= -p $(pgrep -x {listener})
ps -o ppid= -p $(pgrep -x {child}); pstree -p      # or ps -ef --forest
ps -ef | grep {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```
""").format(port=d.listener_port, listener=d.listener, child=d.child, cmdline=d.cmdline_agent, env=d.env_agent))
            + tr("""
- the program listening on port {port} (its name): @@{{program:.+}}@@
- the user that runs it: @@{{user:.+}}@@
- the name of the parent process of `{child}`: @@{{parent:.+}}@@
- the token on the command line of `{cmdline}`: @@{{token:.+}}@@
- the value of `API_KEY` for `{env}`: @@{{apikey:.+}}@@
""").format(port=d.listener_port, child=d.child, cmdline=d.cmdline_agent, env=d.env_agent)
            + hint(tr("""
**Hint 1.**

- The program: the name between quotes at the end of the line of port {port} in `ss -ltnp`.
- Its user: the first column of `ps -ef` on the line of its PID.
- The parent of `{child}`: the name of the process one level above it in `pstree -p` or
  `ps -ef --forest`.
- The token: the word after `--token` on the command line of `{cmdline}`.
- `API_KEY`: what follows the `=` in the `environ` file of the process.
""").format(port=d.listener_port, child=d.child, cmdline=d.cmdline_agent))
            + instructor(tr("""
**Answers.** `{program}`; `{user}`; `{parent}`; `{token}`; `{apikey}`.
""").format(**q1_answers)),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        # a name, or the path of the program (ps -ef shows /bin/bash /usr/local/bin/NAME)
        typed_names = {k: norm(q1.get(k)).rsplit("/", 1)[-1] for k in ("program", "parent")}
        points1 = {"program": 1, "user": 1, "parent": 2, "token": 1, "apikey": 2}
        descriptions1 = {"program": tr("the program behind a port"), "user": tr("the user of a process"),
                         "parent": tr("the parent of a process"), "token": tr("a command line"),
                         "apikey": tr("the environment of a process")}
        for name, expected in q1_answers.items():
            typed = typed_names.get(name, q1.get(name))
            self._element(f"answer_{name}", points1[name], part1, same(typed, expected, case=(name == "apikey")),
                          descriptions1[name])

        # =====================================================================
        # Part 2: controlling processes
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Signals and priorities"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Signals and priorities"),
            hash="4da1366e9ac925ff",
            description=tr("""
Sections @@ref:signals@@ and @@ref:priority@@. On `proc`:

1. the process `{rogue}` is not wanted: make it end (kill it). It does not react to the usual signal;
2. `{renice}` is a long batch job: give it the nice value **{nice}**, without restarting it; raise it
   straight to that value (a nice value raised too far cannot always be lowered again);
3. `{confd}` reads its configuration `{conf}` at start and when it receives the signal **HUP**. Set
   its level to **{level}**, then make it reread the file **without restarting it** (its PID must
   stay the same). Its status is in `{status}`.
""").format(rogue=d.rogue, renice=RENICE, nice=d.nice_value, confd=CONFD, conf=CONFD_CONF, level=d.confd_level,
            status=CONFD_STATUS)
            + hint(tr("""
**Hint 1.** The signal that no process can ignore and the one that reloads a configuration are in
the table of section @@ref:signals@@; `renice` is in the example of section @@ref:priority@@.
"""))
            + hint(tr("""
**Hint 2.**

- `pgrep -a {rogue}` gives the PID, and tells afterwards whether the process is still there. `kill`
  prints nothing even when the process ignores the signal. `pidof` alone finds none of these
  programs, which are scripts.
- `ps -o pid,ni,comm -p PID` shows the nice value of `{renice}`. `Permission denied` from `renice`:
  the value you ask for is below the present one.
- For `{confd}`, change the file first, then send the signal. Never forget `-HUP`: a plain `kill`
  ends the daemon, and a new one would have another PID.
- `cat {status}` must show the new level with the PID that `pgrep {confd}` gives.
""").format(rogue=d.rogue, renice=RENICE, confd=CONFD, status=CONFD_STATUS), level=2)
            + hint(tr("""
**Hint 3.** On `proc`, in a root shell (`sudo -i`):

```
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}
kill -HUP $(pgrep -x {confd})
```

A second later, `cat {status}` shows the new level.
""").format(rogue=d.rogue, renice=RENICE, nice=d.nice_value, level=d.confd_level, conf=CONFD_CONF,
                  confd=CONFD, status=CONFD_STATUS), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
pgrep -a {rogue}; kill $(pgrep -x {rogue})      # ignored
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}      # or an editor
kill -HUP $(pgrep -x {confd})
cat {status}                                     # a moment later: the new level, the same PID
```
""").format(rogue=d.rogue, renice=RENICE, nice=d.nice_value, level=d.confd_level, conf=CONFD_CONF, confd=CONFD,
            status=CONFD_STATUS)),
        )
        rogue_alive = any(p.comm == d.rogue for p in procs)
        self._element("rogue_killed", 2, part2, bool(procs) and not rogue_alive,
                      tr("the rogue process is gone"))
        reniced = [p for p in procs if p.comm == RENICE]
        self._element("reniced", 2, part2, bool(reniced) and all(p.nice == str(d.nice_value) for p in reniced),
                      tr("the batch job runs with nice {n}").format(n=d.nice_value))
        status, _ = confd.get("status", ("", 1))
        first_pid, _ = confd.get("pid", ("", 1))
        alive = [p.pid for p in procs if p.comm == CONFD]
        reloaded = (f"level={d.confd_level} " in status + " " and first_pid.strip().isdigit()
                    and f"pid={first_pid.strip()} " in status and int(first_pid.strip()) in alive)
        self._element("reloaded", 3, part2, reloaded, tr("confd reloaded its level without restarting"))

        # =====================================================================
        # Part 3: managing services
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Managing services"))
        q3_answers = {"failed": d.failing, "unitfile": SSH_UNIT_FILES[0]}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Managing services"),
            hash="2b505f98dc296109",
            description=tr("""
Section @@ref:systemd@@. On `web`:

1. the site must be served by **nginx**, now and after every boot, and **Apache** (`apache2`) must
   neither run nor start at boot (both want port 80);
2. the service `{telemetry}` sends usage data to a vendor: stop it and make sure it can never be
   started again, not even by hand or by another unit;
3. one unit failed when it was started: which one?
4. which file defines the unit `ssh.service`?

Check with `systemctl status`, `systemctl is-enabled`, `curl -I http://127.0.0.1/`.
""").format(telemetry=TELEMETRY)
            + hint(tr("""
**Hint 1.** The table of section @@ref:systemd@@ has a command for each point; the paragraph
below it explains the difference between "enabled" and "active", and what `mask` does.
"""))
            + hint(tr("""
**Hint 2.**

- Stop Apache first. While it holds the port 80, nginx does not start:
  `bind() to 0.0.0.0:80 failed (98: Address already in use)` in `systemctl status nginx`.
- `enable` and `disable` alone only change what happens at boot, `start` and `stop` only what
  happens now. The option `--now` does both at once.
- `mask` alone does not stop a service that is running. Afterwards,
  `systemctl is-enabled {telemetry}` must answer `masked` and `systemctl is-active {telemetry}`
  `inactive`.
- In the answer of `curl -I`, the line `Server:` names the server that replies.
""").format(telemetry=TELEMETRY), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in a root shell (`sudo -i`):

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh
```
""").format(telemetry=TELEMETRY), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh          # the line Loaded: (or systemctl cat ssh)
```
""").format(telemetry=TELEMETRY))
            + tr("""
- the unit that failed (its name): @@{failed:.+}@@
- the file of the unit `ssh.service` (absolute path): @@{unitfile:/.+}@@
""")
            + hint(tr("""
**Hint 1.**

- The failed unit: the column `UNIT` of `systemctl --failed`. If nginx is listed there too, that is
  your own attempt while Apache was still running: the unit asked for failed before you touched
  anything.
- The file of `ssh.service`: the path in the line `Loaded:` of `systemctl status ssh`, or the first
  line of `systemctl cat ssh`.
"""))
            + instructor(tr("""
**Answers.** `{failed}`; `{unitfile}` (`/lib/systemd/system/ssh.service` is the same file).
""").format(**q3_answers)),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        nginx, apache, telemetry = (_show(web, f"{u}.service") for u in ("nginx", "apache2", TELEMETRY))
        self._element("nginx", 2, part3, nginx.get("ActiveState") == "active" and nginx.get("UnitFileState") == "enabled"
                      and "nginx" in web_http.lower(), tr("nginx serves the site and starts at boot"))
        self._element("apache_off", 2, part3, apache.get("ActiveState") in ("inactive", "failed")
                      and apache.get("UnitFileState") in ("disabled", "masked"),
                      tr("apache2 neither runs nor starts at boot"))
        self._element("telemetry_masked", 2, part3, telemetry.get("UnitFileState") == "masked"
                      and telemetry.get("ActiveState") in ("inactive", "failed"),
                      tr("the telemetry stopped and masked"))
        typed_failed = norm(q3.get("failed")).removesuffix(".service")
        self._element("answer_failed", 1, part3, same(typed_failed, d.failing), tr("the failed unit"))
        self._element("answer_unitfile", 1, part3,
                      any(same(q3.get("unitfile"), f, path=True, case=True) for f in SSH_UNIT_FILES),
                      tr("the file of a unit"))

        # =====================================================================
        # Part 4: writing a unit
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Writing a service unit"))
        q4_answers = {"build": d.inventory_build}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("A unit for inventory-api"),
            hash="3f8cdb41034b1b23",
            description=tr("""
Section @@ref:unit@@. On `app`, the program `{bin}` is an HTTP API; it listens on the port given by its
environment variable `PORT`. Write the unit `inventory.service` (in `/etc/systemd/system/`) so that:

1. it runs `{bin}` as the user **`{user}`** (already created), never as root;
2. the API listens on the port **{port}**;
3. systemd starts it again, within a few seconds, whenever it dies abnormally (try `kill -9` on its
   main process: the evaluation checks 5 seconds after its own);
4. it starts at boot, and runs now.

Then check `curl http://127.0.0.1:{port}/` and read its log: at start, the program prints its build
number.
""").format(bin=INVENTORY_BIN, user=INVENTORY_USER, port=d.inventory_port)
            + hint(tr("""
**Hint 1.** Section @@ref:unit@@ has a complete unit file, with a comment on each line, and the
commands to run after you have written yours. The usual causes of a failure are in section
@@ref:debug@@.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl status inventory` names the mistake: `status=217/USER` (the user does not exist),
  `status=203/EXEC` (wrong path in `ExecStart`).
- `curl` is refused although the service runs: the program did not get `PORT` and listens on its
  default port, which `ss -ltnp` shows.
- `systemctl is-enabled inventory` answers `static`: the section `[Install]` is missing, and the
  service will not start at boot.
- After each change of the file, `systemctl daemon-reload`, then `systemctl restart inventory`.
  `enable --now` does not restart a service that is already running.
- Test the point 3 with `kill -9 $(systemctl show -p MainPID --value inventory)`: a few seconds
  later the service must be `active (running)` with another PID, not `failed (Result: signal)`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `app`, in a root shell (`sudo -i`), in `{unit}`:

```
{content}```

then:

```
systemctl daemon-reload
systemctl enable inventory
systemctl restart inventory
```
""").format(unit=INVENTORY_UNIT, content=inventory_unit(d)), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`), `{unit}`:

```
{content}```

then `systemctl daemon-reload`, `systemctl enable --now inventory`, `journalctl -u inventory`.
""").format(unit=INVENTORY_UNIT, content=inventory_unit(d)))
            + tr("""
The build number printed by the program at start: @@{build:.+}@@
""")
            + hint(tr("""
**Hint 1.** What a service prints goes to the journal: in `journalctl -u inventory`, it is the
last word of the line that says that the program is starting.
"""))
            + instructor(tr("""
**Answer.** `{build}`.
""").format(build=d.inventory_build)),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        unit = _show(app, "inventory.service")
        self._element("unit_running", 2, part4, unit.get("ActiveState") == "active"
                      and unit.get("UnitFileState") == "enabled", tr("the service runs and starts at boot"))
        user_out, _ = app_checks.get("user", ("", 1))
        self._element("unit_user", 2, part4, unit.get("User") == INVENTORY_USER and user_out.strip() == INVENTORY_USER,
                      tr("it runs as {user}").format(user=INVENTORY_USER))
        http_out, _ = app_checks.get("http", ("", 1))
        self._element("unit_port", 2, part4, f"build {d.inventory_build}" in http_out,
                      tr("the API answers on port {port}").format(port=d.inventory_port))
        old_pid = killed.strip().removeprefix("killed=")
        new = _show(after, "inventory.service")
        restarted = (unit.get("Restart") in ("on-failure", "always", "on-abnormal", "on-abort")
                     and old_pid.isdigit() and int(old_pid) > 0 and new.get("ActiveState") == "active"
                     and new.get("MainPID", "0") not in ("0", old_pid))
        self._element("unit_restart", 3, part4, restarted, tr("started again after a kill -9"))
        self._element("answer_build", 1, part4, same(q4.get("build"), d.inventory_build), tr("the log of the service"))

        # =====================================================================
        # Part 5: repairing a service
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Repairing a service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A service that fails"),
            hash="39ff8dd9e2a1a961",
            description=tr("""
Sections @@ref:dropin@@ and @@ref:debug@@. On `legacy`, the package of the report generator installed
`report.service` (`{vendor}`), but the service fails. Find why with `systemctl status` and
`journalctl`, and repair it: `report.service` must run, start at boot, and its program `{bin}` must
write its heartbeat into `{heartbeat}`.
""").format(vendor=REPORT_UNIT, bin=REPORT_BIN, heartbeat=HEARTBEAT)
            + hint(tr("""
**Hint 1.** The steps of the diagnosis and the usual causes are in section @@ref:debug@@; how to
change a unit installed by a package is in section @@ref:dropin@@, with an example that replaces
`ExecStart`; the directive that creates a directory in `/var/lib` for a service is at the end of
section @@ref:unit@@.
"""))
            + hint(tr("""
**Hint 2.**

- `status=203/EXEC` means that systemd could not run the program: `journalctl -u report` names the
  path it looked for. Compare it with `ls /usr/local/bin`.
- There are **two** faults, and the second one shows only when the first is repaired. Look at the
  status again: with another number, the program ran, and its own message in the journal says what
  it lacks.
- `Loaded: bad-setting` after your change: the drop-in has no empty `ExecStart=` before the new one,
  so the unit has two.
- The service tries again every 10 seconds only: `systemctl restart report` saves you the wait.
  Repaired, it stays `active (running)`, and the number in `{heartbeat}` grows every 5 seconds.
""").format(heartbeat=HEARTBEAT), level=2)
            + hint(tr("""
**Hint 3.** On `legacy`, in a root shell (`sudo -i`), `systemctl edit report`: write in the empty lines where
the cursor is, above the comment `### Edits below this comment will be discarded`:

```
{dropin}```

then `systemctl restart report`.
""").format(dropin=REPORT_DROPIN), level=3)
            + instructor(tr("""
**Solution.** Two faults: `ExecStart` names `{wrong}` (status `203/EXEC`), and once that is fixed the
program stops because `/var/lib/report` does not exist. The clean fix is a drop-in
(`systemctl edit report`, in a root shell), which also gives the bonus:

```
{dropin}```

then `systemctl daemon-reload` (done by `systemctl edit`) and `systemctl restart report`. Editing the
vendor unit and running `mkdir /var/lib/report` repairs it too (part 5 only).
""").format(wrong=REPORT_WRONG_BIN, dropin=REPORT_DROPIN)),
        )
        report = _show(legacy, "report.service")
        self._element("report_running", 2, part5, report.get("ActiveState") == "active"
                      and report.get("UnitFileState") == "enabled", tr("report.service runs and starts at boot"))
        age, age_rc = legacy_checks.get("age", ("", 1))
        fresh = age_rc == 0 and age.strip().lstrip("-").isdigit() and int(age.strip()) < 60
        self._element("heartbeat", 2, part5, fresh, tr("the heartbeat is fresh"))
        cmdline, _ = legacy_checks.get("cmdline", ("", 1))
        # a whole argument: /usr/local/bin/report-gen is a prefix of the wrong path report-generator
        self._element("right_program", 1, part5, REPORT_BIN in cmdline.split()
                      and report.get("ActiveState") == "active",
                      tr("the real program runs"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a drop-in, a hardened unit"),
            hash="4154c8ec40c5e8c4",
            description=tr("""
1. On `legacy`, the package may be updated: repair `report.service` **without changing**
   `{vendor}` (which must be exactly as installed).
2. On `app`, harden `inventory.service`: the service must not gain privileges (`NoNewPrivileges`),
   must see the whole system read-only (`ProtectSystem=strict`) and must have its own `/tmp`; it must
   still work.
""").format(vendor=REPORT_UNIT)
            + hint(tr("""
**Hint 1.** The drop-in is in section @@ref:dropin@@; the options that protect a service are in
the last paragraph of section @@ref:unit@@, with the one that gives it its own `/tmp`.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl cat report` shows the file of the package, then your drop-in. If you changed `{vendor}`
  in part 5, put its line `ExecStart={wrong}` back: only the drop-in must differ.
- The three options go into the section `[Service]` of the unit: under `[Install]` they are ignored.
- They take effect only after `systemctl daemon-reload` **and** `systemctl restart inventory`. Then
  check them with `systemctl show inventory -p NoNewPrivileges -p ProtectSystem -p PrivateTmp`, and
  that `curl` still gets an answer.
""").format(vendor=REPORT_UNIT, wrong=REPORT_WRONG_BIN), level=2)
            + hint(tr("""
**Hint 3.** On `legacy`, in a root shell (`sudo -i`), the whole repair is in the drop-in (`systemctl edit report`):

```
{dropin}```

then `systemctl restart report`. On `app`, in a root shell too, in the section `[Service]` of `{unit}`:

```
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
```

then `systemctl daemon-reload` and `systemctl restart inventory`.
""").format(dropin=REPORT_DROPIN, unit=INVENTORY_UNIT), level=3)
            + instructor(tr("""
**Solution.** In root shells: the drop-in shown in the solution of part 5; a student who edited the vendor unit
puts its original lines back (with a real package: `apt install --reinstall`); `systemctl edit --full report` (a whole copy in
`/etc/systemd/system`) is accepted too. For `app`, add to
`[Service]`: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, then `daemon-reload` and
`restart`.
""")),
        )
        vendor_out, _ = legacy_checks.get("vendor", ("", 1))
        vendor_kept = _sha(REPORT_VENDOR_UNIT) in vendor_out
        outside = report.get("DropInPaths", "") != "" or report.get("FragmentPath", "").startswith("/etc/")
        self._element("dropin", 2, bonus, vendor_kept and outside and report.get("ActiveState") == "active" and fresh,
                      tr("the repair outside the vendor unit"), bonus=True)
        hardened = (unit.get("NoNewPrivileges") == "yes" and unit.get("ProtectSystem") == "strict"
                    and unit.get("PrivateTmp") == "yes" and f"build {d.inventory_build}" in http_out)
        self._element("hardened", 2, bonus, hardened, tr("the API runs hardened"), bonus=True)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


_TRANSLATIONS = {'fr': {
    "Linux processes and systemd services": "Les processus Linux et les services systemd",
    """**Contents**
""": """**Sommaire**
""",
    "Processes": "Les processus",
    """

A **process** is a running program: it has a number (**PID**), a parent (**PPID**: the process that
started it), a user and groups (its rights), a current directory, an environment (variables), open
files, a priority and a state (`R` running, `S` sleeping, `D` in uninterruptible sleep, usually
waiting for an I/O, `T` stopped, `Z` zombie). PID 1 is the first process started (`systemd`): the
services descend from it, and it adopts the orphans.

| command | what it shows |
|---------|---------------|
| `ps aux` | every process: user, PID, CPU, memory, state, start, command line |
| `ps -ef` | every process: user, PID, **PPID**, start, command line |
| `ps -eo pid,ppid,user,ni,stat,comm,args` | chosen columns (`ni`: the nice value, `comm`: the name) |
| `ps -fu alice`, `ps -fp 1234` | the processes of a user, one process |
| `pgrep -a name`, `pidof -x name` | the PIDs of the processes of a name (`pidof` finds a script only with `-x`) |
| `pstree -p` | the tree of processes with their PIDs |
| `top`, `htop` | live view (in `top`: `P` sort by CPU, `M` memory, `k` kill, `r` renice, `q` quit) |
| `ss -ltnp` | the listening TCP sockets (`-u` for UDP); as root, the process of each one too |
| `lsof -p 1234`, `lsof -i :80` | the files and sockets of a process, the process using a port |

Everything the kernel knows about a process is in **`/proc/PID/`**: `cmdline` (the arguments,
separated by NUL bytes), `environ` (the environment, also separated by NUL), `status`, `cwd`, `exe`,
`fd/`. Read the NUL-separated files with `tr '\\0' '\\n' < /proc/1234/environ`. The command line of
every process is visible to every user: never put a password in it.
""": """

Un **processus** est un programme en cours d'exécution : il a un numéro (**PID**), un parent (**PPID** : le
processus qui l'a lancé), un utilisateur et des groupes (ses droits), un répertoire courant, un
environnement (des variables), des fichiers ouverts, une priorité et un état (`R` en cours d'exécution, `S`
endormi, `D` en sommeil non interruptible, en général dans l'attente d'une entrée-sortie, `T` arrêté, `Z`
zombie). Le PID 1 est le premier processus lancé (`systemd`) : les services descendent de lui, et il adopte
les orphelins.

| commande | ce qu'elle montre |
|---------|---------------|
| `ps aux` | tous les processus : utilisateur, PID, CPU, mémoire, état, démarrage, ligne de commande |
| `ps -ef` | tous les processus : utilisateur, PID, **PPID**, démarrage, ligne de commande |
| `ps -eo pid,ppid,user,ni,stat,comm,args` | des colonnes choisies (`ni` : la valeur nice, `comm` : le nom) |
| `ps -fu alice`, `ps -fp 1234` | les processus d'un utilisateur, un processus |
| `pgrep -a nom`, `pidof -x nom` | les PID des processus d'un nom (`pidof` ne trouve un script qu'avec `-x`) |
| `pstree -p` | l'arbre des processus avec leurs PID |
| `top`, `htop` | vue en direct (dans `top` : `P` tri par CPU, `M` par mémoire, `k` tuer, `r` renice, `q` quitter) |
| `ss -ltnp` | les sockets TCP en écoute (`-u` pour UDP) ; en root, le processus de chacune aussi |
| `lsof -p 1234`, `lsof -i :80` | les fichiers et les sockets d'un processus, le processus qui utilise un port |

Tout ce que le noyau sait d'un processus est dans **`/proc/PID/`** : `cmdline` (les arguments, séparés par
des octets NUL), `environ` (l'environnement, séparé aussi par des NUL), `status`, `cwd`, `exe`, `fd/`.
Lisez les fichiers séparés par des NUL avec `tr '\\0' '\\n' < /proc/1234/environ`. La ligne de commande de
chaque processus est visible par tous les utilisateurs : n'y mettez jamais de mot de passe.
""",
    "Signals": "Les signaux",
    """

A **signal** is a message the kernel delivers to a process. The process may catch it (run a
handler), ignore it, or let the default action happen. Two cannot be caught nor ignored: `KILL` and
`STOP`.

| signal | number | default | usual meaning |
|--------|--------|---------|---------------|
| `TERM` | 15 | end | "please stop" (the default of `kill`): the program cleans up first |
| `INT` | 2 | end | `Ctrl-C` in a terminal |
| `HUP` | 1 | end | the terminal hung up; for many daemons: **reload the configuration** without stopping |
| `KILL` | 9 | end | immediate, no clean-up: the last resort |
| `STOP` / `CONT` | 19 / 18 | pause / resume | `Ctrl-Z` sends `TSTP`, a catchable cousin of `STOP` |
| `USR1`, `USR2` | 10, 12 | end | free for the program (logs reopened, statistics...) |

```
kill 1234              # TERM
kill -HUP 1234         # or kill -1 1234: reload, the PID stays the same
kill -9 1234           # KILL, when TERM is ignored
pkill -f pattern       # by command line; killall name: by name
```

Try `TERM` first and wait a few seconds; `KILL` only if the process does not end. A process killed
leaves its children to PID 1 (their PPID becomes 1).
""": """

Un **signal** est un message que le noyau remet à un processus. Le processus peut l'attraper (exécuter un
gestionnaire), l'ignorer, ou laisser l'action par défaut se produire. Deux signaux ne peuvent être ni
attrapés ni ignorés : `KILL` et `STOP`.

| signal | numéro | défaut | sens habituel |
|--------|--------|---------|---------------|
| `TERM` | 15 | fin | « arrête-toi s'il te plaît » (le défaut de `kill`) : le programme fait d'abord le ménage |
| `INT` | 2 | fin | `Ctrl-C` dans un terminal |
| `HUP` | 1 | fin | le terminal a raccroché ; pour beaucoup de démons : **relire la configuration** sans s'arrêter |
| `KILL` | 9 | fin | immédiat, sans ménage : le dernier recours |
| `STOP` / `CONT` | 19 / 18 | pause / reprise | `Ctrl-Z` envoie `TSTP`, un cousin de `STOP` qui peut être attrapé |
| `USR1`, `USR2` | 10, 12 | fin | libres pour le programme (journaux rouverts, statistiques...) |

```
kill 1234              # TERM
kill -HUP 1234         # ou kill -1 1234 : rechargement, le PID reste le même
kill -9 1234           # KILL, quand TERM est ignoré
pkill -f motif         # par ligne de commande ; killall nom : par nom
```

Essayez d'abord `TERM` et attendez quelques secondes ; `KILL` seulement si le processus ne se termine pas.
Un processus tué laisse ses enfants au PID 1 (leur PPID devient 1).
""",
    "Priorities": "Les priorités",
    """

The scheduler shares the processors according to the **nice** value of each process, from `-20`
(greedy) to `19` (nice to the others); the default is 0. Anybody may raise the value of their own
processes; lowering it needs the privilege `CAP_SYS_NICE`, which root has on an ordinary system but
lacks in some containers: there `renice` answers `Permission denied`, and a value raised too far stays.

```
nice -n 5 ./long-job           # start with nice 5
renice -n 15 -p 1234           # change a running process (renice +15 1234 works too)
ps -o pid,ni,comm -p 1234      # check
```

`renice -n` sets the value it is given, whatever the value before. The services are not started from
a shell: systemd runs them (section @@ref:systemd@@).
""": """

L'ordonnanceur partage les processeurs selon la valeur **nice** de chaque processus, de `-20` (gourmand) à
`19` (gentil avec les autres) ; le défaut est 0. Chacun peut monter la valeur de ses propres processus ; la
baisser demande le privilège `CAP_SYS_NICE`, que root a sur un système ordinaire mais pas dans certains
conteneurs : là, `renice` répond `Permission denied`, et une valeur montée trop haut y reste.

```
nice -n 5 ./long-job           # démarrer avec nice 5
renice -n 15 -p 1234           # changer un processus en cours (renice +15 1234 fonctionne aussi)
ps -o pid,ni,comm -p 1234      # vérifier
```

`renice -n` donne la valeur indiquée, quelle que soit la valeur d'avant. Les services ne se lancent pas
depuis un shell : systemd les exécute (section @@ref:systemd@@).
""",
    "systemd and its units": "systemd et ses unités",
    """

**systemd** (PID 1) starts and supervises the services. It manages **units**, described by unit
files: `.service` (a daemon or a task), `.socket`, `.timer`, `.mount`, `.target` (a group of units,
like `multi-user.target`)...

| command | what it does |
|---------|--------------|
| `systemctl status NAME` | state, main PID, the last lines of its log, the unit file |
| `systemctl start` / `stop` / `restart NAME` | now |
| `systemctl reload NAME` | asks the daemon to reread its configuration |
| `systemctl enable NAME` / `disable NAME` | at boot (or not); `enable --now` = enable + start |
| `systemctl mask NAME` / `unmask` | forbids any start, even by hand or as a dependency |
| `systemctl is-active` / `is-enabled NAME` | one word: for scripts |
| `systemctl list-units --type=service` | the loaded services; `--failed`: those that failed |
| `systemctl list-unit-files` | every unit file and its state (enabled, disabled, masked, static) |
| `systemctl cat NAME` | the unit file and its drop-ins |
| `systemctl show NAME -p MainPID -p User` | properties, as `key=value` |
| `systemctl daemon-reload` | rereads the unit files after a change (**mandatory**) |
| `systemctl get-default` | the target reached at boot |

"Enabled" and "active" are independent: a unit may run without starting at boot, or start at boot
and be stopped now. `mask` puts a link to `/dev/null` in `/etc/systemd/system/` in place of the unit:
it refuses when the unit file itself lives there. Two services cannot listen on the same port: the second one fails
(`Address already in use`).
""": """

**systemd** (PID 1) démarre et surveille les services. Il gère des **unités**, décrites par des fichiers
d'unité : `.service` (un démon ou une tâche), `.socket`, `.timer`, `.mount`, `.target` (un groupe d'unités,
comme `multi-user.target`)...

| commande | ce qu'elle fait |
|---------|--------------|
| `systemctl status NOM` | état, PID principal, les dernières lignes de son journal, le fichier d'unité |
| `systemctl start` / `stop` / `restart NOM` | maintenant |
| `systemctl reload NOM` | demande au démon de relire sa configuration |
| `systemctl enable NOM` / `disable NOM` | au démarrage (ou non) ; `enable --now` = enable + start |
| `systemctl mask NOM` / `unmask` | interdit tout démarrage, même à la main ou comme dépendance |
| `systemctl is-active` / `is-enabled NOM` | un seul mot : pour les scripts |
| `systemctl list-units --type=service` | les services chargés ; `--failed` : ceux qui ont échoué |
| `systemctl list-unit-files` | chaque fichier d'unité et son état (enabled, disabled, masked, static) |
| `systemctl cat NOM` | le fichier d'unité et ses drop-ins |
| `systemctl show NOM -p MainPID -p User` | des propriétés, sous la forme `clé=valeur` |
| `systemctl daemon-reload` | relit les fichiers d'unité après une modification (**obligatoire**) |
| `systemctl get-default` | la cible atteinte au démarrage |

« Activé » (enabled) et « actif » (active) sont indépendants : une unité peut tourner sans démarrer au boot,
ou démarrer au boot et être arrêtée maintenant. `mask` met un lien vers `/dev/null` dans
`/etc/systemd/system/` à la place de l'unité : il refuse quand le fichier d'unité lui-même se trouve là.
Deux services ne peuvent pas écouter sur le même port : le second échoue (`Address already in use`).
""",
    "Writing a service unit": "Écrire une unité de service",
    """

The vendor units are in `/usr/lib/systemd/system/` (installed by packages: never edit them), the
administrator's in **`/etc/systemd/system/`** (they win over the vendor ones).

A comment is a line of its own that starts with `#`: never put one at the end of a setting, where
it becomes part of the value (`Restart=on-failure  # ...` is ignored, and the service is not restarted).

```
[Unit]
Description=My application
# the start order (not a dependency)
After=network.target

[Service]
# the default: the process of ExecStart is the service
Type=simple
# run as this user (Group= too)
User=myapp
WorkingDirectory=/srv/myapp
# one or more VAR=value (EnvironmentFile= reads them from a file)
Environment=MODE=production
# an absolute path, then the arguments
ExecStart=/usr/local/bin/myapp --verbose
# start it again when it fails (or always, on-abnormal...), after 2 seconds
Restart=on-failure
RestartSec=2

[Install]
# what `systemctl enable` hooks it to
WantedBy=multi-user.target
```

saved as `/etc/systemd/system/myapp.service`, then `systemctl daemon-reload`, `systemctl enable --now
myapp`, `systemctl status myapp`. `systemd-analyze verify /etc/systemd/system/myapp.service` checks a
file. The standard output and errors of the service go to the **journal**: `journalctl -u myapp` (`-f`
to follow, `-e` the end, `-b` since the boot). Read it as root: an ordinary user sees only their own messages.

`Restart=on-failure` restarts after an exit with an error code or a fatal signal (`kill -9`), not
after a clean `systemctl stop`; `systemctl show -p NRestarts` counts the restarts.
`StateDirectory=myapp` makes systemd create `/var/lib/myapp` for the service before it starts. Some
options reduce what a compromised service could do: `NoNewPrivileges=yes` (no setuid gain),
`ProtectSystem=strict` (the system read-only for it), `PrivateTmp=yes` (its own `/tmp`),
`ProtectHome=yes`.
""": """

Les unités de l'éditeur sont dans `/usr/lib/systemd/system/` (installées par les paquets : ne les modifiez
jamais), celles de l'administrateur dans **`/etc/systemd/system/`** (elles l'emportent sur celles de
l'éditeur).

Un commentaire est une ligne à part qui commence par `#` : n'en mettez jamais à la fin d'un réglage, où il
ferait partie de la valeur (`Restart=on-failure  # ...` est ignoré, et le service n'est pas relancé).

```
[Unit]
Description=My application
# l'ordre de démarrage (pas une dépendance)
After=network.target

[Service]
# le défaut : le processus d'ExecStart est le service
Type=simple
# s'exécuter en tant que cet utilisateur (Group= aussi)
User=myapp
WorkingDirectory=/srv/myapp
# une ou plusieurs VAR=valeur (EnvironmentFile= les lit dans un fichier)
Environment=MODE=production
# un chemin absolu, puis les arguments
ExecStart=/usr/local/bin/myapp --verbose
# le relancer quand il échoue (ou always, on-abnormal...), après 2 secondes
Restart=on-failure
RestartSec=2

[Install]
# ce à quoi `systemctl enable` le rattache
WantedBy=multi-user.target
```

enregistrée dans `/etc/systemd/system/myapp.service`, puis `systemctl daemon-reload`, `systemctl enable
--now myapp`, `systemctl status myapp`. `systemd-analyze verify /etc/systemd/system/myapp.service` vérifie
un fichier. La sortie standard et les erreurs du service vont dans le **journal** : `journalctl -u myapp`
(`-f` pour suivre, `-e` la fin, `-b` depuis le démarrage). Lisez-le en root : un utilisateur ordinaire n'y voit
que ses propres messages.

`Restart=on-failure` relance après une sortie avec un code d'erreur ou un signal fatal (`kill -9`), pas
après un `systemctl stop` propre ; `systemctl show -p NRestarts` compte les redémarrages.
`StateDirectory=myapp` fait créer par systemd `/var/lib/myapp` pour le service avant son démarrage.
Certaines options réduisent ce que pourrait faire un service compromis : `NoNewPrivileges=yes` (aucun gain
par setuid), `ProtectSystem=strict` (le système en lecture seule pour lui), `PrivateTmp=yes` (son propre
`/tmp`), `ProtectHome=yes`.
""",
    "Changing a vendor unit: drop-ins": "Modifier une unité de l'éditeur : les drop-ins",
    """

To change a unit installed by a package, add a **drop-in**: a file
`/etc/systemd/system/NAME.service.d/override.conf` holding only the lines that change. The package can
then update its unit without losing your change. `systemctl edit myapp` creates it for you (and
reloads); `systemctl cat myapp` shows the vendor file followed by the drop-ins. Without an editor (in a
script), `systemctl edit --stdin myapp` reads the drop-in on its standard input (`--drop-in=NAME` writes
`NAME.conf` instead of `override.conf`): `printf '[Service]\\nEnvironment=MODE=debug\\n' | systemctl edit
--stdin myapp`.

```
[Service]
# an empty value first: ExecStart is a list, this empties it
ExecStart=
ExecStart=/usr/local/bin/myapp --config /etc/myapp/other.conf
Environment=MODE=debug
```

`systemctl revert myapp` removes the drop-ins and the overriding copies.
""": """

Pour modifier une unité installée par un paquet, ajoutez un **drop-in** : un fichier
`/etc/systemd/system/NOM.service.d/override.conf` qui ne contient que les lignes qui changent. Le paquet
peut alors mettre à jour son unité sans perdre votre modification. `systemctl edit myapp` le crée pour vous
(et recharge) ; `systemctl cat myapp` montre le fichier de l'éditeur suivi des drop-ins. Sans éditeur (dans un
script), `systemctl edit --stdin myapp` lit le drop-in sur son entrée standard (`--drop-in=NOM` écrit
`NOM.conf` au lieu d'`override.conf`) : `printf '[Service]\\nEnvironment=MODE=debug\\n' | systemctl edit
--stdin myapp`.

```
[Service]
# d'abord une valeur vide : ExecStart est une liste, cela la vide
ExecStart=
ExecStart=/usr/local/bin/myapp --config /etc/myapp/other.conf
Environment=MODE=debug
```

`systemctl revert myapp` supprime les drop-ins et les copies qui remplacent l'unité.
""",
    "Troubleshooting a service": "Dépanner un service",
    """

1. `systemctl status NAME`: the state, the result (`exit-code`, `signal`, `timeout`), the exit status,
   and the last log lines;
2. `journalctl -u NAME -e` (or `-b`): the full messages of the service and of systemd about it;
3. the usual causes: a wrong path (status `203/EXEC`), a missing directory or file, wrong permissions
   for the `User=`, a port already in use, a syntax error in the unit (`systemd-analyze verify`), a
   change without `daemon-reload`;
4. run the `ExecStart` command by hand, as the user of the service (`runuser -u USER -- command`), to
   see its errors;
5. after the fix: `daemon-reload`, `restart`, and `systemctl reset-failed` to clear an old failure.
""": """

1. `systemctl status NOM` : l'état, le résultat (`exit-code`, `signal`, `timeout`), le code de sortie, et
   les dernières lignes du journal ;
2. `journalctl -u NOM -e` (ou `-b`) : les messages complets du service et de systemd à son sujet ;
3. les causes habituelles : un mauvais chemin (statut `203/EXEC`), un répertoire ou un fichier manquant, de
   mauvaises permissions pour le `User=`, un port déjà utilisé, une erreur de syntaxe dans l'unité
   (`systemd-analyze verify`), une modification sans `daemon-reload` ;
4. lancez la commande d'`ExecStart` à la main, en tant que l'utilisateur du service
   (`runuser -u USER -- commande`), pour voir ses erreurs ;
5. après la correction : `daemon-reload`, `restart`, et `systemctl reset-failed` pour effacer un ancien
   échec.
""",
    "Shell jobs, unit security, strace (going further)":
        "Tâches du shell, sécurité des unités, strace (pour aller plus loin)",
    """

**The jobs of an interactive shell.** `cmd &` runs a command in the background, `jobs` lists them,
`fg %1` / `bg %1` bring one to the foreground / resume it in the background, `Ctrl-Z` stops the
foreground one. When its terminal hangs up (an ssh connection that drops, for example), the shell sends
`HUP` to its jobs and they end, unless they were started with `nohup cmd &` or `setsid cmd`, or
detached with `disown %1`; a plain `exit` leaves them running (the bash option `huponexit` is off).

**Rating a unit.** `systemd-analyze security NAME` lists the protections a service uses and gives it
an exposure score, from 0 (the safest) to 10.

**Tracing a program.** `strace` shows the system calls of a process.
`strace -f -e trace=%file -o /tmp/trace.txt runuser -u USER -- /usr/local/bin/myapp` writes every file
the program and its children (`-f`) look for into `/tmp/trace.txt`, and `grep ENOENT /tmp/trace.txt`
shows those that do not exist; `strace -p PID` follows a running process.
""": """

**Les tâches d'un shell interactif.** `cmd &` lance une commande en arrière-plan, `jobs` les liste,
`fg %1` / `bg %1` en ramènent une au premier plan / la relancent en arrière-plan, `Ctrl-Z` arrête celle du
premier plan. Quand son terminal raccroche (une connexion ssh qui tombe, par exemple), le shell envoie `HUP`
à ses tâches et elles se terminent, sauf si elles ont été lancées avec `nohup cmd &` ou `setsid cmd`, ou
détachées avec `disown %1` ; un simple `exit` les laisse tourner (l'option `huponexit` de bash est
désactivée).

**Noter une unité.** `systemd-analyze security NOM` liste les protections qu'utilise un service et lui
donne un score d'exposition, de 0 (le plus sûr) à 10.

**Tracer un programme.** `strace` montre les appels système d'un processus.
`strace -f -e trace=%file -o /tmp/trace.txt runuser -u USER -- /usr/local/bin/myapp` écrit dans
`/tmp/trace.txt` chaque fichier que le programme et ses enfants (`-f`) cherchent, et
`grep ENOENT /tmp/trace.txt` montre ceux qui n'existent pas ; `strace -p PID` suit un processus en cours.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| who listens on a port | `ss -ltnp`, `lsof -i :PORT` |
| a process tree | `pstree -p`, `ps -ef --forest` |
| the environment of a process | `tr '\\0' '\\n' < /proc/PID/environ` |
| stop a process | `kill PID`, then `kill -9 PID` |
| reload a daemon | `kill -HUP PID`, `systemctl reload NAME` |
| change the priority | `renice -n N -p PID` |
| state of a service | `systemctl status NAME`, `systemctl is-enabled NAME` |
| at boot or not | `systemctl enable --now NAME`, `systemctl disable --now NAME`, `systemctl mask NAME` |
| failed units | `systemctl --failed` |
| after editing a unit | `systemctl daemon-reload` |
| change a vendor unit | `systemctl edit NAME` |
| logs of a service | `journalctl -u NAME -e` |
""": """

| but | commande |
|------|---------|
| qui écoute sur un port | `ss -ltnp`, `lsof -i :PORT` |
| un arbre de processus | `pstree -p`, `ps -ef --forest` |
| l'environnement d'un processus | `tr '\\0' '\\n' < /proc/PID/environ` |
| arrêter un processus | `kill PID`, puis `kill -9 PID` |
| recharger un démon | `kill -HUP PID`, `systemctl reload NOM` |
| changer la priorité | `renice -n N -p PID` |
| état d'un service | `systemctl status NOM`, `systemctl is-enabled NOM` |
| au démarrage ou non | `systemctl enable --now NOM`, `systemctl disable --now NOM`, `systemctl mask NOM` |
| unités en échec | `systemctl --failed` |
| après avoir modifié une unité | `systemctl daemon-reload` |
| modifier une unité de l'éditeur | `systemctl edit NOM` |
| journal d'un service | `journalctl -u NOM -e` |
""",
    "Part 1: nothing to do on the machines (form filled).": "Partie 1 : rien à faire sur les machines (formulaire rempli).",
    "Part 2: solution (kill -9, renice, SIGHUP).": "Partie 2 : solution (kill -9, renice, SIGHUP).",
    "Part 3: solution (nginx instead of apache2, telemetry masked; form filled).": "Partie 3 : solution (nginx à la place d'apache2, telemetry masqué ; formulaire rempli).",
    "Part 4: solution (the unit of inventory-api; form filled).": "Partie 4 : solution (l'unité d'inventory-api ; formulaire rempli).",
    "Part 5: solution (the vendor unit edited, the directory created).": "Partie 5 : solution (l'unité de l'éditeur modifiée, le répertoire créé).",
    "Bonus: solution (the fix of part 5 as a drop-in, the unit of part 4 hardened).": "Bonus : solution (la correction de la partie 5 en drop-in, l'unité de la partie 4 durcie).",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (processes, signals, priorities,
systemd, unit files, drop-ins, troubleshooting). Open a terminal on each machine. Every machine runs a real
systemd.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. `admin` may read the state of the services and the list of the processes; acting on the processes of
others or on a service needs root. The hints say when a root shell is needed. Nobody can log in as root
here: its password is locked.

| machine | address | parts | theme |
|---------|---------|-------|-------|
| `proc` | {proc} | 1, 2 | processes and signals |
| `web` | {web} | 3 | managing services |
| `app` | {app} | 4, bonus | writing a service unit |
| `legacy` | {legacy} | 5, bonus | repairing a service |

Each machine has its own theme (parts 1 and 2 share `proc`, each with its own processes): the parts
can be done in any order.

The evaluation reads the processes and the state of the services. On `app`, it also **kills** the
main process of your service with `kill -9` and checks, 5 seconds later, that systemd started it
again: do not be surprised to see a restart in `systemctl status inventory`. If systemd did not, the
evaluation starts the service again after its check. Use the evaluation button to see your progress.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (processus, signaux, priorités, systemd,
fichiers d'unité, drop-ins, dépannage). Ouvrez un terminal sur chaque machine. Chaque machine exécute
un vrai systemd.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. `admin` peut lire l'état des services et la liste des processus ; agir sur
les processus des autres ou sur un service demande les droits de root. Les indices disent quand un shell
root est nécessaire. Personne ne peut se connecter en root ici : son mot de passe est verrouillé.

| machine | adresse | parties | thème |
|---------|---------|-------|-------|
| `proc` | {proc} | 1, 2 | processus et signaux |
| `web` | {web} | 3 | gérer des services |
| `app` | {app} | 4, bonus | écrire une unité de service |
| `legacy` | {legacy} | 5, bonus | réparer un service |

Chaque machine a son thème (les parties 1 et 2 se partagent `proc`, chacune avec ses propres processus) :
les parties peuvent être faites dans n'importe quel ordre.

L'évaluation lit les processus et l'état des services. Sur `app`, elle **tue** aussi le processus principal
de votre service avec `kill -9` et vérifie, 5 secondes plus tard, que systemd l'a relancé : ne soyez pas
surpris de voir un redémarrage dans `systemctl status inventory`. Si systemd ne l'a pas fait, l'évaluation
relance le service après sa vérification. Utilisez le bouton d'évaluation pour voir votre progression.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the forms; `solve_part1` to
`solve_part5` and `solve_bonus` do it one part at a time (`solve_part5` edits the vendor unit, so
`final` uses the drop-in of the bonus instead). The bonus builds on parts 4 and 5 (it hardens the
unit of part 4 and repairs part 5 with a drop-in), so `solve_bonus` fills those two parts too, the form
of part 4 aside. The PID of `confd` at start is kept in `{pidfile}` on `proc`, to check that the
daemon was reloaded and not restarted. `initial` masks `isc-dhcp-server` (a failure of the image) once
systemd has booted, so that `systemctl --failed` on `web` lists only the unit of question 3.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
L'état `final` applique toutes les parties et le bonus et remplit les formulaires ; `solve_part1` à
`solve_part5` et `solve_bonus` le font une partie à la fois (`solve_part5` modifie l'unité de l'éditeur,
c'est pourquoi `final` utilise à la place le drop-in du bonus). Le bonus s'appuie sur les parties 4 et 5 (il
durcit l'unité de la partie 4 et répare la partie 5 par un drop-in) : `solve_bonus` remplit donc aussi ces
deux parties, sauf le formulaire de la partie 4. Le PID de `confd` au démarrage est gardé dans `{pidfile}`
sur `proc`, pour vérifier que le démon a été rechargé et non redémarré. `initial` masque `isc-dhcp-server`
(un échec de l'image) une fois systemd démarré, pour que `systemctl --failed` sur `web` ne liste que l'unité
de la question 3.
""",
    "Part 1 - Observing processes": "Partie 1 - Observer les processus",
    "Observing processes": "Observer les processus",
    """
Section @@ref:processes@@. On `proc`, several programs are running. Find out:

- which program listens on the TCP port **{port}**, and as which user it runs;
- the name of the **parent** process of the process `{child}`;
- the token given on the command line of the process `{cmdline}`;
- the value of the variable `API_KEY` in the **environment** of the process `{env}` (it is not
  written in any file).

Answer below.
""": """
Section @@ref:processes@@. Sur `proc`, plusieurs programmes tournent. Trouvez :

- quel programme écoute sur le port TCP **{port}**, et sous quel utilisateur il s'exécute ;
- le nom du processus **parent** du processus `{child}` ;
- le jeton donné sur la ligne de commande du processus `{cmdline}` ;
- la valeur de la variable `API_KEY` dans l'**environnement** du processus `{env}` (elle n'est écrite dans
  aucun fichier).

Répondez ci-dessous.
""",
    """
**Hint 1.** Each command (the listening sockets, the columns of `ps`, the tree of the processes)
is in the table of section @@ref:processes@@; the environment of a process is in the paragraph about
`/proc/PID/` just below it.
""": """
**Indice 1.** Chaque commande (les sockets en écoute, les colonnes de `ps`, l'arbre des processus)
est dans le tableau de la section @@ref:processes@@ ; l'environnement d'un processus est dans le
paragraphe sur `/proc/PID/`, juste après.
""",
    """
**Hint 2.**

- `ss -ltnp` shows the port without its program, or `/proc/PID/environ` answers `Permission denied`: these
  processes belong to other users, only root may look into them.
- Go from one number to the next: `ss -ltnp` gives a port, a name and a PID, `ps` gives the user of
  that PID.
- `ps aux` does not show the parent. In `ps -ef`, the third column is the PPID: look for the process
  that has this number as its PID. `pstree -p` shows the name of the parent on the left of
  `{child}`.
- These programs are scripts: `ps -ef` shows `/bin/bash /usr/local/bin/NAME`. The name of the
  program is the last part, not `bash`.
- `cat` on `/proc/PID/environ` prints all the variables stuck together: change the NUL bytes into
  new lines.
""": """
**Indice 2.**

- `ss -ltnp` montre le port sans son programme, ou `/proc/PID/environ` répond `Permission denied` : ces processus
  appartiennent à d'autres utilisateurs, seul root peut les examiner.
- Passez d'un numéro au suivant : `ss -ltnp` donne un port, un nom et un PID, `ps` donne
  l'utilisateur de ce PID.
- `ps aux` ne montre pas le parent. Dans `ps -ef`, la troisième colonne est le PPID : cherchez le
  processus dont ce numéro est le PID. `pstree -p` montre le nom du parent à gauche de `{child}`.
- Ces programmes sont des scripts : `ps -ef` affiche `/bin/bash /usr/local/bin/NOM`. Le nom du
  programme est la dernière partie, pas `bash`.
- `cat` sur `/proc/PID/environ` affiche toutes les variables collées : remplacez les octets NUL par
  des retours à la ligne.
""",
    """
**Hint 3.** On `proc`, in a root shell (`sudo -i`), one line per question; the first one shows the name of the
program and its PID:

```
ss -ltnp | grep {port}
ps -o pid,comm -p $(ps -o ppid= -p $(pgrep -x {child}))
pgrep -a {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```

then `ps -o user,pid,comm -p PID`, with the PID that `ss` shows after `pid=`.
""": """
**Indice 3.** Sur `proc`, dans un shell root (`sudo -i`), une ligne par question ; la première montre le nom
du programme et son PID :

```
ss -ltnp | grep {port}
ps -o pid,comm -p $(ps -o ppid= -p $(pgrep -x {child}))
pgrep -a {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```

puis `ps -o user,pid,comm -p PID`, avec le PID que `ss` montre après `pid=`.
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
ss -ltnp | grep {port}
ps -o user= -p $(pgrep -x {listener})
ps -o ppid= -p $(pgrep -x {child}); pstree -p      # or ps -ef --forest
ps -ef | grep {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```
""": """
**Solution.** Sur `proc`, dans un shell root (`sudo -i`) :

```
ss -ltnp | grep {port}
ps -o user= -p $(pgrep -x {listener})
ps -o ppid= -p $(pgrep -x {child}); pstree -p      # ou ps -ef --forest
ps -ef | grep {cmdline}
tr '\\0' '\\n' < /proc/$(pgrep -x {env})/environ
```
""",
    """
- the program listening on port {port} (its name): @@{{program:.+}}@@
- the user that runs it: @@{{user:.+}}@@
- the name of the parent process of `{child}`: @@{{parent:.+}}@@
- the token on the command line of `{cmdline}`: @@{{token:.+}}@@
- the value of `API_KEY` for `{env}`: @@{{apikey:.+}}@@
""": """
- le programme qui écoute sur le port {port} (son nom) : @@{{program:.+}}@@
- l'utilisateur qui l'exécute : @@{{user:.+}}@@
- le nom du processus parent de `{child}` : @@{{parent:.+}}@@
- le jeton sur la ligne de commande de `{cmdline}` : @@{{token:.+}}@@
- la valeur d'`API_KEY` pour `{env}` : @@{{apikey:.+}}@@
""",
    """
**Hint 1.**

- The program: the name between quotes at the end of the line of port {port} in `ss -ltnp`.
- Its user: the first column of `ps -ef` on the line of its PID.
- The parent of `{child}`: the name of the process one level above it in `pstree -p` or
  `ps -ef --forest`.
- The token: the word after `--token` on the command line of `{cmdline}`.
- `API_KEY`: what follows the `=` in the `environ` file of the process.
""": """
**Indice 1.**

- Le programme : le nom entre guillemets à la fin de la ligne du port {port} dans `ss -ltnp`.
- Son utilisateur : la première colonne de `ps -ef` sur la ligne de son PID.
- Le parent de `{child}` : le nom du processus un niveau au-dessus de lui dans `pstree -p` ou
  `ps -ef --forest`.
- Le jeton : le mot qui suit `--token` sur la ligne de commande de `{cmdline}`.
- `API_KEY` : ce qui suit le `=` dans le fichier `environ` du processus.
""",
    """
**Answers.** `{program}`; `{user}`; `{parent}`; `{token}`; `{apikey}`.
""": """
**Réponses.** `{program}` ; `{user}` ; `{parent}` ; `{token}` ; `{apikey}`.
""",
    "the program behind a port": "le programme derrière un port",
    "the user of a process": "l'utilisateur d'un processus",
    "the parent of a process": "le parent d'un processus",
    "a command line": "une ligne de commande",
    "the environment of a process": "l'environnement d'un processus",
    "Part 2 - Signals and priorities": "Partie 2 - Signaux et priorités",
    "Signals and priorities": "Signaux et priorités",
    """
Sections @@ref:signals@@ and @@ref:priority@@. On `proc`:

1. the process `{rogue}` is not wanted: make it end (kill it). It does not react to the usual signal;
2. `{renice}` is a long batch job: give it the nice value **{nice}**, without restarting it; raise it
   straight to that value (a nice value raised too far cannot always be lowered again);
3. `{confd}` reads its configuration `{conf}` at start and when it receives the signal **HUP**. Set
   its level to **{level}**, then make it reread the file **without restarting it** (its PID must
   stay the same). Its status is in `{status}`.
""": """
Sections @@ref:signals@@ et @@ref:priority@@. Sur `proc` :

1. le processus `{rogue}` n'est pas voulu : faites-le se terminer (tuez-le). Il ne réagit pas au signal
   habituel ;
2. `{renice}` est un long traitement par lots : donnez-lui la valeur nice **{nice}**, sans le redémarrer ;
   montez-la directement à cette valeur (une valeur nice montée trop haut ne peut pas toujours être
   redescendue) ;
3. `{confd}` lit sa configuration `{conf}` au démarrage et quand il reçoit le signal **HUP**. Mettez son
   niveau à **{level}**, puis faites-lui relire le fichier **sans le redémarrer** (son PID doit rester le
   même). Son état est dans `{status}`.
""",
    """
**Hint 1.** The signal that no process can ignore and the one that reloads a configuration are in
the table of section @@ref:signals@@; `renice` is in the example of section @@ref:priority@@.
""": """
**Indice 1.** Le signal qu'aucun processus ne peut ignorer et celui qui fait relire une
configuration sont dans le tableau de la section @@ref:signals@@ ; `renice` est dans l'exemple de la
section @@ref:priority@@.
""",
    """
**Hint 2.**

- `pgrep -a {rogue}` gives the PID, and tells afterwards whether the process is still there. `kill`
  prints nothing even when the process ignores the signal. `pidof` alone finds none of these
  programs, which are scripts.
- `ps -o pid,ni,comm -p PID` shows the nice value of `{renice}`. `Permission denied` from `renice`:
  the value you ask for is below the present one.
- For `{confd}`, change the file first, then send the signal. Never forget `-HUP`: a plain `kill`
  ends the daemon, and a new one would have another PID.
- `cat {status}` must show the new level with the PID that `pgrep {confd}` gives.
""": """
**Indice 2.**

- `pgrep -a {rogue}` donne le PID, et dit ensuite si le processus est encore là. `kill` n'affiche
  rien, même quand le processus ignore le signal. `pidof` seul ne trouve aucun de ces programmes,
  qui sont des scripts.
- `ps -o pid,ni,comm -p PID` montre la valeur nice de `{renice}`. `Permission denied` de la part de
  `renice` : la valeur demandée est inférieure à la valeur actuelle.
- Pour `{confd}`, modifiez d'abord le fichier, puis envoyez le signal. N'oubliez jamais `-HUP` : un
  `kill` simple arrête le démon, et un nouveau aurait un autre PID.
- `cat {status}` doit montrer le nouveau niveau avec le PID que donne `pgrep {confd}`.
""",
    """
**Hint 3.** On `proc`, in a root shell (`sudo -i`):

```
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}
kill -HUP $(pgrep -x {confd})
```

A second later, `cat {status}` shows the new level.
""": """
**Indice 3.** Sur `proc`, dans un shell root (`sudo -i`) :

```
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}
kill -HUP $(pgrep -x {confd})
```

Une seconde plus tard, `cat {status}` montre le nouveau niveau.
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
pgrep -a {rogue}; kill $(pgrep -x {rogue})      # ignored
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}      # or an editor
kill -HUP $(pgrep -x {confd})
cat {status}                                     # a moment later: the new level, the same PID
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
pgrep -a {rogue}; kill $(pgrep -x {rogue})      # ignoré
kill -9 $(pgrep -x {rogue})
renice -n {nice} -p $(pgrep -x {renice})
sed -i 's/^level.*/level = {level}/' {conf}      # ou un éditeur
kill -HUP $(pgrep -x {confd})
cat {status}                                     # un instant après : le nouveau niveau, le même PID
```
""",
    "the rogue process is gone": "le processus indésirable a disparu",
    "the batch job runs with nice {n}": "le traitement par lots tourne avec nice {n}",
    "confd reloaded its level without restarting": "confd a rechargé son niveau sans redémarrer",
    "Part 3 - Managing services": "Partie 3 - Gérer des services",
    "Managing services": "Gérer des services",
    """
Section @@ref:systemd@@. On `web`:

1. the site must be served by **nginx**, now and after every boot, and **Apache** (`apache2`) must
   neither run nor start at boot (both want port 80);
2. the service `{telemetry}` sends usage data to a vendor: stop it and make sure it can never be
   started again, not even by hand or by another unit;
3. one unit failed when it was started: which one?
4. which file defines the unit `ssh.service`?

Check with `systemctl status`, `systemctl is-enabled`, `curl -I http://127.0.0.1/`.
""": """
Section @@ref:systemd@@. Sur `web` :

1. le site doit être servi par **nginx**, maintenant et après chaque démarrage, et **Apache** (`apache2`) ne
   doit ni tourner ni démarrer au boot (les deux veulent le port 80) ;
2. le service `{telemetry}` envoie des données d'utilisation à un éditeur : arrêtez-le et faites en sorte
   qu'il ne puisse plus jamais être démarré, même à la main ou par une autre unité ;
3. une unité a échoué à son démarrage : laquelle ?
4. quel fichier définit l'unité `ssh.service` ?

Vérifiez avec `systemctl status`, `systemctl is-enabled`, `curl -I http://127.0.0.1/`.
""",
    """
**Hint 1.** The table of section @@ref:systemd@@ has a command for each point; the paragraph
below it explains the difference between "enabled" and "active", and what `mask` does.
""": """
**Indice 1.** Le tableau de la section @@ref:systemd@@ a une commande pour chaque point ; le
paragraphe qui le suit explique la différence entre « activé au démarrage » (*enabled*) et « actif
», et ce que fait `mask`.
""",
    """
**Hint 2.**

- Stop Apache first. While it holds the port 80, nginx does not start:
  `bind() to 0.0.0.0:80 failed (98: Address already in use)` in `systemctl status nginx`.
- `enable` and `disable` alone only change what happens at boot, `start` and `stop` only what
  happens now. The option `--now` does both at once.
- `mask` alone does not stop a service that is running. Afterwards,
  `systemctl is-enabled {telemetry}` must answer `masked` and `systemctl is-active {telemetry}`
  `inactive`.
- In the answer of `curl -I`, the line `Server:` names the server that replies.
""": """
**Indice 2.**

- Arrêtez Apache d'abord. Tant qu'il occupe le port 80, nginx ne démarre pas :
  `bind() to 0.0.0.0:80 failed (98: Address already in use)` dans `systemctl status nginx`.
- `enable` et `disable` seuls ne changent que le démarrage de la machine, `start` et `stop` que
  l'instant présent. L'option `--now` fait les deux à la fois.
- `mask` seul n'arrête pas un service qui tourne. Ensuite, `systemctl is-enabled {telemetry}` doit
  répondre `masked` et `systemctl is-active {telemetry}` `inactive`.
- Dans la réponse de `curl -I`, la ligne `Server:` nomme le serveur qui répond.
""",
    """
**Hint 3.** On `web`, in a root shell (`sudo -i`):

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh
```
""": """
**Indice 3.** Sur `web`, dans un shell root (`sudo -i`) :

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh          # the line Loaded: (or systemctl cat ssh)
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
systemctl disable --now apache2
systemctl enable --now nginx
systemctl mask --now {telemetry}
systemctl --failed
systemctl status ssh          # la ligne Loaded: (ou systemctl cat ssh)
```
""",
    """
- the unit that failed (its name): @@{failed:.+}@@
- the file of the unit `ssh.service` (absolute path): @@{unitfile:/.+}@@
""": """
- l'unité qui a échoué (son nom) : @@{failed:.+}@@
- le fichier de l'unité `ssh.service` (chemin absolu) : @@{unitfile:/.+}@@
""",
    """
**Hint 1.**

- The failed unit: the column `UNIT` of `systemctl --failed`. If nginx is listed there too, that is
  your own attempt while Apache was still running: the unit asked for failed before you touched
  anything.
- The file of `ssh.service`: the path in the line `Loaded:` of `systemctl status ssh`, or the first
  line of `systemctl cat ssh`.
""": """
**Indice 1.**

- L'unité en échec : la colonne `UNIT` de `systemctl --failed`. Si nginx y figure aussi, c'est votre
  propre essai pendant qu'Apache tournait encore : l'unité demandée était en échec avant que vous ne
  touchiez à quoi que ce soit.
- Le fichier de `ssh.service` : le chemin de la ligne `Loaded:` de `systemctl status ssh`, ou la
  première ligne de `systemctl cat ssh`.
""",
    """
**Answers.** `{failed}`; `{unitfile}` (`/lib/systemd/system/ssh.service` is the same file).
""": """
**Réponses.** `{failed}` ; `{unitfile}` (`/lib/systemd/system/ssh.service` est le même fichier).
""",
    "nginx serves the site and starts at boot": "nginx sert le site et démarre au boot",
    "apache2 neither runs nor starts at boot": "apache2 ne tourne pas et ne démarre pas au boot",
    "the telemetry stopped and masked": "la télémétrie arrêtée et masquée",
    "the failed unit": "l'unité en échec",
    "the file of a unit": "le fichier d'une unité",
    "Part 4 - Writing a service unit": "Partie 4 - Écrire une unité de service",
    "A unit for inventory-api": "Une unité pour inventory-api",
    """
Section @@ref:unit@@. On `app`, the program `{bin}` is an HTTP API; it listens on the port given by its
environment variable `PORT`. Write the unit `inventory.service` (in `/etc/systemd/system/`) so that:

1. it runs `{bin}` as the user **`{user}`** (already created), never as root;
2. the API listens on the port **{port}**;
3. systemd starts it again, within a few seconds, whenever it dies abnormally (try `kill -9` on its
   main process: the evaluation checks 5 seconds after its own);
4. it starts at boot, and runs now.

Then check `curl http://127.0.0.1:{port}/` and read its log: at start, the program prints its build
number.
""": """
Section @@ref:unit@@. Sur `app`, le programme `{bin}` est une API HTTP ; il écoute sur le port donné par sa
variable d'environnement `PORT`. Écrivez l'unité `inventory.service` (dans `/etc/systemd/system/`) pour
que :

1. elle exécute `{bin}` en tant que l'utilisateur **`{user}`** (déjà créé), jamais en root ;
2. l'API écoute sur le port **{port}** ;
3. systemd la relance, en quelques secondes, chaque fois qu'elle meurt anormalement (essayez `kill -9` sur
   son processus principal : l'évaluation vérifie 5 secondes après le sien) ;
4. elle démarre au boot, et tourne maintenant.

Vérifiez ensuite `curl http://127.0.0.1:{port}/` et lisez son journal : au démarrage, le programme affiche
son numéro de build.
""",
    """
**Hint 1.** Section @@ref:unit@@ has a complete unit file, with a comment on each line, and the
commands to run after you have written yours. The usual causes of a failure are in section
@@ref:debug@@.
""": """
**Indice 1.** La section @@ref:unit@@ a un fichier d'unité complet, avec un commentaire sur chaque
ligne, et les commandes à lancer après avoir écrit le vôtre. Les causes habituelles d'un échec sont
dans la section @@ref:debug@@.
""",
    """
**Hint 2.**

- `systemctl status inventory` names the mistake: `status=217/USER` (the user does not exist),
  `status=203/EXEC` (wrong path in `ExecStart`).
- `curl` is refused although the service runs: the program did not get `PORT` and listens on its
  default port, which `ss -ltnp` shows.
- `systemctl is-enabled inventory` answers `static`: the section `[Install]` is missing, and the
  service will not start at boot.
- After each change of the file, `systemctl daemon-reload`, then `systemctl restart inventory`.
  `enable --now` does not restart a service that is already running.
- Test the point 3 with `kill -9 $(systemctl show -p MainPID --value inventory)`: a few seconds
  later the service must be `active (running)` with another PID, not `failed (Result: signal)`.
""": """
**Indice 2.**

- `systemctl status inventory` nomme l'erreur : `status=217/USER` (l'utilisateur n'existe pas),
  `status=203/EXEC` (mauvais chemin dans `ExecStart`).
- `curl` est refusé alors que le service tourne : le programme n'a pas reçu `PORT` et écoute sur son
  port par défaut, que `ss -ltnp` montre.
- `systemctl is-enabled inventory` répond `static` : la section `[Install]` manque, et le service ne
  démarrera pas avec la machine.
- Après chaque modification du fichier, `systemctl daemon-reload`, puis
  `systemctl restart inventory`. `enable --now` ne redémarre pas un service qui tourne déjà.
- Testez le point 3 avec `kill -9 $(systemctl show -p MainPID --value inventory)` : quelques
  secondes plus tard, le service doit être `active (running)` avec un autre PID, et non
  `failed (Result: signal)`.
""",
    """
**Hint 3.** On `app`, in a root shell (`sudo -i`), in `{unit}`:

```
{content}```

then:

```
systemctl daemon-reload
systemctl enable inventory
systemctl restart inventory
```
""": """
**Indice 3.** Sur `app`, dans un shell root (`sudo -i`), dans `{unit}` :

```
{content}```

puis :

```
systemctl daemon-reload
systemctl enable inventory
systemctl restart inventory
```
""",
    """
**Solution.** In a root shell (`sudo -i`), `{unit}`:

```
{content}```

then `systemctl daemon-reload`, `systemctl enable --now inventory`, `journalctl -u inventory`.
""": """
**Solution.** Dans un shell root (`sudo -i`), `{unit}` :

```
{content}```

puis `systemctl daemon-reload`, `systemctl enable --now inventory`, `journalctl -u inventory`.
""",
    """
The build number printed by the program at start: @@{build:.+}@@
""": """
Le numéro de build affiché par le programme au démarrage : @@{build:.+}@@
""",
    """
**Hint 1.** What a service prints goes to the journal: in `journalctl -u inventory`, it is the
last word of the line that says that the program is starting.
""": """
**Indice 1.** Ce qu'affiche un service va dans le journal : dans `journalctl -u inventory`, c'est
le dernier mot de la ligne qui annonce le démarrage du programme.
""",
    """
**Answer.** `{build}`.
""": """
**Réponse.** `{build}`.
""",
    "the service runs and starts at boot": "le service tourne et démarre au boot",
    "it runs as {user}": "il s'exécute en tant que {user}",
    "the API answers on port {port}": "l'API répond sur le port {port}",
    "started again after a kill -9": "relancé après un kill -9",
    "the log of the service": "le journal du service",
    "Part 5 - Repairing a service": "Partie 5 - Réparer un service",
    "A service that fails": "Un service qui échoue",
    """
Sections @@ref:dropin@@ and @@ref:debug@@. On `legacy`, the package of the report generator installed
`report.service` (`{vendor}`), but the service fails. Find why with `systemctl status` and
`journalctl`, and repair it: `report.service` must run, start at boot, and its program `{bin}` must
write its heartbeat into `{heartbeat}`.
""": """
Sections @@ref:dropin@@ et @@ref:debug@@. Sur `legacy`, le paquet du générateur de rapports a installé
`report.service` (`{vendor}`), mais le service échoue. Trouvez pourquoi avec `systemctl status` et
`journalctl`, et réparez-le : `report.service` doit tourner, démarrer au boot, et son programme `{bin}` doit
écrire son battement de cœur (heartbeat) dans `{heartbeat}`.
""",
    """
**Hint 1.** The steps of the diagnosis and the usual causes are in section @@ref:debug@@; how to
change a unit installed by a package is in section @@ref:dropin@@, with an example that replaces
`ExecStart`; the directive that creates a directory in `/var/lib` for a service is at the end of
section @@ref:unit@@.
""": """
**Indice 1.** Les étapes du diagnostic et les causes habituelles sont dans la section
@@ref:debug@@ ; la façon de modifier une unité installée par un paquet est dans la section
@@ref:dropin@@, avec un exemple qui remplace `ExecStart` ; la directive qui crée un répertoire dans
`/var/lib` pour un service est à la fin de la section @@ref:unit@@.
""",
    """
**Hint 2.**

- `status=203/EXEC` means that systemd could not run the program: `journalctl -u report` names the
  path it looked for. Compare it with `ls /usr/local/bin`.
- There are **two** faults, and the second one shows only when the first is repaired. Look at the
  status again: with another number, the program ran, and its own message in the journal says what
  it lacks.
- `Loaded: bad-setting` after your change: the drop-in has no empty `ExecStart=` before the new one,
  so the unit has two.
- The service tries again every 10 seconds only: `systemctl restart report` saves you the wait.
  Repaired, it stays `active (running)`, and the number in `{heartbeat}` grows every 5 seconds.
""": """
**Indice 2.**

- `status=203/EXEC` veut dire que systemd n'a pas pu lancer le programme : `journalctl -u report`
  donne le chemin qu'il a cherché. Comparez-le à `ls /usr/local/bin`.
- Il y a **deux** pannes, et la seconde ne se voit qu'une fois la première réparée. Regardez de
  nouveau l'état : avec un autre numéro, le programme a tourné, et son propre message dans le
  journal dit ce qui lui manque.
- `Loaded: bad-setting` après votre modification : le drop-in n'a pas de `ExecStart=` vide avant le
  nouveau, et l'unité en a donc deux.
- Le service ne réessaie que toutes les 10 secondes : `systemctl restart report` évite d'attendre.
  Réparé, il reste `active (running)`, et le nombre de `{heartbeat}` augmente toutes les 5 secondes.
""",
    """
**Hint 3.** On `legacy`, in a root shell (`sudo -i`), `systemctl edit report`: write in the empty lines where
the cursor is, above the comment `### Edits below this comment will be discarded`:

```
{dropin}```

then `systemctl restart report`.
""": """
**Indice 3.** Sur `legacy`, dans un shell root (`sudo -i`), `systemctl edit report` : écrivez dans les lignes
vides où se trouve le curseur, au-dessus du commentaire `### Edits below this comment will be discarded` :

```
{dropin}```

puis `systemctl restart report`.
""",
    """
**Solution.** Two faults: `ExecStart` names `{wrong}` (status `203/EXEC`), and once that is fixed the
program stops because `/var/lib/report` does not exist. The clean fix is a drop-in
(`systemctl edit report`, in a root shell), which also gives the bonus:

```
{dropin}```

then `systemctl daemon-reload` (done by `systemctl edit`) and `systemctl restart report`. Editing the
vendor unit and running `mkdir /var/lib/report` repairs it too (part 5 only).
""": """
**Solution.** Deux pannes : `ExecStart` nomme `{wrong}` (statut `203/EXEC`), et une fois cela corrigé le
programme s'arrête parce que `/var/lib/report` n'existe pas. La correction propre est un drop-in
(`systemctl edit report`, dans un shell root), qui donne aussi le bonus :

```
{dropin}```

puis `systemctl daemon-reload` (fait par `systemctl edit`) et `systemctl restart report`. Modifier l'unité
de l'éditeur et lancer `mkdir /var/lib/report` le répare aussi (partie 5 seulement).
""",
    "report.service runs and starts at boot": "report.service tourne et démarre au boot",
    "the heartbeat is fresh": "le heartbeat est récent",
    "the real program runs": "le vrai programme tourne",
    "Bonus": "Bonus",
    "Bonus: a drop-in, a hardened unit": "Bonus : un drop-in, une unité durcie",
    """
1. On `legacy`, the package may be updated: repair `report.service` **without changing**
   `{vendor}` (which must be exactly as installed).
2. On `app`, harden `inventory.service`: the service must not gain privileges (`NoNewPrivileges`),
   must see the whole system read-only (`ProtectSystem=strict`) and must have its own `/tmp`; it must
   still work.
""": """
1. Sur `legacy`, le paquet peut être mis à jour : réparez `report.service` **sans modifier** `{vendor}` (qui
   doit être exactement tel qu'installé).
2. Sur `app`, durcissez `inventory.service` : le service ne doit pas gagner de privilèges
   (`NoNewPrivileges`), doit voir tout le système en lecture seule (`ProtectSystem=strict`) et doit avoir
   son propre `/tmp` ; il doit toujours fonctionner.
""",
    """
**Hint 1.** The drop-in is in section @@ref:dropin@@; the options that protect a service are in
the last paragraph of section @@ref:unit@@, with the one that gives it its own `/tmp`.
""": """
**Indice 1.** Le drop-in est dans la section @@ref:dropin@@ ; les options qui protègent un service
sont dans le dernier paragraphe de la section @@ref:unit@@, avec celle qui lui donne son propre
`/tmp`.
""",
    """
**Hint 2.**

- `systemctl cat report` shows the file of the package, then your drop-in. If you changed `{vendor}`
  in part 5, put its line `ExecStart={wrong}` back: only the drop-in must differ.
- The three options go into the section `[Service]` of the unit: under `[Install]` they are ignored.
- They take effect only after `systemctl daemon-reload` **and** `systemctl restart inventory`. Then
  check them with `systemctl show inventory -p NoNewPrivileges -p ProtectSystem -p PrivateTmp`, and
  that `curl` still gets an answer.
""": """
**Indice 2.**

- `systemctl cat report` montre le fichier du paquet, puis votre drop-in. Si vous avez modifié
  `{vendor}` dans la partie 5, remettez sa ligne `ExecStart={wrong}` : seul le drop-in doit
  différer.
- Les trois options vont dans la section `[Service]` de l'unité : sous `[Install]`, elles sont
  ignorées.
- Elles n'agissent qu'après `systemctl daemon-reload` **et** `systemctl restart inventory`.
  Vérifiez-les ensuite avec
  `systemctl show inventory -p NoNewPrivileges -p ProtectSystem -p PrivateTmp`, et que `curl`
  obtient toujours une réponse.
""",
    """
**Hint 3.** On `legacy`, in a root shell (`sudo -i`), the whole repair is in the drop-in (`systemctl edit report`):

```
{dropin}```

then `systemctl restart report`. On `app`, in a root shell too, in the section `[Service]` of `{unit}`:

```
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
```

then `systemctl daemon-reload` and `systemctl restart inventory`.
""": """
**Indice 3.** Sur `legacy`, dans un shell root (`sudo -i`), toute la réparation est dans le drop-in
(`systemctl edit report`) :

```
{dropin}```

puis `systemctl restart report`. Sur `app`, dans un shell root aussi, dans la section `[Service]` de `{unit}` :

```
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
```

puis `systemctl daemon-reload` et `systemctl restart inventory`.
""",
    """
**Solution.** In root shells: the drop-in shown in the solution of part 5; a student who edited the vendor unit
puts its original lines back (with a real package: `apt install --reinstall`); `systemctl edit --full report` (a whole copy in
`/etc/systemd/system`) is accepted too. For `app`, add to
`[Service]`: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, then `daemon-reload` and
`restart`.
""": """
**Solution.** Dans des shells root : le drop-in montré dans la solution de la partie 5 ; un étudiant qui a
modifié l'unité de l'éditeur remet ses lignes d'origine (avec un vrai paquet : `apt install --reinstall`) ;
`systemctl edit --full report` (une copie entière dans `/etc/systemd/system`) est accepté aussi. Pour
`app`, ajoutez à `[Service]` : `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, puis
`daemon-reload` et `restart`.
""",
    "the repair outside the vendor unit": "la réparation hors de l'unité de l'éditeur",
    "the API runs hardened": "l'API tourne durcie",
}}
