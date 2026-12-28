"""Linux administration 2: users, groups, passwords, sudo, permissions, special bits, umask and ACLs.

Three machines on ``lan``, on the Debian 13 base image (no systemd); each part works on accounts and
files that the other parts do not touch, the accounts a part needs being created at start:

- ``accounts``: creating groups, users and a system account (part 1); passwords and account
  policies on other accounts: a password, a change forced at the next login, an expiry date, a
  maximum age, a password hashed with SHA-512, a locked account, an account deleted with its home
  (part 2).  Password logins are tested for real (``lib/login_probe.py``: ``su - user`` run as an
  unprivileged user in a pseudo-terminal).
- ``gateway``: sudo rights: a group allowed one command (``systemctl restart`` of a service drawn
  per instance), a full administrator, a NOPASSWD rule (a backup program drawn per instance)
  (part 3), a sudoedit-only rule (bonus).  Graded with ``sudo -l -U``, ``sudo -n`` run as the user
  and ``visudo -c``.
- ``fileserver``: owners and modes, tested by reading and writing as the users, and a directory the
  others may enter but not list (part 4); a setgid shared directory, a sticky drop directory, a
  user's umask (drawn per instance), a planted setuid binary (part 5); ACLs (part 6) and a default
  ACL (bonus).

Points: part 1 = 11, part 2 = 11, part 3 = 9, part 4 = 12, part 5 = 10, part 6 = 6 (59), bonus 4 (the
default ACL builds on the ACL of part 6, so ``solve_bonus`` applies part 6 too).

The state ``final`` (and one ``solve_<part>`` state per part) applies the reference solution;
every question ends with its solution, shown to the instructor only.
"""

import random
from dataclasses import dataclass, field
from datetime import date, timedelta
from ipaddress import IPv4Network
from typing import Dict, List

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from openldap import install_login_probe, login_probe_cmd, parse_login_probe
from sysadmin import (
    LOGIN_SHELL,
    access_cmd,
    getent_cmd,
    groups_cmd,
    install_tree,
    marked_cmd,
    parse_access,
    parse_getfacl,
    parse_group,
    parse_groups,
    parse_marked,
    parse_passwd,
    parse_shadow,
    parse_sudo_list,
    same,
    snapshot,
    sudo_list_cmd,
    tree_entry,
    tree_snapshot,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Linux accounts: users, groups, sudo and permissions",
           fr="Les comptes Linux : utilisateurs, groupes, sudo et permissions")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("accounts", "gateway", "fileserver")
NAMES = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "nina",
         "oscar", "peggy", "quentin", "rupert", "sybil", "trent", "ursula", "victor", "walter", "xena", "yves", "zoe")
SURNAMES = ("Martin", "Bernard", "Dubois", "Moreau", "Laurent", "Garcia", "Muller", "Schmidt", "Rossi", "Novak")
GROUPS = ("devs", "research", "design", "sales", "legal", "support", "qa", "analytics")
SERVICES = ("reportd", "metricsd", "syncd", "indexer", "mailbot", "jobrunner")
SUID_NAMES = ("netcheck", "sysinfo", "diskstat", "update-helper", "quickfix")
WORDS = ("Maple", "Cedar", "Falcon", "Harbor", "Juniper", "Lantern", "Meadow", "Quartz", "Raven", "Summit")
# part 2: fixed account names (the role is the name)
NEWHIRE, CONTRACTOR, LEAVER, OLDUSER = "newhire", "contractor", "leaver", "olduser"
ORPHAN_DIR = "/srv/projects"
# part 3
WEBOPS, OPSLEAD, ARCHIVER, DOCWRITER = "webops", "opslead", "archiver", "docwriter"
# the service the group webops may restart: services with a unit in base13 (apache2 is the course's example)
WEBOPS_SERVICES = ("nginx", "ssh", "cron", "exim4", "dnsmasq", "unbound")
# the program of the backup script: each answers --version (tar is the course's example)
ARCHIVER_PROGRAMS = ("/usr/bin/rsync", "/usr/bin/zstd", "/usr/bin/xz", "/usr/bin/cpio")
MOTD = "/etc/motd"
# parts 4 to 6
FINANCE, WEBDEV, AUDITOR = "finance", "webdev", "auditor"
REPORTS = "/srv/reports"
DEPLOY = "/srv/scripts/deploy.sh"
KEY = "/srv/keys/server.key"
HANDOUTS = "/srv/handouts"          # part 4: the others may enter it, not list it
HANDOUT = f"{HANDOUTS}/notice.txt"
# part 5: the umask of the outsider (022, the default, and 077 are the course's examples)
UMASKS = ("007", "027", "037")
PUBLIC = "/srv/public"
SHARED = "/srv/shared/web"
DROPBOX = "/srv/dropbox"
LEDGER = "/srv/ledger"
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _password(rnd: random.Random) -> str:
    return f"{rnd.choice(WORDS)}-{rnd.randint(1000, 9999)}{rnd.choice('!#%+')}"


def _days(day: str) -> int:
    return (date.fromisoformat(day) - date(1970, 1, 1)).days


def _rwx(mode: int) -> str:
    """``0o640`` → ``rw-r-----``."""
    return "".join(c if mode & (1 << (8 - i)) else "-" for i, c in enumerate("rwxrwxrwx"))


def webops_command(d) -> str:
    return f"/usr/bin/systemctl restart {d.webops_service}"


def contractor_password(d) -> str:
    """The new password of contractor in the solution and the solve state (part 2): any password does."""
    return _password(_rnd(d, "contractor"))


def umask_modes(d):
    """The modes of the files and of the directories that the umask of part 5 gives (rwx strings)."""
    mask = int(d.umask, 8)
    return _rwx(0o666 & ~mask), _rwx(0o777 & ~mask)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    # part 1
    p1_users: List[str] = field(default_factory=list)
    p1_uids: List[int] = field(default_factory=list)
    p1_groups: List[str] = field(default_factory=list)
    p1_gids: List[int] = field(default_factory=list)
    fullname: str = ""
    u2_shell: str = ""
    service: str = ""
    # part 2
    pw_user: str = ""
    pw_password: str = ""
    max_days: int = 0
    expire_date: str = ""
    leaver_password: str = ""
    orphan_file: str = ""
    # part 3
    webops_members: List[str] = field(default_factory=list)
    # parts 4 to 6
    owner: str = ""        # in finance
    member: str = ""       # in finance and webdev
    outsider: str = ""     # in webdev only
    suid_binary: str = ""
    report_names: List[str] = field(default_factory=list)
    # drawn since 2026-12-19; the defaults are the fixed values of before, for the projects already running
    webops_service: str = "nginx"
    archiver_program: str = "/usr/bin/rsync"
    umask: str = "027"

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        names = rnd.sample(NAMES, 8)
        d.p1_users = names[:2]
        d.p1_uids = sorted(rnd.sample(range(2001, 2999), 2))
        d.p1_groups = rnd.sample(GROUPS, 2)
        d.p1_gids = sorted(rnd.sample(range(3001, 3999), 2))
        d.fullname = f"{d.p1_users[0].title()} {rnd.choice(SURNAMES)}"
        d.u2_shell = rnd.choice(("/bin/bash", "/bin/sh"))
        d.service = rnd.choice(SERVICES)
        d.pw_user = names[2]
        d.pw_password = _password(rnd)
        d.max_days = rnd.choice((30, 45, 60, 90, 120, 180))
        d.expire_date = (date.today() + timedelta(days=rnd.randint(30, 200))).isoformat()
        d.leaver_password = _password(rnd)
        d.orphan_file = f"{ORPHAN_DIR}/{rnd.choice(('alpha', 'beta', 'gamma'))}/{rnd.choice(WORDS).lower()}-notes.txt"
        d.webops_members = names[3:5]
        d.owner, d.member, d.outsider = names[5:8]
        d.suid_binary = f"/usr/local/bin/{rnd.choice(SUID_NAMES)}"
        d.report_names = [f"{w.lower()}-q{rnd.randint(1, 4)}.txt" for w in rnd.sample(WORDS, 4)]
        d.webops_service = rnd.choice(WEBOPS_SERVICES)
        d.archiver_program = rnd.choice(ARCHIVER_PROGRAMS)
        d.umask = rnd.choice(UMASKS)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.accounts, d.ips.gateway, d.ips.fileserver = random_ipv4s(d.nets.lan, 3)
        return d


def accounts_entries(d) -> list:
    rnd = _rnd(d, "projects")
    entries = []
    for project in ("alpha", "beta", "gamma"):
        for i in range(4):
            entries.append(tree_entry(f"{ORPHAN_DIR}/{project}/doc-{i}.txt", content=f"{project} {i}\n",
                                      age_days=rnd.randint(10, 300)))
    entries.append(tree_entry(d.orphan_file, content="left by a former employee\n", owner="#4321", group="#4321",
                              age_days=400))
    entries.append(tree_entry(f"/home/{OLDUSER}/archive/old-mail.txt", content="old mail\n", owner=OLDUSER))
    return entries


def fileserver_entries(d) -> list:
    rnd = _rnd(d, "fileserver")
    entries = [tree_entry(REPORTS, "dir", mode=0o755)]
    for name in d.report_names:
        entries.append(tree_entry(f"{REPORTS}/{name}", content=f"quarterly figures {rnd.randint(1000, 99999)}\n",
                                  mode=0o644))
    entries.append(tree_entry(DEPLOY, content="#!/bin/sh\necho deploying the site\n", mode=0o644))
    entries.append(tree_entry(KEY, content="-----BEGIN PRIVATE KEY-----\nnot a real key\n-----END PRIVATE KEY-----\n",
                              mode=0o644))
    for sub in ("css", "img", "docs", "docs/old"):
        entries.append(tree_entry(f"{PUBLIC}/{sub}", "dir", mode=rnd.choice((0o700, 0o777, 0o750, 0o711))))
    for path in ("index.html", "css/site.css", "img/logo.png", "docs/guide.html", "docs/old/v1.html"):
        entries.append(tree_entry(f"{PUBLIC}/{path}", content=f"{path}\n", mode=rnd.choice((0o600, 0o777, 0o640,
                                                                                            0o700))))
    entries.append(tree_entry(PUBLIC, "dir", mode=0o700))
    entries.append(tree_entry(SHARED, "dir", mode=0o755))
    entries.append(tree_entry(DROPBOX, "dir", mode=0o755))
    entries.append(tree_entry(LEDGER, "dir", mode=0o750, owner=d.owner, group=FINANCE))
    for name in ("2024", "2025"):
        entries.append(tree_entry(f"{LEDGER}/{name}", "dir", mode=0o750, owner=d.owner, group=FINANCE))
        entries.append(tree_entry(f"{LEDGER}/{name}/ledger.csv", content=f"year,{name}\n", mode=0o640, owner=d.owner,
                                  group=FINANCE))
    entries.append(tree_entry(f"{LEDGER}/README", content="ledgers of the company\n", mode=0o640, owner=d.owner,
                              group=FINANCE))
    # part 4: everybody lists it at start
    entries.append(tree_entry(HANDOUTS, "dir", mode=0o755))
    entries.append(tree_entry(HANDOUT, content="handed out by name\n", mode=0o644))
    return entries


def ledger_files(d) -> List[str]:
    return [f"{LEDGER}/2024/ledger.csv", f"{LEDGER}/2025/ledger.csv", f"{LEDGER}/README"]


def ledger_dirs() -> List[str]:
    return [LEDGER, f"{LEDGER}/2024", f"{LEDGER}/2025"]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "accounts": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "gateway": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "fileserver": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"accounts": 0, "gateway": 0, "fileserver": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Accounts and groups"), tag="accounts")
            + tr("""

Every process runs on behalf of a **user** (a number, the **UID**) and of **groups** (numbers, the
**GIDs**); the files belong to a user and to a group. The names are only a translation, kept in three
text files:

| file | one line per | fields (separated by `:`) |
|------|--------------|---------------------------|
| `/etc/passwd` | account | login, `x`, UID, GID of the primary group, comment (GECOS: the full name), home directory, login shell |
| `/etc/group` | group | name, `x`, GID, the members for whom it is a **supplementary** group |
| `/etc/shadow` | account (root and the group `shadow`: mode 640) | login, password hash, last change, min, max, warn, inactive, expiry (dates in days since 1970-01-01) |

```
omar:x:4001:4001:Omar Haddad:/home/omar:/bin/bash
ops:x:5001:omar,lina
omar:$y$j9T$...$...:20420:0:99999:7:::
```

- UID **0** is root, whatever its name. UIDs below 1000 are **system accounts** (daemons, no human
  behind them); the users start at 1000.
- Each user has a **primary group** (in `/etc/passwd`: the group of the files it creates) and
  **supplementary groups** (in `/etc/group`). On Debian each user gets its own primary group of the
  same name (*user private group*).
- `id omar` shows the UID, the primary group and every group; `getent passwd omar` and
  `getent group ops` read the databases (also when the accounts come from LDAP); `groups omar`.
- The login shell `/usr/sbin/nologin` refuses any interactive login: it is the shell of the system
  accounts.
""")
            + info_subtitle(tr("Creating and changing accounts"), tag="manage")
            + tr("""

| command | what it does |
|---------|--------------|
| `groupadd -g 5001 ops` | creates a group with a chosen GID |
| `useradd -m -u 4001 -c "Omar Haddad" -s /bin/bash -G ops omar` | creates a user: `-m` creates the home from `/etc/skel` (**not by default** with `useradd`), `-u` the UID, `-g` the primary group, `-G` the supplementary groups, `-s` the shell, `-c` the comment, `-d` the home |
| `adduser omar` | Debian's interactive front end: home, password and full name asked |
| `useradd --system -s /usr/sbin/nologin -d /var/lib/app -m app` | a system account (UID below 1000, no password) |
| `usermod -aG ops omar` | **adds** a supplementary group (`-G` without `-a` **replaces** the list!) |
| `usermod -s /bin/sh omar`, `usermod -c ... omar` | changes the shell, the comment... |
| `gpasswd -a omar ops`, `gpasswd -d omar ops` | adds / removes a member of a group |
| `userdel -r lina` | deletes an account **with** its home and mail spool (without `-r` the home stays) |
| `groupdel ops` | deletes a group |

`/etc/login.defs` holds the defaults (UID ranges, hash method, home creation...). A change of groups
applies to the **next** session of the user: the processes already running keep their groups.
""")
            + info_subtitle(tr("Passwords and account policies"), tag="passwords")
            + tr("""

`/etc/shadow` stores a **hash** of the password, never the password: `$y$` is yescrypt (the default of
Debian 13), `$6$` SHA-512, `$5$` SHA-256, `$1$` MD5 (obsolete). A hash starting with `!` is **locked**;
`*` or `!` alone: no password can ever match.

| command | what it does |
|---------|--------------|
| `passwd omar` | sets the password (asked twice) |
| `echo 'omar:S3cret!' | chpasswd` | sets it without question (scripts) |
| `echo 'omar:S3cret!' | chpasswd -c SHA512` | the same, hashed with SHA-512 (`-c`: the method, `SHA512`, `YESCRYPT`...) |
| `passwd -l omar` or `usermod -L omar` | **locks**: a `!` before the hash, password logins refused (the account and its files stay; an ssh key still works) |
| `passwd -u omar` / `usermod -U omar` | unlocks |
| `chage -l omar` | shows the policy of the account |
| `chage -d 0 omar` (or `passwd -e omar`) | forces a change of password at the next login |
| `chage -M 75 omar` | the password expires 75 days after each change (maximum age) |
| `chage -E 2031-06-30 omar` | the **account** expires that day (`-E -1`: never) |
| `usermod -e 1 omar` | the account expired since 1970: refused at once |

Locking concerns the password, expiry the whole account. To check a password, log in as the user:
`su - omar` from an ordinary user (root is never asked a password).
""")
            + info_subtitle(tr("sudo"), tag="sudo")
            + tr("""

`sudo command` runs a command as another user (root by default) if the rules allow it; the user types
**their own** password (remembered a few minutes). Every use is logged (`/var/log/auth.log` or the
journal; not in these machines, where no logging daemon runs). The rules are in `/etc/sudoers` and in the files of `/etc/sudoers.d/` (names without dot
nor `~`, mode **0440**). Edit them with **`visudo`** (`visudo -f /etc/sudoers.d/web`): it checks the
syntax before saving, and a broken file locks everybody out of sudo. A file that `visudo -f` creates
gets the mode 0640 (sudo 1.9.16): set the mode yourself, `chmod 440 /etc/sudoers.d/web`. `visudo -c`
checks every file, its syntax and its mode ("bad permissions, should be mode 0440").

```
# who     where = (as whom)        commands
omar      ALL   = (ALL:ALL)        ALL                                 # everything, as anybody
%ops      ALL   = (root)           /usr/bin/systemctl restart apache2  # a group (%), one command
nightly   ALL   = (root) NOPASSWD: /usr/bin/tar                       # without password (scripts)
webmaster ALL   = (root)           sudoedit /etc/issue                 # edit one file, nothing else
```

- Commands are written with their **absolute path**; arguments written after a command must be given
  exactly; a command without arguments allows every argument.
- A command typed without its path is looked up in sudo's own `secure_path` (`/usr/local/sbin` and
  `/usr/local/bin` first). In these machines `systemctl` is a stand-in in `/usr/local/bin`:
  `sudo systemctl ...` runs `/usr/local/bin/systemctl`, which a rule for `/usr/bin/systemctl` does not
  allow. Test a rule with the absolute path: `sudo -l -U lina /usr/bin/systemctl restart apache2`.
- Debian gives every right to the members of the group `sudo` (`%sudo ALL=(ALL:ALL) ALL` in
  `/etc/sudoers`): `usermod -aG sudo omar` makes an administrator.
- `sudoedit file` lets the user edit a copy of the file with their own editor, as themselves; sudo
  writes it back: safer than allowing an editor as root (an editor can start a shell).
- `sudo -l` lists your rights; as root, `sudo -l -U omar` lists those of omar, and
  `sudo -l -U omar /usr/bin/id` tells whether that command is allowed.
- `su - omar` opens a session as omar (the password of omar, or nothing for root); `sudo -i` opens a root
  session with your own password.
""")
            + info_subtitle(tr("Ownership and permissions"), tag="perms")
            + tr("""

Each file has an **owner**, a **group** and three sets of rights: for the owner (`u`), the group
(`g`) and the others (`o`). `ls -l` shows them:

```
-rwxr-xr--  1 omar ops  1234 Nov 12 10:00 build.sh
- rwx r-x r--        (type, then owner, group, others)
```

| right | on a file | on a directory |
|-------|-----------|----------------|
| `r` (4) | read the content | list the names (`ls`) |
| `w` (2) | change the content | create, rename, **delete** entries (with `x`) |
| `x` (1) | execute | **enter** it and reach what is inside (`cd`, open a file by its path) |

The system checks only **one** set: the owner's if you are the owner, else the group's if you are in
the group, else the others'. To read `/srv/a/b/file` you need `x` on every directory of the path and
`r` on the file.

| command | effect |
|---------|--------|
| `chmod 754 file` | octal: one digit per set, the sum of r=4, w=2, x=1 (`rwxr-xr--`) |
| `chmod u+x,g-w,o= file` | symbolic: add, remove or set rights of u, g, o, a (all) |
| `chown omar:ops file` | changes the owner and the group (root only) |
| `chgrp ops file` | changes the group (the owner may, to a group they belong to) |
| `chown -R`, `chmod -R` | recursive (careful: `chmod -R 644` removes the `x` of the directories) |
| `find dir -type d -exec chmod 755 {} +` | the directories only (`-type f` for the files) |

Common modes: `644` (a file everybody reads), `600` (private), `755` (a program or a directory
everybody uses), `750` / `640` (owner and group only), `700` (private directory).

A file keeps the **number** of its owner: once the account is deleted, `ls -l` shows a bare UID (`7342`)
in the place of the name, and the next account given that UID would own the file. `find /srv -nouser`
(or `-nogroup`) lists the files whose owner (or group) no longer exists.
""")
            + info_subtitle(tr("Special bits"), tag="special")
            + tr("""

A fourth octal digit, written first, holds three special bits:

| bit | value | `ls -l` | on a file | on a directory |
|-----|-------|---------|-----------|----------------|
| setuid | 4 | `rws------` | the program runs with the rights of its **owner** (`passwd` writes `/etc/shadow`) | - |
| setgid | 2 | `---rws---` | the program runs with its group | the files created inside get the **group of the directory** (shared directories) |
| sticky | 1 | `------rwt` | - | only the owner of a file (or of the directory) may delete or rename it (`/tmp`) |

```
chmod 2775 /srv/team           # setgid + rwx for owner and group, r-x for the others
chmod 1777 /srv/upload         # sticky + everybody writes
chmod u-s /usr/local/bin/tool  # removes the setuid bit
find / -xdev -perm -4000 -type f 2>/dev/null   # every setuid program
```

A setuid root program is dangerous when it was not written for it: any user runs it as root. Unknown
setuid programs (outside the packages: `/usr/local`, home directories) are a classic sign of
intrusion. A capital `S` or `T` in `ls -l` means the bit is set without the `x` below it.
""")
            + info_subtitle(tr("The umask"), tag="umask")
            + tr("""

A program creates its files with the mode `666` (files) or `777` (directories), minus the bits of
the **umask** of the process: with a umask `022`, files get `644` and directories `755`; with `077`,
`600` and `700` (private files: nothing for the group nor the others).

- `umask` prints the current value, `umask 077` sets it for the shell and its children;
- for one user, put `umask 077` in their `~/.profile` (login shells: `su - user`, ssh, the console)
  and/or `~/.bashrc` (interactive shells);
- for everybody: `pam_umask` (in `/etc/pam.d/common-session`) sets it at each login, from a `UMASK`
  line of `/etc/login.defs` when there is one. Debian 13's `login.defs` has none: the default is `022`,
  made `002` for a user whose primary group is private (`USERGROUPS_ENAB yes`); root gets `022`.
- `su - user -c umask` shows the value a login of that user gets.
""")
            + info_subtitle(tr("Access control lists (ACLs)"), tag="acl")
            + tr("""

When the owner, the group and the others are not enough, an **ACL** adds rights for other named users
or groups (package `acl`). `ls -l` shows a `+` after the mode.

```
setfacl -m u:inspector:r file             # read for the user inspector
setfacl -R -m u:inspector:rX /srv/archive # recursive; X = x only on directories (and files already executable)
setfacl -m g:interns:rx dir               # a group
setfacl -d -m u:inspector:rX /srv/archive # a DEFAULT ACL: inherited by what is created inside later
setfacl -x u:inspector file               # removes an entry; -b removes every ACL
getfacl /srv/archive                      # shows the ACL
```

```
# file: srv/archive
# owner: omar
# group: ops
user::rwx
user:inspector:r-x
group::r-x
mask::r-x
other::---
default:user::rwx
default:user:inspector:r-x
default:group::r-x
default:mask::r-x
default:other::---
```

The **mask** limits every named entry and the group: it is what `ls -l` shows in the place of the
group's rights, and a `chmod g-...` lowers it. A default ACL exists on directories only; the files
created inside receive its entries (still limited by the mode the program asks).
""")
            + info_subtitle(tr("Checking as another user"), tag="check")
            + tr("""

Always test the result from the point of view of the users concerned:

```
su - omar -c 'cat /srv/reports/q3.txt'          # a login of omar (root: no password)
runuser -u omar -- touch /srv/shared/web/test   # one command as omar (root only)
sudo -u omar ls /srv/ledger                     # the same through sudo
id omar                                         # his groups (a new group needs a new session)
namei -l /srv/ledger/2025/ledger.csv            # the rights of every directory of a path
```
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| who is this user | `id user`, `getent passwd user` |
| create a group / a user | `groupadd -g GID name`, `useradd -m -u UID -G g1,g2 -s SHELL name` |
| add a user to a group | `usermod -aG group user` |
| set a password | `passwd user`, `echo 'user:pass' | chpasswd` |
| lock / expire | `usermod -L user`, `chage -E YYYY-MM-DD user`, `chage -d 0 user` |
| delete with the home | `userdel -r user` |
| sudo rules | `visudo -f /etc/sudoers.d/name`, `chmod 440 /etc/sudoers.d/name`, `visudo -c`, `sudo -l -U user` |
| owner and mode | `chown user:group path`, `chmod 640 path`, `chmod g+s,o-rwx dir` |
| setuid programs | `find / -xdev -perm -4000 -type f` |
| umask | `umask 077` in `~/.profile` |
| ACL | `setfacl -m u:user:rX path`, `setfacl -d -m ...`, `getfacl path` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
        rnd = _rnd(d, "passwords")
        # accounts: the accounts of part 2 (part 1 creates its own)
        self.cmd("accounts", f"useradd -m -s /bin/bash {d.pw_user}")
        for user, password in ((NEWHIRE, _password(rnd)), (CONTRACTOR, _password(rnd)),
                               (LEAVER, d.leaver_password), (OLDUSER, _password(rnd))):
            self.cmd("accounts", f"useradd -m -s /bin/bash {user} && echo '{user}:{password}' | chpasswd")
        install_tree(self, "accounts", accounts_entries(d), name="accounts", step=2)
        install_login_probe(self, "accounts")
        # gateway: the users of part 3 and of the bonus
        self.cmd("gateway", f"groupadd {WEBOPS}")
        for user in d.webops_members:
            self.cmd("gateway", f"useradd -m -s /bin/bash -G {WEBOPS} {user}")
        for user in (OPSLEAD, ARCHIVER, DOCWRITER):
            self.cmd("gateway", f"useradd -m -s /bin/bash {user}")
        # fileserver: the users and groups of parts 4 to 6
        self.cmd("fileserver", f"groupadd {FINANCE} && groupadd {WEBDEV}")
        self.cmd("fileserver", f"useradd -m -s /bin/bash -G {FINANCE} {d.owner}")
        self.cmd("fileserver", f"useradd -m -s /bin/bash -G {FINANCE},{WEBDEV} {d.member}")
        self.cmd("fileserver", f"useradd -m -s /bin/bash -G {WEBDEV} {d.outsider}")
        self.cmd("fileserver", f"useradd -m -s /bin/bash {AUDITOR}")
        install_tree(self, "fileserver", fileserver_entries(d), name="fileserver", step=2)
        self.cmd("fileserver", f"cp /usr/bin/id {d.suid_binary} && chmod 4755 {d.suid_binary}", step=2)

    # the reference solution, one state per part (final applies all of them)

    def _solve_part1(self):
        d = self.data
        (u1, u2), (g1, g2) = d.p1_users, d.p1_groups
        self.cmd("accounts", f"groupadd -g {d.p1_gids[0]} {g1} && groupadd -g {d.p1_gids[1]} {g2}")
        self.cmd("accounts", f"useradd -m -u {d.p1_uids[0]} -c '{d.fullname}' -s /bin/bash -G {g1} {u1}")
        self.cmd("accounts", f"useradd -m -u {d.p1_uids[1]} -s {d.u2_shell} -G {g1},{g2} {u2}")
        self.cmd("accounts", f"useradd --system -s /usr/sbin/nologin -d /var/lib/{d.service} -m {d.service}")

    def _solve_part2(self):
        d = self.data
        self.cmd("accounts", f"echo '{d.pw_user}:{d.pw_password}' | chpasswd && chage -M {d.max_days} {d.pw_user}")
        self.cmd("accounts", f"chage -d 0 {NEWHIRE} && chage -E {d.expire_date} {CONTRACTOR}")
        self.cmd("accounts", f"echo '{CONTRACTOR}:{contractor_password(d)}' | chpasswd -c SHA512")
        self.cmd("accounts", f"usermod -L {LEAVER} && userdel -r {OLDUSER}")

    def _solve_part3(self):
        d = self.data
        self.file("gateway", f"/etc/sudoers.d/{WEBOPS}", f"%{WEBOPS} ALL=(root) {webops_command(d)}\n",
                  permissions=0o440)
        self.file("gateway", f"/etc/sudoers.d/{ARCHIVER}", f"{ARCHIVER} ALL=(root) NOPASSWD: {d.archiver_program}\n",
                  permissions=0o440)
        self.cmd("gateway", f"usermod -aG sudo {OPSLEAD}")

    def _solve_part4(self):
        d = self.data
        self.cmd("fileserver", f"chown -R {d.owner}:{FINANCE} {REPORTS} && chmod 750 {REPORTS} && "
                               f"chmod 640 {REPORTS}/*")
        self.cmd("fileserver", f"chown {d.owner}:{FINANCE} {DEPLOY} && chmod 750 {DEPLOY} && chmod 600 {KEY}")
        self.cmd("fileserver", f"find {PUBLIC} -type d -exec chmod 755 {{}} + && "
                               f"find {PUBLIC} -type f -exec chmod 644 {{}} +")
        self.cmd("fileserver", f"chmod o=x {HANDOUTS}")

    def _solve_part5(self):
        d = self.data
        self.cmd("fileserver", f"chgrp {WEBDEV} {SHARED} && chmod 2770 {SHARED} && chmod 1777 {DROPBOX}")
        self.cmd("fileserver", f"echo 'umask {d.umask}' >> /home/{d.outsider}/.profile && chmod u-s {d.suid_binary}")

    def _solve_part6(self):
        self.cmd("fileserver", f"setfacl -R -m u:{AUDITOR}:rX {LEDGER}")

    def _solve_bonus(self):
        self._solve_part6()  # the default ACL extends the ACL of part 6
        self.cmd("fileserver", f"find {LEDGER} -type d -exec setfacl -d -m u:{AUDITOR}:rX {{}} +")
        self.file("gateway", f"/etc/sudoers.d/{DOCWRITER}", f"{DOCWRITER} ALL=(root) sudoedit {MOTD}\n",
                  permissions=0o440)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (groups, users, system account).",
                                                  fr="Partie 1 : solution (groupes, utilisateurs, compte système)."))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (password, policies, lock, deletion; form filled).",
                                                  fr="Partie 2 : solution (mot de passe, politiques, verrouillage, suppression ; formulaire rempli)."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (sudo rules).",
                                                  fr="Partie 3 : solution (règles sudo)."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (owners and modes; form filled).",
                                                  fr="Partie 4 : solution (propriétaires et modes ; formulaire rempli)."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (setgid, sticky, umask, setuid; form filled).",
                                                  fr="Partie 5 : solution (setgid, sticky, umask, setuid ; formulaire rempli)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (ACL for the auditor).",
                                                  fr="Partie 6 : solution (ACL pour l'auditeur)."))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the ACL of part 6 and a default ACL, sudoedit rule).",
                                                  fr="Bonus : solution (l'ACL de la partie 6 et une ACL par défaut, règle sudoedit)."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False, scope=params.BOTH_EVAL_SCOPE):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=scope)

    def grade(self):
        d = self.get_data()
        (u1, u2), (g1, g2) = d.p1_users, d.p1_groups
        svc_home = f"/var/lib/{d.service}"

        # ---------------------------------------------------------------------
        # the commands (every test registered on every pass)
        # ---------------------------------------------------------------------
        passwd = parse_passwd(self.test("accounts", getent_cmd("passwd"), allow_error=True)[0])
        group = parse_group(self.test("accounts", getent_cmd("group"), allow_error=True)[0])
        shadow = parse_shadow(self.test("accounts", getent_cmd("shadow"), allow_error=True)[0])
        p1_groups = parse_groups(self.test("accounts", groups_cmd([u1, u2]), allow_error=True)[0])
        homes = snapshot(self, "accounts", [f"/home/{u1}", f"/home/{u2}", f"/home/{u1}/.bashrc",
                                            f"/home/{u2}/.bashrc", svc_home, f"/home/{LEAVER}",
                                            f"/home/{OLDUSER}"])
        pw_login = parse_login_probe(self.test("accounts", login_probe_cmd("su", d.pw_user, d.pw_password),
                                               timeout=40, allow_error=True)[0]) or {}
        leaver_login = parse_login_probe(self.test("accounts", login_probe_cmd("su", LEAVER, d.leaver_password),
                                                   timeout=40, allow_error=True)[0]) or {}
        today, _ = self.test("accounts", "echo $(( $(date +%s) / 86400 ))", allow_error=True)
        users3 = list(d.webops_members) + [OPSLEAD, ARCHIVER, DOCWRITER]
        gateway = parse_marked(self.test("gateway", marked_cmd({
            **sudo_list_cmd(users3),
            "allowed": f"sudo -l -U {d.webops_members[0]} {webops_command(d)}",
            "denied": f"sudo -l -U {d.webops_members[0]} /usr/bin/cat /etc/shadow",
            "nopasswd": f"runuser -u {ARCHIVER} -- sudo -n {d.archiver_program} --version >/dev/null",
            "visudo": "visudo -c",
            "files": "find /etc/sudoers.d -type f -printf '%m %f\\n'",
            "opslead": f"id -nG {OPSLEAD}",
        }), allow_error=True)[0])
        fs = snapshot(self, "fileserver", [REPORTS, DEPLOY, KEY, PUBLIC, SHARED, DROPBOX, d.suid_binary]
                      + [f"{REPORTS}/{n}" for n in d.report_names] + ledger_dirs() + ledger_files(d))
        public = tree_snapshot(self, "fileserver", PUBLIC, hashes=False)
        report = f"{REPORTS}/{d.report_names[0]}"
        ledger_file = ledger_files(d)[0]
        access = parse_access(self.test("fileserver", access_cmd([
            (d.member, "r", report), (d.member, "w", report), (d.outsider, "r", report),
            (d.member, "x", DEPLOY), (d.outsider, "x", DEPLOY), (d.member, "r", KEY),
            (d.owner, "x", SHARED), (AUDITOR, "r", ledger_file), (AUDITOR, "x", f"{LEDGER}/2025"),
            (d.outsider, "r", ledger_file),
        ]), allow_error=True)[0])
        # part 4: a directory the others may enter, not list (a test of its own: the one above is unchanged)
        handouts = parse_access(self.test("fileserver", access_cmd([
            (d.outsider, "x", HANDOUTS), (d.outsider, "r", HANDOUTS), (d.outsider, "r", HANDOUT),
        ]), allow_error=True)[0])
        functional = parse_marked(self.test("fileserver", marked_cmd({
            "setgid": f"rm -f {SHARED}/.sre-probe-*; runuser -u {d.member} -- touch {SHARED}/.sre-probe-m "
                      f"&& stat -c 'group=%G' {SHARED}/.sre-probe-m; rm -f {SHARED}/.sre-probe-m",
            "sticky": f"rm -f {DROPBOX}/.sre-probe-*; "
                      f"runuser -u {d.member} -- sh -c 'echo x > {DROPBOX}/.sre-probe-a' 2>/dev/null "
                      f"&& echo created=yes || echo created=no; "
                      f"runuser -u {d.outsider} -- rm -f {DROPBOX}/.sre-probe-a 2>/dev/null; "
                      f"test -e {DROPBOX}/.sre-probe-a && echo kept=yes || echo kept=no; "
                      f"runuser -u {d.outsider} -- sh -c 'echo y > {DROPBOX}/.sre-probe-b' 2>/dev/null "
                      f"&& echo created2=yes || echo created2=no; rm -f {DROPBOX}/.sre-probe-*",
            "umask_login": f"su - {d.outsider} -c umask 2>/dev/null",
            "umask_interactive": f"runuser -u {d.outsider} -- bash -ic umask 2>/dev/null",
            "default_acl": f"rm -f {LEDGER}/.sre-probe-*; runuser -u {d.owner} -- sh -c 'umask 027; "
                           f"echo new > {LEDGER}/.sre-probe-new' && runuser -u {AUDITOR} -- cat "
                           f"{LEDGER}/.sre-probe-new >/dev/null 2>&1 && echo readable=yes || echo readable=no; "
                           f"rm -f {LEDGER}/.sre-probe-*",
            "acl": f"getfacl -p -R {LEDGER} 2>/dev/null",
        }), allow_error=True)[0])

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="6013926f2f1c09ef",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (accounts and groups, passwords,
sudo, permissions, special bits, umask, ACLs). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. Nearly everything here (accounts, `/etc`, the files of other users) needs root: the hints say when a
root shell is needed.

Part 3 writes rules of `sudo`, and a file with a mistake in `/etc/sudoers.d/` may stop `sudo` for everybody.
Keep a root shell open while you work on it. If `sudo` no longer works, log in as `root`, password `root`,
in a new terminal: these machines leave that way in for the repair only.

| machine | address | parts | what is already there |
|---------|---------|-------|-----------------------|
| `accounts` | {accounts} | 1, 2 | the accounts `{pw_user}`, `{newhire}`, `{contractor}`, `{leaver}`, `{olduser}`; files in `{orphan_dir}` |
| `gateway` | {gateway} | 3, bonus | the group `{webops}` (members `{m1}`, `{m2}`), the users `{opslead}`, `{archiver}`, `{docwriter}` |
| `fileserver` | {fileserver} | 4, 5, 6, bonus | the groups `{finance}` (`{owner}`, `{member}`) and `{webdev}` (`{member}`, `{outsider}`), the user `{auditor}`, files in `/srv` |

Each part uses its own accounts and files: the parts can be done in any order.

The evaluation tests your work from the point of view of the users: it logs in with passwords, runs
`sudo -l`, reads and writes files as the users of `fileserver` (it creates and removes test files
whose names start with `.sre-probe-`). Use the evaluation button to see your progress.
""").format(accounts=d.ips.accounts.ip, gateway=d.ips.gateway.ip, fileserver=d.ips.fileserver.ip,
            pw_user=d.pw_user, newhire=NEWHIRE, contractor=CONTRACTOR, leaver=LEAVER, olduser=OLDUSER,
            orphan_dir=ORPHAN_DIR, webops=WEBOPS, m1=d.webops_members[0], m2=d.webops_members[1], opslead=OPSLEAD,
            archiver=ARCHIVER, docwriter=DOCWRITER, finance=FINANCE, owner=d.owner, member=d.member, webdev=WEBDEV,
            outsider=d.outsider, auditor=AUDITOR)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the forms; `solve_part1` to
`solve_part6` and `solve_bonus` do it one part at a time. The password logins of part 2 are tested
by `/usr/local/sbin/sre_login_probe.py` (`su - user` run as `student` in a pseudo-terminal). The bonus
builds on part 6: its default ACL adds to the ACL of part 6 (the auditor needs its `x` to enter the
directories), so `solve_bonus` applies part 6 as well and fills it too.
""")),
        )

        # =====================================================================
        # Part 1: groups and users
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Creating groups and users"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Creating groups and users"),
            hash="5a26eb08323dfda9",
            description=tr("""
Sections @@ref:accounts@@ and @@ref:manage@@. On `accounts`, create:

1. the group `{g1}` with the GID **{gid1}**, and the group `{g2}` with the GID **{gid2}**;
2. the user `{u1}`: UID **{uid1}**, full name (comment) **{fullname}**, shell `/bin/bash`, a primary
   group of the same name (the default), member of `{g1}`, and a home directory created from
   `/etc/skel`;
3. the user `{u2}`: UID **{uid2}**, shell `{shell2}`, member of `{g1}` **and** `{g2}`, with a home
   directory created from `/etc/skel`;
4. the **system** account `{svc}` for a daemon: a UID below 1000, the shell `/usr/sbin/nologin`, the
   home directory `{svc_home}` (created), no password.

Check with `id`, `getent passwd`, `getent group` and `ls -la /home`.
""").format(g1=g1, gid1=d.p1_gids[0], g2=g2, gid2=d.p1_gids[1], u1=u1, uid1=d.p1_uids[0], fullname=d.fullname,
            u2=u2, uid2=d.p1_uids[1], shell2=d.u2_shell, svc=d.service, svc_home=svc_home)
            + hint(tr("""
**Hint 1.** The table of section @@ref:manage@@ has an example of each command, a system account
included; what a primary group, a supplementary group and a system account are is in section
@@ref:accounts@@.
"""))
            + hint(tr("""
**Hint 2.**

- Create the groups first: `useradd -G` refuses a group that does not exist
  (`group '...' does not exist`) and creates nothing.
- `useradd` creates no home directory by itself: `-m` is needed for the three accounts, the daemon's
  too.
- A full name has a space: put it between quotes, or `useradd` only prints its usage.
- To correct an account, change it (`usermod -u`, `-c`, `-s`, `-aG`), or delete it with `userdel -r`
  and create it again. `usermod -G` without `-a` replaces the list of the groups.
- `id {u1}` must show the UID, then a primary group named `{u1}`, then the group asked for.
""").format(u1=u1), level=2)
            + hint(tr("""
**Hint 3.** On `accounts`, in a root shell (`sudo -i`):

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```
""").format(g1=g1, gid1=d.p1_gids[0], g2=g2, gid2=d.p1_gids[1], u1=u1, uid1=d.p1_uids[0],
                  fullname=d.fullname, u2=u2, uid2=d.p1_uids[1], shell2=d.u2_shell, svc=d.service,
                  svc_home=svc_home), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```

`adduser` works too (`adduser --system --home {svc_home} {svc}` for the daemon).
""").format(g1=g1, gid1=d.p1_gids[0], g2=g2, gid2=d.p1_gids[1], u1=u1, uid1=d.p1_uids[0], fullname=d.fullname,
            u2=u2, uid2=d.p1_uids[1], shell2=d.u2_shell, svc=d.service, svc_home=svc_home)),
        )
        for i, g in enumerate((g1, g2)):
            self._element(f"group_{i + 1}", 1, part1, g in group and group[g].gid == d.p1_gids[i],
                          tr("the group {g} with its GID").format(g=g))
        e1 = passwd.get(u1)
        ok1 = (e1 is not None and e1.uid == d.p1_uids[0] and e1.shell == "/bin/bash"
               and e1.gecos.split(",")[0] == d.fullname and u1 in group and e1.gid == group[u1].gid)
        self._element("user_1", 2, part1, ok1, tr("{u}: UID, comment, shell, primary group").format(u=u1))
        self._element("user_1_groups", 1, part1, e1 is not None and g1 in p1_groups.get(u1, set()),
                      tr("{u} in {g}").format(u=u1, g=g1))
        e2 = passwd.get(u2)
        self._element("user_2", 1, part1, e2 is not None and e2.uid == d.p1_uids[1] and e2.shell == d.u2_shell,
                      tr("{u}: UID and shell").format(u=u2))
        self._element("user_2_groups", 1, part1, e2 is not None and {g1, g2} <= p1_groups.get(u2, set()),
                      tr("{u} in {g1} and {g2}").format(u=u2, g1=g1, g2=g2))
        homes_ok = all(homes.get(f"/home/{u}") is not None and homes[f"/home/{u}"].is_dir
                       and homes[f"/home/{u}"].owner == u and f"/home/{u}/.bashrc" in homes for u in (u1, u2))
        self._element("homes", 2, part1, homes_ok, tr("the homes, created from /etc/skel"))
        svc = passwd.get(d.service)
        svc_ok = (svc is not None and 0 < svc.uid < 1000 and svc.shell in NOLOGIN and svc.home == svc_home
                  and homes.get(svc_home) is not None and homes[svc_home].owner == d.service
                  and d.service in shadow and shadow[d.service].hash[:1] in ("!", "*"))
        self._element("system_account", 2, part1, svc_ok, tr("the system account of the daemon"))

        # =====================================================================
        # Part 2: passwords and policies
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Passwords and account policies"))
        q2_answers = {"orphan": d.orphan_file}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Passwords and account policies"),
            hash="a1befebd8a88c193",
            description=tr("""
Section @@ref:passwords@@. On `accounts`, with the existing accounts:

1. give `{pw_user}` the password `{password}`, and make it expire **{max_days}** days after each
   change;
2. `{newhire}` must choose a new password at their next login;
3. the account `{contractor}` must expire on **{expire}**;
4. `{leaver}` has left: their password logins must be refused, but the account and its home stay
   (for the files);
5. `{olduser}` left long ago: delete the account **and** its home directory;
6. the password of `{contractor}` must be stored with **SHA-512** (`$6$`), not with the default method:
   give it a new password of your choice, hashed that way.

Check the logins as `admin`, with `su - {pw_user}`, and not in a root shell: root is never asked a password.
""").format(pw_user=d.pw_user, password=d.pw_password, max_days=d.max_days, newhire=NEWHIRE,
            contractor=CONTRACTOR, expire=d.expire_date, leaver=LEAVER, olduser=OLDUSER)
            + hint(tr("""
**Hint 1.** The table of section @@ref:passwords@@ has one line for each of these actions;
deleting an account with its home is in the table of section @@ref:manage@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two different dates: the maximum age (`-M`) is about the **password**, the expiry date (`-E`)
  about the **account**. `chage -l {pw_user}` and `chage -l {contractor}` show both.
- You do not know the passwords of `{newhire}` and `{leaver}`: check them as root.
  `chage -l {newhire}` must say `password must be changed`; in `getent shadow {leaver}`, the hash
  must start with `!`.
- `getent shadow {contractor}` shows the hash. A later `passwd {contractor}` or a `chpasswd` without
  `-c` puts the default method back (`$y$`).
- `userdel -r` may say that the mail spool is not found: this is no error. Without `-r` the account
  is gone but its home stays: remove that directory yourself.
""").format(newhire=NEWHIRE, contractor=CONTRACTOR, leaver=LEAVER, pw_user=d.pw_user), level=2)
            + hint(tr("""
**Hint 3.** On `accounts`, in a root shell (`sudo -i`); the password of `{contractor}` is an example:

```
echo '{pw_user}:{password}' | chpasswd
chage -M {max_days} {pw_user}
chage -d 0 {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```
""").format(pw_user=d.pw_user, password=d.pw_password, max_days=d.max_days, newhire=NEWHIRE,
                  contractor=CONTRACTOR, expire=d.expire_date, leaver=LEAVER, olduser=OLDUSER,
                  orphan_dir=ORPHAN_DIR, contractor_password=contractor_password(d)), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
echo '{pw_user}:{password}' | chpasswd      # or: passwd {pw_user}
chage -M {max_days} {pw_user}
chage -d 0 {newhire}                        # or: passwd -e {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}                         # or: passwd -l {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```

`getent shadow {contractor}` then starts with `{contractor}:$6$`.
""").format(pw_user=d.pw_user, password=d.pw_password, max_days=d.max_days, newhire=NEWHIRE,
            contractor=CONTRACTOR, expire=d.expire_date, leaver=LEAVER, olduser=OLDUSER, orphan_dir=ORPHAN_DIR,
            contractor_password=contractor_password(d)))
            + tr("""
Question:

- one file of `{orphan_dir}` belongs to a user that no longer exists: its path @@{{orphan:/.+}}@@
""").format(orphan_dir=ORPHAN_DIR)
            + hint(tr("""
**Hint 1.** The end of section @@ref:perms@@ says what such a file looks like in `ls -l` and
which test of `find` lists it. Run `find` on `{orphan_dir}` and copy the path it prints.
""").format(orphan_dir=ORPHAN_DIR))
            + instructor(tr("""
**Answer.** `{orphan}`.
""").format(orphan=d.orphan_file)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        pw = shadow.get(d.pw_user)
        self._element("password_login", 2, part2, pw_login.get("ok") is True,
                      tr("{u} logs in with the password").format(u=d.pw_user))
        self._element("max_age", 1, part2, pw is not None and pw.max_days == d.max_days,
                      tr("the maximum age of the password"))
        nh = shadow.get(NEWHIRE)
        self._element("change_forced", 1, part2, nh is not None and nh.last_change == 0 and NEWHIRE in passwd,
                      tr("a new password at the next login"))
        ct = shadow.get(CONTRACTOR)
        self._element("expiry", 1, part2, ct is not None and ct.expire == _days(d.expire_date),
                      tr("the expiry date of the account"))
        lv = shadow.get(LEAVER)
        try:
            day = int((today or "").strip())
        except ValueError:
            day = None
        blocked = lv is not None and (lv.locked or (lv.expire is not None and day is not None and lv.expire <= day))
        leaver_ok = (blocked and LEAVER in passwd and homes.get(f"/home/{LEAVER}") is not None
                     and leaver_login.get("ok") is False and leaver_login.get("timeout") is not True)
        self._element("locked", 2, part2, leaver_ok, tr("the login refused, the account and its home kept"))
        deleted = (OLDUSER not in passwd and OLDUSER not in shadow and f"/home/{OLDUSER}" not in homes
                   and bool(passwd))
        self._element("deleted", 2, part2, deleted, tr("the old account deleted with its home"))
        self._element("answer_orphan", 1, part2, same(q2.get("orphan"), d.orphan_file, path=True),
                      tr("a file without owner"))
        # the dropdown of the hash algorithm (answer_scheme) became this configuration on 2026-12-19
        self._element("sha512_hash", 1, part2, ct is not None and ct.scheme == "6",
                      tr("a password hashed with SHA-512"))

        # =====================================================================
        # Part 3: sudo
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - sudo"))
        m1, m2 = d.webops_members
        self.question_dummy(
            section=self.section(0),
            title=tr("Giving rights with sudo"),
            hash="56b6cffcd4f11457",
            description=tr("""
Section @@ref:sudo@@. On `gateway`:

1. the members of the group `{webops}` may run `{cmd}` as root, and nothing else;
2. `{opslead}` becomes a full administrator, through the group that Debian provides for that;
3. `{archiver}` (a backup script) may run `{program}` as root **without password**, and nothing else.

Write your rules in files of `/etc/sudoers.d/` with `visudo -f` (in mode 0440), and check everything
with `visudo -c` and `sudo -l -U user`. Test a rule with the absolute path of its command,
`sudo -l -U {m1} {cmd}`: typed without its path, `systemctl` is `/usr/local/bin/systemctl`, the
stand-in of these machines, which the rule does not allow.
""").format(webops=WEBOPS, cmd=webops_command(d), opslead=OPSLEAD, archiver=ARCHIVER,
            program=d.archiver_program, m1=m1)
            + hint(tr("""
**Hint 1.** Section @@ref:sudo@@ has an example of each kind of rule (a group and one command, a
command without password), the way to write a rule file with `visudo`, and the group of the
administrators of Debian.
"""))
            + hint(tr("""
**Hint 2.**

- `User {m1} is not allowed to run sudo` in the answer of `sudo -l -U {m1}`: the `%` before
  `{webops}` is missing (the rule is then about a user of that name), or the name of your file has a
  dot, and sudo ignores it without a word.
- Messages of `visudo -c`: `expected a fully-qualified path name` (the command needs its absolute
  path), `syntax error` (often the `:` after `NOPASSWD`), `bad permissions, should be mode 0440`
  (`chmod` the file).
- Write the arguments of the first command in the rule, up to the name of the service. Without
  arguments the group could restart, or stop, every service.
- `{opslead}` needs no rule file: only a group, **added** to theirs.
""").format(webops=WEBOPS, m1=d.webops_members[0], opslead=OPSLEAD), level=2)
            + hint(tr("""
**Hint 3.** On `gateway`, in a root shell (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}`:

```
%{webops} ALL=(root) {cmd}
```

and `visudo -f /etc/sudoers.d/{archiver}`:

```
{archiver} ALL=(root) NOPASSWD: {program}
```

then:

```
chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}
usermod -aG sudo {opslead}
visudo -c
sudo -l -U {m1}
sudo -l -U {archiver}
sudo -l -U {opslead}
```
""").format(webops=WEBOPS, cmd=webops_command(d), archiver=ARCHIVER, program=d.archiver_program,
                  opslead=OPSLEAD, m1=d.webops_members[0]), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}`:

```
%{webops} ALL=(root) {cmd}
```

`visudo -f /etc/sudoers.d/{archiver}`:

```
{archiver} ALL=(root) NOPASSWD: {program}
```

then `chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}` (a new file made by `visudo -f` is
0640), `usermod -aG sudo {opslead}`, `visudo -c`, `sudo -l -U {m1}`.
""").format(webops=WEBOPS, cmd=webops_command(d), archiver=ARCHIVER, program=d.archiver_program,
            opslead=OPSLEAD, m1=m1)),
        )

        def rules(user):
            return parse_sudo_list(gateway.get(f"sudo_{user}", ("", 1))[0])

        def only(user, command, tag=None):
            found = rules(user)
            return (bool(found) and all(r.command == command and r.runas in ("root", "root : root") for r in found)
                    and (tag is None or all(tag in r.tags for r in found)))

        cmd = webops_command(d)
        webops_ok = (only(m1, cmd) and only(m2, cmd) and gateway.get("allowed", ("", 1))[1] == 0
                     and gateway.get("denied", ("", 0))[1] not in (0, None))
        self._element("webops_rule", 3, part3, webops_ok, tr("the group may restart its service, and only that"))
        lead_ok = ("sudo" in gateway.get("opslead", ("", 1))[0].split()
                   and any(r.command == "ALL" and r.runas.startswith("ALL") for r in rules(OPSLEAD)))
        self._element("full_admin", 2, part3, lead_ok, tr("a full administrator through the group sudo"))
        archiver_ok = only(ARCHIVER, d.archiver_program, "NOPASSWD") and gateway.get("nopasswd", ("", 1))[1] == 0
        self._element("nopasswd_rule", 2, part3, archiver_ok, tr("the backup program without password, and only that"))
        files_out, _ = gateway.get("files", ("", 1))
        files = [line.split(" ", 1) for line in files_out.splitlines() if " " in line]
        # the files of part 3: neither the image's (README, admin) nor the bonus's
        own = [f for f in files if f[1] not in ("README", "admin", DOCWRITER)]
        visudo_out, visudo_rc = gateway.get("visudo", ("", 1))
        problems = [line for line in visudo_out.splitlines() if line.strip() and not line.endswith(": parsed OK")]
        checked = visudo_rc == 0 or (bool(problems) and all(f"/etc/sudoers.d/{DOCWRITER}" in line
                                                             for line in problems))
        tidy = (webops_ok or archiver_ok) and bool(own) and all(mode == "440" for mode, _ in own) and checked
        self._element("sudoers_files", 2, part3, tidy, tr("rule files in mode 0440, visudo -c without error"))

        # =====================================================================
        # Part 4: ownership and modes
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Ownership and permissions"))
        q4_answers = {"octal": "750"}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Ownership and permissions"),
            hash="a09f0d0f12d09787",
            description=tr("""
Section @@ref:perms@@. On `fileserver` (the group `{finance}` holds `{owner}` and `{member}`; `{outsider}`
is not in it):

1. the directory `{reports}` and its files belong to `{owner}` and to the group `{finance}`; the
   directory is readable and enterable by its owner and its group only (the owner may also write),
   the files readable by the owner and the group, writable by the owner only, nothing for the others;
2. `{deploy}` belongs to `{owner}` and `{finance}`, and may be run by its owner and its group only
   (the owner may also change it), with no right at all for the others;
3. the private key `{key}` must be readable and writable by root only;
4. in the web tree `{public}`, every directory must be `rwxr-xr-x` and every file `rw-r--r--`;
5. `{handouts}` holds files handed out by name: whoever knows the name of a file may open it
   (`{handout}`), but the others must no longer be able to list the directory (`ls {handouts}`).

Check from the point of view of the users, from a root shell (which is not asked for their password):
`su - {member} -c 'cat {report}'`.
""").format(finance=FINANCE, owner=d.owner, member=d.member, outsider=d.outsider, reports=REPORTS, deploy=DEPLOY,
            key=KEY, public=PUBLIC, report=report, handouts=HANDOUTS, handout=HANDOUT)
            + hint(tr("""
**Hint 1.** The meaning of `r`, `w` and `x` on a file and on a directory is in the first table of
section @@ref:perms@@, the commands (`chown`, `chmod`, `find ... -exec chmod`) in the second one;
how to test as another user is in section @@ref:check@@.
"""))
            + hint(tr("""
**Hint 2.**

- A directory and its files need different modes: a directory without `x` can no longer be entered,
  a file with `x` becomes a program. So no single `chmod -R`: treat the directories, then the files.
- In the symbolic form, `=` sets exactly the rights you write and removes the others: `o=` leaves
  nothing to the others.
- Do not test as root, who reads everything: from the root shell, `su - user -c '...'`. A refusal shows as
  `Permission denied`.
- For `{handouts}`, only one right of the others changes. Afterwards, as `{outsider}`,
  `ls {handouts}` must be refused and `cat {handout}` must still work.
""").format(handouts=HANDOUTS, handout=HANDOUT, outsider=d.outsider), level=2)
            + hint(tr("""
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
chown -R {owner}:{finance} {reports}
chmod u=rwx,g=rx,o= {reports}
chmod u=rw,g=r,o= {reports}/*
chown {owner}:{finance} {deploy}
chmod u=rwx,g=rx,o= {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```
""").format(owner=d.owner, finance=FINANCE, reports=REPORTS, deploy=DEPLOY, key=KEY, public=PUBLIC,
                  handouts=HANDOUTS), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
chown -R {owner}:{finance} {reports}
chmod 750 {reports}
chmod 640 {reports}/*
chown {owner}:{finance} {deploy}
chmod 750 {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```

The others keep `x` on `{handouts}` and lose `r`: they open `{handout}` by its name, and `ls {handouts}`
answers `Permission denied`.
""").format(owner=d.owner, finance=FINANCE, reports=REPORTS, deploy=DEPLOY, key=KEY, public=PUBLIC,
            handouts=HANDOUTS, handout=HANDOUT))
            + tr("""
Question:

- the octal form of `rwxr-x---`: @@{octal:[0-7]+}@@
""")
            + hint(tr("""
**Hint 1.** Cut the nine characters into three sets of three (owner, group, others). Each set
gives one digit, the sum of the values written after `r`, `w` and `x` in the first table of section
@@ref:perms@@; a `-` counts 0. `stat -c %a file` prints the octal mode of a file: use it to check
your method.
"""))
            + instructor(tr("""
**Answer.** 750.
""")),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        rep = fs.get(REPORTS)
        rep_ok = (rep is not None and rep.is_dir and (rep.owner, rep.group) == (d.owner, FINANCE)
                  and rep.mode == 0o750)
        self._element("reports_dir", 2, part4, rep_ok, tr("the directory of the reports"))
        files_ok = all(fs.get(f"{REPORTS}/{n}") is not None and fs[f"{REPORTS}/{n}"].mode == 0o640
                       and (fs[f"{REPORTS}/{n}"].owner, fs[f"{REPORTS}/{n}"].group) == (d.owner, FINANCE)
                       for n in d.report_names)
        self._element("reports_files", 1, part4, files_ok, tr("the reports themselves"))
        group_access = (access.get((d.member, "r", report)) is True and access.get((d.member, "w", report)) is False
                        and access.get((d.outsider, "r", report)) is False)
        self._element("reports_access", 2, part4, group_access,
                      tr("the group reads without writing, the others cannot read"))
        dep = fs.get(DEPLOY)
        deploy_ok = (dep is not None and dep.mode == 0o750 and (dep.owner, dep.group) == (d.owner, FINANCE)
                     and access.get((d.member, "x", DEPLOY)) is True and access.get((d.outsider, "x", DEPLOY)) is False)
        self._element("deploy", 2, part4, deploy_ok, tr("the script run by its owner and its group only"))
        key = fs.get(KEY)
        self._element("private_key", 1, part4, key is not None and key.mode == 0o600 and key.owner == "root"
                      and access.get((d.member, "r", KEY)) is False, tr("the private key"))
        public_ok = (bool(public) and all((e.mode == 0o755 if e.is_dir else e.mode == 0o644) for e in public.values())
                     and fs.get(PUBLIC) is not None and fs[PUBLIC].mode == 0o755)
        self._element("public_tree", 2, part4, public_ok, tr("the web tree: directories 755, files 644"))
        self._element("answer_octal", 1, part4, any(same(q4.get("octal"), x) for x in ("750", "0750")),
                      tr("a mode in octal"))
        # the dropdown of x on a directory (answer_xdir) became this configuration on 2026-12-19
        traverse = (handouts.get((d.outsider, "x", HANDOUTS)) is True and handouts.get((d.outsider, "r", HANDOUTS)) is False
                    and handouts.get((d.outsider, "r", HANDOUT)) is True)
        self._element("handouts_traverse", 1, part4, traverse, tr("a directory the others enter but cannot list"))

        # =====================================================================
        # Part 5: special bits and umask
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Special bits and umask"))
        q5_answers = {"suid": d.suid_binary}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Special bits and umask"),
            hash="643dc141b377922b",
            description=tr("""
Sections @@ref:special@@ and @@ref:umask@@. On `fileserver` (the group `{webdev}` holds `{member}` and
`{outsider}`):

1. `{shared}` is the shared directory of `{webdev}`: its members, and only them, may work in it, and
   every file created inside must belong to the group `{webdev}` whoever creates it;
2. in `{dropbox}` everybody may drop files, but nobody may delete or rename the files of others;
3. the files that `{outsider}` creates must be `{file_mode}` and its directories `{dir_mode}` (a umask),
   in every login of `{outsider}`;
4. an intruder left a **setuid root** program in a directory of programs: find it, and remove its
   setuid bit (keep the file, for the investigation).
""").format(webdev=WEBDEV, member=d.member, outsider=d.outsider, shared=SHARED, dropbox=DROPBOX,
            file_mode=umask_modes(d)[0], dir_mode=umask_modes(d)[1])
            + hint(tr("""
**Hint 1.** The three special bits, their values and the command that lists the setuid programs
are in section @@ref:special@@; the umask and the file where to put it for one user in section
@@ref:umask@@.
"""))
            + hint(tr("""
**Hint 2.**

- `ls -ld {shared} {dropbox}` must show an `s` in the rights of the group for the first one, a `t`
  at the very end for the second one. A capital `S` or `T` means that the `x` below is missing.
- The setgid bit passes on the group **of the directory**: give the directory to `{webdev}` first.
  Test it with `su - {member} -c 'touch {shared}/test'`, then `ls -l {shared}`.
- The umask is what is **removed**: compare the mode wanted for the directories with `rwxrwxrwx`,
  set by set. Typed in your own terminal it only changes your shell: write it in the file read at
  each login of `{outsider}`, then check with `su - {outsider} -c umask`.
- The list of setuid programs has about twenty names. `dpkg -S path` names the package a program
  comes from; for the one of the intruder it answers `no path found matching pattern`.
""").format(shared=SHARED, dropbox=DROPBOX, webdev=WEBDEV, member=d.member, outsider=d.outsider), level=2)
            + hint(tr("""
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile
```

Then list the setuid programs with the package of each one:

```
find / -xdev -perm -4000 -type f -exec dpkg -S {{}} \\; 2>&1
```

and run `chmod u-s` on the path that no package holds.
""").format(webdev=WEBDEV, shared=SHARED, dropbox=DROPBOX, outsider=d.outsider, umask=d.umask), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile    # su - {outsider} -c umask: 0{umask}
find / -xdev -perm -4000 -type f 2>/dev/null     # {suid} is not from a package
chmod u-s {suid}
```
""").format(webdev=WEBDEV, shared=SHARED, dropbox=DROPBOX, outsider=d.outsider, suid=d.suid_binary,
            umask=d.umask))
            + tr("""
The path of the setuid program you found: @@{suid:/.+}@@
""")
            + hint(tr("""
**Hint 1.** It is a line printed by the `find ... -perm -4000` of section @@ref:special@@, which
also says in which places such a program is suspect. Give its full path.
"""))
            + instructor(tr("""
**Answer.** `{suid}`.
""").format(suid=d.suid_binary)),
            cheat_answers={"final": q5_answers, "solve_part5": q5_answers},
        )
        sh = fs.get(SHARED)
        setgid_out = functional.get("setgid", ("", 1))[0]
        self._element("setgid_dir", 1, part5, sh is not None and sh.group == WEBDEV and sh.mode == 0o2770,
                      tr("the shared directory: group, setgid, no access for the others"))
        self._element("setgid_works", 2, part5, f"group={WEBDEV}" in setgid_out
                      and access.get((d.owner, "x", SHARED)) is False,
                      tr("a file created by a member gets the group, the others stay out"))
        sticky = functional.get("sticky", ("", 1))[0]
        box = fs.get(DROPBOX)
        self._element("sticky_dir", 1, part5, box is not None and box.mode & 0o1000 and box.mode & 0o003 == 0o003,
                      tr("the drop directory: sticky bit, everybody writes"))
        self._element("sticky_works", 2, part5, all(w in sticky for w in ("created=yes", "kept=yes", "created2=yes")),
                      tr("everybody drops files, nobody deletes the files of others"))
        umasks = (functional.get("umask_login", ("", 1))[0] + "\n"
                  + functional.get("umask_interactive", ("", 1))[0]).split()
        self._element("umask", 2, part5, "0" + d.umask in umasks, tr("the umask of {u}").format(u=d.outsider))
        sb = fs.get(d.suid_binary)
        self._element("suid_removed", 1, part5, sb is not None and sb.is_file and sb.mode & 0o4000 == 0,
                      tr("the setuid bit removed, the file kept"))
        self._element("answer_suid", 1, part5, same(q5.get("suid"), d.suid_binary, path=True),
                      tr("the setuid program found"))

        # =====================================================================
        # Part 6: ACLs
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Access control lists"))
        self.question_dummy(
            section=self.section(0),
            title=tr("An ACL for the auditor"),
            hash="be5f4456d214e694",
            description=tr("""
Section @@ref:acl@@. On `fileserver`, `{ledger}` belongs to `{owner}` and `{finance}` (directories
`rwxr-x---`, files `rw-r-----`). The user `{auditor}` must be able to read everything in it (and to
enter every directory), without being added to `{finance}` and without changing the owner, the group
or the permissions of the others. `{outsider}` must still be kept out.
""").format(ledger=LEDGER, owner=d.owner, finance=FINANCE, auditor=AUDITOR, outsider=d.outsider)
            + hint(tr("""
**Hint 1.** Section @@ref:acl@@ has the recursive command, with the difference between `x` and
`X`, and an example of the output of `getfacl`; the tests as another user are in section
@@ref:check@@.
"""))
            + hint(tr("""
**Hint 2.**

- Every directory **and** every file needs the entry. On `{ledger}` alone it lets `{auditor}` list
  that directory, but the files and the sub-directories still answer `Permission denied`.
- `getfacl` must show `user:{auditor}:r-x` on the directories and `user:{auditor}:r--` on the files.
  With a small `x` in the command, the data files would become executable for `{auditor}`.
- The owner, the group and the nine letters of `ls -l` must be as before, with a `+` after them. A
  `chmod` on the group's rights now changes the mask, so do not use it here.
- `setfacl -R -b {ledger}` removes every ACL if you want to start again.
""").format(ledger=LEDGER, auditor=AUDITOR), level=2)
            + hint(tr("""
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
setfacl -R -m u:{auditor}:rX {ledger}
getfacl {ledger} {ledger}/2025/ledger.csv
su - {auditor} -c 'cat {ledger}/2025/ledger.csv'
```
""").format(auditor=AUDITOR, ledger=LEDGER), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`): `setfacl -R -m u:{auditor}:rX {ledger}`, then
`getfacl {ledger}/2025/ledger.csv` and `su - {auditor} -c 'cat {ledger}/2025/ledger.csv'`.
""").format(auditor=AUDITOR, ledger=LEDGER)),
        )
        acl = parse_getfacl(functional.get("acl", ("", 1))[0])

        def auditor_entry(path):
            return (acl.get(path) or acl.get(path.lstrip("/")) or {}).get(f"user:{AUDITOR}", "")
        acl_dirs = all(auditor_entry(p)[:1] == "r" and auditor_entry(p)[2:3] == "x" for p in ledger_dirs())
        acl_files = all(auditor_entry(p)[:1] == "r" for p in ledger_files(d))
        self._element("acl_entries", 2, part6, acl_dirs and acl_files,
                      tr("an ACL entry for the auditor on every directory and file"))
        # through the ACL, not through the group finance (forbidden)
        reads = (acl_dirs and acl_files and access.get((AUDITOR, "r", ledger_file)) is True
                 and access.get((AUDITOR, "x", f"{LEDGER}/2025")) is True)
        self._element("auditor_reads", 2, part6, reads, tr("the auditor reads the ledgers"))
        unchanged = all(fs.get(p) is not None and (fs[p].owner, fs[p].group) == (d.owner, FINANCE)
                        and fs[p].mode & 0o707 == (0o700 if fs[p].is_dir else 0o600)
                        for p in ledger_dirs() + ledger_files(d))
        self._element("owner_kept", 2, part6, reads and unchanged and access.get((d.outsider, "r", ledger_file)) is False,
                      tr("owner, group and others unchanged"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a default ACL, sudoedit"),
            hash="a77b87c49fd52005",
            description=tr("""
1. On `fileserver`, once part 6 is done: the files that `{owner}` will create in `{ledger}` later
   must be readable by `{auditor}` too, without anybody running `setfacl` again.
2. On `gateway`, `{docwriter}` may edit `{motd}` through sudo, with their own editor, and do nothing
   else as root: write the rule in the file `/etc/sudoers.d/{docwriter}`.
""").format(owner=d.owner, ledger=LEDGER, auditor=AUDITOR, docwriter=DOCWRITER, motd=MOTD)
            + hint(tr("""
**Hint 1.** The default ACL (option `-d`) is in section @@ref:acl@@; `sudoedit` and the form of
its rule are in section @@ref:sudo@@.
"""))
            + hint(tr("""
**Hint 2.**

- A default ACL is set on directories only, and is not passed on to the sub-directories that already
  exist: put it on each of them (`find {ledger} -type d` lists them). It gives nothing on the
  existing files, nor on the directories themselves: that is the work of the ACL of part 6.
- `getfacl {ledger}` must show both `user:{auditor}:r-x` and `default:user:{auditor}:r-x`. Test it:
  create a file with `runuser -u {owner} -- touch {ledger}/test`, read it as `{auditor}`, then
  remove it.
- In the sudo rule, the command is the word `sudoedit` followed by the path of the file. Allowing an
  editor as root (`/usr/bin/vim {motd}`) would give much more: an editor can start a shell.
- `sudo -l -U {docwriter}` must list `sudoedit {motd}` and nothing else.
""").format(ledger=LEDGER, auditor=AUDITOR, owner=d.owner, docwriter=DOCWRITER, motd=MOTD), level=2)
            + hint(tr("""
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`), once part 6 is done:

```
find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +
```

On `gateway`, in a root shell too, `visudo -f /etc/sudoers.d/{docwriter}`:

```
{docwriter} ALL=(root) sudoedit {motd}
```

then `chmod 440 /etc/sudoers.d/{docwriter}`.
""").format(ledger=LEDGER, auditor=AUDITOR, docwriter=DOCWRITER, motd=MOTD), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`): `find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +`
(a default ACL on every directory), and `visudo -f /etc/sudoers.d/{docwriter}`:
`{docwriter} ALL=(root) sudoedit {motd}`, then `chmod 440 /etc/sudoers.d/{docwriter}`.
""").format(ledger=LEDGER, auditor=AUDITOR, docwriter=DOCWRITER, motd=MOTD)),
        )
        self._element("default_acl", 2, bonus, "readable=yes" in functional.get("default_acl", ("", 1))[0],
                      tr("a new file of the ledgers is readable by the auditor"), bonus=True)
        self._element("sudoedit_rule", 2, bonus, only(DOCWRITER, f"sudoedit {MOTD}"),
                      tr("sudoedit of one file, and only that"), bonus=True)


_TRANSLATIONS = {'fr': {
    "Linux accounts: users, groups, sudo and permissions": "Les comptes Linux : utilisateurs, groupes, sudo et permissions",
    """**Contents**
""": """**Sommaire**
""",
    "Accounts and groups": "Comptes et groupes",
    """

Every process runs on behalf of a **user** (a number, the **UID**) and of **groups** (numbers, the
**GIDs**); the files belong to a user and to a group. The names are only a translation, kept in three
text files:

| file | one line per | fields (separated by `:`) |
|------|--------------|---------------------------|
| `/etc/passwd` | account | login, `x`, UID, GID of the primary group, comment (GECOS: the full name), home directory, login shell |
| `/etc/group` | group | name, `x`, GID, the members for whom it is a **supplementary** group |
| `/etc/shadow` | account (root and the group `shadow`: mode 640) | login, password hash, last change, min, max, warn, inactive, expiry (dates in days since 1970-01-01) |

```
omar:x:4001:4001:Omar Haddad:/home/omar:/bin/bash
ops:x:5001:omar,lina
omar:$y$j9T$...$...:20420:0:99999:7:::
```

- UID **0** is root, whatever its name. UIDs below 1000 are **system accounts** (daemons, no human
  behind them); the users start at 1000.
- Each user has a **primary group** (in `/etc/passwd`: the group of the files it creates) and
  **supplementary groups** (in `/etc/group`). On Debian each user gets its own primary group of the
  same name (*user private group*).
- `id omar` shows the UID, the primary group and every group; `getent passwd omar` and
  `getent group ops` read the databases (also when the accounts come from LDAP); `groups omar`.
- The login shell `/usr/sbin/nologin` refuses any interactive login: it is the shell of the system
  accounts.
""": """

Chaque processus s'exécute au nom d'un **utilisateur** (un numéro, l'**UID**) et de **groupes** (des numéros,
les **GID**) ; les fichiers appartiennent à un utilisateur et à un groupe. Les noms ne sont qu'une
traduction, gardée dans trois fichiers texte :

| fichier | une ligne par | champs (séparés par `:`) |
|------|--------------|---------------------------|
| `/etc/passwd` | compte | identifiant, `x`, UID, GID du groupe principal, commentaire (GECOS : le nom complet), répertoire personnel, shell de connexion |
| `/etc/group` | groupe | nom, `x`, GID, les membres pour qui c'est un groupe **secondaire** |
| `/etc/shadow` | compte (root et le groupe `shadow` : mode 640) | identifiant, empreinte du mot de passe, dernier changement, min, max, avertissement, inactivité, expiration (dates en jours depuis le 1970-01-01) |

```
omar:x:4001:4001:Omar Haddad:/home/omar:/bin/bash
ops:x:5001:omar,lina
omar:$y$j9T$...$...:20420:0:99999:7:::
```

- L'UID **0** est root, quel que soit son nom. Les UID inférieurs à 1000 sont des **comptes système**
  (démons, sans humain derrière) ; les utilisateurs commencent à 1000.
- Chaque utilisateur a un **groupe principal** (dans `/etc/passwd` : le groupe des fichiers qu'il crée) et
  des **groupes secondaires** (dans `/etc/group`). Sous Debian, chaque utilisateur reçoit son propre groupe
  principal, du même nom (*user private group*).
- `id omar` montre l'UID, le groupe principal et tous les groupes ; `getent passwd omar` et
  `getent group ops` lisent les bases (aussi quand les comptes viennent de LDAP) ; `groups omar`.
- Le shell de connexion `/usr/sbin/nologin` refuse toute connexion interactive : c'est le shell des comptes
  système.
""",
    "Creating and changing accounts": "Créer et modifier des comptes",
    """

| command | what it does |
|---------|--------------|
| `groupadd -g 5001 ops` | creates a group with a chosen GID |
| `useradd -m -u 4001 -c "Omar Haddad" -s /bin/bash -G ops omar` | creates a user: `-m` creates the home from `/etc/skel` (**not by default** with `useradd`), `-u` the UID, `-g` the primary group, `-G` the supplementary groups, `-s` the shell, `-c` the comment, `-d` the home |
| `adduser omar` | Debian's interactive front end: home, password and full name asked |
| `useradd --system -s /usr/sbin/nologin -d /var/lib/app -m app` | a system account (UID below 1000, no password) |
| `usermod -aG ops omar` | **adds** a supplementary group (`-G` without `-a` **replaces** the list!) |
| `usermod -s /bin/sh omar`, `usermod -c ... omar` | changes the shell, the comment... |
| `gpasswd -a omar ops`, `gpasswd -d omar ops` | adds / removes a member of a group |
| `userdel -r lina` | deletes an account **with** its home and mail spool (without `-r` the home stays) |
| `groupdel ops` | deletes a group |

`/etc/login.defs` holds the defaults (UID ranges, hash method, home creation...). A change of groups
applies to the **next** session of the user: the processes already running keep their groups.
""": """

| commande | ce qu'elle fait |
|---------|--------------|
| `groupadd -g 5001 ops` | crée un groupe avec un GID choisi |
| `useradd -m -u 4001 -c "Omar Haddad" -s /bin/bash -G ops omar` | crée un utilisateur : `-m` crée le répertoire personnel à partir de `/etc/skel` (**pas par défaut** avec `useradd`), `-u` l'UID, `-g` le groupe principal, `-G` les groupes secondaires, `-s` le shell, `-c` le commentaire, `-d` le répertoire personnel |
| `adduser omar` | l'interface interactive de Debian : répertoire personnel, mot de passe et nom complet demandés |
| `useradd --system -s /usr/sbin/nologin -d /var/lib/app -m app` | un compte système (UID inférieur à 1000, sans mot de passe) |
| `usermod -aG ops omar` | **ajoute** un groupe secondaire (`-G` sans `-a` **remplace** la liste !) |
| `usermod -s /bin/sh omar`, `usermod -c ... omar` | change le shell, le commentaire... |
| `gpasswd -a omar ops`, `gpasswd -d omar ops` | ajoute / retire un membre d'un groupe |
| `userdel -r lina` | supprime un compte **avec** son répertoire personnel et sa boîte aux lettres (sans `-r`, le répertoire reste) |
| `groupdel ops` | supprime un groupe |

`/etc/login.defs` contient les valeurs par défaut (plages d'UID, méthode d'empreinte, création du
répertoire personnel...). Un changement de groupes s'applique à la **prochaine** session de l'utilisateur :
les processus déjà lancés gardent leurs groupes.
""",
    "Passwords and account policies": "Mots de passe et politiques de compte",
    """

`/etc/shadow` stores a **hash** of the password, never the password: `$y$` is yescrypt (the default of
Debian 13), `$6$` SHA-512, `$5$` SHA-256, `$1$` MD5 (obsolete). A hash starting with `!` is **locked**;
`*` or `!` alone: no password can ever match.

| command | what it does |
|---------|--------------|
| `passwd omar` | sets the password (asked twice) |
| `echo 'omar:S3cret!' | chpasswd` | sets it without question (scripts) |
| `echo 'omar:S3cret!' | chpasswd -c SHA512` | the same, hashed with SHA-512 (`-c`: the method, `SHA512`, `YESCRYPT`...) |
| `passwd -l omar` or `usermod -L omar` | **locks**: a `!` before the hash, password logins refused (the account and its files stay; an ssh key still works) |
| `passwd -u omar` / `usermod -U omar` | unlocks |
| `chage -l omar` | shows the policy of the account |
| `chage -d 0 omar` (or `passwd -e omar`) | forces a change of password at the next login |
| `chage -M 75 omar` | the password expires 75 days after each change (maximum age) |
| `chage -E 2031-06-30 omar` | the **account** expires that day (`-E -1`: never) |
| `usermod -e 1 omar` | the account expired since 1970: refused at once |

Locking concerns the password, expiry the whole account. To check a password, log in as the user:
`su - omar` from an ordinary user (root is never asked a password).
""": """

`/etc/shadow` stocke une **empreinte** (hash) du mot de passe, jamais le mot de passe : `$y$` est yescrypt
(le défaut de Debian 13), `$6$` SHA-512, `$5$` SHA-256, `$1$` MD5 (obsolète). Une empreinte qui commence par
`!` est **verrouillée** ; `*` ou `!` seul : aucun mot de passe ne peut jamais correspondre.

| commande | ce qu'elle fait |
|---------|--------------|
| `passwd omar` | définit le mot de passe (demandé deux fois) |
| `echo 'omar:S3cret!' | chpasswd` | le définit sans question (scripts) |
| `echo 'omar:S3cret!' | chpasswd -c SHA512` | la même chose, avec une empreinte SHA-512 (`-c` : la méthode, `SHA512`, `YESCRYPT`...) |
| `passwd -l omar` ou `usermod -L omar` | **verrouille** : un `!` devant l'empreinte, connexions par mot de passe refusées (le compte et ses fichiers restent ; une clé ssh fonctionne encore) |
| `passwd -u omar` / `usermod -U omar` | déverrouille |
| `chage -l omar` | montre la politique du compte |
| `chage -d 0 omar` (ou `passwd -e omar`) | force un changement de mot de passe à la prochaine connexion |
| `chage -M 75 omar` | le mot de passe expire 75 jours après chaque changement (âge maximal) |
| `chage -E 2031-06-30 omar` | le **compte** expire ce jour-là (`-E -1` : jamais) |
| `usermod -e 1 omar` | le compte a expiré en 1970 : refusé tout de suite |

Le verrouillage concerne le mot de passe, l'expiration le compte entier. Pour vérifier un mot de passe,
connectez-vous en tant que l'utilisateur : `su - omar` depuis un utilisateur ordinaire (on ne demande
jamais de mot de passe à root).
""",
    "sudo": "sudo",
    """

`sudo command` runs a command as another user (root by default) if the rules allow it; the user types
**their own** password (remembered a few minutes). Every use is logged (`/var/log/auth.log` or the
journal; not in these machines, where no logging daemon runs). The rules are in `/etc/sudoers` and in the files of `/etc/sudoers.d/` (names without dot
nor `~`, mode **0440**). Edit them with **`visudo`** (`visudo -f /etc/sudoers.d/web`): it checks the
syntax before saving, and a broken file locks everybody out of sudo. A file that `visudo -f` creates
gets the mode 0640 (sudo 1.9.16): set the mode yourself, `chmod 440 /etc/sudoers.d/web`. `visudo -c`
checks every file, its syntax and its mode ("bad permissions, should be mode 0440").

```
# who     where = (as whom)        commands
omar      ALL   = (ALL:ALL)        ALL                                 # everything, as anybody
%ops      ALL   = (root)           /usr/bin/systemctl restart apache2  # a group (%), one command
nightly   ALL   = (root) NOPASSWD: /usr/bin/tar                       # without password (scripts)
webmaster ALL   = (root)           sudoedit /etc/issue                 # edit one file, nothing else
```

- Commands are written with their **absolute path**; arguments written after a command must be given
  exactly; a command without arguments allows every argument.
- A command typed without its path is looked up in sudo's own `secure_path` (`/usr/local/sbin` and
  `/usr/local/bin` first). In these machines `systemctl` is a stand-in in `/usr/local/bin`:
  `sudo systemctl ...` runs `/usr/local/bin/systemctl`, which a rule for `/usr/bin/systemctl` does not
  allow. Test a rule with the absolute path: `sudo -l -U lina /usr/bin/systemctl restart apache2`.
- Debian gives every right to the members of the group `sudo` (`%sudo ALL=(ALL:ALL) ALL` in
  `/etc/sudoers`): `usermod -aG sudo omar` makes an administrator.
- `sudoedit file` lets the user edit a copy of the file with their own editor, as themselves; sudo
  writes it back: safer than allowing an editor as root (an editor can start a shell).
- `sudo -l` lists your rights; as root, `sudo -l -U omar` lists those of omar, and
  `sudo -l -U omar /usr/bin/id` tells whether that command is allowed.
- `su - omar` opens a session as omar (the password of omar, or nothing for root); `sudo -i` opens a root
  session with your own password.
""": """

`sudo commande` exécute une commande en tant qu'un autre utilisateur (root par défaut) si les règles le
permettent ; l'utilisateur tape **son propre** mot de passe (retenu quelques minutes). Chaque utilisation est
journalisée (`/var/log/auth.log` ou le journal ; pas dans ces machines, où aucun démon de journalisation ne
tourne). Les règles sont dans `/etc/sudoers` et dans les fichiers de
`/etc/sudoers.d/` (noms sans point ni `~`, mode **0440**). Modifiez-les avec **`visudo`**
(`visudo -f /etc/sudoers.d/web`) : il vérifie la syntaxe avant d'enregistrer, et un fichier cassé prive tout
le monde de sudo. Un fichier que crée `visudo -f` reçoit le mode 0640 (sudo 1.9.16) : réglez le mode
vous-même, `chmod 440 /etc/sudoers.d/web`. `visudo -c` vérifie chaque fichier, sa syntaxe et son mode
(« bad permissions, should be mode 0440 »).

```
# qui     où    = (en tant que qui)  commandes
omar      ALL   = (ALL:ALL)        ALL                                 # tout, en tant que n'importe qui
%ops      ALL   = (root)           /usr/bin/systemctl restart apache2  # un groupe (%), une commande
nightly   ALL   = (root) NOPASSWD: /usr/bin/tar                       # sans mot de passe (scripts)
webmaster ALL   = (root)           sudoedit /etc/issue                 # modifier un fichier, rien d'autre
```

- Les commandes s'écrivent avec leur **chemin absolu** ; les arguments écrits après une commande doivent être
  donnés exactement ; une commande sans arguments autorise tous les arguments.
- Une commande tapée sans son chemin est cherchée dans le `secure_path` de sudo (`/usr/local/sbin` et
  `/usr/local/bin` d'abord). Dans ces machines, `systemctl` est un remplaçant installé dans `/usr/local/bin` :
  `sudo systemctl ...` lance `/usr/local/bin/systemctl`, qu'une règle pour `/usr/bin/systemctl` n'autorise pas.
  Testez une règle avec le chemin absolu : `sudo -l -U lina /usr/bin/systemctl restart apache2`.
- Debian donne tous les droits aux membres du groupe `sudo` (`%sudo ALL=(ALL:ALL) ALL` dans
  `/etc/sudoers`) : `usermod -aG sudo omar` fait un administrateur.
- `sudoedit fichier` laisse l'utilisateur modifier une copie du fichier avec son propre éditeur, sous sa
  propre identité ; sudo la réécrit ensuite : plus sûr que d'autoriser un éditeur en root (un éditeur peut
  lancer un shell).
- `sudo -l` liste vos droits ; en root, `sudo -l -U omar` liste ceux d'omar, et
  `sudo -l -U omar /usr/bin/id` dit si cette commande est autorisée.
- `su - omar` ouvre une session en tant qu'omar (son mot de passe, ou rien pour root) ; `sudo -i` ouvre
  une session root avec votre propre mot de passe.
""",
    "Ownership and permissions": "Propriétaires et permissions",
    """

Each file has an **owner**, a **group** and three sets of rights: for the owner (`u`), the group
(`g`) and the others (`o`). `ls -l` shows them:

```
-rwxr-xr--  1 omar ops  1234 Nov 12 10:00 build.sh
- rwx r-x r--        (type, then owner, group, others)
```

| right | on a file | on a directory |
|-------|-----------|----------------|
| `r` (4) | read the content | list the names (`ls`) |
| `w` (2) | change the content | create, rename, **delete** entries (with `x`) |
| `x` (1) | execute | **enter** it and reach what is inside (`cd`, open a file by its path) |

The system checks only **one** set: the owner's if you are the owner, else the group's if you are in
the group, else the others'. To read `/srv/a/b/file` you need `x` on every directory of the path and
`r` on the file.

| command | effect |
|---------|--------|
| `chmod 754 file` | octal: one digit per set, the sum of r=4, w=2, x=1 (`rwxr-xr--`) |
| `chmod u+x,g-w,o= file` | symbolic: add, remove or set rights of u, g, o, a (all) |
| `chown omar:ops file` | changes the owner and the group (root only) |
| `chgrp ops file` | changes the group (the owner may, to a group they belong to) |
| `chown -R`, `chmod -R` | recursive (careful: `chmod -R 644` removes the `x` of the directories) |
| `find dir -type d -exec chmod 755 {} +` | the directories only (`-type f` for the files) |

Common modes: `644` (a file everybody reads), `600` (private), `755` (a program or a directory
everybody uses), `750` / `640` (owner and group only), `700` (private directory).

A file keeps the **number** of its owner: once the account is deleted, `ls -l` shows a bare UID (`7342`)
in the place of the name, and the next account given that UID would own the file. `find /srv -nouser`
(or `-nogroup`) lists the files whose owner (or group) no longer exists.
""": """

Chaque fichier a un **propriétaire**, un **groupe** et trois ensembles de droits : pour le propriétaire
(`u`), le groupe (`g`) et les autres (`o`). `ls -l` les montre :

```
-rwxr-xr--  1 omar ops  1234 Nov 12 10:00 build.sh
- rwx r-x r--        (type, puis propriétaire, groupe, autres)
```

| droit | sur un fichier | sur un répertoire |
|-------|-----------|----------------|
| `r` (4) | lire le contenu | lister les noms (`ls`) |
| `w` (2) | modifier le contenu | créer, renommer, **supprimer** des entrées (avec `x`) |
| `x` (1) | exécuter | y **entrer** et atteindre ce qu'il contient (`cd`, ouvrir un fichier par son chemin) |

Le système ne vérifie qu'**un seul** ensemble : celui du propriétaire si vous êtes le propriétaire, sinon
celui du groupe si vous êtes dans le groupe, sinon celui des autres. Pour lire `/srv/a/b/file`, il faut `x`
sur chaque répertoire du chemin et `r` sur le fichier.

| commande | effet |
|---------|--------|
| `chmod 754 fichier` | octal : un chiffre par ensemble, la somme de r=4, w=2, x=1 (`rwxr-xr--`) |
| `chmod u+x,g-w,o= fichier` | symbolique : ajoute, retire ou fixe les droits de u, g, o, a (tous) |
| `chown omar:ops fichier` | change le propriétaire et le groupe (root seulement) |
| `chgrp ops fichier` | change le groupe (le propriétaire le peut, vers un groupe dont il fait partie) |
| `chown -R`, `chmod -R` | récursif (attention : `chmod -R 644` retire le `x` des répertoires) |
| `find rep -type d -exec chmod 755 {} +` | les répertoires seulement (`-type f` pour les fichiers) |

Modes courants : `644` (un fichier que tout le monde lit), `600` (privé), `755` (un programme ou un
répertoire que tout le monde utilise), `750` / `640` (propriétaire et groupe seulement), `700` (répertoire
privé).

Un fichier garde le **numéro** de son propriétaire : une fois le compte supprimé, `ls -l` affiche un UID nu
(`7342`) à la place du nom, et le prochain compte qui recevra cet UID possédera le fichier.
`find /srv -nouser` (ou `-nogroup`) liste les fichiers dont le propriétaire (ou le groupe) n'existe plus.
""",
    "Special bits": "Les bits spéciaux",
    """

A fourth octal digit, written first, holds three special bits:

| bit | value | `ls -l` | on a file | on a directory |
|-----|-------|---------|-----------|----------------|
| setuid | 4 | `rws------` | the program runs with the rights of its **owner** (`passwd` writes `/etc/shadow`) | - |
| setgid | 2 | `---rws---` | the program runs with its group | the files created inside get the **group of the directory** (shared directories) |
| sticky | 1 | `------rwt` | - | only the owner of a file (or of the directory) may delete or rename it (`/tmp`) |

```
chmod 2775 /srv/team           # setgid + rwx for owner and group, r-x for the others
chmod 1777 /srv/upload         # sticky + everybody writes
chmod u-s /usr/local/bin/tool  # removes the setuid bit
find / -xdev -perm -4000 -type f 2>/dev/null   # every setuid program
```

A setuid root program is dangerous when it was not written for it: any user runs it as root. Unknown
setuid programs (outside the packages: `/usr/local`, home directories) are a classic sign of
intrusion. A capital `S` or `T` in `ls -l` means the bit is set without the `x` below it.
""": """

Un quatrième chiffre octal, écrit en premier, contient trois bits spéciaux :

| bit | valeur | `ls -l` | sur un fichier | sur un répertoire |
|-----|-------|---------|-----------|----------------|
| setuid | 4 | `rws------` | le programme s'exécute avec les droits de son **propriétaire** (`passwd` écrit `/etc/shadow`) | - |
| setgid | 2 | `---rws---` | le programme s'exécute avec son groupe | les fichiers créés dedans prennent le **groupe du répertoire** (répertoires partagés) |
| sticky | 1 | `------rwt` | - | seul le propriétaire d'un fichier (ou du répertoire) peut le supprimer ou le renommer (`/tmp`) |

```
chmod 2775 /srv/team           # setgid + rwx pour le propriétaire et le groupe, r-x pour les autres
chmod 1777 /srv/upload         # sticky + tout le monde écrit
chmod u-s /usr/local/bin/tool  # retire le bit setuid
find / -xdev -perm -4000 -type f 2>/dev/null   # tous les programmes setuid
```

Un programme setuid root est dangereux quand il n'a pas été écrit pour cela : n'importe quel utilisateur
l'exécute en root. Des programmes setuid inconnus (hors des paquets : `/usr/local`, répertoires personnels)
sont un signe classique d'intrusion. Un `S` ou un `T` majuscule dans `ls -l` signifie que le bit est
positionné sans le `x` en dessous.
""",
    "The umask": "Le umask",
    """

A program creates its files with the mode `666` (files) or `777` (directories), minus the bits of
the **umask** of the process: with a umask `022`, files get `644` and directories `755`; with `077`,
`600` and `700` (private files: nothing for the group nor the others).

- `umask` prints the current value, `umask 077` sets it for the shell and its children;
- for one user, put `umask 077` in their `~/.profile` (login shells: `su - user`, ssh, the console)
  and/or `~/.bashrc` (interactive shells);
- for everybody: `pam_umask` (in `/etc/pam.d/common-session`) sets it at each login, from a `UMASK`
  line of `/etc/login.defs` when there is one. Debian 13's `login.defs` has none: the default is `022`,
  made `002` for a user whose primary group is private (`USERGROUPS_ENAB yes`); root gets `022`.
- `su - user -c umask` shows the value a login of that user gets.
""": """

Un programme crée ses fichiers avec le mode `666` (fichiers) ou `777` (répertoires), moins les bits du
**umask** du processus : avec un umask `022`, les fichiers reçoivent `644` et les répertoires `755` ; avec
`077`, `600` et `700` (des fichiers privés : rien pour le groupe ni pour les autres).

- `umask` affiche la valeur courante, `umask 077` la fixe pour le shell et ses enfants ;
- pour un utilisateur, mettez `umask 077` dans son `~/.profile` (shells de connexion : `su - user`, ssh, la
  console) et/ou son `~/.bashrc` (shells interactifs) ;
- pour tout le monde : `pam_umask` (dans `/etc/pam.d/common-session`) le fixe à chaque connexion, à partir
  d'une ligne `UMASK` de `/etc/login.defs` s'il y en a une. Le `login.defs` de Debian 13 n'en a pas : le
  défaut est `022`, ramené à `002` pour un utilisateur dont le groupe principal est privé
  (`USERGROUPS_ENAB yes`) ; root reçoit `022`.
- `su - user -c umask` montre la valeur que reçoit une connexion de cet utilisateur.
""",
    "Access control lists (ACLs)": "Les listes de contrôle d'accès (ACL)",
    """

When the owner, the group and the others are not enough, an **ACL** adds rights for other named users
or groups (package `acl`). `ls -l` shows a `+` after the mode.

```
setfacl -m u:inspector:r file             # read for the user inspector
setfacl -R -m u:inspector:rX /srv/archive # recursive; X = x only on directories (and files already executable)
setfacl -m g:interns:rx dir               # a group
setfacl -d -m u:inspector:rX /srv/archive # a DEFAULT ACL: inherited by what is created inside later
setfacl -x u:inspector file               # removes an entry; -b removes every ACL
getfacl /srv/archive                      # shows the ACL
```

```
# file: srv/archive
# owner: omar
# group: ops
user::rwx
user:inspector:r-x
group::r-x
mask::r-x
other::---
default:user::rwx
default:user:inspector:r-x
default:group::r-x
default:mask::r-x
default:other::---
```

The **mask** limits every named entry and the group: it is what `ls -l` shows in the place of the
group's rights, and a `chmod g-...` lowers it. A default ACL exists on directories only; the files
created inside receive its entries (still limited by the mode the program asks).
""": """

Quand le propriétaire, le groupe et les autres ne suffisent pas, une **ACL** ajoute des droits pour
d'autres utilisateurs ou groupes nommés (paquet `acl`). `ls -l` affiche un `+` après le mode.

```
setfacl -m u:inspector:r file             # lecture pour l'utilisateur inspector
setfacl -R -m u:inspector:rX /srv/archive # récursif ; X = x seulement sur les répertoires (et les fichiers déjà exécutables)
setfacl -m g:interns:rx dir               # un groupe
setfacl -d -m u:inspector:rX /srv/archive # une ACL PAR DÉFAUT : héritée par ce qui sera créé dedans
setfacl -x u:inspector file               # retire une entrée ; -b retire toute l'ACL
getfacl /srv/archive                      # affiche l'ACL
```

```
# file: srv/archive
# owner: omar
# group: ops
user::rwx
user:inspector:r-x
group::r-x
mask::r-x
other::---
default:user::rwx
default:user:inspector:r-x
default:group::r-x
default:mask::r-x
default:other::---
```

Le **masque** (mask) limite chaque entrée nommée et le groupe : c'est ce que `ls -l` affiche à la place des
droits du groupe, et un `chmod g-...` l'abaisse. Une ACL par défaut n'existe que sur les répertoires ; les
fichiers créés dedans reçoivent ses entrées (toujours limitées par le mode que demande le programme).
""",
    "Checking as another user": "Vérifier en tant qu'un autre utilisateur",
    """

Always test the result from the point of view of the users concerned:

```
su - omar -c 'cat /srv/reports/q3.txt'          # a login of omar (root: no password)
runuser -u omar -- touch /srv/shared/web/test   # one command as omar (root only)
sudo -u omar ls /srv/ledger                     # the same through sudo
id omar                                         # his groups (a new group needs a new session)
namei -l /srv/ledger/2025/ledger.csv            # the rights of every directory of a path
```
""": """

Testez toujours le résultat du point de vue des utilisateurs concernés :

```
su - omar -c 'cat /srv/reports/q3.txt'          # une connexion d'omar (root : sans mot de passe)
runuser -u omar -- touch /srv/shared/web/test   # une commande en tant qu'omar (root seulement)
sudo -u omar ls /srv/ledger                     # la même chose par sudo
id omar                                         # ses groupes (un nouveau groupe demande une nouvelle session)
namei -l /srv/ledger/2025/ledger.csv            # les droits de chaque répertoire d'un chemin
```
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| who is this user | `id user`, `getent passwd user` |
| create a group / a user | `groupadd -g GID name`, `useradd -m -u UID -G g1,g2 -s SHELL name` |
| add a user to a group | `usermod -aG group user` |
| set a password | `passwd user`, `echo 'user:pass' | chpasswd` |
| lock / expire | `usermod -L user`, `chage -E YYYY-MM-DD user`, `chage -d 0 user` |
| delete with the home | `userdel -r user` |
| sudo rules | `visudo -f /etc/sudoers.d/name`, `chmod 440 /etc/sudoers.d/name`, `visudo -c`, `sudo -l -U user` |
| owner and mode | `chown user:group path`, `chmod 640 path`, `chmod g+s,o-rwx dir` |
| setuid programs | `find / -xdev -perm -4000 -type f` |
| umask | `umask 077` in `~/.profile` |
| ACL | `setfacl -m u:user:rX path`, `setfacl -d -m ...`, `getfacl path` |
""": """

| but | commande |
|------|---------|
| qui est cet utilisateur | `id user`, `getent passwd user` |
| créer un groupe / un utilisateur | `groupadd -g GID nom`, `useradd -m -u UID -G g1,g2 -s SHELL nom` |
| ajouter un utilisateur à un groupe | `usermod -aG groupe user` |
| définir un mot de passe | `passwd user`, `echo 'user:pass' | chpasswd` |
| verrouiller / faire expirer | `usermod -L user`, `chage -E AAAA-MM-JJ user`, `chage -d 0 user` |
| supprimer avec le répertoire personnel | `userdel -r user` |
| règles sudo | `visudo -f /etc/sudoers.d/nom`, `chmod 440 /etc/sudoers.d/nom`, `visudo -c`, `sudo -l -U user` |
| propriétaire et mode | `chown user:groupe chemin`, `chmod 640 chemin`, `chmod g+s,o-rwx rep` |
| programmes setuid | `find / -xdev -perm -4000 -type f` |
| umask | `umask 077` dans `~/.profile` |
| ACL | `setfacl -m u:user:rX chemin`, `setfacl -d -m ...`, `getfacl chemin` |
""",
    "Part 1: solution (groups, users, system account).": "Partie 1 : solution (groupes, utilisateurs, compte système).",
    "Part 2: solution (password, policies, lock, deletion; form filled).": "Partie 2 : solution (mot de passe, politiques, verrouillage, suppression ; formulaire rempli).",
    "Part 3: solution (sudo rules).": "Partie 3 : solution (règles sudo).",
    "Part 4: solution (owners and modes; form filled).": "Partie 4 : solution (propriétaires et modes ; formulaire rempli).",
    "Part 5: solution (setgid, sticky, umask, setuid; form filled).": "Partie 5 : solution (setgid, sticky, umask, setuid ; formulaire rempli).",
    "Part 6: solution (ACL for the auditor).": "Partie 6 : solution (ACL pour l'auditeur).",
    "Bonus: solution (the ACL of part 6 and a default ACL, sudoedit rule).": "Bonus : solution (l'ACL de la partie 6 et une ACL par défaut, règle sudoedit).",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (accounts and groups, passwords,
sudo, permissions, special bits, umask, ACLs). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. Nearly everything here (accounts, `/etc`, the files of other users) needs root: the hints say when a
root shell is needed.

Part 3 writes rules of `sudo`, and a file with a mistake in `/etc/sudoers.d/` may stop `sudo` for everybody.
Keep a root shell open while you work on it. If `sudo` no longer works, log in as `root`, password `root`,
in a new terminal: these machines leave that way in for the repair only.

| machine | address | parts | what is already there |
|---------|---------|-------|-----------------------|
| `accounts` | {accounts} | 1, 2 | the accounts `{pw_user}`, `{newhire}`, `{contractor}`, `{leaver}`, `{olduser}`; files in `{orphan_dir}` |
| `gateway` | {gateway} | 3, bonus | the group `{webops}` (members `{m1}`, `{m2}`), the users `{opslead}`, `{archiver}`, `{docwriter}` |
| `fileserver` | {fileserver} | 4, 5, 6, bonus | the groups `{finance}` (`{owner}`, `{member}`) and `{webdev}` (`{member}`, `{outsider}`), the user `{auditor}`, files in `/srv` |

Each part uses its own accounts and files: the parts can be done in any order.

The evaluation tests your work from the point of view of the users: it logs in with passwords, runs
`sudo -l`, reads and writes files as the users of `fileserver` (it creates and removes test files
whose names start with `.sre-probe-`). Use the evaluation button to see your progress.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (comptes et groupes, mots de passe, sudo,
permissions, bits spéciaux, umask, ACL). Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. Presque tout ici (les comptes, `/etc`, les fichiers des autres
utilisateurs) a besoin de root : les indices disent quand un shell root est nécessaire.

La partie 3 écrit des règles de `sudo`, et un fichier avec une erreur dans `/etc/sudoers.d/` peut empêcher
`sudo` de fonctionner pour tout le monde. Gardez un shell root ouvert pendant que vous y travaillez. Si
`sudo` ne marche plus, connectez-vous en `root`, mot de passe `root`, dans un nouveau terminal : ces
machines laissent cet accès pour la réparation seulement.

| machine | adresse | parties | ce qui existe déjà |
|---------|---------|-------|-----------------------|
| `accounts` | {accounts} | 1, 2 | les comptes `{pw_user}`, `{newhire}`, `{contractor}`, `{leaver}`, `{olduser}` ; des fichiers dans `{orphan_dir}` |
| `gateway` | {gateway} | 3, bonus | le groupe `{webops}` (membres `{m1}`, `{m2}`), les utilisateurs `{opslead}`, `{archiver}`, `{docwriter}` |
| `fileserver` | {fileserver} | 4, 5, 6, bonus | les groupes `{finance}` (`{owner}`, `{member}`) et `{webdev}` (`{member}`, `{outsider}`), l'utilisateur `{auditor}`, des fichiers dans `/srv` |

Chaque partie utilise ses propres comptes et fichiers : les parties peuvent être faites dans n'importe quel
ordre.

L'évaluation teste votre travail du point de vue des utilisateurs : elle se connecte avec des mots de passe,
lance `sudo -l`, lit et écrit des fichiers en tant que les utilisateurs de `fileserver` (elle crée et
supprime des fichiers de test dont le nom commence par `.sre-probe-`). Utilisez le bouton d'évaluation pour
voir votre progression.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the forms; `solve_part1` to
`solve_part6` and `solve_bonus` do it one part at a time. The password logins of part 2 are tested
by `/usr/local/sbin/sre_login_probe.py` (`su - user` run as `student` in a pseudo-terminal). The bonus
builds on part 6: its default ACL adds to the ACL of part 6 (the auditor needs its `x` to enter the
directories), so `solve_bonus` applies part 6 as well and fills it too.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
L'état `final` applique toutes les parties et le bonus et remplit les formulaires ; `solve_part1` à
`solve_part6` et `solve_bonus` le font une partie à la fois. Les connexions par mot de passe de la partie 2
sont testées par `/usr/local/sbin/sre_login_probe.py` (`su - user` lancé en tant que `student` dans un
pseudo-terminal). Le bonus s'appuie sur la partie 6 : son ACL par défaut s'ajoute à l'ACL de la partie 6
(l'auditeur a besoin de son `x` pour entrer dans les répertoires), donc `solve_bonus` applique aussi la
partie 6 et la remplit elle aussi.
""",
    "Part 1 - Creating groups and users": "Partie 1 - Créer des groupes et des utilisateurs",
    "Creating groups and users": "Créer des groupes et des utilisateurs",
    """
Sections @@ref:accounts@@ and @@ref:manage@@. On `accounts`, create:

1. the group `{g1}` with the GID **{gid1}**, and the group `{g2}` with the GID **{gid2}**;
2. the user `{u1}`: UID **{uid1}**, full name (comment) **{fullname}**, shell `/bin/bash`, a primary
   group of the same name (the default), member of `{g1}`, and a home directory created from
   `/etc/skel`;
3. the user `{u2}`: UID **{uid2}**, shell `{shell2}`, member of `{g1}` **and** `{g2}`, with a home
   directory created from `/etc/skel`;
4. the **system** account `{svc}` for a daemon: a UID below 1000, the shell `/usr/sbin/nologin`, the
   home directory `{svc_home}` (created), no password.

Check with `id`, `getent passwd`, `getent group` and `ls -la /home`.
""": """
Sections @@ref:accounts@@ et @@ref:manage@@. Sur `accounts`, créez :

1. le groupe `{g1}` avec le GID **{gid1}**, et le groupe `{g2}` avec le GID **{gid2}** ;
2. l'utilisateur `{u1}` : UID **{uid1}**, nom complet (commentaire) **{fullname}**, shell `/bin/bash`, un
   groupe principal du même nom (le défaut), membre de `{g1}`, et un répertoire personnel créé à partir de
   `/etc/skel` ;
3. l'utilisateur `{u2}` : UID **{uid2}**, shell `{shell2}`, membre de `{g1}` **et** de `{g2}`, avec un
   répertoire personnel créé à partir de `/etc/skel` ;
4. le compte **système** `{svc}` pour un démon : un UID inférieur à 1000, le shell `/usr/sbin/nologin`, le
   répertoire personnel `{svc_home}` (créé), sans mot de passe.

Vérifiez avec `id`, `getent passwd`, `getent group` et `ls -la /home`.
""",
    """
**Hint 1.** The table of section @@ref:manage@@ has an example of each command, a system account
included; what a primary group, a supplementary group and a system account are is in section
@@ref:accounts@@.
""": """
**Indice 1.** Le tableau de la section @@ref:manage@@ a un exemple de chaque commande, compte
système compris ; ce que sont un groupe primaire, un groupe supplémentaire et un compte système est
dans la section @@ref:accounts@@.
""",
    """
**Hint 2.**

- Create the groups first: `useradd -G` refuses a group that does not exist
  (`group '...' does not exist`) and creates nothing.
- `useradd` creates no home directory by itself: `-m` is needed for the three accounts, the daemon's
  too.
- A full name has a space: put it between quotes, or `useradd` only prints its usage.
- To correct an account, change it (`usermod -u`, `-c`, `-s`, `-aG`), or delete it with `userdel -r`
  and create it again. `usermod -G` without `-a` replaces the list of the groups.
- `id {u1}` must show the UID, then a primary group named `{u1}`, then the group asked for.
""": """
**Indice 2.**

- Créez d'abord les groupes : `useradd -G` refuse un groupe qui n'existe pas
  (`group '...' does not exist`) et ne crée rien.
- `useradd` ne crée pas de répertoire personnel de lui-même : il faut `-m` pour les trois comptes,
  celui du démon aussi.
- Un nom complet contient une espace : mettez-le entre apostrophes, sinon `useradd` affiche
  seulement son mode d'emploi.
- Pour corriger un compte, modifiez-le (`usermod -u`, `-c`, `-s`, `-aG`), ou supprimez-le avec
  `userdel -r` et recréez-le. `usermod -G` sans `-a` remplace la liste des groupes.
- `id {u1}` doit montrer l'UID, puis un groupe primaire nommé `{u1}`, puis le groupe demandé.
""",
    """
**Hint 3.** On `accounts`, in a root shell (`sudo -i`):

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```
""": """
**Indice 3.** Sur `accounts`, dans un shell root (`sudo -i`) :

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```

`adduser` works too (`adduser --system --home {svc_home} {svc}` for the daemon).
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
groupadd -g {gid1} {g1}
groupadd -g {gid2} {g2}
useradd -m -u {uid1} -c '{fullname}' -s /bin/bash -G {g1} {u1}
useradd -m -u {uid2} -s {shell2} -G {g1},{g2} {u2}
useradd --system -s /usr/sbin/nologin -d {svc_home} -m {svc}
```

`adduser` convient aussi (`adduser --system --home {svc_home} {svc}` pour le démon).
""",
    "the group {g} with its GID": "le groupe {g} avec son GID",
    "{u}: UID, comment, shell, primary group": "{u} : UID, commentaire, shell, groupe principal",
    "{u} in {g}": "{u} dans {g}",
    "{u}: UID and shell": "{u} : UID et shell",
    "{u} in {g1} and {g2}": "{u} dans {g1} et {g2}",
    "the homes, created from /etc/skel": "les répertoires personnels, créés à partir de /etc/skel",
    "the system account of the daemon": "le compte système du démon",
    "Part 2 - Passwords and account policies": "Partie 2 - Mots de passe et politiques de compte",
    """
Section @@ref:passwords@@. On `accounts`, with the existing accounts:

1. give `{pw_user}` the password `{password}`, and make it expire **{max_days}** days after each
   change;
2. `{newhire}` must choose a new password at their next login;
3. the account `{contractor}` must expire on **{expire}**;
4. `{leaver}` has left: their password logins must be refused, but the account and its home stay
   (for the files);
5. `{olduser}` left long ago: delete the account **and** its home directory;
6. the password of `{contractor}` must be stored with **SHA-512** (`$6$`), not with the default method:
   give it a new password of your choice, hashed that way.

Check the logins as `admin`, with `su - {pw_user}`, and not in a root shell: root is never asked a password.
""": """
Section @@ref:passwords@@. Sur `accounts`, avec les comptes existants :

1. donnez à `{pw_user}` le mot de passe `{password}`, et faites-le expirer **{max_days}** jours après chaque
   changement ;
2. `{newhire}` doit choisir un nouveau mot de passe à sa prochaine connexion ;
3. le compte `{contractor}` doit expirer le **{expire}** ;
4. `{leaver}` est parti : ses connexions par mot de passe doivent être refusées, mais le compte et son
   répertoire personnel restent (pour les fichiers) ;
5. `{olduser}` est parti il y a longtemps : supprimez le compte **et** son répertoire personnel ;
6. le mot de passe de `{contractor}` doit être stocké avec une empreinte **SHA-512** (`$6$`), pas avec la
   méthode par défaut : donnez-lui un nouveau mot de passe de votre choix, avec cette empreinte.

Vérifiez les connexions sous le compte `admin`, avec `su - {pw_user}`, et pas dans un shell root : on ne demande
jamais de mot de passe à root.
""",
    """
**Hint 1.** The table of section @@ref:passwords@@ has one line for each of these actions;
deleting an account with its home is in the table of section @@ref:manage@@.
""": """
**Indice 1.** Le tableau de la section @@ref:passwords@@ a une ligne pour chacune de ces actions ;
la suppression d'un compte avec son répertoire personnel est dans le tableau de la section
@@ref:manage@@.
""",
    """
**Hint 2.**

- Two different dates: the maximum age (`-M`) is about the **password**, the expiry date (`-E`)
  about the **account**. `chage -l {pw_user}` and `chage -l {contractor}` show both.
- You do not know the passwords of `{newhire}` and `{leaver}`: check them as root.
  `chage -l {newhire}` must say `password must be changed`; in `getent shadow {leaver}`, the hash
  must start with `!`.
- `getent shadow {contractor}` shows the hash. A later `passwd {contractor}` or a `chpasswd` without
  `-c` puts the default method back (`$y$`).
- `userdel -r` may say that the mail spool is not found: this is no error. Without `-r` the account
  is gone but its home stays: remove that directory yourself.
""": """
**Indice 2.**

- Deux dates différentes : l'âge maximal (`-M`) concerne le **mot de passe**, la date d'expiration
  (`-E`) le **compte**. `chage -l {pw_user}` et `chage -l {contractor}` montrent les deux.
- Vous ne connaissez pas les mots de passe de `{newhire}` et de `{leaver}` : vérifiez-les en root.
  `chage -l {newhire}` doit dire `password must be changed` ; dans `getent shadow {leaver}`,
  l'empreinte doit commencer par `!`.
- `getent shadow {contractor}` montre l'empreinte. Un `passwd {contractor}` ou un `chpasswd` sans
  `-c` lancé après remet la méthode par défaut (`$y$`).
- `userdel -r` peut dire que la boîte aux lettres (*mail spool*) est introuvable : ce n'est pas une
  erreur. Sans `-r`, le compte a disparu mais son répertoire personnel reste : supprimez ce
  répertoire vous-même.
""",
    """
**Hint 3.** On `accounts`, in a root shell (`sudo -i`); the password of `{contractor}` is an example:

```
echo '{pw_user}:{password}' | chpasswd
chage -M {max_days} {pw_user}
chage -d 0 {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```
""": """
**Indice 3.** Sur `accounts`, dans un shell root (`sudo -i`) ; le mot de passe de `{contractor}` est un exemple :

```
echo '{pw_user}:{password}' | chpasswd
chage -M {max_days} {pw_user}
chage -d 0 {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
echo '{pw_user}:{password}' | chpasswd      # or: passwd {pw_user}
chage -M {max_days} {pw_user}
chage -d 0 {newhire}                        # or: passwd -e {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}                         # or: passwd -l {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```

`getent shadow {contractor}` then starts with `{contractor}:$6$`.
""": """
**Solution.** Sur `accounts`, dans un shell root (`sudo -i`) :

```
echo '{pw_user}:{password}' | chpasswd      # ou : passwd {pw_user}
chage -M {max_days} {pw_user}
chage -d 0 {newhire}                        # ou : passwd -e {newhire}
chage -E {expire} {contractor}
echo '{contractor}:{contractor_password}' | chpasswd -c SHA512
usermod -L {leaver}                         # ou : passwd -l {leaver}
userdel -r {olduser}
find {orphan_dir} -nouser
```

`getent shadow {contractor}` commence alors par `{contractor}:$6$`.
""",
    """
Question:

- one file of `{orphan_dir}` belongs to a user that no longer exists: its path @@{{orphan:/.+}}@@
""": """
Question :

- un fichier de `{orphan_dir}` appartient à un utilisateur qui n'existe plus : son chemin @@{{orphan:/.+}}@@
""",
    """
**Hint 1.** The end of section @@ref:perms@@ says what such a file looks like in `ls -l` and
which test of `find` lists it. Run `find` on `{orphan_dir}` and copy the path it prints.
""": """
**Indice 1.** La fin de la section @@ref:perms@@ dit à quoi ressemble un tel fichier dans `ls -l`
et quel test de `find` le trouve. Lancez `find` sur `{orphan_dir}` et copiez le chemin affiché.
""",
    """
**Answer.** `{orphan}`.
""": """
**Réponse.** `{orphan}`.
""",
    "{u} logs in with the password": "{u} se connecte avec le mot de passe",
    "the maximum age of the password": "l'âge maximal du mot de passe",
    "a new password at the next login": "un nouveau mot de passe à la prochaine connexion",
    "the expiry date of the account": "la date d'expiration du compte",
    "the login refused, the account and its home kept": "la connexion refusée, le compte et son répertoire gardés",
    "the old account deleted with its home": "l'ancien compte supprimé avec son répertoire",
    "a file without owner": "un fichier sans propriétaire",
    "a password hashed with SHA-512": "un mot de passe avec une empreinte SHA-512",
    "Part 3 - sudo": "Partie 3 - sudo",
    "Giving rights with sudo": "Donner des droits avec sudo",
    """
Section @@ref:sudo@@. On `gateway`:

1. the members of the group `{webops}` may run `{cmd}` as root, and nothing else;
2. `{opslead}` becomes a full administrator, through the group that Debian provides for that;
3. `{archiver}` (a backup script) may run `{program}` as root **without password**, and nothing else.

Write your rules in files of `/etc/sudoers.d/` with `visudo -f` (in mode 0440), and check everything
with `visudo -c` and `sudo -l -U user`. Test a rule with the absolute path of its command,
`sudo -l -U {m1} {cmd}`: typed without its path, `systemctl` is `/usr/local/bin/systemctl`, the
stand-in of these machines, which the rule does not allow.
""": """
Section @@ref:sudo@@. Sur `gateway` :

1. les membres du groupe `{webops}` peuvent lancer `{cmd}` en root, et rien d'autre ;
2. `{opslead}` devient administrateur complet, par le groupe que Debian prévoit pour cela ;
3. `{archiver}` (un script de sauvegarde) peut lancer `{program}` en root **sans mot de passe**, et rien
   d'autre.

Écrivez vos règles dans des fichiers de `/etc/sudoers.d/` avec `visudo -f` (en mode 0440), et vérifiez le
tout avec `visudo -c` et `sudo -l -U user`. Testez une règle avec le chemin absolu de sa commande,
`sudo -l -U {m1} {cmd}` : tapé sans son chemin, `systemctl` est `/usr/local/bin/systemctl`, le remplaçant
installé dans ces machines, que la règle n'autorise pas.
""",
    """
**Hint 1.** Section @@ref:sudo@@ has an example of each kind of rule (a group and one command, a
command without password), the way to write a rule file with `visudo`, and the group of the
administrators of Debian.
""": """
**Indice 1.** La section @@ref:sudo@@ a un exemple de chaque sorte de règle (un groupe et une seule
commande, une commande sans mot de passe), la façon d'écrire un fichier de règles avec `visudo`, et
le groupe des administrateurs de Debian.
""",
    """
**Hint 2.**

- `User {m1} is not allowed to run sudo` in the answer of `sudo -l -U {m1}`: the `%` before
  `{webops}` is missing (the rule is then about a user of that name), or the name of your file has a
  dot, and sudo ignores it without a word.
- Messages of `visudo -c`: `expected a fully-qualified path name` (the command needs its absolute
  path), `syntax error` (often the `:` after `NOPASSWD`), `bad permissions, should be mode 0440`
  (`chmod` the file).
- Write the arguments of the first command in the rule, up to the name of the service. Without
  arguments the group could restart, or stop, every service.
- `{opslead}` needs no rule file: only a group, **added** to theirs.
""": """
**Indice 2.**

- `User {m1} is not allowed to run sudo` dans la réponse de `sudo -l -U {m1}` : il manque le `%`
  devant `{webops}` (la règle concerne alors un utilisateur de ce nom), ou le nom de votre fichier
  contient un point, et sudo l'ignore sans le dire.
- Messages de `visudo -c` : `expected a fully-qualified path name` (il faut le chemin absolu de la
  commande), `syntax error` (souvent le `:` après `NOPASSWD`),
  `bad permissions, should be mode 0440` (corrigez le mode du fichier avec `chmod`).
- Écrivez dans la règle les arguments de la première commande, jusqu'au nom du service. Sans
  arguments, le groupe pourrait redémarrer, ou arrêter, tous les services.
- `{opslead}` n'a pas besoin de fichier de règles : seulement d'un groupe, **ajouté** aux siens.
""",
    """
**Hint 3.** On `gateway`, in a root shell (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}`:

```
%{webops} ALL=(root) {cmd}
```

and `visudo -f /etc/sudoers.d/{archiver}`:

```
{archiver} ALL=(root) NOPASSWD: {program}
```

then:

```
chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}
usermod -aG sudo {opslead}
visudo -c
sudo -l -U {m1}
sudo -l -U {archiver}
sudo -l -U {opslead}
```
""": """
**Indice 3.** Sur `gateway`, dans un shell root (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}` :

```
%{webops} ALL=(root) {cmd}
```

et `visudo -f /etc/sudoers.d/{archiver}` :

```
{archiver} ALL=(root) NOPASSWD: {program}
```

puis :

```
chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}
usermod -aG sudo {opslead}
visudo -c
sudo -l -U {m1}
sudo -l -U {archiver}
sudo -l -U {opslead}
```
""",
    """
**Solution.** In a root shell (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}`:

```
%{webops} ALL=(root) {cmd}
```

`visudo -f /etc/sudoers.d/{archiver}`:

```
{archiver} ALL=(root) NOPASSWD: {program}
```

then `chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}` (a new file made by `visudo -f` is
0640), `usermod -aG sudo {opslead}`, `visudo -c`, `sudo -l -U {m1}`.
""": """
**Solution.** Dans un shell root (`sudo -i`), `visudo -f /etc/sudoers.d/{webops}` :

```
%{webops} ALL=(root) {cmd}
```

`visudo -f /etc/sudoers.d/{archiver}` :

```
{archiver} ALL=(root) NOPASSWD: {program}
```

puis `chmod 440 /etc/sudoers.d/{webops} /etc/sudoers.d/{archiver}` (un nouveau fichier créé par
`visudo -f` est en 0640), `usermod -aG sudo {opslead}`, `visudo -c`, `sudo -l -U {m1}`.
""",
    "the group may restart its service, and only that": "le groupe peut redémarrer son service, et seulement cela",
    "a full administrator through the group sudo": "un administrateur complet par le groupe sudo",
    "the backup program without password, and only that": "le programme de sauvegarde sans mot de passe, et seulement cela",
    "rule files in mode 0440, visudo -c without error": "fichiers de règles en mode 0440, visudo -c sans erreur",
    "Part 4 - Ownership and permissions": "Partie 4 - Propriétaires et permissions",
    """
Section @@ref:perms@@. On `fileserver` (the group `{finance}` holds `{owner}` and `{member}`; `{outsider}`
is not in it):

1. the directory `{reports}` and its files belong to `{owner}` and to the group `{finance}`; the
   directory is readable and enterable by its owner and its group only (the owner may also write),
   the files readable by the owner and the group, writable by the owner only, nothing for the others;
2. `{deploy}` belongs to `{owner}` and `{finance}`, and may be run by its owner and its group only
   (the owner may also change it), with no right at all for the others;
3. the private key `{key}` must be readable and writable by root only;
4. in the web tree `{public}`, every directory must be `rwxr-xr-x` and every file `rw-r--r--`;
5. `{handouts}` holds files handed out by name: whoever knows the name of a file may open it
   (`{handout}`), but the others must no longer be able to list the directory (`ls {handouts}`).

Check from the point of view of the users, from a root shell (which is not asked for their password):
`su - {member} -c 'cat {report}'`.
""": """
Section @@ref:perms@@. Sur `fileserver` (le groupe `{finance}` contient `{owner}` et `{member}` ;
`{outsider}` n'en fait pas partie) :

1. le répertoire `{reports}` et ses fichiers appartiennent à `{owner}` et au groupe `{finance}` ; le
   répertoire peut être lu et traversé par son propriétaire et son groupe seulement (le propriétaire peut
   aussi y écrire), les fichiers peuvent être lus par le propriétaire et le groupe, modifiés par le
   propriétaire seulement, rien pour les autres ;
2. `{deploy}` appartient à `{owner}` et à `{finance}`, et peut être exécuté par son propriétaire et son
   groupe seulement (le propriétaire peut aussi le modifier), sans aucun droit pour les autres ;
3. la clé privée `{key}` doit pouvoir être lue et modifiée par root seulement ;
4. dans l'arborescence web `{public}`, chaque répertoire doit être `rwxr-xr-x` et chaque fichier
   `rw-r--r--` ;
5. `{handouts}` contient des fichiers donnés par leur nom : quiconque connaît le nom d'un fichier peut
   l'ouvrir (`{handout}`), mais les autres ne doivent plus pouvoir lister le répertoire (`ls {handouts}`).

Vérifiez du point de vue des utilisateurs, depuis un shell root (à qui on ne demande pas leur mot de passe) :
`su - {member} -c 'cat {report}'`.
""",
    """
**Hint 1.** The meaning of `r`, `w` and `x` on a file and on a directory is in the first table of
section @@ref:perms@@, the commands (`chown`, `chmod`, `find ... -exec chmod`) in the second one;
how to test as another user is in section @@ref:check@@.
""": """
**Indice 1.** Le sens de `r`, `w` et `x` sur un fichier et sur un répertoire est dans le premier
tableau de la section @@ref:perms@@, les commandes (`chown`, `chmod`, `find ... -exec chmod`) dans
le second ; la façon de tester en tant qu'un autre utilisateur est dans la section @@ref:check@@.
""",
    """
**Hint 2.**

- A directory and its files need different modes: a directory without `x` can no longer be entered,
  a file with `x` becomes a program. So no single `chmod -R`: treat the directories, then the files.
- In the symbolic form, `=` sets exactly the rights you write and removes the others: `o=` leaves
  nothing to the others.
- Do not test as root, who reads everything: from the root shell, `su - user -c '...'`. A refusal shows as
  `Permission denied`.
- For `{handouts}`, only one right of the others changes. Afterwards, as `{outsider}`,
  `ls {handouts}` must be refused and `cat {handout}` must still work.
""": """
**Indice 2.**

- Un répertoire et ses fichiers demandent des modes différents : on ne peut plus entrer dans un
  répertoire sans `x`, et un fichier avec `x` devient un programme. Donc pas de `chmod -R` unique :
  traitez les répertoires, puis les fichiers.
- Dans la forme symbolique, `=` donne exactement les droits écrits et retire les autres : `o=` ne
  laisse rien aux autres.
- Ne testez pas en root, qui lit tout : depuis le shell root, `su - utilisateur -c '...'`. Un refus s'affiche
  `Permission denied`.
- Pour `{handouts}`, un seul droit des autres change. Ensuite, en tant que `{outsider}`,
  `ls {handouts}` doit être refusé et `cat {handout}` doit encore marcher.
""",
    """
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
chown -R {owner}:{finance} {reports}
chmod u=rwx,g=rx,o= {reports}
chmod u=rw,g=r,o= {reports}/*
chown {owner}:{finance} {deploy}
chmod u=rwx,g=rx,o= {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```
""": """
**Indice 3.** Sur `fileserver`, dans un shell root (`sudo -i`) :

```
chown -R {owner}:{finance} {reports}
chmod u=rwx,g=rx,o= {reports}
chmod u=rw,g=r,o= {reports}/*
chown {owner}:{finance} {deploy}
chmod u=rwx,g=rx,o= {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
chown -R {owner}:{finance} {reports}
chmod 750 {reports}
chmod 640 {reports}/*
chown {owner}:{finance} {deploy}
chmod 750 {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```

The others keep `x` on `{handouts}` and lose `r`: they open `{handout}` by its name, and `ls {handouts}`
answers `Permission denied`.
""": """
**Solution.** Sur `fileserver`, dans un shell root (`sudo -i`) :

```
chown -R {owner}:{finance} {reports}
chmod 750 {reports}
chmod 640 {reports}/*
chown {owner}:{finance} {deploy}
chmod 750 {deploy}
chmod 600 {key}
find {public} -type d -exec chmod 755 {{}} +
find {public} -type f -exec chmod 644 {{}} +
chmod o=x {handouts}
```

Les autres gardent `x` sur `{handouts}` et perdent `r` : ils ouvrent `{handout}` par son nom, et
`ls {handouts}` répond `Permission denied`.
""",
    """
Question:

- the octal form of `rwxr-x---`: @@{octal:[0-7]+}@@
""": """
Question :

- la forme octale de `rwxr-x---` : @@{octal:[0-7]+}@@
""",
    """
**Hint 1.** Cut the nine characters into three sets of three (owner, group, others). Each set
gives one digit, the sum of the values written after `r`, `w` and `x` in the first table of section
@@ref:perms@@; a `-` counts 0. `stat -c %a file` prints the octal mode of a file: use it to check
your method.
""": """
**Indice 1.** Coupez les neuf caractères en trois groupes de trois (propriétaire, groupe, autres).
Chacun donne un chiffre, la somme des valeurs écrites après `r`, `w` et `x` dans le premier tableau
de la section @@ref:perms@@ ; un `-` compte 0. `stat -c %a fichier` affiche le mode octal d'un
fichier : servez-vous-en pour vérifier votre méthode.
""",
    """
**Answer.** 750.
""": """
**Réponse.** 750.
""",
    "the directory of the reports": "le répertoire des rapports",
    "the reports themselves": "les rapports eux-mêmes",
    "the group reads without writing, the others cannot read": "le groupe lit sans écrire, les autres ne peuvent pas lire",
    "the script run by its owner and its group only": "le script exécuté par son propriétaire et son groupe seulement",
    "the private key": "la clé privée",
    "the web tree: directories 755, files 644": "l'arborescence web : répertoires 755, fichiers 644",
    "a mode in octal": "un mode en octal",
    "a directory the others enter but cannot list": "un répertoire où les autres entrent sans pouvoir le lister",
    "Part 5 - Special bits and umask": "Partie 5 - Bits spéciaux et umask",
    "Special bits and umask": "Bits spéciaux et umask",
    """
Sections @@ref:special@@ and @@ref:umask@@. On `fileserver` (the group `{webdev}` holds `{member}` and
`{outsider}`):

1. `{shared}` is the shared directory of `{webdev}`: its members, and only them, may work in it, and
   every file created inside must belong to the group `{webdev}` whoever creates it;
2. in `{dropbox}` everybody may drop files, but nobody may delete or rename the files of others;
3. the files that `{outsider}` creates must be `{file_mode}` and its directories `{dir_mode}` (a umask),
   in every login of `{outsider}`;
4. an intruder left a **setuid root** program in a directory of programs: find it, and remove its
   setuid bit (keep the file, for the investigation).
""": """
Sections @@ref:special@@ et @@ref:umask@@. Sur `fileserver` (le groupe `{webdev}` contient `{member}` et
`{outsider}`) :

1. `{shared}` est le répertoire partagé de `{webdev}` : ses membres, et eux seuls, peuvent y travailler, et
   chaque fichier créé dedans doit appartenir au groupe `{webdev}`, quel que soit son créateur ;
2. dans `{dropbox}`, tout le monde peut déposer des fichiers, mais personne ne peut supprimer ni renommer les
   fichiers des autres ;
3. les fichiers que crée `{outsider}` doivent être en `{file_mode}` et ses répertoires en `{dir_mode}` (un
   umask), dans toutes les connexions de `{outsider}` ;
4. un intrus a laissé un programme **setuid root** dans un répertoire de programmes : trouvez-le, et retirez
   son bit setuid (gardez le fichier, pour l'enquête).
""",
    """
**Hint 1.** The three special bits, their values and the command that lists the setuid programs
are in section @@ref:special@@; the umask and the file where to put it for one user in section
@@ref:umask@@.
""": """
**Indice 1.** Les trois bits spéciaux, leurs valeurs et la commande qui liste les programmes setuid
sont dans la section @@ref:special@@ ; l'umask et le fichier où le mettre pour un seul utilisateur
dans la section @@ref:umask@@.
""",
    """
**Hint 2.**

- `ls -ld {shared} {dropbox}` must show an `s` in the rights of the group for the first one, a `t`
  at the very end for the second one. A capital `S` or `T` means that the `x` below is missing.
- The setgid bit passes on the group **of the directory**: give the directory to `{webdev}` first.
  Test it with `su - {member} -c 'touch {shared}/test'`, then `ls -l {shared}`.
- The umask is what is **removed**: compare the mode wanted for the directories with `rwxrwxrwx`,
  set by set. Typed in your own terminal it only changes your shell: write it in the file read at
  each login of `{outsider}`, then check with `su - {outsider} -c umask`.
- The list of setuid programs has about twenty names. `dpkg -S path` names the package a program
  comes from; for the one of the intruder it answers `no path found matching pattern`.
""": """
**Indice 2.**

- `ls -ld {shared} {dropbox}` doit montrer un `s` dans les droits du groupe pour le premier, un `t`
  tout à la fin pour le second. Un `S` ou un `T` majuscule veut dire que le `x` en dessous manque.
- Le bit setgid transmet le groupe **du répertoire** : donnez d'abord le répertoire à `{webdev}`.
  Testez avec `su - {member} -c 'touch {shared}/test'`, puis `ls -l {shared}`.
- L'umask est ce qu'on **retire** : comparez le mode voulu pour les répertoires à `rwxrwxrwx`,
  groupe de trois par groupe de trois. Tapé dans votre terminal, il ne change que votre shell :
  écrivez-le dans le fichier lu à chaque connexion de `{outsider}`, puis vérifiez avec
  `su - {outsider} -c umask`.
- La liste des programmes setuid a une vingtaine de noms. `dpkg -S chemin` donne le paquet dont
  vient un programme ; pour celui de l'intrus, il répond `no path found matching pattern`.
""",
    """
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile
```

Then list the setuid programs with the package of each one:

```
find / -xdev -perm -4000 -type f -exec dpkg -S {{}} \\; 2>&1
```

and run `chmod u-s` on the path that no package holds.
""": """
**Indice 3.** Sur `fileserver`, dans un shell root (`sudo -i`) :

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile
```

Puis listez les programmes setuid avec le paquet de chacun :

```
find / -xdev -perm -4000 -type f -exec dpkg -S {{}} \\; 2>&1
```

et lancez `chmod u-s` sur le chemin qu'aucun paquet ne contient.
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile    # su - {outsider} -c umask: 0{umask}
find / -xdev -perm -4000 -type f 2>/dev/null     # {suid} is not from a package
chmod u-s {suid}
```
""": """
**Solution.** Sur `fileserver`, dans un shell root (`sudo -i`) :

```
chgrp {webdev} {shared}
chmod 2770 {shared}
chmod 1777 {dropbox}
echo 'umask {umask}' >> /home/{outsider}/.profile    # su - {outsider} -c umask : 0{umask}
find / -xdev -perm -4000 -type f 2>/dev/null     # {suid} ne vient pas d'un paquet
chmod u-s {suid}
```
""",
    """
The path of the setuid program you found: @@{suid:/.+}@@
""": """
Le chemin du programme setuid que vous avez trouvé : @@{suid:/.+}@@
""",
    """
**Hint 1.** It is a line printed by the `find ... -perm -4000` of section @@ref:special@@, which
also says in which places such a program is suspect. Give its full path.
""": """
**Indice 1.** C'est une ligne affichée par le `find ... -perm -4000` de la section @@ref:special@@,
qui dit aussi à quels endroits un tel programme est suspect. Donnez son chemin complet.
""",
    """
**Answer.** `{suid}`.
""": """
**Réponse.** `{suid}`.
""",
    "the shared directory: group, setgid, no access for the others": "le répertoire partagé : groupe, setgid, aucun accès pour les autres",
    "a file created by a member gets the group, the others stay out": "un fichier créé par un membre prend le groupe, les autres restent dehors",
    "the drop directory: sticky bit, everybody writes": "le répertoire de dépôt : bit sticky, tout le monde écrit",
    "everybody drops files, nobody deletes the files of others": "tout le monde dépose des fichiers, personne ne supprime ceux des autres",
    "the umask of {u}": "le umask de {u}",
    "the setuid bit removed, the file kept": "le bit setuid retiré, le fichier gardé",
    "the setuid program found": "le programme setuid trouvé",
    "Part 6 - Access control lists": "Partie 6 - Listes de contrôle d'accès",
    "An ACL for the auditor": "Une ACL pour l'auditeur",
    """
Section @@ref:acl@@. On `fileserver`, `{ledger}` belongs to `{owner}` and `{finance}` (directories
`rwxr-x---`, files `rw-r-----`). The user `{auditor}` must be able to read everything in it (and to
enter every directory), without being added to `{finance}` and without changing the owner, the group
or the permissions of the others. `{outsider}` must still be kept out.
""": """
Section @@ref:acl@@. Sur `fileserver`, `{ledger}` appartient à `{owner}` et à `{finance}` (répertoires
`rwxr-x---`, fichiers `rw-r-----`). L'utilisateur `{auditor}` doit pouvoir tout y lire (et entrer dans
chaque répertoire), sans être ajouté à `{finance}` et sans changer le propriétaire, le groupe ni les
permissions des autres. `{outsider}` doit toujours rester dehors.
""",
    """
**Hint 1.** Section @@ref:acl@@ has the recursive command, with the difference between `x` and
`X`, and an example of the output of `getfacl`; the tests as another user are in section
@@ref:check@@.
""": """
**Indice 1.** La section @@ref:acl@@ a la commande récursive, avec la différence entre `x` et `X`,
et un exemple de la sortie de `getfacl` ; les tests en tant qu'un autre utilisateur sont dans la
section @@ref:check@@.
""",
    """
**Hint 2.**

- Every directory **and** every file needs the entry. On `{ledger}` alone it lets `{auditor}` list
  that directory, but the files and the sub-directories still answer `Permission denied`.
- `getfacl` must show `user:{auditor}:r-x` on the directories and `user:{auditor}:r--` on the files.
  With a small `x` in the command, the data files would become executable for `{auditor}`.
- The owner, the group and the nine letters of `ls -l` must be as before, with a `+` after them. A
  `chmod` on the group's rights now changes the mask, so do not use it here.
- `setfacl -R -b {ledger}` removes every ACL if you want to start again.
""": """
**Indice 2.**

- Il faut l'entrée sur chaque répertoire **et** sur chaque fichier. Sur `{ledger}` seul, elle permet
  à `{auditor}` de lister ce répertoire, mais les fichiers et les sous-répertoires répondent encore
  `Permission denied`.
- `getfacl` doit montrer `user:{auditor}:r-x` sur les répertoires et `user:{auditor}:r--` sur les
  fichiers. Avec un petit `x` dans la commande, les fichiers de données deviendraient exécutables
  pour `{auditor}`.
- Le propriétaire, le groupe et les neuf lettres de `ls -l` doivent être les mêmes qu'avant, suivis
  d'un `+`. Un `chmod` sur les droits du groupe modifie maintenant le masque : ne l'utilisez pas
  ici.
- `setfacl -R -b {ledger}` retire toutes les ACL si vous voulez recommencer.
""",
    """
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`):

```
setfacl -R -m u:{auditor}:rX {ledger}
getfacl {ledger} {ledger}/2025/ledger.csv
su - {auditor} -c 'cat {ledger}/2025/ledger.csv'
```
""": """
**Indice 3.** Sur `fileserver`, dans un shell root (`sudo -i`) :

```
setfacl -R -m u:{auditor}:rX {ledger}
getfacl {ledger} {ledger}/2025/ledger.csv
su - {auditor} -c 'cat {ledger}/2025/ledger.csv'
```
""",
    """
**Solution.** In a root shell (`sudo -i`): `setfacl -R -m u:{auditor}:rX {ledger}`, then
`getfacl {ledger}/2025/ledger.csv` and `su - {auditor} -c 'cat {ledger}/2025/ledger.csv'`.
""": """
**Solution.** Dans un shell root (`sudo -i`) : `setfacl -R -m u:{auditor}:rX {ledger}`, puis
`getfacl {ledger}/2025/ledger.csv` et `su - {auditor} -c 'cat {ledger}/2025/ledger.csv'`.
""",
    "an ACL entry for the auditor on every directory and file": "une entrée d'ACL pour l'auditeur sur chaque répertoire et chaque fichier",
    "the auditor reads the ledgers": "l'auditeur lit les registres",
    "owner, group and others unchanged": "propriétaire, groupe et autres inchangés",
    "Bonus": "Bonus",
    "Bonus: a default ACL, sudoedit": "Bonus : une ACL par défaut, sudoedit",
    """
1. On `fileserver`, once part 6 is done: the files that `{owner}` will create in `{ledger}` later
   must be readable by `{auditor}` too, without anybody running `setfacl` again.
2. On `gateway`, `{docwriter}` may edit `{motd}` through sudo, with their own editor, and do nothing
   else as root: write the rule in the file `/etc/sudoers.d/{docwriter}`.
""": """
1. Sur `fileserver`, une fois la partie 6 faite : les fichiers que `{owner}` créera plus tard dans
   `{ledger}` doivent eux aussi pouvoir être lus par `{auditor}`, sans que personne ne relance `setfacl`.
2. Sur `gateway`, `{docwriter}` peut modifier `{motd}` par sudo, avec son propre éditeur, et ne rien faire
   d'autre en root : écrivez la règle dans le fichier `/etc/sudoers.d/{docwriter}`.
""",
    """
**Hint 1.** The default ACL (option `-d`) is in section @@ref:acl@@; `sudoedit` and the form of
its rule are in section @@ref:sudo@@.
""": """
**Indice 1.** L'ACL par défaut (option `-d`) est dans la section @@ref:acl@@ ; `sudoedit` et la
forme de sa règle sont dans la section @@ref:sudo@@.
""",
    """
**Hint 2.**

- A default ACL is set on directories only, and is not passed on to the sub-directories that already
  exist: put it on each of them (`find {ledger} -type d` lists them). It gives nothing on the
  existing files, nor on the directories themselves: that is the work of the ACL of part 6.
- `getfacl {ledger}` must show both `user:{auditor}:r-x` and `default:user:{auditor}:r-x`. Test it:
  create a file with `runuser -u {owner} -- touch {ledger}/test`, read it as `{auditor}`, then
  remove it.
- In the sudo rule, the command is the word `sudoedit` followed by the path of the file. Allowing an
  editor as root (`/usr/bin/vim {motd}`) would give much more: an editor can start a shell.
- `sudo -l -U {docwriter}` must list `sudoedit {motd}` and nothing else.
""": """
**Indice 2.**

- Une ACL par défaut ne se met que sur des répertoires, et ne se transmet pas aux sous-répertoires
  qui existent déjà : mettez-la sur chacun d'eux (`find {ledger} -type d` les liste). Elle ne donne
  rien sur les fichiers existants, ni sur les répertoires eux-mêmes : c'est le rôle de l'ACL de la
  partie 6.
- `getfacl {ledger}` doit montrer à la fois `user:{auditor}:r-x` et `default:user:{auditor}:r-x`.
  Testez : créez un fichier avec `runuser -u {owner} -- touch {ledger}/test`, lisez-le en tant que
  `{auditor}`, puis supprimez-le.
- Dans la règle sudo, la commande est le mot `sudoedit` suivi du chemin du fichier. Autoriser un
  éditeur en root (`/usr/bin/vim {motd}`) donnerait beaucoup plus : un éditeur peut lancer un shell.
- `sudo -l -U {docwriter}` doit afficher `sudoedit {motd}` et rien d'autre.
""",
    """
**Hint 3.** On `fileserver`, in a root shell (`sudo -i`), once part 6 is done:

```
find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +
```

On `gateway`, in a root shell too, `visudo -f /etc/sudoers.d/{docwriter}`:

```
{docwriter} ALL=(root) sudoedit {motd}
```

then `chmod 440 /etc/sudoers.d/{docwriter}`.
""": """
**Indice 3.** Sur `fileserver`, dans un shell root (`sudo -i`), une fois la partie 6 faite :

```
find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +
```

Sur `gateway`, dans un shell root aussi, `visudo -f /etc/sudoers.d/{docwriter}` :

```
{docwriter} ALL=(root) sudoedit {motd}
```

puis `chmod 440 /etc/sudoers.d/{docwriter}`.
""",
    """
**Solution.** In a root shell (`sudo -i`): `find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +`
(a default ACL on every directory), and `visudo -f /etc/sudoers.d/{docwriter}`:
`{docwriter} ALL=(root) sudoedit {motd}`, then `chmod 440 /etc/sudoers.d/{docwriter}`.
""": """
**Solution.** Dans un shell root (`sudo -i`) :
`find {ledger} -type d -exec setfacl -d -m u:{auditor}:rX {{}} +` (une ACL par défaut sur chaque répertoire),
et `visudo -f /etc/sudoers.d/{docwriter}` : `{docwriter} ALL=(root) sudoedit {motd}`, puis
`chmod 440 /etc/sudoers.d/{docwriter}`.
""",
    "a new file of the ledgers is readable by the auditor": "un nouveau fichier des registres peut être lu par l'auditeur",
    "sudoedit of one file, and only that": "sudoedit d'un fichier, et seulement cela",
}}
