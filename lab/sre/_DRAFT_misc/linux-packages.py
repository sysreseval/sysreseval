"""Linux administration 5: Debian packages with dpkg and APT.

Six machines on ``lan``, on the Debian 13 base image (no systemd), with no Internet access: the
sources of the image are disabled at start, and a company repository plays the part of the Debian
mirrors.  Every package of the lab is built at start inside the machines (``lib/debpkg.py``:
``dpkg-deb --build``), with names, versions and contents drawn from ``Data``:

- ``query``: four company packages installed, questions answered with ``dpkg`` (part 1, a form);
- ``localdeb``: two ``.deb`` files in ``/root/pkgs``, one depending on the other, to install (part 2);
  a package of one's own to build with ``dpkg-deb`` (bonus);
- ``mirror``: the company repository, a signed flat repository served by nginx at
  ``http://mirror/debian/`` with its public key at ``http://mirror/repo-key.asc`` (no work there);
- ``client``: the repository to configure with its key (``Signed-By``), a package to install whose
  dependency comes in marked automatic (part 3), a pin priority (bonus);
- ``upgrade``: the repository already configured and three packages installed: one to upgrade, one to
  hold, one to put back to an older version (part 4);
- ``cleanup``: packages to remove keeping their configuration, to purge, and an orphaned library
  (part 5).

Points: part 1 = 6 (a form), part 2 = 5, part 3 = 6, part 4 = 6, part 5 = 6, total 29; bonus 4 (a package
built, a pin priority).  The pin of the bonus applies to the repository of part 3, so ``solve_bonus``
configures part 3 too and fills its points.

Each instance draws (rule 16): the four packages of ``query`` with their versions, the standard command of
part 1 (``STD_COMMANDS``, the paths ``dpkg -S`` knows in base13 1.38), the library of part 2, the roles of
the three packages of part 4 (held, upgraded, put back) with their versions and the target, the two
packages of part 5 that are removed and purged, the pin priority of the bonus.  A project started before
these draws keeps the values that were fixed then (the defaults of ``Data``).

The state ``final`` (and one ``solve_<part>`` state per part) applies the reference solution;
every question ends with its solution, shown to the instructor only.
"""

import posixpath
import random
import secrets
from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import Dict, List

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from debpkg import (
    DebPackage,
    build_cmd,
    dpkg_query_cmd,
    is_trusted_without_check,
    package_entries,
    parse_apt_marks,
    parse_dpkg_query,
    parse_sources,
    repository_cmds,
)
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from sysadmin import LOGIN_SHELL, install_tree, lock_root_password, marked_cmd, norm, parse_marked, same

default_language = "en"
tr = make_tr(default_language)

title = tr("Debian packages: dpkg and APT",
           fr="Les paquets Debian : dpkg et APT")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("query", "localdeb", "mirror", "client", "upgrade", "cleanup")
APT_MACHINES = ("query", "localdeb", "client", "upgrade", "cleanup")
BUILD_ROOT = "/var/tmp/sre-debs"
LOCAL_DEBS = "/root/pkgs"
REPO_DIR = "/var/www/html/debian"
REPO_KEY = "/var/www/html/repo-key.asc"
REPO_URL = "http://mirror/debian/"
KEY_URL = "http://mirror/repo-key.asc"
DISABLED_SOURCES = "/etc/apt/sources-disabled"
SSH_PACKAGE = "openssh-client"
# part 1: a command of a Debian package of the image, its path as dpkg -S knows it (measured on base13 1.38);
# /usr/bin/ssh, the example of the course, is only the default of the projects started before the draw
STD_COMMANDS = {"/usr/bin/ssh": SSH_PACKAGE, "/usr/bin/xz": "xz-utils", "/usr/bin/getfacl": "acl",
                "/usr/bin/sha256sum": "coreutils", "/usr/bin/dig": "bind9-dnsutils", "/usr/sbin/nft": "nftables",
                "/usr/bin/ping": "iputils-ping", "/usr/bin/host": "bind9-host", "/usr/sbin/sshd": "openssh-server",
                "/usr/sbin/ip": "iproute2"}
STD_DRAWN = tuple(p for p in STD_COMMANDS if p != "/usr/bin/ssh")
# part 2: the library the local package needs
LIB_DEFAULT = "corp-libgreet"
LIB_POOL = ("corp-libgreet", "corp-libtext", "corp-libmsg", "corp-libwords", "corp-libphrase", "corp-libvoice")
QUERY_POOL = (("corp-backup", "bkctl"), ("corp-monitor", "monctl"), ("corp-inventory", "invctl"),
              ("corp-ticket", "tktctl"), ("corp-wiki", "wikictl"), ("corp-vpn", "vpnctl"))
# part 3: the client
TOOLS, COMMON = "corp-tools", "corp-common"
# part 4: three packages on the mirror, each with a role drawn: held at the version it starts with, upgraded
# to its newest version, put back from its newest to an older one; the defaults (the roles and versions of the
# projects started before the draw) are corp-agent 2.0 held, corp-cli 1.0 upgraded, corp-db 3.2 back to 3.1
ROLE_PACKAGES = ("corp-agent", "corp-cli", "corp-db")
AGENT_VERSIONS = ("2.0", "2.1")
CLI_VERSIONS = ("1.0", "1.1", "1.2")
DB_VERSIONS = ("3.0", "3.1", "3.2")
DB_TARGET = "3.1"
VERSION_MAJORS = range(5, 10)   # the drawn versions: 5.x to 9.x, never a version of the course (1.0, 3.5, 4.2, 4.7)
# part 5: the cleanup machine; the two packages with a conffile are drawn, the first removed, the second purged
LEGACY, OLD, VIEWER, LIBVIEW, KEEP = "corp-legacy", "corp-old", "corp-viewer", "corp-libview", "corp-keep"
CONF_POOL = ("corp-legacy", "corp-old", "corp-report", "corp-print", "corp-fax", "corp-scan")
# the bonus: the pin priority, never 500 (a repository), 990 (a target release), 1000 nor the 700 of the course
PRIORITIES = tuple(p for p in range(600, 990, 10) if p != 700)
HELLO = "corp-hello"
HELLO_BIN = "/usr/local/bin/corp-hello"
REPO_ORIGIN = "http://mirror/debian"   # how apt-cache policy names the repository (no trailing slash)


def _script(text: str) -> str:
    return "#!/bin/sh\n" + text + "\n"


def _package_name(value) -> str:
    """The package name of a typed answer: ``name``, ``name: /path`` pasted from ``dpkg -S``, or a
    ``Depends: name (>= version)`` line pasted from ``dpkg -s`` / ``dpkg -I``."""
    typed = norm(value)
    if typed.lower().startswith("depends:"):
        typed = typed[len("depends:"):]
    typed = typed.split(":")[0].strip()
    return typed.split()[0] if typed else ""


# ---------------------------------------------------------------------------
# Data and the packages drawn from it
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    query_names: List[str] = field(default_factory=list)
    query_commands: List[str] = field(default_factory=list)
    query_versions: List[str] = field(default_factory=list)
    greet_version: str = ""
    libgreet_version: str = ""
    greet_build: str = ""
    tools_version: str = ""
    hello_version: str = ""
    # the draws of rule 16 (2026-12-19); the defaults are the values fixed before, kept by running projects
    std_command: str = "/usr/bin/ssh"
    lib_name: str = LIB_DEFAULT
    held_pkg: str = "corp-agent"
    upgraded_pkg: str = "corp-cli"
    downgraded_pkg: str = "corp-db"
    held_versions: List[str] = field(default_factory=lambda: list(AGENT_VERSIONS))
    upgraded_versions: List[str] = field(default_factory=lambda: list(CLI_VERSIONS))
    downgraded_versions: List[str] = field(default_factory=lambda: list(DB_VERSIONS))
    downgrade_target: str = DB_TARGET
    removed_pkg: str = LEGACY
    purged_pkg: str = OLD
    priority: int = 900

    @classmethod
    def generate(cls):
        d = cls()
        picked = random.sample(QUERY_POOL, 4)
        d.query_names = [p[0] for p in picked]
        d.query_commands = [p[1] for p in picked]
        d.query_versions = [f"{random.randint(1, 4)}.{random.randint(0, 9)}.{random.randint(0, 20)}" for _ in picked]
        d.greet_version = f"2.{random.randint(0, 9)}"
        d.libgreet_version = f"1.{random.randint(0, 9)}"
        d.greet_build = secrets.token_hex(4)
        d.tools_version = f"1.{random.randint(1, 9)}"
        d.hello_version = f"0.{random.randint(1, 9)}"
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        (d.ips.query, d.ips.localdeb, d.ips.mirror, d.ips.client, d.ips.upgrade,
         d.ips.cleanup) = random_ipv4s(d.nets.lan, 6)
        d.std_command = random.choice(STD_DRAWN)
        d.lib_name = random.choice(LIB_POOL)
        d.held_pkg, d.upgraded_pkg, d.downgraded_pkg = random.sample(ROLE_PACKAGES, 3)
        majors = random.sample(VERSION_MAJORS, 3)
        d.held_versions, d.upgraded_versions, d.downgraded_versions = (
            [f"{major}.{minor}" for minor in sorted(random.sample(range(10), n))]
            for major, n in zip(majors, (2, 3, 3)))
        d.downgrade_target = random.choice(d.downgraded_versions[:-1])
        d.removed_pkg, d.purged_pkg = random.sample(CONF_POOL, 2)
        d.priority = random.choice(PRIORITIES)
        return d

    @property
    def std_package(self) -> str:
        """The package that installed the standard command of part 1."""
        return STD_COMMANDS.get(self.std_command, SSH_PACKAGE)

    def role_versions(self) -> Dict[str, tuple]:
        """``{package: (its versions on the mirror, the version the upgrade machine starts with)}`` of part 4."""
        return {self.held_pkg: (tuple(self.held_versions), self.held_versions[0]),
                self.upgraded_pkg: (tuple(self.upgraded_versions), self.upgraded_versions[0]),
                self.downgraded_pkg: (tuple(self.downgraded_versions), self.downgraded_versions[-1])}

    def conf_path(self, i: int) -> str:
        return f"/etc/{self.query_names[i]}/{self.query_names[i].removeprefix('corp-')}.conf"


def query_packages(d) -> List[DebPackage]:
    pkgs = []
    for i, (name, command, version) in enumerate(zip(d.query_names, d.query_commands, d.query_versions)):
        depends = (d.query_names[1],) if i == 3 else ()
        pkgs.append(DebPackage(name, version, {f"/usr/bin/{command}": _script(f'echo "{name} {version}"'),
                                               d.conf_path(i): f"# configuration of {name}\nenabled = yes\n",
                                               f"/usr/share/doc/{name}/README": f"{name}\n"},
                               depends=depends, conffiles=(d.conf_path(i),), executables=(f"/usr/bin/{command}",),
                               description=f"{name.removeprefix('corp-')} tool of the company"))
    return pkgs


def local_packages(d) -> List[DebPackage]:
    lib = DebPackage(d.lib_name, d.libgreet_version,
                     {f"/usr/share/{d.lib_name}/greeting.txt": "Hello from the company"},
                     description="greetings data of the company")
    greet = DebPackage("corp-greet", d.greet_version,
                       {"/usr/bin/corp-greet": _script(f'echo "$(cat /usr/share/{d.lib_name}/greeting.txt), '
                                                       f'build {d.greet_build}"')},
                       depends=(f"{d.lib_name} (>= {d.libgreet_version})",), executables=("/usr/bin/corp-greet",),
                       description="says hello")
    return [lib, greet]


def mirror_packages(d) -> List[DebPackage]:
    def simple(name, version, depends=()):
        return DebPackage(name, version, {f"/usr/share/{name}/VERSION": version + "\n"}, depends=depends,
                          description=f"{name.removeprefix('corp-')} of the company")
    pkgs = [simple(COMMON, "1.0"), simple(TOOLS, d.tools_version, depends=(f"{COMMON} (>= 1.0)",))]
    roles = d.role_versions()
    pkgs += [simple(name, v) for name in ROLE_PACKAGES for v in roles[name][0]]
    return pkgs


def cleanup_packages(d) -> List[DebPackage]:
    def with_conf(name):
        return DebPackage(name, "1.0", {f"/etc/{name}.conf": f"# {name}\n", f"/usr/share/{name}/README": name + "\n"},
                          conffiles=(f"/etc/{name}.conf",))
    return [with_conf(d.removed_pkg), with_conf(d.purged_pkg),
            DebPackage(LIBVIEW, "1.0", {f"/usr/share/{LIBVIEW}/README": "lib\n"}),
            DebPackage(VIEWER, "1.0", {f"/usr/share/{VIEWER}/README": "viewer\n"}, depends=(LIBVIEW,)),
            DebPackage(KEEP, "1.0", {f"/usr/share/{KEEP}/README": "keep\n"})]


def hello_package(d) -> DebPackage:
    return DebPackage(HELLO, d.hello_version, {HELLO_BIN: _script('echo hello')}, executables=(HELLO_BIN,),
                      description="says hello")


def corp_sources() -> str:
    return f"Types: deb\nURIs: {REPO_URL}\nSuites: ./\nSigned-By: /etc/apt/keyrings/corp.asc\n"


def configure_repo_cmd() -> str:
    return (f"install -d -m 755 /etc/apt/keyrings && curl -sf {KEY_URL} -o /etc/apt/keyrings/corp.asc && "
            f"printf '{corp_sources().replace(chr(10), chr(92) + 'n')}' > /etc/apt/sources.list.d/corp.sources && "
            f"apt-get update -qq >/dev/null 2>&1")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "query": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "localdeb": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "mirror": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgrey"},
        "client": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "upgrade": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "cleanup": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Packages and repositories"), tag="packages")
            + tr("""

Debian installs software as **packages**: a `.deb` file is an archive holding the files of the
program, and **metadata**: name, version, architecture, description, **dependencies** (the packages it
needs, with version constraints such as `libexample (>= 4.2)`), the configuration files it owns
(**conffiles**) and scripts run at installation or removal.

Two levels of tools:

- **dpkg** installs, removes and queries packages **on the machine**: it knows the installed packages
  (its database is in `/var/lib/dpkg/`), checks the dependencies but never fetches anything;
- **APT** (`apt`, `apt-get`, `apt-cache`) works with **repositories**: it downloads the lists of
  available packages, chooses versions, resolves the dependencies, fetches the files and hands them to
  dpkg.

A repository is a web (or file) tree holding the `.deb` files and their indexes (`Packages`,
`Release`), **signed** with a GPG key: APT checks the signature with the public key of the repository
before trusting any index. The repositories a machine uses are declared in `/etc/apt/sources.list.d/`.
""")
            + info_subtitle(tr("Querying the installed packages"), tag="dpkg")
            + tr("""

| command | what it shows |
|---------|---------------|
| `dpkg -l` | every package known, with its state (`ii` installed, `rc` removed but its configuration kept, `iU` unpacked but not configured); `dpkg -l 'corp-*'` a pattern |
| `dpkg -s pkg` | the status of one package: version, dependencies, description, conffiles |
| `dpkg -L pkg` | the files it installed |
| `dpkg -S /usr/bin/ssh` | which package installed a file (`dpkg -S $(which ssh)`) |
| `dpkg -I file.deb` | the metadata of a `.deb` file (not installed) |
| `dpkg -c file.deb` | the files inside a `.deb` file |
| `dpkg-query -W -f='${Package} ${Version}\\n' 'corp-*'` | chosen fields, for scripts |
| `dpkg --audit` | the packages left half installed |

A **conffile** is a configuration file the package owns: an upgrade does not overwrite it silently
when you changed it (dpkg asks), and removing the package keeps it.
""")
            + info_subtitle(tr("Installing a .deb file"), tag="local")
            + tr("""

```
dpkg -i FILE.deb...                       # installs local files: dpkg never fetches a missing dependency
apt install ./FILE.deb...                 # the same with APT, which fetches the dependencies from the repositories
```

For example:

```
dpkg -i example-tool_3.5_all.deb          # fails if a dependency is missing: the package stays unconfigured (iU)
dpkg -i libexample_4.2_all.deb example-tool_3.5_all.deb   # both at once: dpkg orders them
apt install ./libexample_4.2_all.deb ./example-tool_3.5_all.deb   # APT resolves (the ./ is needed: a path, not a name)
dpkg --configure -a                       # finishes the configuration of what is unpacked
apt -f install                            # repairs: installs the missing dependencies (from a repository)
```

When `dpkg -i` complains about a dependency, install the dependency, then `dpkg --configure -a`.
Check the result with `dpkg -l` and `dpkg --audit`. Beware of `apt -f install` when no repository holds
the missing dependency: APT cannot install it, so it **removes** the package that needs it.
""")
            + info_subtitle(tr("APT"), tag="apt")
            + tr("""

| command | what it does |
|---------|--------------|
| `apt update` | downloads the lists of the repositories (do it first, and after any change of the sources) |
| `apt install pkg` | installs a package and its dependencies |
| `apt remove pkg` / `apt purge pkg` | removes (configuration kept) / removes everything |
| `apt autoremove` | removes the packages installed as dependencies that nothing needs any more |
| `apt upgrade` | upgrades every package that can be upgraded without removing anything (`full-upgrade`: allowed to) |
| `apt install --only-upgrade pkg` | upgrades one package |
| `apt search word`, `apt show pkg` | finds, describes |
| `apt-cache policy pkg` | the installed version, the candidate, every version available and its priority |
| `apt-cache depends pkg`, `apt-cache rdepends pkg` | its dependencies, the packages depending on it |
| `apt list --installed`, `apt list --upgradable` | lists |

APT remembers how each package came: installed on purpose (**manual**) or pulled in as a dependency
(**automatic**). `apt-mark showauto` / `showmanual` list them, `apt-mark auto` / `manual` change them;
`autoremove` only removes automatic packages. `apt` is the interactive command; scripts use `apt-get`
and `apt-cache` (stable output, `-y` to answer yes).
""")
            + info_subtitle(tr("Repositories and their keys"), tag="sources")
            + tr("""

A source in the **deb822** format, the one of Debian 13 (`/etc/apt/sources.list.d/NAME.sources`):

```
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
```

The older one-line format (`/etc/apt/sources.list.d/NAME.list`):

```
deb [signed-by=/etc/apt/keyrings/example.asc] http://repo.example.org/debian/ ./
```

- A **flat** repository (all files in one directory) has a suite ending with `/` (`./`) and no
  component.
- The key of a third-party repository goes in **`/etc/apt/keyrings/`** (an ASCII-armored `.asc` file or
  a binary `.gpg` file), and the source names it with `Signed-By`: that key is then trusted for that
  repository **only**. `apt-key` is gone.
- `trusted=yes` (`Trusted: yes`) disables the signature check: anybody able to change the files (or
  the network traffic) could then install anything as root. Never use it.
- `curl -fsSL URL -o /etc/apt/keyrings/NAME.asc` fetches a key; `gpg --show-keys FILE` shows it.

After a change: `apt update`, and read its messages. APT 3.0 checks the signatures with `sqv`:

- a key missing or wrong: `Missing key …, which is needed to verify signature`, `OpenPGP signature
  verification failed`, then `The repository '…' is not signed`;
- a repository without signature: `The repository '…' is not signed`;
- a wrong address: `404  Not Found [IP: …]`, then `The repository '…' does not have a Release file`.

(The APT of Debian 12 and before said `NO_PUBKEY` for a missing key.)
""")
            + info_subtitle(tr("Versions, holds and priorities"), tag="versions")
            + tr("""

```
apt-cache policy exampledb                # which versions exist, which one is installed
apt install exampledb=4.7                 # a given version (going back: answer yes, or --allow-downgrades with -y)
apt-mark hold example-agent               # never upgraded until unhold
apt-mark showhold
apt-mark unhold example-agent
```

A package put back to an older version is not held: the next `apt upgrade` brings the newest version
back, unless you hold it too.

Each version has a **priority** (500 for an ordinary repository, 100 for the installed version, 990 for
the target release, the distribution given with `-t`): APT installs the candidate of highest priority. A
file of `/etc/apt/preferences.d/` changes the priorities; `origin` names the host of the repository:

```
Package: *
Pin: origin repo.example.org
Pin-Priority: 700
```

`apt-cache policy` shows the effect. A priority of 1000 or more even allows going back to an older
version. Comments go on lines of their own: on the line of a field, `#` and what follows would become part
of its value (a `Pin:` line with a comment matches nothing, silently).
""")
            + info_subtitle(tr("Removing"), tag="remove")
            + tr("""

| command | the package | its conffiles | `dpkg -l` |
|---------|-------------|---------------|-----------|
| `apt remove pkg` (or `dpkg -r pkg`) | removed | **kept** | `rc` |
| `apt purge pkg` (or `dpkg -P pkg`) | removed | removed | unknown (no line) |
| `apt purge pkg` after a remove | - | removed | unknown |
| `apt autoremove` | the automatic packages nobody needs | kept (`--purge` to remove) | `rc` |

`rc` stays only for a package that has conffiles: one without any leaves no line after `apt remove`,
like a purged one. `dpkg -l | grep '^rc'` lists the configurations left behind; `apt purge '~c'` purges
them all.
""")
            + info_subtitle(tr("Building a package"), tag="build")
            + tr("""

A package can be built from a directory holding the future file tree and a `DEBIAN/` directory:

```
dpkg-deb --build --root-owner-group DIR FILE.deb
```

`DIR/DEBIAN/control` holds the metadata; every other file of `DIR` is installed at the same place on the
machine (`DIR/usr/local/bin/hello` becomes `/usr/local/bin/hello`). For example:

```
mkdir -p hello/DEBIAN hello/usr/local/bin
printf '#!/bin/sh\\necho hello\\n' > hello/usr/local/bin/hello && chmod 755 hello/usr/local/bin/hello
cat > hello/DEBIAN/control <<EOF
Package: hello-corp
Version: 1.0
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group hello hello-corp_1.0_all.deb
dpkg -I hello-corp_1.0_all.deb && dpkg -i hello-corp_1.0_all.deb
```

`Package`, `Version`, `Architecture`, `Maintainer` and `Description` are required; `Depends:` lists
the dependencies; `DEBIAN/conffiles` the conffiles; `DEBIAN/postinst`, `prerm`... are scripts run at
installation and removal. Real packages are built from a source package (`dpkg-buildpackage`).
""")
            + info_subtitle(tr("More tools (going further)"), tag="further")
            + tr("""

- **Reading `apt-cache policy`**: `Candidate:` is the version `apt install` would choose; in the version
  table, `***` marks the installed version, and under each version come the places it is found with their
  priority (`500 http://repo.example.org/debian ./ Packages`, `100 /var/lib/dpkg/status` for the installed
  one).
- **Holding the dpkg way**: `echo "example-agent hold" | dpkg --set-selections` (`install` instead of
  `hold` releases it); `dpkg --get-selections example-agent` shows it, and `apt-mark showhold` lists these
  holds too.
- **`apt modernize-sources`** (APT 3.0) rewrites the one-line `.list` files of a machine as deb822
  `.sources` files: read what it writes before keeping it. APT 3.0 itself prints no warning about the
  one-line format.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| which package owns a file | `dpkg -S /path` |
| files of a package, its status | `dpkg -L pkg`, `dpkg -s pkg` |
| inspect a `.deb` | `dpkg -I file.deb`, `dpkg -c file.deb` |
| install local files | `apt install ./a.deb ./b.deb` |
| add a repository | key in `/etc/apt/keyrings/`, a `.sources` file with `Signed-By`, `apt update` |
| versions available | `apt-cache policy pkg` |
| a given version | `apt install pkg=VERSION` |
| hold | `apt-mark hold pkg`, `apt-mark showhold` |
| automatic packages | `apt-mark showauto`, `apt autoremove` |
| remove / purge | `apt remove pkg`, `apt purge pkg` |
| build | `dpkg-deb --build --root-owner-group DIR FILE.deb` |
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
            self.file(m, "/etc/resolv.conf", "")
        for m in APT_MACHINES:
            # no Internet: the sources of the image are put aside
            self.cmd(m, f"mkdir -p {DISABLED_SOURCES} && mv /etc/apt/sources.list.d/* {DISABLED_SOURCES}/ "
                        f"2>/dev/null; rm -f /etc/apt/sources.list; true")
        # query: four packages installed
        pkgs = query_packages(d)
        install_tree(self, "query", sum((package_entries(p, BUILD_ROOT) for p in pkgs), []), name="query")
        for p in pkgs:
            self.cmd("query", build_cmd(p, BUILD_ROOT, f"{BUILD_ROOT}/out"), step=2)
        self.cmd("query", f"dpkg -i {' '.join(f'{BUILD_ROOT}/out/{p.filename}' for p in pkgs)} >/dev/null && "
                          f"rm -rf {BUILD_ROOT}", step=3)
        # localdeb: two files to install
        pkgs = local_packages(d)
        install_tree(self, "localdeb", sum((package_entries(p, BUILD_ROOT) for p in pkgs), []), name="localdeb")
        for p in pkgs:
            self.cmd("localdeb", build_cmd(p, BUILD_ROOT, LOCAL_DEBS), step=2)
        self.cmd("localdeb", f"rm -rf {BUILD_ROOT}", step=3)
        # mirror: the signed repository, served by nginx
        pkgs = mirror_packages(d)
        install_tree(self, "mirror", sum((package_entries(p, BUILD_ROOT) for p in pkgs), []), name="mirror")
        for p in pkgs:
            self.cmd("mirror", build_cmd(p, BUILD_ROOT, REPO_DIR), step=2)
        for c in repository_cmds(REPO_DIR, REPO_KEY):
            self.cmd("mirror", c, step=3)
        self.cmd("mirror", f"rm -rf {BUILD_ROOT}; nginx", step=3)
        # upgrade: the repository configured, three packages at their first versions
        self.cmd("upgrade", configure_repo_cmd(), step=4)
        roles = d.role_versions()
        self.cmd("upgrade", "apt-get install -y -qq " + " ".join(f"{n}={roles[n][1]}" for n in ROLE_PACKAGES)
                 + " >/dev/null 2>&1", step=5)
        # cleanup: five packages installed, the library marked automatic
        pkgs = cleanup_packages(d)
        install_tree(self, "cleanup", sum((package_entries(p, BUILD_ROOT) for p in pkgs), []), name="cleanup")
        for p in pkgs:
            self.cmd("cleanup", build_cmd(p, BUILD_ROOT, f"{BUILD_ROOT}/out"), step=2)
        self.cmd("cleanup", f"dpkg -i {' '.join(f'{BUILD_ROOT}/out/{p.filename}' for p in pkgs)} >/dev/null && "
                            f"apt-mark auto {LIBVIEW} >/dev/null && rm -rf {BUILD_ROOT}", step=3)

    # the reference solution, one state per part (final applies all of them)

    def _solve_part2(self):
        d = self.data
        files = " ".join(f"{LOCAL_DEBS}/{p.filename}" for p in local_packages(d))
        self.cmd("localdeb", f"dpkg -i {files} >/dev/null")

    def _solve_part3(self):
        self.cmd("client", configure_repo_cmd())
        self.cmd("client", f"apt-get install -y -qq {TOOLS} >/dev/null 2>&1")

    def _solve_part4(self):
        d = self.data
        self.cmd("upgrade", f"apt-mark hold {d.held_pkg} >/dev/null && apt-get upgrade -y -qq >/dev/null 2>&1 && "
                            f"apt-get install -y -qq --allow-downgrades {d.downgraded_pkg}={d.downgrade_target} "
                            f">/dev/null 2>&1")

    def _solve_part5(self):
        d = self.data
        self.cmd("cleanup", f"apt-get remove -y -qq {d.removed_pkg} >/dev/null 2>&1 && apt-get purge -y -qq "
                            f"{d.purged_pkg} >/dev/null 2>&1 && apt-get remove -y -qq {VIEWER} >/dev/null 2>&1 && "
                            f"apt-get autoremove -y -qq >/dev/null 2>&1")

    def _solve_bonus(self):
        d = self.data
        pkg = hello_package(d)
        install_tree(self, "localdeb", package_entries(pkg, "/root/build"), name="hello")
        self.cmd("localdeb", build_cmd(pkg, "/root/build", "/root") + f" && dpkg -i /root/{pkg.filename} >/dev/null",
                 step=2)
        self._solve_part3()
        self.file("client", "/etc/apt/preferences.d/corp",
                  f"Package: *\nPin: origin mirror\nPin-Priority: {d.priority}\n")

    @sre_state(user_allowed=False, description=tr("Part 1: nothing to do on the machines (form filled).",
                                                  fr="Partie 1 : rien à faire sur les machines (formulaire rempli)."))
    def solve_part1(self):
        self.cmd("query", "true")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the two local files installed; form filled).",
                                                  fr="Partie 2 : solution (les deux fichiers locaux installés ; formulaire rempli)."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the repository and its key, a package).",
                                                  fr="Partie 3 : solution (le dépôt et sa clé, un paquet)."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (upgrade, hold, an older version).",
                                                  fr="Partie 4 : solution (mise à jour, gel, une version plus ancienne)."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (remove, purge, autoremove).",
                                                  fr="Partie 5 : solution (remove, purge, autoremove)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (a package built and installed; the repository of "
                                                  "part 3 with a pin priority).",
                                                  fr="Bonus : solution (un paquet construit et installé ; le dépôt de la partie 3 avec une priorité)."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part2()
        self._solve_part4()
        self._solve_part5()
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
        lib, greet = local_packages(d)
        hello = hello_package(d)

        # ---------------------------------------------------------------------
        # the commands (every test registered on every pass)
        # ---------------------------------------------------------------------
        local = parse_marked(self.test("localdeb", marked_cmd({
            "dpkg": dpkg_query_cmd([lib.name, greet.name, HELLO]),
            "run": "corp-greet",
            "audit": "dpkg --audit",
            "owner": f"dpkg -S {HELLO_BIN}",
            "hello": HELLO_BIN,
        }), allow_error=True)[0])
        client = parse_marked(self.test("client", marked_cmd({
            "sources": "cat /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources "
                       "2>/dev/null",
            "lists": "ls /var/lib/apt/lists/",
            "dpkg": dpkg_query_cmd([TOOLS, COMMON]),
            "auto": "apt-mark showauto",
            "policy": f"apt-cache policy {TOOLS}",
        }), allow_error=True)[0])
        upgrade = parse_marked(self.test("upgrade", marked_cmd({
            "dpkg": dpkg_query_cmd(["corp-agent", "corp-cli", "corp-db"]),
            "hold": "apt-mark showhold",
        }), allow_error=True)[0])
        cleanup = parse_marked(self.test("cleanup", marked_cmd({
            "dpkg": dpkg_query_cmd([d.removed_pkg, d.purged_pkg, VIEWER, LIBVIEW, KEEP]),
            "confs": f"ls /etc/{d.removed_pkg}.conf /etc/{d.purged_pkg}.conf",
        }), allow_error=True)[0])

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="354bace8c0cff1e3",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (dpkg, APT, repositories and keys,
versions, removal, building a package). Open a terminal on the machines.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. `admin` may ask questions about the packages; installing or removing one, or changing `/etc/apt`,
needs root. The hints say when a root shell is needed. Nobody can log in as root here: its password is
locked.

There is **no Internet** in this lab: the Debian repositories of the machines are disabled (their
files are kept in `{disabled}`). The company repository replaces them: `mirror` serves it at
`{repo}`, and its public key at `{key}`.

| machine | address | parts | what is there |
|---------|---------|-------|---------------|
| `query` | {query} | 1 | four company packages installed |
| `localdeb` | {localdeb} | 2, bonus | two `.deb` files in `{local}` |
| `mirror` | {mirror} | - | the company repository (nothing to do there) |
| `client` | {client} | 3, bonus | nothing configured yet |
| `upgrade` | {upgrade} | 4 | the repository configured, three packages installed |
| `cleanup` | {cleanup} | 5 | five company packages installed |

The parts can be done in any order. Use the evaluation button to see your progress.
""").format(disabled=DISABLED_SOURCES, repo=REPO_URL, key=KEY_URL, query=d.ips.query.ip, localdeb=d.ips.localdeb.ip,
            local=LOCAL_DEBS, mirror=d.ips.mirror.ip, client=d.ips.client.ip, upgrade=d.ips.upgrade.ip,
            cleanup=d.ips.cleanup.ip)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. Every package is built at start inside the machines. The state `final` applies every part
and the bonus and fills the forms; `solve_part1` to `solve_part5` and `solve_bonus` do it one part at a
time. The bonus builds on part 3 (its priority applies to the repository configured on `client`), so
`solve_bonus` configures part 3 too and fills its points. The grading reads `dpkg-query` on `localdeb`,
`client`, `upgrade` and `cleanup`; on `client` the sources, the lists of `/var/lib/apt/lists/`,
`apt-mark showauto` and `apt-cache policy`; `apt-mark showhold` on `upgrade`; the conffiles left on
`cleanup`.
""")),
        )

        # =====================================================================
        # Part 1: querying
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Querying the installed packages"))
        names, cmds = d.query_names, d.query_commands
        q1_answers = {"owner": names[0], "version": d.query_versions[1], "conffile": d.conf_path(2),
                      "dependency": names[1], "ssh": d.std_package}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Querying the installed packages"),
            hash="dfd661e73f881a35",
            description=tr("""
Section @@ref:dpkg@@. On `query`, find with `dpkg`:

- the package that installed the command `/usr/bin/{cmd}`;
- the installed version of `{version_pkg}`;
- the configuration file installed by `{conf_pkg}`;
- the package that `{dep_pkg}` depends on;
- the package that installed `{std}`.

Answer below.
""").format(cmd=cmds[0], version_pkg=names[1], conf_pkg=names[2], dep_pkg=names[3], std=d.std_command)
            + hint(tr("""
**Hint 1.** The table of section @@ref:dpkg@@ has the command for each question: from a file to its
package, from a package to its status or to its files.
"""))
            + hint(tr("""
**Hint 2.**

- `dpkg -S` wants the **whole path** of the file: a word alone is searched in the middle of every path,
  and gives many lines.
- `dpkg -L` lists everything a package installed, directories and documentation included: `dpkg -s`
  shows its configuration files apart, under `Conffiles:`.
- `dpkg -s` shows the package you name, never those it depends on: read its `Depends:` line.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `query`, in the order of the questions:

```
dpkg -S /usr/bin/{cmd}
dpkg -s {version_pkg} | grep '^Version'
dpkg -s {conf_pkg} | grep -A 1 '^Conffiles'
dpkg -s {dep_pkg} | grep '^Depends'
dpkg -S {std}
```
""").format(cmd=cmds[0], version_pkg=names[1], conf_pkg=names[2], dep_pkg=names[3], std=d.std_command), level=3)
            + instructor(tr("""
**Solution.** `dpkg -S /usr/bin/{cmd}`; `dpkg -s {version_pkg}` (or `dpkg -l {version_pkg}`);
`dpkg -L {conf_pkg}` (or the Conffiles of `dpkg -s`); `dpkg -s {dep_pkg} | grep Depends`;
`dpkg -S {std}`.
""").format(cmd=cmds[0], version_pkg=names[1], conf_pkg=names[2], dep_pkg=names[3], std=d.std_command))
            + tr("""
- the package of `/usr/bin/{cmd}`: @@{{owner:.+}}@@
- the version of `{version_pkg}`: @@{{version:.+}}@@
- the configuration file of `{conf_pkg}` (absolute path): @@{{conffile:/.+}}@@
- the dependency of `{dep_pkg}`: @@{{dependency:.+}}@@
- the package of `{std}`: @@{{ssh:.+}}@@
""").format(cmd=cmds[0], version_pkg=names[1], conf_pkg=names[2], dep_pkg=names[3], std=d.std_command)
            + hint(tr("""
**Hint 1.** `dpkg -S` writes the package before the colon and the path after it. The version and the
dependency are the `Version:` and `Depends:` lines of `dpkg -s`. Under `Conffiles:`, the path is
followed by a checksum: type the path only (section @@ref:dpkg@@).
"""))
            + instructor(tr("""
**Answers.** `{owner}`; `{version}`; `{conffile}`; `{dependency}`; `{ssh}`.
""").format(**q1_answers)),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        points1 = {"owner": 1, "version": 1, "conffile": 2, "dependency": 1, "ssh": 1}
        descriptions1 = {"owner": tr("the package of a file"), "version": tr("an installed version"),
                         "conffile": tr("a conffile"), "dependency": tr("a dependency"),
                         "ssh": tr("the package of a standard command")}
        for name, expected in q1_answers.items():
            typed = _package_name(q1.get(name)) if name in ("owner", "dependency", "ssh") else q1.get(name)
            self._element(f"answer_{name}", points1[name], part1, same(typed, expected, path=(name == "conffile")),
                          descriptions1[name])

        # =====================================================================
        # Part 2: local files
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Installing .deb files"))
        q2_answers = {"needs": lib.name}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Installing .deb files"),
            hash="3fefbcc1bc1b155a",
            description=tr("""
Section @@ref:local@@. On `localdeb`, `{local}` holds two packages. Look at `{greet_file}` without
installing it: which package does it need? Then install the command `corp-greet` (and what it needs),
run it, and leave no package half installed.
""").format(local=LOCAL_DEBS, greet_file=greet.filename)
            + hint(tr("""
**Hint 1.** Section @@ref:local@@ installs local files in two ways, with `dpkg` and with `apt`, and says
how to finish a half-done installation. The command that shows the metadata of a `.deb` file that is not
installed is in the table of section @@ref:dpkg@@.
"""))
            + hint(tr("""
**Hint 2.**

- Give the two files to the same command. `dpkg -i` with the file of `{greet}` alone ends with
  `dependency problems - leaving unconfigured`, and `dpkg -l {greet}` shows the state `iU`.
- In that case, install the other file, then `dpkg --configure -a`. Not `apt -f install`: with no
  repository to find the missing package, it would remove `{greet}`.
- With `apt install`, write a path (`./FILE.deb`): a name without `/` is searched in the repositories
  (`Unable to locate package`).
- `dpkg --audit` prints nothing when no package is half installed.
""").format(greet=greet.name), level=2)
            + hint(tr("""
**Hint 3.** On `localdeb`, in a root shell (`sudo -i`):

```
cd {local}
dpkg -I {greet_file}
apt install ./*.deb
corp-greet
dpkg --audit
```
""").format(local=LOCAL_DEBS, greet_file=greet.filename), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`): `dpkg -I {local}/{greet_file}` (the line `Depends:`), then
`apt install {local}/{lib_file} {local}/{greet_file}` (or `dpkg -i` of both; after a failed
`dpkg -i {greet_file}` alone: `dpkg -i {lib_file}` then `dpkg --configure -a`), `corp-greet`,
`dpkg --audit`.
""").format(local=LOCAL_DEBS, greet_file=greet.filename, lib_file=lib.filename))
            + tr("""
The package that `{greet}` needs: @@{{needs:.+}}@@
""").format(greet=greet.name)
            + hint(tr("""
**Hint 1.** It is on the `Depends:` line of the metadata of `{greet_file}`: type the name of the
package, without the version between parentheses (section @@ref:dpkg@@).
""").format(greet_file=greet.filename))
            + instructor(tr("""
**Answer.** `{needs}`.
""").format(**q2_answers)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        states = parse_dpkg_query(local.get("dpkg", ("", 1))[0])
        both = all(states.get(p.name) is not None and states[p.name].status == "ii"
                   and states[p.name].version == p.version for p in (lib, greet))
        self._element("local_installed", 2, part2, both, tr("both packages installed"))
        run_out, run_rc = local.get("run", ("", 1))
        self._element("greet_runs", 1, part2, run_rc == 0 and f"build {d.greet_build}" in run_out,
                      tr("corp-greet works"))
        audit_out, audit_rc = local.get("audit", ("", 1))
        self._element("nothing_half", 1, part2, both and audit_rc == 0 and not audit_out.strip(),
                      tr("no package half installed"))
        self._element("answer_needs", 1, part2, same(_package_name(q2.get("needs")), lib.name),
                      tr("the dependency of a .deb file"))

        # =====================================================================
        # Part 3: a repository
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - A company repository"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Using the company repository"),
            hash="1e71b9285c5b50d9",
            description=tr("""
Section @@ref:sources@@. On `client`:

1. save the public key of the company repository (`{key}`) in `/etc/apt/keyrings/`;
2. declare the repository `{repo}` (a **flat** repository: its suite is `./`) in a file of
   `/etc/apt/sources.list.d/`, so that APT checks its signature **with that key**;
3. update the lists, and install `{tools}`.

Then look at how `{common}` came in (`apt-mark showauto | grep corp`: the whole list is long).
""").format(key=KEY_URL, repo=REPO_URL, tools=TOOLS, common=COMMON)
            + hint(tr("""
**Hint 1.** Section @@ref:sources@@: the example of a deb822 source, then the items on the flat
repositories and on the keys, with the command that fetches a key. Updating the lists and installing are
in the table of section @@ref:apt@@; `man sources.list` describes both formats.
"""))
            + hint(tr("""
**Hint 2.**

- The name of the file decides its format: `.sources` for the lines `Types:`, `URIs:`..., `.list` for
  one line starting with `deb`. APT ignores a file with another extension.
- A flat repository has no `Components:` line.
- `Signed-By` holds the path of the key **file**, not its address (`not a fingerprint`).
  `gpg --show-keys` on that file must show a key: if not, the download went wrong.
- Read the end of `apt update` before you install: `is not signed` sends you back to the key,
  `does not have a Release file` to the address or to the suite.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `client`, in a root shell (`sudo -i`):

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
```

the file `/etc/apt/sources.list.d/corp.sources`:

```
{sources}```

then:

```
apt update
apt install {tools}
```
""").format(key=KEY_URL, sources=corp_sources(), tools=TOOLS), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
cat > /etc/apt/sources.list.d/corp.sources <<EOF
{sources}EOF
apt update
apt install {tools}
```

(one line: `deb [signed-by=/etc/apt/keyrings/corp.asc] {repo} ./` in `corp.list` works too).
`{common}` is automatic: `apt-mark showauto`.
""").format(key=KEY_URL, sources=corp_sources(), tools=TOOLS, repo=REPO_URL, common=COMMON)),
        )
        sources = parse_sources(client.get("sources", ("", 1))[0])
        corp = [s for s in sources if any("mirror" in u for u in s.uris)]
        unchecked = any(is_trusted_without_check(s) for s in sources)
        lists_out, _ = client.get("lists", ("", 1))
        # APT keeps InRelease in its lists only once the signature is checked: a Signed-By naming another key
        # leaves none ("Missing key ..., which is needed to verify signature", measured with apt 3.0.4)
        signed_index = "mirror_debian_._InRelease" in lists_out
        self._element("repo_declared", 2, part3, bool(corp) and all(s.options.get("signed-by") for s in corp)
                      and not unchecked and signed_index,
                      tr("the repository declared with its key, the signature checked"))
        self._element("repo_fetched", 1, part3, signed_index and bool(corp)
                      and not unchecked, tr("the signed index fetched"))
        cstates = parse_dpkg_query(client.get("dpkg", ("", 1))[0])
        tools_ok = cstates.get(TOOLS) is not None and cstates[TOOLS].status == "ii"
        policy, _ = client.get("policy", ("", 1))
        # installed from the repository: apt-cache policy names it among the places of corp-tools
        self._element("tools_installed", 2, part3, tools_ok and not unchecked and REPO_ORIGIN in policy,
                      tr("{p} installed").format(p=TOOLS))
        auto = parse_apt_marks(client.get("auto", ("", 1))[0])
        self._element("dependency_auto", 1, part3, tools_ok and not unchecked and cstates.get(COMMON) is not None
                      and cstates[COMMON].status == "ii" and COMMON in auto,
                      tr("its dependency installed as automatic"))

        # =====================================================================
        # Part 4: versions and holds
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Versions and holds"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Versions and holds"),
            hash="07043e9ecaaae5c8",
            description=tr("""
Section @@ref:versions@@. On `upgrade` (the repository is configured), `corp-agent`, `corp-cli` and
`corp-db` are installed:

1. `{held}` must stay at its current version, even when somebody runs `apt upgrade`: put it on
   **hold**;
2. `{upgraded}` must be upgraded to the newest version of the repository;
3. version {start} of `{downgraded}` has a bug: go back to version **{target}**. Do it last, or hold
   `{downgraded}` too: an `apt upgrade` run afterwards would bring version {start} back.

Use `apt-cache policy` to see the versions.
""").format(held=d.held_pkg, upgraded=d.upgraded_pkg, downgraded=d.downgraded_pkg, start=d.downgraded_versions[-1],
            target=d.downgrade_target)
            + hint(tr("""
**Hint 1.** The commands to hold a package and to install a given version are at the beginning of
section @@ref:versions@@; section @@ref:further@@ explains how to read `apt-cache policy`.
"""))
            + hint(tr("""
**Hint 2.**

- The order matters: the hold first, then the upgrade, and `{downgraded}` last.
- Before you confirm `apt upgrade`, look for `{held}` in its summary: it must be under `Not upgrading`.
- APT asks for a confirmation before it goes back to an older version; with `-y`, it refuses unless you
  add `--allow-downgrades`.
- `apt-mark showhold` lists the packages on hold, and the `Installed:` line of `apt-cache policy` gives
  the version in place.
""").format(held=d.held_pkg, downgraded=d.downgraded_pkg), level=2)
            + hint(tr("""
**Hint 3.** On `upgrade`, in a root shell (`sudo -i`), in this order:

```
apt-mark hold {held}
apt update
apt upgrade
apt install {downgraded}={target}
```
""").format(held=d.held_pkg, downgraded=d.downgraded_pkg, target=d.downgrade_target), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
apt update
apt-mark hold {held}
apt upgrade                         # {upgraded} {newest}, {held} kept
apt install {downgraded}={target}            # a downgrade, last: confirm (or -y --allow-downgrades)
apt-mark showhold
```

(`apt-mark hold {downgraded}` as well keeps {target} through a later `apt upgrade`.)
""").format(held=d.held_pkg, upgraded=d.upgraded_pkg, newest=d.upgraded_versions[-1], downgraded=d.downgraded_pkg,
            target=d.downgrade_target)),
        )
        ustates = parse_dpkg_query(upgrade.get("dpkg", ("", 1))[0])
        held = parse_apt_marks(upgrade.get("hold", ("", 1))[0])

        def version(name):
            return ustates[name].version if ustates.get(name) is not None and ustates[name].installed else None
        # the element titles name the roles of the projects started before the draw (archive keys, kept)
        self._element("agent_held", 2, part4, d.held_pkg in held and version(d.held_pkg) == d.held_versions[0],
                      tr("{p} held at its version").format(p=d.held_pkg))
        self._element("cli_upgraded", 2, part4, version(d.upgraded_pkg) == d.upgraded_versions[-1],
                      tr("{p} upgraded").format(p=d.upgraded_pkg))
        self._element("db_downgraded", 2, part4, version(d.downgraded_pkg) == d.downgrade_target,
                      tr("{p} back to {v}").format(p=d.downgraded_pkg, v=d.downgrade_target))

        # =====================================================================
        # Part 5: removing
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Removing packages"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Removing packages"),
            hash="f3459773ccebaebb",
            description=tr("""
Section @@ref:remove@@. On `cleanup`:

1. remove `{legacy}`, but keep its configuration (it may come back);
2. remove `{old}` and every trace of it, configuration included;
3. remove `{viewer}`, and then the packages that were installed only for it (and nothing else:
   `{keep}` stays).
""").format(legacy=d.removed_pkg, old=d.purged_pkg, viewer=VIEWER, keep=KEEP)
            + hint(tr("""
**Hint 1.** The table of section @@ref:remove@@ tells what each command leaves behind; how APT remembers
the packages that came as dependencies is under the table of section @@ref:apt@@.
"""))
            + hint(tr("""
**Hint 2.**

- `apt remove {viewer}` leaves its library: APT only says that it is `no longer required`. It takes one
  more command, and only **after** the viewer is gone.
- That command removes automatic packages only: `apt-mark showauto | grep corp` shows which ones are.
- At the end, `dpkg -l 'corp-*'` must show `rc` for `{legacy}` and no line at all for `{old}`. If
  `{old}` is still there with `rc`, its configuration is kept: `apt purge` works on it too.
""").format(legacy=d.removed_pkg, old=d.purged_pkg, viewer=VIEWER), level=2)
            + hint(tr("""
**Hint 3.** On `cleanup`, in a root shell (`sudo -i`):

```
apt remove {legacy}
apt purge {old}
apt remove {viewer}
apt autoremove
dpkg -l 'corp-*'
```
""").format(legacy=d.removed_pkg, old=d.purged_pkg, viewer=VIEWER), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`): `apt remove {legacy}`; `apt purge {old}`; `apt remove {viewer}`
then `apt autoremove` (it removes `{libview}`, marked automatic). Check with `dpkg -l 'corp-*'`.
""").format(legacy=d.removed_pkg, old=d.purged_pkg, viewer=VIEWER, libview=LIBVIEW)),
        )
        cl = parse_dpkg_query(cleanup.get("dpkg", ("", 1))[0])
        confs_out, _ = cleanup.get("confs", ("", 1))
        conf_lines = {line.strip() for line in confs_out.splitlines()}
        removed, purged = d.removed_pkg, d.purged_pkg
        self._element("removed_kept", 2, part5, cl.get(removed) is not None and cl[removed].status == "rc"
                      and f"/etc/{removed}.conf" in conf_lines,
                      tr("{p} removed, its configuration kept").format(p=removed))
        self._element("purged", 2, part5, bool(cl) and purged not in cl and f"/etc/{purged}.conf" not in conf_lines,
                      tr("{p} purged").format(p=purged))
        gone = all(cl.get(p) is None or not cl[p].installed for p in (VIEWER, LIBVIEW))
        self._element("autoremoved", 2, part5, gone and cl.get(KEEP) is not None and cl[KEEP].status == "ii",
                      tr("the viewer and its orphaned library removed, the rest kept"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a package of your own, a priority"),
            hash="501dcd09929c8c3d",
            description=tr("""
Sections @@ref:build@@ and @@ref:versions@@.

1. On `localdeb`, build a package `{hello}`, version **{version}**, that installs the script `{bin}`
   (it prints `hello`), and install it.
2. On `client`, once part 3 is done: give every package of the company repository the priority
   **{priority}** (check with `apt-cache policy {tools}`).
""").format(hello=HELLO, version=d.hello_version, bin=HELLO_BIN, tools=TOOLS, priority=d.priority)
            + hint(tr("""
**Hint 1.** The example of section @@ref:build@@ builds a package that is almost the one asked for. The
file that gives a priority to a repository is in section @@ref:versions@@; `man apt_preferences`
describes its fields.
"""))
            + hint(tr("""
**Hint 2.**

- The directory you build is a small copy of `/`: the script goes to `DIR{bin}`, next to `DIR/DEBIAN/`.
  Before you install, `dpkg -c` on the file must show that path, with the `x` of an executable.
- `control` is one field per line, and its last line ends with a newline too (`missing final newline`).
- In the preferences, `origin` takes the name of the host only, as in the address of the repository,
  without `http://`.
- `apt-cache policy {tools}` applies the file at once, with no `apt update`: the priority is the number
  before `{origin}`.
""").format(bin=HELLO_BIN, tools=TOOLS, origin=REPO_ORIGIN), level=2)
            + hint(tr("""
**Hint 3.** On `localdeb`, in a root shell (`sudo -i`):

```
cd /root
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin}
chmod 755 {hello}{bin}
```

the file `/root/{hello}/DEBIAN/control`:

```
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
```

then:

```
cd /root
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

On `client`, in a root shell too, the file `/etc/apt/preferences.d/corp`:

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```
""").format(hello=HELLO, version=d.hello_version, bin=HELLO_BIN,
                  bindir=posixpath.dirname(HELLO_BIN), priority=d.priority), level=3)
            + instructor(tr("""
**Solution.** On `localdeb`, in a root shell (`sudo -i`):

```
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin} && chmod 755 {hello}{bin}
cat > {hello}/DEBIAN/control <<EOF
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

On `client`, part 3 done, in a root shell too, the file `/etc/apt/preferences.d/corp`:

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```

then `apt-cache policy {tools}`: the versions of `mirror` at {priority}.
""").format(hello=HELLO, version=d.hello_version, bin=HELLO_BIN, bindir=posixpath.dirname(HELLO_BIN),
            tools=TOOLS, priority=d.priority)),
        )
        hstate = states.get(HELLO)
        owner_out, _ = local.get("owner", ("", 1))
        hello_out, hello_rc = local.get("hello", ("", 1))
        self._element("own_package", 2, bonus, hstate is not None and hstate.status == "ii"
                      and hstate.version == hello.version and owner_out.startswith(f"{HELLO}:")
                      and hello_rc == 0 and "hello" in hello_out, tr("a package built and installed"), bonus=True)
        self._element("pin_priority", 2, bonus, tools_ok and f" {d.priority} {REPO_ORIGIN}" in policy,
                      tr("the company repository at priority {p}").format(p=d.priority), bonus=True)


_TRANSLATIONS = {'fr': {
    "Debian packages: dpkg and APT": "Les paquets Debian : dpkg et APT",
    """**Contents**
""": """**Sommaire**
""",
    "Packages and repositories": "Paquets et dépôts",
    """

Debian installs software as **packages**: a `.deb` file is an archive holding the files of the
program, and **metadata**: name, version, architecture, description, **dependencies** (the packages it
needs, with version constraints such as `libexample (>= 4.2)`), the configuration files it owns
(**conffiles**) and scripts run at installation or removal.

Two levels of tools:

- **dpkg** installs, removes and queries packages **on the machine**: it knows the installed packages
  (its database is in `/var/lib/dpkg/`), checks the dependencies but never fetches anything;
- **APT** (`apt`, `apt-get`, `apt-cache`) works with **repositories**: it downloads the lists of
  available packages, chooses versions, resolves the dependencies, fetches the files and hands them to
  dpkg.

A repository is a web (or file) tree holding the `.deb` files and their indexes (`Packages`,
`Release`), **signed** with a GPG key: APT checks the signature with the public key of the repository
before trusting any index. The repositories a machine uses are declared in `/etc/apt/sources.list.d/`.
""": """

Debian installe les logiciels sous forme de **paquets** : un fichier `.deb` est une archive qui contient les
fichiers du programme, et des **métadonnées** : nom, version, architecture, description, **dépendances**
(les paquets dont il a besoin, avec des contraintes de version comme `libexample (>= 4.2)`), les fichiers
de configuration qui lui appartiennent (**conffiles**) et des scripts lancés à l'installation ou à la
suppression.

Deux niveaux d'outils :

- **dpkg** installe, supprime et interroge les paquets **sur la machine** : il connaît les paquets installés
  (sa base est dans `/var/lib/dpkg/`), vérifie les dépendances mais ne télécharge jamais rien ;
- **APT** (`apt`, `apt-get`, `apt-cache`) travaille avec des **dépôts** : il télécharge les listes des
  paquets disponibles, choisit les versions, résout les dépendances, récupère les fichiers et les confie à
  dpkg.

Un dépôt est une arborescence web (ou de fichiers) qui contient les fichiers `.deb` et leurs index
(`Packages`, `Release`), **signés** avec une clé GPG : APT vérifie la signature avec la clé publique du dépôt
avant de faire confiance à un index. Les dépôts qu'utilise une machine sont déclarés dans
`/etc/apt/sources.list.d/`.
""",
    "Querying the installed packages": "Interroger les paquets installés",
    """

| command | what it shows |
|---------|---------------|
| `dpkg -l` | every package known, with its state (`ii` installed, `rc` removed but its configuration kept, `iU` unpacked but not configured); `dpkg -l 'corp-*'` a pattern |
| `dpkg -s pkg` | the status of one package: version, dependencies, description, conffiles |
| `dpkg -L pkg` | the files it installed |
| `dpkg -S /usr/bin/ssh` | which package installed a file (`dpkg -S $(which ssh)`) |
| `dpkg -I file.deb` | the metadata of a `.deb` file (not installed) |
| `dpkg -c file.deb` | the files inside a `.deb` file |
| `dpkg-query -W -f='${Package} ${Version}\\n' 'corp-*'` | chosen fields, for scripts |
| `dpkg --audit` | the packages left half installed |

A **conffile** is a configuration file the package owns: an upgrade does not overwrite it silently
when you changed it (dpkg asks), and removing the package keeps it.
""": """

| commande | ce qu'elle montre |
|---------|---------------|
| `dpkg -l` | chaque paquet connu, avec son état (`ii` installé, `rc` supprimé mais sa configuration gardée, `iU` dépaqueté mais pas configuré) ; `dpkg -l 'corp-*'` un motif |
| `dpkg -s paquet` | l'état d'un paquet : version, dépendances, description, conffiles |
| `dpkg -L paquet` | les fichiers qu'il a installés |
| `dpkg -S /usr/bin/ssh` | quel paquet a installé un fichier (`dpkg -S $(which ssh)`) |
| `dpkg -I fichier.deb` | les métadonnées d'un fichier `.deb` (non installé) |
| `dpkg -c fichier.deb` | les fichiers contenus dans un fichier `.deb` |
| `dpkg-query -W -f='${Package} ${Version}\\n' 'corp-*'` | des champs choisis, pour les scripts |
| `dpkg --audit` | les paquets restés à moitié installés |

Un **conffile** est un fichier de configuration qui appartient au paquet : une mise à jour ne l'écrase pas
en silence quand vous l'avez modifié (dpkg demande), et la suppression du paquet le garde.
""",
    "Installing a .deb file": "Installer un fichier .deb",
    """

```
dpkg -i FILE.deb...                       # installs local files: dpkg never fetches a missing dependency
apt install ./FILE.deb...                 # the same with APT, which fetches the dependencies from the repositories
```

For example:

```
dpkg -i example-tool_3.5_all.deb          # fails if a dependency is missing: the package stays unconfigured (iU)
dpkg -i libexample_4.2_all.deb example-tool_3.5_all.deb   # both at once: dpkg orders them
apt install ./libexample_4.2_all.deb ./example-tool_3.5_all.deb   # APT resolves (the ./ is needed: a path, not a name)
dpkg --configure -a                       # finishes the configuration of what is unpacked
apt -f install                            # repairs: installs the missing dependencies (from a repository)
```

When `dpkg -i` complains about a dependency, install the dependency, then `dpkg --configure -a`.
Check the result with `dpkg -l` and `dpkg --audit`. Beware of `apt -f install` when no repository holds
the missing dependency: APT cannot install it, so it **removes** the package that needs it.
""": """

```
dpkg -i FICHIER.deb...                    # installe des fichiers locaux : dpkg ne télécharge jamais une dépendance manquante
apt install ./FICHIER.deb...              # la même chose avec APT, qui télécharge les dépendances depuis les dépôts
```

Par exemple :

```
dpkg -i example-tool_3.5_all.deb          # échoue s'il manque une dépendance : le paquet reste non configuré (iU)
dpkg -i libexample_4.2_all.deb example-tool_3.5_all.deb   # les deux à la fois : dpkg les ordonne
apt install ./libexample_4.2_all.deb ./example-tool_3.5_all.deb   # APT résout (le ./ est nécessaire : un chemin, pas un nom)
dpkg --configure -a                       # termine la configuration de ce qui est dépaqueté
apt -f install                            # répare : installe les dépendances manquantes (depuis un dépôt)
```

Quand `dpkg -i` se plaint d'une dépendance, installez la dépendance, puis `dpkg --configure -a`. Vérifiez le
résultat avec `dpkg -l` et `dpkg --audit`. Attention à `apt -f install` quand aucun dépôt ne contient la
dépendance manquante : APT ne peut pas l'installer, alors il **supprime** le paquet qui en a besoin.
""",
    "APT": "APT",
    """

| command | what it does |
|---------|--------------|
| `apt update` | downloads the lists of the repositories (do it first, and after any change of the sources) |
| `apt install pkg` | installs a package and its dependencies |
| `apt remove pkg` / `apt purge pkg` | removes (configuration kept) / removes everything |
| `apt autoremove` | removes the packages installed as dependencies that nothing needs any more |
| `apt upgrade` | upgrades every package that can be upgraded without removing anything (`full-upgrade`: allowed to) |
| `apt install --only-upgrade pkg` | upgrades one package |
| `apt search word`, `apt show pkg` | finds, describes |
| `apt-cache policy pkg` | the installed version, the candidate, every version available and its priority |
| `apt-cache depends pkg`, `apt-cache rdepends pkg` | its dependencies, the packages depending on it |
| `apt list --installed`, `apt list --upgradable` | lists |

APT remembers how each package came: installed on purpose (**manual**) or pulled in as a dependency
(**automatic**). `apt-mark showauto` / `showmanual` list them, `apt-mark auto` / `manual` change them;
`autoremove` only removes automatic packages. `apt` is the interactive command; scripts use `apt-get`
and `apt-cache` (stable output, `-y` to answer yes).
""": """

| commande | ce qu'elle fait |
|---------|--------------|
| `apt update` | télécharge les listes des dépôts (à faire d'abord, et après tout changement des sources) |
| `apt install paquet` | installe un paquet et ses dépendances |
| `apt remove paquet` / `apt purge paquet` | supprime (configuration gardée) / supprime tout |
| `apt autoremove` | supprime les paquets installés comme dépendances dont plus rien n'a besoin |
| `apt upgrade` | met à jour chaque paquet qui peut l'être sans rien supprimer (`full-upgrade` : en a le droit) |
| `apt install --only-upgrade paquet` | met à jour un paquet |
| `apt search mot`, `apt show paquet` | trouve, décrit |
| `apt-cache policy paquet` | la version installée, la candidate, chaque version disponible et sa priorité |
| `apt-cache depends paquet`, `apt-cache rdepends paquet` | ses dépendances, les paquets qui dépendent de lui |
| `apt list --installed`, `apt list --upgradable` | des listes |

APT se souvient de la façon dont chaque paquet est arrivé : installé volontairement (**manual**) ou tiré
comme dépendance (**automatic**). `apt-mark showauto` / `showmanual` les listent, `apt-mark auto` / `manual`
les changent ; `autoremove` ne supprime que des paquets automatiques. `apt` est la commande interactive ; les
scripts utilisent `apt-get` et `apt-cache` (sortie stable, `-y` pour répondre oui).
""",
    "Repositories and their keys": "Les dépôts et leurs clés",
    """

A source in the **deb822** format, the one of Debian 13 (`/etc/apt/sources.list.d/NAME.sources`):

```
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
```

The older one-line format (`/etc/apt/sources.list.d/NAME.list`):

```
deb [signed-by=/etc/apt/keyrings/example.asc] http://repo.example.org/debian/ ./
```

- A **flat** repository (all files in one directory) has a suite ending with `/` (`./`) and no
  component.
- The key of a third-party repository goes in **`/etc/apt/keyrings/`** (an ASCII-armored `.asc` file or
  a binary `.gpg` file), and the source names it with `Signed-By`: that key is then trusted for that
  repository **only**. `apt-key` is gone.
- `trusted=yes` (`Trusted: yes`) disables the signature check: anybody able to change the files (or
  the network traffic) could then install anything as root. Never use it.
- `curl -fsSL URL -o /etc/apt/keyrings/NAME.asc` fetches a key; `gpg --show-keys FILE` shows it.

After a change: `apt update`, and read its messages. APT 3.0 checks the signatures with `sqv`:

- a key missing or wrong: `Missing key …, which is needed to verify signature`, `OpenPGP signature
  verification failed`, then `The repository '…' is not signed`;
- a repository without signature: `The repository '…' is not signed`;
- a wrong address: `404  Not Found [IP: …]`, then `The repository '…' does not have a Release file`.

(The APT of Debian 12 and before said `NO_PUBKEY` for a missing key.)
""": """

Une source au format **deb822**, celui de Debian 13 (`/etc/apt/sources.list.d/NOM.sources`) :

```
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
```

L'ancien format sur une ligne (`/etc/apt/sources.list.d/NOM.list`) :

```
deb [signed-by=/etc/apt/keyrings/example.asc] http://repo.example.org/debian/ ./
```

- Un dépôt **plat** (tous les fichiers dans un seul répertoire) a une suite qui se termine par `/` (`./`) et
  pas de composant.
- La clé d'un dépôt tiers va dans **`/etc/apt/keyrings/`** (un fichier `.asc` en ASCII armuré ou un fichier
  `.gpg` binaire), et la source la nomme avec `Signed-By` : cette clé n'est alors reconnue **que pour ce
  dépôt**. `apt-key` a disparu.
- `trusted=yes` (`Trusted: yes`) désactive la vérification de la signature : n'importe qui capable de
  modifier les fichiers (ou le trafic réseau) pourrait alors installer n'importe quoi en root. Ne l'utilisez
  jamais.
- `curl -fsSL URL -o /etc/apt/keyrings/NOM.asc` récupère une clé ; `gpg --show-keys FICHIER` l'affiche.

Après une modification : `apt update`, et lisez ses messages. APT 3.0 vérifie les signatures avec `sqv` :

- une clé absente ou fausse : `Missing key …, which is needed to verify signature`, `OpenPGP signature
  verification failed`, puis `The repository '…' is not signed` ;
- un dépôt sans signature : `The repository '…' is not signed` ;
- une mauvaise adresse : `404  Not Found [IP: …]`, puis `The repository '…' does not have a Release file`.

(L'APT de Debian 12 et avant affichait `NO_PUBKEY` pour une clé absente.)
""",
    "Versions, holds and priorities": "Versions, gels et priorités",
    """

```
apt-cache policy exampledb                # which versions exist, which one is installed
apt install exampledb=4.7                 # a given version (going back: answer yes, or --allow-downgrades with -y)
apt-mark hold example-agent               # never upgraded until unhold
apt-mark showhold
apt-mark unhold example-agent
```

A package put back to an older version is not held: the next `apt upgrade` brings the newest version
back, unless you hold it too.

Each version has a **priority** (500 for an ordinary repository, 100 for the installed version, 990 for
the target release, the distribution given with `-t`): APT installs the candidate of highest priority. A
file of `/etc/apt/preferences.d/` changes the priorities; `origin` names the host of the repository:

```
Package: *
Pin: origin repo.example.org
Pin-Priority: 700
```

`apt-cache policy` shows the effect. A priority of 1000 or more even allows going back to an older
version. Comments go on lines of their own: on the line of a field, `#` and what follows would become part
of its value (a `Pin:` line with a comment matches nothing, silently).
""": """

```
apt-cache policy exampledb                # quelles versions existent, laquelle est installée
apt install exampledb=4.7                 # une version donnée (pour revenir en arrière : répondez oui, ou --allow-downgrades avec -y)
apt-mark hold example-agent               # jamais mis à jour jusqu'au unhold
apt-mark showhold
apt-mark unhold example-agent
```

Un paquet ramené à une version plus ancienne n'est pas gelé : le prochain `apt upgrade` remet la version la
plus récente, sauf si vous le gelez aussi.

Chaque version a une **priorité** (500 pour un dépôt ordinaire, 100 pour la version installée, 990 pour la
distribution cible, celle donnée avec `-t`) : APT installe la candidate de plus haute priorité. Un fichier
de `/etc/apt/preferences.d/` change les priorités ; `origin` désigne l'hôte du dépôt :

```
Package: *
Pin: origin repo.example.org
Pin-Priority: 700
```

`apt-cache policy` montre l'effet. Une priorité de 1000 ou plus permet même de revenir à une version plus
ancienne. Les commentaires vont sur des lignes à part : sur la ligne d'un champ, `#` et ce qui suit
feraient partie de sa valeur (une ligne `Pin:` avec un commentaire ne correspond alors à rien, sans erreur).
""",
    "Removing": "Supprimer",
    """

| command | the package | its conffiles | `dpkg -l` |
|---------|-------------|---------------|-----------|
| `apt remove pkg` (or `dpkg -r pkg`) | removed | **kept** | `rc` |
| `apt purge pkg` (or `dpkg -P pkg`) | removed | removed | unknown (no line) |
| `apt purge pkg` after a remove | - | removed | unknown |
| `apt autoremove` | the automatic packages nobody needs | kept (`--purge` to remove) | `rc` |

`rc` stays only for a package that has conffiles: one without any leaves no line after `apt remove`,
like a purged one. `dpkg -l | grep '^rc'` lists the configurations left behind; `apt purge '~c'` purges
them all.
""": """

| commande | le paquet | ses conffiles | `dpkg -l` |
|---------|-------------|---------------|-----------|
| `apt remove paquet` (ou `dpkg -r paquet`) | supprimé | **gardés** | `rc` |
| `apt purge paquet` (ou `dpkg -P paquet`) | supprimé | supprimés | inconnu (pas de ligne) |
| `apt purge paquet` après un remove | - | supprimés | inconnu |
| `apt autoremove` | les paquets automatiques dont personne n'a besoin | gardés (`--purge` pour les supprimer) | `rc` |

`rc` ne reste que pour un paquet qui a des conffiles : un paquet qui n'en a pas ne laisse aucune ligne après
`apt remove`, comme un paquet purgé. `dpkg -l | grep '^rc'` liste les configurations laissées derrière ;
`apt purge '~c'` les purge toutes.
""",
    "Building a package": "Construire un paquet",
    """

A package can be built from a directory holding the future file tree and a `DEBIAN/` directory:

```
dpkg-deb --build --root-owner-group DIR FILE.deb
```

`DIR/DEBIAN/control` holds the metadata; every other file of `DIR` is installed at the same place on the
machine (`DIR/usr/local/bin/hello` becomes `/usr/local/bin/hello`). For example:

```
mkdir -p hello/DEBIAN hello/usr/local/bin
printf '#!/bin/sh\\necho hello\\n' > hello/usr/local/bin/hello && chmod 755 hello/usr/local/bin/hello
cat > hello/DEBIAN/control <<EOF
Package: hello-corp
Version: 1.0
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group hello hello-corp_1.0_all.deb
dpkg -I hello-corp_1.0_all.deb && dpkg -i hello-corp_1.0_all.deb
```

`Package`, `Version`, `Architecture`, `Maintainer` and `Description` are required; `Depends:` lists
the dependencies; `DEBIAN/conffiles` the conffiles; `DEBIAN/postinst`, `prerm`... are scripts run at
installation and removal. Real packages are built from a source package (`dpkg-buildpackage`).
""": """

Un paquet peut être construit à partir d'un répertoire qui contient la future arborescence de fichiers et
un répertoire `DEBIAN/` :

```
dpkg-deb --build --root-owner-group REP FICHIER.deb
```

`REP/DEBIAN/control` contient les métadonnées ; chaque autre fichier de `REP` est installé au même endroit sur
la machine (`REP/usr/local/bin/hello` devient `/usr/local/bin/hello`). Par exemple :

```
mkdir -p hello/DEBIAN hello/usr/local/bin
printf '#!/bin/sh\\necho hello\\n' > hello/usr/local/bin/hello && chmod 755 hello/usr/local/bin/hello
cat > hello/DEBIAN/control <<EOF
Package: hello-corp
Version: 1.0
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group hello hello-corp_1.0_all.deb
dpkg -I hello-corp_1.0_all.deb && dpkg -i hello-corp_1.0_all.deb
```

`Package`, `Version`, `Architecture`, `Maintainer` et `Description` sont obligatoires ; `Depends:` liste les
dépendances ; `DEBIAN/conffiles` les conffiles ; `DEBIAN/postinst`, `prerm`... sont des scripts lancés à
l'installation et à la suppression. Les vrais paquets sont construits à partir d'un paquet source
(`dpkg-buildpackage`).
""",
    "More tools (going further)": "D'autres outils (pour aller plus loin)",
    """

- **Reading `apt-cache policy`**: `Candidate:` is the version `apt install` would choose; in the version
  table, `***` marks the installed version, and under each version come the places it is found with their
  priority (`500 http://repo.example.org/debian ./ Packages`, `100 /var/lib/dpkg/status` for the installed
  one).
- **Holding the dpkg way**: `echo "example-agent hold" | dpkg --set-selections` (`install` instead of
  `hold` releases it); `dpkg --get-selections example-agent` shows it, and `apt-mark showhold` lists these
  holds too.
- **`apt modernize-sources`** (APT 3.0) rewrites the one-line `.list` files of a machine as deb822
  `.sources` files: read what it writes before keeping it. APT 3.0 itself prints no warning about the
  one-line format.
""": """

- **Lire `apt-cache policy`** : `Candidate:` est la version que choisirait `apt install` ; dans la table des
  versions, `***` marque la version installée, et sous chaque version viennent les endroits où elle se
  trouve avec leur priorité (`500 http://repo.example.org/debian ./ Packages`, `100 /var/lib/dpkg/status`
  pour la version installée).
- **Geler à la manière de dpkg** : `echo "example-agent hold" | dpkg --set-selections` (`install` au lieu de
  `hold` le libère) ; `dpkg --get-selections example-agent` le montre, et `apt-mark showhold` liste aussi
  ces gels.
- **`apt modernize-sources`** (APT 3.0) réécrit les fichiers `.list` sur une ligne d'une machine en fichiers
  `.sources` deb822 : lisez ce qu'il écrit avant de le garder. APT 3.0 lui-même n'affiche aucun
  avertissement sur le format sur une ligne.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| which package owns a file | `dpkg -S /path` |
| files of a package, its status | `dpkg -L pkg`, `dpkg -s pkg` |
| inspect a `.deb` | `dpkg -I file.deb`, `dpkg -c file.deb` |
| install local files | `apt install ./a.deb ./b.deb` |
| add a repository | key in `/etc/apt/keyrings/`, a `.sources` file with `Signed-By`, `apt update` |
| versions available | `apt-cache policy pkg` |
| a given version | `apt install pkg=VERSION` |
| hold | `apt-mark hold pkg`, `apt-mark showhold` |
| automatic packages | `apt-mark showauto`, `apt autoremove` |
| remove / purge | `apt remove pkg`, `apt purge pkg` |
| build | `dpkg-deb --build --root-owner-group DIR FILE.deb` |
""": """

| but | commande |
|------|---------|
| quel paquet possède un fichier | `dpkg -S /chemin` |
| fichiers d'un paquet, son état | `dpkg -L paquet`, `dpkg -s paquet` |
| examiner un `.deb` | `dpkg -I fichier.deb`, `dpkg -c fichier.deb` |
| installer des fichiers locaux | `apt install ./a.deb ./b.deb` |
| ajouter un dépôt | la clé dans `/etc/apt/keyrings/`, un fichier `.sources` avec `Signed-By`, `apt update` |
| versions disponibles | `apt-cache policy paquet` |
| une version donnée | `apt install paquet=VERSION` |
| geler | `apt-mark hold paquet`, `apt-mark showhold` |
| paquets automatiques | `apt-mark showauto`, `apt autoremove` |
| supprimer / purger | `apt remove paquet`, `apt purge paquet` |
| construire | `dpkg-deb --build --root-owner-group REP FICHIER.deb` |
""",
    "Part 1: nothing to do on the machines (form filled).": "Partie 1 : rien à faire sur les machines (formulaire rempli).",
    "Part 2: solution (the two local files installed; form filled).": "Partie 2 : solution (les deux fichiers locaux installés ; formulaire rempli).",
    "Part 3: solution (the repository and its key, a package).": "Partie 3 : solution (le dépôt et sa clé, un paquet).",
    "Part 4: solution (upgrade, hold, an older version).": "Partie 4 : solution (mise à jour, gel, une version plus ancienne).",
    "Part 5: solution (remove, purge, autoremove).": "Partie 5 : solution (remove, purge, autoremove).",
    "Bonus: solution (a package built and installed; the repository of part 3 with a pin priority).": "Bonus : solution (un paquet construit et installé ; le dépôt de la partie 3 avec une priorité).",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (dpkg, APT, repositories and keys,
versions, removal, building a package). Open a terminal on the machines.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. `admin` may ask questions about the packages; installing or removing one, or changing `/etc/apt`,
needs root. The hints say when a root shell is needed. Nobody can log in as root here: its password is
locked.

There is **no Internet** in this lab: the Debian repositories of the machines are disabled (their
files are kept in `{disabled}`). The company repository replaces them: `mirror` serves it at
`{repo}`, and its public key at `{key}`.

| machine | address | parts | what is there |
|---------|---------|-------|---------------|
| `query` | {query} | 1 | four company packages installed |
| `localdeb` | {localdeb} | 2, bonus | two `.deb` files in `{local}` |
| `mirror` | {mirror} | - | the company repository (nothing to do there) |
| `client` | {client} | 3, bonus | nothing configured yet |
| `upgrade` | {upgrade} | 4 | the repository configured, three packages installed |
| `cleanup` | {cleanup} | 5 | five company packages installed |

The parts can be done in any order. Use the evaluation button to see your progress.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (dpkg, APT, dépôts et clés, versions,
suppression, construction d'un paquet). Ouvrez un terminal sur les machines.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. `admin` peut interroger les paquets ; en installer ou en supprimer un, ou
modifier `/etc/apt`, demande les droits de root. Les indices disent quand un shell root est nécessaire.
Personne ne peut se connecter en root ici : son mot de passe est verrouillé.

Il n'y a **pas d'Internet** dans ce TP : les dépôts Debian des machines sont désactivés (leurs fichiers sont
gardés dans `{disabled}`). Le dépôt de l'entreprise les remplace : `mirror` le sert à `{repo}`, et sa clé
publique à `{key}`.

| machine | adresse | parties | ce qu'il y a |
|---------|---------|-------|---------------|
| `query` | {query} | 1 | quatre paquets de l'entreprise installés |
| `localdeb` | {localdeb} | 2, bonus | deux fichiers `.deb` dans `{local}` |
| `mirror` | {mirror} | - | le dépôt de l'entreprise (rien à y faire) |
| `client` | {client} | 3, bonus | rien de configuré encore |
| `upgrade` | {upgrade} | 4 | le dépôt configuré, trois paquets installés |
| `cleanup` | {cleanup} | 5 | cinq paquets de l'entreprise installés |

Les parties peuvent être faites dans n'importe quel ordre. Utilisez le bouton d'évaluation pour voir votre
progression.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. Every package is built at start inside the machines. The state `final` applies every part
and the bonus and fills the forms; `solve_part1` to `solve_part5` and `solve_bonus` do it one part at a
time. The bonus builds on part 3 (its priority applies to the repository configured on `client`), so
`solve_bonus` configures part 3 too and fills its points. The grading reads `dpkg-query` on `localdeb`,
`client`, `upgrade` and `cleanup`; on `client` the sources, the lists of `/var/lib/apt/lists/`,
`apt-mark showauto` and `apt-cache policy`; `apt-mark showhold` on `upgrade`; the conffiles left on
`cleanup`.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
Chaque paquet est construit au démarrage dans les machines. L'état `final` applique toutes les parties et le
bonus et remplit les formulaires ; `solve_part1` à `solve_part5` et `solve_bonus` le font une partie à la
fois. Le bonus s'appuie sur la partie 3 (sa priorité s'applique au dépôt configuré sur `client`), donc
`solve_bonus` configure aussi la partie 3 et en remplit les points. L'évaluation lit `dpkg-query` sur
`localdeb`, `client`, `upgrade` et `cleanup` ; sur `client` les sources, les listes de
`/var/lib/apt/lists/`, `apt-mark showauto` et `apt-cache policy` ; `apt-mark showhold` sur `upgrade` ; les
conffiles restés sur `cleanup`.
""",
    "Part 1 - Querying the installed packages": "Partie 1 - Interroger les paquets installés",
    """
Section @@ref:dpkg@@. On `query`, find with `dpkg`:

- the package that installed the command `/usr/bin/{cmd}`;
- the installed version of `{version_pkg}`;
- the configuration file installed by `{conf_pkg}`;
- the package that `{dep_pkg}` depends on;
- the package that installed `{std}`.

Answer below.
""": """
Section @@ref:dpkg@@. Sur `query`, trouvez avec `dpkg` :

- le paquet qui a installé la commande `/usr/bin/{cmd}` ;
- la version installée de `{version_pkg}` ;
- le fichier de configuration installé par `{conf_pkg}` ;
- le paquet dont dépend `{dep_pkg}` ;
- le paquet qui a installé `{std}`.

Répondez ci-dessous.
""",
    """
**Hint 1.** The table of section @@ref:dpkg@@ has the command for each question: from a file to its
package, from a package to its status or to its files.
""": """
**Indice 1.** Le tableau de la section @@ref:dpkg@@ a la commande de chaque question : d'un fichier vers
son paquet, d'un paquet vers son état ou vers ses fichiers.
""",
    """
**Hint 2.**

- `dpkg -S` wants the **whole path** of the file: a word alone is searched in the middle of every path,
  and gives many lines.
- `dpkg -L` lists everything a package installed, directories and documentation included: `dpkg -s`
  shows its configuration files apart, under `Conffiles:`.
- `dpkg -s` shows the package you name, never those it depends on: read its `Depends:` line.
""": """
**Indice 2.**

- `dpkg -S` veut le **chemin complet** du fichier : un mot seul est cherché au milieu de tous les
  chemins, et donne beaucoup de lignes.
- `dpkg -L` liste tout ce qu'un paquet a installé, répertoires et documentation compris : `dpkg -s`
  montre à part ses fichiers de configuration, sous `Conffiles:`.
- `dpkg -s` montre le paquet que vous nommez, jamais ceux dont il dépend : lisez sa ligne `Depends:`.
""",
    """
**Hint 3.** On `query`, in the order of the questions:

```
dpkg -S /usr/bin/{cmd}
dpkg -s {version_pkg} | grep '^Version'
dpkg -s {conf_pkg} | grep -A 1 '^Conffiles'
dpkg -s {dep_pkg} | grep '^Depends'
dpkg -S {std}
```
""": """
**Indice 3.** Sur `query`, dans l'ordre des questions :

```
dpkg -S /usr/bin/{cmd}
dpkg -s {version_pkg} | grep '^Version'
dpkg -s {conf_pkg} | grep -A 1 '^Conffiles'
dpkg -s {dep_pkg} | grep '^Depends'
dpkg -S {std}
```
""",
    """
**Solution.** `dpkg -S /usr/bin/{cmd}`; `dpkg -s {version_pkg}` (or `dpkg -l {version_pkg}`);
`dpkg -L {conf_pkg}` (or the Conffiles of `dpkg -s`); `dpkg -s {dep_pkg} | grep Depends`;
`dpkg -S {std}`.
""": """
**Solution.** `dpkg -S /usr/bin/{cmd}` ; `dpkg -s {version_pkg}` (ou `dpkg -l {version_pkg}`) ;
`dpkg -L {conf_pkg}` (ou les Conffiles de `dpkg -s`) ; `dpkg -s {dep_pkg} | grep Depends` ;
`dpkg -S {std}`.
""",
    """
- the package of `/usr/bin/{cmd}`: @@{{owner:.+}}@@
- the version of `{version_pkg}`: @@{{version:.+}}@@
- the configuration file of `{conf_pkg}` (absolute path): @@{{conffile:/.+}}@@
- the dependency of `{dep_pkg}`: @@{{dependency:.+}}@@
- the package of `{std}`: @@{{ssh:.+}}@@
""": """
- le paquet de `/usr/bin/{cmd}` : @@{{owner:.+}}@@
- la version de `{version_pkg}` : @@{{version:.+}}@@
- le fichier de configuration de `{conf_pkg}` (chemin absolu) : @@{{conffile:/.+}}@@
- la dépendance de `{dep_pkg}` : @@{{dependency:.+}}@@
- le paquet de `{std}` : @@{{ssh:.+}}@@
""",
    """
**Hint 1.** `dpkg -S` writes the package before the colon and the path after it. The version and the
dependency are the `Version:` and `Depends:` lines of `dpkg -s`. Under `Conffiles:`, the path is
followed by a checksum: type the path only (section @@ref:dpkg@@).
""": """
**Indice 1.** `dpkg -S` écrit le paquet avant les deux-points et le chemin après. La version et la
dépendance sont les lignes `Version:` et `Depends:` de `dpkg -s`. Sous `Conffiles:`, le chemin est suivi
d'une somme de contrôle : ne tapez que le chemin (section @@ref:dpkg@@).
""",
    """
**Answers.** `{owner}`; `{version}`; `{conffile}`; `{dependency}`; `{ssh}`.
""": """
**Réponses.** `{owner}` ; `{version}` ; `{conffile}` ; `{dependency}` ; `{ssh}`.
""",
    "the package of a file": "le paquet d'un fichier",
    "an installed version": "une version installée",
    "a conffile": "un conffile",
    "a dependency": "une dépendance",
    "the package of a standard command": "le paquet d'une commande standard",
    "Part 2 - Installing .deb files": "Partie 2 - Installer des fichiers .deb",
    "Installing .deb files": "Installer des fichiers .deb",
    """
Section @@ref:local@@. On `localdeb`, `{local}` holds two packages. Look at `{greet_file}` without
installing it: which package does it need? Then install the command `corp-greet` (and what it needs),
run it, and leave no package half installed.
""": """
Section @@ref:local@@. Sur `localdeb`, `{local}` contient deux paquets. Examinez `{greet_file}` sans
l'installer : de quel paquet a-t-il besoin ? Installez ensuite la commande `corp-greet` (et ce dont elle a
besoin), lancez-la, et ne laissez aucun paquet à moitié installé.
""",
    """
**Hint 1.** Section @@ref:local@@ installs local files in two ways, with `dpkg` and with `apt`, and says
how to finish a half-done installation. The command that shows the metadata of a `.deb` file that is not
installed is in the table of section @@ref:dpkg@@.
""": """
**Indice 1.** La section @@ref:local@@ installe des fichiers locaux de deux façons, avec `dpkg` et avec
`apt`, et dit comment finir une installation faite à moitié. La commande qui montre les métadonnées d'un
fichier `.deb` non installé est dans le tableau de la section @@ref:dpkg@@.
""",
    """
**Hint 2.**

- Give the two files to the same command. `dpkg -i` with the file of `{greet}` alone ends with
  `dependency problems - leaving unconfigured`, and `dpkg -l {greet}` shows the state `iU`.
- In that case, install the other file, then `dpkg --configure -a`. Not `apt -f install`: with no
  repository to find the missing package, it would remove `{greet}`.
- With `apt install`, write a path (`./FILE.deb`): a name without `/` is searched in the repositories
  (`Unable to locate package`).
- `dpkg --audit` prints nothing when no package is half installed.
""": """
**Indice 2.**

- Donnez les deux fichiers à la même commande. `dpkg -i` avec le seul fichier de `{greet}` se termine
  par `dependency problems - leaving unconfigured`, et `dpkg -l {greet}` montre l'état `iU`.
- Dans ce cas, installez l'autre fichier, puis `dpkg --configure -a`. Pas `apt -f install` : sans dépôt
  où trouver le paquet manquant, il supprimerait `{greet}`.
- Avec `apt install`, écrivez un chemin (`./FILE.deb`) : un nom sans `/` est cherché dans les dépôts
  (`Unable to locate package`).
- `dpkg --audit` n'affiche rien quand aucun paquet n'est installé à moitié.
""",
    """
**Hint 3.** On `localdeb`, in a root shell (`sudo -i`):

```
cd {local}
dpkg -I {greet_file}
apt install ./*.deb
corp-greet
dpkg --audit
```
""": """
**Indice 3.** Sur `localdeb`, dans un shell root (`sudo -i`) :

```
cd {local}
dpkg -I {greet_file}
apt install ./*.deb
corp-greet
dpkg --audit
```
""",
    """
**Solution.** In a root shell (`sudo -i`): `dpkg -I {local}/{greet_file}` (the line `Depends:`), then
`apt install {local}/{lib_file} {local}/{greet_file}` (or `dpkg -i` of both; after a failed
`dpkg -i {greet_file}` alone: `dpkg -i {lib_file}` then `dpkg --configure -a`), `corp-greet`,
`dpkg --audit`.
""": """
**Solution.** Dans un shell root (`sudo -i`) : `dpkg -I {local}/{greet_file}` (la ligne `Depends:`), puis
`apt install {local}/{lib_file} {local}/{greet_file}` (ou `dpkg -i` des deux ; après un échec de
`dpkg -i {greet_file}` seul : `dpkg -i {lib_file}` puis `dpkg --configure -a`), `corp-greet`,
`dpkg --audit`.
""",
    """
The package that `{greet}` needs: @@{{needs:.+}}@@
""": """
Le paquet dont `{greet}` a besoin : @@{{needs:.+}}@@
""",
    """
**Hint 1.** It is on the `Depends:` line of the metadata of `{greet_file}`: type the name of the
package, without the version between parentheses (section @@ref:dpkg@@).
""": """
**Indice 1.** Il est sur la ligne `Depends:` des métadonnées de `{greet_file}` : tapez le nom du paquet,
sans la version entre parenthèses (section @@ref:dpkg@@).
""",
    """
**Answer.** `{needs}`.
""": """
**Réponse.** `{needs}`.
""",
    "both packages installed": "les deux paquets installés",
    "corp-greet works": "corp-greet fonctionne",
    "no package half installed": "aucun paquet à moitié installé",
    "the dependency of a .deb file": "la dépendance d'un fichier .deb",
    "Part 3 - A company repository": "Partie 3 - Un dépôt d'entreprise",
    "Using the company repository": "Utiliser le dépôt de l'entreprise",
    """
Section @@ref:sources@@. On `client`:

1. save the public key of the company repository (`{key}`) in `/etc/apt/keyrings/`;
2. declare the repository `{repo}` (a **flat** repository: its suite is `./`) in a file of
   `/etc/apt/sources.list.d/`, so that APT checks its signature **with that key**;
3. update the lists, and install `{tools}`.

Then look at how `{common}` came in (`apt-mark showauto | grep corp`: the whole list is long).
""": """
Section @@ref:sources@@. Sur `client` :

1. enregistrez la clé publique du dépôt de l'entreprise (`{key}`) dans `/etc/apt/keyrings/` ;
2. déclarez le dépôt `{repo}` (un dépôt **plat** : sa suite est `./`) dans un fichier de
   `/etc/apt/sources.list.d/`, pour qu'APT vérifie sa signature **avec cette clé** ;
3. mettez à jour les listes, et installez `{tools}`.

Regardez ensuite comment `{common}` est arrivé (`apt-mark showauto | grep corp` : la liste complète est
longue).
""",
    """
**Hint 1.** Section @@ref:sources@@: the example of a deb822 source, then the items on the flat
repositories and on the keys, with the command that fetches a key. Updating the lists and installing are
in the table of section @@ref:apt@@; `man sources.list` describes both formats.
""": """
**Indice 1.** Section @@ref:sources@@ : l'exemple d'une source deb822, puis les points sur les dépôts
plats et sur les clés, avec la commande qui récupère une clé. La mise à jour des listes et
l'installation sont dans le tableau de la section @@ref:apt@@ ; `man sources.list` décrit les deux
formats.
""",
    """
**Hint 2.**

- The name of the file decides its format: `.sources` for the lines `Types:`, `URIs:`..., `.list` for
  one line starting with `deb`. APT ignores a file with another extension.
- A flat repository has no `Components:` line.
- `Signed-By` holds the path of the key **file**, not its address (`not a fingerprint`).
  `gpg --show-keys` on that file must show a key: if not, the download went wrong.
- Read the end of `apt update` before you install: `is not signed` sends you back to the key,
  `does not have a Release file` to the address or to the suite.
""": """
**Indice 2.**

- Le nom du fichier décide de son format : `.sources` pour les lignes `Types:`, `URIs:`..., `.list` pour
  une seule ligne qui commence par `deb`. APT ignore un fichier d'une autre extension.
- Un dépôt plat n'a pas de ligne `Components:`.
- `Signed-By` contient le chemin du **fichier** de la clé, pas son adresse (`not a fingerprint`).
  `gpg --show-keys` sur ce fichier doit montrer une clé : sinon, le téléchargement s'est mal passé.
- Lisez la fin d'`apt update` avant d'installer : `is not signed` vous renvoie à la clé,
  `does not have a Release file` à l'adresse ou à la suite.
""",
    """
**Hint 3.** On `client`, in a root shell (`sudo -i`):

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
```

the file `/etc/apt/sources.list.d/corp.sources`:

```
{sources}```

then:

```
apt update
apt install {tools}
```
""": """
**Indice 3.** Sur `client`, dans un shell root (`sudo -i`) :

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
```

le fichier `/etc/apt/sources.list.d/corp.sources` :

```
{sources}```

puis :

```
apt update
apt install {tools}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
cat > /etc/apt/sources.list.d/corp.sources <<EOF
{sources}EOF
apt update
apt install {tools}
```

(one line: `deb [signed-by=/etc/apt/keyrings/corp.asc] {repo} ./` in `corp.list` works too).
`{common}` is automatic: `apt-mark showauto`.
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
mkdir -p /etc/apt/keyrings
curl -fsSL {key} -o /etc/apt/keyrings/corp.asc
cat > /etc/apt/sources.list.d/corp.sources <<EOF
{sources}EOF
apt update
apt install {tools}
```

(une ligne `deb [signed-by=/etc/apt/keyrings/corp.asc] {repo} ./` dans `corp.list` convient aussi).
`{common}` est automatique : `apt-mark showauto`.
""",
    "the repository declared with its key, the signature checked": "le dépôt déclaré avec sa clé, la signature vérifiée",
    "the signed index fetched": "l'index signé récupéré",
    "{p} installed": "{p} installé",
    "its dependency installed as automatic": "sa dépendance installée comme automatique",
    "Part 4 - Versions and holds": "Partie 4 - Versions et gels",
    "Versions and holds": "Versions et gels",
    """
Section @@ref:versions@@. On `upgrade` (the repository is configured), `corp-agent`, `corp-cli` and
`corp-db` are installed:

1. `{held}` must stay at its current version, even when somebody runs `apt upgrade`: put it on
   **hold**;
2. `{upgraded}` must be upgraded to the newest version of the repository;
3. version {start} of `{downgraded}` has a bug: go back to version **{target}**. Do it last, or hold
   `{downgraded}` too: an `apt upgrade` run afterwards would bring version {start} back.

Use `apt-cache policy` to see the versions.
""": """
Section @@ref:versions@@. Sur `upgrade` (le dépôt est configuré), `corp-agent`, `corp-cli` et `corp-db` sont
installés :

1. `{held}` doit rester à sa version actuelle, même quand quelqu'un lance `apt upgrade` : **gelez-le**
   (hold) ;
2. `{upgraded}` doit être mis à jour vers la version la plus récente du dépôt ;
3. la version {start} de `{downgraded}` a un bogue : revenez à la version **{target}**. Faites-le en dernier,
   ou gelez aussi `{downgraded}` : un `apt upgrade` lancé ensuite remettrait la version {start}.

Utilisez `apt-cache policy` pour voir les versions.
""",
    """
**Hint 1.** The commands to hold a package and to install a given version are at the beginning of
section @@ref:versions@@; section @@ref:further@@ explains how to read `apt-cache policy`.
""": """
**Indice 1.** Les commandes pour geler un paquet et pour installer une version donnée sont au début de
la section @@ref:versions@@ ; la section @@ref:further@@ explique comment lire `apt-cache policy`.
""",
    """
**Hint 2.**

- The order matters: the hold first, then the upgrade, and `{downgraded}` last.
- Before you confirm `apt upgrade`, look for `{held}` in its summary: it must be under `Not upgrading`.
- APT asks for a confirmation before it goes back to an older version; with `-y`, it refuses unless you
  add `--allow-downgrades`.
- `apt-mark showhold` lists the packages on hold, and the `Installed:` line of `apt-cache policy` gives
  the version in place.
""": """
**Indice 2.**

- L'ordre compte : le gel d'abord, puis la mise à jour, et `{downgraded}` en dernier.
- Avant de confirmer `apt upgrade`, cherchez `{held}` dans son résumé : il doit être sous
  `Not upgrading`.
- APT demande une confirmation avant de revenir à une version plus ancienne ; avec `-y`, il refuse, sauf
  si vous ajoutez `--allow-downgrades`.
- `apt-mark showhold` liste les paquets gelés, et la ligne `Installed:` d'`apt-cache policy` donne la
  version en place.
""",
    """
**Hint 3.** On `upgrade`, in a root shell (`sudo -i`), in this order:

```
apt-mark hold {held}
apt update
apt upgrade
apt install {downgraded}={target}
```
""": """
**Indice 3.** Sur `upgrade`, dans un shell root (`sudo -i`), dans cet ordre :

```
apt-mark hold {held}
apt update
apt upgrade
apt install {downgraded}={target}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
apt update
apt-mark hold {held}
apt upgrade                         # {upgraded} {newest}, {held} kept
apt install {downgraded}={target}            # a downgrade, last: confirm (or -y --allow-downgrades)
apt-mark showhold
```

(`apt-mark hold {downgraded}` as well keeps {target} through a later `apt upgrade`.)
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
apt update
apt-mark hold {held}
apt upgrade                         # {upgraded} {newest}, {held} gardé
apt install {downgraded}={target}            # un retour en arrière, en dernier : confirmez (ou -y --allow-downgrades)
apt-mark showhold
```

(`apt-mark hold {downgraded}` en plus garde la {target} lors d'un `apt upgrade` ultérieur.)
""",
    "{p} held at its version": "{p} gelé à sa version",
    "{p} upgraded": "{p} mis à jour",
    "{p} back to {v}": "{p} revenu à {v}",
    "Part 5 - Removing packages": "Partie 5 - Supprimer des paquets",
    "Removing packages": "Supprimer des paquets",
    """
Section @@ref:remove@@. On `cleanup`:

1. remove `{legacy}`, but keep its configuration (it may come back);
2. remove `{old}` and every trace of it, configuration included;
3. remove `{viewer}`, and then the packages that were installed only for it (and nothing else:
   `{keep}` stays).
""": """
Section @@ref:remove@@. Sur `cleanup` :

1. supprimez `{legacy}`, mais gardez sa configuration (il pourrait revenir) ;
2. supprimez `{old}` et toute trace de lui, configuration comprise ;
3. supprimez `{viewer}`, puis les paquets qui n'avaient été installés que pour lui (et rien d'autre :
   `{keep}` reste).
""",
    """
**Hint 1.** The table of section @@ref:remove@@ tells what each command leaves behind; how APT remembers
the packages that came as dependencies is under the table of section @@ref:apt@@.
""": """
**Indice 1.** Le tableau de la section @@ref:remove@@ dit ce que chaque commande laisse derrière elle ;
la façon dont APT se souvient des paquets venus comme dépendances est sous le tableau de la section
@@ref:apt@@.
""",
    """
**Hint 2.**

- `apt remove {viewer}` leaves its library: APT only says that it is `no longer required`. It takes one
  more command, and only **after** the viewer is gone.
- That command removes automatic packages only: `apt-mark showauto | grep corp` shows which ones are.
- At the end, `dpkg -l 'corp-*'` must show `rc` for `{legacy}` and no line at all for `{old}`. If
  `{old}` is still there with `rc`, its configuration is kept: `apt purge` works on it too.
""": """
**Indice 2.**

- `apt remove {viewer}` laisse sa bibliothèque : APT dit seulement qu'elle n'est plus nécessaire
  (`no longer required`). Il faut une commande de plus, et seulement **après** le départ du visualiseur.
- Cette commande ne supprime que des paquets automatiques : `apt-mark showauto | grep corp` montre
  lesquels le sont.
- À la fin, `dpkg -l 'corp-*'` doit montrer `rc` pour `{legacy}` et aucune ligne pour `{old}`. Si
  `{old}` est encore là avec `rc`, sa configuration est gardée : `apt purge` marche aussi sur lui.
""",
    """
**Hint 3.** On `cleanup`, in a root shell (`sudo -i`):

```
apt remove {legacy}
apt purge {old}
apt remove {viewer}
apt autoremove
dpkg -l 'corp-*'
```
""": """
**Indice 3.** Sur `cleanup`, dans un shell root (`sudo -i`) :

```
apt remove {legacy}
apt purge {old}
apt remove {viewer}
apt autoremove
dpkg -l 'corp-*'
```
""",
    """
**Solution.** In a root shell (`sudo -i`): `apt remove {legacy}`; `apt purge {old}`; `apt remove {viewer}`
then `apt autoremove` (it removes `{libview}`, marked automatic). Check with `dpkg -l 'corp-*'`.
""": """
**Solution.** Dans un shell root (`sudo -i`) : `apt remove {legacy}` ; `apt purge {old}` ;
`apt remove {viewer}` puis `apt autoremove` (il supprime `{libview}`, marqué automatique). Vérifiez avec
`dpkg -l 'corp-*'`.
""",
    "{p} removed, its configuration kept": "{p} supprimé, sa configuration gardée",
    "{p} purged": "{p} purgé",
    "the viewer and its orphaned library removed, the rest kept": "la visionneuse et sa bibliothèque orpheline supprimées, le reste gardé",
    "Bonus": "Bonus",
    "Bonus: a package of your own, a priority": "Bonus : un paquet à vous, une priorité",
    """
Sections @@ref:build@@ and @@ref:versions@@.

1. On `localdeb`, build a package `{hello}`, version **{version}**, that installs the script `{bin}`
   (it prints `hello`), and install it.
2. On `client`, once part 3 is done: give every package of the company repository the priority
   **{priority}** (check with `apt-cache policy {tools}`).
""": """
Sections @@ref:build@@ et @@ref:versions@@.

1. Sur `localdeb`, construisez un paquet `{hello}`, version **{version}**, qui installe le script `{bin}`
   (il affiche `hello`), et installez-le.
2. Sur `client`, une fois la partie 3 faite : donnez à chaque paquet du dépôt de l'entreprise la priorité
   **{priority}** (vérifiez avec `apt-cache policy {tools}`).
""",
    """
**Hint 1.** The example of section @@ref:build@@ builds a package that is almost the one asked for. The
file that gives a priority to a repository is in section @@ref:versions@@; `man apt_preferences`
describes its fields.
""": """
**Indice 1.** L'exemple de la section @@ref:build@@ construit un paquet qui est presque celui demandé.
Le fichier qui donne une priorité à un dépôt est dans la section @@ref:versions@@ ;
`man apt_preferences` décrit ses champs.
""",
    """
**Hint 2.**

- The directory you build is a small copy of `/`: the script goes to `DIR{bin}`, next to `DIR/DEBIAN/`.
  Before you install, `dpkg -c` on the file must show that path, with the `x` of an executable.
- `control` is one field per line, and its last line ends with a newline too (`missing final newline`).
- In the preferences, `origin` takes the name of the host only, as in the address of the repository,
  without `http://`.
- `apt-cache policy {tools}` applies the file at once, with no `apt update`: the priority is the number
  before `{origin}`.
""": """
**Indice 2.**

- Le répertoire que vous construisez est une petite copie de `/` : le script va dans `DIR{bin}`, à côté
  de `DIR/DEBIAN/`. Avant d'installer, `dpkg -c` sur le fichier doit montrer ce chemin, avec le `x` d'un
  exécutable.
- `control` a un champ par ligne, et sa dernière ligne finit aussi par un retour à la ligne
  (`missing final newline`).
- Dans les préférences, `origin` prend seulement le nom de la machine, comme dans l'adresse du dépôt,
  sans `http://`.
- `apt-cache policy {tools}` applique le fichier tout de suite, sans `apt update` : la priorité est le
  nombre devant `{origin}`.
""",
    """
**Hint 3.** On `localdeb`, in a root shell (`sudo -i`):

```
cd /root
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin}
chmod 755 {hello}{bin}
```

the file `/root/{hello}/DEBIAN/control`:

```
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
```

then:

```
cd /root
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

On `client`, in a root shell too, the file `/etc/apt/preferences.d/corp`:

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```
""": """
**Indice 3.** Sur `localdeb`, dans un shell root (`sudo -i`) :

```
cd /root
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin}
chmod 755 {hello}{bin}
```

le fichier `/root/{hello}/DEBIAN/control` :

```
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
```

puis :

```
cd /root
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

Sur `client`, dans un shell root aussi, le fichier `/etc/apt/preferences.d/corp` :

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```
""",
    """
**Solution.** On `localdeb`, in a root shell (`sudo -i`):

```
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin} && chmod 755 {hello}{bin}
cat > {hello}/DEBIAN/control <<EOF
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

On `client`, part 3 done, in a root shell too, the file `/etc/apt/preferences.d/corp`:

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```

then `apt-cache policy {tools}`: the versions of `mirror` at {priority}.
""": """
**Solution.** Sur `localdeb`, dans un shell root (`sudo -i`) :

```
mkdir -p {hello}/DEBIAN {hello}{bindir}
printf '#!/bin/sh\\necho hello\\n' > {hello}{bin} && chmod 755 {hello}{bin}
cat > {hello}/DEBIAN/control <<EOF
Package: {hello}
Version: {version}
Architecture: all
Maintainer: Me <me@example.org>
Description: says hello
EOF
dpkg-deb --build --root-owner-group {hello} {hello}_{version}_all.deb
dpkg -i {hello}_{version}_all.deb
{hello}
```

Sur `client`, la partie 3 faite, dans un shell root aussi, le fichier `/etc/apt/preferences.d/corp` :

```
Package: *
Pin: origin mirror
Pin-Priority: {priority}
```

puis `apt-cache policy {tools}` : les versions de `mirror` à {priority}.
""",
    "a package built and installed": "un paquet construit et installé",
    "the company repository at priority {p}": "le dépôt de l'entreprise à la priorité {p}",
}}
