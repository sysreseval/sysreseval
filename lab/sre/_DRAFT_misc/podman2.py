"""Podman 2: rootless containers, user namespaces, networks and pods.

What it teaches: rootless Podman (a user's own store, no privilege), subordinate ids and user namespaces
(``/etc/subuid``, the uid map, ``podman unshare``), the session of a user and the linger (rootless
containers die with the user manager), the rootless network (pasta) and ports below 1024
(``ip_unprivileged_port_start``), ownership across the namespace (``podman unshare chown``,
``--userns=keep-id``), a user's own networks with name resolution, pods (shared namespaces, the infra
container), cgroup limits through the delegation of the user manager; bonus, rootless containers started
again at boot (``podman-restart.service`` of the user).

Machines, one network ``lan`` (a switch, a /24 drawn in 192.168.0.0/16):

- ``host1``: ``sysreseval/devops13`` 1.44, privileged, systemd; a user ``dev`` (name drawn) given with a
  subordinate range of its own (drawn), its linger on, the Docker Hub images of the lab in its store and the
  application ``~/app/app.py``;
- ``client``: base13, from which the published services are reached.

Parts (82 + 6), each on objects of its own: 1 a rootless user from scratch (a second user, its exact
subordinate range, linger, ``site`` published) 16 · 2 a port below 1024 for dev (the sysctl at run time and in
``/etc/sysctl.d``, ``front``) 8 · 3 ownership across dev's namespace (two typed uids, ``~/uploads`` owned by a
uid of the containers, ``notes`` with ``--userns=keep-id``) 16 · 4 a network of dev (subnet, ``db`` and ``app``
resolving each other) 14 · 5 a pod (``web`` and ``cache`` over localhost) 16 · 6 the limits of ``cruncher``
(memory, processes, processor) 12 · bonus a container of dev started again at boot 6.

States: ``initial`` addresses the machines, prepares host1 (shared ``/``, the kernel's
``ip_unprivileged_port_start`` 1024), creates dev with its range and linger and loads its images.
``restore_images`` (allowed to the students) loads dev's images again. Each ``solve_partN`` applies its part,
``solve_bonus`` the bonus, ``final`` all of them and the typed answers.

Grading: on host1 the stores of dev and of the second user read as each user (``podman_helpers.snapshot_cmd``
with the user's runtime directory, only when the user has one), the subordinate ids, the sysctl files and the
linger, a probe (the sysctl at run time, the uids, the owners of two paths), dev's unit
``podman-restart.service``; from client the published services.

Written in English first, its French in ``_TRANSLATIONS['fr']`` (2026-12-19). Checked live with Podman 5.4.2
(Debian 13, Kathara, 2026-12-17).
"""
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from docker_helpers import app_document, app_source, blocks_cmd, parse_blocks
from http_proxy import parse_reply, request_cmd
from ips import random_ipv4networks
from net_config import set_net_config_entry
from podman_helpers import (
    LOAD_CMD, add_user_cmd, as_user, files_cmd, has_subnet, id_maps, linger_cmd, mount_at, networks_of,
    parse_files,
    parse_snapshot, parse_units, pod_published, prepare_host, published, published_ports, restart_policy, running,
    same_net_ns,
    snapshot_cmd, subid_entries, subid_range, units_cmd,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Rootless Podman: user namespaces, networks and pods",
           fr="Podman rootless : espaces de noms utilisateur, réseaux et pods")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
eval_interval_without_exam_mode = 180
eval_before_exit = True
# nested rootless Podman needs the standard subordinate ranges, which a machine of the Podman engine
# (65536 ids) cannot give: the Docker engines only
container_engines = ("kathara", "kathara-kvm")

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("devops13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# memory (memory.current - inactive_file) measured: a host with a rootless user's nine containers
# 390 MiB (about MiB / 4, like the other DevOps labs)
HOST_WEIGHT = 100
MACHINES = ("host1", "client")

SUBUID, SUBGID = "/etc/subuid", "/etc/subgid"
SYSCTL_D = "/etc/sysctl.d"
SYSCTL_FILE = f"{SYSCTL_D}/60-rootless-ports.conf"
LINGER_DIR = "/var/lib/systemd/linger"
PORT_KEY = "net.ipv4.ip_unprivileged_port_start"
APP_PORT = 8080
NGINX_ROOT = "/usr/share/nginx/html"
RANGE = 65536

# what the instances draw from (no name is one of the course or of the users of the image)
USERS = ("ada", "grace", "linus", "ken", "dennis", "barbara", "margaret", "alan", "edsger", "donald", "frances",
         "radia", "hedy", "katherine")
WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "linden", "maple", "nectar", "opal", "pepper", "quill", "raven", "saffron", "tundra")
LOW_PORTS = (80, 81, 88, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99)
CPUS = ("0.25", "0.5", "0.75", "1.5")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    dev: str = ''
    dev_start: int = 0
    user: str = ''
    user_start: int = 0
    token: str = ''
    site_port: int = 0
    low_port: int = 0
    app_port: int = 0
    pod_port: int = 0
    uid_in: int = 0          # a uid of dev's containers: its uid on host1 (typed)
    uid_back: int = 0        # a uid of dev's containers, given by its uid on host1 (typed)
    uploads_uid: int = 0     # the owner of ~/uploads, as dev's containers see it
    notes_file: str = ''
    net_name: str = ''
    pod_name: str = ''
    memory_mb: int = 0
    pids_limit: int = 0
    cpus: str = ''
    keeper: str = ''

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        dev, user = rng.sample(USERS, 2)
        dev_k, user_k = rng.sample(range(8, 64), 2)
        site_port, app_port, pod_port = rng.sample(range(8100, 9000), 3)
        uid_in, uid_back, uploads_uid = rng.sample([n for n in range(100, 1000) if n not in (101, 999)], 3)
        net_word, pod_word, keeper = rng.sample(WORDS, 3)
        data = cls(
            dev=dev, dev_start=RANGE * dev_k, user=user, user_start=RANGE * user_k,
            token=f"{rng.choice(WORDS)}-{secrets.token_hex(3)}",
            site_port=site_port, low_port=rng.choice(LOW_PORTS), app_port=app_port, pod_port=pod_port,
            uid_in=uid_in, uid_back=uid_back, uploads_uid=uploads_uid,
            notes_file=f"memo-{secrets.token_hex(3)}.txt",
            net_name=f"{net_word}-net", pod_name=f"{pod_word}-pod",
            memory_mb=16 * rng.randint(4, 12), pids_limit=rng.randint(30, 90), cpus=rng.choice(CPUS),
            keeper=f"{keeper}-keeper",
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("192.168.0.0/16"))[0]
        data.nets.apps = IPv4Network(f"10.{rng.randint(100, 199)}.{rng.randint(0, 255)}.0/24")
        hosts = list(data.nets.lan.hosts())
        for name, index in (("host1", 10), ("client", 100)):
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    def host_uid(self, inside: int) -> int:
        """The uid on host1 of the uid *inside* (>= 1) of dev's containers."""
        return self.dev_start + inside - 1

    @property
    def cpu_max(self) -> str:
        return f"{round(float(self.cpus) * 100000)} 100000"


# ---------------------------------------------------------------------------
# the solutions (shell commands, the same in the solve states and in the instructor texts)
# ---------------------------------------------------------------------------


def sol_part1_root(d: Data) -> list:
    return [
        f"useradd -m -s /bin/bash -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 {d.user}",
        f"usermod --add-subuids {subid_range(d.user_start)} --add-subgids {subid_range(d.user_start)} {d.user}",
        f"loginctl enable-linger {d.user}",
    ]


def sol_part1_user(d: Data) -> list:
    return [
        "sre-podman-load nginx",
        "mkdir -p ~/www",
        f"echo {d.token} > ~/www/index.html",
        f"podman run -d --name site -p {d.site_port}:80 -v ~/www:{NGINX_ROOT}:ro docker.io/library/nginx:alpine",
    ]


def sol_part2_root(d: Data) -> list:
    return [f"echo '{PORT_KEY} = {d.low_port}' > {SYSCTL_FILE}",
            f"sysctl -w {PORT_KEY}={d.low_port}"]


def sol_part2_dev(d: Data) -> list:
    return [f"podman run -d --name front -p {d.low_port}:80 docker.io/library/nginx:alpine"]


def sol_part3_dev(d: Data) -> list:
    return [
        "mkdir -p ~/uploads ~/notes",
        f"podman unshare chown {d.uploads_uid}:{d.uploads_uid} ~/uploads",
        f"podman run --name notes --userns=keep-id -v ~/notes:/notes docker.io/library/alpine:latest "
        f"touch /notes/{d.notes_file}",
    ]


def sol_part4_dev(d: Data) -> list:
    return [
        f"podman network create --subnet {d.nets.apps} {d.net_name}",
        f"podman run -d --name db --network {d.net_name} docker.io/library/redis:alpine",
        f"podman run -d --name app --network {d.net_name} -e REDIS_HOST=db -p {d.app_port}:{APP_PORT} "
        "-v ~/app:/app:ro docker.io/library/python:alpine python3 /app/app.py",
    ]


def sol_part5_dev(d: Data) -> list:
    return [
        f"podman pod create --name {d.pod_name} -p {d.pod_port}:{APP_PORT}",
        f"podman run -d --pod {d.pod_name} --name {d.pod_name}-cache docker.io/library/redis:alpine",
        f"podman run -d --pod {d.pod_name} --name {d.pod_name}-web -e REDIS_HOST=127.0.0.1 -v ~/app:/app:ro "
        "docker.io/library/python:alpine python3 /app/app.py",
    ]


def sol_part6_dev(d: Data) -> list:
    return [f"podman run -d --name cruncher --memory {d.memory_mb}m --pids-limit {d.pids_limit} --cpus {d.cpus} "
            "docker.io/library/busybox:latest sleep infinity"]


def sol_bonus_dev(d: Data) -> list:
    return [f"podman run -d --name {d.keeper} --restart=always docker.io/library/nginx:alpine",
            "systemctl --user enable podman-restart.service"]


def _code(lines, lang: str = '') -> str:
    text = "\n".join(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "host1": {**INIT, "color": "lightblue", "weight": HOST_WEIGHT},
        "client": {"color": "lightgrey"},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        # a default route on every machine, as on any host: pasta gives a rootless container the addresses and
        # routes of the host's interface that has the default route; without one it takes the first interface
        # with an address, which is podman0 once root runs a container, and the container's replies are lost
        # (measured with Podman 5.4.2, 2026-12-17)
        gateway = IPv4Interface(f"{list(d.nets.lan.hosts())[0]}/{d.nets.lan.prefixlen}").ip
        default = IPv4Network("0.0.0.0/0")
        self.net_config = {m: [([getattr(d.ips, m)], [(default, gateway)])] for m in MACHINES}
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Rootless containers"), tag="rootless")
            + tr("""
Podman runs containers for any user, with **no privilege**: a **rootless** container is a process of that
user, started by the user's own `podman` (no daemon, no root process, no group that would give root like
Docker's `docker` group). An escape from such a container gives the attacker an unprivileged account, not
root of the host.

Each user has an own Podman: the store in `~/.local/share/containers/storage`, the configuration in
`~/.config/containers/`, the runtime files in `$XDG_RUNTIME_DIR/containers` (`/run/user/<uid>`). `podman ps`
of a user shows that user's containers only, root's `podman ps` none of them. The images too: a user loads
or pulls its own copy (in this lab, the command `sre-podman-load` loads the images shipped in the machine into
the store of whoever runs it).
""")
            + info_subtitle(tr("User namespaces and subordinate ids"), tag="subids")
            + tr("""
A container needs several users (root, `nginx`, `redis`...), but an ordinary user is one uid. The kernel's
**user namespace** maps the uids of the container to uids of the host: root of the container is the user
itself, the other uids come from a range the administrator gives the user, its **subordinate ids**:

```
# /etc/subuid (and /etc/subgid for the groups): user:first:count
carol:300000:65536
```

With this range, the uid map of carol's containers (`podman unshare cat /proc/self/uid_map`, the columns:
first uid inside, first uid outside, count) reads:

```
         0       1005          1
         1     300000      65536
```

uid 0 of the containers is carol (1005); uid *n* ≥ 1 is `300000 + n - 1` on the host. A process of uid 70
in a container is the process of uid 300069 in `ps` of the host; a file the container gives to uid 70 belongs
to 300069. The range must hold every uid of the images (65536: up to 65535, `nobody`).

- `useradd` gives a new user the next free range of 65536 ids above 100000 (`SUB_UID_MIN`,
  `SUB_UID_COUNT` of `/etc/login.defs`; `useradd -K SUB_UID_COUNT=0` gives none). A site that plans its ranges
  gives them itself: `usermod --add-subuids 300000-365535 --add-subgids 300000-365535 carol` (and
  `--del-subuids` / `--del-subgids` to take one away). Ranges must not overlap.
- The setuid helpers `newuidmap` / `newgidmap` (package `uidmap`) write the map for the user: only the ids
  these files give the user.
- The namespace is made by the first `podman` command of the user and kept by a pause process: after a change
  of the ranges, `podman system migrate` makes it again with the new ones.
- `podman unshare <command>` runs a command in that namespace: `podman unshare id` says `uid=0(root)`.
""")
            + info_subtitle(tr("The session of a user, and the linger"), tag="session")
            + tr("""
Rootless Podman relies on the user's **systemd session**: the runtime directory `/run/user/<uid>`
(`XDG_RUNTIME_DIR`), the user's own systemd (`user@<uid>.service`), which manages the cgroups of the
containers. A real login gives them: `ssh carol@host`, a desktop session, `machinectl shell carol@`, or
`su - carol` (the `-`, a login shell: here pam_systemd opens a session). A plain `su carol` or `sudo -u carol`
does not.

When the last session of a user ends, systemd stops the user's manager, removes `/run/user/<uid>` **and
kills the user's processes, the rootless containers with them** (each `conmon` is in a unit of the user's
manager). For containers that outlive the session, the administrator enables the user's **linger**: the
manager starts at boot and stays.

```
loginctl enable-linger carol        # /var/lib/systemd/linger/carol; disable-linger: the contrary
loginctl show-user carol -p Linger
```
""")
            + info_subtitle(tr("The rootless network and ports below 1024"), tag="network")
            + tr("""
A user cannot create interfaces on the host: Podman 5 gives a rootless container its own network
namespace, connected by **pasta**, a program of the user that copies the traffic between that namespace and
the host's sockets. `-p 8080:80` makes pasta listen on port 8080 of the host (as the user) and pass each
connection to port 80 of the container. pasta gives the container the address and the routes of the host's
interface that has the **default route** (`podman unshare --rootless-netns ip addr` shows the namespace of
the user's networks); a host without a default route leaves pasta to take the first interface with an
address, which may be a bridge of root's containers (`podman0`): the replies of the container are then lost.

A user may not listen on a port below 1024: the first one an unprivileged process may take is
`net.ipv4.ip_unprivileged_port_start` (1024 by default), and

```
Error: ... Failed to bind port 81 (Permission denied) ...
```

The administrator lowers it (`sysctl -w net.ipv4.ip_unprivileged_port_start=81`: every user may then take
ports 81 to 1023) and makes it permanent in a file of `/etc/sysctl.d/` (read at boot; `sysctl --system`
reads them all now):

```
# /etc/sysctl.d/60-rootless-ports.conf
net.ipv4.ip_unprivileged_port_start = 81
```
""")
            + info_subtitle(tr("Files across the namespace"), tag="files")
            + tr("""
A directory of the user mounted into a container (`-v ~/data:/data`) keeps its owner: the user, which the
container sees as root. A service that runs as another uid inside (nginx's workers, redis) sees the files of
a stranger. Two ways:

- **give the files to the uid of the container**, in the namespace: `podman unshare chown 70:70 ~/data`
  (on the host, `ls -ln` then shows 300069 with the range above); the `:U` option of a volume does the same
  at each start (`-v ~/data:/data:U`); to take them back: `podman unshare chown 0:0 ~/data`;
- **run the container as the user's own uid**: `--userns=keep-id` maps the user's uid to the same uid inside
  (and starts the process as it): what the container writes belongs to the user, as with any program of the
  user (`--userns=keep-id:uid=70,gid=70` maps it to another uid inside).
""")
            + info_subtitle(tr("Networks of a user"), tag="networks")
            + tr("""
A user makes networks of its own, as root does, inside the network namespace that Podman keeps for the user's
containers (the *rootless network namespace*); they do not show on the host:

```
podman network create --subnet 10.66.1.0/24 backend
podman run -d --name db --network backend redis:alpine
podman run -d --name web --network backend -p 8080:80 ...
```

On such a network (not on the default `podman` network) **aardvark-dns** answers the names of the
containers: `web` reaches `db` by its name (`db.dns.podman` too). A container publishes only the ports given
with `-p`: here `db` is reached by `web`, not from outside.
""")
            + info_subtitle(tr("Pods"), tag="pods")
            + tr("""
A **pod** is a group of containers that share namespaces, as the containers of a Kubernetes pod do: by
default the network (one address, one `localhost`, one set of ports), the hostname and IPC. An **infra
container** (`<id>-infra`, a pause process) holds the namespaces from the start; the containers of the pod
join them. The ports are published **by the pod**:

```
podman pod create --name shop -p 8080:80
podman run -d --pod shop --name shop-cache redis:alpine
podman run -d --pod shop --name shop-web ...          # reaches redis at 127.0.0.1:6379
podman pod ps; podman ps --pod
podman pod stop shop; podman pod rm shop
```

`/proc/<pid>/ns/net` of every process of the pod names the same namespace (`readlink` shows its inode).
""")
            + info_subtitle(tr("Limits of a rootless container"), tag="limits")
            + tr("""
`--memory`, `--pids-limit`, `--cpus` write the files of the container's cgroup (v2): `memory.max` (bytes),
`pids.max`, `cpu.max` (`<quota> <period>` in µs: `--cpus 0.5` is `50000 100000`). A user may write them only
in a part of the cgroup tree delegated to it: the user's systemd delegates its subtree with the controllers
`cpu`, `memory` and `pids` here (`cat /sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/cgroup.subtree_control`).
The cgroup of a process is named in `/proc/<pid>/cgroup`, its files in `/sys/fs/cgroup/<that path>/`.
""")
            + info_subtitle(tr("Started again at boot"), tag="boot")
            + tr("""
The user's systemd has the same `podman-restart.service` as root's (@@ref:rootless@@: no daemon): enabled
for the user, it starts the user's containers of policy `--restart=always` when the user's manager starts,
which is at boot with the linger:

```
systemctl --user enable podman-restart.service      # as the user, in a session of the user
```

The cleaner way is a unit of systemd per container, written with Quadlet (lab *Podman 3*).
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "127.0.0.1 localhost\n" + "".join(f"{d.ip(m)} {m}\n" for m in MACHINES)

    def as_dev(self, commands, step: int = 1, timeout: int = 120):
        for command in commands:
            self.cmd("host1", as_user(self.data.dev, command), step=step, timeout=timeout, allow_error=True)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "nameserver 127.0.0.1\n" if m == "host1" else "")
        prepare_host(self, "host1", step=1)
        self.cmd("host1", add_user_cmd(d.dev, d.dev_start), step=1)
        self.cmd("host1", linger_cmd(d.dev), step=1, timeout=40)
        self.file("host1", f"/home/{d.dev}/app/app.py", app_source(), owner=f"{d.dev}:{d.dev}", step=2)
        self.cmd("host1", f"chown {d.dev}: /home/{d.dev}/app", step=2)
        self.cmd("host1", as_user(d.dev, f"{LOAD_CMD} >/dev/null"), step=2, timeout=240)

    @sre_state(user_allowed=True, description=tr(
        "Loads the lab's images again into the store of the given user (after a `podman system prune -a`, "
        "for example).",
        fr="Recharge les images du TP dans le stockage de l'utilisateur donné (après un `podman system prune -a`, par exemple)."))
    def restore_images(self):
        self.cmd("host1", as_user(self.data.dev, f"{LOAD_CMD} >/dev/null"), timeout=240)

    # one helper per part, used by its solve_ state and by final

    def _solve_part1(self):
        d = self.data
        for command in sol_part1_root(d):
            self.cmd("host1", command, allow_error=True, timeout=40)
        for command in sol_part1_user(d):
            self.cmd("host1", as_user(d.user, command), allow_error=True, timeout=240)

    def _solve_part2(self):
        for command in sol_part2_root(self.data):
            self.cmd("host1", command, allow_error=True)
        self.as_dev(sol_part2_dev(self.data))

    def _solve_part3(self):
        self.as_dev(sol_part3_dev(self.data))

    def _solve_part4(self):
        self.as_dev(sol_part4_dev(self.data))

    def _solve_part5(self):
        self.as_dev(sol_part5_dev(self.data))

    def _solve_part6(self):
        self.as_dev(sol_part6_dev(self.data))

    def _solve_bonus(self):
        self.as_dev(sol_bonus_dev(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the second user, its range, site)",
                                                  fr="Partie 1 : solution (le second utilisateur, sa plage, site)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the sysctl, front on a low port)",
                                                  fr="Partie 2 : solution (le sysctl, front sur un port bas)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (uploads, notes; the answers)",
                                                  fr="Partie 3 : solution (uploads, notes ; les réponses)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the network, db and app)",
                                                  fr="Partie 4 : solution (le réseau, db et app)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the pod and its two containers)",
                                                  fr="Partie 5 : solution (le pod et ses deux conteneurs)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (cruncher and its limits)",
                                                  fr="Partie 6 : solution (cruncher et ses limites)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (a container started again at boot)",
                                                  fr="Bonus : solution (un conteneur relancé au démarrage)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus, the answers filled.",
                                                  fr="Toutes les parties et le bonus, les réponses remplies."))
    def final(self):
        """Every grade element at its maximum, bonus included (the answers through cheat_answers)."""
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


def _norm(value) -> str:
    return str(value or '').strip()


def _int(value, default: int = -1) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _sysctl_files_value(files: dict, key: str) -> int:
    """The value of *key* in the files of /etc/sysctl.d (the last file in name order wins), -1."""
    value = -1
    for path in sorted(files):
        if not path.startswith(SYSCTL_D + '/'):
            continue
        for line in files[path].splitlines():
            name, sep, rest = line.partition('=')
            if sep and name.strip() == key and not name.strip().startswith(('#', ';')):
                value = _int(rest, value)
    return value


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        dev, user = d.dev, d.user

        def run(machine, command, timeout=60):
            return self.test(machine, command, timeout=timeout, allow_error=True)[0]

        # -- every test first (no short circuit: the commands are the same on every pass) --
        snap_dev = parse_snapshot(run("host1", snapshot_cmd(dev), timeout=90))
        snap_user = parse_snapshot(run("host1", snapshot_cmd(user), timeout=90))
        files = parse_files(run("host1", files_cmd([SUBUID, SUBGID, f"{SYSCTL_D}/*.conf", f"{LINGER_DIR}/*"])))
        probe = parse_blocks(run("host1", blocks_cmd({
            "port_start": f"sysctl -n {PORT_KEY}",
            "dev_uid": f"id -u {dev}",
            "user_uid": f"id -u {user}",
            "uploads": f"stat -c '%u' /home/{dev}/uploads",
            "notes": f"stat -c '%u' /home/{dev}/notes/{d.notes_file}",
        })))
        units_dev = parse_units(run("host1", units_cmd(["podman-restart.service"], user=dev)))

        def page(port):
            return parse_reply(*self.test("client", request_cmd(f"http://host1:{port}/", max_time=5),
                                          timeout=20, allow_error=True))

        site_page, low_page, app_page, pod_page = (page(p) for p in (d.site_port, d.low_port, d.app_port,
                                                                     d.pod_port))
        dev_uid = _int(probe.get("dev_uid"))
        user_uid = _int(probe.get("user_uid"))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Podman 2: this session"),
            hash="d7d5a19a05863513",
            description=tr("""
Two machines on the network `{net}`: `host1` ({host1}), where you work, and `client` ({client}), to test what
host1 publishes.

On host1, the user **`{dev}`** is ready: subordinate ids `{dev_range}` (65536 ids from {dev_start}), its
linger enabled, the Docker Hub images of the lab in its store (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), the application `~/app/app.py`. Work as
it with `su - {dev}` (or `machinectl shell {dev}@`) from root's shell; parts 2 to 6 and the bonus are done
as {dev} (and as root where the text says so).

The values of your session:

| what | value | part |
|---|---|---|
| the second user / its subordinate ids | `{user}` / `{user_range}` | 1 |
| the port of `site` / its page | {site_port} / `{token}` | 1 |
| the port below 1024 of `front` | {low_port} | 2 |
| the network of dev / its subnet | `{net_name}` / `{apps}` | 4 |
| the port of `app` | {app_port} | 4 |
| the pod / its port | `{pod}` / {pod_port} | 5 |
| the limits of `cruncher` | {memory} MiB, {pids} processes, {cpus} processor | 6 |
| the container started again at boot | `{keeper}` | bonus |

**How to work.** The machines have no Internet access: the images are those of the machine
(`sre-podman-load` loads them into the store of whoever runs it). The parts are independent: do them in any
order; a part done gives all its points. If {dev}'s images are removed, the state *restore_images* loads them
again.

**What the evaluation does.** As root, it reads the containers of {dev} and of `{user}` **with their own
podman** (only when the user has a session or the linger: a user without either has no running
containers), `/etc/subuid`, `/etc/subgid`, `/etc/sysctl.d/`, the linger, the owners of two paths, and asks the
published services from `client`.
""").format(net=d.nets.lan, host1=d.ip("host1"), client=d.ip("client"), dev=dev, dev_range=subid_range(d.dev_start),
            dev_start=d.dev_start, user=user, user_range=subid_range(d.user_start), site_port=d.site_port,
            token=d.token, low_port=d.low_port, net_name=d.net_name, apps=d.nets.apps, app_port=d.app_port,
            pod=d.pod_name, pod_port=d.pod_port, memory=d.memory_mb, pids=d.pids_limit, cpus=d.cpus,
            keeper=d.keeper)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(82 + 6, the typed answers through the cheat answers); `solve_part1` to `solve_part6` and `solve_bonus` apply
one part each, as root and as the users (`runuser -l`).
""")),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A rootless user from scratch"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A rootless user from scratch"),
            hash="8fed3860900f3b15",
            description=tr("""
Sections @@ref:rootless@@, @@ref:subids@@, @@ref:session@@ and @@ref:network@@. As root on `host1`:

1. Create the user `{user}` (a home, `bash`) whose subordinate uids **and** gids are exactly the range
   `{range}` given by the site's plan, and no other.
2. Its containers must keep running after it logs out.

Then as `{user}`:

3. Load the image `nginx` into its store (`sre-podman-load nginx`).
4. Start a container `site` from `docker.io/library/nginx:alpine` that publishes port **{port}** of host1 and
   serves a directory of `{user}` (read-only) whose `index.html` holds the word `{token}`. Check from `client`.

With `ps` on host1 as root: which uid runs the nginx workers (uid 101 in the container)?
""").format(user=user, range=subid_range(d.user_start), port=d.site_port, token=d.token)
            + instructor(tr("""
**Solution.** As root:
{root}
then `su - {user}` and:
{user_code}
The workers run as uid {worker} on host1 ({start} + 101 − 1).
""").format(root=_code(sol_part1_root(d)), user=user, user_code=_code(sol_part1_user(d)),
            worker=d.user_start + 100, start=d.user_start)),
        )
        user_exists = user_uid >= 0
        uid_ranges = subid_entries(files.get(SUBUID, ''), user)
        gid_ranges = subid_entries(files.get(SUBGID, ''), user)
        expected = [(d.user_start, RANGE)]
        site = snap_user.container("site")
        site_proc = snap_user.proc(site)
        self.add_grade_element(title=no_tr("user_exists"), max_grade=1, grade_part=part1,
                               grade=int(user_exists), description=tr("the second user exists"))
        self.add_grade_element(title=no_tr("user_subuids"), max_grade=3, grade_part=part1,
                               grade=3 * int(user_exists and uid_ranges == expected),
                               description=tr("exactly its subordinate uids"))
        self.add_grade_element(title=no_tr("user_subgids"), max_grade=2, grade_part=part1,
                               grade=2 * int(user_exists and gid_ranges == expected),
                               description=tr("exactly its subordinate gids"))
        self.add_grade_element(title=no_tr("user_linger"), max_grade=2, grade_part=part1,
                               grade=2 * int(user_exists and f"{LINGER_DIR}/{user}" in files),
                               description=tr("its linger"))
        self.add_grade_element(title=no_tr("site_running"), max_grade=2, grade_part=part1,
                               grade=2 * int(running(site) and d.site_port in published(site, 80)),
                               description=tr("site runs rootless and publishes the port asked"))
        self.add_grade_element(title=no_tr("site_mapping"), max_grade=2, grade_part=part1,
                               grade=2 * int(site_proc is not None and site_proc.host_uid(0) == user_uid
                                             and site_proc.host_uid(101) == d.user_start + 100),
                               description=tr("the containers of the user use its range"))
        self.add_grade_element(title=no_tr("site_page"), max_grade=4, grade_part=part1,
                               grade=4 * int(running(site) and site_page.code == 200
                                             and site_page.body.strip() == d.token),
                               description=tr("client gets the page of site"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — A port below 1024"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A port below 1024"),
            hash="54a266106926f1c8",
            description=tr("""
Section @@ref:network@@. As `{dev}`, start a container `front` from `docker.io/library/nginx:alpine` that
publishes port **{port}** of host1. It fails: as root, allow it, now and at every boot (in a file of
`{sysctl_d}/`), without letting users take ports below {port}. Then start `front` and check from `client`.
""").format(dev=dev, port=d.low_port, sysctl_d=SYSCTL_D)
            + instructor(tr("""
**Solution.** As root:
{root}
then as {dev}:
{dev_code}
""").format(root=_code(sol_part2_root(d)), dev=dev, dev_code=_code(sol_part2_dev(d)))),
        )
        runtime = _int(probe.get("port_start"), 1024)
        persistent = _sysctl_files_value(files, PORT_KEY)
        front = snap_dev.container("front")
        self.add_grade_element(title=no_tr("port_runtime"), max_grade=2, grade_part=part2,
                               grade=2 * int(runtime == d.low_port),
                               description=tr("the first unprivileged port, now"))
        self.add_grade_element(title=no_tr("port_persistent"), max_grade=2, grade_part=part2,
                               grade=2 * int(persistent == d.low_port),
                               description=tr("the first unprivileged port, at boot"))
        self.add_grade_element(title=no_tr("front_page"), max_grade=4, grade_part=part2,
                               grade=4 * int(running(front) and d.low_port in published(front, 80)
                                             and low_page.code == 200 and "nginx" in low_page.body),
                               description=tr("client gets the page of front, rootless on the low port"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Files across the user namespace"))
        q3_answers = {"host_uid": str(d.host_uid(d.uid_in)), "container_uid": str(d.uid_back)}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Files across the user namespace"),
            hash="b8489b855f035bc5",
            description=tr("""
Sections @@ref:subids@@ and @@ref:files@@. As `{dev}`:

1. Make a directory `~/uploads` that belongs, **inside {dev}'s containers**, to the uid and gid {uploads}.
2. Make a directory `~/notes`, then run a container `notes` from `docker.io/library/alpine:latest`, keep it
   (no `--rm`), with `~/notes` mounted on `/notes`, that creates the file `/notes/{notes}`: the file must
   belong to `{dev}` itself on host1, written by the container's process running as {dev}'s own uid.

`podman unshare cat /proc/self/uid_map` shows {dev}'s mapping.
""").format(dev=dev, uploads=d.uploads_uid, notes=d.notes_file)
            + instructor(tr("""
**Solution.** As {dev}:
{code}
The uid {inside} of {dev}'s containers is {host_uid} on host1 ({start} + {inside} − 1); the uid {back_host} of
host1 is {back} in the containers.
""").format(dev=dev, code=_code(sol_part3_dev(d)), inside=d.uid_in, host_uid=d.host_uid(d.uid_in),
            start=d.dev_start, back_host=d.host_uid(d.uid_back), back=d.uid_back))
            + tr("""
**Questions.** With {dev}'s mapping:

- the uid on host1 of the uid {inside} of {dev}'s containers: @@{{host_uid:[0-9]*}}@@
- the uid in {dev}'s containers of a file that belongs to the uid {back_host} of host1: @@{{container_uid:[0-9]*}}@@
""").format(dev=dev, inside=d.uid_in, back_host=d.host_uid(d.uid_back)),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        notes = snap_dev.container("notes")
        self.add_grade_element(title=no_tr("answer_host_uid"), max_grade=3, grade_part=part3,
                               grade=3 * int(_norm(q3.get("host_uid")) == str(d.host_uid(d.uid_in))),
                               description=tr("a uid of the containers on the host"))
        self.add_grade_element(title=no_tr("answer_container_uid"), max_grade=3, grade_part=part3,
                               grade=3 * int(_norm(q3.get("container_uid")) == str(d.uid_back)),
                               description=tr("a uid of the host in the containers"))
        self.add_grade_element(title=no_tr("uploads_owner"), max_grade=4, grade_part=part3,
                               grade=4 * int(_int(probe.get("uploads")) == d.host_uid(d.uploads_uid)),
                               description=tr("~/uploads belongs to the uid asked in the containers"))
        # --userns=keep-id, rootless: UsernsMode says "private"; the map gives dev's uid inside the uid 0 of dev's
        # namespace, that is dev itself ("1003:0:1" among ["0:1:1003", "1003:0:1", "1004:1004:64533"])
        keep_id = notes is not None and dev_uid > 0 and f"{dev_uid}:0:1" in id_maps(notes)
        self.add_grade_element(title=no_tr("notes_keep_id"), max_grade=2, grade_part=part3,
                               grade=2 * int(keep_id and bool(mount_at(notes, "/notes"))),
                               description=tr("notes keeps the user's uid"))
        self.add_grade_element(title=no_tr("notes_file_owner"), max_grade=4, grade_part=part3,
                               grade=4 * int(keep_id and dev_uid >= 0 and _int(probe.get("notes")) == dev_uid),
                               description=tr("the file written by notes belongs to the user"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — A network of a user"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A network of a user"),
            hash="4d081c0ccd2d184e",
            description=tr("""
Section @@ref:networks@@. As `{dev}`:

1. Create the network `{net}` of subnet `{subnet}`.
2. On it, start `db` from `docker.io/library/redis:alpine` (no published port) and `app` from
   `docker.io/library/python:alpine` running `python3 /app/app.py`, with `~/app` mounted on `/app` and the
   variable `REDIS_HOST=db`; `app` publishes its port {app} on port **{port}** of host1.

From `client`, `curl http://host1:{port}/` answers a JSON line whose `store` is `redis`: the visits are
counted by `db`.
""").format(dev=dev, net=d.net_name, subnet=d.nets.apps, app=APP_PORT, port=d.app_port)
            + instructor(tr("""
**Solution.** As {dev}:
{code}
""").format(dev=dev, code=_code(sol_part4_dev(d)))),
        )
        net = snap_dev.network(d.net_name)
        db, app = snap_dev.container("db"), snap_dev.container("app")
        both_on = all(running(c) and d.net_name in networks_of(c) for c in (db, app))
        self.add_grade_element(title=no_tr("network_subnet"), max_grade=3, grade_part=part4,
                               grade=3 * int(has_subnet(net, d.nets.apps)), description=tr("the network and its subnet"))
        self.add_grade_element(title=no_tr("network_members"), max_grade=2, grade_part=part4,
                               grade=2 * int(both_on), description=tr("db and app on the network"))
        self.add_grade_element(title=no_tr("db_not_published"), max_grade=2, grade_part=part4,
                               grade=2 * int(both_on and not published_ports(db)),
                               description=tr("db publishes no port"))
        self.add_grade_element(title=no_tr("app_published"), max_grade=3, grade_part=part4,
                               grade=3 * int(running(app) and d.app_port in published(app, APP_PORT)
                                             and app_page.code == 200),
                               description=tr("client reaches app"))
        self.add_grade_element(title=no_tr("app_uses_db"), max_grade=4, grade_part=part4,
                               grade=4 * int(both_on and app_document(app_page.body).get("store") == "redis"),
                               description=tr("app counts its visits in db, found by its name"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — A pod"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A pod"),
            hash="26fe6c52c2e0a327",
            description=tr("""
Section @@ref:pods@@. As `{dev}`, create the pod `{pod}` that publishes its port {app} on port **{port}** of
host1, with two containers:

- `{pod}-cache` from `docker.io/library/redis:alpine`;
- `{pod}-web` from `docker.io/library/python:alpine` running `python3 /app/app.py` (`~/app` mounted on
  `/app`), which finds redis **on localhost** (`REDIS_HOST=127.0.0.1`).

From `client`, `curl http://host1:{port}/` answers with `"store": "redis"`. Check with `readlink` that the
processes of the pod share one network namespace.
""").format(dev=dev, pod=d.pod_name, app=APP_PORT, port=d.pod_port)
            + instructor(tr("""
**Solution.** As {dev}:
{code}
""").format(dev=dev, code=_code(sol_part5_dev(d)))),
        )
        pod = snap_dev.pod(d.pod_name)
        members = snap_dev.members(d.pod_name)
        names = {c.get("Name") for c in members}
        infra = [c for c in members if c.get("IsInfra")]
        pod_ok = pod is not None and pod.get("State") == "Running" and d.pod_port in pod_published(pod, APP_PORT)
        both_in = {f"{d.pod_name}-cache", f"{d.pod_name}-web"} <= names
        self.add_grade_element(title=no_tr("pod_published"), max_grade=3, grade_part=part5,
                               grade=3 * int(pod_ok), description=tr("the pod runs and publishes the port asked"))
        self.add_grade_element(title=no_tr("pod_members"), max_grade=2, grade_part=part5,
                               grade=2 * int(pod_ok and both_in), description=tr("its two containers"))
        self.add_grade_element(title=no_tr("pod_infra"), max_grade=3, grade_part=part5,
                               grade=3 * int(pod_ok and both_in and len(infra) == 1),
                               description=tr("its infra container"))
        self.add_grade_element(title=no_tr("pod_shared_netns"), max_grade=3, grade_part=part5,
                               grade=3 * int(pod_ok and both_in and same_net_ns(snap_dev, members)),
                               description=tr("one network namespace for the pod"))
        self.add_grade_element(title=no_tr("pod_page"), max_grade=5, grade_part=part5,
                               grade=5 * int(pod_ok and both_in and pod_page.code == 200
                                             and app_document(pod_page.body).get("store") == "redis"),
                               description=tr("client reaches the pod, which uses redis on localhost"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Limits of a rootless container"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Limits of a rootless container"),
            hash="a5f16944d554d574",
            description=tr("""
Section @@ref:limits@@. As `{dev}`, start `cruncher` from `docker.io/library/busybox:latest` (command
`sleep infinity`) limited to **{memory} MiB** of memory, **{pids}** processes and **{cpus}** processor. Find
the files of its cgroup and read the three limits there.
""").format(dev=dev, memory=d.memory_mb, pids=d.pids_limit, cpus=d.cpus)
            + instructor(tr("""
**Solution.** As {dev}:
{code}
`cat /sys/fs/cgroup$(cut -d: -f3 /proc/<pid>/cgroup)/memory.max` (and `pids.max`, `cpu.max`: `{cpu_max}`).
""").format(dev=dev, code=_code(sol_part6_dev(d)), cpu_max=d.cpu_max)),
        )
        cruncher = snap_dev.container("cruncher")
        proc = snap_dev.proc(cruncher)
        self.add_grade_element(title=no_tr("cruncher_running"), max_grade=2, grade_part=part6,
                               grade=2 * int(running(cruncher)), description=tr("cruncher runs"))
        self.add_grade_element(title=no_tr("cruncher_memory"), max_grade=3, grade_part=part6,
                               grade=3 * int(proc is not None and proc.memory_max == str(d.memory_mb * 1024 * 1024)),
                               description=tr("its memory limit"))
        self.add_grade_element(title=no_tr("cruncher_pids"), max_grade=3, grade_part=part6,
                               grade=3 * int(proc is not None and proc.pids_max == str(d.pids_limit)),
                               description=tr("its limit of processes"))
        self.add_grade_element(title=no_tr("cruncher_cpu"), max_grade=4, grade_part=part6,
                               grade=4 * int(proc is not None and proc.cpu_max == d.cpu_max),
                               description=tr("its processor limit"))

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Started again at boot"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: started again at boot"),
            hash="b2be94503aeb03b4",
            description=tr("""
Section @@ref:boot@@. As `{dev}`, start `{keeper}` from `docker.io/library/nginx:alpine` so that it is
started again when host1 boots (its linger is already on).
""").format(dev=dev, keeper=d.keeper)
            + instructor(tr("""
**Solution.** As {dev}:
{code}
""").format(dev=dev, code=_code(sol_bonus_dev(d)))),
        )
        keeper = snap_dev.container(d.keeper)
        unit = units_dev.get("podman-restart.service") or {}
        self.add_grade_element(title=no_tr("keeper_policy"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(restart_policy(keeper) == "always"),
                               description=tr("the restart policy always"))
        self.add_grade_element(title=no_tr("keeper_boot"), max_grade=4, grade_part=bonus, bonus=True,
                               grade=4 * int(restart_policy(keeper) == "always"
                                             and unit.get("UnitFileState") == "enabled"),
                               description=tr("podman-restart.service of dev enabled"))


_TRANSLATIONS = {'fr': {
    "Rootless Podman: user namespaces, networks and pods": "Podman rootless : espaces de noms utilisateur, réseaux et pods",
    "**Contents**\n": """**Sommaire**
""",
    "Rootless containers": "Conteneurs rootless",
    """
Podman runs containers for any user, with **no privilege**: a **rootless** container is a process of that
user, started by the user's own `podman` (no daemon, no root process, no group that would give root like
Docker's `docker` group). An escape from such a container gives the attacker an unprivileged account, not
root of the host.

Each user has an own Podman: the store in `~/.local/share/containers/storage`, the configuration in
`~/.config/containers/`, the runtime files in `$XDG_RUNTIME_DIR/containers` (`/run/user/<uid>`). `podman ps`
of a user shows that user's containers only, root's `podman ps` none of them. The images too: a user loads
or pulls its own copy (in this lab, the command `sre-podman-load` loads the images shipped in the machine into
the store of whoever runs it).
""": """
Podman exécute des conteneurs pour n'importe quel utilisateur, **sans aucun privilège** : un conteneur
**rootless** est un processus de cet utilisateur, lancé par son propre `podman` (pas de démon, pas de processus
root, pas de groupe qui donnerait root comme le groupe `docker` de Docker). S'évader d'un tel conteneur donne à
l'attaquant un compte non privilégié, pas root de l'hôte.

Chaque utilisateur a son propre Podman : le stockage dans `~/.local/share/containers/storage`, la configuration dans
`~/.config/containers/`, les fichiers d'exécution dans `$XDG_RUNTIME_DIR/containers` (`/run/user/<uid>`). Le
`podman ps` d'un utilisateur ne montre que les conteneurs de cet utilisateur, celui de root aucun d'entre eux. De
même pour les images : un utilisateur charge ou récupère sa propre copie (dans ce TP, la commande `sre-podman-load`
charge les images fournies dans la machine dans le stockage de celui qui la lance).
""",
    "User namespaces and subordinate ids": "Espaces de noms utilisateur et identifiants subordonnés",
    """
A container needs several users (root, `nginx`, `redis`...), but an ordinary user is one uid. The kernel's
**user namespace** maps the uids of the container to uids of the host: root of the container is the user
itself, the other uids come from a range the administrator gives the user, its **subordinate ids**:

```
# /etc/subuid (and /etc/subgid for the groups): user:first:count
carol:300000:65536
```

With this range, the uid map of carol's containers (`podman unshare cat /proc/self/uid_map`, the columns:
first uid inside, first uid outside, count) reads:

```
         0       1005          1
         1     300000      65536
```

uid 0 of the containers is carol (1005); uid *n* ≥ 1 is `300000 + n - 1` on the host. A process of uid 70
in a container is the process of uid 300069 in `ps` of the host; a file the container gives to uid 70 belongs
to 300069. The range must hold every uid of the images (65536: up to 65535, `nobody`).

- `useradd` gives a new user the next free range of 65536 ids above 100000 (`SUB_UID_MIN`,
  `SUB_UID_COUNT` of `/etc/login.defs`; `useradd -K SUB_UID_COUNT=0` gives none). A site that plans its ranges
  gives them itself: `usermod --add-subuids 300000-365535 --add-subgids 300000-365535 carol` (and
  `--del-subuids` / `--del-subgids` to take one away). Ranges must not overlap.
- The setuid helpers `newuidmap` / `newgidmap` (package `uidmap`) write the map for the user: only the ids
  these files give the user.
- The namespace is made by the first `podman` command of the user and kept by a pause process: after a change
  of the ranges, `podman system migrate` makes it again with the new ones.
- `podman unshare <command>` runs a command in that namespace: `podman unshare id` says `uid=0(root)`.
""": """
Un conteneur a besoin de plusieurs utilisateurs (root, `nginx`, `redis`...), mais un utilisateur ordinaire n'est
qu'un uid. L'**espace de noms utilisateur** du noyau associe les uid du conteneur à des uid de l'hôte : root du
conteneur est l'utilisateur lui-même, les autres uid viennent d'une plage que l'administrateur donne à
l'utilisateur, ses **identifiants subordonnés** :

```
# /etc/subuid (et /etc/subgid pour les groupes) : utilisateur:premier:nombre
carol:300000:65536
```

Avec cette plage, la table des uid des conteneurs de carol (`podman unshare cat /proc/self/uid_map`, les colonnes :
premier uid à l'intérieur, premier uid à l'extérieur, nombre) indique :

```
         0       1005          1
         1     300000      65536
```

L'uid 0 des conteneurs est carol (1005) ; l'uid *n* ≥ 1 est `300000 + n - 1` sur l'hôte. Un processus d'uid 70
dans un conteneur est le processus d'uid 300069 dans le `ps` de l'hôte ; un fichier que le conteneur donne à
l'uid 70 appartient à 300069. La plage doit contenir tous les uid des images (65 536 : jusqu'à 65535, `nobody`).

- `useradd` donne à un nouvel utilisateur la plage libre suivante de 65 536 identifiants au-dessus de 100000
  (`SUB_UID_MIN`, `SUB_UID_COUNT` de `/etc/login.defs` ; `useradd -K SUB_UID_COUNT=0` n'en donne aucune). Un site
  qui planifie ses plages les attribue lui-même : `usermod --add-subuids 300000-365535 --add-subgids
  300000-365535 carol` (et `--del-subuids` / `--del-subgids` pour en retirer une). Les plages ne doivent pas se
  chevaucher.
- Les programmes setuid `newuidmap` / `newgidmap` (paquet `uidmap`) écrivent la table pour l'utilisateur : avec
  les seuls identifiants que ces fichiers lui donnent.
- L'espace de noms est créé par la première commande `podman` de l'utilisateur et conservé par un processus
  pause : après un changement des plages, `podman system migrate` le recrée avec les nouvelles.
- `podman unshare <commande>` exécute une commande dans cet espace de noms : `podman unshare id` répond
  `uid=0(root)`.
""",
    "The session of a user, and the linger": "La session d'un utilisateur, et le linger",
    """
Rootless Podman relies on the user's **systemd session**: the runtime directory `/run/user/<uid>`
(`XDG_RUNTIME_DIR`), the user's own systemd (`user@<uid>.service`), which manages the cgroups of the
containers. A real login gives them: `ssh carol@host`, a desktop session, `machinectl shell carol@`, or
`su - carol` (the `-`, a login shell: here pam_systemd opens a session). A plain `su carol` or `sudo -u carol`
does not.

When the last session of a user ends, systemd stops the user's manager, removes `/run/user/<uid>` **and
kills the user's processes, the rootless containers with them** (each `conmon` is in a unit of the user's
manager). For containers that outlive the session, the administrator enables the user's **linger**: the
manager starts at boot and stays.

```
loginctl enable-linger carol        # /var/lib/systemd/linger/carol; disable-linger: the contrary
loginctl show-user carol -p Linger
```
""": """
Podman rootless s'appuie sur la **session systemd** de l'utilisateur : le répertoire d'exécution `/run/user/<uid>`
(`XDG_RUNTIME_DIR`), le systemd propre à l'utilisateur (`user@<uid>.service`), qui gère les cgroups des
conteneurs. Une vraie connexion les fournit : `ssh carol@host`, une session de bureau, `machinectl shell carol@`,
ou `su - carol` (le `-`, un shell de connexion : ici pam_systemd ouvre une session). Un simple `su carol` ou
`sudo -u carol` ne le fait pas.

Quand la dernière session d'un utilisateur se termine, systemd arrête le gestionnaire de l'utilisateur, supprime
`/run/user/<uid>` **et tue les processus de l'utilisateur, et avec eux les conteneurs rootless** (chaque `conmon`
est dans une unité du gestionnaire de l'utilisateur). Pour des conteneurs qui survivent à la session,
l'administrateur active le **linger** de l'utilisateur : son gestionnaire démarre avec la machine et reste actif.

```
loginctl enable-linger carol        # /var/lib/systemd/linger/carol ; disable-linger : l'inverse
loginctl show-user carol -p Linger
```
""",
    "The rootless network and ports below 1024": "Le réseau rootless et les ports inférieurs à 1024",
    """
A user cannot create interfaces on the host: Podman 5 gives a rootless container its own network
namespace, connected by **pasta**, a program of the user that copies the traffic between that namespace and
the host's sockets. `-p 8080:80` makes pasta listen on port 8080 of the host (as the user) and pass each
connection to port 80 of the container. pasta gives the container the address and the routes of the host's
interface that has the **default route** (`podman unshare --rootless-netns ip addr` shows the namespace of
the user's networks); a host without a default route leaves pasta to take the first interface with an
address, which may be a bridge of root's containers (`podman0`): the replies of the container are then lost.

A user may not listen on a port below 1024: the first one an unprivileged process may take is
`net.ipv4.ip_unprivileged_port_start` (1024 by default), and

```
Error: ... Failed to bind port 81 (Permission denied) ...
```

The administrator lowers it (`sysctl -w net.ipv4.ip_unprivileged_port_start=81`: every user may then take
ports 81 to 1023) and makes it permanent in a file of `/etc/sysctl.d/` (read at boot; `sysctl --system`
reads them all now):

```
# /etc/sysctl.d/60-rootless-ports.conf
net.ipv4.ip_unprivileged_port_start = 81
```
""": """
Un utilisateur ne peut pas créer d'interfaces sur l'hôte : Podman 5 donne à un conteneur rootless son propre
espace de noms réseau, relié par **pasta**, un programme de l'utilisateur qui recopie le trafic entre cet espace
de noms et les sockets de l'hôte. Avec `-p 8080:80`, pasta écoute sur le port 8080 de l'hôte (sous l'identité de
l'utilisateur) et transmet chaque connexion au port 80 du conteneur. pasta donne au conteneur l'adresse et les
routes de l'interface de l'hôte qui porte la **route par défaut** (`podman unshare --rootless-netns ip addr`
montre l'espace de noms des réseaux de l'utilisateur) ; sur un hôte sans route par défaut, pasta prend la première
interface qui a une adresse, qui peut être un pont des conteneurs de root (`podman0`) : les réponses du conteneur
sont alors perdues.

Un utilisateur ne peut pas écouter sur un port inférieur à 1024 : le premier port qu'un processus non privilégié
peut prendre est `net.ipv4.ip_unprivileged_port_start` (1024 par défaut), d'où :

```
Error: ... Failed to bind port 81 (Permission denied) ...
```

L'administrateur l'abaisse (`sysctl -w net.ipv4.ip_unprivileged_port_start=81` : tout utilisateur peut alors
prendre les ports 81 à 1023) et rend le réglage permanent dans un fichier de `/etc/sysctl.d/` (lu au démarrage ;
`sysctl --system` les lit tous tout de suite) :

```
# /etc/sysctl.d/60-rootless-ports.conf
net.ipv4.ip_unprivileged_port_start = 81
```
""",
    "Files across the namespace": "Les fichiers de part et d'autre de l'espace de noms",
    """
A directory of the user mounted into a container (`-v ~/data:/data`) keeps its owner: the user, which the
container sees as root. A service that runs as another uid inside (nginx's workers, redis) sees the files of
a stranger. Two ways:

- **give the files to the uid of the container**, in the namespace: `podman unshare chown 70:70 ~/data`
  (on the host, `ls -ln` then shows 300069 with the range above); the `:U` option of a volume does the same
  at each start (`-v ~/data:/data:U`); to take them back: `podman unshare chown 0:0 ~/data`;
- **run the container as the user's own uid**: `--userns=keep-id` maps the user's uid to the same uid inside
  (and starts the process as it): what the container writes belongs to the user, as with any program of the
  user (`--userns=keep-id:uid=70,gid=70` maps it to another uid inside).
""": """
Un répertoire de l'utilisateur monté dans un conteneur (`-v ~/data:/data`) garde son propriétaire : l'utilisateur,
que le conteneur voit comme root. Un service qui tourne sous un autre uid à l'intérieur (les workers de nginx,
redis) voit les fichiers d'un étranger. Deux solutions :

- **donner les fichiers à l'uid du conteneur**, dans l'espace de noms : `podman unshare chown 70:70 ~/data`
  (sur l'hôte, `ls -ln` montre alors 300069 avec la plage ci-dessus) ; l'option `:U` d'un volume fait de même
  à chaque démarrage (`-v ~/data:/data:U`) ; pour les reprendre : `podman unshare chown 0:0 ~/data` ;
- **exécuter le conteneur sous l'uid de l'utilisateur lui-même** : `--userns=keep-id` associe l'uid de
  l'utilisateur au même uid à l'intérieur (et y lance le processus) : ce que le conteneur écrit appartient à
  l'utilisateur, comme avec n'importe quel programme de l'utilisateur (`--userns=keep-id:uid=70,gid=70`
  l'associe à un autre uid à l'intérieur).
""",
    "Networks of a user": "Les réseaux d'un utilisateur",
    """
A user makes networks of its own, as root does, inside the network namespace that Podman keeps for the user's
containers (the *rootless network namespace*); they do not show on the host:

```
podman network create --subnet 10.66.1.0/24 backend
podman run -d --name db --network backend redis:alpine
podman run -d --name web --network backend -p 8080:80 ...
```

On such a network (not on the default `podman` network) **aardvark-dns** answers the names of the
containers: `web` reaches `db` by its name (`db.dns.podman` too). A container publishes only the ports given
with `-p`: here `db` is reached by `web`, not from outside.
""": """
Un utilisateur crée ses propres réseaux, comme root, à l'intérieur de l'espace de noms réseau que Podman garde
pour les conteneurs de l'utilisateur (le *rootless network namespace*) ; ils n'apparaissent pas sur l'hôte :

```
podman network create --subnet 10.66.1.0/24 backend
podman run -d --name db --network backend redis:alpine
podman run -d --name web --network backend -p 8080:80 ...
```

Sur un tel réseau (pas sur le réseau `podman` par défaut), **aardvark-dns** répond aux noms des conteneurs :
`web` joint `db` par son nom (`db.dns.podman` aussi). Un conteneur ne publie que les ports donnés avec `-p` : ici
`db` est joint par `web`, pas depuis l'extérieur.
""",
    "Pods": "Les pods",
    """
A **pod** is a group of containers that share namespaces, as the containers of a Kubernetes pod do: by
default the network (one address, one `localhost`, one set of ports), the hostname and IPC. An **infra
container** (`<id>-infra`, a pause process) holds the namespaces from the start; the containers of the pod
join them. The ports are published **by the pod**:

```
podman pod create --name shop -p 8080:80
podman run -d --pod shop --name shop-cache redis:alpine
podman run -d --pod shop --name shop-web ...          # reaches redis at 127.0.0.1:6379
podman pod ps; podman ps --pod
podman pod stop shop; podman pod rm shop
```

`/proc/<pid>/ns/net` of every process of the pod names the same namespace (`readlink` shows its inode).
""": """
Un **pod** est un groupe de conteneurs qui partagent des espaces de noms, comme les conteneurs d'un pod
Kubernetes : par défaut le réseau (une adresse, un `localhost`, un ensemble de ports), le nom d'hôte et l'IPC. Un
**conteneur infra** (`<id>-infra`, un processus pause) tient les espaces de noms dès le début ; les conteneurs du
pod les rejoignent. Les ports sont publiés **par le pod** :

```
podman pod create --name shop -p 8080:80
podman run -d --pod shop --name shop-cache redis:alpine
podman run -d --pod shop --name shop-web ...          # joint redis à 127.0.0.1:6379
podman pod ps; podman ps --pod
podman pod stop shop; podman pod rm shop
```

`/proc/<pid>/ns/net` de chaque processus du pod désigne le même espace de noms (`readlink` montre son inode).
""",
    "Limits of a rootless container": "Les limites d'un conteneur rootless",
    """
`--memory`, `--pids-limit`, `--cpus` write the files of the container's cgroup (v2): `memory.max` (bytes),
`pids.max`, `cpu.max` (`<quota> <period>` in µs: `--cpus 0.5` is `50000 100000`). A user may write them only
in a part of the cgroup tree delegated to it: the user's systemd delegates its subtree with the controllers
`cpu`, `memory` and `pids` here (`cat /sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/cgroup.subtree_control`).
The cgroup of a process is named in `/proc/<pid>/cgroup`, its files in `/sys/fs/cgroup/<that path>/`.
""": """
`--memory`, `--pids-limit`, `--cpus` écrivent les fichiers du cgroup du conteneur (v2) : `memory.max` (octets),
`pids.max`, `cpu.max` (`<quota> <période>` en µs : `--cpus 0.5` donne `50000 100000`). Un utilisateur ne peut les
écrire que dans une partie de l'arbre des cgroups qui lui est déléguée : ici, le systemd de l'utilisateur délègue
son sous-arbre avec les contrôleurs `cpu`, `memory` et `pids` (`cat /sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/cgroup.subtree_control`).
Le cgroup d'un processus est indiqué dans `/proc/<pid>/cgroup`, ses fichiers sont dans `/sys/fs/cgroup/<ce chemin>/`.
""",
    "Started again at boot": "Relancé au démarrage",
    """
The user's systemd has the same `podman-restart.service` as root's (@@ref:rootless@@: no daemon): enabled
for the user, it starts the user's containers of policy `--restart=always` when the user's manager starts,
which is at boot with the linger:

```
systemctl --user enable podman-restart.service      # as the user, in a session of the user
```

The cleaner way is a unit of systemd per container, written with Quadlet (lab *Podman 3*).
""": """
Le systemd de l'utilisateur a le même `podman-restart.service` que celui de root (@@ref:rootless@@ : pas de
démon) : activé pour l'utilisateur, il démarre les conteneurs de l'utilisateur de politique `--restart=always`
quand le gestionnaire de l'utilisateur démarre, c'est-à-dire au démarrage de la machine avec le linger :

```
systemctl --user enable podman-restart.service      # en tant que l'utilisateur, dans une session de l'utilisateur
```

La façon la plus propre est une unité systemd par conteneur, écrite avec Quadlet (TP *Podman 3*).
""",
    "Loads the lab's images again into the store of the given user (after a `podman system prune -a`, "
        "for example).": "Recharge les images du TP dans le stockage de l'utilisateur donné (après un `podman system prune -a`, par exemple).",
    "Part 1: solution (the second user, its range, site)": "Partie 1 : solution (le second utilisateur, sa plage, site)",
    "Part 2: solution (the sysctl, front on a low port)": "Partie 2 : solution (le sysctl, front sur un port bas)",
    "Part 3: solution (uploads, notes; the answers)": "Partie 3 : solution (uploads, notes ; les réponses)",
    "Part 4: solution (the network, db and app)": "Partie 4 : solution (le réseau, db et app)",
    "Part 5: solution (the pod and its two containers)": "Partie 5 : solution (le pod et ses deux conteneurs)",
    "Part 6: solution (cruncher and its limits)": "Partie 6 : solution (cruncher et ses limites)",
    "Bonus: solution (a container started again at boot)": "Bonus : solution (un conteneur relancé au démarrage)",
    "Every part and the bonus, the answers filled.": "Toutes les parties et le bonus, les réponses remplies.",
    "Podman 2: this session": "Podman 2 : cette séance",
    """
Two machines on the network `{net}`: `host1` ({host1}), where you work, and `client` ({client}), to test what
host1 publishes.

On host1, the user **`{dev}`** is ready: subordinate ids `{dev_range}` (65536 ids from {dev_start}), its
linger enabled, the Docker Hub images of the lab in its store (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), the application `~/app/app.py`. Work as
it with `su - {dev}` (or `machinectl shell {dev}@`) from root's shell; parts 2 to 6 and the bonus are done
as {dev} (and as root where the text says so).

The values of your session:

| what | value | part |
|---|---|---|
| the second user / its subordinate ids | `{user}` / `{user_range}` | 1 |
| the port of `site` / its page | {site_port} / `{token}` | 1 |
| the port below 1024 of `front` | {low_port} | 2 |
| the network of dev / its subnet | `{net_name}` / `{apps}` | 4 |
| the port of `app` | {app_port} | 4 |
| the pod / its port | `{pod}` / {pod_port} | 5 |
| the limits of `cruncher` | {memory} MiB, {pids} processes, {cpus} processor | 6 |
| the container started again at boot | `{keeper}` | bonus |

**How to work.** The machines have no Internet access: the images are those of the machine
(`sre-podman-load` loads them into the store of whoever runs it). The parts are independent: do them in any
order; a part done gives all its points. If {dev}'s images are removed, the state *restore_images* loads them
again.

**What the evaluation does.** As root, it reads the containers of {dev} and of `{user}` **with their own
podman** (only when the user has a session or the linger: a user without either has no running
containers), `/etc/subuid`, `/etc/subgid`, `/etc/sysctl.d/`, the linger, the owners of two paths, and asks the
published services from `client`.
""": """
Deux machines sur le réseau `{net}` : `host1` ({host1}), où vous travaillez, et `client` ({client}), pour tester ce
que host1 publie.

Sur host1, l'utilisateur **`{dev}`** est prêt : identifiants subordonnés `{dev_range}` (65 536 identifiants à partir
de {dev_start}), son linger activé, les images Docker Hub du TP dans son stockage (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), l'application `~/app/app.py`. Travaillez sous
son identité avec `su - {dev}` (ou `machinectl shell {dev}@`) depuis le shell de root ; les parties 2 à 6 et le
bonus se font en tant que {dev} (et en root là où le texte le dit).

Les valeurs de votre séance :

| quoi | valeur | partie |
|---|---|---|
| le second utilisateur / ses identifiants subordonnés | `{user}` / `{user_range}` | 1 |
| le port de `site` / sa page | {site_port} / `{token}` | 1 |
| le port inférieur à 1024 de `front` | {low_port} | 2 |
| le réseau de dev / son sous-réseau | `{net_name}` / `{apps}` | 4 |
| le port de `app` | {app_port} | 4 |
| le pod / son port | `{pod}` / {pod_port} | 5 |
| les limites de `cruncher` | {memory} Mio, {pids} processus, {cpus} processeur | 6 |
| le conteneur relancé au démarrage | `{keeper}` | bonus |

**Comment travailler.** Les machines n'ont pas accès à Internet : les images sont celles de la machine
(`sre-podman-load` les charge dans le stockage de celui qui la lance). Les parties sont indépendantes : faites-les
dans l'ordre que vous voulez ; une partie faite rapporte tous ses points. Si les images de {dev} sont supprimées,
l'état *restore_images* les charge de nouveau.

**Ce que fait l'évaluation.** En root, elle lit les conteneurs de {dev} et de `{user}` **avec leur propre
podman** (seulement quand l'utilisateur a une session ou le linger : un utilisateur qui n'a ni l'un ni l'autre n'a
aucun conteneur en marche), `/etc/subuid`, `/etc/subgid`, `/etc/sysctl.d/`, le linger, les propriétaires de deux
chemins, et interroge les services publiés depuis `client`.
""",
    """
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(82 + 6, the typed answers through the cheat answers); `solve_part1` to `solve_part6` and `solve_bonus` apply
one part each, as root and as the users (`runuser -l`).
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution. `final` applique toutes les parties et le
bonus (82 + 6, les réponses saisies par les réponses de triche) ; `solve_part1` à `solve_part6` et `solve_bonus`
appliquent chacun une partie, en root et sous l'identité des utilisateurs (`runuser -l`).
""",
    "Part 1 — A rootless user from scratch": "Partie 1 — Un utilisateur rootless de A à Z",
    "A rootless user from scratch": "Un utilisateur rootless de A à Z",
    """
Sections @@ref:rootless@@, @@ref:subids@@, @@ref:session@@ and @@ref:network@@. As root on `host1`:

1. Create the user `{user}` (a home, `bash`) whose subordinate uids **and** gids are exactly the range
   `{range}` given by the site's plan, and no other.
2. Its containers must keep running after it logs out.

Then as `{user}`:

3. Load the image `nginx` into its store (`sre-podman-load nginx`).
4. Start a container `site` from `docker.io/library/nginx:alpine` that publishes port **{port}** of host1 and
   serves a directory of `{user}` (read-only) whose `index.html` holds the word `{token}`. Check from `client`.

With `ps` on host1 as root: which uid runs the nginx workers (uid 101 in the container)?
""": """
Sections @@ref:rootless@@, @@ref:subids@@, @@ref:session@@ et @@ref:network@@. En root sur `host1` :

1. Créez l'utilisateur `{user}` (un répertoire personnel, `bash`) dont les uid **et** les gid subordonnés sont
   exactement la plage `{range}` donnée par le plan du site, et aucune autre.
2. Ses conteneurs doivent continuer de tourner après sa déconnexion.

Puis en tant que `{user}` :

3. Chargez l'image `nginx` dans son stockage (`sre-podman-load nginx`).
4. Démarrez un conteneur `site` à partir de `docker.io/library/nginx:alpine` qui publie le port **{port}** de host1
   et sert un répertoire de `{user}` (en lecture seule) dont le fichier `index.html` contient le mot `{token}`.
   Vérifiez depuis `client`.

Avec `ps` sur host1, en root : quel uid exécute les workers de nginx (uid 101 dans le conteneur) ?
""",
    """
**Solution.** As root:
{root}
then `su - {user}` and:
{user_code}
The workers run as uid {worker} on host1 ({start} + 101 − 1).
""": """
**Solution.** En root :
{root}
puis `su - {user}` et :
{user_code}
Les workers tournent sous l'uid {worker} sur host1 ({start} + 101 − 1).
""",
    "the second user exists": "le second utilisateur existe",
    "exactly its subordinate uids": "exactement ses uid subordonnés",
    "exactly its subordinate gids": "exactement ses gid subordonnés",
    "its linger": "son linger",
    "site runs rootless and publishes the port asked": "site tourne en rootless et publie le port demandé",
    "the containers of the user use its range": "les conteneurs de l'utilisateur utilisent sa plage",
    "client gets the page of site": "client obtient la page de site",
    "Part 2 — A port below 1024": "Partie 2 — Un port inférieur à 1024",
    "A port below 1024": "Un port inférieur à 1024",
    """
Section @@ref:network@@. As `{dev}`, start a container `front` from `docker.io/library/nginx:alpine` that
publishes port **{port}** of host1. It fails: as root, allow it, now and at every boot (in a file of
`{sysctl_d}/`), without letting users take ports below {port}. Then start `front` and check from `client`.
""": """
Section @@ref:network@@. En tant que `{dev}`, démarrez un conteneur `front` à partir de
`docker.io/library/nginx:alpine` qui publie le port **{port}** de host1. Cela échoue : en root, autorisez-le,
tout de suite et à chaque démarrage (dans un fichier de `{sysctl_d}/`), sans laisser les utilisateurs prendre des
ports inférieurs à {port}. Démarrez ensuite `front` et vérifiez depuis `client`.
""",
    """
**Solution.** As root:
{root}
then as {dev}:
{dev_code}
""": """
**Solution.** En root :
{root}
puis en tant que {dev} :
{dev_code}
""",
    "the first unprivileged port, now": "le premier port non privilégié, tout de suite",
    "the first unprivileged port, at boot": "le premier port non privilégié, au démarrage",
    "client gets the page of front, rootless on the low port": "client obtient la page de front, rootless sur le port bas",
    "Part 3 — Files across the user namespace": "Partie 3 — Les fichiers de part et d'autre de l'espace de noms utilisateur",
    "Files across the user namespace": "Les fichiers de part et d'autre de l'espace de noms utilisateur",
    """
Sections @@ref:subids@@ and @@ref:files@@. As `{dev}`:

1. Make a directory `~/uploads` that belongs, **inside {dev}'s containers**, to the uid and gid {uploads}.
2. Make a directory `~/notes`, then run a container `notes` from `docker.io/library/alpine:latest`, keep it
   (no `--rm`), with `~/notes` mounted on `/notes`, that creates the file `/notes/{notes}`: the file must
   belong to `{dev}` itself on host1, written by the container's process running as {dev}'s own uid.

`podman unshare cat /proc/self/uid_map` shows {dev}'s mapping.
""": """
Sections @@ref:subids@@ et @@ref:files@@. En tant que `{dev}` :

1. Créez un répertoire `~/uploads` qui appartient, **à l'intérieur des conteneurs de {dev}**, à l'uid et au gid
   {uploads}.
2. Créez un répertoire `~/notes`, puis exécutez un conteneur `notes` à partir de `docker.io/library/alpine:latest`,
   conservé (pas de `--rm`), avec `~/notes` monté sur `/notes`, qui crée le fichier `/notes/{notes}` : sur host1,
   le fichier doit appartenir à `{dev}` lui-même, écrit par le processus du conteneur qui tourne sous l'uid propre
   de {dev}.

`podman unshare cat /proc/self/uid_map` montre la correspondance de {dev}.
""",
    """
**Solution.** As {dev}:
{code}
The uid {inside} of {dev}'s containers is {host_uid} on host1 ({start} + {inside} − 1); the uid {back_host} of
host1 is {back} in the containers.
""": """
**Solution.** En tant que {dev} :
{code}
L'uid {inside} des conteneurs de {dev} est {host_uid} sur host1 ({start} + {inside} − 1) ; l'uid {back_host} de
host1 est {back} dans les conteneurs.
""",
    """
**Questions.** With {dev}'s mapping:

- the uid on host1 of the uid {inside} of {dev}'s containers: @@{{host_uid:[0-9]*}}@@
- the uid in {dev}'s containers of a file that belongs to the uid {back_host} of host1: @@{{container_uid:[0-9]*}}@@
""": """
**Questions.** Avec la correspondance de {dev} :

- l'uid sur host1 de l'uid {inside} des conteneurs de {dev} : @@{{host_uid:[0-9]*}}@@
- l'uid, dans les conteneurs de {dev}, d'un fichier qui appartient à l'uid {back_host} de host1 : @@{{container_uid:[0-9]*}}@@
""",
    "a uid of the containers on the host": "un uid des conteneurs sur l'hôte",
    "a uid of the host in the containers": "un uid de l'hôte dans les conteneurs",
    "~/uploads belongs to the uid asked in the containers": "~/uploads appartient à l'uid demandé dans les conteneurs",
    "notes keeps the user's uid": "notes garde l'uid de l'utilisateur",
    "the file written by notes belongs to the user": "le fichier écrit par notes appartient à l'utilisateur",
    "Part 4 — A network of a user": "Partie 4 — Un réseau d'utilisateur",
    "A network of a user": "Un réseau d'utilisateur",
    """
Section @@ref:networks@@. As `{dev}`:

1. Create the network `{net}` of subnet `{subnet}`.
2. On it, start `db` from `docker.io/library/redis:alpine` (no published port) and `app` from
   `docker.io/library/python:alpine` running `python3 /app/app.py`, with `~/app` mounted on `/app` and the
   variable `REDIS_HOST=db`; `app` publishes its port {app} on port **{port}** of host1.

From `client`, `curl http://host1:{port}/` answers a JSON line whose `store` is `redis`: the visits are
counted by `db`.
""": """
Section @@ref:networks@@. En tant que `{dev}` :

1. Créez le réseau `{net}` de sous-réseau `{subnet}`.
2. Sur ce réseau, démarrez `db` à partir de `docker.io/library/redis:alpine` (aucun port publié) et `app` à
   partir de `docker.io/library/python:alpine`, qui exécute `python3 /app/app.py`, avec `~/app` monté sur `/app`
   et la variable `REDIS_HOST=db` ; `app` publie son port {app} sur le port **{port}** de host1.

Depuis `client`, `curl http://host1:{port}/` répond par une ligne JSON dont le champ `store` vaut `redis` : les
visites sont comptées par `db`.
""",
    """
**Solution.** As {dev}:
{code}
""": """
**Solution.** En tant que {dev} :
{code}
""",
    "the network and its subnet": "le réseau et son sous-réseau",
    "db and app on the network": "db et app sur le réseau",
    "db publishes no port": "db ne publie aucun port",
    "client reaches app": "client joint app",
    "app counts its visits in db, found by its name": "app compte ses visites dans db, trouvé par son nom",
    "Part 5 — A pod": "Partie 5 — Un pod",
    "A pod": "Un pod",
    """
Section @@ref:pods@@. As `{dev}`, create the pod `{pod}` that publishes its port {app} on port **{port}** of
host1, with two containers:

- `{pod}-cache` from `docker.io/library/redis:alpine`;
- `{pod}-web` from `docker.io/library/python:alpine` running `python3 /app/app.py` (`~/app` mounted on
  `/app`), which finds redis **on localhost** (`REDIS_HOST=127.0.0.1`).

From `client`, `curl http://host1:{port}/` answers with `"store": "redis"`. Check with `readlink` that the
processes of the pod share one network namespace.
""": """
Section @@ref:pods@@. En tant que `{dev}`, créez le pod `{pod}` qui publie son port {app} sur le port **{port}** de
host1, avec deux conteneurs :

- `{pod}-cache` à partir de `docker.io/library/redis:alpine` ;
- `{pod}-web` à partir de `docker.io/library/python:alpine`, qui exécute `python3 /app/app.py` (`~/app` monté sur
  `/app`) et trouve redis **sur localhost** (`REDIS_HOST=127.0.0.1`).

Depuis `client`, `curl http://host1:{port}/` répond avec `"store": "redis"`. Vérifiez avec `readlink` que les
processus du pod partagent un même espace de noms réseau.
""",
    "the pod runs and publishes the port asked": "le pod tourne et publie le port demandé",
    "its two containers": "ses deux conteneurs",
    "its infra container": "son conteneur infra",
    "one network namespace for the pod": "un seul espace de noms réseau pour le pod",
    "client reaches the pod, which uses redis on localhost": "client joint le pod, qui utilise redis sur localhost",
    "Part 6 — Limits of a rootless container": "Partie 6 — Les limites d'un conteneur rootless",
    """
Section @@ref:limits@@. As `{dev}`, start `cruncher` from `docker.io/library/busybox:latest` (command
`sleep infinity`) limited to **{memory} MiB** of memory, **{pids}** processes and **{cpus}** processor. Find
the files of its cgroup and read the three limits there.
""": """
Section @@ref:limits@@. En tant que `{dev}`, démarrez `cruncher` à partir de `docker.io/library/busybox:latest`
(commande `sleep infinity`) limité à **{memory} Mio** de mémoire, **{pids}** processus et **{cpus}** processeur.
Trouvez les fichiers de son cgroup et lisez-y les trois limites.
""",
    """
**Solution.** As {dev}:
{code}
`cat /sys/fs/cgroup$(cut -d: -f3 /proc/<pid>/cgroup)/memory.max` (and `pids.max`, `cpu.max`: `{cpu_max}`).
""": """
**Solution.** En tant que {dev} :
{code}
`cat /sys/fs/cgroup$(cut -d: -f3 /proc/<pid>/cgroup)/memory.max` (et `pids.max`, `cpu.max` : `{cpu_max}`).
""",
    "cruncher runs": "cruncher tourne",
    "its memory limit": "sa limite de mémoire",
    "its limit of processes": "sa limite de processus",
    "its processor limit": "sa limite de processeur",
    "Bonus — Started again at boot": "Bonus — Relancé au démarrage",
    "Bonus: started again at boot": "Bonus : relancé au démarrage",
    """
Section @@ref:boot@@. As `{dev}`, start `{keeper}` from `docker.io/library/nginx:alpine` so that it is
started again when host1 boots (its linger is already on).
""": """
Section @@ref:boot@@. En tant que `{dev}`, démarrez `{keeper}` à partir de `docker.io/library/nginx:alpine` de
sorte qu'il soit relancé au démarrage de host1 (son linger est déjà activé).
""",
    "the restart policy always": "la politique de redémarrage always",
    "podman-restart.service of dev enabled": "podman-restart.service de dev activé",
}}
