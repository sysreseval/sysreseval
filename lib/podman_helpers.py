"""Helpers of the Podman labs (``podman1.py``, ``podman2.py``, ``podman3.py``): Podman, rootful and rootless,
in the guest of a lab machine (``lib/uml.py``: a small Debian 13 with a kernel of its own; image
``sysreseval/podman13``: podman 5.4, skopeo, podman-compose, Docker's client, the Docker Hub images of the labs
as tarballs), states that prepare and fill it, and a grader that reads it.  No privileged machine, every engine.
The same helpers work without a guest on a privileged machine of ``sysreseval/devops13`` (1.44 and later), with the
Docker engines only.

Named ``podman_helpers`` like ``docker_helpers``: a ``lib/podman.py`` would shadow a ``podman`` Python
package (``lib/`` comes first on ``sys.path``).

State side: :func:`start_podman_host` (:func:`prepare_host` for a machine of ``devops13``), :func:`load_images`,
:func:`as_user`, :func:`add_user_cmd`, :func:`linger_cmd`, :func:`quadlet_reload_cmd`, :func:`wait_http_cmd`.  What a
lab does on a guest goes through ``uml.Inside(self, [machines])``, which the helpers take in place of the ``NetScheme``.

Grade side (:func:`host_test` runs the commands in the guest), one command per scope (root, or one rootless user):

- :func:`snapshot_cmd` prints the containers, pods, networks, volumes, images, secrets, the registries of
  ``podman info`` and, for every running container, what ``/proc`` and the cgroup of its process say
  (host uid map, effective capabilities, network namespace, ``memory.max`` / ``pids.max`` / ``cpu.max``),
  as compact JSON lines, read back by :func:`parse_snapshot` into a :class:`PodmanSnapshot`;
- :func:`units_cmd` / :func:`parse_units`: ``systemctl [--user] show`` of units;
- :func:`files_cmd` / :func:`parse_files`: configuration files, globs allowed;
- :func:`registry_cmd` / :func:`parse_registry`: what a registry holds (tags, digest, config digest, the
  raw image configuration), run on the registry's machine;
- :func:`scratch_pull_cmd` / :func:`parse_scratch_pull`: a pull into an empty, temporary store, which proves
  what ``registries.conf`` and ``policy.json`` make of a reference without touching the stores of the
  machine.

A rootless user is read with ``runuser`` and the variables of the user's own session
(:func:`user_prefix`), only when ``/run/user/<uid>`` exists: the grader never starts the user manager nor
the pause process of a user who has none (measured with Podman 5.4.2: a ``podman`` command of a user without
a pause process makes one).
"""
import json
import shlex
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

import uml
from SRE.params import sre_docker_image
from docker_helpers import normalize_ref
from state_helpers import WAIT_FOR_SYSTEMD_CMD

#: the Docker Hub tarballs of the image and the Podman loader (images/devops13/sre-podman-load)
IMAGES_DIR = "/usr/local/share/sre-docker-images"
LOAD_CMD = "/usr/local/bin/sre-podman-load"
#: what the images are called once loaded (sre-podman-load), the aliases first
IMAGE_NAMES = {
    'alpine': "docker.io/library/alpine:latest",
    'busybox': "docker.io/library/busybox:latest",
    'nginx': "docker.io/library/nginx:alpine",
    'python': "docker.io/library/python:alpine",
    'redis': "docker.io/library/redis:alpine",
    'registry': "docker.io/library/registry:latest",
}

SECTION_MARK = "=== "
UNIT_MARK = "=== unit "
FILE_MARK = "=== file "
MISSING_MARK = "=== missing"
NO_SESSION = "=== nosession"
PULL_MARK = "=== pull "

#: the usual keys of the specification of a machine whose guest is a Podman host; the lab gives its weight
PODMAN_HOST = {**uml.GUEST_MACHINE, "image": sre_docker_image("podman13")}
#: its disks, MiB: the home directories (the stores of the rootless users) and root's store.  Files with holes: they
#: take what is written in them
HOST_DISKS = {"b": 4000, "c": 4000}
HOST_MEMORY = 384                       # MiB: about ten small containers

#: the kernel's default: Docker gives its containers 0, which would hide what a rootless user meets
UNPRIVILEGED_PORT_START = 1024


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def start_podman_host(net_scheme, machine: str, address, gateway=None, hosts: str = "",
                      memory: int = HOST_MEMORY, step: int = 1, fresh: bool = False):
    """Start the guest of *machine* (:data:`PODMAN_HOST`) as a Podman host on the network of its ``eth0``: its *address*
    (an ``IPv4Interface``), a default route by *gateway* (an address; none by default), the lines *hosts* of
    ``/etc/hosts``, no name server, ``/home`` and ``/var/lib/containers`` on disks of their own, for good.  With *fresh*,
    what the guest was before is thrown away.

    A lab with rootless containers gives a gateway, there or not: pasta gives a rootless container the addresses of the
    interface that has the default route; without one it takes the first interface with an address, which is ``podman0``
    once root runs a container, and the replies of the container are lost (measured with Podman 5.4.2)."""
    uml.start_guest(net_scheme, machine, disks=HOST_DISKS, memory=memory, nets=["eth0"], step=step, fresh=fresh)
    routes = [("eth0", "0.0.0.0/0", str(gateway))] if gateway is not None else []
    script = uml.network_script({"eth0": [str(address)]}, routes=routes, hosts=hosts)
    # a name server that refuses at once: with none, the lookup of a missing name would wait
    script += "echo nameserver 127.0.0.1 > /etc/resolv.conf\n"
    for letter, label, place in (("b", "home", "/home"), ("c", "containers", "/var/lib/containers")):
        script += (f"mkfs.ext4 -q -L {label} -m 0 /dev/ubd{letter}\nmkdir -p {place}\n"
                   f"echo '/dev/ubd{letter} {place} ext4 defaults 0 2' >> /etc/fstab\n")
    script += "systemctl daemon-reload\nmount /home\nmount /var/lib/containers\n"
    # the Quadlet units of a user wait for this target, which nothing else asks for on this host: 90 s, then they give up
    script += "systemctl add-wants -q multi-user.target network-online.target\nsystemctl start network-online.target\n"
    uml.guest_script(net_scheme, machine, script, step=step)


def prepare_host(net_scheme, machine: str, step: int = 1,
                 unprivileged_port_start: Optional[int] = UNPRIVILEGED_PORT_START):
    """Make a privileged machine of ``devops13`` (no guest) a Podman host like a real one: wait for systemd, make ``/`` a
    shared mount (a Kathara machine's is private: every rootless command would warn), and give
    ``net.ipv4.ip_unprivileged_port_start`` the kernel's default (Docker sets 0 in its containers)."""
    net_scheme.cmd(machine, WAIT_FOR_SYSTEMD_CMD, step=step, timeout=40)
    command = "mount --make-rshared /"
    if unprivileged_port_start is not None:
        command += f" && sysctl -qw net.ipv4.ip_unprivileged_port_start={int(unprivileged_port_start)}"
    net_scheme.cmd(machine, command, step=step)


def as_user(user: str, command: str) -> str:
    """*command* run by *user* in a login session (``runuser -l``: pam_systemd gives it
    ``XDG_RUNTIME_DIR`` and starts the user manager, as ``su -l`` does)."""
    return f"runuser -l {shlex.quote(user)} -c {shlex.quote(command)}"


def load_images(net_scheme, machine: str, user: Optional[str] = None, repositories: Iterable[str] = (),
                step: int = 1):
    """Load the Docker Hub images shipped with the image (all of them, or those of *repositories*:
    ``nginx``, ``alpine``...) and their aliases into root's store, or into *user*'s."""
    names = ' '.join(shlex.quote(r) for r in repositories)
    command = f"{LOAD_CMD} {names}".strip()
    net_scheme.cmd(machine, as_user(user, command) if user else command, step=step, timeout=240)


def subid_range(start: int, count: int = 65536) -> str:
    """The ``first-last`` form of ``usermod --add-subuids``."""
    return f"{int(start)}-{int(start) + int(count) - 1}"


def add_user_cmd(user: str, subid_start: int, subid_count: int = 65536, password: Optional[str] = None) -> str:
    """Create *user* (home, bash) with exactly one subordinate range of uids and gids,
    ``subid_start:subid_count`` (``useradd -K SUB_UID_COUNT=0``: none of its own), and an optional
    password.  Runs again without error."""
    q = shlex.quote(user)
    ids = subid_range(subid_start, subid_count)
    command = (f"(id {q} >/dev/null 2>&1 || useradd -m -s /bin/bash -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 {q})"
               f" && (grep -qx {shlex.quote(f'{user}:{int(subid_start)}:{int(subid_count)}')} /etc/subuid"
               f" || usermod --add-subuids {ids} --add-subgids {ids} {q})")
    if password:
        command += f" && echo {shlex.quote(f'{user}:{password}')} | chpasswd"
    return command


def linger_cmd(user: str) -> str:
    """Enable the linger of *user* and wait for its user manager."""
    q = shlex.quote(user)
    return (f"loginctl enable-linger {q} && timeout 20 sh -c "
            f"'until systemctl is-active -q user@$(id -u {q}).service; do sleep 0.3; done'; true")


def quadlet_reload_cmd(units: Iterable[str] = (), user: Optional[str] = None, timeout: int = 90) -> str:
    """``systemctl [--user] daemon-reload`` then start *units* (Quadlet generates them at the reload)."""
    ctl = "systemctl --user" if user else "systemctl"
    names = ' '.join(shlex.quote(u) for u in units)
    command = f"{ctl} daemon-reload"
    if names:
        command += f" && timeout {int(timeout)} {ctl} start {names}"
    return as_user(user, command) if user else command


def wait_http_cmd(url: str, timeout: int = 30) -> str:
    """Wait (at most *timeout* seconds) until *url* answers 200 (``curl``), never an error."""
    return (f"timeout {int(timeout)} sh -c 'until curl -fs -o /dev/null --max-time 2 {shlex.quote(url)}; "
            "do sleep 0.5; done'; true")


def write_files(net_scheme, machine: str, files: Dict[str, str], step: int = 1, permissions: int = 0o644,
                owner: str = "root:root"):
    """Write ``{absolute path: content}`` on *machine*."""
    for path, content in files.items():
        net_scheme.file(machine, path, content, permissions=permissions, owner=owner, step=step)


# ---------------------------------------------------------------------------
# grade side: who runs the commands
# ---------------------------------------------------------------------------


def host_test(grade, machine: str, command: str, timeout: int = 60, step: int = 1) -> str:
    """What *command* prints in the guest of *machine*, during an evaluation.  It runs in ``/``: a command starts in
    ``/root`` there, where a rootless user may not go, and Podman then refuses (``cannot chdir to /root``)."""
    return uml.Inside(grade, [machine]).test(machine, f"cd /; {command}", step=step, timeout=timeout, allow_error=True)[0]


def user_prefix(user: str) -> str:
    """The prefix that runs a command as *user* with the variables of the user's own session
    (runtime directory and bus), without opening a session: nothing is started for the user."""
    q = shlex.quote(user)
    return (f"runuser -u {q} -- env XDG_RUNTIME_DIR=/run/user/$(id -u {q}) "
            f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u {q})/bus")


def _scoped(script: str, user: Optional[str]) -> str:
    """*script* run by root, or by *user* when the user has a runtime directory (a session or the
    linger), else the :data:`NO_SESSION` line."""
    if not user:
        return script
    q = shlex.quote(user)
    return (f"if id {q} >/dev/null 2>&1 && [ -d /run/user/$(id -u {q}) ]; then "
            f"{user_prefix(user)} sh -c {shlex.quote(script)}; else echo '{NO_SESSION}'; fi; true")


# ---------------------------------------------------------------------------
# grade side: the snapshot of a Podman store
# ---------------------------------------------------------------------------

_JQ_CONTAINER = (
    '.[] | {Id, Name, Image, ImageName, ImageDigest, Pod, IsInfra, '
    'Pid: .State.Pid, Status: .State.Status, Running: .State.Running, StartedAt: .State.StartedAt, '
    'Health: (.State.Health.Status // ""), '
    'Config: (.Config | {User, Env, Cmd, Entrypoint, Labels, Annotations, Healthcheck, '
    'HealthcheckOnFailureAction, CreateCommand, StopSignal}), '
    'HostConfig: (.HostConfig | {PortBindings, RestartPolicy, Memory, NanoCpus, CpuQuota, CpuPeriod, '
    'PidsLimit, ReadonlyRootfs, CapDrop, CapAdd, IDMappings, UsernsMode, NetworkMode, Privileged}), '
    'Mounts: [.Mounts[]? | {Type, Name, Source, Destination, RW}], '
    'Networks: (.NetworkSettings.Networks // {} | map_values({IPAddress, Aliases, NetworkID})), '
    'Ports: (.NetworkSettings.Ports // {})}'
)
_JQ_POD = ('.[] | {Name, Id, State, InfraContainerID, Labels, '
           'Containers: [.Containers[]? | {Id, Name, State}], '
           'PortBindings: (.InfraConfig.PortBindings // {}), SharedNamespaces}')
_JQ_NETWORK = '.[] | {name, id, driver, network_interface, subnets, internal, dns_enabled, labels}'
_JQ_VOLUME = '.[] | {Name, Driver, Mountpoint, Labels}'
_JQ_IMAGE = ('.[] | {Id, Digest, RepoTags, RepoDigests, HealthCheck, '
             'Config: (.Config | {User, Labels, ExposedPorts, Env})}')
# one line per running container: its id, then what /proc and its cgroup say
_PROCS = (
    "podman ps -q --no-trunc | while read id; do "
    "pid=$(podman inspect -f '{{.State.Pid}}' \"$id\" 2>/dev/null); "
    "[ -n \"$pid\" ] && [ \"$pid\" -gt 0 ] 2>/dev/null || continue; "
    "cg=$(cut -d: -f3 /proc/$pid/cgroup 2>/dev/null | head -1); "
    "printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$id\" \"$pid\" "
    "\"$(tr -s ' ' < /proc/$pid/uid_map 2>/dev/null | sed 's/^ //' | paste -sd ';')\" "
    "\"$(awk '/^Uid:/{print $2}' /proc/$pid/status 2>/dev/null)\" "
    "\"$(awk '/^CapEff:/{print $2}' /proc/$pid/status 2>/dev/null)\" "
    "\"$(readlink /proc/$pid/ns/net 2>/dev/null)\" "
    "\"$(cat /sys/fs/cgroup$cg/memory.max 2>/dev/null)\" "
    "\"$(cat /sys/fs/cgroup$cg/pids.max 2>/dev/null)\" "
    "\"$(cat /sys/fs/cgroup$cg/cpu.max 2>/dev/null)\"; done"
)


def snapshot_cmd(user: Optional[str] = None, health_wait: int = 15) -> str:
    """One command printing the state of root's Podman store, or *user*'s, section by section
    (:func:`parse_snapshot`).  A container whose health is still ``starting`` is waited for (at most
    *health_wait* seconds) first."""
    q = shlex.quote
    script = (
        f"for i in $(seq {int(health_wait)}); do podman ps -q --filter health=starting | grep -q . || break; "
        "sleep 1; done 2>/dev/null; "
        f"echo '{SECTION_MARK}containers'; podman ps -aq --no-trunc | xargs -r podman inspect "
        f"| jq -c {q(_JQ_CONTAINER)}; "
        f"echo '{SECTION_MARK}pods'; podman pod ps -q --no-trunc | xargs -r podman pod inspect | jq -c {q(_JQ_POD)}; "
        f"echo '{SECTION_MARK}networks'; podman network ls -q | xargs -r podman network inspect "
        f"| jq -c {q(_JQ_NETWORK)}; "
        f"echo '{SECTION_MARK}volumes'; podman volume ls -q | xargs -r podman volume inspect | jq -c {q(_JQ_VOLUME)}; "
        f"echo '{SECTION_MARK}images'; podman images -q --no-trunc | sort -u | xargs -r podman image inspect "
        f"| jq -c {q(_JQ_IMAGE)}; "
        f"echo '{SECTION_MARK}secrets'; podman secret ls --noheading --format '{{{{.Name}}}}'; "
        f"echo '{SECTION_MARK}registries'; podman info --format json | jq -c '.registries // {{}}'; "
        f"echo '{SECTION_MARK}procs'; {_PROCS}; "
        f"echo '{SECTION_MARK}end'; true"
    )
    return _scoped(script, user)


@dataclass
class Proc:
    """What ``/proc`` and the cgroup say of the main process of a running container."""
    pid: int = 0
    uid_map: Tuple[Tuple[int, int, int], ...] = ()  # (inside, outside in the machine, count) per line
    uid: int = -1                                   # the effective uid, as the machine sees it
    cap_eff: int = -1
    net_ns: str = ''
    memory_max: str = ''
    pids_max: str = ''
    cpu_max: str = ''

    @property
    def first_map(self) -> Tuple[int, int, int]:
        """The first line of the uid map, ``(0, 0, 0)`` without one."""
        return self.uid_map[0] if self.uid_map else (0, 0, 0)

    def host_uid(self, inside: int) -> int:
        """The uid of the machine that *inside* (a uid of the container) is mapped to, -1 if none."""
        for start, outside, count in self.uid_map:
            if start <= inside < start + count:
                return outside + inside - start
        return -1


@dataclass
class PodmanSnapshot:
    """The state of one Podman store (empty when it could not be read)."""
    containers: Dict[str, dict] = field(default_factory=dict)      # name -> container
    pods: Dict[str, dict] = field(default_factory=dict)            # name -> pod
    networks: Dict[str, dict] = field(default_factory=dict)        # name -> network
    volumes: Dict[str, dict] = field(default_factory=dict)         # name -> volume
    images: List[dict] = field(default_factory=list)
    secrets: List[str] = field(default_factory=list)
    registries: dict = field(default_factory=dict)                 # podman info .registries
    procs: Dict[str, Proc] = field(default_factory=dict)           # container id -> Proc
    session: bool = True                                           # False: the user had no runtime directory
    complete: bool = False                                         # the end marker was read

    def container(self, name: str) -> Optional[dict]:
        return self.containers.get(name)

    def pod(self, name: str) -> Optional[dict]:
        return self.pods.get(name)

    def network(self, name: str) -> Optional[dict]:
        return self.networks.get(name)

    def volume(self, name: str) -> Optional[dict]:
        return self.volumes.get(name)

    def image(self, ref: str) -> Optional[dict]:
        """The image tagged *ref* (``nginx:alpine``, ``registry:5000/team/app:1``)."""
        wanted = normalize_ref(ref)
        for image in self.images:
            if wanted in (normalize_ref(t) for t in image.get('RepoTags') or []):
                return image
        return None

    def image_by_id(self, image_id: str) -> Optional[dict]:
        image_id = str(image_id or '').removeprefix('sha256:')
        for image in self.images:
            if image.get('Id') == image_id:
                return image
        return None

    def proc(self, container: Optional[dict]) -> Optional[Proc]:
        """The process of a running container (``None`` otherwise)."""
        return self.procs.get((container or {}).get('Id', '')) if container else None

    def members(self, pod_name: str) -> List[dict]:
        """The containers of a pod, the infra container included, sorted by name."""
        pod = self.pod(pod_name)
        if not pod:
            return []
        ids = {c.get('Id') for c in pod.get('Containers') or []}
        return sorted((c for c in self.containers.values() if c.get('Id') in ids), key=lambda c: c.get('Name', ''))

    def by_label(self, key: str, value: Optional[str] = None) -> List[dict]:
        """The containers carrying the label *key* (with the value *value*), sorted by name."""
        found = [c for c in self.containers.values()
                 if key in labels_of(c) and (value is None or labels_of(c).get(key) == value)]
        return sorted(found, key=lambda c: c.get('Name', ''))

    def registry(self, location: str) -> Optional[dict]:
        """The ``podman info`` entry of a registry prefix (``registry:5000``, ``docker.io``)."""
        return self.registries.get(location) if isinstance(self.registries, dict) else None


def _json_line(line: str):
    try:
        return json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None


def _int(text, default: int = -1) -> int:
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return default


def parse_proc_line(line: str) -> Tuple[str, Proc]:
    """``(container id, Proc)`` of one line of the ``procs`` section (``('', Proc())`` when unreadable)."""
    fields = line.split('\t')
    if len(fields) < 9 or not fields[0]:
        return '', Proc()
    uid_map = []
    for part in fields[2].split(';'):
        numbers = [_int(x) for x in part.split()]
        if len(numbers) == 3 and min(numbers) >= 0:
            uid_map.append(tuple(numbers))
    cap = fields[4].strip()
    try:
        cap_eff = int(cap, 16) if cap else -1
    except ValueError:
        cap_eff = -1
    return fields[0], Proc(pid=_int(fields[1], 0), uid_map=tuple(uid_map), uid=_int(fields[3]), cap_eff=cap_eff,
                           net_ns=fields[5].strip(), memory_max=fields[6].strip(), pids_max=fields[7].strip(),
                           cpu_max=fields[8].strip())


def parse_snapshot(out: str) -> PodmanSnapshot:
    """The :class:`PodmanSnapshot` of a :func:`snapshot_cmd` output (tolerant: whatever cannot be read
    is left out)."""
    snap = PodmanSnapshot()
    section = None
    for raw in (out or '').splitlines():
        line = raw.strip()
        if line == NO_SESSION:
            snap.session = False
            continue
        if line.startswith(SECTION_MARK):
            section = line[len(SECTION_MARK):].strip()
            if section == 'end':
                snap.complete = True
            continue
        if not line or section is None:
            continue
        if section == 'secrets':
            snap.secrets.append(line)
            continue
        if section == 'procs':
            cid, proc = parse_proc_line(raw.rstrip('\n'))
            if cid:
                snap.procs[cid] = proc
            continue
        doc = _json_line(line)
        if not isinstance(doc, dict):
            continue
        if section == 'containers' and doc.get('Name'):
            snap.containers[doc['Name']] = doc
        elif section == 'pods' and doc.get('Name'):
            snap.pods[doc['Name']] = doc
        elif section == 'networks' and doc.get('name'):
            snap.networks[doc['name']] = doc
        elif section == 'volumes' and doc.get('Name'):
            snap.volumes[doc['Name']] = doc
        elif section == 'images':
            snap.images.append(doc)
        elif section == 'registries':
            snap.registries = doc
    return snap


# ---------------------------------------------------------------------------
# accessors on a container (a dict of the snapshot; None is accepted everywhere)
# ---------------------------------------------------------------------------


def labels_of(c: Optional[dict]) -> Dict[str, str]:
    return ((c or {}).get('Config') or {}).get('Labels') or {}


def running(c: Optional[dict]) -> bool:
    return bool(c and c.get('Running'))


def health(c: Optional[dict]) -> str:
    return (c or {}).get('Health') or ''


def env(c: Optional[dict]) -> Dict[str, str]:
    """The environment of a container (``Config.Env``) as a dict."""
    out = {}
    for item in ((c or {}).get('Config') or {}).get('Env') or []:
        key, _, value = str(item).partition('=')
        out[key] = value
    return out


def host_config(c: Optional[dict]) -> dict:
    return (c or {}).get('HostConfig') or {}


def restart_policy(c: Optional[dict]) -> str:
    return ((host_config(c).get('RestartPolicy') or {}).get('Name') or '').strip()


def create_command(c: Optional[dict]) -> List[str]:
    return [str(x) for x in ((c or {}).get('Config') or {}).get('CreateCommand') or []]


def published(c: Optional[dict], port: int, proto: str = 'tcp') -> List[int]:
    """The host ports a container (or the infra container of a pod) publishes for its *port*."""
    found = set()
    for source in ((c or {}).get('Ports') or {}, host_config(c).get('PortBindings') or {}):
        for binding in source.get(f"{int(port)}/{proto}") or []:
            host_port = _int((binding or {}).get('HostPort'), 0)
            if host_port:
                found.add(host_port)
    return sorted(found)


def published_ports(c: Optional[dict]) -> List[int]:
    """Every host port a container publishes (an exposed port without a host port is not published)."""
    found = set()
    for source in ((c or {}).get('Ports') or {}, host_config(c).get('PortBindings') or {}):
        for bindings in source.values():
            for binding in bindings or []:
                host_port = _int((binding or {}).get('HostPort'), 0)
                if host_port:
                    found.add(host_port)
    return sorted(found)


def pod_published(pod: Optional[dict], port: int, proto: str = 'tcp') -> List[int]:
    """The host ports a pod publishes for its *port*."""
    found = set()
    for binding in ((pod or {}).get('PortBindings') or {}).get(f"{int(port)}/{proto}") or []:
        host_port = _int((binding or {}).get('HostPort'), 0)
        if host_port:
            found.add(host_port)
    return sorted(found)


def mount_at(c: Optional[dict], destination: str) -> Optional[dict]:
    for mount in (c or {}).get('Mounts') or []:
        if str(mount.get('Destination') or '').rstrip('/') == destination.rstrip('/'):
            return mount
    return None


def networks_of(c: Optional[dict]) -> List[str]:
    return sorted(((c or {}).get('Networks') or {}).keys())


def ip_on(c: Optional[dict], network: str) -> str:
    return ((((c or {}).get('Networks') or {}).get(network)) or {}).get('IPAddress') or ''


def healthcheck(c: Optional[dict]) -> List[str]:
    """The test of a container's health check (``['CMD-SHELL', '...']``), ``[]`` without one."""
    check = ((c or {}).get('Config') or {}).get('Healthcheck') or {}
    return [str(x) for x in check.get('Test') or []]


def on_failure(c: Optional[dict]) -> str:
    """``HealthOnFailure`` of a container (``none``, ``kill``, ``restart``, ``stop``)."""
    return str(((c or {}).get('Config') or {}).get('HealthcheckOnFailureAction') or '')


def id_maps(c: Optional[dict]) -> List[str]:
    """The uid mappings Podman gave a container (``['0:2000000:2048']``), ``[]`` without."""
    maps = (host_config(c).get('IDMappings') or {}).get('UidMap') or []
    return [str(x) for x in maps]


def subnets(net: Optional[dict]) -> List[Tuple[str, str]]:
    """``[(subnet, gateway)]`` of a network."""
    return [(str(s.get('subnet') or ''), str(s.get('gateway') or '')) for s in (net or {}).get('subnets') or []]


def has_subnet(net: Optional[dict], subnet) -> bool:
    return str(subnet) in (s for s, _ in subnets(net))


def same_net_ns(snap: PodmanSnapshot, containers: Iterable[Optional[dict]]) -> bool:
    """Whether every one of *containers* runs, in one and the same network namespace."""
    spaces = set()
    for c in containers:
        proc = snap.proc(c)
        if proc is None or not proc.net_ns:
            return False
        spaces.add(proc.net_ns)
    return len(spaces) == 1


def secret_leaks(c: Optional[dict], secret: str) -> bool:
    """Whether *secret* appears anywhere in what the snapshot holds of a container."""
    return bool(secret) and secret in json.dumps(c or {})


# ---------------------------------------------------------------------------
# grade side: units, files
# ---------------------------------------------------------------------------

UNIT_PROPERTIES = ("ActiveState", "SubState", "UnitFileState", "LoadState", "SourcePath", "FragmentPath",
                   "Type", "NotifyAccess", "Restart", "WantedBy", "Requires", "After")


def units_cmd(units: Iterable[str], user: Optional[str] = None,
              properties: Iterable[str] = UNIT_PROPERTIES) -> str:
    """``systemctl [--user] show`` of *units*, one block per unit (:func:`parse_units`)."""
    props = ' '.join(f"-p {p}" for p in properties)
    ctl = "systemctl --user" if user else "systemctl"
    script = '; '.join(f"echo '{UNIT_MARK}{u}'; {ctl} show {shlex.quote(u)} {props}" for u in units) + '; true'
    return _scoped(script, user)


def parse_units(out: str) -> Dict[str, Dict[str, str]]:
    """``{unit: {property: value}}`` of a :func:`units_cmd` output (``{}`` without a session)."""
    units, current = {}, None
    for line in (out or '').splitlines():
        if line.startswith(UNIT_MARK):
            current = line[len(UNIT_MARK):].strip()
            units[current] = {}
        elif current is not None and '=' in line:
            key, _, value = line.partition('=')
            units[current][key.strip()] = value.strip()
    return units


def unit_generated(unit: Optional[Dict[str, str]], source_dir: str) -> bool:
    """Whether a unit is active and was generated by Quadlet from a file of *source_dir*."""
    unit = unit or {}
    source = unit.get('SourcePath', '')
    return (unit.get('ActiveState') == 'active' and source.startswith(source_dir.rstrip('/') + '/')
            and '/systemd/generator/' in unit.get('FragmentPath', ''))


def files_cmd(paths: Iterable[str], user: Optional[str] = None) -> str:
    """The content of files (a path may be a shell glob, ``~`` is the home of *user*), one block per
    file that exists (:func:`parse_files`); a path matching nothing gives a :data:`MISSING_MARK` block."""
    parts = []
    for path in paths:
        if path.startswith('~/') and user:
            path = f"$(getent passwd {shlex.quote(user)} | cut -d: -f6)/{path[2:]}"
        parts.append(f"found=; for f in {path}; do [ -f \"$f\" ] || continue; found=1; "
                     f"echo \"{FILE_MARK}$f\"; cat \"$f\"; echo; done; "
                     f"[ -n \"$found\" ] || echo '{MISSING_MARK} {path}'")
    return '; '.join(parts) + '; true'


def parse_files(out: str) -> Dict[str, str]:
    """``{path: content}`` of a :func:`files_cmd` output, without the final newline of each file (the
    ``echo`` after a file that has one cannot be told from a file that has none)."""
    files, current, lines = {}, None, []

    def close():
        if current is not None:
            text = '\n'.join(lines)
            files[current] = text[:-1] if text.endswith('\n') else text

    for line in (out or '').splitlines():
        if line.startswith(FILE_MARK) or line.startswith(MISSING_MARK):
            close()
            current, lines = (line[len(FILE_MARK):].strip() if line.startswith(FILE_MARK) else None), []
        elif current is not None:
            lines.append(line)
    close()
    return files


def subid_entries(text: str, user: str) -> List[Tuple[int, int]]:
    """``[(start, count)]`` of *user* in the text of ``/etc/subuid`` or ``/etc/subgid``."""
    found = []
    for line in (text or '').splitlines():
        parts = line.strip().split(':')
        if len(parts) == 3 and parts[0] == user:
            start, count = _int(parts[1]), _int(parts[2])
            if start >= 0 and count > 0:
                found.append((start, count))
    return found


def ini_value(text: str, section: str, key: str) -> Optional[str]:
    """The value of *key* in *section* of a systemd / Quadlet unit (the last one wins; ``None``)."""
    current, value = None, None
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1].strip()
        elif current == section and '=' in line:
            k, _, v = line.partition('=')
            if k.strip() == key:
                value = v.strip()
    return value


def ini_values(text: str, section: str, key: str) -> List[str]:
    """Every value of *key* in *section* (keys such as ``PublishPort=`` or ``Volume=`` repeat)."""
    current, values = None, []
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1].strip()
        elif current == section and '=' in line:
            k, _, v = line.partition('=')
            if k.strip() == key:
                values.append(v.strip())
    return values


# ---------------------------------------------------------------------------
# grade side: a registry, a pull into an empty store
# ---------------------------------------------------------------------------

_JQ_REGISTRY_IMAGE = ('{ref: $ref, digest: $digest, config_digest: $config, '
                      'config: (.config // {} | {User, Labels, ExposedPorts, Healthcheck, Env})}')


def registry_cmd(port: int, repositories: Iterable[str] = (), refs: Iterable[str] = (),
                 host: str = "localhost") -> str:
    """What the registry ``host:port`` holds, read with skopeo on its machine: one ``tags`` line per
    repository of *repositories*, one ``image`` line per reference of *refs* (``repo:tag``) with the
    digest of its manifest, the digest of its configuration (the image id) and the configuration
    itself, raw (a ``HEALTHCHECK`` is kept: ``skopeo inspect --config`` alone drops it)."""
    base = f"docker://{host}:{int(port)}"
    parts = []
    for repo in repositories:
        r = shlex.quote(repo)
        parts.append(f"skopeo list-tags --tls-verify=false {base}/{r} 2>/dev/null "
                     f"| jq -c '{{tags: (.Tags // []), repo: {json.dumps(repo)}}}'")
    for ref in refs:
        r = shlex.quote(ref)
        parts.append(
            f"t=$(mktemp); d=$(skopeo inspect --tls-verify=false --format '{{{{.Digest}}}}' {base}/{r} 2>/dev/null); "
            f"if [ -n \"$d\" ] && skopeo inspect --tls-verify=false --raw --config {base}/{r} > \"$t\" 2>/dev/null; "
            f"then c=sha256:$(sha256sum < \"$t\" | cut -d' ' -f1); "
            f"jq -c --arg ref {r} --arg digest \"$d\" --arg config \"$c\" {shlex.quote(_JQ_REGISTRY_IMAGE)} \"$t\"; "
            f"else echo {shlex.quote(json.dumps({'ref': ref, 'missing': True}))}; fi; rm -f \"$t\"")
    return f"echo '{SECTION_MARK}registry'; " + '; '.join(parts) + f"; echo '{SECTION_MARK}end'; true"


@dataclass
class RegistryView:
    tags: Dict[str, List[str]] = field(default_factory=dict)       # repository -> tags
    images: Dict[str, dict] = field(default_factory=dict)          # repo:tag -> image line

    def image(self, ref: str) -> Optional[dict]:
        image = self.images.get(ref)
        return None if not image or image.get('missing') else image

    def config(self, ref: str) -> dict:
        return (self.image(ref) or {}).get('config') or {}

    def labels(self, ref: str) -> Dict[str, str]:
        return self.config(ref).get('Labels') or {}

    def signed(self, ref: str) -> bool:
        """Whether a sigstore signature is attached to the manifest of *ref* (the tag
        ``sha256-<hex>.sig`` of its repository)."""
        image = self.image(ref)
        if not image:
            return False
        repo = ref.rsplit(':', 1)[0]
        tag = str(image.get('digest', '')).replace('sha256:', 'sha256-') + '.sig'
        return tag in self.tags.get(repo, [])


def parse_registry(out: str) -> RegistryView:
    view = RegistryView()
    for line in (out or '').splitlines():
        doc = _json_line(line.strip()) if line.strip().startswith('{') else None
        if not isinstance(doc, dict):
            continue
        if 'repo' in doc and 'tags' in doc:
            view.tags[str(doc['repo'])] = [str(t) for t in doc.get('tags') or []]
        elif 'ref' in doc:
            view.images[str(doc['ref'])] = doc
    return view


OPEN_POLICY = '{"default": [{"type": "insecureAcceptAnything"}]}'


def scratch_pull_cmd(ref: str, open_policy: bool = False, insecure: bool = False, timeout: int = 40) -> str:
    """Pull *ref* into an empty, temporary store (vfs, removed afterwards), with the machine's
    ``registries.conf`` and ``registries.d`` and, unless *open_policy*, its ``policy.json``; *insecure*
    adds ``--tls-verify=false`` (plain HTTP whatever ``registries.conf`` says).  Prints the exit code, the
    last lines of the pull and the id of the image pulled (:func:`parse_scratch_pull`)."""
    r = shlex.quote(ref)
    policy = ''
    if open_policy:
        policy = f"printf %s {shlex.quote(OPEN_POLICY)} > \"$d/policy.json\"; "
    flag = ' --signature-policy "$d/policy.json"' if open_policy else ''
    if insecure:
        flag += ' --tls-verify=false'
    store = '--root "$d/root" --runroot "$d/run" --storage-driver vfs'
    return (f"d=$(mktemp -d /var/tmp/sre-pull.XXXXXX); {policy}echo '{PULL_MARK}{ref}'; "
            f"timeout {int(timeout)} podman {store} pull -q{flag} {r} > \"$d/out\" 2>&1; echo \"rc=$?\"; "
            f"tail -3 \"$d/out\"; echo \"id=$(podman {store} image inspect --format '{{{{.Id}}}}' {r} 2>/dev/null)\"; "
            f"rm -rf \"$d\"; true")


@dataclass
class PullResult:
    ref: str = ''
    code: int = -1
    image_id: str = ''
    message: str = ''

    @property
    def ok(self) -> bool:
        return self.code == 0 and bool(self.image_id)

    @property
    def refused_unsigned(self) -> bool:
        """The policy refused the image for want of a signature."""
        return self.code != 0 and ('signature was required' in self.message or 'Source image rejected' in self.message)


def parse_scratch_pull(out: str) -> PullResult:
    result = PullResult()
    lines = []
    for line in (out or '').splitlines():
        if line.startswith(PULL_MARK):
            result.ref = line[len(PULL_MARK):].strip()
        elif line.startswith('rc='):
            result.code = _int(line[3:])
        elif line.startswith('id='):
            result.image_id = line[3:].strip()
        else:
            lines.append(line)
    result.message = '\n'.join(lines).strip()
    return result


def same_image(image_id: str, config_digest: str) -> bool:
    """Whether a local image id and a registry's configuration digest name the same image."""
    a = str(image_id or '').removeprefix('sha256:')
    b = str(config_digest or '').removeprefix('sha256:')
    return bool(a) and a == b
