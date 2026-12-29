"""Podman 3: Podman and systemd: Quadlet, automatic updates, Kubernetes YAML and the API.

What it teaches: containers as systemd services written with Quadlet (``.container``, ``.network``,
``.volume``, ``.kube`` files, the generator, ``[Install]``, dependencies), rootless Quadlet units of a user
with its linger, health checks (``HealthOnFailure``, ``Notify=healthy``), automatic updates from a registry
(``AutoUpdate=registry``, ``podman auto-update``, its timer), Kubernetes YAML played by Podman, the
Docker-compatible API (``podman.socket``, the ``docker`` CLI and ``docker compose``) and remote Podman over SSH
(``podman system connection``); bonus, secrets (``Secret=``).

Machines, one network ``lan`` (a switch, a /24 drawn in 192.168.0.0/16):

- ``host1``: the student's Podman host: the Docker Hub images of the lab in root's store, the lab registry declared
  insecure, the application ``/root/app/`` (``app.py`` and the ``Containerfile`` of its version 1), a Compose project
  ``/root/<project>/compose.yaml``, a user ``dev`` (name drawn) with its subordinate ids and its images, **without**
  linger;
- ``host2``: a second Podman host, root's SSH key accepted by root of host1;
- ``registry``: the lab registry (``registry:3`` as a rootful Quadlet unit, drawn port, plain HTTP) holding
  version 1 of the application under a drawn tag;
- ``client``: base13, from which the published services are reached.

host1, host2 and registry are machines with a kernel of their own (``lib/uml.py``, image ``sysreseval/podman13``:
Podman and its systemd run in their guest): no privileged machine, every engine.

Parts (100 + 6), each on units of its own: 1 a Quadlet container (published, a read-only volume, restarted,
installed) 14 · 2 an application of several units (``.network``, ``.volume``, cache and web with ``Requires=``) 16 ·
3 a rootless Quadlet service of dev (linger, ``systemctl --user``) 14 · 4 health checks (``HealthCmd``, interval
and retries drawn, ``HealthOnFailure=kill``, ``Notify=healthy``) 12 · 5 automatic updates (``AutoUpdate=registry``,
version 2 built and pushed, ``podman auto-update``, the timer) 16 · 6 Kubernetes YAML in a ``.kube`` unit (a
ConfigMap) 14 · 7 the Docker-compatible API (``podman.socket``, ``docker compose``, a container created from host2
through a connection) 14 · bonus a Quadlet secret 6.

States: ``initial`` starts the guests, starts the registry and pushes version 1 of the application, writes the given
files, creates dev with its range and images (no linger), gives host2's root an SSH key accepted by host1. For the
students: ``restore_images`` loads the images again, ``restart_host1`` and ``restart_host2`` give a host back as it was
at the beginning. Each ``solve_partN`` applies its part, ``solve_bonus`` the bonus, ``final`` all of them.

Grading: on host1 a snapshot of root's store and of dev's (``podman_helpers.snapshot_cmd``), ``systemctl show``
of the units (root's and dev's), the linger, the secret probe; on registry what it holds; on host2 its
connections; from client the published services.

Written in English first, its French in ``_TRANSLATIONS['fr']`` (2026-12-19). Checked live with Podman 5.4.2
(Debian 13, Kathara, 2026-12-17; on guests since 2026-12-29).
"""
import base64
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from docker_helpers import app_document, app_source, blocks_cmd, parse_blocks
from http_proxy import parse_reply, request_cmd
from ips import random_ipv4networks
from net_config import set_net_config_entry
from podman_helpers import (
    LOAD_CMD, PODMAN_HOST, add_user_cmd, as_user, create_command, files_cmd, has_subnet, health, healthcheck,
    host_test, labels_of, mount_at, on_failure, parse_files, parse_registry, parse_snapshot, parse_units, published,
    quadlet_reload_cmd, registry_cmd, running, same_image, secret_leaks, snapshot_cmd, start_podman_host, subid_range,
    unit_generated, units_cmd, wait_http_cmd,
)
import uml

default_language = "en"
tr = make_tr(default_language)

title = tr("Podman and systemd: Quadlet, automatic updates and the API",
           fr="Podman et systemd : Quadlet, mises à jour automatiques et l'API")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
eval_interval_without_exam_mode = 180
eval_before_exit = True


# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

# MiB: the memory of the guests, which they fill in the end and never give back (weight: MiB / 4, like the other labs)
HOST_MEMORY = 384
HOST2_MEMORY = 160
REGISTRY_MEMORY = 192
MACHINES = ("host1", "host2", "registry", "client")
GUESTS = ("host1", "host2", "registry")

QUADLET_DIR = "/etc/containers/systemd"
USER_QUADLET = ".config/containers/systemd"
APP_DIR = "/root/app"
APP_PORT = 8080
NGINX_ROOT = "/usr/share/nginx/html"
LINGER_DIR = "/var/lib/systemd/linger"
SOCKET = "/run/podman/podman.sock"
SSH_KEY = "/root/.ssh/id_ed25519"
CONNECTIONS = "/root/.config/containers/podman-connections.json"
REGISTRY_UNIT = "registry.service"
RANGE = 65536

USERS = ("ada", "grace", "linus", "ken", "dennis", "barbara", "margaret", "alan", "edsger", "donald", "frances",
         "radia", "hedy", "katherine")
WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "linden", "maple", "nectar", "opal", "pepper", "quill", "raven", "saffron", "tundra", "willow", "yarrow")
TEAMS = ("atlas", "nova", "orbit", "lumen", "vertex", "zenith", "harbor", "summit", "pulse", "quartz", "cobalt")
CHANNELS = ("prod", "live", "current", "production", "release")
COLORS = ("teal", "coral", "indigo", "olive", "salmon", "plum", "khaki", "orchid", "sienna", "azure")


def _ssh_key_pair():
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode()
    return private, public + " root@host2\n"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    registry_port: int = 0
    team: str = ''
    channel: str = ''
    version1: str = ''
    version2: str = ''
    dev: str = ''
    dev_start: int = 0
    web_unit: str = ''
    web_port: int = 0
    web_token: str = ''
    stack: str = ''
    stack_port: int = 0
    dev_unit: str = ''
    dev_port: int = 0
    dev_token: str = ''
    health_unit: str = ''
    health_port: int = 0
    health_interval: int = 0
    health_retries: int = 0
    auto_unit: str = ''
    auto_port: int = 0
    kube: str = ''
    kube_port: int = 0
    color: str = ''
    project: str = ''
    project_port: int = 0
    connection: str = ''
    remote: str = ''
    secret_unit: str = ''
    secret_name: str = ''
    secret: str = ''
    ssh_private: str = ''
    ssh_public: str = ''

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        words = rng.sample(WORDS, 10)
        ports = rng.sample(range(8100, 9000), 7)
        major = rng.randint(1, 8)
        private, public = _ssh_key_pair()
        data = cls(
            registry_port=rng.randint(5100, 5999), team=rng.choice(TEAMS), channel=rng.choice(CHANNELS),
            version1=f"{major}.{rng.randint(0, 4)}.{rng.randint(0, 9)}",
            version2=f"{major}.{rng.randint(5, 9)}.{rng.randint(0, 9)}",
            dev=rng.choice(USERS), dev_start=RANGE * rng.randint(8, 63),
            web_unit=f"{words[0]}-web", web_port=ports[0], web_token=f"{words[1]}-{secrets.token_hex(3)}",
            stack=words[2], stack_port=ports[1],
            dev_unit=f"{words[3]}-blog", dev_port=ports[2], dev_token=f"{words[4]}-{secrets.token_hex(3)}",
            health_unit=f"{words[5]}-api", health_port=ports[3], health_interval=rng.randint(6, 15),
            health_retries=rng.randint(2, 5),
            auto_unit=f"{words[6]}-shop", auto_port=ports[4],
            kube=f"{words[7]}-notice", kube_port=ports[5], color=f"{rng.choice(COLORS)}-{rng.randint(10, 99)}",
            project=f"{words[8]}-stack", project_port=ports[6], connection=f"{words[9]}-host1",
            remote=f"remote-{secrets.token_hex(2)}",
            secret_unit=f"vault-{secrets.token_hex(2)}", secret_name=f"cache-password-{secrets.token_hex(2)}",
            secret=secrets.token_urlsafe(12).replace('-', 'x').replace('_', 'y'),
            ssh_private=private, ssh_public=public,
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("192.168.0.0/16"))[0]
        data.nets.stack = IPv4Network(f"10.{rng.randint(100, 199)}.{rng.randint(0, 255)}.0/24")
        hosts = list(data.nets.lan.hosts())
        for name, index in (("host1", 10), ("host2", 11), ("registry", 20), ("client", 100)):
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    @property
    def registry(self) -> str:
        return f"registry:{self.registry_port}"

    @property
    def app_repo(self) -> str:
        return f"{self.team}/app"

    @property
    def app_image(self) -> str:
        return f"{self.registry}/{self.app_repo}:{self.channel}"


# ---------------------------------------------------------------------------
# the files and commands of the solutions (the same in the solve states and in the instructor texts)
# ---------------------------------------------------------------------------


def web_container(d: Data) -> str:
    return ("[Unit]\nDescription=The web site\n\n[Container]\nImage=docker.io/library/nginx:alpine\n"
            f"PublishPort={d.web_port}:80\nVolume=/srv/{d.web_unit}:{NGINX_ROOT}:ro\n\n[Service]\nRestart=always\n\n"
            "[Install]\nWantedBy=multi-user.target\n")


def sol_part1(d: Data) -> list:
    return [f"mkdir -p /srv/{d.web_unit}", f"echo {d.web_token} > /srv/{d.web_unit}/index.html",
            "systemctl daemon-reload", f"systemctl start {d.web_unit}.service"]


def stack_files(d: Data) -> dict:
    s = d.stack
    return {
        f"{s}.network": f"[Network]\nSubnet={d.nets.stack}\n",
        f"{s}-data.volume": "[Volume]\n",
        f"{s}-cache.container": (f"[Container]\nImage=docker.io/library/redis:alpine\nContainerName={s}-cache\n"
                                 f"Network={s}.network\nVolume={s}-data.volume:/data\n"),
        f"{s}-web.container": (f"[Unit]\nRequires={s}-cache.service\nAfter={s}-cache.service\n\n[Container]\n"
                               f"Image=docker.io/library/python:alpine\nContainerName={s}-web\nNetwork={s}.network\n"
                               f"Volume={APP_DIR}:/app:ro\nExec=python3 /app/app.py\nEnvironment=REDIS_HOST={s}-cache\n"
                               f"PublishPort={d.stack_port}:{APP_PORT}\n"),
    }


def sol_part2(d: Data) -> list:
    return ["systemctl daemon-reload", f"systemctl start {d.stack}-web.service"]


def dev_container(d: Data) -> str:
    return ("[Container]\nImage=docker.io/library/nginx:alpine\n"
            f"PublishPort={d.dev_port}:80\nVolume=%h/site:{NGINX_ROOT}:ro\n\n[Install]\nWantedBy=default.target\n")


def sol_part3_root(d: Data) -> list:
    return [f"loginctl enable-linger {d.dev}"]


def sol_part3_dev(d: Data) -> list:
    return ["mkdir -p ~/site", f"echo {d.dev_token} > ~/site/index.html",
            "systemctl --user daemon-reload", f"systemctl --user start {d.dev_unit}.service"]


def health_container(d: Data) -> str:
    return ("[Container]\nImage=docker.io/library/python:alpine\n"
            f"Volume={APP_DIR}:/app:ro\nExec=python3 /app/app.py\nPublishPort={d.health_port}:{APP_PORT}\n"
            f"HealthCmd=wget -q -O /dev/null http://127.0.0.1:{APP_PORT}/health\n"
            f"HealthInterval={d.health_interval}s\nHealthRetries={d.health_retries}\nHealthOnFailure=kill\n"
            "Notify=healthy\n\n[Service]\nRestart=on-failure\n")


def sol_part4(d: Data) -> list:
    return ["systemctl daemon-reload", f"systemctl start {d.health_unit}.service"]


def app_containerfile(version: str) -> str:
    return ("FROM docker.io/library/python:alpine\n"
            "RUN adduser -D -u 1500 app\n"
            "COPY app.py /app/app.py\n"
            "USER app\n"
            f"ENV APP_VERSION={version}\n"
            f"EXPOSE {APP_PORT}\n"
            'CMD ["python3", "/app/app.py"]\n')


def auto_container(d: Data) -> str:
    return (f"[Container]\nImage={d.app_image}\nPublishPort={d.auto_port}:{APP_PORT}\nAutoUpdate=registry\n\n"
            "[Install]\nWantedBy=multi-user.target\n")


def sol_part5(d: Data) -> list:
    return [
        "systemctl daemon-reload",
        f"systemctl start {d.auto_unit}.service",
        f"sed -i 's/^ENV APP_VERSION=.*/ENV APP_VERSION={d.version2}/' {APP_DIR}/Containerfile",
        f"podman build -t {d.app_image} {APP_DIR}",
        f"podman push {d.app_image}",
        "podman auto-update",
        "systemctl enable --now podman-auto-update.timer",
    ]


def kube_yaml(d: Data) -> str:
    return (f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {d.kube}-config\ndata:\n  APP_COLOR: {d.color}\n"
            f"---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: {d.kube}\nspec:\n  containers:\n  - name: app\n"
            f"    image: {d.app_image}\n    envFrom:\n    - configMapRef:\n        name: {d.kube}-config\n"
            f"    ports:\n    - containerPort: {APP_PORT}\n      hostPort: {d.kube_port}\n")


def kube_unit(d: Data) -> str:
    return f"[Kube]\nYaml={d.kube}.yaml\n\n[Install]\nWantedBy=multi-user.target\n"


def sol_part6(d: Data) -> list:
    return ["systemctl daemon-reload", f"systemctl start {d.kube}.service"]


def compose_yaml(d: Data) -> str:
    return ("services:\n  web:\n    image: docker.io/library/nginx:alpine\n    ports:\n"
            f"      - \"{d.project_port}:80\"\n")


def sol_part7_host1(d: Data) -> list:
    return ["systemctl enable --now podman.socket",
            f"cd /root/{d.project} && DOCKER_HOST=unix://{SOCKET} docker compose -p {d.project} up -d"]


def sol_part7_host2(d: Data) -> list:
    return [
        "ssh -o StrictHostKeyChecking=accept-new root@host1 true",
        f"podman system connection add --identity {SSH_KEY} {d.connection} ssh://root@host1{SOCKET}",
        f"podman --connection {d.connection} run -d --name {d.remote} docker.io/library/alpine:latest sleep infinity",
    ]


def secret_container(d: Data) -> str:
    return ("[Container]\nImage=docker.io/library/redis:alpine\n"
            f"Secret={d.secret_name},type=env,target=REDIS_PASSWORD\n"
            "Exec=sh -c 'exec redis-server --requirepass \"$REDIS_PASSWORD\"'\n")


def sol_bonus(d: Data) -> list:
    return [f"printf %s '{d.secret}' | podman secret create {d.secret_name} -",
            "systemctl daemon-reload", f"systemctl start {d.secret_unit}.service"]


def _code(lines, lang: str = '') -> str:
    text = "\n".join(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "host1": {**PODMAN_HOST, "color": "lightblue", "weight": HOST_MEMORY // 4},
        "host2": {**PODMAN_HOST, "color": "lightcyan", "weight": HOST2_MEMORY // 4},
        "registry": {**PODMAN_HOST, "color": "lightyellow", "weight": REGISTRY_MEMORY // 4},
        "client": {"color": "lightgrey"},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        # a default route on every machine, as on any host, which rootless containers need (start_podman_host())
        self.gateway = list(d.nets.lan.hosts())[0]
        default = IPv4Network("0.0.0.0/0")
        self.net_config = {m: [([getattr(d.ips, m)], [(default, self.gateway)])] for m in MACHINES}
        self.inside = uml.Inside(self, GUESTS)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Containers as services: Quadlet"), tag="quadlet")
            + tr("""
Podman has no daemon to start containers at boot, restart them, order them: **systemd** does it. Quadlet
describes a container in a small file; at each `systemctl daemon-reload` (and at boot) its **generator**
turns the file into a unit of systemd whose `ExecStart` is the right `podman run`:

| file | directory (root) | gives |
|---|---|---|
| `web.container` | `/etc/containers/systemd/` | `web.service` running the container `systemd-web` |
| `net.network`, `data.volume` | same | `net-network.service`, `data-volume.service`, which create the network `systemd-net` and the volume `systemd-data` |
| `app.kube` | same | `app.service` playing Kubernetes YAML (@@ref:kube@@) |
| `app.pod`, `x.image`, `x.build` | same | a pod, an image pulled, an image built |

A user's files go to `~/.config/containers/systemd/` (@@ref:user@@).

```ini
# /etc/containers/systemd/web.container
[Unit]
Description=The web site

[Container]
Image=docker.io/library/nginx:alpine
ContainerName=web
PublishPort=8080:80
Volume=/srv/web:/usr/share/nginx/html:ro
Environment=TZ=UTC

[Service]
Restart=always

[Install]
WantedBy=multi-user.target
```

```
systemctl daemon-reload            # runs the generator
systemctl start web.service        # podman run ... (systemctl status web: the container)
journalctl -u web.service          # its logs
/usr/lib/systemd/system-generators/podman-system-generator --dryrun    # what Quadlet generates
```

- `[Container]` keys: `Image`, `ContainerName` (default `systemd-<name>`), `PublishPort`, `Volume`, `Network`,
  `Environment`, `Exec` (the command), `Secret`, `HealthCmd`..., `PodmanArgs` (any other option).
- `[Unit]` and `[Service]` are those of systemd: `Requires=` / `After=` order the units, `Restart=` restarts.
- A generated unit cannot be `systemctl enable`d: its **`[Install]` section** is applied by the generator
  (`WantedBy=multi-user.target`: started at boot); `systemctl is-enabled` says `generated`.
- The units are `Type=notify`: `systemctl start` returns once the container runs.
- `systemctl stop web` stops **and removes** the container; the unit recreates it at each start: the file
  is the truth, not the container.
""")
            + info_subtitle(tr("Several units: networks, volumes, dependencies"), tag="stack")
            + tr("""
An application of several containers is several files that name each other:

```ini
# shop.network                 # gives the network systemd-shop
[Network]
Subnet=10.66.0.0/24

# shop-db.volume               # gives the volume systemd-shop-db
[Volume]

# shop-db.container
[Container]
Image=docker.io/library/redis:alpine
ContainerName=shop-db
Network=shop.network
Volume=shop-db.volume:/data

# shop-app.container
[Unit]
Requires=shop-db.service
After=shop-db.service

[Container]
...
Network=shop.network
Environment=REDIS_HOST=shop-db
```

`Network=shop.network` / `Volume=shop-db.volume:` name the Quadlet files, which also makes the container's
unit require theirs. On the network the containers reach each other by **container name** (aardvark-dns,
lab *Podman 2*): set `ContainerName=` to choose it. `systemctl start shop-app` starts the database first.
""")
            + info_subtitle(tr("A user's units"), tag="user")
            + tr("""
A user writes its own Quadlet files in `~/.config/containers/systemd/` (rootless containers, lab *Podman 2*)
and drives them with `systemctl --user` in a session of the user (`su - carol`, `machinectl shell carol@`):

```
systemctl --user daemon-reload
systemctl --user start blog.service
systemctl --user status blog.service
```

`%h` in a unit is the user's home. `[Install]` of a user's unit is `WantedBy=default.target`. The user's
manager runs only while the user has a session, unless **linger** is enabled (`loginctl enable-linger
carol`, as root): then it starts at boot, and the user's units with it.
""")
            + info_subtitle(tr("Health checks"), tag="health")
            + tr("""
A **health check** is a command run in the container at intervals: exit 0 is healthy, anything else a
failure; after `HealthRetries` failures in a row the container is `unhealthy` (`podman ps`,
`podman inspect -f '{{.State.Health.Status}}'`, `podman healthcheck run <name>` runs it once). Podman runs it
from a timer of systemd. In Quadlet:

```ini
[Container]
HealthCmd=curl -fs http://127.0.0.1:8080/health
HealthInterval=30s
HealthRetries=3
HealthStartPeriod=5s
HealthOnFailure=kill        # none (default), kill, restart, stop
Notify=healthy

[Service]
Restart=on-failure
```

- `HealthOnFailure=kill` kills an unhealthy container; with `Restart=on-failure`, systemd starts it again:
  the service repairs itself.
- `Notify=healthy` (`--sdnotify=healthy`): the unit becomes `active` when the container is **healthy**, not
  as soon as it runs; a unit that needs it (`After=`) waits for a service that really answers.
- An image may carry its own `HEALTHCHECK` (Docker format); `HealthCmd=` replaces it.
""")
            + info_subtitle(tr("Automatic updates"), tag="autoupdate")
            + tr("""
`podman auto-update` updates the containers that ask for it: for each running container with the label
`io.containers.autoupdate=registry` (`AutoUpdate=registry` in Quadlet), it compares the digest of its image
with the digest the registry gives for the same name; when they differ, it pulls the new image and
restarts the systemd unit of the container, which recreates it from the new image (if the new one does not
start, it rolls back to the previous image). `AutoUpdate=local` compares with an image of the local store.

```
podman auto-update --dry-run         # what would be updated
podman auto-update                   # do it
systemctl enable --now podman-auto-update.timer    # every day (shipped, not enabled)
```

Only containers run by a systemd unit can be updated (a container started by hand has no unit to restart),
and the image must be named fully (`registry/namespace/repo:tag`). The tag is a **channel** (`prod`,
`stable`): a new image pushed under it is deployed by the next auto-update.
""")
            + info_subtitle(tr("Kubernetes YAML"), tag="kube")
            + tr("""
Podman runs Kubernetes YAML: `Pod`, `Deployment` (one replica), `ConfigMap`, `Secret`,
`PersistentVolumeClaim` (a volume). `podman kube play app.yaml` creates the pod and its containers,
`podman kube down app.yaml` removes them, `podman kube generate <pod>` writes the YAML of an existing pod.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: web-config
data:
  GREETING: hello
---
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: docker.io/library/nginx:alpine
    envFrom:
    - configMapRef:
        name: web-config          # every key becomes a variable of the container
    ports:
    - containerPort: 80
      hostPort: 8080              # published on the host
```

The pod is named after `metadata.name`, its containers `<pod>-<container>`. A **`.kube`** Quadlet file runs
it as a service: `[Kube]` `Yaml=web.yaml` (a path relative to the `.kube` file), with `[Install]` as for a
container.
""")
            + info_subtitle(tr("The Docker-compatible API"), tag="api")
            + tr("""
Podman serves a REST API compatible with Docker's on a socket, started on demand by systemd:

```
systemctl enable --now podman.socket           # root: /run/podman/podman.sock
systemctl --user enable --now podman.socket    # a user: $XDG_RUNTIME_DIR/podman/podman.sock
```

Docker's tools work against it: `DOCKER_HOST=unix:///run/podman/podman.sock docker ps`, `docker compose up -d`
(Compose talks to the API), and so do the tools written for Docker. `podman compose` runs the Compose
provider installed (here Docker's `docker compose`) with that variable set. The containers they create are
Podman's: `podman ps` shows them, with Compose's labels (`com.docker.compose.project`).

**Remote Podman.** `podman --remote` (or `podman --connection <name>`) sends every command to the API of
another host, through SSH:

```
podman system connection add --identity ~/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman system connection list
podman --connection web2 ps
```

The remote host needs its `podman.socket`; the containers are created there (the local images do not
count). `podman inspect` of such a container on the remote host shows the command that created it.
""")
            + info_subtitle(tr("Secrets"), tag="secrets")
            + tr("""
A **secret** is stored by Podman and given to a container at its start, as a file (`/run/secrets/<name>`,
the default) or as an environment variable, never in its configuration: `podman inspect` does not show the
value.

```
printf %s 'S3cret' | podman secret create db-password -     # from standard input (or a file)
podman secret ls
```

```ini
[Container]
Secret=db-password,type=env,target=DB_PASSWORD
```

`Environment=DB_PASSWORD=S3cret` would put the password in the unit file and in `podman inspect`.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_lines(self) -> str:
        return "".join(f"{self.data.ip(m)} {m}\n" for m in MACHINES)

    def start_host(self, machine: str, memory: int, step: int = 1, fresh: bool = False):
        """The guest of *machine*, a Podman host with nothing in its stores yet."""
        start_podman_host(self, machine, getattr(self.data.ips, machine), self.gateway, hosts=self.hosts_lines(),
                          memory=memory, step=step, fresh=fresh)

    def set_client(self):
        set_net_config_entry(net_scheme=self, machine_name="client", nc_entry=self.net_config["client"])
        self.file("client", "/etc/hosts", "127.0.0.1 localhost\n" + self.hosts_lines())
        self.file("client", "/etc/resolv.conf", "")

    def registry_unit(self) -> str:
        return ("[Unit]\nDescription=The lab registry\n\n[Container]\nImage=docker.io/library/registry:latest\n"
                f"ContainerName=registry\nPublishPort={self.data.registry_port}:5000\n"
                "Volume=registry-data:/var/lib/registry\n\n[Service]\nRestart=always\n\n"
                "[Install]\nWantedBy=multi-user.target\n")

    def start_registry(self, step: int = 1):
        d = self.data
        self.inside.cmd("registry", f"{LOAD_CMD} registry python >/dev/null", step=step, timeout=120)
        self.inside.file("registry", "/etc/containers/systemd/registry.container", self.registry_unit(), step=step)
        self.inside.cmd("registry", f"systemctl daemon-reload && systemctl start {REGISTRY_UNIT} && "
                                    + wait_http_cmd(f"http://localhost:{d.registry_port}/v2/", 30), step=step, timeout=60)

    def user_file(self, path: str, content: str, step: int = 1):
        """A file of dev's home written by dev itself (its directories belong to dev)."""
        encoded = base64.b64encode(content.encode()).decode()
        script = f"mkdir -p \"$(dirname ~/{path})\" && echo {encoded} | base64 -d > ~/{path}"
        self.inside.cmd("host1", as_user(self.data.dev, script), step=step, allow_error=True)

    def set_host1(self, fresh: bool = False):
        """host1 as at the beginning: the images, the registry declared, the application, the Compose project, host2's
        key accepted, dev with its range and its image but no linger (part 3)."""
        d = self.data
        self.start_host("host1", HOST_MEMORY, fresh=fresh)
        self.inside.cmd("host1", add_user_cmd(d.dev, d.dev_start))
        self.inside.cmd("host1", f"{LOAD_CMD} >/dev/null", timeout=180)
        self.inside.file("host1", "/etc/containers/registries.conf.d/50-lab-registry.conf",
                         f'[[registry]]\nlocation = "{d.registry}"\ninsecure = true\n')
        self.inside.file("host1", f"{APP_DIR}/app.py", app_source())
        self.inside.file("host1", f"{APP_DIR}/Containerfile", app_containerfile(d.version1))
        self.inside.file("host1", f"/root/{d.project}/compose.yaml", compose_yaml(d))
        self.inside.file("host1", "/root/.ssh/authorized_keys", d.ssh_public, permissions=0o600)
        self.inside.cmd("host1", "chmod 700 /root/.ssh")
        self.inside.cmd("host1", as_user(d.dev, f"{LOAD_CMD} nginx >/dev/null"), timeout=180)

    def set_host2(self, fresh: bool = False):
        """host2 as at the beginning: an image and root's key."""
        d = self.data
        self.start_host("host2", HOST2_MEMORY, fresh=fresh)
        self.inside.cmd("host2", f"{LOAD_CMD} alpine >/dev/null", timeout=120)
        self.inside.file("host2", SSH_KEY, d.ssh_private, permissions=0o600)
        self.inside.file("host2", SSH_KEY + ".pub", d.ssh_public)
        self.inside.cmd("host2", "chmod 700 /root/.ssh")

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self.set_client()
        self.set_host1()
        self.set_host2()
        # registry: version 1 of the application under its channel
        self.start_host("registry", REGISTRY_MEMORY)
        self.start_registry()
        local = f"localhost:{d.registry_port}/{d.app_repo}:{d.channel}"
        self.inside.file("registry", "/root/seed/app.py", app_source())
        self.inside.file("registry", "/root/seed/Containerfile", app_containerfile(d.version1))
        self.inside.cmd("registry", f"podman build -q -t {local} /root/seed >/dev/null && podman push -q "
                                    f"--tls-verify=false {local} && podman rmi -f {local} >/dev/null; "
                                    "rm -rf /root/seed", timeout=180)

    @sre_state(user_allowed=True, description=tr(
        "Loads the lab's images again into the stores of host1 (root's and the given user's), and starts the "
        "registry (after a `podman system prune -a`, for example).",
        fr="Recharge les images du TP dans les stockages de host1 (celui de root et celui de l'utilisateur donné), et démarre le registre (après un `podman system prune -a`, par exemple)."))
    def restore_images(self):
        self.inside.cmd("host1", f"{LOAD_CMD} >/dev/null", timeout=180)
        self.inside.cmd("host1", as_user(self.data.dev, f"{LOAD_CMD} nginx >/dev/null"), timeout=180)
        self.start_registry()

    @sre_state(user_allowed=True, description=tr(
        "Start host1 again as at the beginning: everything you did on host1 is lost.",
        fr="Rend host1 telle qu'elle était au début : tout ce que vous avez fait sur host1 est perdu."))
    def restart_host1(self):
        self.set_host1(fresh=True)

    @sre_state(user_allowed=True, description=tr(
        "Start host2 again as at the beginning: everything you did on host2 is lost.",
        fr="Rend host2 telle qu'elle était au début : tout ce que vous avez fait sur host2 est perdu."))
    def restart_host2(self):
        self.set_host2(fresh=True)

    # one helper per part, used by its solve_ state and by final

    def _run(self, machine, commands, timeout=180, step=1):
        for command in commands:
            self.inside.cmd(machine, command, allow_error=True, timeout=timeout, step=step)

    def _solve_part1(self):
        self.inside.file("host1", f"{QUADLET_DIR}/{self.data.web_unit}.container", web_container(self.data))
        self._run("host1", sol_part1(self.data))

    def _solve_part2(self):
        for name, content in stack_files(self.data).items():
            self.inside.file("host1", f"{QUADLET_DIR}/{name}", content)
        self._run("host1", sol_part2(self.data))

    def _solve_part3(self):
        d = self.data
        self._run("host1", sol_part3_root(d))
        self.user_file(f"{USER_QUADLET}/{d.dev_unit}.container", dev_container(d))
        self._run("host1", [as_user(d.dev, c) for c in sol_part3_dev(d)])

    def _solve_part4(self):
        self.inside.file("host1", f"{QUADLET_DIR}/{self.data.health_unit}.container", health_container(self.data))
        self._run("host1", sol_part4(self.data))

    def _solve_part5(self):
        self.inside.file("host1", f"{QUADLET_DIR}/{self.data.auto_unit}.container", auto_container(self.data))
        self._run("host1", sol_part5(self.data))

    def _solve_part6(self):
        d = self.data
        self.inside.file("host1", f"{QUADLET_DIR}/{d.kube}.yaml", kube_yaml(d))
        self.inside.file("host1", f"{QUADLET_DIR}/{d.kube}.kube", kube_unit(d))
        self._run("host1", sol_part6(d))

    def _solve_part7(self):
        self._run("host1", sol_part7_host1(self.data))
        # host2 after host1 (one step later): the machines of a step run at the same time, and in final host1's
        # socket was started after host2's podman --connection run had failed
        self._run("host2", sol_part7_host2(self.data), step=2)

    def _solve_bonus(self):
        self.inside.file("host1", f"{QUADLET_DIR}/{self.data.secret_unit}.container", secret_container(self.data))
        self._run("host1", sol_bonus(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the Quadlet container)",
                                                  fr="Partie 1 : solution (le conteneur Quadlet)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (network, volume, cache and web)",
                                                  fr="Partie 2 : solution (réseau, volume, cache et web)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the user's linger and unit)",
                                                  fr="Partie 3 : solution (le linger et l'unité de l'utilisateur)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the unit with its health check)",
                                                  fr="Partie 4 : solution (l'unité avec son healthcheck)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the unit, version 2, the update, the timer)",
                                                  fr="Partie 5 : solution (l'unité, la version 2, la mise à jour, le timer)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the YAML and its .kube unit)",
                                                  fr="Partie 6 : solution (le YAML et son unité .kube)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the socket, Compose, the remote container)",
                                                  fr="Partie 7 : solution (le socket, Compose, le conteneur distant)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the secret and its unit)",
                                                  fr="Bonus : solution (le secret et son unité)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus.", fr="Toutes les parties et le bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return str(value or '').strip()


def _first(containers):
    return containers[0] if containers else None


def _remote_created(c) -> bool:
    """Whether a container was created through the API from another host (``podman --connection`` /
    ``--remote``: its creation command says so)."""
    command = create_command(c)
    return any(x in ('--remote', '-r', '--connection', '-c') or x.startswith(('--connection=', '--remote='))
               for x in command[1:3])


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        dev = d.dev

        def run(machine, command, timeout=60):
            return host_test(self, machine, command, timeout=timeout)

        root_units = [f"{d.web_unit}.service", f"{d.stack}-cache.service", f"{d.stack}-web.service",
                      f"{d.health_unit}.service", f"{d.auto_unit}.service", f"{d.kube}.service",
                      f"{d.secret_unit}.service", "podman.socket", "podman-auto-update.timer"]

        # -- every test first (no short circuit: the commands are the same on every pass) --
        host = parse_snapshot(run("host1", snapshot_cmd(), timeout=90))
        snap_dev = parse_snapshot(run("host1", snapshot_cmd(dev), timeout=90))
        units = parse_units(run("host1", units_cmd(root_units)))
        units_dev = parse_units(run("host1", units_cmd([f"{d.dev_unit}.service"], user=dev)))
        files = parse_files(run("host1", files_cmd([f"{LINGER_DIR}/*"])))
        secret_unit = f"{d.secret_unit}.service"
        container_of_secret = f"$(podman ps -q --filter label=PODMAN_SYSTEMD_UNIT={secret_unit} | head -1)"
        probe = parse_blocks(run("host1", blocks_cmd({
            "secrets": "podman secret ls --noheading --format '{{.Name}}'",
            "noauth": f"timeout 5 podman exec {container_of_secret} redis-cli PING",
            "auth": f"timeout 5 podman exec {container_of_secret} redis-cli --no-auth-warning -a '{d.secret}' PING",
        })))
        registry = parse_registry(run("registry", registry_cmd(d.registry_port, refs=[f"{d.app_repo}:{d.channel}"])))
        host2_files = parse_files(run("host2", files_cmd([CONNECTIONS])))

        def page(port):
            return parse_reply(*self.test("client", request_cmd(f"http://host1:{port}/", max_time=5),
                                          timeout=20, allow_error=True))

        web_page, stack_page, dev_page, health_page, auto_page, kube_page, project_page = (
            page(p) for p in (d.web_port, d.stack_port, d.dev_port, d.health_port, d.auto_port, d.kube_port,
                              d.project_port))

        def unit_container(unit, snap=host):
            return _first(snap.by_label("PODMAN_SYSTEMD_UNIT", unit))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Podman 3: this session"),
            hash="4efa82f507de1053",
            description=tr("""
Four machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `host1` | {host1} | your Podman host: every part is done there, as root unless the text says otherwise |
| `host2` | {host2} | a second Podman host (part 7) |
| `registry` | {registry_ip} | the lab registry `{registry}` (plain HTTP, already declared on host1); given |
| `client` | {client} | a client of the network, to test what host1 publishes |

The values of your session (the unit names are the names of the Quadlet files, without their suffix):

| part | what | value |
|---|---|---|
| 1 | unit / port / page | `{web_unit}` / {web_port} / `{web_token}` |
| 2 | application / its subnet / port | `{stack}` / `{subnet}` / {stack_port} |
| 3 | user / unit / port / page | `{dev}` / `{dev_unit}` / {dev_port} / `{dev_token}` |
| 4 | unit / port / interval / retries | `{health_unit}` / {health_port} / {interval} s / {retries} |
| 5 | unit / port / image / new version | `{auto_unit}` / {auto_port} / `{image}` / `{version2}` |
| 6 | pod / port / colour | `{kube}` / {kube_port} / `{color}` |
| 7 | Compose project / port / connection / container | `{project}` / {project_port} / `{connection}` / `{remote}` |
| bonus | unit / secret / password | `{secret_unit}` / `{secret_name}` / `{secret}` |

**Given on host1**: the Docker Hub images of the lab in root's store (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), the application `{app_dir}/` (`app.py`, a
small web service on port {app_port} answering `GET /health`, and the `Containerfile` of its version
{version1}), the Compose project `/root/{project}/compose.yaml`, the user `{dev}` (its subordinate ids, the
image nginx in its store, no linger). root of host2 has a key root of host1 accepts.

**How to work.** The parts are independent: do them in any order; a part done gives all its points. The
machines have no Internet access. If you remove the images, the state *restore_images* loads them again.

`host1` and `host2` have a **kernel of their own**: you may `reboot` them, to see what comes back by itself (about ten
seconds; the terminal comes back alone, and the containers that nothing starts at boot stay stopped). The states
*restart_host1* and *restart_host2* give them back as they were at the beginning: what you did there is lost.

**What the evaluation does.** It reads root's and {dev}'s containers and units on host1 (`podman inspect`,
`systemctl show`), the registry, the connections of host2, asks the published services from `client`, and
pings the Redis of the bonus with and without its password.
""").format(net=d.nets.lan, host1=d.ip("host1"), host2=d.ip("host2"), registry_ip=d.ip("registry"),
            client=d.ip("client"), registry=d.registry, web_unit=d.web_unit, web_port=d.web_port,
            web_token=d.web_token, stack=d.stack, subnet=d.nets.stack, stack_port=d.stack_port, dev=dev,
            dev_unit=d.dev_unit, dev_port=d.dev_port, dev_token=d.dev_token, health_unit=d.health_unit,
            health_port=d.health_port, interval=d.health_interval, retries=d.health_retries,
            auto_unit=d.auto_unit, auto_port=d.auto_port, image=d.app_image, version2=d.version2, kube=d.kube,
            kube_port=d.kube_port, color=d.color, project=d.project, project_port=d.project_port,
            connection=d.connection, remote=d.remote, secret_unit=d.secret_unit, secret_name=d.secret_name,
            secret=d.secret, app_dir=APP_DIR, app_port=APP_PORT, version1=d.version1)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(100 + 6); `solve_part1` to `solve_part7` and `solve_bonus` apply one part each. The registry holds version
{version1} of the application under `{image}`. host1, host2 and registry are User Mode Linux guests (`lib/uml.py`): no
privileged machine.
""").format(version1=d.version1, image=d.app_image)),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A Quadlet container"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A Quadlet container"),
            hash="138b8cbc8623d33a",
            description=tr("""
Section @@ref:quadlet@@. On `host1`, write the Quadlet file of the unit `{unit}` so that systemd runs
`docker.io/library/nginx:alpine`:

- publishing port **{port}** of host1 (nginx listens on 80);
- serving the directory `/srv/{unit}` (read-only), whose `index.html` holds the word `{token}`;
- started again whenever it stops, and started at boot.

Start it; check from `client`, then stop the container with `podman stop` and watch systemd start it again.
""").format(unit=d.web_unit, port=d.web_port, token=d.web_token)
            + hint(tr("""
**Hint 1.** Section @@ref:quadlet@@ has a complete file, the directory where root's files go and the commands that
follow; `man podman-systemd.unit` lists every key.
"""))
            + hint(tr("""
**Hint 2.**

- `Unit {unit}.service not found`: `systemctl daemon-reload` was not run after the change, or the generator
  refused the file. Run it by hand with `--dryrun`, as in the course: it names the key it does not know.
- `systemctl enable` is refused (`transient or generated`): the start at boot is asked in the file.
- The container is called `systemd-{unit}`, unless you choose its name: that is the name to give to
  `podman stop`.
- If the unit fails, the message of Podman is in `journalctl -u {unit}`.
""").format(unit=d.web_unit), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then:

```
{code}
```
""").format(dir=QUADLET_DIR, unit=d.web_unit, file=web_container(d), code="\n".join(sol_part1(d))), level=3)
            + instructor(tr("""
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
""").format(dir=QUADLET_DIR, unit=d.web_unit, file=web_container(d).rstrip(), code=_code(sol_part1(d)))),
        )
        unit1 = units.get(f"{d.web_unit}.service") or {}
        web = unit_container(f"{d.web_unit}.service")
        gen1 = unit_generated(unit1, QUADLET_DIR)
        self.add_grade_element(title=no_tr("web_unit"), max_grade=3, grade_part=part1, grade=3 * int(gen1),
                               description=tr("the unit is active, generated by Quadlet"))
        self.add_grade_element(title=no_tr("web_container"), max_grade=2, grade_part=part1,
                               grade=2 * int(running(web) and d.web_port in published(web, 80)),
                               description=tr("its container publishes the port asked"))
        self.add_grade_element(title=no_tr("web_page"), max_grade=4, grade_part=part1,
                               grade=4 * int(gen1 and web_page.code == 200 and web_page.body.strip() == d.web_token),
                               description=tr("client gets the page"))
        self.add_grade_element(title=no_tr("web_restart"), max_grade=2, grade_part=part1,
                               grade=2 * int(gen1 and unit1.get("Restart") == "always"),
                               description=tr("restarted by systemd"))
        self.add_grade_element(title=no_tr("web_install"), max_grade=3, grade_part=part1,
                               grade=3 * int(gen1 and "multi-user.target" in unit1.get("WantedBy", "").split()),
                               description=tr("started at boot"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — An application of several units"))
        self.question_dummy(
            section=self.section(0),
            title=tr("An application of several units"),
            hash="cbf60d5304a330ec",
            description=tr("""
Section @@ref:stack@@. On `host1`, write the Quadlet files of the application `{stack}`:

1. `{stack}.network`, of subnet `{subnet}`, and `{stack}-data.volume`;
2. `{stack}-cache.container`: `docker.io/library/redis:alpine` on that network, its `/data` on that volume;
3. `{stack}-web.container`: `docker.io/library/python:alpine` running `python3 /app/app.py` with `{app_dir}`
   mounted on `/app` (read-only), on the same network, finding redis by its name (`REDIS_HOST`), published on
   port **{port}** of host1 (the application listens on {app_port}); it **requires** the cache and starts after
   it.

`systemctl start {stack}-web` must start the whole application. From `client`, the JSON of the page says
`"store": "redis"`.
""").format(stack=d.stack, subnet=d.nets.stack, app_dir=APP_DIR, port=d.stack_port, app_port=APP_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:stack@@ shows the same kind of application, file by file. The keys of a `.container`
file are in section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- `Network=` and `Volume=` name the Quadlet **files**, suffix included. `network not found` in
  `journalctl -u {s}-web`: the suffix is missing.
- `{{"error": "cannot resolve {s}-cache"}}`: the container of the cache has another name. Choose it with
  `ContainerName=`.
- `Requires=` and `After=` go together, in `[Unit]`, with the name of the unit of the cache.
- A network already made keeps its subnet when you correct `Subnet=`: stop `{s}-web`, `{s}-cache` and
  `{s}-network`, then `podman network rm systemd-{s}`, and start again.
""").format(s=d.stack), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, four files in `{dir}/`. `{s}.network`:

```ini
{net}```

`{s}-data.volume`:

```ini
{vol}```

`{s}-cache.container`:

```ini
{cache}```

`{s}-web.container`:

```ini
{web}```

then:

```
{code}
```
""").format(dir=QUADLET_DIR, s=d.stack, net=stack_files(d)[f"{d.stack}.network"],
                  vol=stack_files(d)[f"{d.stack}-data.volume"],
                  cache=stack_files(d)[f"{d.stack}-cache.container"],
                  web=stack_files(d)[f"{d.stack}-web.container"], code="\n".join(sol_part2(d))), level=3)
            + instructor(tr("""
**Solution.** In `{dir}/`:
{files}
{code}
""").format(dir=QUADLET_DIR, files="".join(f"\n`{n}`:\n\n```ini\n{c.rstrip()}\n```\n" for n, c in stack_files(d).items()),
            code=_code(sol_part2(d)))),
        )
        s = d.stack
        net = host.network(f"systemd-{s}")
        cache = unit_container(f"{s}-cache.service")
        web2 = unit_container(f"{s}-web.service")
        cache_unit, web_unit = units.get(f"{s}-cache.service") or {}, units.get(f"{s}-web.service") or {}
        both = unit_generated(cache_unit, QUADLET_DIR) and unit_generated(web_unit, QUADLET_DIR)
        data_mount = mount_at(cache, "/data")
        self.add_grade_element(title=no_tr("stack_network"), max_grade=3, grade_part=part2,
                               grade=3 * int(has_subnet(net, d.nets.stack) and f"systemd-{s}" in (web2 or {}).get("Networks", {})),
                               description=tr("the network of the subnet asked, used by web"))
        self.add_grade_element(title=no_tr("stack_volume"), max_grade=2, grade_part=part2,
                               grade=2 * int(bool(data_mount) and data_mount.get("Name") == f"systemd-{s}-data"),
                               description=tr("the volume of the cache"))
        self.add_grade_element(title=no_tr("stack_units"), max_grade=3, grade_part=part2, grade=3 * int(both),
                               description=tr("cache and web are active units of Quadlet"))
        self.add_grade_element(title=no_tr("stack_requires"), max_grade=2, grade_part=part2,
                               grade=2 * int(both and f"{s}-cache.service" in web_unit.get("Requires", "").split()
                                             and f"{s}-cache.service" in web_unit.get("After", "").split()),
                               description=tr("web requires the cache and starts after it"))
        self.add_grade_element(title=no_tr("stack_page"), max_grade=6, grade_part=part2,
                               grade=6 * int(both and stack_page.code == 200
                                             and app_document(stack_page.body).get("store") == "redis"),
                               description=tr("client reaches web, which uses the cache"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — A user's service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A user's service"),
            hash="3334a31b970e60ee",
            description=tr("""
Section @@ref:user@@. The user `{dev}` runs a small site as a service of its own, rootless:

1. As `{dev}` (`su - {dev}`), write the Quadlet file of its unit `{unit}`: `docker.io/library/nginx:alpine`
   serving `~/site` (read-only; its `index.html` holds the word `{token}`), published on port **{port}** of
   host1, started with {dev}'s manager.
2. Start it with `systemctl --user`.
3. The service must keep running when `{dev}` is not logged in, and start at boot: do what root must do for
   that.
""").format(dev=dev, unit=d.dev_unit, token=d.dev_token, port=d.dev_port)
            + hint(tr("""
**Hint 1.** Where a user's files go, how to drive the units and what changes in `[Install]` are in section
@@ref:user@@; the keys of the file are those of section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- Everything but the last step is done as `{dev}`, with `systemctl --user`: for root's `systemctl`, the unit
  does not exist (`not found`).
- `~` is not replaced in a Quadlet file (`names must match …` in `journalctl --user -u {unit}`): `%h` is the
  home of the user.
- `systemctl --user show {unit} -p WantedBy` must say `default.target`: the targets of the system, such as
  `multi-user.target`, are not those of a user.
- The page answers while `{dev}` is logged in, and no longer a few seconds after: root's step is missing.
""").format(dev=dev, unit=d.dev_unit), level=2)
            + hint(tr("""
**Hint 3.** As root on `host1`:

```
{root}
```

then `su - {dev}`, `mkdir -p ~/{user_dir}`, and in `~/{user_dir}/{unit}.container`:

```ini
{file}```

then, still as `{dev}`:

```
{code}
```
""").format(root="\n".join(sol_part3_root(d)), dev=dev, user_dir=USER_QUADLET, unit=d.dev_unit,
                  file=dev_container(d), code="\n".join(sol_part3_dev(d))), level=3)
            + instructor(tr("""
**Solution.** As root: {root}
As {dev}, `~/{user_dir}/{unit}.container`:

```ini
{file}
```
{code}
""").format(root=_code(sol_part3_root(d)), dev=dev, user_dir=USER_QUADLET, unit=d.dev_unit,
            file=dev_container(d).rstrip(), code=_code(sol_part3_dev(d)))),
        )
        unit3 = units_dev.get(f"{d.dev_unit}.service") or {}
        gen3 = unit_generated(unit3, f"/home/{dev}/{USER_QUADLET}")
        blog = unit_container(f"{d.dev_unit}.service", snap_dev)
        self.add_grade_element(title=no_tr("dev_linger"), max_grade=2, grade_part=part3,
                               grade=2 * int(f"{LINGER_DIR}/{dev}" in files), description=tr("the user's linger"))
        self.add_grade_element(title=no_tr("dev_unit"), max_grade=4, grade_part=part3, grade=4 * int(gen3),
                               description=tr("the user's unit, active, generated from its Quadlet file"))
        self.add_grade_element(title=no_tr("dev_install"), max_grade=2, grade_part=part3,
                               grade=2 * int(gen3 and "default.target" in unit3.get("WantedBy", "").split()),
                               description=tr("started with the user's manager"))
        self.add_grade_element(title=no_tr("dev_container"), max_grade=2, grade_part=part3,
                               grade=2 * int(running(blog) and d.dev_port in published(blog, 80)),
                               description=tr("a rootless container of dev"))
        self.add_grade_element(title=no_tr("dev_page"), max_grade=4, grade_part=part3,
                               grade=4 * int(gen3 and dev_page.code == 200 and dev_page.body.strip() == d.dev_token),
                               description=tr("client gets the user's page"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Health checks"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Health checks"),
            hash="4aa194858b21926c",
            description=tr("""
Section @@ref:health@@. On `host1`, the unit `{unit}` runs `docker.io/library/python:alpine` with
`python3 /app/app.py` (`{app_dir}` mounted on `/app`, read-only), published on port **{port}**. Give it a health
check that fetches `http://127.0.0.1:{app_port}/health` (`wget -q -O /dev/null <url>` exists in the image),
every **{interval} s**, unhealthy after **{retries}** failures in a row; an unhealthy container is killed and
systemd starts it again; the unit is active only once the container is healthy.
""").format(unit=d.health_unit, app_dir=APP_DIR, port=d.health_port, app_port=APP_PORT,
            interval=d.health_interval, retries=d.health_retries)
            + hint(tr("""
**Hint 1.** Every key you need is in the example of section @@ref:health@@, with what `HealthOnFailure` and `Notify` do.
The rest of the file is as in section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl start` now waits for the first successful check, about {interval} s: do not interrupt it.
- If it does not come back, the check fails. In another terminal,
  `podman inspect -f '{{{{json .State.Health.Log}}}}' systemd-{unit}` shows each try and its output
  (`curl: not found`, for example).
- Podman only kills the container: it is `Restart=`, in `[Service]`, that makes systemd start it again.
- After each change of the file, `systemctl daemon-reload`, then `systemctl restart {unit}`; `podman ps` must
  end up showing `(healthy)`.
""").format(unit=d.health_unit, interval=d.health_interval), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then:

```
{code}
```
""").format(dir=QUADLET_DIR, unit=d.health_unit, file=health_container(d),
                  code="\n".join(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
`podman inspect -f '{{{{.State.Health.Status}}}}' systemd-{unit}`: `healthy`.
""").format(dir=QUADLET_DIR, unit=d.health_unit, file=health_container(d).rstrip(), code=_code(sol_part4(d)))),
        )
        unit4 = units.get(f"{d.health_unit}.service") or {}
        api = unit_container(f"{d.health_unit}.service")
        gen4 = unit_generated(unit4, QUADLET_DIR) and running(api)
        check = (api or {}).get("Config", {}).get("Healthcheck") or {}
        self.add_grade_element(title=no_tr("health_unit"), max_grade=2, grade_part=part4,
                               grade=2 * int(gen4 and d.health_port in published(api, APP_PORT)
                                             and health_page.code == 200),
                               description=tr("the unit runs and answers"))
        self.add_grade_element(title=no_tr("health_check"), max_grade=3, grade_part=part4,
                               grade=3 * int(gen4 and any("/health" in x for x in healthcheck(api))
                                             and health(api) == "healthy"),
                               description=tr("a health check of /health, healthy"))
        self.add_grade_element(title=no_tr("health_timing"), max_grade=2, grade_part=part4,
                               grade=2 * int(gen4 and check.get("Interval") == d.health_interval * 10 ** 9
                                             and check.get("Retries") == d.health_retries),
                               description=tr("its interval and retries"))
        self.add_grade_element(title=no_tr("health_on_failure"), max_grade=2, grade_part=part4,
                               grade=2 * int(gen4 and on_failure(api) == "kill"),
                               description=tr("an unhealthy container killed"))
        self.add_grade_element(title=no_tr("health_notify"), max_grade=2, grade_part=part4,
                               grade=2 * int(gen4 and "--sdnotify=healthy" in create_command(api)),
                               description=tr("the unit active once healthy"))
        self.add_grade_element(title=no_tr("health_restart"), max_grade=1, grade_part=part4,
                               grade=int(gen4 and unit4.get("Restart") in ("on-failure", "always")),
                               description=tr("started again by systemd"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Automatic updates"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Automatic updates"),
            hash="40c0471bb8038005",
            description=tr("""
Section @@ref:autoupdate@@. The registry holds version {version1} of the application as `{image}` (the channel
`{channel}`). On `host1`:

1. Run it as the unit `{unit}`, published on port **{port}** (the application listens on {app_port}), updated
   automatically from the registry.
2. Build version **{version2}**: the `Containerfile` of `{app_dir}` with `APP_VERSION={version2}`, under the same
   name, and push it.
3. Deploy it with Podman's update command (no `systemctl restart`, no `podman run` by hand); check from
   `client` that the page says `"version": "{version2}"`.
4. Make the updates run every day.
""").format(version1=d.version1, image=d.app_image, channel=d.channel, unit=d.auto_unit, port=d.auto_port,
            app_port=APP_PORT, version2=d.version2, app_dir=APP_DIR)
            + hint(tr("""
**Hint 1.** The key of the Quadlet file, the update command and the timer are in section @@ref:autoupdate@@; the file
itself is as in section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- Start the unit on version {version1} **before** you build: the new image takes the same name in the local
  store, and a unit started afterwards runs it at once, before any update.
- `podman auto-update --dry-run` tells where you are: no line, the container does not ask for updates (is
  the unit restarted since you changed the file?); `false`, nothing new in the registry; `pending`, the
  registry has another image than the one that runs.
- Building is not enough: only what is **pushed** counts. The version is the `ENV` line of
  `{app_dir}/Containerfile`; the name and the tag stay the same.
- Every day is the job of `podman-auto-update.timer`, not of the `.service` of the same name.
""").format(version1=d.version1, app_dir=APP_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then, in this order:

```
{code}
```
""").format(dir=QUADLET_DIR, unit=d.auto_unit, file=auto_container(d), code="\n".join(sol_part5(d))), level=3)
            + instructor(tr("""
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
`podman auto-update` prints the unit with `UPDATED` `true`.
""").format(dir=QUADLET_DIR, unit=d.auto_unit, file=auto_container(d).rstrip(), code=_code(sol_part5(d)))),
        )
        shop = unit_container(f"{d.auto_unit}.service")
        pushed = registry.image(f"{d.app_repo}:{d.channel}") or {}
        pushed_env = [str(x) for x in (pushed.get("config") or {}).get("Env") or []]
        auto_on = running(shop) and labels_of(shop).get("io.containers.autoupdate") == "registry"
        timer = units.get("podman-auto-update.timer") or {}
        self.add_grade_element(title=no_tr("auto_label"), max_grade=3, grade_part=part5,
                               grade=3 * int(auto_on and unit_generated(units.get(f"{d.auto_unit}.service"), QUADLET_DIR)),
                               description=tr("the unit runs the image, updated from the registry"))
        self.add_grade_element(title=no_tr("version2_pushed"), max_grade=3, grade_part=part5,
                               grade=3 * int(f"APP_VERSION={d.version2}" in pushed_env),
                               description=tr("version 2 pushed under the channel"))
        self.add_grade_element(title=no_tr("auto_updated"), max_grade=4, grade_part=part5,
                               grade=4 * int(auto_on and f"APP_VERSION={d.version2}" in pushed_env
                                             and same_image(_norm((shop or {}).get("Image")), pushed.get("config_digest"))),
                               description=tr("the container runs the image of the registry"))
        self.add_grade_element(title=no_tr("auto_page"), max_grade=4, grade_part=part5,
                               grade=4 * int(auto_on and d.auto_port in published(shop, APP_PORT)
                                             and app_document(auto_page.body).get("version") == d.version2),
                               description=tr("client gets version 2"))
        self.add_grade_element(title=no_tr("auto_timer"), max_grade=2, grade_part=part5,
                               grade=2 * int(auto_on and timer.get("UnitFileState") == "enabled"),
                               description=tr("the updates every day"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Kubernetes YAML as a service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Kubernetes YAML as a service"),
            hash="870a6112287129a3",
            description=tr("""
Section @@ref:kube@@. On `host1`, write `{dir}/{kube}.yaml`: a ConfigMap whose key `APP_COLOR` is `{color}`, and a
Pod named `{kube}` with one container `app` of the image `{image}`, which takes its environment from the
ConfigMap and publishes its port {app_port} on port **{port}** of host1. Run it as the service `{kube}` of a
`.kube` Quadlet file, started at boot. From `client`, the page says `"color": "{color}"`.
""").format(dir=QUADLET_DIR, kube=d.kube, color=d.color, image=d.app_image, app_port=APP_PORT, port=d.kube_port)
            + hint(tr("""
**Hint 1.** Section @@ref:kube@@ has a ConfigMap and a Pod that uses it, with a published port, and says what a `.kube`
file holds. Its `[Install]` is the one of section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- The errors of the YAML are in `journalctl -u {kube}`. `multi doc yaml could not be split`: the line `---`
  between the two documents is missing.
- `configmap … not found`: the name under `configMapRef` is not the `metadata.name` of the ConfigMap.
- The unit is active but `client` gets no answer: `containerPort` alone publishes nothing, `hostPort` does.
- After a change, `systemctl daemon-reload` and `systemctl restart {kube}`.
""").format(kube=d.kube), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dir}/{kube}.yaml`:

```yaml
{yaml}```

in `{dir}/{kube}.kube`:

```ini
{unit}```

then:

```
{code}
```
""").format(dir=QUADLET_DIR, kube=d.kube, yaml=kube_yaml(d), unit=kube_unit(d),
                  code="\n".join(sol_part6(d))), level=3)
            + instructor(tr("""
**Solution.** `{dir}/{kube}.yaml`:

```yaml
{yaml}
```
`{dir}/{kube}.kube`:

```ini
{unit}
```
{code}
""").format(dir=QUADLET_DIR, kube=d.kube, yaml=kube_yaml(d).rstrip(), unit=kube_unit(d).rstrip(),
            code=_code(sol_part6(d)))),
        )
        unit6 = units.get(f"{d.kube}.service") or {}
        gen6 = unit_generated(unit6, QUADLET_DIR)
        pod6 = host.pod(d.kube)
        self.add_grade_element(title=no_tr("kube_unit"), max_grade=4, grade_part=part6, grade=4 * int(gen6),
                               description=tr("the .kube unit is active"))
        self.add_grade_element(title=no_tr("kube_pod"), max_grade=2, grade_part=part6,
                               grade=2 * int(gen6 and pod6 is not None and pod6.get("State") == "Running"),
                               description=tr("the pod runs"))
        self.add_grade_element(title=no_tr("kube_page"), max_grade=6, grade_part=part6,
                               grade=6 * int(gen6 and app_document(kube_page.body).get("color") == d.color),
                               description=tr("client gets the colour of the ConfigMap"))
        self.add_grade_element(title=no_tr("kube_install"), max_grade=2, grade_part=part6,
                               grade=2 * int(gen6 and "multi-user.target" in unit6.get("WantedBy", "").split()),
                               description=tr("started at boot"))

        # -- part 7 ---------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — The Docker-compatible API"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The Docker-compatible API"),
            hash="ef026871b5845ef2",
            description=tr("""
Section @@ref:api@@.

1. On `host1`, start Podman's API socket of root, also at boot.
2. Start the Compose project `/root/{project}/compose.yaml` as the project `{project}` with Docker's `docker
   compose`, through that socket; from `client`, port {port} answers.
3. On `host2`, add a connection named `{connection}` to root's Podman of host1 (root's key `{key}`), then
   create through it, on host1, a container `{remote}` from `docker.io/library/alpine:latest` running `sleep
   infinity`.
""").format(project=d.project, port=d.project_port, connection=d.connection, key=SSH_KEY, remote=d.remote)
            + hint(tr("""
**Hint 1.** Section @@ref:api@@: the socket and its unit, the variable that sends Docker's tools to it, then, under
*Remote Podman*, the connection from another host.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl enable` alone starts nothing before the next boot: add `--now`.
- `Cannot connect to the Docker daemon at unix:///var/run/docker.sock`: that is Docker's own socket, and no
  Docker daemon runs here. Give `DOCKER_HOST` on the same line as `docker compose`.
- `docker compose` reads the `compose.yaml` of the current directory: `cd /root/{project}` first.
- On `host2`, `unable to connect to Podman socket`: the socket of `host1` is not started. The container must
  be created **from** `host2`, through the connection; `podman ps` on `host1` shows it.
""").format(project=d.project), level=2)
            + hint(tr("""
**Hint 3.** On `host1`:

```
{host1}
```

then on `host2`:

```
{host2}
```
""").format(host1="\n".join(sol_part7_host1(d)), host2="\n".join(sol_part7_host2(d))), level=3)
            + instructor(tr("""
**Solution.** On host1:
{host1}
On host2:
{host2}
""").format(host1=_code(sol_part7_host1(d)), host2=_code(sol_part7_host2(d)))),
        )
        sock = units.get("podman.socket") or {}
        compose = host.by_label("com.docker.compose.project", d.project)
        remote = host.container(d.remote)
        connections = host2_files.get(CONNECTIONS, '')
        self.add_grade_element(title=no_tr("api_socket"), max_grade=3, grade_part=part7,
                               grade=3 * int(sock.get("ActiveState") == "active" and sock.get("UnitFileState") == "enabled"),
                               description=tr("the socket active and enabled"))
        self.add_grade_element(title=no_tr("compose_project"), max_grade=4, grade_part=part7,
                               grade=4 * int(any(running(c) for c in compose)),
                               description=tr("the Compose project runs on Podman"))
        self.add_grade_element(title=no_tr("compose_page"), max_grade=2, grade_part=part7,
                               grade=2 * int(bool(compose) and project_page.code == 200),
                               description=tr("client reaches it"))
        self.add_grade_element(title=no_tr("connection"), max_grade=2, grade_part=part7,
                               grade=2 * int(f'"{d.connection}"' in connections and "@host1" in connections),
                               description=tr("the connection of host2 to host1"))
        self.add_grade_element(title=no_tr("remote_container"), max_grade=3, grade_part=part7,
                               grade=3 * int(running(remote) and _remote_created(remote)),
                               description=tr("the container created on host1 from host2"))

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — A secret"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a secret"),
            hash="4ce2566c7aad480a",
            description=tr("""
Section @@ref:secrets@@. On `host1`, store the password `{secret}` as the secret `{name}`, then run the unit
`{unit}`: `docker.io/library/redis:alpine` started as `redis-server --requirepass <the password>`, the password
given as the variable `REDIS_PASSWORD` from the secret. Redis refuses a client without the password, and the
password appears nowhere in `podman inspect`.
""").format(secret=d.secret, name=d.secret_name, unit=d.secret_unit)
            + hint(tr("""
**Hint 1.** How to store a secret and hand it over as a variable is in section @@ref:secrets@@; the command of the
container is the key `Exec` of section @@ref:quadlet@@.
"""))
            + hint(tr("""
**Hint 2.**

- `no secret with name or id` in `journalctl -u {unit}`: create the secret before you start the unit.
- With the variable right after `--requirepass`, it is systemd that replaces it, by nothing: Redis stops,
  or runs without a password. Only a shell **in the container** knows the variable: `sh -c '…'`.
- `echo` adds a line end to the secret, and the password is then refused (`WRONGPASS`): use `printf %s`. To
  change a secret, `podman secret rm`, then create it again.
- `podman exec systemd-{unit} redis-cli PING` must answer `NOAUTH`; with `-a` and the password, `PONG`.
""").format(unit=d.secret_unit), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then:

```
{code}
```
""").format(dir=QUADLET_DIR, unit=d.secret_unit, file=secret_container(d),
                  code="\n".join(sol_bonus(d))), level=3)
            + instructor(tr("""
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
""").format(dir=QUADLET_DIR, unit=d.secret_unit, file=secret_container(d).rstrip(), code=_code(sol_bonus(d)))),
        )
        vault = unit_container(secret_unit)
        protected = "NOAUTH" in probe.get("noauth", "") and probe.get("auth", "").strip() == "PONG"
        self.add_grade_element(title=no_tr("secret_stored"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(d.secret_name in probe.get("secrets", "").split()),
                               description=tr("the secret"))
        self.add_grade_element(title=no_tr("redis_protected"), max_grade=3, grade_part=bonus, bonus=True,
                               grade=3 * int(running(vault) and protected),
                               description=tr("redis wants the password"))
        self.add_grade_element(title=no_tr("secret_hidden"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(running(vault) and protected and not secret_leaks(vault, d.secret)),
                               description=tr("the password nowhere in the container's configuration"))


_TRANSLATIONS = {'fr': {
    "Podman and systemd: Quadlet, automatic updates and the API": "Podman et systemd : Quadlet, mises à jour automatiques et l'API",
    "**Contents**\n": """**Sommaire**
""",
    "Containers as services: Quadlet": "Des conteneurs comme services : Quadlet",
    """
Podman has no daemon to start containers at boot, restart them, order them: **systemd** does it. Quadlet
describes a container in a small file; at each `systemctl daemon-reload` (and at boot) its **generator**
turns the file into a unit of systemd whose `ExecStart` is the right `podman run`:

| file | directory (root) | gives |
|---|---|---|
| `web.container` | `/etc/containers/systemd/` | `web.service` running the container `systemd-web` |
| `net.network`, `data.volume` | same | `net-network.service`, `data-volume.service`, which create the network `systemd-net` and the volume `systemd-data` |
| `app.kube` | same | `app.service` playing Kubernetes YAML (@@ref:kube@@) |
| `app.pod`, `x.image`, `x.build` | same | a pod, an image pulled, an image built |

A user's files go to `~/.config/containers/systemd/` (@@ref:user@@).

```ini
# /etc/containers/systemd/web.container
[Unit]
Description=The web site

[Container]
Image=docker.io/library/nginx:alpine
ContainerName=web
PublishPort=8080:80
Volume=/srv/web:/usr/share/nginx/html:ro
Environment=TZ=UTC

[Service]
Restart=always

[Install]
WantedBy=multi-user.target
```

```
systemctl daemon-reload            # runs the generator
systemctl start web.service        # podman run ... (systemctl status web: the container)
journalctl -u web.service          # its logs
/usr/lib/systemd/system-generators/podman-system-generator --dryrun    # what Quadlet generates
```

- `[Container]` keys: `Image`, `ContainerName` (default `systemd-<name>`), `PublishPort`, `Volume`, `Network`,
  `Environment`, `Exec` (the command), `Secret`, `HealthCmd`..., `PodmanArgs` (any other option).
- `[Unit]` and `[Service]` are those of systemd: `Requires=` / `After=` order the units, `Restart=` restarts.
- A generated unit cannot be `systemctl enable`d: its **`[Install]` section** is applied by the generator
  (`WantedBy=multi-user.target`: started at boot); `systemctl is-enabled` says `generated`.
- The units are `Type=notify`: `systemctl start` returns once the container runs.
- `systemctl stop web` stops **and removes** the container; the unit recreates it at each start: the file
  is the truth, not the container.
""": """
Podman n'a pas de démon pour démarrer les conteneurs avec la machine, les redémarrer, les ordonner : c'est
**systemd** qui le fait. Quadlet décrit un conteneur dans un petit fichier ; à chaque `systemctl daemon-reload` (et
au démarrage), son **générateur** transforme le fichier en une unité systemd dont l'`ExecStart` est le bon
`podman run` :

| fichier | répertoire (root) | donne |
|---|---|---|
| `web.container` | `/etc/containers/systemd/` | `web.service`, qui exécute le conteneur `systemd-web` |
| `net.network`, `data.volume` | idem | `net-network.service`, `data-volume.service`, qui créent le réseau `systemd-net` et le volume `systemd-data` |
| `app.kube` | idem | `app.service`, qui joue du YAML Kubernetes (@@ref:kube@@) |
| `app.pod`, `x.image`, `x.build` | idem | un pod, une image récupérée, une image construite |

Les fichiers d'un utilisateur vont dans `~/.config/containers/systemd/` (@@ref:user@@).

```ini
# /etc/containers/systemd/web.container
[Unit]
Description=The web site

[Container]
Image=docker.io/library/nginx:alpine
ContainerName=web
PublishPort=8080:80
Volume=/srv/web:/usr/share/nginx/html:ro
Environment=TZ=UTC

[Service]
Restart=always

[Install]
WantedBy=multi-user.target
```

```
systemctl daemon-reload            # lance le générateur
systemctl start web.service        # podman run ... (systemctl status web : le conteneur)
journalctl -u web.service          # ses journaux
/usr/lib/systemd/system-generators/podman-system-generator --dryrun    # ce que Quadlet génère
```

- Clés de `[Container]` : `Image`, `ContainerName` (par défaut `systemd-<nom>`), `PublishPort`, `Volume`,
  `Network`, `Environment`, `Exec` (la commande), `Secret`, `HealthCmd`..., `PodmanArgs` (toute autre option).
- `[Unit]` et `[Service]` sont celles de systemd : `Requires=` / `After=` ordonnent les unités, `Restart=`
  redémarre.
- Une unité générée ne peut pas être activée par `systemctl enable` : sa **section `[Install]`** est appliquée par
  le générateur (`WantedBy=multi-user.target` : lancée au démarrage) ; `systemctl is-enabled` répond `generated`.
- Les unités sont de `Type=notify` : `systemctl start` rend la main une fois le conteneur en marche.
- `systemctl stop web` arrête **et supprime** le conteneur ; l'unité le recrée à chaque démarrage : c'est le
  fichier qui fait foi, pas le conteneur.
""",
    "Several units: networks, volumes, dependencies": "Plusieurs unités : réseaux, volumes, dépendances",
    """
An application of several containers is several files that name each other:

```ini
# shop.network                 # gives the network systemd-shop
[Network]
Subnet=10.66.0.0/24

# shop-db.volume               # gives the volume systemd-shop-db
[Volume]

# shop-db.container
[Container]
Image=docker.io/library/redis:alpine
ContainerName=shop-db
Network=shop.network
Volume=shop-db.volume:/data

# shop-app.container
[Unit]
Requires=shop-db.service
After=shop-db.service

[Container]
...
Network=shop.network
Environment=REDIS_HOST=shop-db
```

`Network=shop.network` / `Volume=shop-db.volume:` name the Quadlet files, which also makes the container's
unit require theirs. On the network the containers reach each other by **container name** (aardvark-dns,
lab *Podman 2*): set `ContainerName=` to choose it. `systemctl start shop-app` starts the database first.
""": """
Une application de plusieurs conteneurs, ce sont plusieurs fichiers qui se désignent les uns les autres :

```ini
# shop.network                 # donne le réseau systemd-shop
[Network]
Subnet=10.66.0.0/24

# shop-db.volume               # donne le volume systemd-shop-db
[Volume]

# shop-db.container
[Container]
Image=docker.io/library/redis:alpine
ContainerName=shop-db
Network=shop.network
Volume=shop-db.volume:/data

# shop-app.container
[Unit]
Requires=shop-db.service
After=shop-db.service

[Container]
...
Network=shop.network
Environment=REDIS_HOST=shop-db
```

`Network=shop.network` / `Volume=shop-db.volume:` désignent les fichiers Quadlet, ce qui fait aussi dépendre
l'unité du conteneur des leurs. Sur le réseau, les conteneurs se joignent par leur **nom de conteneur**
(aardvark-dns, TP *Podman 2*) : fixez `ContainerName=` pour le choisir. `systemctl start shop-app` démarre d'abord
la base de données.
""",
    "A user's units": "Les unités d'un utilisateur",
    """
A user writes its own Quadlet files in `~/.config/containers/systemd/` (rootless containers, lab *Podman 2*)
and drives them with `systemctl --user` in a session of the user (`su - carol`, `machinectl shell carol@`):

```
systemctl --user daemon-reload
systemctl --user start blog.service
systemctl --user status blog.service
```

`%h` in a unit is the user's home. `[Install]` of a user's unit is `WantedBy=default.target`. The user's
manager runs only while the user has a session, unless **linger** is enabled (`loginctl enable-linger
carol`, as root): then it starts at boot, and the user's units with it.
""": """
Un utilisateur écrit ses propres fichiers Quadlet dans `~/.config/containers/systemd/` (conteneurs rootless, TP
*Podman 2*) et les pilote avec `systemctl --user` dans une session de l'utilisateur (`su - carol`,
`machinectl shell carol@`) :

```
systemctl --user daemon-reload
systemctl --user start blog.service
systemctl --user status blog.service
```

`%h` dans une unité est le répertoire personnel de l'utilisateur. La section `[Install]` d'une unité d'utilisateur
est `WantedBy=default.target`. Le gestionnaire de l'utilisateur ne tourne que tant que l'utilisateur a une
session, sauf si son **linger** est activé (`loginctl enable-linger carol`, en root) : il démarre alors avec la
machine, et les unités de l'utilisateur avec lui.
""",
    "Health checks": "Healthchecks",
    """
A **health check** is a command run in the container at intervals: exit 0 is healthy, anything else a
failure; after `HealthRetries` failures in a row the container is `unhealthy` (`podman ps`,
`podman inspect -f '{{.State.Health.Status}}'`, `podman healthcheck run <name>` runs it once). Podman runs it
from a timer of systemd. In Quadlet:

```ini
[Container]
HealthCmd=curl -fs http://127.0.0.1:8080/health
HealthInterval=30s
HealthRetries=3
HealthStartPeriod=5s
HealthOnFailure=kill        # none (default), kill, restart, stop
Notify=healthy

[Service]
Restart=on-failure
```

- `HealthOnFailure=kill` kills an unhealthy container; with `Restart=on-failure`, systemd starts it again:
  the service repairs itself.
- `Notify=healthy` (`--sdnotify=healthy`): the unit becomes `active` when the container is **healthy**, not
  as soon as it runs; a unit that needs it (`After=`) waits for a service that really answers.
- An image may carry its own `HEALTHCHECK` (Docker format); `HealthCmd=` replaces it.
""": """
Un **healthcheck** est une commande exécutée dans le conteneur à intervalles réguliers : le code de sortie 0
signifie en bonne santé, tout autre code un échec ; après `HealthRetries` échecs consécutifs, le conteneur est
`unhealthy` (`podman ps`, `podman inspect -f '{{.State.Health.Status}}'`, `podman healthcheck run <nom>` l'exécute
une fois). Podman l'exécute à partir d'un timer de systemd. Dans Quadlet :

```ini
[Container]
HealthCmd=curl -fs http://127.0.0.1:8080/health
HealthInterval=30s
HealthRetries=3
HealthStartPeriod=5s
HealthOnFailure=kill        # none (par défaut), kill, restart, stop
Notify=healthy

[Service]
Restart=on-failure
```

- `HealthOnFailure=kill` tue un conteneur en mauvaise santé ; avec `Restart=on-failure`, systemd le redémarre :
  le service se répare de lui-même.
- `Notify=healthy` (`--sdnotify=healthy`) : l'unité devient `active` quand le conteneur est **en bonne santé**,
  pas dès qu'il tourne ; une unité qui en a besoin (`After=`) attend un service qui répond vraiment.
- Une image peut porter son propre `HEALTHCHECK` (format Docker) ; `HealthCmd=` le remplace.
""",
    "Automatic updates": "Mises à jour automatiques",
    """
`podman auto-update` updates the containers that ask for it: for each running container with the label
`io.containers.autoupdate=registry` (`AutoUpdate=registry` in Quadlet), it compares the digest of its image
with the digest the registry gives for the same name; when they differ, it pulls the new image and
restarts the systemd unit of the container, which recreates it from the new image (if the new one does not
start, it rolls back to the previous image). `AutoUpdate=local` compares with an image of the local store.

```
podman auto-update --dry-run         # what would be updated
podman auto-update                   # do it
systemctl enable --now podman-auto-update.timer    # every day (shipped, not enabled)
```

Only containers run by a systemd unit can be updated (a container started by hand has no unit to restart),
and the image must be named fully (`registry/namespace/repo:tag`). The tag is a **channel** (`prod`,
`stable`): a new image pushed under it is deployed by the next auto-update.
""": """
`podman auto-update` met à jour les conteneurs qui le demandent : pour chaque conteneur en marche qui porte le
label `io.containers.autoupdate=registry` (`AutoUpdate=registry` dans Quadlet), il compare le digest de son image
au digest que le registre donne pour le même nom ; s'ils diffèrent, il récupère la nouvelle image et redémarre
l'unité systemd du conteneur, qui le recrée à partir de la nouvelle image (si la nouvelle ne démarre pas, il
revient à l'image précédente). `AutoUpdate=local` compare avec une image du stockage local.

```
podman auto-update --dry-run         # ce qui serait mis à jour
podman auto-update                   # le faire
systemctl enable --now podman-auto-update.timer    # tous les jours (fourni, non activé)
```

Seuls les conteneurs exécutés par une unité systemd peuvent être mis à jour (un conteneur lancé à la main n'a pas
d'unité à redémarrer), et l'image doit être nommée en entier (`registre/espace-de-noms/dépôt:tag`). Le tag est un
**canal** (`prod`, `stable`) : une nouvelle image poussée sous ce tag est déployée par la mise à jour automatique
suivante.
""",
    "Kubernetes YAML": "YAML Kubernetes",
    """
Podman runs Kubernetes YAML: `Pod`, `Deployment` (one replica), `ConfigMap`, `Secret`,
`PersistentVolumeClaim` (a volume). `podman kube play app.yaml` creates the pod and its containers,
`podman kube down app.yaml` removes them, `podman kube generate <pod>` writes the YAML of an existing pod.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: web-config
data:
  GREETING: hello
---
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: docker.io/library/nginx:alpine
    envFrom:
    - configMapRef:
        name: web-config          # every key becomes a variable of the container
    ports:
    - containerPort: 80
      hostPort: 8080              # published on the host
```

The pod is named after `metadata.name`, its containers `<pod>-<container>`. A **`.kube`** Quadlet file runs
it as a service: `[Kube]` `Yaml=web.yaml` (a path relative to the `.kube` file), with `[Install]` as for a
container.
""": """
Podman exécute du YAML Kubernetes : `Pod`, `Deployment` (une réplique), `ConfigMap`, `Secret`,
`PersistentVolumeClaim` (un volume). `podman kube play app.yaml` crée le pod et ses conteneurs,
`podman kube down app.yaml` les supprime, `podman kube generate <pod>` écrit le YAML d'un pod existant.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: web-config
data:
  GREETING: hello
---
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: docker.io/library/nginx:alpine
    envFrom:
    - configMapRef:
        name: web-config          # chaque clé devient une variable du conteneur
    ports:
    - containerPort: 80
      hostPort: 8080              # publié sur l'hôte
```

Le pod est nommé d'après `metadata.name`, ses conteneurs `<pod>-<conteneur>`. Un fichier Quadlet **`.kube`**
l'exécute comme un service : `[Kube]` `Yaml=web.yaml` (un chemin relatif au fichier `.kube`), avec `[Install]`
comme pour un conteneur.
""",
    "The Docker-compatible API": "L'API compatible avec Docker",
    """
Podman serves a REST API compatible with Docker's on a socket, started on demand by systemd:

```
systemctl enable --now podman.socket           # root: /run/podman/podman.sock
systemctl --user enable --now podman.socket    # a user: $XDG_RUNTIME_DIR/podman/podman.sock
```

Docker's tools work against it: `DOCKER_HOST=unix:///run/podman/podman.sock docker ps`, `docker compose up -d`
(Compose talks to the API), and so do the tools written for Docker. `podman compose` runs the Compose
provider installed (here Docker's `docker compose`) with that variable set. The containers they create are
Podman's: `podman ps` shows them, with Compose's labels (`com.docker.compose.project`).

**Remote Podman.** `podman --remote` (or `podman --connection <name>`) sends every command to the API of
another host, through SSH:

```
podman system connection add --identity ~/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman system connection list
podman --connection web2 ps
```

The remote host needs its `podman.socket`; the containers are created there (the local images do not
count). `podman inspect` of such a container on the remote host shows the command that created it.
""": """
Podman sert une API REST compatible avec celle de Docker sur un socket, démarré à la demande par systemd :

```
systemctl enable --now podman.socket           # root : /run/podman/podman.sock
systemctl --user enable --now podman.socket    # un utilisateur : $XDG_RUNTIME_DIR/podman/podman.sock
```

Les outils de Docker fonctionnent avec elle : `DOCKER_HOST=unix:///run/podman/podman.sock docker ps`,
`docker compose up -d` (Compose parle à l'API), de même que les outils écrits pour Docker. `podman compose` exécute
le fournisseur Compose installé (ici le `docker compose` de Docker) avec cette variable positionnée. Les conteneurs
qu'ils créent sont ceux de Podman : `podman ps` les montre, avec les labels de Compose
(`com.docker.compose.project`).

**Podman distant.** `podman --remote` (ou `podman --connection <nom>`) envoie chaque commande à l'API d'un autre
hôte, par SSH :

```
podman system connection add --identity ~/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman system connection list
podman --connection web2 ps
```

L'hôte distant a besoin de son `podman.socket` ; les conteneurs sont créés là-bas (les images locales ne comptent
pas). `podman inspect` d'un tel conteneur sur l'hôte distant montre la commande qui l'a créé.
""",
    "Secrets": "Secrets",
    """
A **secret** is stored by Podman and given to a container at its start, as a file (`/run/secrets/<name>`,
the default) or as an environment variable, never in its configuration: `podman inspect` does not show the
value.

```
printf %s 'S3cret' | podman secret create db-password -     # from standard input (or a file)
podman secret ls
```

```ini
[Container]
Secret=db-password,type=env,target=DB_PASSWORD
```

`Environment=DB_PASSWORD=S3cret` would put the password in the unit file and in `podman inspect`.
""": """
Un **secret** est stocké par Podman et donné à un conteneur à son démarrage, sous forme de fichier
(`/run/secrets/<nom>`, par défaut) ou de variable d'environnement, jamais dans sa configuration : `podman inspect`
n'en montre pas la valeur.

```
printf %s 'S3cret' | podman secret create db-password -     # depuis l'entrée standard (ou un fichier)
podman secret ls
```

```ini
[Container]
Secret=db-password,type=env,target=DB_PASSWORD
```

`Environment=DB_PASSWORD=S3cret` mettrait le mot de passe dans le fichier de l'unité et dans `podman inspect`.
""",
    "Loads the lab's images again into the stores of host1 (root's and the given user's), and starts the "
        "registry (after a `podman system prune -a`, for example).": "Recharge les images du TP dans les stockages de host1 (celui de root et celui de l'utilisateur donné), et démarre le registre (après un `podman system prune -a`, par exemple).",
    "Start host1 again as at the beginning: everything you did on host1 is lost.": "Rend host1 telle qu'elle était au début : tout ce que vous avez fait sur host1 est perdu.",
    "Start host2 again as at the beginning: everything you did on host2 is lost.": "Rend host2 telle qu'elle était au début : tout ce que vous avez fait sur host2 est perdu.",
    "Part 1: solution (the Quadlet container)": "Partie 1 : solution (le conteneur Quadlet)",
    "Part 2: solution (network, volume, cache and web)": "Partie 2 : solution (réseau, volume, cache et web)",
    "Part 3: solution (the user's linger and unit)": "Partie 3 : solution (le linger et l'unité de l'utilisateur)",
    "Part 4: solution (the unit with its health check)": "Partie 4 : solution (l'unité avec son healthcheck)",
    "Part 5: solution (the unit, version 2, the update, the timer)": "Partie 5 : solution (l'unité, la version 2, la mise à jour, le timer)",
    "Part 6: solution (the YAML and its .kube unit)": "Partie 6 : solution (le YAML et son unité .kube)",
    "Part 7: solution (the socket, Compose, the remote container)": "Partie 7 : solution (le socket, Compose, le conteneur distant)",
    "Bonus: solution (the secret and its unit)": "Bonus : solution (le secret et son unité)",
    "Every part and the bonus.": "Toutes les parties et le bonus.",
    "Podman 3: this session": "Podman 3 : cette séance",
    """
Four machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `host1` | {host1} | your Podman host: every part is done there, as root unless the text says otherwise |
| `host2` | {host2} | a second Podman host (part 7) |
| `registry` | {registry_ip} | the lab registry `{registry}` (plain HTTP, already declared on host1); given |
| `client` | {client} | a client of the network, to test what host1 publishes |

The values of your session (the unit names are the names of the Quadlet files, without their suffix):

| part | what | value |
|---|---|---|
| 1 | unit / port / page | `{web_unit}` / {web_port} / `{web_token}` |
| 2 | application / its subnet / port | `{stack}` / `{subnet}` / {stack_port} |
| 3 | user / unit / port / page | `{dev}` / `{dev_unit}` / {dev_port} / `{dev_token}` |
| 4 | unit / port / interval / retries | `{health_unit}` / {health_port} / {interval} s / {retries} |
| 5 | unit / port / image / new version | `{auto_unit}` / {auto_port} / `{image}` / `{version2}` |
| 6 | pod / port / colour | `{kube}` / {kube_port} / `{color}` |
| 7 | Compose project / port / connection / container | `{project}` / {project_port} / `{connection}` / `{remote}` |
| bonus | unit / secret / password | `{secret_unit}` / `{secret_name}` / `{secret}` |

**Given on host1**: the Docker Hub images of the lab in root's store (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), the application `{app_dir}/` (`app.py`, a
small web service on port {app_port} answering `GET /health`, and the `Containerfile` of its version
{version1}), the Compose project `/root/{project}/compose.yaml`, the user `{dev}` (its subordinate ids, the
image nginx in its store, no linger). root of host2 has a key root of host1 accepts.

**How to work.** The parts are independent: do them in any order; a part done gives all its points. The
machines have no Internet access. If you remove the images, the state *restore_images* loads them again.

`host1` and `host2` have a **kernel of their own**: you may `reboot` them, to see what comes back by itself (about ten
seconds; the terminal comes back alone, and the containers that nothing starts at boot stay stopped). The states
*restart_host1* and *restart_host2* give them back as they were at the beginning: what you did there is lost.

**What the evaluation does.** It reads root's and {dev}'s containers and units on host1 (`podman inspect`,
`systemctl show`), the registry, the connections of host2, asks the published services from `client`, and
pings the Redis of the bonus with and without its password.
""": """
Quatre machines sur le réseau `{net}` :

| machine | adresse | rôle |
|---|---|---|
| `host1` | {host1} | votre hôte Podman : toutes les parties s'y font, en root sauf si le texte dit autre chose |
| `host2` | {host2} | un second hôte Podman (partie 7) |
| `registry` | {registry_ip} | le registre du TP `{registry}` (HTTP simple, déjà déclaré sur host1) ; fourni |
| `client` | {client} | un client du réseau, pour tester ce que host1 publie |

Les valeurs de votre séance (les noms des unités sont les noms des fichiers Quadlet, sans leur suffixe) :

| partie | quoi | valeur |
|---|---|---|
| 1 | unité / port / page | `{web_unit}` / {web_port} / `{web_token}` |
| 2 | application / son sous-réseau / port | `{stack}` / `{subnet}` / {stack_port} |
| 3 | utilisateur / unité / port / page | `{dev}` / `{dev_unit}` / {dev_port} / `{dev_token}` |
| 4 | unité / port / intervalle / tentatives | `{health_unit}` / {health_port} / {interval} s / {retries} |
| 5 | unité / port / image / nouvelle version | `{auto_unit}` / {auto_port} / `{image}` / `{version2}` |
| 6 | pod / port / couleur | `{kube}` / {kube_port} / `{color}` |
| 7 | projet Compose / port / connexion / conteneur | `{project}` / {project_port} / `{connection}` / `{remote}` |
| bonus | unité / secret / mot de passe | `{secret_unit}` / `{secret_name}` / `{secret}` |

**Fourni sur host1** : les images Docker Hub du TP dans le stockage de root (`docker.io/library/nginx:alpine`,
`python:alpine`, `redis:alpine`, `alpine:latest`, `busybox:latest`), l'application `{app_dir}/` (`app.py`, un
petit service web sur le port {app_port} qui répond à `GET /health`, et le `Containerfile` de sa version
{version1}), le projet Compose `/root/{project}/compose.yaml`, l'utilisateur `{dev}` (ses identifiants
subordonnés, l'image nginx dans son stockage, pas de linger). root de host2 a une clé que root de host1 accepte.

**Comment travailler.** Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une partie faite
rapporte tous ses points. Les machines n'ont pas accès à Internet. Si vous supprimez les images, l'état
*restore_images* les charge de nouveau.

`host1` et `host2` ont **leur propre noyau** : vous pouvez les redémarrer avec `reboot`, pour voir ce qui revient tout
seul (une dizaine de secondes ; le terminal revient de lui-même, et les conteneurs que rien ne lance au démarrage
restent arrêtés). Les états *restart_host1* et *restart_host2* les rendent telles qu'elles étaient au début : ce
que vous y avez fait est perdu.

**Ce que fait l'évaluation.** Elle lit les conteneurs et les unités de root et de {dev} sur host1
(`podman inspect`, `systemctl show`), le registre, les connexions de host2, interroge les services publiés depuis
`client`, et envoie un ping au Redis du bonus avec et sans son mot de passe.
""",
    """
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(100 + 6); `solve_part1` to `solve_part7` and `solve_bonus` apply one part each. The registry holds version
{version1} of the application under `{image}`. host1, host2 and registry are User Mode Linux guests (`lib/uml.py`): no
privileged machine.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution. `final` applique toutes les parties et le
bonus (100 + 6) ; `solve_part1` à `solve_part7` et `solve_bonus` appliquent chacun une partie. Le registre
contient la version {version1} de l'application sous `{image}`. host1, host2 et registry sont des systèmes invités sous
User Mode Linux (`lib/uml.py`) : aucune machine privilégiée.
""",
    "Part 1 — A Quadlet container": "Partie 1 — Un conteneur Quadlet",
    "A Quadlet container": "Un conteneur Quadlet",
    """
Section @@ref:quadlet@@. On `host1`, write the Quadlet file of the unit `{unit}` so that systemd runs
`docker.io/library/nginx:alpine`:

- publishing port **{port}** of host1 (nginx listens on 80);
- serving the directory `/srv/{unit}` (read-only), whose `index.html` holds the word `{token}`;
- started again whenever it stops, and started at boot.

Start it; check from `client`, then stop the container with `podman stop` and watch systemd start it again.
""": """
Section @@ref:quadlet@@. Sur `host1`, écrivez le fichier Quadlet de l'unité `{unit}` pour que systemd exécute
`docker.io/library/nginx:alpine` :

- en publiant le port **{port}** de host1 (nginx écoute sur le port 80) ;
- en servant le répertoire `/srv/{unit}` (en lecture seule), dont le fichier `index.html` contient le mot `{token}` ;
- relancé chaque fois qu'il s'arrête, et lancé au démarrage de la machine.

Démarrez l'unité ; vérifiez depuis `client`, puis arrêtez le conteneur avec `podman stop` et regardez systemd le
redémarrer.
""",
    """
**Hint 1.** Section @@ref:quadlet@@ has a complete file, the directory where root's files go and the commands that
follow; `man podman-systemd.unit` lists every key.
""": """
**Indice 1.** La section @@ref:quadlet@@ donne un fichier complet, le répertoire où vont les fichiers de root et les
commandes qui suivent ; `man podman-systemd.unit` liste toutes les clés.
""",
    """
**Hint 2.**

- `Unit {unit}.service not found`: `systemctl daemon-reload` was not run after the change, or the generator
  refused the file. Run it by hand with `--dryrun`, as in the course: it names the key it does not know.
- `systemctl enable` is refused (`transient or generated`): the start at boot is asked in the file.
- The container is called `systemd-{unit}`, unless you choose its name: that is the name to give to
  `podman stop`.
- If the unit fails, the message of Podman is in `journalctl -u {unit}`.
""": """
**Indice 2.**

- `Unit {unit}.service not found` : `systemctl daemon-reload` n'a pas été lancé après la modification, ou le
  générateur a refusé le fichier. Lancez-le à la main avec `--dryrun`, comme dans le cours : il nomme la
  clé qu'il ne connaît pas.
- `systemctl enable` est refusé (`transient or generated`) : le lancement au démarrage se demande dans le
  fichier.
- Le conteneur s'appelle `systemd-{unit}`, sauf si vous choisissez son nom : c'est ce nom qu'il faut donner
  à `podman stop`.
- Si l'unité échoue, le message de Podman est dans `journalctl -u {unit}`.
""",
    """
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, dans `{dir}/{unit}.container` :

```ini
{file}```

puis :

```
{code}
```
""",
    """
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
""": """
**Solution.** `{dir}/{unit}.container` :

```ini
{file}
```
{code}
""",
    "the unit is active, generated by Quadlet": "l'unité est active, générée par Quadlet",
    "its container publishes the port asked": "son conteneur publie le port demandé",
    "client gets the page": "client obtient la page",
    "restarted by systemd": "redémarré par systemd",
    "started at boot": "lancé au démarrage de la machine",
    "Part 2 — An application of several units": "Partie 2 — Une application de plusieurs unités",
    "An application of several units": "Une application de plusieurs unités",
    """
Section @@ref:stack@@. On `host1`, write the Quadlet files of the application `{stack}`:

1. `{stack}.network`, of subnet `{subnet}`, and `{stack}-data.volume`;
2. `{stack}-cache.container`: `docker.io/library/redis:alpine` on that network, its `/data` on that volume;
3. `{stack}-web.container`: `docker.io/library/python:alpine` running `python3 /app/app.py` with `{app_dir}`
   mounted on `/app` (read-only), on the same network, finding redis by its name (`REDIS_HOST`), published on
   port **{port}** of host1 (the application listens on {app_port}); it **requires** the cache and starts after
   it.

`systemctl start {stack}-web` must start the whole application. From `client`, the JSON of the page says
`"store": "redis"`.
""": """
Section @@ref:stack@@. Sur `host1`, écrivez les fichiers Quadlet de l'application `{stack}` :

1. `{stack}.network`, de sous-réseau `{subnet}`, et `{stack}-data.volume` ;
2. `{stack}-cache.container` : `docker.io/library/redis:alpine` sur ce réseau, son `/data` sur ce volume ;
3. `{stack}-web.container` : `docker.io/library/python:alpine` qui exécute `python3 /app/app.py` avec `{app_dir}`
   monté sur `/app` (en lecture seule), sur le même réseau, qui trouve redis par son nom (`REDIS_HOST`), publié sur
   le port **{port}** de host1 (l'application écoute sur le port {app_port}) ; il **requiert** le cache et démarre
   après lui.

`systemctl start {stack}-web` doit démarrer toute l'application. Depuis `client`, le JSON de la page indique
`"store": "redis"`.
""",
    """
**Hint 1.** Section @@ref:stack@@ shows the same kind of application, file by file. The keys of a `.container`
file are in section @@ref:quadlet@@.
""": """
**Indice 1.** La section @@ref:stack@@ montre une application du même genre, fichier par fichier. Les clés d'un fichier
`.container` sont dans la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- `Network=` and `Volume=` name the Quadlet **files**, suffix included. `network not found` in
  `journalctl -u {s}-web`: the suffix is missing.
- `{{"error": "cannot resolve {s}-cache"}}`: the container of the cache has another name. Choose it with
  `ContainerName=`.
- `Requires=` and `After=` go together, in `[Unit]`, with the name of the unit of the cache.
- A network already made keeps its subnet when you correct `Subnet=`: stop `{s}-web`, `{s}-cache` and
  `{s}-network`, then `podman network rm systemd-{s}`, and start again.
""": """
**Indice 2.**

- `Network=` et `Volume=` nomment les **fichiers** Quadlet, suffixe compris. `network not found` dans
  `journalctl -u {s}-web` : il manque le suffixe.
- `{{"error": "cannot resolve {s}-cache"}}` : le conteneur du cache porte un autre nom. Choisissez-le avec
  `ContainerName=`.
- `Requires=` et `After=` vont ensemble, dans `[Unit]`, avec le nom de l'unité du cache.
- Un réseau déjà créé garde son sous-réseau quand vous corrigez `Subnet=` : arrêtez `{s}-web`, `{s}-cache` et
  `{s}-network`, puis `podman network rm systemd-{s}`, et recommencez.
""",
    """
**Hint 3.** On `host1`, four files in `{dir}/`. `{s}.network`:

```ini
{net}```

`{s}-data.volume`:

```ini
{vol}```

`{s}-cache.container`:

```ini
{cache}```

`{s}-web.container`:

```ini
{web}```

then:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, quatre fichiers dans `{dir}/`. `{s}.network` :

```ini
{net}```

`{s}-data.volume` :

```ini
{vol}```

`{s}-cache.container` :

```ini
{cache}```

`{s}-web.container` :

```ini
{web}```

puis :

```
{code}
```
""",
    """
**Solution.** In `{dir}/`:
{files}
{code}
""": """
**Solution.** Dans `{dir}/` :
{files}
{code}
""",
    "the network of the subnet asked, used by web": "le réseau du sous-réseau demandé, utilisé par web",
    "the volume of the cache": "le volume du cache",
    "cache and web are active units of Quadlet": "cache et web sont des unités actives de Quadlet",
    "web requires the cache and starts after it": "web requiert le cache et démarre après lui",
    "client reaches web, which uses the cache": "client joint web, qui utilise le cache",
    "Part 3 — A user's service": "Partie 3 — Le service d'un utilisateur",
    "A user's service": "Le service d'un utilisateur",
    """
Section @@ref:user@@. The user `{dev}` runs a small site as a service of its own, rootless:

1. As `{dev}` (`su - {dev}`), write the Quadlet file of its unit `{unit}`: `docker.io/library/nginx:alpine`
   serving `~/site` (read-only; its `index.html` holds the word `{token}`), published on port **{port}** of
   host1, started with {dev}'s manager.
2. Start it with `systemctl --user`.
3. The service must keep running when `{dev}` is not logged in, and start at boot: do what root must do for
   that.
""": """
Section @@ref:user@@. L'utilisateur `{dev}` fait tourner un petit site comme un service à lui, en rootless :

1. En tant que `{dev}` (`su - {dev}`), écrivez le fichier Quadlet de son unité `{unit}` : `docker.io/library/nginx:alpine`
   qui sert `~/site` (en lecture seule ; son fichier `index.html` contient le mot `{token}`), publié sur le port
   **{port}** de host1, démarré avec le gestionnaire de {dev}.
2. Démarrez-la avec `systemctl --user`.
3. Le service doit continuer de tourner quand `{dev}` n'est pas connecté, et démarrer avec la machine : faites ce
   que root doit faire pour cela.
""",
    """
**Hint 1.** Where a user's files go, how to drive the units and what changes in `[Install]` are in section
@@ref:user@@; the keys of the file are those of section @@ref:quadlet@@.
""": """
**Indice 1.** Où vont les fichiers d'un utilisateur, comment piloter ses unités et ce qui change dans `[Install]` sont
dans la section @@ref:user@@ ; les clés du fichier sont celles de la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- Everything but the last step is done as `{dev}`, with `systemctl --user`: for root's `systemctl`, the unit
  does not exist (`not found`).
- `~` is not replaced in a Quadlet file (`names must match …` in `journalctl --user -u {unit}`): `%h` is the
  home of the user.
- `systemctl --user show {unit} -p WantedBy` must say `default.target`: the targets of the system, such as
  `multi-user.target`, are not those of a user.
- The page answers while `{dev}` is logged in, and no longer a few seconds after: root's step is missing.
""": """
**Indice 2.**

- Tout se fait en tant que `{dev}`, avec `systemctl --user`, sauf la dernière étape : pour le `systemctl` de
  root, l'unité n'existe pas (`not found`).
- `~` n'est pas remplacé dans un fichier Quadlet (`names must match …` dans
  `journalctl --user -u {unit}`) : `%h` est le répertoire personnel de l'utilisateur.
- `systemctl --user show {unit} -p WantedBy` doit dire `default.target` : les cibles du système, comme
  `multi-user.target`, ne sont pas celles d'un utilisateur.
- La page répond tant que `{dev}` est connecté, et plus du tout quelques secondes après : il manque
  l'étape de root.
""",
    """
**Hint 3.** As root on `host1`:

```
{root}
```

then `su - {dev}`, `mkdir -p ~/{user_dir}`, and in `~/{user_dir}/{unit}.container`:

```ini
{file}```

then, still as `{dev}`:

```
{code}
```
""": """
**Indice 3.** En root sur `host1` :

```
{root}
```

puis `su - {dev}`, `mkdir -p ~/{user_dir}`, et dans `~/{user_dir}/{unit}.container` :

```ini
{file}```

puis, toujours en tant que `{dev}` :

```
{code}
```
""",
    """
**Solution.** As root: {root}
As {dev}, `~/{user_dir}/{unit}.container`:

```ini
{file}
```
{code}
""": """
**Solution.** En root : {root}
En tant que {dev}, `~/{user_dir}/{unit}.container` :

```ini
{file}
```
{code}
""",
    "the user's linger": "le linger de l'utilisateur",
    "the user's unit, active, generated from its Quadlet file": "l'unité de l'utilisateur, active, générée à partir de son fichier Quadlet",
    "started with the user's manager": "démarrée avec le gestionnaire de l'utilisateur",
    "a rootless container of dev": "un conteneur rootless de dev",
    "client gets the user's page": "client obtient la page de l'utilisateur",
    "Part 4 — Health checks": "Partie 4 — Healthchecks",
    """
Section @@ref:health@@. On `host1`, the unit `{unit}` runs `docker.io/library/python:alpine` with
`python3 /app/app.py` (`{app_dir}` mounted on `/app`, read-only), published on port **{port}**. Give it a health
check that fetches `http://127.0.0.1:{app_port}/health` (`wget -q -O /dev/null <url>` exists in the image),
every **{interval} s**, unhealthy after **{retries}** failures in a row; an unhealthy container is killed and
systemd starts it again; the unit is active only once the container is healthy.
""": """
Section @@ref:health@@. Sur `host1`, l'unité `{unit}` exécute `docker.io/library/python:alpine` avec
`python3 /app/app.py` (`{app_dir}` monté sur `/app`, en lecture seule), publié sur le port **{port}**. Donnez-lui un
healthcheck qui récupère `http://127.0.0.1:{app_port}/health` (`wget -q -O /dev/null <url>` existe dans l'image),
toutes les **{interval} s**, en mauvaise santé après **{retries}** échecs consécutifs ; un conteneur en mauvaise
santé est tué et systemd le redémarre ; l'unité n'est active qu'une fois le conteneur en bonne santé.
""",
    """
**Hint 1.** Every key you need is in the example of section @@ref:health@@, with what `HealthOnFailure` and `Notify` do.
The rest of the file is as in section @@ref:quadlet@@.
""": """
**Indice 1.** Toutes les clés utiles sont dans l'exemple de la section @@ref:health@@, avec le rôle de `HealthOnFailure`
et de `Notify`. Le reste du fichier est comme dans la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- `systemctl start` now waits for the first successful check, about {interval} s: do not interrupt it.
- If it does not come back, the check fails. In another terminal,
  `podman inspect -f '{{{{json .State.Health.Log}}}}' systemd-{unit}` shows each try and its output
  (`curl: not found`, for example).
- Podman only kills the container: it is `Restart=`, in `[Service]`, that makes systemd start it again.
- After each change of the file, `systemctl daemon-reload`, then `systemctl restart {unit}`; `podman ps` must
  end up showing `(healthy)`.
""": """
**Indice 2.**

- `systemctl start` attend maintenant la première vérification réussie, environ {interval} s : ne
  l'interrompez pas.
- S'il ne rend pas la main, la vérification échoue. Dans un autre terminal,
  `podman inspect -f '{{{{json .State.Health.Log}}}}' systemd-{unit}` montre chaque essai et sa sortie
  (`curl: not found`, par exemple).
- Podman ne fait que tuer le conteneur : c'est `Restart=`, dans `[Service]`, qui le fait relancer par
  systemd.
- Après chaque modification du fichier, `systemctl daemon-reload`, puis `systemctl restart {unit}` ;
  `podman ps` doit finir par montrer `(healthy)`.
""",
    """
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
`podman inspect -f '{{{{.State.Health.Status}}}}' systemd-{unit}`: `healthy`.
""": """
**Solution.** `{dir}/{unit}.container` :

```ini
{file}
```
{code}
`podman inspect -f '{{{{.State.Health.Status}}}}' systemd-{unit}` : `healthy`.
""",
    "the unit runs and answers": "l'unité tourne et répond",
    "a health check of /health, healthy": "un healthcheck de /health, en bonne santé",
    "its interval and retries": "son intervalle et ses tentatives",
    "an unhealthy container killed": "un conteneur en mauvaise santé tué",
    "the unit active once healthy": "l'unité active une fois en bonne santé",
    "started again by systemd": "redémarré par systemd",
    "Part 5 — Automatic updates": "Partie 5 — Mises à jour automatiques",
    """
Section @@ref:autoupdate@@. The registry holds version {version1} of the application as `{image}` (the channel
`{channel}`). On `host1`:

1. Run it as the unit `{unit}`, published on port **{port}** (the application listens on {app_port}), updated
   automatically from the registry.
2. Build version **{version2}**: the `Containerfile` of `{app_dir}` with `APP_VERSION={version2}`, under the same
   name, and push it.
3. Deploy it with Podman's update command (no `systemctl restart`, no `podman run` by hand); check from
   `client` that the page says `"version": "{version2}"`.
4. Make the updates run every day.
""": """
Section @@ref:autoupdate@@. Le registre contient la version {version1} de l'application sous `{image}` (le canal
`{channel}`). Sur `host1` :

1. Exécutez-la comme l'unité `{unit}`, publiée sur le port **{port}** (l'application écoute sur le port
   {app_port}), mise à jour automatiquement à partir du registre.
2. Construisez la version **{version2}** : le `Containerfile` de `{app_dir}` avec `APP_VERSION={version2}`, sous
   le même nom, et poussez-la.
3. Déployez-la avec la commande de mise à jour de Podman (pas de `systemctl restart`, pas de `podman run` à la
   main) ; vérifiez depuis `client` que la page indique `"version": "{version2}"`.
4. Faites en sorte que les mises à jour aient lieu tous les jours.
""",
    """
**Hint 1.** The key of the Quadlet file, the update command and the timer are in section @@ref:autoupdate@@; the file
itself is as in section @@ref:quadlet@@.
""": """
**Indice 1.** La clé du fichier Quadlet, la commande de mise à jour et le timer sont dans la section
@@ref:autoupdate@@ ; le fichier lui-même est comme dans la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- Start the unit on version {version1} **before** you build: the new image takes the same name in the local
  store, and a unit started afterwards runs it at once, before any update.
- `podman auto-update --dry-run` tells where you are: no line, the container does not ask for updates (is
  the unit restarted since you changed the file?); `false`, nothing new in the registry; `pending`, the
  registry has another image than the one that runs.
- Building is not enough: only what is **pushed** counts. The version is the `ENV` line of
  `{app_dir}/Containerfile`; the name and the tag stay the same.
- Every day is the job of `podman-auto-update.timer`, not of the `.service` of the same name.
""": """
**Indice 2.**

- Démarrez l'unité sur la version {version1} **avant** de construire : la nouvelle image prend le même nom
  dans le stockage local, et une unité démarrée ensuite l'exécute tout de suite, avant toute mise à
  jour.
- `podman auto-update --dry-run` dit où vous en êtes : aucune ligne, le conteneur ne demande pas de mises à
  jour (l'unité a-t-elle été relancée depuis que vous avez modifié le fichier ?) ; `false`, rien de
  nouveau dans le registre ; `pending`, le registre a une autre image que celle qui tourne.
- Construire ne suffit pas : seul compte ce qui est **poussé**. La version est la ligne `ENV` de
  `{app_dir}/Containerfile` ; le nom et le tag restent les mêmes.
- Tous les jours, c'est le travail de `podman-auto-update.timer`, pas du `.service` du même nom.
""",
    """
**Hint 3.** On `host1`, in `{dir}/{unit}.container`:

```ini
{file}```

then, in this order:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, dans `{dir}/{unit}.container` :

```ini
{file}```

puis, dans cet ordre :

```
{code}
```
""",
    """
**Solution.** `{dir}/{unit}.container`:

```ini
{file}
```
{code}
`podman auto-update` prints the unit with `UPDATED` `true`.
""": """
**Solution.** `{dir}/{unit}.container` :

```ini
{file}
```
{code}
`podman auto-update` affiche l'unité avec `UPDATED` à `true`.
""",
    "the unit runs the image, updated from the registry": "l'unité exécute l'image, mise à jour à partir du registre",
    "version 2 pushed under the channel": "la version 2 poussée sous le canal",
    "the container runs the image of the registry": "le conteneur exécute l'image du registre",
    "client gets version 2": "client obtient la version 2",
    "the updates every day": "les mises à jour tous les jours",
    "Part 6 — Kubernetes YAML as a service": "Partie 6 — Du YAML Kubernetes comme service",
    "Kubernetes YAML as a service": "Du YAML Kubernetes comme service",
    """
Section @@ref:kube@@. On `host1`, write `{dir}/{kube}.yaml`: a ConfigMap whose key `APP_COLOR` is `{color}`, and a
Pod named `{kube}` with one container `app` of the image `{image}`, which takes its environment from the
ConfigMap and publishes its port {app_port} on port **{port}** of host1. Run it as the service `{kube}` of a
`.kube` Quadlet file, started at boot. From `client`, the page says `"color": "{color}"`.
""": """
Section @@ref:kube@@. Sur `host1`, écrivez `{dir}/{kube}.yaml` : un ConfigMap dont la clé `APP_COLOR` vaut
`{color}`, et un Pod nommé `{kube}` avec un seul conteneur `app` de l'image `{image}`, qui prend son environnement
dans le ConfigMap et publie son port {app_port} sur le port **{port}** de host1. Exécutez-le comme le service
`{kube}` d'un fichier Quadlet `.kube`, lancé au démarrage de la machine. Depuis `client`, la page indique
`"color": "{color}"`.
""",
    """
**Hint 1.** Section @@ref:kube@@ has a ConfigMap and a Pod that uses it, with a published port, and says what a `.kube`
file holds. Its `[Install]` is the one of section @@ref:quadlet@@.
""": """
**Indice 1.** La section @@ref:kube@@ donne un ConfigMap et un Pod qui l'utilise, avec un port publié, et dit ce que
contient un fichier `.kube`. Son `[Install]` est celui de la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- The errors of the YAML are in `journalctl -u {kube}`. `multi doc yaml could not be split`: the line `---`
  between the two documents is missing.
- `configmap … not found`: the name under `configMapRef` is not the `metadata.name` of the ConfigMap.
- The unit is active but `client` gets no answer: `containerPort` alone publishes nothing, `hostPort` does.
- After a change, `systemctl daemon-reload` and `systemctl restart {kube}`.
""": """
**Indice 2.**

- Les erreurs du YAML sont dans `journalctl -u {kube}`. `multi doc yaml could not be split` : il manque la
  ligne `---` entre les deux documents.
- `configmap … not found` : le nom sous `configMapRef` n'est pas le `metadata.name` du ConfigMap.
- L'unité est active mais `client` n'obtient pas de réponse : `containerPort` seul ne publie rien, c'est
  `hostPort` qui le fait.
- Après une modification, `systemctl daemon-reload` et `systemctl restart {kube}`.
""",
    """
**Hint 3.** On `host1`, in `{dir}/{kube}.yaml`:

```yaml
{yaml}```

in `{dir}/{kube}.kube`:

```ini
{unit}```

then:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, dans `{dir}/{kube}.yaml` :

```yaml
{yaml}```

dans `{dir}/{kube}.kube` :

```ini
{unit}```

puis :

```
{code}
```
""",
    """
**Solution.** `{dir}/{kube}.yaml`:

```yaml
{yaml}
```
`{dir}/{kube}.kube`:

```ini
{unit}
```
{code}
""": """
**Solution.** `{dir}/{kube}.yaml` :

```yaml
{yaml}
```
`{dir}/{kube}.kube` :

```ini
{unit}
```
{code}
""",
    "the .kube unit is active": "l'unité .kube est active",
    "the pod runs": "le pod tourne",
    "client gets the colour of the ConfigMap": "client obtient la couleur du ConfigMap",
    "Part 7 — The Docker-compatible API": "Partie 7 — L'API compatible avec Docker",
    """
Section @@ref:api@@.

1. On `host1`, start Podman's API socket of root, also at boot.
2. Start the Compose project `/root/{project}/compose.yaml` as the project `{project}` with Docker's `docker
   compose`, through that socket; from `client`, port {port} answers.
3. On `host2`, add a connection named `{connection}` to root's Podman of host1 (root's key `{key}`), then
   create through it, on host1, a container `{remote}` from `docker.io/library/alpine:latest` running `sleep
   infinity`.
""": """
Section @@ref:api@@.

1. Sur `host1`, démarrez le socket de l'API Podman de root, et aussi au démarrage de la machine.
2. Démarrez le projet Compose `/root/{project}/compose.yaml` comme projet `{project}` avec le `docker
   compose` de Docker, à travers ce socket ; depuis `client`, le port {port} répond.
3. Sur `host2`, ajoutez une connexion nommée `{connection}` vers le Podman de root de host1 (la clé de root
   `{key}`), puis créez par elle, sur host1, un conteneur `{remote}` à partir de `docker.io/library/alpine:latest`
   qui exécute `sleep
   infinity`.
""",
    """
**Hint 1.** Section @@ref:api@@: the socket and its unit, the variable that sends Docker's tools to it, then, under
*Remote Podman*, the connection from another host.
""": """
**Indice 1.** Section @@ref:api@@ : le socket et son unité, la variable qui y envoie les outils de Docker, puis, sous
*Podman distant*, la connexion depuis un autre hôte.
""",
    """
**Hint 2.**

- `systemctl enable` alone starts nothing before the next boot: add `--now`.
- `Cannot connect to the Docker daemon at unix:///var/run/docker.sock`: that is Docker's own socket, and no
  Docker daemon runs here. Give `DOCKER_HOST` on the same line as `docker compose`.
- `docker compose` reads the `compose.yaml` of the current directory: `cd /root/{project}` first.
- On `host2`, `unable to connect to Podman socket`: the socket of `host1` is not started. The container must
  be created **from** `host2`, through the connection; `podman ps` on `host1` shows it.
""": """
**Indice 2.**

- `systemctl enable` seul ne démarre rien avant le prochain démarrage : ajoutez `--now`.
- `Cannot connect to the Docker daemon at unix:///var/run/docker.sock` : c'est le socket de Docker lui-même,
  et aucun démon Docker ne tourne ici. Donnez `DOCKER_HOST` sur la même ligne que `docker compose`.
- `docker compose` lit le `compose.yaml` du répertoire courant : `cd /root/{project}` d'abord.
- Sur `host2`, `unable to connect to Podman socket` : le socket de `host1` n'est pas démarré. Le conteneur
  doit être créé **depuis** `host2`, par la connexion ; `podman ps` sur `host1` le montre.
""",
    """
**Hint 3.** On `host1`:

```
{host1}
```

then on `host2`:

```
{host2}
```
""": """
**Indice 3.** Sur `host1` :

```
{host1}
```

puis sur `host2` :

```
{host2}
```
""",
    """
**Solution.** On host1:
{host1}
On host2:
{host2}
""": """
**Solution.** Sur host1 :
{host1}
Sur host2 :
{host2}
""",
    "the socket active and enabled": "le socket actif et activé",
    "the Compose project runs on Podman": "le projet Compose tourne sur Podman",
    "client reaches it": "client le joint",
    "the connection of host2 to host1": "la connexion de host2 vers host1",
    "the container created on host1 from host2": "le conteneur créé sur host1 depuis host2",
    "Bonus — A secret": "Bonus — Un secret",
    "Bonus: a secret": "Bonus : un secret",
    """
Section @@ref:secrets@@. On `host1`, store the password `{secret}` as the secret `{name}`, then run the unit
`{unit}`: `docker.io/library/redis:alpine` started as `redis-server --requirepass <the password>`, the password
given as the variable `REDIS_PASSWORD` from the secret. Redis refuses a client without the password, and the
password appears nowhere in `podman inspect`.
""": """
Section @@ref:secrets@@. Sur `host1`, stockez le mot de passe `{secret}` comme secret `{name}`, puis exécutez
l'unité `{unit}` : `docker.io/library/redis:alpine` lancé par `redis-server --requirepass <le mot de passe>`, le
mot de passe étant donné par la variable `REDIS_PASSWORD` à partir du secret. Redis refuse un client sans le mot
de passe, et le mot de passe n'apparaît nulle part dans `podman inspect`.
""",
    """
**Hint 1.** How to store a secret and hand it over as a variable is in section @@ref:secrets@@; the command of the
container is the key `Exec` of section @@ref:quadlet@@.
""": """
**Indice 1.** Comment enregistrer un secret et le transmettre sous forme de variable est dans la section
@@ref:secrets@@ ; la commande du conteneur est la clé `Exec` de la section @@ref:quadlet@@.
""",
    """
**Hint 2.**

- `no secret with name or id` in `journalctl -u {unit}`: create the secret before you start the unit.
- With the variable right after `--requirepass`, it is systemd that replaces it, by nothing: Redis stops,
  or runs without a password. Only a shell **in the container** knows the variable: `sh -c '…'`.
- `echo` adds a line end to the secret, and the password is then refused (`WRONGPASS`): use `printf %s`. To
  change a secret, `podman secret rm`, then create it again.
- `podman exec systemd-{unit} redis-cli PING` must answer `NOAUTH`; with `-a` and the password, `PONG`.
""": """
**Indice 2.**

- `no secret with name or id` dans `journalctl -u {unit}` : créez le secret avant de démarrer l'unité.
- Avec la variable juste après `--requirepass`, c'est systemd qui la remplace, par rien : Redis s'arrête,
  ou tourne sans mot de passe. Seul un shell **dans le conteneur** connaît la variable : `sh -c '…'`.
- `echo` ajoute une fin de ligne au secret, et le mot de passe est alors refusé (`WRONGPASS`) : utilisez
  `printf %s`. Pour changer un secret, `podman secret rm`, puis créez-le de nouveau.
- `podman exec systemd-{unit} redis-cli PING` doit répondre `NOAUTH` ; avec `-a` et le mot de passe, `PONG`.
""",
    "the secret": "le secret",
    "redis wants the password": "redis exige le mot de passe",
    "the password nowhere in the container's configuration": "le mot de passe nulle part dans la configuration du conteneur",
}}
