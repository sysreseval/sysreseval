"""Podman 1: containers without a daemon, registries and images.

What it teaches: Podman's architecture (no daemon: conmon and the OCI runtime, restart policies and
``podman-restart.service``), the names of images and ``registries.conf`` (insecure registries, short-name
aliases, a mirror of Docker Hub), skopeo (inspecting and copying remote images), building and pushing an
image (``podman build``, the OCI and Docker formats), signing images with sigstore keys and the trust policy
``policy.json``, rootful containers in user namespaces of their own (``--userns=auto``) with hardening and
limits; bonus, moving an image to another host (``podman image scp``).

Machines, one network ``lan`` (a switch, a /24 drawn in 192.168.0.0/16):

- ``host1``: the student's Podman host (the Docker Hub images of the lab loaded in root's store; the application
  of part 4 in ``/root/app/``);
- ``registry``: the lab registry (``registry:3`` as a rootful Quadlet unit, on a drawn port, plain HTTP),
  filled by ``initial``; its root accepts the SSH key of host1's root (bonus);
- ``client``: base13, from which the published service is reached.

host1 and registry are machines with a kernel of their own (``lib/uml.py``, image ``sysreseval/podman13``: Podman
runs in their guest, whose root is the root of that kernel): no privileged machine, every engine.

Parts (90 + 6), each on objects of its own: 1 a container without a daemon (``web``, published, read-only
bind mount, restarted at boot) 14 · 2 ``registries.conf``: the lab registry, a short-name alias, a mirror of
docker.io, the container ``tool`` 16 · 3 skopeo: two typed answers and a copy to ``:stable`` 14 · 4 an image
built and pushed (non-root user, label, health check in the Docker format) 16 · 5 signed images (a sigstore key,
``registries.d``, ``policy.json``: the signed image accepted, the unsigned one refused) 16 · 6 a rootful
container in a user namespace of its own, hardened and limited (``sandbox``) 14 · bonus ``podman image scp``
to registry 6.

States: ``initial`` starts the guests, loads the images, starts the registry and pushes the seed images (the tool,
the mirror copies of alpine and busybox, the catalog of part 3 with a revision label per tag, the unsigned
``rogue``), gives host1's root an SSH key accepted by registry. For the students: ``restore_images`` loads the images
again and starts the registry, ``restart_host1`` gives host1 back as it was at the beginning. Each ``solve_partN``
applies its part, ``solve_bonus`` the bonus,
``final`` all of them and the typed answers.

Grading: on host1 a snapshot of root's store (``podman_helpers.snapshot_cmd``), the configuration files, the
unit ``podman-restart.service`` and pulls into empty temporary stores (``scratch_pull_cmd``: the short name and
docker.io through the student's ``registries.conf``, with an open policy; the signed and unsigned images with the
student's ``policy.json``); on registry what the registry holds (``registry_cmd``) and root's store (bonus);
from client the page of ``web``.

Written in English first, its French in ``_TRANSLATIONS['fr']`` (2026-12-19). Checked live with Podman 5.4.2
(Debian 13, Kathara, 2026-12-17; on guests since 2026-12-29).
"""
import json
import random
import secrets
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from docker_helpers import app_source
from http_proxy import parse_reply, request_cmd
from ips import random_ipv4networks
from net_config import set_net_config_entry
from podman_helpers import (
    LOAD_CMD, PODMAN_HOST, create_command, files_cmd, host_test, id_maps, mount_at, parse_files, parse_registry,
    parse_scratch_pull, parse_snapshot, parse_units, published, registry_cmd, restart_policy, running, same_image,
    scratch_pull_cmd, snapshot_cmd, start_podman_host, subid_entries, units_cmd, wait_http_cmd,
)
import uml

default_language = "en"
tr = make_tr(default_language)

title = tr("Podman: containers without a daemon, registries and images",
           fr="Podman : conteneurs sans démon, registres et images")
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
HOST_MEMORY = 320
REGISTRY_MEMORY = 192
MACHINES = ("host1", "registry", "client")
GUESTS = ("host1", "registry")

SITE_DIR = "/srv/www"
NGINX_ROOT = "/usr/share/nginx/html"
APP_DIR = "/root/app"
REGISTRIES_DROPIN = "/etc/containers/registries.conf.d/50-lab.conf"
REGISTRIES_D = "/etc/containers/registries.d"
POLICY = "/etc/containers/policy.json"
KEYS_DIR = "/etc/containers/keys"
SUBUID, SUBGID = "/etc/subuid", "/etc/subgid"
CONNECTIONS = "/root/.config/containers/podman-connections.json"
REGISTRY_UNIT = "registry.service"
SSH_KEY = "/root/.ssh/id_ed25519"
REVISION_LABEL = "org.opencontainers.image.revision"
VERSION_LABEL = "org.opencontainers.image.version"
APP_PORT = 8080
ROGUE = "rogue"
SIGNED_REPO = "base"
# the Docker Hub images copied into the mirror namespace of the registry (their aliases of sre-podman-load)
MIRROR_IMAGES = ("alpine", "busybox")

# the words the instances draw from (none is a name of the course)
TEAMS = ("atlas", "nova", "orbit", "lumen", "vertex", "zenith", "harbor", "summit", "pulse", "ember", "quartz",
         "cobalt")
TOOL_REPOS = ("toolbox", "netkit", "devtools", "utils", "workbench", "kitbag")
ALIASES = ("kit", "tbx", "tools", "box", "wbx", "tk")
MIRROR_NAMESPACES = ("mirror", "hub", "dockerhub", "upstream", "proxy")
CATALOG_REPOS = ("catalog", "reports", "billing", "inventory", "ledger", "search")
SECURE_NAMESPACES = ("trusted", "signed", "release", "certified", "verified")
BONUS_NAMES = ("shipment", "parcel", "crate", "cargo", "freight")
WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "linden", "maple", "nectar", "opal", "pepper", "quill", "raven", "saffron", "tundra")


def _ssh_key_pair():
    """A new ed25519 key pair in OpenSSH format: (private, public)."""
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode()
    return private, public + " root@host1\n"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    registry_port: int = 0
    web_port: int = 0
    token: str = ''
    team: str = ''
    tool_repo: str = ''
    tool_tag: str = ''
    alias: str = ''
    mirror_ns: str = ''
    mirror_image: str = ''
    catalog_repo: str = ''
    catalog_tags: list = field(default_factory=list)
    revisions: dict = field(default_factory=dict)
    catalog_tag: str = ''
    app_tag: str = ''
    secure_ns: str = ''
    signed_tag: str = ''
    userns_start: int = 0
    userns_count: int = 0
    userns_size: int = 0
    pids_limit: int = 0
    memory_mb: int = 0
    bonus_name: str = ''
    bonus_tag: str = ''
    ssh_private: str = ''
    ssh_public: str = ''

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        ports = rng.sample(range(8100, 9000), 1)
        majors = rng.sample(range(1, 10), 4)
        tags = sorted({f"{majors[0]}.{n}" for n in rng.sample(range(0, 10), rng.randint(3, 6))},
                      key=lambda t: tuple(int(x) for x in t.split('.')))
        private, public = _ssh_key_pair()
        data = cls(
            registry_port=rng.randint(5100, 5999),
            web_port=ports[0],
            token=f"{rng.choice(WORDS)}-{secrets.token_hex(3)}",
            team=rng.choice(TEAMS),
            tool_repo=rng.choice(TOOL_REPOS),
            tool_tag=f"{majors[1]}.{rng.randint(0, 9)}",
            alias=rng.choice(ALIASES),
            mirror_ns=rng.choice(MIRROR_NAMESPACES),
            mirror_image=rng.choice(MIRROR_IMAGES),
            catalog_repo=rng.choice(CATALOG_REPOS),
            catalog_tags=tags,
            revisions={t: secrets.token_hex(4) for t in tags},
            catalog_tag=rng.choice(tags),
            app_tag=f"{majors[2]}.{rng.randint(0, 9)}.{rng.randint(0, 9)}",
            secure_ns=rng.choice(SECURE_NAMESPACES),
            signed_tag=f"v{majors[3]}.{rng.randint(0, 9)}",
            userns_start=65536 * rng.randint(40, 200),
            userns_count=65536 * rng.randint(4, 16),
            userns_size=512 * rng.randint(2, 16),
            pids_limit=rng.randint(30, 90),
            memory_mb=16 * rng.randint(4, 12),
            bonus_name=rng.choice(BONUS_NAMES),
            bonus_tag=f"{rng.randint(1, 9)}.{rng.randint(0, 9)}",
            ssh_private=private,
            ssh_public=public,
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("192.168.0.0/16"))[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in (("host1", 10), ("registry", 20), ("client", 100)):
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        return data

    # the references of the instance
    @property
    def registry(self) -> str:
        return f"registry:{self.registry_port}"

    def ref(self, repo: str, tag: str) -> str:
        return f"{self.registry}/{repo}:{tag}"

    @property
    def tool(self) -> str:
        return f"{self.team}/{self.tool_repo}"

    @property
    def catalog(self) -> str:
        return f"{self.team}/{self.catalog_repo}"

    @property
    def app(self) -> str:
        return f"{self.team}/app"

    @property
    def signed(self) -> str:
        return f"{self.secure_ns}/{SIGNED_REPO}"

    @property
    def rogue(self) -> str:
        return f"{self.secure_ns}/{ROGUE}"

    @property
    def bonus_image(self) -> str:
        return f"localhost/{self.bonus_name}:{self.bonus_tag}"

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)


# ---------------------------------------------------------------------------
# the solutions (shell commands, the same in the solve states and in the instructor texts)
# ---------------------------------------------------------------------------


def sol_part1(d: Data) -> list:
    return [
        f"mkdir -p {SITE_DIR}",
        f"echo {d.token} > {SITE_DIR}/index.html",
        f"podman run -d --name web -p {d.web_port}:80 -v {SITE_DIR}:{NGINX_ROOT}:ro --restart=always "
        "docker.io/library/nginx:alpine",
        "systemctl enable podman-restart.service",
    ]


def registries_dropin(d: Data) -> str:
    return (f'# the lab registry: plain HTTP\n[[registry]]\nlocation = "{d.registry}"\ninsecure = true\n\n'
            f'# Docker Hub through the mirror of the lab registry\n[[registry]]\nprefix = "docker.io"\n'
            f'location = "docker.io"\n\n[[registry.mirror]]\nlocation = "{d.registry}/{d.mirror_ns}"\n'
            f'insecure = true\n\n[aliases]\n"{d.alias}" = "{d.registry}/{d.tool}"\n')


def sol_part2(d: Data) -> list:
    return [f"podman run --name tool {d.alias}:{d.tool_tag} cat /etc/os-release"]


def sol_part3(d: Data) -> list:
    src, dst = d.ref(d.catalog, d.catalog_tag), d.ref(d.catalog, "stable")
    return [
        f"skopeo list-tags --tls-verify=false docker://{d.registry}/{d.catalog}",
        f"skopeo inspect --tls-verify=false docker://{src}",
        f"skopeo copy --src-tls-verify=false --dest-tls-verify=false docker://{src} docker://{dst}",
    ]


def containerfile(d: Data) -> str:
    return ("FROM docker.io/library/python:alpine\n"
            "RUN adduser -D -u 1500 app\n"
            "COPY app.py /app/app.py\n"
            "USER app\n"
            f"ENV APP_VERSION={d.app_tag}\n"
            f'LABEL {VERSION_LABEL}="{d.app_tag}"\n'
            f"EXPOSE {APP_PORT}\n"
            f"HEALTHCHECK --interval=10s CMD wget -q -O /dev/null http://127.0.0.1:{APP_PORT}/health || exit 1\n"
            'CMD ["python3", "/app/app.py"]\n')


def sol_part4(d: Data) -> list:
    image = d.ref(d.app, d.app_tag)
    return [f"podman build --format docker -t {image} {APP_DIR}",
            f"podman push --tls-verify=false {image}"]


def registries_d_file(d: Data) -> str:
    return f"docker:\n  {d.registry}:\n    use-sigstore-attachments: true\n"


def policy(d: Data) -> str:
    doc = {
        "default": [{"type": "insecureAcceptAnything"}],
        "transports": {"docker": {f"{d.registry}/{d.secure_ns}": [{
            "type": "sigstoreSigned", "keyPath": f"{KEYS_DIR}/{d.secure_ns}.pub",
            "signedIdentity": {"type": "matchRepository"}}]}},
    }
    return json.dumps(doc, indent=2) + "\n"


def sol_part5_keys(d: Data) -> list:
    return [
        f"mkdir -p {KEYS_DIR} {REGISTRIES_D}",
        f"skopeo generate-sigstore-key --output-prefix {KEYS_DIR}/{d.secure_ns} --passphrase-file /dev/null",
    ]


def sol_part5_push(d: Data) -> list:
    image = d.ref(d.signed, d.signed_tag)
    return [
        f"podman tag docker.io/library/alpine:latest {image}",
        f"podman push --tls-verify=false --sign-by-sigstore-private-key {KEYS_DIR}/{d.secure_ns}.private "
        f"--sign-passphrase-file /dev/null {image}",
    ]


def sol_part6(d: Data) -> list:
    line = f"containers:{d.userns_start}:{d.userns_count}"
    return [
        f"echo {line} >> {SUBUID}",
        f"echo {line} >> {SUBGID}",
        f"podman run -d --name sandbox --userns=auto:size={d.userns_size} --cap-drop all --read-only "
        f"--pids-limit {d.pids_limit} --memory {d.memory_mb}m docker.io/library/alpine:latest sleep infinity",
    ]


def sol_bonus(d: Data) -> list:
    return [
        f"podman tag docker.io/library/alpine:latest {d.bonus_image}",
        "ssh -o StrictHostKeyChecking=accept-new root@registry true",
        f"podman system connection add --identity {SSH_KEY} registry ssh://root@registry/run/podman/podman.sock",
        f"podman image scp {d.bonus_image} registry::",
    ]


def _code(lines, lang: str = '') -> str:
    text = "\n".join(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "host1": {**PODMAN_HOST, "color": "lightblue", "weight": HOST_MEMORY // 4},
        "registry": {**PODMAN_HOST, "color": "lightyellow", "weight": REGISTRY_MEMORY // 4},
        "client": {"color": "lightgrey"},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.inside = uml.Inside(self, GUESTS)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Podman: containers without a daemon"), tag="podman")
            + tr("""
**Podman** runs OCI containers, as Docker does, and its command line is Docker's (`podman run`, `ps`,
`logs`, `exec`, `build`, `push`...): `alias docker=podman` works for most uses. The difference is the
architecture: **there is no daemon**. Each `podman` command is a program that does its work and exits:

- the images and containers are files of a **store** (`containers/storage`): `/var/lib/containers/storage`
  for root, `~/.local/share/containers/storage` for a user (Podman runs **rootless** too: lab *Podman 2*);
- to start a container, `podman` prepares it and calls an **OCI runtime** (`crun` or `runc`), which makes
  the namespaces and cgroups and starts the process; a small monitor, **`conmon`**, stays behind as the
  parent of the container: it keeps its terminal and logs, waits for it and records its exit code;
- nothing else runs: no socket to protect, nothing that all containers die with. `podman ps` reads the
  store; `ps -ef` shows each `conmon` with the process of its container below it.

The settings are in `/etc/containers/` (system) and `~/.config/containers/` (a user): `containers.conf`
(engine), `storage.conf` (store), `registries.conf` (registries, @@ref:registries@@), `policy.json`
(trust, @@ref:trust@@).
""")
            + info_subtitle(tr("Running containers"), tag="run")
            + tr("""
```
podman run -d --name web -p 8080:80 -v /srv/site:/usr/share/nginx/html:ro docker.io/library/nginx:alpine
podman ps -a                          # the containers (-a: the stopped ones too)
podman logs web; podman exec -it web sh
podman inspect web                    # everything, in JSON (--format '{{.State.Pid}}')
podman stop web; podman rm web        # podman rm -f: both
```

- `-p host:container` publishes a port: Podman (its network tool, **netavark**) writes the NAT rules,
  in nftables here (`nft list ruleset`);
- `-v source:destination[:options]` bind-mounts a directory of the host; `ro` makes it read-only
  (`:Z` / `:z`, SELinux labels, mean nothing on Debian);
- the process of a container is an ordinary process of the host: `ps` shows it with its uid **as the
  host names it** (the nginx workers of Alpine run as uid 101: `ps` prints the number when no account of the host
  has it).
""")
            + info_subtitle(tr("No daemon: who restarts the containers?"), tag="restart")
            + tr("""
With Docker, the daemon restarts the containers of policy `always` when it starts again. Podman has no
daemon: the policy (`--restart=always`, `on-failure[:N]`, `unless-stopped`, `no`) is applied by the
cleanup that `conmon` runs when the container exits, as long as the host runs. **At boot**, nothing
would start them: the unit **`podman-restart.service`** (shipped, not enabled) starts every container of
policy `always`:

```
systemctl enable podman-restart.service
```

The better way to run a service is to let **systemd** manage it (Quadlet: lab *Podman 3*); the restart
policy is the simple way, for a container started by hand.
""")
            + info_subtitle(tr("Image names"), tag="names")
            + tr("""
A **fully qualified** name says where the image lives: `registry/namespace/repository:tag`, or
`@sha256:<digest>` instead of the tag for an exact content. `docker.io/library/nginx:alpine` is the
official nginx image of Docker Hub; `localhost/name` is an image built or tagged locally without a
registry. A **short name** (`nginx`, `nginx:alpine`, `acme/tool`) leaves the registry out: Docker always
completes it with `docker.io`; Podman refuses to guess. An image of the store whose name matches is used
as it is; otherwise a short name is pulled only if `registries.conf` says how (an **alias**, or a list of
registries to search). Debian ships aliases for well-known images in
`/etc/containers/registries.conf.d/shortnames.conf` (`alpine`, `busybox`, `python`, `registry`... name
images of `docker.io`, `hello-world` one of `quay.io`; `nginx` and `redis` are not there). Otherwise:

```
Error: short-name "acme/tool" did not resolve to an alias and no unqualified-search registries are defined
```

The **digest** is the SHA-256 of the image's manifest (what a registry serves for a tag); the **id** of an
image in a store is the digest of its configuration (the JSON of its user, environment, labels...): a
manifest pushed again in another compression gets another digest, the configuration and the id stay.
""")
            + info_subtitle(tr("registries.conf: registries, aliases, mirrors"), tag="registries")
            + tr("""
`/etc/containers/registries.conf`, completed by the files of `/etc/containers/registries.conf.d/*.conf`
read in alphabetical order (a drop-in of your own leaves the packaged file alone), in TOML:

```toml
# a registry without TLS (plain HTTP): what --tls-verify=false does for one command
[[registry]]
location = "registry.example.com:5000"
insecure = true

# a mirror: the images of docker.io are first asked to another registry, under a namespace
[[registry]]
prefix = "docker.io"
location = "docker.io"

[[registry.mirror]]
location = "registry.example.com:5000/cache"
insecure = true

# short names
unqualified-search-registries = ["registry.example.com:5000"]   # searched in order (risky: see below)

[aliases]
"tool" = "registry.example.com:5000/acme/tool"                   # tool:1.2 = that repository, tag 1.2
```

- The files of `registries.conf.d` are read in alphabetical order, each one over the previous ones: an
  alias defined again in a later file replaces the first.
- A `[[registry]]` entry matches the references that begin with its `prefix` (its `location` when there
  is no prefix); `blocked = true` refuses them.
- The **mirrors** are tried first, in order, then the `location`: a pull of
  `docker.io/library/alpine:latest` above asks `registry.example.com:5000/cache/library/alpine:latest`
  first. A site uses one to save bandwidth, or because its machines cannot reach Docker Hub.
- **Searching** registries for a short name is a security risk (*name squatting*: the first registry
  that has an image of that name wins). **Aliases** name one image exactly: prefer them.
- `podman info` shows the result (section `registries`); `--tls-verify=false` on one command
  (`podman pull`, `push`, `login`, `skopeo`...) talks HTTP without the file.
""")
            + info_subtitle(tr("skopeo: images without pulling them"), tag="skopeo")
            + tr("""
**skopeo** works on images where they are, with no store and no container:

```
skopeo list-tags docker://registry.example.com:5000/acme/tool          # the tags of a repository
skopeo inspect docker://registry.example.com:5000/acme/tool:1.2        # digest, labels, layers, date...
skopeo inspect --config docker://...        # the configuration (converted to the OCI form)
skopeo inspect --raw docker://...           # the manifest as the registry serves it
skopeo copy docker://src/repo:tag docker://dst/repo:tag    # registry to registry, digest kept
skopeo copy docker://... oci-archive:/tmp/image.tar        # or dir:, docker-archive:, containers-storage:
```

The *transports* name where an image is: `docker://` (a registry), `containers-storage:` (a local store),
`oci-archive:` / `docker-archive:` (a tar file), `dir:` (a directory). `--tls-verify=false` (or
`--src-tls-verify` / `--dest-tls-verify` for a copy) allows plain HTTP. A `skopeo copy` from tag to tag
in the same registry only writes the manifest under the new tag: that is how an image is **promoted**
(`:stable`) without being rebuilt.
""")
            + info_subtitle(tr("Building and pushing images"), tag="build")
            + tr("""
`podman build` reads a `Containerfile` (or a `Dockerfile`: same syntax), with no daemon either (the build
library of Buildah is inside Podman):

```
podman build -t registry.example.com:5000/acme/app:0.9.0 /path/to/context
podman push registry.example.com:5000/acme/app:0.9.0
```

- `USER` sets the user of the process (a service should not run as root), `LABEL` adds metadata (keys
  of the form `org.opencontainers.image.version`), `EXPOSE` documents a port, `ENV` sets a variable;
- **two image formats**: Podman writes the **OCI** format by default, which has no `HEALTHCHECK` (a
  warning says it is ignored: `HEALTHCHECK is not supported for OCI image format and will be ignored.
  Must use docker format`); `--format docker` keeps it. The configuration of the pushed image shows it:
  `skopeo inspect --raw --config docker://...` (the raw form; `--config` alone converts to OCI and drops
  it).
""")
            + info_subtitle(tr("Trust: signed images and policy.json"), tag="trust")
            + tr("""
Who made the image you run? A registry only stores what was pushed to it. A **signature** binds an image
(its manifest digest) to a key: the policy of the machine decides which images need which signatures.
Podman and skopeo sign with **sigstore** keys:

```
skopeo generate-sigstore-key --output-prefix /etc/containers/keys/acme   # acme.private, acme.pub
podman push --sign-by-sigstore-private-key /etc/containers/keys/acme.private registry.example.com:5000/acme/app:0.9.0
```

The signature is stored in the registry next to the image, as a tag `sha256-<digest>.sig`, when the
configuration of the registry in `/etc/containers/registries.d/*.yaml` says so (needed to sign **and** to
verify; Debian does not ship the directory: create it):

```yaml
docker:
  registry.example.com:5000:
    use-sigstore-attachments: true
```

**`/etc/containers/policy.json`** says what may be pulled: a `default` requirement and, per transport,
per registry or namespace (the longest match wins), others:

```json
{
  "default": [{"type": "insecureAcceptAnything"}],
  "transports": {
    "docker": {
      "registry.example.com:5000/acme": [{
        "type": "sigstoreSigned",
        "keyPath": "/etc/containers/keys/acme.pub",
        "signedIdentity": {"type": "matchRepository"}
      }]
    }
  }
}
```

Types: `insecureAcceptAnything`, `reject`, `sigstoreSigned` (sigstore key), `signedBy` (GPG key).
`podman image trust show` sums it up. An image without a valid signature where one is required is
refused: `Source image rejected: A signature was required, but no signature exists`. A real key has a
passphrase (asked by both commands, or `--passphrase-file` / `--sign-passphrase-file`).
""")
            + info_subtitle(tr("Root's containers in user namespaces of their own"), tag="userns")
            + tr("""
By default, root in a rootful container **is** root of the host (uid 0), with the capabilities Podman
keeps (11 of the 41): an escape from the container is an escape as root. A **user namespace** gives the
container its own uids, mapped to unprivileged ids of the host: `0` inside is, say, `2000000` outside.

- `--userns=auto` gives each container a range of its own, taken from the ids that `/etc/subuid` and
  `/etc/subgid` give the user **`containers`** (a name, not an account), for example
  `containers:2147483647:2147483648`; `--userns=auto:size=3000` asks for 3000 ids. Without that entry:
  `not enough unused IDs in user namespace`.
- `/proc/<pid>/uid_map` of the process shows the mapping: `0 2000000 3000` = ids 0 to 2999 of the
  container are 2000000 to 2002999 of the host; `ps` shows the host's uid.

Hardening and limits (cgroups v2: the files `memory.max`, `pids.max`, `cpu.max` of the container's cgroup,
whose path is in `/proc/<pid>/cgroup`):

```
podman run -d --name job --userns=auto --cap-drop all --read-only \\
    --pids-limit 100 --memory 256m --cpus 0.5 alpine sleep infinity
```

`--cap-drop all` leaves no capability (`CapEff: 0000000000000000` in `/proc/<pid>/status`), `--read-only`
mounts the image read-only (`/tmp`, `/run` stay writable tmpfs).
""")
            + info_subtitle(tr("Moving images between hosts"), tag="scp")
            + tr("""
Without a registry: `podman save -o image.tar <image>` then `podman load -i image.tar` on the other host,
or in one step **`podman image scp`**, over SSH:

```
podman system connection add --identity /root/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman image scp localhost/app:1.0 web2::          # to root's store on web2
podman system connection list
```

A **connection** names a remote Podman (user, host, socket, key); stored in
`~/.config/containers/podman-connections.json`. `podman image scp` needs the key of the connection
(`--identity`): Podman's own SSH client does not read `~/.ssh/config`. The same connections drive a
remote Podman (`podman --connection web2 ps`, lab *Podman 3*).
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_lines(self) -> str:
        return "".join(f"{self.data.ip(m)} {m}\n" for m in MACHINES)

    def start_host(self, machine: str, memory: int, step: int = 1, fresh: bool = False):
        """The guest of *machine*, a Podman host with nothing in its stores yet."""
        start_podman_host(self, machine, getattr(self.data.ips, machine), hosts=self.hosts_lines(), memory=memory,
                          step=step, fresh=fresh)

    def set_client(self):
        set_net_config_entry(net_scheme=self, machine_name="client", nc_entry=self.net_config["client"])
        self.file("client", "/etc/hosts", "127.0.0.1 localhost\n" + self.hosts_lines())
        self.file("client", "/etc/resolv.conf", "")

    def seed_script(self) -> str:
        """Run on registry by initial: the images of the lab pushed to the registry, then removed from the
        local store (the students read them through the registry)."""
        d = self.data
        local = f"localhost:{d.registry_port}"
        push = "podman push -q --tls-verify=false"
        lines = ["set -e", "ctx=$(mktemp -d)"]

        def build(ref, labels):
            label_lines = "".join(f"LABEL {k}=\"{v}\"\\n" for k, v in labels.items())
            lines.append(f"printf 'FROM docker.io/library/alpine:latest\\n{label_lines}' > \"$ctx/Containerfile\"")
            lines.append(f"podman build -q -t {ref} \"$ctx\" >/dev/null && {push} {ref} && podman rmi -f {ref} "
                         ">/dev/null")

        build(f"{local}/{d.tool}:{d.tool_tag}", {"org.opencontainers.image.title": d.tool_repo,
                                                  VERSION_LABEL: d.tool_tag})
        for name in MIRROR_IMAGES:
            ref = f"{local}/{d.mirror_ns}/library/{name}:latest"
            lines.append(f"podman tag docker.io/library/{name}:latest {ref} && {push} {ref} && podman untag {ref} {ref}")
        for tag in d.catalog_tags:
            build(f"{local}/{d.catalog}:{tag}", {"org.opencontainers.image.title": d.catalog_repo,
                                                  REVISION_LABEL: d.revisions[tag]})
        ref = f"{local}/{d.rogue}:1"
        lines.append(f"podman tag docker.io/library/busybox:latest {ref} && {push} {ref} && podman untag {ref} {ref}")
        lines.append("rm -rf \"$ctx\"; echo SEED-OK")
        return "\n".join(lines) + "\n"

    def registry_unit(self) -> str:
        return ("[Unit]\nDescription=The lab registry\n\n[Container]\nImage=docker.io/library/registry:latest\n"
                f"ContainerName=registry\nPublishPort={self.data.registry_port}:5000\n"
                "Volume=registry-data:/var/lib/registry\n\n[Service]\nRestart=always\n\n"
                "[Install]\nWantedBy=multi-user.target\n")

    def start_registry(self, step: int = 1):
        d = self.data
        self.inside.cmd("registry", f"{LOAD_CMD} registry alpine busybox >/dev/null", step=step, timeout=120)
        self.inside.file("registry", "/etc/containers/systemd/registry.container", self.registry_unit(), step=step)
        self.inside.cmd("registry", f"systemctl daemon-reload && systemctl start {REGISTRY_UNIT} && "
                                    + wait_http_cmd(f"http://localhost:{d.registry_port}/v2/", 30), step=step, timeout=60)

    def set_host1(self, fresh: bool = False):
        """host1 as at the beginning: the images, the application of part 4, root's SSH key."""
        d = self.data
        self.start_host("host1", HOST_MEMORY, fresh=fresh)
        self.inside.cmd("host1", f"{LOAD_CMD} >/dev/null", timeout=180)
        self.inside.file("host1", f"{APP_DIR}/app.py", app_source())
        self.inside.file("host1", SSH_KEY, d.ssh_private, permissions=0o600)
        self.inside.file("host1", SSH_KEY + ".pub", d.ssh_public)
        self.inside.cmd("host1", "chmod 700 /root/.ssh")

    @sre_state(user_allowed=False)
    def initial(self):
        self.set_client()
        self.set_host1()
        # registry: the registry, the seed images, root's SSH key of host1 accepted
        self.start_host("registry", REGISTRY_MEMORY)
        self.start_registry()
        self.inside.file("registry", "/root/seed.sh", self.seed_script(), permissions=0o700)
        self.inside.cmd("registry", "sh /root/seed.sh; rm -f /root/seed.sh", timeout=180)
        self.inside.file("registry", "/root/.ssh/authorized_keys", self.data.ssh_public, permissions=0o600)
        self.inside.cmd("registry", "chmod 700 /root/.ssh")

    @sre_state(user_allowed=True, description=tr(
        "Loads the lab's images again into root's store of host1 and starts the registry (after a "
        "`podman system prune -a`, for example).",
        fr="Recharge les images du TP dans le stockage de root sur host1 et démarre le registre (après un `podman system prune -a`, par exemple)."))
    def restore_images(self):
        self.inside.cmd("host1", f"{LOAD_CMD} >/dev/null", timeout=180)
        self.start_registry()

    @sre_state(user_allowed=True, description=tr(
        "Start host1 again as at the beginning: everything you did on host1 is lost.",
        fr="Rend host1 telle qu'elle était au début : tout ce que vous avez fait sur host1 est perdu."))
    def restart_host1(self):
        self.set_host1(fresh=True)

    # one helper per part, used by its solve_ state and by final

    def _solve_part1(self):
        for command in sol_part1(self.data):
            self.inside.cmd("host1", command, allow_error=True, timeout=60)

    def _solve_part2(self):
        self.inside.file("host1", REGISTRIES_DROPIN, registries_dropin(self.data))
        for command in sol_part2(self.data):
            self.inside.cmd("host1", command, allow_error=True, timeout=60)

    def _solve_part3(self):
        self.inside.cmd("host1", sol_part3(self.data)[-1], allow_error=True, timeout=60)

    def _solve_part4(self):
        self.inside.file("host1", f"{APP_DIR}/Containerfile", containerfile(self.data))
        for command in sol_part4(self.data):
            self.inside.cmd("host1", command, allow_error=True, timeout=180)

    def _solve_part5(self):
        d = self.data
        for command in sol_part5_keys(d):
            self.inside.cmd("host1", command, allow_error=True)
        self.inside.file("host1", f"{REGISTRIES_D}/lab.yaml", registries_d_file(d))
        for command in sol_part5_push(d):
            self.inside.cmd("host1", command, allow_error=True, timeout=60)
        self.inside.file("host1", POLICY, policy(d))

    def _solve_part6(self):
        for command in sol_part6(self.data):
            self.inside.cmd("host1", command, allow_error=True, timeout=60)

    def _solve_bonus(self):
        for command in sol_bonus(self.data):
            self.inside.cmd("host1", command, allow_error=True, timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the container web, restarted at boot)",
                                                  fr="Partie 1 : solution (le conteneur web, relancé au démarrage)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (registries.conf and the container tool)",
                                                  fr="Partie 2 : solution (registries.conf et le conteneur tool)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the copy to stable; the answers)",
                                                  fr="Partie 3 : solution (la copie vers stable ; les réponses)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the application built and pushed)",
                                                  fr="Partie 4 : solution (l'application construite et poussée)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the key, the signed image, the policy)",
                                                  fr="Partie 5 : solution (la clé, l'image signée, la politique)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the range of containers, sandbox)",
                                                  fr="Partie 6 : solution (la plage de containers, sandbox)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the image copied to registry)",
                                                  fr="Bonus : solution (l'image copiée vers registry)"))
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


def registry_entry(registries: dict, registry: str) -> dict:
    """The entry of the ``registries`` of ``podman info`` (by prefix) that serves *registry* as a whole, ``{}`` when
    none does.  Podman takes the longest prefix a name begins with, up to a ``:`` or a ``/``: ``registry`` covers
    ``registry:5000``, ``registr`` does not.  What follows the prefix is added to the location, which must give the
    same registry back."""
    prefixes = [p for p, e in registries.items()
                if isinstance(e, dict) and (registry + '/').startswith((p + ':', p + '/'))]
    prefix = max(prefixes, key=len, default=None)
    if prefix is None or f"{registries[prefix].get('Location')}{registry[len(prefix):]}" != registry:
        return {}
    return registries[prefix]


def _norm(value) -> str:
    return str(value or '').strip()


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        reg = d.registry

        def run(machine, command, timeout=60):
            return host_test(self, machine, command, timeout=timeout)

        # -- every test first (no short circuit: the commands are the same on every pass) --
        host = parse_snapshot(run("host1", snapshot_cmd(), timeout=90))
        files = parse_files(run("host1", files_cmd(["/etc/containers/registries.conf.d/*.conf", POLICY,
                                                    f"{REGISTRIES_D}/*.yaml", SUBUID, SUBGID, CONNECTIONS])))
        units = parse_units(run("host1", units_cmd(["podman-restart.service"])))
        pull_alias = parse_scratch_pull(run("host1", scratch_pull_cmd(f"{d.alias}:{d.tool_tag}", open_policy=True)))
        pull_mirror = parse_scratch_pull(run("host1", scratch_pull_cmd(f"docker.io/library/{d.mirror_image}:latest",
                                                                       open_policy=True)))
        pull_signed = parse_scratch_pull(run("host1", scratch_pull_cmd(d.ref(d.signed, d.signed_tag), insecure=True)))
        pull_rogue = parse_scratch_pull(run("host1", scratch_pull_cmd(d.ref(d.rogue, "1"), insecure=True)))
        pull_other = parse_scratch_pull(run("host1", scratch_pull_cmd(d.ref(d.tool, d.tool_tag), insecure=True)))
        registry = parse_registry(run("registry", registry_cmd(
            d.registry_port, repositories=[d.catalog, d.signed],
            refs=[f"{d.tool}:{d.tool_tag}", f"{d.mirror_ns}/library/{d.mirror_image}:latest",
                  f"{d.catalog}:{d.catalog_tag}", f"{d.catalog}:stable", f"{d.app}:{d.app_tag}",
                  f"{d.signed}:{d.signed_tag}"])))
        registry_store = parse_snapshot(run("registry", snapshot_cmd(), timeout=90))
        page = parse_reply(*self.test("client", request_cmd(f"http://host1:{d.web_port}/", max_time=5),
                                      timeout=20, allow_error=True))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Podman 1: this session"),
            hash="47f4e9f98a571cf5",
            description=tr("""
Three machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `host1` | {host1} | your Podman host: every part is done there, as root |
| `registry` | {registry_ip} | the lab registry, `{registry}` (plain HTTP, no TLS); given |
| `client` | {client} | a client of the network, to test what host1 publishes |

The values of your session:

| what | value | part |
|---|---|---|
| port of `web` / page | {web_port} / `{token}` | 1 |
| short name / image it names | `{alias}` / `{registry}/{tool}` (tag `{tool_tag}`) | 2 |
| namespace of the mirror of docker.io | `{registry}/{mirror_ns}` | 2 |
| repository of part 3 | `{registry}/{catalog}` | 3 |
| image to build | `{registry}/{app}:{app_tag}` | 4 |
| namespace to sign / signed image | `{registry}/{secure_ns}` / `{signed}:{signed_tag}` | 5 |
| ids of `containers` / size of the namespace | `{start}`, `{count}` ids / `{size}` | 6 |
| limits of `sandbox` | {pids} processes, {memory} MiB | 6 |
| image to copy to registry | `{bonus}` | bonus |

**How to work.** The machines have no Internet access: the Docker Hub images of the lab are already in
root's store on host1 (`podman images`; `docker.io/library/nginx:alpine`, `python:alpine`, `alpine:latest`,
`busybox:latest`, `redis:alpine`); the others come from the lab registry. Until you have done part 2, give
`--tls-verify=false` to every command that talks to the registry. The parts are independent: do them in
any order; a part done gives all its points. If you remove the images, the state *restore_images* loads
them again.

`host1` has a **kernel of its own**: you may `reboot` it, to see what comes back by itself (about ten seconds; the
terminal comes back alone, and the containers that nothing starts at boot stay stopped: `podman start`). The state
*restart_host1* gives host1 back as it was at the beginning: what you did there is lost.

**What the evaluation does.** It reads root's store of host1 (`podman inspect` of everything), its
configuration files and units, and **pulls into empty, temporary stores** (your short name, an image of
docker.io, the signed and unsigned images): what your configuration makes of them, without touching your
store. It reads what the registry holds with skopeo, and asks the page of `web` from `client`.
""").format(net=d.nets.lan, host1=d.ip("host1"), registry_ip=d.ip("registry"), client=d.ip("client"),
            registry=reg, web_port=d.web_port, token=d.token, alias=d.alias, tool=d.tool, tool_tag=d.tool_tag,
            mirror_ns=d.mirror_ns, catalog=d.catalog, app=d.app, app_tag=d.app_tag, secure_ns=d.secure_ns,
            signed=d.signed, signed_tag=d.signed_tag, start=d.userns_start, count=d.userns_count,
            size=d.userns_size, pids=d.pids_limit, memory=d.memory_mb, bonus=d.bonus_image)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(90 + 6, the typed answers through the cheat answers); `solve_part1` to `solve_part6` and `solve_bonus`
apply one part each. `initial` pushed to the registry: `{tool}:{tool_tag}`, the mirror copies
`{mirror_ns}/library/alpine:latest` and `busybox:latest`, the catalog `{catalog}` ({ntags} tags), the
unsigned `{rogue}:1`. host1 and registry are User Mode Linux guests (`lib/uml.py`): no privileged machine.
""").format(tool=d.tool, tool_tag=d.tool_tag, mirror_ns=d.mirror_ns, catalog=d.catalog,
            ntags=len(d.catalog_tags), rogue=d.rogue)),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A container without a daemon"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A container without a daemon"),
            hash="08f59896bd5e2397",
            description=tr("""
Sections @@ref:podman@@, @@ref:run@@ and @@ref:restart@@. On `host1`:

1. Write a page `{site}/index.html` whose content is the word `{token}`.
2. Start a container `web` from `docker.io/library/nginx:alpine` that publishes port **{port}** of
   host1 (nginx listens on port 80) and serves `{site}` as `{root}`, **read-only**.
3. It must come back by itself: restart policy `always`, and started again at boot. Check from
   `client`: `curl http://host1:{port}/`.

Then look at the processes: who is the parent of nginx's main process, and the parent of that one?
""").format(site=SITE_DIR, token=d.token, port=d.web_port, root=NGINX_ROOT)
            + hint(tr("""
**Hint 1.** The options that publish a port and mount a directory read-only are in section @@ref:run@@; the restart
policy, and what starts the containers at boot, in section @@ref:restart@@; the program that stays behind
each container in section @@ref:podman@@.
"""))
            + hint(tr("""
**Hint 2.**

- Both options read from left to right: host first, container second (`-p host:container`,
  `-v host directory:{root}:ro`).
- The policy `always` is not enough at boot: without a daemon, a systemd unit of host1 must be enabled too.
- The options of a container do not change once it exists, and a second `podman run` answers that the name
  `web` is already in use: `podman rm -f web`, then run the corrected command.
- `403 Forbidden` from nginx: the directory is mounted but holds no `index.html`.
- `ps -ef --forest` draws the tree of the processes; the third column is the pid of the parent.
""").format(root=NGINX_ROOT), level=2)
            + hint(tr("""
**Hint 3.** On `host1`:

```
{code}
```

then `curl http://host1:{port}/` on `client`, and `ps -ef --forest` on `host1`.
""").format(code="\n".join(sol_part1(d)), port=d.web_port), level=3)
            + instructor(tr("""
**Solution.**
{code}
`ps -ef --forest` shows `conmon` (parent: pid 1) above nginx: no daemon.
""").format(code=_code(sol_part1(d)))),
        )
        web = host.container("web")
        web_ok = web is not None
        mount = mount_at(web, NGINX_ROOT)
        self.add_grade_element(title=no_tr("web_running"), max_grade=2, grade_part=part1,
                               grade=2 * int(running(web)), description=tr("the container web runs"))
        self.add_grade_element(title=no_tr("web_port"), max_grade=2, grade_part=part1,
                               grade=2 * int(d.web_port in published(web, 80)),
                               description=tr("web publishes its port 80 on the port asked"))
        self.add_grade_element(title=no_tr("web_mount"), max_grade=2, grade_part=part1,
                               grade=2 * int(bool(mount) and _norm(mount.get('Source')).rstrip('/') == SITE_DIR
                                             and mount.get('RW') is False),
                               description=tr("the site directory mounted read-only"))
        self.add_grade_element(title=no_tr("web_page"), max_grade=4, grade_part=part1,
                               grade=4 * int(web_ok and page.code == 200 and page.body.strip() == d.token),
                               description=tr("client gets the page of web"))
        self.add_grade_element(title=no_tr("web_restart_policy"), max_grade=2, grade_part=part1,
                               grade=2 * int(restart_policy(web) == "always"),
                               description=tr("restart policy always"))
        restart_unit = units.get("podman-restart.service") or {}
        self.add_grade_element(title=no_tr("podman_restart_enabled"), max_grade=2, grade_part=part1,
                               grade=2 * int(web_ok and restart_policy(web) == "always"
                                             and restart_unit.get("UnitFileState") == "enabled"),
                               description=tr("podman-restart.service enabled"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — registries.conf: a registry, an alias, a mirror"))
        self.question_dummy(
            section=self.section(0),
            title=tr("registries.conf: a registry, an alias, a mirror"),
            hash="fcd8e9088af1e0c8",
            description=tr("""
Sections @@ref:names@@ and @@ref:registries@@. In a file of your own in
`/etc/containers/registries.conf.d/` on `host1`:

1. The registry `{registry}` talks plain HTTP: no `--tls-verify=false` should be needed any more.
2. The short name `{alias}` must name the repository `{registry}/{tool}`: `podman pull {alias}:{tag}`
   works.
3. The images of `docker.io` come from the mirror `{registry}/{mirror_ns}` (the lab has no Internet
   access): `podman pull docker.io/library/alpine:latest` works through it.

Then start a container named `tool` from the short name `{alias}:{tag}` (it may stop at once: run
`cat /etc/os-release` in it, for example). `podman info` shows your registries.
""").format(registry=reg, alias=d.alias, tool=d.tool, tag=d.tool_tag, mirror_ns=d.mirror_ns)
            + hint(tr("""
**Hint 1.** The example of section @@ref:registries@@ has every piece you need: a registry without TLS, a mirror, an
alias. What a short name is, and when Podman refuses it, is in section @@ref:names@@.
"""))
            + hint(tr("""
**Hint 2.**

- `http: server gave HTTP response to HTTPS client`: no entry for `{registry}` says `insecure = true`. The
  mirror needs that line too, for itself, even when the registry already has it.
- `[[registry.mirror]]` belongs to the `[[registry]]` written just before it: put it right after the one
  of `docker.io`.
- The alias names a repository, without a tag (`must not contain tag`): the tag is the one you type after
  the short name.
- Run `podman info` after each change: it shows your registries, or the file and the line of the error.
""").format(registry=reg), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{dropin}`:

```toml
{conf}```

then:

```
{code}
```
""").format(dropin=REGISTRIES_DROPIN, conf=registries_dropin(d), code="\n".join(sol_part2(d))), level=3)
            + instructor(tr("""
**Solution.** `{dropin}`:

```toml
{conf}
```
then
{code}
""").format(dropin=REGISTRIES_DROPIN, conf=registries_dropin(d).rstrip(), code=_code(sol_part2(d)))),
        )
        tool_image = registry.image(f"{d.tool}:{d.tool_tag}")
        mirror_image = registry.image(f"{d.mirror_ns}/library/{d.mirror_image}:latest")
        entry = registry_entry(host.registries or {}, reg)
        self.add_grade_element(title=no_tr("registry_insecure"), max_grade=2, grade_part=part2,
                               grade=2 * int(entry.get("Insecure") is True),
                               description=tr("the lab registry marked insecure (plain HTTP)"))
        self.add_grade_element(title=no_tr("alias_pull"), max_grade=5, grade_part=part2,
                               grade=5 * int(pull_alias.ok and same_image(pull_alias.image_id,
                                                                          (tool_image or {}).get("config_digest"))),
                               description=tr("the short name pulls the image of the lab registry"))
        self.add_grade_element(title=no_tr("mirror_pull"), max_grade=5, grade_part=part2,
                               grade=5 * int(pull_mirror.ok and same_image(pull_mirror.image_id,
                                                                           (mirror_image or {}).get("config_digest"))),
                               description=tr("an image of docker.io comes from the mirror"))
        tool = host.container("tool")
        short = f"{d.alias}:{d.tool_tag}"
        self.add_grade_element(title=no_tr("tool_container"), max_grade=4, grade_part=part2,
                               grade=4 * int(tool is not None and short in create_command(tool)
                                             and same_image(_norm(tool.get("Image")),
                                                            (tool_image or {}).get("config_digest"))),
                               description=tr("the container tool, from the short name"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — skopeo: images where they are"))
        q3_answers = {"tag_count": str(len(d.catalog_tags)), "revision": d.revisions[d.catalog_tag]}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("skopeo: images where they are"),
            hash="cddf8d8b10611e08",
            description=tr("""
Section @@ref:skopeo@@. The repository `{registry}/{catalog}` holds several versions of an image. With
skopeo, from `host1` (no `podman pull`):

1. Count its tags.
2. Read the label `{label}` of the tag `{tag}`.
3. Promote that tag: the tag `stable` of the same repository must name exactly the same image (the same
   manifest digest), copied registry to registry.
""").format(registry=reg, catalog=d.catalog, label=REVISION_LABEL, tag=d.catalog_tag)
            + hint(tr("""
**Hint 1.** The three commands you need are in the list of section @@ref:skopeo@@, with the options that allow plain
HTTP: they are not the same for a copy.
"""))
            + hint(tr("""
**Hint 2.**

- An image of a registry is written `docker://{catalog}` for skopeo: without `docker://`, it answers
  `does not specify a transport` or `unknown transport`.
- `http: server gave HTTP response to HTTPS client`: the option for plain HTTP is missing. A copy has
  two, one for the source and one for the destination.
- Count the tags **before** the copy: afterwards the list holds `stable` too.
- To check the copy, compare the `Digest` that `skopeo inspect` shows for both tags.
""").format(catalog=d.ref(d.catalog, "TAG")), level=2)
            + hint(tr("""
**Hint 3.** On `host1`:

```
{code}
```

The first command lists the tags, the second shows the labels, the third makes the copy.
""").format(code="\n".join(sol_part3(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The repository holds {count} tags before the copy ({tags}); the revision of `{tag}` is `{revision}`.
""").format(code=_code(sol_part3(d)), count=len(d.catalog_tags), tags=", ".join(d.catalog_tags),
            tag=d.catalog_tag, revision=d.revisions[d.catalog_tag]))
            + tr("""
**Questions.**

- the number of tags of the repository, not counting `stable`: @@{tag_count:[0-9]*}@@
- the value of the label: @@{revision:[0-9A-Za-z._-]*}@@
""")
            + hint(tr("""
**Hint 1.** The number is the length of the list `Tags` printed by `skopeo list-tags`; the label is the line
`{label}` of `Labels` in what `skopeo inspect` prints for the tag `{tag}`.
""").format(label=REVISION_LABEL, tag=d.catalog_tag)),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        source = registry.image(f"{d.catalog}:{d.catalog_tag}")
        stable = registry.image(f"{d.catalog}:stable")
        self.add_grade_element(title=no_tr("answer_tag_count"), max_grade=3, grade_part=part3,
                               grade=3 * int(_norm(q3.get("tag_count")) == str(len(d.catalog_tags))),
                               description=tr("the number of tags"))
        self.add_grade_element(title=no_tr("answer_revision"), max_grade=3, grade_part=part3,
                               grade=3 * int(_norm(q3.get("revision")) == d.revisions[d.catalog_tag]),
                               description=tr("the revision label"))
        self.add_grade_element(title=no_tr("stable_tag"), max_grade=2, grade_part=part3,
                               grade=2 * int(stable is not None), description=tr("the tag stable exists"))
        self.add_grade_element(title=no_tr("stable_same_digest"), max_grade=6, grade_part=part3,
                               grade=6 * int(bool(stable and source) and stable.get("digest") == source.get("digest")),
                               description=tr("stable names the same manifest as the tag promoted"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Building and pushing an image"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Building and pushing an image"),
            hash="055c751e89841e23",
            description=tr("""
Section @@ref:build@@. `{app_dir}/app.py` on `host1` is a small web application (Python 3, standard library
only, listens on port {port}, answers `GET /health` with 200 when it works). Write
`{app_dir}/Containerfile` and build the image `{image}`:

- from `docker.io/library/python:alpine`, the application in `/app/app.py`, started by
  `python3 /app/app.py`;
- run by a user that is **not root**;
- the environment variable `APP_VERSION={tag}` (the application shows it) and the label
  `{label}` = `{tag}`;
- port {port} declared; a **health check** that asks `http://127.0.0.1:{port}/health`, kept in the
  image.

Push it to the lab registry, then check its configuration there with skopeo.
""").format(app_dir=APP_DIR, port=APP_PORT, image=d.ref(d.app, d.app_tag), tag=d.app_tag, label=VERSION_LABEL)
            + hint(tr("""
**Hint 1.** The instructions of a `Containerfile`, the two image formats and what each keeps are in section
@@ref:build@@, with the command that shows the configuration of a pushed image.
"""))
            + hint(tr("""
**Hint 2.**

- The image is an Alpine: a user is made there with `adduser -D`, in a `RUN` line. `USER` alone creates
  nobody (`unable to find user` when the container starts).
- The health check runs inside the container: use a command the image has. `wget` is there, `curl` is not.
- `HEALTHCHECK is not supported for OCI image format and will be ignored` at the build: ask for the other
  format, then build and push again.
- The path of `COPY` starts from the directory given to `podman build`, here `{app_dir}`.
- `skopeo inspect --tls-verify=false --raw --config docker://{image}` must show `User`, `Env`, `Labels`,
  `ExposedPorts` and `Healthcheck`.
""").format(app_dir=APP_DIR, image=d.ref(d.app, d.app_tag)), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in `{app_dir}/Containerfile`:

```dockerfile
{containerfile}```

then:

```
{code}
```
""").format(app_dir=APP_DIR, containerfile=containerfile(d), code="\n".join(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.** `{app_dir}/Containerfile`:

```dockerfile
{containerfile}
```
{code}
Without `--format docker` the health check is dropped (OCI format: a warning at the build).
""").format(app_dir=APP_DIR, containerfile=containerfile(d).rstrip(), code=_code(sol_part4(d)))),
        )
        app_ref = f"{d.app}:{d.app_tag}"
        app_image = registry.image(app_ref)
        config = registry.config(app_ref)
        user = _norm(config.get("User"))
        env_list = [str(x) for x in config.get("Env") or []]
        check = (config.get("Healthcheck") or {}).get("Test") or []
        self.add_grade_element(title=no_tr("app_pushed"), max_grade=3, grade_part=part4,
                               grade=3 * int(app_image is not None), description=tr("the image is in the registry"))
        self.add_grade_element(title=no_tr("app_label"), max_grade=2, grade_part=part4,
                               grade=2 * int(registry.labels(app_ref).get(VERSION_LABEL) == d.app_tag),
                               description=tr("the version label"))
        self.add_grade_element(title=no_tr("app_user"), max_grade=3, grade_part=part4,
                               grade=3 * int(app_image is not None and user not in ("", "root", "0")
                                             and not user.startswith(("0:", "root:"))),
                               description=tr("a user that is not root"))
        self.add_grade_element(title=no_tr("app_env"), max_grade=2, grade_part=part4,
                               grade=2 * int(f"APP_VERSION={d.app_tag}" in env_list),
                               description=tr("the variable APP_VERSION"))
        self.add_grade_element(title=no_tr("app_port"), max_grade=2, grade_part=part4,
                               grade=2 * int(f"{APP_PORT}/tcp" in (config.get("ExposedPorts") or {})),
                               description=tr("the port declared"))
        self.add_grade_element(title=no_tr("app_healthcheck"), max_grade=4, grade_part=part4,
                               grade=4 * int(any("/health" in str(x) for x in check)),
                               description=tr("the health check kept in the image"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Signed images"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Signed images"),
            hash="739da08ee059de44",
            description=tr("""
Section @@ref:trust@@. Your team wants `host1` to run only signed images from the namespace
`{registry}/{ns}` of the lab registry; the other images stay accepted. On `host1`:

1. Make a sigstore key pair in `{keys}/` (an empty passphrase will do for the lab).
2. Make the signatures of `{registry}` stored in the registry, as tags.
3. Push `docker.io/library/alpine:latest` as `{signed}`, **signed** with your key.
4. Require a valid signature by your key for `{registry}/{ns}` in `{policy}`.

The image `{rogue}` of the registry is not signed: it must now be refused.
""").format(registry=reg, ns=d.secure_ns, keys=KEYS_DIR, signed=d.ref(d.signed, d.signed_tag),
            policy=POLICY, rogue=d.ref(d.rogue, "1"))
            + hint(tr("""
**Hint 1.** Section @@ref:trust@@ has the four pieces, in the order of the task: the key pair, the file of
`registries.d`, the signed push, the policy. The signing options are those of `podman push`.
"""))
            + hint(tr("""
**Hint 2.**

- Neither `{keys}` nor `{registries_d}` exists: create them first.
- Write the file of `{registries_d}` **before** the push: without it the image is pushed but not its signature
  (`writing sigstore attachments is disabled by configuration`).
- `/dev/null` as the passphrase file is an empty passphrase: give it to both commands, the one that makes
  the key and the one that signs.
- In `{policy}`, keep the `default` and add the namespace `{ns}`, without an image name. One comma too
  many, and every pull stops with `invalid policy in "{policy}"`.
- Test both ways, with `podman pull --tls-verify=false`: your image is accepted, the unsigned one refused.
""").format(keys=KEYS_DIR, registries_d=REGISTRIES_D, ns=f"{reg}/{d.secure_ns}", policy=POLICY), level=2)
            + hint(tr("""
**Hint 3.** On `host1`, in this order:

```
{keys}
```

`{registries_d}/lab.yaml`:

```yaml
{yaml}```

the signed push:

```
{push}
```

and the whole of `{policy}`:

```json
{policy_text}```
""").format(keys="\n".join(sol_part5_keys(d)), registries_d=REGISTRIES_D, yaml=registries_d_file(d),
                  push="\n".join(sol_part5_push(d)), policy=POLICY, policy_text=policy(d)), level=3)
            + instructor(tr("""
**Solution.**
{keys}
`{registries_d}/lab.yaml`:

```yaml
{registries_d_file}
```
{push}
`{policy}`:

```json
{policy_text}
```
`podman pull --tls-verify=false {rogue}` now fails: `Source image rejected: A signature was required,
but no signature exists`.
""").format(keys=_code(sol_part5_keys(d)), registries_d=REGISTRIES_D,
            registries_d_file=registries_d_file(d).rstrip(), push=_code(sol_part5_push(d)), policy=POLICY,
            policy_text=policy(d).rstrip(), rogue=d.ref(d.rogue, "1"))),
        )
        signed_ref = f"{d.signed}:{d.signed_tag}"
        refused = pull_rogue.refused_unsigned
        self.add_grade_element(title=no_tr("signature_stored"), max_grade=4, grade_part=part5,
                               grade=4 * int(registry.signed(signed_ref)),
                               description=tr("the image is signed, the signature in the registry"))
        self.add_grade_element(title=no_tr("unsigned_refused"), max_grade=6, grade_part=part5,
                               grade=6 * int(refused), description=tr("the unsigned image is refused"))
        self.add_grade_element(title=no_tr("signed_accepted"), max_grade=4, grade_part=part5,
                               grade=4 * int(refused and pull_signed.ok),
                               description=tr("the signed image is accepted"))
        self.add_grade_element(title=no_tr("others_accepted"), max_grade=2, grade_part=part5,
                               grade=2 * int(refused and pull_other.ok),
                               description=tr("the images of other namespaces are still accepted"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Root's containers in user namespaces"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Root's containers in user namespaces"),
            hash="1e26460e0aef1595",
            description=tr("""
Section @@ref:userns@@. On `host1`:

1. Give the user `containers` the {count} subordinate uids and gids starting at {start}.
2. Start a container `sandbox` (`docker.io/library/alpine:latest`, command `sleep infinity`) in a user
   namespace of its own of **{size}** ids taken from them, with no capability, its image read-only, at
   most **{pids}** processes and **{memory} MiB** of memory.

Look at `/proc/<pid>/uid_map` of its process (`podman inspect -f '{{{{.State.Pid}}}}' sandbox`) and at
`ps`: which uid of host1 runs `sleep`?
""").format(count=d.userns_count, start=d.userns_start, size=d.userns_size, pids=d.pids_limit,
            memory=d.memory_mb)
            + hint(tr("""
**Hint 1.** The entry of `containers`, `--userns=auto` with a size, and the options that harden and limit a container
are in section @@ref:userns@@.
"""))
            + hint(tr("""
**Hint 2.**

- The same line goes into `{subuid}` **and** `{subgid}`: name, first id, number of ids. `usermod` cannot
  write it, since `containers` is not an account: add it yourself.
- `not enough unused IDs in user namespace`: that line is missing in one of the two files, which the
  message above it names.
- Everything is chosen when the container is created: to correct an option, `podman rm -f sandbox` and
  start again.
- To check: the third number of `uid_map` is {size}, and the line `CapEff` of `/proc/<pid>/status` holds
  zeros only.
""").format(subuid=SUBUID, subgid=SUBGID, size=d.userns_size), level=2)
            + hint(tr("""
**Hint 3.** On `host1`:

```
{code}
```
""").format(code="\n".join(sol_part6(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
`uid_map` reads `0 <first id> {size}`, the first id taken in the range of `containers`; `ps` shows it.
""").format(code=_code(sol_part6(d)), size=d.userns_size)),
        )
        expected = (d.userns_start, d.userns_count)
        ranges_ok = (expected in subid_entries(files.get(SUBUID, ''), "containers")
                     and expected in subid_entries(files.get(SUBGID, ''), "containers"))
        sandbox = host.container("sandbox")
        proc = host.proc(sandbox)
        inside, outside, count = proc.first_map if proc else (0, 0, 0)
        auto_ok = (running(sandbox) and inside == 0 and count == d.userns_size
                   and d.userns_start <= outside and outside + count <= d.userns_start + d.userns_count)
        self.add_grade_element(title=no_tr("containers_range"), max_grade=3, grade_part=part6,
                               grade=3 * int(ranges_ok), description=tr("the ids of containers in subuid and subgid"))
        self.add_grade_element(title=no_tr("sandbox_userns"), max_grade=4, grade_part=part6,
                               grade=4 * int(auto_ok and bool(id_maps(sandbox))),
                               description=tr("sandbox in a user namespace of its own, of the size asked"))
        self.add_grade_element(title=no_tr("sandbox_caps"), max_grade=2, grade_part=part6,
                               grade=2 * int(auto_ok and proc.cap_eff == 0),
                               description=tr("no capability"))
        self.add_grade_element(title=no_tr("sandbox_read_only"), max_grade=2, grade_part=part6,
                               grade=2 * int(auto_ok and (sandbox.get("HostConfig") or {}).get("ReadonlyRootfs") is True),
                               description=tr("the image read-only"))
        self.add_grade_element(title=no_tr("sandbox_pids"), max_grade=2, grade_part=part6,
                               grade=2 * int(auto_ok and proc.pids_max == str(d.pids_limit)),
                               description=tr("the limit of processes"))
        self.add_grade_element(title=no_tr("sandbox_memory"), max_grade=1, grade_part=part6,
                               grade=int(auto_ok and proc.memory_max == str(d.memory_mb * 1024 * 1024)),
                               description=tr("the limit of memory"))

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — An image moved to another host"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: an image moved to another host"),
            hash="b4984644a9b54866",
            description=tr("""
Section @@ref:scp@@. Tag `docker.io/library/alpine:latest` as `{image}` on `host1`, then copy it into
root's store on `registry` **over SSH, without the registry**. root of host1 has a key (`{key}`) that root
of registry accepts.
""").format(image=d.bonus_image, key=SSH_KEY)
            + hint(tr("""
**Hint 1.** `podman image scp`, and the connection it needs, are in section @@ref:scp@@.
"""))
            + hint(tr("""
**Hint 2.**

- `ssh: handshake failed`: Podman does not look for your key by itself. Name it in a connection
  (`--identity {key}`), and copy to that connection.
- The destination is the name of the connection followed by **two** colons; with one, Podman answers
  `$SUDO_USER must be defined`.
- Check with `podman images` on `registry`: the name and the tag must be there.
""").format(key=SSH_KEY), level=2)
            + hint(tr("""
**Hint 3.** On `host1`:

```
{code}
```
""").format(code="\n".join(sol_bonus(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
Without `--identity`, `podman image scp root@registry::` fails (`ssh: handshake failed`).
""").format(code=_code(sol_bonus(d)))),
        )
        shipped = registry_store.image(d.bonus_image) is not None
        connections = files.get(CONNECTIONS, '')
        self.add_grade_element(title=no_tr("image_copied"), max_grade=4, grade_part=bonus, bonus=True,
                               grade=4 * int(shipped), description=tr("the image is in root's store on registry"))
        self.add_grade_element(title=no_tr("connection"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(shipped and "@registry" in connections),
                               description=tr("a connection of host1 to registry"))


_TRANSLATIONS = {'fr': {
    "Podman: containers without a daemon, registries and images": "Podman : conteneurs sans démon, registres et images",
    "**Contents**\n": """**Sommaire**
""",
    "Podman: containers without a daemon": "Podman : des conteneurs sans démon",
    """
**Podman** runs OCI containers, as Docker does, and its command line is Docker's (`podman run`, `ps`,
`logs`, `exec`, `build`, `push`...): `alias docker=podman` works for most uses. The difference is the
architecture: **there is no daemon**. Each `podman` command is a program that does its work and exits:

- the images and containers are files of a **store** (`containers/storage`): `/var/lib/containers/storage`
  for root, `~/.local/share/containers/storage` for a user (Podman runs **rootless** too: lab *Podman 2*);
- to start a container, `podman` prepares it and calls an **OCI runtime** (`crun` or `runc`), which makes
  the namespaces and cgroups and starts the process; a small monitor, **`conmon`**, stays behind as the
  parent of the container: it keeps its terminal and logs, waits for it and records its exit code;
- nothing else runs: no socket to protect, nothing that all containers die with. `podman ps` reads the
  store; `ps -ef` shows each `conmon` with the process of its container below it.

The settings are in `/etc/containers/` (system) and `~/.config/containers/` (a user): `containers.conf`
(engine), `storage.conf` (store), `registries.conf` (registries, @@ref:registries@@), `policy.json`
(trust, @@ref:trust@@).
""": """
**Podman** exécute des conteneurs OCI, comme Docker, et sa ligne de commande est celle de Docker (`podman run`, `ps`,
`logs`, `exec`, `build`, `push`...) : `alias docker=podman` suffit pour la plupart des usages. La différence est
l'architecture : **il n'y a pas de démon**. Chaque commande `podman` est un programme qui fait son travail et se
termine :

- les images et les conteneurs sont des fichiers d'un **stockage** (`containers/storage`) : `/var/lib/containers/storage`
  pour root, `~/.local/share/containers/storage` pour un utilisateur (Podman fonctionne aussi en **rootless** : TP *Podman 2*) ;
- pour démarrer un conteneur, `podman` le prépare et appelle un **runtime OCI** (`crun` ou `runc`), qui crée
  les espaces de noms et les cgroups et lance le processus ; un petit moniteur, **`conmon`**, reste derrière comme
  parent du conteneur : il garde son terminal et ses journaux, l'attend et enregistre son code de sortie ;
- rien d'autre ne tourne : pas de socket à protéger, aucun processus dont la mort emporterait tous les conteneurs.
  `podman ps` lit le stockage ; `ps -ef` montre chaque `conmon` avec, en dessous, le processus de son conteneur.

Les réglages sont dans `/etc/containers/` (système) et `~/.config/containers/` (un utilisateur) : `containers.conf`
(moteur), `storage.conf` (stockage), `registries.conf` (registres, @@ref:registries@@), `policy.json`
(confiance, @@ref:trust@@).
""",
    "Running containers": "Exécuter des conteneurs",
    """
```
podman run -d --name web -p 8080:80 -v /srv/site:/usr/share/nginx/html:ro docker.io/library/nginx:alpine
podman ps -a                          # the containers (-a: the stopped ones too)
podman logs web; podman exec -it web sh
podman inspect web                    # everything, in JSON (--format '{{.State.Pid}}')
podman stop web; podman rm web        # podman rm -f: both
```

- `-p host:container` publishes a port: Podman (its network tool, **netavark**) writes the NAT rules,
  in nftables here (`nft list ruleset`);
- `-v source:destination[:options]` bind-mounts a directory of the host; `ro` makes it read-only
  (`:Z` / `:z`, SELinux labels, mean nothing on Debian);
- the process of a container is an ordinary process of the host: `ps` shows it with its uid **as the
  host names it** (the nginx workers of Alpine run as uid 101: `ps` prints the number when no account of the host
  has it).
""": """
```
podman run -d --name web -p 8080:80 -v /srv/site:/usr/share/nginx/html:ro docker.io/library/nginx:alpine
podman ps -a                          # les conteneurs (-a : aussi ceux qui sont arrêtés)
podman logs web; podman exec -it web sh
podman inspect web                    # tout, en JSON (--format '{{.State.Pid}}')
podman stop web; podman rm web        # podman rm -f : les deux
```

- `-p hôte:conteneur` publie un port : Podman (son outil réseau, **netavark**) écrit les règles de NAT,
  ici en nftables (`nft list ruleset`) ;
- `-v source:destination[:options]` monte un répertoire de l'hôte (*bind mount*) ; `ro` le met en lecture seule
  (`:Z` / `:z`, les étiquettes SELinux, ne signifient rien sous Debian) ;
- le processus d'un conteneur est un processus ordinaire de l'hôte : `ps` l'affiche avec son uid **tel que
  l'hôte le nomme** (les workers nginx d'Alpine tournent sous l'uid 101 : `ps` affiche le numéro quand aucun compte
  de l'hôte ne l'a).
""",
    "No daemon: who restarts the containers?": "Pas de démon : qui redémarre les conteneurs ?",
    """
With Docker, the daemon restarts the containers of policy `always` when it starts again. Podman has no
daemon: the policy (`--restart=always`, `on-failure[:N]`, `unless-stopped`, `no`) is applied by the
cleanup that `conmon` runs when the container exits, as long as the host runs. **At boot**, nothing
would start them: the unit **`podman-restart.service`** (shipped, not enabled) starts every container of
policy `always`:

```
systemctl enable podman-restart.service
```

The better way to run a service is to let **systemd** manage it (Quadlet: lab *Podman 3*); the restart
policy is the simple way, for a container started by hand.
""": """
Avec Docker, le démon redémarre les conteneurs de politique `always` quand il redémarre lui-même. Podman n'a pas
de démon : la politique (`--restart=always`, `on-failure[:N]`, `unless-stopped`, `no`) est appliquée par le
nettoyage que `conmon` lance quand le conteneur se termine, tant que l'hôte tourne. **Au démarrage de l'hôte**,
rien ne les relancerait : l'unité **`podman-restart.service`** (fournie, non activée) démarre tous les conteneurs
de politique `always` :

```
systemctl enable podman-restart.service
```

La meilleure façon de faire tourner un service est de le confier à **systemd** (Quadlet : TP *Podman 3*) ; la
politique de redémarrage est la façon simple, pour un conteneur lancé à la main.
""",
    "Image names": "Noms d'images",
    """
A **fully qualified** name says where the image lives: `registry/namespace/repository:tag`, or
`@sha256:<digest>` instead of the tag for an exact content. `docker.io/library/nginx:alpine` is the
official nginx image of Docker Hub; `localhost/name` is an image built or tagged locally without a
registry. A **short name** (`nginx`, `nginx:alpine`, `acme/tool`) leaves the registry out: Docker always
completes it with `docker.io`; Podman refuses to guess. An image of the store whose name matches is used
as it is; otherwise a short name is pulled only if `registries.conf` says how (an **alias**, or a list of
registries to search). Debian ships aliases for well-known images in
`/etc/containers/registries.conf.d/shortnames.conf` (`alpine`, `busybox`, `python`, `registry`... name
images of `docker.io`, `hello-world` one of `quay.io`; `nginx` and `redis` are not there). Otherwise:

```
Error: short-name "acme/tool" did not resolve to an alias and no unqualified-search registries are defined
```

The **digest** is the SHA-256 of the image's manifest (what a registry serves for a tag); the **id** of an
image in a store is the digest of its configuration (the JSON of its user, environment, labels...): a
manifest pushed again in another compression gets another digest, the configuration and the id stay.
""": """
Un nom **complet** (*fully qualified*) dit où se trouve l'image : `registre/espace-de-noms/dépôt:tag`, ou
`@sha256:<digest>` à la place du tag pour un contenu exact. `docker.io/library/nginx:alpine` est l'image
officielle de nginx sur Docker Hub ; `localhost/nom` est une image construite ou taguée localement, sans
registre. Un **nom court** (`nginx`, `nginx:alpine`, `acme/tool`) omet le registre : Docker le complète toujours
par `docker.io` ; Podman refuse de deviner. Une image du stockage dont le nom correspond est utilisée telle
quelle ; sinon, un nom court n'est récupéré que si `registries.conf` dit comment (un **alias**, ou une liste de
registres où chercher). Debian fournit des alias pour des images connues dans
`/etc/containers/registries.conf.d/shortnames.conf` (`alpine`, `busybox`, `python`, `registry`... désignent des
images de `docker.io`, `hello-world` une image de `quay.io` ; `nginx` et `redis` n'y sont pas). Sinon :

```
Error: short-name "acme/tool" did not resolve to an alias and no unqualified-search registries are defined
```

Le **digest** est l'empreinte SHA-256 du manifeste de l'image (ce qu'un registre sert pour un tag) ; l'**id**
d'une image dans un stockage est le digest de sa configuration (le JSON de son utilisateur, de son environnement,
de ses labels...) : un manifeste poussé de nouveau avec une autre compression a un autre digest, la configuration
et l'id ne changent pas.
""",
    "registries.conf: registries, aliases, mirrors": "registries.conf : registres, alias, miroirs",
    """
`/etc/containers/registries.conf`, completed by the files of `/etc/containers/registries.conf.d/*.conf`
read in alphabetical order (a drop-in of your own leaves the packaged file alone), in TOML:

```toml
# a registry without TLS (plain HTTP): what --tls-verify=false does for one command
[[registry]]
location = "registry.example.com:5000"
insecure = true

# a mirror: the images of docker.io are first asked to another registry, under a namespace
[[registry]]
prefix = "docker.io"
location = "docker.io"

[[registry.mirror]]
location = "registry.example.com:5000/cache"
insecure = true

# short names
unqualified-search-registries = ["registry.example.com:5000"]   # searched in order (risky: see below)

[aliases]
"tool" = "registry.example.com:5000/acme/tool"                   # tool:1.2 = that repository, tag 1.2
```

- The files of `registries.conf.d` are read in alphabetical order, each one over the previous ones: an
  alias defined again in a later file replaces the first.
- A `[[registry]]` entry matches the references that begin with its `prefix` (its `location` when there
  is no prefix); `blocked = true` refuses them.
- The **mirrors** are tried first, in order, then the `location`: a pull of
  `docker.io/library/alpine:latest` above asks `registry.example.com:5000/cache/library/alpine:latest`
  first. A site uses one to save bandwidth, or because its machines cannot reach Docker Hub.
- **Searching** registries for a short name is a security risk (*name squatting*: the first registry
  that has an image of that name wins). **Aliases** name one image exactly: prefer them.
- `podman info` shows the result (section `registries`); `--tls-verify=false` on one command
  (`podman pull`, `push`, `login`, `skopeo`...) talks HTTP without the file.
""": """
`/etc/containers/registries.conf`, complété par les fichiers `/etc/containers/registries.conf.d/*.conf`
lus dans l'ordre alphabétique (un drop-in à vous laisse intact le fichier du paquet), en TOML :

```toml
# un registre sans TLS (HTTP simple) : ce que fait --tls-verify=false pour une seule commande
[[registry]]
location = "registry.example.com:5000"
insecure = true

# un miroir : les images de docker.io sont d'abord demandées à un autre registre, sous un espace de noms
[[registry]]
prefix = "docker.io"
location = "docker.io"

[[registry.mirror]]
location = "registry.example.com:5000/cache"
insecure = true

# noms courts
unqualified-search-registries = ["registry.example.com:5000"]   # cherchés dans l'ordre (risqué : voir plus bas)

[aliases]
"tool" = "registry.example.com:5000/acme/tool"                   # tool:1.2 = ce dépôt, tag 1.2
```

- Les fichiers de `registries.conf.d` sont lus dans l'ordre alphabétique, chacun par-dessus les précédents : un
  alias défini de nouveau dans un fichier suivant remplace le premier.
- Une entrée `[[registry]]` s'applique aux références qui commencent par son `prefix` (par son `location` s'il
  n'y a pas de préfixe) ; `blocked = true` les refuse.
- Les **miroirs** sont essayés d'abord, dans l'ordre, puis le `location` : avec le fichier ci-dessus, un pull de
  `docker.io/library/alpine:latest` demande d'abord `registry.example.com:5000/cache/library/alpine:latest`. Un
  site s'en sert pour économiser de la bande passante, ou parce que ses machines ne peuvent pas joindre Docker Hub.
- **Chercher** un nom court dans des registres est un risque de sécurité (*name squatting* : le premier registre
  qui a une image de ce nom l'emporte). Les **alias** désignent exactement une image : préférez-les.
- `podman info` montre le résultat (section `registries`) ; `--tls-verify=false` sur une commande
  (`podman pull`, `push`, `login`, `skopeo`...) parle en HTTP sans passer par le fichier.
""",
    "skopeo: images without pulling them": "skopeo : des images sans les récupérer",
    """
**skopeo** works on images where they are, with no store and no container:

```
skopeo list-tags docker://registry.example.com:5000/acme/tool          # the tags of a repository
skopeo inspect docker://registry.example.com:5000/acme/tool:1.2        # digest, labels, layers, date...
skopeo inspect --config docker://...        # the configuration (converted to the OCI form)
skopeo inspect --raw docker://...           # the manifest as the registry serves it
skopeo copy docker://src/repo:tag docker://dst/repo:tag    # registry to registry, digest kept
skopeo copy docker://... oci-archive:/tmp/image.tar        # or dir:, docker-archive:, containers-storage:
```

The *transports* name where an image is: `docker://` (a registry), `containers-storage:` (a local store),
`oci-archive:` / `docker-archive:` (a tar file), `dir:` (a directory). `--tls-verify=false` (or
`--src-tls-verify` / `--dest-tls-verify` for a copy) allows plain HTTP. A `skopeo copy` from tag to tag
in the same registry only writes the manifest under the new tag: that is how an image is **promoted**
(`:stable`) without being rebuilt.
""": """
**skopeo** travaille sur les images là où elles sont, sans stockage ni conteneur :

```
skopeo list-tags docker://registry.example.com:5000/acme/tool          # les tags d'un dépôt
skopeo inspect docker://registry.example.com:5000/acme/tool:1.2        # digest, labels, couches, date...
skopeo inspect --config docker://...        # la configuration (convertie au format OCI)
skopeo inspect --raw docker://...           # le manifeste tel que le registre le sert
skopeo copy docker://src/repo:tag docker://dst/repo:tag    # de registre à registre, digest conservé
skopeo copy docker://... oci-archive:/tmp/image.tar        # ou dir:, docker-archive:, containers-storage:
```

Les *transports* disent où se trouve une image : `docker://` (un registre), `containers-storage:` (un stockage
local), `oci-archive:` / `docker-archive:` (un fichier tar), `dir:` (un répertoire). `--tls-verify=false` (ou
`--src-tls-verify` / `--dest-tls-verify` pour une copie) autorise le HTTP simple. Un `skopeo copy` d'un tag à un
autre dans le même registre n'écrit que le manifeste sous le nouveau tag : c'est ainsi qu'une image est
**promue** (`:stable`) sans être reconstruite.
""",
    "Building and pushing images": "Construire et pousser des images",
    """
`podman build` reads a `Containerfile` (or a `Dockerfile`: same syntax), with no daemon either (the build
library of Buildah is inside Podman):

```
podman build -t registry.example.com:5000/acme/app:0.9.0 /path/to/context
podman push registry.example.com:5000/acme/app:0.9.0
```

- `USER` sets the user of the process (a service should not run as root), `LABEL` adds metadata (keys
  of the form `org.opencontainers.image.version`), `EXPOSE` documents a port, `ENV` sets a variable;
- **two image formats**: Podman writes the **OCI** format by default, which has no `HEALTHCHECK` (a
  warning says it is ignored: `HEALTHCHECK is not supported for OCI image format and will be ignored.
  Must use docker format`); `--format docker` keeps it. The configuration of the pushed image shows it:
  `skopeo inspect --raw --config docker://...` (the raw form; `--config` alone converts to OCI and drops
  it).
""": """
`podman build` lit un `Containerfile` (ou un `Dockerfile` : même syntaxe), sans démon lui non plus (la
bibliothèque de construction de Buildah est intégrée à Podman) :

```
podman build -t registry.example.com:5000/acme/app:0.9.0 /chemin/du/contexte
podman push registry.example.com:5000/acme/app:0.9.0
```

- `USER` fixe l'utilisateur du processus (un service ne devrait pas tourner en root), `LABEL` ajoute des
  métadonnées (des clés de la forme `org.opencontainers.image.version`), `EXPOSE` documente un port, `ENV`
  définit une variable ;
- **deux formats d'image** : Podman écrit par défaut le format **OCI**, qui n'a pas de `HEALTHCHECK` (un
  avertissement dit qu'il est ignoré : `HEALTHCHECK is not supported for OCI image format and will be ignored.
  Must use docker format`) ; `--format docker` le conserve. La configuration de l'image poussée le montre :
  `skopeo inspect --raw --config docker://...` (la forme brute ; `--config` seul convertit en OCI et le perd).
""",
    "Trust: signed images and policy.json": "Confiance : images signées et policy.json",
    """
Who made the image you run? A registry only stores what was pushed to it. A **signature** binds an image
(its manifest digest) to a key: the policy of the machine decides which images need which signatures.
Podman and skopeo sign with **sigstore** keys:

```
skopeo generate-sigstore-key --output-prefix /etc/containers/keys/acme   # acme.private, acme.pub
podman push --sign-by-sigstore-private-key /etc/containers/keys/acme.private registry.example.com:5000/acme/app:0.9.0
```

The signature is stored in the registry next to the image, as a tag `sha256-<digest>.sig`, when the
configuration of the registry in `/etc/containers/registries.d/*.yaml` says so (needed to sign **and** to
verify; Debian does not ship the directory: create it):

```yaml
docker:
  registry.example.com:5000:
    use-sigstore-attachments: true
```

**`/etc/containers/policy.json`** says what may be pulled: a `default` requirement and, per transport,
per registry or namespace (the longest match wins), others:

```json
{
  "default": [{"type": "insecureAcceptAnything"}],
  "transports": {
    "docker": {
      "registry.example.com:5000/acme": [{
        "type": "sigstoreSigned",
        "keyPath": "/etc/containers/keys/acme.pub",
        "signedIdentity": {"type": "matchRepository"}
      }]
    }
  }
}
```

Types: `insecureAcceptAnything`, `reject`, `sigstoreSigned` (sigstore key), `signedBy` (GPG key).
`podman image trust show` sums it up. An image without a valid signature where one is required is
refused: `Source image rejected: A signature was required, but no signature exists`. A real key has a
passphrase (asked by both commands, or `--passphrase-file` / `--sign-passphrase-file`).
""": """
Qui a fait l'image que vous exécutez ? Un registre ne fait que stocker ce qu'on y a poussé. Une **signature**
lie une image (le digest de son manifeste) à une clé : la politique de la machine décide quelles images exigent
quelles signatures. Podman et skopeo signent avec des clés **sigstore** :

```
skopeo generate-sigstore-key --output-prefix /etc/containers/keys/acme   # acme.private, acme.pub
podman push --sign-by-sigstore-private-key /etc/containers/keys/acme.private registry.example.com:5000/acme/app:0.9.0
```

La signature est stockée dans le registre à côté de l'image, sous la forme d'un tag `sha256-<digest>.sig`,
quand la configuration du registre dans `/etc/containers/registries.d/*.yaml` le demande (nécessaire pour
signer **et** pour vérifier ; Debian ne fournit pas ce répertoire : créez-le) :

```yaml
docker:
  registry.example.com:5000:
    use-sigstore-attachments: true
```

**`/etc/containers/policy.json`** dit ce qui peut être récupéré : une exigence `default` et d'autres, par
transport, par registre ou par espace de noms (la correspondance la plus longue l'emporte) :

```json
{
  "default": [{"type": "insecureAcceptAnything"}],
  "transports": {
    "docker": {
      "registry.example.com:5000/acme": [{
        "type": "sigstoreSigned",
        "keyPath": "/etc/containers/keys/acme.pub",
        "signedIdentity": {"type": "matchRepository"}
      }]
    }
  }
}
```

Types : `insecureAcceptAnything`, `reject`, `sigstoreSigned` (clé sigstore), `signedBy` (clé GPG).
`podman image trust show` la résume. Une image sans signature valide, là où une signature est exigée, est
refusée : `Source image rejected: A signature was required, but no signature exists`. Une vraie clé a une
phrase de passe (demandée par les deux commandes, ou `--passphrase-file` / `--sign-passphrase-file`).
""",
    "Root's containers in user namespaces of their own": "Les conteneurs de root dans leurs propres espaces de noms utilisateur",
    """
By default, root in a rootful container **is** root of the host (uid 0), with the capabilities Podman
keeps (11 of the 41): an escape from the container is an escape as root. A **user namespace** gives the
container its own uids, mapped to unprivileged ids of the host: `0` inside is, say, `2000000` outside.

- `--userns=auto` gives each container a range of its own, taken from the ids that `/etc/subuid` and
  `/etc/subgid` give the user **`containers`** (a name, not an account), for example
  `containers:2147483647:2147483648`; `--userns=auto:size=3000` asks for 3000 ids. Without that entry:
  `not enough unused IDs in user namespace`.
- `/proc/<pid>/uid_map` of the process shows the mapping: `0 2000000 3000` = ids 0 to 2999 of the
  container are 2000000 to 2002999 of the host; `ps` shows the host's uid.

Hardening and limits (cgroups v2: the files `memory.max`, `pids.max`, `cpu.max` of the container's cgroup,
whose path is in `/proc/<pid>/cgroup`):

```
podman run -d --name job --userns=auto --cap-drop all --read-only \\
    --pids-limit 100 --memory 256m --cpus 0.5 alpine sleep infinity
```

`--cap-drop all` leaves no capability (`CapEff: 0000000000000000` in `/proc/<pid>/status`), `--read-only`
mounts the image read-only (`/tmp`, `/run` stay writable tmpfs).
""": """
Par défaut, root dans un conteneur rootful **est** root de l'hôte (uid 0), avec les capacités que Podman
conserve (11 sur 41) : s'évader du conteneur, c'est s'évader en root. Un **espace de noms utilisateur** (*user
namespace*) donne au conteneur ses propres uid, associés à des identifiants non privilégiés de l'hôte : `0` à
l'intérieur est, par exemple, `2000000` à l'extérieur.

- `--userns=auto` donne à chaque conteneur une plage à lui, prise parmi les identifiants que `/etc/subuid` et
  `/etc/subgid` donnent à l'utilisateur **`containers`** (un nom, pas un compte), par exemple
  `containers:2147483647:2147483648` ; `--userns=auto:size=3000` demande 3 000 identifiants. Sans cette entrée :
  `not enough unused IDs in user namespace`.
- `/proc/<pid>/uid_map` du processus montre la correspondance : `0 2000000 3000` = les identifiants 0 à 2999 du
  conteneur sont les identifiants 2000000 à 2002999 de l'hôte ; `ps` affiche l'uid de l'hôte.

Durcissement et limites (cgroups v2 : les fichiers `memory.max`, `pids.max`, `cpu.max` du cgroup du conteneur,
dont le chemin est dans `/proc/<pid>/cgroup`) :

```
podman run -d --name job --userns=auto --cap-drop all --read-only \\
    --pids-limit 100 --memory 256m --cpus 0.5 alpine sleep infinity
```

`--cap-drop all` ne laisse aucune capacité (`CapEff: 0000000000000000` dans `/proc/<pid>/status`), `--read-only`
monte l'image en lecture seule (`/tmp`, `/run` restent des tmpfs accessibles en écriture).
""",
    "Moving images between hosts": "Déplacer des images entre hôtes",
    """
Without a registry: `podman save -o image.tar <image>` then `podman load -i image.tar` on the other host,
or in one step **`podman image scp`**, over SSH:

```
podman system connection add --identity /root/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman image scp localhost/app:1.0 web2::          # to root's store on web2
podman system connection list
```

A **connection** names a remote Podman (user, host, socket, key); stored in
`~/.config/containers/podman-connections.json`. `podman image scp` needs the key of the connection
(`--identity`): Podman's own SSH client does not read `~/.ssh/config`. The same connections drive a
remote Podman (`podman --connection web2 ps`, lab *Podman 3*).
""": """
Sans registre : `podman save -o image.tar <image>` puis `podman load -i image.tar` sur l'autre hôte, ou en une
seule étape **`podman image scp`**, par SSH :

```
podman system connection add --identity /root/.ssh/id_ed25519 web2 ssh://root@web2/run/podman/podman.sock
podman image scp localhost/app:1.0 web2::          # vers le stockage de root sur web2
podman system connection list
```

Une **connexion** désigne un Podman distant (utilisateur, hôte, socket, clé) ; les connexions sont enregistrées
dans `~/.config/containers/podman-connections.json`. `podman image scp` a besoin de la clé de la connexion
(`--identity`) : le client SSH propre à Podman ne lit pas `~/.ssh/config`. Les mêmes connexions pilotent un
Podman distant (`podman --connection web2 ps`, TP *Podman 3*).
""",
    "Loads the lab's images again into root's store of host1 and starts the registry (after a "
        "`podman system prune -a`, for example).": "Recharge les images du TP dans le stockage de root sur host1 et démarre le registre (après un `podman system prune -a`, par exemple).",
    "Start host1 again as at the beginning: everything you did on host1 is lost.": "Rend host1 telle qu'elle était au début : tout ce que vous avez fait sur host1 est perdu.",
    "Part 1: solution (the container web, restarted at boot)": "Partie 1 : solution (le conteneur web, relancé au démarrage)",
    "Part 2: solution (registries.conf and the container tool)": "Partie 2 : solution (registries.conf et le conteneur tool)",
    "Part 3: solution (the copy to stable; the answers)": "Partie 3 : solution (la copie vers stable ; les réponses)",
    "Part 4: solution (the application built and pushed)": "Partie 4 : solution (l'application construite et poussée)",
    "Part 5: solution (the key, the signed image, the policy)": "Partie 5 : solution (la clé, l'image signée, la politique)",
    "Part 6: solution (the range of containers, sandbox)": "Partie 6 : solution (la plage de containers, sandbox)",
    "Bonus: solution (the image copied to registry)": "Bonus : solution (l'image copiée vers registry)",
    "Every part and the bonus, the answers filled.": "Toutes les parties et le bonus, les réponses remplies.",
    "Podman 1: this session": "Podman 1 : cette séance",
    """
Three machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `host1` | {host1} | your Podman host: every part is done there, as root |
| `registry` | {registry_ip} | the lab registry, `{registry}` (plain HTTP, no TLS); given |
| `client` | {client} | a client of the network, to test what host1 publishes |

The values of your session:

| what | value | part |
|---|---|---|
| port of `web` / page | {web_port} / `{token}` | 1 |
| short name / image it names | `{alias}` / `{registry}/{tool}` (tag `{tool_tag}`) | 2 |
| namespace of the mirror of docker.io | `{registry}/{mirror_ns}` | 2 |
| repository of part 3 | `{registry}/{catalog}` | 3 |
| image to build | `{registry}/{app}:{app_tag}` | 4 |
| namespace to sign / signed image | `{registry}/{secure_ns}` / `{signed}:{signed_tag}` | 5 |
| ids of `containers` / size of the namespace | `{start}`, `{count}` ids / `{size}` | 6 |
| limits of `sandbox` | {pids} processes, {memory} MiB | 6 |
| image to copy to registry | `{bonus}` | bonus |

**How to work.** The machines have no Internet access: the Docker Hub images of the lab are already in
root's store on host1 (`podman images`; `docker.io/library/nginx:alpine`, `python:alpine`, `alpine:latest`,
`busybox:latest`, `redis:alpine`); the others come from the lab registry. Until you have done part 2, give
`--tls-verify=false` to every command that talks to the registry. The parts are independent: do them in
any order; a part done gives all its points. If you remove the images, the state *restore_images* loads
them again.

`host1` has a **kernel of its own**: you may `reboot` it, to see what comes back by itself (about ten seconds; the
terminal comes back alone, and the containers that nothing starts at boot stay stopped: `podman start`). The state
*restart_host1* gives host1 back as it was at the beginning: what you did there is lost.

**What the evaluation does.** It reads root's store of host1 (`podman inspect` of everything), its
configuration files and units, and **pulls into empty, temporary stores** (your short name, an image of
docker.io, the signed and unsigned images): what your configuration makes of them, without touching your
store. It reads what the registry holds with skopeo, and asks the page of `web` from `client`.
""": """
Trois machines sur le réseau `{net}` :

| machine | adresse | rôle |
|---|---|---|
| `host1` | {host1} | votre hôte Podman : toutes les parties s'y font, en root |
| `registry` | {registry_ip} | le registre du TP, `{registry}` (HTTP simple, sans TLS) ; fourni |
| `client` | {client} | un client du réseau, pour tester ce que host1 publie |

Les valeurs de votre séance :

| quoi | valeur | partie |
|---|---|---|
| port de `web` / page | {web_port} / `{token}` | 1 |
| nom court / image qu'il désigne | `{alias}` / `{registry}/{tool}` (tag `{tool_tag}`) | 2 |
| espace de noms du miroir de docker.io | `{registry}/{mirror_ns}` | 2 |
| dépôt de la partie 3 | `{registry}/{catalog}` | 3 |
| image à construire | `{registry}/{app}:{app_tag}` | 4 |
| espace de noms à signer / image signée | `{registry}/{secure_ns}` / `{signed}:{signed_tag}` | 5 |
| identifiants de `containers` / taille de l'espace de noms | `{start}`, `{count}` identifiants / `{size}` | 6 |
| limites de `sandbox` | {pids} processus, {memory} Mio | 6 |
| image à copier vers registry | `{bonus}` | bonus |

**Comment travailler.** Les machines n'ont pas accès à Internet : les images Docker Hub du TP sont déjà dans le
stockage de root sur host1 (`podman images` ; `docker.io/library/nginx:alpine`, `python:alpine`, `alpine:latest`,
`busybox:latest`, `redis:alpine`) ; les autres viennent du registre du TP. Tant que vous n'avez pas fait la
partie 2, donnez `--tls-verify=false` à toute commande qui parle au registre. Les parties sont indépendantes :
faites-les dans l'ordre que vous voulez ; une partie faite rapporte tous ses points. Si vous supprimez les images,
l'état *restore_images* les charge de nouveau.

`host1` a **son propre noyau** : vous pouvez la redémarrer avec `reboot`, pour voir ce qui revient tout seul (une
dizaine de secondes ; le terminal revient de lui-même, et les conteneurs que rien ne lance au démarrage restent
arrêtés : `podman start`). L'état *restart_host1* rend host1 telle qu'elle était au début : ce que vous y avez fait est
perdu.

**Ce que fait l'évaluation.** Elle lit le stockage de root sur host1 (`podman inspect` de tout), ses fichiers de
configuration et ses unités, et **récupère des images dans des stockages vides et temporaires** (votre nom court,
une image de docker.io, les images signée et non signée) : elle voit ce que votre configuration en fait, sans
toucher à votre stockage. Elle lit avec skopeo ce que contient le registre, et demande la page de `web` depuis
`client`.
""",
    """
**For the instructor.** Every question ends with its solution. `final` applies every part and the bonus
(90 + 6, the typed answers through the cheat answers); `solve_part1` to `solve_part6` and `solve_bonus`
apply one part each. `initial` pushed to the registry: `{tool}:{tool_tag}`, the mirror copies
`{mirror_ns}/library/alpine:latest` and `busybox:latest`, the catalog `{catalog}` ({ntags} tags), the
unsigned `{rogue}:1`. host1 and registry are User Mode Linux guests (`lib/uml.py`): no privileged machine.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution. `final` applique toutes les parties et le
bonus (90 + 6, les réponses saisies par les réponses de triche) ; `solve_part1` à `solve_part6` et `solve_bonus`
appliquent chacun une partie. `initial` a poussé dans le registre : `{tool}:{tool_tag}`, les copies du miroir
`{mirror_ns}/library/alpine:latest` et `busybox:latest`, le catalogue `{catalog}` ({ntags} tags), l'image non
signée `{rogue}:1`. host1 et registry sont des systèmes invités sous User Mode Linux (`lib/uml.py`) : aucune machine
privilégiée.
""",
    "Part 1 — A container without a daemon": "Partie 1 — Un conteneur sans démon",
    "A container without a daemon": "Un conteneur sans démon",
    """
Sections @@ref:podman@@, @@ref:run@@ and @@ref:restart@@. On `host1`:

1. Write a page `{site}/index.html` whose content is the word `{token}`.
2. Start a container `web` from `docker.io/library/nginx:alpine` that publishes port **{port}** of
   host1 (nginx listens on port 80) and serves `{site}` as `{root}`, **read-only**.
3. It must come back by itself: restart policy `always`, and started again at boot. Check from
   `client`: `curl http://host1:{port}/`.

Then look at the processes: who is the parent of nginx's main process, and the parent of that one?
""": """
Sections @@ref:podman@@, @@ref:run@@ et @@ref:restart@@. Sur `host1` :

1. Écrivez une page `{site}/index.html` dont le contenu est le mot `{token}`.
2. Démarrez un conteneur `web` à partir de `docker.io/library/nginx:alpine` qui publie le port **{port}** de
   host1 (nginx écoute sur le port 80) et sert `{site}` comme `{root}`, **en lecture seule**.
3. Il doit revenir de lui-même : politique de redémarrage `always`, et relancé au démarrage de l'hôte. Vérifiez
   depuis `client` : `curl http://host1:{port}/`.

Regardez ensuite les processus : qui est le parent du processus principal de nginx, et qui est le parent de
celui-ci ?
""",
    """
**Hint 1.** The options that publish a port and mount a directory read-only are in section @@ref:run@@; the restart
policy, and what starts the containers at boot, in section @@ref:restart@@; the program that stays behind
each container in section @@ref:podman@@.
""": """
**Indice 1.** Les options qui publient un port et montent un répertoire en lecture seule sont dans la section
@@ref:run@@ ; la politique de redémarrage, et ce qui lance les conteneurs au démarrage de l'hôte, dans la
section @@ref:restart@@ ; le programme qui reste derrière chaque conteneur dans la section @@ref:podman@@.
""",
    """
**Hint 2.**

- Both options read from left to right: host first, container second (`-p host:container`,
  `-v host directory:{root}:ro`).
- The policy `always` is not enough at boot: without a daemon, a systemd unit of host1 must be enabled too.
- The options of a container do not change once it exists, and a second `podman run` answers that the name
  `web` is already in use: `podman rm -f web`, then run the corrected command.
- `403 Forbidden` from nginx: the directory is mounted but holds no `index.html`.
- `ps -ef --forest` draws the tree of the processes; the third column is the pid of the parent.
""": """
**Indice 2.**

- Les deux options se lisent de gauche à droite : l'hôte d'abord, le conteneur ensuite
  (`-p hôte:conteneur`, `-v répertoire de l'hôte:{root}:ro`).
- La politique `always` ne suffit pas au démarrage de l'hôte : sans démon, il faut aussi activer une unité
  systemd de host1.
- Les options d'un conteneur ne changent plus une fois qu'il existe, et un second `podman run` répond que
  le nom `web` est déjà pris (`already in use`) : `podman rm -f web`, puis relancez la commande corrigée.
- `403 Forbidden` de la part de nginx : le répertoire est monté mais ne contient pas d'`index.html`.
- `ps -ef --forest` dessine l'arbre des processus ; la troisième colonne est le pid du parent.
""",
    """
**Hint 3.** On `host1`:

```
{code}
```

then `curl http://host1:{port}/` on `client`, and `ps -ef --forest` on `host1`.
""": """
**Indice 3.** Sur `host1` :

```
{code}
```

puis `curl http://host1:{port}/` sur `client`, et `ps -ef --forest` sur `host1`.
""",
    """
**Solution.**
{code}
`ps -ef --forest` shows `conmon` (parent: pid 1) above nginx: no daemon.
""": """
**Solution.**
{code}
`ps -ef --forest` montre `conmon` (parent : pid 1) au-dessus de nginx : pas de démon.
""",
    "the container web runs": "le conteneur web tourne",
    "web publishes its port 80 on the port asked": "web publie son port 80 sur le port demandé",
    "the site directory mounted read-only": "le répertoire du site monté en lecture seule",
    "client gets the page of web": "client obtient la page de web",
    "restart policy always": "politique de redémarrage always",
    "podman-restart.service enabled": "podman-restart.service activé",
    "Part 2 — registries.conf: a registry, an alias, a mirror": "Partie 2 — registries.conf : un registre, un alias, un miroir",
    "registries.conf: a registry, an alias, a mirror": "registries.conf : un registre, un alias, un miroir",
    """
Sections @@ref:names@@ and @@ref:registries@@. In a file of your own in
`/etc/containers/registries.conf.d/` on `host1`:

1. The registry `{registry}` talks plain HTTP: no `--tls-verify=false` should be needed any more.
2. The short name `{alias}` must name the repository `{registry}/{tool}`: `podman pull {alias}:{tag}`
   works.
3. The images of `docker.io` come from the mirror `{registry}/{mirror_ns}` (the lab has no Internet
   access): `podman pull docker.io/library/alpine:latest` works through it.

Then start a container named `tool` from the short name `{alias}:{tag}` (it may stop at once: run
`cat /etc/os-release` in it, for example). `podman info` shows your registries.
""": """
Sections @@ref:names@@ et @@ref:registries@@. Dans un fichier à vous de
`/etc/containers/registries.conf.d/` sur `host1` :

1. Le registre `{registry}` parle en HTTP simple : `--tls-verify=false` ne doit plus être nécessaire.
2. Le nom court `{alias}` doit désigner le dépôt `{registry}/{tool}` : `podman pull {alias}:{tag}`
   fonctionne.
3. Les images de `docker.io` viennent du miroir `{registry}/{mirror_ns}` (le TP n'a pas accès à
   Internet) : `podman pull docker.io/library/alpine:latest` fonctionne grâce à lui.

Démarrez ensuite un conteneur nommé `tool` à partir du nom court `{alias}:{tag}` (il peut s'arrêter aussitôt :
exécutez-y `cat /etc/os-release`, par exemple). `podman info` montre vos registres.
""",
    """
**Hint 1.** The example of section @@ref:registries@@ has every piece you need: a registry without TLS, a mirror, an
alias. What a short name is, and when Podman refuses it, is in section @@ref:names@@.
""": """
**Indice 1.** L'exemple de la section @@ref:registries@@ contient tout ce qu'il vous faut : un registre sans TLS, un
miroir, un alias. Ce qu'est un nom court, et quand Podman le refuse, est dans la section @@ref:names@@.
""",
    """
**Hint 2.**

- `http: server gave HTTP response to HTTPS client`: no entry for `{registry}` says `insecure = true`. The
  mirror needs that line too, for itself, even when the registry already has it.
- `[[registry.mirror]]` belongs to the `[[registry]]` written just before it: put it right after the one
  of `docker.io`.
- The alias names a repository, without a tag (`must not contain tag`): the tag is the one you type after
  the short name.
- Run `podman info` after each change: it shows your registries, or the file and the line of the error.
""": """
**Indice 2.**

- `http: server gave HTTP response to HTTPS client` : aucune entrée pour `{registry}` ne dit
  `insecure = true`. Le miroir a besoin de cette ligne lui aussi, pour lui-même, même si le registre l'a
  déjà.
- `[[registry.mirror]]` appartient au `[[registry]]` écrit juste avant lui : placez-le tout de suite après
  celui de `docker.io`.
- L'alias désigne un dépôt, sans tag (`must not contain tag`) : le tag est celui que vous tapez après le
  nom court.
- Lancez `podman info` après chaque modification : il montre vos registres, ou le fichier et la ligne de
  l'erreur.
""",
    """
**Hint 3.** On `host1`, in `{dropin}`:

```toml
{conf}```

then:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, dans `{dropin}` :

```toml
{conf}```

puis :

```
{code}
```
""",
    """
**Solution.** `{dropin}`:

```toml
{conf}
```
then
{code}
""": """
**Solution.** `{dropin}` :

```toml
{conf}
```
puis
{code}
""",
    "the lab registry marked insecure (plain HTTP)": "le registre du TP déclaré non sécurisé (HTTP simple)",
    "the short name pulls the image of the lab registry": "le nom court récupère l'image du registre du TP",
    "an image of docker.io comes from the mirror": "une image de docker.io vient du miroir",
    "the container tool, from the short name": "le conteneur tool, à partir du nom court",
    "Part 3 — skopeo: images where they are": "Partie 3 — skopeo : les images là où elles sont",
    "skopeo: images where they are": "skopeo : les images là où elles sont",
    """
Section @@ref:skopeo@@. The repository `{registry}/{catalog}` holds several versions of an image. With
skopeo, from `host1` (no `podman pull`):

1. Count its tags.
2. Read the label `{label}` of the tag `{tag}`.
3. Promote that tag: the tag `stable` of the same repository must name exactly the same image (the same
   manifest digest), copied registry to registry.
""": """
Section @@ref:skopeo@@. Le dépôt `{registry}/{catalog}` contient plusieurs versions d'une image. Avec
skopeo, depuis `host1` (pas de `podman pull`) :

1. Comptez ses tags.
2. Lisez le label `{label}` du tag `{tag}`.
3. Promouvez ce tag : le tag `stable` du même dépôt doit désigner exactement la même image (le même digest de
   manifeste), copiée de registre à registre.
""",
    """
**Hint 1.** The three commands you need are in the list of section @@ref:skopeo@@, with the options that allow plain
HTTP: they are not the same for a copy.
""": """
**Indice 1.** Les trois commandes utiles sont dans la liste de la section @@ref:skopeo@@, avec les options qui
autorisent le HTTP simple : ce ne sont pas les mêmes pour une copie.
""",
    """
**Hint 2.**

- An image of a registry is written `docker://{catalog}` for skopeo: without `docker://`, it answers
  `does not specify a transport` or `unknown transport`.
- `http: server gave HTTP response to HTTPS client`: the option for plain HTTP is missing. A copy has
  two, one for the source and one for the destination.
- Count the tags **before** the copy: afterwards the list holds `stable` too.
- To check the copy, compare the `Digest` that `skopeo inspect` shows for both tags.
""": """
**Indice 2.**

- Pour skopeo, une image d'un registre s'écrit `docker://{catalog}` : sans `docker://`, il répond
  `does not specify a transport` ou `unknown transport`.
- `http: server gave HTTP response to HTTPS client` : il manque l'option du HTTP simple. Une copie en a
  deux, une pour la source et une pour la destination.
- Comptez les tags **avant** la copie : après elle, la liste contient aussi `stable`.
- Pour vérifier la copie, comparez le `Digest` que `skopeo inspect` montre pour les deux tags.
""",
    """
**Hint 3.** On `host1`:

```
{code}
```

The first command lists the tags, the second shows the labels, the third makes the copy.
""": """
**Indice 3.** Sur `host1` :

```
{code}
```

La première commande liste les tags, la deuxième montre les labels, la troisième fait la copie.
""",
    """
**Solution.**
{code}
The repository holds {count} tags before the copy ({tags}); the revision of `{tag}` is `{revision}`.
""": """
**Solution.**
{code}
Le dépôt contient {count} tags avant la copie ({tags}) ; la révision de `{tag}` est `{revision}`.
""",
    """
**Questions.**

- the number of tags of the repository, not counting `stable`: @@{tag_count:[0-9]*}@@
- the value of the label: @@{revision:[0-9A-Za-z._-]*}@@
""": """
**Questions.**

- le nombre de tags du dépôt, sans compter `stable` : @@{tag_count:[0-9]*}@@
- la valeur du label : @@{revision:[0-9A-Za-z._-]*}@@
""",
    """
**Hint 1.** The number is the length of the list `Tags` printed by `skopeo list-tags`; the label is the line
`{label}` of `Labels` in what `skopeo inspect` prints for the tag `{tag}`.
""": """
**Indice 1.** Le nombre est la longueur de la liste `Tags` affichée par `skopeo list-tags` ; le label est la ligne
`{label}` de `Labels` dans ce qu'affiche `skopeo inspect` pour le tag `{tag}`.
""",
    "the number of tags": "le nombre de tags",
    "the revision label": "le label de révision",
    "the tag stable exists": "le tag stable existe",
    "stable names the same manifest as the tag promoted": "stable désigne le même manifeste que le tag promu",
    "Part 4 — Building and pushing an image": "Partie 4 — Construire et pousser une image",
    "Building and pushing an image": "Construire et pousser une image",
    """
Section @@ref:build@@. `{app_dir}/app.py` on `host1` is a small web application (Python 3, standard library
only, listens on port {port}, answers `GET /health` with 200 when it works). Write
`{app_dir}/Containerfile` and build the image `{image}`:

- from `docker.io/library/python:alpine`, the application in `/app/app.py`, started by
  `python3 /app/app.py`;
- run by a user that is **not root**;
- the environment variable `APP_VERSION={tag}` (the application shows it) and the label
  `{label}` = `{tag}`;
- port {port} declared; a **health check** that asks `http://127.0.0.1:{port}/health`, kept in the
  image.

Push it to the lab registry, then check its configuration there with skopeo.
""": """
Section @@ref:build@@. `{app_dir}/app.py` sur `host1` est une petite application web (Python 3, bibliothèque
standard seulement, écoute sur le port {port}, répond 200 à `GET /health` quand elle fonctionne). Écrivez
`{app_dir}/Containerfile` et construisez l'image `{image}` :

- à partir de `docker.io/library/python:alpine`, l'application dans `/app/app.py`, lancée par
  `python3 /app/app.py` ;
- exécutée par un utilisateur qui n'est **pas root** ;
- la variable d'environnement `APP_VERSION={tag}` (l'application l'affiche) et le label
  `{label}` = `{tag}` ;
- le port {port} déclaré ; un **healthcheck** qui interroge `http://127.0.0.1:{port}/health`, conservé dans
  l'image.

Poussez-la dans le registre du TP, puis vérifiez-y sa configuration avec skopeo.
""",
    """
**Hint 1.** The instructions of a `Containerfile`, the two image formats and what each keeps are in section
@@ref:build@@, with the command that shows the configuration of a pushed image.
""": """
**Indice 1.** Les instructions d'un `Containerfile`, les deux formats d'image et ce que chacun conserve sont dans la
section @@ref:build@@, avec la commande qui montre la configuration d'une image poussée.
""",
    """
**Hint 2.**

- The image is an Alpine: a user is made there with `adduser -D`, in a `RUN` line. `USER` alone creates
  nobody (`unable to find user` when the container starts).
- The health check runs inside the container: use a command the image has. `wget` is there, `curl` is not.
- `HEALTHCHECK is not supported for OCI image format and will be ignored` at the build: ask for the other
  format, then build and push again.
- The path of `COPY` starts from the directory given to `podman build`, here `{app_dir}`.
- `skopeo inspect --tls-verify=false --raw --config docker://{image}` must show `User`, `Env`, `Labels`,
  `ExposedPorts` and `Healthcheck`.
""": """
**Indice 2.**

- L'image est une Alpine : on y crée un utilisateur avec `adduser -D`, dans une ligne `RUN`. `USER` seul
  ne crée personne (`unable to find user` au démarrage du conteneur).
- Le healthcheck s'exécute dans le conteneur : prenez une commande que l'image possède. `wget` y est,
  `curl` n'y est pas.
- `HEALTHCHECK is not supported for OCI image format and will be ignored` à la construction : demandez
  l'autre format, puis construisez et poussez de nouveau.
- Le chemin de `COPY` part du répertoire donné à `podman build`, ici `{app_dir}`.
- `skopeo inspect --tls-verify=false --raw --config docker://{image}` doit montrer `User`, `Env`,
  `Labels`, `ExposedPorts` et `Healthcheck`.
""",
    """
**Hint 3.** On `host1`, in `{app_dir}/Containerfile`:

```dockerfile
{containerfile}```

then:

```
{code}
```
""": """
**Indice 3.** Sur `host1`, dans `{app_dir}/Containerfile` :

```dockerfile
{containerfile}```

puis :

```
{code}
```
""",
    """
**Solution.** `{app_dir}/Containerfile`:

```dockerfile
{containerfile}
```
{code}
Without `--format docker` the health check is dropped (OCI format: a warning at the build).
""": """
**Solution.** `{app_dir}/Containerfile` :

```dockerfile
{containerfile}
```
{code}
Sans `--format docker`, le healthcheck est perdu (format OCI : un avertissement à la construction).
""",
    "the image is in the registry": "l'image est dans le registre",
    "the version label": "le label de version",
    "a user that is not root": "un utilisateur qui n'est pas root",
    "the variable APP_VERSION": "la variable APP_VERSION",
    "the port declared": "le port déclaré",
    "the health check kept in the image": "le healthcheck conservé dans l'image",
    "Part 5 — Signed images": "Partie 5 — Images signées",
    "Signed images": "Images signées",
    """
Section @@ref:trust@@. Your team wants `host1` to run only signed images from the namespace
`{registry}/{ns}` of the lab registry; the other images stay accepted. On `host1`:

1. Make a sigstore key pair in `{keys}/` (an empty passphrase will do for the lab).
2. Make the signatures of `{registry}` stored in the registry, as tags.
3. Push `docker.io/library/alpine:latest` as `{signed}`, **signed** with your key.
4. Require a valid signature by your key for `{registry}/{ns}` in `{policy}`.

The image `{rogue}` of the registry is not signed: it must now be refused.
""": """
Section @@ref:trust@@. Votre équipe veut que `host1` n'exécute, de l'espace de noms `{registry}/{ns}` du
registre du TP, que des images signées ; les autres images restent acceptées. Sur `host1` :

1. Créez une paire de clés sigstore dans `{keys}/` (une phrase de passe vide suffira pour le TP).
2. Faites en sorte que les signatures de `{registry}` soient stockées dans le registre, sous forme de tags.
3. Poussez `docker.io/library/alpine:latest` sous le nom `{signed}`, **signée** avec votre clé.
4. Exigez dans `{policy}` une signature valide de votre clé pour `{registry}/{ns}`.

L'image `{rogue}` du registre n'est pas signée : elle doit désormais être refusée.
""",
    """
**Hint 1.** Section @@ref:trust@@ has the four pieces, in the order of the task: the key pair, the file of
`registries.d`, the signed push, the policy. The signing options are those of `podman push`.
""": """
**Indice 1.** La section @@ref:trust@@ donne les quatre éléments, dans l'ordre de l'énoncé : la paire de clés, le
fichier de `registries.d`, l'envoi signé, la politique. Les options de signature sont celles de
`podman push`.
""",
    """
**Hint 2.**

- Neither `{keys}` nor `{registries_d}` exists: create them first.
- Write the file of `{registries_d}` **before** the push: without it the image is pushed but not its signature
  (`writing sigstore attachments is disabled by configuration`).
- `/dev/null` as the passphrase file is an empty passphrase: give it to both commands, the one that makes
  the key and the one that signs.
- In `{policy}`, keep the `default` and add the namespace `{ns}`, without an image name. One comma too
  many, and every pull stops with `invalid policy in "{policy}"`.
- Test both ways, with `podman pull --tls-verify=false`: your image is accepted, the unsigned one refused.
""": """
**Indice 2.**

- Ni `{keys}` ni `{registries_d}` n'existent : créez-les d'abord.
- Écrivez le fichier de `{registries_d}` **avant** l'envoi : sans lui, l'image est poussée mais pas sa
  signature (`writing sigstore attachments is disabled by configuration`).
- `/dev/null` comme fichier de phrase de passe donne une phrase vide : donnez-le aux deux commandes, celle
  qui crée la clé et celle qui signe.
- Dans `{policy}`, gardez le `default` et ajoutez l'espace de noms `{ns}`, sans nom d'image. Une
  virgule de trop, et toute récupération d'image s'arrête sur `invalid policy in "{policy}"`.
- Testez dans les deux sens, avec `podman pull --tls-verify=false` : votre image est acceptée, l'image non
  signée refusée.
""",
    """
**Hint 3.** On `host1`, in this order:

```
{keys}
```

`{registries_d}/lab.yaml`:

```yaml
{yaml}```

the signed push:

```
{push}
```

and the whole of `{policy}`:

```json
{policy_text}```
""": """
**Indice 3.** Sur `host1`, dans cet ordre :

```
{keys}
```

`{registries_d}/lab.yaml` :

```yaml
{yaml}```

l'envoi signé :

```
{push}
```

et `{policy}` en entier :

```json
{policy_text}```
""",
    """
**Solution.**
{keys}
`{registries_d}/lab.yaml`:

```yaml
{registries_d_file}
```
{push}
`{policy}`:

```json
{policy_text}
```
`podman pull --tls-verify=false {rogue}` now fails: `Source image rejected: A signature was required,
but no signature exists`.
""": """
**Solution.**
{keys}
`{registries_d}/lab.yaml` :

```yaml
{registries_d_file}
```
{push}
`{policy}` :

```json
{policy_text}
```
`podman pull --tls-verify=false {rogue}` échoue désormais : `Source image rejected: A signature was required,
but no signature exists`.
""",
    "the image is signed, the signature in the registry": "l'image est signée, la signature dans le registre",
    "the unsigned image is refused": "l'image non signée est refusée",
    "the signed image is accepted": "l'image signée est acceptée",
    "the images of other namespaces are still accepted": "les images des autres espaces de noms sont toujours acceptées",
    "Part 6 — Root's containers in user namespaces": "Partie 6 — Les conteneurs de root dans des espaces de noms utilisateur",
    "Root's containers in user namespaces": "Les conteneurs de root dans des espaces de noms utilisateur",
    """
Section @@ref:userns@@. On `host1`:

1. Give the user `containers` the {count} subordinate uids and gids starting at {start}.
2. Start a container `sandbox` (`docker.io/library/alpine:latest`, command `sleep infinity`) in a user
   namespace of its own of **{size}** ids taken from them, with no capability, its image read-only, at
   most **{pids}** processes and **{memory} MiB** of memory.

Look at `/proc/<pid>/uid_map` of its process (`podman inspect -f '{{{{.State.Pid}}}}' sandbox`) and at
`ps`: which uid of host1 runs `sleep`?
""": """
Section @@ref:userns@@. Sur `host1` :

1. Donnez à l'utilisateur `containers` les {count} uid et gid subordonnés qui commencent à {start}.
2. Démarrez un conteneur `sandbox` (`docker.io/library/alpine:latest`, commande `sleep infinity`) dans son propre
   espace de noms utilisateur de **{size}** identifiants pris parmi eux, sans aucune capacité, son image en lecture
   seule, avec au plus **{pids}** processus et **{memory} Mio** de mémoire.

Regardez `/proc/<pid>/uid_map` de son processus (`podman inspect -f '{{{{.State.Pid}}}}' sandbox`) et
`ps` : quel uid de host1 exécute `sleep` ?
""",
    """
**Hint 1.** The entry of `containers`, `--userns=auto` with a size, and the options that harden and limit a container
are in section @@ref:userns@@.
""": """
**Indice 1.** L'entrée de `containers`, `--userns=auto` avec une taille, et les options qui durcissent et limitent un
conteneur sont dans la section @@ref:userns@@.
""",
    """
**Hint 2.**

- The same line goes into `{subuid}` **and** `{subgid}`: name, first id, number of ids. `usermod` cannot
  write it, since `containers` is not an account: add it yourself.
- `not enough unused IDs in user namespace`: that line is missing in one of the two files, which the
  message above it names.
- Everything is chosen when the container is created: to correct an option, `podman rm -f sandbox` and
  start again.
- To check: the third number of `uid_map` is {size}, and the line `CapEff` of `/proc/<pid>/status` holds
  zeros only.
""": """
**Indice 2.**

- La même ligne va dans `{subuid}` **et** dans `{subgid}` : nom, premier identifiant, nombre
  d'identifiants. `usermod` ne peut pas l'écrire, car `containers` n'est pas un compte : ajoutez-la
  vous-même.
- `not enough unused IDs in user namespace` : cette ligne manque dans l'un des deux fichiers, que
  nomme le message au-dessus.
- Tout se choisit à la création du conteneur : pour corriger une option, `podman rm -f sandbox`, puis
  recommencez.
- Pour vérifier : le troisième nombre d'`uid_map` est {size}, et la ligne `CapEff` de
  `/proc/<pid>/status` ne contient que des zéros.
""",
    """
**Hint 3.** On `host1`:

```
{code}
```
""": """
**Indice 3.** Sur `host1` :

```
{code}
```
""",
    """
**Solution.**
{code}
`uid_map` reads `0 <first id> {size}`, the first id taken in the range of `containers`; `ps` shows it.
""": """
**Solution.**
{code}
`uid_map` indique `0 <premier identifiant> {size}`, le premier identifiant étant pris dans la plage de
`containers` ; `ps` le montre.
""",
    "the ids of containers in subuid and subgid": "les identifiants de containers dans subuid et subgid",
    "sandbox in a user namespace of its own, of the size asked": "sandbox dans son propre espace de noms utilisateur, de la taille demandée",
    "no capability": "aucune capacité",
    "the image read-only": "l'image en lecture seule",
    "the limit of processes": "la limite de processus",
    "the limit of memory": "la limite de mémoire",
    "Bonus — An image moved to another host": "Bonus — Une image déplacée vers un autre hôte",
    "Bonus: an image moved to another host": "Bonus : une image déplacée vers un autre hôte",
    """
Section @@ref:scp@@. Tag `docker.io/library/alpine:latest` as `{image}` on `host1`, then copy it into
root's store on `registry` **over SSH, without the registry**. root of host1 has a key (`{key}`) that root
of registry accepts.
""": """
Section @@ref:scp@@. Taguez `docker.io/library/alpine:latest` en `{image}` sur `host1`, puis copiez-la dans le
stockage de root sur `registry` **par SSH, sans passer par le registre**. root de host1 a une clé (`{key}`) que
root de registry accepte.
""",
    """
**Hint 1.** `podman image scp`, and the connection it needs, are in section @@ref:scp@@.
""": """
**Indice 1.** `podman image scp`, et la connexion dont elle a besoin, sont dans la section @@ref:scp@@.
""",
    """
**Hint 2.**

- `ssh: handshake failed`: Podman does not look for your key by itself. Name it in a connection
  (`--identity {key}`), and copy to that connection.
- The destination is the name of the connection followed by **two** colons; with one, Podman answers
  `$SUDO_USER must be defined`.
- Check with `podman images` on `registry`: the name and the tag must be there.
""": """
**Indice 2.**

- `ssh: handshake failed` : Podman ne cherche pas votre clé tout seul. Nommez-la dans une connexion
  (`--identity {key}`), et copiez vers cette connexion.
- La destination est le nom de la connexion suivi de `::` ; avec un seul `:`, Podman répond
  `$SUDO_USER must be defined`.
- Vérifiez avec `podman images` sur `registry` : le nom et le tag doivent y être.
""",
    """
**Solution.**
{code}
Without `--identity`, `podman image scp root@registry::` fails (`ssh: handshake failed`).
""": """
**Solution.**
{code}
Sans `--identity`, `podman image scp root@registry::` échoue (`ssh: handshake failed`).
""",
    "the image is in root's store on registry": "l'image est dans le stockage de root sur registry",
    "a connection of host1 to registry": "une connexion de host1 vers registry",
}}
