"""OpenTofu: infrastructure as code.

What it teaches: describing infrastructure in files and letting a tool make the real world match:
the configuration, the state and the plan / apply loop of OpenTofu (``tofu``), with the provider
``kreuzwerker/docker`` on a Docker daemon; variables with validations, locals and outputs; modules and
``for_each``; the state (drift, adopting a hand-made value, ``import``, the lock); workspaces; secrets
(sensitive variables, values given in the environment, the state encrypted with a passphrase);
repairing a project that no longer applies; bonus, refactoring with ``moved`` and ``removed``.

Machines, one network ``lan`` (a switch, a /24 drawn in 192.168.0.0/16):

- ``infra``: the student's workstation and Docker host (``sysreseval/devops13`` 1.45, privileged, systemd:
  OpenTofu, the provider unpacked as a filesystem mirror, a Docker daemon of its own with the Docker Hub
  images of the image and ``lab/app:1``, the demo application of ``lib/docker_app.py`` built by ``initial``);
- ``client``: base13, from which the published services are reached.

Parts (100 + 6), each in a directory of its own under ``/root/tofu`` with its own containers, names and
ports: 1 ``first`` a project from an empty directory (a network, the application and its redis, a published
port) 14 · 2 ``variables`` two validated variables, ``terraform.tfvars``, a local, two outputs 14 ·
3 ``modules`` a local module called once with ``for_each`` for three services 14 · 4 ``state`` a deployed
project changed by hand: the restart policy put back, a memory limit adopted, a hand-made network imported,
nothing re-created 16 · 5 ``environments`` the same code in two workspaces 14 · 6 ``secrets`` a value only the
state holds (typed), a hard-coded password moved to a sensitive variable, the state encrypted, no secret left
in any file 16 · 7 ``repair`` a state lock held by a forgotten ``tofu apply``, two mistakes in the files, a
host port already taken 12 · bonus ``refactor`` a resource moved into a module with ``moved``, another
forgotten with ``removed`` 6.

States: ``initial`` addresses the machines, starts Docker, loads the images and builds ``lab/app:1``, writes
the CLI configuration that names the provider mirror (``/root/.tofurc``: given, since every ``tofu init`` needs
it without Internet access), creates the empty directories, writes and applies the given projects (parts 4, 6
and 7, the bonus), then makes what the parts start from: the hand-made changes of part 4 (``docker update``, a
network with a tenant container), the second apply of part 6 (so that a backup of the state exists), the
``tofu apply`` left waiting at its prompt and the broken files of part 7 with the container that holds the
port, the markers written inside the containers that must not be re-created.  ``restore_images`` (allowed to
the students) loads the images again.  Each ``solve_partN`` applies its part (a shell script, the same text
as the solution and the last hint of the question), ``solve_bonus_refactor`` the bonus, ``final`` all of them
(the typed answer through the cheat answers).

Grading: one command per project directory (``tofu_helpers.probe_cmd``: the lock file, the installed modules,
the workspaces, ``tofu show -json``, ``tofu output -json``, ``tofu validate -json`` and ``tofu plan
-detailed-exitcode``, every one with ``-lock=false`` and none that changes anything; further plans with other
``-var`` values for parts 2 and 6; ``TF_WORKSPACE`` for the two workspaces of part 5; the three variables of
part 6 in the environment), the state of the Docker daemon (``docker_helpers.snapshot_cmd``), the marker files
read through ``/proc/<pid>/root``, the raw state files and a search of the secrets in the files of part 6,
redis asked with and without its password from the network namespace of its container, the forgotten
``tofu apply`` found by its pid and start time, and the pages asked from ``client``.  Only what OpenTofu
manages counts: an element needs its resource in the state.  After ``sre restore`` the forgotten ``tofu apply``
of part 7 is gone (processes are not saved): its element is then given.
"""
import random
import secrets
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from docker_helpers import (
    app_document, app_source, blocks_cmd, host_config, load_images, networks_of, ns_tcp_cmd, parse_blocks,
    parse_snapshot, proc_file_cmd, published, restart_policy, running, snapshot_cmd, start_docker,
)
from docker_helpers import env as container_env
from http_proxy import parse_reply, request_cmd
from ips import random_ipv4networks
from net_config import set_net_config_entry
from tofu_helpers import (
    BACKUP_FILE, CLI_CONFIG_FILE, REQUIRED_PROVIDERS, STATE_FILE, apply_cmd, cli_config, holder_cmd,
    holder_start_cmd, init_cmd, parse_holder, parse_probe, parse_raw_state, parse_secret_scan, probe_cmd,
    raw_state_cmd, secret_scan_cmd, sensitive_marks, tfvars_values, variables_env, write_project,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("OpenTofu: infrastructure as code", fr="OpenTofu : l'infrastructure as code")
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

IMAGE = sre_docker_image("devops13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# measured after `final` (memory.current - inactive_file): see the notes of the lab
INFRA_WEIGHT = 150
MACHINES = ("infra", "client")

ROOT = "/root/tofu"
DIRS = {
    "part1": f"{ROOT}/first",
    "part2": f"{ROOT}/variables",
    "part3": f"{ROOT}/modules",
    "part4": f"{ROOT}/state",
    "part5": f"{ROOT}/environments",
    "part6": f"{ROOT}/secrets",
    "part7": f"{ROOT}/repair",
    "bonus": f"{ROOT}/refactor",
}
APP_DIR = "/root/app"
APP_IMAGE = "lab/app:1"
APP_PORT = 8080
APP_DOCKERFILE = (
    "FROM python:alpine\n"
    "WORKDIR /app\n"
    "COPY app.py .\n"
    f"EXPOSE {APP_PORT}\n"
    'CMD ["python3", "app.py"]\n'
)
# what the lab keeps for itself on infra (the students are root there: nothing here is an answer)
LAB_DIR = "/var/lib/sre-lab"
HOLDER_RECORD = f"{LAB_DIR}/holder"
HOLDER_LOG = f"{LAB_DIR}/holder.log"
NET_ID_FILE = f"{LAB_DIR}/legacy-network.id"
SOLVE_DIR = f"{LAB_DIR}/solve"
# a file written inside the containers that must not be re-created
MARKER_PATH = "/var/lib/sre-marker"
PORT_LOW, PORT_HIGH = 8100, 8999
REDIS_PORT = 6379
MODULE_CALL = "service"
MODULE_DIR = "modules/service"
UNIT_DIR = "modules/unit"
FRONT_ADDRESS = "module.front.docker_container.this"
OLD_ADDRESS = "docker_container.old"
LICENSE_ADDRESS = "terraform_data.license"

WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "lotus", "maple", "nectar", "onyx", "pearl", "quartz", "raven", "sorrel", "topaz", "umber", "willow",
         "yarrow", "zephyr")
PALETTE = ("red", "green", "blue", "orange", "purple", "teal", "gold", "silver", "pink", "brown")
SERVICES = ("blog", "wiki", "docs", "shop", "forum", "mail", "news", "status", "search", "billing")
ENVIRONMENTS = ("staging", "production", "testing", "preprod", "demo", "training", "review", "sandbox")


def _fill(template: str, **values) -> str:
    """*template* with each ``@name@`` replaced (HCL is full of braces: no ``str.format`` here)."""
    for key, value in values.items():
        template = template.replace(f"@{key}@", str(value))
    return template


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # one word per part: the prefix of its names
    stack: str = ''
    prefix2: str = ''
    prefix3: str = ''
    prefix4: str = ''
    prefix5: str = ''
    prefix6: str = ''
    prefix7: str = ''
    prefix8: str = ''
    port1: int = 0
    # part 2
    colors: list = field(default_factory=list)
    bad_color: str = ''
    port2: int = 0
    bad_port: int = 0
    # part 3: {service: port}
    services: dict = field(default_factory=dict)
    # part 4
    memory_mb: int = 0
    marker4: str = ''
    # part 5: {workspace: port}
    environments: dict = field(default_factory=dict)
    # part 6
    redis_password: str = ''
    other_password: str = ''
    license_key: str = ''
    passphrase: str = ''
    # part 7
    port7_old: int = 0
    port7_taken: int = 0
    port7_alt: int = 0
    # bonus
    marker_front: str = ''
    marker_archive: str = ''

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        words = rng.sample(WORDS, 12)
        ports = rng.sample(range(PORT_LOW, PORT_HIGH + 1), 10)
        colors = rng.sample(PALETTE, 4)
        alphabet = string.ascii_letters + string.digits
        data = cls(
            stack=words[0], prefix2=words[1], prefix3=words[2], prefix4=words[3], prefix5=words[4],
            prefix6=words[5], prefix7=words[6], prefix8=words[7],
            port1=ports[0],
            colors=colors[:3], bad_color=colors[3], port2=ports[1],
            bad_port=rng.choice((rng.randint(1024, PORT_LOW - 1), rng.randint(PORT_HIGH + 1, 9999))),
            services=dict(zip(rng.sample(SERVICES, 3), ports[2:5])),
            memory_mb=16 * rng.randint(4, 12),
            marker4=secrets.token_hex(6),
            environments=dict(zip(rng.sample(ENVIRONMENTS, 2), ports[5:7])),
            redis_password=''.join(rng.choice(alphabet) for _ in range(20)),
            other_password=''.join(rng.choice(alphabet) for _ in range(20)),
            license_key=f"{words[8]}-{secrets.token_hex(4)}",
            passphrase="-".join(words[9:12]) + f"-{rng.randint(1000, 9999)}",
            port7_old=ports[7], port7_taken=ports[8], port7_alt=ports[9],
            marker_front=secrets.token_hex(6),
            marker_archive=secrets.token_hex(6),
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("192.168.0.0/16"))[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in (("infra", 10), ("client", 100)):
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        # the network made by hand in part 4 (inside the Docker daemon of infra)
        data.nets.legacy = random_ipv4networks(24, from_network=IPv4Network("10.128.0.0/9"))[0]
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    # the names of the instance
    @property
    def net1(self) -> str:
        return f"{self.stack}-net"

    @property
    def web1(self) -> str:
        return f"{self.stack}-web"

    @property
    def cache1(self) -> str:
        return f"{self.stack}-cache"

    @property
    def color(self) -> str:
        return self.colors[0]

    @property
    def name2(self) -> str:
        return f"{self.prefix2}-{self.color}"

    def service_name(self, service: str) -> str:
        return f"{self.prefix3}-{service}"

    @property
    def api(self) -> str:
        return f"{self.prefix4}-api"

    @property
    def legacy_net(self) -> str:
        return f"{self.prefix4}-legacy"

    @property
    def tenant(self) -> str:
        return f"{self.prefix4}-tenant"

    @property
    def legacy_gateway(self) -> str:
        return str(next(self.nets.legacy.hosts()))

    def environment_name(self, environment: str) -> str:
        return f"{self.prefix5}-{environment}"

    @property
    def cache6(self) -> str:
        return f"{self.prefix6}-cache"

    @property
    def portal(self) -> str:
        return f"{self.prefix7}-portal"

    @property
    def worker(self) -> str:
        return f"{self.prefix7}-worker"

    @property
    def squatter(self) -> str:
        return f"{self.prefix7}-guest"

    @property
    def front(self) -> str:
        return f"{self.prefix8}-front"

    @property
    def archive(self) -> str:
        return f"{self.prefix8}-archive"


# ---------------------------------------------------------------------------
# the files: the given projects and the reference solutions
# ---------------------------------------------------------------------------

IMAGE_BLOCK = _fill('''resource "docker_image" "app" {
  name         = "@image@"
  keep_locally = true
}
''', image=APP_IMAGE)

REDIS_IMAGE_BLOCK = '''resource "docker_image" "redis" {
  name         = "redis:alpine"
  keep_locally = true
}
'''


def first_files(d: Data) -> dict:
    return {"main.tf": REQUIRED_PROVIDERS + "\n" + _fill('''resource "docker_network" "net" {
  name = "@net@"
}

''', net=d.net1) + IMAGE_BLOCK + "\n" + REDIS_IMAGE_BLOCK + _fill('''
resource "docker_container" "cache" {
  name  = "@cache@"
  image = docker_image.redis.image_id

  networks_advanced {
    name = docker_network.net.name
  }
}

resource "docker_container" "web" {
  name  = "@web@"
  image = docker_image.app.image_id
  env   = ["APP_NAME=@stack@", "REDIS_HOST=${docker_container.cache.name}"]

  networks_advanced {
    name = docker_network.net.name
  }
  ports {
    internal = @app_port@
    external = @port@
  }
}
''', cache=d.cache1, web=d.web1, stack=d.stack, app_port=APP_PORT, port=d.port1)}


def variables_files(d: Data) -> dict:
    return {
        "variables.tf": _fill('''variable "color" {
  type        = string
  description = "the color the application shows"

  validation {
    condition     = contains([@quoted@], var.color)
    error_message = "The color must be one of @listed@."
  }
}

variable "port" {
  type        = number
  description = "the port of infra the application is published on"

  validation {
    condition     = var.port >= @low@ && var.port <= @high@
    error_message = "The port must be between @low@ and @high@."
  }
}
''', quoted=", ".join(f'"{c}"' for c in d.colors), listed=", ".join(d.colors), low=PORT_LOW, high=PORT_HIGH),
        "terraform.tfvars": _fill('color = "@color@"\nport  = @port@\n', color=d.color, port=d.port2),
        "main.tf": REQUIRED_PROVIDERS + _fill('''
locals {
  name = "@prefix@-${var.color}"
}

''', prefix=d.prefix2) + IMAGE_BLOCK + _fill('''
resource "docker_container" "app" {
  name  = local.name
  image = docker_image.app.image_id
  env   = ["APP_NAME=${local.name}", "APP_COLOR=${var.color}"]

  ports {
    internal = @app_port@
    external = var.port
  }
}

output "container_name" {
  value = docker_container.app.name
}

output "url" {
  value = "http://infra:${var.port}/"
}
''', app_port=APP_PORT),
    }


def modules_files(d: Data) -> dict:
    services = "".join(f"    {name} = {port}\n" for name, port in d.services.items())
    return {
        f"{MODULE_DIR}/main.tf": REQUIRED_PROVIDERS + _fill('''
variable "name" {
  type = string
}

variable "port" {
  type = number
}

variable "image" {
  type = string
}

resource "docker_container" "this" {
  name  = var.name
  image = var.image
  env   = ["APP_NAME=${var.name}"]

  ports {
    internal = @app_port@
    external = var.port
  }
}

output "url" {
  value = "http://infra:${var.port}/"
}
''', app_port=APP_PORT),
        "main.tf": REQUIRED_PROVIDERS + _fill('''
variable "services" {
  type = map(number)
  default = {
@services@  }
}

''', services=services) + IMAGE_BLOCK + _fill('''
module "@call@" {
  source   = "./@module@"
  for_each = var.services

  name  = "@prefix@-${each.key}"
  port  = each.value
  image = docker_image.app.image_id
}

output "urls" {
  value = { for name, service in module.@call@ : name => service.url }
}
''', call=MODULE_CALL, module=MODULE_DIR, prefix=d.prefix3),
    }


def state_main(d: Data, adopted: bool) -> str:
    memory = _fill("  memory      = @memory@\n  memory_swap = @memory@\n", memory=d.memory_mb) if adopted else ""
    pad = "    " if adopted else ""
    return REQUIRED_PROVIDERS + "\n" + IMAGE_BLOCK + _fill('''
resource "docker_container" "api" {
  name    @pad@= "@api@"
  image   @pad@= docker_image.app.image_id
  restart @pad@= "unless-stopped"
@memory@  env     @pad@= ["APP_NAME=@api@"]
}
''', api=d.api, memory=memory, pad=pad)


def state_given(d: Data) -> dict:
    return {"main.tf": state_main(d, adopted=False)}


def state_files(d: Data) -> dict:
    return {
        "main.tf": state_main(d, adopted=True),
        "legacy.tf": _fill('''import {
  to = docker_network.legacy
  id = "@name@"
}

resource "docker_network" "legacy" {
  name = "@name@"

  ipam_config {
    subnet  = "@subnet@"
    gateway = "@gateway@"
  }
}
''', name=d.legacy_net, subnet=d.nets.legacy, gateway=d.legacy_gateway),
    }


def environments_files(d: Data) -> dict:
    ports = ", ".join(f"{name} = {port}" for name, port in d.environments.items())
    return {"main.tf": REQUIRED_PROVIDERS + _fill('''
variable "ports" {
  type    = map(number)
  default = { @ports@ }
}

locals {
  environment = terraform.workspace
}

''', ports=ports) + IMAGE_BLOCK + _fill('''
resource "docker_container" "app" {
  name  = "@prefix@-${local.environment}"
  image = docker_image.app.image_id
  env   = ["APP_NAME=${local.environment}"]

  ports {
    internal = @app_port@
    external = var.ports[local.environment]
  }
}
''', prefix=d.prefix5, app_port=APP_PORT)}


def secrets_main(d: Data, solved: bool) -> str:
    sensitive = "\n  sensitive = true" if solved else ""
    pad = "     " if solved else ""
    variables = _fill('''
variable "license_key" {
  type @pad@= string@sensitive@
}
''', sensitive=sensitive, pad=pad)
    if solved:
        variables += '''
variable "redis_password" {
  type      = string
  sensitive = true
}

variable "state_passphrase" {
  type      = string
  sensitive = true
}
'''
    password = "var.redis_password" if solved else f'"{d.redis_password}"'
    return REQUIRED_PROVIDERS + variables + _fill('''
resource "terraform_data" "license" {
  input = var.license_key
}

''') + REDIS_IMAGE_BLOCK + _fill('''
resource "docker_container" "cache" {
  name    = "@cache@"
  image   = docker_image.redis.image_id
  command = ["redis-server", "--requirepass", @password@]
}
''', cache=d.cache6, password=password)


ENCRYPTION_TF = '''terraform {
  encryption {
    key_provider "pbkdf2" "main" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "main" {
      keys = key_provider.pbkdf2.main
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }

    plan {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
'''


def secrets_given(d: Data) -> dict:
    return {"main.tf": secrets_main(d, solved=False)}


def secrets_files(d: Data) -> dict:
    return {"main.tf": secrets_main(d, solved=True), "encryption.tf": ENCRYPTION_TF}


def repair_main(d: Data, version: str) -> str:
    """The project of part 7: ``v1`` as applied, ``v2`` with the change the forgotten apply waits on,
    ``broken`` as the student finds it, ``fixed`` the reference."""
    port = {"v1": d.port7_old, "v2": d.port7_old, "broken": d.port7_taken, "fixed": d.port7_alt}[version]
    env = f'"APP_NAME={d.portal}"' + ('' if version == "v1" else ', "APP_VERSION=2"')
    text = REQUIRED_PROVIDERS + "\n" + IMAGE_BLOCK + _fill('''
resource "docker_container" "portal" {
  name  = "@portal@"
  image = docker_image.app.image_id
  env   = [@env@]

  ports {
    internal = @app_port@
    external = @port@
  }
}
''', portal=d.portal, env=env, app_port=APP_PORT, port=port)
    if version == "broken":
        text += _fill('''
resource "docker_container" "worker" {
  name        = "@worker@"
  image       = docker_image.application.image_id
  environment = ["APP_NAME=@worker@"]
}
''', worker=d.worker)
    elif version == "fixed":
        text += _fill('''
resource "docker_container" "worker" {
  name  = "@worker@"
  image = docker_image.app.image_id
  env   = ["APP_NAME=@worker@"]
}
''', worker=d.worker)
    return text


UNIT_MODULE = REQUIRED_PROVIDERS + '''
variable "name" {
  type = string
}

variable "image" {
  type = string
}

resource "docker_container" "this" {
  name  = var.name
  image = var.image
  env   = ["APP_NAME=${var.name}"]
}
'''


def refactor_given(d: Data) -> dict:
    return {
        f"{UNIT_DIR}/main.tf": UNIT_MODULE,
        "main.tf": REQUIRED_PROVIDERS + "\n" + IMAGE_BLOCK + _fill('''
resource "docker_container" "old" {
  name  = "@front@"
  image = docker_image.app.image_id
  env   = ["APP_NAME=@front@"]
}

resource "docker_container" "archive" {
  name  = "@archive@"
  image = docker_image.app.image_id
  env   = ["APP_NAME=@archive@"]
}
''', front=d.front, archive=d.archive),
    }


def refactor_files(d: Data) -> dict:
    return {"main.tf": REQUIRED_PROVIDERS + "\n" + IMAGE_BLOCK + _fill('''
module "front" {
  source = "./@unit@"

  name  = "@front@"
  image = docker_image.app.image_id
}

moved {
  from = docker_container.old
  to   = module.front.docker_container.this
}

removed {
  from = docker_container.archive

  lifecycle {
    destroy = false
  }
}
''', unit=UNIT_DIR, front=d.front)}


# ---------------------------------------------------------------------------
# the solutions: shell scripts, the same in the solve states, the last hints and the instructor texts
# ---------------------------------------------------------------------------


def _heredocs(files: dict) -> list:
    lines = []
    for path, content in files.items():
        if "/" in path:
            lines.append(f"mkdir -p {path.rsplit('/', 1)[0]}")
        lines += [f"cat > {path} <<'EOF'"] + content.rstrip("\n").split("\n") + ["EOF"]
    return lines


def sol_part1(d: Data) -> list:
    return [f"cd {DIRS['part1']}"] + _heredocs(first_files(d)) + ["tofu init", "tofu plan", "tofu apply -auto-approve"]


def sol_part2(d: Data) -> list:
    return ([f"cd {DIRS['part2']}"] + _heredocs(variables_files(d))
            + ["tofu init", "tofu apply -auto-approve", "tofu output",
               f"tofu plan -var 'color={d.colors[1]}'", f"tofu plan -var 'color={d.bad_color}'"])


def sol_part3(d: Data) -> list:
    return ([f"cd {DIRS['part3']}"] + _heredocs(modules_files(d))
            + ["tofu init", "tofu apply -auto-approve", "tofu state list", "tofu output urls"])


def sol_part4(d: Data) -> list:
    return ([f"cd {DIRS['part4']}", "tofu plan", f"docker network inspect {d.legacy_net}"]
            + _heredocs(state_files(d)) + ["tofu plan", "tofu apply -auto-approve", "tofu plan"])


def sol_part5(d: Data) -> list:
    lines = [f"cd {DIRS['part5']}"] + _heredocs(environments_files(d)) + ["tofu init"]
    for name in d.environments:
        lines += [f"tofu workspace select -or-create {name}", "tofu apply -auto-approve"]
    return lines + ["tofu workspace list"]


def license_key_cmd() -> str:
    """Reads the license key in the state (never written in a hint: it is the typed answer)."""
    return ("tofu show -json | jq -r '.values.root_module.resources[] | "
            f"select(.address == \"{LICENSE_ADDRESS}\") | .values.input'")


def sol_part6(d: Data) -> list:
    return ([f"cd {DIRS['part6']}",
             f"export TF_VAR_state_passphrase='{d.passphrase}'",
             f"export TF_VAR_redis_password='{d.redis_password}'",
             f"export TF_VAR_license_key=\"$({license_key_cmd()})\""]
            + _heredocs(secrets_files(d))
            + ["tofu plan", "tofu apply -auto-approve", f"rm -f {BACKUP_FILE}",
               'grep -rlF -e "$TF_VAR_redis_password" -e "$TF_VAR_license_key" --exclude-dir=.terraform .',
               "tofu plan"])


def sol_part7(d: Data) -> list:
    return ([f"cd {DIRS['part7']}", "tofu plan", "pgrep -a tofu", "pkill -x tofu", "sleep 2", "tofu validate"]
            + _heredocs({"main.tf": repair_main(d, "fixed")})
            + ["tofu validate", "tofu apply -auto-approve", "tofu plan"])


def sol_bonus_refactor(d: Data) -> list:
    return ([f"cd {DIRS['bonus']}"] + _heredocs(refactor_files(d))
            + ["tofu init", "tofu plan", "tofu apply -auto-approve", "tofu state list"])


def _code(lines, lang: str = '') -> str:
    text = "\n".join(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "infra": {**INIT, "color": "lightblue", "weight": INFRA_WEIGHT},
        "client": {"color": "lightgrey"},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Infrastructure as code"), tag="iac")
            + tr("""
Servers, networks and containers can be created by hand, one command after another. It works once; nobody
knows afterwards what was done, in which order, nor how to do it again. **Infrastructure as code** describes
the wanted result in text files, kept in a version control system, and lets a tool make the real world match:

- the description is **declarative**: you write *what* must exist (a network, two containers, a published
  port), not the commands that create it;
- the tool compares the description with what exists and computes a **plan**: what to create, to change, to
  destroy. You read the plan, then the tool **applies** it;
- applying a second time changes nothing (**idempotence**); a change is made by editing the files.

**OpenTofu** is such a tool: the open-source fork of Terraform, hosted by the Linux Foundation, with the same
language and file formats; its command is `tofu`. By itself it knows nothing about Docker, clouds or DNS:
each kind of infrastructure is handled by a plug-in, a **provider**, that OpenTofu installs from a registry
(`registry.opentofu.org`). This lab uses the provider `kreuzwerker/docker`, which manages the objects of a
Docker daemon; what you learn with it applies to every other provider.

Three things to keep apart; they come back in every section:

| | where | what it is |
|---|---|---|
| the **configuration** | the `.tf` files of a directory | what you want |
| the **state** | the file `terraform.tfstate` | what OpenTofu created, with the identifier of each object |
| the **real infrastructure** | here, the Docker daemon | what exists |
""")
            + info_subtitle(tr("A project and its commands"), tag="workflow")
            + tr("""
A **project** is a directory: OpenTofu reads every `.tf` file in it (not in its sub-directories) as one
configuration. The file names are free; `main.tf`, `variables.tf` and `outputs.tf` are habits. The language is
HCL: **blocks** with a type and labels, which hold **arguments** `name = value` and other blocks.

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

resource "docker_network" "backend" {
  name = "backend"
}
```

`terraform { required_providers }` names the providers of the project: without it, OpenTofu looks for a
provider `hashicorp/docker`, which does not exist. A block `resource "TYPE" "NAME"` declares one object;
`TYPE.NAME` (here `docker_network.backend`) is its **address**, in the configuration and in the state.

| command | what it does |
|---|---|
| `tofu init` | installs the providers and the modules into `.terraform/`, and writes `.terraform.lock.hcl` (the exact version and the checksums of each provider; a file to commit). Run it first, and again after adding a provider or a module |
| `tofu fmt` | rewrites the files with the standard layout |
| `tofu validate` | checks the syntax, the names and the types, without looking at the real infrastructure |
| `tofu plan` | reads the real objects, compares, prints the plan; changes nothing |
| `tofu apply` | prints the plan, asks for `yes`, makes the changes (`-auto-approve`: no question) |
| `tofu destroy` | destroys everything the state holds |
| `tofu show`, `tofu state list` | what the state holds |

In a plan, `+` is an object to create, `-` one to destroy, `~` one changed in place, and `-/+` one **destroyed
then created again**, because an argument that cannot change on a living object was edited: the plan writes
`# forces replacement` beside it. The last line counts them: `Plan: 2 to add, 0 to change, 0 to destroy.`
Read it before you answer `yes`.

**In this lab** the machines have no Internet access. The provider is in a directory of `infra`, and the file
`/root/.tofurc` (the *CLI configuration*, given) tells `tofu init` to take it there instead of asking the
registry:

```
provider_installation {
  filesystem_mirror {
    path    = "/usr/local/share/sre-tofu/providers"
    include = ["registry.opentofu.org/*/*"]
  }
  direct {
    exclude = ["registry.opentofu.org/*/*"]
  }
}
```
""")
            + info_subtitle(tr("The Docker provider"), tag="docker")
            + tr("""
The provider talks to the Docker daemon of the machine, through its socket. Its main resources:

```
resource "docker_image" "web" {
  name         = "nginx:alpine"
  keep_locally = true                  # tofu destroy leaves the image in Docker
}

resource "docker_container" "web" {
  name  = "web"
  image = docker_image.web.image_id
  env   = ["MODE=demo", "LEVEL=2"]

  networks_advanced {
    name = docker_network.backend.name
  }
  ports {
    internal = 80                      # the port in the container
    external = 9080                    # the port of the host
  }
}
```

- `docker_image` makes an image available: it pulls it when the daemon does not have it (here every image is
  already there). A container names its image by **identifier**: `docker_image.web.image_id`.
- `docker_network` is a user-defined network: the containers attached to it (`networks_advanced`) reach each
  other **by name**, through the DNS of Docker.
- `docker_container`: `env` (a list of `NAME=value`), `ports` (one block per published port), `restart` (`no`,
  `always`, `unless-stopped`, `on-failure`), `memory` and `memory_swap` (in MiB), `command` (a list)...

`docker_image.web.image_id` and `docker_network.backend.name` are **references** to attributes of other
resources. A reference does two things: it gives the value, and it tells OpenTofu the order (the network and
the image before the container). You never write the order yourself.
""")
            + info_subtitle(tr("Variables, locals and outputs"), tag="variables")
            + tr("""
A **variable** is an input of the configuration, a **local** a name for an expression, an **output** a result
shown after `apply`:

```
variable "tier" {
  type        = string
  description = "the size of the service"
  default     = "small"

  validation {
    condition     = contains(["small", "large"], var.tier)
    error_message = "The tier must be small or large."
  }
}

locals {
  name = "shop-${var.tier}"
}

output "name" {
  value = local.name
}
```

- Types: `string`, `number`, `bool`, `list(string)`, `map(number)`, `object({...})`. A variable without a
  `default` is required.
- `"${...}"` inserts an expression in a string; `var.NAME` and `local.NAME` read a variable and a local.
- A `validation` block refuses a value before anything is planned. Its `condition` is an expression that must
  be true: `var.n >= 1 && var.n <= 4`, `contains(list, value)`, `can(regex("^[a-z]+$", var.name))`.
- Where a value comes from, the later one winning: the `default`; the environment variable `TF_VAR_NAME`; the
  file `terraform.tfvars` (lines `name = value`), read without being asked; the files `*.auto.tfvars`; the
  options `-var 'NAME=value'` and `-var-file=FILE` of the command.
- `tofu output` prints the outputs of the last `apply`; `tofu output -json` is for a program, `tofu output
  -raw NAME` gives one value alone.

`tofu plan -var 'tier=large'` shows what another value would change, and changes nothing: a quick way to try
a variable, or its validation.
""")
            + info_subtitle(tr("Modules"), tag="modules")
            + tr("""
A **module** is a directory of `.tf` files used as a building block: its variables are its inputs, its outputs
its results, and its resources are created once per use. The directory you run `tofu` in is the **root
module**; it calls the others with a `module` block. A module, in `modules/site/main.tf`:

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

variable "name" {
  type = string
}

variable "image" {
  type = string
}

resource "docker_container" "this" {
  name  = var.name
  image = var.image
}

output "id" {
  value = docker_container.this.id
}
```

and its call, in the `main.tf` of the root module:

```
module "site" {
  source   = "./modules/site"
  for_each = toset(["north", "south"])

  name  = "site-${each.key}"
  image = docker_image.web.image_id
}

output "ids" {
  value = { for key, site in module.site : key => site.id }
}
```

- A module sees nothing of its caller but its inputs: what it needs (an image, a port) is passed as a
  variable.
- **Each module names its own providers** (`required_providers`); without that, `tofu init` looks for
  `hashicorp/docker`.
- After adding or moving a module, run `tofu init` again (`Module not installed` otherwise).
- `for_each` (a map or a set of strings; `each.key`, `each.value`) and `count` (`count.index`) make several
  copies of a resource or of a module. Their addresses carry the key:
  `module.site["north"].docker_container.this`.
- An output of a module is read as `module.site["north"].id`; `{ for key, site in module.site : key =>
  site.id }` builds the map of all of them.
""")
            + info_subtitle(tr("The state"), tag="state")
            + tr("""
The **state** (`terraform.tfstate`, a JSON file in the project with the default *local backend*) records each
resource OpenTofu created: its address, the identifier of the real object and its attributes as last seen. It
is how OpenTofu knows that `docker_container.web` *is* the container `3f2a…`. Without the state, it would
create everything again.

| command | what it shows |
|---|---|
| `tofu state list` | the addresses the state holds |
| `tofu state show ADDRESS` | one resource with its attributes |
| `tofu show -json` | everything, for a program (`jq`) |

**Drift.** `plan` and `apply` first read the real objects again. When somebody changed an object by hand, the
plan shows the difference and proposes to put the object back as the configuration says: a line
`~ restart = "always" -> "no"` (the real value, then the value of the configuration), or `- memory = 96 ->
null` for an argument that the configuration does not set at all. Two answers: `apply` (the configuration
wins), or edit the configuration so that it says what is now wanted (the plan then shows no change for that
argument). An object removed by hand is planned for creation.

**Import.** An object that exists but was not created by OpenTofu is unknown to the state: declaring it would
create a second one, or fail because the name is taken. An `import` block adopts it:

```
import {
  to = docker_network.backbone
  id = "backbone"                # how the provider identifies the object: here, its name
}

resource "docker_network" "backbone" {
  name = "backbone"

  ipam_config {
    subnet  = "192.0.2.0/24"
    gateway = "192.0.2.1"
  }
}
```

The `resource` block must describe the object **as it is**: `tofu plan` then says `1 to import, 0 to add, 0 to
change, 0 to destroy`. If it says that the resource *must be replaced*, an argument differs from the real
object (compare with `docker network inspect`): correct the block, do not apply. `tofu import ADDRESS ID` does
the same from the command line. Not every object can be adopted as it is: with this provider a network can, a
running container cannot (its import plans a replacement).

**The lock.** Two `apply` at the same time would corrupt the state, so a command that may write the state
**locks** it first. With the local backend, the lock is held by the running `tofu` process and described in
the file `.terraform.tfstate.lock.info`; another command then answers:

```
Error: Error acquiring the state lock

Error message: resource temporarily unavailable
Lock Info:
  ID:        6a1c0b8e-52f1-9c1f-2f0e-0b7c3a5d9e44
  Path:      terraform.tfstate
  Operation: OperationTypeApply
  Who:       root@infra
  Version:   1.13.13
  Created:   2026-11-03 09:12:44.512384771 +0000 UTC
```

The message says who holds the lock, for what and since when. The cure is to let that command end, or to end
it. `tofu force-unlock ID` is for a lock **left behind** by a process that died (with a remote backend): it
does not take the lock from a living process (here it answers `LocalState not locked`). `-lock=false` ignores
the lock: for reading only.

`terraform.tfstate.backup` is the state as it was before the last change.
""")
            + info_subtitle(tr("Workspaces"), tag="workspaces")
            + tr("""
A **workspace** is another state for the same configuration: the same files deployed several times (a staging
and a production, for instance), each deployment with its own objects.

```
tofu workspace list              # the workspaces; * marks the current one (default at first)
tofu workspace new blue          # creates blue and switches to it
tofu workspace select blue
tofu workspace show
```

`plan` and `apply` work on the current workspace only. The configuration reads its name as
`terraform.workspace`, to give each deployment its own names and values:

```
variable "ports" {
  type    = map(number)
  default = { blue = 9081, green = 9082 }
}

resource "docker_container" "web" {
  name  = "web-${terraform.workspace}"
  image = docker_image.web.image_id

  ports {
    internal = 80
    external = var.ports[terraform.workspace]
  }
}
```

With the local backend, the state of a workspace other than `default` is the file
`terraform.tfstate.d/NAME/terraform.tfstate`. The workspaces share the code and the providers, not the
objects: two workspaces that give a container the same name, or the same port, collide in Docker.
""")
            + info_subtitle(tr("Secrets"), tag="secrets")
            + tr("""
Passwords, keys and tokens meet three places in a project, and each needs its own answer.

**1. The configuration.** A secret written in a `.tf` or a `.tfvars` file ends in the version control system,
for ever. Declare a variable without a default, and give its value when the command runs, in the environment:

```
variable "db_password" {
  type      = string
  sensitive = true
}
```

```
export TF_VAR_db_password='...'        # from a secrets manager, a CI secret, a prompt (read -s)
tofu apply
```

**2. What the commands print.** `sensitive = true`, on a variable or on an output, makes `plan`, `apply` and
`tofu output` print `(sensitive value)` or `<sensitive>` in place of the value, and of everything computed
from it. It hides; it does not protect: `tofu output -json`, `tofu output -raw NAME` and `tofu show -json`
still give the value.

**3. The state.** The state holds **every attribute of every resource in clear**, sensitive or not: the
command line of a container with its password, a generated key... Whoever reads `terraform.tfstate` reads the
secrets. OpenTofu (not Terraform) can **encrypt the state** itself:

```
terraform {
  encryption {
    key_provider "pbkdf2" "main" {
      passphrase = var.state_passphrase            # at least 16 characters
    }

    method "aes_gcm" "main" {
      keys = key_provider.pbkdf2.main
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate        # to read the state that is still in clear
      }
    }

    plan {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

- a **key provider** makes the key: `pbkdf2` derives it from a passphrase; others ask a key service (AWS KMS,
  GCP KMS, OpenBao);
- a **method** encrypts with that key (`aes_gcm`); the blocks `state` and `plan` say which method protects the
  state and the saved plans;
- the `fallback` is what lets OpenTofu read the existing state, which is not encrypted yet. The state is
  written encrypted by the next `apply`. Once that is done, the fallback can go, and `enforced = true` in the
  `state` block refuses any state in clear;
- from then on every command needs the passphrase, and nothing reads the state without it;
- **the backup is a file too**: a `terraform.tfstate.backup` written before the encryption still holds an
  earlier state in clear, until a later change replaces it. Look for a secret in every file of the project:
  `grep -rl 'the secret' --exclude-dir=.terraform .`
""")
            + info_subtitle(tr("Changing the code without touching the objects"), tag="refactor")
            + tr("""
Renaming a resource in the files changes its address: OpenTofu sees one object to destroy (the old address)
and one to create (the new one). To change the code and keep the objects, say what happened:

```
moved {
  from = docker_container.web
  to   = module.site.docker_container.this
}
```

The object of the state takes the new address (the plan says `has moved to`). It works for a rename, into
or out of a module, to or from a key of `for_each`. The destination must describe the same object: an
argument that differs is planned as a change, or as a replacement.

```
removed {
  from = docker_container.archive

  lifecycle {
    destroy = false
  }
}
```

A `removed` block, written in place of the `resource` block, makes OpenTofu **forget** the object without
destroying it: it keeps running, and somebody else manages it from now on. `tofu state mv` and `tofu state
rm` do the same from the command line, but leave nothing in the code for the colleagues who share the
project and its history.
""")
            + info_subtitle(tr("When a command fails"), tag="debug")
            + tr("""
- **`tofu validate`** finds what is wrong in the files themselves: a reference to a resource that is not
  declared, an argument that the resource type does not have, a wrong type. It may not report everything at
  once: correct, then run it again.
- **`tofu plan`** fails on what needs the state or the values: a variable without a value, the state lock.
- **`tofu apply`** can still fail after a correct plan, because only the real system knows some answers: a
  port already taken, a name in use, a full disk. OpenTofu stops there; what was created before stays, and is
  in the state. A resource whose creation failed halfway is marked **tainted**: the next plan replaces it.
- `tofu apply -replace=ADDRESS` forces the replacement of one resource; `TF_LOG=DEBUG tofu plan` shows what
  the provider does.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "127.0.0.1 localhost\n" + "".join(f"{d.ip(m)} {m}\n" for m in MACHINES)

    def load_lab_images(self, step: int = 1):
        """The Docker Hub images of the image, and the demo application built as ``lab/app:1``."""
        load_images(self, "infra", step=step)
        self.file("infra", f"{APP_DIR}/app.py", app_source(), step=step)
        self.file("infra", f"{APP_DIR}/Dockerfile", APP_DOCKERFILE, step=step)
        self.cmd("infra", f"docker build -q -t {APP_IMAGE} {APP_DIR}", step=step, timeout=180)

    def _marker_cmd(self, container: str, marker: str) -> str:
        return f"docker exec {container} sh -c 'echo {marker} > {MARKER_PATH}'"

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
        # no name server on infra: a lookup of the registry fails at once instead of waiting
        self.file("infra", "/etc/resolv.conf", "nameserver 127.0.0.1\n")
        self.file("client", "/etc/resolv.conf", "")
        start_docker(self, "infra", step=1)
        # step 2: the images, the CLI configuration, the directories
        self.load_lab_images(step=2)
        self.file("infra", CLI_CONFIG_FILE, cli_config(), step=2)
        self.cmd("infra", f"mkdir -p {' '.join(DIRS.values())} {SOLVE_DIR} && chmod 700 {LAB_DIR}", step=2)
        # step 3: the given projects, applied
        write_project(self, "infra", DIRS["part4"], state_given(d), step=3)
        write_project(self, "infra", DIRS["part6"], secrets_given(d), step=3)
        write_project(self, "infra", DIRS["part7"], {"main.tf": repair_main(d, "v1")}, step=3)
        write_project(self, "infra", DIRS["bonus"], refactor_given(d), step=3)
        for key, variables in (("part4", None), ("part6", {"license_key": "to-be-given"}), ("part7", None),
                               ("bonus", None)):
            self.cmd("infra", init_cmd(DIRS[key]), step=3, timeout=120)
            self.cmd("infra", apply_cmd(DIRS[key], env=variables_env(variables)), step=3, timeout=180)
        # step 4, part 4: what the colleagues did by hand
        self.cmd("infra", f"docker update --restart=no --memory {d.memory_mb}m --memory-swap {d.memory_mb}m "
                          f"{d.api} >/dev/null; " + self._marker_cmd(d.api, d.marker4), step=4, timeout=60)
        self.cmd("infra", f"docker network create --subnet {d.nets.legacy} {d.legacy_net} >/dev/null && "
                          f"docker network inspect -f '{{{{.Id}}}}' {d.legacy_net} > {NET_ID_FILE}; "
                          f"docker run -d --name {d.tenant} --network {d.legacy_net} alpine tail -f /dev/null "
                          ">/dev/null", step=4, timeout=60)
        # part 6: the license key given on a command line; a second apply, so that a backup of the state exists
        self.cmd("infra", apply_cmd(DIRS["part6"], env=variables_env({"license_key": d.license_key})), step=4,
                 timeout=180)
        # bonus: the data a new container would not have
        self.cmd("infra", self._marker_cmd(d.front, d.marker_front) + "; "
                 + self._marker_cmd(d.archive, d.marker_archive), step=4, timeout=60)
        # part 7: a change, the apply that was never answered, then the files as the colleague left them and
        # the container that holds the port
        write_project(self, "infra", DIRS["part7"], {"main.tf": repair_main(d, "v2")}, step=4)
        self.cmd("infra", holder_start_cmd(DIRS["part7"], HOLDER_RECORD, HOLDER_LOG), step=4, timeout=90)
        write_project(self, "infra", DIRS["part7"], {"main.tf": repair_main(d, "broken")}, step=5)
        self.cmd("infra", f"docker run -d --name {d.squatter} -p {d.port7_taken}:80 nginx:alpine >/dev/null",
                 step=5, timeout=60)

    @sre_state(user_allowed=True, description=tr(
        "Loads the images of the lab again into the Docker daemon of infra and builds lab/app:1 again (after a "
        "`tofu destroy` without `keep_locally`, or a `docker system prune -a`, for example).",
        fr="Recharge les images du TP dans le démon Docker de infra et reconstruit lab/app:1 (après un "
           "`tofu destroy` sans `keep_locally`, ou un `docker system prune -a`, par exemple)."))
    def restore_images(self):
        self.load_lab_images()

    # one helper per part, used by its solve_ state and by final: the solution of the question, as a script

    def _run_solution(self, key: str, lines: list):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.file("infra", script, "\n".join(lines) + "\n", permissions=0o700)
        self.cmd("infra", f"sh {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True,
                 timeout=300)

    def _solve_part1(self):
        self._run_solution("part1", sol_part1(self.data))

    def _solve_part2(self):
        self._run_solution("part2", sol_part2(self.data))

    def _solve_part3(self):
        self._run_solution("part3", sol_part3(self.data))

    def _solve_part4(self):
        self._run_solution("part4", sol_part4(self.data))

    def _solve_part5(self):
        self._run_solution("part5", sol_part5(self.data))

    def _solve_part6(self):
        self._run_solution("part6", sol_part6(self.data))

    def _solve_part7(self):
        self._run_solution("part7", sol_part7(self.data))

    def _solve_bonus_refactor(self):
        self._run_solution("bonus", sol_bonus_refactor(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the first project, applied)",
                                                  fr="Partie 1 : solution (le premier projet, appliqué)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (variables, terraform.tfvars, outputs)",
                                                  fr="Partie 2 : solution (variables, terraform.tfvars, sorties)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the module and its three services)",
                                                  fr="Partie 3 : solution (le module et ses trois services)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the drift repaired, the network imported)",
                                                  fr="Partie 4 : solution (la dérive réparée, le réseau importé)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the two workspaces)",
                                                  fr="Partie 5 : solution (les deux workspaces)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (sensitive variables, the state encrypted; "
                                                  "the answer)",
                                                  fr="Partie 6 : solution (variables sensibles, l'état chiffré ; "
                                                     "la réponse)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the lock freed, the files corrected, the "
                                                  "other port)",
                                                  fr="Partie 7 : solution (le verrou libéré, les fichiers corrigés, "
                                                     "l'autre port)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (moved and removed)",
                                                  fr="Bonus : solution (moved et removed)"))
    def solve_bonus_refactor(self):
        self._solve_bonus_refactor()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus, the answer filled.",
                                                  fr="Toutes les parties et le bonus, la réponse remplie."))
    def final(self):
        """Every grade element at its maximum, bonus included (the typed answer through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus_refactor()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return str(value or '').strip()


def _script(lines) -> str:
    return "\n".join(lines)


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        services = list(d.services.items())
        environments = list(d.environments.items())

        def run(machine, command, timeout=60):
            return self.test(machine, command, timeout=timeout, allow_error=True)[0]

        def probe(key, **options):
            return parse_probe(run("infra", probe_cmd(DIRS[key], **options), timeout=240))

        def page(port):
            reply = parse_reply(*self.test("client", request_cmd(f"http://infra:{port}/", max_time=4), timeout=20,
                                           allow_error=True))
            return app_document(reply.body) if reply.code == 200 else {}

        # -- every test first (no short circuit: the commands are the same on every pass) --
        docker = parse_snapshot(run("infra", snapshot_cmd(), timeout=90))
        p1 = probe("part1")
        p2 = probe("part2", plans={"other": {"color": d.colors[1]}, "badcolor": {"color": d.bad_color},
                                   "badport": {"port": d.bad_port}})
        p3 = probe("part3")
        p4 = probe("part4")
        p5 = probe("part5")
        p5_envs = [probe("part5", workspace=name) for name, _ in environments]
        env6 = variables_env({"license_key": d.license_key, "redis_password": d.redis_password,
                              "state_passphrase": d.passphrase})
        p6 = probe("part6", env=env6, plans={"password": {"redis_password": d.other_password}})
        p7 = probe("part7")
        p8 = probe("bonus")
        # a file of the student may end without a newline: each fact ends its own output with one, so that the
        # mark of the next block starts a line
        facts = parse_blocks(run("infra", blocks_cmd({key: f"{command}; echo" for key, command in {
            "tfvars": f"cat {DIRS['part2']}/terraform.tfvars 2>/dev/null",
            "net_id": f"cat {NET_ID_FILE} 2>/dev/null",
            "marker4": proc_file_cmd(d.api, MARKER_PATH),
            "marker_front": proc_file_cmd(d.front, MARKER_PATH),
            "marker_archive": proc_file_cmd(d.archive, MARKER_PATH),
            "holder": holder_cmd(HOLDER_RECORD),
            "redis_auth": ns_tcp_cmd(d.cache6, "127.0.0.1", REDIS_PORT, f"AUTH {d.redis_password}\\r\\nPING\\r\\n"),
            "redis_open": ns_tcp_cmd(d.cache6, "127.0.0.1", REDIS_PORT, "PING\\r\\n"),
        }.items()}), timeout=90))
        raw6 = parse_raw_state(run("infra", raw_state_cmd(DIRS["part6"])))
        scan6 = parse_secret_scan(run("infra", secret_scan_cmd(DIRS["part6"], {
            "password": d.redis_password, "license": d.license_key})))
        page1 = page(d.port1)
        page2 = page(d.port2)
        pages3 = [page(port) for _, port in services]
        pages5 = [page(port) for _, port in environments]
        page7 = page(d.port7_alt)

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("OpenTofu: this session"),
            hash="2d0407de01ab10dc",
            description=tr("""
Two machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `infra` | {infra} | your workstation and your Docker host: `tofu`, and the Docker daemon whose containers it manages. Every part is done there, as root |
| `client` | {client} | a client of the network, to test what infra publishes |

One directory per part under `{root}`, and the values of your session:

| part | directory | values |
|---|---|---|
| 1 | `first` | network `{net1}`; containers `{web1}` (port {port1}) and `{cache1}` |
| 2 | `variables` | colors `{c1}`, `{c2}`, `{c3}`; color `{color}`, port {port2}; container `{prefix2}-<color>` |
| 3 | `modules` | containers `{prefix3}-<service>`: {services} |
| 4 | `state` | container `{api}`, memory limit {memory} MiB; network `{legacy}` (`{subnet}`), container `{tenant}` |
| 5 | `environments` | containers `{prefix5}-<workspace>`: {environments} |
| 6 | `secrets` | container `{cache6}`; passphrase of the state `{passphrase}` |
| 7 | `repair` | containers `{portal}` and `{worker}`; port asked {taken}, other port {alt}; `{squatter}` is not yours |
| bonus | `refactor` | containers `{front}` and `{archive}` |

**How to work.**

- The machines have no Internet access. The provider comes from a directory of `infra`, named in
  `/root/.tofurc` (given): `tofu init` works as it is.
- The images are already in Docker (`docker images`): **`{image}`**, the demo application of the lab, and
  `redis:alpine`, `nginx:alpine`, `alpine`... Declare an image with `keep_locally = true`, so that a `tofu
  destroy` leaves it there. If an image is gone, the state *restore_images* loads them again.
- `{image}` listens on port {app_port} and answers one JSON line: `service` is its variable `APP_NAME`,
  `color` its variable `APP_COLOR`, and `store` says where it counts its visits (`redis` when `REDIS_HOST`
  names a redis it can reach). Its source is in `{app_dir}`.
- The names, ports and values above are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- Only what **OpenTofu manages** counts: a container made by hand with `docker run` gives nothing.

**What the evaluation does.** In each directory it runs `tofu show -json`, `tofu output`, `tofu validate`
and `tofu plan`: commands that read and change nothing, and that do not wait for the state lock. It reads the
Docker daemon (`docker inspect`), asks the pages from `client`, and for part 6 looks for the secrets in the
files of the project. Ask for an evaluation when no `tofu apply` of yours is running.
""").format(net=d.nets.lan, infra=d.ip("infra"), client=d.ip("client"), root=ROOT, net1=d.net1, web1=d.web1,
            port1=d.port1, cache1=d.cache1, c1=d.colors[0], c2=d.colors[1], c3=d.colors[2], color=d.color,
            port2=d.port2, prefix2=d.prefix2, prefix3=d.prefix3,
            services=", ".join(f"`{name}` (port {port})" for name, port in services),
            api=d.api, memory=d.memory_mb, legacy=d.legacy_net, subnet=d.nets.legacy, tenant=d.tenant,
            prefix5=d.prefix5,
            environments=", ".join(f"`{name}` (port {port})" for name, port in environments),
            cache6=d.cache6, passphrase=d.passphrase, portal=d.portal, worker=d.worker, taken=d.port7_taken,
            alt=d.port7_alt, squatter=d.squatter, front=d.front, archive=d.archive, image=APP_IMAGE,
            app_port=APP_PORT, app_dir=APP_DIR)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution, a script to run on `infra`. `final` applies
every part and the bonus (100 + 6, the typed answer of part 6 through the cheat answers); `solve_part1` to
`solve_part7` and `solve_bonus_refactor` apply one part each. `initial` applied the given projects of parts
4, 6 and 7 and of the bonus, then: ran `docker update --restart=no --memory {memory}m` on `{api}` and created
the network `{legacy}` with `{tenant}` (part 4); gave the license key `{license}` on a command line (part 6);
left a `tofu apply` waiting for its answer in `{repair}`, wrote two mistakes in its `main.tf` and started
`{squatter}` on port {taken} (part 7). After an `sre restore` that `tofu apply` is gone: its element is given.
""").format(memory=d.memory_mb, api=d.api, legacy=d.legacy_net, tenant=d.tenant, license=d.license_key,
            repair=DIRS["part7"], squatter=d.squatter, taken=d.port7_taken)),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A first project"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A first project"),
            hash="a98cc9cc5f7b3886",
            description=tr("""
Sections @@ref:iac@@, @@ref:workflow@@ and @@ref:docker@@. The directory `{dir}` of `infra` is empty: write
your first project there. It must create, in the Docker daemon of `infra`:

1. a network `{net}`;
2. a container `{cache}` from the image `redis:alpine`, attached to that network;
3. a container `{web}` from the image `{image}`, attached to the same network, with the environment
   variables `APP_NAME={stack}` and `REDIS_HOST={cache}`, and its port {app_port} published on port
   **{port}** of `infra`.

Then `tofu init`, `tofu plan` (read it) and `tofu apply`. Check from `client`: `curl http://infra:{port}/`
answers one JSON line with `"service": "{stack}"` and `"store": "redis"`: the application counts its visits
in the redis of the other container, which it reaches through your network.
""").format(dir=DIRS["part1"], net=d.net1, cache=d.cache1, web=d.web1, image=APP_IMAGE, stack=d.stack,
            app_port=APP_PORT, port=d.port1)
            + hint(tr("""
**Hint 1.** The blocks a project starts with and the order of the commands are in section @@ref:workflow@@;
the resources for an image, a network and a container, with a complete example, in section @@ref:docker@@.
"""))
            + hint(tr("""
**Hint 2.**

- The project needs the block `terraform { required_providers { ... } }` of section @@ref:workflow@@: without
  it, `tofu init` answers that it cannot find a provider `hashicorp/docker`.
- You need five resources: one `docker_network`, two `docker_image` (the application and redis), two
  `docker_container`.
- A container takes its image as `docker_image.NAME.image_id`, and joins the network with a block
  `networks_advanced` that gives the name of the network.
- On a network of yours, a container reaches another one by its **name**: that name is the value of
  `REDIS_HOST`.
- `ports` is a block of the container: `internal` is the port in the container, `external` the port of
  `infra`.
- `"store": "memory"` in the page: the application does not reach redis. Check `REDIS_HOST`, and that both
  containers are on the network (`docker network inspect`).
"""), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

then `curl http://infra:{port}/` on `client`.
""").format(code=_script(sol_part1(d)), port=d.port1), level=3)
            + instructor(tr("""
**Solution.**
{code}
`tofu plan` announces `Plan: 5 to add, 0 to change, 0 to destroy.`; after `apply`, a second `tofu plan`
answers `No changes.`
""").format(code=_code(sol_part1(d)))),
        )
        web1 = docker.container(d.web1)
        cache1 = docker.container(d.cache1)
        first_state = (p1.named("docker_network", d.net1), p1.named("docker_container", d.web1),
                       p1.named("docker_container", d.cache1))
        self.add_grade_element(title=no_tr("first_init"), max_grade=2, grade_part=part1,
                               grade=2 * int(p1.initialised),
                               description=tr("the project initialised with the Docker provider"))
        self.add_grade_element(title=no_tr("first_network"), max_grade=2, grade_part=part1,
                               grade=2 * int(first_state[0] is not None and d.net1 in networks_of(web1)
                                             and d.net1 in networks_of(cache1)),
                               description=tr("the network managed by OpenTofu, both containers attached"))
        self.add_grade_element(title=no_tr("first_containers"), max_grade=3, grade_part=part1,
                               grade=3 * int(first_state[1] is not None and first_state[2] is not None
                                             and running(web1) and running(cache1)),
                               description=tr("both containers managed by OpenTofu and running"))
        self.add_grade_element(title=no_tr("first_port"), max_grade=2, grade_part=part1,
                               grade=2 * int(first_state[1] is not None and d.port1 in published(web1, APP_PORT)),
                               description=tr("the application published on the port asked"))
        self.add_grade_element(title=no_tr("first_page"), max_grade=3, grade_part=part1,
                               grade=3 * int(first_state[1] is not None and page1.get("service") == d.stack
                                             and page1.get("store") == "redis"),
                               description=tr("from client: the page of the application, its visits in redis"))
        self.add_grade_element(title=no_tr("first_plan"), max_grade=2, grade_part=part1,
                               grade=2 * int(all(r is not None for r in first_state) and p1.plan.clean),
                               description=tr("tofu plan reports no change"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Variables, locals and outputs"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Variables, locals and outputs"),
            hash="a62b10db4a9bd4b2",
            description=tr("""
Section @@ref:variables@@. In the empty directory `{dir}`, write a project configured by two variables:

1. `color`, a string, accepted only when it is one of `{c1}`, `{c2}` and `{c3}`;
2. `port`, a number, accepted only from {low} to {high};
3. the file `terraform.tfvars` gives them the values `{color}` and {port};
4. a local value holds the name `{prefix}-<color>` (`{name}` with the values above);
5. one container of that name, from the image `{image}`, with the environment variable `APP_COLOR` set to the
   color, and its port {app_port} published on the port of the variable;
6. two outputs: `container_name`, the name of the container, and `url`, `http://infra:<port>/`.

Apply it. Then try `tofu plan -var 'color=...'` with another accepted color, and with a color that is not in
the list: the first plan must propose a change, the second must be refused by your validation. Nothing is
applied by these two commands.
""").format(dir=DIRS["part2"], c1=d.colors[0], c2=d.colors[1], c3=d.colors[2], low=PORT_LOW, high=PORT_HIGH,
            color=d.color, port=d.port2, prefix=d.prefix2, name=d.name2, image=APP_IMAGE, app_port=APP_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:variables@@ shows a variable with its validation, a local and an output, and lists
where the value of a variable comes from; the container is written as in section @@ref:docker@@.
"""))
            + hint(tr("""
**Hint 2.**

- A `validation` block belongs to its `variable` block, and its `condition` reads that variable: `contains`
  with the list of the accepted colors for one, two comparisons joined by `&&` for the other.
- `terraform.tfvars` holds lines `name = value`: a string in double quotes, a number without.
- The local builds the name with a string that inserts the color (the `${...}` form); the container reads it
  as `local.NAME`.
- The published port is not a number written in the file any more: `external = var.port`.
- An output is a block `output "NAME"` with one argument `value`; `tofu output` prints them after `apply`.
- `No value for required variable`: `terraform.tfvars` is not in the directory, or the name of the variable is
  not the same in both files.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

The last two commands try another accepted color (a change is proposed) and a refused one.
""").format(code=_script(sol_part2(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
`tofu plan -var 'color={other}'` announces a replacement (the name of a container cannot change in place);
`tofu plan -var 'color={bad}'` fails with `Invalid value for variable` and the error message of the
validation.
""").format(code=_code(sol_part2(d)), other=d.colors[1], bad=d.bad_color)),
        )
        app2 = docker.container(d.name2)
        app2_state = p2.named("docker_container", d.name2)
        tfvars = tfvars_values(facts.get("tfvars", ''))
        self.add_grade_element(title=no_tr("variables_outputs"), max_grade=2, grade_part=part2,
                               grade=2 * int(p2.outputs.get("container_name") == d.name2
                                             and p2.outputs.get("url") == f"http://infra:{d.port2}/"),
                               description=tr("the outputs container_name and url"))
        self.add_grade_element(title=no_tr("variables_container"), max_grade=2, grade_part=part2,
                               grade=2 * int(app2_state is not None and running(app2)
                                             and d.port2 in published(app2, APP_PORT)),
                               description=tr("the container named after the color, published on the port"))
        self.add_grade_element(title=no_tr("variables_page"), max_grade=2, grade_part=part2,
                               grade=2 * int(app2_state is not None and page2.get("color") == d.color
                                             and container_env(app2).get("APP_COLOR") == d.color),
                               description=tr("from client: the page shows the color"))
        self.add_grade_element(title=no_tr("variables_tfvars"), max_grade=2, grade_part=part2,
                               grade=2 * int(app2_state is not None and tfvars.get("color") == d.color
                                             and tfvars.get("port") == str(d.port2) and p2.plan.clean),
                               description=tr("terraform.tfvars gives the two values, tofu plan reports no change"))
        self.add_grade_element(title=no_tr("variables_other_color"), max_grade=2, grade_part=part2,
                               grade=2 * int(app2_state is not None and "other" in p2.plans
                                             and p2.plans["other"].changes),
                               description=tr("another accepted color changes the plan"))
        self.add_grade_element(title=no_tr("variables_color_refused"), max_grade=2, grade_part=part2,
                               grade=2 * int("badcolor" in p2.plans and p2.plans["badcolor"].refused_by_validation()),
                               description=tr("a color that is not in the list is refused by the validation"))
        self.add_grade_element(title=no_tr("variables_port_refused"), max_grade=2, grade_part=part2,
                               grade=2 * int("badport" in p2.plans and p2.plans["badport"].refused_by_validation()),
                               description=tr("a port outside the range is refused by the validation"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — A module used three times"))
        urls = {name: f"http://infra:{port}/" for name, port in services}
        self.question_dummy(
            section=self.section(0),
            title=tr("A module used three times"),
            hash="ceab543cd8de366a",
            description=tr("""
Section @@ref:modules@@. In the empty directory `{dir}`, deploy three services with one module:

| service | container | port of `infra` |
|---|---|---|
{rows}

1. Write a module in `{module}`. It creates **one** container from inputs of your choice (at least its name,
   its port and its image), with the environment variable `APP_NAME` set to the name of the container and its
   port {app_port} published; it has an output `url`, `http://infra:<port>/`.
2. In the root module, call it **once**, as `module "{call}"`, with `for_each` over a map variable that holds
   the three services and their ports. The image is `{image}`.
3. An output `urls` of the root module gives the map of the services to their URLs: `{first}` gives
   `{first_url}`, and so on.
""").format(dir=DIRS["part3"], module=MODULE_DIR, call=MODULE_CALL, app_port=APP_PORT, image=APP_IMAGE,
            rows="\n".join(f"| `{name}` | `{d.service_name(name)}` | {port} |" for name, port in services),
            first=services[0][0], first_url=urls[services[0][0]])
            + hint(tr("""
**Hint 1.** Section @@ref:modules@@ holds a module, its call with `for_each` and an output built from every
copy: your project has the same three pieces, with a port more.
"""))
            + hint(tr("""
**Hint 2.**

- The module is a directory with its own `.tf` file: its `variable` blocks, one `docker_container`, one
  `output`. It also needs its own block `required_providers`, as the root module: without it `tofu init` looks
  for a provider `hashicorp/docker`.
- The module cannot see the `docker_image` of the root module: declare the image in the root module and pass
  its `image_id` as an input.
- In the call, `for_each = var.NAME` with a variable of type `map(number)`: `each.key` is the service,
  `each.value` its port.
- `Module not installed`: run `tofu init` again after writing the `module` block.
- `tofu state list` must show three addresses like `module.{call}["SERVICE"].docker_container.NAME`.
- The output of the root module is a `for` expression over `module.{call}`, as at the end of the section.
""").format(call=MODULE_CALL), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```
""").format(code=_script(sol_part3(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
`tofu state list` shows `docker_image.app` and the three `module.{call}["..."].docker_container.this`.
""").format(code=_code(sol_part3(d)), call=MODULE_CALL)),
        )
        in_module = {name: next((r for r in p3.managed("docker_container", module=f'module.{MODULE_CALL}["{name}"]')
                                 if r.value("name") == d.service_name(name)), None) for name, _ in services}
        containers3 = {name: docker.container(d.service_name(name)) for name, _ in services}
        modules_ok = all(r is not None for r in in_module.values())
        self.add_grade_element(title=no_tr("modules_module"), max_grade=2, grade_part=part3,
                               grade=2 * int(p3.module_source(MODULE_CALL).strip("./") == MODULE_DIR),
                               description=tr("the module of modules/service installed by tofu init"))
        self.add_grade_element(title=no_tr("modules_addresses"), max_grade=4, grade_part=part3,
                               grade=4 * int(modules_ok),
                               description=tr("the three containers created by the module, one per key"))
        self.add_grade_element(title=no_tr("modules_containers"), max_grade=3, grade_part=part3,
                               grade=3 * int(modules_ok and all(
                                   running(containers3[name]) and port in published(containers3[name], APP_PORT)
                                   for name, port in services)),
                               description=tr("the three containers running, each published on its port"))
        self.add_grade_element(title=no_tr("modules_pages"), max_grade=2, grade_part=part3,
                               grade=2 * int(modules_ok and all(
                                   pages3[i].get("service") == d.service_name(name)
                                   for i, (name, _) in enumerate(services))),
                               description=tr("from client: the three pages, each with the name of its container"))
        self.add_grade_element(title=no_tr("modules_urls"), max_grade=3, grade_part=part3,
                               grade=3 * int(modules_ok and p3.outputs.get("urls") == urls),
                               description=tr("the output urls: the map of the services to their URLs"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — The state and the real world"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The state and the real world"),
            hash="838e897ec41b97d9",
            description=tr("""
Section @@ref:state@@. The project of `{dir}` was applied last month: it manages the container `{api}`.
Since then, colleagues worked by hand:

- somebody ran `docker update` on `{api}`: its restart policy and its memory limit changed;
- somebody created the network `{legacy}` (`{subnet}`) with `docker network create`, and the container
  `{tenant}` of another team is attached to it.

Bring the project and the real world back together, **without re-creating anything**:

1. Run `tofu plan` and read what changed outside OpenTofu.
2. The restart policy was a mistake: the configuration is right (`unless-stopped`), put it back.
3. The memory limit ({memory} MiB) is wanted: adopt it in the configuration.
4. The network `{legacy}` must be managed by this project from now on, as it is: import it. `{tenant}` stays
   attached to it and running.
5. At the end `tofu plan` reports no change, and `{api}` is still the same container: it holds data that a new
   container would not have.
""").format(dir=DIRS["part4"], api=d.api, legacy=d.legacy_net, subnet=d.nets.legacy, tenant=d.tenant,
            memory=d.memory_mb)
            + hint(tr("""
**Hint 1.** Section @@ref:state@@: the paragraph *Drift* gives the two answers to a change made by hand (you
need one for each argument), the paragraph *Import* the block that adopts an object and how to read its plan.
"""))
            + hint(tr("""
**Hint 2.**

- In the plan, a line `~ argument = REAL -> CONFIGURED`, or `- argument = REAL -> null` for an argument that
  the configuration does not set, is a change made by hand that `apply` would undo. For the restart policy
  that is what you want; for the memory, write the real value in the `resource` block instead: `memory`, and
  `memory_swap` which `docker update` set with it, both in MiB.
- If you applied before adopting the memory: the limit is still on the container (this provider cannot remove
  a memory limit from a living container), and the plan keeps proposing the same change until the
  configuration says what is there.
- The network needs two blocks: `import` (`to` = the address you choose, `id` = the name of the network) and a
  `resource "docker_network"` that describes it. `docker network inspect {legacy}` shows what to describe:
  the subnet **and** the gateway, in a block `ipam_config`.
- Read the plan before you apply: it must say `1 to import` and no `must be replaced`. A network to replace
  means that the block does not describe the real one; and `{tenant}` is attached to it.
- A change in place keeps the container; `docker inspect -f '{{{{.Id}}}}' {api}` before and after shows it.
""").format(legacy=d.legacy_net, tenant=d.tenant, api=d.api), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

The first `tofu plan` shows the drift, `docker network inspect` the gateway of the network; the last `tofu
plan` must report no change.
""").format(code=_script(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The first plan proposes to change `restart`, `memory` and `memory_swap` in place. With the two files, the
plan reads `1 to import, 0 to add, 1 to change, 0 to destroy`: the restart policy goes back to
`unless-stopped`, the memory limit stays, the network enters the state. Without `gateway`, the import plans a
replacement of the network (`ipam_config` forces replacement). An `apply` of the files as given puts the
restart policy back but leaves the memory limit on the container, and the next plan proposes `- memory = N ->
null` again: the plan is clean only once the configuration holds the two memory arguments.
""").format(code=_code(sol_part4(d)))),
        )
        api = docker.container(d.api)
        api_state = p4.named("docker_container", d.api)
        restart_ok = running(api) and restart_policy(api) == "unless-stopped"
        # adopted in the configuration: the limit is on the container and the plan no longer changes the
        # container.  Not read in the state: a plan refreshes without writing it, and an apply of the files as
        # given leaves the limit on the container while the state says 0
        plan_keeps_api = (api_state is not None and p4.plan.rc in (0, 2)
                          and f"# {api_state.address} " not in p4.plan.text)
        memory_ok = host_config(api).get("Memory") == d.memory_mb * 1024 * 1024 and plan_keeps_api
        legacy = docker.network(d.legacy_net)
        legacy_state = p4.named("docker_network", d.legacy_net)
        tenant = docker.container(d.tenant)
        same_network = (legacy is not None and _norm(facts.get("net_id")) == _norm(legacy.get("Id"))
                        and running(tenant) and d.legacy_net in networks_of(tenant))
        self.add_grade_element(title=no_tr("state_restart"), max_grade=3, grade_part=part4,
                               grade=3 * int(restart_ok),
                               description=tr("the restart policy of the configuration is back on the container"))
        self.add_grade_element(title=no_tr("state_memory"), max_grade=3, grade_part=part4,
                               grade=3 * int(memory_ok),
                               description=tr("the memory limit kept on the container and adopted in the configuration"))
        self.add_grade_element(title=no_tr("state_same_container"), max_grade=2, grade_part=part4,
                               grade=2 * int(restart_ok and memory_ok and _norm(facts.get("marker4")) == d.marker4),
                               description=tr("the container was changed in place, not re-created"))
        self.add_grade_element(title=no_tr("state_import"), max_grade=3, grade_part=part4,
                               grade=3 * int(legacy_state is not None),
                               description=tr("the network made by hand is in the state"))
        self.add_grade_element(title=no_tr("state_same_network"), max_grade=2, grade_part=part4,
                               grade=2 * int(legacy_state is not None and same_network),
                               description=tr("it is still the same network, its tenant attached and running"))
        self.add_grade_element(title=no_tr("state_plan"), max_grade=3, grade_part=part4,
                               grade=3 * int(legacy_state is not None and memory_ok and p4.plan.clean),
                               description=tr("tofu plan reports no change"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Two environments, one code"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Two environments, one code"),
            hash="2ef3a94656ed3a11",
            description=tr("""
Section @@ref:workspaces@@. In the empty directory `{dir}`, write **one** project and deploy it twice, in two
workspaces:

| workspace | container | port of `infra` |
|---|---|---|
{rows}

The container comes from the image `{image}`, with the environment variable `APP_NAME` set to the name of the
workspace, and its port {app_port} published on the port of the table. The files are the same for both
deployments: the name and the port follow the workspace. Nothing is deployed in the workspace `default`.
""").format(dir=DIRS["part5"], image=APP_IMAGE, app_port=APP_PORT,
            rows="\n".join(f"| `{name}` | `{d.environment_name(name)}` | {port} |" for name, port in environments))
            + hint(tr("""
**Hint 1.** Section @@ref:workspaces@@ gives the commands that create and select a workspace, and an example
whose name and port depend on the workspace: your project is that example with your values.
"""))
            + hint(tr("""
**Hint 2.**

- The project has no line for one workspace or the other: it reads `terraform.workspace` wherever the
  deployments differ (the name of the container, `APP_NAME`, the port).
- The two ports go in a variable of type `map(number)` whose keys are the names of the workspaces; the
  container takes `var.NAME[terraform.workspace]`.
- `tofu init` once, then for each workspace: `tofu workspace new NAME` (it switches to it), `tofu apply`.
- `tofu workspace show` says where you are; `tofu workspace list` must show `default` and your two workspaces.
- An `apply` in `default` fails on the map, which has no key `default`: that is as it should be, nothing is
  deployed there.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

`tofu workspace select -or-create NAME` creates the workspace when it does not exist yet, as `tofu workspace
new NAME` does.
""").format(code=_script(sol_part5(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The two states are `terraform.tfstate.d/<workspace>/terraform.tfstate`; each `apply` creates one container.
""").format(code=_code(sol_part5(d)))),
        )
        states5 = [p5_envs[i].named("docker_container", d.environment_name(name))
                   for i, (name, _) in enumerate(environments)]
        containers5 = [docker.container(d.environment_name(name)) for name, _ in environments]
        self.add_grade_element(title=no_tr("environments_workspaces"), max_grade=2, grade_part=part5,
                               grade=2 * int(all(name in p5.workspaces for name, _ in environments)),
                               description=tr("the two workspaces exist"))
        for i, (name, port) in enumerate(environments):
            suffix = "ab"[i]
            self.add_grade_element(title=no_tr(f"environments_state_{suffix}"), max_grade=2, grade_part=part5,
                                   grade=2 * int(states5[i] is not None and running(containers5[i])
                                                 and port in published(containers5[i], APP_PORT)),
                                   description=tr("workspace {n}: its container in its state, running, on its port")
                                   .format(n=i + 1))
            self.add_grade_element(title=no_tr(f"environments_page_{suffix}"), max_grade=2, grade_part=part5,
                                   grade=2 * int(states5[i] is not None and pages5[i].get("service") == name),
                                   description=tr("workspace {n}: from client, the page names the workspace")
                                   .format(n=i + 1))
        self.add_grade_element(title=no_tr("environments_names"), max_grade=2, grade_part=part5,
                               grade=2 * int(all(s is not None for s in states5)
                                             and all(container_env(c).get("APP_NAME") == name
                                                     for c, (name, _) in zip(containers5, environments))),
                               description=tr("each container gets the name of its workspace in APP_NAME"))
        self.add_grade_element(title=no_tr("environments_plans"), max_grade=2, grade_part=part5,
                               grade=2 * int(all(s is not None for s in states5)
                                             and all(p.plan.clean for p in p5_envs)),
                               description=tr("tofu plan reports no change in both workspaces"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Secrets"))
        q6_answers = {"license_key": d.license_key}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Secrets"),
            hash="f31b670e15ff9457",
            description=tr("""
Section @@ref:secrets@@. The project of `{dir}` manages the redis `{cache}` and a license record. It has three
problems, all about secrets:

1. **A value nobody has any more.** The variable `license_key` got its value on the command line of a
   colleague who has left; it is in no file of the code, and `tofu plan` and `tofu apply` now ask for it. Find
   it in what OpenTofu keeps, and type it below.
2. **A password in the code.** The password of redis is written in `main.tf`. Move it to a variable
   `redis_password`, and mark `redis_password` and `license_key` as sensitive. The password itself does not
   change: redis must still ask for it, and accept no other.
3. **A state in clear.** Encrypt the state with a passphrase (key provider `pbkdf2`, method `aes_gcm`), given
   by a variable `state_passphrase` whose value is `{passphrase}`.

At the end **no file of `{dir}`** holds the password or the license key in clear, the state and what is left
of the earlier states included: the three values are given in the environment (`TF_VAR_...`) when a command
runs. `tofu plan`, run with them, reports no change.
""").format(dir=DIRS["part6"], cache=d.cache6, passphrase=d.passphrase)
            + hint(tr("""
**Hint 1.** Section @@ref:secrets@@ follows the three places where a secret lives, in the order of the three
problems; the commands that read the state are in the table of section @@ref:state@@.
"""))
            + hint(tr("""
**Hint 2.**

- The value of a variable is kept by the resource that used it: look at the resource `{license}` in the
  state, with `tofu state show`.
- Give the values without writing them in a file: `export TF_VAR_license_key=...` in your shell, and the same
  for the two other variables. A file `terraform.tfvars` with them would be a file of the project that holds
  the secrets.
- `sensitive = true` goes in the `variable` blocks; in the container, the password written in `command`
  becomes `var.redis_password`. With the same password, the plan proposes a change in place, not a
  replacement.
- The `encryption` block is the one of the section: it needs the `fallback` to read the state that is still
  in clear, and the state is written encrypted by the next `tofu apply`.
- `terraform.tfstate.backup` is a file of the project too. The last command of the section lists the files
  that still hold a secret: it must list none.
""").format(license=LICENSE_ADDRESS), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

The fourth line reads the license key in the state (`echo "$TF_VAR_license_key"` shows it); `grep` must
list no file; the last `tofu plan` must report no change. In another shell, give the three variables again
before any `tofu` command.
""").format(code=_script(sol_part6(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The license key is `{license}` (`tofu state show {address}`, or the `value` of the `input` of that resource
in `terraform.tfstate`). The plan reads `0 to add, 2 to change, 0 to destroy`: both resources change in place,
their values now marked as sensitive (`The value is unchanged`). The `apply` writes the state encrypted:
`terraform.tfstate` then holds `encrypted_data` and no resource. The backup written by an earlier `apply` is
still in clear, hence the `rm`.
""").format(code=_code(sol_part6(d)), license=d.license_key, address=LICENSE_ADDRESS))
            + tr("""
**Questions.**

- the value of `license_key`: @@{license_key:[0-9A-Za-z._-]*}@@
"""),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        cache6_state = p6.named("docker_container", d.cache6)
        license_state = p6.at(LICENSE_ADDRESS)
        password_in_variable = "password" in p6.plans and p6.plans["password"].changes
        redis_ok = "+PONG" in facts.get("redis_auth", '') and "NOAUTH" in facts.get("redis_open", '')
        state6 = raw6.get(STATE_FILE)
        encrypted = state6 is not None and state6.encrypted and state6.key_provider("pbkdf2")
        readable = cache6_state is not None and license_state is not None
        in_code = None if scan6 is None else sorted(
            path for paths in scan6.values() for path in paths if path not in (STATE_FILE, BACKUP_FILE))
        self.add_grade_element(title=no_tr("secrets_license_answer"), max_grade=3, grade_part=part6,
                               grade=3 * int(_norm(q6.get("license_key")) == d.license_key),
                               description=tr("the license key found in the state"))
        self.add_grade_element(title=no_tr("secrets_sensitive"), max_grade=3, grade_part=part6,
                               grade=3 * int(readable and sensitive_marks(cache6_state.sensitive.get("command"))
                                             and sensitive_marks(license_state.sensitive.get("input"))),
                               description=tr("the password and the license key are sensitive values"))
        self.add_grade_element(title=no_tr("secrets_variable"), max_grade=3, grade_part=part6,
                               grade=3 * int(readable and password_in_variable and redis_ok),
                               description=tr("the password comes from the variable, and redis still asks for it"))
        self.add_grade_element(title=no_tr("secrets_code"), max_grade=2, grade_part=part6,
                               grade=2 * int(readable and password_in_variable and in_code == []),
                               description=tr("no file of the code holds the password or the license key"))
        self.add_grade_element(title=no_tr("secrets_encrypted"), max_grade=3, grade_part=part6,
                               grade=3 * int(readable and encrypted),
                               description=tr("the state is encrypted, and read with the passphrase"))
        self.add_grade_element(title=no_tr("secrets_no_clear_copy"), max_grade=2, grade_part=part6,
                               grade=2 * int(readable and encrypted and scan6 == {} and p6.plan.clean),
                               description=tr("no state in clear is left, tofu plan reports no change"))

        # -- part 7 ---------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — A project that no longer applies"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A project that no longer applies"),
            hash="e0452c0e23be2134",
            description=tr("""
Sections @@ref:state@@ and @@ref:debug@@. The project of `{dir}` manages the container `{portal}`. A colleague
started a change, left for the holidays, and nothing works any more: `tofu plan` fails. The change wanted:

- `{portal}` published on port **{taken}** of `infra`, instead of {old};
- a second container `{worker}`, from the same image, with the environment variable `APP_NAME={worker}`.

Repair the project and apply the change:

1. Something holds the state. Find what, and since when; free the state without damaging it.
2. The files have mistakes: find and correct them. The names above are right, and what was meant is clear.
3. `tofu apply` may still fail, for a reason that neither `validate` nor `plan` can see. The container
   `{squatter}` is not yours: it must keep running, untouched. If it holds the port you need, publish
   `{portal}` on port **{alt}** instead.

At the end `tofu plan` reports no change, and `{portal}` answers `client` on its port.
""").format(dir=DIRS["part7"], portal=d.portal, taken=d.port7_taken, old=d.port7_old, worker=d.worker,
            squatter=d.squatter, alt=d.port7_alt)
            + hint(tr("""
**Hint 1.** The paragraph *The lock* of section @@ref:state@@ explains the first error and what frees a lock;
section @@ref:debug@@ says which command finds which kind of mistake, and what an `apply` that fails leaves
behind.
"""))
            + hint(tr("""
**Hint 2.**

- The error of `tofu plan` gives the operation that holds the lock and its date. With the local backend the
  lock belongs to a **running process**: `pgrep -a tofu` lists the `tofu` processes, `ls -l /proc/PID/cwd`
  shows the directory of one.
- `tofu force-unlock` answers that the state is not locked: it cannot take the lock from a living process.
  End that process (`kill PID`): it was waiting for an answer and has changed nothing.
- `tofu validate` names the file, the line and the mistake. Correct, then run it again: it may have more to
  say. The valid resource of the file shows the right spelling.
- `Bind for 0.0.0.0:{taken} failed: port is already allocated` comes from Docker, during `apply`: `docker ps`
  shows which container publishes that port. Change the port in the file; the next `apply` replaces the
  container that could not start.
""").format(taken=d.port7_taken), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```

`pgrep -a tofu` shows the forgotten `tofu apply`, which `pkill` ends; the first `tofu validate` shows a
mistake of the file, which the new `main.tf` no longer has.
""").format(code=_script(sol_part7(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The lock is held by a `tofu apply` started in `{dir}` and never answered (`Operation: OperationTypeApply`).
The file names an image `docker_image.application` that is not declared (it is `docker_image.app`) and an
argument `environment` (it is `env`). With port {taken}, `apply` fails in Docker (`port is already
allocated`, `{squatter}` publishes it) and leaves `{portal}` tainted: hence port {alt}.
""").format(code=_code(sol_part7(d)), dir=DIRS["part7"], taken=d.port7_taken, squatter=d.squatter,
            portal=d.portal, alt=d.port7_alt)),
        )
        portal = docker.container(d.portal)
        worker = docker.container(d.worker)
        squatter = docker.container(d.squatter)
        portal_ok = (p7.named("docker_container", d.portal) is not None and running(portal)
                     and d.port7_alt in published(portal, APP_PORT) and page7.get("service") == d.portal)
        worker_ok = (p7.named("docker_container", d.worker) is not None and running(worker)
                     and container_env(worker).get("APP_NAME") == d.worker)
        self.add_grade_element(title=no_tr("repair_lock"), max_grade=3, grade_part=part7,
                               grade=3 * int(parse_holder(facts.get("holder", '')) == "gone"),
                               description=tr("the command that held the state lock has ended"))
        self.add_grade_element(title=no_tr("repair_valid"), max_grade=2, grade_part=part7,
                               grade=2 * int(p7.valid is True),
                               description=tr("tofu validate accepts the files"))
        self.add_grade_element(title=no_tr("repair_portal"), max_grade=3, grade_part=part7,
                               grade=3 * int(portal_ok),
                               description=tr("the portal runs on the other port and answers client"))
        self.add_grade_element(title=no_tr("repair_worker"), max_grade=2, grade_part=part7,
                               grade=2 * int(worker_ok),
                               description=tr("the second container is managed by OpenTofu and runs"))
        self.add_grade_element(title=no_tr("repair_plan"), max_grade=2, grade_part=part7,
                               grade=2 * int(portal_ok and worker_ok and p7.plan.clean and running(squatter)
                                             and d.port7_taken in published(squatter, 80)),
                               description=tr("tofu plan reports no change, the container of the other team "
                                              "untouched"))

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus_refactor"), tr("Bonus — Changing the code, keeping the objects"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: changing the code, keeping the objects"),
            hash="862cc6109f022b59",
            description=tr("""
Section @@ref:refactor@@. The project of `{dir}` manages two containers, both declared in `main.tf`:

- `{front}` is declared as `{old}`. It must now be created by the module `{unit}` (given in the project),
  called as `module "front"`: its address becomes `{address}`;
- `{archive}` goes to another team: this project must forget it, and it must keep running.

Neither container may be re-created or stopped: both hold data that a new container would not have. At the
end `tofu plan` reports no change.
""").format(dir=DIRS["bonus"], front=d.front, old=OLD_ADDRESS, unit=UNIT_DIR, address=FRONT_ADDRESS,
            archive=d.archive)
            + hint(tr("""
**Hint 1.** Section @@ref:refactor@@ has the two blocks you need, one per container; the call of a module is
in section @@ref:modules@@.
"""))
            + hint(tr("""
**Hint 2.**

- Replace the block `resource "docker_container" "old"` by a call of the module, and add a `moved` block from
  the old address to the new one. Read `{unit}/main.tf`: the call must give the module the same name and the
  same image as the container has, or the plan proposes a replacement.
- Replace the block of `{archive}` by a `removed` block with `destroy = false` in its `lifecycle`.
- A new module call needs `tofu init`.
- The plan to accept says `has moved to` for one container, that the other `will be removed from the OpenTofu
  state but will not be destroyed`, and ends with `0 to add, 0 to change, 0 to destroy, 1 to forget`.
""").format(unit=UNIT_DIR, archive=d.archive), level=2)
            + hint(tr("""
**Hint 3.** On `infra`:

```
{code}
```
""").format(code=_script(sol_bonus_refactor(d))), level=3)
            + instructor(tr("""
**Solution.**
{code}
The plan reads `{old} has moved to {address}` and `Plan: 0 to add, 0 to change, 0 to destroy, 1 to forget.`;
`tofu state list` then shows `docker_image.app` and `{address}`, and `docker ps` still shows both containers.
""").format(code=_code(sol_bonus_refactor(d)), old=OLD_ADDRESS, address=FRONT_ADDRESS)),
        )
        front = docker.container(d.front)
        archive = docker.container(d.archive)
        front_state = p8.at(FRONT_ADDRESS)
        moved = (front_state is not None and front_state.value("name") == d.front and p8.at(OLD_ADDRESS) is None)
        front_kept = running(front) and _norm(facts.get("marker_front")) == d.marker_front
        forgotten = (moved and p8.named("docker_container", d.archive) is None and running(archive)
                     and _norm(facts.get("marker_archive")) == d.marker_archive)
        self.add_grade_element(title=no_tr("refactor_moved"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(moved),
                               description=tr("the container is at its address in the module"))
        self.add_grade_element(title=no_tr("refactor_kept"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(moved and front_kept),
                               description=tr("it is still the same container"))
        self.add_grade_element(title=no_tr("refactor_forgotten"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(forgotten and front_kept and p8.plan.clean),
                               description=tr("the other container left the state and still runs; tofu plan "
                                              "reports no change"))


_TRANSLATIONS = {'fr': {
    "OpenTofu: infrastructure as code": "OpenTofu : l'infrastructure as code",
    "**Contents**\n": """**Sommaire**
""",
    "Infrastructure as code": "L'infrastructure as code",
    """
Servers, networks and containers can be created by hand, one command after another. It works once; nobody
knows afterwards what was done, in which order, nor how to do it again. **Infrastructure as code** describes
the wanted result in text files, kept in a version control system, and lets a tool make the real world match:

- the description is **declarative**: you write *what* must exist (a network, two containers, a published
  port), not the commands that create it;
- the tool compares the description with what exists and computes a **plan**: what to create, to change, to
  destroy. You read the plan, then the tool **applies** it;
- applying a second time changes nothing (**idempotence**); a change is made by editing the files.

**OpenTofu** is such a tool: the open-source fork of Terraform, hosted by the Linux Foundation, with the same
language and file formats; its command is `tofu`. By itself it knows nothing about Docker, clouds or DNS:
each kind of infrastructure is handled by a plug-in, a **provider**, that OpenTofu installs from a registry
(`registry.opentofu.org`). This lab uses the provider `kreuzwerker/docker`, which manages the objects of a
Docker daemon; what you learn with it applies to every other provider.

Three things to keep apart; they come back in every section:

| | where | what it is |
|---|---|---|
| the **configuration** | the `.tf` files of a directory | what you want |
| the **state** | the file `terraform.tfstate` | what OpenTofu created, with the identifier of each object |
| the **real infrastructure** | here, the Docker daemon | what exists |
""": """
Serveurs, réseaux et conteneurs peuvent être créés à la main, une commande après l'autre. Cela marche une fois ;
personne ne sait ensuite ce qui a été fait, dans quel ordre, ni comment le refaire. L'**infrastructure as
code** décrit le résultat voulu dans des fichiers texte, conservés dans un système de gestion de versions, et laisse
un outil rendre le monde réel conforme à cette description :

- la description est **déclarative** : vous écrivez *ce qui* doit exister (un réseau, deux conteneurs, un port
  publié), pas les commandes qui le créent ;
- l'outil compare la description à ce qui existe et calcule un **plan** : ce qu'il faut créer, modifier,
  détruire. Vous lisez le plan, puis l'outil l'**applique** ;
- appliquer une deuxième fois ne change rien (**idempotence**) ; une modification se fait en éditant les fichiers.

**OpenTofu** est un tel outil : le fork open source de Terraform, hébergé par la Linux Foundation, avec le même
langage et les mêmes formats de fichiers ; sa commande est `tofu`. Par lui-même il ne sait rien de Docker, des clouds
ni du DNS : chaque sorte d'infrastructure est prise en charge par un plugin, un **fournisseur** (*provider*),
qu'OpenTofu installe depuis un registre (`registry.opentofu.org`). Ce TP utilise le fournisseur
`kreuzwerker/docker`, qui gère les objets d'un démon Docker ; ce que vous apprenez avec lui vaut pour tous les
autres fournisseurs.

Trois choses à ne pas confondre ; elles reviennent dans chaque section :

| | où | ce que c'est |
|---|---|---|
| la **configuration** | les fichiers `.tf` d'un répertoire | ce que vous voulez |
| l'**état** | le fichier `terraform.tfstate` | ce qu'OpenTofu a créé, avec l'identifiant de chaque objet |
| l'**infrastructure réelle** | ici, le démon Docker | ce qui existe |
""",
    "A project and its commands": "Un projet et ses commandes",
    """
A **project** is a directory: OpenTofu reads every `.tf` file in it (not in its sub-directories) as one
configuration. The file names are free; `main.tf`, `variables.tf` and `outputs.tf` are habits. The language is
HCL: **blocks** with a type and labels, which hold **arguments** `name = value` and other blocks.

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

resource "docker_network" "backend" {
  name = "backend"
}
```

`terraform { required_providers }` names the providers of the project: without it, OpenTofu looks for a
provider `hashicorp/docker`, which does not exist. A block `resource "TYPE" "NAME"` declares one object;
`TYPE.NAME` (here `docker_network.backend`) is its **address**, in the configuration and in the state.

| command | what it does |
|---|---|
| `tofu init` | installs the providers and the modules into `.terraform/`, and writes `.terraform.lock.hcl` (the exact version and the checksums of each provider; a file to commit). Run it first, and again after adding a provider or a module |
| `tofu fmt` | rewrites the files with the standard layout |
| `tofu validate` | checks the syntax, the names and the types, without looking at the real infrastructure |
| `tofu plan` | reads the real objects, compares, prints the plan; changes nothing |
| `tofu apply` | prints the plan, asks for `yes`, makes the changes (`-auto-approve`: no question) |
| `tofu destroy` | destroys everything the state holds |
| `tofu show`, `tofu state list` | what the state holds |

In a plan, `+` is an object to create, `-` one to destroy, `~` one changed in place, and `-/+` one **destroyed
then created again**, because an argument that cannot change on a living object was edited: the plan writes
`# forces replacement` beside it. The last line counts them: `Plan: 2 to add, 0 to change, 0 to destroy.`
Read it before you answer `yes`.

**In this lab** the machines have no Internet access. The provider is in a directory of `infra`, and the file
`/root/.tofurc` (the *CLI configuration*, given) tells `tofu init` to take it there instead of asking the
registry:

```
provider_installation {
  filesystem_mirror {
    path    = "/usr/local/share/sre-tofu/providers"
    include = ["registry.opentofu.org/*/*"]
  }
  direct {
    exclude = ["registry.opentofu.org/*/*"]
  }
}
```
""": """
Un **projet** est un répertoire : OpenTofu lit tous les fichiers `.tf` qui s'y trouvent (pas ceux de ses
sous-répertoires) comme une seule configuration. Les noms des fichiers sont libres ; `main.tf`, `variables.tf` et
`outputs.tf` sont des habitudes. Le langage est HCL : des **blocs** avec un type et des étiquettes, qui contiennent
des **arguments** `nom = valeur` et d'autres blocs.

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

resource "docker_network" "backend" {
  name = "backend"
}
```

`terraform { required_providers }` nomme les fournisseurs du projet : sans lui, OpenTofu cherche un
fournisseur `hashicorp/docker`, qui n'existe pas. Un bloc `resource "TYPE" "NOM"` déclare un objet ;
`TYPE.NOM` (ici `docker_network.backend`) est son **adresse**, dans la configuration et dans l'état.

| commande | ce qu'elle fait |
|---|---|
| `tofu init` | installe les fournisseurs et les modules dans `.terraform/`, et écrit `.terraform.lock.hcl` (la version exacte et les sommes de contrôle de chaque fournisseur ; un fichier à versionner). À lancer en premier, et de nouveau après l'ajout d'un fournisseur ou d'un module |
| `tofu fmt` | réécrit les fichiers avec la mise en forme standard |
| `tofu validate` | vérifie la syntaxe, les noms et les types, sans regarder l'infrastructure réelle |
| `tofu plan` | lit les objets réels, compare, affiche le plan ; ne change rien |
| `tofu apply` | affiche le plan, demande `yes`, fait les modifications (`-auto-approve` : sans question) |
| `tofu destroy` | détruit tout ce que contient l'état |
| `tofu show`, `tofu state list` | ce que contient l'état |

Dans un plan, `+` est un objet à créer, `-` un objet à détruire, `~` un objet modifié en place, et `-/+` un objet
**détruit puis recréé**, parce qu'un argument qui ne peut pas changer sur un objet vivant a été modifié : le plan
écrit `# forces replacement` à côté. La dernière ligne les compte : `Plan: 2 to add, 0 to change, 0 to destroy.`
Lisez le plan avant de répondre `yes`.

**Dans ce TP**, les machines n'ont pas accès à Internet. Le fournisseur est dans un répertoire de `infra`, et le
fichier `/root/.tofurc` (la *configuration de la CLI*, fournie) dit à `tofu init` de le prendre là au lieu de le
demander au registre :

```
provider_installation {
  filesystem_mirror {
    path    = "/usr/local/share/sre-tofu/providers"
    include = ["registry.opentofu.org/*/*"]
  }
  direct {
    exclude = ["registry.opentofu.org/*/*"]
  }
}
```
""",
    "The Docker provider": "Le fournisseur Docker",
    """
The provider talks to the Docker daemon of the machine, through its socket. Its main resources:

```
resource "docker_image" "web" {
  name         = "nginx:alpine"
  keep_locally = true                  # tofu destroy leaves the image in Docker
}

resource "docker_container" "web" {
  name  = "web"
  image = docker_image.web.image_id
  env   = ["MODE=demo", "LEVEL=2"]

  networks_advanced {
    name = docker_network.backend.name
  }
  ports {
    internal = 80                      # the port in the container
    external = 9080                    # the port of the host
  }
}
```

- `docker_image` makes an image available: it pulls it when the daemon does not have it (here every image is
  already there). A container names its image by **identifier**: `docker_image.web.image_id`.
- `docker_network` is a user-defined network: the containers attached to it (`networks_advanced`) reach each
  other **by name**, through the DNS of Docker.
- `docker_container`: `env` (a list of `NAME=value`), `ports` (one block per published port), `restart` (`no`,
  `always`, `unless-stopped`, `on-failure`), `memory` and `memory_swap` (in MiB), `command` (a list)...

`docker_image.web.image_id` and `docker_network.backend.name` are **references** to attributes of other
resources. A reference does two things: it gives the value, and it tells OpenTofu the order (the network and
the image before the container). You never write the order yourself.
""": """
Le fournisseur parle au démon Docker de la machine, par son socket. Ses principales ressources :

```
resource "docker_image" "web" {
  name         = "nginx:alpine"
  keep_locally = true                  # tofu destroy laisse l'image dans Docker
}

resource "docker_container" "web" {
  name  = "web"
  image = docker_image.web.image_id
  env   = ["MODE=demo", "LEVEL=2"]

  networks_advanced {
    name = docker_network.backend.name
  }
  ports {
    internal = 80                      # le port dans le conteneur
    external = 9080                    # le port de l'hôte
  }
}
```

- `docker_image` rend une image disponible : il la télécharge quand le démon ne l'a pas (ici toutes les images sont
  déjà là). Un conteneur désigne son image par son **identifiant** : `docker_image.web.image_id`.
- `docker_network` est un réseau défini par l'utilisateur : les conteneurs qui y sont attachés (`networks_advanced`)
  se joignent **par leur nom**, grâce au DNS de Docker.
- `docker_container` : `env` (une liste de `NOM=valeur`), `ports` (un bloc par port publié), `restart` (`no`,
  `always`, `unless-stopped`, `on-failure`), `memory` et `memory_swap` (en Mio), `command` (une liste)...

`docker_image.web.image_id` et `docker_network.backend.name` sont des **références** à des attributs d'autres
ressources. Une référence fait deux choses : elle donne la valeur, et elle indique l'ordre à OpenTofu (le réseau et
l'image avant le conteneur). Vous n'écrivez jamais l'ordre vous-même.
""",
    "Variables, locals and outputs": "Variables, valeurs locales et sorties",
    """
A **variable** is an input of the configuration, a **local** a name for an expression, an **output** a result
shown after `apply`:

```
variable "tier" {
  type        = string
  description = "the size of the service"
  default     = "small"

  validation {
    condition     = contains(["small", "large"], var.tier)
    error_message = "The tier must be small or large."
  }
}

locals {
  name = "shop-${var.tier}"
}

output "name" {
  value = local.name
}
```

- Types: `string`, `number`, `bool`, `list(string)`, `map(number)`, `object({...})`. A variable without a
  `default` is required.
- `"${...}"` inserts an expression in a string; `var.NAME` and `local.NAME` read a variable and a local.
- A `validation` block refuses a value before anything is planned. Its `condition` is an expression that must
  be true: `var.n >= 1 && var.n <= 4`, `contains(list, value)`, `can(regex("^[a-z]+$", var.name))`.
- Where a value comes from, the later one winning: the `default`; the environment variable `TF_VAR_NAME`; the
  file `terraform.tfvars` (lines `name = value`), read without being asked; the files `*.auto.tfvars`; the
  options `-var 'NAME=value'` and `-var-file=FILE` of the command.
- `tofu output` prints the outputs of the last `apply`; `tofu output -json` is for a program, `tofu output
  -raw NAME` gives one value alone.

`tofu plan -var 'tier=large'` shows what another value would change, and changes nothing: a quick way to try
a variable, or its validation.
""": """
Une **variable** est une entrée de la configuration, une **valeur locale** un nom donné à une expression, une
**sortie** un résultat affiché après `apply` :

```
variable "tier" {
  type        = string
  description = "the size of the service"
  default     = "small"

  validation {
    condition     = contains(["small", "large"], var.tier)
    error_message = "The tier must be small or large."
  }
}

locals {
  name = "shop-${var.tier}"
}

output "name" {
  value = local.name
}
```

- Types : `string`, `number`, `bool`, `list(string)`, `map(number)`, `object({...})`. Une variable sans
  `default` est obligatoire.
- `"${...}"` insère une expression dans une chaîne ; `var.NOM` et `local.NOM` lisent une variable et une valeur
  locale.
- Un bloc `validation` refuse une valeur avant que quoi que ce soit ne soit planifié. Sa `condition` est une
  expression qui doit être vraie : `var.n >= 1 && var.n <= 4`, `contains(liste, valeur)`,
  `can(regex("^[a-z]+$", var.name))`.
- D'où vient une valeur, la dernière l'emportant : le `default` ; la variable d'environnement `TF_VAR_NOM` ; le
  fichier `terraform.tfvars` (des lignes `nom = valeur`), lu sans qu'on le demande ; les fichiers `*.auto.tfvars` ;
  les options `-var 'NOM=valeur'` et `-var-file=FICHIER` de la commande.
- `tofu output` affiche les sorties du dernier `apply` ; `tofu output -json` est destiné à un programme,
  `tofu output -raw NOM` donne une valeur seule.

`tofu plan -var 'tier=large'` montre ce qu'une autre valeur changerait, et ne change rien : un moyen rapide d'essayer
une variable, ou sa validation.
""",
    "Modules": "Les modules",
    """
A **module** is a directory of `.tf` files used as a building block: its variables are its inputs, its outputs
its results, and its resources are created once per use. The directory you run `tofu` in is the **root
module**; it calls the others with a `module` block. A module, in `modules/site/main.tf`:

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

variable "name" {
  type = string
}

variable "image" {
  type = string
}

resource "docker_container" "this" {
  name  = var.name
  image = var.image
}

output "id" {
  value = docker_container.this.id
}
```

and its call, in the `main.tf` of the root module:

```
module "site" {
  source   = "./modules/site"
  for_each = toset(["north", "south"])

  name  = "site-${each.key}"
  image = docker_image.web.image_id
}

output "ids" {
  value = { for key, site in module.site : key => site.id }
}
```

- A module sees nothing of its caller but its inputs: what it needs (an image, a port) is passed as a
  variable.
- **Each module names its own providers** (`required_providers`); without that, `tofu init` looks for
  `hashicorp/docker`.
- After adding or moving a module, run `tofu init` again (`Module not installed` otherwise).
- `for_each` (a map or a set of strings; `each.key`, `each.value`) and `count` (`count.index`) make several
  copies of a resource or of a module. Their addresses carry the key:
  `module.site["north"].docker_container.this`.
- An output of a module is read as `module.site["north"].id`; `{ for key, site in module.site : key =>
  site.id }` builds the map of all of them.
""": """
Un **module** est un répertoire de fichiers `.tf` utilisé comme une brique : ses variables sont ses entrées, ses
sorties ses résultats, et ses ressources sont créées une fois par utilisation. Le répertoire où vous lancez `tofu`
est le **module racine** ; il appelle les autres avec un bloc `module`. Un module, dans `modules/site/main.tf` :

```
terraform {
  required_providers {
    docker = {
      source = "kreuzwerker/docker"
    }
  }
}

variable "name" {
  type = string
}

variable "image" {
  type = string
}

resource "docker_container" "this" {
  name  = var.name
  image = var.image
}

output "id" {
  value = docker_container.this.id
}
```

et son appel, dans le `main.tf` du module racine :

```
module "site" {
  source   = "./modules/site"
  for_each = toset(["north", "south"])

  name  = "site-${each.key}"
  image = docker_image.web.image_id
}

output "ids" {
  value = { for key, site in module.site : key => site.id }
}
```

- Un module ne voit de son appelant que ses entrées : ce dont il a besoin (une image, un port) lui est passé en
  variable.
- **Chaque module nomme ses propres fournisseurs** (`required_providers`) ; sans cela, `tofu init` cherche
  `hashicorp/docker`.
- Après avoir ajouté ou déplacé un module, relancez `tofu init` (sinon `Module not installed`).
- `for_each` (une map ou un ensemble de chaînes ; `each.key`, `each.value`) et `count` (`count.index`) font
  plusieurs copies d'une ressource ou d'un module. Leurs adresses portent la clé :
  `module.site["north"].docker_container.this`.
- Une sortie d'un module se lit `module.site["north"].id` ; `{ for key, site in module.site : key => site.id }`
  construit la map de toutes ces sorties.
""",
    "The state": "L'état",
    """
The **state** (`terraform.tfstate`, a JSON file in the project with the default *local backend*) records each
resource OpenTofu created: its address, the identifier of the real object and its attributes as last seen. It
is how OpenTofu knows that `docker_container.web` *is* the container `3f2a…`. Without the state, it would
create everything again.

| command | what it shows |
|---|---|
| `tofu state list` | the addresses the state holds |
| `tofu state show ADDRESS` | one resource with its attributes |
| `tofu show -json` | everything, for a program (`jq`) |

**Drift.** `plan` and `apply` first read the real objects again. When somebody changed an object by hand, the
plan shows the difference and proposes to put the object back as the configuration says: a line
`~ restart = "always" -> "no"` (the real value, then the value of the configuration), or `- memory = 96 ->
null` for an argument that the configuration does not set at all. Two answers: `apply` (the configuration
wins), or edit the configuration so that it says what is now wanted (the plan then shows no change for that
argument). An object removed by hand is planned for creation.

**Import.** An object that exists but was not created by OpenTofu is unknown to the state: declaring it would
create a second one, or fail because the name is taken. An `import` block adopts it:

```
import {
  to = docker_network.backbone
  id = "backbone"                # how the provider identifies the object: here, its name
}

resource "docker_network" "backbone" {
  name = "backbone"

  ipam_config {
    subnet  = "192.0.2.0/24"
    gateway = "192.0.2.1"
  }
}
```

The `resource` block must describe the object **as it is**: `tofu plan` then says `1 to import, 0 to add, 0 to
change, 0 to destroy`. If it says that the resource *must be replaced*, an argument differs from the real
object (compare with `docker network inspect`): correct the block, do not apply. `tofu import ADDRESS ID` does
the same from the command line. Not every object can be adopted as it is: with this provider a network can, a
running container cannot (its import plans a replacement).

**The lock.** Two `apply` at the same time would corrupt the state, so a command that may write the state
**locks** it first. With the local backend, the lock is held by the running `tofu` process and described in
the file `.terraform.tfstate.lock.info`; another command then answers:

```
Error: Error acquiring the state lock

Error message: resource temporarily unavailable
Lock Info:
  ID:        6a1c0b8e-52f1-9c1f-2f0e-0b7c3a5d9e44
  Path:      terraform.tfstate
  Operation: OperationTypeApply
  Who:       root@infra
  Version:   1.13.13
  Created:   2026-11-03 09:12:44.512384771 +0000 UTC
```

The message says who holds the lock, for what and since when. The cure is to let that command end, or to end
it. `tofu force-unlock ID` is for a lock **left behind** by a process that died (with a remote backend): it
does not take the lock from a living process (here it answers `LocalState not locked`). `-lock=false` ignores
the lock: for reading only.

`terraform.tfstate.backup` is the state as it was before the last change.
""": """
L'**état** (`terraform.tfstate`, un fichier JSON dans le projet avec le *backend local* par défaut) enregistre chaque
ressource qu'OpenTofu a créée : son adresse, l'identifiant de l'objet réel et ses attributs tels qu'ils ont été vus
la dernière fois. C'est ainsi qu'OpenTofu sait que `docker_container.web` *est* le conteneur `3f2a…`. Sans l'état, il
recréerait tout.

| commande | ce qu'elle montre |
|---|---|
| `tofu state list` | les adresses que contient l'état |
| `tofu state show ADRESSE` | une ressource avec ses attributs |
| `tofu show -json` | tout, pour un programme (`jq`) |

**Dérive.** `plan` et `apply` commencent par relire les objets réels. Quand quelqu'un a modifié un objet à la main,
le plan montre la différence et propose de remettre l'objet comme le dit la configuration : une ligne
`~ restart = "always" -> "no"` (la valeur réelle, puis la valeur de la configuration), ou
`- memory = 96 -> null` pour un argument que la configuration ne fixe pas du tout. Deux réponses : `apply` (la
configuration l'emporte), ou modifier la configuration pour qu'elle dise ce qui est maintenant voulu (le plan ne
montre alors aucun changement pour cet argument). Un objet supprimé à la main est planifié pour être créé.

**Importation.** Un objet qui existe mais n'a pas été créé par OpenTofu est inconnu de l'état : le déclarer en
créerait un second, ou échouerait parce que le nom est pris. Un bloc `import` l'adopte :

```
import {
  to = docker_network.backbone
  id = "backbone"                # comment le fournisseur identifie l'objet : ici, son nom
}

resource "docker_network" "backbone" {
  name = "backbone"

  ipam_config {
    subnet  = "192.0.2.0/24"
    gateway = "192.0.2.1"
  }
}
```

Le bloc `resource` doit décrire l'objet **tel qu'il est** : `tofu plan` dit alors
`1 to import, 0 to add, 0 to change, 0 to destroy`. S'il dit que la ressource *must be replaced*, un argument
diffère de l'objet réel (comparez avec `docker network inspect`) : corrigez le bloc, n'appliquez pas.
`tofu import ADRESSE ID` fait la même chose depuis la ligne de commande. Tous les objets ne peuvent pas être adoptés
tels quels : avec ce fournisseur un réseau le peut, un conteneur en cours d'exécution non (son importation planifie un
remplacement).

**Le verrou.** Deux `apply` en même temps corrompraient l'état ; une commande qui peut écrire l'état commence donc
par le **verrouiller**. Avec le backend local, le verrou est tenu par le processus `tofu` en cours d'exécution et
décrit dans le fichier `.terraform.tfstate.lock.info` ; une autre commande répond alors :

```
Error: Error acquiring the state lock

Error message: resource temporarily unavailable
Lock Info:
  ID:        6a1c0b8e-52f1-9c1f-2f0e-0b7c3a5d9e44
  Path:      terraform.tfstate
  Operation: OperationTypeApply
  Who:       root@infra
  Version:   1.13.13
  Created:   2026-11-03 09:12:44.512384771 +0000 UTC
```

Le message dit qui tient le verrou, pour quoi faire et depuis quand. Le remède est de laisser cette commande se
terminer, ou d'y mettre fin. `tofu force-unlock ID` sert pour un verrou **laissé derrière lui** par un processus
mort (avec un backend distant) : il ne prend pas le verrou à un processus vivant (ici il répond
`LocalState not locked`). `-lock=false` ignore le verrou : pour la lecture seulement.

`terraform.tfstate.backup` est l'état tel qu'il était avant la dernière modification.
""",
    "Workspaces": "Les workspaces",
    """
A **workspace** is another state for the same configuration: the same files deployed several times (a staging
and a production, for instance), each deployment with its own objects.

```
tofu workspace list              # the workspaces; * marks the current one (default at first)
tofu workspace new blue          # creates blue and switches to it
tofu workspace select blue
tofu workspace show
```

`plan` and `apply` work on the current workspace only. The configuration reads its name as
`terraform.workspace`, to give each deployment its own names and values:

```
variable "ports" {
  type    = map(number)
  default = { blue = 9081, green = 9082 }
}

resource "docker_container" "web" {
  name  = "web-${terraform.workspace}"
  image = docker_image.web.image_id

  ports {
    internal = 80
    external = var.ports[terraform.workspace]
  }
}
```

With the local backend, the state of a workspace other than `default` is the file
`terraform.tfstate.d/NAME/terraform.tfstate`. The workspaces share the code and the providers, not the
objects: two workspaces that give a container the same name, or the same port, collide in Docker.
""": """
Un **workspace** est un autre état pour la même configuration : les mêmes fichiers déployés plusieurs fois (une
préproduction et une production, par exemple), chaque déploiement avec ses propres objets.

```
tofu workspace list              # les workspaces ; * marque le workspace courant (default au début)
tofu workspace new blue          # crée blue et y bascule
tofu workspace select blue
tofu workspace show
```

`plan` et `apply` ne travaillent que sur le workspace courant. La configuration lit son nom dans
`terraform.workspace`, pour donner à chaque déploiement ses propres noms et valeurs :

```
variable "ports" {
  type    = map(number)
  default = { blue = 9081, green = 9082 }
}

resource "docker_container" "web" {
  name  = "web-${terraform.workspace}"
  image = docker_image.web.image_id

  ports {
    internal = 80
    external = var.ports[terraform.workspace]
  }
}
```

Avec le backend local, l'état d'un workspace autre que `default` est le fichier
`terraform.tfstate.d/NOM/terraform.tfstate`. Les workspaces partagent le code et les fournisseurs, pas les
objets : deux workspaces qui donnent à un conteneur le même nom, ou le même port, entrent en collision dans Docker.
""",
    "Secrets": "Les secrets",
    """
Passwords, keys and tokens meet three places in a project, and each needs its own answer.

**1. The configuration.** A secret written in a `.tf` or a `.tfvars` file ends in the version control system,
for ever. Declare a variable without a default, and give its value when the command runs, in the environment:

```
variable "db_password" {
  type      = string
  sensitive = true
}
```

```
export TF_VAR_db_password='...'        # from a secrets manager, a CI secret, a prompt (read -s)
tofu apply
```

**2. What the commands print.** `sensitive = true`, on a variable or on an output, makes `plan`, `apply` and
`tofu output` print `(sensitive value)` or `<sensitive>` in place of the value, and of everything computed
from it. It hides; it does not protect: `tofu output -json`, `tofu output -raw NAME` and `tofu show -json`
still give the value.

**3. The state.** The state holds **every attribute of every resource in clear**, sensitive or not: the
command line of a container with its password, a generated key... Whoever reads `terraform.tfstate` reads the
secrets. OpenTofu (not Terraform) can **encrypt the state** itself:

```
terraform {
  encryption {
    key_provider "pbkdf2" "main" {
      passphrase = var.state_passphrase            # at least 16 characters
    }

    method "aes_gcm" "main" {
      keys = key_provider.pbkdf2.main
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate        # to read the state that is still in clear
      }
    }

    plan {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

- a **key provider** makes the key: `pbkdf2` derives it from a passphrase; others ask a key service (AWS KMS,
  GCP KMS, OpenBao);
- a **method** encrypts with that key (`aes_gcm`); the blocks `state` and `plan` say which method protects the
  state and the saved plans;
- the `fallback` is what lets OpenTofu read the existing state, which is not encrypted yet. The state is
  written encrypted by the next `apply`. Once that is done, the fallback can go, and `enforced = true` in the
  `state` block refuses any state in clear;
- from then on every command needs the passphrase, and nothing reads the state without it;
- **the backup is a file too**: a `terraform.tfstate.backup` written before the encryption still holds an
  earlier state in clear, until a later change replaces it. Look for a secret in every file of the project:
  `grep -rl 'the secret' --exclude-dir=.terraform .`
""": """
Mots de passe, clés et jetons se retrouvent à trois endroits d'un projet, et chacun demande sa propre réponse.

**1. La configuration.** Un secret écrit dans un fichier `.tf` ou `.tfvars` finit dans le système de gestion de
versions, pour toujours. Déclarez une variable sans valeur par défaut, et donnez sa valeur au moment où la commande
s'exécute, dans l'environnement :

```
variable "db_password" {
  type      = string
  sensitive = true
}
```

```
export TF_VAR_db_password='...'        # d'un gestionnaire de secrets, d'un secret de CI, d'une saisie (read -s)
tofu apply
```

**2. Ce que les commandes affichent.** Avec `sensitive = true`, sur une variable ou sur une sortie, `plan`, `apply`
et `tofu output` affichent `(sensitive value)` ou `<sensitive>` à la place de la valeur, et de tout ce qui en est
calculé. Cela cache ; cela ne protège pas : `tofu output -json`, `tofu output -raw NOM` et `tofu show -json`
donnent toujours la valeur.

**3. L'état.** L'état contient **tous les attributs de toutes les ressources en clair**, sensibles ou non : la
ligne de commande d'un conteneur avec son mot de passe, une clé générée... Qui lit `terraform.tfstate` lit les
secrets. OpenTofu (pas Terraform) sait **chiffrer l'état** lui-même :

```
terraform {
  encryption {
    key_provider "pbkdf2" "main" {
      passphrase = var.state_passphrase            # au moins 16 caractères
    }

    method "aes_gcm" "main" {
      keys = key_provider.pbkdf2.main
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate        # pour lire l'état qui est encore en clair
      }
    }

    plan {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

- un **fournisseur de clé** (*key provider*) fabrique la clé : `pbkdf2` la dérive d'une phrase de passe ;
  d'autres la demandent à un service de clés (AWS KMS, GCP KMS, OpenBao) ;
- une **méthode** chiffre avec cette clé (`aes_gcm`) ; les blocs `state` et `plan` disent quelle méthode protège
  l'état et les plans enregistrés ;
- le `fallback` est ce qui permet à OpenTofu de lire l'état existant, qui n'est pas encore chiffré. L'état est
  écrit chiffré par le prochain `apply`. Une fois cela fait, le fallback peut disparaître, et `enforced = true` dans
  le bloc `state` refuse tout état en clair ;
- dès lors chaque commande a besoin de la phrase de passe, et rien ne lit l'état sans elle ;
- **la sauvegarde est un fichier elle aussi** : un `terraform.tfstate.backup` écrit avant le chiffrement contient
  encore un état antérieur en clair, jusqu'à ce qu'une modification ultérieure le remplace. Cherchez un secret dans
  tous les fichiers du projet : `grep -rl 'le secret' --exclude-dir=.terraform .`
""",
    "Changing the code without touching the objects": "Modifier le code sans toucher aux objets",
    """
Renaming a resource in the files changes its address: OpenTofu sees one object to destroy (the old address)
and one to create (the new one). To change the code and keep the objects, say what happened:

```
moved {
  from = docker_container.web
  to   = module.site.docker_container.this
}
```

The object of the state takes the new address (the plan says `has moved to`). It works for a rename, into
or out of a module, to or from a key of `for_each`. The destination must describe the same object: an
argument that differs is planned as a change, or as a replacement.

```
removed {
  from = docker_container.archive

  lifecycle {
    destroy = false
  }
}
```

A `removed` block, written in place of the `resource` block, makes OpenTofu **forget** the object without
destroying it: it keeps running, and somebody else manages it from now on. `tofu state mv` and `tofu state
rm` do the same from the command line, but leave nothing in the code for the colleagues who share the
project and its history.
""": """
Renommer une ressource dans les fichiers change son adresse : OpenTofu voit un objet à détruire (l'ancienne adresse)
et un objet à créer (la nouvelle). Pour modifier le code et garder les objets, dites ce qui s'est passé :

```
moved {
  from = docker_container.web
  to   = module.site.docker_container.this
}
```

L'objet de l'état prend la nouvelle adresse (le plan dit `has moved to`). Cela vaut pour un renommage, pour un
déplacement dans un module ou hors d'un module, vers ou depuis une clé de `for_each`. La destination doit décrire le
même objet : un argument qui diffère est planifié comme une modification, ou comme un remplacement.

```
removed {
  from = docker_container.archive

  lifecycle {
    destroy = false
  }
}
```

Un bloc `removed`, écrit à la place du bloc `resource`, fait **oublier** l'objet à OpenTofu sans le détruire :
il continue de tourner, et quelqu'un d'autre le gère désormais. `tofu state mv` et `tofu state rm` font la même
chose depuis la ligne de commande, mais ne laissent rien dans le code pour les collègues qui partagent le projet et
son historique.
""",
    "When a command fails": "Quand une commande échoue",
    """
- **`tofu validate`** finds what is wrong in the files themselves: a reference to a resource that is not
  declared, an argument that the resource type does not have, a wrong type. It may not report everything at
  once: correct, then run it again.
- **`tofu plan`** fails on what needs the state or the values: a variable without a value, the state lock.
- **`tofu apply`** can still fail after a correct plan, because only the real system knows some answers: a
  port already taken, a name in use, a full disk. OpenTofu stops there; what was created before stays, and is
  in the state. A resource whose creation failed halfway is marked **tainted**: the next plan replaces it.
- `tofu apply -replace=ADDRESS` forces the replacement of one resource; `TF_LOG=DEBUG tofu plan` shows what
  the provider does.
""": """
- **`tofu validate`** trouve ce qui ne va pas dans les fichiers eux-mêmes : une référence à une ressource qui n'est
  pas déclarée, un argument que le type de ressource n'a pas, un mauvais type. Il peut ne pas tout signaler d'un
  coup : corrigez, puis relancez-le.
- **`tofu plan`** échoue sur ce qui a besoin de l'état ou des valeurs : une variable sans valeur, le verrou de
  l'état.
- **`tofu apply`** peut encore échouer après un plan correct, parce que seul le système réel connaît certaines
  réponses : un port déjà pris, un nom déjà utilisé, un disque plein. OpenTofu s'arrête là ; ce qui a été créé
  avant reste, et se trouve dans l'état. Une ressource dont la création a échoué en cours de route est marquée
  **tainted** : le plan suivant la remplace.
- `tofu apply -replace=ADRESSE` force le remplacement d'une ressource ; `TF_LOG=DEBUG tofu plan` montre ce que
  fait le fournisseur.
""",
    "Loads the images of the lab again into the Docker daemon of infra and builds lab/app:1 again (after a "
        "`tofu destroy` without `keep_locally`, or a `docker system prune -a`, for example).": "Recharge les images du TP dans le démon Docker de infra et reconstruit lab/app:1 (après un `tofu destroy` sans `keep_locally`, ou un `docker system prune -a`, par exemple).",
    "Part 1: solution (the first project, applied)": "Partie 1 : solution (le premier projet, appliqué)",
    "Part 2: solution (variables, terraform.tfvars, outputs)": "Partie 2 : solution (variables, terraform.tfvars, sorties)",
    "Part 3: solution (the module and its three services)": "Partie 3 : solution (le module et ses trois services)",
    "Part 4: solution (the drift repaired, the network imported)": "Partie 4 : solution (la dérive réparée, le réseau importé)",
    "Part 5: solution (the two workspaces)": "Partie 5 : solution (les deux workspaces)",
    "Part 6: solution (sensitive variables, the state encrypted; "
                                                  "the answer)": "Partie 6 : solution (variables sensibles, l'état chiffré ; la réponse)",
    "Part 7: solution (the lock freed, the files corrected, the "
                                                  "other port)": "Partie 7 : solution (le verrou libéré, les fichiers corrigés, l'autre port)",
    "Bonus: solution (moved and removed)": "Bonus : solution (moved et removed)",
    "Every part and the bonus, the answer filled.": "Toutes les parties et le bonus, la réponse remplie.",
    "OpenTofu: this session": "OpenTofu : cette séance",
    """
Two machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `infra` | {infra} | your workstation and your Docker host: `tofu`, and the Docker daemon whose containers it manages. Every part is done there, as root |
| `client` | {client} | a client of the network, to test what infra publishes |

One directory per part under `{root}`, and the values of your session:

| part | directory | values |
|---|---|---|
| 1 | `first` | network `{net1}`; containers `{web1}` (port {port1}) and `{cache1}` |
| 2 | `variables` | colors `{c1}`, `{c2}`, `{c3}`; color `{color}`, port {port2}; container `{prefix2}-<color>` |
| 3 | `modules` | containers `{prefix3}-<service>`: {services} |
| 4 | `state` | container `{api}`, memory limit {memory} MiB; network `{legacy}` (`{subnet}`), container `{tenant}` |
| 5 | `environments` | containers `{prefix5}-<workspace>`: {environments} |
| 6 | `secrets` | container `{cache6}`; passphrase of the state `{passphrase}` |
| 7 | `repair` | containers `{portal}` and `{worker}`; port asked {taken}, other port {alt}; `{squatter}` is not yours |
| bonus | `refactor` | containers `{front}` and `{archive}` |

**How to work.**

- The machines have no Internet access. The provider comes from a directory of `infra`, named in
  `/root/.tofurc` (given): `tofu init` works as it is.
- The images are already in Docker (`docker images`): **`{image}`**, the demo application of the lab, and
  `redis:alpine`, `nginx:alpine`, `alpine`... Declare an image with `keep_locally = true`, so that a `tofu
  destroy` leaves it there. If an image is gone, the state *restore_images* loads them again.
- `{image}` listens on port {app_port} and answers one JSON line: `service` is its variable `APP_NAME`,
  `color` its variable `APP_COLOR`, and `store` says where it counts its visits (`redis` when `REDIS_HOST`
  names a redis it can reach). Its source is in `{app_dir}`.
- The names, ports and values above are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- Only what **OpenTofu manages** counts: a container made by hand with `docker run` gives nothing.

**What the evaluation does.** In each directory it runs `tofu show -json`, `tofu output`, `tofu validate`
and `tofu plan`: commands that read and change nothing, and that do not wait for the state lock. It reads the
Docker daemon (`docker inspect`), asks the pages from `client`, and for part 6 looks for the secrets in the
files of the project. Ask for an evaluation when no `tofu apply` of yours is running.
""": """
Deux machines sur le réseau `{net}` :

| machine | adresse | rôle |
|---|---|---|
| `infra` | {infra} | votre poste de travail et votre hôte Docker : `tofu`, et le démon Docker dont il gère les conteneurs. Toutes les parties s'y font, en root |
| `client` | {client} | un client du réseau, pour tester ce que infra publie |

Un répertoire par partie sous `{root}`, et les valeurs de votre séance :

| partie | répertoire | valeurs |
|---|---|---|
| 1 | `first` | réseau `{net1}` ; conteneurs `{web1}` (port {port1}) et `{cache1}` |
| 2 | `variables` | couleurs `{c1}`, `{c2}`, `{c3}` ; couleur `{color}`, port {port2} ; conteneur `{prefix2}-<couleur>` |
| 3 | `modules` | conteneurs `{prefix3}-<service>` : {services} |
| 4 | `state` | conteneur `{api}`, limite de mémoire {memory} Mio ; réseau `{legacy}` (`{subnet}`), conteneur `{tenant}` |
| 5 | `environments` | conteneurs `{prefix5}-<workspace>` : {environments} |
| 6 | `secrets` | conteneur `{cache6}` ; phrase de passe de l'état `{passphrase}` |
| 7 | `repair` | conteneurs `{portal}` et `{worker}` ; port demandé {taken}, autre port {alt} ; `{squatter}` n'est pas à vous |
| bonus | `refactor` | conteneurs `{front}` et `{archive}` |

**Comment travailler.**

- Les machines n'ont pas accès à Internet. Le fournisseur vient d'un répertoire de `infra`, nommé dans
  `/root/.tofurc` (fourni) : `tofu init` fonctionne tel quel.
- Les images sont déjà dans Docker (`docker images`) : **`{image}`**, l'application de démonstration du TP, et
  `redis:alpine`, `nginx:alpine`, `alpine`... Déclarez une image avec `keep_locally = true`, pour qu'un
  `tofu destroy` l'y laisse. Si une image a disparu, l'état *restore_images* les charge de nouveau.
- `{image}` écoute sur le port {app_port} et répond par une ligne JSON : `service` est sa variable `APP_NAME`,
  `color` sa variable `APP_COLOR`, et `store` dit où elle compte ses visites (`redis` quand `REDIS_HOST`
  nomme un redis qu'elle peut joindre). Son code source est dans `{app_dir}`.
- Les noms, les ports et les valeurs ci-dessus sont **imposés**. Les parties sont indépendantes : faites-les dans
  l'ordre que vous voulez ; une partie faite rapporte tous ses points.
- Seul ce qu'**OpenTofu gère** compte : un conteneur créé à la main avec `docker run` ne rapporte rien.

**Ce que fait l'évaluation.** Dans chaque répertoire elle lance `tofu show -json`, `tofu output`, `tofu validate`
et `tofu plan` : des commandes qui lisent et ne changent rien, et qui n'attendent pas le verrou de l'état. Elle lit
le démon Docker (`docker inspect`), demande les pages depuis `client`, et pour la partie 6 cherche les secrets dans
les fichiers du projet. Demandez une évaluation quand aucun `tofu apply` à vous n'est en cours.
""",
    """
**For the instructor.** Every question ends with its solution, a script to run on `infra`. `final` applies
every part and the bonus (100 + 6, the typed answer of part 6 through the cheat answers); `solve_part1` to
`solve_part7` and `solve_bonus_refactor` apply one part each. `initial` applied the given projects of parts
4, 6 and 7 and of the bonus, then: ran `docker update --restart=no --memory {memory}m` on `{api}` and created
the network `{legacy}` with `{tenant}` (part 4); gave the license key `{license}` on a command line (part 6);
left a `tofu apply` waiting for its answer in `{repair}`, wrote two mistakes in its `main.tf` and started
`{squatter}` on port {taken} (part 7). After an `sre restore` that `tofu apply` is gone: its element is given.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, un script à lancer sur `infra`. `final` applique
toutes les parties et le bonus (100 + 6, la réponse saisie de la partie 6 par les réponses de triche) ; `solve_part1`
à `solve_part7` et `solve_bonus_refactor` appliquent chacun une partie. `initial` a appliqué les projets fournis des
parties 4, 6 et 7 et du bonus, puis : a lancé `docker update --restart=no --memory {memory}m` sur `{api}` et créé
le réseau `{legacy}` avec `{tenant}` (partie 4) ; a donné la clé de licence `{license}` sur une ligne de commande
(partie 6) ; a laissé un `tofu apply` en attente de sa réponse dans `{repair}`, écrit deux erreurs dans son `main.tf`
et démarré `{squatter}` sur le port {taken} (partie 7). Après un `sre restore`, ce `tofu apply` a disparu : son
élément est accordé.
""",
    "Part 1 — A first project": "Partie 1 — Un premier projet",
    "A first project": "Un premier projet",
    """
Sections @@ref:iac@@, @@ref:workflow@@ and @@ref:docker@@. The directory `{dir}` of `infra` is empty: write
your first project there. It must create, in the Docker daemon of `infra`:

1. a network `{net}`;
2. a container `{cache}` from the image `redis:alpine`, attached to that network;
3. a container `{web}` from the image `{image}`, attached to the same network, with the environment
   variables `APP_NAME={stack}` and `REDIS_HOST={cache}`, and its port {app_port} published on port
   **{port}** of `infra`.

Then `tofu init`, `tofu plan` (read it) and `tofu apply`. Check from `client`: `curl http://infra:{port}/`
answers one JSON line with `"service": "{stack}"` and `"store": "redis"`: the application counts its visits
in the redis of the other container, which it reaches through your network.
""": """
Sections @@ref:iac@@, @@ref:workflow@@ et @@ref:docker@@. Le répertoire `{dir}` de `infra` est vide : écrivez-y
votre premier projet. Il doit créer, dans le démon Docker de `infra` :

1. un réseau `{net}` ;
2. un conteneur `{cache}` à partir de l'image `redis:alpine`, attaché à ce réseau ;
3. un conteneur `{web}` à partir de l'image `{image}`, attaché au même réseau, avec les variables
   d'environnement `APP_NAME={stack}` et `REDIS_HOST={cache}`, et son port {app_port} publié sur le port
   **{port}** de `infra`.

Puis `tofu init`, `tofu plan` (lisez-le) et `tofu apply`. Vérifiez depuis `client` : `curl http://infra:{port}/`
répond par une ligne JSON avec `"service": "{stack}"` et `"store": "redis"` : l'application compte ses visites
dans le redis de l'autre conteneur, qu'elle joint par votre réseau.
""",
    """
**Hint 1.** The blocks a project starts with and the order of the commands are in section @@ref:workflow@@;
the resources for an image, a network and a container, with a complete example, in section @@ref:docker@@.
""": """
**Indice 1.** Les blocs par lesquels un projet commence et l'ordre des commandes sont dans la section
@@ref:workflow@@ ; les ressources pour une image, un réseau et un conteneur, avec un exemple complet, dans la
section @@ref:docker@@.
""",
    """
**Hint 2.**

- The project needs the block `terraform { required_providers { ... } }` of section @@ref:workflow@@: without
  it, `tofu init` answers that it cannot find a provider `hashicorp/docker`.
- You need five resources: one `docker_network`, two `docker_image` (the application and redis), two
  `docker_container`.
- A container takes its image as `docker_image.NAME.image_id`, and joins the network with a block
  `networks_advanced` that gives the name of the network.
- On a network of yours, a container reaches another one by its **name**: that name is the value of
  `REDIS_HOST`.
- `ports` is a block of the container: `internal` is the port in the container, `external` the port of
  `infra`.
- `"store": "memory"` in the page: the application does not reach redis. Check `REDIS_HOST`, and that both
  containers are on the network (`docker network inspect`).
""": """
**Indice 2.**

- Le projet a besoin du bloc `terraform { required_providers { ... } }` de la section @@ref:workflow@@ : sans
  lui, `tofu init` répond qu'il ne trouve pas de fournisseur `hashicorp/docker`.
- Il vous faut cinq ressources : un `docker_network`, deux `docker_image` (l'application et redis), deux
  `docker_container`.
- Un conteneur prend son image sous la forme `docker_image.NOM.image_id`, et rejoint le réseau avec un bloc
  `networks_advanced` qui donne le nom du réseau.
- Sur un réseau à vous, un conteneur en joint un autre par son **nom** : ce nom est la valeur de
  `REDIS_HOST`.
- `ports` est un bloc du conteneur : `internal` est le port dans le conteneur, `external` le port de
  `infra`.
- `"store": "memory"` dans la page : l'application ne joint pas redis. Vérifiez `REDIS_HOST`, et que les deux
  conteneurs sont sur le réseau (`docker network inspect`).
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

then `curl http://infra:{port}/` on `client`.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

puis `curl http://infra:{port}/` sur `client`.
""",
    """
**Solution.**
{code}
`tofu plan` announces `Plan: 5 to add, 0 to change, 0 to destroy.`; after `apply`, a second `tofu plan`
answers `No changes.`
""": """
**Solution.**
{code}
`tofu plan` annonce `Plan: 5 to add, 0 to change, 0 to destroy.` ; après `apply`, un second `tofu plan`
répond `No changes.`
""",
    "the project initialised with the Docker provider": "le projet initialisé avec le fournisseur Docker",
    "the network managed by OpenTofu, both containers attached": "le réseau géré par OpenTofu, les deux conteneurs attachés",
    "both containers managed by OpenTofu and running": "les deux conteneurs gérés par OpenTofu et en cours d'exécution",
    "the application published on the port asked": "l'application publiée sur le port demandé",
    "from client: the page of the application, its visits in redis": "depuis client : la page de l'application, ses visites dans redis",
    "tofu plan reports no change": "tofu plan ne signale aucun changement",
    "Part 2 — Variables, locals and outputs": "Partie 2 — Variables, valeurs locales et sorties",
    """
Section @@ref:variables@@. In the empty directory `{dir}`, write a project configured by two variables:

1. `color`, a string, accepted only when it is one of `{c1}`, `{c2}` and `{c3}`;
2. `port`, a number, accepted only from {low} to {high};
3. the file `terraform.tfvars` gives them the values `{color}` and {port};
4. a local value holds the name `{prefix}-<color>` (`{name}` with the values above);
5. one container of that name, from the image `{image}`, with the environment variable `APP_COLOR` set to the
   color, and its port {app_port} published on the port of the variable;
6. two outputs: `container_name`, the name of the container, and `url`, `http://infra:<port>/`.

Apply it. Then try `tofu plan -var 'color=...'` with another accepted color, and with a color that is not in
the list: the first plan must propose a change, the second must be refused by your validation. Nothing is
applied by these two commands.
""": """
Section @@ref:variables@@. Dans le répertoire vide `{dir}`, écrivez un projet configuré par deux variables :

1. `color`, une chaîne, acceptée seulement quand elle est l'une de `{c1}`, `{c2}` et `{c3}` ;
2. `port`, un nombre, accepté seulement de {low} à {high} ;
3. le fichier `terraform.tfvars` leur donne les valeurs `{color}` et {port} ;
4. une valeur locale contient le nom `{prefix}-<couleur>` (`{name}` avec les valeurs ci-dessus) ;
5. un conteneur de ce nom, à partir de l'image `{image}`, avec la variable d'environnement `APP_COLOR` valant la
   couleur, et son port {app_port} publié sur le port de la variable ;
6. deux sorties : `container_name`, le nom du conteneur, et `url`, `http://infra:<port>/`.

Appliquez-le. Puis essayez `tofu plan -var 'color=...'` avec une autre couleur acceptée, et avec une couleur qui
n'est pas dans la liste : le premier plan doit proposer un changement, le second doit être refusé par votre
validation. Rien n'est appliqué par ces deux commandes.
""",
    """
**Hint 1.** Section @@ref:variables@@ shows a variable with its validation, a local and an output, and lists
where the value of a variable comes from; the container is written as in section @@ref:docker@@.
""": """
**Indice 1.** La section @@ref:variables@@ montre une variable avec sa validation, une valeur locale et une sortie,
et liste d'où vient la valeur d'une variable ; le conteneur s'écrit comme dans la section @@ref:docker@@.
""",
    """
**Hint 2.**

- A `validation` block belongs to its `variable` block, and its `condition` reads that variable: `contains`
  with the list of the accepted colors for one, two comparisons joined by `&&` for the other.
- `terraform.tfvars` holds lines `name = value`: a string in double quotes, a number without.
- The local builds the name with a string that inserts the color (the `${...}` form); the container reads it
  as `local.NAME`.
- The published port is not a number written in the file any more: `external = var.port`.
- An output is a block `output "NAME"` with one argument `value`; `tofu output` prints them after `apply`.
- `No value for required variable`: `terraform.tfvars` is not in the directory, or the name of the variable is
  not the same in both files.
""": """
**Indice 2.**

- Un bloc `validation` appartient à son bloc `variable`, et sa `condition` lit cette variable : `contains`
  avec la liste des couleurs acceptées pour l'une, deux comparaisons reliées par `&&` pour l'autre.
- `terraform.tfvars` contient des lignes `nom = valeur` : une chaîne entre guillemets doubles, un nombre sans.
- La valeur locale construit le nom avec une chaîne qui insère la couleur (la forme `${...}`) ; le conteneur la lit
  sous la forme `local.NOM`.
- Le port publié n'est plus un nombre écrit dans le fichier : `external = var.port`.
- Une sortie est un bloc `output "NOM"` avec un seul argument `value` ; `tofu output` les affiche après `apply`.
- `No value for required variable` : `terraform.tfvars` n'est pas dans le répertoire, ou le nom de la variable
  n'est pas le même dans les deux fichiers.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

The last two commands try another accepted color (a change is proposed) and a refused one.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

Les deux dernières commandes essaient une autre couleur acceptée (un changement est proposé) et une couleur refusée.
""",
    """
**Solution.**
{code}
`tofu plan -var 'color={other}'` announces a replacement (the name of a container cannot change in place);
`tofu plan -var 'color={bad}'` fails with `Invalid value for variable` and the error message of the
validation.
""": """
**Solution.**
{code}
`tofu plan -var 'color={other}'` annonce un remplacement (le nom d'un conteneur ne peut pas changer en place) ;
`tofu plan -var 'color={bad}'` échoue avec `Invalid value for variable` et le message d'erreur de la
validation.
""",
    "the outputs container_name and url": "les sorties container_name et url",
    "the container named after the color, published on the port": "le conteneur nommé d'après la couleur, publié sur le port",
    "from client: the page shows the color": "depuis client : la page montre la couleur",
    "terraform.tfvars gives the two values, tofu plan reports no change": "terraform.tfvars donne les deux valeurs, tofu plan ne signale aucun changement",
    "another accepted color changes the plan": "une autre couleur acceptée change le plan",
    "a color that is not in the list is refused by the validation": "une couleur qui n'est pas dans la liste est refusée par la validation",
    "a port outside the range is refused by the validation": "un port hors de l'intervalle est refusé par la validation",
    "Part 3 — A module used three times": "Partie 3 — Un module utilisé trois fois",
    "A module used three times": "Un module utilisé trois fois",
    """
Section @@ref:modules@@. In the empty directory `{dir}`, deploy three services with one module:

| service | container | port of `infra` |
|---|---|---|
{rows}

1. Write a module in `{module}`. It creates **one** container from inputs of your choice (at least its name,
   its port and its image), with the environment variable `APP_NAME` set to the name of the container and its
   port {app_port} published; it has an output `url`, `http://infra:<port>/`.
2. In the root module, call it **once**, as `module "{call}"`, with `for_each` over a map variable that holds
   the three services and their ports. The image is `{image}`.
3. An output `urls` of the root module gives the map of the services to their URLs: `{first}` gives
   `{first_url}`, and so on.
""": """
Section @@ref:modules@@. Dans le répertoire vide `{dir}`, déployez trois services avec un seul module :

| service | conteneur | port de `infra` |
|---|---|---|
{rows}

1. Écrivez un module dans `{module}`. Il crée **un seul** conteneur à partir d'entrées de votre choix (au moins son
   nom, son port et son image), avec la variable d'environnement `APP_NAME` valant le nom du conteneur et son
   port {app_port} publié ; il a une sortie `url`, `http://infra:<port>/`.
2. Dans le module racine, appelez-le **une seule fois**, sous la forme `module "{call}"`, avec `for_each` sur une
   variable de type map qui contient les trois services et leurs ports. L'image est `{image}`.
3. Une sortie `urls` du module racine donne la map des services vers leurs URL : `{first}` donne
   `{first_url}`, et ainsi de suite.
""",
    """
**Hint 1.** Section @@ref:modules@@ holds a module, its call with `for_each` and an output built from every
copy: your project has the same three pieces, with a port more.
""": """
**Indice 1.** La section @@ref:modules@@ contient un module, son appel avec `for_each` et une sortie construite à
partir de toutes les copies : votre projet a les trois mêmes éléments, avec un port en plus.
""",
    """
**Hint 2.**

- The module is a directory with its own `.tf` file: its `variable` blocks, one `docker_container`, one
  `output`. It also needs its own block `required_providers`, as the root module: without it `tofu init` looks
  for a provider `hashicorp/docker`.
- The module cannot see the `docker_image` of the root module: declare the image in the root module and pass
  its `image_id` as an input.
- In the call, `for_each = var.NAME` with a variable of type `map(number)`: `each.key` is the service,
  `each.value` its port.
- `Module not installed`: run `tofu init` again after writing the `module` block.
- `tofu state list` must show three addresses like `module.{call}["SERVICE"].docker_container.NAME`.
- The output of the root module is a `for` expression over `module.{call}`, as at the end of the section.
""": """
**Indice 2.**

- Le module est un répertoire avec son propre fichier `.tf` : ses blocs `variable`, un `docker_container`, un
  `output`. Il lui faut aussi son propre bloc `required_providers`, comme le module racine : sans lui `tofu init`
  cherche un fournisseur `hashicorp/docker`.
- Le module ne voit pas le `docker_image` du module racine : déclarez l'image dans le module racine et passez
  son `image_id` en entrée.
- Dans l'appel, `for_each = var.NOM` avec une variable de type `map(number)` : `each.key` est le service,
  `each.value` son port.
- `Module not installed` : relancez `tofu init` après avoir écrit le bloc `module`.
- `tofu state list` doit montrer trois adresses de la forme `module.{call}["SERVICE"].docker_container.NOM`.
- La sortie du module racine est une expression `for` sur `module.{call}`, comme à la fin de la section.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```
""": """
**Indice 3.** Sur `infra` :

```
{code}
```
""",
    """
**Solution.**
{code}
`tofu state list` shows `docker_image.app` and the three `module.{call}["..."].docker_container.this`.
""": """
**Solution.**
{code}
`tofu state list` montre `docker_image.app` et les trois `module.{call}["..."].docker_container.this`.
""",
    "the module of modules/service installed by tofu init": "le module de modules/service installé par tofu init",
    "the three containers created by the module, one per key": "les trois conteneurs créés par le module, un par clé",
    "the three containers running, each published on its port": "les trois conteneurs en cours d'exécution, chacun publié sur son port",
    "from client: the three pages, each with the name of its container": "depuis client : les trois pages, chacune avec le nom de son conteneur",
    "the output urls: the map of the services to their URLs": "la sortie urls : la map des services vers leurs URL",
    "Part 4 — The state and the real world": "Partie 4 — L'état et le monde réel",
    "The state and the real world": "L'état et le monde réel",
    """
Section @@ref:state@@. The project of `{dir}` was applied last month: it manages the container `{api}`.
Since then, colleagues worked by hand:

- somebody ran `docker update` on `{api}`: its restart policy and its memory limit changed;
- somebody created the network `{legacy}` (`{subnet}`) with `docker network create`, and the container
  `{tenant}` of another team is attached to it.

Bring the project and the real world back together, **without re-creating anything**:

1. Run `tofu plan` and read what changed outside OpenTofu.
2. The restart policy was a mistake: the configuration is right (`unless-stopped`), put it back.
3. The memory limit ({memory} MiB) is wanted: adopt it in the configuration.
4. The network `{legacy}` must be managed by this project from now on, as it is: import it. `{tenant}` stays
   attached to it and running.
5. At the end `tofu plan` reports no change, and `{api}` is still the same container: it holds data that a new
   container would not have.
""": """
Section @@ref:state@@. Le projet de `{dir}` a été appliqué le mois dernier : il gère le conteneur `{api}`.
Depuis, des collègues ont travaillé à la main :

- quelqu'un a lancé `docker update` sur `{api}` : sa politique de redémarrage et sa limite de mémoire ont changé ;
- quelqu'un a créé le réseau `{legacy}` (`{subnet}`) avec `docker network create`, et le conteneur
  `{tenant}` d'une autre équipe y est attaché.

Remettez le projet et le monde réel en accord, **sans rien recréer** :

1. Lancez `tofu plan` et lisez ce qui a changé en dehors d'OpenTofu.
2. La politique de redémarrage était une erreur : la configuration a raison (`unless-stopped`), remettez-la.
3. La limite de mémoire ({memory} Mio) est voulue : adoptez-la dans la configuration.
4. Le réseau `{legacy}` doit désormais être géré par ce projet, tel qu'il est : importez-le. `{tenant}` y reste
   attaché et continue de tourner.
5. À la fin `tofu plan` ne signale aucun changement, et `{api}` est toujours le même conteneur : il contient des
   données qu'un nouveau conteneur n'aurait pas.
""",
    """
**Hint 1.** Section @@ref:state@@: the paragraph *Drift* gives the two answers to a change made by hand (you
need one for each argument), the paragraph *Import* the block that adopts an object and how to read its plan.
""": """
**Indice 1.** Section @@ref:state@@ : le paragraphe *Dérive* donne les deux réponses à une modification faite à la
main (il vous en faut une pour chaque argument), le paragraphe *Importation* le bloc qui adopte un objet et la façon
de lire son plan.
""",
    """
**Hint 2.**

- In the plan, a line `~ argument = REAL -> CONFIGURED`, or `- argument = REAL -> null` for an argument that
  the configuration does not set, is a change made by hand that `apply` would undo. For the restart policy
  that is what you want; for the memory, write the real value in the `resource` block instead: `memory`, and
  `memory_swap` which `docker update` set with it, both in MiB.
- If you applied before adopting the memory: the limit is still on the container (this provider cannot remove
  a memory limit from a living container), and the plan keeps proposing the same change until the
  configuration says what is there.
- The network needs two blocks: `import` (`to` = the address you choose, `id` = the name of the network) and a
  `resource "docker_network"` that describes it. `docker network inspect {legacy}` shows what to describe:
  the subnet **and** the gateway, in a block `ipam_config`.
- Read the plan before you apply: it must say `1 to import` and no `must be replaced`. A network to replace
  means that the block does not describe the real one; and `{tenant}` is attached to it.
- A change in place keeps the container; `docker inspect -f '{{{{.Id}}}}' {api}` before and after shows it.
""": """
**Indice 2.**

- Dans le plan, une ligne `~ argument = RÉEL -> CONFIGURÉ`, ou `- argument = RÉEL -> null` pour un argument que
  la configuration ne fixe pas, est une modification faite à la main qu'`apply` annulerait. Pour la politique de
  redémarrage c'est ce que vous voulez ; pour la mémoire, écrivez plutôt la valeur réelle dans le bloc `resource` :
  `memory`, et `memory_swap` que `docker update` a fixé avec elle, tous deux en Mio.
- Si vous avez appliqué avant d'adopter la mémoire : la limite est toujours sur le conteneur (ce fournisseur ne peut
  pas retirer une limite de mémoire à un conteneur vivant), et le plan continue de proposer le même changement tant
  que la configuration ne dit pas ce qui est là.
- Le réseau demande deux blocs : `import` (`to` = l'adresse que vous choisissez, `id` = le nom du réseau) et un
  `resource "docker_network"` qui le décrit. `docker network inspect {legacy}` montre ce qu'il faut décrire :
  le sous-réseau **et** la passerelle, dans un bloc `ipam_config`.
- Lisez le plan avant d'appliquer : il doit dire `1 to import` et aucun `must be replaced`. Un réseau à remplacer
  signifie que le bloc ne décrit pas le réseau réel ; et `{tenant}` y est attaché.
- Une modification en place garde le conteneur ; `docker inspect -f '{{{{.Id}}}}' {api}` avant et après le montre.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

The first `tofu plan` shows the drift, `docker network inspect` the gateway of the network; the last `tofu
plan` must report no change.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

Le premier `tofu plan` montre la dérive, `docker network inspect` la passerelle du réseau ; le dernier
`tofu plan` ne doit signaler aucun changement.
""",
    """
**Solution.**
{code}
The first plan proposes to change `restart`, `memory` and `memory_swap` in place. With the two files, the
plan reads `1 to import, 0 to add, 1 to change, 0 to destroy`: the restart policy goes back to
`unless-stopped`, the memory limit stays, the network enters the state. Without `gateway`, the import plans a
replacement of the network (`ipam_config` forces replacement). An `apply` of the files as given puts the
restart policy back but leaves the memory limit on the container, and the next plan proposes `- memory = N ->
null` again: the plan is clean only once the configuration holds the two memory arguments.
""": """
**Solution.**
{code}
Le premier plan propose de modifier `restart`, `memory` et `memory_swap` en place. Avec les deux fichiers, le
plan indique `1 to import, 0 to add, 1 to change, 0 to destroy` : la politique de redémarrage revient à
`unless-stopped`, la limite de mémoire reste, le réseau entre dans l'état. Sans `gateway`, l'importation planifie un
remplacement du réseau (`ipam_config` force le remplacement). Un `apply` des fichiers tels qu'ils sont fournis remet
la politique de redémarrage mais laisse la limite de mémoire sur le conteneur, et le plan suivant propose de nouveau
`- memory = N -> null` : le plan n'est propre que lorsque la configuration contient les deux arguments de mémoire.
""",
    "the restart policy of the configuration is back on the container": "la politique de redémarrage de la configuration est de nouveau sur le conteneur",
    "the memory limit kept on the container and adopted in the configuration": "la limite de mémoire gardée sur le conteneur et adoptée dans la configuration",
    "the container was changed in place, not re-created": "le conteneur a été modifié en place, pas recréé",
    "the network made by hand is in the state": "le réseau créé à la main est dans l'état",
    "it is still the same network, its tenant attached and running": "c'est toujours le même réseau, son locataire attaché et en cours d'exécution",
    "Part 5 — Two environments, one code": "Partie 5 — Deux environnements, un seul code",
    "Two environments, one code": "Deux environnements, un seul code",
    """
Section @@ref:workspaces@@. In the empty directory `{dir}`, write **one** project and deploy it twice, in two
workspaces:

| workspace | container | port of `infra` |
|---|---|---|
{rows}

The container comes from the image `{image}`, with the environment variable `APP_NAME` set to the name of the
workspace, and its port {app_port} published on the port of the table. The files are the same for both
deployments: the name and the port follow the workspace. Nothing is deployed in the workspace `default`.
""": """
Section @@ref:workspaces@@. Dans le répertoire vide `{dir}`, écrivez **un seul** projet et déployez-le deux fois,
dans deux workspaces :

| workspace | conteneur | port de `infra` |
|---|---|---|
{rows}

Le conteneur vient de l'image `{image}`, avec la variable d'environnement `APP_NAME` valant le nom du
workspace, et son port {app_port} publié sur le port du tableau. Les fichiers sont les mêmes pour les deux
déploiements : le nom et le port suivent le workspace. Rien n'est déployé dans le workspace `default`.
""",
    """
**Hint 1.** Section @@ref:workspaces@@ gives the commands that create and select a workspace, and an example
whose name and port depend on the workspace: your project is that example with your values.
""": """
**Indice 1.** La section @@ref:workspaces@@ donne les commandes qui créent et sélectionnent un workspace, et un
exemple dont le nom et le port dépendent du workspace : votre projet est cet exemple avec vos valeurs.
""",
    """
**Hint 2.**

- The project has no line for one workspace or the other: it reads `terraform.workspace` wherever the
  deployments differ (the name of the container, `APP_NAME`, the port).
- The two ports go in a variable of type `map(number)` whose keys are the names of the workspaces; the
  container takes `var.NAME[terraform.workspace]`.
- `tofu init` once, then for each workspace: `tofu workspace new NAME` (it switches to it), `tofu apply`.
- `tofu workspace show` says where you are; `tofu workspace list` must show `default` and your two workspaces.
- An `apply` in `default` fails on the map, which has no key `default`: that is as it should be, nothing is
  deployed there.
""": """
**Indice 2.**

- Le projet n'a aucune ligne propre à un workspace ou à l'autre : il lit `terraform.workspace` partout où les
  déploiements diffèrent (le nom du conteneur, `APP_NAME`, le port).
- Les deux ports vont dans une variable de type `map(number)` dont les clés sont les noms des workspaces ; le
  conteneur prend `var.NOM[terraform.workspace]`.
- `tofu init` une fois, puis pour chaque workspace : `tofu workspace new NOM` (qui y bascule), `tofu apply`.
- `tofu workspace show` dit où vous êtes ; `tofu workspace list` doit montrer `default` et vos deux workspaces.
- Un `apply` dans `default` échoue sur la map, qui n'a pas de clé `default` : c'est normal, rien n'y est
  déployé.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

`tofu workspace select -or-create NAME` creates the workspace when it does not exist yet, as `tofu workspace
new NAME` does.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

`tofu workspace select -or-create NOM` crée le workspace quand il n'existe pas encore, comme le fait
`tofu workspace new NOM`.
""",
    """
**Solution.**
{code}
The two states are `terraform.tfstate.d/<workspace>/terraform.tfstate`; each `apply` creates one container.
""": """
**Solution.**
{code}
Les deux états sont `terraform.tfstate.d/<workspace>/terraform.tfstate` ; chaque `apply` crée un conteneur.
""",
    "the two workspaces exist": "les deux workspaces existent",
    "workspace {n}: its container in its state, running, on its port": "workspace {n} : son conteneur dans son état, en cours d'exécution, sur son port",
    "workspace {n}: from client, the page names the workspace": "workspace {n} : depuis client, la page nomme le workspace",
    "each container gets the name of its workspace in APP_NAME": "chaque conteneur reçoit le nom de son workspace dans APP_NAME",
    "tofu plan reports no change in both workspaces": "tofu plan ne signale aucun changement dans les deux workspaces",
    "Part 6 — Secrets": "Partie 6 — Les secrets",
    """
Section @@ref:secrets@@. The project of `{dir}` manages the redis `{cache}` and a license record. It has three
problems, all about secrets:

1. **A value nobody has any more.** The variable `license_key` got its value on the command line of a
   colleague who has left; it is in no file of the code, and `tofu plan` and `tofu apply` now ask for it. Find
   it in what OpenTofu keeps, and type it below.
2. **A password in the code.** The password of redis is written in `main.tf`. Move it to a variable
   `redis_password`, and mark `redis_password` and `license_key` as sensitive. The password itself does not
   change: redis must still ask for it, and accept no other.
3. **A state in clear.** Encrypt the state with a passphrase (key provider `pbkdf2`, method `aes_gcm`), given
   by a variable `state_passphrase` whose value is `{passphrase}`.

At the end **no file of `{dir}`** holds the password or the license key in clear, the state and what is left
of the earlier states included: the three values are given in the environment (`TF_VAR_...`) when a command
runs. `tofu plan`, run with them, reports no change.
""": """
Section @@ref:secrets@@. Le projet de `{dir}` gère le redis `{cache}` et un enregistrement de licence. Il a trois
problèmes, tous liés aux secrets :

1. **Une valeur que plus personne n'a.** La variable `license_key` a reçu sa valeur sur la ligne de commande d'un
   collègue qui est parti ; elle n'est dans aucun fichier du code, et `tofu plan` et `tofu apply` la demandent
   maintenant. Trouvez-la dans ce qu'OpenTofu conserve, et saisissez-la ci-dessous.
2. **Un mot de passe dans le code.** Le mot de passe de redis est écrit dans `main.tf`. Déplacez-le dans une
   variable `redis_password`, et marquez `redis_password` et `license_key` comme sensibles. Le mot de passe lui-même
   ne change pas : redis doit toujours le demander, et n'en accepter aucun autre.
3. **Un état en clair.** Chiffrez l'état avec une phrase de passe (fournisseur de clé `pbkdf2`, méthode
   `aes_gcm`), donnée par une variable `state_passphrase` dont la valeur est `{passphrase}`.

À la fin **aucun fichier de `{dir}`** ne contient le mot de passe ou la clé de licence en clair, y compris l'état et
ce qui reste des états antérieurs : les trois valeurs sont données dans l'environnement (`TF_VAR_...`) quand une
commande s'exécute. `tofu plan`, lancé avec elles, ne signale aucun changement.
""",
    """
**Hint 1.** Section @@ref:secrets@@ follows the three places where a secret lives, in the order of the three
problems; the commands that read the state are in the table of section @@ref:state@@.
""": """
**Indice 1.** La section @@ref:secrets@@ suit les trois endroits où vit un secret, dans l'ordre des trois
problèmes ; les commandes qui lisent l'état sont dans le tableau de la section @@ref:state@@.
""",
    """
**Hint 2.**

- The value of a variable is kept by the resource that used it: look at the resource `{license}` in the
  state, with `tofu state show`.
- Give the values without writing them in a file: `export TF_VAR_license_key=...` in your shell, and the same
  for the two other variables. A file `terraform.tfvars` with them would be a file of the project that holds
  the secrets.
- `sensitive = true` goes in the `variable` blocks; in the container, the password written in `command`
  becomes `var.redis_password`. With the same password, the plan proposes a change in place, not a
  replacement.
- The `encryption` block is the one of the section: it needs the `fallback` to read the state that is still
  in clear, and the state is written encrypted by the next `tofu apply`.
- `terraform.tfstate.backup` is a file of the project too. The last command of the section lists the files
  that still hold a secret: it must list none.
""": """
**Indice 2.**

- La valeur d'une variable est conservée par la ressource qui l'a utilisée : regardez la ressource `{license}` dans
  l'état, avec `tofu state show`.
- Donnez les valeurs sans les écrire dans un fichier : `export TF_VAR_license_key=...` dans votre shell, et de même
  pour les deux autres variables. Un fichier `terraform.tfvars` qui les contiendrait serait un fichier du projet
  qui contient les secrets.
- `sensitive = true` va dans les blocs `variable` ; dans le conteneur, le mot de passe écrit dans `command`
  devient `var.redis_password`. Avec le même mot de passe, le plan propose une modification en place, pas un
  remplacement.
- Le bloc `encryption` est celui de la section : il lui faut le `fallback` pour lire l'état qui est encore
  en clair, et l'état est écrit chiffré par le prochain `tofu apply`.
- `terraform.tfstate.backup` est aussi un fichier du projet. La dernière commande de la section liste les fichiers
  qui contiennent encore un secret : elle ne doit en lister aucun.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

The fourth line reads the license key in the state (`echo "$TF_VAR_license_key"` shows it); `grep` must
list no file; the last `tofu plan` must report no change. In another shell, give the three variables again
before any `tofu` command.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

La quatrième ligne lit la clé de licence dans l'état (`echo "$TF_VAR_license_key"` la montre) ; `grep` ne doit
lister aucun fichier ; le dernier `tofu plan` ne doit signaler aucun changement. Dans un autre shell, redonnez les
trois variables avant toute commande `tofu`.
""",
    """
**Solution.**
{code}
The license key is `{license}` (`tofu state show {address}`, or the `value` of the `input` of that resource
in `terraform.tfstate`). The plan reads `0 to add, 2 to change, 0 to destroy`: both resources change in place,
their values now marked as sensitive (`The value is unchanged`). The `apply` writes the state encrypted:
`terraform.tfstate` then holds `encrypted_data` and no resource. The backup written by an earlier `apply` is
still in clear, hence the `rm`.
""": """
**Solution.**
{code}
La clé de licence est `{license}` (`tofu state show {address}`, ou la `value` de l'`input` de cette ressource
dans `terraform.tfstate`). Le plan indique `0 to add, 2 to change, 0 to destroy` : les deux ressources changent en
place, leurs valeurs étant maintenant marquées comme sensibles (`The value is unchanged`). L'`apply` écrit l'état
chiffré : `terraform.tfstate` contient alors `encrypted_data` et aucune ressource. La sauvegarde écrite par un
`apply` antérieur est encore en clair, d'où le `rm`.
""",
    """
**Questions.**

- the value of `license_key`: @@{license_key:[0-9A-Za-z._-]*}@@
""": """
**Questions.**

- la valeur de `license_key` : @@{license_key:[0-9A-Za-z._-]*}@@
""",
    "the license key found in the state": "la clé de licence trouvée dans l'état",
    "the password and the license key are sensitive values": "le mot de passe et la clé de licence sont des valeurs sensibles",
    "the password comes from the variable, and redis still asks for it": "le mot de passe vient de la variable, et redis le demande toujours",
    "no file of the code holds the password or the license key": "aucun fichier du code ne contient le mot de passe ou la clé de licence",
    "the state is encrypted, and read with the passphrase": "l'état est chiffré, et lu avec la phrase de passe",
    "no state in clear is left, tofu plan reports no change": "il ne reste aucun état en clair, tofu plan ne signale aucun changement",
    "Part 7 — A project that no longer applies": "Partie 7 — Un projet qui ne s'applique plus",
    "A project that no longer applies": "Un projet qui ne s'applique plus",
    """
Sections @@ref:state@@ and @@ref:debug@@. The project of `{dir}` manages the container `{portal}`. A colleague
started a change, left for the holidays, and nothing works any more: `tofu plan` fails. The change wanted:

- `{portal}` published on port **{taken}** of `infra`, instead of {old};
- a second container `{worker}`, from the same image, with the environment variable `APP_NAME={worker}`.

Repair the project and apply the change:

1. Something holds the state. Find what, and since when; free the state without damaging it.
2. The files have mistakes: find and correct them. The names above are right, and what was meant is clear.
3. `tofu apply` may still fail, for a reason that neither `validate` nor `plan` can see. The container
   `{squatter}` is not yours: it must keep running, untouched. If it holds the port you need, publish
   `{portal}` on port **{alt}** instead.

At the end `tofu plan` reports no change, and `{portal}` answers `client` on its port.
""": """
Sections @@ref:state@@ et @@ref:debug@@. Le projet de `{dir}` gère le conteneur `{portal}`. Un collègue a
commencé une modification, est parti en vacances, et plus rien ne marche : `tofu plan` échoue. La modification
voulue :

- `{portal}` publié sur le port **{taken}** de `infra`, au lieu de {old} ;
- un second conteneur `{worker}`, à partir de la même image, avec la variable d'environnement `APP_NAME={worker}`.

Réparez le projet et appliquez la modification :

1. Quelque chose tient l'état. Trouvez quoi, et depuis quand ; libérez l'état sans l'abîmer.
2. Les fichiers contiennent des erreurs : trouvez-les et corrigez-les. Les noms ci-dessus sont justes, et ce qui
   était voulu est clair.
3. `tofu apply` peut encore échouer, pour une raison que ni `validate` ni `plan` ne peuvent voir. Le conteneur
   `{squatter}` n'est pas à vous : il doit continuer de tourner, intact. S'il tient le port dont vous avez besoin,
   publiez `{portal}` sur le port **{alt}** à la place.

À la fin `tofu plan` ne signale aucun changement, et `{portal}` répond à `client` sur son port.
""",
    """
**Hint 1.** The paragraph *The lock* of section @@ref:state@@ explains the first error and what frees a lock;
section @@ref:debug@@ says which command finds which kind of mistake, and what an `apply` that fails leaves
behind.
""": """
**Indice 1.** Le paragraphe *Le verrou* de la section @@ref:state@@ explique la première erreur et ce qui libère un
verrou ; la section @@ref:debug@@ dit quelle commande trouve quelle sorte d'erreur, et ce que laisse derrière lui
un `apply` qui échoue.
""",
    """
**Hint 2.**

- The error of `tofu plan` gives the operation that holds the lock and its date. With the local backend the
  lock belongs to a **running process**: `pgrep -a tofu` lists the `tofu` processes, `ls -l /proc/PID/cwd`
  shows the directory of one.
- `tofu force-unlock` answers that the state is not locked: it cannot take the lock from a living process.
  End that process (`kill PID`): it was waiting for an answer and has changed nothing.
- `tofu validate` names the file, the line and the mistake. Correct, then run it again: it may have more to
  say. The valid resource of the file shows the right spelling.
- `Bind for 0.0.0.0:{taken} failed: port is already allocated` comes from Docker, during `apply`: `docker ps`
  shows which container publishes that port. Change the port in the file; the next `apply` replaces the
  container that could not start.
""": """
**Indice 2.**

- L'erreur de `tofu plan` donne l'opération qui tient le verrou et sa date. Avec le backend local le
  verrou appartient à un **processus en cours d'exécution** : `pgrep -a tofu` liste les processus `tofu`,
  `ls -l /proc/PID/cwd` montre le répertoire de l'un d'eux.
- `tofu force-unlock` répond que l'état n'est pas verrouillé : il ne peut pas prendre le verrou à un processus
  vivant. Mettez fin à ce processus (`kill PID`) : il attendait une réponse et n'a rien changé.
- `tofu validate` nomme le fichier, la ligne et l'erreur. Corrigez, puis relancez-le : il peut avoir autre chose à
  dire. La ressource valide du fichier montre la bonne orthographe.
- `Bind for 0.0.0.0:{taken} failed: port is already allocated` vient de Docker, pendant `apply` : `docker ps`
  montre quel conteneur publie ce port. Changez le port dans le fichier ; le prochain `apply` remplace le
  conteneur qui n'a pas pu démarrer.
""",
    """
**Hint 3.** On `infra`:

```
{code}
```

`pgrep -a tofu` shows the forgotten `tofu apply`, which `pkill` ends; the first `tofu validate` shows a
mistake of the file, which the new `main.tf` no longer has.
""": """
**Indice 3.** Sur `infra` :

```
{code}
```

`pgrep -a tofu` montre le `tofu apply` oublié, auquel `pkill` met fin ; le premier `tofu validate` montre une
erreur du fichier, que le nouveau `main.tf` n'a plus.
""",
    """
**Solution.**
{code}
The lock is held by a `tofu apply` started in `{dir}` and never answered (`Operation: OperationTypeApply`).
The file names an image `docker_image.application` that is not declared (it is `docker_image.app`) and an
argument `environment` (it is `env`). With port {taken}, `apply` fails in Docker (`port is already
allocated`, `{squatter}` publishes it) and leaves `{portal}` tainted: hence port {alt}.
""": """
**Solution.**
{code}
Le verrou est tenu par un `tofu apply` lancé dans `{dir}` et resté sans réponse (`Operation: OperationTypeApply`).
Le fichier nomme une image `docker_image.application` qui n'est pas déclarée (c'est `docker_image.app`) et un
argument `environment` (c'est `env`). Avec le port {taken}, `apply` échoue dans Docker
(`port is already allocated`, `{squatter}` le publie) et laisse `{portal}` marqué tainted : d'où le port {alt}.
""",
    "the command that held the state lock has ended": "la commande qui tenait le verrou de l'état s'est terminée",
    "tofu validate accepts the files": "tofu validate accepte les fichiers",
    "the portal runs on the other port and answers client": "le portail tourne sur l'autre port et répond à client",
    "the second container is managed by OpenTofu and runs": "le second conteneur est géré par OpenTofu et tourne",
    "tofu plan reports no change, the container of the other team "
                                              "untouched": "tofu plan ne signale aucun changement, le conteneur de l'autre équipe intact",
    "Bonus — Changing the code, keeping the objects": "Bonus — Modifier le code, garder les objets",
    "Bonus: changing the code, keeping the objects": "Bonus : modifier le code, garder les objets",
    """
Section @@ref:refactor@@. The project of `{dir}` manages two containers, both declared in `main.tf`:

- `{front}` is declared as `{old}`. It must now be created by the module `{unit}` (given in the project),
  called as `module "front"`: its address becomes `{address}`;
- `{archive}` goes to another team: this project must forget it, and it must keep running.

Neither container may be re-created or stopped: both hold data that a new container would not have. At the
end `tofu plan` reports no change.
""": """
Section @@ref:refactor@@. Le projet de `{dir}` gère deux conteneurs, tous deux déclarés dans `main.tf` :

- `{front}` est déclaré comme `{old}`. Il doit maintenant être créé par le module `{unit}` (fourni dans le projet),
  appelé sous la forme `module "front"` : son adresse devient `{address}` ;
- `{archive}` passe à une autre équipe : ce projet doit l'oublier, et il doit continuer de tourner.

Aucun des deux conteneurs ne doit être recréé ni arrêté : tous deux contiennent des données qu'un nouveau conteneur
n'aurait pas. À la fin `tofu plan` ne signale aucun changement.
""",
    """
**Hint 1.** Section @@ref:refactor@@ has the two blocks you need, one per container; the call of a module is
in section @@ref:modules@@.
""": """
**Indice 1.** La section @@ref:refactor@@ contient les deux blocs qu'il vous faut, un par conteneur ; l'appel d'un
module est dans la section @@ref:modules@@.
""",
    """
**Hint 2.**

- Replace the block `resource "docker_container" "old"` by a call of the module, and add a `moved` block from
  the old address to the new one. Read `{unit}/main.tf`: the call must give the module the same name and the
  same image as the container has, or the plan proposes a replacement.
- Replace the block of `{archive}` by a `removed` block with `destroy = false` in its `lifecycle`.
- A new module call needs `tofu init`.
- The plan to accept says `has moved to` for one container, that the other `will be removed from the OpenTofu
  state but will not be destroyed`, and ends with `0 to add, 0 to change, 0 to destroy, 1 to forget`.
""": """
**Indice 2.**

- Remplacez le bloc `resource "docker_container" "old"` par un appel du module, et ajoutez un bloc `moved` de
  l'ancienne adresse vers la nouvelle. Lisez `{unit}/main.tf` : l'appel doit donner au module le même nom et la
  même image que ceux du conteneur, sinon le plan propose un remplacement.
- Remplacez le bloc de `{archive}` par un bloc `removed` avec `destroy = false` dans son `lifecycle`.
- Un nouvel appel de module demande `tofu init`.
- Le plan à accepter dit `has moved to` pour un conteneur, que l'autre
  `will be removed from the OpenTofu state but will not be destroyed`, et se termine par
  `0 to add, 0 to change, 0 to destroy, 1 to forget`.
""",
    """
**Solution.**
{code}
The plan reads `{old} has moved to {address}` and `Plan: 0 to add, 0 to change, 0 to destroy, 1 to forget.`;
`tofu state list` then shows `docker_image.app` and `{address}`, and `docker ps` still shows both containers.
""": """
**Solution.**
{code}
Le plan indique `{old} has moved to {address}` et `Plan: 0 to add, 0 to change, 0 to destroy, 1 to forget.` ;
`tofu state list` montre alors `docker_image.app` et `{address}`, et `docker ps` montre toujours les deux
conteneurs.
""",
    "the container is at its address in the module": "le conteneur est à son adresse dans le module",
    "it is still the same container": "c'est toujours le même conteneur",
    "the other container left the state and still runs; tofu plan "
                                              "reports no change": "l'autre conteneur a quitté l'état et tourne toujours ; tofu plan ne signale aucun changement",
}}
