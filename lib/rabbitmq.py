"""RabbitMQ 4.0 helpers: the definitions a broker loads, the commands of the grader, the readers of their outputs.

Used by ``lab/sre/_DRAFT_misc/rabbitmq.py`` with the image ``monitoring13`` (Debian 13: RabbitMQ 4.0, Erlang 27,
pika).  Three files work together:

- this module, on the host: it renders what a state writes and reads what a test printed;
- ``lib/rabbitmq_probe.py``, copied to a hidden machine: the grader's AMQP client (:func:`probe_cmd`,
  :func:`parse_probe`);
- ``lib/rabbitmq_app.py``, copied to the machines of the students: small applications that send, work or hold.
"""
import base64
import hashlib
import json
import re
import shlex
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

LIB = Path(__file__).resolve().parent

CONFIG_FILE = "/etc/rabbitmq/rabbitmq.conf"
ENV_FILE = "/etc/rabbitmq/rabbitmq-env.conf"
PLUGINS_FILE = "/etc/rabbitmq/enabled_plugins"
COOKIE_FILE = "/var/lib/rabbitmq/.erlang.cookie"
START_LOG = "/var/log/rabbitmq/rabbitmq-server.log"      # why a broker did not start
PROBE_PATH = "/usr/local/lib/lab/rabbitmq_probe.py"
APP_PATH = "/usr/local/lib/lab/rabbitmq_app.py"
# to be written as the user rabbitmq (mode 600): rabbitmqctl becomes this user, who cannot read the files of root, and
# the standard input its usage names (``-``) is refused by 4.0.5
DEFINITIONS_FILE = "/var/lib/rabbitmq/.definitions.json"
PROBE_PARTS = ("broker", "routing", "jobs", "failures", "tls", "cluster", "tickets", "shovel")
AMQP, AMQPS, PAGES, PAGES_TLS = 5672, 5671, 15672, 15671

# Two schedulers in place of one per processor, which do not spin when idle: a broker with its pages takes 139 MiB in
# place of 159 on a host with 12 processors, and more is saved on a bigger one.
ENV_TEXT = ('# a small broker: two threads of the Erlang machine are enough here\n'
            'SERVER_ADDITIONAL_ERL_ARGS="+S 2:2 +sbwt none +sbwtdcpu none +sbwtdio none"\n')

EVERYTHING = (".*", ".*", ".*")
NOTHING = ("^$", "^$", "^$")


# ---------------------------------------------------------------------------
# what a state writes
# ---------------------------------------------------------------------------


def password_hash(password: str, salt: Optional[bytes] = None) -> str:
    """The hash RabbitMQ keeps (``rabbit_password_hashing_sha256``): base64 of the salt (4 bytes) and of the SHA-256
    of the salt and the password.  Without *salt*, one computed from the password: the same text at each call."""
    if salt is None:
        salt = hashlib.sha256(b"salt" + password.encode()).digest()[:4]
    if len(salt) != 4:
        raise ValueError("the salt of RabbitMQ has 4 bytes")
    return base64.b64encode(salt + hashlib.sha256(salt + password.encode()).digest()).decode()


def exact(*names: str) -> str:
    """The regular expression of a permission or of a policy that matches these names and no other."""
    escaped = [re.escape(name).replace(r"\-", "-") for name in names]
    return f"^{escaped[0]}$" if len(escaped) == 1 else f"^({'|'.join(escaped)})$"


class Definitions:
    """The objects of a broker, in the format of ``rabbitmqctl import_definitions`` (:meth:`text`)."""

    def __init__(self):
        self.document = {k: [] for k in ("users", "vhosts", "permissions", "exchanges", "queues", "bindings", "policies",
                                         "parameters")}

    def _add(self, kind: str, **entry) -> "Definitions":
        self.document[kind].append(entry)
        return self

    def vhost(self, *names: str) -> "Definitions":
        for name in names:
            self._add("vhosts", name=name)
        return self

    def user(self, name: str, password: Optional[str], tags: Iterable[str] = (), vhost: str = '',
             permissions: Sequence[str] = EVERYTHING) -> "Definitions":
        """An account (*password* None: it cannot sign in with one), its permissions in *vhost*."""
        self._add("users", name=name, password_hash=password_hash(password) if password else "",
                  hashing_algorithm="rabbit_password_hashing_sha256", tags=list(tags), limits={})
        return self.permission(name, vhost, permissions) if vhost else self

    def permission(self, user: str, vhost: str, permissions: Sequence[str]) -> "Definitions":
        configure, write, read = permissions
        return self._add("permissions", user=user, vhost=vhost, configure=configure, write=write, read=read)

    def exchange(self, vhost: str, name: str, kind: str = "direct", **arguments) -> "Definitions":
        return self._add("exchanges", vhost=vhost, name=name, type=kind, durable=True, auto_delete=False, internal=False,
                         arguments={k.replace("_", "-"): v for k, v in arguments.items()})

    def queue(self, vhost: str, name: str, kind: str = "classic", **arguments) -> "Definitions":
        return self._add("queues", vhost=vhost, name=name, durable=True, auto_delete=False,
                         arguments={"x-queue-type": kind, **{"x-" + k.replace("_", "-"): v for k, v in arguments.items()}})

    def binding(self, vhost: str, exchange: str, queue: str, key: str = "") -> "Definitions":
        return self._add("bindings", vhost=vhost, source=exchange, destination=queue, destination_type="queue",
                         routing_key=key, arguments={})

    def policy(self, vhost: str, name: str, pattern: str, definition: Mapping, priority: int = 0) -> "Definitions":
        return self._add("policies", vhost=vhost, name=name, pattern=pattern, definition=dict(definition),
                         priority=priority, **{"apply-to": "queues"})

    def text(self) -> str:
        return json.dumps(self.document, indent=1) + "\n"


def amqp_uri(host: str, vhost: str, user: str = '', password: str = '') -> str:
    """An address ``amqp://user:password@host/vhost`` with its special characters written ``%XX``."""
    account = f"{quote(user, safe='')}:{quote(password, safe='')}@" if user else ""
    return f"amqp://{account}{host}/{quote(vhost, safe='')}"


def plugins_text(*names: str) -> str:
    """The file of the enabled plugins."""
    return f"[{','.join(names)}].\n"


def start_broker_cmd(definitions: bool = True, keep_guest: bool = False) -> str:
    """Starts the broker, now and at each boot, gives it the objects of :data:`DEFINITIONS_FILE` (removed after), then
    takes the default account out."""
    parts = ["systemctl enable --now rabbitmq-server >/dev/null 2>&1"]
    if definitions:
        parts.append(f"rabbitmqctl -q import_definitions {DEFINITIONS_FILE}")
    if not keep_guest:
        parts.append("rabbitmqctl -q delete_user guest")
    done = " && ".join(parts)
    return f"{done}; status=$?; rm -f {DEFINITIONS_FILE}; exit $status" if definitions else done


def app_config(settings: Mapping) -> str:
    """The configuration file of an application of ``lib/rabbitmq_app.py``."""
    return "[app]\n" + "".join(f"{key} = {value}\n" for key, value in settings.items())


def probe_source() -> str:
    return (LIB / "rabbitmq_probe.py").read_text()


def app_source() -> str:
    return (LIB / "rabbitmq_app.py").read_text()


# ---------------------------------------------------------------------------
# the commands of the grader
# ---------------------------------------------------------------------------


def probe_cmd(specification: Mapping[str, dict]) -> str:
    """The command that asks the tool for some parts, on the machine where it was copied."""
    unknown = set(specification) - set(PROBE_PARTS)
    if unknown or not specification:
        raise ValueError(f"not parts of the tool: {sorted(unknown)}")
    encoded = base64.b64encode(json.dumps(specification, sort_keys=True).encode()).decode()
    return f"python3 {PROBE_PATH} {encoded}"


SERVICE_CMD = "systemctl is-enabled rabbitmq-server; systemctl is-active rabbitmq-server"
CLUSTER_CMD = "timeout 25 rabbitmqctl -q cluster_status --formatter json"
PARTITIONS_CMD = "timeout 25 rabbitmqctl -q eval 'application:get_env(rabbit, cluster_partition_handling).'"
STATUS_CMD = "timeout 25 rabbitmqctl -q status --formatter json"


def queues_cmd(vhost: str) -> str:
    return (f"timeout 25 rabbitmqctl -q list_queues -p {shlex.quote(vhost)} name type durable members online leader "
            "--formatter json")


# ---------------------------------------------------------------------------
# the readers
# ---------------------------------------------------------------------------


def parse_json(out: Optional[str]):
    """The JSON document of an output, whatever lines come before it (None: there is none)."""
    text = out or ""
    for found in re.finditer(r"^[\[{]", text, re.M):
        try:
            return json.JSONDecoder().raw_decode(text[found.start():])[0]
        except ValueError:
            continue
    return None


def parse_probe(out: Optional[str]) -> dict:
    """The document the tool printed (``{}`` for anything else)."""
    document = parse_json(out)
    return document if isinstance(document, dict) else {}


def at(document, *path, default=None):
    """The value at *path* in nested objects, *default* when a step is missing."""
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return default
        document = document[key]
    return document


def policies_in_force(policies, queue: str, kind: str = "classic") -> List[dict]:
    """The definitions that apply to *queue*, from the list of policies of its virtual host.  A queue has **one**
    policy, the one of highest priority among those whose pattern matches; several definitions come back only when
    they have the same priority, where the choice of the broker is not documented.  ``[]``: none, or unknown."""
    matching = []
    for policy in policies or []:
        if not isinstance(policy, dict) or not isinstance(policy.get("definition"), dict):
            continue
        if (policy.get("apply-to") or "all") not in ("all", "queues", f"{kind}_queues"):
            continue
        try:
            if re.search(str(policy.get("pattern")), queue):
                matching.append((policy.get("priority") or 0, policy["definition"]))
        except re.error:
            continue
    highest = max((priority for priority, _ in matching), default=0)
    return [definition for priority, definition in matching if priority == highest]


def parse_service(out: Optional[str]) -> Tuple[bool, bool]:
    """``(enabled at boot, running)`` from :data:`SERVICE_CMD`."""
    words = (out or "").split()
    return "enabled" in words, "active" in words


def running_nodes(out: Optional[str]) -> List[str]:
    """The names of the machines whose node runs in the cluster, from :data:`CLUSTER_CMD`."""
    nodes = at(parse_json(out), "running_nodes", default=[])
    return sorted({str(node).partition("@")[2] for node in nodes}) if isinstance(nodes, list) else []


def partition_handling(out: Optional[str]) -> str:
    """The strategy of a node when the cluster is cut, from :data:`PARTITIONS_CMD` (``''``: unknown)."""
    found = re.search(r"\{ok,\s*'?(\w+)'?\}", out or "")
    return found.group(1) if found else ""


def parse_queues(out: Optional[str]) -> Dict[str, dict]:
    """``{queue: {type, durable, members, online}}`` from :func:`queues_cmd` (machines in place of nodes)."""
    document = parse_json(out)
    queues = {}
    for entry in document if isinstance(document, list) else []:
        if isinstance(entry, dict) and entry.get("name"):
            queues[entry["name"]] = {
                "type": entry.get("type"), "durable": entry.get("durable"),
                **{key: sorted(str(node).partition("@")[2] for node in entry.get(key) or [])
                   for key in ("members", "online")}}
    return queues


def parse_status(out: Optional[str]) -> dict:
    """``{alarms: [resource], disk_free_limit, memory_limit, memory_setting}`` from :data:`STATUS_CMD`
    (``{}``: the broker did not answer)."""
    document = parse_json(out)
    if not isinstance(document, dict) or "disk_free_limit" not in document:
        return {}
    return {"alarms": sorted({a.get("resource", "?") for a in document.get("alarms") or [] if isinstance(a, dict)}),
            "disk_free_limit": document["disk_free_limit"],
            "memory_limit": document.get("vm_memory_high_watermark_limit"),
            "memory_setting": document.get("vm_memory_high_watermark_setting")}
