"""Helpers of the OpenTofu lab: OpenTofu inside a lab machine (image ``sysreseval/devops13``:
``/usr/bin/tofu`` and the provider ``kreuzwerker/docker`` unpacked as a filesystem mirror), states
that write and apply projects, and a grader that reads them.

State side: :func:`cli_config` (the CLI configuration naming the mirror: without it every ``tofu
init`` asks ``registry.opentofu.org``, in a new directory and in an initialised one alike),
:data:`REQUIRED_PROVIDERS`, :func:`tofu_cmd` and its shortcuts :func:`init_cmd` / :func:`apply_cmd`,
:func:`write_project`, :func:`holder_start_cmd` (a ``tofu apply`` left waiting at its prompt: with
local state the lock is held by a live process, and a dead one leaves none).

Grade side: :func:`probe_cmd` prints what a project directory holds, block by block (the lock
file, the installed modules, the workspaces, the resources of the state reduced with jq, the
outputs, ``tofu validate``, ``tofu plan -detailed-exitcode`` and further plans with other variable
values), read back by :func:`parse_probe` into a :class:`Probe`.  Every command of the grader
names ``-lock=false``: an evaluation never makes a command of the student fail on the state lock.
:func:`raw_state_cmd` / :func:`parse_raw_state` say whether the state files are encrypted,
:func:`secret_scan_cmd` / :func:`parse_secret_scan` which files of a project hold a secret in
clear, :func:`holder_cmd` whether the waiting ``apply`` still runs, :func:`tfvars_values` reads a
``terraform.tfvars``.
"""
import base64
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from docker_helpers import BLOCK_MARK, parse_blocks, write_tree

#: where the image keeps the providers (none of the directories OpenTofu searches by itself)
MIRROR_DIR = "/usr/local/share/sre-tofu/providers"
PROVIDER_SOURCE = "kreuzwerker/docker"
PROVIDER_ADDRESS = "registry.opentofu.org/" + PROVIDER_SOURCE
CLI_CONFIG_FILE = "/root/.tofurc"

#: the block every project of the lab starts with
REQUIRED_PROVIDERS = ('terraform {\n  required_providers {\n    docker = {\n'
                      f'      source = "{PROVIDER_SOURCE}"\n    }}\n  }}\n}}\n')

STATE_FILE = "terraform.tfstate"
BACKUP_FILE = "terraform.tfstate.backup"
LOCK_FILE = ".terraform.lock.hcl"
LOCK_INFO_FILE = ".terraform.tfstate.lock.info"
#: where the local backend keeps the states of the workspaces other than ``default``
WORKSPACES_DIR = "terraform.tfstate.d"

#: what the prompt of ``tofu apply`` ends with
PROMPT = "Enter a value:"
#: the error of a variable refused by its ``validation`` block
INVALID_VARIABLE = "Invalid value for variable"

_OPTIONS = "-input=false -no-color"
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
#: the attributes of a resource the grader keeps (the archives stay small)
_VALUE_KEYS = ("name", "id", "image", "restart", "memory", "memory_swap", "env", "command", "input", "output",
               "ports", "networks_advanced", "ipam_config", "driver", "labels", "hostname", "volumes")
_JQ_RESOURCES = ('[.values.root_module // {} | recurse(.child_modules[]?) | .resources[]? | '
                 '{address, mode, type, name, index, values: (.values // {} | {'
                 + ", ".join(_VALUE_KEYS) + '}), sensitive: (.sensitive_values // {})}]')
_JQ_VALIDATE = '{valid, errors: [.diagnostics[]? | select(.severity == "error") | .summary]}'
_PLAN_LINES = r"^(Plan:|No changes|Error:|  # )"
#: a line of `tofu workspace list`: the current one starts with a star
_WORKSPACE_RE = re.compile(r"^\s*(\*?)\s*([A-Za-z0-9_.-]+)\s*$")


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def cli_config(mirror: str = MIRROR_DIR) -> str:
    """The CLI configuration (``~/.tofurc``) that takes every provider of ``registry.opentofu.org``
    from the mirror of the image and never asks the registry for them."""
    return ('provider_installation {\n'
            '  filesystem_mirror {\n'
            f'    path    = "{mirror}"\n'
            '    include = ["registry.opentofu.org/*/*"]\n'
            '  }\n'
            '  direct {\n'
            '    exclude = ["registry.opentofu.org/*/*"]\n'
            '  }\n'
            '}\n')


def _environment(env: Optional[Dict[str, str]], workspace: Optional[str]) -> str:
    values = {"TF_IN_AUTOMATION": "1"}
    if workspace:
        values["TF_WORKSPACE"] = workspace
    for name, value in (env or {}).items():
        if not _NAME_RE.match(name):
            raise ValueError(f"not a name of environment variable: {name!r}")
        values[name] = str(value)
    return "env " + " ".join(f"{name}={shlex.quote(value)}" for name, value in values.items())


def variables_env(variables: Optional[Dict[str, str]]) -> Dict[str, str]:
    """``{"TF_VAR_<name>": value}`` for the input variables of a project."""
    return {f"TF_VAR_{name}": str(value) for name, value in (variables or {}).items()}


def tofu_cmd(directory: str, args: str, env: Optional[Dict[str, str]] = None, workspace: Optional[str] = None) -> str:
    """``tofu <args>`` run in *directory* with *env* (and ``TF_WORKSPACE`` when *workspace* is given)."""
    return f"cd {shlex.quote(directory)} && {_environment(env, workspace)} tofu {args}"


def init_cmd(directory: str) -> str:
    return tofu_cmd(directory, f"init {_OPTIONS} 2>&1 | tail -3")


def apply_cmd(directory: str, env: Optional[Dict[str, str]] = None, workspace: Optional[str] = None,
              options: str = "") -> str:
    """``tofu apply -auto-approve`` (its last lines; never an error for the state that runs it)."""
    return tofu_cmd(directory, f"apply {_OPTIONS} -auto-approve {options}".rstrip() + " 2>&1 | tail -4; true",
                    env=env, workspace=workspace)


def write_project(net_scheme, machine: str, directory: str, files: Dict[str, str], step: int = 1):
    """Write the files of a project (``{relative path: content}``) under *directory*."""
    write_tree(net_scheme, machine, directory, files, step=step)


def holder_start_cmd(directory: str, record: str, log: str, wait: int = 40) -> str:
    """Start ``tofu apply`` in *directory* and leave it at its prompt, holding the state lock: its
    standard input is a FIFO nobody writes to.  *record* gets its pid and start time (what
    :func:`holder_cmd` reads), *log* its output; waits (at most *wait* seconds) for the prompt."""
    q = shlex.quote
    fifo = record + ".in"
    inner = (f"cd {q(directory)} && echo $$ > {q(record)}.pid && "
             f"exec env TF_IN_AUTOMATION=1 tofu apply -no-color <> {q(fifo)} > {q(log)} 2>&1")
    return (f"mkdir -p $(dirname {q(record)}) && rm -f {q(fifo)} && mkfifo {q(fifo)} && "
            f"setsid -f sh -c {q(inner)}; "
            f"for i in $(seq {int(wait) * 2}); do grep -qF {q(PROMPT)} {q(log)} 2>/dev/null && break; sleep 0.5; done; "
            f"p=$(cat {q(record)}.pid 2>/dev/null); "
            f"[ -n \"$p\" ] && [ -r /proc/$p/stat ] && echo \"$p $(awk '{{print $22}}' /proc/$p/stat)\" > {q(record)}; "
            f"rm -f {q(record)}.pid; grep -cF {q(PROMPT)} {q(log)}")


# ---------------------------------------------------------------------------
# grade side
# ---------------------------------------------------------------------------


def _block(key: str, command: str) -> str:
    return f"echo '{BLOCK_MARK}{key}'; {command}"


def _plan(prefix: str, options: str, timeout: int) -> str:
    command = f"tofu plan {_OPTIONS} -lock=false -detailed-exitcode {options}".rstrip()
    return (f"out=$({prefix} timeout {int(timeout)} {command} 2>&1); "
            f"echo \"rc=$?\"; printf '%s\\n' \"$out\" | grep -E {shlex.quote(_PLAN_LINES)} | head -40")


def probe_cmd(directory: str, env: Optional[Dict[str, str]] = None, workspace: Optional[str] = None,
              plans: Optional[Dict[str, Dict[str, str]]] = None, timeout: int = 45) -> str:
    """One command printing what the project of *directory* holds (:func:`parse_probe`).  *env*
    is given to every ``tofu`` command (the input variables a project has no value for),
    *workspace* selects a workspace without changing the one of the student, *plans* asks for
    further plans: ``{key: {variable: value}}``, each with those ``-var`` values.

    Nothing of OpenTofu runs in a directory without a ``.tf`` file, nor for a workspace that does
    not exist (``TF_WORKSPACE`` would not create it, but the commands would all fail): the block
    ``dir`` then says ``empty`` or ``no workspace``."""
    q = shlex.quote
    prefix = _environment(env, workspace)
    blocks = [
        _block("lock", f"cat {LOCK_FILE} 2>/dev/null"),
        _block("modules", "cat .terraform/modules/modules.json 2>/dev/null; echo"),
        _block("workspaces", f"{prefix} timeout 20 tofu workspace list 2>/dev/null"),
        _block("show", f"{prefix} timeout {int(timeout)} tofu show -json 2>/dev/null | jq -c {q(_JQ_RESOURCES)} 2>/dev/null"),
        _block("output", f"{prefix} timeout 20 tofu output -json 2>/dev/null | jq -c 'map_values(.value)' 2>/dev/null"),
        _block("validate", f"{prefix} timeout {int(timeout)} tofu validate -json 2>/dev/null | jq -c {q(_JQ_VALIDATE)} "
                           "2>/dev/null"),
        _block("plan", _plan(prefix, "", timeout)),
    ]
    for key, variables in (plans or {}).items():
        if not re.match(r"^[A-Za-z0-9_-]+$", key):
            raise ValueError(f"not a key of plan: {key!r}")
        options = " ".join(f"-var {q(f'{name}={value}')}" for name, value in variables.items())
        blocks.append(_block(f"plan:{key}", _plan(prefix, options, timeout)))
    state = "present"
    guard = "ls *.tf >/dev/null 2>&1"
    if workspace and workspace != "default":
        if not re.match(r"^[A-Za-z0-9_.-]+$", workspace):
            raise ValueError(f"not a name of workspace: {workspace!r}")
        guard += f" && [ -d {WORKSPACES_DIR}/{workspace} ]"
    mark = f"echo '{BLOCK_MARK}dir'"
    return (f"if ! cd {q(directory)} 2>/dev/null; then {mark}; echo missing; "
            f"elif ! ls *.tf >/dev/null 2>&1; then {mark}; echo empty; "
            f"elif ! {{ {guard}; }}; then {mark}; echo 'no workspace'; "
            f"else {mark}; echo {state}; " + "; ".join(blocks) + "; fi; true")


@dataclass
class Resource:
    """A resource of a state, as ``tofu show -json`` gives it."""
    address: str = ''
    mode: str = ''
    type: str = ''
    name: str = ''
    index: object = None
    values: dict = field(default_factory=dict)
    sensitive: dict = field(default_factory=dict)

    @property
    def module(self) -> str:
        """The address of its module (``module.service["blog"]``), ``''`` in the root module."""
        suffix = f"{'data.' if self.mode == 'data' else ''}{self.type}.{self.name}"
        head = self.address.split(suffix)[0] if suffix in self.address else ''
        return head.rstrip('.')

    def value(self, key: str, default=None):
        value = self.values.get(key)
        return default if value is None else value


@dataclass
class Plan:
    """The result of a ``tofu plan -detailed-exitcode``: 0 nothing to do, 2 changes, 1 an error."""
    rc: Optional[int] = None
    text: str = ''

    @property
    def clean(self) -> bool:
        return self.rc == 0

    @property
    def changes(self) -> bool:
        return self.rc == 2

    @property
    def refused(self) -> bool:
        return self.rc == 1

    def refused_by_validation(self) -> bool:
        return self.rc == 1 and INVALID_VARIABLE in self.text


@dataclass
class Probe:
    #: the directory holds a project (and the workspace asked for exists): the other fields are filled
    present: bool = False
    #: ``present``, ``empty`` (no ``.tf`` file), ``no workspace``, ``missing`` (no directory), ``''`` (no output)
    status: str = ''
    lock: str = ''
    modules: List[dict] = field(default_factory=list)
    workspaces: List[str] = field(default_factory=list)
    current_workspace: str = ''
    resources: List[Resource] = field(default_factory=list)
    outputs: dict = field(default_factory=dict)
    valid: Optional[bool] = None
    errors: List[str] = field(default_factory=list)
    plan: Plan = field(default_factory=Plan)
    plans: Dict[str, Plan] = field(default_factory=dict)

    @property
    def initialised(self) -> bool:
        """``tofu init`` was run with the provider of the lab (it wrote the dependency lock file)."""
        return f'provider "{PROVIDER_ADDRESS}"' in self.lock

    def managed(self, type: Optional[str] = None, module: Optional[str] = None) -> List[Resource]:
        """The managed resources (not the data sources), of one *type* and / or one *module*."""
        return [r for r in self.resources if r.mode == "managed" and (type is None or r.type == type)
                and (module is None or r.module == module)]

    def named(self, type: str, name: str) -> Optional[Resource]:
        """The managed resource of *type* whose attribute ``name`` is *name* (what Docker calls it)."""
        for r in self.managed(type):
            if r.value("name") == name:
                return r
        return None

    def at(self, address: str) -> Optional[Resource]:
        for r in self.resources:
            if r.address == address:
                return r
        return None

    def module_source(self, key: str) -> str:
        """The source of the module call *key* (``./modules/service``), ``''`` when not installed."""
        for m in self.modules:
            if m.get("Key") == key:
                return str(m.get("Source") or '')
        return ''


def _json(text: str, default):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def _parse_plan(text: str) -> Plan:
    lines = (text or '').splitlines()
    rc = None
    if lines and lines[0].startswith("rc="):
        try:
            rc = int(lines[0][3:])
        except ValueError:
            rc = None
        lines = lines[1:]
    return Plan(rc=rc, text="\n".join(lines))


def parse_probe(out: str) -> Probe:
    """The :class:`Probe` of a :func:`probe_cmd` output (an empty one for an output that is none)."""
    blocks = parse_blocks(out or '')
    probe = Probe(present=blocks.get("dir", '').strip() == "present", status=blocks.get("dir", '').strip())
    if not probe.present:
        return probe
    probe.lock = blocks.get("lock", '')
    modules = _json(blocks.get("modules", ''), {})
    if isinstance(modules, dict) and isinstance(modules.get("Modules"), list):
        probe.modules = [m for m in modules["Modules"] if isinstance(m, dict)]
    for line in blocks.get("workspaces", '').splitlines():
        m = _WORKSPACE_RE.match(line)
        if not m:
            if probe.workspaces:
                # the list ends at its first empty line; with TF_WORKSPACE a sentence follows it ("The active
                # workspace is being overridden using the TF_WORKSPACE environment variable."), whose last
                # line is one word
                break
            continue
        probe.workspaces.append(m.group(2))
        if m.group(1):
            probe.current_workspace = m.group(2)
    resources = _json(blocks.get("show", ''), [])
    if isinstance(resources, list):
        for item in resources:
            if isinstance(item, dict):
                probe.resources.append(Resource(
                    address=str(item.get("address") or ''), mode=str(item.get("mode") or ''),
                    type=str(item.get("type") or ''), name=str(item.get("name") or ''), index=item.get("index"),
                    values=item.get("values") if isinstance(item.get("values"), dict) else {},
                    sensitive=item.get("sensitive") if isinstance(item.get("sensitive"), dict) else {}))
    outputs = _json(blocks.get("output", ''), {})
    probe.outputs = outputs if isinstance(outputs, dict) else {}
    validate = _json(blocks.get("validate", ''), {})
    if isinstance(validate, dict) and isinstance(validate.get("valid"), bool):
        probe.valid = validate["valid"]
        probe.errors = [str(e) for e in validate.get("errors") or []]
    probe.plan = _parse_plan(blocks.get("plan", ''))
    for key, text in blocks.items():
        if key.startswith("plan:"):
            probe.plans[key[5:]] = _parse_plan(text)
    return probe


def env_of(resource: Optional[Resource]) -> Dict[str, str]:
    """The ``env`` of a ``docker_container`` resource as a dict."""
    out = {}
    for item in (resource.value("env", []) if resource else []) or []:
        key, _, value = str(item).partition('=')
        out[key] = value
    return out


def sensitive_marks(value) -> bool:
    """Whether a ``sensitive_values`` entry marks anything (``true``, or a list / object holding one)."""
    if value is True:
        return True
    if isinstance(value, list):
        return any(sensitive_marks(v) for v in value)
    if isinstance(value, dict):
        return any(sensitive_marks(v) for v in value.values())
    return False


def raw_state_cmd(directory: str, files: Iterable[str] = (STATE_FILE, BACKUP_FILE)) -> str:
    """What the state files of *directory* are made of, without reading them through OpenTofu:
    per file one JSON line ``{file, keys, providers}`` (the top-level keys, and the key providers
    named in ``meta``), or ``{file, missing}``."""
    q = shlex.quote
    parts = []
    for name in files:
        path = f"{directory.rstrip('/')}/{name}"
        parts.append(f"if [ -f {q(path)} ]; then jq -c --arg f {q(name)} "
                     "'{file: $f, keys: keys, providers: (.meta // {} | keys)}' "
                     f"{q(path)} 2>/dev/null || echo '{{\"file\": \"{name}\", \"unreadable\": true}}'; "
                     f"else echo '{{\"file\": \"{name}\", \"missing\": true}}'; fi")
    return "; ".join(parts) + "; true"


@dataclass
class RawState:
    present: bool = False
    keys: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)

    @property
    def encrypted(self) -> bool:
        return self.present and "encrypted_data" in self.keys and "resources" not in self.keys

    def key_provider(self, kind: str) -> bool:
        """Whether the file was encrypted with a key provider of *kind* (``pbkdf2``, ``openbao``)."""
        return any(p.startswith(f"key_provider.{kind}.") for p in self.providers)


def parse_raw_state(out: str) -> Dict[str, RawState]:
    """``{file name: RawState}`` of a :func:`raw_state_cmd` output."""
    states = {}
    for line in (out or '').splitlines():
        doc = _json(line.strip(), None)
        if not isinstance(doc, dict) or not doc.get("file"):
            continue
        present = not doc.get("missing") and not doc.get("unreadable")
        states[str(doc["file"])] = RawState(present=bool(present), keys=[str(k) for k in doc.get("keys") or []],
                                            providers=[str(p) for p in doc.get("providers") or []])
    return states


def secret_scan_cmd(directory: str, secrets: Dict[str, str]) -> str:
    """Which regular files of *directory* (the ``.terraform`` directory left out) hold each value of
    *secrets* (``{key: value}``) in clear: one line ``<key>\\t<file>`` per file, then ``scan done``
    (``scan missing`` without the directory).  The values travel base64-encoded."""
    q = shlex.quote
    parts = []
    for key, value in secrets.items():
        if not re.match(r"^[A-Za-z0-9_-]+$", key):
            raise ValueError(f"not a key of secret: {key!r}")
        if not str(value):
            raise ValueError(f"the secret {key!r} is empty: every file would hold it")
        encoded = base64.b64encode(str(value).encode()).decode()
        parts.append(f"v=$(printf %s {encoded} | base64 -d); [ -n \"$v\" ] && "
                     f"find . -path ./.terraform -prune -o -type f -print0 | xargs -0 -r grep -lF -- \"$v\" 2>/dev/null "
                     f"| while IFS= read -r f; do printf '%s\\t%s\\n' {key} \"${{f#./}}\"; done")
    return (f"if cd {q(directory)} 2>/dev/null; then " + "; ".join(parts) + "; echo 'scan done'; "
            "else echo 'scan missing'; fi; true")


def parse_secret_scan(out: str) -> Optional[Dict[str, List[str]]]:
    """``{key: [files]}`` of a :func:`secret_scan_cmd` output (only the keys found), None when the
    scan did not run to its end (no directory, a command cut short)."""
    lines = (out or '').splitlines()
    if "scan done" not in [line.strip() for line in lines]:
        return None
    found: Dict[str, List[str]] = {}
    for line in lines:
        key, tab, path = line.partition('\t')
        if tab and path:
            found.setdefault(key, []).append(path)
    return found


def holder_cmd(record: str) -> str:
    """Whether the process recorded by :func:`holder_start_cmd` still runs: ``alive``, ``gone``, or
    ``none`` without a record."""
    q = shlex.quote
    return (f"if [ -r {q(record)} ]; then read p s < {q(record)}; "
            "if [ -r \"/proc/$p/stat\" ] && [ \"$(awk '{print $22}' \"/proc/$p/stat\")\" = \"$s\" ]; "
            "then echo alive; else echo gone; fi; else echo none; fi")


def parse_holder(out: str) -> str:
    words = (out or '').split()
    return words[0] if words and words[0] in ("alive", "gone", "none") else ''


_TFVARS_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(.*)$')
_TFVARS_QUOTED_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*(?:(?:#|//).*)?$')


def tfvars_values(text: str) -> Dict[str, str]:
    """The scalar assignments of a ``terraform.tfvars`` (``name = "text"``, ``name = 8080``,
    ``name = true``): ``{name: value as text}``, quotes removed; comments and anything else skipped."""
    values = {}
    for line in (text or '').splitlines():
        m = _TFVARS_RE.match(line)
        if not m:
            continue
        raw = m.group(2).strip()
        quoted = _TFVARS_QUOTED_RE.match(raw)
        if quoted:
            values[m.group(1)] = quoted.group(1)
            continue
        bare = re.split(r'\s*(?:#|//)', raw, maxsplit=1)[0].strip()
        if re.match(r"^[A-Za-z0-9_.+-]+$", bare):
            values[m.group(1)] = bare
    return values
