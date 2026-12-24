"""OpenBao (the open-source fork of HashiCorp Vault, command ``bao``) in a lab: the files and commands
of the states, the commands the grader runs and their parsers.

Written for ``lab/sre/_DRAFT_misc/openbao.py`` on the image ``devops13`` (OpenBao 2.7 from its Debian
package: the account ``openbao``, ``/etc/openbao/openbao.hcl``, ``/opt/openbao/data`` and
``/opt/openbao/tls``, a unit ``openbao.service`` that is not enabled).

**State side**

- :func:`server_config`: the configuration file of a server (raft storage, a TLS listener, an audit
  device, and for a server that must unseal itself a static seal);
- :data:`OPERATOR_POLICY`: a policy for a student who administers a given server without being able
  to seal it, to read its storage, to make a root token or to change this very policy;
- :func:`trust_ca`: the authority of the lab in the trust store of a machine;
- :func:`probe_source` / :func:`install_probe`: the grader's tool ``lib/bao_probe.py`` copied to the
  machine of the given server.

**Grade side** (every command prints text; every parser accepts any text, also none)

- :func:`probe_cmd` → :func:`parse_probe` → :class:`Facts`: one part asked to the tool;
- :func:`seal_status_cmd` → :func:`parse_seal_status` → :class:`SealStatus`: what a server says of
  itself without a token, over TLS checked against the trust store of the machine that asks;
- :func:`unit_cmd` → :func:`parse_unit` → :class:`Unit`: a systemd unit and the account of its process;
- :func:`audit_probe_cmd` → :func:`parse_audit_probe`: whether a request made now is written in the
  audit file (a request without a valid token is audited too: no token is needed);
- :func:`served_certificate_cmd` → :func:`parse_served_certificate` → :class:`ServedCertificate`:
  the certificate a TLS service presents, checked against the CA a PKI mount publishes;
- :func:`files_holding_cmd` → :func:`parse_files_holding`: the files of some directories that hold
  a secret in clear;
- :func:`file_modes_cmd` → :func:`parse_file_modes`; :func:`seconds`, :func:`networks`,
  :func:`without_default`: small readers of what the API answers.
"""
import base64
import json
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
from typing import Dict, Iterable, List, Optional

API_PORT = 8200
CLUSTER_PORT = 8201
SERVICE = "openbao"
ACCOUNT = "openbao"
CONFIG_FILE = "/etc/openbao/openbao.hcl"
DATA_DIR = "/opt/openbao/data"
TLS_DIR = "/opt/openbao/tls"
AUDIT_DIR = "/var/log/openbao"
AUDIT_FILE = f"{AUDIT_DIR}/audit.log"
#: where the lab keeps what is its own on the machine of the given server (no student terminal there)
LAB_DIR = "/var/lib/sre-lab"
ROOT_TOKEN_FILE = f"{LAB_DIR}/root-token"
PROBE_PATH = "/usr/local/lib/sre/bao_probe.py"
#: the authority of the lab, as update-ca-certificates wants it
CA_FILE = "/usr/local/share/ca-certificates/lab-ca.crt"
#: where the command ``bao`` keeps the token of ``bao login``
TOKEN_HELPER_FILE = "/root/.vault-token"
PROBE_PARTS = ("kv", "policies", "database", "approle", "transit", "pki")

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_MARK = "=== bao "


def address(host: str, port: int = API_PORT) -> str:
    """``https://host:8200``."""
    return f"https://{host}:{port}"


# ---------------------------------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------------------------------


def server_config(name: str, cert_file: str, key_file: str, audit_file: Optional[str] = AUDIT_FILE,
                  static_seal_key_file: Optional[str] = None, data_dir: str = DATA_DIR) -> str:
    """The configuration file of the server of the machine *name*: integrated (raft) storage in
    *data_dir*, the API over TLS on every address, an audit device that writes *audit_file* (None:
    no device), and with *static_seal_key_file* (32 random bytes) a seal that opens by itself at
    each start instead of the unseal keys."""
    text = f'''ui = false

api_addr     = "{address(name)}"
cluster_addr = "{address(name, CLUSTER_PORT)}"

storage "raft" {{
  path    = "{data_dir}"
  node_id = "{name}"
}}

listener "tcp" {{
  address       = "0.0.0.0:{API_PORT}"
  tls_cert_file = "{cert_file}"
  tls_key_file  = "{key_file}"
}}
'''
    if audit_file:
        text += f'''
audit "file" "main" {{
  description = "every request and every answer"
  options {{
    file_path = "{audit_file}"
  }}
}}
'''
    if static_seal_key_file:
        text += f'''
seal "static" {{
  current_key_id = "lab-1"
  current_key    = "file://{static_seal_key_file}"
}}
'''
    return text


#: A policy for the student who administers a given server.  Everything, but: sealing the server or
#: making it step down, its raw storage, the rotation and the re-keying of its keys, a new root
#: token, the list of the token accessors (the grader's token is one of them), and this policy itself
#: (read only), whatever its name: give it with ``operator_policy(name)``.
_OPERATOR_POLICY = '''path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo", "patch"]
}

path "sys/seal" {
  capabilities = ["deny"]
}
path "sys/step-down" {
  capabilities = ["deny"]
}
path "sys/raw*" {
  capabilities = ["deny"]
}
path "sys/rotate*" {
  capabilities = ["deny"]
}
path "sys/rekey*" {
  capabilities = ["deny"]
}
path "sys/generate-root*" {
  capabilities = ["deny"]
}
path "sys/audit*" {
  capabilities = ["read", "list", "sudo"]
}
path "auth/token/accessors*" {
  capabilities = ["deny"]
}
path "sys/policies/acl/@name@" {
  capabilities = ["read"]
}
path "sys/policy/@name@" {
  capabilities = ["read"]
}
'''


def operator_policy(name: str = "operator") -> str:
    """The text of the policy of the student's token on a given server, for a policy called *name*."""
    if not _NAME_RE.match(name):
        raise ValueError(f"not a policy name: {name!r}")
    return _OPERATOR_POLICY.replace("@name@", name)


def trust_ca(net_scheme, machine: str, ca_pem: str, step: int = 1):
    """Put the authority *ca_pem* in the trust store of *machine*: ``bao``, ``curl``, ``tofu`` and
    Python then accept the certificates it signed without any option."""
    net_scheme.file(machine, CA_FILE, ca_pem, step=step)
    net_scheme.cmd(machine, "update-ca-certificates >/dev/null 2>&1", step=step, timeout=60)


def probe_source() -> str:
    """The source of ``lib/bao_probe.py``."""
    return (Path(__file__).resolve().parent / "bao_probe.py").read_text()


def app_source() -> str:
    """The source of ``lib/bao_app.py``, the demo application."""
    return (Path(__file__).resolve().parent / "bao_app.py").read_text()


def install_probe(net_scheme, machine: str, step: int = 1):
    """Copy the grader's tool to *machine* and make the private directory of the lab there."""
    net_scheme.file(machine, PROBE_PATH, probe_source(), permissions=0o700, step=step)
    net_scheme.cmd(machine, f"mkdir -p {LAB_DIR} && chmod 700 {LAB_DIR}", step=step)


# ---------------------------------------------------------------------------------------------------
# grade side
# ---------------------------------------------------------------------------------------------------


def probe_cmd(part: str, spec: dict) -> str:
    """The command that asks the tool for *part* (run on the machine of :func:`install_probe`)."""
    if part not in PROBE_PARTS:
        raise ValueError(f"not a part of the tool: {part!r}")
    encoded = base64.b64encode(json.dumps(spec, sort_keys=True).encode()).decode()
    return f"python3 {PROBE_PATH} {part} {encoded}"


class Facts:
    """The document one part of the tool printed.  :meth:`at` walks it without ever raising."""

    def __init__(self, document=None):
        self.document = document if isinstance(document, dict) else {}

    @property
    def ok(self) -> bool:
        return self.document.get("ok") is True

    @property
    def error(self) -> str:
        return str(self.document.get("error") or "")

    def at(self, *keys, default=None):
        value = self.document
        for key in keys:
            if not isinstance(value, dict) or key not in value:
                return default
            value = value[key]
        return default if value is None else value

    def status(self, *keys) -> int:
        """The HTTP status stored at *keys* (0 without)."""
        value = self.at(*keys, default=0)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    def __repr__(self):
        return f"Facts({self.document!r})"


def parse_probe(out: str) -> Facts:
    """The :class:`Facts` of a :func:`probe_cmd` output (empty facts for anything else)."""
    for line in reversed((out or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return Facts(json.loads(line))
            except ValueError:
                break
    return Facts()


def seal_status_cmd(host: str, max_time: int = 5) -> str:
    """Ask the server of *host* its seal status, without a token, the certificate checked against
    the trust store of the machine: a line ``rc=N`` (the exit status of curl) then the answer."""
    url = f"{address(host)}/v1/sys/seal-status"
    return f"out=$(curl -sS --max-time {int(max_time)} {shlex.quote(url)} 2>&1); echo \"rc=$?\"; printf '%s\\n' \"$out\""


@dataclass
class SealStatus:
    rc: Optional[int] = None          # of curl: 0 answered over verified TLS, 60 a certificate not trusted
    initialized: bool = False
    sealed: bool = True
    shares: int = 0                   # n
    threshold: int = 0                # t
    type: str = ""
    storage_type: str = ""
    version: str = ""

    @property
    def answered(self) -> bool:
        """The server answered over TLS and its certificate was accepted."""
        return self.rc == 0 and bool(self.type)

    @property
    def unsealed(self) -> bool:
        return self.answered and self.initialized and not self.sealed


def parse_seal_status(out: str) -> SealStatus:
    lines = (out or "").strip().splitlines()
    status = SealStatus()
    found = re.match(r"^rc=(-?\d+)$", lines[0].strip()) if lines else None
    if not found:
        return status
    status.rc = int(found.group(1))
    try:
        document = json.loads("\n".join(lines[1:]))
    except ValueError:
        return status
    if not isinstance(document, dict) or status.rc != 0:
        return status
    status.initialized = document.get("initialized") is True
    status.sealed = document.get("sealed") is not False
    status.shares = document.get("n") if isinstance(document.get("n"), int) else 0
    status.threshold = document.get("t") if isinstance(document.get("t"), int) else 0
    status.type = str(document.get("type") or "")
    status.storage_type = str(document.get("storage_type") or "")
    status.version = str(document.get("version") or "")
    return status


def unit_cmd(unit: str) -> str:
    """The state of a systemd unit and the account its main process runs as."""
    if not _NAME_RE.match(unit):
        raise ValueError(f"not a unit name: {unit!r}")
    return (f"systemctl show {unit} -p LoadState -p ActiveState -p SubState -p UnitFileState -p MainPID 2>/dev/null; "
            f"pid=$(systemctl show {unit} -p MainPID --value 2>/dev/null); "
            "[ -n \"$pid\" ] && [ \"$pid\" != 0 ] && echo \"ProcessUser=$(ps -o user= -p \"$pid\" 2>/dev/null | "
            "tr -d ' ')\"; true")


@dataclass
class Unit:
    load: str = ""
    active_state: str = ""
    sub_state: str = ""
    file_state: str = ""
    pid: int = 0
    user: str = ""

    @property
    def active(self) -> bool:
        return self.active_state == "active" and self.sub_state == "running" and self.pid > 0

    @property
    def enabled(self) -> bool:
        return self.file_state == "enabled"


def parse_unit(out: str) -> Unit:
    values = {}
    for line in (out or "").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep:
            values[key] = value.strip()
    pid = values.get("MainPID", "")
    return Unit(load=values.get("LoadState", ""), active_state=values.get("ActiveState", ""),
                sub_state=values.get("SubState", ""), file_state=values.get("UnitFileState", ""),
                pid=int(pid) if pid.isdigit() else 0, user=values.get("ProcessUser", ""))


def audit_probe_cmd(host: str, nonce: str, audit_file: str = AUDIT_FILE, requests: int = 2) -> str:
    """Whether the server of *host* audits: the lines of *audit_file* that name a path made of
    *nonce*, counted before and after *requests* requests to that path with a token that does not
    exist (they are refused, and audited all the same).  Prints ``before=N after=M``."""
    if not re.match(r"^[A-Za-z0-9-]+$", nonce):
        raise ValueError(f"not a nonce: {nonce!r}")
    path = f"sys/policies/acl/sre-audit-probe-{nonce}"
    count = f"grep -c -F {shlex.quote(path)} {shlex.quote(audit_file)} 2>/dev/null"
    curl = (f"curl -sk -o /dev/null --max-time 4 -H 'X-Vault-Token: not-a-token' "
            f"{shlex.quote(address(host) + '/v1/' + path)}")
    return (f"before=$({count}); " + "; ".join([curl] * int(requests)) + "; sleep 1; "
            f"after=$({count}); echo \"before=${{before:-0}} after=${{after:-0}}\"")


def parse_audit_probe(out: str) -> Optional[int]:
    """How many lines the requests of :func:`audit_probe_cmd` added (None when it did not run)."""
    found = re.search(r"^before=(\d+) after=(\d+)$", out or "", re.M)
    return int(found.group(2)) - int(found.group(1)) if found else None


def served_certificate_cmd(host: str, port: int, name: str, ca_url: str, max_time: int = 5) -> str:
    """The certificate the TLS service ``host:port`` presents for *name*, checked against the
    authority published at *ca_url* (the ``ca/pem`` of a PKI mount, read without a token).  Prints
    the blocks ``ca`` (``ok`` when a certificate was fetched), ``verify`` (the verify line of
    openssl) and ``certificate`` (subject, alternative names, dates in ISO 8601)."""
    q = shlex.quote
    target = q(f"{host}:{int(port)}")
    return (
        "ca=$(mktemp); cert=$(mktemp); "
        f"curl -s --max-time {int(max_time)} -o \"$ca\" {q(ca_url)}; "
        f"echo '{_MARK}ca'; grep -q 'BEGIN CERTIFICATE' \"$ca\" && echo ok; "
        f"echo '{_MARK}verify'; "
        f"timeout {int(max_time) + 3} openssl s_client -connect {target} -servername {q(name)} -CAfile \"$ca\" "
        f"-verify_hostname {q(name)} </dev/null 2>/dev/null > \"$cert\"; "
        "grep -E '^ *Verify return code:|^Verification' \"$cert\"; "
        f"echo '{_MARK}certificate'; "
        "openssl x509 -in \"$cert\" -noout -subject -nameopt RFC2253 -ext subjectAltName -dates -dateopt iso_8601 "
        "2>/dev/null; rm -f \"$ca\" \"$cert\"; true")


@dataclass
class ServedCertificate:
    ca_fetched: bool = False
    verified: bool = False            # the chain up to the authority AND the name
    subject: str = ""
    names: List[str] = field(default_factory=list)
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None

    @property
    def common_name(self) -> str:
        found = re.search(r"(?:^|,)CN=([^,]+)", self.subject)
        return found.group(1).strip() if found else ""

    @property
    def lifetime_hours(self) -> Optional[float]:
        if self.not_before is None or self.not_after is None:
            return None
        return (self.not_after - self.not_before).total_seconds() / 3600


def _iso_date(text: str) -> Optional[datetime]:
    found = re.match(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})Z$", text.strip())
    if not found:
        return None
    try:
        return datetime(*(int(g) for g in found.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None


def _sections(out: str) -> Dict[str, str]:
    sections, key = {}, None
    for line in (out or "").splitlines():
        if line.startswith(_MARK):
            key = line[len(_MARK):].strip()
            sections[key] = []
        elif key is not None:
            sections[key].append(line)
    return {key: "\n".join(lines) for key, lines in sections.items()}


def parse_served_certificate(out: str) -> ServedCertificate:
    sections = _sections(out)
    served = ServedCertificate(ca_fetched=sections.get("ca", "").strip() == "ok")
    verify = sections.get("verify", "")
    served.verified = served.ca_fetched and bool(re.search(r"Verify return code: 0 \(ok\)", verify))
    text = sections.get("certificate", "")
    subject = re.search(r"^subject=(.*)$", text, re.M)
    served.subject = subject.group(1).strip() if subject else ""
    served.names = re.findall(r"DNS:([^,\s]+)", text)
    before, after = re.search(r"^notBefore=(.*)$", text, re.M), re.search(r"^notAfter=(.*)$", text, re.M)
    served.not_before = _iso_date(before.group(1)) if before else None
    served.not_after = _iso_date(after.group(1)) if after else None
    return served


def file_modes_cmd(paths: Iterable[str]) -> str:
    """One line ``<mode> <owner> <path>`` per existing file of *paths* (octal mode)."""
    return "; ".join(f"stat -c '%a %U %n' {shlex.quote(p)} 2>/dev/null" for p in paths) + "; true"


def parse_file_modes(out: str) -> Dict[str, tuple]:
    """``{path: (mode, owner)}``, the mode as an int read in octal."""
    modes = {}
    for line in (out or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and re.match(r"^[0-7]{3,4}$", parts[0]):
            modes[parts[2]] = (int(parts[0], 8), parts[1])
    return modes


def files_holding_cmd(directories: Iterable[str], secrets: Dict[str, str]) -> str:
    """Which regular files under *directories* (files up to 1 MiB, each directory on its own file
    system) hold each value of *secrets* (``{key: value}``) in clear: one line ``<key>\\t<path>`` per
    file, then ``scan done``.  The values travel base64-encoded."""
    q = shlex.quote
    where = " ".join(q(str(p)) for p in directories)
    if not where:
        raise ValueError("no directory to search")
    parts = []
    for key, value in secrets.items():
        if not re.match(r"^[A-Za-z0-9_-]+$", key):
            raise ValueError(f"not a key of secret: {key!r}")
        if not str(value):
            raise ValueError(f"the secret {key!r} is empty: every file would hold it")
        encoded = base64.b64encode(str(value).encode()).decode()
        parts.append(f"v=$(printf %s {encoded} | base64 -d); [ -n \"$v\" ] && "
                     f"find {where} -xdev -type f -size -1024k -print0 2>/dev/null "
                     "| xargs -0 -r grep -lF -- \"$v\" 2>/dev/null "
                     f"| while IFS= read -r f; do printf '%s\\t%s\\n' {key} \"$f\"; done")
    return "; ".join(parts) + "; echo 'scan done'; true"


def parse_files_holding(out: str) -> Optional[Dict[str, List[str]]]:
    """``{key: [paths]}`` of a :func:`files_holding_cmd` output (only the keys found), None when the
    search did not run to its end."""
    lines = (out or "").splitlines()
    if "scan done" not in [line.strip() for line in lines]:
        return None
    found: Dict[str, List[str]] = {}
    for line in lines:
        key, tab, path = line.partition("\t")
        if tab and path:
            found.setdefault(key, []).append(path)
    return found


_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def seconds(value) -> Optional[int]:
    """A duration the API answers (a number of seconds, or a text such as ``20m`` or ``1h30m``) in
    seconds; None for anything else."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value or "").strip()
    if re.match(r"^\d+$", text):
        return int(text)
    parts = re.findall(r"(\d+)([smhd])", text)
    if not parts or "".join(n + u for n, u in parts) != text:
        return None
    return sum(int(n) * _UNITS[u] for n, u in parts)


def networks(values) -> List[str]:
    """The networks of a ``*_bound_cidrs`` answer, normalised and sorted (an address alone is a /32)."""
    found = []
    for value in values if isinstance(values, (list, tuple)) else []:
        try:
            found.append(str(ip_network(str(value).strip(), strict=False)))
        except ValueError:
            found.append(str(value))
    return sorted(found)


def without_default(policies) -> List[str]:
    """The policies of a token, ``default`` left out, sorted."""
    return sorted(str(p) for p in (policies if isinstance(policies, (list, tuple)) else []) if p != "default")
