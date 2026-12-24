#!/usr/bin/env python3
"""The grader's tool of the OpenBao lab (``lab/sre/_DRAFT_misc/openbao.py``), copied to the machine
of the given OpenBao server, where the students have no terminal.  It reads the root token of that
server from a file only root reads, asks the server what a part of the lab needs, and prints **one
JSON document**: facts, never a verdict (the lab decides the points).  It uses the standard library
alone, plus the ``mariadb`` client for the database part.

    bao_probe.py <part> <base64 of a JSON spec>

*part* is one of ``kv``, ``policies``, ``database``, ``approle``, ``transit``, ``pki``; the spec
names the mounts, paths, users and roles of the instance (``bao_helpers.probe_cmd`` builds the
command, ``bao_helpers.parse_probe`` reads the document).  The document always has ``"part"`` and
``"ok": true``; a tool that could not work (no token file, a server that does not answer) prints
``{"part": ..., "ok": false, "error": ...}``.

What it leaves behind: nothing.  The tokens it gets by logging in are revoked, the database
credentials it asks for are revoked in the same run (the account is dropped by the server), the
secret it writes to test a write is deleted with its metadata, the secret-id it generates is
destroyed.
"""
import base64
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

ADDRESS = "https://127.0.0.1:8200"
TOKEN_FILE = "/var/lib/sre-lab/root-token"
AUDIT_FILE = "/var/log/openbao/audit.log"
TIMEOUT = 8
#: what the probe tokens the tool creates live at most, should a run die before it revokes them
PROBE_TTL = "120s"
_ERRNO_RE = re.compile(r"ERROR (\d+)")


class Server:
    """The API of one server, with the token of the tool."""

    def __init__(self, address: str = "", token: str = "", cafile: str = ""):
        self.address = (address or ADDRESS).rstrip("/")
        self.token = token
        # the tool talks to the server of its own machine: the name in the certificate is not checked,
        # the authority is (the lab's, in the trust store of the machine)
        self.context = ssl.create_default_context(cafile=cafile or None)
        self.context.check_hostname = False

    def call(self, method: str, path: str, body=None, token=None, raw: bool = False):
        """``(status, document)`` of one call; status 0 and ``{"error": ...}`` when no answer came.
        *token* replaces the tool's own (``''``: no token at all)."""
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"{self.address}/v1/{path.lstrip('/')}", data=data, method=method)
        used = self.token if token is None else token
        if used:
            request.add_header("X-Vault-Token", used)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT, context=self.context) as answer:
                status, text = answer.status, answer.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read().decode(errors="replace")
        except (OSError, ssl.SSLError, ValueError) as error:
            return 0, {"error": str(error)}
        if raw:
            return status, text
        try:
            document = json.loads(text) if text.strip() else {}
        except ValueError:
            document = {"error": "an answer that is no JSON"}
        return status, document if isinstance(document, dict) else {"value": document}

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body={} if body is None else body, **kw)

    def list(self, path, **kw):
        return self.call("LIST", path, **kw)

    def delete(self, path, **kw):
        return self.call("DELETE", path, **kw)


def _data(document) -> dict:
    data = document.get("data") if isinstance(document, dict) else None
    return data if isinstance(data, dict) else {}


def _errors(document) -> str:
    errors = document.get("errors") if isinstance(document, dict) else None
    if isinstance(errors, list):
        return "; ".join(str(e) for e in errors)
    return str(document.get("error") or "") if isinstance(document, dict) else ""


def mount_of(server: Server, path: str, auth: bool = False) -> dict:
    """``{type, version}`` of the secrets engine (or auth method) mounted at *path*, ``{}`` without."""
    status, document = server.get("sys/auth" if auth else "sys/mounts")
    mounts = _data(document) or document
    mount = mounts.get(path.strip("/") + "/") if status == 200 else None
    if not isinstance(mount, dict):
        return {}
    options = mount.get("options") if isinstance(mount.get("options"), dict) else {}
    return {"type": str(mount.get("type") or ""), "version": str(options.get("version") or "")}


def probe_token(server: Server, policy: str):
    """A short-lived token that holds *policy* alone ('' when the server refuses)."""
    status, document = server.post("auth/token/create-orphan", {
        "policies": [policy], "no_default_policy": True, "ttl": PROBE_TTL, "renewable": False})
    auth = document.get("auth") if isinstance(document.get("auth"), dict) else {}
    return str(auth.get("client_token") or "") if status == 200 else ""


def capabilities(server: Server, token: str, paths) -> dict:
    """``{path: [capabilities]}`` of *token*."""
    status, document = server.post("sys/capabilities", {"token": token, "paths": list(paths)})
    data = _data(document)
    return {path: sorted(data.get(path) or []) for path in paths} if status == 200 else {}


def revoke(server: Server, token: str):
    if token:
        server.post("auth/token/revoke", {"token": token})


# ---------------------------------------------------------------------------------------------------
# the parts
# ---------------------------------------------------------------------------------------------------


def part_kv(server: Server, spec: dict) -> dict:
    """*spec*: ``mount``, ``path``."""
    mount, path = spec["mount"], spec["path"]
    out = {"mount": mount_of(server, mount)}
    status, document = server.get(f"{mount}/metadata/{path}")
    meta = _data(document)
    versions = meta.get("versions") if isinstance(meta.get("versions"), dict) else {}
    out["metadata"] = {
        "status": status,
        "current_version": meta.get("current_version"),
        "max_versions": meta.get("max_versions"),
        "custom_metadata": meta.get("custom_metadata") or {},
        "versions": {str(n): {"deleted": bool(v.get("deletion_time")), "destroyed": bool(v.get("destroyed"))}
                     for n, v in versions.items() if isinstance(v, dict)},
    }
    status, document = server.get(f"{mount}/data/{path}")
    out["current"] = {"status": status, "data": _data(document).get("data") or {}}
    status, document = server.get(f"{mount}/data/{path}?version=1")
    out["first"] = {"status": status, "data": _data(document).get("data") or {}}
    return out


def _as_user(server: Server, auth_path: str, user: dict, spec: dict) -> dict:
    status, document = server.post(f"auth/{auth_path}/login/{user['name']}", {"password": user["password"]},
                                   token="")
    auth = document.get("auth") if isinstance(document.get("auth"), dict) else {}
    token = str(auth.get("client_token") or "")
    out = {"login": status, "policies": sorted(auth.get("token_policies") or auth.get("policies") or []),
           "ttl": auth.get("lease_duration")}
    if not token:
        out["error"] = _errors(document)
        return out
    mount = spec["mount"]
    out["read"] = server.get(f"{mount}/data/{spec['allowed']}", token=token)[0]
    out["list"] = server.list(f"{mount}/metadata/{spec['list']}", token=token)[0]
    out["restricted"] = server.get(f"{mount}/data/{spec['restricted']}", token=token)[0]
    out["other"] = server.get(f"{mount}/data/{spec['other']}", token=token)[0]
    out["write"] = server.post(f"{mount}/data/{spec['probe']}", {"data": {"written_by": "the evaluation"}},
                               token=token)[0]
    out["write_other"] = server.post(f"{mount}/data/{spec['probe_other']}",
                                     {"data": {"written_by": "the evaluation"}}, token=token)[0]
    out["mounts"] = server.get("sys/mounts", token=token)[0]
    out["policy_write"] = server.post(f"sys/policies/acl/{spec['probe_policy']}",
                                      {"policy": 'path "sys/health" { capabilities = ["read"] }'}, token=token)[0]
    server.post("auth/token/revoke-self", token=token)
    return out


def part_policies(server: Server, spec: dict) -> dict:
    """*spec*: ``auth`` (the path of the userpass method), ``mount``, ``users`` (``{role: {name,
    password}}``), the paths ``allowed``, ``list``, ``restricted``, ``other``, ``probe``,
    ``probe_other`` (inside the mount) and the policy name ``probe_policy``."""
    out = {"auth": mount_of(server, spec["auth"], auth=True), "users": {}}
    for role, user in spec["users"].items():
        out["users"][role] = _as_user(server, spec["auth"], user, spec)
    # what a successful write test left
    for path in (spec["probe"], spec["probe_other"]):
        server.delete(f"{spec['mount']}/metadata/{path}")
    server.delete(f"sys/policies/acl/{spec['probe_policy']}")
    return out


def sql(host: str, user: str, password: str, statement: str, timeout: int = 5) -> dict:
    """One statement as *user*: ``{rc, errno, out}`` (errno of the server's error, 0 without)."""
    env = dict(os.environ, MYSQL_PWD=password)
    command = ["mariadb", "-N", "-B", "--skip-ssl", f"--connect-timeout={timeout}", "-h", host, "-u", user,
               "-e", statement]
    try:
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout + 10)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"rc": -1, "errno": 0, "out": "", "error": str(error)}
    found = _ERRNO_RE.search(done.stderr or "")
    return {"rc": done.returncode, "errno": int(found.group(1)) if found else 0, "out": (done.stdout or "").strip()}


def part_database(server: Server, spec: dict) -> dict:
    """*spec*: ``mount``, ``connection``, ``role``, ``host``, ``database``, ``table``, ``admin``,
    ``admin_password`` (the one of the sheet)."""
    mount, role = spec["mount"], spec["role"]
    out = {"mount": mount_of(server, mount)}
    status, document = server.get(f"{mount}/config/{spec['connection']}")
    config = _data(document)
    details = config.get("connection_details") if isinstance(config.get("connection_details"), dict) else {}
    out["config"] = {"status": status, "plugin": config.get("plugin_name"),
                     "allowed_roles": config.get("allowed_roles") or [],
                     "url": details.get("connection_url"), "username": details.get("username")}
    status, document = server.get(f"{mount}/roles/{role}")
    data = _data(document)
    out["role"] = {"status": status, "db_name": data.get("db_name"), "default_ttl": data.get("default_ttl"),
                   "max_ttl": data.get("max_ttl"), "creation_statements": data.get("creation_statements") or []}
    status, document = server.get(f"{mount}/creds/{role}")
    creds = _data(document)
    user, password = str(creds.get("username") or ""), str(creds.get("password") or "")
    out["creds"] = {"status": status, "ttl": document.get("lease_duration"), "username": user,
                    "error": _errors(document)}
    if status == 200 and user:
        table = f"`{spec['database']}`.`{spec['table']}`"
        out["select"] = sql(spec["host"], user, password, f"SELECT COUNT(*) FROM {table}")
        # refused without the privilege; rolled back with it
        out["insert"] = sql(spec["host"], user, password,
                            f"START TRANSACTION; INSERT INTO {table} () VALUES (); ROLLBACK")
        out["grants"] = sql(spec["host"], user, password, "SHOW GRANTS")
        out["revoke"] = server.post("sys/leases/revoke", {"lease_id": document.get("lease_id")})[0]
        out["after_revoke"] = sql(spec["host"], user, password, "SELECT 1")
    out["sheet_password"] = sql(spec["host"], spec["admin"], spec["admin_password"], "SELECT 1")
    return out


def part_approle(server: Server, spec: dict) -> dict:
    """*spec*: ``auth`` (the path of the approle method), ``role``, ``policy``, ``mount``, ``path``
    (the secret of the application), ``other`` (another path of the mount), and ``login_address``
    (optional: the address of the server on the network, so that the login the tool tries comes
    from the address of this machine there and not from 127.0.0.1)."""
    auth, role, mount = spec["auth"], spec["role"], spec["mount"]
    out = {"auth": mount_of(server, auth, auth=True)}
    status, document = server.get(f"auth/{auth}/role/{role}")
    data = _data(document)
    out["role"] = {"status": status,
                   **{key: data.get(key) for key in ("token_policies", "token_ttl", "token_max_ttl",
                                                     "token_bound_cidrs", "secret_id_bound_cidrs",
                                                     "bind_secret_id", "token_no_default_policy")}}
    status, document = server.get(f"{mount}/data/{spec['path']}")
    out["secret"] = {"status": status, "data": _data(document).get("data") or {}}
    out["policy"] = {"status": server.get(f"sys/policies/acl/{spec['policy']}")[0]}
    token = probe_token(server, spec["policy"])
    out["policy"]["token"] = bool(token)
    if token:
        out["policy"]["read"] = server.get(f"{mount}/data/{spec['path']}", token=token)[0]
        out["policy"]["other"] = server.get(f"{mount}/data/{spec['other']}", token=token)[0]
        out["policy"]["mounts"] = server.get("sys/mounts", token=token)[0]
        # what it may do on its own secret, asked and not tried: a write would change the secret
        own = f"{mount}/data/{spec['path']}"
        out["policy"]["capabilities"] = capabilities(server, token, [own]).get(own, [])
        revoke(server, token)
    # a login from this machine, which is not the application's
    outside = Server(address=spec.get("login_address") or server.address)
    role_id = str(_data(server.get(f"auth/{auth}/role/{role}/role-id")[1]).get("role_id") or "")
    status, document = server.post(f"auth/{auth}/role/{role}/secret-id")
    secret = _data(document)
    foreign = {"role_id": bool(role_id), "secret_id": status}
    if role_id and secret.get("secret_id"):
        status, document = outside.post(f"auth/{auth}/login", {"role_id": role_id, "secret_id": secret["secret_id"]})
        foreign.update(login=status, error=_errors(document))
        auth_block = document.get("auth") if isinstance(document.get("auth"), dict) else {}
        revoke(server, str(auth_block.get("client_token") or ""))
        server.post(f"auth/{auth}/role/{role}/secret-id-accessor/destroy",
                    {"secret_id_accessor": secret.get("secret_id_accessor")})
    else:
        foreign["error"] = _errors(document)
    out["foreign_login"] = foreign
    return out


def audit_requests(path: str, audit_file: str = "", answered: str = "ciphertext") -> list:
    """The policies of the tokens that were answered on *path*, one list per answer: the entries
    ``response`` of the audit file of the server without an error, whose data hold the key
    *answered* (a refused request and a request the engine rejects are audited too, with an
    ``error``).  A file that cannot be read gives none."""
    found = []
    try:
        with open(audit_file or AUDIT_FILE, encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if path not in line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
                response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
                data = response.get("data") if isinstance(response.get("data"), dict) else {}
                if (entry.get("type") != "response" or request.get("path") != path or entry.get("error")
                        or answered not in data):
                    continue
                auth = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
                found.append(sorted(auth.get("policies") or []))
    except OSError:
        return []
    return found


def _key(server: Server, mount: str, name: str) -> dict:
    status, document = server.get(f"{mount}/keys/{name}")
    data = _data(document)
    return {"status": status, "type": data.get("type"), "latest_version": data.get("latest_version"),
            "min_decryption_version": data.get("min_decryption_version"),
            "min_encryption_version": data.get("min_encryption_version"),
            "auto_rotate_period": data.get("auto_rotate_period"),
            "deletion_allowed": data.get("deletion_allowed"), "exportable": data.get("exportable")}


def part_transit(server: Server, spec: dict) -> dict:
    """*spec*: ``mount``, ``key``, ``state_key``, ``policy``, ``notes_mount`` and ``outbox`` (the
    KV secret that holds the student's ciphertext, field ``ciphertext``)."""
    mount, key, state_key = spec["mount"], spec["key"], spec["state_key"]
    out = {"mount": mount_of(server, mount), "key": _key(server, mount, key),
           "state_key": _key(server, mount, state_key)}
    status, document = server.get(f"{spec['notes_mount']}/data/{spec['outbox']}")
    ciphertext = str((_data(document).get("data") or {}).get("ciphertext") or "").strip()
    outbox = {"status": status, "ciphertext": bool(ciphertext), "version": 0, "plaintext": None}
    found = re.match(r"^vault:v(\d+):", ciphertext)
    if found:
        outbox["version"] = int(found.group(1))
        status, document = server.post(f"{mount}/decrypt/{key}", {"ciphertext": ciphertext})
        outbox["decrypt"] = status
        try:
            outbox["plaintext"] = base64.b64decode(_data(document).get("plaintext") or "").decode(errors="replace")
        except ValueError:
            outbox["plaintext"] = None
    out["outbox"] = outbox
    paths = {"datakey": f"{mount}/datakey/plaintext/{state_key}", "decrypt": f"{mount}/decrypt/{state_key}",
             "other_key": f"{mount}/decrypt/{key}", "manage": f"{mount}/keys/{state_key}",
             "rotate": f"{mount}/keys/{state_key}/rotate", "mounts": "sys/mounts", "policies": "sys/policies/acl"}
    out["policy"] = {"status": server.get(f"sys/policies/acl/{spec['policy']}")[0]}
    token = probe_token(server, spec["policy"])
    out["policy"]["token"] = bool(token)
    if token:
        caps = capabilities(server, token, paths.values())
        out["policy"]["capabilities"] = {name: caps.get(path, []) for name, path in paths.items()}
        revoke(server, token)
    out["audit"] = audit_requests(paths["datakey"])
    return out


def _certificate_text(pem: str) -> dict:
    """The subject, the CA flag and the end of a certificate, read with openssl."""
    try:
        done = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-ext",
                               "basicConstraints", "-enddate", "-dateopt", "iso_8601"],
                              input=pem, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    text = done.stdout or ""
    subject = re.search(r"^subject=(.*)$", text, re.M)
    end = re.search(r"^notAfter=(.*)$", text, re.M)
    return {"subject": subject.group(1).strip() if subject else "", "ca": "CA:TRUE" in text,
            "not_after": end.group(1).strip() if end else ""}


def part_pki(server: Server, spec: dict) -> dict:
    """*spec*: ``mount``, ``role``."""
    mount = spec["mount"]
    out = {"mount": mount_of(server, mount)}
    status, pem = server.get(f"{mount}/ca/pem", token="", raw=True)
    out["ca"] = {"status": status, **(_certificate_text(pem) if status == 200 and "BEGIN CERTIFICATE" in pem else {})}
    status, document = server.get(f"{mount}/roles/{spec['role']}")
    data = _data(document)
    out["role"] = {"status": status,
                   **{key: data.get(key) for key in ("allowed_domains", "allow_subdomains", "allow_bare_domains",
                                                     "allow_any_name", "allow_glob_domains", "max_ttl", "ttl",
                                                     "key_type")}}
    return out


PARTS = {"kv": part_kv, "policies": part_policies, "database": part_database, "approle": part_approle,
         "transit": part_transit, "pki": part_pki}


def run(part: str, spec: dict, server: Server) -> dict:
    status, document = server.get("sys/seal-status", token="")
    if status != 200:
        return {"part": part, "ok": False, "error": f"the server does not answer: {_errors(document) or status}"}
    if document.get("sealed"):
        return {"part": part, "ok": False, "error": "the server is sealed"}
    try:
        return {"part": part, "ok": True, **PARTS[part](server, spec)}
    except KeyError as error:
        return {"part": part, "ok": False, "error": f"the spec lacks {error}"}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] not in PARTS:
        print(f"usage: bao_probe.py <{'|'.join(PARTS)}> <base64 JSON spec>", file=sys.stderr)
        return 2
    part = argv[0]
    try:
        spec = json.loads(base64.b64decode(argv[1]))
        with open(TOKEN_FILE, encoding="utf-8") as stream:
            token = stream.read().strip()
    except (OSError, ValueError) as error:
        print(json.dumps({"part": part, "ok": False, "error": str(error)}))
        return 0
    print(json.dumps(run(part, spec, Server(token=token)), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
