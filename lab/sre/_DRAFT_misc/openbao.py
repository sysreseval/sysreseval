"""OpenBao: a secrets manager.

What it teaches: keeping secrets out of files and handing them out under control with OpenBao (the
open-source fork of HashiCorp Vault, command ``bao``): bringing a server up (configuration, TLS, ``operator
init``, unseal keys, an audit device); the KV version 2 engine (versions, metadata, delete / undelete /
destroy); policies and the tokens of an authentication method; dynamic database accounts with leases;
AppRole, the identity of a machine, for an application that reads its secret at start; the transit engine
(encryption as a service, key rotation) and the state of an OpenTofu project encrypted with one of its keys;
bonus, the PKI engine.

Machines, one network ``lan`` (a switch, a /24 drawn in 172.16.0.0/12):

- ``ops``: the student's workstation (``sysreseval/devops13`` 1.45: ``bao``, ``tofu``, ``jq``, the ``mariadb``
  client), with a token of operator on ``bao2`` and an SSH key accepted by ``app``;
- ``bao1``: devops13, systemd: the server the student brings up from nothing (part 1);
- ``bao2``: devops13, systemd, **no terminal**: the given server, initialised by ``initial`` with a static
  seal (it opens by itself), where parts 2 to 6 and the bonus are done through the API.  The root token and
  the grader's tool stay on this machine;
- ``db``: ``sysreseval/web13``, systemd: MariaDB 11.8 with a small database and an administration account;
- ``app``: devops13, systemd: the demo application ``lib/bao_app.py`` as a service of the account ``labapp``,
  its API key written in its environment file.

Parts (100 + 6), each with its own mounts, policies and roles: 1 ``server`` the server of ``bao1`` 14 ·
2 ``kv`` a KV engine, the versions of a secret, a code word in a deleted version (typed) 14 · 3 ``policies``
two policies and two users of the userpass method 18 · 4 ``database`` dynamic accounts on ``db``, the root
password rotated 18 · 5 ``approle`` the application takes its key from OpenBao with an AppRole identity bound
to its address 18 · 6 ``transit`` a message to decrypt (typed), a key rotated, the state of an OpenTofu
project encrypted with a key by a token that can do nothing else 18 · bonus ``pki`` a CA, a role and a
certificate for the TLS service of ``app`` 6.

States: ``initial`` addresses the machines, puts the authority of the lab in their trust stores, writes the
certificates of both servers, starts and initialises ``bao2`` (the operator policy and token, the audit
device, the given mounts and secrets, the given transit key and the ciphertext), sets ``db`` up, installs the
application on ``app`` and the OpenTofu project on ``ops`` (applied, its state in clear).  Each ``solve_partN``
applies its part (a shell script, the same text as the solution and the last hint of the question),
``solve_bonus_pki`` the bonus, ``final`` all of them (the typed answers through the cheat answers).

Grading: ``bao1`` is asked its seal status from ``ops`` (TLS checked against the authority of the lab), its
unit and its audit file on the machine.  Everything on ``bao2`` is read by ``lib/bao_probe.py`` there, with
the root token of a file only root reads: the mounts, the secrets and their metadata, a login as each user
and what its token may do, credentials asked to the database engine and tried on ``db`` (then revoked), the
AppRole role and a login from the wrong machine, the transit keys, the student's ciphertext decrypted, what
a token of each policy may do, and in the audit file the policies of the tokens that asked a data key for the
state.  The application is asked a proof that it holds the key (an HMAC of a nonce), the files of ``app`` are
searched for the key, the raw state file of the OpenTofu project is read, and the certificate of the TLS
service is checked against the CA the PKI mount publishes.  An evaluation leaves nothing behind.
"""
import hashlib
import json
import random
import secrets
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from bao_app import DEFAULT_PORT, DEFAULT_TLS_PORT, proof_of
from bao_helpers import (
    ACCOUNT, AUDIT_DIR, AUDIT_FILE, CONFIG_FILE, LAB_DIR, PROBE_PATH, ROOT_TOKEN_FILE, SERVICE, TLS_DIR,
    TOKEN_HELPER_FILE, address, app_source, audit_probe_cmd, file_modes_cmd, files_holding_cmd, install_probe,
    networks, operator_policy, parse_audit_probe, parse_file_modes, parse_files_holding, parse_probe,
    parse_seal_status, parse_served_certificate, parse_unit, probe_cmd, seal_status_cmd, seconds, server_config,
    served_certificate_cmd, trust_ca, unit_cmd, without_default,
)
from http_proxy import parse_reply, request_cmd
from ips import random_ipv4networks
from net_config import set_net_config_entry
from ssh import generate_ed25519_keypair
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_server_cert_pem
from tofu_helpers import STATE_FILE, apply_cmd, init_cmd, parse_raw_state, raw_state_cmd, write_project

default_language = "en"
tr = make_tr(default_language)

title = tr("OpenBao: a secrets manager", fr="OpenBao : un gestionnaire de secrets")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("devops13")
DB_IMAGE = sre_docker_image("web13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# the machines and the host part of their address
MACHINES = {"ops": 10, "bao1": 21, "bao2": 22, "db": 30, "app": 40}
# measured once every part is done (memory.current of each machine: ops 2 MiB and a tofu run now and then,
# bao1 58, bao2 66 to 190, db 150 to 170, app 57): the image alone would say 45 for each devops13 machine
WEIGHTS = {"ops": 4, "bao1": 20, "bao2": 30, "db": 45, "app": 15}
SERVERS = ("bao1", "bao2")

OPERATOR_POLICY_NAME = "operator"
STATIC_SEAL_KEY = "/etc/openbao/unseal.key"
INIT_FILE = "/root/bao1-init.json"
SOLVE_DIR = f"{LAB_DIR}/solve"
SETUP_SCRIPT = f"{LAB_DIR}/setup.sh"
SETUP_LOG = f"{LAB_DIR}/setup.log"

DB_PORT = 3306
DB_PLUGIN = "mysql-database-plugin"
# A login MariaDB refuses: 1045 (a wrong password), or 1698 for an account that does not exist, which the
# server answers as it would for an existing account picked by a hash of the name (root, by its socket)
ACCESS_DENIED = (1045, 1698)

APP_DIR = "/opt/lab-app"
APP_FILE = f"{APP_DIR}/app.py"
APP_ETC = "/etc/lab-app"
APP_ENV = f"{APP_ETC}/app.env"
ROLE_ID_FILE = f"{APP_ETC}/role-id"
SECRET_ID_FILE = f"{APP_ETC}/secret-id"
APP_USER = "labapp"
APP_UNIT = "lab-app"
PORTAL_UNIT = "lab-portal"
PORTAL_CERT = f"{APP_ETC}/tls/portal.crt"
PORTAL_KEY = f"{APP_ETC}/tls/portal.key"
SECRET_KEY = "api_key"
# where a secret left on app would be: its configuration, the application, the homes and the scratch space
SCAN_DIRS = ("/etc", "/opt", "/root", "/home", "/srv", "/tmp", "/var/tmp")

RELEASE_DIR = "/root/tofu/release"
ENCRYPTION_FILE = "encryption.tf"
INBOX = "inbox"
OUTBOX = "outbox"
AUTH_USERPASS = "userpass"
AUTH_APPROLE = "approle"

WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "lotus", "maple", "nectar", "onyx", "pearl", "quartz", "raven", "sorrel", "topaz", "umber", "willow",
         "yarrow", "zephyr")
TEAMS = ("billing", "logistics", "support", "research", "marketing", "platform", "design", "finance")
RESTRICTED = ("payroll", "legal", "board", "mergers")
PEOPLE = ("alice", "bruno", "chloe", "dario", "elena", "farid", "greta", "hugo", "irene", "jonas", "karim", "lucie")
# a database and its table
DATABASES = {"shop": "orders", "library": "loans", "clinic": "visits", "garage": "repairs", "hotel": "bookings",
             "school": "grades"}
SERVICES = ("inventory", "checkout", "notifier", "reports", "gateway", "scheduler")
HOSTS = ("portal", "www", "intranet", "docs")

UNIT_APP = f'''[Unit]
Description=The demo application of the lab
After=network-online.target

[Service]
User={APP_USER}
EnvironmentFile={APP_ENV}
ExecStart=/usr/bin/python3 {APP_FILE}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
'''

UNIT_PORTAL = f'''[Unit]
Description=The TLS portal of the lab (bonus)
After=network-online.target

[Service]
User={APP_USER}
Environment=APP_NAME=portal
ExecStart=/usr/bin/python3 {APP_FILE} --tls {PORTAL_CERT} {PORTAL_KEY}

[Install]
WantedBy=multi-user.target
'''


def _fill(template: str, **values) -> str:
    """*template* with each ``@name@`` replaced (HCL and SQL templates are full of braces: no ``str.format``)."""
    for key, value in values.items():
        template = template.replace(f"@{key}@", str(value))
    return template


def _certificates(names: dict) -> tuple:
    """``(ca_cert, ca_key, {machine: [cert, key]})``: the authority of the lab and a certificate per
    server (*names*: ``{machine: address}``), valid for its name, its address and 127.0.0.1."""
    ca_cert, ca_key = generate_ca_pem("OpenBao lab CA")
    certs = {name: list(generate_server_cert_pem(ca_cert, ca_key, name, ip_addresses=(ip, "127.0.0.1")))
             for name, ip in names.items()}
    return ca_cert, ca_key, certs


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # the authority of the lab, the certificates of the two servers, the SSH key of ops accepted by app
    ca_cert: str = ''
    ca_key: str = ''
    certs: dict = field(default_factory=dict)
    ssh_private: str = ''
    ssh_public: str = ''
    # the student's token on bao2
    operator_token: str = ''
    # part 1
    shares: int = 0
    threshold: int = 0
    audit_nonce: str = ''
    # part 2
    kv_mount: str = ''
    kv_path: str = ''
    kv_user: str = ''
    kv_leaked: str = ''
    kv_password: str = ''
    max_versions: int = 0
    owner: str = ''
    archive_mount: str = ''
    archive_path: str = ''
    archive_versions: int = 0
    archive_deleted: int = 0
    code_word: str = ''
    # part 3
    team_mount: str = ''
    team: str = ''
    other_team: str = ''
    restricted: str = ''
    reader: str = ''
    writer: str = ''
    reader_password: str = ''
    writer_password: str = ''
    reader_ttl: int = 0
    writer_ttl: int = 0
    # part 4
    db_mount: str = ''
    db_name: str = ''
    db_rows: int = 0
    db_admin: str = ''
    db_admin_password: str = ''
    db_ttl: int = 0
    db_max_ttl: int = 0
    # part 5
    app_mount: str = ''
    service: str = ''
    other_service: str = ''
    api_key_old: str = ''
    api_key: str = ''
    approle_ttl: int = 0
    proof_nonce: str = ''
    # part 6
    given_transit: str = ''
    given_key: str = ''
    notes_mount: str = ''
    message: str = ''
    transit_mount: str = ''
    transit_key: str = ''
    plaintext: str = ''
    state_key: str = ''
    release_name: str = ''
    release_version: str = ''
    # bonus
    pki_mount: str = ''
    domain: str = ''
    host: str = ''
    cert_hours: int = 0

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        alphabet = string.ascii_letters + string.digits

        def password(length=20):
            return ''.join(rng.choice(alphabet) for _ in range(length))

        w = rng.sample(WORDS, 16)
        team, other_team = rng.sample(TEAMS, 2)
        reader, writer, owner = rng.sample(PEOPLE, 3)
        service, other_service = rng.sample(SERVICES, 2)
        shares = rng.randint(3, 6)
        archive_versions = rng.randint(4, 6)
        reader_ttl, writer_ttl = rng.sample((15, 20, 30, 45, 60), 2)
        data = cls(
            operator_token=f"lab-{secrets.token_hex(12)}",
            shares=shares, threshold=rng.randint(2, shares - 1), audit_nonce=secrets.token_hex(6),
            kv_mount=f"{w[0]}-kv", kv_path=f"{w[1]}/config", kv_user=f"svc-{w[1]}", kv_leaked=password(16),
            kv_password=password(16), max_versions=rng.randint(3, 8), owner=owner,
            archive_mount=f"{w[2]}-archive", archive_path=f"{w[3]}/handover", archive_versions=archive_versions,
            archive_deleted=rng.randint(2, archive_versions - 1), code_word=f"{w[4]}-{secrets.token_hex(4)}",
            team_mount=f"{w[5]}-teams", team=team, other_team=other_team, restricted=rng.choice(RESTRICTED),
            reader=reader, writer=writer, reader_password=password(), writer_password=password(),
            reader_ttl=reader_ttl, writer_ttl=writer_ttl,
            db_mount=f"{w[6]}-db", db_name=rng.choice(sorted(DATABASES)), db_rows=rng.randint(5, 12),
            db_admin=f"{w[7]}_admin", db_admin_password=password(), db_ttl=rng.choice((5, 10, 15)),
            db_max_ttl=rng.choice((30, 45, 60)),
            app_mount=f"{w[8]}-apps", service=service, other_service=other_service, api_key_old=password(32),
            api_key=password(32), approle_ttl=rng.choice((10, 15, 20, 30)), proof_nonce=secrets.token_hex(8),
            given_transit=f"{w[9]}-vault", given_key=w[10], notes_mount=f"{w[9]}-notes",
            message=f"{w[11]}-{secrets.token_hex(4)}", transit_mount=f"{w[12]}-transit", transit_key=f"{w[13]}-docs",
            plaintext=f"{w[14]} {w[15]} {rng.randint(1000, 9999)}", state_key=f"{w[13]}-state",
            release_name=w[15], release_version=f"{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}",
            pki_mount=f"{w[14]}-pki", domain=f"{w[15]}.example", host=rng.choice(HOSTS),
            cert_hours=rng.choice((24, 48, 72, 96)),
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"))[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in MACHINES.items():
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        data.ca_cert, data.ca_key, data.certs = _certificates({name: data.ip(name) for name in SERVERS})
        data.ssh_private, data.ssh_public = generate_ed25519_keypair("ops")
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    # the names of the instance
    @property
    def read_policy(self) -> str:
        return f"{self.team}-read"

    @property
    def write_policy(self) -> str:
        return f"{self.team}-write"

    @property
    def db_table(self) -> str:
        return DATABASES[self.db_name]

    @property
    def db_role(self) -> str:
        return f"{self.db_name}-reader"

    @property
    def app_policy(self) -> str:
        return f"{self.service}-app"

    @property
    def approle(self) -> str:
        return f"{self.service}-role"

    @property
    def app_secret(self) -> str:
        return f"{self.service}/config"

    @property
    def app_cidr(self) -> str:
        return f"{self.ip('app')}/32"

    @property
    def state_policy(self) -> str:
        return f"{self.state_key}-only"

    @property
    def pki_role(self) -> str:
        return f"{self.host}-servers"

    @property
    def ca_name(self) -> str:
        return f"{self.domain} internal CA"

    @property
    def fqdn(self) -> str:
        return f"{self.host}.{self.domain}"


# ---------------------------------------------------------------------------
# the files and the commands: what initial gives, and the reference solutions
# ---------------------------------------------------------------------------


def tls_files(machine: str) -> tuple:
    """The certificate and the key of the server of *machine*."""
    return f"{TLS_DIR}/{machine}.crt", f"{TLS_DIR}/{machine}.key"


def bao1_config() -> str:
    return server_config("bao1", *tls_files("bao1"))


def bao2_config() -> str:
    return server_config("bao2", *tls_files("bao2"), static_seal_key_file=STATIC_SEAL_KEY)


def _b64(text: str) -> str:
    """A shell word that prints the base64 of *text* (the transit engine takes and gives base64)."""
    return f"$(printf %s '{text}' | base64)"


def _filler(d: Data, label: str, length: int = 16) -> str:
    """A value of no importance for a given secret: the same at each call for one instance."""
    return hashlib.sha256(f"{d.operator_token}/{label}".encode()).hexdigest()[:length]


def setup_script(d: Data) -> list:
    """What ``initial`` runs on bao2 once the service is started: the server initialised (its static seal opens
    it), the operator policy and token, then what each part starts from."""
    m3, team = d.team_mount, d.team
    lines = [
        f"cd {LAB_DIR} || exit 1",
        f"export BAO_ADDR={address('bao2')}",
        "i=0; until curl -s -o /dev/null \"$BAO_ADDR/v1/sys/seal-status\"; do i=$((i + 1)); "
        "[ $i -gt 40 ] && exit 1; sleep 1; done",
        "[ -s init.json ] || bao operator init -format=json > init.json || exit 1",
        f"jq -r .root_token init.json > {ROOT_TOKEN_FILE}",
        f"chmod 600 init.json {ROOT_TOKEN_FILE}",
        f"export BAO_TOKEN=$(cat {ROOT_TOKEN_FILE})",
        "i=0; until bao status >/dev/null 2>&1; do i=$((i + 1)); [ $i -gt 40 ] && exit 1; sleep 1; done",
        f"bao policy write {OPERATOR_POLICY_NAME} operator.hcl",
        f"bao token create -id={d.operator_token} -policy={OPERATOR_POLICY_NAME} -orphan -ttl=768h "
        "-display-name=operator >/dev/null",
        # part 2: a secret with a deleted version
        f"bao secrets enable -path={d.archive_mount} -version=2 kv",
    ]
    for version in range(1, d.archive_versions + 1):
        word = d.code_word if version == d.archive_deleted else f"nothing to see in version {version}"
        lines.append(f"bao kv put -mount={d.archive_mount} {d.archive_path} note='{word}' >/dev/null")
    lines += [
        f"bao kv delete -mount={d.archive_mount} -versions={d.archive_deleted} {d.archive_path}",
        # part 3: the secrets of two teams
        f"bao secrets enable -path={m3} -version=2 kv",
        f"bao kv put -mount={m3} {team}/app user={team}-app password={_filler(d, 'app')} >/dev/null",
        f"bao kv put -mount={m3} {team}/mail user={team}-mail password={_filler(d, 'mail')} >/dev/null",
        f"bao kv put -mount={m3} {team}/{d.restricted}/report pin={int(_filler(d, 'pin', 6), 16) % 9000 + 1000} >/dev/null",
        f"bao kv put -mount={m3} {d.other_team}/app user={d.other_team}-app password={_filler(d, 'other')} "
        ">/dev/null",
        # part 5: the mount of the applications, with the secret of another one
        f"bao secrets enable -path={d.app_mount} -version=2 kv",
        f"bao kv put -mount={d.app_mount} {d.other_service}/config {SECRET_KEY}={_filler(d, 'service', 32)} >/dev/null",
        # part 6: a key, and a message only that key reads
        f"bao secrets enable -path={d.given_transit} transit",
        f"bao write -f {d.given_transit}/keys/{d.given_key} >/dev/null",
        f"bao secrets enable -path={d.notes_mount} -version=2 kv",
        f"ct=$(bao write -field=ciphertext {d.given_transit}/encrypt/{d.given_key} plaintext={_b64(d.message)})",
        f"bao kv put -mount={d.notes_mount} {INBOX} ciphertext=\"$ct\" engine={d.given_transit} "
        f"key={d.given_key} >/dev/null",
    ]
    return lines


def db_setup_sql(d: Data) -> str:
    table = f"`{d.db_name}`.`{d.db_table}`"
    rows = ", ".join(f"('item-{i}', {i})" for i in range(1, d.db_rows + 1))
    return (f"CREATE DATABASE IF NOT EXISTS `{d.db_name}`;\n"
            f"CREATE TABLE IF NOT EXISTS {table} (id INT AUTO_INCREMENT PRIMARY KEY, "
            "label VARCHAR(40) NOT NULL DEFAULT 'new', quantity INT NOT NULL DEFAULT 1);\n"
            f"INSERT INTO {table} (label, quantity) VALUES {rows};\n"
            f"CREATE USER IF NOT EXISTS '{d.db_admin}'@'%' IDENTIFIED BY '{d.db_admin_password}';\n"
            f"GRANT ALL PRIVILEGES ON *.* TO '{d.db_admin}'@'%' WITH GRANT OPTION;\n"
            "FLUSH PRIVILEGES;\n")


def app_env_given(d: Data) -> str:
    return (f"# the settings of {APP_UNIT}.service\n"
            f"APP_NAME={d.service}\n"
            f"API_KEY={d.api_key_old}\n")


def app_env_solved(d: Data) -> str:
    return (f"APP_NAME={d.service}\n"
            f"BAO_ADDR={address('bao2')}\n"
            f"BAO_ROLE_ID_FILE={ROLE_ID_FILE}\n"
            f"BAO_SECRET_ID_FILE={SECRET_ID_FILE}\n"
            f"BAO_SECRET_MOUNT={d.app_mount}\n"
            f"BAO_SECRET_PATH={d.app_secret}\n")


def release_main(d: Data) -> str:
    return _fill('''# The release record of the platform team: values only, no provider to install.
resource "terraform_data" "release" {
  input = {
    name    = "@name@"
    version = "@version@"
  }
}

output "release" {
  value = terraform_data.release.output
}
''', name=d.release_name, version=d.release_version)


def encryption_tf(d: Data) -> str:
    return _fill('''terraform {
  encryption {
    key_provider "openbao" "state" {
      address             = "@address@"
      transit_engine_path = "@mount@"
      key_name            = "@key@"
    }

    method "aes_gcm" "main" {
      keys = key_provider.openbao.state
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
''', address=address("bao2"), mount=d.transit_mount, key=d.state_key)


def read_policy_text(d: Data) -> str:
    return _fill('''path "@mount@/data/@team@/*" {
  capabilities = ["read"]
}
path "@mount@/metadata/@team@/*" {
  capabilities = ["read", "list"]
}
path "@mount@/data/@team@/@restricted@/*" {
  capabilities = ["deny"]
}
''', mount=d.team_mount, team=d.team, restricted=d.restricted)


def write_policy_text(d: Data) -> str:
    return _fill('''path "@mount@/data/@team@/*" {
  capabilities = ["create", "update", "read"]
}
path "@mount@/metadata/@team@/*" {
  capabilities = ["read", "list"]
}
''', mount=d.team_mount, team=d.team)


def app_policy_text(d: Data) -> str:
    return _fill('''path "@mount@/data/@service@/*" {
  capabilities = ["read"]
}
''', mount=d.app_mount, service=d.service)


def state_policy_text(d: Data) -> str:
    return _fill('''path "@mount@/datakey/plaintext/@key@" {
  capabilities = ["update"]
}
path "@mount@/decrypt/@key@" {
  capabilities = ["update"]
}
''', mount=d.transit_mount, key=d.state_key)


def creation_statements(d: Data) -> str:
    return ("CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'; "
            f"GRANT SELECT ON {d.db_name}.* TO '{{{{name}}}}'@'%';")


def _heredoc(command: str, text: str, mark: str = "EOF") -> list:
    return [f"{command} <<'{mark}'"] + text.rstrip("\n").split("\n") + [mark]


def _policy(name: str, text: str) -> list:
    return _heredoc(f"bao policy write {name} -", text)


BAO2 = f"export BAO_ADDR={address('bao2')}"


def sol_part1(d: Data) -> list:
    unseal = " ".join(str(i) for i in range(d.threshold))
    return (_heredoc(f"cat > {CONFIG_FILE}", bao1_config()) + [
        f"install -d -o {ACCOUNT} -g {ACCOUNT} -m 750 {AUDIT_DIR}",
        f"systemctl enable --now {SERVICE}",
        f"export BAO_ADDR={address('bao1')}",
        "bao status",
        f"[ -s {INIT_FILE} ] || bao operator init -key-shares={d.shares} -key-threshold={d.threshold} "
        f"-format=json > {INIT_FILE}",
        f"chmod 600 {INIT_FILE}",
        f"for i in {unseal}; do bao operator unseal \"$(jq -r \".unseal_keys_b64[$i]\" {INIT_FILE})\"; done",
        "bao status",
    ])


def sol_part2(d: Data) -> list:
    mount, path = d.kv_mount, d.kv_path
    return [
        BAO2,
        f"bao secrets enable -path={mount} -version=2 kv",
        f"bao kv put -mount={mount} {path} user={d.kv_user} password={d.kv_leaked}",
        f"bao kv put -mount={mount} {path} user={d.kv_user} password={d.kv_password}",
        f"bao kv destroy -mount={mount} -versions=1 {path}",
        f"bao kv metadata put -mount={mount} -max-versions={d.max_versions} -custom-metadata=owner={d.owner} {path}",
        f"bao kv metadata get -mount={mount} {path}",
        f"bao kv metadata get -mount={d.archive_mount} {d.archive_path}",
        f"bao kv undelete -mount={d.archive_mount} -versions={d.archive_deleted} {d.archive_path}",
        f"bao kv get -mount={d.archive_mount} -version={d.archive_deleted} {d.archive_path}",
    ]


def sol_part3(d: Data) -> list:
    return ([BAO2] + _policy(d.read_policy, read_policy_text(d)) + _policy(d.write_policy, write_policy_text(d)) + [
        f"bao auth enable {AUTH_USERPASS}",
        f"bao write auth/{AUTH_USERPASS}/users/{d.reader} password={d.reader_password} "
        f"token_policies={d.read_policy} token_ttl={d.reader_ttl}m",
        f"bao write auth/{AUTH_USERPASS}/users/{d.writer} password={d.writer_password} "
        f"token_policies={d.write_policy} token_ttl={d.writer_ttl}m",
        f"bao login -method=userpass -no-store username={d.reader} password={d.reader_password}",
    ])


def sol_part4(d: Data) -> list:
    mount = d.db_mount
    return [
        BAO2,
        f"bao secrets enable -path={mount} database",
        f"bao write {mount}/config/{d.db_name} plugin_name={DB_PLUGIN} "
        f"connection_url='{{{{username}}}}:{{{{password}}}}@tcp(db:{DB_PORT})/' allowed_roles={d.db_role} "
        f"username={d.db_admin} password={d.db_admin_password}",
        f"bao write -f {mount}/rotate-root/{d.db_name}",
        f"bao write {mount}/roles/{d.db_role} db_name={d.db_name} default_ttl={d.db_ttl}m max_ttl={d.db_max_ttl}m "
        f"creation_statements=\"{creation_statements(d)}\"",
        f"bao read {mount}/creds/{d.db_role}",
    ]


def sol_part5(d: Data) -> list:
    role = f"auth/{AUTH_APPROLE}/role/{d.approle}"
    remote = ([f"chown {APP_USER}: {ROLE_ID_FILE} {SECRET_ID_FILE}"]
              + _heredoc(f"cat > {APP_ENV}", app_env_solved(d)) + [f"systemctl restart {APP_UNIT}"])
    return ([BAO2,
             f"bao kv put -mount={d.app_mount} {d.app_secret} {SECRET_KEY}={d.api_key}"]
            + _policy(d.app_policy, app_policy_text(d)) + [
        f"bao auth enable {AUTH_APPROLE}",
        f"bao write {role} token_policies={d.app_policy} token_ttl={d.approle_ttl}m "
        f"token_max_ttl={2 * d.approle_ttl}m secret_id_bound_cidrs={d.app_cidr} token_bound_cidrs={d.app_cidr}",
        f"bao read -field=role_id {role}/role-id | ssh app 'umask 077; cat > {ROLE_ID_FILE}'",
        f"bao write -f -field=secret_id {role}/secret-id | ssh app 'umask 077; cat > {SECRET_ID_FILE}'",
    ] + _heredoc("ssh app sh -s", "\n".join(remote), mark="REMOTE") + [
        "sleep 2",
        f"curl -s http://app:{DEFAULT_PORT}/status",
    ])


def decrypt_message_cmds(d: Data) -> list:
    """Reads the given message (never written in a hint: it is the typed answer)."""
    return [
        f"ct=$(bao kv get -mount={d.notes_mount} -field=ciphertext {INBOX})",
        f"bao write -field=plaintext {d.given_transit}/decrypt/{d.given_key} ciphertext=\"$ct\" | base64 -d; echo",
    ]


def sol_part6(d: Data) -> list:
    mount = d.transit_mount
    return ([BAO2] + decrypt_message_cmds(d) + [
        f"bao secrets enable -path={mount} transit",
        f"bao write -f {mount}/keys/{d.transit_key}",
        f"bao write -f {mount}/keys/{d.transit_key}/rotate",
        f"bao write {mount}/keys/{d.transit_key}/config min_decryption_version=2",
        f"ct=$(bao write -field=ciphertext {mount}/encrypt/{d.transit_key} plaintext={_b64(d.plaintext)})",
        f"bao kv put -mount={d.notes_mount} {OUTBOX} ciphertext=\"$ct\"",
        f"bao write -f {mount}/keys/{d.state_key}",
    ] + _policy(d.state_policy, state_policy_text(d)) + [
        f"cd {RELEASE_DIR}",
    ] + _heredoc(f"cat > {ENCRYPTION_FILE}", encryption_tf(d)) + [
        f"export BAO_TOKEN=$(bao token create -policy={d.state_policy} -no-default-policy -ttl=1h -field=token)",
        "tofu apply -auto-approve",
        "tofu plan",
        "unset BAO_TOKEN",
        f"jq 'keys' {STATE_FILE}",
    ])


def sol_bonus_pki(d: Data) -> list:
    mount = d.pki_mount
    return [
        BAO2,
        f"bao secrets enable -path={mount} pki",
        f"bao secrets tune -max-lease-ttl=87600h {mount}",
        f"bao write -field=certificate {mount}/root/generate/internal common_name='{d.ca_name}' ttl=87600h "
        "> /root/pki-ca.pem",
        f"bao write {mount}/roles/{d.pki_role} allowed_domains={d.domain} allow_subdomains=true "
        f"max_ttl={d.cert_hours}h",
        f"bao write -format=json {mount}/issue/{d.pki_role} common_name={d.fqdn} ttl={d.cert_hours}h "
        "> /root/portal.json",
        f"jq -r .data.certificate /root/portal.json | ssh app 'cat > {PORTAL_CERT}'",
        f"jq -r .data.private_key /root/portal.json | ssh app 'umask 077; cat > {PORTAL_KEY}; "
        f"chown {APP_USER}: {PORTAL_KEY}'",
        "rm -f /root/portal.json",
        f"ssh app 'systemctl enable {PORTAL_UNIT}; systemctl restart {PORTAL_UNIT}'",
        "sleep 2",
        f"curl -s --cacert /root/pki-ca.pem https://{d.fqdn}:{DEFAULT_TLS_PORT}/",
    ]


def _code(lines, lang: str = '') -> str:
    text = "\n".join(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "ops": {"image": IMAGE, "color": "lightblue", "weight": WEIGHTS["ops"]},
        "bao1": {**INIT, "color": "lightyellow", "weight": WEIGHTS["bao1"]},
        "bao2": {**INIT, "color": "orange", "allow_connection": False, "weight": WEIGHTS["bao2"]},
        "db": {"image": DB_IMAGE, "privileged": True, "entrypoint": "/sbin/init", "color": "lightgrey",
               "weight": WEIGHTS["db"]},
        "app": {**INIT, "color": "lightgreen", "weight": WEIGHTS["app"]},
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
            + info_subtitle(tr("Why a secrets manager"), tag="why")
            + tr("""
A **secret** is a value that opens something: a password, an API key, a private key, a token. Applications
need them, and the easy places to put them are all bad:

- in the **code** or in a configuration file kept in git: everybody who reads the repository reads the secret,
  and it stays in the history for ever;
- in an **environment file** on the server: whoever reads the file, a backup of it, or the unit of the
  service has the secret;
- the **same** secret for years, shared by every application and every colleague: nobody knows who used it,
  and changing it means touching everything at once.

A **secrets manager** is a server that keeps the secrets and hands them out:

- they are stored **encrypted**, in one place, and read over TLS by who is **allowed** to: each person and
  each application proves who it is, and a **policy** says what it may read;
- every request is written in an **audit** log: who read what, and when;
- a secret can be **short-lived**: the server creates a database account for one application for ten minutes,
  then removes it. A secret that leaks is then worth little;
- the server can **encrypt for you** without ever giving the key.

**OpenBao** is such a server: the open-source fork of HashiCorp Vault, hosted by the Linux Foundation, with
the same concepts and the same API. Its command is `bao`; the same binary is the server (`bao server`) and the
client that talks to it.
""")
            + info_subtitle(tr("A server: configuration, initialisation, seal"), tag="server")
            + tr("""
The Debian package installs the command, an account `openbao`, a unit `openbao.service` (not enabled) and a
configuration file `/etc/openbao/openbao.hcl`. The server needs at least a **storage** and a **listener**:

```
ui = false

api_addr     = "https://NAME:8200"
cluster_addr = "https://NAME:8201"

storage "raft" {
  path    = "/opt/openbao/data"
  node_id = "NAME"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/opt/openbao/tls/NAME.crt"
  tls_key_file  = "/opt/openbao/tls/NAME.key"
}

audit "file" "main" {
  description = "every request and every answer"
  options {
    file_path = "/var/log/openbao/audit.log"
  }
}
```

- `storage "raft"` is the built-in storage: files in a directory the account `openbao` owns. `api_addr` and
  `cluster_addr` are the addresses under which this server is known to its clients and to the other servers
  of a cluster; the raft storage needs them even for one server.
- the `listener` serves the API over **TLS**: the service must be able to read the certificate and the key,
  and the clients must trust the authority that signed the certificate.
- an **audit device** writes one JSON line per request and one per answer, with the path, the address of the
  client and the policies of the token; the tokens and the secrets themselves appear as HMACs, never in
  clear. Even a refused request is written. In OpenBao an audit device is **declared in the configuration
  file**; the directory of its file must exist and belong to `openbao`, otherwise the server starts but
  refuses to work once unsealed. A server that cannot write its audit log answers no request: an audit log
  with holes would be worthless.

The service is started with `systemctl`; its messages are in `journalctl -u openbao`.

**Initialisation.** A new server has an empty storage. `bao operator init` creates the **root key** that
encrypts everything, and prints, once and never again:

- the **unseal keys**: the root key is not written anywhere in clear; it is cut in `-key-shares` pieces
  (Shamir's secret sharing), of which any `-key-threshold` rebuild it. Five shares and a threshold of three:
  five people hold a share each, any three of them can open the server, two cannot;
- the **initial root token**, which may do everything.

```
bao operator init -key-shares=5 -key-threshold=3            # add -format=json to keep the output in a file
bao operator unseal                                         # asks for one unseal key; repeat with other keys
bao status
```

**Sealed, unsealed.** After its start the server is **sealed**: it has its encrypted storage but not the root
key, and answers nothing but its status. Each `bao operator unseal` gives one share; at the threshold the
server is unsealed. `bao status` shows `Initialized`, `Sealed`, the shares and the threshold, and the progress
of an unseal. **A restart seals the server again**: this is why real installations use an *auto-unseal*, where
another key service or a hardware module opens the server (the given server of this lab opens by itself).

The client reads the address of the server in the variable `BAO_ADDR`, and its token in `BAO_TOKEN` or in
the file `~/.vault-token`, where `bao login` writes it.
""")
            + info_subtitle(tr("Paths, engines and the command line"), tag="cli")
            + tr("""
Everything in OpenBao is a **path**, and every operation is a read, a write, a list or a delete of a path. A
**secrets engine** is a plug-in mounted at a path: it handles everything below. The same engine can be mounted
several times under different paths, each mount with its own data.

```
bao secrets list                              # the mounts and their type
bao secrets enable -path=NAME -version=2 kv   # a key-value engine, version 2, at NAME/
bao secrets enable -path=NAME transit         # another kind of engine
bao auth list                                 # the authentication methods (mounted under auth/)
bao auth enable userpass

bao read PATH                                 # the generic commands: any path of any engine
bao write PATH key=value ...                  # -f (force) for a write without any value
bao list PATH
bao delete PATH
```

Useful options: `-format=json` (the whole answer, for `jq`), `-field=NAME` (one field of the answer, alone:
for a script). The HTTP API is the same thing: `bao read sys/mounts` is `GET /v1/sys/mounts` with the token in
the header `X-Vault-Token`.

Who you are: `bao token lookup` shows the current token, its policies and its remaining lifetime; `bao login`
changes the token of the command line (`bao login TOKEN`, or `bao login -method=userpass username=NAME`).
""")
            + info_subtitle(tr("Key-value secrets and their versions"), tag="kv")
            + tr("""
The **KV** engine stores secrets you write yourself: at a path, a set of `key=value` pairs. Its **version 2**
keeps the earlier versions of each secret.

```
bao kv put -mount=MOUNT team/app user=app password=s3cret    # writes ALL the keys: a new version
bao kv patch -mount=MOUNT team/app password=other            # changes one key: a new version too
bao kv get -mount=MOUNT team/app                             # the current version
bao kv get -mount=MOUNT -version=2 team/app                  # an earlier one
bao kv get -mount=MOUNT -field=password team/app
bao kv list -mount=MOUNT team
bao kv metadata get -mount=MOUNT team/app                    # every version, with its dates and its state
bao kv metadata put -mount=MOUNT -max-versions=5 -custom-metadata=owner=nadia team/app
```

`bao kv put` **replaces** the secret: a key you do not give again is gone from the new version.

Three ways to remove, not to be confused:

| command | effect | can it be undone? |
|---|---|---|
| `bao kv delete -mount=MOUNT -versions=N PATH` | marks version N as deleted: it is no longer read, its data is still stored | yes: `bao kv undelete -versions=N` |
| `bao kv destroy -mount=MOUNT -versions=N PATH` | erases the data of version N | no |
| `bao kv metadata delete -mount=MOUNT PATH` | erases the secret, all its versions and its metadata | no |

`bao kv metadata get` lists the versions with a `deletion_time` (empty when the version is not deleted) and
`destroyed`. The metadata of a secret also hold `max_versions` (older versions are erased beyond that number)
and free `custom_metadata`.

**The paths of the API.** The `bao kv` commands hide a detail that matters for the policies: a KV version 2
mount has several sub-paths. The secret `team/app` of the mount `MOUNT` is read and written at
`MOUNT/data/team/app`, and its metadata, as well as the list of the secrets, are at `MOUNT/metadata/team/app`.
""")
            + info_subtitle(tr("Policies, tokens and authentication"), tag="policies")
            + tr("""
A **token** is what a client presents with each request. A token carries **policies**; a **policy** is a list
of paths with, for each, the allowed **capabilities**:

```
path "MOUNT/data/team/*" {
  capabilities = ["read"]
}
path "MOUNT/metadata/team/*" {
  capabilities = ["read", "list"]
}
path "MOUNT/data/team/private/*" {
  capabilities = ["deny"]
}
```

| capability | operation |
|---|---|
| `read` | reading a path |
| `create`, `update` | writing a path that does not exist yet, or that exists (`bao kv put` needs both) |
| `delete` | deleting |
| `list` | listing the names below a path |
| `sudo` | the few paths reserved to administrators |
| `deny` | nothing at all, whatever another policy says |

The rules:

- what no policy allows is **refused** (`permission denied`, HTTP 403);
- `*` at the **end** of a path matches everything that follows; `+` stands for exactly one path segment;
- for one request, the **most specific** matching path of a policy decides, and a `deny` always wins;
- the policies of a token add up. Every token also gets the policy `default` (looking at itself, renewing
  itself), unless it is created without it; the policy `root` may do everything.

```
bao policy write NAME FILE          # FILE may be - : the standard input
bao policy read NAME
bao policy list
bao token capabilities TOKEN PATH   # what a token may do on a path
```

**Tokens** have a lifetime (TTL): at its end the token is revoked, with everything it obtained. `bao token
create -policy=NAME -ttl=1h` makes a child of your own token (`-no-default-policy` leaves `default` out);
`bao token revoke` ends one.

People and programs do not create tokens by hand: they **log in** with an **authentication method**, which
checks who they are and answers with a token. The method decides which policies and which TTL the token gets.
The simplest method is `userpass`, a name and a password:

```
bao auth enable userpass
bao write auth/userpass/users/NAME password=... token_policies=POLICY token_ttl=20m
bao login -method=userpass username=NAME        # asks for the password, stores the token
```

`bao login -no-store ...` prints the token without replacing yours; `BAO_TOKEN=... bao kv get ...` runs one
command with another token: the way to test what a policy really allows.
""")
            + info_subtitle(tr("Dynamic secrets: database accounts on demand"), tag="database")
            + tr("""
A password stored in a KV engine is still a password that lives for years. The **database** engine does
better: it holds an administration account of a database server, and **creates an account** each time a
client asks, with a lifetime. The client never sees the administration account; each application has its own
account, and the account disappears by itself.

```
bao secrets enable -path=MOUNT database

# 1. the connection: how OpenBao reaches the database server, as its administrator
bao write MOUNT/config/NAME plugin_name=mysql-database-plugin \\
    connection_url='{{username}}:{{password}}@tcp(HOST:3306)/' \\
    allowed_roles=ROLE username=ADMIN password=...

# 2. a role: the SQL that creates an account, and its lifetime
bao write MOUNT/roles/ROLE db_name=NAME default_ttl=10m max_ttl=1h \\
    creation_statements="CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'; GRANT SELECT ON base.* TO '{{name}}'@'%';"

# 3. credentials: a new account at each read
bao read MOUNT/creds/ROLE
```

The words in double braces are placeholders that OpenBao fills in: in `connection_url` the name and the
password of the administration account (keep them as written: the password given beside is then never part
of a text that is shown), in `creation_statements` the name and the password it draws for the new account.
What the role grants is exactly what its SQL says: `GRANT SELECT` gives an account that reads and cannot
write. `mysql-database-plugin` is the plug-in for MySQL and MariaDB.

The answer of `creds` holds a `username`, a `password`, and a **lease**: an identifier and a duration. At the
end of the lease OpenBao drops the account. Before that:

```
bao lease renew LEASE_ID             # longer, up to the max_ttl of the role
bao lease revoke LEASE_ID            # now: the account is dropped at once
bao lease revoke -prefix MOUNT/creds/ROLE     # every account of the role
bao list sys/leases/lookup/MOUNT/creds/ROLE   # the leases that still run
```

**The password of the administration account** was typed by somebody, and is probably written somewhere.
`bao write -f MOUNT/rotate-root/NAME` makes OpenBao change it to a value that **only OpenBao knows**: from then
on nobody can use that account behind its back. Do it once the connection works: the old password is refused
afterwards, and that is the purpose.
""")
            + info_subtitle(tr("AppRole: the identity of an application"), tag="approle")
            + tr("""
An application cannot type a password. The **AppRole** method gives it an identity made of two values:

- a **role-id**: the name of the role, not really secret, the same for every instance of the application;
- a **secret-id**: a secret generated on demand, which can be limited in time, in number of uses, and to
  the **addresses** it may come from.

The application sends both to `auth/approle/login` and gets a token with the policies of the role.

```
bao auth enable approle
bao write auth/approle/role/NAME token_policies=POLICY token_ttl=15m token_max_ttl=30m \\
    secret_id_bound_cidrs=ADDRESS/32 token_bound_cidrs=ADDRESS/32
bao read -field=role_id auth/approle/role/NAME/role-id
bao write -f -field=secret_id auth/approle/role/NAME/secret-id      # a new secret-id at each call
bao write auth/approle/login role_id=... secret_id=...              # what the application does
```

`secret_id_bound_cidrs` says from which addresses a secret-id of the role is accepted at login,
`token_bound_cidrs` from which addresses the token it gives may be used: stolen from the server of the
application, they are useless elsewhere. The policy of the role should allow the one secret the application
needs, and nothing else.

What changes on the server of the application: its configuration no longer holds the secret, only where to
ask for it and the two identifiers, in files that only the account of the service reads. The secret itself is
read at start, kept in memory, and can be changed in OpenBao without touching the server.

**The application of this lab** runs on `app` as the service `lab-app`, with the account `labapp`; its settings
are the environment file `/etc/lab-app/app.env`:

| variable | meaning |
|---|---|
| `API_KEY` | the key itself, written in the file: the old way |
| `BAO_ADDR` | the address of the OpenBao server; when it is set, `API_KEY` is ignored |
| `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE` | the files that hold the role-id and the secret-id |
| `BAO_SECRET_MOUNT`, `BAO_SECRET_PATH` | the KV version 2 mount and the path of the secret; its key `api_key` is the API key |

`curl http://app:8080/status` says where its key comes from (`source`), with which role it logged in, and the
error of its last attempt when there is one. It never shows the key.
""")
            + info_subtitle(tr("Transit: encryption as a service"), tag="transit")
            + tr("""
The **transit** engine stores nothing: it **encrypts and decrypts** what you send, with keys that never leave
OpenBao. An application that must protect data asks OpenBao to do it, and never holds a key.

```
bao secrets enable -path=MOUNT transit
bao write -f MOUNT/keys/KEY                                             # a new key (AES-256-GCM)
bao write MOUNT/encrypt/KEY plaintext=$(printf %s 'my text' | base64)   # answers a ciphertext
bao write -field=plaintext MOUNT/decrypt/KEY ciphertext='vault:v1:...' | base64 -d
bao read MOUNT/keys/KEY                                                 # its versions and its settings
```

The plaintext travels **in base64**, in both directions (it may be any bytes). A ciphertext looks like
`vault:v1:AbCd...`: the prefix says which **version** of the key made it.

**Rotation.** `bao write -f MOUNT/keys/KEY/rotate` adds a new version of the key: what is encrypted from now
on starts with `vault:v2:`, and the older ciphertexts are still read, since the key keeps its versions.

```
bao write MOUNT/rewrap/KEY ciphertext='vault:v1:...'          # the same data under the latest version
bao write MOUNT/keys/KEY/config min_decryption_version=2      # version 1 may no longer decrypt anything
```

`rewrap` re-encrypts without showing the plaintext to the caller; once everything is rewrapped,
`min_decryption_version` retires the old versions: a ciphertext stolen long ago becomes useless.

**Data keys.** Sending a large file to OpenBao would be slow. `MOUNT/datakey/plaintext/KEY` answers a random
key twice: in clear, to encrypt the file locally, and encrypted by `KEY`, to store beside the file. To read
the file again, the program sends the encrypted key to `MOUNT/decrypt/KEY`. This is *envelope encryption*.

**The state of OpenTofu.** OpenTofu does exactly that to encrypt its state with a key of OpenBao:

```
terraform {
  encryption {
    key_provider "openbao" "state" {
      address             = "https://SERVER:8200"
      transit_engine_path = "MOUNT"
      key_name            = "KEY"
    }

    method "aes_gcm" "main" {
      keys = key_provider.openbao.state
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

The `fallback` lets OpenTofu read a state that is still in clear; the next `tofu apply` writes it encrypted:
the file then holds `encrypted_data` and the encrypted data key, and no resource. OpenTofu takes its token in
the variable `BAO_TOKEN`. That token needs two paths only, with the capability `update`: `MOUNT/datakey/plaintext/KEY` and
`MOUNT/decrypt/KEY`. A token made for a tool should be able to do what the tool does, and nothing else.
""")
            + info_subtitle(tr("PKI: certificates on demand"), tag="pki")
            + tr("""
The **PKI** engine is a certification authority: it signs certificates on request, short-lived ones, so that
nobody has to keep a CA key in a drawer nor renew certificates by hand once a year.

```
bao secrets enable -path=MOUNT pki
bao secrets tune -max-lease-ttl=87600h MOUNT                         # the longest lifetime the mount gives
bao write MOUNT/root/generate/internal common_name='My CA' ttl=87600h    # the CA; its key stays in OpenBao
bao write MOUNT/roles/ROLE allowed_domains=example.org allow_subdomains=true max_ttl=72h
bao write -format=json MOUNT/issue/ROLE common_name=www.example.org ttl=24h
```

A **role** says which names may be asked and for how long; `issue` answers a `certificate`, its
`private_key` (shown this once: OpenBao does not keep it) and the `issuing_ca`. The certificate of the CA is
public: `curl https://SERVER:8200/v1/MOUNT/ca/pem` gives it without any token, for the clients that must
trust it.
""")
            + info_subtitle(tr("When a command fails"), tag="debug")
            + tr("""
| message | what it means | where to look |
|---|---|---|
| `connection refused` | no server listens there | `systemctl status openbao`, `journalctl -u openbao`, `BAO_ADDR` |
| `server gave HTTP response to HTTPS client`, `certificate signed by unknown authority` | the listener has no TLS, or the client does not trust its authority | the `listener` block, the certificate files and who can read them |
| `Vault is sealed` / `server is sealed` (503) | the server waits for its unseal keys | `bao status`, `bao operator unseal` |
| `permission denied` (403) | no policy of the token allows this operation on this path | `bao token lookup`, `bao token capabilities TOKEN PATH`; for KV, the `data/` and `metadata/` paths |
| `no handler for route` | nothing is mounted at this path | `bao secrets list`, `bao auth list` |
| `preflight capability check returned 403` (`bao kv`) | the mount named does not exist, or the token may not see it | the path given to `-mount`, `bao secrets list` |
| `missing client token` | no token: `BAO_TOKEN` is empty and there is no `~/.vault-token` | `bao login` |
| `error verifying connection` (database) | OpenBao cannot log in to the database server | the address, the account and its password |
| `invalid role or secret ID` (AppRole) | a secret-id that does not exist (any more), or of another role | generate a new one |
| `unauthorized by CIDR restrictions` (AppRole) | the login comes from an address the role does not accept | `secret_id_bound_cidrs`, and from which machine you try |

Two habits: ask the server what it has (`bao read`, `bao list`, with `-format=json`) instead of guessing, and
test a policy **with a token that has it**, not with your own.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        lines = ["127.0.0.1 localhost"] + [f"{d.ip(m)} {m}" for m in MACHINES]
        # the name of the TLS service of the bonus
        lines.append(f"{d.ip('app')} {d.fqdn}")
        return "\n".join(lines) + "\n"

    def _server_files(self, machine: str, step: int = 1):
        """The certificate and the key of the server of *machine*, readable by its service."""
        d = self.data
        cert_file, key_file = tls_files(machine)
        cert, key = d.certs[machine]
        owner = f"{ACCOUNT}:{ACCOUNT}"
        self.file(machine, cert_file, cert, permissions=0o644, owner=owner, step=step)
        self.file(machine, key_file, key, permissions=0o600, owner=owner, step=step)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        for m in ("ops", "bao1", "bao2", "app"):
            trust_ca(self, m, d.ca_cert)
        for m in ("bao1", "bao2", "db", "app"):
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60)

        # -- bao2: the given server, opened by its static seal, then what the parts start from
        install_probe(self, "bao2", step=2)
        self._server_files("bao2", step=2)
        self.file("bao2", CONFIG_FILE, bao2_config(), permissions=0o640, owner=f"{ACCOUNT}:{ACCOUNT}", step=2)
        self.file("bao2", f"{LAB_DIR}/operator.hcl", operator_policy(OPERATOR_POLICY_NAME), permissions=0o600, step=2)
        self.file("bao2", SETUP_SCRIPT, "\n".join(setup_script(d)) + "\n", permissions=0o700, step=2)
        self.cmd("bao2", f"install -d -o {ACCOUNT} -g {ACCOUNT} -m 750 {AUDIT_DIR}; "
                         f"[ -s {STATIC_SEAL_KEY} ] || head -c 32 /dev/urandom > {STATIC_SEAL_KEY}; "
                         f"chown {ACCOUNT}:{ACCOUNT} {STATIC_SEAL_KEY}; chmod 600 {STATIC_SEAL_KEY}; "
                         f"systemctl enable --now {SERVICE} >/dev/null 2>&1; "
                         f"sh {SETUP_SCRIPT} > {SETUP_LOG} 2>&1", step=2, timeout=180)

        # -- bao1: the server to bring up (part 1): its certificate, an empty configuration
        self._server_files("bao1", step=2)
        self.file("bao1", CONFIG_FILE, "# The configuration of the OpenBao server of bao1: to be written.\n",
                  permissions=0o640, owner=f"{ACCOUNT}:{ACCOUNT}", step=2)
        self.append_to_file("bao1", "/root/.bashrc", f"export BAO_ADDR={address('bao1')}\n", step=2)

        # -- db: MariaDB on the network, a database, the administration account of the sheet
        self.file("db", "/etc/mysql/mariadb.conf.d/90-lab.cnf", "[mysqld]\nbind-address = 0.0.0.0\n", step=2)
        self.file("db", f"{LAB_DIR}/setup.sql", db_setup_sql(d), permissions=0o600, step=2)
        self.cmd("db", "systemctl enable mariadb >/dev/null 2>&1; systemctl restart mariadb; "
                       f"mariadb < {LAB_DIR}/setup.sql; rm -f {LAB_DIR}/setup.sql", step=2, timeout=120)

        # -- app: the application as a service, its key in its environment file; SSH for ops
        self.cmd("app", f"id {APP_USER} >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin {APP_USER}; "
                        f"mkdir -p {APP_DIR} {APP_ETC}/tls; chown root:{APP_USER} {APP_ETC}/tls; "
                        f"chmod 750 {APP_ETC}/tls", step=2)
        self.file("app", APP_FILE, app_source(), permissions=0o755, step=2)
        self.file("app", APP_ENV, app_env_given(d), permissions=0o640, owner=f"root:{APP_USER}", step=2)
        self.file("app", f"/etc/systemd/system/{APP_UNIT}.service", UNIT_APP, step=2)
        self.file("app", f"/etc/systemd/system/{PORTAL_UNIT}.service", UNIT_PORTAL, step=2)
        self.file("app", "/root/.ssh/authorized_keys", d.ssh_public + "\n", permissions=0o600, step=2)
        self.cmd("app", "chmod 700 /root/.ssh; ssh-keygen -A >/dev/null 2>&1; systemctl daemon-reload; "
                        f"systemctl enable --now ssh {APP_UNIT} >/dev/null 2>&1", step=2, timeout=60)

        # -- ops: the operator token, the SSH key, the OpenTofu project of part 6 (applied, its state in clear)
        self.append_to_file("ops", "/root/.bashrc", f"export BAO_ADDR={address('bao2')}\n", step=2)
        self.file("ops", TOKEN_HELPER_FILE, d.operator_token, permissions=0o600, step=2)
        self.file("ops", "/root/.ssh/id_ed25519", d.ssh_private, permissions=0o600, step=2)
        self.file("ops", "/root/.ssh/config", "Host app\n    StrictHostKeyChecking accept-new\n    BatchMode yes\n",
                  permissions=0o600, step=2)
        write_project(self, "ops", RELEASE_DIR, {"main.tf": release_main(d)}, step=2)
        self.cmd("ops", f"chmod 700 /root/.ssh; mkdir -p {SOLVE_DIR}; " + init_cmd(RELEASE_DIR), step=2, timeout=120)
        self.cmd("ops", apply_cmd(RELEASE_DIR), step=2, timeout=120)

    # one helper per part, used by its solve_ state and by final: the solution of the question, as a script

    def _run_solution(self, machine: str, key: str, lines: list, step: int = 1):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.cmd(machine, f"mkdir -p {SOLVE_DIR}", step=step)
        self.file(machine, script, "\n".join(lines) + "\n", permissions=0o700, step=step)
        self.cmd(machine, f"sh {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True,
                 timeout=300, step=step)

    def _solve_part1(self):
        self._run_solution("bao1", "part1", sol_part1(self.data))

    def _solve_part2(self):
        self._run_solution("ops", "part2", sol_part2(self.data))

    def _solve_part3(self):
        self._run_solution("ops", "part3", sol_part3(self.data))

    def _solve_part4(self):
        self._run_solution("ops", "part4", sol_part4(self.data))

    def _solve_part5(self):
        self._run_solution("ops", "part5", sol_part5(self.data))

    def _solve_part6(self):
        self._run_solution("ops", "part6", sol_part6(self.data))

    def _solve_bonus_pki(self):
        self._run_solution("ops", "bonus", sol_bonus_pki(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the server of bao1 configured, initialised, "
                                                  "unsealed)",
                                                  fr="Partie 1 : solution (le serveur de bao1 configuré, initialisé, "
                                                  "descellé)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the KV engine and its secret; the answer)",
                                                  fr="Partie 2 : solution (le moteur KV et son secret ; la réponse)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the two policies and the two users)",
                                                  fr="Partie 3 : solution (les deux politiques et les deux "
                                                  "utilisateurs)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the database engine, the role, the root "
                                                  "password rotated)",
                                                  fr="Partie 4 : solution (le moteur database, le rôle, la rotation du "
                                                  "mot de passe du compte d'administration)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the AppRole role and the application that "
                                                  "uses it)",
                                                  fr="Partie 5 : solution (le rôle AppRole et l'application qui s'en "
                                                  "sert)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the transit keys, the state encrypted; the "
                                                  "answer)",
                                                  fr="Partie 6 : solution (les clés transit, l'état chiffré ; la "
                                                  "réponse)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the CA, the role, the certificate of the "
                                                  "portal)",
                                                  fr="Bonus : solution (la CA, le rôle, le certificat du portail)"))
    def solve_bonus_pki(self):
        self._solve_bonus_pki()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus, the answers filled.",
                                                  fr="Toutes les parties et le bonus, les réponses remplies."))
    def final(self):
        """Every grade element at its maximum, bonus included (the typed answers through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus_pki()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return str(value or '').strip()


def _script(lines) -> str:
    return "\n".join(lines)


def _json(text: str) -> dict:
    try:
        document = json.loads(text)
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        table = f"{d.db_name}.{d.db_table}"
        app_url = f"http://app:{DEFAULT_PORT}"

        def run(machine, command, timeout=60):
            return self.test(machine, command, timeout=timeout, allow_error=True)[0]

        def probe(part, spec):
            return parse_probe(run("bao2", probe_cmd(part, spec), timeout=90))

        def page(path):
            reply = parse_reply(*self.test("ops", request_cmd(f"{app_url}{path}", max_time=4), timeout=20,
                                           allow_error=True))
            return _json(reply.body) if reply.code == 200 else {}

        # -- every test first (no short circuit: the commands are the same on every pass) --
        seal1 = parse_seal_status(run("ops", seal_status_cmd("bao1"), timeout=20))
        unit1 = parse_unit(run("bao1", unit_cmd(SERVICE)))
        audit1 = parse_audit_probe(run("bao1", audit_probe_cmd("bao1", d.audit_nonce), timeout=30))
        kv = probe("kv", {"mount": d.kv_mount, "path": d.kv_path})
        policies = probe("policies", {
            "auth": AUTH_USERPASS, "mount": d.team_mount,
            "users": {"reader": {"name": d.reader, "password": d.reader_password},
                      "writer": {"name": d.writer, "password": d.writer_password}},
            "allowed": f"{d.team}/app", "list": d.team, "restricted": f"{d.team}/{d.restricted}/report",
            "other": f"{d.other_team}/app", "probe": f"{d.team}/sre-probe-{d.audit_nonce}",
            "probe_other": f"{d.other_team}/sre-probe-{d.audit_nonce}",
            "probe_policy": f"sre-probe-{d.audit_nonce}"})
        database = probe("database", {
            "mount": d.db_mount, "connection": d.db_name, "role": d.db_role, "host": "db", "database": d.db_name,
            "table": d.db_table, "admin": d.db_admin, "admin_password": d.db_admin_password})
        approle = probe("approle", {
            "auth": AUTH_APPROLE, "role": d.approle, "policy": d.app_policy, "mount": d.app_mount,
            "path": d.app_secret, "other": f"{d.other_service}/config", "login_address": address(d.ip("bao2"))})
        transit = probe("transit", {
            "mount": d.transit_mount, "key": d.transit_key, "state_key": d.state_key, "policy": d.state_policy,
            "notes_mount": d.notes_mount, "outbox": OUTBOX})
        pki = probe("pki", {"mount": d.pki_mount, "role": d.pki_role})
        app_unit = parse_unit(run("app", unit_cmd(APP_UNIT)))
        app_modes = parse_file_modes(run("app", file_modes_cmd([ROLE_ID_FILE, SECRET_ID_FILE])))
        app_scan = parse_files_holding(run("app", files_holding_cmd(SCAN_DIRS, {"old": d.api_key_old,
                                                                              "new": d.api_key}), timeout=90))
        app_status = page("/status")
        app_proof = page(f"/proof?nonce={d.proof_nonce}")
        raw_state = parse_raw_state(run("ops", raw_state_cmd(RELEASE_DIR, files=(STATE_FILE,))))
        served = parse_served_certificate(run("ops", served_certificate_cmd(
            "app", DEFAULT_TLS_PORT, d.fqdn, f"{address('bao2')}/v1/{d.pki_mount}/ca/pem"), timeout=30))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("OpenBao: this session"),
            hash="d8b15dca8c3fcc54",
            description=tr("""
Five machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `ops` | {ops} | your workstation: `bao`, `tofu`, `jq`, `curl`, the `mariadb` client. Parts 2 to 6 and the bonus are done from here |
| `bao1` | {bao1} | an OpenBao server **to bring up** (part 1): installed, not configured |
| `bao2` | {bao2} | the OpenBao server of the company, **running**: you administer it through its API, and have no terminal on it |
| `db` | {db} | a MariaDB server with the database `{db_name}` |
| `app` | {app} | the server of the application `{service}` (service `lab-app`, port {app_port}) |

**Your access.**

- On `ops`, the variable `BAO_ADDR` names `bao2` (`{bao2_addr}`) and you are logged in with a token of
  **operator**: `bao token lookup` shows it. It may do everything on `bao2` except sealing it and a few
  operations reserved to its root token. If you replace it with `bao login`, here it is again: `{token}`.
- On `bao1`, `BAO_ADDR` names `bao1` (`{bao1_addr}`).
- A new shell that lacks the variable: `export BAO_ADDR=...` with the address above.
- Every machine trusts the authority that signed the certificates of both servers: no option is needed for
  TLS.
- From `ops`, `ssh app` opens a root shell on `app` without a password.

**The values of your session.**

| part | values |
|---|---|
| 1 | {shares} key shares, threshold {threshold}; certificate `{cert1}`, key `{key1}`; audit file `{audit}` |
| 2 | mount `{kv_mount}`, secret `{kv_path}`: user `{kv_user}`, leaked password `{kv_leaked}`, right password `{kv_password}`; at most {max_versions} versions, owner `{owner}`. Given: secret `{archive_path}` of the mount `{archive_mount}` |
| 3 | mount `{team_mount}` (given), team `{team}`; users `{reader}` (password `{reader_password}`, tokens of {reader_ttl} minutes) and `{writer}` (password `{writer_password}`, tokens of {writer_ttl} minutes) |
| 4 | mount `{db_mount}`, connection `{db_name}`, role `{db_role}`: accounts of {db_ttl} minutes, {db_max_ttl} at most; administration account of `db`: `{db_admin}`, password `{db_admin_password}` |
| 5 | mount `{app_mount}` (given), secret `{app_secret}`; the new API key `{api_key}`; policy `{app_policy}`, role `{approle}`, tokens of {approle_ttl} minutes |
| 6 | given: mount `{notes_mount}`, secret `{inbox}`. Yours: mount `{transit_mount}`, keys `{transit_key}` and `{state_key}`, policy `{state_policy}`; the text to encrypt: `{plaintext}` |
| bonus | mount `{pki_mount}`, CA `{ca_name}`, role `{pki_role}`: names under `{domain}`, {cert_hours} hours at most; certificate for `{fqdn}` |

**How to work.**

- The names and values above are **imposed**. The parts are independent: do them in any order; a part done
  gives all its points.
- `bao2` holds given mounts beside yours (`bao secrets list`): leave the mounts of the other parts alone.
- The machines have no Internet access; everything needed is installed.

**What the evaluation does.** It asks `bao1` its status from `ops` and reads its unit and its audit file. On
`bao2` it reads what you configured, logs in as each user of part 3 and tries what its token may do, asks the
database engine for an account and tries it on `db` (then revokes it), tries a login with the role of part 5
from another machine than `app`, asks the application to prove that it holds the new key, and checks the
certificate of the bonus. It leaves nothing behind.
""").format(net=d.nets.lan, ops=d.ip("ops"), bao1=d.ip("bao1"), bao2=d.ip("bao2"), db=d.ip("db"), app=d.ip("app"),
            db_name=d.db_name, service=d.service, app_port=DEFAULT_PORT, bao1_addr=address("bao1"),
            bao2_addr=address("bao2"), token=d.operator_token, shares=d.shares, threshold=d.threshold,
            cert1=tls_files("bao1")[0], key1=tls_files("bao1")[1], audit=AUDIT_FILE, kv_mount=d.kv_mount,
            kv_path=d.kv_path, kv_user=d.kv_user, kv_leaked=d.kv_leaked, kv_password=d.kv_password,
            max_versions=d.max_versions, owner=d.owner, archive_path=d.archive_path,
            archive_mount=d.archive_mount, team_mount=d.team_mount, team=d.team, reader=d.reader,
            reader_password=d.reader_password, reader_ttl=d.reader_ttl, writer=d.writer,
            writer_password=d.writer_password, writer_ttl=d.writer_ttl, db_mount=d.db_mount, db_role=d.db_role,
            db_ttl=d.db_ttl, db_max_ttl=d.db_max_ttl, db_admin=d.db_admin, db_admin_password=d.db_admin_password,
            app_mount=d.app_mount, app_secret=d.app_secret, api_key=d.api_key, app_policy=d.app_policy,
            approle=d.approle, approle_ttl=d.approle_ttl, notes_mount=d.notes_mount, inbox=INBOX,
            transit_mount=d.transit_mount, transit_key=d.transit_key, state_key=d.state_key,
            state_policy=d.state_policy, plaintext=d.plaintext, pki_mount=d.pki_mount, ca_name=d.ca_name,
            pki_role=d.pki_role, domain=d.domain, cert_hours=d.cert_hours, fqdn=d.fqdn)
            + instructor(tr("""
**For the instructor.** Every question ends with its solution, a script to run on the machine it names.
`final` applies every part and the bonus (100 + 6, the two typed answers through the cheat answers);
`solve_part1` to `solve_part6` and `solve_bonus_pki` apply one part each. `initial` initialised `bao2` with a
static seal (it opens by itself at each start): its root token is in `{root_token}` on `bao2`, a machine the
students cannot open, with the grader's tool `{probe}`; what `initial` did there is in `{log}`. The code word
of part 2 is `{code_word}` (version {deleted} of the given secret, deleted), the message of part 6
`{message}`. The solve states keep the unseal keys and the root token of `bao1` in `{init_file}` on `bao1`.
""").format(root_token=ROOT_TOKEN_FILE, probe=PROBE_PATH, log=SETUP_LOG, code_word=d.code_word,
            deleted=d.archive_deleted, message=d.message, init_file=INIT_FILE)),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A server"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A server from nothing"),
            hash="8fdd4492ccfaa549",
            description=tr("""
Section @@ref:server@@. On `bao1` OpenBao is installed and nothing more: its configuration file `{config}` is
empty and its service is stopped. Bring the server up:

1. write the configuration: the storage `raft` in `/opt/openbao/data`, a listener on port 8200 of every
   address with the certificate `{cert}` and its key `{key}` (given), and a file audit device that writes
   `{audit}`;
2. start the service `openbao`, and make it start with the machine;
3. initialise the server with **{shares}** key shares and a threshold of **{threshold}**. Keep what the
   command prints: nobody can show it to you again;
4. unseal the server.

Check from `ops`: `BAO_ADDR={addr} bao status` answers `Sealed false`, with {shares} shares and a threshold
of {threshold}, without any complaint about the certificate.
""").format(config=CONFIG_FILE, cert=tls_files("bao1")[0], key=tls_files("bao1")[1], audit=AUDIT_FILE,
            shares=d.shares, threshold=d.threshold, addr=address("bao1"))
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ has a complete configuration file, the commands of the initialisation and
of the unseal, and what an audit device needs before the server starts.
"""))
            + hint(tr("""
**Hint 2.**

- The configuration of the section fits `bao1` once `NAME` is replaced by `bao1`.
- The directory of the audit file does not exist: create it and give it to the account `openbao` **before**
  you start the service. Without it the service starts, and every request is refused once the server is
  unsealed (`journalctl -u openbao` says why).
- `systemctl enable --now openbao` starts the service and enables it.
- `bao operator init` takes the two numbers as `-key-shares` and `-key-threshold`. With `-format=json` and a
  redirection, the keys land in a file; without, copy them from the screen.
- `bao operator unseal` must be run once per key, with as many **different** keys as the threshold;
  `bao status` shows the progress.
- The server is sealed again after each restart of the service.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bao1`:

```
{code}
```

The file `{init_file}` then holds the unseal keys and the root token of `bao1`.
""").format(code=_script(sol_part1(d)), init_file=INIT_FILE), level=3)
            + instructor(tr("""
**Solution.** On `bao1`:
{code}
`bao status` first answers `Initialized false`, `Sealed true`; after the last `unseal`, `Sealed false`,
`Total Shares {shares}`, `Threshold {threshold}`. Without the directory of the audit file the service is
active and the server refuses every request once unsealed.
""").format(code=_code(sol_part1(d)), shares=d.shares, threshold=d.threshold)),
        )
        self.add_grade_element(title=no_tr("server_service"), max_grade=3, grade_part=part1,
                               grade=3 * int(unit1.active and unit1.enabled and unit1.user == ACCOUNT),
                               description=tr("the service runs as the account openbao and is enabled"))
        self.add_grade_element(title=no_tr("server_tls"), max_grade=3, grade_part=part1,
                               grade=3 * int(seal1.storage_type == "raft"),
                               description=tr("from ops the server answers over TLS with its certificate, on a raft "
                                              "storage"))
        self.add_grade_element(title=no_tr("server_initialised"), max_grade=3, grade_part=part1,
                               grade=3 * int(seal1.type == "shamir" and seal1.shares == d.shares
                                             and seal1.threshold == d.threshold),
                               description=tr("initialised with the key shares and the threshold asked"))
        self.add_grade_element(title=no_tr("server_unsealed"), max_grade=2, grade_part=part1,
                               grade=2 * int(seal1.unsealed),
                               description=tr("the server is unsealed"))
        self.add_grade_element(title=no_tr("server_audit"), max_grade=3, grade_part=part1,
                               grade=3 * int(seal1.unsealed and (audit1 or 0) >= 1),
                               description=tr("a request made now is written in the audit file"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Key-value secrets"))
        q2_answers = {"code_word": d.code_word}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Secrets and their versions"),
            hash="818442e11c410d1f",
            description=tr("""
Section @@ref:kv@@. On `bao2`, from `ops`:

1. Mount a KV engine, version 2, at `{mount}`.
2. A colleague wrote the secret `{path}` there with `user={user}` and the password `{leaked}`, then learnt
   that this password had leaked. Reproduce the story: write the secret with that password (version 1), then
   again with the right password `{password}` (and the same user).
3. Version 1 must not be readable any more by anybody, **for good**; the current version stays.
4. The secret keeps at most **{max_versions}** versions, and its metadata say `owner={owner}`.
5. Elsewhere on `bao2`, the mount `{archive_mount}` (given) holds a secret `{archive_path}`. One of its
   versions was deleted; it holds a code word. Read it and type it below.
""").format(mount=d.kv_mount, path=d.kv_path, user=d.kv_user, leaked=d.kv_leaked, password=d.kv_password,
            max_versions=d.max_versions, owner=d.owner, archive_mount=d.archive_mount,
            archive_path=d.archive_path)
            + hint(tr("""
**Hint 1.** Section @@ref:kv@@: the commands that write and read a secret and its versions, the table of the
three ways to remove, and what `bao kv metadata` shows and sets.
"""))
            + hint(tr("""
**Hint 2.**

- `bao secrets enable` takes the path of the mount and the version of the KV engine.
- Each `bao kv put` makes a new version and must give **every** key of the secret.
- Only one of the three ways to remove erases the data of one version and leaves the others.
- `bao kv metadata put` sets the maximum number of versions and the custom metadata.
- For the given secret, `bao kv metadata get` shows which version has a `deletion_time`. A deleted version is
  not read, but it can be brought back.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The last command shows the code word, in the field `note`.
""").format(code=_script(sol_part2(d))), level=3)
            + instructor(tr("""
**Solution.** On `ops`:
{code}
The code word is `{code_word}`: version {deleted} of `{archive_path}` was deleted (not destroyed), and
`undelete` makes it readable again. After `destroy`, `bao kv metadata get` shows `destroyed true` for
version 1 of `{path}`.
""").format(code=_code(sol_part2(d)), code_word=d.code_word, deleted=d.archive_deleted,
            archive_path=d.archive_path, path=d.kv_path))
            + tr("""
**Questions.**

- the code word of the deleted version: @@{code_word:[0-9A-Za-z._-]*}@@
"""),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        kv_readable = kv.status("current", "status") == 200
        self.add_grade_element(title=no_tr("kv_mount"), max_grade=2, grade_part=part2,
                               grade=2 * int(kv.at("mount", "type") == "kv" and kv.at("mount", "version") == "2"),
                               description=tr("a KV version 2 engine at the path asked"))
        self.add_grade_element(title=no_tr("kv_secret"), max_grade=3, grade_part=part2,
                               grade=3 * int(kv.at("current", "data", default={})
                                             == {"user": d.kv_user, "password": d.kv_password}),
                               description=tr("the current version of the secret holds the user and the right "
                                              "password"))
        self.add_grade_element(title=no_tr("kv_destroyed"), max_grade=3, grade_part=part2,
                               grade=3 * int(kv_readable
                                             and kv.at("metadata", "versions", "1", "destroyed") is True
                                             and not kv.at("first", "data", default={})),
                               description=tr("version 1 is destroyed, the current version is still read"))
        self.add_grade_element(title=no_tr("kv_metadata"), max_grade=3, grade_part=part2,
                               grade=3 * int(kv.at("metadata", "max_versions") == d.max_versions
                                             and kv.at("metadata", "custom_metadata", "owner") == d.owner),
                               description=tr("the maximum number of versions and the owner in the metadata"))
        self.add_grade_element(title=no_tr("kv_code_word"), max_grade=3, grade_part=part2,
                               grade=3 * int(_norm(q2.get("code_word")) == d.code_word),
                               description=tr("the code word of the deleted version"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Policies"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Who may read what"),
            hash="fceac3ad59d51559",
            description=tr("""
Section @@ref:policies@@. The KV mount `{mount}` (given) holds the secrets of several teams, each under the
name of its team: `{team}/app`, `{team}/mail`, `{team}/{restricted}/report`, `{other}/app`... Two members of
the team `{team}` must get an access, each with a password:

| user | password | may | tokens of |
|---|---|---|---|
| `{reader}` | `{reader_password}` | read and list the secrets of `{team}`, **except** everything under `{team}/{restricted}/`; write nothing | {reader_ttl} minutes |
| `{writer}` | `{writer_password}` | read, list, create and change the secrets of `{team}` | {writer_ttl} minutes |

Neither of them may read or write anything of another team, nor administer the server.

1. Write two policies, `{read_policy}` and `{write_policy}`.
2. Enable the method `userpass` (at its default path) and create the two users, each with its policy and the
   lifetime of its tokens.
3. Check by logging in as each of them.
""").format(mount=d.team_mount, team=d.team, restricted=d.restricted, other=d.other_team, reader=d.reader,
            reader_password=d.reader_password, reader_ttl=d.reader_ttl, writer=d.writer,
            writer_password=d.writer_password, writer_ttl=d.writer_ttl, read_policy=d.read_policy,
            write_policy=d.write_policy)
            + hint(tr("""
**Hint 1.** Section @@ref:policies@@ shows a policy of the same shape, the table of the capabilities, and the
commands that create a user and log in as one. The end of section @@ref:kv@@ says under which paths a KV
version 2 mount is read and listed.
"""))
            + hint(tr("""
**Hint 2.**

- A policy names the paths of the **API**: for this mount, the secrets are under `{mount}/data/...` and the
  lists under `{mount}/metadata/...`. A policy on `{mount}/{team}/*` allows nothing.
- The reader needs `read` on the data of its team and `list` on its metadata; the exception is a third path,
  more specific, with `deny`.
- `bao kv put` creates or updates: the writer needs both capabilities, and `read`.
- The policy and the lifetime of the tokens of a user are the parameters `token_policies` and `token_ttl`
  of the user.
- To test: `bao login -method=userpass -no-store username=NAME` prints a token without replacing yours; run
  one command with it as `BAO_TOKEN=... bao kv get ...`.
""").format(mount=d.team_mount, team=d.team), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The last command logs in as `{reader}` and prints its token, with its policies and its duration.
""").format(code=_script(sol_part3(d)), reader=d.reader), level=3)
            + instructor(tr("""
**Solution.** On `ops`:
{code}
With the token of `{reader}`: `bao kv get -mount={mount} {team}/app` answers, `{team}/{restricted}/report`
and `{other}/app` are refused (`permission denied`), and so is a `bao kv put`. The evaluation logs in as
both users and tries these requests; the secret it writes as `{writer}` is removed.
""").format(code=_code(sol_part3(d)), reader=d.reader, writer=d.writer, mount=d.team_mount, team=d.team,
            restricted=d.restricted, other=d.other_team)),
        )

        def user(role, key, default=0):
            return policies.at("users", role, key, default=default)

        def logged(role, policy, minutes):
            # a login that failed has neither policies nor a duration
            return without_default(user(role, "policies", [])) == [policy] and user(role, "ttl") == minutes * 60

        reader_in = logged("reader", d.read_policy, d.reader_ttl)
        writer_in = logged("writer", d.write_policy, d.writer_ttl)
        reader_reads = reader_in and user("reader", "read") == 200 and user("reader", "list") == 200
        writer_writes = writer_in and user("writer", "write") == 200 and user("writer", "read") == 200
        self.add_grade_element(title=no_tr("policies_reader_login"), max_grade=3, grade_part=part3,
                               grade=3 * int(reader_in),
                               description=tr("the reader logs in: its policy alone, tokens of the duration asked"))
        self.add_grade_element(title=no_tr("policies_writer_login"), max_grade=3, grade_part=part3,
                               grade=3 * int(writer_in),
                               description=tr("the writer logs in: its policy alone, tokens of the duration asked"))
        self.add_grade_element(title=no_tr("policies_reader_reads"), max_grade=3, grade_part=part3,
                               grade=3 * int(reader_reads),
                               description=tr("the reader reads and lists the secrets of its team"))
        self.add_grade_element(title=no_tr("policies_reader_refused"), max_grade=4, grade_part=part3,
                               grade=4 * int(reader_reads and user("reader", "restricted") == 403
                                             and user("reader", "other") == 403 and user("reader", "write") == 403),
                               description=tr("the reader is refused the restricted secrets, the other team and "
                                              "any write"))
        self.add_grade_element(title=no_tr("policies_writer_writes"), max_grade=3, grade_part=part3,
                               grade=3 * int(writer_writes),
                               description=tr("the writer reads and writes the secrets of its team"))
        self.add_grade_element(title=no_tr("policies_limited"), max_grade=2, grade_part=part3,
                               grade=2 * int(reader_reads and writer_writes
                                             and user("writer", "other") == 403
                                             and user("writer", "write_other") == 403
                                             and all(user(role, key) == 403 for role in ("reader", "writer")
                                                     for key in ("mounts", "policy_write"))),
                               description=tr("the writer is refused the other team; neither user administers the "
                                              "server"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Database accounts on demand"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Database accounts on demand"),
            hash="d1242b84a4d570cc",
            description=tr("""
Section @@ref:database@@. The MariaDB server of `db` holds the database `{db_name}` (table `{table}`). Until now
every program used the administration account `{admin}` with its password `{password}`. Make OpenBao hand out
accounts instead:

1. Mount a database engine at `{mount}`, with a connection `{db_name}` to the server of `db` (port {port}) as
   `{admin}`.
2. Create the role `{role}`: accounts that may **read** the database `{db_name}` and nothing else, valid
   **{ttl} minutes**, {max_ttl} at most.
3. Ask for credentials and try them from `ops`: `mariadb -h db -u NAME -p` then `SELECT * FROM {table};`.
4. Once this works, make OpenBao the only one that knows the password of `{admin}`: the password above must
   no longer be accepted by `db`.
""").format(db_name=d.db_name, table=table, admin=d.db_admin, password=d.db_admin_password, mount=d.db_mount,
            port=DB_PORT, role=d.db_role, ttl=d.db_ttl, max_ttl=d.db_max_ttl)
            + hint(tr("""
**Hint 1.** Section @@ref:database@@ follows the same order: the connection, the role, the credentials and
their lease, then the password of the administration account.
"""))
            + hint(tr("""
**Hint 2.**

- The connection is written at `{mount}/config/{db_name}`, with the plug-in for MariaDB, the URL of the
  section where `HOST` is `db`, the name and the password of `{admin}`, and the role in `allowed_roles`.
- The role is written at `{mount}/roles/{role}`: `db_name` is the name of the connection, the lifetimes are
  `default_ttl` and `max_ttl`, and the SQL of `creation_statements` grants `SELECT` on `{db_name}.*`.
- `bao read {mount}/creds/{role}` creates an account. On `db`, `SELECT user FROM mysql.user;` (as root, with
  `mariadb`) lists the accounts: you see it appear, and disappear when its lease ends or is revoked.
- The last step is one write, on the path `rotate-root` of the connection. Run it **after** the connection
  works: the password of the sheet is refused afterwards.
""").format(mount=d.db_mount, db_name=d.db_name, admin=d.db_admin, role=d.db_role), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The last command answers a `username` and a `password` to try with `mariadb -h db -u ... -p`.
""").format(code=_script(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.** On `ops`:
{code}
`bao read {mount}/creds/{role}` answers a `lease_duration` of {ttl}m and an account `v-...`; with it, `SELECT`
works and `INSERT` answers `ERROR 1142 ... command denied`. After `rotate-root`, `mariadb -h db -u {admin} -p`
with the password of the sheet answers `ERROR 1045 ... Access denied`. At each evaluation the grader asks for
an account, tries it, and revokes its lease: the account is dropped.
""").format(code=_code(sol_part4(d)), mount=d.db_mount, role=d.db_role, ttl=d.db_ttl, admin=d.db_admin)),
        )
        issued = database.at("mount", "type") == "database" and database.status("creds", "status") == 200
        selects = issued and database.at("select", "rc") == 0
        self.add_grade_element(title=no_tr("database_mount"), max_grade=2, grade_part=part4,
                               grade=2 * int(database.at("mount", "type") == "database"),
                               description=tr("a database engine at the path asked"))
        self.add_grade_element(title=no_tr("database_connection"), max_grade=3, grade_part=part4,
                               grade=3 * int(issued and database.status("config", "status") == 200),
                               description=tr("the connection asked exists and works: credentials are issued"))
        self.add_grade_element(title=no_tr("database_ttl"), max_grade=3, grade_part=part4,
                               grade=3 * int(issued and database.at("creds", "ttl") == d.db_ttl * 60
                                             and seconds(database.at("role", "max_ttl")) == d.db_max_ttl * 60),
                               description=tr("the accounts live the duration asked, with the maximum asked"))
        self.add_grade_element(title=no_tr("database_select"), max_grade=3, grade_part=part4,
                               grade=3 * int(selects),
                               description=tr("an account of the role reads the database"))
        self.add_grade_element(title=no_tr("database_read_only"), max_grade=3, grade_part=part4,
                               grade=3 * int(selects and database.at("insert", "errno") == 1142),
                               description=tr("an account of the role cannot write"))
        self.add_grade_element(title=no_tr("database_revoked"), max_grade=2, grade_part=part4,
                               grade=2 * int(selects and database.at("after_revoke", "errno") in ACCESS_DENIED),
                               description=tr("once its lease is revoked, the account is gone"))
        self.add_grade_element(title=no_tr("database_root_rotated"), max_grade=2, grade_part=part4,
                               grade=2 * int(issued and database.at("sheet_password", "errno") in ACCESS_DENIED),
                               description=tr("the password of the sheet is refused, and OpenBao still issues "
                                              "accounts"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — The identity of an application"))
        self.question_dummy(
            section=self.section(0),
            title=tr("An application without a secret on disk"),
            hash="ec4d42d997266b25",
            description=tr("""
Section @@ref:approle@@. On `app`, the application `{service}` (service `lab-app`) has its API key written in
`{env}`. That key is burnt. The new one is `{api_key}`, and it must **never be written on `app`**: the
application will ask OpenBao for it.

1. On `bao2`, write the new key in the KV mount `{mount}` (given), secret `{secret}`, key `{key}`.
2. Write a policy `{policy}` that allows reading that secret, and nothing else.
3. Enable the method `approle` (at its default path) and create the role `{role}`: the policy `{policy}`,
   tokens of **{ttl} minutes**, and secret-ids and tokens usable **only from the address of `app`**
   (`{cidr}`).
4. On `app`, put the role-id in `{role_id}` and a secret-id in `{secret_id}`: files that only the account
   `{user}` reads. Replace the key in `{env}` by the settings that name OpenBao (the table of the section),
   and restart the service.

Check from `ops`: `curl http://app:{port}/status` answers `"source": "openbao"` and `"ready": true`. At the
end no file of `app` holds the new key, nor the old one.
""").format(service=d.service, env=APP_ENV, api_key=d.api_key, mount=d.app_mount, secret=d.app_secret,
            key=SECRET_KEY, policy=d.app_policy, role=d.approle, ttl=d.approle_ttl, cidr=d.app_cidr,
            role_id=ROLE_ID_FILE, secret_id=SECRET_ID_FILE, user=APP_USER, port=DEFAULT_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:approle@@: the commands of the role and of its two identifiers, the two parameters
that bind them to an address, and the table of the settings of the application. The policy is written as in
section @@ref:policies@@.
"""))
            + hint(tr("""
**Hint 2.**

- The policy needs one path, with `read`: the secret as the API names it, `{mount}/data/{service}/*`.
- The role takes `token_policies`, `token_ttl`, and the two `..._bound_cidrs` parameters with `{cidr}`.
- The role-id is read, the secret-id is generated by a write; `-field=` gives the value alone. From `ops`,
  `... | ssh app 'umask 077; cat > FILE'` writes it on `app` without showing it, then `chown {user}:` gives
  the file to the service.
- In `{env}`: remove the line `API_KEY`, add `BAO_ADDR`, `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE`,
  `BAO_SECRET_MOUNT` and `BAO_SECRET_PATH`, then `systemctl restart lab-app`.
- `"ready": false` in the status: its field `error` is the answer of OpenBao. A login tried from `ops` with
  the two identifiers is refused: this is what the binding to the address is for.
""").format(mount=d.app_mount, service=d.service, cidr=d.app_cidr, user=APP_USER, env=APP_ENV), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The last command must answer `"source": "openbao"` and `"ready": true`.
""").format(code=_script(sol_part5(d))), level=3)
            + instructor(tr("""
**Solution.** On `ops` (the files of `app` are written through SSH):
{code}
`curl http://app:{port}/status` answers `"source": "openbao"`, `"role": "{role}"`, `"ready": true`. The
evaluation asks the application for an HMAC of a nonce with its key, generates a secret-id and tries it from
`bao2` (refused: `unauthorized by CIDR restrictions`, then destroyed), and searches the key, old and new, in
the files of `app` under {dirs}.
""").format(code=_code(sol_part5(d)), port=DEFAULT_PORT, role=d.approle, dirs=", ".join(f"`{p}`" for p in SCAN_DIRS))),
        )
        foreign_status = approle.at("foreign_login", "login")
        # the role is what the application read of its own token: only a login through OpenBao gives one
        from_openbao = app_unit.active and app_status.get("ready") is True and app_status.get("role") == d.approle
        self.add_grade_element(title=no_tr("approle_secret"), max_grade=2, grade_part=part5,
                               grade=2 * int(approle.at("secret", "data", SECRET_KEY) == d.api_key),
                               description=tr("the new key is in the secret of the application"))
        self.add_grade_element(title=no_tr("approle_policy"), max_grade=3, grade_part=part5,
                               grade=3 * int(approle.at("policy", "capabilities") == ["read"]
                                             and approle.at("policy", "other") == 403
                                             and approle.at("policy", "mounts") == 403),
                               description=tr("the policy allows reading that secret and nothing else"))
        self.add_grade_element(title=no_tr("approle_role"), max_grade=4, grade_part=part5,
                               grade=4 * int(without_default(approle.at("role", "token_policies")) == [d.app_policy]
                                             and seconds(approle.at("role", "token_ttl")) == d.approle_ttl * 60
                                             and networks(approle.at("role", "secret_id_bound_cidrs")) == [d.app_cidr]
                                             and networks(approle.at("role", "token_bound_cidrs")) == [d.app_cidr]),
                               description=tr("the role: its policy, the duration of its tokens, bound to the address "
                                              "of app"))
        self.add_grade_element(title=no_tr("approle_foreign_login"), max_grade=2, grade_part=part5,
                               grade=2 * int(isinstance(foreign_status, int) and foreign_status >= 400),
                               description=tr("a login with the role from another machine is refused"))
        self.add_grade_element(title=no_tr("approle_application"), max_grade=4, grade_part=part5,
                               grade=4 * int(from_openbao
                                             and app_proof.get("proof") == proof_of(d.api_key, d.proof_nonce)),
                               description=tr("the application logged in with the role and holds the new key"))
        self.add_grade_element(title=no_tr("approle_no_secret_on_disk"), max_grade=3, grade_part=part5,
                               grade=3 * int(from_openbao and app_scan == {}
                                             and all(path in app_modes and app_modes[path][0] & 0o077 == 0
                                                     for path in (ROLE_ID_FILE, SECRET_ID_FILE))),
                               description=tr("no file of app holds the key, and only their owner reads the two "
                                              "identifiers"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Encryption as a service"))
        q6_answers = {"message": d.message}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Encryption as a service"),
            hash="cbff8d3ba5bb9256",
            description=tr("""
Section @@ref:transit@@. On `bao2`, from `ops`:

1. **A message.** The secret `{inbox}` of the KV mount `{notes}` (given) holds a ciphertext, and says which
   transit mount and which key made it. Decrypt it, and type the message below.
2. **A key of your own.** Mount a transit engine at `{mount}` and create the key `{key}`. Rotate it once, and
   forbid decryption with its version 1. Encrypt the text `{plaintext}` with the key and write the ciphertext
   in the secret `{outbox}` of the mount `{notes}`, under the key `ciphertext`.
3. **The state of an OpenTofu project.** The project of `{dir}` on `ops` is applied; its state is in clear.
   Create a second key, `{state_key}`, in your mount, and a policy `{policy}` that allows what OpenTofu needs
   on that key and nothing else. Add the encryption to the project (in a new file `{file}`), and apply
   **with a token that has this policy only**.
""").format(inbox=INBOX, notes=d.notes_mount, mount=d.transit_mount, key=d.transit_key, plaintext=d.plaintext,
            outbox=OUTBOX, dir=RELEASE_DIR, state_key=d.state_key, policy=d.state_policy, file=ENCRYPTION_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:transit@@, in the order of the three steps: encrypting and decrypting, the rotation
and the minimum version, then the block that encrypts an OpenTofu state and the two paths its token needs.
"""))
            + hint(tr("""
**Hint 2.**

- `bao kv get -mount={notes} {inbox}` shows the ciphertext and the names of the mount and of the key. The
  answer of `decrypt` is in base64.
- The plaintext you encrypt must be given in base64 too. Encrypt **after** the rotation: the ciphertext must
  start with `vault:v2:`, otherwise the key refuses to read it once version 1 is forbidden.
- The minimum version is a setting of the key, written on its path `config`.
- The policy has two paths with `update`: the data key and the decryption, both for `{state_key}`.
- `bao token create -policy=... -no-default-policy -field=token` prints a token with that policy alone; give
  it to OpenTofu in `BAO_TOKEN` for the `tofu apply`, and remove it from your shell afterwards (`unset`),
  otherwise your next `bao` commands use it.
- After the `apply`, `jq keys terraform.tfstate` shows `encrypted_data` and no resource.
""").format(notes=d.notes_mount, inbox=INBOX, state_key=d.state_key), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The third line prints the message.
""").format(code=_script(sol_part6(d))), level=3)
            + instructor(tr("""
**Solution.** On `ops`:
{code}
The message is `{message}`. The ciphertext written in `{outbox}` starts with `vault:v2:`; `tofu apply` reports
no change and writes the state encrypted (`encrypted_data`, `encryption_version`, `meta`, where the data key
encrypted by `{state_key}` is kept). The evaluation decrypts the ciphertext of `{outbox}`, asks what a token of
the policy `{policy}` may do, and reads in the audit file of `bao2` the policies of the tokens that asked a
data key of `{state_key}`: one of them must have held `{policy}` alone.
""").format(code=_code(sol_part6(d)), message=d.message, outbox=OUTBOX, state_key=d.state_key,
            policy=d.state_policy))
            + tr("""
**Questions.**

- the message of the given ciphertext: @@{message:[0-9A-Za-z._-]*}@@
"""),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        # the oldest version that still decrypts: 2 or more says the key was rotated and its version 1 closed
        key_minimum = transit.at("key", "min_decryption_version", default=0)
        key_minimum = key_minimum if isinstance(key_minimum, int) else 0
        rotated = transit.at("mount", "type") == "transit" and key_minimum >= 2
        state_file = raw_state.get(STATE_FILE)
        state_encrypted = (state_file is not None and state_file.key_provider("openbao")
                           and transit.status("state_key", "status") == 200)
        caps = transit.at("policy", "capabilities", default={})
        caps = caps if isinstance(caps, dict) else {}
        policy_limited = ("update" in caps.get("datakey", []) and "update" in caps.get("decrypt", [])
                          and all(caps.get(name) == ["deny"]
                                  for name in ("other_key", "manage", "rotate", "mounts", "policies")))
        audit_policies = transit.at("audit", default=[])
        used_limited = any(without_default(entry) == [d.state_policy]
                           for entry in (audit_policies if isinstance(audit_policies, list) else []))
        self.add_grade_element(title=no_tr("transit_message"), max_grade=3, grade_part=part6,
                               grade=3 * int(_norm(q6.get("message")) == d.message),
                               description=tr("the message of the given ciphertext"))
        self.add_grade_element(title=no_tr("transit_key_rotated"), max_grade=3, grade_part=part6,
                               grade=3 * int(rotated),
                               description=tr("the key exists, was rotated, and its version 1 no longer decrypts"))
        self.add_grade_element(title=no_tr("transit_ciphertext"), max_grade=3, grade_part=part6,
                               grade=3 * int(rotated and transit.at("outbox", "plaintext") == d.plaintext),
                               description=tr("the ciphertext stored is the text asked, encrypted by the rotated key"))
        self.add_grade_element(title=no_tr("transit_state_encrypted"), max_grade=3, grade_part=part6,
                               grade=3 * int(state_encrypted),
                               description=tr("the state of the project is encrypted with a key of OpenBao"))
        self.add_grade_element(title=no_tr("transit_policy"), max_grade=3, grade_part=part6,
                               grade=3 * int(policy_limited),
                               description=tr("the policy allows the data key and the decryption of the state key, "
                                              "and nothing else"))
        self.add_grade_element(title=no_tr("transit_limited_token"), max_grade=3, grade_part=part6,
                               grade=3 * int(state_encrypted and policy_limited and used_limited),
                               description=tr("the data key of the state was asked by a token with that policy "
                                              "alone"))

        # -- bonus ----------------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus_pki"), tr("Bonus — Certificates on demand"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: certificates on demand"),
            hash="db01e921e38aa378",
            description=tr("""
Section @@ref:pki@@. On `app`, a second service, `lab-portal`, serves a page over TLS on port {port}. It is
stopped: it has no certificate. It reads its certificate in `{cert}` and its key in `{key}`, as the account
`{user}`.

1. On `bao2`, mount a PKI engine at `{mount}` and generate its CA, with the name `{ca_name}`.
2. Create the role `{role}`: names **under `{domain}`** only, certificates of **{hours} hours** at most.
3. Issue a certificate for `{fqdn}`, install it with its key on `app`, then enable and start `lab-portal`.

Check from `ops`, with the CA of your mount as the only trusted authority:
`curl -s https://bao2:8200/v1/{mount}/ca/pem > ca.pem` then `curl --cacert ca.pem https://{fqdn}:{port}/`
(the name `{fqdn}` is known to every machine).
""").format(port=DEFAULT_TLS_PORT, cert=PORTAL_CERT, key=PORTAL_KEY, user=APP_USER, mount=d.pki_mount,
            ca_name=d.ca_name, role=d.pki_role, domain=d.domain, hours=d.cert_hours, fqdn=d.fqdn)
            + hint(tr("""
**Hint 1.** Section @@ref:pki@@ has the five commands, in order: the mount, its longest lifetime, the CA, a
role, a certificate.
"""))
            + hint(tr("""
**Hint 2.**

- The role takes `allowed_domains`, `allow_subdomains=true` and `max_ttl`.
- `issue` answers the certificate and its private key together, once: use `-format=json` and keep the
  answer in a file until both are installed, then remove it.
- The key must be readable by `{user}` and by nobody else.
- `systemctl status lab-portal` says why the service does not start when a file is missing or when the key
  does not match the certificate.
""").format(user=APP_USER), level=2)
            + hint(tr("""
**Hint 3.** On `ops`:

```
{code}
```

The last command must answer `"tls": true`.
""").format(code=_script(sol_bonus_pki(d))), level=3)
            + instructor(tr("""
**Solution.** On `ops`:
{code}
The evaluation reads the CA and the role on `bao2`, and from `ops` checks the certificate that `app` presents
on port {port} against `{mount}/ca/pem`: the chain, the name `{fqdn}`, and a lifetime of {hours} hours at most.
""").format(code=_code(sol_bonus_pki(d)), port=DEFAULT_TLS_PORT, mount=d.pki_mount, fqdn=d.fqdn,
            hours=d.cert_hours)),
        )
        # the certificate the mount publishes at ca/pem, which only a PKI engine with an authority answers
        ca_ok = f"CN={d.ca_name}" in str(pki.at("ca", "subject", default="")).replace("\\", "")
        role_ok = (pki.at("role", "allowed_domains") == [d.domain]
                   and pki.at("role", "allow_subdomains") is True and pki.at("role", "allow_any_name") is not True
                   and seconds(pki.at("role", "max_ttl")) == d.cert_hours * 3600)
        lifetime = served.lifetime_hours or 0
        self.add_grade_element(title=no_tr("pki_ca"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(ca_ok),
                               description=tr("the PKI engine and its CA, with the name asked"))
        self.add_grade_element(title=no_tr("pki_role"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(ca_ok and role_ok),
                               description=tr("the role: the domain and its subdomains, the maximum lifetime"))
        self.add_grade_element(title=no_tr("pki_certificate"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(ca_ok and served.verified and d.fqdn in served.names
                                             and 0 < lifetime <= d.cert_hours + 0.1),
                               description=tr("the portal presents a certificate of that CA for its name, of the "
                                              "lifetime allowed"))


_TRANSLATIONS = {'fr': {
    "OpenBao: a secrets manager": "OpenBao : un gestionnaire de secrets",
    "**Contents**\n": """**Sommaire**
""",
    "Why a secrets manager": "Pourquoi un gestionnaire de secrets",
    """
A **secret** is a value that opens something: a password, an API key, a private key, a token. Applications
need them, and the easy places to put them are all bad:

- in the **code** or in a configuration file kept in git: everybody who reads the repository reads the secret,
  and it stays in the history for ever;
- in an **environment file** on the server: whoever reads the file, a backup of it, or the unit of the
  service has the secret;
- the **same** secret for years, shared by every application and every colleague: nobody knows who used it,
  and changing it means touching everything at once.

A **secrets manager** is a server that keeps the secrets and hands them out:

- they are stored **encrypted**, in one place, and read over TLS by who is **allowed** to: each person and
  each application proves who it is, and a **policy** says what it may read;
- every request is written in an **audit** log: who read what, and when;
- a secret can be **short-lived**: the server creates a database account for one application for ten minutes,
  then removes it. A secret that leaks is then worth little;
- the server can **encrypt for you** without ever giving the key.

**OpenBao** is such a server: the open-source fork of HashiCorp Vault, hosted by the Linux Foundation, with
the same concepts and the same API. Its command is `bao`; the same binary is the server (`bao server`) and the
client that talks to it.
""": """
Un **secret** est une valeur qui ouvre quelque chose : un mot de passe, une clé d'API, une clé privée, un jeton.
Les applications en ont besoin, et les endroits faciles où les mettre sont tous mauvais :

- dans le **code** ou dans un fichier de configuration conservé dans git : quiconque lit le dépôt lit le secret,
  et il reste dans l'historique pour toujours ;
- dans un **fichier d'environnement** sur le serveur : quiconque lit le fichier, une sauvegarde de celui-ci ou
  l'unité du service a le secret ;
- le **même** secret pendant des années, partagé par toutes les applications et tous les collègues : personne ne
  sait qui s'en est servi, et le changer oblige à toucher à tout en même temps.

Un **gestionnaire de secrets** est un serveur qui garde les secrets et les distribue :

- ils sont stockés **chiffrés**, en un seul endroit, et lus en TLS par qui y est **autorisé** : chaque personne
  et chaque application prouve qui elle est, et une **politique** dit ce qu'elle peut lire ;
- chaque requête est écrite dans un journal d'**audit** : qui a lu quoi, et quand ;
- un secret peut avoir une **courte durée de vie** : le serveur crée un compte de base de données pour une
  application, pour dix minutes, puis le supprime. Un secret qui fuit ne vaut alors plus grand-chose ;
- le serveur peut **chiffrer pour vous** sans jamais donner la clé.

**OpenBao** est un tel serveur : le fork open source de HashiCorp Vault, hébergé par la Linux Foundation, avec
les mêmes concepts et la même API. Sa commande est `bao` ; le même binaire est le serveur (`bao server`) et le
client qui lui parle.
""",
    "A server: configuration, initialisation, seal": "Un serveur : configuration, initialisation, sceau",
    """
The Debian package installs the command, an account `openbao`, a unit `openbao.service` (not enabled) and a
configuration file `/etc/openbao/openbao.hcl`. The server needs at least a **storage** and a **listener**:

```
ui = false

api_addr     = "https://NAME:8200"
cluster_addr = "https://NAME:8201"

storage "raft" {
  path    = "/opt/openbao/data"
  node_id = "NAME"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/opt/openbao/tls/NAME.crt"
  tls_key_file  = "/opt/openbao/tls/NAME.key"
}

audit "file" "main" {
  description = "every request and every answer"
  options {
    file_path = "/var/log/openbao/audit.log"
  }
}
```

- `storage "raft"` is the built-in storage: files in a directory the account `openbao` owns. `api_addr` and
  `cluster_addr` are the addresses under which this server is known to its clients and to the other servers
  of a cluster; the raft storage needs them even for one server.
- the `listener` serves the API over **TLS**: the service must be able to read the certificate and the key,
  and the clients must trust the authority that signed the certificate.
- an **audit device** writes one JSON line per request and one per answer, with the path, the address of the
  client and the policies of the token; the tokens and the secrets themselves appear as HMACs, never in
  clear. Even a refused request is written. In OpenBao an audit device is **declared in the configuration
  file**; the directory of its file must exist and belong to `openbao`, otherwise the server starts but
  refuses to work once unsealed. A server that cannot write its audit log answers no request: an audit log
  with holes would be worthless.

The service is started with `systemctl`; its messages are in `journalctl -u openbao`.

**Initialisation.** A new server has an empty storage. `bao operator init` creates the **root key** that
encrypts everything, and prints, once and never again:

- the **unseal keys**: the root key is not written anywhere in clear; it is cut in `-key-shares` pieces
  (Shamir's secret sharing), of which any `-key-threshold` rebuild it. Five shares and a threshold of three:
  five people hold a share each, any three of them can open the server, two cannot;
- the **initial root token**, which may do everything.

```
bao operator init -key-shares=5 -key-threshold=3            # add -format=json to keep the output in a file
bao operator unseal                                         # asks for one unseal key; repeat with other keys
bao status
```

**Sealed, unsealed.** After its start the server is **sealed**: it has its encrypted storage but not the root
key, and answers nothing but its status. Each `bao operator unseal` gives one share; at the threshold the
server is unsealed. `bao status` shows `Initialized`, `Sealed`, the shares and the threshold, and the progress
of an unseal. **A restart seals the server again**: this is why real installations use an *auto-unseal*, where
another key service or a hardware module opens the server (the given server of this lab opens by itself).

The client reads the address of the server in the variable `BAO_ADDR`, and its token in `BAO_TOKEN` or in
the file `~/.vault-token`, where `bao login` writes it.
""": """
Le paquet Debian installe la commande, un compte `openbao`, une unité `openbao.service` (non activée) et un
fichier de configuration `/etc/openbao/openbao.hcl`. Le serveur a besoin au minimum d'un **stockage** et d'un
**listener** :

```
ui = false

api_addr     = "https://NOM:8200"
cluster_addr = "https://NOM:8201"

storage "raft" {
  path    = "/opt/openbao/data"
  node_id = "NOM"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/opt/openbao/tls/NOM.crt"
  tls_key_file  = "/opt/openbao/tls/NOM.key"
}

audit "file" "main" {
  description = "every request and every answer"
  options {
    file_path = "/var/log/openbao/audit.log"
  }
}
```

- `storage "raft"` est le stockage intégré : des fichiers dans un répertoire qui appartient au compte `openbao`.
  `api_addr` et `cluster_addr` sont les adresses sous lesquelles ce serveur est connu de ses clients et des
  autres serveurs d'un cluster ; le stockage raft en a besoin même pour un seul serveur.
- le `listener` sert l'API en **TLS** : le service doit pouvoir lire le certificat et la clé, et les clients
  doivent faire confiance à l'autorité qui a signé le certificat.
- un **dispositif d'audit** écrit une ligne JSON par requête et une par réponse, avec le chemin, l'adresse du
  client et les politiques du jeton ; les jetons et les secrets eux-mêmes y apparaissent sous forme de HMAC,
  jamais en clair. Même une requête refusée est écrite. Dans OpenBao, un dispositif d'audit est **déclaré dans
  le fichier de configuration** ; le répertoire de son fichier doit exister et appartenir à `openbao`, sinon le
  serveur démarre mais refuse de travailler une fois descellé. Un serveur qui ne peut pas écrire son journal
  d'audit ne répond à aucune requête : un journal d'audit avec des trous ne vaudrait rien.

Le service se démarre avec `systemctl` ; ses messages sont dans `journalctl -u openbao`.

**Initialisation.** Un serveur neuf a un stockage vide. `bao operator init` crée la **clé racine** qui chiffre
tout, et affiche, une fois et plus jamais :

- les **clés de descellement** : la clé racine n'est écrite nulle part en clair ; elle est découpée en
  `-key-shares` morceaux (partage de secret de Shamir), dont `-key-threshold` quelconques la reconstituent. Cinq
  parts et un seuil de trois : cinq personnes détiennent chacune une part, trois d'entre elles, n'importe
  lesquelles, peuvent ouvrir le serveur, deux ne le peuvent pas ;
- le **jeton racine initial**, qui peut tout faire.

```
bao operator init -key-shares=5 -key-threshold=3    # ajoutez -format=json pour garder la sortie dans un fichier
bao operator unseal                                 # demande une clé de descellement ; répétez avec d'autres clés
bao status
```

**Scellé, descellé.** Après son démarrage, le serveur est **scellé** : il a son stockage chiffré mais pas la clé
racine, et ne donne rien d'autre que son état. Chaque `bao operator unseal` donne une part ; au seuil, le
serveur est descellé. `bao status` montre `Initialized`, `Sealed`, les parts et le seuil, et la progression d'un
descellement. **Un redémarrage scelle de nouveau le serveur** : c'est pourquoi les installations réelles
utilisent un descellement automatique (*auto-unseal*), où un autre service de clés ou un module matériel ouvre
le serveur (le serveur fourni de ce TP s'ouvre tout seul).

Le client lit l'adresse du serveur dans la variable `BAO_ADDR`, et son jeton dans `BAO_TOKEN` ou dans le
fichier `~/.vault-token`, où `bao login` l'écrit.
""",
    "Paths, engines and the command line": "Chemins, moteurs et ligne de commande",
    """
Everything in OpenBao is a **path**, and every operation is a read, a write, a list or a delete of a path. A
**secrets engine** is a plug-in mounted at a path: it handles everything below. The same engine can be mounted
several times under different paths, each mount with its own data.

```
bao secrets list                              # the mounts and their type
bao secrets enable -path=NAME -version=2 kv   # a key-value engine, version 2, at NAME/
bao secrets enable -path=NAME transit         # another kind of engine
bao auth list                                 # the authentication methods (mounted under auth/)
bao auth enable userpass

bao read PATH                                 # the generic commands: any path of any engine
bao write PATH key=value ...                  # -f (force) for a write without any value
bao list PATH
bao delete PATH
```

Useful options: `-format=json` (the whole answer, for `jq`), `-field=NAME` (one field of the answer, alone:
for a script). The HTTP API is the same thing: `bao read sys/mounts` is `GET /v1/sys/mounts` with the token in
the header `X-Vault-Token`.

Who you are: `bao token lookup` shows the current token, its policies and its remaining lifetime; `bao login`
changes the token of the command line (`bao login TOKEN`, or `bao login -method=userpass username=NAME`).
""": """
Tout, dans OpenBao, est un **chemin**, et toute opération est une lecture, une écriture, une liste ou une
suppression d'un chemin. Un **moteur de secrets** est un plugin monté à un chemin : il gère tout ce qui est en
dessous. Le même moteur peut être monté plusieurs fois sous des chemins différents, chaque montage avec ses
propres données.

```
bao secrets list                              # les montages et leur type
bao secrets enable -path=NOM -version=2 kv    # un moteur clé-valeur, version 2, à NOM/
bao secrets enable -path=NOM transit          # un autre type de moteur
bao auth list                                 # les méthodes d'authentification (montées sous auth/)
bao auth enable userpass

bao read CHEMIN                               # les commandes génériques : tout chemin de tout moteur
bao write CHEMIN clé=valeur ...               # -f (force) pour une écriture sans aucune valeur
bao list CHEMIN
bao delete CHEMIN
```

Options utiles : `-format=json` (la réponse entière, pour `jq`), `-field=NOM` (un seul champ de la réponse,
seul : pour un script). L'API HTTP est la même chose : `bao read sys/mounts` est `GET /v1/sys/mounts` avec le
jeton dans l'en-tête `X-Vault-Token`.

Qui vous êtes : `bao token lookup` montre le jeton courant, ses politiques et sa durée de vie restante ;
`bao login` change le jeton de la ligne de commande (`bao login JETON`, ou
`bao login -method=userpass username=NOM`).
""",
    "Key-value secrets and their versions": "Les secrets clé-valeur et leurs versions",
    """
The **KV** engine stores secrets you write yourself: at a path, a set of `key=value` pairs. Its **version 2**
keeps the earlier versions of each secret.

```
bao kv put -mount=MOUNT team/app user=app password=s3cret    # writes ALL the keys: a new version
bao kv patch -mount=MOUNT team/app password=other            # changes one key: a new version too
bao kv get -mount=MOUNT team/app                             # the current version
bao kv get -mount=MOUNT -version=2 team/app                  # an earlier one
bao kv get -mount=MOUNT -field=password team/app
bao kv list -mount=MOUNT team
bao kv metadata get -mount=MOUNT team/app                    # every version, with its dates and its state
bao kv metadata put -mount=MOUNT -max-versions=5 -custom-metadata=owner=nadia team/app
```

`bao kv put` **replaces** the secret: a key you do not give again is gone from the new version.

Three ways to remove, not to be confused:

| command | effect | can it be undone? |
|---|---|---|
| `bao kv delete -mount=MOUNT -versions=N PATH` | marks version N as deleted: it is no longer read, its data is still stored | yes: `bao kv undelete -versions=N` |
| `bao kv destroy -mount=MOUNT -versions=N PATH` | erases the data of version N | no |
| `bao kv metadata delete -mount=MOUNT PATH` | erases the secret, all its versions and its metadata | no |

`bao kv metadata get` lists the versions with a `deletion_time` (empty when the version is not deleted) and
`destroyed`. The metadata of a secret also hold `max_versions` (older versions are erased beyond that number)
and free `custom_metadata`.

**The paths of the API.** The `bao kv` commands hide a detail that matters for the policies: a KV version 2
mount has several sub-paths. The secret `team/app` of the mount `MOUNT` is read and written at
`MOUNT/data/team/app`, and its metadata, as well as the list of the secrets, are at `MOUNT/metadata/team/app`.
""": """
Le moteur **KV** stocke des secrets que vous écrivez vous-même : à un chemin, un ensemble de paires
`clé=valeur`. Sa **version 2** garde les versions précédentes de chaque secret.

```
bao kv put -mount=MONTAGE team/app user=app password=s3cret    # écrit TOUTES les clés : une nouvelle version
bao kv patch -mount=MONTAGE team/app password=other            # change une clé : une nouvelle version aussi
bao kv get -mount=MONTAGE team/app                             # la version courante
bao kv get -mount=MONTAGE -version=2 team/app                  # une version précédente
bao kv get -mount=MONTAGE -field=password team/app
bao kv list -mount=MONTAGE team
bao kv metadata get -mount=MONTAGE team/app                    # chaque version, avec ses dates et son état
bao kv metadata put -mount=MONTAGE -max-versions=5 -custom-metadata=owner=nadia team/app
```

`bao kv put` **remplace** le secret : une clé que vous ne redonnez pas a disparu de la nouvelle version.

Trois façons de supprimer, à ne pas confondre :

| commande | effet | peut-on revenir en arrière ? |
|---|---|---|
| `bao kv delete -mount=MONTAGE -versions=N CHEMIN` | marque la version N comme supprimée : elle n'est plus lue, ses données sont toujours stockées | oui : `bao kv undelete -versions=N` |
| `bao kv destroy -mount=MONTAGE -versions=N CHEMIN` | efface les données de la version N | non |
| `bao kv metadata delete -mount=MONTAGE CHEMIN` | efface le secret, toutes ses versions et ses métadonnées | non |

`bao kv metadata get` liste les versions avec un `deletion_time` (vide quand la version n'est pas supprimée) et
`destroyed`. Les métadonnées d'un secret contiennent aussi `max_versions` (au-delà de ce nombre, les versions
les plus anciennes sont effacées) et des `custom_metadata` libres.

**Les chemins de l'API.** Les commandes `bao kv` cachent un détail qui compte pour les politiques : un montage
KV version 2 a plusieurs sous-chemins. Le secret `team/app` du montage `MONTAGE` se lit et s'écrit à
`MONTAGE/data/team/app`, et ses métadonnées, ainsi que la liste des secrets, sont à `MONTAGE/metadata/team/app`.
""",
    "Policies, tokens and authentication": "Politiques, jetons et authentification",
    """
A **token** is what a client presents with each request. A token carries **policies**; a **policy** is a list
of paths with, for each, the allowed **capabilities**:

```
path "MOUNT/data/team/*" {
  capabilities = ["read"]
}
path "MOUNT/metadata/team/*" {
  capabilities = ["read", "list"]
}
path "MOUNT/data/team/private/*" {
  capabilities = ["deny"]
}
```

| capability | operation |
|---|---|
| `read` | reading a path |
| `create`, `update` | writing a path that does not exist yet, or that exists (`bao kv put` needs both) |
| `delete` | deleting |
| `list` | listing the names below a path |
| `sudo` | the few paths reserved to administrators |
| `deny` | nothing at all, whatever another policy says |

The rules:

- what no policy allows is **refused** (`permission denied`, HTTP 403);
- `*` at the **end** of a path matches everything that follows; `+` stands for exactly one path segment;
- for one request, the **most specific** matching path of a policy decides, and a `deny` always wins;
- the policies of a token add up. Every token also gets the policy `default` (looking at itself, renewing
  itself), unless it is created without it; the policy `root` may do everything.

```
bao policy write NAME FILE          # FILE may be - : the standard input
bao policy read NAME
bao policy list
bao token capabilities TOKEN PATH   # what a token may do on a path
```

**Tokens** have a lifetime (TTL): at its end the token is revoked, with everything it obtained. `bao token
create -policy=NAME -ttl=1h` makes a child of your own token (`-no-default-policy` leaves `default` out);
`bao token revoke` ends one.

People and programs do not create tokens by hand: they **log in** with an **authentication method**, which
checks who they are and answers with a token. The method decides which policies and which TTL the token gets.
The simplest method is `userpass`, a name and a password:

```
bao auth enable userpass
bao write auth/userpass/users/NAME password=... token_policies=POLICY token_ttl=20m
bao login -method=userpass username=NAME        # asks for the password, stores the token
```

`bao login -no-store ...` prints the token without replacing yours; `BAO_TOKEN=... bao kv get ...` runs one
command with another token: the way to test what a policy really allows.
""": """
Un **jeton** est ce qu'un client présente avec chaque requête. Un jeton porte des **politiques** ; une
**politique** est une liste de chemins avec, pour chacun, les **capacités** autorisées :

```
path "MONTAGE/data/team/*" {
  capabilities = ["read"]
}
path "MONTAGE/metadata/team/*" {
  capabilities = ["read", "list"]
}
path "MONTAGE/data/team/private/*" {
  capabilities = ["deny"]
}
```

| capacité | opération |
|---|---|
| `read` | lire un chemin |
| `create`, `update` | écrire un chemin qui n'existe pas encore, ou qui existe (`bao kv put` a besoin des deux) |
| `delete` | supprimer |
| `list` | lister les noms sous un chemin |
| `sudo` | les quelques chemins réservés aux administrateurs |
| `deny` | rien du tout, quoi que dise une autre politique |

Les règles :

- ce qu'aucune politique n'autorise est **refusé** (`permission denied`, HTTP 403) ;
- `*` à la **fin** d'un chemin correspond à tout ce qui suit ; `+` remplace exactement un segment de chemin ;
- pour une requête, c'est le chemin correspondant **le plus spécifique** d'une politique qui décide, et un
  `deny` l'emporte toujours ;
- les politiques d'un jeton s'additionnent. Tout jeton reçoit aussi la politique `default` (se consulter, se
  renouveler), sauf s'il est créé sans elle ; la politique `root` peut tout faire.

```
bao policy write NOM FICHIER           # FICHIER peut être - : l'entrée standard
bao policy read NOM
bao policy list
bao token capabilities JETON CHEMIN    # ce qu'un jeton peut faire sur un chemin
```

Les **jetons** ont une durée de vie (TTL) : à son terme, le jeton est révoqué, avec tout ce qu'il a obtenu.
`bao token create -policy=NOM -ttl=1h` crée un enfant de votre propre jeton (`-no-default-policy` laisse
`default` de côté) ; `bao token revoke` met fin à un jeton.

Les personnes et les programmes ne créent pas de jetons à la main : ils **se connectent** par une **méthode
d'authentification**, qui vérifie qui ils sont et répond par un jeton. La méthode décide des politiques et du
TTL que reçoit le jeton. La méthode la plus simple est `userpass`, un nom et un mot de passe :

```
bao auth enable userpass
bao write auth/userpass/users/NOM password=... token_policies=POLITIQUE token_ttl=20m
bao login -method=userpass username=NOM         # demande le mot de passe, enregistre le jeton
```

`bao login -no-store ...` affiche le jeton sans remplacer le vôtre ; `BAO_TOKEN=... bao kv get ...` lance une
commande avec un autre jeton : c'est le moyen de tester ce qu'une politique autorise vraiment.
""",
    "Dynamic secrets: database accounts on demand": "Secrets dynamiques : des comptes de base de données à la demande",
    """
A password stored in a KV engine is still a password that lives for years. The **database** engine does
better: it holds an administration account of a database server, and **creates an account** each time a
client asks, with a lifetime. The client never sees the administration account; each application has its own
account, and the account disappears by itself.

```
bao secrets enable -path=MOUNT database

# 1. the connection: how OpenBao reaches the database server, as its administrator
bao write MOUNT/config/NAME plugin_name=mysql-database-plugin \\
    connection_url='{{username}}:{{password}}@tcp(HOST:3306)/' \\
    allowed_roles=ROLE username=ADMIN password=...

# 2. a role: the SQL that creates an account, and its lifetime
bao write MOUNT/roles/ROLE db_name=NAME default_ttl=10m max_ttl=1h \\
    creation_statements="CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'; GRANT SELECT ON base.* TO '{{name}}'@'%';"

# 3. credentials: a new account at each read
bao read MOUNT/creds/ROLE
```

The words in double braces are placeholders that OpenBao fills in: in `connection_url` the name and the
password of the administration account (keep them as written: the password given beside is then never part
of a text that is shown), in `creation_statements` the name and the password it draws for the new account.
What the role grants is exactly what its SQL says: `GRANT SELECT` gives an account that reads and cannot
write. `mysql-database-plugin` is the plug-in for MySQL and MariaDB.

The answer of `creds` holds a `username`, a `password`, and a **lease**: an identifier and a duration. At the
end of the lease OpenBao drops the account. Before that:

```
bao lease renew LEASE_ID             # longer, up to the max_ttl of the role
bao lease revoke LEASE_ID            # now: the account is dropped at once
bao lease revoke -prefix MOUNT/creds/ROLE     # every account of the role
bao list sys/leases/lookup/MOUNT/creds/ROLE   # the leases that still run
```

**The password of the administration account** was typed by somebody, and is probably written somewhere.
`bao write -f MOUNT/rotate-root/NAME` makes OpenBao change it to a value that **only OpenBao knows**: from then
on nobody can use that account behind its back. Do it once the connection works: the old password is refused
afterwards, and that is the purpose.
""": """
Un mot de passe stocké dans un moteur KV reste un mot de passe qui vit des années. Le moteur **database** fait
mieux : il détient un compte d'administration d'un serveur de bases de données, et **crée un compte** chaque
fois qu'un client le demande, avec une durée de vie. Le client ne voit jamais le compte d'administration ;
chaque application a son propre compte, et le compte disparaît tout seul.

```
bao secrets enable -path=MONTAGE database

# 1. la connexion : comment OpenBao joint le serveur de bases de données, en tant qu'administrateur
bao write MONTAGE/config/NOM plugin_name=mysql-database-plugin \\
    connection_url='{{username}}:{{password}}@tcp(HÔTE:3306)/' \\
    allowed_roles=RÔLE username=ADMIN password=...

# 2. un rôle : le SQL qui crée un compte, et sa durée de vie
bao write MONTAGE/roles/RÔLE db_name=NOM default_ttl=10m max_ttl=1h \\
    creation_statements="CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'; GRANT SELECT ON base.* TO '{{name}}'@'%';"

# 3. des identifiants : un nouveau compte à chaque lecture
bao read MONTAGE/creds/RÔLE
```

Les mots entre doubles accolades sont des marqueurs qu'OpenBao remplit : dans `connection_url`, le nom et le
mot de passe du compte d'administration (gardez-les tels qu'ils sont écrits : le mot de passe donné à côté ne
fait alors jamais partie d'un texte affiché), dans `creation_statements`, le nom et le mot de passe qu'il tire
au sort pour le nouveau compte. Ce que le rôle accorde est exactement ce que dit son SQL : `GRANT SELECT` donne
un compte qui lit et ne peut pas écrire. `mysql-database-plugin` est le plugin pour MySQL et MariaDB.

La réponse de `creds` contient un `username`, un `password` et un **bail** : un identifiant et une durée. À la
fin du bail, OpenBao supprime le compte. Avant cela :

```
bao lease renew ID_BAIL              # plus longtemps, jusqu'au max_ttl du rôle
bao lease revoke ID_BAIL             # tout de suite : le compte est supprimé aussitôt
bao lease revoke -prefix MONTAGE/creds/RÔLE     # tous les comptes du rôle
bao list sys/leases/lookup/MONTAGE/creds/RÔLE   # les baux encore en cours
```

**Le mot de passe du compte d'administration** a été saisi par quelqu'un, et il est probablement écrit quelque
part. `bao write -f MONTAGE/rotate-root/NOM` demande à OpenBao de le remplacer par une valeur qu'**OpenBao
seul connaît** : dès lors, personne ne peut utiliser ce compte dans son dos. Faites-le une fois que la
connexion fonctionne : l'ancien mot de passe est ensuite refusé, et c'est le but.
""",
    "AppRole: the identity of an application": "AppRole : l'identité d'une application",
    """
An application cannot type a password. The **AppRole** method gives it an identity made of two values:

- a **role-id**: the name of the role, not really secret, the same for every instance of the application;
- a **secret-id**: a secret generated on demand, which can be limited in time, in number of uses, and to
  the **addresses** it may come from.

The application sends both to `auth/approle/login` and gets a token with the policies of the role.

```
bao auth enable approle
bao write auth/approle/role/NAME token_policies=POLICY token_ttl=15m token_max_ttl=30m \\
    secret_id_bound_cidrs=ADDRESS/32 token_bound_cidrs=ADDRESS/32
bao read -field=role_id auth/approle/role/NAME/role-id
bao write -f -field=secret_id auth/approle/role/NAME/secret-id      # a new secret-id at each call
bao write auth/approle/login role_id=... secret_id=...              # what the application does
```

`secret_id_bound_cidrs` says from which addresses a secret-id of the role is accepted at login,
`token_bound_cidrs` from which addresses the token it gives may be used: stolen from the server of the
application, they are useless elsewhere. The policy of the role should allow the one secret the application
needs, and nothing else.

What changes on the server of the application: its configuration no longer holds the secret, only where to
ask for it and the two identifiers, in files that only the account of the service reads. The secret itself is
read at start, kept in memory, and can be changed in OpenBao without touching the server.

**The application of this lab** runs on `app` as the service `lab-app`, with the account `labapp`; its settings
are the environment file `/etc/lab-app/app.env`:

| variable | meaning |
|---|---|
| `API_KEY` | the key itself, written in the file: the old way |
| `BAO_ADDR` | the address of the OpenBao server; when it is set, `API_KEY` is ignored |
| `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE` | the files that hold the role-id and the secret-id |
| `BAO_SECRET_MOUNT`, `BAO_SECRET_PATH` | the KV version 2 mount and the path of the secret; its key `api_key` is the API key |

`curl http://app:8080/status` says where its key comes from (`source`), with which role it logged in, and the
error of its last attempt when there is one. It never shows the key.
""": """
Une application ne peut pas saisir un mot de passe. La méthode **AppRole** lui donne une identité faite de deux
valeurs :

- un **role-id** : le nom du rôle, pas vraiment secret, le même pour toutes les instances de l'application ;
- un **secret-id** : un secret généré à la demande, que l'on peut limiter dans le temps, en nombre
  d'utilisations, et aux **adresses** d'où il peut venir.

L'application envoie les deux à `auth/approle/login` et reçoit un jeton avec les politiques du rôle.

```
bao auth enable approle
bao write auth/approle/role/NOM token_policies=POLITIQUE token_ttl=15m token_max_ttl=30m \\
    secret_id_bound_cidrs=ADRESSE/32 token_bound_cidrs=ADRESSE/32
bao read -field=role_id auth/approle/role/NOM/role-id
bao write -f -field=secret_id auth/approle/role/NOM/secret-id       # un nouveau secret-id à chaque appel
bao write auth/approle/login role_id=... secret_id=...              # ce que fait l'application
```

`secret_id_bound_cidrs` dit depuis quelles adresses un secret-id du rôle est accepté à la connexion,
`token_bound_cidrs` depuis quelles adresses le jeton qu'il donne peut être utilisé : volés sur le serveur de
l'application, ils sont inutilisables ailleurs. La politique du rôle devrait autoriser le seul secret dont
l'application a besoin, et rien d'autre.

Ce qui change sur le serveur de l'application : sa configuration ne contient plus le secret, seulement où le
demander et les deux identifiants, dans des fichiers que seul le compte du service lit. Le secret lui-même est
lu au démarrage, gardé en mémoire, et peut être changé dans OpenBao sans toucher au serveur.

**L'application de ce TP** tourne sur `app` en tant que service `lab-app`, avec le compte `labapp` ; ses
réglages sont le fichier d'environnement `/etc/lab-app/app.env` :

| variable | signification |
|---|---|
| `API_KEY` | la clé elle-même, écrite dans le fichier : l'ancienne manière |
| `BAO_ADDR` | l'adresse du serveur OpenBao ; quand elle est définie, `API_KEY` est ignorée |
| `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE` | les fichiers qui contiennent le role-id et le secret-id |
| `BAO_SECRET_MOUNT`, `BAO_SECRET_PATH` | le montage KV version 2 et le chemin du secret ; sa clé `api_key` est la clé d'API |

`curl http://app:8080/status` dit d'où vient sa clé (`source`), avec quel rôle elle s'est connectée, et l'erreur
de sa dernière tentative quand il y en a une. Elle ne montre jamais la clé.
""",
    "Transit: encryption as a service": "Transit : le chiffrement en tant que service",
    """
The **transit** engine stores nothing: it **encrypts and decrypts** what you send, with keys that never leave
OpenBao. An application that must protect data asks OpenBao to do it, and never holds a key.

```
bao secrets enable -path=MOUNT transit
bao write -f MOUNT/keys/KEY                                             # a new key (AES-256-GCM)
bao write MOUNT/encrypt/KEY plaintext=$(printf %s 'my text' | base64)   # answers a ciphertext
bao write -field=plaintext MOUNT/decrypt/KEY ciphertext='vault:v1:...' | base64 -d
bao read MOUNT/keys/KEY                                                 # its versions and its settings
```

The plaintext travels **in base64**, in both directions (it may be any bytes). A ciphertext looks like
`vault:v1:AbCd...`: the prefix says which **version** of the key made it.

**Rotation.** `bao write -f MOUNT/keys/KEY/rotate` adds a new version of the key: what is encrypted from now
on starts with `vault:v2:`, and the older ciphertexts are still read, since the key keeps its versions.

```
bao write MOUNT/rewrap/KEY ciphertext='vault:v1:...'          # the same data under the latest version
bao write MOUNT/keys/KEY/config min_decryption_version=2      # version 1 may no longer decrypt anything
```

`rewrap` re-encrypts without showing the plaintext to the caller; once everything is rewrapped,
`min_decryption_version` retires the old versions: a ciphertext stolen long ago becomes useless.

**Data keys.** Sending a large file to OpenBao would be slow. `MOUNT/datakey/plaintext/KEY` answers a random
key twice: in clear, to encrypt the file locally, and encrypted by `KEY`, to store beside the file. To read
the file again, the program sends the encrypted key to `MOUNT/decrypt/KEY`. This is *envelope encryption*.

**The state of OpenTofu.** OpenTofu does exactly that to encrypt its state with a key of OpenBao:

```
terraform {
  encryption {
    key_provider "openbao" "state" {
      address             = "https://SERVER:8200"
      transit_engine_path = "MOUNT"
      key_name            = "KEY"
    }

    method "aes_gcm" "main" {
      keys = key_provider.openbao.state
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

The `fallback` lets OpenTofu read a state that is still in clear; the next `tofu apply` writes it encrypted:
the file then holds `encrypted_data` and the encrypted data key, and no resource. OpenTofu takes its token in
the variable `BAO_TOKEN`. That token needs two paths only, with the capability `update`: `MOUNT/datakey/plaintext/KEY` and
`MOUNT/decrypt/KEY`. A token made for a tool should be able to do what the tool does, and nothing else.
""": """
Le moteur **transit** ne stocke rien : il **chiffre et déchiffre** ce que vous lui envoyez, avec des clés qui
ne sortent jamais d'OpenBao. Une application qui doit protéger des données demande à OpenBao de le faire, et ne
détient jamais de clé.

```
bao secrets enable -path=MONTAGE transit
bao write -f MONTAGE/keys/CLÉ                                             # une nouvelle clé (AES-256-GCM)
bao write MONTAGE/encrypt/CLÉ plaintext=$(printf %s 'my text' | base64)   # renvoie un texte chiffré
bao write -field=plaintext MONTAGE/decrypt/CLÉ ciphertext='vault:v1:...' | base64 -d
bao read MONTAGE/keys/CLÉ                                                 # ses versions et ses réglages
```

Le texte en clair voyage **en base64**, dans les deux sens (ce peut être n'importe quelle suite d'octets). Un
texte chiffré ressemble à `vault:v1:AbCd...` : le préfixe dit quelle **version** de la clé l'a produit.

**Rotation.** `bao write -f MONTAGE/keys/CLÉ/rotate` ajoute une nouvelle version de la clé : ce qui est chiffré
désormais commence par `vault:v2:`, et les textes chiffrés plus anciens se lisent toujours, puisque la clé garde
ses versions.

```
bao write MONTAGE/rewrap/CLÉ ciphertext='vault:v1:...'          # les mêmes données sous la dernière version
bao write MONTAGE/keys/CLÉ/config min_decryption_version=2      # la version 1 ne peut plus rien déchiffrer
```

`rewrap` rechiffre sans montrer le texte en clair à l'appelant ; une fois que tout a été rechiffré,
`min_decryption_version` met les anciennes versions hors service : un texte chiffré volé il y a longtemps
devient inutilisable.

**Clés de données.** Envoyer un gros fichier à OpenBao serait lent. `MONTAGE/datakey/plaintext/CLÉ` renvoie
deux fois une clé aléatoire : en clair, pour chiffrer le fichier localement, et chiffrée par `CLÉ`, à stocker à côté
du fichier. Pour relire le fichier, le programme envoie la clé chiffrée à `MONTAGE/decrypt/CLÉ`. C'est le
chiffrement par enveloppe (*envelope encryption*).

**L'état d'OpenTofu.** OpenTofu fait exactement cela pour chiffrer son état avec une clé d'OpenBao :

```
terraform {
  encryption {
    key_provider "openbao" "state" {
      address             = "https://SERVEUR:8200"
      transit_engine_path = "MONTAGE"
      key_name            = "CLÉ"
    }

    method "aes_gcm" "main" {
      keys = key_provider.openbao.state
    }

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main

      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
```

Le `fallback` permet à OpenTofu de lire un état encore en clair ; le `tofu apply` suivant l'écrit chiffré : le
fichier contient alors `encrypted_data` et la clé de données chiffrée, et aucune ressource. OpenTofu prend son
jeton dans la variable `BAO_TOKEN`. Ce jeton n'a besoin que de deux chemins, avec la capacité `update` :
`MONTAGE/datakey/plaintext/CLÉ` et `MONTAGE/decrypt/CLÉ`. Un jeton fait pour un outil devrait pouvoir faire ce
que fait l'outil, et rien d'autre.
""",
    "PKI: certificates on demand": "PKI : des certificats à la demande",
    """
The **PKI** engine is a certification authority: it signs certificates on request, short-lived ones, so that
nobody has to keep a CA key in a drawer nor renew certificates by hand once a year.

```
bao secrets enable -path=MOUNT pki
bao secrets tune -max-lease-ttl=87600h MOUNT                         # the longest lifetime the mount gives
bao write MOUNT/root/generate/internal common_name='My CA' ttl=87600h    # the CA; its key stays in OpenBao
bao write MOUNT/roles/ROLE allowed_domains=example.org allow_subdomains=true max_ttl=72h
bao write -format=json MOUNT/issue/ROLE common_name=www.example.org ttl=24h
```

A **role** says which names may be asked and for how long; `issue` answers a `certificate`, its
`private_key` (shown this once: OpenBao does not keep it) and the `issuing_ca`. The certificate of the CA is
public: `curl https://SERVER:8200/v1/MOUNT/ca/pem` gives it without any token, for the clients that must
trust it.
""": """
Le moteur **PKI** est une autorité de certification (CA) : il signe des certificats sur demande, à courte durée
de vie, de sorte que personne n'a à garder une clé de CA dans un tiroir ni à renouveler des certificats à la
main une fois par an.

```
bao secrets enable -path=MONTAGE pki
bao secrets tune -max-lease-ttl=87600h MONTAGE    # la plus longue durée de vie que donne le montage
bao write MONTAGE/root/generate/internal common_name='My CA' ttl=87600h    # la CA ; sa clé reste dans OpenBao
bao write MONTAGE/roles/RÔLE allowed_domains=example.org allow_subdomains=true max_ttl=72h
bao write -format=json MONTAGE/issue/RÔLE common_name=www.example.org ttl=24h
```

Un **rôle** dit quels noms peuvent être demandés et pour combien de temps ; `issue` renvoie un `certificate`, sa
`private_key` (montrée cette seule fois : OpenBao ne la garde pas) et l'`issuing_ca`. Le certificat de la CA est
public : `curl https://SERVEUR:8200/v1/MONTAGE/ca/pem` le donne sans aucun jeton, pour les clients qui doivent
lui faire confiance.
""",
    "When a command fails": "Quand une commande échoue",
    """
| message | what it means | where to look |
|---|---|---|
| `connection refused` | no server listens there | `systemctl status openbao`, `journalctl -u openbao`, `BAO_ADDR` |
| `server gave HTTP response to HTTPS client`, `certificate signed by unknown authority` | the listener has no TLS, or the client does not trust its authority | the `listener` block, the certificate files and who can read them |
| `Vault is sealed` / `server is sealed` (503) | the server waits for its unseal keys | `bao status`, `bao operator unseal` |
| `permission denied` (403) | no policy of the token allows this operation on this path | `bao token lookup`, `bao token capabilities TOKEN PATH`; for KV, the `data/` and `metadata/` paths |
| `no handler for route` | nothing is mounted at this path | `bao secrets list`, `bao auth list` |
| `preflight capability check returned 403` (`bao kv`) | the mount named does not exist, or the token may not see it | the path given to `-mount`, `bao secrets list` |
| `missing client token` | no token: `BAO_TOKEN` is empty and there is no `~/.vault-token` | `bao login` |
| `error verifying connection` (database) | OpenBao cannot log in to the database server | the address, the account and its password |
| `invalid role or secret ID` (AppRole) | a secret-id that does not exist (any more), or of another role | generate a new one |
| `unauthorized by CIDR restrictions` (AppRole) | the login comes from an address the role does not accept | `secret_id_bound_cidrs`, and from which machine you try |

Two habits: ask the server what it has (`bao read`, `bao list`, with `-format=json`) instead of guessing, and
test a policy **with a token that has it**, not with your own.
""": """
| message | ce qu'il signifie | où regarder |
|---|---|---|
| `connection refused` | aucun serveur n'écoute là | `systemctl status openbao`, `journalctl -u openbao`, `BAO_ADDR` |
| `server gave HTTP response to HTTPS client`, `certificate signed by unknown authority` | le listener n'a pas de TLS, ou le client ne fait pas confiance à son autorité | le bloc `listener`, les fichiers du certificat et qui peut les lire |
| `Vault is sealed` / `server is sealed` (503) | le serveur attend ses clés de descellement | `bao status`, `bao operator unseal` |
| `permission denied` (403) | aucune politique du jeton n'autorise cette opération sur ce chemin | `bao token lookup`, `bao token capabilities JETON CHEMIN` ; pour KV, les chemins `data/` et `metadata/` |
| `no handler for route` | rien n'est monté à ce chemin | `bao secrets list`, `bao auth list` |
| `preflight capability check returned 403` (`bao kv`) | le montage nommé n'existe pas, ou le jeton n'a pas le droit de le voir | le chemin donné à `-mount`, `bao secrets list` |
| `missing client token` | pas de jeton : `BAO_TOKEN` est vide et il n'y a pas de `~/.vault-token` | `bao login` |
| `error verifying connection` (database) | OpenBao n'arrive pas à se connecter au serveur de bases de données | l'adresse, le compte et son mot de passe |
| `invalid role or secret ID` (AppRole) | un secret-id qui n'existe pas (ou plus), ou qui est d'un autre rôle | en générer un nouveau |
| `unauthorized by CIDR restrictions` (AppRole) | la connexion vient d'une adresse que le rôle n'accepte pas | `secret_id_bound_cidrs`, et depuis quelle machine vous essayez |

Deux habitudes : demander au serveur ce qu'il a (`bao read`, `bao list`, avec `-format=json`) au lieu de
deviner, et tester une politique **avec un jeton qui la porte**, pas avec le vôtre.
""",
    "Part 1: solution (the server of bao1 configured, initialised, "
                                                  "unsealed)": "Partie 1 : solution (le serveur de bao1 configuré, initialisé, descellé)",
    "Part 2: solution (the KV engine and its secret; the answer)": "Partie 2 : solution (le moteur KV et son secret ; la réponse)",
    "Part 3: solution (the two policies and the two users)": "Partie 3 : solution (les deux politiques et les deux utilisateurs)",
    "Part 4: solution (the database engine, the role, the root "
                                                  "password rotated)": "Partie 4 : solution (le moteur database, le rôle, la rotation du mot de passe du compte d'administration)",
    "Part 5: solution (the AppRole role and the application that "
                                                  "uses it)": "Partie 5 : solution (le rôle AppRole et l'application qui s'en sert)",
    "Part 6: solution (the transit keys, the state encrypted; the "
                                                  "answer)": "Partie 6 : solution (les clés transit, l'état chiffré ; la réponse)",
    "Bonus: solution (the CA, the role, the certificate of the "
                                                  "portal)": "Bonus : solution (la CA, le rôle, le certificat du portail)",
    "Every part and the bonus, the answers filled.": "Toutes les parties et le bonus, les réponses remplies.",
    "OpenBao: this session": "OpenBao : cette séance",
    """
Five machines on the network `{net}`:

| machine | address | role |
|---|---|---|
| `ops` | {ops} | your workstation: `bao`, `tofu`, `jq`, `curl`, the `mariadb` client. Parts 2 to 6 and the bonus are done from here |
| `bao1` | {bao1} | an OpenBao server **to bring up** (part 1): installed, not configured |
| `bao2` | {bao2} | the OpenBao server of the company, **running**: you administer it through its API, and have no terminal on it |
| `db` | {db} | a MariaDB server with the database `{db_name}` |
| `app` | {app} | the server of the application `{service}` (service `lab-app`, port {app_port}) |

**Your access.**

- On `ops`, the variable `BAO_ADDR` names `bao2` (`{bao2_addr}`) and you are logged in with a token of
  **operator**: `bao token lookup` shows it. It may do everything on `bao2` except sealing it and a few
  operations reserved to its root token. If you replace it with `bao login`, here it is again: `{token}`.
- On `bao1`, `BAO_ADDR` names `bao1` (`{bao1_addr}`).
- A new shell that lacks the variable: `export BAO_ADDR=...` with the address above.
- Every machine trusts the authority that signed the certificates of both servers: no option is needed for
  TLS.
- From `ops`, `ssh app` opens a root shell on `app` without a password.

**The values of your session.**

| part | values |
|---|---|
| 1 | {shares} key shares, threshold {threshold}; certificate `{cert1}`, key `{key1}`; audit file `{audit}` |
| 2 | mount `{kv_mount}`, secret `{kv_path}`: user `{kv_user}`, leaked password `{kv_leaked}`, right password `{kv_password}`; at most {max_versions} versions, owner `{owner}`. Given: secret `{archive_path}` of the mount `{archive_mount}` |
| 3 | mount `{team_mount}` (given), team `{team}`; users `{reader}` (password `{reader_password}`, tokens of {reader_ttl} minutes) and `{writer}` (password `{writer_password}`, tokens of {writer_ttl} minutes) |
| 4 | mount `{db_mount}`, connection `{db_name}`, role `{db_role}`: accounts of {db_ttl} minutes, {db_max_ttl} at most; administration account of `db`: `{db_admin}`, password `{db_admin_password}` |
| 5 | mount `{app_mount}` (given), secret `{app_secret}`; the new API key `{api_key}`; policy `{app_policy}`, role `{approle}`, tokens of {approle_ttl} minutes |
| 6 | given: mount `{notes_mount}`, secret `{inbox}`. Yours: mount `{transit_mount}`, keys `{transit_key}` and `{state_key}`, policy `{state_policy}`; the text to encrypt: `{plaintext}` |
| bonus | mount `{pki_mount}`, CA `{ca_name}`, role `{pki_role}`: names under `{domain}`, {cert_hours} hours at most; certificate for `{fqdn}` |

**How to work.**

- The names and values above are **imposed**. The parts are independent: do them in any order; a part done
  gives all its points.
- `bao2` holds given mounts beside yours (`bao secrets list`): leave the mounts of the other parts alone.
- The machines have no Internet access; everything needed is installed.

**What the evaluation does.** It asks `bao1` its status from `ops` and reads its unit and its audit file. On
`bao2` it reads what you configured, logs in as each user of part 3 and tries what its token may do, asks the
database engine for an account and tries it on `db` (then revokes it), tries a login with the role of part 5
from another machine than `app`, asks the application to prove that it holds the new key, and checks the
certificate of the bonus. It leaves nothing behind.
""": """
Cinq machines sur le réseau `{net}` :

| machine | adresse | rôle |
|---|---|---|
| `ops` | {ops} | votre poste de travail : `bao`, `tofu`, `jq`, `curl`, le client `mariadb`. Les parties 2 à 6 et le bonus se font d'ici |
| `bao1` | {bao1} | un serveur OpenBao **à mettre en service** (partie 1) : installé, non configuré |
| `bao2` | {bao2} | le serveur OpenBao de l'entreprise, **en marche** : vous l'administrez par son API, et n'avez pas de terminal dessus |
| `db` | {db} | un serveur MariaDB avec la base de données `{db_name}` |
| `app` | {app} | le serveur de l'application `{service}` (service `lab-app`, port {app_port}) |

**Vos accès.**

- Sur `ops`, la variable `BAO_ADDR` désigne `bao2` (`{bao2_addr}`) et vous êtes connecté avec un jeton
  d'**opérateur** : `bao token lookup` le montre. Il peut tout faire sur `bao2`, sauf le sceller et quelques
  opérations réservées à son jeton racine. Si vous le remplacez avec `bao login`, le revoici : `{token}`.
- Sur `bao1`, `BAO_ADDR` désigne `bao1` (`{bao1_addr}`).
- Dans un nouveau shell où la variable manque : `export BAO_ADDR=...` avec l'adresse ci-dessus.
- Chaque machine fait confiance à l'autorité qui a signé les certificats des deux serveurs : aucune option
  n'est nécessaire pour TLS.
- Depuis `ops`, `ssh app` ouvre un shell root sur `app` sans mot de passe.

**Les valeurs de votre séance.**

| partie | valeurs |
|---|---|
| 1 | {shares} parts de clé, seuil {threshold} ; certificat `{cert1}`, clé `{key1}` ; fichier d'audit `{audit}` |
| 2 | montage `{kv_mount}`, secret `{kv_path}` : utilisateur `{kv_user}`, mot de passe qui a fuité `{kv_leaked}`, bon mot de passe `{kv_password}` ; au plus {max_versions} versions, propriétaire `{owner}`. Fourni : le secret `{archive_path}` du montage `{archive_mount}` |
| 3 | montage `{team_mount}` (fourni), équipe `{team}` ; utilisateurs `{reader}` (mot de passe `{reader_password}`, jetons de {reader_ttl} minutes) et `{writer}` (mot de passe `{writer_password}`, jetons de {writer_ttl} minutes) |
| 4 | montage `{db_mount}`, connexion `{db_name}`, rôle `{db_role}` : comptes de {db_ttl} minutes, {db_max_ttl} au plus ; compte d'administration de `db` : `{db_admin}`, mot de passe `{db_admin_password}` |
| 5 | montage `{app_mount}` (fourni), secret `{app_secret}` ; la nouvelle clé d'API `{api_key}` ; politique `{app_policy}`, rôle `{approle}`, jetons de {approle_ttl} minutes |
| 6 | fournis : montage `{notes_mount}`, secret `{inbox}`. Les vôtres : montage `{transit_mount}`, clés `{transit_key}` et `{state_key}`, politique `{state_policy}` ; le texte à chiffrer : `{plaintext}` |
| bonus | montage `{pki_mount}`, CA `{ca_name}`, rôle `{pki_role}` : noms sous `{domain}`, {cert_hours} heures au plus ; certificat pour `{fqdn}` |

**Comment travailler.**

- Les noms et les valeurs ci-dessus sont **imposés**. Les parties sont indépendantes : faites-les dans l'ordre
  que vous voulez ; une partie faite donne tous ses points.
- `bao2` contient des montages fournis à côté des vôtres (`bao secrets list`) : ne touchez pas aux montages des
  autres parties.
- Les machines n'ont pas accès à Internet ; tout le nécessaire est installé.

**Ce que fait l'évaluation.** Elle demande son état à `bao1` depuis `ops` et lit son unité et son fichier
d'audit. Sur `bao2`, elle lit ce que vous avez configuré, se connecte en tant que chaque utilisateur de la
partie 3 et essaie ce que son jeton peut faire, demande un compte au moteur database et l'essaie sur `db` (puis
le révoque), tente une connexion avec le rôle de la partie 5 depuis une autre machine que `app`, demande à
l'application de prouver qu'elle détient la nouvelle clé, et vérifie le certificat du bonus. Elle ne laisse rien
derrière elle.
""",
    """
**For the instructor.** Every question ends with its solution, a script to run on the machine it names.
`final` applies every part and the bonus (100 + 6, the two typed answers through the cheat answers);
`solve_part1` to `solve_part6` and `solve_bonus_pki` apply one part each. `initial` initialised `bao2` with a
static seal (it opens by itself at each start): its root token is in `{root_token}` on `bao2`, a machine the
students cannot open, with the grader's tool `{probe}`; what `initial` did there is in `{log}`. The code word
of part 2 is `{code_word}` (version {deleted} of the given secret, deleted), the message of part 6
`{message}`. The solve states keep the unseal keys and the root token of `bao1` in `{init_file}` on `bao1`.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, un script à lancer sur la machine qu'elle
nomme. `final` applique toutes les parties et le bonus (100 + 6, les deux réponses saisies par les réponses de
triche) ; `solve_part1` à `solve_part6` et `solve_bonus_pki` appliquent chacun une partie. `initial` a initialisé
`bao2` avec un sceau statique (il s'ouvre tout seul à chaque démarrage) : son jeton racine est dans
`{root_token}` sur `bao2`, une machine que les étudiants ne peuvent pas ouvrir, avec l'outil de l'évaluation
`{probe}` ; ce que `initial` y a fait est dans `{log}`. Le mot de code de la partie 2 est `{code_word}`
(version {deleted} du secret fourni, supprimée), le message de la partie 6 `{message}`. Les états de solution
gardent les clés de descellement et le jeton racine de `bao1` dans `{init_file}` sur `bao1`.
""",
    "Part 1 — A server": "Partie 1 — Un serveur",
    "A server from nothing": "Un serveur à partir de rien",
    """
Section @@ref:server@@. On `bao1` OpenBao is installed and nothing more: its configuration file `{config}` is
empty and its service is stopped. Bring the server up:

1. write the configuration: the storage `raft` in `/opt/openbao/data`, a listener on port 8200 of every
   address with the certificate `{cert}` and its key `{key}` (given), and a file audit device that writes
   `{audit}`;
2. start the service `openbao`, and make it start with the machine;
3. initialise the server with **{shares}** key shares and a threshold of **{threshold}**. Keep what the
   command prints: nobody can show it to you again;
4. unseal the server.

Check from `ops`: `BAO_ADDR={addr} bao status` answers `Sealed false`, with {shares} shares and a threshold
of {threshold}, without any complaint about the certificate.
""": """
Section @@ref:server@@. Sur `bao1`, OpenBao est installé et rien de plus : son fichier de configuration
`{config}` est vide et son service est arrêté. Mettez le serveur en service :

1. écrivez la configuration : le stockage `raft` dans `/opt/openbao/data`, un listener sur le port 8200 de
   toutes les adresses avec le certificat `{cert}` et sa clé `{key}` (fournis), et un dispositif d'audit de type
   fichier qui écrit `{audit}` ;
2. démarrez le service `openbao`, et faites-le démarrer avec la machine ;
3. initialisez le serveur avec **{shares}** parts de clé et un seuil de **{threshold}**. Gardez ce que la
   commande affiche : personne ne pourra vous le montrer de nouveau ;
4. descellez le serveur.

Vérifiez depuis `ops` : `BAO_ADDR={addr} bao status` répond `Sealed false`, avec {shares} parts et un seuil
de {threshold}, sans aucune plainte au sujet du certificat.
""",
    """
**Hint 1.** Section @@ref:server@@ has a complete configuration file, the commands of the initialisation and
of the unseal, and what an audit device needs before the server starts.
""": """
**Indice 1.** La section @@ref:server@@ contient un fichier de configuration complet, les commandes de
l'initialisation et du descellement, et ce dont un dispositif d'audit a besoin avant le démarrage du serveur.
""",
    """
**Hint 2.**

- The configuration of the section fits `bao1` once `NAME` is replaced by `bao1`.
- The directory of the audit file does not exist: create it and give it to the account `openbao` **before**
  you start the service. Without it the service starts, and every request is refused once the server is
  unsealed (`journalctl -u openbao` says why).
- `systemctl enable --now openbao` starts the service and enables it.
- `bao operator init` takes the two numbers as `-key-shares` and `-key-threshold`. With `-format=json` and a
  redirection, the keys land in a file; without, copy them from the screen.
- `bao operator unseal` must be run once per key, with as many **different** keys as the threshold;
  `bao status` shows the progress.
- The server is sealed again after each restart of the service.
""": """
**Indice 2.**

- La configuration de la section convient à `bao1` une fois `NOM` remplacé par `bao1`.
- Le répertoire du fichier d'audit n'existe pas : créez-le et donnez-le au compte `openbao` **avant** de
  démarrer le service. Sans lui, le service démarre, et toute requête est refusée une fois le serveur descellé
  (`journalctl -u openbao` dit pourquoi).
- `systemctl enable --now openbao` démarre le service et l'active.
- `bao operator init` prend les deux nombres avec `-key-shares` et `-key-threshold`. Avec `-format=json` et une
  redirection, les clés arrivent dans un fichier ; sinon, copiez-les depuis l'écran.
- `bao operator unseal` doit être lancé une fois par clé, avec autant de clés **différentes** que le seuil ;
  `bao status` montre la progression.
- Le serveur est de nouveau scellé après chaque redémarrage du service.
""",
    """
**Hint 3.** On `bao1`:

```
{code}
```

The file `{init_file}` then holds the unseal keys and the root token of `bao1`.
""": """
**Indice 3.** Sur `bao1` :

```
{code}
```

Le fichier `{init_file}` contient alors les clés de descellement et le jeton racine de `bao1`.
""",
    """
**Solution.** On `bao1`:
{code}
`bao status` first answers `Initialized false`, `Sealed true`; after the last `unseal`, `Sealed false`,
`Total Shares {shares}`, `Threshold {threshold}`. Without the directory of the audit file the service is
active and the server refuses every request once unsealed.
""": """
**Solution.** Sur `bao1` :
{code}
`bao status` répond d'abord `Initialized false`, `Sealed true` ; après le dernier `unseal`, `Sealed false`,
`Total Shares {shares}`, `Threshold {threshold}`. Sans le répertoire du fichier d'audit, le service est actif et
le serveur refuse toute requête une fois descellé.
""",
    "the service runs as the account openbao and is enabled": "le service tourne sous le compte openbao et il est activé",
    "from ops the server answers over TLS with its certificate, on a raft "
                                              "storage": "depuis ops, le serveur répond en TLS avec son certificat, sur un stockage raft",
    "initialised with the key shares and the threshold asked": "initialisé avec les parts de clé et le seuil demandés",
    "the server is unsealed": "le serveur est descellé",
    "a request made now is written in the audit file": "une requête faite maintenant est écrite dans le fichier d'audit",
    "Part 2 — Key-value secrets": "Partie 2 — Les secrets clé-valeur",
    "Secrets and their versions": "Les secrets et leurs versions",
    """
Section @@ref:kv@@. On `bao2`, from `ops`:

1. Mount a KV engine, version 2, at `{mount}`.
2. A colleague wrote the secret `{path}` there with `user={user}` and the password `{leaked}`, then learnt
   that this password had leaked. Reproduce the story: write the secret with that password (version 1), then
   again with the right password `{password}` (and the same user).
3. Version 1 must not be readable any more by anybody, **for good**; the current version stays.
4. The secret keeps at most **{max_versions}** versions, and its metadata say `owner={owner}`.
5. Elsewhere on `bao2`, the mount `{archive_mount}` (given) holds a secret `{archive_path}`. One of its
   versions was deleted; it holds a code word. Read it and type it below.
""": """
Section @@ref:kv@@. Sur `bao2`, depuis `ops` :

1. Montez un moteur KV, version 2, à `{mount}`.
2. Un collègue y a écrit le secret `{path}` avec `user={user}` et le mot de passe `{leaked}`, puis a appris que
   ce mot de passe avait fuité. Reproduisez l'histoire : écrivez le secret avec ce mot de passe (version 1),
   puis de nouveau avec le bon mot de passe `{password}` (et le même utilisateur).
3. La version 1 ne doit plus pouvoir être lue par personne, **définitivement** ; la version courante reste.
4. Le secret garde au plus **{max_versions}** versions, et ses métadonnées disent `owner={owner}`.
5. Ailleurs sur `bao2`, le montage `{archive_mount}` (fourni) contient un secret `{archive_path}`. Une de ses
   versions a été supprimée ; elle contient un mot de code. Lisez-le et saisissez-le ci-dessous.
""",
    """
**Hint 1.** Section @@ref:kv@@: the commands that write and read a secret and its versions, the table of the
three ways to remove, and what `bao kv metadata` shows and sets.
""": """
**Indice 1.** Section @@ref:kv@@ : les commandes qui écrivent et lisent un secret et ses versions, le tableau
des trois façons de supprimer, et ce que `bao kv metadata` montre et règle.
""",
    """
**Hint 2.**

- `bao secrets enable` takes the path of the mount and the version of the KV engine.
- Each `bao kv put` makes a new version and must give **every** key of the secret.
- Only one of the three ways to remove erases the data of one version and leaves the others.
- `bao kv metadata put` sets the maximum number of versions and the custom metadata.
- For the given secret, `bao kv metadata get` shows which version has a `deletion_time`. A deleted version is
  not read, but it can be brought back.
""": """
**Indice 2.**

- `bao secrets enable` prend le chemin du montage et la version du moteur KV.
- Chaque `bao kv put` crée une nouvelle version et doit donner **toutes** les clés du secret.
- Une seule des trois façons de supprimer efface les données d'une version et laisse les autres.
- `bao kv metadata put` règle le nombre maximal de versions et les métadonnées personnalisées.
- Pour le secret fourni, `bao kv metadata get` montre quelle version a un `deletion_time`. Une version supprimée
  ne se lit pas, mais on peut la faire revenir.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The last command shows the code word, in the field `note`.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La dernière commande montre le mot de code, dans le champ `note`.
""",
    """
**Solution.** On `ops`:
{code}
The code word is `{code_word}`: version {deleted} of `{archive_path}` was deleted (not destroyed), and
`undelete` makes it readable again. After `destroy`, `bao kv metadata get` shows `destroyed true` for
version 1 of `{path}`.
""": """
**Solution.** Sur `ops` :
{code}
Le mot de code est `{code_word}` : la version {deleted} de `{archive_path}` a été supprimée (pas détruite), et
`undelete` la rend de nouveau lisible. Après `destroy`, `bao kv metadata get` montre `destroyed true` pour la
version 1 de `{path}`.
""",
    """
**Questions.**

- the code word of the deleted version: @@{code_word:[0-9A-Za-z._-]*}@@
""": """
**Questions.**

- le mot de code de la version supprimée : @@{code_word:[0-9A-Za-z._-]*}@@
""",
    "a KV version 2 engine at the path asked": "un moteur KV version 2 au chemin demandé",
    "the current version of the secret holds the user and the right "
                                              "password": "la version courante du secret contient l'utilisateur et le bon mot de passe",
    "version 1 is destroyed, the current version is still read": "la version 1 est détruite, la version courante se lit toujours",
    "the maximum number of versions and the owner in the metadata": "le nombre maximal de versions et le propriétaire dans les métadonnées",
    "the code word of the deleted version": "le mot de code de la version supprimée",
    "Part 3 — Policies": "Partie 3 — Les politiques",
    "Who may read what": "Qui peut lire quoi",
    """
Section @@ref:policies@@. The KV mount `{mount}` (given) holds the secrets of several teams, each under the
name of its team: `{team}/app`, `{team}/mail`, `{team}/{restricted}/report`, `{other}/app`... Two members of
the team `{team}` must get an access, each with a password:

| user | password | may | tokens of |
|---|---|---|---|
| `{reader}` | `{reader_password}` | read and list the secrets of `{team}`, **except** everything under `{team}/{restricted}/`; write nothing | {reader_ttl} minutes |
| `{writer}` | `{writer_password}` | read, list, create and change the secrets of `{team}` | {writer_ttl} minutes |

Neither of them may read or write anything of another team, nor administer the server.

1. Write two policies, `{read_policy}` and `{write_policy}`.
2. Enable the method `userpass` (at its default path) and create the two users, each with its policy and the
   lifetime of its tokens.
3. Check by logging in as each of them.
""": """
Section @@ref:policies@@. Le montage KV `{mount}` (fourni) contient les secrets de plusieurs équipes, chacune
sous son nom : `{team}/app`, `{team}/mail`, `{team}/{restricted}/report`, `{other}/app`... Deux membres de
l'équipe `{team}` doivent obtenir un accès, chacun avec un mot de passe :

| utilisateur | mot de passe | peut | jetons de |
|---|---|---|---|
| `{reader}` | `{reader_password}` | lire et lister les secrets de `{team}`, **sauf** tout ce qui est sous `{team}/{restricted}/` ; ne rien écrire | {reader_ttl} minutes |
| `{writer}` | `{writer_password}` | lire, lister, créer et modifier les secrets de `{team}` | {writer_ttl} minutes |

Aucun des deux ne peut lire ni écrire quoi que ce soit d'une autre équipe, ni administrer le serveur.

1. Écrivez deux politiques, `{read_policy}` et `{write_policy}`.
2. Activez la méthode `userpass` (à son chemin par défaut) et créez les deux utilisateurs, chacun avec sa
   politique et la durée de vie de ses jetons.
3. Vérifiez en vous connectant en tant que chacun d'eux.
""",
    """
**Hint 1.** Section @@ref:policies@@ shows a policy of the same shape, the table of the capabilities, and the
commands that create a user and log in as one. The end of section @@ref:kv@@ says under which paths a KV
version 2 mount is read and listed.
""": """
**Indice 1.** La section @@ref:policies@@ montre une politique de la même forme, le tableau des capacités, et
les commandes qui créent un utilisateur et permettent de se connecter sous son nom. La fin de la section
@@ref:kv@@ dit sous quels chemins un montage KV version 2 se lit et se liste.
""",
    """
**Hint 2.**

- A policy names the paths of the **API**: for this mount, the secrets are under `{mount}/data/...` and the
  lists under `{mount}/metadata/...`. A policy on `{mount}/{team}/*` allows nothing.
- The reader needs `read` on the data of its team and `list` on its metadata; the exception is a third path,
  more specific, with `deny`.
- `bao kv put` creates or updates: the writer needs both capabilities, and `read`.
- The policy and the lifetime of the tokens of a user are the parameters `token_policies` and `token_ttl`
  of the user.
- To test: `bao login -method=userpass -no-store username=NAME` prints a token without replacing yours; run
  one command with it as `BAO_TOKEN=... bao kv get ...`.
""": """
**Indice 2.**

- Une politique nomme les chemins de l'**API** : pour ce montage, les secrets sont sous `{mount}/data/...` et
  les listes sous `{mount}/metadata/...`. Une politique sur `{mount}/{team}/*` n'autorise rien.
- Le lecteur a besoin de `read` sur les données de son équipe et de `list` sur ses métadonnées ; l'exception est
  un troisième chemin, plus spécifique, avec `deny`.
- `bao kv put` crée ou met à jour : le rédacteur a besoin des deux capacités, et de `read`.
- La politique et la durée de vie des jetons d'un utilisateur sont les paramètres `token_policies` et
  `token_ttl` de l'utilisateur.
- Pour tester : `bao login -method=userpass -no-store username=NOM` affiche un jeton sans remplacer le vôtre ;
  lancez une commande avec lui sous la forme `BAO_TOKEN=... bao kv get ...`.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The last command logs in as `{reader}` and prints its token, with its policies and its duration.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La dernière commande se connecte en tant que `{reader}` et affiche son jeton, avec ses politiques et sa durée.
""",
    """
**Solution.** On `ops`:
{code}
With the token of `{reader}`: `bao kv get -mount={mount} {team}/app` answers, `{team}/{restricted}/report`
and `{other}/app` are refused (`permission denied`), and so is a `bao kv put`. The evaluation logs in as
both users and tries these requests; the secret it writes as `{writer}` is removed.
""": """
**Solution.** Sur `ops` :
{code}
Avec le jeton de `{reader}` : `bao kv get -mount={mount} {team}/app` répond, `{team}/{restricted}/report` et
`{other}/app` sont refusés (`permission denied`), de même qu'un `bao kv put`. L'évaluation se connecte en tant
que chacun des deux utilisateurs et essaie ces requêtes ; le secret qu'elle écrit en tant que `{writer}` est
supprimé.
""",
    "the reader logs in: its policy alone, tokens of the duration asked": "le lecteur se connecte : sa politique seule, des jetons de la durée demandée",
    "the writer logs in: its policy alone, tokens of the duration asked": "le rédacteur se connecte : sa politique seule, des jetons de la durée demandée",
    "the reader reads and lists the secrets of its team": "le lecteur lit et liste les secrets de son équipe",
    "the reader is refused the restricted secrets, the other team and "
                                              "any write": "le lecteur se voit refuser les secrets restreints, l'autre équipe et toute écriture",
    "the writer reads and writes the secrets of its team": "le rédacteur lit et écrit les secrets de son équipe",
    "the writer is refused the other team; neither user administers the "
                                              "server": "le rédacteur se voit refuser l'autre équipe ; aucun des deux utilisateurs n'administre le serveur",
    "Part 4 — Database accounts on demand": "Partie 4 — Des comptes de base de données à la demande",
    "Database accounts on demand": "Des comptes de base de données à la demande",
    """
Section @@ref:database@@. The MariaDB server of `db` holds the database `{db_name}` (table `{table}`). Until now
every program used the administration account `{admin}` with its password `{password}`. Make OpenBao hand out
accounts instead:

1. Mount a database engine at `{mount}`, with a connection `{db_name}` to the server of `db` (port {port}) as
   `{admin}`.
2. Create the role `{role}`: accounts that may **read** the database `{db_name}` and nothing else, valid
   **{ttl} minutes**, {max_ttl} at most.
3. Ask for credentials and try them from `ops`: `mariadb -h db -u NAME -p` then `SELECT * FROM {table};`.
4. Once this works, make OpenBao the only one that knows the password of `{admin}`: the password above must
   no longer be accepted by `db`.
""": """
Section @@ref:database@@. Le serveur MariaDB de `db` contient la base de données `{db_name}` (table `{table}`).
Jusqu'ici, tous les programmes utilisaient le compte d'administration `{admin}` avec son mot de passe
`{password}`. Faites plutôt distribuer des comptes par OpenBao :

1. Montez un moteur database à `{mount}`, avec une connexion `{db_name}` au serveur de `db` (port {port}) en
   tant que `{admin}`.
2. Créez le rôle `{role}` : des comptes qui peuvent **lire** la base de données `{db_name}` et rien d'autre,
   valables **{ttl} minutes**, {max_ttl} au plus.
3. Demandez des identifiants et essayez-les depuis `ops` : `mariadb -h db -u NOM -p` puis
   `SELECT * FROM {table};`.
4. Une fois que cela fonctionne, faites d'OpenBao le seul à connaître le mot de passe de `{admin}` : le mot de
   passe ci-dessus ne doit plus être accepté par `db`.
""",
    """
**Hint 1.** Section @@ref:database@@ follows the same order: the connection, the role, the credentials and
their lease, then the password of the administration account.
""": """
**Indice 1.** La section @@ref:database@@ suit le même ordre : la connexion, le rôle, les identifiants et leur
bail, puis le mot de passe du compte d'administration.
""",
    """
**Hint 2.**

- The connection is written at `{mount}/config/{db_name}`, with the plug-in for MariaDB, the URL of the
  section where `HOST` is `db`, the name and the password of `{admin}`, and the role in `allowed_roles`.
- The role is written at `{mount}/roles/{role}`: `db_name` is the name of the connection, the lifetimes are
  `default_ttl` and `max_ttl`, and the SQL of `creation_statements` grants `SELECT` on `{db_name}.*`.
- `bao read {mount}/creds/{role}` creates an account. On `db`, `SELECT user FROM mysql.user;` (as root, with
  `mariadb`) lists the accounts: you see it appear, and disappear when its lease ends or is revoked.
- The last step is one write, on the path `rotate-root` of the connection. Run it **after** the connection
  works: the password of the sheet is refused afterwards.
""": """
**Indice 2.**

- La connexion s'écrit à `{mount}/config/{db_name}`, avec le plugin pour MariaDB, l'URL de la section où `HÔTE`
  vaut `db`, le nom et le mot de passe de `{admin}`, et le rôle dans `allowed_roles`.
- Le rôle s'écrit à `{mount}/roles/{role}` : `db_name` est le nom de la connexion, les durées de vie sont
  `default_ttl` et `max_ttl`, et le SQL de `creation_statements` accorde `SELECT` sur `{db_name}.*`.
- `bao read {mount}/creds/{role}` crée un compte. Sur `db`, `SELECT user FROM mysql.user;` (en root, avec
  `mariadb`) liste les comptes : vous le voyez apparaître, puis disparaître quand son bail se termine ou est
  révoqué.
- La dernière étape est une seule écriture, sur le chemin `rotate-root` de la connexion. Lancez-la **après**
  que la connexion fonctionne : le mot de passe de la fiche de séance est ensuite refusé.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The last command answers a `username` and a `password` to try with `mariadb -h db -u ... -p`.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La dernière commande renvoie un `username` et un `password` à essayer avec `mariadb -h db -u ... -p`.
""",
    """
**Solution.** On `ops`:
{code}
`bao read {mount}/creds/{role}` answers a `lease_duration` of {ttl}m and an account `v-...`; with it, `SELECT`
works and `INSERT` answers `ERROR 1142 ... command denied`. After `rotate-root`, `mariadb -h db -u {admin} -p`
with the password of the sheet answers `ERROR 1045 ... Access denied`. At each evaluation the grader asks for
an account, tries it, and revokes its lease: the account is dropped.
""": """
**Solution.** Sur `ops` :
{code}
`bao read {mount}/creds/{role}` renvoie une `lease_duration` de {ttl}m et un compte `v-...` ; avec lui, `SELECT`
fonctionne et `INSERT` répond `ERROR 1142 ... command denied`. Après `rotate-root`, `mariadb -h db -u {admin} -p`
avec le mot de passe de la fiche de séance répond `ERROR 1045 ... Access denied`. Chaque évaluation demande un
compte, l'essaie et révoque son bail : le compte est supprimé.
""",
    "a database engine at the path asked": "un moteur database au chemin demandé",
    "the connection asked exists and works: credentials are issued": "la connexion demandée existe et fonctionne : des identifiants sont délivrés",
    "the accounts live the duration asked, with the maximum asked": "les comptes vivent la durée demandée, avec le maximum demandé",
    "an account of the role reads the database": "un compte du rôle lit la base de données",
    "an account of the role cannot write": "un compte du rôle ne peut pas écrire",
    "once its lease is revoked, the account is gone": "une fois son bail révoqué, le compte a disparu",
    "the password of the sheet is refused, and OpenBao still issues "
                                              "accounts": "le mot de passe de la fiche de séance est refusé, et OpenBao délivre toujours des comptes",
    "Part 5 — The identity of an application": "Partie 5 — L'identité d'une application",
    "An application without a secret on disk": "Une application sans secret sur le disque",
    """
Section @@ref:approle@@. On `app`, the application `{service}` (service `lab-app`) has its API key written in
`{env}`. That key is burnt. The new one is `{api_key}`, and it must **never be written on `app`**: the
application will ask OpenBao for it.

1. On `bao2`, write the new key in the KV mount `{mount}` (given), secret `{secret}`, key `{key}`.
2. Write a policy `{policy}` that allows reading that secret, and nothing else.
3. Enable the method `approle` (at its default path) and create the role `{role}`: the policy `{policy}`,
   tokens of **{ttl} minutes**, and secret-ids and tokens usable **only from the address of `app`**
   (`{cidr}`).
4. On `app`, put the role-id in `{role_id}` and a secret-id in `{secret_id}`: files that only the account
   `{user}` reads. Replace the key in `{env}` by the settings that name OpenBao (the table of the section),
   and restart the service.

Check from `ops`: `curl http://app:{port}/status` answers `"source": "openbao"` and `"ready": true`. At the
end no file of `app` holds the new key, nor the old one.
""": """
Section @@ref:approle@@. Sur `app`, l'application `{service}` (service `lab-app`) a sa clé d'API écrite dans
`{env}`. Cette clé est grillée. La nouvelle est `{api_key}`, et elle ne doit **jamais être écrite sur `app`** :
l'application la demandera à OpenBao.

1. Sur `bao2`, écrivez la nouvelle clé dans le montage KV `{mount}` (fourni), secret `{secret}`, clé `{key}`.
2. Écrivez une politique `{policy}` qui autorise la lecture de ce secret, et rien d'autre.
3. Activez la méthode `approle` (à son chemin par défaut) et créez le rôle `{role}` : la politique `{policy}`,
   des jetons de **{ttl} minutes**, et des secret-id et des jetons utilisables **seulement depuis l'adresse de
   `app`** (`{cidr}`).
4. Sur `app`, mettez le role-id dans `{role_id}` et un secret-id dans `{secret_id}` : des fichiers que seul le
   compte `{user}` lit. Remplacez la clé dans `{env}` par les réglages qui désignent OpenBao (le tableau de la
   section), et redémarrez le service.

Vérifiez depuis `ops` : `curl http://app:{port}/status` répond `"source": "openbao"` et `"ready": true`. À la
fin, aucun fichier de `app` ne contient la nouvelle clé, ni l'ancienne.
""",
    """
**Hint 1.** Section @@ref:approle@@: the commands of the role and of its two identifiers, the two parameters
that bind them to an address, and the table of the settings of the application. The policy is written as in
section @@ref:policies@@.
""": """
**Indice 1.** Section @@ref:approle@@ : les commandes du rôle et de ses deux identifiants, les deux paramètres
qui les lient à une adresse, et le tableau des réglages de l'application. La politique s'écrit comme dans la
section @@ref:policies@@.
""",
    """
**Hint 2.**

- The policy needs one path, with `read`: the secret as the API names it, `{mount}/data/{service}/*`.
- The role takes `token_policies`, `token_ttl`, and the two `..._bound_cidrs` parameters with `{cidr}`.
- The role-id is read, the secret-id is generated by a write; `-field=` gives the value alone. From `ops`,
  `... | ssh app 'umask 077; cat > FILE'` writes it on `app` without showing it, then `chown {user}:` gives
  the file to the service.
- In `{env}`: remove the line `API_KEY`, add `BAO_ADDR`, `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE`,
  `BAO_SECRET_MOUNT` and `BAO_SECRET_PATH`, then `systemctl restart lab-app`.
- `"ready": false` in the status: its field `error` is the answer of OpenBao. A login tried from `ops` with
  the two identifiers is refused: this is what the binding to the address is for.
""": """
**Indice 2.**

- La politique a besoin d'un seul chemin, avec `read` : le secret tel que l'API le nomme,
  `{mount}/data/{service}/*`.
- Le rôle prend `token_policies`, `token_ttl`, et les deux paramètres `..._bound_cidrs` avec `{cidr}`.
- Le role-id se lit, le secret-id est généré par une écriture ; `-field=` donne la valeur seule. Depuis `ops`,
  `... | ssh app 'umask 077; cat > FICHIER'` l'écrit sur `app` sans l'afficher, puis `chown {user}:` donne le
  fichier au service.
- Dans `{env}` : supprimez la ligne `API_KEY`, ajoutez `BAO_ADDR`, `BAO_ROLE_ID_FILE`, `BAO_SECRET_ID_FILE`,
  `BAO_SECRET_MOUNT` et `BAO_SECRET_PATH`, puis `systemctl restart lab-app`.
- `"ready": false` dans l'état de l'application : son champ `error` est la réponse d'OpenBao. Une connexion
  tentée depuis `ops` avec les deux identifiants est refusée : c'est à cela que sert la liaison à l'adresse.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The last command must answer `"source": "openbao"` and `"ready": true`.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La dernière commande doit répondre `"source": "openbao"` et `"ready": true`.
""",
    """
**Solution.** On `ops` (the files of `app` are written through SSH):
{code}
`curl http://app:{port}/status` answers `"source": "openbao"`, `"role": "{role}"`, `"ready": true`. The
evaluation asks the application for an HMAC of a nonce with its key, generates a secret-id and tries it from
`bao2` (refused: `unauthorized by CIDR restrictions`, then destroyed), and searches the key, old and new, in
the files of `app` under {dirs}.
""": """
**Solution.** Sur `ops` (les fichiers de `app` sont écrits par SSH) :
{code}
`curl http://app:{port}/status` répond `"source": "openbao"`, `"role": "{role}"`, `"ready": true`. L'évaluation
demande à l'application un HMAC d'un nonce avec sa clé, génère un secret-id et l'essaie depuis `bao2` (refusé :
`unauthorized by CIDR restrictions`, puis détruit), et cherche la clé, l'ancienne et la nouvelle, dans les
fichiers de `app` sous {dirs}.
""",
    "the new key is in the secret of the application": "la nouvelle clé est dans le secret de l'application",
    "the policy allows reading that secret and nothing else": "la politique autorise la lecture de ce secret et rien d'autre",
    "the role: its policy, the duration of its tokens, bound to the address "
                                              "of app": "le rôle : sa politique, la durée de ses jetons, lié à l'adresse de app",
    "a login with the role from another machine is refused": "une connexion avec le rôle depuis une autre machine est refusée",
    "the application logged in with the role and holds the new key": "l'application s'est connectée avec le rôle et détient la nouvelle clé",
    "no file of app holds the key, and only their owner reads the two "
                                              "identifiers": "aucun fichier de app ne contient la clé, et seul leur propriétaire lit les deux identifiants",
    "Part 6 — Encryption as a service": "Partie 6 — Le chiffrement en tant que service",
    "Encryption as a service": "Le chiffrement en tant que service",
    """
Section @@ref:transit@@. On `bao2`, from `ops`:

1. **A message.** The secret `{inbox}` of the KV mount `{notes}` (given) holds a ciphertext, and says which
   transit mount and which key made it. Decrypt it, and type the message below.
2. **A key of your own.** Mount a transit engine at `{mount}` and create the key `{key}`. Rotate it once, and
   forbid decryption with its version 1. Encrypt the text `{plaintext}` with the key and write the ciphertext
   in the secret `{outbox}` of the mount `{notes}`, under the key `ciphertext`.
3. **The state of an OpenTofu project.** The project of `{dir}` on `ops` is applied; its state is in clear.
   Create a second key, `{state_key}`, in your mount, and a policy `{policy}` that allows what OpenTofu needs
   on that key and nothing else. Add the encryption to the project (in a new file `{file}`), and apply
   **with a token that has this policy only**.
""": """
Section @@ref:transit@@. Sur `bao2`, depuis `ops` :

1. **Un message.** Le secret `{inbox}` du montage KV `{notes}` (fourni) contient un texte chiffré, et dit quel
   montage transit et quelle clé l'ont produit. Déchiffrez-le, et saisissez le message ci-dessous.
2. **Une clé à vous.** Montez un moteur transit à `{mount}` et créez la clé `{key}`. Faites-la tourner une
   fois, et interdisez le déchiffrement avec sa version 1. Chiffrez le texte `{plaintext}` avec la clé et
   écrivez le texte chiffré dans le secret `{outbox}` du montage `{notes}`, sous la clé `ciphertext`.
3. **L'état d'un projet OpenTofu.** Le projet de `{dir}` sur `ops` est appliqué ; son état est en clair. Créez
   une seconde clé, `{state_key}`, dans votre montage, et une politique `{policy}` qui autorise ce dont OpenTofu
   a besoin sur cette clé et rien d'autre. Ajoutez le chiffrement au projet (dans un nouveau fichier `{file}`),
   et appliquez **avec un jeton qui n'a que cette politique**.
""",
    """
**Hint 1.** Section @@ref:transit@@, in the order of the three steps: encrypting and decrypting, the rotation
and the minimum version, then the block that encrypts an OpenTofu state and the two paths its token needs.
""": """
**Indice 1.** Section @@ref:transit@@, dans l'ordre des trois étapes : chiffrer et déchiffrer, la rotation et
la version minimale, puis le bloc qui chiffre un état OpenTofu et les deux chemins dont son jeton a besoin.
""",
    """
**Hint 2.**

- `bao kv get -mount={notes} {inbox}` shows the ciphertext and the names of the mount and of the key. The
  answer of `decrypt` is in base64.
- The plaintext you encrypt must be given in base64 too. Encrypt **after** the rotation: the ciphertext must
  start with `vault:v2:`, otherwise the key refuses to read it once version 1 is forbidden.
- The minimum version is a setting of the key, written on its path `config`.
- The policy has two paths with `update`: the data key and the decryption, both for `{state_key}`.
- `bao token create -policy=... -no-default-policy -field=token` prints a token with that policy alone; give
  it to OpenTofu in `BAO_TOKEN` for the `tofu apply`, and remove it from your shell afterwards (`unset`),
  otherwise your next `bao` commands use it.
- After the `apply`, `jq keys terraform.tfstate` shows `encrypted_data` and no resource.
""": """
**Indice 2.**

- `bao kv get -mount={notes} {inbox}` montre le texte chiffré et les noms du montage et de la clé. La réponse
  de `decrypt` est en base64.
- Le texte en clair que vous chiffrez doit lui aussi être donné en base64. Chiffrez **après** la rotation : le
  texte chiffré doit commencer par `vault:v2:`, sinon la clé refuse de le lire une fois la version 1 interdite.
- La version minimale est un réglage de la clé, écrit sur son chemin `config`.
- La politique a deux chemins avec `update` : la clé de données et le déchiffrement, tous deux pour
  `{state_key}`.
- `bao token create -policy=... -no-default-policy -field=token` affiche un jeton avec cette seule politique ;
  donnez-le à OpenTofu dans `BAO_TOKEN` pour le `tofu apply`, et retirez-le de votre shell ensuite (`unset`),
  sinon vos prochaines commandes `bao` l'utilisent.
- Après l'`apply`, `jq keys terraform.tfstate` montre `encrypted_data` et aucune ressource.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The third line prints the message.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La troisième ligne affiche le message.
""",
    """
**Solution.** On `ops`:
{code}
The message is `{message}`. The ciphertext written in `{outbox}` starts with `vault:v2:`; `tofu apply` reports
no change and writes the state encrypted (`encrypted_data`, `encryption_version`, `meta`, where the data key
encrypted by `{state_key}` is kept). The evaluation decrypts the ciphertext of `{outbox}`, asks what a token of
the policy `{policy}` may do, and reads in the audit file of `bao2` the policies of the tokens that asked a
data key of `{state_key}`: one of them must have held `{policy}` alone.
""": """
**Solution.** Sur `ops` :
{code}
Le message est `{message}`. Le texte chiffré écrit dans `{outbox}` commence par `vault:v2:` ; `tofu apply` ne
signale aucun changement et écrit l'état chiffré (`encrypted_data`, `encryption_version`, `meta`, où est gardée
la clé de données chiffrée par `{state_key}`). L'évaluation déchiffre le texte chiffré de `{outbox}`, demande ce
que peut faire un jeton de la politique `{policy}`, et lit dans le fichier d'audit de `bao2` les politiques des
jetons qui ont demandé une clé de données de `{state_key}` : l'un d'eux doit avoir porté `{policy}` seule.
""",
    """
**Questions.**

- the message of the given ciphertext: @@{message:[0-9A-Za-z._-]*}@@
""": """
**Questions.**

- le message du texte chiffré fourni : @@{message:[0-9A-Za-z._-]*}@@
""",
    "the message of the given ciphertext": "le message du texte chiffré fourni",
    "the key exists, was rotated, and its version 1 no longer decrypts": "la clé existe, a subi une rotation, et sa version 1 ne déchiffre plus",
    "the ciphertext stored is the text asked, encrypted by the rotated key": "le texte chiffré stocké est le texte demandé, chiffré par la clé après sa rotation",
    "the state of the project is encrypted with a key of OpenBao": "l'état du projet est chiffré avec une clé d'OpenBao",
    "the policy allows the data key and the decryption of the state key, "
                                              "and nothing else": "la politique autorise la clé de données et le déchiffrement pour la clé de l'état, et rien d'autre",
    "the data key of the state was asked by a token with that policy "
                                              "alone": "la clé de données de l'état a été demandée par un jeton qui n'avait que cette politique",
    "Bonus — Certificates on demand": "Bonus — Des certificats à la demande",
    "Bonus: certificates on demand": "Bonus : des certificats à la demande",
    """
Section @@ref:pki@@. On `app`, a second service, `lab-portal`, serves a page over TLS on port {port}. It is
stopped: it has no certificate. It reads its certificate in `{cert}` and its key in `{key}`, as the account
`{user}`.

1. On `bao2`, mount a PKI engine at `{mount}` and generate its CA, with the name `{ca_name}`.
2. Create the role `{role}`: names **under `{domain}`** only, certificates of **{hours} hours** at most.
3. Issue a certificate for `{fqdn}`, install it with its key on `app`, then enable and start `lab-portal`.

Check from `ops`, with the CA of your mount as the only trusted authority:
`curl -s https://bao2:8200/v1/{mount}/ca/pem > ca.pem` then `curl --cacert ca.pem https://{fqdn}:{port}/`
(the name `{fqdn}` is known to every machine).
""": """
Section @@ref:pki@@. Sur `app`, un second service, `lab-portal`, sert une page en TLS sur le port {port}. Il
est arrêté : il n'a pas de certificat. Il lit son certificat dans `{cert}` et sa clé dans `{key}`, sous le
compte `{user}`.

1. Sur `bao2`, montez un moteur PKI à `{mount}` et générez sa CA, avec le nom `{ca_name}`.
2. Créez le rôle `{role}` : des noms **sous `{domain}`** seulement, des certificats de **{hours} heures** au
   plus.
3. Émettez un certificat pour `{fqdn}`, installez-le avec sa clé sur `app`, puis activez et démarrez
   `lab-portal`.

Vérifiez depuis `ops`, avec la CA de votre montage comme seule autorité de confiance :
`curl -s https://bao2:8200/v1/{mount}/ca/pem > ca.pem` puis `curl --cacert ca.pem https://{fqdn}:{port}/`
(le nom `{fqdn}` est connu de toutes les machines).
""",
    """
**Hint 1.** Section @@ref:pki@@ has the five commands, in order: the mount, its longest lifetime, the CA, a
role, a certificate.
""": """
**Indice 1.** La section @@ref:pki@@ contient les cinq commandes, dans l'ordre : le montage, sa plus longue
durée de vie, la CA, un rôle, un certificat.
""",
    """
**Hint 2.**

- The role takes `allowed_domains`, `allow_subdomains=true` and `max_ttl`.
- `issue` answers the certificate and its private key together, once: use `-format=json` and keep the
  answer in a file until both are installed, then remove it.
- The key must be readable by `{user}` and by nobody else.
- `systemctl status lab-portal` says why the service does not start when a file is missing or when the key
  does not match the certificate.
""": """
**Indice 2.**

- Le rôle prend `allowed_domains`, `allow_subdomains=true` et `max_ttl`.
- `issue` renvoie le certificat et sa clé privée ensemble, une seule fois : utilisez `-format=json` et gardez la
  réponse dans un fichier jusqu'à ce que les deux soient installés, puis supprimez-le.
- La clé doit être lisible par `{user}` et par personne d'autre.
- `systemctl status lab-portal` dit pourquoi le service ne démarre pas quand un fichier manque ou quand la clé
  ne correspond pas au certificat.
""",
    """
**Hint 3.** On `ops`:

```
{code}
```

The last command must answer `"tls": true`.
""": """
**Indice 3.** Sur `ops` :

```
{code}
```

La dernière commande doit répondre `"tls": true`.
""",
    """
**Solution.** On `ops`:
{code}
The evaluation reads the CA and the role on `bao2`, and from `ops` checks the certificate that `app` presents
on port {port} against `{mount}/ca/pem`: the chain, the name `{fqdn}`, and a lifetime of {hours} hours at most.
""": """
**Solution.** Sur `ops` :
{code}
L'évaluation lit la CA et le rôle sur `bao2`, et vérifie depuis `ops`, avec `{mount}/ca/pem`, le certificat
que `app` présente sur le port {port} : la chaîne, le nom `{fqdn}`, et une durée de vie de {hours} heures au
plus.
""",
    "the PKI engine and its CA, with the name asked": "le moteur PKI et sa CA, avec le nom demandé",
    "the role: the domain and its subdomains, the maximum lifetime": "le rôle : le domaine et ses sous-domaines, la durée de vie maximale",
    "the portal presents a certificate of that CA for its name, of the "
                                              "lifetime allowed": "le portail présente un certificat de cette CA pour son nom, de la durée de vie autorisée",
}}
