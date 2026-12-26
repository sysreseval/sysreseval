"""Active Directory with Samba: a domain controller, its members, and what the grader asks them.

The grading of a domain is behavioural, from a hidden machine that plays the clients:

- **The directory** (``lib/ad_probe.py``, copied by :func:`install_ad_probe`; it uses the Samba Python
  library of the image ``ad13``): :func:`ad_directory` reads the names of the domain, its password
  policy, the owners of its roles and the objects of a few searches; :func:`ad_policy` measures
  the policy with an account of its own; :func:`ad_replication` writes on one controller and reads
  on the other one, both ways.  Each takes the path of a specification (:func:`write_spec`), so no
  password is on a command line of an archive.
- **Tickets**: ``kerberos.kinit_test``, with the ``krb5.conf`` of :func:`render_probe_krb5_conf`, which
  names the KDC of each realm: a ticket then says something of that controller and of no DNS.
  :func:`ticket_session` opens an SMB session with a ticket and with nothing else.
- **Members**: :func:`parse_testjoin`, :func:`parse_domain_id`.

The other functions write the files (:func:`render_hosts`, :func:`render_resolv_conf`,
:func:`render_probe_krb5_conf`, :func:`render_member_smb_conf`, :func:`render_site_resolver`) and the
commands (:func:`provision_command`, :func:`dc_ready_cmd`) that both the states and the
solutions of a lab show.
"""
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0

from ad_probe import base_dn
import kerberos
import samba

PROBE_PATH = "/usr/local/sbin/sre-ad-probe"
SPEC_DIR = "/etc/sre-ad"
DC_UNIT = "samba-ad-dc"
SMB_CONF = samba.SMB_CONF
KRB5_CONF = "/etc/krb5.conf"
DC_KRB5_CONF = "/var/lib/samba/private/krb5.conf"
SYSVOL = "/var/lib/samba/sysvol"
SSSD_CONF = "/etc/sssd/sssd.conf"
KEYTAB = "/etc/krb5.keytab"
NSSWITCH = "/etc/nsswitch.conf"
ROLES = ("schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns")

#: userAccountControl
ACCOUNT_DISABLED = 0x2
PASSWORD_NEVER_EXPIRES = 0x10000
#: the intervals of the directory are in units of 100 ns
_TICKS = 10_000_000


def fqdn(machine: str, domain: str) -> str:
    return f"{machine}.{domain}"


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------


def render_hosts(machine: str, address=None, domain: str = "", others: Iterable[Tuple[object, str]] = ()) -> str:
    """``/etc/hosts``: the machine under its full name on its LAN address, or, without *address*,
    under its short name on 127.0.1.1 (what the Debian installer writes)."""
    own = f"{address} {fqdn(machine, domain)} {machine}" if address else f"127.0.1.1 {machine}"
    return "\n".join(["127.0.0.1 localhost", own, *(f"{a} {names}" for a, names in others)]) + "\n"


def render_resolv_conf(servers: Sequence, search: str = "") -> str:
    return (f"search {search}\n" if search else "") + "".join(f"nameserver {server}\n" for server in servers)


def render_probe_krb5_conf(kdcs: Mapping[str, object]) -> str:
    """The ``krb5.conf`` of the grader's machine: ``{domain: address of its KDC}``, no DNS involved."""
    realms = "".join(f"    {domain.upper()} = {{\n        kdc = {address}\n    }}\n" for domain, address in kdcs.items())
    names = "".join(f"    .{domain} = {domain.upper()}\n" for domain in kdcs)
    return ("[libdefaults]\n    dns_lookup_realm = false\n    dns_lookup_kdc = false\n    rdns = false\n"
            f"    default_realm = {next(iter(kdcs)).upper()}\n\n[realms]\n{realms}\n[domain_realm]\n{names}")


def member_options(domain: str, netbios: str, low: int, high: int) -> Dict[str, str]:
    """``[global]`` of a member whose users get the numbers *low* to *high* (idmap ``rid``)."""
    return {
        "workgroup": netbios,
        "realm": domain.upper(),
        "security": "ads",
        "winbind use default domain": "yes",
        "idmap config * : backend": "tdb",
        "idmap config * : range": "3000-7999",
        f"idmap config {netbios} : backend": "rid",
        f"idmap config {netbios} : range": f"{low}-{high}",
        "template shell": "/bin/bash",
    }


def render_member_smb_conf(domain: str, netbios: str, low: int, high: int,
                           shares: Mapping[str, Mapping[str, str]]) -> str:
    text = samba.render_share("global", member_options(domain, netbios, low, high))
    for name, options in shares.items():
        text += "\n" + samba.render_share(name, dict(options))
    return text


def render_site_resolver(domains: Mapping[str, Sequence], records: Iterable[Tuple[str, object]] = (),
                         pointers: Iterable[Tuple[object, str]] = ()) -> str:
    """``unbound.conf`` of a site resolver without Internet: each domain asked to its controllers, the
    *records* ``(name, address)`` and *pointers* ``(address, name)`` answered by itself, NXDOMAIN at once for
    anything else.  Nothing is kept for long: a controller may start, move or stop at any time."""
    lines = ["server:", "    interface: 0.0.0.0", "    access-control: 0.0.0.0/0 allow",
             '    module-config: "iterator"', "    cache-max-ttl: 5", "    cache-max-negative-ttl: 1",
             "    infra-host-ttl: 2", "    unblock-lan-zones: yes", "    insecure-lan-zones: yes",
             '    local-zone: "test." nodefault', '    local-zone: "." static']
    lines += [f'    local-zone: "{domain}." transparent' for domain in domains]
    lines += [f'    local-data: "{name}. 300 IN A {address}"' for name, address in records]
    lines += [f'    local-data-ptr: "{address} 300 {name}"' for address, name in pointers]
    for domain, controllers in domains.items():
        lines += ["forward-zone:", f'    name: "{domain}."', "    forward-no-cache: yes"]
        lines += [f"    forward-addr: {address}" for address in controllers]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def provision_command(domain: str, netbios: str, password: str, forwarder) -> str:
    return (f"samba-tool domain provision --realm={domain.upper()} --domain={netbios} --server-role=dc "
            f"--dns-backend=SAMBA_INTERNAL --adminpass={shlex.quote(password)} "
            f"--option={shlex.quote(f'dns forwarder = {forwarder}')}")


def one_worker_cmd() -> str:
    """One process per service of a given controller in place of four: 60 to 200 MiB less once it is used."""
    return f"sed -i 's/^\\[global\\]/&\\n\\tprefork children = 1/' {SMB_CONF}"


def dc_ready_cmd(password: str, seconds: int = 60) -> str:
    """Wait until the controller of this machine answers itself in LDAP and Administrator gets a ticket (always exit 0)."""
    ask = ("ldapsearch -x -H ldap://127.0.0.1 -s base -b '' defaultNamingContext >/dev/null 2>&1 && "
           f"printf '%s\\n' {shlex.quote(password)} | KRB5CCNAME=FILE:/tmp/.sre-ready kinit Administrator >/dev/null 2>&1")
    return f"for i in $(seq {int(seconds) * 2}); do {ask} && break; sleep 0.5; done; rm -f /tmp/.sre-ready"


def nsswitch_cmd(source: str) -> str:
    """Add *source* (``sss``, ``winbind``) to the accounts and groups of ``nsswitch.conf``."""
    return f"sed -i -E '/{source}/! s/^(passwd|group):.*/& {source}/' {NSSWITCH}"


def sssd_restart_cmd() -> str:
    """Restart sssd without what it remembers (systemd refuses a sixth start within ten seconds)."""
    return ("systemctl stop sssd; rm -f /var/lib/sss/db/* /var/lib/sss/mc/*; systemctl reset-failed sssd 2>/dev/null; "
            "systemctl start sssd 2>/dev/null; true")


# ---------------------------------------------------------------------------
# the probe
# ---------------------------------------------------------------------------


def install_ad_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    script = Path(__file__).with_name("ad_probe.py").read_text()
    net_scheme.file(machine, PROBE_PATH, script, permissions=0o755, step=step)


def spec_path(name: str) -> str:
    return f"{SPEC_DIR}/{name}.json"


def write_spec(net_scheme: NetScheme0, machine: str, name: str, spec: Mapping, step: int = 1) -> None:
    net_scheme.file(machine, spec_path(name), json.dumps(spec, indent=1, sort_keys=True) + "\n", permissions=0o600,
                    step=step)


def populate(net_scheme: NetScheme0, machine: str, spec: Mapping, step: int = 1) -> None:
    """Fill the domain of the controller *machine*: the units, accounts and groups of *spec* (a
    :func:`connection` and the keys ``units``, ``users``, ``groups``); nothing of it stays on the machine."""
    install_ad_probe(net_scheme, machine, step=step)
    write_spec(net_scheme, machine, "populate", spec, step=step)
    net_scheme.cmd(machine, f"{probe_cmd('populate', 'populate')}; rm -rf {PROBE_PATH} {SPEC_DIR}", step=step)


def connection(address, domain: str, netbios: str, password: str, user: str = "Administrator") -> dict:
    """The keys every specification has."""
    return {"server": str(address), "domain": domain, "netbios": netbios, "user": user, "password": password}


def by_name(name: str, *attributes: str) -> dict:
    """A search of :func:`ad_directory` for one account, group or machine."""
    return {"filter": f"(sAMAccountName={name})", "attributes": list(attributes)}


def probe_cmd(command: str, name: str) -> str:
    return f"{PROBE_PATH} {command} {spec_path(name)} 2>/dev/null"


def parse_facts(output: Optional[str]) -> dict:
    """The JSON document of the probe, ``{}`` before it ran or when it is no document."""
    for line in reversed((output or "").splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            return value if isinstance(value, dict) else {}
    return {}


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _int(value, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass
class DirectoryFacts:
    connected: bool = False
    error: str = ""
    naming_context: str = ""
    host_name: str = ""
    netbios: str = ""
    policy: Dict[str, int] = field(default_factory=dict)
    roles: Dict[str, str] = field(default_factory=dict)
    objects: Dict[str, List[dict]] = field(default_factory=dict)

    def entry(self, label: str) -> dict:
        """The one object of the search *label* (``{}`` when there is none)."""
        found = self.objects.get(label)
        return _dict(found[0]) if isinstance(found, list) and found else {}

    def value(self, label: str, attribute: str) -> str:
        values = self.entry(label).get(attribute)
        return str(values[0]) if isinstance(values, list) and values else ""

    def values(self, label: str, attribute: str) -> List[str]:
        values = self.entry(label).get(attribute)
        return [str(v) for v in values] if isinstance(values, list) else []

    def number(self, label: str, attribute: str) -> Optional[int]:
        return _int(self.value(label, attribute))

    def inside(self, label: str, container: str) -> bool:
        """The object is directly in *container* (``OU=Berlin,DC=...``)."""
        return same_dn(parent_dn(self.entry(label).get("dn", "")), container)

    def member_of(self, label: str, group: str) -> bool:
        """The object names the group of the search *group* in its ``memberOf``."""
        wanted = self.entry(group).get("dn", "")
        return bool(wanted) and any(same_dn(dn, wanted) for dn in self.values(label, "memberOf"))

    def holds_every_role(self, controller: str) -> bool:
        return all(self.roles.get(role, "").lower() == controller.lower() for role in ROLES)


def parse_directory(output: Optional[str]) -> DirectoryFacts:
    facts = parse_facts(output)
    root = _dict(facts.get("root"))
    return DirectoryFacts(connected=facts.get("connected") is True, error=str(facts.get("error", "")),
                          naming_context=str(root.get("defaultNamingContext", "")),
                          host_name=str(root.get("dnsHostName", "")), netbios=str(facts.get("netbios", "")),
                          policy={k: v for k, v in _dict(facts.get("policy")).items() if isinstance(v, int)},
                          roles={k: str(v) for k, v in _dict(facts.get("roles")).items()},
                          objects=_dict(facts.get("objects")))


@dataclass
class PolicyFacts:
    connected: bool = False
    lengths: Dict[str, str] = field(default_factory=dict)
    group_policy: str = ""
    group_lengths: Dict[str, str] = field(default_factory=dict)
    locked_after: Optional[int] = None

    def minimum(self, length: int) -> bool:
        """A password one character shorter than *length* is refused for its length, one of *length* accepted."""
        return _is_minimum(self.lengths, length)

    def group_minimum(self, length: int) -> bool:
        return _is_minimum(self.group_lengths, length)


def _is_minimum(answers: Mapping[str, str], length: int) -> bool:
    return answers.get(str(length - 1)) == "short" and answers.get(str(length)) == "accepted"


def parse_policy(output: Optional[str]) -> PolicyFacts:
    facts = parse_facts(output)
    return PolicyFacts(connected=facts.get("connected") is True, lengths=_dict(facts.get("lengths")),
                       group_policy=str(facts.get("group_policy", "")), group_lengths=_dict(facts.get("group_lengths")),
                       locked_after=_int(facts.get("locked_after")))


@dataclass
class ReplicationFacts:
    first_to_second: bool = False
    second_to_first: bool = False


def parse_replication(output: Optional[str]) -> ReplicationFacts:
    facts = parse_facts(output)

    def arrived(way):
        return _dict(facts.get(way)).get("read") is True

    return ReplicationFacts(arrived("first_to_second"), arrived("second_to_first"))


# ---------------------------------------------------------------------------
# names, dates, members
# ---------------------------------------------------------------------------


def _dn_parts(dn: str) -> List[str]:
    return [part.strip().lower() for part in re.split(r"(?<!\\),", dn or "") if part.strip()]


def same_dn(a: str, b: str) -> bool:
    return bool(_dn_parts(a)) and _dn_parts(a) == _dn_parts(b)


def parent_dn(dn: str) -> str:
    return ",".join(re.split(r"(?<!\\),", dn or "")[1:])


def minutes(interval: Optional[int]) -> Optional[int]:
    """A negative interval of the directory (``lockoutDuration``, 100 ns units) in minutes."""
    return None if interval is None else round(-interval / _TICKS / 60)


def parse_keytab_keys(output: Optional[str]) -> List[Tuple[str, str]]:
    """``klist -ke``: ``[(principal without its realm, key type)]``."""
    return [(m.group(1), m.group(2)) for m in
            re.finditer(r"^\s*\d+\s+(\S+)@\S+\s+\(([^)]*)\)\s*$", output or "", re.MULTILINE)]


def parse_testjoin(output: Optional[str]) -> bool:
    """``adcli testjoin`` (its message is misspelt) or ``net ads testjoin``: the machine account works."""
    text = output or ""
    return re.search(r"^\s*(Suc+essfully validated join|Join is OK)", text, re.MULTILINE) is not None


def testjoin_cmd(domain: str = "") -> str:
    """The machine account tested against the controller: with sssd's tools for *domain*, else with Samba's."""
    if domain:
        return f"timeout 15 adcli testjoin -D {shlex.quote(domain)} 2>&1"
    return "timeout 15 net ads testjoin 2>&1"


@dataclass
class DomainId:
    uid: int = -1
    user: str = ""
    groups: Tuple[str, ...] = ()


def parse_domain_id(output: Optional[str]) -> DomainId:
    """The output of ``id USER``, whose names may hold spaces (``domain users``)."""
    text = output or ""
    m = re.match(r"^\s*uid=(\d+)\(([^)]*)\)", text)
    if not m:
        return DomainId()
    groups = re.search(r"groups=(.*)$", text, re.MULTILINE)
    names = tuple(re.findall(r"\d+\(([^)]*)\)", groups.group(1))) if groups else ()
    return DomainId(int(m.group(1)), m.group(2), names)


def short_name(name: str) -> str:
    """``EXAMPLE\\zoe``, ``zoe@ad.example.org`` and ``zoe`` are the same account: ``zoe``."""
    return name.rpartition("\\")[2].partition("@")[0].lower()


def ticket_session_cmd(principal: str, password: str, host, share: str, commands: Sequence[str] = ("ls",),
                       ccache: str = "/tmp/.sre-smb", **kwargs) -> str:
    """A ticket for *principal*, then a session of *share* opened with that ticket alone (*host* = a name)."""
    kinit = (f"rm -f {ccache}; printf '%s\\n' {shlex.quote(password)} | KRB5CCNAME=FILE:{ccache} "
             f"kinit {shlex.quote(principal)} >/dev/null 2>&1")
    return f"{kinit}; {samba.smb_session_cmd(host, share, commands=commands, ccache=ccache, **kwargs)}; rm -f {ccache}"


# ---------------------------------------------------------------------------
# grade-side wrappers, one test each
# ---------------------------------------------------------------------------


def _run(grade: Grade0, machine: str, command: str, step: int, timeout: int) -> str:
    return grade.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]


def ad_directory(grade: Grade0, machine: str, name: str, step: int = 1, timeout: int = 30) -> DirectoryFacts:
    return parse_directory(_run(grade, machine, probe_cmd("directory", name), step, timeout))


def ad_policy(grade: Grade0, machine: str, name: str, step: int = 1, timeout: int = 40) -> PolicyFacts:
    return parse_policy(_run(grade, machine, probe_cmd("policy", name), step, timeout))


def ad_replication(grade: Grade0, machine: str, name: str, step: int = 1, timeout: int = 60) -> ReplicationFacts:
    return parse_replication(_run(grade, machine, probe_cmd("replication", name), step, timeout))


def ticket_session(grade: Grade0, machine: str, principal: str, password: str, host, share: str,
                   commands: Sequence[str] = ("ls",), step: int = 1, **kwargs) -> samba.SmbSession:
    timeout = int(kwargs.get("timeout", samba.DEFAULT_TIMEOUT))
    command = ticket_session_cmd(principal, password, host, share, commands, **kwargs)
    return samba.parse_smb_session(_run(grade, machine, command, step, timeout + 20))


def ticket(grade: Grade0, machine: str, user: str, domain: str, password: str, tag: str, step: int = 1) -> dict:
    """A ticket for *user* of *domain* (a cache of its own for each *tag*: the tests run together)."""
    return kerberos.kinit_test(grade, machine, f"{user}@{domain.upper()}", password, f"/tmp/.sre-cc-{tag}", step=step)
