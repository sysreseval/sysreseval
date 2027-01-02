"""Configuration files of ``sre-web`` and ``sre-agent``: TOML (stdlib ``tomllib``) read into
dataclasses with defaults and validation.  Unknown keys are refused (a typo must not silently
leave a default in place).  Durations are written as ``"2h"``, ``"30m"``, ``"90s"`` or a number
of seconds; ``listen`` as ``"host:port"`` (an IPv6 address between brackets).  A file may import
other files (``import = ["web.d"]``: a directory, a glob or a file), merged before the validation
by ``read_config``."""
import dataclasses
import glob
import ipaddress
import math
import mimetypes
import os
import re
import stat
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

#: Minimum length of the portal secret and of an agent token.
MIN_SECRET_LENGTH = 16
#: What every secret of the example files (scripts/etc/web.toml, agent.toml) starts with.  These
#: values are public: no reader of a configuration takes one (``check_not_example``).
EXAMPLE_SECRET_PREFIX = 'change-me'

_DURATION_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$')
_MAC_RE = re.compile(r'^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$', re.I)
_HOURS_RE = re.compile(r'^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$')
_DURATION_UNITS = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}
_SIZE_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)([KMGT]?)\s*$', re.ASCII | re.I)
_SIZE_UNITS = {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}
# a sub-path of the portal: segments of unreserved URL characters, so that the path is the same
# text in a URL, in a cookie attribute and in a page
_BASE_PATH_RE = re.compile(r'^(/[A-Za-z0-9._~-]+)+$')
_PRIORITY_RE = re.compile(r'^(-?\d+):(-?\d+)$')      # "group:order"
_PUBLIC_URL_SCHEMES = ('http', 'https')


class ConfigError(ValueError):
    """A configuration file cannot be used; the message names the file and the key."""


def is_example_secret(value) -> bool:
    """Whether *value* is a secret as the example files give it: a text that starts with
    ``EXAMPLE_SECRET_PREFIX``, whatever its case and the blanks around it."""
    return isinstance(value, str) and value.strip().lower().startswith(EXAMPLE_SECRET_PREFIX)


def check_not_example(value, where: str):
    """Refuses a secret left as the example files give it: anybody can read those files, so a
    daemon that took one would take everybody for the portal, or for a signed-in user.  *where*
    names the file and the key; the value itself is never in the message."""
    if is_example_secret(value):
        raise ConfigError(f"{where} is the value of the example file, which everybody can read: put a random one, "
                          "for instance the output of: openssl rand -hex 32")


def parse_duration(value, key='duration') -> float:
    """Seconds of ``"2h"``, ``"30m"``, ``"90s"``, ``"0"`` or a number (seconds)."""
    if isinstance(value, bool):
        raise ConfigError(f"{key}: a duration is expected")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ConfigError(f"{key}: a duration cannot be negative")
        return float(value)
    m = _DURATION_RE.match(str(value))
    if not m:
        raise ConfigError(f"{key}: bad duration {value!r} (use 90, '90s', '30m', '2h' or '1d')")
    return float(m.group(1)) * _DURATION_UNITS[m.group(2)]


def parse_size(value, key='size') -> int:
    """Bytes of ``"10G"``, ``"500M"``, ``"0"`` or a number (bytes); the units are powers of 1024."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ConfigError(f"{key}: a size is expected (use '10G', '500M' or a number of bytes)")
    m = _SIZE_RE.match(str(value))
    if not m:
        raise ConfigError(f"{key}: bad size {value!r} (use '10G', '500M' or a number of bytes)")
    return int(float(m.group(1)) * _SIZE_UNITS[m.group(2).upper()])


def parse_listen(value, key='listen') -> tuple[str, int]:
    """``(host, port)`` of ``"host:port"``; the host of an IPv6 address is between brackets."""
    text = str(value).strip()
    if text.startswith('['):
        end = text.find(']')
        if end < 0 or not text[end + 1:].startswith(':'):
            raise ConfigError(f"{key}: bad address {value!r} (use '[::1]:8450')")
        host, port = text[1:end], text[end + 2:]
    else:
        host, sep, port = text.rpartition(':')
        if not sep:
            raise ConfigError(f"{key}: bad address {value!r} (use 'host:port')")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigError(f"{key}: bad port in {value!r}")
    return host or '0.0.0.0', int(port)


def parse_base_path(value, key='base_path') -> str:
    """The sub-path the portal is served under, without its trailing slash (``"/sre"``, or
    ``"/apps/sre"``); ``''`` and ``"/"`` are the root of the host name."""
    if not isinstance(value, str):
        raise ConfigError(f"{key}: a path is expected (\"/sre\")")
    text = value.strip().rstrip('/')
    if not text:
        return ''
    if not _BASE_PATH_RE.match(text) or any(part in ('.', '..') for part in text.split('/')):
        raise ConfigError(f"{key}: bad path {value!r} (use \"/sre\": segments of letters, digits and . _ ~ -)")
    return text


def parse_mac(value, key='mac') -> str:
    """A MAC address as ``aa:bb:cc:dd:ee:ff`` (lower case, colons)."""
    text = str(value).strip()
    if not _MAC_RE.match(text):
        raise ConfigError(f"{key}: bad MAC address {value!r}")
    return text.lower().replace('-', ':')


def parse_active_hours(value, key='active_hours'):
    """``"07:00-20:00"`` as ``(start, end)`` minutes of the day; ``""`` means always (``None``).
    An end before the start wraps past midnight (``"22:00-06:00"``)."""
    text = str(value or '').strip()
    if not text:
        return None
    m = _HOURS_RE.match(text)
    if not m:
        raise ConfigError(f"{key}: bad time range {value!r} (use 'HH:MM-HH:MM')")
    h1, m1, h2, m2 = (int(x) for x in m.groups())
    if h1 > 24 or h2 > 24 or m1 > 59 or m2 > 59:
        raise ConfigError(f"{key}: bad time range {value!r}")
    return h1 * 60 + m1, h2 * 60 + m2


def in_active_hours(hours, minute_of_day: int) -> bool:
    if hours is None:
        return True
    start, end = hours
    if start <= end:
        return start <= minute_of_day < end
    return minute_of_day >= start or minute_of_day < end


def parse_networks(values, key='allowed_clients') -> list:
    """The addresses / networks of an allow-list (``"10.0.0.5"``, ``"10.0.0.0/24"``, ``"::1"``)
    as ``ipaddress`` networks."""
    if not isinstance(values, list):
        raise ConfigError(f"{key}: a list of addresses or networks is expected")
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(str(value).strip(), strict=False))
        except ValueError:
            raise ConfigError(f"{key}: bad address or network {value!r}") from None
    return networks


def client_allowed(remote, networks) -> bool:
    """Whether the peer address *remote* (what aiohttp's ``request.remote`` gives) belongs to one
    of the ``ipaddress`` *networks* (``allowed_clients`` of the agent, ``trusted_proxies`` of the
    portal); an empty list allows every address, an unparsable one is refused.  An IPv4-mapped
    IPv6 address counts as its IPv4 address."""
    if not networks:
        return True
    try:
        address = ipaddress.ip_address(str(remote or '').split('%', 1)[0])
    except ValueError:
        return False
    candidates = [address]
    mapped = getattr(address, 'ipv4_mapped', None)
    if mapped is not None:
        candidates.append(mapped)
    return any(candidate in network for network in networks for candidate in candidates
               if candidate.version == network.version)


def _is_number(value) -> bool:
    """A finite number of a configuration file (a boolean is not one)."""
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _section(data, key, path) -> dict:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: [{key}] must be a table")
    return value


def _check_keys(data: dict, allowed, where: str):
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _fields(cls) -> list:
    return [f.name for f in dataclasses.fields(cls)]


def _build(cls, data: dict, where: str, **converted):
    """An instance of the dataclass *cls* from the plain values of *data* (already-converted
    values given as keywords), refusing unknown keys."""
    _check_keys(data, _fields(cls), where)
    values = {k: v for k, v in data.items() if k not in converted}
    values.update(converted)
    return cls(**values)


# ---------------------------------------------------------------------------------------------
# sre-web
# ---------------------------------------------------------------------------------------------

AUTH_ANONYMOUS = 'anonymous'
AUTH_LDAP = 'ldap'
AUTH_PROXY = 'proxy'
AUTH_MODES = (AUTH_ANONYMOUS, AUTH_LDAP, AUTH_PROXY)


PRIORITY_LIMIT = 9999      # the group and the order of a priority: integers from -PRIORITY_LIMIT to PRIORITY_LIMIT


class Priority(NamedTuple):
    """The priority of a pool host, ``group:order``, the lowest first (a tuple: it sorts and
    compares as it is).  The group is strict: a new project goes to the lowest group that has
    an available host, whatever the load of its hosts, and inside the group to the least
    loaded host, the order telling the hosts without project apart.  The hosts are woken in
    that order and powered off, when idle, in the reverse one.  One host per group therefore
    fills the hosts one after the other.  Written ``"1:5"``; ``0:0`` by default."""
    group: int = 0
    order: int = 0

    def __str__(self) -> str:
        return f"{self.group}:{self.order}"


def check_priority(value, where: str) -> Priority:
    """The priority of a pool host (``[[hosts]] priority``, the Pool page, ``sre-web-tool``, the
    state file of the pool), checked: ``"group:order"``, or one integer, the order in group 0
    (the priority of before the groups: a file written then reads the same)."""
    numbers = None
    if isinstance(value, int) and not isinstance(value, bool):
        numbers = (0, value)
    elif isinstance(value, str):
        match = _PRIORITY_RE.match(value)
        if match:
            numbers = (int(match.group(1)), int(match.group(2)))
    if numbers is None or any(abs(n) > PRIORITY_LIMIT for n in numbers):
        raise ConfigError(f'{where} must be "group:order", two integers from -{PRIORITY_LIMIT} to {PRIORITY_LIMIT} '
                          f'(or one integer: that order in group 0)')
    return Priority(*numbers)


#: ``[[hosts]] total_usable_capacity``: the share of a host its projects may fill, in percent
#: (an integer from 1 to this, the default: the whole host).  The key has that name wherever it is
#: written: the configuration, the rows of the pool, the body of the route, the state file.
DEFAULT_USABLE_CAPACITY = 100
USABLE_CAPACITY_KEY = 'total_usable_capacity'


def check_usable_capacity(value, where: str) -> int:
    """The share of a pool host its projects may fill (``[[hosts]] total_usable_capacity``,
    ``sre-web-tool``, the state file of the pool), checked: a percentage, an integer from 1 to
    100."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= DEFAULT_USABLE_CAPACITY:
        raise ConfigError(f"{where} must be a percentage, an integer from 1 to {DEFAULT_USABLE_CAPACITY}")
    return value


@dataclass
class HostConfig:
    """A host of the pool: the URL of its agent and the token of that agent; how to wake it
    (a MAC address for a Wake-on-LAN packet, or a command with ``{name}`` / ``{mac}``),
    whether the portal may power it off, whether it is reserved for the instructors'
    projects (``instructors_only``: never a student's project, outside the elastic pool),
    its ``priority`` (``Priority``, group:order: the lowest group that has an available host
    takes a new project; the lowest is woken first, the highest powered off first when idle),
    and the share of its memory and processors the projects may fill
    (``total_usable_capacity``, a percentage: with ``[pool] capacity = "resources"`` the host
    counts as a machine that share of its size; nothing with ``"projects"``)."""
    name: str
    url: str
    token: str
    max_projects: int = 25
    mac: str = ''
    wake_command: str = ''
    power: bool = False
    enabled: bool = True              # placement allowed (``sre-web-tool disable`` flips it)
    instructors_only: bool = False    # only the instructors' projects are placed there (chosen on their Open page)
    priority: Priority = Priority()   # group:order, the lowest first (the Pool page, ``sre-web-tool priority`` change it)
    # percent of the host its projects may fill (``sre-web-tool usable-capacity`` changes it)
    total_usable_capacity: int = DEFAULT_USABLE_CAPACITY

    @property
    def can_wake(self) -> bool:
        return bool(self.mac or self.wake_command)


def host_entry(host: HostConfig) -> dict:
    """*host* as a ``[[hosts]]`` entry, what ``host_config_from_dict`` reads back (the state
    file of the pool keeps the hosts added by hand that way)."""
    return dict(dataclasses.asdict(host), priority=str(host.priority))


_ATTRIBUTE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9;-]*$')
#: A ``search_filter`` naming the login attribute alone: ``(uid={login})``, ``(supannAliasLogin={login})``.
_SIMPLE_FILTER_RE = re.compile(r'^\(([A-Za-z][A-Za-z0-9;-]*)=\{login\}\)$')
_TEMPLATE_RDN_RE = re.compile(r'^([A-Za-z][A-Za-z0-9;-]*)=\{login\},')


@dataclass
class LdapConfig:
    uri: str = ''
    bind_dn_template: str = ''        # "uid={login},ou=people,dc=example,dc=org" (bind as the user)
    search_base: str = ''             # search-then-bind: where to look for the user
    search_filter: str = '(uid={login})'
    bind_dn: str = ''                 # service account of the search (anonymous search otherwise)
    bind_password: str = ''
    attr_fullname: str = 'cn'
    attr_mail: str = 'mail'
    # The student group of the user ("departmentNumber"...; the first value of a multi-valued
    # attribute): shown on the Watch page, kept in the answers files; '' = no group.
    attr_group: str = ''
    # The login attribute of the people of search_base ('' = the attribute of a search_filter of
    # the form "(attribute={login})", else the RDN attribute of bind_dn_template): in LDAP mode the
    # identity carries its value, the login as the directory stores it, whatever case the user
    # typed (the directory matches "Bob" and "bob": one user, not two), and the Groups page
    # (portal/groups.py) lists the people by it.  Then, for that listing: the filter of the groups
    # listed under group_search_base ('' = no directory groups), the attributes holding a group's
    # name and its members (a member value may be the login, the uid or the DN of a person).
    attr_login: str = ''
    groups_filter: str = '(objectClass=posixGroup)'
    attr_group_name: str = 'cn'
    attr_group_members: str = 'memberUid'
    instructor_groups: list = field(default_factory=list)   # DNs; members get the instructor role
    group_filter: str = ''            # "(member={dn})" group search when memberOf is not available
    # The instructor role is the OR of every configured test (a test with an empty key is skipped):
    # instructor_groups above, a filter the user's own entry must match (BASE search on its DN), and
    # a group search under group_search_base (setting it enables that test) whose filter gets the
    # login (filter-escaped) and the DN of the user.  The defaults are a primary group / a posixGroup
    # of gid 2000: another site blanks or changes them.
    instructor_filter: str = '(gidNumber=2000)'
    group_search_base: str = ''       # the base of the group searches (group_filter too); '' = search_base
    instructor_group_filter: str = '(&(objectClass=posixGroup)(gidNumber=2000)(memberUid={login}))'
    # The administrators (the instructors who browse the connection log: the History page), the OR
    # of two tests shaped like the instructor ones: the members of administrator_groups (DNs; the
    # memberOf attribute, or the group_filter search) and a group found under group_search_base by
    # administrator_group_filter ({login} / {dn}; no default: the test is off).  A user who is not
    # an instructor is never an administrator; [auth] administrators names logins directly.
    administrator_groups: list = field(default_factory=list)
    administrator_group_filter: str = ''
    # The connection: ldaps:// (TLS from the start) or ldap:// + start_tls.  The server certificate
    # is always verified: its chain against the system CA store, or against tls_ca (a CA bundle,
    # or the self-signed certificate of the server itself), and the host of the uri against its
    # names (subjectAltName, else the CN).  A plain ldap:// without start_tls sends the passwords
    # (LDAP mode) and takes the roles, groups and administrators from an unauthenticated connection:
    # refused unless allow_cleartext says so.
    start_tls: bool = False
    tls_ca: str = ''
    allow_cleartext: bool = False
    timeout: float = 10.0

    @property
    def uses_tls(self) -> bool:
        """Whether the connection to the directory is encrypted and the server authenticated:
        an ``ldaps://`` uri, or ``start_tls``."""
        return self.uri.lower().startswith('ldaps://') or bool(self.start_tls)

    @property
    def administrator_tests(self) -> bool:
        """Whether a directory test of the administrators is configured (a lookup is worth
        running for an instructor)."""
        return bool(self.administrator_groups or str(self.administrator_group_filter).strip())

    @property
    def login_attribute(self) -> str:
        """The attribute holding the login of a person, for the listing of the directory and for
        the login of an identity in LDAP mode (the value the directory stores, whatever case the
        user typed): ``attr_login``, else the attribute of a ``search_filter`` of the form
        ``(attribute={login})``, else the attribute of the RDN of ``bind_dn_template``
        (``uid={login},…``); ``''`` when none gives it."""
        if self.attr_login:
            return self.attr_login
        m = _SIMPLE_FILTER_RE.match(str(self.search_filter).strip())
        if m:
            return m.group(1)
        m = _TEMPLATE_RDN_RE.match(str(self.bind_dn_template).strip())
        return m.group(1) if m else ''


@dataclass
class ProxyAuthConfig:
    """``[auth.proxy]``: the request headers a reverse proxy of ``trusted_proxies`` passes the
    identity in, once it has authenticated the browser itself (Apache ``mod_authnz_ldap``...)."""
    header_login: str = 'X-Remote-User'
    header_fullname: str = 'X-Remote-Name'
    header_email: str = 'X-Remote-Email'
    header_groups: str = 'X-Remote-Groups'
    groups_separator: str = ';'       # mod_authnz_ldap joins the values of an attribute with "; "
    # The student group (the first value of the header, split like the groups header); '' = none
    # here (ldap_roles / ldap_groups with attr_group of [auth.ldap] give it otherwise).
    header_group: str = ''
    instructor_groups: list = field(default_factory=list)   # values of the groups header giving the role
    # A second header test: the values of instructor_header (split like the groups header) in
    # instructor_values give the role, e.g. X-Remote-Gid = AUTHENTICATE_GIDNUMBER and ["2000"].
    instructor_header: str = ''
    instructor_values: list = field(default_factory=list)
    # The values of the groups header making an instructor an administrator (the History page of
    # the connection log); with ldap_roles or ldap_groups the administrator_* tests of [auth.ldap]
    # are run too for the instructors.  [auth] administrators names logins directly.
    administrator_groups: list = field(default_factory=list)
    # The portal runs the tests of [auth.ldap] itself for the login the proxy gives (the only way
    # to a group membership without a memberOf overlay in this mode); the role is cached per login.
    ldap_roles: bool = False
    ldap_roles_ttl: float = 600.0     # seconds
    # Only the group: attr_group of [auth.ldap] read for a user whose group header is empty and for
    # the owners of the Watch page the agents know no group for (the projects of the Qt GUI); the
    # roles stay those of the headers (ldap_roles implies it).  Cached like the roles.
    ldap_groups: bool = False
    logout_url: str = ''              # where Logout sends the browser; '' = no Logout button


@dataclass
class AuthConfig:
    mode: str = AUTH_ANONYMOUS
    # The administrators: the instructors who may browse the connection log (the History page).
    # These logins in every mode, plus the administrator_groups / administrator_group_filter tests
    # of [auth.ldap] and [auth.proxy]; a user who is not an instructor never gets the rights.
    administrators: list = field(default_factory=list)
    ldap: LdapConfig = field(default_factory=LdapConfig)
    proxy: ProxyAuthConfig = field(default_factory=ProxyAuthConfig)


#: ``[pool] placement``, a key of 0.18 that is **no longer used**: still accepted, with one of
#: its two values, so that a web.toml written then loads.  ``spread`` (the least loaded host) is
#: the rule inside a group; ``pack`` (the lowest priority until the host is full, for virtual
#: machines sharing the processors of one server) is what one host per group gives
#: (``Priority``): the portal says so at its start (``placement_warning``).
PLACEMENT_SPREAD = 'spread'
PLACEMENT_PACK = 'pack'
PLACEMENT_MODES = (PLACEMENT_SPREAD, PLACEMENT_PACK)
#: ``[pool] capacity``: what tells how much a host holds.  ``projects``: its number of projects
#: against its ``max_projects`` (and ``project_memory_mb``), every project counting the same;
#: ``resources``: its free memory and its processors against what a project of each lab costs
#: (``portal/costs.py``), ``max_projects`` staying a ceiling.
CAPACITY_PROJECTS = 'projects'
CAPACITY_RESOURCES = 'resources'
CAPACITY_MODES = (CAPACITY_PROJECTS, CAPACITY_RESOURCES)


@dataclass
class PoolConfig:
    idle_timeout_anonymous: float = 2 * 3600.0      # seconds; 0 = never reaped
    idle_timeout_authenticated: float = 24 * 3600.0
    poll_interval: float = 2.0                      # status refresh of the agents
    # mutual TLS with the agents: the CA their certificates are verified against (instead of the
    # system store), and the client certificate of the portal presented to every agent
    ca: str = ''
    client_cert: str = ''
    client_key: str = ''
    # the elastic pool: hosts are woken when the spare capacity (free project slots of the hosts
    # up) drops below spare_projects, at most one wake per wake_interval, a host silent for
    # wake_timeout after its wake going back to sleep (with a backoff); min_hosts_up hosts are
    # kept awake during active_hours (HH:MM-HH:MM, local time; "" = always); a host with no
    # project for idle_host_timeout may be powered off (0 = never: the nightly cron does it)
    spare_projects: int = 5
    min_hosts_up: int = 1
    active_hours: str = '07:00-20:00'
    wake_timeout: float = 180.0
    wake_interval: float = 30.0
    wol_broadcast: str = '255.255.255.255'
    idle_host_timeout: float = 0.0
    # a user with a local login session on a pool host (session:<login> in the occupied_by of its
    # agent, whose occupied_check must include the sessions) gets their new projects on that host
    # whatever its load, below its max_projects; the other rules (exam mode, disabled, draining,
    # instructors_only, a host named by an instructor) keep their meaning
    follow_local_sessions: bool = True
    # the lab list of the Open page is asked from one host (the one a new project would go to,
    # the next when it fails: every host serves the same lab tree) and kept this many seconds per
    # role (the reserved hosts are the instructors' only); 0 = asked at every open
    labs_cache_ttl: float = 60.0
    # the hosts the lab list (with the README of each directory) is taken from: names of
    # [[hosts]]; empty = any host of the pool, as above.  With names, only those hosts are ever
    # asked for it, and nobody else when none of them answers: the page then lists no lab
    labs_hosts: list = field(default_factory=list)
    # the preloads of the Docker images (`sre preload-images`, run by the agent of a host that
    # asks for it: at its start with [preload] at_start of agent.toml, or `sre-web-tool preload`):
    # the portal lets this many hosts download at the same time, the others wait for their turn;
    # 0 = it lets none
    max_preloads: int = 2
    # no longer used (PLACEMENT_MODES above): read so that an older web.toml loads
    placement: str = PLACEMENT_SPREAD
    # the memory one project may need, in MiB (0 = the memory is not checked): a host takes as
    # many new projects as its available memory (MemAvailable, in the status of its agent) holds
    # of them, each start in flight counting as one (its containers may not show yet), and no
    # more than its max_projects; the spare capacity of the elastic pool counts the same slots
    project_memory_mb: int = 0
    # the load of a host in memory and processors (portal/costs.py): the agents tell the size of
    # their host and what each running project uses, the portal learns from it what a project of
    # each lab costs (shown by `sre-web-tool costs` and on the Open page).  memory_reserve_mb:
    # the memory kept free on every host, in MiB; cpu_target: the share of the processors of a
    # host its projects may use on average (the rest absorbs the bursts: starts, evaluations);
    # weight_memory_mb / weight_cpu: what one unit of the weight a lab declares (`sre
    # make-titles`: 1 = one plain idle container) stands for, in MiB and in cores, until projects
    # of the lab have been measured (the defaults: real projects measured on a classroom
    # workstation with the image weights of params.py used 3.9 MiB and 0.0003 core per unit, their
    # evaluations included and nobody typing; a margin is added).  A lab without weight, never
    # measured, counts for project_memory_mb (512 MiB when 0) and 0.2 core
    memory_reserve_mb: int = 1024
    cpu_target: float = 0.7
    weight_memory_mb: float = 5.0
    weight_cpu: float = 0.001
    # a host whose labs may run in a virtual machine (the kathara-kvm engine, with capacity =
    # "resources"): the machine takes projects while what they cost holds in the memory it may
    # take (kvm_memory_mb of params.py, told by the agent) less vm_memory_reserve_mb, what the
    # guest needs for itself, in MiB (measured: 721 MiB with no machine of a lab — its kernel,
    # its Docker daemon — plus the 256 MiB its machines must leave it, kvm_spare_mb).  On its
    # host the machine counts for what it holds when its guest gives memory back (kvm_cache_mb
    # of params.py, the default), for all the memory it may take otherwise
    vm_memory_reserve_mb: int = 1024
    # what tells how much a host holds (CAPACITY_MODES above).  "projects" (the default): its
    # number of projects, as before.  "resources": a host takes a project while its free memory
    # (less memory_reserve_mb) and its processors (by cpu_target) hold what a project of that lab
    # costs, the hosts are ranked by how full they are in those terms, and the spare capacity of
    # the elastic pool counts the room left for projects like those running; max_projects stays
    # a ceiling, a host without project always takes one, and a host whose agent does not tell
    # its size (an older one) is judged by its number of projects
    capacity: str = CAPACITY_PROJECTS


#: ``[limits] max_host_answer``: its default and the least it may be (0 apart: no limit).  The
#: lab list of a site with its READMEs, or a page of archives, must pass under it.
HOST_ANSWER_DEFAULT = 16 << 20
HOST_ANSWER_MIN = 1 << 20


@dataclass
class LimitsConfig:
    eval_interval: float = 10.0        # seconds between two self-evaluations of one user
    start_interval: float = 30.0       # seconds between two starts of one user
    save_interval: float = 60.0        # seconds between two saves of a project by one user ([saves])
    login_per_minute: int = 5          # per client address
    max_answer_bytes: int = 1 << 20
    # the WebSockets one user may keep open (portal/socketlimits.py); 0 = no limit
    max_sockets_per_user: int = 100         # a student, per login: a project page with its 16 terminals holds about 20
    max_sockets_per_instructor: int = 0     # an instructor, per login
    max_sockets_per_address: int = 0        # anonymous mode, where a login costs nothing: per client address
    # the most the portal reads of one JSON answer of a pool host (the lists of projects, of
    # labs, of archives and of saves, what is relayed to a browser about a project), in bytes;
    # 0 = no limit (portal/hostanswers.py)
    max_host_answer: int = HOST_ANSWER_DEFAULT


def _check_limits(cfg: LimitsConfig, path: str):
    if 0 < cfg.max_host_answer < HOST_ANSWER_MIN:       # a size already (parse_size): 0 = no limit
        raise ConfigError(f"{path}: limits.max_host_answer must be a size of {HOST_ANSWER_MIN} bytes ('1M') or more, "
                          f"or 0 (no limit)")
    for name in ('max_sockets_per_user', 'max_sockets_per_instructor', 'max_sockets_per_address'):
        value = getattr(cfg, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError(f"{path}: limits.{name} must be an integer, 0 or more (0 = no limit)")


@dataclass
class AdminConfig:
    """The administration API of the portal (``sre-web-tool ...``): a bearer token, loopback
    clients only unless listen_any, and the file where what is changed by hand in the pool is
    kept across the restarts (the hosts added, removed, enabled, disabled, drained: merged with
    the [[hosts]] of the configuration at startup, see ``portal.pool.Pool.load_state``)."""
    token: str = ''                   # '' : the administration API is disabled
    listen_any: bool = False
    state_file: str = ''              # '' : the default of the installation (see sre-web)


@dataclass
class AccessDatabaseConfig:
    """``[access_log.database]``: the same events in a MariaDB / MySQL table (PyMySQL,
    ``sreweb/portal/accessdb.py``), one row per line with the fields a filter needs in columns and
    the rest as JSON; the History page of the administrators reads it.  Off unless ``host`` or
    ``unix_socket`` is set."""
    host: str = ''                      # '' (and no unix_socket): no database
    port: int = 3306
    unix_socket: str = ''               # a local server: its socket file instead of host:port
    user: str = ''
    password: str = ''                  # keep it in an imported secrets file (import = ["secrets.toml"])
    name: str = ''                      # the database
    table: str = 'access_log'
    keep: int = 400                     # days of rows kept (purged daily); 0 = forever
    queue: int = 10000                  # rows kept in memory while the server is unreachable (the oldest beyond are dropped)
    connect_timeout: float = 5.0        # seconds (the read / write timeout of a statement is at least 30)

    @property
    def enabled(self) -> bool:
        return bool(self.host or self.unix_socket)


@dataclass
class AccessLogConfig:
    """``[access_log]``: the connection log of the portal (``sreweb/portal/accesslog.py``), one
    ``key=value`` line per event: the sessions of the users (first request to logout, idle
    timeout or shutdown, with their duration and the projects opened), the logins, the starts,
    the project pages, terminals, evaluations, states, stops, the denied calls, the consultations
    of the History page; in a file, in the journal and / or in a database (``[access_log.database]``)."""
    file: str = ''                      # '' : no file
    journal: bool = True                # the lines also go to the portal's log (stderr: the journal, docker logs)
    keep: int = 400                     # days of daily rotated files kept; 0 = no rotation (logrotate reopens the file)
    session_timeout: float = 1800.0     # a session idle for this long is closed (its duration ends at its last request)
    database: AccessDatabaseConfig = field(default_factory=AccessDatabaseConfig)


# the ends of an archive_dirs entry of params.py whose directory has subdirectories: one per day
# (of the evaluation, or of the start of the project), one per project
# (params.archive_dir_suffixes: this package imports nothing of SRE, a test keeps them equal)
ARCHIVE_DIR_SUFFIXES = ('@@@day', '@@@daystart', '@@@start')


def without_archive_dir_suffixes(directory: str) -> str:
    """*directory* without the suffixes of an archive_dirs entry at its end (any of them, in any
    order, a trailing ``/`` dropped first; one that would leave nothing is part of the name)."""
    directory = directory.rstrip('/') or directory
    dropped = True
    while dropped:
        dropped = False
        for suffix in ARCHIVE_DIR_SUFFIXES:
            if directory.endswith(suffix) and len(directory) > len(suffix):
                directory = directory[:-len(suffix)]
                dropped = True
                break
    return directory


@dataclass
class ArchivesConfig:
    """``[archives]``: the evaluation archives of the pool hosts collected into the database of
    the connection log (``sreweb/portal/archives.py``: one row per archive, the results without
    the answers) for the Archives page of the instructors; on iff ``[access_log.database]`` is
    configured.  ``directory``: where the portal finds the archive files themselves
    (``sreweb/portal/archivefiles.py``), looked up by name at any depth since they may be moved
    (a nightly rotation), for the *Archive file* view of that page: what ``sre cat`` shows.
    The hosts may write that directory with one subdirectory per day, per project or both (an
    ``archive_dirs`` entry of their ``params.py`` ending with some of ``ARCHIVE_DIR_SUFFIXES``):
    the entry may be copied here as it is, the suffixes are dropped."""
    table: str = 'archives'
    keep: int = 0                       # days of rows kept (purged daily); 0 = forever
    poll_interval: float = 30.0         # seconds between two collections from the agents
    directory: str = ''                 # absolute path of the directory of the archive files; '' = no file view
    # the hosts (names of [[hosts]]) whose re-evaluations (`sre re-eval --update-web`, queued on
    # the host and read by the collector) may replace the evaluations collected from any host;
    # every other host replaces only the evaluations it reported itself.  Empty: no host
    # replaces an evaluation of another one
    update_hosts: list = field(default_factory=list)
    # the hosts (names of [[hosts]]) that build the reports of the Archives page (the
    # spreadsheets and the PDF reports: `sre report` run on the records of the selected
    # evaluations, which that host receives).  Empty: any host of the pool; named: those alone,
    # and no other host is asked when none of them answers
    report_hosts: list = field(default_factory=list)


@dataclass
class WebSavesConfig:
    """``[saves]`` of web.toml: the saved projects (``sreweb/portal/saves.py``).  A user saves a
    project whose lab allows it into the directory the pool hosts share (``[saves]`` of their
    agent.toml), restores it later on any of them, and may share it with groups.  The portal
    holds no file: it asks one agent, and decides who sees, restores and shares what."""
    enabled: bool = False
    max_per_user: int = 5               # saved projects a student may keep; 0 = no limit
    max_per_instructor: int = 0         # ... an instructor; 0 = no limit
    cache_ttl: float = 30.0             # seconds the list of the saved projects is kept before an agent is asked again


def _check_web_saves(cfg: WebSavesConfig, auth_mode: str, path: str):
    where = f"{path}: saves."
    if not isinstance(cfg.enabled, bool):
        raise ConfigError(f"{where}enabled must be true or false")
    for name in ('max_per_user', 'max_per_instructor'):
        value = getattr(cfg, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError(f"{where}{name} must be an integer, 0 or more (0 = no limit)")
    if isinstance(cfg.cache_ttl, bool) or not isinstance(cfg.cache_ttl, (int, float)) or cfg.cache_ttl < 0:
        raise ConfigError(f"{where}cache_ttl must be a duration, 0 or more")
    if cfg.enabled and auth_mode == AUTH_ANONYMOUS:
        # a pseudonym lasts as long as its cookie: its saves would be nobody's
        raise ConfigError(f"{where}enabled needs users who log in (auth.mode is {AUTH_ANONYMOUS!r})")


#: ``[sharing] allowed``: whether a student may share a running project of theirs with other
#: students (``sreweb/portal/sharing.py``).  "no-by-default": no project can be shared unless an
#: instructor allows it on the Watch page; "yes-by-default": every project can, unless an
#: instructor forbids it there.
SHARING_NO = 'no-by-default'
SHARING_YES = 'yes-by-default'
SHARING_MODES = (SHARING_NO, SHARING_YES)


@dataclass
class SharingConfig:
    """``[sharing]``: the shared projects (``sreweb/portal/sharing.py``).  The owner of a running
    project lets other students work in it with them — everybody, or one group of theirs —, each
    newcomer asking and the owner accepting; an instructor allows or forbids it project by
    project on the Watch page, ``allowed`` being what holds for the projects nobody decided
    about.  ``request_timeout``: how long a request to join waits for the owner's answer;
    ``max_participants``: the students a project takes beside its owner (the terminal limits of
    the agents are those of the project, shared by everybody on it)."""
    allowed: str = SHARING_NO
    request_timeout: float = 120.0      # seconds
    max_participants: int = 4


def _check_sharing(cfg: SharingConfig, path: str):
    where = f"{path}: sharing."
    if cfg.allowed not in SHARING_MODES:
        raise ConfigError(f"{where}allowed must be one of {', '.join(SHARING_MODES)}")
    if cfg.request_timeout <= 0:
        raise ConfigError(f"{where}request_timeout must be a positive duration")
    if isinstance(cfg.max_participants, bool) or not isinstance(cfg.max_participants, int) or cfg.max_participants < 1:
        raise ConfigError(f"{where}max_participants must be an integer, 1 or more")


#: ``[hints] max_levels_per_host`` and ``max_students_per_host``: their defaults, and the least
#: they may be, which is what the portal reads of one report of a host (the bounds of
#: ``sreweb/portal/hintstore.py``, which imports nothing from here: a test keeps them equal).
HINTS_HOST_LEVELS_DEFAULT = 262144
HINTS_HOST_LEVELS_MIN = 32768
HINTS_HOST_STUDENTS_DEFAULT = 8192
HINTS_HOST_STUDENTS_MIN = 512


@dataclass
class HintsConfig:
    """``[hints]``: the hints a student took in a project, passed on to their other projects of
    the same lab (``sreweb/portal/hinttransfer.py``), on whatever host of the pool they run.
    ``transfer``: false = nothing is asked of the hosts, remembered nor passed on.  ``keep``:
    how long what a student took is remembered after the project it was taken in was last seen
    running and in use (never forgotten while that project runs); 0 = for ever, which a lab
    whose ``hint_transfer_period`` is ``"infinity"`` needs
    (how long a hint counts for another project is the lab's matter: ``sre`` applies it).
    ``max_levels_per_host``, ``max_students_per_host``: the most the portal remembers of what
    **one host** told, in levels of hints (a level of a question taken in a project is one) and
    in students; past one of them, of what that host told, what was seen longest ago is
    forgotten, never what a project that runs holds.  A pool host is a machine students work
    on: what it tells must not fill the portal."""
    transfer: bool = True
    keep: float = 0.0                   # seconds; 0 = for ever
    max_levels_per_host: int = HINTS_HOST_LEVELS_DEFAULT
    max_students_per_host: int = HINTS_HOST_STUDENTS_DEFAULT


def _check_hints(cfg: HintsConfig, path: str):
    if not isinstance(cfg.transfer, bool):
        raise ConfigError(f"{path}: hints.transfer must be true or false")
    for name, least in (('max_levels_per_host', HINTS_HOST_LEVELS_MIN), ('max_students_per_host', HINTS_HOST_STUDENTS_MIN)):
        value = getattr(cfg, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < least:
            raise ConfigError(f"{path}: hints.{name} must be an integer, {least} or more (what one report of a "
                              f"host may hold)")


@dataclass
class GroupsConfig:
    """``[groups]``: the user groups of the Groups page (``sreweb/portal/groups.py``): the table
    of the groups the instructors create in the database of the connection log (their members in
    ``<table>_members``; on iff ``[access_log.database]`` is configured) and how long the people
    and groups read from the directory are kept."""
    table: str = 'user_groups'          # "groups" is a reserved word of MySQL 8
    directory_ttl: float = 600.0        # seconds
    # the least time between two reads of the directory forced by the Refresh button of the page
    # (the requests arriving during a read share it); 0 = none
    refresh_interval: float = 10.0      # seconds

    @property
    def members_table(self) -> str:
        return self.table + '_members'


@dataclass
class ExamsConfig:
    """``[exams]``: the exams of the web front-end (``sreweb/portal/exams.py``, the Exams page of
    the instructors): the defaults of a new exam, adjustable per exam — ``lead``, how long before
    the start the other projects of the students are hidden and the countdown shown;
    ``pre_start``, how long before the start their exam projects are started in the background;
    ``eval_interval``, the period of the evaluations the agents run during the exam —,
    ``close_after``, how long after the end of a student's exam their exam projects are closed
    (0 = never: an instructor closes them), and the tables holding the exams and their members
    in the database of the connection log (on iff ``[access_log.database]`` is configured;
    ``keep``: days the past exams are kept, 0 = forever).  For the machines of the pool an exam
    lists (``exam.json`` written by their agents: the exam mode of the Qt GUI), two more
    defaults: ``host_lead``, how long before the start the file is written (the machine is
    locked), and ``host_release``, how long after the end-before time it is removed and the
    machine closed (0 = at the end; meanwhile the students keep the end screen and extra
    minutes may still be granted)."""
    lead: float = 600.0                 # seconds
    pre_start: float = 300.0            # seconds
    eval_interval: float = 60.0         # seconds
    close_after: float = 3600.0         # seconds
    host_lead: float = 600.0            # seconds
    host_release: float = 600.0         # seconds
    table: str = 'exams'
    keep: int = 0

    @property
    def members_table(self) -> str:
        return self.table + '_members'


_URL_PREFIXES = ('/', 'http://', 'https://')


@dataclass
class SiteConfig:
    """``[site]``: the institution shown next to the SRE logo in the header of every page: a
    logo (an image file, served at ``/site/logo``), a name (a string, or a table of strings by
    language) and the page the two link to.  Nothing by default: the SRE logo alone."""
    logo: str = ''                    # absolute path of the image file (JPG, PNG, SVG...), readable by sre-web
    name: object = ''                 # str, or {language: str}
    url: str = ''                     # '' = no link

    def name_for(self, language: str, languages: list) -> str:
        """The name in *language*, else in the first of *languages* (the default language of
        the site), else the first one given."""
        if not isinstance(self.name, dict):
            return self.name
        for lang in (language, *languages):
            if self.name.get(lang):
                return self.name[lang]
        return next(iter(self.name.values()), '')


#: The checksum algorithms of the BigBlueButton API (sha256 and sha512 since BBB 2.5).
BBB_CHECKSUMS = ('sha1', 'sha256', 'sha512')
#: The sub-tables of ``[bbb]`` holding client settings (``userdata-<key>`` of the join URLs).
BBB_USERDATA_TABLES = ('userdata', 'private_userdata')
_BBB_USERDATA_KEY_RE = re.compile(r'^[a-z0-9_]+$')
_BBB_API_SUFFIX = '/bigbluebutton/api'


@dataclass
class BbbConfig:
    """``[bbb]``: the BigBlueButton server behind the Webconf button of the instructors
    (``sreweb/portal/webconf.py`` holds the rooms, ``sreweb/portal/bbb.py`` calls the API).  Off
    unless ``url`` and ``secret`` are both set."""
    url: str = ''                     # https://bbb.example.org/, .../bigbluebutton/ or .../bigbluebutton/api/
    secret: str = ''                  # the shared secret of the API (`bbb-conf --secret`)
    checksum: str = 'sha1'            # sha1 | sha256 | sha512 (supportedChecksumAlgorithms of the server)
    welcome: object = ''              # str, or {language: str}; '' = the default message of the server
    record: bool = False              # record the meetings
    mute_on_start: bool = False       # everybody muted when joining
    duration: float = 0.0             # seconds; the server ends the meeting after that; 0 = unlimited
    max_participants: int = 0         # 0 = unlimited
    poll_interval: float = 10.0       # seconds between two getMeetingInfo rounds (the participants, the ended meetings)
    userdata: dict = field(default_factory=dict)   # bbb_* -> str | bool | int, sent as userdata-<key> on every join
    private_rooms: bool = True        # the Talk privately button of an instructor on a student's project
    private_userdata: dict = field(default_factory=dict)   # bbb_* of the joins of a private room, over userdata

    @property
    def enabled(self) -> bool:
        return bool(self.url and self.secret)

    @property
    def api_url(self) -> str:
        """The base of the API calls, ``<scheme>://<host>[/prefix]/bigbluebutton/api/``, from the
        URL as written (the server, its ``bigbluebutton/`` or its ``bigbluebutton/api/`` path)."""
        if not self.url:
            return ''
        parts = urllib.parse.urlsplit(self.url.strip())
        path = parts.path.rstrip('/')
        if path.endswith(_BBB_API_SUFFIX):
            pass
        elif path.endswith('/bigbluebutton'):
            path += '/api'
        else:
            path += _BBB_API_SUFFIX
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path + '/', '', ''))

    @property
    def origin(self) -> str:
        """``scheme://host[:port]`` of the server: the ``frame-src`` of the pages' security policy
        (the client is shown in an iframe)."""
        parts = urllib.parse.urlsplit(self.url.strip())
        return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ''

    @property
    def duration_minutes(self) -> int:
        """``duration`` as the API wants it (whole minutes, 0 = unlimited)."""
        return math.ceil(self.duration / 60) if self.duration else 0

    def welcome_for(self, language: str, languages: list) -> str:
        """The welcome message in *language*, else in the first of *languages*, else the first
        one given (like ``SiteConfig.name_for``)."""
        if not isinstance(self.welcome, dict):
            return self.welcome
        for lang in (language, *languages):
            if self.welcome.get(lang):
                return self.welcome[lang]
        return next(iter(self.welcome.values()), '')


#: The keys of an entry of ``[moodle] servers``.
MOODLE_SERVER_KEYS = ('name', 'url')
MOODLE_NAME_MAX = 80
#: The host of a Moodle server as the security policy of the Archives page names it: a host name
#: or an IPv4 address, nothing a policy could read as another directive (``;``, ``,``, a space).
_MOODLE_HOST_RE = re.compile(r'^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')
#: The hosts a Moodle server may be reached at without TLS (a test server on the portal's host).
MOODLE_PLAIN_HOSTS = ('localhost', '127.0.0.1')


@dataclass
class MoodleConfig:
    """``[moodle]``: the Moodle servers the instructors may send the PDF reports and the marks
    of the Archives page to (the **Moodle…** button, ``web/static/js/moodle_dialog.js``).  The
    browser of the instructor talks to the server itself: the portal only names the servers to
    the page and lets it reach them (``connect-src`` of the security policy of that one page).
    ``files``: the dialog also offers the way without any connection, for a Moodle that gives no
    access for a password (single sign-on): the instructor gives it the grading worksheet of the
    assignment and gets back that worksheet with the grades and a zip of the reports named for
    Moodle, to upload there by hand; nothing of it leaves the browser, and no server need be
    listed.  Off without a server and without ``files``."""
    servers: list = field(default_factory=list)    # [{name, url}], url without its trailing slash
    files: bool = False

    @property
    def enabled(self) -> bool:
        return bool(self.servers) or self.files

    @property
    def origins(self) -> list:
        """``scheme://host[:port]`` of each server, once, in the order of the configuration."""
        found = []
        for server in self.servers:
            parts = urllib.parse.urlsplit(server['url'])
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in found:
                found.append(origin)
        return found


def _check_moodle(moodle: MoodleConfig, path: str):
    """The servers of ``[moodle]``, their URLs normalised in place (lower-case scheme and host,
    no trailing slash): what the page is given and what its security policy names."""
    where = f"{path}: moodle."
    if not isinstance(moodle.files, bool):
        raise ConfigError(f"{where}files must be true or false")
    if not isinstance(moodle.servers, list):
        raise ConfigError(f"{where}servers must be a list of tables with a name and a url")
    servers = []
    for i, server in enumerate(moodle.servers):
        here = f"{where}servers[{i}]"
        if not isinstance(server, dict):
            raise ConfigError(f"{here} must be a table with a name and a url")
        _check_keys(server, MOODLE_SERVER_KEYS, here)
        name, url = server.get('name'), server.get('url')
        if not isinstance(name, str) or not name.strip() or len(name) > MOODLE_NAME_MAX or not name.isprintable():
            raise ConfigError(f"{here}.name must be the name shown to the instructors "
                              f"(1 to {MOODLE_NAME_MAX} printable characters)")
        if not isinstance(url, str) or not url.isprintable() or ' ' in url:
            raise ConfigError(f"{here}.url must be the URL of the Moodle server (https://moodle.example.org)")
        try:
            parts = urllib.parse.urlsplit(url)
            host, port = (parts.hostname or '').lower(), parts.port
        except ValueError:
            raise ConfigError(f"{here}.url must be the URL of the Moodle server (https://moodle.example.org)") from None
        scheme = parts.scheme.lower()
        if scheme not in ('https', 'http') or not _MOODLE_HOST_RE.match(host):
            raise ConfigError(f"{here}.url must be the URL of the Moodle server (https://moodle.example.org)")
        if scheme == 'http' and host not in MOODLE_PLAIN_HOSTS:
            raise ConfigError(f"{here}.url must be an https:// URL (the password of the instructor is sent to it)")
        if parts.username is not None or parts.password is not None or '@' in parts.netloc:
            raise ConfigError(f"{here}.url cannot carry a user name or a password")
        if parts.query or parts.fragment or '?' in url or '#' in url:
            raise ConfigError(f"{here}.url cannot have a query or a fragment")
        netloc = host if port is None else f"{host}:{port}"
        servers.append({'name': name.strip(), 'url': f"{scheme}://{netloc}{parts.path.rstrip('/')}"})
    for key in MOODLE_SERVER_KEYS:
        values = [server[key] for server in servers]
        if len(set(values)) != len(values):
            raise ConfigError(f"{where}servers: each {key} must be given once")
    moodle.servers = servers


def _check_access_log(cfg: AccessLogConfig, path: str):
    where = f"{path}: access_log."
    if not isinstance(cfg.file, str):
        raise ConfigError(f"{where}file must be the absolute path of the log file")
    if cfg.file and not os.path.isabs(cfg.file):
        raise ConfigError(f"{where}file must be the absolute path of the log file")
    if not isinstance(cfg.journal, bool):
        raise ConfigError(f"{where}journal must be true or false")
    if isinstance(cfg.keep, bool) or not isinstance(cfg.keep, int) or cfg.keep < 0:
        raise ConfigError(f"{where}keep must be a number of days (0 = no rotation)")
    if cfg.session_timeout <= 0:
        raise ConfigError(f"{where}session_timeout must be positive")
    _check_access_database(cfg.database, path)


_TABLE_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}$')


def _check_access_database(db: AccessDatabaseConfig, path: str):
    where = f"{path}: access_log.database."
    for name in ('host', 'unix_socket', 'user', 'password', 'name', 'table'):
        if not isinstance(getattr(db, name), str):
            raise ConfigError(f"{where}{name} must be a string")
    if db.host and db.unix_socket:
        raise ConfigError(f"{where}host and unix_socket: give one of them, not both")
    if db.unix_socket and not os.path.isabs(db.unix_socket):
        raise ConfigError(f"{where}unix_socket must be the absolute path of the socket file")
    if isinstance(db.port, bool) or not isinstance(db.port, int) or not 0 < db.port < 65536:
        raise ConfigError(f"{where}port must be a TCP port number")
    # the table name is interpolated into the SQL (between backquotes): an identifier only
    if not _TABLE_NAME_RE.match(db.table):
        raise ConfigError(f"{where}table must be a plain SQL identifier (letters, digits, _)")
    if isinstance(db.keep, bool) or not isinstance(db.keep, int) or db.keep < 0:
        raise ConfigError(f"{where}keep must be a number of days (0 = rows kept forever)")
    if isinstance(db.queue, bool) or not isinstance(db.queue, int) or db.queue < 1:
        raise ConfigError(f"{where}queue must be a positive number of rows")
    if db.connect_timeout <= 0:
        raise ConfigError(f"{where}connect_timeout must be positive")
    if db.enabled:
        for name in ('name', 'user'):
            if not getattr(db, name):
                raise ConfigError(f"{where}{name} is required with a database")


def _check_archives(cfg: ArchivesConfig, path: str):
    where = f"{path}: archives."
    if not isinstance(cfg.table, str) or not _TABLE_NAME_RE.match(cfg.table):
        raise ConfigError(f"{where}table must be a plain SQL identifier (letters, digits, _)")
    if isinstance(cfg.keep, bool) or not isinstance(cfg.keep, int) or cfg.keep < 0:
        raise ConfigError(f"{where}keep must be a number of days (0 = rows kept forever)")
    if cfg.poll_interval <= 0:
        raise ConfigError(f"{where}poll_interval must be positive")
    # only the form is checked: the directory may be mounted after the portal starts (NFS), a
    # check of its existence here would put the service in a restart loop
    if not isinstance(cfg.directory, str) or '\0' in cfg.directory \
            or (cfg.directory and not os.path.isabs(cfg.directory)):
        raise ConfigError(f"{where}directory must be the absolute path of the directory of the archive files")
    if cfg.directory:
        # the entry of params.py copied as it is: the files are found by name at any depth
        cfg.directory = os.path.normpath(without_archive_dir_suffixes(cfg.directory))
    # a host may be added to the pool by hand later: the names are not compared with [[hosts]]
    for key in ('update_hosts', 'report_hosts'):
        names = getattr(cfg, key)
        if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names):
            raise ConfigError(f"{where}{key} must be a list of host names")


def _check_groups(cfg: GroupsConfig, path: str):
    where = f"{path}: groups."
    # the members table is <table>_members: both must stay identifiers of at most 64 characters
    if not isinstance(cfg.table, str) or not _TABLE_NAME_RE.match(cfg.table) or len(cfg.table) > 56:
        raise ConfigError(f"{where}table must be a plain SQL identifier of at most 56 characters (letters, digits, _)")
    if cfg.directory_ttl <= 0:
        raise ConfigError(f"{where}directory_ttl must be positive")
    if cfg.refresh_interval < 0:
        raise ConfigError(f"{where}refresh_interval must not be negative")


def _check_exams(cfg: ExamsConfig, path: str):
    where = f"{path}: exams."
    if not isinstance(cfg.table, str) or not _TABLE_NAME_RE.match(cfg.table) or len(cfg.table) > 56:
        raise ConfigError(f"{where}table must be a plain SQL identifier of at most 56 characters (letters, digits, _)")
    for name in ('lead', 'pre_start', 'close_after', 'host_lead', 'host_release'):
        if getattr(cfg, name) < 0:
            raise ConfigError(f"{where}{name} cannot be negative")
    if cfg.eval_interval <= 0:
        raise ConfigError(f"{where}eval_interval must be positive")
    if isinstance(cfg.keep, bool) or not isinstance(cfg.keep, int) or cfg.keep < 0:
        raise ConfigError(f"{where}keep must be a number of days (0 = exams kept forever)")


def _check_site(site: SiteConfig, path: str):
    where = f"{path}: site."
    if not isinstance(site.logo, str):
        raise ConfigError(f"{where}logo must be the absolute path of an image file")
    if site.logo:
        if not os.path.isabs(site.logo):
            raise ConfigError(f"{where}logo must be the absolute path of an image file")
        if not os.path.isfile(site.logo) or not os.access(site.logo, os.R_OK):
            raise ConfigError(f"{where}logo: {site.logo} is not a readable file")
        if not (mimetypes.guess_type(site.logo)[0] or '').startswith('image/'):
            raise ConfigError(f"{where}logo must be an image file (.jpg, .png, .svg, .gif, .webp)")
    if isinstance(site.name, dict):
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in site.name.items()):
            raise ConfigError(f"{where}name must be a string or a table of strings by language")
    elif not isinstance(site.name, str):
        raise ConfigError(f"{where}name must be a string or a table of strings by language")
    if not isinstance(site.url, str) or (site.url and not site.url.startswith(_URL_PREFIXES)):
        raise ConfigError(f"{where}url must be a path or an absolute URL")


def _check_bbb(bbb: BbbConfig, path: str):
    where = f"{path}: bbb."
    for key in ('url', 'secret', 'checksum'):
        if not isinstance(getattr(bbb, key), str):
            raise ConfigError(f"{where}{key} must be a string")
    if bool(bbb.url) != bool(bbb.secret):
        raise ConfigError(f"{where}url and secret go together")
    if bbb.url and not bbb.url.strip().lower().startswith(('http://', 'https://')):
        raise ConfigError(f"{where}url must be the URL of the BigBlueButton server (https://bbb.example.org/)")
    if bbb.url and not bbb.origin:
        raise ConfigError(f"{where}url must name the server (https://bbb.example.org/)")
    if bbb.checksum not in BBB_CHECKSUMS:
        raise ConfigError(f"{where}checksum must be one of {', '.join(BBB_CHECKSUMS)}")
    if isinstance(bbb.welcome, dict):
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in bbb.welcome.items()):
            raise ConfigError(f"{where}welcome must be a string or a table of strings by language")
    elif not isinstance(bbb.welcome, str):
        raise ConfigError(f"{where}welcome must be a string or a table of strings by language")
    for key in ('record', 'mute_on_start', 'private_rooms'):
        if not isinstance(getattr(bbb, key), bool):
            raise ConfigError(f"{where}{key} must be true or false")
    if isinstance(bbb.max_participants, bool) or not isinstance(bbb.max_participants, int) or bbb.max_participants < 0:
        raise ConfigError(f"{where}max_participants must be a number (0 = unlimited)")
    if bbb.poll_interval <= 0:
        raise ConfigError(f"{where}poll_interval must be positive")
    for table in BBB_USERDATA_TABLES:
        _check_bbb_userdata(getattr(bbb, table), f"{path}: [bbb.{table}]")


def _check_bbb_userdata(userdata, where: str):
    """A table of client settings (``bbb_*`` -> str | bool | int) sent as ``userdata-<key>``."""
    if not isinstance(userdata, dict):
        raise ConfigError(f"{where} must be a table")
    for key, value in userdata.items():
        if not isinstance(key, str) or not _BBB_USERDATA_KEY_RE.match(key):
            raise ConfigError(f"{where} keys are the bbb_* names of the client settings, got {key!r}")
        if not isinstance(value, (str, bool, int)):
            raise ConfigError(f"{where} {key} must be a string, a boolean or an integer")


@dataclass
class WebConfig:
    listen: tuple = ('127.0.0.1', 8450)
    public_url: str = ''
    base_path: str = ''       # the sub-path the site is served under ("/sre"), '' = the root of the host name
    secret: str = ''
    trusted_proxies: list = field(default_factory=list)   # ipaddress networks: the peers trusted in proxy mode
    tls_cert: str = ''
    tls_key: str = ''
    languages: list = field(default_factory=lambda: ['en', 'fr', 'de'])
    auth: AuthConfig = field(default_factory=AuthConfig)
    pool: PoolConfig = field(default_factory=PoolConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    admin: AdminConfig = field(default_factory=AdminConfig)
    access_log: AccessLogConfig = field(default_factory=AccessLogConfig)
    archives: ArchivesConfig = field(default_factory=ArchivesConfig)
    groups: GroupsConfig = field(default_factory=GroupsConfig)
    exams: ExamsConfig = field(default_factory=ExamsConfig)
    site: SiteConfig = field(default_factory=SiteConfig)
    bbb: BbbConfig = field(default_factory=BbbConfig)
    moodle: MoodleConfig = field(default_factory=MoodleConfig)
    saves: WebSavesConfig = field(default_factory=WebSavesConfig)
    sharing: SharingConfig = field(default_factory=SharingConfig)
    hints: HintsConfig = field(default_factory=HintsConfig)
    hosts: list = field(default_factory=list)

    @property
    def cookie_path(self) -> str:
        """The ``Path`` of the cookies: the site alone, so that a browser does not send them to
        what else the host name serves next to a ``base_path``."""
        return self.base_path or '/'

    @property
    def public_base(self) -> str:
        """The URL of the site as the users type it, without trailing slash (``''`` without
        ``public_url``): ``public_url``, under ``base_path`` whether it was written with it or
        without."""
        if not self.public_url or not self.base_path:
            return self.public_url.rstrip('/')
        parts = urllib.parse.urlsplit(self.public_url)
        return f"{parts.scheme}://{parts.netloc}{self.base_path}"

    @property
    def exams_available(self) -> bool:
        """Whether the exams of the web front-end can be stored (the database of the connection
        log): the Exams page says what to configure otherwise."""
        return self.access_log.database.enabled

    @property
    def webconf_available(self) -> bool:
        """Whether the Webconf button of the instructors has a BigBlueButton server behind it
        (``[bbb]`` url and secret)."""
        return self.bbb.enabled

    @property
    def webconf_private(self) -> bool:
        """Whether an instructor on a student's project may invite the student to a private
        conversation (a two-person room): ``[bbb] private_rooms``, on by default."""
        return self.bbb.enabled and self.bbb.private_rooms

    @property
    def sharing_available(self) -> bool:
        """Whether the students may share their running projects at all (``[sharing]`` then says
        which ones): never with the anonymous pseudonyms, which name nobody the owner of a
        project could accept."""
        return self.auth.mode != AUTH_ANONYMOUS

    @property
    def group_directory_reason(self) -> str | None:
        """Why the directory cannot be listed for the Groups page (``None`` when it can, in every
        auth mode): ``[auth.ldap]`` needs ``uri``, ``search_base`` and a login attribute."""
        ldap = self.auth.ldap
        if not ldap.uri or not ldap.search_base:
            return "auth.ldap.uri and search_base are required to list the directory"
        if not ldap.login_attribute:
            return "auth.ldap.attr_login is required: search_filter is not of the form (attribute={login})"
        return None

    @property
    def group_directory(self) -> bool:
        """Whether the Groups page can list the departments and the groups of the directory."""
        return self.group_directory_reason is None

    @property
    def group_sources(self) -> bool:
        """Whether any source of user groups is configured (the Groups page has something to
        list, the Watch page shows its group select, the Present dialog its groups): the
        directory, or the database holding the custom groups."""
        return self.group_directory or self.access_log.database.enabled

    @property
    def groups_configured(self) -> bool:
        """Whether a source of the users' student group is configured in the current mode (the
        Watch page shows its Group column and filter then)."""
        if self.auth.mode == AUTH_LDAP:
            return bool(self.auth.ldap.attr_group)
        if self.auth.mode == AUTH_PROXY:
            proxy = self.auth.proxy
            return bool(proxy.header_group or ((proxy.ldap_roles or proxy.ldap_groups) and self.auth.ldap.attr_group))
        return False

    @property
    def directory_lookups(self) -> bool:
        """Whether the portal looks logins up in the directory itself (``portal.roles.RoleCache``):
        proxy mode with ``ldap_roles`` or ``ldap_groups``, LDAP mode with ``attr_group`` (the
        groups of the Watch rows the agents know none for)."""
        if self.auth.mode == AUTH_PROXY:
            return self.auth.proxy.ldap_roles or self.auth.proxy.ldap_groups
        return self.auth.mode == AUTH_LDAP and bool(self.auth.ldap.attr_group)


def host_config_from_dict(h: dict, where: str) -> HostConfig:
    """A [[hosts]] entry (of the configuration, or added with ``sre-web-tool add``)."""
    if not isinstance(h, dict):
        raise ConfigError(f"{where} must be a table")
    converted = {}
    if h.get('mac'):
        converted['mac'] = parse_mac(h['mac'], f'{where}.mac')
    if 'priority' in h:
        converted['priority'] = check_priority(h['priority'], f"{where}.priority")
    host = _build(HostConfig, {'name': '', 'url': '', 'token': '', **{k: v for k, v in h.items() if k != 'mac' or not v}},
                  where, **converted)
    if not host.name or not host.url or not host.token:
        raise ConfigError(f"{where} needs name, url and token")
    if not re.match(r'^[A-Za-z0-9._-]+$', host.name):
        raise ConfigError(f"{where}: bad host name {host.name!r}")
    check_not_example(host.token, f"{where}: the token of the host {host.name}")
    if host.max_projects < 1:
        raise ConfigError(f"{where}.max_projects must be positive")
    check_usable_capacity(host.total_usable_capacity, f"{where}.total_usable_capacity")
    for key in ('power', 'enabled', 'instructors_only'):
        if not isinstance(getattr(host, key), bool):
            raise ConfigError(f"{where}.{key} must be true or false")
    return host


def placement_warning(pool) -> str:
    """What to tell the administrator about the ``placement`` of a ``[pool]`` (*pool*: a
    ``PoolConfig``): the key is no longer used, and ``pack`` asked for a rule the priorities
    give now; '' when there is nothing to say."""
    if pool.placement != PLACEMENT_PACK:
        return ''
    return ('[pool] placement = "pack" is no longer used: to fill the hosts one after the other, give each of '
            'them its own group (priority = "1:0", "2:0", "3:0"… in [[hosts]], or on the Pool page)')


_LDAP_SCHEMES = ('ldap://', 'ldaps://')


def _check_ldap_connection(ldap: LdapConfig, path: str):
    """The connection keys of ``[auth.ldap]`` whenever a directory is named (every mode: the
    Groups page lists it too): a known scheme, TLS unless ``allow_cleartext``, ``start_tls`` on
    an ``ldap://`` uri only, ``tls_ca`` a readable file."""
    where = f"{path}: auth.ldap."
    for name in ('start_tls', 'allow_cleartext'):
        if not isinstance(getattr(ldap, name), bool):
            raise ConfigError(f"{where}{name} must be true or false")
    if not isinstance(ldap.uri, str):
        raise ConfigError(f"{where}uri must be a string")
    if not isinstance(ldap.tls_ca, str):
        raise ConfigError(f"{where}tls_ca must be the absolute path of a PEM file")
    if ldap.tls_ca:
        if not os.path.isabs(ldap.tls_ca):
            raise ConfigError(f"{where}tls_ca must be the absolute path of a PEM file")
        if not os.path.isfile(ldap.tls_ca) or not os.access(ldap.tls_ca, os.R_OK):
            raise ConfigError(f"{where}tls_ca: {ldap.tls_ca} is not a readable file")
    if not ldap.uri:
        return
    scheme = ldap.uri.lower()
    if not scheme.startswith(_LDAP_SCHEMES):
        raise ConfigError(f"{where}uri must start with ldap:// or ldaps://")
    if scheme.startswith('ldaps://') and ldap.start_tls:
        raise ConfigError(f"{where}start_tls applies to an ldap:// uri (ldaps:// is TLS from the start)")
    if not ldap.uses_tls and not ldap.allow_cleartext:
        raise ConfigError(f"{where}uri {ldap.uri} is in clear (the passwords and the directory's answers): "
                          "use ldaps://, or start_tls = true, or say allow_cleartext = true")


def web_config_from_dict(data: dict, path: str = 'web.toml') -> WebConfig:
    auth_data = _section(data, 'auth', path)
    ldap_data = _section(auth_data, 'ldap', path)
    ldap = _build(LdapConfig, ldap_data, f"{path}: [auth.ldap]",
                  timeout=parse_duration(ldap_data.get('timeout', 10.0), 'auth.ldap.timeout'))
    proxy_data = _section(auth_data, 'proxy', path)
    proxy = _build(ProxyAuthConfig, proxy_data, f"{path}: [auth.proxy]",
                   ldap_roles_ttl=parse_duration(proxy_data.get('ldap_roles_ttl', 600.0), 'auth.proxy.ldap_roles_ttl'))
    auth = _build(AuthConfig, {k: v for k, v in auth_data.items() if k not in ('ldap', 'proxy')}, f"{path}: [auth]",
                  ldap=ldap, proxy=proxy)
    if auth.mode not in AUTH_MODES:
        raise ConfigError(f"{path}: auth.mode must be " + ', '.join(f"'{m}'" for m in AUTH_MODES[:-1])
                          + f" or '{AUTH_MODES[-1]}'")
    for name in ('ldap_roles', 'ldap_groups'):
        if not isinstance(getattr(proxy, name), bool):
            raise ConfigError(f"{path}: auth.proxy.{name} must be true or false")
    if auth.mode == AUTH_LDAP or (auth.mode == AUTH_PROXY and (proxy.ldap_roles or proxy.ldap_groups)):
        why = "in ldap mode" if auth.mode == AUTH_LDAP else \
            "with auth.proxy.ldap_roles" if proxy.ldap_roles else "with auth.proxy.ldap_groups"
        if not ldap.uri:
            raise ConfigError(f"{path}: auth.ldap.uri is required {why}")
        if not ldap.bind_dn_template and not ldap.search_base:
            raise ConfigError(f"{path}: auth.ldap needs bind_dn_template or search_base {why}")
    _check_ldap_connection(ldap, path)
    if not isinstance(auth.administrators, list) or not all(isinstance(a, str) and a.strip()
                                                             for a in auth.administrators):
        raise ConfigError(f"{path}: auth.administrators must be a list of logins")
    auth.administrators = [a.strip() for a in auth.administrators]
    for name in ('instructor_groups', 'administrator_groups'):
        if not isinstance(getattr(ldap, name), list):
            raise ConfigError(f"{path}: auth.ldap.{name} must be a list")
    for name in ('instructor_filter', 'group_filter', 'instructor_group_filter', 'administrator_group_filter',
                 'groups_filter'):
        value = str(getattr(ldap, name)).strip()
        if value and not (value.startswith('(') and value.endswith(')')):
            raise ConfigError(f"{path}: auth.ldap.{name} must be an LDAP filter between parentheses")
    for name in ('instructor_group_filter', 'administrator_group_filter'):
        value = str(getattr(ldap, name))
        if value.strip() and '{login}' not in value and '{dn}' not in value:
            raise ConfigError(f"{path}: auth.ldap.{name} must name the user with {{login}} or {{dn}}")
    if str(ldap.administrator_group_filter).strip() and not ldap.group_search_base:
        raise ConfigError(f"{path}: auth.ldap.administrator_group_filter needs group_search_base")
    if not isinstance(ldap.attr_group, str) or (ldap.attr_group.strip()
                                                and not re.match(r'^[A-Za-z][A-Za-z0-9;-]*$', ldap.attr_group.strip())):
        raise ConfigError(f"{path}: auth.ldap.attr_group must be an LDAP attribute name")
    ldap.attr_group = ldap.attr_group.strip()
    for name in ('attr_login', 'attr_group_name', 'attr_group_members'):
        value = getattr(ldap, name)
        if not isinstance(value, str) or (value.strip() and not _ATTRIBUTE_RE.match(value.strip())) \
                or (name != 'attr_login' and not value.strip()):
            raise ConfigError(f"{path}: auth.ldap.{name} must be an LDAP attribute name")
        setattr(ldap, name, value.strip())
    if auth.mode == AUTH_PROXY and proxy.ldap_groups and not ldap.attr_group:
        raise ConfigError(f"{path}: auth.ldap.attr_group is required with auth.proxy.ldap_groups")
    for name in ('header_login', 'header_fullname', 'header_email', 'header_groups', 'groups_separator'):
        if not str(getattr(proxy, name)).strip():
            raise ConfigError(f"{path}: auth.proxy.{name} cannot be empty")
    if not isinstance(proxy.header_group, str) or (proxy.header_group.strip()
                                                   and not re.match(r'^[A-Za-z0-9-]+$', proxy.header_group.strip())):
        raise ConfigError(f"{path}: auth.proxy.header_group must be a header name")
    proxy.header_group = proxy.header_group.strip()
    for name in ('instructor_groups', 'instructor_values', 'administrator_groups'):
        if not isinstance(getattr(proxy, name), list):
            raise ConfigError(f"{path}: auth.proxy.{name} must be a list")
    if bool(proxy.instructor_values) != bool(proxy.instructor_header.strip()):
        raise ConfigError(f"{path}: auth.proxy.instructor_header and instructor_values go together")
    if proxy.ldap_roles_ttl < 0:
        raise ConfigError(f"{path}: auth.proxy.ldap_roles_ttl cannot be negative")
    if proxy.logout_url and not proxy.logout_url.startswith(_URL_PREFIXES):
        raise ConfigError(f"{path}: auth.proxy.logout_url must be a path or an absolute URL")
    pool_data = _section(data, 'pool', path)
    pool = _build(PoolConfig, pool_data, f"{path}: [pool]",
                  **{k: parse_duration(pool_data[k], f'pool.{k}') for k in
                     ('idle_timeout_anonymous', 'idle_timeout_authenticated', 'poll_interval', 'wake_timeout',
                      'wake_interval', 'idle_host_timeout', 'labs_cache_ttl') if k in pool_data})
    if bool(pool.client_cert) != bool(pool.client_key):
        raise ConfigError(f"{path}: pool.client_cert and pool.client_key go together")
    parse_active_hours(pool.active_hours, 'pool.active_hours')
    if pool.spare_projects < 0 or pool.min_hosts_up < 0:
        raise ConfigError(f"{path}: pool.spare_projects and pool.min_hosts_up cannot be negative")
    if not isinstance(pool.follow_local_sessions, bool):
        raise ConfigError(f"{path}: pool.follow_local_sessions must be true or false")
    if pool.labs_cache_ttl < 0:
        raise ConfigError(f"{path}: pool.labs_cache_ttl cannot be negative")
    if not isinstance(pool.labs_hosts, list) or not all(isinstance(name, str) and name for name in pool.labs_hosts):
        raise ConfigError(f"{path}: pool.labs_hosts must be a list of host names")
    if isinstance(pool.max_preloads, bool) or not isinstance(pool.max_preloads, int) or pool.max_preloads < 0:
        raise ConfigError(f"{path}: pool.max_preloads must be an integer, 0 or more")
    if pool.placement not in PLACEMENT_MODES:
        raise ConfigError(f"{path}: pool.placement must be one of {', '.join(PLACEMENT_MODES)}")
    if isinstance(pool.project_memory_mb, bool) or not isinstance(pool.project_memory_mb, int) \
            or pool.project_memory_mb < 0:
        raise ConfigError(f"{path}: pool.project_memory_mb must be an integer, 0 or more (MiB)")
    if isinstance(pool.memory_reserve_mb, bool) or not isinstance(pool.memory_reserve_mb, int) \
            or pool.memory_reserve_mb < 0:
        raise ConfigError(f"{path}: pool.memory_reserve_mb must be an integer, 0 or more (MiB)")
    if isinstance(pool.vm_memory_reserve_mb, bool) or not isinstance(pool.vm_memory_reserve_mb, int) \
            or pool.vm_memory_reserve_mb < 0:
        raise ConfigError(f"{path}: pool.vm_memory_reserve_mb must be an integer, 0 or more (MiB)")
    if pool.capacity not in CAPACITY_MODES:
        raise ConfigError(f"{path}: pool.capacity must be one of {', '.join(CAPACITY_MODES)}")
    if not _is_number(pool.cpu_target) or not 0 < pool.cpu_target <= 1:
        raise ConfigError(f"{path}: pool.cpu_target must be a number above 0, up to 1 (a share of the processors)")
    for key in ('weight_memory_mb', 'weight_cpu'):
        if not _is_number(getattr(pool, key)) or getattr(pool, key) <= 0:
            raise ConfigError(f"{path}: pool.{key} must be a positive number")
    admin_data = _section(data, 'admin', path)
    admin = _build(AdminConfig, admin_data, f"{path}: [admin]")
    check_not_example(admin.token, f"{path}: admin.token")
    if admin.token and len(admin.token) < MIN_SECRET_LENGTH:
        raise ConfigError(f"{path}: admin.token must have at least {MIN_SECRET_LENGTH} characters")
    access_data = _section(data, 'access_log', path)
    db_data = _section(access_data, 'database', path)
    database = _build(AccessDatabaseConfig, db_data, f"{path}: [access_log.database]",
                      connect_timeout=parse_duration(db_data.get('connect_timeout', 5.0),
                                                     'access_log.database.connect_timeout'))
    access_log = _build(AccessLogConfig, {k: v for k, v in access_data.items() if k != 'database'},
                        f"{path}: [access_log]", database=database,
                        session_timeout=parse_duration(access_data.get('session_timeout', 1800.0),
                                                       'access_log.session_timeout'))
    _check_access_log(access_log, path)
    archives_data = _section(data, 'archives', path)
    archives = _build(ArchivesConfig, archives_data, f"{path}: [archives]",
                      poll_interval=parse_duration(archives_data.get('poll_interval', 30.0), 'archives.poll_interval'))
    _check_archives(archives, path)
    groups_data = _section(data, 'groups', path)
    groups = _build(GroupsConfig, groups_data, f"{path}: [groups]",
                    directory_ttl=parse_duration(groups_data.get('directory_ttl', 600.0), 'groups.directory_ttl'),
                    refresh_interval=parse_duration(groups_data.get('refresh_interval', 10.0), 'groups.refresh_interval'))
    _check_groups(groups, path)
    exams_data = _section(data, 'exams', path)
    exams = _build(ExamsConfig, exams_data, f"{path}: [exams]",
                   **{k: parse_duration(exams_data[k], f'exams.{k}') for k in
                      ('lead', 'pre_start', 'eval_interval', 'close_after', 'host_lead', 'host_release')
                      if k in exams_data})
    _check_exams(exams, path)
    limits_data = _section(data, 'limits', path)
    limits = _build(LimitsConfig, limits_data, f"{path}: [limits]",
                    **{k: parse_duration(limits_data[k], f'limits.{k}') for k in
                       ('eval_interval', 'start_interval', 'save_interval') if k in limits_data},
                    **({'max_host_answer': parse_size(limits_data['max_host_answer'], 'limits.max_host_answer')}
                       if 'max_host_answer' in limits_data else {}))
    _check_limits(limits, path)
    saves_data = _section(data, 'saves', path)
    saves = _build(WebSavesConfig, saves_data, f"{path}: [saves]",
                   **({'cache_ttl': parse_duration(saves_data['cache_ttl'], 'saves.cache_ttl')}
                      if 'cache_ttl' in saves_data else {}))
    _check_web_saves(saves, auth.mode, path)
    sharing_data = _section(data, 'sharing', path)
    sharing = _build(SharingConfig, sharing_data, f"{path}: [sharing]",
                     **({'request_timeout': parse_duration(sharing_data['request_timeout'], 'sharing.request_timeout')}
                        if 'request_timeout' in sharing_data else {}))
    _check_sharing(sharing, path)
    hints_data = _section(data, 'hints', path)
    hints = _build(HintsConfig, hints_data, f"{path}: [hints]",
                   **({'keep': parse_duration(hints_data['keep'], 'hints.keep')} if 'keep' in hints_data else {}))
    _check_hints(hints, path)
    site = _build(SiteConfig, _section(data, 'site', path), f"{path}: [site]")
    _check_site(site, path)
    bbb_data = _section(data, 'bbb', path)
    tables = {}
    for table in BBB_USERDATA_TABLES:
        tables[table] = bbb_data.get(table, {})
        if not isinstance(tables[table], dict):
            raise ConfigError(f"{path}: [bbb.{table}] must be a table")
    bbb = _build(BbbConfig, {k: v for k, v in bbb_data.items() if k not in BBB_USERDATA_TABLES}, f"{path}: [bbb]", **tables,
                 duration=parse_duration(bbb_data.get('duration', 0), 'bbb.duration'),
                 poll_interval=parse_duration(bbb_data.get('poll_interval', 10.0), 'bbb.poll_interval'))
    _check_bbb(bbb, path)
    moodle = _build(MoodleConfig, _section(data, 'moodle', path), f"{path}: [moodle]")
    _check_moodle(moodle, path)
    hosts_data = data.get('hosts', [])
    if not isinstance(hosts_data, list):
        raise ConfigError(f"{path}: [[hosts]] must be an array of tables")
    hosts = [host_config_from_dict(h, f"{path}: hosts[{i}]") for i, h in enumerate(hosts_data)]
    if len({h.name for h in hosts}) != len(hosts):
        raise ConfigError(f"{path}: host names must be unique")
    top = {k: v for k, v in data.items()
           if k not in ('auth', 'pool', 'limits', 'admin', 'access_log', 'archives', 'groups', 'exams', 'site', 'bbb',
                        'moodle', 'saves', 'sharing', 'hints', 'hosts')}
    cfg = _build(WebConfig, top, path, auth=auth, pool=pool, limits=limits, admin=admin, access_log=access_log,
                 archives=archives, groups=groups, exams=exams, site=site, bbb=bbb, moodle=moodle, saves=saves,
                 sharing=sharing, hints=hints, hosts=hosts,
                 listen=parse_listen(top.get('listen', '127.0.0.1:8450')),
                 base_path=parse_base_path(top.get('base_path', ''), f'{path}: base_path'),
                 trusted_proxies=parse_networks(top.get('trusted_proxies', []), f'{path}: trusted_proxies'))
    if cfg.base_path and cfg.public_url:
        # public_url may name the site with its sub-path or without: any other path is a mistake
        # (without base_path it is used as it always was, unchecked)
        parts = urllib.parse.urlsplit(cfg.public_url) if isinstance(cfg.public_url, str) else None
        if parts is None or parts.scheme not in _PUBLIC_URL_SCHEMES or not parts.netloc:
            raise ConfigError(f"{path}: public_url must be an http:// or https:// URL")
        public_path = parts.path.rstrip('/')
        if public_path and public_path != cfg.base_path:
            raise ConfigError(f"{path}: public_url has the path {public_path!r} and base_path is {cfg.base_path!r}: "
                              "they must be the same")
    if auth.mode == AUTH_PROXY and not cfg.trusted_proxies:
        raise ConfigError(f"{path}: trusted_proxies is required in proxy mode (the address of the reverse proxy)")
    check_not_example(cfg.secret, f"{path}: secret")
    if len(cfg.secret) < MIN_SECRET_LENGTH:
        raise ConfigError(f"{path}: secret must have at least {MIN_SECRET_LENGTH} characters")
    if bool(cfg.tls_cert) != bool(cfg.tls_key):
        raise ConfigError(f"{path}: tls_cert and tls_key go together")
    if not cfg.languages:
        raise ConfigError(f"{path}: languages cannot be empty")
    return cfg


def load_web_config(path) -> WebConfig:
    return web_config_from_dict(read_config(path), str(path))


# ---------------------------------------------------------------------------------------------
# sre-agent
# ---------------------------------------------------------------------------------------------

#: Timeouts (seconds) of the sre commands, by command.
#: ``export``: the Kathara export left the web front-end (the schema PDF is rendered by the agent
#: itself); the key is still accepted so that the agent.toml files naming it keep loading.
#: ``report``: the sheet / outline of the Archives page (``sre report``: minutes of PDF rendering
#: for a whole class).  ``save`` / ``restore``: the saved projects (``[saves]``).
DEFAULT_TIMEOUTS = {'start': 900.0, 'eval': 600.0, 'state': 600.0, 'stop': 300.0, 'export': 600.0, 'list': 30.0,
                    'report': 600.0, 'save': 900.0, 'restore': 900.0, 'hint': 60.0}

#: The shortest ``local_logout_delay`` (seconds): below it a user who logged out by mistake has
#: no time to log in again, and a single wrong reading of the sessions could close a project.
LOCAL_LOGOUT_MIN_DELAY = 60.0


_GEOMETRY_RE = re.compile(r'^\d{3,5}x\d{3,5}$')
_USER_RE = re.compile(r'^[a-z_][a-z0-9_-]*$')
MAX_DISPLAY = 999


@dataclass
class DisplayConfig:
    """``[display]``: one virtual X desktop (Xvnc + a window manager) per project whose lab has an
    ``x11_host`` machine, shown in the Display tab of the web site."""
    enabled: bool = False
    user: str = 'sreweb-x11'                  # the unprivileged account of the X processes ('' = the agent's own
                                              # user: tests only, refused when the agent runs as root)
    xvnc_command: str = 'Xvnc'                # TigerVNC's Xvnc; shlex-split, the agent appends its options
    window_manager_command: str = 'openbox'   # '' = none
    geometry: str = '1280x800'
    depth: int = 24
    frame_rate: int = 30
    first_display: int = 10                   # :10 ... :99 -> X11 TCP ports 6010 ... 6099 on the pool host
    last_display: int = 99
    runtime_dir: str = '/run/sre-agent'       # the RFB sockets and X authority files (display/ inside)
    start_timeout: float = 10.0               # seconds for the RFB socket of Xvnc to appear


def _check_display(d: DisplayConfig, path: str):
    where = f"{path}: display."
    if not isinstance(d.enabled, bool):
        raise ConfigError(f"{where}enabled must be true or false")
    for name in ('depth', 'frame_rate', 'first_display', 'last_display'):
        value = getattr(d, name)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{where}{name} must be an integer")
    if not 1 <= d.first_display <= MAX_DISPLAY:
        raise ConfigError(f"{where}first_display must be between 1 and {MAX_DISPLAY}")
    if not d.first_display <= d.last_display <= MAX_DISPLAY:
        raise ConfigError(f"{where}last_display must be between first_display and {MAX_DISPLAY}")
    if d.depth not in (16, 24):
        raise ConfigError(f"{where}depth must be 16 or 24")
    if not 1 <= d.frame_rate <= 120:
        raise ConfigError(f"{where}frame_rate must be between 1 and 120")
    if not isinstance(d.geometry, str) or not _GEOMETRY_RE.match(d.geometry):
        raise ConfigError(f"{where}geometry must be <width>x<height>, e.g. 1280x800")
    if d.enabled and not str(d.xvnc_command).strip():
        raise ConfigError(f"{where}xvnc_command cannot be empty when enabled")
    if not isinstance(d.user, str) or (d.user and not _USER_RE.match(d.user)):
        raise ConfigError(f"{where}user must be a system user name (or empty)")
    if not isinstance(d.runtime_dir, str) or not d.runtime_dir.startswith('/'):
        raise ConfigError(f"{where}runtime_dir must be an absolute path")
    if d.start_timeout <= 0:
        raise ConfigError(f"{where}start_timeout must be positive")


@dataclass
class PreloadConfig:
    """``[preload]``: the Docker images of the labs pulled by the agent (``sre preload-images``)
    when the portal gives the host its turn, a few hosts at a time (``[pool] max_preloads`` of
    web.toml), instead of the boot unit ``sre-preload-images.service`` of every host at once."""
    at_start: bool = False            # ask for a preload each time the agent starts (the boot of the host)
    paths: list = field(default_factory=list)   # the lab files / directories scanned; empty = the lab
                                                # directories of the installation
    timeout: float = 7200.0           # a preload still running after this long is stopped (failed)
    # an image the store of an engine lacks is copied from the store of another engine of the
    # host when one has it, instead of being downloaded (`sre preload-images --from-other-stores`)
    from_other_stores: bool = False
    # with the Podman engine, each image is also made ready for the first N uid ranges of the
    # host (`sre preload-images --uid-ranges N`): the first project of a range does not wait
    uid_ranges: int = 0
    # bytes: an image is neither downloaded nor copied into a store whose file system has less
    # than this free (`sre preload-images --min-free-space`); 0 = no check
    min_free_space: int = 10 << 30
    # each preload ends by removing from the stores it filled the images no lab file names and
    # no container was made from, the old versions (`sre preload-images --prune`)
    prune: bool = False


def _check_preload(p: PreloadConfig, path: str):
    where = f"{path}: preload."
    if not isinstance(p.at_start, bool):
        raise ConfigError(f"{where}at_start must be true or false")
    if not isinstance(p.prune, bool):
        raise ConfigError(f"{where}prune must be true or false")
    if not isinstance(p.from_other_stores, bool):
        raise ConfigError(f"{where}from_other_stores must be true or false")
    if not isinstance(p.uid_ranges, int) or isinstance(p.uid_ranges, bool) or p.uid_ranges < 0:
        raise ConfigError(f"{where}uid_ranges must be an integer, 0 or more")
    if not isinstance(p.paths, list) or not all(isinstance(x, str) and x.startswith('/') for x in p.paths):
        raise ConfigError(f"{where}paths must be a list of absolute paths")
    if p.timeout <= 0:
        raise ConfigError(f"{where}timeout must be positive")


@dataclass
class UsageConfig:
    """``[usage]``: what the running projects use, measured by the agent for the portal (the
    containers of each project, their memory and their processor time: ``agent/usage.py``), the
    figures the portal learns the cost of a lab from."""
    interval: float = 15.0            # seconds between two measures; 0 = no measure
    docker_socket: str = ''           # the Docker socket the containers are listed on; '' = the one of the host
    podman_slices: str = ''           # Podman engine: the cgroup directory of the slices of the projects; '' = the one of the host
    kvm_socket: str = ''              # kathara-kvm engine: where the Docker daemon of its virtual machine is asked; '' = the one of the host
    kvm_cgroup: str = ''              # ... the cgroup directory of the unit that runs that machine (what it holds of the host's memory)
    kvm_memory_mb: int = 0            # ... the memory that machine may take at most, in MiB; 0 = the one of the host (none without the engine)
    kvm_cache_mb: int = 0             # ... the file cache its guest keeps before giving memory back to the host, in MiB (0 = it keeps it all); read only with kvm_socket: the agent of a real host tells kvm_cache_mb of params.py, what its guest was started with
    cgroup_root: str = '/sys/fs/cgroup'   # where the cgroups (v2) of the containers are read
    meminfo: str = '/proc/meminfo'    # where the memory of the host is read (MemTotal, MemAvailable)


def _check_usage(u: UsageConfig, path: str):
    where = f"{path}: usage."
    if isinstance(u.interval, bool) or not isinstance(u.interval, (int, float)) or u.interval < 0:
        raise ConfigError(f"{where}interval must be a duration, 0 or more")
    if not isinstance(u.docker_socket, str) or (u.docker_socket and not u.docker_socket.startswith('/')):
        raise ConfigError(f"{where}docker_socket must be an absolute path")
    if not isinstance(u.podman_slices, str) or (u.podman_slices and not u.podman_slices.startswith('/')):
        raise ConfigError(f"{where}podman_slices must be an absolute path")
    for key in ('kvm_socket', 'kvm_cgroup'):
        value = getattr(u, key)
        if not isinstance(value, str) or (value and not value.startswith('/')):
            raise ConfigError(f"{where}{key} must be an absolute path")
    for key in ('kvm_memory_mb', 'kvm_cache_mb'):
        value = getattr(u, key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError(f"{where}{key} must be a number of MiB, 0 or more")
    if not isinstance(u.cgroup_root, str) or not u.cgroup_root.startswith('/'):
        raise ConfigError(f"{where}cgroup_root must be an absolute path")
    if not isinstance(u.meminfo, str) or not u.meminfo.startswith('/'):
        raise ConfigError(f"{where}meminfo must be an absolute path")


@dataclass
class SavesConfig:
    """``[saves]`` of agent.toml: the saved projects of the web site, files in a directory every
    pool host mounts (``sreweb/savestore.py``).  Off without ``dir``."""
    dir: str = ''                     # the directory of the saved projects (a shared volume); '' = no saved project
    user: str = 'sre'                 # the account every access to the directory runs as: the volume may squash
                                      # root ('' = the agent's own user: tests only, refused when it runs as root)
    max_size_mb: int = 512            # a project whose save is larger is not saved
    min_free_mb: int = 2048           # no save below this much free space, in the directory and where sre save
                                      # writes its temporary files
    max_concurrent: int = 1           # saves running at once on this host
    timeout: float = 30.0             # seconds for one access to the directory (a listing, a deletion): a
                                      # volume that hangs must not hang the agent
    # The three keys below are not the agent's: `sre` itself reads them on this host (SRE/save_store.py),
    # for the saves made and restored there without the web site (the Qt GUI: `sre save --store`,
    # `sre restore --store`, `sre saves`).  The saves of a user count together wherever they were made.
    local: bool = True                # false: the directory is for the web site only on this host
    local_max_per_user: int = 5       # saved projects a user may have when saving there (0 = no limit):
                                      # keep it equal to [saves] max_per_user of the portal's web.toml
    local_max_per_instructor: int = 0  # ... and an instructor (a member of admin_gids / admin_uids of
                                       # params.py), as max_per_instructor of the portal


def _check_saves(s: SavesConfig, path: str):
    where = f"{path}: saves."
    if not isinstance(s.dir, str) or (s.dir and not s.dir.startswith('/')):
        raise ConfigError(f"{where}dir must be an absolute path")
    if not isinstance(s.user, str) or (s.user and not _USER_RE.match(s.user)):
        raise ConfigError(f"{where}user must be a system user name (or empty)")
    if not isinstance(s.local, bool):
        raise ConfigError(f"{where}local must be true or false")
    for name, least in (('max_size_mb', 1), ('min_free_mb', 0), ('max_concurrent', 1),
                        ('local_max_per_user', 0), ('local_max_per_instructor', 0)):
        value = getattr(s, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < least:
            raise ConfigError(f"{where}{name} must be an integer, {least} or more")
    if isinstance(s.timeout, bool) or not isinstance(s.timeout, (int, float)) or s.timeout <= 0:
        raise ConfigError(f"{where}timeout must be a positive duration")


@dataclass
class AgentConfig:
    listen: tuple = ('127.0.0.1', 8451)
    token: str = ''
    sre_exe: str = ''                 # '' : params.sre_exe of the host
    poll_interval: float = 1.0        # scan of the projects directory (like the Qt GUI)
    max_idle: float = 24 * 3600.0     # default idle timeout of a project (the portal may give its own)
    terminals_per_project: int = 16
    terminals_per_device: int = 4     # each Connect of the web opens a new terminal on the machine
    terminals_linger: float = 7200.0  # a terminal whose last typing browser left is kept this long (0: ends with it)
    max_concurrent_starts: int = 2
    max_concurrent_evals: int = 2
    lab_list_cache_ttl: float = 60.0
    state_dir: str = ''               # '' : params.agent_state_dir (/var/lib/sre-agent); a place only root changes
    tls_cert: str = ''                # the certificate and key of the agent (both or none)
    tls_key: str = ''
    tls_ca: str = ''                  # when set: a client certificate signed by this CA is required (the portal's)
    allowed_clients: list = field(default_factory=list)   # ipaddress networks; empty = any address
    # the machine counts as occupied (no new web project) when a local user session exists
    # ("sessions"), when projects not started by the agent exist ("projects"), either ("both")
    # or never
    occupied_check: str = 'both'
    # POST /v1/power/off (the portal powers an idle host off) and the command it runs
    allow_power_off: bool = False
    power_off_command: str = 'systemctl poweroff'
    # whether the host may ask for its own drain (`sre set-drain` on the host: no new web project,
    # powered off by the portal once empty); the default of the host, which the portal may change
    # until the next boot (POST /v1/local-drain/allow | forbid)
    allow_local_drain: bool = False
    # whether a drain ends with the power off of the host while the portal has it disabled (a
    # disabled host is otherwise never powered off by the portal): the drain asked on the host
    # (`sre set-drain`) as well as the portal's (`sre-web-tool drain`, Drain of the Pool page).
    # The agent only tells it in its status, the portal applies it; the power off itself still
    # needs allow_power_off above (and power = true on the host in web.toml)
    allow_power_off_when_disabled: bool = False
    # POST /v1/restart (sre-web-tool restart: the agent restarts itself, e.g. for new code after
    # an update): the command run; '' = `systemctl restart` of the unit the agent runs in (read
    # from /proc/self/cgroup); refused (409) when neither applies (an agent run by hand)
    restart_command: str = ''
    # on SIGTERM, the managed projects are evaluated / stopped first: "shutdown" (only when the
    # system is going down: the nightly cron, a poweroff), "always" (a restart of the unit too),
    # "never"; within shutdown_timeout seconds (the unit's TimeoutStopSec is longer)
    close_projects_on_stop: str = 'shutdown'
    shutdown_timeout: float = 240.0
    # the projects of the Qt GUI whose owner logged out of the host without closing them (no
    # login session left, no GUI running) are evaluated a last time and stopped once the owner
    # has been gone for local_logout_delay seconds (at least LOCAL_LOGOUT_MIN_DELAY: the time to
    # log in again after a logout made by mistake); never while the host has an exam
    # (agent/locallogout.py).  Off by default: such projects run until the machine goes down
    close_local_projects_on_logout: bool = False
    local_logout_delay: float = 300.0
    timeouts: dict = field(default_factory=lambda: dict(DEFAULT_TIMEOUTS))
    display: DisplayConfig = field(default_factory=DisplayConfig)
    preload: PreloadConfig = field(default_factory=PreloadConfig)
    usage: UsageConfig = field(default_factory=UsageConfig)
    saves: SavesConfig = field(default_factory=SavesConfig)


def agent_config_from_dict(data: dict, path: str = 'agent.toml', *, sre_exe: str = '',
                           state_dir: str = '') -> AgentConfig:
    """*sre_exe* and *state_dir* are the defaults of the host, given by the caller so that this
    module does not import ``SRE`` (``params.sre_exe``; the agent leaves *state_dir* empty and
    decides afterwards, ``SRE/agent_state.py``)."""
    timeouts = dict(DEFAULT_TIMEOUTS)
    given = data.get('timeouts', {})
    if not isinstance(given, dict):
        raise ConfigError(f"{path}: [timeouts] must be a table")
    _check_keys(given, DEFAULT_TIMEOUTS, f"{path}: [timeouts]")
    for k, v in given.items():
        timeouts[k] = parse_duration(v, f'timeouts.{k}')
    display_data = _section(data, 'display', path)
    display = _build(DisplayConfig, display_data, f"{path}: [display]",
                     **({'start_timeout': parse_duration(display_data['start_timeout'], 'display.start_timeout')}
                        if 'start_timeout' in display_data else {}))
    # the timeout of a preload is not one of [timeouts]: a restart of the agent waits for the
    # longest of those, and a preload is stopped, never waited for
    preload_data = _section(data, 'preload', path)
    preload = _build(PreloadConfig, preload_data, f"{path}: [preload]",
                     **({'timeout': parse_duration(preload_data['timeout'], 'preload.timeout')}
                        if 'timeout' in preload_data else {}),
                     **({'min_free_space': parse_size(preload_data['min_free_space'], 'preload.min_free_space')}
                        if 'min_free_space' in preload_data else {}))
    usage_data = _section(data, 'usage', path)
    usage = _build(UsageConfig, usage_data, f"{path}: [usage]",
                   **({'interval': parse_duration(usage_data['interval'], 'usage.interval')}
                      if 'interval' in usage_data else {}))
    saves_data = _section(data, 'saves', path)
    saves = _build(SavesConfig, saves_data, f"{path}: [saves]",
                   **({'timeout': parse_duration(saves_data['timeout'], 'saves.timeout')}
                      if 'timeout' in saves_data else {}))
    top = {k: v for k, v in data.items() if k not in ('timeouts', 'display', 'preload', 'usage', 'saves')}
    converted = {k: parse_duration(top[k], k) for k in ('poll_interval', 'max_idle', 'lab_list_cache_ttl',
                                                        'shutdown_timeout', 'terminals_linger',
                                                        'local_logout_delay') if k in top}
    cfg = _build(AgentConfig, top, path, timeouts=timeouts, display=display, preload=preload, usage=usage, saves=saves,
                 listen=parse_listen(top.get('listen', '127.0.0.1:8451')),
                 allowed_clients=parse_networks(top.get('allowed_clients', []), f'{path}: allowed_clients'), **converted)
    check_not_example(cfg.token, f"{path}: token")
    if len(cfg.token) < MIN_SECRET_LENGTH:
        raise ConfigError(f"{path}: token must have at least {MIN_SECRET_LENGTH} characters")
    if not cfg.sre_exe:
        cfg.sre_exe = sre_exe
    if not cfg.state_dir:
        cfg.state_dir = state_dir
    for name in ('terminals_per_project', 'terminals_per_device', 'max_concurrent_starts', 'max_concurrent_evals'):
        if getattr(cfg, name) < 1:
            raise ConfigError(f"{path}: {name} must be positive")
    if cfg.poll_interval <= 0:
        raise ConfigError(f"{path}: poll_interval must be positive")
    if bool(cfg.tls_cert) != bool(cfg.tls_key):
        raise ConfigError(f"{path}: tls_cert and tls_key go together")
    if cfg.tls_ca and not cfg.tls_cert:
        raise ConfigError(f"{path}: tls_ca needs tls_cert and tls_key")
    if not isinstance(cfg.allow_local_drain, bool):
        raise ConfigError(f"{path}: allow_local_drain must be true or false")
    if not isinstance(cfg.allow_power_off_when_disabled, bool):
        raise ConfigError(f"{path}: allow_power_off_when_disabled must be true or false")
    if cfg.occupied_check not in ('sessions', 'projects', 'both', 'never'):
        raise ConfigError(f"{path}: occupied_check must be sessions, projects, both or never")
    if cfg.close_projects_on_stop not in ('shutdown', 'always', 'never'):
        raise ConfigError(f"{path}: close_projects_on_stop must be shutdown, always or never")
    if not isinstance(cfg.close_local_projects_on_logout, bool):
        raise ConfigError(f"{path}: close_local_projects_on_logout must be true or false")
    # checked whether the option is on or not: the value is there for the day it is turned on
    if cfg.local_logout_delay < LOCAL_LOGOUT_MIN_DELAY:
        raise ConfigError(f"{path}: local_logout_delay must be at least {LOCAL_LOGOUT_MIN_DELAY:.0f} seconds")
    _check_display(cfg.display, path)
    _check_preload(cfg.preload, path)
    _check_usage(cfg.usage, path)
    _check_saves(cfg.saves, path)
    return cfg


def load_agent_config(path, *, sre_exe: str = '', state_dir: str = '', closed_token: bool = False) -> AgentConfig:
    """The configuration of an agent from the file *path* and those it imports.  With
    *closed_token* (the agent of a host asks for it at its start) the file that gives ``token``
    must be one the other users of the host can neither read nor write (``open_to_others``):
    whoever reads the token speaks to the agent, a root process, as the portal does.  Only that
    file is looked at: a file shared by a whole room, which holds no token, may be read by
    everybody.  The check comes after those of the content: a file that is wrong is told first."""
    origins = {}
    cfg = agent_config_from_dict(read_config(path, origins), str(path), sre_exe=sre_exe, state_dir=state_dir)
    if closed_token:
        file = origins.get('token', str(path))
        mode = open_to_others(file)
        if mode is not None:
            can = 'read' if mode & stat.S_IROTH else 'change'
            raise ConfigError(f"{file}: the token is in a file that other users of this host can {can} "
                              f"(mode {mode:03o}): chmod 600 {file}, and put a new token if somebody may have "
                              f"read it")
    return cfg


def open_to_others(file) -> int | None:
    """The permission bits of *file* when the other users of the host (neither its owner nor its
    group) can read or write it, else ``None``; a link is followed: the file that is read is the
    one that counts.  ``ConfigError`` when it cannot be looked at."""
    try:
        mode = stat.S_IMODE(os.stat(file).st_mode)
    except OSError as e:
        raise ConfigError(f"{file}: {e.strerror or e}") from None
    return mode if mode & (stat.S_IROTH | stat.S_IWOTH) else None


# ---------------------------------------------------------------------------------------------
# The files: TOML, and the ``import`` key merging other files in
# ---------------------------------------------------------------------------------------------

def _is_array_of_tables(value) -> bool:
    """A ``[[hosts]]``-style value: a list whose elements are all tables (an empty list qualifies;
    ``tomllib`` gives a plain ``list`` for arrays and arrays of tables alike)."""
    return isinstance(value, list) and all(isinstance(v, dict) for v in value)


def merge_config(base: dict, extra: dict, origins: dict, extra_name: str, prefix: str = '') -> dict:
    """A new dict: *base* with the keys of *extra* (the content of the file *extra_name*) added.
    Tables merge recursively, two arrays of tables are concatenated (*base* first), and any other
    key present in both (a scalar, a plain array, a table against a non-table) is refused, naming
    both files: ``web.d/b.toml: secret is also given in web.toml``.  *origins* (dotted key → the
    file that first gave it) is filled in place; *prefix* is the dotted path of the table being
    merged (``"auth.ldap."``).  Neither dict argument is modified."""
    merged = dict(base)
    for key, value in extra.items():
        dotted = prefix + key
        origins.setdefault(dotted, extra_name)
        if key not in base:
            merged[key] = (merge_config({}, value, origins, extra_name, dotted + '.')
                           if isinstance(value, dict) else value)
        elif isinstance(base[key], dict) and isinstance(value, dict):
            merged[key] = merge_config(base[key], value, origins, extra_name, dotted + '.')
        elif _is_array_of_tables(base[key]) and _is_array_of_tables(value):
            merged[key] = base[key] + value
        else:
            raise ConfigError(f"{extra_name}: {dotted} is also given in {origins[dotted]}")
    return merged


def import_paths(entries: list, base_dir: str) -> list:
    """The files named by the ``import`` *entries*, each resolved against *base_dir* (an absolute
    entry stays as it is): a directory → its ``*.toml`` files, by name; a glob pattern (``*``,
    ``?``, ``[``) → the matching paths, by name, possibly none; anything else → that path, read
    later (``no such file`` when missing).  In the order of the entries, each path once."""
    paths, seen = [], set()
    for entry in entries:
        target = os.path.normpath(os.path.join(base_dir, entry))      # also drops a trailing '/'
        if os.path.isdir(target):
            found = sorted(glob.glob(os.path.join(target, '*.toml')))
        elif glob.has_magic(entry):
            found = sorted(glob.glob(target))
        else:
            found = [target]
        for p in found:
            if p not in seen:
                seen.add(p)
                paths.append(p)
    return paths


def read_config(path, origins: dict | None = None) -> dict:
    """The data of the TOML file *path* with the files its ``import`` key names merged in
    (``merge_config``) and the key removed: what ``web_config_from_dict`` /
    ``agent_config_from_dict`` validate.  ``import`` is a path or a list of paths relative to the
    directory of *path* (``import_paths``); an imported file cannot ``import``.  *origins*, a
    dict, is filled with the file each key comes from (dotted key → *path* as it was given, or
    the path of an imported file)."""
    main = _read_toml(path)
    entries = main.pop('import', [])
    if isinstance(entries, str):
        entries = [entries]
    if not isinstance(entries, list) or not all(isinstance(e, str) and e for e in entries):
        raise ConfigError(f"{path}: import must be a path or a list of paths")
    here = os.path.abspath(path)
    if origins is None:
        origins = {}
    data = merge_config({}, main, origins, str(path))
    for file in import_paths(entries, os.path.dirname(here)):
        if file == here:
            raise ConfigError(f"{path}: import names the file itself")
        extra = _read_toml(file)
        if 'import' in extra:
            raise ConfigError(f"{file}: import is not allowed in an imported file")
        data = merge_config(data, extra, origins, file)
    return data


def _read_toml(path) -> dict:
    try:
        with open(path, 'rb') as f:
            return tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"{path}: no such file") from None
    except IsADirectoryError:
        raise ConfigError(f"{path}: is a directory") from None
    except OSError as e:                                  # PermissionError, NotADirectoryError...
        raise ConfigError(f"{path}: {e.strerror or e}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"{path}: {e}") from None
