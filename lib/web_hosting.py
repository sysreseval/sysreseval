"""Web hosting helpers of the web hosting lab (``lab/sre/_DRAFT_misc/web-hosting.py``).

The servers run the image ``sysreseval/web13`` (init13 + PHP-FPM 8.4, MariaDB 11.8 and Debian's
WordPress 6.8; Apache 2.4 with mod_php and nginx.org's nginx come from base13) as privileged init
machines; the grader's hidden probe runs the same image without systemd (curl and the MariaDB client).
The HTTP requests themselves are built with ``lib/http_proxy.py`` (``request_cmd`` / ``parse_reply``);
this module holds what the lab needs beyond them:

- systemd units: :func:`units_cmd` / :func:`parse_units` (active and enabled in one command);
- Apache: :func:`parse_apache_vhosts` (``apache2ctl -S``), :func:`parse_enabled_sites` (the links of
  ``sites-enabled``), :func:`parse_apache_modules` (``apache2ctl -M``), the configuration test;
- MariaDB: :func:`sql_cmd` (one line, ``-N -B``), :func:`sections_sql` / :func:`parse_sections` (several
  queries in one command), :func:`privileges_sql` / :func:`parse_privileges` (the accounts of a user and
  their privileges, from ``information_schema``), :func:`sql_str`;
- PHP: :func:`php_probe_page` (a test page printing ``KEY=value`` lines: a hash only the PHP engine can
  compute, the SAPI, the user of the process, the ini values...), :func:`ini_bytes`, :func:`path_set`;
- WordPress: :func:`wp_login_cmd` / :func:`parse_wp_login` (the login form with a cookie jar, then an
  admin page);
- logs: :func:`nonce_request_cmd` (a request carrying a nonce drawn by the shell at each run, so the
  command keeps its text across the passes of ``grade()``) and :func:`log_tail_cmd`;
- files: :func:`file_mode_cmd` / :func:`parse_file_mode`, :func:`upload_probe_cmd` (a PHP file the
  grader drops in an upload directory, then removes).

Every command is one line (``exetests.py`` prints the command line before its output).
"""
import hashlib
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

RC_SUFFIX = '; rc=$?; echo; echo "===RC $rc"'
_RC_RE = re.compile(r'===RC (-?\d+)')


def split_rc(output: Optional[str]) -> Tuple[str, Optional[int]]:
    """(the text before the last ``===RC n`` line, n); ``(output, None)`` without the marker (the
    placeholder of a registration pass)."""
    lines = (output or '').splitlines()
    for i in range(len(lines) - 1, -1, -1):
        m = _RC_RE.fullmatch(lines[i].strip())
        if m:
            text = '\n'.join(lines[:i])
            return (text[:-1] if text.endswith('\n') else text), int(m.group(1))
    return output or '', None


# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------


@dataclass
class UnitState:
    active: bool = False
    enabled: bool = False


def units_cmd(units: Sequence[str]) -> str:
    """``UNIT <name> <is-active> <is-enabled>`` for each unit (``unknown`` when systemctl prints nothing)."""
    names = ' '.join(shlex.quote(u) for u in units)
    return (f'for u in {names}; do a=$(systemctl is-active "$u" 2>/dev/null); '
            f'e=$(systemctl is-enabled "$u" 2>/dev/null); echo "UNIT $u ${{a:-unknown}} ${{e:-unknown}}"; done')


def parse_units(out: Optional[str]) -> Dict[str, UnitState]:
    """``{unit: UnitState}`` of a :func:`units_cmd` output (an absent unit: not in the dict)."""
    states = {}
    for line in (out or '').splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == 'UNIT':
            states[parts[1]] = UnitState(active=parts[2] == 'active', enabled=parts[3] == 'enabled')
    return states


def unit_state(out: Optional[str], unit: str) -> UnitState:
    return parse_units(out).get(unit, UnitState())


# ---------------------------------------------------------------------------
# Apache
# ---------------------------------------------------------------------------

APACHE_CONFIGTEST_CMD = 'apache2ctl configtest 2>&1'
APACHE_MODULES_CMD = 'apache2ctl -M 2>&1'
APACHE_SITES_CMD = ('apache2ctl -S 2>&1; for f in /etc/apache2/sites-enabled/*; do '
                    'echo "SITE $f $(readlink -f "$f")"; done')


def configtest_ok(out: Optional[str]) -> bool:
    return 'Syntax OK' in (out or '')


def servername_warning(out: Optional[str]) -> bool:
    """Whether Apache complained that no global ``ServerName`` is set (AH00558)."""
    return 'AH00558' in (out or '')


@dataclass
class ApacheVhost:
    """One virtual host of ``apache2ctl -S``: *address* (``*:80``), *port*, ServerName, aliases,
    the file and line of its ``<VirtualHost>``, *default*: the default server of its address."""
    address: str
    port: str
    name: str
    file: str
    line: int
    aliases: List[str] = field(default_factory=list)
    default: bool = False

    def answers(self, host: str) -> bool:
        return host == self.name or host in self.aliases


_S_ADDRESS = re.compile(r'^(\S+:(\d+))\s+is a NameVirtualHost$')
_S_SINGLE = re.compile(r'^(\S+:(\d+))\s+(\S+) \((.+):(\d+)\)$')
_S_NAMEVHOST = re.compile(r'^port (\d+) namevhost (\S+) \((.+):(\d+)\)$')
_S_DEFAULT = re.compile(r'^default server (\S+) \((.+):(\d+)\)$')
_S_ALIAS = re.compile(r'^(?:wild )?alias (\S+)$')


def parse_apache_vhosts(out: Optional[str]) -> List[ApacheVhost]:
    """The virtual hosts of an ``apache2ctl -S`` output (the default server of an address is the
    first of its list, marked *default*; an address with one virtual host has a one-line form)."""
    vhosts: List[ApacheVhost] = []
    address, port, default_at = '', '', None
    for raw in (out or '').splitlines():
        line = raw.strip()
        if m := _S_ADDRESS.match(line):
            address, port, default_at = m.group(1), m.group(2), None
        elif m := _S_SINGLE.match(line):
            address, port, default_at = m.group(1), m.group(2), None
            vhosts.append(ApacheVhost(address, port, m.group(3), m.group(4), int(m.group(5)), default=True))
        elif m := _S_DEFAULT.match(line):
            default_at = (m.group(1), m.group(2), int(m.group(3)))
        elif m := _S_NAMEVHOST.match(line):
            vhost = ApacheVhost(address, m.group(1), m.group(2), m.group(3), int(m.group(4)))
            if default_at == (vhost.name, vhost.file, vhost.line) and not any(
                    v.default and v.address == address for v in vhosts):
                vhost.default = True
            vhosts.append(vhost)
        elif (m := _S_ALIAS.match(line)) and vhosts:
            vhosts[-1].aliases.append(m.group(1))
    return vhosts


def find_vhost(vhosts: Sequence[ApacheVhost], host: str, port: str = '80') -> Optional[ApacheVhost]:
    """The first virtual host of *port* whose ServerName or alias is *host*."""
    for vhost in vhosts:
        if vhost.port == str(port) and vhost.answers(host):
            return vhost
    return None


def parse_enabled_sites(out: Optional[str]) -> Dict[str, str]:
    """``{path in sites-enabled: resolved target}`` of the ``SITE`` lines of :data:`APACHE_SITES_CMD`."""
    sites = {}
    for line in (out or '').splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == 'SITE':
            sites[parts[1]] = parts[2]
    return sites


def parse_apache_modules(out: Optional[str]) -> Set[str]:
    """The names of the loaded modules of an ``apache2ctl -M`` output (``mpm_event_module``...)."""
    return set(re.findall(r'^\s*(\w+_module) \((?:static|shared)\)\s*$', out or '', flags=re.M))


def directive_paths_cmd(directive: str, *places: str) -> str:
    """The first argument of every *directive* line (comments left out) under *places*."""
    where = ' '.join(shlex.quote(p) for p in places)
    return (f"grep -rhiE '^[[:space:]]*{directive}[[:space:]]+' {where} 2>/dev/null "
            f"| awk '{{print \"PATH \" $2}}'")


def parse_directive_paths(out: Optional[str]) -> List[str]:
    return [line.split(None, 1)[1].strip('"\'') for line in (out or '').splitlines()
            if line.startswith('PATH ') and len(line.split(None, 1)) == 2]


# ---------------------------------------------------------------------------
# MariaDB
# ---------------------------------------------------------------------------


def sql_str(value: str) -> str:
    """A SQL string literal."""
    return "'" + str(value).replace('\\', '\\\\').replace("'", "''") + "'"


def sql_cmd(sql, user: Optional[str] = None, password: Optional[str] = None, host: Optional[str] = None,
            database: Optional[str] = None, force: bool = False, timeout: int = 5) -> str:
    """One ``mariadb -N -B`` command (tab-separated rows without header), its exit code after
    ``===RC`` (:func:`parse_sql`).  *sql*: one statement, or a list of statements sent one per line on
    the standard input (with ``-e`` the client stops at the first error even with ``--force``).
    Without *user*: root through the unix socket (the grader on the server itself).  *force*: go on
    after an error."""
    statements = [sql] if isinstance(sql, str) else list(sql)
    parts = ['mariadb', '-N', '-B', f'--connect-timeout={int(timeout)}']
    if force:
        parts.append('--force')
    if host:
        parts += ['-h', str(host)]
    if user:
        parts += ['-u', user]
    if password is not None:
        parts.append(f'-p{password}')
    if database:
        parts.append(database)
    lines = ' '.join(shlex.quote(st.rstrip().rstrip(';') + ';') for st in statements)
    return f"printf '%s\\n' {lines} | " + ' '.join(shlex.quote(p) for p in parts) + ' 2>&1' + RC_SUFFIX


_ERROR_RE = re.compile(r'^ERROR (\d+)(?: \([0-9A-Z]+\))?(?: at line \d+)?: ')
# The 11.x client asks for TLS first: a server refusing the connection answers before the handshake
# ends, and the client prints "ERROR 2002 (HY000): Received error packet before completion of TLS
# handshake. The authenticity of the following error cannot be verified: 1130 - Host ... is not allowed"
_WRAPPED_RE = re.compile(r'cannot be verified: (\d+) - ')


# How a server refuses an account on a machine it was not created for: 1130 when no account has the host of
# the client; otherwise ('root'@'%' is there, or was dropped since the last restart or FLUSH PRIVILEGES) an
# unknown account is refused as if it were another account of the server, picked from its name: 1045, or 1698
# when that one has no password to check (unix_socket).
REFUSED_ERRORS = (1045, 1130, 1698)


@dataclass
class SqlResult:
    """Rows of a query (lists of columns), the ``ERROR`` codes printed (a server error the client
    reports inside its TLS error 2002 is counted too, after the 2002), the exit code (``None`` before
    the tests have run)."""
    rows: List[List[str]] = field(default_factory=list)
    errors: List[int] = field(default_factory=list)
    rc: Optional[int] = None

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.errors

    @property
    def refused(self) -> bool:
        """Whether the server refused the account (:data:`REFUSED_ERRORS`)."""
        return any(code in REFUSED_ERRORS for code in self.errors)

    def column(self, index: int = 0) -> List[str]:
        return [row[index] for row in self.rows if len(row) > index]

    def first(self) -> str:
        return self.rows[0][0] if self.rows and self.rows[0] else ''


def _is_noise(line: str) -> bool:
    return line.startswith('mariadb: ') or line.startswith('Warning') or '[Warning]' in line


def _parse_lines(lines: Sequence[str], result: SqlResult) -> None:
    echo = False
    for line in lines:
        if line.strip() == '--------------':        # the client echoes a failed statement between two of these
            echo = not echo
        elif echo:
            continue
        elif m := _ERROR_RE.match(line):
            result.errors.append(int(m.group(1)))
            if wrapped := _WRAPPED_RE.search(line):
                result.errors.append(int(wrapped.group(1)))
        elif line and not _is_noise(line):
            result.rows.append(line.split('\t'))


def parse_sql(out: Optional[str]) -> SqlResult:
    text, rc = split_rc(out)
    result = SqlResult(rc=rc)
    if rc is not None:
        _parse_lines(text.splitlines(), result)
    return result


_SECTION = '==S '


def sections_sql(sections: Dict[str, str]) -> List[str]:
    """The statements of *sections* one after the other, each announced by a ``==S <name>`` row, for
    :func:`sql_cmd` with ``force=True`` (an error in one section leaves the others)."""
    statements = []
    for name, query in sections.items():
        statements += [f"SELECT {sql_str(_SECTION + name)}", query]
    return statements


def parse_sections(out: Optional[str]) -> Dict[str, SqlResult]:
    """``{name: SqlResult}`` of a :func:`sections_sql` run (every section gets the exit code of the
    command; a section absent from the output is absent from the dict)."""
    text, rc = split_rc(out)
    results: Dict[str, SqlResult] = {}
    if rc is None:
        return results
    current, lines = None, []
    for line in text.splitlines() + [_SECTION]:
        if line.startswith(_SECTION):
            if current is not None:
                result = SqlResult(rc=rc)
                _parse_lines(lines, result)
                results[current] = result
            current, lines = line[len(_SECTION):].strip(), []
        elif current is not None:
            lines.append(line)
    return results


def privileges_sql(user: str) -> Dict[str, str]:
    """The sections giving the accounts of *user* (every host) and their global and database
    privileges (:func:`parse_privileges`)."""
    grantee = sql_str(f"'{user}'@%")
    return {
        f'{user}:accounts': f"SELECT host FROM mysql.user WHERE user = {sql_str(user)}",
        f'{user}:global': ("SELECT GRANTEE, PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.USER_PRIVILEGES "
                           f"WHERE GRANTEE LIKE {grantee}"),
        f'{user}:schema': ("SELECT GRANTEE, TABLE_SCHEMA, PRIVILEGE_TYPE, IS_GRANTABLE FROM "
                           f"information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE LIKE {grantee}"),
    }


@dataclass
class AccountPrivileges:
    """The accounts of one user: *hosts*; per host, the global privileges (``USAGE`` alone: none) and
    the privileges per database; *grantable*: one of them carries ``WITH GRANT OPTION``."""
    hosts: List[str] = field(default_factory=list)
    global_privileges: Dict[str, Set[str]] = field(default_factory=dict)
    schema_privileges: Dict[str, Dict[str, Set[str]]] = field(default_factory=dict)
    grantable: bool = False

    def only_on(self, schema: str, privileges: Set[str]) -> bool:
        """Every account has no global privilege and exactly *privileges* on *schema*, nothing else."""
        if not self.hosts or self.grantable:
            return False
        for host in self.hosts:
            if self.global_privileges.get(host, set()) - {'USAGE'}:
                return False
            if self.schema_privileges.get(host, {}) != {schema: set(privileges)}:
                return False
        return True

    def no_global(self) -> bool:
        return bool(self.hosts) and all(not (self.global_privileges.get(h, set()) - {'USAGE'}) for h in self.hosts)


_GRANTEE_RE = re.compile(r"^'(.*)'@'(.*)'$")


def _grantee_host(grantee: str) -> Optional[str]:
    m = _GRANTEE_RE.match(grantee.strip())
    return m.group(2) if m else None


def parse_privileges(sections: Dict[str, SqlResult], user: str) -> AccountPrivileges:
    result = AccountPrivileges()
    accounts = sections.get(f'{user}:accounts')
    if accounts is None or accounts.errors:
        return result
    result.hosts = accounts.column(0)
    for row in getattr(sections.get(f'{user}:global'), 'rows', []):
        if len(row) >= 3 and (host := _grantee_host(row[0])) is not None:
            result.global_privileges.setdefault(host, set()).add(row[1].upper())
            result.grantable |= row[2].upper() == 'YES'
    for row in getattr(sections.get(f'{user}:schema'), 'rows', []):
        if len(row) >= 4 and (host := _grantee_host(row[0])) is not None:
            schema = row[1].replace('\\_', '_').replace('\\%', '%')
            result.schema_privileges.setdefault(host, {}).setdefault(schema, set()).add(row[2].upper())
            result.grantable |= row[3].upper() == 'YES'
    return result


# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------

PHP_PROBE_TEMPLATE = """<?php
// WebNest: test page of {site} (do not edit: the support team reads it)
header('Content-Type: text/plain; charset=utf-8');
$user = function_exists('posix_getpwuid') ? posix_getpwuid(posix_geteuid())['name'] : get_current_user();
echo "SITE={site}\\n";
echo "HASH=" . hash('sha256', '{salt}') . "\\n";
echo "SAPI=" . php_sapi_name() . "\\n";
echo "USER=" . $user . "\\n";
echo "PHP=" . PHP_VERSION . "\\n";
echo "MEMORY_LIMIT=" . ini_get('memory_limit') . "\\n";
echo "UPLOAD_MAX=" . ini_get('upload_max_filesize') . "\\n";
echo "POST_MAX=" . ini_get('post_max_size') . "\\n";
echo "TZ=" . ini_get('date.timezone') . "\\n";
echo "OPEN_BASEDIR=" . ini_get('open_basedir') . "\\n";
echo "ROUTE=" . parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) . "\\n";
"""


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def php_probe_page(site: str, salt: str) -> str:
    """The test page of a site: its ``HASH=`` line is :func:`sha256_hex` of *salt*, a value only the
    PHP engine prints (the source served as a file shows the salt, not the hash)."""
    if any(c in salt + site for c in "'\\\"$"):
        raise ValueError("unsupported character in a site name or salt")
    return PHP_PROBE_TEMPLATE.format(site=site, salt=salt)


def ini_bytes(value: Optional[str]) -> Optional[int]:
    """The size of a php.ini value (``32M`` → 33554432, ``1G``, ``512K``, ``-1``); ``None`` if unreadable."""
    m = re.fullmatch(r'\s*(-?\d+)\s*([KkMmGg]?)\s*', value or '')
    if not m:
        return None
    return int(m.group(1)) * {'': 1, 'k': 1024, 'm': 1024 ** 2, 'g': 1024 ** 3}[m.group(2).lower()]


def path_set(value: Optional[str]) -> Set[str]:
    """The directories of a path list (``open_basedir``), without their trailing ``/``."""
    return {p.strip().rstrip('/') or '/' for p in (value or '').split(':') if p.strip()}


# ---------------------------------------------------------------------------
# WordPress
# ---------------------------------------------------------------------------


def wp_login_cmd(base_url: str, connect_ip, login: str, password: str,
                 admin_page: str = '/wp-admin/plugin-editor.php', max_time: int = 10) -> str:
    """Log in through ``wp-login.php`` with a cookie jar (the GET sets WordPress's test cookie), print
    the status line, the ``Location`` and the name of a ``wordpress_logged_in_*`` cookie of the
    answer to the POST, then ``ADMIN <status>`` of *admin_page* asked with that jar
    (:func:`parse_wp_login`)."""
    base = base_url.rstrip('/')
    ip = str(connect_ip).split('/')[0]
    opts = f'--connect-to ::{ip}:80 --max-time {int(max_time)}'
    login_url = shlex.quote(f'{base}/wp-login.php')
    admin_url = shlex.quote(f'{base}{admin_page}')
    return (f'j=$(mktemp); curl -s -o /dev/null -c "$j" {opts} {login_url}; '
            f'curl -s -S -o /dev/null -D - -b "$j" -c "$j" {opts} '
            f'--data-urlencode {shlex.quote("log=" + login)} --data-urlencode {shlex.quote("pwd=" + password)} '
            f"--data-urlencode 'wp-submit=Log In' --data-urlencode testcookie=1 {login_url} 2>&1 "
            f"| grep -i -E '^(HTTP/|location:|set-cookie: wordpress_logged_in)' "
            f"| sed -E 's/^(set-cookie: [^=]*)=.*/\\1/I'; "
            f"echo \"ADMIN $(curl -s -o /dev/null -w '%{{http_code}}' -b \"$j\" {opts} {admin_url})\"; "
            f'rm -f "$j"')


@dataclass
class WpLogin:
    """The answer to the login POST (*code*, *location*, *logged_in*: a ``wordpress_logged_in_*``
    cookie was set) and the status of the admin page asked afterwards (*admin_code*)."""
    code: Optional[int] = None
    location: str = ''
    logged_in: bool = False
    admin_code: Optional[int] = None

    @property
    def ok(self) -> bool:
        return self.code == 302 and self.logged_in


def parse_wp_login(out: Optional[str]) -> WpLogin:
    result = WpLogin()
    for line in (out or '').splitlines():
        low = line.strip().lower()
        if low.startswith('http/') and result.code is None:
            parts = line.split()
            result.code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        elif low.startswith('location:'):
            result.location = line.split(':', 1)[1].strip()
        elif low.startswith('set-cookie: wordpress_logged_in'):
            result.logged_in = True
        elif line.startswith('ADMIN '):
            value = line.split()[1] if len(line.split()) > 1 else ''
            result.admin_code = int(value) if value.isdigit() and int(value) else None
    return result


# ---------------------------------------------------------------------------
# logs, files
# ---------------------------------------------------------------------------


def nonce_request_cmd(url: str, connect_ip, connect_port: int = 80, param: str = 'probe') -> str:
    """A GET of *url* with ``?<param>=<nonce>``, the nonce drawn by the shell (``sre<ns since
    1970>``), printed ``NONCE <nonce>`` (:func:`parse_nonce`); the command keeps its text across runs."""
    if any(c in url for c in '"`\\$?'):
        raise ValueError(f"unsupported character in a nonce URL: {url!r}")
    ip = str(connect_ip).split('/')[0]
    return (f'n=sre$(date +%s%N); curl -s -o /dev/null --max-time 5 --connect-to ::{ip}:{int(connect_port)} '
            f'"{url}?{param}=$n"; echo "NONCE $n"')


def parse_nonce(out: Optional[str]) -> str:
    m = re.search(r'^NONCE (sre\d+)\s*$', out or '', flags=re.M)
    return m.group(1) if m else ''


def log_tail_cmd(path: str, lines: int = 400) -> str:
    return f'tail -n {int(lines)} {shlex.quote(path)} 2>&1'


def nonce_logged(log_text: Optional[str], nonce: str) -> bool:
    return bool(nonce) and any(nonce in line for line in (log_text or '').splitlines()
                               if not line.startswith('tail: '))


def file_mode_cmd(path: str) -> str:
    return f"stat -c 'MODE %a %U %G' {shlex.quote(path)} 2>&1"


def parse_file_mode(out: Optional[str]) -> Optional[Tuple[int, str, str]]:
    """(mode, owner, group) of a :func:`file_mode_cmd` output, ``None`` when the file is missing."""
    m = re.search(r'^MODE ([0-7]{3,4}) (\S+) (\S+)\s*$', out or '', flags=re.M)
    return (int(m.group(1), 8), m.group(2), m.group(3)) if m else None


def upload_probe_value(salt: str) -> str:
    """What the PHP file of :func:`upload_probe_cmd` prints when it is executed."""
    return 'EXEC-' + hashlib.md5(salt.encode()).hexdigest()


def upload_probe_cmd(directory: str, name: str, salt: str) -> str:
    """Drop a small PHP file in *directory* when it exists (``CREATED``): requested afterwards, it
    must not be executed (:func:`upload_probe_value`)."""
    if any(c in salt for c in '\'"\\$'):
        raise ValueError("unsupported character in the salt")
    path = shlex.quote(f"{directory.rstrip('/')}/{name}")
    php = shlex.quote(f'<?php echo "EXEC-" . md5("{salt}");')
    return (f"test -d {shlex.quote(directory)} && printf '%s\\n' {php} > {path} && chmod 644 {path} "
            f"&& echo CREATED || echo ABSENT")


def upload_probe_remove_cmd(directory: str, name: str) -> str:
    return f"rm -f {shlex.quote(directory.rstrip('/') + '/' + name)}; echo REMOVED"
