"""Samba (SMB / CIFS) for the file services lab: what a client sees, what a server holds.

The grading of a file server is behavioural: a hidden machine plays the clients.

- **Sessions** (``smbclient``): :func:`smb_session_cmd` builds one command (an optional file made
  first, the smbclient commands, an optional downloaded file printed after a mark),
  :func:`parse_smb_session` reads it into a :class:`SmbSession` (who was refused and where, what
  was written, what was read back); :func:`smb_list_cmd` / :func:`parse_share_list` for the list
  of the shares.
- **Negotiation and encryption** (``lib/smb_probe.py``, stdlib only, copied by
  :func:`install_smb_probe`): :func:`smb_negotiate` tells the dialect a server accepts and
  whether it requires signing; :func:`smb_capture` writes a file while reading the wire and
  tells whether the session travelled encrypted.
- **The server side**: :func:`parse_smb_conf` (``smb.conf`` or the output of ``testparm -s``),
  :func:`share_file_stat_cmd` / :func:`parse_stat` (owner, group and mode of a file of a share,
  wherever its directory is), :func:`render_smb_conf` / :func:`render_share`,
  :func:`samba_password_cmd`.
- **A CIFS mount on a Linux client**: :func:`findmnt_cmd` / :func:`parse_findmnt`,
  :func:`parse_fstab`, :func:`parse_mount_options`, :func:`unc_parts`,
  :func:`render_cifs_fstab_line`, :func:`render_credentials` / :func:`parse_credentials`.
"""
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0

SMB_PROBE_PATH = '/usr/local/sbin/smb_probe.py'
SMB_CONF = '/etc/samba/smb.conf'
SMBD_UNIT = 'smbd'
FILE_MARK = '@@SRE-SMB-FILE@@'
EXIT_MARK = '@@SRE-SMB-EXIT@@'
SMB2_DIALECTS = ('0202', '0210')
SMB3_DIALECTS = ('0300', '0302', '0311')
DEFAULT_TIMEOUT = 10


# ---------------------------------------------------------------------------
# sessions with smbclient
# ---------------------------------------------------------------------------

@dataclass
class SmbSession:
    """What one ``smbclient`` run printed (see :func:`smb_session_cmd`)."""
    output: str = ''
    exit_code: Optional[int] = None
    content: Optional[str] = None       # the file downloaded, when one was asked and came
    statuses: List[str] = field(default_factory=list)     # every NT_STATUS_… printed

    @property
    def answered(self) -> bool:
        """The server answered on its SMB port (whatever it said afterwards)."""
        return bool(self.output.strip()) and self.exit_code != 124 and not re.search(
            r'Connection to \S+ failed|NT_STATUS_(CONNECTION_REFUSED|HOST_UNREACHABLE|IO_TIMEOUT|NETWORK_UNREACHABLE)',
            self.output)

    @property
    def negotiated(self) -> bool:
        return self.answered and 'Protocol negotiation' not in self.output

    @property
    def session_refused(self) -> bool:
        """The account or its password was refused (before any share)."""
        return self.answered and 'session setup failed' in self.output

    @property
    def tree_refused(self) -> bool:
        """The account opened a session but the share refused it."""
        return self.answered and 'tree connect failed' in self.output

    @property
    def connected(self) -> bool:
        """The session reached the share: the commands ran (each may still have failed)."""
        return (self.negotiated and not self.session_refused and not self.tree_refused
                and self.exit_code is not None)

    def wrote(self, name: str) -> bool:
        """``put … <name>`` succeeded."""
        return self.connected and re.search(
            r'^putting file \S+ as \\?' + re.escape(name) + r'\s', self.output, re.M) is not None

    def fetched(self, name: str) -> bool:
        """``get <name> …`` succeeded."""
        return self.connected and re.search(
            r'^getting file \\?' + re.escape(name) + r' of size', self.output, re.M) is not None

    def denied(self, name: str) -> bool:
        """An operation on *name* was refused by the server (access, not a missing file)."""
        return self.connected and re.search(
            r'NT_STATUS_(ACCESS_DENIED|MEDIA_WRITE_PROTECTED|NETWORK_ACCESS_DENIED)[^\n]*' + re.escape(name),
            self.output) is not None


def _auth(user: Optional[str], password: Optional[str]) -> str:
    if user is None:
        return '-N'
    return '-U ' + shlex.quote(f'{user}%{password or ""}')


def smb_session_cmd(host, share: str, user: Optional[str] = None, password: Optional[str] = None,
                    commands: Sequence[str] = ('ls',), upload: Optional[Tuple[str, str]] = None,
                    download: Optional[str] = None, timeout: int = DEFAULT_TIMEOUT,
                    max_protocol: Optional[str] = None, ccache: Optional[str] = None) -> str:
    """One shell command running ``smbclient //host/share`` with *commands* (``user=None``: a
    guest, ``-N``).  *upload* = ``(local path, one line of text)``: the file is made first;
    *download* = a local path removed first and printed after :data:`FILE_MARK` (what a ``get``
    of *commands* wrote).  *ccache* = a Kerberos ticket cache: the session is opened with that
    ticket and with nothing else (*user* and *password* are ignored).  The exit status of
    smbclient follows :data:`EXIT_MARK`."""
    before = []
    if upload:
        before.append(f'printf "%s\\n" {shlex.quote(upload[1])} > {shlex.quote(upload[0])}')
    if download:
        before.append(f'rm -f {shlex.quote(download)}')
    options = f' -m {shlex.quote(max_protocol)}' if max_protocol else ''
    auth, env = _auth(user, password), ''
    if ccache:
        auth, env = '--use-kerberos=required', f'KRB5CCNAME={shlex.quote(f"FILE:{ccache}")} '
    run = (f'{env}timeout {int(timeout)} smbclient {shlex.quote(f"//{host}/{share}")} {auth}{options} '
           f'-c {shlex.quote("; ".join(commands))} 2>&1; echo "{EXIT_MARK} $?"')
    after = f'; echo "{FILE_MARK}"; cat {shlex.quote(download)} 2>/dev/null' if download else ''
    return '; '.join(before + [run]) + after


def parse_smb_session(output: Optional[str]) -> SmbSession:
    text = output or ''
    content = None
    if FILE_MARK in text:
        text, _, tail = text.partition(FILE_MARK)
        content = tail.strip('\n')
    exit_code = None
    m = re.search(re.escape(EXIT_MARK) + r' (-?\d+)', text)
    if m:
        exit_code = int(m.group(1))
        text = text[:m.start()]
    return SmbSession(output=text, exit_code=exit_code, content=content or None,
                      statuses=re.findall(r'NT_STATUS_[A-Z0-9_]+', text))


def smb_session(grade: Grade0, machine: str, host, share: str, user: Optional[str] = None,
                password: Optional[str] = None, commands: Sequence[str] = ('ls',), step: int = 1,
                **kwargs) -> SmbSession:
    """Run :func:`smb_session_cmd` on *machine* and parse it."""
    timeout = int(kwargs.get('timeout', DEFAULT_TIMEOUT))
    output, _ = grade.test(machine, smb_session_cmd(host, share, user, password, commands, **kwargs), step=step,
                           timeout=timeout + 10, allow_error=True)
    return parse_smb_session(output)


@dataclass(frozen=True)
class SmbShare:
    name: str
    kind: str           # 'Disk', 'IPC', 'Printer'
    comment: str = ''


def smb_list_cmd(host, user: Optional[str] = None, password: Optional[str] = None,
                 timeout: int = DEFAULT_TIMEOUT) -> str:
    """``smbclient -g -L``: one ``Kind|name|comment`` line per share."""
    return (f'timeout {int(timeout)} smbclient -g -L {shlex.quote(f"//{host}")} {_auth(user, password)} 2>&1; '
            f'echo "{EXIT_MARK} $?"')


def parse_share_list(output: Optional[str]) -> Dict[str, SmbShare]:
    """``{name: SmbShare}`` of a :func:`smb_list_cmd` output (``{}`` when the list was refused)."""
    shares = {}
    for line in (output or '').splitlines():
        parts = line.split('|')
        if len(parts) >= 2 and parts[0] in ('Disk', 'IPC', 'Printer') and parts[1]:
            shares[parts[1]] = SmbShare(parts[1], parts[0], '|'.join(parts[2:]).strip())
    return shares


# ---------------------------------------------------------------------------
# negotiation and encryption (lib/smb_probe.py)
# ---------------------------------------------------------------------------

@dataclass
class SmbNegotiation:
    """The answer of a server to one SMB2 NEGOTIATE."""
    connected: bool = False
    ok: bool = False                    # a dialect was chosen
    dialect: Optional[str] = None       # '0311'
    signing_required: bool = False
    encryption_capable: bool = False
    status: Optional[str] = None
    error: Optional[str] = None

    @property
    def refused(self) -> bool:
        """The server answered that it speaks none of the dialects offered."""
        return self.connected and not self.ok and self.status == '0xc00000bb'


@dataclass
class SmbCapture:
    """What the wire showed while a file was written (``smb_probe.py --capture``)."""
    written: bool = False
    frames: int = 0
    transform: int = 0                  # SMB 3 encrypted messages
    plain: int = 0                      # messages in clear (the negotiation always is)
    text_seen: bool = False
    name_seen: bool = False
    error: Optional[str] = None

    @property
    def encrypted(self) -> bool:
        """The file was written and neither its name nor its content could be read."""
        return self.written and self.transform > 0 and not self.text_seen and not self.name_seen


def install_smb_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Copy ``lib/smb_probe.py`` to :data:`SMB_PROBE_PATH` on *machine*."""
    net_scheme.file(machine, SMB_PROBE_PATH, Path(__file__).with_name('smb_probe.py').read_text(),
                    permissions=0o755, step=step)


def smb_negotiate_cmd(host, dialects: Optional[Iterable[str]] = None, timeout: int = 4) -> str:
    wanted = f' --dialects {",".join(dialects)}' if dialects else ''
    return f'python3 {SMB_PROBE_PATH} {shlex.quote(str(host))}{wanted} --timeout {int(timeout)}'


def _json(output: Optional[str]) -> dict:
    try:
        document = json.loads(output or '')
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


def parse_smb_negotiate(output: Optional[str]) -> SmbNegotiation:
    d = _json(output)
    return SmbNegotiation(
        connected=d.get('connected') is True, ok=d.get('ok') is True,
        dialect=d.get('dialect') if isinstance(d.get('dialect'), str) else None,
        signing_required=d.get('signing_required') is True, encryption_capable=d.get('encryption_capable') is True,
        status=d.get('status') if isinstance(d.get('status'), str) else None,
        error=d.get('error') if isinstance(d.get('error'), str) else None)


def smb_negotiate(grade: Grade0, machine: str, host, dialects: Optional[Iterable[str]] = None,
                  step: int = 1) -> SmbNegotiation:
    output, _ = grade.test(machine, smb_negotiate_cmd(host, dialects), step=step, timeout=15, allow_error=True)
    return parse_smb_negotiate(output)


def smb_capture_cmd(host, share: str, user: str, password: str, name: str, text: str) -> str:
    words = ' '.join(shlex.quote(str(w)) for w in (host, share, user, password, name, text))
    return f'python3 {SMB_PROBE_PATH} --capture {words}'


def parse_smb_capture(output: Optional[str]) -> SmbCapture:
    d = _json(output)

    def count(key):
        return d[key] if isinstance(d.get(key), int) and not isinstance(d.get(key), bool) else 0

    return SmbCapture(written=d.get('written') is True, frames=count('frames'), transform=count('transform'),
                      plain=count('plain'), text_seen=d.get('text_seen') is True,
                      name_seen=d.get('name_seen') is True,
                      error=d.get('error') if isinstance(d.get('error'), str) else None)


def smb_capture(grade: Grade0, machine: str, host, share: str, user: str, password: str, name: str, text: str,
                step: int = 1) -> SmbCapture:
    output, _ = grade.test(machine, smb_capture_cmd(host, share, user, password, name, text), step=step,
                           timeout=30, allow_error=True)
    return parse_smb_capture(output)


# ---------------------------------------------------------------------------
# the server side
# ---------------------------------------------------------------------------

TESTPARM_CMD = 'testparm -s 2>/dev/null'


def parse_smb_conf(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    """``{section: {parameter: value}}`` of an ``smb.conf`` or of ``testparm -s``: section and
    parameter names in lower case with single spaces, the last value of a parameter wins."""
    sections: Dict[str, Dict[str, str]] = {}
    current = None
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line[0] in '#;':
            continue
        m = re.match(r'^\[(.+)\]$', line)
        if m:
            current = sections.setdefault(m.group(1).strip().lower(), {})
            continue
        if current is not None and '=' in line:
            key, _, value = line.partition('=')
            current[' '.join(key.lower().split())] = value.strip()
    return sections


def smb_bool(value: Optional[str], default: bool = False) -> bool:
    """A boolean of ``smb.conf`` (``yes`` / ``true`` / ``1`` / ``on``)."""
    if value is None:
        return default
    return value.strip().lower() in ('yes', 'true', '1', 'on')


def share_file_stat_cmd(share: str, name: str) -> str:
    """Owner, group and octal mode of the file *name* of *share*, read where ``testparm`` says the
    share is: ``STAT <user> <group> <mode>``, or ``STAT`` alone when the file is not there."""
    path = f'testparm -s --section-name={shlex.quote(share)} --parameter-name=path 2>/dev/null'
    return (f'd=$({path} | tail -n 1); '
            f'echo "STAT $(stat -c "%U %G %a" "$d"/{shlex.quote(name)} 2>/dev/null)"')


def _share_directory(share: str) -> str:
    """Shell: ``d`` = the directory of *share* as ``testparm`` reads it (empty: no such share)."""
    return f'd=$(testparm -s --section-name={shlex.quote(share)} --parameter-name=path 2>/dev/null | tail -n 1)'


def share_file_write_cmd(share: str, name: str, text: str, mode: str = '644') -> str:
    """As root on the server, write the file *name* (one line, *text*) in the directory of
    *share*; nothing is written when the share has no directory."""
    target = f'"$d"/{shlex.quote(name)}'
    return (f'{_share_directory(share)}; [ -n "$d" ] && [ -d "$d" ] && '
            f'printf "%s\\n" {shlex.quote(text)} > {target} && chmod {mode} {target}; true')


def share_file_remove_cmd(share: str, names: Iterable[str]) -> str:
    """As root on the server, remove the files or directories *names* of the directory of *share*."""
    targets = ' '.join(f'"$d"/{shlex.quote(name)}' for name in names)
    return f'{_share_directory(share)}; [ -n "$d" ] && rm -rf {targets}; true'


def parse_stat(output: Optional[str]) -> Optional[Tuple[str, str, str]]:
    """``(user, group, mode)`` of a :func:`share_file_stat_cmd` output, else ``None``."""
    for line in (output or '').splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == 'STAT':
            return parts[1], parts[2], parts[3]
    return None


def render_share(name: str, options: Dict[str, str]) -> str:
    """One share of ``smb.conf``."""
    return f'[{name}]\n' + ''.join(f'   {key} = {value}\n' for key, value in options.items())


#: a small [global] for a stand-alone file server (what Debian's default file sets, without the
#: printers and the home directories)
GLOBAL_OPTIONS = {
    'workgroup': 'WORKGROUP',
    'server role': 'standalone server',
    'map to guest': 'bad user',
    'log file': '/var/log/samba/log.%m',
    'max log size': '1000',
    'logging': 'file',
}


def render_smb_conf(shares: Dict[str, Dict[str, str]], global_options: Optional[Dict[str, str]] = None) -> str:
    """A whole ``smb.conf``: :data:`GLOBAL_OPTIONS` (plus *global_options*) and *shares*."""
    text = render_share('global', {**GLOBAL_OPTIONS, **(global_options or {})})
    for name, options in shares.items():
        text += '\n' + render_share(name, options)
    return text


def samba_password_cmd(user: str, password: str) -> str:
    """Give *user* (an existing Unix account) the Samba password *password*, enabled."""
    line = shlex.quote(password)
    return f'(echo {line}; echo {line}) | smbpasswd -s -a {shlex.quote(user)} >/dev/null'


# ---------------------------------------------------------------------------
# a CIFS mount on a Linux client
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Mount:
    source: str
    target: str
    fstype: str
    options: Dict[str, str]


def parse_mount_options(text: Optional[str]) -> Dict[str, str]:
    """``'rw,uid=1500,file_mode=0640'`` → ``{'rw': '', 'uid': '1500', 'file_mode': '0640'}``."""
    options = {}
    for item in (text or '').split(','):
        item = item.strip()
        if item:
            key, _, value = item.partition('=')
            options[key] = value
    return options


def _unescape(word: str) -> str:
    """``\\040`` (fstab) and ``\\x20`` (findmnt -r) are a space."""
    word = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), word)
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), word)


def findmnt_cmd(fstype: str = 'cifs') -> str:
    """The mounted file systems of *fstype*: ``source target fstype options`` per line."""
    return f'findmnt -rn -t {shlex.quote(fstype)} -o SOURCE,TARGET,FSTYPE,OPTIONS 2>/dev/null'


def parse_findmnt(output: Optional[str]) -> List[Mount]:
    mounts = []
    for line in (output or '').splitlines():
        parts = line.split()
        if len(parts) >= 3:
            mounts.append(Mount(_unescape(parts[0]), _unescape(parts[1]), parts[2],
                                parse_mount_options(parts[3] if len(parts) > 3 else '')))
    return mounts


def parse_fstab(text: Optional[str]) -> List[Mount]:
    """The entries of an ``/etc/fstab`` (comments and short lines left out)."""
    entries = []
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].split()
        if len(line) >= 3:
            entries.append(Mount(_unescape(line[0]), _unescape(line[1]), line[2],
                                 parse_mount_options(line[3] if len(line) > 3 else '')))
    return entries


def mount_at(mounts: Iterable[Mount], target: str) -> Optional[Mount]:
    """The last entry of *mounts* for the directory *target* (a trailing slash does not count)."""
    wanted = target.rstrip('/') or '/'
    found = None
    for mount in mounts:
        if (mount.target.rstrip('/') or '/') == wanted:
            found = mount
    return found


def unc_parts(source: Optional[str]) -> Optional[Tuple[str, str]]:
    """``//host/share[/dir]`` → ``(host, share)`` in lower case, else ``None``."""
    m = re.match(r'^[/\\]{2}([^/\\]+)[/\\]([^/\\]+)', source or '')
    return (m.group(1).lower(), m.group(2).lower()) if m else None


def mode_value(text: Optional[str]) -> Optional[int]:
    """The number of an octal mode written ``0640`` or ``640``, else ``None``."""
    try:
        return int(str(text), 8)
    except (TypeError, ValueError):
        return None


def render_credentials(user: str, password: str) -> str:
    """The credentials file of ``mount.cifs`` (option ``credentials=``)."""
    return f'username={user}\npassword={password}\n'


def parse_credentials(text: Optional[str]) -> Dict[str, str]:
    values = {}
    for line in (text or '').splitlines():
        key, sep, value = line.partition('=')
        if sep and key.strip():
            values[key.strip().lower()] = value.strip()
    return values


def render_cifs_fstab_line(host, share: str, target: str, credentials: str, uid: str, gid: str, file_mode: str,
                           dir_mode: str, extra: Sequence[str] = ('_netdev', 'nofail')) -> str:
    """The ``/etc/fstab`` line of a permanent CIFS mount whose password is in a credentials file."""
    options = [f'credentials={credentials}', f'uid={uid}', f'gid={gid}', f'file_mode={file_mode}',
               f'dir_mode={dir_mode}', *extra]
    return f'//{host}/{share} {target} cifs {",".join(options)} 0 0\n'


#: the options of mount.cifs that name a credentials file, and those that hold a password
CREDENTIALS_OPTIONS = ('credentials', 'cred')
PASSWORD_OPTIONS = ('password', 'pass', 'passwd', 'password2', 'pass2')


@dataclass(frozen=True)
class CredentialsFile:
    """The credentials file an ``/etc/fstab`` entry names (see :func:`cifs_credentials_cmd`)."""
    path: str = ''
    owner: Optional[str] = None
    group: Optional[str] = None
    mode: Optional[int] = None          # None: the file does not exist
    username: Optional[str] = None

    @property
    def private(self) -> bool:
        """The file exists, belongs to root and nobody else can read it."""
        return self.mode is not None and self.owner == 'root' and self.mode & 0o077 == 0


def cifs_credentials_cmd(target: str, fstab: str = '/etc/fstab') -> str:
    """What the credentials file of the cifs entry of *fstab* mounted on *target* is: ``CRED
    <path>``, then ``STAT <user> <group> <mode>`` and ``USERNAME <name>`` when the file exists.
    Its password is never printed."""
    program = '$1 !~ /^#/ && $2 == t && $3 == "cifs" { o = $4 } END { print o }'
    find = (f'awk -v t={shlex.quote(target.rstrip("/") or "/")} {shlex.quote(program)} {shlex.quote(fstab)} '
            f'2>/dev/null | tr "," "\\n" | sed -n -E "s/^cred(entials)?=//p" | tail -n 1')
    return (f'f=$({find}); echo "CRED $f"; '
            f'if [ -n "$f" ] && [ -f "$f" ]; then echo "STAT $(stat -c "%U %G %a" "$f")"; '
            f'echo "USERNAME $(sed -n -E "s/^[[:space:]]*user(name)?[[:space:]]*=[[:space:]]*//p" "$f" | tail -n 1)"; fi')


def parse_cifs_credentials(output: Optional[str]) -> CredentialsFile:
    path, owner, group, mode, username = '', None, None, None, None
    for line in (output or '').splitlines():
        key, _, rest = line.partition(' ')
        if key == 'CRED':
            path = rest.strip()
        elif key == 'STAT' and len(rest.split()) == 3:
            owner, group, mode = rest.split()[0], rest.split()[1], mode_value(rest.split()[2])
        elif key == 'USERNAME':
            username = rest.strip() or None
    return CredentialsFile(path=path, owner=owner, group=group, mode=mode, username=username)


def mount_credentials(mount: Optional[Mount]) -> Optional[str]:
    """The credentials file an fstab entry or a mount names, else ``None``."""
    for option in CREDENTIALS_OPTIONS:
        if mount is not None and mount.options.get(option):
            return mount.options[option]
    return None


def mount_has_password(mount: Optional[Mount]) -> bool:
    """The entry carries a password among its options."""
    return mount is not None and any(option in mount.options for option in PASSWORD_OPTIONS)
