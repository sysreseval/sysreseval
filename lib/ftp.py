"""FTP and FTPS (vsftpd) for the file services lab: transfers played by curl and read back.

The grading is behavioural: a hidden machine runs ``curl`` as the clients would and reads its
verbose log, which holds the whole dialogue of the control connection.

- :func:`ftp_curl_cmd` builds one command: a download, an upload (``upload=``), a listing, the
  size of a file without any data connection (``head=True``), raw commands (``quote=``), with
  or without TLS (explicit FTPS, the certificate checked against a CA and a server name), in
  passive or in active mode;
- :func:`parse_ftp_curl` reads it into an :class:`FtpTransfer`: the replies of the server, the
  commands sent, the ports the server announced for the data connections, whether TLS was
  negotiated and the certificate accepted, the file downloaded;
- :func:`parse_vsftpd_conf` / :func:`vsftpd_enabled` / :func:`render_vsftpd_conf` for
  ``/etc/vsftpd.conf``.

An FTP server answers each command with a three-digit code: ``230`` a login accepted, ``530`` a
login refused (or a command before a login), ``550`` a file operation refused, ``227`` / ``229``
the port of a passive data connection, ``234`` the start of TLS.
"""
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0

EXIT_MARK = '@@SRE-FTP-EXIT@@'
BODY_MARK = '@@SRE-FTP-BODY@@'
BODY_FILE = '/tmp/.sre-ftp-body'
VSFTPD_CONF = '/etc/vsftpd.conf'
VSFTPD_UNIT = 'vsftpd'
FTP_PORT = 21
#: curl exit statuses met here
CURL_OK = 0
CURL_QUOTE_ERROR = 21
CURL_TIMEOUT = 28
CURL_TLS_REQUIRED_FAILED = 64
CURL_CERTIFICATE = 60
CURL_LOGIN_DENIED = 67

#: what Debian's vsftpd.conf sets, as a stand-alone IPv4 server
VSFTPD_BASE = {
    'listen': 'YES',
    'listen_ipv6': 'NO',
    'dirmessage_enable': 'YES',
    'use_localtime': 'YES',
    'xferlog_enable': 'YES',
    'connect_from_port_20': 'YES',
    'secure_chroot_dir': '/var/run/vsftpd/empty',
    'pam_service_name': 'vsftpd',
}


@dataclass
class FtpTransfer:
    """What one ``curl`` run on an FTP URL showed (see :func:`ftp_curl_cmd`)."""
    exit_code: Optional[int] = None
    replies: List[Tuple[int, str]] = field(default_factory=list)      # (code, text) of the server
    commands: List[str] = field(default_factory=list)                 # what curl sent
    body: str = ''                                                    # the file or the listing downloaded
    log: str = ''

    @property
    def ok(self) -> bool:
        return self.exit_code == CURL_OK

    @property
    def codes(self) -> List[int]:
        return [code for code, _ in self.replies]

    def replied(self, code: int) -> bool:
        return code in self.codes

    @property
    def answered(self) -> bool:
        """The server greeted the client (``220``)."""
        return self.replied(220)

    @property
    def logged_in(self) -> bool:
        return self.replied(230)

    @property
    def login_refused(self) -> bool:
        """The server answered and refused the login (``530``), or refused to go on without TLS."""
        return self.answered and not self.logged_in and self.replied(530)

    @property
    def tls(self) -> bool:
        """The control connection was encrypted before the login (``AUTH`` accepted by ``234``
        and a TLS session set up)."""
        return self.replied(234) and 'SSL connection using' in self.log

    @property
    def certificate_ok(self) -> bool:
        """curl accepted the certificate of the server (its CA and its name)."""
        return self.tls and 'SSL certificate verify ok' in self.log

    @property
    def passive_ports(self) -> List[int]:
        """The ports the server announced for passive data connections (``227`` / ``229``)."""
        ports = []
        for code, text in self.replies:
            if code == 229:
                m = re.search(r'\(\|\|\|(\d+)\|\)', text)
                if m:
                    ports.append(int(m.group(1)))
            elif code == 227:
                m = re.search(r'\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)', text)
                if m:
                    ports.append(int(m.group(5)) * 256 + int(m.group(6)))
        return ports

    def sent(self, verb: str) -> bool:
        """curl sent the FTP command *verb* (``PORT``, ``EPSV``…)."""
        return any(c.split(' ', 1)[0].upper() == verb.upper() for c in self.commands)


def ftp_curl_cmd(host, path: str = '', user: Optional[str] = None, password: Optional[str] = None,
                 tls: bool = False, cacert: Optional[str] = None, name: Optional[str] = None,
                 active: bool = False, upload: Optional[Tuple[str, str]] = None, quote: Sequence[str] = (),
                 head: bool = False, list_only: bool = False, max_time: int = 12, connect_timeout: int = 8,
                 body: str = BODY_FILE) -> str:
    """One shell command running curl on ``ftp://<name or host>/<path>``.

    ``user=None``: an anonymous login.  ``tls=True``: explicit FTPS required (``--ssl-reqd``), the
    certificate checked against *cacert*; with *name* the URL carries that name, resolved to
    *host*, so that the name of the certificate is checked.  ``active=True``: the client listens
    and sends ``PORT``.  *upload* = ``(local path, one line of text)``: the file is made, then
    sent to the URL.  *quote*: raw FTP commands sent after the login (a refused one ends curl
    with status 21).  ``head=True``: only the size and the date of the file are asked, on the
    control connection (no data connection at all).  ``list_only``: names only.

    Output: the verbose log of curl, :data:`EXIT_MARK` and its exit status, :data:`BODY_MARK`
    and what was downloaded.
    """
    target = name or str(host)
    options = ['-sS', '-v', '-m', str(int(max_time)), '--connect-timeout', str(int(connect_timeout))]
    if name:
        options += ['--resolve', f'{name}:{FTP_PORT}:{host}']
    if tls:
        options += ['--ssl-reqd']
        if cacert:
            options += ['--cacert', cacert]
    if user is not None:
        options += ['-u', f'{user}:{password or ""}']
    if active:
        options += ['-P', '-', '--disable-eprt']
    for command in quote:
        options += ['-Q', command]
    if head:
        options += ['-I']
    if list_only:
        options += ['-l']
    before = [f'rm -f {shlex.quote(body)}']
    if upload:
        before.append(f'printf "%s\\n" {shlex.quote(upload[1])} > {shlex.quote(upload[0])}')
        options += ['-T', upload[0]]
    options += ['-o', body, f'ftp://{target}/{path}']
    run = f'curl {" ".join(shlex.quote(o) for o in options)} 2>&1; echo "{EXIT_MARK} $?"'
    return '; '.join(before + [run]) + f'; echo "{BODY_MARK}"; cat {shlex.quote(body)} 2>/dev/null'


def parse_ftp_curl(output: Optional[str]) -> FtpTransfer:
    text = output or ''
    log, _, body = text.partition(BODY_MARK)
    exit_code = None
    m = re.search(re.escape(EXIT_MARK) + r' (-?\d+)', log)
    if m:
        exit_code = int(m.group(1))
        log = log[:m.start()]
    replies, commands = [], []
    for line in log.splitlines():
        reply = re.match(r'^< (\d{3})[ -]?(.*)$', line)
        if reply:
            replies.append((int(reply.group(1)), reply.group(2).strip()))
        elif line.startswith('> '):
            commands.append(line[2:].strip())
    return FtpTransfer(exit_code=exit_code, replies=replies, commands=commands, body=body.strip('\n'), log=log)


def ftp_curl(grade: Grade0, machine: str, host, path: str = '', step: int = 1, **kwargs) -> FtpTransfer:
    """Run :func:`ftp_curl_cmd` on *machine* and parse it."""
    max_time = int(kwargs.get('max_time', 12))
    output, _ = grade.test(machine, ftp_curl_cmd(host, path, **kwargs), step=step, timeout=max_time + 10,
                           allow_error=True)
    return parse_ftp_curl(output)


# ---------------------------------------------------------------------------
# a connection that claims to be an active data connection
# ---------------------------------------------------------------------------

FTP_DATA_PORT = 20
VERDICT_MARK = 'VERDICT'


def tcp_from_port_cmd(dst_ip, port: int, source_port: int = FTP_DATA_PORT, timeout: int = 3) -> str:
    """Open a TCP connection to *dst_ip*:*port* **from** *source_port* (20: what the data
    connection of an active transfer looks like) and print ``VERDICT open`` (accepted and a
    service listens), ``VERDICT dropped`` (no answer) or ``VERDICT refused`` (let through to a
    closed port, or rejected).  A firewall that accepts by the source port lets it through; one
    that follows the control connection with the conntrack helper does not, since no transfer
    announced it.  Nothing is printed when the source port cannot be taken (read as ``error``)."""
    # one line: a command of a test is cut at its newlines
    code = ('import socket, errno; s = socket.socket(); '
            's.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); '
            f's.settimeout({int(timeout)}); s.bind(("", {int(source_port)})); '
            f'r = s.connect_ex(("{dst_ip}", {int(port)})); '
            f'print("{VERDICT_MARK}", "open" if r == 0 else "dropped" if r in '
            '(errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT, errno.EINPROGRESS) else "refused")')
    return f'python3 -c {shlex.quote(code)}'


def parse_tcp_verdict(output: Optional[str]) -> str:
    """``'open'``, ``'dropped'``, ``'refused'`` or ``'error'`` of a :func:`tcp_from_port_cmd` output."""
    for line in (output or '').splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == VERDICT_MARK and parts[1] in ('open', 'dropped', 'refused'):
            return parts[1]
    return 'error'


def tcp_from_port(grade: Grade0, machine: str, dst_ip, port: int, source_port: int = FTP_DATA_PORT,
                  step: int = 1, timeout: int = 3) -> str:
    output, _ = grade.test(machine, tcp_from_port_cmd(dst_ip, port, source_port, timeout), step=step,
                           timeout=timeout + 8, allow_error=True)
    return parse_tcp_verdict(output)


# ---------------------------------------------------------------------------
# vsftpd.conf
# ---------------------------------------------------------------------------

def parse_vsftpd_conf(text: Optional[str]) -> Dict[str, str]:
    """``{option: value}`` of a ``vsftpd.conf`` (option names in lower case; the last value of an
    option wins; a line with a space around ``=`` is not an option for vsftpd and is left out)."""
    options = {}
    for raw in (text or '').splitlines():
        line = raw.rstrip('\n')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        m = re.match(r'^([A-Za-z0-9_]+)=(.*)$', line)
        if m:
            options[m.group(1).lower()] = m.group(2).strip()
    return options


def vsftpd_enabled(conf: Dict[str, str], option: str, default: bool = False) -> bool:
    """The boolean *option* of a parsed ``vsftpd.conf`` (``YES`` / ``TRUE`` / ``1``)."""
    value = conf.get(option.lower())
    if value is None:
        return default
    return value.strip().upper() in ('YES', 'TRUE', '1')


def render_vsftpd_conf(options: Dict[str, str], base: Optional[Dict[str, str]] = None) -> str:
    """A ``vsftpd.conf``: :data:`VSFTPD_BASE` (or *base*) then *options*, one ``name=value`` per
    line (vsftpd accepts no space around ``=``)."""
    merged = {**(VSFTPD_BASE if base is None else base), **options}
    return ''.join(f'{key}={value}\n' for key, value in merged.items())
