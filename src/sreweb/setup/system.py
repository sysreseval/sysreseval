"""The one object of the set-up that touches the machine: it runs the commands, writes the
files and tells the administrator what it does.

Everything else asks it, so that ``--dry-run`` (nothing changed, every change told), ``--verbose``
(every command as it can be typed again) and the tests (the commands recorded and scripted) are
three settings of this class.  Two rules it keeps for the callers: a command line never holds a
secret (what must stay private goes through *input*, which is never printed nor recorded in a
log), and a file is replaced in one rename, with its mode and owner set before it has its name."""
import grp
import http.client
import os
import pwd
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field


class SetupError(Exception):
    """What stops a run: one message for the administrator, exit status 1."""


@dataclass
class Result:
    returncode: int
    stdout: str = ''
    stderr: str = ''

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def output(self) -> str:
        """What the command said, on both streams, for a message."""
        return '\n'.join(part.strip() for part in (self.stdout, self.stderr) if part.strip())


@dataclass
class Answer:
    """What a server answered to one HTTP request; ``status`` 0 with the reason in ``error``
    when it did not."""
    status: int = 0
    headers: dict = field(default_factory=dict)      # names in lower case
    body: bytes = b''
    error: str = ''

    @property
    def text(self) -> str:
        return self.body.decode('utf-8', 'replace')


class _Connection(http.client.HTTPConnection):
    """A request for one host sent to another address: the name in the ``Host`` header, the
    connection to the loopback (the name of a site need not resolve on its own machine)."""
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self.address = address or host

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _TlsConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, context, timeout):
        super().__init__(host, port, timeout=timeout, context=context)
        self.address = address or host
        self.tls = context

    def connect(self):
        sock = socket.create_connection((self.address, self.port), self.timeout)
        # the certificate is checked against the name of the site, not the address connected to
        self.sock = self.tls.wrap_socket(sock, server_hostname=self.host)


class System:
    def __init__(self, *, dry_run: bool = False, verbose: bool = False, out=None):
        self.dry_run = dry_run
        self.verbose = verbose
        self.out = out or sys.stdout
        self.changed = []           # the paths written, made or removed by this run (what a dry run would)

    # --- what the administrator reads
    def say(self, text: str = ''):
        try:
            print(text, file=self.out, flush=True)
        except BrokenPipeError:
            # nobody reads any more (`... | head`): the work goes on to its end, silently.  A run
            # stopped here would leave the files of the site half replaced.
            self._mute()

    def _mute(self):
        try:
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, self.out.fileno())        # what is still buffered goes there too
            os.close(null)
        except (OSError, ValueError, AttributeError):
            self.out = open(os.devnull, 'w')

    def step(self, title: str):
        self.say()
        self.say(f"== {title}")

    def detail(self, text: str):
        if self.verbose:
            self.say(f"   {text}")

    def warn(self, text: str):
        self.say(f"WARNING: {text}")

    # --- commands
    def which(self, program: str):
        return shutil.which(program)

    def sleep(self, seconds: float):
        time.sleep(seconds)

    def run(self, argv, *, input: str | None = None, env: dict | None = None, check: bool = True,
            query: bool = False, timeout: float | None = None) -> Result:
        """Run *argv* (a list: no shell).  *input* is its standard input and the only way a secret
        reaches a command.  *env* adds to the environment.  A *query* changes nothing on the
        machine: it runs in a dry run too, where any other command is only told.  A failure
        raises ``SetupError`` with what the command said, unless *check* is false."""
        argv = [str(a) for a in argv]
        shown = shlex.join(argv)
        if env and self.verbose:
            shown = ' '.join(f"{k}={shlex.quote(v)}" for k, v in env.items()) + ' ' + shown
        if self.dry_run and not query:
            self.say(f"   would run: {shown}")
            return Result(0)
        self.detail(f"+ {shown}")
        result = self._execute(argv, input, env, timeout)
        if check and not result.ok:
            raise SetupError(f"{shlex.join(argv[:3])}{' ...' if len(argv) > 3 else ''} failed "
                             f"(exit status {result.returncode})"
                             + (f":\n{result.output}" if result.output else ''))
        return result

    def _execute(self, argv: list, input, env, timeout) -> Result:
        full_env = dict(os.environ)
        # one language for what the commands print: their output is read here and shown as it is
        full_env.update(LC_ALL='C', LANGUAGE='C')
        full_env.update(env or {})
        try:
            done = subprocess.run(argv, input=input, env=full_env, timeout=timeout, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  stdin=None if input is not None else subprocess.DEVNULL)
        except FileNotFoundError:
            return Result(127, '', f"{argv[0]}: command not found")
        except subprocess.TimeoutExpired:
            return Result(124, '', f"{argv[0]}: no answer after {timeout:.0f} s")
        return Result(done.returncode, done.stdout, done.stderr)

    # --- users
    def uid(self, user: str) -> int:
        try:
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            raise SetupError(f"the user {user} does not exist") from None

    def gid(self, group: str) -> int:
        try:
            return grp.getgrnam(group).gr_gid
        except KeyError:
            raise SetupError(f"the group {group} does not exist") from None

    def user_exists(self, user: str) -> bool:
        try:
            pwd.getpwnam(user)
        except KeyError:
            return False
        return True

    # --- files
    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def isdir(self, path: str) -> bool:
        return os.path.isdir(path)

    def read(self, path: str):
        """The text of *path*, ``None`` when there is no such file."""
        data = self.read_bytes(path)
        return None if data is None else data.decode('utf-8')

    def read_bytes(self, path: str):
        try:
            with open(path, 'rb') as f:
                return f.read()
        except FileNotFoundError:
            return None
        except OSError as e:
            raise SetupError(f"{path}: {e.strerror}") from e

    def _owned(self, path: str, owner: str, group: str, mode: int) -> bool:
        """Whether *path* already has this owner, group and mode."""
        try:
            st = os.lstat(path)
        except OSError:
            return False
        try:
            return (st.st_mode & 0o7777) == mode and self._owner_is(st, owner, group)
        except SetupError:
            if self.dry_run:        # a user this run would have created
                return False
            raise

    def _owner_is(self, st, owner: str, group: str) -> bool:
        return st.st_uid == self.uid(owner) and st.st_gid == self.gid(group)

    def _chown(self, path_or_fd, owner: str, group: str):
        os.chown(path_or_fd, self.uid(owner), self.gid(group))

    def mkdir(self, path: str, *, mode: int = 0o755, owner: str = 'root', group: str = 'root') -> bool:
        """Make the directory *path* (its parents too, those 0755 root) with this mode and owner;
        an existing one is given them.  True when something changed."""
        if os.path.isdir(path) and self._owned(path, owner, group, mode):
            return False
        self.changed.append(path)
        if self.dry_run:
            self.say(f"   would make the directory {path} ({mode:04o} {owner}:{group})")
            return True
        os.makedirs(os.path.dirname(path) or '/', mode=0o755, exist_ok=True)
        if not os.path.isdir(path):
            os.mkdir(path, 0o700)
        self._chown(path, owner, group)
        os.chmod(path, mode)
        self.detail(f"directory {path} ({mode:04o} {owner}:{group})")
        return True

    def write(self, path: str, content, *, mode: int = 0o644, owner: str = 'root', group: str = 'root') -> bool:
        """Give the file *path* this *content* (text or bytes), mode and owner.  True when the
        file was made or changed; nothing is written when it already is that way."""
        data = content.encode('utf-8') if isinstance(content, str) else content
        same = self.read_bytes(path) == data if os.path.isfile(path) and not os.path.islink(path) else False
        if same and self._owned(path, owner, group, mode):
            return False
        self.changed.append(path)
        if self.dry_run:
            self.say(f"   would {'change the mode of' if same else 'write'} {path} ({mode:04o} {owner}:{group})")
            return True
        directory = os.path.dirname(path)
        # the file gets its name once it has its content, its mode and its owner: no instant at
        # which a secret is readable by more than it should
        fd, temporary = tempfile.mkstemp(dir=directory, prefix='.' + os.path.basename(path) + '.')
        try:
            with os.fdopen(fd, 'wb') as f:
                self._chown(f.fileno(), owner, group)
                os.fchmod(f.fileno(), mode)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        self.detail(f"{'mode of ' if same else 'wrote '}{path} ({mode:04o} {owner}:{group})")
        return True

    def own(self, path: str, *, mode: int, owner: str = 'root', group: str = 'root') -> bool:
        """Give the existing file *path* this mode and owner (a file a command wrote)."""
        if self._owned(path, owner, group, mode):
            return False
        self.changed.append(path)
        if self.dry_run:
            self.say(f"   would set {path} to {mode:04o} {owner}:{group}")
            return True
        self._chown(path, owner, group)
        os.chmod(path, mode)
        self.detail(f"{path} set to {mode:04o} {owner}:{group}")
        return True

    def remove(self, path: str) -> bool:
        """Remove the file or the link *path*, or the directory with what it holds."""
        if not os.path.lexists(path):
            return False
        self.changed.append(path)
        if self.dry_run:
            self.say(f"   would remove {path}")
            return True
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
        self.detail(f"removed {path}")
        return True

    def symlink(self, target: str, link: str) -> bool:
        if os.path.islink(link) and os.readlink(link) == target:
            return False
        self.changed.append(link)
        if self.dry_run:
            self.say(f"   would link {link} -> {target}")
            return True
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(target, link)
        self.detail(f"linked {link} -> {target}")
        return True

    # --- putting a file back as it was
    def state(self, path: str):
        """What *path* is now, for ``put_back()``: ``None`` when nothing is there."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return ('link', os.readlink(path))
        if stat.S_ISDIR(st.st_mode):
            return ('directory',)
        return ('file', self.read_bytes(path), stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)

    def put_back(self, path: str, state) -> None:
        """Make *path* what ``state()`` said it was."""
        if state == self.state(path):
            return
        if self.dry_run:
            self.say(f"   would put {path} back as it was")
            return
        if state is None or state[0] != 'directory':
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            elif os.path.lexists(path) and (state is None or state[0] == 'link'):
                os.unlink(path)
        if state is None or state[0] == 'directory':
            return
        if state[0] == 'link':
            os.symlink(state[1], path)
            return
        _, data, mode, uid, gid = state
        fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.' + os.path.basename(path) + '.')
        try:
            with os.fdopen(fd, 'wb') as f:
                os.chown(f.fileno(), uid, gid)
                os.fchmod(f.fileno(), mode)
                f.write(data)
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        self.detail(f"put {path} back as it was")

    # --- the network
    def listeners(self, port: int):
        """The names of the programs listening on the TCP *port* of this machine, each once
        (empty: the port is free); ``None`` when it cannot be known (no ``ss`` here)."""
        said = self.run(['ss', '-H', '-ltnp', f'sport = :{port}'], query=True, check=False)
        if not said.ok:
            return None
        names = []
        for line in said.stdout.splitlines():
            found = re.findall(r'\("([^"]+)",pid=', line)
            # a listener whose process is not shown is still a listener
            for name in found or ['an unknown program']:
                if name not in names:
                    names.append(name)
        return names

    def has_ipv6(self) -> bool:
        return os.path.exists('/proc/net/if_inet6')

    def tls_error(self, address: str, port: int, name: str, cafile: str, timeout: float = 10.0) -> str:
        """Why the server at *address*:*port* does not show a certificate for *name* signed
        by the CA of *cafile* ('' when it does).  Only its side of the handshake is looked at:
        a server that then wants a certificate of the client still passes."""
        try:
            with socket.create_connection((address, port), timeout) as sock:
                with ssl.create_default_context(cafile=cafile).wrap_socket(sock, server_hostname=name):
                    return ''
        except OSError as e:
            return str(e) or type(e).__name__

    def http(self, url: str, *, headers: dict | None = None, cafile: str = '', connect_to: str = '',
             timeout: float = 10.0, verify: bool = True) -> Answer:
        """``GET url``, no redirection followed.  *cafile*: the CA an https server is checked
        against (the store of the system without one; *verify* false: not checked at all).
        *connect_to*: the address to connect to in place of the host of the URL, whose name is
        still the one asked and checked.  *headers* may hold a token: they are never printed."""
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ''
        tls = parts.scheme == 'https'
        port = parts.port or (443 if tls else 80)
        target = (parts.path or '/') + (f"?{parts.query}" if parts.query else '')
        self.detail(f"GET {url}" + (f" (at {connect_to})" if connect_to else ''))
        connection = None
        try:
            if tls:
                context = ssl.create_default_context(cafile=cafile or None)
                if not verify:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                connection = _TlsConnection(host, port, connect_to, context, timeout)
            else:
                connection = _Connection(host, port, connect_to, timeout)
            connection.request('GET', target, headers=headers or {})
            response = connection.getresponse()
            return Answer(response.status, {k.lower(): v for k, v in response.getheaders()}, response.read(1 << 20))
        except (OSError, http.client.HTTPException) as e:
            return Answer(error=str(e) or type(e).__name__)
        finally:
            if connection is not None:
                connection.close()
