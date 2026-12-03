"""The saved projects of the web site, from the command line: ``sre save --store``, ``sre restore
--store`` and ``sre saves`` (what the Qt GUI runs through ``sre-wrapper``).

The store is the directory the web agent of the host is configured with (``[saves]`` of
``params.agent_config_file``): a volume every pool host mounts, owned by the ``sre`` account,
where a save made here is found by the web site and a save made there is found here.  Nothing of
this module touches that directory: every access is the helper program of the web front-end,
``sreweb/savestore.py``, run as the account of the store exactly as the agent runs it (one
process per operation: ``check``, ``list``, ``get``, ``put``, ``commit``, ``discard``, ``cat``,
``delete``), so that root never writes on a volume that may squash it and the directories stay
closed to the users of the host.

The ``sysreseval`` package installs without the web front-end: the helper is found beside the
``SRE`` package and loaded by its path (the names of the keys of a save, the validators of an
owner and of an id), never imported as ``sreweb``.  A host without it, or without a directory in
the configuration of its agent, has no store: the commands say so and the GUI keeps to its files.

The configuration of the agent is readable by root alone: :func:`load` runs once, in ``sre.py``,
before the privileges of the command are dropped.
"""
import contextlib
import datetime
import errno
import glob
import importlib.util
import json
import os
import platform
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tomllib

from . import params
from .save_archive import lab_cli_arg_from_lab_name

#: The keys of ``[saves]`` of agent.toml this module reads, with the defaults of
#: ``sreweb.config.SavesConfig`` (tests/test_save_store.py checks they are the same).
KEY_DIR, KEY_USER, KEY_MAX_SIZE, KEY_MIN_FREE, KEY_TIMEOUT = 'dir', 'user', 'max_size_mb', 'min_free_mb', 'timeout'
#: ... and the three keys that are about the saves made on the host itself
KEY_LOCAL, KEY_LOCAL_MAX_PER_USER, KEY_LOCAL_MAX_PER_INSTRUCTOR = 'local', 'local_max_per_user', \
    'local_max_per_instructor'
DEFAULTS = {KEY_DIR: '', KEY_USER: 'sre', KEY_MAX_SIZE: 512, KEY_MIN_FREE: 2048, KEY_TIMEOUT: 30.0,
            KEY_LOCAL: True, KEY_LOCAL_MAX_PER_USER: 5, KEY_LOCAL_MAX_PER_INSTRUCTOR: 0}
SECTION = 'saves'
#: the key of the saves in the answer of the helper to ``list``
ANSWER_SAVES = 'saves'
STATE_DIR_KEY = 'state_dir'
STATE_EXAM_KEY = 'exam'
#: the key of agent.toml that names other files, merged into it
IMPORT_KEY = 'import'
#: The helper program, beside the ``SRE`` package wherever both are installed.
HELPER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'sreweb', 'savestore.py')

NOT_CONFIGURED = "there are no saved projects on this host"
NOT_INSTALLED = "the saved projects are not installed on this host"
NOT_LOCAL = "the saved projects of this host are those of the web site only"
NOT_READABLE = "the configuration of the saved projects of this host cannot be read"
NOT_THIS_ACCOUNT = "the saved projects of this host belong to another account"
NO_ANSWER = "the saved projects do not answer"
NO_ACCESS = "the saved projects could not be accessed"
UNKNOWN = "unknown saved project"


class StoreRefused(Exception):
    """An operation the store refuses, or cannot do: one line for the user, and the code of the
    helper when it gave one (``CODE_*`` of ``savestore.py``)."""

    def __init__(self, message: str, code: str = ''):
        super().__init__(message)
        self.message = message
        self.code = code


@contextlib.contextmanager
def _as_root():
    """The effective ids raised to root for one step, then put back as they were (a command in
    user mode works as the ``sre`` account between the steps that need root)."""
    euid, egid = os.geteuid(), os.getegid()
    if euid != 0:
        os.seteuid(0)
        os.setegid(0)
    try:
        yield
    finally:
        if euid != 0:
            os.setegid(egid)
            os.seteuid(euid)


_DURATION = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$')
_DURATION_UNITS = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}


def _duration(value) -> float:
    """Seconds of a duration as the configuration of the agent writes them (``"30s"``,
    ``"2m"``, a number: ``sreweb.config.parse_duration``), more than none."""
    if isinstance(value, bool):
        raise ValueError(KEY_TIMEOUT)
    if isinstance(value, (int, float)):
        seconds = float(value)
    else:
        m = _DURATION.match(str(value))
        if not m:
            raise ValueError(KEY_TIMEOUT)
        seconds = float(m.group(1)) * _DURATION_UNITS[m.group(2)]
    if seconds <= 0:
        raise ValueError(KEY_TIMEOUT)
    return seconds


def _integer(table: dict, key: str, least: int) -> int:
    value = table.get(key, DEFAULTS[key])
    if isinstance(value, bool) or not isinstance(value, int) or value < least:
        raise ValueError(key)
    return value


def _toml(path: str) -> dict:
    with open(path, 'rb') as f:
        return tomllib.load(f)


def _merge(config: dict, extra: dict):
    """Add what the file *extra* says of ``state_dir`` and of ``[saves]`` to *config*.  The
    directory, or a key of the table, given by two files is refused, as the agent refuses it."""
    if STATE_DIR_KEY in extra:
        if STATE_DIR_KEY in config:
            raise ValueError(STATE_DIR_KEY)
        config[STATE_DIR_KEY] = extra[STATE_DIR_KEY]
    if SECTION in extra:
        table, known = extra[SECTION], config.get(SECTION)
        if SECTION not in config:
            config[SECTION] = dict(table) if isinstance(table, dict) else table
        elif isinstance(known, dict) and isinstance(table, dict) and known.keys().isdisjoint(table):
            known.update(table)
        else:
            raise ValueError(SECTION)


def read_config(config_file: str) -> dict:
    """What the configuration of the agent says of the two things this module reads, its
    ``state_dir`` and its ``[saves]`` table, with the files its ``import`` key names merged in
    as the agent merges them (``sreweb.config.read_config``; tests/test_save_store.py checks
    that both read the same): an entry is a directory (its ``*.toml`` files, by name), a glob
    pattern or a file, relative to the directory of the file; the table merges key by key.

    ``FileNotFoundError`` when the file itself is missing (a host without agent); ``ValueError``
    or ``OSError`` for what the agent refuses to start with: a file that cannot be read, an
    imported file that is missing, an import in an imported file, a key given twice."""
    main = _toml(config_file)
    entries = main.get(IMPORT_KEY, [])
    if isinstance(entries, str):
        entries = [entries]
    if not isinstance(entries, list) or not all(isinstance(entry, str) and entry for entry in entries):
        raise ValueError(IMPORT_KEY)
    here = os.path.abspath(config_file)
    files = []
    for entry in entries:
        target = os.path.normpath(os.path.join(os.path.dirname(here), entry))
        if os.path.isdir(target):
            found = sorted(glob.glob(os.path.join(target, '*.toml')))
        elif glob.has_magic(entry):
            found = sorted(glob.glob(target))
        else:
            found = [target]
        files += [path for path in found if path not in files]
    config = {}
    _merge(config, main)
    for file in files:
        try:
            extra = _toml(file)
        except FileNotFoundError:
            raise ValueError(file) from None
        if file == here or IMPORT_KEY in extra:
            raise ValueError(IMPORT_KEY)
        _merge(config, extra)
    return config


class HostStore:
    """What this host says of the saved projects: whether it has a store, whether the commands
    of the host may use it, with what limits.  ``usable`` or ``reason``."""

    def __init__(self):
        self.configured = False             # the agent has a directory the commands of the host may use
        self.reason = NOT_CONFIGURED        # why the store cannot be used from here; '' when it can
        self.root = ''
        self.uid = self.gid = None          # the account of the store
        self.max_bytes = DEFAULTS[KEY_MAX_SIZE] << 20
        self.min_free_mb = DEFAULTS[KEY_MIN_FREE]
        self.timeout = float(DEFAULTS[KEY_TIMEOUT])
        self.max_per_user = DEFAULTS[KEY_LOCAL_MAX_PER_USER]
        self.max_per_instructor = DEFAULTS[KEY_LOCAL_MAX_PER_INSTRUCTOR]
        self.helper = HELPER
        self.keys = None                    # the helper as a module: the keys of a save, the validators
        #: the running projects the web agent marks as projects of an exam of the web site
        self.exam_projects = frozenset()

    #: what this object keeps of the configuration, but the helper as a module (``keys``)
    _PLAIN = ('configured', 'reason', 'root', 'uid', 'gid', 'max_bytes', 'min_free_mb', 'timeout', 'max_per_user',
              'max_per_instructor', 'helper')

    def plain(self) -> dict:
        """What :meth:`read` found, as plain data: what a process that read the configuration
        hands to another one (:func:`load`)."""
        values = {name: getattr(self, name) for name in self._PLAIN}
        values[_EXAM_PROJECTS] = sorted(self.exam_projects)
        values[_HAS_KEYS] = self.keys is not None
        return values

    def take(self, values: dict | None):
        """Fill this object from the :meth:`plain` of another one; ``None``, or values that are
        not that: the configuration could not be read."""
        try:
            taken = {name: values[name] for name in self._PLAIN}
            projects = frozenset(str(name) for name in values[_EXAM_PROJECTS])
            has_keys = values[_HAS_KEYS] is True
        except (KeyError, TypeError):
            self.reason = NOT_READABLE
            return
        for name, value in taken.items():
            setattr(self, name, value)
        self.exam_projects = projects
        if has_keys:
            self.keys = load_helper(self.helper)
            if self.keys is None and not self.reason:
                self.reason = NOT_INSTALLED

    @property
    def usable(self) -> bool:
        return self.configured and not self.reason

    def require(self):
        if not self.usable:
            raise StoreRefused(self.reason, 'unavailable')

    # -- the configuration ----------------------------------------------------------------------

    def read(self, config_file: str, helper: str | None = None):
        """Fill this object from the configuration of the agent (*config_file* and the files it
        imports), read with the rights of the caller: root, before the command drops its
        privileges."""
        self.helper = helper or HELPER
        try:
            config = read_config(config_file)
        except FileNotFoundError:
            return                          # no agent on this host: no store
        except (OSError, ValueError):       # a file that is no TOML is a ValueError too
            self.reason = NOT_READABLE
            return
        state_dir = config.get(STATE_DIR_KEY)
        self.exam_projects = exam_projects(state_dir if isinstance(state_dir, str) and state_dir
                                           else params.sre_pub_dir + '/web-agent')
        table = config.get(SECTION)
        table = table if isinstance(table, dict) else {}
        root = table.get(KEY_DIR, DEFAULTS[KEY_DIR])
        if not root:
            return
        self.configured = True
        try:
            if not isinstance(root, str) or not os.path.isabs(root):
                raise ValueError(KEY_DIR)
            self.root = root
            self.max_bytes = _integer(table, KEY_MAX_SIZE, 1) << 20
            self.min_free_mb = _integer(table, KEY_MIN_FREE, 0)
            self.max_per_user = _integer(table, KEY_LOCAL_MAX_PER_USER, 0)
            self.max_per_instructor = _integer(table, KEY_LOCAL_MAX_PER_INSTRUCTOR, 0)
            self.timeout = _duration(table.get(KEY_TIMEOUT, DEFAULTS[KEY_TIMEOUT]))
            local = table.get(KEY_LOCAL, DEFAULTS[KEY_LOCAL])
            if not isinstance(local, bool):
                raise ValueError(KEY_LOCAL)
            user = table.get(KEY_USER, DEFAULTS[KEY_USER])
            if not isinstance(user, str):
                raise ValueError(KEY_USER)
        except ValueError:
            self.reason = NOT_READABLE
            return
        if not local:
            # for the commands of the host and the GUI, a host without saved projects: the
            # GUI keeps to its files, as on a host that has no store at all
            self.configured = False
            self.reason = NOT_LOCAL
            return
        # the commands of the host work as the sre account once they have dropped root: the
        # store must be that account's for them to reach it then
        try:
            account = pwd.getpwnam(user or params.sre_user)
        except KeyError:
            self.reason = NOT_THIS_ACCOUNT
            return
        if account.pw_uid != params.sre_uid:
            self.reason = NOT_THIS_ACCOUNT
            return
        self.uid, self.gid = account.pw_uid, account.pw_gid
        self.keys = load_helper(self.helper)
        self.reason = '' if self.keys is not None else NOT_INSTALLED

    # -- the helper -----------------------------------------------------------------------------

    def request(self, owner: str | None = None, save_id: str | None = None, **more) -> dict:
        request = {'root': self.root, **more}
        if owner is not None:
            request[self.keys.KEY_OWNER] = owner
        if save_id is not None:
            request[self.keys.KEY_ID] = save_id
        return request

    def spawn(self, operation: str, request: dict, *, stdin, stdout=subprocess.PIPE):
        """Run the helper for one operation, under the account of the store (the argv and the
        environment of the web agent)."""
        argv = [sys.executable, '-I', '-B', self.helper, operation, json.dumps(request)]
        kwargs = dict(stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, start_new_session=True, close_fds=True,
                      umask=0o077, cwd='/', env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8'})
        if os.getuid() == 0:
            with _as_root():
                return subprocess.Popen(argv, user=self.uid, group=self.gid, extra_groups=[], **kwargs)
        if os.getuid() != self.uid:
            raise StoreRefused(NOT_THIS_ACCOUNT, 'unavailable')
        return subprocess.Popen(argv, **kwargs)         # the command already is that account, for good

    @staticmethod
    def kill(proc):
        if proc.poll() is None:
            # the helper belongs to the account of the store: root when the command still has it
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                if os.getuid() == 0:
                    with _as_root():
                        os.killpg(proc.pid, signal.SIGKILL)
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                proc.wait(timeout=5)

    def refusal(self, returncode: int, stderr: bytes) -> StoreRefused:
        """What the helper said when it did not end well."""
        text = (stderr or b'').decode('utf-8', 'replace').strip()
        if returncode == self.keys.EXIT_REFUSED:
            try:
                said = json.loads(text.splitlines()[-1])
                return StoreRefused(str(said['error']), str(said.get('code') or ''))
            except (ValueError, KeyError, IndexError, TypeError):
                pass
        return StoreRefused(NO_ACCESS, 'unavailable')

    def result(self, proc) -> dict:
        """The JSON answer of a helper once it ends; killed when it does not within the time of
        one access to the directory (a volume that hangs)."""
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self.kill(proc)
            raise StoreRefused(NO_ANSWER, 'unavailable') from None
        if proc.returncode != 0:
            raise self.refusal(proc.returncode, stderr)
        try:
            answer = json.loads((stdout or b'').decode('utf-8'))
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise StoreRefused(NO_ACCESS, 'unavailable')
        return answer

    def call(self, operation: str, request: dict) -> dict:
        self.require()
        return self.result(self.spawn(operation, request, stdin=subprocess.DEVNULL))

    # -- the operations -------------------------------------------------------------------------

    def check_owner(self, owner: str, save_id: str | None = None):
        if not self.keys.valid_owner(owner) or (save_id is not None and not self.keys.valid_id(save_id)):
            raise StoreRefused(UNKNOWN)

    def list(self, owner: str | None = None) -> dict:
        """``{'saves': [...], 'free_mb', 'total_mb'}``: the saves of *owner*, or of everybody."""
        if owner is not None:
            self.check_owner(owner)
        return self.call('list', self.request(owner))

    def get(self, owner: str, save_id: str) -> dict:
        self.check_owner(owner, save_id)
        return self.call('get', self.request(owner, save_id))

    def delete(self, owner: str, save_id: str) -> dict:
        self.check_owner(owner, save_id)
        return self.call('delete', self.request(owner, save_id))

    def check_space(self, listing: dict | None = None):
        """Room for a save: in the store, and where ``sre save`` builds its archive first."""
        space = listing if listing is not None else self.call('check', self.request())
        free = space.get('free_mb')
        if isinstance(free, int) and free < self.min_free_mb:
            raise StoreRefused("not enough free space for the saved projects", 'unavailable')
        directory = params.save_tmp_dir
        while directory and not os.path.isdir(directory):
            directory = os.path.dirname(directory.rstrip('/'))
        with contextlib.suppress(OSError):
            if shutil.disk_usage(directory or '/').free >> 20 < self.min_free_mb:
                raise StoreRefused("not enough free space on this host to save a project", 'unavailable')

    def limit_of(self, username: str) -> int:
        """How many saved projects *username* may have (0: no limit): an instructor is a member
        of ``params.admin_uids`` / ``params.admin_gids``, as for the instructors' commands."""
        return self.max_per_instructor if is_instructor(username) else self.max_per_user

    def save(self, owner: str, write, sidecar: dict) -> dict:
        """A new save of *owner*: *write(stream)* writes the save file into the helper, which
        keeps it out of every listing until the commit; the entry of the save.  Whatever fails,
        nothing of the save is left."""
        self.require()
        self.check_owner(owner)
        save_id = self.keys.new_id()
        put = self.spawn('put', self.request(owner, save_id, max_bytes=self.max_bytes), stdin=subprocess.PIPE)
        try:
            failure = None
            try:
                write(put.stdin)
            except BaseException as e:      # error_quit of the save, a closed pipe: told below
                failure = e
            with contextlib.suppress(OSError):
                put.stdin.close()
            put.stdin = None
            try:
                written = self.result(put)
            except StoreRefused as refusal:
                # which of the two failed first: the helper refusing (too large, no space left)
                # makes the save fail on a closed pipe, and its reason is the one to tell; the
                # save failing makes the helper see a stream that is no save, and the reason is
                # the save's (already told when it is an error_quit)
                if failure is not None and refusal.code == self.keys.CODE_NOT_A_SAVE:
                    raise failure from None
                raise
            if failure is not None:
                raise failure
            return self.call('commit', self.request(owner, save_id, sidecar=self.sidecar(sidecar, written)))
        except BaseException:
            self.kill(put)
            with contextlib.suppress(Exception):
                self.call('discard', self.request(owner, save_id))
            raise

    def sidecar(self, sidecar: dict, written: dict) -> dict:
        """The sidecar of a save that was written: what the caller knows of the project, the lab
        the header of the save names (what a restore will start), its checksum (the fields the
        web agent fills, ``SaveStore._sidecar``)."""
        keys = self.keys
        header = written.get('header') if isinstance(written.get('header'), dict) else {}
        lab, is_path = lab_cli_arg_from_lab_name(str(header.get(params.save_meta_lab_name) or ''))
        return {**sidecar,
                keys.KEY_LAB: '' if is_path else lab,
                keys.KEY_DEBUG_PROJECT: header.get(params.save_meta_debug_project) is True,
                keys.KEY_SHA256: written.get(keys.KEY_SHA256, ''),
                keys.KEY_SAVED_AT: datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
                keys.KEY_HOST: socket.gethostname(), keys.KEY_ARCH: platform.machine(),
                keys.KEY_SRE_VERSION: params.sre_version}

    def reader(self, owner: str, save_id: str) -> 'SaveReader':
        self.require()
        self.check_owner(owner, save_id)
        return SaveReader(self, self.spawn('cat', self.request(owner, save_id), stdin=subprocess.DEVNULL))


class SaveReader:
    """The stream of a save of the store, as ``do_action_restore`` reads a save file.  The
    helper holds the last piece of a damaged file back: where the stream ends, what the helper
    said is told (a save that is damaged, or gone), rather than a save file cut short."""

    def __init__(self, store: HostStore, proc):
        self.store, self.proc = store, proc
        self.ended = False
        self._refusal = None
        self._pid = os.getpid()     # the process the helper is a child of

    def fileno(self) -> int:
        return self.proc.stdout.fileno()

    def _end(self):
        if self.ended:
            return
        self.ended = True
        if os.getpid() != self._pid:
            # read by a child of the command (the part of a restore that runs the lab, on a host
            # where it has no root): the helper is the command's to hear out (`drain()` there);
            # here its status is not known, and its last words must stay for the command
            return
        try:
            _, stderr = self.proc.communicate(timeout=self.store.timeout)
        except subprocess.TimeoutExpired:
            self.store.kill(self.proc)
            self._refusal = StoreRefused(NO_ANSWER, 'unavailable')
            raise self._refusal from None
        if self.proc.returncode != 0:
            self._refusal = self.store.refusal(self.proc.returncode, stderr)
            raise self._refusal

    def drain(self):
        """Read what is left of the stream and hear the helper out: a save it found damaged
        is refused here, even when what came of it looked like a whole save file."""
        while not self.ended:
            self.read(1 << 20)

    def refusal(self) -> StoreRefused | None:
        """What the helper refused, when it did (``None`` for one that gave the whole save, or
        that was still writing when the restore gave up)."""
        if self._refusal is not None or self.ended:
            return self._refusal
        try:
            # it ends at once after it has refused; one still writing is no refusal
            _, stderr = self.proc.communicate(timeout=1)
        except (subprocess.TimeoutExpired, ValueError, OSError):
            return None
        self.ended = True
        if self.proc.returncode == self.store.keys.EXIT_REFUSED:
            self._refusal = self.store.refusal(self.proc.returncode, stderr)
        return self._refusal

    def read(self, size: int = -1) -> bytes:
        data = self.proc.stdout.read(size)
        if not data and size != 0:
            self._end()
        return data

    def readline(self) -> bytes:
        line = self.proc.stdout.readline()
        if not line:
            self._end()
        return line

    def close(self):
        """Stop a helper that was not read to its end (the restore failed first)."""
        if not self.ended:
            self.ended = True
            self.store.kill(self.proc)


# -- what the host knows ------------------------------------------------------------------------

def load_helper(path: str):
    """The helper program as a module (its key names and validators), ``None`` without it.  Loaded
    by its path: the web front-end is another package, and nothing of it is imported."""
    if not os.path.isfile(path):
        return None
    try:
        spec = importlib.util.spec_from_file_location('sre_savestore_helper', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception:
        return None
    return module


_STATE_FILE_LIMIT = 1 << 20     # a state file of the agent is a few hundred bytes
_PLAIN_LIMIT = 16 << 20         # HostStore.plain(): the names of the exam projects are most of it
_EXAM_PROJECTS, _HAS_KEYS = 'exam_projects', 'keys'


def _regular_file(path: str, limit: int) -> bytes:
    """The content of the regular file *path*, opened without following a link nor waiting;
    ``OSError`` for anything else, and beyond *limit* bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_NOCTTY', 0))
    try:
        # (asked of the descriptor itself: `os.fdopen` leaves open the one of a directory it refuses)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
    except OSError:
        os.close(fd)
        raise
    with os.fdopen(fd, 'rb') as f:
        content = f.read(limit + 1)
    if len(content) > limit:
        raise OSError(errno.EFBIG, "file too large", path)
    return content


def exam_projects(state_dir: str) -> frozenset:
    """The running projects the web agent of the host marks as projects of an exam of the web
    site (the ``exam`` of their state file, ``Registry.write_state``): the owner of such a
    project does not save it, wherever to."""
    found = set()
    try:
        names = os.listdir(state_dir)
    except OSError:
        return frozenset()
    for name in names:
        if not name.endswith('.json') or name.startswith('.'):
            continue
        try:
            # the directory is under one of the account: never a link, a fifo or a file without
            # end put in the place of a state file (the reader is root)
            state = json.loads(_regular_file(os.path.join(state_dir, name), _STATE_FILE_LIMIT).decode('utf-8'))
        except (OSError, ValueError):
            continue
        if isinstance(state, dict) and state.get(STATE_EXAM_KEY) is not None:
            found.add(name[:-len('.json')])
    return frozenset(found)


def is_instructor(username: str) -> bool:
    """*username* is one of the users allowed the instructors' commands of the host
    (``params.admin_uids`` / ``params.admin_gids``)."""
    try:
        account = pwd.getpwnam(username)
        groups = os.getgrouplist(username, account.pw_gid)
    except (KeyError, OSError):
        return False
    return account.pw_uid in params.admin_uids or not set(groups).isdisjoint(params.admin_gids)


def fullname_of(username: str) -> str:
    try:
        return pwd.getpwnam(username).pw_gecos.split(',')[0]
    except KeyError:
        return ''


#: The store of this host, read by ``sre.py`` while the command is root (``load``).
host = HostStore()


def load(config_file: str | None = None, helper: str | None = None, apart: bool = False) -> HostStore:
    """Read what this host says of the saved projects, once, before the privileges are dropped.

    *apart*: the configuration is read by a child of this process, which hands back what
    :class:`HostStore` keeps of it and ends.  The files the configuration imports hold the
    secrets of the agent: on a host where the code of a lab later runs in a child of the
    command (``utils_privileges.lab_part``), which starts with a copy of its memory, nothing
    of those files may ever have been in that memory."""
    global host
    host = HostStore()
    if apart:
        host.take(_read_apart(config_file or params.agent_config_file, helper))
    else:
        host.read(config_file or params.agent_config_file, helper)
    return host


def _read_apart(config_file: str, helper: str | None) -> dict | None:
    """``HostStore.plain()`` of the configuration, read in a child process; ``None`` when that
    process did not end well."""
    read_end, write_end = os.pipe()
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            os.close(read_end)
            store = HostStore()
            store.read(config_file, helper)
            with os.fdopen(write_end, 'w', encoding='utf-8') as answer:
                json.dump(store.plain(), answer)
            status = 0
        except BaseException:
            pass
        finally:
            os._exit(status)
    os.close(write_end)
    with os.fdopen(read_end, 'rb') as answer:
        raw = answer.read(_PLAIN_LIMIT + 1)
    _, status = os.waitpid(pid, 0)
    if status != 0 or len(raw) > _PLAIN_LIMIT:
        return None
    try:
        values = json.loads(raw.decode('utf-8'))
    except ValueError:
        return None
    return values if isinstance(values, dict) else None
