"""What a privileged command does to the files of the directories of the account.

``params.sre_pub_dir`` and ``params.sre_user_public_dir`` belong to the ``sre`` account, whose
rights the code of a lab has, and parts of them to the students (``shared/``, the volumes,
``answers/``).  A command that still has root works there for a few things: removing a project,
giving the files of a restored one to their owners, reading a project for a save.  No name
under these directories is a thing root can rely on: any of them may be a link, or become one
between two calls.  So here:

- a directory is reached from the directory of the account, whose own name is root's, one
  component at a time, by descriptors, and no link is followed (:func:`open_directory`);
- a tree is walked the same way (:func:`walk`: every directory is opened without following a
  link *before* anything is done to it, where ``os.fwalk`` and ``shutil.rmtree`` open first and
  compare afterwards), and never into another filesystem;
- owners and modes are set on descriptors, a file that has other names is not given away,
  and no set-user-id or set-group-id bit survives a change of owner.

Nothing here needs root: the functions work with the rights the process has, and the tests run
them as an ordinary user.
"""
import contextlib
import errno
import os
import pwd
import re
import stat
import threading

from . import params

_NO_TTY = getattr(os, 'O_NOCTTY', 0)
#: a directory, never a link put in its place
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | _NO_TTY
#: a file, never a link put in its place, and never waiting for the other end of a fifo
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _NO_TTY

_SPECIAL_BITS = stat.S_ISUID | stat.S_ISGID

#: where Linux says whether a user may only make a hard link to a file of their own
_PROTECTED_HARDLINKS = '/proc/sys/fs/protected_hardlinks'


class NotOfTheAccount(OSError):
    """A path that is in none of the directories of the account: nothing is done to it."""


def account_directories() -> tuple:
    """The directories of the account a privileged command works in."""
    return tuple(dict.fromkeys(os.path.normpath(directory)
                               for directory in (params.sre_pub_dir, params.sre_user_public_dir) if directory))


def _is_under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip('/') + '/')


def base_of(path: str) -> str:
    """The directory of the account that holds *path*, the outermost one: its own name is in a
    directory of root, so that it can be opened by its path."""
    path = os.path.normpath(path)
    holding = [base for base in account_directories() if _is_under(path, base)]
    if not holding:
        raise NotOfTheAccount(errno.EPERM, "not in a directory of the account", path)
    return min(holding, key=len)


def hard_links_protected() -> bool:
    """Whether the system refuses a hard link to a file its maker neither owns nor may write
    (``fs.protected_hardlinks``): without that, any name of a tree somebody else writes in may
    be another name of a file of the host."""
    try:
        with open(_PROTECTED_HARDLINKS, encoding='ascii') as f:
            return f.read().strip() == '1'
    except (OSError, ValueError):
        return False


def open_directory(path: str, base: str | None = None) -> int:
    """A descriptor of the directory *path*, reached from *base* (the directory of the account
    that holds it) one component at a time without following a link.  ``OSError`` when it is
    not there, or when a component is not a directory."""
    path = os.path.normpath(path)
    base = base_of(path) if base is None else os.path.normpath(base)
    if not _is_under(path, base):
        raise NotOfTheAccount(errno.EPERM, f"not under '{base}'", path)
    relative = os.path.relpath(path, base)
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in ([] if relative == '.' else relative.split('/')):
            below = os.open(part, _DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = below
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def directory(path: str, base: str | None = None):
    """``with directory(path) as fd``: :func:`open_directory`, closed at the end."""
    fd = open_directory(path, base)
    try:
        yield fd
    finally:
        os.close(fd)


def open_subdirectory(dir_fd: int, *parts: str) -> int:
    """A descriptor of the directory *parts* under the directory *dir_fd*, no link followed."""
    fd = os.dup(dir_fd)
    try:
        for part in parts:
            below = os.open(part, _DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = below
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_file(name: str, dir_fd: int) -> int:
    """A descriptor, for reading, of the regular file *name* of the directory *dir_fd*: never
    a link, a fifo or a device put in its place."""
    fd = os.open(name, _FILE, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", name)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_file(path: str, limit: int, base: str | None = None) -> bytes:
    """The content of the regular file *path*, reached like a directory (:func:`open_directory`)
    and opened without following a link.  ``OSError`` for anything else, and for a file larger
    than *limit* bytes: what the account writes is read by commands that are still root."""
    path = os.path.normpath(path)
    with directory(os.path.dirname(path), base) as parent:
        fd = open_file(os.path.basename(path), parent)
    with os.fdopen(fd, 'rb') as f:
        content = f.read(limit + 1)
    if len(content) > limit:
        raise OSError(errno.EFBIG, "file too large", path)
    return content


# -- walking ------------------------------------------------------------------------------------

#: how many descriptors a walk may ask for (a tree this deep is nobody's work)
_DESCRIPTORS_OF_A_WALK = 65536


@contextlib.contextmanager
def deep_trees():
    """While a tree is walked or removed: the soft limit of open files of the process raised
    towards its hard limit (65536 at most), and put back afterwards.

    A walk holds a descriptor of every directory between the top and where it is, which is
    what lets it follow no link; with the usual soft limit (1024) a tree deeper than that
    could neither be read for a save nor removed by a stop, and the student makes the trees
    of ``shared/``.  Beyond the limit a directory is reported as what could not be entered.

    The limit is the whole process's: it is raised by the first walk and put back when the
    last one going on ends, whatever their order."""
    with _walks_lock:
        if _walks['going on'] == 0:
            _walks['limit before'] = _raise_the_limit_of_open_files()
        _walks['going on'] += 1
    try:
        yield
    finally:
        with _walks_lock:
            _walks['going on'] -= 1
            before = _walks['limit before']
            if _walks['going on'] == 0 and before is not None:
                _walks['limit before'] = None
                with contextlib.suppress(ImportError, OSError, ValueError):
                    import resource
                    resource.setrlimit(resource.RLIMIT_NOFILE, before)


_walks = {'going on': 0, 'limit before': None}
_walks_lock = threading.Lock()


def _raise_the_limit_of_open_files():
    """Raise the soft limit of open files; the limits as they were, to put them back, or None
    when nothing was changed (it is enough, cannot grow, or there is no such limit here)."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        wanted = _DESCRIPTORS_OF_A_WALK if hard == resource.RLIM_INFINITY else min(hard, _DESCRIPTORS_OF_A_WALK)
        if soft == resource.RLIM_INFINITY or soft >= wanted:
            return None
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        return soft, hard
    except (ImportError, OSError, ValueError):
        return None


def names_in(fd: int) -> list:
    """The names in the directory *fd* as it is now, whenever the descriptor was opened.

    A descriptor may be held for a long time here (the directory of a project a command made,
    filled since by another process), and whether a listing through it shows an entry made
    after it was opened or last rewound is left to the filesystem: btrfs does not show it
    (seen live: the files of a restored ``shared/`` not handed over).  ``os.listdir`` rewinds
    after its reading, not before: so the descriptor is rewound first."""
    os.lseek(fd, 0, os.SEEK_SET)
    return os.listdir(fd)


def _listing(fd: int):
    """``(directories, others)`` of the directory *fd*: lists of ``(name, status)``, by name,
    the status being the entry's own (a link is not followed)."""
    directories, others = [], []
    for name in sorted(names_in(fd)):
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        (directories if stat.S_ISDIR(st.st_mode) else others).append((name, st))
    return directories, others


def walk(top_fd: int, topdown: bool = True, on_error=None):
    """Walk the tree of the directory *top_fd*, which somebody else may change meanwhile.

    Yields ``(relative, directories, others, dir_fd)`` for each directory: its path relative
    to the top (``''`` for the top), its sub-directories and its other entries as lists of
    ``(name, status)`` sorted by name, and a descriptor of it, valid until the next step.
    With *topdown* a directory comes before its sub-directories, which are then entered in the
    order of the list (an entry removed from it is not entered); without, after them.

    A sub-directory is opened without following a link and must be on the filesystem of the
    top: a link put in its place is not entered, nor a mount point.  *on_error(error)* is told
    what could not be listed or entered (``error.filename`` is the path relative to the top).

    One descriptor is held per directory of the path being walked (:func:`deep_trees`)."""
    with deep_trees():
        yield from _walk(top_fd, topdown, on_error)


def _walk(top_fd: int, topdown: bool, on_error):
    def failed(error: OSError, relative: str):
        if on_error is not None:
            error.filename = relative
            on_error(error)

    device = os.fstat(top_fd).st_dev
    try:
        directories, others = _listing(top_fd)
    except OSError as e:
        failed(e, '')
        return
    # one entry per directory being walked: its descriptor, its path, its two lists, and the
    # sub-directories still to enter
    stack = [(top_fd, '', directories, others, None)]
    try:
        while stack:
            fd, relative, directories, others, pending = stack[-1]
            if pending is None:
                if topdown:
                    yield relative, directories, others, fd
                pending = iter(list(directories))
                stack[-1] = (fd, relative, directories, others, pending)
            for name, _ in pending:
                below = os.path.join(relative, name) if relative else name
                try:
                    child = os.open(name, _DIRECTORY, dir_fd=fd)
                except OSError as e:
                    failed(e, below)
                    continue
                try:
                    if os.fstat(child).st_dev != device:
                        raise OSError(errno.EXDEV, "on another filesystem: not entered")
                    child_directories, child_others = _listing(child)
                except OSError as e:
                    os.close(child)
                    failed(e, below)
                    continue
                stack.append((child, below, child_directories, child_others, None))
                break
            else:
                if not topdown:
                    yield relative, directories, others, fd
                stack.pop()
                if stack:
                    os.close(fd)
    finally:
        for fd, *_ in stack[1:]:
            os.close(fd)


# -- owners and modes ---------------------------------------------------------------------------

def give(name: str, dir_fd: int, listed: os.stat_result, owner=None, mode: int | None = None,
         links_protected: bool | None = None):
    """Give the entry *name* of the directory *dir_fd* the *owner* ``(uid, gid)`` and the
    permission bits *mode*, each ``None`` to leave it.  *listed*: its status when it was listed.

    A directory or a regular file is changed through a descriptor of it, opened without
    following a link, and only when it still is what was listed.  A regular file that has
    other names is not given to anybody (one of them may be outside the tree).  Whatever
    changes owner loses its set-user-id and set-group-id bits, before it changes.  Anything
    else (a link, a fifo, a socket) has no descriptor to change: its owner is set by its name,
    not followed, and only where the system keeps a user from putting there another name of a
    file of the host (*links_protected*, :func:`hard_links_protected` when ``None``); its mode
    is never set.  ``OSError`` for what could not be done."""
    kind = listed.st_mode
    if not (stat.S_ISDIR(kind) or stat.S_ISREG(kind)):
        if owner is None:
            return
        if links_protected is None:
            links_protected = hard_links_protected()
        if not links_protected:
            raise OSError(errno.EPERM, "hard links are not protected on this system: owner left as it is", name)
        os.chown(name, owner[0], owner[1], dir_fd=dir_fd, follow_symlinks=False)
        return
    fd = os.open(name, _DIRECTORY if stat.S_ISDIR(kind) else _FILE, dir_fd=dir_fd)
    try:
        now = os.fstat(fd)
        if not os.path.samestat(now, listed):
            raise OSError(errno.ESTALE, "replaced while it was handled", name)
        if owner is not None and (now.st_uid, now.st_gid) != tuple(owner):
            if stat.S_ISREG(now.st_mode) and now.st_nlink != 1:
                raise OSError(errno.EMLINK, "a file with other names is not given away", name)
            if now.st_mode & _SPECIAL_BITS:
                os.fchmod(fd, stat.S_IMODE(now.st_mode) & ~_SPECIAL_BITS)
            os.fchown(fd, owner[0], owner[1])
        if mode is not None:
            os.fchmod(fd, mode & 0o777)
    finally:
        os.close(fd)


def set_owners_and_modes(top_fd: int, choose, on_error=None, links_protected: bool | None = None):
    """For every entry under the directory *top_fd* (not the top itself): ``choose(relative
    path, status)`` gives ``(owner, mode)``, the ``(uid, gid)`` and the permission bits to give
    it, each ``None`` to leave it as it is; they are given by :func:`give`, the content of a
    directory before the directory.  The process may be root and part of the tree already
    somebody else's.  *on_error(error)*: what could not be done (``error.filename`` is the path
    relative to the top)."""
    def failed(error: OSError):
        if on_error is not None:
            on_error(error)

    if links_protected is None:
        links_protected = hard_links_protected()
    for relative, directories, others, dir_fd in walk(top_fd, topdown=False, on_error=failed):
        for name, st in directories + others:
            below = os.path.join(relative, name) if relative else name
            try:
                owner, mode = choose(below, st)
                if owner is not None or mode is not None:
                    give(name, dir_fd, st, owner, mode, links_protected)
            except OSError as e:
                e.filename = below
                failed(e)


def set_directory(fd: int, owner=None, mode: int | None = None):
    """The owner and the mode of the directory *fd* itself."""
    if owner is not None:
        os.fchown(fd, owner[0], owner[1])
    if mode is not None:
        os.fchmod(fd, mode & 0o777)


def set_mode_of_directories(top_fd: int, mode: int, on_error=None):
    """Give *mode* to the directories that are directly in the directory *top_fd* (each through
    a descriptor of it, no link followed)."""
    try:
        directories, _ = _listing(top_fd)
    except OSError as e:
        directories = []
        if on_error is not None:
            e.filename = ''
            on_error(e)
    for name, st in directories:
        try:
            give(name, top_fd, st, None, mode)
        except OSError as e:
            if on_error is not None:
                e.filename = name
                on_error(e)


def subordinate_ranges(path: str, accounts) -> list:
    """The ranges ``(first id, count)`` the file *path* (``/etc/subuid``, ``/etc/subgid``)
    gives the *accounts* (names; a line may name an account by its uid as well): the ids of
    the host that belong to the machines of an engine that runs them under such an account."""
    names = set()
    for account in accounts:
        if not account:
            continue
        names.add(account)
        with contextlib.suppress(KeyError):
            names.add(str(pwd.getpwnam(account).pw_uid))
    ranges = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.strip().split(':')
                if len(fields) != 3 or fields[0] not in names:
                    continue
                try:
                    first, count = int(fields[1]), int(fields[2])
                except ValueError:
                    continue
                if first > 0 and count > 0:
                    ranges.append((first, count))
    except OSError:
        pass
    return ranges


def within_ranges(ranges, first: int, count: int) -> bool:
    """Whether the *count* ids from *first* are all in one of *ranges*."""
    return count > 0 and any(start <= first and first + count <= start + size for start, size in ranges)


# -- removing -----------------------------------------------------------------------------------

def _remove_or_enter(parent_fd: int, name: str, shown: str, device: int, errors: list):
    """Remove the entry *name* of the directory *parent_fd* when it is no directory; a
    descriptor of it when it is one that must be emptied first, else ``None``."""
    try:
        fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as cannot_open:
        # no directory (a file, a link, a fifo: the link itself goes, never what it names), or
        # a directory this process may not read
        try:
            os.unlink(name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        except OSError as cannot_unlink:
            if cannot_open.errno in (errno.EACCES, errno.EPERM, errno.EMFILE, errno.ENFILE):
                try:
                    os.rmdir(name, dir_fd=parent_fd)    # it may be empty
                except OSError:
                    errors.append(f"{shown}: {cannot_open}")
            else:
                errors.append(f"{shown}: {cannot_unlink}")
        return None
    try:
        if os.fstat(fd).st_dev != device:
            errors.append(f"{shown}: on another filesystem, left alone")
            os.close(fd)
            return None
    except OSError as e:
        errors.append(f"{shown}: {e}")
        os.close(fd)
        return None
    return fd


def _names(fd: int, shown: str, errors: list):
    try:
        return iter(names_in(fd))
    except OSError as e:
        errors.append(f"{shown}: {e}")
        return iter(())


def remove_content(top_fd: int, shown: str, errors: list, keep=frozenset(), keep_other_filesystems: bool = False):
    """Remove everything in the directory *top_fd* (shown as the path *shown* in the messages),
    going on after a failure: each entry that could not be removed is appended to *errors* as
    ``"<path>: <error>"``.  A link is removed, never followed; a directory on another
    filesystem is left alone with everything in it and reported, or left without a word at
    the first level with *keep_other_filesystems* (a mount point of the host); the names in
    *keep* are left at the first level.

    One descriptor is held per directory of the path being emptied (:func:`deep_trees`)."""
    with deep_trees():
        _remove_content(top_fd, shown, errors, keep, keep_other_filesystems)


def _remove_content(top_fd: int, shown: str, errors: list, keep, keep_other_filesystems: bool):
    device = os.fstat(top_fd).st_dev
    # one entry per directory being emptied: its descriptor, its path, the names left, its own name
    stack = [(top_fd, shown, _names(top_fd, shown, errors), None)]
    try:
        while stack:
            fd, path, names, own_name = stack[-1]
            for name in names:
                below = os.path.join(path, name)
                if len(stack) == 1:
                    if name in keep:
                        continue
                    if keep_other_filesystems and _is_other_filesystem(fd, name, device):
                        continue
                child = _remove_or_enter(fd, name, below, device, errors)
                if child is not None:
                    stack.append((child, below, _names(child, below, errors), name))
                    break
            else:
                stack.pop()
                if own_name is not None:
                    os.close(fd)
                    try:
                        os.rmdir(own_name, dir_fd=stack[-1][0])
                    except FileNotFoundError:
                        pass
                    except OSError as e:
                        errors.append(f"{path}: {e}")
    finally:
        for fd, *_ in stack[1:]:
            os.close(fd)


def _is_other_filesystem(dir_fd: int, name: str, device: int) -> bool:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_dev != device


def remove_entry(parent_fd: int, name: str, shown: str, errors: list):
    """Remove the entry *name* of the directory *parent_fd*, with everything in it when it is
    a directory (:func:`remove_content`)."""
    try:
        device = os.fstat(parent_fd).st_dev
    except OSError as e:
        errors.append(f"{shown}: {e}")
        return
    fd = _remove_or_enter(parent_fd, name, shown, device, errors)
    if fd is None:
        return
    try:
        remove_content(fd, shown, errors)
    finally:
        os.close(fd)
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    except OSError as e:
        errors.append(f"{shown}: {e}")


def remove_tree(path: str, errors: list, base: str | None = None):
    """Remove *path* and everything in it, reached without following a link
    (:func:`open_directory` for the directory that holds it): what the account may have put
    in the place of a directory is removed itself, never what it names.  Nothing when *path*
    is not there; each entry that could not be removed is appended to *errors*."""
    path = os.path.normpath(path)
    try:
        parent = open_directory(os.path.dirname(path), base)
    except FileNotFoundError:
        return
    except OSError as e:
        errors.append(f"{path}: {e}")
        return
    try:
        remove_entry(parent, os.path.basename(path), path, errors)
    finally:
        os.close(parent)


def remove_entries(path: str, errors: list, keep=frozenset(), base: str | None = None):
    """Remove every entry of the directory *path* (not the directory), the names in *keep* and
    the mount points left alone: as root, the removal would otherwise empty a mounted
    filesystem.  Nothing when *path* is not there."""
    path = os.path.normpath(path)
    try:
        fd = open_directory(path, base)
    except FileNotFoundError:
        return
    except OSError as e:
        errors.append(f"{path}: {e}")
        return
    try:
        remove_content(fd, path, errors, keep=keep, keep_other_filesystems=True)
    finally:
        os.close(fd)


# -- directories made for somebody else to fill ---------------------------------------------------

def make_directory(parent_fd: int, name: str, mode: int) -> int:
    """Make the directory *name* in the directory *parent_fd* and return a descriptor of it.
    ``FileExistsError`` when the name is taken.  What is opened is checked to be what a new
    directory is (empty, of this process): the parent is a directory somebody else writes in,
    who may put another one under the name right after it is made."""
    os.mkdir(name, mode, dir_fd=parent_fd)
    fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or names_in(fd):
            raise OSError(errno.ESTALE, "not the directory that was just made", name)
        os.fchmod(fd, mode)     # whatever the umask
    except BaseException:
        os.close(fd)
        raise
    return fd


def remove_made_directory(parent_fd: int, name: str, fd: int, shown: str, errors: list):
    """Remove the directory *fd*, made as *name* in *parent_fd* (:func:`make_directory`), and
    everything put in it since: its content through the descriptor, then its name when it
    still names it (a directory put under that name meanwhile is not this one's to remove)."""
    remove_content(fd, shown, errors)
    try:
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as e:
        errors.append(f"{shown}: {e}")
        return
    if not os.path.samestat(named, os.fstat(fd)):
        return
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    except OSError as e:
        errors.append(f"{shown}: {e}")


def ensure_directory(path: str, mode: int, owner=None, base: str | None = None):
    """Make sure the directory *path* is there, made with *mode* when it is not, and give it
    to *owner* ``(uid, gid)`` when one is given, whatever it was.  Its last component alone is
    made; all of it is reached without following a link, and the owner is set on a descriptor.
    ``OSError`` when it cannot be."""
    path = os.path.normpath(path)
    with directory(os.path.dirname(path), base) as parent:
        name = os.path.basename(path)
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, mode, dir_fd=parent)
        fd = os.open(name, _DIRECTORY, dir_fd=parent)
        try:
            if owner is not None:
                st = os.fstat(fd)
                if (st.st_uid, st.st_gid) != tuple(owner):
                    os.fchown(fd, owner[0], owner[1])
        finally:
            os.close(fd)


# -- the public directory of a project ------------------------------------------------------------

def public_directory_of(running_lab_name: str) -> str | None:
    """The public directory of the project *running_lab_name* (``shared/``, its volumes), as
    the link of its private directory names it, or ``None``.

    That link is the account's to write.  It is read without being followed, and believed only
    when it names what `sre start` makes: a directory directly in ``params.sre_user_public_dir``
    called after the lab (``<name>`` or ``<name>_<number>``).  So it never sends a command that
    is root to a directory of the host; at worst to the public directory of another project of
    the same lab, which is the account's too."""
    try:
        with directory(params.private_lab_dir(running_lab_name)) as private:
            target = os.readlink(params.user_public_dir_name, dir_fd=private)
    except OSError:
        return None
    parent, name = os.path.split(target)
    lab = params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)
    public = os.path.normpath(params.sre_user_public_dir)
    if lab in ('', '.', '..') or not os.path.isabs(parent) or os.path.normpath(parent) != public:
        return None
    if re.fullmatch(re.escape(lab) + r'(_[0-9]+)?', name) is None:
        return None
    return os.path.join(public, name)


def open_public_directory(running_lab_name: str) -> int | None:
    """A descriptor of :func:`public_directory_of`, ``None`` when the project has none."""
    path = public_directory_of(running_lab_name)
    if path is None:
        return None
    try:
        return open_directory(path)
    except OSError:
        return None
