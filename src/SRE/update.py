"""Logic of `sre update` (`SRE.command.update` drives it): where the new version comes from (the
GitHub repository of `params.update_github_repository`), what is installed, kept and deleted in the
tree of `params.main_sre_dir`, and the merge of `src/SRE/params.py`.

Nothing here touches the privileges, `SRE.args` or the terminal (the prompts of `ask_yes_no()` read
an injectable `input_fn`); every failure is an `UpdateError`, turned into `error_quit()` by the
command.  Every import is at the module top on purpose: the command replaces the files of `src/`
while it runs, and a function-level import would then load a module of the new version into the
process of the old one.
"""
import ast
import compileall
import contextlib
import errno
import fcntl
import hashlib
import http.client
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath

from . import params, project_files

GITHUB_ACCEPT = "application/vnd.github+json"
GITHUB_API_VERSION = "2022-11-28"
GITHUB_TOKEN_ENV = "GITHUB_TOKEN"       # optional: lifts the rate limit of the anonymous API calls
USER_AGENT = f"sre-update/{params.sre_version}"   # GitHub refuses the requests without one
DOWNLOAD_CHUNK = 1024 * 1024
MIN_FREE_BYTES = 200 * 1024 * 1024      # tarball + extracted tree + the installed files

PARAMS_REL_PATH = "src/SRE/params.py"
MAKEFILE_REL_PATH = "Makefile"
PYCACHE_DIR = "__pycache__"
LAB_DIR_NAME = "lab"
LIB_DIR_NAME = "lib"
PRIVATE_TOP_DIRS = (LAB_DIR_NAME, LIB_DIR_NAME)   # owned by the sre user, not readable by the students
# Built or written on the target, never in the repository: never installed nor deleted, whatever a
# manifest says (venv, build, downloaded fonts, compiled wrapper, the switch and the cable of the
# Podman engine, git checkout, params.py backups)
VDE_SWITCH_REL_PATH = "bin/sre-vde-switch"
VDE_SWITCH_SCRIPT_REL_PATH = "scripts/vde-switch-build.sh"      # its recipe (`make vde-switch`)
CABLE_REL_PATH = "bin/sre-cable"
CABLE_SOURCE_REL_PATH = "src/sre-cable/sre-cable.c"             # what `make sre-cable` compiles
PROTECTED_DIRS = ("venv", "build", ".git", "graphics/fonts")
PROTECTED_FILES = ("bin/sre-wrapper", VDE_SWITCH_REL_PATH, CABLE_REL_PATH)
# Packaging sources of the repository (Debian): not runtime files, never installed
PACKAGING_DIRS = ("debian", "packaging")
PYCACHE_SUBDIRS = ("src", LIB_DIR_NAME) + tuple(f"{LAB_DIR_NAME}/{d}" for d in params.update_lab_subdirs)

# `Target.kind`
KIND_RELEASE = "release"
KIND_BRANCH = "branch"
KIND_REF = "ref"

# `ParamsDiff.origin[name]` of a parameter whose installed and new values differ
ORIGIN_UPSTREAM = "upstream"    # the site never changed it: the new value is taken
ORIGIN_SITE = "site"            # customised here and unchanged upstream: the installed value is kept
ORIGIN_CONFLICT = "conflict"    # customised here and changed upstream (or no upstream known): asked

_SHA_RE = re.compile(r'^[0-9a-f]{40}$')


class UpdateError(Exception):
    """Any failure of the update; the command prints it with `error_quit()`."""


class GithubNotFound(UpdateError):
    """HTTP 404 or 422 of the GitHub API (no release published, unknown ref)."""


@dataclass
class Target:
    """What to install: a commit of the repository and how it was chosen."""
    commit: str
    ref: str
    kind: str = KIND_REF
    date: str | None = None


@dataclass
class UpdateState:
    """Content of `params.update_state_file_name`: the installed commit, the manifest of the files
    the last update installed (what a later update may delete) and the pristine upstream values of
    params.py (what tells a site customisation from an upstream change)."""
    commit: str | None = None
    ref: str | None = None
    updated_at: str | None = None
    previous_commit: str | None = None
    files: list[str] = field(default_factory=list)
    params_upstream: dict[str, str] = field(default_factory=dict)


@dataclass
class ParamValue:
    """One top-level assignment of params.py."""
    name: str
    source: str         # the raw lines of the statement (lineno..end_lineno, newlines kept)
    value_repr: str     # ast.unparse(value): the comparison key (quote style and reflow do not count)
    lineno: int
    end_lineno: int
    keepable: bool = True   # False when the statement shares a line with another one
    function: bool = False  # a function of params.update_params_functions (value_repr: the whole def)


@dataclass
class ParamsDiff:
    changed: list[tuple[ParamValue, ParamValue]] = field(default_factory=list)   # (installed, new)
    follow_new: list[tuple[ParamValue, ParamValue]] = field(default_factory=list)
    added: list[ParamValue] = field(default_factory=list)
    dropped: list[ParamValue] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    origin: dict[str, str] = field(default_factory=dict)   # name of a `changed` entry -> ORIGIN_*


@dataclass
class InstallPlan:
    to_install: list[str] = field(default_factory=list)   # relative paths, params.py excluded
    changed: list[str] = field(default_factory=list)      # subset of to_install: content differs
    new: list[str] = field(default_factory=list)          # subset of to_install: absent locally
    unchanged: list[str] = field(default_factory=list)
    to_delete: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)      # lab/ outside update_lab_subdirs, symlinks
    # what is there under lab/ or lib/ where the new version has a directory, and is none the update
    # may enter (a link, a file): (relative path, what it is); the command refuses to go on
    blocked: list[tuple[str, str]] = field(default_factory=list)
    manifest: list[str] = field(default_factory=list)     # the files of the next state
    params_src: Path | None = None


# --- GitHub ------------------------------------------------------------------------------------

def _request(url: str, *, token: str | None = None, json_api: bool = True) -> urllib.request.Request:
    headers = {"User-Agent": USER_AGENT}
    if json_api:
        headers["Accept"] = GITHUB_ACCEPT
        headers["X-GitHub-Api-Version"] = GITHUB_API_VERSION
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.Request(url, headers=headers)


def _http_error(e: urllib.error.HTTPError, url: str) -> UpdateError:
    if e.code in (404, 422):    # 422: "No commit found for SHA" on commits/<ref>
        return GithubNotFound(f"not found: {url}")
    if e.code in (403, 429) and e.headers.get('x-ratelimit-remaining') == '0':
        reset = e.headers.get('x-ratelimit-reset', '')
        when = datetime.fromtimestamp(int(reset)).strftime('%H:%M') if reset.isdigit() else 'later'
        return UpdateError(f"GitHub API rate limit exceeded: retry after {when}, "
                           f"or set {GITHUB_TOKEN_ENV} in the environment")
    return UpdateError(f"GitHub answered HTTP {e.code} for {url}")


def _network_error(e: Exception, url: str) -> UpdateError:
    if isinstance(e, urllib.error.HTTPError):
        return _http_error(e, url)
    host = urllib.parse.urlsplit(url).netloc
    if isinstance(e, urllib.error.URLError):
        return UpdateError(f"cannot reach {host}: {e.reason}")
    return UpdateError(f"download from {host} interrupted: {e}")


def github_json(url: str, *, timeout: float, opener=urllib.request.urlopen, token: str | None = None):
    try:
        with opener(_request(url, token=token), timeout=timeout) as response:
            data = response.read()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        raise _network_error(e, url) from e
    try:
        return json.loads(data)
    except ValueError as e:
        raise UpdateError(f"invalid answer of {url}: {e}") from e


def _api_url(api_url: str, repository: str, path: str) -> str:
    return f"{api_url.rstrip('/')}/repos/{repository}/{path}"


def resolve_ref(ref: str, *, repository: str, api_url: str, timeout: float,
                opener=urllib.request.urlopen, token: str | None = None, kind: str = KIND_REF) -> Target:
    """The commit a branch, a tag or a (short) sha of the repository points to."""
    url = _api_url(api_url, repository, f"commits/{urllib.parse.quote(ref, safe='/')}")
    try:
        data = github_json(url, timeout=timeout, opener=opener, token=token)
    except GithubNotFound:
        raise UpdateError(f"unknown ref {ref!r} in {repository}") from None
    sha = data.get('sha') if isinstance(data, dict) else None
    if not isinstance(sha, str) or not _SHA_RE.match(sha):
        raise UpdateError(f"no commit sha in the answer of {url}")
    date = None
    try:
        date = data['commit']['committer']['date']
    except (KeyError, TypeError):
        pass
    return Target(commit=sha, ref=ref, kind=kind, date=date if isinstance(date, str) else None)


def resolve_release(*, repository: str, api_url: str, timeout: float,
                    opener=urllib.request.urlopen, token: str | None = None) -> Target:
    """The commit of the latest published release of the repository."""
    url = _api_url(api_url, repository, "releases/latest")
    try:
        data = github_json(url, timeout=timeout, opener=opener, token=token)
    except GithubNotFound:
        raise UpdateError(f"no release published in {repository}: use --main or --ref") from None
    tag = data.get('tag_name') if isinstance(data, dict) else None
    if not isinstance(tag, str) or not tag:
        raise UpdateError(f"no tag name in the answer of {url}")
    return resolve_ref(tag, repository=repository, api_url=api_url, timeout=timeout, opener=opener,
                       token=token, kind=KIND_RELEASE)


def download_tarball(url: str, dest: Path, *, timeout: float, opener=urllib.request.urlopen) -> int:
    """Stream the tarball into *dest*; returns the number of bytes written."""
    written = 0
    try:
        with opener(_request(url, json_api=False), timeout=timeout) as response, open(dest, 'wb') as out:
            while True:
                chunk = response.read(DOWNLOAD_CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                written += len(chunk)
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        raise _network_error(e, url) from e
    if written == 0:
        raise UpdateError(f"empty download from {url}")
    return written


def extract_tarball(tar_path: Path, dest_dir: Path) -> tuple[Path, list[str], str | None]:
    """Extract the tarball into *dest_dir* (regular files and directories only, no path outside
    *dest_dir*) and return `(tree_root, skipped member names, commit of the PAX comment or None)`;
    *tree_root* is the single top-level directory of the archive."""
    skipped: list[str] = []

    def member_filter(member, path):
        parts = PurePosixPath(member.name).parts
        if not parts or member.name.startswith('/') or '..' in parts or not (member.isreg() or member.isdir()):
            skipped.append(member.name)
            return None
        if hasattr(tarfile, 'data_filter'):
            try:
                return tarfile.data_filter(member, path)
            except tarfile.FilterError:
                skipped.append(member.name)
                return None
        return member

    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(tar_path, 'r:gz') as tar:
            comment = tar.pax_headers.get('comment')
            tar.extractall(dest_dir, filter=member_filter)
    except (tarfile.TarError, OSError, EOFError) as e:
        raise UpdateError(f"cannot extract {tar_path.name}: {e}") from e
    entries = list(dest_dir.iterdir())
    if len(entries) != 1 or not entries[0].is_dir() or entries[0].is_symlink():
        raise UpdateError("unexpected layout of the downloaded archive: one top-level directory expected")
    pax_sha = comment.strip() if isinstance(comment, str) and _SHA_RE.match(comment.strip()) else None
    return entries[0], skipped, pax_sha


# --- installed state -------------------------------------------------------------------------

def state_path(main_dir: Path) -> Path:
    return main_dir / params.update_state_file_name


def read_state(main_dir: Path) -> UpdateState | None:
    path = state_path(main_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as e:
        raise UpdateError(f"cannot read {path}: {e}") from e
    if not isinstance(data, dict):
        raise UpdateError(f"cannot read {path}: not a JSON object")
    files = data.get(params.update_state_files) or []
    upstream = data.get(params.update_state_params_upstream) or {}
    return UpdateState(
        commit=data.get(params.update_state_commit),
        ref=data.get(params.update_state_ref),
        updated_at=data.get(params.update_state_updated_at),
        previous_commit=data.get(params.update_state_previous_commit),
        files=[f for f in files if isinstance(f, str)],
        params_upstream={k: v for k, v in upstream.items() if isinstance(k, str) and isinstance(v, str)},
    )


def write_state(main_dir: Path, state: UpdateState) -> Path:
    path = state_path(main_dir)
    data = {
        params.update_state_commit: state.commit,
        params.update_state_ref: state.ref,
        params.update_state_updated_at: state.updated_at,
        params.update_state_previous_commit: state.previous_commit,
        params.update_state_files: sorted(state.files),
        params.update_state_params_upstream: dict(sorted(state.params_upstream.items())),
    }
    tmp = path.with_name(path.name + '.tmp')
    try:
        tmp.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as e:
        raise UpdateError(f"cannot write {path}: {e}") from e
    return path


def _valid_sha(text: str) -> str | None:
    text = text.strip()
    return text if _SHA_RE.match(text) else None


def git_head(main_dir: Path) -> str | None:
    """The commit checked out in `<main_dir>/.git`, read from the files (no git needed)."""
    git_dir = main_dir / '.git'
    try:
        head = (git_dir / 'HEAD').read_text().strip()
    except OSError:
        return None
    if not head.startswith('ref: '):
        return _valid_sha(head)
    ref = head[len('ref: '):].strip()
    try:
        return _valid_sha((git_dir / ref).read_text())
    except OSError:
        pass
    try:
        for line in (git_dir / 'packed-refs').read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and not line.startswith(('#', '^')) and parts[1] == ref:
                return _valid_sha(parts[0])
    except OSError:
        pass
    return None


def _git(main_dir: Path, *args: str) -> str | None:
    """Output of a git command in *main_dir*, None when git or the repository is not usable."""
    if not (main_dir / '.git').exists() or shutil.which('git') is None:
        return None
    try:
        result = subprocess.run(['git', '-C', str(main_dir), *args], capture_output=True, text=True,
                                timeout=120, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def git_manifest(main_dir: Path) -> list[str] | None:
    """The files tracked by the git index of the installed tree (the manifest of a tree installed by
    `git clone` before the first `sre update`), or None."""
    out = _git(main_dir, 'ls-files', '-z')
    if out is None:
        return None
    return sorted(p for p in out.split('\0') if p and include_member(p))


def git_show_params(main_dir: Path) -> str | None:
    """The pristine params.py of the checked-out commit, or None."""
    return _git(main_dir, 'show', f'HEAD:{PARAMS_REL_PATH}')


def installed_manifest(main_dir: Path, state: UpdateState | None) -> tuple[list[str] | None, str]:
    """`(manifest, source)` with *source* 'state', 'git' or 'none' (no deletion possible)."""
    if state is not None and state.files:
        return list(state.files), 'state'
    manifest = git_manifest(main_dir)
    if manifest is not None:
        return manifest, 'git'
    return None, 'none'


# --- install plan ------------------------------------------------------------------------------

def _safe_rel(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    return bool(parts) and not rel.startswith('/') and '..' not in parts


def include_member(rel: str) -> bool:
    """Whether a file of the repository, by its relative path, is installed by `sre update`."""
    if not _safe_rel(rel):
        return False
    parts = PurePosixPath(rel).parts
    if PYCACHE_DIR in parts or rel.endswith(('.pyc', '.pyo')):
        return False
    if rel == PARAMS_REL_PATH or rel in PROTECTED_FILES or any(rel.startswith(d + '/') for d in PROTECTED_DIRS):
        return False
    if parts[0] in PACKAGING_DIRS:
        return False
    if parts[0] in (params.update_state_file_name, params.update_lock_file_name) \
            or parts[0].startswith(params.update_tmp_prefix) or params.update_params_backup_suffix in parts[-1]:
        return False
    if parts[0] == LAB_DIR_NAME:
        return len(parts) > 2 and parts[1] in params.update_lab_subdirs
    return True


def _digest(f) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: f.read(DOWNLOAD_CHUNK), b''):
        digest.update(chunk)
    return digest.hexdigest()


def file_digest(path: Path) -> str:
    with open(path, 'rb') as f:
        return _digest(f)


# --- the installed tree, by descriptors --------------------------------------------------------
#
# `lab/` and `lib/` belong to the sre user, whose rights the code of a lab has, and `sre update`
# runs as root: no name under them is a thing root can rely on, any of them may be a link, or
# become one between two calls.  So the installed tree is reached from a descriptor of
# `main_sre_dir` (root's), one component at a time; under `lab/` and `lib/` no link is followed,
# and what is done to an entry is done through a descriptor: of the directory that holds it, or of
# the entry itself.  In root's own trees a link is root's, and is followed as it always was.

_NO_TTY = getattr(os, 'O_NOCTTY', 0)
#: a directory of root's own trees
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK | _NO_TTY
#: a directory of `lab/` or `lib/`: never a link put in its place
_DIRECTORY_OF_THE_ACCOUNT = _DIRECTORY | os.O_NOFOLLOW

A_LINK = "a symbolic link"
A_FILE = "a file"
SOMETHING_ELSE = "neither a directory nor a file"
BLOCKED = ("sre update follows no link under lab/ and lib/, and these entries are where the new "
           "version has a directory:")
BLOCKED_END = "remove them and run sre update again (nothing was stopped, nothing was changed)"


class InTheWay(OSError):
    """An entry of the installed tree that is there where a directory is needed, and is none the
    update may enter: `rel` is its path in the tree, `what` says what it is."""

    def __init__(self, rel: str, what: str):
        super().__init__(errno.ENOTDIR, f"{what} is in the way", rel)
        self.rel = rel
        self.what = what


def is_private(rel: str) -> bool:
    """Whether the relative path *rel* is in `lab/` or `lib/`, the trees of the sre user."""
    parts = PurePosixPath(rel).parts
    return bool(parts) and parts[0] in PRIVATE_TOP_DIRS


def blocked_message(blocked: list[tuple[str, str]]) -> str:
    """What the command says when it refuses a tree with entries in the way."""
    return '\n'.join([BLOCKED] + [f"  {rel}: {what}" for rel, what in blocked] + [BLOCKED_END])


@contextlib.contextmanager
def _tree(main_dir: Path):
    """A descriptor of the top of a tree, whose own name is root's."""
    try:
        fd = os.open(main_dir, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise UpdateError(f"cannot open {main_dir}: {e}") from e
    try:
        yield fd
    finally:
        os.close(fd)


def _what_is(dir_fd: int, name: str) -> str | None:
    """What the entry *name* of the directory *dir_fd* is, in words; None for a directory and for
    a name that is not there."""
    try:
        mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
    except OSError:
        return None
    if stat.S_ISDIR(mode):
        return None
    if stat.S_ISLNK(mode):
        return A_LINK
    return A_FILE if stat.S_ISREG(mode) else SOMETHING_ELSE


def _reach(top_fd: int, rel_dir: str, make=None) -> int:
    """A descriptor of the directory *rel_dir* of the tree whose top is the directory *top_fd*
    (`''`: the top itself), for the caller to close.  It is reached one component at a time;
    under `lab/` and `lib/` no link is followed, `lab` and `lib` themselves included.

    A component that is not there: `FileNotFoundError`, or what *make(parent_fd, name, relative
    path)* returns, the descriptor of the directory it made.  A component that is there and is
    no directory (under `lab/` and `lib/`: also a link to one): :class:`InTheWay`."""
    parts = PurePosixPath(rel_dir).parts
    if any(part in ('/', '.', '..') for part in parts):
        raise OSError(errno.EINVAL, "not a path of the tree", rel_dir)
    flags = _DIRECTORY_OF_THE_ACCOUNT if is_private(rel_dir) else _DIRECTORY
    fd = os.dup(top_fd)
    try:
        for depth, part in enumerate(parts, 1):
            try:
                below = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if make is None:
                    raise
                below = make(fd, part, '/'.join(parts[:depth]))
            except OSError:
                what = _what_is(fd, part)
                if what is None:
                    raise
                raise InTheWay('/'.join(parts[:depth]), what) from None
            os.close(fd)
            fd = below
    except BaseException:
        os.close(fd)
        raise
    return fd


def _same_content(dir_fd: int, name: str, src: Path) -> bool:
    """Whether the regular file *name* of the directory *dir_fd* has the content of *src*.  It is
    opened without following a link and without waiting: what is no longer a regular file by
    then (somebody put something else under the name) is no file with that content."""
    try:
        fd = project_files.open_file(name, dir_fd)
    except OSError:
        return False
    with os.fdopen(fd, 'rb') as f:
        return os.fstat(f.fileno()).st_size == src.stat().st_size and _digest(f) == file_digest(src)


_NEW, _UNCHANGED, _CHANGED = 'new', 'unchanged', 'changed'


def _state_of(top_fd: int, rel: str, src: Path, blocked: list[tuple[str, str]]) -> str:
    """What installing *src* as *rel* does to the installed tree: `_NEW` (nothing there, or a
    link, which the new file replaces), `_UNCHANGED` (the same content) or `_CHANGED`.  Under
    `lab/` and `lib/`, what is in the way of one of its directories is added to *blocked*."""
    parent_rel, name = posixpath.split(rel)
    try:
        parent = _reach(top_fd, parent_rel)
    except InTheWay as e:
        if is_private(rel) and (e.rel, e.what) not in blocked:
            blocked.append((e.rel, e.what))
        return _NEW
    except OSError:
        return _NEW
    try:
        mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        if stat.S_ISLNK(mode):
            return _NEW
        return _UNCHANGED if stat.S_ISREG(mode) and _same_content(parent, name, src) else _CHANGED
    except FileNotFoundError:
        return _NEW
    except OSError:
        return _CHANGED
    finally:
        os.close(parent)


def _is_installed_file(top_fd: int, rel: str) -> bool:
    """Whether *rel* is a regular file of the installed tree (under `lab/` and `lib/`: reached
    without following a link; what a link names is no file of the tree)."""
    parent_rel, name = posixpath.split(rel)
    try:
        parent = _reach(top_fd, parent_rel)
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode)
    except OSError:
        return False
    finally:
        os.close(parent)


def plan_install(tree_root: Path, main_dir: Path, manifest: list[str] | None) -> InstallPlan:
    """What the files of the extracted tree *tree_root* do to the installed tree *main_dir*.
    *manifest* lists the files a previous update (or the git index) installed: those absent from
    the new tree are deleted; None means no deletion.  `plan.blocked`: what the sre user's trees
    hold in the way of a directory of the new version (the command then refuses to go on)."""
    plan = InstallPlan()
    tree_files: set[str] = set()
    with _tree(main_dir) as top:
        for dirpath, dirnames, filenames in os.walk(tree_root):
            dirnames[:] = sorted(d for d in dirnames if d != PYCACHE_DIR)
            for name in sorted(filenames):
                src = Path(dirpath) / name
                rel = src.relative_to(tree_root).as_posix()
                if src.is_symlink() or not src.is_file():
                    plan.skipped.append(rel)
                    continue
                if rel == PARAMS_REL_PATH:
                    plan.params_src = src
                    continue
                if not include_member(rel):
                    plan.skipped.append(rel)
                    continue
                tree_files.add(rel)
                plan.to_install.append(rel)
                state = _state_of(top, rel, src, plan.blocked)
                (plan.new if state == _NEW else plan.unchanged if state == _UNCHANGED else plan.changed).append(rel)
        if plan.params_src is None:
            raise UpdateError(f"{PARAMS_REL_PATH} is missing from the downloaded tree")
        for rel in sorted(set(manifest or [])):
            if rel in tree_files or not include_member(rel):
                continue
            if _is_installed_file(top, rel):
                plan.to_delete.append(rel)
    plan.manifest = sorted(tree_files | {PARAMS_REL_PATH})
    return plan


# --- params.py ---------------------------------------------------------------------------------

def extract_params(text: str, functions: tuple[str, ...] | None = None) -> dict[str, ParamValue]:
    """The top-level `name = value` / `name: T = value` statements of a params.py text, in file
    order, and the top-level `def` of the names in *functions* (None:
    `params.update_params_functions`: the functions a site may write again, kept like values).
    Names starting with `_`, tuple and chained targets, the other functions, and whatever sits
    inside an `if`, a class or a function are not parameters."""
    if functions is None:
        functions = params.update_params_functions
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError) as e:
        raise UpdateError(f"cannot parse params.py: {e}") from e
    lines = text.splitlines(keepends=True)
    spans = [(_first_line(node), node.end_lineno) for node in tree.body]
    result: dict[str, ParamValue] = {}
    for node in tree.body:
        function = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in functions
        if function:
            name = node.name
        elif isinstance(node, ast.Assign):
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                continue
            name = node.targets[0].id
        elif isinstance(node, ast.AnnAssign):
            if not isinstance(node.target, ast.Name) or node.value is None:
                continue
            name = node.target.id
        else:
            continue
        if name.startswith('_'):
            continue
        first = _first_line(node)
        shared = sum(1 for (a, b) in spans if a <= node.end_lineno and b >= first) > 1
        source = ''.join(lines[first - 1:node.end_lineno])
        if not source.endswith('\n'):
            source += '\n'
        result[name] = ParamValue(name=name, source=source, value_repr=ast.unparse(node if function else node.value),
                                  lineno=first, end_lineno=node.end_lineno, keepable=not shared, function=function)
    return result


def _first_line(node: ast.stmt) -> int:
    """The first line of a top-level statement: that of its first decorator for a function."""
    return min([node.lineno] + [d.lineno for d in getattr(node, 'decorator_list', ())])


def params_values(text: str) -> dict[str, str]:
    """`{name: value_repr}` of a params.py text (what the state file records as upstream values)."""
    return {name: pv.value_repr for name, pv in extract_params(text).items()}


def diff_params(old_text: str, new_text: str, *, follow_new: tuple[str, ...] = (),
                upstream: dict[str, str] | None = None) -> ParamsDiff:
    """Compare the installed params.py (*old_text*) with the new one.  *upstream* holds the
    pristine values of the installed version when known: a differing parameter then comes from
    upstream (installed value = recorded upstream value), from the site (new value = recorded
    upstream value) or is a conflict; without it every difference is a conflict."""
    old = extract_params(old_text)
    new = extract_params(new_text)
    diff = ParamsDiff()
    for name, nv in new.items():
        ov = old.get(name)
        if ov is None:
            diff.added.append(nv)
            continue
        if ov.value_repr == nv.value_repr:
            diff.unchanged.append(name)
            continue
        if name in follow_new:
            diff.follow_new.append((ov, nv))
            continue
        diff.changed.append((ov, nv))
        if upstream is None or name not in upstream:
            origin = ORIGIN_CONFLICT
        elif upstream[name] == ov.value_repr:
            origin = ORIGIN_UPSTREAM
        elif upstream[name] == nv.value_repr:
            origin = ORIGIN_SITE
        else:
            origin = ORIGIN_CONFLICT
        diff.origin[name] = origin
    for name, ov in old.items():
        if name not in new:
            diff.dropped.append(ov)
    return diff


def merge_params(new_text: str, old_text: str, keep: set[str]) -> str:
    """The new params.py text with the statements of the names in *keep* replaced by their
    installed lines (bottom-up, so the line numbers stay valid)."""
    old = extract_params(old_text)
    new = extract_params(new_text)
    lines = new_text.splitlines(keepends=True)
    for name in sorted(keep, key=lambda n: new[n].lineno if n in new else 0, reverse=True):
        if name not in old or name not in new:
            raise UpdateError(f"{name}: not a parameter of both files")
        if not (old[name].keepable and new[name].keepable):
            raise UpdateError(f"{name}: its statement shares a line with another one, it cannot be kept")
        lines[new[name].lineno - 1:new[name].end_lineno] = [old[name].source]
    merged = ''.join(lines)
    check = extract_params(merged)
    for name in keep:
        if name not in check or check[name].value_repr != old[name].value_repr:
            raise UpdateError(f"{name}: the merged params.py does not hold the installed value")
    return merged


def check_params(text: str, path: Path) -> None:
    """The merged params.py must compile and run (a kept value may name something upstream
    dropped); params.py only computes values at import time, so running it has no effect."""
    try:
        code = compile(text, str(path), 'exec')
    except (SyntaxError, ValueError) as e:
        raise UpdateError(f"the merged params.py does not compile: {e}") from e
    namespace = {'__name__': 'sre_params_check', '__file__': str(path)}
    try:
        exec(code, namespace)
    except Exception as e:
        raise UpdateError(f"the merged params.py does not run: {type(e).__name__}: {e}") from e


# --- install -----------------------------------------------------------------------------------

def tree_is_writable(main_dir: Path) -> bool:
    """A probe file, not `os.access()`: as root the latter says yes on a read-only mount."""
    try:
        with tempfile.NamedTemporaryFile(dir=main_dir, prefix=params.update_tmp_prefix):
            pass
        with tempfile.NamedTemporaryFile(dir=main_dir / 'src' / 'SRE', prefix=params.update_tmp_prefix):
            pass
    except OSError:
        return False
    return True


def check_free_space(main_dir: Path) -> None:
    try:
        free = shutil.disk_usage(main_dir).free
    except OSError:
        return
    if free < MIN_FREE_BYTES:
        raise UpdateError(f"not enough free space in {main_dir}: {free // (1024 * 1024)} MB left, "
                          f"{MIN_FREE_BYTES // (1024 * 1024)} MB needed")


def acquire_lock(main_dir: Path) -> int:
    """Exclusive lock of `params.update_lock_file_name`; returns the fd to pass to `release_lock()`."""
    path = main_dir / params.update_lock_file_name
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as e:
        raise UpdateError(f"cannot create {path}: {e}") from e
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise UpdateError("another sre update is running") from None
    return fd


def release_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def remove_stale_tmp_dirs(main_dir: Path) -> list[str]:
    """Remove the temporary directories of interrupted updates; returns their names."""
    removed = []
    for entry in sorted(main_dir.iterdir()):
        if entry.name.startswith(params.update_tmp_prefix) and entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
            removed.append(entry.name)
    return removed


def backup_params(installed: Path, now: datetime) -> Path:
    backup = installed.with_name(f"{installed.name}{params.update_params_backup_suffix}{now:%Y%m%d-%H%M%S}")
    try:
        shutil.copy2(installed, backup)
    except OSError as e:
        raise UpdateError(f"cannot write {backup}: {e}") from e
    return backup


def owner_and_mode(rel: str, is_dir: bool, executable: bool, sre_uid: int, sre_gid: int) -> tuple[tuple[int, int], int]:
    """`((uid, gid), mode)` of the path *rel* of the tree, what `scripts/install.sh` gives it:
    root, world-readable (`a+rX,go-w`), except under lab/ and lib/: the sre user, nothing for the
    others."""
    executable = is_dir or executable
    if is_private(rel):
        return (sre_uid, sre_gid), (0o750 if executable else 0o640)
    return (0, 0), (0o755 if executable else 0o644)


def _give(fd: int, owner: tuple[int, int], mode: int) -> None:
    """The owner and the mode of what the descriptor *fd* is open on: never of a name."""
    os.fchown(fd, owner[0], owner[1])
    os.fchmod(fd, mode)


def _install(source_fd: int, top_fd: int, rel: str, ids: tuple[int, int], give, created: list[str]) -> None:
    """Move the file *rel* of the extracted tree *source_fd* (a directory of root's alone) to the
    same place of the installed tree *top_fd*.  It gets its owner and its mode before it moves,
    through a descriptor of it: once it is under `lab/` or `lib/` its name is the sre user's to
    change, and nothing is done to that name."""
    def made(parent_fd: int, name: str, rel_dir: str) -> int:
        owner, mode = owner_and_mode(rel_dir, True, True, *ids)
        fd = project_files.make_directory(parent_fd, name, mode)
        try:
            give(fd, owner, mode)
        except BaseException:
            os.close(fd)
            raise
        created.append(rel_dir)
        return fd

    parent_rel, name = posixpath.split(rel)
    with contextlib.ExitStack() as stack:
        source_parent = _reach(source_fd, parent_rel)
        stack.callback(os.close, source_parent)
        fd = project_files.open_file(name, source_parent)
        stack.callback(os.close, fd)
        parent = _reach(top_fd, parent_rel, make=made)
        stack.callback(os.close, parent)
        try:
            in_place = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        except FileNotFoundError:
            in_place = 0
        if stat.S_ISDIR(in_place):
            raise UpdateError(f"cannot install {rel}: a directory is in the way")
        owner, mode = owner_and_mode(rel, False, bool(os.fstat(fd).st_mode & 0o111), *ids)
        give(fd, owner, mode)
        os.replace(name, name, src_dir_fd=source_parent, dst_dir_fd=parent)


def apply_plan(plan: InstallPlan, tree_root: Path, main_dir: Path, merged_params: str, *,
               sre_uid: int, sre_gid: int, give=None) -> tuple[list[str], list[str]]:
    """Move the files of the plan into place (`os.replace`, same filesystem), the merged params.py
    last, each with the owner and the mode of :func:`owner_and_mode`, like the directories made
    for them; returns `(written, created directories)` as relative paths.

    Everything is reached by descriptors, and under lab/ and lib/ no link is followed: a link
    found there where a directory is needed ends the update.  *give(fd, (uid, gid), mode)* sets
    an owner and a mode (the tests replace it: only root gives a file away)."""
    give = give or _give
    written: list[str] = []
    created: list[str] = []
    try:
        (tree_root / PARAMS_REL_PATH).write_text(merged_params, encoding='utf-8')
    except OSError as e:
        raise UpdateError(f"cannot install {PARAMS_REL_PATH}: {e}") from e
    with _tree(tree_root) as source, _tree(main_dir) as top:
        for rel in list(plan.to_install) + [PARAMS_REL_PATH]:
            try:
                _install(source, top, rel, (sre_uid, sre_gid), give, created)
            except InTheWay as e:
                raise UpdateError(f"cannot install {rel}: {e.rel} is {e.what}"
                                  + (" (no link is followed under lab/ and lib/)" if is_private(rel) else '')) from e
            except OSError as e:
                raise UpdateError(f"cannot install {rel}: {e}") from e
            written.append(rel)
    return written, created


def _prune_empty_dirs(top_fd: int, parents: set[str]) -> list[str]:
    """Remove the directories of *parents* (relative paths), and their parents, that are empty;
    returns their relative paths.  A name that is no directory (a link) is left."""
    removed = []
    for parent in sorted(parents, key=lambda p: len(PurePosixPath(p).parts), reverse=True):
        parts = list(PurePosixPath(parent).parts)
        while parts:
            try:
                holder = _reach(top_fd, '/'.join(parts[:-1]))
            except OSError:
                break
            try:
                os.rmdir(parts[-1], dir_fd=holder)
            except OSError:
                break
            finally:
                os.close(holder)
            removed.append('/'.join(parts))
            parts.pop()
    return removed


def delete_files(main_dir: Path, rel_paths: list[str]) -> list[str]:
    """Unlink the files (relative paths), prune the directories left empty; returns what was
    removed.  A file is reached like any other (:func:`_reach`): one whose directory is not there,
    or is behind a link of lab/ or lib/, is no file of the tree and is left."""
    removed = []
    parents: set[str] = set()
    with _tree(main_dir) as top:
        for rel in rel_paths:
            parent_rel, name = posixpath.split(rel)
            try:
                parent = _reach(top, parent_rel)
            except (FileNotFoundError, InTheWay):
                continue
            except OSError as e:
                raise UpdateError(f"cannot delete {rel}: {e}") from e
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                continue
            except OSError as e:
                raise UpdateError(f"cannot delete {rel}: {e}") from e
            finally:
                os.close(parent)
            removed.append(rel)
            if parent_rel:
                parents.add(parent_rel)
        removed.extend(_prune_empty_dirs(top, parents))
    return removed


def clean_pycache(main_dir: Path, subdirs: tuple[str, ...] = PYCACHE_SUBDIRS) -> list[str]:
    """Remove every `__pycache__` of the directories *subdirs* of the tree; returns their relative
    paths.  The trees are walked by descriptors (`project_files.walk`: no link entered), and a
    `__pycache__` that is a link is removed itself, never what it names."""
    removed = []
    with _tree(main_dir) as top:
        for sub in subdirs:
            try:
                base = _reach(top, sub)
            except OSError:
                continue
            try:
                for relative, directories, others, dir_fd in project_files.walk(base):
                    for entries in (directories, others):
                        for entry in [e for e in entries if e[0] == PYCACHE_DIR]:
                            entries.remove(entry)
                            if not (stat.S_ISDIR(entry[1].st_mode) or stat.S_ISLNK(entry[1].st_mode)):
                                continue
                            shown = posixpath.join(sub, relative, PYCACHE_DIR)
                            errors: list[str] = []
                            project_files.remove_entry(dir_fd, PYCACHE_DIR, shown, errors)
                            if not errors:
                                removed.append(shown)
            finally:
                os.close(base)
    return removed


def compile_check(src_dir: Path) -> None:
    """The new code must byte-compile with the interpreter of the venv."""
    if not compileall.compile_dir(str(src_dir), quiet=1, force=True):
        raise UpdateError(f"the new code of {src_dir.name}/ does not compile with this Python")


# --- hints -------------------------------------------------------------------------------------

def makefile_venv_blocks(text: str) -> str:
    """The `venv` recipe and the `PKG_RESOURCES_STUB` block of a Makefile, comment lines removed:
    what has to be the same for the installed venv to still fit."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r'^venv\s*:', line):
            out.append(line.strip())
            i += 1
            while i < len(lines) and (lines[i].startswith('\t') or not lines[i].strip()):
                stripped = lines[i].strip()
                if stripped and not stripped.startswith('#'):
                    out.append(stripped)
                i += 1
            continue
        if re.match(r'^define\s+PKG_RESOURCES_STUB\b', line):
            while i < len(lines) and not lines[i].startswith('endef'):
                stripped = lines[i].strip()
                if stripped and not stripped.startswith('#'):
                    out.append(stripped)
                i += 1
            continue
        i += 1
    return '\n'.join(out)


def vde_switch_recipe(text: str) -> str:
    """What the switch of the Podman engine is built from, in the text of its build script: the
    pinned source, its checksum, the size of a frame, and the commands of the build (the lines
    from the making of the build directory to the search of the program built; neither the
    comments nor what reports a failure).  A program built with another recipe has to be built
    again (`make vde-switch FORCE=1`)."""
    pinned = re.findall(r'^: "\$\{(VDE_COMMIT|VDE_SHA256|VDE_FRAME_DATA):=([^}]*)\}"', text, re.M)
    build, inside = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('mkdir "$src/build"'):
            inside = True
        elif inside and stripped.startswith('built='):
            break
        elif inside and stripped and not stripped.startswith(('#', '||')):
            build.append(stripped)
    return '\n'.join([f'{name}={value}' for name, value in pinned] + build)


def vde_switch_recipe_changed(main_dir: Path, tree: Path) -> bool:
    """Whether the installed switch program (when there is one) was built by another recipe than
    the one of the new tree."""
    if not (main_dir / VDE_SWITCH_REL_PATH).is_file():
        return False

    def recipe(base: Path) -> str:
        try:
            return vde_switch_recipe((base / VDE_SWITCH_SCRIPT_REL_PATH).read_text(encoding='utf-8'))
        except OSError:
            return ''
    return recipe(main_dir) != recipe(tree)


def cable_to_build(main_dir: Path, tree: Path) -> bool:
    """Whether the cable program of the Podman engine has to be built (`make sre-cable`): the
    installed one comes from another source than the one of the new tree, or this host runs the
    engine (its switch program was built here) and never had one."""
    if not (main_dir / CABLE_REL_PATH).is_file():
        return (main_dir / VDE_SWITCH_REL_PATH).is_file() and (tree / CABLE_SOURCE_REL_PATH).is_file()

    def source(base: Path) -> bytes:
        try:
            return (base / CABLE_SOURCE_REL_PATH).read_bytes()
        except OSError:
            return b''
    return source(main_dir) != source(tree)


def changed_system_templates(plan: InstallPlan) -> list[str]:
    prefix = params.update_system_templates_dir.rstrip('/') + '/'
    return sorted(rel for rel in plan.changed + plan.new if rel.startswith(prefix))


def ask_yes_no(prompt: str, default: bool, *, input_fn=input) -> bool:
    """`y`/`n` question on the terminal (`y*` and `n*` accepted, Enter and EOF give *default*)."""
    suffix = ' [Y/n] ' if default else ' [y/N] '
    while True:
        try:
            answer = input_fn(prompt + suffix).strip().lower()
        except EOFError:
            print()
            return default
        if not answer:
            return default
        if answer.startswith('y'):
            return True
        if answer.startswith('n'):
            return False
        print("please answer y or n")
