"""Helpers of the Linux administration labs (``lab/sre/_DRAFT_misc/linux-*.py``).

State side:

- :func:`tree_entry` / :func:`install_tree`: build many files at once on a machine (directories,
  files with a content or a size, gzip files, symbolic and hard links, owners, modes, ages) from one
  JSON specification run by :data:`TREE_BUILDER` (a stdlib Python script copied once per machine);
  a directory's own date is set after its content, so ``find -mtime`` / ``ls -t`` see the dates of the
  specification.

Grade side (command builders and pure parsers, every command on one line, ``; true`` where a missing
path is an expected answer):

- :func:`stat_cmd` (absolute paths) / :func:`tree_cmd` (a tree, relative paths) → :func:`parse_snapshot`
  → ``{path: FileInfo}`` (type, mode, owner, group, size, mtime, inode, links, link target, sha256);
- :func:`getent_cmd` → :func:`parse_passwd` / :func:`parse_group` / :func:`parse_shadow`;
  :func:`groups_cmd` → :func:`parse_groups` (``id -nG``: the primary group included);
- :func:`access_cmd` (``test -r/-w/-x`` run as a user through ``runuser``) → :func:`parse_access`;
  :func:`run_as_cmd`;
- :func:`systemctl_show_cmd` → :func:`parse_systemctl_show`; :func:`ps_cmd` → :func:`parse_ps`;
- :func:`marked_cmd` / :func:`parse_marked`: several commands in one test, each output behind a marker
  line with its exit status;
- :func:`norm` / :func:`same`: compare a typed form answer with the expected one.

Login of the students (every lab of the group): :data:`LOGIN_SHELL`, the ``"shell"`` of a machine whose terminal
asks for a login (``admin`` / ``admin``, an account of the images that may use ``sudo``), and
:func:`lock_root_password`, so that ``sudo`` is the only way to root.
"""

import json
import re
import shlex
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import PurePosixPath
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0

# A login prompt instead of a root shell.  env -u HOME: login -p (util-linux 2.41) keeps the HOME=/root of
# `sre connect` otherwise
LOGIN_SHELL = r"/usr/bin/env -u HOME /sbin/agetty -o '-p -- \u' --noclear - linux"
ADMIN = "admin"

TREE_BUILDER_PATH = "/usr/local/sbin/sre_tree_builder.py"
TREE_SPEC_DIR = "/var/lib/sre_tree_specs"

# The builder runs in the machine with its own python3 (stdlib only).
TREE_BUILDER = r'''#!/usr/bin/env python3
"""Build the entries of a JSON specification (lib/sysadmin.py): python3 sre_tree_builder.py SPEC."""
import grp
import gzip
import json
import os
import pwd
import sys
import time


def ids(owner, group):
    """Names, or numbers written "#1234" (an owner without account)."""
    def uid_of(name):
        return int(name[1:]) if name.startswith("#") else pwd.getpwnam(name).pw_uid

    def gid_of(name):
        return int(name[1:]) if name.startswith("#") else grp.getgrnam(name).gr_gid
    uid = uid_of(owner) if owner else 0
    if group:
        gid = gid_of(group)
    elif owner:
        gid = int(owner[1:]) if owner.startswith("#") else pwd.getpwnam(owner).pw_gid
    else:
        gid = 0
    return uid, gid


def parent(path):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, mode=0o755, exist_ok=True)


def remove(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)


def main(spec_path):
    with open(spec_path) as f:
        entries = json.load(f)
    now = time.time()
    dated_dirs = []
    for e in entries:
        path, kind = e["path"], e.get("kind", "file")
        parent(path)
        if kind == "dir":
            os.makedirs(path, exist_ok=True)
        elif kind == "symlink":
            remove(path)
            os.symlink(e["target"], path)
        elif kind == "hardlink":
            remove(path)
            os.link(e["target"], path)
        else:
            data = e.get("content", "").encode()
            if e.get("gzip"):
                data = gzip.compress(data, mtime=0)
            remove(path)
            with open(path, "wb") as f:
                f.write(data)
                size = e.get("size")
                if size is not None and size > len(data):
                    if e.get("sparse"):
                        f.truncate(size)
                    else:
                        block = b"\0" * 65536
                        left = size - len(data)
                        while left > 0:
                            f.write(block[:min(left, len(block))])
                            left -= min(left, len(block))
        if kind != "symlink" and kind != "hardlink" and e.get("mode") is not None:
            os.chmod(path, e["mode"])
        if kind != "hardlink" and (e.get("owner") or e.get("group")):
            uid, gid = ids(e.get("owner"), e.get("group"))
            os.lchown(path, uid, gid)
            if kind != "symlink" and e.get("mode") is not None:
                os.chmod(path, e["mode"])  # chown clears the set-id bits
        stamp = e.get("mtime")
        if stamp is None and e.get("age_days") is not None:
            stamp = now - float(e["age_days"]) * 86400
        if stamp is not None:
            if kind == "dir":
                dated_dirs.append((path, stamp))
            else:
                os.utime(path, (stamp, stamp), follow_symlinks=False)
    for path, stamp in reversed(dated_dirs):
        os.utime(path, (stamp, stamp), follow_symlinks=False)


if __name__ == "__main__":
    main(sys.argv[1])
'''


def lock_root_password(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Close the login of root by password (its password in the images is ``root``).  The password only, never the
    account (``chage -E``, ``usermod -e``): an expired account would stop the cron jobs of root too."""
    net_scheme.cmd(machine, "passwd -l root", step=step)


def tree_entry(path: str, kind: str = "file", *, content: Optional[str] = None, size: Optional[int] = None,
               sparse: bool = False, gzip: bool = False, mode: Optional[int] = None, owner: Optional[str] = None,
               group: Optional[str] = None, age_days: Optional[float] = None, mtime: Optional[float] = None,
               target: Optional[str] = None) -> dict:
    """One entry of a tree specification: *kind* ``file`` (``content`` then zeros up to ``size``,
    ``sparse`` to leave the rest unallocated, ``gzip`` to store the content compressed), ``dir``,
    ``symlink`` / ``hardlink`` (``target``); ``owner`` / ``group`` names or numbers written ``#1234``
    (the group defaults to the owner's primary group), ``mode`` an int, ``age_days`` before the build (or ``mtime``, epoch)."""
    if kind not in ("file", "dir", "symlink", "hardlink"):
        raise ValueError(f"unknown kind {kind!r}")
    if kind in ("symlink", "hardlink") and not target:
        raise ValueError(f"{kind} {path} needs a target")
    if not str(path).startswith("/"):
        raise ValueError(f"{path!r} is not absolute")
    entry = {"path": str(path), "kind": kind}
    for key, value in (("content", content), ("size", size), ("mode", mode), ("owner", owner), ("group", group),
                       ("age_days", age_days), ("mtime", mtime), ("target", target)):
        if value is not None:
            entry[key] = value
    if sparse:
        entry["sparse"] = True
    if gzip:
        entry["gzip"] = True
    return entry


def install_tree(net_scheme: NetScheme0, machine: str, entries: Sequence[dict], name: str = "tree",
                 step: int = 1) -> None:
    """Copy :data:`TREE_BUILDER` and the specification *entries* (named *name*) to *machine*, build
    them, then remove the specification (it holds the answers)."""
    spec = f"{TREE_SPEC_DIR}/{name}.json"
    net_scheme.file(machine, TREE_BUILDER_PATH, TREE_BUILDER, permissions=0o755, step=step)
    net_scheme.file(machine, spec, json.dumps(list(entries)), permissions=0o600, step=step)
    net_scheme.cmd(machine, f"python3 {TREE_BUILDER_PATH} {spec} && rm -f {spec}", step=step)


# ---------------------------------------------------------------------------
# file snapshots
# ---------------------------------------------------------------------------

SHA_MARK = "===SRE-SHA256"
_FIND_FMT = r"%y\t%m\t%u\t%g\t%s\t%T@\t%i\t%n\t%l\t%p\n"


@dataclass(frozen=True)
class FileInfo:
    kind: str           # find's %y: f d l p s c b
    mode: int           # permission bits, set-id and sticky included
    owner: str
    group: str
    size: int
    mtime: float
    inode: int
    links: int
    target: str = ""    # a symbolic link's target
    sha256: Optional[str] = None

    @property
    def is_file(self) -> bool:
        return self.kind == "f"

    @property
    def is_dir(self) -> bool:
        return self.kind == "d"

    @property
    def is_link(self) -> bool:
        return self.kind == "l"


def _quote_all(paths: Iterable[str]) -> str:
    return " ".join(shlex.quote(str(p)) for p in paths)


def stat_cmd(paths: Sequence[str], hashes: bool = False) -> str:
    """The snapshot of *paths* themselves (absolute keys; a symbolic link is described, not
    followed; a missing path is simply absent)."""
    if not paths:
        raise ValueError("no path")
    quoted = _quote_all(paths)
    cmd = f"find {quoted} -maxdepth 0 -printf '{_FIND_FMT}' 2>/dev/null"
    if hashes:
        cmd += f"; echo {SHA_MARK}; find {quoted} -maxdepth 0 -type f -exec sha256sum {{}} + 2>/dev/null"
    return cmd + "; true"


def tree_cmd(root: str, hashes: bool = True, max_depth: Optional[int] = None) -> str:
    """The snapshot of everything below *root* (keys relative to *root*, without ``./``)."""
    depth = f" -maxdepth {int(max_depth)}" if max_depth is not None else ""
    cmd = f"cd {shlex.quote(root)} 2>/dev/null && {{ find . -mindepth 1{depth} -printf '{_FIND_FMT}'"
    if hashes:
        cmd += f"; echo {SHA_MARK}; find . -mindepth 1{depth} -type f -exec sha256sum {{}} +"
    return cmd + "; }; true"


def _relative(path: str) -> str:
    return path[2:] if path.startswith("./") else path


def parse_snapshot(output: Optional[str]) -> Dict[str, FileInfo]:
    """``{path: FileInfo}`` from the output of :func:`stat_cmd` / :func:`tree_cmd`."""
    infos: Dict[str, FileInfo] = {}
    hashes: Dict[str, str] = {}
    in_hashes = False
    for line in (output or "").splitlines():
        if line == SHA_MARK:
            in_hashes = True
            continue
        if in_hashes:
            m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
            if m:
                hashes[_relative(m.group(2))] = m.group(1)
            continue
        parts = line.split("\t", 9)
        if len(parts) != 10:
            continue
        kind, mode, owner, group, size, mtime, inode, links, target, path = parts
        try:
            infos[_relative(path)] = FileInfo(kind=kind, mode=int(mode, 8), owner=owner, group=group,
                                              size=int(size), mtime=float(mtime), inode=int(inode),
                                              links=int(links), target=target)
        except ValueError:
            continue
    for path, digest in hashes.items():
        if path in infos:
            infos[path] = replace(infos[path], sha256=digest)
    return infos


def snapshot(grade: Grade0, machine: str, paths: Sequence[str], hashes: bool = False,
             step: int = 1) -> Dict[str, FileInfo]:
    out, _ = grade.test(machine, stat_cmd(paths, hashes=hashes), step=step, allow_error=True)
    return parse_snapshot(out)


def tree_snapshot(grade: Grade0, machine: str, root: str, hashes: bool = True, step: int = 1,
                  max_depth: Optional[int] = None) -> Dict[str, FileInfo]:
    out, _ = grade.test(machine, tree_cmd(root, hashes=hashes, max_depth=max_depth), step=step, allow_error=True)
    return parse_snapshot(out)


# ---------------------------------------------------------------------------
# several commands in one test
# ---------------------------------------------------------------------------

MARK = "===SRE-CMD"


def marked_cmd(commands: Dict[str, str]) -> str:
    """Run each command of *commands* (key → shell command) in its own subshell, its output behind a
    marker line; the exit status follows on a marker line of its own."""
    parts = []
    for key, command in commands.items():
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", key):
            raise ValueError(f"bad key {key!r}")
        parts.append(f"echo '{MARK} {key}'; ( {command} ) 2>&1; echo \"{MARK}-RC {key} $?\"")
    return "; ".join(parts)


def parse_marked(output: Optional[str]) -> Dict[str, Tuple[str, Optional[int]]]:
    """``{key: (output, status)}`` from the output of :func:`marked_cmd` (status ``None`` when the
    marker of the end is missing)."""
    result: Dict[str, Tuple[str, Optional[int]]] = {}
    key, lines = None, []
    split = []
    for line in (output or "").splitlines():
        cut = line.find(MARK + "-RC ")
        if cut > 0:  # an output without its last newline
            split += [line[:cut], line[cut:]]
        else:
            split.append(line)
    for line in split:
        if line.startswith(MARK + "-RC "):
            words = line.split()
            if key is not None and len(words) == 3 and words[1] == key:
                try:
                    result[key] = ("\n".join(lines), int(words[2]))
                except ValueError:
                    result[key] = ("\n".join(lines), None)
            key, lines = None, []
        elif line.startswith(MARK + " "):
            if key is not None:
                result[key] = ("\n".join(lines), None)
            key, lines = line[len(MARK) + 1:].strip(), []
        elif key is not None:
            lines.append(line)
    if key is not None:
        result[key] = ("\n".join(lines), None)
    return result


# ---------------------------------------------------------------------------
# accounts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PasswdEntry:
    name: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str


@dataclass(frozen=True)
class GroupEntry:
    name: str
    gid: int
    members: Tuple[str, ...]


@dataclass(frozen=True)
class ShadowEntry:
    name: str
    hash: str
    last_change: Optional[int]   # days since 1970-01-01; 0 = change at next login
    min_days: Optional[int]
    max_days: Optional[int]
    warn_days: Optional[int]
    inactive_days: Optional[int]
    expire: Optional[int]        # days since 1970-01-01

    @property
    def locked(self) -> bool:
        return self.hash.startswith("!")

    @property
    def scheme(self) -> str:
        """The ``$id$`` of the hash (``y`` yescrypt, ``6`` SHA-512...), '' when there is none."""
        m = re.match(r"^!*\$([^$]+)\$", self.hash)
        return m.group(1) if m else ""


def getent_cmd(database: str, keys: Sequence[str] = ()) -> str:
    if database not in ("passwd", "group", "shadow"):
        raise ValueError(database)
    return f"getent {database} {_quote_all(keys)}; true" if keys else f"getent {database}; true"


def _int_or_none(text: str) -> Optional[int]:
    text = text.strip()
    return int(text) if re.fullmatch(r"-?\d+", text) else None


def parse_passwd(text: Optional[str]) -> Dict[str, PasswdEntry]:
    out = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) != 7 or _int_or_none(parts[2]) is None or _int_or_none(parts[3]) is None:
            continue
        out[parts[0]] = PasswdEntry(parts[0], int(parts[2]), int(parts[3]), parts[4], parts[5], parts[6])
    return out


def parse_group(text: Optional[str]) -> Dict[str, GroupEntry]:
    out = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) != 4 or _int_or_none(parts[2]) is None:
            continue
        members = tuple(m for m in parts[3].split(",") if m)
        out[parts[0]] = GroupEntry(parts[0], int(parts[2]), members)
    return out


def parse_shadow(text: Optional[str]) -> Dict[str, ShadowEntry]:
    out = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) != 9:
            continue
        out[parts[0]] = ShadowEntry(parts[0], parts[1], *(_int_or_none(p) for p in parts[2:8]))
    return out


def groups_cmd(users: Sequence[str]) -> str:
    """``user: group group...`` per user (``id -nG``; nothing after the colon for an unknown user)."""
    return "; ".join(f"printf '%s: ' {shlex.quote(u)}; id -nG {shlex.quote(u)} 2>/dev/null || echo"
                     for u in users)


def parse_groups(text: Optional[str]) -> Dict[str, set]:
    out = {}
    for line in (text or "").splitlines():
        name, sep, rest = line.partition(":")
        if sep:
            out[name.strip()] = set(rest.split())
    return out


# ---------------------------------------------------------------------------
# acting as a user
# ---------------------------------------------------------------------------


def run_as_cmd(user: str, command: str) -> str:
    """*command* run by ``sh`` as *user* (``runuser``: no password, no login environment)."""
    return f"runuser -u {shlex.quote(user)} -- sh -c {shlex.quote(command)}"


_ACCESS_TESTS = {"r": "-r", "w": "-w", "x": "-x", "e": "-e"}


def access_cmd(checks: Sequence[Tuple[str, str, str]]) -> str:
    """For each ``(user, op, path)`` (op ``r``, ``w``, ``x``, ``e``), a line ``user op path yes|no``:
    the access(2) answer for that user (owner, group, other bits and ACLs)."""
    parts = []
    for user, op, path in checks:
        if op not in _ACCESS_TESTS:
            raise ValueError(op)
        probe = run_as_cmd(user, f"test {_ACCESS_TESTS[op]} {shlex.quote(path)}")
        parts.append(f"if {probe} 2>/dev/null; then r=yes; else r=no; fi; "
                     f"echo {shlex.quote(user)} {op} {shlex.quote(path)} $r")
    return "; ".join(parts)


def parse_access(text: Optional[str]) -> Dict[Tuple[str, str, str], bool]:
    out = {}
    for line in (text or "").splitlines():
        words = line.split(" ")
        if len(words) >= 4 and words[-1] in ("yes", "no"):
            out[(words[0], words[1], " ".join(words[2:-1]))] = words[-1] == "yes"
    return out


# ---------------------------------------------------------------------------
# sudo and ACLs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SudoRule:
    runas: str            # "root", "ALL : ALL"...
    tags: Tuple[str, ...]  # "NOPASSWD", "SETENV"...
    command: str          # one command of the rule, "ALL" or "sudoedit /etc/motd"


def parse_sudo_list(text: Optional[str]) -> List[SudoRule]:
    """The rules ``sudo -l -U user`` lists for a user (one per command of each line)."""
    rules: List[SudoRule] = []
    listing = False
    for line in (text or "").splitlines():
        if re.match(r"^User \S+ may run the following commands", line):
            listing = True
            continue
        if not listing:
            continue
        m = re.match(r"^\s+\(([^)]*)\)\s*(.*)$", line)
        if not m:
            if line.strip() and not line.startswith(" "):
                listing = False
            continue
        runas, rest = m.group(1).strip(), m.group(2)
        tags = []
        while True:
            t = re.match(r"^([A-Z_]+):\s*(.*)$", rest)
            if not t:
                break
            tags.append(t.group(1))
            rest = t.group(2)
        for command in (c.strip() for c in rest.split(",")):
            if command:
                rules.append(SudoRule(runas, tuple(tags), command))
    return rules


def sudo_list_cmd(users: Sequence[str]) -> Dict[str, str]:
    """``{"sudo_<user>": "sudo -l -U <user>"}``, for :func:`marked_cmd`."""
    return {f"sudo_{u}": f"sudo -l -U {shlex.quote(u)}" for u in users}


def parse_getfacl(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    """``{path: {"user:": "rwx", "user:alice": "r-x", "mask:": "r-x", "default:user:alice": "r-x", ...}}``
    from ``getfacl -p -R`` (a key ends with ``:`` for the owner, the owning group, the mask and the
    others; the effective rights are left out: the mask is given)."""
    out: Dict[str, Dict[str, str]] = {}
    path = None
    for line in (text or "").splitlines():
        if line.startswith("# file: "):
            path = line[len("# file: "):].strip()
            out[path] = {}
            continue
        line = line.split("#", 1)[0].strip()
        if path is None or not line:
            continue
        key, sep, perms = line.rpartition(":")
        if sep and re.fullmatch(r"[r-][w-][x-]", perms):
            out[path][key] = perms
    return out


# ---------------------------------------------------------------------------
# cron and at
# ---------------------------------------------------------------------------

_CRON_SHORTCUTS = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
                   "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_CRON_NAMES = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10,
               "nov": 11, "dec": 12, "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}


@dataclass(frozen=True)
class CronEntry:
    minute: str
    hour: str
    dom: str
    month: str
    dow: str
    user: str      # system crontabs only ('' otherwise)
    command: str

    def values(self, index: int) -> Optional[frozenset]:
        """The set of values of field *index* (0 minute ... 4 day of week, 7 counted as 0), ``None``
        when the field cannot be read."""
        return cron_field_values((self.minute, self.hour, self.dom, self.month, self.dow)[index], index)


def cron_field_values(text: str, index: int) -> Optional[frozenset]:
    low, high = _CRON_RANGES[index]
    out = set()
    for part in text.lower().split(","):
        step = 1
        if "/" in part:
            part, _, s = part.partition("/")
            if not s.isdigit() or int(s) == 0:
                return None
            step = int(s)
        if part == "*":
            a, b = low, high
        else:
            bounds = part.split("-")
            try:
                nums = [int(x) if x.isdigit() else _CRON_NAMES[x] for x in bounds]
            except KeyError:
                return None
            if len(nums) == 1:
                a = b = nums[0]
                if step != 1:
                    b = high
            elif len(nums) == 2:
                a, b = nums
            else:
                return None
        if a < low or b > high or a > b:
            return None
        out.update(range(a, b + 1, step))
    if index == 4 and 7 in out:
        out.discard(7)
        out.add(0)
    return frozenset(out)


def parse_crontab(text: Optional[str], system: bool = False) -> List[CronEntry]:
    """The entries of a crontab (``crontab -l`` or, *system*, a file of ``/etc/cron.d`` with its user
    field); comments, blank lines and variable assignments skipped, ``@daily``-like shortcuts expanded
    (``@reboot`` skipped)."""
    entries = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        words = line.split()
        if words[0] in _CRON_SHORTCUTS:
            words = _CRON_SHORTCUTS[words[0]].split() + words[1:]
        elif words[0].startswith("@"):
            continue
        need = 6 if system else 5
        if len(words) < need + 1:
            continue
        user = words[5] if system else ""
        command = " ".join(words[need:])
        entries.append(CronEntry(*words[:5], user, command))
    return entries


@dataclass(frozen=True)
class AtJob:
    number: int
    when: Optional[datetime]
    queue: str
    user: str


_ATQ_MONTHS = {m: i + 1 for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}
_ATQ_LINE = re.compile(r"^(\d+)\s+\w{3} (\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\d{4})\s+(\S)\s+(\S+)")


def parse_atq(text: Optional[str]) -> List[AtJob]:
    """``atq``: ``3<TAB>Thu Dec  3 22:30:00 2026 a root``.

    The machine prints English names whatever the locale of the grading process, which is the
    one ``strptime('%a %b')`` would follow: the month is read from a table."""
    jobs = []
    for line in (text or "").splitlines():
        m = _ATQ_LINE.match(line)
        if not m:
            continue
        number, month, day, hour, minute, second, year, queue, user = m.groups()
        try:
            when = datetime(int(year), _ATQ_MONTHS[month], int(day), int(hour), int(minute), int(second))
        except (KeyError, ValueError):
            when = None
        jobs.append(AtJob(int(number), when, queue, user))
    return jobs


def at_jobs_cmd() -> str:
    """``atq``, then the last lines of each job (``at -c``), each behind a marker line."""
    return ("atq; for j in $(atq | cut -f1); do echo \"===SRE-AT $j\"; at -c \"$j\" | tail -n 4; done; true")


def parse_at_jobs(text: Optional[str]) -> Tuple[List[AtJob], Dict[int, str]]:
    """``(jobs, {number: the end of its script})`` from :func:`at_jobs_cmd`."""
    head, *rest = re.split(r"^===SRE-AT ", text or "", flags=re.M)
    scripts = {}
    for chunk in rest:
        number, _, body = chunk.partition("\n")
        if number.strip().isdigit():
            scripts[int(number.strip())] = body
    return parse_atq(head), scripts


# ---------------------------------------------------------------------------
# tar
# ---------------------------------------------------------------------------

_TAR_LINE = re.compile(r"^([-dlcbps])([-rwxsStT]{9})\s+([^/\s]+)/(\S+)\s+(\d+)\s+(\d{4}-\d\d-\d\d) (\d\d:\d\d)(?::\d\d)?"
                       r" (.+?)(?: -> (.*))?$")
_TYPES = {"-": "f", "d": "d", "l": "l", "c": "c", "b": "b", "p": "p", "s": "s"}


@dataclass(frozen=True)
class TarMember:
    kind: str        # f d l ...
    mode: int        # permission bits, set-id and sticky included
    owner: str
    group: str
    size: int
    date: str        # YYYY-MM-DD
    time: str        # HH:MM
    name: str        # without a trailing slash
    target: str = ""


def _perm_bits(text: str) -> int:
    mode = 0
    for i, ch in enumerate(text):
        if ch in "rwxst":
            mode |= 1 << (8 - i)
    if text[2] in "sS":
        mode |= 0o4000
    if text[5] in "sS":
        mode |= 0o2000
    if text[8] in "tT":
        mode |= 0o1000
    if text[2] == "S":
        mode &= ~0o100
    if text[5] == "S":
        mode &= ~0o010
    if text[8] == "T":
        mode &= ~0o001
    return mode


def parse_tar_listing(text: Optional[str]) -> List[TarMember]:
    """The members of ``tar -tvf`` (GNU tar: ``-rw-r--r-- root/root  12 2026-11-29 18:26 www/index.html``)."""
    members = []
    for line in (text or "").splitlines():
        m = _TAR_LINE.match(line)
        if not m:
            continue
        members.append(TarMember(_TYPES[m.group(1)], _perm_bits(m.group(2)), m.group(3), m.group(4), int(m.group(5)),
                                 m.group(6), m.group(7), m.group(8).rstrip("/"), m.group(9) or ""))
    return members


# ---------------------------------------------------------------------------
# systemd and processes
# ---------------------------------------------------------------------------

UNIT_MARK = "===SRE-UNIT"


def systemctl_show_cmd(units: Sequence[str], props: Sequence[str]) -> str:
    """``systemctl show`` of each unit (only *props*), each behind a marker line."""
    plist = " ".join(f"-p {shlex.quote(p)}" for p in props)
    return "; ".join(f"echo '{UNIT_MARK} {u}'; systemctl show {shlex.quote(u)} {plist} 2>&1" for u in units) + "; true"


def parse_systemctl_show(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    unit = None
    for line in (text or "").splitlines():
        if line.startswith(UNIT_MARK + " "):
            unit = line[len(UNIT_MARK) + 1:].strip()
            out[unit] = {}
        elif unit is not None and "=" in line:
            key, _, value = line.partition("=")
            # a property shown once per item (TimersMonotonic, one line per trigger): kept together
            out[unit][key] = out[unit][key] + "\n" + value if key in out[unit] else value
    return out


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    user: str
    nice: str
    stat: str
    comm: str
    args: str


def ps_cmd() -> str:
    return "ps -eo pid=,ppid=,user:32=,ni=,stat=,comm:32=,args="


def parse_ps(text: Optional[str]) -> List[Proc]:
    out = []
    for line in (text or "").splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        args = parts[6] if len(parts) == 7 else parts[5]
        out.append(Proc(int(parts[0]), int(parts[1]), parts[2], parts[3], parts[4], parts[5], args))
    return out


# ---------------------------------------------------------------------------
# form answers
# ---------------------------------------------------------------------------


def norm(value) -> str:
    """A typed answer with its blanks collapsed and stripped (``None`` → '')."""
    return " ".join(str(value or "").split())


def same(typed, expected, case: bool = False, path: bool = False) -> bool:
    """Whether *typed* is *expected*, blanks collapsed; *case* = case-sensitive; *path* = a path,
    compared without a trailing slash and with ``//`` and ``/./`` normalised."""
    a, b = norm(typed), norm(expected)
    if path:
        a = str(PurePosixPath(a)) if a else a
        b = str(PurePosixPath(b)) if b else b
    if not case:
        a, b = a.lower(), b.lower()
    return a != "" and a == b
