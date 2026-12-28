"""NFS: what a server exports, what a client mounts, and a probe that really mounts the exports.

- **Readers** (pure functions): :func:`parse_exports` reads ``/etc/exports`` and the output of ``exportfs -s`` alike (the
  second is written as the first), :func:`parse_mounts` the NFS lines of ``/etc/fstab`` and of ``/proc/mounts``,
  :func:`parse_rpcinfo` the output of ``rpcinfo -p``, :func:`parse_quota` that of ``quota -w -p``.
- **The probe**: :func:`install_probe` writes ``lib/nfs_probe.py`` in a guest (``lib/uml.py``) that the students do not see,
  :func:`probe_cmd` is the command that runs jobs there, :class:`Probe` reads its answer.  A grade then rests on what the
  server does, not on how ``/etc/exports`` is written.
- **Kerberos**: :func:`keytab_script`, :func:`parse_klist_keytab`.

An NFS server and its clients live in the kernel: the labs run them in guests of ``lib/uml.py`` (image ``storage13``), the
same with every engine.
"""
import ipaddress
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

import uml

PROBE_PATH = "/usr/local/sbin/nfs-probe"
EXPORTS = "/etc/exports"
# every file exportfs reads, one after the other, each ending with a newline
EXPORTS_CMD = "for f in /etc/exports /etc/exports.d/*.exports; do [ -f \"$f\" ] && cat \"$f\" && echo; done; true"
RUNNING_EXPORTS_CMD = "exportfs -s"
PORT_NFS, PORT_RPCBIND = 2049, 111
ANYBODY = "*"


# ---------------------------------------------------------------------------
# what a server exports
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Export:
    """One directory given to one client (a network, an address, a name, ``*``)."""
    path: str
    client: str
    options: Dict[str, str] = field(default_factory=dict, hash=False)

    @property
    def writable(self) -> bool:
        return "rw" in self.options

    @property
    def security(self) -> Tuple[str, ...]:
        """The values of ``sec=``, in their order; ``sys`` alone when nothing is written."""
        return tuple(self.options.get("sec", "sys").split(":"))

    @property
    def synchronous(self) -> bool:
        return "async" not in self.options


def parse_options(text: Optional[str]) -> Dict[str, str]:
    """``"ro,sec=krb5p"`` -> ``{"ro": "", "sec": "krb5p"}``; of two opposite options, the last one written is kept."""
    options: Dict[str, str] = {}
    opposite = {"ro": "rw", "rw": "ro", "sync": "async", "async": "sync", "root_squash": "no_root_squash",
                "no_root_squash": "root_squash", "all_squash": "no_all_squash", "no_all_squash": "all_squash",
                "soft": "hard", "hard": "soft"}
    for item in (text or "").split(","):
        name, _, value = item.strip().partition("=")
        name = "mountpoint" if name == "mp" else name
        if name:
            options.pop(opposite.get(name, ""), None)
            options[name] = value
    return options


def client_name(text: str) -> str:
    """One spelling for a network (``10.1.0.0/255.255.255.0`` is ``10.1.0.0/24``); a name or an address stays as it is."""
    if not text or text in ("*", "<world>"):
        return ANYBODY
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return text.lower()
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def _short(client: str) -> str:
    """The first part of the name of a machine; an address, a network, a pattern or a group stays as it is."""
    return client.split(".")[0] if re.fullmatch(r"[a-z][a-z0-9.-]*", client) else client


def _fields(line: str) -> List[str]:
    """The words of a line of exports: quotes may hold blanks, ``#`` starts a comment."""
    try:
        return shlex.split(line, comments=True)
    except ValueError:                      # a quote that is not closed: exportfs refuses the line
        return []


def parse_exports(text: Optional[str]) -> List[Export]:
    """``/etc/exports`` or ``exportfs -s``.  As exportfs reads it: a blank before a parenthesis gives the options to
    **anybody** (and the client before it the default ones); a word ``-options`` changes the defaults of the clients after
    it; a line may go on after a backslash."""
    found = []
    for line in re.sub(r"\\\n", " ", text or "").splitlines():
        words = _fields(line)
        if not words or not words[0].startswith("/"):
            continue
        path, default = words[0].rstrip("/") or "/", ""
        clients = words[1:]
        if not clients:
            found.append(Export(path, ANYBODY, parse_options("")))
        for word in clients:
            if word.startswith("-"):
                default = word[1:]
                continue
            name, _, options = word.partition("(")
            found.append(Export(path, client_name(name), parse_options(",".join(filter(None, (default, options.rstrip(")")))))))
    return found


def exports_of(exports: Iterable[Export], path: str) -> Dict[str, Export]:
    """The clients of one directory: ``{client: Export}``."""
    return {e.client: e for e in exports if e.path == path}


def lasting(running: Iterable[Export], written: Iterable[Export], path: str, *options: str) -> bool:
    """Whether what the server exports of *path* is what its files say, so that it comes back at the next boot: the same
    clients (the server shows the full name of a machine whose file has the short one), all of them writable or not on both
    sides, with the same *options* (names)."""
    now, file = ({_short(c): e for c, e in exports_of(exports, path).items()} for exports in (running, written))
    return bool(now) and now.keys() == file.keys() and all(
        now[c].writable == file[c].writable and all((o in now[c].options) == (o in file[c].options) for o in options) for c in now)


# ---------------------------------------------------------------------------
# what a client mounts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Mount:
    """An NFS line of ``/etc/fstab`` or of ``/proc/mounts``."""
    host: str
    path: str
    directory: str
    fstype: str
    options: Dict[str, str] = field(default_factory=dict, hash=False)

    @property
    def version(self) -> str:
        """``"3"``, ``"4.2"``... or ``""`` when the line does not say (the two sides then agree on the highest)."""
        for name in ("vers", "nfsvers"):
            if self.options.get(name):
                return self.options[name]
        for name in self.options:
            if re.fullmatch(r"v[34](\.[0-2])?", name):
                return name[1:]
        minor = self.options.get("minorversion")
        return (f"4.{minor}" if minor else "4") if self.fstype == "nfs4" else ""

    @property
    def security(self) -> str:
        return self.options.get("sec") or "sys"

    @property
    def soft(self) -> bool:
        return "soft" in self.options or "softerr" in self.options

    @property
    def local_locks(self) -> bool:
        """Whether the locks stay on this client, where the other ones do not see them."""
        return "nolock" in self.options or self.options.get("local_lock", "none") != "none"

    @property
    def patience(self) -> Optional[float]:
        """The seconds after which one request fails with ``soft`` over TCP (measured with NFS 3): each of the *retrans*
        new tries waits ``timeo`` more.  ``None`` without ``timeo`` or ``retrans`` (``/proc/mounts`` always has both)."""
        try:
            return int(self.options["timeo"]) * (int(self.options["retrans"]) + 1) / 10
        except (KeyError, ValueError):
            return None


def parse_mounts(text: Optional[str]) -> List[Mount]:
    """The NFS lines of ``/etc/fstab`` or ``/proc/mounts``, in their order."""
    found = []
    for line in (text or "").splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) < 3 or words[2] not in ("nfs", "nfs4"):
            continue
        host, separator, path = words[0].rpartition(":/")
        if not separator:
            continue
        found.append(Mount(host.strip("[]"), "/" + path.strip("/"), words[1].rstrip("/") or "/", words[2],
                           parse_options(words[3] if len(words) > 3 else "")))
    return found


def mounted_on(mounts: Iterable[Mount], directory: str, path: Optional[str] = None,
               hosts: Iterable[str] = ()) -> Optional[Mount]:
    """The mount of *directory* (the last one hides the others), when it comes from *path* and from one of *hosts*."""
    hosts = {h.lower() for h in hosts}
    here = [m for m in mounts if m.directory == directory]
    if not here or (path is not None and here[-1].path != path) or (hosts and here[-1].host.lower() not in hosts):
        return None
    return here[-1]


# ---------------------------------------------------------------------------
# the services of a server
# ---------------------------------------------------------------------------


def parse_rpcinfo(text: Optional[str]) -> Dict[str, Dict[str, FrozenSet[int]]]:
    """``rpcinfo -p`` -> ``{"mountd": {"tcp": {20048}, "udp": {20048}}, "nfs": ...}``."""
    names = {100003: "nfs", 100005: "mountd", 100021: "nlockmgr", 100024: "status", 100011: "rquotad", 100000: "portmapper"}
    found: Dict[str, Dict[str, set]] = {}
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) >= 4 and words[0].isdigit() and words[3].isdigit():
            name = names.get(int(words[0]), words[4] if len(words) > 4 else words[0])
            found.setdefault(name, {}).setdefault(words[2], set()).add(int(words[3]))
    return {name: {protocol: frozenset(ports) for protocol, ports in by.items()} for name, by in found.items()}


def parse_quota(text: Optional[str]) -> Dict[str, Tuple[int, int, int]]:
    """``quota -w -p`` -> ``{file system: (used, soft, hard)}`` in KiB (a used size over its limit has a ``*``)."""
    found = {}
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) >= 4 and ("/" in words[0]) and all(w.rstrip("*").isdigit() for w in words[1:4]):
            found[words[0]] = tuple(int(w.rstrip("*")) for w in words[1:4])
    return found


# ---------------------------------------------------------------------------
# the probe
# ---------------------------------------------------------------------------


def probe_source() -> str:
    """The source of ``lib/nfs_probe.py``."""
    return (Path(__file__).resolve().parent / "nfs_probe.py").read_text()


def install_probe() -> str:
    """The lines of a script that write the probe in a guest."""
    return uml.write_file(PROBE_PATH, probe_source(), 0o755)


def job(name: str, server: str, path: str, options: str, *acts: dict, lane: Optional[str] = None,
        via: Optional[Sequence[str]] = None, before: Optional[str] = None) -> dict:
    """An export to mount and what to do in it (:func:`read`, :func:`write`, :func:`quota`); *before*: a shell command of
    the probe's own machine."""
    return {"name": name, "server": server, "path": path, "options": options, "acts": list(acts),
            **({"lane": lane} if lane else {}), **({"via": list(via)} if via else {}), **({"before": before} if before else {})}


def ports(name: str, targets: Iterable[Tuple[str, int]], lane: Optional[str] = None,
          via: Optional[Sequence[str]] = None) -> dict:
    """TCP ports to try."""
    return {"name": name, "tcp": [list(t) for t in targets], **({"lane": lane} if lane else {}),
            **({"via": list(via)} if via else {})}


def _who(uid: int, gid: Optional[int], groups: Iterable[int], ticket: Optional[Tuple[str, str]]) -> dict:
    who = {"uid": uid, "gid": uid if gid is None else gid}
    if groups:
        who["groups"] = list(groups)
    if ticket:
        who["principal"], who["password"] = ticket
    return who


def read(name: str, file: str, uid: int = 0, gid: Optional[int] = None, groups: Iterable[int] = (),
         ticket: Optional[Tuple[str, str]] = None) -> dict:
    return {"id": name, "read": file, **_who(uid, gid, groups, ticket)}


def write(name: str, uid: int = 0, gid: Optional[int] = None, groups: Iterable[int] = (), directory: str = "",
          ticket: Optional[Tuple[str, str]] = None) -> dict:
    return {"id": name, "write": directory, **_who(uid, gid, groups, ticket)}


def quota(name: str, uid: int) -> dict:
    return {"id": name, "quota": True, **_who(uid, None, (), None)}


def probe_cmd(jobs: Sequence[dict]) -> str:
    """The command (in the guest) that runs the jobs."""
    return f"{PROBE_PATH} {shlex.quote(json.dumps(list(jobs), separators=(',', ':')))}"


def mount_here_cmd(server: str, path: str, options: str, command: str, seconds: int = 15) -> str:
    """The command that mounts an export on ``/mnt`` in a mount namespace of its own, runs *command* there, and leaves
    nothing: what a machine of the students itself obtains, without a trace of the evaluation.  An input/output error is
    tried again, as the probe does."""
    options = f"{options + ',' if options else ''}soft,timeo=20,retrans=1,retry=0"
    inside = (f"try() {{ o=$(LC_ALL=C mount -t nfs -o {options} {server}:{path} /mnt 2>&1); }}; "
              "try || case $o in *'system call failed'*) sleep 1; try ;; *) false ;; esac || exit 1; "
              f"{command}; s=$?; umount -l /mnt; exit $s")
    return f"timeout -s KILL {seconds} unshare -m --propagation private sh -c {shlex.quote(inside)}"


class Probe:
    """The answer of the probe.  What it does not say (a guest that is off, a job that failed) is a failure, never an
    error: ``refused()`` alone needs an answer of the server."""

    def __init__(self, text: Optional[str]):
        self.jobs: Dict[str, dict] = {}
        for line in reversed((text or "").splitlines()):
            if line.startswith("{"):
                try:
                    self.jobs = json.loads(line)
                except ValueError:
                    pass
                break

    def _job(self, name: str) -> dict:
        found = self.jobs.get(name)
        return found if isinstance(found, dict) else {}

    def mounted(self, name: str) -> bool:
        return self._job(name).get("mounted") is True

    def refused(self, name: str) -> bool:
        """The mount was tried and did not succeed (whatever the reason: see :meth:`error`)."""
        return self._job(name).get("mounted") is False

    def error(self, name: str) -> str:
        return str(self._job(name).get("error", ""))

    def _act(self, name: str, act: str) -> dict:
        return self._job(name).get("acts", {}).get(act, {})

    def sha256(self, name: str, act: str) -> Optional[str]:
        """Of the file that was read; ``None`` when it was not."""
        return self._act(name, act).get("sha256")

    def owner(self, name: str, act: str) -> Optional[Tuple[int, int]]:
        """Of the file that was written; ``None`` when it was not."""
        found = self._act(name, act).get("owner")
        return tuple(found) if found else None

    def failed(self, name: str, act: str) -> bool:
        """The export was mounted, and the act refused in it."""
        return self._act(name, act).get("ok") is False

    def text(self, name: str, act: str) -> str:
        return str(self._act(name, act).get("text", ""))

    def port(self, name: str, address: str, port: int) -> str:
        """``"open"``, ``"refused"`` (nobody listens, but the way is free), ``"filtered"``, ``""`` when it was not tried."""
        return self._job(name).get("tcp", {}).get(f"{address}:{port}", "")


# ---------------------------------------------------------------------------
# Kerberos
# ---------------------------------------------------------------------------


def keytab_script(principal: str, admin: str, password: str) -> str:
    """The lines of a script that put the key of a principal in the keytab of the machine, through the administration
    server of the realm: the principal is made, with a random key, when it does not exist.  Nothing is done when the key is
    there (a new one would cut off who holds a ticket)."""
    kadmin = f"kadmin -p {shlex.quote(admin)} -w {shlex.quote(password)} -q"
    there = f"klist -k /etc/krb5.keytab 2>/dev/null | grep -qF {shlex.quote(principal)}"
    return (f"if ! {there}; then\n  {kadmin} {shlex.quote(f'addprinc -randkey {principal}')} || true\n"
            f"  {kadmin} {shlex.quote(f'ktadd {principal}')}\n  {there}\nfi\n")


def parse_klist_keytab(text: Optional[str]) -> FrozenSet[str]:
    """``klist -k`` -> the principals of the keytab."""
    return frozenset(m.group(1) for m in re.finditer(r"^\s*\d+\s+(\S+@\S+)\s*$", text or "", re.M))
