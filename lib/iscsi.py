"""iSCSI: the targets (LIO), the initiators (open-iscsi) and the disks reached by several paths (multipath).

What a lab writes on its machines, and what its grader reads there:

- the names: :func:`iqn`, :func:`wwid` (the number multipath and udev give to a disk of LIO), :func:`disk_path`;
- a target from its configuration, without ``targetcli``: :class:`Disk`, :class:`Access`, :class:`Target`, :func:`render_config`
  (to write in :data:`SAVE_FILE`, then the service :data:`TARGET_UNIT` is started again);
- what a target is, as it runs and as it comes back at a boot: :data:`TARGET_CMDS`, :class:`Config`;
- what a target gives, seen from outside: :func:`install_probe`, :func:`probe_cmd`, :class:`Probe` (the program is ``lib/iscsi_probe.py``);
- an initiator: :data:`INITIATOR_CMDS`, :class:`Initiator` (its sessions, what it logs in to at boot, its disks and their mounts, the
  maps of multipath).

The target and the initiator belong to the kernel: the machines are guests of ``lib/uml.py`` with the image ``storage13``.  Every
reader takes any text, an empty one too, and then finds nothing.
"""
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

from SRE.lib_sre import NetScheme0

PORT = 3260
SAVE_FILE = "/etc/rtslib-fb-target/saveconfig.json"
#: Where LIO keeps the reservations that must outlive a boot.  The packages do not make this directory: the kernel then answers *Device not
#: ready* to every key that a client registers, although it takes it.
RESERVATIONS = "/etc/rtslib-fb-target/pr"
TARGET_UNIT = "rtslib-fb-targetctl.service"
NAME_FILE = "/etc/iscsi/initiatorname.iscsi"
NODES = "/var/lib/iscsi/nodes"
MULTIPATH_CONF = "/etc/multipath.conf"
PROBE_PATH = "/usr/local/sbin/iscsi-probe"
#: The volumes of LVM are ready before the target starts: without it, at a boot, it finds none of them and serves nothing.
VOLUMES_FIRST = "[Service]\nExecStartPre=-/usr/sbin/lvm vgchange -aay\n"
VOLUMES_FIRST_FILE = f"/etc/systemd/system/{TARGET_UNIT}.d/volumes.conf"


# ---------------------------------------------------------------------------
# names
# ---------------------------------------------------------------------------


def iqn(domain: str, name: str, date: str = "2026-01") -> str:
    """``iqn("atlas.lan", "orders")`` = ``iqn.2026-01.lan.atlas:orders``."""
    return f"iqn.{date}.{'.'.join(reversed(domain.split('.')))}:{name}"


def wwid(uuid: str) -> str:
    """The number of a disk of LIO, from the ``wwn`` of its backstore (a UUID): what ``multipath`` and ``scsi_id`` show."""
    return "36001405" + uuid.replace("-", "").lower()[:25]


def disk_path(uuid: str) -> str:
    """A name of the disk on every client that does not change from one boot to the next."""
    return "/dev/disk/by-id/wwn-0x" + wwid(uuid)[1:]


# ---------------------------------------------------------------------------
# a target, from its description
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Disk:
    """A backstore: a block device of the server, its *uuid* (the ``wwn`` of LIO) and whether it takes freed blocks back."""
    name: str
    device: str
    uuid: str
    discard: bool = False


@dataclass(frozen=True)
class Access:
    """What one initiator gets: the LUNs of the target it sees (*read_only*: those it cannot write), and the two accounts."""
    luns: Tuple[int, ...] = (0,)
    read_only: Tuple[int, ...] = ()
    chap: Optional[Tuple[str, str]] = None
    mutual: Optional[Tuple[str, str]] = None


@dataclass(frozen=True)
class Target:
    """*disks*: the LUN of each is its place.  *access*: by initiator name; ``None``: open to everybody, for writing."""
    name: str
    disks: Tuple[Disk, ...]
    addresses: Tuple[str, ...]
    access: Optional[Mapping[str, Access]] = field(default=None, hash=False)

    @property
    def path(self) -> str:
        return f"/iscsi/{self.name}/tpg1"


def render_config(targets: Iterable[Target]) -> str:
    """The content of :data:`SAVE_FILE` for these targets (what ``targetcli`` leaves out takes its default)."""
    targets, disks = list(targets), {}
    for target in targets:
        for disk in target.disks:
            if disks.setdefault(disk.name, disk) != disk:
                raise ValueError(f"two disks named {disk.name}")

    def acl(name: str, access: Access) -> dict:
        account = {}
        if access.chap:
            account = {"chap_userid": access.chap[0], "chap_password": access.chap[1]}
            if access.mutual:
                account.update(chap_mutual_userid=access.mutual[0], chap_mutual_password=access.mutual[1])
        return {"node_wwn": name, **account, "mapped_luns": [
            {"index": lun, "tpg_lun": lun, "write_protect": lun in access.read_only} for lun in access.luns]}

    def tpg(target: Target) -> dict:
        is_open = target.access is None
        access = target.access or {}
        return {"tag": 1, "enable": True, "attributes": {
                    "authentication": int(any(a.chap for a in access.values())), "generate_node_acls": int(is_open),
                    "cache_dynamic_acls": int(is_open), "demo_mode_write_protect": int(not is_open)},
                "luns": [{"index": i, "storage_object": f"/backstores/block/{disk.name}"} for i, disk in enumerate(target.disks)],
                "portals": [{"ip_address": address, "port": PORT} for address in target.addresses],
                "node_acls": [acl(name, a) for name, a in access.items()]}

    return json.dumps({
        "storage_objects": [{"plugin": "block", "name": d.name, "dev": d.device, "wwn": d.uuid,
                             # targetcli sets the second one: the model of the disk, as a client sees it, is then the name of the backstore
                             "attributes": {"emulate_tpu": int(d.discard), "emulate_model_alias": 1}} for d in disks.values()],
        "targets": [{"fabric": "iscsi", "wwn": t.name, "tpgs": [tpg(t)]} for t in targets],
    }, indent=2) + "\n"


# ---------------------------------------------------------------------------
# a target, read
# ---------------------------------------------------------------------------

#: What a server runs, what it has saved, and whether it takes that back at a boot (for ``sysadmin.marked_cmd``).
TARGET_CMDS = {
    "running": "python3 -c 'import json, rtslib_fb; print(json.dumps(rtslib_fb.RTSRoot().dump()))'",
    "saved": f"cat {SAVE_FILE}",
    "enabled": f"systemctl is-enabled {TARGET_UNIT}",
}


@dataclass(frozen=True)
class Lun:
    device: str
    read_only: bool = False
    discard: bool = False


@dataclass(frozen=True)
class Acl:
    luns: Tuple[Tuple[int, Lun], ...]
    chap: Tuple[str, str]
    mutual: Tuple[str, str]


@dataclass(frozen=True)
class TargetInfo:
    """A target as its server describes it; two of them are equal when they do the same."""
    enabled: bool
    portals: FrozenSet[Tuple[str, int]]
    luns: Tuple[Tuple[int, Lun], ...]
    acls: Tuple[Tuple[str, Acl], ...]
    authentication: bool
    is_open: bool

    def acl(self, initiator: str) -> Optional[Acl]:
        return dict(self.acls).get(initiator.lower())

    @property
    def devices(self) -> FrozenSet[str]:
        return frozenset(lun.device for _, lun in self.luns)


def _list(value) -> list:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _number(value, default: int = -1) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class Config:
    """The configuration of LIO: the text of ``saveconfig.json``, or the same document made from what runs."""

    def __init__(self, text: Optional[str]):
        try:
            document = json.loads(text or "")
        except ValueError:
            document = None
        document = document if isinstance(document, dict) else {}
        self.disks: Dict[str, dict] = {f"/backstores/{d.get('plugin')}/{d.get('name')}": d for d in _list(document.get("storage_objects"))}
        self.targets: Dict[str, TargetInfo] = {}
        for target in _list(document.get("targets")):
            if target.get("fabric") == "iscsi":
                groups = _list(target.get("tpgs"))
                if groups:
                    self.targets[str(target.get("wwn")).lower()] = self._group(groups[0])

    def _lun(self, storage_object, read_only: bool = False) -> Lun:
        disk = self.disks.get(storage_object, {})
        attributes = disk.get("attributes") if isinstance(disk.get("attributes"), dict) else {}
        return Lun(str(disk.get("dev", "")), read_only or bool(disk.get("readonly")), bool(_number(attributes.get("emulate_tpu"), 0)))

    def _group(self, group: dict) -> TargetInfo:
        attributes = group.get("attributes") if isinstance(group.get("attributes"), dict) else {}
        objects = {_number(lun.get("index")): lun.get("storage_object") for lun in _list(group.get("luns"))}

        def acl(node: dict) -> Acl:
            def account(kind: str) -> Tuple[str, str]:
                return str(node.get(f"chap_{kind}userid") or ""), str(node.get(f"chap_{kind}password") or "")
            mapped = {_number(m.get("index")): self._lun(objects.get(_number(m.get("tpg_lun"))), bool(m.get("write_protect")))
                      for m in _list(node.get("mapped_luns"))}
            return Acl(tuple(sorted(mapped.items())), account(""), account("mutual_"))

        return TargetInfo(
            enabled=bool(group.get("enable")),
            portals=frozenset((str(p.get("ip_address")), _number(p.get("port"))) for p in _list(group.get("portals"))),
            luns=tuple(sorted((number, self._lun(name)) for number, name in objects.items())),
            acls=tuple(sorted((str(node.get("node_wwn")).lower(), acl(node)) for node in _list(group.get("node_acls")))),
            authentication=bool(_number(attributes.get("authentication"), 0)),
            is_open=bool(_number(attributes.get("generate_node_acls"), 0)))

    def target(self, name: str) -> Optional[TargetInfo]:
        return self.targets.get(name.lower())


def lasting(running: Config, saved: Config, name: str) -> bool:
    """Whether the target that runs is the one that was saved: what the next boot brings back."""
    now = running.target(name)
    return now is not None and now == saved.target(name)


# ---------------------------------------------------------------------------
# a target, seen from outside
# ---------------------------------------------------------------------------


def probe_source() -> str:
    return (Path(__file__).resolve().parent / "iscsi_probe.py").read_text()


def install_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Write ``iscsi-probe`` on a machine (any image with Python)."""
    net_scheme.file(machine, PROBE_PATH, probe_source(), permissions=0o755, step=step)


def job(name: str, address: str, initiator: str, target: str = "", chap: Optional[Tuple[str, str]] = None,
        mutual: Optional[Tuple[str, str]] = None) -> dict:
    """One thing that the probe tries, under the name *initiator*: to use *target*, or, without one, to ask for the list."""
    what = {"target": target} if target else {"discover": True}
    accounts = {**({"chap": list(chap)} if chap else {}), **({"mutual": list(mutual)} if mutual else {})}
    return {"name": name, "address": address, "initiator": initiator, **what, **accounts}


def probe_cmd(jobs: List[dict]) -> str:
    return f"{PROBE_PATH} {shlex.quote(json.dumps(jobs))}"


class Probe:
    """What ``iscsi-probe`` printed."""

    def __init__(self, text: Optional[str]):
        try:
            found = json.loads(text or "")
        except ValueError:
            found = None
        self._jobs = found if isinstance(found, dict) else {}

    def _job(self, name: str) -> dict:
        found = self._jobs.get(name)
        return found if isinstance(found, dict) else {}

    def login(self, name: str) -> bool:
        return self._job(name).get("login") is True

    def refused(self, name: str) -> bool:
        """The target is there and does not want this initiator (or this account): never true for a silence."""
        found = self._job(name)
        return found.get("login") is False and (bool(found.get("status")) or found.get("error") == "closed by the target")

    def absent(self, name: str) -> bool:
        """The machine answers, and there is no target at this address."""
        return self._job(name).get("login") is False and self._job(name).get("error") == "refused"

    def proved(self, name: str) -> bool:
        """The target knew the second secret."""
        return self.login(name) and self._job(name).get("proved") is True

    def luns(self, name: str) -> Dict[int, dict]:
        found = self._job(name).get("luns")
        return {_number(k): v for k, v in found.items() if isinstance(v, dict)} if isinstance(found, dict) else {}

    def disk(self, name: str, uuid: str = "", model: str = "") -> dict:
        """The disk this job sees with that serial number (the UUID of its backstore) or that model; ``{}`` without one."""
        return next((lun for lun in self.luns(name).values()
                     if (uuid and str(lun.get("serial", "")).lower() == uuid.lower()) or (model and lun.get("model") == model)), {})

    def targets(self, name: str) -> Dict[str, FrozenSet[str]]:
        """What the list says: the ``address:port`` of each target."""
        found = self._job(name).get("targets")
        return {str(k).lower(): frozenset(map(str, v)) for k, v in found.items() if isinstance(v, list)} if isinstance(found, dict) else {}


# ---------------------------------------------------------------------------
# an initiator
# ---------------------------------------------------------------------------

_SESSION_FILES = "targetname,initiatorname,username,username_in,state,recovery_tmo"
_CONNECTION_FILES = "persistent_address,persistent_port"
_LSBLK = "NAME,KNAME,TYPE,SIZE,RO,FSTYPE,UUID,MOUNTPOINTS,SERIAL"

#: What an initiator is doing and what it will do at its next boot (for ``sysadmin.marked_cmd``; bash).
INITIATOR_CMDS = {
    "name": f"cat {NAME_FILE}",
    "sessions": f"bash -c 'grep -sH \"\" /sys/class/iscsi_session/session*/{{{_SESSION_FILES}}} "
                f"/sys/class/iscsi_connection/connection*/{{{_CONNECTION_FILES}}}'",
    "links": "ls -d /sys/class/iscsi_session/session*/device/target*/*:*/block/*",
    "nodes": f"grep -rsE '^(node.startup|node.session.auth|node.session.timeo|node.conn.0..timeo.noop)' {NODES}",
    "units": "systemctl is-enabled open-iscsi.service iscsid.service multipathd.service",
    "blocks": f"lsblk -J -b -o {_LSBLK}",
    "mounts": "cat /proc/mounts",
    "fstab": "cat /etc/fstab",
}
MULTIPATH_CMDS = {"maps": "timeout 10 multipathd show maps json"}


@dataclass(frozen=True)
class Session:
    target: str
    address: str
    initiator: str
    username: str
    username_in: str
    recovery: int                   # seconds
    disks: FrozenSet[str]           # sda, sdb...


@dataclass(frozen=True)
class Node:
    """A record of open-iscsi: a target by one address, and its settings."""
    target: str
    address: str
    settings: Mapping[str, str] = field(hash=False)

    @property
    def automatic(self) -> bool:
        return self.settings.get("node.startup") in ("automatic", "onboot")


@dataclass(frozen=True)
class Block:
    """A device as ``lsblk`` shows it, with the devices it stands on."""
    name: str
    kernel_name: str
    type: str                       # disk, part, mpath, crypt, lvm...
    size: int
    read_only: bool
    fstype: str
    uuid: str
    serial: str
    mountpoints: FrozenSet[str]
    below: FrozenSet[str]           # the kernel names of what it is made of, down to the disks


@dataclass(frozen=True)
class Line:
    """A line of /etc/fstab or of /proc/mounts."""
    source: str
    target: str
    fstype: str
    options: FrozenSet[str]


@dataclass(frozen=True)
class Map:
    """A disk of multipath: *groups* = the disks of each group of paths; *queueing* = what ``no_path_retry`` gives."""
    name: str
    wwid: str
    groups: Tuple[FrozenSet[str], ...]
    selector: str
    queueing: str

    @property
    def paths(self) -> FrozenSet[str]:
        return frozenset().union(*self.groups)


def _lines(text: Optional[str]) -> Dict[str, Line]:
    """By mount point: the last line of a directory is the one that is seen."""
    found = {}
    for row in (text or "").splitlines():
        words = row.split("#", 1)[0].split()
        if len(words) >= 4:
            target = words[1].rstrip("/") or "/"
            found[target] = Line(words[0], target, words[2], frozenset(words[3].split(",")))
    return found


def _values(text: Optional[str], pattern: str) -> Dict[Tuple[str, ...], str]:
    """``path:value`` lines, by the groups of *pattern* in the path."""
    found = {}
    for row in (text or "").splitlines():
        match = re.match(pattern + ":(.*)$", row)
        if match:
            found[match.groups()[:-1]] = match.groups()[-1].strip()
    return found


class Initiator:
    """An initiator, from the outputs of :data:`INITIATOR_CMDS` (and of :data:`MULTIPATH_CMDS`) by their names."""

    def __init__(self, found: Mapping[str, str]):
        name = re.findall(r"^InitiatorName=(\S+)", found.get("name") or "", re.MULTILINE)
        self.name = name[-1].lower() if name else ""
        self.sessions = self._sessions(found.get("sessions"), found.get("links"))
        self.nodes = self._nodes(found.get("nodes"))
        states = (found.get("units") or "").split()
        # open-iscsi logs in at boot, by iscsid, which it starts itself when it is not enabled
        self.logs_in_at_boot = states[:1] == ["enabled"]
        self.multipath_at_boot = states[2:3] == ["enabled"]
        self.blocks: Dict[str, Block] = {}
        self._read_blocks(found.get("blocks"))
        self.mounts = _lines(found.get("mounts"))
        self.fstab = _lines(found.get("fstab"))
        self.maps = self._maps(found.get("maps"))

    @staticmethod
    def _sessions(text: Optional[str], links: Optional[str]) -> List[Session]:
        values = _values(text, r"/sys/class/iscsi_session/session(\d+)/(\w+)")
        connections = _values(text, r"/sys/class/iscsi_connection/connection(\d+):\d+/(\w+)")
        disks: Dict[str, set] = {}
        for number, disk in re.findall(r"^/sys/class/iscsi_session/session(\d+)/\S*/block/(\w+)$", links or "", re.MULTILINE):
            disks.setdefault(number, set()).add(disk)

        def value(number: str, key: str) -> str:
            text = values.get((number, key), "")
            return "" if text in ("(null)", "<NULL>") else text
        return [Session(target=value(number, "targetname").lower(), address=connections.get((number, "persistent_address"), ""),
                        initiator=value(number, "initiatorname").lower(), username=value(number, "username"),
                        username_in=value(number, "username_in"), recovery=_number(value(number, "recovery_tmo")),
                        disks=frozenset(disks.get(number, ())))
                for number in sorted({number for number, _ in values}, key=int)]

    @staticmethod
    def _nodes(text: Optional[str]) -> List[Node]:
        records: Dict[Tuple[str, str], Dict[str, str]] = {}
        for row in (text or "").splitlines():
            # .../nodes/TARGET/ADDRESS,PORT,TPGT/default:node.startup = automatic   (or without the last level)
            match = re.match(re.escape(NODES) + r"/([^/]+)/([^/,]+),\d+[^/:]*(?:/[^:/]+)?:(\S+) = ?(.*)$", row)
            if match:
                target, address, key, value = match.groups()
                records.setdefault((target.lower(), address), {})[key] = value.strip()
        return [Node(target, address, settings) for (target, address), settings in records.items()]

    def _read_blocks(self, text: Optional[str]) -> None:
        try:
            rows = json.loads(text or "").get("blockdevices")
        except (ValueError, AttributeError):
            return

        def read(row: dict, below: FrozenSet[str]):
            name = str(row.get("kname") or "")
            before = self.blocks.get(name)
            block = Block(name=str(row.get("name") or ""), kernel_name=name, type=str(row.get("type") or ""), size=_number(row.get("size"), 0),
                          read_only=str(row.get("ro")).lower() in ("true", "1"), fstype=str(row.get("fstype") or ""),
                          uuid=str(row.get("uuid") or ""), serial=str(row.get("serial") or "").lower(),
                          mountpoints=frozenset(m for m in row.get("mountpoints") or () if m),
                          below=below | (before.below if before else frozenset()))
            self.blocks[name] = block
            for child in _list(row.get("children")):
                read(child, block.below | {name})
        for row in _list(rows):
            read(row, frozenset())

    @staticmethod
    def _maps(text: Optional[str]) -> List[Map]:
        # messages about the configuration may come before the document
        start = (text or "").find("{")
        try:
            rows = json.loads((text or "")[start:]).get("maps") if start >= 0 else []
        except (ValueError, AttributeError):
            rows = []
        found = []
        for row in _list(rows):
            groups = _list(row.get("path_groups"))
            found.append(Map(name=str(row.get("name")), wwid=str(row.get("uuid")), queueing=str(row.get("queueing") or ""),
                             selector=" ".join(str(groups[0].get("selector") or "").split()[:1]) if groups else "",
                             groups=tuple(frozenset(str(p.get("dev")) for p in _list(group.get("paths"))) for group in groups)))
        return found

    # -- questions ------------------------------------------------------------------------------------------------------

    def sessions_of(self, target: str) -> List[Session]:
        return [s for s in self.sessions if s.target == target.lower()]

    def node(self, target: str, address: str) -> Optional[Node]:
        return next((n for n in self.nodes if n.target == target.lower() and n.address == address), None)

    def automatic(self) -> Dict[str, FrozenSet[str]]:
        """What it logs in to at boot: the addresses of each target."""
        found: Dict[str, set] = {}
        for node in self.nodes:
            if node.automatic:
                found.setdefault(node.target, set()).add(node.address)
        return {target: frozenset(addresses) for target, addresses in found.items()}

    def map(self, wwid: str) -> Optional[Map]:
        return next((m for m in self.maps if m.wwid.lower() == wwid.lower()), None)

    def mounted(self, directory: str) -> Optional[Block]:
        """The device mounted there; ``None`` when nothing is."""
        return next((b for b in self.blocks.values() if directory in b.mountpoints), None)

    def disks_under(self, directory: str) -> List[Block]:
        """The disks on which stands what is mounted there: several when there are several paths."""
        block = self.mounted(directory)
        if block is None:
            return []
        return [self.blocks[name] for name in block.below | {block.kernel_name} if self.blocks[name].type == "disk"]

    def stands_on(self, directory: str, uuid: str) -> bool:
        """Whether what is mounted there is on the disk whose backstore has this UUID."""
        disks = self.disks_under(directory)
        return bool(disks) and all(disk.serial == uuid.lower() for disk in disks)

    def writable(self, directory: str) -> bool:
        line = self.mounts.get(directory)
        return line is not None and "rw" in line.options

    def in_fstab(self, directory: str) -> bool:
        """Whether ``/etc/fstab`` mounts it at boot, once the network is there, by a name that does not change."""
        line = self.fstab.get(directory)
        return line is not None and "_netdev" in line.options and "noauto" not in line.options and stable_name(line.source)


def stable_name(source: str) -> bool:
    """Whether a name of /etc/fstab stays with its disk: not the ones given in the order of arrival (``/dev/sda``, ``/dev/dm-0``)."""
    if re.match(r"(UUID|LABEL|PARTUUID|PARTLABEL|ID)=.", source):
        return True
    return bool(re.match(r"/dev/(disk/by-|mapper/.)", source))


# ---------------------------------------------------------------------------
# lines of scripts for the guests
# ---------------------------------------------------------------------------


def by_path(target: str, address: str, lun: int = 0) -> str:
    """The name of a disk on a client that says where it comes from."""
    return f"/dev/disk/by-path/ip-{address}:{PORT}-iscsi-{target}-lun-{lun}"


def wait_script(target: str, address: str, disks: int = 1) -> str:
    """The line of a script that waits for the first *disks* disks of a session.  They come up to a second after the login, which does
    not wait for them: ``udevadm settle`` alone often ends before their first event."""
    return f"udevadm wait --timeout=20 {' '.join(by_path(target, address, lun) for lun in range(disks))}\n"


def session_script(target: str, address: str, automatic: bool = True, chap: Optional[Tuple[str, str]] = None,
                   mutual: Optional[Tuple[str, str]] = None, settings: Optional[Mapping[str, str]] = None, login: bool = True,
                   disks: int = 1) -> str:
    """The lines of a script that make the record of a target, without a discovery, log in to it and wait for its first *disks* disks."""
    record = f"iscsiadm -m node -T {target} -p {address}:{PORT}"
    values = {"node.startup": "automatic" if automatic else "manual", **(settings or {})}
    if chap:
        values.update({"node.session.auth.authmethod": "CHAP", "node.session.auth.username": chap[0], "node.session.auth.password": chap[1]})
    if mutual:
        values.update({"node.session.auth.username_in": mutual[0], "node.session.auth.password_in": mutual[1]})
    script = f"{record} > /dev/null 2>&1 || {record} -o new > /dev/null\n"
    script += "".join(f"{record} -o update -n '{key}' -v '{value}'\n" for key, value in values.items())
    return script + (f"{record} --login > /dev/null\n{wait_script(target, address, disks)}" if login else "")
