"""LVM (and the file systems on it) as a grader reads it, and a few lines of scripts for the states.

A machine is read once: :func:`report_cmds` gives the commands of one ``sysadmin.marked_cmd()`` (the reports of ``pvs``,
``vgs`` and ``lvs`` in JSON, the mounts, ``/etc/fstab``, the size of the file systems) and :meth:`Storage.from_marked` reads
their outputs::

    out, _ = self.test("disks1", uml.guest_cmd(marked_cmd(lvm.report_cmds())), timeout=uml.TEST_TIMEOUT, allow_error=True)
    st = lvm.Storage.from_marked(parse_marked(out))
    st.disks("office")                                    # {"/dev/ubdb", "/dev/ubdc"}
    docs = st.volume("office", "docs")                    # None, or a Volume (its size in bytes, its segment type...)
    st.disks_of(docs)                                     # the disks its extents are on, through RAID, thin and cache layers
    st.mounted(docs, "/srv/docs", "ext4"), st.in_fstab(docs, "/srv/docs", "ext4")

Everything is ``None``, empty or false on an output that is empty or cut: the first pass of ``grade()``, a machine that does
not answer.  Used by the LVM lab (``lab/sre/_DRAFT_misc/lvm.py``), where the commands run in the guest of ``lib/uml.py``.
Measured with LVM 2.03.31 (Debian 13).
"""
import json
import random
import re
import string
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

MIB = 1024 * 1024
#: The physical volume of a disk that is gone, as the reports name it.
MISSING = "[unknown]"

_PV_FIELDS = ("pv_name", "pv_uuid", "vg_name", "vg_uuid", "pv_size", "pv_free", "pv_missing")
_VG_FIELDS = ("vg_name", "vg_uuid", "vg_extent_size", "vg_size", "vg_free", "pv_count", "vg_missing_pv_count",
              "vg_autoactivation")
_LV_FIELDS = ("vg_name", "vg_uuid", "lv_name", "lv_path", "lv_dm_path", "lv_size", "lv_layout", "lv_role", "origin",
              "pool_lv", "data_percent", "sync_percent", "lv_permissions", "lv_active", "lv_health_status",
              "lv_autoactivation", "cache_mode", "segtype", "data_stripes", "stripe_size", "devices")

# The size of the file system of each active volume: from its superblock, and for a mounted XFS from the kernel (its
# superblock on the disk may still tell the size of before)
_FS_CMD = (
    "for p in $(lvs --noheadings -o lv_path 2>/dev/null); do [ -b \"$p\" ] || continue; "
    "t=$(blkid -p -s TYPE -o value \"$p\" 2>/dev/null); n=; "
    "if [ \"$t\" = xfs ]; then m=$(findmnt -n -f -o TARGET -S \"$p\"); [ -n \"$m\" ] && "
    "n=$(xfs_info \"$m\" 2>/dev/null | sed -n 's/^data .*bsize=\\([0-9]*\\) *blocks=\\([0-9]*\\),.*/\\1 \\2/p'); fi; "
    "[ -n \"$n\" ] || n=$(blkid -p -s FSBLOCKSIZE -s FSLASTBLOCK -o export \"$p\" 2>/dev/null | "
    "awk -F= '{v[$1]=$2} END {print v[\"FSBLOCKSIZE\"], v[\"FSLASTBLOCK\"]}'); "
    "echo \"$p ${t:--} $n\"; done")


def report_cmds() -> Dict[str, str]:
    """The commands to give to ``sysadmin.marked_cmd()``, with others of the lab when it needs them."""
    options = "--reportformat json --units b --nosuffix"
    return {
        "pvs": f"pvs {options} -o {','.join(_PV_FIELDS)} 2>/dev/null",
        "vgs": f"vgs {options} -o {','.join(_VG_FIELDS)} 2>/dev/null",
        "lvs": f"lvs -a {options} -o {','.join(_LV_FIELDS)} 2>/dev/null",
        "mounts": "findmnt -J -o SOURCE,TARGET,FSTYPE,OPTIONS",
        "fstab": "findmnt -J --tab-file /etc/fstab --evaluate -o SOURCE,TARGET,FSTYPE,OPTIONS",
        "fs": _FS_CMD,
    }


# ---------------------------------------------------------------------------
# what is read
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PhysicalVolume:
    device: str
    uuid: str
    vg: str                     # '' = in no group
    vg_uuid: str
    size: int                   # bytes, as every size here
    free: int
    missing: bool

    @property
    def used(self) -> int:
        return self.size - self.free


@dataclass(frozen=True)
class Group:
    name: str
    uuid: str
    extent_size: int
    size: int
    free: int
    disks: int
    missing: int                # disks that are gone
    autoactivation: bool


@dataclass(frozen=True)
class Volume:
    vg: str
    vg_uuid: str
    name: str                   # without the brackets of a hidden volume
    hidden: bool
    path: str
    dm_path: str
    size: int
    layout: FrozenSet[str]      # {'linear'}, {'raid', 'raid1'}, {'thin', 'sparse'}, {'thin', 'pool'}, {'cache'}...
    role: FrozenSet[str]        # {'public'}, {'public', 'snapshot', 'thinsnapshot'}...
    origin: str
    pool: str
    data_percent: Optional[float]
    sync_percent: Optional[float]
    read_only: bool
    active: bool
    health: str                 # '' = good, 'partial', 'refresh needed'...
    autoactivation: bool
    cache_mode: str
    segment_type: str           # of the first segment: 'linear', 'raid1', 'raid5', 'thin', 'thin-pool', 'cache'
    data_stripes: int
    stripe_size: int
    devices: Tuple[str, ...]    # of every segment, without their first extent: disks, or hidden volumes

    @property
    def is_snapshot(self) -> bool:
        return "snapshot" in self.role

    @property
    def is_thin_snapshot(self) -> bool:
        return "thinsnapshot" in self.role

    @property
    def in_sync(self) -> bool:
        return self.sync_percent is not None and self.sync_percent >= 100


@dataclass(frozen=True)
class Mount:
    source: str
    target: str
    fstype: str
    options: FrozenSet[str]


@dataclass(frozen=True)
class FileSystem:
    fstype: str                 # '' when nothing is recognised
    size: Optional[int]


def _int(text, default: int = 0) -> int:
    try:
        return int(float(text))
    except (TypeError, ValueError):
        return default


def _percent(text) -> Optional[float]:
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _words(text) -> FrozenSet[str]:
    return frozenset(w for w in str(text or "").split(",") if w)


def _bare(name: str) -> str:
    """The name of a volume without the brackets of a hidden one."""
    return name[1:-1] if name.startswith("[") and name.endswith("]") else name


def _report(text: Optional[str], kind: str) -> List[dict]:
    """The rows of a report of LVM in JSON (``json`` and ``json_std`` formats)."""
    try:
        report = json.loads(text or "")["report"]
        return [row for part in report for row in part.get(kind, []) if isinstance(row, dict)]
    except (ValueError, KeyError, TypeError, AttributeError):
        return []


def _filesystems(text: Optional[str]) -> List[Mount]:
    """What ``findmnt -J`` printed, its tree made flat."""
    found: List[Mount] = []

    def walk(rows):
        for row in rows:
            if not isinstance(row, dict):
                continue
            found.append(Mount(source=str(row.get("source") or ""), target=str(row.get("target") or ""),
                               fstype=str(row.get("fstype") or ""), options=_words(row.get("options"))))
            walk(row.get("children") or [])

    try:
        walk(json.loads(text or "").get("filesystems") or [])
    except (ValueError, AttributeError, TypeError):
        return []
    return found


def _volumes(rows: List[dict]) -> List[Volume]:
    """One :class:`Volume` per logical volume: the report has one row per segment."""
    grouped: Dict[Tuple[str, str], List[dict]] = {}
    for row in rows:
        grouped.setdefault((row.get("vg_uuid", ""), row.get("lv_name", "")), []).append(row)
    volumes = []
    for (vg_uuid, name), segments in grouped.items():
        first = segments[0]
        devices: List[str] = []
        for segment in segments:
            for word in str(segment.get("devices") or "").split(","):
                device = re.sub(r"\(\d+\)$", "", word.strip())
                if device and device not in devices:
                    devices.append(device)
        volumes.append(Volume(
            vg=first.get("vg_name", ""), vg_uuid=vg_uuid, name=_bare(name), hidden=_bare(name) != name,
            path=first.get("lv_path", ""), dm_path=first.get("lv_dm_path", ""), size=_int(first.get("lv_size")),
            layout=_words(first.get("lv_layout")), role=_words(first.get("lv_role")),
            origin=_bare(first.get("origin", "")), pool=_bare(first.get("pool_lv", "")),
            data_percent=_percent(first.get("data_percent")), sync_percent=_percent(first.get("sync_percent")),
            read_only=str(first.get("lv_permissions", "")).startswith("read-only"),
            active=str(first.get("lv_active", "")).startswith("active"), health=first.get("lv_health_status", ""),
            autoactivation=first.get("lv_autoactivation") == "enabled", cache_mode=first.get("cache_mode", ""),
            segment_type=first.get("segtype", ""), data_stripes=_int(first.get("data_stripes")),
            stripe_size=_int(first.get("stripe_size")), devices=tuple(devices)))
    return volumes


class Storage:
    """The physical volumes, the groups, the volumes and the mounts of one machine."""

    def __init__(self, pvs: Optional[str] = "", vgs: Optional[str] = "", lvs: Optional[str] = "",
                 mounts: Optional[str] = "", fstab: Optional[str] = "", fs: Optional[str] = ""):
        self.physical_volumes = [PhysicalVolume(
            device=row.get("pv_name", ""), uuid=row.get("pv_uuid", ""), vg=row.get("vg_name", ""),
            vg_uuid=row.get("vg_uuid", ""), size=_int(row.get("pv_size")), free=_int(row.get("pv_free")),
            missing=bool(row.get("pv_missing"))) for row in _report(pvs, "pv")]
        self.groups = [Group(
            name=row.get("vg_name", ""), uuid=row.get("vg_uuid", ""), extent_size=_int(row.get("vg_extent_size")),
            size=_int(row.get("vg_size")), free=_int(row.get("vg_free")), disks=_int(row.get("pv_count")),
            missing=_int(row.get("vg_missing_pv_count")), autoactivation=row.get("vg_autoactivation") == "enabled")
            for row in _report(vgs, "vg")]
        self.volumes = _volumes(_report(lvs, "lv"))
        self.mounts = _filesystems(mounts)
        self.fstab = _filesystems(fstab)
        self.file_systems: Dict[str, FileSystem] = {}
        for line in (fs or "").splitlines():
            words = line.split()
            if len(words) >= 2 and words[0].startswith("/dev/"):
                size = _int(words[2]) * _int(words[3]) if len(words) >= 4 else 0
                self.file_systems[words[0]] = FileSystem("" if words[1] == "-" else words[1], size or None)

    @classmethod
    def from_marked(cls, sections: Mapping[str, Tuple[str, Optional[int]]]) -> "Storage":
        """From what ``sysadmin.parse_marked()`` gives for the commands of :func:`report_cmds`."""
        return cls(**{key: sections.get(key, ("", None))[0] for key in report_cmds()})

    # -- physical volumes and groups -----------------------------------------------------------------------------------

    def physical_volume(self, device: str) -> Optional[PhysicalVolume]:
        return next((pv for pv in self.physical_volumes if pv.device == device), None)

    def group(self, name: str) -> Optional[Group]:
        """The group of that name; ``None`` as well when two groups have it."""
        found = [group for group in self.groups if group.name == name]
        return found[0] if len(found) == 1 else None

    def group_on(self, device: str) -> Optional[Group]:
        """The group the disk belongs to, whatever its name."""
        pv = self.physical_volume(device)
        return next((group for group in self.groups if pv is not None and pv.vg_uuid and group.uuid == pv.vg_uuid), None)

    def disks(self, name: str) -> Set[str]:
        """The disks of a group (:data:`MISSING` among them for one that is gone); empty without that group."""
        group = self.group(name)
        return {pv.device for pv in self.physical_volumes if group is not None and pv.vg_uuid == group.uuid}

    # -- volumes -------------------------------------------------------------------------------------------------------

    def volume(self, vg: str, name: str) -> Optional[Volume]:
        """The volume of that name in the group of that name (one group only: see :meth:`group`)."""
        group = self.group(vg)
        return self._volume(group.uuid, name) if group is not None else None

    def _volume(self, vg_uuid: str, name: str) -> Optional[Volume]:
        return next((v for v in self.volumes if v.vg_uuid == vg_uuid and v.name == name), None)

    def disks_of(self, volume: Optional[Volume]) -> Set[str]:
        """The disks that hold the data of a volume: through its legs, its pool, its cache (:data:`MISSING` for a disk
        that is gone)."""
        found: Set[str] = set()
        seen: Set[str] = set()

        def walk(v: Optional[Volume]):
            if v is None or v.name in seen:
                return
            seen.add(v.name)
            for device in v.devices:
                if device.startswith("/dev/") or device == MISSING:
                    found.add(device)
                else:
                    walk(self._volume(v.vg_uuid, _bare(device)))
            if v.pool:
                walk(self._volume(v.vg_uuid, v.pool))

        walk(volume)
        return found

    def snapshots(self, volume: Optional[Volume]) -> List[Volume]:
        """The snapshots of a volume, classic and thin."""
        return [v for v in self.volumes if volume is not None and v.vg_uuid == volume.vg_uuid and v.is_snapshot
                and v.origin == volume.name]

    # -- file systems --------------------------------------------------------------------------------------------------

    @staticmethod
    def _find(mounts: List[Mount], volume: Optional[Volume], target: str, fstype: Optional[str]) -> Optional[Mount]:
        # the last one of a target is the one that is seen
        mount = next((m for m in reversed(mounts) if m.target == target), None)
        if volume is None or mount is None or mount.source not in (volume.path, volume.dm_path):
            return None
        return mount if fstype is None or mount.fstype == fstype else None

    def mount_of(self, volume: Optional[Volume], target: str, fstype: Optional[str] = None) -> Optional[Mount]:
        """The mount of the volume on *target*, ``None`` when something else, or nothing, is mounted there."""
        return self._find(self.mounts, volume, target, fstype)

    def mounted(self, volume: Optional[Volume], target: str, fstype: Optional[str] = None) -> bool:
        return self.mount_of(volume, target, fstype) is not None

    def in_fstab(self, volume: Optional[Volume], target: str, fstype: Optional[str] = None) -> bool:
        """Whether ``/etc/fstab`` mounts the volume there, named by a path, ``UUID=`` or ``LABEL=`` (``findmnt`` gives
        the device), without ``noauto``."""
        line = self._find(self.fstab, volume, target, None)
        return line is not None and "noauto" not in line.options and line.fstype in (fstype or line.fstype, "auto")

    def file_system(self, volume: Optional[Volume]) -> FileSystem:
        return self.file_systems.get(volume.path, FileSystem("", None)) if volume is not None else FileSystem("", None)

    def fills(self, volume: Optional[Volume], slack: int = 8 * MIB) -> bool:
        """Whether the file system of the volume has its size: not larger (it would be cut), nor smaller by more than
        *slack* bytes (it was not extended)."""
        size = self.file_system(volume).size
        return volume is not None and size is not None and volume.size - slack <= size <= volume.size


def parse_settings(text: Optional[str]) -> Dict[str, str]:
    """``{option: value}`` of the lines ``option=value`` that ``lvmconfig`` prints."""
    return dict(re.findall(r"^\s*(\w+)=(.*?)\s*$", text or "", re.M))


# ---------------------------------------------------------------------------
# for the states
# ---------------------------------------------------------------------------


def random_uuid(rng: Optional[random.Random] = None) -> str:
    """A UUID as LVM writes them, for ``pvcreate --uuid`` (with ``--norestorefile``)."""
    rng = rng or random
    letters = string.ascii_letters + string.digits
    return "-".join("".join(rng.choice(letters) for _ in range(n)) for n in (6, 4, 4, 4, 4, 4, 6))


def set_option(section: str, option: str, value: str) -> str:
    """The line of a script that gives an option of ``/etc/lvm/lvm.conf`` its value, in place of the one it had."""
    # awk rather than sed: the value may hold any character of a filter
    quoted = value.replace("\\", "\\\\").replace("'", "'\\''")
    return (f"awk -v line='\t{option} = {quoted}' '$1 == \"{option}\" && $2 == \"=\" {{next}} {{print}} "
            f"$1 == \"{section}\" && $2 == \"{{\" {{print line}}' /etc/lvm/lvm.conf > /etc/lvm/lvm.conf.new\n"
            f"cat /etc/lvm/lvm.conf.new > /etc/lvm/lvm.conf\nrm /etc/lvm/lvm.conf.new\n")


def wait_in_sync(*names: str, timeout: int = 60) -> str:
    """The lines of a script that wait until the copies of these mirrors (``group/volume``) are equal."""
    return "".join(
        f"for i in $(seq {timeout * 5}); do [ \"$(lvs --noheadings -o sync_percent {name} 2>/dev/null | tr -d ' ')\" "
        f"= 100.00 ] && break; sleep 0.2; done\n" for name in names)


_IN_USE = "/var/lib/misc/lvm-in-use"


def note_in_use() -> str:
    """The script that notes, before a save, the active volumes and what is mounted under ``/srv`` and ``/mnt``: a restored
    machine boots, and what was mounted by hand would be gone."""
    return (f"lvs --noheadings -o lv_full_name -S 'lv_active=active' 2>/dev/null | tr -d ' ' > {_IN_USE}.volumes || true\n"
            f"findmnt -rn -o SOURCE,TARGET,FSTYPE,OPTIONS | grep -E '^/dev/[^ ]+ /(srv|mnt)' > {_IN_USE}.mounts || true\n")


def use_again() -> str:
    """The script that activates and mounts again what :func:`note_in_use` noted and the boot did not bring back."""
    return (f"[ -f {_IN_USE}.volumes ] || exit 0\n"
            f"while read -r volume; do lvchange -qq -ay -K \"$volume\" < /dev/null 2>/dev/null || true; done < {_IN_USE}.volumes\n"
            f"while read -r source target fstype options; do mountpoint -q \"$target\" || "
            f"mount -t \"$fstype\" -o \"$options\" \"$source\" \"$target\" || true; done < {_IN_USE}.mounts\n"
            f"rm -f {_IN_USE}.volumes {_IN_USE}.mounts\n")
