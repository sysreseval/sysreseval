"""Finding out why a host is slow: services that take the processor, the memory or a disk, and what bounds them.

Used by the host performance lab (``lab/sre/_DRAFT_misc/host-performance.py``), whose machines are guests with a kernel of
their own (``lib/uml.py``): the ``/proc`` of an ordinary machine is that of the host it runs on.

**What is given on a machine** (functions returning lines of a bash script, for ``uml.guest_script()``):

- :func:`services_script`: the services of a machine, all of them the program ``lib/host_load.py`` under their own names, a
  unit each, their settings, and the command ``load`` that puts them under load for ten minutes at most;
- :func:`slow_disks_script`: disks whose every request takes some tens of milliseconds, whatever the host is (device-mapper's
  ``delay``), set up again at each boot.  **50 ms at least**: below, the kernel polls and the processor looks busy;
- :func:`records_script`: the records of sysstat for days that never were (``lib/sar_record.py``).

**What the grader reads**: :func:`unit_cmds` and :class:`Unit` (a limit in effect, and the one the files give after a reboot),
:func:`parse_settings`, :func:`parse_swaps`, :func:`fstab_cmd`, :func:`last_sysctl`, :func:`calendar_minutes`.

**The alert on pressure**: :func:`alert_script` (the reference), :func:`alert_output`, :func:`alert_cases`.
"""
import base64
import json
import random
import re
import shlex
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import uml
from program_check import ProgramCase

SERVICE_DIR = "/usr/local/lib/services"
LOAD_MINUTES = 10
MIN_DELAY_MS = 50
MIB = 1 << 20
_NAME = re.compile(r"[a-z][a-z0-9-]{1,14}")         # 15 characters: what the kernel keeps of the name of a process


def _source(name: str) -> str:
    return (Path(__file__).resolve().parent / name).read_text()


# ---------------------------------------------------------------------------
# the services
# ---------------------------------------------------------------------------


def check_name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise ValueError(f"bad name of a service {name!r}")
    return name


def plan_text(plan: Mapping[str, dict]) -> str:
    """What each service does, as the program reads it."""
    return base64.b64encode(zlib.compress(json.dumps(dict(plan), sort_keys=True).encode(), 9)).decode() + "\n"


def service_unit(name: str, lines: Iterable[str] = (), restart: str = "on-failure") -> str:
    """The unit of a service; *lines* are added to its section ``[Service]``."""
    more = "".join(line + "\n" for line in lines)
    return (f"[Unit]\nDescription=Service {check_name(name)}\nAfter=local-fs.target\n\n"
            f"[Service]\nExecStart=/usr/local/bin/{name}\nRestart={restart}\n{more}\n[Install]\nWantedBy=multi-user.target\n")


def load_command(groups: Mapping[str, Sequence[str]], start_units: bool = False) -> str:
    """The command ``load``: ``load <group>`` puts the services of a group under load, ``load stop`` ends it.  With
    *start_units* the services run during the load only."""
    every = " ".join(dict.fromkeys(name for names in groups.values() for name in names))
    choices = "|".join(groups)
    cases = "".join(f"    {shlex.quote(key)}) names={shlex.quote(' '.join(names))} ;;\n" for key, names in groups.items())
    stop = f"systemctl stop {every}\n    systemctl reset-failed {every} 2>/dev/null" if start_units else ":"
    start = "systemctl start $names" if start_units else ":"
    return f"""#!/bin/sh
# load: puts services of this machine under load, {LOAD_MINUTES} minutes at most
usage() {{ echo "usage: load {choices}|stop|status" >&2; exit 2; }}
end() {{
    rm -f /run/load
    {stop}
}}
[ $# = 1 ] || usage
case $1 in
{cases}    stop) end; echo "No load any more."; exit 0 ;;
    status)
        if read -r until names 2>/dev/null < /run/load && [ "$(date +%s)" -lt "$until" ]; then
            echo "Under load until $(date -d "@$until" +%T): $names"
        else
            echo "No load."
        fi
        exit 0 ;;
    *) usage ;;
esac
end
until=$(($(date +%s) + {LOAD_MINUTES * 60}))
echo "$until $names" > /run/load
{start}
echo "Under load until $(date -d "@$until" +%T) (load stop ends it before): $names"
"""


def services_script(plan: Mapping[str, dict], units: Mapping[str, str], settings: Mapping[str, str] = {},
                    load: str = "", enabled: Iterable[str] = ()) -> str:
    """The lines that install the services of *plan* (``{name: {"work": ..., ...}}``, the works are those of
    ``lib/host_load.py``) with their *units* (``{name: text}``), their *settings* (``{name: text of /etc/NAME.conf}``) and the
    command *load*; those of *enabled* are started, now and at each boot."""
    if set(units) != set(plan) or not set(settings) <= set(plan) or not set(enabled) <= set(plan):
        raise ValueError("a unit per service, and nothing for a service that is not in the plan")
    script = uml.write_file(f"{SERVICE_DIR}/service", _source("host_load.py"), 0o755)
    script += uml.write_file(f"{SERVICE_DIR}/plan", plan_text(plan), 0o600)
    for name in plan:
        script += f"ln -sf {SERVICE_DIR}/service /usr/local/bin/{check_name(name)}\n"
        script += uml.write_file(f"/etc/systemd/system/{name}.service", units[name])
        if name in settings:
            script += uml.write_file(f"/etc/{name}.conf", settings[name])
    if load:
        script += uml.write_file("/usr/local/sbin/load", load, 0o755)
    script += "systemctl daemon-reload\n"
    names = " ".join(enabled)
    return script + (f"systemctl enable -q --now {names}\n" if names else "")


# ---------------------------------------------------------------------------
# slow disks
# ---------------------------------------------------------------------------


def format_script(disk: str, swap_mb: int = 0) -> str:
    """The lines that make an ext4 on *disk*, with ``swapfile`` of *swap_mb* in it: before the disk is made slow, and without
    the work ext4 leaves for later (it would keep a slow disk busy for minutes)."""
    script = f"mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 {disk}\nmount {disk} /mnt\n"
    if swap_mb:
        script += f"fallocate -l {swap_mb}M /mnt/swapfile\nchmod 600 /mnt/swapfile\nmkswap -q /mnt/swapfile\n"
    return script + "umount /mnt\n"


def slow_disks_script(disks: Mapping[str, Tuple[str, int]], mounts: Mapping[str, Tuple[str, Optional[int]]] = {}) -> str:
    """The lines that make ``/dev/mapper/<name>`` of each ``{name: (disk, milliseconds)}``: the disk, each request of which
    takes that time (0: a disk that is not slow, under a name like the others), and mount each one on ``/srv/<name>``, now and at
    each boot, with the options and the priority of its ``swapfile`` given by *mounts* (``{name: (options, priority)}``; by
    default ``defaults`` and no swap).

    The disks become slow last, and the delays go first at a shutdown: to probe and to mount a slow disk takes ten seconds, and
    what a swap area holds is read again page by page."""
    text = ("#!/bin/sh\n# the disks of this machine: each request takes the time given here, in milliseconds\n"
            "table() {\n    echo \"0 $(blockdev --getsz $1) delay $1 0 $2 $1 0 $2\"\n}\n"
            "delays() {\n    dmsetup load $1 --table \"$(table $2 $3)\" && dmsetup resume $1\n}\n"
            "case $1 in\nmake)\n    modprobe dm-delay\n")
    fstab = ""
    for name, (disk, delay) in disks.items():
        check_name(name)
        if delay and delay < MIN_DELAY_MS:
            raise ValueError(f"{delay} ms: below {MIN_DELAY_MS} the kernel polls, and the processor looks busy")
        text += f"    [ -e /dev/mapper/{name} ] || dmsetup create {name} --table \"$(table {disk} 0)\"\n"
        options, priority = mounts.get(name, ("defaults", None))
        fstab += f"/dev/mapper/{name} /srv/{name} ext4 {options} 0 0\n"
        if priority is not None:
            fstab += f"/srv/{name}/swapfile none swap sw,pri={priority} 0 0\n"
    text += "    ;;\nstart)\n" + "".join(f"    delays {name} {disk} {delay}\n" for name, (disk, delay) in disks.items() if delay)
    text += "    ;;\nstop)\n" + "".join(f"    delays {name} {disk} 0\n" for name, (disk, delay) in disks.items() if delay)
    text += "    ;;\nesac\n"
    make = ("[Unit]\nDescription=The disks of this machine\nDefaultDependencies=no\n"
            "After=systemd-udevd.service systemd-modules-load.service\n"
            "Before=local-fs-pre.target swap.target shutdown.target\nWants=local-fs-pre.target\nConflicts=shutdown.target\n\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/slow-disks make\n\n"
            "[Install]\nWantedBy=sysinit.target\n")
    slow = ("[Unit]\nDescription=The time each request to the disks takes\nAfter=local-fs.target swap.target\n\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/slow-disks start\n"
            "ExecStop=/usr/local/sbin/slow-disks stop\n\n[Install]\nWantedBy=multi-user.target\n")
    points = " ".join(f"/srv/{name}" for name in disks)
    return (uml.write_file("/usr/local/sbin/slow-disks", text, 0o755)
            + uml.write_file("/etc/systemd/system/disks.service", make)
            + uml.write_file("/etc/systemd/system/slow-disks.service", slow)
            + f"mkdir -p {points}\ncat >> /etc/fstab <<'END'\n{fstab}END\nsystemctl daemon-reload\n"
            + "systemctl enable -q --now disks\nudevadm settle -t 10\n"
            + "".join(f"mount {point}\n" for point in points.split()) + "swapon -a\n"
            + "systemctl enable -q --now slow-disks\n")


def disk_names(name: str, disk: str, index: int) -> Set[str]:
    """What a student may call a disk of :func:`slow_disks_script`, the *index*-th one."""
    short = disk.rpartition("/")[2]
    return {name, f"/dev/mapper/{name}", f"/srv/{name}", f"dm-{index}", f"/dev/dm-{index}", short, f"/dev/{short}"}


# ---------------------------------------------------------------------------
# the records of the past
# ---------------------------------------------------------------------------


def records_script(spec: dict, directory: str = "/var/log/sysstat") -> str:
    """The lines that write the ``saDD`` files of the days of *spec* (``lib/sar_record.py``); neither the program nor the
    description of the days stays on the machine."""
    return (uml.write_file("/run/sre-records.py", _source("sar_record.py"), 0o600)
            + uml.write_file("/run/sre-records.json", json.dumps(spec), 0o600)
            # a project restored weeks later keeps them (sysstat deletes the records of more than 7 days by itself)
            + "sed -i 's/^HISTORY=.*/HISTORY=28/' /etc/sysstat/sysstat\n"
            + f"mkdir -p {directory}\npython3 -I /run/sre-records.py /run/sre-records.json {directory}\n"
              "rm -f /run/sre-records.py /run/sre-records.json\n")


# ---------------------------------------------------------------------------
# readers: units and their limits
# ---------------------------------------------------------------------------

UNIT_PROPS = ("LoadState", "ActiveState", "UnitFileState", "MainPID", "NeedDaemonReload", "Result", "ControlGroup", "Slice",
              "CPUQuotaPerSecUSec", "CPUWeight", "MemoryMax", "IOWriteBandwidthMax", "TasksMax", "TasksCurrent",
              "OOMScoreAdjust", "TimersCalendar", "TimersMonotonic", "ExecMainStatus", "WantedBy")
_SPAN = {"us": 1, "ms": 1000, "s": 10 ** 6, "min": 60 * 10 ** 6, "h": 3600 * 10 ** 6, "d": 86400 * 10 ** 6}


def unit_cmds(unit: str) -> Dict[str, str]:
    """The commands (for ``marked_cmd()``) that show a unit; read them with :meth:`Unit.from_marked`."""
    props = " ".join(f"-p {prop}" for prop in UNIT_PROPS)
    kernel = (f"g=/sys/fs/cgroup$(systemctl show -P ControlGroup {unit}); [ $g != /sys/fs/cgroup ] && cd $g && "
              "for f in cpu.max memory.max io.max pids.max cpu.weight; do echo \"$f $(tr '\\n' ' ' < $f)\"; done; "
              f"p=$(systemctl show -P MainPID {unit}); [ \"${{p:-0}}\" = 0 ] || echo \"oom_score_adj $(cat /proc/$p/oom_score_adj)\"")
    return {f"show.{unit}": f"systemctl show {unit} {props}", f"cat.{unit}": f"systemctl cat {unit}",
            f"kernel.{unit}": kernel}


def timespan_us(text: str) -> Optional[int]:
    """``250ms``, ``1s 500ms``, ``5min`` in microseconds; ``None`` for ``infinity`` and what is not a time."""
    parts = re.findall(r"(\d+(?:\.\d+)?)(us|ms|min|s|h|d)\b", text or "")
    if not parts or re.sub(r"[\d.\s]|us|ms|min|s|h|d", "", text):
        return None
    return round(sum(float(value) * _SPAN[unit] for value, unit in parts))


def size_bytes(text: str, base: int = 1024) -> Optional[int]:
    """A size as systemd reads it: ``64M``, ``65536K``, ``67108864``; the rates of the disks count by 1000 (*base*)."""
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([KMGT]?)B?", (text or "").strip())
    if not match:
        return None
    return round(float(match[1]) * base ** " KMGT".index(match[2] or " "))


@dataclass(frozen=True)
class Unit:
    """A unit as systemd sees it (*show*), as the kernel applies it (*kernel*), and its files (*files*: path and text, in the
    order in which they count)."""
    show: Dict[str, str]
    kernel: Dict[str, str]
    files: Tuple[Tuple[str, str], ...]

    @classmethod
    def from_marked(cls, found: Mapping[str, Tuple[str, Optional[int]]], unit: str) -> "Unit":
        show: Dict[str, str] = {}
        for line in found.get(f"show.{unit}", ("", None))[0].splitlines():
            key, equal, value = line.partition("=")
            if equal:
                show[key] = show[key] + "\n" + value if key in show else value
        kernel = {}
        for line in found.get(f"kernel.{unit}", ("", None))[0].splitlines():
            key, _, value = line.partition(" ")
            kernel[key] = value.strip()
        files: List[Tuple[str, List[str]]] = []
        for line in found.get(f"cat.{unit}", ("", None))[0].splitlines():
            if re.fullmatch(r"# /\S+", line):
                files.append((line[2:], []))
            elif files:
                files[-1][1].append(line)
        return cls(show, kernel, tuple((path, "\n".join(lines)) for path, lines in files))

    @property
    def active(self) -> bool:
        return self.show.get("ActiveState") == "active"

    @property
    def enabled(self) -> bool:
        return self.show.get("UnitFileState") == "enabled"

    def after_boot(self, key: str) -> List[str]:
        """The values the files give to *key* at the next boot: those of ``/run`` are gone by then, and an empty value
        forgets what comes before."""
        values: List[str] = []
        for path, text in self.files:
            if path.startswith("/run/"):
                continue
            for line in text.replace("\\\n", " ").splitlines():            # a line may go on after a backslash
                name, equal, value = line.partition("=")
                if equal and name.strip() == key:
                    values = values + [value.strip()] if value.strip() else []
        return values

    # ----- the limits: (in effect, after a boot), None = no limit
    #
    # In effect = in the files of the kernel.  After a drop-in and `systemctl daemon-reload`, `systemctl show` gives the new
    # limit at once, and the running service keeps the old one until it is started again (a limit taken away also).

    def cpu_quota(self) -> Tuple[Optional[float], Optional[float]]:
        """In percent of one processor."""
        now = re.fullmatch(r"(\d+) (\d+)", self.kernel.get("cpu.max", ""))
        later = self.after_boot("CPUQuota")
        match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*%", later[-1]) if later else None
        return (100 * int(now[1]) / int(now[2]) if now else None), (float(match[1]) if match else None)

    def memory_max(self) -> Tuple[Optional[int], Optional[int]]:
        """For a service that does not run, in effect = what its next start gets."""
        later = self.after_boot("MemoryMax")
        return size_bytes(self.kernel.get("memory.max") or self.show.get("MemoryMax", "")), (size_bytes(later[-1]) if later else None)

    def write_max(self) -> Tuple[Dict[str, int], Dict[str, int]]:
        """``{disk: bytes per second}``; the kernel names a disk by its numbers (``98:16``), a file by a path."""
        now = {disk: int(rate) for disk, rate in re.findall(r"(\d+:\d+)(?: \w+=\w+)*? wbps=(\d+)", self.kernel.get("io.max", ""))}
        later = {}
        for line in self.after_boot("IOWriteBandwidthMax"):
            words = line.split()
            if len(words) == 2 and size_bytes(words[1], 1000) is not None:
                later[words[0]] = size_bytes(words[1], 1000)
        return now, later

    def oom_adjust(self) -> Tuple[Optional[int], Optional[int]]:
        """In effect = what the running process has."""
        later = self.after_boot("OOMScoreAdjust")
        return _int(self.kernel.get("oom_score_adj")), (_int(later[-1]) if later else None)


def _int(text: Optional[str]) -> Optional[int]:
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# readers: settings, swap, sysctl, timers
# ---------------------------------------------------------------------------


def parse_settings(text: Optional[str]) -> Dict[str, str]:
    """The lines ``name = value`` of a settings file, as the services read them."""
    found = {}
    for line in (text or "").splitlines():
        key, equal, value = line.split("#")[0].partition("=")
        if equal:
            found[key.strip()] = value.strip()
    return found


@dataclass(frozen=True)
class Swap:
    name: str
    size: int               # KiB
    used: int
    priority: int


def parse_swaps(text: Optional[str]) -> List[Swap]:
    """``/proc/swaps``."""
    found = []
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) == 5 and words[2].isdigit():
            found.append(Swap(words[0], int(words[2]), int(words[3]), int(words[4])))
    return found


def fstab_cmd() -> str:
    """The lines of ``/etc/fstab``: the device behind each source, the mount point, the type and the options."""
    return ("grep -vE '^[[:space:]]*(#|$)' /etc/fstab | while read -r s m t o r; do "
            "echo \"$(readlink -f \"$(findfs \"$s\" 2>/dev/null || echo \"$s\")\") $m $t $o\"; done")


def parse_fstab(text: Optional[str]) -> List[Tuple[str, str, str, List[str]]]:
    found = []
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) == 4:
            found.append((words[0], words[1], words[2], words[3].split(",")))
    return found


SYSCTL_CMD = "systemd-analyze cat-config sysctl.d"


def last_sysctl(text: Optional[str], key: str) -> Optional[str]:
    """The value that the files of sysctl.d (:data:`SYSCTL_CMD`) give to *key* at boot."""
    value = None
    for line in (text or "").splitlines():
        name, equal, given = line.partition("=")
        if equal and not line.lstrip().startswith(("#", ";")) and name.strip().lstrip("-").replace("/", ".") == key:
            value = given.strip()
    return value


def calendar_minutes(expression: str) -> Optional[Set[int]]:
    """The minutes of the hour of an ``OnCalendar=`` that comes back every hour of every day, else ``None``.  Read in the form
    systemd shows (``*-*-* *:00/5:00``) and in those people write (``*:0/5``)."""
    words = [word for word in (expression or "").split() if not re.fullmatch(r"\*-\*-\*|UTC", word)]
    if words == ["hourly"]:
        return {0}
    if len(words) != 1 or not re.fullmatch(r"\*:[^:]+(:0?0)?", words[0]):
        return None
    minutes: Set[int] = set()
    for part in words[0].split(":")[1].split(","):
        match = re.fullmatch(r"(?:(\*)|(\d{1,2})(?:\.\.(\d{1,2}))?)(?:/(\d{1,2}))?", part)
        if not match or match[4] == "0":
            return None
        first = int(match[2] or 0)
        last = int(match[3]) if match[3] else 59 if match[1] or match[4] else first
        minutes |= set(range(first, last + 1, int(match[4] or 1)))
    return minutes if max(minutes) < 60 else None


def timer_period(show: Mapping[str, str]) -> Optional[int]:
    """The minutes between two runs of a timer, when they are regular."""
    minutes: Set[int] = set()
    for expression in re.findall(r"OnCalendar=(.*?) ;", show.get("TimersCalendar", "")):
        found = calendar_minutes(expression)
        if found is None:
            return None
        minutes |= found
    spans = [timespan_us(value) for value in re.findall(r"OnUnit(?:Active|Inactive)USec=(.*?) ;", show.get("TimersMonotonic", ""))]
    if minutes and not spans:
        ordered = sorted(minutes)
        gaps = {later - earlier for earlier, later in zip(ordered, [*ordered[1:], ordered[0] + 60])}
        return gaps.pop() if len(gaps) == 1 else None
    if spans and not minutes and len(spans) == 1 and spans[0] and spans[0] % (60 * 10 ** 6) == 0:
        return spans[0] // (60 * 10 ** 6)
    return None


# ---------------------------------------------------------------------------
# the alert on pressure
# ---------------------------------------------------------------------------


def pressure_text(some: Sequence[float], full: Sequence[float]) -> str:
    """A file of ``/proc/pressure``: the averages of ``some`` and of ``full`` over 10, 60 and 300 seconds."""
    return "".join(f"{kind} avg10={a:.2f} avg60={b:.2f} avg300={c:.2f} total={int(c * 3 * 10 ** 6)}\n"
                   for kind, (a, b, c) in (("some", some), ("full", full)))


def alert_output(threshold: int, files: Sequence[Tuple[str, str]]) -> Tuple[str, int]:
    """What the script must print for these files (path and text), and its exit status."""
    lines = []
    for path, text in files:
        value = re.search(r"^some avg10=(\S+)", text, re.M)[1]
        if float(value) > threshold:
            lines.append(f"{path.rpartition('/')[2]} {value}\n")
    return "".join(lines), int(bool(lines))


def alert_script() -> str:
    """The reference solution."""
    return """#!/bin/sh
# pressure-alert THRESHOLD FILE...: the resources under pressure
threshold=$1
shift
awk -v threshold="$threshold" '
    $1 == "some" {
        split($2, part, "=")
        name = FILENAME
        sub(".*/", "", name)
        if (part[2] + 0 > threshold + 0) { print name, part[2]; found = 1 }
    }
    END { exit found }' "$@"
"""


def alert_cases(program: str, seed: str) -> Tuple[Dict[str, str], List[ProgramCase]]:
    """Hidden files and runs of the script: ``some`` and not ``full``, the average over 10 seconds, numbers and not texts (9.50
    is below 10), a value equal to the threshold, an order of files that is not the usual one, a calm host."""
    rnd = random.Random(f"{seed}/pressure")
    low = lambda top: round(rnd.uniform(0, top), 2)
    threshold = rnd.randrange(12, 30)
    files = {
        "busy/cpu": pressure_text((threshold + rnd.uniform(5, 40), low(9), low(9)), (0, 0, 0)),
        "busy/memory": pressure_text((9.5, threshold + 20.5, threshold + 11.25), (low(3), low(3), low(3))),
        "busy/io": pressure_text((100 - low(20), 90.5, 45.25), (threshold - 2, 50.0, 20.0)),
        "calm/cpu": pressure_text((threshold, 60.0, 70.0), (0, 0, 0)),
        "calm/memory": pressure_text((0, 0, 0), (0, 0, 0)),
        "calm/io": pressure_text((low(8), threshold + 30.0, 12.0), (threshold + 40.0, 3.0, 1.0)),
    }

    def case(key: str, limit: int, names: Sequence[str]) -> ProgramCase:
        output, status = alert_output(limit, [(name, files[name]) for name in names])
        return ProgramCase(key, f"{program} {limit} {' '.join(names)}", output, status=status)
    return files, [
        case("busy", threshold, ["busy/cpu", "busy/memory", "busy/io"]),
        case("calm", threshold, ["calm/cpu", "calm/memory", "calm/io"]),
        case("order", 5, ["busy/memory", "calm/memory", "busy/cpu"]),
    ]
