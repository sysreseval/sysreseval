"""Containers made by hand: what a lab gives on a machine, and what its grader reads there.

A *box* is a container the student makes with the commands of the system (``unshare``, ``pivot_root``, ``ip netns``, the files of
the control groups, ``setpriv``).  Its commands are in ``/srv/boxes/<name>/start``, which the given unit ``box@<name>`` runs: the
unit starts it at boot, kills all its processes when it stops, and holds nothing of the solution.  Two programs come with it
(``PROGRAM_DIR``): ``box_run.py`` starts the containers that are given, from a settings file, and builds images;
``box_probe.py`` reads the machine for the grader and prints one JSON document.

Everything here is made of lines of bash scripts for the guest of a machine (``uml.guest_script()``)::

    script = boxes.install_script() + boxes.tree_script("/srv/boxes/demo/root", {"etc/motd": "hello\\n"})
    script += boxes.start_script("demo", "#!/bin/sh\\nexec unshare --pid --fork --mount-proc sleep infinity\\n")
    uml.guest_script(self, "m1", script)

and in ``grade()``::

    out, _ = self.test("m1", uml.guest_cmd(boxes.probe_cmd({"boxes": {"demo": {}}})), timeout=uml.TEST_TIMEOUT, allow_error=True)
    found = boxes.parse_probe(out)
    box = boxes.Box(found["boxes"].get("demo"))
    box.runs(["sleep", "infinity"]) and box.own("pid") and box.is_first
"""
import json
import re
import shlex
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import box_probe
from box_run import CAPABILITIES
from uml import write_file

BOXES = "/srv/boxes"
PROGRAM_DIR = "/usr/local/lib/boxes"
RUN, PROBE = f"{PROGRAM_DIR}/box_run.py", f"{PROGRAM_DIR}/box_probe.py"
SLEEP = ["sleep", "infinity"]
_NAME = re.compile(r"[a-z][a-z0-9]{0,11}")          # also the name of a network interface with a prefix

#: a start at boot; PATH with /bin and /sbin: after pivot_root the commands are those of the new root
UNIT = f"""[Unit]
Description=Box %i ({BOXES}/%i/start)
After=network.target local-fs.target

[Service]
Type=exec
Environment=BOX=%i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WorkingDirectory={BOXES}/%i
ExecStart={BOXES}/%i/start
ExecStop={RUN} stop %i
KillSignal=SIGKILL
SuccessExitStatus=SIGKILL
TimeoutStopSec=5

[Install]
WantedBy=multi-user.target
"""

NETWORK_SCRIPT = f"{BOXES}/network"
#: the network of the boxes: made by the script of the student, taken away before each start
NETWORK_UNIT = f"""[Unit]
Description=The network of the boxes ({NETWORK_SCRIPT})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre={PROGRAM_DIR}/network-clean
ExecStart={NETWORK_SCRIPT}
ExecStopPost={PROGRAM_DIR}/network-clean

[Install]
WantedBy=multi-user.target
"""
NETWORK_CLEAN = """#!/bin/bash
# no namespace, bridge, cable nor address translation is left
ip -all netns delete
for kind in bridge veth; do
    for link in $(ip -o link show type $kind | sed 's/^[0-9]*: //; s/[@:].*//'); do ip link del $link 2> /dev/null; done
done
nft flush ruleset
exit 0
"""
#: the program of a box that has a network namespace and nothing else
PAGE_UNIT = f"""[Unit]
Description=The page of the box %i
Requires=box-net.service
After=box-net.service
PartOf=box-net.service

[Service]
NetworkNamespacePath=/run/netns/%i
ExecStart={RUN} page %i

[Install]
WantedBy=box-net.service
"""


def check_name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise ValueError(f"bad name of a box: {name!r}")
    return name


# ---------------------------------------------------------------------------
# lines of the scripts of a state
# ---------------------------------------------------------------------------


def install_script() -> str:
    """The two programs and the unit ``box@``."""
    here = Path(__file__).parent
    return (write_file(RUN, (here / "box_run.py").read_text(), 0o755) + write_file(PROBE, (here / "box_probe.py").read_text(), 0o755)
            + write_file("/etc/systemd/system/box@.service", UNIT) + "systemctl daemon-reload\n")


def start_script(name: str, text: str, start: bool = True) -> str:
    """The commands of a box; its unit enabled, and started again."""
    script = write_file(f"{BOXES}/{check_name(name)}/start", text, 0o755)
    return script + (f"systemctl enable -q box@{name}\nsystemctl restart box@{name}\n" if start else "")


def given_script(name: str, settings: Mapping[str, Any], hidden: bool = False, start: bool = True) -> str:
    """A container started from its settings: ``box.json`` beside ``start``, or with *hidden* a compressed file, not made to be read."""
    settings = {"name": check_name(name), **settings}
    if hidden:
        path = f"/var/lib/boxes/{name}"
        script = write_file(path, zlib.compress(json.dumps(settings).encode()), 0o600)
    else:
        path = f"{BOXES}/{name}/box.json"
        script = write_file(path, settings_text(settings))
    return script + start_script(name, f"#!/bin/sh\nexec {RUN} run {path}\n", start)


def settings_text(settings: Mapping[str, Any]) -> str:
    """JSON with one key per line, its lists on one line: what a student edits."""
    lines = [f"  {json.dumps(key)}: {json.dumps(value)}" for key, value in settings.items() if key != "mounts"]
    if "mounts" in settings:
        lines.append('  "mounts": [\n' + ",\n".join(f"    {json.dumps(entry)}" for entry in settings["mounts"]) + "\n  ]")
    return "{\n" + ",\n".join(lines) + "\n}\n"


def image_script(archive: str, tag: str, layers: Sequence[Mapping[str, Optional[str]]], base: bool = True) -> str:
    """An image archive on the machine: *layers* over those of BusyBox, lowest first; the text None deletes a file."""
    spec = json.dumps({"tag": tag, "layers": [dict(layer) for layer in layers], "base": base})
    return write_file("/run/image.json", spec) + f"{RUN} image /run/image.json {shlex.quote(archive)}\nrm /run/image.json\n"


def tree_script(directory: str, files: Mapping[str, str] = {}, layers: Sequence[Mapping[str, Optional[str]]] = ()) -> str:
    """A small system (BusyBox) in *directory*, with some files of its own and the empty directories a container mounts on."""
    place = shlex.quote(directory)
    script = image_script("/run/tree.tar", "tree:1", list(layers)) + f"{RUN} unpack /run/tree.tar {place}\nrm /run/tree.tar\n"
    script += f"mkdir -p {place}/proc {place}/dev\nchown -hR 0:0 {place}\n"       # BusyBox has files of nobody
    return script + "".join(write_file(f"{directory}/{path}", text) for path, text in files.items())


def network_units_script(names: Iterable[str]) -> str:
    """The units ``box-net`` (runs the script of the student) and ``page@`` (one per box of *names*, started with it)."""
    return (write_file(f"{PROGRAM_DIR}/network-clean", NETWORK_CLEAN, 0o755)
            + write_file("/etc/systemd/system/box-net.service", NETWORK_UNIT) + write_file("/etc/systemd/system/page@.service", PAGE_UNIT)
            + "systemctl daemon-reload\n" + "".join(f"systemctl enable -q page@{check_name(name)}\n" for name in names))


# ---------------------------------------------------------------------------
# what the grader reads
# ---------------------------------------------------------------------------


def probe_cmd(plan: Mapping[str, Any]) -> str:
    """The command that reads the machine: names and paths only, never what the lab expects."""
    return f"{PROBE} {shlex.quote(json.dumps(plan, separators=(',', ':')))}"


def parse_probe(output: Optional[str]) -> Dict[str, Any]:
    """The document of the probe: a dict per key of the plan, empty when the reading failed; ``{}`` for anything else."""
    try:
        found = json.loads((output or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {}
    if not isinstance(found, dict):
        return {}
    return {key: value if isinstance(value, dict) and "error" not in value else {} for key, value in found.items()}


def parse_page(text: Optional[str]) -> Dict[str, str]:
    """``{"box": "demo", "client": "192.0.2.7"}`` of a given page, the lower-case fields of the page of ``server_echo.py``."""
    return box_probe.fields(text or "")


def whiteout(path: str) -> str:
    """The mark that deletes *path* in the archive of a layer."""
    where, _, name = path.rpartition("/")
    return f"{where}/.wh.{name}" if where else f".wh.{name}"


def decode_capabilities(mask: str) -> frozenset:
    """``00000401`` → ``{"chown", "net_bind_service"}``."""
    try:
        number = int(mask, 16)
    except (TypeError, ValueError):
        return frozenset()
    return frozenset(name for bit, name in enumerate(CAPABILITIES) if number >> bit & 1)


def capability(text: str) -> str:
    """A typed capability: ``CAP_CHOWN``, ``cap_chown`` and ``chown`` are the same."""
    return str(text or "").strip().lower().removeprefix("cap_")


class Box:
    """The program of a box as the probe read it (None: it does not run); every answer is then False or empty."""

    def __init__(self, found: Optional[Mapping[str, Any]]):
        self.found: Dict[str, Any] = dict(found or {})

    def __bool__(self) -> bool:
        return bool(self.found)

    def runs(self, program: Sequence[str] = tuple(SLEEP)) -> bool:
        """Whether the program is this one, whatever the path it was called by."""
        argv = self.found.get("argv") or []
        if argv and Path(argv[0]).name == "busybox":
            argv = argv[1:]
        return bool(argv) and [Path(argv[0]).name, *argv[1:]] == list(program)

    def own(self, *namespaces: str) -> bool:
        """Whether it has its own namespaces of these kinds (uts, ipc, pid, mnt, net, user, cgroup)."""
        return bool(self.found) and all((self.found.get("own") or {}).get(name) for name in namespaces)

    @property
    def hostname(self) -> str:
        return self.found.get("hostname") or ""

    @property
    def is_first(self) -> bool:
        """PID 1 of a PID namespace of its own."""
        numbers = self.found.get("numbers") or []
        return len(numbers) > 1 and numbers[-1] == "1"

    @property
    def own_proc(self) -> bool:
        """Its /proc shows its own processes: there is a first one, and not that of the host."""
        return self.own("pid", "mnt") and bool(self.found.get("first")) and not self.found.get("proc_of_host")

    @property
    def pivoted(self) -> bool:
        """Its root is that of its mounts: a chroot leaves the path of a directory there."""
        return self.own("mnt") and self.found.get("root") == "/" and bool(self.mount("/"))

    def mount(self, point: str) -> Dict[str, Any]:
        """The mount seen on *point* (the last one), {} without any."""
        return next((m for m in reversed(self.found.get("mounts") or []) if m["point"] == point), {})

    @property
    def of_host(self) -> List[str]:
        return list(self.found.get("of_host") or [])

    @property
    def devices(self) -> Dict[str, str]:
        return dict(self.found.get("devices") or {})

    def file(self, path: str) -> str:
        return (self.found.get("files") or {}).get(path) or ""

    def owner(self, path: str) -> Optional[Tuple[int, int]]:
        found = (self.found.get("owners") or {}).get(path)
        return tuple(found) if found else None

    def capabilities(self, which: str = "CapEff") -> frozenset:
        return decode_capabilities((self.found.get("capabilities") or {}).get(which, ""))

    def limited_to(self, names: Iterable[str]) -> bool:
        """Exactly these capabilities, and no way to get another one."""
        return bool(self.found) and self.capabilities("CapEff") == self.capabilities("CapBnd") == frozenset(names)

    @property
    def no_new_privs(self) -> bool:
        return self.found.get("no_new_privs") == "1"

    @property
    def cgroup(self) -> str:
        return self.found.get("cgroup") or ""

    @property
    def cgroup_seen(self) -> str:
        """Its control group as it sees it: "/" in a cgroup namespace made once the process was in its group."""
        return self.found.get("cgroup_seen") or ""

    def limit(self, name: str) -> str:
        return (self.found.get("limits") or {}).get(name) or ""

    @property
    def cpu_percent(self) -> Optional[float]:
        words = self.limit("cpu.max").split()
        if len(words) != 2 or not all(word.isdigit() for word in words) or int(words[1]) == 0:
            return None
        return 100 * int(words[0]) / int(words[1])

    def maps(self, first: int, count: int = 65536) -> bool:
        """Its users and groups 0 to *count* - 1 are those from *first* of the host, and no other."""
        wanted = [["0", str(first), str(count)]]
        return self.own("user") and self.found.get("uid_map") == wanted and self.found.get("gid_map") == wanted


#: the devices a program expects, and nothing of the host
SMALL_DEV = {"null": "c 1:3", "zero": "c 1:5", "urandom": "c 1:9"}


def small_dev(devices: Mapping[str, str]) -> bool:
    """The three devices are there, and neither a disk nor the memory of the host."""
    return (all(devices.get(name) == kind for name, kind in SMALL_DEV.items())
            and not any(kind.startswith("b ") or name in ("mem", "kmsg", "port") for name, kind in devices.items()))
