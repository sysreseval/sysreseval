#!/usr/bin/env python3
"""What the grader reads on a machine of the lab *A container by hand*: one JSON document on the standard output (standard library
only, beside ``box_run.py``; installed and called by ``lib/boxes.py``)::

    box_probe.py '{"boxes": {"demo": {"tree": "/srv/boxes/demo/root"}}, "jail": "/srv/jail"}'

Each key of the plan names a reading (``READINGS``); its result, or ``{"error": ...}``, comes under the same key.  Nothing is
compared with what the lab expects: the plan holds names and paths only.  Nothing is left behind.
"""
import concurrent.futures
import hashlib
import io
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import box_run  # noqa: E402

NAMESPACES = ("uts", "ipc", "pid", "mnt", "net", "user", "cgroup")
LIMITS = ("memory.max", "memory.swap.max", "pids.max", "cpu.max")


def command(args, timeout: float = 10, **options):
    """(standard output, status) of a command; (``""``, None) when it does not end in time or does not exist."""
    try:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **options)
    except (OSError, subprocess.TimeoutExpired):
        return "", None
    return done.stdout.decode(errors="replace"), done.returncode


def read(path) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# a process
# ---------------------------------------------------------------------------


def arguments(path) -> list:
    return [word for word in read(path).split("\0") if word]


def mounts(pid) -> list:
    """The mounts a process sees: point, root (the part of the file system shown there), device, type, options, source."""
    found = []
    for line in read(f"/proc/{pid}/mountinfo").splitlines():
        left, _, right = line.partition(" - ")
        fields, kind = left.split(), right.split()
        found.append({"point": fields[4], "root": fields[3], "device": fields[2], "options": fields[5].split(","),
                      "type": kind[0], "source": kind[1], "settings": kind[2] if len(kind) > 2 else ""})
    return found


def shown_of_host(box_mounts: list, allowed: list) -> list:
    """The mount points of a box that show files of the host: a whole mount of the host, or a directory of its disk out of *allowed*.
    A new mount of /sys or of the control groups is always the same file system: left out."""
    host = mounts(1)
    whole = {(m["device"], m["root"]) for m in host}
    disk = {m["device"] for m in host if m["point"] == "/"}
    left = []
    for m in box_mounts:
        given = any(m["root"] == path or m["root"].startswith(path + "/") for path in allowed)
        if m["type"] not in ("sysfs", "cgroup2") and not given and (m["device"] in disk or (m["device"], m["root"]) in whole):
            left.append(m["point"])
    return left


def devices(directory: str) -> dict:
    """{name: "c 1:3"} of a /dev; a directory is "d", anything else "-"."""
    found = {}
    try:
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            about = entry.stat(follow_symlinks=False)
            kind = "c" if stat.S_ISCHR(about.st_mode) else "b" if stat.S_ISBLK(about.st_mode) else ""
            found[entry.name] = (f"{kind} {os.major(about.st_rdev)}:{os.minor(about.st_rdev)}" if kind
                                 else "d" if stat.S_ISDIR(about.st_mode) else "-")
    except OSError:
        pass
    return dict(list(found.items())[:40])


def process(pid: int, spec: dict) -> dict:
    status = dict(line.split(":\t", 1) for line in read(f"/proc/{pid}/status").splitlines() if ":\t" in line)
    own = {}
    for name in NAMESPACES:
        try:
            own[name] = os.readlink(f"/proc/{pid}/ns/{name}") != os.readlink(f"/proc/1/ns/{name}")
        except OSError:
            own[name] = False
    root = f"/proc/{pid}/root"
    group = read(f"/proc/{pid}/cgroup").strip().rpartition(":")[2]
    seen, first = mounts(pid), arguments(f"{root}/proc/1/cmdline")
    found = {
        "argv": arguments(f"/proc/{pid}/cmdline"), "numbers": status.get("NSpid", "").split(), "own": own,
        "hostname": command(["nsenter", "-t", str(pid), "-u", "uname", "-n"])[0].strip(),
        "uid": os.stat(f"/proc/{pid}").st_uid, "root": os.readlink(root), "first": first, "proc_of_host": first == arguments("/proc/1/cmdline"),
        "uid_map": [line.split() for line in read(f"/proc/{pid}/uid_map").splitlines()],
        "gid_map": [line.split() for line in read(f"/proc/{pid}/gid_map").splitlines()],
        "capabilities": {name: status.get(name, "") for name in ("CapPrm", "CapEff", "CapBnd")},
        "no_new_privs": status.get("NoNewPrivs"), "seccomp": status.get("Seccomp"),
        "cgroup": group, "limits": {name: read(f"/sys/fs/cgroup{group}/{name}").strip() for name in LIMITS},
        "cgroup_seen": command(["nsenter", "-t", str(pid), "-C", "cat", f"/proc/{pid}/cgroup"])[0].strip().rpartition(":")[2],
    }
    if "tree" in spec:
        allowed = [path for path in (spec["tree"], spec.get("volume")) if path]
        found |= {"mounts": seen, "of_host": shown_of_host(seen, allowed), "devices": devices(f"{root}/dev")}
    if "read" in spec:
        found["files"] = {path: read(root + path)[:400] for path in spec["read"]}
    if "owner" in spec:
        found["owners"] = {path: owner(root + path) for path in spec["owner"]}
    if "size" in spec:
        found["size"] = os.path.getsize(root + spec["size"]) if os.path.exists(root + spec["size"]) else None
    if "fetch" in spec:
        found["page"] = page(spec["fetch"], ["nsenter", "-t", str(pid), "-n"])
    return found


def owner(path: str):
    try:
        about = os.lstat(path)
    except OSError:
        return None
    return [about.st_uid, about.st_gid]


def program_of(name: str):
    """The process that is the program of the box: the last one of the chain its unit started."""
    main = command(["systemctl", "show", "-P", "MainPID", f"box@{name}"])[0].strip()
    if not main.isdigit() or main == "0":
        return None
    up = box_run.parents()
    pids = {pid for pid in box_run.processes_of(name, int(main)) if arguments(f"/proc/{pid}/cmdline")}
    leaves = [pid for pid in pids if not any(up.get(other) == pid for other in pids)]
    depth = {pid: len(next((line for line in read(f"/proc/{pid}/status").splitlines() if line.startswith("NSpid:")), "").split())
             for pid in leaves}
    return max(leaves, key=lambda pid: (depth[pid], pid), default=None)


def read_boxes(plan: dict) -> dict:
    found = {}
    for name, spec in plan.items():
        pid = program_of(name)
        try:
            found[name] = process(pid, spec) if pid else None
        except OSError:                 # it has just ended
            found[name] = None
    return found


# ---------------------------------------------------------------------------
# part 2: out of a chroot
# ---------------------------------------------------------------------------


def read_jail(plan: dict) -> dict:
    """The program /out of the jail, asked for a file of the host that exists only now; the same file looked for in a box."""
    directory = Path(tempfile.mkdtemp(prefix="visit-", dir="/var/tmp"))
    word, path = secrets.token_hex(12), directory / secrets.token_hex(6)
    try:
        path.write_text(word + "\n")
        out = command(["unshare", "--mount", "chroot", plan["jail"], "/out", str(path)])[0]
        pid = program_of(plan["box"])
        return {"out": out.strip() == word, "box": pid is not None and os.path.exists(f"/proc/{pid}/root{path}")}
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# ---------------------------------------------------------------------------
# part 3: layers
# ---------------------------------------------------------------------------


def archive_entries(blob: bytes) -> dict:
    """{path: kind} of a layer: "d", "f <hash>", "l <target>", "w" (a deletion: under the name of what it deletes)."""
    found = {}
    with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
        for member in tar.getmembers():
            path = os.path.normpath(member.name)
            where, name = os.path.split(path)
            if path == ".":
                continue
            if name.startswith(".wh."):
                found[os.path.join(where, name[4:])] = "w"
            elif member.isdir():
                found[path] = "d"
            elif member.issym():
                found[path] = f"l {member.linkname}"
            elif member.isreg() or member.islnk():
                found[path] = f"f {hashlib.sha256(tar.extractfile(member).read()).hexdigest()}"
            else:
                found[path] = f"{'c' if member.ischr() else 'o'} {member.devmajor}:{member.devminor}"
    return found


def directory_entries(directory: str) -> dict:
    """The same for a directory, where a deletion is a character device 0:0; a ``.wh.`` file left there keeps its name."""
    found, known = {}, {}
    for where, directories, files in os.walk(directory):
        for name in directories + files:
            path = os.path.join(where, name)
            about, key = os.lstat(path), os.path.relpath(path, directory)
            if stat.S_ISLNK(about.st_mode):
                found[key] = f"l {os.readlink(path)}"
            elif stat.S_ISDIR(about.st_mode):
                found[key] = "d"
            elif stat.S_ISCHR(about.st_mode):
                found[key] = "w" if about.st_rdev == 0 else f"c {os.major(about.st_rdev)}:{os.minor(about.st_rdev)}"
            elif stat.S_ISREG(about.st_mode):
                if about.st_ino not in known:           # BusyBox: one file under 400 names
                    known[about.st_ino] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
                found[key] = f"f {known[about.st_ino]}"
            else:
                found[key] = "o"
    return found


def read_layers(plan: dict) -> dict:
    """Each layer of an image against the directory it was unpacked into; the overlay mounts; /etc/fstab."""
    unpacked = []
    for blob, directory in zip(box_run.image_layers(plan["archive"]), plan["directories"]):
        wanted, got = archive_entries(blob), directory_entries(directory)
        deleted = {path for path, kind in wanted.items() if kind == "w"}
        rest = {path: kind for path, kind in got.items() if path not in deleted and not os.path.basename(path).startswith(".wh.")}
        unpacked.append({"there": bool(got), "files": rest == {path: kind for path, kind in wanted.items() if kind != "w"},
                         "deleted": bool(deleted), "deletions": all(got.get(path) == "w" for path in deleted),
                         "marks": sum(os.path.basename(path).startswith(".wh.") for path in got)})
    roots = {}
    fstab = [line.split() for line in read("/etc/fstab").splitlines() if line.split() and not line.lstrip().startswith("#")]
    for root in plan["roots"]:
        mounted = [m for m in mounts("self") if m["point"] == root]
        settings = dict(word.partition("=")[::2] for word in mounted[-1]["settings"].split(",")) if mounted else {}
        lines = [line for line in fstab if len(line) > 3 and line[1].rstrip("/") == root]
        roots[root] = {"type": mounted[-1]["type"] if mounted else "", "lower": settings.get("lowerdir", "").split(":"),
                       "upper": settings.get("upperdir", ""), "work": settings.get("workdir", ""),
                       "files": {path: read(root + path)[:400] if os.path.exists(root + path) else None for path in plan["read"]},
                       "fstab": [[line[2], line[3]] for line in lines]}
    return {"unpacked": unpacked, "roots": roots}


def read_archive(path: str) -> dict:
    """The entries of a small layer archive; a deletion under the name of the mark itself."""
    found = {}
    with tarfile.open(path) as tar:
        for member in tar.getmembers()[:200]:
            name = os.path.normpath(member.name)
            if member.isreg() and member.size <= 4096:
                found[name] = "f " + tar.extractfile(member).read().decode(errors="replace")
            else:
                found[name] = "d" if member.isdir() else "c" if member.ischr() else "o"
    return found


# ---------------------------------------------------------------------------
# part 4: the network
# ---------------------------------------------------------------------------


def page(url: str, before=()) -> dict:
    """The ``key: value`` or ``KEY=value`` lines of a page."""
    return fields(command([*before, "curl", "-s", "-m", "3", url], timeout=6)[0])


def fields(text: str) -> dict:
    found = {}
    for line in text.splitlines():
        key, mark, value = line.partition(": " if ": " in line else "=")
        if mark:
            found[key.strip().lower()] = value.strip()
    return found


def read_network(plan: dict) -> dict:
    def addresses(args) -> list:
        try:
            links = json.loads(command(["ip", "-j", "-4", *args])[0] or "[]")
        except ValueError:
            links = []
        return [f"{a['local']}/{a['prefixlen']}" for link in links for a in link.get("addr_info", ())]

    try:
        ports = json.loads(command(["ip", "-j", "link", "show", "master", plan["bridge"]])[0] or "[]")
    except ValueError:
        ports = []
    kind = os.path.isdir(f"/sys/class/net/{plan['bridge']}/bridge")
    asked = {(box, url): None for box in plan["boxes"] for url in plan["pages"]}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for (box, url), result in {key: pool.submit(page, key[1], ["ip", "netns", "exec", key[0]]) for key in asked}.items():
            asked[box, url] = result.result()
    return {"bridge": kind, "ports": len(ports), "addresses": addresses(["addr", "show", "dev", plan["bridge"]]),
            "boxes": {box: {"addresses": addresses(["-n", box, "addr", "show", "dev", "eth0"]),
                            "pages": {url: asked[box, url] for url in plan["pages"]}} for box in plan["boxes"]}}


# ---------------------------------------------------------------------------
# part 6 and the bonuses
# ---------------------------------------------------------------------------


def read_owners(plan: dict) -> dict:
    """The owners met in a tree, and those of some of its files."""
    met = set()
    for where, directories, files in os.walk(plan["tree"]):
        for name in directories + files + ["."]:
            met.add(tuple(owner(os.path.join(where, name)) or ()))
    return {"met": sorted(met)[:20], "files": {path: owner(plan["tree"] + path) for path in plan["files"]}}


#: what each command asks the kernel, tried in a directory of the container that may be written
CALLS = {"mkdir": "mkdir $t.d", "symlink": "ln -s x $t.l", "chmod": "chmod 600 $t.f", "mkfifo": "mkfifo $t.p"}


def read_calls(plan: dict) -> dict:
    """Which commands of :data:`CALLS` work in the container *name* of crun."""
    tries = "".join(f"if {text} 2> /dev/null; then echo {name} yes; else echo {name} no; fi; " for name, text in CALLS.items())
    text = f"t=/dev/shm/{secrets.token_hex(4)}; : > $t.f || exit 1; {tries} rm -rf $t.*"
    out, _ = command(["crun", "exec", plan["name"], "sh", "-c", text], timeout=15)
    return {line.split()[0]: line.split()[1] == "yes" for line in out.splitlines() if len(line.split()) == 2}


def temporary() -> set:
    """What is in the directories of temporary files, but those of the services of systemd, which come and go."""
    return {f"{place}/{name}" for place in ("/var/tmp", "/tmp") for name in os.listdir(place) if not name.startswith("systemd-private-")}


def read_mini(plan: dict) -> dict:
    """The students' engine on an image nobody has seen: three layers over BusyBox, the last one changes a file and deletes another."""
    if not os.access(plan["program"], os.X_OK):
        return {}
    directory = Path(tempfile.mkdtemp(prefix="image-", dir="/var/tmp"))
    words = [secrets.token_hex(8) for _ in range(4)]
    code = secrets.randbelow(90) + 10
    archive, host_file = str(directory / f"{words[3]}.tar"), directory / "host"
    try:
        host_file.write_text(words[3])
        box_run.make_image(archive, f"{words[3][:6]}:1", [
            {"etc/word": words[0], "srv/gone": words[0], "srv/kept": words[2]}, {"etc/word": words[1]}, {"srv/gone": None, "etc/word": words[2]}])
        before = temporary(), len(mounts("self"))

        def mini(*args):
            return command([plan["program"], "run", archive, *args], timeout=20, cwd="/")

        order = mini("cat", "/etc/word", "/srv/kept")
        gone = mini("sh", "-c", "ls -a /srv; exit 0")
        inside = mini("sh", "-c", f"echo $$; ls /proc | grep -c '^[0-9]'; ls {host_file} 2> /dev/null; ls -d /proc/1/root{host_file} 2> /dev/null; "
                                  "awk '$5 == \"/\"' /proc/self/mountinfo | wc -l")          # none after a chroot
        ended = mini("sh", "-c", f"exit {code}")
        after = temporary() - before[0], len(mounts("self"))
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    lines = inside[0].split()
    return {"order": order == (words[2] * 2, 0), "deleted": gone[1] == 0 and gone[0].split() == [".", "..", "kept"],
            "isolated": len(lines) == 3 and lines[0] == "1" and lines[1].isdigit() and int(lines[1]) <= 6 and lines[2] not in ("", "0"),
            "status": ended[1] == code, "clean": after == (set(), before[1])}


READINGS = {"boxes": read_boxes, "jail": read_jail, "layers": read_layers, "archive": read_archive, "network": read_network,
            "owners": read_owners, "calls": read_calls, "mini": read_mini}


def main() -> int:
    found = {}
    for key, plan in json.loads(sys.argv[1]).items():
        try:
            found[key] = READINGS[key](plan)
        except (OSError, ValueError, KeyError, IndexError, tarfile.TarError) as error:
            found[key] = {"error": f"{type(error).__name__}: {error}"[:200]}
    print(json.dumps(found, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
