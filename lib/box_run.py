#!/usr/bin/env python3
"""The given containers of the lab *A container by hand*, copied to a machine by ``lib/boxes.py`` (standard library only,
Python 3.13: ``os.unshare``)::

    box_run.py run SETTINGS         start the container a settings file describes, and wait for its end
    box_run.py stop NAME            kill every process of the box NAME (the ``ExecStop=`` of its unit)
    box_run.py page NAME [PORT]     a web page that tells the name of its box and the address its client comes from
    box_run.py image SPEC ARCHIVE   write an image archive (the format of ``docker save``)
    box_run.py unpack ARCHIVE DIR   the root of an image, its layers applied in their order
    box_run.py batch DIR GROUP MIB  the jobs of DIR (files that hold a size in MiB), one after the other in a control group of MIB

The students read and repair the settings of some containers; they are never asked to write such a file.  Every key but ``name`` and
``program`` may be left out::

    {"name": "demo", "hostname": "demo", "program": ["sleep", "infinity"],
     "namespaces": ["uts", "ipc", "pid", "mount", "net"],
     "layers": ["/srv/image/1", "/srv/image/2"],            from the lowest to the highest
     "mounts": [{"type": "proc", "target": "/proc"}, {"type": "bind", "source": "/srv/x", "target": "/x"}],
     "files": {"/run/note": "text"},                        written once the mounts are there
     "network": {"host": "192.0.2.1/28", "address": "192.0.2.5/28", "gateway": "192.0.2.1"},
     "memory": 41943040, "capabilities": ["chown"],
     "first_pid": 40}                                       the program is no PID 1 but this one

A file that does not start with ``{`` is the same text compressed (zlib): it is not there to be read.
"""
import ctypes
import hashlib
import io
import json
import os
import posixpath
import signal
import socket
import subprocess
import sys
import tarfile
import zlib
from pathlib import Path

CGROUPS = "/sys/fs/cgroup"
PLACE = "/run/box-root"                 # in the mount namespace of the container only
BASE_IMAGE = "/usr/local/share/sre-docker-images"
MS_NODEV, MS_BIND, MS_REC, MS_PRIVATE, MNT_DETACH = 4, 4096, 16384, 1 << 18, 2
PR_CAPBSET_DROP = 24
NAMESPACES = {"uts": "CLONE_NEWUTS", "ipc": "CLONE_NEWIPC", "pid": "CLONE_NEWPID", "mount": "CLONE_NEWNS", "net": "CLONE_NEWNET"}
CAPABILITIES = ("chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service "
                "net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin "
                "sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override "
                "mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore").split()


# ---------------------------------------------------------------------------
# a container
# ---------------------------------------------------------------------------


def _libc(name: str, *args) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if getattr(libc, name)(*args) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"{name}: {os.strerror(error)}")


def mount(source: str, target: str, kind: str = "", flags: int = 0, options: str = "") -> None:
    _libc("mount", source.encode(), target.encode(), kind.encode(), ctypes.c_ulong(flags), options.encode())


def read_settings(path: str) -> dict:
    data = Path(path).read_bytes()
    return json.loads(data if data.lstrip().startswith(b"{") else zlib.decompress(data))


def small_dev(dev: str) -> None:
    mount("tmpfs", dev, "tmpfs", 0, "mode=755")
    for name in ("null", "zero", "urandom"):
        Path(dev, name).touch()
        mount(f"/dev/{name}", f"{dev}/{name}", flags=MS_BIND)
    os.mkdir(f"{dev}/shm")
    mount("tmpfs", f"{dev}/shm", "tmpfs", MS_NODEV, "mode=1777")


def make_root(settings: dict) -> str:
    """The root of the container before it is entered: its layers under one that may be written; ``""`` = that of the host."""
    if "layers" not in settings:
        return ""
    os.makedirs(PLACE, exist_ok=True)
    mount("tmpfs", PLACE, "tmpfs", 0, "mode=755")
    for name in ("upper", "work", "root"):
        os.mkdir(f"{PLACE}/{name}")
    lower = ":".join(reversed(settings["layers"]))          # overlayfs wants the highest first
    mount("overlay", f"{PLACE}/root", "overlay", 0, f"lowerdir={lower},upperdir={PLACE}/upper,workdir={PLACE}/work")
    os.makedirs(f"{PLACE}/root/dev", exist_ok=True)
    small_dev(f"{PLACE}/root/dev")
    return f"{PLACE}/root"


def drop_capabilities(kept) -> None:
    unknown = set(kept) - set(CAPABILITIES)
    if unknown:
        raise ValueError(f"unknown capability: {', '.join(sorted(unknown))}")
    last = int(Path("/proc/sys/kernel/cap_last_cap").read_text())
    for number, name in enumerate(CAPABILITIES[:last + 1]):
        if name not in kept:
            _libc("prctl", PR_CAPBSET_DROP, ctypes.c_ulong(number), 0, 0, 0)


def become(settings: dict, limits: int) -> None:
    """The first process of the container: its name, its root, its rights, then its program.  Never returns."""
    if "mount" in settings.get("namespaces", ()):
        mount("none", "/", flags=MS_REC | MS_PRIVATE)
    if "hostname" in settings:
        socket.sethostname(settings["hostname"])
    root = make_root(settings)
    for entry in settings.get("mounts", ()):
        target = root + entry["target"]
        os.makedirs(target, exist_ok=True)
        mount(entry.get("source", entry["type"]), target, "" if entry["type"] == "bind" else entry["type"],
              MS_BIND if entry["type"] == "bind" else 0)
    for path, text in settings.get("files", {}).items():
        Path(root + path).write_text(text)
    keep = settings.get("capabilities")
    if keep is not None:                # while /proc is that of the host
        drop_capabilities(keep)
    if root:
        os.chdir(root)
        _libc("pivot_root", b".", b".")
        _libc("umount2", b".", MNT_DETACH)
        os.chdir("/")
    program = settings["program"]
    first = settings.get("first_pid", 1)
    if first > 1:
        for _ in range(first - 2):      # each child takes the next number
            os.waitpid(os.fork() or os._exit(0), 0)
        if os.fork():
            program = ["sleep", "infinity"]
    if limits >= 0:                     # last: what this Python program holds is not counted
        os.write(limits, b"0")
    environment = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "BOX": settings["name"]}
    os.execvpe(program[0], program, environment)


def set_network(settings: dict, pid: int) -> None:
    """A cable between the host and the container, each end with its address: the host routes, no bridge."""
    network, link = settings["network"], f"to-{settings['name']}"
    subprocess.run(["ip", "link", "del", link], capture_output=True)
    inside = ["nsenter", "-t", str(pid), "-n", "ip"]
    for command in (["ip", "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", str(pid)],
                    ["ip", "addr", "add", network["host"], "dev", link], ["ip", "link", "set", link, "up"],
                    ["sysctl", "-qw", "net.ipv4.ip_forward=1"],
                    [*inside, "link", "set", "lo", "up"], [*inside, "addr", "add", network["address"], "dev", "eth0"],
                    [*inside, "link", "set", "eth0", "up"], [*inside, "route", "add", "default", "via", network["gateway"]]):
        subprocess.run(command, check=True)


def set_limits(settings: dict) -> int:
    """The control group of the container; a descriptor that puts its writer there, -1 without a limit."""
    if "memory" not in settings:
        return -1
    group = Path(CGROUPS, settings["name"])
    group.mkdir(exist_ok=True)
    (group / "memory.swap.max").write_text("0")
    (group / "memory.max").write_text(str(settings["memory"]))
    return os.open(group / "cgroup.procs", os.O_WRONLY | os.O_CLOEXEC)


def status_of(wait_status: int) -> int:
    code = os.waitstatus_to_exitcode(wait_status)
    return 128 - code if code < 0 else code


def run(settings: dict) -> int:
    limits = set_limits(settings)
    ready_in, ready_out = os.pipe()
    go_in, go_out = os.pipe()
    child = os.fork()
    if child == 0:
        flags = 0
        for name in settings.get("namespaces", ()):
            flags |= getattr(os, NAMESPACES[name])
        os.unshare(flags)
        os.write(ready_out, b"x")
        os.close(go_out)
        if not os.read(go_in, 1):
            os._exit(1)                 # the network could not be made
        if "pid" in settings.get("namespaces", ()):
            first = os.fork()           # PID 1 of the container is the next process
            if first:
                os._exit(status_of(os.waitpid(first, 0)[1]))
        try:
            become(settings, limits)
        except (OSError, ValueError, KeyError) as error:
            print(f"box {settings['name']}: {error}", file=sys.stderr, flush=True)
            os._exit(1)
    os.close(ready_out)
    if os.read(ready_in, 1) and "network" in settings:
        set_network(settings, child)
    os.write(go_out, b"x")
    return status_of(os.waitpid(child, 0)[1])


# ---------------------------------------------------------------------------
# the end of a box
# ---------------------------------------------------------------------------


def parents() -> dict:
    found = {}
    for entry in filter(str.isdigit, os.listdir("/proc")):
        try:
            found[int(entry)] = int(Path("/proc", entry, "stat").read_text().rpartition(")")[2].split()[1])
        except OSError:
            pass
    return found


def processes_of(name: str, main: int) -> set:
    """The processes of the box *name*: *main* with its descendants, and those that carry ``BOX=name``."""
    up, found, todo = parents(), set(), [main] if main > 1 else []
    while todo:
        pid = todo.pop()
        found.add(pid)
        todo += [child for child, parent in up.items() if parent == pid and child not in found]
    for pid in up:
        try:
            if f"BOX={name}".encode() in Path("/proc", str(pid), "environ").read_bytes().split(b"\0"):
                found.add(pid)
        except OSError:
            pass
    return {pid for pid in found if pid in up}


def stop(name: str) -> None:
    """The first process of a PID namespace ignores a SIGTERM it did not ask for, and a box may have left the group of its unit."""
    own = {os.getpid(), os.getppid(), 1}
    for pid in processes_of(name, int(os.environ.get("MAINPID") or 0)) - own:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# a page
# ---------------------------------------------------------------------------


def page(name: str, port: int = 80) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            body = f"box: {name}\nclient: {self.client_address[0]}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    HTTPServer(("", port), Page).serve_forever()


# ---------------------------------------------------------------------------
# images
# ---------------------------------------------------------------------------


def base_layers() -> list:
    """The layers of the BusyBox image of the machine, lowest first (bytes of tar archives)."""
    archive = sorted(Path(BASE_IMAGE).glob("busybox_*.tar"))[-1]
    with tarfile.open(archive) as tar:
        manifest = json.load(tar.extractfile("manifest.json"))
        return [tar.extractfile(name).read() for name in manifest[0]["Layers"]]


def layer(files: dict) -> bytes:
    """A layer: ``{"etc/motd": "text", "etc/old": None}``; None = the file of a lower layer is deleted (``etc/.wh.old``)."""
    out, made = io.BytesIO(), set()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path, text in sorted(files.items()):
            parts = path.split("/")[:-1]
            for depth in range(1, len(parts) + 1):
                parent = "/".join(parts[:depth])
                if parent not in made:
                    made.add(parent)
                    info = tarfile.TarInfo(parent + "/")
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
            if text is None:
                path, text = posixpath.join(posixpath.dirname(path), ".wh." + posixpath.basename(path)), ""
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(text.encode()), 0o644
            tar.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def make_image(archive: str, tag: str, layers: list, base: bool = True) -> None:
    """An archive as ``docker save`` writes it: *layers* (see :func:`layer`), lowest first, on those of BusyBox."""
    blobs = (base_layers() if base else []) + [layer(files) for files in layers]
    digests = [hashlib.sha256(blob).hexdigest() for blob in blobs]
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Cmd": ["sh"]},
                         "rootfs": {"type": "layers", "diff_ids": [f"sha256:{digest}" for digest in digests]}}).encode()
    config_digest = hashlib.sha256(config).hexdigest()
    manifest = [{"Config": f"blobs/sha256/{config_digest}", "RepoTags": [tag], "Layers": [f"blobs/sha256/{d}" for d in digests]}]
    members = {f"blobs/sha256/{digest}": blob for digest, blob in [*zip(digests, blobs), (config_digest, config)]}
    os.makedirs(os.path.dirname(archive) or ".", exist_ok=True)
    with tarfile.open(archive, "w") as tar:
        for name, blob in [*sorted(members.items()), ("manifest.json", json.dumps(manifest).encode())]:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(blob), 0o644
            tar.addfile(info, io.BytesIO(blob))


def image_layers(archive: str) -> list:
    """The layers of an archive, lowest first, as bytes."""
    with tarfile.open(archive) as tar:
        return [tar.extractfile(name).read() for name in json.load(tar.extractfile("manifest.json"))[0]["Layers"]]


def unpack(archive: str, directory: str) -> None:
    os.makedirs(directory, exist_ok=True)
    for blob in image_layers(archive):
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            members = tar.getmembers()
            for member in members:
                where, name = posixpath.split(member.name)
                if name.startswith(".wh."):
                    subprocess.run(["rm", "-rf", "--", os.path.join(directory, where, name[4:])], check=True)
            tar.extractall(directory, [m for m in members if not posixpath.basename(m.name).startswith(".wh.")],
                           filter="fully_trusted", numeric_owner=True)


def batch(directory: str, name: str, limit: int) -> None:
    """Each job holds its size in memory, then ends: what is above the limit is killed.  The group stays, with its counters."""
    Path(CGROUPS, "cgroup.subtree_control").write_text("+memory")
    group = Path(CGROUPS, name)
    group.mkdir(exist_ok=True)
    (group / "memory.swap.max").write_text("0")
    (group / "memory.max").write_text(str(limit << 20))
    for job in sorted(Path(directory).iterdir()):
        child = os.fork()
        if child == 0:                  # tail keeps a line until its end, and this one has none
            (group / "cgroup.procs").write_text("0")
            os.execvp("sh", ["sh", "-c", f"head -c {int(job.read_text())}M /dev/zero | tail -n 1 > /dev/null"])
        os.waitpid(child, 0)


def main(args: list) -> int:
    if len(args) == 2 and args[0] == "run":
        return run(read_settings(args[1]))
    if len(args) == 2 and args[0] == "stop":
        stop(args[1])
    elif len(args) in (2, 3) and args[0] == "page":
        page(args[1], int(args[2]) if len(args) == 3 else 80)
    elif len(args) == 3 and args[0] == "image":
        spec = json.loads(Path(args[1]).read_text())
        make_image(args[2], spec["tag"], spec["layers"], spec.get("base", True))
    elif len(args) == 4 and args[0] == "batch":
        batch(args[1], args[2], int(args[3]))
    elif len(args) == 3 and args[0] == "unpack":
        unpack(args[1], args[2])
    else:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
