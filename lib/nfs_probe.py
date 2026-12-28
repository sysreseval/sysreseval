#!/usr/bin/env python3
"""``nfs-probe``: what NFS servers really give to a client, for the grader (standard library only).

It runs as root on a machine the students do not see, written there by :func:`nfs.install_probe`.  Its argument is a JSON
list of jobs, and it prints one JSON document ``{name of the job: what was found}``::

    [{"name": "docs3", "lane": "files", "server": "10.1.0.10", "path": "/srv/docs", "options": "vers=3",
      "acts": [{"id": "write", "uid": 4000, "gid": 4000, "write": ""}, {"id": "read", "uid": 0, "read": "a.txt"}]}]

The jobs of one *lane* are done one after another, the lanes at the same time.  Each job has a mount namespace of its own:
nothing it mounts is seen elsewhere, nor left behind.  A server that is off, filtered or blocked never holds the evaluation:
the mounts are ``soft``, and a job that takes too long is killed (``"error": "too long"``).

- ``server``, ``path``, ``options``: an export to mount; the acts are done in it.  ``{"mounted": true, "acts": {...}}``, or
  ``{"mounted": false, "error": "what mount said"}``.  An input/output error is no refusal (seen once in a server just
  restarted): the mount is tried again, with ``"again"``: that error, and ``"kernel"``: the last lines of the kernel;
- an act with ``read`` (a file): ``{"ok": true, "sha256": ...}``; with ``write`` (a directory, ``""`` for the root of the
  export): a file is made there, looked at and removed: ``{"ok": true, "owner": [uid, gid]}``; with ``quota``:
  ``{"ok": true, "text": the output of quota}``; a failure is ``{"ok": false, "error": the name of the errno}``;
- ``uid``, ``gid``, ``groups`` of an act: who does it; ``principal`` and ``password``: with a Kerberos ticket of its own;
- ``via``: ``[network, gateway, interface]``, the route taken before the job (a server behind a router that has two sides);
- ``before``: a shell command run first (tickets to forget);
- ``tcp``: ``[[address, port], ...]``, in place of a mount: ``{"tcp": {"address:port": "open" | "refused" | "filtered"}}``.
"""
import errno
import hashlib
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

MOUNT_OPTIONS = "soft,timeo=20,retrans=1,retry=0"
MOUNT_SECONDS = 12
INPUT_OUTPUT_ERROR = "mount system call failed"         # what mount.nfs makes of EIO: a server that refuses says something else
ACT_SECONDS = 6
JOB_SECONDS = 30
TCP_SECONDS = 2.5


class Child:
    """A function run in a forked process (little memory: the guest is small), its result read as JSON.  A process that does
    not end in time is killed and left alone: one blocked in the kernel by a server that does not answer cannot be waited
    for."""

    def __init__(self, function, *args):
        self.reader, writer = os.pipe()
        self.pid = os.fork()
        if self.pid:
            os.close(writer)
            return
        try:
            os.setsid()
            os.close(self.reader)
            result = json.dumps(function(*args)).encode()
        except BaseException as e:
            result = json.dumps({"error": f"{type(e).__name__}: {e}"}).encode()
        with os.fdopen(writer, "wb") as f:
            f.write(result)
        os._exit(0)

    def result(self, seconds):
        """What the function returned, or ``None`` when it did not in time."""
        end, data = time.monotonic() + seconds, b""
        while True:
            ready, _, _ = select.select([self.reader], [], [], max(0, end - time.monotonic()))
            if not ready:
                os.killpg(self.pid, signal.SIGKILL)
                break
            piece = os.read(self.reader, 65536)
            if not piece:
                os.waitpid(self.pid, 0)
                break
            data += piece
        os.close(self.reader)
        return json.loads(data) if ready and data else None


def run(command, seconds, text="", **who):
    """(status, output) of a command; ``None`` for one that did not end in time (killed, and left alone as above)."""
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               start_new_session=True, **who)
    try:
        output, _ = process.communicate(text, timeout=seconds)
        return process.returncode, output
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        return None, "too long"


def port_state(address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(TCP_SECONDS)
        try:
            s.connect((address, port))
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "filtered"


def become(uid, gid, groups):
    os.setgroups(groups)
    os.setgid(gid)
    os.setuid(uid)


def read_or_write(act, directory):
    """What one user does in the mounted export."""
    become(act.get("uid", 0), act.get("gid", act.get("uid", 0)), act.get("groups", []))
    try:
        if "read" in act:
            with open(os.path.join(directory, act["read"]), "rb") as f:
                return {"ok": True, "sha256": hashlib.sha256(f.read()).hexdigest()}
        descriptor, path = tempfile.mkstemp(prefix=".probe-", dir=os.path.join(directory, act["write"]))
        try:
            os.fsync(descriptor)
            found = os.fstat(descriptor)
        finally:
            os.close(descriptor)
            os.unlink(path)
        return {"ok": True, "owner": [found.st_uid, found.st_gid]}
    except OSError as e:
        return {"ok": False, "error": errno.errorcode.get(e.errno, str(e))}


def one_act(act, directory):
    uid = act.get("uid", 0)
    who = {"user": uid, "group": act.get("gid", uid), "extra_groups": act.get("groups", [])}
    cache = f"FILE:/tmp/krb5cc_{uid}"
    if "quota" in act:
        status, output = run(["quota", "-v", "-w", "-p"], ACT_SECONDS, **who)
        return {"ok": status is not None, "text": output}
    if "principal" in act:
        status, output = run(["kinit", "-c", cache, act["principal"]], ACT_SECONDS, act["password"] + "\n", **who)
        if status != 0:
            return {"ok": False, "error": "kinit: " + output.strip()[-200:]}
    try:
        return Child(read_or_write, act, directory).result(ACT_SECONDS) or {"ok": False, "error": "too long"}
    finally:
        if "principal" in act:
            run(["kdestroy", "-q", "-c", cache], ACT_SECONDS, **who)


def own_mounts():
    os.unshare(os.CLONE_NEWNS)
    run(["mount", "--make-rprivate", "/"], ACT_SECONDS)


def one_mount(job):
    """In a mount namespace of its own."""
    own_mounts()
    directory = "/mnt"
    command = ["mount", "-t", "nfs", "-o", ",".join(filter(None, (job.get("options"), MOUNT_OPTIONS))),
               f"{job['server']}:{job['path']}", directory]
    status, output = run(command, MOUNT_SECONDS)
    again = {}
    for _ in range(2):
        if status == 0 or INPUT_OUTPUT_ERROR not in output:
            break
        again = {"again": output.strip()[-300:], "kernel": run(["dmesg"], ACT_SECONDS)[1].splitlines()[-4:]}
        time.sleep(1)
        status, output = run(command, MOUNT_SECONDS)
    if status != 0:
        return {"mounted": False, "error": output.strip()[-300:], **again}
    try:
        return {"mounted": True, "acts": {act["id"]: one_act(act, directory) for act in job.get("acts", [])}, **again}
    finally:
        run(["umount", "-l", directory], ACT_SECONDS)


def one_job(job):
    if "before" in job:
        run(["sh", "-c", job["before"]], ACT_SECONDS)
    if "via" in job:
        network, gateway, interface = job["via"]
        run(["ip", "route", "replace", network, "via", gateway, "dev", interface], ACT_SECONDS)
    if "tcp" in job:
        with ThreadPoolExecutor(16) as pool:
            states = pool.map(lambda target: port_state(*target), job["tcp"])
            return {"tcp": {f"{address}:{port}": state for (address, port), state in zip(job["tcp"], states)}}
    return Child(one_mount, job).result(JOB_SECONDS) or {"mounted": False, "error": "too long"}


def lane(jobs):
    return {job["name"]: one_job(job) for job in jobs}


def main(jobs):
    lanes = {}
    for job in jobs:
        lanes.setdefault(job.get("lane", job["name"]), []).append(job)
    children = [Child(lane, jobs) for jobs in lanes.values()]
    found = {}
    for child, jobs in zip(children, lanes.values()):
        found.update(child.result((JOB_SECONDS + ACT_SECONDS) * len(jobs)) or {})
    print(json.dumps(found))


if __name__ == "__main__":
    main(json.loads(sys.argv[1]))
