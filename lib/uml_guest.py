#!/usr/bin/env python3
"""The guest of a lab machine: a small Linux system with a kernel of its own (User Mode Linux), on the image storage13.

This program is written on the machine by lib/uml.py (standard library only).  It reads /etc/sre-guest.json:

    {"name": "disks1", "mem": 192, "disks": {"b": 800, "c": 800}, "absent": ["c"], "nets": ["eth0"]}

``name`` is the host name of the guest, ``mem`` its memory in MiB, ``disks`` its disks (the letter of /dev/ubd<letter> and
the size in MiB: files with holes, which take the room of what is written in them), ``absent`` the disks that are not
plugged in, ``nets`` the interfaces of the machine that the guest takes over: the guest has them under the same names
(eth0, eth1...), with its own addresses, and the machine keeps none there.  Two more keys, for the labs that want them:
``user``, the account whose session a terminal opens (root when it is not given; the lab makes the account), and ``kernel``,
more words for the command line of the kernel (``["security=apparmor"]``).

    sre-guest start             starts the guest and waits until its system is up (nothing to do when it runs)
    sre-guest run COMMAND       runs a shell command in the guest: its output, its standard input, its exit status
    sre-guest shell             a terminal in the guest (what Connect opens); it comes back after a reboot
    sre-guest stop              shuts the guest down
    sre-guest cut               a power cut
    sre-guest reset             a new guest: the disks and the system of this one are thrown away
    sre-guest plug LETTER [MIB] plugs a disk in while the guest runs (a new one with a size)
    sre-guest unplug LETTER     pulls a disk out (it must not be in use) and remembers it
    sre-guest pack / unpack     the disks into one file that a save of the project keeps, and back
    sre-guest status            one JSON object

The guest is an ordinary process of the machine, whatever the container engine: no KVM, no privileged machine.  Its files are
under /tmp, which a save leaves out: a save writes a file with holes at its full size, hence ``pack``.  Its memory is a
file too, in a tmpfs of its own (/dev/shm is 64 MB in a machine).  Its first network interface is one end of a veth
pair, opened as a raw socket: a tap device would be lost at a reboot of the guest (the kernel executes itself again), and
the machines of some engines have none.  The next ones (vec1 for eth0...) are raw sockets on the interfaces of the
machine.  They have a hardware address of their own: with that of the machine, whose kernel sees the same frames, a machine
that forwards (Kathara's do) would send every packet of its guest a second time.  The kernel gives such a socket what the
machine sends as well as what it receives, the packets of the guest itself included: a filter leaves those out (INCOMING),
or a capture in the guest would show each of them twice.
"""
import base64
import contextlib
import fcntl
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

CONF = "/etc/sre-guest.json"
IMAGE_DIR = "/usr/local/lib/sre-guest"
KERNEL = f"{IMAGE_DIR}/linux.uml"
ROOT_IMAGE = f"{IMAGE_DIR}/root.img"
WORK = "/tmp/.sre-guest"
MEMORY = f"{WORK}/mem"
RUN = f"{WORK}/run"
KEY = f"{WORK}/key"
CONTROL = f"{WORK}/ctl"
CONSOLE = f"{WORK}/console.log"
LOCK = "/tmp/.sre-guest.lock"
PACK_DIR = "/var/lib/sre-guest"
PACK = f"{PACK_DIR}/disks.tar.zst"
PACK_KEPT = 900             # seconds: the pack of a save is of no use afterwards
OUTER, INNER = "sreguest0", "sreguest1"
MACHINE_ADDRESS, GUEST_ADDRESS = "169.254.7.1", "169.254.7.2"
MACHINE_MAC, GUEST_MAC = "02:53:52:45:00:01", "02:53:52:45:00:02"
BOOT_TIMEOUT = 90
STOP_TIMEOUT = 25
# A program of the classic packet filter, as the kernel of the guest reads it from a file: the type of the packet, dropped
# when it is PACKET_OUTGOING (4), else kept whole.
INCOMING = b"".join(struct.pack("=HBBI", *step) for step in (
    (0x30, 0, 0, 0xfffff000 + 4), (0x15, 0, 1, 4), (0x06, 0, 0, 0), (0x06, 0, 0, 0x40000)))
FILTER = f"{WORK}/incoming.bpf"
MCONSOLE_MAGIC, MCONSOLE_VERSION, MCONSOLE_MAX = 0xcafebabe, 2, 512


class GuestError(Exception):
    pass


def configuration():
    try:
        with open(CONF) as f:
            conf = json.load(f)
    except (OSError, ValueError) as e:
        raise GuestError(f"{CONF}: {e}")
    conf.setdefault("name", "guest")
    conf.setdefault("mem", 192)
    conf.setdefault("disks", {})
    conf.setdefault("absent", [])
    conf.setdefault("nets", [])
    conf.setdefault("user", "root")
    conf.setdefault("kernel", [])
    return conf


def save_configuration(conf):
    with open(CONF + ".new", "w") as f:
        json.dump(conf, f)
    os.replace(CONF + ".new", CONF)


@contextlib.contextmanager
def locked():
    """One start, stop or change at a time: an evaluation and a terminal may ask for the guest together."""
    with open(LOCK, "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def must(*args):
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        raise GuestError(f"{' '.join(args)}: {done.stdout.decode(errors='replace').strip()}")


# -- the process of the guest --------------------------------------------------------------------------------------------


def pid():
    """The process of the kernel, None when the guest does not run."""
    try:
        with open(f"{RUN}/guest/pid") as f:
            number = int(f.read())
        with open(f"/proc/{number}/cmdline", "rb") as f:
            return number if f.read().startswith(KERNEL.encode()) else None
    except (OSError, ValueError):
        return None


def answers(timeout=0.4):
    """Whether the ssh server of the guest greets (it is greeted back: no error in the journal of the guest)."""
    try:
        with socket.create_connection((GUEST_ADDRESS, 22), timeout=timeout) as s:
            s.settimeout(timeout)
            greeting = s.recv(256)
            s.sendall(b"SSH-2.0-sre\r\n")
            return greeting.startswith(b"SSH-")
    except OSError:
        return False


def wait_until_up(timeout=BOOT_TIMEOUT):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if answers():
            return
        if pid() is None:
            raise GuestError("the system stopped while it was starting" + last_lines())
        time.sleep(0.05)
    raise GuestError(f"no answer after {timeout} s" + last_lines())


def last_lines():
    try:
        with open(CONSOLE, "rb") as f:
            lines = f.read()[-1500:].decode(errors="replace").splitlines()[-8:]
        return "\n" + "\n".join(lines)
    except OSError:
        return ""


def disk_file(letter):
    return f"{WORK}/disk-{letter}"


def make_disk(letter, size):
    if not os.path.exists(disk_file(letter)):
        with open(disk_file(letter), "wb") as f:
            f.truncate(int(size) * 1024 * 1024)


def link():
    """The link between the machine and its guest.  The hardware addresses are fixed and the machine knows that of the
    guest for good: the kernel draws one at each boot otherwise, and the machine may go on with the one of before (a
    restarted guest was out of reach for 53 s once)."""
    if not os.path.exists(f"/sys/class/net/{OUTER}"):
        must("ip", "link", "add", OUTER, "address", MACHINE_MAC, "type", "veth", "peer", "name", INNER)
        must("ip", "addr", "add", f"{MACHINE_ADDRESS}/30", "dev", OUTER)
    must("ip", "link", "set", OUTER, "up")
    must("ip", "link", "set", INNER, "up")
    must("ip", "neigh", "replace", GUEST_ADDRESS, "lladdr", GUEST_MAC, "dev", OUTER, "nud", "permanent")


def hardware_address(address):
    """The hardware address of the guest behind the interface of the machine that has *address*: another one, always the
    same, and as unique on the network (one bit of the first byte is turned over)."""
    first, rest = address.strip().split(":", 1)
    return f"{(int(first, 16) ^ 4 | 2) & 254:02x}:{rest}"


def take_over(interface):
    """The interface of the machine becomes that of the guest: up, without any address.  Returns the hardware address of
    the guest there."""
    must("ip", "addr", "flush", "dev", interface)
    must("ip", "link", "set", interface, "up", "promisc", "on")
    with contextlib.suppress(OSError):         # no address of its own either in IPv6, where the machine may write this
        with open(f"/proc/sys/net/ipv6/conf/{interface}/disable_ipv6", "w") as f:
            f.write("1")
    with open(f"/sys/class/net/{interface}/address") as f:
        return hardware_address(f.read())


def interfaces(conf):
    """The interfaces of the guest on the command line of its kernel: vec0 leads to the machine, vec1... to the networks
    of the lab."""
    found = [(INNER, GUEST_MAC)] + [(name, take_over(name)) for name in conf["nets"]]
    return [f"vec{i}:transport=raw,ifname={name},depth=64,mac={mac},bpffile={FILTER}"
            for i, (name, mac) in enumerate(found)]


def start_kernel(conf):
    for directory in (WORK, MEMORY, RUN):
        os.makedirs(directory, mode=0o700, exist_ok=True)
    if not os.path.ismount(MEMORY):
        must("mount", "-t", "tmpfs", "-o", f"size={conf['mem'] + 64}M,mode=700", "tmpfs", MEMORY)
    if not os.path.exists(KEY):
        must("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "machine", "-f", KEY)
    link()
    with open(FILTER, "wb") as f:
        f.write(INCOMING)
    disks = []
    for letter, size in sorted(conf["disks"].items()):
        make_disk(letter, size)
        if letter not in conf["absent"]:
            disks.append(f"ubd{letter}={disk_file(letter)}")
    shutil.rmtree(f"{RUN}/guest", ignore_errors=True)
    with contextlib.suppress(OSError):
        os.unlink(CONTROL)
    with open(KEY + ".pub", "rb") as f:
        key = base64.b64encode(f.read()).decode()
    args = [KERNEL, f"mem={conf['mem']}M", "umid=guest", f"uml_dir={RUN}", f"ubda={WORK}/root.cow,{ROOT_IMAGE}", *disks,
            "root=/dev/ubda", "rw", *interfaces(conf), "con=null", "con0=null,fd:1", "ssl=null", "quiet",
            "systemd.show_status=0", f"systemd.hostname={conf['name']}",
            f"systemd.set_credential_binary=ssh.authorized_keys.root:{key}", *conf["kernel"]]
    with open(CONSOLE, "wb") as console:
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=console, stderr=console, start_new_session=True,
                         env={**os.environ, "TMPDIR": MEMORY}, cwd="/")
    end = time.monotonic() + 10
    while pid() is None:
        if time.monotonic() > end:
            raise GuestError("the kernel does not start" + last_lines())
        time.sleep(0.02)


def start(quiet=True):
    """The guest runs and its system is up."""
    if pid() is not None and answers():
        return
    with locked():
        if pid() is None:
            if not quiet:
                print("Starting the machine (about 10 s)...", file=sys.stderr, flush=True)
            start_kernel(configuration())
        wait_until_up()
    # the services of the boot: the volumes of /etc/fstab are mounted when this returns, or given up (30 s in the guest)
    subprocess.run(ssh("timeout 45 systemctl is-system-running --wait"), stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_for_the_end(timeout):
    end = time.monotonic() + timeout
    while pid() is not None:
        if time.monotonic() > end:
            return False
        time.sleep(0.05)
    return True


def stop():
    if pid() is None:
        return
    if answers():
        subprocess.run(ssh("systemctl poweroff"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=STOP_TIMEOUT)
    if not wait_for_the_end(STOP_TIMEOUT):
        cut()


def cut():
    """The guest ends at once, as when the power goes: nothing is written any more."""
    number = pid()
    if number is None:
        return
    with contextlib.suppress(OSError, GuestError):
        mconsole("halt", timeout=2)
    if not wait_for_the_end(2):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(number, signal.SIGKILL)
        wait_for_the_end(5)


def reset():
    """The guest that starts next has the system of the image and blank disks, all those the configuration gives."""
    with locked():
        cut()
        for name in os.listdir(WORK) if os.path.isdir(WORK) else []:
            if name == "root.cow" or name.startswith("disk-"):
                os.unlink(f"{WORK}/{name}")


# -- commands and terminals ----------------------------------------------------------------------------------------------


def ssh(command=None, terminal=False, user="root"):
    """The ssh command line of the guest; the commands share one connection (20 ms each), a terminal has its own."""
    args = ["ssh", "-q", "-i", KEY, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=6"]
    if terminal:
        args += ["-tt", "-o", "ControlPath=none"]
    else:
        args += ["-o", "ControlMaster=auto", "-o", f"ControlPath={CONTROL}", "-o", "ControlPersist=yes"]
    args.append(f"{user}@{GUEST_ADDRESS}")
    if command is not None:
        args.append(command)
    return args


def connected():
    """Whether the connection the commands share is open: then the guest is up."""
    return pid() is not None and os.path.exists(CONTROL) and subprocess.run(
        ["ssh", "-q", "-O", "check", "-o", f"ControlPath={CONTROL}", f"root@{GUEST_ADDRESS}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def run(command):
    if not connected():
        start()
    with contextlib.suppress(OSError):
        if time.time() - os.stat(PACK).st_mtime > PACK_KEPT:
            os.unlink(PACK)
    os.execvp("ssh", ssh(command))


def welcome(user):
    """The key of the machine opens the account *user* of the guest too, when it does not yet: its terminals are then
    sessions of that account, as for somebody who logs in (the kernel remembers who: /proc/self/loginuid)."""
    with open(KEY + ".pub") as f:
        key = f.read().strip()
    script = (f"h=$(getent passwd {user} | cut -d: -f6); [ -d \"$h\" ] || exit 1; k=$h/.ssh/authorized_keys; "
              f"grep -qxF '{key}' $k 2>/dev/null && exit 0; g=$(id -g {user}); install -d -m 700 -o {user} -g $g $h/.ssh && "
              f"echo '{key}' >> $k && chown {user}:$g $k && chmod 600 $k")
    if subprocess.run(ssh(script), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        raise GuestError(f"no account {user} to log in to on this machine")


def shell():
    """A terminal in the guest: opened again after a reboot, and a machine that was shut down can be started."""
    user = configuration()["user"]
    start(quiet=False)
    while True:
        if user != "root":
            welcome(user)
        status = subprocess.run(ssh(terminal=True, user=user)).returncode
        if status != 255:           # the student left the shell; 255 = the connection was lost
            return status
        time.sleep(1)
        if pid() is None:
            print("\r\nThe machine is off. Press Enter to start it, Ctrl-C to close this terminal.", flush=True)
            if not sys.stdin.readline():
                return 0
        else:
            print("\r\nThe machine is starting again...", flush=True)
        start()


# -- the management socket of the kernel ---------------------------------------------------------------------------------


def mconsole(command, timeout=20):
    """One command of the management console of User Mode Linux: its answer."""
    data = command.encode()
    if len(data) >= MCONSOLE_MAX:
        raise GuestError(f"command too long: {command}")
    mine = f"{RUN}/mc-{os.getpid()}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(mine)
        try:
            s.settimeout(timeout)
            s.sendto(struct.pack(f"=III{MCONSOLE_MAX}s", MCONSOLE_MAGIC, MCONSOLE_VERSION, len(data), data),
                     f"{RUN}/guest/mconsole")
            text, more = "", True
            while more:
                answer = s.recv(4096)
                error, more, length = struct.unpack("=III", answer[:12])
                text += answer[12:12 + length].decode(errors="replace").rstrip("\0")
        finally:
            os.unlink(mine)
    if error:
        raise GuestError(f"{command}: {text.strip()}")
    return text.strip()


def plug(letter, size=None):
    with locked():
        conf = configuration()
        if size is not None:
            conf["disks"][letter] = int(size)
        if letter not in conf["disks"]:
            raise GuestError(f"no disk {letter}: give its size")
        make_disk(letter, conf["disks"][letter])
        if pid() is not None and not mconsole(f"config ubd{letter}"):
            mconsole(f"config ubd{letter}={disk_file(letter)}")
        conf["absent"] = [other for other in conf["absent"] if other != letter]
        save_configuration(conf)


def unplug(letter):
    with locked():
        conf = configuration()
        if letter not in conf["disks"]:
            raise GuestError(f"no disk {letter}")
        if pid() is not None:
            mconsole(f"remove ubd{letter}")
        if letter not in conf["absent"]:
            conf["absent"].append(letter)
        save_configuration(conf)


# -- save and restore ----------------------------------------------------------------------------------------------------


def pack():
    """The disks of the guest in one file: what is in memory is written first, then the kernel is held during the copy,
    so that the disks are those of one instant (the restored guest boots as after a power cut, on a clean journal)."""
    with locked():
        os.makedirs(PACK_DIR, mode=0o700, exist_ok=True)
        running = pid() is not None
        if running and answers():
            subprocess.run(ssh("sync"), stdin=subprocess.DEVNULL, timeout=60)
        names = sorted(name for name in os.listdir(WORK) if name == "root.cow" or name.startswith(("disk-", "key")))
        if running:
            mconsole("stop")
        try:
            must("tar", "-C", WORK, "-S", "--zstd", "-cf", PACK, *names)
        finally:
            if running:
                mconsole("go")
        os.chmod(PACK, 0o600)


def unpack():
    if not os.path.exists(PACK):
        raise GuestError(f"{PACK} is not there")
    with locked():
        cut()
        os.makedirs(WORK, mode=0o700, exist_ok=True)
        must("tar", "-C", WORK, "-S", "--zstd", "-xpf", PACK)
        os.unlink(PACK)
    start()


def status():
    conf = configuration()
    number = pid()
    print(json.dumps({"running": number is not None, "up": number is not None and answers(), "pid": number, **conf}))


def main(args):
    commands = {"start": start, "stop": stop, "cut": cut, "reset": reset, "plug": plug, "unplug": unplug, "pack": pack,
                "unpack": unpack, "status": status, "shell": shell}
    try:
        if len(args) == 2 and args[0] == "run":
            run(args[1])
        if not args or args[0] not in commands:
            print(__doc__.split("\n\n")[2], file=sys.stderr)
            return 2
        return commands[args[0]](*args[1:]) or 0
    except (GuestError, OSError, subprocess.TimeoutExpired) as e:
        print(f"sre-guest: {e}", file=sys.stderr)
        return 1
    except TypeError:
        print(f"sre-guest: wrong arguments for {args[0]}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
