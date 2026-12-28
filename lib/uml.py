"""Machines with a kernel of their own: the guest of the image ``storage13`` (User Mode Linux).

What a lab about LVM, RAID or the NFS server needs is in the kernel, which every machine of a host shares: the names of the
volume groups would meet, what stays active would outlive the project, and a rootless machine of the Podman engine has none
of it.  Here the machine runs a small Debian 13 (``root.img`` of the image) under a kernel that is an ordinary process:
the students work in that guest, *Connect* opens a terminal in it, and everything ends with the machine.  It works the same
with every engine, without a privileged machine.

A lab writes::

    import uml

    _machine_specs = {"disks1": {**uml.GUEST_MACHINE, "color": "lightyellow"}}

    def initial(self):
        uml.start_guest(self, "disks1", disks={"b": 800, "c": 800})     # /dev/ubdb and /dev/ubdc, 800 MiB each
        uml.guest_script(self, "disks1", "pvcreate -qy /dev/ubdb")

    def save(self):                      # with allow_save_restore = True
        uml.save_guest(self, "disks1")

    def restore(self):
        uml.restore_guest(self, "disks1")

and its grader ``self.test("disks1", uml.guest_cmd("lvs --reportformat json"), timeout=uml.TEST_TIMEOUT)``: a guest that a
student shut down is started again by the command (about 10 s).

A guest that works on the networks of the lab takes over interfaces of its machine, and its addresses are those of a
Debian with systemd-networkd::

    uml.start_guest(self, "pc1", disks={}, nets=["eth0"])
    uml.guest_script(self, "pc1", uml.network_script({"eth0": ["10.1.0.11/24"]}, hosts="10.1.0.10 files\n"))

The program on the machine is ``lib/uml_guest.py`` (``sre-guest``), written by :func:`start_guest`.
"""
import base64
import json
import re
import shlex
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple

from SRE.lib_sre import NetScheme0
from SRE.params import sre_docker_image

TOOL_PATH = "/usr/local/sbin/sre-guest"
SHELL_PATH = "/usr/local/sbin/sre-guest-shell"
CONF_PATH = "/etc/sre-guest.json"
GUEST_SHELL = SHELL_PATH                # the "shell" of a machine: what Connect runs
GUEST_MEMORY = 192                      # MiB
GUEST_WEIGHT = 50                       # of a machine whose guest works: its memory, which it never gives back (195 MiB)
#: The usual keys of the specification of a machine with a guest.
GUEST_MACHINE = {"image": sre_docker_image("storage13"), "shell": GUEST_SHELL, "weight": GUEST_WEIGHT}
START_TIMEOUT = 150                     # seconds: many guests may start at once on a loaded host
COMMAND_TIMEOUT = 120
TEST_TIMEOUT = 90                       # a test waits for the start of a guest that was off
_LETTER = re.compile(r"[b-p]")
_INTERFACE = re.compile(r"eth[0-3]")    # those the image gives a name in the guest (guest/etc/systemd/network/05-eth*.link)


def tool_source() -> str:
    """The source of ``lib/uml_guest.py``."""
    return (Path(__file__).resolve().parent / "uml_guest.py").read_text()


def _disk(letter: str) -> str:
    if not _LETTER.fullmatch(letter):
        raise ValueError(f"bad disk {letter!r}: a letter from b to p (a is the system disk)")
    return letter


def _interfaces(names: Iterable[str]) -> list:
    """The interfaces a guest takes over: eth0, eth1... without a gap (the guest counts them in the same order)."""
    names = list(names)
    if names != [f"eth{i}" for i in range(len(names))] or len(names) > 4:
        raise ValueError(f"bad interfaces {names}: eth0, eth1... in this order, four at most")
    return names


def guest_configuration(name: str, disks: Dict[str, int], absent: Iterable[str] = (),
                        memory: int = GUEST_MEMORY, nets: Iterable[str] = ()) -> str:
    """The content of ``/etc/sre-guest.json``."""
    absent = [_disk(letter) for letter in absent]
    unknown = [letter for letter in absent if letter not in disks]
    if unknown:
        raise ValueError(f"absent disks without a size: {unknown}")
    return json.dumps({"name": name, "mem": int(memory), "disks": {_disk(k): int(v) for k, v in disks.items()},
                       "absent": absent, "nets": _interfaces(nets)}) + "\n"


def install_guest(net_scheme: NetScheme0, machine: str, disks: Dict[str, int], absent: Iterable[str] = (),
                  memory: int = GUEST_MEMORY, name: Optional[str] = None, step: int = 1,
                  nets: Iterable[str] = ()) -> None:
    """Write the program and the configuration of the guest, without starting it: *disks* gives the size in MiB of each
    disk by its letter (``{"b": 800}`` is ``/dev/ubdb``), *absent* those that are not plugged in at the start, *nets* the
    interfaces of the machine that become those of the guest (``["eth0"]``; none by default: :func:`network_script`)."""
    net_scheme.file(machine, TOOL_PATH, tool_source(), permissions=0o755, step=step)
    net_scheme.file(machine, SHELL_PATH, f"#!/bin/sh\nexec {TOOL_PATH} shell\n", permissions=0o755, step=step)
    net_scheme.file(machine, CONF_PATH, guest_configuration(name or machine, disks, absent, memory, nets), step=step)


def start_guest(net_scheme: NetScheme0, machine: str, disks: Dict[str, int], absent: Iterable[str] = (),
                memory: int = GUEST_MEMORY, name: Optional[str] = None, step: int = 1, fresh: bool = False,
                nets: Iterable[str] = ()) -> None:
    """:func:`install_guest`, then the guest starts; the commands that follow find its system up.  With *fresh*, what the
    guest was before is thrown away first: a state that lets a student start an exercise again."""
    install_guest(net_scheme, machine, disks, absent, memory, name, step, nets)
    if fresh:
        net_scheme.cmd(machine, f"{TOOL_PATH} reset", timeout=COMMAND_TIMEOUT, step=step)
    net_scheme.cmd(machine, f"{TOOL_PATH} start", timeout=START_TIMEOUT, step=step)


def tool(net_scheme: NetScheme0, machine: str, *args: str, step: int = 1, timeout: int = COMMAND_TIMEOUT) -> None:
    """One order to the program of the guest: ``tool(self, "m", "unplug", "e")``."""
    net_scheme.cmd(machine, shlex.join([TOOL_PATH, *args]), timeout=timeout, step=step)


def guest_cmd(command: str) -> str:
    """The command of the machine that runs the shell command *command* in its guest (for ``cmd()`` and ``test()``)."""
    return f"{TOOL_PATH} run {shlex.quote(command)}"


def script_cmd(script: str) -> str:
    """The command of the machine that runs a bash script in its guest: it stops at the first command that fails, and
    the script leaves no file behind."""
    encoded = base64.b64encode(script.encode()).decode()
    inside = "f=$(mktemp) && base64 -d > $f && bash -e $f < /dev/null; s=$?; rm -f $f; exit $s"
    return f"echo {encoded} | {TOOL_PATH} run {shlex.quote(inside)}"


def guest_script(net_scheme: NetScheme0, machine: str, script: str, step: int = 1,
                 timeout: int = COMMAND_TIMEOUT, allow_error: bool = False):
    """Run a bash script in the guest of *machine* (:func:`script_cmd`) during a state."""
    return net_scheme.cmd(machine, script_cmd(script), timeout=timeout, step=step, allow_error=allow_error)


def write_file(path: str, content: str, mode: int = 0o644, owner: str = "root:root") -> str:
    """The lines of a script that write a file of the guest, its directory made when missing."""
    encoded = base64.b64encode(content.encode()).decode()
    place = shlex.quote(path)
    return (f"mkdir -p {shlex.quote(str(Path(path).parent))}\n"
            f"echo {encoded} | base64 -d > {place}\nchmod {mode:o} {place}\nchown {owner} {place}\n")


def network_script(addresses: Dict[str, Iterable[str]], routes: Iterable[Tuple[str, str, str]] = (),
                   hosts: str = "") -> str:
    """The lines of a script that give the guest its addresses for good, with the files of systemd-networkd: *addresses*
    = ``{"eth0": ["10.1.0.11/24"]}``, *routes* = ``[("eth0", "10.2.0.0/24", "10.1.0.1")]``, *hosts* = the lines of
    ``/etc/hosts`` after that of localhost.  The boot then waits for the network before the mounts that need it."""
    unknown = [line for line in routes if line[0] not in addresses]
    if unknown or not all(_INTERFACE.fullmatch(name) for name in addresses):
        raise ValueError(f"bad interfaces: {sorted(addresses)}, routes {unknown}")
    script = write_file("/etc/hosts", "127.0.0.1 localhost\n" + hosts)
    for name, own in addresses.items():
        text = f"[Match]\nName={name}\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"
        text += "".join(f"Address={address}\n" for address in own)
        text += "".join(f"\n[Route]\nDestination={to}\nGateway={via}\n" for device, to, via in routes if device == name)
        script += write_file(f"/etc/systemd/network/20-{name}.network", text)
    waited = " ".join(f"-i {name}" for name in addresses)
    return script + ("systemctl enable -q systemd-networkd-wait-online\nnetworkctl reload\n"
                     f"/usr/lib/systemd/systemd-networkd-wait-online --timeout=30 {waited}\n")


def save_guest(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """In ``save()``: the disks of the guest go into one file that the save keeps (the live ones are under ``/tmp``)."""
    tool(net_scheme, machine, "pack", step=step, timeout=300)


def restore_guest(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """In ``restore()``: the disks come back from that file and the guest starts on them."""
    tool(net_scheme, machine, "unpack", step=step, timeout=300)
