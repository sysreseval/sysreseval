"""Network boot (PXE): TFTP, the DHCP boot options and iPXE, for the file services lab.

A lab cannot boot a machine from the network, so the boot is *played*: ``lib/pxe_probe.py`` (stdlib
only, the DHCP frames of ``lib/dhcp_probe.py``) does on the wire what the firmware of a PC and then
iPXE do, and measures what it downloads.  The grader runs it on a hidden machine, the students
run the same program as ``pxe-boot-test``.

- :func:`install_pxe_probe` copies both probes into a machine (and the students' command);
  :func:`pxe_probe_files` gives the same files to a lab that writes them elsewhere (the guest of
  ``lib/uml.py``);
- :func:`pxe_boot` / :func:`pxe_boot_command` / :func:`parse_pxe_boot` run it and give one
  :class:`PxeClient` per client played (``bios``, ``uefi``, ``uefi-bc``, ``ipxe``);
- :func:`boot_file_bytes` / :func:`boot_file_sha256` / :func:`boot_file_command`: a stand-in for
  a kernel or an initrd, made of bytes derived from a seed, so that the grader knows its SHA-256
  without reading the file;
- the renderers of what a student writes: :func:`render_pxe_dhcp_options`,
  :func:`render_ipxe_script`, :func:`render_tftpd_default`, and the reader
  :func:`parse_tftpd_default`.
"""
import hashlib
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from SRE.lib_sre import Grade0, NetScheme0
from dhcp import DHCP_PROBE_PATH

PXE_PROBE_PATH = '/usr/local/sbin/pxe_probe.py'
#: the command of the students (a wrapper around the probe)
PXE_TEST_COMMAND = '/usr/local/bin/pxe-boot-test'
PXE_CLIENTS = ('bios', 'uefi', 'uefi-bc', 'ipxe')
TFTPD_DEFAULT = '/etc/default/tftpd-hpa'
TFTPD_UNIT = 'tftpd-hpa'
#: where Debian's ipxe package puts the network boot programs
IPXE_DIR = '/usr/lib/ipxe'
#: client architectures (option 93, RFC 4578) of UEFI x86-64 machines
UEFI_ARCHITECTURES = (7, 9)


# ---------------------------------------------------------------------------
# stand-in boot files
# ---------------------------------------------------------------------------

def boot_file_bytes(seed, name: str, size: int) -> bytes:
    """*size* bytes that depend on *seed* and *name* only (SHAKE-256 of ``"<seed>:<name>"``)."""
    return hashlib.shake_256(f'{seed}:{name}'.encode()).digest(int(size))


def boot_file_sha256(seed, name: str, size: int) -> str:
    return hashlib.sha256(boot_file_bytes(seed, name, size)).hexdigest()


def boot_file_command(seed, name: str, size: int, path: str) -> str:
    """Shell command writing the bytes of :func:`boot_file_bytes` into *path* (no file transfer:
    the bytes are computed again in the machine)."""
    code = (f'import hashlib,sys; sys.stdout.buffer.write('
            f'hashlib.shake_256({f"{seed}:{name}".encode()!r}).digest({int(size)}))')
    return f'python3 -c {shlex.quote(code)} > {shlex.quote(path)}'


# ---------------------------------------------------------------------------
# what a student writes
# ---------------------------------------------------------------------------

def render_pxe_dhcp_options(next_server, bios_file: str, efi_file: str, ipxe_url: str, indent: str = '  ') -> str:
    """The lines of a ``subnet`` block of ``dhcpd.conf`` that send each client to its boot file:
    iPXE (user class) to a script, a UEFI x86-64 ROM (architectures 7 and 9) and a BIOS ROM to
    their boot program.  ``option arch`` must be declared once, see :data:`ARCH_DECLARATION`."""
    lines = [
        f'next-server {next_server};',
        'if exists user-class and option user-class = "iPXE" {',
        f'  filename "{ipxe_url}";',
        '} elsif option arch = 00:07 or option arch = 00:09 {',
        f'  filename "{efi_file}";',
        '} else {',
        f'  filename "{bios_file}";',
        '}',
    ]
    return ''.join(f'{indent}{line}\n' for line in lines)


#: dhcpd does not know option 93 by name: dhcpd.conf declares it before testing it
ARCH_DECLARATION = 'option arch code 93 = unsigned integer 16;'


def render_ipxe_script(kernel: str, initrd: str, arguments: str = '') -> str:
    """A minimal iPXE script: a kernel with its arguments, an initrd, ``boot``."""
    kernel_line = f'kernel {kernel} {arguments}'.rstrip()
    return f'#!ipxe\n{kernel_line}\ninitrd {initrd}\nboot\n'


def render_tftpd_default(directory: str, address: str = ':69', options: str = '--secure',
                         username: str = 'tftp') -> str:
    """The content of ``/etc/default/tftpd-hpa``."""
    return (f'# {TFTPD_DEFAULT}\n\nTFTP_USERNAME="{username}"\nTFTP_DIRECTORY="{directory}"\n'
            f'TFTP_ADDRESS="{address}"\nTFTP_OPTIONS="{options}"\n')


def parse_tftpd_default(text: Optional[str]) -> Dict[str, str]:
    """``{'TFTP_DIRECTORY': '/srv/tftp', ...}`` of ``/etc/default/tftpd-hpa`` (quotes removed,
    the last assignment of a name wins)."""
    values = {}
    for line in (text or '').splitlines():
        m = re.match(r'^\s*(TFTP_[A-Z]+)\s*=\s*(.*?)\s*$', line)
        if m:
            value = m.group(2)
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
                value = value[1:-1]
            values[m.group(1)] = value
    return values


# ---------------------------------------------------------------------------
# the probe
# ---------------------------------------------------------------------------

@dataclass
class PxeDownload:
    """One file a client downloaded (or tried to)."""
    url: str = ''
    transport: str = ''
    ok: bool = False
    size: int = 0
    sha256: Optional[str] = None
    error: Optional[str] = None
    status: Optional[int] = None        # HTTP status


@dataclass
class PxeClient:
    """The boot of one client, as far as it went."""
    kind: str
    offered: bool = False               # a DHCP offer came
    server: Optional[str] = None        # the server the client would ask (next-server, else a fallback)
    siaddr: Optional[str] = None        # next-server as the offer carries it ('0.0.0.0': not set)
    filename: Optional[str] = None
    program: Optional[PxeDownload] = None           # the boot program a ROM downloaded by TFTP
    program_family: Optional[str] = None            # 'bios' / 'efi': an iPXE program of the image
    script: Optional[PxeDownload] = None            # the script iPXE downloaded
    script_shebang: bool = False
    kernel: Optional[PxeDownload] = None
    kernel_args: str = ''
    initrds: List[PxeDownload] = field(default_factory=list)
    boot: bool = False                  # the script runs `boot`
    loop: bool = False                  # iPXE was given the boot program again
    problems: List[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def argument_words(self) -> List[str]:
        return self.kernel_args.split()


def pxe_probe_files(command_iface: Optional[str] = None) -> List[Tuple[str, str, int]]:
    """``(path, content, mode)`` of what plays a boot: ``lib/dhcp_probe.py``, ``lib/pxe_probe.py`` and, with
    *command_iface*, the students' command :data:`PXE_TEST_COMMAND`, which plays the boots on that
    interface."""
    here = Path(__file__)
    files = [(DHCP_PROBE_PATH, here.with_name('dhcp_probe.py').read_text(), 0o755),
             (PXE_PROBE_PATH, here.with_name('pxe_probe.py').read_text(), 0o755)]
    if command_iface:
        files.append((PXE_TEST_COMMAND, f'#!/bin/sh\n# Plays a network boot on {command_iface}: see --help.\n'
                                        f'exec python3 {PXE_PROBE_PATH} --iface {command_iface} "$@"\n', 0o755))
    return files


def install_pxe_probe(net_scheme: NetScheme0, machine: str, command_iface: Optional[str] = None,
                      step: int = 1) -> None:
    """Write the files of :func:`pxe_probe_files` on *machine*."""
    for path, content, mode in pxe_probe_files(command_iface):
        net_scheme.file(machine, path, content, permissions=mode, step=step)


def pxe_boot_command(iface: str, clients: Iterable[str] = PXE_CLIENTS, wait: float = 3.0) -> str:
    """Shell command playing the boot of *clients* on *iface*; depends on its arguments only."""
    names = ' '.join(shlex.quote(c) for c in clients)
    return f'python3 {PXE_PROBE_PATH} --json --iface {shlex.quote(iface)} --wait {float(wait):g} {names}'


def _download(value) -> Optional[PxeDownload]:
    if not isinstance(value, dict):
        return None
    size, status = value.get('size'), value.get('status')
    return PxeDownload(url=str(value.get('url') or ''), transport=str(value.get('transport') or ''),
                       ok=value.get('ok') is True, size=size if isinstance(size, int) else 0,
                       sha256=value.get('sha256') if isinstance(value.get('sha256'), str) else None,
                       error=value.get('error') if isinstance(value.get('error'), str) else None,
                       status=status if isinstance(status, int) else None)


def parse_pxe_boot(output: Optional[str]) -> Dict[str, PxeClient]:
    """Parse the JSON of ``pxe_probe.py --json`` into ``{client: PxeClient}`` (``{}`` when the
    output is empty or malformed)."""
    try:
        document = json.loads(output or '')
        clients = document['clients']
    except (ValueError, KeyError, TypeError):
        return {}
    result: Dict[str, PxeClient] = {}
    for kind, raw in clients.items() if isinstance(clients, dict) else ():
        if not isinstance(raw, dict):
            continue
        script = raw.get('script') if isinstance(raw.get('script'), dict) else {}
        offer = raw.get('offer') if isinstance(raw.get('offer'), dict) else {}
        initrds = [d for d in map(_download, raw.get('initrds') or []) if d is not None]
        result[kind] = PxeClient(
            kind=kind, offered=isinstance(raw.get('offer'), dict),
            server=raw.get('server') if isinstance(raw.get('server'), str) else None,
            siaddr=offer.get('siaddr') if isinstance(offer.get('siaddr'), str) else None,
            filename=raw.get('filename') if isinstance(raw.get('filename'), str) else None,
            program=_download(raw.get('program')),
            program_family=raw.get('program_family') if raw.get('program_family') in ('bios', 'efi') else None,
            script=_download(raw.get('script')), script_shebang=script.get('shebang') is True,
            kernel=_download(raw.get('kernel')), kernel_args=str(raw.get('kernel_args') or ''),
            initrds=initrds, boot=raw.get('boot') is True, loop=raw.get('loop') is True,
            problems=[str(p) for p in raw.get('problems') or []], raw=raw)
    return result


def pxe_boot(grade: Grade0, machine: str, iface: str, clients: Iterable[str] = PXE_CLIENTS, wait: float = 3.0,
             step: int = 1, timeout: int = 60) -> Dict[str, PxeClient]:
    """Play the boot of *clients* from *machine* (where :func:`install_pxe_probe` ran) and return
    ``{client: PxeClient}``; a client that is missing from the output is given as not offered."""
    output, _ = grade.test(machine, pxe_boot_command(iface, clients, wait), step=step, timeout=timeout,
                           allow_error=True)
    parsed = parse_pxe_boot(output)
    return {kind: parsed.get(kind, PxeClient(kind=kind)) for kind in clients}


# ---------------------------------------------------------------------------
# one file by TFTP (curl)
# ---------------------------------------------------------------------------

TFTP_EXIT_MARK = '@@SRE-TFTP-EXIT@@'
TFTP_FILE = '/tmp/.sre-tftp-file'
#: curl exit statuses of a TFTP transfer
TFTP_OK = 0
TFTP_TIMEOUT = 28
TFTP_NOT_FOUND = 68


@dataclass
class TftpFetch:
    """One file asked to a TFTP server with curl."""
    exit_code: Optional[int] = None
    sha256: Optional[str] = None
    size: int = 0

    @property
    def ok(self) -> bool:
        return self.exit_code == TFTP_OK and self.sha256 is not None

    @property
    def answered(self) -> bool:
        """The server answered, with the file or with an error (no answer: status 28)."""
        return self.exit_code is not None and self.exit_code != TFTP_TIMEOUT

    @property
    def refused(self) -> bool:
        """The server answered and did not give the file."""
        return self.answered and not self.ok


def tftp_fetch_cmd(host, name: str, timeout: int = 6, local: str = TFTP_FILE) -> str:
    """Ask *name* to the TFTP server *host* with curl: its exit status after
    :data:`TFTP_EXIT_MARK`, then ``<sha256> <size>`` of what came."""
    path = shlex.quote(local)
    return (f'rm -f {path}; curl -sS -m {int(timeout)} -o {path} {shlex.quote(f"tftp://{host}/{name}")} 2>&1; '
            f'echo "{TFTP_EXIT_MARK} $?"; '
            f'[ -f {path} ] && echo "FILE $(sha256sum < {path} | cut -d" " -f1) $(stat -c %s {path})"; '
            f'rm -f {path}')


def parse_tftp_fetch(output: Optional[str]) -> TftpFetch:
    fetch = TftpFetch()
    m = re.search(re.escape(TFTP_EXIT_MARK) + r' (-?\d+)', output or '')
    if m:
        fetch.exit_code = int(m.group(1))
    m = re.search(r'^FILE ([0-9a-f]{64}) (\d+)$', output or '', re.M)
    if m and fetch.exit_code == TFTP_OK:
        fetch.sha256, fetch.size = m.group(1), int(m.group(2))
    return fetch


def tftp_fetch(grade: Grade0, machine: str, host, name: str, step: int = 1, timeout: int = 6) -> TftpFetch:
    output, _ = grade.test(machine, tftp_fetch_cmd(host, name, timeout), step=step, timeout=timeout + 10,
                           allow_error=True)
    return parse_tftp_fetch(output)
