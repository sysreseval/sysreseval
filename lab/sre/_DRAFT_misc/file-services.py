"""File services: Samba, FTP and TFTP / PXE.

What the lab teaches: the three families of file services of a site and what each is for. A Samba
file server (accounts, shares, who may read and write, the group and the modes of what is
created), its clients (smbclient, a permanent CIFS mount with a credentials file), FTP secured by
TLS behind a stateful firewall (passive ports, the conntrack helper for cleartext FTP), the chain
of a network boot (DHCP boot options by client, TFTP, iPXE, HTTP), then the repair of three
services that each have one fault. Bonus: an SMB server that only speaks SMB 3, signed and
encrypted.

English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``. No form: every
point is read on a machine or measured by the hidden machine ``probe``, which plays the clients.

Machines (image ``identity13``, version 1.46 or later; ``ws1``: ``storage13``, version 1.60 or later):

==========  ======================================================  ==========================
machine     role                                                    kind
==========  ======================================================  ==========================
``smb1``    part 1: the Samba server the student configures         systemd
``nas``     part 2: a Samba server that is given (no terminal)      systemd
``ws1``     part 2: the Linux client; the test client of the lab    a guest (``lib/uml.py``)
``ftp1``    part 3: vsftpd                                          systemd
``fw1``     part 3: the router in front of ``ftp1``, nftables       plain
``boot1``   part 4: DHCP (given), TFTP and HTTP boot server         systemd
``fix1``    part 5: Samba, vsftpd and tftpd-hpa, one fault each     systemd
``vault1``  bonus: a Samba server to harden                         systemd
``probe``   the grader's client                                     plain, hidden
==========  ======================================================  ==========================

Networks: ``office`` (``smb1``, ``nas``, ``fix1``, ``vault1``, ``ws1``, ``probe``, ``fw1``), ``dmz``
(``fw1``, ``ftp1``), ``bootnet`` (``boot1``, ``ws1``, ``probe``). One machine is configured per part
(two in part 3, which is one service behind its firewall), and ``probe`` reaches each server by
its own address: no part depends on another.

Parts and points (72 + 6):

1. Samba shares on ``smb1`` (16): a team share for the members of a group (group and modes of
   what is created), a public share that guests read and one account writes.
2. The clients on ``ws1`` against ``nas`` (14): a share found by its comment, a file fetched and
   sent back with smbclient, a permanent CIFS mount (fstab, credentials file, owner and modes).
3. FTP on ``ftp1`` behind ``fw1`` (16): explicit FTPS forced for the accounts, the jail, a passive
   port range, anonymous read-only access in clear; on ``fw1`` the passive range and the helper
   that lets active mode through.
4. Network boot on ``boot1`` (14): tftpd-hpa, the boot file by kind of client in the DHCP
   server, an iPXE script, a kernel and an initrd served by nginx.
5. Troubleshooting on ``fix1`` (12): one fault drawn per service among four, given as a symptom.
6. Bonus on ``vault1`` (+6): SMB 3 only, signing required, sessions encrypted.

What each instance draws (``Data.generate``): the three networks and the addresses; every
account, group, share, directory and file name, every password; the modes of part 1 and of the
mount of part 2; the passive range, the name of the certificate (with its CA); the TFTP
directory, the boot file names, the URL of the script, the kernel argument; the three faults.

States: ``initial`` (the accounts and services that are given, the faults, the CA, the test
tools); ``solve_part1`` … ``solve_part5`` and ``solve_bonus`` (one part each, not for students);
``final`` (all of them: 72 + 6); ``restart_ws1``, the only one for the students: ``ws1`` as it was at the
start.

Grading: behavioural. ``probe`` opens SMB sessions as each account (lib/samba.py), transfers files
by FTP with curl and reads the dialogue (lib/ftp.py), plays the boot of a BIOS PC, of a UEFI PC
and of iPXE (lib/pxe.py, lib/pxe_probe.py), asks each server of ``fix1`` what its users could not
get, and looks at the wire while it writes to ``vault1`` (lib/smb_probe.py). A refusal only
counts with the access it protects, so an untouched project has 0 point. The files the grader
writes have names derived from the instance and are removed by a later step.

Measured on the image (Debian 13: Samba 4.22, vsftpd 3.0.5, tftpd-hpa 5.2, iPXE 1.21.1, ISC DHCP
4.4.3, nginx 1.30, curl 8.14): ``mount.cifs`` fails in a machine that is not privileged ("Unable
to apply new capability set"), and a privileged machine of the Podman engine is rootless: ``ws1``
is a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``), which mounts what
it wants, reboots, and is the same with every engine. The servers need nothing of the sort: they run
in rootless machines too, the FTP helper of ``fw1`` included.
"""
import hashlib
import random
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor, make_tr, no_tr,
                         sre_state)
from SRE.params import sre_docker_image
import ftp
import pxe
import samba
import uml
from firewall import probe_tcp_verdict
from ips import random_ipv4networks
from net_config import set_ip_forward, set_net_config_entry
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_server_cert_pem
from web_hosting import parse_units, units_cmd

default_language = "en"
tr = make_tr(default_language)

title = tr("File services: Samba, FTP and TFTP / PXE", fr="Services de fichiers : Samba, FTP et TFTP / PXE")
lab_version = "1.0"
shared_path = False
allow_self_grade = True
allow_user_states = True              # only "Start ws1 again" (restart_ws1)
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False

IMAGE = sre_docker_image("identity13")
# What a machine holds once it is configured and evaluated, measured on a real project at 3.9 MiB a unit of weight:
# a Samba server 50 to 66 MiB, the boot server 45, the FTP server 31; a machine without systemd 1 to 2.
SERVER_WEIGHTS = {"smb1": 14, "nas": 14, "fix1": 14, "vault1": 14, "boot1": 12, "ftp1": 8}
SERVER = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
PLAIN = {"image": IMAGE, "weight": 1}
SERVERS = ("smb1", "nas", "ftp1", "boot1", "fix1", "vault1")
HOST_NAMES = ("smb1", "nas", "fix1", "vault1", "ws1", "fw1", "ftp1", "boot1")

USERS = ("alice", "bruno", "chloe", "david", "elena", "farid", "greta", "hugo", "ines", "jonas", "karim", "lea",
         "marco", "nadia", "oscar", "priya", "quentin", "rosa", "samir", "tessa")
PASSWORD_WORDS = ("Maple", "Harbor", "Quartz", "Willow", "Copper", "Meadow", "Falcon", "Cedar", "Ember", "Lagoon")
GROUPS = ("design", "research", "finance", "support", "editors", "studio")
TEAM_SHARES = ("projects", "plans", "drafts", "reports", "dossiers", "workbench")
PUBLIC_SHARES = ("public", "notices", "handbook", "catalog", "downloads")
# create mask / directory mask of the team share: the members change each other's files, or only read them
TEAM_MASKS = (("0660", "0770"), ("0640", "0750"))
SHARE_ROOT = "/srv/samba"

NAS_ROOT = "/srv/nas"
NAS_COMMENTS = ("Invoices 2024", "Payroll 2024", "Contracts 2024", "Minutes 2024", "Blueprints 2024", "Audits 2024")
NAS_FILES = ("manifest.txt", "index.txt", "summary.txt", "ledger.txt")
NAS_INBOXES = ("dropbox", "inbox", "deposit", "incoming")
NAS_WORK = ("workspace", "atelier", "bench", "commons")
UPLOAD_WORDS = ("receipt", "return", "copy", "report")
MOUNT_POINTS = ("/mnt/work", "/mnt/nas", "/srv/remote", "/mnt/team", "/srv/shared")
# file_mode / dir_mode of the mount
MOUNT_MODES = (("0640", "0750"), ("0600", "0700"), ("0660", "0770"))

DOMAINS = ("atelier.test", "harbor.test", "meridian.test", "northwind.test")
FTP_HOSTS = ("files", "ftp", "transfer", "depot")
FTP_UPLOAD_DIRS = ("incoming", "uploads", "deliveries", "outbox")
FTP_ANON_FILES = ("catalog.txt", "pricelist.txt", "readme.txt", "notice.txt")
FTP_WELCOME = "welcome.txt"
FTP_CERT = "/etc/ssl/certs/ftp1.pem"
FTP_KEY = "/etc/ssl/private/ftp1.key"
ANON_ROOT = "/srv/ftp"
CA_ON_WS = "/root/lab-ca.pem"
CA_ON_PROBE = "/etc/ssl/lab-ca.pem"
NFT_CONF = "/etc/nftables.conf"
SSH_PORT = 22

TFTP_ROOTS = ("/srv/netboot", "/srv/pxe", "/var/lib/tftpboot", "/srv/boot")
BIOS_FILES = ("undionly.kpxe", "bios/undionly.kpxe", "pxe/undionly.kpxe")
EFI_FILES = ("ipxe.efi", "efi/ipxe.efi", "uefi/ipxe.efi")
BIOS_PROGRAM = "undionly.kpxe"
EFI_PROGRAM = "ipxe.efi"
HTTP_PATHS = ("boot", "netboot", "install", "images")
SCRIPT_NAMES = ("boot.ipxe", "menu.ipxe", "start.ipxe", "install.ipxe")
KERNEL_VERSIONS = ("6.12.9", "6.12.17", "6.12.25", "6.12.38")
BOOT_FILES_DIR = "/root/netboot"
KERNEL_SIZE = 96 * 1024
INITRD_SIZE = 256 * 1024
WEB_ROOT = "/var/www/html"
DHCPD_CONF = "/etc/dhcp/dhcpd.conf"
DHCPD_DEFAULT = "/etc/default/isc-dhcp-server"
DHCPD_UNIT = "isc-dhcp-server"
BOOT_IFACE = "eth1"                 # the interface of ws1 and of probe on bootnet
WS1_NETS = ["eth0", BOOT_IFACE]     # the interfaces the guest of ws1 takes over: office, bootnet
CONSOLE_ARGUMENT = "console=ttyS0"

FIX_SHARES = ("delivery", "handover", "exchange", "transit")
FIX_SHARE_ROOT = "/srv/share"
FIX_UPLOAD_DIR = "upload"
FIX_TFTP_ROOTS = ("/srv/firmware", "/srv/configs", "/srv/images")
FIX_TFTP_FILES = ("switch-{n}.cfg", "router-{n}.bin", "phone-{n}.cfg")
FIX_TFTP_SIZE = 20 * 1024
# one fault per service, drawn in its family
SMB_FAULTS = ("unix_permissions", "read_only", "account_disabled", "valid_users")
FTP_FAULTS = ("shell", "ftpusers", "writable_root", "write_disabled")
TFTP_FAULTS = ("directory", "unreadable", "port", "user")
TFTP_WRONG_PORT = 6969
TFTP_WRONG_USER = "tftpd"

VAULT_SHARES = ("vault", "contracts", "payroll", "legal")
VAULT_ROOT = "/srv/vault"
OUTSIDE_FILE = "/etc/passwd"       # a file no TFTP server confined to its directory gives


def password() -> str:
    return f"{random.choice(PASSWORD_WORDS)}-{random.randrange(1000, 10000)}"


def nonce(d, tag: str) -> str:
    """A text of the grader for this instance and this use (the same at every evaluation)."""
    return hashlib.sha256(f"{d.seed}:{tag}".encode()).hexdigest()[:16]


def check_name(d, tag: str, suffix: str = ".txt") -> str:
    """The name of a file the grader writes (and removes)."""
    return f"sre-check-{nonce(d, tag)[:8]}{suffix}"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    passwords: dict = field(default_factory=dict)       # account -> password
    # part 1: smb1
    team_group: str = ""
    team_share: str = ""
    public_share: str = ""
    member1: str = ""               # member of the group, and the one account that writes the public share
    member2: str = ""
    outsider: str = ""              # a Samba account that is not in the group
    create_mask: str = ""
    directory_mask: str = ""
    # part 2: nas and ws1
    nas_user: str = ""
    nas_volumes: list = field(default_factory=list)     # [share, comment, token] of three read-only shares
    nas_wanted: int = 0             # the one to find by its comment
    nas_file: str = ""              # the file each of them holds
    nas_inbox: str = ""             # the share that takes the upload
    nas_upload: str = ""            # the name of the uploaded file
    nas_work: str = ""              # the share to mount
    mount_point: str = ""
    local_user: str = ""            # the account of ws1 that owns the mounted files
    local_uid: int = 0
    file_mode: str = ""
    dir_mode: str = ""
    # part 3: ftp1 and fw1
    ftp_user: str = ""
    ftp_name: str = ""              # the name of the certificate
    ftp_upload_dir: str = ""
    ftp_welcome_token: str = ""
    ftp_anon_file: str = ""
    ftp_anon_token: str = ""
    pasv_min: int = 0
    pasv_max: int = 0
    ca_cert: str = ""
    ca_key: str = ""
    ftp_cert: str = ""
    ftp_key: str = ""
    # part 4: boot1
    tftp_root: str = ""
    bios_file: str = ""
    efi_file: str = ""
    http_path: str = ""
    script_name: str = ""
    kernel_name: str = ""
    initrd_name: str = ""
    boot_token: str = ""
    dhcp_first: int = 0             # host parts of the dynamic range
    dhcp_last: int = 0
    # part 5: fix1
    smb_fault: str = ""
    ftp_fault: str = ""
    tftp_fault: str = ""
    fix_share: str = ""
    fix_smb_user: str = ""
    fix_smb_other: str = ""         # an account that must stay out of the share
    fix_ftp_user: str = ""
    fix_tftp_root: str = ""
    fix_tftp_file: str = ""
    # bonus: vault1
    vault_share: str = ""
    vault_user: str = ""

    @classmethod
    def generate(cls):
        data = cls(seed=random.randrange(1, 2 ** 31))
        office, dmz, bootnet = random_ipv4networks(
            masks=[24, 24, 24], from_private_network=True,
            exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        data.nets.office, data.nets.dmz, data.nets.bootnet = office, dmz, bootnet

        def address(net, part):
            return IPv4Interface(f"{net.network_address + part}/{net.prefixlen}")

        parts = random.sample(range(2, 90), 7)
        for name, part in zip(("smb1", "nas", "fix1", "vault1", "ws1", "probe", "fw1_office"), parts):
            setattr(data.ips, name, address(office, part))
        fw_part, ftp_part = random.sample(range(2, 90), 2)
        data.ips.fw1_dmz, data.ips.ftp1 = address(dmz, fw_part), address(dmz, ftp_part)
        boot_parts = random.sample(range(2, 90), 3)
        for name, part in zip(("boot1", "ws1_boot", "probe_boot"), boot_parts):
            setattr(data.ips, name, address(bootnet, part))
        data.dhcp_first = random.choice((100, 120, 140, 160))
        data.dhcp_last = data.dhcp_first + 29

        users = random.sample(USERS, 10)
        (data.member1, data.member2, data.outsider, data.nas_user, data.local_user, data.ftp_user,
         data.fix_smb_user, data.fix_smb_other, data.fix_ftp_user, data.vault_user) = users
        data.passwords = {user: password() for user in users if user != data.local_user}

        data.team_group = random.choice(GROUPS)
        data.team_share = random.choice(TEAM_SHARES)
        data.public_share = random.choice(PUBLIC_SHARES)
        data.create_mask, data.directory_mask = random.choice(TEAM_MASKS)

        comments = random.sample(NAS_COMMENTS, 3)
        names = [f"vol-{n:03x}" for n in random.sample(range(0x100, 0x1000), 3)]
        data.nas_volumes = [[name, comment, f"{random.getrandbits(48):012x}"] for name, comment in zip(names, comments)]
        data.nas_wanted = random.randrange(3)
        data.nas_file = random.choice(NAS_FILES)
        data.nas_inbox = random.choice(NAS_INBOXES)
        data.nas_upload = f"{random.choice(UPLOAD_WORDS)}-{random.randrange(0x1000, 0x10000):04x}.txt"
        data.nas_work = random.choice(NAS_WORK)
        data.mount_point = random.choice(MOUNT_POINTS)
        data.local_uid = random.randrange(1500, 1900)
        data.file_mode, data.dir_mode = random.choice(MOUNT_MODES)

        data.ftp_name = f"{random.choice(FTP_HOSTS)}.{random.choice(DOMAINS)}"
        data.ftp_upload_dir = random.choice(FTP_UPLOAD_DIRS)
        data.ftp_welcome_token = f"{random.getrandbits(48):012x}"
        data.ftp_anon_file = random.choice(FTP_ANON_FILES)
        data.ftp_anon_token = f"{random.getrandbits(48):012x}"
        data.pasv_min = random.randrange(40000, 60000, 100)
        data.pasv_max = data.pasv_min + random.choice((9, 19, 49))
        data.ca_cert, data.ca_key = generate_ca_pem("File services lab CA")
        data.ftp_cert, data.ftp_key = generate_server_cert_pem(data.ca_cert, data.ca_key, data.ftp_name)

        data.tftp_root = random.choice(TFTP_ROOTS)
        data.bios_file = random.choice(BIOS_FILES)
        data.efi_file = random.choice(EFI_FILES)
        data.http_path = random.choice(HTTP_PATHS)
        data.script_name = random.choice(SCRIPT_NAMES)
        version = random.choice(KERNEL_VERSIONS)
        data.kernel_name, data.initrd_name = f"vmlinuz-{version}", f"initrd-{version}.img"
        data.boot_token = f"{random.getrandbits(32):08x}"

        data.smb_fault = random.choice(SMB_FAULTS)
        data.ftp_fault = random.choice(FTP_FAULTS)
        data.tftp_fault = random.choice(TFTP_FAULTS)
        data.fix_share = random.choice(FIX_SHARES)
        data.fix_tftp_root = random.choice(FIX_TFTP_ROOTS)
        data.fix_tftp_file = random.choice(FIX_TFTP_FILES).format(n=random.randrange(10, 100))
        data.vault_share = random.choice(VAULT_SHARES)
        return data


# ---------------------------------------------------------------------------
# what the states write and the texts show (functions of the instance only)
# ---------------------------------------------------------------------------


def team_dir(d) -> str:
    return f"{SHARE_ROOT}/{d.team_share}"


def public_dir(d) -> str:
    return f"{SHARE_ROOT}/{d.public_share}"


def smb1_shares(d) -> dict:
    """The two shares of part 1."""
    return {
        d.team_share: {"path": team_dir(d), "valid users": f"@{d.team_group}", "read only": "no",
                       "force group": d.team_group, "create mask": d.create_mask,
                       "directory mask": d.directory_mask},
        d.public_share: {"path": public_dir(d), "guest ok": "yes", "read only": "yes", "write list": d.member1},
    }


def smb1_blocks(d) -> str:
    return "\n".join(samba.render_share(name, options) for name, options in smb1_shares(d).items())


def smb1_account_commands(d) -> list:
    """The accounts of part 1: the group, three Unix accounts, their Samba passwords."""
    commands = [f"groupadd -f {d.team_group}"]
    for user in (d.member1, d.member2, d.outsider):
        commands.append(f"id -u {user} >/dev/null 2>&1 || useradd -m -s /bin/bash {user}")
    commands.append(f"usermod -aG {d.team_group} {d.member1}")
    commands.append(f"usermod -aG {d.team_group} {d.member2}")
    for user in (d.member1, d.member2, d.outsider):
        commands.append(samba.samba_password_cmd(user, d.passwords[user]))
    return commands


def smb1_directory_commands(d) -> list:
    return [
        f"mkdir -p {team_dir(d)} {public_dir(d)}",
        f"chgrp {d.team_group} {team_dir(d)}",
        f"chmod 2770 {team_dir(d)}",
        f"chown {d.member1} {public_dir(d)}",
        f"chmod 755 {public_dir(d)}",
    ]


def wanted_volume(d) -> list:
    return d.nas_volumes[d.nas_wanted]


def nas_dir(share: str) -> str:
    return f"{NAS_ROOT}/{share}"


def nas_conf(d) -> str:
    shares = {}
    for name, comment, _ in d.nas_volumes:
        shares[name] = {"comment": comment, "path": nas_dir(name), "valid users": d.nas_user, "read only": "yes"}
    for name, comment in ((d.nas_inbox, "Files handed in"), (d.nas_work, "Work in progress")):
        shares[name] = {"comment": comment, "path": nas_dir(name), "valid users": d.nas_user, "read only": "no"}
    return samba.render_smb_conf(shares)


def credentials_file(d) -> str:
    return f"/root/.smb-{d.nas_work}"


def fstab_line(d) -> str:
    return samba.render_cifs_fstab_line(d.ips.nas.ip, d.nas_work, d.mount_point, credentials_file(d),
                                        d.local_user, d.local_user, d.file_mode, d.dir_mode)


def ftp_home(d) -> str:
    return f"/home/{d.ftp_user}"


def vsftpd_options(d) -> dict:
    """What part 3 changes in vsftpd.conf."""
    return {
        "local_enable": "YES", "write_enable": "YES", "chroot_local_user": "YES",
        "anonymous_enable": "YES", "anon_root": ANON_ROOT,
        "ssl_enable": "YES", "rsa_cert_file": FTP_CERT, "rsa_private_key_file": FTP_KEY,
        "force_local_logins_ssl": "YES", "force_local_data_ssl": "YES", "allow_anon_ssl": "NO",
        "pasv_min_port": str(d.pasv_min), "pasv_max_port": str(d.pasv_max),
    }


def vsftpd_conf(d) -> str:
    return ftp.render_vsftpd_conf(vsftpd_options(d))


def fw_passive_rule(d) -> str:
    return f"ip daddr {d.ips.ftp1.ip} tcp dport {d.pasv_min}-{d.pasv_max} accept"


def fw_ruleset(d, solved: bool = False) -> str:
    """/etc/nftables.conf of fw1: what is given, or with the two additions of part 3."""
    helper = """
    ct helper ftp-control {
        type "ftp" protocol tcp
    }

    chain prerouting {
        type filter hook prerouting priority filter; policy accept;
        tcp dport 21 ct helper set "ftp-control"
    }
""" if solved else ""
    passive = f"        {fw_passive_rule(d)}\n" if solved else ""
    return f"""#!/usr/sbin/nft -f
# The firewall of fw1: what crosses it between the office network and the DMZ.
table inet filter
delete table inet filter

table inet filter {{{helper}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        icmp type echo-request accept
        ip daddr {d.ips.ftp1.ip} tcp dport 21 accept
{passive}    }}
}}
"""


def fw_helper_block(d) -> str:
    """What part 3 adds inside the table of fw1 (shown in the hints and in the solution)."""
    return f"""    ct helper ftp-control {{
        type "ftp" protocol tcp
    }}

    chain prerouting {{
        type filter hook prerouting priority filter; policy accept;
        tcp dport 21 ct helper set "ftp-control"
    }}

    chain forward {{
        ...
        {fw_passive_rule(d)}
    }}
"""


def script_url(d) -> str:
    return f"http://{d.ips.boot1.ip}/{d.http_path}/{d.script_name}"


def http_dir(d) -> str:
    return f"{WEB_ROOT}/{d.http_path}"


def kernel_arguments(d) -> str:
    return f"{CONSOLE_ARGUMENT} lab={d.boot_token}"


def ipxe_script(d) -> str:
    base = f"http://{d.ips.boot1.ip}/{d.http_path}"
    return pxe.render_ipxe_script(f"{base}/{d.kernel_name}", f"{base}/{d.initrd_name}", kernel_arguments(d))


def pxe_dhcp_lines(d) -> str:
    return pxe.render_pxe_dhcp_options(d.ips.boot1.ip, d.bios_file, d.efi_file, script_url(d))


def dhcpd_conf(d, solved: bool = False) -> str:
    net = d.nets.bootnet
    base = net.network_address
    declaration = f"{pxe.ARCH_DECLARATION}\n" if solved else ""
    options = pxe_dhcp_lines(d) if solved else ""
    return f"""# The DHCP server of the boot network.
{declaration}default-lease-time 600;
max-lease-time 7200;
authoritative;

subnet {base} netmask {net.netmask} {{
  range {base + d.dhcp_first} {base + d.dhcp_last};
{options}}}
"""


def tftp_copy_commands(d) -> list:
    commands = []
    for program, name in ((BIOS_PROGRAM, d.bios_file), (EFI_PROGRAM, d.efi_file)):
        target = f"{d.tftp_root}/{name}"
        commands.append(f"mkdir -p {target.rsplit('/', 1)[0]}")
        commands.append(f"cp {pxe.IPXE_DIR}/{program} {target}")
    return commands


def fix_share_dir(d) -> str:
    return f"{FIX_SHARE_ROOT}/{d.fix_share}"


def typo(name: str) -> str:
    """The account name with its last letter doubled (the fault `valid_users`)."""
    return name + name[-1]


def fix_smb_conf(d, fault: str = "") -> str:
    options = {"path": fix_share_dir(d), "valid users": d.fix_smb_user, "read only": "no"}
    if fault == "read_only":
        options["read only"] = "yes"
    if fault == "valid_users":
        options["valid users"] = typo(d.fix_smb_user)
    return samba.render_smb_conf({d.fix_share: options})


def fix_ftp_home(d) -> str:
    return f"/home/{d.fix_ftp_user}"


def fix_vsftpd_conf(d, fault: str = "") -> str:
    options = {"local_enable": "YES", "write_enable": "NO" if fault == "write_disabled" else "YES",
               "chroot_local_user": "YES", "anonymous_enable": "NO"}
    return ftp.render_vsftpd_conf(options)


def fix_tftpd_default(d, fault: str = "") -> str:
    return pxe.render_tftpd_default(
        "/srv/tftp" if fault == "directory" else d.fix_tftp_root,
        address=f":{TFTP_WRONG_PORT}" if fault == "port" else ":69",
        username=TFTP_WRONG_USER if fault == "user" else "tftp")


def fix_tftp_path(d) -> str:
    return f"{d.fix_tftp_root}/{d.fix_tftp_file}"


def vault_dir(d) -> str:
    return f"{VAULT_ROOT}/{d.vault_share}"


VAULT_HARDENING = {"server min protocol": "SMB3", "server signing": "mandatory", "server smb encrypt": "required"}


def vault_conf(d, hardened: bool = False) -> str:
    shares = {d.vault_share: {"path": vault_dir(d), "valid users": d.vault_user, "read only": "no"}}
    return samba.render_smb_conf(shares, VAULT_HARDENING if hardened else None)


def server_names(d) -> str:
    """The lines of /etc/hosts of a client: the servers by name (there is no DNS in the lab)."""
    lines = []
    for name in ("smb1", "nas", "fix1", "vault1"):
        lines.append(f"{getattr(d.ips, name).ip} {name}")
    lines.append(f"{d.ips.ftp1.ip} ftp1 {d.ftp_name}")
    lines.append(f"{d.ips.boot1.ip} boot1")
    return "\n".join(lines) + "\n"


def given_ws1(d) -> str:
    """What the guest of ws1 is given (a bash script): its addresses, the names of the servers, the CA, the local account
    of part 2, the boot test."""
    return (uml.network_script({"eth0": [str(d.ips.ws1)], BOOT_IFACE: [str(d.ips.ws1_boot)]},
                               routes=[("eth0", str(d.nets.dmz), str(d.ips.fw1_office.ip))],
                               hosts="127.0.1.1 ws1\n" + server_names(d))
            + uml.write_file(CA_ON_WS, d.ca_cert)
            + "\n".join(_unix_account(d.local_user, uid=d.local_uid)) + "\n"
            + "".join(uml.write_file(path, content, mode) for path, content, mode in pxe.pxe_probe_files(BOOT_IFACE)))


def solve_ws1(d) -> str:
    """Part 2 on the guest of ws1 (a bash script, which may run twice)."""
    nas = d.ips.nas.ip
    auth = f"'{d.nas_user}%{d.passwords[d.nas_user]}'"
    return (f"timeout 20 smbclient //{nas}/{wanted_volume(d)[0]} -U {auth} -c 'get {d.nas_file} /root/{d.nas_file}'\n"
            f"timeout 20 smbclient //{nas}/{d.nas_inbox} -U {auth} -c 'put /root/{d.nas_file} {d.nas_upload}'\n"
            + uml.write_file(credentials_file(d), samba.render_credentials(d.nas_user, d.passwords[d.nas_user]), 0o600)
            + f"mkdir -p {d.mount_point}\n"
            f"sed -i '\\|[[:space:]]{d.mount_point}[[:space:]]|d' /etc/fstab\n"
            f"echo '{fstab_line(d).strip()}' >> /etc/fstab\n"
            "systemctl daemon-reload\n"
            f"mountpoint -q {d.mount_point} || timeout 30 mount {d.mount_point}\n")


# ---------------------------------------------------------------------------
# the course (the same for every instance)
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("Three ways to hand out files"), tag="overview")
        + tr("""
A site rarely has one file service. Each of the three protocols of this lab answers a different
need, and they have little in common:

| protocol | transport | who uses it | authentication | what it gives |
|----------|-----------|-------------|----------------|---------------|
| **SMB** (Samba, Windows shares) | TCP 445 | workstations, all day long | accounts, per share | a file system: open, lock, modify in place |
| **FTP** / **FTPS** | TCP 21 + one more connection per transfer | partners, scripts, devices | accounts or anonymous | whole files sent or fetched |
| **TFTP** | UDP 69 | firmware: a PC that boots, a phone, a switch | none | whole small files, read only in practice |

SMB is what a user sees as a network drive. FTP survives where a partner or a device knows nothing
else; its design (two connections) makes it the classic victim of firewalls. TFTP is so small that
it fits in the ROM of a network card: it is how a machine without any system gets its first file.

The machines of the lab run Debian 13: Samba 4.22, vsftpd 3.0.5, tftpd-hpa 5.2, iPXE 1.21, the ISC
DHCP server 4.4 and nginx 1.30. None of these services starts by itself: `systemctl enable --now
<unit>` starts one now and at every boot, `systemctl restart <unit>` makes it read its
configuration again, and `systemctl status <unit>` or `journalctl -u <unit>` say why it did not
start.
""")
        + info_subtitle(tr("Samba: the server and its accounts"), tag="smb-server")
        + tr("""
Samba's file server is the daemon `smbd` (unit `smbd`). Everything is in `/etc/samba/smb.conf`:
a `[global]` section for the server, then one section per **share**, whose name is what the
clients see:

```
[global]
   workgroup = WORKGROUP
   server role = standalone server
   map to guest = bad user

[accounts]
   comment = Book-keeping
   path = /srv/samba/accounts
   read only = no
```

- `testparm -s` checks the file and prints what Samba understood (the parameters left at their
  default are not printed); `testparm -s --section-name=accounts --parameter-name=path` prints one
  value. Run it after each change, then `systemctl restart smbd`.
- A parameter has synonyms and opposites: `read only = no`, `writable = yes` and `writeable = yes`
  say the same thing.

**An SMB account is a Unix account plus a Samba password.** The password of `/etc/shadow` is of no
use to Samba, which keeps its own base:

```
useradd -m mona                 # the Unix account must exist first
smbpasswd -a mona               # adds it to Samba's base and asks for its SMB password
pdbedit -L -v                   # the accounts Samba knows, with their flags
smbpasswd -d mona               # disables the account for SMB (-e enables it again)
```

In a script the password is given twice on the standard input: `(echo 'S3cret'; echo 'S3cret') |
smbpasswd -s -a mona`. A group is an ordinary Unix group (`groupadd sales`, `usermod -aG sales
mona`); Samba reads the groups of an account when a session opens, so a session that is already
open does not see a new membership.
""")
        + info_subtitle(tr("Samba: who may do what in a share"), tag="smb-access")
        + tr("""
Two layers decide, and **both must agree**: what `smb.conf` allows, then the Unix permissions of
the directory, checked for the Unix account of the session.

| parameter of a share | meaning |
|----------------------|---------|
| `valid users = mona, @sales` | only these accounts (`@name`: the members of a group) may connect; without it, every account may |
| `read only = yes` (the default) | nobody writes, except the accounts of `write list` |
| `write list = mona, @sales` | these accounts write even when the share is read only |
| `guest ok = yes` | a session without account is accepted, as the Unix account `nobody` |
| `force group = sales` | whatever is created belongs to this group, whoever creates it |
| `create mask = 0660` | the permission bits a new **file** may keep (default `0744`) |
| `directory mask = 0770` | the same for a new **directory** (default `0755`) |
| `browseable = no` | the share is not listed (it still exists) |

- A **guest** is a session that gave no account. `map to guest = bad user` (in `[global]`, set in
  Debian's file) turns a login with an unknown account into a guest; a known account with a wrong
  password is refused. A guest only enters the shares that say `guest ok = yes`.
- The directory needs the matching Unix rights: for a share written by a group, the usual recipe
  is `chgrp sales <dir>` and `chmod 2770 <dir>` (the `2` is setgid: what is created inside takes
  the group of the directory), or `force group`. For a share that one account writes and everyone
  reads, that account owns the directory (`chown`) and the mode is `755`.
- `create mask` removes bits, it never adds one: `0660` gives `rw-rw----`, `0640` gives
  `rw-r-----`.

The same refusal can therefore have two causes. Samba's log (`/var/log/samba/log.smbd` and one
file per client, `log.<name>`) and `smbstatus` (the open sessions, their account, their protocol
version, whether they are signed or encrypted) tell which.
""")
        + info_subtitle(tr("The SMB clients: smbclient"), tag="smb-client")
        + tr("""
`smbclient` is to SMB what `ftp` is to FTP, a client that needs no mount:

```
smbclient -L //srv -U mona              # the list of the shares (name, type, comment)
smbclient //srv/accounts -U mona        # an interactive session: ls, cd, get, put, mkdir, del, exit
smbclient //srv/accounts -U 'mona%S3cret' -c 'put report.txt; ls'     # commands given on the line
smbclient //srv/public -N               # no password: a guest session
```

`get <remote> [<local>]` fetches a file, `put <local> [<remote>]` sends one. The messages name the
step that failed:

| message | where it stopped |
|---------|------------------|
| `Connection to srv failed (Error NT_STATUS_CONNECTION_REFUSED)` | nothing listens on port 445: `smbd` is not running |
| `session setup failed: NT_STATUS_LOGON_FAILURE` | the account or its SMB password (`smbpasswd -a`, `pdbedit -L`) |
| `session setup failed: NT_STATUS_ACCOUNT_DISABLED` | the account is disabled (`smbpasswd -e`) |
| `tree connect failed: NT_STATUS_BAD_NETWORK_NAME` | no share of that name, or its `path` does not exist |
| `tree connect failed: NT_STATUS_ACCESS_DENIED` | the account is known but the share refuses it (`valid users`) |
| `NT_STATUS_ACCESS_DENIED opening remote file` | the share is read only for this account, or the Unix permissions refuse |
""")
        + info_subtitle(tr("A share mounted on Linux: mount.cifs"), tag="cifs-mount")
        + tr("""
The kernel mounts a share like any file system, with the helper `mount.cifs` (package
`cifs-utils`); the type is `cifs`:

```
mount -t cifs //srv/accounts /mnt/data -o username=mona,uid=1200,gid=1200,file_mode=0640,dir_mode=0750
```

The server does not know the Unix accounts of the client: **every file of the mount is shown
with one owner, one group and one pair of modes**, chosen by the client with `uid=`, `gid=`
(a name or a number), `file_mode=` and `dir_mode=`. On the server, everything is done as the one
SMB account of the mount.

A permanent mount is a line of `/etc/fstab`. The password does not belong there (the file is
readable by everyone): it goes into a **credentials file** that only root reads.

```
# /root/.smb-accounts   (chmod 600)
username=mona
password=S3cret

# /etc/fstab
//srv/accounts  /mnt/data  cifs  credentials=/root/.smb-accounts,uid=1200,gid=1200,file_mode=0640,dir_mode=0750,_netdev,nofail  0  0
```

`_netdev` tells the system that the mount needs the network, `nofail` that a boot must not stop
when the server is away. `mount -a` mounts what `/etc/fstab` lists and is the test of a new line;
`findmnt -t cifs` shows the mounted shares with their options, `umount <dir>` releases one. The
mount point must exist (`mkdir -p`).
""")
        + info_subtitle(tr("SMB versions, signing and encryption"), tag="smb-security")
        + tr("""
SMB has **dialects**, negotiated when a connection opens: SMB 1 (obsolete and dangerous, refused
by Samba's defaults), SMB 2.0.2 and 2.1, SMB 3.0, 3.0.2 and 3.1.1. Two protections exist:

- **signing**: each message carries a signature computed with the key of the session. The
  content is still readable, but nobody on the path can change it or inject a message;
- **encryption** (SMB 3 only): the messages travel inside an encrypted envelope, the *transform
  header*. On the wire, a normal SMB 2 / 3 message starts with the bytes `FE 53 4D 42` (`\\xfeSMB`),
  an encrypted one with `FD 53 4D 42`: file names and contents are no longer readable.

On the server, in `[global]`:

| parameter | values | effect |
|-----------|--------|--------|
| `server min protocol` | `SMB2`, `SMB3_00`, `SMB3_11`... (`SMB3` means `SMB3_11`) | the oldest dialect accepted |
| `server signing` | `default`, `mandatory` | `mandatory`: a client that does not sign is refused |
| `server smb encrypt` | `default`, `desired`, `required` | `required`: every session is encrypted; a client that cannot is refused |

To see what a session really uses: `smbstatus` on the server (columns *Protocol Version*,
*Encryption*, *Signing*), and on the client a capture, `tcpdump -i eth0 -w /tmp/smb.pcap port 445`
during a transfer, read with `tshark -r /tmp/smb.pcap -Y smb2`: in clear, the commands and the
file names are listed; encrypted, only *Encrypted SMB3* lines follow the session setup.
`smbclient -m SMB2` limits the client to SMB 2: the way to check that a server refuses it.
""")
        + info_subtitle(tr("FTP: one connection for the commands, one per transfer"), tag="ftp-protocol")
        + tr("""
An FTP client opens a **control connection** to port 21 and keeps it: commands go one way
(`USER`, `PASS`, `CWD`, `RETR`, `STOR`...), three-digit replies come back (`230` logged in, `530`
login refused, `550` file operation refused, `226` transfer complete). Each listing and each file
travels on a **second connection**, opened for it:

- **passive mode** (the default of every modern client): the client sends `PASV` or `EPSV`, the
  server answers with a port it has just opened (`227` or `229`), and the **client** connects to
  it. A server behind a firewall should take these ports in a known range;
- **active mode**: the client opens a port and sends its address with `PORT`; the **server**
  connects back to it, from its port 20. A firewall on the path sees an incoming connection to an
  unpredictable port.

`curl` is a convenient test client, since `-v` prints the whole dialogue:

```
curl -v ftp://srv/notes.txt                    # anonymous download, passive
curl -v -u mona:S3cret ftp://srv/              # the listing of an account's directory
curl -v -u mona:S3cret -T report.txt ftp://srv/incoming/      # upload into a directory
curl -v -P - ftp://srv/notes.txt               # active mode: the server connects back
```
""")
        + info_subtitle(tr("vsftpd"), tag="vsftpd")
        + tr("""
`/etc/vsftpd.conf` holds one `option=value` per line, **without any space around `=`** (a line
with a space is an error that stops the server). The main options:

| option | meaning |
|--------|---------|
| `listen=YES`, `listen_ipv6=NO` | a stand-alone IPv4 server (Debian's file listens on IPv6, which also takes IPv4) |
| `local_enable=YES` | the Unix accounts may log in, with their Unix password |
| `write_enable=YES` | commands that change files are allowed (upload, delete, mkdir) |
| `chroot_local_user=YES` | an account is locked in its home directory, which it sees as `/` |
| `anonymous_enable=YES` | logins `anonymous` / `ftp` without password, in the home of the user `ftp` (`/srv/ftp`), read only unless told otherwise |
| `pasv_min_port=`, `pasv_max_port=` | the range of the passive data ports |

Three checks of Debian's vsftpd surprise the first time:

- the login goes through PAM (`/etc/pam.d/vsftpd`): an account listed in `/etc/ftpusers` is
  refused, and so is an account whose shell is not in `/etc/shells` (`/usr/sbin/nologin` is not).
  Both give `530 Login incorrect`;
- with `chroot_local_user=YES`, vsftpd **refuses a home directory that its owner can write**:
  `500 OOPS: vsftpd: refusing to run with writable root inside chroot()`. The home is made
  read-only (`chmod a-w`) and the uploads go into a sub-directory that the account owns; or
  `allow_writeable_chroot=YES` accepts the risk;
- the server reads its file at start only: `systemctl restart vsftpd` after a change. Transfers
  are logged in `/var/log/vsftpd.log`.
""")
        + info_subtitle(tr("FTPS: FTP inside TLS"), tag="ftps")
        + tr("""
Plain FTP sends the password in clear. **Explicit FTPS** keeps port 21: the client sends `AUTH
TLS`, the server answers `234`, and the control connection becomes a TLS session before any
login; `PROT P` then asks for encrypted data connections too. (It is not SFTP, which is a
sub-system of SSH and shares nothing with FTP.)

```
ssl_enable=YES
rsa_cert_file=/etc/ssl/certs/srv.pem
rsa_private_key_file=/etc/ssl/private/srv.key
force_local_logins_ssl=YES      # an account must log in inside TLS: in clear it gets 530
force_local_data_ssl=YES        # and its transfers are encrypted
allow_anon_ssl=NO               # anonymous sessions stay in clear
```

The client checks the certificate like a browser: signed by an authority it trusts, for the name
it asked for.

```
curl -v --ssl-reqd --cacert ca.pem -u mona:S3cret ftp://files.example.net/
lftp -e 'set ftp:ssl-force true; set ssl:ca-file ca.pem; ls; bye' -u mona,S3cret files.example.net
```

`--ssl-reqd` makes curl give up when the server offers no TLS (without it, curl would go on in
clear). `lftp` tries again for ever when something fails: `set net:max-retries 1` makes it stop.
""")
        + info_subtitle(tr("FTP through a stateful firewall"), tag="ftp-firewall")
        + tr("""
A stateful firewall lets the answers of an accepted connection through (`ct state established`).
The data connections of FTP are *new* connections, to ports nobody knows in advance. Two answers
exist, and a site usually needs both:

**1. A known range.** The server takes its passive ports in a range (`pasv_min_port`,
`pasv_max_port`) and the firewall accepts that range towards the server. It works for FTPS too,
and it is the only answer for FTPS.

**2. The FTP helper of conntrack.** A kernel module reads the control connection, sees the `227`
/ `229` replies and the `PORT` commands, and *expects* the announced connection: when it comes, it
is in the state `related`, which the usual `ct state established,related accept` rule lets
through. In nftables the helper is an object of the table, assigned to the control connection
when it starts:

```
table inet filter {
    ct helper ftp-std {
        type "ftp" protocol tcp
    }
    chain prerouting {
        type filter hook prerouting priority filter;
        tcp dport 21 ct helper set "ftp-std"
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        tcp dport 21 accept
    }
}
```

The helper is the only way to let **active mode** through without opening every port towards the
clients. It reads the dialogue, so it is blind as soon as the control connection is encrypted: an
FTPS transfer only works with the range.

`nft list ruleset` shows the rules in place, `nft -f <file>` loads a file, and `nft -c -f <file>`
only checks it. `conntrack -L expect` lists the connections a helper is waiting for.
""")
        + info_subtitle(tr("TFTP"), tag="tftp")
        + tr("""
TFTP (UDP 69) has no login, no listing, no directory change: a client asks for a file by its name
and gets it, or an error. `tftpd-hpa` is configured by `/etc/default/tftpd-hpa`, read by its unit:

```
TFTP_USERNAME="tftp"            # the account the server runs as: it must exist
TFTP_DIRECTORY="/srv/tftp"      # the only directory it serves
TFTP_ADDRESS=":69"              # address and port it listens on
TFTP_OPTIONS="--secure"         # the clients' names are relative to that directory, and cannot leave it
```

- After a change: `systemctl restart tftpd-hpa`; `ss -lun` shows the UDP port it listens on.
- The server runs as an unprivileged account: a file must be **readable by everyone** to be
  served (`chmod 644`), and the directories above it traversable.
- Clients: `tftp <server> -c get <name>` (it creates an empty file even when the transfer fails),
  or `curl -o <file> tftp://<server>/<name>`, whose exit status tells a missing file (68) from a
  server that does not answer (28).
""")
        + info_subtitle(tr("Booting from the network: PXE"), tag="pxe")
        + tr("""
A PC told to boot from the network runs the PXE code of its network card, which can do two
things: DHCP and TFTP.

1. **DHCP.** The firmware asks for an address and says what it is: option 60 (vendor class)
   starts with `PXEClient`, option 93 gives its **architecture** (`0`: BIOS; `7` and `9`: UEFI
   x86-64). The offer carries, besides the address, `next-server` (the TFTP server) and
   `filename` (the file to fetch there).
2. **TFTP.** The firmware downloads that file, a *network boot program*, and runs it. A BIOS and a
   UEFI firmware cannot run the same program: the DHCP server must give each its own.
3. **iPXE.** The usual boot program is iPXE (`/usr/lib/ipxe/undionly.kpxe` for a BIOS,
   `/usr/lib/ipxe/ipxe.efi` for UEFI, on Debian). Once running, iPXE does DHCP **again**, this
   time with the **user class** `iPXE` (option 77), and it speaks HTTP. A server that answered it
   with the boot program again would make it load itself for ever: it must recognise iPXE and
   give it something else, the URL of a script.

In `dhcpd.conf` of the ISC server, inside the `subnet` block (option 93 has no name in dhcpd:
it is declared once, at the top of the file):

```
option arch code 93 = unsigned integer 16;

subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.50 192.0.2.99;
  next-server 192.0.2.1;
  if exists user-class and option user-class = "iPXE" {
    filename "http://192.0.2.1/pxe/main.ipxe";
  } elsif option arch = 00:07 or option arch = 00:09 {
    filename "ipxe.efi";
  } else {
    filename "undionly.kpxe";
  }
}
```

`dhcpd -t` checks the file, `systemctl restart isc-dhcp-server` applies it. The name given by
`filename` is relative to the directory of the TFTP server.
""")
        + info_subtitle(tr("iPXE scripts and the HTTP server"), tag="ipxe")
        + tr("""
An iPXE script is a text file whose **first line is `#!ipxe`**; the commands that follow load a
kernel and its initial RAM disk, then start them:

```
#!ipxe
kernel http://192.0.2.1/pxe/vmlinuz console=ttyS0 root=/dev/ram0
initrd http://192.0.2.1/pxe/initrd.img
boot
```

What follows the URL of `kernel` is the kernel command line. A name without `http://` is taken
relative to the URL of the script. TFTP is slow and limited; from here on everything travels over
HTTP, served by any web server. On these machines nginx serves `/var/www/html`
(`/etc/nginx/sites-enabled/default`): a file `/var/www/html/pxe/main.ipxe` is
`http://<server>/pxe/main.ipxe`. `nginx -t` checks the configuration, `curl -I <url>` shows
whether a file is served.
""")
        + info_subtitle(tr("Finding a fault"), tag="troubleshooting")
        + tr("""
A file service that fails is asked the same questions, in this order:

1. **Is it running, and listening where the clients look?** `systemctl status <unit>`,
   `journalctl -u <unit> -n 30` (a service that refused to start says why), `ss -lntu` (the TCP
   and UDP ports in use, with the address they are bound to).
2. **Does it accept its configuration?** `testparm -s` (Samba), `dhcpd -t` (DHCP), `nginx -t`;
   vsftpd and tftpd-hpa have no such test: their journal speaks when they start.
3. **What does the client see?** Run the client in its talkative form from another machine
   (`smbclient`, `curl -v`, `tftp` or `curl tftp://`). The step that fails and the exact message
   or code point at a layer: the network, the login, the share or directory, the file.
4. **What does the server log?** `/var/log/samba/`, `/var/log/vsftpd.log`, the journal.
5. **Which layer refuses?** The account (does it exist for this service, is it enabled, does PAM
   accept it?), the service configuration (who may connect, read only or not), then the Unix
   permissions of the directory and of the file, for the account the service really uses.

Repair the cause, not the symptom: a share opened to everyone or a server freed from its
directory "works" and leaves a hole.
""")
    )


# ---------------------------------------------------------------------------
# the network and the states
# ---------------------------------------------------------------------------

ENABLE_QUIETLY = "systemctl enable {unit} >/dev/null 2>&1; systemctl restart {unit}"
# init13 starts the ISC server at boot, before its interface has an address: stop what is left of it first
RESTART_DHCPD = (f"systemctl stop {DHCPD_UNIT} 2>/dev/null; pkill -x dhcpd; systemctl reset-failed {DHCPD_UNIT} "
                 f"2>/dev/null; systemctl enable {DHCPD_UNIT} >/dev/null 2>&1; systemctl restart {DHCPD_UNIT}")


def _unix_account(user: str, password_value: str = "", uid: int = 0) -> list:
    """Commands making the Unix account *user* (bash, a home), with a Unix password when given."""
    commands = []
    number = ""
    if uid:         # a group of its own with the same number: the gid the statements name
        commands.append(f"getent group {user} >/dev/null || groupadd -g {uid} {user}")
        number = f"-u {uid} -g {uid} "
    commands.append(f"id -u {user} >/dev/null 2>&1 || useradd -m {number}-s /bin/bash {user}")
    if password_value:
        commands.append(f"echo '{user}:{password_value}' | chpasswd")
    return commands


class NetScheme(NetScheme0):
    _machine_specs = {
        "smb1": {**SERVER, "weight": SERVER_WEIGHTS["smb1"], "color": "lightyellow"},
        "nas": {**SERVER, "weight": SERVER_WEIGHTS["nas"], "color": "lightgrey", "allow_connection": False},     # given: its smb.conf would be part 1
        "ws1": {**uml.GUEST_MACHINE, "color": "lightgreen"},        # mount.cifs asks for a kernel of its own
        "ftp1": {**SERVER, "weight": SERVER_WEIGHTS["ftp1"], "color": "lightyellow"},
        "fw1": {**PLAIN, "color": "lightsalmon"},
        "boot1": {**SERVER, "weight": SERVER_WEIGHTS["boot1"], "color": "lightyellow"},
        "fix1": {**SERVER, "weight": SERVER_WEIGHTS["fix1"], "color": "lightcyan"},
        "vault1": {**SERVER, "weight": SERVER_WEIGHTS["vault1"], "color": "plum"},
        "probe": {**PLAIN, "hidden": True, "allow_connection": False},          # the grader's client
    }
    _network_specs = {
        "office": {"color": "lightcyan"},
        "dmz": {"color": "mistyrose"},
        "bootnet": {"color": "lightgrey"},
    }
    _topology = {
        "office": {"smb1": 0, "nas": 0, "fix1": 0, "vault1": 0, "ws1": 0, "probe": 0, "fw1": 0},
        "dmz": {"fw1": 1, "ftp1": 0},
        "bootnet": {"boot1": 0, "ws1": 1, "probe": 1},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()

    def _cmds(self, machine, commands, **kwargs):
        for command in commands:
            self.cmd(machine, command, **kwargs)

    # ---- initial: addresses, what is given, the faults of part 5, the test tools ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        to_dmz = [(d.nets.dmz, d.ips.fw1_office.ip)]
        for name in ("smb1", "nas", "fix1", "vault1"):
            set_net_config_entry(self, name, [([getattr(d.ips, name)], [])])
        set_net_config_entry(self, "probe", [([d.ips.probe], to_dmz), ([d.ips.probe_boot], [])])
        set_net_config_entry(self, "fw1", [([d.ips.fw1_office], []), ([d.ips.fw1_dmz], [])])
        set_net_config_entry(self, "ftp1", [([d.ips.ftp1], [(IPv4Network("0.0.0.0/0"), d.ips.fw1_dmz.ip)])])
        set_net_config_entry(self, "boot1", [([d.ips.boot1], [])])
        set_ip_forward(self, "fw1", True)
        for name in SERVERS:
            self.cmd(name, WAIT_FOR_SYSTEMD_CMD, timeout=40)
        self._initial_clients()
        self._initial_nas()
        self._initial_ftp()
        self._initial_boot()
        self._initial_fix()
        self._initial_vault()

    def _initial_clients(self):
        d = self.data
        self._start_ws1()
        # probe: the CA and the grader's probes
        self.file("probe", CA_ON_PROBE, d.ca_cert)
        pxe.install_pxe_probe(self, "probe")
        samba.install_smb_probe(self, "probe")
        # fw1: the restrictive ruleset part 3 completes
        self.file("fw1", NFT_CONF, fw_ruleset(d), permissions=0o755)
        self.cmd("fw1", f"nft -f {NFT_CONF}")

    def _start_ws1(self, fresh=False):
        uml.start_guest(self, "ws1", disks={}, nets=WS1_NETS, fresh=fresh)
        uml.guest_script(self, "ws1", given_ws1(self.data))

    def _initial_nas(self):
        d = self.data
        self._cmds("nas", _unix_account(d.nas_user))
        self.cmd("nas", samba.samba_password_cmd(d.nas_user, d.passwords[d.nas_user]))
        for name, _, token in d.nas_volumes:
            self.cmd("nas", f"mkdir -p {nas_dir(name)}")
            self.file("nas", f"{nas_dir(name)}/{d.nas_file}", token + "\n")
        for name in (d.nas_inbox, d.nas_work):
            self.cmd("nas", f"mkdir -p {nas_dir(name)}; chown {d.nas_user} {nas_dir(name)}; "
                            f"chmod 770 {nas_dir(name)}")
        self.file("nas", samba.SMB_CONF, nas_conf(d))
        self.cmd("nas", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))

    def _initial_ftp(self):
        d = self.data
        home = ftp_home(d)
        self._cmds("ftp1", _unix_account(d.ftp_user, d.passwords[d.ftp_user]))
        # the home is left as useradd makes it (writable by its owner): the jail of part 3 meets it
        self.cmd("ftp1", f"mkdir -p {home}/{d.ftp_upload_dir}; chown {d.ftp_user}: {home}/{d.ftp_upload_dir}")
        self.file("ftp1", f"{home}/{FTP_WELCOME}", d.ftp_welcome_token + "\n")
        self.file("ftp1", FTP_CERT, d.ftp_cert)
        self.file("ftp1", FTP_KEY, d.ftp_key, permissions=0o600)
        self.cmd("ftp1", f"mkdir -p {ANON_ROOT}")
        self.file("ftp1", f"{ANON_ROOT}/{d.ftp_anon_file}", d.ftp_anon_token + "\n")

    def _initial_boot(self):
        d = self.data
        self.file("boot1", DHCPD_CONF, dhcpd_conf(d))
        self.file("boot1", DHCPD_DEFAULT, 'INTERFACESv4="eth0"\nINTERFACESv6=""\n')
        self.cmd("boot1", f"mkdir -p {BOOT_FILES_DIR}")
        self.cmd("boot1", pxe.boot_file_command(d.seed, d.kernel_name, KERNEL_SIZE,
                                                f"{BOOT_FILES_DIR}/{d.kernel_name}"))
        self.cmd("boot1", pxe.boot_file_command(d.seed, d.initrd_name, INITRD_SIZE,
                                                f"{BOOT_FILES_DIR}/{d.initrd_name}"))
        self.cmd("boot1", RESTART_DHCPD)

    def _initial_fix(self):
        d = self.data
        # Samba: one share for one account
        share = fix_share_dir(d)
        for user in (d.fix_smb_user, d.fix_smb_other):
            self._cmds("fix1", _unix_account(user))
            self.cmd("fix1", samba.samba_password_cmd(user, d.passwords[user]))
        self.cmd("fix1", f"mkdir -p {share}; chown {d.fix_smb_user} {share}; chmod 770 {share}")
        if d.smb_fault == "unix_permissions":
            self.cmd("fix1", f"chown root:root {share}; chmod 755 {share}")
        if d.smb_fault == "account_disabled":
            self.cmd("fix1", f"smbpasswd -d {d.fix_smb_user} >/dev/null")
        self.file("fix1", samba.SMB_CONF, fix_smb_conf(d, d.smb_fault))
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))
        # vsftpd: one account locked in its home, which uploads into a sub-directory
        home = fix_ftp_home(d)
        self._cmds("fix1", _unix_account(d.fix_ftp_user, d.passwords[d.fix_ftp_user]))
        self.cmd("fix1", f"mkdir -p {home}/{FIX_UPLOAD_DIR}; chown {d.fix_ftp_user}: {home}/{FIX_UPLOAD_DIR}; "
                         f"chmod a-w {home}")
        if d.ftp_fault == "shell":
            self.cmd("fix1", f"usermod -s /usr/sbin/nologin {d.fix_ftp_user}")
        if d.ftp_fault == "ftpusers":
            self.cmd("fix1", f"grep -qx {d.fix_ftp_user} /etc/ftpusers || echo {d.fix_ftp_user} >> /etc/ftpusers")
        if d.ftp_fault == "writable_root":
            self.cmd("fix1", f"chmod u+w {home}")
        self.file("fix1", ftp.VSFTPD_CONF, fix_vsftpd_conf(d, d.ftp_fault))
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=ftp.VSFTPD_UNIT))
        # tftpd-hpa: one file to serve
        self.cmd("fix1", f"mkdir -p {d.fix_tftp_root}")
        self.cmd("fix1", pxe.boot_file_command(d.seed, d.fix_tftp_file, FIX_TFTP_SIZE, fix_tftp_path(d)))
        self.cmd("fix1", f"chmod {'600' if d.tftp_fault == 'unreadable' else '644'} {fix_tftp_path(d)}")
        self.file("fix1", pxe.TFTPD_DEFAULT, fix_tftpd_default(d, d.tftp_fault))
        # (with the fault `user` the unit fails to start: that is the fault)
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=pxe.TFTPD_UNIT) + "; true")

    def _initial_vault(self):
        d = self.data
        self._cmds("vault1", _unix_account(d.vault_user))
        self.cmd("vault1", samba.samba_password_cmd(d.vault_user, d.passwords[d.vault_user]))
        self.cmd("vault1", f"mkdir -p {vault_dir(d)}; chown {d.vault_user} {vault_dir(d)}; chmod 770 {vault_dir(d)}")
        self.file("vault1", samba.SMB_CONF, vault_conf(d))
        self.cmd("vault1", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))

    # ---- one helper per part, used by its solve_ state and by final ----

    def _solve_part1(self):
        d = self.data
        self._cmds("smb1", smb1_account_commands(d) + smb1_directory_commands(d))
        self.file("smb1", samba.SMB_CONF, samba.render_smb_conf(smb1_shares(d)))
        self.cmd("smb1", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))

    def _solve_part2(self):
        uml.guest_script(self, "ws1", solve_ws1(self.data))

    def _solve_part3(self):
        d = self.data
        self.cmd("ftp1", f"chmod a-w {ftp_home(d)}")
        self.file("ftp1", ftp.VSFTPD_CONF, vsftpd_conf(d))
        self.cmd("ftp1", ENABLE_QUIETLY.format(unit=ftp.VSFTPD_UNIT))
        self.file("fw1", NFT_CONF, fw_ruleset(d, solved=True), permissions=0o755)
        self.cmd("fw1", f"nft -f {NFT_CONF}")

    def _solve_part4(self):
        d = self.data
        self._cmds("boot1", tftp_copy_commands(d))
        self.file("boot1", pxe.TFTPD_DEFAULT, pxe.render_tftpd_default(d.tftp_root))
        self.cmd("boot1", ENABLE_QUIETLY.format(unit=pxe.TFTPD_UNIT))
        self.file("boot1", DHCPD_CONF, dhcpd_conf(d, solved=True))
        self.cmd("boot1", RESTART_DHCPD)
        self.cmd("boot1", f"mkdir -p {http_dir(d)}; cp {BOOT_FILES_DIR}/{d.kernel_name} "
                          f"{BOOT_FILES_DIR}/{d.initrd_name} {http_dir(d)}/; chmod 644 {http_dir(d)}/*")
        self.file("boot1", f"{http_dir(d)}/{d.script_name}", ipxe_script(d))
        self.cmd("boot1", ENABLE_QUIETLY.format(unit="nginx"))

    def _solve_part5(self):
        """Each service of fix1 put back as it should be, whatever its fault was."""
        d = self.data
        share, home = fix_share_dir(d), fix_ftp_home(d)
        self.file("fix1", samba.SMB_CONF, fix_smb_conf(d))
        self.cmd("fix1", f"chown {d.fix_smb_user} {share}; chmod 770 {share}; "
                         f"smbpasswd -e {d.fix_smb_user} >/dev/null")
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))
        self.file("fix1", ftp.VSFTPD_CONF, fix_vsftpd_conf(d))
        self.cmd("fix1", f"usermod -s /bin/bash {d.fix_ftp_user}; sed -i '/^{d.fix_ftp_user}$/d' /etc/ftpusers; "
                         f"chmod a-w {home}")
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=ftp.VSFTPD_UNIT))
        self.file("fix1", pxe.TFTPD_DEFAULT, fix_tftpd_default(d))
        self.cmd("fix1", f"chmod 644 {fix_tftp_path(d)}")
        self.cmd("fix1", ENABLE_QUIETLY.format(unit=pxe.TFTPD_UNIT))

    def _solve_bonus(self):
        d = self.data
        self.file("vault1", samba.SMB_CONF, vault_conf(d, hardened=True))
        self.cmd("vault1", ENABLE_QUIETLY.format(unit=samba.SMBD_UNIT))

    @sre_state(user_allowed=True, description=tr("Start ws1 again as at the beginning (your work on ws1 for part 2 is lost).",
                                                 fr="Recommencer avec ws1 comme au début (votre travail sur ws1 pour la partie 2 est perdu)."))
    def restart_ws1(self):
        self._start_ws1(fresh=True)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the accounts and the two shares of smb1)",
                                                  fr="Partie 1 : solution (les comptes et les deux partages de smb1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (the file fetched and sent back, the permanent mount of ws1)",
                              fr="Partie 2 : solution (le fichier récupéré et renvoyé, le montage permanent de ws1)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (vsftpd on ftp1, the firewall of fw1)",
                                                  fr="Partie 3 : solution (vsftpd sur ftp1, le pare-feu de fw1)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False,
               description=tr("Part 4: solution (TFTP, the DHCP boot options and the HTTP files of boot1)",
                              fr="Partie 4 : solution (TFTP, les options de démarrage DHCP et les fichiers HTTP de boot1)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the three services of fix1 repaired)",
                                                  fr="Partie 5 : solution (les trois services de fix1 réparés)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (vault1 hardened)",
                                                  fr="Bonus : solution (vault1 durci)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus.",
                                                  fr="Solution de référence : toutes les parties et le bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included (the lab has no form)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# texts that depend on what the instance drew
# ---------------------------------------------------------------------------


def symbolic(mode: str) -> str:
    """``"0640"`` → ``"rw-r-----"``."""
    bits = int(mode, 8)
    return "".join(letter if bits & (1 << (8 - i)) else "-" for i, letter in enumerate("rwxrwxrwx"))


def smb1_solution(d) -> str:
    """The commands of part 1, as a student types them on smb1 (Debian's smb.conf is kept)."""
    lines = [f"groupadd {d.team_group}"]
    for user in (d.member1, d.member2, d.outsider):
        lines.append(f"useradd -m -s /bin/bash {user}")
    lines.append(f"usermod -aG {d.team_group} {d.member1}")
    lines.append(f"usermod -aG {d.team_group} {d.member2}")
    for user in (d.member1, d.member2, d.outsider):
        lines.append(f"(echo '{d.passwords[user]}'; echo '{d.passwords[user]}') | smbpasswd -s -a {user}")
    lines += smb1_directory_commands(d)
    lines.append(f"cat >> {samba.SMB_CONF} <<'EOF'\n\n{smb1_blocks(d)}EOF")
    lines += ["testparm -s", "systemctl enable --now smbd"]
    return "\n".join(lines) + "\n"


def ws1_solution(d) -> str:
    nas = d.ips.nas.ip
    auth = f"'{d.nas_user}%{d.passwords[d.nas_user]}'"
    return "\n".join([
        f"smbclient -L //{nas} -U {auth}",
        f"smbclient //{nas}/{wanted_volume(d)[0]} -U {auth} -c 'get {d.nas_file} /root/{d.nas_file}'",
        f"smbclient //{nas}/{d.nas_inbox} -U {auth} -c 'put /root/{d.nas_file} {d.nas_upload}'",
        f"printf 'username=%s\\npassword=%s\\n' '{d.nas_user}' '{d.passwords[d.nas_user]}' > {credentials_file(d)}",
        f"chmod 600 {credentials_file(d)}",
        f"mkdir -p {d.mount_point}",
        f"echo '{fstab_line(d).strip()}' >> /etc/fstab",
        "mount -a",
        "findmnt -t cifs",
    ]) + "\n"


def ftp1_solution(d) -> str:
    return (f"chmod a-w {ftp_home(d)}\n"
            f"cat > {ftp.VSFTPD_CONF} <<'EOF'\n{vsftpd_conf(d)}EOF\n"
            "systemctl enable --now vsftpd\n")


def vsftpd_key_lines(d) -> str:
    """The lines of vsftpd.conf that part 3 is about (the hint: not the whole file)."""
    return "".join(f"{key}={value}\n" for key, value in vsftpd_options(d).items())


def fw1_solution(d) -> str:
    return f"cat > {NFT_CONF} <<'EOF'\n{fw_ruleset(d, solved=True)}EOF\nnft -f {NFT_CONF}\nnft list ruleset\n"


def http_copy_commands(d) -> list:
    return [f"mkdir -p {http_dir(d)}",
            f"cp {BOOT_FILES_DIR}/{d.kernel_name} {BOOT_FILES_DIR}/{d.initrd_name} {http_dir(d)}/"]


def boot_file_copies(d) -> list:
    """Where part 4 puts the files it is given: the two iPXE programs, the kernel and the initrd."""
    return tftp_copy_commands(d) + http_copy_commands(d)


def boot1_solution(d) -> str:
    lines = tftp_copy_commands(d)
    lines.append(f"cat > {pxe.TFTPD_DEFAULT} <<'EOF'\n{pxe.render_tftpd_default(d.tftp_root)}EOF")
    lines.append("systemctl enable --now tftpd-hpa")
    lines.append(f"cat > {DHCPD_CONF} <<'EOF'\n{dhcpd_conf(d, solved=True)}EOF")
    lines += ["dhcpd -t", f"systemctl restart {DHCPD_UNIT}"]
    lines += http_copy_commands(d)
    lines.append(f"cat > {http_dir(d)}/{d.script_name} <<'EOF'\n{ipxe_script(d)}EOF")
    lines.append(f"chmod 644 {http_dir(d)}/*")
    lines.append("systemctl enable --now nginx")
    return "\n".join(lines) + "\n"


def smb_fault_text(d):
    """The cause and the repair of the Samba fault of this instance."""
    return {
        "unix_permissions": tr("""
**Samba.** The share lets `{user}` write, the directory does not: `ls -ld {dir}` shows that it belongs to
root with the mode `755`, and Samba opens the files as the Unix account of the session.

```
chown {user} {dir}
chmod 770 {dir}
```
"""),
        "read_only": tr("""
**Samba.** `/etc/samba/smb.conf` says `read only = yes` in `[{share}]`: nobody writes there. It is the
default, so `testparm -s` does not print it: the sign is that the share has no `read only = No`
there, and `testparm -s --section-name={share} --parameter-name='read only'` answers `Yes`.

```
sed -i 's/read only = yes/read only = no/' /etc/samba/smb.conf
systemctl restart smbd
```
"""),
        "account_disabled": tr("""
**Samba.** `pdbedit -L -v {user}` shows the flag `D` in *Account Flags*: the account is disabled for
SMB, although its Unix account is fine.

```
smbpasswd -e {user}
```
"""),
        "valid_users": tr("""
**Samba.** `testparm -s` shows `valid users = {typo}` in `[{share}]`: a misspelt name, so `{user}`
is refused when it enters the share.

```
sed -i 's/valid users = {typo}/valid users = {user}/' /etc/samba/smb.conf
systemctl restart smbd
```
"""),
    }[d.smb_fault].format(user=d.fix_smb_user, dir=fix_share_dir(d), share=d.fix_share, typo=typo(d.fix_smb_user))


def ftp_fault_text(d):
    return {
        "shell": tr("""
**FTP.** `getent passwd {user}` shows the shell `/usr/sbin/nologin`, which is not in `/etc/shells`: the
PAM configuration of vsftpd (`/etc/pam.d/vsftpd`, module `pam_shells`) refuses the login with `530`.

```
usermod -s /bin/bash {user}
```
"""),
        "ftpusers": tr("""
**FTP.** `{user}` is listed in `/etc/ftpusers`, the accounts that PAM refuses for FTP
(`/etc/pam.d/vsftpd`, module `pam_listfile`): the login gets `530`.

```
sed -i '/^{user}$/d' /etc/ftpusers
```
"""),
        "writable_root": tr("""
**FTP.** The password is accepted, then the server answers `500 OOPS: vsftpd: refusing to run with
writable root inside chroot()`: the home of `{user}` is writable by its owner, which vsftpd refuses
for a jail. The uploads go to `{updir}`, the home itself needs no write permission.

```
chmod a-w {home}
```
"""),
        "write_disabled": tr("""
**FTP.** The login works and the upload gets `550 Permission denied`: `/etc/vsftpd.conf` says
`write_enable=NO`, which refuses every command that changes a file.

```
sed -i 's/^write_enable=NO/write_enable=YES/' /etc/vsftpd.conf
systemctl restart vsftpd
```
"""),
    }[d.ftp_fault].format(user=d.fix_ftp_user, home=fix_ftp_home(d), updir=FIX_UPLOAD_DIR)


def tftp_fault_text(d):
    return {
        "directory": tr("""
**TFTP.** The server answers *File not found*: `/etc/default/tftpd-hpa` says
`TFTP_DIRECTORY="/srv/tftp"`, and the file is in `{root}`.

```
sed -i 's|^TFTP_DIRECTORY=.*|TFTP_DIRECTORY="{root}"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
"""),
        "unreadable": tr("""
**TFTP.** The server answers *Permission denied*: `ls -l {path}` shows the mode `600` and the owner
root, and the server reads the files as the account `tftp`.

```
chmod 644 {path}
```
"""),
        "port": tr("""
**TFTP.** No answer at all: `ss -lun` shows the server on the UDP port {port}, because
`/etc/default/tftpd-hpa` says `TFTP_ADDRESS=":{port}"`. The clients ask port 69.

```
sed -i 's|^TFTP_ADDRESS=.*|TFTP_ADDRESS=":69"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
"""),
        "user": tr("""
**TFTP.** No answer at all: `systemctl status tftpd-hpa` shows that the service failed.
`/etc/default/tftpd-hpa` says `TFTP_USERNAME="{wrong}"`, an account that does not exist
(`getent passwd {wrong}`); the account of the package is `tftp`.

```
sed -i 's|^TFTP_USERNAME=.*|TFTP_USERNAME="tftp"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
"""),
    }[d.tftp_fault].format(root=d.fix_tftp_root, path=fix_tftp_path(d), port=TFTP_WRONG_PORT, wrong=TFTP_WRONG_USER)


VAULT_SOLUTION = (
    "sed -i '/^\\[global\\]/a\\   server min protocol = SMB3\\n   server signing = mandatory\\n"
    "   server smb encrypt = required' /etc/samba/smb.conf\n"
    "testparm -s\n"
    "systemctl restart smbd\n"
)
VAULT_LINES = "".join(f"   {key} = {value}\n" for key, value in VAULT_HARDENING.items())


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

UPLOAD_TMP = "/tmp/.sre-up"
DOWNLOAD_TMP = "/tmp/.sre-down"
UNSOLICITED_PORT = 50021           # a closed port of probe, for a connection no transfer announced


def _text(output) -> str:
    return (output or "").strip()


def _mode_is(text, expected: str, mask: int = 0o7777) -> bool:
    value = samba.mode_value(text)
    return value is not None and value & mask == int(expected, 8)


class Grade(Grade0):

    def grade(self):
        d = self.get_data()
        pw = d.passwords
        smb1, nas, ftp1, boot1 = d.ips.smb1.ip, d.ips.nas.ip, d.ips.ftp1.ip, d.ips.boot1.ip
        fix1, vault1 = d.ips.fix1.ip, d.ips.vault1.ip

        def run(machine, command, step=1, timeout=15):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        def on_ws1(command):        # in its guest, which the first command starts again when a student shut it down
            return run("ws1", uml.guest_cmd(command), timeout=uml.TEST_TIMEOUT)

        # ------------------------------------------------------------------
        # every test is registered here, on every pass (no short-circuit)
        # ------------------------------------------------------------------

        # ---- part 1: smb1 ----
        team_file, team_file2 = check_name(d, "p1-team"), check_name(d, "p1-team2")
        team_subdir = check_name(d, "p1-dir", ".d")
        planted, edit_file = check_name(d, "p1-public"), check_name(d, "p1-edit")
        refused_member, refused_guest = check_name(d, "p1-member"), check_name(d, "p1-guest")
        m1, m2 = (d.member1, pw[d.member1]), (d.member2, pw[d.member2])

        smb1_units = run("smb1", units_cmd([samba.SMBD_UNIT]))
        smb1_accounts = run("smb1", "pdbedit -L 2>/dev/null")
        run("smb1", samba.share_file_write_cmd(d.public_share, planted, nonce(d, "p1-public")))
        share_list = run("probe", samba.smb_list_cmd(smb1, *m1), timeout=20)
        team_m1 = samba.smb_session(self, "probe", smb1, d.team_share, *m1,
                                    commands=(f"put {UPLOAD_TMP} {team_file}", f"mkdir {team_subdir}"),
                                    upload=(UPLOAD_TMP, nonce(d, "p1-team")))
        team_m2 = samba.smb_session(self, "probe", smb1, d.team_share, *m2,
                                    commands=(f"put {UPLOAD_TMP} {team_file2}",),
                                    upload=(UPLOAD_TMP, nonce(d, "p1-team2")))
        team_outsider = samba.smb_session(self, "probe", smb1, d.team_share, d.outsider, pw[d.outsider])
        team_guest = samba.smb_session(self, "probe", smb1, d.team_share)
        public_editor = samba.smb_session(self, "probe", smb1, d.public_share, *m1,
                                          commands=(f"put {UPLOAD_TMP} {edit_file}",),
                                          upload=(UPLOAD_TMP, nonce(d, "p1-edit")))
        public_member = samba.smb_session(self, "probe", smb1, d.public_share, *m2,
                                          commands=(f"put {UPLOAD_TMP} {refused_member}",),
                                          upload=(UPLOAD_TMP, nonce(d, "p1-member")))
        public_guest_put = samba.smb_session(self, "probe", smb1, d.public_share,
                                             commands=(f"put {UPLOAD_TMP} {refused_guest}",),
                                             upload=(UPLOAD_TMP, nonce(d, "p1-guest")))
        # step 2: what was written at step 1 is read by someone else, and on the server
        team_m2_read = samba.smb_session(self, "probe", smb1, d.team_share, *m2,
                                         commands=(f"get {team_file} {DOWNLOAD_TMP}",), download=DOWNLOAD_TMP, step=2)
        public_guest_get = samba.smb_session(self, "probe", smb1, d.public_share,
                                             commands=(f"get {planted} {DOWNLOAD_TMP}",), download=DOWNLOAD_TMP,
                                             step=2)
        team_file_stat = samba.parse_stat(run("smb1", samba.share_file_stat_cmd(d.team_share, team_file), step=2))
        team_dir_stat = samba.parse_stat(run("smb1", samba.share_file_stat_cmd(d.team_share, team_subdir), step=2))
        run("smb1", samba.share_file_remove_cmd(d.team_share, (team_file, team_file2, team_subdir)), step=3)
        run("smb1", samba.share_file_remove_cmd(d.public_share, (planted, edit_file, refused_member, refused_guest)),
            step=3)

        # ---- part 2: ws1 and nas ----
        mount_check = check_name(d, "p2-mount")
        work_file = f"{nas_dir(d.nas_work)}/{mount_check}"
        fetched_out = on_ws1(f"cat /root/{d.nas_file} 2>/dev/null")
        mounts = samba.parse_findmnt(on_ws1(samba.findmnt_cmd()))
        fstab = samba.parse_fstab(on_ws1("cat /etc/fstab 2>/dev/null"))
        credentials = samba.parse_cifs_credentials(on_ws1(samba.cifs_credentials_cmd(d.mount_point)))
        on_ws1(f"mountpoint -q {d.mount_point} && timeout 10 runuser -u {d.local_user} -- sh -c "
               f"'printf \"%s\\n\" {nonce(d, 'p2-mount')} > {d.mount_point}/{mount_check}'; true")
        uploaded_out = run("nas", f"cat {nas_dir(d.nas_inbox)}/{d.nas_upload} 2>/dev/null")
        through_mount = run("nas", f"cat {work_file} 2>/dev/null; echo \"OWNER $(stat -c %U {work_file} 2>/dev/null)\"",
                            step=2)
        run("nas", f"rm -f {work_file}", step=3)

        # ---- part 3: ftp1 and fw1 ----
        ftps = dict(user=d.ftp_user, password=pw[d.ftp_user], tls=True, cacert=CA_ON_PROBE, name=d.ftp_name)
        ftp_dir = f"{d.ftp_upload_dir}/{check_name(d, 'p3-dir', '.d')}"
        ftp_file = f"{d.ftp_upload_dir}/{check_name(d, 'p3-up')}"
        anon_dir = check_name(d, "p3-anon", ".d")
        ftp1_units = run("ftp1", units_cmd([ftp.VSFTPD_UNIT]))
        ftps_login = ftp.ftp_curl(self, "probe", ftp1, FTP_WELCOME, head=True, **ftps)
        clear_login = ftp.ftp_curl(self, "probe", ftp1, FTP_WELCOME, head=True, user=d.ftp_user,
                                   password=pw[d.ftp_user])
        ftps_write = ftp.ftp_curl(self, "probe", ftp1, FTP_WELCOME, head=True,
                                  quote=(f"MKD {ftp_dir}", f"RMD {ftp_dir}"), **ftps)
        ftps_jail = ftp.ftp_curl(self, "probe", ftp1, FTP_WELCOME, head=True, quote=("CWD /etc",), **ftps)
        ftps_list = ftp.ftp_curl(self, "probe", ftp1, "", list_only=True, max_time=6, **ftps)
        anon_list = ftp.ftp_curl(self, "probe", ftp1, "", list_only=True, max_time=6)
        anon_head = ftp.ftp_curl(self, "probe", ftp1, d.ftp_anon_file, head=True)
        anon_write = ftp.ftp_curl(self, "probe", ftp1, d.ftp_anon_file, head=True, quote=(f"MKD {anon_dir}",))
        ftps_upload = ftp.ftp_curl(self, "probe", ftp1, ftp_file, upload=(UPLOAD_TMP, nonce(d, "p3-up")),
                                   max_time=6, **ftps)
        active_download = ftp.ftp_curl(self, "probe", ftp1, d.ftp_anon_file, active=True, max_time=6)
        outside_range = [probe_tcp_verdict(self, "probe", ftp1, port, step=1, connect_timeout=3)
                         for port in (d.pasv_max + 7, SSH_PORT)]
        ftps_download = ftp.ftp_curl(self, "probe", ftp1, ftp_file, step=2, max_time=6, **ftps)
        unsolicited = ftp.tcp_from_port(self, "ftp1", d.ips.probe.ip, UNSOLICITED_PORT, step=2)
        run("ftp1", f"rm -rf {ftp_home(d)}/{ftp_file} {ftp_home(d)}/{ftp_dir} {ANON_ROOT}/{anon_dir}", step=3)

        # ---- part 4: boot1 ----
        reference_out = run("probe", f"sha256sum {pxe.IPXE_DIR}/{BIOS_PROGRAM} {pxe.IPXE_DIR}/{EFI_PROGRAM} 2>/dev/null")
        boot1_units = run("boot1", units_cmd([pxe.TFTPD_UNIT, "nginx"]))
        tftpd_default = pxe.parse_tftpd_default(run("boot1", f"cat {pxe.TFTPD_DEFAULT} 2>/dev/null"))
        tftp_bios = pxe.tftp_fetch(self, "probe", boot1, d.bios_file)
        tftp_efi = pxe.tftp_fetch(self, "probe", boot1, d.efi_file)
        tftp_outside = pxe.tftp_fetch(self, "probe", boot1, OUTSIDE_FILE)
        boots = pxe.pxe_boot(self, "probe", BOOT_IFACE, timeout=90)

        # ---- part 5: fix1 ----
        fix_smb_file, fix_ftp_file = check_name(d, "p5-smb"), check_name(d, "p5-ftp")
        fix_secret = check_name(d, "p5-secret", ".key")
        fix_upload = f"{FIX_UPLOAD_DIR}/{fix_ftp_file}"
        fix_login = dict(user=d.fix_ftp_user, password=pw[d.fix_ftp_user])
        fix_smb_put = samba.smb_session(self, "probe", fix1, d.fix_share, d.fix_smb_user, pw[d.fix_smb_user],
                                        commands=(f"put {UPLOAD_TMP} {fix_smb_file}",),
                                        upload=(UPLOAD_TMP, nonce(d, "p5-smb")))
        fix_smb_other = samba.smb_session(self, "probe", fix1, d.fix_share, d.fix_smb_other, pw[d.fix_smb_other])
        fix_share_mode = run("fix1", f"stat -c %a {fix_share_dir(d)} 2>/dev/null")
        fix_ftp_put = ftp.ftp_curl(self, "probe", fix1, fix_upload, upload=(UPLOAD_TMP, nonce(d, "p5-ftp")),
                                   max_time=6, **fix_login)
        fix_ftp_jail = ftp.ftp_curl(self, "probe", fix1, "", head=True, quote=("CWD /etc",), **fix_login)
        fix_ftp_anonymous = ftp.ftp_curl(self, "probe", fix1, "", head=True)
        fix_tftp_get = pxe.tftp_fetch(self, "probe", fix1, d.fix_tftp_file)
        fix_tftp_outside = pxe.tftp_fetch(self, "probe", fix1, OUTSIDE_FILE)
        # a file only root reads, beside the file to serve: a server running as root would give it
        run("fix1", f"printf '%s\\n' {nonce(d, 'p5-secret')} > {d.fix_tftp_root}/{fix_secret}; "
                    f"chmod 600 {d.fix_tftp_root}/{fix_secret}")
        fix_ftp_stored = run("fix1", f"cat {fix_ftp_home(d)}/{fix_upload} 2>/dev/null", step=2)
        fix_tftp_secret = pxe.tftp_fetch(self, "probe", fix1, fix_secret, step=2)
        run("fix1", f"rm -f {fix_share_dir(d)}/{fix_smb_file} {fix_ftp_home(d)}/{fix_upload} "
                    f"{d.fix_tftp_root}/{fix_secret}", step=3)

        # ---- bonus: vault1 ----
        smb2_offer = samba.smb_negotiate(self, "probe", vault1, samba.SMB2_DIALECTS)
        any_offer = samba.smb_negotiate(self, "probe", vault1)
        capture = samba.smb_capture(self, "probe", vault1, d.vault_share, d.vault_user, pw[d.vault_user],
                                    check_name(d, "bonus"), nonce(d, "bonus"))

        # ------------------------------------------------------------------
        # how the lab works
        # ------------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="e86b82e1209dd137",
            description=tr("""
Read the **Informations** tab for the theory: each part names the sections it needs. The machines of
your instance:

| machine | address | what it is | part |
|---------|---------|------------|------|
| `smb1` | {smb1} | a Samba server to configure | 1 |
| `nas` | {nas} | a Samba server that works (it has no terminal) | 2 |
| `ws1` | {ws1}, {ws1_boot} | a Linux client, and your test client for every part | 2 |
| `fw1` | {fw_office}, {fw_dmz} | the router and firewall in front of `ftp1` | 3 |
| `ftp1` | {ftp1} | an FTP server to configure | 3 |
| `boot1` | {boot1} | the boot server of the network {bootnet} | 4 |
| `fix1` | {fix1} | three services to repair | 5 |
| `vault1` | {vault1} | a Samba server to harden | bonus |

- The parts are independent: do them in any order. Each is configured on its own machine.
- `ws1` knows every server by its name (`/etc/hosts`) and has the clients: `smbclient`, `mount.cifs`,
  `curl`, `lftp`, `tftp`, `tcpdump`. It is on the office network {office} and on the boot network.
- `ws1` is a small Debian system with a **kernel of its own**: you may `reboot` it, and its terminal comes
  back by itself after some ten seconds. If it is beyond repair, the state *Start ws1 again as at the
  beginning* gives you a new one.
- Nothing is typed in this tab: the evaluation connects to your servers from a client of its own, as
  each account, and looks at what really happens. A refusal only counts together with the access it
  protects. The evaluation writes a few files named `sre-check-...` and removes them.
- A service must still be there after a reboot: enable it (`systemctl enable --now`), and write the
  settings in the configuration files.
""").format(smb1=smb1, nas=nas, ws1=d.ips.ws1.ip, ws1_boot=d.ips.ws1_boot.ip, fw_office=d.ips.fw1_office.ip,
            fw_dmz=d.ips.fw1_dmz.ip, ftp1=ftp1, boot1=boot1, fix1=fix1, vault1=vault1, bootnet=d.nets.bootnet,
            office=d.nets.office)
            + instructor(tr("""
**For the instructor.** The states `solve_part1` ... `solve_part5`, `solve_bonus` and `final` apply the
solutions. A hidden machine, `probe` (on the office and on the boot networks), plays the clients:
smbclient sessions as each account, curl transfers whose FTP dialogue is read, a fake PXE client
(`lib/pxe_probe.py`, the same program as `pxe-boot-test` on `ws1`), and a capture of its own SMB
traffic for the bonus. `nas` has no terminal because its `smb.conf` would be the answer of part 1.
`ws1` is the guest of a User Mode Linux kernel (`lib/uml.py`): `mount.cifs` does not work in a rootless
machine, and the lab runs with every engine. Its state `restart_ws1` is the only one the students may apply.
""")),
        )

        # ------------------------------------------------------------------
        # part 1
        # ------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Samba: accounts and shares"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A Samba server for a team"),
            hash="a64961ccaa40ddde",
            description=tr("""
`smb1` ({ip}) is a fresh machine: Samba is installed, nothing is configured and `smbd` does not run.
Make it the file server of a small team.

**Accounts.** Create the Unix group `{group}` and three accounts, with these SMB passwords:

| account | member of `{group}` | SMB password |
|---------|---------------------|--------------|
| `{m1}` | yes | `{p1}` |
| `{m2}` | yes | `{p2}` |
| `{out}` | no | `{p3}` |

**Share `{team}`**, directory `{team_dir}`: only the members of `{group}` connect to it, and they read
and write. Whatever a member creates there belongs to the group `{group}`; a new file has the mode
`{fmode}` (`{fsym}`), a new directory the mode `{dmode}` (`{dsym}`).

**Share `{public}`**, directory `{public_dir}`: anyone reads it without an account (as a guest); `{m1}`
is the only account that writes there.

`smbd` must run now and start at every boot.

Test from `ws1`: `smbclient -L //smb1 -U {m1}`, then a session in each share as each account, and as
a guest (`-N`). Sections @@ref:smb-server@@, @@ref:smb-access@@ and @@ref:smb-client@@.
""").format(ip=smb1, group=d.team_group, m1=d.member1, m2=d.member2, out=d.outsider, p1=pw[d.member1],
            p2=pw[d.member2], p3=pw[d.outsider], team=d.team_share, team_dir=team_dir(d), fmode=d.create_mask,
            fsym=symbolic(d.create_mask), dmode=d.directory_mask, dsym=symbolic(d.directory_mask),
            public=d.public_share, public_dir=public_dir(d))
            + hint(tr("""
**Hint 1.** The accounts (a Unix account, then `smbpasswd -a`) are in section @@ref:smb-server@@. Each
sentence of the statement is one parameter of the table of section @@ref:smb-access@@, or a
permission of the directory. `testparm -s` tells what Samba understood of your file.
"""))
            + hint(tr("""
**Hint 2.**

- Work in this order: the group, the accounts and their SMB passwords (`pdbedit -L` lists them), the
  two directories with their owner, group and mode, the two sections of `/etc/samba/smb.conf`,
  `testparm -s`, then `systemctl enable --now smbd` (`systemctl restart smbd` after a later change).
- The Unix permissions apply as well: the members can only write in `{team_dir}` if its group is
  `{group}` and the group may write there; `{m1}` can only write in `{public_dir}` if it owns it. The
  others must still be able to read and enter `{public_dir}`.
- A share is read only unless it says otherwise. "One account writes, everyone reads" is a read-only
  share with a `write list`.
- `create mask` and `directory mask` are the modes of the statement; `force group` gives the group.
- Check every case from `ws1`: `put` a file as `{m1}` in `{team}`, `get` it as `{m2}`, try as `{out}`
  and with `-N`; on `smb1`, `ls -l {team_dir}` shows the owner, the group and the mode of what was
  created.
""").format(team_dir=team_dir(d), public_dir=public_dir(d), group=d.team_group, m1=d.member1, m2=d.member2,
            out=d.outsider, team=d.team_share), level=2)
            + hint(tr("""
**Hint 3.** On `smb1`, the group and the accounts first: `groupadd {group}`, `useradd -m <name>` for
each of the three accounts, `usermod -aG {group} <name>` for the two members, then
`smbpasswd -a <name>` for each of the three. The directories:

```
{directories}
```

and, at the end of `/etc/samba/smb.conf`:

```
{blocks}
```

Then `testparm -s` and `systemctl enable --now smbd`.
""").format(directories="\n".join(smb1_directory_commands(d)), blocks=smb1_blocks(d).rstrip("\n"),
            group=d.team_group), level=3)
            + instructor(tr("""
**Solution.** On `smb1`:

```
{script}
```

`force group` gives the group whatever the primary group of the member; the setgid bit of the
directory (`2770`) would do the same without it. The evaluation writes as `{m1}` and `{m2}`, reads the
file of one as the other, tries as `{out}` and as a guest, then reads on `smb1` the owner, the group
and the mode of what `{m1}` created (the setgid bit of a new directory is ignored).
""").format(script=smb1_solution(d).rstrip("\n"), m1=d.member1, m2=d.member2, out=d.outsider)),
        )
        accounts = {line.split(":")[0] for line in (smb1_accounts or "").splitlines() if ":" in line}
        shares = samba.parse_share_list(share_list)
        listed = all(name in shares and shares[name].kind == "Disk" for name in (d.team_share, d.public_share))
        members_work = (team_m1.wrote(team_file) and team_m2.wrote(team_file2) and team_m2_read.fetched(team_file)
                        and _text(team_m2_read.content) == nonce(d, "p1-team"))
        team_closed = (team_m1.connected and team_outsider.answered and not team_outsider.connected
                       and team_guest.answered and not team_guest.connected)
        ownership = (team_file_stat is not None and team_dir_stat is not None
                     and team_file_stat[0] == d.member1 and team_file_stat[1] == d.team_group
                     and _mode_is(team_file_stat[2], d.create_mask)
                     and team_dir_stat[1] == d.team_group and _mode_is(team_dir_stat[2], d.directory_mask, 0o777))
        public_read = (public_guest_get.fetched(planted)
                       and _text(public_guest_get.content) == nonce(d, "p1-public"))
        editor_only = (public_editor.wrote(edit_file)
                       and public_member.answered and not public_member.wrote(refused_member)
                       and public_guest_put.answered and not public_guest_put.wrote(refused_guest))
        smbd = parse_units(smb1_units).get(samba.SMBD_UNIT)
        self.add_grade_element(title=no_tr("p1_accounts_and_shares"), max_grade=2, grade_part=part1,
                               grade=2 * int({d.member1, d.member2, d.outsider} <= accounts and listed),
                               description=tr("smb1: the three SMB accounts exist and a member lists both shares"))
        self.add_grade_element(title=no_tr("p1_team_members"), max_grade=3, grade_part=part1,
                               grade=3 * int(members_work),
                               description=tr("smb1: both members write in the team share and one reads the file "
                                              "of the other"))
        self.add_grade_element(title=no_tr("p1_team_closed"), max_grade=2, grade_part=part1,
                               grade=2 * int(team_closed),
                               description=tr("smb1: the team share refuses the account outside the group and a "
                                              "guest (counted once a member gets in)"))
        self.add_grade_element(title=no_tr("p1_team_ownership"), max_grade=3, grade_part=part1,
                               grade=3 * int(ownership),
                               description=tr("smb1: what a member creates has the group and the modes asked"))
        self.add_grade_element(title=no_tr("p1_public_read"), max_grade=2, grade_part=part1,
                               grade=2 * int(public_read),
                               description=tr("smb1: a guest reads a file of the public share"))
        self.add_grade_element(title=no_tr("p1_public_editor"), max_grade=2, grade_part=part1,
                               grade=2 * int(editor_only),
                               description=tr("smb1: one account writes in the public share, the other member and "
                                              "a guest cannot"))
        self.add_grade_element(title=no_tr("p1_service"), max_grade=2, grade_part=part1,
                               grade=2 * int(smbd is not None and smbd.active and smbd.enabled),
                               description=tr("smb1: smbd runs and is enabled at boot"))

        # ------------------------------------------------------------------
        # part 2
        # ------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - The SMB clients"))
        volume, comment, token = wanted_volume(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("smbclient and a permanent mount"),
            hash="e3158596d3fcf263",
            description=tr("""
`nas` ({ip}) is a file server that already works; you cannot open a terminal on it. Your account
there is `{user}`, password `{password}`. Everything is done on **`ws1`**.

1. Among the shares of `nas`, one has the comment **{comment}**. Fetch its file `{file}` into
   `/root/{file}` on `ws1`.
2. Send that file, unchanged, into the share `{inbox}` of `nas`, under the name `{upload}`.
3. Mount the share `{work}` of `nas` on `{mount_point}`, **permanently**: one line of `/etc/fstab`,
   which `mount -a` mounts. In the mount, everything belongs to the local account `{local}` (user and
   group), files with the mode `{fmode}` and directories with the mode `{dmode}`. The password is not
   in `/etc/fstab`: it is in a credentials file that only root can read.

Then prove that the mount is permanent: `reboot` `ws1`, and the share must be mounted again without you.

Sections @@ref:smb-client@@ and @@ref:cifs-mount@@.
""").format(ip=nas, user=d.nas_user, password=pw[d.nas_user], comment=comment, file=d.nas_file,
            inbox=d.nas_inbox, upload=d.nas_upload, work=d.nas_work, mount_point=d.mount_point,
            local=d.local_user, fmode=d.file_mode, dmode=d.dir_mode)
            + hint(tr("""
**Hint 1.** The list of the shares of a server, with their comments, and the commands `get` and `put`
are in section @@ref:smb-client@@. The mount options that give the files a local owner and modes, the
credentials file and the `/etc/fstab` line are in section @@ref:cifs-mount@@.
"""))
            + hint(tr("""
**Hint 2.**

- `smbclient -L //nas -U {user}` lists the shares: read the *Comment* column, not the names.
- `get` and `put` take two names, the source then the destination: `get {file} /root/{file}`, and
  `put /root/{file} {upload}` in a session on `{inbox}`.
- The mount: create the mount point and the credentials file (`chmod 600`), write the line in
  `/etc/fstab`, then `mount -a`. Its options are separated by commas, without any space.
- `findmnt -t cifs` shows what is mounted and with which options. `ls -ln {mount_point}` must show the
  uid and the gid of `{local}` (`id {local}`).
- Final test: `su {local} -c 'touch {mount_point}/try.txt'` must work, and
  `smbclient //nas/{work} -U {user} -c ls` must show the file.
- After a `reboot`, `findmnt -t cifs` must show the mount again. If it does not, run `mount -a`: its
  message says what is wrong in the line.
""").format(user=d.nas_user, file=d.nas_file, upload=d.nas_upload, inbox=d.nas_inbox,
            mount_point=d.mount_point, local=d.local_user, work=d.nas_work), level=2)
            + hint(tr("""
**Hint 3.** The share to find is `{volume}`:

```
smbclient //nas/{volume} -U '{user}%{password}' -c 'get {file} /root/{file}'
smbclient //nas/{inbox} -U '{user}%{password}' -c 'put /root/{file} {upload}'
```

The credentials file, for example `{credentials}` (mode `600`):

```
username={user}
password={password}
```

and the line of `/etc/fstab`:

```
{line}
```

Then `mkdir -p {mount_point}` and `mount -a`.
""").format(volume=volume, credentials=credentials_file(d), user=d.nas_user, password=pw[d.nas_user],
            line=fstab_line(d).strip(), file=d.nas_file, inbox=d.nas_inbox, upload=d.nas_upload,
            mount_point=d.mount_point), level=3)
            + instructor(tr("""
**Solution.** On `ws1`:

```
{script}
```

The evaluation compares `/root/{file}` and the file received by `nas` with the content of the share
`{volume}`, reads `findmnt` and `/etc/fstab`, checks that the credentials file named there belongs to
root and is closed to the others, then writes a file through the mount as `{local}` and reads it on
`nas`.
""").format(script=ws1_solution(d).rstrip("\n"), file=d.nas_file, volume=volume, local=d.local_user)),
        )
        nas_hosts = (str(nas), "nas")
        mounted = samba.mount_at(mounts, d.mount_point)
        entry = samba.mount_at(fstab, d.mount_point)

        def on_work_share(mount):
            return (mount is not None and mount.fstype == "cifs" and samba.unc_parts(mount.source) is not None
                    and samba.unc_parts(mount.source)[0] in nas_hosts
                    and samba.unc_parts(mount.source)[1] == d.nas_work.lower())

        def owner_options(mount, owners):
            options = mount.options if mount is not None else {}
            return (options.get("uid") in owners and options.get("gid") in owners
                    and _mode_is(options.get("file_mode"), d.file_mode)
                    and _mode_is(options.get("dir_mode"), d.dir_mode))

        fstab_ok = (on_work_share(entry) and bool(samba.mount_credentials(entry))
                    and not samba.mount_has_password(entry)
                    and owner_options(entry, (d.local_user, str(d.local_uid))))
        credentials_ok = (fstab_ok and credentials.private and credentials.username == d.nas_user
                          and credentials.path == samba.mount_credentials(entry))
        written = (through_mount or "").split("OWNER")[0].strip() == nonce(d, "p2-mount")
        written_as = (through_mount or "").rpartition("OWNER")[2].strip()
        self.add_grade_element(title=no_tr("p2_fetched"), max_grade=2, grade_part=part2,
                               grade=2 * int(_text(fetched_out) == token),
                               description=tr("ws1: the file of the share found by its comment is in /root"))
        self.add_grade_element(title=no_tr("p2_uploaded"), max_grade=2, grade_part=part2,
                               grade=2 * int(_text(uploaded_out) == token),
                               description=tr("nas: the file was received, unchanged, under the name asked"))
        self.add_grade_element(title=no_tr("p2_mounted"), max_grade=3, grade_part=part2,
                               grade=3 * int(on_work_share(mounted)),
                               description=tr("ws1: the share is mounted on the mount point"))
        self.add_grade_element(title=no_tr("p2_fstab"), max_grade=2, grade_part=part2,
                               grade=2 * int(fstab_ok),
                               description=tr("ws1: /etc/fstab holds the mount with its owner, its modes and a "
                                              "credentials file, without any password"))
        self.add_grade_element(title=no_tr("p2_credentials"), max_grade=2, grade_part=part2,
                               grade=2 * int(credentials_ok),
                               description=tr("ws1: the credentials file belongs to root and nobody else reads it"))
        self.add_grade_element(title=no_tr("p2_mount_owner"), max_grade=3, grade_part=part2,
                               grade=3 * int(on_work_share(mounted) and owner_options(mounted, (str(d.local_uid),))
                                             and written and written_as == d.nas_user),
                               description=tr("ws1: the mounted files belong to the local account with the modes "
                                              "asked, and what it writes reaches nas"))

        # ------------------------------------------------------------------
        # part 3
        # ------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - FTP, TLS and the firewall"))
        self.question_dummy(
            section=self.section(0),
            title=tr("FTPS behind a stateful firewall"),
            hash="b4987750470fd0aa",
            description=tr("""
`ftp1` ({ip}) is in the DMZ, behind the router `fw1`. The nftables rules of `fw1`
(`/etc/nftables.conf`) let through, towards `ftp1`, the port 21 and nothing else. vsftpd is installed
on `ftp1` and does not run. The account `{user}` (password `{password}`) exists there: its home holds
`{welcome}` and a directory `{updir}` for what it uploads. A certificate for the name **{name}** is
ready on `ftp1`: `{cert}` and its key `{key}`. `ws1` knows that name and has the certificate of the
authority: `{ca}`.

**On `ftp1`**, configure vsftpd, running now and at every boot:

- `{user}` logs in **inside TLS only** (explicit FTPS, with the certificate above) and its transfers
  are encrypted; in clear, its login is refused;
- `{user}` is locked in its home directory, and uploads into `{updir}`;
- the passive data ports are taken between **{pmin}** and **{pmax}**;
- anonymous users, in clear, download what is in `{anon_root}` (`{anon_file}` is there) and cannot
  write anything.

**On `fw1`**, complete `/etc/nftables.conf` (and load it: `nft -f /etc/nftables.conf`) so that, with
nothing else opened:

- FTPS transfers in passive mode cross the firewall;
- cleartext transfers in **active** mode cross it too, thanks to the FTP helper of conntrack.

Test from `ws1`:

```
curl -v --ssl-reqd --cacert {ca} -u {user}:{password} ftp://{name}/
curl -v -P - ftp://{name}/{anon_file}
```

Sections @@ref:ftp-protocol@@, @@ref:vsftpd@@, @@ref:ftps@@ and @@ref:ftp-firewall@@.
""").format(ip=ftp1, user=d.ftp_user, password=pw[d.ftp_user], welcome=FTP_WELCOME, updir=d.ftp_upload_dir,
            name=d.ftp_name, cert=FTP_CERT, key=FTP_KEY, ca=CA_ON_WS, pmin=d.pasv_min, pmax=d.pasv_max,
            anon_root=ANON_ROOT, anon_file=d.ftp_anon_file)
            + hint(tr("""
**Hint 1.** The options of vsftpd are in sections @@ref:vsftpd@@ (accounts, jail, anonymous users,
passive ports) and @@ref:ftps@@ (TLS). Why a transfer needs more than port 21, and the two answers of
a firewall, are in sections @@ref:ftp-protocol@@ and @@ref:ftp-firewall@@.
"""))
            + hint(tr("""
**Hint 2.**

- Start with `ftp1`, and test it from `fw1` itself, which is on the same network as `ftp1`
  ({ip}): no firewall rule is in the way there. Then do `fw1` and test from `ws1`.
- In `/etc/vsftpd.conf` there is no space around `=`. A server that does not start says why:
  `journalctl -u vsftpd -n 20`. After each change: `systemctl restart vsftpd`.
- Debian's file listens on IPv6 (`listen_ipv6=YES`); a stand-alone IPv4 server is `listen=YES` with
  `listen_ipv6=NO`.
- With the jail, vsftpd refuses a home directory that its owner can write (`500 OOPS`): look at
  `ls -ld {home}`. The uploads go into `{updir}`.
- Anonymous sessions stay in clear while the accounts are forced into TLS: that is `allow_anon_ssl`
  and the two `force_local_..._ssl` options.
- On `fw1`: the passive range is one rule of the chain `forward`. The helper is an object of the
  table (`ct helper`) plus a rule that assigns it to the connections to port 21, in a chain hooked
  on `prerouting`; the rule `ct state established,related accept` that is already there then lets
  the announced data connections through.
- Keep the first lines of `/etc/nftables.conf` (`table inet filter`, `delete table inet filter`): each
  `nft -f` then replaces that table and nothing else. Do not write `flush ruleset`: `fw1` holds
  another table, which is not part of the exercise (`nft list ruleset` shows both).
- `curl -v` shows which step fails: the login (`530`), the passive port announced (`229`), then the
  data connection (a timeout there is the firewall).
""").format(ip=ftp1, home=ftp_home(d), updir=d.ftp_upload_dir), level=2)
            + hint(tr("""
**Hint 3.** On `ftp1`, `chmod a-w {home}`, and these lines in `/etc/vsftpd.conf` (replace those of
the same name; `listen=YES` and `listen_ipv6=NO` too):

```
{options}
```

Then `systemctl enable --now vsftpd`. On `fw1`, inside `table inet filter` of `/etc/nftables.conf`
(the two new objects, and one more rule at the end of the chain `forward`):

```
{block}
```

Then `nft -f /etc/nftables.conf`.
""").format(home=ftp_home(d), options=vsftpd_key_lines(d).rstrip("\n"), block=fw_helper_block(d).rstrip("\n")),
                   level=3)
            + instructor(tr("""
**Solution.** On `ftp1`:

```
{ftp_script}
```

On `fw1`:

```
{fw_script}
```

What only needs `ftp1` is measured on the control connection, which the given firewall lets through
(the TLS login with the name and the authority checked, the refusal in clear, the jail, the upload
directory, the passive ports announced, the anonymous session). What needs `fw1` is a real FTPS
upload and download in passive mode, with two ports outside the range that must stay dropped, then a
cleartext download in active mode, with a connection coming from port 20 of `ftp1` that no transfer
announced and that must stay dropped (a rule accepting by source port fails there).
""").format(ftp_script=ftp1_solution(d).rstrip("\n"), fw_script=fw1_solution(d).rstrip("\n"))),
        )
        ftps_ok = ftps_login.ok and ftps_login.logged_in and ftps_login.certificate_ok
        passive_ports = ftps_list.passive_ports + anon_list.passive_ports
        in_range = (bool(ftps_list.passive_ports) and bool(anon_list.passive_ports)
                    and all(d.pasv_min <= port <= d.pasv_max for port in passive_ports))
        anonymous_ok = (anon_head.ok and anon_head.logged_in and not anon_head.tls
                        and f"Content-Length: {len(d.ftp_anon_token) + 1}" in anon_head.body
                        and anon_write.logged_in and anon_write.exit_code == ftp.CURL_QUOTE_ERROR)
        vsftpd = parse_units(ftp1_units).get(ftp.VSFTPD_UNIT)
        passive_through = (ftps_upload.ok and ftps_upload.tls and ftps_download.ok
                           and _text(ftps_download.body) == nonce(d, "p3-up"))
        active_through = (active_download.ok and active_download.sent("PORT")
                          and _text(active_download.body) == d.ftp_anon_token)
        self.add_grade_element(title=no_tr("p3_ftps_login"), max_grade=3, grade_part=part3,
                               grade=3 * int(ftps_ok and clear_login.login_refused),
                               description=tr("ftp1: the account logs in inside TLS (certificate checked) and is "
                                              "refused in clear"))
        self.add_grade_element(title=no_tr("p3_jail_and_upload"), max_grade=2, grade_part=part3,
                               grade=2 * int(ftps_write.ok and ftps_jail.logged_in
                                             and ftps_jail.exit_code == ftp.CURL_QUOTE_ERROR),
                               description=tr("ftp1: the account is locked in its home and writes in its upload "
                                              "directory"))
        self.add_grade_element(title=no_tr("p3_passive_range"), max_grade=2, grade_part=part3,
                               grade=2 * int(in_range),
                               description=tr("ftp1: the passive ports announced are in the range asked"))
        self.add_grade_element(title=no_tr("p3_anonymous"), max_grade=2, grade_part=part3,
                               grade=2 * int(anonymous_ok),
                               description=tr("ftp1: anonymous users read in clear and cannot write"))
        self.add_grade_element(title=no_tr("p3_service"), max_grade=1, grade_part=part3,
                               grade=int(vsftpd is not None and vsftpd.active and vsftpd.enabled),
                               description=tr("ftp1: vsftpd runs and is enabled at boot"))
        self.add_grade_element(title=no_tr("p3_firewall_passive"), max_grade=3, grade_part=part3,
                               grade=3 * int(passive_through and all(v == "dropped" for v in outside_range)),
                               description=tr("fw1: an FTPS upload and download cross the firewall in passive "
                                              "mode, and the ports outside the range stay closed"))
        self.add_grade_element(title=no_tr("p3_firewall_active"), max_grade=3, grade_part=part3,
                               grade=3 * int(active_through and unsolicited == "dropped"),
                               description=tr("fw1: a cleartext download in active mode crosses the firewall, "
                                              "and a connection no transfer announced does not"))

        # ------------------------------------------------------------------
        # part 4
        # ------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Network boot: DHCP, TFTP, iPXE, HTTP"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A network boot server"),
            hash="41d60b395e140e5a",
            description=tr("""
`boot1` ({ip}) is the only server of the boot network {net}. Its DHCP server
(`/etc/dhcp/dhcpd.conf`) hands out addresses, and nothing else. The kernel and the initrd to boot are
in `{files}`: `{kernel}` and `{initrd}`. Make `boot1` boot three kinds of clients:

- **TFTP.** tftpd-hpa serves the directory `{root}`, which holds iPXE for a BIOS under the name
  `{bios}` (a copy of `/usr/lib/ipxe/{bios_program}`) and iPXE for UEFI under the name `{efi}` (a copy
  of `/usr/lib/ipxe/{efi_program}`).
- **DHCP.** Every client learns that its boot server is {ip}. A BIOS firmware is given the file
  `{bios}`, a UEFI x86-64 firmware (architectures 7 and 9) the file `{efi}`, and iPXE itself the
  URL `{url}`.
- **HTTP.** nginx serves that script and, beside it, the kernel and the initrd. The script loads
  `{kernel}` with the command line `{arguments}`, then `{initrd}`, and boots.

tftpd-hpa and nginx must run now and start at every boot.

On `ws1`, the command `pxe-boot-test` plays the three boots on the boot network and shows each step:
the DHCP offer, the boot program fetched by TFTP, the script, the kernel and the initrd.

Sections @@ref:tftp@@, @@ref:pxe@@ and @@ref:ipxe@@.
""").format(ip=boot1, net=d.nets.bootnet, files=BOOT_FILES_DIR, kernel=d.kernel_name, initrd=d.initrd_name,
            root=d.tftp_root, bios=d.bios_file, efi=d.efi_file, bios_program=BIOS_PROGRAM,
            efi_program=EFI_PROGRAM, url=script_url(d), arguments=kernel_arguments(d))
            + hint(tr("""
**Hint 1.** The file of tftpd-hpa is in section @@ref:tftp@@; the three steps of a boot and the lines
of `dhcpd.conf` that tell the clients apart in section @@ref:pxe@@; the script and the web server in
section @@ref:ipxe@@. `pxe-boot-test` on `ws1` says where each client stops.
"""))
            + hint(tr("""
**Hint 2.**

- Go step by step, with `pxe-boot-test` after each one: TFTP first (`curl -o /dev/null
  tftp://boot1/{bios}` from `ws1`), then DHCP, then HTTP.
- The names given by DHCP are relative to the directory of tftpd-hpa: `{bios}` is the file
  `{root}/{bios}`. Create the sub-directory if the name has one, and leave the files readable by
  everyone.
- In `dhcpd.conf`, `option arch` must be declared at the top of the file before it is tested. Test
  iPXE (its user class) **before** the architecture: iPXE also announces an architecture. `dhcpd -t`
  checks the file, `systemctl restart isc-dhcp-server` applies it.
- nginx serves `/var/www/html`: the URL `{url}` is the file `{script_file}`.
- The first line of the script is `#!ipxe`, and its last command is `boot`.
- If `pxe-boot-test` says that iPXE is given the boot program again, the DHCP server does not
  recognise iPXE.
""").format(bios=d.bios_file, root=d.tftp_root, url=script_url(d), script_file=f"{http_dir(d)}/{d.script_name}"),
                   level=2)
            + hint(tr("""
**Hint 3.** The files first:

```
{copies}
```

In `/etc/default/tftpd-hpa`: `TFTP_DIRECTORY="{root}"`. At the top of `/etc/dhcp/dhcpd.conf`:

```
{declaration}
```

inside its `subnet` block, after the `range` line:

```
{options}
```

and the script `{script_file}`:

```
{script}
```

Then `dhcpd -t`, `systemctl restart isc-dhcp-server` and `systemctl enable --now tftpd-hpa nginx`.
""").format(root=d.tftp_root, declaration=pxe.ARCH_DECLARATION, options=pxe_dhcp_lines(d).rstrip("\n"),
            script_file=f"{http_dir(d)}/{d.script_name}", script=ipxe_script(d).rstrip("\n"),
            copies="\n".join(boot_file_copies(d))), level=3)
            + instructor(tr("""
**Solution.** On `boot1`:

```
{script}
```

The evaluation fetches both boot programs by TFTP and compares them with the files of the image,
asks for a file outside the directory, then plays four clients with a fake PXE client: a BIOS ROM, two
UEFI ROMs (architectures 7 and 9) and iPXE (user class `iPXE`). It reads `next-server` and the file
name of each offer, follows the URL given to iPXE, reads the script, and downloads the kernel and the
initrd, whose contents it knows.
""").format(script=boot1_solution(d).rstrip("\n"))),
        )
        reference = {}
        for line in (reference_out or "").splitlines():
            parts = line.split()
            if len(parts) == 2:
                reference[parts[1].rsplit("/", 1)[-1]] = parts[0]
        tftp_ok = (BIOS_PROGRAM in reference and EFI_PROGRAM in reference
                   and tftp_bios.ok and tftp_bios.sha256 == reference[BIOS_PROGRAM]
                   and tftp_efi.ok and tftp_efi.sha256 == reference[EFI_PROGRAM]
                   and tftp_outside.refused
                   and tftpd_default.get("TFTP_DIRECTORY", "").rstrip("/") == d.tftp_root)
        boot_units = parse_units(boot1_units)
        boot_services = all(unit in boot_units and boot_units[unit].active and boot_units[unit].enabled
                            for unit in (pxe.TFTPD_UNIT, "nginx"))

        def offered(kind, filename):
            client = boots[kind]
            return client.offered and client.siaddr == str(boot1) and (client.filename or "").strip() == filename

        ipxe = boots["ipxe"]
        script_ok = (ipxe.script is not None and ipxe.script.ok and ipxe.script.transport == "http"
                     and ipxe.script_shebang and not ipxe.loop and ipxe.boot
                     and CONSOLE_ARGUMENT in ipxe.argument_words and f"lab={d.boot_token}" in ipxe.argument_words)
        kernel_ok = (ipxe.kernel is not None and ipxe.kernel.ok and ipxe.kernel.transport == "http"
                     and ipxe.kernel.sha256 == pxe.boot_file_sha256(d.seed, d.kernel_name, KERNEL_SIZE)
                     and len(ipxe.initrds) == 1 and ipxe.initrds[0].ok
                     and ipxe.initrds[0].sha256 == pxe.boot_file_sha256(d.seed, d.initrd_name, INITRD_SIZE))
        self.add_grade_element(title=no_tr("p4_tftp"), max_grade=3, grade_part=part4,
                               grade=3 * int(tftp_ok),
                               description=tr("boot1: TFTP serves both boot programs from the directory asked, "
                                              "and nothing outside it"))
        self.add_grade_element(title=no_tr("p4_services"), max_grade=1, grade_part=part4,
                               grade=int(boot_services),
                               description=tr("boot1: tftpd-hpa and nginx run and are enabled at boot"))
        self.add_grade_element(title=no_tr("p4_offer_bios"), max_grade=2, grade_part=part4,
                               grade=2 * int(offered("bios", d.bios_file)),
                               description=tr("boot1: a BIOS firmware is sent to the boot server and to its boot "
                                              "program"))
        self.add_grade_element(title=no_tr("p4_offer_uefi"), max_grade=2, grade_part=part4,
                               grade=2 * int(offered("uefi", d.efi_file) and offered("uefi-bc", d.efi_file)),
                               description=tr("boot1: a UEFI firmware (architectures 7 and 9) is sent to its boot "
                                              "program"))
        self.add_grade_element(title=no_tr("p4_offer_ipxe"), max_grade=2, grade_part=part4,
                               grade=2 * int(offered("ipxe", script_url(d))),
                               description=tr("boot1: iPXE is given the URL of the script, not the boot program"))
        self.add_grade_element(title=no_tr("p4_script"), max_grade=2, grade_part=part4,
                               grade=2 * int(offered("ipxe", script_url(d)) and script_ok),
                               description=tr("boot1: the script is served by HTTP, with the kernel command line "
                                              "asked, and boots"))
        self.add_grade_element(title=no_tr("p4_kernel_and_initrd"), max_grade=2, grade_part=part4,
                               grade=2 * int(offered("ipxe", script_url(d)) and kernel_ok),
                               description=tr("boot1: the kernel and the initrd the script names are downloaded "
                                              "by HTTP, unchanged"))

        # ------------------------------------------------------------------
        # part 5
        # ------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Troubleshooting"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Three services, one fault each"),
            hash="cd8e271d236d09c4",
            description=tr("""
`fix1` ({ip}) runs three services that worked last week. Each of them now has **one** fault. The users
report:

1. **Samba.** `{smb_user}` (password `{smb_password}`) cannot store a file in the share `{share}`
   (directory `{share_dir}`). That share is for this account alone: nobody else may enter it.
2. **FTP.** `{ftp_user}` (password `{ftp_password}`) cannot upload a file into the directory
   `{updir}` of its home (FTP is in clear on this server). The account must stay locked in its home
   directory, and anonymous logins refused.
3. **TFTP.** The network devices cannot fetch `{tftp_file}`, which is in `{tftp_root}`. The server
   must go on serving that directory only, without the rights of root.

Find the cause of each and repair it, **without loosening what protects the service**. Reproduce the
three failures from `ws1` first:

```
smbclient //fix1/{share} -U '{smb_user}%{smb_password}' -c 'put /etc/hostname try.txt'
curl -v -u {ftp_user}:{ftp_password} -T /etc/hostname ftp://fix1/{updir}/
curl -v -o /tmp/try.bin tftp://fix1/{tftp_file}
```

Section @@ref:troubleshooting@@.
""").format(ip=fix1, smb_user=d.fix_smb_user, smb_password=pw[d.fix_smb_user], share=d.fix_share,
            share_dir=fix_share_dir(d), ftp_user=d.fix_ftp_user, ftp_password=pw[d.fix_ftp_user],
            updir=FIX_UPLOAD_DIR, tftp_file=d.fix_tftp_file, tftp_root=d.fix_tftp_root)
            + hint(tr("""
**Hint 1.** Follow the five questions of section @@ref:troubleshooting@@ for each service. The message
of the client already names a layer: the tables of sections @@ref:smb-client@@, @@ref:vsftpd@@ and
@@ref:tftp@@ say what each message means.
"""))
            + hint(tr("""
**Hint 2.** What to look at on `fix1`, one fault per service:

- **Samba**: at which step does `smbclient` stop (session setup, tree connect, or the `put`)?
  `testparm -s` for the share (it leaves out what is at its default: a share is read only unless it
  says `read only = No`), `pdbedit -L -v {smb_user}` for the account and its flags,
  `ls -ld {share_dir}` for the Unix permissions.
- **FTP**: `curl -v` shows the code. A `530` is the login: `getent passwd {ftp_user}` (its shell),
  `/etc/ftpusers`, `/etc/pam.d/vsftpd`. A `500 OOPS` is the server itself: read its sentence. A `550`
  on the upload is a write permission: `/etc/vsftpd.conf`, `ls -ld` of the directories.
- **TFTP**: no answer at all, or an error? `systemctl status tftpd-hpa`, `ss -lun`,
  `/etc/default/tftpd-hpa`, then `ls -l {tftp_root}`.
""").format(smb_user=d.fix_smb_user, share_dir=fix_share_dir(d), ftp_user=d.fix_ftp_user,
            tftp_root=d.fix_tftp_root), level=2)
            + hint(tr("""
**Hint 3.** The three causes on your `fix1`, with a repair that keeps the protections:
""") + smb_fault_text(d) + ftp_fault_text(d) + tftp_fault_text(d), level=3)
            + instructor(tr("""
**Solution.** One fault is drawn per service among four (Samba: Unix permissions of the directory,
`read only`, account disabled, misspelt `valid users`; vsftpd: shell outside `/etc/shells`,
`/etc/ftpusers`, writable home with the jail, `write_enable=NO`; tftpd-hpa: wrong directory,
unreadable file, wrong port, unknown account). On `fix1`, for this instance:
""") + smb_fault_text(d) + ftp_fault_text(d) + tftp_fault_text(d) + tr("""
Each service gives 3 points when its symptom is gone and 1 point when its protection is still there,
counted only with the repair: the other account refused by the share and the directory not writable
by everyone; the FTP account still locked in its home and anonymous logins refused; `/etc/passwd`
and a file that only root reads both refused by the TFTP server.
""")),
        )
        smb_fixed = fix_smb_put.wrote(fix_smb_file)
        smb_guard = (fix_smb_other.answered and not fix_smb_other.connected
                     and samba.mode_value(_text(fix_share_mode)) is not None
                     and samba.mode_value(_text(fix_share_mode)) & 0o002 == 0)
        ftp_fixed = fix_ftp_put.ok and _text(fix_ftp_stored) == nonce(d, "p5-ftp")
        ftp_guard = (fix_ftp_jail.logged_in and fix_ftp_jail.exit_code == ftp.CURL_QUOTE_ERROR
                     and fix_ftp_anonymous.login_refused)
        tftp_fixed = (fix_tftp_get.ok
                      and fix_tftp_get.sha256 == pxe.boot_file_sha256(d.seed, d.fix_tftp_file, FIX_TFTP_SIZE))
        tftp_guard = fix_tftp_outside.refused and fix_tftp_secret.refused
        for key, fixed, guard, repaired, kept in (
                ("samba", smb_fixed, smb_guard,
                 tr("fix1: the account stores a file in its share"),
                 tr("fix1: the share still refuses the other account, and its directory is not open to all")),
                ("ftp", ftp_fixed, ftp_guard,
                 tr("fix1: the account uploads a file by FTP"),
                 tr("fix1: the FTP account is still locked in its home and anonymous logins are refused")),
                ("tftp", tftp_fixed, tftp_guard,
                 tr("fix1: the file is served by TFTP"),
                 tr("fix1: the TFTP server still gives nothing outside its directory nor a file of root"))):
            self.add_grade_element(title=no_tr(f"p5_{key}_repaired"), max_grade=3, grade_part=part5,
                                   grade=3 * int(fixed), description=repaired)
            self.add_grade_element(title=no_tr(f"p5_{key}_protected"), max_grade=1, grade_part=part5,
                                   grade=int(fixed and guard), description=kept)

        # ------------------------------------------------------------------
        # bonus
        # ------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - SMB 3 only, signed and encrypted"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: an SMB server for sensitive files"),
            hash="5a6e00b55bb06b16",
            description=tr("""
`vault1` ({ip}) shares `{share}` with the account `{user}` (password `{password}`). It works, with the
protocol settings of a default Samba. Harden the server, for all its shares:

- it refuses the SMB 2 dialects: only SMB 3 clients connect;
- it requires that the clients sign;
- every session is encrypted: neither the name of a file nor its content can be read on the wire.

The account must still be able to use the share. Check from `ws1` what a session really uses, before
and after:

```
smbclient //vault1/{share} -U '{user}%{password}' -m SMB2 -c ls
tcpdump -i eth0 -w /tmp/smb.pcap port 445
tshark -r /tmp/smb.pcap -Y smb2
```

Section @@ref:smb-security@@.
""").format(ip=vault1, share=d.vault_share, user=d.vault_user, password=pw[d.vault_user])
            + hint(tr("""
**Hint 1.** The three parameters, their values and the ways to see what a session uses are in
section @@ref:smb-security@@.
"""))
            + hint(tr("""
**Hint 2.**

- The three parameters go into the section `[global]` of `/etc/samba/smb.conf` on `vault1`; then
  `testparm -s` and `systemctl restart smbd`.
- Start `tcpdump` in one terminal of `ws1`, transfer a file with `smbclient` in another one, stop
  `tcpdump` with Ctrl-C, then read the capture. Before the change, `tshark` shows the commands and
  the name of the file; after, only encrypted messages follow the session setup.
- While a session is open, `smbstatus` on `vault1` shows its protocol version, and whether it is
  signed and encrypted.
- `smbclient -m SMB2` must now fail at the negotiation, and without `-m` still work.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `[global]` of `/etc/samba/smb.conf` on `vault1`:

```
{lines}
```

Then `testparm -s` and `systemctl restart smbd`.
""").format(lines=VAULT_LINES.rstrip("\n")), level=3)
            + instructor(tr("""
**Solution.** On `vault1`:

```
{script}
```

The evaluation offers the SMB 2 dialects alone (the server must answer that it supports none), reads
in the answer to a normal offer that signing is required, then writes a file with a default
smbclient while it captures its own traffic: the session must work, the capture must hold SMB 3
transform headers and neither the name nor the content of the file. `server smb encrypt = desired`
passes too with this client, which accepts the encryption the server asks for.
""").format(script=VAULT_SOLUTION.rstrip("\n"))),
        )
        self.add_grade_element(title=no_tr("bonus_smb3_only"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(capture.written and smb2_offer.refused),
                               description=tr("vault1: the SMB 2 dialects are refused and the share still works"))
        self.add_grade_element(title=no_tr("bonus_signing"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(capture.written and any_offer.ok and any_offer.signing_required),
                               description=tr("vault1: the server requires signing"))
        self.add_grade_element(title=no_tr("bonus_encrypted"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(capture.encrypted),
                               description=tr("vault1: the session of a default client is encrypted on the wire"))


# English first: the English tr() texts stay the source, their French is _TRANSLATIONS['fr'] = {english: french}.
_TRANSLATIONS = {'fr': {
    "File services: Samba, FTP and TFTP / PXE": "Services de fichiers : Samba, FTP et TFTP / PXE",
    "**Contents**\n": """**Sommaire**
""",
    "Three ways to hand out files": "Trois façons de distribuer des fichiers",
    """
A site rarely has one file service. Each of the three protocols of this lab answers a different
need, and they have little in common:

| protocol | transport | who uses it | authentication | what it gives |
|----------|-----------|-------------|----------------|---------------|
| **SMB** (Samba, Windows shares) | TCP 445 | workstations, all day long | accounts, per share | a file system: open, lock, modify in place |
| **FTP** / **FTPS** | TCP 21 + one more connection per transfer | partners, scripts, devices | accounts or anonymous | whole files sent or fetched |
| **TFTP** | UDP 69 | firmware: a PC that boots, a phone, a switch | none | whole small files, read only in practice |

SMB is what a user sees as a network drive. FTP survives where a partner or a device knows nothing
else; its design (two connections) makes it the classic victim of firewalls. TFTP is so small that
it fits in the ROM of a network card: it is how a machine without any system gets its first file.

The machines of the lab run Debian 13: Samba 4.22, vsftpd 3.0.5, tftpd-hpa 5.2, iPXE 1.21, the ISC
DHCP server 4.4 and nginx 1.30. None of these services starts by itself: `systemctl enable --now
<unit>` starts one now and at every boot, `systemctl restart <unit>` makes it read its
configuration again, and `systemctl status <unit>` or `journalctl -u <unit>` say why it did not
start.
""": """
Un site a rarement un seul service de fichiers. Chacun des trois protocoles de ce TP répond à un
besoin différent, et ils ont peu de points communs :

| protocole | transport | qui l'utilise | authentification | ce qu'il offre |
|----------|-----------|-------------|----------------|---------------|
| **SMB** (Samba, partages Windows) | TCP 445 | les postes de travail, à longueur de journée | des comptes, partage par partage | un système de fichiers : ouvrir, verrouiller, modifier sur place |
| **FTP** / **FTPS** | TCP 21 + une connexion de plus par transfert | des partenaires, des scripts, des équipements | des comptes ou l'accès anonyme | des fichiers entiers envoyés ou récupérés |
| **TFTP** | UDP 69 | des micrologiciels (*firmware*) : un PC qui démarre, un téléphone, un commutateur | aucune | de petits fichiers entiers, en lecture seule dans la pratique |

SMB est ce qu'un utilisateur voit comme un lecteur réseau. FTP survit là où un partenaire ou un
équipement ne connaît rien d'autre ; sa conception (deux connexions) en fait la victime classique des
pare-feux. TFTP est si petit qu'il tient dans la ROM d'une carte réseau : c'est ainsi qu'une machine
sans aucun système obtient son premier fichier.

Les machines du TP tournent sous Debian 13 : Samba 4.22, vsftpd 3.0.5, tftpd-hpa 5.2, iPXE 1.21, le
serveur DHCP de l'ISC 4.4 et nginx 1.30. Aucun de ces services ne démarre de lui-même :
`systemctl enable --now <unité>` en démarre un tout de suite et à chaque démarrage de la machine,
`systemctl restart <unité>` lui fait relire sa configuration, et `systemctl status <unité>` ou
`journalctl -u <unité>` disent pourquoi il n'a pas démarré.
""",
    "Samba: the server and its accounts": "Samba : le serveur et ses comptes",
    """
Samba's file server is the daemon `smbd` (unit `smbd`). Everything is in `/etc/samba/smb.conf`:
a `[global]` section for the server, then one section per **share**, whose name is what the
clients see:

```
[global]
   workgroup = WORKGROUP
   server role = standalone server
   map to guest = bad user

[accounts]
   comment = Book-keeping
   path = /srv/samba/accounts
   read only = no
```

- `testparm -s` checks the file and prints what Samba understood (the parameters left at their
  default are not printed); `testparm -s --section-name=accounts --parameter-name=path` prints one
  value. Run it after each change, then `systemctl restart smbd`.
- A parameter has synonyms and opposites: `read only = no`, `writable = yes` and `writeable = yes`
  say the same thing.

**An SMB account is a Unix account plus a Samba password.** The password of `/etc/shadow` is of no
use to Samba, which keeps its own base:

```
useradd -m mona                 # the Unix account must exist first
smbpasswd -a mona               # adds it to Samba's base and asks for its SMB password
pdbedit -L -v                   # the accounts Samba knows, with their flags
smbpasswd -d mona               # disables the account for SMB (-e enables it again)
```

In a script the password is given twice on the standard input: `(echo 'S3cret'; echo 'S3cret') |
smbpasswd -s -a mona`. A group is an ordinary Unix group (`groupadd sales`, `usermod -aG sales
mona`); Samba reads the groups of an account when a session opens, so a session that is already
open does not see a new membership.
""": """
Le serveur de fichiers de Samba est le démon `smbd` (unité `smbd`). Tout est dans
`/etc/samba/smb.conf` : une section `[global]` pour le serveur, puis une section par **partage**,
dont le nom est celui que voient les clients :

```
[global]
   workgroup = WORKGROUP
   server role = standalone server
   map to guest = bad user

[accounts]
   comment = Book-keeping
   path = /srv/samba/accounts
   read only = no
```

- `testparm -s` vérifie le fichier et affiche ce que Samba a compris (les paramètres laissés à leur
  valeur par défaut ne sont pas affichés) ; `testparm -s --section-name=accounts --parameter-name=path`
  affiche une seule valeur. Lancez-le après chaque modification, puis `systemctl restart smbd`.
- Un paramètre a des synonymes et des contraires : `read only = no`, `writable = yes` et
  `writeable = yes` disent la même chose.

**Un compte SMB est un compte Unix plus un mot de passe Samba.** Le mot de passe de `/etc/shadow` ne
sert à rien pour Samba, qui tient sa propre base :

```
useradd -m mona                 # le compte Unix doit d'abord exister
smbpasswd -a mona               # l'ajoute à la base de Samba et demande son mot de passe SMB
pdbedit -L -v                   # les comptes que Samba connaît, avec leurs drapeaux
smbpasswd -d mona               # désactive le compte pour SMB (-e le réactive)
```

Dans un script, le mot de passe est donné deux fois sur l'entrée standard :
`(echo 'S3cret'; echo 'S3cret') | smbpasswd -s -a mona`. Un groupe est un groupe Unix ordinaire
(`groupadd sales`, `usermod -aG sales mona`) ; Samba lit les groupes d'un compte à l'ouverture d'une
session : une session déjà ouverte ne voit donc pas une nouvelle appartenance.
""",
    "Samba: who may do what in a share": "Samba : qui peut faire quoi dans un partage",
    """
Two layers decide, and **both must agree**: what `smb.conf` allows, then the Unix permissions of
the directory, checked for the Unix account of the session.

| parameter of a share | meaning |
|----------------------|---------|
| `valid users = mona, @sales` | only these accounts (`@name`: the members of a group) may connect; without it, every account may |
| `read only = yes` (the default) | nobody writes, except the accounts of `write list` |
| `write list = mona, @sales` | these accounts write even when the share is read only |
| `guest ok = yes` | a session without account is accepted, as the Unix account `nobody` |
| `force group = sales` | whatever is created belongs to this group, whoever creates it |
| `create mask = 0660` | the permission bits a new **file** may keep (default `0744`) |
| `directory mask = 0770` | the same for a new **directory** (default `0755`) |
| `browseable = no` | the share is not listed (it still exists) |

- A **guest** is a session that gave no account. `map to guest = bad user` (in `[global]`, set in
  Debian's file) turns a login with an unknown account into a guest; a known account with a wrong
  password is refused. A guest only enters the shares that say `guest ok = yes`.
- The directory needs the matching Unix rights: for a share written by a group, the usual recipe
  is `chgrp sales <dir>` and `chmod 2770 <dir>` (the `2` is setgid: what is created inside takes
  the group of the directory), or `force group`. For a share that one account writes and everyone
  reads, that account owns the directory (`chown`) and the mode is `755`.
- `create mask` removes bits, it never adds one: `0660` gives `rw-rw----`, `0640` gives
  `rw-r-----`.

The same refusal can therefore have two causes. Samba's log (`/var/log/samba/log.smbd` and one
file per client, `log.<name>`) and `smbstatus` (the open sessions, their account, their protocol
version, whether they are signed or encrypted) tell which.
""": """
Deux couches décident, et **les deux doivent être d'accord** : ce que `smb.conf` autorise, puis les
permissions Unix du répertoire, vérifiées pour le compte Unix de la session.

| paramètre d'un partage | signification |
|----------------------|---------|
| `valid users = mona, @sales` | seuls ces comptes (`@nom` : les membres d'un groupe) peuvent se connecter ; sans lui, tous les comptes le peuvent |
| `read only = yes` (la valeur par défaut) | personne n'écrit, sauf les comptes de `write list` |
| `write list = mona, @sales` | ces comptes écrivent même quand le partage est en lecture seule |
| `guest ok = yes` | une session sans compte est acceptée, sous le compte Unix `nobody` |
| `force group = sales` | tout ce qui est créé appartient à ce groupe, quel que soit celui qui le crée |
| `create mask = 0660` | les bits de permission qu'un nouveau **fichier** peut garder (par défaut `0744`) |
| `directory mask = 0770` | la même chose pour un nouveau **répertoire** (par défaut `0755`) |
| `browseable = no` | le partage n'est pas listé (il existe toujours) |

- Un **invité** est une session qui n'a donné aucun compte. `map to guest = bad user` (dans
  `[global]`, présent dans le fichier de Debian) transforme en invité une connexion faite avec un
  compte inconnu ; un compte connu avec un mauvais mot de passe est refusé. Un invité n'entre que
  dans les partages qui disent `guest ok = yes`.
- Le répertoire doit avoir les droits Unix correspondants : pour un partage où un groupe écrit, la
  recette habituelle est `chgrp sales <répertoire>` et `chmod 2770 <répertoire>` (le `2` est le bit
  setgid : ce qui est créé à l'intérieur prend le groupe du répertoire), ou `force group`. Pour un
  partage où un seul compte écrit et que tout le monde lit, ce compte est propriétaire du répertoire
  (`chown`) et le mode est `755`.
- `create mask` retire des bits, il n'en ajoute jamais : `0660` donne `rw-rw----`, `0640` donne
  `rw-r-----`.

Un même refus peut donc avoir deux causes. Le journal de Samba (`/var/log/samba/log.smbd` et un
fichier par client, `log.<nom>`) et `smbstatus` (les sessions ouvertes, leur compte, leur version du
protocole, si elles sont signées ou chiffrées) disent laquelle.
""",
    "The SMB clients: smbclient": "Les clients SMB : smbclient",
    """
`smbclient` is to SMB what `ftp` is to FTP, a client that needs no mount:

```
smbclient -L //srv -U mona              # the list of the shares (name, type, comment)
smbclient //srv/accounts -U mona        # an interactive session: ls, cd, get, put, mkdir, del, exit
smbclient //srv/accounts -U 'mona%S3cret' -c 'put report.txt; ls'     # commands given on the line
smbclient //srv/public -N               # no password: a guest session
```

`get <remote> [<local>]` fetches a file, `put <local> [<remote>]` sends one. The messages name the
step that failed:

| message | where it stopped |
|---------|------------------|
| `Connection to srv failed (Error NT_STATUS_CONNECTION_REFUSED)` | nothing listens on port 445: `smbd` is not running |
| `session setup failed: NT_STATUS_LOGON_FAILURE` | the account or its SMB password (`smbpasswd -a`, `pdbedit -L`) |
| `session setup failed: NT_STATUS_ACCOUNT_DISABLED` | the account is disabled (`smbpasswd -e`) |
| `tree connect failed: NT_STATUS_BAD_NETWORK_NAME` | no share of that name, or its `path` does not exist |
| `tree connect failed: NT_STATUS_ACCESS_DENIED` | the account is known but the share refuses it (`valid users`) |
| `NT_STATUS_ACCESS_DENIED opening remote file` | the share is read only for this account, or the Unix permissions refuse |
""": """
`smbclient` est à SMB ce que `ftp` est à FTP, un client qui se passe de montage :

```
smbclient -L //srv -U mona              # la liste des partages (nom, type, commentaire)
smbclient //srv/accounts -U mona        # une session interactive : ls, cd, get, put, mkdir, del, exit
smbclient //srv/accounts -U 'mona%S3cret' -c 'put report.txt; ls'     # des commandes données sur la ligne
smbclient //srv/public -N               # pas de mot de passe : une session d'invité
```

`get <distant> [<local>]` récupère un fichier, `put <local> [<distant>]` en envoie un. Les messages
nomment l'étape qui a échoué :

| message | où cela s'est arrêté |
|---------|------------------|
| `Connection to srv failed (Error NT_STATUS_CONNECTION_REFUSED)` | rien n'écoute sur le port 445 : `smbd` ne tourne pas |
| `session setup failed: NT_STATUS_LOGON_FAILURE` | le compte ou son mot de passe SMB (`smbpasswd -a`, `pdbedit -L`) |
| `session setup failed: NT_STATUS_ACCOUNT_DISABLED` | le compte est désactivé (`smbpasswd -e`) |
| `tree connect failed: NT_STATUS_BAD_NETWORK_NAME` | aucun partage de ce nom, ou son `path` n'existe pas |
| `tree connect failed: NT_STATUS_ACCESS_DENIED` | le compte est connu mais le partage le refuse (`valid users`) |
| `NT_STATUS_ACCESS_DENIED opening remote file` | le partage est en lecture seule pour ce compte, ou les permissions Unix refusent |
""",
    "A share mounted on Linux: mount.cifs": "Un partage monté sous Linux : mount.cifs",
    """
The kernel mounts a share like any file system, with the helper `mount.cifs` (package
`cifs-utils`); the type is `cifs`:

```
mount -t cifs //srv/accounts /mnt/data -o username=mona,uid=1200,gid=1200,file_mode=0640,dir_mode=0750
```

The server does not know the Unix accounts of the client: **every file of the mount is shown
with one owner, one group and one pair of modes**, chosen by the client with `uid=`, `gid=`
(a name or a number), `file_mode=` and `dir_mode=`. On the server, everything is done as the one
SMB account of the mount.

A permanent mount is a line of `/etc/fstab`. The password does not belong there (the file is
readable by everyone): it goes into a **credentials file** that only root reads.

```
# /root/.smb-accounts   (chmod 600)
username=mona
password=S3cret

# /etc/fstab
//srv/accounts  /mnt/data  cifs  credentials=/root/.smb-accounts,uid=1200,gid=1200,file_mode=0640,dir_mode=0750,_netdev,nofail  0  0
```

`_netdev` tells the system that the mount needs the network, `nofail` that a boot must not stop
when the server is away. `mount -a` mounts what `/etc/fstab` lists and is the test of a new line;
`findmnt -t cifs` shows the mounted shares with their options, `umount <dir>` releases one. The
mount point must exist (`mkdir -p`).
""": """
Le noyau monte un partage comme n'importe quel système de fichiers, à l'aide du programme
`mount.cifs` (paquet `cifs-utils`) ; le type est `cifs` :

```
mount -t cifs //srv/accounts /mnt/data -o username=mona,uid=1200,gid=1200,file_mode=0640,dir_mode=0750
```

Le serveur ne connaît pas les comptes Unix du client : **tous les fichiers du montage sont montrés
avec un seul propriétaire, un seul groupe et une seule paire de modes**, choisis par le client avec
`uid=`, `gid=` (un nom ou un numéro), `file_mode=` et `dir_mode=`. Sur le serveur, tout est fait sous
l'unique compte SMB du montage.

Un montage permanent est une ligne de `/etc/fstab`. Le mot de passe n'y a pas sa place (le fichier
est lisible par tout le monde) : il va dans un **fichier d'identifiants** que seul root peut lire.

```
# /root/.smb-accounts   (chmod 600)
username=mona
password=S3cret

# /etc/fstab
//srv/accounts  /mnt/data  cifs  credentials=/root/.smb-accounts,uid=1200,gid=1200,file_mode=0640,dir_mode=0750,_netdev,nofail  0  0
```

`_netdev` indique au système que le montage a besoin du réseau, `nofail` qu'un démarrage ne doit pas
s'arrêter quand le serveur est absent. `mount -a` monte ce que liste `/etc/fstab` et sert à tester
une nouvelle ligne ; `findmnt -t cifs` montre les partages montés avec leurs options,
`umount <répertoire>` en démonte un. Le point de montage doit exister (`mkdir -p`).
""",
    "SMB versions, signing and encryption": "Versions de SMB, signature et chiffrement",
    """
SMB has **dialects**, negotiated when a connection opens: SMB 1 (obsolete and dangerous, refused
by Samba's defaults), SMB 2.0.2 and 2.1, SMB 3.0, 3.0.2 and 3.1.1. Two protections exist:

- **signing**: each message carries a signature computed with the key of the session. The
  content is still readable, but nobody on the path can change it or inject a message;
- **encryption** (SMB 3 only): the messages travel inside an encrypted envelope, the *transform
  header*. On the wire, a normal SMB 2 / 3 message starts with the bytes `FE 53 4D 42` (`\\xfeSMB`),
  an encrypted one with `FD 53 4D 42`: file names and contents are no longer readable.

On the server, in `[global]`:

| parameter | values | effect |
|-----------|--------|--------|
| `server min protocol` | `SMB2`, `SMB3_00`, `SMB3_11`... (`SMB3` means `SMB3_11`) | the oldest dialect accepted |
| `server signing` | `default`, `mandatory` | `mandatory`: a client that does not sign is refused |
| `server smb encrypt` | `default`, `desired`, `required` | `required`: every session is encrypted; a client that cannot is refused |

To see what a session really uses: `smbstatus` on the server (columns *Protocol Version*,
*Encryption*, *Signing*), and on the client a capture, `tcpdump -i eth0 -w /tmp/smb.pcap port 445`
during a transfer, read with `tshark -r /tmp/smb.pcap -Y smb2`: in clear, the commands and the
file names are listed; encrypted, only *Encrypted SMB3* lines follow the session setup.
`smbclient -m SMB2` limits the client to SMB 2: the way to check that a server refuses it.
""": """
SMB a des **dialectes**, négociés à l'ouverture d'une connexion : SMB 1 (obsolète et dangereux,
refusé par les réglages par défaut de Samba), SMB 2.0.2 et 2.1, SMB 3.0, 3.0.2 et 3.1.1. Deux
protections existent :

- la **signature** : chaque message porte une signature calculée avec la clé de la session. Le
  contenu reste lisible, mais personne sur le chemin ne peut le modifier ni injecter un message ;
- le **chiffrement** (SMB 3 seulement) : les messages circulent dans une enveloppe chiffrée, le
  *transform header*. Sur le réseau, un message SMB 2 / 3 normal commence par les octets
  `FE 53 4D 42` (`\\xfeSMB`), un message chiffré par `FD 53 4D 42` : les noms et le contenu des
  fichiers ne sont plus lisibles.

Sur le serveur, dans `[global]` :

| paramètre | valeurs | effet |
|-----------|--------|--------|
| `server min protocol` | `SMB2`, `SMB3_00`, `SMB3_11`... (`SMB3` signifie `SMB3_11`) | le plus ancien dialecte accepté |
| `server signing` | `default`, `mandatory` | `mandatory` : un client qui ne signe pas est refusé |
| `server smb encrypt` | `default`, `desired`, `required` | `required` : toute session est chiffrée ; un client qui n'en est pas capable est refusé |

Pour voir ce qu'une session utilise réellement : `smbstatus` sur le serveur (colonnes
*Protocol Version*, *Encryption*, *Signing*), et sur le client une capture,
`tcpdump -i eth0 -w /tmp/smb.pcap port 445` pendant un transfert, lue avec
`tshark -r /tmp/smb.pcap -Y smb2` : en clair, les commandes et les noms de fichiers sont listés ;
avec le chiffrement, seules des lignes *Encrypted SMB3* suivent l'ouverture de la session.
`smbclient -m SMB2` limite le client à SMB 2 : c'est le moyen de vérifier qu'un serveur le refuse.
""",
    "FTP: one connection for the commands, one per transfer": "FTP : une connexion pour les commandes, une par transfert",
    """
An FTP client opens a **control connection** to port 21 and keeps it: commands go one way
(`USER`, `PASS`, `CWD`, `RETR`, `STOR`...), three-digit replies come back (`230` logged in, `530`
login refused, `550` file operation refused, `226` transfer complete). Each listing and each file
travels on a **second connection**, opened for it:

- **passive mode** (the default of every modern client): the client sends `PASV` or `EPSV`, the
  server answers with a port it has just opened (`227` or `229`), and the **client** connects to
  it. A server behind a firewall should take these ports in a known range;
- **active mode**: the client opens a port and sends its address with `PORT`; the **server**
  connects back to it, from its port 20. A firewall on the path sees an incoming connection to an
  unpredictable port.

`curl` is a convenient test client, since `-v` prints the whole dialogue:

```
curl -v ftp://srv/notes.txt                    # anonymous download, passive
curl -v -u mona:S3cret ftp://srv/              # the listing of an account's directory
curl -v -u mona:S3cret -T report.txt ftp://srv/incoming/      # upload into a directory
curl -v -P - ftp://srv/notes.txt               # active mode: the server connects back
```
""": """
Un client FTP ouvre une **connexion de contrôle** vers le port 21 et la garde : les commandes vont
dans un sens (`USER`, `PASS`, `CWD`, `RETR`, `STOR`...), des réponses à trois chiffres reviennent
(`230` authentifié, `530` authentification refusée, `550` opération sur un fichier refusée, `226`
transfert terminé). Chaque liste de fichiers et chaque fichier passe par une **seconde connexion**,
ouverte pour l'occasion :

- le **mode passif** (le mode par défaut de tous les clients modernes) : le client envoie `PASV` ou `EPSV`,
  le serveur répond par un port qu'il vient d'ouvrir (`227` ou `229`), et c'est le **client** qui s'y
  connecte. Un serveur derrière un pare-feu devrait prendre ces ports dans une plage connue ;
- le **mode actif** : le client ouvre un port et envoie son adresse avec `PORT` ; c'est le
  **serveur** qui s'y connecte en retour, depuis son port 20. Un pare-feu sur le chemin voit une
  connexion entrante vers un port imprévisible.

`curl` est un client de test commode, puisque `-v` affiche tout le dialogue :

```
curl -v ftp://srv/notes.txt                    # téléchargement anonyme, en mode passif
curl -v -u mona:S3cret ftp://srv/              # la liste du répertoire d'un compte
curl -v -u mona:S3cret -T report.txt ftp://srv/incoming/      # envoi dans un répertoire
curl -v -P - ftp://srv/notes.txt               # mode actif : le serveur se connecte en retour
```
""",
    "vsftpd": "vsftpd",
    """
`/etc/vsftpd.conf` holds one `option=value` per line, **without any space around `=`** (a line
with a space is an error that stops the server). The main options:

| option | meaning |
|--------|---------|
| `listen=YES`, `listen_ipv6=NO` | a stand-alone IPv4 server (Debian's file listens on IPv6, which also takes IPv4) |
| `local_enable=YES` | the Unix accounts may log in, with their Unix password |
| `write_enable=YES` | commands that change files are allowed (upload, delete, mkdir) |
| `chroot_local_user=YES` | an account is locked in its home directory, which it sees as `/` |
| `anonymous_enable=YES` | logins `anonymous` / `ftp` without password, in the home of the user `ftp` (`/srv/ftp`), read only unless told otherwise |
| `pasv_min_port=`, `pasv_max_port=` | the range of the passive data ports |

Three checks of Debian's vsftpd surprise the first time:

- the login goes through PAM (`/etc/pam.d/vsftpd`): an account listed in `/etc/ftpusers` is
  refused, and so is an account whose shell is not in `/etc/shells` (`/usr/sbin/nologin` is not).
  Both give `530 Login incorrect`;
- with `chroot_local_user=YES`, vsftpd **refuses a home directory that its owner can write**:
  `500 OOPS: vsftpd: refusing to run with writable root inside chroot()`. The home is made
  read-only (`chmod a-w`) and the uploads go into a sub-directory that the account owns; or
  `allow_writeable_chroot=YES` accepts the risk;
- the server reads its file at start only: `systemctl restart vsftpd` after a change. Transfers
  are logged in `/var/log/vsftpd.log`.
""": """
`/etc/vsftpd.conf` contient une `option=valeur` par ligne, **sans aucun espace autour de `=`** (une
ligne avec un espace est une erreur qui arrête le serveur). Les principales options :

| option | signification |
|--------|---------|
| `listen=YES`, `listen_ipv6=NO` | un serveur IPv4 autonome (le fichier de Debian écoute en IPv6, ce qui prend aussi IPv4) |
| `local_enable=YES` | les comptes Unix peuvent s'authentifier, avec leur mot de passe Unix |
| `write_enable=YES` | les commandes qui modifient des fichiers sont autorisées (envoi, suppression, mkdir) |
| `chroot_local_user=YES` | un compte est enfermé dans son répertoire personnel, qu'il voit comme `/` |
| `anonymous_enable=YES` | connexions sous les noms `anonymous` / `ftp` sans mot de passe, dans le répertoire personnel de l'utilisateur `ftp` (`/srv/ftp`), en lecture seule sauf indication contraire |
| `pasv_min_port=`, `pasv_max_port=` | la plage des ports de données passifs |

Trois vérifications du vsftpd de Debian surprennent la première fois :

- l'authentification passe par PAM (`/etc/pam.d/vsftpd`) : un compte listé dans `/etc/ftpusers` est
  refusé, de même qu'un compte dont le shell n'est pas dans `/etc/shells` (`/usr/sbin/nologin` n'y
  est pas). Les deux donnent `530 Login incorrect` ;
- avec `chroot_local_user=YES`, vsftpd **refuse un répertoire personnel où son propriétaire peut
  écrire** : `500 OOPS: vsftpd: refusing to run with writable root inside chroot()`. On met le
  répertoire personnel en lecture seule (`chmod a-w`) et les fichiers envoyés vont dans un
  sous-répertoire qui appartient au compte ; ou bien `allow_writeable_chroot=YES` accepte le risque ;
- le serveur ne lit son fichier qu'au démarrage : `systemctl restart vsftpd` après une
  modification. Les transferts sont journalisés dans `/var/log/vsftpd.log`.
""",
    "FTPS: FTP inside TLS": "FTPS : FTP dans TLS",
    """
Plain FTP sends the password in clear. **Explicit FTPS** keeps port 21: the client sends `AUTH
TLS`, the server answers `234`, and the control connection becomes a TLS session before any
login; `PROT P` then asks for encrypted data connections too. (It is not SFTP, which is a
sub-system of SSH and shares nothing with FTP.)

```
ssl_enable=YES
rsa_cert_file=/etc/ssl/certs/srv.pem
rsa_private_key_file=/etc/ssl/private/srv.key
force_local_logins_ssl=YES      # an account must log in inside TLS: in clear it gets 530
force_local_data_ssl=YES        # and its transfers are encrypted
allow_anon_ssl=NO               # anonymous sessions stay in clear
```

The client checks the certificate like a browser: signed by an authority it trusts, for the name
it asked for.

```
curl -v --ssl-reqd --cacert ca.pem -u mona:S3cret ftp://files.example.net/
lftp -e 'set ftp:ssl-force true; set ssl:ca-file ca.pem; ls; bye' -u mona,S3cret files.example.net
```

`--ssl-reqd` makes curl give up when the server offers no TLS (without it, curl would go on in
clear). `lftp` tries again for ever when something fails: `set net:max-retries 1` makes it stop.
""": """
Le FTP simple envoie le mot de passe en clair. Le **FTPS explicite** garde le port 21 : le client
envoie `AUTH TLS`, le serveur répond `234`, et la connexion de contrôle devient une session TLS avant
toute authentification ; `PROT P` demande ensuite que les connexions de données soient chiffrées elles
aussi. (Ce n'est pas SFTP, qui est un sous-système de SSH et n'a rien de commun avec FTP.)

```
ssl_enable=YES
rsa_cert_file=/etc/ssl/certs/srv.pem
rsa_private_key_file=/etc/ssl/private/srv.key
force_local_logins_ssl=YES      # un compte doit s'authentifier dans TLS : en clair il reçoit 530
force_local_data_ssl=YES        # et ses transferts sont chiffrés
allow_anon_ssl=NO               # les sessions anonymes restent en clair
```

Le client vérifie le certificat comme le fait un navigateur : signé par une autorité à laquelle il
fait confiance, pour le nom qu'il a demandé.

```
curl -v --ssl-reqd --cacert ca.pem -u mona:S3cret ftp://files.example.net/
lftp -e 'set ftp:ssl-force true; set ssl:ca-file ca.pem; ls; bye' -u mona,S3cret files.example.net
```

`--ssl-reqd` fait renoncer curl quand le serveur ne propose pas TLS (sans lui, curl continuerait en
clair). `lftp` réessaie indéfiniment quand quelque chose échoue : `set net:max-retries 1` le fait
s'arrêter.
""",
    "FTP through a stateful firewall": "FTP à travers un pare-feu à états",
    """
A stateful firewall lets the answers of an accepted connection through (`ct state established`).
The data connections of FTP are *new* connections, to ports nobody knows in advance. Two answers
exist, and a site usually needs both:

**1. A known range.** The server takes its passive ports in a range (`pasv_min_port`,
`pasv_max_port`) and the firewall accepts that range towards the server. It works for FTPS too,
and it is the only answer for FTPS.

**2. The FTP helper of conntrack.** A kernel module reads the control connection, sees the `227`
/ `229` replies and the `PORT` commands, and *expects* the announced connection: when it comes, it
is in the state `related`, which the usual `ct state established,related accept` rule lets
through. In nftables the helper is an object of the table, assigned to the control connection
when it starts:

```
table inet filter {
    ct helper ftp-std {
        type "ftp" protocol tcp
    }
    chain prerouting {
        type filter hook prerouting priority filter;
        tcp dport 21 ct helper set "ftp-std"
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        tcp dport 21 accept
    }
}
```

The helper is the only way to let **active mode** through without opening every port towards the
clients. It reads the dialogue, so it is blind as soon as the control connection is encrypted: an
FTPS transfer only works with the range.

`nft list ruleset` shows the rules in place, `nft -f <file>` loads a file, and `nft -c -f <file>`
only checks it. `conntrack -L expect` lists the connections a helper is waiting for.
""": """
Un pare-feu à états laisse passer les réponses d'une connexion acceptée (`ct state established`).
Les connexions de données de FTP sont de *nouvelles* connexions, vers des ports que personne ne
connaît à l'avance. Deux réponses existent, et un site a en général besoin des deux :

**1. Une plage connue.** Le serveur prend ses ports passifs dans une plage (`pasv_min_port`,
`pasv_max_port`) et le pare-feu accepte cette plage vers le serveur. Cela fonctionne aussi pour FTPS,
et c'est la seule réponse pour FTPS.

**2. L'assistant FTP du suivi de connexion (le *helper* de conntrack).** Un module du noyau lit la
connexion de contrôle, voit les réponses `227` / `229` et les commandes `PORT`, et *attend* la
connexion annoncée : quand elle arrive, elle est dans l'état `related`, que laisse passer la règle
habituelle `ct state established,related accept`. Dans nftables, l'assistant est un objet de la
table, affecté à la connexion de contrôle quand elle commence :

```
table inet filter {
    ct helper ftp-std {
        type "ftp" protocol tcp
    }
    chain prerouting {
        type filter hook prerouting priority filter;
        tcp dport 21 ct helper set "ftp-std"
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        tcp dport 21 accept
    }
}
```

L'assistant est le seul moyen de laisser passer le **mode actif** sans ouvrir tous les ports vers
les clients. Il lit le dialogue, il est donc aveugle dès que la connexion de contrôle est chiffrée :
un transfert FTPS ne fonctionne qu'avec la plage.

`nft list ruleset` montre les règles en place, `nft -f <fichier>` charge un fichier, et
`nft -c -f <fichier>` le vérifie seulement. `conntrack -L expect` liste les connexions qu'un
assistant attend.
""",
    "TFTP": "TFTP",
    """
TFTP (UDP 69) has no login, no listing, no directory change: a client asks for a file by its name
and gets it, or an error. `tftpd-hpa` is configured by `/etc/default/tftpd-hpa`, read by its unit:

```
TFTP_USERNAME="tftp"            # the account the server runs as: it must exist
TFTP_DIRECTORY="/srv/tftp"      # the only directory it serves
TFTP_ADDRESS=":69"              # address and port it listens on
TFTP_OPTIONS="--secure"         # the clients' names are relative to that directory, and cannot leave it
```

- After a change: `systemctl restart tftpd-hpa`; `ss -lun` shows the UDP port it listens on.
- The server runs as an unprivileged account: a file must be **readable by everyone** to be
  served (`chmod 644`), and the directories above it traversable.
- Clients: `tftp <server> -c get <name>` (it creates an empty file even when the transfer fails),
  or `curl -o <file> tftp://<server>/<name>`, whose exit status tells a missing file (68) from a
  server that does not answer (28).
""": """
TFTP (UDP 69) n'a ni authentification, ni liste de fichiers, ni changement de répertoire : un client
demande un fichier par son nom et le reçoit, ou reçoit une erreur. `tftpd-hpa` se configure par
`/etc/default/tftpd-hpa`, lu par son unité :

```
TFTP_USERNAME="tftp"            # le compte sous lequel tourne le serveur : il doit exister
TFTP_DIRECTORY="/srv/tftp"      # le seul répertoire qu'il sert
TFTP_ADDRESS=":69"              # l'adresse et le port sur lesquels il écoute
TFTP_OPTIONS="--secure"         # les noms demandés par les clients sont relatifs à ce répertoire, et ne peuvent pas en sortir
```

- Après une modification : `systemctl restart tftpd-hpa` ; `ss -lun` montre le port UDP sur lequel
  il écoute.
- Le serveur tourne sous un compte sans privilège : un fichier doit être **lisible par tout le
  monde** pour être servi (`chmod 644`), et les répertoires au-dessus de lui traversables.
- Clients : `tftp <serveur> -c get <nom>` (il crée un fichier vide même quand le transfert échoue),
  ou `curl -o <fichier> tftp://<serveur>/<nom>`, dont le code de sortie distingue un fichier absent
  (68) d'un serveur qui ne répond pas (28).
""",
    "Booting from the network: PXE": "Démarrer par le réseau : PXE",
    """
A PC told to boot from the network runs the PXE code of its network card, which can do two
things: DHCP and TFTP.

1. **DHCP.** The firmware asks for an address and says what it is: option 60 (vendor class)
   starts with `PXEClient`, option 93 gives its **architecture** (`0`: BIOS; `7` and `9`: UEFI
   x86-64). The offer carries, besides the address, `next-server` (the TFTP server) and
   `filename` (the file to fetch there).
2. **TFTP.** The firmware downloads that file, a *network boot program*, and runs it. A BIOS and a
   UEFI firmware cannot run the same program: the DHCP server must give each its own.
3. **iPXE.** The usual boot program is iPXE (`/usr/lib/ipxe/undionly.kpxe` for a BIOS,
   `/usr/lib/ipxe/ipxe.efi` for UEFI, on Debian). Once running, iPXE does DHCP **again**, this
   time with the **user class** `iPXE` (option 77), and it speaks HTTP. A server that answered it
   with the boot program again would make it load itself for ever: it must recognise iPXE and
   give it something else, the URL of a script.

In `dhcpd.conf` of the ISC server, inside the `subnet` block (option 93 has no name in dhcpd:
it is declared once, at the top of the file):

```
option arch code 93 = unsigned integer 16;

subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.50 192.0.2.99;
  next-server 192.0.2.1;
  if exists user-class and option user-class = "iPXE" {
    filename "http://192.0.2.1/pxe/main.ipxe";
  } elsif option arch = 00:07 or option arch = 00:09 {
    filename "ipxe.efi";
  } else {
    filename "undionly.kpxe";
  }
}
```

`dhcpd -t` checks the file, `systemctl restart isc-dhcp-server` applies it. The name given by
`filename` is relative to the directory of the TFTP server.
""": """
Un PC à qui l'on demande de démarrer par le réseau exécute le code PXE de sa carte réseau, qui sait
faire deux choses : DHCP et TFTP.

1. **DHCP.** Le micrologiciel demande une adresse et dit ce qu'il est : l'option 60 (*vendor class*)
   commence par `PXEClient`, l'option 93 donne son **architecture** (`0` : BIOS ; `7` et `9` : UEFI
   x86-64). L'offre porte, outre l'adresse, `next-server` (le serveur TFTP) et `filename` (le
   fichier à y récupérer).
2. **TFTP.** Le micrologiciel télécharge ce fichier, un *programme de démarrage par le réseau*
   (*network boot program*), et l'exécute. Un micrologiciel BIOS et un micrologiciel UEFI ne peuvent
   pas exécuter le même programme : le serveur DHCP doit donner à chacun le sien.
3. **iPXE.** Le programme de démarrage habituel est iPXE (`/usr/lib/ipxe/undionly.kpxe` pour un
   BIOS, `/usr/lib/ipxe/ipxe.efi` pour UEFI, sous Debian). Une fois lancé, iPXE fait **de nouveau**
   du DHCP, cette fois avec la **classe d'utilisateur** (*user class*) `iPXE` (option 77), et il
   parle HTTP. Un serveur qui lui répondrait de nouveau par le programme de démarrage le ferait se
   charger lui-même indéfiniment : il doit reconnaître iPXE et lui donner autre chose, l'URL d'un
   script.

Dans le `dhcpd.conf` du serveur de l'ISC, à l'intérieur du bloc `subnet` (l'option 93 n'a pas de nom
dans dhcpd : on la déclare une fois, en tête du fichier) :

```
option arch code 93 = unsigned integer 16;

subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.50 192.0.2.99;
  next-server 192.0.2.1;
  if exists user-class and option user-class = "iPXE" {
    filename "http://192.0.2.1/pxe/main.ipxe";
  } elsif option arch = 00:07 or option arch = 00:09 {
    filename "ipxe.efi";
  } else {
    filename "undionly.kpxe";
  }
}
```

`dhcpd -t` vérifie le fichier, `systemctl restart isc-dhcp-server` l'applique. Le nom donné par
`filename` est relatif au répertoire du serveur TFTP.
""",
    "iPXE scripts and the HTTP server": "Les scripts iPXE et le serveur HTTP",
    """
An iPXE script is a text file whose **first line is `#!ipxe`**; the commands that follow load a
kernel and its initial RAM disk, then start them:

```
#!ipxe
kernel http://192.0.2.1/pxe/vmlinuz console=ttyS0 root=/dev/ram0
initrd http://192.0.2.1/pxe/initrd.img
boot
```

What follows the URL of `kernel` is the kernel command line. A name without `http://` is taken
relative to the URL of the script. TFTP is slow and limited; from here on everything travels over
HTTP, served by any web server. On these machines nginx serves `/var/www/html`
(`/etc/nginx/sites-enabled/default`): a file `/var/www/html/pxe/main.ipxe` is
`http://<server>/pxe/main.ipxe`. `nginx -t` checks the configuration, `curl -I <url>` shows
whether a file is served.
""": """
Un script iPXE est un fichier texte dont la **première ligne est `#!ipxe`** ; les commandes qui
suivent chargent un noyau et son disque mémoire initial (*initial RAM disk*), puis les démarrent :

```
#!ipxe
kernel http://192.0.2.1/pxe/vmlinuz console=ttyS0 root=/dev/ram0
initrd http://192.0.2.1/pxe/initrd.img
boot
```

Ce qui suit l'URL de `kernel` est la ligne de commande du noyau. Un nom sans `http://` est pris
relativement à l'URL du script. TFTP est lent et limité ; à partir d'ici tout passe par HTTP, servi
par n'importe quel serveur web. Sur ces machines, nginx sert `/var/www/html`
(`/etc/nginx/sites-enabled/default`) : un fichier `/var/www/html/pxe/main.ipxe` est
`http://<serveur>/pxe/main.ipxe`. `nginx -t` vérifie la configuration, `curl -I <url>` montre si un
fichier est servi.
""",
    "Finding a fault": "Trouver une panne",
    """
A file service that fails is asked the same questions, in this order:

1. **Is it running, and listening where the clients look?** `systemctl status <unit>`,
   `journalctl -u <unit> -n 30` (a service that refused to start says why), `ss -lntu` (the TCP
   and UDP ports in use, with the address they are bound to).
2. **Does it accept its configuration?** `testparm -s` (Samba), `dhcpd -t` (DHCP), `nginx -t`;
   vsftpd and tftpd-hpa have no such test: their journal speaks when they start.
3. **What does the client see?** Run the client in its talkative form from another machine
   (`smbclient`, `curl -v`, `tftp` or `curl tftp://`). The step that fails and the exact message
   or code point at a layer: the network, the login, the share or directory, the file.
4. **What does the server log?** `/var/log/samba/`, `/var/log/vsftpd.log`, the journal.
5. **Which layer refuses?** The account (does it exist for this service, is it enabled, does PAM
   accept it?), the service configuration (who may connect, read only or not), then the Unix
   permissions of the directory and of the file, for the account the service really uses.

Repair the cause, not the symptom: a share opened to everyone or a server freed from its
directory "works" and leaves a hole.
""": """
À un service de fichiers qui ne fonctionne pas, on pose les mêmes questions, dans cet ordre :

1. **Tourne-t-il, et écoute-t-il là où les clients le cherchent ?** `systemctl status <unité>`,
   `journalctl -u <unité> -n 30` (un service qui a refusé de démarrer dit pourquoi), `ss -lntu` (les
   ports TCP et UDP en écoute, avec l'adresse à laquelle ils sont liés).
2. **Accepte-t-il sa configuration ?** `testparm -s` (Samba), `dhcpd -t` (DHCP), `nginx -t` ;
   vsftpd et tftpd-hpa n'ont pas de test de ce genre : c'est le journal de systemd qui parle quand
   ils démarrent.
3. **Que voit le client ?** Lancez le client dans sa forme bavarde depuis une autre machine
   (`smbclient`, `curl -v`, `tftp` ou `curl tftp://`). L'étape qui échoue et le message ou le code
   exact désignent une couche : le réseau, l'authentification, le partage ou le répertoire, le
   fichier.
4. **Que journalise le serveur ?** `/var/log/samba/`, `/var/log/vsftpd.log`, le journal de systemd.
5. **Quelle couche refuse ?** Le compte (existe-t-il pour ce service, est-il activé, PAM
   l'accepte-t-il ?), la configuration du service (qui peut se connecter, lecture seule ou non), puis
   les permissions Unix du répertoire et du fichier, pour le compte que le service utilise
   réellement.

Réparez la cause, pas le symptôme : un partage ouvert à tout le monde ou un serveur libéré de son
répertoire « fonctionne » et laisse un trou.
""",
    "Start ws1 again as at the beginning (your work on ws1 for part 2 is lost).":
        "Recommencer avec ws1 comme au début (votre travail sur ws1 pour la partie 2 est perdu).",
    "Part 1: solution (the accounts and the two shares of smb1)": "Partie 1 : solution (les comptes et les deux partages de smb1)",
    "Part 2: solution (the file fetched and sent back, the permanent mount of ws1)": "Partie 2 : solution (le fichier récupéré et renvoyé, le montage permanent de ws1)",
    "Part 3: solution (vsftpd on ftp1, the firewall of fw1)": "Partie 3 : solution (vsftpd sur ftp1, le pare-feu de fw1)",
    "Part 4: solution (TFTP, the DHCP boot options and the HTTP files of boot1)": "Partie 4 : solution (TFTP, les options de démarrage DHCP et les fichiers HTTP de boot1)",
    "Part 5: solution (the three services of fix1 repaired)": "Partie 5 : solution (les trois services de fix1 réparés)",
    "Bonus: solution (vault1 hardened)": "Bonus : solution (vault1 durci)",
    "Reference solution: every part and the bonus.": "Solution de référence : toutes les parties et le bonus.",
    """
**Samba.** The share lets `{user}` write, the directory does not: `ls -ld {dir}` shows that it belongs to
root with the mode `755`, and Samba opens the files as the Unix account of the session.

```
chown {user} {dir}
chmod 770 {dir}
```
""": """
**Samba.** Le partage laisse `{user}` écrire, le répertoire non : `ls -ld {dir}` montre qu'il appartient
à root avec le mode `755`, et Samba ouvre les fichiers sous le compte Unix de la session.

```
chown {user} {dir}
chmod 770 {dir}
```
""",
    """
**Samba.** `/etc/samba/smb.conf` says `read only = yes` in `[{share}]`: nobody writes there. It is the
default, so `testparm -s` does not print it: the sign is that the share has no `read only = No`
there, and `testparm -s --section-name={share} --parameter-name='read only'` answers `Yes`.

```
sed -i 's/read only = yes/read only = no/' /etc/samba/smb.conf
systemctl restart smbd
```
""": """
**Samba.** `/etc/samba/smb.conf` dit `read only = yes` dans `[{share}]` : personne n'y écrit. C'est la
valeur par défaut, donc `testparm -s` ne l'affiche pas : le signe est que le partage n'y a pas de
`read only = No`, et que `testparm -s --section-name={share} --parameter-name='read only'` répond `Yes`.

```
sed -i 's/read only = yes/read only = no/' /etc/samba/smb.conf
systemctl restart smbd
```
""",
    """
**Samba.** `pdbedit -L -v {user}` shows the flag `D` in *Account Flags*: the account is disabled for
SMB, although its Unix account is fine.

```
smbpasswd -e {user}
```
""": """
**Samba.** `pdbedit -L -v {user}` montre le drapeau `D` dans *Account Flags* : le compte est désactivé
pour SMB, alors que son compte Unix est en ordre.

```
smbpasswd -e {user}
```
""",
    """
**Samba.** `testparm -s` shows `valid users = {typo}` in `[{share}]`: a misspelt name, so `{user}`
is refused when it enters the share.

```
sed -i 's/valid users = {typo}/valid users = {user}/' /etc/samba/smb.conf
systemctl restart smbd
```
""": """
**Samba.** `testparm -s` montre `valid users = {typo}` dans `[{share}]` : un nom mal orthographié, donc
`{user}` est refusé quand il entre dans le partage.

```
sed -i 's/valid users = {typo}/valid users = {user}/' /etc/samba/smb.conf
systemctl restart smbd
```
""",
    """
**FTP.** `getent passwd {user}` shows the shell `/usr/sbin/nologin`, which is not in `/etc/shells`: the
PAM configuration of vsftpd (`/etc/pam.d/vsftpd`, module `pam_shells`) refuses the login with `530`.

```
usermod -s /bin/bash {user}
```
""": """
**FTP.** `getent passwd {user}` montre le shell `/usr/sbin/nologin`, qui n'est pas dans `/etc/shells` :
la configuration PAM de vsftpd (`/etc/pam.d/vsftpd`, module `pam_shells`) refuse l'authentification
avec `530`.

```
usermod -s /bin/bash {user}
```
""",
    """
**FTP.** `{user}` is listed in `/etc/ftpusers`, the accounts that PAM refuses for FTP
(`/etc/pam.d/vsftpd`, module `pam_listfile`): the login gets `530`.

```
sed -i '/^{user}$/d' /etc/ftpusers
```
""": """
**FTP.** `{user}` figure dans `/etc/ftpusers`, la liste des comptes que PAM refuse pour FTP
(`/etc/pam.d/vsftpd`, module `pam_listfile`) : l'authentification reçoit `530`.

```
sed -i '/^{user}$/d' /etc/ftpusers
```
""",
    """
**FTP.** The password is accepted, then the server answers `500 OOPS: vsftpd: refusing to run with
writable root inside chroot()`: the home of `{user}` is writable by its owner, which vsftpd refuses
for a jail. The uploads go to `{updir}`, the home itself needs no write permission.

```
chmod a-w {home}
```
""": """
**FTP.** Le mot de passe est accepté, puis le serveur répond
`500 OOPS: vsftpd: refusing to run with writable root inside chroot()` : le répertoire personnel de
`{user}` est accessible en écriture à son propriétaire, ce que vsftpd refuse pour une prison. Les
fichiers envoyés vont dans `{updir}`, le répertoire personnel lui-même n'a pas besoin de permission
d'écriture.

```
chmod a-w {home}
```
""",
    """
**FTP.** The login works and the upload gets `550 Permission denied`: `/etc/vsftpd.conf` says
`write_enable=NO`, which refuses every command that changes a file.

```
sed -i 's/^write_enable=NO/write_enable=YES/' /etc/vsftpd.conf
systemctl restart vsftpd
```
""": """
**FTP.** L'authentification réussit et l'envoi reçoit `550 Permission denied` : `/etc/vsftpd.conf` dit
`write_enable=NO`, ce qui refuse toute commande qui modifie un fichier.

```
sed -i 's/^write_enable=NO/write_enable=YES/' /etc/vsftpd.conf
systemctl restart vsftpd
```
""",
    """
**TFTP.** The server answers *File not found*: `/etc/default/tftpd-hpa` says
`TFTP_DIRECTORY="/srv/tftp"`, and the file is in `{root}`.

```
sed -i 's|^TFTP_DIRECTORY=.*|TFTP_DIRECTORY="{root}"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""": """
**TFTP.** Le serveur répond *File not found* : `/etc/default/tftpd-hpa` dit
`TFTP_DIRECTORY="/srv/tftp"`, et le fichier est dans `{root}`.

```
sed -i 's|^TFTP_DIRECTORY=.*|TFTP_DIRECTORY="{root}"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""",
    """
**TFTP.** The server answers *Permission denied*: `ls -l {path}` shows the mode `600` and the owner
root, and the server reads the files as the account `tftp`.

```
chmod 644 {path}
```
""": """
**TFTP.** Le serveur répond *Permission denied* : `ls -l {path}` montre le mode `600` et le
propriétaire root, et le serveur lit les fichiers sous le compte `tftp`.

```
chmod 644 {path}
```
""",
    """
**TFTP.** No answer at all: `ss -lun` shows the server on the UDP port {port}, because
`/etc/default/tftpd-hpa` says `TFTP_ADDRESS=":{port}"`. The clients ask port 69.

```
sed -i 's|^TFTP_ADDRESS=.*|TFTP_ADDRESS=":69"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""": """
**TFTP.** Aucune réponse : `ss -lun` montre le serveur sur le port UDP {port}, parce que
`/etc/default/tftpd-hpa` dit `TFTP_ADDRESS=":{port}"`. Les clients s'adressent au port 69.

```
sed -i 's|^TFTP_ADDRESS=.*|TFTP_ADDRESS=":69"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""",
    """
**TFTP.** No answer at all: `systemctl status tftpd-hpa` shows that the service failed.
`/etc/default/tftpd-hpa` says `TFTP_USERNAME="{wrong}"`, an account that does not exist
(`getent passwd {wrong}`); the account of the package is `tftp`.

```
sed -i 's|^TFTP_USERNAME=.*|TFTP_USERNAME="tftp"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""": """
**TFTP.** Aucune réponse : `systemctl status tftpd-hpa` montre que le service a échoué.
`/etc/default/tftpd-hpa` dit `TFTP_USERNAME="{wrong}"`, un compte qui n'existe pas
(`getent passwd {wrong}`) ; le compte du paquet est `tftp`.

```
sed -i 's|^TFTP_USERNAME=.*|TFTP_USERNAME="tftp"|' /etc/default/tftpd-hpa
systemctl restart tftpd-hpa
```
""",
    "How the lab works": "Fonctionnement du TP",
    """
Read the **Informations** tab for the theory: each part names the sections it needs. The machines of
your instance:

| machine | address | what it is | part |
|---------|---------|------------|------|
| `smb1` | {smb1} | a Samba server to configure | 1 |
| `nas` | {nas} | a Samba server that works (it has no terminal) | 2 |
| `ws1` | {ws1}, {ws1_boot} | a Linux client, and your test client for every part | 2 |
| `fw1` | {fw_office}, {fw_dmz} | the router and firewall in front of `ftp1` | 3 |
| `ftp1` | {ftp1} | an FTP server to configure | 3 |
| `boot1` | {boot1} | the boot server of the network {bootnet} | 4 |
| `fix1` | {fix1} | three services to repair | 5 |
| `vault1` | {vault1} | a Samba server to harden | bonus |

- The parts are independent: do them in any order. Each is configured on its own machine.
- `ws1` knows every server by its name (`/etc/hosts`) and has the clients: `smbclient`, `mount.cifs`,
  `curl`, `lftp`, `tftp`, `tcpdump`. It is on the office network {office} and on the boot network.
- `ws1` is a small Debian system with a **kernel of its own**: you may `reboot` it, and its terminal comes
  back by itself after some ten seconds. If it is beyond repair, the state *Start ws1 again as at the
  beginning* gives you a new one.
- Nothing is typed in this tab: the evaluation connects to your servers from a client of its own, as
  each account, and looks at what really happens. A refusal only counts together with the access it
  protects. The evaluation writes a few files named `sre-check-...` and removes them.
- A service must still be there after a reboot: enable it (`systemctl enable --now`), and write the
  settings in the configuration files.
""": """
Lisez l'onglet **Informations** pour la théorie : chaque partie nomme les sections dont elle a
besoin. Les machines de votre instance :

| machine | adresse | ce que c'est | partie |
|---------|---------|------------|------|
| `smb1` | {smb1} | un serveur Samba à configurer | 1 |
| `nas` | {nas} | un serveur Samba qui fonctionne (il n'a pas de terminal) | 2 |
| `ws1` | {ws1}, {ws1_boot} | un client Linux, et votre client de test pour toutes les parties | 2 |
| `fw1` | {fw_office}, {fw_dmz} | le routeur et pare-feu devant `ftp1` | 3 |
| `ftp1` | {ftp1} | un serveur FTP à configurer | 3 |
| `boot1` | {boot1} | le serveur de démarrage du réseau {bootnet} | 4 |
| `fix1` | {fix1} | trois services à réparer | 5 |
| `vault1` | {vault1} | un serveur Samba à durcir | bonus |

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Chacune se configure sur
  sa propre machine.
- `ws1` connaît chaque serveur par son nom (`/etc/hosts`) et dispose des clients : `smbclient`,
  `mount.cifs`, `curl`, `lftp`, `tftp`, `tcpdump`. `ws1` est sur le réseau de bureau {office} et sur
  le réseau de démarrage.
- `ws1` est un petit système Debian avec un **noyau à lui** : vous pouvez le redémarrer (`reboot`), et son
  terminal revient tout seul au bout d'une dizaine de secondes. S'il n'est plus réparable, l'état
  *Recommencer avec ws1 comme au début* vous en donne un neuf.
- Rien n'est à saisir dans cet onglet : l'évaluation se connecte à vos serveurs depuis un client à
  elle, sous chaque compte, et regarde ce qui se passe réellement. Un refus ne compte qu'avec l'accès
  qu'il protège. L'évaluation écrit quelques fichiers nommés `sre-check-...` et les supprime.
- Un service doit encore être là après un redémarrage : activez-le (`systemctl enable --now`), et
  écrivez les réglages dans les fichiers de configuration.
""",
    """
**For the instructor.** The states `solve_part1` ... `solve_part5`, `solve_bonus` and `final` apply the
solutions. A hidden machine, `probe` (on the office and on the boot networks), plays the clients:
smbclient sessions as each account, curl transfers whose FTP dialogue is read, a fake PXE client
(`lib/pxe_probe.py`, the same program as `pxe-boot-test` on `ws1`), and a capture of its own SMB
traffic for the bonus. `nas` has no terminal because its `smb.conf` would be the answer of part 1.
`ws1` is the guest of a User Mode Linux kernel (`lib/uml.py`): `mount.cifs` does not work in a rootless
machine, and the lab runs with every engine. Its state `restart_ws1` is the only one the students may apply.
""": """
**Pour l'enseignant.** Les états `solve_part1` ... `solve_part5`, `solve_bonus` et `final` appliquent
les solutions. Une machine cachée, `probe` (sur le réseau de bureau et sur le réseau de démarrage),
joue les clients : des sessions smbclient sous chaque compte, des transferts curl dont le dialogue FTP
est lu, un faux client PXE (`lib/pxe_probe.py`, le même programme que `pxe-boot-test` sur `ws1`), et
une capture de son propre trafic SMB pour le bonus. `nas` n'a pas de terminal parce que son `smb.conf`
serait la réponse de la partie 1. `ws1` est l'invité d'un noyau User Mode Linux (`lib/uml.py`) :
`mount.cifs` ne fonctionne pas dans une machine rootless, et le TP tourne avec tous les moteurs. Son état
`restart_ws1` est le seul que les étudiants peuvent appliquer.
""",
    "Part 1 - Samba: accounts and shares": "Partie 1 - Samba : comptes et partages",
    "A Samba server for a team": "Un serveur Samba pour une équipe",
    """
`smb1` ({ip}) is a fresh machine: Samba is installed, nothing is configured and `smbd` does not run.
Make it the file server of a small team.

**Accounts.** Create the Unix group `{group}` and three accounts, with these SMB passwords:

| account | member of `{group}` | SMB password |
|---------|---------------------|--------------|
| `{m1}` | yes | `{p1}` |
| `{m2}` | yes | `{p2}` |
| `{out}` | no | `{p3}` |

**Share `{team}`**, directory `{team_dir}`: only the members of `{group}` connect to it, and they read
and write. Whatever a member creates there belongs to the group `{group}`; a new file has the mode
`{fmode}` (`{fsym}`), a new directory the mode `{dmode}` (`{dsym}`).

**Share `{public}`**, directory `{public_dir}`: anyone reads it without an account (as a guest); `{m1}`
is the only account that writes there.

`smbd` must run now and start at every boot.

Test from `ws1`: `smbclient -L //smb1 -U {m1}`, then a session in each share as each account, and as
a guest (`-N`). Sections @@ref:smb-server@@, @@ref:smb-access@@ and @@ref:smb-client@@.
""": """
`smb1` ({ip}) est une machine neuve : Samba est installé, rien n'est configuré et `smbd` ne tourne pas.
Faites-en le serveur de fichiers d'une petite équipe.

**Comptes.** Créez le groupe Unix `{group}` et trois comptes, avec ces mots de passe SMB :

| compte | membre de `{group}` | mot de passe SMB |
|---------|---------------------|--------------|
| `{m1}` | oui | `{p1}` |
| `{m2}` | oui | `{p2}` |
| `{out}` | non | `{p3}` |

**Partage `{team}`**, répertoire `{team_dir}` : seuls les membres de `{group}` s'y connectent, et ils y
lisent et y écrivent. Tout ce qu'un membre y crée appartient au groupe `{group}` ; un nouveau fichier
a le mode `{fmode}` (`{fsym}`), un nouveau répertoire le mode `{dmode}` (`{dsym}`).

**Partage `{public}`**, répertoire `{public_dir}` : n'importe qui le lit sans compte (en invité) ;
`{m1}` est le seul compte qui y écrit.

`smbd` doit tourner dès maintenant et démarrer à chaque démarrage de la machine.

Testez depuis `ws1` : `smbclient -L //smb1 -U {m1}`, puis une session dans chaque partage sous chaque
compte, et en invité (`-N`). Sections @@ref:smb-server@@, @@ref:smb-access@@ et @@ref:smb-client@@.
""",
    """
**Hint 1.** The accounts (a Unix account, then `smbpasswd -a`) are in section @@ref:smb-server@@. Each
sentence of the statement is one parameter of the table of section @@ref:smb-access@@, or a
permission of the directory. `testparm -s` tells what Samba understood of your file.
""": """
**Indice 1.** Les comptes (un compte Unix, puis `smbpasswd -a`) sont dans la section
@@ref:smb-server@@. Chaque phrase de l'énoncé correspond à un paramètre du tableau de la section
@@ref:smb-access@@, ou à une permission du répertoire. `testparm -s` dit ce que Samba a compris de
votre fichier.
""",
    """
**Hint 2.**

- Work in this order: the group, the accounts and their SMB passwords (`pdbedit -L` lists them), the
  two directories with their owner, group and mode, the two sections of `/etc/samba/smb.conf`,
  `testparm -s`, then `systemctl enable --now smbd` (`systemctl restart smbd` after a later change).
- The Unix permissions apply as well: the members can only write in `{team_dir}` if its group is
  `{group}` and the group may write there; `{m1}` can only write in `{public_dir}` if it owns it. The
  others must still be able to read and enter `{public_dir}`.
- A share is read only unless it says otherwise. "One account writes, everyone reads" is a read-only
  share with a `write list`.
- `create mask` and `directory mask` are the modes of the statement; `force group` gives the group.
- Check every case from `ws1`: `put` a file as `{m1}` in `{team}`, `get` it as `{m2}`, try as `{out}`
  and with `-N`; on `smb1`, `ls -l {team_dir}` shows the owner, the group and the mode of what was
  created.
""": """
**Indice 2.**

- Travaillez dans cet ordre : le groupe, les comptes et leurs mots de passe SMB (`pdbedit -L` les
  liste), les deux répertoires avec leur propriétaire, leur groupe et leur mode, les deux sections de
  `/etc/samba/smb.conf`, `testparm -s`, puis `systemctl enable --now smbd` (`systemctl restart smbd`
  après une modification ultérieure).
- Les permissions Unix s'appliquent aussi : les membres ne peuvent écrire dans `{team_dir}` que si son
  groupe est `{group}` et que le groupe peut y écrire ; `{m1}` ne peut écrire dans `{public_dir}` que
  s'il en est propriétaire. Les autres doivent tout de même pouvoir lire `{public_dir}` et y entrer.
- Un partage est en lecture seule sauf s'il dit le contraire. « Un seul compte écrit, tout le monde
  lit » est un partage en lecture seule avec une `write list`.
- `create mask` et `directory mask` sont les modes de l'énoncé ; `force group` donne le groupe.
- Vérifiez chaque cas depuis `ws1` : envoyez un fichier (`put`) en tant que `{m1}` dans `{team}`,
  récupérez-le (`get`) en tant que `{m2}`, essayez en tant que `{out}` et avec `-N` ; sur `smb1`,
  `ls -l {team_dir}` montre le propriétaire, le groupe et le mode de ce qui a été créé.
""",
    """
**Hint 3.** On `smb1`, the group and the accounts first: `groupadd {group}`, `useradd -m <name>` for
each of the three accounts, `usermod -aG {group} <name>` for the two members, then
`smbpasswd -a <name>` for each of the three. The directories:

```
{directories}
```

and, at the end of `/etc/samba/smb.conf`:

```
{blocks}
```

Then `testparm -s` and `systemctl enable --now smbd`.
""": """
**Indice 3.** Sur `smb1`, d'abord le groupe et les comptes : `groupadd {group}`, `useradd -m <nom>` pour
chacun des trois comptes, `usermod -aG {group} <nom>` pour les deux membres, puis
`smbpasswd -a <nom>` pour chacun des trois. Les répertoires :

```
{directories}
```

et, à la fin de `/etc/samba/smb.conf` :

```
{blocks}
```

Puis `testparm -s` et `systemctl enable --now smbd`.
""",
    """
**Solution.** On `smb1`:

```
{script}
```

`force group` gives the group whatever the primary group of the member; the setgid bit of the
directory (`2770`) would do the same without it. The evaluation writes as `{m1}` and `{m2}`, reads the
file of one as the other, tries as `{out}` and as a guest, then reads on `smb1` the owner, the group
and the mode of what `{m1}` created (the setgid bit of a new directory is ignored).
""": """
**Solution.** Sur `smb1` :

```
{script}
```

`force group` donne le groupe quel que soit le groupe principal du membre ; le bit setgid du
répertoire (`2770`) ferait la même chose sans lui. L'évaluation écrit en tant que `{m1}` et `{m2}`, lit
le fichier de l'un sous le compte de l'autre, essaie en tant que `{out}` et en invité, puis lit sur
`smb1` le propriétaire, le groupe et le mode de ce que `{m1}` a créé (le bit setgid d'un nouveau
répertoire est ignoré).
""",
    "smb1: the three SMB accounts exist and a member lists both shares": "smb1 : les trois comptes SMB existent et un membre liste les deux partages",
    "smb1: both members write in the team share and one reads the file "
                                              "of the other": "smb1 : les deux membres écrivent dans le partage d'équipe et l'un lit le fichier de l'autre",
    "smb1: the team share refuses the account outside the group and a "
                                              "guest (counted once a member gets in)": "smb1 : le partage d'équipe refuse le compte hors du groupe et un invité (compté une fois qu'un membre y entre)",
    "smb1: what a member creates has the group and the modes asked": "smb1 : ce qu'un membre crée a le groupe et les modes demandés",
    "smb1: a guest reads a file of the public share": "smb1 : un invité lit un fichier du partage public",
    "smb1: one account writes in the public share, the other member and "
                                              "a guest cannot": "smb1 : un seul compte écrit dans le partage public, l'autre membre et un invité ne le peuvent pas",
    "smb1: smbd runs and is enabled at boot": "smb1 : smbd tourne et est activé au démarrage",
    "Part 2 - The SMB clients": "Partie 2 - Les clients SMB",
    "smbclient and a permanent mount": "smbclient et un montage permanent",
    """
`nas` ({ip}) is a file server that already works; you cannot open a terminal on it. Your account
there is `{user}`, password `{password}`. Everything is done on **`ws1`**.

1. Among the shares of `nas`, one has the comment **{comment}**. Fetch its file `{file}` into
   `/root/{file}` on `ws1`.
2. Send that file, unchanged, into the share `{inbox}` of `nas`, under the name `{upload}`.
3. Mount the share `{work}` of `nas` on `{mount_point}`, **permanently**: one line of `/etc/fstab`,
   which `mount -a` mounts. In the mount, everything belongs to the local account `{local}` (user and
   group), files with the mode `{fmode}` and directories with the mode `{dmode}`. The password is not
   in `/etc/fstab`: it is in a credentials file that only root can read.

Then prove that the mount is permanent: `reboot` `ws1`, and the share must be mounted again without you.

Sections @@ref:smb-client@@ and @@ref:cifs-mount@@.
""": """
`nas` ({ip}) est un serveur de fichiers qui fonctionne déjà ; vous ne pouvez pas y ouvrir de terminal.
Votre compte y est `{user}`, mot de passe `{password}`. Tout se fait sur **`ws1`**.

1. Parmi les partages de `nas`, l'un a le commentaire **{comment}**. Récupérez son fichier `{file}`
   dans `/root/{file}` sur `ws1`.
2. Envoyez ce fichier, sans le modifier, dans le partage `{inbox}` de `nas`, sous le nom `{upload}`.
3. Montez le partage `{work}` de `nas` sur `{mount_point}`, **de façon permanente** : une ligne de
   `/etc/fstab`, que `mount -a` monte. Dans le montage, tout appartient au compte local `{local}`
   (utilisateur et groupe), les fichiers avec le mode `{fmode}` et les répertoires avec le mode
   `{dmode}`. Le mot de passe n'est pas dans `/etc/fstab` : il est dans un fichier d'identifiants que
   seul root peut lire.

Prouvez ensuite que le montage est permanent : redémarrez `ws1` (`reboot`), et le partage doit être de
nouveau monté sans vous.

Sections @@ref:smb-client@@ et @@ref:cifs-mount@@.
""",
    """
**Hint 1.** The list of the shares of a server, with their comments, and the commands `get` and `put`
are in section @@ref:smb-client@@. The mount options that give the files a local owner and modes, the
credentials file and the `/etc/fstab` line are in section @@ref:cifs-mount@@.
""": """
**Indice 1.** La liste des partages d'un serveur, avec leurs commentaires, et les commandes `get` et
`put` sont dans la section @@ref:smb-client@@. Les options de montage qui donnent aux fichiers un
propriétaire local et des modes, le fichier d'identifiants et la ligne de `/etc/fstab` sont dans la
section @@ref:cifs-mount@@.
""",
    """
**Hint 2.**

- `smbclient -L //nas -U {user}` lists the shares: read the *Comment* column, not the names.
- `get` and `put` take two names, the source then the destination: `get {file} /root/{file}`, and
  `put /root/{file} {upload}` in a session on `{inbox}`.
- The mount: create the mount point and the credentials file (`chmod 600`), write the line in
  `/etc/fstab`, then `mount -a`. Its options are separated by commas, without any space.
- `findmnt -t cifs` shows what is mounted and with which options. `ls -ln {mount_point}` must show the
  uid and the gid of `{local}` (`id {local}`).
- Final test: `su {local} -c 'touch {mount_point}/try.txt'` must work, and
  `smbclient //nas/{work} -U {user} -c ls` must show the file.
- After a `reboot`, `findmnt -t cifs` must show the mount again. If it does not, run `mount -a`: its
  message says what is wrong in the line.
""": """
**Indice 2.**

- `smbclient -L //nas -U {user}` liste les partages : lisez la colonne *Comment*, pas les noms.
- `get` et `put` prennent deux noms, la source puis la destination : `get {file} /root/{file}`, et
  `put /root/{file} {upload}` dans une session sur `{inbox}`.
- Le montage : créez le point de montage et le fichier d'identifiants (`chmod 600`), écrivez la ligne
  dans `/etc/fstab`, puis `mount -a`. Ses options sont séparées par des virgules, sans aucun espace.
- `findmnt -t cifs` montre ce qui est monté et avec quelles options. `ls -ln {mount_point}` doit
  montrer l'uid et le gid de `{local}` (`id {local}`).
- Test final : `su {local} -c 'touch {mount_point}/try.txt'` doit réussir, et
  `smbclient //nas/{work} -U {user} -c ls` doit montrer le fichier.
- Après un `reboot`, `findmnt -t cifs` doit montrer de nouveau le montage. Sinon, lancez `mount -a` : son
  message dit ce qui ne va pas dans la ligne.
""",
    """
**Hint 3.** The share to find is `{volume}`:

```
smbclient //nas/{volume} -U '{user}%{password}' -c 'get {file} /root/{file}'
smbclient //nas/{inbox} -U '{user}%{password}' -c 'put /root/{file} {upload}'
```

The credentials file, for example `{credentials}` (mode `600`):

```
username={user}
password={password}
```

and the line of `/etc/fstab`:

```
{line}
```

Then `mkdir -p {mount_point}` and `mount -a`.
""": """
**Indice 3.** Le partage à trouver est `{volume}` :

```
smbclient //nas/{volume} -U '{user}%{password}' -c 'get {file} /root/{file}'
smbclient //nas/{inbox} -U '{user}%{password}' -c 'put /root/{file} {upload}'
```

Le fichier d'identifiants, par exemple `{credentials}` (mode `600`) :

```
username={user}
password={password}
```

et la ligne de `/etc/fstab` :

```
{line}
```

Puis `mkdir -p {mount_point}` et `mount -a`.
""",
    """
**Solution.** On `ws1`:

```
{script}
```

The evaluation compares `/root/{file}` and the file received by `nas` with the content of the share
`{volume}`, reads `findmnt` and `/etc/fstab`, checks that the credentials file named there belongs to
root and is closed to the others, then writes a file through the mount as `{local}` and reads it on
`nas`.
""": """
**Solution.** Sur `ws1` :

```
{script}
```

L'évaluation compare `/root/{file}` et le fichier reçu par `nas` avec le contenu du partage
`{volume}`, lit `findmnt` et `/etc/fstab`, vérifie que le fichier d'identifiants qui y est nommé
appartient à root et est fermé aux autres, puis écrit un fichier à travers le montage en tant que
`{local}` et le lit sur `nas`.
""",
    "ws1: the file of the share found by its comment is in /root": "ws1 : le fichier du partage trouvé par son commentaire est dans /root",
    "nas: the file was received, unchanged, under the name asked": "nas : le fichier a été reçu, inchangé, sous le nom demandé",
    "ws1: the share is mounted on the mount point": "ws1 : le partage est monté sur le point de montage",
    "ws1: /etc/fstab holds the mount with its owner, its modes and a "
                                              "credentials file, without any password": "ws1 : /etc/fstab contient le montage avec son propriétaire, ses modes et un fichier d'identifiants, sans aucun mot de passe",
    "ws1: the credentials file belongs to root and nobody else reads it": "ws1 : le fichier d'identifiants appartient à root et personne d'autre ne le lit",
    "ws1: the mounted files belong to the local account with the modes "
                                              "asked, and what it writes reaches nas": "ws1 : les fichiers montés appartiennent au compte local avec les modes demandés, et ce qu'il écrit arrive sur nas",
    "Part 3 - FTP, TLS and the firewall": "Partie 3 - FTP, TLS et le pare-feu",
    "FTPS behind a stateful firewall": "FTPS derrière un pare-feu à états",
    """
`ftp1` ({ip}) is in the DMZ, behind the router `fw1`. The nftables rules of `fw1`
(`/etc/nftables.conf`) let through, towards `ftp1`, the port 21 and nothing else. vsftpd is installed
on `ftp1` and does not run. The account `{user}` (password `{password}`) exists there: its home holds
`{welcome}` and a directory `{updir}` for what it uploads. A certificate for the name **{name}** is
ready on `ftp1`: `{cert}` and its key `{key}`. `ws1` knows that name and has the certificate of the
authority: `{ca}`.

**On `ftp1`**, configure vsftpd, running now and at every boot:

- `{user}` logs in **inside TLS only** (explicit FTPS, with the certificate above) and its transfers
  are encrypted; in clear, its login is refused;
- `{user}` is locked in its home directory, and uploads into `{updir}`;
- the passive data ports are taken between **{pmin}** and **{pmax}**;
- anonymous users, in clear, download what is in `{anon_root}` (`{anon_file}` is there) and cannot
  write anything.

**On `fw1`**, complete `/etc/nftables.conf` (and load it: `nft -f /etc/nftables.conf`) so that, with
nothing else opened:

- FTPS transfers in passive mode cross the firewall;
- cleartext transfers in **active** mode cross it too, thanks to the FTP helper of conntrack.

Test from `ws1`:

```
curl -v --ssl-reqd --cacert {ca} -u {user}:{password} ftp://{name}/
curl -v -P - ftp://{name}/{anon_file}
```

Sections @@ref:ftp-protocol@@, @@ref:vsftpd@@, @@ref:ftps@@ and @@ref:ftp-firewall@@.
""": """
`ftp1` ({ip}) est dans la DMZ, derrière le routeur `fw1`. Les règles nftables de `fw1`
(`/etc/nftables.conf`) laissent passer, vers `ftp1`, le port 21 et rien d'autre. vsftpd est installé
sur `ftp1` et ne tourne pas. Le compte `{user}` (mot de passe `{password}`) y existe : son répertoire
personnel contient `{welcome}` et un répertoire `{updir}` pour ce qu'il envoie. Un certificat pour le
nom **{name}** est prêt sur `ftp1` : `{cert}` et sa clé `{key}`. `ws1` connaît ce nom et possède le
certificat de l'autorité : `{ca}`.

**Sur `ftp1`**, configurez vsftpd, qui doit tourner dès maintenant et à chaque démarrage :

- `{user}` ne s'authentifie **que dans TLS** (FTPS explicite, avec le certificat ci-dessus) et ses
  transferts sont chiffrés ; en clair, son authentification est refusée ;
- `{user}` est enfermé dans son répertoire personnel, et envoie ses fichiers dans `{updir}` ;
- les ports de données passifs sont pris entre **{pmin}** et **{pmax}** ;
- les utilisateurs anonymes, en clair, téléchargent ce qui est dans `{anon_root}` (`{anon_file}` s'y
  trouve) et ne peuvent rien écrire.

**Sur `fw1`**, complétez `/etc/nftables.conf` (et chargez-le : `nft -f /etc/nftables.conf`) pour que,
sans rien ouvrir d'autre :

- les transferts FTPS en mode passif traversent le pare-feu ;
- les transferts en clair en mode **actif** le traversent aussi, grâce à l'assistant FTP du suivi de
  connexion (conntrack).

Testez depuis `ws1` :

```
curl -v --ssl-reqd --cacert {ca} -u {user}:{password} ftp://{name}/
curl -v -P - ftp://{name}/{anon_file}
```

Sections @@ref:ftp-protocol@@, @@ref:vsftpd@@, @@ref:ftps@@ et @@ref:ftp-firewall@@.
""",
    """
**Hint 1.** The options of vsftpd are in sections @@ref:vsftpd@@ (accounts, jail, anonymous users,
passive ports) and @@ref:ftps@@ (TLS). Why a transfer needs more than port 21, and the two answers of
a firewall, are in sections @@ref:ftp-protocol@@ and @@ref:ftp-firewall@@.
""": """
**Indice 1.** Les options de vsftpd sont dans les sections @@ref:vsftpd@@ (comptes, prison chroot,
utilisateurs anonymes, ports passifs) et @@ref:ftps@@ (TLS). Pourquoi un transfert a besoin de plus
que le port 21, et les deux réponses d'un pare-feu, sont dans les sections @@ref:ftp-protocol@@ et
@@ref:ftp-firewall@@.
""",
    """
**Hint 2.**

- Start with `ftp1`, and test it from `fw1` itself, which is on the same network as `ftp1`
  ({ip}): no firewall rule is in the way there. Then do `fw1` and test from `ws1`.
- In `/etc/vsftpd.conf` there is no space around `=`. A server that does not start says why:
  `journalctl -u vsftpd -n 20`. After each change: `systemctl restart vsftpd`.
- Debian's file listens on IPv6 (`listen_ipv6=YES`); a stand-alone IPv4 server is `listen=YES` with
  `listen_ipv6=NO`.
- With the jail, vsftpd refuses a home directory that its owner can write (`500 OOPS`): look at
  `ls -ld {home}`. The uploads go into `{updir}`.
- Anonymous sessions stay in clear while the accounts are forced into TLS: that is `allow_anon_ssl`
  and the two `force_local_..._ssl` options.
- On `fw1`: the passive range is one rule of the chain `forward`. The helper is an object of the
  table (`ct helper`) plus a rule that assigns it to the connections to port 21, in a chain hooked
  on `prerouting`; the rule `ct state established,related accept` that is already there then lets
  the announced data connections through.
- Keep the first lines of `/etc/nftables.conf` (`table inet filter`, `delete table inet filter`): each
  `nft -f` then replaces that table and nothing else. Do not write `flush ruleset`: `fw1` holds
  another table, which is not part of the exercise (`nft list ruleset` shows both).
- `curl -v` shows which step fails: the login (`530`), the passive port announced (`229`), then the
  data connection (a timeout there is the firewall).
""": """
**Indice 2.**

- Commencez par `ftp1`, et testez-le depuis `fw1` lui-même, qui est sur le même réseau que `ftp1`
  ({ip}) : aucune règle de pare-feu ne s'y interpose. Faites ensuite `fw1` et testez depuis `ws1`.
- Dans `/etc/vsftpd.conf`, il n'y a pas d'espace autour de `=`. Un serveur qui ne démarre pas dit
  pourquoi : `journalctl -u vsftpd -n 20`. Après chaque modification : `systemctl restart vsftpd`.
- Le fichier de Debian écoute en IPv6 (`listen_ipv6=YES`) ; un serveur IPv4 autonome, c'est
  `listen=YES` avec `listen_ipv6=NO`.
- Avec la prison, vsftpd refuse un répertoire personnel où son propriétaire peut écrire
  (`500 OOPS`) : regardez `ls -ld {home}`. Les fichiers envoyés vont dans `{updir}`.
- Les sessions anonymes restent en clair alors que les comptes sont contraints à TLS : c'est
  `allow_anon_ssl` et les deux options `force_local_..._ssl`.
- Sur `fw1` : la plage de ports passifs est une règle de la chaîne `forward`. L'assistant est un
  objet de la table (`ct helper`) plus une règle qui l'affecte aux connexions vers le port 21, dans
  une chaîne accrochée à `prerouting` ; la règle `ct state established,related accept`, qui est déjà
  là, laisse alors passer les connexions de données annoncées.
- Gardez les premières lignes de `/etc/nftables.conf` (`table inet filter`,
  `delete table inet filter`) : chaque `nft -f` remplace alors cette table et rien d'autre. N'écrivez
  pas `flush ruleset` : `fw1` contient une autre table, qui ne fait pas partie de l'exercice
  (`nft list ruleset` montre les deux).
- `curl -v` montre quelle étape échoue : l'authentification (`530`), le port passif annoncé (`229`),
  puis la connexion de données (un délai dépassé à cet endroit, c'est le pare-feu).
""",
    """
**Hint 3.** On `ftp1`, `chmod a-w {home}`, and these lines in `/etc/vsftpd.conf` (replace those of
the same name; `listen=YES` and `listen_ipv6=NO` too):

```
{options}
```

Then `systemctl enable --now vsftpd`. On `fw1`, inside `table inet filter` of `/etc/nftables.conf`
(the two new objects, and one more rule at the end of the chain `forward`):

```
{block}
```

Then `nft -f /etc/nftables.conf`.
""": """
**Indice 3.** Sur `ftp1`, `chmod a-w {home}`, et ces lignes dans `/etc/vsftpd.conf` (remplacez celles
du même nom ; `listen=YES` et `listen_ipv6=NO` aussi) :

```
{options}
```

Puis `systemctl enable --now vsftpd`. Sur `fw1`, à l'intérieur de `table inet filter` de
`/etc/nftables.conf` (les deux nouveaux objets, et une règle de plus à la fin de la chaîne
`forward`) :

```
{block}
```

Puis `nft -f /etc/nftables.conf`.
""",
    """
**Solution.** On `ftp1`:

```
{ftp_script}
```

On `fw1`:

```
{fw_script}
```

What only needs `ftp1` is measured on the control connection, which the given firewall lets through
(the TLS login with the name and the authority checked, the refusal in clear, the jail, the upload
directory, the passive ports announced, the anonymous session). What needs `fw1` is a real FTPS
upload and download in passive mode, with two ports outside the range that must stay dropped, then a
cleartext download in active mode, with a connection coming from port 20 of `ftp1` that no transfer
announced and that must stay dropped (a rule accepting by source port fails there).
""": """
**Solution.** Sur `ftp1` :

```
{ftp_script}
```

Sur `fw1` :

```
{fw_script}
```

Ce qui ne dépend que de `ftp1` est mesuré sur la connexion de contrôle, que le pare-feu fourni laisse
passer (l'authentification dans TLS avec le nom et l'autorité vérifiés, le refus en clair, la prison,
le répertoire d'envoi, les ports passifs annoncés, la session anonyme). Ce qui dépend de `fw1` est un
envoi et un téléchargement FTPS réels en mode passif, avec deux ports hors de la plage qui doivent
rester bloqués, puis un téléchargement en clair en mode actif, avec une connexion venant du port 20
de `ftp1` qu'aucun transfert n'a annoncée et qui doit rester bloquée (une règle qui accepte d'après
le port source échoue à cet endroit).
""",
    "ftp1: the account logs in inside TLS (certificate checked) and is "
                                              "refused in clear": "ftp1 : le compte s'authentifie dans TLS (certificat vérifié) et est refusé en clair",
    "ftp1: the account is locked in its home and writes in its upload "
                                              "directory": "ftp1 : le compte est enfermé dans son répertoire personnel et écrit dans son répertoire d'envoi",
    "ftp1: the passive ports announced are in the range asked": "ftp1 : les ports passifs annoncés sont dans la plage demandée",
    "ftp1: anonymous users read in clear and cannot write": "ftp1 : les utilisateurs anonymes lisent en clair et ne peuvent pas écrire",
    "ftp1: vsftpd runs and is enabled at boot": "ftp1 : vsftpd tourne et est activé au démarrage",
    "fw1: an FTPS upload and download cross the firewall in passive "
                                              "mode, and the ports outside the range stay closed": "fw1 : un envoi et un téléchargement FTPS traversent le pare-feu en mode passif, et les ports hors de la plage restent fermés",
    "fw1: a cleartext download in active mode crosses the firewall, "
                                              "and a connection no transfer announced does not": "fw1 : un téléchargement en clair en mode actif traverse le pare-feu, mais pas une connexion qu'aucun transfert n'a annoncée",
    "Part 4 - Network boot: DHCP, TFTP, iPXE, HTTP": "Partie 4 - Démarrage par le réseau : DHCP, TFTP, iPXE, HTTP",
    "A network boot server": "Un serveur de démarrage par le réseau",
    """
`boot1` ({ip}) is the only server of the boot network {net}. Its DHCP server
(`/etc/dhcp/dhcpd.conf`) hands out addresses, and nothing else. The kernel and the initrd to boot are
in `{files}`: `{kernel}` and `{initrd}`. Make `boot1` boot three kinds of clients:

- **TFTP.** tftpd-hpa serves the directory `{root}`, which holds iPXE for a BIOS under the name
  `{bios}` (a copy of `/usr/lib/ipxe/{bios_program}`) and iPXE for UEFI under the name `{efi}` (a copy
  of `/usr/lib/ipxe/{efi_program}`).
- **DHCP.** Every client learns that its boot server is {ip}. A BIOS firmware is given the file
  `{bios}`, a UEFI x86-64 firmware (architectures 7 and 9) the file `{efi}`, and iPXE itself the
  URL `{url}`.
- **HTTP.** nginx serves that script and, beside it, the kernel and the initrd. The script loads
  `{kernel}` with the command line `{arguments}`, then `{initrd}`, and boots.

tftpd-hpa and nginx must run now and start at every boot.

On `ws1`, the command `pxe-boot-test` plays the three boots on the boot network and shows each step:
the DHCP offer, the boot program fetched by TFTP, the script, the kernel and the initrd.

Sections @@ref:tftp@@, @@ref:pxe@@ and @@ref:ipxe@@.
""": """
`boot1` ({ip}) est le seul serveur du réseau de démarrage {net}. Son serveur DHCP
(`/etc/dhcp/dhcpd.conf`) distribue des adresses, et rien d'autre. Le noyau et l'initrd à démarrer sont
dans `{files}` : `{kernel}` et `{initrd}`. Faites en sorte que `boot1` fasse démarrer trois sortes de
clients :

- **TFTP.** tftpd-hpa sert le répertoire `{root}`, qui contient iPXE pour un BIOS sous le nom
  `{bios}` (une copie de `/usr/lib/ipxe/{bios_program}`) et iPXE pour UEFI sous le nom `{efi}` (une
  copie de `/usr/lib/ipxe/{efi_program}`).
- **DHCP.** Chaque client apprend que son serveur de démarrage est {ip}. Un micrologiciel
  (*firmware*) BIOS reçoit le fichier `{bios}`, un micrologiciel UEFI x86-64 (architectures 7 et 9)
  le fichier `{efi}`, et iPXE lui-même l'URL `{url}`.
- **HTTP.** nginx sert ce script et, à côté de lui, le noyau et l'initrd. Le script charge
  `{kernel}` avec la ligne de commande `{arguments}`, puis `{initrd}`, et démarre.

tftpd-hpa et nginx doivent tourner dès maintenant et démarrer à chaque démarrage de la machine.

Sur `ws1`, la commande `pxe-boot-test` joue les trois démarrages sur le réseau de démarrage et montre
chaque étape : l'offre DHCP, le programme de démarrage récupéré par TFTP, le script, le noyau et
l'initrd.

Sections @@ref:tftp@@, @@ref:pxe@@ et @@ref:ipxe@@.
""",
    """
**Hint 1.** The file of tftpd-hpa is in section @@ref:tftp@@; the three steps of a boot and the lines
of `dhcpd.conf` that tell the clients apart in section @@ref:pxe@@; the script and the web server in
section @@ref:ipxe@@. `pxe-boot-test` on `ws1` says where each client stops.
""": """
**Indice 1.** Le fichier de tftpd-hpa est dans la section @@ref:tftp@@ ; les trois étapes d'un
démarrage et les lignes de `dhcpd.conf` qui distinguent les clients dans la section @@ref:pxe@@ ; le
script et le serveur web dans la section @@ref:ipxe@@. `pxe-boot-test` sur `ws1` dit où chaque client
s'arrête.
""",
    """
**Hint 2.**

- Go step by step, with `pxe-boot-test` after each one: TFTP first (`curl -o /dev/null
  tftp://boot1/{bios}` from `ws1`), then DHCP, then HTTP.
- The names given by DHCP are relative to the directory of tftpd-hpa: `{bios}` is the file
  `{root}/{bios}`. Create the sub-directory if the name has one, and leave the files readable by
  everyone.
- In `dhcpd.conf`, `option arch` must be declared at the top of the file before it is tested. Test
  iPXE (its user class) **before** the architecture: iPXE also announces an architecture. `dhcpd -t`
  checks the file, `systemctl restart isc-dhcp-server` applies it.
- nginx serves `/var/www/html`: the URL `{url}` is the file `{script_file}`.
- The first line of the script is `#!ipxe`, and its last command is `boot`.
- If `pxe-boot-test` says that iPXE is given the boot program again, the DHCP server does not
  recognise iPXE.
""": """
**Indice 2.**

- Avancez étape par étape, avec `pxe-boot-test` après chacune : TFTP d'abord
  (`curl -o /dev/null tftp://boot1/{bios}` depuis `ws1`), puis DHCP, puis HTTP.
- Les noms donnés par DHCP sont relatifs au répertoire de tftpd-hpa : `{bios}` est le fichier
  `{root}/{bios}`. Créez le sous-répertoire si le nom en comporte un, et laissez les fichiers
  lisibles par tout le monde.
- Dans `dhcpd.conf`, `option arch` doit être déclarée en tête du fichier avant d'être testée. Testez
  iPXE (sa classe d'utilisateur) **avant** l'architecture : iPXE annonce lui aussi une architecture.
  `dhcpd -t` vérifie le fichier, `systemctl restart isc-dhcp-server` l'applique.
- nginx sert `/var/www/html` : l'URL `{url}` est le fichier `{script_file}`.
- La première ligne du script est `#!ipxe`, et sa dernière commande est `boot`.
- Si `pxe-boot-test` dit qu'iPXE reçoit de nouveau le programme de démarrage, c'est que le serveur
  DHCP ne reconnaît pas iPXE.
""",
    """
**Hint 3.** The files first:

```
{copies}
```

In `/etc/default/tftpd-hpa`: `TFTP_DIRECTORY="{root}"`. At the top of `/etc/dhcp/dhcpd.conf`:

```
{declaration}
```

inside its `subnet` block, after the `range` line:

```
{options}
```

and the script `{script_file}`:

```
{script}
```

Then `dhcpd -t`, `systemctl restart isc-dhcp-server` and `systemctl enable --now tftpd-hpa nginx`.
""": """
**Indice 3.** Les fichiers d'abord :

```
{copies}
```

Dans `/etc/default/tftpd-hpa` : `TFTP_DIRECTORY="{root}"`. En tête de `/etc/dhcp/dhcpd.conf` :

```
{declaration}
```

à l'intérieur de son bloc `subnet`, après la ligne `range` :

```
{options}
```

et le script `{script_file}` :

```
{script}
```

Puis `dhcpd -t`, `systemctl restart isc-dhcp-server` et `systemctl enable --now tftpd-hpa nginx`.
""",
    """
**Solution.** On `boot1`:

```
{script}
```

The evaluation fetches both boot programs by TFTP and compares them with the files of the image,
asks for a file outside the directory, then plays four clients with a fake PXE client: a BIOS ROM, two
UEFI ROMs (architectures 7 and 9) and iPXE (user class `iPXE`). It reads `next-server` and the file
name of each offer, follows the URL given to iPXE, reads the script, and downloads the kernel and the
initrd, whose contents it knows.
""": """
**Solution.** Sur `boot1` :

```
{script}
```

L'évaluation récupère les deux programmes de démarrage par TFTP et les compare avec les fichiers de
l'image, demande un fichier hors du répertoire, puis joue quatre clients avec un faux client PXE : une
ROM BIOS, deux ROM UEFI (architectures 7 et 9) et iPXE (classe d'utilisateur `iPXE`). Elle lit
`next-server` et le nom de fichier de chaque offre, suit l'URL donnée à iPXE, lit le script, et
télécharge le noyau et l'initrd, dont elle connaît le contenu.
""",
    "boot1: TFTP serves both boot programs from the directory asked, "
                                              "and nothing outside it": "boot1 : TFTP sert les deux programmes de démarrage depuis le répertoire demandé, et rien en dehors",
    "boot1: tftpd-hpa and nginx run and are enabled at boot": "boot1 : tftpd-hpa et nginx tournent et sont activés au démarrage",
    "boot1: a BIOS firmware is sent to the boot server and to its boot "
                                              "program": "boot1 : un micrologiciel BIOS est dirigé vers le serveur de démarrage et vers son programme de démarrage",
    "boot1: a UEFI firmware (architectures 7 and 9) is sent to its boot "
                                              "program": "boot1 : un micrologiciel UEFI (architectures 7 et 9) est dirigé vers son programme de démarrage",
    "boot1: iPXE is given the URL of the script, not the boot program": "boot1 : iPXE reçoit l'URL du script, pas le programme de démarrage",
    "boot1: the script is served by HTTP, with the kernel command line "
                                              "asked, and boots": "boot1 : le script est servi par HTTP, avec la ligne de commande du noyau demandée, et démarre",
    "boot1: the kernel and the initrd the script names are downloaded "
                                              "by HTTP, unchanged": "boot1 : le noyau et l'initrd que nomme le script sont téléchargés par HTTP, inchangés",
    "Part 5 - Troubleshooting": "Partie 5 - Dépannage",
    "Three services, one fault each": "Trois services, une panne chacun",
    """
`fix1` ({ip}) runs three services that worked last week. Each of them now has **one** fault. The users
report:

1. **Samba.** `{smb_user}` (password `{smb_password}`) cannot store a file in the share `{share}`
   (directory `{share_dir}`). That share is for this account alone: nobody else may enter it.
2. **FTP.** `{ftp_user}` (password `{ftp_password}`) cannot upload a file into the directory
   `{updir}` of its home (FTP is in clear on this server). The account must stay locked in its home
   directory, and anonymous logins refused.
3. **TFTP.** The network devices cannot fetch `{tftp_file}`, which is in `{tftp_root}`. The server
   must go on serving that directory only, without the rights of root.

Find the cause of each and repair it, **without loosening what protects the service**. Reproduce the
three failures from `ws1` first:

```
smbclient //fix1/{share} -U '{smb_user}%{smb_password}' -c 'put /etc/hostname try.txt'
curl -v -u {ftp_user}:{ftp_password} -T /etc/hostname ftp://fix1/{updir}/
curl -v -o /tmp/try.bin tftp://fix1/{tftp_file}
```

Section @@ref:troubleshooting@@.
""": """
`fix1` ({ip}) fait tourner trois services qui fonctionnaient la semaine dernière. Chacun a maintenant
**une** panne. Les utilisateurs signalent :

1. **Samba.** `{smb_user}` (mot de passe `{smb_password}`) ne peut pas déposer de fichier dans le
   partage `{share}` (répertoire `{share_dir}`). Ce partage est réservé à ce seul compte : personne
   d'autre ne doit pouvoir y entrer.
2. **FTP.** `{ftp_user}` (mot de passe `{ftp_password}`) ne peut pas envoyer de fichier dans le
   répertoire `{updir}` de son répertoire personnel (FTP est en clair sur ce serveur). Le compte doit
   rester enfermé dans son répertoire personnel, et les connexions anonymes refusées.
3. **TFTP.** Les équipements réseau ne peuvent pas récupérer `{tftp_file}`, qui est dans
   `{tftp_root}`. Le serveur doit continuer à ne servir que ce répertoire, sans les droits de root.

Trouvez la cause de chacune et réparez-la, **sans affaiblir ce qui protège le service**. Reproduisez
d'abord les trois échecs depuis `ws1` :

```
smbclient //fix1/{share} -U '{smb_user}%{smb_password}' -c 'put /etc/hostname try.txt'
curl -v -u {ftp_user}:{ftp_password} -T /etc/hostname ftp://fix1/{updir}/
curl -v -o /tmp/try.bin tftp://fix1/{tftp_file}
```

Section @@ref:troubleshooting@@.
""",
    """
**Hint 1.** Follow the five questions of section @@ref:troubleshooting@@ for each service. The message
of the client already names a layer: the tables of sections @@ref:smb-client@@, @@ref:vsftpd@@ and
@@ref:tftp@@ say what each message means.
""": """
**Indice 1.** Suivez les cinq questions de la section @@ref:troubleshooting@@ pour chaque service. Le
message du client nomme déjà une couche : les tableaux des sections @@ref:smb-client@@,
@@ref:vsftpd@@ et @@ref:tftp@@ disent ce que signifie chaque message.
""",
    """
**Hint 2.** What to look at on `fix1`, one fault per service:

- **Samba**: at which step does `smbclient` stop (session setup, tree connect, or the `put`)?
  `testparm -s` for the share (it leaves out what is at its default: a share is read only unless it
  says `read only = No`), `pdbedit -L -v {smb_user}` for the account and its flags,
  `ls -ld {share_dir}` for the Unix permissions.
- **FTP**: `curl -v` shows the code. A `530` is the login: `getent passwd {ftp_user}` (its shell),
  `/etc/ftpusers`, `/etc/pam.d/vsftpd`. A `500 OOPS` is the server itself: read its sentence. A `550`
  on the upload is a write permission: `/etc/vsftpd.conf`, `ls -ld` of the directories.
- **TFTP**: no answer at all, or an error? `systemctl status tftpd-hpa`, `ss -lun`,
  `/etc/default/tftpd-hpa`, then `ls -l {tftp_root}`.
""": """
**Indice 2.** Ce qu'il faut regarder sur `fix1`, une panne par service :

- **Samba** : à quelle étape `smbclient` s'arrête-t-il (*session setup*, *tree connect*, ou le
  `put`) ? `testparm -s` pour le partage (il laisse de côté ce qui est à sa valeur par défaut : un
  partage est en lecture seule sauf s'il dit `read only = No`), `pdbedit -L -v {smb_user}` pour le
  compte et ses drapeaux, `ls -ld {share_dir}` pour les permissions Unix.
- **FTP** : `curl -v` montre le code. Un `530`, c'est l'authentification : `getent passwd {ftp_user}`
  (son shell), `/etc/ftpusers`, `/etc/pam.d/vsftpd`. Un `500 OOPS`, c'est le serveur lui-même : lisez
  sa phrase. Un `550` à l'envoi, c'est une permission d'écriture : `/etc/vsftpd.conf`, `ls -ld` des
  répertoires.
- **TFTP** : aucune réponse, ou une erreur ? `systemctl status tftpd-hpa`, `ss -lun`,
  `/etc/default/tftpd-hpa`, puis `ls -l {tftp_root}`.
""",
    """
**Hint 3.** The three causes on your `fix1`, with a repair that keeps the protections:
""": """
**Indice 3.** Les trois causes sur votre `fix1`, avec une réparation qui garde les protections :
""",
    """
**Solution.** One fault is drawn per service among four (Samba: Unix permissions of the directory,
`read only`, account disabled, misspelt `valid users`; vsftpd: shell outside `/etc/shells`,
`/etc/ftpusers`, writable home with the jail, `write_enable=NO`; tftpd-hpa: wrong directory,
unreadable file, wrong port, unknown account). On `fix1`, for this instance:
""": """
**Solution.** Une panne est tirée au sort par service parmi quatre (Samba : permissions Unix du
répertoire, `read only`, compte désactivé, `valid users` mal orthographié ; vsftpd : shell hors de
`/etc/shells`, `/etc/ftpusers`, répertoire personnel accessible en écriture avec la prison,
`write_enable=NO` ; tftpd-hpa : mauvais répertoire, fichier illisible, mauvais port, compte inconnu).
Sur `fix1`, pour cette instance :
""",
    """
Each service gives 3 points when its symptom is gone and 1 point when its protection is still there,
counted only with the repair: the other account refused by the share and the directory not writable
by everyone; the FTP account still locked in its home and anonymous logins refused; `/etc/passwd`
and a file that only root reads both refused by the TFTP server.
""": """
Chaque service donne 3 points quand son symptôme a disparu et 1 point quand sa protection est toujours
là, compté seulement avec la réparation : l'autre compte refusé par le partage et le répertoire non
accessible en écriture à tout le monde ; le compte FTP toujours enfermé dans son répertoire personnel
et les connexions anonymes refusées ; `/etc/passwd` et un fichier que seul root peut lire, tous deux
refusés par le serveur TFTP.
""",
    "fix1: the account stores a file in its share": "fix1 : le compte dépose un fichier dans son partage",
    "fix1: the share still refuses the other account, and its directory is not open to all": "fix1 : le partage refuse toujours l'autre compte, et son répertoire n'est pas ouvert à tous",
    "fix1: the account uploads a file by FTP": "fix1 : le compte envoie un fichier par FTP",
    "fix1: the FTP account is still locked in its home and anonymous logins are refused": "fix1 : le compte FTP est toujours enfermé dans son répertoire personnel et les connexions anonymes sont refusées",
    "fix1: the file is served by TFTP": "fix1 : le fichier est servi par TFTP",
    "fix1: the TFTP server still gives nothing outside its directory nor a file of root": "fix1 : le serveur TFTP ne donne toujours rien hors de son répertoire, ni un fichier de root",
    "Bonus - SMB 3 only, signed and encrypted": "Bonus - SMB 3 seulement, signé et chiffré",
    "Bonus: an SMB server for sensitive files": "Bonus : un serveur SMB pour des fichiers sensibles",
    """
`vault1` ({ip}) shares `{share}` with the account `{user}` (password `{password}`). It works, with the
protocol settings of a default Samba. Harden the server, for all its shares:

- it refuses the SMB 2 dialects: only SMB 3 clients connect;
- it requires that the clients sign;
- every session is encrypted: neither the name of a file nor its content can be read on the wire.

The account must still be able to use the share. Check from `ws1` what a session really uses, before
and after:

```
smbclient //vault1/{share} -U '{user}%{password}' -m SMB2 -c ls
tcpdump -i eth0 -w /tmp/smb.pcap port 445
tshark -r /tmp/smb.pcap -Y smb2
```

Section @@ref:smb-security@@.
""": """
`vault1` ({ip}) partage `{share}` avec le compte `{user}` (mot de passe `{password}`). Il fonctionne,
avec les réglages de protocole d'un Samba par défaut. Durcissez le serveur, pour tous ses partages :

- il refuse les dialectes SMB 2 : seuls les clients SMB 3 se connectent ;
- il exige que les clients signent ;
- toute session est chiffrée : ni le nom d'un fichier ni son contenu ne peuvent être lus sur le
  réseau.

Le compte doit toujours pouvoir utiliser le partage. Vérifiez depuis `ws1` ce qu'une session utilise
réellement, avant et après :

```
smbclient //vault1/{share} -U '{user}%{password}' -m SMB2 -c ls
tcpdump -i eth0 -w /tmp/smb.pcap port 445
tshark -r /tmp/smb.pcap -Y smb2
```

Section @@ref:smb-security@@.
""",
    """
**Hint 1.** The three parameters, their values and the ways to see what a session uses are in
section @@ref:smb-security@@.
""": """
**Indice 1.** Les trois paramètres, leurs valeurs et les moyens de voir ce qu'une session utilise sont
dans la section @@ref:smb-security@@.
""",
    """
**Hint 2.**

- The three parameters go into the section `[global]` of `/etc/samba/smb.conf` on `vault1`; then
  `testparm -s` and `systemctl restart smbd`.
- Start `tcpdump` in one terminal of `ws1`, transfer a file with `smbclient` in another one, stop
  `tcpdump` with Ctrl-C, then read the capture. Before the change, `tshark` shows the commands and
  the name of the file; after, only encrypted messages follow the session setup.
- While a session is open, `smbstatus` on `vault1` shows its protocol version, and whether it is
  signed and encrypted.
- `smbclient -m SMB2` must now fail at the negotiation, and without `-m` still work.
""": """
**Indice 2.**

- Les trois paramètres vont dans la section `[global]` de `/etc/samba/smb.conf` sur `vault1` ; puis
  `testparm -s` et `systemctl restart smbd`.
- Lancez `tcpdump` dans un terminal de `ws1`, transférez un fichier avec `smbclient` dans un autre,
  arrêtez `tcpdump` avec Ctrl-C, puis lisez la capture. Avant la modification, `tshark` montre les
  commandes et le nom du fichier ; après, seuls des messages chiffrés suivent l'ouverture de la
  session.
- Tant qu'une session est ouverte, `smbstatus` sur `vault1` montre sa version du protocole, et si
  elle est signée et chiffrée.
- `smbclient -m SMB2` doit maintenant échouer à la négociation, et sans `-m` toujours fonctionner.
""",
    """
**Hint 3.** In `[global]` of `/etc/samba/smb.conf` on `vault1`:

```
{lines}
```

Then `testparm -s` and `systemctl restart smbd`.
""": """
**Indice 3.** Dans `[global]` de `/etc/samba/smb.conf` sur `vault1` :

```
{lines}
```

Puis `testparm -s` et `systemctl restart smbd`.
""",
    """
**Solution.** On `vault1`:

```
{script}
```

The evaluation offers the SMB 2 dialects alone (the server must answer that it supports none), reads
in the answer to a normal offer that signing is required, then writes a file with a default
smbclient while it captures its own traffic: the session must work, the capture must hold SMB 3
transform headers and neither the name nor the content of the file. `server smb encrypt = desired`
passes too with this client, which accepts the encryption the server asks for.
""": """
**Solution.** Sur `vault1` :

```
{script}
```

L'évaluation propose les seuls dialectes SMB 2 (le serveur doit répondre qu'il n'en prend en charge
aucun), lit dans la réponse à une proposition normale que la signature est exigée, puis écrit un
fichier avec un smbclient par défaut tout en capturant son propre trafic : la session doit
fonctionner, la capture doit contenir des *transform headers* SMB 3 et ne contenir ni le nom ni le
contenu du fichier. `server smb encrypt = desired` passe aussi avec ce client, qui accepte le
chiffrement que demande le serveur.
""",
    "vault1: the SMB 2 dialects are refused and the share still works": "vault1 : les dialectes SMB 2 sont refusés et le partage fonctionne toujours",
    "vault1: the server requires signing": "vault1 : le serveur exige la signature",
    "vault1: the session of a default client is encrypted on the wire": "vault1 : la session d'un client par défaut est chiffrée sur le réseau",
}}
