"""iSCSI: disks over the network: a target, its initiators, access and CHAP, several paths, disks that grow, repairs.

The target (LIO), the initiator (open-iscsi) and multipath live in the kernel, which the machines of a host share.  Every machine
of the students is therefore a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``, image ``storage13``),
whose interfaces are on the networks of the lab: the lab is the same with every engine, and the students may reboot these machines.

- ``vault``: a target from nothing: two volumes, one initiator that writes, one that only reads one of them, one address,
  kept at a boot (part 1);
- ``app``, with the server ``array`` of somebody else: the name of the initiator, discovery, one target among several, a file
  system mounted by its UUID once the network is there, a reboot, a code word on a disk that cannot be written (part 2, the
  only typed answer); a disk encrypted by its client (bonus);
- ``shelf`` and ``mail``: a target open to everybody closed under its client: a list of names, CHAP, then mutual CHAP (part 3);
- ``db``, with ``array``: one disk by two networks: multipath, short delays, a network cut while a service writes (part 4);
- ``shelf`` and ``files``: two disks grown while they are in use, one plain, one with a partition table (part 5); one disk for two
  hosts and a persistent reservation, blocks given back to a thin volume (bonuses);
- ``depot`` and ``spare``: three tickets, one fault each, drawn among six: the name of an initiator that has changed, a server
  that has moved, a wrong secret, a session nobody opens at boot, a name of disk that has changed, a write protection (part 6).

Points: part 1 = 18, part 2 = 18, part 3 = 19, part 4 = 24, part 5 = 16, part 6 = 18 (113), bonuses 6 (reservation), 4 (discard)
and 4 (encryption).

Each instance draws (rule 16) the networks and the addresses, the domain and the date of the names, the volumes and their sizes,
who writes and who reads, the accounts and the secrets, the settings of multipath, the key of the reservation, the code word and
the tickets.

The grading looks at what the targets do: a hidden machine, ``probe``, runs an initiator of its own (``lib/iscsi_probe.py``) that logs in
under the names of the lab, with and without their accounts, and reads what each disk is; it never writes.  A refusal counts only
when what must work works.  The initiators are read on their machines: sessions, records, mounts, maps of multipath.

``final`` (and one ``solve_...`` state per part and per bonus) applies the reference solution; every question ends with its
solution, shown to the instructor only.  The students may start their machines again as they were (``restart_...``), and cut one
of the two networks for 45 seconds (``cut_san_b``).

Written in English first.
"""

import hashlib
import random
import re
import secrets
import uuid
from dataclasses import dataclass
from typing import Dict, List, Tuple

import iscsi
import uml
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from sysadmin import marked_cmd, parse_marked, same

default_language = "en"
tr = make_tr(default_language)

title = tr("iSCSI: disks over the network, CHAP, multipath, growth and repairs")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start ... again" (restart_...) and cut_san_b

TOPOLOGY = {
    "san_a": {"vault": 0, "app": 0, "array": 0, "shelf": 0, "mail": 0, "files": 0, "db": 0, "depot": 0, "spare": 0, "probe": 0},
    "san_b": {"vault": 1, "array": 1, "db": 1, "probe": 1},
}
# the guests: their memory and their disks, in MiB (/dev/ubdb, a file with holes: the only physical volume of the group "san")
MEMORY = {"vault": 160, "array": 160, "shelf": 160, "depot": 160, "app": 192, "mail": 128, "files": 144, "db": 144, "spare": 128}
SERVERS = ("vault", "array", "shelf", "depot")
CLIENTS = ("app", "mail", "files", "db", "spare")
DISKS = {"vault": {"b": 400}, "array": {"b": 800}, "shelf": {"b": 1200}, "depot": {"b": 400}}
VG = "san"
FIRST_BOOT = "/var/lib/misc/first-boot"
ABOUT = "about.txt"
CODE_FILE = "code.txt"
RECORDER = "/usr/local/sbin/recorder"
CUTS = "/var/lib/recorder/cuts"
CUT_TOOL = "/usr/local/sbin/cut-san-b"
CUT_SECONDS = 45
CUT_GRACE = 30                          # seconds after which the disk must be written again
KEY_FILE = "/etc/keys/disk.key"
RESERVATION = 5                         # write exclusive, registrants only
MIB = 1024 * 1024

# The names of the course (photos, music, store, marie...) are in none of these lists
NAMES = ("plans", "minutes", "press", "manuals", "drawings", "recipes", "scores", "invoices", "maps", "surveys", "lectures",
         "catalog", "sounds", "quotes", "contracts", "library", "orders", "training", "videos", "scans", "stock", "reports",
         "models", "patterns", "novels", "journals", "posters", "budgets", "claims", "leases", "payroll", "parcels")
DOMAINS = ("atlas", "boreal", "cobalt", "ember", "fjord", "garnet", "harbor", "indigo", "jasper", "lagoon", "meadow", "onyx")
CODE_WORDS = ("amber", "basalt", "cedar", "comet", "coral", "falcon", "glacier", "heron", "juniper", "kestrel", "lantern",
              "maple", "nimbus", "orchid", "pebble", "raven", "saffron", "tundra", "walnut", "zephyr")

# the faults of part 6
RENAMED, MOVED, SECRET, MANUAL, DEVICE, PROTECTED = "renamed", "moved", "secret", "manual", "device", "protected"
TICKETS = (RENAMED, MOVED, SECRET, MANUAL, DEVICE, PROTECTED)

# the volumes of each server, and the names that belong to a target with several disks
VOLUMES = {"vault": ("first", "second"), "array": ("data", "notes", "base", "safe", "other"),
           "shelf": ("mailbox", "plain", "parted", "shared", "copy", "thin")}
TARGETS = ("vault", "app", "growth", "cluster")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    domain: str
    date: str                   # of the names: yyyy-mm
    names: Dict[str, str]       # the name of each volume and of each target of TARGETS, by its role
    sizes: Dict[str, int]       # MiB, by role
    # part 1
    writer: str                 # two machines of the lab
    reader: str
    # part 2
    app_old_name: str
    code_word: str
    # part 3
    mail_user: str
    mail_secret: str
    shelf_user: str
    shelf_secret: str
    # part 4
    selector: str
    retries: int
    patience: int               # seconds: a session that does not come back is given up
    ping: int                   # seconds, between two questions to the target and for its answer
    # part 5
    grown: Dict[str, int]       # MiB
    # part 6
    tickets: List[str]
    spare_old_name: str
    spare_user: str
    spare_secret: str
    spare_wrong_secret: str
    # bonus
    key: str                    # of the reservation, hexadecimal

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        roles = [role for volumes in VOLUMES.values() for role in volumes] + list(TARGETS) + list(TICKETS)
        names = dict(zip(roles, rnd.sample(NAMES, len(roles))))
        first, second = rnd.sample(range(48, 121, 8), 2)
        sizes = dict(first=first, second=second, data=rnd.randrange(80, 161, 8), notes=24, base=rnd.randrange(80, 161, 8),
                     safe=rnd.randrange(64, 97, 8), other=40, mailbox=rnd.randrange(48, 97, 8), plain=rnd.randrange(48, 97, 8),
                     parted=320, shared=32, copy=32, thin=100, **{fault: rnd.randrange(32, 81, 8) for fault in TICKETS})
        accounts = iter(rnd.sample(CODE_WORDS, 3))

        def password() -> str:
            return f"{'-'.join(rnd.sample(CODE_WORDS, 2))}-{rnd.randrange(100, 999)}"

        def debian_name() -> str:
            return f"iqn.1993-08.org.debian:01:{secrets.token_hex(6)}"

        secret = password()
        one, two, number = secret.split("-")
        writer, reader = rnd.sample(("mail", "files", "db", "spare"), 2)
        data = cls(
            seed=secrets.token_hex(8), domain=f"{rnd.choice(DOMAINS)}.lan", date=f"{rnd.randrange(2015, 2026)}-{rnd.randrange(1, 13):02d}",
            names=names, sizes=sizes, writer=writer, reader=reader,
            app_old_name=debian_name(), code_word=password(),
            mail_user=next(accounts), mail_secret=password(), shelf_user=next(accounts), shelf_secret=password(),
            selector=rnd.choice(("round-robin", "queue-length")), retries=rnd.randrange(14, 31), patience=rnd.randrange(8, 15),
            ping=rnd.randrange(2, 5),
            grown=dict(plain=sizes["plain"] + rnd.randrange(24, 65, 8), parted=rnd.randrange(368, 441, 8)),
            tickets=rnd.sample(TICKETS, 3), spare_old_name=debian_name(), spare_user=next(accounts), spare_secret=secret,
            spare_wrong_secret=f"{two}-{one}-{number}", key=f"{rnd.randrange(0x100000, 0xffffff):x}")
        data.nets.san_a, data.nets.san_b = random_ipv4networks([24, 24], from_private_network=True)
        random_ips_from_topology(data, TOPOLOGY)
        taken = [str(getattr(data.ips, name).ip) for name in data.ips.to_dict()]
        data.ips.former = next(ip for ip in random_ipv4s(data.nets.san_a, len(taken) + 1) if str(ip.ip) not in taken)
        return data

    def ip(self, machine: str, net: str = "san_a") -> str:
        """The address of a machine on one network."""
        alone = sum(machine in members for members in TOPOLOGY.values()) == 1
        return str(getattr(self.ips, machine if alone else f"{machine}_{net}").ip)

    def iqn(self, name: str) -> str:
        return iscsi.iqn(self.domain, name, self.date)

    def target(self, role: str) -> str:
        """The name of a target: that of its only volume, or a name of its own."""
        return self.iqn(self.names[role])

    def _uuid(self, what: str) -> str:
        return str(uuid.UUID(hashlib.md5(f"{self.seed}:{what}".encode()).hexdigest(), version=4))

    def serial(self, role: str) -> str:
        """The number that the server gives to the disk (what the lab makes; not on ``vault``)."""
        return self._uuid(f"disk {role}")

    def fs_uuid(self, role: str) -> str:
        """The UUID of the file system that the lab makes there."""
        return self._uuid(f"file system {role}")

    def place(self, role: str) -> str:
        return f"/srv/{self.names[role]}"

    def device(self, role: str) -> str:
        """The volume on its server."""
        return f"/dev/{VG}/{self.names[role]}"


# ---------------------------------------------------------------------------
# what is on the machines at the start (deterministic from Data)
# ---------------------------------------------------------------------------


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def about(d, role: str) -> str:
    """The file ``about.txt`` of a disk."""
    rnd = _rnd(d, f"about {role}")
    return f"{d.names[role]}: {' '.join(rnd.sample(CODE_WORDS, 6))}\nreference {rnd.randrange(10 ** 9):09d}\n"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _nets(machine: str) -> List[str]:
    return [net for net, members in TOPOLOGY.items() if machine in members]


def hosts(d, machine: str) -> str:
    """The lines of /etc/hosts of a machine: the others by their short name, NAME-b on the second network."""
    return "".join(f"{d.ip(other, net)} {other}{'-b' if net == 'san_b' else ''}\n" for net in _nets(machine)
                   for other in sorted(TOPOLOGY[net]) if other != "probe")


def network(d, machine: str) -> str:
    """The lines of a script that put a guest on its networks."""
    return (uml.network_script({f"eth{TOPOLOGY[net][machine]}": [f"{d.ip(machine, net)}/24"] for net in _nets(machine)}, [], hosts(d, machine))
            + f"cat /proc/sys/kernel/random/boot_id > {FIRST_BOOT}\n")


def _fstab(source: str, directory: str, fstype: str = "ext4", options: str = "_netdev", last: str = "0 2") -> str:
    """The lines of a script that write one line of /etc/fstab, in place of that of the same directory."""
    return (f"mkdir -p {directory}\nsed -i '\\#[[:space:]]{directory}[[:space:]]#d' /etc/fstab\n"
            f"echo '{source} {directory} {fstype} {options} {last}' >> /etc/fstab\nsystemctl daemon-reload\n")


def _volumes(d, roles) -> str:
    """The group of volumes of a server, and the drop-in that has them ready before the target at a boot."""
    script = f"pvcreate -q /dev/ubdb\nvgcreate -q {VG} /dev/ubdb\n"
    script += "".join(f"lvcreate -qy -Wn -Zn -L {d.sizes[role]}M -n {d.names[role]} {VG}\n" for role in roles)
    return script + uml.write_file(iscsi.VOLUMES_FIRST_FILE, iscsi.VOLUMES_FIRST) + "systemctl daemon-reload\n"


def _content(d, role: str, more: str = "") -> str:
    """An ext4 file system on a volume of a server, with its file about.txt."""
    return (f"mkfs.ext4 -q -U {d.fs_uuid(role)} {d.device(role)}\nmount {d.device(role)} /mnt\n"
            + uml.write_file(f"/mnt/{ABOUT}", about(d, role)) + more + "umount /mnt\n")


def _disk(d, role: str) -> iscsi.Disk:
    return iscsi.Disk(d.names[role], d.device(role), d.serial(role))


def _serve(targets) -> str:
    """The targets of a server, now and at each boot."""
    return (uml.write_file(iscsi.SAVE_FILE, iscsi.render_config(targets), mode=0o600)
            + f"systemctl enable -q {iscsi.TARGET_UNIT}\nsystemctl restart {iscsi.TARGET_UNIT}\n")


def array_targets(d) -> List[iscsi.Target]:
    a, b = d.ip("array", "san_a"), d.ip("array", "san_b")
    app, one = d.iqn("app"), iscsi.Access()
    return [iscsi.Target(d.target("app"), (_disk(d, "data"), _disk(d, "notes")), (a,), {app: iscsi.Access((0, 1), read_only=(1,))}),
            iscsi.Target(d.target("base"), (_disk(d, "base"),), (a, b), {d.iqn("db"): one}),
            # its client may still have the name that Debian gave it
            iscsi.Target(d.target("safe"), (_disk(d, "safe"),), (a,), {app: one, d.app_old_name: one}),
            iscsi.Target(d.target("other"), (_disk(d, "other"),), (a,), {d.iqn("backup"): one})]


def shelf_targets(d) -> List[iscsi.Target]:
    a = (d.ip("shelf"),)
    return [iscsi.Target(d.target("mailbox"), (_disk(d, "mailbox"),), a),
            iscsi.Target(d.target("growth"), (_disk(d, "plain"), _disk(d, "parted")), a),
            iscsi.Target(d.target("cluster"), (_disk(d, "shared"), _disk(d, "copy")), a),
            iscsi.Target(d.target("thin"), (_disk(d, "thin"),), a)]


def depot_targets(d) -> List[iscsi.Target]:
    account = (d.spare_user, d.spare_secret)
    return [iscsi.Target(d.target(fault), (_disk(d, fault),), (d.ip("depot"),), {
        d.spare_old_name if fault == RENAMED else d.iqn("spare"): iscsi.Access(
            read_only=(0,) if fault == PROTECTED else (), chap=account if fault == SECRET else None)}) for fault in d.tickets]


def given_vault(d) -> str:
    return _volumes(d, VOLUMES["vault"])


def given_array(d) -> str:
    code = uml.write_file(f"/mnt/{CODE_FILE}", f"{d.code_word}\n")
    return _volumes(d, VOLUMES["array"]) + _content(d, "notes", code) + _content(d, "other") + _serve(array_targets(d))


def given_shelf(d) -> str:
    """The volume *thin* belongs to a pool, and keeps the blocks of files that were removed.  Without the directory ``pr``, which the packages
    do not make, the kernel answers *Device not ready* to each key that a client registers, although it takes it."""
    plain = [role for role in VOLUMES["shelf"] if role != "thin"]
    script = f"mkdir -m 700 {iscsi.RESERVATIONS}\n" + _volumes(d, plain) + f"lvcreate -qy -L 120M -T {VG}/pool\nlvcreate -qy -V {d.sizes['thin']}M -T {VG}/pool -n {d.names['thin']}\n"
    old = "dd if=/dev/zero of=/mnt/old bs=1M count=60 oflag=direct status=none\nsync\nrm /mnt/old\n"
    return (script + "".join(_content(d, role) for role in plain if role != "parted") + _content(d, "thin", old)
            + _serve(shelf_targets(d)))


def given_depot(d) -> str:
    return _volumes(d, d.tickets) + "".join(_content(d, fault) for fault in d.tickets) + _serve(depot_targets(d))


#: A server that does not answer is given up after some ten seconds, not two minutes.
SHORT_LOGIN = """\
sed -i -e 's/^node.session.initial_login_retry_max = .*/node.session.initial_login_retry_max = 2/' \\
  -e 's/^node.conn\\[0\\].timeo.login_timeout = .*/node.conn[0].timeo.login_timeout = 5/' /etc/iscsi/iscsid.conf
"""


def _initiator(name: str, at_boot: bool = True) -> str:
    """An initiator with its name; *at_boot*: it logs in by itself at each boot."""
    return (SHORT_LOGIN + uml.write_file(iscsi.NAME_FILE, f"InitiatorName={name}\n", mode=0o600)
            + ("systemctl enable -q iscsid open-iscsi\nsystemctl start iscsid open-iscsi\n" if at_boot else ""))


def given_app(d) -> str:
    return _initiator(d.app_old_name, at_boot=False)


def given_mail(d) -> str:
    shelf = d.ip("shelf")
    return (_initiator(d.iqn("mail")) + iscsi.session_script(d.target("mailbox"), shelf)
            + iscsi.session_script(d.target("cluster"), shelf, disks=2)
            + _fstab(f"UUID={d.fs_uuid('mailbox')}", d.place("mailbox")) + f"mount {d.place('mailbox')}\n")


BUSY = """\
[Unit]
Description=Holds a file open on {name}
RequiresMountsFor={place}
After=remote-fs.target

[Service]
ExecStart=/bin/sh -c 'exec sleep infinity >> {place}/in-use'

[Install]
WantedBy=multi-user.target
"""


def given_files(d) -> str:
    shelf = d.ip("shelf")
    disk = iscsi.disk_path(d.serial("parted"))
    script = _initiator(d.iqn("files")) + "".join(
        iscsi.session_script(d.target(target), shelf, disks=disks) for target, disks in (("growth", 2), ("cluster", 2), ("thin", 1)))
    script += (f"echo 'type=linux' | sfdisk -q -X gpt {disk}\nudevadm settle\nmkfs.xfs -q -m uuid={d.fs_uuid('parted')} {disk}-part1\nudevadm settle\n"
               f"mount {disk}-part1 /mnt\n" + uml.write_file(f"/mnt/{ABOUT}", about(d, "parted")) + "umount /mnt\n")
    for role, fstype in (("plain", "ext4"), ("parted", "xfs"), ("thin", "ext4")):
        script += _fstab(f"UUID={d.fs_uuid(role)}", d.place(role), fstype) + f"mount {d.place(role)}\n"
    for role in ("plain", "parted"):
        script += uml.write_file(f"/etc/systemd/system/busy-{role}.service", BUSY.format(name=d.names[role], place=d.place(role)))
    return script + "systemctl daemon-reload\nsystemctl enable -q --now busy-plain busy-parted\n"


RECORDER_SCRIPT = """#!/bin/bash
# recorder DIRECTORY: one line per second in DIRECTORY/ticks, the time, on the disk at once; waits while nothing is mounted there
while sleep 1; do
  mountpoint -q "$1" && printf '%(%s)T\\n' -1 | dd oflag=append,dsync conv=notrunc of="$1/ticks" status=none
done
"""
RECORDER_UNIT = """\
[Unit]
Description=Writes the time in {place}/ticks, each second

[Service]
ExecStart={recorder} {place}
StandardError=null
TimeoutStopSec=5

[Install]
WantedBy=multi-user.target
"""


def given_db(d) -> str:
    place = d.place("base")
    return (_initiator(d.iqn("db"), at_boot=False) + f"mkdir -p {place} {CUTS.rsplit('/', 1)[0]}\n"
            + uml.write_file(RECORDER, RECORDER_SCRIPT, mode=0o755)
            + uml.write_file("/etc/systemd/system/recorder.service", RECORDER_UNIT.format(place=place, recorder=RECORDER))
            + "systemctl daemon-reload\nsystemctl enable -q --now recorder\n")


def given_spare(d) -> str:
    depot, script = d.ip("depot"), _initiator(d.iqn("spare"))
    for fault in d.tickets:
        script += iscsi.session_script(
            d.target(fault), str(d.ips.former.ip) if fault == MOVED else depot, automatic=fault != MANUAL,
            chap=(d.spare_user, d.spare_wrong_secret) if fault == SECRET else None, login=fault in (DEVICE, PROTECTED))
        script += _fstab("/dev/sdf" if fault == DEVICE else f"UUID={d.fs_uuid(fault)}", d.place(fault), options="_netdev,nofail")
        if fault == PROTECTED:
            script += f"mount {d.place(fault)}\n"
    return script


GIVEN = {"vault": given_vault, "array": given_array, "shelf": given_shelf, "depot": given_depot, "app": given_app, "mail": given_mail,
         "files": given_files, "db": given_db, "spare": given_spare}


def blank_again(d, roles) -> str:
    """For ``array``, when a client starts again from nothing: the disks that the client had filled are blank again (the target
    keeps them open: ``wipefs`` would say that they are busy)."""
    return "".join(f"dd if=/dev/zero of={d.device(role)} bs=1M count=16 oflag=direct status=none\n" for role in roles)


CUT_SCRIPT = f"""#!/bin/sh
# cut-san-b SECONDS: for that time nothing that this machine sends gets out on san_b; its guest notes when, by its own clock
exec 9> /run/cut-san-b.lock
flock -n 9 || exit 0
note() {{ {uml.TOOL_PATH} run "echo $1 \\$(date +%s) >> {CUTS}" 9>&-; }}
note begin
tc qdisc replace dev eth1 root blackhole
sleep "$1" 9>&-
tc qdisc del dev eth1 root
note end
"""


# ---------------------------------------------------------------------------
# the reference solutions: [(step, machine, script)], the servers first
# ---------------------------------------------------------------------------

Solution = List[Tuple[int, str, str]]


def targetcli_part1(d) -> str:
    """What is typed in targetcli on ``vault``."""
    target = d.target("vault")
    group = f"/iscsi/{target}/tpg1"
    first, second = d.names["first"], d.names["second"]
    return f"""\
/backstores/block create name={first} dev={d.device('first')}
/backstores/block create name={second} dev={d.device('second')}
/iscsi create {target}
{group}/portals delete 0.0.0.0 {iscsi.PORT}
{group}/portals create {d.ip('vault')}
{group}/luns create /backstores/block/{first}
{group}/luns create /backstores/block/{second}
"""


def targetcli_access1(d) -> str:
    group = f"/iscsi/{d.target('vault')}/tpg1/acls"
    return f"""\
{group} create {d.iqn(d.writer)}
{group} create {d.iqn(d.reader)} add_mapped_luns=false
{group}/{d.iqn(d.reader)} create mapped_lun=0 tpg_lun_or_backstore=lun1 write_protect=1
"""


def _targetcli(commands: str) -> str:
    return f"targetcli > /dev/null <<'END'\n{commands}exit\nEND\n"


def solve_part1(d) -> Solution:
    return [(1, "vault", f"if [ ! -d /sys/kernel/config/target/iscsi/{d.target('vault')} ]; then\n"
             + _targetcli(targetcli_part1(d) + targetcli_access1(d)) + f"fi\nsystemctl enable -q {iscsi.TARGET_UNIT}\n")]


def by_path(d, role: str, server: str, lun: int = 0) -> str:
    """The name of a disk that says where it comes from."""
    return iscsi.by_path(d.target(role), d.ip(server), lun)


def _login(d, role: str, server: str, net: str = "san_a", **options) -> str:
    """Log in, unless it is done."""
    target, address = d.target(role), d.ip(server, net)
    return (iscsi.session_script(target, address, login=False, **options)
            + f"iscsiadm -m session 2> /dev/null | grep -q ' {address}:{iscsi.PORT},.* {target} ' || iscsiadm -m node -T {target} -p {address} --login > /dev/null\n"
            + iscsi.wait_script(target, address))


def _ext4(device: str, label: str) -> str:
    return f"blkid -p {device} > /dev/null || mkfs.ext4 -q -L {label} {device}\nudevadm settle\n"


def solve_part2(d) -> Solution:
    """Without its reboot, done by the state."""
    place, disk = d.place("data"), by_path(d, "app", "array")
    return [(2, "app", uml.write_file(iscsi.NAME_FILE, f"InitiatorName={d.iqn('app')}\n", mode=0o600)
             + "systemctl enable -q open-iscsi iscsid\nsystemctl restart iscsid\n"
             + _login(d, "app", "array") + _ext4(disk, d.names["data"])
             + _fstab(f"LABEL={d.names['data']}", place) + f"mountpoint -q {place} || mount {place}\n")]


def targetcli_part3(d) -> str:
    group = f"/iscsi/{d.target('mailbox')}/tpg1"
    return f"""\
{group}/acls create {d.iqn('mail')}
{group} set attribute generate_node_acls=0
"""


def targetcli_chap(d) -> str:
    group = f"/iscsi/{d.target('mailbox')}/tpg1"
    return f"""\
{group}/acls/{d.iqn('mail')} set auth userid={d.mail_user} password={d.mail_secret}
{group} set attribute authentication=1
"""


def targetcli_mutual(d) -> str:
    return (f"/iscsi/{d.target('mailbox')}/tpg1/acls/{d.iqn('mail')} set auth mutual_userid={d.shelf_user} "
            f"mutual_password={d.shelf_secret}\n")


def solve_part3(d) -> Solution:
    target, place = d.target("mailbox"), d.place("mailbox")
    known = f"/sys/kernel/config/target/iscsi/{target}/tpgt_1/acls/{d.iqn('mail')}"
    return [(1, "shelf", f"if [ ! -d {known} ]; then\n" + _targetcli(targetcli_part3(d) + targetcli_chap(d) + targetcli_mutual(d)) + "fi\n"),
            (2, "mail", f"if ! grep -qx {d.shelf_user} /sys/class/iscsi_session/session*/username_in; then\n"
             f"mountpoint -q {place} && umount {place}\niscsiadm -m node -T {target} --logout > /dev/null || true\n"
             + iscsi.session_script(target, d.ip("shelf"), chap=(d.mail_user, d.mail_secret), mutual=(d.shelf_user, d.shelf_secret))
             + f"mount {place}\nfi\n")]


def multipath_conf(d) -> str:
    return f"""\
defaults {{
    find_multipaths yes
    fast_io_fail_tmo {d.patience}
}}
multipaths {{
    multipath {{
        wwid {iscsi.wwid(d.serial('base'))}
        alias {d.names['base']}
        path_selector "{d.selector} 0"
        no_path_retry {d.retries}
    }}
}}
"""


def session_settings(d) -> Dict[str, str]:
    return {"node.session.timeo.replacement_timeout": str(d.patience), "node.conn[0].timeo.noop_out_interval": str(d.ping),
            "node.conn[0].timeo.noop_out_timeout": str(d.ping)}


def solve_part4(d) -> Solution:
    """Without the cut of san_b, done by the state."""
    name, place = d.names["base"], d.place("base")
    disk = f"/dev/mapper/{name}"
    return [(2, "db", uml.write_file(iscsi.MULTIPATH_CONF, multipath_conf(d))
             + "".join(_login(d, "base", "array", net, settings=session_settings(d)) for net in ("san_a", "san_b"))
             + "systemctl enable -q open-iscsi iscsid multipathd\nsystemctl restart multipathd\n"
             + f"for i in $(seq 20); do [ -e {disk} ] && break; sleep 0.5; done\n" + _ext4(disk, name)
             + _fstab(disk, place) + f"mountpoint -q {place} || mount {place}\nsleep 2\n")]


def _grow(d, role: str) -> str:
    size = d.grown[role]
    return f"[ $(blockdev --getsize64 {d.device(role)}) -eq {size * MIB} ] || lvextend -q -L {size}M {d.device(role)}\n"


def solve_part5(d) -> Solution:
    plain, parted = iscsi.disk_path(d.serial("plain")), iscsi.disk_path(d.serial("parted"))
    return [(1, "shelf", _grow(d, "plain") + _grow(d, "parted")),
            (2, "files", f"""\
iscsiadm -m node -T {d.target('growth')} --rescan > /dev/null
resize2fs {plain}
echo ', +' | sfdisk -q --no-reread -N 1 {parted}
partx -u {parted}
xfs_growfs {d.place('parted')} > /dev/null
""")]


def solve_ticket(d, fault: str) -> Solution:
    target, depot, place = d.target(fault), d.ip("depot"), d.place(fault)
    record = f"iscsiadm -m node -T {target}"
    group = f"/iscsi/{target}/tpg1/acls"
    spare = d.iqn("spare")
    acls = f"/sys/kernel/config/target/iscsi/{target}/tpgt_1/acls"
    mount = f"mountpoint -q {place} || mount {place}\n"
    if fault == RENAMED:
        return [(1, "depot", f"if [ ! -d {acls}/{spare} ]; then\n" + _targetcli(f"{group} create {spare}\n{group} delete {d.spare_old_name}\n") + "fi\n"),
                (2, "spare", _login(d, fault, "depot") + mount)]
    if fault == MOVED:
        former = d.ips.former.ip
        return [(2, "spare", f"{record} -p {former} -o delete > /dev/null 2>&1 || true\n" + _login(d, fault, "depot") + mount)]
    if fault == SECRET:
        return [(2, "spare", _login(d, fault, "depot", chap=(d.spare_user, d.spare_secret)) + mount)]
    if fault == MANUAL:
        return [(2, "spare", _login(d, fault, "depot") + mount)]
    if fault == DEVICE:
        return [(2, "spare", _fstab(f"UUID={d.fs_uuid(fault)}", place, options="_netdev,nofail") + mount)]
    commands = f"{group}/{spare} delete mapped_lun=0\n{group}/{spare} create mapped_lun=0 tpg_lun_or_backstore=lun0 write_protect=0\n"
    return [(1, "depot", f"if [ $(cat {acls}/{spare}/lun_0/write_protect) = 1 ]; then\n" + _targetcli(commands) + "fi\n"),
            (2, "spare", f"if ! findmnt -no OPTIONS {place} | grep -qw rw; then\nmountpoint -q {place} && umount {place}\n"
             f"{record} --logout > /dev/null\n{record} -p {depot} --login > /dev/null\n{iscsi.wait_script(target, depot)}{mount}fi\n")]


def solve_part6(d) -> Solution:
    return [line for fault in d.tickets for line in solve_ticket(d, fault)]


def solve_reservation(d) -> Solution:
    disk = iscsi.disk_path(d.serial("shared"))
    return [(2, "mail", f"sg_persist --out --register-ignore --param-sark=0x{d.key} --param-aptpl {disk} > /dev/null\n"
             f"sg_persist --out --reserve --param-rk=0x{d.key} --prout-type={RESERVATION} {disk} > /dev/null\n")]


def solve_discard(d) -> Solution:
    name = d.names["thin"]
    return [(1, "shelf", _targetcli(f"/backstores/block/{name} set attribute emulate_tpu=1\n")),
            (2, "files", f"iscsiadm -m node -T {d.target('thin')} --rescan > /dev/null\nfstrim {d.place('thin')}\nsystemctl enable -q --now fstrim.timer\n")]


def solve_encryption(d) -> Solution:
    name, place, disk = d.names["safe"], d.place("safe"), by_path(d, "safe", "array")
    return [(2, "app", "systemctl enable -q open-iscsi iscsid\n" + _login(d, "safe", "array") + f"""\
if [ ! -e {KEY_FILE} ]; then
  mkdir -p -m 700 {KEY_FILE.rsplit('/', 1)[0]}
  dd if=/dev/urandom of={KEY_FILE} bs=64 count=1 status=none
  chmod 600 {KEY_FILE}
  cryptsetup luksFormat -q {disk} {KEY_FILE} 2> /dev/null
  echo "{name} UUID=$(blkid -p -s UUID -o value {disk}) {KEY_FILE} _netdev" >> /etc/crypttab
fi
[ -e /dev/mapper/{name} ] || cryptsetup open -d {KEY_FILE} {disk} {name}
""" + _ext4(f"/dev/mapper/{name}", name) + _fstab(f"/dev/mapper/{name}", place) + f"mountpoint -q {place} || mount {place}\n")]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "vault": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "shelf": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "depot": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "app": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "mail": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "files": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "db": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "spare": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "array": {**uml.GUEST_MACHINE, "color": "lightgrey", "allow_connection": False},
        "probe": {"image": sre_docker_image("base13"), "hidden": True, "allow_connection": False},          # the initiator of the grader
    }
    _network_specs = {"san_a": {"mode": "switch"}, "san_b": {"mode": "switch"}}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("A disk over the network"), tag="why")
            + tr("""

A file server (NFS, SMB) gives **files**: the file system is on the server, which knows who opens what. A storage server gives **disks**: the client
gets blocks, numbered from 0, and makes its own file system on them. It is what a hypervisor, a cluster or a database often uses.

**iSCSI** carries the commands of SCSI disks (*read these blocks*, *write those*) in a TCP connection.

```
  client = initiator                              server = target
  /srv/photos                                     
  ext4                                            
  /dev/sda      --- read, write blocks --->       /dev/vg0/photos   (a volume, a disk, a file)
                    TCP, port 3260
```

| word | meaning |
|---|---|
| **initiator** | the client: it opens the connection |
| **target** | what the initiator logs in to: a door of the server, with one or several disks behind it |
| **LUN** | a disk of a target, by its number: 0, 1, 2... |
| **portal** | an address and a port where the server listens |
| **session** | what a login opens; the disks are there as long as it lasts |
| **IQN** | the name of an initiator or of a target |

An IQN has a fixed form, `iqn.YEAR-MONTH.REVERSED-DOMAIN:NAME`. The date is one when the organisation owned the domain; what follows the colon is free:

```
iqn.2009-04.com.example:photos
```

**The server does not know what is in the disk.** It sees blocks, no file. Two clients that mount the same disk each believe they are alone, and destroy
the file system (section @@ref:shared@@).
""")
            + info_subtitle(tr("The server: targetcli"), tag="target")
            + tr("""

The target of Linux, **LIO**, is in the kernel: no daemon, no process to look for. `targetcli` configures it. It shows a tree, where one moves with `cd` and looks
with `ls`; every command may also have the path in front of it.

```
/backstores/block create name=photos dev=/dev/vg0/photos
/iscsi create iqn.2009-04.com.example:photos
/iscsi/iqn.2009-04.com.example:photos/tpg1/luns create /backstores/block/photos
/iscsi/iqn.2009-04.com.example:photos/tpg1/acls create iqn.2009-04.com.example:laptop
```

1. A **backstore** is a disk of the server under a name of its own: `block` for a device, `fileio` for a file.
2. The **target**. `tpg1` (*target portal group*) comes with it, and holds the rest: `luns`, `acls`, `portals`.
3. A **LUN**: this backstore is a disk of this target. The first one is number 0.
4. An **ACL**: this initiator may log in. An initiator without an ACL is refused.

**Portals.** With the first target comes the portal `0.0.0.0:3260`, that is every address of the server. To listen on one address only, remove it first:

```
/iscsi/iqn.2009-04.com.example:photos/tpg1/portals delete 0.0.0.0 3260
/iscsi/iqn.2009-04.com.example:photos/tpg1/portals create 192.0.2.10
```

**What each initiator sees.** An ACL has its own list of disks, the *mapped LUNs*. By default a new ACL gets all the LUNs of the target, for writing. To choose:

```
cd /iscsi/iqn.2009-04.com.example:photos/tpg1/acls
create iqn.2009-04.com.example:tablet add_mapped_luns=false
iqn.2009-04.com.example:tablet create mapped_lun=0 tpg_lun_or_backstore=lun3 write_protect=1
```

`tablet` sees one disk: the LUN 3 of the target, which is number 0 for it, and which it cannot write. `write_protect` is chosen when the mapped LUN is
created: to change it, `delete` the mapped LUN and create it again.

### @@sec@@ Kept at a boot

What runs is in the memory of the kernel. It is saved in `/etc/rtslib-fb-target/saveconfig.json`:

- by `exit`, at the end of a session of `targetcli`;
- by the command `saveconfig`. A single command given on the command line of the shell (`targetcli /iscsi create ...`) changes what runs and
  **saves nothing**: finish with `targetcli saveconfig`.

At a boot, the service `rtslib-fb-targetctl` loads that file, if it is enabled:

```
systemctl enable rtslib-fb-targetctl
```

It must find the devices of the backstores. LVM activates its volumes a little later than this service starts, and a volume that is not there is left out
without an error: the target comes back empty. The servers of this lab already have the remedy, in
`/etc/systemd/system/rtslib-fb-targetctl.service.d/volumes.conf`: `vgchange -aay` runs before the service.
""")
            + info_subtitle(tr("The client: open-iscsi"), tag="initiator")
            + tr("""

### @@sec@@ Its name

It is in `/etc/iscsi/initiatorname.iscsi`; the package draws one at its installation. The daemon `iscsid` reads the file when it starts:

```
InitiatorName=iqn.2009-04.com.example:laptop
```

```
systemctl restart iscsid
```

An open session keeps the name it was opened with.

### @@sec@@ Discovery, records, login

```
iscsiadm -m discovery -t sendtargets -p 192.0.2.10
```

```
192.0.2.10:3260,1 iqn.2009-04.com.example:photos
192.0.2.10:3260,1 iqn.2009-04.com.example:music
```

The server gives the list of **all** its targets, those that would refuse this client included. Discovery opens no session, but it writes one
**record** per target and per address in `/var/lib/iscsi/nodes`: a name, an address, and all the settings.

| command | what it does |
|---|---|
| `iscsiadm -m node` | the list of the records |
| `iscsiadm -m node -T TARGET -p ADDRESS --login` | open a session with this target |
| `iscsiadm -m node -T TARGET -p ADDRESS --logout` | close it: its disks go away |
| `iscsiadm -m session` | the open sessions (`-P 3`: with their settings and their disks) |
| `iscsiadm -m session --rescan` | look again at the disks of the open sessions |
| `iscsiadm -m node -T TARGET -p ADDRESS` | the settings of a record |
| `iscsiadm -m node -T TARGET -p ADDRESS -o update -n NAME -v VALUE` | change one setting |
| `iscsiadm -m node -T TARGET -p ADDRESS -o delete` | forget the record |

Without `-T`, a login tries every record. A setting that is changed counts from the **next login**. The disk comes a moment after the login, up to a second or two: a `mount` in the same breath finds nothing.

**A second discovery starts the records of this server again from nothing**: what you had changed in them (the startup, an account, a delay) goes back to its default value, and nothing says so. To
add the records that are missing and leave the others alone:

```
iscsiadm -m discovery -t sendtargets -p 192.0.2.10 -o new
```

**At a boot**, the service `open-iscsi` logs in to the records whose `node.startup` is `automatic`; it must be enabled. The value of a new record is `manual`
on Debian:

```
iscsiadm -m node -T iqn.2009-04.com.example:photos -p 192.0.2.10 -o update -n node.startup -v automatic
```

A record that is automatic and whose server does not answer makes each boot longer.

### @@sec@@ Which disk is it

The names `/dev/sda`, `/dev/sdb` are given in the order of arrival: they may change at the next boot. Other names of the same disk do not:

| name | made of |
|---|---|
| `/dev/disk/by-path/ip-192.0.2.10:3260-iscsi-iqn.2009-04.com.example:photos-lun-0` | where it comes from |
| `/dev/disk/by-id/wwn-0x6001405...` | the number the server gave to the disk |
| `/dev/disk/by-uuid/...` | the file system in it |

`lsblk -S` shows the disks of SCSI with the name of their backstore (`MODEL`), `lsblk -f` what is in each disk.
""")
            + info_subtitle(tr("Mount it at each boot"), tag="mount")
            + tr("""

Make a file system on the disk (once, by one client), then a line in `/etc/fstab`:

```
mkfs.ext4 /dev/disk/by-path/ip-192.0.2.10:3260-iscsi-iqn.2009-04.com.example:photos-lun-0
blkid /dev/disk/by-path/ip-192.0.2.10:3260-iscsi-iqn.2009-04.com.example:photos-lun-0
```

```
UUID=0f1e2d3c-...   /srv/photos   ext4   _netdev   0 2
```

- **UUID** (or a label): the name of the file system, whatever the name of the disk is this time.
- **`_netdev`**: this disk needs the network. The mount is done after the network and after the logins of `open-iscsi`; when the machine stops, it is undone before
  the network goes. Without it, systemd takes the line for a local disk and waits for it before the network is there, in vain: the disk is not mounted, and many servers stop there, in *emergency mode*.
- **`nofail`**: the boot goes on without this disk. `mount`, too, says nothing then when the disk is not there: `findmnt` tells.

After a change: `systemctl daemon-reload`, then `mount /srv/photos`. Before a logout, `umount`: a logout pulls the disk out, mounted or not.
""")
            + info_subtitle(tr("Who may come in"), tag="access")
            + tr("""

### @@sec@@ The list of names

Each `tpg1` has attributes. Two of them make a target **open to everybody**:

| attribute | value | effect |
|---|---|---|
| `generate_node_acls` | `1` | an initiator without an ACL is let in |
| `demo_mode_write_protect` | `0` | and it may write |

`ls` shows `gen-acls` for such a target, `no-gen-acls` for one with a list. To close it, first the ACL of each client, then:

```
/iscsi/iqn.2009-04.com.example:music/tpg1 set attribute generate_node_acls=0
```

In that order, the clients at work notice nothing.

A name is not a proof: anybody may write it in their own `/etc/iscsi/initiatorname.iscsi`.

### @@sec@@ CHAP

With **CHAP** the two sides share a secret. The target sends a number drawn at random, the initiator answers with a hash of this number and of the secret: the
secret itself is not sent. The account is in the ACL, and `authentication` makes it compulsory:

```
/iscsi/iqn.2009-04.com.example:music/tpg1/acls/iqn.2009-04.com.example:laptop set auth userid=marie password=a-long-secret
/iscsi/iqn.2009-04.com.example:music/tpg1 set attribute authentication=1
```

On the client, in the record (here with `N` for `iscsiadm -m node -T iqn.2009-04.com.example:music -p 192.0.2.10`):

```
N -o update -n node.session.auth.authmethod -v CHAP
N -o update -n node.session.auth.username -v marie
N -o update -n node.session.auth.password -v a-long-secret
```

**Mutual CHAP**: the target proves who it is as well, with a second account. It is `mutual_userid` and `mutual_password` in the ACL, and
`node.session.auth.username_in` and `node.session.auth.password_in` in the record. The two secrets must be different. A client that has these two settings refuses a target
that does not know the secret; a client without them does not ask.

An account is only checked **at a login**. A session already open goes on when `authentication` changes, and fails at its next login: after a cut of the network,
or at the next boot. To try it: `umount`, `--logout`, `--login`, two seconds, `mount`.

CHAP protects the login. The blocks then travel **in clear**, without protection: see section @@ref:luks@@.
""")
            + info_subtitle(tr("One disk by two networks: multipath"), tag="multipath")
            + tr("""

A server with two addresses, on two networks, may be reached when one of the networks fails. The target listens on both, and the client opens **two sessions**, one
per address. It then has two disks, `/dev/sda` and `/dev/sdb`, that are the same one. **multipath** makes a single one of them:

```
                       +-- /dev/sda -- session 1 -- network 1 --+
 /dev/mapper/photos ---+                                        +--- target --- the volume
                       +-- /dev/sdb -- session 2 -- network 2 --+
```

`multipathd` recognises the disk by its number, the **WWID**: the same by the two paths. `lsblk -o NAME,WWN` or `/usr/lib/udev/scsi_id -g -u /dev/sda` gives it (the second one in the form
that multipath uses, with a `3` in front).

The configuration is `/etc/multipath.conf`, a file that does not exist after the installation:

```
defaults {
    find_multipaths yes
}
multipaths {
    multipath {
        wwid 36001405aaaaaaaaaaaaaaaaaaaaaaaaa
        alias photos
        path_selector "service-time 0"
        no_path_retry 6
    }
}
```

```
systemctl enable --now multipathd
multipath -ll
```

- **`find_multipaths yes`**: a map is made as soon as two paths lead to the same disk. The value without this line, `strict`, only takes the disks it already knows: no map appears.
- **`alias`**: the name in `/dev/mapper`, in place of the WWID.
- **`path_selector`**: which path the next request takes: `round-robin 0` (each in turn), `queue-length 0` (the one with the fewest requests waiting), `service-time 0` (the one that will
  answer first).
- **`no_path_retry`**: when **no** path is left, how many times to try again (every 5 seconds) before the programs get an error. Until then they wait.

The section `defaults` has the least weight: multipath knows many models of disks, and its own values for the model win over it. For the disks of LIO it sets, among others, `no_path_retry 12`. What is written
in `multipaths` wins over everything. After a change: `multipathd reconfigure`.

From now on, **only use `/dev/mapper/photos`**: for `mkfs`, for `mount`, in `/etc/fstab`. The disks `sda` and `sdb` belong to the map.

### @@sec@@ How long a failure lasts

When a network fails, nothing says so: the answers simply do not come. Three delays follow each other before the other path is used:

| setting of the record | default | |
|---|---|---|
| `node.conn[0].timeo.noop_out_interval` | 5 s | every so often, the client asks the target whether it is there |
| `node.conn[0].timeo.noop_out_timeout` | 5 s | without an answer after this time, the connection is lost |
| `node.session.timeo.replacement_timeout` | 120 s | the time the session has to come back; meanwhile its requests wait. Then they fail, and multipath sends them by the other path |

Two minutes are right for a disk with one path: better wait than fail. With two paths they are far too long.

`multipathd` changes the third one itself for the disks it manages: it sets **`fast_io_fail_tmo`**, 5 s without a line in the section `defaults` of `multipath.conf`. The value in use is
the *Recovery Timeout* of `iscsiadm -m session -P 3`, or:

```
grep . /sys/class/iscsi_session/session*/recovery_tmo
```

In `multipath -ll`, a path that failed is `failed faulty`; it comes back by itself, `active ready`, some seconds after the network.
""")
            + info_subtitle(tr("A disk that grows"), tag="grow")
            + tr("""

A volume may grow while its clients work. Each layer has to be told, from the server to the file system:

| layer | where | command |
|---|---|---|
| the volume | server | `lvextend -L 200M /dev/vg0/photos` |
| the target | server | nothing: LIO sees the new size |
| the disk | client | `iscsiadm -m node -T TARGET --rescan` |
| the map, with multipath | client | `multipathd resize map NAME` |
| the partition, if there is one | client | see below |
| the file system | client | `resize2fs DEVICE` (ext4), `xfs_growfs DIRECTORY` (XFS) |

`lsblk` shows how far one has come. Nothing is unmounted.

**A partition in use** keeps its start and gets a new end. `sfdisk` refuses to touch a disk in use unless it is told not to have the kernel read the whole table again; `partx` then
gives the kernel the new size of that partition alone:

```
echo ', +' | sfdisk --no-reread -N 1 /dev/sdb
partx -u /dev/sdb
```

`, +` = the same start, as large as possible; `-N 1` = partition number 1. The file system comes last, on the partition.

The other way, making a disk smaller, loses data: the file system first, then the volume, and never with XFS, which cannot shrink.
""")
            + info_subtitle(tr("When it does not work"), tag="diagnosis")
            + tr("""

Go from the network to the file system, and stop at the first step that fails:

1. Does the server answer? `ping`, then `iscsiadm -m discovery -t sendtargets -p ADDRESS`.
2. Is there a session? `iscsiadm -m session`. If not, try a login and read its message.
3. Is the disk there, and is it the right one? `lsblk -S`, `lsblk -f`, `ls -l /dev/disk/by-path`.
4. Can it be written? The column `RO` of `lsblk`.
5. Is it mounted, as `/etc/fstab` says? `findmnt --verify`, then `mount DIRECTORY`.
6. Will it be there after a boot? `node.startup`, the services, `saveconfig.json`.

| message | meaning |
|---|---|
| `login failed due to authorization failure` (24) | the target refuses: no ACL for the name of this initiator, **or** a wrong account. The message does not say which: see below |
| `non-retryable iSCSI login failure` (19) | with mutual CHAP: the target did not prove who it is |
| `connection timed out` (8) | nobody answers at the address of the record |
| `No records found` | no record with this name: discovery, or a typing mistake |
| `special device ... does not exist` | `/etc/fstab` names a disk that is not there, or no longer under this name |
| `cannot mount ... read-only`, `Read-only file system` | the disk is protected (`write_protect`), or the kernel found errors in the file system |

The journal tells the two refusals apart, a few seconds after the login:

| | no ACL for this name | wrong account |
|---|---|---|
| on the client, `journalctl -u iscsid` | initiator failed authorization with target | Initiator failed authentication with target |
| on the server, `dmesg` | the name, then: is not authorized to access | Security negotiation failed |

Without an ACL, compare the name with the ACL, letter by letter. On the client, the record tells which address, which account and which startup are
used: `iscsiadm -m node -T TARGET`.

A record is **not** updated when the server changes. When a target moves to another address, discovery (with `-o new`) makes a second record; the old one stays, until it is deleted.
""")
            + info_subtitle(tr("Two hosts, one disk"), tag="shared")
            + tr("""

ext4 and XFS are made for **one** machine. Each host keeps in its memory what it has read of the disk, and does not know that the other one has changed it: files disappear, the same block is given
to two files. iSCSI prevents nothing of that. Several hosts at once need a file system made for it (GFS2, OCFS2), or one host at a time, which is what a cluster does.

To be sure of *one at a time*, the disk itself may refuse the others: a **persistent reservation** (SCSI-3). Each host registers a key, a number of its choice, then one of them reserves the disk:

```
sg_persist --out --register --param-sark=0x1234 --param-aptpl /dev/sdb
sg_persist --out --reserve --param-rk=0x1234 --prout-type=5 /dev/sdb
```

`--param-sark` is the new key, `--param-rk` the one this host already has.

| type | who may write | who may read |
|---|---|---|
| 1, *write exclusive* | the one that reserved | everybody |
| 3, *exclusive access* | the one that reserved | the one that reserved |
| 5, *write exclusive, registrants only* | those that registered a key | everybody |
| 6, *exclusive access, registrants only* | those that registered a key | those that registered a key |

```
sg_persist --in --read-keys /dev/sdb
sg_persist --in --read-reservation /dev/sdb
sg_persist --in --read-full-status /dev/sdb          # with the name of each initiator
```

For the host that is kept out, a write ends with *Invalid exchange*, and `dmesg` says `reservation conflict`.

A reservation belongs to an initiator, not to a program: it is still there when the client has rebooted. The server forgets it at its own reboot, unless the key was registered with `--param-aptpl` (*activate persistence through
power loss*): it then writes the keys and the reservation in a file. To give a reservation up: `--release` with the same key and the same type. To take the place of a dead host: `--preempt`.
""")
            + info_subtitle(tr("Give the space back: discard"), tag="discard")
            + tr("""

A **thin** volume only takes blocks from its pool when they are written. When a client removes a file, the file system notes that its blocks are free, and nobody tells the server: the volume never becomes
smaller. `lvs` shows it, in the column `Data%`.

**Discard** (or *unmap*, or *trim*) is the command that says *these blocks no longer matter*. Each layer has to let it through:

| layer | setting |
|---|---|
| the target | `/backstores/block/NAME set attribute emulate_tpu=1` (0 at first), then a rescan by the client |
| the disk of the client | `lsblk -D`: `DISC-MAX` is no longer `0B` |
| the file system | `fstrim -v DIRECTORY` from time to time, or the mount option `discard`, at each removal |

The timer `fstrim.timer` runs `fstrim` once a week on what `/etc/fstab` mounts.
""")
            + info_subtitle(tr("What the network sees: encryption"), tag="luks")
            + tr("""

The blocks travel in clear. On the network of storage, a capture gives the content of the files:

```
tcpdump -i eth0 -A port 3260
```

A separate network for storage is the first protection. The second one is to encrypt **on the client**, with **LUKS**: the server and the network then only see encrypted blocks.

```
cryptsetup luksFormat DISK KEYFILE                     # once; what was in the disk is lost
cryptsetup open --key-file KEYFILE DISK photos         # -> /dev/mapper/photos
mkfs.ext4 /dev/mapper/photos
```

At each boot, two lines, both with `_netdev`. In `/etc/crypttab`, the UUID is that of the encrypted disk (`cryptsetup luksUUID DISK`):

```
photos   UUID=...   /etc/keys/photos.key   _netdev
```

and in `/etc/fstab`:

```
/dev/mapper/photos   /srv/photos   ext4   _netdev   0 2
```

The key file (`dd if=/dev/urandom of=/etc/keys/photos.key bs=64 count=1`) may only be read by root. Without it, or a passphrase added with `cryptsetup luksAddKey`, the data is lost for good.
""")
        )

    # -- states ------------------------------------------------------------------

    def _guest(self, machine: str, fresh: bool = False):
        """The guest on its networks, before what the lab puts on it (step 1)."""
        uml.start_guest(self, machine, disks=DISKS.get(machine, {}), memory=MEMORY[machine], fresh=fresh,
                        nets=[f"eth{i}" for i in range(len(_nets(machine)))])
        uml.guest_script(self, machine, network(self.data, machine))

    def _outside(self):
        """What is not in a guest: the machine of the grader, and the tool that cuts san_b under ``db``."""
        d = self.data
        self.cmd("probe", "; ".join(f"ip addr flush dev eth{i}; ip link set eth{i} up; ip addr add {d.ip('probe', net)}/24 dev eth{i}"
                                    for i, net in enumerate(_nets("probe"))))
        iscsi.install_probe(self, "probe")
        self.file("db", CUT_TOOL, CUT_SCRIPT, permissions=0o755)

    @sre_state(user_allowed=False)
    def initial(self):
        self._outside()
        for machine in MEMORY:
            self._guest(machine)
            uml.guest_script(self, machine, GIVEN[machine](self.data), step=2 if machine in SERVERS else 3)

    def save(self):
        for machine in MEMORY:                                   # what the clients keep in memory reaches the servers first
            uml.save_guest(self, machine, step=1 if machine in CLIENTS else 2)

    def restore(self):
        self._outside()
        for machine in MEMORY:                                   # the servers first: the clients log in at boot
            uml.restore_guest(self, machine, step=1 if machine in SERVERS else 2)

    def _again(self, *machines: str, blank=()):
        """Machines as at the beginning; the disks *blank* of ``array`` are emptied once their client has stopped using them."""
        d = self.data
        for machine in machines:
            self._guest(machine, fresh=True)
            uml.guest_script(self, machine, GIVEN[machine](d), step=2 if machine in SERVERS else 3)
        if blank:
            uml.guest_script(self, "array", blank_again(d, blank), step=2)

    @sre_state(user_allowed=True, description=tr("The network san_b fails under db for 45 seconds (part 4); it comes back by itself."))
    def cut_san_b(self):
        self.cmd("db", f"setsid -f {CUT_TOOL} {CUT_SECONDS} < /dev/null > /dev/null 2>&1")

    @sre_state(user_allowed=True, description=tr("Start vault again as at the beginning (part 1 is lost)."))
    def restart_vault(self):
        self._again("vault")

    @sre_state(user_allowed=True, description=tr("Start app again as at the beginning, its disks of array blank (part 2 and the bonus on encryption are lost)."))
    def restart_app(self):
        self._again("app", blank=("data", "safe"))

    @sre_state(user_allowed=True, description=tr("Start shelf, mail and files again as at the beginning (parts 3 and 5 and the bonuses on the reservation and on the thin volume are lost)."))
    def restart_shelf(self):
        self._again("shelf", "mail", "files")

    @sre_state(user_allowed=True, description=tr("Start db again as at the beginning, its disk of array blank (part 4 is lost)."))
    def restart_db(self):
        self._again("db", blank=("base",))

    @sre_state(user_allowed=True, description=tr("Start depot and spare again as at the beginning (part 6 is lost)."))
    def restart_depot(self):
        self._again("depot", "spare")

    def _apply(self, *solutions, reboot: bool = False, cut: bool = False):
        """The solutions, the servers first; then app stops and starts again, and san_b fails under db."""
        for step, machine, script in sorted((line for solution in solutions for line in solution), key=lambda line: line[0]):
            uml.guest_script(self, machine, script, step=step)
        if reboot:
            uml.tool(self, "app", "stop", step=3)
            uml.tool(self, "app", "start", step=3, timeout=uml.START_TIMEOUT)
        if cut:
            self.cmd("db", f"{CUT_TOOL} {CUT_SECONDS}", step=3, timeout=CUT_SECONDS + 60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the target of vault)."))
    def solve_part1(self):
        self._apply(solve_part1(self.data))

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the disk of app, a reboot; code word typed)."))
    def solve_part2(self):
        self._apply(solve_part2(self.data), reboot=True)

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the target of mail closed, CHAP both ways)."))
    def solve_part3(self):
        self._apply(solve_part3(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (multipath on db, then san_b fails for 45 seconds)."))
    def solve_part4(self):
        self._apply(solve_part4(self.data), cut=True)

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the two disks of files grown)."))
    def solve_part5(self):
        self._apply(solve_part5(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the three tickets of spare)."))
    def solve_part6(self):
        self._apply(solve_part6(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the reservation of mail)."))
    def solve_bonus_reservation(self):
        self._apply(solve_reservation(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the thin volume gets its blocks back)."))
    def solve_bonus_discard(self):
        self._apply(solve_discard(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the encrypted disk of app)."))
    def solve_bonus_encryption(self):
        self._apply(solve_encryption(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, code word typed."))
    def final(self):
        d = self.data
        self._apply(solve_part1(d), solve_part2(d), solve_encryption(d), solve_part3(d), solve_part4(d), solve_part5(d), solve_part6(d),
                    solve_reservation(d), solve_discard(d), reboot=True, cut=True)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

STRANGER = "stranger-{random}"            # a name nobody has: iscsi-probe draws the last part at each run
WRONG = "not-the-right-secret"


def probe_jobs(d) -> List[dict]:
    """What the machine of the grader tries (``lib/iscsi_probe.py``)."""
    vault, shelf, depot, array = d.ip("vault"), d.ip("shelf"), d.ip("depot"), d.ip("array", "san_a")
    stranger, mail = d.iqn(STRANGER), d.iqn("mail")
    good, back = (d.mail_user, d.mail_secret), (d.shelf_user, d.shelf_secret)
    account = (d.spare_user, d.spare_secret)
    jobs = [
        iscsi.job("vault_list", vault, d.iqn(d.writer)),
        iscsi.job("vault_list_b", d.ip("vault", "san_b"), d.iqn(d.writer)),
        iscsi.job("vault_writer", vault, d.iqn(d.writer), d.target("vault")),
        iscsi.job("vault_reader", vault, d.iqn(d.reader), d.target("vault")),
        iscsi.job("vault_stranger", vault, stranger, d.target("vault")),
        iscsi.job("mail_plain", shelf, mail, d.target("mailbox")),
        iscsi.job("mail_chap", shelf, mail, d.target("mailbox"), good, back),
        iscsi.job("mail_wrong", shelf, mail, d.target("mailbox"), (d.mail_user, WRONG)),
        iscsi.job("mail_stranger", shelf, stranger, d.target("mailbox")),
        iscsi.job("mail_stranger_chap", shelf, stranger, d.target("mailbox"), good),
        iscsi.job("growth", shelf, d.iqn("files"), d.target("growth")),
        iscsi.job("cluster", shelf, d.iqn("files"), d.target("cluster")),
        iscsi.job("safe", array, d.iqn("app"), d.target("safe")),
    ]
    for fault in d.tickets:
        chap = account if fault == SECRET else None
        jobs += [iscsi.job(fault, depot, d.iqn("spare"), d.target(fault), chap),
                 iscsi.job(f"{fault}_stranger", depot, stranger, d.target(fault), chap)]
        if fault == RENAMED:
            jobs.append(iscsi.job("renamed_old", depot, d.spare_old_name, d.target(fault)))
    return jobs


def ticks_cmd(directory: str) -> str:
    """How many times the recorder wrote during the last whole cut of san_b, once the delay to use the other path has passed."""
    return (f"set -- $(awk '$1 == \"begin\" {{b = $2}} $1 == \"end\" && b {{last = b \" \" $2; b = 0}} END {{print last}}' {CUTS}); "
            f"[ $# = 2 ] && tail -n 100000 {directory}/ticks | awk -v b=$(($1 + {CUT_GRACE})) -v e=$2 '$1 >= b && $1 <= e {{n++}} END {{print n + 0}}'")


def _int(text: str) -> int:
    words = text.split()
    return int(words[0]) if words and words[0].isdigit() else 0


def _fs_size(text: str) -> int:
    """The bytes of a file system: from ``dumpe2fs -h`` (ext4) or ``xfs_info``."""
    ext4 = re.search(r"^Block count:\s+(\d+)$.*^Block size:\s+(\d+)$", text, re.MULTILINE | re.DOTALL)
    xfs = re.search(r"^data\s+=\s+bsize=(\d+)\s+blocks=(\d+)", text, re.MULTILINE)
    found = ext4 or xfs
    return int(found[1]) * int(found[2]) if found else 0


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _read(self, machine: str, commands: Dict[str, str]) -> Dict[str, str]:
        """The output of each command in the guest of a machine, in one test ("" for one that did not end)."""
        found = parse_marked(self.test(machine, uml.guest_cmd(marked_cmd(commands)), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        return {key: found.get(key, ("", None))[0] for key in commands}

    def _server(self, machine: str, **commands):
        """What it serves, whether each target comes back at a boot, and the other outputs."""
        found = self._read(machine, {**iscsi.TARGET_CMDS, **commands})
        running, saved = iscsi.Config(found["running"]), iscsi.Config(found["saved"])
        enabled = found["enabled"].strip() == "enabled"
        return running, lambda role: enabled and iscsi.lasting(running, saved, self.get_data().target(role)), found

    def _client(self, machine: str, places, **commands):
        """Its sessions, disks and mounts, the other outputs, and whether a directory has the right content."""
        d = self.get_data()
        sums = {f"sum_{role}": f"timeout -s KILL 8 sha256sum {d.place(role)}/{ABOUT}" for role in places}
        found = self._read(machine, {**iscsi.INITIATOR_CMDS, **sums, **commands})
        client = iscsi.Initiator(found)

        def intact(role: str) -> bool:
            return found[f"sum_{role}"].split()[:1] == [_sha(about(d, role))] and client.stands_on(d.place(role), d.serial(role))
        return client, intact, found

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        probe = iscsi.Probe(self.test("probe", iscsi.probe_cmd(probe_jobs(d)), timeout=60)[0])
        vault, vault_lasts, _ = self._server("vault")
        app, _, app_more = self._client("app", (), boots=f"cat {FIRST_BOOT} /proc/sys/kernel/random/boot_id", crypttab="cat /etc/crypttab")
        shelf, shelf_lasts, shelf_more = self._server("shelf", thin=f"lvs --noheadings -o data_percent {VG}/{d.names['thin']}",
                                                      kept=f"cat {iscsi.RESERVATIONS}/aptpl_{d.serial('shared')}")
        shared = iscsi.disk_path(d.serial("shared"))
        mail, mail_intact, mail_more = self._client("mail", ("mailbox",), holder=f"sg_persist --in --read-full-status {shared}")
        db, _, db_more = self._client("db", (), **iscsi.MULTIPATH_CMDS, ticks=ticks_cmd(d.place("base")))
        files, files_intact, files_more = self._client(
            "files", ("plain", "parted", "thin"), plain=f"dumpe2fs -h $(findmnt -no SOURCE {d.place('plain')})",
            parted=f"xfs_info {d.place('parted')}", timer="systemctl is-enabled fstrim.timer")
        _, depot_lasts, _ = self._server("depot")
        spare, spare_intact, _ = self._client("spare", tuple(d.tickets))

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("iSCSI: this session"),
            hash="ee739a1be2f18b1f",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machines of the part you want to do; you work as **root**. The parts are
**independent**, in any order.

| part | you work on | with |
|---|---|---|
| 1 - a target from nothing | `vault` | `{writer}`, `{reader}` to test |
| 2 - a disk for a client | `app` | `array` |
| 3 - who may come in | `shelf`, `mail` | |
| 4 - one disk by two networks | `db` | `array` |
| 5 - disks that grow | `shelf`, `files` | |
| 6 - repairs | `depot`, `spare` | |

| network | addresses | machines |
|---|---|---|
| `san_a` | {san_a} | servers: `vault` {vault_a}, `array` {array_a}, `shelf` {shelf}, `depot` {depot}; clients: `app` {app}, `mail` {mail}, `files` {files}, `db` {db_a}, `spare` {spare} |
| `san_b` | {san_b} | `vault` {vault_b}, `array` {array_b}, `db` {db_b} |

- **Every name of this lab starts with `{prefix}`**: the initiator of the machine `mail` is `{prefix}mail`; the target `NAME` is `{prefix}NAME`.
- The volumes of a server are in the group `san`: `/dev/san/NAME`. A client mounts the disk `NAME` on `/srv/NAME`.
- `array` belongs to somebody else: it has no terminal, and there is nothing to change there.
- The machines have a kernel of their own: you may `reboot` them (about ten seconds; the terminal comes back by itself).
- The states *Start ... again* give machines back as they were at the beginning.

The evaluation logs in to your targets from another machine, under several names, and reads the configuration of the clients.
""").format(writer=d.writer, reader=d.reader, san_a=d.nets.san_a, san_b=d.nets.san_b, vault_a=d.ip("vault"), array_a=d.ip("array"),
            shelf=d.ip("shelf"), depot=d.ip("depot"), app=d.ip("app"), mail=d.ip("mail"), files=d.ip("files"), db_a=d.ip("db"),
            spare=d.ip("spare"), vault_b=d.ip("vault", "san_b"), array_b=d.ip("array", "san_b"), db_b=d.ip("db", "san_b"), prefix=d.iqn(""))
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies every part and every bonus; `solve_part1` to `solve_part6`,
`solve_bonus_reservation`, `solve_bonus_discard` and `solve_bonus_encryption` do one at a time. The machines are User Mode Linux guests (a Linux kernel that is an ordinary process of the
container): *Connect* opens a terminal in the guest. The grading uses an iSCSI client of its own on a hidden machine, `probe` ({probe_a} on `san_a`, {probe_b} on `san_b`): these addresses show in
the logs of the servers. It never writes on a disk. The tickets of part 6 are drawn among six; here: {tickets}.
""").format(probe_a=d.ip("probe"), probe_b=d.ip("probe", "san_b"), tickets=", ".join(d.tickets))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A target from nothing"))
        first, second, target = d.names["first"], d.names["second"], d.target("vault")
        self.question_dummy(
            section=self.section(0),
            title=tr("One target, two disks"),
            hash="69fc0335268a2580",
            description=tr("""
Section @@ref:target@@. `vault` has two volumes, `/dev/san/{first}` and `/dev/san/{second}`, and serves nothing yet. With `targetcli`, create the target

`{target}`

with `{first}` as **LUN 0** and `{second}` as **LUN 1**. It must listen on the address of `vault` in `san_a`, **{address}**, and on no other one.
""").format(first=first, second=second, target=target, address=d.ip("vault"))
            + hint(tr("""
**Hint 1.** Section @@ref:target@@ has every command, in the right order: the backstores, the target, its portals, its LUNs. `ls` shows where you are.
"""))
            + hint(tr("""
**Hint 2.**

- The LUNs are numbered in the order in which you create them.
- A portal `0.0.0.0:3260` came with the target: it listens on both networks. Remove it, then create yours.
- From `{writer}`: `iscsiadm -m discovery -t sendtargets -p {address}` must show the target with this address only, and the same command with {other} must be refused.
""").format(writer=d.writer, address=d.ip("vault"), other=d.ip("vault", "san_b")), level=2)
            + hint(tr("""
**Hint 3.** In `targetcli`:

```
{commands}```
""").format(commands=targetcli_part1(d)), level=3)
            + instructor(tr("""
**Solution.** In `targetcli`:

```
{commands}```

The name of a backstore is free; that of the target is not.
""").format(commands=targetcli_part1(d))),
        )
        info = vault.target(target)
        address = f"{d.ip('vault')}:{iscsi.PORT}"
        portal_ok = probe.targets("vault_list").get(target.lower()) == {address} and probe.absent("vault_list_b")
        volumes = [{f"/dev/{VG}/{name}", f"/dev/mapper/{VG}-{name}"} for name in (first, second)]
        luns = dict(info.luns) if info else {}
        volumes_ok = set(luns) == {0, 1} and all(luns[i].device in volumes[i] for i in (0, 1))
        self._element("portal", 4, part1, portal_ok, tr("the target on one address only"))
        self._element("volumes", 3, part1, volumes_ok, tr("the two volumes, LUN 0 and LUN 1"))

        self.question_dummy(
            section=self.section(0),
            title=tr("One writes, the other reads"),
            hash="993c1b039e825df8",
            description=tr("""
Section @@ref:target@@. Two machines may use this target, by the name of their initiator, without a password:

- `{writer}` (`{writer_iqn}`) sees the two disks, and writes on both;
- `{reader}` (`{reader_iqn}`) sees **only `{second}`**, and cannot write on it;
- anybody else is refused.

All this must be there after a reboot of `vault`. Test from `{writer}` and from `{reader}`, then log out.
""").format(writer=d.writer, reader=d.reader, writer_iqn=d.iqn(d.writer), reader_iqn=d.iqn(d.reader), second=second)
            + hint(tr("""
**Hint 1.** One ACL per initiator. Section @@ref:target@@ shows how an ACL is created without any disk, then given a single one. What is saved, and what is loaded at a boot, is at the end of the same section.
"""))
            + hint(tr("""
**Hint 2.**

- For `{writer}`, the ACL as it is created is right: all the disks, for writing.
- For `{reader}`: `add_mapped_luns=false`, then one mapped LUN with `write_protect=1`. `ls` must show `({second} ... ro)`.
- `exit` saves. The service `rtslib-fb-targetctl` is not enabled yet.
""").format(writer=d.writer, reader=d.reader, second=second), level=2)
            + hint(tr("""
**Hint 3.** In `targetcli`:

```
{commands}exit
```

then in the shell: `systemctl enable rtslib-fb-targetctl`.
""").format(commands=targetcli_access1(d)), level=3)
            + instructor(tr("""
**Solution.** In `targetcli`:

```
{commands}exit
```

then:

```
systemctl enable rtslib-fb-targetctl
```

To test on `{reader}`:

```
iscsiadm -m discovery -t sendtargets -p {address}
iscsiadm -m node -T {target} -p {address} --login
sleep 2
lsblk -S -o NAME,MODEL,RO
iscsiadm -m node -T {target} -p {address} --logout
```

The points *at boot* need the rest of this question, the service enabled, and `saveconfig.json` equal to what runs. The number that the disk has for `{reader}` is free.
""").format(commands=targetcli_access1(d), reader=d.reader, target=target, address=d.ip("vault"))),
        )
        sizes = {first: d.sizes["first"] * MIB, second: d.sizes["second"] * MIB}
        seen = {name: sorted((lun.get("size"), lun.get("read_only")) for lun in probe.luns(f"vault_{name}").values()) for name in ("writer", "reader")}
        writer_ok = seen["writer"] == sorted((size, False) for size in sizes.values())
        reader_ok = seen["reader"] == [(sizes[second], True)]
        self._element("writer", 4, part1, writer_ok, tr("one initiator writes on both disks"))
        self._element("reader", 3, part1, reader_ok, tr("the other one reads one disk"))
        self._element("nobody_else", 2, part1, (writer_ok or reader_ok) and probe.refused("vault_stranger"), tr("anybody else is refused"))
        self._element("at_boot", 2, part1, portal_ok and writer_ok and reader_ok and vault_lasts("vault"), tr("the target comes back at a boot"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - A disk for a client"))
        self.increment_section_counter(0)
        name, target, array, app_iqn = d.names["data"], d.target("app"), d.ip("array"), d.iqn("app")
        place, disk = d.place("data"), by_path(d, "app", "array")
        self.question_dummy(
            section=self.section(0),
            title=tr("A name for app"),
            hash="c5092b697ba4d6f0",
            description=tr("""
Section @@ref:initiator@@. `app` still has the name that its installation drew. The people who run `array` gave a disk to the initiator `{iqn}`. Give this name to `app`.
""").format(iqn=app_iqn)
            + hint(tr("""
**Hint 1.** The first paragraph of section @@ref:initiator@@: a file, then a service.
"""))
            + hint(tr("""
**Hint 2.** The file has one line, `InitiatorName=` and the name, without a blank. The daemon only reads it when it starts.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
echo 'InitiatorName={iqn}' > /etc/iscsi/initiatorname.iscsi
systemctl restart iscsid
```
""").format(iqn=app_iqn), level=3)
            + instructor(tr("""
**Solution.**

```
echo 'InitiatorName={iqn}' > /etc/iscsi/initiatorname.iscsi
systemctl restart iscsid
```
""").format(iqn=app_iqn)),
        )
        sessions = app.sessions_of(target)
        name_ok = app.name == app_iqn.lower() and all(session.initiator == app.name for session in sessions)
        self._element("name", 3, part2, name_ok, tr("the name of the initiator"))

        self.question_dummy(
            section=self.section(0),
            title=tr("One target among several"),
            hash="09d350525c8e0a52",
            description=tr("""
Section @@ref:initiator@@. Ask `array` ({array}) for its targets, then log in to `{target}`, **and to no other one**: the others belong to other machines. `app` must log in to it by itself at each boot.
""").format(array=array, target=target)
            + hint(tr("""
**Hint 1.** Discovery, then a login with `-T`, then one setting of the record. The name of the target is in the list that the discovery prints.
"""))
            + hint(tr("""
**Hint 2.**

- *authorization failure*: look at the name of the initiator, and at whether `iscsid` was started again.
- The setting is `node.startup`. The service that logs in at a boot is not enabled yet.
- `iscsiadm -m session` must show one line for this target.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
iscsiadm -m discovery -t sendtargets -p {array} -o new
iscsiadm -m node -T {target} -p {array} --login
iscsiadm -m node -T {target} -p {array} -o update -n node.startup -v automatic
systemctl enable open-iscsi
```
""").format(array=array, target=target), level=3)
            + instructor(tr("""
**Solution.**

```
iscsiadm -m discovery -t sendtargets -p {array} -o new
iscsiadm -m node -T {target} -p {array} --login
iscsiadm -m node -T {target} -p {array} -o update -n node.startup -v automatic
systemctl enable open-iscsi
```

`iscsiadm -m node --login`, without `-T`, tries every record: the target of the bonus, `{safe}`, lets `app` in as well (no point lost for it), the others refuse.
""").format(array=array, target=target, safe=d.target("safe"))),
        )
        mine = {target.lower(), d.target("safe").lower()}
        automatic = app.automatic()
        session_ok = (len(sessions) == 1 and sessions[0].address == array and automatic.get(target.lower()) == {array} and app.logs_in_at_boot
                      and {session.target for session in app.sessions} | set(automatic) <= mine)
        self._element("session", 4, part2, session_ok, tr("one session, opened at each boot"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A file system that comes back"),
            hash="ef0578059a8b4460",
            description=tr("""
Sections @@ref:initiator@@ and @@ref:mount@@. This target has two disks. The one named `{name}` ({size} MiB) is blank: make an **ext4** file system on it, and mount it on `{place}`, now and at each boot,
by a name that does not change.

Then **reboot `app`**, and check that the file system is mounted.
""").format(name=name, size=d.sizes["data"], place=place)
            + hint(tr("""
**Hint 1.** `lsblk -S` shows which disk is which: `sda` and `sdb` say nothing. Section @@ref:mount@@ has the line of `/etc/fstab`, and why its option matters.
"""))
            + hint(tr("""
**Hint 2.**

- `blkid` gives the UUID once the file system is made.
- Without `_netdev`, the boot waits for this disk before the network is there: half a minute lost, and nothing mounted.
- Before the reboot: `systemctl daemon-reload`, `mount {place}`, `findmnt {place}`.
""").format(place=place), level=2)
            + hint(tr("""
**Hint 3.**

```
mkfs.ext4 {disk}
mkdir -p {place}
blkid -s UUID -o value {disk}
```

In `/etc/fstab`, with this UUID:

```
UUID=...  {place}  ext4  _netdev  0 2
```
""").format(disk=disk, place=place), level=3)
            + instructor(tr("""
**Solution.**

```
mkfs.ext4 {disk}
mkdir -p {place}
echo "UUID=$(blkid -s UUID -o value {disk}) {place} ext4 _netdev 0 2" >> /etc/fstab
systemctl daemon-reload
mount {place}
reboot
```

A label or a name of `/dev/disk/by-...` is accepted, not `/dev/sda`. The points of the reboot need the first ones: the file system is mounted, and `app` has booted again since the start of the project.
""").format(disk=disk, place=place)),
        )
        block = app.mounted(place)
        mount_ok = (block is not None and block.fstype == "ext4" and app.stands_on(place, d.serial("data")) and app.writable(place)
                    and app.in_fstab(place))
        boots = app_more["boots"].split()
        self._element("mounted", 5, part2, mount_ok, tr("ext4 on the right disk, mounted and in /etc/fstab"))
        self._element("rebooted", 3, part2, mount_ok and session_ok and len(boots) == 2 and boots[0] != boots[1],
                      tr("still there after a reboot"))

        q = self.question_form(
            section=self.section(0),
            title=tr("A disk that cannot be written"),
            hash="c024ec6a0e96f108",
            description=tr("""
Sections @@ref:initiator@@ and @@ref:mount@@. The second disk of this target, `{notes}`, already has a file system, and `array` does not let `app` write on it. Mount it on `/mnt`, by hand, and read the code word in the
file `{code}`.
""").format(notes=d.names["notes"], code=CODE_FILE)
            + hint(tr("""
**Hint 1.** `lsblk -S` for its name. `mount` alone is enough: it sees that the disk is protected, says so, and goes on read only.
"""))
            + hint(tr("""
**Hint 2.** Without a session with `{target}`, there is no disk: see the question before. Do not make a file system on this one: it already has one.
""").format(target=target), level=2)
            + hint(tr("""
**Hint 3.**

```
mount -o ro {disk} /mnt
cat /mnt/{code}
umount /mnt
```
""").format(disk=by_path(d, "app", "array", 1), code=CODE_FILE), level=3)
            + instructor(tr("""
**Solution.**

```
mount -o ro {disk} /mnt
cat /mnt/{code}
umount /mnt
```

The code word is `{word}`.
""").format(disk=by_path(d, "app", "array", 1), code=CODE_FILE, word=d.code_word))
            + tr("""
Code word: @@{code:.*}@@
"""),
            cheat_answers={"final": {"code": d.code_word}, "solve_part2": {"code": d.code_word}},
        )
        self._element("code_word", 3, part2, same(q.get("code"), d.code_word), tr("the code word"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Who may come in"))
        self.increment_section_counter(0)
        name, target, mail_iqn, place = d.names["mailbox"], d.target("mailbox"), d.iqn("mail"), d.place("mailbox")
        record = f"iscsiadm -m node -T {target} -p {d.ip('shelf')}"
        self.question_dummy(
            section=self.section(0),
            title=tr("An open door"),
            hash="542efbc044144d49",
            description=tr("""
Section @@ref:access@@. On `shelf`, the target `{target}` lets **everybody** in, and everybody may write. Only `mail` (`{iqn}`) uses it: the disk is mounted there on `{place}`.

On `shelf`, keep the door open for `mail` alone, **without interrupting it**: the disk stays mounted, and `mail` goes on writing. Do not touch the other targets of `shelf`.
""").format(target=target, iqn=mail_iqn, place=place)
            + hint(tr("""
**Hint 1.** Two changes, in the right order: the client first gets what lets it in by name, then the door is closed to the others.
"""))
            + hint(tr("""
**Hint 2.**

- `ls /iscsi/{target}` in `targetcli` shows `gen-acls` now; it must show `no-gen-acls`, with one ACL.
- The attribute belongs to `tpg1` of this target: `set attribute ...` with its path in front.
- On `mail`, `touch {place}/x` must work all the time.
""").format(target=target, place=place), level=2)
            + hint(tr("""
**Hint 3.** In `targetcli`:

```
{commands}```
""").format(commands=targetcli_part3(d)), level=3)
            + instructor(tr("""
**Solution.** On `shelf`, in `targetcli`:

```
{commands}```

A target remembers the initiators without an ACL that came in while it was open, until the next boot (`cache_dynamic_acls`): the grading tries with a name that was never seen.
""").format(commands=targetcli_part3(d))),
        )
        session = next(iter(mail.sessions_of(target)), None)
        node = mail.node(target, d.ip("shelf"))
        mail_works = session is not None and mail_intact("mailbox") and mail.writable(place)
        by_name = probe.login("mail_plain") or probe.login("mail_chap")
        closed_ok = mail_works and by_name and probe.refused("mail_stranger") and probe.refused("mail_stranger_chap")
        self._element("closed", 5, part3, closed_ok, tr("only mail comes in, and it goes on working"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A password: CHAP"),
            hash="25db3bc91c5b34e1",
            description=tr("""
Section @@ref:access@@. A name is easy to copy. From now on `mail` must also give an account to use `{target}`:

- user `{user}`;
- secret `{secret}`.

Set it on `shelf`, then on `mail`. `mail` must have logged in **with** this account: close its session and open it again, properly. In the end the disk is mounted on `{place}` as before, and will be at each boot.
""").format(target=target, user=d.mail_user, secret=d.mail_secret, place=place)
            + hint(tr("""
**Hint 1.** On `shelf`, two lines: the account is in the ACL of `mail`, what makes it compulsory is in `tpg1`. On `mail`, three settings of the record.
"""))
            + hint(tr("""
**Hint 2.**

- An open session is not checked again: that `mail` still works proves nothing. `umount {place}`, logout, login, `mount {place}`.
- *authorization failure* at the login: compare the user and the secret on the two sides. `iscsiadm -m node -T {target}` shows the user of the record, `-S` also the secret.
- `iscsiadm -m session -P 3` shows the user of the session, under `CHAP`.
""").format(place=place, target=target), level=2)
            + hint(tr("""
**Hint 3.** On `shelf`, in `targetcli`:

```
{commands}```

On `mail`, with these three settings of the record: `node.session.auth.authmethod` = `CHAP`, `node.session.auth.username` = `{user}`, `node.session.auth.password` = `{secret}`:

```
{record} -o update -n NAME -v VALUE
umount {place}
{record} --logout
{record} --login
sleep 2
mount {place}
```
""").format(commands=targetcli_chap(d), record=record, user=d.mail_user, secret=d.mail_secret, place=place), level=3)
            + instructor(tr("""
**Solution.** On `shelf`, in `targetcli`:

```
{commands}```

On `mail`:

```
{record} -o update -n node.session.auth.authmethod -v CHAP
{record} -o update -n node.session.auth.username -v {user}
{record} -o update -n node.session.auth.password -v {secret}
umount {place}
{record} --logout
{record} --login
sleep 2
mount {place}
```
""").format(commands=targetcli_chap(d), record=record, user=d.mail_user, secret=d.mail_secret, place=place)),
        )
        chap_ok = probe.login("mail_chap") and probe.refused("mail_plain") and probe.refused("mail_wrong")
        at_boot = node is not None and node.automatic and mail.logs_in_at_boot and mail.in_fstab(place)
        self._element("chap_target", 3, part3, chap_ok, tr("shelf wants the account"))
        self._element("chap_client", 3, part3, mail_works and session.username == d.mail_user and at_boot, tr("mail logs in with it"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The other way too"),
            hash="081f224be04ed37e",
            description=tr("""
Section @@ref:access@@. `mail` wants to be sure that it talks to `shelf`, and not to a machine that took its address. Add **mutual CHAP**: `shelf` proves who it is with

- user `{user}`;
- secret `{secret}`.

Here too, `mail` must have logged in with it. Everything done on `shelf` in this part must be there after a reboot.
""").format(user=d.shelf_user, secret=d.shelf_secret)
            + hint(tr("""
**Hint 1.** The same two places as in the question before: the ACL on `shelf`, the record on `mail`. The names of the settings are a little different: section @@ref:access@@.
"""))
            + hint(tr("""
**Hint 2.**

- `mutual_userid` and `mutual_password` in the ACL, `username_in` and `password_in` in the record.
- *non-retryable iSCSI login failure*: `shelf` answered with something else than what `mail` expects.
- After `targetcli`, look at the end of section @@ref:target@@: is it saved?
"""), level=2)
            + hint(tr("""
**Hint 3.** On `shelf`, in `targetcli`:

```
{commands}exit
```

On `mail`, two settings of the record, then the same commands as before (`umount`, logout, login, `sleep 2`, `mount`):

```
{record} -o update -n node.session.auth.username_in -v {user}
{record} -o update -n node.session.auth.password_in -v {secret}
```
""").format(commands=targetcli_mutual(d), record=record, user=d.shelf_user, secret=d.shelf_secret), level=3)
            + instructor(tr("""
**Solution.** On `shelf`, in `targetcli`:

```
{commands}exit
```

On `mail`:

```
{record} -o update -n node.session.auth.username_in -v {user}
{record} -o update -n node.session.auth.password_in -v {secret}
umount {place}
{record} --logout
{record} --login
sleep 2
mount {place}
```

The points *at boot* need the list of the first question and the account of the second one. The service is already enabled on `shelf`: only `saveconfig` can be missing.
""").format(commands=targetcli_mutual(d), record=record, user=d.shelf_user, secret=d.shelf_secret, place=place)),
        )
        self._element("mutual_target", 2, part3, probe.proved("mail_chap"), tr("shelf proves who it is"))
        self._element("mutual_client", 3, part3, mail_works and session.username_in == d.shelf_user and at_boot, tr("mail asks for the proof"))
        self._element("access_at_boot", 3, part3, closed_ok and chap_ok and shelf_lasts("mailbox"), tr("the same after a reboot of shelf"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - One disk by two networks"))
        self.increment_section_counter(0)
        name, target, place, wwid = d.names["base"], d.target("base"), d.place("base"), iscsi.wwid(d.serial("base"))
        array_a, array_b = d.ip("array"), d.ip("array", "san_b")
        self.question_dummy(
            section=self.section(0),
            title=tr("Two sessions, one disk"),
            hash="c338d215af0c3976",
            description=tr("""
Section @@ref:multipath@@. `array` serves the target `{target}` on its two addresses, {array_a} and {array_b}. On `db`, whose initiator already has the right name:

- open a session by **each** of the two addresses, now and at each boot;
- make **one** disk of the two, `/dev/mapper/{name}`, with `multipath`, now and at each boot;
- for this disk, the next request takes the path that `{selector} 0` chooses, and when no path is left the requests are tried again **{retries} times** before the programs get an error.

There is no `/etc/multipath.conf` yet. Do not log in to the other targets of `array`.
""").format(target=target, array_a=array_a, array_b=array_b, name=name, selector=d.selector, retries=d.retries)
            + hint(tr("""
**Hint 1.** One discovery gives the two addresses. Then `/etc/multipath.conf` as in section @@ref:multipath@@, with the number of your disk.
"""))
            + hint(tr("""
**Hint 2.**

- Without `-p`, `iscsiadm -m node -T TARGET --login` opens all the sessions of a target.
- No map in `multipath -ll`? See `find_multipaths` in the course.
- The map is there, but not with your values? `defaults` loses against what multipath knows of this model of disk. `multipathd show config local` shows what it understood of your file.
- Two services must be enabled: the one that logs in, and `multipathd`.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
iscsiadm -m discovery -t sendtargets -p {array_a}
iscsiadm -m node -T {target} -o update -n node.startup -v automatic
iscsiadm -m node -T {target} --login
sleep 2
/usr/lib/udev/scsi_id -g -u {disk}
```

`/etc/multipath.conf` (the line `fast_io_fail_tmo` is for the next question):

```
{conf}```

```
systemctl enable open-iscsi
systemctl enable --now multipathd
```
""").format(array_a=array_a, target=target, disk=by_path(d, "base", "array"), conf=multipath_conf(d)), level=3)
            + instructor(tr("""
**Solution.**

```
iscsiadm -m discovery -t sendtargets -p {array_a}
iscsiadm -m node -T {target} -o update -n node.startup -v automatic
iscsiadm -m node -T {target} --login
```

`/etc/multipath.conf`, with what the next question asks for (`fast_io_fail_tmo`):

```
{conf}```

```
systemctl enable open-iscsi
systemctl enable --now multipathd
multipath -ll
```
""").format(array_a=array_a, target=target, conf=multipath_conf(d))),
        )
        sessions, both = db.sessions_of(target), {array_a, array_b}
        sessions_ok = ({session.address for session in sessions} == both and db.automatic().get(target.lower()) == both and db.logs_in_at_boot
                       and {session.target for session in db.sessions} <= {target.lower(), d.target("vault").lower()})
        path_disks = frozenset().union(*(session.disks for session in sessions))
        found = db.map(wwid)
        map_ok = found is not None and found.name == name and len(found.paths & path_disks) == 2 and db.multipath_at_boot
        self._element("two_sessions", 4, part4, sessions_ok, tr("a session by each network, at each boot"))
        self._element("map", 3, part4, map_ok, tr("one disk with two paths, under its name"))
        self._element("policy", 4, part4, map_ok and found.selector == d.selector and found.queueing == f"{d.retries} chk",
                      tr("how a path is chosen, and what happens without any"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Give a dead path up sooner"),
            hash="967628be4e991d9a",
            description=tr("""
Section @@ref:multipath@@, *How long a failure lasts*. For the two sessions of `db`:

- the client asks the target whether it is there every **{ping} seconds**, and waits **{ping} seconds** for the answer;
- a session that is lost has **{patience} seconds** to come back; then its requests take the other path.
""").format(ping=d.ping, patience=d.patience)
            + hint(tr("""
**Hint 1.** Three settings. Two are in the records only. The third one also has a master in `multipath.conf`: which value is in use in the end?
"""))
            + hint(tr("""
**Hint 2.**

- A setting of a record counts from the next login: logout, login. If the disk is mounted, unmount it first.
- `grep . /sys/class/iscsi_session/session*/recovery_tmo` must show {patience} twice. If it shows 5, `multipathd` decided: `fast_io_fail_tmo`, in the section `defaults`, then `multipathd reconfigure`.
- After the login, the map is back a second or two later: `multipath -ll`.
""").format(patience=d.patience), level=2)
            + hint(tr("""
**Hint 3.** In the section `defaults` of `/etc/multipath.conf`: `fast_io_fail_tmo {patience}`. For the records, with these three settings and their values:

```
iscsiadm -m node -T {target} -o update -n NAME -v VALUE
```

```
{settings}
```

then a logout, a login, and `multipathd reconfigure`.
""").format(patience=d.patience, target=target, settings="\n".join(f"{key} = {value}" for key, value in session_settings(d).items())), level=3)
            + instructor(tr("""
**Solution.**

```
{updates}
iscsiadm -m node -T {target} --logout
iscsiadm -m node -T {target} --login
```

and `fast_io_fail_tmo {patience}` in the section `defaults` of `/etc/multipath.conf`, then `multipathd reconfigure`. `/dev/mapper/{name}` is back a second or two after the login (`multipath -ll`).

The grading reads the two first settings in the records, and the third one where the kernel has it (`recovery_tmo`).
""").format(updates="\n".join(f"iscsiadm -m node -T {target} -o update -n '{key}' -v {value}" for key, value in session_settings(d).items()),
            target=target, patience=d.patience, name=name)),
        )
        nodes = [db.node(target, address) for address in (array_a, array_b)]
        pings = [f"node.conn[0].timeo.noop_out_{what}" for what in ("interval", "timeout")]
        delays_ok = (len(sessions) == 2 and all(session.recovery == d.patience for session in sessions)
                     and all(node is not None and node.settings.get(key) == str(d.ping) for node in nodes for key in pings))
        self._element("delays", 3, part4, delays_ok, tr("the three delays of the two sessions"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A network fails"),
            hash="e11b1da561ffc0b1",
            description=tr("""
Sections @@ref:mount@@ and @@ref:multipath@@. Make an **ext4** file system on `/dev/mapper/{name}` and mount it on `{place}`, now and at each boot.

A service of `db`, `recorder`, waits for this mount: it then writes the time in `{place}/ticks`, once a second, and makes sure each time that it is on the disk.

Then apply the state **The network san_b fails under db for 45 seconds**, and follow what happens in `{place}/ticks` and with `multipath -ll`. The writes may stop for some time; they must **go on before the network
comes back**: {grace} seconds after the cut at the latest. When you change something, apply the state again: the last cut counts.
""").format(name=name, place=place, grace=CUT_GRACE)
            + hint(tr("""
**Hint 1.** The file system is on the map, not on `/dev/sda` nor on `/dev/sdb`. The rest depends on the two questions before.
"""))
            + hint(tr("""
**Hint 2.**

- `mkfs` says *apparently in use by the system*: this is one of the two paths, use `/dev/mapper/{name}`.
- `tail -f {place}/ticks` in a terminal, `date +%s` in another one: the difference is the time without a write.
- `cat {cuts}` shows when each cut began and ended. A path that failed is back some seconds after the end.
""").format(name=name, place=place, cuts=CUTS), level=2)
            + hint(tr("""
**Hint 3.**

```
mkfs.ext4 /dev/mapper/{name}
echo '/dev/mapper/{name} {place} ext4 _netdev 0 2' >> /etc/fstab
systemctl daemon-reload
mount {place}
```

then the state, and one minute of patience before the evaluation.
""").format(name=name, place=place), level=3)
            + instructor(tr("""
**Solution.**

```
mkfs.ext4 /dev/mapper/{name}
echo '/dev/mapper/{name} {place} ext4 _netdev 0 2' >> /etc/fstab
systemctl daemon-reload
mount {place}
```

then the state `cut_san_b`: what `db` sends on `san_b` is lost for 45 seconds (`tc ... blackhole` on the machine, outside of the guest). The writes stop for at most {ping} + {ping} + {patience} seconds. The grading counts the lines
written between {grace} seconds after the beginning of the last whole cut and its end. The points of the cut need those of the mount.
""").format(name=name, place=place, ping=d.ping, patience=d.patience, grace=CUT_GRACE)),
        )
        block = db.mounted(place)
        base_ok = (map_ok and block is not None and block.type == "mpath" and block.name == name and block.fstype == "ext4" and db.writable(place)
                   and db.in_fstab(place))
        self._element("on_the_map", 4, part4, base_ok, tr("the file system on the disk with two paths"))
        self._element("through_the_cut", 6, part4, base_ok and _int(db_more["ticks"]) >= 3, tr("the writes go on while a network is down"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Disks that grow"))
        self.increment_section_counter(0)
        growth = d.target("growth")
        rescan = f"iscsiadm -m node -T {growth} --rescan"
        self.question_dummy(
            section=self.section(0),
            title=tr("A file system without a partition"),
            hash="e604dfbf818e80ad",
            description=tr("""
Section @@ref:grow@@. `files` has two disks of `shelf`, by the target `{target}`. The first one, `{name}`, is mounted on `{place}`: ext4, right on the disk. It is full soon.

Bring the volume `/dev/san/{name}` of `shelf` to **{size} MiB** exactly, then the file system to the size of the disk, **without unmounting it**: a service of `files` keeps a file open there.
""").format(target=growth, name=d.names["plain"], place=d.place("plain"), size=d.grown["plain"])
            + hint(tr("""
**Hint 1.** The table of section @@ref:grow@@, line after line, from the server to the file system.
"""))
            + hint(tr("""
**Hint 2.**

- `lvextend -L` takes the final size, `-L +` what is added.
- After the rescan, `lsblk` on `files` shows the new size of the disk, `df -h` still the old one of the file system.
- `resize2fs` wants the disk, not the directory: `findmnt {place}` gives it.
""").format(place=d.place("plain")), level=2)
            + hint(tr("""
**Hint 3.** On `shelf`:

```
lvextend -L {size}M /dev/san/{name}
```

On `files`:

```
{rescan}
resize2fs $(findmnt -no SOURCE {place})
```
""").format(size=d.grown["plain"], name=d.names["plain"], rescan=rescan, place=d.place("plain")), level=3)
            + instructor(tr("""
**Solution.** On `shelf`:

```
lvextend -L {size}M /dev/san/{name}
```

On `files`:

```
{rescan}
resize2fs $(findmnt -no SOURCE {place})
```
""").format(size=d.grown["plain"], name=d.names["plain"], rescan=rescan, place=d.place("plain"))),
        )

        def grown(role: str) -> Tuple[bool, bool]:
            size = d.grown[role] * MIB
            disks = files.disks_under(d.place(role))
            disk_ok = probe.disk("growth", d.serial(role)).get("size") == size and bool(disks) and disks[0].size == size and files_intact(role)
            return disk_ok, disk_ok and _fs_size(files_more[role]) >= 0.97 * size
        plain_disk, plain_fs = grown("plain")
        self._element("plain_disk", 3, part5, plain_disk, tr("the first disk has its new size on the client"))
        self._element("plain_fs", 4, part5, plain_fs, tr("its file system too"))

        self.question_dummy(
            section=self.section(0),
            title=tr("With a partition"),
            hash="b3df3075081ca655",
            description=tr("""
Section @@ref:grow@@. The second disk, `{name}`, has a partition table (GPT) with one partition; **XFS** is in this partition, mounted on `{place}`, in use as well.

Bring the volume `/dev/san/{name}` to **{size} MiB** exactly, then the partition and the file system to the end of the disk. Nothing is unmounted.
""").format(name=d.names["parted"], place=d.place("parted"), size=d.grown["parted"])
            + hint(tr("""
**Hint 1.** One layer more than in the question before, between the disk and the file system.
"""))
            + hint(tr("""
**Hint 2.**

- `lsblk` shows the disk and, under it, the partition: compare the sizes after each step.
- *This disk is currently in use*: see the option of `sfdisk` in the course. Then the kernel must be told, by `partx`.
- `xfs_growfs` takes the directory.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `shelf`, `lvextend` as before. On `files`, with `/dev/sdX` the disk of `{place}` in `lsblk`:

```
{rescan}
echo ', +' | sfdisk --no-reread -N 1 /dev/sdX
partx -u /dev/sdX
xfs_growfs {place}
```
""").format(rescan=rescan, place=d.place("parted")), level=3)
            + instructor(tr("""
**Solution.** On `shelf`:

```
lvextend -L {size}M /dev/san/{name}
```

On `files`:

```
{rescan}
echo ', +' | sfdisk --no-reread -N 1 {disk}
partx -u {disk}
xfs_growfs {place}
```
""").format(size=d.grown["parted"], name=d.names["parted"], rescan=rescan, disk=iscsi.disk_path(d.serial("parted")), place=d.place("parted"))),
        )
        parted_disk, parted_fs = grown("parted")
        self._element("parted_disk", 3, part5, parted_disk, tr("the second disk has its new size on the client"))
        self._element("parted_fs", 6, part5, parted_fs, tr("its partition and its file system too"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Repairs"))
        self.increment_section_counter(0)
        depot = d.ip("depot")
        for number, fault in enumerate(d.tickets, 1):
            self._ticket_question(d, number, fault)
            target, place = d.target(fault), d.place(fault)
            sessions = spare.sessions_of(target)
            works = (len(sessions) == 1 and sessions[0].address == depot and sessions[0].initiator == d.iqn("spare").lower() and spare_intact(fault)
                     and spare.writable(place) and probe.login(fault) and probe.refused(f"{fault}_stranger"))
            lasts = (works and spare.automatic().get(target.lower()) == {depot} and spare.logs_in_at_boot and spare.in_fstab(place) and depot_lasts(fault)
                     and (fault != RENAMED or probe.refused("renamed_old")))
            self._element(f"ticket{number}", 4, part6, works, tr("ticket {n}: the disk is mounted and can be written").format(n=number))
            self._element(f"ticket{number}_lasting", 2, part6, lasts, tr("ticket {n}: repaired for good").format(n=number))

        # =====================================================================
        # Bonuses
        # =====================================================================
        bonus_reservation = self.add_grade_part(no_tr("bonus_reservation"), tr("Bonus - Two hosts, one disk"))
        self.increment_section_counter(0)
        shared_name, copy = d.names["shared"], d.names["copy"]
        self.question_dummy(
            section=self.section(0),
            title=tr("One host at a time"),
            hash="0987d50bac925e87",
            description=tr("""
Section @@ref:shared@@. `mail` and `files` both have the two disks of the target `{target}` of `shelf`: `{shared}` and `{copy}` (`lsblk -S` shows which is which). They have the same content.

**First, the accident**, on `{copy}` (no points). Mount it on `/mnt` on `mail` **and** on `files`. Create a file on `mail`: does `ls` show it on `files`? Create another one on `files`, unmount both, then `fsck.ext4 -fn` on this
disk.

**Then the remedy**, on `{shared}`. `mail` alone may write on it, everybody may read: on `mail`, register the key `0x{key}` and take a persistent reservation of type **{type}**, which must survive a reboot of `shelf`. From `files`, a write must
be refused:

```
dd if=/dev/zero of={disk} bs=4096 count=1 seek=100 oflag=direct
```
""").format(target=d.target("cluster"), shared=shared_name, copy=copy, key=d.key, type=RESERVATION, disk=iscsi.disk_path(d.serial("shared")))
            + hint(tr("""
**Hint 1.** Two commands `sg_persist --out` on `mail`: the key, then the reservation. What makes them last is an option of the first one.
"""))
            + hint(tr("""
**Hint 2.**

- `sg_persist --in --read-reservation` must show the key and *Write Exclusive, registrants only*.
- A key that `files` has registered lets `files` write as well: `--read-keys` must show one key.
- *Reservation conflict* when you register: this host already has a key. `--param-rk=` with the old key, `--param-sark=` with the new one.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `mail`:

```
sg_persist --out --register --param-sark=0x{key} --param-aptpl {disk}
sg_persist --out --reserve --param-rk=0x{key} --prout-type={type} {disk}
```
""").format(key=d.key, type=RESERVATION, disk=iscsi.disk_path(d.serial("shared"))), level=3)
            + instructor(tr("""
**Solution.** On `mail`:

```
sg_persist --out --register --param-sark=0x{key} --param-aptpl {disk}
sg_persist --out --reserve --param-rk=0x{key} --prout-type={type} {disk}
```

`shelf` keeps it in a file of `{directory}`. Its packages do not create this directory, the lab does: without it, LIO answers *Device not ready* to each registration, and registers the key all the same.
""").format(key=d.key, type=RESERVATION, disk=iscsi.disk_path(d.serial("shared")), directory=iscsi.RESERVATIONS)),
        )
        held = probe.disk("cluster", d.serial("shared"))
        key = d.key.lower().rjust(16, "0")
        reserved = (held.get("keys") == [key] and held.get("holder") == key and held.get("type") == RESERVATION
                    and f"{d.iqn('mail')},i," in mail_more["holder"])
        kept = {f"sa_res_key={int(d.key, 16)}", "res_holder=1", f"res_type={RESERVATION:02d}", f"initiator_node={d.iqn('mail')}"}
        self._element("reserved", 4, bonus_reservation, reserved, tr("mail alone may write"), bonus=True)
        self._element("reserved_lasting", 2, bonus_reservation, reserved and kept <= set(shelf_more["kept"].split()), tr("also after a reboot of shelf"), bonus=True)

        bonus_discard = self.add_grade_part(no_tr("bonus_discard"), tr("Bonus - Give the space back"))
        self.increment_section_counter(0)
        thin, place = d.names["thin"], d.place("thin")
        self.question_dummy(
            section=self.section(0),
            title=tr("A volume that only grows"),
            hash="ead50700de263329",
            description=tr("""
Section @@ref:discard@@. `{thin}` is a thin volume of `shelf`, mounted by `files` on `{place}`. Its files are nearly all gone, and yet `lvs` on `shelf` says that more than half of its blocks are in use.

Give these blocks back to the pool, without unmounting anything; then see to it that this is done regularly from now on, by the timer of the system or by an option of the mount, also after a reboot of `shelf`.
""").format(thin=thin, place=place)
            + hint(tr("""
**Hint 1.** The three lines of the first table of section @@ref:discard@@. Start with `fstrim -v {place}` and read its message.
""").format(place=place))
            + hint(tr("""
**Hint 2.**

- *the discard operation is not supported*: the target does not let it through. The attribute belongs to the backstore, not to the target.
- `lsblk -D` on `files` shows whether the client knows: it looks again at a rescan.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `shelf`, in `targetcli` (then `exit`, which saves):

```
/backstores/block/{thin} set attribute emulate_tpu=1
```

On `files`:

```
iscsiadm -m node -T {target} --rescan
fstrim -v {place}
systemctl enable --now fstrim.timer
```
""").format(thin=thin, target=d.target("thin"), place=place), level=3)
            + instructor(tr("""
**Solution.** On `shelf`, in `targetcli` (then `exit`, which saves):

```
/backstores/block/{thin} set attribute emulate_tpu=1
```

On `files`:

```
iscsiadm -m node -T {target} --rescan
fstrim -v {place}
systemctl enable --now fstrim.timer
```

The option `discard` in `/etc/fstab` (and a new mount) is accepted in place of the timer; it does nothing for the files removed before.
""").format(thin=thin, target=d.target("thin"), place=place)),
        )
        used = re.fullmatch(r"\s*(\d+)[.,]\d+\s*", shelf_more["thin"])
        lun = dict(shelf.target(d.target("thin")).luns).get(0) if shelf.target(d.target("thin")) else None
        trimmed = used is not None and int(used[1]) < 25 and files_intact("thin") and lun is not None and lun.discard
        line, now = files.fstab.get(place), files.mounts.get(place)
        regular = files_more["timer"].strip() == "enabled" or all(row is not None and "discard" in row.options for row in (line, now))
        self._element("trimmed", 3, bonus_discard, trimmed, tr("the blocks went back to the pool"), bonus=True)
        self._element("trimmed_again", 1, bonus_discard, trimmed and regular and shelf_lasts("thin"), tr("and will again"), bonus=True)

        bonus_encryption = self.add_grade_part(no_tr("bonus_encryption"), tr("Bonus - An encrypted disk"))
        self.increment_section_counter(0)
        safe, place, target = d.names["safe"], d.place("safe"), d.target("safe")
        self.question_dummy(
            section=self.section(0),
            title=tr("A disk that the server cannot read"),
            hash="b505f1060b2205cd",
            description=tr("""
Section @@ref:luks@@. `array` has a second target for `app`, `{target}`, with one blank disk, `{safe}`. It lets `app` in under the name it had at the beginning as well: this bonus does not need part 2.

On `app`:

- log in to it, now and at each boot;
- encrypt the disk with **LUKS**, with a key file that only root can read;
- open it under the name `{safe}`, make an **ext4** file system in it, and mount it on `{place}`;
- all this by itself at each boot. Reboot to check.

`luksFormat` takes ten to twenty seconds: this is the price of a key that is hard to guess.
""").format(target=target, safe=safe, place=place)
            + hint(tr("""
**Hint 1.** From bottom to top: the session, LUKS on the disk, the file system on `/dev/mapper/{safe}`. Then the same order at boot: the record, `/etc/crypttab`, `/etc/fstab`.
""").format(safe=safe))
            + hint(tr("""
**Hint 2.**

- A discovery with `-o new`: without it, the record of part 2 is no longer automatic.
- The names of `/dev/disk` come a second or two after the login.
- `_netdev` in **both** files, or the boot waits for a disk that cannot be there yet.
- `/etc/crypttab` wants the UUID of LUKS (`cryptsetup luksUUID`), not that of the file system.
- Before the reboot: `systemctl daemon-reload`, `umount {place}`, `cryptsetup close {safe}`, `systemctl start systemd-cryptsetup@{safe}`, `mount {place}`.
""").format(place=place, safe=safe), level=2)
            + hint(tr("""
**Hint 3.**

```
{commands}```

then the record automatic and `systemctl enable open-iscsi`, as in section @@ref:initiator@@, and a reboot.
""").format(commands=self._luks_commands(d)), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}```

then:

```
iscsiadm -m node -T {target} -p {array} -o update -n node.startup -v automatic
systemctl enable open-iscsi
reboot
```
""").format(commands=self._luks_commands(d), target=target, array=d.ip("array"))),
        )
        block = app.mounted(place)
        encrypted = (probe.disk("safe", d.serial("safe")).get("content") == "luks" and block is not None and block.type == "crypt" and block.name == safe
                     and block.fstype == "ext4" and app.stands_on(place, d.serial("safe")) and app.writable(place))
        rows = [row.split() for row in app_more["crypttab"].splitlines() if not row.startswith("#")]
        opened = any(len(row) >= 4 and row[0] == safe and iscsi.stable_name(row[1]) and row[2].startswith("/") and "_netdev" in row[3].split(",") for row in rows)
        self._element("encrypted", 2, bonus_encryption, encrypted, tr("encrypted by the client, and mounted"), bonus=True)
        self._element("encrypted_at_boot", 2, bonus_encryption, encrypted and opened and app.in_fstab(place) and app.logs_in_at_boot
                      and app.automatic().get(target.lower()) == {d.ip("array")}, tr("opened at each boot"), bonus=True)

    @staticmethod
    def _luks_commands(d) -> str:
        """What is typed on ``app`` for the encrypted disk."""
        disk, safe, place = by_path(d, "safe", "array"), d.names["safe"], d.place("safe")
        return f"""\
iscsiadm -m discovery -t sendtargets -p {d.ip('array')} -o new
iscsiadm -m node -T {d.target('safe')} -p {d.ip('array')} --login
sleep 2
mkdir -m 700 /etc/keys
dd if=/dev/urandom of={KEY_FILE} bs=64 count=1
chmod 600 {KEY_FILE}
cryptsetup luksFormat -q {disk} {KEY_FILE}
cryptsetup open --key-file {KEY_FILE} {disk} {safe}
mkfs.ext4 /dev/mapper/{safe}
mkdir -p {place}
echo "{safe} UUID=$(cryptsetup luksUUID {disk}) {KEY_FILE} _netdev" >> /etc/crypttab
echo '/dev/mapper/{safe} {place} ext4 _netdev 0 2' >> /etc/fstab
systemctl daemon-reload
mount {place}
"""

    # -- the tickets ---------------------------------------------------------------------------------------------------

    def _ticket_question(self, d, number: int, fault: str):
        target, place, name, depot = d.target(fault), d.place(fault), d.names[fault], d.ip("depot")
        record = f"iscsiadm -m node -T {target}"
        group = f"/iscsi/{target}/tpg1/acls"
        spare = d.iqn("spare")
        rules = tr("""

One thing is wrong for this disk, on `depot` or on `spare`: find it, and repair it for good. In the end the disk is mounted on `{place}`, can be written, and all this comes back after a reboot of either machine. The target stays closed to everybody but `spare`, and `depot` still has only one
address ({depot}). What is in the disk must be kept.
""").format(place=place, depot=depot)
        if fault == RENAMED:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: since the new installation"),
                hash="df35f7f0f7403ff2",
                description=tr("""
Section @@ref:diagnosis@@. "We installed `spare` again last week, and gave it a proper name, `{spare}`: keep it. Since then the disk `{name}` is gone: the login to `{target}` ends with *authorization failure*. There is no
password on this target."
""").format(spare=spare, name=name, target=target) + rules
                + hint(tr("""
**Hint 1.** The target knows its clients by their name only. Compare the name that `spare` has with the one that `depot` expects.
"""))
                + hint(tr("""
**Hint 2.** In `targetcli` on `depot`: `ls /iscsi/{target}`. The ACL has the name that Debian drew for the machine before. An ACL cannot be renamed: create the right one, delete the other one.
""").format(target=target), level=2)
                + hint(tr("""
**Hint 3.** On `depot`, in `targetcli`, then `exit`:

```
{group} create {spare}
{group} delete {old}
```

On `spare`: `{record} --login`, `sleep 2`, then `mount {place}`.
""").format(group=group, spare=spare, old=d.spare_old_name, record=record, place=place), level=3)
                + instructor(tr("""
**Solution.** The ACL of `depot` has the former name of `spare`. On `depot`, in `targetcli`, then `exit`:

```
{group} create {spare}
{group} delete {old}
```

On `spare`:

```
{record} --login
sleep 2
mount {place}
```

The points *for good* need the former name refused.
""").format(group=group, spare=spare, old=d.spare_old_name, record=record, place=place)))
        elif fault == MOVED:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: a disk gone, and slow boots"),
                hash="af2cbebb7ea9dedf",
                description=tr("""
Section @@ref:diagnosis@@. "`depot` was given another address when the network was tidied up. The other disks came back, not `{name}`. And `spare` now takes longer to boot."
""").format(name=name) + rules
                + hint(tr("""
**Hint 1.** Which address does `spare` try for the target `{target}`? Section @@ref:initiator@@: where are the records?
""").format(target=target))
                + hint(tr("""
**Hint 2.** `iscsiadm -m node` shows the address of each record. Discovery on the right address makes a new one, which is manual; the old one stays, and goes on slowing each boot, as long as it is not deleted. With `-o new`, or the records of the two other disks lose their settings.
"""), level=2)
                + hint(tr("""
**Hint 3.** On `spare`:

```
{record} -p {former} -o delete
iscsiadm -m discovery -t sendtargets -p {depot} -o new
{record} -p {depot} -o update -n node.startup -v automatic
{record} -p {depot} --login
sleep 2
mount {place}
```
""").format(record=record, former=d.ips.former.ip, depot=depot, place=place), level=3)
                + instructor(tr("""
**Solution.** The record of `spare` has the former address of `depot`, {former}. On `spare`:

```
{record} -p {former} -o delete
iscsiadm -m discovery -t sendtargets -p {depot} -o new
{record} -p {depot} -o update -n node.startup -v automatic
{record} -p {depot} --login
sleep 2
mount {place}
```

The points *for good* need the old record deleted (or no longer automatic). A discovery without `-o new` takes the automatic startup, and the account, from the records of the other disks: their points are then lost until these settings are typed again.
""").format(record=record, former=d.ips.former.ip, depot=depot, place=place)))
        elif fault == SECRET:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: a password that is right"),
                hash="42561428af61d515",
                description=tr("""
Section @@ref:diagnosis@@. "The target `{target}` wants an account. I typed it myself on `spare`, and I am sure of it! Still: *authorization failure*. The account on `depot` is the right one, do not change it."
""").format(target=target) + rules
                + hint(tr("""
**Hint 1.** A few seconds after a login, `journalctl -u iscsid` on `spare` and `dmesg` on `depot` say whether the name or the account is refused. Then compare the two sides, the user **and** the secret.
"""))
                + hint(tr("""
**Hint 2.**

- On `spare`: `{record} -p {depot} -S` shows the secret of the record.
- On `depot`, in `targetcli`: `{group}/{spare} get auth userid password`.
- `authmethod = None` in the record: a discovery has started it again from nothing. It wants `authmethod`, `username` and `password`, as in section @@ref:access@@.
""").format(record=record, depot=depot, group=group, spare=spare), level=2)
                + hint(tr("""
**Hint 3.** The words of the secret are in another order. On `spare`:

```
{record} -p {depot} -o update -n node.session.auth.password -v {secret}
{record} -p {depot} --login
sleep 2
mount {place}
```
""").format(record=record, depot=depot, secret=d.spare_secret, place=place), level=3)
                + instructor(tr("""
**Solution.** The record of `spare` has the secret `{wrong}`, `depot` has `{secret}`. On `spare`:

```
{record} -p {depot} -o update -n node.session.auth.password -v {secret}
{record} -p {depot} --login
sleep 2
mount {place}
```
""").format(wrong=d.spare_wrong_secret, record=record, depot=depot, secret=d.spare_secret, place=place)))
        elif fault == MANUAL:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: gone after each boot"),
                hash="b614f3db98ccc27c",
                description=tr("""
Section @@ref:diagnosis@@. "After each boot of `spare`, `{place}` is empty. I then type two commands, and `{name}` is there again until the next time. `/etc/fstab` is right, I checked it."
""").format(place=place, name=name) + rules
                + hint(tr("""
**Hint 1.** Which two commands bring the disk back? The first one should be done by a service, at each boot. Section @@ref:initiator@@ says for which records it does it.
"""))
                + hint(tr("""
**Hint 2.** `{record} -p {depot} | grep startup`. The service `open-iscsi` is enabled: it serves the other targets.
""").format(record=record, depot=depot), level=2)
                + hint(tr("""
**Hint 3.** On `spare`:

```
{record} -p {depot} -o update -n node.startup -v automatic
{record} -p {depot} --login
sleep 2
mount {place}
```
""").format(record=record, depot=depot, place=place), level=3)
                + instructor(tr("""
**Solution.** The record is `manual`. On `spare`:

```
{record} -p {depot} -o update -n node.startup -v automatic
{record} -p {depot} --login
sleep 2
mount {place}
```
""").format(record=record, depot=depot, place=place)))
        elif fault == DEVICE:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: a disk that changes its name"),
                hash="103777c2443a34fb",
                description=tr("""
Section @@ref:diagnosis@@. "The session with `{target}` is open, the disk is there, and `mount {place}` answers that the device does not exist. It worked for months, with more disks on `spare`."
""").format(target=target, place=place) + rules
                + hint(tr("""
**Hint 1.** Which device does `mount` look for? Compare the line of `/etc/fstab` with `lsblk`.
"""))
                + hint(tr("""
**Hint 2.** The names `/dev/sdX` are given in the order of arrival. Section @@ref:initiator@@ has the names that do not change; `lsblk -S` shows which disk is `{name}`, `lsblk -f` its UUID.
""").format(name=name), level=2)
                + hint(tr("""
**Hint 3.** In `/etc/fstab` of `spare`:

```
UUID={uuid} {place} ext4 _netdev,nofail 0 2
```

then `systemctl daemon-reload` and `mount {place}`.
""").format(uuid=d.fs_uuid(fault), place=place), level=3)
                + instructor(tr("""
**Solution.** The line of `/etc/fstab` names `/dev/sdf`. In its place:

```
UUID={uuid} {place} ext4 _netdev,nofail 0 2
```

then `systemctl daemon-reload` and `mount {place}`. A name of `/dev/disk/by-...` is accepted, `/dev/sdb` is not.
""").format(uuid=d.fs_uuid(fault), place=place)))
        else:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: nothing can be written"),
                hash="1e793eff34b5f6a5",
                description=tr("""
Section @@ref:diagnosis@@. "`{place}` is mounted, the files are there, but nobody can write, not even root: *Read-only file system*. `mount -o remount,rw {place}` refuses. `/etc/fstab` says nothing of the kind."
""").format(place=place) + rules
                + hint(tr("""
**Hint 1.** Is it the file system or the disk that is protected? `lsblk -o NAME,MODEL,RO` on `spare`. Who decides of this?
"""))
                + hint(tr("""
**Hint 2.** On `depot`, `ls /iscsi/{target}` in `targetcli` shows `(ro)` for the disk of `spare`. The protection is chosen when a mapped LUN is created: section @@ref:target@@.
""").format(target=target), level=2)
                + hint(tr("""
**Hint 3.** On `depot`, in `targetcli`, then `exit`:

```
{group}/{spare} delete mapped_lun=0
{group}/{spare} create mapped_lun=0 tpg_lun_or_backstore=lun0 write_protect=0
```

On `spare`, the disk must be seen again:

```
umount {place}
{record} --logout
{record} --login
sleep 2
mount {place}
```
""").format(group=group, spare=spare, record=record, place=place), level=3)
                + instructor(tr("""
**Solution.** `depot` gives the disk with `write_protect=1`. On `depot`, in `targetcli`, then `exit`:

```
{group}/{spare} delete mapped_lun=0
{group}/{spare} create mapped_lun=0 tpg_lun_or_backstore=lun0 write_protect=0
```

On `spare`:

```
umount {place}
{record} --logout
{record} --login
sleep 2
mount {place}
```
""").format(group=group, spare=spare, record=record, place=place)))


_TRANSLATIONS = {}
