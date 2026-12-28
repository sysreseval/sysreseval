"""LVM: volume groups, resizing, replacing a disk, snapshots, thin pools, mirrors and repairs.

Seven machines without a network, one per part.  Each one is a small Debian 13 with a **kernel of its own** (User Mode
Linux, ``lib/uml.py``, image ``storage13``): device-mapper belongs to the kernel, which the machines of a host share, so an
ordinary machine could not run this lab safely, and not at all with the Podman engine.  The students work in that guest,
whose disks are ``/dev/ubdb``, ``/dev/ubdc``...; they may reboot it.

- ``create``: two blank disks; a group with its extent size, a volume by size and one by extents, larger than a disk, ext4
  and XFS, ``/etc/fstab`` (part 1); a third disk to encrypt with LUKS under LVM, opened at boot (bonus);
- ``resize``: three volumes in use; an XFS extended while mounted, an ext4 reduced to give its room to a full one (part 2);
  a slow volume to speed up with a cache on a fast disk (bonus);
- ``replace``: a disk about to fail, named by the UUID of its physical volume, replaced while a service writes (part 3);
- ``snapshot``: a deleted file to find again in the snapshot of the night (with a code word to type), an upgrade that breaks
  an application and the way back by a merge, a read-only snapshot for a backup (part 4);
- ``thin``: a thin pool with volumes larger than the disk, its automatic extension, a thin snapshot (part 5);
- ``mirror``: a volume made a RAID 1, a RAID 1 whose disk has died repaired on a new disk (part 6); a RAID 5 (bonus);
- ``rescue``: three tickets, one fault each, drawn among four: metadata erased, two groups of one name, a disk hidden by a
  filter, a group that is not activated at boot (part 7).

Points: part 1 = 18, part 2 = 14, part 3 = 14, part 4 = 16, part 5 = 16, part 6 = 12, part 7 = 10 (100), bonuses 5 (LUKS),
4 (cache) and 4 (RAID 5).

Each instance draws (rule 16) the names of the groups and of the volumes, the sizes, the extent size, the disk that fails
and its UUID, the file, its owner and the code word of part 4, the thresholds of part 5, the tickets.  Only the code word
is typed; everything else is read on the machines: the reports of LVM in JSON, the mounts and the file systems
(``lib/lvm.py``), the hashes of the files.

A mistake on a disk cannot always be undone: the states ``restart_part1`` to ``restart_part7``, which the students may
apply, give one machine back as it was at the start.  ``final`` (and one ``solve_...`` state per part and per bonus) applies
the reference solution; every question ends with its solution, shown to the instructor only.
"""

import hashlib
import random
import re
import secrets
from dataclasses import dataclass
from typing import Dict, List

import lvm
import uml
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from sysadmin import marked_cmd, norm, parse_marked, parse_snapshot, same, stat_cmd

default_language = "en"
tr = make_tr(default_language)

title = tr("Logical volumes with LVM: resizing, snapshots, thin pools, RAID and repairs")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start part N again" (restart_partN)

IMAGE = sre_docker_image("storage13")
MACHINES = ("create", "resize", "replace", "snapshot", "thin", "mirror", "rescue")
# the disks of each machine: the letter of /dev/ubd<letter> and the size in MiB (files with holes)
DISKS = {
    "create": {"b": 400, "c": 400, "d": 300},
    "resize": {"b": 500, "c": 500, "d": 300, "e": 100},
    "replace": {"b": 400, "c": 400, "d": 400},
    "snapshot": {"b": 1000},
    "thin": {"b": 800},
    "mirror": {"b": 250, "c": 250, "d": 250, "e": 250, "f": 250, "g": 200, "h": 200, "i": 200},
    "rescue": {"b": 120, "c": 120, "d": 120, "e": 120, "f": 120},
}
MIB = lvm.MIB

# The names of the course (office, docs, photos, site...) are in none of these lists
GROUP_NAMES = ("atlas", "boreal", "cobalt", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "jasper", "krypton",
               "lagoon", "meadow", "nebula", "onyx", "prairie", "quartz", "sierra")
VOLUME_NAMES = ("wiki", "mail", "forum", "shop", "reports", "invoices", "scans", "drawings", "videos", "lectures", "maps",
                "recipes", "library", "payroll", "inventory", "projects", "contracts", "catalog", "stock", "surveys",
                "minutes", "quotes", "press", "games", "training", "tickets", "sounds", "orders", "plans", "letters")
USERS = ("alice", "bruno", "chloe", "david", "elena", "farid", "gloria", "hugo", "irene", "jonas")
LOST_FILES = ("contract", "thesis", "budget", "agenda", "grades", "novel", "patent", "survey")
CODE_WORDS = ("amber", "basalt", "cedar", "comet", "coral", "falcon", "glacier", "heron", "juniper", "kestrel", "lantern",
              "maple", "nimbus", "orchid", "pebble", "raven", "saffron", "tundra", "walnut", "zephyr")
GOLD_NAMES = ("gold", "master", "reference", "baseline", "pristine")
CRYPT_NAMES = ("vault", "strongbox", "safe", "coffer", "locker")

# the faults of part 7
ERASED, TWIN, FILTERED, MANUAL = "erased", "twin", "filtered", "manual"
TICKETS = (ERASED, TWIN, FILTERED, MANUAL)
TICKET_DISKS = {ERASED: "/dev/ubdb", TWIN: "/dev/ubdc", FILTERED: "/dev/ubde", MANUAL: "/dev/ubdf"}
OLD_SERVER_DISK = "/dev/ubdd"

# the volumes of the start, in MiB
MEDIA_MIB, ARCHIVE_MIB, FULL_MIB = 320, 400, 120
LOG_MIB, DOCS_MIB = 200, 160
HOME_MIB, APP_MIB, WEB_MIB, NIGHT_MIB = 320, 120, 160, 40
FIRST_LINES = 120                       # of the file the recorder goes on writing
MEASURES = "measures.csv"
BACKUP_MOUNT = "/mnt/backup"
UPGRADE_LOG = "/var/log/upgrade-app.log"
FIRST_BOOT = "/var/lib/misc/first-boot"
KEY_FILE = "/etc/keys/disk.key"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    # part 1
    create_vg: str
    create_pe: int              # MiB
    ext_lv: str
    ext_mib: int
    xfs_lv: str
    xfs_extents: int
    # part 2
    resize_vg: str
    media_lv: str
    media_mib: int
    archive_lv: str
    archive_mib: int
    full_lv: str
    full_mib: int
    # part 3
    replace_vg: str
    log_lv: str
    docs_lv: str
    worn: str                   # the letter of the disk that fails: b or c
    worn_uuid: str
    kept_uuid: str
    # part 4
    snapshot_vg: str
    home_lv: str
    app_lv: str
    web_lv: str
    user: str
    lost_file: str
    lost_mode: int
    code_word: str
    backup_mib: int
    # part 5
    thin_vg: str
    pool: str
    pool_mib: int
    thin1: str
    thin1_mib: int
    thin2: str
    thin2_mib: int
    threshold: int
    percent: int
    gold: str
    # part 6
    mirror_vg: str
    mirror_lv: str
    array_vg: str
    array_lv: str
    # part 7: one group and one volume per fault, the drawn ones only are on the machine
    tickets: List[str]
    ticket_vgs: Dict[str, str]
    ticket_lvs: Dict[str, str]
    old_name: str
    # bonuses
    crypt_name: str
    crypt_vg: str
    crypt_lv: str
    passphrase: str
    cache_vg: str
    slow_lv: str
    raid_vg: str
    raid_lv: str
    raid_mib: int
    stripe_kib: int

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        vgs = iter(rnd.sample(GROUP_NAMES, len(GROUP_NAMES)))
        lvs = iter(rnd.sample(VOLUME_NAMES, len(VOLUME_NAMES)))
        pe = rnd.choice((8, 16))
        ticket_vgs = {fault: next(vgs) for fault in TICKETS}
        return cls(
            seed=secrets.token_hex(8),
            create_vg=next(vgs), create_pe=pe, ext_lv=next(lvs), ext_mib=rnd.randrange(160, 241, 16),
            # 448 to 512 MiB: more than one disk of 400, and enough for XFS (300 at least)
            xfs_lv=next(lvs), xfs_extents=rnd.randrange(448 // pe, 512 // pe + 1),
            # the three sizes fit together only once the archive is reduced
            resize_vg=next(vgs), media_lv=next(lvs), media_mib=rnd.randrange(420, 461, 4),
            archive_lv=next(lvs), archive_mib=rnd.randrange(160, 221, 4),
            full_lv=next(lvs), full_mib=rnd.randrange(240, 301, 4),
            replace_vg=next(vgs), log_lv=next(lvs), docs_lv=next(lvs), worn=rnd.choice("bc"),
            worn_uuid=lvm.random_uuid(rnd), kept_uuid=lvm.random_uuid(rnd),
            snapshot_vg=next(vgs), home_lv=next(lvs), app_lv=next(lvs), web_lv=next(lvs), user=rnd.choice(USERS),
            lost_file=f"{rnd.choice(LOST_FILES)}-{rnd.randrange(1000, 9999)}.txt", lost_mode=rnd.choice((0o600, 0o640, 0o440)),
            code_word=f"{'-'.join(rnd.sample(CODE_WORDS, 2))}-{rnd.randrange(100, 999)}",
            backup_mib=rnd.randrange(28, 65, 4),
            thin_vg=next(vgs), pool=rnd.choice(("pool", "tank", "basin", "reserve")), pool_mib=rnd.randrange(288, 353, 8),
            thin1=next(lvs), thin1_mib=rnd.randrange(1000, 1501, 100), thin2=next(lvs),
            thin2_mib=rnd.randrange(1600, 2001, 100), threshold=rnd.choice((55, 60, 65, 70)),
            percent=rnd.choice((25, 30, 35, 40)), gold=rnd.choice(GOLD_NAMES),
            mirror_vg=next(vgs), mirror_lv=next(lvs), array_vg=next(vgs), array_lv=next(lvs),
            tickets=rnd.sample(TICKETS, 3), ticket_vgs=ticket_vgs, ticket_lvs={fault: next(lvs) for fault in TICKETS},
            old_name=f"{ticket_vgs[TWIN]}_{rnd.choice(('old', 'former', 'retired', 'before'))}",
            crypt_name=rnd.choice(CRYPT_NAMES), crypt_vg=next(vgs), crypt_lv=next(lvs),
            passphrase=f"{'-'.join(rnd.sample(CODE_WORDS, 3))}-{rnd.randrange(10, 99)}",
            cache_vg=next(vgs), slow_lv=next(lvs),
            raid_vg=next(vgs), raid_lv=next(lvs), raid_mib=rnd.randrange(240, 321, 16), stripe_kib=rnd.choice((128, 256)),
        )

    @property
    def worn_disk(self) -> str:
        return f"/dev/ubd{self.worn}"

    @property
    def kept_disk(self) -> str:
        return "/dev/ubdc" if self.worn == "b" else "/dev/ubdb"


# ---------------------------------------------------------------------------
# what is on the disks at the start (deterministic from Data)
# ---------------------------------------------------------------------------


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def documents(d, volume: str) -> Dict[str, str]:
    """The files given on a volume: ``{path: content}``."""
    rnd = _rnd(d, f"documents:{volume}")
    names = rnd.sample(("summary", "figures", "members", "schedule", "notes", "index", "budget", "history"), 3)
    return {f"/srv/{volume}/{name}.txt": "".join(
        f"{name} {i:02d}: {' '.join(rnd.choice(CODE_WORDS) for _ in range(6))} {rnd.randrange(10 ** 6):06d}\n"
        for i in range(1, 41)) for name in names}


def measures(d) -> str:
    rnd = _rnd(d, "measures")
    return "".join(f"{i},{1766900000 + i},{rnd.randrange(32768)}\n" for i in range(1, FIRST_LINES + 1))


def lost_path(d) -> str:
    return f"/srv/{d.home_lv}/{d.user}/{d.lost_file}"


def lost_content(d) -> str:
    rnd = _rnd(d, "lost")
    return (f"{d.lost_file}, the only copy\n\n" + "".join(
        f"{i}. {' '.join(rnd.choice(CODE_WORDS) for _ in range(8))}\n" for i in range(1, 13))
        + f"\nThe code word of this file is {d.code_word}.\n")


def home_files(d, today: bool) -> Dict[str, str]:
    """The other files of the user: those of the night, and what they became since."""
    path = f"/srv/{d.home_lv}/{d.user}/diary.txt"
    rnd = _rnd(d, "diary")
    lines = [f"day {i}: {' '.join(rnd.choice(CODE_WORDS) for _ in range(5))}\n" for i in range(1, 21)]
    return {path: "".join(lines if today else lines[:19])}


def app_files(d) -> Dict[str, str]:
    rnd = _rnd(d, "app")
    return {
        f"/srv/{d.app_lv}/VERSION": "1.4\n",
        f"/srv/{d.app_lv}/app.conf": f"listen = 127.0.0.1:{rnd.randrange(8000, 8999)}\nworkers = {rnd.randrange(2, 9)}\n",
        f"/srv/{d.app_lv}/orders.csv": "order,customer,amount\n" + "".join(
            f"{1000 + i},{rnd.choice(USERS)},{rnd.randrange(100, 99999) / 100:.2f}\n" for i in range(200)),
    }


def app_status(d) -> str:
    return f"""#!/bin/sh
# app-status: whether the application of /srv/{d.app_lv} works
dir=/srv/{d.app_lv}
if ! mountpoint -q $dir; then echo "app: $dir is not mounted"; exit 2; fi
version=$(cat $dir/VERSION 2>/dev/null)
if [ -f $dir/app.conf ] && head -n 1 $dir/orders.csv 2>/dev/null | grep -q '^order,'; then
    echo "app: version $version, working, $(($(wc -l < $dir/orders.csv) - 1)) orders"
else
    echo "app: version $version, BROKEN: the table of the orders cannot be read"
    exit 1
fi
"""


def upgrade_app(d) -> str:
    return f"""#!/bin/sh
# upgrade-app: brings the application of /srv/{d.app_lv} to version 2.0
dir=/srv/{d.app_lv}
if ! mountpoint -q $dir; then echo "upgrade-app: $dir is not mounted" >&2; exit 1; fi
if [ "$(cat $dir/VERSION)" != 1.4 ]; then echo "upgrade-app: already done" >&2; exit 1; fi
if [ -z "$(lvs --noheadings -o lv_name -S 'vg_name={d.snapshot_vg} && origin={d.app_lv}' 2>/dev/null)" ]; then
    echo "upgrade-app: the volume {d.snapshot_vg}/{d.app_lv} has no snapshot: take one first, the upgrade cannot be undone" >&2
    exit 1
fi
echo 2.0 > $dir/VERSION
rm $dir/app.conf
head -c 3000000 /dev/urandom > $dir/orders.csv
head -c 2000000 /dev/urandom > $dir/cache.bin
sync
echo "$(date -Is) upgraded to version 2.0" >> {UPGRADE_LOG}
echo "The application is now in version 2.0."
"""


def fill_thin(d) -> str:
    return f"""#!/bin/bash
# fill-thin: writes in /srv/{d.thin1} until the pool {d.thin_vg}/{d.pool} is about 75 % full, then watches it; run again, it
# goes a little further each time
dir=/srv/{d.thin1}
size() {{ lvs --noheadings --units m --nosuffix -o lv_size {d.thin_vg}/{d.pool} 2>/dev/null | tr -d ' ' | cut -d. -f1; }}
used() {{ lvs --noheadings -o data_percent {d.thin_vg}/{d.pool} 2>/dev/null | tr -d ' ' | cut -d. -f1; }}
if ! mountpoint -q $dir; then echo "fill-thin: nothing is mounted on $dir" >&2; exit 1; fi
before=$(size)
if [ -z "$before" ]; then echo "fill-thin: no pool {d.thin_vg}/{d.pool}" >&2; exit 1; fi
echo "The pool has $before MiB and is $(used) % full."
target=75
[ "$(used)" -lt 70 ] || target=$(($(used) + 6))
if [ $target -gt 97 ]; then
    echo "fill-thin: the pool is almost full, nothing more is written: remove its volumes and start again" >&2
    exit 1
fi
while [ "$(used)" -lt $target ] && [ "$(size)" = "$before" ]; do
    dd if=/dev/zero of=$dir/filling.$(date +%s%N) bs=1M count=4 conv=fsync status=none || exit 1
done
echo "Now it is $(used) % full. Waiting for an extension (30 s at most)..."
for i in $(seq 60); do
    if [ "$(size)" != "$before" ]; then
        sleep 2
        echo "The pool was extended by itself: $(size) MiB, $(used) % full."
        exit 0
    fi
    sleep 0.5
done
echo "The pool still has $before MiB and is $(used) % full: nothing extends it. Correct the settings, and run fill-thin again." >&2
exit 1
"""


def recorder(d) -> str:
    return f"""#!/bin/bash
# recorder: one line per second (number,time,value)
file=/srv/{d.log_lv}/{MEASURES}
n=$(tail -n 1 "$file" | cut -d, -f1)
while sleep 1; do
    n=$((n + 1))
    echo "$n,$(date +%s),$RANDOM" >> "$file"
done
"""


def recorder_unit(d) -> str:
    return f"""[Unit]
Description=Records one measure per second in /srv/{d.log_lv}
RequiresMountsFor=/srv/{d.log_lv}

[Service]
ExecStart=/usr/local/sbin/recorder
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _write(files: Dict[str, str], mode: int = 0o644, owner: str = "root:root") -> str:
    return "".join(uml.write_file(path, content, mode, owner) for path, content in files.items())


def _mount(vg: str, lv: str, fstype: str = "ext4", options: str = "defaults") -> str:
    """The lines that format a volume and mount it on /srv/<lv>, now and at each boot."""
    return (f"mkfs.{fstype} -q /dev/{vg}/{lv}\nmkdir -p /srv/{lv}\n"
            f"echo '/dev/{vg}/{lv} /srv/{lv} {fstype} {options} 0 {0 if fstype == 'xfs' else 2}' >> /etc/fstab\n"
            f"mount /dev/{vg}/{lv} /srv/{lv}\n")


def given_resize(d) -> str:
    vg = d.resize_vg
    return (
        f"pvcreate -qy /dev/ubdb /dev/ubdc\nvgcreate -q {vg} /dev/ubdb /dev/ubdc\n"
        f"lvcreate -qy -L {MEDIA_MIB}M -n {d.media_lv} {vg}\nlvcreate -qy -L {ARCHIVE_MIB}M -n {d.archive_lv} {vg}\n"
        f"lvcreate -qy -L {FULL_MIB}M -n {d.full_lv} {vg}\n"
        + _mount(vg, d.media_lv, "xfs") + _mount(vg, d.archive_lv) + _mount(vg, d.full_lv)
        + _write({**documents(d, d.media_lv), **documents(d, d.archive_lv), **documents(d, d.full_lv)})
        # the full volume: its room is taken without writing it
        + f"fallocate -l $(($(df --output=avail -B1M /srv/{d.full_lv} | tail -n 1) * 96 / 100))M /srv/{d.full_lv}/dump.bin\n"
        # the slow disk of the bonus
        + f"vgcreate -qy {d.cache_vg} /dev/ubdd\nlvcreate -qy -L 240M -n {d.slow_lv} {d.cache_vg}\n"
        + _mount(d.cache_vg, d.slow_lv) + _write(documents(d, d.slow_lv)) + "systemctl daemon-reload\n")


def given_replace(d) -> str:
    vg = d.replace_vg
    return (
        f"pvcreate -qy --uuid {d.worn_uuid} --norestorefile {d.worn_disk}\n"
        f"pvcreate -qy --uuid {d.kept_uuid} --norestorefile {d.kept_disk}\n"
        f"vgcreate -q {vg} /dev/ubdb /dev/ubdc\n"
        f"lvcreate -qy -L {LOG_MIB}M -n {d.log_lv} {vg} {d.worn_disk}\n"
        f"lvcreate -qy -L {DOCS_MIB}M -n {d.docs_lv} {vg} {d.kept_disk}\n"
        + _mount(vg, d.log_lv) + _mount(vg, d.docs_lv) + _write(documents(d, d.docs_lv))
        + _write({f"/srv/{d.log_lv}/{MEASURES}": measures(d), "/etc/systemd/system/recorder.service": recorder_unit(d)})
        + _write({"/usr/local/sbin/recorder": recorder(d)}, 0o755)
        + "systemctl daemon-reload\nsystemctl enable -q --now recorder\n")


def given_snapshot(d) -> str:
    vg = d.snapshot_vg
    home = f"/srv/{d.home_lv}/{d.user}"
    owner = f"{d.user}:{d.user}"
    return (
        f"useradd -m -s /bin/bash {d.user}\npvcreate -qy /dev/ubdb\nvgcreate -q {vg} /dev/ubdb\n"
        f"lvcreate -qy -L {HOME_MIB}M -n {d.home_lv} {vg}\nlvcreate -qy -L {APP_MIB}M -n {d.app_lv} {vg}\n"
        f"lvcreate -qy -L {WEB_MIB}M -n {d.web_lv} {vg}\n"
        + _mount(vg, d.home_lv, "xfs") + _mount(vg, d.app_lv) + _mount(vg, d.web_lv)
        + _write({**app_files(d), **documents(d, d.web_lv)})
        + _write({"/usr/local/sbin/app-status": app_status(d), "/usr/local/sbin/upgrade-app": upgrade_app(d)}, 0o755)
        + f"install -d -o {d.user} -g {d.user} -m 750 {home}\n"
        + _write(home_files(d, today=False), 0o644, owner) + _write({lost_path(d): lost_content(d)}, d.lost_mode, owner)
        # the snapshot of the night, then the work of the morning
        + f"lvcreate -qy -s -L {NIGHT_MIB}M -n {d.home_lv}_night {vg}/{d.home_lv}\n"
        + f"rm {lost_path(d)}\n" + _write(home_files(d, today=True), 0o644, owner) + "systemctl daemon-reload\nsync\n")


def given_thin(d) -> str:
    return (f"pvcreate -qy /dev/ubdb\nvgcreate -q {d.thin_vg} /dev/ubdb\n"
            + _write({"/usr/local/sbin/fill-thin": fill_thin(d)}, 0o755))


def given_mirror(d) -> str:
    """Part 6, before the second disk of the array dies."""
    array = f"{d.array_vg}/{d.array_lv}"
    return (
        f"pvcreate -qy /dev/ubdb /dev/ubdc /dev/ubdd /dev/ubde\nvgcreate -q {d.mirror_vg} /dev/ubdb /dev/ubdc\n"
        f"lvcreate -qy -L 160M -n {d.mirror_lv} {d.mirror_vg}\n" + _mount(d.mirror_vg, d.mirror_lv)
        + _write(documents(d, d.mirror_lv))
        + f"vgcreate -q {d.array_vg} /dev/ubdd /dev/ubde\nlvcreate -qy --type raid1 -m 1 -L 160M -n {d.array_lv} {d.array_vg}\n"
        + lvm.wait_in_sync(array) + _mount(d.array_vg, d.array_lv, options="defaults,nofail")
        + _write(documents(d, d.array_lv))
        + f"umount /srv/{d.array_lv}\nvgchange -qan {d.array_vg}\nsystemctl daemon-reload\nsync\n")


def given_array_degraded(d) -> str:
    return f"vgchange -qay {d.array_vg}\nmount /srv/{d.array_lv}\n"


def _given_ticket(d, fault: str, disk: str, alone: bool = False) -> str:
    """The group of a ticket on its disk, its volume with its files, unmounted; *alone*: the commands see this disk only (a
    second group of the same name)."""
    vg, lv = d.ticket_vgs[fault], d.ticket_lvs[fault]
    only = f" --devices {disk}" if alone else ""
    return (f"vgcreate{only} -qy {vg} {disk}\nlvcreate{only} -qy -L 80M -n {lv} {vg}\nmkfs.ext4 -q /dev/{vg}/{lv}\n"
            f"mkdir -p /srv/{lv}\nmount /dev/{vg}/{lv} /srv/{lv}\n"
            + _write(documents(d, lv) if not alone else {f"/srv/{lv}/README": "the disk of the old server\n"})
            + f"umount /srv/{lv}\nvgchange{only} -qan {vg}\n")


def given_rescue(d) -> str:
    script = f"cat /proc/sys/kernel/random/boot_id > {FIRST_BOOT}\n"
    for fault in TICKETS:
        if fault not in d.tickets:
            continue
        vg, lv = d.ticket_vgs[fault], d.ticket_lvs[fault]
        script += _given_ticket(d, fault, TICKET_DISKS[fault])
        script += f"echo '/dev/{vg}/{lv} /srv/{lv} ext4 defaults,nofail 0 2' >> /etc/fstab\n"
        if fault == TWIN:
            script += _given_ticket(d, fault, OLD_SERVER_DISK, alone=True)
        elif fault == MANUAL:
            script += f"vgchange -q --setautoactivation n {vg}\n"
        elif fault == ERASED:
            script += f"dd if=/dev/zero of={TICKET_DISKS[fault]} bs=1M count=1 conv=notrunc,fsync status=none\n"
    if FILTERED in d.tickets:               # last: the disk is hidden from every command that follows
        script += lvm.set_option("devices", "global_filter", f'[ "r|^{TICKET_DISKS[FILTERED]}$|" ]')
    return script + "systemctl daemon-reload\nsync\n"


GIVEN = {"resize": given_resize, "replace": given_replace, "snapshot": given_snapshot, "thin": given_thin,
         "mirror": given_mirror, "rescue": given_rescue}


# ---------------------------------------------------------------------------
# the reference solutions (scripts run in the guests)
# ---------------------------------------------------------------------------


def solve_create(d) -> str:
    vg = d.create_vg
    return (f"pvcreate -qy /dev/ubdb /dev/ubdc\nvgcreate -q -s {d.create_pe}M {vg} /dev/ubdb /dev/ubdc\n"
            f"lvcreate -qy -L {d.ext_mib}M -n {d.ext_lv} {vg}\nlvcreate -qy -l {d.xfs_extents} -n {d.xfs_lv} {vg}\n"
            + _mount(vg, d.ext_lv) + _mount(vg, d.xfs_lv, "xfs") + "systemctl daemon-reload\n")


def solve_luks(d) -> str:
    # a light key derivation: the state does not wait 10 s for a passphrase that nobody attacks
    light = "--pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 300"
    return (f"printf %s '{d.passphrase}' > /root/.p\ncryptsetup luksFormat -q {light} --key-file /root/.p /dev/ubdd\n"
            f"install -d -m 700 $(dirname {KEY_FILE})\nhead -c 64 /dev/urandom > {KEY_FILE}\nchmod 600 {KEY_FILE}\n"
            f"cryptsetup luksAddKey -q {light} --key-file /root/.p /dev/ubdd {KEY_FILE}\nrm /root/.p\n"
            f"cryptsetup open --key-file {KEY_FILE} /dev/ubdd {d.crypt_name}\n"
            f"echo '{d.crypt_name} /dev/ubdd {KEY_FILE} luks' >> /etc/crypttab\n"
            f"pvcreate -qy /dev/mapper/{d.crypt_name}\nvgcreate -q {d.crypt_vg} /dev/mapper/{d.crypt_name}\n"
            f"lvcreate -qy -L 200M -n {d.crypt_lv} {d.crypt_vg}\n"
            + _mount(d.crypt_vg, d.crypt_lv) + "systemctl daemon-reload\n")


def solve_resize(d) -> str:
    vg = d.resize_vg
    return (f"lvextend -q -r -L {d.media_mib}M {vg}/{d.media_lv}\n"
            f"umount /srv/{d.archive_lv}\nlvreduce -qy -r -L {d.archive_mib}M {vg}/{d.archive_lv}\nmount /srv/{d.archive_lv}\n"
            f"lvextend -q -r -L {d.full_mib}M {vg}/{d.full_lv}\n")


def solve_cache(d) -> str:
    vg = d.cache_vg
    return (f"vgextend -qy {vg} /dev/ubde\nlvcreate -qy -l 100%PVS -n fast {vg} /dev/ubde\n"
            f"lvconvert -qy --type cache --cachevol fast --cachemode writeback {vg}/{d.slow_lv}\n")


def solve_replace(d) -> str:
    vg = d.replace_vg
    return (f"vgextend -qy {vg} /dev/ubdd\npvmove -q -i 1 {d.worn_disk} /dev/ubdd\nvgreduce -q {vg} {d.worn_disk}\n"
            f"pvremove -q {d.worn_disk}\n")


def solve_snapshot(d) -> str:
    vg = d.snapshot_vg
    return (f"mkdir -p /mnt/night {BACKUP_MOUNT}\nmount -o ro,nouuid /dev/{vg}/{d.home_lv}_night /mnt/night\n"
            f"cp -a /mnt/night/{d.user}/{d.lost_file} /srv/{d.home_lv}/{d.user}/\numount /mnt/night\n"
            f"lvcreate -qy -s -L 48M -n before {vg}/{d.app_lv}\nupgrade-app\numount /srv/{d.app_lv}\n"
            f"lvconvert -q -i 1 --merge {vg}/before\nmount /srv/{d.app_lv}\n"
            f"lvcreate -qy -s -pr -L {d.backup_mib}M -n {d.web_lv}_backup {vg}/{d.web_lv}\n"
            f"mount -o ro /dev/{vg}/{d.web_lv}_backup {BACKUP_MOUNT}\n")


def solve_thin(d) -> str:
    vg = d.thin_vg
    return (lvm.set_option("activation", "thin_pool_autoextend_threshold", str(d.threshold))
            + lvm.set_option("activation", "thin_pool_autoextend_percent", str(d.percent))
            + f"lvcreate -qy --type thin-pool -L {d.pool_mib}M -n {d.pool} {vg}\n"
            f"lvcreate -qy -V {d.thin1_mib}M --thin -n {d.thin1} {vg}/{d.pool}\n"
            f"lvcreate -qy -V {d.thin2_mib}M --thin -n {d.thin2} {vg}/{d.pool}\n"
            + _mount(vg, d.thin1) + _mount(vg, d.thin2) + "systemctl daemon-reload\n"
            + f"fill-thin\nlvcreate -qy -s -n {d.gold} {vg}/{d.thin1}\nlvchange -q -ay -K {vg}/{d.gold}\n")


def solve_mirror(d) -> str:
    mirror, array = f"{d.mirror_vg}/{d.mirror_lv}", f"{d.array_vg}/{d.array_lv}"
    return (f"lvconvert -qy --type raid1 -m 1 {mirror}\n"
            f"vgextend -qy {d.array_vg} /dev/ubdf\nlvconvert -qy --repair {array}\n"
            f"vgreduce -q --removemissing {d.array_vg}\n" + lvm.wait_in_sync(mirror, array))


def solve_raid5(d) -> str:
    return (f"vgcreate -qy {d.raid_vg} /dev/ubdg /dev/ubdh /dev/ubdi\n"
            f"lvcreate -qy --type raid5 -i 2 -I {d.stripe_kib}k -L {d.raid_mib}M -n {d.raid_lv} {d.raid_vg}\n"
            + _mount(d.raid_vg, d.raid_lv) + "systemctl daemon-reload\n" + lvm.wait_in_sync(f"{d.raid_vg}/{d.raid_lv}"))


def solve_ticket(d, fault: str) -> str:
    vg, lv, disk = d.ticket_vgs[fault], d.ticket_lvs[fault], TICKET_DISKS[fault]
    if fault == ERASED:
        return (f"uuid=$(awk '/pv0 /{{getline; gsub(/\"/, \"\", $3); print $3}}' /etc/lvm/backup/{vg})\n"
                f"pvcreate -qy --uuid $uuid --restorefile /etc/lvm/backup/{vg} {disk}\nvgcfgrestore -q {vg}\n"
                f"vgchange -qay {vg}\nmount /srv/{lv}\n")
    if fault == TWIN:
        return (f"vgrename -q $(pvs --noheadings -o vg_uuid {OLD_SERVER_DISK}) {d.old_name}\n"
                f"vgchange -qay {vg} {d.old_name}\nmount /srv/{lv}\n")
    if fault == FILTERED:
        return (f"sed -i '/^[[:space:]]*global_filter = /d' /etc/lvm/lvm.conf\nvgchange -qay {vg}\nmount /srv/{lv}\n")
    return f"vgchange -q --setautoactivation y {vg}\nvgchange -qay {vg}\nmount /srv/{lv}\n"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "create": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "resize": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "replace": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "snapshot": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "thin": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "mirror": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightgreen"},
        "rescue": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightgrey"},
    }
    _network_specs = {}
    _topology = {}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Why logical volumes"), tag="why")
            + tr("""

A partition is a slice of **one** disk, fixed when the disk was prepared. When a file system is full, its neighbour is in
the way; when a disk is worn, everything stops for the copy. **LVM** (*Logical Volume Manager*) puts a layer between the
disks and the file systems:

```
 file systems         ext4 on /srv/docs          XFS on /srv/photos
                             |                           |
 logical volumes (LV)   office/docs                office/photos
                             |                           |
 volume group (VG)      [ office: one stock of extents of 4 MiB ... ]
                             |                           |
 physical volumes (PV)   /dev/sdb                    /dev/sdc
```

- a **physical volume** (PV) is a disk, or a partition, given to LVM;
- a **volume group** (VG) gathers physical volumes and cuts them into **extents** of equal size (4 MiB by default);
- a **logical volume** (LV) is a set of extents of the group. The system sees it as a disk, on which a file system is made.

A volume can thus be larger than each disk, grow with extents found on any disk of the group, and be moved from one disk to
another **while it is used**.

Three commands show the three layers, one line per object: `pvs`, `vgs`, `lvs` (`pvdisplay`, `vgdisplay`, `lvdisplay` say
the same at length). `lsblk` draws who is on what.

The work itself is done by the kernel (*device-mapper*), from tables that LVM gives it. The description of a group (its
disks, its volumes, their extents) is written **on the disks of the group**: they can be plugged into another machine.
""")
            + info_subtitle(tr("Groups and volumes"), tag="create")
            + tr("""

```
pvcreate /dev/sdb /dev/sdc                 # label the disks (optional: vgcreate does it)
vgcreate -s 32M office /dev/sdb /dev/sdc   # a group, here with extents of 32 MiB
lvcreate -L 640M -n docs office            # a volume, by its size
lvcreate -l 25 -n photos office            # a volume, by its number of extents
lvcreate -l 100%FREE -n rest office        # all that is left
```

- A size is **rounded up to whole extents**: with extents of 32 MiB, `-L 100M` gives 128 MiB. LVM says so.
- `-L` takes a size (`M`, `G`), `-l` a number of extents or a share (`50%VG`, `100%FREE`). Confusing the two is the usual
  mistake: `-l 640` asks for 640 extents.
- `vgs -o +vg_extent_size` shows the size of the extents, `lvs -o +devices` or `lvs -o +seg_pe_ranges` the disks a volume
  is on. `lvs -o help` lists every column.
- `lvremove office/docs`, `vgremove office` and `pvremove /dev/sdb` undo each step, in that order.

A volume has two names, two links to the same device: `/dev/office/docs` and `/dev/mapper/office-docs`. The kernel names it
`/dev/dm-N`, with a number that may change at the next boot: never write that one in a file.

**The file system** is made on the volume as on a disk, and mounted at each boot by a line of `/etc/fstab`:

```
mkfs.ext4 /dev/office/docs           # or mkfs.xfs (300 MiB at least)
mkdir -p /srv/docs
echo '/dev/office/docs /srv/docs ext4 defaults 0 2' >> /etc/fstab
systemctl daemon-reload              # systemd reads /etc/fstab when it is told to
mount -a                             # mounts what /etc/fstab holds and is not mounted: proves the line
findmnt --verify                     # looks for mistakes in /etc/fstab
```
""")
            + info_subtitle(tr("Changing the size of a volume"), tag="resize")
            + tr("""

There are **two sizes**: that of the volume, and that of the file system in it. `lvextend` and `lvreduce` change the first
one, a command of each file system the second one. The file system must never be larger than its volume, hence the order:

- **to grow**: the volume first, then the file system;
- **to shrink**: the file system first, then the volume.

| file system | to grow it | while mounted? | to shrink it | while mounted? |
|-------------|------------|----------------|--------------|----------------|
| ext4 | `resize2fs /dev/office/docs` | yes | `resize2fs /dev/office/docs 500M` | no: unmount, `e2fsck -f` first |
| XFS | `xfs_growfs /srv/photos` (the mount point) | yes, only so | impossible | |

The option **`-r`** (`--resizefs`) of `lvextend` and `lvreduce` does both, in the right order:

```
lvextend -r -L 900M office/docs      # to 900 MiB
lvextend -r -L +200M office/docs     # 200 MiB more
lvextend -r -l +100%FREE office/docs # all that is left in the group
umount /srv/docs
lvreduce -r -L 500M office/docs      # checks and shrinks the file system, then the volume
mount /srv/docs
```

Without `-r`, `df` still shows the old size after `lvextend`: the file system does not know yet. As for `lvreduce`, it refuses
to cut into a file system (`File system reduce is required`): the forced form of old tutorials destroys data.

An XFS too large has one way out: copy its files elsewhere, make a smaller one, copy them back.
""")
            + info_subtitle(tr("Moving data, replacing a disk"), tag="move")
            + tr("""

`pvmove` copies extents from one disk to others **while the volumes are used**: each piece is mirrored during its copy, then
the volume uses the new place. An interrupted move goes on with `pvmove` alone, and is given up with `pvmove --abort`.

```
pvs -o +pv_uuid,pv_used              # who is who
vgextend office /dev/sdd             # the new disk joins the group
pvmove -i 1 /dev/sdb /dev/sdd        # everything on sdb goes to sdd (progress each second)
vgreduce office /dev/sdb             # sdb leaves the group
pvremove /dev/sdb                    # and loses its LVM label
```

- Without a destination, `pvmove /dev/sdb` uses the free extents of **any** other disk of the group.
- `pvmove -n docs /dev/sdc /dev/sdd` moves one volume only.
- `vgreduce` refuses a disk that holds data (`Physical volume "/dev/sdb" still in use`), `pvremove` a disk that is in a group.
- The name of a disk depends on the order in which the kernel finds it. The **UUID** of its physical volume does not change:
  LVM finds its disks by it, and so should you.
""")
            + info_subtitle(tr("Snapshots"), tag="snapshot")
            + tr("""

A **snapshot** is a volume that shows another one, its **origin**, as it was at one instant. It is made at once, whatever the
size: nothing is copied. Then, each time a block of the origin is written for the first time, the old content is first kept in
the snapshot (*copy on write*).

```
lvcreate -s -L 200M -n docs_monday office/docs
mount -o ro /dev/office/docs_monday /mnt
```

- `-L` is the room for **what changes** in the origin, not the size of the origin. `lvs` shows how much is used (`Data%`).
- A snapshot whose room is **full is lost**: it becomes invalid (`I` in the attributes), it can neither be mounted nor merged.
  `lvextend` gives it more room in time. The origin is not harmed.
- A snapshot can be written, unless it is made with `-p r`.
- It is **not a backup**: it dies with the disk of its origin. It gives a backup a still picture to copy.

**XFS** refuses to mount two file systems with the same UUID, and a snapshot has that of its origin. `mount` only says
`wrong fs type, bad option, bad superblock`, and `dmesg` gives the reason (`Filesystem has duplicate UUID`): add the option
`nouuid`, as in `mount -o ro,nouuid ...`. A snapshot of an XFS made with `-p r` needs `norecovery` as well.

**Going back**: `lvconvert --merge office/docs_monday` gives the origin the content of the snapshot, which disappears. The
origin must not be in use; otherwise the merge is put off (`Merging of snapshot ... will occur on next activation`).

```
umount /srv/docs
lvconvert -i 1 --merge office/docs_monday
mount /srv/docs
```

Everything written on the volume since the snapshot is lost, the good changes with the bad ones. To get one file back, mount
the snapshot and copy the file (`cp -a` keeps its owner and its mode).
""")
            + info_subtitle(tr("Thin provisioning"), tag="thin")
            + tr("""

An ordinary volume takes all its extents when it is made. A **thin** volume takes room in a **pool** only when it is written:
its size is a promise (*virtual size*), and the sum of the promises may exceed the pool, and even the disks.

```
lvcreate --type thin-pool -L 10G -n stock office        # the pool
lvcreate -V 50G --thin -n site office/stock             # a volume of 50 GiB, empty: almost no room
lvs                                                     # Data% of the pool, and of each volume
```

The danger is a **full pool**: the writes of all its volumes wait, then fail. So the pool must grow in time. The daemon
`dmeventd` watches it and extends it when it is asked to, in the section `activation` of `/etc/lvm/lvm.conf`:

```
thin_pool_autoextend_threshold = 85     # extend a pool that is more than 85 % full...
thin_pool_autoextend_percent = 10       # ...by 10 % of its size
```

The threshold is 100 by default, which means **never**. The group must still have free extents: extending a pool is no
substitute for a disk. In the file, these options are comments (`#`) that show the default values. The value LVM uses is told by
`lvmconfig activation/thin_pool_autoextend_threshold`.

The daemon acts when the pool **fills up further**, not when the file changes: after a correction, the extension comes with the
next writes. `lvextend --use-policies office/stock` applies the two options at once.

**Thin snapshots** share the blocks of their origin in the pool: no size to give, no slowdown, snapshots of snapshots.

```
lvcreate -s -n site_v1 office/site      # no -L: with a size, it would be a classic snapshot
lvchange -ay -K office/site_v1          # a thin snapshot is not activated unless one insists (-K)
```

Files that are deleted give their room back to the pool only after `fstrim /srv/site`.
""")
            + info_subtitle(tr("Mirrors and RAID"), tag="raid")
            + tr("""

A group on several disks is more fragile than one disk: a volume that is spread over them dies with the first one. LVM can
keep copies (it uses the RAID code of the kernel, that of `mdadm`):

| type | command | disks | room for the data | survives |
|------|---------|-------|-------------------|----------|
| striping | `lvcreate --type striped -i 2` | 2 | all | nothing |
| RAID 1 | `lvcreate --type raid1 -m 1` | 2 | one half | one disk |
| RAID 5 | `lvcreate --type raid5 -i 2` | 3 | two thirds | one disk |
| RAID 6 | `lvcreate --type raid6 -i 3` | 5 | three fifths | two disks |

`-m 1` means one **more** copy; `-i` counts the **data** stripes, without the parity; `-I 64k` is the size of a stripe.

An ordinary volume becomes a mirror while it is used, when the group has a second disk with enough free extents:

```
lvconvert --type raid1 -m 1 office/docs
lvs -a -o +devices office               # Cpy%Sync: the copy is done at 100
```

`lvs -a` shows the hidden parts between brackets: `docs_rimage_0` and `docs_rimage_1` are the copies, `docs_rmeta_...` what the
kernel notes about them. The volume is slightly larger than its data for that reason: one more extent on each disk.

**When a disk dies**, LVM warns at each command (`Couldn't find device with uuid ...`), the volume is `partial` (column
*Health*, `p` in the attributes), and still works. Nothing is repaired by itself:

```
vgextend office /dev/sdd                # a new disk
lvconvert --repair office/docs          # the lost copy is made again on it
vgreduce --removemissing office         # the group forgets the dead disk
```

An incomplete group is **not activated at boot**, even when its mirrors could work: `vgchange -ay office` does it by hand. RAID
is no backup either: a deleted file is deleted on both disks.
""")
            + info_subtitle(tr("When a volume is missing"), tag="rescue")
            + tr("""

Go up the layers: is the disk there (`lsblk`)? does LVM see its physical volume (`pvs -a`)? the group (`vgs`)? is the volume
active (`lvs`, column `Attr`, fifth letter `a`; `lvs -o +lv_active`)? then only, the file system and `/etc/fstab`.

| what is seen | cause | remedy |
|--------------|-------|--------|
| the disk is there, no physical volume on it | the label and the metadata at the start of the disk were erased | `pvcreate --uuid`, `vgcfgrestore` (below) |
| the disk is there, LVM ignores it | a filter: `filter`, `global_filter` or `use_devicesfile` in `/etc/lvm/lvm.conf` | correct the file |
| `Multiple VGs found with the same name` | a disk of another machine whose group has the same name | `vgrename UUID new_name` |
| the group is there, its volumes are not active | an incomplete group, or activation turned off | `vgchange -ay`; `vgs -o +autoactivation` |

**The metadata.** After each change, LVM writes the description of the group in `/etc/lvm/backup/`, and the older ones in
`/etc/lvm/archive/`. When the start of a disk was erased, but not the rest, the data are still at their place; only the map
is lost:

```
vgcfgrestore --list office                              # the versions that were kept
grep -A 2 'pv0 ' /etc/lvm/backup/office                # the UUID the physical volume had
pvcreate --uuid THE-UUID --restorefile /etc/lvm/backup/office /dev/sdb
vgcfgrestore office
vgchange -ay office
```

The label must be made again with **the same UUID**: the map names its disks by it. Without `--uuid`, `vgcfgrestore` does not
find the disk. And never run `mkfs` or `vgcreate` on it, "to see".

**Activation at boot** is a property of the group: `vgchange --setautoactivation n office` turns it off, `y` turns it on.
A repair is finished when the machine finds its volumes **after a reboot**, without anybody.
""")
            + info_subtitle(tr("Going further: a cache, encryption"), tag="further")
            + tr("""

**A cache.** A small fast disk (SSD) keeps the blocks most used of a volume that is on a large slow one:

```
vgextend office /dev/nvme0n1                            # the fast disk joins the group
lvcreate -l 100%PVS -n fast office /dev/nvme0n1         # a volume that fills it
lvconvert --type cache --cachevol fast office/docs      # it becomes the cache of docs
lvconvert --uncache office/docs                         # and back
```

With the mode `writethrough` (the default), a write is done on both disks. With `--cachemode writeback`, it is done on the fast
one, and copied later: faster, but the loss of the fast disk is a loss of data. `lvs -o +cache_mode` shows it.

**Encryption.** LUKS encrypts a whole device; LVM is then put **on** the open device, and everything in it is encrypted:

```
cryptsetup luksFormat /dev/sde                 # asks for a passphrase; takes some ten seconds
cryptsetup open /dev/sde secret                # gives /dev/mapper/secret
vgcreate private /dev/mapper/secret            # LVM as usual on it
```

A LUKS device has several key slots: any of its keys opens it. A server that must boot alone uses a **key file**:

```
head -c 64 /dev/urandom > /etc/keys/secret.key          # chmod 600, in a directory of root
cryptsetup luksAddKey /dev/sde /etc/keys/secret.key     # asks for the passphrase
echo 'secret /dev/sde /etc/keys/secret.key luks' >> /etc/crypttab
```

`/etc/crypttab` is to encrypted devices what `/etc/fstab` is to file systems, and is read before it. A key on the same machine
protects a disk that is thrown away or sent to be repaired, not a machine that is stolen.
""")
            + info_subtitle(tr("The commands in short"), tag="summary")
            + tr("""

| to do | command |
|-------|---------|
| see the layers | `pvs`, `vgs`, `lvs -a -o +devices`, `lsblk` |
| make a group, a volume | `vgcreate VG DISK...`, `lvcreate -L SIZE -n LV VG` |
| add a disk, take one out | `vgextend VG DISK`, `pvmove DISK` then `vgreduce VG DISK` |
| change a size with the file system | `lvextend -r -L SIZE VG/LV`, `lvreduce -r -L SIZE VG/LV` |
| take a snapshot, go back | `lvcreate -s -L SIZE -n SNAP VG/LV`, `lvconvert --merge VG/SNAP` |
| a pool, a thin volume | `lvcreate --type thin-pool -L SIZE -n POOL VG`, `lvcreate -V SIZE --thin -n LV VG/POOL` |
| a mirror, its repair | `lvconvert --type raid1 -m 1 VG/LV`, `lvconvert --repair VG/LV` |
| turn on, turn off | `vgchange -ay VG`, `vgchange -an VG` |
| restore the metadata | `vgcfgrestore VG` |
""")
        )

    # -- states ------------------------------------------------------------------

    def _start(self, machine: str, fresh: bool = False):
        """One machine as it is at the beginning of the lab; *fresh*: it was used, its disks and its system are thrown away."""
        d = self.data
        uml.start_guest(self, machine, disks=DISKS[machine], fresh=fresh)
        if machine in GIVEN:
            uml.guest_script(self, machine, GIVEN[machine](d))
        if machine == "mirror":             # the second disk of the array dies, then the array is used without it
            uml.tool(self, machine, "unplug", "e")
            uml.guest_script(self, machine, given_array_degraded(d))

    @sre_state(user_allowed=False)
    def initial(self):
        for machine in MACHINES:
            self._start(machine)

    # what was mounted by hand comes back after a restore, but on rescue, where this is the exercise
    def save(self):
        for machine in MACHINES:
            if machine != "rescue":
                uml.guest_script(self, machine, lvm.note_in_use())
            uml.save_guest(self, machine)

    def restore(self):
        for machine in MACHINES:
            uml.restore_guest(self, machine)
            if machine != "rescue":
                uml.guest_script(self, machine, lvm.use_again())

    @sre_state(user_allowed=True, description=tr("Start part 1 again: the machine create and its disks as at the beginning."))
    def restart_part1(self):
        self._start("create", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 2 again: the machine resize and its disks as at the beginning."))
    def restart_part2(self):
        self._start("resize", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 3 again: the machine replace and its disks as at the beginning."))
    def restart_part3(self):
        self._start("replace", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 4 again: the machine snapshot and its disk as at the beginning."))
    def restart_part4(self):
        self._start("snapshot", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 5 again: the machine thin and its disk as at the beginning."))
    def restart_part5(self):
        self._start("thin", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 6 again: the machine mirror and its disks as at the beginning."))
    def restart_part6(self):
        self._start("mirror", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 7 again: the machine rescue and its disks as at the beginning."))
    def restart_part7(self):
        self._start("rescue", fresh=True)

    def _solve_rescue(self):
        d = self.data
        uml.guest_script(self, "rescue", "".join(solve_ticket(d, fault) for fault in d.tickets) + "sync\n")
        uml.tool(self, "rescue", "stop")
        uml.tool(self, "rescue", "start", timeout=uml.START_TIMEOUT)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (a group, two volumes, /etc/fstab)."))
    def solve_part1(self):
        uml.guest_script(self, "create", solve_create(self.data))

    @sre_state(user_allowed=False, description=tr("Part 2: solution (three volumes resized)."))
    def solve_part2(self):
        uml.guest_script(self, "resize", solve_resize(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the worn disk replaced)."))
    def solve_part3(self):
        uml.guest_script(self, "replace", solve_replace(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the file, the way back, the snapshot; code word typed)."))
    def solve_part4(self):
        uml.guest_script(self, "snapshot", solve_snapshot(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the pool, its extension, the thin snapshot)."))
    def solve_part5(self):
        uml.guest_script(self, "thin", solve_thin(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (a mirror made, a mirror repaired)."))
    def solve_part6(self):
        uml.guest_script(self, "mirror", solve_mirror(self.data))

    @sre_state(user_allowed=False, description=tr("Part 7: solution (three repairs, then a reboot)."))
    def solve_part7(self):
        self._solve_rescue()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the encrypted disk)."))
    def solve_bonus_luks(self):
        uml.guest_script(self, "create", solve_luks(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the cache)."))
    def solve_bonus_cache(self):
        uml.guest_script(self, "resize", solve_cache(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the RAID 5)."))
    def solve_bonus_raid5(self):
        uml.guest_script(self, "mirror", solve_raid5(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, code word typed."))
    def final(self):
        d = self.data
        uml.guest_script(self, "create", solve_create(d) + solve_luks(d))
        uml.guest_script(self, "resize", solve_resize(d) + solve_cache(d))
        uml.guest_script(self, "replace", solve_replace(d))
        uml.guest_script(self, "snapshot", solve_snapshot(d))
        uml.guest_script(self, "thin", solve_thin(d))
        uml.guest_script(self, "mirror", solve_mirror(d) + solve_raid5(d))
        self._solve_rescue()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _read(self, machine: str, commands: Dict[str, str]):
        """The storage of a machine and the outputs of the other commands, in one test."""
        found = parse_marked(self.test(machine, uml.guest_cmd(marked_cmd({**lvm.report_cmds(), **commands})),
                                       timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        return lvm.Storage.from_marked(found), {key: found.get(key, ("", None)) for key in commands}

    @staticmethod
    def _intact(snapshot, files: Dict[str, str]) -> bool:
        """Whether every file is there with its content."""
        return all(path in snapshot and snapshot[path].sha256 == _sha(content) for path, content in files.items())

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        # cryptsetup succeeds with a warning on stderr when the free memory is short of what a key slot asks for
        create, create_out = self._read("create", {
            "luks": f"blkid -p -s TYPE -o value /dev/ubdd; "
                    f"cryptsetup status {d.crypt_name} 2>/dev/null | awk '$1 == \"device:\" {{print $2}}'",
            "passphrase": f"printf %s '{d.passphrase}' | cryptsetup open --test-passphrase --key-file - /dev/ubdd 2>/dev/null",
            "crypttab": "cat /etc/crypttab",
            "key": f"set -- $(awk '$1 == \"{d.crypt_name}\" {{print $2, $3}}' /etc/crypttab); [ -f \"$2\" ] || exit 1; "
                   f"readlink -f \"$(findfs \"$1\" 2>/dev/null || echo \"$1\")\"; stat -c '%U %a' \"$2\"; "
                   f"cryptsetup open --test-passphrase --key-file \"$2\" /dev/ubdd 2>/dev/null",
        })
        resized_files = {**documents(d, d.media_lv), **documents(d, d.archive_lv), **documents(d, d.full_lv),
                         **documents(d, d.slow_lv)}
        resize, resize_out = self._read("resize", {"files": stat_cmd(list(resized_files), hashes=True)})
        log_file = f"/srv/{d.log_lv}/{MEASURES}"
        replace, replace_out = self._read("replace", {
            "service": "systemctl is-active recorder",
            "first": f"head -n {FIRST_LINES} {log_file} | sha256sum",
            "lines": f"awk -F, '$1 != NR {{bad = 1}} END {{print NR, bad + 0}}' {log_file}",
            "files": stat_cmd(list(documents(d, d.docs_lv)), hashes=True),
        })
        given_app = app_files(d)
        snapshot, snapshot_out = self._read("snapshot", {
            "files": stat_cmd([lost_path(d), *home_files(d, today=True), *given_app, f"/srv/{d.app_lv}/cache.bin"], hashes=True),
            "upgrade": f"cat {UPGRADE_LOG}",
        })
        thin, thin_out = self._read("thin", {
            "settings": "lvmconfig activation/thin_pool_autoextend_threshold; "
                        "lvmconfig activation/thin_pool_autoextend_percent",
            # the sizes the pool had, in extents: "1 <size>" before an extension by the two settings (dmeventd runs
            # lvextend --usepolicies, a hand lvextend --use-policies), "0 <size>" before any other command
            "sizes": f"for f in /etc/lvm/archive/{d.thin_vg}_*; do grep -qE -- '--use-?policies' $f && by=1 || by=0; "
                     f"awk -v by=$by '$1 == \"{d.pool}_tdata\" && $2 == \"{{\" {{p = 1}} p && $1 == \"extent_count\" "
                     f"{{print by, $3; exit}}' $f; done",
        })
        mirror, mirror_out = self._read("mirror", {
            "files": stat_cmd([*documents(d, d.mirror_lv), *documents(d, d.array_lv)], hashes=True)})
        rescued_files = {fault: documents(d, d.ticket_lvs[fault]) for fault in d.tickets}
        rescue, rescue_out = self._read("rescue", {
            "files": stat_cmd([path for files in rescued_files.values() for path in files], hashes=True),
            "boots": f"cat {FIRST_BOOT} /proc/sys/kernel/random/boot_id",
        })

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("LVM: this session"),
            hash="630411585d80e86b",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want
to do; you work as **root**. The parts are **independent**, in any order.

| part | machine | disks | what is there |
|------|---------|-------|---------------|
| 1 | `create` | `/dev/ubdb`, `/dev/ubdc` (400 MiB each) | two blank disks (a third one, `/dev/ubdd`, for a bonus) |
| 2 | `resize` | `/dev/ubdb`, `/dev/ubdc` | the group `{resize_vg}` and its three volumes (`{cache_vg}` is for a bonus) |
| 3 | `replace` | `/dev/ubdb`, `/dev/ubdc`, `/dev/ubdd` | the group `{replace_vg}`, a service that writes, a new disk |
| 4 | `snapshot` | `/dev/ubdb` | the group `{snapshot_vg}`: home directories, an application, a web site |
| 5 | `thin` | `/dev/ubdb` | the group `{thin_vg}`, empty |
| 6 | `mirror` | `/dev/ubdb` to `/dev/ubdf` | the groups `{mirror_vg}` and `{array_vg}` (three more disks for a bonus) |
| 7 | `rescue` | `/dev/ubdb` to `/dev/ubdf` | three volumes that are not there any more |

- Here the disks are named `/dev/ubdb`, `/dev/ubdc`..., not `/dev/sdb`; `/dev/ubda` is the disk of the system: **leave it alone**.
- Each volume is mounted on a directory of `/srv` that has **its name**: the volume `docs` on `/srv/docs`.
- Each machine is a small system with a kernel of its own: you may `reboot` it (about ten seconds, the terminal comes back
  by itself).
- A mistake on a disk cannot always be undone. The states *Start part N again* give one machine back as it was at the
  beginning; what you did on it is lost, the other machines do not change.

The evaluation reads the machines as they are at that moment: volumes, mounts, files.
""").format(resize_vg=d.resize_vg, cache_vg=d.cache_vg, replace_vg=d.replace_vg, snapshot_vg=d.snapshot_vg, thin_vg=d.thin_vg,
            mirror_vg=d.mirror_vg, array_vg=d.array_vg)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final`
applies every part and every bonus; `solve_part1` to `solve_part7`, `solve_bonus_luks`, `solve_bonus_cache` and
`solve_bonus_raid5` do one at a time. The machines are User Mode Linux guests (a Linux kernel that is an ordinary process of
the container): *Connect* opens a terminal in the guest. The grading reads the reports of `pvs`, `vgs` and `lvs`, `findmnt`,
`/etc/fstab` and the checksums of the files given on the volumes. The tickets of part 7 are drawn among four; here:
{tickets}.
""").format(tickets=", ".join(d.tickets))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - First volumes"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A group on two disks, and its first volumes"),
            hash="790f02f4b7189b50",
            description=tr("""
Sections @@ref:why@@ and @@ref:create@@. On `create`:

1. make the volume group `{vg}` on the two disks `/dev/ubdb` and `/dev/ubdc`, with extents of **{pe} MiB**;
2. in it, make two volumes:

| volume | size | file system | mounted on |
|--------|------|-------------|------------|
| `{ext}` | {ext_mib} MiB | ext4 | `/srv/{ext}` |
| `{xfs}` | {xfs_extents} **extents** | XFS | `/srv/{xfs}` |

3. mount both, now and at each boot (`/etc/fstab`).

`{xfs}` is larger than each of the disks.
""").format(vg=d.create_vg, pe=d.create_pe, ext=d.ext_lv, ext_mib=d.ext_mib, xfs=d.xfs_lv, xfs_extents=d.xfs_extents)
            + hint(tr("""
**Hint 1.** The commands are in section @@ref:create@@, in the order of the work: the group, the volumes, the file systems,
`/etc/fstab`. Two options of `lvcreate` give a size: one takes MiB, the other one extents.
"""))
            + hint(tr("""
**Hint 2.**

- The size of the extents is chosen when the group is made (`vgcreate -s`); check it with `vgs -o +vg_extent_size`.
- `lvs` shows sizes, `lvs -o +seg_size_pe` numbers of extents.
- Made with the wrong size? `lvremove` and start that volume again, as long as it is empty.
- To prove the lines of `/etc/fstab`: `umount` both volumes, then `mount -a`; `findmnt --verify` finds typing mistakes.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
vgcreate -s {pe}M {vg} /dev/ubdb /dev/ubdc
lvcreate -L {ext_mib}M -n {ext} {vg}
lvcreate -l {xfs_extents} -n {xfs} {vg}
mkfs.xfs /dev/{vg}/{xfs}
```

and in `/etc/fstab`:

```
/dev/{vg}/{xfs} /srv/{xfs} xfs defaults 0 0
```
""").format(vg=d.create_vg, pe=d.create_pe, ext=d.ext_lv, ext_mib=d.ext_mib, xfs=d.xfs_lv, xfs_extents=d.xfs_extents), level=3)
            + instructor(tr("""
**Solution.**

```
vgcreate -s {pe}M {vg} /dev/ubdb /dev/ubdc
lvcreate -L {ext_mib}M -n {ext} {vg}
lvcreate -l {xfs_extents} -n {xfs} {vg}
mkfs.ext4 /dev/{vg}/{ext}
mkfs.xfs /dev/{vg}/{xfs}
mkdir -p /srv/{ext} /srv/{xfs}
echo '/dev/{vg}/{ext} /srv/{ext} ext4 defaults 0 2' >> /etc/fstab
echo '/dev/{vg}/{xfs} /srv/{xfs} xfs defaults 0 0' >> /etc/fstab
systemctl daemon-reload
mount -a
```

`vgcreate` labels the disks itself. {xfs_extents} extents of {pe} MiB are {xfs_mib} MiB: the volume lies on both disks
(`lvs -o +devices`). A line of `/etc/fstab` with `/dev/mapper/...`, `UUID=` or `LABEL=` is accepted as well.
""").format(vg=d.create_vg, pe=d.create_pe, ext=d.ext_lv, ext_mib=d.ext_mib, xfs=d.xfs_lv, xfs_extents=d.xfs_extents,
            xfs_mib=d.xfs_extents * d.create_pe)),
        )
        group = create.group(d.create_vg)
        ext, xfs = create.volume(d.create_vg, d.ext_lv), create.volume(d.create_vg, d.xfs_lv)
        self._element("group", 3, part1, create.disks(d.create_vg) == {"/dev/ubdb", "/dev/ubdc"}, tr("the group on its two disks"))
        self._element("extent_size", 2, part1, group is not None and group.extent_size == d.create_pe * MIB,
                      tr("the size of the extents"))
        self._element("ext4_volume", 2, part1, ext is not None and ext.size == d.ext_mib * MIB, tr("the first volume, by its size"))
        self._element("xfs_volume", 3, part1, group is not None and xfs is not None
                      and xfs.size == d.xfs_extents * group.extent_size, tr("the second volume, by its number of extents"))
        self._element("ext4_mounted", 2, part1, create.mounted(ext, f"/srv/{d.ext_lv}", "ext4"), tr("the ext4 volume mounted"))
        self._element("xfs_mounted", 2, part1, create.mounted(xfs, f"/srv/{d.xfs_lv}", "xfs"), tr("the XFS volume mounted"))
        self._element("ext4_fstab", 2, part1, create.in_fstab(ext, f"/srv/{d.ext_lv}", "ext4"),
                      tr("the ext4 volume mounted at each boot"))
        self._element("xfs_fstab", 2, part1, create.in_fstab(xfs, f"/srv/{d.xfs_lv}", "xfs"),
                      tr("the XFS volume mounted at each boot"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Resizing"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Three volumes to resize"),
            hash="071155ab6cc0443e",
            description=tr("""
Section @@ref:resize@@. On `resize`, the group `{vg}` has three volumes, mounted and in use. One is full, one was made much
too large. Give each volume **and its file system** the size of the last column, **without losing a file**:

| volume | mounted on | file system | size now | size wanted |
|--------|------------|-------------|----------|-------------|
| `{media}` | `/srv/{media}` | XFS | {media_now} MiB | **{media_mib} MiB** |
| `{archive}` | `/srv/{archive}` | ext4 | {archive_now} MiB | **{archive_mib} MiB** |
| `{full}` | `/srv/{full}` | ext4 | {full_now} MiB | **{full_mib} MiB** |

The group has too little free room for the two that must grow. At the end, all three are mounted again.
""").format(vg=d.resize_vg, media=d.media_lv, media_now=MEDIA_MIB, media_mib=d.media_mib, archive=d.archive_lv,
            archive_now=ARCHIVE_MIB, archive_mib=d.archive_mib, full=d.full_lv, full_now=FULL_MIB, full_mib=d.full_mib)
            + hint(tr("""
**Hint 1.** The table of section @@ref:resize@@ says which file system can shrink, and which one must be unmounted. `vgs` shows
the free room (`VFree`): find the order of the three operations.
"""))
            + hint(tr("""
**Hint 2.**

- With `-r`, `lvextend` and `lvreduce` take care of the file system; without it, `df -h` shows that it did not change.
- `Insufficient free space` : the room must first be taken from the volume that is too large.
- `lvreduce -r` on a mounted ext4 has to unmount it: do it yourself first. `target is busy` means that a shell is in the
  directory: `cd /`.
- `-L 200M` is the size at the end, `-L -200M` what is taken off.
"""), level=2)
            + hint(tr("""
**Hint 3.** First the volume that shrinks:

```
umount /srv/{archive}
lvreduce -r -L {archive_mib}M {vg}/{archive}
mount /srv/{archive}
```

then `lvextend -r -L {full_mib}M {vg}/{full}`, and the same for `{media}`.
""").format(vg=d.resize_vg, media=d.media_lv, archive=d.archive_lv, archive_mib=d.archive_mib, full=d.full_lv,
            full_mib=d.full_mib), level=3)
            + instructor(tr("""
**Solution.**

```
umount /srv/{archive}
lvreduce -y -r -L {archive_mib}M {vg}/{archive}
mount /srv/{archive}
lvextend -r -L {full_mib}M {vg}/{full}
lvextend -r -L {media_mib}M {vg}/{media}
```

The group has 152 MiB free at the start; the two extensions ask for {needed} MiB: `{archive}` must shrink before the second one.
ext4 and XFS both grow while they are mounted. `-r` checks the file system (`e2fsck -f`) before it shrinks it. By hand: `umount`,
`e2fsck -f`, `resize2fs /dev/{vg}/{archive} {archive_mib}M`, then `lvreduce -L {archive_mib}M {vg}/{archive}`.
""").format(vg=d.resize_vg, media=d.media_lv, media_mib=d.media_mib, archive=d.archive_lv, archive_mib=d.archive_mib,
            full=d.full_lv, full_mib=d.full_mib, needed=d.media_mib - MEDIA_MIB + d.full_mib - FULL_MIB)),
        )
        files = parse_snapshot(resize_out["files"][0])

        def resized(name: str, fstype: str, mib: int) -> bool:
            volume = resize.volume(d.resize_vg, name)
            return (volume is not None and volume.size == mib * MIB and resize.fills(volume)
                    and resize.mounted(volume, f"/srv/{name}", fstype) and self._intact(files, documents(d, name)))

        self._element("xfs_extended", 4, part2, resized(d.media_lv, "xfs", d.media_mib),
                      tr("the XFS volume extended with its file system, its files there"))
        self._element("ext4_reduced", 5, part2, resized(d.archive_lv, "ext4", d.archive_mib),
                      tr("the ext4 volume that was too large reduced with its file system, its files there"))
        self._element("full_extended", 5, part2, resized(d.full_lv, "ext4", d.full_mib),
                      tr("the full volume extended with its file system, its files there"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Replacing a disk"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A disk about to fail"),
            hash="0ed52c3cc3a7c4e2",
            description=tr("""
Section @@ref:move@@. On `replace`, the monitoring of the disks announces the failure of the one whose physical volume has the
UUID

`{uuid}`

It belongs to the group `{vg}`, whose volume `{log}` receives one line per second from the service `recorder`. A new disk,
`/dev/ubdd`, has just been plugged in. **Without stopping the service** nor unmounting anything:

1. put the new disk in the group;
2. move everything that is on the worn disk **to the new disk** (and not to the other old one, which will be replaced next);
3. take the worn disk out of the group, and remove its LVM label: it can then be pulled out.
""").format(uuid=d.worn_uuid, vg=d.replace_vg, log=d.log_lv)
            + hint(tr("""
**Hint 1.** Section @@ref:move@@ has the commands in the order of the work. A column of `pvs` shows the UUID of each physical volume.
"""))
            + hint(tr("""
**Hint 2.**

- `lvs -o +devices {vg}` says on which disk each volume is, before and after.
- `pvmove` has **two** arguments when the destination matters. With one, it takes the first free extents it finds. Data that
  went to the wrong disk can be moved again: `pvmove -n VOLUME FROM TO`.
- `pvmove` shows its progress every 15 seconds; `-i 1` makes it look each second.
- `still in use` or `is used by VG`: a step was forgotten before this one.
""").format(vg=d.replace_vg), level=2)
            + hint(tr("""
**Hint 3.** The worn disk is the one of this line of `pvs -o +pv_uuid` that ends with `{end}`. Then, with its name in place of
`WORN`:

```
vgextend {vg} /dev/ubdd
pvmove -i 1 WORN /dev/ubdd
```

What is left: `vgreduce` and `pvremove`.
""").format(vg=d.replace_vg, end=d.worn_uuid[-6:]), level=3)
            + instructor(tr("""
**Solution.** `pvs -o +pv_uuid`: the worn disk is `{worn}`.

```
vgextend {vg} /dev/ubdd
pvmove -i 1 {worn} /dev/ubdd
vgreduce {vg} {worn}
pvremove {worn}
```

`systemctl status recorder` and `tail -f /srv/{log}/{measures}` show that nothing stopped.
""").format(vg=d.replace_vg, worn=d.worn_disk, log=d.log_lv, measures=MEASURES)),
        )
        members = replace.disks(d.replace_vg)
        log, docs = replace.volume(d.replace_vg, d.log_lv), replace.volume(d.replace_vg, d.docs_lv)
        worn_out = bool(members) and log is not None and docs is not None and d.worn_disk not in members
        lines = replace_out["lines"][0].split()
        self._element("new_disk", 2, part3, "/dev/ubdd" in members, tr("the new disk in the group"))
        self._element("worn_disk_out", 4, part3, worn_out, tr("the worn disk out of the group, the volumes still there"))
        self._element("label_removed", 2, part3, worn_out and replace.physical_volume(d.worn_disk) is None,
                      tr("the worn disk without its LVM label"))
        self._element("destination", 3, part3, worn_out and replace.disks_of(log) == {"/dev/ubdd"}
                      and replace.disks_of(docs) == {d.kept_disk}, tr("the data on the new disk, the other volume where it was"))
        self._element("nothing_lost", 3, part3, worn_out and replace_out["service"][0].strip() == "active"
                      and replace.mounted(log, f"/srv/{d.log_lv}")
                      and replace_out["first"][0].split()[:1] == [_sha(measures(d))]
                      and len(lines) == 2 and int(lines[0]) > FIRST_LINES and lines[1] == "0"
                      and self._intact(parse_snapshot(replace_out["files"][0]), documents(d, d.docs_lv)),
                      tr("the service active, no line and no file lost"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Snapshots"))
        self.increment_section_counter(0)
        code = self.question_text(
            section=self.section(1),
            title=tr("A deleted file"),
            hash="73d8aff8e4715cf9",
            description=tr("""
Section @@ref:snapshot@@. On `snapshot`, the volume `{home}` (XFS) of the group `{vg}` holds the home directories. This morning
`{user}` deleted `{path}` by mistake, and has written in `diary.txt` since. A snapshot of the volume was taken during the night:
`{home}_night`.

Put the file back in its place, with its **owner and its mode**, and **without losing the work of this morning**.

**Answer:** the code word written at the end of the file.
""").format(home=d.home_lv, vg=d.snapshot_vg, user=d.user, path=lost_path(d))
            + hint(tr("""
**Hint 1.** A snapshot is a volume: it can be mounted, read-only, on another directory. Section @@ref:snapshot@@ says what is
special with XFS.
"""))
            + hint(tr("""
**Hint 2.**

- `wrong fs type, bad option, bad superblock` is not the real reason: the last lines of `dmesg` give it.
- `cp` alone makes a new file: owner root, mode of the umask. One option of `cp` keeps both; `ls -l` shows them.
- A merge would bring the whole volume back to last night, `diary.txt` included: not here.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
mkdir -p /mnt/night
mount -o ro,nouuid /dev/{vg}/{home}_night /mnt/night
ls -l /mnt/night/{user}
```

Then `cp -a` from there to `/srv/{home}/{user}/`, and `cat`.
""").format(vg=d.snapshot_vg, home=d.home_lv, user=d.user), level=3)
            + instructor(tr("""
**Solution.** Code word: `{code}`.

```
mkdir -p /mnt/night
mount -o ro,nouuid /dev/{vg}/{home}_night /mnt/night
cp -a /mnt/night/{user}/{file} /srv/{home}/{user}/
umount /mnt/night
cat {path}
```

The owner is `{user}`, the mode {mode}.
""").format(code=d.code_word, vg=d.snapshot_vg, home=d.home_lv, user=d.user, file=d.lost_file, path=lost_path(d),
            mode=f"{d.lost_mode:o}")),
            cheat_answers={"final": d.code_word, "solve_part4": d.code_word},
        )
        files = parse_snapshot(snapshot_out["files"][0])
        home = snapshot.volume(d.snapshot_vg, d.home_lv)
        lost = files.get(lost_path(d))
        self._element("code_word", 3, part4, same(code, d.code_word), tr("the code word"))
        self._element("file_restored", 3, part4, lost is not None and lost.sha256 == _sha(lost_content(d))
                      and (lost.owner, lost.group, lost.mode) == (d.user, d.user, d.lost_mode)
                      and snapshot.mounted(home, f"/srv/{d.home_lv}") and self._intact(files, home_files(d, today=True)),
                      tr("the file back with its owner and its mode, the work of the morning kept"))

        self.question_dummy(
            section=self.section(1),
            title=tr("An upgrade that goes wrong"),
            hash="afffc2dfe9b37f9a",
            description=tr("""
The volume `{app}` (ext4) of the same machine holds an application; `app-status` says how it is. Its new version is installed by the
command `upgrade-app`, which cannot be undone, and refuses to work on a volume without a snapshot.

1. Take a snapshot of `{app}` (the upgrade writes about 5 MiB), then run `upgrade-app`.
2. `app-status` shows the disaster. Bring the **whole volume** back to its state of before the upgrade, with the snapshot.

At the end the application works in its version 1.4, on `/srv/{app}`, and the snapshot is gone.
""").format(app=d.app_lv)
            + hint(tr("""
**Hint 1.** This time everything written since the snapshot is to be thrown away: the end of section @@ref:snapshot@@ (*Going back*).
"""))
            + hint(tr("""
**Hint 2.**

- `lvs` shows how full the snapshot is (`Data%`): at 100 it is lost, and the application with it. Then start the part again.
- `Merging of snapshot ... will occur on next activation` : the volume was still mounted. Unmount it, turn the volume off and
  on again (`lvchange -an`, then `-ay`), and the merge begins.
- The merge is over when the snapshot is no longer in `lvs`.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
lvcreate -s -L 48M -n before {vg}/{app}
upgrade-app
umount /srv/{app}
lvconvert -i 1 --merge {vg}/before
```

Then mount the volume again, and `app-status`.
""").format(vg=d.snapshot_vg, app=d.app_lv), level=3)
            + instructor(tr("""
**Solution.**

```
lvcreate -s -L 48M -n before {vg}/{app}
upgrade-app
app-status
umount /srv/{app}
lvconvert -i 1 --merge {vg}/before
mount /srv/{app}
app-status
```

The upgrade leaves a line in `{log}`; the evaluation wants that line, the files of version 1.4 and no snapshot left.
""").format(vg=d.snapshot_vg, app=d.app_lv, log=UPGRADE_LOG)),
        )
        app = snapshot.volume(d.snapshot_vg, d.app_lv)
        self._element("rolled_back", 6, part4, "upgraded to version 2.0" in snapshot_out["upgrade"][0]
                      and snapshot.mounted(app, f"/srv/{d.app_lv}") and not snapshot.snapshots(app)
                      and self._intact(files, given_app) and f"/srv/{d.app_lv}/cache.bin" not in files,
                      tr("the upgrade done, then undone; the application works, the snapshot merged"))

        self.question_dummy(
            section=self.section(1),
            title=tr("A still picture for the backup"),
            hash="8d0380e11408c4a6",
            description=tr("""
The backup of the web site `/srv/{web}` (ext4) takes an hour, and the files must not change meanwhile. Prepare its source:

- a snapshot of `{web}`, named `{web}_backup`, **read-only**, with **{size} MiB** for the changes;
- mounted on `{place}`, read-only too.
""").format(web=d.web_lv, size=d.backup_mib, place=BACKUP_MOUNT)
            + hint(tr("""
**Hint 1.** Section @@ref:snapshot@@ gives the option that makes a snapshot read-only. The volume is read-only, and so is its mount.
"""))
            + hint(tr("""
**Hint 2.**

- `lvs`, column `Attr`: the first letter is `s` for a snapshot, the second one `r` when it is read-only (`w` otherwise).
- `-L` is the room for the changes: `lvs` shows it as the size of the snapshot (`LSize`).
- The directory of the mount must exist.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
lvcreate -s -p r -L {size}M -n {web}_backup {vg}/{web}
```

Then `mkdir -p {place}` and `mount -o ro`.
""").format(size=d.backup_mib, web=d.web_lv, vg=d.snapshot_vg, place=BACKUP_MOUNT), level=3)
            + instructor(tr("""
**Solution.**

```
lvcreate -s -p r -L {size}M -n {web}_backup {vg}/{web}
mkdir -p {place}
mount -o ro /dev/{vg}/{web}_backup {place}
```

A snapshot already made without `-p r` becomes read-only with `lvchange -p r`.
""").format(size=d.backup_mib, web=d.web_lv, vg=d.snapshot_vg, place=BACKUP_MOUNT)),
        )
        backup = snapshot.volume(d.snapshot_vg, f"{d.web_lv}_backup")
        backup_mount = snapshot.mount_of(backup, BACKUP_MOUNT)
        backup_made = backup is not None and backup.is_snapshot and backup.origin == d.web_lv
        self._element("backup_snapshot", 2, part4, backup_made and backup.read_only and backup.size == d.backup_mib * MIB,
                      tr("the read-only snapshot of the web site, with its size"))
        self._element("backup_mounted", 2, part4, backup_made and backup_mount is not None and "ro" in backup_mount.options,
                      tr("the snapshot mounted read-only"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Thin provisioning"))
        self.question_dummy(
            section=self.section(0),
            title=tr("More room than there is"),
            hash="fc8a3ee470217a96",
            description=tr("""
Section @@ref:thin@@. On `thin`, the group `{vg}` has one disk of 800 MiB, and you will promise {total} MiB.

1. Ask LVM to extend by itself any thin pool that is more than **{threshold} %** full, by **{percent} %** of its size.
2. Make the thin pool `{pool}` of **{pool_mib} MiB**, and in it two thin volumes with an ext4 file system, mounted on the directories
   of their names:

| volume | virtual size | mounted on |
|--------|--------------|------------|
| `{thin1}` | {thin1_mib} MiB | `/srv/{thin1}` |
| `{thin2}` | {thin2_mib} MiB | `/srv/{thin2}` |

3. Run `fill-thin`: it writes in `/srv/{thin1}` until the pool is about 75 % full, and waits. The pool must grow by itself; if it
   does not, correct the settings and run `fill-thin` again.
4. Take a **thin** snapshot of `{thin1}`, named `{gold}`, and activate it.
""").format(vg=d.thin_vg, total=d.thin1_mib + d.thin2_mib, threshold=d.threshold, percent=d.percent, pool=d.pool,
            pool_mib=d.pool_mib, thin1=d.thin1, thin1_mib=d.thin1_mib, thin2=d.thin2, thin2_mib=d.thin2_mib, gold=d.gold)
            + hint(tr("""
**Hint 1.** Section @@ref:thin@@ has the three forms of `lvcreate` (the pool, a thin volume, a thin snapshot), the two options of
`/etc/lvm/lvm.conf` and what a thin snapshot needs to be active.
"""))
            + hint(tr("""
**Hint 2.**

- The size of the pool is given by `-L`, that of a thin volume by `-V`.
- In `lvm.conf`, each of the two options appears twice in comments, in the section `activation`: remove the `#` of **one** line and
  change its value. `lvmconfig activation/thin_pool_autoextend_threshold` must print yours.
- `lvs` before and after `fill-thin`: the size of the pool changed. When nothing extends it, correct the file, then run `fill-thin`
  again: the daemon wakes up when the pool fills up, not when the file changes.
- A snapshot made with `-L` is not thin (`lvs -o +lv_layout,lv_role`): remove it. An `a` is missing in `Attr`: `-ay` is not enough
  for a thin snapshot.
"""), level=2)
            + hint(tr("""
**Hint 3.** In the section `activation` of `/etc/lvm/lvm.conf`:

```
thin_pool_autoextend_threshold = {threshold}
thin_pool_autoextend_percent = {percent}
```

Then:

```
lvcreate --type thin-pool -L {pool_mib}M -n {pool} {vg}
lvcreate -V {thin1_mib}M --thin -n {thin1} {vg}/{pool}
```

and at the end `lvcreate -s -n {gold} {vg}/{thin1}`, then `lvchange -ay -K`.
""").format(vg=d.thin_vg, threshold=d.threshold, percent=d.percent, pool=d.pool, pool_mib=d.pool_mib, thin1=d.thin1,
            thin1_mib=d.thin1_mib, gold=d.gold), level=3)
            + instructor(tr("""
**Solution.** In `/etc/lvm/lvm.conf`, section `activation`: `thin_pool_autoextend_threshold = {threshold}` and
`thin_pool_autoextend_percent = {percent}`. Then:

```
lvcreate --type thin-pool -L {pool_mib}M -n {pool} {vg}
lvcreate -V {thin1_mib}M --thin -n {thin1} {vg}/{pool}
lvcreate -V {thin2_mib}M --thin -n {thin2} {vg}/{pool}
mkfs.ext4 /dev/{vg}/{thin1}
mkfs.ext4 /dev/{vg}/{thin2}
mkdir -p /srv/{thin1} /srv/{thin2}
mount /dev/{vg}/{thin1} /srv/{thin1}
mount /dev/{vg}/{thin2} /srv/{thin2}
fill-thin
lvcreate -s -n {gold} {vg}/{thin1}
lvchange -ay -K {vg}/{gold}
```

The extension leaves its trace in `/etc/lvm/archive` (`lvextend --usepolicies`): a pool extended by hand, with a size, does not count as
an extension; it keeps the points of the pool.
""").format(vg=d.thin_vg, threshold=d.threshold, percent=d.percent, pool=d.pool, pool_mib=d.pool_mib, thin1=d.thin1,
            thin1_mib=d.thin1_mib, thin2=d.thin2, thin2_mib=d.thin2_mib, gold=d.gold)),
        )
        thin_group, pool = thin.group(d.thin_vg), thin.volume(d.thin_vg, d.pool)
        pool_made = pool is not None and {"thin", "pool"} <= pool.layout
        extent = thin_group.extent_size if thin_group is not None else 0
        sizes = re.findall(r"^([01]) (\d+)$", thin_out["sizes"][0], re.M)
        extended = any(by == "1" for by, _ in sizes)
        thins = [(thin.volume(d.thin_vg, name), name, mib) for name, mib in ((d.thin1, d.thin1_mib), (d.thin2, d.thin2_mib))]
        settings = lvm.parse_settings(thin_out["settings"][0])
        gold = thin.volume(d.thin_vg, d.gold)
        self._element("pool", 2, part5, pool_made and d.pool_mib * MIB in {pool.size, *(int(n) * extent for _, n in sizes)},
                      tr("the pool, made with its size"))
        self._element("thin_volumes", 3, part5, pool_made and all(v is not None and v.pool == d.pool and v.size == mib * MIB
                                                                  for v, _, mib in thins), tr("the two thin volumes"))
        self._element("thin_mounted", 2, part5, pool_made and all(thin.mounted(v, f"/srv/{name}", "ext4") for v, name, _ in thins),
                      tr("the two thin volumes mounted"))
        self._element("settings", 3, part5, settings.get("thin_pool_autoextend_threshold") == str(d.threshold)
                      and settings.get("thin_pool_autoextend_percent") == str(d.percent), tr("the settings of the extension"))
        self._element("extension", 3, part5, pool_made and extended and pool.size > d.pool_mib * MIB,
                      tr("the pool extended by itself"))
        self._element("thin_snapshot", 3, part5, gold is not None and gold.is_thin_snapshot and gold.origin == d.thin1
                      and gold.pool == d.pool and gold.active, tr("the thin snapshot, active"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Mirrors"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(1),
            title=tr("A volume on two disks"),
            hash="0872750bd4f0a692",
            description=tr("""
Section @@ref:raid@@. On `mirror`, the volume `{lv}` of the group `{vg}` is on one disk only, and the group has two:
`/dev/ubdb` and `/dev/ubdc`.

Make it a **RAID 1** on these two disks, without unmounting it, and wait until both copies are equal.
""").format(lv=d.mirror_lv, vg=d.mirror_vg)
            + hint(tr("""
**Hint 1.** Section @@ref:raid@@ turns an ordinary volume into a mirror with one command, and shows the column that follows the copy.
"""))
            + hint(tr("""
**Hint 2.**

- `-m 1` is the number of copies **added**.
- `lvs -a -o +devices {vg}` : two hidden volumes `..._rimage_...`, each on its own disk.
- The work is done when `Cpy%Sync` is 100.
""").format(vg=d.mirror_vg), level=2)
            + hint(tr("""
**Hint 3.**

```
lvconvert --type raid1 -m 1 {vg}/{lv}
```
""").format(vg=d.mirror_vg, lv=d.mirror_lv), level=3)
            + instructor(tr("""
**Solution.** `lvconvert -y --type raid1 -m 1 {vg}/{lv}`, then `lvs -a -o +devices {vg}` until `Cpy%Sync` is 100 (a few seconds).
""").format(vg=d.mirror_vg, lv=d.mirror_lv)),
        )
        files = parse_snapshot(mirror_out["files"][0])

        def healthy_mirror(volume) -> bool:
            disks = mirror.disks_of(volume)
            return (volume is not None and volume.segment_type == "raid1" and volume.in_sync and volume.health == ""
                    and len(disks) == 2 and lvm.MISSING not in disks)

        mirrored = mirror.volume(d.mirror_vg, d.mirror_lv)
        self._element("mirror", 5, part6, healthy_mirror(mirrored) and mirror.mounted(mirrored, f"/srv/{d.mirror_lv}")
                      and self._intact(files, documents(d, d.mirror_lv)),
                      tr("the volume on two disks, copies equal, mounted, its files there"))

        self.question_dummy(
            section=self.section(1),
            title=tr("A mirror that has lost a disk"),
            hash="fbb3c0a468fcc13d",
            description=tr("""
The volume `{lv}` of the group `{vg}` was a RAID 1 on `/dev/ubdd` and `/dev/ubde`. The disk `/dev/ubde` has died, and was taken out
of the machine; `/srv/{lv}` still works, on one disk. The new disk is `/dev/ubdf`.

Give the volume its second copy back on the new disk, and make the group forget the dead one. Nothing has to be unmounted.
""").format(lv=d.array_lv, vg=d.array_vg)
            + hint(tr("""
**Hint 1.** The end of section @@ref:raid@@ (*When a disk dies*). Look first at what `pvs` and `lvs -a -o +devices` show for this group.
"""))
            + hint(tr("""
**Hint 2.**

- The new disk must be in the group **before** the repair: `lvconvert --repair` looks for free extents there.
- `lvs -o +lv_health_status`: `partial` before, nothing after. The copy then takes a few seconds (`Cpy%Sync`).
- `vgreduce --removemissing` comes last. If it refuses because a volume still uses the missing disk, the repair is not
  done; `--force` would **delete** what is incomplete.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
vgextend {vg} /dev/ubdf
lvconvert --repair {vg}/{lv}
```

then `vgreduce` with the option of the course.
""").format(vg=d.array_vg, lv=d.array_lv), level=3)
            + instructor(tr("""
**Solution.**

```
vgextend {vg} /dev/ubdf
lvconvert -y --repair {vg}/{lv}
vgreduce --removemissing {vg}
lvs -a -o +devices {vg}
```

The warnings (`Couldn't find device with uuid ...`) stop with the last command.
""").format(vg=d.array_vg, lv=d.array_lv)),
        )
        array, array_group = mirror.volume(d.array_vg, d.array_lv), mirror.group(d.array_vg)
        repaired = healthy_mirror(array)
        self._element("repaired", 4, part6, repaired, tr("the volume on two disks again, copies equal"))
        self._element("dead_disk_forgotten", 2, part6, repaired and array_group is not None and array_group.missing == 0,
                      tr("the dead disk out of the group"))
        self._element("array_intact", 1, part6, repaired and mirror.mounted(array, f"/srv/{d.array_lv}")
                      and self._intact(files, documents(d, d.array_lv)), tr("the volume mounted, its files there"))

        # =====================================================================
        # Part 7
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 - Repairs"))
        self.increment_section_counter(0)
        files = parse_snapshot(rescue_out["files"][0])
        boots = rescue_out["boots"][0].split()
        found = []
        for number, fault in enumerate(d.tickets, 1):
            self._ticket_question(d, fault)
            vg, lv = d.ticket_vgs[fault], d.ticket_lvs[fault]
            volume = rescue.volume(vg, lv)
            ok = rescue.mounted(volume, f"/srv/{lv}", "ext4") and self._intact(files, rescued_files[fault])
            if fault == TWIN:
                old = rescue.group_on(OLD_SERVER_DISK)
                ok = ok and old is not None and old.name == d.old_name
            elif fault == MANUAL:
                group = rescue.group(vg)
                ok = ok and group is not None and group.autoactivation
            found.append(ok)
            self._element(f"ticket{number}", 3, part7, ok, tr("ticket {n}: the volume back on its directory, the cause removed")
                          .format(n=number))
        self.question_dummy(
            section=self.section(1),
            title=tr("After a reboot"),
            hash="c654b193acc4fe12",
            description=tr("""
Once the three tickets are closed, **reboot** `rescue` and check that the three volumes are mounted **by themselves**: a repair that lasts
until the next power cut is not one. The lines of `/etc/fstab` are right: do not change them.
""")
            + hint(tr("""
**Hint 1.** `reboot` in the terminal: it comes back after about ten seconds, or half a minute more when a line of `/etc/fstab` waits for
a volume that does not come. `findmnt`, `lvs` and `systemctl --failed` tell what happened at boot.
"""))
            + hint(tr("""
**Hint 2.** A volume that has to be mounted by hand after the reboot: look at the column `Attr` of `lvs` (is it active?), then at section
@@ref:rescue@@ (*Activation at boot*).
"""), level=2)
            + hint(tr("""
**Hint 3.** The three directories must appear in the output of

```
findmnt -t ext4
```

after `reboot`, without any other command.
"""), level=3)
            + instructor(tr("""
**Solution.** `reboot`, then `findmnt -t ext4`. The evaluation compares the identifier of the boot (`/proc/sys/kernel/random/boot_id`) with that of
the beginning.
""")),
        )
        self._element("after_reboot", 1, part7, all(found) and len(boots) == 2 and boots[0] != boots[1],
                      tr("the three volumes mounted after a reboot"))

        # =====================================================================
        # Bonuses
        # =====================================================================
        bonus_luks = self.add_grade_part(no_tr("bonus_luks"), tr("Bonus - An encrypted disk"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: an encrypted disk"),
            hash="f06d64b76aeaa79b",
            description=tr("""
Section @@ref:further@@ (*Encryption*). On `create`, the disk `/dev/ubdd` will hold confidential files.

1. Encrypt the disk with LUKS, with the passphrase `{passphrase}`; open it under the name `{name}`.
2. On the open device, make the group `{vg}`, and in it the volume `{lv}` (the size you want), with an ext4 file system mounted on
   `/srv/{lv}`.
3. The server must boot alone: add a **key file**, that root alone can read, and the lines of `/etc/crypttab` and `/etc/fstab`.

This machine has little memory: `cryptsetup` may warn that an operation *could fail* for that reason. It is only a warning.
""").format(passphrase=d.passphrase, name=d.crypt_name, vg=d.crypt_vg, lv=d.crypt_lv)
            + hint(tr("""
**Hint 1.** The two halves of the paragraph *Encryption* of section @@ref:further@@; the rest is part 1 again, on
`/dev/mapper/...` in place of a disk.
"""))
            + hint(tr("""
**Hint 2.**

- `cryptsetup luksFormat` wants `YES` in capital letters, and takes some ten seconds: so does each use of the passphrase, to a lesser degree.
- The group is made on the **open** device: made on `/dev/ubdd`, it would destroy the encryption.
- The four fields of `/etc/crypttab`: the name, the device, the key file, the options (`luks`).
- `cryptsetup luksDump /dev/ubdd` shows two key slots once the key file is added. `reboot` proves the whole chain.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
cryptsetup luksFormat /dev/ubdd
cryptsetup open /dev/ubdd {name}
vgcreate {vg} /dev/mapper/{name}
cryptsetup luksAddKey /dev/ubdd /etc/keys/{name}.key
```

and in `/etc/crypttab`:

```
{name} /dev/ubdd /etc/keys/{name}.key luks
```
""").format(name=d.crypt_name, vg=d.crypt_vg), level=3)
            + instructor(tr("""
**Solution.** (passphrase: `{passphrase}`)

```
cryptsetup luksFormat /dev/ubdd
cryptsetup open /dev/ubdd {name}
vgcreate {vg} /dev/mapper/{name}
lvcreate -L 200M -n {lv} {vg}
mkfs.ext4 /dev/{vg}/{lv}
mkdir -p /srv/{lv}
install -d -m 700 /etc/keys
head -c 64 /dev/urandom > /etc/keys/{name}.key
chmod 600 /etc/keys/{name}.key
cryptsetup luksAddKey /dev/ubdd /etc/keys/{name}.key
echo '{name} /dev/ubdd /etc/keys/{name}.key luks' >> /etc/crypttab
echo '/dev/{vg}/{lv} /srv/{lv} ext4 defaults 0 2' >> /etc/fstab
systemctl daemon-reload
mount /srv/{lv}
```
""").format(passphrase=d.passphrase, name=d.crypt_name, vg=d.crypt_vg, lv=d.crypt_lv)),
        )
        secret = create.volume(d.crypt_vg, d.crypt_lv)
        encrypted = (create_out["luks"][0].split() == ["crypto_LUKS", "/dev/ubdd"] and create_out["passphrase"][1] == 0
                     and create.disks_of(secret) == {f"/dev/mapper/{d.crypt_name}"}
                     and create.mounted(secret, f"/srv/{d.crypt_lv}", "ext4"))
        device, owner = [*create_out["key"][0].splitlines(), "", ""][:2]     # the device, then "root 600"
        self._element("encrypted", 3, bonus_luks, encrypted, tr("the encrypted disk, its group and its volume mounted"), bonus=True)
        self._element("opened_at_boot", 2, bonus_luks, encrypted and create_out["key"][1] == 0
                      and device.strip() == "/dev/ubdd" and re.fullmatch(r"root [0-7]?[0-7]00", owner.strip())
                      and create.in_fstab(secret, f"/srv/{d.crypt_lv}", "ext4"),
                      tr("the disk opened at boot by a key file, the volume mounted"), bonus=True)

        bonus_cache = self.add_grade_part(no_tr("bonus_cache"), tr("Bonus - A cache"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a fast disk in front of a slow one"),
            hash="67dbfcb634d5903a",
            description=tr("""
Section @@ref:further@@ (*A cache*). On `resize`, the volume `{lv}` of the group `{vg}` is on a large slow disk, `/dev/ubdd`. The small disk
`/dev/ubde` is fast, and blank.

Make the fast disk the **cache** of `{lv}`, in the mode that answers a write as soon as it is on the fast disk. The volume stays mounted on
`/srv/{lv}` with its files.
""").format(lv=d.slow_lv, vg=d.cache_vg)
            + hint(tr("""
**Hint 1.** Three commands of section @@ref:further@@, and the paragraph after them for the mode. A cache and its volume are in the same group.
"""))
            + hint(tr("""
**Hint 2.**

- The volume for the cache must be made **on the fast disk**: name the disk at the end of `lvcreate`.
- The mode asked for is the less safe one: `lvconvert` warns about it, and waits for `y`.
- `lvs -a -o +devices,cache_mode {vg}` shows the result.
- The mode can be changed later: `lvchange --cachemode`.
""").format(vg=d.cache_vg), level=2)
            + hint(tr("""
**Hint 3.**

```
vgextend {vg} /dev/ubde
lvcreate -l 100%PVS -n fast {vg} /dev/ubde
```

then `lvconvert --type cache --cachevol fast` with `--cachemode writeback`.
""").format(vg=d.cache_vg), level=3)
            + instructor(tr("""
**Solution.**

```
vgextend {vg} /dev/ubde
lvcreate -l 100%PVS -n fast {vg} /dev/ubde
lvconvert -y --type cache --cachevol fast --cachemode writeback {vg}/{lv}
```

A cache pool (`--cachepool`) is accepted too.
""").format(vg=d.cache_vg, lv=d.slow_lv)),
        )
        slow = resize.volume(d.cache_vg, d.slow_lv)
        cached = (slow is not None and "cache" in slow.layout and resize.disks_of(slow) == {"/dev/ubdd", "/dev/ubde"}
                  and resize.mounted(slow, f"/srv/{d.slow_lv}")
                  and self._intact(parse_snapshot(resize_out["files"][0]), documents(d, d.slow_lv)))
        self._element("cached", 3, bonus_cache, cached, tr("the fast disk is the cache of the volume, its files there"), bonus=True)
        self._element("writeback", 1, bonus_cache, cached and slow.cache_mode == "writeback", tr("the mode of the cache"), bonus=True)

        bonus_raid5 = self.add_grade_part(no_tr("bonus_raid5"), tr("Bonus - A RAID 5"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a RAID 5"),
            hash="fd5327294811402d",
            description=tr("""
Section @@ref:raid@@. On `mirror`, the disks `/dev/ubdg`, `/dev/ubdh` and `/dev/ubdi` (200 MiB each) are blank. Make the group `{vg}` on them, and
in it the volume `{lv}` of **{size} MiB** in **RAID 5** over the three disks, with stripes of **{stripe} KiB**; an ext4 file system on it, mounted on
`/srv/{lv}`. Wait until its copy is done.
""").format(vg=d.raid_vg, lv=d.raid_lv, size=d.raid_mib, stripe=d.stripe_kib)
            + hint(tr("""
**Hint 1.** The table of section @@ref:raid@@ and the line under it: what do `-i` and `-I` count?
"""))
            + hint(tr("""
**Hint 2.**

- Three disks in RAID 5 are **two** data stripes and one parity.
- `-L` is the room for the data: LVM adds the parity itself.
- `lvs -a -o +devices,stripe_size {vg}` shows the three parts and the size of the stripes; `Cpy%Sync` must reach 100.
""").format(vg=d.raid_vg), level=2)
            + hint(tr("""
**Hint 3.**

```
vgcreate {vg} /dev/ubdg /dev/ubdh /dev/ubdi
lvcreate --type raid5 -i 2 -I {stripe}k -L {size}M -n {lv} {vg}
```
""").format(vg=d.raid_vg, lv=d.raid_lv, size=d.raid_mib, stripe=d.stripe_kib), level=3)
            + instructor(tr("""
**Solution.**

```
vgcreate {vg} /dev/ubdg /dev/ubdh /dev/ubdi
lvcreate --type raid5 -i 2 -I {stripe}k -L {size}M -n {lv} {vg}
mkfs.ext4 /dev/{vg}/{lv}
mkdir -p /srv/{lv}
mount /dev/{vg}/{lv} /srv/{lv}
```
""").format(vg=d.raid_vg, lv=d.raid_lv, size=d.raid_mib, stripe=d.stripe_kib)),
        )
        raid5 = mirror.volume(d.raid_vg, d.raid_lv)
        raid5_made = (raid5 is not None and raid5.segment_type.startswith("raid5") and raid5.size == d.raid_mib * MIB
                      and mirror.disks_of(raid5) == {"/dev/ubdg", "/dev/ubdh", "/dev/ubdi"} and raid5.in_sync
                      and mirror.mounted(raid5, f"/srv/{d.raid_lv}", "ext4"))
        self._element("raid5", 3, bonus_raid5, raid5_made, tr("the RAID 5 over three disks, in sync, mounted"), bonus=True)
        self._element("stripe_size", 1, bonus_raid5, raid5_made and raid5.stripe_size == d.stripe_kib * 1024,
                      tr("the size of the stripes"), bonus=True)

    def _ticket_question(self, d, fault: str):
        """The question of one ticket of part 7."""
        vg, lv, disk = d.ticket_vgs[fault], d.ticket_lvs[fault], TICKET_DISKS[fault]
        if fault == ERASED:
            self.question_dummy(
                section=self.section(1),
                title=tr("The disk that somebody began to install"),
                hash="9940835aa40867a6",
                description=tr("""
Section @@ref:rescue@@. On `rescue`: "`/srv/{lv}` is empty since yesterday. A colleague started to install another system on this machine,
and stopped as soon as the installer had touched the disk `{disk}`: the first MiB at most." The group is `{vg}`, its volume `{lv}`.

Get the volume and its files back, on `/srv/{lv}`.
""").format(lv=lv, vg=vg, disk=disk)
                + hint(tr("""
**Hint 1.** What was at the start of the disk is what section @@ref:rescue@@ calls the metadata. A copy of it is in `/etc/lvm/backup`.
"""))
                + hint(tr("""
**Hint 2.**

- `pvs` and `lsblk -f`: the disk is there, and nothing is recognised on it.
- `vgcfgrestore` alone answers `Couldn't find device with uuid ...`: the label must come first, with **that** UUID.
- After `vgcfgrestore`, the volume is not active yet.
- `fsck -n` on the volume, before you mount it, tells whether its content is complete.
"""), level=2)
                + hint(tr("""
**Hint 3.** The UUID is the line `id = ...` under `pv0 {{` in `/etc/lvm/backup/{vg}`. With it in place of `UUID`:

```
pvcreate --uuid UUID --restorefile /etc/lvm/backup/{vg} {disk}
vgcfgrestore {vg}
```
""").format(vg=vg, disk=disk), level=3)
                + instructor(tr("""
**Solution.** The first MiB of `{disk}` was erased (label and metadata).

```
grep -A 2 'pv0 ' /etc/lvm/backup/{vg}
pvcreate --uuid UUID_OF_THE_FILE --restorefile /etc/lvm/backup/{vg} {disk}
vgcfgrestore {vg}
vgchange -ay {vg}
mount /srv/{lv}
```
""").format(vg=vg, lv=lv, disk=disk)),
            )
        elif fault == TWIN:
            self.question_dummy(
                section=self.section(1),
                title=tr("The disk of the old server"),
                hash="ccd3f47763720579",
                description=tr("""
Section @@ref:rescue@@. On `rescue`: "We plugged in the disk of the old server, `{old_disk}`, to copy its files later. Since the last reboot,
`/srv/{lv}` is empty, and every command about the group `{vg}` complains." The volume `{lv}` is on the disk `{disk}`.

Rename the group **of the old server** to `{old_name}`, without losing anything of it, and get `/srv/{lv}` back.
""").format(lv=lv, vg=vg, disk=disk, old_disk=OLD_SERVER_DISK, old_name=d.old_name)
                + hint(tr("""
**Hint 1.** Two groups have the same name: `vgs -o +vg_uuid` and `pvs -o +vg_uuid` tell them apart. See the table of section @@ref:rescue@@.
"""))
                + hint(tr("""
**Hint 2.**

- With the name, LVM answers `Multiple VGs found with the same name`: `vgrename` also takes the **UUID of the group**.
- Take the UUID of the group that is on `{old_disk}`; renaming the other one would break the line of `/etc/fstab`.
- Once the names differ, the group still has to be activated.
""").format(old_disk=OLD_SERVER_DISK), level=2)
                + hint(tr("""
**Hint 3.**

```
pvs -o pv_name,vg_name,vg_uuid
vgrename UUID_OF_THE_GROUP {old_name}
vgchange -ay {vg}
```
""").format(old_name=d.old_name, vg=vg), level=3)
                + instructor(tr("""
**Solution.** Two groups are named `{vg}`: that of `{disk}` and that of `{old_disk}`.

```
pvs -o pv_name,vg_name,vg_uuid
vgrename UUID_OF_THE_GROUP_OF_{old_disk} {old_name}
vgchange -ay {vg}
mount /srv/{lv}
```
""").format(vg=vg, lv=lv, disk=disk, old_disk=OLD_SERVER_DISK, old_name=d.old_name)),
            )
        elif fault == FILTERED:
            self.question_dummy(
                section=self.section(1),
                title=tr("The disk that LVM does not see"),
                hash="521b6f94cdbf9514",
                description=tr("""
Section @@ref:rescue@@. On `rescue`: "`/srv/{lv}` is empty since the last reboot, and `vgs` does not know the group `{vg}` any more. The disk `{disk}`
is fine, we tried it in another machine. Somebody had adjusted the settings of LVM, to hide a warning."

Get the volume back, on `/srv/{lv}`.
""").format(lv=lv, vg=vg, disk=disk)
                + hint(tr("""
**Hint 1.** `lsblk -f` sees the content of the disk, `pvs` does not: the table of section @@ref:rescue@@ has a line for that.
"""))
                + hint(tr("""
**Hint 2.**

- `pvs {disk}` says why the disk is left out.
- `lvmconfig devices` shows the settings in use for the devices; a `#` starts a comment in `/etc/lvm/lvm.conf`.
- Without the filter, `pvs` shows the disk at once. The group still has to be activated.
""").format(disk=disk), level=2)
                + hint(tr("""
**Hint 3.** The line that hides the disk is the only one of the file that shows in

```
grep -n '^[[:space:]]*global_filter' /etc/lvm/lvm.conf
```

Remove it, then `vgchange -ay {vg}`.
""").format(vg=vg), level=3)
                + instructor(tr("""
**Solution.** `/etc/lvm/lvm.conf`, section `devices`, has a `global_filter` that rejects `{disk}`: remove the line, then `vgchange -ay {vg}` and
`mount /srv/{lv}`.
""").format(vg=vg, lv=lv, disk=disk)),
            )
        else:
            self.question_dummy(
                section=self.section(1),
                title=tr("The volume of every morning"),
                hash="1968b4763df5979f",
                description=tr("""
Section @@ref:rescue@@. On `rescue`: "`/srv/{lv}` is empty after each reboot. I know the two commands that bring it back, I type them every morning;
I would rather not." The group is `{vg}`, on the disk `{disk}`.

Get the volume back on `/srv/{lv}`, and make sure that nobody has to do it again.
""").format(lv=lv, vg=vg, disk=disk)
                + hint(tr("""
**Hint 1.** The line of `/etc/fstab` is right, and the volume is there: what is missing at boot comes before the mount. See *Activation at boot*
in section @@ref:rescue@@.
"""))
                + hint(tr("""
**Hint 2.**

- `lvs {vg}`: no `a` in the column `Attr`, the volume is not active, so its device does not exist.
- `vgs -o +autoactivation` : compare this group with the others.
- `vgchange -ay` is for now; the property of the group is for every boot.
""").format(vg=vg), level=2)
                + hint(tr("""
**Hint 3.** Both are needed:

```
vgchange --setautoactivation y {vg}
vgchange -ay {vg}
```
""").format(vg=vg), level=3)
                + instructor(tr("""
**Solution.** The activation at boot of `{vg}` was turned off.

```
vgchange --setautoactivation y {vg}
vgchange -ay {vg}
mount /srv/{lv}
```
""").format(vg=vg, lv=lv)),
            )


_TRANSLATIONS = {}
