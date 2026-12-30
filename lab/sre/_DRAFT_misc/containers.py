"""A container by hand: what Docker, Podman and Kubernetes ask the kernel, one feature at a time.

Seven machines, one per part.  Each one is a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``, image
``podman13``): namespaces, mounts, control groups and capabilities belong to the kernel, and a rootless machine of the Podman engine
could make none of this.  The students work as root in that guest and may reboot it.  No container engine is used before the bonuses.

A container of the student is a *box*: its commands are in ``/srv/boxes/<name>/start``, run by the given unit ``box@<name>``
(``lib/boxes.py``), which starts it at boot and kills all of it when it stops.

- ``spaces``: a given container to enter, with three values that only its inside shows (typed); a box with its own host name, processes,
  ``/proc``, IPC and mounts (part 1); a small engine, ``mini run <image.tar> <command>`` (bonus);
- ``rootfs``: a script that reads a file of the host from inside a ``chroot``; a box on a tree of its own with ``pivot_root``, a small
  ``/dev`` and a read-only volume (part 2);
- ``layers``: an image archive unpacked by hand with its whiteouts (a typed word), two roots on it with overlayfs (part 3); the changes
  of a container as a new layer (bonus);
- ``bridge``: two boxes on a bridge, a way out by address translation, a published port (part 4);
- ``limits``: the counters of a control group (a typed number), a box limited in memory, processes and processor (part 5);
- ``rights``: the capability a service has in excess (typed), a box whose root is an ordinary user of the host, a box with three
  capabilities (part 6); an OCI bundle run by ``crun``, then a seccomp filter in it (bonuses);
- ``tickets``: three given containers to repair, one fault each, drawn among five (part 7).

``client`` is a web server outside the machines, the hidden machine ``probe`` a client of the published port.

Points: part 1 = 18, part 2 = 18, part 3 = 17, part 4 = 20, part 5 = 17, part 6 = 17, part 7 = 15 (122), bonuses 8 (engine), 4 (layer), 6
(crun) and 4 (seccomp).

Each instance draws (rule 16) the names of the boxes and of their hosts, the words to find, the process numbers, the content of the
image, the networks and the published port, the limits, the range of users, the capabilities, the tickets.  Six values are typed; everything
else is read on the machines by ``lib/box_probe.py``: ``/proc`` of the running processes, their mounts and control groups, what a client
is answered, what a program does on an image made at that moment.

The states ``restart_part1`` to ``restart_part7``, which the students may apply, give one machine back as it was at the start.  ``final``
(and one ``solve_...`` state per part and per bonus) applies the reference solution; every question ends with its solution, shown to the
instructor only, after three levels of free hints.

Written in English first, its French in ``_TRANSLATIONS['fr']``.
"""

import random
from dataclasses import dataclass
from typing import Dict, List

import boxes
import uml
from boxes import BOXES
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import set_net_config_entry
from server_echo_helpers import echo_start_cmd, http_echo_cmd, install_echo_server
from SRE import params
from SRE.params import sre_docker_image
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from sysadmin import same

default_language = "en"
tr = make_tr(default_language)

title = tr("A container by hand: namespaces, layers, limits, rights",
           fr="Un conteneur à la main : espaces de noms, couches, limites, droits")
lab_version = "1.1"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start part N again" (restart_partN)
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False

MACHINES = ("spaces", "rootfs", "layers", "bridge", "limits", "rights", "tickets")
MEMORY = 160                          # MiB, of each guest
GUEST = {**uml.GUEST_MACHINE, "image": sre_docker_image("podman13"), "weight": 42}
TOPOLOGY = {"lan": {"bridge": 0, "tickets": 0, "client": 0, "probe": 0}}
MIB = 1 << 20

# The names of the course (demo, web, db...) are in none of these lists
BOX_NAMES = ("amber", "basil", "cedar", "clover", "coral", "daisy", "ember", "fern", "hazel", "ivory", "jade", "laurel", "maple", "olive",
             "opal", "pearl", "poppy", "sage", "topaz", "willow", "zinnia", "almond", "barley", "saffron")
HOST_NAMES = ("harbor", "lagoon", "meadow", "summit", "valley", "canyon", "island", "glacier", "prairie", "delta", "tundra", "estuary")
PROGRAMS = ("ferryman", "watchman", "milkman", "postman", "lampman", "bargeman", "signalman")
SERVICES = ("gatekeeper", "caretaker", "steward", "warden", "concierge", "porter")
BATCHES = ("billing", "indexing", "archiving", "sorting", "mailing", "printing")
VOLUMES = ("ledger", "atlas", "herbarium", "almanac", "logbook", "register", "gazette")
MOUNT_POINTS = ("vault", "shelf", "locker", "pantry", "cellar", "attic")
WORDS = ("anchor", "beacon", "copper", "dagger", "falcon", "goblet", "hammer", "jigsaw", "kettle", "lantern", "magnet", "needle", "oyster",
         "pebble", "quiver", "ribbon", "saddle", "thimble", "velvet", "walnut")
DRAFTS = ("draft", "todo", "passwords", "minutes", "budget", "salaries")
PAGES = ("closed on Monday", "open every day", "new address in the port", "sale until Friday", "tickets at the door", "ask for the guide",
         "bring your own cup", "doors open at noon")

# Part 6: what a service does, and the capability it needs for it; the capabilities that none of these duties needs
DUTIES = ("net_bind_service", "chown", "kill", "net_raw", "sys_time", "sys_nice", "sys_boot", "sys_chroot")
EXCESS = ("sys_admin", "sys_module", "sys_ptrace", "dac_override", "net_admin", "mknod", "sys_rawio", "setfcap")
BOX_CAPABILITIES = ("chown", "kill", "net_bind_service", "setuid", "setgid", "sys_chroot", "net_raw", "fowner", "mknod", "audit_write")
USER_FILE = "/home/keeper/notes.txt"    # of the user 1000 of the tree
# the command refused by the seccomp filter: the system calls behind it
CALLS = {"mkdir": ("mkdir", "mkdirat"), "symlink": ("symlink", "symlinkat"), "chmod": ("chmod", "fchmod", "fchmodat", "fchmodat2"),
         "mkfifo": ("mknod", "mknodat")}
CALL_COMMANDS = {"mkdir": "mkdir", "symlink": "ln -s", "chmod": "chmod", "mkfifo": "mkfifo"}

# the faults of part 7
PROC, ORDER, GATEWAY, SMALL, REFUSED = "proc", "order", "gateway", "memory", "capability"
TICKETS = (PROC, ORDER, GATEWAY, SMALL, REFUSED)
TICKET_CAPABILITIES = ("chown", "kill", "net_bind_service", "setgid", "setuid")
TABLE = "/dev/shm/table"
LETTER = "/var/inbox/letter"

NOTE = "/srv/note/README"
MARK = "/etc/box-id"
JAIL = "/srv/jail"
PAGE = "/www/index.html"
COMMIT = "/srv/commit"
MINI = "/usr/local/bin/mini"
RANGE = 65536


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    # part 1
    stranger: str
    stranger_host: str
    stranger_note: str
    stranger_program: str
    stranger_pid: int
    box1: str
    box1_host: str
    # part 2
    box2: str
    box2_mark: str
    volume: str
    volume_point: str
    volume_word: str
    # part 3
    image: str
    draft: str
    draft_word: str
    page: str
    root_a: str
    root_b: str
    new_page: str
    commit: str
    commit_word: str
    # part 4
    bridge_name: str
    net_a: str
    net_b: str
    port: int
    # part 5
    batch: str
    jobs: List[int]             # MiB
    batch_limit: int
    box5: str
    memory: int
    processes: int
    cpu: int                    # per cent of a processor
    # part 6
    service: str
    duties: List[str]
    excess: str
    user_box: str
    first_user: int
    cap_box: str
    cap_names: List[str]
    # bonuses crun and seccomp
    crun_box: str
    crun_host: str
    crun_mark: str
    crun_memory: int
    refused_call: str
    # part 7: one container per fault, the drawn ones only are on the machine
    tickets: List[str]
    ticket_boxes: Dict[str, str]
    ticket_hosts: Dict[str, str]
    old_release: str
    new_release: str
    table: int
    ticket_memory: int

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        names, hosts = iter(rnd.sample(BOX_NAMES, len(BOX_NAMES))), iter(rnd.sample(HOST_NAMES, len(HOST_NAMES)))

        def words() -> str:
            return f"{'-'.join(rnd.sample(WORDS, 2))}-{rnd.randrange(100, 999)}"

        def host() -> str:
            return f"{next(hosts)}-{rnd.randrange(10, 99)}"

        killed = rnd.randint(3, 8)
        jobs = [rnd.randint(20, 40) for _ in range(killed)] + [rnd.randint(1, 4) for _ in range(12 - killed)]
        rnd.shuffle(jobs)
        page, new_page = rnd.sample(PAGES, 2)
        major = rnd.randint(2, 8)
        data = cls(
            stranger=next(names), stranger_host=host(), stranger_note=words(), stranger_program=rnd.choice(PROGRAMS),
            stranger_pid=rnd.randrange(20, 90), box1=next(names), box1_host=host(),
            box2=next(names), box2_mark=words(), volume=rnd.choice(VOLUMES), volume_point=rnd.choice(MOUNT_POINTS), volume_word=words(),
            image=next(names), draft=f"{rnd.choice(DRAFTS)}-{rnd.randrange(10, 99)}.txt", draft_word=words(), page=page,
            root_a=next(names), root_b=next(names), new_page=new_page, commit=next(names), commit_word=words(),
            bridge_name=f"br{rnd.randrange(10, 99)}", net_a=next(names), net_b=next(names), port=rnd.randrange(8100, 8900),
            batch=rnd.choice(BATCHES), jobs=jobs, batch_limit=rnd.randint(10, 14), box5=next(names), memory=rnd.randrange(24, 61, 4),
            processes=rnd.randrange(12, 41), cpu=rnd.choice((15, 20, 25, 30, 35, 40)),
            service=rnd.choice(SERVICES), duties=rnd.sample(DUTIES, 4), excess=rnd.choice(EXCESS), user_box=next(names),
            first_user=rnd.randrange(3, 30) * 100000, cap_box=next(names), cap_names=sorted(rnd.sample(BOX_CAPABILITIES, 3)),
            crun_box=next(names), crun_host=host(), crun_mark=words(), crun_memory=rnd.randrange(24, 61, 4),
            refused_call=rnd.choice(tuple(CALLS)),
            tickets=rnd.sample(TICKETS, 3), ticket_boxes={fault: next(names) for fault in TICKETS},
            ticket_hosts={fault: host() for fault in TICKETS},
            old_release=f"{major}.{rnd.randint(1, 4)}", new_release=f"{major}.{rnd.randint(5, 9)}",
            table=rnd.randrange(12, 19), ticket_memory=rnd.choice((24, 28, 32)),
        )
        data.nets.lan, data.nets.boxes, data.nets.cable = random_ipv4networks([24, rnd.choice((25, 26, 27)), 28], from_private_network=True)
        random_ips_from_topology(data, TOPOLOGY)
        data.ips.gateway, data.ips.box_a, data.ips.box_b = random_ipv4s(data.nets.boxes, 3)
        data.ips.cable_host, data.ips.cable_box, data.ips.nobody = random_ipv4s(data.nets.cable, 3)
        return data

    @property
    def killed(self) -> int:
        return sum(size > self.batch_limit for size in self.jobs)

    @property
    def archive(self) -> str:
        return f"/srv/images/{self.image}.tar"

    @property
    def service_capabilities(self) -> List[str]:
        return sorted([*self.duties, self.excess])


# ---------------------------------------------------------------------------
# what is given on the machines (deterministic from Data)
# ---------------------------------------------------------------------------

ALL_SPACES = ["uts", "ipc", "pid", "mount"]


def given_spaces(d) -> str:
    link = f"/usr/local/lib/{d.stranger_program}"
    return (uml.write_file(NOTE, "This is the host: the note is in the container.\n")
            + f"ln -s /usr/bin/sleep {link}\n"
            + boxes.given_script(d.stranger, {
                "hostname": d.stranger_host, "program": [link, "infinity"], "namespaces": ALL_SPACES,
                "mounts": [{"type": "proc", "target": "/proc"}, {"type": "tmpfs", "target": "/srv/note"}],
                "files": {NOTE: d.stranger_note + "\n"}, "first_pid": d.stranger_pid}, hidden=True))


def given_rootfs(d) -> str:
    return (boxes.tree_script(JAIL) + boxes.tree_script(f"{BOXES}/{d.box2}/root", {MARK[1:]: d.box2_mark + "\n"})
            + uml.write_file(f"/srv/volumes/{d.volume}/entry.txt", d.volume_word + "\n"))


def image_layers(d) -> List[dict]:
    """Over the layer of BusyBox: the second one of the image, then the last one, which deletes the draft."""
    return [{PAGE[1:]: "under construction\n", f"www/{d.draft}": d.draft_word + "\n", "www/logo.txt": f"the logo of {d.image}\n"},
            {PAGE[1:]: d.page + "\n", f"www/{d.draft}": None}]


def commit_files(d) -> Dict[str, str]:
    """What the container of the bonus added and changed."""
    return {"etc/motd": f"changed: {d.commit_word}\n", f"srv/{d.commit}/orders.csv": f"1,{d.commit_word}\n"}


def commit_deleted(d) -> List[str]:
    return ["etc/hostname", f"usr/share/{d.draft}"]


def given_layers(d) -> str:
    upper = f"{COMMIT}/{d.commit}"
    return (boxes.image_script(d.archive, f"{d.image}:1", image_layers(d))
            + "".join(uml.write_file(f"{upper}/{path}", text) for path, text in commit_files(d).items())
            + f"mkdir -p {upper}/usr/share\n" + "".join(f"mknod -m 0 {upper}/{path} c 0 0\n" for path in commit_deleted(d)))


def hosts(d) -> str:
    return "".join(f"{getattr(d.ips, name).ip} {name}\n" for name in ("bridge", "tickets", "client"))


def given_bridge(d) -> str:
    return (uml.network_script({"eth0": [str(d.ips.bridge)]}, hosts=hosts(d)) + boxes.network_units_script([d.net_a, d.net_b])
            + f"mkdir -p {BOXES}\n")


def given_limits(d) -> str:
    spool = f"/var/spool/{d.batch}"
    unit = (f"[Unit]\nDescription=The {d.batch} of the night\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStart={boxes.RUN} batch {spool} {d.batch} {d.batch_limit}\n\n[Install]\nWantedBy=multi-user.target\n")
    # systemd takes back a controller of the root group that no unit of its own asks for, now and then while a unit starts:
    # with a weight on its slice, cpu is asked for, and stays
    return (uml.write_file("/etc/systemd/system/system.slice.d/cpu.conf", "[Slice]\nCPUWeight=100\n")
            + "".join(uml.write_file(f"{spool}/{number:02d}", f"{size}\n") for number, size in enumerate(d.jobs, 1))
            + uml.write_file(f"/etc/systemd/system/{d.batch}.service", unit) + f"systemctl daemon-reload\nsystemctl enable -q --now {d.batch}\n")


def given_rights(d) -> str:
    link, tree = f"/usr/local/sbin/{d.service}", f"{BOXES}/{d.user_box}/root"
    return (f"ln -s /usr/bin/sleep {link}\n"
            + boxes.given_script(d.service, {"program": [link, "infinity"], "capabilities": d.service_capabilities}, hidden=True)
            + boxes.tree_script(tree) + uml.write_file(tree + USER_FILE, "the notes of keeper\n", owner="1000:1000")
            + f"chown 1000:1000 {tree}/home/keeper\n"
            + boxes.tree_script(f"{BOXES}/{d.crun_box}/rootfs", {MARK[1:]: d.crun_mark + "\n"}))


def ticket_settings(d, fault: str, broken: bool = True) -> dict:
    """The settings of the container of a ticket, with its fault or as they should be."""
    layers = [f"/srv/image/{n}" for n in (1, 2, 3)]
    settings = {"hostname": d.ticket_hosts[fault], "program": ["sleep", "infinity"], "namespaces": list(ALL_SPACES), "layers": layers,
                "capabilities": list(TICKET_CAPABILITIES), "mounts": [{"type": "proc", "target": "/proc"}, {"type": "tmpfs", "target": "/run"}]}
    if fault == GATEWAY:
        settings["namespaces"].append("net")
        settings["network"] = {"host": str(d.ips.cable_host), "address": str(d.ips.cable_box),
                               "gateway": str((d.ips.nobody if broken else d.ips.cable_host).ip)}
    if fault == SMALL:
        settings["program"] = ["sh", "-c", f"dd if=/dev/zero of={TABLE} bs=1M count={d.table} 2> /dev/null || exit 1; exec sleep infinity"]
        settings["memory"] = d.ticket_memory * MIB // (10 if broken else 1)
    if fault == REFUSED:
        settings["program"] = ["sh", "-c", f"chown 1000:1000 {LETTER}; exec sleep infinity"]
        if broken:
            settings["capabilities"].remove("chown")
    if fault == ORDER and broken:
        settings["layers"] = [layers[0], layers[2], layers[1]]
    if fault == PROC and broken:
        settings["mounts"][0] = {"type": "bind", "source": "/proc", "target": "/proc"}
    return settings


def given_tickets(d) -> str:
    script = (uml.network_script({"eth0": [str(d.ips.tickets)]}, hosts=hosts(d)) + boxes.tree_script("/srv/image/1")
              + uml.write_file(f"/srv/image/2{PAGE}", f"release {d.old_release}\n") + uml.write_file(f"/srv/image/2{LETTER}", "Dear reader\n")
              + uml.write_file(f"/srv/image/3{PAGE}", f"release {d.new_release}\n"))
    return script + "".join(boxes.given_script(d.ticket_boxes[fault], ticket_settings(d, fault)) for fault in TICKETS if fault in d.tickets)


GIVEN = {"spaces": given_spaces, "rootfs": given_rootfs, "layers": given_layers, "bridge": given_bridge, "limits": given_limits,
         "rights": given_rights, "tickets": given_tickets}


# ---------------------------------------------------------------------------
# the solutions: the files and the commands that the states apply and that the instructor reads
# ---------------------------------------------------------------------------


def start_spaces(d) -> str:
    return f"""#!/bin/sh
exec unshare --uts --ipc --pid --fork --mount-proc sh -c 'hostname {d.box1_host}; exec sleep infinity'
"""


JAIL_OUT = """#!/bin/sh
mkdir -p /proc
mount -t proc proc /proc
cat "/proc/1/root$1"
"""


def start_rootfs(d) -> str:
    return f"""#!/bin/sh
exec unshare --pid --mount --fork sh -ec '
root={BOXES}/{d.box2}/root
mount --bind $root $root
cd $root
mkdir -p proc dev {d.volume_point} old
mount -t proc proc proc
mount -t tmpfs -o mode=755 tmpfs dev
for n in null zero urandom; do touch dev/$n; mount --bind /dev/$n dev/$n; done
mount --bind -o ro /srv/volumes/{d.volume} {d.volume_point}
pivot_root . old
cd /
umount -l /old
exec sleep infinity'
"""


def unpack_layers(d) -> str:
    return f"""mkdir -p /srv/unpacked /srv/layers/1 /srv/layers/2 /srv/layers/3
tar -xf {d.archive} -C /srv/unpacked
cd /srv/unpacked
n=1
for blob in $(jq -r '.[0].Layers[]' manifest.json); do
    tar -xf $blob -C /srv/layers/$n
    n=$((n + 1))
done
cd /srv/layers/3/www
rm .wh.{d.draft}
mknod {d.draft} c 0 0
"""


def fstab_line(name: str) -> str:
    return (f"overlay /srv/roots/{name} overlay lowerdir=/srv/layers/3:/srv/layers/2:/srv/layers/1,"
            f"upperdir=/srv/changes/{name},workdir=/srv/work/{name} 0 0\n")


def mount_roots(d) -> str:
    a, b = d.root_a, d.root_b
    return f"""mkdir -p /srv/roots/{a} /srv/changes/{a} /srv/work/{a} /srv/roots/{b} /srv/changes/{b} /srv/work/{b}
cat >> /etc/fstab << 'EOF'
{fstab_line(a)}{fstab_line(b)}EOF
systemctl daemon-reload
mount -a
echo '{d.new_page}' > /srv/roots/{a}{PAGE}
"""


def commit_layer(d) -> str:
    return f"""cp -a {COMMIT}/{d.commit} {COMMIT}/tree
cd {COMMIT}/tree
find . -type c | while read -r file; do
    rm "$file"
    touch "$(dirname "$file")/.wh.$(basename "$file")"
done
tar -cf {COMMIT}/layer.tar .
"""


def network_script(d) -> str:
    return f"""#!/bin/sh
set -e
ip link add {d.bridge_name} type bridge
ip addr add {d.ips.gateway} dev {d.bridge_name}
ip link set {d.bridge_name} up
plug() {{
    ip netns add $1
    ip link add v-$1 type veth peer name eth0 netns $1
    ip link set v-$1 master {d.bridge_name} up
    ip -n $1 addr add $2 dev eth0
    ip -n $1 link set lo up
    ip -n $1 link set eth0 up
    ip -n $1 route add default via {d.ips.gateway.ip}
}}
plug {d.net_a} {d.ips.box_a}
plug {d.net_b} {d.ips.box_b}
sysctl -qw net.ipv4.ip_forward=1
nft -f - << 'EOF'
table ip boxes {{
    chain published {{
        type nat hook prerouting priority dstnat;
        iifname "eth0" tcp dport {d.port} dnat to {d.ips.box_a.ip}:80
    }}
    chain outside {{
        type nat hook postrouting priority srcnat;
        ip saddr {d.nets.boxes} oifname "eth0" masquerade
    }}
}}
EOF
"""


def start_limits(d) -> str:
    return f"""#!/bin/sh
set -e
cd /sys/fs/cgroup
mkdir -p boxes/{d.box5}
echo "+memory +pids +cpu" > boxes/cgroup.subtree_control
echo {d.memory}M > boxes/{d.box5}/memory.max
echo 0 > boxes/{d.box5}/memory.swap.max
echo {d.processes} > boxes/{d.box5}/pids.max
echo "{d.cpu * 1000} 100000" > boxes/{d.box5}/cpu.max
echo $$ > boxes/{d.box5}/cgroup.procs
exec unshare --cgroup sleep infinity
"""


def shift_owners(d) -> str:
    first, user, tree = d.first_user, d.first_user + 1000, f"{BOXES}/{d.user_box}/root"
    return f"chown -hR --from=1000:1000 {user}:{user} {tree}\nchown -hR --from=0:0 {first}:{first} {tree}\n"


def start_user_box(d) -> str:
    return f"""#!/bin/sh
exec unshare --user --map-users=0:{d.first_user}:{RANGE} --map-groups=0:{d.first_user}:{RANGE} --setuid 0 --setgid 0 \\
    --pid --fork --root={BOXES}/{d.user_box}/root --mount-proc sleep infinity
"""


def start_cap_box(d) -> str:
    kept = ",".join(f"+{name}" for name in d.cap_names)
    return f"""#!/bin/sh
exec setpriv --bounding-set=-all,{kept} --inh-caps=-all --no-new-privs sleep infinity
"""


def make_bundle(d) -> str:
    return f"""cd {BOXES}/{d.crun_box}
rm -f config.json
crun spec
jq '.process.args = ["sleep", "infinity"] | .process.terminal = false | .hostname = "{d.crun_host}"
    | .linux.resources.memory.limit = {d.crun_memory * MIB}' config.json > new.json
mv new.json config.json
"""


def start_bundle(d) -> str:
    return f"""#!/bin/sh
crun delete --force {d.crun_box} 2> /dev/null
exec crun run {d.crun_box}
"""


def add_filter(d) -> str:
    names = ", ".join(f'"{name}"' for name in CALLS[d.refused_call])
    return f"""cd {BOXES}/{d.crun_box}
jq '.linux.seccomp = {{"defaultAction": "SCMP_ACT_ALLOW", "architectures": ["SCMP_ARCH_X86_64"],
    "syscalls": [{{"names": [{names}], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}}]}}' config.json > new.json
mv new.json config.json
systemctl restart box@{d.crun_box}
"""


MINI_PROGRAM = """#!/bin/bash
# mini run <image.tar> <command> [argument...]
set -e
[ "$1" = run ] && [ $# -ge 3 ] || { echo "usage: mini run <image.tar> <command>" >&2; exit 2; }
image=$2
shift 2
work=$(mktemp -d /var/tmp/mini.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/image" "$work/root"
tar -xf "$image" -C "$work/image"
for blob in $(jq -r '.[0].Layers[]' "$work/image/manifest.json"); do
    tar -tf "$work/image/$blob" | sed -n 's|\\.wh\\.\\([^/]*\\)$|\\1|p' | while read -r gone; do
        rm -rf "$work/root/$gone"
    done
    tar -xf "$work/image/$blob" -C "$work/root" --exclude='.wh.*'
done
status=0
unshare --uts --ipc --pid --mount --fork bash -ec '
mount --bind "$0" "$0"
cd "$0"
mkdir -p proc dev old
mount -t proc proc proc
mount -t tmpfs -o mode=755 tmpfs dev
for n in null zero urandom; do touch dev/$n; mount --bind /dev/$n dev/$n; done
pivot_root . old
cd /
umount -l /old
exec "$@"' "$work/root" "$@" || status=$?
exit $status
"""


def fix_ticket(d, fault: str) -> str:
    """The repair of a ticket, as commands."""
    broken, right = ticket_settings(d, fault), ticket_settings(d, fault, broken=False)
    name = d.ticket_boxes[fault]
    old, new = {
        PROC: ('{"type": "bind", "source": "/proc", "target": "/proc"}', '{"type": "proc", "target": "/proc"}'),
        ORDER: ('"/srv/image/3", "/srv/image/2"', '"/srv/image/2", "/srv/image/3"'),
        GATEWAY: (f'"gateway": "{d.ips.nobody.ip}"', f'"gateway": "{d.ips.cable_host.ip}"'),
        SMALL: (f'"memory": {broken.get("memory")}', f'"memory": {right.get("memory")}'),
        REFUSED: ('"capabilities": \\[', '"capabilities": ["chown", '),
    }[fault]
    return f"sed -i 's|{old}|{new}|' {BOXES}/{name}/box.json\nsystemctl restart box@{name}\n"


def solve_spaces(d) -> str:
    return boxes.start_script(d.box1, start_spaces(d))


def solve_rootfs(d) -> str:
    return uml.write_file(f"{JAIL}/out", JAIL_OUT, 0o755) + boxes.start_script(d.box2, start_rootfs(d))


def solve_layers(d) -> str:
    return unpack_layers(d) + mount_roots(d)


def solve_bridge(d) -> str:
    return uml.write_file(boxes.NETWORK_SCRIPT, network_script(d), 0o755) + "systemctl enable -q box-net\nsystemctl restart box-net\n"


def solve_limits(d) -> str:
    return boxes.start_script(d.box5, start_limits(d))


def solve_rights(d) -> str:
    return shift_owners(d) + boxes.start_script(d.user_box, start_user_box(d)) + boxes.start_script(d.cap_box, start_cap_box(d))


def solve_crun(d) -> str:
    return make_bundle(d) + boxes.start_script(d.crun_box, start_bundle(d))


def solve_mini(d) -> str:
    return uml.write_file(MINI, MINI_PROGRAM, 0o755)


def solve_tickets(d) -> str:
    return "".join(fix_ticket(d, fault) for fault in d.tickets)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "spaces": {**GUEST, "color": "lightyellow"},
        "rootfs": {**GUEST, "color": "lightyellow"},
        "layers": {**GUEST, "color": "lightyellow"},
        "bridge": {**GUEST, "color": "lightblue"},
        "limits": {**GUEST, "color": "lightyellow"},
        "rights": {**GUEST, "color": "lightyellow"},
        "tickets": {**GUEST, "color": "lightblue"},
        "client": {"weight": 1, "color": "lightgreen"},
        "probe": {"weight": 1, "hidden": True, "allow_connection": False},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What a container is"), tag="what")
            + tr("""

A virtual machine has a kernel of its own. A container has not: it is **a process of the host**, started in such a way that it
sees little and may do little. The kernel knows no object named *container*; it has separate features, and an engine (Docker,
Podman, the runtime of Kubernetes) uses them together:

| what the process must not share | feature of the kernel | commands |
|---------------------------------|-----------------------|----------|
| host name, processes, mounts, network... | **namespaces** | `unshare`, `nsenter`, `lsns`, `ip netns` |
| the files | **a root of its own** | `mount`, `pivot_root` |
| the disk space of the images | **overlayfs** | `mount -t overlay` |
| memory, processor | **control groups** | files of `/sys/fs/cgroup` |
| the rights of root | **capabilities**, user namespace, **seccomp** | `setpriv`, `capsh`, `unshare --user` |

Each feature works without the others. This is also how a container is examined: a container that behaves badly is a process, and
`/proc/<pid>` tells which of these features it uses, and how.
""")
            + info_subtitle(tr("The boxes of this lab"), tag="box")
            + tr("""

Here a container made by hand is called a **box**. Its commands are in the file `/srv/boxes/<name>/start`, and the given systemd
unit `box@<name>` runs this file:

- `systemctl enable --now box@demo` starts the box `demo`, now and at each boot; `systemctl restart box@demo` after each change;
- `systemctl status box@demo` and `journalctl -u box@demo` show what went wrong;
- stopping the unit kills all the processes of the box.

The file is a program: a first line `#!/bin/sh` and `chmod +x`. The box lives as long as this program, so its last command must
**stay**, and takes the place of the shell with `exec`:

```
#!/bin/sh
exec unshare --uts sleep infinity
```

`sleep infinity` stands for the service that a real container would run. Try the commands one by one in a terminal first; write
the file afterwards.
""")
            + info_subtitle(tr("Namespaces"), tag="ns")
            + tr("""

A **namespace** is a separate copy of one kind of names of the kernel. A process belongs to one namespace of each kind, and its
children inherit them.

| namespace | what is separate | option of `unshare` |
|-----------|------------------|---------------------|
| UTS | the host name | `--uts` |
| mount | the list of mounts | `--mount` |
| PID | the process numbers | `--pid --fork` |
| IPC | shared memory, message queues | `--ipc` |
| network | interfaces, addresses, routes, ports, firewall | `--net` |
| user | users, groups and the rights that go with them | `--user` |
| cgroup | the root of the control groups | `--cgroup` |

`unshare <options> <command>` starts a command in new namespaces. `/proc/<pid>/ns/` has one link per kind: two processes with
the same number there share that namespace. `lsns` lists the namespaces of the machine, `lsns -t pid` those of one kind, with
the first process of each.

**Processes.** The process that calls `unshare --pid` does not move itself: only its children are in the new namespace, hence
`--fork`. The first child is **PID 1** there. When it ends, the kernel kills all the others; and it ignores a signal it has no
handler for: `kill` without `-9` does nothing to it from inside.

A process of a container has one number per level. The host sees both: `NSpid` in `/proc/<pid>/status`.

```
$ grep NSpid /proc/4242/status
NSpid:  4242    7
```

**`/proc`.** `ps` and `top` read `/proc`, which shows the PID namespace **it was mounted in**. In a new PID namespace the old
`/proc` still shows the host: it must be mounted again, in a mount namespace of its own. `unshare --mount-proc` does both.

**Several commands inside.** `unshare` starts one command; to prepare something first, give it a shell:

```
unshare --uts sh -c 'hostname demo; exec sleep infinity'
```

Without `exec`, the shell stays and is itself PID 1.

**Entering.** `nsenter -t <pid> -a <command>` runs a command in all the namespaces of a process, `<pid>` being its number on the
host. With one letter in place of `-a`, in one kind only: `-u` (UTS), `-m` (mount), `-p` (PID), `-i` (IPC), `-n` (network), `-C`
(cgroup), `-U` (user). This is what `docker exec` does.
""")
            + info_subtitle(tr("A root of its own"), tag="root")
            + tr("""

**`chroot`** changes the directory that a process calls `/`. It is no protection: the mounts of the host are still there, only
the path to them is gone, and root finds another one. `/proc/<pid>/root`, for instance, is the root directory of the process
`<pid>`, seen from anywhere: with a `/proc` of the host at hand, `/proc/1/root` leads back to the root of the host.

**`pivot_root`** is different: it changes the root **mount** of a mount namespace. The old one can then be unmounted, and nothing
leads to the files of the host any more. In a new mount namespace:

1. the new root must be a mount: a directory becomes one when it is mounted on itself, `mount --bind /srv/demo /srv/demo`;
2. `cd /srv/demo`, and mount below it everything the container needs, while the files of the host are still there;
3. `mkdir -p old; pivot_root . old`: the new root is `/`, the old one is in `/old`;
4. `cd /; umount -l /old`: the old one is gone (`-l` because the running shell still uses it).

From step 3 on, the commands are those of the new root: a tree without `umount` cannot do step 4.

What is mounted at step 2:

- **`/proc`**, a new one: `mount -t proc proc proc`;
- **`/dev`**: programs expect `null`, `zero`, `urandom`. The whole `/dev` of the host would give its disks away, so it is a small
  file system in memory (`mount -t tmpfs tmpfs dev`), where the wanted devices are mounted one by one: an empty file
  (`touch dev/null`), then `mount --bind /dev/null dev/null`;
- **volumes**: `mount --bind <directory of the host> <directory of the new root>`, read-only with `-o ro`.

`unshare --mount` makes the mounts **private**: what is mounted inside is not seen outside. `/proc/<pid>/mountinfo` lists the mounts
that a process sees; its 4th column is the part of the file system that is shown, its 5th one the place.
""")
            + info_subtitle(tr("Images and layers"), tag="layers")
            + tr("""

An **image** is a list of **layers**, each one a `tar` archive of the files that one step added or changed. `docker save` puts them
in one archive, which also holds a `manifest.json`:

```
[{"Config": "blobs/sha256/1f0c...", "RepoTags": ["demo:1"],
  "Layers": ["blobs/sha256/77ab...", "blobs/sha256/c21e..."]}]
```

`Layers` goes from the **lowest** to the highest; `jq -r '.[0].Layers[]' manifest.json` prints one per line. The name of a blob is
the SHA-256 of its content.

**Deleting.** A layer cannot remove a file of another layer: it can only say that the file is gone. In the archive this is an
empty file named `.wh.<name>`, a **whiteout**. The deleted file is still in the lower layer, for whoever unpacks it.

**overlayfs** shows several directories as one:

```
mount -t overlay overlay -o lowerdir=/l/high:/l/low,upperdir=/c/demo,workdir=/w/demo /roots/demo
```

- `lowerdir`: the layers, read-only, the **highest first** (the reverse of `manifest.json`);
- `upperdir`: where every change goes. A changed file is first copied there. A second container on the same image needs a directory
  of its own there, and nothing else;
- `workdir`: an empty directory on the same file system as `upperdir`, for overlayfs itself.

overlayfs has another mark for a deleted file: a **character device 0:0** with the name of the file (`mknod <name> c 0 0`). It takes
a file `.wh.<name>` for an ordinary file. An engine converts one form into the other when it unpacks a layer, and back when it makes
one (`docker commit` archives the `upperdir` of a container).

In `/etc/fstab` such a mount is a line like any other: `overlay <place> overlay lowerdir=...,upperdir=...,workdir=... 0 0`.
""")
            + info_subtitle(tr("The network of containers"), tag="net")
            + tr("""

A new network namespace has only a loopback interface, and it is down. `ip netns add demo` makes one with a name (a file of
`/run/netns`), `ip netns exec demo <command>` runs a command in it, `ip -n demo addr` is short for `ip netns exec demo ip addr`.

A **veth** pair is a cable: what enters one end leaves by the other. One end goes into the container, the other one into a
**bridge** of the host, the switch of the containers:

```
ip link add br-demo type bridge
ip addr add 192.0.2.1/24 dev br-demo
ip link set br-demo up
ip link add v-demo type veth peer name eth0 netns demo
ip link set v-demo master br-demo up
```

Then, in the container: its address, both interfaces up (`lo` too), and a default route by the address of the bridge.

**Going out.** The host has to route (`sysctl -w net.ipv4.ip_forward=1`), and as nobody outside knows the network of the
containers, it puts its own address in place of theirs (*masquerade*). **Coming in.** To publish a port, the host changes the
destination of what arrives on it. With nftables:

```
table ip demo {
    chain in {
        type nat hook prerouting priority dstnat;
        iifname "eth0" tcp dport 8080 dnat to 192.0.2.10:80
    }
    chain out {
        type nat hook postrouting priority srcnat;
        ip saddr 192.0.2.0/24 oifname "eth0" masquerade
    }
}
```

A `masquerade` without its conditions also changes the source of the requests that **come in**: the service then sees the
address of the host in place of that of each client, and its logs are worth nothing.
""")
            + info_subtitle(tr("Limits: the control groups"), tag="cgroup")
            + tr("""

A **control group** (*cgroup*) is a directory of `/sys/fs/cgroup`. `mkdir` makes one; the kernel fills it with files. Writing a
process number in its `cgroup.procs` moves the process there, and its future children are born there. `/proc/<pid>/cgroup` tells
the group of a process.

| file | meaning |
|------|---------|
| `memory.max` | the most memory the group may use (`100M`); above it, a process is killed |
| `memory.swap.max` | the same for the swap; `0`: none |
| `pids.max` | the most processes and threads |
| `cpu.max` | `<quota> <period>` in microseconds: `50000 100000` = half a processor |
| `memory.events` | what happened: `max` (the limit was met), `oom_kill` (processes killed) |
| `pids.events`, `cpu.stat` | the same for the two others |

Two rules:

- a file such as `cpu.max` exists only when the **parent** gives the controller to its children: `cgroup.subtree_control` of the
  parent must hold `cpu` (`echo "+cpu +memory" > ../cgroup.subtree_control`), and so on up to the root;
- a group that gives controllers to its children holds **no process itself**: `Device or resource busy` otherwise. The processes are
  in the leaves.

On `limits`, the root gives `cpu`, `memory` and `pids` to its children (`cat /sys/fs/cgroup/cgroup.subtree_control`). A directory that
you make gives nothing to its own children until you write it there.

A **cgroup namespace** (`unshare --cgroup`) hides the path: the group in which the process is **at that moment** becomes the root
it sees. Move first, unshare next.
""")
            + info_subtitle(tr("Rights"), tag="rights")
            + tr("""

**Capabilities.** The power of root is cut into about forty parts: `CAP_NET_BIND_SERVICE` (ports below 1024), `CAP_CHOWN` (change
the owner of a file), `CAP_KILL` (signal the processes of others), `CAP_SYS_ADMIN` (mounts and much more)... `man 7 capabilities`
describes each one. A process has several sets, masks in `/proc/<pid>/status`:

- `CapEff`: what it may do now;
- `CapBnd`, the bounding set: what it, and the programs it starts, may ever get.

`capsh --decode=<mask>` gives the names. A program started by root receives all of the bounding set: to limit a service, reduce this
one.

```
setpriv --bounding-set=-all,+sys_time,+syslog --inh-caps=-all sleep infinity
```

**`no_new_privs`** (`setpriv --no-new-privs`) is a mark that nothing takes off: no program started from there gets more rights
than its parent, set-user-ID or not.

**User namespace.** A table gives each user of the container a user of the host: `/proc/<pid>/uid_map` holds `<first inside> <first
outside> <count>`. With `0 100000 65536`, root of the container is the user 100000 of the host, a user without any right there; its
user 33 is 100033. Inside, it has every capability, but over the objects of its own namespaces only.

```
unshare --user --map-users=0:100000:65536 --map-groups=0:100000:65536 --setuid 0 --setgid 0 <command>
```

The files follow the same rule: a file of root of the host belongs to `nobody` inside. The tree of such a container must
belong to the mapped users, **each owner shifted**: 0 becomes 100000, 33 becomes 100033. `chown --from=<owner>:<group>` changes only
the files of this owner.

**seccomp** is a filter on the system calls: a call can be refused with an error, whatever the rights of the process.
""")
            + info_subtitle(tr("The standard form: an OCI bundle"), tag="oci")
            + tr("""

Docker, Podman and Kubernetes do not start the containers themselves: a **runtime** does (`runc`, `crun`), from a directory whose form is
a standard of the *Open Container Initiative*, a **bundle**:

- `rootfs/`, the tree of the container;
- `config.json`, everything the sections above did by hand.

`crun spec` writes a `config.json` to start from; `crun run <name>` in this directory starts the container, `crun list` shows it,
`crun exec <name> <command>` enters it, `crun delete --force <name>` removes it. A runtime keeps a record of each container in
`/run`: one that was killed is still there, and its name is taken until it is deleted.

| in `config.json` | |
|------------------|--|
| `process.args`, `process.terminal` | the command; `false` without a terminal |
| `hostname` | its host name |
| `root.readonly` | the tree cannot be written |
| `linux.resources.memory.limit` | in bytes |
| `linux.seccomp` | the filter |

A filter that allows everything but some calls:

```
"seccomp": {
  "defaultAction": "SCMP_ACT_ALLOW",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [{"names": ["reboot", "swapon"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]
}
```

`errnoRet` 1 is `EPERM`, *Operation not permitted*. Many commands have two or more system calls behind them: the old one and
one whose name ends with `at`.
""")
            + info_subtitle(tr("Commands"), tag="commands")
            + tr("""

| to do | command |
|-------|---------|
| list the containers, whatever made them | `lsns -t pid` |
| the namespaces of a process | `ls -l /proc/PID/ns` |
| enter a container | `nsenter -t PID -a sh` |
| the mounts it sees, its root | `cat /proc/PID/mountinfo`, `ls /proc/PID/root/` |
| its control group and its limits | `cat /proc/PID/cgroup`, `cat /sys/fs/cgroup/GROUP/memory.max` |
| its rights | `grep Cap /proc/PID/status`, `capsh --decode=MASK` |
| its users | `cat /proc/PID/uid_map` |
| its network | `nsenter -t PID -n ip addr` |

Manual pages: `namespaces(7)`, `pid_namespaces(7)`, `unshare(1)`, `nsenter(1)`, `pivot_root(8)`, `cgroups(7)`, `capabilities(7)`,
`user_namespaces(7)`, `setpriv(1)`. For overlayfs: the page *Overlay Filesystem* of the documentation of the kernel.
""")
        )

    # -- states ------------------------------------------------------------------

    def _start(self, machine: str, fresh: bool = False):
        """One machine as it is at the beginning of the lab; *fresh*: it was used, its system is thrown away."""
        uml.start_guest(self, machine, disks={}, memory=MEMORY, fresh=fresh, nets=["eth0"] if machine in TOPOLOGY["lan"] else [])
        uml.guest_script(self, machine, boxes.install_script() + GIVEN[machine](self.data))

    def _addresses(self):
        """The two plain machines; only ``client`` knows the way to the container of a ticket."""
        d = self.data
        set_net_config_entry(self, "client", [([d.ips.client], [(d.nets.cable, d.ips.tickets.ip)])])
        set_net_config_entry(self, "probe", [([d.ips.probe], [])])

    @sre_state(user_allowed=False)
    def initial(self):
        self._addresses()
        install_echo_server(self, "client", ports=(80,))
        for machine in MACHINES:
            self._start(machine)

    def save(self):
        for machine in MACHINES:
            uml.save_guest(self, machine)

    def restore(self):
        self._addresses()
        self.cmd("client", echo_start_cmd("client", (80,)), step=2)
        for machine in MACHINES:
            uml.restore_guest(self, machine)

    @sre_state(user_allowed=True, description=tr("Start part 1 again: the machine spaces as at the beginning.",
                                                 fr="Recommencer la partie 1 : la machine spaces comme au début."))
    def restart_part1(self):
        self._start("spaces", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 2 again: the machine rootfs as at the beginning.",
                                                 fr="Recommencer la partie 2 : la machine rootfs comme au début."))
    def restart_part2(self):
        self._start("rootfs", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 3 again: the machine layers as at the beginning.",
                                                 fr="Recommencer la partie 3 : la machine layers comme au début."))
    def restart_part3(self):
        self._start("layers", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 4 again: the machine bridge as at the beginning.",
                                                 fr="Recommencer la partie 4 : la machine bridge comme au début."))
    def restart_part4(self):
        self._start("bridge", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 5 again: the machine limits as at the beginning.",
                                                 fr="Recommencer la partie 5 : la machine limits comme au début."))
    def restart_part5(self):
        self._start("limits", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 6 again: the machine rights as at the beginning.",
                                                 fr="Recommencer la partie 6 : la machine rights comme au début."))
    def restart_part6(self):
        self._start("rights", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 7 again: the machine tickets as at the beginning.",
                                                 fr="Recommencer la partie 7 : la machine tickets comme au début."))
    def restart_part7(self):
        self._start("tickets", fresh=True)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the box with its namespaces, the three values).",
                                                  fr="Partie 1 : solution (la boîte avec ses espaces de noms, les trois valeurs)."))
    def solve_part1(self):
        uml.guest_script(self, "spaces", solve_spaces(self.data))

    @sre_state(user_allowed=False, description=tr("Part 2: solution (out of the chroot, the box with its own root).",
                                                  fr="Partie 2 : solution (sortir du chroot, la boîte avec sa propre racine)."))
    def solve_part2(self):
        uml.guest_script(self, "rootfs", solve_rootfs(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the layers, the two roots, the word).",
                                                  fr="Partie 3 : solution (les couches, les deux racines, le mot)."))
    def solve_part3(self):
        uml.guest_script(self, "layers", solve_layers(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the network of the two boxes).",
                                                  fr="Partie 4 : solution (le réseau des deux boîtes)."))
    def solve_part4(self):
        uml.guest_script(self, "bridge", solve_bridge(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the box in its control group, the number of kills).",
                                                  fr="Partie 5 : solution (la boîte dans son groupe de contrôle, le nombre de processus tués)."))
    def solve_part5(self):
        uml.guest_script(self, "limits", solve_limits(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the two boxes, the capability in excess).",
                                                  fr="Partie 6 : solution (les deux boîtes, la capacité en trop)."))
    def solve_part6(self):
        uml.guest_script(self, "rights", solve_rights(self.data))

    @sre_state(user_allowed=False, description=tr("Part 7: solution (three repairs).",
                                                  fr="Partie 7 : solution (trois réparations)."))
    def solve_part7(self):
        uml.guest_script(self, "tickets", solve_tickets(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the small engine).",
                                                  fr="Bonus : solution (le petit moteur)."))
    def solve_bonus_engine(self):
        uml.guest_script(self, "spaces", solve_mini(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the changes of a container as a layer).",
                                                  fr="Bonus : solution (les modifications d'un conteneur sous forme de couche)."))
    def solve_bonus_layer(self):
        uml.guest_script(self, "layers", commit_layer(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the bundle and crun).",
                                                  fr="Bonus : solution (le bundle et crun)."))
    def solve_bonus_crun(self):
        uml.guest_script(self, "rights", solve_crun(self.data))

    @sre_state(user_allowed=False, description=tr("Bonuses: solution (the bundle, then its seccomp filter).",
                                                  fr="Bonus : solution (le bundle, puis son filtre seccomp)."))
    def solve_bonus_seccomp(self):
        uml.guest_script(self, "rights", solve_crun(self.data) + add_filter(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, the values typed.",
                                                  fr="Solution de référence : toutes les parties et tous les bonus, valeurs saisies."))
    def final(self):
        d = self.data
        uml.guest_script(self, "spaces", solve_spaces(d) + solve_mini(d))
        uml.guest_script(self, "rootfs", solve_rootfs(d))
        uml.guest_script(self, "layers", solve_layers(d) + commit_layer(d))
        uml.guest_script(self, "bridge", solve_bridge(d))
        uml.guest_script(self, "limits", solve_limits(d))
        uml.guest_script(self, "rights", solve_rights(d) + solve_crun(d) + add_filter(d))
        uml.guest_script(self, "tickets", solve_tickets(d))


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

    def _read(self, machine: str, plan: dict) -> Dict[str, dict]:
        """What the probe reads on a machine, in one test: a dict per key of the plan, empty when it could not be read."""
        out, _ = self.test(machine, uml.guest_cmd(boxes.probe_cmd(plan)), timeout=uml.TEST_TIMEOUT, allow_error=True)
        found = boxes.parse_probe(out)
        return {key: found.get(key, {}) for key in plan}

    @staticmethod
    def _repaired(d, fault: str, box: boxes.Box) -> bool:
        """Whether the container of a ticket does all it should: its fault is gone, and nothing else was lost for it."""
        settings = ticket_settings(d, fault, broken=False)
        right = [box.runs(), box.own("uts", "ipc", "pid", "mnt"), box.own_proc, box.hostname == settings["hostname"],
                 box.limited_to(settings["capabilities"]), box.file(PAGE).strip() == f"release {d.new_release}",
                 box.owner(LETTER) == ((1000, 1000) if fault == REFUSED else (0, 0))]
        if fault == GATEWAY:
            right += [box.own("net"), box.found.get("page", {}).get("server") == "client"]
        if fault == SMALL:
            right += [box.limit("memory.max") == str(settings["memory"]), box.found.get("size") == d.table * MIB]
        return all(right)

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        spaces = self._read("spaces", {"boxes": {d.box1: {}}, "mini": {"program": MINI}})
        volume, tree = f"/srv/volumes/{d.volume}", f"{BOXES}/{d.box2}/root"
        entry = f"/{d.volume_point}/entry.txt"
        rootfs = self._read("rootfs", {"boxes": {d.box2: {"tree": tree, "volume": volume, "read": [MARK, entry]}},
                                       "jail": {"jail": JAIL, "box": d.box2}})
        root_a, root_b = f"/srv/roots/{d.root_a}", f"/srv/roots/{d.root_b}"
        directories = [f"/srv/layers/{n}" for n in (1, 2, 3)]
        draft = f"/www/{d.draft}"
        layers = self._read("layers", {"layers": {"archive": d.archive, "directories": directories, "roots": [root_a, root_b],
                                                  "read": [PAGE, draft]},
                                       "archive": f"{COMMIT}/layer.tar"})
        pages = {name: f"http://{address.ip}/" for name, address in
                 (("a", d.ips.box_a), ("b", d.ips.box_b), ("client", d.ips.client))}
        network = self._read("bridge", {"network": {"bridge": d.bridge_name, "boxes": [d.net_a, d.net_b],
                                                    "pages": list(pages.values())}})["network"]
        published = boxes.parse_page(self.test("probe", http_echo_cmd(d.ips.bridge, d.port), timeout=10, allow_error=True)[0])
        limited = boxes.Box(self._read("limits", {"boxes": {d.box5: {}}})["boxes"].get(d.box5))
        user_tree = f"{BOXES}/{d.user_box}/root"
        rights = self._read("rights", {"boxes": {d.user_box: {}, d.cap_box: {}, d.crun_box: {"read": [MARK]}},
                                       "owners": {"tree": user_tree, "files": ["/etc", USER_FILE]}, "calls": {"name": d.crun_box}})
        specs = {fault: {"read": [PAGE], "owner": [LETTER], "size": TABLE} for fault in d.tickets}
        if GATEWAY in specs:
            specs[GATEWAY]["fetch"] = pages["client"]
        tickets = self._read("tickets", {"boxes": {d.ticket_boxes[fault]: spec for fault, spec in specs.items()}})["boxes"]

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Containers by hand: this session"),
            hash="82590116fdd9a4ea",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to
do; you work as **root**. The parts are **independent**, in any order.

| part | machine | what is there |
|------|---------|---------------|
| 1 | `spaces` | the container `{stranger}`, already running; the box `{box1}` to write |
| 2 | `rootfs` | the directory `/srv/jail`; the box `{box2}` to write, with its tree and a volume |
| 3 | `layers` | the image archive `{archive}` (and, for a bonus, the changes of a container) |
| 4 | `bridge` ({bridge}) | the units of the network of the boxes `{net_a}` and `{net_b}` |
| 5 | `limits` | the batch of last night; the box `{box5}` to write |
| 6 | `rights` | the service `{service}`; the boxes `{user_box}` and `{cap_box}` to write (`{crun_box}` for a bonus) |
| 7 | `tickets` ({tickets}) | three containers that do not work |

- `client` ({client}) is a web server on the network of `bridge` and `tickets`: `curl http://client/` prints what it knows of the
  request.
- A box is the file `/srv/boxes/<name>/start`, run by the unit `box@<name>` (section @@ref:box@@). **Enable** each box
  (`systemctl enable --now box@<name>`): the evaluation reads the boxes that are running at that moment.
- In each box the program is `sleep infinity`.
- Each machine is a small system with a kernel of its own: you may `reboot` it (about ten seconds, the terminal comes back by
  itself). The states *Start part N again* give one machine back as it was at the beginning.
- Do not use `podman`, which is installed: here you do its work.
""").format(stranger=d.stranger, box1=d.box1, box2=d.box2, archive=d.archive, bridge=d.ips.bridge, net_a=d.net_a, net_b=d.net_b,
            box5=d.box5, service=d.service, user_box=d.user_box, cap_box=d.cap_box, crun_box=d.crun_box, tickets=d.ips.tickets,
            client=d.ips.client)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies
every part and every bonus; `solve_part1` to `solve_part7`, `solve_bonus_engine`, `solve_bonus_layer`, `solve_bonus_crun` and
`solve_bonus_seccomp` (which makes the bundle too) do one at a time. The machines are User Mode Linux guests (a Linux kernel that is
an ordinary process of the container): *Connect* opens a terminal in the guest. The grading reads `/proc`, the mounts and the control
groups of the running processes, not the text of the `start` files: any commands that give the result are right. The given containers of
parts 1, 6 and 7 are started by a small Python program, `/usr/local/lib/boxes/box_run.py`. The tickets of part 7 are drawn among five;
here: {tickets}.
""").format(tickets=", ".join(d.tickets))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Namespaces"))
        seen = {"host": d.stranger_host, "note": d.stranger_note, "number": str(d.stranger_pid)}
        answer = self.question_form(
            section=self.section(0),
            title=tr("Inside a container that somebody else started"),
            hash="5ea356e14888832d",
            description=tr("""
Section @@ref:ns@@. On `spaces`, the container `{name}` is running (unit `box@{name}`). Find the number of one of its processes on
the host, then enter its namespaces with `nsenter`.

Its file `/srv/note/README` is not the one of the host. One of its processes is called `{program}`.
""").format(name=d.stranger, program=d.stranger_program)
            + hint(tr("""
**Hint 1.** Section @@ref:ns@@: `lsns` finds the processes that have namespaces of their own, the paragraph *Entering* gives the command
to go there.
"""))
            + hint(tr("""
**Hint 2.**

- `lsns -t pid` or `systemctl status box@{name}` give process numbers **of the host**: `nsenter` wants one of those. The `python3`
  processes that `systemctl` shows started the container, they are not in it.
- With `nsenter -t PID -p` alone, `ps` still shows the host: `/proc` belongs to the mount namespace. Take all the namespaces.
- The number of `{program}` inside is not the one that the host sees.
""").format(name=d.stranger, program=d.stranger_program), level=2)
            + hint(tr("""
**Hint 3.** With the number on the host of any process of the container in place of `PID`:

```
nsenter -t PID -a hostname
nsenter -t PID -a cat /srv/note/README
nsenter -t PID -a ps ax
```
"""), level=3)
            + instructor(tr("""
**Solution.** `lsns -t pid` shows a PID namespace whose first process is `sleep infinity`; with its number:

```
pid=$(lsns -n -t pid -o PID,COMMAND | awk '/sleep infinity/ {{print $1; exit}}')
nsenter -t $pid -a hostname
nsenter -t $pid -a cat /srv/note/README
nsenter -t $pid -a ps ax
```

Host name `{host}`, note `{note}`, `{program}` is the process {number}. From the host alone: `grep NSpid /proc/<pid>/status` for the
number, `/proc/<pid>/root/srv/note/README` for the note.
""").format(host=d.stranger_host, note=d.stranger_note, program=d.stranger_program, number=d.stranger_pid))
            + tr("""
**What the container shows from the inside.**

- its host name: @@{{host:[A-Za-z0-9.-]+}}@@
- the text of its `/srv/note/README`: @@{{note:[A-Za-z0-9 .-]+}}@@
- the number that the process `{program}` has **inside**: @@{{number:[0-9]+}}@@
""").format(program=d.stranger_program)
            + hint(tr("""
**Hint 1.** The three values come from three commands run inside: `hostname`, `cat`, `ps ax` (first column).
""")),
            cheat_answers={"final": seen, "solve_part1": seen},
        )
        self._element("host_name_seen", 2, part1, same(answer.get("host"), d.stranger_host), tr("the host name of the given container"))
        self._element("note_seen", 2, part1, same(answer.get("note"), d.stranger_note), tr("the note of the given container"))
        self._element("number_seen", 2, part1, same(answer.get("number"), str(d.stranger_pid)), tr("the process number inside"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A box with namespaces of its own"),
            hash="2ca8aea22a2f9e76",
            description=tr("""
Sections @@ref:box@@ and @@ref:ns@@. On `spaces`, write the box `{name}` (`/srv/boxes/{name}/start`) and start it by its unit, now and
at each boot. It shares the files and the network of the host, and has of its own:

- its host name: `{host}` (the machine keeps the name `spaces`);
- its processes: `sleep infinity` is **number 1** there;
- its `/proc`: `ps ax` run inside lists the processes of the box, no other;
- its IPC objects and its mounts.
""").format(name=d.box1, host=d.box1_host)
            + hint(tr("""
**Hint 1.** The table of section @@ref:ns@@ gives one option of `unshare` per line of this list; the end of the section shows how to run
two commands inside. The file `start`: section @@ref:box@@.
"""))
            + hint(tr("""
**Hint 2.**

- `sh: 1: Cannot fork`: `--pid` without `--fork`.
- `ps ax` inside lists the whole machine: the `/proc` is the old one (`--mount-proc`).
- `sh` is number 1 and `sleep` number 2: `exec` is missing before `sleep`.
- In the journal, `Failed at step EXEC spawning /srv/boxes/...`: with `Permission denied`, `chmod +x` is missing; with `Exec format
  error`, the first line `#!/bin/sh`.
- `hostname` typed in a shell of the machine renames the machine: run it inside.
"""), level=2)
            + hint(tr("""
**Hint 3.** The file `/srv/boxes/{name}/start`:

```
{start}```

then `chmod +x` on it, and `systemctl enable --now box@{name}`.
""").format(name=d.box1, start=start_spaces(d)), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`--mount-proc` implies `--mount`. To see the result: `nsenter -t PID -a ps ax`, with the number of `sleep` on the host.
""").format(name=d.box1, start=start_spaces(d))),
        )
        box1 = boxes.Box(spaces["boxes"].get(d.box1))
        self._element("own_host_name", 3, part1, box1.runs() and box1.own("uts") and box1.hostname == d.box1_host,
                      tr("the box has its own host name"))
        self._element("own_processes", 3, part1, box1.runs() and box1.is_first, tr("its program is process 1 of its own list"))
        self._element("own_proc", 3, part1, box1.runs() and box1.own_proc, tr("its /proc shows its processes only"))
        self._element("own_ipc_mounts", 3, part1, box1.runs() and box1.own("ipc", "mnt"), tr("its IPC objects and its mounts"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - A root of its own"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Why chroot is not enough"),
            hash="d2068eefd2cd9af8",
            description=tr("""
Section @@ref:root@@. On `rootfs`, `/srv/jail` holds a small system: `chroot /srv/jail sh` gives a shell that sees nothing else.

Prove that it is no protection. Write the program `/srv/jail/out`: started **inside** the chroot with the path of a file of the host, it
prints this file.

```
chroot /srv/jail /out /etc/debian_version
```

must print the version of the Debian of the host: the jail has no such file. The evaluation asks for another file, one that you do not
know. The jail has only the commands of BusyBox: `ls /srv/jail/bin`.
""")
            + hint(tr("""
**Hint 1.** The first paragraph of section @@ref:root@@ names the way out. What does the jail lack to use it?
"""))
            + hint(tr("""
**Hint 2.**

- In the jail `/proc` is an empty directory, but root of the jail may mount there.
- The process 1 of the host was not put in the jail: whose root is `/proc/1/root`?
- `chroot: failed to run command '/out': No such file or directory` while the file is there: its first line names an interpreter that the
  jail does not have (`/bin/bash`).
"""), level=2)
            + hint(tr("""
**Hint 3.** In the program, once `/proc` is mounted (`mount -t proc proc /proc`), the file is `/proc/1/root$1`.
"""), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/jail/out`, with `chmod +x`:

```
{out}```

`chroot` changes a path, not a right: root can still mount. `mknod` and a mount of the disk of the host do as well.
""").format(out=JAIL_OUT)),
        )
        jail = rootfs["jail"]
        self._element("out_of_chroot", 5, part2, jail.get("out"), tr("a file of the host read from the chroot"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A box that sees none of the files of the host"),
            hash="2414ee44955e1684",
            description=tr("""
Section @@ref:root@@. On `rootfs`, write the box `{name}`; its tree is given in `/srv/boxes/{name}/root`. The box has its own PID and
mount namespaces, and `sleep infinity` is process 1 there. Its files:

- its root is this tree, by **`pivot_root`**, and nothing of the host is left: neither the old root nor another directory of its disk;
- a `/proc` of its own;
- a small `/dev`: `null`, `zero` and `urandom`, no disk;
- the volume `/srv/volumes/{volume}` of the host on `/{point}`, **read-only**.
""").format(name=d.box2, volume=d.volume, point=d.volume_point)
            + hint(tr("""
**Hint 1.** The four steps of `pivot_root` and the list of what to mount before it are in section @@ref:root@@; the way to run several
commands inside, in section @@ref:ns@@.
"""))
            + hint(tr("""
**Hint 2.**

- Everything is done inside: `unshare ... sh -ec '...'`; with `-e` the first command that fails stops the box, and the journal says which.
- `pivot_root: failed to change root ... Device or resource busy`: the new root is not a mount (step 1), or the shell entered it before
  the mount: `cd` again.
- Mount `/proc`, `/dev` and the volume with paths **relative** to the new root (`dev/null`, not `/dev/null`), before `pivot_root`.
- `umount: can't unmount /old: Device or resource busy`: the shell that runs the command still comes from there, `umount -l`.
- To check: `cat /proc/PID/mountinfo` for the box shows seven mounts and none of `/old`; `ls -l /proc/PID/root` points to `/`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The commands inside, those of `unshare --pid --mount --fork sh -ec '...'`, in this order:

```
mount --bind /srv/boxes/{name}/root /srv/boxes/{name}/root
cd /srv/boxes/{name}/root
mkdir -p proc dev {point} old
mount -t proc proc proc
mount -t tmpfs tmpfs dev
touch dev/null dev/zero dev/urandom
mount --bind /dev/null dev/null
mount --bind /dev/zero dev/zero
mount --bind /dev/urandom dev/urandom
mount --bind -o ro /srv/volumes/{volume} {point}
pivot_root . old
cd /
umount -l /old
exec sleep infinity
```
""").format(name=d.box2, volume=d.volume, point=d.volume_point), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`/proc/PID/root` is a link to `/` for a process whose root is the root mount of its namespace, and to a directory after a `chroot`: this
is how the evaluation tells the two apart.
""").format(name=d.box2, start=start_rootfs(d))),
        )
        box2 = boxes.Box(rootfs["boxes"].get(d.box2))
        pivoted = box2.runs() and box2.pivoted and box2.file(MARK).strip() == d.box2_mark
        shared = box2.mount(f"/{d.volume_point}")
        self._element("pivoted", 4, part2, pivoted, tr("the root of the box is its tree, by pivot_root"))
        self._element("nothing_of_host", 3, part2, pivoted and not box2.of_host and not jail.get("box"), tr("nothing of the host is left"))
        self._element("proc_and_dev", 3, part2, pivoted and box2.is_first and box2.own_proc and boxes.small_dev(box2.devices),
                      tr("its own processes and /proc, a small /dev"))
        self._element("volume", 3, part2, pivoted and shared.get("root") == volume and "ro" in shared.get("options", ())
                      and box2.file(entry).strip() == d.volume_word, tr("the volume, read-only"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Images and layers"))
        word = {"word": d.draft_word}
        answer = self.question_form(
            section=self.section(0),
            title=tr("An image unpacked by hand"),
            hash="f6f0755b297d8753",
            description=tr("""
Section @@ref:layers@@. On `layers`, `{archive}` is an image archive with **three layers**.

1. Unpack each layer in a directory of its own: `/srv/layers/1` for the lowest one, `/srv/layers/2`, then `/srv/layers/3`.
2. The last layer deletes a file of a lower one. Put this deletion in the form that **overlayfs** understands.

The author of the image thought that the deleted file, `/www/{draft}`, could no longer be read.
""").format(archive=d.archive, draft=d.draft)
            + hint(tr("""
**Hint 1.** Section @@ref:layers@@: `manifest.json` gives the order of the layers, the paragraph *Deleting* the mark of a deleted file in
an archive, the last but one paragraph the mark that overlayfs wants.
"""))
            + hint(tr("""
**Hint 2.**

- Unpack the archive in a directory apart (`/srv/unpacked`): the blobs it holds are `tar` archives too.
- `find /srv/layers -name '.wh.*'` finds the mark; the device has the name **without** `.wh.`, in the same directory.
- Remove the `.wh.` file: overlayfs would show it.
- `ls -l` shows a character device as `c--------- ... 0, 0`.
"""), level=2)
            + hint(tr("""
**Hint 3.** With the blobs in the order that `jq -r '.[0].Layers[]' manifest.json` prints, for each one
`tar -xf <blob> -C /srv/layers/<n>`; then in `/srv/layers/3/www`:

```
rm .wh.{draft}
mknod {draft} c 0 0
```
""").format(draft=d.draft), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}cat /srv/layers/2/www/{draft}
```

The word is `{word}`: a secret put in a layer stays in the image.
""").format(commands=unpack_layers(d), draft=d.draft, word=d.draft_word))
            + tr("""
**What was left in the image.**

- the word in the deleted file: @@{word:[A-Za-z0-9 .-]+}@@
""")
            + hint(tr("""
**Hint 1.** The deletion is in the third layer only: look for the file in the directories of the two others.
""")),
            cheat_answers={"final": word, "solve_part3": word},
        )
        unpacked, roots = layers["layers"].get("unpacked", []), layers["layers"].get("roots", {})
        intact = len(unpacked) == 3 and all(layer["there"] and layer["files"] for layer in unpacked)
        self._element("deleted_word", 3, part3, same(answer.get("word"), d.draft_word), tr("the word of the deleted file"))
        self._element("unpacked", 3, part3, intact, tr("each layer in its directory, in the right order"))
        self._element("whiteout", 2, part3, len(unpacked) == 3 and all(layer["there"] and layer["deletions"] and not layer["marks"]
                                                                       for layer in unpacked),
                      tr("the deletion as overlayfs wants it"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Two containers on one image"),
            hash="6950ad337d92165b",
            description=tr("""
Section @@ref:layers@@. On `layers`, two containers will use the image of the question before. With overlayfs, make the root of each one,
mounted now **and at each boot** (`/etc/fstab`):

| container | root | its changes | work directory |
|-----------|------|-------------|----------------|
| `{a}` | `/srv/roots/{a}` | `/srv/changes/{a}` | `/srv/work/{a}` |
| `{b}` | `/srv/roots/{b}` | `/srv/changes/{b}` | `/srv/work/{b}` |

Then change the page `/www/index.html` of `{a}` alone: its text becomes

```
{page}
```

`{b}` keeps the page of the image, and the three directories of the layers do not change.
""").format(a=d.root_a, b=d.root_b, page=d.new_page)
            + hint(tr("""
**Hint 1.** Section @@ref:layers@@: the command `mount` with its three options, and at the end the form of the line of `/etc/fstab`.
"""))
            + hint(tr("""
**Hint 2.**

- The page says `under construction`: the layers are in the wrong order. The highest one comes first in `lowerdir`.
- `special device overlay does not exist`: one of the directories is missing, `dmesg | tail -n 1` says which.
- Change the page **through the root** of `{a}`, never in a directory of a layer; then look at what `/srv/changes/{a}` holds.
- To prove the lines of `/etc/fstab`: `umount` both roots, then `mount -a`.
""").format(a=d.root_a), level=2)
            + hint(tr("""
**Hint 3.** After the six `mkdir -p`, in `/etc/fstab`:

```
{line}```

the same line for `{b}`, then `mount -a`, and `echo '{page}' > /srv/roots/{a}/www/index.html`.
""").format(line=fstab_line(d.root_a), a=d.root_a, b=d.root_b, page=d.new_page), level=3)
            + instructor(tr("""
**Solution.** With the layers of the question before:

```
{commands}```

`/srv/changes/{a}` now holds a whole copy of the page, and nothing else.
""").format(commands=mount_roots(d), a=d.root_a)),
        )
        both = [roots.get(path, {}) for path in (root_a, root_b)]
        overlaid = all(root.get("type") == "overlay" and root["lower"] == directories[::-1] for root in both)
        apart = [root.get("upper") for root in both] == [f"/srv/changes/{name}" for name in (d.root_a, d.root_b)]
        shown = [root.get("files", {}).get(PAGE) or "" for root in both]
        self._element("two_roots", 4, part3, overlaid and apart, tr("two roots on the same layers, each with its own changes"))
        self._element("roots_at_boot", 2, part3, all(any(kind == "overlay" and "lowerdir=" in options for kind, options in
                                                         root.get("fstab", ())) for root in both), tr("both mounted at each boot"))
        self._element("one_page_changed", 3, part3, overlaid and intact and [text.strip() for text in shown] == [d.new_page, d.page]
                      and all(root["files"].get(draft) is None for root in both), tr("one page changed, the image as it was"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - The network"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Two boxes on a bridge, and a published port"),
            hash="a1a9ab997b43be21",
            description=tr("""
Section @@ref:net@@. On `bridge`, the boxes `{a}` and `{b}` are network namespaces with these names. Their program is given: the units
`page@{a}` and `page@{b}` start a web page on port 80 of each one, as soon as the network is there.

Write the program `/srv/boxes/network`, which makes this network:

| | |
|--|--|
| network of the boxes | `{net}` |
| bridge of the machine | `{bridge}`, address `{gateway}` |
| `eth0` of `{a}` | `{ip_a}` |
| `eth0` of `{b}` | `{ip_b}` |

1. The two boxes and the machine reach each other.
2. **Way out**: both boxes read the page `http://client/`. `client` ({client}) knows nothing of the network of the boxes, so it must see the
   address of `bridge`.
3. **Published port**: port **{port}** of `bridge` ({host}) leads to the page of `{a}`, which sees the **real address** of each client.

The given unit `box-net` runs your program: `systemctl enable --now box-net`. Before each start it removes every named network namespace,
bridge, veth and nftables rule, so your program always begins with nothing. A page prints the name of its box and the address of its client.
""").format(a=d.net_a, b=d.net_b, net=d.nets.boxes, bridge=d.bridge_name, gateway=d.ips.gateway, ip_a=d.ips.box_a, ip_b=d.ips.box_b,
            client=d.ips.client.ip, port=d.port, host=d.ips.bridge.ip)
            + hint(tr("""
**Hint 1.** Section @@ref:net@@ has everything, in order: the namespace, the cable, the bridge, then the paragraph on the way out and on the
published port. Do one box by hand, then write the program.
"""))
            + hint(tr("""
**Hint 2.**

- Inside each box: the address, `lo` and `eth0` up, the default route by the address of the bridge.
- `ip netns exec {a} ping -c 1 {gw}` first, then the other box, then `ip netns exec {a} curl http://{client}/`.
- A box reaches `bridge` but not `client`: `net.ipv4.ip_forward`, or the address translation.
- The page of `{a}`, asked from `client`, prints the address of the bridge as its client: the `masquerade` has no condition.
- The published port cannot be tested from `bridge` itself (`prerouting` sees what comes in): use `client`,
  `curl http://{host}:{port}/`.
""").format(a=d.net_a, gw=d.ips.gateway.ip, client=d.ips.client.ip, host=d.ips.bridge.ip, port=d.port), level=2)
            + hint(tr("""
**Hint 3.** For the box `{a}`, once the bridge `{bridge}` has its address and is up:

```
ip netns add {a}
ip link add v-{a} type veth peer name eth0 netns {a}
ip link set v-{a} master {bridge} up
ip -n {a} addr add {ip_a} dev eth0
ip -n {a} link set lo up
ip -n {a} link set eth0 up
ip -n {a} route add default via {gw}
```

The same for `{b}`, `sysctl -w net.ipv4.ip_forward=1`, and the two rules, given to `nft -f` in the table of section @@ref:net@@:

```
iifname "eth0" tcp dport {port} dnat to {a_only}:80
ip saddr {net} oifname "eth0" masquerade
```
""").format(a=d.net_a, b=d.net_b, bridge=d.bridge_name, ip_a=d.ips.box_a, a_only=d.ips.box_a.ip, gw=d.ips.gateway.ip, port=d.port,
            net=d.nets.boxes), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/boxes/network`:

```
{script}```

then:

```
chmod +x /srv/boxes/network
systemctl enable --now box-net
```
""").format(script=network_script(d))),
        )
        asked = network.get("boxes", {})

        def page(box: str, where: str) -> dict:
            return asked.get(box, {}).get("pages", {}).get(pages[where]) or {}

        plugged = (network.get("bridge") and network.get("ports", 0) >= 2 and str(d.ips.gateway) in network.get("addresses", ())
                   and all(asked.get(box, {}).get("addresses") == [str(address)]
                           for box, address in ((d.net_a, d.ips.box_a), (d.net_b, d.ips.box_b))))
        out = [page(box, "client") for box in (d.net_a, d.net_b)]
        self._element("bridge", 3, part4, plugged, tr("the bridge, the two boxes and their addresses"))
        self._element("between_boxes", 3, part4, page(d.net_a, "b").get("box") == d.net_b and page(d.net_b, "a").get("box") == d.net_a,
                      tr("each box reads the page of the other one"))
        self._element("way_out", 5, part4, all(seen.get("server") == "client" and seen.get("client_ip") == str(d.ips.bridge.ip)
                                               for seen in out), tr("both boxes reach client, which sees the address of bridge"))
        self._element("published_port", 5, part4, published.get("box") == d.net_a, tr("the published port leads to the box"))
        self._element("real_client", 4, part4, published.get("box") == d.net_a and published.get("client") == str(d.ips.probe.ip),
                      tr("the box sees the real address of the client"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Limits"))
        kills = {"kills": str(d.killed)}
        answer = self.question_form(
            section=self.section(0),
            title=tr("What happened last night"),
            hash="f82584543d2c5dab",
            description=tr("""
Section @@ref:cgroup@@. On `limits`, the {batch} of the night has run in the control group `/sys/fs/cgroup/{batch}`, with a limit on its
memory: some of its jobs ended early. The processes are gone, the group is still there with its counters.
""").format(batch=d.batch)
            + hint(tr("""
**Hint 1.** The table of section @@ref:cgroup@@ says which file tells what happened.
"""))
            + hint(tr("""
**Hint 2.** In this file, `max` counts the times the limit was met: the kernel first tries to free some memory. A killed process is
another line.
"""), level=2)
            + hint(tr("""
**Hint 3.** `cat /sys/fs/cgroup/{batch}/memory.events`, the line of the killed processes.
""").format(batch=d.batch), level=3)
            + instructor(tr("""
**Solution.** `grep oom_kill /sys/fs/cgroup/{batch}/memory.events`: {killed} processes were killed.
""").format(batch=d.batch, killed=d.killed))
            + tr("""
**The night.**

- number of processes killed for lack of memory: @@{kills:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** A line of the file `memory.events` of the group.
""")),
            cheat_answers={"final": kills, "solve_part5": kills},
        )
        self._element("kills", 3, part5, same(answer.get("kills"), str(d.killed)), tr("the number of processes killed"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A box with limits"),
            hash="45a1554b5282e5b7",
            description=tr("""
Section @@ref:cgroup@@. On `limits`, write the box `{name}`. Here it shares everything with the host, but its program, `sleep infinity`, runs
in the control group `/sys/fs/cgroup/boxes/{name}`, which your `start` file makes itself, with these limits:

- memory: **{memory} MiB**, and no swap;
- processes: **{processes}** at most;
- processor: **{cpu} %** of one processor;
- a cgroup namespace of its own, in which this group is the root: `/proc/<pid>/cgroup`, read from inside, says `0::/`.
""").format(name=d.box5, memory=d.memory, processes=d.processes, cpu=d.cpu)
            + hint(tr("""
**Hint 1.** The table and the two rules of section @@ref:cgroup@@; its last line gives the order of the last two steps.
"""))
            + hint(tr("""
**Hint 2.**

- No `memory.max` in the new directory (`Permission denied` when it is written): the parent, `/sys/fs/cgroup/boxes`, gives nothing yet.
- `$$` is the number of the shell that runs `start`: once this shell is in the group, so is what it becomes with `exec`.
- `0::/../../system.slice/...` read from inside: the namespace was made before the move.
- At the second start the directories are already there: `mkdir -p`.
- To test the memory: from another shell, `echo $$` into the `cgroup.procs` of the group, then `tail /dev/zero`: `Killed`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `/sys/fs/cgroup`, once the directory `boxes/{name}` is made:

```
echo "+memory +pids +cpu" > boxes/cgroup.subtree_control
echo {memory}M > boxes/{name}/memory.max
echo 0 > boxes/{name}/memory.swap.max
echo {processes} > boxes/{name}/pids.max
echo "{quota} 100000" > boxes/{name}/cpu.max
echo $$ > boxes/{name}/cgroup.procs
exec unshare --cgroup sleep infinity
```
""").format(name=d.box5, memory=d.memory, processes=d.processes, quota=d.cpu * 1000), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""").format(name=d.box5, start=start_limits(d))),
        )
        running = limited.runs()
        self._element("control_group", 3, part5, running and limited.cgroup == f"/boxes/{d.box5}", tr("the box is in its control group"))
        self._element("memory_limit", 3, part5, running and limited.limit("memory.max") == str(d.memory * MIB)
                      and limited.limit("memory.swap.max") == "0", tr("the limit of memory, without swap"))
        self._element("process_limit", 3, part5, running and limited.limit("pids.max") == str(d.processes), tr("the limit of processes"))
        self._element("cpu_limit", 3, part5, running and limited.cpu_percent == d.cpu, tr("the limit of processor time"))
        self._element("cgroup_seen", 2, part5, running and limited.own("cgroup") and limited.cgroup != "/" and limited.cgroup_seen == "/",
                      tr("the box sees its group as the root"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Rights"))
        duties = {
            "net_bind_service": tr("- it answers on port 443;\n"),
            "chown": tr("- it gives each file it receives to its new owner;\n"),
            "kill": tr("- it stops the programs of the users who have used up their time;\n"),
            "net_raw": tr("- it sends its own echo requests (as `ping` does) to its neighbours;\n"),
            "sys_time": tr("- it sets the clock of the machine;\n"),
            "sys_nice": tr("- it gives urgent programs a higher priority;\n"),
            "sys_boot": tr("- it restarts the machine on Sunday night;\n"),
            "sys_chroot": tr("- it shuts each visitor in a directory with `chroot`;\n"),
        }
        work = no_tr("\n")
        for duty in d.duties:
            work = work + duties[duty]
        excess = {"capability": f"cap_{d.excess}"}
        answer = self.question_form(
            section=self.section(0),
            title=tr("One right too many"),
            hash="7cdba31d3f9c0168",
            description=tr("""
Section @@ref:rights@@. On `rights`, the service `{service}` runs as root, with a few capabilities only (unit `box@{service}`). According to
its manual, it needs them for this work:
""").format(service=d.service)
            + work
            + tr("""
It has one capability that none of these lines explains.
""")
            + hint(tr("""
**Hint 1.** The paragraph *Capabilities* of section @@ref:rights@@: where the mask of a process is, and the command that reads it.
`man 7 capabilities` says what each one allows.
"""))
            + hint(tr("""
**Hint 2.** `pgrep {service}` gives the process number. Decode the line `CapEff` of its `status`, then cross out one capability per line of the
manual; the one that is left is the answer.
""").format(service=d.service), level=2)
            + hint(tr("""
**Hint 3.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` prints five names; four of them are explained.
""").format(service=d.service), level=3)
            + instructor(tr("""
**Solution.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` prints {names}. The one in excess is
`cap_{excess}`.
""").format(service=d.service, names=", ".join(f"`cap_{name}`" for name in d.service_capabilities), excess=d.excess))
            + tr("""
**The right to take away.**

- the capability in excess (a name such as `cap_syslog`): @@{capability:[A-Za-z_]+}@@
""")
            + hint(tr("""
**Hint 1.** It is one of the five names that `capsh` decodes.
""")),
            cheat_answers={"final": excess, "solve_part6": excess},
        )
        self._element("excess", 3, part6, boxes.capability(answer.get("capability")) == d.excess, tr("the capability in excess"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A box whose root is nobody on the host"),
            hash="9989bafc280c7399",
            description=tr("""
Section @@ref:rights@@, the paragraph *User namespace*. On `rights`, write the box `{name}`, whose tree is given in
`/srv/boxes/{name}/root`.

- It has a user namespace: its users and groups 0 to 65535 are the users and groups of the host from **{first}** on.
- `sleep infinity` runs there as **root of the box**.
- Its tree belongs to these users, each owner shifted: the files of root to root of the box, and those of the user 1000
  (`/home/keeper`) to the user 1000 of the box.

`pivot_root` is not asked here: `unshare --root=<directory>` (a `chroot`) is enough.
""").format(name=d.user_box, first=d.first_user)
            + hint(tr("""
**Hint 1.** Section @@ref:rights@@ has the command with its four options for the users, the rule for the files, and the option of `chown`
that changes the files of one owner only.
"""))
            + hint(tr("""
**Hint 2.**

- First the files, then the box. Shift the user 1000 **before** root: `chown -R` on all the tree would mix them.
- `ps -o uid,args -C sleep` on the host shows the number of root of the box; `cat /proc/PID/uid_map` the table.
- Without `--setuid 0 --setgid 0`, the program runs as a user the table does not know.
- `chown -R` done twice shifts nothing more: `--from` no longer finds these owners.
"""), level=2)
            + hint(tr("""
**Hint 3.** The tree, then the last line of `start`:

```
{chown}```

```
exec unshare --user --map-users=0:{first}:65536 --map-groups=0:{first}:65536 --setuid 0 --setgid 0 --fork \\
    --root=/srv/boxes/{name}/root sleep infinity
```
""").format(chown=shift_owners(d), first=d.first_user, name=d.user_box), level=3)
            + instructor(tr("""
**Solution.** The tree:

```
{chown}```

The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

The PID namespace and `--mount-proc` are not asked: they only make `ps` right inside.
""").format(chown=shift_owners(d), name=d.user_box, start=start_user_box(d))),
        )
        user_box = boxes.Box(rights["boxes"].get(d.user_box))
        owners, first = rights["owners"], [d.first_user] * 2
        user = [d.first_user + 1000] * 2
        self._element("user_range", 4, part6, user_box.runs() and user_box.maps(d.first_user) and user_box.found.get("uid") == d.first_user,
                      tr("root of the box is an ordinary user of the host"))
        self._element("shifted_tree", 3, part6, bool(owners) and all(met in (first, user) for met in owners["met"])
                      and owners["files"] == {"/etc": first, USER_FILE: user}, tr("the owners of its tree are shifted"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A box with three capabilities"),
            hash="13b3cb48f26d51fc",
            description=tr("""
Section @@ref:rights@@. On `rights`, write the box `{name}`. It shares everything with the host and its program, `sleep infinity`, is root,
but with these capabilities **and no other**, neither now nor later:

{names}

In addition, no program it starts can ever get more rights than itself (`no_new_privs`).
""").format(name=d.cap_box, names="\n".join(f"- `CAP_{name.upper()}`" for name in d.cap_names))
            + hint(tr("""
**Hint 1.** Section @@ref:rights@@: *Capabilities* for the command `setpriv` and the set to reduce, *no_new_privs* for the mark.
"""))
            + hint(tr("""
**Hint 2.**

- `setpriv` writes the names without `cap_`, each one after a `+`, separated by commas, after `-all`.
- `grep -E 'Cap|NoNew' /proc/PID/status` for the process of the box, then `capsh --decode` on `CapBnd` and on `CapEff`: the two masks are the
  same.
- `setpriv: unknown capability`: the name is mistyped, or still has its `cap_`.
"""), level=2)
            + hint(tr("""
**Hint 3.** `setpriv --bounding-set=-all,{kept} --inh-caps=-all --no-new-privs <program>`
""").format(kept=",".join(f"+{name}" for name in d.cap_names)), level=3)
            + instructor(tr("""
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""").format(name=d.cap_box, start=start_cap_box(d))),
        )
        cap_box = boxes.Box(rights["boxes"].get(d.cap_box))
        self._element("capabilities", 4, part6, cap_box.runs() and cap_box.limited_to(d.cap_names), tr("exactly the capabilities asked"))
        self._element("no_new_privs", 3, part6, cap_box.runs() and cap_box.no_new_privs, tr("no new privileges, ever"))

        # =====================================================================
        # Part 7
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 - Three containers to repair"))
        for number, fault in enumerate(d.tickets, 1):
            self._ticket_question(d, fault)
            self._element(f"ticket_{number}", 5, part7, self._repaired(d, fault, boxes.Box(tickets.get(d.ticket_boxes[fault]))),
                          TICKET_ELEMENTS[fault]())

        # =====================================================================
        # Bonuses
        # =====================================================================
        self._bonuses(d, spaces["mini"], layers["archive"], boxes.Box(rights["boxes"].get(d.crun_box)), rights["calls"])

    # ---------------------------------------------------------------------
    # the tickets
    # ---------------------------------------------------------------------

    def _ticket_question(self, d, fault: str):
        name = d.ticket_boxes[fault]
        given = tr("""
The container `{name}` is on `tickets`. It is started by its unit `box@{name}` from its settings, `/srv/boxes/{name}/box.json`: this is
the only file to change. Everything else it does, or is not allowed to do, stays as it is.
""").format(name=name)
        solution = instructor(tr("""
**Solution.**

```
{commands}```
""").format(commands=fix_ticket(d, fault)))
        if fault == PROC:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: it sees all the processes of the machine"),
                hash="b8e951eb5f3fe84c",
                description=tr("""
Sections @@ref:ns@@ and @@ref:root@@. *"In `{name}`, `ps` lists every program of the machine, with its arguments. A container should see its
own processes only."*
""").format(name=name) + given
                + hint(tr("""
**Hint 1.** Section @@ref:ns@@, the paragraph on `/proc`: what does `ps` read, and which processes does it show?
"""))
                + hint(tr("""
**Hint 2.** `ls -l /proc/PID/ns/pid` shows that the container does have a PID namespace. Look at the mount of `/proc` in
`/proc/PID/mountinfo` and in the settings: where does it come from?
"""), level=2)
                + hint(tr("""
**Hint 3.** In the settings, `/proc` is the one of the host (`bind`). It must be a new one, of the type `proc`, with a `target` and no
`source`. Then `systemctl restart box@{name}`.
""").format(name=name), level=3)
                + solution + instructor(tr("""
The `/proc` of the host was mounted in the container: it shows the PID namespace of the host, whoever reads it.
""")))
        elif fault == ORDER:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: it shows the old release"),
                hash="02a3893b3bd49116",
                description=tr("""
Section @@ref:layers@@. *"The last layer of the image has the page of release {new}, but `/www/index.html` in `{name}` still says release
{old}."*
""").format(name=name, new=d.new_release, old=d.old_release) + given
                + hint(tr("""
**Hint 1.** Section @@ref:layers@@: when two layers have the same file, which one is seen?
"""))
                + hint(tr("""
**Hint 2.** Look at the page in each directory of `/srv/image`, then at the list `layers` of the settings: it goes from the **lowest** to the
highest, as in `manifest.json`. `/proc/PID/root/www/index.html` is the page that the container sees.
"""), level=2)
                + hint(tr("""
**Hint 3.** The layers in the order `1`, `2`, `3`; then `systemctl restart box@{name}`.
""").format(name=name), level=3)
                + solution + instructor(tr("""
The layer `2`, with the old page, was above the layer `3`.
""")))
        elif fault == GATEWAY:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: it reaches nothing beyond the machine"),
                hash="fce6f3f9c3bd092a",
                description=tr("""
Section @@ref:net@@. *"`{name}` answers when `tickets` calls it, but it cannot read `http://{client}/`, the page of `client`. `client` knows the
way back."*
""").format(name=name, client=d.ips.client.ip) + given
                + tr("""
This container is connected to the machine by a cable alone, without a bridge and without address translation.
""")
                + hint(tr("""
**Hint 1.** Section @@ref:net@@: what a container needs to leave its own network. `nsenter -t PID -n <command>` runs a command in its network
namespace only.
"""))
                + hint(tr("""
**Hint 2.** `nsenter -t PID -n ip route` shows the way out, and `ip neigh` in the same place who answers. Which address does `tickets` have at the
other end of the cable (`ip addr show to-{name}`)?
""").format(name=name), level=2)
                + hint(tr("""
**Hint 3.** The gateway must be the address of `tickets` on the cable, `{gateway}`: `gateway` in the settings, then
`systemctl restart box@{name}`.
""").format(name=name, gateway=d.ips.cable_host.ip), level=3)
                + solution + instructor(tr("""
The default route led to {nobody}, an address that nobody has.
""").format(nobody=d.ips.nobody.ip)))
        elif fault == SMALL:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: it does not stay up"),
                hash="56d4cfb37845fe37",
                description=tr("""
Section @@ref:cgroup@@. *"`{name}` ends as soon as it is started. All it has to do is to fill a table of {table} MiB in `/dev/shm`, and it has a right
to {memory} MiB of memory."*
""").format(name=name, table=d.table, memory=d.ticket_memory) + given
                + hint(tr("""
**Hint 1.** Section @@ref:cgroup@@: what happens to a process above a limit, and which file counts it. The control group of the container is
`/sys/fs/cgroup/{name}`.
""").format(name=name))
                + hint(tr("""
**Hint 2.** `dmesg | tail` tells which process was killed, and why. Compare `memory.max` with the {memory} MiB, in the same unit:
1 MiB = 1048576 bytes. A file of `/dev/shm` is memory.
""").format(memory=d.ticket_memory), level=2)
                + hint(tr("""
**Hint 3.** {memory} MiB are {right} bytes: `memory` in the settings, then `systemctl restart box@{name}`.
""").format(name=name, memory=d.ticket_memory, right=d.ticket_memory * MIB), level=3)
                + solution + instructor(tr("""
A digit was missing at the end of the limit.
""")))
        else:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: it is root, and it is refused"),
                hash="ab108bbf20a049fe",
                description=tr("""
Section @@ref:rights@@. *"When it starts, `{name}` gives the letter `{letter}` to the user 1000. It is root in there, and yet the letter still
belongs to root."*
""").format(name=name, letter=LETTER) + given
                + hint(tr("""
**Hint 1.** The journal of the unit has the message of the command that failed. Section @@ref:rights@@ says what root is without its
capabilities.
"""))
                + hint(tr("""
**Hint 2.** `Operation not permitted` from `chown`: decode `CapBnd` of the process of the container. Add what is missing, **nothing more**; the names
in the settings are without `cap_`.
"""), level=2)
                + hint(tr("""
**Hint 3.** `"chown"` in the list `capabilities` of the settings, then `systemctl restart box@{name}`.
""").format(name=name), level=3)
                + solution + instructor(tr("""
Changing the owner of a file needs `CAP_CHOWN`, for root too.
""")))

    # ---------------------------------------------------------------------
    # the bonuses
    # ---------------------------------------------------------------------

    def _bonuses(self, d, mini: dict, archived: dict, crun_box: boxes.Box, calls: dict):
        engine = self.add_grade_part(no_tr("bonus_engine"), tr("Bonus - A small engine"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: mini run"),
            hash="72362a9d8f72e840",
            description=tr("""
On `spaces`, write the program `/usr/local/bin/mini`, a container engine in a few lines:

```
mini run <image.tar> <command> [argument...]
```

- it unpacks the image (an archive as in section @@ref:layers@@: any number of layers, with whiteouts) in a new directory;
- it runs the command in a container on this root, by `pivot_root`: namespaces of its own, the command as process 1, its own `/proc`, nothing
  of the host left;
- it prints what the command prints and ends with **its exit status**;
- it leaves nothing behind: no directory, no mount.

To try it: `/usr/local/share/sre-docker-images/` has archives, `alpine_3.24.tar` for instance. The evaluation runs `mini` on an image of its own.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:layers@@ (the archive) and @@ref:root@@ (the root), one after the other. A single directory is enough here, without
overlayfs: unpack the layers over each other, the lowest first.
"""))
            + hint(tr("""
**Hint 2.**

- For each layer, **before** unpacking it: every `<dir>/.wh.<name>` of `tar -tf` means `rm -rf <dir>/<name>` in the root. Then
  `tar -x --exclude='.wh.*'`.
- To give the command to the inner shell: `unshare ... bash -ec '... exec "$@"' <root> "$@"`; the first word after the script is `$0` there.
- `trap 'rm -rf "$work"' EXIT` removes the directory whatever happens; the mounts went away with their namespace.
- With `set -e`, a command that fails ends `mini` at once: `|| status=$?`, then `exit $status`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The loop over the layers, with `$work/image` for the unpacked archive and `$work/root` for the root:

```
for blob in $(jq -r '.[0].Layers[]' "$work/image/manifest.json"); do
    tar -tf "$work/image/$blob" | sed -n 's|\\.wh\\.\\([^/]*\\)$|\\1|p' | while read -r gone; do
        rm -rf "$work/root/$gone"
    done
    tar -xf "$work/image/$blob" -C "$work/root" --exclude='.wh.*'
done
```

then the commands of section @@ref:root@@ on `$work/root`, in `unshare --uts --ipc --pid --mount --fork`.
"""), level=3)
            + instructor(tr("""
**Solution.** The file `/usr/local/bin/mini`, with `chmod +x`:

```
{program}```
""").format(program=MINI_PROGRAM)),
        )
        self._element("mini_layers", 2, engine, mini.get("order"), tr("the layers in their order"), bonus=True)
        self._element("mini_deleted", 2, engine, mini.get("deleted"), tr("the deleted files are gone"), bonus=True)
        self._element("mini_isolated", 2, engine, mini.get("isolated"), tr("the command alone, without the files of the host"), bonus=True)
        self._element("mini_status", 2, engine, mini.get("status") and mini.get("clean"), tr("the exit status, and nothing left behind"),
                      bonus=True)

        layer = self.add_grade_part(no_tr("bonus_layer"), tr("Bonus - A new layer"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: the changes of a container as a layer"),
            hash="7694ad3507cfcb45",
            description=tr("""
Section @@ref:layers@@. On `layers`, `/srv/commit/{name}` is the directory of the changes (`upperdir`) of a container that has ended: files added,
changed and deleted. Do the work of `docker commit`: write the archive `/srv/commit/layer.tar`, a layer with all these changes, that could be put
on top of an image. The directory of the changes stays as it is.
""").format(name=d.commit)
            + hint(tr("""
**Hint 1.** Section @@ref:layers@@: the two forms of a deleted file, the one of overlayfs and the one of an archive.
"""))
            + hint(tr("""
**Hint 2.** Work on a copy (`cp -a`). `find . -type c` lists the devices; each one becomes an empty file `.wh.<name>` in the same directory. The paths of
the archive start at the root of the container (`etc/...`): make it from inside the directory, and read it again with `tar -tvf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In the copy, for the first deleted file:

```
rm {gone}
touch {mark}
```

the same for each device, then `tar -cf /srv/commit/layer.tar .`
""").format(gone=commit_deleted(d)[0], mark=boxes.whiteout(commit_deleted(d)[0])), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}```
""").format(commands=commit_layer(d))),
        )
        no_device = bool(archived) and "c" not in archived.values()
        self._element("layer_changes", 2, layer, all(archived.get(path) == f"f {text}" for path, text in commit_files(d).items()),
                      tr("the files added and changed"), bonus=True)
        self._element("layer_deletions", 2, layer, no_device and all(archived.get(boxes.whiteout(path)) == "f " for path in commit_deleted(d)),
                      tr("the files deleted, as an archive says it"), bonus=True)

        bundle = self.add_grade_part(no_tr("bonus_crun"), tr("Bonus - The standard form"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a bundle for crun"),
            hash="79de6dd59801c427",
            description=tr("""
Section @@ref:oci@@. On `rights`, `/srv/boxes/{name}/rootfs` holds a tree. Make a bundle of `/srv/boxes/{name}`, and write the `start` file that
gives it to `crun`. The box `{name}`, started by its unit as the others, has:

- `sleep infinity` as its program, the given tree as its root;
- the host name `{host}`;
- a memory limit of **{memory} MiB**, set by `crun`.
""").format(name=d.crun_box, host=d.crun_host, memory=d.crun_memory)
            + hint(tr("""
**Hint 1.** Section @@ref:oci@@: the command that writes a first `config.json`, and the table of what to change there.
"""))
            + hint(tr("""
**Hint 2.**

- `terminal` must be `false`: a unit has no terminal.
- `memory.limit` is in bytes, and `resources` already has a list `devices`: keep it.
- `container ... already exists` at the second start: `start` first removes the old record, whether there is one or not.
- The unit starts in the directory of the box: `crun run <name>` finds the bundle there.
- Check the file with `jq . config.json`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `config.json`, made by `crun spec`: `args` is `["sleep", "infinity"]`, `terminal` is `false`, `hostname` is `"{host}"`, and in
`linux.resources`:

```
"memory": {{"limit": {limit}}}
```

The file `start`:

```
{start}```
""").format(host=d.crun_host, limit=d.crun_memory * MIB, start=start_bundle(d)), level=3)
            + instructor(tr("""
**Solution.** The bundle:

```
{commands}```

The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""").format(name=d.crun_box, commands=make_bundle(d), start=start_bundle(d))),
        )
        started = crun_box.runs() and crun_box.own("uts", "ipc", "pid", "mnt") and crun_box.file(MARK).strip() == d.crun_mark
        self._element("bundle_runs", 2, bundle, started, tr("the program runs on the given tree"), bonus=True)
        self._element("bundle_host_name", 2, bundle, started and crun_box.hostname == d.crun_host, tr("its host name"), bonus=True)
        self._element("bundle_memory", 2, bundle, started and crun_box.limit("memory.max") == str(d.crun_memory * MIB),
                      tr("its memory limit"), bonus=True)

        seccomp = self.add_grade_part(no_tr("bonus_seccomp"), tr("Bonus - A filter on system calls"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: one system call refused"),
            hash="0044a5b621f394b4",
            description=tr("""
Section @@ref:oci@@. This bonus **needs the one before**: the bundle of the box `{name}` on `rights`.

Add a seccomp filter to its `config.json`: in this container, the command `{command}` fails with *Operation not permitted*, even for root and in a
directory that may be written (`/dev/shm`). Everything else still works.
""").format(name=d.crun_box, command=CALL_COMMANDS[d.refused_call])
            + hint(tr("""
**Hint 1.** The end of section @@ref:oci@@ shows a filter with its place in the file, and says why one name is seldom enough.
"""))
            + hint(tr("""
**Hint 2.**

- The filter goes into the object `linux`, beside `resources`.
- The manual pages of section 2 of `{command}` name the calls: the command asks for {calls}.
- To test: `crun exec {name} sh`, then `cd /dev/shm`.
""").format(name=d.crun_box, command=CALL_COMMANDS[d.refused_call].split()[0],
            calls=" / ".join(f"`{name}`" for name in CALLS[d.refused_call])), level=2)
            + hint(tr("""
**Hint 3.** The line `syscalls` of the filter of section @@ref:oci@@ becomes:

```
"syscalls": [{{"names": [{names}], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}}]
```

then `systemctl restart box@{name}`.
""").format(name=d.crun_box, names=", ".join(f'"{name}"' for name in CALLS[d.refused_call])), level=3)
            + instructor(tr("""
**Solution.**

```
{commands}```
""").format(commands=add_filter(d))),
        )
        refused = started and crun_box.found.get("seccomp") == "2" and calls.get(d.refused_call) is False
        self._element("call_refused", 2, seccomp, refused, tr("the command is refused"), bonus=True)
        self._element("other_calls", 2, seccomp, refused and all(calls.get(name) for name in CALLS if name != d.refused_call),
                      tr("everything else still works"), bonus=True)


#: the grade element of each ticket (a function: a tr() at import time would not see the translations)
TICKET_ELEMENTS = {
    PROC: lambda: tr("the container that saw all the processes"),
    ORDER: lambda: tr("the container that showed the old release"),
    GATEWAY: lambda: tr("the container without a way out"),
    SMALL: lambda: tr("the container that did not stay up"),
    REFUSED: lambda: tr("the container whose root was refused"),
}


_TRANSLATIONS = {'fr': {
    "A container by hand: namespaces, layers, limits, rights": "Un conteneur à la main : espaces de noms, couches, limites, droits",
    "**Contents**\n": """**Sommaire**
""",
    "What a container is": "Ce qu'est un conteneur",
    """

A virtual machine has a kernel of its own. A container has not: it is **a process of the host**, started in such a way that it
sees little and may do little. The kernel knows no object named *container*; it has separate features, and an engine (Docker,
Podman, the runtime of Kubernetes) uses them together:

| what the process must not share | feature of the kernel | commands |
|---------------------------------|-----------------------|----------|
| host name, processes, mounts, network... | **namespaces** | `unshare`, `nsenter`, `lsns`, `ip netns` |
| the files | **a root of its own** | `mount`, `pivot_root` |
| the disk space of the images | **overlayfs** | `mount -t overlay` |
| memory, processor | **control groups** | files of `/sys/fs/cgroup` |
| the rights of root | **capabilities**, user namespace, **seccomp** | `setpriv`, `capsh`, `unshare --user` |

Each feature works without the others. This is also how a container is examined: a container that behaves badly is a process, and
`/proc/<pid>` tells which of these features it uses, and how.
""": """

Une machine virtuelle a son propre noyau. Un conteneur n'en a pas : c'est **un processus de l'hôte**, lancé de telle façon qu'il
voit peu de choses et a peu de droits. Le noyau ne connaît aucun objet nommé *conteneur* ; il a des mécanismes séparés, qu'un moteur
(Docker, Podman, le runtime de Kubernetes) emploie ensemble :

| ce que le processus ne doit pas partager | mécanisme du noyau | commandes |
|------------------------------------------|--------------------|-----------|
| nom d'hôte, processus, montages, réseau... | **espaces de noms** (*namespaces*) | `unshare`, `nsenter`, `lsns`, `ip netns` |
| les fichiers | **une racine à lui** | `mount`, `pivot_root` |
| la place des images sur le disque | **overlayfs** | `mount -t overlay` |
| mémoire, processeur | **groupes de contrôle** | fichiers de `/sys/fs/cgroup` |
| les droits de root | **capacités** (*capabilities*), espace de noms utilisateur, **seccomp** | `setpriv`, `capsh`, `unshare --user` |

Chaque mécanisme fonctionne sans les autres. C'est aussi ainsi qu'on examine un conteneur : un conteneur qui se comporte mal est un
processus, et `/proc/<pid>` dit lesquels de ces mécanismes il emploie, et comment.
""",
    "The boxes of this lab": "Les boîtes de ce TP",
    """

Here a container made by hand is called a **box**. Its commands are in the file `/srv/boxes/<name>/start`, and the given systemd
unit `box@<name>` runs this file:

- `systemctl enable --now box@demo` starts the box `demo`, now and at each boot; `systemctl restart box@demo` after each change;
- `systemctl status box@demo` and `journalctl -u box@demo` show what went wrong;
- stopping the unit kills all the processes of the box.

The file is a program: a first line `#!/bin/sh` and `chmod +x`. The box lives as long as this program, so its last command must
**stay**, and takes the place of the shell with `exec`:

```
#!/bin/sh
exec unshare --uts sleep infinity
```

`sleep infinity` stands for the service that a real container would run. Try the commands one by one in a terminal first; write
the file afterwards.
""": """

Ici, un conteneur fait à la main s'appelle une **boîte** (*box*). Ses commandes sont dans le fichier `/srv/boxes/<nom>/start`, et l'unité
systemd fournie `box@<nom>` exécute ce fichier :

- `systemctl enable --now box@demo` démarre la boîte `demo`, maintenant et à chaque démarrage ; `systemctl restart box@demo` après chaque
  modification ;
- `systemctl status box@demo` et `journalctl -u box@demo` montrent ce qui n'a pas marché ;
- arrêter l'unité tue tous les processus de la boîte.

Le fichier est un programme : une première ligne `#!/bin/sh` et `chmod +x`. La boîte vit aussi longtemps que ce programme : sa dernière
commande doit donc **rester**, et elle prend la place du shell avec `exec` :

```
#!/bin/sh
exec unshare --uts sleep infinity
```

`sleep infinity` tient lieu du service qu'un vrai conteneur ferait tourner. Essayez d'abord les commandes une par une dans un terminal ;
écrivez le fichier ensuite.
""",
    "Namespaces": "Les espaces de noms",
    """

A **namespace** is a separate copy of one kind of names of the kernel. A process belongs to one namespace of each kind, and its
children inherit them.

| namespace | what is separate | option of `unshare` |
|-----------|------------------|---------------------|
| UTS | the host name | `--uts` |
| mount | the list of mounts | `--mount` |
| PID | the process numbers | `--pid --fork` |
| IPC | shared memory, message queues | `--ipc` |
| network | interfaces, addresses, routes, ports, firewall | `--net` |
| user | users, groups and the rights that go with them | `--user` |
| cgroup | the root of the control groups | `--cgroup` |

`unshare <options> <command>` starts a command in new namespaces. `/proc/<pid>/ns/` has one link per kind: two processes with
the same number there share that namespace. `lsns` lists the namespaces of the machine, `lsns -t pid` those of one kind, with
the first process of each.

**Processes.** The process that calls `unshare --pid` does not move itself: only its children are in the new namespace, hence
`--fork`. The first child is **PID 1** there. When it ends, the kernel kills all the others; and it ignores a signal it has no
handler for: `kill` without `-9` does nothing to it from inside.

A process of a container has one number per level. The host sees both: `NSpid` in `/proc/<pid>/status`.

```
$ grep NSpid /proc/4242/status
NSpid:  4242    7
```

**`/proc`.** `ps` and `top` read `/proc`, which shows the PID namespace **it was mounted in**. In a new PID namespace the old
`/proc` still shows the host: it must be mounted again, in a mount namespace of its own. `unshare --mount-proc` does both.

**Several commands inside.** `unshare` starts one command; to prepare something first, give it a shell:

```
unshare --uts sh -c 'hostname demo; exec sleep infinity'
```

Without `exec`, the shell stays and is itself PID 1.

**Entering.** `nsenter -t <pid> -a <command>` runs a command in all the namespaces of a process, `<pid>` being its number on the
host. With one letter in place of `-a`, in one kind only: `-u` (UTS), `-m` (mount), `-p` (PID), `-i` (IPC), `-n` (network), `-C`
(cgroup), `-U` (user). This is what `docker exec` does.
""": """

Un **espace de noms** (*namespace*) est une copie séparée d'une sorte de noms du noyau. Un processus appartient à un espace de noms de
chaque sorte, et ses enfants en héritent.

| espace de noms | ce qui est séparé | option de `unshare` |
|----------------|-------------------|---------------------|
| UTS | le nom d'hôte | `--uts` |
| montage (*mount*) | la liste des montages | `--mount` |
| PID | les numéros des processus | `--pid --fork` |
| IPC | mémoire partagée, files de messages | `--ipc` |
| réseau (*network*) | interfaces, adresses, routes, ports, pare-feu | `--net` |
| utilisateur (*user*) | utilisateurs, groupes et les droits qui vont avec | `--user` |
| cgroup | la racine des groupes de contrôle | `--cgroup` |

`unshare <options> <commande>` lance une commande dans de nouveaux espaces de noms. `/proc/<pid>/ns/` a un lien par sorte : deux
processus qui y ont le même numéro partagent cet espace de noms. `lsns` liste les espaces de noms de la machine, `lsns -t pid` ceux d'une
seule sorte, avec le premier processus de chacun.

**Les processus.** Le processus qui appelle `unshare --pid` ne change pas lui-même d'espace : seuls ses enfants sont dans le nouveau,
d'où `--fork`. Le premier enfant y est le **PID 1**. Quand il se termine, le noyau tue tous les autres ; et il ignore un signal pour
lequel il n'a rien prévu : `kill` sans `-9` ne lui fait rien depuis l'intérieur.

Un processus d'un conteneur a un numéro par niveau. L'hôte voit les deux : `NSpid` dans `/proc/<pid>/status`.

```
$ grep NSpid /proc/4242/status
NSpid:  4242    7
```

**`/proc`.** `ps` et `top` lisent `/proc`, qui montre l'espace de noms PID **dans lequel il a été monté**. Dans un nouvel espace de noms
PID, l'ancien `/proc` montre encore l'hôte : il faut le monter à nouveau, dans un espace de noms de montage à part. `unshare --mount-proc`
fait les deux.

**Plusieurs commandes à l'intérieur.** `unshare` lance une seule commande ; pour préparer quelque chose d'abord, donnez-lui un shell :

```
unshare --uts sh -c 'hostname demo; exec sleep infinity'
```

Sans `exec`, le shell reste et c'est lui le PID 1.

**Entrer.** `nsenter -t <pid> -a <commande>` exécute une commande dans tous les espaces de noms d'un processus, `<pid>` étant son numéro
sur l'hôte. Avec une lettre à la place de `-a`, dans une seule sorte : `-u` (UTS), `-m` (montage), `-p` (PID), `-i` (IPC), `-n` (réseau),
`-C` (cgroup), `-U` (utilisateur). C'est ce que fait `docker exec`.
""",
    "A root of its own": "Une racine à soi",
    """

**`chroot`** changes the directory that a process calls `/`. It is no protection: the mounts of the host are still there, only
the path to them is gone, and root finds another one. `/proc/<pid>/root`, for instance, is the root directory of the process
`<pid>`, seen from anywhere: with a `/proc` of the host at hand, `/proc/1/root` leads back to the root of the host.

**`pivot_root`** is different: it changes the root **mount** of a mount namespace. The old one can then be unmounted, and nothing
leads to the files of the host any more. In a new mount namespace:

1. the new root must be a mount: a directory becomes one when it is mounted on itself, `mount --bind /srv/demo /srv/demo`;
2. `cd /srv/demo`, and mount below it everything the container needs, while the files of the host are still there;
3. `mkdir -p old; pivot_root . old`: the new root is `/`, the old one is in `/old`;
4. `cd /; umount -l /old`: the old one is gone (`-l` because the running shell still uses it).

From step 3 on, the commands are those of the new root: a tree without `umount` cannot do step 4.

What is mounted at step 2:

- **`/proc`**, a new one: `mount -t proc proc proc`;
- **`/dev`**: programs expect `null`, `zero`, `urandom`. The whole `/dev` of the host would give its disks away, so it is a small
  file system in memory (`mount -t tmpfs tmpfs dev`), where the wanted devices are mounted one by one: an empty file
  (`touch dev/null`), then `mount --bind /dev/null dev/null`;
- **volumes**: `mount --bind <directory of the host> <directory of the new root>`, read-only with `-o ro`.

`unshare --mount` makes the mounts **private**: what is mounted inside is not seen outside. `/proc/<pid>/mountinfo` lists the mounts
that a process sees; its 4th column is the part of the file system that is shown, its 5th one the place.
""": """

**`chroot`** change le répertoire qu'un processus appelle `/`. Ce n'est pas une protection : les montages de l'hôte sont toujours là, seul
le chemin qui y mène a disparu, et root en trouve un autre. `/proc/<pid>/root`, par exemple, est le répertoire racine du processus
`<pid>`, vu de n'importe où : avec un `/proc` de l'hôte sous la main, `/proc/1/root` ramène à la racine de l'hôte.

**`pivot_root`** est différent : il change le **montage** racine d'un espace de noms de montage. L'ancien peut alors être démonté, et plus
rien ne mène aux fichiers de l'hôte. Dans un nouvel espace de noms de montage :

1. la nouvelle racine doit être un montage : un répertoire en devient un quand on le monte sur lui-même, `mount --bind /srv/demo /srv/demo` ;
2. `cd /srv/demo`, et montez dessous tout ce dont le conteneur a besoin, tant que les fichiers de l'hôte sont encore là ;
3. `mkdir -p old; pivot_root . old` : la nouvelle racine est `/`, l'ancienne est dans `/old` ;
4. `cd /; umount -l /old` : l'ancienne a disparu (`-l` parce que le shell en cours s'en sert encore).

À partir de l'étape 3, les commandes sont celles de la nouvelle racine : une arborescence sans `umount` ne peut pas faire l'étape 4.

Ce qu'on monte à l'étape 2 :

- **`/proc`**, un nouveau : `mount -t proc proc proc` ;
- **`/dev`** : les programmes s'attendent à trouver `null`, `zero`, `urandom`. Le `/dev` entier de l'hôte livrerait ses disques : c'est donc
  un petit système de fichiers en mémoire (`mount -t tmpfs tmpfs dev`), où l'on monte un par un les périphériques voulus : un fichier vide
  (`touch dev/null`), puis `mount --bind /dev/null dev/null` ;
- les **volumes** : `mount --bind <répertoire de l'hôte> <répertoire de la nouvelle racine>`, en lecture seule avec `-o ro`.

`unshare --mount` rend les montages **privés** : ce qui est monté à l'intérieur ne se voit pas dehors. `/proc/<pid>/mountinfo` liste les
montages que voit un processus ; sa 4e colonne est la partie du système de fichiers qui est montrée, la 5e l'endroit.
""",
    "Images and layers": "Images et couches",
    """

An **image** is a list of **layers**, each one a `tar` archive of the files that one step added or changed. `docker save` puts them
in one archive, which also holds a `manifest.json`:

```
[{"Config": "blobs/sha256/1f0c...", "RepoTags": ["demo:1"],
  "Layers": ["blobs/sha256/77ab...", "blobs/sha256/c21e..."]}]
```

`Layers` goes from the **lowest** to the highest; `jq -r '.[0].Layers[]' manifest.json` prints one per line. The name of a blob is
the SHA-256 of its content.

**Deleting.** A layer cannot remove a file of another layer: it can only say that the file is gone. In the archive this is an
empty file named `.wh.<name>`, a **whiteout**. The deleted file is still in the lower layer, for whoever unpacks it.

**overlayfs** shows several directories as one:

```
mount -t overlay overlay -o lowerdir=/l/high:/l/low,upperdir=/c/demo,workdir=/w/demo /roots/demo
```

- `lowerdir`: the layers, read-only, the **highest first** (the reverse of `manifest.json`);
- `upperdir`: where every change goes. A changed file is first copied there. A second container on the same image needs a directory
  of its own there, and nothing else;
- `workdir`: an empty directory on the same file system as `upperdir`, for overlayfs itself.

overlayfs has another mark for a deleted file: a **character device 0:0** with the name of the file (`mknod <name> c 0 0`). It takes
a file `.wh.<name>` for an ordinary file. An engine converts one form into the other when it unpacks a layer, and back when it makes
one (`docker commit` archives the `upperdir` of a container).

In `/etc/fstab` such a mount is a line like any other: `overlay <place> overlay lowerdir=...,upperdir=...,workdir=... 0 0`.
""": """

Une **image** est une liste de **couches** (*layers*) ; chacune est une archive `tar` des fichiers qu'une étape a ajoutés ou modifiés.
`docker save` les met dans une seule archive, qui contient aussi un `manifest.json` :

```
[{"Config": "blobs/sha256/1f0c...", "RepoTags": ["demo:1"],
  "Layers": ["blobs/sha256/77ab...", "blobs/sha256/c21e..."]}]
```

`Layers` va de la **plus basse** à la plus haute ; `jq -r '.[0].Layers[]' manifest.json` en affiche une par ligne. Le nom d'un blob est le
SHA-256 de son contenu.

**Supprimer.** Une couche ne peut pas enlever un fichier d'une autre couche : elle peut seulement dire que le fichier n'est plus là. Dans
l'archive, c'est un fichier vide nommé `.wh.<nom>`, un **whiteout**. Le fichier supprimé est toujours dans la couche du dessous, pour qui la
déballe.

**overlayfs** montre plusieurs répertoires comme un seul :

```
mount -t overlay overlay -o lowerdir=/l/high:/l/low,upperdir=/c/demo,workdir=/w/demo /roots/demo
```

- `lowerdir` : les couches, en lecture seule, la **plus haute d'abord** (l'inverse de `manifest.json`) ;
- `upperdir` : là où va chaque modification. Un fichier modifié y est d'abord copié. Un second conteneur sur la même image a besoin ici d'un
  répertoire à lui, et de rien d'autre ;
- `workdir` : un répertoire vide sur le même système de fichiers que `upperdir`, pour overlayfs lui-même.

overlayfs a une autre marque pour un fichier supprimé : un **périphérique caractère 0:0** qui porte le nom du fichier (`mknod <nom> c 0 0`).
Pour lui, un fichier `.wh.<nom>` est un fichier ordinaire. Un moteur convertit une forme dans l'autre quand il déballe une couche, et en sens
inverse quand il en fabrique une (`docker commit` archive l'`upperdir` d'un conteneur).

Dans `/etc/fstab`, un tel montage est une ligne comme les autres : `overlay <endroit> overlay lowerdir=...,upperdir=...,workdir=... 0 0`.
""",
    "The network of containers": "Le réseau des conteneurs",
    """

A new network namespace has only a loopback interface, and it is down. `ip netns add demo` makes one with a name (a file of
`/run/netns`), `ip netns exec demo <command>` runs a command in it, `ip -n demo addr` is short for `ip netns exec demo ip addr`.

A **veth** pair is a cable: what enters one end leaves by the other. One end goes into the container, the other one into a
**bridge** of the host, the switch of the containers:

```
ip link add br-demo type bridge
ip addr add 192.0.2.1/24 dev br-demo
ip link set br-demo up
ip link add v-demo type veth peer name eth0 netns demo
ip link set v-demo master br-demo up
```

Then, in the container: its address, both interfaces up (`lo` too), and a default route by the address of the bridge.

**Going out.** The host has to route (`sysctl -w net.ipv4.ip_forward=1`), and as nobody outside knows the network of the
containers, it puts its own address in place of theirs (*masquerade*). **Coming in.** To publish a port, the host changes the
destination of what arrives on it. With nftables:

```
table ip demo {
    chain in {
        type nat hook prerouting priority dstnat;
        iifname "eth0" tcp dport 8080 dnat to 192.0.2.10:80
    }
    chain out {
        type nat hook postrouting priority srcnat;
        ip saddr 192.0.2.0/24 oifname "eth0" masquerade
    }
}
```

A `masquerade` without its conditions also changes the source of the requests that **come in**: the service then sees the
address of the host in place of that of each client, and its logs are worth nothing.
""": """

Un nouvel espace de noms réseau n'a qu'une interface de bouclage, et elle est inactive. `ip netns add demo` en crée un avec un nom (un
fichier de `/run/netns`), `ip netns exec demo <commande>` y exécute une commande, `ip -n demo addr` est l'abrégé de
`ip netns exec demo ip addr`.

Une paire **veth** est un câble : ce qui entre par un bout sort par l'autre. Un bout va dans le conteneur, l'autre dans un **pont**
(*bridge*) de l'hôte, le switch des conteneurs :

```
ip link add br-demo type bridge
ip addr add 192.0.2.1/24 dev br-demo
ip link set br-demo up
ip link add v-demo type veth peer name eth0 netns demo
ip link set v-demo master br-demo up
```

Puis, dans le conteneur : son adresse, les deux interfaces actives (`lo` aussi), et une route par défaut par l'adresse du pont.

**Sortir.** L'hôte doit router (`sysctl -w net.ipv4.ip_forward=1`), et comme personne dehors ne connaît le réseau des conteneurs, il met sa
propre adresse à la place de la leur (*masquerade*). **Entrer.** Pour publier un port, l'hôte change la destination de ce qui arrive dessus.
Avec nftables :

```
table ip demo {
    chain in {
        type nat hook prerouting priority dstnat;
        iifname "eth0" tcp dport 8080 dnat to 192.0.2.10:80
    }
    chain out {
        type nat hook postrouting priority srcnat;
        ip saddr 192.0.2.0/24 oifname "eth0" masquerade
    }
}
```

Un `masquerade` sans ses conditions change aussi la source des requêtes qui **entrent** : le service voit alors l'adresse de l'hôte à la
place de celle de chaque client, et ses journaux ne valent plus rien.
""",
    "Limits: the control groups": "Les limites : les groupes de contrôle",
    """

A **control group** (*cgroup*) is a directory of `/sys/fs/cgroup`. `mkdir` makes one; the kernel fills it with files. Writing a
process number in its `cgroup.procs` moves the process there, and its future children are born there. `/proc/<pid>/cgroup` tells
the group of a process.

| file | meaning |
|------|---------|
| `memory.max` | the most memory the group may use (`100M`); above it, a process is killed |
| `memory.swap.max` | the same for the swap; `0`: none |
| `pids.max` | the most processes and threads |
| `cpu.max` | `<quota> <period>` in microseconds: `50000 100000` = half a processor |
| `memory.events` | what happened: `max` (the limit was met), `oom_kill` (processes killed) |
| `pids.events`, `cpu.stat` | the same for the two others |

Two rules:

- a file such as `cpu.max` exists only when the **parent** gives the controller to its children: `cgroup.subtree_control` of the
  parent must hold `cpu` (`echo "+cpu +memory" > ../cgroup.subtree_control`), and so on up to the root;
- a group that gives controllers to its children holds **no process itself**: `Device or resource busy` otherwise. The processes are
  in the leaves.

On `limits`, the root gives `cpu`, `memory` and `pids` to its children (`cat /sys/fs/cgroup/cgroup.subtree_control`). A directory that
you make gives nothing to its own children until you write it there.

A **cgroup namespace** (`unshare --cgroup`) hides the path: the group in which the process is **at that moment** becomes the root
it sees. Move first, unshare next.
""": """

Un **groupe de contrôle** (*cgroup*) est un répertoire de `/sys/fs/cgroup`. `mkdir` en crée un ; le noyau le remplit de fichiers. Écrire un
numéro de processus dans son `cgroup.procs` y déplace le processus, et ses futurs enfants y naissent. `/proc/<pid>/cgroup` dit le groupe d'un
processus.

| fichier | sens |
|---------|------|
| `memory.max` | la mémoire que le groupe peut utiliser au plus (`100M`) ; au-dessus, un processus est tué |
| `memory.swap.max` | la même chose pour le swap ; `0` : aucun |
| `pids.max` | le plus grand nombre de processus et de threads |
| `cpu.max` | `<quota> <période>` en microsecondes : `50000 100000` = la moitié d'un processeur |
| `memory.events` | ce qui s'est passé : `max` (la limite a été atteinte), `oom_kill` (processus tués) |
| `pids.events`, `cpu.stat` | la même chose pour les deux autres |

Deux règles :

- un fichier comme `cpu.max` n'existe que si le **parent** donne ce contrôleur à ses enfants : le `cgroup.subtree_control` du parent doit
  contenir `cpu` (`echo "+cpu +memory" > ../cgroup.subtree_control`), et ainsi de suite jusqu'à la racine ;
- un groupe qui donne des contrôleurs à ses enfants ne contient **lui-même aucun processus** : sinon, `Device or resource busy`. Les
  processus sont dans les feuilles.

Sur `limits`, la racine donne `cpu`, `memory` et `pids` à ses enfants (`cat /sys/fs/cgroup/cgroup.subtree_control`). Un répertoire que vous
créez ne donne rien à ses propres enfants tant que vous ne l'y avez pas écrit.

Un **espace de noms cgroup** (`unshare --cgroup`) cache le chemin : le groupe où se trouve le processus **à ce moment-là** devient la racine
qu'il voit. Déplacez d'abord, appelez `unshare` ensuite.
""",
    "Rights": "Les droits",
    """

**Capabilities.** The power of root is cut into about forty parts: `CAP_NET_BIND_SERVICE` (ports below 1024), `CAP_CHOWN` (change
the owner of a file), `CAP_KILL` (signal the processes of others), `CAP_SYS_ADMIN` (mounts and much more)... `man 7 capabilities`
describes each one. A process has several sets, masks in `/proc/<pid>/status`:

- `CapEff`: what it may do now;
- `CapBnd`, the bounding set: what it, and the programs it starts, may ever get.

`capsh --decode=<mask>` gives the names. A program started by root receives all of the bounding set: to limit a service, reduce this
one.

```
setpriv --bounding-set=-all,+sys_time,+syslog --inh-caps=-all sleep infinity
```

**`no_new_privs`** (`setpriv --no-new-privs`) is a mark that nothing takes off: no program started from there gets more rights
than its parent, set-user-ID or not.

**User namespace.** A table gives each user of the container a user of the host: `/proc/<pid>/uid_map` holds `<first inside> <first
outside> <count>`. With `0 100000 65536`, root of the container is the user 100000 of the host, a user without any right there; its
user 33 is 100033. Inside, it has every capability, but over the objects of its own namespaces only.

```
unshare --user --map-users=0:100000:65536 --map-groups=0:100000:65536 --setuid 0 --setgid 0 <command>
```

The files follow the same rule: a file of root of the host belongs to `nobody` inside. The tree of such a container must
belong to the mapped users, **each owner shifted**: 0 becomes 100000, 33 becomes 100033. `chown --from=<owner>:<group>` changes only
the files of this owner.

**seccomp** is a filter on the system calls: a call can be refused with an error, whatever the rights of the process.
""": """

**Les capacités** (*capabilities*). Le pouvoir de root est découpé en une quarantaine de morceaux : `CAP_NET_BIND_SERVICE` (les ports
inférieurs à 1024), `CAP_CHOWN` (changer le propriétaire d'un fichier), `CAP_KILL` (envoyer un signal aux processus des autres),
`CAP_SYS_ADMIN` (les montages et bien d'autres choses)... `man 7 capabilities` décrit chacune. Un processus en a plusieurs ensembles, des
masques dans `/proc/<pid>/status` :

- `CapEff` : ce qu'il peut faire maintenant ;
- `CapBnd`, l'ensemble limite (*bounding set*) : ce que lui, et les programmes qu'il lance, pourront obtenir au maximum.

`capsh --decode=<masque>` donne les noms. Un programme lancé par root reçoit tout l'ensemble limite : pour restreindre un service, c'est
celui-là qu'on réduit.

```
setpriv --bounding-set=-all,+sys_time,+syslog --inh-caps=-all sleep infinity
```

**`no_new_privs`** (`setpriv --no-new-privs`) est une marque que rien n'enlève : aucun programme lancé à partir de là n'obtient plus de
droits que son parent, set-user-ID ou non.

**L'espace de noms utilisateur.** Une table donne à chaque utilisateur du conteneur un utilisateur de l'hôte : `/proc/<pid>/uid_map` contient
`<premier dedans> <premier dehors> <nombre>`. Avec `0 100000 65536`, le root du conteneur est l'utilisateur 100000 de l'hôte, qui n'y a aucun
droit ; son utilisateur 33 est 100033. À l'intérieur il a toutes les capacités, mais seulement sur les objets de ses propres espaces de noms.

```
unshare --user --map-users=0:100000:65536 --map-groups=0:100000:65536 --setuid 0 --setgid 0 <commande>
```

Les fichiers suivent la même règle : un fichier du root de l'hôte appartient à `nobody` à l'intérieur. L'arborescence d'un tel conteneur doit
appartenir aux utilisateurs de la table, **chaque propriétaire décalé** : 0 devient 100000, 33 devient 100033.
`chown --from=<propriétaire>:<groupe>` ne change que les fichiers de ce propriétaire.

**seccomp** est un filtre sur les appels système : un appel peut être refusé avec une erreur, quels que soient les droits du processus.
""",
    "The standard form: an OCI bundle": "La forme normalisée : un bundle OCI",
    """

Docker, Podman and Kubernetes do not start the containers themselves: a **runtime** does (`runc`, `crun`), from a directory whose form is
a standard of the *Open Container Initiative*, a **bundle**:

- `rootfs/`, the tree of the container;
- `config.json`, everything the sections above did by hand.

`crun spec` writes a `config.json` to start from; `crun run <name>` in this directory starts the container, `crun list` shows it,
`crun exec <name> <command>` enters it, `crun delete --force <name>` removes it. A runtime keeps a record of each container in
`/run`: one that was killed is still there, and its name is taken until it is deleted.

| in `config.json` | |
|------------------|--|
| `process.args`, `process.terminal` | the command; `false` without a terminal |
| `hostname` | its host name |
| `root.readonly` | the tree cannot be written |
| `linux.resources.memory.limit` | in bytes |
| `linux.seccomp` | the filter |

A filter that allows everything but some calls:

```
"seccomp": {
  "defaultAction": "SCMP_ACT_ALLOW",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [{"names": ["reboot", "swapon"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]
}
```

`errnoRet` 1 is `EPERM`, *Operation not permitted*. Many commands have two or more system calls behind them: the old one and
one whose name ends with `at`.
""": """

Docker, Podman et Kubernetes ne lancent pas eux-mêmes les conteneurs : c'est le travail d'un **runtime** (`runc`, `crun`), à partir d'un
répertoire dont la forme est une norme de l'*Open Container Initiative*, un **bundle** :

- `rootfs/`, l'arborescence du conteneur ;
- `config.json`, tout ce que les sections précédentes ont fait à la main.

`crun spec` écrit un `config.json` de départ ; `crun run <nom>` dans ce répertoire démarre le conteneur, `crun list` le montre,
`crun exec <nom> <commande>` y entre, `crun delete --force <nom>` le supprime. Un runtime garde une trace de chaque conteneur dans `/run` :
un conteneur qui a été tué y est encore, et son nom est pris tant qu'il n'est pas supprimé.

| dans `config.json` | |
|--------------------|--|
| `process.args`, `process.terminal` | la commande ; `false` sans terminal |
| `hostname` | son nom d'hôte |
| `root.readonly` | on ne peut pas écrire dans l'arborescence |
| `linux.resources.memory.limit` | en octets |
| `linux.seccomp` | le filtre |

Un filtre qui autorise tout sauf quelques appels :

```
"seccomp": {
  "defaultAction": "SCMP_ACT_ALLOW",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [{"names": ["reboot", "swapon"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]
}
```

`errnoRet` 1 est `EPERM`, *Operation not permitted*. Beaucoup de commandes ont derrière elles deux appels système ou plus : l'ancien et un
autre dont le nom se termine par `at`.
""",
    "Commands": "Commandes",
    """

| to do | command |
|-------|---------|
| list the containers, whatever made them | `lsns -t pid` |
| the namespaces of a process | `ls -l /proc/PID/ns` |
| enter a container | `nsenter -t PID -a sh` |
| the mounts it sees, its root | `cat /proc/PID/mountinfo`, `ls /proc/PID/root/` |
| its control group and its limits | `cat /proc/PID/cgroup`, `cat /sys/fs/cgroup/GROUP/memory.max` |
| its rights | `grep Cap /proc/PID/status`, `capsh --decode=MASK` |
| its users | `cat /proc/PID/uid_map` |
| its network | `nsenter -t PID -n ip addr` |

Manual pages: `namespaces(7)`, `pid_namespaces(7)`, `unshare(1)`, `nsenter(1)`, `pivot_root(8)`, `cgroups(7)`, `capabilities(7)`,
`user_namespaces(7)`, `setpriv(1)`. For overlayfs: the page *Overlay Filesystem* of the documentation of the kernel.
""": """

| pour | commande |
|------|----------|
| lister les conteneurs, quel que soit l'outil qui les a faits | `lsns -t pid` |
| les espaces de noms d'un processus | `ls -l /proc/PID/ns` |
| entrer dans un conteneur | `nsenter -t PID -a sh` |
| les montages qu'il voit, sa racine | `cat /proc/PID/mountinfo`, `ls /proc/PID/root/` |
| son groupe de contrôle et ses limites | `cat /proc/PID/cgroup`, `cat /sys/fs/cgroup/GROUPE/memory.max` |
| ses droits | `grep Cap /proc/PID/status`, `capsh --decode=MASQUE` |
| ses utilisateurs | `cat /proc/PID/uid_map` |
| son réseau | `nsenter -t PID -n ip addr` |

Pages de manuel : `namespaces(7)`, `pid_namespaces(7)`, `unshare(1)`, `nsenter(1)`, `pivot_root(8)`, `cgroups(7)`, `capabilities(7)`,
`user_namespaces(7)`, `setpriv(1)`. Pour overlayfs : la page *Overlay Filesystem* de la documentation du noyau.
""",
    "Start part 1 again: the machine spaces as at the beginning.": "Recommencer la partie 1 : la machine spaces comme au début.",
    "Start part 2 again: the machine rootfs as at the beginning.": "Recommencer la partie 2 : la machine rootfs comme au début.",
    "Start part 3 again: the machine layers as at the beginning.": "Recommencer la partie 3 : la machine layers comme au début.",
    "Start part 4 again: the machine bridge as at the beginning.": "Recommencer la partie 4 : la machine bridge comme au début.",
    "Start part 5 again: the machine limits as at the beginning.": "Recommencer la partie 5 : la machine limits comme au début.",
    "Start part 6 again: the machine rights as at the beginning.": "Recommencer la partie 6 : la machine rights comme au début.",
    "Start part 7 again: the machine tickets as at the beginning.": "Recommencer la partie 7 : la machine tickets comme au début.",
    "Part 1: solution (the box with its namespaces, the three values).": "Partie 1 : solution (la boîte avec ses espaces de noms, les trois valeurs).",
    "Part 2: solution (out of the chroot, the box with its own root).": "Partie 2 : solution (sortir du chroot, la boîte avec sa propre racine).",
    "Part 3: solution (the layers, the two roots, the word).": "Partie 3 : solution (les couches, les deux racines, le mot).",
    "Part 4: solution (the network of the two boxes).": "Partie 4 : solution (le réseau des deux boîtes).",
    "Part 5: solution (the box in its control group, the number of kills).": "Partie 5 : solution (la boîte dans son groupe de contrôle, le nombre de processus tués).",
    "Part 6: solution (the two boxes, the capability in excess).": "Partie 6 : solution (les deux boîtes, la capacité en trop).",
    "Part 7: solution (three repairs).": "Partie 7 : solution (trois réparations).",
    "Bonus: solution (the small engine).": "Bonus : solution (le petit moteur).",
    "Bonus: solution (the changes of a container as a layer).": "Bonus : solution (les modifications d'un conteneur sous forme de couche).",
    "Bonus: solution (the bundle and crun).": "Bonus : solution (le bundle et crun).",
    "Bonuses: solution (the bundle, then its seccomp filter).": "Bonus : solution (le bundle, puis son filtre seccomp).",
    "Reference solution: every part and every bonus, the values typed.": "Solution de référence : toutes les parties et tous les bonus, valeurs saisies.",
    "Containers by hand: this session": "Des conteneurs à la main : cette séance",
    """
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to
do; you work as **root**. The parts are **independent**, in any order.

| part | machine | what is there |
|------|---------|---------------|
| 1 | `spaces` | the container `{stranger}`, already running; the box `{box1}` to write |
| 2 | `rootfs` | the directory `/srv/jail`; the box `{box2}` to write, with its tree and a volume |
| 3 | `layers` | the image archive `{archive}` (and, for a bonus, the changes of a container) |
| 4 | `bridge` ({bridge}) | the units of the network of the boxes `{net_a}` and `{net_b}` |
| 5 | `limits` | the batch of last night; the box `{box5}` to write |
| 6 | `rights` | the service `{service}`; the boxes `{user_box}` and `{cap_box}` to write (`{crun_box}` for a bonus) |
| 7 | `tickets` ({tickets}) | three containers that do not work |

- `client` ({client}) is a web server on the network of `bridge` and `tickets`: `curl http://client/` prints what it knows of the
  request.
- A box is the file `/srv/boxes/<name>/start`, run by the unit `box@<name>` (section @@ref:box@@). **Enable** each box
  (`systemctl enable --now box@<name>`): the evaluation reads the boxes that are running at that moment.
- In each box the program is `sleep infinity`.
- Each machine is a small system with a kernel of its own: you may `reboot` it (about ten seconds, the terminal comes back by
  itself). The states *Start part N again* give one machine back as it was at the beginning.
- Do not use `podman`, which is installed: here you do its work.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez ensuite un terminal sur la machine de la partie que vous voulez
faire ; vous y travaillez en **root**. Les parties sont **indépendantes**, dans l'ordre que vous voulez.

| partie | machine | ce qui s'y trouve |
|--------|---------|-------------------|
| 1 | `spaces` | le conteneur `{stranger}`, déjà en marche ; la boîte `{box1}` à écrire |
| 2 | `rootfs` | le répertoire `/srv/jail` ; la boîte `{box2}` à écrire, avec son arborescence et un volume |
| 3 | `layers` | l'archive d'image `{archive}` (et, pour un bonus, les modifications d'un conteneur) |
| 4 | `bridge` ({bridge}) | les unités du réseau des boîtes `{net_a}` et `{net_b}` |
| 5 | `limits` | le traitement de la nuit dernière ; la boîte `{box5}` à écrire |
| 6 | `rights` | le service `{service}` ; les boîtes `{user_box}` et `{cap_box}` à écrire (`{crun_box}` pour un bonus) |
| 7 | `tickets` ({tickets}) | trois conteneurs qui ne fonctionnent pas |

- `client` ({client}) est un serveur web sur le réseau de `bridge` et de `tickets` : `curl http://client/` affiche ce qu'il sait de la
  requête.
- Une boîte est le fichier `/srv/boxes/<nom>/start`, exécuté par l'unité `box@<nom>` (section @@ref:box@@). **Activez** chaque boîte
  (`systemctl enable --now box@<nom>`) : l'évaluation lit les boîtes qui tournent à ce moment-là.
- Dans chaque boîte, le programme est `sleep infinity`.
- Chaque machine est un petit système avec son propre noyau : vous pouvez la redémarrer par `reboot` (une dizaine de secondes, le terminal
  revient tout seul). Les états *Recommencer la partie N* remettent une machine comme elle était au début.
- N'utilisez pas `podman`, qui est installé : ici, c'est vous qui faites son travail.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies
every part and every bonus; `solve_part1` to `solve_part7`, `solve_bonus_engine`, `solve_bonus_layer`, `solve_bonus_crun` and
`solve_bonus_seccomp` (which makes the bundle too) do one at a time. The machines are User Mode Linux guests (a Linux kernel that is
an ordinary process of the container): *Connect* opens a terminal in the guest. The grading reads `/proc`, the mounts and the control
groups of the running processes, not the text of the `start` files: any commands that give the result are right. The given containers of
parts 1, 6 and 7 are started by a small Python program, `/usr/local/lib/boxes/box_run.py`. The tickets of part 7 are drawn among five;
here: {tickets}.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet. L'état `final` applique toutes les
parties et tous les bonus ; `solve_part1` à `solve_part7`, `solve_bonus_engine`, `solve_bonus_layer`, `solve_bonus_crun` et
`solve_bonus_seccomp` (qui fait aussi le bundle) en font un à la fois. Les machines sont des systèmes invités User Mode Linux (un noyau Linux
qui est un processus ordinaire du conteneur) : *Connecter* ouvre un terminal dans le système invité. L'évaluation lit `/proc`, les montages et
les groupes de contrôle des processus qui tournent, pas le texte des fichiers `start` : toutes les commandes qui donnent le résultat sont
justes. Les conteneurs fournis des parties 1, 6 et 7 sont lancés par un petit programme Python, `/usr/local/lib/boxes/box_run.py`. Les tickets
de la partie 7 sont tirés parmi cinq ; ici : {tickets}.
""",
    "Part 1 - Namespaces": "Partie 1 - Les espaces de noms",
    "Inside a container that somebody else started": "Dans un conteneur lancé par quelqu'un d'autre",
    """
Section @@ref:ns@@. On `spaces`, the container `{name}` is running (unit `box@{name}`). Find the number of one of its processes on
the host, then enter its namespaces with `nsenter`.

Its file `/srv/note/README` is not the one of the host. One of its processes is called `{program}`.
""": """
Section @@ref:ns@@. Sur `spaces`, le conteneur `{name}` est en marche (unité `box@{name}`). Trouvez le numéro sur l'hôte d'un de ses
processus, puis entrez dans ses espaces de noms avec `nsenter`.

Son fichier `/srv/note/README` n'est pas celui de l'hôte. L'un de ses processus s'appelle `{program}`.
""",
    """
**Hint 1.** Section @@ref:ns@@: `lsns` finds the processes that have namespaces of their own, the paragraph *Entering* gives the command
to go there.
""": """
**Indice 1.** Section @@ref:ns@@ : `lsns` trouve les processus qui ont leurs propres espaces de noms, le paragraphe *Entrer* donne la commande
pour y aller.
""",
    """
**Hint 2.**

- `lsns -t pid` or `systemctl status box@{name}` give process numbers **of the host**: `nsenter` wants one of those. The `python3`
  processes that `systemctl` shows started the container, they are not in it.
- With `nsenter -t PID -p` alone, `ps` still shows the host: `/proc` belongs to the mount namespace. Take all the namespaces.
- The number of `{program}` inside is not the one that the host sees.
""": """
**Indice 2.**

- `lsns -t pid` ou `systemctl status box@{name}` donnent des numéros de processus **de l'hôte** : c'est l'un d'eux que veut `nsenter`. Les
  processus `python3` que montre `systemctl` ont lancé le conteneur, ils ne sont pas dedans.
- Avec `nsenter -t PID -p` seul, `ps` montre encore l'hôte : `/proc` relève de l'espace de noms de montage. Prenez tous les espaces de noms.
- Le numéro de `{program}` à l'intérieur n'est pas celui que voit l'hôte.
""",
    """
**Hint 3.** With the number on the host of any process of the container in place of `PID`:

```
nsenter -t PID -a hostname
nsenter -t PID -a cat /srv/note/README
nsenter -t PID -a ps ax
```
""": """
**Indice 3.** Avec, à la place de `PID`, le numéro sur l'hôte de n'importe quel processus du conteneur :

```
nsenter -t PID -a hostname
nsenter -t PID -a cat /srv/note/README
nsenter -t PID -a ps ax
```
""",
    """
**Solution.** `lsns -t pid` shows a PID namespace whose first process is `sleep infinity`; with its number:

```
pid=$(lsns -n -t pid -o PID,COMMAND | awk '/sleep infinity/ {{print $1; exit}}')
nsenter -t $pid -a hostname
nsenter -t $pid -a cat /srv/note/README
nsenter -t $pid -a ps ax
```

Host name `{host}`, note `{note}`, `{program}` is the process {number}. From the host alone: `grep NSpid /proc/<pid>/status` for the
number, `/proc/<pid>/root/srv/note/README` for the note.
""": """
**Solution.** `lsns -t pid` montre un espace de noms PID dont le premier processus est `sleep infinity` ; avec son numéro :

```
pid=$(lsns -n -t pid -o PID,COMMAND | awk '/sleep infinity/ {{print $1; exit}}')
nsenter -t $pid -a hostname
nsenter -t $pid -a cat /srv/note/README
nsenter -t $pid -a ps ax
```

Nom d'hôte `{host}`, note `{note}`, `{program}` est le processus {number}. Depuis l'hôte seul : `grep NSpid /proc/<pid>/status` pour le
numéro, `/proc/<pid>/root/srv/note/README` pour la note.
""",
    """
**What the container shows from the inside.**

- its host name: @@{{host:[A-Za-z0-9.-]+}}@@
- the text of its `/srv/note/README`: @@{{note:[A-Za-z0-9 .-]+}}@@
- the number that the process `{program}` has **inside**: @@{{number:[0-9]+}}@@
""": """
**Ce que le conteneur montre de l'intérieur.**

- son nom d'hôte : @@{{host:[A-Za-z0-9.-]+}}@@
- le texte de son `/srv/note/README` : @@{{note:[A-Za-z0-9 .-]+}}@@
- le numéro que porte le processus `{program}` **à l'intérieur** : @@{{number:[0-9]+}}@@
""",
    """
**Hint 1.** The three values come from three commands run inside: `hostname`, `cat`, `ps ax` (first column).
""": """
**Indice 1.** Les trois valeurs viennent de trois commandes exécutées à l'intérieur : `hostname`, `cat`, `ps ax` (première colonne).
""",
    "the host name of the given container": "le nom d'hôte du conteneur fourni",
    "the note of the given container": "la note du conteneur fourni",
    "the process number inside": "le numéro du processus à l'intérieur",
    "A box with namespaces of its own": "Une boîte avec ses propres espaces de noms",
    """
Sections @@ref:box@@ and @@ref:ns@@. On `spaces`, write the box `{name}` (`/srv/boxes/{name}/start`) and start it by its unit, now and
at each boot. It shares the files and the network of the host, and has of its own:

- its host name: `{host}` (the machine keeps the name `spaces`);
- its processes: `sleep infinity` is **number 1** there;
- its `/proc`: `ps ax` run inside lists the processes of the box, no other;
- its IPC objects and its mounts.
""": """
Sections @@ref:box@@ et @@ref:ns@@. Sur `spaces`, écrivez la boîte `{name}` (`/srv/boxes/{name}/start`) et démarrez-la par son unité,
maintenant et à chaque démarrage. Elle partage les fichiers et le réseau de l'hôte, et possède en propre :

- son nom d'hôte : `{host}` (la machine garde le nom `spaces`) ;
- ses processus : `sleep infinity` y est le **numéro 1** ;
- son `/proc` : `ps ax` exécuté à l'intérieur liste les processus de la boîte, et aucun autre ;
- ses objets IPC et ses montages.
""",
    """
**Hint 1.** The table of section @@ref:ns@@ gives one option of `unshare` per line of this list; the end of the section shows how to run
two commands inside. The file `start`: section @@ref:box@@.
""": """
**Indice 1.** Le tableau de la section @@ref:ns@@ donne une option de `unshare` par ligne de cette liste ; la fin de la section montre comment
exécuter deux commandes à l'intérieur. Le fichier `start` : section @@ref:box@@.
""",
    """
**Hint 2.**

- `sh: 1: Cannot fork`: `--pid` without `--fork`.
- `ps ax` inside lists the whole machine: the `/proc` is the old one (`--mount-proc`).
- `sh` is number 1 and `sleep` number 2: `exec` is missing before `sleep`.
- In the journal, `Failed at step EXEC spawning /srv/boxes/...`: with `Permission denied`, `chmod +x` is missing; with `Exec format
  error`, the first line `#!/bin/sh`.
- `hostname` typed in a shell of the machine renames the machine: run it inside.
""": """
**Indice 2.**

- `sh: 1: Cannot fork` : `--pid` sans `--fork`.
- `ps ax` à l'intérieur liste toute la machine : le `/proc` est l'ancien (`--mount-proc`).
- `sh` est le numéro 1 et `sleep` le numéro 2 : il manque `exec` devant `sleep`.
- Dans le journal, `Failed at step EXEC spawning /srv/boxes/...` : avec `Permission denied`, il manque `chmod +x` ; avec `Exec format
  error`, la première ligne `#!/bin/sh`.
- `hostname` tapé dans un shell de la machine renomme la machine : exécutez-le à l'intérieur.
""",
    """
**Hint 3.** The file `/srv/boxes/{name}/start`:

```
{start}```

then `chmod +x` on it, and `systemctl enable --now box@{name}`.
""": """
**Indice 3.** Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis `chmod +x` dessus, et `systemctl enable --now box@{name}`.
""",
    """
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`--mount-proc` implies `--mount`. To see the result: `nsenter -t PID -a ps ax`, with the number of `sleep` on the host.
""": """
**Solution.** Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis :

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`--mount-proc` implique `--mount`. Pour voir le résultat : `nsenter -t PID -a ps ax`, avec le numéro de `sleep` sur l'hôte.
""",
    "the box has its own host name": "la boîte a son propre nom d'hôte",
    "its program is process 1 of its own list": "son programme est le processus 1 de sa propre liste",
    "its /proc shows its processes only": "son /proc ne montre que ses processus",
    "its IPC objects and its mounts": "ses objets IPC et ses montages",
    "Part 2 - A root of its own": "Partie 2 - Une racine à soi",
    "Why chroot is not enough": "Pourquoi chroot ne suffit pas",
    """
Section @@ref:root@@. On `rootfs`, `/srv/jail` holds a small system: `chroot /srv/jail sh` gives a shell that sees nothing else.

Prove that it is no protection. Write the program `/srv/jail/out`: started **inside** the chroot with the path of a file of the host, it
prints this file.

```
chroot /srv/jail /out /etc/debian_version
```

must print the version of the Debian of the host: the jail has no such file. The evaluation asks for another file, one that you do not
know. The jail has only the commands of BusyBox: `ls /srv/jail/bin`.
""": """
Section @@ref:root@@. Sur `rootfs`, `/srv/jail` contient un petit système : `chroot /srv/jail sh` donne un shell qui ne voit rien d'autre.

Prouvez que ce n'est pas une protection. Écrivez le programme `/srv/jail/out` : lancé **à l'intérieur** du chroot avec le chemin d'un fichier de
l'hôte, il affiche ce fichier.

```
chroot /srv/jail /out /etc/debian_version
```

doit afficher la version de la Debian de l'hôte : la prison n'a pas ce fichier. L'évaluation demande un autre fichier, que vous ne connaissez
pas. La prison n'a que les commandes de BusyBox : `ls /srv/jail/bin`.
""",
    """
**Hint 1.** The first paragraph of section @@ref:root@@ names the way out. What does the jail lack to use it?
""": """
**Indice 1.** Le premier paragraphe de la section @@ref:root@@ nomme la sortie. Que manque-t-il à la prison pour l'emprunter ?
""",
    """
**Hint 2.**

- In the jail `/proc` is an empty directory, but root of the jail may mount there.
- The process 1 of the host was not put in the jail: whose root is `/proc/1/root`?
- `chroot: failed to run command '/out': No such file or directory` while the file is there: its first line names an interpreter that the
  jail does not have (`/bin/bash`).
""": """
**Indice 2.**

- Dans la prison, `/proc` est un répertoire vide, mais le root de la prison a le droit d'y monter quelque chose.
- Le processus 1 de l'hôte n'a pas été mis dans la prison : de qui `/proc/1/root` est-il la racine ?
- `chroot: failed to run command '/out': No such file or directory` alors que le fichier est là : sa première ligne nomme un interpréteur que
  la prison n'a pas (`/bin/bash`).
""",
    """
**Hint 3.** In the program, once `/proc` is mounted (`mount -t proc proc /proc`), the file is `/proc/1/root$1`.
""": """
**Indice 3.** Dans le programme, une fois `/proc` monté (`mount -t proc proc /proc`), le fichier est `/proc/1/root$1`.
""",
    """
**Solution.** The file `/srv/jail/out`, with `chmod +x`:

```
{out}```

`chroot` changes a path, not a right: root can still mount. `mknod` and a mount of the disk of the host do as well.
""": """
**Solution.** Le fichier `/srv/jail/out`, avec `chmod +x` :

```
{out}```

`chroot` change un chemin, pas un droit : root peut toujours monter. `mknod` et un montage du disque de l'hôte conviennent aussi.
""",
    "a file of the host read from the chroot": "un fichier de l'hôte lu depuis le chroot",
    "A box that sees none of the files of the host": "Une boîte qui ne voit aucun fichier de l'hôte",
    """
Section @@ref:root@@. On `rootfs`, write the box `{name}`; its tree is given in `/srv/boxes/{name}/root`. The box has its own PID and
mount namespaces, and `sleep infinity` is process 1 there. Its files:

- its root is this tree, by **`pivot_root`**, and nothing of the host is left: neither the old root nor another directory of its disk;
- a `/proc` of its own;
- a small `/dev`: `null`, `zero` and `urandom`, no disk;
- the volume `/srv/volumes/{volume}` of the host on `/{point}`, **read-only**.
""": """
Section @@ref:root@@. Sur `rootfs`, écrivez la boîte `{name}` ; son arborescence est fournie dans `/srv/boxes/{name}/root`. La boîte a ses propres
espaces de noms PID et de montage, et `sleep infinity` y est le processus 1. Ses fichiers :

- sa racine est cette arborescence, par **`pivot_root`**, et il ne reste rien de l'hôte : ni l'ancienne racine ni un autre répertoire de son
  disque ;
- un `/proc` à elle ;
- un petit `/dev` : `null`, `zero` et `urandom`, aucun disque ;
- le volume `/srv/volumes/{volume}` de l'hôte sur `/{point}`, en **lecture seule**.
""",
    """
**Hint 1.** The four steps of `pivot_root` and the list of what to mount before it are in section @@ref:root@@; the way to run several
commands inside, in section @@ref:ns@@.
""": """
**Indice 1.** Les quatre étapes de `pivot_root` et la liste de ce qu'il faut monter avant sont dans la section @@ref:root@@ ; la façon
d'exécuter plusieurs commandes à l'intérieur, dans la section @@ref:ns@@.
""",
    """
**Hint 2.**

- Everything is done inside: `unshare ... sh -ec '...'`; with `-e` the first command that fails stops the box, and the journal says which.
- `pivot_root: failed to change root ... Device or resource busy`: the new root is not a mount (step 1), or the shell entered it before
  the mount: `cd` again.
- Mount `/proc`, `/dev` and the volume with paths **relative** to the new root (`dev/null`, not `/dev/null`), before `pivot_root`.
- `umount: can't unmount /old: Device or resource busy`: the shell that runs the command still comes from there, `umount -l`.
- To check: `cat /proc/PID/mountinfo` for the box shows seven mounts and none of `/old`; `ls -l /proc/PID/root` points to `/`.
""": """
**Indice 2.**

- Tout se fait à l'intérieur : `unshare ... sh -ec '...'` ; avec `-e`, la première commande qui échoue arrête la boîte, et le journal dit
  laquelle.
- `pivot_root: failed to change root ... Device or resource busy` : la nouvelle racine n'est pas un montage (étape 1), ou le shell y est entré
  avant le montage : refaites `cd`.
- Montez `/proc`, `/dev` et le volume avec des chemins **relatifs** à la nouvelle racine (`dev/null`, pas `/dev/null`), avant `pivot_root`.
- `umount: can't unmount /old: Device or resource busy` : le shell qui exécute la commande vient encore de là, `umount -l`.
- Pour vérifier : `cat /proc/PID/mountinfo` pour la boîte montre sept montages et aucun de `/old` ; `ls -l /proc/PID/root` mène à `/`.
""",
    """
**Hint 3.** The commands inside, those of `unshare --pid --mount --fork sh -ec '...'`, in this order:

```
mount --bind /srv/boxes/{name}/root /srv/boxes/{name}/root
cd /srv/boxes/{name}/root
mkdir -p proc dev {point} old
mount -t proc proc proc
mount -t tmpfs tmpfs dev
touch dev/null dev/zero dev/urandom
mount --bind /dev/null dev/null
mount --bind /dev/zero dev/zero
mount --bind /dev/urandom dev/urandom
mount --bind -o ro /srv/volumes/{volume} {point}
pivot_root . old
cd /
umount -l /old
exec sleep infinity
```
""": """
**Indice 3.** Les commandes de l'intérieur, celles de `unshare --pid --mount --fork sh -ec '...'`, dans cet ordre :

```
mount --bind /srv/boxes/{name}/root /srv/boxes/{name}/root
cd /srv/boxes/{name}/root
mkdir -p proc dev {point} old
mount -t proc proc proc
mount -t tmpfs tmpfs dev
touch dev/null dev/zero dev/urandom
mount --bind /dev/null dev/null
mount --bind /dev/zero dev/zero
mount --bind /dev/urandom dev/urandom
mount --bind -o ro /srv/volumes/{volume} {point}
pivot_root . old
cd /
umount -l /old
exec sleep infinity
```
""",
    """
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`/proc/PID/root` is a link to `/` for a process whose root is the root mount of its namespace, and to a directory after a `chroot`: this
is how the evaluation tells the two apart.
""": """
**Solution.** Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis :

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

`/proc/PID/root` est un lien vers `/` pour un processus dont la racine est le montage racine de son espace de noms, et vers un répertoire après
un `chroot` : c'est ainsi que l'évaluation distingue les deux.
""",
    "the root of the box is its tree, by pivot_root": "la racine de la boîte est son arborescence, par pivot_root",
    "nothing of the host is left": "il ne reste rien de l'hôte",
    "its own processes and /proc, a small /dev": "ses propres processus et son /proc, un petit /dev",
    "the volume, read-only": "le volume, en lecture seule",
    "Part 3 - Images and layers": "Partie 3 - Images et couches",
    "An image unpacked by hand": "Une image déballée à la main",
    """
Section @@ref:layers@@. On `layers`, `{archive}` is an image archive with **three layers**.

1. Unpack each layer in a directory of its own: `/srv/layers/1` for the lowest one, `/srv/layers/2`, then `/srv/layers/3`.
2. The last layer deletes a file of a lower one. Put this deletion in the form that **overlayfs** understands.

The author of the image thought that the deleted file, `/www/{draft}`, could no longer be read.
""": """
Section @@ref:layers@@. Sur `layers`, `{archive}` est une archive d'image à **trois couches**.

1. Déballez chaque couche dans un répertoire à elle : `/srv/layers/1` pour la plus basse, `/srv/layers/2`, puis `/srv/layers/3`.
2. La dernière couche supprime un fichier d'une couche inférieure. Mettez cette suppression sous la forme que comprend **overlayfs**.

L'auteur de l'image pensait que le fichier supprimé, `/www/{draft}`, ne pouvait plus être lu.
""",
    """
**Hint 1.** Section @@ref:layers@@: `manifest.json` gives the order of the layers, the paragraph *Deleting* the mark of a deleted file in
an archive, the last but one paragraph the mark that overlayfs wants.
""": """
**Indice 1.** Section @@ref:layers@@ : `manifest.json` donne l'ordre des couches, le paragraphe *Supprimer* la marque d'un fichier supprimé dans
une archive, l'avant-dernier paragraphe la marque que veut overlayfs.
""",
    """
**Hint 2.**

- Unpack the archive in a directory apart (`/srv/unpacked`): the blobs it holds are `tar` archives too.
- `find /srv/layers -name '.wh.*'` finds the mark; the device has the name **without** `.wh.`, in the same directory.
- Remove the `.wh.` file: overlayfs would show it.
- `ls -l` shows a character device as `c--------- ... 0, 0`.
""": """
**Indice 2.**

- Déballez l'archive dans un répertoire à part (`/srv/unpacked`) : les blobs qu'elle contient sont eux aussi des archives `tar`.
- `find /srv/layers -name '.wh.*'` trouve la marque ; le périphérique porte le nom **sans** `.wh.`, dans le même répertoire.
- Supprimez le fichier `.wh.` : overlayfs le montrerait.
- `ls -l` montre un périphérique caractère ainsi : `c--------- ... 0, 0`.
""",
    """
**Hint 3.** With the blobs in the order that `jq -r '.[0].Layers[]' manifest.json` prints, for each one
`tar -xf <blob> -C /srv/layers/<n>`; then in `/srv/layers/3/www`:

```
rm .wh.{draft}
mknod {draft} c 0 0
```
""": """
**Indice 3.** Avec les blobs dans l'ordre où `jq -r '.[0].Layers[]' manifest.json` les affiche, pour chacun
`tar -xf <blob> -C /srv/layers/<n>` ; puis, dans `/srv/layers/3/www` :

```
rm .wh.{draft}
mknod {draft} c 0 0
```
""",
    """
**Solution.**

```
{commands}cat /srv/layers/2/www/{draft}
```

The word is `{word}`: a secret put in a layer stays in the image.
""": """
**Solution.** Sur `layers` :

```
{commands}cat /srv/layers/2/www/{draft}
```

Le mot est `{word}` : un secret mis dans une couche reste dans l'image.
""",
    """
**What was left in the image.**

- the word in the deleted file: @@{word:[A-Za-z0-9 .-]+}@@
""": """
**Ce qui est resté dans l'image.**

- le mot du fichier supprimé : @@{word:[A-Za-z0-9 .-]+}@@
""",
    """
**Hint 1.** The deletion is in the third layer only: look for the file in the directories of the two others.
""": """
**Indice 1.** La suppression n'est que dans la troisième couche : cherchez le fichier dans les répertoires des deux autres.
""",
    "the word of the deleted file": "le mot du fichier supprimé",
    "each layer in its directory, in the right order": "chaque couche dans son répertoire, dans le bon ordre",
    "the deletion as overlayfs wants it": "la suppression comme la veut overlayfs",
    "Two containers on one image": "Deux conteneurs sur une image",
    """
Section @@ref:layers@@. On `layers`, two containers will use the image of the question before. With overlayfs, make the root of each one,
mounted now **and at each boot** (`/etc/fstab`):

| container | root | its changes | work directory |
|-----------|------|-------------|----------------|
| `{a}` | `/srv/roots/{a}` | `/srv/changes/{a}` | `/srv/work/{a}` |
| `{b}` | `/srv/roots/{b}` | `/srv/changes/{b}` | `/srv/work/{b}` |

Then change the page `/www/index.html` of `{a}` alone: its text becomes

```
{page}
```

`{b}` keeps the page of the image, and the three directories of the layers do not change.
""": """
Section @@ref:layers@@. Sur `layers`, deux conteneurs vont utiliser l'image de la question précédente. Avec overlayfs, faites la racine de
chacun, montée maintenant **et à chaque démarrage** (`/etc/fstab`) :

| conteneur | racine | ses modifications | répertoire de travail |
|-----------|--------|-------------------|-----------------------|
| `{a}` | `/srv/roots/{a}` | `/srv/changes/{a}` | `/srv/work/{a}` |
| `{b}` | `/srv/roots/{b}` | `/srv/changes/{b}` | `/srv/work/{b}` |

Changez ensuite la page `/www/index.html` de `{a}` seulement : son texte devient

```
{page}
```

`{b}` garde la page de l'image, et les trois répertoires des couches ne changent pas.
""",
    """
**Hint 1.** Section @@ref:layers@@: the command `mount` with its three options, and at the end the form of the line of `/etc/fstab`.
""": """
**Indice 1.** Section @@ref:layers@@ : la commande `mount` avec ses trois options, et à la fin la forme de la ligne de `/etc/fstab`.
""",
    """
**Hint 2.**

- The page says `under construction`: the layers are in the wrong order. The highest one comes first in `lowerdir`.
- `special device overlay does not exist`: one of the directories is missing, `dmesg | tail -n 1` says which.
- Change the page **through the root** of `{a}`, never in a directory of a layer; then look at what `/srv/changes/{a}` holds.
- To prove the lines of `/etc/fstab`: `umount` both roots, then `mount -a`.
""": """
**Indice 2.**

- La page dit `under construction` : les couches sont dans le mauvais ordre. La plus haute vient en premier dans `lowerdir`.
- `special device overlay does not exist` : il manque l'un des répertoires, `dmesg | tail -n 1` dit lequel.
- Changez la page **par la racine** de `{a}`, jamais dans un répertoire d'une couche ; regardez ensuite ce que contient `/srv/changes/{a}`.
- Pour éprouver les lignes de `/etc/fstab` : `umount` des deux racines, puis `mount -a`.
""",
    """
**Hint 3.** After the six `mkdir -p`, in `/etc/fstab`:

```
{line}```

the same line for `{b}`, then `mount -a`, and `echo '{page}' > /srv/roots/{a}/www/index.html`.
""": """
**Indice 3.** Après les six `mkdir -p`, dans `/etc/fstab` :

```
{line}```

la même ligne pour `{b}`, puis `mount -a`, et `echo '{page}' > /srv/roots/{a}/www/index.html`.
""",
    """
**Solution.** With the layers of the question before:

```
{commands}```

`/srv/changes/{a}` now holds a whole copy of the page, and nothing else.
""": """
**Solution.** Avec les couches de la question précédente :

```
{commands}```

`/srv/changes/{a}` contient maintenant une copie entière de la page, et rien d'autre.
""",
    "two roots on the same layers, each with its own changes": "deux racines sur les mêmes couches, chacune avec ses propres modifications",
    "both mounted at each boot": "toutes deux montées à chaque démarrage",
    "one page changed, the image as it was": "une seule page changée, l'image telle qu'elle était",
    "Part 4 - The network": "Partie 4 - Le réseau",
    "Two boxes on a bridge, and a published port": "Deux boîtes sur un pont, et un port publié",
    """
Section @@ref:net@@. On `bridge`, the boxes `{a}` and `{b}` are network namespaces with these names. Their program is given: the units
`page@{a}` and `page@{b}` start a web page on port 80 of each one, as soon as the network is there.

Write the program `/srv/boxes/network`, which makes this network:

| | |
|--|--|
| network of the boxes | `{net}` |
| bridge of the machine | `{bridge}`, address `{gateway}` |
| `eth0` of `{a}` | `{ip_a}` |
| `eth0` of `{b}` | `{ip_b}` |

1. The two boxes and the machine reach each other.
2. **Way out**: both boxes read the page `http://client/`. `client` ({client}) knows nothing of the network of the boxes, so it must see the
   address of `bridge`.
3. **Published port**: port **{port}** of `bridge` ({host}) leads to the page of `{a}`, which sees the **real address** of each client.

The given unit `box-net` runs your program: `systemctl enable --now box-net`. Before each start it removes every named network namespace,
bridge, veth and nftables rule, so your program always begins with nothing. A page prints the name of its box and the address of its client.
""": """
Section @@ref:net@@. Sur `bridge`, les boîtes `{a}` et `{b}` sont des espaces de noms réseau qui portent ces noms. Leur programme est fourni :
les unités `page@{a}` et `page@{b}` lancent une page web sur le port 80 de chacune, dès que le réseau est là.

Écrivez le programme `/srv/boxes/network`, qui fait ce réseau :

| | |
|--|--|
| réseau des boîtes | `{net}` |
| pont de la machine | `{bridge}`, adresse `{gateway}` |
| `eth0` de `{a}` | `{ip_a}` |
| `eth0` de `{b}` | `{ip_b}` |

1. Les deux boîtes et la machine se joignent les unes les autres.
2. **Sortie** : les deux boîtes lisent la page `http://client/`. `client` ({client}) ne sait rien du réseau des boîtes : il doit donc voir
   l'adresse de `bridge`.
3. **Port publié** : le port **{port}** de `bridge` ({host}) mène à la page de `{a}`, qui voit la **vraie adresse** de chaque client.

L'unité fournie `box-net` exécute votre programme : `systemctl enable --now box-net`. Avant chaque démarrage, elle supprime tous les espaces de
noms réseau nommés, les ponts, les veth et les règles nftables : votre programme part donc toujours de rien. Une page affiche le nom de sa boîte
et l'adresse de son client.
""",
    """
**Hint 1.** Section @@ref:net@@ has everything, in order: the namespace, the cable, the bridge, then the paragraph on the way out and on the
published port. Do one box by hand, then write the program.
""": """
**Indice 1.** La section @@ref:net@@ a tout, dans l'ordre : l'espace de noms, le câble, le pont, puis le paragraphe sur la sortie et sur le port
publié. Faites une boîte à la main, puis écrivez le programme.
""",
    """
**Hint 2.**

- Inside each box: the address, `lo` and `eth0` up, the default route by the address of the bridge.
- `ip netns exec {a} ping -c 1 {gw}` first, then the other box, then `ip netns exec {a} curl http://{client}/`.
- A box reaches `bridge` but not `client`: `net.ipv4.ip_forward`, or the address translation.
- The page of `{a}`, asked from `client`, prints the address of the bridge as its client: the `masquerade` has no condition.
- The published port cannot be tested from `bridge` itself (`prerouting` sees what comes in): use `client`,
  `curl http://{host}:{port}/`.
""": """
**Indice 2.**

- Dans chaque boîte : l'adresse, `lo` et `eth0` actives, la route par défaut par l'adresse du pont.
- `ip netns exec {a} ping -c 1 {gw}` d'abord, puis l'autre boîte, puis `ip netns exec {a} curl http://{client}/`.
- Une boîte joint `bridge` mais pas `client` : `net.ipv4.ip_forward`, ou la traduction d'adresses.
- La page de `{a}`, demandée depuis `client`, affiche l'adresse du pont comme client : le `masquerade` n'a pas de condition.
- Le port publié ne se teste pas depuis `bridge` même (`prerouting` voit ce qui entre) : prenez `client`,
  `curl http://{host}:{port}/`.
""",
    """
**Hint 3.** For the box `{a}`, once the bridge `{bridge}` has its address and is up:

```
ip netns add {a}
ip link add v-{a} type veth peer name eth0 netns {a}
ip link set v-{a} master {bridge} up
ip -n {a} addr add {ip_a} dev eth0
ip -n {a} link set lo up
ip -n {a} link set eth0 up
ip -n {a} route add default via {gw}
```

The same for `{b}`, `sysctl -w net.ipv4.ip_forward=1`, and the two rules, given to `nft -f` in the table of section @@ref:net@@:

```
iifname "eth0" tcp dport {port} dnat to {a_only}:80
ip saddr {net} oifname "eth0" masquerade
```
""": """
**Indice 3.** Pour la boîte `{a}`, une fois que le pont `{bridge}` a son adresse et qu'il est actif :

```
ip netns add {a}
ip link add v-{a} type veth peer name eth0 netns {a}
ip link set v-{a} master {bridge} up
ip -n {a} addr add {ip_a} dev eth0
ip -n {a} link set lo up
ip -n {a} link set eth0 up
ip -n {a} route add default via {gw}
```

La même chose pour `{b}`, `sysctl -w net.ipv4.ip_forward=1`, et les deux règles, données à `nft -f` dans la table de la section @@ref:net@@ :

```
iifname "eth0" tcp dport {port} dnat to {a_only}:80
ip saddr {net} oifname "eth0" masquerade
```
""",
    """
**Solution.** The file `/srv/boxes/network`:

```
{script}```

then:

```
chmod +x /srv/boxes/network
systemctl enable --now box-net
```
""": """
**Solution.** Le fichier `/srv/boxes/network` :

```
{script}```

puis :

```
chmod +x /srv/boxes/network
systemctl enable --now box-net
```
""",
    "the bridge, the two boxes and their addresses": "le pont, les deux boîtes et leurs adresses",
    "each box reads the page of the other one": "chaque boîte lit la page de l'autre",
    "both boxes reach client, which sees the address of bridge": "les deux boîtes joignent client, qui voit l'adresse de bridge",
    "the published port leads to the box": "le port publié mène à la boîte",
    "the box sees the real address of the client": "la boîte voit la vraie adresse du client",
    "Part 5 - Limits": "Partie 5 - Les limites",
    "What happened last night": "Ce qui s'est passé la nuit dernière",
    """
Section @@ref:cgroup@@. On `limits`, the {batch} of the night has run in the control group `/sys/fs/cgroup/{batch}`, with a limit on its
memory: some of its jobs ended early. The processes are gone, the group is still there with its counters.
""": """
Section @@ref:cgroup@@. Sur `limits`, le traitement `{batch}` de la nuit s'est exécuté dans le groupe de contrôle `/sys/fs/cgroup/{batch}`, avec une
limite sur sa mémoire : certaines de ses tâches se sont arrêtées trop tôt. Les processus ont disparu, le groupe est toujours là avec ses
compteurs.
""",
    """
**Hint 1.** The table of section @@ref:cgroup@@ says which file tells what happened.
""": """
**Indice 1.** Le tableau de la section @@ref:cgroup@@ dit quel fichier raconte ce qui s'est passé.
""",
    """
**Hint 2.** In this file, `max` counts the times the limit was met: the kernel first tries to free some memory. A killed process is
another line.
""": """
**Indice 2.** Dans ce fichier, `max` compte les fois où la limite a été atteinte : le noyau essaie d'abord de libérer de la mémoire. Un processus
tué, c'est une autre ligne.
""",
    """
**Hint 3.** `cat /sys/fs/cgroup/{batch}/memory.events`, the line of the killed processes.
""": """
**Indice 3.** `cat /sys/fs/cgroup/{batch}/memory.events`, la ligne des processus tués.
""",
    """
**Solution.** `grep oom_kill /sys/fs/cgroup/{batch}/memory.events`: {killed} processes were killed.
""": """
**Solution.** `grep oom_kill /sys/fs/cgroup/{batch}/memory.events` : {killed} processus ont été tués.
""",
    """
**The night.**

- number of processes killed for lack of memory: @@{kills:[0-9]+}@@
""": """
**La nuit.**

- nombre de processus tués par manque de mémoire : @@{kills:[0-9]+}@@
""",
    """
**Hint 1.** A line of the file `memory.events` of the group.
""": """
**Indice 1.** Une ligne du fichier `memory.events` du groupe.
""",
    "the number of processes killed": "le nombre de processus tués",
    "A box with limits": "Une boîte avec des limites",
    """
Section @@ref:cgroup@@. On `limits`, write the box `{name}`. Here it shares everything with the host, but its program, `sleep infinity`, runs
in the control group `/sys/fs/cgroup/boxes/{name}`, which your `start` file makes itself, with these limits:

- memory: **{memory} MiB**, and no swap;
- processes: **{processes}** at most;
- processor: **{cpu} %** of one processor;
- a cgroup namespace of its own, in which this group is the root: `/proc/<pid>/cgroup`, read from inside, says `0::/`.
""": """
Section @@ref:cgroup@@. Sur `limits`, écrivez la boîte `{name}`. Ici elle partage tout avec l'hôte, mais son programme, `sleep infinity`, tourne dans
le groupe de contrôle `/sys/fs/cgroup/boxes/{name}`, que votre fichier `start` crée lui-même, avec ces limites :

- mémoire : **{memory} Mio**, et pas de swap ;
- processus : **{processes}** au plus ;
- processeur : **{cpu} %** d'un processeur ;
- un espace de noms cgroup à elle, dont ce groupe est la racine : `/proc/<pid>/cgroup`, lu de l'intérieur, dit `0::/`.
""",
    """
**Hint 1.** The table and the two rules of section @@ref:cgroup@@; its last line gives the order of the last two steps.
""": """
**Indice 1.** Le tableau et les deux règles de la section @@ref:cgroup@@ ; sa dernière ligne donne l'ordre des deux dernières étapes.
""",
    """
**Hint 2.**

- No `memory.max` in the new directory (`Permission denied` when it is written): the parent, `/sys/fs/cgroup/boxes`, gives nothing yet.
- `$$` is the number of the shell that runs `start`: once this shell is in the group, so is what it becomes with `exec`.
- `0::/../../system.slice/...` read from inside: the namespace was made before the move.
- At the second start the directories are already there: `mkdir -p`.
- To test the memory: from another shell, `echo $$` into the `cgroup.procs` of the group, then `tail /dev/zero`: `Killed`.
""": """
**Indice 2.**

- Pas de `memory.max` dans le nouveau répertoire (`Permission denied` quand on y écrit) : le parent, `/sys/fs/cgroup/boxes`, ne donne encore rien.
- `$$` est le numéro du shell qui exécute `start` : une fois ce shell dans le groupe, ce qu'il devient avec `exec` y est aussi.
- `0::/../../system.slice/...` lu de l'intérieur : l'espace de noms a été créé avant le déplacement.
- Au deuxième démarrage, les répertoires sont déjà là : `mkdir -p`.
- Pour tester la mémoire : depuis un autre shell, `echo $$` dans le `cgroup.procs` du groupe, puis `tail /dev/zero` : `Killed`.
""",
    """
**Hint 3.** In `/sys/fs/cgroup`, once the directory `boxes/{name}` is made:

```
echo "+memory +pids +cpu" > boxes/cgroup.subtree_control
echo {memory}M > boxes/{name}/memory.max
echo 0 > boxes/{name}/memory.swap.max
echo {processes} > boxes/{name}/pids.max
echo "{quota} 100000" > boxes/{name}/cpu.max
echo $$ > boxes/{name}/cgroup.procs
exec unshare --cgroup sleep infinity
```
""": """
**Indice 3.** Dans `/sys/fs/cgroup`, une fois créé le répertoire `boxes/{name}` :

```
echo "+memory +pids +cpu" > boxes/cgroup.subtree_control
echo {memory}M > boxes/{name}/memory.max
echo 0 > boxes/{name}/memory.swap.max
echo {processes} > boxes/{name}/pids.max
echo "{quota} 100000" > boxes/{name}/cpu.max
echo $$ > boxes/{name}/cgroup.procs
exec unshare --cgroup sleep infinity
```
""",
    """
**Solution.** The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""": """
**Solution.** Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis :

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""",
    "the box is in its control group": "la boîte est dans son groupe de contrôle",
    "the limit of memory, without swap": "la limite de mémoire, sans swap",
    "the limit of processes": "la limite du nombre de processus",
    "the limit of processor time": "la limite de temps de processeur",
    "the box sees its group as the root": "la boîte voit son groupe comme la racine",
    "Part 6 - Rights": "Partie 6 - Les droits",
    "- it answers on port 443;\n": """- il répond sur le port 443 ;
""",
    "- it gives each file it receives to its new owner;\n": """- il donne chaque fichier qu'il reçoit à son nouveau propriétaire ;
""",
    "- it stops the programs of the users who have used up their time;\n": """- il arrête les programmes des utilisateurs qui ont épuisé leur temps ;
""",
    "- it sends its own echo requests (as `ping` does) to its neighbours;\n": """- il envoie lui-même des requêtes d'écho (comme `ping`) à ses voisins ;
""",
    "- it sets the clock of the machine;\n": """- il règle l'horloge de la machine ;
""",
    "- it gives urgent programs a higher priority;\n": """- il donne une priorité plus haute aux programmes urgents ;
""",
    "- it restarts the machine on Sunday night;\n": """- il redémarre la machine dans la nuit du dimanche ;
""",
    "- it shuts each visitor in a directory with `chroot`;\n": """- il enferme chaque visiteur dans un répertoire avec `chroot` ;
""",
    "One right too many": "Un droit de trop",
    """
Section @@ref:rights@@. On `rights`, the service `{service}` runs as root, with a few capabilities only (unit `box@{service}`). According to
its manual, it needs them for this work:
""": """
Section @@ref:rights@@. Sur `rights`, le service `{service}` tourne en root, avec quelques capacités seulement (unité `box@{service}`). D'après son
manuel, il en a besoin pour ce travail :
""",
    """
It has one capability that none of these lines explains.
""": """
Il a une capacité qu'aucune de ces lignes n'explique.
""",
    """
**Hint 1.** The paragraph *Capabilities* of section @@ref:rights@@: where the mask of a process is, and the command that reads it.
`man 7 capabilities` says what each one allows.
""": """
**Indice 1.** Le paragraphe *Les capacités* de la section @@ref:rights@@ : où se trouve le masque d'un processus, et la commande qui le lit.
`man 7 capabilities` dit ce que chacune permet.
""",
    """
**Hint 2.** `pgrep {service}` gives the process number. Decode the line `CapEff` of its `status`, then cross out one capability per line of the
manual; the one that is left is the answer.
""": """
**Indice 2.** `pgrep {service}` donne le numéro du processus. Décodez la ligne `CapEff` de son `status`, puis barrez une capacité par ligne du
manuel ; celle qui reste est la réponse.
""",
    """
**Hint 3.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` prints five names; four of them are explained.
""": """
**Indice 3.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` affiche cinq noms ; quatre d'entre eux s'expliquent.
""",
    """
**Solution.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` prints {names}. The one in excess is
`cap_{excess}`.
""": """
**Solution.** `capsh --decode=$(awk '/CapEff/ {{print $2}}' /proc/$(pgrep {service})/status)` affiche {names}. Celle qui est en trop est
`cap_{excess}`.
""",
    """
**The right to take away.**

- the capability in excess (a name such as `cap_syslog`): @@{capability:[A-Za-z_]+}@@
""": """
**Le droit à retirer.**

- la capacité en trop (un nom comme `cap_syslog`) : @@{capability:[A-Za-z_]+}@@
""",
    """
**Hint 1.** It is one of the five names that `capsh` decodes.
""": """
**Indice 1.** C'est l'un des cinq noms que décode `capsh`.
""",
    "the capability in excess": "la capacité en trop",
    "A box whose root is nobody on the host": "Une boîte dont le root n'est personne sur l'hôte",
    """
Section @@ref:rights@@, the paragraph *User namespace*. On `rights`, write the box `{name}`, whose tree is given in
`/srv/boxes/{name}/root`.

- It has a user namespace: its users and groups 0 to 65535 are the users and groups of the host from **{first}** on.
- `sleep infinity` runs there as **root of the box**.
- Its tree belongs to these users, each owner shifted: the files of root to root of the box, and those of the user 1000
  (`/home/keeper`) to the user 1000 of the box.

`pivot_root` is not asked here: `unshare --root=<directory>` (a `chroot`) is enough.
""": """
Section @@ref:rights@@, le paragraphe *L'espace de noms utilisateur*. Sur `rights`, écrivez la boîte `{name}`, dont l'arborescence est fournie dans
`/srv/boxes/{name}/root`.

- Elle a un espace de noms utilisateur : ses utilisateurs et groupes 0 à 65535 sont les utilisateurs et groupes de l'hôte à partir de
  **{first}**.
- `sleep infinity` y tourne en **root de la boîte**.
- Son arborescence appartient à ces utilisateurs, chaque propriétaire décalé : les fichiers de root au root de la boîte, et ceux de
  l'utilisateur 1000 (`/home/keeper`) à l'utilisateur 1000 de la boîte.

`pivot_root` n'est pas demandé ici : `unshare --root=<répertoire>` (un `chroot`) suffit.
""",
    """
**Hint 1.** Section @@ref:rights@@ has the command with its four options for the users, the rule for the files, and the option of `chown`
that changes the files of one owner only.
""": """
**Indice 1.** La section @@ref:rights@@ a la commande avec ses quatre options pour les utilisateurs, la règle pour les fichiers, et l'option de
`chown` qui ne change que les fichiers d'un seul propriétaire.
""",
    """
**Hint 2.**

- First the files, then the box. Shift the user 1000 **before** root: `chown -R` on all the tree would mix them.
- `ps -o uid,args -C sleep` on the host shows the number of root of the box; `cat /proc/PID/uid_map` the table.
- Without `--setuid 0 --setgid 0`, the program runs as a user the table does not know.
- `chown -R` done twice shifts nothing more: `--from` no longer finds these owners.
""": """
**Indice 2.**

- D'abord les fichiers, puis la boîte. Décalez l'utilisateur 1000 **avant** root : `chown -R` sur toute l'arborescence les mélangerait.
- `ps -o uid,args -C sleep` sur l'hôte montre le numéro du root de la boîte ; `cat /proc/PID/uid_map`, la table.
- Sans `--setuid 0 --setgid 0`, le programme tourne sous un utilisateur que la table ne connaît pas.
- Le `chown -R` refait une deuxième fois ne décale plus rien : `--from` ne trouve plus ces propriétaires.
""",
    """
**Hint 3.** The tree, then the last line of `start`:

```
{chown}```

```
exec unshare --user --map-users=0:{first}:65536 --map-groups=0:{first}:65536 --setuid 0 --setgid 0 --fork \\
    --root=/srv/boxes/{name}/root sleep infinity
```
""": """
**Indice 3.** L'arborescence, puis la dernière ligne de `start` :

```
{chown}```

```
exec unshare --user --map-users=0:{first}:65536 --map-groups=0:{first}:65536 --setuid 0 --setgid 0 --fork \\
    --root=/srv/boxes/{name}/root sleep infinity
```
""",
    """
**Solution.** The tree:

```
{chown}```

The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

The PID namespace and `--mount-proc` are not asked: they only make `ps` right inside.
""": """
**Solution.** L'arborescence :

```
{chown}```

Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis :

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```

L'espace de noms PID et `--mount-proc` ne sont pas demandés : ils font seulement que `ps` dise vrai à l'intérieur.
""",
    "root of the box is an ordinary user of the host": "le root de la boîte est un utilisateur ordinaire de l'hôte",
    "the owners of its tree are shifted": "les propriétaires de son arborescence sont décalés",
    "A box with three capabilities": "Une boîte avec trois capacités",
    """
Section @@ref:rights@@. On `rights`, write the box `{name}`. It shares everything with the host and its program, `sleep infinity`, is root,
but with these capabilities **and no other**, neither now nor later:

{names}

In addition, no program it starts can ever get more rights than itself (`no_new_privs`).
""": """
Section @@ref:rights@@. Sur `rights`, écrivez la boîte `{name}`. Elle partage tout avec l'hôte et son programme, `sleep infinity`, est root, mais avec
ces capacités **et aucune autre**, ni maintenant ni plus tard :

{names}

De plus, aucun programme qu'elle lance ne peut jamais obtenir plus de droits qu'elle (`no_new_privs`).
""",
    """
**Hint 1.** Section @@ref:rights@@: *Capabilities* for the command `setpriv` and the set to reduce, *no_new_privs* for the mark.
""": """
**Indice 1.** Section @@ref:rights@@ : *Les capacités* pour la commande `setpriv` et l'ensemble à réduire, *no_new_privs* pour la marque.
""",
    """
**Hint 2.**

- `setpriv` writes the names without `cap_`, each one after a `+`, separated by commas, after `-all`.
- `grep -E 'Cap|NoNew' /proc/PID/status` for the process of the box, then `capsh --decode` on `CapBnd` and on `CapEff`: the two masks are the
  same.
- `setpriv: unknown capability`: the name is mistyped, or still has its `cap_`.
""": """
**Indice 2.**

- `setpriv` écrit les noms sans `cap_`, chacun après un `+`, séparés par des virgules, après `-all`.
- `grep -E 'Cap|NoNew' /proc/PID/status` pour le processus de la boîte, puis `capsh --decode` sur `CapBnd` et sur `CapEff` : les deux masques sont
  les mêmes.
- `setpriv: unknown capability` : le nom est mal tapé, ou il a encore son `cap_`.
""",
    """
**Hint 3.** `setpriv --bounding-set=-all,{kept} --inh-caps=-all --no-new-privs <program>`
""": """
**Indice 3.** `setpriv --bounding-set=-all,{kept} --inh-caps=-all --no-new-privs <programme>`
""",
    "exactly the capabilities asked": "exactement les capacités demandées",
    "no new privileges, ever": "aucun nouveau privilège, jamais",
    "Part 7 - Three containers to repair": "Partie 7 - Trois conteneurs à réparer",
    """
The container `{name}` is on `tickets`. It is started by its unit `box@{name}` from its settings, `/srv/boxes/{name}/box.json`: this is
the only file to change. Everything else it does, or is not allowed to do, stays as it is.
""": """
Le conteneur `{name}` est sur `tickets`. Son unité `box@{name}` le lance d'après ses réglages, `/srv/boxes/{name}/box.json` : c'est le seul fichier à
changer. Tout ce qu'il fait d'autre, ou n'a pas le droit de faire, reste tel quel.
""",
    """
**Solution.**

```
{commands}```
""": """
**Solution.** Sur `tickets` :

```
{commands}```
""",
    "Ticket: it sees all the processes of the machine": "Ticket : il voit tous les processus de la machine",
    """
Sections @@ref:ns@@ and @@ref:root@@. *"In `{name}`, `ps` lists every program of the machine, with its arguments. A container should see its
own processes only."*
""": """
Sections @@ref:ns@@ et @@ref:root@@. *« Dans `{name}`, `ps` liste tous les programmes de la machine, avec leurs arguments. Un conteneur ne devrait
voir que ses propres processus. »*
""",
    """
**Hint 1.** Section @@ref:ns@@, the paragraph on `/proc`: what does `ps` read, and which processes does it show?
""": """
**Indice 1.** Section @@ref:ns@@, le paragraphe sur `/proc` : que lit `ps`, et quels processus montre-t-il ?
""",
    """
**Hint 2.** `ls -l /proc/PID/ns/pid` shows that the container does have a PID namespace. Look at the mount of `/proc` in
`/proc/PID/mountinfo` and in the settings: where does it come from?
""": """
**Indice 2.** `ls -l /proc/PID/ns/pid` montre que le conteneur a bien un espace de noms PID. Regardez le montage de `/proc` dans
`/proc/PID/mountinfo` et dans les réglages : d'où vient-il ?
""",
    """
**Hint 3.** In the settings, `/proc` is the one of the host (`bind`). It must be a new one, of the type `proc`, with a `target` and no
`source`. Then `systemctl restart box@{name}`.
""": """
**Indice 3.** Dans les réglages, `/proc` est celui de l'hôte (`bind`). Il en faut un nouveau, du type `proc`, avec un `target` et sans `source`.
Puis `systemctl restart box@{name}`.
""",
    """
The `/proc` of the host was mounted in the container: it shows the PID namespace of the host, whoever reads it.
""": """
Le `/proc` de l'hôte était monté dans le conteneur : il montre l'espace de noms PID de l'hôte, quel que soit celui qui le lit.
""",
    "Ticket: it shows the old release": "Ticket : il montre l'ancienne version",
    """
Section @@ref:layers@@. *"The last layer of the image has the page of release {new}, but `/www/index.html` in `{name}` still says release
{old}."*
""": """
Section @@ref:layers@@. *« La dernière couche de l'image a la page de la version {new}, mais `/www/index.html` dans `{name}` annonce encore la
version {old}. »*
""",
    """
**Hint 1.** Section @@ref:layers@@: when two layers have the same file, which one is seen?
""": """
**Indice 1.** Section @@ref:layers@@ : quand deux couches ont le même fichier, laquelle voit-on ?
""",
    """
**Hint 2.** Look at the page in each directory of `/srv/image`, then at the list `layers` of the settings: it goes from the **lowest** to the
highest, as in `manifest.json`. `/proc/PID/root/www/index.html` is the page that the container sees.
""": """
**Indice 2.** Regardez la page dans chaque répertoire de `/srv/image`, puis la liste `layers` des réglages : elle va de la **plus basse** à la plus
haute, comme dans `manifest.json`. `/proc/PID/root/www/index.html` est la page que voit le conteneur.
""",
    """
**Hint 3.** The layers in the order `1`, `2`, `3`; then `systemctl restart box@{name}`.
""": """
**Indice 3.** Les couches dans l'ordre `1`, `2`, `3` ; puis `systemctl restart box@{name}`.
""",
    """
The layer `2`, with the old page, was above the layer `3`.
""": """
La couche `2`, avec l'ancienne page, était au-dessus de la couche `3`.
""",
    "Ticket: it reaches nothing beyond the machine": "Ticket : il ne joint rien au-delà de la machine",
    """
Section @@ref:net@@. *"`{name}` answers when `tickets` calls it, but it cannot read `http://{client}/`, the page of `client`. `client` knows the
way back."*
""": """
Section @@ref:net@@. *« `{name}` répond quand `tickets` l'appelle, mais il ne peut pas lire `http://{client}/`, la page de `client`. `client` connaît
le chemin du retour. »*
""",
    """
This container is connected to the machine by a cable alone, without a bridge and without address translation.
""": """
Ce conteneur est relié à la machine par un simple câble, sans pont et sans traduction d'adresses.
""",
    """
**Hint 1.** Section @@ref:net@@: what a container needs to leave its own network. `nsenter -t PID -n <command>` runs a command in its network
namespace only.
""": """
**Indice 1.** Section @@ref:net@@ : ce qu'il faut à un conteneur pour sortir de son propre réseau. `nsenter -t PID -n <commande>` exécute une commande
dans son espace de noms réseau seulement.
""",
    """
**Hint 2.** `nsenter -t PID -n ip route` shows the way out, and `ip neigh` in the same place who answers. Which address does `tickets` have at the
other end of the cable (`ip addr show to-{name}`)?
""": """
**Indice 2.** `nsenter -t PID -n ip route` montre le chemin de sortie ; `ip neigh`, au même endroit, dit qui répond. Quelle adresse `tickets` a-t-elle à
l'autre bout du câble (`ip addr show to-{name}`) ?
""",
    """
**Hint 3.** The gateway must be the address of `tickets` on the cable, `{gateway}`: `gateway` in the settings, then
`systemctl restart box@{name}`.
""": """
**Indice 3.** La passerelle doit être l'adresse de `tickets` sur le câble, `{gateway}` : `gateway` dans les réglages, puis
`systemctl restart box@{name}`.
""",
    """
The default route led to {nobody}, an address that nobody has.
""": """
La route par défaut menait à {nobody}, une adresse que personne ne porte.
""",
    "Ticket: it does not stay up": "Ticket : il ne reste pas en marche",
    """
Section @@ref:cgroup@@. *"`{name}` ends as soon as it is started. All it has to do is to fill a table of {table} MiB in `/dev/shm`, and it has a right
to {memory} MiB of memory."*
""": """
Section @@ref:cgroup@@. *« `{name}` s'arrête dès qu'on le démarre. Tout ce qu'il a à faire est de remplir une table de {table} Mio dans `/dev/shm`, et il a
droit à {memory} Mio de mémoire. »*
""",
    """
**Hint 1.** Section @@ref:cgroup@@: what happens to a process above a limit, and which file counts it. The control group of the container is
`/sys/fs/cgroup/{name}`.
""": """
**Indice 1.** Section @@ref:cgroup@@ : ce qui arrive à un processus au-dessus d'une limite, et le fichier qui le compte. Le groupe de contrôle du
conteneur est `/sys/fs/cgroup/{name}`.
""",
    """
**Hint 2.** `dmesg | tail` tells which process was killed, and why. Compare `memory.max` with the {memory} MiB, in the same unit:
1 MiB = 1048576 bytes. A file of `/dev/shm` is memory.
""": """
**Indice 2.** `dmesg | tail` dit quel processus a été tué, et pourquoi. Comparez `memory.max` avec les {memory} Mio, dans la même unité :
1 Mio = 1048576 octets. Un fichier de `/dev/shm` est de la mémoire.
""",
    """
**Hint 3.** {memory} MiB are {right} bytes: `memory` in the settings, then `systemctl restart box@{name}`.
""": """
**Indice 3.** {memory} Mio font {right} octets : `memory` dans les réglages, puis `systemctl restart box@{name}`.
""",
    """
A digit was missing at the end of the limit.
""": """
Il manquait un chiffre à la fin de la limite.
""",
    "Ticket: it is root, and it is refused": "Ticket : il est root, et il essuie un refus",
    """
Section @@ref:rights@@. *"When it starts, `{name}` gives the letter `{letter}` to the user 1000. It is root in there, and yet the letter still
belongs to root."*
""": """
Section @@ref:rights@@. *« Quand il démarre, `{name}` donne la lettre `{letter}` à l'utilisateur 1000. Il y est root, et pourtant la lettre appartient
toujours à root. »*
""",
    """
**Hint 1.** The journal of the unit has the message of the command that failed. Section @@ref:rights@@ says what root is without its
capabilities.
""": """
**Indice 1.** Le journal de l'unité a le message de la commande qui a échoué. La section @@ref:rights@@ dit ce qu'est root sans ses capacités.
""",
    """
**Hint 2.** `Operation not permitted` from `chown`: decode `CapBnd` of the process of the container. Add what is missing, **nothing more**; the names
in the settings are without `cap_`.
""": """
**Indice 2.** `Operation not permitted` de `chown` : décodez le `CapBnd` du processus du conteneur. Ajoutez ce qui manque, **rien de plus** ; les noms
des réglages sont sans `cap_`.
""",
    """
**Hint 3.** `"chown"` in the list `capabilities` of the settings, then `systemctl restart box@{name}`.
""": """
**Indice 3.** `"chown"` dans la liste `capabilities` des réglages, puis `systemctl restart box@{name}`.
""",
    """
Changing the owner of a file needs `CAP_CHOWN`, for root too.
""": """
Changer le propriétaire d'un fichier demande `CAP_CHOWN`, à root aussi.
""",
    "Bonus - A small engine": "Bonus - Un petit moteur",
    "Bonus: mini run": "Bonus : mini run",
    """
On `spaces`, write the program `/usr/local/bin/mini`, a container engine in a few lines:

```
mini run <image.tar> <command> [argument...]
```

- it unpacks the image (an archive as in section @@ref:layers@@: any number of layers, with whiteouts) in a new directory;
- it runs the command in a container on this root, by `pivot_root`: namespaces of its own, the command as process 1, its own `/proc`, nothing
  of the host left;
- it prints what the command prints and ends with **its exit status**;
- it leaves nothing behind: no directory, no mount.

To try it: `/usr/local/share/sre-docker-images/` has archives, `alpine_3.24.tar` for instance. The evaluation runs `mini` on an image of its own.
""": """
Sur `spaces`, écrivez le programme `/usr/local/bin/mini`, un moteur de conteneurs en quelques lignes :

```
mini run <image.tar> <commande> [argument...]
```

- il déballe l'image (une archive comme dans la section @@ref:layers@@ : un nombre quelconque de couches, avec des whiteouts) dans un nouveau
  répertoire ;
- il exécute la commande dans un conteneur sur cette racine, par `pivot_root` : des espaces de noms à lui, la commande comme processus 1, son
  propre `/proc`, rien de l'hôte ;
- il affiche ce qu'affiche la commande et se termine avec **son code de retour** ;
- il ne laisse rien derrière lui : ni répertoire, ni montage.

Pour l'essayer : `/usr/local/share/sre-docker-images/` a des archives, `alpine_3.24.tar` par exemple. L'évaluation lance `mini` sur une image à
elle.
""",
    """
**Hint 1.** Sections @@ref:layers@@ (the archive) and @@ref:root@@ (the root), one after the other. A single directory is enough here, without
overlayfs: unpack the layers over each other, the lowest first.
""": """
**Indice 1.** Les sections @@ref:layers@@ (l'archive) et @@ref:root@@ (la racine), l'une après l'autre. Un seul répertoire suffit ici, sans
overlayfs : déballez les couches les unes sur les autres, la plus basse d'abord.
""",
    """
**Hint 2.**

- For each layer, **before** unpacking it: every `<dir>/.wh.<name>` of `tar -tf` means `rm -rf <dir>/<name>` in the root. Then
  `tar -x --exclude='.wh.*'`.
- To give the command to the inner shell: `unshare ... bash -ec '... exec "$@"' <root> "$@"`; the first word after the script is `$0` there.
- `trap 'rm -rf "$work"' EXIT` removes the directory whatever happens; the mounts went away with their namespace.
- With `set -e`, a command that fails ends `mini` at once: `|| status=$?`, then `exit $status`.
""": """
**Indice 2.**

- Pour chaque couche, **avant** de la déballer : chaque `<rép>/.wh.<nom>` de `tar -tf` veut dire `rm -rf <rép>/<nom>` dans la racine. Puis
  `tar -x --exclude='.wh.*'`.
- Pour passer la commande au shell de l'intérieur : `unshare ... bash -ec '... exec "$@"' <racine> "$@"` ; le premier mot après le script y est `$0`.
- `trap 'rm -rf "$work"' EXIT` supprime le répertoire quoi qu'il arrive ; les montages sont partis avec leur espace de noms.
- Avec `set -e`, une commande qui échoue termine `mini` aussitôt : `|| status=$?`, puis `exit $status`.
""",
    """
**Hint 3.** The loop over the layers, with `$work/image` for the unpacked archive and `$work/root` for the root:

```
for blob in $(jq -r '.[0].Layers[]' "$work/image/manifest.json"); do
    tar -tf "$work/image/$blob" | sed -n 's|\\.wh\\.\\([^/]*\\)$|\\1|p' | while read -r gone; do
        rm -rf "$work/root/$gone"
    done
    tar -xf "$work/image/$blob" -C "$work/root" --exclude='.wh.*'
done
```

then the commands of section @@ref:root@@ on `$work/root`, in `unshare --uts --ipc --pid --mount --fork`.
""": """
**Indice 3.** La boucle sur les couches, avec `$work/image` pour l'archive déballée et `$work/root` pour la racine :

```
for blob in $(jq -r '.[0].Layers[]' "$work/image/manifest.json"); do
    tar -tf "$work/image/$blob" | sed -n 's|\\.wh\\.\\([^/]*\\)$|\\1|p' | while read -r gone; do
        rm -rf "$work/root/$gone"
    done
    tar -xf "$work/image/$blob" -C "$work/root" --exclude='.wh.*'
done
```

puis les commandes de la section @@ref:root@@ sur `$work/root`, dans `unshare --uts --ipc --pid --mount --fork`.
""",
    """
**Solution.** The file `/usr/local/bin/mini`, with `chmod +x`:

```
{program}```
""": """
**Solution.** Le fichier `/usr/local/bin/mini`, avec `chmod +x` :

```
{program}```
""",
    "the layers in their order": "les couches dans leur ordre",
    "the deleted files are gone": "les fichiers supprimés ont disparu",
    "the command alone, without the files of the host": "la commande seule, sans les fichiers de l'hôte",
    "the exit status, and nothing left behind": "le code de retour, et rien laissé derrière",
    "Bonus - A new layer": "Bonus - Une nouvelle couche",
    "Bonus: the changes of a container as a layer": "Bonus : les modifications d'un conteneur sous forme de couche",
    """
Section @@ref:layers@@. On `layers`, `/srv/commit/{name}` is the directory of the changes (`upperdir`) of a container that has ended: files added,
changed and deleted. Do the work of `docker commit`: write the archive `/srv/commit/layer.tar`, a layer with all these changes, that could be put
on top of an image. The directory of the changes stays as it is.
""": """
Section @@ref:layers@@. Sur `layers`, `/srv/commit/{name}` est le répertoire des modifications (`upperdir`) d'un conteneur terminé : des fichiers ajoutés,
modifiés et supprimés. Faites le travail de `docker commit` : écrivez l'archive `/srv/commit/layer.tar`, une couche avec toutes ces modifications,
qu'on pourrait poser sur une image. Le répertoire des modifications reste comme il est.
""",
    """
**Hint 1.** Section @@ref:layers@@: the two forms of a deleted file, the one of overlayfs and the one of an archive.
""": """
**Indice 1.** Section @@ref:layers@@ : les deux formes d'un fichier supprimé, celle d'overlayfs et celle d'une archive.
""",
    """
**Hint 2.** Work on a copy (`cp -a`). `find . -type c` lists the devices; each one becomes an empty file `.wh.<name>` in the same directory. The paths of
the archive start at the root of the container (`etc/...`): make it from inside the directory, and read it again with `tar -tvf`.
""": """
**Indice 2.** Travaillez sur une copie (`cp -a`). `find . -type c` liste les périphériques ; chacun devient un fichier vide `.wh.<nom>` dans le même
répertoire. Les chemins de l'archive partent de la racine du conteneur (`etc/...`) : faites-la depuis l'intérieur du répertoire, et relisez-la avec
`tar -tvf`.
""",
    """
**Hint 3.** In the copy, for the first deleted file:

```
rm {gone}
touch {mark}
```

the same for each device, then `tar -cf /srv/commit/layer.tar .`
""": """
**Indice 3.** Dans la copie, pour le premier fichier supprimé :

```
rm {gone}
touch {mark}
```

la même chose pour chaque périphérique, puis `tar -cf /srv/commit/layer.tar .`
""",
    "the files added and changed": "les fichiers ajoutés et modifiés",
    "the files deleted, as an archive says it": "les fichiers supprimés, comme une archive le dit",
    "Bonus - The standard form": "Bonus - La forme normalisée",
    "Bonus: a bundle for crun": "Bonus : un bundle pour crun",
    """
Section @@ref:oci@@. On `rights`, `/srv/boxes/{name}/rootfs` holds a tree. Make a bundle of `/srv/boxes/{name}`, and write the `start` file that
gives it to `crun`. The box `{name}`, started by its unit as the others, has:

- `sleep infinity` as its program, the given tree as its root;
- the host name `{host}`;
- a memory limit of **{memory} MiB**, set by `crun`.
""": """
Section @@ref:oci@@. Sur `rights`, `/srv/boxes/{name}/rootfs` contient une arborescence. Faites de `/srv/boxes/{name}` un bundle, et écrivez le fichier
`start` qui le donne à `crun`. La boîte `{name}`, démarrée par son unité comme les autres, a :

- `sleep infinity` comme programme, l'arborescence fournie comme racine ;
- le nom d'hôte `{host}` ;
- une limite de mémoire de **{memory} Mio**, posée par `crun`.
""",
    """
**Hint 1.** Section @@ref:oci@@: the command that writes a first `config.json`, and the table of what to change there.
""": """
**Indice 1.** Section @@ref:oci@@ : la commande qui écrit un premier `config.json`, et le tableau de ce qu'il faut y changer.
""",
    """
**Hint 2.**

- `terminal` must be `false`: a unit has no terminal.
- `memory.limit` is in bytes, and `resources` already has a list `devices`: keep it.
- `container ... already exists` at the second start: `start` first removes the old record, whether there is one or not.
- The unit starts in the directory of the box: `crun run <name>` finds the bundle there.
- Check the file with `jq . config.json`.
""": """
**Indice 2.**

- `terminal` doit être `false` : une unité n'a pas de terminal.
- `memory.limit` est en octets, et `resources` a déjà une liste `devices` : gardez-la.
- `container ... already exists` au deuxième démarrage : `start` supprime d'abord l'ancienne trace, qu'il y en ait une ou non.
- L'unité démarre dans le répertoire de la boîte : `crun run <nom>` y trouve le bundle.
- Vérifiez le fichier avec `jq . config.json`.
""",
    """
**Hint 3.** In `config.json`, made by `crun spec`: `args` is `["sleep", "infinity"]`, `terminal` is `false`, `hostname` is `"{host}"`, and in
`linux.resources`:

```
"memory": {{"limit": {limit}}}
```

The file `start`:

```
{start}```
""": """
**Indice 3.** Dans `config.json`, créé par `crun spec` : `args` est `["sleep", "infinity"]`, `terminal` est `false`, `hostname` est `"{host}"`, et dans
`linux.resources` :

```
"memory": {{"limit": {limit}}}
```

Le fichier `start` :

```
{start}```
""",
    """
**Solution.** The bundle:

```
{commands}```

The file `/srv/boxes/{name}/start`:

```
{start}```

then:

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""": """
**Solution.** Le bundle :

```
{commands}```

Le fichier `/srv/boxes/{name}/start` :

```
{start}```

puis :

```
chmod +x /srv/boxes/{name}/start
systemctl enable --now box@{name}
```
""",
    "the program runs on the given tree": "le programme tourne sur l'arborescence fournie",
    "its host name": "son nom d'hôte",
    "its memory limit": "sa limite de mémoire",
    "Bonus - A filter on system calls": "Bonus - Un filtre sur les appels système",
    "Bonus: one system call refused": "Bonus : un appel système refusé",
    """
Section @@ref:oci@@. This bonus **needs the one before**: the bundle of the box `{name}` on `rights`.

Add a seccomp filter to its `config.json`: in this container, the command `{command}` fails with *Operation not permitted*, even for root and in a
directory that may be written (`/dev/shm`). Everything else still works.
""": """
Section @@ref:oci@@. Ce bonus **a besoin du précédent** : le bundle de la boîte `{name}` sur `rights`.

Ajoutez un filtre seccomp à son `config.json` : dans ce conteneur, la commande `{command}` échoue avec *Operation not permitted*, même pour root et dans
un répertoire où l'on peut écrire (`/dev/shm`). Tout le reste fonctionne encore.
""",
    """
**Hint 1.** The end of section @@ref:oci@@ shows a filter with its place in the file, and says why one name is seldom enough.
""": """
**Indice 1.** La fin de la section @@ref:oci@@ montre un filtre avec sa place dans le fichier, et dit pourquoi un seul nom suffit rarement.
""",
    """
**Hint 2.**

- The filter goes into the object `linux`, beside `resources`.
- The manual pages of section 2 of `{command}` name the calls: the command asks for {calls}.
- To test: `crun exec {name} sh`, then `cd /dev/shm`.
""": """
**Indice 2.**

- Le filtre va dans l'objet `linux`, à côté de `resources`.
- Les pages de manuel de la section 2 de `{command}` nomment les appels : la commande demande {calls}.
- Pour tester : `crun exec {name} sh`, puis `cd /dev/shm`.
""",
    """
**Hint 3.** The line `syscalls` of the filter of section @@ref:oci@@ becomes:

```
"syscalls": [{{"names": [{names}], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}}]
```

then `systemctl restart box@{name}`.
""": """
**Indice 3.** La ligne `syscalls` du filtre de la section @@ref:oci@@ devient :

```
"syscalls": [{{"names": [{names}], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}}]
```

puis `systemctl restart box@{name}`.
""",
    "the command is refused": "la commande est refusée",
    "everything else still works": "tout le reste fonctionne encore",
    "the container that saw all the processes": "le conteneur qui voyait tous les processus",
    "the container that showed the old release": "le conteneur qui montrait l'ancienne version",
    "the container without a way out": "le conteneur sans chemin de sortie",
    "the container that did not stay up": "le conteneur qui ne restait pas en marche",
    "the container whose root was refused": "le conteneur dont le root essuyait un refus",
}}
