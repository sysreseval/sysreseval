"""NFS: exports, permanent mounts, identities, NFSv4 behind a firewall, failures and locks, Kerberos, repairs.

The NFS server and its clients live in the kernel, which the machines of a host share, and a rootless machine (Podman) has
no kernel server at all.  Every machine that exports or mounts is therefore a small Debian 13 with a **kernel of its own**
(User Mode Linux, ``lib/uml.py``, image ``storage13``), whose interfaces are on the networks of the lab: the lab is the same
with every engine, and the students may reboot these machines, or cut their power.  Two ordinary machines: the router ``gw``
and the Kerberos server ``kdc``.

- ``files``: a server from nothing: a share writable for one network and read only for the other, one where the root of a
  single machine keeps its rights, a drop box where every file gets the same owner (part 1); a share over TLS (bonus);
- ``pc1``: permanent mounts of ``nas``: NFS 3 read only, NFS 4.2 on demand, one a user mounts; a reboot (part 2);
- ``pc2``: identities: a wrong UID, a wrong GID, a missing account, a code word that root cannot read (part 3, the only typed
  answer); the home directories of ``nas`` mounted by autofs (bonus);
- ``depot`` behind ``gw``: an NFSv4 tree, fixed ports, a firewall: NFS 3 for one network, port 2049 alone for the other
  (part 4);
- ``ledger``, ``pc1``, ``pc2``: ``async`` and a power cut, a share whose disk is not there, a ``soft`` mount with a computed
  delay, a counter that two machines increment under a lock (part 5); quotas a client can read (bonus);
- ``vault``, ``pc2`` and ``kdc``: ``sec=krb5p``, the keys of the machines, a UID that is not enough any more (part 6);
- ``attic``: three tickets, one fault each, drawn among five: a blank in ``/etc/exports``, a user in more than sixteen groups,
  NFS 3 switched off, a disk not mounted at boot, an old address in ``/etc/hosts`` (part 7).

Points: part 1 = 20, part 2 = 18, part 3 = 16, part 4 = 20, part 5 = 16, part 6 = 20, part 7 = 12 (122), bonuses 6 (TLS),
5 (autofs) and 4 (quotas).

Each instance draws (rule 16) the networks and the addresses, the domain and the realm, the names of the shares, of the users
and of the groups, their numbers, the fixed ports, the delays, the number of connections, the limits, the passwords, the code
word and the tickets.

The grading looks at what the servers do: a hidden guest, ``probe``, on both networks, mounts the exports for real
(``lib/nfs_probe.py``), as several users, through both sides of the router, with and without a Kerberos ticket.  A refusal
counts only when what must work works.  The clients are read in ``/proc/mounts``, which never waits for a server.

``final`` (and one ``solve_...`` state per part and per bonus) applies the reference solution; every question ends with its
solution, shown to the instructor only.  The students may start a machine again as it was (``restart_...``).

Written in English first, its French in ``_TRANSLATIONS['fr']``.
"""

import hashlib
import random
import re
import secrets
from dataclasses import dataclass
from typing import Dict, List, Tuple

import kerberos
import nfs
import uml
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ips_from_topology
from net_config import set_ip_forward
from state_helpers import restore_firewall, save_firewall
from sysadmin import groups_cmd, marked_cmd, parse_groups, parse_marked, parse_passwd, parse_snapshot, run_as_cmd, same, stat_cmd
from tls import generate_ca_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("NFS: exports, mounts, identities, NFSv4, Kerberos, failures and repairs",
           fr="NFS : exports, montages, identités, NFSv4, Kerberos, pannes et réparations")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start ... again" (restart_...)

TOPOLOGY = {
    "office": {"pc1": 0, "files": 0, "nas": 0, "ledger": 0, "attic": 0, "gw": 0, "probe": 0},
    "workshop": {"pc2": 0, "files": 1, "nas": 1, "ledger": 1, "vault": 0, "kdc": 0, "gw": 1, "probe": 1},
    "dmz": {"gw": 2, "depot": 0},
}
# the guests: their memory and their disks, in MiB (/dev/ubd<letter>, files with holes)
MEMORY = {"pc1": 128, "pc2": 128, "files": 160, "nas": 160, "depot": 160, "ledger": 160, "vault": 160, "attic": 160, "probe": 160}
DISKS = {"ledger": {"b": 200, "c": 200}, "attic": {"b": 120}}
SERVERS = ("files", "nas", "depot", "ledger", "vault", "attic")
CLIENTS = ("pc1", "pc2", "probe")
FIRST_BOOT = "/var/lib/misc/first-boot"
ABOUT = "about.txt"
NOBODY = (65534, 65534)
TREE = "/srv/nfs"
HOMES = "/srv/homes"
AUTO_HOMES = "/homes"
CA_DIRECTORY = "/root/ca"
CA_FILE = "/usr/local/share/ca-lab/ca.crt"
SIGNED = "signed.txt"
RETRANS = 3                             # of the reference solution of part 5
PROBE_UID = 5123                        # an account nobody has
PROBE_TIMEOUT = 150                     # seconds: the servers that do not answer are waited for

# The names of the course (photos, music, server, marie...) are in none of these lists
SHARES = ("plans", "minutes", "press", "manuals", "drawings", "recipes", "scores", "invoices", "maps", "surveys", "lectures",
          "catalog", "sounds", "quotes", "contracts", "library", "orders", "training", "videos", "scans", "stock", "reports",
          "models", "patterns", "novels", "journals", "posters", "budgets")
USERS = ("alice", "bruno", "chloe", "david", "elena", "farid", "gloria", "hugo", "irene", "jonas", "karim", "lucia", "milan",
         "nadia", "oscar", "petra", "quentin", "rosa", "stefan", "tania")
TEAMS = ("editors", "authors", "planners", "builders", "gardeners", "weavers", "sculptors")
DOMAINS = ("atlas", "boreal", "cobalt", "ember", "fjord", "garnet", "harbor", "indigo", "jasper", "lagoon", "meadow", "onyx")
CODE_WORDS = ("amber", "basalt", "cedar", "comet", "coral", "falcon", "glacier", "heron", "juniper", "kestrel", "lantern",
              "maple", "nimbus", "orchid", "pebble", "raven", "saffron", "tundra", "walnut", "zephyr")

# the faults of part 7
SPACE, GROUPS, VERSION, UNMOUNTED, STALE = "space", "groups", "version", "unmounted", "stale"
TICKETS = (SPACE, GROUPS, VERSION, UNMOUNTED, STALE)
MANY_GROUPS = 20


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    domain: str
    # part 1
    open_share: str
    admin_share: str
    drop_share: str
    collector: str
    # part 2
    v3_share: str
    auto_share: str
    user_share: str
    idle: int                   # seconds
    nconnect: int
    # part 3
    studio: str
    moved: str                  # the account of pc2 whose UID is that of the next one
    joined: str                 # the account to make
    team: str
    team_gid: int
    team_wrong_gid: int
    code_uid: int
    code_word: str
    # part 4
    tree_a: str
    tree_b: str
    mountd_port: int
    statd_port: int
    lockd_port: int
    # part 5
    books: str
    patience: int               # seconds
    # part 6
    secret_share: str
    holder: str
    snoop: str
    holder_password: str
    snoop_password: str
    admin_password: str
    # part 7
    tickets: List[str]
    ticket_shares: Dict[str, str]
    member: str
    groups_base: int
    # bonuses
    tls_share: str
    ca_cert: str
    ca_key: str
    homes: List[str]
    homes_idle: int
    quota_share: str
    limited: str
    soft_mib: int
    hard_mib: int
    # the number of each user, the same on every machine but for the fault of part 3
    uids: Dict[str, int]

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        shares = iter(rnd.sample(SHARES, len(SHARES)))
        users = iter(rnd.sample(USERS, len(USERS)))
        ports = iter(rnd.sample(range(20001, 29999), 3))
        gids = iter(rnd.sample(range(3001, 3999), 2))
        domain = rnd.choice(DOMAINS)

        def password() -> str:
            return f"{'-'.join(rnd.sample(CODE_WORDS, 2))}-{rnd.randrange(100, 999)}"

        people = dict(collector=next(users), moved=next(users), joined=next(users), holder=next(users), snoop=next(users),
                      member=next(users), limited=next(users))
        homes = [next(users) for _ in range(4)]
        numbers = iter(rnd.sample(range(2001, 2999), len(people) + len(homes) + 1))
        uids = {user: next(numbers) for user in (*people.values(), *homes)}
        ca_cert, ca_key = generate_ca_pem(f"{domain} lab CA", key_size=2048)
        soft = rnd.randrange(20, 41, 5)
        data = cls(
            seed=secrets.token_hex(8), domain=f"{domain}.lan",
            open_share=next(shares), admin_share=next(shares), drop_share=next(shares),
            v3_share=next(shares), auto_share=next(shares), user_share=next(shares),
            idle=rnd.randrange(20, 56, 5), nconnect=rnd.choice((2, 3, 4, 5, 6)),
            studio=next(shares), team=rnd.choice(TEAMS), team_gid=next(gids), team_wrong_gid=next(gids),
            code_uid=next(numbers), code_word=password(),
            tree_a=next(shares), tree_b=next(shares), mountd_port=next(ports), statd_port=next(ports), lockd_port=next(ports),
            books=next(shares), patience=rnd.randrange(8, 25, 2),
            secret_share=next(shares), holder_password=password(), snoop_password=password(), admin_password=password(),
            tickets=rnd.sample(TICKETS, 3), ticket_shares={fault: next(shares) for fault in TICKETS},
            groups_base=rnd.randrange(4000, 4900, 100),
            tls_share=next(shares), ca_cert=ca_cert, ca_key=ca_key,
            homes=homes, homes_idle=rnd.randrange(65, 176, 10),
            quota_share=next(shares), soft_mib=soft, hard_mib=soft + rnd.randrange(10, 26, 5),
            uids=uids, **people)
        data.nets.office, data.nets.workshop, data.nets.dmz = random_ipv4networks([24, 24, 24], from_private_network=True)
        random_ips_from_topology(data, TOPOLOGY)
        return data

    @property
    def realm(self) -> str:
        return self.domain.upper()

    @property
    def admin(self) -> str:
        return f"admin/admin@{self.realm}"

    @property
    def members_gid(self) -> int:
        """The group that opens the share of the ticket *groups*: the last of the many groups of its user."""
        return self.groups_base + MANY_GROUPS

    def ip(self, machine: str, net: str) -> str:
        """The address of a machine on one network."""
        alone = sum(machine in members for members in TOPOLOGY.values()) == 1
        return str(getattr(self.ips, machine if alone else f"{machine}_{net}").ip)


# ---------------------------------------------------------------------------
# what is on the machines at the start (deterministic from Data)
# ---------------------------------------------------------------------------


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def about(d, share: str) -> str:
    """The file ``about.txt`` of a share, which the grader reads through NFS."""
    rnd = _rnd(d, f"about {share}")
    return f"{share}: {' '.join(rnd.sample(CODE_WORDS, 6))}\nreference {rnd.randrange(10 ** 9):09d}\n"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _nets(machine: str) -> List[str]:
    return [net for net, members in TOPOLOGY.items() if machine in members]


def hosts(d, machine: str) -> str:
    """The lines of /etc/hosts of a machine: every one it can reach, under its full name and its short one."""
    own, lines = _nets(machine), []
    for other in sorted({m for members in TOPOLOGY.values() for m in members} - {"probe"} | {machine}):
        nets = _nets(other)
        common = [net for net in nets if net in own]
        if not common and "depot" not in (machine, other):
            continue
        lines.append(f"{d.ip(other, (common or nets)[0])} {other}.{d.domain} {other}\n")
    return "".join(lines)


def network(d, machine: str) -> str:
    """The lines of a script that put a guest on its networks."""
    addresses = {f"eth{TOPOLOGY[net][machine]}": [f"{d.ip(machine, net)}/24"] for net in _nets(machine)}
    if machine == "depot":
        routes = [("eth0", "0.0.0.0/0", d.ip("gw", "dmz"))]
    elif machine in CLIENTS:
        routes = [("eth0", str(d.nets.dmz), d.ip("gw", _nets(machine)[0]))]
    else:
        routes = []
    return uml.network_script(addresses, routes, hosts(d, machine)) + f"cat /proc/sys/kernel/random/boot_id > {FIRST_BOOT}\n"


def _user(d, name: str, number: int = 0, home: bool = False) -> str:
    number = number or d.uids[name]
    return f"groupadd -g {number} {name}\nuseradd {'-m' if home else '-M'} -s /bin/bash -u {number} -g {number} {name}\n"


def _share(d, share: str, mode: str = "755", owner: str = "root:root", root: str = "/srv") -> str:
    return uml.write_file(f"{root}/{share}/{ABOUT}", about(d, share)) + f"chmod {mode} {root}/{share}\nchown {owner} {root}/{share}\n"


def _export(*lines: str) -> str:
    """The lines of a script that put lines in /etc/exports, in place of those of the same directories."""
    script = "touch /etc/exports\n"
    for line in lines:
        script += f"sed -i '\\#^{line.split()[0]}[[:space:]]#d' /etc/exports\necho '{line}' >> /etc/exports\n"
    return script


def _fstab(source: str, directory: str, options: str, fstype: str = "nfs", last: str = "0 0") -> str:
    """The lines of a script that write one line of /etc/fstab, in place of that of the same directory."""
    return (f"mkdir -p {directory}\nsed -i '\\#[[:space:]]{directory}[[:space:]]#d' /etc/fstab\n"
            f"echo '{source} {directory} {fstype} {options} {last}' >> /etc/fstab\nsystemctl daemon-reload\n")


def _server(restart: bool = True) -> str:
    return "systemctl enable -q nfs-server\n" + ("systemctl restart nfs-server\n" if restart else "")


def _krb5_conf(d) -> str:
    kdc = f"kdc.{d.domain}"
    return kerberos.render_krb5_conf(d.realm, {d.realm: (kdc, kdc)}, domain_realm=[(f".{d.domain}", d.realm), (d.domain, d.realm)])


ADD_ENTRIES = """#!/bin/bash
# add-entries FILE N: adds 1 to the number in FILE, N times; each time under a lock, so that several machines may do it at once
[ $# -eq 2 ] || { echo "usage: add-entries FILE N" >&2; exit 2; }
for ((i = 0; i < $2; i++)); do
  (
    flock 9
    n=$(cat "$1" 2>/dev/null)
    echo $((${n:-0} + 1)) > "$1"
  ) 9>> "$1.lock"
done
echo "$2 added, the file says $(cat "$1")"
"""

POWER_CUT = """#!/bin/bash
# power-cut [FILE]: the power of this machine fails at once; with FILE, as soon as that file has something in it
sync    # what was done here before is not at stake
if [ $# -eq 1 ]; then
  echo "waiting for $1..."
  until [ -s "$1" ]; do sleep 0.1; done
  sleep 0.5
fi
echo "power cut"
echo 1 > /proc/sys/kernel/sysrq
echo b > /proc/sysrq-trigger
"""


def given_files(d) -> str:
    return (_share(d, d.open_share, "777") + _share(d, d.admin_share) + _user(d, d.collector)
            + _share(d, d.drop_share, "755", f"{d.collector}:{d.collector}") + _share(d, d.tls_share)
            + uml.write_file(f"{CA_DIRECTORY}/ca.crt", d.ca_cert) + uml.write_file(f"{CA_DIRECTORY}/ca.key", d.ca_key, 0o600))


def given_nas(d) -> str:
    office, workshop = d.nets.office, d.nets.workshop
    script = "".join(_share(d, share, "777") for share in (d.v3_share, d.auto_share, d.user_share))
    # the server looks for the groups of a user in its own files (manage-gids of Debian): it knows the two members
    script += _share(d, d.studio) + _user(d, d.moved) + _user(d, d.joined)
    script += f"groupadd -g {d.team_gid} {d.team}\nusermod -aG {d.team} {d.moved}\nusermod -aG {d.team} {d.joined}\n"
    top = f"/srv/{d.studio}"
    for user in (d.moved, d.joined):
        number = d.uids[user]
        script += uml.write_file(f"{top}/{user}/notes.txt", f"notes of {user}\n", 0o600, f"{number}:{number}")
        script += f"chown {number}:{number} {top}/{user}\nchmod 700 {top}/{user}\n"
    script += uml.write_file(f"{top}/{d.team}/agenda.txt", f"agenda of the {d.team}\n", 0o660, f"0:{d.team_gid}")
    script += f"chown 0:{d.team_gid} {top}/{d.team}\nchmod 2770 {top}/{d.team}\n"
    script += uml.write_file(f"{top}/direction/code.txt", f"the code word is {d.code_word}\n", 0o400, f"{d.code_uid}:{d.code_uid}")
    script += f"chown {d.code_uid}:{d.code_uid} {top}/direction\nchmod 700 {top}/direction\n"
    for user in d.homes:
        script += _share(d, user, "755", f"{d.uids[user]}:{d.uids[user]}", HOMES)
    return script + _export(*(f"/srv/{share} {office}(rw,no_subtree_check)" for share in (d.v3_share, d.auto_share, d.user_share)),
                            f"{top} {workshop}(rw,no_subtree_check)", f"{HOMES} {workshop}(rw,no_subtree_check)") + _server()


def given_depot(d) -> str:
    return _share(d, d.tree_a, root="/data") + _share(d, d.tree_b, root="/opt") + f"mkdir -p {TREE}\n"


def given_ledger(d) -> str:
    script = uml.write_file("/usr/local/sbin/power-cut", POWER_CUT, 0o755) + _user(d, d.limited)
    for letter, share in (("b", d.books), ("c", d.quota_share)):
        script += f"mkfs.ext4 -q /dev/ubd{letter}\n" + _fstab(f"/dev/ubd{letter}", f"/srv/{share}", "defaults", "ext4", "0 2")
        script += f"mount /srv/{share}\n" + _share(d, share, "777")
    both = (d.nets.office, d.nets.workshop)
    return script + _export(f"/srv/{d.books} " + " ".join(f"{net}(rw,async,no_subtree_check)" for net in both),
                            f"/srv/{d.quota_share} " + " ".join(f"{net}(rw,no_subtree_check)" for net in both)) + _server()


def given_vault(d) -> str:
    top = f"/srv/{d.secret_share}"
    number = d.uids[d.holder]
    return (_user(d, d.holder) + _user(d, d.snoop) + uml.write_file("/etc/krb5.conf", _krb5_conf(d)) + _share(d, d.secret_share)
            + uml.write_file(f"{top}/{d.holder}/{ABOUT}", about(d, d.holder), 0o600, f"{number}:{number}")
            + f"chown {number}:{number} {top}/{d.holder}\nchmod 700 {top}/{d.holder}\n")


def _many_groups(d) -> str:
    """The user of the ticket *groups* and its groups: the same on attic and on pc1."""
    names = [f"project{i:02d}" for i in range(1, MANY_GROUPS + 1)]
    return (_user(d, d.member) + "".join(f"groupadd -g {d.groups_base + i} {name}\n" for i, name in enumerate(names, 1))
            + f"usermod -aG {','.join(names)} {d.member}\n")


def given_attic(d) -> str:
    office = d.nets.office
    script = _many_groups(d) if GROUPS in d.tickets else ""
    exports, conf = [], []
    for fault in d.tickets:
        share = d.ticket_shares[fault]
        line = f"/srv/{share} {office}(rw,no_subtree_check)"
        if fault == UNMOUNTED:
            script += ("mkfs.ext4 -q /dev/ubdb\n" + _fstab("/dev/ubdb", f"/srv/{share}", "noauto", "ext4", "0 2")
                       + f"mount /srv/{share}\n" + _share(d, share, "777") + f"umount /srv/{share}\n")
        elif fault == GROUPS:
            script += _share(d, share, "2770", f"root:{d.members_gid}")
            conf.append("[mountd]\nmanage-gids=n\n")
        else:
            script += _share(d, share, "777")
        if fault == SPACE:
            line = f"/srv/{share} {office} (rw,no_subtree_check)"
        elif fault == STALE:
            line = f"/srv/{share} pc1(rw,no_subtree_check)"
            last = int(d.ip("pc1", "office").rsplit(".", 1)[1])
            free = next(n for n in _rnd(d, "old address").sample(range(2, 254), 60)
                        if n != last and f"{office.network_address + n}" not in {d.ip(m, "office") for m in TOPOLOGY["office"]})
            script += f"sed -i 's/^{re.escape(d.ip('pc1', 'office'))} /{office.network_address + free} /' /etc/hosts\n"
        elif fault == VERSION:
            conf.append("[nfsd]\nvers3=n\n")
        exports.append(line)
    if conf:
        script += uml.write_file("/etc/nfs.conf.d/local.conf", "".join(conf))
    return script + _export(*exports) + _server()


def given_pc1(d) -> str:
    return (uml.write_file("/usr/local/bin/add-entries", ADD_ENTRIES, 0o755) + uml.write_file(CA_FILE, d.ca_cert)
            + _user(d, d.collector, home=True) + (_many_groups(d) if GROUPS in d.tickets else ""))


def given_pc2(d) -> str:
    """The account *moved* has the number of *joined*, who has none; its files are in two places."""
    wrong = d.uids[d.joined]
    script = (uml.write_file("/usr/local/bin/add-entries", ADD_ENTRIES, 0o755)
              + f"groupadd -g {d.team_wrong_gid} {d.team}\n" + _user(d, d.moved, wrong, home=True)
              + f"usermod -aG {d.team} {d.moved}\n"
              + uml.write_file(f"/home/{d.moved}/draft.txt", "a draft\n", 0o600, f"{d.moved}:{d.moved}")
              + uml.write_file(f"/var/lib/{d.studio}/{d.moved}.db", "settings\n", 0o600, f"{d.moved}:{d.moved}")
              + _user(d, d.holder, home=True) + _user(d, d.snoop, home=True) + uml.write_file("/etc/krb5.conf", _krb5_conf(d)))
    return (script + _fstab(f"nas:/srv/{d.studio}", f"/mnt/{d.studio}", "defaults")
            + _fstab(f"ledger:/srv/{d.books}", f"/mnt/{d.books}", "vers=3,nolock") + "mount -a -t nfs\n")


def given_probe(d) -> str:
    return (nfs.install_probe() + _user(d, d.holder) + uml.write_file("/etc/krb5.conf", _krb5_conf(d))
            + nfs.keytab_script(f"nfs/probe.{d.domain}@{d.realm}", d.admin, d.admin_password)
            + uml.write_file(CA_FILE, d.ca_cert)
            + uml.write_file("/etc/tlshd.conf", f"[authenticate.client]\nx509.truststore= {CA_FILE}\n")
            + "systemctl enable -q nfs-client.target tlshd rpc-statd\nsystemctl start nfs-client.target tlshd rpc-statd\n")


def mount_again(d, server: str) -> str:
    """For a client whose *server* has just started from nothing: what it had mounted from it is stale, and stops every
    command that meets it.  Taken away (the helper umount.nfs would ask the server), then mounted again by /etc/fstab."""
    addresses = "|".join(f"*,addr={d.ip(server, net)},*" for net in _nets(server))
    return f"""\
mounts=$(tac /proc/mounts)
while read -r _ dir type options _; do
  case $type in nfs|nfs4) ;; *) continue ;; esac
  case ",$options," in {addresses}) ;; *) continue ;; esac
  umount -i -l "$dir" || continue
  if ! grep -q " $dir autofs " /proc/mounts; then timeout 15 mount -o retry=0 "$dir" || true; fi
done <<< "$mounts"
"""


GIVEN = {"files": given_files, "nas": given_nas, "depot": given_depot, "ledger": given_ledger, "vault": given_vault,
         "attic": given_attic, "pc1": given_pc1, "pc2": given_pc2, "probe": given_probe}


def kdc_script(d) -> str:
    """A new realm: the administrator and the two users (the machines have no principal yet)."""
    add = "".join(f"kadmin.local -q 'addprinc -pw {password} {who}' && "
                  for who, password in (("admin/admin", d.admin_password), (d.holder, d.holder_password), (d.snoop, d.snoop_password)))
    return (f"pkill -x krb5kdc; pkill -x kadmind; rm -f /var/lib/krb5kdc/principal* /etc/krb5kdc/stash; "
            f"kdb5_util create -s -r {d.realm} -P {d.seed} && {add}{KDC_START}")


KDC_START = "krb5kdc && kadmind && sleep 1 && pgrep -x krb5kdc && pgrep -x kadmind"


# ---------------------------------------------------------------------------
# the reference solutions: [(step, machine, script)], the servers first
# ---------------------------------------------------------------------------

Solution = List[Tuple[int, str, str]]


def exports_part1(d) -> List[str]:
    office, workshop = d.nets.office, d.nets.workshop
    number = d.uids[d.collector]
    drop = f"(rw,all_squash,anonuid={number},anongid={number},no_subtree_check)"
    return [f"/srv/{d.open_share} {office}(rw,no_subtree_check) {workshop}(ro,no_subtree_check)",
            f"/srv/{d.admin_share} {d.ip('pc1', 'office')}(rw,no_root_squash,no_subtree_check) {office}(ro,no_subtree_check)",
            f"/srv/{d.drop_share} {office}{drop} {workshop}{drop}"]


def solve_part1(d) -> Solution:
    return [(1, "files", _export(*exports_part1(d)) + _server())]


def fstab_part2(d) -> List[Tuple[str, str, str]]:
    return [(f"nas:/srv/{d.v3_share}", f"/mnt/{d.v3_share}", "vers=3,ro,_netdev"),
            (f"nas:/srv/{d.auto_share}", f"/mnt/{d.auto_share}",
             f"vers=4.2,nconnect={d.nconnect},x-systemd.automount,x-systemd.idle-timeout={d.idle},_netdev"),
            (f"nas:/srv/{d.user_share}", f"/mnt/{d.user_share}", "noauto,user")]


def solve_part2(d) -> Solution:
    """Without its reboot, done by the state."""
    return [(2, "pc1", "".join(_fstab(*line) for line in fstab_part2(d))
             + f"mountpoint -q /mnt/{d.v3_share} || mount /mnt/{d.v3_share}\nsystemctl start mnt-{d.auto_share}.automount\n")]


def solve_part3(d) -> Solution:
    right, wrong = d.uids[d.moved], d.uids[d.joined]
    return [(2, "pc2", f"""\
if [ $(id -u {d.moved}) != {right} ]; then
  groupmod -g {right} {d.moved}
  usermod -u {right} {d.moved}
  find / -xdev -uid {wrong} -exec chown -h {d.moved} {{}} +
  find / -xdev -gid {wrong} -exec chgrp -h {d.moved} {{}} +
  groupmod -g {d.team_gid} {d.team}
  groupadd -g {wrong} {d.joined}
  useradd -m -s /bin/bash -u {wrong} -g {wrong} -G {d.team} {d.joined}
fi
""")]


def nfs_conf(d) -> str:
    return (f"[mountd]\nport={d.mountd_port}\n[statd]\nport={d.statd_port}\n"
            f"[lockd]\nport={d.lockd_port}\nudp-port={d.lockd_port}\n")


def ruleset(d) -> str:
    depot = d.ip("depot", "dmz")
    every = f"{nfs.PORT_RPCBIND}, {nfs.PORT_NFS}, {d.mountd_port}, {d.statd_port}, {d.lockd_port}"
    return f"""\
flush ruleset

table inet filter {{
    chain forward {{
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr {d.nets.office} ip daddr {depot} tcp dport {{ {every} }} accept
        ip saddr {d.nets.office} ip daddr {depot} udp dport {{ {nfs.PORT_RPCBIND}, {d.mountd_port}, {d.statd_port}, {d.lockd_port} }} accept
        ip saddr {d.nets.workshop} ip daddr {depot} tcp dport {nfs.PORT_NFS} accept
    }}
}}
"""


def exports_part4(d) -> List[str]:
    who = f"{d.nets.office}(ro,no_subtree_check) {d.nets.workshop}(ro,no_subtree_check)"
    return [f"{TREE} {who.replace('(ro', '(ro,fsid=0')}", f"{TREE}/{d.tree_a} {who}", f"{TREE}/{d.tree_b} {who}"]


def solve_part4(d) -> Solution:
    binds = "".join(_fstab(source, f"{TREE}/{name}", "bind", "none") + f"mountpoint -q {TREE}/{name} || mount {TREE}/{name}\n"
                    for source, name in ((f"/data/{d.tree_a}", d.tree_a), (f"/opt/{d.tree_b}", d.tree_b)))
    return [(1, "depot", binds + uml.write_file("/etc/nfs.conf.d/ports.conf", nfs_conf(d)) + _export(*exports_part4(d))
             + "systemctl restart rpc-statd\n" + _server())]


def exports_part5(d) -> str:
    return f"/srv/{d.books} " + " ".join(f"{net}(rw,sync,mountpoint,no_subtree_check)" for net in (d.nets.office, d.nets.workshop))


def soft_options(d) -> str:
    return f"vers=3,soft,timeo={d.patience * 10 // (RETRANS + 1)},retrans={RETRANS}"


def solve_part5(d) -> Solution:
    place = f"/mnt/{d.books}"
    again = f"mountpoint -q {place} && umount {place}\nmount {place}\n"
    return [(1, "ledger", _export(exports_part5(d)) + "exportfs -ra\n"),
            (2, "pc1", _fstab(f"ledger:/srv/{d.books}", place, soft_options(d)) + again),
            (2, "pc2", _fstab(f"ledger:/srv/{d.books}", place, "vers=3") + again)]


def export_part6(d) -> str:
    return f"/srv/{d.secret_share} {d.nets.workshop}(rw,sec=krb5p,no_subtree_check)"


def solve_part6(d) -> Solution:
    place = f"/mnt/{d.secret_share}"
    ticket = (f"echo {d.holder_password} | kinit {d.holder} > /dev/null && echo signed > {place}/{d.holder}/{SIGNED}; s=$?; "
              f"kdestroy; exit $s")
    return [(1, "vault", nfs.keytab_script(f"nfs/vault.{d.domain}@{d.realm}", d.admin, d.admin_password)
             + _export(export_part6(d)) + _server()),
            (2, "pc2", nfs.keytab_script(f"nfs/pc2.{d.domain}@{d.realm}", d.admin, d.admin_password)
             + "systemctl enable -q nfs-client.target\nsystemctl start nfs-client.target\nsystemctl restart rpc-gssd\n"
             + _fstab(f"vault:/srv/{d.secret_share}", place, "vers=4.2,sec=krb5p") + f"mountpoint -q {place} || mount {place}\n"
             + f"{run_as_cmd(d.holder, ticket)}\n")]


def solve_ticket(d, fault: str) -> str:
    share = d.ticket_shares[fault]
    return {
        SPACE: _export(f"/srv/{share} {d.nets.office}(rw,no_subtree_check)") + "exportfs -ra\n",
        GROUPS: "sed -i 's/^manage-gids=n$/manage-gids=y/' /etc/nfs.conf.d/local.conf\nsystemctl restart nfs-server\n",
        VERSION: "sed -i 's/^vers3=n$/vers3=y/' /etc/nfs.conf.d/local.conf\nsystemctl restart nfs-server\n",
        UNMOUNTED: _fstab("/dev/ubdb", f"/srv/{share}", "defaults", "ext4", "0 2")
        + f"mountpoint -q /srv/{share} || mount /srv/{share}\nexportfs -ra\n",
        STALE: f"sed -i 's/^[0-9.]* pc1\\./{d.ip('pc1', 'office')} pc1./' /etc/hosts\nexportfs -ra\n",
    }[fault]


def solve_part7(d) -> Solution:
    return [(1, "attic", "".join(solve_ticket(d, fault) for fault in d.tickets))]


def solve_tls(d) -> Solution:
    name = f"files.{d.domain}"
    return [(1, "files", f"""\
openssl req -newkey rsa:2048 -nodes -subj /CN={name} -addext subjectAltName=DNS:{name} -keyout /etc/ssl/private/nfs.key -out /tmp/nfs.csr
openssl x509 -req -in /tmp/nfs.csr -CA {CA_DIRECTORY}/ca.crt -CAkey {CA_DIRECTORY}/ca.key -CAcreateserial -days 365 -copy_extensions copy -out /etc/ssl/certs/nfs.crt
""" + uml.write_file("/etc/tlshd.conf", "[authenticate.server]\nx509.certificate= /etc/ssl/certs/nfs.crt\nx509.private_key= /etc/ssl/private/nfs.key\n")
             + "systemctl enable -q tlshd\nsystemctl restart tlshd\n"
             + _export(f"/srv/{d.tls_share} {d.nets.office}(ro,xprtsec=tls,no_subtree_check)") + _server()),
            (2, "pc1", uml.write_file("/etc/tlshd.conf", f"[authenticate.client]\nx509.truststore= {CA_FILE}\n")
             + "systemctl enable -q tlshd\nsystemctl restart tlshd\n"
             + _fstab(f"{name}:/srv/{d.tls_share}", f"/mnt/{d.tls_share}", "ro,xprtsec=tls")
             + f"mountpoint -q /mnt/{d.tls_share} || mount /mnt/{d.tls_share}\n")]


def solve_autofs(d) -> Solution:
    return [(2, "pc2", uml.write_file("/etc/auto.master.d/homes.autofs", f"{AUTO_HOMES} /etc/auto.homes --timeout={d.homes_idle}\n")
             + uml.write_file("/etc/auto.homes", f"* -fstype=nfs4 nas:{HOMES}/&\n")
             + "systemctl enable -q autofs\nsystemctl restart autofs\n")]


def solve_quota(d) -> Solution:
    share = f"/srv/{d.quota_share}"
    return [(1, "ledger", f"""\
if ! tune2fs -l /dev/ubdc | grep -q '^Filesystem features:.* quota'; then
  systemctl stop nfs-server
  umount {share}
  tune2fs -O quota /dev/ubdc
{_fstab('/dev/ubdc', share, 'defaults,usrquota', 'ext4', '0 2')}  mount {share}
  systemctl start nfs-server
fi
setquota -u {d.limited} {d.soft_mib}M {d.hard_mib}M 0 0 {share}
systemctl enable -q quotarpc
systemctl restart quotarpc
""")]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "pc1": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "pc2": {**uml.GUEST_MACHINE, "color": "lightyellow"},
        "files": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "depot": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "ledger": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "vault": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "attic": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "gw": {"image": sre_docker_image("base13"), "color": "lightgreen"},
        "nas": {**uml.GUEST_MACHINE, "color": "lightgrey", "allow_connection": False},
        "kdc": {"image": sre_docker_image("identity13"), "color": "lightgrey", "allow_connection": False},
        "probe": {**uml.GUEST_MACHINE, "hidden": True, "allow_connection": False},          # the client of the grader
    }
    _network_specs = {"office": {"mode": "switch"}, "workshop": {"mode": "switch"}, "dmz": {"mode": "cable-hub"}}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What NFS does"), tag="why")
            + tr("""

**NFS** (*Network File System*) lets a machine use a directory of another one as if it were its own. The **server** *exports*
the directory, the **client** *mounts* it; programs then open, read and write files there without knowing where they are.

```
 client                                           server
 /mnt/photos/a.jpg  --- open, read, write --->    /srv/photos/a.jpg   (ext4, XFS...)
```

Both ends are in the kernel. Two families of versions are in use:

| | NFS 3 | NFS 4 (4.0, 4.1, 4.2) |
|---|---|---|
| ports | 2049, 111 (`rpcbind`), and three that change at each start | **2049** only |
| finding an export | a separate protocol, *mount* (`rpc.mountd`) | in NFS itself: one tree, from the root `/` |
| locks | a separate protocol, *NLM* (`lockd`, `rpc.statd`) | in NFS itself |
| state | none: the server remembers nothing of its clients | sessions, open files, locks |
| identities | numbers (UID, GID) | numbers, or names with Kerberos |

A client that does not ask for a version gets the highest that both know: 4.2 on a current Linux.
""")
            + info_subtitle(tr("A server: /etc/exports"), tag="server")
            + tr("""

The package is `nfs-kernel-server`, the service `nfs-server`:

```
systemctl enable --now nfs-server        # now, and at each boot
```

`/etc/exports` has one line per directory: the directory, then its clients, each with its options **in parentheses, without a
blank before them**:

```
/srv/photos   192.0.2.0/24(rw,no_subtree_check)  198.51.100.7(ro,no_subtree_check)
/srv/music    *(ro,no_subtree_check)
```

A client is a network, an address, a name of machine, or `*` for anybody. When several fit, an address or a name wins over a
network.

| option | meaning | default |
|---|---|---|
| `ro` / `rw` | read only / read and write | `ro` |
| `sync` / `async` | answer once the data is on the disk / before | `sync` |
| `root_squash` / `no_root_squash` | root of the client becomes `nobody` / stays root | `root_squash` |
| `all_squash` | every user becomes `nobody` | no |
| `anonuid=`, `anongid=` | the numbers used in place of those of `nobody` | 65534 |
| `sec=` | how users are recognised (section @@ref:kerberos@@) | `sys` |
| `no_subtree_check` | do not check at each request that the file is under the exported directory (recommended) | yes |

After a change, nothing is restarted:

```
exportfs -ra        # read /etc/exports again
exportfs -s         # what is exported now, with every option, defaults included
```

`exportfs -s` is the first thing to read when a client does not get what you expect: it shows what the server **understood**.

An export opens a door, the permissions of the files still apply behind it: a directory exported `rw` that belongs to root in mode
755 can be written by nobody else.
""")
            + info_subtitle(tr("Who is who: UID, GID, root"), tag="identity")
            + tr("""

By default (`sec=sys`), the client tells the server the **numbers** of the user, UID and GIDs, and the server believes them. Names
are not sent. Two consequences:

- the same person must have **the same numbers on every machine**. With the UID 1500 on the server and 1501 on the client,
  `marie` is a stranger to the files of `marie`, and whoever has the UID 1500 on the client is at home in them;
- root of a client can take any UID (`su`, `useradd -u`): `sec=sys` protects against mistakes, not against the administrator of a
  client.

root itself is a special case: by default, `root_squash` turns it into `nobody`. This is why `root` of a client may be refused a file
that an ordinary user reads.

```
ls -ln /mnt/photos          # the numbers, as the server has them
id marie                    # those of an account here
```

To change the numbers of an account, in this order, and logged out:

```
groupmod -g 1500 marie
usermod -u 1500 marie                  # the files of the home directory get the new UID too, not the new GID
find / -xdev -uid 1501                 # what still has the old UID, elsewhere: chown
find / -xdev -gid 1501                 # what still has the old GID, everywhere: chgrp
```

**More than sixteen groups.** A request of `sec=sys` has room for 16 GIDs; those after are lost. With `manage-gids=y` in the section
`[mountd]` of `/etc/nfs.conf` (the setting of Debian), the server ignores the list of the client and looks up the groups of the user
**in its own** `/etc/group`.
""")
            + info_subtitle(tr("A client: mounting"), tag="mount")
            + tr("""

```
showmount -e server                                      # the exports (NFS 3 only: it asks rpc.mountd)
mount -t nfs server:/srv/photos /mnt/photos              # the highest version
mount -t nfs -o vers=3,ro server:/srv/photos /mnt/photos
umount /mnt/photos
findmnt -t nfs,nfs4                                      # what is mounted, and the options really used
```

For each boot, a line of `/etc/fstab`:

```
server:/srv/photos  /mnt/photos  nfs  vers=4.2,_netdev  0 0
```

then `systemctl daemon-reload` and `mount /mnt/photos`.

| option | effect |
|---|---|
| `vers=3`, `vers=4.2` | the version |
| `_netdev` | needs the network (implied by the type `nfs`) |
| `noauto` | not mounted at boot |
| `user` | an ordinary user may mount it, and unmount it |
| `nconnect=N` | N TCP connections in place of one |
| `x-systemd.automount` | mounted when somebody goes into the directory, not at boot |
| `x-systemd.idle-timeout=60` | with the one before: unmounted after 60 s without use |

- A line without `noauto` whose server is off **delays the boot**, a minute and a half by default. `x-systemd.automount` avoids it.
- After a change of an automount line: `systemctl daemon-reload`, then `systemctl start mnt-photos.automount` (the name of the
  directory, with `-` for `/`).
- The connections are shared by all the mounts of one server in one version: **the first mount decides** of `nconnect`, the next ones
  do not change it.
""")
            + info_subtitle(tr("NFSv4: one tree, one port"), tag="v4")
            + tr("""

An NFS 4 client does not name an export, it walks in a tree that starts at `/`. Without anything special, the server shows its own paths:
`server:/srv/photos`. With `fsid=0`, one export becomes the **root of the tree**, and the paths of the clients start from there:

```
/srv/tree          192.0.2.0/24(ro,fsid=0,no_subtree_check)
/srv/tree/photos   192.0.2.0/24(rw,no_subtree_check)
```

A client of NFS 4 mounts `server:/photos`, a client of NFS 3 still `server:/srv/tree/photos`.

The directories to share are seldom under one another. A **bind mount** shows a directory in a second place, without a copy:

```
mount --bind /home/photos /srv/tree/photos
```

and in `/etc/fstab`:

```
/home/photos  /srv/tree/photos  none  bind  0 0
```

Each bind mount under the root needs its own line in `/etc/exports`; otherwise the client sees an empty directory.
""")
            + info_subtitle(tr("Behind a firewall"), tag="firewall")
            + tr("""

NFS 4 needs TCP port 2049, nothing else. NFS 3 needs `rpcbind` (111), 2049, and three services whose ports change at each start:
`rpcinfo -p server` lists them.

| service | name in `rpcinfo` | used for |
|---|---|---|
| `rpc.mountd` | `mountd` | asking for an export |
| `lockd` (kernel) | `nlockmgr` | locks |
| `rpc.statd` | `status` | giving locks back after a crash |

A firewall needs ports that stay. In `/etc/nfs.conf`, or in a file of your own `/etc/nfs.conf.d/ports.conf`:

```
[mountd]
port=4001
[statd]
port=4002
[lockd]
port=4003
udp-port=4003
```

then `systemctl restart rpc-statd nfs-server`, and check with `rpcinfo -p`.

On the router, a filter of forwarded packets with nftables, everything refused but what is named:

```
flush ruleset
table inet filter {
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr 192.0.2.0/24 ip daddr 198.51.100.7 tcp dport { 80, 443 } accept
    }
}
```

`nft -f FILE` loads it. A mount through a firewall that drops packets does not fail, it **waits**: two minutes for `mount`; `showmount` and
`rpcinfo` do not even react to Ctrl-C at once.
""")
            + info_subtitle(tr("When something fails"), tag="failures")
            + tr("""

### @@sec@@ The server stops answering: hard or soft

- `hard` (the default): the program waits, however long, and goes on when the server is back. Nothing is lost. It cannot be interrupted
  except by `kill -9`.
- `soft`: after a while the program gets an error (*Input/output error*). A program that writes may then lose data without noticing:
  only for reading, or for programs that check.

The time is set by `timeo` (in **tenths of a second**) and `retrans`. Over TCP, with NFS 3, a request fails after

```
timeo x (retrans + 1)
```

`soft,timeo=100,retrans=2` gives up after 30 s. The defaults, 600 and 2, make three minutes. With NFS 4 the first failure takes much longer,
since the client also tries to save its session.

One program often makes several requests: `ls` asks for the directory, then for each file.

### @@sec@@ The server loses its power: sync or async

A server that answers `sync` has the data on its disk when the client is told "done". With `async` it answers first and writes later: faster,
but if it stops in between, the data is lost, **and the client was told that it was safe**. Neither the program nor the user can know.

### @@sec@@ The disk is not there

If the disk mounted on `/srv/photos` is missing one morning, the directory is still there: empty, on the system disk. The server exports that,
and the clients see that their files are gone, or fill the system disk. With the option `mountpoint` in `/etc/exports`, the directory is exported
only when a file system is mounted on it.

### @@sec@@ Two machines write in the same file

A program that reads a number, adds one and writes it back must hold a **lock** meanwhile (`flock`, `fcntl`). NFS carries the locks to the server:
a lock taken on one client is seen by the others. The option `nolock` (NFS 3) keeps them on the client: each machine then believes it is alone.

After a restart of the server, clients have a **grace period** (50 to 90 s) to claim back the locks they had; nobody gets a new one meanwhile.
A program that asks for a lock just after a restart waits: this is not a failure.
""")
            + info_subtitle(tr("Kerberos: proving who one is"), tag="kerberos")
            + tr("""

With `sec=krb5`, a user is not a number the client announces but a **principal** proven by a ticket:

| | proves who one is | detects a change on the way | encrypts |
|---|---|---|---|
| `sec=krb5` | yes | no | no |
| `sec=krb5i` | yes | yes | no |
| `sec=krb5p` | yes | yes | yes |

The **KDC** knows every principal. Those of the users have a password; those of the machines a random key, written in a file of the machine, the
**keytab** `/etc/krb5.keytab`. Both the server and each client need one, for the service `nfs`:

```
kadmin -p admin/admin                      # on each machine; asks for the password of the administrator
kadmin:  addprinc -randkey nfs/server.example.org
kadmin:  ktadd nfs/server.example.org      # writes the key in /etc/krb5.keytab
klist -k                                   # what the keytab holds
```

The name is the **full name** of the machine. Then:

- **on the server**, the export has `sec=krb5p`. The daemons that need the keytab look for it when they start: `systemctl restart nfs-server`
  after `ktadd`;
- **on a client**, `rpc.gssd` gets the tickets. It is started by `nfs-client.target` (`systemctl enable --now nfs-client.target`), only if the keytab
  is there: `systemctl restart rpc-gssd` after `ktadd`. Without it, `mount` says *an incorrect mount option was specified*.

The mount itself uses the key of the machine; each user then needs a ticket of their own:

```
su - marie
kinit              # asks for the password of marie
klist
ls /mnt/photos
kdestroy
```

Without a ticket: *Permission denied*, even with the right UID, even for root. A ticket is a file, `/tmp/krb5cc_<UID>`: root of the **same** machine
can still steal it while it is valid.
""")
            + info_subtitle(tr("Going further: TLS, home directories, quotas"), tag="further")
            + tr("""

### @@sec@@ NFS over TLS

TLS encrypts the traffic without Kerberos: the server proves who it is with a certificate; users are still numbers (`sec=sys`). The handshake is made
by a daemon, `tlshd` (package `ktls-utils`), on both sides, set in `/etc/tlshd.conf`:

```
[authenticate.server]
x509.certificate= /etc/ssl/certs/nfs.crt
x509.private_key= /etc/ssl/private/nfs.key

[authenticate.client]
x509.truststore= /etc/ssl/certs/our-ca.crt
```

The server exports with `xprtsec=tls` (a client without TLS is refused), the client mounts with `xprtsec=tls`. The name used in the mount must be in the
`subjectAltName` of the certificate: neither an address nor a short name fits if the certificate has the full one. The key must be readable by root alone.
`journalctl -u tlshd` says why a handshake failed.

Making a certificate signed by a CA whose key is at hand:

```
openssl req -newkey rsa:2048 -nodes -subj /CN=server.example.org \\
    -addext subjectAltName=DNS:server.example.org -keyout nfs.key -out nfs.csr
openssl x509 -req -in nfs.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
    -copy_extensions copy -out nfs.crt
```

### @@sec@@ Home directories on demand: autofs

With hundreds of users, each home directory is mounted when its owner arrives, and one line serves them all. `autofs` reads a **master map**, which
gives the directory it watches, and a **map**, which says what to mount for each name asked for there:

```
# /etc/auto.master.d/photos.autofs
/albums  /etc/auto.photos  --timeout=300

# /etc/auto.photos: the key * is any name, & is the name asked for
*  -fstype=nfs4,rw  server:/srv/photos/&
```

After `systemctl restart autofs`, `/albums` looks empty; `ls /albums/summer` mounts `server:/srv/photos/summer`, for 300 s after its last use.

### @@sec@@ Quotas

A quota limits what a user may keep on a file system, in space and in number of files: the **soft** limit may be passed for some days, the **hard** one never.
Quotas belong to the file system of the server; NFS clients are stopped by them like local users (*Disk quota exceeded*). With ext4:

```
tune2fs -O quota /dev/sdb1        # the file system not mounted
                                  # /etc/fstab: the option usrquota
setquota -u marie 200M 250M 0 0 /srv/photos
repquota -us /srv/photos          # every user
```

`quota`, typed on a **client**, asks the server through a service of its own, `rpc.rquotad`: `quotarpc` on Debian. It only starts if a line of `/etc/fstab`
has a quota option.
""")
            + info_subtitle(tr("Finding a fault"), tag="diagnosis")
            + tr("""

From the client to the server, one layer at a time:

1. does the server answer? `ping`, then `rpcinfo -p server`;
2. what does it export, and to whom? `exportfs -s` **on the server**;
3. what does it say? `journalctl -u nfs-mountd -u nfs-server`, on the server, just after a refusal;
4. what did the client obtain? `mount -v`, `findmnt -t nfs,nfs4`;
5. who asks? `id` on both sides, `ls -ln`.

| message of the client | where to look |
|---|---|
| `Connection refused` | `nfs-server` does not run |
| nothing for two minutes | a firewall, a wrong address |
| `access denied by server`, `Operation not permitted` | the client is not in the export (network, name), or not with that `sec=` |
| `No such file or directory` | not exported, the wrong path (NFS 4: from the root of the tree), option `mountpoint` |
| `requested NFS version ... is not supported` | the versions of the server: `cat /proc/fs/nfsd/versions`, `/etc/nfs.conf` and `/etc/nfs.conf.d/` |
| `Read-only file system` | the export is `ro` for this client |
| `Permission denied` on a file | UID and GID, squash, mode of the directory; with Kerberos, the ticket |
| `Stale file handle` | what was exported has gone, or was replaced: unmount, mount again |

A repair is finished when it is written in a file: `exportfs -o ...` or `mount` typed by hand are forgotten at the next boot.
""")
            + info_subtitle(tr("The commands in short"), tag="summary")
            + tr("""

| to do | command |
|---|---|
| start a server for good | `systemctl enable --now nfs-server` |
| read `/etc/exports` again, see the result | `exportfs -ra`, `exportfs -s` |
| see the settings of the server | `nfsconf --dump`, `cat /proc/fs/nfsd/versions` |
| see the ports | `rpcinfo -p`, `ss -tlnp` |
| see the mounts | `findmnt -t nfs,nfs4`, `nfsstat -m` |
| check `/etc/fstab` | `findmnt --verify` |
| act as somebody else | `su - marie`, `setpriv --reuid 1500 --clear-groups COMMAND` |
| see the traffic | `tcpdump -n port 2049` |
""")
        )

    # -- states ------------------------------------------------------------------

    def _guest(self, machine: str, fresh: bool = False):
        """The guest on its networks, before what the lab puts on it (step 1)."""
        d = self.data
        uml.start_guest(self, machine, disks=DISKS.get(machine, {}), memory=MEMORY[machine], fresh=fresh,
                        nets=[f"eth{i}" for i in range(len(_nets(machine)))])
        uml.guest_script(self, machine, network(d, machine))

    def _gw(self):
        d = self.data
        for net, number in ((net, TOPOLOGY[net]["gw"]) for net in _nets("gw")):
            self.cmd("gw", f"ip addr flush dev eth{number}; ip link set eth{number} up; ip addr add {d.ip('gw', net)}/24 dev eth{number}")
        set_ip_forward(self, "gw", True)
        self.file("gw", "/etc/hosts", "127.0.0.1 localhost\n" + hosts(d, "gw"))

    def _kdc_files(self):
        d = self.data
        self.cmd("kdc", f"ip addr flush dev eth0; ip link set eth0 up; ip addr add {d.ip('kdc', 'workshop')}/24 dev eth0")
        self.file("kdc", "/etc/hosts", "127.0.0.1 localhost\n" + hosts(d, "kdc"))
        self.file("kdc", kerberos.KRB5_CONF, _krb5_conf(d))
        self.file("kdc", kerberos.KDC_CONF, kerberos.render_kdc_conf(d.realm))
        self.file("kdc", kerberos.KADM5_ACL, kerberos.render_kadm5_acl([(f"*/admin@{d.realm}", "*", None)]))

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._gw()
        self.cmd("gw", "nft flush ruleset")
        self._kdc_files()
        self.cmd("kdc", kdc_script(d), timeout=60)
        for machine in MEMORY:
            self._guest(machine)
            uml.guest_script(self, machine, GIVEN[machine](d), step=2 if machine in SERVERS else 3)

    def save(self):
        save_firewall(self, "gw")
        for machine in MEMORY:
            uml.save_guest(self, machine)

    def restore(self):
        self._gw()
        restore_firewall(self, "gw", step=2)
        self._kdc_files()
        self.cmd("kdc", KDC_START)
        for machine in MEMORY:                                   # the servers first: the clients mount at boot
            uml.restore_guest(self, machine, step=1 if machine in SERVERS else 2)

    def _again(self, machine: str):
        self._guest(machine, fresh=True)
        uml.guest_script(self, machine, GIVEN[machine](self.data), step=2)
        if machine in SERVERS:
            for client in ("pc1", "pc2"):
                uml.guest_script(self, client, mount_again(self.data, machine), step=3, allow_error=True)

    @sre_state(user_allowed=True, description=tr("Start pc1 again as at the beginning (your work on pc1 for parts 2 and 5 and for the TLS bonus is lost).",
                                                 fr="Recommencer avec pc1 comme au début (votre travail sur pc1 pour les parties 2 et 5 et pour le bonus TLS est perdu)."))
    def restart_pc1(self):
        self._again("pc1")

    @sre_state(user_allowed=True, description=tr("Start pc2 again as at the beginning (your work on pc2 for parts 3, 5 and 6 and for the autofs bonus is lost).",
                                                 fr="Recommencer avec pc2 comme au début (votre travail sur pc2 pour les parties 3, 5 et 6 et pour le bonus autofs est perdu)."))
    def restart_pc2(self):
        self._again("pc2")

    @sre_state(user_allowed=True, description=tr("Start nas again as at the beginning, if you spoilt its files (parts 2 and 3).",
                                                 fr="Recommencer avec nas comme au début, si vous avez abîmé ses fichiers (parties 2 et 3)."))
    def restart_nas(self):
        self._again("nas")

    @sre_state(user_allowed=True, description=tr("Start files again as at the beginning (part 1 and the server of the TLS bonus are lost).",
                                                 fr="Recommencer avec files comme au début (la partie 1 et le serveur du bonus TLS sont perdus)."))
    def restart_files(self):
        self._again("files")

    @sre_state(user_allowed=True, description=tr("Start depot again and empty the firewall of gw (part 4 is lost).",
                                                 fr="Recommencer avec depot comme au début et vider le pare-feu de gw (la partie 4 est perdue)."))
    def restart_depot(self):
        self._again("depot")
        self.cmd("gw", "nft flush ruleset")

    @sre_state(user_allowed=True, description=tr("Start ledger again as at the beginning (your work on ledger for part 5 and for the quota bonus is lost).",
                                                 fr="Recommencer avec ledger comme au début (votre travail sur ledger pour la partie 5 et pour le bonus sur les quotas est perdu)."))
    def restart_ledger(self):
        self._again("ledger")

    @sre_state(user_allowed=True, description=tr("Start vault again as at the beginning (your work on vault for part 6 is lost).",
                                                 fr="Recommencer avec vault comme au début (votre travail sur vault pour la partie 6 est perdu)."))
    def restart_vault(self):
        self._again("vault")
        # the tickets of the machine pc2 are for a key that is gone
        uml.guest_script(self, "pc2", "rm -f /tmp/krb5ccmachine_*\nsystemctl try-restart rpc-gssd\n")

    @sre_state(user_allowed=True, description=tr("Start attic again as at the beginning (part 7 is lost).",
                                                 fr="Recommencer avec attic comme au début (la partie 7 est perdue)."))
    def restart_attic(self):
        self._again("attic")

    def _apply(self, *solutions, reboot: bool = False):
        """The solutions, the servers first; then pc1 stops and starts again (its last step)."""
        for step, machine, script in sorted((line for solution in solutions for line in solution), key=lambda line: line[0]):
            uml.guest_script(self, machine, script, step=step)
        if reboot:
            uml.tool(self, "pc1", "stop", step=3)
            uml.tool(self, "pc1", "start", step=3, timeout=uml.START_TIMEOUT)

    def _solve_firewall(self):
        self.file("gw", "/etc/nftables.conf", ruleset(self.data))
        self.cmd("gw", "nft -f /etc/nftables.conf")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the three exports of files).",
                                                  fr="Partie 1 : solution (les trois exports de files)."))
    def solve_part1(self):
        self._apply(solve_part1(self.data))

    @sre_state(user_allowed=False, description=tr("Part 2: solution (/etc/fstab of pc1, then a reboot).",
                                                  fr="Partie 2 : solution (/etc/fstab de pc1, puis un redémarrage)."))
    def solve_part2(self):
        self._apply(solve_part2(self.data), reboot=True)

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the accounts of pc2; code word typed).",
                                                  fr="Partie 3 : solution (les comptes de pc2 ; mot de code saisi)."))
    def solve_part3(self):
        self._apply(solve_part3(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the tree and the ports of depot, the firewall of gw).",
                                                  fr="Partie 4 : solution (l'arborescence et les ports de depot, le pare-feu de gw)."))
    def solve_part4(self):
        self._apply(solve_part4(self.data))
        self._solve_firewall()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (sync and mountpoint on ledger, the mounts of pc1 and pc2).",
                                                  fr="Partie 5 : solution (sync et mountpoint sur ledger, les montages de pc1 et pc2)."))
    def solve_part5(self):
        self._apply(solve_part5(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (Kerberos on vault and pc2).",
                                                  fr="Partie 6 : solution (Kerberos sur vault et pc2)."))
    def solve_part6(self):
        self._apply(solve_part6(self.data))

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the three tickets of attic).",
                                                  fr="Partie 7 : solution (les trois tickets d'attic)."))
    def solve_part7(self):
        self._apply(solve_part7(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the share over TLS).",
                                                  fr="Bonus : solution (le partage sur TLS)."))
    def solve_bonus_tls(self):
        self._apply(solve_tls(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the home directories by autofs).",
                                                  fr="Bonus : solution (les répertoires personnels par autofs)."))
    def solve_bonus_autofs(self):
        self._apply(solve_autofs(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the quotas).", fr="Bonus : solution (les quotas)."))
    def solve_bonus_quota(self):
        self._apply(solve_quota(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, code word typed.",
                                                  fr="Solution de référence : toutes les parties et tous les bonus, mot de code saisi."))
    def final(self):
        d = self.data
        self._apply(solve_part1(d), solve_tls(d), solve_part2(d), solve_part3(d), solve_part4(d), solve_quota(d), solve_part5(d),
                    solve_part6(d), solve_part7(d), solve_autofs(d), reboot=True)
        self._solve_firewall()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def probe_jobs(d) -> List[dict]:
    """What the hidden client tries, one lane per server.  The two sides of a server never at the same time: an NFS 4.2 client
    that reaches one server by two addresses recognises it, and sends everything through the first connection."""
    files, vault = f"files.{d.domain}", f"vault.{d.domain}"
    sides = {net: d.ip("files", net) for net in ("office", "workshop")}
    jobs = []
    for net, address in sides.items():
        acts = [nfs.read("read", ABOUT, PROBE_UID), nfs.write("user", PROBE_UID), nfs.write("root")]
        jobs += [nfs.job(f"{share}_{net}", address, f"/srv/{path}", "", *acts, lane="files")
                 for share, path in (("open", d.open_share), ("admin", d.admin_share), ("drop", d.drop_share))]
    jobs += [nfs.job("tls", files, f"/srv/{d.tls_share}", "xprtsec=tls", nfs.read("read", ABOUT, PROBE_UID), lane="files"),
             nfs.job("tls_clear", files, f"/srv/{d.tls_share}", "", lane="files")]
    depot = d.ip("depot", "dmz")
    every = [nfs.PORT_RPCBIND, nfs.PORT_NFS, d.mountd_port, d.statd_port, d.lockd_port, 22]
    for net, interface in (("office", "eth0"), ("workshop", "eth1")):
        via = (str(d.nets.dmz), d.ip("gw", net), interface)
        jobs += [nfs.ports(f"ports_{net}", [(depot, port) for port in every], lane="depot", via=via)]
        jobs += [nfs.job(f"tree_{name}_{net}", depot, f"/{path}", "vers=4.2", nfs.read("read", ABOUT, PROBE_UID), lane="depot", via=via)
                 for name, path in (("a", d.tree_a), ("b", d.tree_b))]
        if net == "office":
            jobs.append(nfs.job("tree_v3", depot, f"{TREE}/{d.tree_a}", "vers=3", nfs.read("read", ABOUT, PROBE_UID), lane="depot", via=via))
    holder, number = (d.holder, d.holder_password), d.uids[d.holder]
    file = f"{d.holder}/{ABOUT}"
    # without a ticket first, on a mount of its own: the kernel keeps what a ticket gave as long as the export is mounted
    jobs += [nfs.job("krb5p_refused", vault, f"/srv/{d.secret_share}", "sec=krb5p", nfs.read("no_ticket", file, number),
                     nfs.read("other", file, d.uids[d.snoop], ticket=(d.snoop, d.snoop_password)), lane="vault",
                     before="rm -f /tmp/krb5cc*; systemctl restart rpc-gssd"),
             nfs.job("krb5p", vault, f"/srv/{d.secret_share}", "sec=krb5p", nfs.read("ticket", file, number, ticket=holder),
                     nfs.write("ticket_write", number, directory=d.holder, ticket=holder), lane="vault"),
             nfs.job("krb_sys", vault, f"/srv/{d.secret_share}", "sec=sys", nfs.read("read", file, number), lane="vault")]
    attic = d.ip("attic", "office")
    member = d.uids[d.member]
    acts = {SPACE: [nfs.write("write", PROBE_UID)], VERSION: [nfs.read("read", ABOUT, PROBE_UID)],
            UNMOUNTED: [nfs.read("read", ABOUT, PROBE_UID)],
            GROUPS: [nfs.read("read", ABOUT, member, groups=[d.groups_base + i for i in range(1, 16)])], STALE: []}
    jobs += [nfs.job(f"ticket_{fault}", attic, f"/srv/{d.ticket_shares[fault]}", "vers=3" if fault == VERSION else "", *acts[fault],
                     lane="attic") for fault in d.tickets if fault != STALE]
    jobs.append(nfs.job("quota", d.ip("ledger", "workshop"), f"/srv/{d.quota_share}", "", nfs.quota("quota", d.uids[d.limited]),
                        lane="ledger"))
    return jobs


EXPORTS_CMDS = {"written": nfs.EXPORTS_CMD, "running": nfs.RUNNING_EXPORTS_CMD, "enabled": "systemctl is-enabled nfs-server"}
CLIENT_CMDS = {"fstab": "cat /etc/fstab", "mounts": "cat /proc/mounts"}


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

    def _server(self, machine: str, commands: Dict[str, str]):
        """Its exports as they are and as its files say, whether it starts at boot, and the other outputs."""
        found = self._read(machine, {**EXPORTS_CMDS, **commands})
        return (nfs.parse_exports(found["running"]), nfs.parse_exports(found["written"]), found["enabled"].strip() == "enabled", found)

    def grade(self):
        d = self.get_data()
        office, workshop = str(d.nets.office), str(d.nets.workshop)

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        probe = nfs.Probe(self.test("probe", uml.guest_cmd(nfs.probe_cmd(probe_jobs(d))), timeout=PROBE_TIMEOUT)[0])
        files_now, files_written, files_enabled, _ = self._server("files", {})
        # root of pc1 itself, in a mount namespace of its own
        root_file = 'f=$(mktemp /mnt/.probe-XXXXXX) && stat -c %u:%g "$f" && rm -f "$f"'
        pc1 = self._read("pc1", {
            **CLIENT_CMDS, "admin": nfs.mount_here_cmd("files", f"/srv/{d.admin_share}", "", root_file),
            "auto": f"timeout -s KILL 10 sha256sum /mnt/{d.auto_share}/{ABOUT}",
            "idle": f"systemctl show -p ActiveState -p TimeoutIdleUSec mnt-{d.auto_share}.automount",
            "boots": f"cat {FIRST_BOOT} /proc/sys/kernel/random/boot_id",
            "stale": nfs.mount_here_cmd("attic", f"/srv/{d.ticket_shares[STALE]}", "", f"sha256sum /mnt/{ABOUT}")
            if STALE in d.tickets else "true",
        })
        moved_files = [f"/home/{d.moved}/draft.txt", f"/var/lib/{d.studio}/{d.moved}.db"]
        homes = d.homes[:3]
        pc2 = self._read("pc2", {
            **CLIENT_CMDS, "passwd": "getent passwd", "group": f"getent group {d.team}", "groups": groups_cmd((d.moved, d.joined)),
            "files": stat_cmd(moved_files),
            "team": f"timeout -s KILL 10 {run_as_cmd(d.joined, f'f=$(mktemp /mnt/{d.studio}/{d.team}/.probe-XXXXXX) && rm $f && echo written')}",
            "keytab": "klist -k /etc/krb5.keytab", "gssd": "systemctl is-enabled nfs-client.target; systemctl is-active rpc-gssd",
            "homes": "; ".join(f"timeout -s KILL 8 sha256sum {AUTO_HOMES}/{user}/{ABOUT}" for user in homes),
            "autofs": "systemctl is-enabled autofs",
            "automounts": f"awk '$2 == \"{AUTO_HOMES}\" && $3 == \"autofs\" {{print $4}}' /proc/mounts",
        })
        depot_now, depot_written, depot_enabled, depot = self._server("depot", {
            "rpcinfo": "rpcinfo -p", "fstab": "cat /etc/fstab",
            "conf": "for x in mountd statd lockd; do echo $x $(nfsconf --get $x port); done"})
        ledger_now, ledger_written, ledger_enabled, ledger = self._server("ledger", {
            "fstab": "cat /etc/fstab", "quota": f"quota -v -w -p -u {d.limited}", "quotarpc": "systemctl is-enabled quotarpc"})
        signed = f"/srv/{d.secret_share}/{d.holder}/{SIGNED}"
        vault_now, vault_written, vault_enabled, vault = self._server("vault", {"signed": stat_cmd([signed])})
        attic_now, attic_written, attic_enabled, attic = self._server("attic", {
            "fstab": "cat /etc/fstab", "modes": stat_cmd([f"/srv/{share}" for share in d.ticket_shares.values()])})

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("NFS: this session"),
            hash="970d8c752f431a30",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to do; you
work as **root**. The parts are **independent**, in any order.

| part | you work on | with |
|---|---|---|
| 1 - a server from nothing | `files` | `pc1`, `pc2` to test |
| 2 - permanent mounts | `pc1` | `nas` |
| 3 - who is who | `pc2` | `nas` |
| 4 - NFSv4 and a firewall | `depot`, `gw` | `pc1`, `pc2` to test |
| 5 - failures and locks | `ledger`, `pc1`, `pc2` | |
| 6 - Kerberos | `vault`, `pc2` | `kdc` |
| 7 - repairs | `attic` | `pc1` to test |

| network | addresses | machines |
|---|---|---|
| `office` | {office} | `pc1` {pc1}, `files` {files_o}, `nas` {nas_o}, `ledger` {ledger_o}, `attic` {attic}, `gw` {gw_o} |
| `workshop` | {workshop} | `pc2` {pc2}, `files` {files_w}, `nas` {nas_w}, `ledger` {ledger_w}, `vault` {vault}, `kdc` {kdc}, `gw` {gw_w} |
| `dmz` | {dmz} | `depot` {depot}, `gw` {gw_d} |

- Every machine knows the others by their name: `pc1`, or `pc1.{domain}` in full (`/etc/hosts`).
- Each share has a file `about.txt`, to see that you are in the right one. Mount the share `NAME` on `/mnt/NAME`.
- `nas` and `kdc` belong to somebody else: they have no terminal.
- These machines, but `gw` and `kdc`, have a kernel of their own: you may `reboot` them (about ten seconds; the terminal comes back by itself).
- The states *Start ... again* give one machine back as it was at the beginning. When it is a server, `pc1` and `pc2` unmount what they had from
  it, and mount again what their `/etc/fstab` says.

The evaluation mounts the exports from other machines of `office` and `workshop`, and reads your configuration.
""").format(office=office, workshop=workshop, dmz=d.nets.dmz, domain=d.domain, pc1=d.ip("pc1", "office"), pc2=d.ip("pc2", "workshop"),
            files_o=d.ip("files", "office"), files_w=d.ip("files", "workshop"), nas_o=d.ip("nas", "office"), nas_w=d.ip("nas", "workshop"),
            ledger_o=d.ip("ledger", "office"), ledger_w=d.ip("ledger", "workshop"), attic=d.ip("attic", "office"),
            gw_o=d.ip("gw", "office"), gw_w=d.ip("gw", "workshop"), gw_d=d.ip("gw", "dmz"), vault=d.ip("vault", "workshop"),
            kdc=d.ip("kdc", "workshop"), depot=d.ip("depot", "dmz"))
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies every part and every
bonus; `solve_part1` to `solve_part7`, `solve_bonus_tls`, `solve_bonus_autofs` and `solve_bonus_quota` do one at a time. The machines are User Mode Linux
guests (a Linux kernel that is an ordinary process of the container): *Connect* opens a terminal in the guest. The grading mounts the exports from a hidden
guest, `probe`, which has an address in `office` ({probe_o}) and one in `workshop` ({probe_w}): these show in the logs of the servers. The tickets of part 7
are drawn among five; here: {tickets}.
""").format(probe_o=d.ip("probe", "office"), probe_w=d.ip("probe", "workshop"), tickets=", ".join(d.tickets))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A server from nothing"))
        lines = exports_part1(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("A share for two networks"),
            hash="3adb7ab7ffe1330b",
            description=tr("""
Sections @@ref:server@@ and @@ref:mount@@. On `files`, the package is installed, the service is off, nothing is exported. The directories exist, with their
files: do not change their permissions.

Export `/srv/{share}`:

- to the network `office`: read and write;
- to the network `workshop`: read only;
- to nobody else.

The server must start by itself at each boot. Test from `pc1` and from `pc2`.
""").format(share=d.open_share)
            + hint(tr("""
**Hint 1.** Section @@ref:server@@: one line of `/etc/exports`, the directory then its two clients. The addresses of the two networks are in the table of the
first question.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl enable` makes a service start at boot, `--now` starts it as well.
- After each change of `/etc/exports`: `exportfs -ra`, then read `exportfs -s`. A client `<world>` or `*` there means a blank before a parenthesis.
- From `pc2`, `touch` must answer *Read-only file system*.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/exports`:

```
{line}
```

and to test from `pc1`:

```
mkdir -p /mnt/{share}
mount -t nfs files:/srv/{share} /mnt/{share}
```
""").format(line=lines[0], share=d.open_share), level=3)
            + instructor(tr("""
**Solution.** In `/etc/exports`:

```
{line}
```

then

```
systemctl enable --now nfs-server
exportfs -ra
exportfs -s
```

`root_squash` is a default: a file made by root of a client belongs to `nobody`. The network may also be written with its mask.
""").format(line=lines[0])),
        )
        nobody_else = nfs.ANYBODY not in nfs.exports_of(files_now, f"/srv/{d.open_share}")
        about_open = _sha(about(d, d.open_share))
        office_ok = (probe.sha256("open_office", "read") == about_open and probe.owner("open_office", "user") == (PROBE_UID, PROBE_UID)
                     and probe.owner("open_office", "root") == NOBODY)
        workshop_ok = (nobody_else and probe.sha256("open_workshop", "read") == about_open and probe.failed("open_workshop", "user")
                       and probe.failed("open_workshop", "root"))
        self._element("office_writes", 5, part1, office_ok, tr("read and write for office, root turned into nobody"))
        self._element("workshop_reads", 3, part1, workshop_ok, tr("read only for workshop, nobody else"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Root on one machine only"),
            hash="4172a112ec1e2792",
            description=tr("""
Section @@ref:server@@. `/srv/{share}` belongs to root and only root may write there. It is maintained from `pc1`. Export it so that

- root of `pc1` writes there **as root**: the files made from `pc1` belong to root;
- the other machines of `office` only read;
- `workshop` cannot mount it.
""").format(share=d.admin_share)
            + hint(tr("""
**Hint 1.** The table of options of section @@ref:server@@ has one about root. A line of `/etc/exports` may name a machine **and** the network it is in.
"""))
            + hint(tr("""
**Hint 2.**

- When a machine and its network are both named, the machine wins, in any order.
- Test on `pc1`: `touch /mnt/{share}/x; ls -l /mnt/{share}/x`. *Permission denied*: root became `nobody`, and the directory is closed to it.
- With `no_root_squash` for the whole network, root of any machine there is root in your files.
""").format(share=d.admin_share), level=2)
            + hint(tr("""
**Hint 3.**

```
{line}
```
""").format(line=lines[1]), level=3)
            + instructor(tr("""
**Solution.**

```
{line}
```

then `exportfs -ra`. `pc1` in place of the address works as well, as long as the server finds the name of that address (`/etc/hosts`).
""").format(line=lines[1])),
        )
        about_admin = _sha(about(d, d.admin_share))
        root_ok = pc1["admin"].split() == ["0:0"]
        others_ok = (probe.sha256("admin_office", "read") == about_admin and probe.failed("admin_office", "root")
                     and probe.failed("admin_office", "user") and probe.refused("admin_workshop"))
        self._element("root_of_pc1", 3, part1, root_ok, tr("root of pc1 writes as root"))
        self._element("others_read", 3, part1, others_ok, tr("the rest of office reads, workshop is refused"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A drop box"),
            hash="2422f1fcc6dd7425",
            description=tr("""
Sections @@ref:server@@ and @@ref:identity@@. Everybody, in `office` and in `workshop`, may leave files in `/srv/{share}`. The directory belongs to `{user}`,
an account of `files`, who sorts them: **whoever writes, root included, the file must belong to `{user}`** (user and group). Do not change the
permissions of the directory.

All this, the three shares, must be there after a reboot of `files`.
""").format(share=d.drop_share, user=d.collector)
            + hint(tr("""
**Hint 1.** Two rows of the table of options: one turns every user into `nobody`, the other one chooses another account than `nobody`.
"""))
            + hint(tr("""
**Hint 2.** The options take numbers: `id {user}` on `files`. `root_squash` alone only concerns root. If a test from `pc1` answers *Permission denied*, look at
the options that `exportfs -s` shows for this share.
""").format(user=d.collector), level=2)
            + hint(tr("""
**Hint 3.** Each of the two networks has the options

```
rw,all_squash,anonuid={number},anongid={number},no_subtree_check
```
""").format(number=d.uids[d.collector]), level=3)
            + instructor(tr("""
**Solution.** `id {user}` gives {number} for both numbers:

```
{line}
```

then `exportfs -ra`. The two points *at boot* need the three shares, the service enabled, and `/etc/exports` equal to what is exported.
""").format(user=d.collector, number=d.uids[d.collector], line=lines[2])),
        )
        collector = (d.uids[d.collector],) * 2
        drop_ok = all(probe.owner(f"drop_{net}", who) == collector for net in ("office", "workshop") for who in ("user", "root"))
        boot_ok = (office_ok and workshop_ok and root_ok and others_ok and drop_ok and files_enabled
                   and nfs.lasting(files_now, files_written, f"/srv/{d.open_share}")
                   and nfs.lasting(files_now, files_written, f"/srv/{d.admin_share}", "no_root_squash")
                   and nfs.lasting(files_now, files_written, f"/srv/{d.drop_share}", "all_squash", "anonuid"))
        self._element("drop_box", 4, part1, drop_ok, tr("every file of the drop box belongs to the same account"))
        self._element("at_boot", 2, part1, boot_ok, tr("the three shares are exported at each boot"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Permanent mounts"))
        self.increment_section_counter(0)
        fstab = nfs.parse_mounts(pc1["fstab"])
        mounts = nfs.parse_mounts(pc1["mounts"])
        nas = ("nas", f"nas.{d.domain}", d.ip("nas", "office"))
        place = {share: f"/mnt/{share}" for share in (d.v3_share, d.auto_share, d.user_share)}
        given = fstab_part2(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("An old application"),
            hash="ae47a95ded5f9816",
            description=tr("""
Section @@ref:mount@@. `nas` exports `/srv/{share}` to `office`, read and write. An application of `pc1` reads it, and only knows NFS 3. On `pc1`, mount it on
`/mnt/{share}`, **in version 3 and read only**, now and at each boot.
""").format(share=d.v3_share)
            + hint(tr("""
**Hint 1.** One line of `/etc/fstab`: section @@ref:mount@@ has an example and the table of options.
"""))
            + hint(tr("""
**Hint 2.**

- Six fields: the source `server:/path`, the directory (to make first), the type `nfs`, the options without a blank, two zeros.
- After a change: `systemctl daemon-reload`, then `mount /mnt/{share}`. `findmnt --verify` finds typing mistakes.
- The options of a mount already there do not change with the file: `umount`, then `mount`.
""").format(share=d.v3_share), level=2)
            + hint(tr("""
**Hint 3.**

```
{line}
```
""").format(line=" ".join((given[0][0], given[0][1], "nfs", given[0][2], "0 0"))), level=3)
            + instructor(tr("""
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
mount /mnt/{share}
```
""").format(share=d.v3_share, line=" ".join((given[0][0], given[0][1], "nfs", given[0][2], "0 0")))),
        )
        now = nfs.mounted_on(mounts, place[d.v3_share], f"/srv/{d.v3_share}")
        line = nfs.mounted_on(fstab, place[d.v3_share], f"/srv/{d.v3_share}", nas)
        v3_ok = (now is not None and now.version == "3" and "ro" in now.options
                 and line is not None and line.version == "3" and "ro" in line.options and "noauto" not in line.options)
        self._element("nfs3", 6, part2, v3_ok, tr("NFS 3, read only, in /etc/fstab and mounted"))

        self.question_dummy(
            section=self.section(0),
            title=tr("On demand"),
            hash="d826003e2aba0dab",
            description=tr("""
Section @@ref:mount@@. `pc1` must start even when `nas` is off. Mount `/srv/{share}` of `nas` on `/mnt/{share}`:

- in version **4.2**, with **{nconnect} connections** to the server;
- **on demand**: mounted when somebody goes into the directory, unmounted after **{idle} seconds** without use;
- set in `/etc/fstab`, for each boot, and working now.
""").format(share=d.auto_share, nconnect=d.nconnect, idle=d.idle)
            + hint(tr("""
**Hint 1.** Three options of the table of section @@ref:mount@@; two of them are for systemd, which makes the mount.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl daemon-reload` reads the new line, `systemctl start mnt-{share}.automount` starts the watch. Then `ls /mnt/{share}` mounts.
- `findmnt /mnt/{share}` shows a line `autofs` (the watch), and one `nfs4` while the share is used.
- `nconnect` missing in `findmnt`, though it is in the file: another share of `nas` was already mounted in the same version. Unmount all those of `nas`, or
  reboot.
""").format(share=d.auto_share), level=2)
            + hint(tr("""
**Hint 3.** The options:

```
{options}
```
""").format(options=given[1][2]), level=3)
            + instructor(tr("""
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
systemctl start mnt-{share}.automount
ls /mnt/{share}
```

`nconnect` is read in `/etc/fstab`: the first mount of a server decides of it for all.
""").format(share=d.auto_share, line=" ".join((given[1][0], given[1][1], "nfs", given[1][2], "0 0")))),
        )
        line = nfs.mounted_on(fstab, place[d.auto_share], f"/srv/{d.auto_share}", nas)
        now = nfs.mounted_on(mounts, place[d.auto_share], f"/srv/{d.auto_share}")
        idle = dict(item.split("=", 1) for item in pc1["idle"].splitlines() if "=" in item)
        auto_ok = (line is not None and line.version == "4.2" and "x-systemd.automount" in line.options
                   and line.options.get("nconnect") == str(d.nconnect) and idle.get("ActiveState") == "active"
                   and idle.get("TimeoutIdleUSec") == f"{d.idle}s" and pc1["auto"].split()[:1] == [_sha(about(d, d.auto_share))]
                   and (now is None or now.version == "4.2"))
        self._element("on_demand", 7, part2, auto_ok, tr("NFS 4.2 on demand, with its delay and its connections"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Mounted by a user, and after a reboot"),
            hash="0279a494a3101700",
            description=tr("""
Section @@ref:mount@@.

1. `/srv/{share}` of `nas` is seldom used. It must **not** be mounted at boot, but `{user}`, an ordinary user of `pc1`, must be able to mount it on
   `/mnt/{share}` and to unmount it, by `mount /mnt/{share}` and `umount /mnt/{share}`.
2. Then `reboot` `pc1`, and check that the shares of the two questions before are there without any command.
""").format(share=d.user_share, user=d.collector)
            + hint(tr("""
**Hint 1.** Two more options of the table of section @@ref:mount@@. An ordinary user may only mount what `/etc/fstab` allows.
"""))
            + hint(tr("""
**Hint 2.** To try: `su - {user}`, then `mount /mnt/{share}`, `ls /mnt/{share}`, `umount /mnt/{share}`. *only root can do that*: the option is missing. After
the reboot, `findmnt -t nfs,nfs4,autofs` shows the share in version 3 and the watch, not this one.
""").format(share=d.user_share, user=d.collector), level=2)
            + hint(tr("""
**Hint 3.**

```
{line}
```
""").format(line=" ".join((given[2][0], given[2][1], "nfs", given[2][2], "0 0"))), level=3)
            + instructor(tr("""
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
reboot
```

`users` in place of `user` is accepted (any user may then unmount). The evaluation compares the identifier of the boot
(`/proc/sys/kernel/random/boot_id`) with that of the beginning.
""").format(share=d.user_share, line=" ".join((given[2][0], given[2][1], "nfs", given[2][2], "0 0")))),
        )
        line = nfs.mounted_on(fstab, place[d.user_share], f"/srv/{d.user_share}", nas)
        self._element("by_a_user", 3, part2, line is not None and "noauto" in line.options and {"user", "users"} & set(line.options),
                      tr("a user mounts it, not the boot"))
        boots = pc1["boots"].split()
        self._element("after_reboot", 2, part2, v3_ok and auto_ok and len(boots) == 2 and boots[0] != boots[1],
                      tr("the two shares are there after a reboot"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Who is who"))
        self.increment_section_counter(0)
        top = f"/mnt/{d.studio}"
        right, taken = d.uids[d.moved], d.uids[d.joined]
        self.question_dummy(
            section=self.section(0),
            title=tr("The wrong person"),
            hash="3a5c7bfe4a5b993f",
            description=tr("""
Section @@ref:identity@@. `pc2` mounts `/srv/{studio}` of `nas` on `{top}`. There, `{moved}` and `{joined}` each have a directory, and the group `{team}` has one
that its members share. The numbers of `nas` are the right ones.

`{moved}` cannot open the directory `{moved}` of the share, but can open that of `{joined}`. On `pc2`:

1. find the UID and the GID that `{moved}` should have (they are equal), and set them;
2. **every** file of `pc2` that belonged to `{moved}` must still do, user **and** group: those of the home directory, and those elsewhere;
3. the group `{team}` has the wrong GID as well: repair it.
""").format(studio=d.studio, top=top, moved=d.moved, joined=d.joined, team=d.team)
            + hint(tr("""
**Hint 1.** Compare `ls -ln {top}` with `id {moved}` and `getent group {team}`. The commands that change numbers are in section @@ref:identity@@.
""").format(top=top, moved=d.moved, team=d.team))
            + hint(tr("""
**Hint 2.**

- `usermod: user {moved} is currently used by process ...`: a terminal is still open under that account, `exit`.
- `groupmod` first, then `usermod -u`.
- `usermod` changes the UID of the files of the home directory, and nothing else. `find / -xdev -uid OLD` and `find / -xdev -gid OLD` list the others. Do it **before** anybody
  gets the old number.
""").format(moved=d.moved), level=2)
            + hint(tr("""
**Hint 3.**

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```
""").format(right=right, wrong=taken, moved=d.moved, gid=d.team_gid, team=d.team), level=3)
            + instructor(tr("""
**Solution.** `ls -ln {top}` shows {right} for `{moved}`, {wrong} for `{joined}` and the group {gid} for `{team}`; on `pc2`, `{moved}` has {wrong}.

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```

The file outside the home directory is `/var/lib/{studio}/{moved}.db`.
""").format(top=top, right=right, wrong=taken, moved=d.moved, joined=d.joined, gid=d.team_gid, team=d.team, studio=d.studio)),
        )
        people = parse_passwd(pc2["passwd"])
        groups = parse_groups(pc2["groups"])
        snapshot = parse_snapshot(pc2["files"])
        moved = people.get(d.moved)
        moved_ok = moved is not None and (moved.uid, moved.gid) == (right, right) and all(
            path in snapshot and (snapshot[path].owner, snapshot[path].group) == (d.moved, d.moved) for path in moved_files)
        team = pc2["group"].strip().split(":")
        team_ok = len(team) == 4 and team[2] == str(d.team_gid) and d.team in groups.get(d.moved, set())
        self._element("moved", 5, part3, moved_ok, tr("the right numbers, and every file still with its owner"))
        self._element("team", 3, part3, team_ok, tr("the right GID for the group, its member still in it"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A missing account"),
            hash="43d9138b37eae7af",
            description=tr("""
Section @@ref:identity@@. `{joined}` also works on `pc2`, but has no account there. Make it, with a home directory, so that `{joined}` is at home in
`{top}/{joined}` and writes in the directory `{team}` of the share.
""").format(joined=d.joined, top=top, team=d.team)
            + hint(tr("""
**Hint 1.** `useradd` chooses the next free number unless it is told. `ls -ln {top}` tells which one.
""").format(top=top))
            + hint(tr("""
**Hint 2.**

- `UID ... is not unique`: somebody on `pc2` has that number, see the question before.
- `groupadd -g`, then `useradd -m -u ... -g ... -G ...`; `-G` for the group that is shared.
- To try: `su - {joined}`, then `touch` in the directory of the group.
""").format(joined=d.joined), level=2)
            + hint(tr("""
**Hint 3.**

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```
""").format(number=taken, joined=d.joined, team=d.team), level=3)
            + instructor(tr("""
**Solution.** Once {number} is free (the question before):

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```

The evaluation writes a file in the shared directory as `{joined}`: the GID of `{team}` must be right as well.
""").format(number=taken, joined=d.joined, team=d.team)),
        )
        joined = people.get(d.joined)
        joined_ok = (joined is not None and (joined.uid, joined.gid) == (taken, taken) and pc2["team"].strip() == "written")
        self._element("joined", 4, part3, joined_ok, tr("the account made, at home on the share"))

        q = self.question_form(
            section=self.section(0),
            title=tr("What root cannot read"),
            hash="912d2eef0045ede5",
            description=tr("""
Section @@ref:identity@@. `{top}/direction/code.txt` holds a code word. root of `pc2` is refused, and nobody has an account for its owner here. Read it all the
same, from `pc2`, without anything on `nas`.

This is why `sec=sys` trusts the administrators of the clients; part 6 does better.
""").format(top=top)
            + hint(tr("""
**Hint 1.** `ls -ln {top}` shows the owner of `direction`. What does the server know of the person who asks (section @@ref:identity@@)?
""").format(top=top))
            + hint(tr("""
**Hint 2.** root of `pc2` may become any number: with an account made for the occasion, or with `setpriv` (section @@ref:summary@@), which needs none.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt
```
""").format(number=d.code_uid, top=top), level=3)
            + instructor(tr("""
**Solution.** `setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt`, or `useradd -u {number} x` then `su x -c 'cat ...'`. The code word is
`{word}`.
""").format(number=d.code_uid, top=top, word=d.code_word))
            + tr("""
Code word: @@{code:.*}@@
"""),
            cheat_answers={"final": {"code": d.code_word}, "solve_part3": {"code": d.code_word}},
        )
        self._element("code_word", 4, part3, same(q.get("code"), d.code_word), tr("the code word"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - NFSv4 and a firewall"))
        self.increment_section_counter(0)
        depot_ip = d.ip("depot", "dmz")
        names = (d.tree_a, d.tree_b)
        self.question_dummy(
            section=self.section(0),
            title=tr("One tree for the clients"),
            hash="a3eb41d0818f5287",
            description=tr("""
Section @@ref:v4@@. On `depot`, two directories are to be shared, read only, with `office` and `workshop`: `/data/{a}` and `/opt/{b}`. The clients of NFS 4 must
see them **side by side at the root**: `depot:/{a}` and `depot:/{b}`, without knowing where they really are.

Build that tree under `{tree}` (empty), without copying nor moving the files, and export it. All of it must come back at each boot.
""").format(a=d.tree_a, b=d.tree_b, tree=TREE)
            + hint(tr("""
**Hint 1.** Section @@ref:v4@@: a bind mount per directory, an export per directory, and one more export for the root of the tree.
"""))
            + hint(tr("""
**Hint 2.**

- Three lines in `/etc/exports`, two in `/etc/fstab`; `mount -a` mounts what `/etc/fstab` says, `exportfs -ra` after it.
- From `pc1` or `pc2`: `mount -t nfs depot:/ /mnt`, then `ls /mnt /mnt/{a}`. An empty `{a}`: its own export is missing, or the bind mount came after.
- *No such file or directory* for `depot:/{a}`: no export has `fsid=0`.
""").format(a=d.tree_a), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/fstab`, and the same for `{b}`:

```
/data/{a} {tree}/{a} none bind 0 0
```

In `/etc/exports`, and the same as the second line for `{b}`:

```
{root}
{first}
```
""").format(a=d.tree_a, b=d.tree_b, tree=TREE, root=exports_part4(d)[0], first=exports_part4(d)[1]), level=3)
            + instructor(tr("""
**Solution.**

```
mkdir -p {tree}/{a} {tree}/{b}
echo '/data/{a} {tree}/{a} none bind 0 0' >> /etc/fstab
echo '/opt/{b} {tree}/{b} none bind 0 0' >> /etc/fstab
systemctl daemon-reload
mount -a
```

`/etc/exports`:

```
{exports}
```

then `systemctl enable --now nfs-server` and `exportfs -ra`.
""").format(a=d.tree_a, b=d.tree_b, tree=TREE, exports="\n".join(exports_part4(d)))),
        )
        abouts = [_sha(about(d, name)) for name in names]
        # each side of the router is enough: the firewall is graded apart
        tree_ok = all(any(probe.sha256(f"tree_{x}_{net}", "read") == wanted for net in ("office", "workshop"))
                      for x, wanted in zip("ab", abouts))
        binds = {words[1].rstrip("/"): words for words in (row.split("#", 1)[0].split() for row in depot["fstab"].splitlines())
                 if len(words) >= 4 and {"bind", "rbind"} & set(words[3].split(","))}
        # crossmnt on the root of the tree is worth an export for each directory
        crossed = nfs.lasting(depot_now, depot_written, TREE, "crossmnt") and all(
            "crossmnt" in e.options for e in nfs.exports_of(depot_now, TREE).values())
        tree_boot = tree_ok and depot_enabled and all(
            f"{TREE}/{name}" in binds and binds[f"{TREE}/{name}"][0].rstrip("/") == f"{where}/{name}"
            and (crossed or nfs.lasting(depot_now, depot_written, f"{TREE}/{name}")) for where, name in (("/data", d.tree_a), ("/opt", d.tree_b)))
        self._element("tree", 5, part4, tree_ok, tr("both directories at the root of the tree, in NFS 4"))
        self._element("tree_at_boot", 2, part4, tree_boot, tr("the tree comes back at each boot"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Ports that stay"),
            hash="5746e055fe952c72",
            description=tr("""
Section @@ref:firewall@@. Old clients of `office` use NFS 3, through a firewall. Give the services of `depot` these ports, for good:

| service | port |
|---|---|
| `rpc.mountd` | {mountd} |
| `rpc.statd` | {statd} |
| `lockd` | {lockd}, TCP and UDP |
""").format(mountd=d.mountd_port, statd=d.statd_port, lockd=d.lockd_port)
            + hint(tr("""
**Hint 1.** Section @@ref:firewall@@ has the three sections of the configuration file, with other numbers.
"""))
            + hint(tr("""
**Hint 2.** `rpcinfo -p` must show the ports, but `lockd` only once `nfs-server` runs. Two services have to be restarted: `rpc.statd` does not belong to
`nfs-server`. `lockd` has two keys, one for TCP and one for UDP.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/nfs.conf.d/ports.conf`:

```
{conf}```

then `systemctl restart rpc-statd nfs-server`.
""").format(conf=nfs_conf(d)), level=3)
            + instructor(tr("""
**Solution.** `/etc/nfs.conf.d/ports.conf` (or the same sections of `/etc/nfs.conf`):

```
{conf}```

then `systemctl restart rpc-statd nfs-server` and `rpcinfo -p`.
""").format(conf=nfs_conf(d))),
        )
        services = nfs.parse_rpcinfo(depot["rpcinfo"])
        wanted_ports = {"mountd": d.mountd_port, "status": d.statd_port, "nlockmgr": d.lockd_port}
        conf = dict(words for words in (row.split() for row in depot["conf"].splitlines()) if len(words) == 2)
        ports_ok = all(services.get(name, {}).get(protocol) == {port} for name, port in wanted_ports.items() for protocol in ("tcp", "udp"))
        ports_ok = ports_ok and conf == {"mountd": str(d.mountd_port), "statd": str(d.statd_port), "lockd": str(d.lockd_port)}
        self._element("ports", 4, part4, ports_ok, tr("the three services on their ports, for good"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The firewall"),
            hash="9b5d17c7de00300d",
            description=tr("""
Section @@ref:firewall@@. `gw` is the only way to `depot`, and forwards everything. With nftables, on `gw`, let through to `depot` ({depot}):

- from `office`: what NFS 3 and NFS 4 need, that is `rpcbind`, NFS and the three services with the ports of the question before;
- from `workshop`: NFS 4 only, **one port**;
- nothing else, neither ssh nor `ping`; the answers, of course, go back.

`gw` is an ordinary machine without a kernel of its own: the rules need not survive a restart.
""").format(depot=depot_ip)
            + hint(tr("""
**Hint 1.** Packets that go through a router: the chain `forward`. The example of section @@ref:firewall@@ needs other networks and ports, and one rule more.
"""))
            + hint(tr("""
**Hint 2.**

- Load the file as often as you like: with `flush ruleset` as its first line, it replaces the rules before.
- From `pc2`, `mount -t nfs depot:/{a} /mnt` must work at once, `mount -o vers=3 ...` must wait for nothing (Ctrl-C).
- From `pc1`, with `vers=3`: if it waits, `nft list ruleset` and `rpcinfo -p` side by side. UDP is not required (`mount` tries TCP next, some seconds
  later), but usual for `rpcbind`, `mountd`, `statd` and `lockd`.
""").format(a=d.tree_a), level=2)
            + hint(tr("""
**Hint 3.** The rules of the chain, after its `policy drop`:

```
{rules}
```
""").format(rules="\n".join(row.strip() for row in ruleset(d).splitlines() if row.strip().endswith("accept"))), level=3)
            + instructor(tr("""
**Solution.** `/etc/nftables.conf` on `gw`, then `nft -f /etc/nftables.conf`:

```
{rules}```

The evaluation tries the ports of both sides, then mounts: NFS 3 and 4 from `office`, NFS 4 from `workshop`. The points of `office` need the first question
(something to mount); those of `workshop` do not.
""").format(rules=ruleset(d))),
        )
        nfs3_ports = [nfs.PORT_RPCBIND, d.mountd_port, d.statd_port, d.lockd_port]

        def way(net: str, ports) -> set:
            return {probe.port(f"ports_{net}", depot_ip, port) for port in ports}

        office_open = way("office", [nfs.PORT_NFS, *nfs3_ports]) <= {"open", "refused"} and way("office", [22]) == {"filtered"}
        workshop_open = way("workshop", [nfs.PORT_NFS]) <= {"open", "refused"} and way("workshop", [*nfs3_ports, 22]) == {"filtered"}
        self._element("from_office", 4, part4, office_open and probe.sha256("tree_v3", "read") == abouts[0],
                      tr("office: NFS 3 goes through, ssh does not"))
        self._element("from_workshop", 5, part4, workshop_open, tr("workshop: port 2049 alone"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Failures and locks"))
        self.increment_section_counter(0)
        books = f"/srv/{d.books}"
        place5 = f"/mnt/{d.books}"
        self.question_dummy(
            section=self.section(0),
            title=tr("A power cut"),
            hash="3963c971c4efc1f3",
            description=tr("""
Section @@ref:failures@@. `ledger` exports `{books}`, a disk of its own, to `office` and `workshop`. `pc2` has mounted it on `{place}`.

**See the fault first.** On `ledger`, type

```
power-cut {books}/test1
```

It puts on the disk what `ledger` has written so far (your changes are safe), waits for that file, then cuts the power of the machine, for real. On `pc2`:

```
seq 1000 > {place}/test1; sync; echo "status $?"
```

`pc2` was told that all is well. Once `ledger` is back (some ten seconds), look for `test1` there: `ls -l {books}`.

**Then repair**, in `/etc/exports` of `ledger`:

1. the server must answer only once the data is on the disk. Play the scene again with `test2`;
2. the day the disk does not come up, `{books}` must **not be exported at all**, rather than the empty directory under it.

Both networks still read and write.
""").format(books=books, place=place5)
            + hint(tr("""
**Hint 1.** Two options, one per point: section @@ref:failures@@ explains both. `exportfs -s` shows those in use.
"""))
            + hint(tr("""
**Hint 2.** The options are given **per client**: both networks need them. `exportfs -ra` after the change. To see the second one work: `systemctl stop nfs-server;
umount {books}; systemctl start nfs-server`, then try a new mount from `pc1`; `mount {books}` and `exportfs -ra` to end.
""").format(books=books), level=2)
            + hint(tr("""
**Hint 3.** For each network:

```
(rw,sync,mountpoint,no_subtree_check)
```
"""), level=3)
            + instructor(tr("""
**Solution.**

```
{line}
```

then `exportfs -ra`. `sync` is the default: to take `async` away is enough. With `async`, `test1` is missing or empty after the cut.
""").format(line=exports_part5(d))),
        )
        clients = nfs.exports_of(ledger_now, books)
        both = clients.keys() == {office, workshop} and all(e.writable for e in clients.values()) and ledger_enabled
        self._element("sync", 4, part5, both and all(e.synchronous for e in clients.values())
                      and nfs.lasting(ledger_now, ledger_written, books, "async"), tr("the data is on the disk before the answer"))
        self._element("guarded", 3, part5, both and all("mountpoint" in e.options for e in clients.values())
                      and nfs.lasting(ledger_now, ledger_written, books, "mountpoint"), tr("not exported without its disk"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A client that does not wait for ever"),
            hash="385cc10e97a1d8d4",
            description=tr("""
Section @@ref:failures@@. On `pc1`, a program reads `{books}` of `ledger` every minute to draw a chart. When `ledger` is down, it must get an error rather than be
blocked, and each request must be given up after **{patience} seconds** exactly.

Mount the share on `{place}`, in **NFS 3**, with the options for that, now and at each boot.
""").format(books=books, place=place5, patience=d.patience)
            + hint(tr("""
**Hint 1.** One word and two numbers: section @@ref:failures@@ gives the formula. Several pairs of numbers are right.
"""))
            + hint(tr("""
**Hint 2.**

- `timeo` is in tenths of a second.
- `findmnt {place}` shows the values in use: they do not change without `umount`.
- To see it: `systemctl poweroff` on `ledger` (a new terminal, or an evaluation, starts it again), then `time cat {place}/about.txt` on `pc1`. `ls` takes longer: it makes
  several requests.
""").format(place=place5), level=2)
            + hint(tr("""
**Hint 3.** With `retrans={retrans}`, a request is sent {tries} times: `timeo` = {patience} x 10 / {tries}.
""").format(retrans=RETRANS, tries=RETRANS + 1, patience=d.patience), level=3)
            + instructor(tr("""
**Solution.** For instance

```
ledger:{books} {place} nfs {options} 0 0
```

in `/etc/fstab`, then `systemctl daemon-reload` and `mount {place}`. Any pair with `timeo` x (`retrans` + 1) = {tenths} is accepted.
""").format(books=books, place=place5, options=soft_options(d), tenths=d.patience * 10)),
        )
        ledger_names = ("ledger", f"ledger.{d.domain}", d.ip("ledger", "office"))
        now = nfs.mounted_on(mounts, place5, books)
        line = nfs.mounted_on(fstab, place5, books, ledger_names)
        self._element("patience", 5, part5, now is not None and now.version == "3" and now.soft and now.patience == d.patience
                      and line is not None and line.version == "3" and line.soft and "noauto" not in line.options
                      and (line.patience is None or line.patience == d.patience),
                      tr("an error after the delay asked for"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Entries that disappear"),
            hash="f9fa26b38005210e",
            description=tr("""
Section @@ref:failures@@. `add-entries FILE N` adds 1 to the number in FILE, N times, each time under a lock. Run it **at the same time** on `pc1` (mount the
share if you have not) and on `pc2`:

```
add-entries {place}/count 200
```

The file should say 400 in the end. It does not. The program is right (read it: `/usr/local/bin/add-entries`), and so is `ledger`. Find what is wrong on `pc2`, and
repair it, now and for each boot. Remove `count` before trying again.
""").format(place=place5)
            + hint(tr("""
**Hint 1.** A lock that only one machine sees is no lock: last lines of section @@ref:failures@@. How did `pc2` mount the share?
"""))
            + hint(tr("""
**Hint 2.**

- `findmnt {place}` shows an option about locks, `/etc/fstab` too.
- `umount` first, or the mount keeps its options.
- After a restart of `ledger`, `add-entries` may wait for a minute before the first entry: the grace period.
""").format(place=place5), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/fstab` of `pc2`, without `nolock`:

```
ledger:{books} {place} nfs vers=3 0 0
```
""").format(books=books, place=place5), level=3)
            + instructor(tr("""
**Solution.** `pc2` mounts with `nolock`: its locks stay on `pc2`. In `/etc/fstab`, take `nolock` away (or go to version 4.2, which has no such option), then

```
umount {place}
systemctl daemon-reload
mount {place}
```
""").format(place=place5)),
        )
        ledger_names = ("ledger", f"ledger.{d.domain}", d.ip("ledger", "workshop"))
        fstab2, mounts2 = nfs.parse_mounts(pc2["fstab"]), nfs.parse_mounts(pc2["mounts"])
        now = nfs.mounted_on(mounts2, place5, books)
        line = nfs.mounted_on(fstab2, place5, books, ledger_names)
        self._element("locks", 4, part5, now is not None and not now.local_locks and "ro" not in now.options
                      and line is not None and not line.local_locks and "noauto" not in line.options,
                      tr("the locks of pc2 reach the server"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Kerberos"))
        self.increment_section_counter(0)
        secret, place6 = f"/srv/{d.secret_share}", f"/mnt/{d.secret_share}"
        service = {m: f"nfs/{m}.{d.domain}" for m in ("vault", "pc2")}
        self.question_dummy(
            section=self.section(0),
            title=tr("A server that asks for a proof"),
            hash="f4c381aee7ff6463",
            description=tr("""
Section @@ref:kerberos@@. `kdc` runs the realm `{realm}`; `/etc/krb5.conf` is ready on `vault` and on `pc2`.

| principal | password |
|---|---|
| `admin/admin` | `{admin}` |
| `{holder}` | `{holder_password}` |
| `{snoop}` | `{snoop_password}` |

On `vault`, export `{secret}` to `workshop`, read and write, **with Kerberos and encryption only**. In it, `{holder}` has a directory closed to the others. A client that
comes with `sec=sys` must be refused.
""").format(realm=d.realm, admin=d.admin_password, holder=d.holder, holder_password=d.holder_password, snoop=d.snoop,
            snoop_password=d.snoop_password, secret=secret)
            + hint(tr("""
**Hint 1.** Two things, in this order: the key of the server, in its keytab, then the export. Section @@ref:kerberos@@ has the commands, and the word for `sec=` that
encrypts.
"""))
            + hint(tr("""
**Hint 2.**

- The principal is `nfs/` followed by the **full** name: `hostname -f`.
- `klist -k` must show it on `vault`.
- `nfs-server` has to be restarted after `ktadd`: its daemon for Kerberos does not start without a keytab.
- Several values in `sec=krb5p:sys` accept both: here, one only.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
```

and in `/etc/exports`:

```
{line}
```
""").format(admin=d.admin_password, service=service["vault"], line=export_part6(d)), level=3)
            + instructor(tr("""
**Solution.** On `vault`:

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
echo '{line}' >> /etc/exports
systemctl enable nfs-server
systemctl restart nfs-server
```

The evaluation mounts the share with a key of its own, reads and writes as `{holder}` with a ticket, then tries without a ticket, with that of `{snoop}`, and with
`sec=sys`.
""").format(admin=d.admin_password, service=service["vault"], line=export_part6(d), holder=d.holder, snoop=d.snoop)),
        )
        holder = d.uids[d.holder]
        about_holder = _sha(about(d, d.holder))
        krb_ok = (probe.sha256("krb5p", "ticket") == about_holder and probe.owner("krb5p", "ticket_write") == (holder, holder)
                  and vault_enabled and nfs.lasting(vault_now, vault_written, secret))
        self._element("krb5p", 6, part6, krb_ok, tr("with a ticket, the user reads and writes"))
        self._element("no_ticket", 3, part6, krb_ok and probe.failed("krb5p_refused", "no_ticket") and probe.failed("krb5p_refused", "other"),
                      tr("the right UID without a ticket is refused, another user too"))
        self._element("sys_refused", 4, part6, krb_ok and probe.sha256("krb_sys", "read") is None
                      and all(e.security == ("krb5p",) for e in nfs.exports_of(vault_now, secret).values()),
                      tr("sec=sys is refused, encryption is compulsory"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A client with a key"),
            hash="9544bad8624781ee",
            description=tr("""
Section @@ref:kerberos@@. On `pc2`, mount `{secret}` of `vault` on `{place}`, encrypted, now and at each boot.

Then, on `pc2` still:

1. as root, try to read the directory of `{holder}`, then again with the UID of `{holder}` (as in part 3, `setpriv`): what worked with `sec=sys` does not any more;
2. as `{holder}` (`su - {holder}`), get a ticket and write a file `{signed}` in that directory.
""").format(secret=secret, place=place6, holder=d.holder, signed=SIGNED)
            + hint(tr("""
**Hint 1.** The client needs a key as well, for its own name; and a service that `systemctl` must start at each boot. Section @@ref:kerberos@@, *on a client*.
"""))
            + hint(tr("""
**Hint 2.**

- *an incorrect mount option was specified*: `rpc-gssd` does not run. It does not start without a keytab: `systemctl restart rpc-gssd` once `klist -k` shows the key.
- *access denied* or *Operation not permitted*: `journalctl -u rpc-gssd` here, `journalctl -u nfs-server -u rpc-svcgssd` on `vault`.
- `kinit` as the user, not as root; `klist` shows the ticket.
- `{holder}` still reads after `kdestroy`? The kernel keeps what the ticket gave: `umount`, then `mount` again.
""").format(holder=d.holder), level=2)
            + hint(tr("""
**Hint 3.** On `pc2`, once `{service}` is in its keytab:

```
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
```

and in `/etc/fstab`:

```
vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0
```
""").format(service=service["pc2"], secret=secret, place=place6), level=3)
            + instructor(tr("""
**Solution.** On `pc2`:

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
mkdir -p {place}
echo 'vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
su - {holder}
kinit
echo hello > {place}/{holder}/{signed}
```
""").format(admin=d.admin_password, service=service["pc2"], place=place6, secret=secret, holder=d.holder, signed=SIGNED)),
        )
        vault_names = ("vault", f"vault.{d.domain}", d.ip("vault", "workshop"))
        now = nfs.mounted_on(mounts2, place6, secret)
        line = nfs.mounted_on(fstab2, place6, secret, vault_names)
        keys = nfs.parse_klist_keytab(pc2["keytab"])
        client_ok = (now is not None and now.security == "krb5p" and line is not None and line.security == "krb5p"
                     and "noauto" not in line.options and any(f"/pc2.{d.domain}@" in key for key in keys)
                     and pc2["gssd"].split() == ["enabled", "active"])
        self._element("client", 5, part6, client_ok, tr("pc2 mounts it encrypted, with a key of its own, at each boot"))
        written = parse_snapshot(vault["signed"]).get(signed)
        self._element("signed", 2, part6, client_ok and written is not None and written.owner == d.holder,
                      tr("a file written by the user with a ticket"))

        # =====================================================================
        # Part 7
        # =====================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 - Repairs"))
        self.increment_section_counter(0)
        self._tickets(d, part7, probe, attic_now, attic_written, attic_enabled, attic, pc1["stale"])

        # =====================================================================
        # Bonuses
        # =====================================================================
        self.increment_section_counter(0)
        self._bonuses(d, probe, (files_now, files_written, files_enabled), (fstab, mounts), pc2, (ledger, ledger_enabled))

    # -- part 7 --------------------------------------------------------------

    def _tickets(self, d, part, probe, running, written, enabled, attic, stale):
        modes = parse_snapshot(attic["modes"])
        for number, fault in enumerate(d.tickets, 1):
            self._ticket_question(d, number, fault)
            share = d.ticket_shares[fault]
            path, name, wanted = f"/srv/{share}", f"ticket_{fault}", _sha(about(d, share))
            clients = nfs.exports_of(running, path)
            ok = enabled and nfs.lasting(running, written, path) and nfs.ANYBODY not in clients
            if fault == SPACE:
                ok = ok and probe.owner(name, "write") == (PROBE_UID, PROBE_UID)
            elif fault == STALE:
                ok = ok and stale.split()[:1] == [wanted]
            else:
                ok = ok and probe.sha256(name, "read") == wanted
            if fault == GROUPS:                             # the door stays closed to the others
                ok = ok and path in modes and modes[path].mode & 0o7 == 0
            elif fault == UNMOUNTED:
                rows = [row.split("#", 1)[0].split() for row in attic["fstab"].splitlines()]
                ok = ok and any(len(row) >= 4 and row[1].rstrip("/") == path and "noauto" not in row[3].split(",") for row in rows)
            self._element(f"ticket{number}", 4, part, ok, tr("ticket {n}: repaired, for good").format(n=number))

    def _ticket_question(self, d, number: int, fault: str):
        share = d.ticket_shares[fault]
        path, place = f"/srv/{share}", f"/mnt/{share}"
        where = instructor(tr("""
The points need the service enabled and `/etc/exports` equal to what is exported (`exportfs -s`).
"""))
        rules = tr("""
`attic` is a server that was in use before you. One thing is wrong for this share: repair it **on `attic`**, for good (it must still work after a reboot).
Export nothing to anybody else, and do not change the permissions of the directory.
""")
        if fault == SPACE:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: nobody can write"),
                hash="0d595b0eaecea8e5",
                description=tr("""
Section @@ref:diagnosis@@. "The machines of `office` should write in `{path}`. On `pc1`, `mount -t nfs attic:{path} {place}` works, but every file is refused:
*Read-only file system*. Yet `/etc/exports` says `rw`!"
""").format(path=path, place=place) + rules
                + hint(tr("""
**Hint 1.** What the file says is one thing, what the server understood another: `exportfs -s`. Then read again how a client and its options are written
(section @@ref:server@@).
"""))
                + hint(tr("""
**Hint 2.** `exportfs -s` shows **two** clients for `{path}` where you expected one: the network, with the default options, and `<world>` with those of the file. What separates them in
`/etc/exports`?
""").format(path=path), level=2)
                + hint(tr("""
**Hint 3.**

```
{path} {office}(rw,no_subtree_check)
```

then `exportfs -ra`.
""").format(path=path, office=d.nets.office), level=3)
                + instructor(tr("""
**Solution.** A blank before the parenthesis: the network has the default options (`ro`), and **anybody** has `rw`. Without it:

```
{path} {office}(rw,no_subtree_check)
```

then `exportfs -ra`.
""").format(path=path, office=d.nets.office)) + where)
        elif fault == GROUPS:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: a member of too many groups"),
                hash="233ae77ea33e04dd",
                description=tr("""
Section @@ref:diagnosis@@. "`{member}` is in the group that owns `{path}`, on `attic` and on `pc1`: `id {member}` says so on both. On `attic` the files open. On `pc1`,
after `mount -t nfs attic:{path} {place}`, `su {member} -c 'cat {place}/about.txt'` answers *Permission denied*. A colleague who is in that group alone has no trouble."
""").format(path=path, place=place, member=d.member) + rules
                + hint(tr("""
**Hint 1.** Count the groups of `id {member}`, then read the end of section @@ref:identity@@.
""").format(member=d.member))
                + hint(tr("""
**Hint 2.** `nfsconf --dump` shows the settings of the server, whatever the file they come from: `/etc/nfs.conf`, then `/etc/nfs.conf.d/*.conf`, which win. Restart `nfs-server` after
the change.
"""), level=2)
                + hint(tr("""
**Hint 3.** In `/etc/nfs.conf.d/local.conf`:

```
[mountd]
manage-gids=y
```

then `systemctl restart nfs-server`.
"""), level=3)
                + instructor(tr("""
**Solution.** `/etc/nfs.conf.d/local.conf` has `manage-gids=n`: the server uses the 16 GIDs that the client sends, and the one that matters, {gid}, is after them.

```
sed -i 's/manage-gids=n/manage-gids=y/' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""").format(gid=d.members_gid)) + where)
        elif fault == VERSION:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: the old scanner"),
                hash="6261fe9e1be1ef19",
                description=tr("""
Section @@ref:diagnosis@@. "The scanner of `office` puts its files in `{path}`. It only speaks NFS 3, and since the last change on `attic` it cannot any more. From `pc1`,
`mount -t nfs attic:{path} {place}` works, `mount -t nfs -o vers=3 attic:{path} {place}` does not."
""").format(path=path, place=place) + rules
                + hint(tr("""
**Hint 1.** Read the message of `mount` in the table of section @@ref:diagnosis@@: it names a file of `/proc` and two places for the settings.
"""))
                + hint(tr("""
**Hint 2.** `cat /proc/fs/nfsd/versions` on `attic`: a `-` before a version says that it is off. `nfsconf --dump` shows the setting, `grep -r vers /etc/nfs.conf*` the file.
"""), level=2)
                + hint(tr("""
**Hint 3.** Take the line `vers3=n` out of `/etc/nfs.conf.d/local.conf`, then `systemctl restart nfs-server`.
"""), level=3)
                + instructor(tr("""
**Solution.** `/etc/nfs.conf.d/local.conf` has `vers3=n` in the section `[nfsd]`.

```
sed -i '/^vers3=n/d' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""")) + where)
        elif fault == UNMOUNTED:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: the files are gone"),
                hash="5f363b50bb1d63d0",
                description=tr("""
Section @@ref:diagnosis@@. "Since `attic` was restarted, `{path}` is empty: on `pc1`, `mount -t nfs attic:{path} {place}` works and `ls {place}` shows nothing. The files were on a disk of
their own, `/dev/ubdb`."
""").format(path=path, place=place) + rules
                + hint(tr("""
**Hint 1.** The third case of section @@ref:failures@@. On `attic`, compare `findmnt {path}` with `/etc/fstab`.
""").format(path=path))
                + hint(tr("""
**Hint 2.** One option of the line in `/etc/fstab` keeps the disk away from the boot (section @@ref:mount@@). After mounting it: `systemctl daemon-reload` and `exportfs -ra`; a client that
mounted the empty directory must unmount.
"""), level=2)
                + hint(tr("""
**Hint 3.**

```
/dev/ubdb {path} ext4 defaults 0 2
```

then `mount {path}` and `exportfs -ra`.
""").format(path=path), level=3)
                + instructor(tr("""
**Solution.** The line of `/etc/fstab` has `noauto`.

```
sed -i '/ubdb/s/noauto/defaults/' /etc/fstab
systemctl daemon-reload
mount {path}
exportfs -ra
```
""").format(path=path)) + where)
        else:
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket: pc1 is refused"),
                hash="f3beefb6976a277a",
                description=tr("""
Section @@ref:diagnosis@@. "`{path}` is for `pc1` and nobody else. `pc1` has a new address since the summer, and is refused: on `pc1`, `mount -t nfs attic:{path} {place}` fails. Yet
`/etc/exports` says `pc1`!"
""").format(path=path, place=place) + rules
                + hint(tr("""
**Hint 1.** The server sees an address, the file has a name. Who makes the link on `attic`?
"""))
                + hint(tr("""
**Hint 2.** On `attic`, `getent hosts pc1` against the address of `pc1` in the first question. `journalctl -u nfs-mountd` shows the address that was refused. `exportfs -ra` after the change.
"""), level=2)
                + hint(tr("""
**Hint 3.** In `/etc/hosts` of `attic`:

```
{address} pc1.{domain} pc1
```

then `exportfs -ra`.
""").format(address=d.ip("pc1", "office"), domain=d.domain), level=3)
                + instructor(tr("""
**Solution.** `/etc/hosts` of `attic` has the old address of `pc1`; the right one is {address}. Correct the line, then `exportfs -ra`. The address in place of the name in `/etc/exports` is
accepted as well.
""").format(address=d.ip("pc1", "office"))) + where)

    # -- bonuses -------------------------------------------------------------

    def _bonuses(self, d, probe, files, pc1, pc2, ledger):
        name = f"files.{d.domain}"
        path, place = f"/srv/{d.tls_share}", f"/mnt/{d.tls_share}"
        bonus_tls = self.add_grade_part(no_tr("bonus_tls"), tr("Bonus - NFS over TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: encrypted without Kerberos"),
            hash="9cba8d316aa7ea25",
            description=tr("""
Section @@ref:further@@. Export `{path}` of `files` to `office`, read only, **over TLS only**: a client without TLS is refused. On `pc1`, mount it over TLS on `{place}`, now and at each
boot.

On `files`, `{ca}/ca.crt` and `{ca}/ca.key` are a certificate authority for this exercise. The other machines have its certificate, `{ca_file}`: they accept a certificate signed by it, in the
name `{name}`.
""").format(path=path, place=place, ca=CA_DIRECTORY, ca_file=CA_FILE, name=name)
            + hint(tr("""
**Hint 1.** Section @@ref:further@@, first part. On `files`: a key and a signed certificate, `tlshd`, the option of the export. On `pc1`: `tlshd` and the option of the mount.
"""))
            + hint(tr("""
**Hint 2.**

- `openssl x509 -in nfs.crt -noout -ext subjectAltName` must show the full name.
- `tlshd` does not run by itself: `systemctl enable --now tlshd`, and `restart` after a change of `/etc/tlshd.conf`. `chmod 600` for the key.
- Mount by the full name: `{name}:{path}`. Refused? `journalctl -u tlshd` on both sides.
""").format(name=name, path=path), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/exports` of `files`, then in `/etc/tlshd.conf` of `pc1`, then in its `/etc/fstab`:

```
{export}
```

```
[authenticate.client]
x509.truststore= {ca_file}
```

```
{name}:{path} {place} nfs ro,xprtsec=tls 0 0
```
""").format(export=f"{path} {d.nets.office}(ro,xprtsec=tls,no_subtree_check)", ca_file=CA_FILE, name=name, path=path, place=place), level=3)
            + instructor(tr("""
**Solution.** On `files`:

```
cd /etc/ssl
openssl req -newkey rsa:2048 -nodes -subj /CN={name} -addext subjectAltName=DNS:{name} -keyout private/nfs.key -out /tmp/nfs.csr
openssl x509 -req -in /tmp/nfs.csr -CA {ca}/ca.crt -CAkey {ca}/ca.key -CAcreateserial -days 365 -copy_extensions copy -out certs/nfs.crt
printf '[authenticate.server]\\nx509.certificate= /etc/ssl/certs/nfs.crt\\nx509.private_key= /etc/ssl/private/nfs.key\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
echo '{path} {office}(ro,xprtsec=tls,no_subtree_check)' >> /etc/exports
systemctl enable --now nfs-server
exportfs -ra
```

On `pc1`:

```
printf '[authenticate.client]\\nx509.truststore= {ca_file}\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
mkdir -p {place}
echo '{name}:{path} {place} nfs ro,xprtsec=tls 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
```

`xprtsec=mtls` (the client has a certificate too) does not work here: the kernel of these machines has no type of key for it.
""").format(name=name, ca=CA_DIRECTORY, path=path, office=d.nets.office, ca_file=CA_FILE, place=place)),
        )
        files_now, files_written, files_enabled = files
        tls_ok = (probe.sha256("tls", "read") == _sha(about(d, d.tls_share)) and probe.refused("tls_clear") and files_enabled
                  and nfs.lasting(files_now, files_written, path, "xprtsec"))
        fstab, mounts = pc1
        now, line = nfs.mounted_on(mounts, place, path), nfs.mounted_on(fstab, place, path)
        self._element("tls_server", 4, bonus_tls, tls_ok, tr("the share over TLS, refused in clear"), bonus=True)
        self._element("tls_client", 2, bonus_tls, now is not None and now.options.get("xprtsec") == "tls" and line is not None
                      and line.options.get("xprtsec") == "tls" and "noauto" not in line.options, tr("pc1 mounts it over TLS"), bonus=True)

        bonus_autofs = self.add_grade_part(no_tr("bonus_autofs"), tr("Bonus - Home directories on demand"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: every home directory with one line"),
            hash="1b910782abd42041",
            description=tr("""
Section @@ref:further@@. `nas` keeps the home directories of the site in `{homes}`, exported to `workshop`: `{homes}/{first}`, `{homes}/{second}`, and others, whose list changes every week.
On `pc2`, with **autofs**, each must appear under `{auto}` when somebody asks for it (`{auto}/{first}`), without a line per person, and go after **{idle} seconds** without use. At each boot
too.
""").format(homes=HOMES, first=d.homes[0], second=d.homes[1], auto=AUTO_HOMES, idle=d.homes_idle)
            + hint(tr("""
**Hint 1.** Section @@ref:further@@, second part: two files, a master map and a map, with a key that stands for any name.
"""))
            + hint(tr("""
**Hint 2.** The name of the file in `/etc/auto.master.d` must end with `.autofs`. `ls {auto}` shows nothing until a name is asked for: `ls {auto}/{first}`. After a change:
`systemctl restart autofs`; `automount -m` shows the maps as they are understood.
""").format(auto=AUTO_HOMES, first=d.homes[0]), level=2)
            + hint(tr("""
**Hint 3.** The line of the map:

```
* -fstype=nfs4 nas:{homes}/&
```
""").format(homes=HOMES), level=3)
            + instructor(tr("""
**Solution.** On `pc2`:

```
echo '{auto} /etc/auto.homes --timeout={idle}' > /etc/auto.master.d/homes.autofs
echo '* -fstype=nfs4 nas:{homes}/&' > /etc/auto.homes
systemctl enable autofs
systemctl restart autofs
```

The evaluation also asks for a home directory that the question does not name.
""").format(auto=AUTO_HOMES, idle=d.homes_idle, homes=HOMES)),
        )
        seen = [row.split()[0] for row in pc2["homes"].splitlines() if row.split()]
        homes_ok = seen == [_sha(about(d, user)) for user in d.homes[:3]] and bool(pc2["automounts"].strip()) and pc2["autofs"].strip() == "enabled"
        self._element("homes", 4, bonus_autofs, homes_ok, tr("any home directory, on demand, at each boot"), bonus=True)
        self._element("homes_idle", 1, bonus_autofs, homes_ok and nfs.parse_options(pc2["automounts"].strip()).get("timeout") == str(d.homes_idle),
                      tr("unmounted after the delay asked for"), bonus=True)

        bonus_quota = self.add_grade_part(no_tr("bonus_quota"), tr("Bonus - Quotas"))
        share = f"/srv/{d.quota_share}"
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a limit that the clients can read"),
            hash="0728b9da4f2c4567",
            description=tr("""
Section @@ref:further@@. `ledger` also exports `{share}`, the disk `/dev/ubdc`, to both networks. Limit `{user}` there to **{soft} MiB** (soft) and **{hard} MiB** (hard), without a limit
on the number of files.

`quota`, typed on a client that has mounted the share, must show these limits. All of it must hold after a reboot.
""").format(share=share, user=d.limited, soft=d.soft_mib, hard=d.hard_mib)
            + hint(tr("""
**Hint 1.** Section @@ref:further@@, last part: the file system, `/etc/fstab`, the limits, and a service for the clients.
"""))
            + hint(tr("""
**Hint 2.**

- `umount: target is busy`: the NFS server holds it, `systemctl stop nfs-server` first (and start it again).
- `repquota -us {share}` shows what is set.
- `quotarpc` says that it started even when it did nothing, without a quota option in `/etc/fstab`: `rpcinfo -p` must show `rquotad`.
- From `pc1`, once the share is mounted: `setpriv --reuid {number} --clear-groups quota -s`.
""").format(share=share, number=d.uids[d.limited]), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/fstab`, then the limits:

```
/dev/ubdc {share} ext4 defaults,usrquota 0 2
```

```
setquota -u {user} {soft}M {hard}M 0 0 {share}
```
""").format(share=share, user=d.limited, soft=d.soft_mib, hard=d.hard_mib), level=3)
            + instructor(tr("""
**Solution.** On `ledger`:

```
systemctl stop nfs-server
umount {share}
tune2fs -O quota /dev/ubdc
sed -i '/ubdc/s/defaults/defaults,usrquota/' /etc/fstab
systemctl daemon-reload
mount {share}
systemctl start nfs-server
setquota -u {user} {soft}M {hard}M 0 0 {share}
systemctl enable quotarpc
systemctl restart quotarpc
```

The files `aquota.user` of `quotacheck` in place of `tune2fs` are accepted.
""").format(share=share, user=d.limited, soft=d.soft_mib, hard=d.hard_mib)),
        )
        found, ledger_enabled = ledger
        limits = (d.soft_mib * 1024, d.hard_mib * 1024)
        rows = [row.split("#", 1)[0].split() for row in found["fstab"].splitlines()]
        option = any(len(row) >= 4 and row[1].rstrip("/") == share and re.search(r"(^|,)(usrquota|usrjquota=|quota)", row[3]) for row in rows)
        set_ok = option and any(values[1:] == limits for values in nfs.parse_quota(found["quota"]).values())
        shown = any(values[1:] == limits for values in nfs.parse_quota(probe.text("quota", "quota")).values())
        self._element("limits", 2, bonus_quota, set_ok, tr("the two limits, for good"), bonus=True)
        self._element("limits_seen", 2, bonus_quota, set_ok and shown and ledger_enabled and found["quotarpc"].strip() == "enabled",
                      tr("a client reads its limits"), bonus=True)


_TRANSLATIONS = {'fr': {
    "NFS: exports, mounts, identities, NFSv4, Kerberos, failures and repairs": "NFS : exports, montages, identités, NFSv4, Kerberos, pannes et réparations",
    "**Contents**\n": """**Sommaire**
""",
    "What NFS does": "Ce que fait NFS",
    """

**NFS** (*Network File System*) lets a machine use a directory of another one as if it were its own. The **server** *exports*
the directory, the **client** *mounts* it; programs then open, read and write files there without knowing where they are.

```
 client                                           server
 /mnt/photos/a.jpg  --- open, read, write --->    /srv/photos/a.jpg   (ext4, XFS...)
```

Both ends are in the kernel. Two families of versions are in use:

| | NFS 3 | NFS 4 (4.0, 4.1, 4.2) |
|---|---|---|
| ports | 2049, 111 (`rpcbind`), and three that change at each start | **2049** only |
| finding an export | a separate protocol, *mount* (`rpc.mountd`) | in NFS itself: one tree, from the root `/` |
| locks | a separate protocol, *NLM* (`lockd`, `rpc.statd`) | in NFS itself |
| state | none: the server remembers nothing of its clients | sessions, open files, locks |
| identities | numbers (UID, GID) | numbers, or names with Kerberos |

A client that does not ask for a version gets the highest that both know: 4.2 on a current Linux.
""": """

**NFS** (*Network File System*) permet à une machine d'utiliser un répertoire d'une autre machine comme si c'était le sien. Le **serveur**
*exporte* le répertoire, le **client** le *monte* ; les programmes y ouvrent, lisent et écrivent ensuite des fichiers sans savoir où ils sont.

```
 client                                           serveur
 /mnt/photos/a.jpg  --- open, read, write --->    /srv/photos/a.jpg   (ext4, XFS...)
```

Les deux extrémités sont dans le noyau. Deux familles de versions sont en service :

| | NFS 3 | NFS 4 (4.0, 4.1, 4.2) |
|---|---|---|
| ports | 2049, 111 (`rpcbind`), et trois qui changent à chaque démarrage | **2049** seulement |
| trouver un export | un protocole à part, *mount* (`rpc.mountd`) | dans NFS lui-même : une seule arborescence, à partir de la racine `/` |
| verrous | un protocole à part, *NLM* (`lockd`, `rpc.statd`) | dans NFS lui-même |
| état | aucun : le serveur ne retient rien de ses clients | sessions, fichiers ouverts, verrous |
| identités | des numéros (UID, GID) | des numéros, ou des noms avec Kerberos |

Un client qui ne demande pas de version obtient la plus haute que les deux connaissent : 4.2 sur un Linux actuel.
""",
    "A server: /etc/exports": "Un serveur : /etc/exports",
    """

The package is `nfs-kernel-server`, the service `nfs-server`:

```
systemctl enable --now nfs-server        # now, and at each boot
```

`/etc/exports` has one line per directory: the directory, then its clients, each with its options **in parentheses, without a
blank before them**:

```
/srv/photos   192.0.2.0/24(rw,no_subtree_check)  198.51.100.7(ro,no_subtree_check)
/srv/music    *(ro,no_subtree_check)
```

A client is a network, an address, a name of machine, or `*` for anybody. When several fit, an address or a name wins over a
network.

| option | meaning | default |
|---|---|---|
| `ro` / `rw` | read only / read and write | `ro` |
| `sync` / `async` | answer once the data is on the disk / before | `sync` |
| `root_squash` / `no_root_squash` | root of the client becomes `nobody` / stays root | `root_squash` |
| `all_squash` | every user becomes `nobody` | no |
| `anonuid=`, `anongid=` | the numbers used in place of those of `nobody` | 65534 |
| `sec=` | how users are recognised (section @@ref:kerberos@@) | `sys` |
| `no_subtree_check` | do not check at each request that the file is under the exported directory (recommended) | yes |

After a change, nothing is restarted:

```
exportfs -ra        # read /etc/exports again
exportfs -s         # what is exported now, with every option, defaults included
```

`exportfs -s` is the first thing to read when a client does not get what you expect: it shows what the server **understood**.

An export opens a door, the permissions of the files still apply behind it: a directory exported `rw` that belongs to root in mode
755 can be written by nobody else.
""": """

Le paquet est `nfs-kernel-server`, le service `nfs-server` :

```
systemctl enable --now nfs-server        # maintenant, et à chaque démarrage
```

`/etc/exports` a une ligne par répertoire : le répertoire, puis ses clients, chacun avec ses options **entre parenthèses, sans espace
avant la parenthèse** :

```
/srv/photos   192.0.2.0/24(rw,no_subtree_check)  198.51.100.7(ro,no_subtree_check)
/srv/music    *(ro,no_subtree_check)
```

Un client est un réseau, une adresse, un nom de machine, ou `*` pour n'importe qui. Quand plusieurs conviennent, une adresse ou un nom
l'emporte sur un réseau.

| option | sens | par défaut |
|---|---|---|
| `ro` / `rw` | lecture seule / lecture et écriture | `ro` |
| `sync` / `async` | répondre une fois les données sur le disque / avant | `sync` |
| `root_squash` / `no_root_squash` | root du client devient `nobody` / reste root | `root_squash` |
| `all_squash` | tous les utilisateurs deviennent `nobody` | non |
| `anonuid=`, `anongid=` | les numéros à utiliser à la place de ceux de `nobody` | 65534 |
| `sec=` | comment les utilisateurs sont reconnus (section @@ref:kerberos@@) | `sys` |
| `no_subtree_check` | ne pas vérifier à chaque requête que le fichier est sous le répertoire exporté (recommandé) | oui |

Après une modification, rien n'est redémarré :

```
exportfs -ra        # relit /etc/exports
exportfs -s         # ce qui est exporté maintenant, avec toutes les options, y compris celles par défaut
```

`exportfs -s` est la première chose à lire quand un client n'obtient pas ce que vous attendez : la commande montre ce que le serveur a
**compris**.

Un export ouvre une porte, mais les droits des fichiers s'appliquent toujours derrière elle : dans un répertoire exporté en `rw` qui
appartient à root avec les droits 755, personne d'autre ne peut écrire.
""",
    "Who is who: UID, GID, root": "Qui est qui : UID, GID, root",
    """

By default (`sec=sys`), the client tells the server the **numbers** of the user, UID and GIDs, and the server believes them. Names
are not sent. Two consequences:

- the same person must have **the same numbers on every machine**. With the UID 1500 on the server and 1501 on the client,
  `marie` is a stranger to the files of `marie`, and whoever has the UID 1500 on the client is at home in them;
- root of a client can take any UID (`su`, `useradd -u`): `sec=sys` protects against mistakes, not against the administrator of a
  client.

root itself is a special case: by default, `root_squash` turns it into `nobody`. This is why `root` of a client may be refused a file
that an ordinary user reads.

```
ls -ln /mnt/photos          # the numbers, as the server has them
id marie                    # those of an account here
```

To change the numbers of an account, in this order, and logged out:

```
groupmod -g 1500 marie
usermod -u 1500 marie                  # the files of the home directory get the new UID too, not the new GID
find / -xdev -uid 1501                 # what still has the old UID, elsewhere: chown
find / -xdev -gid 1501                 # what still has the old GID, everywhere: chgrp
```

**More than sixteen groups.** A request of `sec=sys` has room for 16 GIDs; those after are lost. With `manage-gids=y` in the section
`[mountd]` of `/etc/nfs.conf` (the setting of Debian), the server ignores the list of the client and looks up the groups of the user
**in its own** `/etc/group`.
""": """

Par défaut (`sec=sys`), le client donne au serveur les **numéros** de l'utilisateur, UID et GID, et le serveur le croit. Les noms ne sont pas
envoyés. Deux conséquences :

- la même personne doit avoir **les mêmes numéros sur toutes les machines**. Avec l'UID 1500 sur le serveur et 1501 sur le client, `marie`
  n'a aucun droit particulier sur les fichiers de `marie`, et celui qui a l'UID 1500 sur le client y est chez lui ;
- root d'un client peut prendre n'importe quel UID (`su`, `useradd -u`) : `sec=sys` protège des erreurs, pas de l'administrateur d'un
  client.

root lui-même est un cas particulier : par défaut, `root_squash` le transforme en `nobody`. C'est pourquoi `root` d'un client peut se voir
refuser un fichier qu'un utilisateur ordinaire lit.

```
ls -ln /mnt/photos          # les numéros, tels que le serveur les a
id marie                    # ceux d'un compte d'ici
```

Pour changer les numéros d'un compte, dans cet ordre, et sans session ouverte sous ce compte :

```
groupmod -g 1500 marie
usermod -u 1500 marie                  # les fichiers du répertoire personnel prennent aussi le nouvel UID, pas le nouveau GID
find / -xdev -uid 1501                 # ce qui a encore l'ancien UID, ailleurs : chown
find / -xdev -gid 1501                 # ce qui a encore l'ancien GID, partout : chgrp
```

**Plus de seize groupes.** Une requête en `sec=sys` a de la place pour 16 GID ; les suivants sont perdus. Avec `manage-gids=y` dans la section
`[mountd]` de `/etc/nfs.conf` (le réglage de Debian), le serveur ignore la liste du client et cherche les groupes de l'utilisateur
**dans son propre** `/etc/group`.
""",
    "A client: mounting": "Un client : monter",
    """

```
showmount -e server                                      # the exports (NFS 3 only: it asks rpc.mountd)
mount -t nfs server:/srv/photos /mnt/photos              # the highest version
mount -t nfs -o vers=3,ro server:/srv/photos /mnt/photos
umount /mnt/photos
findmnt -t nfs,nfs4                                      # what is mounted, and the options really used
```

For each boot, a line of `/etc/fstab`:

```
server:/srv/photos  /mnt/photos  nfs  vers=4.2,_netdev  0 0
```

then `systemctl daemon-reload` and `mount /mnt/photos`.

| option | effect |
|---|---|
| `vers=3`, `vers=4.2` | the version |
| `_netdev` | needs the network (implied by the type `nfs`) |
| `noauto` | not mounted at boot |
| `user` | an ordinary user may mount it, and unmount it |
| `nconnect=N` | N TCP connections in place of one |
| `x-systemd.automount` | mounted when somebody goes into the directory, not at boot |
| `x-systemd.idle-timeout=60` | with the one before: unmounted after 60 s without use |

- A line without `noauto` whose server is off **delays the boot**, a minute and a half by default. `x-systemd.automount` avoids it.
- After a change of an automount line: `systemctl daemon-reload`, then `systemctl start mnt-photos.automount` (the name of the
  directory, with `-` for `/`).
- The connections are shared by all the mounts of one server in one version: **the first mount decides** of `nconnect`, the next ones
  do not change it.
""": """

```
showmount -e server                                      # les exports (NFS 3 seulement : la question est posée à rpc.mountd)
mount -t nfs server:/srv/photos /mnt/photos              # la version la plus haute
mount -t nfs -o vers=3,ro server:/srv/photos /mnt/photos
umount /mnt/photos
findmnt -t nfs,nfs4                                      # ce qui est monté, et les options réellement utilisées
```

Pour chaque démarrage, une ligne de `/etc/fstab` :

```
server:/srv/photos  /mnt/photos  nfs  vers=4.2,_netdev  0 0
```

puis `systemctl daemon-reload` et `mount /mnt/photos`.

| option | effet |
|---|---|
| `vers=3`, `vers=4.2` | la version |
| `_netdev` | a besoin du réseau (implicite avec le type `nfs`) |
| `noauto` | pas monté au démarrage |
| `user` | un utilisateur ordinaire peut le monter, et le démonter |
| `nconnect=N` | N connexions TCP au lieu d'une |
| `x-systemd.automount` | monté quand quelqu'un entre dans le répertoire, pas au démarrage |
| `x-systemd.idle-timeout=60` | avec la précédente : démonté après 60 s sans utilisation |

- Une ligne sans `noauto` dont le serveur est éteint **retarde le démarrage**, d'une minute et demie par défaut. `x-systemd.automount` l'évite.
- Après la modification d'une ligne avec automount : `systemctl daemon-reload`, puis `systemctl start mnt-photos.automount` (le nom du
  répertoire, avec `-` à la place de `/`).
- Les connexions sont partagées par tous les montages d'un même serveur dans une même version : **le premier montage décide** de `nconnect`,
  les suivants n'y changent rien.
""",
    "NFSv4: one tree, one port": "NFSv4 : une arborescence, un port",
    """

An NFS 4 client does not name an export, it walks in a tree that starts at `/`. Without anything special, the server shows its own paths:
`server:/srv/photos`. With `fsid=0`, one export becomes the **root of the tree**, and the paths of the clients start from there:

```
/srv/tree          192.0.2.0/24(ro,fsid=0,no_subtree_check)
/srv/tree/photos   192.0.2.0/24(rw,no_subtree_check)
```

A client of NFS 4 mounts `server:/photos`, a client of NFS 3 still `server:/srv/tree/photos`.

The directories to share are seldom under one another. A **bind mount** shows a directory in a second place, without a copy:

```
mount --bind /home/photos /srv/tree/photos
```

and in `/etc/fstab`:

```
/home/photos  /srv/tree/photos  none  bind  0 0
```

Each bind mount under the root needs its own line in `/etc/exports`; otherwise the client sees an empty directory.
""": """

Un client NFS 4 ne nomme pas un export, il parcourt une arborescence qui part de `/`. Sans réglage particulier, le serveur montre ses propres
chemins : `server:/srv/photos`. Avec `fsid=0`, un export devient la **racine de l'arborescence**, et les chemins des clients partent de là :

```
/srv/tree          192.0.2.0/24(ro,fsid=0,no_subtree_check)
/srv/tree/photos   192.0.2.0/24(rw,no_subtree_check)
```

Un client NFS 4 monte `server:/photos`, un client NFS 3 toujours `server:/srv/tree/photos`.

Les répertoires à partager sont rarement rangés au même endroit. Un **montage lié** (*bind mount*) montre un répertoire à un second endroit,
sans copie :

```
mount --bind /home/photos /srv/tree/photos
```

et dans `/etc/fstab` :

```
/home/photos  /srv/tree/photos  none  bind  0 0
```

Chaque montage lié placé sous la racine a besoin de sa propre ligne dans `/etc/exports` ; sinon le client voit un répertoire vide.
""",
    "Behind a firewall": "Derrière un pare-feu",
    """

NFS 4 needs TCP port 2049, nothing else. NFS 3 needs `rpcbind` (111), 2049, and three services whose ports change at each start:
`rpcinfo -p server` lists them.

| service | name in `rpcinfo` | used for |
|---|---|---|
| `rpc.mountd` | `mountd` | asking for an export |
| `lockd` (kernel) | `nlockmgr` | locks |
| `rpc.statd` | `status` | giving locks back after a crash |

A firewall needs ports that stay. In `/etc/nfs.conf`, or in a file of your own `/etc/nfs.conf.d/ports.conf`:

```
[mountd]
port=4001
[statd]
port=4002
[lockd]
port=4003
udp-port=4003
```

then `systemctl restart rpc-statd nfs-server`, and check with `rpcinfo -p`.

On the router, a filter of forwarded packets with nftables, everything refused but what is named:

```
flush ruleset
table inet filter {
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr 192.0.2.0/24 ip daddr 198.51.100.7 tcp dport { 80, 443 } accept
    }
}
```

`nft -f FILE` loads it. A mount through a firewall that drops packets does not fail, it **waits**: two minutes for `mount`; `showmount` and
`rpcinfo` do not even react to Ctrl-C at once.
""": """

NFS 4 a besoin du port TCP 2049, et de rien d'autre. NFS 3 a besoin de `rpcbind` (111), de 2049, et de trois services dont les ports changent à
chaque démarrage : `rpcinfo -p server` en donne la liste.

| service | nom dans `rpcinfo` | sert à |
|---|---|---|
| `rpc.mountd` | `mountd` | demander un export |
| `lockd` (noyau) | `nlockmgr` | les verrous |
| `rpc.statd` | `status` | rendre les verrous après un arrêt brutal |

Un pare-feu a besoin de ports qui ne changent pas. Dans `/etc/nfs.conf`, ou dans un fichier à vous, `/etc/nfs.conf.d/ports.conf` :

```
[mountd]
port=4001
[statd]
port=4002
[lockd]
port=4003
udp-port=4003
```

puis `systemctl restart rpc-statd nfs-server`, et vérifiez avec `rpcinfo -p`.

Sur le routeur, un filtre des paquets qui le traversent, avec nftables, où tout est refusé sauf ce qui est nommé :

```
flush ruleset
table inet filter {
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr 192.0.2.0/24 ip daddr 198.51.100.7 tcp dport { 80, 443 } accept
    }
}
```

`nft -f FICHIER` le charge. Un montage à travers un pare-feu qui jette les paquets n'échoue pas, il **attend** : deux minutes pour `mount` ;
`showmount` et `rpcinfo` ne réagissent même pas tout de suite à Ctrl-C.
""",
    "When something fails": "Quand quelque chose tombe en panne",
    """

### @@sec@@ The server stops answering: hard or soft

- `hard` (the default): the program waits, however long, and goes on when the server is back. Nothing is lost. It cannot be interrupted
  except by `kill -9`.
- `soft`: after a while the program gets an error (*Input/output error*). A program that writes may then lose data without noticing:
  only for reading, or for programs that check.

The time is set by `timeo` (in **tenths of a second**) and `retrans`. Over TCP, with NFS 3, a request fails after

```
timeo x (retrans + 1)
```

`soft,timeo=100,retrans=2` gives up after 30 s. The defaults, 600 and 2, make three minutes. With NFS 4 the first failure takes much longer,
since the client also tries to save its session.

One program often makes several requests: `ls` asks for the directory, then for each file.

### @@sec@@ The server loses its power: sync or async

A server that answers `sync` has the data on its disk when the client is told "done". With `async` it answers first and writes later: faster,
but if it stops in between, the data is lost, **and the client was told that it was safe**. Neither the program nor the user can know.

### @@sec@@ The disk is not there

If the disk mounted on `/srv/photos` is missing one morning, the directory is still there: empty, on the system disk. The server exports that,
and the clients see that their files are gone, or fill the system disk. With the option `mountpoint` in `/etc/exports`, the directory is exported
only when a file system is mounted on it.

### @@sec@@ Two machines write in the same file

A program that reads a number, adds one and writes it back must hold a **lock** meanwhile (`flock`, `fcntl`). NFS carries the locks to the server:
a lock taken on one client is seen by the others. The option `nolock` (NFS 3) keeps them on the client: each machine then believes it is alone.

After a restart of the server, clients have a **grace period** (50 to 90 s) to claim back the locks they had; nobody gets a new one meanwhile.
A program that asks for a lock just after a restart waits: this is not a failure.
""": """

### @@sec@@ Le serveur ne répond plus : hard ou soft

- `hard` (par défaut) : le programme attend, aussi longtemps qu'il le faut, et continue quand le serveur est revenu. Rien n'est perdu. Seul
  `kill -9` peut l'interrompre.
- `soft` : au bout d'un moment, le programme reçoit une erreur (*Input/output error*). Un programme qui écrit peut alors perdre des données sans
  s'en apercevoir : à réserver à la lecture, ou aux programmes qui vérifient.

Le délai se règle avec `timeo` (en **dixièmes de seconde**) et `retrans`. Sur TCP, avec NFS 3, une requête échoue après

```
timeo x (retrans + 1)
```

`soft,timeo=100,retrans=2` abandonne après 30 s. Les valeurs par défaut, 600 et 2, font trois minutes. Avec NFS 4, le premier échec est beaucoup
plus long, car le client essaie aussi de sauver sa session.

Un même programme fait souvent plusieurs requêtes : `ls` demande le répertoire, puis chaque fichier.

### @@sec@@ Le serveur perd son alimentation : sync ou async

Un serveur en `sync` a les données sur son disque quand il dit au client « c'est fait ». En `async`, il répond d'abord et écrit plus tard : c'est
plus rapide, mais s'il s'arrête entre les deux, les données sont perdues, **et le client a reçu l'assurance qu'elles étaient à l'abri**. Ni le
programme ni l'utilisateur ne peuvent le savoir.

### @@sec@@ Le disque n'est pas là

Si un matin le disque monté sur `/srv/photos` manque, le répertoire est toujours là : vide, sur le disque du système. Le serveur exporte ce
répertoire vide, et les clients voient que leurs fichiers ont disparu, ou remplissent le disque du système. Avec l'option `mountpoint` dans
`/etc/exports`, le répertoire n'est exporté que si un système de fichiers y est monté.

### @@sec@@ Deux machines écrivent dans le même fichier

Un programme qui lit un nombre, lui ajoute un et le réécrit doit tenir un **verrou** pendant ce temps (`flock`, `fcntl`). NFS transmet les verrous
au serveur : un verrou pris sur un client est vu par les autres. L'option `nolock` (NFS 3) les garde sur le client : chaque machine se croit
alors seule.

Après un redémarrage du serveur, les clients ont un **délai de grâce** (50 à 90 s) pour réclamer les verrous qu'ils avaient ; pendant ce temps,
personne n'en obtient de nouveau. Un programme qui demande un verrou juste après un redémarrage attend : ce n'est pas une panne.
""",
    "Kerberos: proving who one is": "Kerberos : prouver qui l'on est",
    """

With `sec=krb5`, a user is not a number the client announces but a **principal** proven by a ticket:

| | proves who one is | detects a change on the way | encrypts |
|---|---|---|---|
| `sec=krb5` | yes | no | no |
| `sec=krb5i` | yes | yes | no |
| `sec=krb5p` | yes | yes | yes |

The **KDC** knows every principal. Those of the users have a password; those of the machines a random key, written in a file of the machine, the
**keytab** `/etc/krb5.keytab`. Both the server and each client need one, for the service `nfs`:

```
kadmin -p admin/admin                      # on each machine; asks for the password of the administrator
kadmin:  addprinc -randkey nfs/server.example.org
kadmin:  ktadd nfs/server.example.org      # writes the key in /etc/krb5.keytab
klist -k                                   # what the keytab holds
```

The name is the **full name** of the machine. Then:

- **on the server**, the export has `sec=krb5p`. The daemons that need the keytab look for it when they start: `systemctl restart nfs-server`
  after `ktadd`;
- **on a client**, `rpc.gssd` gets the tickets. It is started by `nfs-client.target` (`systemctl enable --now nfs-client.target`), only if the keytab
  is there: `systemctl restart rpc-gssd` after `ktadd`. Without it, `mount` says *an incorrect mount option was specified*.

The mount itself uses the key of the machine; each user then needs a ticket of their own:

```
su - marie
kinit              # asks for the password of marie
klist
ls /mnt/photos
kdestroy
```

Without a ticket: *Permission denied*, even with the right UID, even for root. A ticket is a file, `/tmp/krb5cc_<UID>`: root of the **same** machine
can still steal it while it is valid.
""": """

Avec `sec=krb5`, un utilisateur n'est pas un numéro annoncé par le client, mais un **principal** prouvé par un ticket :

| | prouve qui l'on est | détecte une modification en chemin | chiffre |
|---|---|---|---|
| `sec=krb5` | oui | non | non |
| `sec=krb5i` | oui | oui | non |
| `sec=krb5p` | oui | oui | oui |

Le **KDC** connaît tous les principaux. Ceux des utilisateurs ont un mot de passe ; ceux des machines une clé aléatoire, écrite dans un fichier de
la machine, le **keytab** `/etc/krb5.keytab`. Le serveur et chaque client en ont besoin, pour le service `nfs` :

```
kadmin -p admin/admin                      # sur chaque machine ; demande le mot de passe de l'administrateur
kadmin:  addprinc -randkey nfs/server.example.org
kadmin:  ktadd nfs/server.example.org      # écrit la clé dans /etc/krb5.keytab
klist -k                                   # ce que contient le keytab
```

Le nom est le **nom complet** de la machine. Ensuite :

- **sur le serveur**, l'export a `sec=krb5p`. Les démons qui ont besoin du keytab le cherchent quand ils démarrent :
  `systemctl restart nfs-server` après `ktadd` ;
- **sur un client**, `rpc.gssd` obtient les tickets. Il est démarré par `nfs-client.target` (`systemctl enable --now nfs-client.target`), seulement
  si le keytab est là : `systemctl restart rpc-gssd` après `ktadd`. Sans lui, `mount` dit *an incorrect mount option was specified*.

Le montage lui-même utilise la clé de la machine ; chaque utilisateur a ensuite besoin de son propre ticket :

```
su - marie
kinit              # demande le mot de passe de marie
klist
ls /mnt/photos
kdestroy
```

Sans ticket : *Permission denied*, même avec le bon UID, même pour root. Un ticket est un fichier, `/tmp/krb5cc_<UID>` : root de la **même** machine
peut toujours le voler tant qu'il est valable.
""",
    "Going further: TLS, home directories, quotas": "Pour aller plus loin : TLS, répertoires personnels, quotas",
    """

### @@sec@@ NFS over TLS

TLS encrypts the traffic without Kerberos: the server proves who it is with a certificate; users are still numbers (`sec=sys`). The handshake is made
by a daemon, `tlshd` (package `ktls-utils`), on both sides, set in `/etc/tlshd.conf`:

```
[authenticate.server]
x509.certificate= /etc/ssl/certs/nfs.crt
x509.private_key= /etc/ssl/private/nfs.key

[authenticate.client]
x509.truststore= /etc/ssl/certs/our-ca.crt
```

The server exports with `xprtsec=tls` (a client without TLS is refused), the client mounts with `xprtsec=tls`. The name used in the mount must be in the
`subjectAltName` of the certificate: neither an address nor a short name fits if the certificate has the full one. The key must be readable by root alone.
`journalctl -u tlshd` says why a handshake failed.

Making a certificate signed by a CA whose key is at hand:

```
openssl req -newkey rsa:2048 -nodes -subj /CN=server.example.org \\
    -addext subjectAltName=DNS:server.example.org -keyout nfs.key -out nfs.csr
openssl x509 -req -in nfs.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
    -copy_extensions copy -out nfs.crt
```

### @@sec@@ Home directories on demand: autofs

With hundreds of users, each home directory is mounted when its owner arrives, and one line serves them all. `autofs` reads a **master map**, which
gives the directory it watches, and a **map**, which says what to mount for each name asked for there:

```
# /etc/auto.master.d/photos.autofs
/albums  /etc/auto.photos  --timeout=300

# /etc/auto.photos: the key * is any name, & is the name asked for
*  -fstype=nfs4,rw  server:/srv/photos/&
```

After `systemctl restart autofs`, `/albums` looks empty; `ls /albums/summer` mounts `server:/srv/photos/summer`, for 300 s after its last use.

### @@sec@@ Quotas

A quota limits what a user may keep on a file system, in space and in number of files: the **soft** limit may be passed for some days, the **hard** one never.
Quotas belong to the file system of the server; NFS clients are stopped by them like local users (*Disk quota exceeded*). With ext4:

```
tune2fs -O quota /dev/sdb1        # the file system not mounted
                                  # /etc/fstab: the option usrquota
setquota -u marie 200M 250M 0 0 /srv/photos
repquota -us /srv/photos          # every user
```

`quota`, typed on a **client**, asks the server through a service of its own, `rpc.rquotad`: `quotarpc` on Debian. It only starts if a line of `/etc/fstab`
has a quota option.
""": """

### @@sec@@ NFS sur TLS

TLS chiffre le trafic sans Kerberos : le serveur prouve qui il est avec un certificat ; les utilisateurs sont toujours des numéros (`sec=sys`). La
négociation TLS est faite par un démon, `tlshd` (paquet `ktls-utils`), des deux côtés, réglé dans `/etc/tlshd.conf` :

```
[authenticate.server]
x509.certificate= /etc/ssl/certs/nfs.crt
x509.private_key= /etc/ssl/private/nfs.key

[authenticate.client]
x509.truststore= /etc/ssl/certs/our-ca.crt
```

Le serveur exporte avec `xprtsec=tls` (un client sans TLS est refusé), le client monte avec `xprtsec=tls`. Le nom utilisé pour le montage doit être
dans le `subjectAltName` du certificat : ni une adresse ni un nom court ne conviennent si le certificat porte le nom complet. La clé ne doit être
lisible que par root. `journalctl -u tlshd` dit pourquoi une négociation a échoué.

Fabriquer un certificat signé par une CA dont on a la clé sous la main :

```
openssl req -newkey rsa:2048 -nodes -subj /CN=server.example.org \\
    -addext subjectAltName=DNS:server.example.org -keyout nfs.key -out nfs.csr
openssl x509 -req -in nfs.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \\
    -copy_extensions copy -out nfs.crt
```

### @@sec@@ Des répertoires personnels à la demande : autofs

Avec des centaines d'utilisateurs, chaque répertoire personnel est monté quand son propriétaire arrive, et une seule ligne suffit pour tous.
`autofs` lit une **table maîtresse** (*master map*), qui donne le répertoire à surveiller, et une **table** (*map*), qui dit quoi monter pour
chaque nom demandé dans ce répertoire :

```
# /etc/auto.master.d/photos.autofs
/albums  /etc/auto.photos  --timeout=300

# /etc/auto.photos : la clé * est n'importe quel nom, & est le nom demandé
*  -fstype=nfs4,rw  server:/srv/photos/&
```

Après `systemctl restart autofs`, `/albums` paraît vide ; `ls /albums/summer` monte `server:/srv/photos/summer`, jusqu'à 300 s après sa dernière
utilisation.

### @@sec@@ Les quotas

Un quota limite ce qu'un utilisateur peut garder sur un système de fichiers, en place et en nombre de fichiers : la limite **souple** (*soft*) peut
être dépassée pendant quelques jours, la limite **stricte** (*hard*) jamais. Les quotas appartiennent au système de fichiers du serveur ; ils arrêtent
les clients NFS comme les utilisateurs locaux (*Disk quota exceeded*). Avec ext4 :

```
tune2fs -O quota /dev/sdb1        # le système de fichiers n'est pas monté
                                  # /etc/fstab : l'option usrquota
setquota -u marie 200M 250M 0 0 /srv/photos
repquota -us /srv/photos          # tous les utilisateurs
```

`quota`, tapé sur un **client**, interroge le serveur par un service à part, `rpc.rquotad` : `quotarpc` sous Debian. Il ne démarre que si une ligne de
`/etc/fstab` a une option de quota.
""",
    "Finding a fault": "Trouver une panne",
    """

From the client to the server, one layer at a time:

1. does the server answer? `ping`, then `rpcinfo -p server`;
2. what does it export, and to whom? `exportfs -s` **on the server**;
3. what does it say? `journalctl -u nfs-mountd -u nfs-server`, on the server, just after a refusal;
4. what did the client obtain? `mount -v`, `findmnt -t nfs,nfs4`;
5. who asks? `id` on both sides, `ls -ln`.

| message of the client | where to look |
|---|---|
| `Connection refused` | `nfs-server` does not run |
| nothing for two minutes | a firewall, a wrong address |
| `access denied by server`, `Operation not permitted` | the client is not in the export (network, name), or not with that `sec=` |
| `No such file or directory` | not exported, the wrong path (NFS 4: from the root of the tree), option `mountpoint` |
| `requested NFS version ... is not supported` | the versions of the server: `cat /proc/fs/nfsd/versions`, `/etc/nfs.conf` and `/etc/nfs.conf.d/` |
| `Read-only file system` | the export is `ro` for this client |
| `Permission denied` on a file | UID and GID, squash, mode of the directory; with Kerberos, the ticket |
| `Stale file handle` | what was exported has gone, or was replaced: unmount, mount again |

A repair is finished when it is written in a file: `exportfs -o ...` or `mount` typed by hand are forgotten at the next boot.
""": """

Du client vers le serveur, une couche à la fois :

1. le serveur répond-il ? `ping`, puis `rpcinfo -p server` ;
2. qu'exporte-t-il, et à qui ? `exportfs -s` **sur le serveur** ;
3. que dit-il ? `journalctl -u nfs-mountd -u nfs-server`, sur le serveur, juste après un refus ;
4. qu'a obtenu le client ? `mount -v`, `findmnt -t nfs,nfs4` ;
5. qui demande ? `id` des deux côtés, `ls -ln`.

| message du client | où regarder |
|---|---|
| `Connection refused` | `nfs-server` ne tourne pas |
| rien pendant deux minutes | un pare-feu, une mauvaise adresse |
| `access denied by server`, `Operation not permitted` | le client n'est pas dans l'export (réseau, nom), ou pas avec ce `sec=` |
| `No such file or directory` | pas exporté, mauvais chemin (NFS 4 : à partir de la racine de l'arborescence), option `mountpoint` |
| `requested NFS version ... is not supported` | les versions du serveur : `cat /proc/fs/nfsd/versions`, `/etc/nfs.conf` et `/etc/nfs.conf.d/` |
| `Read-only file system` | l'export est en `ro` pour ce client |
| `Permission denied` sur un fichier | UID et GID, *squash*, droits du répertoire ; avec Kerberos, le ticket |
| `Stale file handle` | ce qui était exporté a disparu, ou a été remplacé : démontez, puis remontez |

Une réparation est terminée quand elle est écrite dans un fichier : un `exportfs -o ...` ou un `mount` tapé à la main est oublié au démarrage
suivant.
""",
    "The commands in short": "Les commandes en bref",
    """

| to do | command |
|---|---|
| start a server for good | `systemctl enable --now nfs-server` |
| read `/etc/exports` again, see the result | `exportfs -ra`, `exportfs -s` |
| see the settings of the server | `nfsconf --dump`, `cat /proc/fs/nfsd/versions` |
| see the ports | `rpcinfo -p`, `ss -tlnp` |
| see the mounts | `findmnt -t nfs,nfs4`, `nfsstat -m` |
| check `/etc/fstab` | `findmnt --verify` |
| act as somebody else | `su - marie`, `setpriv --reuid 1500 --clear-groups COMMAND` |
| see the traffic | `tcpdump -n port 2049` |
""": """

| pour | commande |
|---|---|
| démarrer un serveur pour de bon | `systemctl enable --now nfs-server` |
| relire `/etc/exports`, voir le résultat | `exportfs -ra`, `exportfs -s` |
| voir les réglages du serveur | `nfsconf --dump`, `cat /proc/fs/nfsd/versions` |
| voir les ports | `rpcinfo -p`, `ss -tlnp` |
| voir les montages | `findmnt -t nfs,nfs4`, `nfsstat -m` |
| vérifier `/etc/fstab` | `findmnt --verify` |
| agir en tant que quelqu'un d'autre | `su - marie`, `setpriv --reuid 1500 --clear-groups COMMANDE` |
| voir le trafic | `tcpdump -n port 2049` |
""",
    "Start pc1 again as at the beginning (your work on pc1 for parts 2 and 5 and for the TLS bonus is lost).": "Recommencer avec pc1 comme au début (votre travail sur pc1 pour les parties 2 et 5 et pour le bonus TLS est perdu).",
    "Start pc2 again as at the beginning (your work on pc2 for parts 3, 5 and 6 and for the autofs bonus is lost).": "Recommencer avec pc2 comme au début (votre travail sur pc2 pour les parties 3, 5 et 6 et pour le bonus autofs est perdu).",
    "Start nas again as at the beginning, if you spoilt its files (parts 2 and 3).": "Recommencer avec nas comme au début, si vous avez abîmé ses fichiers (parties 2 et 3).",
    "Start files again as at the beginning (part 1 and the server of the TLS bonus are lost).": "Recommencer avec files comme au début (la partie 1 et le serveur du bonus TLS sont perdus).",
    "Start depot again and empty the firewall of gw (part 4 is lost).": "Recommencer avec depot comme au début et vider le pare-feu de gw (la partie 4 est perdue).",
    "Start ledger again as at the beginning (your work on ledger for part 5 and for the quota bonus is lost).": "Recommencer avec ledger comme au début (votre travail sur ledger pour la partie 5 et pour le bonus sur les quotas est perdu).",
    "Start vault again as at the beginning (your work on vault for part 6 is lost).": "Recommencer avec vault comme au début (votre travail sur vault pour la partie 6 est perdu).",
    "Start attic again as at the beginning (part 7 is lost).": "Recommencer avec attic comme au début (la partie 7 est perdue).",
    "Part 1: solution (the three exports of files).": "Partie 1 : solution (les trois exports de files).",
    "Part 2: solution (/etc/fstab of pc1, then a reboot).": "Partie 2 : solution (/etc/fstab de pc1, puis un redémarrage).",
    "Part 3: solution (the accounts of pc2; code word typed).": "Partie 3 : solution (les comptes de pc2 ; mot de code saisi).",
    "Part 4: solution (the tree and the ports of depot, the firewall of gw).": "Partie 4 : solution (l'arborescence et les ports de depot, le pare-feu de gw).",
    "Part 5: solution (sync and mountpoint on ledger, the mounts of pc1 and pc2).": "Partie 5 : solution (sync et mountpoint sur ledger, les montages de pc1 et pc2).",
    "Part 6: solution (Kerberos on vault and pc2).": "Partie 6 : solution (Kerberos sur vault et pc2).",
    "Part 7: solution (the three tickets of attic).": "Partie 7 : solution (les trois tickets d'attic).",
    "Bonus: solution (the share over TLS).": "Bonus : solution (le partage sur TLS).",
    "Bonus: solution (the home directories by autofs).": "Bonus : solution (les répertoires personnels par autofs).",
    "Bonus: solution (the quotas).": "Bonus : solution (les quotas).",
    "Reference solution: every part and every bonus, code word typed.": "Solution de référence : toutes les parties et tous les bonus, mot de code saisi.",
    "NFS: this session": "NFS : cette séance",
    """
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to do; you
work as **root**. The parts are **independent**, in any order.

| part | you work on | with |
|---|---|---|
| 1 - a server from nothing | `files` | `pc1`, `pc2` to test |
| 2 - permanent mounts | `pc1` | `nas` |
| 3 - who is who | `pc2` | `nas` |
| 4 - NFSv4 and a firewall | `depot`, `gw` | `pc1`, `pc2` to test |
| 5 - failures and locks | `ledger`, `pc1`, `pc2` | |
| 6 - Kerberos | `vault`, `pc2` | `kdc` |
| 7 - repairs | `attic` | `pc1` to test |

| network | addresses | machines |
|---|---|---|
| `office` | {office} | `pc1` {pc1}, `files` {files_o}, `nas` {nas_o}, `ledger` {ledger_o}, `attic` {attic}, `gw` {gw_o} |
| `workshop` | {workshop} | `pc2` {pc2}, `files` {files_w}, `nas` {nas_w}, `ledger` {ledger_w}, `vault` {vault}, `kdc` {kdc}, `gw` {gw_w} |
| `dmz` | {dmz} | `depot` {depot}, `gw` {gw_d} |

- Every machine knows the others by their name: `pc1`, or `pc1.{domain}` in full (`/etc/hosts`).
- Each share has a file `about.txt`, to see that you are in the right one. Mount the share `NAME` on `/mnt/NAME`.
- `nas` and `kdc` belong to somebody else: they have no terminal.
- These machines, but `gw` and `kdc`, have a kernel of their own: you may `reboot` them (about ten seconds; the terminal comes back by itself).
- The states *Start ... again* give one machine back as it was at the beginning. When it is a server, `pc1` and `pc2` unmount what they had from
  it, and mount again what their `/etc/fstab` says.

The evaluation mounts the exports from other machines of `office` and `workshop`, and reads your configuration.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez ensuite un terminal sur la machine de la partie que vous voulez
faire ; vous y travaillez en tant que **root**. Les parties sont **indépendantes**, dans l'ordre que vous voulez.

| partie | vous travaillez sur | avec |
|---|---|---|
| 1 - un serveur à partir de rien | `files` | `pc1`, `pc2` pour tester |
| 2 - des montages permanents | `pc1` | `nas` |
| 3 - qui est qui | `pc2` | `nas` |
| 4 - NFSv4 et un pare-feu | `depot`, `gw` | `pc1`, `pc2` pour tester |
| 5 - pannes et verrous | `ledger`, `pc1`, `pc2` | |
| 6 - Kerberos | `vault`, `pc2` | `kdc` |
| 7 - réparations | `attic` | `pc1` pour tester |

| réseau | adresses | machines |
|---|---|---|
| `office` | {office} | `pc1` {pc1}, `files` {files_o}, `nas` {nas_o}, `ledger` {ledger_o}, `attic` {attic}, `gw` {gw_o} |
| `workshop` | {workshop} | `pc2` {pc2}, `files` {files_w}, `nas` {nas_w}, `ledger` {ledger_w}, `vault` {vault}, `kdc` {kdc}, `gw` {gw_w} |
| `dmz` | {dmz} | `depot` {depot}, `gw` {gw_d} |

- Chaque machine connaît les autres par leur nom : `pc1`, ou `pc1.{domain}` en entier (`/etc/hosts`).
- Chaque partage contient un fichier `about.txt`, pour voir que vous êtes dans le bon. Montez le partage `NOM` sur `/mnt/NOM`.
- `nas` et `kdc` appartiennent à quelqu'un d'autre : ils n'ont pas de terminal.
- Ces machines, sauf `gw` et `kdc`, ont leur propre noyau : vous pouvez les redémarrer avec `reboot` (une dizaine de secondes ; le terminal
  revient tout seul).
- Les états *Recommencer avec ...* remettent une machine comme elle était au début. Quand c'est un serveur, `pc1` et `pc2` démontent ce qui
  venait de lui, et remontent ce que dit leur `/etc/fstab`.

L'évaluation monte les exports depuis d'autres machines d'`office` et de `workshop`, et lit votre configuration.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final` applies every part and every
bonus; `solve_part1` to `solve_part7`, `solve_bonus_tls`, `solve_bonus_autofs` and `solve_bonus_quota` do one at a time. The machines are User Mode Linux
guests (a Linux kernel that is an ordinary process of the container): *Connect* opens a terminal in the guest. The grading mounts the exports from a hidden
guest, `probe`, which has an address in `office` ({probe_o}) and one in `workshop` ({probe_w}): these show in the logs of the servers. The tickets of part 7
are drawn among five; here: {tickets}.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée avec les valeurs de ce projet. L'état `final` applique toutes les
parties et tous les bonus ; `solve_part1` à `solve_part7`, `solve_bonus_tls`, `solve_bonus_autofs` et `solve_bonus_quota` en font un à la fois. Les
machines sont des systèmes invités User Mode Linux (un noyau Linux qui est un processus ordinaire du conteneur) : *Connecter* ouvre un terminal dans
le système invité. La notation monte les exports depuis un système invité caché, `probe`, qui a une adresse dans `office` ({probe_o}) et une dans
`workshop` ({probe_w}) : elles apparaissent dans les journaux des serveurs. Les tickets de la partie 7 sont tirés au sort parmi cinq ; ici : {tickets}.
""",
    "Part 1 - A server from nothing": "Partie 1 - Un serveur à partir de rien",
    "A share for two networks": "Un partage pour deux réseaux",
    """
Sections @@ref:server@@ and @@ref:mount@@. On `files`, the package is installed, the service is off, nothing is exported. The directories exist, with their
files: do not change their permissions.

Export `/srv/{share}`:

- to the network `office`: read and write;
- to the network `workshop`: read only;
- to nobody else.

The server must start by itself at each boot. Test from `pc1` and from `pc2`.
""": """
Sections @@ref:server@@ et @@ref:mount@@. Sur `files`, le paquet est installé, le service est arrêté, rien n'est exporté. Les répertoires existent, avec
leurs fichiers : ne changez pas leurs droits.

Exportez `/srv/{share}` :

- au réseau `office` : en lecture et écriture ;
- au réseau `workshop` : en lecture seule ;
- à personne d'autre.

Le serveur doit démarrer tout seul à chaque démarrage de la machine. Testez depuis `pc1` et depuis `pc2`.
""",
    """
**Hint 1.** Section @@ref:server@@: one line of `/etc/exports`, the directory then its two clients. The addresses of the two networks are in the table of the
first question.
""": """
**Indice 1.** Section @@ref:server@@ : une ligne de `/etc/exports`, le répertoire puis ses deux clients. Les adresses des deux réseaux sont dans le
tableau de la première question.
""",
    """
**Hint 2.**

- `systemctl enable` makes a service start at boot, `--now` starts it as well.
- After each change of `/etc/exports`: `exportfs -ra`, then read `exportfs -s`. A client `<world>` or `*` there means a blank before a parenthesis.
- From `pc2`, `touch` must answer *Read-only file system*.
""": """
**Indice 2.**

- `systemctl enable` fait démarrer un service au démarrage de la machine, `--now` le démarre en plus tout de suite.
- Après chaque modification de `/etc/exports` : `exportfs -ra`, puis lisez `exportfs -s`. Un client `<world>` ou `*` dans cette liste signifie qu'il y a
  un espace avant une parenthèse.
- Depuis `pc2`, `touch` doit répondre *Read-only file system*.
""",
    """
**Hint 3.** In `/etc/exports`:

```
{line}
```

and to test from `pc1`:

```
mkdir -p /mnt/{share}
mount -t nfs files:/srv/{share} /mnt/{share}
```
""": """
**Indice 3.** Dans `/etc/exports` :

```
{line}
```

et pour tester depuis `pc1` :

```
mkdir -p /mnt/{share}
mount -t nfs files:/srv/{share} /mnt/{share}
```
""",
    """
**Solution.** In `/etc/exports`:

```
{line}
```

then

```
systemctl enable --now nfs-server
exportfs -ra
exportfs -s
```

`root_squash` is a default: a file made by root of a client belongs to `nobody`. The network may also be written with its mask.
""": """
**Solution.** Dans `/etc/exports` :

```
{line}
```

puis

```
systemctl enable --now nfs-server
exportfs -ra
exportfs -s
```

`root_squash` est une valeur par défaut : un fichier créé par root d'un client appartient à `nobody`. Le réseau peut aussi s'écrire avec son masque.
""",
    "read and write for office, root turned into nobody": "lecture et écriture pour office, root transformé en nobody",
    "read only for workshop, nobody else": "lecture seule pour workshop, personne d'autre",
    "Root on one machine only": "root sur une seule machine",
    """
Section @@ref:server@@. `/srv/{share}` belongs to root and only root may write there. It is maintained from `pc1`. Export it so that

- root of `pc1` writes there **as root**: the files made from `pc1` belong to root;
- the other machines of `office` only read;
- `workshop` cannot mount it.
""": """
Section @@ref:server@@. `/srv/{share}` appartient à root et seul root peut y écrire. Son contenu est tenu à jour depuis `pc1`. Exportez-le de sorte que

- root de `pc1` y écrive **en tant que root** : les fichiers créés depuis `pc1` appartiennent à root ;
- les autres machines d'`office` ne fassent que lire ;
- `workshop` ne puisse pas le monter.
""",
    """
**Hint 1.** The table of options of section @@ref:server@@ has one about root. A line of `/etc/exports` may name a machine **and** the network it is in.
""": """
**Indice 1.** Dans le tableau des options de la section @@ref:server@@, l'une concerne root. Une ligne de `/etc/exports` peut nommer une machine **et** le
réseau dans lequel elle se trouve.
""",
    """
**Hint 2.**

- When a machine and its network are both named, the machine wins, in any order.
- Test on `pc1`: `touch /mnt/{share}/x; ls -l /mnt/{share}/x`. *Permission denied*: root became `nobody`, and the directory is closed to it.
- With `no_root_squash` for the whole network, root of any machine there is root in your files.
""": """
**Indice 2.**

- Quand une machine et son réseau sont tous deux nommés, la machine l'emporte, quel que soit l'ordre.
- Testez sur `pc1` : `touch /mnt/{share}/x; ls -l /mnt/{share}/x`. *Permission denied* : root est devenu `nobody`, et le répertoire lui est fermé.
- Avec `no_root_squash` pour tout le réseau, root de n'importe quelle machine y est root dans vos fichiers.
""",
    """
**Hint 3.**

```
{line}
```
""": """
**Indice 3.**

```
{line}
```
""",
    """
**Solution.**

```
{line}
```

then `exportfs -ra`. `pc1` in place of the address works as well, as long as the server finds the name of that address (`/etc/hosts`).
""": """
**Solution.** Dans `/etc/exports` :

```
{line}
```

puis `exportfs -ra`. `pc1` à la place de l'adresse fonctionne aussi, tant que le serveur trouve le nom de cette adresse (`/etc/hosts`).
""",
    "root of pc1 writes as root": "root de pc1 écrit en tant que root",
    "the rest of office reads, workshop is refused": "le reste d'office lit, workshop est refusé",
    "A drop box": "Une boîte de dépôt",
    """
Sections @@ref:server@@ and @@ref:identity@@. Everybody, in `office` and in `workshop`, may leave files in `/srv/{share}`. The directory belongs to `{user}`,
an account of `files`, who sorts them: **whoever writes, root included, the file must belong to `{user}`** (user and group). Do not change the
permissions of the directory.

All this, the three shares, must be there after a reboot of `files`.
""": """
Sections @@ref:server@@ et @@ref:identity@@. Tout le monde, dans `office` et dans `workshop`, peut déposer des fichiers dans `/srv/{share}`. Le répertoire
appartient à `{user}`, un compte de `files`, qui les trie : **quel que soit l'auteur, root compris, le fichier doit appartenir à `{user}`** (utilisateur
et groupe). Ne changez pas les droits du répertoire.

Tout cela, les trois partages, doit être là après un redémarrage de `files`.
""",
    """
**Hint 1.** Two rows of the table of options: one turns every user into `nobody`, the other one chooses another account than `nobody`.
""": """
**Indice 1.** Deux lignes du tableau des options : l'une transforme tous les utilisateurs en `nobody`, l'autre choisit un autre compte que `nobody`.
""",
    """
**Hint 2.** The options take numbers: `id {user}` on `files`. `root_squash` alone only concerns root. If a test from `pc1` answers *Permission denied*, look at
the options that `exportfs -s` shows for this share.
""": """
**Indice 2.** Les options prennent des numéros : `id {user}` sur `files`. `root_squash` seul ne concerne que root. Si un test depuis `pc1` répond
*Permission denied*, regardez les options que `exportfs -s` montre pour ce partage.
""",
    """
**Hint 3.** Each of the two networks has the options

```
rw,all_squash,anonuid={number},anongid={number},no_subtree_check
```
""": """
**Indice 3.** Chacun des deux réseaux a les options

```
rw,all_squash,anonuid={number},anongid={number},no_subtree_check
```
""",
    """
**Solution.** `id {user}` gives {number} for both numbers:

```
{line}
```

then `exportfs -ra`. The two points *at boot* need the three shares, the service enabled, and `/etc/exports` equal to what is exported.
""": """
**Solution.** `id {user}` donne {number} pour les deux numéros :

```
{line}
```

puis `exportfs -ra`. Les deux points *à chaque démarrage* demandent les trois partages, le service activé, et un `/etc/exports` identique à ce qui est
exporté.
""",
    "every file of the drop box belongs to the same account": "chaque fichier de la boîte de dépôt appartient au même compte",
    "the three shares are exported at each boot": "les trois partages sont exportés à chaque démarrage",
    "Part 2 - Permanent mounts": "Partie 2 - Des montages permanents",
    "An old application": "Une vieille application",
    """
Section @@ref:mount@@. `nas` exports `/srv/{share}` to `office`, read and write. An application of `pc1` reads it, and only knows NFS 3. On `pc1`, mount it on
`/mnt/{share}`, **in version 3 and read only**, now and at each boot.
""": """
Section @@ref:mount@@. `nas` exporte `/srv/{share}` à `office`, en lecture et écriture. Une application de `pc1` le lit, et ne connaît que NFS 3. Sur `pc1`,
montez-le sur `/mnt/{share}`, **en version 3 et en lecture seule**, maintenant et à chaque démarrage.
""",
    """
**Hint 1.** One line of `/etc/fstab`: section @@ref:mount@@ has an example and the table of options.
""": """
**Indice 1.** Une ligne de `/etc/fstab` : la section @@ref:mount@@ en donne un exemple, et le tableau des options.
""",
    """
**Hint 2.**

- Six fields: the source `server:/path`, the directory (to make first), the type `nfs`, the options without a blank, two zeros.
- After a change: `systemctl daemon-reload`, then `mount /mnt/{share}`. `findmnt --verify` finds typing mistakes.
- The options of a mount already there do not change with the file: `umount`, then `mount`.
""": """
**Indice 2.**

- Six champs : la source `server:/chemin`, le répertoire (à créer d'abord), le type `nfs`, les options sans espace, deux zéros.
- Après une modification : `systemctl daemon-reload`, puis `mount /mnt/{share}`. `findmnt --verify` trouve les fautes de frappe.
- Les options d'un montage déjà en place ne changent pas avec le fichier : `umount`, puis `mount`.
""",
    """
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
mount /mnt/{share}
```
""": """
**Solution.** Sur `pc1` :

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
mount /mnt/{share}
```
""",
    "NFS 3, read only, in /etc/fstab and mounted": "NFS 3, en lecture seule, dans /etc/fstab et monté",
    "On demand": "À la demande",
    """
Section @@ref:mount@@. `pc1` must start even when `nas` is off. Mount `/srv/{share}` of `nas` on `/mnt/{share}`:

- in version **4.2**, with **{nconnect} connections** to the server;
- **on demand**: mounted when somebody goes into the directory, unmounted after **{idle} seconds** without use;
- set in `/etc/fstab`, for each boot, and working now.
""": """
Section @@ref:mount@@. `pc1` doit démarrer même quand `nas` est éteint. Montez `/srv/{share}` de `nas` sur `/mnt/{share}` :

- en version **4.2**, avec **{nconnect} connexions** au serveur ;
- **à la demande** : monté quand quelqu'un entre dans le répertoire, démonté après **{idle} secondes** sans utilisation ;
- réglé dans `/etc/fstab`, pour chaque démarrage, et qui fonctionne dès maintenant.
""",
    """
**Hint 1.** Three options of the table of section @@ref:mount@@; two of them are for systemd, which makes the mount.
""": """
**Indice 1.** Trois options du tableau de la section @@ref:mount@@ ; deux d'entre elles s'adressent à systemd, qui fait le montage.
""",
    """
**Hint 2.**

- `systemctl daemon-reload` reads the new line, `systemctl start mnt-{share}.automount` starts the watch. Then `ls /mnt/{share}` mounts.
- `findmnt /mnt/{share}` shows a line `autofs` (the watch), and one `nfs4` while the share is used.
- `nconnect` missing in `findmnt`, though it is in the file: another share of `nas` was already mounted in the same version. Unmount all those of `nas`, or
  reboot.
""": """
**Indice 2.**

- `systemctl daemon-reload` lit la nouvelle ligne, `systemctl start mnt-{share}.automount` démarre la surveillance. Ensuite `ls /mnt/{share}` monte le
  partage.
- `findmnt /mnt/{share}` montre une ligne `autofs` (la surveillance), et une ligne `nfs4` tant que le partage est utilisé.
- `nconnect` manque dans `findmnt`, alors qu'il est dans le fichier : un autre partage de `nas` était déjà monté dans la même version. Démontez tous
  ceux de `nas`, ou redémarrez.
""",
    """
**Hint 3.** The options:

```
{options}
```
""": """
**Indice 3.** Les options :

```
{options}
```
""",
    """
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
systemctl start mnt-{share}.automount
ls /mnt/{share}
```

`nconnect` is read in `/etc/fstab`: the first mount of a server decides of it for all.
""": """
**Solution.** Sur `pc1` :

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
systemctl start mnt-{share}.automount
ls /mnt/{share}
```

`nconnect` est lu dans `/etc/fstab` : le premier montage d'un serveur en décide pour tous les autres.
""",
    "NFS 4.2 on demand, with its delay and its connections": "NFS 4.2 à la demande, avec son délai et ses connexions",
    "Mounted by a user, and after a reboot": "Monté par un utilisateur, et après un redémarrage",
    """
Section @@ref:mount@@.

1. `/srv/{share}` of `nas` is seldom used. It must **not** be mounted at boot, but `{user}`, an ordinary user of `pc1`, must be able to mount it on
   `/mnt/{share}` and to unmount it, by `mount /mnt/{share}` and `umount /mnt/{share}`.
2. Then `reboot` `pc1`, and check that the shares of the two questions before are there without any command.
""": """
Section @@ref:mount@@.

1. `/srv/{share}` de `nas` sert rarement. Il ne doit **pas** être monté au démarrage, mais `{user}`, un utilisateur ordinaire de `pc1`, doit pouvoir le
   monter sur `/mnt/{share}` et le démonter, avec `mount /mnt/{share}` et `umount /mnt/{share}`.
2. Redémarrez ensuite `pc1` avec `reboot`, et vérifiez que les partages des deux questions précédentes sont là sans aucune commande.
""",
    """
**Hint 1.** Two more options of the table of section @@ref:mount@@. An ordinary user may only mount what `/etc/fstab` allows.
""": """
**Indice 1.** Deux autres options du tableau de la section @@ref:mount@@. Un utilisateur ordinaire ne peut monter que ce que `/etc/fstab` permet.
""",
    """
**Hint 2.** To try: `su - {user}`, then `mount /mnt/{share}`, `ls /mnt/{share}`, `umount /mnt/{share}`. *only root can do that*: the option is missing. After
the reboot, `findmnt -t nfs,nfs4,autofs` shows the share in version 3 and the watch, not this one.
""": """
**Indice 2.** Pour essayer : `su - {user}`, puis `mount /mnt/{share}`, `ls /mnt/{share}`, `umount /mnt/{share}`. *only root can do that* : l'option
manque. Après le redémarrage, `findmnt -t nfs,nfs4,autofs` montre le partage en version 3 et la surveillance, mais pas celui-ci.
""",
    """
**Solution.**

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
reboot
```

`users` in place of `user` is accepted (any user may then unmount). The evaluation compares the identifier of the boot
(`/proc/sys/kernel/random/boot_id`) with that of the beginning.
""": """
**Solution.** Sur `pc1` :

```
mkdir -p /mnt/{share}
echo '{line}' >> /etc/fstab
systemctl daemon-reload
reboot
```

`users` à la place de `user` est accepté (n'importe quel utilisateur peut alors démonter). L'évaluation compare l'identifiant du démarrage
(`/proc/sys/kernel/random/boot_id`) avec celui du début.
""",
    "a user mounts it, not the boot": "monté par un utilisateur, pas au démarrage",
    "the two shares are there after a reboot": "les deux partages sont là après un redémarrage",
    "Part 3 - Who is who": "Partie 3 - Qui est qui",
    "The wrong person": "La mauvaise personne",
    """
Section @@ref:identity@@. `pc2` mounts `/srv/{studio}` of `nas` on `{top}`. There, `{moved}` and `{joined}` each have a directory, and the group `{team}` has one
that its members share. The numbers of `nas` are the right ones.

`{moved}` cannot open the directory `{moved}` of the share, but can open that of `{joined}`. On `pc2`:

1. find the UID and the GID that `{moved}` should have (they are equal), and set them;
2. **every** file of `pc2` that belonged to `{moved}` must still do, user **and** group: those of the home directory, and those elsewhere;
3. the group `{team}` has the wrong GID as well: repair it.
""": """
Section @@ref:identity@@. `pc2` monte `/srv/{studio}` de `nas` sur `{top}`. `{moved}` et `{joined}` y ont chacun un répertoire, et le groupe `{team}` en a un
que ses membres partagent. Les bons numéros sont ceux de `nas`.

`{moved}` ne peut pas ouvrir le répertoire `{moved}` du partage, mais peut ouvrir celui de `{joined}`. Sur `pc2` :

1. trouvez l'UID et le GID que `{moved}` devrait avoir (ils sont égaux), et donnez-les à ce compte ;
2. **tous** les fichiers de `pc2` qui appartenaient à `{moved}` doivent toujours lui appartenir, utilisateur **et** groupe : ceux du répertoire
   personnel, et ceux qui sont ailleurs ;
3. le groupe `{team}` a lui aussi un mauvais GID : corrigez-le.
""",
    """
**Hint 1.** Compare `ls -ln {top}` with `id {moved}` and `getent group {team}`. The commands that change numbers are in section @@ref:identity@@.
""": """
**Indice 1.** Comparez `ls -ln {top}` avec `id {moved}` et `getent group {team}`. Les commandes qui changent les numéros sont dans la section
@@ref:identity@@.
""",
    """
**Hint 2.**

- `usermod: user {moved} is currently used by process ...`: a terminal is still open under that account, `exit`.
- `groupmod` first, then `usermod -u`.
- `usermod` changes the UID of the files of the home directory, and nothing else. `find / -xdev -uid OLD` and `find / -xdev -gid OLD` list the others. Do it **before** anybody
  gets the old number.
""": """
**Indice 2.**

- `usermod: user {moved} is currently used by process ...` : un terminal est encore ouvert sous ce compte, `exit`.
- `groupmod` d'abord, puis `usermod -u`.
- `usermod` change l'UID des fichiers du répertoire personnel, et rien d'autre. `find / -xdev -uid ANCIEN` et `find / -xdev -gid ANCIEN` donnent la liste
  des autres. Faites-le **avant** que quelqu'un ne reçoive l'ancien numéro.
""",
    """
**Hint 3.**

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```
""": """
**Indice 3.**

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```
""",
    """
**Solution.** `ls -ln {top}` shows {right} for `{moved}`, {wrong} for `{joined}` and the group {gid} for `{team}`; on `pc2`, `{moved}` has {wrong}.

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```

The file outside the home directory is `/var/lib/{studio}/{moved}.db`.
""": """
**Solution.** `ls -ln {top}` montre {right} pour `{moved}`, {wrong} pour `{joined}` et le groupe {gid} pour `{team}` ; sur `pc2`, `{moved}` a {wrong}.

```
groupmod -g {right} {moved}
usermod -u {right} {moved}
find / -xdev -uid {wrong} -exec chown {moved} {{}} +
find / -xdev -gid {wrong} -exec chgrp {moved} {{}} +
groupmod -g {gid} {team}
```

Le fichier situé hors du répertoire personnel est `/var/lib/{studio}/{moved}.db`.
""",
    "the right numbers, and every file still with its owner": "les bons numéros, et chaque fichier toujours à son propriétaire",
    "the right GID for the group, its member still in it": "le bon GID pour le groupe, son membre toujours dedans",
    "A missing account": "Un compte manquant",
    """
Section @@ref:identity@@. `{joined}` also works on `pc2`, but has no account there. Make it, with a home directory, so that `{joined}` is at home in
`{top}/{joined}` and writes in the directory `{team}` of the share.
""": """
Section @@ref:identity@@. `{joined}` travaille aussi sur `pc2`, mais n'y a pas de compte. Créez-le, avec un répertoire personnel, de sorte que `{joined}`
dispose de `{top}/{joined}` et puisse écrire dans le répertoire `{team}` du partage.
""",
    """
**Hint 1.** `useradd` chooses the next free number unless it is told. `ls -ln {top}` tells which one.
""": """
**Indice 1.** `useradd` prend le premier numéro libre si on ne lui en donne pas. `ls -ln {top}` dit lequel il faut.
""",
    """
**Hint 2.**

- `UID ... is not unique`: somebody on `pc2` has that number, see the question before.
- `groupadd -g`, then `useradd -m -u ... -g ... -G ...`; `-G` for the group that is shared.
- To try: `su - {joined}`, then `touch` in the directory of the group.
""": """
**Indice 2.**

- `UID ... is not unique` : quelqu'un a déjà ce numéro sur `pc2`, voyez la question précédente.
- `groupadd -g`, puis `useradd -m -u ... -g ... -G ...` ; `-G` pour le groupe commun.
- Pour essayer : `su - {joined}`, puis `touch` dans le répertoire du groupe.
""",
    """
**Hint 3.**

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```
""": """
**Indice 3.**

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```
""",
    """
**Solution.** Once {number} is free (the question before):

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```

The evaluation writes a file in the shared directory as `{joined}`: the GID of `{team}` must be right as well.
""": """
**Solution.** Une fois {number} libéré (la question précédente) :

```
groupadd -g {number} {joined}
useradd -m -s /bin/bash -u {number} -g {number} -G {team} {joined}
```

L'évaluation écrit un fichier dans le répertoire commun en tant que `{joined}` : le GID de `{team}` doit être juste lui aussi.
""",
    "the account made, at home on the share": "le compte créé, chez lui sur le partage",
    "What root cannot read": "Ce que root ne peut pas lire",
    """
Section @@ref:identity@@. `{top}/direction/code.txt` holds a code word. root of `pc2` is refused, and nobody has an account for its owner here. Read it all the
same, from `pc2`, without anything on `nas`.

This is why `sec=sys` trusts the administrators of the clients; part 6 does better.
""": """
Section @@ref:identity@@. `{top}/direction/code.txt` contient un mot de code. root de `pc2` se le voit refuser, et personne ici n'a de compte qui corresponde
à son propriétaire. Lisez-le quand même, depuis `pc2`, sans rien faire sur `nas`.

C'est la raison pour laquelle `sec=sys` suppose que l'on fait confiance aux administrateurs des clients ; la partie 6 fait mieux.
""",
    """
**Hint 1.** `ls -ln {top}` shows the owner of `direction`. What does the server know of the person who asks (section @@ref:identity@@)?
""": """
**Indice 1.** `ls -ln {top}` montre le propriétaire de `direction`. Que sait le serveur de la personne qui demande (section @@ref:identity@@) ?
""",
    """
**Hint 2.** root of `pc2` may become any number: with an account made for the occasion, or with `setpriv` (section @@ref:summary@@), which needs none.
""": """
**Indice 2.** root de `pc2` peut prendre n'importe quel numéro : avec un compte créé pour l'occasion, ou avec `setpriv` (section @@ref:summary@@), qui n'en a
pas besoin.
""",
    """
**Hint 3.**

```
setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt
```
""": """
**Indice 3.**

```
setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt
```
""",
    """
**Solution.** `setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt`, or `useradd -u {number} x` then `su x -c 'cat ...'`. The code word is
`{word}`.
""": """
**Solution.** `setpriv --reuid {number} --clear-groups cat {top}/direction/code.txt`, ou `useradd -u {number} x` puis `su x -c 'cat ...'`. Le mot de code est
`{word}`.
""",
    """
Code word: @@{code:.*}@@
""": """
Mot de code : @@{code:.*}@@
""",
    "the code word": "le mot de code",
    "Part 4 - NFSv4 and a firewall": "Partie 4 - NFSv4 et un pare-feu",
    "One tree for the clients": "Une seule arborescence pour les clients",
    """
Section @@ref:v4@@. On `depot`, two directories are to be shared, read only, with `office` and `workshop`: `/data/{a}` and `/opt/{b}`. The clients of NFS 4 must
see them **side by side at the root**: `depot:/{a}` and `depot:/{b}`, without knowing where they really are.

Build that tree under `{tree}` (empty), without copying nor moving the files, and export it. All of it must come back at each boot.
""": """
Section @@ref:v4@@. Sur `depot`, deux répertoires sont à partager, en lecture seule, avec `office` et `workshop` : `/data/{a}` et `/opt/{b}`. Les clients
NFS 4 doivent les voir **côte à côte à la racine** : `depot:/{a}` et `depot:/{b}`, sans savoir où ils se trouvent vraiment.

Construisez cette arborescence sous `{tree}` (vide), sans copier ni déplacer les fichiers, et exportez-la. Le tout doit revenir à chaque démarrage.
""",
    """
**Hint 1.** Section @@ref:v4@@: a bind mount per directory, an export per directory, and one more export for the root of the tree.
""": """
**Indice 1.** Section @@ref:v4@@ : un montage lié par répertoire, un export par répertoire, et un export de plus pour la racine de l'arborescence.
""",
    """
**Hint 2.**

- Three lines in `/etc/exports`, two in `/etc/fstab`; `mount -a` mounts what `/etc/fstab` says, `exportfs -ra` after it.
- From `pc1` or `pc2`: `mount -t nfs depot:/ /mnt`, then `ls /mnt /mnt/{a}`. An empty `{a}`: its own export is missing, or the bind mount came after.
- *No such file or directory* for `depot:/{a}`: no export has `fsid=0`.
""": """
**Indice 2.**

- Trois lignes dans `/etc/exports`, deux dans `/etc/fstab` ; `mount -a` monte ce que dit `/etc/fstab`, `exportfs -ra` ensuite.
- Depuis `pc1` ou `pc2` : `mount -t nfs depot:/ /mnt`, puis `ls /mnt /mnt/{a}`. Si `{a}` est vide : son propre export manque, ou le montage lié est venu
  après.
- *No such file or directory* pour `depot:/{a}` : aucun export n'a `fsid=0`.
""",
    """
**Hint 3.** In `/etc/fstab`, and the same for `{b}`:

```
/data/{a} {tree}/{a} none bind 0 0
```

In `/etc/exports`, and the same as the second line for `{b}`:

```
{root}
{first}
```
""": """
**Indice 3.** Dans `/etc/fstab`, et de même pour `{b}` :

```
/data/{a} {tree}/{a} none bind 0 0
```

Dans `/etc/exports`, et une ligne comme la seconde pour `{b}` :

```
{root}
{first}
```
""",
    """
**Solution.**

```
mkdir -p {tree}/{a} {tree}/{b}
echo '/data/{a} {tree}/{a} none bind 0 0' >> /etc/fstab
echo '/opt/{b} {tree}/{b} none bind 0 0' >> /etc/fstab
systemctl daemon-reload
mount -a
```

`/etc/exports`:

```
{exports}
```

then `systemctl enable --now nfs-server` and `exportfs -ra`.
""": """
**Solution.** Sur `depot` :

```
mkdir -p {tree}/{a} {tree}/{b}
echo '/data/{a} {tree}/{a} none bind 0 0' >> /etc/fstab
echo '/opt/{b} {tree}/{b} none bind 0 0' >> /etc/fstab
systemctl daemon-reload
mount -a
```

`/etc/exports` :

```
{exports}
```

puis `systemctl enable --now nfs-server` et `exportfs -ra`.
""",
    "both directories at the root of the tree, in NFS 4": "les deux répertoires à la racine de l'arborescence, en NFS 4",
    "the tree comes back at each boot": "l'arborescence revient à chaque démarrage",
    "Ports that stay": "Des ports qui ne changent pas",
    """
Section @@ref:firewall@@. Old clients of `office` use NFS 3, through a firewall. Give the services of `depot` these ports, for good:

| service | port |
|---|---|
| `rpc.mountd` | {mountd} |
| `rpc.statd` | {statd} |
| `lockd` | {lockd}, TCP and UDP |
""": """
Section @@ref:firewall@@. De vieux clients d'`office` utilisent NFS 3, à travers un pare-feu. Donnez ces ports aux services de `depot`, pour de bon :

| service | port |
|---|---|
| `rpc.mountd` | {mountd} |
| `rpc.statd` | {statd} |
| `lockd` | {lockd}, TCP et UDP |
""",
    """
**Hint 1.** Section @@ref:firewall@@ has the three sections of the configuration file, with other numbers.
""": """
**Indice 1.** La section @@ref:firewall@@ donne les trois sections du fichier de configuration, avec d'autres numéros.
""",
    """
**Hint 2.** `rpcinfo -p` must show the ports, but `lockd` only once `nfs-server` runs. Two services have to be restarted: `rpc.statd` does not belong to
`nfs-server`. `lockd` has two keys, one for TCP and one for UDP.
""": """
**Indice 2.** `rpcinfo -p` doit montrer les ports, mais `lockd` seulement quand `nfs-server` tourne. Il faut redémarrer deux services : `rpc.statd` ne fait
pas partie de `nfs-server`. `lockd` a deux clés, une pour TCP et une pour UDP.
""",
    """
**Hint 3.** In `/etc/nfs.conf.d/ports.conf`:

```
{conf}```

then `systemctl restart rpc-statd nfs-server`.
""": """
**Indice 3.** Dans `/etc/nfs.conf.d/ports.conf` :

```
{conf}```

puis `systemctl restart rpc-statd nfs-server`.
""",
    """
**Solution.** `/etc/nfs.conf.d/ports.conf` (or the same sections of `/etc/nfs.conf`):

```
{conf}```

then `systemctl restart rpc-statd nfs-server` and `rpcinfo -p`.
""": """
**Solution.** `/etc/nfs.conf.d/ports.conf` (ou les mêmes sections de `/etc/nfs.conf`) :

```
{conf}```

puis `systemctl restart rpc-statd nfs-server` et `rpcinfo -p`.
""",
    "the three services on their ports, for good": "les trois services sur leurs ports, pour de bon",
    "The firewall": "Le pare-feu",
    """
Section @@ref:firewall@@. `gw` is the only way to `depot`, and forwards everything. With nftables, on `gw`, let through to `depot` ({depot}):

- from `office`: what NFS 3 and NFS 4 need, that is `rpcbind`, NFS and the three services with the ports of the question before;
- from `workshop`: NFS 4 only, **one port**;
- nothing else, neither ssh nor `ping`; the answers, of course, go back.

`gw` is an ordinary machine without a kernel of its own: the rules need not survive a restart.
""": """
Section @@ref:firewall@@. `gw` est le seul chemin vers `depot`, et laisse tout passer. Avec nftables, sur `gw`, laissez passer vers `depot` ({depot}) :

- depuis `office` : ce dont NFS 3 et NFS 4 ont besoin, c'est-à-dire `rpcbind`, NFS et les trois services avec les ports de la question précédente ;
- depuis `workshop` : NFS 4 seulement, **un seul port** ;
- rien d'autre, ni ssh ni `ping` ; les réponses, bien sûr, repassent.

`gw` est une machine ordinaire, sans noyau à elle : les règles n'ont pas à survivre à un redémarrage.
""",
    """
**Hint 1.** Packets that go through a router: the chain `forward`. The example of section @@ref:firewall@@ needs other networks and ports, and one rule more.
""": """
**Indice 1.** Des paquets qui traversent un routeur : la chaîne `forward`. L'exemple de la section @@ref:firewall@@ est à reprendre avec d'autres réseaux et
d'autres ports, et une règle de plus.
""",
    """
**Hint 2.**

- Load the file as often as you like: with `flush ruleset` as its first line, it replaces the rules before.
- From `pc2`, `mount -t nfs depot:/{a} /mnt` must work at once, `mount -o vers=3 ...` must wait for nothing (Ctrl-C).
- From `pc1`, with `vers=3`: if it waits, `nft list ruleset` and `rpcinfo -p` side by side. UDP is not required (`mount` tries TCP next, some seconds
  later), but usual for `rpcbind`, `mountd`, `statd` and `lockd`.
""": """
**Indice 2.**

- Chargez le fichier aussi souvent que vous voulez : avec `flush ruleset` en première ligne, il remplace les règles précédentes.
- Depuis `pc2`, `mount -t nfs depot:/{a} /mnt` doit fonctionner tout de suite, `mount -o vers=3 ...` doit attendre en vain (Ctrl-C).
- Depuis `pc1`, avec `vers=3` : si la commande attend, mettez `nft list ruleset` et `rpcinfo -p` côte à côte. UDP n'est pas exigé (`mount` essaie TCP
  ensuite, quelques secondes plus tard), mais habituel pour `rpcbind`, `mountd`, `statd` et `lockd`.
""",
    """
**Hint 3.** The rules of the chain, after its `policy drop`:

```
{rules}
```
""": """
**Indice 3.** Les règles de la chaîne, après sa `policy drop` :

```
{rules}
```
""",
    """
**Solution.** `/etc/nftables.conf` on `gw`, then `nft -f /etc/nftables.conf`:

```
{rules}```

The evaluation tries the ports of both sides, then mounts: NFS 3 and 4 from `office`, NFS 4 from `workshop`. The points of `office` need the first question
(something to mount); those of `workshop` do not.
""": """
**Solution.** `/etc/nftables.conf` sur `gw`, puis `nft -f /etc/nftables.conf` :

```
{rules}```

L'évaluation essaie les ports des deux côtés, puis monte : en NFS 3 et 4 depuis `office`, en NFS 4 depuis `workshop`. Les points d'`office` demandent la
première question (il faut quelque chose à monter) ; pas ceux de `workshop`.
""",
    "office: NFS 3 goes through, ssh does not": "office : NFS 3 passe, ssh ne passe pas",
    "workshop: port 2049 alone": "workshop : le port 2049 seul",
    "Part 5 - Failures and locks": "Partie 5 - Pannes et verrous",
    "A power cut": "Une coupure de courant",
    """
Section @@ref:failures@@. `ledger` exports `{books}`, a disk of its own, to `office` and `workshop`. `pc2` has mounted it on `{place}`.

**See the fault first.** On `ledger`, type

```
power-cut {books}/test1
```

It puts on the disk what `ledger` has written so far (your changes are safe), waits for that file, then cuts the power of the machine, for real. On `pc2`:

```
seq 1000 > {place}/test1; sync; echo "status $?"
```

`pc2` was told that all is well. Once `ledger` is back (some ten seconds), look for `test1` there: `ls -l {books}`.

**Then repair**, in `/etc/exports` of `ledger`:

1. the server must answer only once the data is on the disk. Play the scene again with `test2`;
2. the day the disk does not come up, `{books}` must **not be exported at all**, rather than the empty directory under it.

Both networks still read and write.
""": """
Section @@ref:failures@@. `ledger` exporte `{books}`, un disque à part, à `office` et à `workshop`. `pc2` l'a monté sur `{place}`.

**Voyez d'abord la panne.** Sur `ledger`, tapez

```
power-cut {books}/test1
```

La commande met sur le disque ce que `ledger` a écrit jusque-là (vos modifications sont à l'abri), attend ce fichier, puis coupe l'alimentation de la
machine, pour de vrai. Sur `pc2` :

```
seq 1000 > {place}/test1; sync; echo "status $?"
```

`pc2` a reçu l'assurance que tout va bien. Quand `ledger` est revenu (une dizaine de secondes), cherchez-y `test1` : `ls -l {books}`.

**Réparez ensuite**, dans `/etc/exports` de `ledger` :

1. le serveur ne doit répondre qu'une fois les données sur le disque. Rejouez la scène avec `test2` ;
2. le jour où le disque n'est pas là au démarrage, `{books}` ne doit **pas être exporté du tout**, plutôt que le répertoire vide qui est dessous.

Les deux réseaux lisent et écrivent toujours.
""",
    """
**Hint 1.** Two options, one per point: section @@ref:failures@@ explains both. `exportfs -s` shows those in use.
""": """
**Indice 1.** Deux options, une par point : la section @@ref:failures@@ explique les deux. `exportfs -s` montre celles qui sont en vigueur.
""",
    """
**Hint 2.** The options are given **per client**: both networks need them. `exportfs -ra` after the change. To see the second one work: `systemctl stop nfs-server;
umount {books}; systemctl start nfs-server`, then try a new mount from `pc1`; `mount {books}` and `exportfs -ra` to end.
""": """
**Indice 2.** Les options se donnent **par client** : les deux réseaux en ont besoin. `exportfs -ra` après la modification. Pour voir la seconde à l'œuvre :
`systemctl stop nfs-server; umount {books}; systemctl start nfs-server`, puis essayez un nouveau montage depuis `pc1` ; `mount {books}` et
`exportfs -ra` pour finir.
""",
    """
**Hint 3.** For each network:

```
(rw,sync,mountpoint,no_subtree_check)
```
""": """
**Indice 3.** Pour chaque réseau :

```
(rw,sync,mountpoint,no_subtree_check)
```
""",
    """
**Solution.**

```
{line}
```

then `exportfs -ra`. `sync` is the default: to take `async` away is enough. With `async`, `test1` is missing or empty after the cut.
""": """
**Solution.** Dans `/etc/exports` de `ledger` :

```
{line}
```

puis `exportfs -ra`. `sync` est la valeur par défaut : il suffit d'enlever `async`. Avec `async`, `test1` manque ou est vide après la coupure.
""",
    "the data is on the disk before the answer": "les données sont sur le disque avant la réponse",
    "not exported without its disk": "pas exporté sans son disque",
    "A client that does not wait for ever": "Un client qui n'attend pas indéfiniment",
    """
Section @@ref:failures@@. On `pc1`, a program reads `{books}` of `ledger` every minute to draw a chart. When `ledger` is down, it must get an error rather than be
blocked, and each request must be given up after **{patience} seconds** exactly.

Mount the share on `{place}`, in **NFS 3**, with the options for that, now and at each boot.
""": """
Section @@ref:failures@@. Sur `pc1`, un programme lit `{books}` de `ledger` toutes les minutes pour tracer un graphique. Quand `ledger` est en panne, il doit
recevoir une erreur plutôt que rester bloqué, et chaque requête doit être abandonnée après **{patience} secondes** exactement.

Montez le partage sur `{place}`, en **NFS 3**, avec les options qu'il faut pour cela, maintenant et à chaque démarrage.
""",
    """
**Hint 1.** One word and two numbers: section @@ref:failures@@ gives the formula. Several pairs of numbers are right.
""": """
**Indice 1.** Un mot et deux nombres : la section @@ref:failures@@ donne la formule. Plusieurs couples de nombres sont justes.
""",
    """
**Hint 2.**

- `timeo` is in tenths of a second.
- `findmnt {place}` shows the values in use: they do not change without `umount`.
- To see it: `systemctl poweroff` on `ledger` (a new terminal, or an evaluation, starts it again), then `time cat {place}/about.txt` on `pc1`. `ls` takes longer: it makes
  several requests.
""": """
**Indice 2.**

- `timeo` est en dixièmes de seconde.
- `findmnt {place}` montre les valeurs en vigueur : elles ne changent pas sans `umount`.
- Pour le voir : `systemctl poweroff` sur `ledger` (un nouveau terminal, ou une évaluation, le redémarre), puis `time cat {place}/about.txt` sur `pc1`. `ls`
  prend plus de temps : il fait plusieurs requêtes.
""",
    """
**Hint 3.** With `retrans={retrans}`, a request is sent {tries} times: `timeo` = {patience} x 10 / {tries}.
""": """
**Indice 3.** Avec `retrans={retrans}`, une requête est envoyée {tries} fois : `timeo` = {patience} x 10 / {tries}.
""",
    """
**Solution.** For instance

```
ledger:{books} {place} nfs {options} 0 0
```

in `/etc/fstab`, then `systemctl daemon-reload` and `mount {place}`. Any pair with `timeo` x (`retrans` + 1) = {tenths} is accepted.
""": """
**Solution.** Par exemple

```
ledger:{books} {place} nfs {options} 0 0
```

dans `/etc/fstab`, puis `systemctl daemon-reload` et `mount {place}`. Tout couple tel que `timeo` x (`retrans` + 1) = {tenths} est accepté.
""",
    "an error after the delay asked for": "une erreur après le délai demandé",
    "Entries that disappear": "Des écritures qui disparaissent",
    """
Section @@ref:failures@@. `add-entries FILE N` adds 1 to the number in FILE, N times, each time under a lock. Run it **at the same time** on `pc1` (mount the
share if you have not) and on `pc2`:

```
add-entries {place}/count 200
```

The file should say 400 in the end. It does not. The program is right (read it: `/usr/local/bin/add-entries`), and so is `ledger`. Find what is wrong on `pc2`, and
repair it, now and for each boot. Remove `count` before trying again.
""": """
Section @@ref:failures@@. `add-entries FICHIER N` ajoute 1 au nombre contenu dans FICHIER, N fois, chaque fois sous un verrou. Lancez-le **en même temps** sur
`pc1` (montez le partage si ce n'est pas fait) et sur `pc2` :

```
add-entries {place}/count 200
```

Le fichier devrait dire 400 à la fin. Ce n'est pas le cas. Le programme est juste (lisez-le : `/usr/local/bin/add-entries`), et `ledger` aussi. Trouvez ce
qui ne va pas sur `pc2`, et réparez-le, maintenant et pour chaque démarrage. Supprimez `count` avant de recommencer.
""",
    """
**Hint 1.** A lock that only one machine sees is no lock: last lines of section @@ref:failures@@. How did `pc2` mount the share?
""": """
**Indice 1.** Un verrou qu'une seule machine voit n'est pas un verrou : dernières lignes de la section @@ref:failures@@. Comment `pc2` a-t-il monté le
partage ?
""",
    """
**Hint 2.**

- `findmnt {place}` shows an option about locks, `/etc/fstab` too.
- `umount` first, or the mount keeps its options.
- After a restart of `ledger`, `add-entries` may wait for a minute before the first entry: the grace period.
""": """
**Indice 2.**

- `findmnt {place}` montre une option qui concerne les verrous, `/etc/fstab` aussi.
- `umount` d'abord, sinon le montage garde ses options.
- Après un redémarrage de `ledger`, `add-entries` peut attendre une minute avant la première écriture : le délai de grâce.
""",
    """
**Hint 3.** In `/etc/fstab` of `pc2`, without `nolock`:

```
ledger:{books} {place} nfs vers=3 0 0
```
""": """
**Indice 3.** Dans `/etc/fstab` de `pc2`, sans `nolock` :

```
ledger:{books} {place} nfs vers=3 0 0
```
""",
    """
**Solution.** `pc2` mounts with `nolock`: its locks stay on `pc2`. In `/etc/fstab`, take `nolock` away (or go to version 4.2, which has no such option), then

```
umount {place}
systemctl daemon-reload
mount {place}
```
""": """
**Solution.** `pc2` monte avec `nolock` : ses verrous restent sur `pc2`. Dans `/etc/fstab`, enlevez `nolock` (ou passez à la version 4.2, qui n'a pas cette
option), puis

```
umount {place}
systemctl daemon-reload
mount {place}
```
""",
    "the locks of pc2 reach the server": "les verrous de pc2 atteignent le serveur",
    "Part 6 - Kerberos": "Partie 6 - Kerberos",
    "A server that asks for a proof": "Un serveur qui demande une preuve",
    """
Section @@ref:kerberos@@. `kdc` runs the realm `{realm}`; `/etc/krb5.conf` is ready on `vault` and on `pc2`.

| principal | password |
|---|---|
| `admin/admin` | `{admin}` |
| `{holder}` | `{holder_password}` |
| `{snoop}` | `{snoop_password}` |

On `vault`, export `{secret}` to `workshop`, read and write, **with Kerberos and encryption only**. In it, `{holder}` has a directory closed to the others. A client that
comes with `sec=sys` must be refused.
""": """
Section @@ref:kerberos@@. `kdc` tient le royaume `{realm}` ; `/etc/krb5.conf` est prêt sur `vault` et sur `pc2`.

| principal | mot de passe |
|---|---|
| `admin/admin` | `{admin}` |
| `{holder}` | `{holder_password}` |
| `{snoop}` | `{snoop_password}` |

Sur `vault`, exportez `{secret}` à `workshop`, en lecture et écriture, **avec Kerberos et chiffrement uniquement**. `{holder}` y a un répertoire fermé aux
autres. Un client qui se présente avec `sec=sys` doit être refusé.
""",
    """
**Hint 1.** Two things, in this order: the key of the server, in its keytab, then the export. Section @@ref:kerberos@@ has the commands, and the word for `sec=` that
encrypts.
""": """
**Indice 1.** Deux choses, dans cet ordre : la clé du serveur, dans son keytab, puis l'export. La section @@ref:kerberos@@ donne les commandes, et la valeur de
`sec=` qui chiffre.
""",
    """
**Hint 2.**

- The principal is `nfs/` followed by the **full** name: `hostname -f`.
- `klist -k` must show it on `vault`.
- `nfs-server` has to be restarted after `ktadd`: its daemon for Kerberos does not start without a keytab.
- Several values in `sec=krb5p:sys` accept both: here, one only.
""": """
**Indice 2.**

- Le principal est `nfs/` suivi du nom **complet** : `hostname -f`.
- `klist -k` doit le montrer sur `vault`.
- Il faut redémarrer `nfs-server` après `ktadd` : son démon pour Kerberos ne démarre pas sans keytab.
- Plusieurs valeurs dans `sec=krb5p:sys` acceptent les deux : ici, une seule.
""",
    """
**Hint 3.**

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
```

and in `/etc/exports`:

```
{line}
```
""": """
**Indice 3.**

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
```

et dans `/etc/exports` :

```
{line}
```
""",
    """
**Solution.** On `vault`:

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
echo '{line}' >> /etc/exports
systemctl enable nfs-server
systemctl restart nfs-server
```

The evaluation mounts the share with a key of its own, reads and writes as `{holder}` with a ticket, then tries without a ticket, with that of `{snoop}`, and with
`sec=sys`.
""": """
**Solution.** Sur `vault` :

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
echo '{line}' >> /etc/exports
systemctl enable nfs-server
systemctl restart nfs-server
```

L'évaluation monte le partage avec une clé à elle, lit et écrit en tant que `{holder}` avec un ticket, puis essaie sans ticket, avec celui de `{snoop}`, et
avec `sec=sys`.
""",
    "with a ticket, the user reads and writes": "avec un ticket, l'utilisateur lit et écrit",
    "the right UID without a ticket is refused, another user too": "le bon UID sans ticket est refusé, un autre utilisateur aussi",
    "sec=sys is refused, encryption is compulsory": "sec=sys est refusé, le chiffrement est obligatoire",
    "A client with a key": "Un client avec une clé",
    """
Section @@ref:kerberos@@. On `pc2`, mount `{secret}` of `vault` on `{place}`, encrypted, now and at each boot.

Then, on `pc2` still:

1. as root, try to read the directory of `{holder}`, then again with the UID of `{holder}` (as in part 3, `setpriv`): what worked with `sec=sys` does not any more;
2. as `{holder}` (`su - {holder}`), get a ticket and write a file `{signed}` in that directory.
""": """
Section @@ref:kerberos@@. Sur `pc2`, montez `{secret}` de `vault` sur `{place}`, chiffré, maintenant et à chaque démarrage.

Ensuite, toujours sur `pc2` :

1. en tant que root, essayez de lire le répertoire de `{holder}`, puis recommencez avec l'UID de `{holder}` (comme dans la partie 3, `setpriv`) : ce qui
   fonctionnait avec `sec=sys` ne fonctionne plus ;
2. en tant que `{holder}` (`su - {holder}`), obtenez un ticket et écrivez un fichier `{signed}` dans ce répertoire.
""",
    """
**Hint 1.** The client needs a key as well, for its own name; and a service that `systemctl` must start at each boot. Section @@ref:kerberos@@, *on a client*.
""": """
**Indice 1.** Le client a lui aussi besoin d'une clé, à son propre nom ; et d'un service que `systemctl` doit démarrer à chaque démarrage. Section
@@ref:kerberos@@, *sur un client*.
""",
    """
**Hint 2.**

- *an incorrect mount option was specified*: `rpc-gssd` does not run. It does not start without a keytab: `systemctl restart rpc-gssd` once `klist -k` shows the key.
- *access denied* or *Operation not permitted*: `journalctl -u rpc-gssd` here, `journalctl -u nfs-server -u rpc-svcgssd` on `vault`.
- `kinit` as the user, not as root; `klist` shows the ticket.
- `{holder}` still reads after `kdestroy`? The kernel keeps what the ticket gave: `umount`, then `mount` again.
""": """
**Indice 2.**

- *an incorrect mount option was specified* : `rpc-gssd` ne tourne pas. Il ne démarre pas sans keytab : `systemctl restart rpc-gssd` une fois que `klist -k`
  montre la clé.
- *access denied* ou *Operation not permitted* : `journalctl -u rpc-gssd` ici, `journalctl -u nfs-server -u rpc-svcgssd` sur `vault`.
- `kinit` en tant que cet utilisateur, pas en tant que root ; `klist` montre le ticket.
- `{holder}` lit encore après `kdestroy` ? Le noyau garde ce que le ticket a donné : `umount`, puis `mount` à nouveau.
""",
    """
**Hint 3.** On `pc2`, once `{service}` is in its keytab:

```
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
```

and in `/etc/fstab`:

```
vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0
```
""": """
**Indice 3.** Sur `pc2`, une fois `{service}` dans son keytab :

```
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
```

et dans `/etc/fstab` :

```
vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0
```
""",
    """
**Solution.** On `pc2`:

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
mkdir -p {place}
echo 'vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
su - {holder}
kinit
echo hello > {place}/{holder}/{signed}
```
""": """
**Solution.** Sur `pc2` :

```
kadmin -p admin/admin -w {admin} -q 'addprinc -randkey {service}'
kadmin -p admin/admin -w {admin} -q 'ktadd {service}'
systemctl enable --now nfs-client.target
systemctl restart rpc-gssd
mkdir -p {place}
echo 'vault:{secret} {place} nfs vers=4.2,sec=krb5p 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
su - {holder}
kinit
echo hello > {place}/{holder}/{signed}
```
""",
    "pc2 mounts it encrypted, with a key of its own, at each boot": "pc2 le monte chiffré, avec sa propre clé, à chaque démarrage",
    "a file written by the user with a ticket": "un fichier écrit par l'utilisateur avec un ticket",
    "Part 7 - Repairs": "Partie 7 - Réparations",
    "ticket {n}: repaired, for good": "ticket {n} : réparé, pour de bon",
    """
The points need the service enabled and `/etc/exports` equal to what is exported (`exportfs -s`).
""": """
Les points demandent le service activé et un `/etc/exports` identique à ce qui est exporté (`exportfs -s`).
""",
    """
`attic` is a server that was in use before you. One thing is wrong for this share: repair it **on `attic`**, for good (it must still work after a reboot).
Export nothing to anybody else, and do not change the permissions of the directory.
""": """
`attic` est un serveur qui était en service avant vous. Une seule chose ne va pas pour ce partage : réparez-la **sur `attic`**, pour de bon (le partage doit
encore fonctionner après un redémarrage). N'exportez rien à personne d'autre, et ne changez pas les droits du répertoire.
""",
    "Ticket: nobody can write": "Ticket : personne ne peut écrire",
    """
Section @@ref:diagnosis@@. "The machines of `office` should write in `{path}`. On `pc1`, `mount -t nfs attic:{path} {place}` works, but every file is refused:
*Read-only file system*. Yet `/etc/exports` says `rw`!"
""": """
Section @@ref:diagnosis@@. « Les machines d'`office` devraient pouvoir écrire dans `{path}`. Sur `pc1`, `mount -t nfs attic:{path} {place}` fonctionne, mais
chaque fichier est refusé : *Read-only file system*. Pourtant, `/etc/exports` dit bien `rw` ! »
""",
    """
**Hint 1.** What the file says is one thing, what the server understood another: `exportfs -s`. Then read again how a client and its options are written
(section @@ref:server@@).
""": """
**Indice 1.** Ce que dit le fichier est une chose, ce que le serveur a compris en est une autre : `exportfs -s`. Relisez ensuite comment s'écrivent un client
et ses options (section @@ref:server@@).
""",
    """
**Hint 2.** `exportfs -s` shows **two** clients for `{path}` where you expected one: the network, with the default options, and `<world>` with those of the file. What separates them in
`/etc/exports`?
""": """
**Indice 2.** `exportfs -s` montre **deux** clients pour `{path}` là où vous en attendiez un : le réseau, avec les options par défaut, et `<world>` avec celles du
fichier. Qu'est-ce qui les sépare dans `/etc/exports` ?
""",
    """
**Hint 3.**

```
{path} {office}(rw,no_subtree_check)
```

then `exportfs -ra`.
""": """
**Indice 3.**

```
{path} {office}(rw,no_subtree_check)
```

puis `exportfs -ra`.
""",
    """
**Solution.** A blank before the parenthesis: the network has the default options (`ro`), and **anybody** has `rw`. Without it:

```
{path} {office}(rw,no_subtree_check)
```

then `exportfs -ra`.
""": """
**Solution.** Un espace avant la parenthèse : le réseau a les options par défaut (`ro`), et **n'importe qui** a `rw`. Sans cet espace :

```
{path} {office}(rw,no_subtree_check)
```

puis `exportfs -ra`.
""",
    "Ticket: a member of too many groups": "Ticket : membre de trop de groupes",
    """
Section @@ref:diagnosis@@. "`{member}` is in the group that owns `{path}`, on `attic` and on `pc1`: `id {member}` says so on both. On `attic` the files open. On `pc1`,
after `mount -t nfs attic:{path} {place}`, `su {member} -c 'cat {place}/about.txt'` answers *Permission denied*. A colleague who is in that group alone has no trouble."
""": """
Section @@ref:diagnosis@@. « `{member}` est dans le groupe à qui appartient `{path}`, sur `attic` et sur `pc1` : `id {member}` le dit sur les deux. Sur `attic`,
les fichiers s'ouvrent. Sur `pc1`, après `mount -t nfs attic:{path} {place}`, `su {member} -c 'cat {place}/about.txt'` répond *Permission denied*. Une
autre personne, qui n'est que dans ce groupe-là, n'a aucun problème. »
""",
    """
**Hint 1.** Count the groups of `id {member}`, then read the end of section @@ref:identity@@.
""": """
**Indice 1.** Comptez les groupes de `id {member}`, puis lisez la fin de la section @@ref:identity@@.
""",
    """
**Hint 2.** `nfsconf --dump` shows the settings of the server, whatever the file they come from: `/etc/nfs.conf`, then `/etc/nfs.conf.d/*.conf`, which win. Restart `nfs-server` after
the change.
""": """
**Indice 2.** `nfsconf --dump` montre les réglages du serveur, quel que soit le fichier d'où ils viennent : `/etc/nfs.conf`, puis `/etc/nfs.conf.d/*.conf`, qui
l'emportent. Redémarrez `nfs-server` après la modification.
""",
    """
**Hint 3.** In `/etc/nfs.conf.d/local.conf`:

```
[mountd]
manage-gids=y
```

then `systemctl restart nfs-server`.
""": """
**Indice 3.** Dans `/etc/nfs.conf.d/local.conf` :

```
[mountd]
manage-gids=y
```

puis `systemctl restart nfs-server`.
""",
    """
**Solution.** `/etc/nfs.conf.d/local.conf` has `manage-gids=n`: the server uses the 16 GIDs that the client sends, and the one that matters, {gid}, is after them.

```
sed -i 's/manage-gids=n/manage-gids=y/' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""": """
**Solution.** `/etc/nfs.conf.d/local.conf` contient `manage-gids=n` : le serveur utilise les 16 GID que le client envoie, et celui qui compte, {gid}, vient
après eux.

```
sed -i 's/manage-gids=n/manage-gids=y/' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""",
    "Ticket: the old scanner": "Ticket : le vieux scanner",
    """
Section @@ref:diagnosis@@. "The scanner of `office` puts its files in `{path}`. It only speaks NFS 3, and since the last change on `attic` it cannot any more. From `pc1`,
`mount -t nfs attic:{path} {place}` works, `mount -t nfs -o vers=3 attic:{path} {place}` does not."
""": """
Section @@ref:diagnosis@@. « Le scanner d'`office` dépose ses fichiers dans `{path}`. Il ne parle que NFS 3, et depuis la dernière modification d'`attic` il n'y
arrive plus. Depuis `pc1`, `mount -t nfs attic:{path} {place}` fonctionne, `mount -t nfs -o vers=3 attic:{path} {place}` non. »
""",
    """
**Hint 1.** Read the message of `mount` in the table of section @@ref:diagnosis@@: it names a file of `/proc` and two places for the settings.
""": """
**Indice 1.** Cherchez le message de `mount` dans le tableau de la section @@ref:diagnosis@@ : il nomme un fichier de `/proc` et deux endroits pour les réglages.
""",
    """
**Hint 2.** `cat /proc/fs/nfsd/versions` on `attic`: a `-` before a version says that it is off. `nfsconf --dump` shows the setting, `grep -r vers /etc/nfs.conf*` the file.
""": """
**Indice 2.** `cat /proc/fs/nfsd/versions` sur `attic` : un `-` devant une version signifie qu'elle est désactivée. `nfsconf --dump` montre le réglage,
`grep -r vers /etc/nfs.conf*` le fichier.
""",
    """
**Hint 3.** Take the line `vers3=n` out of `/etc/nfs.conf.d/local.conf`, then `systemctl restart nfs-server`.
""": """
**Indice 3.** Enlevez la ligne `vers3=n` de `/etc/nfs.conf.d/local.conf`, puis `systemctl restart nfs-server`.
""",
    """
**Solution.** `/etc/nfs.conf.d/local.conf` has `vers3=n` in the section `[nfsd]`.

```
sed -i '/^vers3=n/d' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""": """
**Solution.** `/etc/nfs.conf.d/local.conf` contient `vers3=n` dans la section `[nfsd]`.

```
sed -i '/^vers3=n/d' /etc/nfs.conf.d/local.conf
systemctl restart nfs-server
```
""",
    "Ticket: the files are gone": "Ticket : les fichiers ont disparu",
    """
Section @@ref:diagnosis@@. "Since `attic` was restarted, `{path}` is empty: on `pc1`, `mount -t nfs attic:{path} {place}` works and `ls {place}` shows nothing. The files were on a disk of
their own, `/dev/ubdb`."
""": """
Section @@ref:diagnosis@@. « Depuis qu'`attic` a été redémarré, `{path}` est vide : sur `pc1`, `mount -t nfs attic:{path} {place}` fonctionne et `ls {place}` ne
montre rien. Les fichiers étaient sur un disque à part, `/dev/ubdb`. »
""",
    """
**Hint 1.** The third case of section @@ref:failures@@. On `attic`, compare `findmnt {path}` with `/etc/fstab`.
""": """
**Indice 1.** Le troisième cas de la section @@ref:failures@@. Sur `attic`, comparez `findmnt {path}` avec `/etc/fstab`.
""",
    """
**Hint 2.** One option of the line in `/etc/fstab` keeps the disk away from the boot (section @@ref:mount@@). After mounting it: `systemctl daemon-reload` and `exportfs -ra`; a client that
mounted the empty directory must unmount.
""": """
**Indice 2.** Une option de la ligne de `/etc/fstab` tient le disque à l'écart du démarrage (section @@ref:mount@@). Après l'avoir monté :
`systemctl daemon-reload` et `exportfs -ra` ; un client qui a monté le répertoire vide doit le démonter.
""",
    """
**Hint 3.**

```
/dev/ubdb {path} ext4 defaults 0 2
```

then `mount {path}` and `exportfs -ra`.
""": """
**Indice 3.**

```
/dev/ubdb {path} ext4 defaults 0 2
```

puis `mount {path}` et `exportfs -ra`.
""",
    """
**Solution.** The line of `/etc/fstab` has `noauto`.

```
sed -i '/ubdb/s/noauto/defaults/' /etc/fstab
systemctl daemon-reload
mount {path}
exportfs -ra
```
""": """
**Solution.** La ligne de `/etc/fstab` contient `noauto`.

```
sed -i '/ubdb/s/noauto/defaults/' /etc/fstab
systemctl daemon-reload
mount {path}
exportfs -ra
```
""",
    "Ticket: pc1 is refused": "Ticket : pc1 est refusé",
    """
Section @@ref:diagnosis@@. "`{path}` is for `pc1` and nobody else. `pc1` has a new address since the summer, and is refused: on `pc1`, `mount -t nfs attic:{path} {place}` fails. Yet
`/etc/exports` says `pc1`!"
""": """
Section @@ref:diagnosis@@. « `{path}` est pour `pc1` et personne d'autre. `pc1` a une nouvelle adresse depuis l'été, et se voit refuser l'accès : sur `pc1`,
`mount -t nfs attic:{path} {place}` échoue. Pourtant, `/etc/exports` dit bien `pc1` ! »
""",
    """
**Hint 1.** The server sees an address, the file has a name. Who makes the link on `attic`?
""": """
**Indice 1.** Le serveur voit une adresse, le fichier contient un nom. Qui fait le lien entre les deux sur `attic` ?
""",
    """
**Hint 2.** On `attic`, `getent hosts pc1` against the address of `pc1` in the first question. `journalctl -u nfs-mountd` shows the address that was refused. `exportfs -ra` after the change.
""": """
**Indice 2.** Sur `attic`, comparez `getent hosts pc1` avec l'adresse de `pc1` donnée dans la première question. `journalctl -u nfs-mountd` montre l'adresse qui a
été refusée. `exportfs -ra` après la modification.
""",
    """
**Hint 3.** In `/etc/hosts` of `attic`:

```
{address} pc1.{domain} pc1
```

then `exportfs -ra`.
""": """
**Indice 3.** Dans `/etc/hosts` d'`attic` :

```
{address} pc1.{domain} pc1
```

puis `exportfs -ra`.
""",
    """
**Solution.** `/etc/hosts` of `attic` has the old address of `pc1`; the right one is {address}. Correct the line, then `exportfs -ra`. The address in place of the name in `/etc/exports` is
accepted as well.
""": """
**Solution.** `/etc/hosts` d'`attic` contient l'ancienne adresse de `pc1` ; la bonne est {address}. Corrigez la ligne, puis `exportfs -ra`. L'adresse à la place
du nom dans `/etc/exports` est acceptée aussi.
""",
    "Bonus - NFS over TLS": "Bonus - NFS sur TLS",
    "Bonus: encrypted without Kerberos": "Bonus : chiffré sans Kerberos",
    """
Section @@ref:further@@. Export `{path}` of `files` to `office`, read only, **over TLS only**: a client without TLS is refused. On `pc1`, mount it over TLS on `{place}`, now and at each
boot.

On `files`, `{ca}/ca.crt` and `{ca}/ca.key` are a certificate authority for this exercise. The other machines have its certificate, `{ca_file}`: they accept a certificate signed by it, in the
name `{name}`.
""": """
Section @@ref:further@@. Exportez `{path}` de `files` à `office`, en lecture seule, **sur TLS uniquement** : un client sans TLS est refusé. Sur `pc1`, montez-le
avec TLS sur `{place}`, maintenant et à chaque démarrage.

Sur `files`, `{ca}/ca.crt` et `{ca}/ca.key` sont une autorité de certification pour cet exercice. Les autres machines ont son certificat, `{ca_file}` : elles
acceptent un certificat signé par elle, au nom de `{name}`.
""",
    """
**Hint 1.** Section @@ref:further@@, first part. On `files`: a key and a signed certificate, `tlshd`, the option of the export. On `pc1`: `tlshd` and the option of the mount.
""": """
**Indice 1.** Section @@ref:further@@, première partie. Sur `files` : une clé et un certificat signé, `tlshd`, l'option de l'export. Sur `pc1` : `tlshd` et l'option
du montage.
""",
    """
**Hint 2.**

- `openssl x509 -in nfs.crt -noout -ext subjectAltName` must show the full name.
- `tlshd` does not run by itself: `systemctl enable --now tlshd`, and `restart` after a change of `/etc/tlshd.conf`. `chmod 600` for the key.
- Mount by the full name: `{name}:{path}`. Refused? `journalctl -u tlshd` on both sides.
""": """
**Indice 2.**

- `openssl x509 -in nfs.crt -noout -ext subjectAltName` doit montrer le nom complet.
- `tlshd` ne tourne pas tout seul : `systemctl enable --now tlshd`, et `restart` après une modification de `/etc/tlshd.conf`. `chmod 600` pour la clé.
- Montez par le nom complet : `{name}:{path}`. Refusé ? `journalctl -u tlshd` des deux côtés.
""",
    """
**Hint 3.** In `/etc/exports` of `files`, then in `/etc/tlshd.conf` of `pc1`, then in its `/etc/fstab`:

```
{export}
```

```
[authenticate.client]
x509.truststore= {ca_file}
```

```
{name}:{path} {place} nfs ro,xprtsec=tls 0 0
```
""": """
**Indice 3.** Dans `/etc/exports` de `files`, puis dans `/etc/tlshd.conf` de `pc1`, puis dans son `/etc/fstab` :

```
{export}
```

```
[authenticate.client]
x509.truststore= {ca_file}
```

```
{name}:{path} {place} nfs ro,xprtsec=tls 0 0
```
""",
    """
**Solution.** On `files`:

```
cd /etc/ssl
openssl req -newkey rsa:2048 -nodes -subj /CN={name} -addext subjectAltName=DNS:{name} -keyout private/nfs.key -out /tmp/nfs.csr
openssl x509 -req -in /tmp/nfs.csr -CA {ca}/ca.crt -CAkey {ca}/ca.key -CAcreateserial -days 365 -copy_extensions copy -out certs/nfs.crt
printf '[authenticate.server]\\nx509.certificate= /etc/ssl/certs/nfs.crt\\nx509.private_key= /etc/ssl/private/nfs.key\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
echo '{path} {office}(ro,xprtsec=tls,no_subtree_check)' >> /etc/exports
systemctl enable --now nfs-server
exportfs -ra
```

On `pc1`:

```
printf '[authenticate.client]\\nx509.truststore= {ca_file}\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
mkdir -p {place}
echo '{name}:{path} {place} nfs ro,xprtsec=tls 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
```

`xprtsec=mtls` (the client has a certificate too) does not work here: the kernel of these machines has no type of key for it.
""": """
**Solution.** Sur `files` :

```
cd /etc/ssl
openssl req -newkey rsa:2048 -nodes -subj /CN={name} -addext subjectAltName=DNS:{name} -keyout private/nfs.key -out /tmp/nfs.csr
openssl x509 -req -in /tmp/nfs.csr -CA {ca}/ca.crt -CAkey {ca}/ca.key -CAcreateserial -days 365 -copy_extensions copy -out certs/nfs.crt
printf '[authenticate.server]\\nx509.certificate= /etc/ssl/certs/nfs.crt\\nx509.private_key= /etc/ssl/private/nfs.key\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
echo '{path} {office}(ro,xprtsec=tls,no_subtree_check)' >> /etc/exports
systemctl enable --now nfs-server
exportfs -ra
```

Sur `pc1` :

```
printf '[authenticate.client]\\nx509.truststore= {ca_file}\\n' > /etc/tlshd.conf
systemctl enable --now tlshd
mkdir -p {place}
echo '{name}:{path} {place} nfs ro,xprtsec=tls 0 0' >> /etc/fstab
systemctl daemon-reload
mount {place}
```

`xprtsec=mtls` (le client a lui aussi un certificat) ne fonctionne pas ici : le noyau de ces machines n'a pas de type de clé pour cela.
""",
    "the share over TLS, refused in clear": "le partage sur TLS, refusé en clair",
    "pc1 mounts it over TLS": "pc1 le monte sur TLS",
    "Bonus - Home directories on demand": "Bonus - Des répertoires personnels à la demande",
    "Bonus: every home directory with one line": "Bonus : tous les répertoires personnels avec une seule ligne",
    """
Section @@ref:further@@. `nas` keeps the home directories of the site in `{homes}`, exported to `workshop`: `{homes}/{first}`, `{homes}/{second}`, and others, whose list changes every week.
On `pc2`, with **autofs**, each must appear under `{auto}` when somebody asks for it (`{auto}/{first}`), without a line per person, and go after **{idle} seconds** without use. At each boot
too.
""": """
Section @@ref:further@@. `nas` garde les répertoires personnels du site dans `{homes}`, exporté à `workshop` : `{homes}/{first}`, `{homes}/{second}`, et d'autres, dont
la liste change toutes les semaines. Sur `pc2`, avec **autofs**, chacun doit apparaître sous `{auto}` quand quelqu'un le demande (`{auto}/{first}`), sans une
ligne par personne, et disparaître après **{idle} secondes** sans utilisation. À chaque démarrage aussi.
""",
    """
**Hint 1.** Section @@ref:further@@, second part: two files, a master map and a map, with a key that stands for any name.
""": """
**Indice 1.** Section @@ref:further@@, deuxième partie : deux fichiers, une table maîtresse et une table, avec une clé qui vaut pour n'importe quel nom.
""",
    """
**Hint 2.** The name of the file in `/etc/auto.master.d` must end with `.autofs`. `ls {auto}` shows nothing until a name is asked for: `ls {auto}/{first}`. After a change:
`systemctl restart autofs`; `automount -m` shows the maps as they are understood.
""": """
**Indice 2.** Dans `/etc/auto.master.d`, le nom du fichier doit se terminer par `.autofs`. `ls {auto}` ne montre rien tant qu'aucun nom n'est demandé :
`ls {auto}/{first}`. Après une modification : `systemctl restart autofs` ; `automount -m` montre les tables telles qu'elles sont comprises.
""",
    """
**Hint 3.** The line of the map:

```
* -fstype=nfs4 nas:{homes}/&
```
""": """
**Indice 3.** La ligne de la table :

```
* -fstype=nfs4 nas:{homes}/&
```
""",
    """
**Solution.** On `pc2`:

```
echo '{auto} /etc/auto.homes --timeout={idle}' > /etc/auto.master.d/homes.autofs
echo '* -fstype=nfs4 nas:{homes}/&' > /etc/auto.homes
systemctl enable autofs
systemctl restart autofs
```

The evaluation also asks for a home directory that the question does not name.
""": """
**Solution.** Sur `pc2` :

```
echo '{auto} /etc/auto.homes --timeout={idle}' > /etc/auto.master.d/homes.autofs
echo '* -fstype=nfs4 nas:{homes}/&' > /etc/auto.homes
systemctl enable autofs
systemctl restart autofs
```

L'évaluation demande aussi un répertoire personnel que la question ne nomme pas.
""",
    "any home directory, on demand, at each boot": "n'importe quel répertoire personnel, à la demande, à chaque démarrage",
    "unmounted after the delay asked for": "démonté après le délai demandé",
    "Bonus - Quotas": "Bonus - Les quotas",
    "Bonus: a limit that the clients can read": "Bonus : une limite que les clients peuvent lire",
    """
Section @@ref:further@@. `ledger` also exports `{share}`, the disk `/dev/ubdc`, to both networks. Limit `{user}` there to **{soft} MiB** (soft) and **{hard} MiB** (hard), without a limit
on the number of files.

`quota`, typed on a client that has mounted the share, must show these limits. All of it must hold after a reboot.
""": """
Section @@ref:further@@. `ledger` exporte aussi `{share}`, le disque `/dev/ubdc`, aux deux réseaux. Limitez-y `{user}` à **{soft} Mio** (limite souple) et
**{hard} Mio** (limite stricte), sans limite sur le nombre de fichiers.

`quota`, tapé sur un client qui a monté le partage, doit montrer ces limites. Le tout doit tenir après un redémarrage.
""",
    """
**Hint 1.** Section @@ref:further@@, last part: the file system, `/etc/fstab`, the limits, and a service for the clients.
""": """
**Indice 1.** Section @@ref:further@@, dernière partie : le système de fichiers, `/etc/fstab`, les limites, et un service pour les clients.
""",
    """
**Hint 2.**

- `umount: target is busy`: the NFS server holds it, `systemctl stop nfs-server` first (and start it again).
- `repquota -us {share}` shows what is set.
- `quotarpc` says that it started even when it did nothing, without a quota option in `/etc/fstab`: `rpcinfo -p` must show `rquotad`.
- From `pc1`, once the share is mounted: `setpriv --reuid {number} --clear-groups quota -s`.
""": """
**Indice 2.**

- `umount: target is busy` : le serveur NFS l'occupe, `systemctl stop nfs-server` d'abord (et redémarrez-le ensuite).
- `repquota -us {share}` montre ce qui est réglé.
- `quotarpc` dit qu'il a démarré même quand il n'a rien fait, faute d'une option de quota dans `/etc/fstab` : `rpcinfo -p` doit montrer `rquotad`.
- Depuis `pc1`, une fois le partage monté : `setpriv --reuid {number} --clear-groups quota -s`.
""",
    """
**Hint 3.** In `/etc/fstab`, then the limits:

```
/dev/ubdc {share} ext4 defaults,usrquota 0 2
```

```
setquota -u {user} {soft}M {hard}M 0 0 {share}
```
""": """
**Indice 3.** Dans `/etc/fstab`, puis les limites :

```
/dev/ubdc {share} ext4 defaults,usrquota 0 2
```

```
setquota -u {user} {soft}M {hard}M 0 0 {share}
```
""",
    """
**Solution.** On `ledger`:

```
systemctl stop nfs-server
umount {share}
tune2fs -O quota /dev/ubdc
sed -i '/ubdc/s/defaults/defaults,usrquota/' /etc/fstab
systemctl daemon-reload
mount {share}
systemctl start nfs-server
setquota -u {user} {soft}M {hard}M 0 0 {share}
systemctl enable quotarpc
systemctl restart quotarpc
```

The files `aquota.user` of `quotacheck` in place of `tune2fs` are accepted.
""": """
**Solution.** Sur `ledger` :

```
systemctl stop nfs-server
umount {share}
tune2fs -O quota /dev/ubdc
sed -i '/ubdc/s/defaults/defaults,usrquota/' /etc/fstab
systemctl daemon-reload
mount {share}
systemctl start nfs-server
setquota -u {user} {soft}M {hard}M 0 0 {share}
systemctl enable quotarpc
systemctl restart quotarpc
```

Les fichiers `aquota.user` de `quotacheck` à la place de `tune2fs` sont acceptés.
""",
    "the two limits, for good": "les deux limites, pour de bon",
    "a client reads its limits": "un client lit ses limites",
}}
