"""A cluster with Pacemaker and Corosync.

What the lab teaches: several machines that offer one service, and go on without one of them. Building a cluster
(membership, votes, two links), an address and a web server that the cluster owns, maintenance and repeated failures,
a network cut in two (fencing, a tie-breaker), a MariaDB primary that moves, the usual breakdowns. Bonus: two nodes and
an arbiter.

English first (``default_language = "en"``). No form: every point is read in the clusters or measured by the hidden
machine ``probe``, which plays the clients.

Machines (image ``web13``), one cluster per part so that no part depends on another:

=====================  ==================================================================  ====================
machines               role                                                                kind
=====================  ==================================================================  ====================
``a1 a2 a3``           part 1: three machines without a cluster, two networks              systemd
``w1 w2``              part 2: a cluster without resources, nginx                          systemd
``o1 o2 o3``           part 3: a cluster with three services and yesterday's leftovers     systemd
``n1 n2``, ``n3 n4``   part 4: one cluster in two rooms                                    systemd
``patch``              part 4: joins the two rooms (``rooms cut``, ``rooms join``)         plain
``bmc``                part 4: the power controller of the four nodes (given)              plain, no terminal
``db1 db2``            part 5: a cluster without resources, MariaDB                        systemd
``t1 t2 t3``           part 6: a cluster with three faults                                 systemd
``q1 q2``              bonus: a cluster of two nodes                                       systemd
``arbiter``            bonus: the third machine                                            systemd
``client``             the students' test client                                           plain
``probe``              the grader's client                                                 plain, hidden
=====================  ==================================================================  ====================

Parts and points (100 + 6):

1. A cluster of three nodes (16): its name, the votes, two links, the token timeout, the start at boot.
2. An address and a web server (18): both owned by the cluster, together, in order, kept when a node is lost, a
   preferred node without an automatic return.
3. Maintenance and failures (16): a node drained, a service left alone, a limit of failures, a blocked service, a ban
   that somebody forgot.
4. The network cut in two (18): a fencing device per node, a node really fenced, a tie-breaker, the policy without
   quorum.
5. A MariaDB primary (18): a promotable clone, the replica, the address of the primary, a real failover.
6. Three tickets (14): one fault drawn per family among four, and a rule that must stay.
7. Bonus (+6): a quorum device on ``arbiter``.

What each instance draws (``Data.generate``): the networks and the addresses, the names of the clusters, the passwords,
the token timeout, the preferred node of part 2, the names of the services and their pages, the delay of part 3, the
names of the database and of its table, the three faults. Fixed: the names of the machines, the standard ports and
paths.

States: ``initial``; ``solve_part1`` … ``solve_part6`` and ``solve_bonus`` (one part each, not for students);
``final`` (all of them: 100 + 6).

Grading: the nodes print what their cluster is, and what it *would do* if a node left or a service failed: Pacemaker's
own scheduler, ``crm_simulate``, plays the loss on a copy of the configuration (lib/cluster_probe.py), so an evaluation
never moves a service. ``probe`` reads the pages and writes in the database. Two points ask for a real loss, which leaves
its trace: the fencing log, and the identifiers of the transactions.

**A node never touches ``/proc/sysrq-trigger``**: a machine of the lab is a privileged container, and a write there
reboots the HOST. The image puts ``/dev/null`` over it (``ha-node.service``, started by ``initial``), since Pacemaker
writes there when it panics. The nodes lose their power with ``power-cut`` (lib/redfish_bmc.py).

The given clusters use the transport ``udpu`` (100 MB per node, 180 with ``knet``), and pcsd (170 MB) runs only while
the student needs it. In a rootless machine (Podman) the image adds a line to a ``corosync.conf`` that uses ``knet``.
"""
import hashlib
import random
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.lib_sre import (Data0, Grade0, NetScheme0, hint, info_subtitle, info_toc, instructor, make_tr, no_tr,
                         sre_state)
from SRE.params import sre_docker_image
import mariadb
import pacemaker
import redfish_bmc
from ips import random_ipv4networks
from net_config import set_net_config_entry
from pacemaker import INFINITY
from state_helpers import WAIT_FOR_SYSTEMD_CMD, change_password
from web_hosting import parse_sql, sql_cmd, unit_state, units_cmd

default_language = "en"
tr = make_tr(default_language)

title = tr("A cluster with Pacemaker and Corosync: quorum, resources, fencing, failover")
shared_path = False
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False

IMAGE = sre_docker_image("web13")
SERVER = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
PLAIN = {"image": IMAGE, "weight": 1}
# from the memory measured after the state final (one unit is about 3.9 MiB)
WEIGHTS = {"new": 49, "web": 31, "ops": 29, "rooms": 29, "base": 66, "tickets": 29, "pair": 32, "arbiter": 9}

CLUSTERS = {"new": ("a1", "a2", "a3"), "web": ("w1", "w2"), "ops": ("o1", "o2", "o3"),
            "rooms": ("n1", "n2", "n3", "n4"), "base": ("db1", "db2"), "tickets": ("t1", "t2", "t3"),
            "pair": ("q1", "q2")}
GIVEN_CLUSTERS = tuple(key for key in CLUSTERS if key != "new")
NODES = tuple(name for names in CLUSTERS.values() for name in names)
SERVERS = NODES + ("arbiter",)
ON_THE_LAN = SERVERS + ("client", "probe")
ROOM_A, ROOM_B = ("n1", "n2"), ("n3", "n4")
COLORS = {"new": "lightyellow", "web": "lightgreen", "ops": "lightcyan", "rooms": "plum", "base": "khaki",
          "tickets": "lightpink", "pair": "lightblue"}

CLUSTER_NAMES = ("harbor", "orchid", "granite", "falcon", "meadow", "comet", "saffron", "tundra", "velvet", "willow",
                 "ember", "lagoon")
PASSWORD_WORDS = ("Maple", "Walnut", "Quartz", "Willow", "Copper", "Meadow", "Falcon", "Cedar", "Ember", "Lagoon")
SERVICES = ("catalog", "billing", "wiki", "forum", "agenda", "library", "survey", "payroll", "mailing", "stock",
            "booking", "tracker")
DATABASES = (("shop", "orders"), ("clinic", "visits"), ("school", "marks"), ("museum", "tickets"), ("garage", "repairs"),
             ("airline", "flights"))
TOKENS = (4000, 5000, 6000, 7000, 8000)
FORGET_MINUTES = (10, 15, 20, 30, 45)
FAILURES = 3
STOPPING_POLICIES = ("stop", "demote", "suicide", "fence")  # what a side without quorum does: its services stop
STICKINESS = 100
PREFERENCE = 50
DB_SEED_ROWS = 3
DB_USER = "app"
REPL_USER = "repl"
# what the resource agent asks of its account since MariaDB 11, where SUPER no longer holds these rights
REPL_GRANTS = ("SUPER, PROCESS, RELOAD, REPLICATION SLAVE, BINLOG MONITOR, SLAVE MONITOR, REPLICATION SLAVE ADMIN, "
               "REPLICATION MASTER ADMIN, READ_ONLY ADMIN, CONNECTION ADMIN")
DB_CONF = "/etc/mysql/mariadb.conf.d/70-cluster.cnf"
CHECK_TABLE = "sre_check"
COROSYNC_PORT = 5405
OTHER_PORT = 5415

# one fault per ticket of part 6, drawn in its family
JOIN_FAULTS = ("port", "firewall", "hosts", "pacemaker")
START_FAULTS = ("taken_port", "directory", "disabled", "masked")
PLACE_FAULTS = ("address", "interface", "order", "apart")

NGINX_SITE = "/etc/nginx/conf.d/site.conf"
ROOMS_PATH = "/usr/local/bin/rooms"
ROOMS_SCRIPT = """#!/bin/sh
# The cable between the two rooms: eth0 is on the side of room A, eth1 on the side of room B.
case "$1" in
    cut) ip link set dev eth1 down ;;
    join) ip link set dev eth1 up ;;
    status) ;;
    *) echo "usage: rooms cut|join|status" >&2; exit 2 ;;
esac
if ip link show dev eth1 | grep -q ',UP'; then echo "the rooms are joined"; else echo "the rooms are cut"; fi
"""


def password() -> str:
    """16 characters or more, nothing a shell reads."""
    first, second = random.sample(PASSWORD_WORDS, 2)
    return f"{first}-{second}-{random.randrange(1000, 10000)}"


def token() -> str:
    return f"{random.getrandbits(40):010x}"


def nonce(d, tag: str) -> str:
    """A text of the lab for this instance and this use (the same each time)."""
    return hashlib.sha256(f"{d.seed}:{tag}".encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    names: dict = field(default_factory=dict)       # new, web, ops... -> the name of the cluster
    # part 1: a1 a2 a3
    new_password: str = ""      # of the account hacluster
    token_ms: int = 0
    # part 2: w1 w2
    page: str = ""              # what the page of the service says
    preferred: str = ""         # the node that should have the service
    # part 3: o1 o2 o3; [name, text of the page] of each service
    moving: list = field(default_factory=list)      # on o3, to move after three failures
    manual: list = field(default_factory=list)      # on o1, to leave alone; a ban of it forgotten on o2
    blocked: list = field(default_factory=list)     # does not start
    forget_minutes: int = 0
    # part 4: n1 n2 n3 n4
    front: list = field(default_factory=list)
    bmc_user: str = ""
    bmc_password: str = ""
    # part 5: db1 db2
    database: str = ""
    table: str = ""
    app_password: str = ""
    repl_password: str = ""
    # part 6: t1 t2 t3
    second: list = field(default_factory=list)      # the second ticket: a service that does not start
    third: list = field(default_factory=list)       # the third ticket: a wrong address or order
    second_port: int = 0
    join_fault: str = ""
    start_fault: str = ""
    place_fault: str = ""
    # bonus: q1 q2 arbiter
    pair_password: str = ""     # of the account hacluster, given

    @classmethod
    def generate(cls):
        data = cls(seed=random.randrange(1, 2 ** 31))
        # old: the network the machines lived in before (the wrong address of t2, in part 6); no machine has it any more
        lan, ring, mgmt, old = random_ipv4networks(masks=[24] * 4, from_private_network=True,
                                                   exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        data.nets.lan, data.nets.ring, data.nets.mgmt = lan, ring, mgmt

        def on(network, number):
            return IPv4Interface(f"{network.network_address + number}/{network.prefixlen}")

        services = ("web", "moving", "manual", "blocked", "front", "base", "second", "third", "wrong")
        numbers = random.sample(range(2, 250), len(ON_THE_LAN) + len(services))
        for name, number in zip(ON_THE_LAN, numbers):
            setattr(data.ips, name, on(lan, number))
        for name, number in zip(services, numbers[len(ON_THE_LAN):]):
            setattr(data.ips, f"vip_{name}", on(lan, number))
        data.ips.old_t2 = on(old, random.randrange(2, 250))
        for name, number in zip(CLUSTERS["new"], random.sample(range(2, 250), 3)):
            setattr(data.ips, f"{name}_ring", on(ring, number))
        for name, number in zip(CLUSTERS["rooms"] + ("bmc",), random.sample(range(2, 250), 5)):
            setattr(data.ips, name if name == "bmc" else f"{name}_mgmt", on(mgmt, number))

        data.names = dict(zip(CLUSTERS, random.sample(CLUSTER_NAMES, len(CLUSTERS))))
        data.new_password, data.pair_password, data.bmc_password = password(), password(), password()
        data.app_password, data.repl_password = password(), password()
        data.token_ms = random.choice(TOKENS)
        data.page = token()
        data.preferred = random.choice(CLUSTERS["web"])
        (data.moving, data.manual, data.blocked, data.front, data.second,
         data.third) = ([name, token()] for name in random.sample(SERVICES, 6))
        data.forget_minutes = random.choice(FORGET_MINUTES)
        data.bmc_user = random.choice(("fencer", "operator", "power", "cluster"))
        data.database, data.table = random.choice(DATABASES)
        data.second_port = random.randrange(8101, 8200)
        data.join_fault = random.choice(JOIN_FAULTS)
        data.start_fault = random.choice(START_FAULTS)
        data.place_fault = random.choice(PLACE_FAULTS)
        return data


# ---------------------------------------------------------------------------
# what is given: addresses, names, files
# ---------------------------------------------------------------------------


def ip(d, name: str) -> str:
    """The address of a machine on the network lan (``a1_ring``, ``n1_mgmt``: on its second network)."""
    return str(getattr(d.ips, name).ip)


def vip(d, name: str) -> str:
    """The address of a service."""
    return str(getattr(d.ips, f"vip_{name}").ip)


def hosts_file(d, wrong: str = "") -> str:
    """The same names everywhere. A node's own name never goes with 127.0.1.1: Corosync would listen there. *wrong*:
    a name whose address is not the right one."""
    lines = ["127.0.0.1 localhost"]
    lines += [f"{ip(d, 'old_t2') if name == wrong else ip(d, name)} {name}" for name in SERVERS + ("client",)]
    lines += [f"{ip(d, f'{name}_ring')} {name}-ring" for name in CLUSTERS["new"]]
    lines += [f"{ip(d, f'{name}_mgmt')} {name}-mgmt" for name in CLUSTERS["rooms"]]
    lines += [f"{ip(d, 'bmc')} bmc"]
    return "\n".join(lines) + "\n"


def given_corosync_conf(d, key: str, quorum=None, port: int = 0) -> str:
    """The corosync.conf of a given cluster (*port*: another one than the usual, a fault of part 6)."""
    names = CLUSTERS[key]
    quorum = dict(quorum or {})
    if len(names) == 2:
        quorum["two_node"] = 1
    return pacemaker.render_corosync_conf(d.names[key], [(name, [name]) for name in names], quorum=quorum,
                                          interface={"linknumber": 0, "mcastport": port} if port else None)


def service_unit(name: str) -> str:
    return f"""[Unit]
Description=The service {name}, a web server
After=network.target

[Service]
Type=forking
PIDFile=/run/{name}.pid
ExecStart=/usr/sbin/nginx -c /etc/nginx/{name}.conf
ExecStop=/bin/kill -s QUIT $MAINPID
"""


def service_conf(name: str, address: str, text: str, port: int = 80, directive: str = "listen") -> str:
    """The configuration of one service: it listens on its own address only (*directive*: a fault of part 3)."""
    return f"""worker_processes 1;
pid /run/{name}.pid;
error_log /var/log/{name}/error.log;
events {{
    worker_connections 64;
}}
http {{
    access_log off;
    server {{
        {directive} {address}:{port};
        location / {{
            return 200 "{name} {text} from $hostname\\n";
        }}
    }}
}}
"""


def given_services(d, key: str) -> list:
    """``(name, address, text of its page, port)`` of the services of a given cluster."""
    if key == "ops":
        return [(*getattr(d, name), vip(d, name)) for name in ("moving", "manual", "blocked")]
    if key == "rooms":
        return [(*d.front, vip(d, "front"))]
    if key == "tickets":
        return [(*d.second, vip(d, "second")), (*d.third, vip(d, "third"))]
    return []


def service_group(name: str, address: str, meta=None) -> str:
    """The resources of a service: its address, then its web server."""
    return pacemaker.group(name, *service_members(name, address), meta=meta)


def service_members(name: str, address: str, **params) -> list:
    return [pacemaker.primitive(f"{name}-ip", "ocf:heartbeat:IPaddr2", {"ip": address, "cidr_netmask": 24, **params}),
            pacemaker.primitive(f"{name}-web", f"systemd:{name}")]


def ops_cib(d) -> str:
    moving, manual, blocked = d.moving[0], d.manual[0], d.blocked[0]
    return pacemaker.render_cib(
        {**pacemaker.FAST_ELECTION, "stonith-enabled": "false"},
        [service_group(name, address) for name, _text, address in given_services(d, "ops")],
        [pacemaker.location(moving, "o3", PREFERENCE), pacemaker.location(manual, "o1", PREFERENCE),
         pacemaker.ban(manual, "o2"), pacemaker.location(blocked, "o2", PREFERENCE)],
        {"resource-stickiness": STICKINESS})


def rooms_cib(d) -> str:
    return pacemaker.render_cib(
        {**pacemaker.FAST_ELECTION, "stonith-enabled": "false", "no-quorum-policy": "ignore"},
        [service_group(d.front[0], vip(d, "front"))], [pacemaker.location(d.front[0], "n3", PREFERENCE)],
        {"resource-stickiness": STICKINESS})


def tickets_resources(d, start_fault: str = "", place_fault: str = "") -> list:
    """The two services of part 6; without a fault, what they should be."""
    second, third = d.second[0], d.third[0]
    address, params = vip(d, "third"), {}
    if place_fault == "address":
        address = vip(d, "wrong")
    if place_fault == "interface":
        params = {"nic": "eth7"}
    return [service_group(second, vip(d, "second"), {"target-role": "Stopped"} if start_fault == "disabled" else None),
            *service_members(third, address, **params)]


def tickets_constraints(d, place_fault: str = "") -> list:
    second, third = d.second[0], d.third[0]
    first, then = (f"{third}-web", f"{third}-ip") if place_fault == "order" else (f"{third}-ip", f"{third}-web")
    return [pacemaker.location(second, "t3", -INFINITY), pacemaker.location(f"{third}-ip", "t3", -INFINITY),
            pacemaker.location(f"{third}-web", "t3", -INFINITY),
            pacemaker.colocation(f"{third}-web", f"{third}-ip", -INFINITY if place_fault == "apart" else INFINITY),
            pacemaker.order(first, then)]


def tickets_cib(d) -> str:
    return pacemaker.render_cib({**pacemaker.FAST_ELECTION, "stonith-enabled": "false"},
                                tickets_resources(d, d.start_fault, d.place_fault),
                                tickets_constraints(d, d.place_fault), {"resource-stickiness": STICKINESS})


def given_cib(d, key: str) -> str:
    known = {"ops": ops_cib, "rooms": rooms_cib, "tickets": tickets_cib}
    if key in known:
        return known[key](d)
    return pacemaker.render_cib({**pacemaker.FAST_ELECTION, "stonith-enabled": "false"})


def firewall_file() -> str:
    """The firewall of the fault ``firewall``: nothing of Corosync goes in or out."""
    return f"""table inet hardening {{
    chain input {{
        type filter hook input priority 0; policy accept;
        iif "lo" accept
        udp dport {COROSYNC_PORT} drop
    }}
    chain output {{
        type filter hook output priority 0; policy accept;
        oif "lo" accept
        udp dport {COROSYNC_PORT} drop
    }}
}}
"""


def database_seed(d) -> list:
    """The same statements on both servers, under a server number of their own, so that both have the same history."""
    accounts = [f"CREATE USER {REPL_USER}@'{host}' IDENTIFIED BY '{d.repl_password}'" for host in ("%", "localhost")]
    accounts += [f"GRANT {REPL_GRANTS} ON *.* TO {REPL_USER}@'{host}'" for host in ("%", "localhost")]
    return ["SET SESSION server_id=100", f"CREATE DATABASE {d.database}",
            f"CREATE TABLE {d.database}.{d.table} (id INT AUTO_INCREMENT PRIMARY KEY, note VARCHAR(80) NOT NULL)",
            f"INSERT INTO {d.database}.{d.table} (note) VALUES " + ", ".join(
                f"('row {number} of the installation')" for number in range(1, DB_SEED_ROWS + 1)),
            f"CREATE USER {DB_USER}@'%' IDENTIFIED BY '{d.app_password}'",
            f"GRANT ALL ON {d.database}.* TO {DB_USER}@'%'", *accounts,
            "SET GLOBAL gtid_slave_pos=@@gtid_binlog_pos"]


def database_conf(node: str) -> str:
    return f"""[mysqld]
server_id = {CLUSTERS["base"].index(node) + 1}
log_bin = mariadb-bin
bind-address = 0.0.0.0
"""


# ---------------------------------------------------------------------------
# the solutions: the commands the states run and the texts show
# ---------------------------------------------------------------------------

STOP_PCSD = "systemctl stop pcsd pcsd-ruby"


def set_password(secret: str) -> str:
    return f"echo 'hacluster:{secret}' | chpasswd"


def a_setup(d) -> str:
    nodes = " \\\n    ".join(f"{name} addr={name} addr={name}-ring" for name in CLUSTERS["new"])
    return f"pcs cluster setup {d.names['new']} \\\n    {nodes} \\\n    totem token={d.token_ms}"


def a_commands(d) -> list:
    """On a1, once the password is set and pcsd runs on the three nodes."""
    return [f"pcs host auth a1 a2 a3 -u hacluster -p '{d.new_password}'", a_setup(d), "pcs cluster start --all --wait",
            "pcs cluster enable --all"]


def w_resources(d) -> list:
    return [f"pcs resource create site-ip ocf:heartbeat:IPaddr2 ip={vip(d, 'web')} cidr_netmask=24 \\\n"
            "    op monitor interval=10s --group site",
            "pcs resource create site-web systemd:nginx op monitor interval=10s --group site"]


def w_placement(d) -> list:
    return [f"pcs resource defaults update resource-stickiness={STICKINESS}",
            f"pcs constraint location site prefers {d.preferred}={PREFERENCE}"]


def o_commands(d) -> dict:
    """One entry per task of part 3 (the last one on a node, after the repair of the file on the three of them)."""
    return {"standby": "pcs node standby o3", "unmanage": f"pcs resource unmanage {d.manual[0]}",
            "failures": f"pcs resource meta {d.moving[0]} migration-threshold={FAILURES} "
                        f"failure-timeout={d.forget_minutes}min",
            "repair": f"sed -i 's/lisen/listen/' /etc/nginx/{d.blocked[0]}.conf",
            "cleanup": f"pcs resource cleanup {d.blocked[0]}", "clear": f"pcs resource clear {d.manual[0]}"}


def n_device(d, node: str) -> str:
    return (f"pcs stonith create power-{node} fence_redfish ip={ip(d, 'bmc')} \\\n"
            f"    username={d.bmc_user} password={d.bmc_password} ssl_insecure=1 \\\n"
            f"    systems_uri={redfish_bmc.system_uri(node)} pcmk_host_list={node} \\\n"
            "    op monitor interval=60s")


TIE_BREAKER = ("pcs cluster stop --force",
               "sed -i 's/^ *provider: corosync_votequorum/&\\n    auto_tie_breaker: 1/' /etc/corosync/corosync.conf",
               "pcs cluster start")


def db_create(d) -> str:
    return ("pcs --future resource create db ocf:heartbeat:mariadb \\\n"
            f"    node_list=\"db1 db2\" replication_user={REPL_USER} replication_passwd={d.repl_password} \\\n"
            "    promotable meta notify=true")


def db_address(d) -> list:
    return [f"pcs resource create db-ip ocf:heartbeat:IPaddr2 ip={vip(d, 'base')} cidr_netmask=24 \\\n"
            "    op monitor interval=10s",
            "pcs constraint colocation add db-ip with promoted db-clone score=INFINITY",
            "pcs constraint order promote db-clone then start db-ip"]


def db_client(d, statement: str) -> str:
    """What the application types: a statement through the address of the service."""
    return f"mariadb -h {vip(d, 'base')} -u {DB_USER} -p{d.app_password} {d.database} -e \"{statement}\""


def q_commands(d) -> list:
    """On q1, once pcsd runs on the three machines and the server on arbiter."""
    return [f"pcs host auth q1 q2 arbiter -u hacluster -p '{d.pair_password}'",
            "pcs quorum device add model net host=arbiter algorithm=ffsplit"]


def one_line(command: str) -> str:
    """A command of a solution as one line of shell."""
    return command.replace(" \\\n    ", " ")


# ---------------------------------------------------------------------------
# the course (the same text for every project: no value of the instance)
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("What a cluster is for"), tag="overview")
        + tr("""
A server stops one day: a power supply, a disk, a kernel update. With **high availability**, another machine takes its
services within seconds, without anybody being woken up. Moving one address is easy: VRRP (`keepalived`) does it with two
routers and a priority. A cluster manager answers harder questions:

- a service is several things (an address, a file system, a daemon) that must be **together** and start **in order**;
- a daemon may die while its machine is well: somebody must **watch** it;
- a machine that no longer answers may still be running: who has the right to replace it, and how to be **sure** that it
  is dead?

On Linux the usual answer is two programs, and a command to drive them:

| program | what it does |
|---------|--------------|
| **Corosync** | says which machines are alive, and whether they are a majority |
| **Pacemaker** | decides where each service runs, starts it, watches it, moves it |
| **pcs** | the command line for both (Red Hat, Debian); `crmsh` is the one of SUSE |

The machines of a cluster are its **nodes**. What Pacemaker manages is a **resource**. One node at a time, the *designated
controller* (DC), takes the decisions; any node can become it. The configuration of Pacemaker is one XML document, the
**CIB**, that all the nodes hold and keep identical: a command typed on one node is valid for all of them.

`crm_mon` shows the cluster live (`crm_mon -1`: once), and `pcs status` says a little more:

```
Node List:
  * Online: [ srv1 srv2 ]

Full List of Resources:
  * Resource Group: intra:
    * intra-ip    (ocf:heartbeat:IPaddr2):     Started srv1
    * intra-web   (systemd:apache2):   Started srv1

Daemon Status:
  corosync: active/enabled
  pacemaker: active/enabled
  pcsd: inactive/disabled
```

The machines run Debian 13: Corosync 3.1, Pacemaker 3.0, pcs 0.12.
""")
        + info_subtitle(tr("The members, and how they hear each other"), tag="membership")
        + tr("""
**The token.** The nodes pass a token to each other in a ring, several times per second. When it does not come back
within the **token timeout**, a node is missing. The others then agree on a new list of members, which takes another 1.2
times this delay (the *consensus*). The default is 3000 ms, plus 650 ms for each node beyond two: with three nodes, a dead
one is excluded after about eight seconds. A shorter timeout reacts faster, and takes a busy network for a failure; a
longer one lets the users wait.

**The links.** A cluster that talks over one cable has a single point of failure: when this cable is cut, every node
believes that the others are dead. The transport `knet` takes up to eight links and encrypts them. It uses one at a time
and changes to the next one when it fails, without losing a member.

**The files.** All of it is in `/etc/corosync/corosync.conf`, the **same** file on every node:

```
totem {
    version: 2
    cluster_name: demo
    transport: knet
    token: 10000
}

nodelist {
    node {
        ring0_addr: srv1
        ring1_addr: srv1-backup
        name: srv1
        nodeid: 1
    }
    ...
}

quorum {
    provider: corosync_votequorum
}
```

`ring0_addr` and `ring1_addr` are the addresses of the node on the first and on the second link. Three things decide who
hears whom:

- the **port**: UDP 5405 by default, the same everywhere, open in the firewall in both directions;
- the **key** `/etc/corosync/authkey`, the same file on every node;
- the **names**: each node looks for its own address in this file, and for a network card that has it. In its
  `/etc/hosts`, its own name must give the address of the network of the cluster, neither the 127.0.1.1 that the installer
  of Debian writes, nor an address that it had before. If not, Corosync talks to itself, or does not start at all.

**With `pcs`**, nobody writes these files by hand. Its daemon `pcsd` (TCP port 2224) receives them on each node. It lets in
the account `hacluster`, which the packages create without a password. On **each** node:

```
echo 'hacluster:Three-Blue-Boats' | chpasswd
systemctl start pcsd
```

Then on **one** of them:

```
pcs host auth srv1 srv2 srv3 -u hacluster -p Three-Blue-Boats
pcs cluster setup demo srv1 addr=192.0.2.1 addr=198.51.100.1 srv2 addr=192.0.2.2 addr=198.51.100.2 ...
pcs cluster start --all
pcs cluster enable --all
```

- After its name, a node has one `addr=` per link, in the same order for every node: an address, or a name that every node
  can resolve. Options follow the last node: `totem token=10000`, `quorum auto_tie_breaker=1`...
- `start` is for now, `enable` for every boot. `--all` asks the `pcsd` of the other nodes; without it, the command is for
  this node alone and needs no `pcsd`.
- `pcs cluster destroy --all` removes the cluster from its nodes.

Three commands to check:

| command | what it tells |
|---------|----------------|
| `corosync-quorumtool -s` | the members, their votes, the majority |
| `corosync-cfgtool -s` | each link, and which nodes it reaches (`connected`) |
| `corosync-cmapctl` | every setting; those in use start with `runtime.config` |
""")
        + info_subtitle(tr("The majority: quorum"), tag="quorum")
        + tr("""
A network that is cut and a machine that is dead look the same from the other side: silence. If each half went on by
itself, the same service would run twice: this is a **split brain**. So a group of nodes may only act when it has
**quorum**: more than half of the votes. Two groups cannot both have it.

| nodes | majority | nodes that may be lost |
|-------|----------|------------------------|
| 2 | 2 | 0 |
| 3 | 2 | 1 |
| 4 | 3 | 1 |
| 5 | 3 | 2 |

A fourth node adds nothing over three: clusters have an odd number of nodes when they can.

```
$ corosync-quorumtool -s
...
Expected votes:   3
Total votes:      1
Quorum:           2 Activity blocked
```

This node is alone: two votes are missing, it may not decide anything. Pacemaker writes *partition WITHOUT quorum*, and
what it does then is the property `no-quorum-policy`:

| value | without a majority, this side |
|-------|-------------------------------|
| `stop` (the default) | stops all its resources |
| `freeze` | keeps what it runs, and takes nothing from the other side |
| `ignore` | goes on as if it had the majority: a split brain is certain |

`pcs property config` shows the properties that were set, `pcs property set <name>=<value>` changes one, and `pcs property
set <name>=`, with nothing after the sign, brings its default back.

**An even number of nodes.** Cut in two equal halves, a cluster of four stops on both sides. The option
`auto_tie_breaker: 1` of the section `quorum` settles it in advance: at equality, and at equality only, the half that holds
the **lowest node number** goes on. (`auto_tie_breaker_node` chooses another one.) The option is read when Corosync starts,
and it must be the same everywhere, so it takes three steps:

1. stop the cluster on **all** the nodes: `pcs cluster stop --force` on each (a node that is stopped alone asks for
   `--force`, since the others may lose the majority);
2. change the file on all of them; or, with `pcsd`, `pcs quorum update auto_tie_breaker=1` on one;
3. start them again: `pcs cluster start` on each.

The flag `AutoTieBreaker` then shows in `corosync-quorumtool -s`.

**Two nodes** are a case of their own: section @@ref:arbiter@@.
""")
        + info_subtitle(tr("Resources and their agents"), tag="resources")
        + tr("""
Pacemaker knows nothing about web servers or addresses. It asks an **agent**, a small program that can *start*, *stop* and
*monitor* one kind of thing. The name of an agent tells where it comes from:

| name | what it is |
|------|------------|
| `ocf:heartbeat:IPaddr2` | an agent written for clusters, with parameters; about 140 of them |
| `systemd:apache2` | a unit of systemd, as it is: no parameter |
| `stonith:fence_ipmilan` | a fencing device, section @@ref:fencing@@ |

`pcs resource agents ocf:heartbeat` lists them, `pcs resource describe <agent>` gives the parameters of one. A service
address, for instance:

```
pcs resource create intra-ip ocf:heartbeat:IPaddr2 ip=192.0.2.80 cidr_netmask=24 op monitor interval=15s
```

- `IPaddr2` adds the address to the interface that is in the same network (`nic=` forces one), then tells the neighbours
  with ARP messages. `ip address show` on the node lists it as a second address.
- `op monitor interval=15s`: the resource is checked every 15 seconds. Without this operation, a daemon that dies stays
  dead: the cluster believes what it saw last.
- The names `intra-ip`, `intra-web` are yours; all the other commands use them.

**One master.** What the cluster manages, nobody else may start. A service that systemd also starts at boot runs on two
nodes at once: `systemctl disable` it on **every** node, and let Pacemaker ask systemd when it is time. The same goes for an
address written in `/etc/network/interfaces`.

**The same everywhere.** Pacemaker moves a *decision*, not files. The program and its configuration must be on each node;
the data are on a shared disk, or replicated (section @@ref:promotable@@).

| command | |
|---------|---|
| `pcs resource config [<name>]` | what is configured |
| `pcs resource update <name> <parameter>=<value>` | change a parameter; nothing after the sign removes it |
| `pcs resource disable <name>` / `enable` | stop it and keep it stopped (`target-role=Stopped`) / the end of it |
| `pcs resource delete <name>` | stop it and forget it |
| `pcs resource meta <name> <option>=<value>` | how the cluster treats it: sections @@ref:failures@@ and @@ref:maintenance@@ |
""")
        + info_subtitle(tr("Where, together, in which order: the constraints"), tag="constraints")
        + tr("""
Left alone, Pacemaker spreads the resources over the nodes. Three kinds of **constraints** say more:

| kind | example | meaning |
|------|---------|---------|
| location | `pcs constraint location intra prefers srv1=10` | a preference for a node |
| location | `pcs constraint location intra avoids srv3` | never there |
| colocation | `pcs constraint colocation add intra-web with intra-ip score=INFINITY` | `intra-web` goes where `intra-ip` is |
| order | `pcs constraint order intra-ip then intra-web` | the address first; the stops in the reverse order |

Colocation and order are **two different things**. With the first alone, the web server may start before its address; with
the second alone, they may start in the right order on two different nodes. A daemon that listens on the service address
needs both: it cannot open an address that its machine does not have (*Cannot assign requested address*).

**A group** says both in one word. Its members stay together, start in the order of the list and stop in the reverse
order:

```
pcs resource group add intra intra-ip intra-web
```

or, when a resource is created, `--group intra` at the end of `pcs resource create` (it goes to the end of the group). A
constraint, an option or a move can then name the group. If a member cannot start, the ones after it do not start either.

**Scores.** Each constraint gives points to a node, and the resource goes where the sum is the highest. `INFINITY` (one
million) means *must*, `-INFINITY` *never*: a minus infinity wins over everything. `avoids` is a location with
`-INFINITY`; a colocation of `-INFINITY` keeps two resources **apart**.

**Stickiness.** A resource also gives points to the node where it already runs: its `resource-stickiness`. Moving back is
one more cut for the users, and seldom useful. Example with a preference of 10 for `srv1`:

| | `srv1` | `srv2` | the service |
|---|---|---|---|
| both start, it runs nowhere yet | 10 | 0 | starts on `srv1` |
| `srv1` is lost | - | 0 | goes to `srv2` |
| `srv1` is back, stickiness 0 | 10 | 0 | returns to `srv1`: a second cut |
| `srv1` is back, stickiness 500 | 10 | 500 | stays on `srv2` |

```
pcs resource defaults update resource-stickiness=500
```

This is the default of all the resources. In a group, the stickiness of the members adds up.

`pcs constraint --full` lists the constraints **with their names**, which `pcs constraint delete <name>` needs.
""")
        + info_subtitle(tr("Asking what would happen"), tag="simulate")
        + tr("""
`crm_simulate` runs the scheduler of Pacemaker, the real one, on a copy of the state of the cluster. It answers "what if"
and touches nothing:

```
$ crm_simulate -L -S -d srv1
...
Transition Summary:
  * Start      intra-ip     (    srv2 )
  * Start      intra-web    (    srv2 )
...
Revised Cluster Status:
  * Node List:
    * Online: [ srv2 ]
    * OFFLINE: [ srv1 ]
```

| option | |
|--------|---|
| `-L` | start from the live cluster |
| `-S` | play what the scheduler decides, and show the result |
| `-d <node>` / `-u <node>` | this node goes down / comes up |
| `-i intra-web_monitor_15000@srv1=7` | this check answers 7, *not running* (the interval is in milliseconds) |
| `-s` | show the scores: why a resource goes to one node and not to the other |
| `-O <file>`, then `-x <file>` | write the state after, and start from it: several events in a row |

It knows the rules, not the world: it cannot tell that a program is missing on `srv2`, nor how long a start takes. A real
test, on a quiet day, stays necessary.
""")
        + info_subtitle(tr("When something fails"), tag="failures")
        + tr("""
Pacemaker does not treat all the failures in the same way:

| what fails | what follows |
|------------|--------------|
| a **check** (the daemon died) | one failure is counted; the resource is started again **on the same node** |
| a **start** | the count goes to `INFINITY` at once: never again on this node; the next node is tried |
| a **stop** | nobody knows what still runs: the node is fenced (without fencing, the resource is blocked) |
| the **node** | its resources start elsewhere, once it is fenced |

Two *meta attributes* of a resource, or of a group, change the first line:

- `migration-threshold=5`: after five failures on a node, the resource leaves it. By default it never does: a daemon that
  crashes every minute is started again every minute, on the same node.
- `failure-timeout=2h`: the failures are forgotten when none came for two hours. By default they are never forgotten. A
  number without a unit is in seconds.

```
pcs resource meta intra migration-threshold=5 failure-timeout=2h
```

**Reading a failure.**

```
Failed Resource Actions:
  * intra-web start on srv2 returned 'Error occurred' (failed) at Mon Mar  2 10:12:45 2026 after 2.756s
```

The cluster knows *what* failed, *where* and *when*; it does not know why. The reason is with the program itself, **on that
node**: `journalctl -u apache2` for a systemd unit, `/var/log/pacemaker/pacemaker.log` for an agent.

**Making it forget.** After a repair, a resource that could not start stays stopped: every node still has its infinite
count. `pcs resource failcount` shows the counts, and

```
pcs resource cleanup intra
```

erases them with the failed actions, so that the cluster tries again at once. Without a name, it does so for all the
resources. A cleanup repairs nothing: if the cause is still there, the failure is back a few seconds later.
""")
        + info_subtitle(tr("Maintenance: who does what"), tag="maintenance")
        + tr("""
An administrator who stops a daemon by hand sees it come back within seconds: the cluster believes in a failure. Before
working on a machine or on a service, tell the cluster:

| command | the services | does the cluster watch? |
|---------|--------------|-------------------------|
| `pcs node standby srv2` | leave `srv2`, which stays a member and votes | yes, on the other nodes |
| `pcs node maintenance srv2` | stay on `srv2` as they are | not on `srv2` |
| `pcs resource unmanage intra` | this one stays as it is | not this one; the others, yes |
| `pcs property set maintenance-mode=true` | all stay as they are | nothing at all |
| `pcs resource disable intra` | this one stops everywhere | - |
| `pcs cluster stop` (on `srv2`) | leave `srv2`, which leaves the cluster | yes, on the other nodes |

The way back: `pcs node unstandby`, `pcs node unmaintenance`, `pcs resource manage`, `pcs property set maintenance-mode=`,
`pcs resource enable`, `pcs cluster start`. All but the last one survive a reboot: a standby that somebody forgot is a
cluster without a second node.

**Moving a service by hand.**

- `pcs resource move intra` sends it to another node. To do so, `pcs` writes a location constraint, and removes it once the
  service has moved.
- `pcs resource ban intra srv2` forbids a node, and the constraint **stays**. Older versions of `pcs`, `crmsh` and
  `crm_resource --move` leave theirs too.

Such a constraint has a name in `cli-ban-` or `cli-prefer-`. Forgotten, it shows on the day when `srv1` fails and nothing
starts on `srv2`. `pcs constraint --full` shows them, `pcs resource clear intra` removes those of a resource.
""")
        + info_subtitle(tr("Fencing: being sure that a node is dead"), tag="fencing")
        + tr("""
A node does not answer any more. Is it off, or does it still write on the shared disk behind a broken cable? Taking its
services without knowing means two masters for the same data. The cluster does not guess: it **makes sure**, by switching
the machine off. This is **fencing**, or STONITH (*shoot the other node in the head*). Only then do its services start
elsewhere. Until then the node is `UNCLEAN (offline)`, and its resources wait.

What can switch a machine off without its help:

| device | agent |
|--------|-------|
| its management controller (BMC): iDRAC, iLO... | `fence_ipmilan`, `fence_redfish` |
| the hypervisor of a virtual machine | `fence_virsh`, `fence_vmware_rest` |
| a power strip that listens to the network | `fence_apc_snmp` |
| a shared disk and a watchdog in the machine | `fence_sbd` |

The controller must not depend on what it switches off: a network card of its own, on a network of its own. **Redfish** is
the present standard for BMCs: HTTPS and JSON. Each machine is a *system* with a URI, such as `/redfish/v1/Systems/42`,
which has a `PowerState` and accepts `ForceOff` and `On`.

**Try the agent by hand first**, outside the cluster:

```
$ fence_redfish --ip=203.0.113.9 --username=admin --password=Quiet-Harbour --ssl-insecure \\
      --systems-uri=/redfish/v1/Systems/42 --action=status
Status: ON
```

| message | cause |
|---------|-------|
| *CERTIFICATE_VERIFY_FAILED* | nobody signed the certificate of the BMC: `--ssl-insecure`, or give it a real one |
| *Unable to get PowerState* | wrong user, wrong password, or wrong URI |
| *Connection refused*, *timed out* | wrong address, or a network that does not reach the BMC |

**Then in the cluster**, the same options without the dashes, one device per node:

```
pcs stonith create power-srv1 fence_redfish ip=203.0.113.9 username=admin password=Quiet-Harbour ssl_insecure=1 \\
    systems_uri=/redfish/v1/Systems/42 pcmk_host_list=srv1 op monitor interval=2m
pcs property set stonith-enabled=true
```

- `pcmk_host_list` names the node that this device switches off. A wrong name here, and the cluster shoots the healthy one.
- `op monitor` asks the BMC for the state regularly: a fencing device that has been broken for a year is found on the very
  day when it is needed.
- `stonith-enabled=true` is the default. With it and without a device, **no** resource starts: *No stonith devices and
  stonith-enabled is not false*. Tutorials then say `stonith-enabled=false`; Pacemaker says what this does: *unresponsive
  nodes are immediately assumed to be harmless*.

`pcs stonith fence srv1` fences a node on purpose, the only real test. `pcs stonith history` lists what was done:

```
reboot of srv1 successful: delegate=srv2, client=stonith_admin.880, origin=srv2, completed='2026-03-02 10:20:43Z'
```

By default the node is switched off and on again. If the cluster starts at boot, it comes back as a member. A side without
a majority may not fence: with quorum **and** fencing, one side stops by itself, and the other one makes sure of it.
""")
        + info_subtitle(tr("A database: one primary, one replica"), tag="promotable")
        + tr("""
A web server without data runs anywhere. A database has a state: two copies that both accept writes are no copies any
more. Usually **one** server, the *primary*, takes the writes, and sends them to the *replicas*. When the primary is lost,
a replica must be **promoted**, once and only once: a job for a cluster.

A **clone** is a resource that runs on several nodes. A **promotable** clone has two roles: `Promoted` on one node,
`Unpromoted` on the others (*Master* and *Slave* in old documents). The agent `ocf:heartbeat:mariadb` knows what each role
means for MariaDB: it starts the server read-only, points the replicas to the primary, and at a promotion stops the
replication and opens the writes. It needs:

- the binary log and a different `server_id` on each server, and the same data at the start;
- an account for the replication, which it also uses to administer it;
- GTIDs, the numbers `domain-server-sequence` of the transactions: comparing them, it promotes the server that has
  received the most.

```
pcs --future resource create sql ocf:heartbeat:mariadb node_list="srv1 srv2" \\
    replication_user=sync replication_passwd=Paper-Lantern \\
    op monitor interval=20s timeout=30s op monitor interval=10s timeout=30s role=Promoted \\
    promotable meta notify=true
```

- Each role has a check of its own, and their intervals must differ.
- `notify=true` makes the cluster tell every instance what happens to the others. This agent does not work without it, and
  it is an option of the **clone** (`sql-clone`), not of the database. After `promotable`, `pcs --future` gives the options
  to the clone; without `--future`, the present version gives them to the database.

The applications know one address, which must follow the primary. The constraints name the **role**:

```
pcs resource create sql-ip ocf:heartbeat:IPaddr2 ip=192.0.2.90 cidr_netmask=24
pcs constraint colocation add sql-ip with promoted sql-clone score=INFINITY
pcs constraint order promote sql-clone then start sql-ip
```

Without the second one, the address arrives on a server that still refuses to write.

```
  * Clone Set: sql-clone [sql] (promotable):
    * Promoted: [ srv1 ]
    * Unpromoted: [ srv2 ]
  * sql-ip      (ocf:heartbeat:IPaddr2):     Started srv1
```

**When the primary is lost**, Corosync must miss it, then the replica asks for the promotion at its next check: count
half a minute or so. When the old primary returns, it becomes a replica and catches up.

This replication is **asynchronous**: a primary confirms a write before the replica has it. What it confirmed in its last
instants can be lost with it. And a primary that is cut off, but alive, goes on accepting writes unless it is fenced.
""")
        + info_subtitle(tr("Two nodes, and an arbiter"), tag="arbiter")
        + tr("""
With two nodes, the majority is two: losing one stops everything. Corosync therefore has a special mode, `two_node: 1`,
that `pcs` sets by itself: one vote is enough. When the network between the nodes is cut, **both** sides have quorum. Only
fencing decides then, and the fastest shoots first. After a boot, a node waits until it has seen the other one once
(`wait_for_all`), so that it does not fence it for nothing.

A better way is a third vote, on a machine that runs no service: the **quorum device**.

| machine | program | role |
|---------|---------|------|
| the arbiter | `corosync-qnetd` (TCP port 5403) | hears both nodes, gives its vote to one side |
| each node | `corosync-qdevice` | connects to the arbiter |

The arbiter is not a node: it has neither Corosync nor Pacemaker, and may serve several clusters. It should not share a
room, a switch or a power supply with either node.

On the arbiter, `corosync-qnetd` needs certificates (`pcs qdevice setup model net` makes them, unless the package did),
and must start at every boot. `pcsd` runs on the three machines for the time of the set-up. Then on one of the nodes:

```
pcs host auth srv1 srv2 judge -u hacluster -p Three-Blue-Boats
pcs quorum device add model net host=judge algorithm=lms
```

`pcs` removes `two_node`, copies the certificates and starts `corosync-qdevice` on both nodes. The algorithm decides who
gets the vote:

| algorithm | the vote goes to | for |
|-----------|------------------|-----|
| `ffsplit` (*fifty-fifty split*) | exactly one side; at equality, the one with the lowest node number | an even number of nodes |
| `lms` (*last man standing*) | one side, even a single node: the device then counts for several votes | a cluster that must go on with its last node |

`pcs quorum status` shows three votes and the flag `Qdevice`, `pcs quorum device status` the connection (`State:
Connected`), and `corosync-qnetd-tool -l`, on the arbiter, its clients. If the arbiter is lost, two votes of three remain:
the service goes on, and nobody notices. It must be watched as well.
""")
        + info_subtitle(tr("Finding what is wrong"), tag="diagnose")
        + tr("""
From the bottom to the top: a resource cannot start on a node that is no member.

| question | command |
|----------|---------|
| 1. Do Corosync and Pacemaker run on this node, and at boot? | `systemctl status corosync pacemaker` |
| 2. Whom does this node see? | `corosync-quorumtool -s`, `corosync-cfgtool -s` |
| 3. What does the cluster complain about? | `pcs status --full` |
| 4. Was the resource tried? | a *failed action*: yes; none: something forbids it |
| 5. It was tried: why did it fail? | `journalctl -u <unit>` on the node of the failed action |
| 6. It was not: what forbids it? | `pcs resource config`, `pcs constraint --full`, `pcs property config` |
| 7. It is repaired: does the cluster know? | `pcs resource cleanup` |

**A node that does not join.** Always look from **both** sides. A node whose Corosync runs and counts one member, itself,
does not hear the others: another port, another key, a firewall. A node that Corosync counts and that Pacemaker shows
`OFFLINE` runs one without the other.

**What the messages mean:**

| message | cause |
|---------|-------|
| *Quorum: 2 Activity blocked* | this side has no majority |
| *Totem is unable to form a cluster because of an operating system or network fault* | a firewall, or a name that gives 127.0.1.1 |
| *Connection to cluster failed: Connection refused* | Pacemaker does not run on this node |
| *Address already in use* | another program listens there: often the same service, started by systemd |
| *Cannot assign requested address* | the program started without its address: order, or colocation |
| *Device "eth9" does not exist* | a wrong `nic` in the resource of the address |
| *Unable to invoke systemd DBus method* | the unit is masked, or does not exist on this node |
| `(disabled)`, `(unmanaged)`, `(maintenance)`, `standby` in `pcs status` | somebody asked for it |

**Trying by hand.** `pcs resource debug-start <name>` runs an `ocf:` agent on this node and shows its messages; for a systemd
unit, `systemctl start <unit>` does the same. Stop what you started, then give it back to the cluster with a cleanup.

**The logs**: `/var/log/corosync/corosync.log`, `/var/log/pacemaker/pacemaker.log` (long: the lines of `pacemaker-schedulerd`
on the DC say what was decided), and `journalctl -u corosync -u pacemaker`, which has the essential of both.
""")
        + info_subtitle(tr("The commands on one page"), tag="commands")
        + tr("""
| to do | `pcs` | `crmsh` (SUSE) |
|-------|-------|----------------|
| the state | `pcs status --full` | `crm status` |
| the configuration | `pcs config` | `crm configure show` |
| create a resource | `pcs resource create n ocf:... op monitor interval=10s` | `crm configure primitive n ocf:... op monitor interval=10s` |
| a group | `pcs resource group add g a b` | `crm configure group g a b` |
| a preference | `pcs constraint location g prefers srv1=10` | `crm configure location l g 10: srv1` |
| together | `pcs constraint colocation add b with a score=INFINITY` | `crm configure colocation c inf: b a` |
| in order | `pcs constraint order a then b` | `crm configure order o Mandatory: a b` |
| a property | `pcs property set stonith-enabled=true` | `crm configure property stonith-enabled=true` |
| empty a node | `pcs node standby srv2` | `crm node standby srv2` |
| forget the failures | `pcs resource cleanup g` | `crm resource cleanup g` |

Below both of them are the tools of Pacemaker, the same everywhere: `crm_mon`, `crm_resource`, `crm_simulate`, `crm_verify -L
-V` (is the configuration valid?), `cibadmin -Q` (the CIB in XML), `stonith_admin`.

| file | |
|------|---|
| `/etc/corosync/corosync.conf` | the nodes, the links, the votes; the same everywhere |
| `/etc/corosync/authkey`, `/etc/pacemaker/authkey` | the keys; the same everywhere |
| `/var/lib/pacemaker/cib/` | the CIB; **never** edited by hand while the cluster runs |
| `/etc/corosync/qnetd/` (on an arbiter) | its certificates |

`pcs config backup <file>` keeps the whole configuration in one archive: do it before a change that you are not sure of.

- `man pcs`, `man corosync.conf`, `man votequorum`, `man crm_simulate`
- *Clusters from Scratch* and *Pacemaker Explained*: <https://clusterlabs.org/projects/pacemaker/doc/>
""")
    )


# ---------------------------------------------------------------------------
# topology and states
# ---------------------------------------------------------------------------

EMPTY_RESOURCES = ("cibadmin --replace -o constraints -X '<constraints/>'; "
                   "cibadmin --replace -o resources -X '<resources/>'; "
                   f"{pacemaker.wait_settled_cmd(30)}")
# the instance of the database that runs on this node is the primary
IS_PRIMARY = "crm_mon -1 2>/dev/null | grep -q \"Promoted: \\[ $(hostname) \\]\""


def cib_section(tag: str, elements) -> str:
    return f"<{tag}>{''.join(elements)}</{tag}>\n"


class NetScheme(NetScheme0):
    _machine_specs = {
        **{name: {**SERVER, "weight": WEIGHTS[key], "color": COLORS[key]} for key, names in CLUSTERS.items()
           for name in names},
        "arbiter": {**SERVER, "weight": WEIGHTS["arbiter"], "color": COLORS["pair"]},
        "patch": {**PLAIN, "color": COLORS["rooms"]},
        # given: the power of the nodes is asked over the network, never on this machine
        "bmc": {**PLAIN, "weight": 4, "color": "lightgrey", "allow_connection": False},
        "client": {**PLAIN, "color": "white"},
        "probe": {**PLAIN, "hidden": True, "allow_connection": False},          # the grader's client
    }
    _network_specs = {"lan": {"color": "lightcyan"}, "ring": {"color": "lightyellow"}, "room_b": {"color": "plum"},
                      "mgmt": {"color": "lightgrey"}}
    _topology = {
        "lan": {**{name: 0 for name in ON_THE_LAN if name not in ROOM_B}, "patch": 0},
        "room_b": {**{name: 0 for name in ROOM_B}, "patch": 1},
        "ring": {name: 1 for name in CLUSTERS["new"]},
        "mgmt": {**{name: 1 for name in CLUSTERS["rooms"]}, "bmc": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()

    def _cmds(self, machine, commands, **kwargs):
        for command in commands:
            self.cmd(machine, command, **kwargs)

    # ---- initial: addresses, the given clusters with their services and their faults, the test tools ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for name in ON_THE_LAN + ("bmc",):
            links = [getattr(d.ips, one) for one in (name, f"{name}_ring", f"{name}_mgmt") if hasattr(d.ips, one)]
            set_net_config_entry(self, name, [([link], []) for link in links])
        for name in ON_THE_LAN:
            self.file(name, "/etc/hosts", hosts_file(d))
        for name in SERVERS:
            self.cmd(name, WAIT_FOR_SYSTEMD_CMD, timeout=40)
            # before anything else: a write in /proc/sysrq-trigger must not reach the host
            self.cmd(name, "systemctl start ha-node")
        for name in NODES:
            self._initial_power(name)
            pacemaker.install_probe(self, name)
        self._initial_rooms()
        self._initial_services()
        self._initial_databases()
        for name in CLUSTERS["pair"] + ("arbiter",):
            change_password(self, name, "hacluster", d.pair_password)
        self.cmd("arbiter", pacemaker.qnetd_keys_cmd())
        for key in GIVEN_CLUSTERS:
            for name in CLUSTERS[key]:
                pacemaker.write_cluster(self, name, given_corosync_conf(d, key), given_cib(d, key))
        self._initial_faults()
        for key in GIVEN_CLUSTERS:
            for name in CLUSTERS[key]:
                self.cmd(name, "true" if name == "t2" else pacemaker.start_cluster_cmd(), step=2, timeout=60)
            if key != "tickets":
                self.cmd(CLUSTERS[key][0], pacemaker.wait_nodes_cmd(CLUSTERS[key], 60), step=3, timeout=70)
        self._initial_second_ticket_node()

    def _initial_power(self, name):
        d = self.data
        if name in CLUSTERS["rooms"]:
            pacemaker.install_power_agent(self, name, nonce(d, "power"), listen=ip(d, f"{name}_mgmt"), keep=["eth1"])
        else:
            pacemaker.install_power_agent(self, name, nonce(d, "power"))

    def _initial_rooms(self):
        d = self.data
        self.file("patch", ROOMS_PATH, ROOMS_SCRIPT, permissions=0o755)
        self._cmds("patch", ["ip link add br0 type bridge", "ip link set eth0 master br0", "ip link set eth1 master br0",
                             "ip link set eth0 up; ip link set eth1 up; ip link set br0 up"])
        pacemaker.install_bmc(self, "bmc", d.bmc_user, d.bmc_password, nonce(d, "power"),
                              {name: ip(d, f"{name}_mgmt") for name in CLUSTERS["rooms"]})

    def _initial_services(self):
        d = self.data
        for name in CLUSTERS["web"]:
            self.cmd(name, "rm -f /etc/nginx/sites-enabled/default")
            self.file(name, NGINX_SITE, f"server {{\n    listen {vip(d, 'web')}:80;\n    location / {{\n"
                                        f"        return 200 \"site {d.page} from $hostname\\n\";\n    }}\n}}\n")
            # what the package does when it is installed on a machine of its own
            self.cmd(name, "systemctl enable nginx >/dev/null 2>&1")
        for key in ("ops", "rooms", "tickets"):
            for node in CLUSTERS[key]:
                for name, text, address in given_services(d, key):
                    port = d.second_port if key == "tickets" and name == d.second[0] else 80
                    directive = "lisen" if key == "ops" and name == d.blocked[0] else "listen"
                    self.file(node, f"/etc/nginx/{name}.conf", service_conf(name, address, text, port, directive))
                    self.file(node, f"/usr/lib/systemd/system/{name}.service", service_unit(name))
                    if key != "tickets" or name != d.second[0] or d.start_fault != "directory":
                        self.cmd(node, f"mkdir -p /var/log/{name}")
                self.cmd(node, "systemctl daemon-reload")

    def _initial_databases(self):
        for name in CLUSTERS["base"]:
            self.cmd(name, "systemctl disable --now mariadb >/dev/null 2>&1; true")
            self.file(name, DB_CONF, database_conf(name))
            self.file(name, "/root/.seed.sql", ";\n".join(database_seed(self.data)) + ";\n", permissions=0o600)
            self.cmd(name, "systemctl start mariadb && mariadb < /root/.seed.sql; rm -f /root/.seed.sql; "
                           "systemctl stop mariadb", timeout=60)

    def _initial_faults(self):
        """The faults of part 6 that are not in the configuration of the cluster."""
        d = self.data
        second = d.second[0]
        for name in ("t1", "t2"):
            if d.start_fault == "taken_port":
                self.cmd(name, "rm -f /etc/nginx/sites-enabled/default")
                self.file(name, NGINX_SITE, f"# a trial of last week\nserver {{\n    listen {d.second_port};\n"
                                            "    return 200 \"trial page\\n\";\n}\n")
                self.cmd(name, "systemctl enable --now nginx >/dev/null 2>&1")
            if d.start_fault == "masked":
                self.cmd(name, f"systemctl mask {second}.service >/dev/null 2>&1")
        if d.join_fault == "port":
            self.file("t2", pacemaker.COROSYNC_CONF, given_corosync_conf(d, "tickets", port=OTHER_PORT))
        if d.join_fault == "hosts":
            self.file("t2", "/etc/hosts", hosts_file(d, wrong="t2"))
        if d.join_fault == "firewall":
            self.file("t2", "/etc/nftables.conf", firewall_file())
            self.cmd("t2", "systemctl enable nftables >/dev/null 2>&1; nft -f /etc/nftables.conf")

    def _initial_second_ticket_node(self):
        """t1 and t3 are a cluster before t2 starts, as it is after a node came back broken."""
        self.cmd("t1", "for i in $(seq 100); do crm_mon -1 2>/dev/null | grep -q 'Online: \\[ t1 t3 \\]' && break; "
                       "sleep 0.5; done", step=3, timeout=60)
        if self.data.join_fault == "pacemaker":
            self.cmd("t2", "systemctl enable corosync >/dev/null 2>&1; systemctl start corosync", step=4)
        else:
            # with a wrong name Corosync refuses to start: that is the fault
            self.cmd("t2", pacemaker.start_cluster_cmd() + " 2>/dev/null; true", step=4, timeout=60)

    # ---- one helper per part, used by its solve_ state and by final ----

    def _solve_part1(self):
        d = self.data
        for name in CLUSTERS["new"]:
            self._cmds(name, [pacemaker.clean_cluster_cmd(), set_password(d.new_password), "systemctl start pcsd"],
                       timeout=60)
        self._cmds("a1", [f"{one_line(command)} >/dev/null" for command in a_commands(d)], step=2, timeout=120)
        for name in CLUSTERS["new"]:
            self.cmd(name, STOP_PCSD, step=3)

    def _solve_part2(self):
        d = self.data
        for name in CLUSTERS["web"]:
            self.cmd(name, "systemctl disable nginx >/dev/null 2>&1")
        self.cmd("w1", EMPTY_RESOURCES, timeout=60)
        self._cmds("w1", [f"{one_line(command)} >/dev/null 2>&1" for command in w_placement(d)[:1] + w_resources(d)
                          + w_placement(d)[1:]], step=2, timeout=60)
        self.cmd("w1", pacemaker.wait_settled_cmd(40), step=2, timeout=60)

    def _solve_part3(self):
        commands = o_commands(self.data)
        for name in CLUSTERS["ops"]:
            self.cmd(name, commands["repair"])
        self._cmds("o1", [f"{commands[key]} >/dev/null 2>&1; true"
                          for key in ("unmanage", "clear", "failures", "standby", "cleanup")], step=2, timeout=60)
        self.cmd("o1", pacemaker.wait_settled_cmd(40), step=2, timeout=60)

    def _solve_part4(self):
        d = self.data
        self.cmd("patch", f"{ROOMS_PATH} join >/dev/null")
        for name in CLUSTERS["rooms"]:
            self.cmd(name, "systemctl stop pacemaker corosync", timeout=90)
            self.file(name, pacemaker.COROSYNC_CONF, given_corosync_conf(d, "rooms", {"auto_tie_breaker": 1}))
            self.cmd(name, pacemaker.start_cluster_cmd(), step=2, timeout=60)
        self.cmd("n1", pacemaker.wait_nodes_cmd(CLUSTERS["rooms"], 80), step=3, timeout=90)
        self.cmd("n1", "for r in $(cibadmin -Q --xpath \"//primitive[@class='stonith']\" 2>/dev/null "
                       "| grep -o 'primitive id=\"[^\"]*' | cut -d'\"' -f2); do pcs stonith delete $r --force; done "
                       ">/dev/null 2>&1; true", step=3, timeout=60)
        self._cmds("n1", [f"{one_line(n_device(d, name))} >/dev/null 2>&1" for name in CLUSTERS["rooms"]], step=4,
                   timeout=60)
        self._cmds("n1", [pacemaker.wait_settled_cmd(60), "pcs property set stonith-enabled=true",
                          "pcs property set no-quorum-policy=", "pcs stonith fence n4 >/dev/null 2>&1; sleep 12",
                          pacemaker.wait_nodes_cmd(CLUSTERS["rooms"], 80), pacemaker.wait_settled_cmd(60)],
                   step=4, timeout=90)

    def _solve_part5(self):
        d = self.data
        ready = ("for i in $(seq 120); do crm_mon -1 2>/dev/null | grep -q 'Unpromoted: \\[ db' && "
                 f"{db_client(d, 'SELECT 1')} >/dev/null 2>&1 && break; sleep 0.5; done")
        self.cmd("db1", EMPTY_RESOURCES, timeout=60)
        self._cmds("db1", [f"{one_line(command)} >/dev/null 2>&1" for command in [db_create(d), *db_address(d)]] + [ready],
                   step=2, timeout=90)
        for name in CLUSTERS["base"]:
            # a row on the first primary, the loss of it, a row on the new one
            insert = f"INSERT INTO {d.table} (note) VALUES ('{{}}')"
            self.cmd(name, f"if {IS_PRIMARY}; then {db_client(d, insert.format('before the loss'))}; sleep 1; power-cut; "
                           f"else for i in $(seq 160); do {IS_PRIMARY} && {db_client(d, insert.format('after the loss'))} "
                           "2>/dev/null && break; sleep 0.5; done; fi >/dev/null", step=3, timeout=100)
            self.cmd(name, "power-back >/dev/null", step=4)
            self.cmd(name, f"if {IS_PRIMARY}; then {ready}; fi", step=5, timeout=90)

    def _solve_part6(self):
        """The three tickets, whatever their faults were."""
        d = self.data
        second = d.second[0]
        for name in ("t1", "t2"):
            self._cmds(name, ["systemctl disable --now nginx >/dev/null 2>&1; true",
                              f"systemctl unmask {second}.service >/dev/null 2>&1; true", f"mkdir -p /var/log/{second}"])
        self.file("t2", "/etc/hosts", hosts_file(d))
        self.cmd("t2", "systemctl disable nftables >/dev/null 2>&1; nft delete table inet hardening 2>/dev/null; true")
        self.file("t2", pacemaker.COROSYNC_CONF, given_corosync_conf(d, "tickets"))
        self.cmd("t2", "systemctl enable corosync pacemaker >/dev/null 2>&1; systemctl stop pacemaker corosync; "
                       "systemctl start corosync pacemaker", timeout=90)
        self.cmd("t1", pacemaker.wait_nodes_cmd(CLUSTERS["tickets"], 60), step=2, timeout=70)
        for section, elements in (("resources", tickets_resources(d)), ("constraints", tickets_constraints(d))):
            self.file("t1", f"/root/.{section}.xml", cib_section(section, elements), step=2)
        self.cmd("t1", "cibadmin --replace -o constraints -X '<constraints/>'; "
                       "cibadmin --replace -o resources -x /root/.resources.xml; "
                       "cibadmin --replace -o constraints -x /root/.constraints.xml; rm -f /root/.*.xml; "
                       "pcs resource cleanup >/dev/null 2>&1; " + pacemaker.wait_settled_cmd(40), step=3, timeout=80)

    def _solve_bonus(self):
        d = self.data
        for name in CLUSTERS["pair"] + ("arbiter",):
            self._cmds(name, [set_password(d.pair_password), "systemctl start pcsd"], timeout=60)
            self.cmd(name, STOP_PCSD, step=3)
        self.cmd("arbiter", "systemctl enable --now corosync-qnetd >/dev/null 2>&1")
        self.cmd("q1", q_commands(d)[0] + " >/dev/null", step=2, timeout=60)
        self.cmd("q1", "pcs quorum device remove >/dev/null 2>&1; true", step=2, timeout=60)
        self.cmd("q1", q_commands(d)[1] + " >/dev/null 2>&1", step=2, timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the cluster of a1, a2 and a3)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the address and the web server of w1 and w2)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the maintenance of o1, o2 and o3)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (fencing and tie-breaker of n1 to n4)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the MariaDB primary, and one failover)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the three tickets)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the arbiter of q1 and q2)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included (the lab has no form)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# part 6: the texts of the drawn faults (a hint, then the solution)
# ---------------------------------------------------------------------------


def block(commands) -> str:
    """The commands of a solution, one per line of a code block."""
    return "\n".join(commands)


def join_hint(d):
    return {
        "port": tr("\n- Ticket 1: Corosync runs on `t2` and sees nobody. In its `corosync.conf`, the section `interface` "
                   "names another port than the one of the other nodes. Remove this section, then restart the cluster of "
                   "`t2` (`pcs cluster stop --force`, `pcs cluster start`).\n"),
        "firewall": tr("\n- Ticket 1: Corosync runs on `t2` and sees nobody. `nft list ruleset` on `t2`: the table "
                       "`hardening` drops the port of Corosync. Remove the table, and what loads it at boot "
                       "(`/etc/nftables.conf`).\n"),
        "hosts": tr("\n- Ticket 1: Corosync does not start on `t2`. The line of `t2` in **its own** `/etc/hosts` gives an "
                    "address of a network that this machine has left. Correct it, then start the cluster of `t2`.\n"),
        "pacemaker": tr("\n- Ticket 1: Corosync runs on `t2`, Pacemaker does not, and nothing starts it at boot: "
                        "`pcs cluster enable` and `pcs cluster start` on `t2`.\n"),
    }[d.join_fault]


def start_hint(d):
    return {
        "taken_port": tr("- Ticket 2: *Address already in use*. On `t1` and `t2`, the nginx of the system, started by systemd, "
                         "listens on the port of this service: `systemctl disable --now nginx` on both, then "
                         "`pcs resource cleanup`.\n"),
        "directory": tr("- Ticket 2: the web server cannot open its error log: its directory is missing on `t1` and `t2`. "
                        "Create it on both, then `pcs resource cleanup`.\n"),
        "disabled": tr("- Ticket 2: nobody tried to start it. `pcs resource config` shows `target-role=Stopped`: somebody "
                       "disabled the group; `pcs resource enable` ends it.\n"),
        "masked": tr("- Ticket 2: the unit is *masked* on `t1` and `t2`: nothing can start it, the cluster neither. "
                     "`systemctl unmask` on both, then `pcs resource cleanup`.\n"),
    }[d.start_fault]


def place_hint(d):
    return {
        "address": tr("- Ticket 3: the resource of the address holds another address than the documentation. "
                      "`pcs resource update` changes a parameter; then `pcs resource cleanup`.\n"),
        "interface": tr("- Ticket 3: the parameter `nic` of the address names an interface that does not exist. "
                        "`pcs resource update <resource> nic=` (nothing after the sign) removes it; then "
                        "`pcs resource cleanup`.\n"),
        "order": tr("- Ticket 3: the order constraint is reversed: the web server first, then its address. Remove it "
                    "(`pcs constraint delete <name>`), write the right one, then `pcs resource cleanup`.\n"),
        "apart": tr("- Ticket 3: the colocation constraint has the score `-INFINITY`: the two resources may never be "
                    "together. Remove it (`pcs constraint delete <name>`) and write the right one.\n"),
    }[d.place_fault]


def join_repair(d) -> list:
    return {
        "port": ["pcs cluster stop --force", f"sed -i '/^ *interface {{/,/}}/d' {pacemaker.COROSYNC_CONF}",
                 "pcs cluster start"],
        "firewall": ["nft delete table inet hardening", "systemctl disable nftables", "rm /etc/nftables.conf"],
        "hosts": [f"sed 's/^.* t2$/{ip(d, 't2')} t2/' /etc/hosts > /tmp/hosts", "cat /tmp/hosts > /etc/hosts",
                  "pcs cluster start"],
        "pacemaker": ["pcs cluster enable", "pcs cluster start"],
    }[d.join_fault]


def start_repair(d) -> tuple:
    """The commands on t1 and t2, then those on t1 alone."""
    name = d.second[0]
    cleanup = [f"pcs resource cleanup {name}"]
    return {
        "taken_port": (["systemctl disable --now nginx"], cleanup),
        "directory": ([f"mkdir /var/log/{name}"], cleanup),
        "disabled": ([], [f"pcs resource enable {name}"]),
        "masked": ([f"systemctl unmask {name}"], cleanup),
    }[d.start_fault]


def place_repair(d) -> list:
    name = d.third[0]
    cleanup = "pcs resource cleanup"
    return {
        "address": [f"pcs resource update {name}-ip ip={vip(d, 'third')}", cleanup],
        "interface": [f"pcs resource update {name}-ip nic=", cleanup],
        "order": [f"pcs constraint delete order-{name}-web-{name}-ip-mandatory",
                  f"pcs constraint order {name}-ip then {name}-web", cleanup],
        "apart": [f"pcs constraint delete colocation-{name}-web-{name}-ip--INFINITY",
                  f"pcs constraint colocation add {name}-web with {name}-ip score=INFINITY", cleanup],
    }[d.place_fault]


def join_text(d):
    return {
        "port": tr("""
**Ticket 1.** Corosync runs on `t2`, alone: its file sends and listens on the port {other} (`mcastport`), the others on
{port}, the default. On `t2`:

```
{repair}
```
"""),
        "firewall": tr("""
**Ticket 1.** Corosync runs on `t2`, alone: a firewall table drops the UDP port {port} in both directions. On `t2`:

```
{repair}
```
"""),
        "hosts": tr("""
**Ticket 1.** Corosync does not start on `t2`: `corosync.conf` calls the nodes by their names, and `/etc/hosts` of `t2`
gives its own name an address of another network, which the machine has left: Corosync finds no interface to use.
(`/etc/hosts` is mounted in a container: it is written again, not replaced.) On `t2`:

```
{repair}
```
"""),
        "pacemaker": tr("""
**Ticket 1.** Corosync runs on `t2` and counts three members, but Pacemaker was disabled: `t2` votes and can do nothing
else. On `t2`:

```
{repair}
```
"""),
    }[d.join_fault].format(port=COROSYNC_PORT, other=OTHER_PORT, repair=block(join_repair(d)))


def start_text(d):
    both, one = start_repair(d)
    return {
        "taken_port": tr("""
**Ticket 2.** *bind() to {address}:{port} failed (98: Address already in use)*: the unit `nginx` of the system, enabled at
boot for a trial, listens on this port on every address. On `t1` and `t2`, then on `t1` alone:

```
{both}
```

```
{one}
```
"""),
        "directory": tr("""
**Ticket 2.** *open() "/var/log/{name}/error.log" failed (2: No such file or directory)*: the directory is missing. On
`t1` and `t2`, then on `t1` alone:

```
{both}
```

```
{one}
```
"""),
        "disabled": tr("""
**Ticket 2.** No failed action, no log: the group has `target-role=Stopped`, which `pcs resource disable` wrote. On `t1`:

```
{one}
```
"""),
        "masked": tr("""
**Ticket 2.** The unit is masked: `systemctl start {name}` answers *Unit {name}.service is masked*. On `t1` and `t2`, then
on `t1` alone:

```
{both}
```

```
{one}
```
"""),
    }[d.start_fault].format(name=d.second[0], address=vip(d, "second"), port=d.second_port, both=block(both), one=block(one))


def place_text(d):
    return {
        "address": tr("""
**Ticket 3.** The address of the cluster is {wrong}, the web server listens on {right}: *Cannot assign requested address*.
On `t1`:

```
{repair}
```
"""),
        "interface": tr("""
**Ticket 3.** The address cannot start: the interface `eth7` does not exist. Without the parameter `nic`, the agent finds
the interface by itself. On `t1`:

```
{repair}
```
"""),
        "order": tr("""
**Ticket 3.** The web server started before its address: *Cannot assign requested address*. On `t1`:

```
{repair}
```
"""),
        "apart": tr("""
**Ticket 3.** The colocation says *never together*: the address on one node, and the web server on none. On `t1`:

```
{repair}
```
"""),
    }[d.place_fault].format(wrong=vip(d, "wrong"), right=vip(d, "third"), repair=block(place_repair(d)))


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def web_scenario(d) -> str:
    """The cluster starts from nothing; the preferred node is lost, comes back, then the other one is lost."""
    other = next(name for name in CLUSTERS["web"] if name != d.preferred)
    return f"cold,-{d.preferred},+{d.preferred},-{other}"


def nginx_resource(config) -> str:
    """The resource that starts nginx, whatever its class: ``systemd:nginx`` or ``ocf:heartbeat:nginx``."""
    for one in config.primitives.values():
        if one.agent.rpartition(":")[2].removesuffix(".service") == "nginx":
            return one.id
    return ""


def says(page: str, text: str) -> bool:
    """The page of a service, asked by the grader's client, holds its text."""
    return text in (page or "").split()


def fencing_devices(cluster) -> dict:
    """``{node the device switches: (name, nodes the cluster uses it for, works)}``."""
    found = {}
    for one in cluster.config.primitives.values():
        if one.agent != "stonith:fence_redfish":
            continue
        node = one.params.get("systems_uri", "").rstrip("/").rpartition("/")[2]
        listed = one.params.get("pcmk_host_list", "").replace(",", " ").replace(";", " ").split()
        listed += [pair.partition(":")[0] for pair in one.params.get("pcmk_host_map", "").replace(";", " ").split()]
        works = bool(cluster.where(one.id)) and cluster.config.monitored(one.id)
        if node not in found or works:
            found[node] = (one.id, set(listed), works)
    return found


def really_fenced(bmc_events, fencings) -> set:
    """The nodes the cluster switched off: an order the BMC accepted, and the operation in the log of a node."""
    switched = {event.get("node") for event in bmc_events if event.get("reset") in ("ForceOff", "ForceRestart")}
    return switched & {one.target for one in fencings if one.ok and one.action in ("reboot", "off")}


def room_a_wins(clusters) -> bool:
    """The tie-breaker is at work on the nodes that run, and prefers room A (the lowest number, by default)."""
    running = [one for one in clusters if one.up]
    preferred = [one.conf.first("quorum").options.get("auto_tie_breaker_node", "lowest").split()[:1] for one in running]
    return (any(one.host in ROOM_A for one in running)
            and all("AutoTieBreaker" in one.votes.flags for one in running)
            and all(one in (["lowest"], ["1"], ["2"]) for one in preferred))


def origin_servers(state: str) -> set:
    """The server numbers of the transactions in the binary log (``@@gtid_binlog_state``: domain-server-number)."""
    found = set()
    for one in (state or "").split(","):
        parts = one.strip().split("-")
        if len(parts) == 3 and parts[1].isdigit():
            found.add(int(parts[1]))
    return found


class Grade(Grade0):

    def grade(self):
        d = self.get_data()

        def run(machine, command, step=1, timeout=20):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        def views(key, scenarios=None):
            return [pacemaker.Cluster(run(name, pacemaker.probe_cmd(scenarios))) for name in CLUSTERS[key]]

        def page(address, port=80):
            return run("probe", f"curl -s -m 3 http://{address}:{port}/")

        # ------------------------------------------------------------------
        # every test is registered here, on every pass (no short-circuit)
        # ------------------------------------------------------------------

        # ---- part 1: a1 a2 a3 ----
        new = pacemaker.best_view(views("new"))
        new_units = [run(name, units_cmd(pacemaker.CLUSTER_UNITS)) for name in CLUSTERS["new"]]

        # ---- part 2: w1 w2 ----
        web = pacemaker.best_view(views("web", {"loss": web_scenario(d)}))
        web_units = [unit_state(run(name, units_cmd(["nginx"])), "nginx") for name in CLUSTERS["web"]]
        web_page = page(vip(d, "web"))

        # ---- part 3: o1 o2 o3 ----
        moving, manual, blocked = (f"{getattr(d, name)[0]}-web" for name in ("moving", "manual", "blocked"))
        ops = pacemaker.best_view(views("ops", {"thrice": ",".join([f"!{moving}@*"] * FAILURES)}))
        manual_page, blocked_page = page(vip(d, "manual")), page(vip(d, "blocked"))

        # ---- part 4: n1 n2 n3 n4 ----
        room_views = views("rooms")
        rooms = pacemaker.best_view(room_views)
        fencings = [one for name in CLUSTERS["rooms"]
                    for one in pacemaker.parse_fence_log(run(name, pacemaker.fence_log_cmd()))]
        bmc_events = pacemaker.parse_bmc_log(run("bmc", pacemaker.bmc_log_cmd()))

        # ---- part 5: db1 db2 ----
        base = pacemaker.best_view(views("base"))
        written = parse_sql(run("probe", mariadb.client_sql_cmd(
            [f"CREATE TABLE IF NOT EXISTS {CHECK_TABLE} (id INT PRIMARY KEY, value VARCHAR(40))",
             f"REPLACE INTO {CHECK_TABLE} VALUES (1, UUID())", f"SELECT value FROM {CHECK_TABLE}"],
            DB_USER, d.app_password, vip(d, "base"), database=d.database, timeout=3)))
        replicas = {name: mariadb.parse_replica_status(run(name, mariadb.REPLICA_STATUS_CMD))
                    for name in CLUSTERS["base"]}
        read = {name: parse_sql(run(name, "sleep 1; " + sql_cmd(f"SELECT value FROM {d.database}.{CHECK_TABLE}"), step=2))
                for name in CLUSTERS["base"]}
        origins = {name: parse_sql(run(name, sql_cmd("SELECT @@gtid_binlog_state"), step=2)) for name in CLUSTERS["base"]}

        # ---- part 6: t1 t2 t3 ----
        tickets = pacemaker.best_view(views("tickets"))
        t2_units = run("t2", units_cmd(pacemaker.CLUSTER_UNITS))
        second_page, third_page = page(vip(d, "second"), d.second_port), page(vip(d, "third"))

        # ---- bonus: q1 q2 arbiter ----
        pair = pacemaker.best_view(views("pair"))
        qnetd = pacemaker.parse_qnetd(run("arbiter", "corosync-qnetd-tool -l 2>/dev/null"))
        qnetd_unit = unit_state(run("arbiter", units_cmd(["corosync-qnetd"])), "corosync-qnetd")
        device_units = [unit_state(run(name, units_cmd(["corosync-qdevice"])), "corosync-qdevice")
                        for name in CLUSTERS["pair"]]

        # ------------------------------------------------------------------
        # how the lab works
        # ------------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="70463ce75b44c3e5",
            description=tr("""
Read the **Informations** tab for the theory: each part names the sections it needs. Each part has machines of its own,
so the parts are independent: do them in any order. All the machines are on the network {lan}:

| cluster | machines | part |
|---------|----------|------|
| `{new}`, to build | `a1` {a1}, `a2` {a2}, `a3` {a3} | 1 |
| `{web}` | `w1` {w1}, `w2` {w2} | 2 |
| `{ops}` | `o1` {o1}, `o2` {o2}, `o3` {o3} | 3 |
| `{rooms}` | room A: `n1` {n1}, `n2` {n2}; room B: `n3` {n3}, `n4` {n4} | 4 |
| `{base}` | `db1` {db1}, `db2` {db2} | 5 |
| `{tickets}` | `t1` {t1}, `t2` {t2}, `t3` {t3} | 6 |
| `{pair}` | `q1` {q1}, `q2` {q2}; `arbiter` {arbiter} is not in it | bonus |

- `client` ({client}) is your test client: `curl`, `ping` and `mariadb` are there. Every machine knows the names of
  the others.
- A command of the cluster (`pcs ...`) can be typed on **any** node of this cluster: the configuration is shared.
- **To lose a node**, type `power-cut` on it: its network goes down and all its services are killed at once, without a
  goodbye. `power-back` gives the power back: ten seconds later the node boots, and starts
  what is enabled. Do not use `reboot` nor `/proc/sysrq-trigger` (which you may find in tutorials): these machines are
  containers.
- Give the power back to every node, and join the rooms again, **before you ask for an evaluation**.
- In the given clusters, fencing is disabled (`stonith-enabled=false`) to keep each part short. A real cluster must never
  run like that: part 4 shows why. The cluster that you build in part 1 has it enabled, without a device: `pcs status`
  warns you, rightly.
- The given clusters use an old, light transport of Corosync (`udpu`) to save memory; the one you build in part 1 uses
  the current one (`knet`). `pcsd` is needed only to set up a cluster or a quorum device, and takes 170 MB per machine:
  stop it when you have finished (`systemctl stop pcsd pcsd-ruby`).
- Nothing is typed in this tab. The evaluation reads the state and the configuration of the clusters, opens the pages
  and writes in the database from a client of its own, and asks Pacemaker's simulator what would happen if a node were
  lost: it stops nothing.
""").format(lan=d.nets.lan, client=ip(d, "client"), **{name: ip(d, name) for name in SERVERS}, **d.names)
            + instructor(tr("""
**For the instructor.** The states `solve_part1` ... `solve_part6`, `solve_bonus` and `final` apply the solutions.
`lib/cluster_probe.py`, copied to the nodes, prints what the cluster is and what `crm_simulate` says it would do; a hidden
machine, `probe`, reads the pages and writes in the database. `bmc` has no terminal: it plays the power controller of the
four nodes of part 4 (`lib/redfish_bmc.py`). Two points ask for a real loss: a node fenced (part 4), a new primary
(part 5).

The nodes are privileged containers: a write in `/proc/sysrq-trigger` would reboot **the host**. The image puts
`/dev/null` over that file.
""")),
        )

        # ------------------------------------------------------------------
        # part 1
        # ------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A cluster of three nodes"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Building a cluster"),
            hash="1c7d453a4158bc64",
            description=tr("""
The packages are installed on `a1`, `a2` and `a3`; nothing is configured. These machines have two networks:

| node | network `lan` | network `ring` |
|------|---------------|----------------|
| `a1` | {a1} | {r1} (`a1-ring`) |
| `a2` | {a2} | {r2} (`a2-ring`) |
| `a3` | {a3} | {r3} (`a3-ring`) |

Make a cluster of them with `pcs`:

1. The password of the account `hacluster` is `{password}` on the three machines, and `pcsd` runs on them for the time of
   the set-up.
2. The cluster is called `{cluster}`, its nodes `a1`, `a2` and `a3`.
3. The nodes talk over **two links**: the network `lan` first, the network `ring` second.
4. The token timeout is {token} ms.
5. The cluster runs, and starts by itself when a node boots.
6. `pcsd` is stopped again on the three machines.

Check with `pcs status`, `corosync-quorumtool -s` and `corosync-cfgtool -s`. Sections @@ref:membership@@ and
@@ref:quorum@@.

**To see, without points: the majority.** On `a1`, `crm_mon` shows the cluster live (Ctrl-C to leave). Cut the power of
`a3` and look at `corosync-quorumtool -s` on `a1`; then cut the power of `a2` too, and look again: `a1` is alive, and
yet it may not decide anything. Give the power back to both.
""").format(a1=ip(d, "a1"), a2=ip(d, "a2"), a3=ip(d, "a3"), r1=ip(d, "a1_ring"), r2=ip(d, "a2_ring"), r3=ip(d, "a3_ring"),
            password=d.new_password, cluster=d.names["new"], token=d.token_ms)
            + hint(tr("""
**Hint 1.** The order of the commands is in section @@ref:membership@@: the password and `pcsd` on each machine, then
everything else from one of them. `pcs cluster setup --help` shows how to give several addresses to a node and where to
write the token timeout.
"""))
            + hint(tr("""
**Hint 2.**

- `pcs host auth` answers *Unable to communicate with a2* when `pcsd` does not run on `a2`, and *Username and/or
  password is incorrect* when the password of `hacluster` is not the same there.
- A node has two links when it has two addresses: `addr=` is written twice after its name, in the same order for the
  three nodes.
- `totem token=...` comes after the last node; the value is in milliseconds.
- *The host seems to be in a cluster already*: it is there, from an earlier try. `pcs cluster destroy --all` removes it from
  all its nodes.
- `pcs cluster start --all` starts the cluster now, `pcs cluster enable --all` at every boot: both are needed.
  `systemctl is-enabled corosync pacemaker` tells the second.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `a1`, `a2` and `a3`:

```
{prepare}
```

Then on `a1`, the setup:

```
{setup}
```

It remains to start the cluster, to enable it, and to stop `pcsd`.
""").format(prepare=block([set_password(d.new_password), "systemctl start pcsd"]), setup=block(a_commands(d)[:2])), level=3)
            + instructor(tr("""
**Solution.** On the three machines:

```
{prepare}
```

On `a1`:

```
{commands}
```

On the three machines:

```
{stop}
```

Three votes, a quorum of two: the cluster goes on without `a3`, and `a1` alone has lost the majority (*Activity blocked*).
The running token timeout (`corosync-cmapctl | grep runtime.config.totem.token`) is 650 ms longer: Corosync adds 650 ms
per node beyond two.
""").format(prepare=block([set_password(d.new_password), "systemctl start pcsd"]), commands=block(a_commands(d)),
            stop=STOP_PCSD)),
        )
        everybody = set(CLUSTERS["new"])
        ids = {1, 2, 3}
        reached = {str(link.address): len(link.connected & ids) == 2 for link in new.links.values()}
        two_links = (any(reached.get(ip(d, name)) for name in CLUSTERS["new"])
                     and any(reached.get(ip(d, f"{name}_ring")) for name in CLUSTERS["new"]))
        enabled = all(unit_state(output, unit).active and unit_state(output, unit).enabled
                      for output in new_units for unit in pacemaker.CLUSTER_UNITS)
        self.add_grade_element(title=no_tr("p1_name"), max_grade=4, grade_part=part1,
                               grade=4 * int(new.up and new.cmap.get("totem.cluster_name") == d.names["new"]),
                               description=tr("a1, a2, a3: a cluster runs, with the name asked"))
        self.add_grade_element(title=no_tr("p1_votes"), max_grade=3, grade_part=part1,
                               grade=3 * int(new.online == everybody and new.votes.quorate
                                             and (new.votes.total, new.votes.quorum) == (3, 2)),
                               description=tr("a1, a2, a3: the three nodes are members, three votes, a majority of two"))
        self.add_grade_element(title=no_tr("p1_links"), max_grade=4, grade_part=part1, grade=4 * int(two_links),
                               description=tr("a1, a2, a3: two links, one per network, reach every node"))
        self.add_grade_element(title=no_tr("p1_token"), max_grade=2, grade_part=part1,
                               grade=2 * int(new.up and new.cmap.get("totem.token") == str(d.token_ms)),
                               description=tr("a1, a2, a3: the token timeout asked"))
        self.add_grade_element(title=no_tr("p1_boot"), max_grade=3, grade_part=part1, grade=3 * int(new.up and enabled),
                               description=tr("a1, a2, a3: the cluster starts at boot on the three nodes"))

        # ------------------------------------------------------------------
        # part 2
        # ------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - An address and a web server"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A service that survives its machine"),
            hash="1c02e1885f383d60",
            description=tr("""
The cluster `{cluster}` (`w1`, `w2`) runs and has no resource. The site of the company must be served on the address
{vip}/24, port 80, whichever machine is alive. nginx is installed on both machines with the same site, which listens on
this address **only**; systemd starts it at boot, and it fails since no machine has the address.

1. The cluster owns the address, and checks it regularly.
2. The cluster owns nginx, and it alone: systemd does not start it at boot any more, on either machine.
3. The address and nginx are always on the same machine.
4. nginx starts after the address, and stops before it.
5. When a machine is lost, the other one takes the service.
6. The service **prefers** `{preferred}`: this is where it runs when both machines start. But when `{preferred}` comes
   back after a failure, the service stays where it is: no useless cut.

Test from `client`: `curl http://{vip}/`. Then lose a machine for real: `while sleep 1; do curl -m 1 http://{vip}/;
done` on `client`, `power-cut` on the machine that answers, then `power-back`. Sections @@ref:resources@@,
@@ref:constraints@@ and @@ref:simulate@@.
""").format(cluster=d.names["web"], vip=vip(d, "web"), preferred=d.preferred)
            + hint(tr("""
**Hint 1.** The agents of the address and of nginx, and the options of `pcs resource create`, are in section
@@ref:resources@@. Points 3 and 4 are one word of section @@ref:constraints@@, and point 6 is two numbers of the same
section.
"""))
            + hint(tr("""
**Hint 2.**

- `pcs resource describe ocf:heartbeat:IPaddr2` lists the parameters of the agent. A systemd service is a resource
  `systemd:<unit>`, without a parameter.
- A **group** ties its members and starts them in the order of the list: the address must come first.
  `pcs resource group add <group> <first> <second>` puts existing resources in a group.
- *site-web start on w1 returned 'Error occurred'*: nginx started without the address. Correct the group, then
  `pcs resource cleanup`: Pacemaker does not try a failed start again by itself.
- `systemctl is-enabled nginx` must answer `disabled` on both machines.
- The preference must be a **smaller** number than the stickiness, or the service comes back at once. `INFINITY` is larger
  than everything.
- To see what the cluster would do, without doing it: `crm_simulate -L -S -d w1` (`-d`: this node is down).
"""), level=2)
            + hint(tr("""
**Hint 3.** On `w1` and `w2`, `systemctl disable nginx`. Then on one of them:

```
{resources}
```

(`pcs` warns that `--group` will be written in another way one day: this is no error.) For the preference, a location
constraint of `{preference}` for `{preferred}`, and a default stickiness of `{stickiness}`:
`pcs resource defaults update resource-stickiness={stickiness}`.
""").format(resources=block(w_resources(d)), preference=PREFERENCE, preferred=d.preferred, stickiness=STICKINESS), level=3)
            + instructor(tr("""
**Solution.** On both machines:

```
systemctl disable nginx
```

On `w1`:

```
{commands}
```

A colocation constraint and an order constraint give the same points as the group, and so does the agent
`ocf:heartbeat:nginx`. The evaluation asks the simulator where the service goes when both nodes start, when `{preferred}`
is lost, when it comes back and when the other node is lost.
""").format(commands=block(w_placement(d)[:1] + w_resources(d) + w_placement(d)[1:]), preferred=d.preferred)),
        )
        address = web.config.find("IPaddr2", ip=vip(d, "web"))
        site_ip, site_web = address.id if address else "", nginx_resource(web.config)
        web_where, ip_where = web.where(site_web), web.where(site_ip)
        other = next(name for name in CLUSTERS["web"] if name != d.preferred)

        def site_on(step, node):
            """After this step of the scenario, the whole service is on *node*."""
            return web.sim("loss", step, site_ip) == [node] and web.sim("loss", step, site_web) == [node]

        likes = any(one.resource in web.config.names(site_ip) + web.config.names(site_web) and one.score
                    and (one.node == d.preferred) == (one.score > 0) for one in web.config.locations)
        self.add_grade_element(title=no_tr("p2_address"), max_grade=3, grade_part=part2,
                               grade=3 * int(len(ip_where) == 1 and web.config.monitored(site_ip)),
                               description=tr("w1, w2: the cluster owns the address of the site and checks it"))
        self.add_grade_element(title=no_tr("p2_server"), max_grade=3, grade_part=part2,
                               grade=3 * int(says(web_page, d.page) and len(web_where) == 1
                                             and not any(unit.enabled for unit in web_units)),
                               description=tr("w1, w2: the page is served; nginx is started by the cluster, not by systemd"))
        self.add_grade_element(title=no_tr("p2_together"), max_grade=3, grade_part=part2,
                               grade=3 * int(web.config.together(site_ip, site_web) and web_where == ip_where != []),
                               description=tr("w1, w2: the address and nginx are always on the same machine"))
        self.add_grade_element(title=no_tr("p2_order"), max_grade=3, grade_part=part2,
                               grade=3 * int(web.config.ordered(site_ip, site_web)),
                               description=tr("w1, w2: nginx starts after the address"))
        self.add_grade_element(title=no_tr("p2_loss"), max_grade=3, grade_part=part2,
                               grade=3 * int(site_on(2, other) and site_on(4, d.preferred)),
                               description=tr("w1, w2: whichever machine is lost, the other one takes the service"))
        self.add_grade_element(title=no_tr("p2_preference"), max_grade=3, grade_part=part2,
                               grade=3 * int(likes and site_on(1, d.preferred) and site_on(3, other)),
                               description=tr("w1, w2: the preferred machine first, and no return after a failure"))

        # ------------------------------------------------------------------
        # part 3
        # ------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Maintenance and failures"))
        ops_commands = o_commands(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("A day of operation"),
            hash="1f221c046be23d28",
            description=tr("""
The cluster `{cluster}` (`o1`, `o2`, `o3`) runs three services. Each one is a group: an address (`<service>-ip`) and a web
server on the port 80 of this address (`<service>-web`, a systemd unit of the same name as the service, with its
configuration in `/etc/nginx/<service>.conf`).

| service | address |
|---------|---------|
| `{moving}` | {moving_ip} |
| `{manual}` | {manual_ip} |
| `{blocked}` | {blocked_ip} |

Your list for today:

1. A disk of `o3` will be changed. Empty this node: it stays in the cluster, but runs no service until further notice.
2. A colleague will work on `{manual}` by hand this afternoon. The cluster must leave this service alone, whatever
   happens to it. The service keeps running meanwhile, and the two others are still watched.
3. `{moving}` crashes now and then. Today the cluster starts it again on the same node, for ever. After **{failures}
   failures** on a node, it must move to another one; a node forgets its failures after **{minutes} minutes** without a
   new one.
4. `{blocked}` has not worked since somebody changed its configuration yesterday, on the three nodes. Find why, repair it,
   and get it started by the cluster. No old failure is left in `pcs status`.
5. Yesterday somebody moved `{manual}` away from `o2` by hand, and left something behind: this service can never run on
   `o2` again. Remove what was left.

Test point 3 from the node that runs `{moving}`: `systemctl kill -s KILL {moving}`, then wait for the next check (ten
seconds at most), three times; `pcs resource failcount` shows the count. `pcs resource cleanup {moving}` sets it back to
zero. Sections @@ref:failures@@ and @@ref:maintenance@@.
""").format(cluster=d.names["ops"], moving=d.moving[0], manual=d.manual[0], blocked=d.blocked[0], moving_ip=vip(d, "moving"),
            manual_ip=vip(d, "manual"), blocked_ip=vip(d, "blocked"), minutes=d.forget_minutes, failures=FAILURES)
            + hint(tr("""
**Hint 1.** Points 1, 2 and 5 are in section @@ref:maintenance@@, points 3 and 4 in section @@ref:failures@@. Start with
`pcs status --full` and `pcs constraint --full`: what is wrong today shows there.
"""))
            + hint(tr("""
**Hint 2.**

- Point 1: *standby* and *maintenance* are two different things. A node in standby gives its services away; a node in
  maintenance keeps them and nobody watches them.
- Point 2: the option is on **the service**, not on the node nor on the whole cluster, or the other services would not be
  watched either. `pcs status` then writes `(unmanaged)` after the resources.
- Point 3: two *meta attributes* of the group. `pcs resource config <group>` shows them. A duration without a unit is in
  seconds.
- Point 4: the cluster only says that the start failed. The reason is in the journal of the unit, on the node named by the
  failed action: `journalctl -u <service>`. `nginx -t -c <file>` checks a configuration. Repair the three nodes, or the
  service fails again on the next one.
- After the repair, the service stays stopped: Pacemaker remembers the failed starts. Section @@ref:failures@@ has the
  command that makes it forget.
- Point 5: moving a resource by hand writes a constraint, whose name starts with `cli-`.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
{standby}
{unmanage}
```

- Point 3: `pcs resource meta {moving} migration-threshold=... failure-timeout=...`, with a duration such as `90min`.
- Point 4: `journalctl -u {blocked}` says *unknown directive "lisen"*: a letter is missing in `/etc/nginx/{blocked}.conf`,
  on the three nodes. Then `pcs resource cleanup {blocked}`.
- Point 5: `pcs constraint --full` shows `cli-ban-{manual}-on-o2`; `pcs resource clear {manual}` removes it.
""").format(standby=ops_commands["standby"], unmanage=ops_commands["unmanage"], moving=d.moving[0], blocked=d.blocked[0],
            manual=d.manual[0]), level=3)
            + instructor(tr("""
**Solution.** On the three nodes, the configuration of `{blocked}`:

```
{repair}
```

On one of them:

```
{commands}
```

`pcs resource unmanage` writes `is-managed=false`; `pcs resource manage {manual}` ends it. The stickiness of the cluster
({stickiness}) is larger than the preference of `{moving}` for `o3` ({preference}): once `o3` is out of standby
(`pcs node unstandby o3`), the service stays where it is.
""").format(repair=ops_commands["repair"], blocked=d.blocked[0], manual=d.manual[0], moving=d.moving[0],
            stickiness=STICKINESS, preference=PREFERENCE,
            commands=block(ops_commands[key] for key in ("standby", "unmanage", "failures", "cleanup", "clear")))),
        )
        o3 = ops.nodes.get("o3")
        on_o3 = [name for name, one in ops.resources.items() for nodes in one.roles.values() if "o3" in nodes]
        served = [ops.sim("thrice", step, moving) for step in range(1, FAILURES + 1)]
        moves = (len(served[0]) == 1 and served[0] == served[-2] and len(served[-1]) == 1 and served[-1] != served[-2])
        forgets = pacemaker.seconds(ops.config.effective_meta(moving, "failure-timeout")) == 60 * d.forget_minutes
        left_alone = (ops.where(manual) != [] and not ops.resource(manual).managed and ops.resource(moving).managed
                      and says(manual_page, d.manual[1]))
        repaired = ops.where(blocked) != [] and says(blocked_page, d.blocked[1])
        clean = not any(blocked in str(one.get("op_key", "")) for one in ops.failures)
        self.add_grade_element(title=no_tr("p3_standby"), max_grade=3, grade_part=part3,
                               grade=3 * int(o3 is not None and o3.online and o3.standby and not on_o3),
                               description=tr("o3 is still a member and runs nothing"))
        self.add_grade_element(title=no_tr("p3_unmanaged"), max_grade=3, grade_part=part3, grade=3 * int(left_alone),
                               description=tr("The service your colleague works on runs, and the cluster leaves it alone"))
        self.add_grade_element(title=no_tr("p3_threshold"), max_grade=2, grade_part=part3, grade=2 * int(moves),
                               description=tr("The service that crashes moves after the third failure, not before"))
        self.add_grade_element(title=no_tr("p3_forget"), max_grade=2, grade_part=part3, grade=2 * int(forgets),
                               description=tr("The failures of this service are forgotten after the delay asked"))
        self.add_grade_element(title=no_tr("p3_repaired"), max_grade=3, grade_part=part3, grade=3 * int(repaired),
                               description=tr("The blocked service is repaired and started by the cluster"))
        self.add_grade_element(title=no_tr("p3_clean"), max_grade=1, grade_part=part3, grade=int(repaired and clean),
                               description=tr("No old failure of this service is left"))
        self.add_grade_element(title=no_tr("p3_ban"), max_grade=2, grade_part=part3,
                               grade=2 * int(ops.where(manual) != [] and not ops.config.forbidden(manual, "o2")
                                             and not ops.config.forbidden(f"{d.manual[0]}-ip", "o2")),
                               description=tr("The service moved by hand yesterday may run on o2 again"))

        # ------------------------------------------------------------------
        # part 4
        # ------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - The network cut in two"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Split brain, fencing and tie-breaker"),
            hash="165c44639d1f2a51",
            description=tr("""
The four nodes of the cluster `{cluster}` are in two rooms: `n1` and `n2` in room A, `n3` and `n4` in room B. They run the
service `{front}` on the address {vip}, in room B when all is well. One cable joins the rooms: on `patch`, `rooms cut`
pulls it out, `rooms join` puts it back.

**To see first, without points: the split brain.** Type `rooms cut` on `patch`, wait ten seconds, and compare `crm_mon -1`
on `n1` and on `n3`, then `ip -br address` on the two nodes that say they run `{front}`: the same address twice, two
services that know nothing of each other. With a database, each side would accept writes of its own. Then `rooms join`.

Each node has a power controller (BMC) that answers, for the four of them, on the machine `bmc` ({bmc}, on a network of
its own, which the cable does not carry). It speaks Redfish over HTTPS, with a certificate that nobody signed; user
`{user}`, password `{password}`; the node `n1` is `{uri}`, and so on.

1. The cluster has one fencing device per node, with the agent `fence_redfish`, checked every minute.
2. Each device is used for its own node only.
3. Fencing is enabled.
4. Prove it: `pcs stonith fence n4`, or `power-cut` on a node and nothing else. The cluster switches the node off and on,
   and the node comes back as a member.
5. When the rooms are cut, two votes against two is no majority: both sides would stop. Add a **tie-breaker**, so that
   room A goes on.
6. A side without a majority must stop its services: today the cluster is told to go on.

Then cut the rooms again and compare with the first time. Join them at the end. Sections @@ref:fencing@@ and
@@ref:quorum@@.
""").format(cluster=d.names["rooms"], front=d.front[0], vip=vip(d, "front"), bmc=ip(d, "bmc"), user=d.bmc_user,
            password=d.bmc_password, uri=redfish_bmc.system_uri("n1"))
            + hint(tr("""
**Hint 1.** Section @@ref:fencing@@ has the command that creates a device and the way to try the agent by hand, outside
the cluster. The tie-breaker is an option of the section `quorum` of `corosync.conf`, and the behaviour without a majority
a property of the cluster: both are in section @@ref:quorum@@.
"""))
            + hint(tr("""
**Hint 2.**

- Try the agent first: `fence_redfish --ip={bmc} --username={user} --password=... --ssl-insecure
  --systems-uri={uri} --action=status` answers `Status: ON`. *CERTIFICATE_VERIFY_FAILED*: `--ssl-insecure` is
  missing. *Unable to get PowerState*: the login or the URI is wrong.
- In the cluster the same options are parameters of the device: `ip`, `username`, `password`, `ssl_insecure=1`,
  `systems_uri`. Without `pcmk_host_list`, nothing says for which node a device is.
- Point 4 really cuts the power of `n4`: leave its terminal first. `pcs stonith history` shows what was done, and the node
  is back after ten seconds or so.
- `pcs property config` shows the properties that somebody set, among them the one of point 6. `pcs property set
  <name>=` (nothing after the sign) removes one: the default value comes back.
- The tie-breaker is read when Corosync starts: the **whole** cluster must be stopped, the file changed on the four nodes,
  and the cluster started again. `corosync-quorumtool -s` then shows `AutoTieBreaker` in its flags. By default, the side
  with the lowest node number wins: `n1` has the number 1.
""").format(bmc=ip(d, "bmc"), user=d.bmc_user, uri=redfish_bmc.system_uri("n1")), level=2)
            + hint(tr("""
**Hint 3.** The device of `n1`; the three others in the same way:

```
{device}
```

The tie-breaker, on **each** of the four nodes: first the stop everywhere, then the change, then the start.

```
{tie}
```

Then the two properties: `stonith-enabled=true`, and `no-quorum-policy` removed.
""").format(device=n_device(d, "n1"), tie=block(TIE_BREAKER)), level=3)
            + instructor(tr("""
**Solution.** On the four nodes, one command at a time everywhere (the cluster must be stopped on the four of them before
the first start):

```
{tie}
```

On `n1`:

```
{devices}
pcs property set stonith-enabled=true
pcs property set no-quorum-policy=
pcs stonith fence n4
```

With the tie-breaker and fencing, a cut leaves `n1` and `n2` quorate; they fence `n3` and `n4`, then take `{front}`. The
nodes of room B come back without a majority, so without a service, until the rooms are joined. `pcsd` with
`pcs quorum update auto_tie_breaker=1` does the same as the change of the file by hand.
""").format(tie=block(TIE_BREAKER), devices=block(n_device(d, name) for name in CLUSTERS["rooms"]), front=d.front[0])),
        )
        devices = fencing_devices(rooms)
        working = [name for name in CLUSTERS["rooms"] if name in devices and devices[name][2]]
        own_node = all(name in devices and devices[name][1] == {name} for name in CLUSTERS["rooms"])
        properties = rooms.config.properties
        fenced = really_fenced(bmc_events, fencings) & rooms.online
        self.add_grade_element(title=no_tr("p4_devices"), max_grade=4, grade_part=part4, grade=len(working),
                               description=tr("n1 to n4: one fencing device per node, that works and is checked"))
        self.add_grade_element(title=no_tr("p4_targets"), max_grade=3, grade_part=part4, grade=3 * int(own_node),
                               description=tr("n1 to n4: each device is used for its own node only"))
        self.add_grade_element(title=no_tr("p4_enabled"), max_grade=2, grade_part=part4,
                               grade=2 * int(bool(working) and pacemaker.is_true(properties.get("stonith-enabled"), True)),
                               description=tr("n1 to n4: fencing is enabled"))
        self.add_grade_element(title=no_tr("p4_fenced"), max_grade=4, grade_part=part4, grade=4 * int(bool(fenced)),
                               description=tr("A node was really fenced, and is a member again"))
        self.add_grade_element(title=no_tr("p4_tie_breaker"), max_grade=3, grade_part=part4,
                               grade=3 * int(room_a_wins(room_views)),
                               description=tr("n1 to n4: room A keeps the majority when the rooms are cut"))
        self.add_grade_element(title=no_tr("p4_policy"), max_grade=2, grade_part=part4,
                               grade=2 * int(rooms.config.ok and rooms.where(f"{d.front[0]}-web") != []
                                             and properties.get("no-quorum-policy", "stop") in STOPPING_POLICIES),
                               description=tr("n1 to n4: a side without a majority stops its services"))

        # ------------------------------------------------------------------
        # part 5
        # ------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - A MariaDB primary that moves"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Replication under the control of the cluster"),
            hash="fc9732ecb0ab2db8",
            description=tr("""
MariaDB is installed on `db1` and `db2`, with the same data on both: the table `{table}` of the database `{database}`. It
is stopped and nothing starts it. The option file `{conf}` is ready (a server number of its own, the binary log). The
cluster `{cluster}` runs and has no resource.

One server must be the **primary**, which accepts the writes, and the other one its **replica**; the cluster decides which
one, and changes its mind when the primary is lost.

1. The agent `ocf:heartbeat:mariadb` runs on both nodes, as a **promotable** resource: one primary, one replica. The
   replication account exists: `{repl}`, password `{repl_password}`.
2. The applications know one address only, {vip}/24. It is always on the primary, and comes after the promotion.
3. A row written through this address appears on the other server.
4. Lose the primary for real: write a row, `power-cut` on the primary, wait until the other server is promoted (up to a
   minute), write another row, then `power-back`. The old primary comes back as a replica.

The application writes like this, from `client`:

```
{write}
```

Look with `crm_mon -1`, and on the replica with `mariadb -e 'SHOW REPLICA STATUS\\G'`. Section @@ref:promotable@@.
""").format(table=d.table, database=d.database, conf=DB_CONF, cluster=d.names["base"], repl=REPL_USER,
            repl_password=d.repl_password, vip=vip(d, "base"),
            write=db_client(d, f"INSERT INTO {d.table} (note) VALUES ('hello')"))
            + hint(tr("""
**Hint 1.** The whole part is in section @@ref:promotable@@: the parameters of the agent, the two options that a promotable
database needs, and the two constraints of its address. They name the *role*, not only the resource.
"""))
            + hint(tr("""
**Hint 2.**

- Do not start MariaDB by hand, and do not enable it: the agent does it, on both nodes.
- The agent needs `node_list`, `replication_user` and `replication_passwd`, and **notifications**: `notify=true` is an
  option of the clone, not of the database. With `pcs --future`, what follows `promotable meta` is for the clone.
- Two replicas and no primary (`Unpromoted: [ db1 db2 ]`) for more than half a minute: look at
  `pcs resource config`. `notify=true` in the `Meta Attributes` of `db`, and not of `db-clone`, is the usual reason.
- The clone is called `db-clone` when the resource is called `db`: the constraints name the clone.
- `pcs constraint colocation add <address> with promoted <clone>`: without the word `promoted`, the address goes with any
  instance. The order is `promote <clone> then start <address>`.
- To start again from nothing: `pcs resource delete` with the name of the resource.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`:

```
{create}
```

Then the address, and its two constraints: with the promoted instance of `db-clone`, after its promotion.
""").format(create=db_create(d)), level=3)
            + instructor(tr("""
**Solution.** On `db1`:

```
{commands}
```

From `client`, a row; then `power-cut` on the primary, and another row once `crm_mon -1` shows the new one:

```
{write}
```

Then `power-back`. The new primary appears after 35 seconds or so: Corosync must miss the node, then the agent promotes at
its next check. The evaluation sees in its binary log that each server wrote as the primary: `SELECT @@gtid_binlog_state`
gives `0-1-...` on `db1` and `0-2-...` on `db2`. This cluster has no fencing, to keep the part short: a real one must have
it, or a primary that is only cut off goes on accepting writes.
""").format(commands=block([db_create(d), *db_address(d)]),
            write=db_client(d, f"INSERT INTO {d.table} (note) VALUES ('hello')"))),
        )
        database = base.config.find("ocf:heartbeat:mariadb") or base.config.find("ocf:heartbeat:mysql")
        db = database.id if database else ""
        primaries = base.where(db, "Promoted")
        primary = primaries[0] if len(primaries) == 1 else ""
        replica = next((name for name in base.where(db, "Unpromoted") if name != primary), "") if primary else ""
        follows = replica != "" and replicas[replica].io_running and replicas[replica].sql_running
        db_ip = base.config.find("IPaddr2", ip=vip(d, "base"))
        db_ip = db_ip.id if db_ip else ""
        value = written.rows[-1][0] if written.rows else ""
        arrived = replica != "" and value != "" and [list(row) for row in read[replica].rows] == [[value]]
        # the log of a server holds what it wrote itself, as the primary (and the installation, number 100)
        both_wrote = all(rows and number in origin_servers(rows[0][0]) for number, rows in
                         enumerate((origins[name].rows for name in CLUSTERS["base"]), 1))
        self.add_grade_element(title=no_tr("p5_primary"), max_grade=5, grade_part=part5, grade=5 * int(primary != ""),
                               description=tr("db1, db2: the cluster runs MariaDB and has promoted one primary"))
        self.add_grade_element(title=no_tr("p5_replica"), max_grade=3, grade_part=part5, grade=3 * int(follows),
                               description=tr("db1, db2: the other server replicates it"))
        self.add_grade_element(title=no_tr("p5_address"), max_grade=2, grade_part=part5,
                               grade=2 * int(primary != "" and base.where(db_ip) == [primary]
                                             and base.config.with_promoted(db_ip, db)),
                               description=tr("db1, db2: the address of the database is always on the primary"))
        self.add_grade_element(title=no_tr("p5_order"), max_grade=2, grade_part=part5,
                               grade=2 * int(primary != "" and base.config.ordered(db, db_ip, "promote")),
                               description=tr("db1, db2: the address comes after the promotion"))
        self.add_grade_element(title=no_tr("p5_write"), max_grade=3, grade_part=part5, grade=3 * int(arrived),
                               description=tr("A row written through the address is found on the replica"))
        self.add_grade_element(title=no_tr("p5_failover"), max_grade=3, grade_part=part5,
                               grade=3 * int(follows and both_wrote),
                               description=tr("Each server has been the primary, and the pair is whole again"))

        # ------------------------------------------------------------------
        # part 6
        # ------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Three tickets"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Finding what is wrong"),
            hash="2706e3864dd93618",
            description=tr("""
The cluster `{cluster}` (`t1`, `t2`, `t3`) is in trouble. Its documentation says:

- `t1` and `t2` run the services. `t3` is a small machine, there for its vote only: **no service ever runs on it**.
- `{second}`: a group, the address {second_ip} (`{second}-ip`), then a web server on the port {port} of this address
  (`{second}-web`).
- `{third}`: the address {third_ip} (`{third}-ip`) and a web server on the port 80 of this address (`{third}-web`), tied
  by constraints: always on the same node, the address first.
- The web servers are systemd units called `{second}` and `{third}`; their configurations are
  `/etc/nginx/{second}.conf` and `/etc/nginx/{third}.conf`, right and identical on the three nodes; their error logs are
  in `/var/log/{second}` and `/var/log/{third}`.

Three tickets, each with a cause of its own:

1. *"`t2` was restarted this morning, and `pcs status` on `t1` still does not count it."*
2. *"`http://{second_ip}:{port}/` does not answer."*
3. *"`http://{third_ip}/` does not answer."*

Repair the three of them, for good: `t2` must also come back after its next boot. Keep what the documentation says, and
the rules that keep the services off `t3`. Section @@ref:diagnose@@.
""").format(cluster=d.names["tickets"], second=d.second[0], third=d.third[0], second_ip=vip(d, "second"),
            third_ip=vip(d, "third"), port=d.second_port)
            + hint(tr("""
**Hint 1.** Section @@ref:diagnose@@ gives the order of the checks. For the first ticket, ask `t2` itself: which services
run there, and what does its Corosync see? For the two others, `pcs status --full` on `t1` tells which resource is
stopped, and what failed.
"""))
            + hint(tr("""
**Hint 2.**

- Ticket 1, on `t2`: `systemctl status corosync pacemaker`. If Corosync does not run, `journalctl -u corosync` says why.
  If it runs, `corosync-quorumtool -s` says which members it sees: alone, it does not hear the others. Compare what decides
  who hears whom with `t1`: `/etc/corosync/corosync.conf`, `/etc/hosts`, `nft list ruleset`. Section @@ref:membership@@.
- Tickets 2 and 3: a resource with a *failed action* was tried and refused: read `journalctl -u <unit>` on that node. A
  resource that is stopped **without** a failed action was not even tried: an option or a constraint forbids it.
  `pcs resource config` and `pcs constraint --full` show them.
- Try by hand what the cluster does: `systemctl start <unit>` on the node that has the address. Stop it afterwards.
- For an address, `pcs resource debug-start <resource>` runs the agent and shows its messages.
- After each repair, `pcs resource cleanup`. What the cluster could not start on `t1` may start on `t2` once this node is
  back: repair **both** nodes.
"""), level=2)
            + hint(tr("\n**Hint 3.** What it is this time:\n") + join_hint(d) + start_hint(d) + place_hint(d), level=3)
            + instructor(tr("\n**Solution.** The three faults of this project, drawn among four each.\n")
                         + join_text(d) + start_text(d) + place_text(d)),
        )
        second_web, third_web = f"{d.second[0]}-web", f"{d.third[0]}-web"
        third_ip = tickets.config.find("IPaddr2", ip=vip(d, "third"))
        third_ip = third_ip.id if third_ip else ""
        joined = (tickets.online == set(CLUSTERS["tickets"]) and tickets.votes.total == 3
                  and all(unit_state(t2_units, unit).active and unit_state(t2_units, unit).enabled
                          for unit in pacemaker.CLUSTER_UNITS))
        started = says(second_page, d.second[1]) and tickets.where(second_web) != []
        placed = (says(third_page, d.third[1]) and tickets.where(third_web) != []
                  and tickets.config.together(third_ip, third_web) and tickets.config.ordered(third_ip, third_web))
        kept_off = all(tickets.config.forbidden(name, "t3") for name in (second_web, third_web))
        self.add_grade_element(title=no_tr("p6_join"), max_grade=4, grade_part=part6, grade=4 * int(joined),
                               description=tr("Ticket 1: t2 is a member of the cluster, and will be after a boot"))
        self.add_grade_element(title=no_tr("p6_start"), max_grade=4, grade_part=part6, grade=4 * int(started),
                               description=tr("Ticket 2: the service answers, started by the cluster"))
        self.add_grade_element(title=no_tr("p6_place"), max_grade=4, grade_part=part6, grade=4 * int(placed),
                               description=tr("Ticket 3: the service answers at its address, tied to it as documented"))
        self.add_grade_element(title=no_tr("p6_spare"), max_grade=2, grade_part=part6,
                               grade=2 * int((joined or started or placed) and kept_off),
                               description=tr("A ticket is closed, and the services are still kept off t3"))

        # ------------------------------------------------------------------
        # bonus
        # ------------------------------------------------------------------
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Two nodes and an arbiter"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a third vote without a third node"),
            hash="1c2284b8ddff7cfd",
            description=tr("""
The cluster `{cluster}` has two nodes, `q1` and `q2`. Corosync has a special mode for two nodes, where one vote is enough:
when the network between them is cut, **both** believe that they are alone and go on. A third machine, `arbiter`, can
settle it without being a node: it only gives its vote to one side.

The password of `hacluster` is already `{password}` on the three machines.

1. On `arbiter`, the server `corosync-qnetd` runs and starts at boot. Its certificates exist already: do not make them
   again with `pcs qdevice setup`.
2. The cluster uses `arbiter` as its quorum device (model `net`): three votes, two are enough.
3. The algorithm is the one for a cluster of an even number of nodes: exactly one side gets the vote.
4. `pcsd` is stopped again on the three machines.

Check with `pcs quorum status` on `q1` and `corosync-qnetd-tool -l` on `arbiter`. Then `power-cut` on `q2`: `q1` still has
a majority, now with two votes. Section @@ref:arbiter@@.
""").format(cluster=d.names["pair"], password=d.pair_password)
            + hint(tr("""
**Hint 1.** Section @@ref:arbiter@@ has the commands, their order, and the two algorithms.
"""))
            + hint(tr("""
**Hint 2.**

- `pcsd` must run on `q1`, `q2` **and** `arbiter`, and `pcs host auth` must name the three of them, although `arbiter` does
  not become a node.
- The device is added once, from one node: `pcs` writes the file of both nodes, copies the certificates and starts
  `corosync-qdevice` there.
- `pcs quorum device status` says `State: Connected`. *Connect failed*: `corosync-qnetd` does not run on `arbiter`.
- `systemctl is-enabled corosync-qnetd` on `arbiter`: a server that does not start at boot is a vote that is lost at the
  next power cut.
"""), level=2)
            + hint(tr("""
**Hint 3.** On the three machines, `systemctl start pcsd`; on `arbiter`, `systemctl enable --now corosync-qnetd`. Then on
`q1`:

```
{auth}
```

and `pcs quorum device add model net`, with the options `host=` and `algorithm=ffsplit`.
""").format(auth=q_commands(d)[0]), level=3)
            + instructor(tr("""
**Solution.** On the three machines:

```
systemctl start pcsd
```

On `arbiter`:

```
systemctl enable --now corosync-qnetd
```

On `q1`:

```
{commands}
```

Then `{stop}` on the three machines. `pcs` removes `two_node` by itself: it makes no sense with a third vote.
""").format(commands=block(q_commands(d)), stop=STOP_PCSD)),
        )
        clients = qnetd.get(d.names["pair"], {"algorithm": "", "nodes": {}})
        connected = pair.up and len(clients["nodes"]) == 2
        third_vote = pair.votes.quorate and pair.votes.device_votes == 1 and pair.votes.expected == 3
        at_boot = qnetd_unit.active and qnetd_unit.enabled and all(unit.active and unit.enabled for unit in device_units)
        self.add_grade_element(title=no_tr("bonus_connected"), max_grade=2, grade_part=bonus, grade=2 * int(connected),
                               description=tr("arbiter: both nodes are connected to it"), bonus=True)
        self.add_grade_element(title=no_tr("bonus_vote"), max_grade=2, grade_part=bonus, grade=2 * int(third_vote),
                               description=tr("q1, q2: three votes, one of them from the arbiter"), bonus=True)
        self.add_grade_element(title=no_tr("bonus_algorithm"), max_grade=1, grade_part=bonus,
                               grade=int(connected and pair.cmap.get("quorum.device.net.algorithm") == "ffsplit"),
                               description=tr("q1, q2: exactly one side gets the vote of the arbiter"), bonus=True)
        self.add_grade_element(title=no_tr("bonus_boot"), max_grade=1, grade_part=bonus, grade=int(connected and at_boot),
                               description=tr("q1, q2, arbiter: the third vote is still there after a boot"), bonus=True)


_TRANSLATIONS = {}
