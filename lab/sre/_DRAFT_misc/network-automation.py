"""Network automation: BGP routers read, configured, checked and corrected by programs (Python, Netmiko, Jinja2, FRR).

What the lab teaches: the cycle of an automated network, on eBGP routers (FRR 10.3): read their state, write their
configurations from an inventory, apply a change without losing what runs, check it and go back, find what was
changed by hand, change the routers one by one.

Machines (all ``netdev13``): ``ctl``, the control machine, with the skeletons of the programs in ``/root/automation``; a
running fabric ``spine1`` ``spine2`` ``leaf1`` ``leaf2``, where the students try them; ``pod1`` ``pod2`` ``pod3``, not
configured (part 2); ``edge`` between ``isp`` and ``dc``, which have no terminal (part 3).  Hidden: ``ctl_h``, where the
evaluation runs the programs, and nine routers in three groups.

Parts: 1 ``reading`` 16 (``neighbors.py``, Netmiko) - 2 ``generating`` 20 (``render.py`` and its template, the pods) -
3 ``applying`` 14 (by hand on ``edge``: ``frr-reload.py``, an emergency change that nobody saved) - 4 ``safe`` 20
(``change.py``: check, go back) - 5 ``drift`` 14 (``drift.py``) - 6 ``rollout`` 20 (``rollout.py``) = 104.  Bonuses:
``git`` +6 (``backup.py``), ``confirmed`` +8 (``confirmed.py``), ``parallel`` +4 (``survey.py``).

Grading: a program is graded by what it does to routers that no student sees, with other names, addresses and numbers of
neighbours (``lib/netauto_probe.py``, run once per evaluation on ``ctl_h``; it prints facts, ``netauto.Report`` reads
them). Any way of writing it is accepted.  The routers are put back to a known state before each run.  Part 3 and the
routers of part 2 are read where the students work.

Independence: the given ``fleet.py`` runs a command and copies a file, nothing more; part 1 is run where it does not
exist; part 3 is done by hand on a router of its own; each program is run alone, with files of the evaluation.

States: ``initial``; ``solve_part1`` ... ``solve_part6``, ``solve_bonus_git``, ``solve_bonus_confirmed``,
``solve_bonus_parallel``, each the solution of its part alone; ``final``, all of them; open to the students:
``restart_fabric``, ``restart_pods``, ``restart_edge``.  ``save`` / ``restore`` keep the programs and the running
configurations.  The facts of the course were measured on FRR 10.3, with Podman and Kathara.

Written in English first, its French in ``_TRANSLATIONS['fr']``; identifiers in English.
"""
import ast
import ipaddress
import random
from dataclasses import dataclass, field

import netauto
from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
from frr import get_bgp_summary, get_frr_routes, parse_frr_config
from net_config import set_ip_forward
from ssh import generate_ed25519_keypair
from utils import random_password

default_language = "en"
tr = make_tr(default_language)

title = tr("Network automation: routers read, configured and checked by programs (Python, Netmiko, Jinja2, FRR)",
           fr="Automatisation réseau : routeurs lus, configurés et vérifiés par des programmes "
              "(Python, Netmiko, Jinja2, FRR)")
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_user_states = True
allow_save_restore = True
# the export replays `initial`: it would give away the hidden routers and the faults they receive
export_kathara_project = False

NETDEV = sre_docker_image("netdev13")

FABRIC = ("spine1", "spine2", "leaf1", "leaf2")
PODS = ("pod1", "pod2", "pod3")
BORDER = ("edge", "isp", "dc")
FABRIC_LINKS = (("spine1", "leaf1"), ("spine1", "leaf2"), ("spine2", "leaf1"), ("spine2", "leaf2"))
POD_LINKS = (("pod1", "pod2"), ("pod2", "pod3"))
BORDER_LINKS = (("edge", "isp"), ("edge", "dc"))
VISIBLE_ROUTERS = (*FABRIC, *PODS, *BORDER)

# the hidden routers of each group, in the order of the plan of the evaluation (netauto.make_plan)
READERS, CHANGED, ROLLED = ("oslo", "lima", "cairo"), ("porto", "riga", "seoul"), ("tunis", "quito", "milan")
GROUPS = {"readers": READERS, "changed": CHANGED, "rolled": ROLLED}
HIDDEN_LINKS = (("oslo", "lima"), ("oslo", "cairo"), ("lima", "cairo"), ("porto", "riga"), ("porto", "seoul"),
                ("tunis", "quito"), ("tunis", "milan"), ("quito", "milan"))
HIDDEN = ("ctl_h", *READERS, *CHANGED, *ROLLED)

DIRECTORY = netauto.DIRECTORY
RUNNING_FILE = "/var/lib/lab-running.conf"              # save / restore: the running configuration
KEPT_FILE = "/var/lib/lab-sessions-kept"                # save / restore: part 3 was done without cutting the sessions
PROBE_TIMEOUT = 240                                     # an evaluation takes less than 60 s; a program that hangs, more
MIN_AGE = 5                                             # seconds between a session and a prefix added later (part 3)


# ---------------------------------------------------------------------------
# The programs: what the students receive, and the solutions
# ---------------------------------------------------------------------------

_MAIN = '''

if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
'''

SKELETONS = {
    "neighbors.py": '''#!/usr/bin/env python3
"""neighbors.py INVENTORY: the BGP neighbours that are down or missing, read with Netmiko."""
import json
import sys

import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException


def peers(router, account):
    """What the router says of its neighbours: {address: state of the session}."""
    raise NotImplementedError("step 2: open a session, send the command, read its JSON")


def main(path):
    with open(path) as file:
        site = yaml.safe_load(file)
    for router in site["routers"]:
        states = peers(router, site["monitor"])
        raise NotImplementedError("step 3: compare with router['neighbors'], one line per fault")
    raise NotImplementedError("step 4: the exit status")
''' + _MAIN,
    "render.py": '''#!/usr/bin/env python3
"""render.py INVENTORY DIRECTORY: one FRR configuration per router of the inventory."""
import pathlib
import sys

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined, UndefinedError

TEMPLATES = pathlib.Path(__file__).resolve().parent / "templates"


def main(path, directory):
    with open(path) as file:
        site = yaml.safe_load(file)
    environment = Environment(loader=FileSystemLoader(TEMPLATES), trim_blocks=True, lstrip_blocks=True,
                              keep_trailing_newline=True)
    template = environment.get_template("router.conf.j2")
    raise NotImplementedError("steps 2 and 3: every text first, then the files")
''' + _MAIN,
    "change.py": '''#!/usr/bin/env python3
"""change.py INVENTORY ROUTER FILE: a new configuration for a router, the old one again if a neighbour is lost."""
import json
import sys
import time

from fleet import CommandFailed, inventory, put, run

RELOAD = "/usr/lib/frr/frr-reload.py"
NEW, OLD = "/root/new.conf", "/root/before.conf"        # on the router


def change(router, text, settle):
    """Give the router the configuration `text`: "unchanged", "changed" or "restored"."""
    raise NotImplementedError("steps 1 to 4")


def main(path, name, file):
    site = inventory(path)
    router = next(router for router in site["routers"] if router["name"] == name)
    with open(file) as opened:
        word = change(router, opened.read(), site["settle"])
    print(name, word)
    return 1 if word == "restored" else 0
''' + _MAIN,
    "drift.py": '''#!/usr/bin/env python3
"""drift.py INVENTORY DIRECTORY [--fix]: the routers that do not run the configuration of their file."""
import pathlib
import sys

from fleet import Unreachable, inventory, put, run

RELOAD = "/usr/lib/frr/frr-reload.py"
INTENDED = "/root/intended.conf"                        # on the router


def look(router, text, fix):
    """Compare the router with the configuration `text`: "ok", "drift" or "fixed"."""
    raise NotImplementedError("steps 1 and 2")


def main(path, directory, option=""):
    fix = option == "--fix"
    for router in inventory(path)["routers"]:
        text = (pathlib.Path(directory) / f"{router['name']}.conf").read_text()
        print(router["name"], look(router, text, fix))
    raise NotImplementedError("step 3: a router that does not answer, the exit status")
''' + _MAIN,
    "rollout.py": '''#!/usr/bin/env python3
"""rollout.py INVENTORY DIRECTORY: a new configuration for every router, one at a time, stopped by the first failure."""
import json
import pathlib
import sys
import time

from fleet import CommandFailed, Unreachable, inventory, put, run

# If your change.py works:   from change import change
# If not, write the change of one router here: a check of the neighbours after `settle` seconds, and the way back.


def main(path, directory):
    site = inventory(path)
    raise NotImplementedError("steps 1 to 3")
''' + _MAIN,
    "backup.py": '''#!/usr/bin/env python3
"""backup.py INVENTORY REPOSITORY: the running configuration of every router, kept in Git."""
import pathlib
import subprocess
import sys

from fleet import Unreachable, inventory, run


def git(repository, *arguments):
    """What `git ARGUMENTS` prints, run in the repository."""
    return subprocess.run(["git", "-C", repository, *arguments], check=True, capture_output=True, text=True).stdout


def main(path, repository):
    raise NotImplementedError("steps 1 to 3")
''' + _MAIN,
    "confirmed.py": '''#!/usr/bin/env python3
"""confirmed.py INVENTORY ROUTER FILE: a change that the router undoes by itself unless it is confirmed."""
import sys

from fleet import CommandFailed, Unreachable, inventory, put, run

RELOAD = "/usr/lib/frr/frr-reload.py"
NEW, OLD = "/root/new.conf", "/root/before.conf"        # on the router


def main(path, name, file):
    site = inventory(path)
    router = next(router for router in site["routers"] if router["name"] == name)
    raise NotImplementedError("steps 1 to 4")
''' + _MAIN,
    "survey.py": '''#!/usr/bin/env python3
"""survey.py INVENTORY: the number of sessions that are up on every router, the routers read at the same time."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from fleet import Unreachable, inventory, run


def line(router):
    """`ROUTER UP/TOTAL` or `ROUTER unreachable`."""
    raise NotImplementedError("step 1")


def main(path):
    for router in inventory(path)["routers"]:
        print(line(router))
    return 0
''' + _MAIN,
}

TEMPLATE_SKELETON = """{# the configuration of one router: `router` = its entry in the inventory, `site` = the whole inventory #}
frr defaults traditional
hostname {{ router.name }}
"""

_RUNNING = '''def running(router):
    """The running configuration, without the lines that vtysh prints before it."""
    return run(router, "vtysh -c 'show running-config'").split("Current configuration:\\n", 1)[1]
'''

_CHANGE = _RUNNING + '''

def established(router):
    """The addresses of the neighbours whose session is up."""
    answer = json.loads(run(router, "vtysh -c 'show bgp ipv4 unicast summary json'"))
    return {address for address, peer in answer.get("peers", {}).items() if peer["state"] == "Established"}


def change(router, text, settle):
    """Give the router the configuration `text`: "unchanged", "changed" or "restored"."""
    before, neighbors = running(router), established(router)
    put(router, OLD, before)
    put(router, NEW, text)
    try:
        if not run(router, f"{RELOAD} --test {NEW}").strip():
            return "unchanged"
        run(router, f"{RELOAD} --reload {NEW}")
        time.sleep(settle)
        if neighbors <= established(router):
            return "changed"
    except CommandFailed as error:                      # a line was refused, others may have been applied
        print(error, file=sys.stderr)
    run(router, f"{RELOAD} --reload {OLD}")
    return "restored"
'''


def _function(source: str, name: str) -> str:
    """The text of one function of a program."""
    return next(ast.get_source_segment(source, node) for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name == name) + "\n"


def _solution(name: str, *functions: str) -> str:
    """The skeleton of a program with the functions given in place of what it leaves to write."""
    source = SKELETONS[name]
    start = min(source.index(f"\ndef {node.name}(") for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and "NotImplementedError" in ast.get_source_segment(source, node))
    return source[:start] + "\n" + "\n\n".join(functions) + _MAIN


NEIGHBORS = ('''def peers(router, account):
    """What the router says of its neighbours: {address: state of the session}."""
    with ConnectHandler(device_type="cisco_ios", host=router["address"], username=account["user"],
                        password=account["password"], conn_timeout=5) as session:
        answer = json.loads(session.send_command("show bgp ipv4 unicast summary json"))
    return {address: peer["state"] for address, peer in answer.get("peers", {}).items()}
''', '''def main(path):
    with open(path) as file:
        site = yaml.safe_load(file)
    faults = 0
    for router in site["routers"]:
        try:
            states = peers(router, site["monitor"])
        except (NetmikoTimeoutException, NetmikoAuthenticationException):
            print(router["name"], "unreachable")
            faults += 1
            continue
        for neighbor in router["neighbors"]:
            state = states.get(neighbor["address"], "missing")
            if state != "Established":
                print(router["name"], neighbor["address"], "missing" if state == "missing" else "down")
                faults += 1
    return 1 if faults else 0
''')

RENDER = ('''def main(path, directory):
    with open(path) as file:
        site = yaml.safe_load(file)
    environment = Environment(loader=FileSystemLoader(TEMPLATES), trim_blocks=True, lstrip_blocks=True,
                              keep_trailing_newline=True, undefined=StrictUndefined)
    template = environment.get_template("router.conf.j2")
    texts = {}
    for router in site["routers"]:
        try:
            texts[router["name"]] = template.render(router=router, site=site)
        except UndefinedError as error:
            print(f"{router['name']}: {error.message}", file=sys.stderr)
            return 1
    for name, text in texts.items():
        (pathlib.Path(directory) / f"{name}.conf").write_text(text)
    return 0
''',)

TEMPLATE = """{# the configuration of one router: `router` = its entry in the inventory, `site` = the whole inventory #}
frr defaults traditional
hostname {{ router.name }}
no ipv6 forwarding
service integrated-vtysh-config
!
interface eth0
 description management
exit
!
interface lo
 ip address {{ router.router_id }}/32
exit
!
{% for name, interface in router.interfaces.items() %}
interface {{ name }}
 description {{ interface.description }}
 ip address {{ interface.address }}
exit
!
{% endfor %}
router bgp {{ router.asn }}
 bgp router-id {{ router.router_id }}
 no bgp ebgp-requires-policy
 no bgp network import-check
{% for neighbor in router.neighbors %}
 neighbor {{ neighbor.address }} remote-as {{ neighbor.asn }}
 neighbor {{ neighbor.address }} description {{ neighbor.description }}
{% if neighbor.password is defined %}
 neighbor {{ neighbor.address }} password {{ neighbor.password }}
{% endif %}
 neighbor {{ neighbor.address }} timers {{ site.keepalive }} {{ site.hold }}
 neighbor {{ neighbor.address }} timers connect {{ site.connect }}
{% endfor %}
 !
 address-family ipv4 unicast
{% for network in router.networks %}
  network {{ network }}
{% endfor %}
{% for neighbor in router.neighbors if neighbor.prefix_limit is defined %}
  neighbor {{ neighbor.address }} maximum-prefix {{ neighbor.prefix_limit }}
{% endfor %}
 exit-address-family
exit
!
"""

DRIFT = ('''def look(router, text, fix):
    """Compare the router with the configuration `text`: "ok", "drift" or "fixed"."""
    put(router, INTENDED, text)
    if not run(router, f"{RELOAD} --test {INTENDED}").strip():
        return "ok"
    if not fix:
        return "drift"
    run(router, f"{RELOAD} --reload {INTENDED}")
    return "fixed"
''', '''def main(path, directory, option=""):
    fix = option == "--fix"
    status = 0
    for router in inventory(path)["routers"]:
        text = (pathlib.Path(directory) / f"{router['name']}.conf").read_text()
        try:
            word = look(router, text, fix)
        except Unreachable:
            word = "unreachable"
        print(router["name"], word)
        if word in ("drift", "unreachable"):
            status = 1
    return status
''')

ROLLOUT = ('''RELOAD = "/usr/lib/frr/frr-reload.py"
NEW, OLD = "/root/new.conf", "/root/before.conf"        # on the router


''' + _CHANGE, '''def main(path, directory):
    site = inventory(path)
    silent = 0
    for router in site["routers"]:                      # nothing is changed before every router has answered
        try:
            run(router, "true")
        except Unreachable:
            print(router["name"], "unreachable")
            silent += 1
    if silent:
        return 1
    for router in site["routers"]:
        text = (pathlib.Path(directory) / f"{router['name']}.conf").read_text()
        word = change(router, text, site["settle"])
        print(router["name"], word, flush=True)
        if word == "restored":
            return 1
    return 0
''')

BACKUP = ('''def main(path, repository):
    silent = 0
    for router in inventory(path)["routers"]:
        try:
            text = run(router, "vtysh -c 'show running-config'")
        except Unreachable:                             # its file stays as it was
            print(router["name"], "unreachable")
            silent += 1
            continue
        (pathlib.Path(repository) / f"{router['name']}.conf").write_text(text)
    git(repository, "add", "--all")
    if git(repository, "status", "--porcelain"):
        git(repository, "commit", "-m", "Running configurations")
    return 1 if silent else 0
''',)

CONFIRMED = (_RUNNING, '''def main(path, name, file):
    site = inventory(path)
    router = next(router for router in site["routers"] if router["name"] == name)
    put(router, OLD, running(router))
    with open(file) as opened:
        put(router, NEW, opened.read())
    # the way back first: it runs on the router, and does not need this program any more
    run(router, f"nohup sh -c 'sleep {site['confirm']}; {RELOAD} --reload {OLD}' >/dev/null 2>&1 < /dev/null & "
                "echo $! > /root/way-back.pid")
    try:
        run(router, f"{RELOAD} --reload {NEW}", timeout=site["settle"])
        run(router, "kill $(cat /root/way-back.pid)")   # a new connection: the router can still be reached
    except (Unreachable, CommandFailed) as error:
        print(error, file=sys.stderr)
        print(name, "unconfirmed")
        return 1
    print(name, "changed")
    return 0
''')

SURVEY = ('''def line(router):
    """`ROUTER UP/TOTAL` or `ROUTER unreachable`."""
    try:
        answer = json.loads(run(router, "vtysh -c 'show bgp ipv4 unicast summary json'"))
    except Unreachable:
        return f"{router['name']} unreachable"
    states = [peer["state"] for peer in answer.get("peers", {}).values()]
    return f"{router['name']} {states.count('Established')}/{len(states)}"
''', '''def main(path):
    routers = inventory(path)["routers"]
    with ThreadPoolExecutor(max_workers=20) as pool:
        for text in pool.map(line, routers):            # map() gives the results in the order of the routers
            print(text)
    return 0
''')

SOLUTIONS = {
    "neighbors.py": _solution("neighbors.py", *NEIGHBORS), "render.py": _solution("render.py", *RENDER),
    "change.py": _solution("change.py", _CHANGE, _function(SKELETONS["change.py"], "main")),
    "drift.py": _solution("drift.py", *DRIFT), "rollout.py": _solution("rollout.py", *ROLLOUT),
    "backup.py": _solution("backup.py", *BACKUP), "confirmed.py": _solution("confirmed.py", *CONFIRMED),
    "survey.py": _solution("survey.py", *SURVEY),
}


# ---------------------------------------------------------------------------
# Data: the sites
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    password: str = ""                                  # of the account monitor, on the routers of the students
    private_key: str = ""                               # of the account deploy
    public_key: str = ""
    fabric: dict = field(default_factory=dict)          # the inventories of the students (netauto.make_inventory)
    pods: dict = field(default_factory=dict)
    border: dict = field(default_factory=dict)          # edge, isp and dc: no file, part 3 is done by hand
    old: str = ""                                       # part 3: the network edge must stop announcing,
    new: str = ""                                       # the one it must announce,
    attacked: str = ""                                  # the address of the route that nobody saved
    release: list = field(default_factory=list)         # the new network of each router of the fabric (part 6)
    plan: dict = field(default_factory=dict)            # the hidden routers and the runs (netauto.make_plan)

    @classmethod
    def generate(cls):
        data = cls(password=random_password(8))
        data.private_key, data.public_key = generate_ed25519_keypair("deploy")
        visible, hidden = (ipaddress.IPv4Network(f"10.{octet}.0.0/16") for octet in random.sample(range(16, 240), 2))
        asn, hidden_asn = random.sample(range(64600, 65400, 100), 2)
        monitor = {"user": "monitor", "password": data.password}

        def site(names, links, first, link):
            made = netauto.make_inventory(names, links, visible, asn, first=first, link=link)
            routers = made.pop("routers")
            return {**made, "confirm": 20, "monitor": monitor, "routers": routers}

        data.fabric = site(FABRIC, FABRIC_LINKS, 1, 0)
        data.pods = site(PODS, POD_LINKS, 11, 8)
        data.border = site(BORDER, BORDER_LINKS, 30, 16)
        for name in ("isp", "dc"):
            router = netauto.router_of(data.border, name)
            router["interfaces"] = {"eth0": router["interfaces"]["eth1"]}
        data.pods["keepalive"] = random.randint(4, 9)
        data.pods["hold"] = 3 * data.pods["keepalive"] + random.randint(1, 5)
        secret = random_password(10)
        netauto.neighbor_of(data.router("pod1"), "pod2")["password"] = secret
        netauto.neighbor_of(data.router("pod2"), "pod1")["password"] = secret
        netauto.neighbor_of(data.router("pod2"), "pod3")["prefix_limit"] = random.randint(20, 90)
        # the third octets 16 to 63 are those of the inventories
        octets = random.sample(range(64, 250), 6)
        data.old, data.new = (f"{visible.network_address + 256 * octet}/24" for octet in octets[:2])
        data.release = [f"{visible.network_address + 256 * octet}/24" for octet in octets[2:]]
        data.router("edge")["networks"].append(data.old)
        data.attacked = f"203.0.113.{random.randint(1, 254)}"
        names = [*HIDDEN[1:], *random.sample([city for city in netauto.CITIES if city not in HIDDEN], 17)]
        data.plan = netauto.make_plan(hidden, hidden_asn, random_password(8), names,
                                      [random_password(10) for _ in range(2)], random.sample(range(20, 90), 2))
        return data

    def router(self, name: str) -> dict:
        """The entry of a router the students see."""
        return next(router for site in (self.fabric, self.pods, self.border) for router in site["routers"]
                    if router["name"] == name)

    def site_of(self, name: str) -> dict:
        return self.fabric if name in FABRIC else self.pods if name in PODS else self.border

    def peer(self, name: str, neighbor: str) -> str:
        """The address of *neighbor* on its link with *name*."""
        return netauto.neighbor_of(self.router(name), neighbor)["address"]

    @property
    def net(self) -> str:
        """The two first octets of the site."""
        return ".".join(self.router("spine1")["address"].split(".")[:2])


# ---------------------------------------------------------------------------
# The configurations of the students' routers
# ---------------------------------------------------------------------------

POD_START = """frr defaults traditional
hostname {name}
no ipv6 forwarding
service integrated-vtysh-config
!
interface eth0
 description management
exit
!
"""


def start_config(d: Data, name: str) -> str:
    """The ``frr.conf`` a router of the students starts with."""
    return POD_START.format(name=name) if name in PODS else netauto.render_router(d.router(name), d.site_of(name))


def typed_by_hand(d: Data, name: str) -> list:
    """What somebody typed on the router and never saved."""
    if name == "spine2":
        return [f"router bgp {d.router(name)['asn']}", f"neighbor {d.peer('spine2', 'leaf1')} shutdown"]
    if name == "edge":
        return [f"ip route {d.attacked}/32 blackhole"]
    return []


def given_files(d: Data) -> dict:
    """The files of ``/root/automation`` beside the programs: ``{path: text}``."""
    fabric = d.fabric
    ghost = {**d.router("leaf2"), "name": "leaf3", "address": f"{d.net}.0.{netauto.GHOST}",
             "asn": d.router("spine1")["asn"] + 60,
             "router_id": f"{d.net}.1.{netauto.GHOST}", "networks": [f"{d.net}.1.{netauto.GHOST}/32"]}
    silent = {**fabric, "routers": [*fabric["routers"][:3], ghost, fabric["routers"][3]]}
    files = {
        "fabric.yml": netauto.to_yaml(fabric, "The fabric: four routers in service"),
        "silent.yml": netauto.to_yaml(silent, "The fabric and leaf3, a router that does not answer"),
        "pods.yml": netauto.to_yaml(d.pods, "Three routers to configure (part 2)"),
        "templates/router.conf.j2": TEMPLATE_SKELETON,
    }

    def render(router, extra=()):
        return netauto.render_router(router, fabric, tidy=False, extra=extra)

    for router in (*fabric["routers"], ghost):
        files[f"configs/{router['name']}.conf"] = render(router)
    leaf1, leaf2 = d.router("leaf1"), d.router("leaf2")
    more1, more2 = ({**router, "networks": [*router["networks"], network]}
                    for router, network in ((leaf1, d.release[2]), (leaf2, d.release[3])))
    wrong = {**more1, "neighbors": [{**n, "asn": n["asn"] + 70} if n["description"] == "spine1" else n
                                    for n in more1["neighbors"]]}
    files["changes/leaf1-good.conf"] = render({**more1, "router_id": f"{d.net}.1.{100 + 3}"})
    files["changes/leaf1-lost.conf"] = render(wrong)
    files["changes/leaf1-late.conf"] = render(more1, [f"ip route {d.peer('leaf1', 'spine1')}/32 blackhole", "!"])
    files["changes/leaf1-refused.conf"] = render(more1).replace(
        " !\n address-family", f" neighbor {d.net}.2.{netauto.GHOST} timers 5 15\n !\n address-family")
    files["changes/leaf2-good.conf"] = render(more2)
    files["changes/leaf2-cut.conf"] = render(more2).replace(" description management\n",
                                                            " description management\n shutdown\n")
    for router, network in zip(fabric["routers"], d.release):
        new = {**router, "networks": [*router["networks"], network]}
        files[f"release-2/{router['name']}.conf"] = render(new)
        files[f"release-1/{router['name']}.conf"] = render(wrong if router["name"] == "leaf1" else new)
    return files


SSH_CONFIG = """Host *
    User deploy
    IdentityFile /root/.ssh/deploy
    StrictHostKeyChecking accept-new
"""
GIT_CONFIG = "[user]\n\tname = Automation\n\temail = automation@ctl.example\n[init]\n\tdefaultBranch = main\n"
REPOSITORY = "/root/backups"


# ---------------------------------------------------------------------------
# The solutions, as commands
# ---------------------------------------------------------------------------

APPLY_PODS = f"""cd {DIRECTORY}
mkdir -p pods
./render.py pods.yml pods
for p in pod1 pod2 pod3; do
    ssh $p "sudo sh -c 'cat > /etc/frr/frr.conf'" < pods/$p.conf
    ssh $p sudo {netauto.RELOAD} --reload /etc/frr/frr.conf
done
"""


def edge_commands(d: Data) -> str:
    """Part 3 on ``edge``: the file edited with sed, then applied."""
    return f"""cd /etc/frr
sed -i 's|^  network {d.old}$|  network {d.new}|' frr.conf
echo 'ip route {d.attacked}/32 blackhole' >> frr.conf
{netauto.RELOAD} --test /etc/frr/frr.conf
{netauto.RELOAD} --reload /etc/frr/frr.conf
"""


def _code(text: str, language: str = "") -> str:
    """A block of code, outside the texts to translate."""
    return no_tr(f"\n```{language}\n{text.strip()}\n```\n")


def _functions(*texts: str) -> str:
    return _code("\n\n".join(texts), "python")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _topology() -> dict:
    """The management networks on ``eth0``, then ``eth1``, ``eth2``... in the order of the links, as in the inventories;
    ``isp`` and ``dc`` have no management address: their link is ``eth0`` (Kathara wants the interfaces from 0 on)."""
    topology = {"mgmt": {m: 0 for m in ("ctl", *FABRIC, *PODS, "edge")}, "mgmt_h": {m: 0 for m in HIDDEN}}
    count = {"isp": -1, "dc": -1}
    for a, b in (*FABRIC_LINKS, *POD_LINKS, *BORDER_LINKS, *HIDDEN_LINKS):
        for m in (a, b):
            count[m] = count.get(m, 0) + 1
        topology[f"{a}_{b}"] = {a: count[a], b: count[b]}
    return topology


class NetScheme(NetScheme0):
    _machine_specs = {
        "ctl": {"image": NETDEV, "color": "lightblue", "weight": 3},
        **{m: {"image": NETDEV, "color": "lightyellow"} for m in FABRIC},
        **{m: {"image": NETDEV, "color": "lightgreen"} for m in PODS},
        "edge": {"image": NETDEV, "color": "orange"},
        **{m: {"image": NETDEV, "color": "lightgrey", "allow_connection": False} for m in ("isp", "dc")},
        **{m: {"image": NETDEV, "hidden": True, "allow_connection": False} for m in HIDDEN},
    }
    _machine_specs["ctl_h"]["weight"] = 8              # 41 MiB while it runs the programs
    _network_specs = {
        "mgmt": {"mode": "switch", "color": "lightblue"}, "mgmt_h": {"mode": "switch"},
        **{f"{a}_{b}": {"mode": "cable"} for a, b in (*FABRIC_LINKS, *POD_LINKS, *BORDER_LINKS)},
    }
    _topology = _topology()

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Why programs configure routers"), tag="why")
            + tr("""
Typing commands works for three routers. With three hundred, the same change typed three hundred times is typed wrong
somewhere, and nobody knows which router is different from the others. So the work is turned around: people write
**data** (which routers, which links, which neighbours), and programs do the rest:

```
 inventory + template  --->  configurations  --->  routers
       (data)                   (files)               |
          ^                                           v
          +------------  what the routers say  -------+
```

A router then has three configurations, and most of the work consists in comparing them:

| configuration | where it is | who writes it |
|---|---|---|
| **intended** | the files made from the data | the program |
| **running** | the memory of the router: what it does now | the last command, from a program or from a person |
| **saved** | `/etc/frr/frr.conf`: what it does after a restart | `write memory`, or a program |

When all three are equal, everything is quiet. The routers of this lab run **FRR** and speak **eBGP**: every router has
its own AS number, and every neighbour is written in the configuration with its address and its AS number.
""")
            + info_subtitle(tr("The inventory"), tag="inventory")
            + tr("""
The data are in a **YAML** file. A list has dashes, a dictionary has `key: value`, the indentation gives the structure:

```
settle: 12
routers:
  - name: r1
    address: 192.0.2.11
    asn: 64496
    neighbors:
      - {address: 198.51.100.1, asn: 64497, description: r2}
      - {address: 198.51.100.3, asn: 64498, description: r3, password: opensesame}
```

In Python, `yaml.safe_load(file)` gives dictionaries and lists:

```python
for router in site["routers"]:
    for neighbor in router["neighbors"]:
        print(router["name"], neighbor["address"], neighbor.get("password", "no password"))
```

A key may be **optional**: here `password` exists for one neighbour only. `neighbor["password"]` stops the program
with a `KeyError` for the others; `neighbor.get("password")` gives `None`, and `"password" in neighbor` answers yes
or no.
""")
            + info_subtitle(tr("Reading a router from a program"), tag="reading")
            + tr("""
The oldest way is to send the command a person would type and to take the answer apart. The text of
`show bgp summary` is made for eyes: a column gets wider, a word changes in the next version, and the program reads
something wrong. This is called *screen scraping*. When the router can answer in **JSON**, ask for JSON:

```
r1> show bgp ipv4 unicast summary json
{
  "routerId":"203.0.113.1",
  "as":64496,
  "peers":{
    "198.51.100.1":{
      "remoteAs":64497,
      "state":"Established",
      ...
```

`state` is the state of the BGP session. Only `Established` is good; `Idle`, `Active`, `Connect`, `OpenSent`... mean
that the session is down.

**Netmiko** is a Python library that opens an SSH session, waits for the prompt, sends a command and gives back its
text. It knows about a hundred systems; the command line of FRR looks like that of Cisco IOS:

```python
from netmiko import ConnectHandler

with ConnectHandler(device_type="cisco_ios", host="192.0.2.11", username="monitor", password="...",
                    conn_timeout=5) as session:
    text = session.send_command("show version")
```

`send_command()` returns text, also for a command that the router refuses (`% Unknown command`). A connection that fails
raises an exception of `netmiko.exceptions`: `NetmikoTimeoutException` when nobody answers,
`NetmikoAuthenticationException` when the password is refused. A program that reads many routers must catch them: **one
silent router must not hide the state of all the others.**

A program that only reads gets an account that can only read. Here it is `monitor`: it falls directly in the command
line of the router (`vtysh -u`), which has the `show` commands and refuses `configure terminal` and
`show running-config`.

**The exit status.** Other programs call yours, and they read its exit status, not its text. The convention is the
one of `diff`: 0 = nothing to report, 1 = something was found. In Python: `sys.exit(1)`.
""")
            + info_subtitle(tr("Templates"), tag="templates")
            + tr("""
A **template** is the text of the configuration with holes. **Jinja2** fills them from the data:

| in the template | effect |
|---|---|
| `{{ router.asn }}` | the value; `router.asn` is `router["asn"]` |
| `{% for neighbor in router.neighbors %}` … `{% endfor %}` | the lines between, once per element |
| `{% for name, value in table.items() %}` | the same for a dictionary |
| `{% if neighbor.password is defined %}` … `{% endif %}` | the lines between, only if the key exists |
| `{# text #}` | a comment, absent from the result |

```
router bgp {{ router.asn }}
{% for neighbor in router.neighbors %}
 neighbor {{ neighbor.address }} remote-as {{ neighbor.asn }}
{% endfor %}
```

The options `trim_blocks` and `lstrip_blocks` of the `Environment` remove the empty lines that `{% … %}` would leave.

**A value that is missing.** By default Jinja2 writes *nothing* in its place: `neighbor 198.51.100.1 remote-as ` goes
out to the router, and the fault is found there, or later. With `undefined=StrictUndefined`, `template.render()` raises
`UndefinedError` instead (`'dict object' has no attribute 'asn'`). `is defined` still works for the keys that are really
optional.

**Files that go together.** If the third router of ten has a fault in its data, a program that writes each file at once
leaves two new files and eight old ones. Make every text first; write the files when all of them are good.

**A first check without a router**: `vtysh -C -f FILE` reads a configuration and applies nothing. It finds the lines
that do not exist (`line 12: % Unknown command`), not a wrong address or a wrong AS number.
""")
            + info_subtitle(tr("Giving a router a whole configuration: frr-reload.py"), tag="reload")
            + tr("""
Sending commands says what to **do**. Sending a whole configuration says what must **be**: the router computes the
difference and does only that. On FRR this is the work of `/usr/lib/frr/frr-reload.py` (it is not in the `PATH`), run
as root on the router:

| command | effect |
|---|---|
| `/usr/lib/frr/frr-reload.py --test FILE` | prints the lines to delete and the lines to add. Changes nothing |
| `/usr/lib/frr/frr-reload.py --reload FILE` | sends these lines to the running configuration, then saves the result in `/etc/frr/frr.conf` |

```
Lines To Delete
===============
ip route 203.0.113.9/32 192.0.2.254

Lines To Add
============
router bgp 64496
 address-family ipv4 unicast
  network 198.51.100.0/24
```

- **When nothing differs, `--test` prints nothing** on its standard output. The order of the blocks, the comments and
  the empty lines do not count: it compares configurations, not texts. A second `--reload` of the same file does
  nothing. This property is called *idempotence*.
- **What runs and is not in the file is deleted.** An old file, or a file that forgets what somebody typed last night,
  removes it. Read *Lines To Delete* before each `--reload`.
- **Exit status.** A line that does not exist (`neighbour` for `neighbor`) makes it refuse the whole file: status 1,
  nothing applied. A line that exists but that `bgpd` refuses, for example the timers of a neighbour without an AS
  number, is different: status 1 too, but **the other lines are applied**. The router is then in a state that nobody
  described.
- **It says yes to a bad idea.** A wrong AS number for a neighbour is a correct line: status 0, and the session is lost.

Some changes cut the BGP sessions by themselves. Adding or removing a `network` does not. Another `bgp router-id`,
another description or other timers of a neighbour close the sessions concerned; they open again after a few seconds
(`timers connect`).

**The running configuration as a file.** `vtysh -c 'show running-config'` prints it, after three lines that are not
part of it (`Building configuration...`, an empty line, `Current configuration:`). Without these three lines the text
is a file for `frr-reload.py`, and it brings the router back exactly to where it was.
""")
            + info_subtitle(tr("The module fleet.py"), tag="fleet")
            + tr("""
From part 4 on, the programs act on the routers with the account `deploy`: an SSH key, a shell, `sudo`. The module
`fleet.py` is given. It only carries things to the routers:

| function | effect |
|---|---|
| `inventory(path)` | the YAML file as dictionaries and lists |
| `run(router, command, timeout=30)` | runs a shell command **as root** on the router, returns what it prints (standard output) |
| `put(router, path, text)` | writes a file on the router |

`router` is an entry of the inventory. Two exceptions tell what went wrong:

- `Unreachable`: no connection, or the command had not finished after `timeout` seconds;
- `CommandFailed`: the command ran and its exit status is not 0. `error.output` holds everything it printed.
""")
            + info_subtitle(tr("Checking a change, and going back"), tag="check")
            + tr("""
A change is good when the network works afterwards, not when the command ended well. So a program looks at the router
**before** and **after**:

1. note what works now: the neighbours that are `Established`;
2. keep the way back: the running configuration;
3. apply the change;
4. **wait**, then look again. If a neighbour of step 1 is lost, put the old configuration back.

Three details decide whether it works:

- **Compare with before, not with perfection.** A neighbour that was down before the change is not a reason to go back.
- **A lost neighbour does not disappear at once.** When a change stops the packets without closing the session, BGP
  notices nothing before the **hold time** ends: with a hold time of 9 seconds, the session still says `Established` 8
  seconds later. In the other direction, a session closed by the change needs a few seconds to come back. A check made
  at once is wrong in both cases. The inventory has the time to wait: `settle`, longer than the hold time.
- **Keep the running configuration, not the saved one.** Somebody may have typed a change that was never saved. Going
  back to `/etc/frr/frr.conf` would remove it, without telling anybody.
""")
            + info_subtitle(tr("Drift"), tag="drift")
            + tr("""
A router **drifts** when its running configuration is no longer the intended one: a command typed at night during a
failure, a test that somebody forgot. The next automatic change will remove it or fail on it. So a program compares
the routers with their files regularly, and tells people.

A comparison of the texts gives false alarms: FRR prints its own order, and does not print the default values.
Compare the meaning: `frr-reload.py --test` does it on the router.

What to do with a drift is a decision. Either the file is right, and the router gets it again; or the person who
typed was right, and the **data** must learn the change. A program that always "repairs" also removes the change that
saved the network last night.
""")
            + info_subtitle(tr("Changing many routers"), tag="rollout")
            + tr("""
The most dangerous program is the one that sends a mistake everywhere in ten seconds. A **rollout** limits the damage:

- **check before you start**: does every router answer? If not, do not begin a change that cannot be finished;
- **one at a time**: the next router waits until the one before has been checked. In a redundant network the traffic
  takes the other path meanwhile; two spines changed together leave no path at all;
- **stop at the first failure**: put this router back, leave the next ones alone, and end with an error;
- **be able to start again**: once the data are corrected, run the same command. The routers that are already done are
  left alone, the others are done. No list of "what is left" is needed: idempotence gives it.

Large networks add a first step with one or two routers of little importance (*canaries*), and wait longer there.
""")
            + info_subtitle(tr("When the change cuts your own way"), tag="confirmed")
            + tr("""
A program goes back through the same SSH connection it used for the change. If the change closes this way (a filter,
a route, the management interface), the program can do nothing any more, and somebody drives to the router.

The answer is to prepare the way back **on the router**, before the change:

1. start on the router a job that waits some seconds and then puts the old configuration back;
2. apply the change;
3. open a **new** connection: an old one proves nothing. If it works, **confirm**: stop the job;
4. if it does not, do nothing. The router comes back by itself.

Juniper calls it `commit confirmed`, Cisco IOS `configure terminal revert timer`, NETCONF has an operation for it.

A command started by SSH normally dies with its connection, or keeps the connection open. To leave a job behind,
detach it from both:

```
nohup sh -c 'sleep 60; echo done > /tmp/result' > /dev/null 2>&1 < /dev/null & echo $! > /tmp/job.pid
```

`$!` is the number of the process started last; `kill $(cat /tmp/job.pid)` stops the job.
""")
            + info_subtitle(tr("The history in Git"), tag="git")
            + tr("""
A Git repository with the running configuration of each router answers "what changed, and when?":
`git log -p r1.conf`. Two rules make it useful. A commit is made **only when something changed**:
`git status --porcelain` prints one line per changed file, and nothing when there is none. A router that does not
answer **keeps its last file**: an empty file would look like "somebody erased everything".
""")
            + info_subtitle(tr("Many routers at the same time"), tag="parallel")
            + tr("""
Opening an SSH session takes from a tenth of a second to several seconds, and the program only waits. **Threads** wait
together:

```python
from concurrent.futures import ThreadPoolExecutor

with ThreadPoolExecutor(max_workers=20) as pool:
    for result in pool.map(function, items):
        print(result)
```

`pool.map()` runs the function on every item, at most 20 at a time, and gives the results **in the order of the
items**. An exception raised in the function comes out in this loop, and ends it: catch it inside the function.
Reading in parallel is safe; changing in parallel is not (section @@ref:rollout@@).
""")
            + info_subtitle(tr("The tools you will meet"), tag="tools")
            + tr("""
The programs of this lab are small so that you see each step. Larger tools do the same steps:

| tool | what it is |
|---|---|
| Ansible | inventory, templates and modules in YAML; made for servers, with modules for routers |
| Nornir | inventory and threads as a Python library: you write the tasks in Python |
| NAPALM | one Python interface for several makers: `load_replace_candidate()`, `compare_config()`, `commit_config()`, `rollback()` |
| Netmiko, Paramiko | the SSH session; Netmiko is built on Paramiko |
| NetBox, Nautobot | the inventory as a database with web pages and an API |

They reach the routers by the command line, or better, by an interface made for programs. **NETCONF** (RFC 6241, over
SSH, XML) has a *candidate* configuration, `commit` and a confirmed commit. **RESTCONF** (RFC 8040) and **gNMI**
(over gRPC) offer such an interface over HTTPS. The structure of the data is described in **YANG** models (RFC 7950),
so that a program knows the name and the type of each value without reading a manual.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def _hidden(self) -> dict:
        """The hidden router of each entry of the plan: ``{machine: entry}``."""
        return {m: entry for key, machines in GROUPS.items() for m, entry in zip(machines, self.data.plan[key])}

    def _start_network(self):
        """The management addresses, forwarding, the names."""
        d = self.data
        names = "".join(f"{d.router(r)['address']} {r}\n" for r in (*FABRIC, *PODS, "edge"))
        addresses = {"ctl": f"{d.net}.0.5", **{r: d.router(r)["address"] for r in (*FABRIC, *PODS, "edge")}}
        hidden = {m: entry["address"] for m, entry in self._hidden().items()}
        addresses["ctl_h"] = hidden["oslo"].rsplit(".", 1)[0] + ".5"
        for m, address in {**addresses, **hidden}.items():
            self.cmd(m, f"ip addr replace {address}/24 dev eth0")
        self.file("ctl", "/etc/hosts", f"127.0.0.1 localhost\n{d.net}.0.5 ctl\n{names}")
        for m in (*VISIBLE_ROUTERS, *hidden):
            set_ip_forward(self, m, True)

    def _router(self, machine: str, text: str):
        """The accounts and the files of a router; the daemons start in step 2."""
        d = self.data
        password = d.password if machine in VISIBLE_ROUTERS else d.plan["password"]
        self.cmd(machine, netauto.accounts_cmd(password, d.public_key))
        for path, content, owner in (("daemons", netauto.DAEMONS, "frr:frr"),
                                     ("vtysh.conf", netauto.VTYSH_CONF, "frr:frrvty"), ("frr.conf", text, "frr:frr")):
            self.file(machine, f"/etc/frr/{path}", content, permissions=0o640, owner=owner)

    def _by_hand(self, machine: str, step: int):
        lines = typed_by_hand(self.data, machine)
        if lines:
            self.cmd(machine, "vtysh " + " ".join(f"-c '{line}'" for line in ("configure terminal", *lines)), step=step)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._start_network()
        for m in VISIBLE_ROUTERS:
            self._router(m, start_config(d, m))
        for m, entry in self._hidden().items():
            self._router(m, entry["baseline"])
            self.file(m, netauto.BASELINE, entry["baseline"])
            self.file(m, netauto.RESET_PATH, netauto.RESET_SCRIPT, permissions=0o755)
        for m in (*VISIBLE_ROUTERS, *self._hidden()):
            self.cmd(m, "systemctl start frr; systemctl start ssh", step=2, timeout=60)
        for m in FABRIC + ("edge",):
            self._by_hand(m, step=3)

        for m in ("ctl", "ctl_h"):
            self.cmd(m, "install -d -m 700 /root/.ssh")
            self.file(m, netauto.KEY, d.private_key, permissions=0o600)
            self.file(m, "/root/.gitconfig", GIT_CONFIG)
        for m in ("ctl", "ctl_h"):                      # a program may call ssh itself: the same way on both
            self.file(m, "/root/.ssh/config", SSH_CONFIG, permissions=0o600)
        directories = sorted({f"{DIRECTORY}/{path.rsplit('/', 1)[0]}" for path in given_files(d) if "/" in path})
        self.cmd("ctl", f"mkdir -p {' '.join(directories)}; git init -q {REPOSITORY}")
        for path, text in {**given_files(d), "fleet.py": netauto.fleet_source()}.items():
            self.file("ctl", f"{DIRECTORY}/{path}", text)
        for name, text in SKELETONS.items():
            self.file("ctl", f"{DIRECTORY}/{name}", text, permissions=0o755)
        self.file("ctl_h", netauto.PROBE_PATH, netauto.probe_source(), permissions=0o700)
        self.file("ctl_h", netauto.PLAN_PATH, netauto.plan_text(d.plan), permissions=0o600)

    @sre_state(user_allowed=False)
    def save(self):
        """The programs are files: they are saved as they are.  The running configuration of each router is written to a
        file; ``edge`` notes whether its new prefix was announced without cutting the sessions, which a restart
        hides."""
        d = self.data
        for m in VISIBLE_ROUTERS:
            self.cmd(m, f"vtysh -c 'show running-config' | sed '1,/^Current configuration:/d' > {RUNNING_FILE}",
                     allow_error=True)
        neighbors = [d.peer("edge", "isp"), d.peer("edge", "dc")]
        self.cmd("edge", netauto.note_kept_cmd(neighbors, d.new, MIN_AGE, KEPT_FILE), allow_error=True)

    @sre_state(user_allowed=False)
    def restore(self):
        """The network and the daemons (with the saved ``frr.conf``), then the running configuration of each router as
        it was, and its ``frr.conf`` again."""
        d = self.data
        self._start_network()
        for m in (*VISIBLE_ROUTERS, *self._hidden()):
            self.cmd(m, "systemctl start frr; systemctl start ssh", step=2, timeout=60, allow_error=True)
        for m in VISIBLE_ROUTERS:
            self.cmd(m, f"[ ! -s {RUNNING_FILE} ] || {{ cp -p /etc/frr/frr.conf /root/.frr.saved; "
                        f"{netauto.RELOAD} --reload {RUNNING_FILE} >/dev/null 2>&1; "
                        "cat /root/.frr.saved > /etc/frr/frr.conf; "
                        f"rm -f /root/.frr.saved {RUNNING_FILE}; }}", step=3, timeout=60, allow_error=True)
        family = f"-c 'router bgp {d.router('edge')['asn']}' -c 'address-family ipv4 unicast'"
        self.cmd("edge", f"[ ! -e {KEPT_FILE} ] || {{ vtysh -c 'configure terminal' {family} -c 'no network {d.new}'; "
                         f"{netauto.SESSIONS_UP_CMD}; vtysh -c 'configure terminal' {family} -c 'network {d.new}'; "
                         f"rm -f {KEPT_FILE}; }}", step=4, timeout=60, allow_error=True)

    def _restart(self, *machines):
        """Routers of the students back to their start, whatever was done to them."""
        for m in machines:
            self.file(m, "/etc/frr/frr.conf", start_config(self.data, m), permissions=0o640, owner="frr:frr")
            self.file(m, "/etc/frr/daemons", netauto.DAEMONS, permissions=0o640, owner="frr:frr")
            self.cmd(m, "ip link set eth0 up; pkill -f 'sleep [0-9]*; /usr/lib/frr' ; "
                        "vtysh -c 'show bgp summary' >/dev/null 2>&1 || systemctl restart frr; "
                        f"{netauto.RELOAD} --reload /etc/frr/frr.conf >/dev/null 2>&1 || systemctl restart frr", step=2,
                     timeout=60, allow_error=True)
            self._by_hand(m, step=3)

    @sre_state(user_allowed=True,
               description=tr("spine1, spine2, leaf1 and leaf2 as at the start (your programs stay)",
                              fr="spine1, spine2, leaf1 et leaf2 comme au début (vos programmes restent)"))
    def restart_fabric(self):
        self._restart(*FABRIC)

    @sre_state(user_allowed=True, description=tr("pod1, pod2 and pod3 without configuration, as at the start",
                                                 fr="pod1, pod2 et pod3 sans configuration, comme au début"))
    def restart_pods(self):
        self._restart(*PODS)

    @sre_state(user_allowed=True, description=tr("edge as at the start (part 3)", fr="edge comme au début (partie 3)"))
    def restart_edge(self):
        self._restart("edge")

    # one helper per part, used by its solve_ state and by final

    def _program(self, name: str):
        self.file("ctl", f"{DIRECTORY}/{name}", SOLUTIONS[name], permissions=0o755)

    def _solve_part1(self):
        self._program("neighbors.py")

    def _solve_part2(self):
        self._program("render.py")
        self.file("ctl", f"{DIRECTORY}/templates/router.conf.j2", TEMPLATE)
        self.file("ctl", "/root/.apply", APPLY_PODS)
        self.cmd("ctl", "bash /root/.apply; rm -f /root/.apply", step=2, timeout=90)
        self.cmd("pod2", netauto.SESSIONS_UP_CMD, step=3, timeout=60)

    def _solve_part3(self):
        self.cmd("edge", netauto.SESSIONS_UP_CMD, timeout=60)
        self.file("edge", "/root/.apply", edge_commands(self.data), step=2)
        self.cmd("edge", "bash /root/.apply; rm -f /root/.apply", step=2, timeout=60)

    def _solve_part4(self):
        self._program("change.py")

    def _solve_part5(self):
        self._program("drift.py")

    def _solve_part6(self):
        self._program("rollout.py")

    def _solve_bonus_git(self):
        self._program("backup.py")

    def _solve_bonus_confirmed(self):
        self._program("confirmed.py")

    def _solve_bonus_parallel(self):
        self._program("survey.py")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (neighbors.py)",
                                                  fr="Partie 1 : solution (neighbors.py)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (render.py, its template, the three pods configured)",
                              fr="Partie 2 : solution (render.py, son modèle, les trois pods configurés)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the change of edge)",
                                                  fr="Partie 3 : solution (le changement sur edge)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (change.py)", fr="Partie 4 : solution (change.py)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (drift.py)", fr="Partie 5 : solution (drift.py)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (rollout.py)",
                                                  fr="Partie 6 : solution (rollout.py)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (backup.py)", fr="Bonus : solution (backup.py)"))
    def solve_bonus_git(self):
        self._solve_bonus_git()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (confirmed.py)",
                                                  fr="Bonus : solution (confirmed.py)"))
    def solve_bonus_confirmed(self):
        self._solve_bonus_confirmed()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (survey.py)", fr="Bonus : solution (survey.py)"))
    def solve_bonus_parallel(self):
        self._solve_bonus_parallel()

    @sre_state(user_allowed=False, description=tr("Every part and every bonus.",
                                                  fr="Toutes les parties et tous les bonus."))
    def final(self):
        """Every grade element at its maximum, bonuses included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus_git()
        self._solve_bonus_confirmed()
        self._solve_bonus_parallel()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # step 1: the programs are read on ctl; step 2: they are written on ctl_h, and run there
        archive = netauto.programs_archive(self.test("ctl", netauto.PROGRAMS_CMD, allow_error=True, timeout=20)[0])
        document = ""
        if archive:
            self.test("ctl_h", netauto.install_programs_cmd(archive), step=2, allow_error=True, timeout=20)
            document = self.test("ctl_h", netauto.PROBE_CMD, step=2, allow_error=True, timeout=PROBE_TIMEOUT)[0]
        report = netauto.Report(netauto.parse_probe(document), d.plan)

        pods = {m: get_bgp_summary(self, m, allow_error=True).get("peers", {}) for m in PODS}
        pod_routes = {m: get_frr_routes(self, m) for m in PODS}
        clients = {m: get_frr_routes(self, m) for m in ("isp", "dc")}
        seen = {m: self.test(m, netauto.session_and_route_cmd(d.peer(m, "edge"), d.new), allow_error=True)[0]
                for m in ("isp", "dc")}
        kept = [netauto.announced_since(out, d.peer(m, "edge")) for m, out in seen.items()]
        saved = parse_frr_config(self.test("edge", "cat /etc/frr/frr.conf", allow_error=True)[0] or "")
        running = parse_frr_config(self.test("edge", "vtysh -c 'show running-config'", allow_error=True)[0] or "")
        agree = netauto.reload_is_empty(*self.test("edge", netauto.RELOAD_TEST_CMD, allow_error=True, timeout=30))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Network automation: this session"),
            hash="4467c375cd7e972c",
            description=tr("""
**The routers.** All of them run FRR and speak eBGP. `ctl` reaches them by the management network `{net}.0.0/24`, on
their interface `eth0`.

| machine | management address | role |
|---|---|---|
| `ctl` | {net}.0.5 | your control machine: the programs are in `{directory}` |
| `spine1`, `spine2` | {spine1}, {spine2} | a fabric in service, where you try your programs (parts 1, 4, 5, 6) |
| `leaf1`, `leaf2` | {leaf1}, {leaf2} | |
| `pod1`, `pod2`, `pod3` | {pod1}, {pod2}, {pod3} | three routers without configuration (part 2) |
| `edge` | {edge} | the border router (part 3) |
| `isp`, `dc` | | its two neighbours; you have no terminal there |

**Two accounts on each router**, reached from `ctl`:

- `monitor`, password `{password}`: the command line of the router, to read only. Try `ssh monitor@leaf1`;
- `deploy`, with the key of `ctl`: a shell and `sudo`. Try `ssh leaf1`.

**In `{directory}` on `ctl`**:

| file | content |
|---|---|
| `fabric.yml`, `silent.yml` | the inventory of the fabric; the same with a router `leaf3` that does not answer |
| `pods.yml`, `templates/` | the inventory of the three pods, the template to write (part 2) |
| `configs/` | the intended configuration of each router of the fabric |
| `changes/`, `release-1/`, `release-2/` | new configurations, good and bad, for your tests |
| `fleet.py` | given: runs commands on the routers (section @@ref:fleet@@) |
| the other `.py` files | your programs: each one says what it must do and stops where your work begins |

**How to work.**

- The parts are independent: do them in any order; a part done gives all its points.
- A program is started like this: `./neighbors.py fabric.yml`. `echo $?` shows its exit status.
- Break the fabric without fear: the state *spine1, spine2, leaf1 and leaf2 as at the start* (*Apply Configuration*
  tab) repairs it and leaves your programs alone. There is one for the pods and one for `edge`.

**What the evaluation does.** It copies your programs (`*.py` and `templates/`) to another control machine and runs them
there, on routers that you do not see: other names, other addresses, other numbers of neighbours, and faults of its
own. That machine has the same key, the same SSH settings and the same Python modules, and nothing else of `ctl`. So
take every value from the inventory. The evaluation looks at what your program prints, at its exit status, and at the
routers. It takes about a minute.
""").format(net=d.net, directory=DIRECTORY, password=d.password,
            **{m: d.router(m)["address"] for m in (*FABRIC, *PODS, "edge")})
            + instructor(tr("""
**For the instructor.** `final` applies every part and every bonus (104 + 18); `solve_part1` to `solve_part6` and the
three `solve_bonus_…` states apply one part each. Every question ends with its solution.

The programs run on the hidden machine `ctl_h`, in front of nine hidden routers in three groups: one is read,
compared and saved (`{readers}`), one receives the single changes (`{changed}`), one receives the rollout
(`{rolled}`). They are put back to their start before each run. The report is one JSON document of facts:
`sre cat --tests` on an archive shows it, with what each program printed. A program that still raises
`NotImplementedError` is run once only.

On the fabric, somebody closed on `spine2` the session with `leaf1` (`neighbor … shutdown`, never saved): it is what
part 1 and part 5 find there.
""").format(readers=", ".join(e["name"] for e in d.plan["readers"]),
            changed=", ".join(e["name"] for e in d.plan["changed"]),
            rolled=", ".join(e["name"] for e in d.plan["rolled"]))),
        )

        # -- part 1 ----------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Reading the routers"))
        self.question_dummy(
            section=self.section(0),
            title=tr("neighbors.py: which sessions are down?"),
            hash="fff326edef4f1b3f",
            description=tr("""
Sections @@ref:inventory@@ and @@ref:reading@@. `neighbors.py INVENTORY` compares the BGP neighbours of each router
with the inventory. It uses Netmiko and the account `monitor` of the inventory, and prints **one line per fault**:

| line | meaning |
|---|---|
| `ROUTER ADDRESS down` | the router has this neighbour, and the session is not established |
| `ROUTER ADDRESS missing` | the inventory has this neighbour, the router does not |
| `ROUTER unreachable` | the router does not answer; the program goes on with the next one |

It ends with status 1 when it printed something. When there is no fault, it prints nothing and ends with status 0.

1. On `ctl`, open a session by hand: `ssh monitor@leaf1`, then `show bgp ipv4 unicast summary`, and the same command
   followed by `json`. Find the state of each neighbour in the JSON text.
2. Write `peers()`: it asks one router, and returns the state of each neighbour.
3. Write the loop of `main()`: compare, print. Think of the router that does not answer.
4. End with the right status.

Try it with `fabric.yml` (one session of the fabric is really down: both ends must be told) and with `silent.yml`. In
this part, do not use `fleet.py`: it does not exist where this program is evaluated.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:reading@@ shows the JSON text, a session opened with Netmiko, the two exceptions and the exit
status. Section @@ref:inventory@@ shows the loop over the routers and their neighbours.
"""))
            + hint(tr("""
**Hint 2.**

- `send_command("show bgp ipv4 unicast summary json")` returns text; `json.loads(text)["peers"]` is a dictionary
  whose keys are the addresses of the neighbours.
- `missing` means: the address is not a key of this dictionary. `down` means: it is, and its `state` is not
  `Established`.
- The `try` goes around the call of `peers()`, inside the loop, and ends with `continue`: around the whole loop, the
  first silent router would stop the program. `silent.yml` puts one before the last router to show it.
- Count the lines you print; the status follows from the count. A line such as `leaf1 ok` is one line too many: with no
  fault, nothing must be printed.
"""), level=2)
            + hint(tr("""
**Hint 3.** The two functions of `neighbors.py`:
""") + _functions(*NEIGHBORS), level=3)
            + instructor(tr("""
**Solution.** The two functions of `neighbors.py` (the rest is the file that was given):
""") + _functions(*NEIGHBORS) + tr("""
On the fabric it prints `spine2 {there} down` and `leaf1 {here} down`. The evaluation runs it with an inventory that
has a closed session, two neighbours unknown to their routers and a router that does not answer, placed before the last
one; then with an inventory without fault.
""").format(there=d.peer("spine2", "leaf1"), here=d.peer("leaf1", "spine2"))),
        )
        self.add_grade_element(title=no_tr("neighbors_down"), max_grade=5, grade_part=part1,
                               grade=5 * int(report.neighbors_down()),
                               description=tr("the sessions that are down are told, and no other"))
        self.add_grade_element(title=no_tr("neighbors_missing"), max_grade=4, grade_part=part1,
                               grade=4 * int(report.neighbors_missing()),
                               description=tr("a neighbour that the router does not know is told as missing"))
        self.add_grade_element(title=no_tr("neighbors_unreachable"), max_grade=4, grade_part=part1,
                               grade=4 * int(report.neighbors_unreachable()),
                               description=tr("a router that does not answer is told, and the next ones are read"))
        self.add_grade_element(title=no_tr("neighbors_status"), max_grade=3, grade_part=part1,
                               grade=3 * int(report.neighbors_status()),
                               description=tr("status 1 with faults; nothing printed and status 0 without"))

        # -- part 2 ----------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Configurations made from data"))
        self.question_dummy(
            section=self.section(0),
            title=tr("render.py and its template"),
            hash="3ebdb43e9b9367eb",
            description=tr("""
Section @@ref:templates@@. `render.py INVENTORY DIRECTORY` writes one file `NAME.conf` per router of the inventory in a
directory that exists, from the template `templates/router.conf.j2`.

1. Write the template. The model is the configuration of a router in service: `cat /etc/frr/frr.conf` on `leaf1`, to
   compare with its entry in `fabric.yml`. Every value that comes from the inventory must be a hole of the template.
2. Two keys of a neighbour are **optional**; `pods.yml` has them:

| key | line of the configuration |
|---|---|
| `password` | `neighbor ADDRESS password VALUE`, beside the other lines of the neighbour |
| `prefix_limit` | `neighbor ADDRESS maximum-prefix VALUE`, inside `address-family ipv4 unicast` |

3. Complete `render.py`. When a value that is not optional is missing in the inventory, the program writes **no file
   at all**, says which router is concerned, and ends with a status other than 0.
4. Use it: make the configurations of `pods.yml` and give them to `pod1`, `pod2` and `pod3`. For one router, from `ctl`:

```
ssh pod1 "sudo sh -c 'cat > /etc/frr/frr.conf'" < pods/pod1.conf
ssh pod1 sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
```

The two sessions of the pods must be established, and each pod must know the networks of the two others.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:templates@@ has the holes, the loops, `is defined`, and what `StrictUndefined` changes. The
command `vtysh -C -f FILE` of the same section checks a file on `ctl`.
"""))
            + hint(tr("""
**Hint 2.**

- Copy `/etc/frr/frr.conf` of `leaf1` in the template, then replace: the name, the AS number, the router id (twice:
  also the address of `lo`), one loop over `router.interfaces.items()`, one over `router.neighbors`, one over
  `router.networks`. The timers are at the top of the inventory: `site.keepalive`, `site.hold`, `site.connect`.
- The lines `log …` and the block `interface eth0` are the same on every router: keep them.
- Forgotten often: `prefix_limit` needs a loop of its own, because its line is inside the `address-family`.
- Give `undefined=StrictUndefined` to the `Environment`. Catch `UndefinedError` around `template.render(…)`, and
  return 1 before the first file is written. To test it, remove an `asn` in a copy of `pods.yml`.
- A session of the pods that stays down: `show bgp neighbors` on both ends. The password must be on both.
"""), level=2)
            + hint(tr("""
**Hint 3.** The function of `render.py`, then the template from `router bgp` on (before it: the lines of `leaf1`,
with a loop for the interfaces):
""") + _functions(*RENDER) + _code(TEMPLATE[TEMPLATE.index("{% for name, interface"):]), level=3)
            + instructor(tr("""
**Solution.** `main()` of `render.py`, the template, and the commands on `ctl`:
""") + _functions(*RENDER) + _code(TEMPLATE) + _code(APPLY_PODS) + tr("""
The files are compared by their meaning, not as texts: the order, the comments and additional lines do not count.
""")),
        )
        self.add_grade_element(title=no_tr("render_files"), max_grade=6, grade_part=part2,
                               grade=6 * int(report.render_files()),
                               description=tr("one right configuration per router, for another inventory"))
        self.add_grade_element(title=no_tr("render_options"), max_grade=3, grade_part=part2,
                               grade=3 * int(report.render_options()),
                               description=tr("the passwords and the prefix limits, exactly where the inventory "
                                              "has them"))
        self.add_grade_element(title=no_tr("render_refused"), max_grade=3, grade_part=part2,
                               grade=3 * int(report.render_refused()),
                               description=tr("a value is missing: no file, and a status that says so"))
        up = [pods[a].get(d.peer(a, b), {}).get("established", False)
              for link in POD_LINKS for a, b in (link, link[::-1])]
        self.add_grade_element(title=no_tr("pods_sessions"), max_grade=5, grade_part=part2, grade=5 * int(all(up)),
                               description=tr("the two sessions of the pods are established"))
        lans = {m: d.router(m)["networks"][1] for m in PODS}
        known = [pod_routes[m].get(lans[other], {}).get("protocol") == "bgp"
                 for m in PODS for other in PODS if other != m]
        self.add_grade_element(title=no_tr("pods_routes"), max_grade=3, grade_part=part2, grade=3 * int(all(known)),
                               description=tr("each pod knows the networks of the two others"))

        # -- part 3 ----------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — A change on a router in service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("frr-reload.py, by hand"),
            hash="67f2d221c3adc6b1",
            description=tr("""
Section @@ref:reload@@. Before a program does it, do it once yourself, in the terminal of `edge`. This router
connects the site to `isp` and `dc`. You are asked to:

- announce the network `{new}` to both neighbours;
- stop announcing `{old}`.

The rules: **the two BGP sessions must not be cut**, and everything else that `edge` does today must go on.

1. Write the change in `/etc/frr/frr.conf`.
2. Look at what would happen: `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf`. Read **every** line it prints. Is
   there something that you did not ask for? Find out what it is for, and correct the file.
3. Apply the file with `--reload`.
4. Run `--test` again: it must print nothing. Look at `show bgp ipv4 unicast summary`: the sessions must be older
   than your change.
""").format(new=d.new, old=d.old)
            + hint(tr("""
**Hint 1.** Section @@ref:reload@@: what `--test` prints, and what happens to a line that runs and is not in the file.
"""))
            + hint(tr("""
**Hint 2.**

- The networks are the `network` lines of the block `address-family ipv4 unicast`.
- *Lines To Delete* also holds a line that is not in your request. Somebody typed it on `edge` and never saved it:
  compare `show running-config` and the file. It throws away the packets sent to one address, as one does during an
  attack. Nothing says that it is over: put the line in the file.
- `systemctl restart frr` would apply the file too, and cut both sessions.
- If a session was cut, remove the new `network` with `no network …` and announce it again some seconds later.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/frr/frr.conf`: `network {new}` in place of `network {old}`, and at the end of the file the line
`ip route {attacked}/32 blackhole`. Then `/usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf`.
""").format(new=d.new, old=d.old, attacked=d.attacked), level=3)
            + instructor(tr("""
**Solution.** On `edge`:
""") + _code(edge_commands(d)) + tr("""
The sessions count as kept when `isp` and `dc` received the new prefix more than {age} seconds after their session was
established.
""").format(age=MIN_AGE)),
        )
        lan = d.router("edge")["networks"][1]
        announced = all([routes.get(d.new, {}).get("protocol") == "bgp" and routes.get(lan, {}).get("protocol") == "bgp"
                         and d.old not in routes for routes in clients.values()])

        def emergency(config) -> bool:
            return (f"{d.attacked}/32", "blackhole") in config["static_routes"]

        self.add_grade_element(title=no_tr("edge_networks"), max_grade=4, grade_part=part3, grade=4 * int(announced),
                               description=tr("both neighbours receive the new network, and no longer the old one"))
        self.add_grade_element(title=no_tr("edge_nothing_lost"), max_grade=4, grade_part=part3,
                               grade=4 * int(emergency(running) and emergency(saved)),
                               description=tr("what somebody had typed on edge still works, and is in the file"))
        self.add_grade_element(title=no_tr("edge_agrees"), max_grade=3, grade_part=part3,
                               grade=3 * int(announced and agree),
                               description=tr("the running configuration and the file say the same"))
        self.add_grade_element(title=no_tr("edge_sessions"), max_grade=3, grade_part=part3,
                               grade=3 * int(announced and all([age is not None and age > MIN_AGE for age in kept])),
                               description=tr("the change did not cut the sessions"))

        # -- part 4 ----------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — A change that can be undone"))
        self.question_dummy(
            section=self.section(0),
            title=tr("change.py: check, or go back"),
            hash="6516c505e7b15656",
            description=tr("""
Sections @@ref:reload@@, @@ref:fleet@@ and @@ref:check@@. `change.py INVENTORY ROUTER FILE` gives a router the
configuration of a file. Its last line says what happened:

| line | meaning | status |
|---|---|---|
| `ROUTER unchanged` | the router already runs this configuration; nothing was touched | 0 |
| `ROUTER changed` | the new configuration runs, and it is saved | 0 |
| `ROUTER restored` | a neighbour was lost or a line was refused; the router runs **exactly** what it ran before | 1 |

Write `change()`; `main()` is given.

1. Note what is needed to compare and to go back: the established neighbours, the running configuration.
2. Is there something to change? If not, leave.
3. Apply the new configuration. Wait `settle` seconds, then look: every neighbour that was established must be
   established.
4. If not, or if the router refused a line, put the old configuration back.

Files to try on `leaf1`, with `fabric.yml`:

| file | expected |
|---|---|
| `changes/leaf1-good.conf` | `changed`: another router id closes the sessions, and they come back. Run it twice |
| `changes/leaf1-lost.conf` | `restored`: the AS number of `spine1` is wrong |
| `changes/leaf1-late.conf` | `restored`: the packets for `spine1` are thrown away; BGP needs time to notice |
| `changes/leaf1-refused.conf` | `restored`: one line is refused, and the others are applied |

The session with `spine2` is down from the start: this is not the fault of your change.
""")
            + hint(tr("""
**Hint 1.** The four steps are those of section @@ref:check@@. What `--test` and `--reload` print and their exit
status are in section @@ref:reload@@, `run()` and `put()` in section @@ref:fleet@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two small functions help: `established(router)`, a **set** of addresses read in the JSON of
  `vtysh -c 'show bgp ipv4 unicast summary json'`, and `running(router)`. With sets, "nobody was lost" is
  `before <= after`.
- `show running-config` begins with three lines that are not configuration. With them, `frr-reload.py` refuses the
  file with `% Unknown command: Building configuration...`, and the way back does not work: try it before you need it.
- Write both files on the router with `put()`, the old one first. `frr-reload.py --test FILE` prints nothing when
  there is nothing to do.
- `run()` raises `CommandFailed` when a line is refused. Some lines may be applied: this case also needs the way back.
- Wait the whole time, and look once at the end. A program that stops waiting as soon as the neighbours are there
  misses the file `leaf1-late.conf`: at that moment they still look established.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `change.py`:
""") + _functions(_CHANGE), level=3)
            + instructor(tr("""
**Solution.** In `change.py`, in place of `change()`:
""") + _functions(_CHANGE) + tr("""
The evaluation gives five files to one router, one after the other: a good one that closes the sessions for a moment,
the same again, one that loses a neighbour at once, one that loses it after the hold time, one with a line that
`bgpd` refuses. One neighbour is down all the time. Before the third file, a route that nobody saved is added by
hand: it must still be there afterwards.
""")),
        )
        for name, points, text in (
                ("change_kept", 5, tr("a good change is kept and saved, although the sessions close for a moment")),
                ("change_unchanged", 2, tr("the same file again: unchanged, nothing touched")),
                ("change_lost", 5, tr("a neighbour lost at once: everything is as before, also what was not saved")),
                ("change_late", 4, tr("a neighbour lost after some seconds: everything is as before")),
                ("change_refused", 4, tr("a line refused by the router: everything is as before"))):
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part4,
                                   grade=points * int(getattr(report, name)()), description=text)

        # -- part 5 ----------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Routers that drift"))
        self.question_dummy(
            section=self.section(0),
            title=tr("drift.py: who was changed by hand?"),
            hash="e9c07b3c84280b24",
            description=tr("""
Sections @@ref:reload@@ and @@ref:drift@@. `drift.py INVENTORY DIRECTORY` compares each router of the inventory with its
file `DIRECTORY/NAME.conf`, and prints one line per router:

| line | meaning |
|---|---|
| `ROUTER ok` | the router runs what its file says |
| `ROUTER drift` | it runs something else; **the program changes nothing** |
| `ROUTER fixed` | with the option `--fix` only: it ran something else, and got its file again |
| `ROUTER unreachable` | no answer; the program goes on with the next one |

The status is 1 when at least one router is in `drift` or `unreachable`, otherwise 0.

1. Write `look()` for one router, without `--fix`.
2. Add `--fix`.
3. Complete `main()`: the router that does not answer, the exit status.

Try it with `./drift.py fabric.yml configs`: one router of the fabric was changed by hand. Then with `silent.yml`. Type
something on another router (`vtysh`, a route, a `network` removed) and look again.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:reload@@: which command compares, and what it prints when nothing differs. Section
@@ref:drift@@ says why comparing the texts does not work: the files of `configs/` have another order and comments.
"""))
            + hint(tr("""
**Hint 2.**

- For one router: `put()` the file somewhere else than `/etc/frr/frr.conf`, then `run()` `frr-reload.py --test` on
  it. An empty answer means `ok`; `.strip()` removes an end of line.
- Without `--fix`, never call `--reload`: a program that only looks must not change anything.
- `Unreachable` is caught inside the loop, around one router.
- Look at the drift before you repair it: without `--fix` first, and read what `--test` prints for `spine2`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The two functions of `drift.py`:
""") + _functions(*DRIFT), level=3)
            + instructor(tr("""
**Solution.** The two functions of `drift.py`:
""") + _functions(*DRIFT) + tr("""
On the fabric, `spine2` is in drift: its session with `leaf1` was closed by hand. The evaluation changes two routers
by hand (a route added, a `network` removed), leaves one alone, and puts a silent one before the last of the inventory.
""")),
        )
        for name, points, text in (
                ("drift_found", 5, tr("the routers changed by hand are found, and nothing is touched")),
                ("drift_no_false_alarm", 3, tr("a router that runs its file is ok, whatever the order of the lines")),
                ("drift_goes_on", 2, tr("a router that does not answer is told, and the next ones are compared")),
                ("drift_fixed", 4, tr("with --fix, every router that answers runs its file"))):
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part5,
                                   grade=points * int(getattr(report, name)()), description=text)

        # -- part 6 ----------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — One router after the other"))
        self.question_dummy(
            section=self.section(0),
            title=tr("rollout.py: stop before it is everywhere"),
            hash="7bb9513b5ba63c0d",
            description=tr("""
Sections @@ref:check@@ and @@ref:rollout@@. `rollout.py INVENTORY DIRECTORY` gives each router its file
`DIRECTORY/NAME.conf`, **in the order of the inventory, one at a time**, and prints one line per router it dealt
with: `ROUTER unchanged`, `ROUTER changed` or `ROUTER restored`, with the meaning they have in part 4.

1. Before the first change, check that every router answers. If one does not, print `ROUTER unreachable`, change
   nothing, and end with status 1.
2. Then one router after the other: change it, wait `settle` seconds, check its neighbours. The next one waits until
   this is done.
3. At the first router that loses a neighbour, put this router back, **leave the following ones alone** and end with
   status 1. When everything is done, the status is 0.

If your `change.py` works, `from change import change` gives you the change of one router. If not, write it here:
this part is evaluated without part 4.

Try `release-1`, then `release-2`:

- `./rollout.py fabric.yml release-1`: the file of `leaf1` has a wrong AS number. The two spines change, `leaf1` is
  put back, `leaf2` is not touched;
- `./rollout.py fabric.yml release-2`: the corrected files. The spines are `unchanged`, the leaves change;
- `./rollout.py silent.yml configs`: nothing at all may change.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:rollout@@ gives the four rules, section @@ref:check@@ the change of one router with its
check and its way back.
"""))
            + hint(tr("""
**Hint 2.**

- Two loops, one after the other: the first asks `run(router, "true")` to every router and catches `Unreachable`, the
  second changes them. In a single loop, the silent router is found when half of the network is already changed.
- `release-2` needs no list of what is done: `frr-reload.py --test` prints nothing for a router that has its file,
  and the answer is `unchanged`, without waiting.
- `print(…, flush=True)`: you see each line when it happens, not at the end.
- Use no thread here: the waiting of one router protects the next one.
- For the change of one router, read the hints of part 4.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `rollout.py`, the change of one router, then `main()`:
""") + _functions(*ROLLOUT), level=3)
            + instructor(tr("""
**Solution.** In `rollout.py`. With a `change.py` that works, the first functions are one line:
`from change import change`.
""") + _functions(*ROLLOUT) + tr("""
The evaluation has three routers: a first run with a fourth one that does not answer; a run where the file of the
second router loses a neighbour; a run with the corrected files. The logs of the routers tell whether the second one
waited for the first.
""")),
        )
        for name, points, text in (
                ("rollout_checked", 3, tr("a router does not answer: nothing is changed anywhere")),
                ("rollout_in_order", 5, tr("the routers are changed in order, the next one once the last one works "
                                           "again")),
                ("rollout_put_back", 4, tr("the router that loses a neighbour is put back as it was")),
                ("rollout_stopped", 4, tr("the routers after the failure are left alone, and the status says so")),
                ("rollout_resumed", 4, tr("run again with corrected files, it does what is left and nothing else"))):
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part6,
                                   grade=points * int(getattr(report, name)()), description=text)

        # -- bonus: git ------------------------------------------------------------------------
        bonus_git = self.add_grade_part(no_tr("bonus_git"), tr("Bonus — The history of the configurations"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: backup.py"),
            hash="990b4b6a23510e47",
            description=tr("""
Section @@ref:git@@. `backup.py INVENTORY REPOSITORY` keeps the **running** configuration of each router in a Git
repository that exists, in the file `NAME.conf`.

1. Read the running configuration of each router and write it in its file.
2. Make **one** commit when at least one file changed, none otherwise.
3. A router that does not answer keeps the file it had; the others are saved, and the program ends with status 1.
   Otherwise the status is 0.

An empty repository waits for you: `./backup.py fabric.yml {repository}`, then `git -C {repository} log --stat`.
""").format(repository=REPOSITORY)
            + hint(tr("""
**Hint 1.** Section @@ref:git@@ gives the command that tells whether something changed, section @@ref:fleet@@ how to
read a router.
"""))
            + hint(tr("""
**Hint 2.**

- The running configuration comes from `vtysh -c 'show running-config'`, not from `/etc/frr/frr.conf`: a change that
  nobody saved must be in the history.
- Write the file only after `run()` has answered: opening it for writing first would empty it for a silent router.
- `git add --all`, then `git status --porcelain`: an empty answer means that there is nothing to commit, and
  `git commit` would end with an error.
- Put no date in the files, or every run is a change.
"""), level=2)
            + hint(tr("""
**Hint 3.** `main()` of `backup.py`:
""") + _functions(*BACKUP), level=3)
            + instructor(tr("""
**Solution.** `main()` of `backup.py`:
""") + _functions(*BACKUP) + tr("""
The evaluation runs it three times: on an empty repository, again without a change, then with one router changed by
hand and another one silent.
""")),
        )
        for name, text in (("backup_saved", tr("one commit with the running configuration of every router")),
                           ("backup_quiet", tr("no commit when nothing changed")),
                           ("backup_change", tr("one commit for the router that changed; the silent router keeps "
                                                "its file"))):
            self.add_grade_element(title=no_tr(name), max_grade=2, grade_part=bonus_git, bonus=True,
                                   grade=2 * int(getattr(report, name)()), description=text)

        # -- bonus: confirmed ------------------------------------------------------------------
        bonus_confirmed = self.add_grade_part(no_tr("bonus_confirmed"), tr("Bonus — A change that must be confirmed"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: confirmed.py"),
            hash="0a4d991d1f10488c",
            description=tr("""
Section @@ref:confirmed@@. `confirmed.py INVENTORY ROUTER FILE` gives a router a new configuration, even if this
configuration closes the way to the router.

1. Keep the running configuration on the router, and start there a job that puts it back after `confirm` seconds (a
   key of the inventory), whatever happens to your program.
2. Apply the new configuration.
3. Open a new connection to the router. If it works, stop the job, print `ROUTER changed` and end with status 0.
4. If it does not, print `ROUTER unconfirmed` and end with status 1. The router comes back by itself.

Try `changes/leaf2-good.conf` on `leaf2`: the change must still be there after `confirm` seconds. Then
`changes/leaf2-cut.conf`, which closes the management interface of `leaf2`: ping it from `ctl` and wait. If your job
does not work, the state that puts the fabric back repairs `leaf2`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:confirmed@@ has the four steps and a job that stays when its connection ends.
"""))
            + hint(tr("""
**Hint 2.**

- The job: `sleep` then `frr-reload.py --reload` of the old configuration, in one `sh -c '…'`, started with `nohup`,
  its three channels redirected, `&` at the end. Without the redirections `run()` waits for the end of the job.
- `run()` runs its command as root, and opens a new connection each time: the command that stops the job is the check
  itself.
- When the change cuts the connection, `run()` waits until its `timeout`, 30 seconds if you say nothing. That is longer
  than `confirm`: the router has its old configuration again and answers, and a check that only looks whether it
  answers confirms a change that is no longer there. Give a shorter `timeout` to this call, `site["settle"]` for
  example.
- The old configuration needs the correction of part 4: without the lines that `vtysh` prints before it.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `confirmed.py`:
""") + _functions(*CONFIRMED), level=3)
            + instructor(tr("""
**Solution.** The functions of `confirmed.py`:
""") + _functions(*CONFIRMED) + tr("""
The evaluation gives a router a good file, and looks again once the delay has passed; then a file that closes its
management interface, and looks whether it comes back as it was.
""")),
        )
        self.add_grade_element(title=no_tr("confirmed_kept"), max_grade=3, grade_part=bonus_confirmed, bonus=True,
                               grade=3 * int(report.confirmed_kept()),
                               description=tr("a good change is confirmed, and still there after the delay"))
        self.add_grade_element(title=no_tr("confirmed_back"), max_grade=5, grade_part=bonus_confirmed, bonus=True,
                               grade=5 * int(report.confirmed_back()),
                               description=tr("a router that was cut off comes back by itself, as it was"))

        # -- bonus: parallel -------------------------------------------------------------------
        bonus_parallel = self.add_grade_part(no_tr("bonus_parallel"), tr("Bonus — Reading many routers at once"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: survey.py"),
            hash="36b07f5a99366496",
            description=tr("""
Section @@ref:parallel@@. `survey.py INVENTORY` prints one line per router, **in the order of the inventory**:

- `ROUTER UP/TOTAL`: the number of BGP sessions established, and the number of neighbours that the router has;
- `ROUTER unreachable`: it does not answer.

1. Write `line()` for one router.
2. Ask the routers at the same time.

The evaluation has {count} routers, and opening a session takes {pause} seconds on each of them; one does not answer.
The program must end within {limit} seconds.
""").format(count=len(d.plan["survey"]["expected"]), pause=d.plan["survey"]["pause"], limit=d.plan["survey"]["limit"])
            + hint(tr("""
**Hint 1.** Section @@ref:parallel@@ shows the threads and the order of the results; section @@ref:reading@@ the JSON
of the neighbours.
"""))
            + hint(tr("""
**Hint 2.**

- `line()` returns the text and does not print it: printed by the threads, the lines come in the order of the answers.
- `Unreachable` is caught inside `line()`: outside, it would end the loop over the results.
- Measure with `time ./survey.py silent.yml`, once with `max_workers=1` and once with 20.
"""), level=2)
            + hint(tr("""
**Hint 3.** The two functions of `survey.py`:
""") + _functions(*SURVEY), level=3)
            + instructor(tr("""
**Solution.** The two functions of `survey.py`:
""") + _functions(*SURVEY)),
        )
        self.add_grade_element(title=no_tr("survey_lines"), max_grade=2, grade_part=bonus_parallel, bonus=True,
                               grade=2 * int(report.survey_lines()),
                               description=tr("one right line per router, in the order of the inventory"))
        self.add_grade_element(title=no_tr("survey_in_time"), max_grade=2, grade_part=bonus_parallel, bonus=True,
                               grade=2 * int(report.survey_in_time()),
                               description=tr("the slow routers are read at the same time"))


_TRANSLATIONS = {'fr': {
    "Network automation: routers read, configured and checked by programs (Python, Netmiko, Jinja2, FRR)": "Automatisation réseau : routeurs lus, configurés et vérifiés par des programmes (Python, Netmiko, Jinja2, FRR)",
    "**Contents**\n": """**Sommaire**
""",
    "Why programs configure routers": "Pourquoi des programmes configurent les routeurs",
    """
Typing commands works for three routers. With three hundred, the same change typed three hundred times is typed wrong
somewhere, and nobody knows which router is different from the others. So the work is turned around: people write
**data** (which routers, which links, which neighbours), and programs do the rest:

```
 inventory + template  --->  configurations  --->  routers
       (data)                   (files)               |
          ^                                           v
          +------------  what the routers say  -------+
```

A router then has three configurations, and most of the work consists in comparing them:

| configuration | where it is | who writes it |
|---|---|---|
| **intended** | the files made from the data | the program |
| **running** | the memory of the router: what it does now | the last command, from a program or from a person |
| **saved** | `/etc/frr/frr.conf`: what it does after a restart | `write memory`, or a program |

When all three are equal, everything is quiet. The routers of this lab run **FRR** and speak **eBGP**: every router has
its own AS number, and every neighbour is written in the configuration with its address and its AS number.
""": """
Taper des commandes convient pour trois routeurs. Avec trois cents, la même modification tapée trois cents fois
contient une erreur quelque part, et personne ne sait quel routeur diffère des autres. On renverse donc le travail :
les humains écrivent des **données** (quels routeurs, quels liens, quels voisins), et des programmes font le reste :

```
 inventaire + modèle  --->  configurations  --->  routeurs
      (données)               (fichiers)              |
          ^                                           v
          +--------  ce que disent les routeurs  -----+
```

Un routeur a alors trois configurations, et l'essentiel du travail consiste à les comparer :

| configuration | où elle est | qui l'écrit |
|---|---|---|
| **voulue** | les fichiers produits à partir des données | le programme |
| **courante** | la mémoire du routeur : ce qu'il fait maintenant | la dernière commande, d'un programme ou d'une personne |
| **enregistrée** | `/etc/frr/frr.conf` : ce qu'il fera après un redémarrage | `write memory`, ou un programme |

Quand les trois sont égales, tout est calme. Les routeurs de ce TP utilisent **FRR** et parlent **eBGP** : chaque
routeur a son propre numéro d'AS, et chaque voisin est écrit dans la configuration avec son adresse et son numéro
d'AS.
""",
    "The inventory": "L'inventaire",
    """
The data are in a **YAML** file. A list has dashes, a dictionary has `key: value`, the indentation gives the structure:

```
settle: 12
routers:
  - name: r1
    address: 192.0.2.11
    asn: 64496
    neighbors:
      - {address: 198.51.100.1, asn: 64497, description: r2}
      - {address: 198.51.100.3, asn: 64498, description: r3, password: opensesame}
```

In Python, `yaml.safe_load(file)` gives dictionaries and lists:

```python
for router in site["routers"]:
    for neighbor in router["neighbors"]:
        print(router["name"], neighbor["address"], neighbor.get("password", "no password"))
```

A key may be **optional**: here `password` exists for one neighbour only. `neighbor["password"]` stops the program
with a `KeyError` for the others; `neighbor.get("password")` gives `None`, and `"password" in neighbor` answers yes
or no.
""": """
Les données sont dans un fichier **YAML**. Une liste a des tirets, un dictionnaire a des `clé: valeur`, l'indentation
donne la structure :

```
settle: 12
routers:
  - name: r1
    address: 192.0.2.11
    asn: 64496
    neighbors:
      - {address: 198.51.100.1, asn: 64497, description: r2}
      - {address: 198.51.100.3, asn: 64498, description: r3, password: opensesame}
```

En Python, `yaml.safe_load(file)` donne des dictionnaires et des listes :

```python
for router in site["routers"]:
    for neighbor in router["neighbors"]:
        print(router["name"], neighbor["address"], neighbor.get("password", "no password"))
```

Une clé peut être **facultative** : ici, `password` n'existe que pour un voisin. `neighbor["password"]` arrête le
programme sur une `KeyError` pour les autres ; `neighbor.get("password")` donne `None`, et `"password" in neighbor`
répond oui ou non.
""",
    "Reading a router from a program": "Lire un routeur depuis un programme",
    """
The oldest way is to send the command a person would type and to take the answer apart. The text of
`show bgp summary` is made for eyes: a column gets wider, a word changes in the next version, and the program reads
something wrong. This is called *screen scraping*. When the router can answer in **JSON**, ask for JSON:

```
r1> show bgp ipv4 unicast summary json
{
  "routerId":"203.0.113.1",
  "as":64496,
  "peers":{
    "198.51.100.1":{
      "remoteAs":64497,
      "state":"Established",
      ...
```

`state` is the state of the BGP session. Only `Established` is good; `Idle`, `Active`, `Connect`, `OpenSent`... mean
that the session is down.

**Netmiko** is a Python library that opens an SSH session, waits for the prompt, sends a command and gives back its
text. It knows about a hundred systems; the command line of FRR looks like that of Cisco IOS:

```python
from netmiko import ConnectHandler

with ConnectHandler(device_type="cisco_ios", host="192.0.2.11", username="monitor", password="...",
                    conn_timeout=5) as session:
    text = session.send_command("show version")
```

`send_command()` returns text, also for a command that the router refuses (`% Unknown command`). A connection that fails
raises an exception of `netmiko.exceptions`: `NetmikoTimeoutException` when nobody answers,
`NetmikoAuthenticationException` when the password is refused. A program that reads many routers must catch them: **one
silent router must not hide the state of all the others.**

A program that only reads gets an account that can only read. Here it is `monitor`: it falls directly in the command
line of the router (`vtysh -u`), which has the `show` commands and refuses `configure terminal` and
`show running-config`.

**The exit status.** Other programs call yours, and they read its exit status, not its text. The convention is the
one of `diff`: 0 = nothing to report, 1 = something was found. In Python: `sys.exit(1)`.
""": """
La méthode la plus ancienne consiste à envoyer la commande qu'une personne taperait, puis à découper la réponse. Le
texte de `show bgp summary` est fait pour les yeux : une colonne s'élargit, un mot change dans la version suivante, et
le programme lit quelque chose de faux. Cela s'appelle le *screen scraping*. Quand le routeur sait répondre en
**JSON**, demandez du JSON :

```
r1> show bgp ipv4 unicast summary json
{
  "routerId":"203.0.113.1",
  "as":64496,
  "peers":{
    "198.51.100.1":{
      "remoteAs":64497,
      "state":"Established",
      ...
```

`state` est l'état de la session BGP. Seul `Established` est bon ; `Idle`, `Active`, `Connect`, `OpenSent`...
signifient que la session est tombée.

**Netmiko** est une bibliothèque Python qui ouvre une session SSH, attend l'invite, envoie une commande et rend son
texte. Elle connaît une centaine de systèmes ; la ligne de commande de FRR ressemble à celle de Cisco IOS :

```python
from netmiko import ConnectHandler

with ConnectHandler(device_type="cisco_ios", host="192.0.2.11", username="monitor", password="...",
                    conn_timeout=5) as session:
    text = session.send_command("show version")
```

`send_command()` renvoie du texte, même pour une commande que le routeur refuse (`% Unknown command`). Une connexion
qui échoue lève une exception de `netmiko.exceptions` : `NetmikoTimeoutException` quand personne ne répond,
`NetmikoAuthenticationException` quand le mot de passe est refusé. Un programme qui lit beaucoup de routeurs doit les
intercepter : **un seul routeur muet ne doit pas cacher l'état de tous les autres.**

Un programme qui ne fait que lire reçoit un compte qui ne peut que lire. Ici, c'est `monitor` : il arrive directement
dans la ligne de commande du routeur (`vtysh -u`), qui a les commandes `show` et refuse `configure terminal` et
`show running-config`.

**Le code de retour.** D'autres programmes appellent le vôtre, et ils lisent son code de retour, pas son texte. La
convention est celle de `diff` : 0 = rien à signaler, 1 = quelque chose a été trouvé. En Python : `sys.exit(1)`.
""",
    "Templates": "Les modèles",
    """
A **template** is the text of the configuration with holes. **Jinja2** fills them from the data:

| in the template | effect |
|---|---|
| `{{ router.asn }}` | the value; `router.asn` is `router["asn"]` |
| `{% for neighbor in router.neighbors %}` … `{% endfor %}` | the lines between, once per element |
| `{% for name, value in table.items() %}` | the same for a dictionary |
| `{% if neighbor.password is defined %}` … `{% endif %}` | the lines between, only if the key exists |
| `{# text #}` | a comment, absent from the result |

```
router bgp {{ router.asn }}
{% for neighbor in router.neighbors %}
 neighbor {{ neighbor.address }} remote-as {{ neighbor.asn }}
{% endfor %}
```

The options `trim_blocks` and `lstrip_blocks` of the `Environment` remove the empty lines that `{% … %}` would leave.

**A value that is missing.** By default Jinja2 writes *nothing* in its place: `neighbor 198.51.100.1 remote-as ` goes
out to the router, and the fault is found there, or later. With `undefined=StrictUndefined`, `template.render()` raises
`UndefinedError` instead (`'dict object' has no attribute 'asn'`). `is defined` still works for the keys that are really
optional.

**Files that go together.** If the third router of ten has a fault in its data, a program that writes each file at once
leaves two new files and eight old ones. Make every text first; write the files when all of them are good.

**A first check without a router**: `vtysh -C -f FILE` reads a configuration and applies nothing. It finds the lines
that do not exist (`line 12: % Unknown command`), not a wrong address or a wrong AS number.
""": """
Un **modèle** est le texte de la configuration avec des trous. **Jinja2** les remplit avec les données :

| dans le modèle | effet |
|---|---|
| `{{ router.asn }}` | la valeur ; `router.asn` est `router["asn"]` |
| `{% for neighbor in router.neighbors %}` … `{% endfor %}` | les lignes comprises entre les deux, une fois par élément |
| `{% for name, value in table.items() %}` | la même chose pour un dictionnaire |
| `{% if neighbor.password is defined %}` … `{% endif %}` | les lignes comprises entre les deux, seulement si la clé existe |
| `{# texte #}` | un commentaire, absent du résultat |

```
router bgp {{ router.asn }}
{% for neighbor in router.neighbors %}
 neighbor {{ neighbor.address }} remote-as {{ neighbor.asn }}
{% endfor %}
```

Les options `trim_blocks` et `lstrip_blocks` de l'`Environment` suppriment les lignes vides que `{% … %}` laisserait.

**Une valeur qui manque.** Par défaut, Jinja2 n'écrit *rien* à sa place : `neighbor 198.51.100.1 remote-as ` part vers
le routeur, et l'erreur se découvre là-bas, ou plus tard. Avec `undefined=StrictUndefined`, `template.render()` lève à
la place une `UndefinedError` (`'dict object' has no attribute 'asn'`). `is defined` fonctionne toujours pour les clés
vraiment facultatives.

**Des fichiers qui vont ensemble.** Si le troisième routeur sur dix a une erreur dans ses données, un programme qui
écrit chaque fichier aussitôt laisse deux fichiers nouveaux et huit anciens. Produisez d'abord tous les textes ;
écrivez les fichiers quand ils sont tous bons.

**Une première vérification sans routeur** : `vtysh -C -f FICHIER` lit une configuration et n'applique rien. Cette
commande trouve les lignes qui n'existent pas (`line 12: % Unknown command`), pas une mauvaise adresse ni un mauvais
numéro d'AS.
""",
    "Giving a router a whole configuration: frr-reload.py": "Donner à un routeur une configuration entière : frr-reload.py",
    """
Sending commands says what to **do**. Sending a whole configuration says what must **be**: the router computes the
difference and does only that. On FRR this is the work of `/usr/lib/frr/frr-reload.py` (it is not in the `PATH`), run
as root on the router:

| command | effect |
|---|---|
| `/usr/lib/frr/frr-reload.py --test FILE` | prints the lines to delete and the lines to add. Changes nothing |
| `/usr/lib/frr/frr-reload.py --reload FILE` | sends these lines to the running configuration, then saves the result in `/etc/frr/frr.conf` |

```
Lines To Delete
===============
ip route 203.0.113.9/32 192.0.2.254

Lines To Add
============
router bgp 64496
 address-family ipv4 unicast
  network 198.51.100.0/24
```

- **When nothing differs, `--test` prints nothing** on its standard output. The order of the blocks, the comments and
  the empty lines do not count: it compares configurations, not texts. A second `--reload` of the same file does
  nothing. This property is called *idempotence*.
- **What runs and is not in the file is deleted.** An old file, or a file that forgets what somebody typed last night,
  removes it. Read *Lines To Delete* before each `--reload`.
- **Exit status.** A line that does not exist (`neighbour` for `neighbor`) makes it refuse the whole file: status 1,
  nothing applied. A line that exists but that `bgpd` refuses, for example the timers of a neighbour without an AS
  number, is different: status 1 too, but **the other lines are applied**. The router is then in a state that nobody
  described.
- **It says yes to a bad idea.** A wrong AS number for a neighbour is a correct line: status 0, and the session is lost.

Some changes cut the BGP sessions by themselves. Adding or removing a `network` does not. Another `bgp router-id`,
another description or other timers of a neighbour close the sessions concerned; they open again after a few seconds
(`timers connect`).

**The running configuration as a file.** `vtysh -c 'show running-config'` prints it, after three lines that are not
part of it (`Building configuration...`, an empty line, `Current configuration:`). Without these three lines the text
is a file for `frr-reload.py`, and it brings the router back exactly to where it was.
""": """
Envoyer des commandes dit ce qu'il faut **faire**. Envoyer une configuration entière dit ce qui doit **être** : le
routeur calcule la différence et ne fait que cela. Sur FRR, c'est le travail de `/usr/lib/frr/frr-reload.py` (il n'est
pas dans le `PATH`), lancé en root sur le routeur :

| commande | effet |
|---|---|
| `/usr/lib/frr/frr-reload.py --test FICHIER` | affiche les lignes à supprimer et les lignes à ajouter. Ne change rien |
| `/usr/lib/frr/frr-reload.py --reload FICHIER` | envoie ces lignes à la configuration courante, puis enregistre le résultat dans `/etc/frr/frr.conf` |

```
Lines To Delete
===============
ip route 203.0.113.9/32 192.0.2.254

Lines To Add
============
router bgp 64496
 address-family ipv4 unicast
  network 198.51.100.0/24
```

- **Quand rien ne diffère, `--test` n'affiche rien** sur sa sortie standard. L'ordre des blocs, les commentaires et les
  lignes vides ne comptent pas : il compare des configurations, pas des textes. Un second `--reload` du même fichier ne
  fait rien. Cette propriété s'appelle l'*idempotence*.
- **Ce qui tourne et n'est pas dans le fichier est supprimé.** Un vieux fichier, ou un fichier qui oublie ce que
  quelqu'un a tapé cette nuit, l'enlève. Lisez *Lines To Delete* avant chaque `--reload`.
- **Code de retour.** Une ligne qui n'existe pas (`neighbour` pour `neighbor`) lui fait refuser tout le fichier : code
  1, rien n'est appliqué. Une ligne qui existe mais que `bgpd` refuse, par exemple les temporisateurs d'un voisin sans
  numéro d'AS, c'est autre chose : code 1 aussi, mais **les autres lignes sont appliquées**. Le routeur est alors dans
  un état que personne n'a décrit.
- **Il dit oui à une mauvaise idée.** Un mauvais numéro d'AS pour un voisin est une ligne correcte : code 0, et la
  session est perdue.

Certains changements coupent d'eux-mêmes les sessions BGP. Ajouter ou retirer un `network` ne les coupe pas. Un autre
`bgp router-id`, une autre description ou d'autres temporisateurs pour un voisin ferment les sessions concernées ;
elles se rouvrent au bout de quelques secondes (`timers connect`).

**La configuration courante sous forme de fichier.** `vtysh -c 'show running-config'` l'affiche, après trois lignes qui
n'en font pas partie (`Building configuration...`, une ligne vide, `Current configuration:`). Sans ces trois lignes, le
texte est un fichier pour `frr-reload.py`, et il ramène le routeur exactement là où il était.
""",
    "The module fleet.py": "Le module fleet.py",
    """
From part 4 on, the programs act on the routers with the account `deploy`: an SSH key, a shell, `sudo`. The module
`fleet.py` is given. It only carries things to the routers:

| function | effect |
|---|---|
| `inventory(path)` | the YAML file as dictionaries and lists |
| `run(router, command, timeout=30)` | runs a shell command **as root** on the router, returns what it prints (standard output) |
| `put(router, path, text)` | writes a file on the router |

`router` is an entry of the inventory. Two exceptions tell what went wrong:

- `Unreachable`: no connection, or the command had not finished after `timeout` seconds;
- `CommandFailed`: the command ran and its exit status is not 0. `error.output` holds everything it printed.
""": """
À partir de la partie 4, les programmes agissent sur les routeurs avec le compte `deploy` : une clé SSH, un shell,
`sudo`. Le module `fleet.py` est fourni. Il ne s'occupe que du transport vers les routeurs :

| fonction | effet |
|---|---|
| `inventory(path)` | le fichier YAML sous forme de dictionnaires et de listes |
| `run(router, command, timeout=30)` | exécute une commande shell **en root** sur le routeur, renvoie ce qu'elle affiche (sortie standard) |
| `put(router, path, text)` | écrit un fichier sur le routeur |

`router` est une entrée de l'inventaire. Deux exceptions disent ce qui s'est mal passé :

- `Unreachable` : pas de connexion, ou la commande n'était pas terminée au bout de `timeout` secondes ;
- `CommandFailed` : la commande s'est exécutée et son code de retour n'est pas 0. `error.output` contient tout ce
  qu'elle a affiché.
""",
    "Checking a change, and going back": "Vérifier un changement, et revenir en arrière",
    """
A change is good when the network works afterwards, not when the command ended well. So a program looks at the router
**before** and **after**:

1. note what works now: the neighbours that are `Established`;
2. keep the way back: the running configuration;
3. apply the change;
4. **wait**, then look again. If a neighbour of step 1 is lost, put the old configuration back.

Three details decide whether it works:

- **Compare with before, not with perfection.** A neighbour that was down before the change is not a reason to go back.
- **A lost neighbour does not disappear at once.** When a change stops the packets without closing the session, BGP
  notices nothing before the **hold time** ends: with a hold time of 9 seconds, the session still says `Established` 8
  seconds later. In the other direction, a session closed by the change needs a few seconds to come back. A check made
  at once is wrong in both cases. The inventory has the time to wait: `settle`, longer than the hold time.
- **Keep the running configuration, not the saved one.** Somebody may have typed a change that was never saved. Going
  back to `/etc/frr/frr.conf` would remove it, without telling anybody.
""": """
Un changement est bon quand le réseau fonctionne ensuite, pas quand la commande s'est bien terminée. Un programme
regarde donc le routeur **avant** et **après** :

1. noter ce qui fonctionne maintenant : les voisins qui sont `Established` ;
2. garder de quoi revenir en arrière : la configuration courante ;
3. appliquer le changement ;
4. **attendre**, puis regarder de nouveau. Si un voisin de l'étape 1 est perdu, remettre l'ancienne configuration.

Trois détails décident du succès :

- **Comparez avec l'état d'avant, pas avec la perfection.** Un voisin déjà tombé avant le changement n'est pas une
  raison de revenir en arrière.
- **Un voisin perdu ne disparaît pas tout de suite.** Quand un changement arrête les paquets sans fermer la session, BGP
  ne remarque rien avant la fin du **hold time** : avec un hold time de 9 secondes, la session dit encore `Established`
  8 secondes plus tard. Dans l'autre sens, une session fermée par le changement met quelques secondes à revenir. Une
  vérification immédiate se trompe dans les deux cas. L'inventaire donne le temps d'attente : `settle`, plus long que le
  hold time.
- **Gardez la configuration courante, pas la configuration enregistrée.** Quelqu'un a peut-être tapé un changement qui
  n'a jamais été enregistré. Revenir à `/etc/frr/frr.conf` l'enlèverait, sans prévenir personne.
""",
    "Drift": "La dérive",
    """
A router **drifts** when its running configuration is no longer the intended one: a command typed at night during a
failure, a test that somebody forgot. The next automatic change will remove it or fail on it. So a program compares
the routers with their files regularly, and tells people.

A comparison of the texts gives false alarms: FRR prints its own order, and does not print the default values.
Compare the meaning: `frr-reload.py --test` does it on the router.

What to do with a drift is a decision. Either the file is right, and the router gets it again; or the person who
typed was right, and the **data** must learn the change. A program that always "repairs" also removes the change that
saved the network last night.
""": """
Un routeur **dérive** quand sa configuration courante n'est plus la configuration voulue : une commande tapée la nuit
pendant une panne, un essai que quelqu'un a oublié. Le prochain changement automatique l'enlèvera, ou échouera à cause
d'elle. Un programme compare donc régulièrement les routeurs avec leurs fichiers, et prévient les humains.

Comparer les textes donne de fausses alertes : FRR affiche les lignes dans son propre ordre, et n'affiche pas les
valeurs par défaut. Comparez le sens : `frr-reload.py --test` le fait sur le routeur.

Que faire d'une dérive ? C'est une décision. Soit le fichier a raison, et le routeur le reçoit de nouveau ; soit la
personne qui a tapé la commande avait raison, et ce sont les **données** qui doivent apprendre le changement. Un
programme qui « répare » toujours enlève aussi le changement qui a sauvé le réseau la nuit dernière.
""",
    "Changing many routers": "Modifier beaucoup de routeurs",
    """
The most dangerous program is the one that sends a mistake everywhere in ten seconds. A **rollout** limits the damage:

- **check before you start**: does every router answer? If not, do not begin a change that cannot be finished;
- **one at a time**: the next router waits until the one before has been checked. In a redundant network the traffic
  takes the other path meanwhile; two spines changed together leave no path at all;
- **stop at the first failure**: put this router back, leave the next ones alone, and end with an error;
- **be able to start again**: once the data are corrected, run the same command. The routers that are already done are
  left alone, the others are done. No list of "what is left" is needed: idempotence gives it.

Large networks add a first step with one or two routers of little importance (*canaries*), and wait longer there.
""": """
Le programme le plus dangereux est celui qui envoie une erreur partout en dix secondes. Un **déploiement progressif**
limite les dégâts :

- **vérifier avant de commencer** : est-ce que chaque routeur répond ? Sinon, ne commencez pas un changement qui ne
  pourra pas être terminé ;
- **un à la fois** : le routeur suivant attend que le précédent ait été vérifié. Dans un réseau redondant, le trafic
  prend l'autre chemin pendant ce temps ; deux spines modifiés ensemble ne laissent plus aucun chemin ;
- **s'arrêter au premier échec** : remettre ce routeur dans son état d'avant, ne pas toucher aux suivants, et terminer
  par une erreur ;
- **pouvoir recommencer** : une fois les données corrigées, relancez la même commande. Les routeurs déjà faits ne sont
  pas touchés, les autres sont faits. Aucune liste de « ce qui reste » n'est nécessaire : l'idempotence la donne.

Les grands réseaux ajoutent une première étape avec un ou deux routeurs de peu d'importance (les *canaris*), et y
attendent plus longtemps.
""",
    "When the change cuts your own way": "Quand le changement coupe votre propre accès",
    """
A program goes back through the same SSH connection it used for the change. If the change closes this way (a filter,
a route, the management interface), the program can do nothing any more, and somebody drives to the router.

The answer is to prepare the way back **on the router**, before the change:

1. start on the router a job that waits some seconds and then puts the old configuration back;
2. apply the change;
3. open a **new** connection: an old one proves nothing. If it works, **confirm**: stop the job;
4. if it does not, do nothing. The router comes back by itself.

Juniper calls it `commit confirmed`, Cisco IOS `configure terminal revert timer`, NETCONF has an operation for it.

A command started by SSH normally dies with its connection, or keeps the connection open. To leave a job behind,
detach it from both:

```
nohup sh -c 'sleep 60; echo done > /tmp/result' > /dev/null 2>&1 < /dev/null & echo $! > /tmp/job.pid
```

`$!` is the number of the process started last; `kill $(cat /tmp/job.pid)` stops the job.
""": """
Un programme revient en arrière par la connexion SSH qui lui a servi à faire le changement. Si le changement ferme ce
chemin (un filtre, une route, l'interface d'administration), le programme ne peut plus rien faire, et quelqu'un doit
se déplacer jusqu'au routeur.

La réponse est de préparer le retour arrière **sur le routeur**, avant le changement :

1. lancer sur le routeur une tâche qui attend quelques secondes, puis remet l'ancienne configuration ;
2. appliquer le changement ;
3. ouvrir une **nouvelle** connexion : une ancienne ne prouve rien. Si elle fonctionne, **confirmer** : arrêter la
   tâche ;
4. si elle ne fonctionne pas, ne rien faire. Le routeur revient tout seul.

Juniper appelle cela `commit confirmed`, Cisco IOS `configure terminal revert timer`, et NETCONF a une opération pour
le faire.

Une commande lancée par SSH meurt normalement avec sa connexion, ou garde la connexion ouverte. Pour laisser une tâche
derrière vous, détachez-la des deux :

```
nohup sh -c 'sleep 60; echo done > /tmp/result' > /dev/null 2>&1 < /dev/null & echo $! > /tmp/job.pid
```

`$!` est le numéro du dernier processus lancé ; `kill $(cat /tmp/job.pid)` arrête la tâche.
""",
    "The history in Git": "L'historique dans Git",
    """
A Git repository with the running configuration of each router answers "what changed, and when?":
`git log -p r1.conf`. Two rules make it useful. A commit is made **only when something changed**:
`git status --porcelain` prints one line per changed file, and nothing when there is none. A router that does not
answer **keeps its last file**: an empty file would look like "somebody erased everything".
""": """
Un dépôt Git qui contient la configuration courante de chaque routeur répond à « qu'est-ce qui a changé, et quand ? » :
`git log -p r1.conf`. Deux règles le rendent utile. Un commit n'est fait **que si quelque chose a changé** :
`git status --porcelain` affiche une ligne par fichier modifié, et rien quand il n'y en a pas. Un routeur qui ne répond
pas **garde son dernier fichier** : un fichier vide donnerait l'impression que « quelqu'un a tout effacé ».
""",
    "Many routers at the same time": "Beaucoup de routeurs en même temps",
    """
Opening an SSH session takes from a tenth of a second to several seconds, and the program only waits. **Threads** wait
together:

```python
from concurrent.futures import ThreadPoolExecutor

with ThreadPoolExecutor(max_workers=20) as pool:
    for result in pool.map(function, items):
        print(result)
```

`pool.map()` runs the function on every item, at most 20 at a time, and gives the results **in the order of the
items**. An exception raised in the function comes out in this loop, and ends it: catch it inside the function.
Reading in parallel is safe; changing in parallel is not (section @@ref:rollout@@).
""": """
Ouvrir une session SSH prend d'un dixième de seconde à plusieurs secondes, et le programme ne fait qu'attendre. Des
**threads** attendent ensemble :

```python
from concurrent.futures import ThreadPoolExecutor

with ThreadPoolExecutor(max_workers=20) as pool:
    for result in pool.map(function, items):
        print(result)
```

`pool.map()` exécute la fonction sur chaque élément, 20 à la fois au plus, et donne les résultats **dans l'ordre des
éléments**. Une exception levée dans la fonction ressort dans cette boucle, et y met fin : interceptez-la à l'intérieur
de la fonction. Lire en parallèle est sans danger ; modifier en parallèle ne l'est pas (section @@ref:rollout@@).
""",
    "The tools you will meet": "Les outils que vous rencontrerez",
    """
The programs of this lab are small so that you see each step. Larger tools do the same steps:

| tool | what it is |
|---|---|
| Ansible | inventory, templates and modules in YAML; made for servers, with modules for routers |
| Nornir | inventory and threads as a Python library: you write the tasks in Python |
| NAPALM | one Python interface for several makers: `load_replace_candidate()`, `compare_config()`, `commit_config()`, `rollback()` |
| Netmiko, Paramiko | the SSH session; Netmiko is built on Paramiko |
| NetBox, Nautobot | the inventory as a database with web pages and an API |

They reach the routers by the command line, or better, by an interface made for programs. **NETCONF** (RFC 6241, over
SSH, XML) has a *candidate* configuration, `commit` and a confirmed commit. **RESTCONF** (RFC 8040) and **gNMI**
(over gRPC) offer such an interface over HTTPS. The structure of the data is described in **YANG** models (RFC 7950),
so that a program knows the name and the type of each value without reading a manual.
""": """
Les programmes de ce TP sont petits pour que vous voyiez chaque étape. Des outils plus grands font les mêmes étapes :

| outil | ce que c'est |
|---|---|
| Ansible | inventaire, modèles et modules en YAML ; fait pour les serveurs, avec des modules pour les routeurs |
| Nornir | l'inventaire et les threads sous forme de bibliothèque Python : vous écrivez les tâches en Python |
| NAPALM | une seule interface Python pour plusieurs constructeurs : `load_replace_candidate()`, `compare_config()`, `commit_config()`, `rollback()` |
| Netmiko, Paramiko | la session SSH ; Netmiko est construit sur Paramiko |
| NetBox, Nautobot | l'inventaire sous forme de base de données, avec des pages web et une API |

Ils atteignent les routeurs par la ligne de commande ou, mieux, par une interface faite pour les programmes. **NETCONF**
(RFC 6241, sur SSH, en XML) a une configuration *candidate*, un `commit` et un commit confirmé. **RESTCONF** (RFC 8040)
et **gNMI** (sur gRPC) offrent une telle interface sur HTTPS. La structure des données est décrite par des modèles
**YANG** (RFC 7950) : un programme connaît ainsi le nom et le type de chaque valeur sans lire de manuel.
""",
    "spine1, spine2, leaf1 and leaf2 as at the start (your programs stay)": "spine1, spine2, leaf1 et leaf2 comme au début (vos programmes restent)",
    "pod1, pod2 and pod3 without configuration, as at the start": "pod1, pod2 et pod3 sans configuration, comme au début",
    "edge as at the start (part 3)": "edge comme au début (partie 3)",
    "Part 1: solution (neighbors.py)": "Partie 1 : solution (neighbors.py)",
    "Part 2: solution (render.py, its template, the three pods configured)": "Partie 2 : solution (render.py, son modèle, les trois pods configurés)",
    "Part 3: solution (the change of edge)": "Partie 3 : solution (le changement sur edge)",
    "Part 4: solution (change.py)": "Partie 4 : solution (change.py)",
    "Part 5: solution (drift.py)": "Partie 5 : solution (drift.py)",
    "Part 6: solution (rollout.py)": "Partie 6 : solution (rollout.py)",
    "Bonus: solution (backup.py)": "Bonus : solution (backup.py)",
    "Bonus: solution (confirmed.py)": "Bonus : solution (confirmed.py)",
    "Bonus: solution (survey.py)": "Bonus : solution (survey.py)",
    "Every part and every bonus.": "Toutes les parties et tous les bonus.",
    "Network automation: this session": "Automatisation réseau : cette séance",
    """
**The routers.** All of them run FRR and speak eBGP. `ctl` reaches them by the management network `{net}.0.0/24`, on
their interface `eth0`.

| machine | management address | role |
|---|---|---|
| `ctl` | {net}.0.5 | your control machine: the programs are in `{directory}` |
| `spine1`, `spine2` | {spine1}, {spine2} | a fabric in service, where you try your programs (parts 1, 4, 5, 6) |
| `leaf1`, `leaf2` | {leaf1}, {leaf2} | |
| `pod1`, `pod2`, `pod3` | {pod1}, {pod2}, {pod3} | three routers without configuration (part 2) |
| `edge` | {edge} | the border router (part 3) |
| `isp`, `dc` | | its two neighbours; you have no terminal there |

**Two accounts on each router**, reached from `ctl`:

- `monitor`, password `{password}`: the command line of the router, to read only. Try `ssh monitor@leaf1`;
- `deploy`, with the key of `ctl`: a shell and `sudo`. Try `ssh leaf1`.

**In `{directory}` on `ctl`**:

| file | content |
|---|---|
| `fabric.yml`, `silent.yml` | the inventory of the fabric; the same with a router `leaf3` that does not answer |
| `pods.yml`, `templates/` | the inventory of the three pods, the template to write (part 2) |
| `configs/` | the intended configuration of each router of the fabric |
| `changes/`, `release-1/`, `release-2/` | new configurations, good and bad, for your tests |
| `fleet.py` | given: runs commands on the routers (section @@ref:fleet@@) |
| the other `.py` files | your programs: each one says what it must do and stops where your work begins |

**How to work.**

- The parts are independent: do them in any order; a part done gives all its points.
- A program is started like this: `./neighbors.py fabric.yml`. `echo $?` shows its exit status.
- Break the fabric without fear: the state *spine1, spine2, leaf1 and leaf2 as at the start* (*Apply Configuration*
  tab) repairs it and leaves your programs alone. There is one for the pods and one for `edge`.

**What the evaluation does.** It copies your programs (`*.py` and `templates/`) to another control machine and runs them
there, on routers that you do not see: other names, other addresses, other numbers of neighbours, and faults of its
own. That machine has the same key, the same SSH settings and the same Python modules, and nothing else of `ctl`. So
take every value from the inventory. The evaluation looks at what your program prints, at its exit status, and at the
routers. It takes about a minute.
""": """
**Les routeurs.** Tous utilisent FRR et parlent eBGP. `ctl` les atteint par le réseau d'administration `{net}.0.0/24`,
sur leur interface `eth0`.

| machine | adresse d'administration | rôle |
|---|---|---|
| `ctl` | {net}.0.5 | votre machine de contrôle : les programmes sont dans `{directory}` |
| `spine1`, `spine2` | {spine1}, {spine2} | une fabrique en service, où vous essayez vos programmes (parties 1, 4, 5, 6) |
| `leaf1`, `leaf2` | {leaf1}, {leaf2} | |
| `pod1`, `pod2`, `pod3` | {pod1}, {pod2}, {pod3} | trois routeurs sans configuration (partie 2) |
| `edge` | {edge} | le routeur de bordure (partie 3) |
| `isp`, `dc` | | ses deux voisins ; vous n'y avez pas de terminal |

**Deux comptes sur chaque routeur**, utilisés depuis `ctl` :

- `monitor`, mot de passe `{password}` : la ligne de commande du routeur, en lecture seule. Essayez
  `ssh monitor@leaf1` ;
- `deploy`, avec la clé de `ctl` : un shell et `sudo`. Essayez `ssh leaf1`.

**Dans `{directory}` sur `ctl`** :

| fichier | contenu |
|---|---|
| `fabric.yml`, `silent.yml` | l'inventaire de la fabrique ; le même avec un routeur `leaf3` qui ne répond pas |
| `pods.yml`, `templates/` | l'inventaire des trois pods, le modèle à écrire (partie 2) |
| `configs/` | la configuration voulue de chaque routeur de la fabrique |
| `changes/`, `release-1/`, `release-2/` | de nouvelles configurations, bonnes et mauvaises, pour vos essais |
| `fleet.py` | fourni : exécute des commandes sur les routeurs (section @@ref:fleet@@) |
| les autres fichiers `.py` | vos programmes : chacun dit ce qu'il doit faire et s'arrête là où votre travail commence |

**Comment travailler.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une partie faite donne tous ses points.
- Un programme se lance ainsi : `./neighbors.py fabric.yml`. `echo $?` affiche son code de retour.
- Cassez la fabrique sans crainte : l'état *spine1, spine2, leaf1 et leaf2 comme au début* (onglet *Appliquer une
  configuration*) la répare et ne touche pas à vos programmes. Il y en a un pour les pods et un pour `edge`.

**Ce que fait l'évaluation.** Elle copie vos programmes (`*.py` et `templates/`) sur une autre machine de contrôle et
les y lance, sur des routeurs que vous ne voyez pas : d'autres noms, d'autres adresses, d'autres nombres de voisins, et
ses propres pannes. Cette machine a la même clé, les mêmes réglages SSH et les mêmes modules Python, et rien d'autre de
`ctl`. Prenez donc toutes les valeurs dans l'inventaire. L'évaluation regarde ce que votre programme affiche, son code
de retour, et les routeurs. Elle dure environ une minute.
""",
    """
**For the instructor.** `final` applies every part and every bonus (104 + 18); `solve_part1` to `solve_part6` and the
three `solve_bonus_…` states apply one part each. Every question ends with its solution.

The programs run on the hidden machine `ctl_h`, in front of nine hidden routers in three groups: one is read,
compared and saved (`{readers}`), one receives the single changes (`{changed}`), one receives the rollout
(`{rolled}`). They are put back to their start before each run. The report is one JSON document of facts:
`sre cat --tests` on an archive shows it, with what each program printed. A program that still raises
`NotImplementedError` is run once only.

On the fabric, somebody closed on `spine2` the session with `leaf1` (`neighbor … shutdown`, never saved): it is what
part 1 and part 5 find there.
""": """
**Pour l'enseignant.** `final` applique toutes les parties et tous les bonus (104 + 18) ; `solve_part1` à `solve_part6`
et les trois états `solve_bonus_…` appliquent une seule partie chacun. Chaque question se termine par sa solution.

Les programmes sont lancés sur la machine cachée `ctl_h`, devant neuf routeurs cachés répartis en trois groupes : un
groupe est lu, comparé et sauvegardé (`{readers}`), un autre reçoit les changements isolés (`{changed}`), le dernier
reçoit le déploiement progressif (`{rolled}`). Ils sont remis dans leur état de départ avant chaque exécution. Le compte
rendu est un seul document JSON de faits : `sre cat --tests` sur une archive le montre, avec ce que chaque programme a
affiché. Un programme qui lève encore `NotImplementedError` n'est lancé qu'une fois.

Sur la fabrique, quelqu'un a fermé sur `spine2` la session avec `leaf1` (`neighbor … shutdown`, jamais enregistré) :
c'est ce que la partie 1 et la partie 5 y trouvent.
""",
    "Part 1 — Reading the routers": "Partie 1 — Lire les routeurs",
    "neighbors.py: which sessions are down?": "neighbors.py : quelles sessions sont tombées ?",
    """
Sections @@ref:inventory@@ and @@ref:reading@@. `neighbors.py INVENTORY` compares the BGP neighbours of each router
with the inventory. It uses Netmiko and the account `monitor` of the inventory, and prints **one line per fault**:

| line | meaning |
|---|---|
| `ROUTER ADDRESS down` | the router has this neighbour, and the session is not established |
| `ROUTER ADDRESS missing` | the inventory has this neighbour, the router does not |
| `ROUTER unreachable` | the router does not answer; the program goes on with the next one |

It ends with status 1 when it printed something. When there is no fault, it prints nothing and ends with status 0.

1. On `ctl`, open a session by hand: `ssh monitor@leaf1`, then `show bgp ipv4 unicast summary`, and the same command
   followed by `json`. Find the state of each neighbour in the JSON text.
2. Write `peers()`: it asks one router, and returns the state of each neighbour.
3. Write the loop of `main()`: compare, print. Think of the router that does not answer.
4. End with the right status.

Try it with `fabric.yml` (one session of the fabric is really down: both ends must be told) and with `silent.yml`. In
this part, do not use `fleet.py`: it does not exist where this program is evaluated.
""": """
Sections @@ref:inventory@@ et @@ref:reading@@. `neighbors.py INVENTAIRE` compare les voisins BGP de chaque routeur avec
l'inventaire. Il utilise Netmiko et le compte `monitor` de l'inventaire, et affiche **une ligne par anomalie** :

| ligne | signification |
|---|---|
| `ROUTEUR ADRESSE down` | le routeur a ce voisin, et la session n'est pas établie |
| `ROUTEUR ADRESSE missing` | l'inventaire a ce voisin, le routeur non |
| `ROUTEUR unreachable` | le routeur ne répond pas ; le programme continue avec le suivant |

Il se termine avec le code de retour 1 quand il a affiché quelque chose. Quand il n'y a aucune anomalie, il n'affiche
rien et se termine avec le code 0.

1. Sur `ctl`, ouvrez une session à la main : `ssh monitor@leaf1`, puis `show bgp ipv4 unicast summary`, et la même
   commande suivie de `json`. Trouvez l'état de chaque voisin dans le texte JSON.
2. Écrivez `peers()` : cette fonction interroge un routeur, et renvoie l'état de chaque voisin.
3. Écrivez la boucle de `main()` : comparer, afficher. Pensez au routeur qui ne répond pas.
4. Terminez avec le bon code de retour.

Essayez-le avec `fabric.yml` (une session de la fabrique est vraiment tombée : ses deux extrémités doivent être
signalées) et avec `silent.yml`. Dans cette partie, n'utilisez pas `fleet.py` : ce module n'existe pas là où ce
programme est évalué.
""",
    """
**Hint 1.** Section @@ref:reading@@ shows the JSON text, a session opened with Netmiko, the two exceptions and the exit
status. Section @@ref:inventory@@ shows the loop over the routers and their neighbours.
""": """
**Indice 1.** La section @@ref:reading@@ montre le texte JSON, une session ouverte avec Netmiko, les deux exceptions et
le code de retour. La section @@ref:inventory@@ montre la boucle sur les routeurs et leurs voisins.
""",
    """
**Hint 2.**

- `send_command("show bgp ipv4 unicast summary json")` returns text; `json.loads(text)["peers"]` is a dictionary
  whose keys are the addresses of the neighbours.
- `missing` means: the address is not a key of this dictionary. `down` means: it is, and its `state` is not
  `Established`.
- The `try` goes around the call of `peers()`, inside the loop, and ends with `continue`: around the whole loop, the
  first silent router would stop the program. `silent.yml` puts one before the last router to show it.
- Count the lines you print; the status follows from the count. A line such as `leaf1 ok` is one line too many: with no
  fault, nothing must be printed.
""": """
**Indice 2.**

- `send_command("show bgp ipv4 unicast summary json")` renvoie du texte ; `json.loads(text)["peers"]` est un
  dictionnaire dont les clés sont les adresses des voisins.
- `missing` signifie : l'adresse n'est pas une clé de ce dictionnaire. `down` signifie : elle en est une, et son `state`
  n'est pas `Established`.
- Le `try` entoure l'appel de `peers()`, à l'intérieur de la boucle, et se termine par `continue` : autour de toute la
  boucle, le premier routeur muet arrêterait le programme. `silent.yml` en place un avant le dernier routeur pour le
  montrer.
- Comptez les lignes que vous affichez ; le code de retour découle de ce nombre. Une ligne comme `leaf1 ok` est une
  ligne de trop : sans anomalie, rien ne doit être affiché.
""",
    """
**Hint 3.** The two functions of `neighbors.py`:
""": """
**Indice 3.** Les deux fonctions de `neighbors.py` :
""",
    """
**Solution.** The two functions of `neighbors.py` (the rest is the file that was given):
""": """
**Solution.** Les deux fonctions de `neighbors.py` (le reste est le fichier qui était fourni) :
""",
    """
On the fabric it prints `spine2 {there} down` and `leaf1 {here} down`. The evaluation runs it with an inventory that
has a closed session, two neighbours unknown to their routers and a router that does not answer, placed before the last
one; then with an inventory without fault.
""": """
Sur la fabrique, il affiche `spine2 {there} down` et `leaf1 {here} down`. L'évaluation le lance avec un inventaire qui a
une session fermée, deux voisins inconnus de leurs routeurs et un routeur qui ne répond pas, placé avant le dernier ;
puis avec un inventaire sans anomalie.
""",
    "the sessions that are down are told, and no other": "les sessions tombées sont signalées, et aucune autre",
    "a neighbour that the router does not know is told as missing": "un voisin que le routeur ne connaît pas est signalé comme manquant (missing)",
    "a router that does not answer is told, and the next ones are read": "un routeur qui ne répond pas est signalé, et les suivants sont lus",
    "status 1 with faults; nothing printed and status 0 without": "code de retour 1 s'il y a des anomalies ; sinon, rien d'affiché et code 0",
    "Part 2 — Configurations made from data": "Partie 2 — Des configurations produites à partir de données",
    "render.py and its template": "render.py et son modèle",
    """
Section @@ref:templates@@. `render.py INVENTORY DIRECTORY` writes one file `NAME.conf` per router of the inventory in a
directory that exists, from the template `templates/router.conf.j2`.

1. Write the template. The model is the configuration of a router in service: `cat /etc/frr/frr.conf` on `leaf1`, to
   compare with its entry in `fabric.yml`. Every value that comes from the inventory must be a hole of the template.
2. Two keys of a neighbour are **optional**; `pods.yml` has them:

| key | line of the configuration |
|---|---|
| `password` | `neighbor ADDRESS password VALUE`, beside the other lines of the neighbour |
| `prefix_limit` | `neighbor ADDRESS maximum-prefix VALUE`, inside `address-family ipv4 unicast` |

3. Complete `render.py`. When a value that is not optional is missing in the inventory, the program writes **no file
   at all**, says which router is concerned, and ends with a status other than 0.
4. Use it: make the configurations of `pods.yml` and give them to `pod1`, `pod2` and `pod3`. For one router, from `ctl`:

```
ssh pod1 "sudo sh -c 'cat > /etc/frr/frr.conf'" < pods/pod1.conf
ssh pod1 sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
```

The two sessions of the pods must be established, and each pod must know the networks of the two others.
""": """
Section @@ref:templates@@. `render.py INVENTAIRE RÉPERTOIRE` écrit un fichier `NOM.conf` par routeur de l'inventaire
dans un répertoire qui existe, à partir du modèle `templates/router.conf.j2`.

1. Écrivez le modèle. L'exemple à suivre est la configuration d'un routeur en service : `cat /etc/frr/frr.conf` sur
   `leaf1`, à comparer avec son entrée dans `fabric.yml`. Chaque valeur qui vient de l'inventaire doit être un trou du
   modèle.
2. Deux clés d'un voisin sont **facultatives** ; `pods.yml` les contient :

| clé | ligne de la configuration |
|---|---|
| `password` | `neighbor ADRESSE password VALEUR`, à côté des autres lignes du voisin |
| `prefix_limit` | `neighbor ADRESSE maximum-prefix VALEUR`, à l'intérieur de `address-family ipv4 unicast` |

3. Complétez `render.py`. Quand une valeur qui n'est pas facultative manque dans l'inventaire, le programme n'écrit
   **aucun fichier**, dit quel routeur est concerné, et se termine avec un code de retour différent de 0.
4. Utilisez-le : produisez les configurations de `pods.yml` et donnez-les à `pod1`, `pod2` et `pod3`. Pour un routeur,
   depuis `ctl` :

```
ssh pod1 "sudo sh -c 'cat > /etc/frr/frr.conf'" < pods/pod1.conf
ssh pod1 sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
```

Les deux sessions des pods doivent être établies, et chaque pod doit connaître les réseaux des deux autres.
""",
    """
**Hint 1.** Section @@ref:templates@@ has the holes, the loops, `is defined`, and what `StrictUndefined` changes. The
command `vtysh -C -f FILE` of the same section checks a file on `ctl`.
""": """
**Indice 1.** La section @@ref:templates@@ présente les trous, les boucles, `is defined`, et ce que change
`StrictUndefined`. La commande `vtysh -C -f FICHIER` de la même section vérifie un fichier sur `ctl`.
""",
    """
**Hint 2.**

- Copy `/etc/frr/frr.conf` of `leaf1` in the template, then replace: the name, the AS number, the router id (twice:
  also the address of `lo`), one loop over `router.interfaces.items()`, one over `router.neighbors`, one over
  `router.networks`. The timers are at the top of the inventory: `site.keepalive`, `site.hold`, `site.connect`.
- The lines `log …` and the block `interface eth0` are the same on every router: keep them.
- Forgotten often: `prefix_limit` needs a loop of its own, because its line is inside the `address-family`.
- Give `undefined=StrictUndefined` to the `Environment`. Catch `UndefinedError` around `template.render(…)`, and
  return 1 before the first file is written. To test it, remove an `asn` in a copy of `pods.yml`.
- A session of the pods that stays down: `show bgp neighbors` on both ends. The password must be on both.
""": """
**Indice 2.**

- Copiez `/etc/frr/frr.conf` de `leaf1` dans le modèle, puis remplacez : le nom, le numéro d'AS, le router-id (deux
  fois : c'est aussi l'adresse de `lo`), une boucle sur `router.interfaces.items()`, une sur `router.neighbors`, une sur
  `router.networks`. Les temporisateurs sont en haut de l'inventaire : `site.keepalive`, `site.hold`, `site.connect`.
- Les lignes `log …` et le bloc `interface eth0` sont les mêmes sur chaque routeur : gardez-les.
- Souvent oublié : `prefix_limit` a besoin de sa propre boucle, car sa ligne est à l'intérieur de l'`address-family`.
- Donnez `undefined=StrictUndefined` à l'`Environment`. Interceptez `UndefinedError` autour de `template.render(…)`, et
  renvoyez 1 avant que le premier fichier soit écrit. Pour l'essayer, retirez un `asn` dans une copie de `pods.yml`.
- Une session des pods qui reste tombée : `show bgp neighbors` aux deux extrémités. Le mot de passe doit être des deux
  côtés.
""",
    """
**Hint 3.** The function of `render.py`, then the template from `router bgp` on (before it: the lines of `leaf1`,
with a loop for the interfaces):
""": """
**Indice 3.** La fonction de `render.py`, puis le modèle à partir de `router bgp` (avant : les lignes de `leaf1`, avec
une boucle pour les interfaces) :
""",
    """
**Solution.** `main()` of `render.py`, the template, and the commands on `ctl`:
""": """
**Solution.** `main()` de `render.py`, le modèle, et les commandes sur `ctl` :
""",
    """
The files are compared by their meaning, not as texts: the order, the comments and additional lines do not count.
""": """
Les fichiers sont comparés par leur sens, pas comme des textes : l'ordre, les commentaires et les lignes en plus ne
comptent pas.
""",
    "one right configuration per router, for another inventory": "une configuration juste par routeur, pour un autre inventaire",
    "the passwords and the prefix limits, exactly where the inventory "
                                              "has them": "les mots de passe et les limites de préfixes, exactement là où l'inventaire les donne",
    "a value is missing: no file, and a status that says so": "une valeur manque : aucun fichier, et un code de retour qui le dit",
    "the two sessions of the pods are established": "les deux sessions des pods sont établies",
    "each pod knows the networks of the two others": "chaque pod connaît les réseaux des deux autres",
    "Part 3 — A change on a router in service": "Partie 3 — Un changement sur un routeur en service",
    "frr-reload.py, by hand": "frr-reload.py, à la main",
    """
Section @@ref:reload@@. Before a program does it, do it once yourself, in the terminal of `edge`. This router
connects the site to `isp` and `dc`. You are asked to:

- announce the network `{new}` to both neighbours;
- stop announcing `{old}`.

The rules: **the two BGP sessions must not be cut**, and everything else that `edge` does today must go on.

1. Write the change in `/etc/frr/frr.conf`.
2. Look at what would happen: `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf`. Read **every** line it prints. Is
   there something that you did not ask for? Find out what it is for, and correct the file.
3. Apply the file with `--reload`.
4. Run `--test` again: it must print nothing. Look at `show bgp ipv4 unicast summary`: the sessions must be older
   than your change.
""": """
Section @@ref:reload@@. Avant qu'un programme le fasse, faites-le une fois vous-même, dans le terminal de `edge`. Ce
routeur relie le site à `isp` et à `dc`. On vous demande de :

- annoncer le réseau `{new}` aux deux voisins ;
- ne plus annoncer `{old}`.

Les règles : **les deux sessions BGP ne doivent pas être coupées**, et tout ce que `edge` fait d'autre aujourd'hui doit
continuer.

1. Écrivez le changement dans `/etc/frr/frr.conf`.
2. Regardez ce qui se passerait : `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf`. Lisez **chaque** ligne
   affichée. Y a-t-il quelque chose que vous n'avez pas demandé ? Trouvez à quoi cela sert, et corrigez le fichier.
3. Appliquez le fichier avec `--reload`.
4. Relancez `--test` : il ne doit rien afficher. Regardez `show bgp ipv4 unicast summary` : les sessions doivent être
   plus anciennes que votre changement.
""",
    """
**Hint 1.** Section @@ref:reload@@: what `--test` prints, and what happens to a line that runs and is not in the file.
""": """
**Indice 1.** Section @@ref:reload@@ : ce qu'affiche `--test`, et ce qui arrive à une ligne qui tourne et n'est pas dans
le fichier.
""",
    """
**Hint 2.**

- The networks are the `network` lines of the block `address-family ipv4 unicast`.
- *Lines To Delete* also holds a line that is not in your request. Somebody typed it on `edge` and never saved it:
  compare `show running-config` and the file. It throws away the packets sent to one address, as one does during an
  attack. Nothing says that it is over: put the line in the file.
- `systemctl restart frr` would apply the file too, and cut both sessions.
- If a session was cut, remove the new `network` with `no network …` and announce it again some seconds later.
""": """
**Indice 2.**

- Les réseaux sont les lignes `network` du bloc `address-family ipv4 unicast`.
- *Lines To Delete* contient aussi une ligne qui n'est pas dans votre demande. Quelqu'un l'a tapée sur `edge` et ne l'a
  jamais enregistrée : comparez `show running-config` et le fichier. Elle jette les paquets envoyés à une adresse, comme
  on le fait pendant une attaque. Rien ne dit que c'est terminé : mettez la ligne dans le fichier.
- `systemctl restart frr` appliquerait aussi le fichier, et couperait les deux sessions.
- Si une session a été coupée, retirez le nouveau `network` avec `no network …` et annoncez-le de nouveau quelques
  secondes plus tard.
""",
    """
**Hint 3.** In `/etc/frr/frr.conf`: `network {new}` in place of `network {old}`, and at the end of the file the line
`ip route {attacked}/32 blackhole`. Then `/usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf`.
""": """
**Indice 3.** Dans `/etc/frr/frr.conf` : `network {new}` à la place de `network {old}`, et à la fin du fichier la ligne
`ip route {attacked}/32 blackhole`. Puis `/usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf`.
""",
    """
**Solution.** On `edge`:
""": """
**Solution.** Sur `edge` :
""",
    """
The sessions count as kept when `isp` and `dc` received the new prefix more than {age} seconds after their session was
established.
""": """
Les sessions comptent comme conservées quand `isp` et `dc` ont reçu le nouveau préfixe plus de {age} secondes après
l'établissement de leur session.
""",
    "both neighbours receive the new network, and no longer the old one": "les deux voisins reçoivent le nouveau réseau, et plus l'ancien",
    "what somebody had typed on edge still works, and is in the file": "ce que quelqu'un avait tapé sur edge fonctionne toujours, et est dans le fichier",
    "the running configuration and the file say the same": "la configuration courante et le fichier disent la même chose",
    "the change did not cut the sessions": "le changement n'a pas coupé les sessions",
    "Part 4 — A change that can be undone": "Partie 4 — Un changement qu'on peut annuler",
    "change.py: check, or go back": "change.py : vérifier, ou revenir en arrière",
    """
Sections @@ref:reload@@, @@ref:fleet@@ and @@ref:check@@. `change.py INVENTORY ROUTER FILE` gives a router the
configuration of a file. Its last line says what happened:

| line | meaning | status |
|---|---|---|
| `ROUTER unchanged` | the router already runs this configuration; nothing was touched | 0 |
| `ROUTER changed` | the new configuration runs, and it is saved | 0 |
| `ROUTER restored` | a neighbour was lost or a line was refused; the router runs **exactly** what it ran before | 1 |

Write `change()`; `main()` is given.

1. Note what is needed to compare and to go back: the established neighbours, the running configuration.
2. Is there something to change? If not, leave.
3. Apply the new configuration. Wait `settle` seconds, then look: every neighbour that was established must be
   established.
4. If not, or if the router refused a line, put the old configuration back.

Files to try on `leaf1`, with `fabric.yml`:

| file | expected |
|---|---|
| `changes/leaf1-good.conf` | `changed`: another router id closes the sessions, and they come back. Run it twice |
| `changes/leaf1-lost.conf` | `restored`: the AS number of `spine1` is wrong |
| `changes/leaf1-late.conf` | `restored`: the packets for `spine1` are thrown away; BGP needs time to notice |
| `changes/leaf1-refused.conf` | `restored`: one line is refused, and the others are applied |

The session with `spine2` is down from the start: this is not the fault of your change.
""": """
Sections @@ref:reload@@, @@ref:fleet@@ et @@ref:check@@. `change.py INVENTAIRE ROUTEUR FICHIER` donne à un routeur la
configuration d'un fichier. Sa dernière ligne dit ce qui s'est passé :

| ligne | signification | code de retour |
|---|---|---|
| `ROUTEUR unchanged` | le routeur a déjà cette configuration ; rien n'a été touché | 0 |
| `ROUTEUR changed` | la nouvelle configuration est appliquée, et elle est enregistrée | 0 |
| `ROUTEUR restored` | un voisin a été perdu ou une ligne a été refusée ; le routeur a **exactement** la configuration courante d'avant | 1 |

Écrivez `change()` ; `main()` est fournie.

1. Notez ce qu'il faut pour comparer et pour revenir en arrière : les voisins établis, la configuration courante.
2. Y a-t-il quelque chose à changer ? Sinon, terminez là.
3. Appliquez la nouvelle configuration. Attendez `settle` secondes, puis regardez : chaque voisin qui était établi doit
   être établi.
4. Sinon, ou si le routeur a refusé une ligne, remettez l'ancienne configuration.

Les fichiers à essayer sur `leaf1`, avec `fabric.yml` :

| fichier | résultat attendu |
|---|---|
| `changes/leaf1-good.conf` | `changed` : un autre router-id ferme les sessions, et elles reviennent. Lancez-le deux fois |
| `changes/leaf1-lost.conf` | `restored` : le numéro d'AS de `spine1` est faux |
| `changes/leaf1-late.conf` | `restored` : les paquets destinés à `spine1` sont jetés ; BGP met du temps à le remarquer |
| `changes/leaf1-refused.conf` | `restored` : une ligne est refusée, et les autres sont appliquées |

La session avec `spine2` est tombée depuis le début : votre changement n'y est pour rien.
""",
    """
**Hint 1.** The four steps are those of section @@ref:check@@. What `--test` and `--reload` print and their exit
status are in section @@ref:reload@@, `run()` and `put()` in section @@ref:fleet@@.
""": """
**Indice 1.** Les quatre étapes sont celles de la section @@ref:check@@. Ce qu'affichent `--test` et `--reload` et leur
code de retour sont dans la section @@ref:reload@@, `run()` et `put()` dans la section @@ref:fleet@@.
""",
    """
**Hint 2.**

- Two small functions help: `established(router)`, a **set** of addresses read in the JSON of
  `vtysh -c 'show bgp ipv4 unicast summary json'`, and `running(router)`. With sets, "nobody was lost" is
  `before <= after`.
- `show running-config` begins with three lines that are not configuration. With them, `frr-reload.py` refuses the
  file with `% Unknown command: Building configuration...`, and the way back does not work: try it before you need it.
- Write both files on the router with `put()`, the old one first. `frr-reload.py --test FILE` prints nothing when
  there is nothing to do.
- `run()` raises `CommandFailed` when a line is refused. Some lines may be applied: this case also needs the way back.
- Wait the whole time, and look once at the end. A program that stops waiting as soon as the neighbours are there
  misses the file `leaf1-late.conf`: at that moment they still look established.
""": """
**Indice 2.**

- Deux petites fonctions sont utiles : `established(router)`, un **ensemble** (`set`) d'adresses lues dans le JSON de
  `vtysh -c 'show bgp ipv4 unicast summary json'`, et `running(router)`. Avec des ensembles, « personne n'a été perdu »
  s'écrit `before <= after`.
- `show running-config` commence par trois lignes qui ne sont pas de la configuration. Avec elles, `frr-reload.py`
  refuse le fichier avec `% Unknown command: Building configuration...`, et le retour arrière ne fonctionne pas :
  essayez-le avant d'en avoir besoin.
- Écrivez les deux fichiers sur le routeur avec `put()`, l'ancien d'abord. `frr-reload.py --test FICHIER` n'affiche rien
  quand il n'y a rien à faire.
- `run()` lève `CommandFailed` quand une ligne est refusée. Certaines lignes ont pu être appliquées : ce cas a lui aussi
  besoin du retour arrière.
- Attendez tout le temps prévu, et regardez une seule fois à la fin. Un programme qui cesse d'attendre dès que les
  voisins sont là se laisse tromper par `leaf1-late.conf` : à ce moment-là, ils paraissent encore établis.
""",
    """
**Hint 3.** The functions of `change.py`:
""": """
**Indice 3.** Les fonctions de `change.py` :
""",
    """
**Solution.** In `change.py`, in place of `change()`:
""": """
**Solution.** Dans `change.py`, à la place de `change()` :
""",
    """
The evaluation gives five files to one router, one after the other: a good one that closes the sessions for a moment,
the same again, one that loses a neighbour at once, one that loses it after the hold time, one with a line that
`bgpd` refuses. One neighbour is down all the time. Before the third file, a route that nobody saved is added by
hand: it must still be there afterwards.
""": """
L'évaluation donne cinq fichiers à un même routeur, l'un après l'autre : un bon, qui ferme les sessions pendant un
moment ; le même encore une fois ; un qui perd un voisin tout de suite ; un qui le perd après le hold time ; un avec une
ligne que `bgpd` refuse. Un autre voisin reste tombé d'un bout à l'autre. Avant le troisième fichier, une route que
personne n'a enregistrée est ajoutée à la main : elle doit toujours être là ensuite.
""",
    "a good change is kept and saved, although the sessions close for a moment": "un bon changement est conservé et enregistré, même si les sessions se ferment un moment",
    "the same file again: unchanged, nothing touched": "le même fichier encore une fois : unchanged, rien n'est touché",
    "a neighbour lost at once: everything is as before, also what was not saved": "un voisin perdu tout de suite : tout est comme avant, y compris ce qui n'était pas enregistré",
    "a neighbour lost after some seconds: everything is as before": "un voisin perdu au bout de quelques secondes : tout est comme avant",
    "a line refused by the router: everything is as before": "une ligne refusée par le routeur : tout est comme avant",
    "Part 5 — Routers that drift": "Partie 5 — Des routeurs qui dérivent",
    "drift.py: who was changed by hand?": "drift.py : qui a été modifié à la main ?",
    """
Sections @@ref:reload@@ and @@ref:drift@@. `drift.py INVENTORY DIRECTORY` compares each router of the inventory with its
file `DIRECTORY/NAME.conf`, and prints one line per router:

| line | meaning |
|---|---|
| `ROUTER ok` | the router runs what its file says |
| `ROUTER drift` | it runs something else; **the program changes nothing** |
| `ROUTER fixed` | with the option `--fix` only: it ran something else, and got its file again |
| `ROUTER unreachable` | no answer; the program goes on with the next one |

The status is 1 when at least one router is in `drift` or `unreachable`, otherwise 0.

1. Write `look()` for one router, without `--fix`.
2. Add `--fix`.
3. Complete `main()`: the router that does not answer, the exit status.

Try it with `./drift.py fabric.yml configs`: one router of the fabric was changed by hand. Then with `silent.yml`. Type
something on another router (`vtysh`, a route, a `network` removed) and look again.
""": """
Sections @@ref:reload@@ et @@ref:drift@@. `drift.py INVENTAIRE RÉPERTOIRE` compare chaque routeur de l'inventaire avec
son fichier `RÉPERTOIRE/NOM.conf`, et affiche une ligne par routeur :

| ligne | signification |
|---|---|
| `ROUTEUR ok` | la configuration courante du routeur est celle de son fichier |
| `ROUTEUR drift` | elle est différente ; **le programme ne change rien** |
| `ROUTEUR fixed` | avec l'option `--fix` seulement : elle était différente, et le routeur a reçu de nouveau son fichier |
| `ROUTEUR unreachable` | pas de réponse ; le programme continue avec le suivant |

Le code de retour est 1 quand au moins un routeur est en `drift` ou `unreachable`, sinon 0.

1. Écrivez `look()` pour un routeur, sans `--fix`.
2. Ajoutez `--fix`.
3. Complétez `main()` : le routeur qui ne répond pas, le code de retour.

Essayez-le avec `./drift.py fabric.yml configs` : un routeur de la fabrique a été modifié à la main. Puis avec
`silent.yml`. Tapez quelque chose sur un autre routeur (`vtysh`, une route, un `network` retiré) et regardez de nouveau.
""",
    """
**Hint 1.** Section @@ref:reload@@: which command compares, and what it prints when nothing differs. Section
@@ref:drift@@ says why comparing the texts does not work: the files of `configs/` have another order and comments.
""": """
**Indice 1.** Section @@ref:reload@@ : quelle commande compare, et ce qu'elle affiche quand rien ne diffère. La section
@@ref:drift@@ dit pourquoi comparer les textes ne marche pas : les fichiers de `configs/` ont un autre ordre et des
commentaires.
""",
    """
**Hint 2.**

- For one router: `put()` the file somewhere else than `/etc/frr/frr.conf`, then `run()` `frr-reload.py --test` on
  it. An empty answer means `ok`; `.strip()` removes an end of line.
- Without `--fix`, never call `--reload`: a program that only looks must not change anything.
- `Unreachable` is caught inside the loop, around one router.
- Look at the drift before you repair it: without `--fix` first, and read what `--test` prints for `spine2`.
""": """
**Indice 2.**

- Pour un routeur : `put()` écrit le fichier ailleurs que dans `/etc/frr/frr.conf`, puis `run()` lance
  `frr-reload.py --test` sur ce fichier. Une réponse vide signifie `ok` ; `.strip()` retire une fin de ligne.
- Sans `--fix`, n'appelez jamais `--reload` : un programme qui ne fait que regarder ne doit rien changer.
- `Unreachable` s'intercepte à l'intérieur de la boucle, autour d'un seul routeur.
- Regardez la dérive avant de la réparer : d'abord sans `--fix`, et lisez ce qu'affiche `--test` pour `spine2`.
""",
    """
**Hint 3.** The two functions of `drift.py`:
""": """
**Indice 3.** Les deux fonctions de `drift.py` :
""",
    """
**Solution.** The two functions of `drift.py`:
""": """
**Solution.** Les deux fonctions de `drift.py` :
""",
    """
On the fabric, `spine2` is in drift: its session with `leaf1` was closed by hand. The evaluation changes two routers
by hand (a route added, a `network` removed), leaves one alone, and puts a silent one before the last of the inventory.
""": """
Sur la fabrique, `spine2` a dérivé : sa session avec `leaf1` a été fermée à la main. L'évaluation modifie deux routeurs
à la main (une route ajoutée, un `network` retiré), en laisse un tranquille, et place un routeur muet avant le dernier
de l'inventaire.
""",
    "the routers changed by hand are found, and nothing is touched": "les routeurs modifiés à la main sont trouvés, et rien n'est touché",
    "a router that runs its file is ok, whatever the order of the lines": "un routeur qui applique son fichier est ok, quel que soit l'ordre des lignes",
    "a router that does not answer is told, and the next ones are compared": "un routeur qui ne répond pas est signalé, et les suivants sont comparés",
    "with --fix, every router that answers runs its file": "avec --fix, chaque routeur qui répond applique son fichier",
    "Part 6 — One router after the other": "Partie 6 — Un routeur après l'autre",
    "rollout.py: stop before it is everywhere": "rollout.py : s'arrêter avant que l'erreur soit partout",
    """
Sections @@ref:check@@ and @@ref:rollout@@. `rollout.py INVENTORY DIRECTORY` gives each router its file
`DIRECTORY/NAME.conf`, **in the order of the inventory, one at a time**, and prints one line per router it dealt
with: `ROUTER unchanged`, `ROUTER changed` or `ROUTER restored`, with the meaning they have in part 4.

1. Before the first change, check that every router answers. If one does not, print `ROUTER unreachable`, change
   nothing, and end with status 1.
2. Then one router after the other: change it, wait `settle` seconds, check its neighbours. The next one waits until
   this is done.
3. At the first router that loses a neighbour, put this router back, **leave the following ones alone** and end with
   status 1. When everything is done, the status is 0.

If your `change.py` works, `from change import change` gives you the change of one router. If not, write it here:
this part is evaluated without part 4.

Try `release-1`, then `release-2`:

- `./rollout.py fabric.yml release-1`: the file of `leaf1` has a wrong AS number. The two spines change, `leaf1` is
  put back, `leaf2` is not touched;
- `./rollout.py fabric.yml release-2`: the corrected files. The spines are `unchanged`, the leaves change;
- `./rollout.py silent.yml configs`: nothing at all may change.
""": """
Sections @@ref:check@@ et @@ref:rollout@@. `rollout.py INVENTAIRE RÉPERTOIRE` donne à chaque routeur son fichier
`RÉPERTOIRE/NOM.conf`, **dans l'ordre de l'inventaire, un à la fois**, et affiche une ligne par routeur traité :
`ROUTEUR unchanged`, `ROUTEUR changed` ou `ROUTEUR restored`, avec le sens que ces mots ont dans la partie 4.

1. Avant le premier changement, vérifiez que chaque routeur répond. Si l'un d'eux ne répond pas, affichez
   `ROUTEUR unreachable`, ne changez rien, et terminez avec le code de retour 1.
2. Ensuite, un routeur après l'autre : modifiez-le, attendez `settle` secondes, vérifiez ses voisins. Le suivant attend
   que ce soit fait.
3. Au premier routeur qui perd un voisin, remettez ce routeur dans son état d'avant, **ne touchez pas aux suivants** et
   terminez avec le code de retour 1. Quand tout est fait, le code de retour est 0.

Si votre `change.py` fonctionne, `from change import change` vous donne le changement sur un routeur. Sinon, écrivez-le
ici : cette partie est évaluée sans la partie 4.

Essayez `release-1`, puis `release-2` :

- `./rollout.py fabric.yml release-1` : le fichier de `leaf1` a un mauvais numéro d'AS. Les deux spines sont modifiés,
  `leaf1` est remis dans son état d'avant, `leaf2` n'est pas touché ;
- `./rollout.py fabric.yml release-2` : les fichiers corrigés. Les spines sont `unchanged`, les leaves sont modifiés ;
- `./rollout.py silent.yml configs` : rien du tout ne doit changer.
""",
    """
**Hint 1.** Section @@ref:rollout@@ gives the four rules, section @@ref:check@@ the change of one router with its
check and its way back.
""": """
**Indice 1.** La section @@ref:rollout@@ donne les quatre règles, la section @@ref:check@@ le changement sur un routeur
avec sa vérification et son retour arrière.
""",
    """
**Hint 2.**

- Two loops, one after the other: the first asks `run(router, "true")` to every router and catches `Unreachable`, the
  second changes them. In a single loop, the silent router is found when half of the network is already changed.
- `release-2` needs no list of what is done: `frr-reload.py --test` prints nothing for a router that has its file,
  and the answer is `unchanged`, without waiting.
- `print(…, flush=True)`: you see each line when it happens, not at the end.
- Use no thread here: the waiting of one router protects the next one.
- For the change of one router, read the hints of part 4.
""": """
**Indice 2.**

- Deux boucles, l'une après l'autre : la première lance `run(router, "true")` sur chaque routeur et intercepte
  `Unreachable`, la seconde les modifie. Dans une boucle unique, le routeur muet est découvert quand la moitié du réseau
  est déjà modifiée.
- `release-2` n'a pas besoin d'une liste de ce qui est fait : `frr-reload.py --test` n'affiche rien pour un routeur qui
  a déjà son fichier, et la réponse est `unchanged`, sans attendre.
- `print(…, flush=True)` : vous voyez chaque ligne au moment où elle se produit, pas à la fin.
- N'utilisez pas de thread ici : l'attente d'un routeur protège le suivant.
- Pour le changement sur un routeur, lisez les indices de la partie 4.
""",
    """
**Hint 3.** In `rollout.py`, the change of one router, then `main()`:
""": """
**Indice 3.** Dans `rollout.py`, le changement sur un routeur, puis `main()` :
""",
    """
**Solution.** In `rollout.py`. With a `change.py` that works, the first functions are one line:
`from change import change`.
""": """
**Solution.** Dans `rollout.py`. Avec un `change.py` qui fonctionne, les premières fonctions se réduisent à une ligne :
`from change import change`.
""",
    """
The evaluation has three routers: a first run with a fourth one that does not answer; a run where the file of the
second router loses a neighbour; a run with the corrected files. The logs of the routers tell whether the second one
waited for the first.
""": """
L'évaluation utilise trois routeurs : une première exécution avec un quatrième qui ne répond pas ; une exécution où le fichier
du deuxième routeur perd un voisin ; une exécution avec les fichiers corrigés. Les journaux des routeurs disent si le
deuxième a attendu le premier.
""",
    "a router does not answer: nothing is changed anywhere": "un routeur ne répond pas : rien n'est modifié nulle part",
    "the routers are changed in order, the next one once the last one works "
                                           "again": "les routeurs sont modifiés dans l'ordre, le suivant une fois que le précédent fonctionne de nouveau",
    "the router that loses a neighbour is put back as it was": "le routeur qui perd un voisin est remis comme il était",
    "the routers after the failure are left alone, and the status says so": "les routeurs qui suivent l'échec ne sont pas touchés, et le code de retour le dit",
    "run again with corrected files, it does what is left and nothing else": "relancé avec des fichiers corrigés, il fait ce qui reste et rien d'autre",
    "Bonus — The history of the configurations": "Bonus — L'historique des configurations",
    "Bonus: backup.py": "Bonus : backup.py",
    """
Section @@ref:git@@. `backup.py INVENTORY REPOSITORY` keeps the **running** configuration of each router in a Git
repository that exists, in the file `NAME.conf`.

1. Read the running configuration of each router and write it in its file.
2. Make **one** commit when at least one file changed, none otherwise.
3. A router that does not answer keeps the file it had; the others are saved, and the program ends with status 1.
   Otherwise the status is 0.

An empty repository waits for you: `./backup.py fabric.yml {repository}`, then `git -C {repository} log --stat`.
""": """
Section @@ref:git@@. `backup.py INVENTAIRE DÉPÔT` garde la configuration **courante** de chaque routeur dans un dépôt
Git qui existe, dans le fichier `NOM.conf`.

1. Lisez la configuration courante de chaque routeur et écrivez-la dans son fichier.
2. Faites **un seul** commit quand au moins un fichier a changé, aucun sinon.
3. Un routeur qui ne répond pas garde le fichier qu'il avait ; les autres sont sauvegardés, et le programme se termine
   avec le code de retour 1. Sinon, le code de retour est 0.

Un dépôt vide vous attend : `./backup.py fabric.yml {repository}`, puis `git -C {repository} log --stat`.
""",
    """
**Hint 1.** Section @@ref:git@@ gives the command that tells whether something changed, section @@ref:fleet@@ how to
read a router.
""": """
**Indice 1.** La section @@ref:git@@ donne la commande qui dit si quelque chose a changé, la section @@ref:fleet@@ la
façon de lire un routeur.
""",
    """
**Hint 2.**

- The running configuration comes from `vtysh -c 'show running-config'`, not from `/etc/frr/frr.conf`: a change that
  nobody saved must be in the history.
- Write the file only after `run()` has answered: opening it for writing first would empty it for a silent router.
- `git add --all`, then `git status --porcelain`: an empty answer means that there is nothing to commit, and
  `git commit` would end with an error.
- Put no date in the files, or every run is a change.
""": """
**Indice 2.**

- La configuration courante vient de `vtysh -c 'show running-config'`, pas de `/etc/frr/frr.conf` : un changement que
  personne n'a enregistré doit être dans l'historique.
- N'écrivez le fichier qu'après la réponse de `run()` : l'ouvrir d'abord en écriture le viderait pour un routeur muet.
- `git add --all`, puis `git status --porcelain` : une réponse vide signifie qu'il n'y a rien à mettre dans un commit,
  et `git commit` se terminerait par une erreur.
- Ne mettez pas de date dans les fichiers, sinon chaque exécution est un changement.
""",
    """
**Hint 3.** `main()` of `backup.py`:
""": """
**Indice 3.** `main()` de `backup.py` :
""",
    """
**Solution.** `main()` of `backup.py`:
""": """
**Solution.** `main()` de `backup.py` :
""",
    """
The evaluation runs it three times: on an empty repository, again without a change, then with one router changed by
hand and another one silent.
""": """
L'évaluation le lance trois fois : sur un dépôt vide, de nouveau sans changement, puis avec un routeur modifié à la main
et un autre muet.
""",
    "one commit with the running configuration of every router": "un commit avec la configuration courante de chaque routeur",
    "no commit when nothing changed": "aucun commit quand rien n'a changé",
    "one commit for the router that changed; the silent router keeps "
                                                "its file": "un commit pour le routeur qui a changé ; le routeur muet garde son fichier",
    "Bonus — A change that must be confirmed": "Bonus — Un changement à confirmer",
    "Bonus: confirmed.py": "Bonus : confirmed.py",
    """
Section @@ref:confirmed@@. `confirmed.py INVENTORY ROUTER FILE` gives a router a new configuration, even if this
configuration closes the way to the router.

1. Keep the running configuration on the router, and start there a job that puts it back after `confirm` seconds (a
   key of the inventory), whatever happens to your program.
2. Apply the new configuration.
3. Open a new connection to the router. If it works, stop the job, print `ROUTER changed` and end with status 0.
4. If it does not, print `ROUTER unconfirmed` and end with status 1. The router comes back by itself.

Try `changes/leaf2-good.conf` on `leaf2`: the change must still be there after `confirm` seconds. Then
`changes/leaf2-cut.conf`, which closes the management interface of `leaf2`: ping it from `ctl` and wait. If your job
does not work, the state that puts the fabric back repairs `leaf2`.
""": """
Section @@ref:confirmed@@. `confirmed.py INVENTAIRE ROUTEUR FICHIER` donne à un routeur une nouvelle configuration, même
si cette configuration ferme l'accès au routeur.

1. Gardez la configuration courante sur le routeur, et lancez-y une tâche qui la remet après `confirm` secondes (une clé
   de l'inventaire), quoi qu'il arrive à votre programme.
2. Appliquez la nouvelle configuration.
3. Ouvrez une nouvelle connexion au routeur. Si elle fonctionne, arrêtez la tâche, affichez `ROUTEUR changed` et
   terminez avec le code de retour 0.
4. Si elle ne fonctionne pas, affichez `ROUTEUR unconfirmed` et terminez avec le code de retour 1. Le routeur revient
   tout seul.

Essayez `changes/leaf2-good.conf` sur `leaf2` : le changement doit toujours être là après `confirm` secondes. Puis
`changes/leaf2-cut.conf`, qui ferme l'interface d'administration de `leaf2` : envoyez-lui des pings depuis `ctl` et
attendez. Si votre tâche ne fonctionne pas, l'état qui remet la fabrique comme au début répare `leaf2`.
""",
    """
**Hint 1.** Section @@ref:confirmed@@ has the four steps and a job that stays when its connection ends.
""": """
**Indice 1.** La section @@ref:confirmed@@ donne les quatre étapes et une tâche qui reste quand sa connexion se termine.
""",
    """
**Hint 2.**

- The job: `sleep` then `frr-reload.py --reload` of the old configuration, in one `sh -c '…'`, started with `nohup`,
  its three channels redirected, `&` at the end. Without the redirections `run()` waits for the end of the job.
- `run()` runs its command as root, and opens a new connection each time: the command that stops the job is the check
  itself.
- When the change cuts the connection, `run()` waits until its `timeout`, 30 seconds if you say nothing. That is longer
  than `confirm`: the router has its old configuration again and answers, and a check that only looks whether it
  answers confirms a change that is no longer there. Give a shorter `timeout` to this call, `site["settle"]` for
  example.
- The old configuration needs the correction of part 4: without the lines that `vtysh` prints before it.
""": """
**Indice 2.**

- La tâche : `sleep` puis `frr-reload.py --reload` de l'ancienne configuration, dans un seul `sh -c '…'`, lancé avec
  `nohup`, ses trois flux redirigés, `&` à la fin. Sans les redirections, `run()` attend la fin de la tâche.
- `run()` exécute sa commande en root, et ouvre une nouvelle connexion à chaque fois : la commande qui arrête la tâche
  est elle-même la vérification.
- Quand le changement coupe la connexion, `run()` attend jusqu'à son `timeout`, 30 secondes si vous ne dites rien. C'est
  plus long que `confirm` : le routeur a retrouvé son ancienne configuration et répond, et une vérification qui regarde
  seulement s'il répond confirme un changement qui n'est plus là. Donnez un `timeout` plus court à cet appel,
  `site["settle"]` par exemple.
- L'ancienne configuration a besoin de la même correction que dans la partie 4 : sans les lignes que `vtysh` affiche
  avant elle.
""",
    """
**Hint 3.** The functions of `confirmed.py`:
""": """
**Indice 3.** Les fonctions de `confirmed.py` :
""",
    """
**Solution.** The functions of `confirmed.py`:
""": """
**Solution.** Les fonctions de `confirmed.py` :
""",
    """
The evaluation gives a router a good file, and looks again once the delay has passed; then a file that closes its
management interface, and looks whether it comes back as it was.
""": """
L'évaluation donne à un routeur un bon fichier, et regarde de nouveau une fois le délai passé ; puis un fichier qui
ferme son interface d'administration, et regarde s'il revient comme il était.
""",
    "a good change is confirmed, and still there after the delay": "un bon changement est confirmé, et toujours là après le délai",
    "a router that was cut off comes back by itself, as it was": "un routeur qui a été isolé revient tout seul, comme il était",
    "Bonus — Reading many routers at once": "Bonus — Lire beaucoup de routeurs à la fois",
    "Bonus: survey.py": "Bonus : survey.py",
    """
Section @@ref:parallel@@. `survey.py INVENTORY` prints one line per router, **in the order of the inventory**:

- `ROUTER UP/TOTAL`: the number of BGP sessions established, and the number of neighbours that the router has;
- `ROUTER unreachable`: it does not answer.

1. Write `line()` for one router.
2. Ask the routers at the same time.

The evaluation has {count} routers, and opening a session takes {pause} seconds on each of them; one does not answer.
The program must end within {limit} seconds.
""": """
Section @@ref:parallel@@. `survey.py INVENTAIRE` affiche une ligne par routeur, **dans l'ordre de l'inventaire** :

- `ROUTEUR ÉTABLIES/TOTAL` : le nombre de sessions BGP établies, et le nombre de voisins du routeur ;
- `ROUTEUR unreachable` : il ne répond pas.

1. Écrivez `line()` pour un routeur.
2. Interrogez les routeurs en même temps.

L'évaluation porte sur {count} routeurs, et ouvrir une session prend {pause} secondes sur chacun d'eux ; l'un d'eux ne répond
pas. Le programme doit se terminer en moins de {limit} secondes.
""",
    """
**Hint 1.** Section @@ref:parallel@@ shows the threads and the order of the results; section @@ref:reading@@ the JSON
of the neighbours.
""": """
**Indice 1.** La section @@ref:parallel@@ montre les threads et l'ordre des résultats ; la section @@ref:reading@@, le
JSON des voisins.
""",
    """
**Hint 2.**

- `line()` returns the text and does not print it: printed by the threads, the lines come in the order of the answers.
- `Unreachable` is caught inside `line()`: outside, it would end the loop over the results.
- Measure with `time ./survey.py silent.yml`, once with `max_workers=1` and once with 20.
""": """
**Indice 2.**

- `line()` renvoie le texte et ne l'affiche pas : affichées par les threads, les lignes sortiraient dans l'ordre des
  réponses.
- `Unreachable` s'intercepte à l'intérieur de `line()` : à l'extérieur, elle mettrait fin à la boucle sur les résultats.
- Mesurez avec `time ./survey.py silent.yml`, une fois avec `max_workers=1` et une fois avec 20.
""",
    """
**Hint 3.** The two functions of `survey.py`:
""": """
**Indice 3.** Les deux fonctions de `survey.py` :
""",
    """
**Solution.** The two functions of `survey.py`:
""": """
**Solution.** Les deux fonctions de `survey.py` :
""",
    "one right line per router, in the order of the inventory": "une ligne juste par routeur, dans l'ordre de l'inventaire",
    "the slow routers are read at the same time": "les routeurs lents sont lus en même temps",
}}
