"""Helpers of the network automation lab (``lab/sre/_DRAFT_misc/network-automation.py``): FRR routers configured by
programs.

What is here:

- an **inventory** (:func:`make_inventory`): a site of BGP routers as plain dictionaries, its YAML text for the students
  (:func:`to_yaml`) and the FRR configuration of each router (:func:`render_router`, the reference of the lab);
- the files of the machines: ``fleet.py``, the transport module given to the students (:func:`fleet_source`), the
  grader's tool (:func:`probe_source`, ``netauto_probe.py``), the accounts and the reset of a router;
- :func:`make_plan`: everything the grader's tool needs, drawn once per project: the hidden routers, the inventories,
  the configurations and the faults of each run;
- the commands that take the programs of a student to the hidden control machine, and :class:`Report`, which reads the
  JSON document of the tool: one method per thing graded, ``False`` for anything missing;
- the readers of a change made by hand on a live router (:func:`reload_is_empty`, :func:`announced_since`).

Measured on FRR 10.3 (Debian 13): ``frr-reload.py --test`` prints nothing on its standard output when there is
nothing to change; it accepts a line that ``bgpd`` refuses, which ``--reload`` then leaves out while it applies the
rest (status 1); a file with a typing error is refused as a whole (status 1).
"""
import base64
import ipaddress
import json
import random
import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from frr import parse_frr_config

LIB = Path(__file__).resolve().parent

DIRECTORY = "/root/automation"                          # on the students' control machine
STUDENT = "/root/student"                               # the copy of their programs on the hidden one
PROBE_PATH = "/usr/local/sbin/netauto_probe.py"
PLAN_PATH = "/root/plan.json"
RESET_PATH = "/usr/local/sbin/lab-reset"
BASELINE = "/etc/frr/baseline.conf"
RELOAD = "/usr/lib/frr/frr-reload.py"
KEY = "/root/.ssh/deploy"
MAX_PROGRAMS = 90000                                    # characters of the copy (one argument of a command: 128 KiB)
GHOST = 250                                             # the host number of an address nobody has

CITIES = ("athens", "berlin", "boston", "bruges", "cairo", "delhi", "denver", "dublin", "geneva", "hanoi", "havana",
          "helsinki", "lagos", "lima", "lisbon", "london", "lyon", "madrid", "milan", "nairobi", "naples", "oslo",
          "ottawa", "porto", "prague", "quito", "riga", "rome", "seoul", "sofia", "sydney", "tallinn", "tokyo", "tunis",
          "turin", "vienna", "vilnius", "warsaw", "zagreb", "zurich")


# ---------------------------------------------------------------------------
# an inventory and the configurations made from it
# ---------------------------------------------------------------------------


def make_inventory(names: Sequence[str], links: Sequence[Tuple[str, str]], block: ipaddress.IPv4Network, asn: int,
                   first: int = 1, link: int = 0, keepalive: int = 3, connect: int = 2, settle: int = 12) -> dict:
    """A site of eBGP routers, one AS each, as the dictionary its YAML file gives.

    *block* is a /16: management addresses in its /24 number 0, router ids in number 1, links (/31) in number 2 from the
    *link*-th one, a /24 of its own behind each router from number 16.  *first* is the host number of the first
    router (it also moves its AS number and its networks), so that several sites share a block.  The interfaces of a
    router are ``eth1``, ``eth2``... in the order of *links*."""
    nets = list(block.subnets(new_prefix=24))
    routers = {}
    for index, name in enumerate(names):
        number = first + index
        routers[name] = {
            'name': name, 'address': str(nets[0][10 + number]), 'asn': asn + number, 'router_id': str(nets[1][number]),
            'interfaces': {}, 'neighbors': [], 'networks': [f"{nets[1][number]}/32", str(nets[16 + number])]}
    for index, (a, b) in enumerate(links):
        ends = {a: nets[2][2 * (link + index)], b: nets[2][2 * (link + index) + 1]}
        for here, there in ((a, b), (b, a)):
            router = routers[here]
            router['interfaces'][f"eth{len(router['interfaces']) + 1}"] = {
                'address': f"{ends[here]}/31", 'description': f"to {there}"}
            router['neighbors'].append(
                {'address': str(ends[there]), 'asn': routers[there]['asn'], 'description': there})
    return {'settle': settle, 'keepalive': keepalive, 'hold': 3 * keepalive, 'connect': connect,
            'routers': list(routers.values())}


def router_of(site: Mapping, name: str) -> dict:
    return next(router for router in site['routers'] if router['name'] == name)


def neighbor_of(router: Mapping, name: str) -> dict:
    return next(neighbor for neighbor in router['neighbors'] if neighbor['description'] == name)


_COMMENTS = {'settle': "seconds to wait before looking at a router that was changed",
             'confirm': "seconds before a router goes back by itself",
             'keepalive': "BGP timers, in seconds", 'hold': "", 'connect': ""}


def _scalar(value: Any) -> str:
    if isinstance(value, int):
        return str(value)
    return value if re.fullmatch(r'[A-Za-z][A-Za-z0-9 _-]*|\d+\.\d+\.\d+\.\d+(/\d+)?', value) else json.dumps(value)


def _flow(value: Mapping) -> str:
    return '{' + ', '.join(f"{key}: {_scalar(item)}" for key, item in value.items()) + '}'


def to_yaml(site: Mapping, title: str = "") -> str:
    """The inventory as a file a person reads: one line per interface and per neighbour."""
    lines = [f"# {title}"] if title else []
    for key, value in site.items():
        if key == 'routers':
            continue
        text = _flow(value) if isinstance(value, Mapping) else _scalar(value)
        lines.append(f"{key}: {text}" + (f"{'':6}# {_COMMENTS[key]}" if _COMMENTS.get(key) else ""))
    lines.append("routers:")
    for router in site['routers']:
        lines += [f"  - name: {router['name']}", f"    address: {router['address']}      # management",
                  f"    asn: {router['asn']}", f"    router_id: {router['router_id']}", "    interfaces:"]
        lines += [f"      {name}: {_flow(interface)}" for name, interface in router['interfaces'].items()]
        lines.append("    neighbors:")
        lines += [f"      - {_flow(neighbor)}" for neighbor in router['neighbors']]
        lines.append(f"    networks: [{', '.join(router['networks'])}]")
    return '\n'.join(lines) + '\n'


def render_router(router: Mapping, site: Mapping, given: bool = True, tidy: bool = True,
                  extra: Sequence[str] = ()) -> str:
    """The FRR configuration of a router of an inventory.

    *given*: with the lines of the routers the lab starts (the log with milliseconds, a block for ``eth0``).  Without
    *tidy* the same configuration as a person would write it: comments, BGP first, the neighbours in another order.
    *extra*: lines added at the end (static routes)."""
    head = ["frr defaults traditional", f"hostname {router['name']}"]
    if given:
        head += ["log file /var/log/frr/frr.log", "log timestamp precision 3"]
    head += ["no ipv6 forwarding", "service integrated-vtysh-config", "!"]
    management = given and 'eth0' not in router['interfaces']
    interfaces = ["interface eth0", " description management", "exit", "!"] if management else []
    interfaces += ["interface lo", f" ip address {router['router_id']}/32", "exit", "!"]
    for name, interface in router['interfaces'].items():
        interfaces += [f"interface {name}", f" description {interface['description']}",
                       f" ip address {interface['address']}", "exit", "!"]
    neighbors = list(router['neighbors'] if tidy else reversed(router['neighbors']))
    bgp = [f"router bgp {router['asn']}", f" bgp router-id {router['router_id']}"]
    bgp += [" bgp log-neighbor-changes"] if given else []
    bgp += [" no bgp ebgp-requires-policy", " no bgp network import-check"]
    for neighbor in neighbors:
        address = neighbor['address']
        bgp += [f" neighbor {address} remote-as {neighbor['asn']}",
                f" neighbor {address} description {neighbor['description']}"]
        if 'password' in neighbor:
            bgp.append(f" neighbor {address} password {neighbor['password']}")
        if neighbor.get('shutdown'):
            bgp.append(f" neighbor {address} shutdown")
        bgp += [f" neighbor {address} timers {site['keepalive']} {site['hold']}",
                f" neighbor {address} timers connect {site['connect']}"]
    bgp += [" !", " address-family ipv4 unicast"] + [f"  network {network}" for network in router['networks']]
    bgp += [f"  neighbor {neighbor['address']} maximum-prefix {neighbor['prefix_limit']}"
            for neighbor in neighbors if 'prefix_limit' in neighbor]
    bgp += [" exit-address-family", "exit", "!"]
    if tidy:
        lines = head + list(extra) + interfaces + bgp
    else:
        lines = [f"! {router['name']}: the configuration this router should have", "!"] + head + ["! its neighbours"] \
            + bgp + ["! its interfaces"] + interfaces + list(extra)
    return '\n'.join(lines) + '\n'


def check_configuration(text: str, router: Mapping, site: Mapping) -> Dict[str, bool]:
    """What a configuration written from an inventory has right: ``base`` (everything the inventory always gives) and
    ``options`` (the password and the prefix limit exactly where the inventory has them).  Read by meaning: the order,
    the comments and the additional lines do not count."""
    config = parse_frr_config(text or "")
    bgp, interfaces = config['router_bgp'], config['interfaces']
    peers = bgp['neighbors']

    def address(name):
        return interfaces.get(name, {}).get('addresses', [])

    wanted = {neighbor['address']: neighbor for neighbor in router['neighbors']}
    base = [config['hostname'] == router['name'], bgp['as'] == router['asn'], bgp['router_id'] == router['router_id'],
            address('lo') == [f"{router['router_id']}/32"], set(bgp['networks']) == set(router['networks']),
            bgp['ebgp_requires_policy'] is False, set(peers) == set(wanted)]
    base += [address(name) == [interface['address']] for name, interface in router['interfaces'].items()]
    base += [peers.get(a, {}).get('remote_as') == n['asn'] for a, n in wanted.items()]
    base += [tuple(peers.get(a, {}).get('timers') or ()) == (site['keepalive'], site['hold']) for a in wanted]

    def limit(peer):
        return (peer.get('maximum_prefix') or {}).get('limit')

    options = [peers.get(a, {}).get('password') == n.get('password')
               and limit(peers.get(a, {})) == n.get('prefix_limit')
               for a, n in wanted.items()]
    return {'base': all(base), 'options': set(peers) == set(wanted) and all(options)}


# ---------------------------------------------------------------------------
# the files of the machines
# ---------------------------------------------------------------------------


def fleet_source() -> str:
    return (LIB / "netauto_fleet.py").read_text()


def probe_source() -> str:
    return (LIB / "netauto_probe.py").read_text()


DAEMONS = """# /etc/frr/daemons -- written by the lab
bgpd=yes
vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
bgpd_options="   -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
"""
VTYSH_CONF = "service integrated-vtysh-config\n"
# `monitor` gets the command line of the router, and only its `show` commands (vtysh -u): no shell, no file
SSHD_CONF = "Match User monitor\n    ForceCommand /usr/bin/vtysh -u\n"
SUDOERS = "deploy ALL=(root) NOPASSWD: ALL\n"


def accounts_cmd(password: str, public_key: str) -> str:
    """The two accounts of a router: ``monitor`` (*password*, the ``show`` commands of vtysh) and ``deploy`` (the key
    *public_key*, a shell and sudo).  To run before the SSH server starts."""
    def write(text, path, mode, owner="root:root"):         # one line: exetests.py cuts a command at its newlines
        escaped = shlex.quote(text.replace("\n", "\\n"))
        return f"printf %b {escaped} > {path}; chown {owner} {path}; chmod {mode} {path}"

    return "; ".join([
        "id monitor >/dev/null 2>&1 || useradd -m -s /bin/bash -G frrvty monitor",
        "id deploy >/dev/null 2>&1 || useradd -m -s /bin/bash deploy",
        f"echo {shlex.quote('monitor:' + password)} | chpasswd",
        "install -d -o deploy -g deploy -m 700 /home/deploy/.ssh",
        write(public_key.strip() + "\n", "/home/deploy/.ssh/authorized_keys", "600", "deploy:deploy"),
        write(SUDOERS, "/etc/sudoers.d/deploy", "440"),
        write(SSHD_CONF, "/etc/ssh/sshd_config.d/lab.conf", "644")])


# A hidden router back to its baseline: the timers a program left (the parent of each `sleep` first, or it would go on
# with its next command), the slow login, the management interface, the configuration.
RESET_SCRIPT = f"""#!/bin/sh
for p in $(pgrep -x sleep); do
    parent=$(ps -o ppid= -p "$p" | tr -d ' ')
    [ "${{parent:-1}}" -gt 1 ] && [ "$parent" != "$PPID" ] && [ "$parent" != "$$" ] && kill -9 "$parent" 2>/dev/null
    kill -9 "$p" 2>/dev/null
done
rm -f /etc/ssh/sshrc
ip link set eth0 up
vtysh -c 'show version' >/dev/null 2>&1 || systemctl restart frr
{RELOAD} --reload {BASELINE} >/dev/null 2>&1
exit 0
"""


# ---------------------------------------------------------------------------
# what the grader's tool is told
# ---------------------------------------------------------------------------


def _without(site: Mapping, **changes) -> dict:
    return {**{key: value for key, value in site.items() if key != 'routers'}, **changes}


def make_plan(block: ipaddress.IPv4Network, asn: int, password: str, names: Sequence[str], secrets: Sequence[str],
              limits: Sequence[int]) -> dict:
    """The hidden routers and the runs of the grader's tool, as one JSON document.

    *names*: at least 26 different names, the first nine being the host names of the hidden routers (FRR 10.3 shows the
    name of its machine, whatever ``hostname`` its file holds); *secrets*: two BGP passwords and *limits*: two prefix
    limits, for the optional values of the inventory that ``render.py`` is given.  The keys ``readers``, ``changed`` and
    ``rolled`` (three routers each) are the hidden routers, in the order of their machines; the others are the
    programs."""
    names = list(names)
    if len(set(names)) < 26:
        raise ValueError("26 different names are needed")
    nets = list(block.subnets(new_prefix=24))
    timing = {'keepalive': 1, 'connect': 1, 'settle': 7}
    r, c, o = names[:3], names[3:6], names[6:9]
    ghost_name, others, planned = names[9], names[10:21], names[21:25]

    def site_of(group, links, first, link):
        site = make_inventory(group, links, block, asn, first=first, link=link, **timing)
        return {**{k: v for k, v in site.items() if k != 'routers'}, 'hold': 4, 'confirm': 12,
                'monitor': {'user': 'monitor', 'password': password}, 'routers': site['routers']}

    def spare(number):                                   # a network that no router of the plan has
        return str(nets[100 + number])

    ghost = {'name': ghost_name, 'address': str(nets[0][GHOST]), 'asn': asn + 90, 'router_id': str(nets[1][GHOST]),
             'interfaces': {'eth1': {'address': f"{nets[2][GHOST]}/31", 'description': f"to {r[0]}"}},
             'neighbors': [{'address': str(nets[2][GHOST + 1]), 'asn': asn + 1, 'description': r[0]}],
             'networks': [f"{nets[1][GHOST]}/32"]}

    def baseline(site, sessions):
        return [{**router, 'sessions': count, 'baseline': render_router(router, site)}
                for router, count in zip(site['routers'], sessions)]

    # -- three routers in a triangle: the programs that read
    readers = site_of(r, [(r[0], r[1]), (r[0], r[2]), (r[1], r[2])], 1, 0)
    first, second, third = readers['routers']
    shut = {'router': r[1], 'neighbor': neighbor_of(second, r[0])['address']}
    absent, also = ({'address': str(nets[2][GHOST + i]), 'asn': asn + 88 + i, 'description': names[25]} for i in (3, 5))

    def only(router, *kept):
        return {**router, 'neighbors': [n for n in router['neighbors'] if n['description'] in kept]}

    by_hand = {r[1]: [f"ip route {spare(1)} blackhole"],
               r[2]: [f"router bgp {third['asn']}", "address-family ipv4 unicast",
                      f"no network {third['networks'][1]}"]}
    entries = [{**readers['routers'][index % 3], 'name': name} for index, name in enumerate(others)]
    plan = {
        'password': password, 'readers': baseline(readers, (2, 2, 2)),
        'neighbors': {
            'inventory': _without(readers, routers=[
                first, {**second, 'neighbors': [absent, *second['neighbors']]}, ghost,
                {**third, 'neighbors': [*third['neighbors'], also]}]),
            'clean': _without(readers, routers=[only(first, r[2]), only(second, r[2]), third]), 'shut': shut,
            'expected': sorted([f"{r[0]} {neighbor_of(first, r[1])['address']} down", f"{r[1]} {shut['neighbor']} down",
                                f"{r[1]} {absent['address']} missing", f"{r[2]} {also['address']} missing",
                                f"{ghost_name} unreachable"])},
        'drift': {'inventory': _without(readers, routers=[first, second, ghost, third]), 'by_hand': by_hand,
                  'intended': {router['name']: render_router(router, readers, tidy=False)
                               for router in (*readers['routers'], ghost)},
                  'expected': {r[0]: 'ok', r[1]: 'drift', r[2]: 'drift', ghost_name: 'unreachable'}},
        'backup': {'inventory': readers, 'changed': r[2], 'marker': f"network {spare(2)}",
                   'lines': [f"router bgp {third['asn']}", "address-family ipv4 unicast", f"network {spare(2)}"],
                   'silent': _without(readers, routers=[first, {**second, 'address': ghost['address']}, third])},
        'survey': {'inventory': _without(readers, routers=[*entries[:5], ghost, *entries[5:]]), 'shut': shut,
                   'pause': 2, 'limit': 12, 'expected': [f"{entry['name']} {('1/2', '1/2', '2/2')[index % 3]}"
                                             for index, entry in enumerate(entries)]}}
    plan['survey']['expected'].insert(5, f"{ghost_name} unreachable")

    # -- a router and its two neighbours: a change on one router
    changed = site_of(c, [(c[0], c[1]), (c[0], c[2])], 11, 8)
    target, near, far = changed['routers']
    inventory = _without(changed, routers=[dict(target), dict(near), dict(far)])
    down = {**far, 'neighbors': [{**far['neighbors'][0], 'shutdown': True}]}
    plan['changed'] = baseline(_without(changed, routers=[target, near, down]), (1, 1, 0))
    moved = {**target, 'router_id': str(nets[1][200])}

    def file(router, network, **options):
        return render_router({**router, 'networks': [*router['networks'], network]}, changed, **options)

    wrong_as = asn + 95
    peer = neighbor_of(target, c[1])['address']
    good = {**moved, 'networks': [*moved['networks'], spare(3)]}
    lost = {**good, 'neighbors': [{**n, 'asn': wrong_as} if n['address'] == peer else n for n in good['neighbors']]}
    refused = file(good, spare(5)).replace(" !\n address-family",
                                           f" neighbor {nets[2][GHOST + 5]} timers 5 15\n !\n address-family")
    plan['change'] = {
        'inventory': inventory, 'router': c[0], 'peer': peer, 'order': ['good', 'same', 'lost', 'late', 'refused'],
        'unsaved': [f"ip route {nets[99][7]}/32 blackhole"],
        'files': {'good': render_router(good, changed), 'same': render_router(good, changed),
                  'lost': file(lost, spare(4)), 'refused': refused,
                  'late': render_router(good, changed, extra=[f"ip route {peer}/32 blackhole", "!"])},
        'marks': {'good': [f"bgp router-id {moved['router_id']}", f"network {spare(3)}"],
                  'same': [f"network {spare(3)}"],
                  'lost': [f"remote-as {wrong_as}", f"network {spare(4)}"], 'late': [f"ip route {peer}/32"],
                  'refused': [f"network {spare(5)}"]}}
    cut = file(down, spare(7)).replace(" description management\n", " description management\n shutdown\n")
    plan['confirmed'] = {
        'inventory': inventory, 'router': c[2], 'delay': changed['confirm'],
        'good': {'file': file(down, spare(6)), 'marks': [f"network {spare(6)}"]},
        'cut': {'file': cut, 'marks': [f"network {spare(7)}"]}}

    # -- three routers in a triangle: a change on each of them
    rolled = site_of(o, [(o[0], o[1]), (o[0], o[2]), (o[1], o[2])], 21, 16)
    release = {}
    for index, router in enumerate(rolled['routers']):
        release[router['name']] = {**router, 'router_id': str(nets[1][210 + index]),
                                   'networks': [*router['networks'], spare(10 + index)]}
    bad = {**release[o[1]], 'neighbors': [{**n, 'asn': wrong_as} if n['description'] == o[2] else n
                                          for n in release[o[1]]['neighbors']]}
    right = {name: render_router(router, rolled) for name, router in release.items()}
    plan['rolled'] = baseline(rolled, (2, 2, 2))
    plan['rollout'] = {
        'inventory': rolled, 'silent': _without(rolled, routers=[*rolled['routers'], ghost]),
        'good': {**right, ghost_name: render_router(ghost, rolled)},
        'wrong': {**right, o[1]: render_router(bad, rolled)},
        'marks': {name: f"network {spare(10 + index)}" for index, name in enumerate(o)}}

    # -- an inventory to turn into configurations
    full = site_of(planned, [(planned[0], planned[1]), (planned[1], planned[2]), (planned[1], planned[3])], 31, 24)
    full.update(keepalive=5, hold=17, connect=9)
    middle = router_of(full, planned[1])['neighbors']
    middle[0]['password'], middle[1]['prefix_limit'] = secrets[0], limits[0]
    middle[2].update(password=secrets[1], prefix_limit=limits[1])
    router_of(full, planned[0])['neighbors'][0]['password'] = secrets[0]
    broken = json.loads(json.dumps(full))
    del router_of(broken, planned[3])['neighbors'][0]['asn']
    plan['render'] = {'full': full, 'broken': broken}
    return json.loads(json.dumps(plan))


def plan_text(plan: Mapping) -> str:
    """The file the tool reads (:data:`PLAN_PATH`)."""
    return json.dumps(plan, separators=(',', ':')) + '\n'


# ---------------------------------------------------------------------------
# the commands of the grader
# ---------------------------------------------------------------------------

# the programs, the modules and the templates; not the inventories nor the configurations
PROGRAMS_CMD = (f"cd {DIRECTORY} && find . -maxdepth 3 -type f -size -64k "
                "\\( -name '*.py' -o -path './templates/*' \\) -print0 | sort -z | "
                "tar --null -T - --owner=0 --group=0 -czf - | base64 -w0 | "
                f"head -c {MAX_PROGRAMS + 1}")
PROBE_CMD = f"python3 {PROBE_PATH} {PLAN_PATH}"


def programs_archive(out: Optional[str]) -> str:
    """The output of :data:`PROGRAMS_CMD` when it can be given to a command: base64, not too long; else ``""``."""
    text = (out or "").strip()
    return text if 0 < len(text) <= MAX_PROGRAMS and re.fullmatch(r'[A-Za-z0-9+/]+=*', text) else ""


def install_programs_cmd(archive: str) -> str:
    """The command that puts the programs on the hidden control machine, in place of those of the last evaluation."""
    if not programs_archive(archive):
        raise ValueError("not the archive of the programs")
    return (f"rm -rf {STUDENT} && mkdir -m 700 {STUDENT} && echo {archive} | base64 -d | "
            f"tar -xzf - -C {STUDENT} --no-same-owner")


# waits until every BGP session of a router is up (25 s at most), then until they are some seconds old
SESSIONS_UP_CMD = ("i=0; while [ $i -lt 50 ] && vtysh -c 'show bgp ipv4 unicast summary json' | "
                   "grep -Eq '\"state\":\"(Idle|Active|Connect|OpenSent|OpenConfirm)'; do sleep 0.5; "
                   "i=$((i+1)); done; sleep 8")
RELOAD_TEST_CMD = f"{RELOAD} --test /etc/frr/frr.conf 2>/dev/null"


def reload_is_empty(out: Optional[str], code: int) -> bool:
    """Whether ``frr-reload.py --test`` (:data:`RELOAD_TEST_CMD`) found nothing to change."""
    return code == 0 and not (out or "").strip()


def session_and_route_cmd(peer: str, prefix: str) -> str:
    """One JSON list: the neighbour *peer* and the paths of *prefix* on a router."""
    return (f"printf '['; vtysh -c {shlex.quote(f'show bgp neighbors {peer} json')}; printf ','; "
            f"vtysh -c {shlex.quote(f'show bgp ipv4 unicast {prefix} json')}; printf ']'")


def note_kept_cmd(peers: Sequence[str], prefix: str, age: int, path: str) -> str:
    """For a save, on the router that announces *prefix*: writes *path* when it was added more than *age* seconds after
    the sessions with *peers* were established (what :func:`announced_since` tells on the other side)."""
    code = f"""import json, subprocess
def show(words):
    return json.loads(subprocess.run(['vtysh', '-c', words + ' json'], capture_output=True, text=True).stdout)
added = max(path['lastUpdate']['epoch'] for path in show('show bgp ipv4 unicast {prefix}')['paths'])
up = [show('show bgp neighbors ' + peer)[peer]['bgpTimerUpEstablishedEpoch'] for peer in {list(peers)}]
if added - max(up) > {age}:
    open('{path}', 'w').close()
"""
    return f"rm -f {path}; python3 -c {shlex.quote(code)} 2>/dev/null"


def announced_since(out: Optional[str], peer: str) -> Optional[int]:
    """How many seconds the session with *peer* had been up when it announced the prefix
    (:func:`session_and_route_cmd`); None when it announces nothing or the session is down.  About 0 to 3 for a prefix
    received when the session opened, whatever the reason it was opened again for."""
    try:
        neighbor, prefix = json.loads(out or "")
        up = neighbor[peer]['bgpTimerUpEstablishedEpoch']
        return max(path['lastUpdate']['epoch'] - up for path in prefix['paths'] if path['peer']['peerId'] == peer)
    except (ValueError, KeyError, TypeError):
        return None


# ---------------------------------------------------------------------------
# the document of the grader's tool
# ---------------------------------------------------------------------------


def parse_probe(out: Optional[str]) -> dict:
    """The document the tool printed (``{}`` for anything else)."""
    for found in re.finditer(r'^\{', out or "", re.M):
        try:
            document, _ = json.JSONDecoder().raw_decode((out or "")[found.start():])
        except ValueError:
            continue
        return document if isinstance(document, dict) else {}
    return {}


def at(document, *path, default=None):
    """The value at *path* in nested objects, *default* when a step is missing."""
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return default
        document = document[key]
    return document


def words(line: str) -> List[str]:
    """The words of a line, without the punctuation around them, in small letters."""
    return [word for word in (raw.strip(':,;.').lower() for raw in line.split()) if word]


class Report:
    """What the facts of the tool say of each program.  Every method answers False when a fact is missing."""

    def __init__(self, document: Mapping, plan: Mapping):
        self.document, self.plan = document if isinstance(document, dict) else {}, plan

    # -- reading a run

    def _out(self, *path) -> List[List[str]]:
        """The lines a program printed, as lists of words."""
        return [w for w in (words(line) for line in (at(self.document, *path, 'out') or "").splitlines()) if w]

    def _status(self, *path):
        return at(self.document, *path, 'status', default='absent')

    def _results(self, *path) -> List[Tuple[str, str]]:
        """``(router, word)`` for each line that says something of a router of the plan, in the order printed."""
        known = {'ok', 'drift', 'fixed', 'unreachable', 'unchanged', 'changed', 'restored', 'saved'}
        return [(w[0], w[1]) for w in self._out(*path) if len(w) >= 2 and w[1] in known]

    def _failed(self, *path) -> bool:
        """The program ended by itself with a status that says something went wrong."""
        status = self._status(*path)
        return isinstance(status, int) and status > 0

    def _order(self, program: str) -> List[str]:
        """The routers of the inventory given to a program, in its order."""
        return [router['name'] for router in at(self.plan, program, 'inventory', 'routers', default=[])]

    def _dealt_with(self, program: str, silent: str, printed: Iterable[str]) -> List[str]:
        """The routers a program can be judged on: those before the silent one, and those after it of which it said
        something (a program that the silent router stops loses the element for that, and no other)."""
        names = self._order(program)
        place = names.index(silent) if silent in names else len(names)
        return [*names[:place], *(name for name in names[place + 1:] if name in set(printed))]

    # -- neighbors.py

    def _neighbors(self) -> Tuple[set, set]:
        printed = {' '.join(w[:3]) for w in self._out('neighbors', 'faults')
                   if w[-1] in ('down', 'missing', 'unreachable')}
        return printed, set(at(self.plan, 'neighbors', 'expected', default=[]))

    def _neighbors_said(self, word: str) -> Tuple[set, set]:
        """The lines printed and expected that end with *word*, on the routers the program dealt with."""
        printed, expected = self._neighbors()
        silent = ''.join(line.split()[0] for line in expected if line.endswith(' unreachable'))
        there = [silent, *self._dealt_with('neighbors', silent, (line.split()[0] for line in printed))]
        return ({line for line in printed if line.endswith(word)},
                {line for line in expected if line.endswith(word) and line.split()[0] in there})

    def neighbors_down(self) -> bool:
        """No session is called down that is up; a missing neighbour called down costs the other element."""
        printed, expected = self._neighbors_said(' down')
        missing = {line.replace(' missing', ' down') for line in self._neighbors()[1] if line.endswith(' missing')}
        return bool(expected) and printed - missing == expected

    def neighbors_missing(self) -> bool:
        printed, expected = self._neighbors_said(' missing')
        return bool(expected) and printed == expected

    def neighbors_unreachable(self) -> bool:
        """The silent router is told, and the program went on with the one after it."""
        printed, expected = self._neighbors_said(' unreachable')
        return (bool(expected) and printed == expected
                and any(line.split()[0] == self._order('neighbors')[-1] for line in self._neighbors()[0]))

    def neighbors_status(self) -> bool:
        """Status 1 with faults; nothing printed and status 0 without."""
        printed, expected = self._neighbors()
        return (bool(printed & expected) and self._status('neighbors', 'faults') == 1
                and self._status('neighbors', 'clean') == 0 and not self._out('neighbors', 'clean'))

    # -- render.py

    def _rendered(self) -> Dict[str, Dict[str, bool]]:
        site = at(self.plan, 'render', 'full', default={'routers': []})
        files = at(self.document, 'render', 'full', 'files', default={})
        return {router['name']: check_configuration(files.get(f"{router['name']}.conf", ""), router, site)
                for router in site['routers']}

    def render_files(self) -> bool:
        """One configuration per router, right by its meaning and accepted by vtysh."""
        checks = self._rendered()
        syntax = at(self.document, 'render', 'full', 'syntax', default={})
        return bool(checks) and all(check['base'] for check in checks.values()) \
            and all(syntax.get(f"{name}.conf") == 0 for name in checks)

    def render_options(self) -> bool:
        checks = self._rendered()
        return bool(checks) and all(check['options'] for check in checks.values())

    def render_refused(self) -> bool:
        """No file at all for an inventory where a value is missing, and a status that says so."""
        return (bool(at(self.document, 'render', 'full', 'files')) and self._failed('render', 'broken', 'run')
                and at(self.document, 'render', 'broken', 'files') == {})

    # -- change.py

    def _change(self, name: str, word: str) -> bool:
        return (at(self.plan, 'change', 'router', default=''), word) in self._results('change', name, 'run')[-1:]

    def _marks(self, name: str, where: str = 'running'):
        return at(self.document, 'change', name, where)

    def _tried(self) -> bool:
        """The program changed the router with the first file (its session was reset, or the new lines are there)."""
        return bool(self._marks('good') or at(self.document, 'change', 'good', 'events'))

    def change_kept(self) -> bool:
        """A right change, whose sessions come back after two seconds, is kept, and written in the file."""
        wanted = at(self.plan, 'change', 'marks', 'good')
        return (self._change('good', 'changed') and self._status('change', 'good', 'run') == 0
                and self._marks('good') == wanted and self._marks('good', 'saved') == wanted)

    def change_unchanged(self) -> bool:
        return (self._tried() and self._change('same', 'unchanged') and self._status('change', 'same', 'run') == 0
                and at(self.document, 'change', 'same', 'as_before') is True
                and at(self.document, 'change', 'same', 'events') == [])

    def _restored(self, name: str) -> bool:
        return (self._tried() and self._change(name, 'restored') and self._status('change', name, 'run') == 1
                and at(self.document, 'change', name, 'as_before') is True and self._marks(name, 'saved') == [])

    def change_lost(self) -> bool:
        """The neighbour lost at once: the session went down, then everything is as before."""
        return self._restored('lost') and any(event[2] == 'Down' for event in
                                              at(self.document, 'change', 'lost', 'events', default=[]))

    def change_late(self) -> bool:
        """The neighbour lost some seconds after the change."""
        return self._restored('late') and any(event[2] == 'Down' for event in
                                              at(self.document, 'change', 'late', 'events', default=[]))

    def change_refused(self) -> bool:
        """A line refused by a daemon while the others are applied."""
        return self._restored('refused')

    # -- drift.py

    def _drift(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        return dict(self._results('drift', 'look')), at(self.plan, 'drift', 'expected', default={})

    def _drifted(self, run: str) -> List[str]:
        """The routers changed by hand, among those the program dealt with."""
        expected = at(self.plan, 'drift', 'expected', default={})
        silent = ''.join(name for name, word in expected.items() if word == 'unreachable')
        there = self._dealt_with('drift', silent, (name for name, _ in self._results('drift', run)))
        return [name for name in there if expected[name] == 'drift']

    def drift_found(self) -> bool:
        """The routers changed by hand are told, and nothing was touched."""
        printed, _ = self._drift()
        alone, drifted = at(self.document, 'drift', 'left_alone', default={}), self._drifted('look')
        return (bool(drifted) and all(printed.get(name) == 'drift' for name in drifted)
                and self._failed('drift', 'look') and bool(alone) and all(alone.values()))

    def drift_no_false_alarm(self) -> bool:
        printed, expected = self._drift()
        return (bool({'drift', 'fixed'} & set(printed.values()))
                and all(printed.get(name) == word for name, word in expected.items() if word == 'ok'))

    def drift_goes_on(self) -> bool:
        """The silent router is told, and those after it are looked at."""
        printed, expected = self._drift()
        silent = [name for name, word in expected.items() if word == 'unreachable']
        after = self._order('drift')[self._order('drift').index(silent[0]) + 1:] if silent else []
        return bool(silent) and printed.get(silent[0]) == 'unreachable' and all(name in printed for name in after)

    def drift_fixed(self) -> bool:
        fixed, drifted = dict(self._results('drift', 'fix')), self._drifted('fix')
        return bool(drifted) and all(
            fixed.get(name) == 'fixed' and at(self.document, 'drift', 'differences', name) == [] for name in drifted)

    # -- rollout.py

    def _rolled(self) -> List[str]:
        return [router['name'] for router in at(self.plan, 'rolled', default=[])]

    def _router(self, run: str, name: str, fact: str):
        return at(self.document, 'rollout', run, 'routers', name, fact)

    def _one_at_a_time(self) -> bool:
        """The second router was changed once the sessions of the first one were back: its own log has the session with
        the first one up again before the session with the third one goes down for the first time."""
        names = self._rolled()
        if len(names) != 3:
            return False
        second = at(self.plan, 'rolled')[1]
        before, after = (neighbor_of(second, names[i])['address'] for i in (0, 2))
        events = self._router('wrong', names[1], 'events') or []
        back = [time for time, peer, state in events if peer == before and state == 'Up']
        changed = [time for time, peer, state in events if peer == after and state == 'Down']
        return bool(back and changed) and back[0] < changed[0]

    def rollout_checked(self) -> bool:
        """Nothing is changed when a router of the inventory does not answer, and the program does change routers when
        they all do (what became of these changes is for the other elements)."""
        names = self._rolled()
        return (bool(names) and all(self._router('silent', name, 'as_before') is True for name in names)
                and self._failed('rollout', 'silent', 'run')
                and any(self._router(run, name, 'new') is True or self._router(run, name, 'events')
                        for run in ('wrong', 'again') for name in names))

    def _second_tried(self) -> bool:
        """The program got to the router whose file loses a neighbour: its session with that neighbour went down."""
        names = self._rolled()
        lost = neighbor_of(at(self.plan, 'rolled')[1], names[2])['address'] if len(names) == 3 else ''
        return any(peer == lost and state == 'Down' for _, peer, state in
                   self._router('wrong', names[1], 'events') or []) if lost else False

    def rollout_in_order(self) -> bool:
        names = self._rolled()
        return (len(names) == 3 and self._router('wrong', names[0], 'new') is True
                and self._results('rollout', 'wrong', 'run')[:1] == [(names[0], 'changed')] and self._one_at_a_time())

    def rollout_put_back(self) -> bool:
        """The router whose file loses a neighbour was tried, and is as before."""
        names = self._rolled()
        return (self._second_tried() and self._router('wrong', names[1], 'as_before') is True
                and (names[1], 'restored') in self._results('rollout', 'wrong', 'run'))

    def rollout_stopped(self) -> bool:
        """The router after the failure was not touched, and the status says that the change is not finished."""
        names = self._rolled()
        return (self._second_tried() and self._router('wrong', names[0], 'new') is True
                and self._router('wrong', names[2], 'as_before') is True
                and self._status('rollout', 'wrong', 'run') == 1)

    def rollout_resumed(self) -> bool:
        """Run again with the corrected file: what was done is left alone, the rest is done."""
        names = self._rolled()
        # a program that had gone on after the failure has less to do now
        left = [(name, 'unchanged' if self._router('wrong', name, 'new') else 'changed') for name in names]
        return (len(names) == 3 and all(self._router('again', name, 'new') is True for name in names)
                and left[:2] == [(names[0], 'unchanged'), (names[1], 'changed')]
                and self._results('rollout', 'again', 'run') == left and self._status('rollout', 'again', 'run') == 0)

    # -- the bonuses

    def _backup(self, run: str, fact: str):
        return at(self.document, 'backup', f'after_{run}', fact)

    def backup_saved(self) -> bool:
        names = [router['name'] for router in at(self.plan, 'readers', default=[])]
        complete = self._backup('first', 'complete') or {}
        return (bool(names) and self._backup('first', 'commits') == 1 and all(complete.get(name) for name in names)
                and self._status('backup', 'first') == 0)

    def backup_quiet(self) -> bool:
        """No commit when nothing changed."""
        return self.backup_saved() and self._backup('second', 'commits') == 1 and self._status('backup', 'second') == 0

    def backup_change(self) -> bool:
        """One commit for the router that changed; the file of the silent one is still there."""
        changed = at(self.plan, 'backup', 'changed')
        complete = self._backup('third', 'complete') or {}
        return (self.backup_saved() and self._backup('third', 'commits') == (self._backup('second', 'commits') or 0) + 1
                and self._backup('third', 'last') == [f"{changed}.conf"]
                and self._backup('third', 'marked') == [changed]
                and all(complete.values()) and self._failed('backup', 'third'))

    def confirmed_kept(self) -> bool:
        """The change is still there once the delay has passed."""
        return (at(self.document, 'confirmed', 'good', 'running') == at(self.plan, 'confirmed', 'good', 'marks')
                and self._status('confirmed', 'good', 'run') == 0
                and [word for _, word in self._results('confirmed', 'good', 'run')][-1:] == ['changed'])

    def confirmed_back(self) -> bool:
        """The router was cut off, the program said so, and the router is back by itself, as before."""
        return (at(self.document, 'confirmed', 'cut', 'cut_off') is True
                and at(self.document, 'confirmed', 'cut', 'answers') is True
                and at(self.document, 'confirmed', 'cut', 'as_before') is True
                and self._failed('confirmed', 'cut', 'run'))

    def survey_lines(self) -> bool:
        """One line per router, in the order of the inventory."""
        printed, expected = self._survey()
        return bool(expected) and printed == expected

    def _survey(self) -> Tuple[List[str], List[str]]:
        expected = at(self.plan, 'survey', 'expected', default=[])
        names = {line.split()[0] for line in expected}
        return [' '.join(w[:2]) for w in self._out('survey', 'run') if w[0] in names], expected

    def survey_in_time(self) -> bool:
        """Every router was read, whatever the order of the lines, within the limit."""
        (printed, expected), seconds = self._survey(), at(self.document, 'survey', 'run', 'seconds')
        return (bool(expected) and sorted(printed) == sorted(expected) and seconds is not None
                and seconds <= at(self.plan, 'survey', 'limit'))
