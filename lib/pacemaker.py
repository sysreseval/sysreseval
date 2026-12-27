"""Pacemaker and Corosync, for a lab: the files and commands of its states, and what its grading reads.

**Writing.** ``render_corosync_conf`` writes ``corosync.conf`` as ``pcs`` does, ``render_cib`` a first CIB (the
configuration of Pacemaker, one XML file) from ``primitive``, ``group``, ``clone``, ``location``, ``colocation`` and
``order``: a given cluster is ready a few seconds after its machines, without one ``pcs`` command.

**Reading.** ``cluster_probe.py``, copied to the nodes, prints one JSON document (what the cluster is, and what it
would do if a node left); ``Cluster`` reads it. ``Config`` answers the questions of a grader whatever the way the
student wrote the configuration: ``together`` is true for a group as for a mandatory colocation, ``ordered`` for a
group as for an order, ``effective_meta`` follows the resource, its group, its clone and the defaults.

**Power.** ``install_power_agent`` and ``install_bmc`` put in place the simulated power of ``redfish_bmc.py``.
"""
import json
import re
import xml.etree.ElementTree as ElementTree
from collections import namedtuple
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Optional, Sequence
from xml.sax.saxutils import quoteattr

from SRE.lib_sre import NetScheme0
import redfish_bmc

COROSYNC_CONF = "/etc/corosync/corosync.conf"
CIB_FILE = "/var/lib/pacemaker/cib/cib.xml"
PACEMAKER_LOG = "/var/log/pacemaker/pacemaker.log"
PROBE_PATH = "/usr/local/sbin/cluster-probe"
POWER_AGENT_PATH = "/usr/local/sbin/power-agent"
POWER_AGENT_UNIT = "/etc/systemd/system/power-agent.service"
BMC_PATH = "/usr/local/sbin/redfish-bmc"
QNETD_DB = "/etc/corosync/qnetd/nssdb"
CLUSTER_UNITS = ("corosync", "pacemaker")
INFINITY = 1000000
# a cluster of two or three nodes that starts from nothing waits this long for the others before it elects a leader
# (20 s by default)
FAST_ELECTION = {"dc-deadtime": "2s"}


# ---------------------------------------------------------------------------
# corosync.conf
# ---------------------------------------------------------------------------

def _options(options: Mapping, indent: int) -> list[str]:
    return [f"{' ' * indent}{name}: {value}" for name, value in options.items()]


def render_corosync_conf(cluster: str, nodes: Sequence[tuple[str, Sequence]], *, transport: str = "udpu",
                         totem: Optional[Mapping] = None, interface: Optional[Mapping] = None,
                         quorum: Optional[Mapping] = None) -> str:
    """``corosync.conf`` with the layout of ``pcs``; *nodes*: ``(name, addresses)``, one address per link."""
    lines = ["totem {", "    version: 2", f"    cluster_name: {cluster}", f"    transport: {transport}"]
    lines += _options(totem or {}, 4)
    if interface:
        lines += ["", "    interface {"] + _options(interface, 8) + ["    }"]
    lines += ["}", "", "nodelist {"]
    for number, (name, addresses) in enumerate(nodes, 1):
        lines += ["    node {"]
        lines += [f"        ring{link}_addr: {address}" for link, address in enumerate(addresses)]
        lines += [f"        name: {name}", f"        nodeid: {number}", "    }"]
        if number < len(nodes):
            lines.append("")
    lines += ["}", "", "quorum {", "    provider: corosync_votequorum"] + _options(quorum or {}, 4)
    lines += ["}", "", "logging {", "    to_logfile: yes", "    logfile: /var/log/corosync/corosync.log",
              "    to_syslog: yes", "    timestamp: on", "}"]
    return "\n".join(lines) + "\n"


@dataclass
class Section:
    """A section of ``corosync.conf``: its options (the last value wins) and its sections, in order."""
    name: str = ""
    options: dict = field(default_factory=dict)
    sections: list = field(default_factory=list)

    def all(self, name: str) -> list["Section"]:
        return [section for section in self.sections if section.name == name]

    def first(self, name: str) -> "Section":
        found = self.all(name)
        return found[0] if found else Section(name)


def parse_corosync_conf(text: Optional[str]) -> Section:
    root = Section()
    stack = [root]
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("{"):
            section = Section(line[:-1].strip())
            stack[-1].sections.append(section)
            stack.append(section)
        elif line == "}":
            if len(stack) > 1:
                stack.pop()
        else:
            name, colon, value = line.partition(":")
            if colon:
                stack[-1].options[name.strip()] = value.strip()
    return root


def conf_nodes(conf: Section) -> dict[str, list[str]]:
    """``{node: [address of link 0, address of link 1...]}`` of a ``corosync.conf``."""
    found = {}
    for node in conf.first("nodelist").all("node"):
        links = sorted((int(match[1]), value) for match, value in
                       ((re.fullmatch(r"ring(\d+)_addr", name), value) for name, value in node.options.items())
                       if match)
        found[node.options.get("name") or (links[0][1] if links else "")] = [value for _link, value in links]
    return found


# ---------------------------------------------------------------------------
# a first CIB
# ---------------------------------------------------------------------------

def _pairs(tag: str, set_id: str, values: Mapping) -> str:
    if not values:
        return ""
    inside = "".join(f"<nvpair id={quoteattr(f'{set_id}-{name}')} name={quoteattr(name)} value={quoteattr(str(value))}/>"
                     for name, value in values.items())
    return f"<{tag} id={quoteattr(set_id)}>{inside}</{tag}>"


def primitive(name: str, agent: str, params: Optional[Mapping] = None, *, monitor: Optional[str] = "10s",
              start: str = "30s", stop: str = "30s", meta: Optional[Mapping] = None) -> str:
    """A resource: *agent* is ``ocf:heartbeat:IPaddr2`` or ``systemd:nginx``."""
    parts = agent.split(":")
    provider = f" provider={quoteattr(parts[1])}" if len(parts) == 3 else ""
    operations = [("monitor", monitor, "30s")] if monitor else []
    operations += [("start", "0s", start), ("stop", "0s", stop)]
    inside = _pairs("instance_attributes", f"{name}-instance_attributes", params or {})
    inside += _pairs("meta_attributes", f"{name}-meta_attributes", meta or {})
    inside += "<operations>" + "".join(
        f'<op id={quoteattr(f"{name}-{operation}-interval-{interval}")} name="{operation}" interval="{interval}" '
        f'timeout="{timeout}"/>' for operation, interval, timeout in operations) + "</operations>"
    return f"<primitive id={quoteattr(name)} class={quoteattr(parts[0])}{provider} type={quoteattr(parts[-1])}>{inside}</primitive>"


def group(name: str, *members: str, meta: Optional[Mapping] = None) -> str:
    return f"<group id={quoteattr(name)}>{_pairs('meta_attributes', f'{name}-meta_attributes', meta or {})}{''.join(members)}</group>"


def clone(name: str, member: str, meta: Optional[Mapping] = None) -> str:
    return f"<clone id={quoteattr(name)}>{_pairs('meta_attributes', f'{name}-meta_attributes', meta or {})}{member}</clone>"


def _score(value) -> str:
    return {INFINITY: "INFINITY", -INFINITY: "-INFINITY"}.get(value, str(value))


def location(resource: str, node: str, score, name: str = "") -> str:
    name = name or f"location-{resource}-{node}-{_score(score)}"
    return f'<rsc_location id={quoteattr(name)} rsc={quoteattr(resource)} node={quoteattr(node)} score="{_score(score)}"/>'


def ban(resource: str, node: str) -> str:
    """What ``pcs resource ban`` (or ``crm_resource --ban``) leaves in the configuration."""
    return (f'<rsc_location id={quoteattr(f"cli-ban-{resource}-on-{node}")} rsc={quoteattr(resource)} role="Started" '
            f'node={quoteattr(node)} score="-INFINITY"/>')


def colocation(resource: str, other: str, score=INFINITY) -> str:
    name = f"colocation-{resource}-{other}-{_score(score)}"
    return f'<rsc_colocation id={quoteattr(name)} rsc={quoteattr(resource)} with-rsc={quoteattr(other)} score="{_score(score)}"/>'


def order(first: str, then: str) -> str:
    return (f'<rsc_order id={quoteattr(f"order-{first}-{then}-mandatory")} first={quoteattr(first)} '
            f'then={quoteattr(then)} kind="Mandatory"/>')


def render_cib(properties: Mapping, resources: Iterable[str] = (), constraints: Iterable[str] = (),
               defaults: Optional[Mapping] = None) -> str:
    """The file ``cib.xml`` a cluster finds at its first start. It has no signature: Pacemaker makes one."""
    text = ('<cib crm_feature_set="3.20.0" validate-with="pacemaker-4.0" epoch="1" num_updates="0" admin_epoch="0">'
            "<configuration><crm_config>" + _pairs("cluster_property_set", "cib-bootstrap-options", properties)
            + "</crm_config><nodes/><resources>" + "".join(resources) + "</resources><constraints>"
            + "".join(constraints) + "</constraints>")
    if defaults:
        text += "<rsc_defaults>" + _pairs("meta_attributes", "rsc_defaults-meta_attributes", defaults) + "</rsc_defaults>"
    root = ElementTree.fromstring(text + "</configuration><status/></cib>")
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="unicode") + "\n"


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------

def clean_cluster_cmd() -> str:
    """Stop the cluster of a machine and forget its state and its configuration."""
    return ("systemctl stop pacemaker corosync 2>/dev/null; "
            f"rm -rf /var/lib/pacemaker/cib/* /var/lib/corosync/* {COROSYNC_CONF}; true")


def write_cluster(net_scheme: NetScheme0, machine: str, conf: str, cib: Optional[str] = None, step: int = 1) -> None:
    """The files of a given node; the cluster starts with :func:`start_cluster_cmd`."""
    net_scheme.file(machine, COROSYNC_CONF, conf, step=step)
    if cib is not None:
        net_scheme.file(machine, CIB_FILE, cib, owner="hacluster:haclient", permissions=0o600, step=step)


def start_cluster_cmd() -> str:
    return "systemctl enable corosync pacemaker >/dev/null 2>&1; systemctl start corosync pacemaker"


def wait_nodes_cmd(nodes: Sequence[str], timeout: int = 60) -> str:
    """Wait until every node of *nodes* is a member and the cluster has a leader."""
    online = " ".join(sorted(nodes))
    return (f"timeout {timeout} sh -c 'until crm_mon -1 2>/dev/null | grep -qF \"Online: [ {online} ]\"; "
            "do sleep 0.5; done'")


def wait_settled_cmd(timeout: int = 60) -> str:
    """Wait until the cluster has nothing left to do."""
    return f"crm_resource --wait --timeout={timeout}s >/dev/null 2>&1; true"


def install_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    script = Path(__file__).with_name("cluster_probe.py").read_text()
    net_scheme.file(machine, PROBE_PATH, script, permissions=0o755, step=step)


def probe_cmd(scenarios: Optional[Mapping[str, str]] = None) -> str:
    """The command of the probe; a scenario is a text such as ``-w1,+w1`` (see ``cluster_probe.py``)."""
    asked = "".join(f" '{name}={steps}'" for name, steps in (scenarios or {}).items())
    return f"{PROBE_PATH}{asked} 2>/dev/null"


def _power_script() -> str:
    return Path(redfish_bmc.__file__).read_text()


def install_power_agent(net_scheme: NetScheme0, machine: str, key: str, listen: str = "127.0.0.1",
                        keep: Sequence[str] = (), step: int = 1) -> None:
    """The power of a node (``power-cut``, ``power-back``); *listen* and *keep*: the address the BMC reaches and its
    interface, which a power cut leaves alone."""
    net_scheme.file(machine, POWER_AGENT_PATH, _power_script(), permissions=0o755, step=step)
    net_scheme.file(machine, redfish_bmc.AGENT_CONFIG,
                    json.dumps({"listen": listen, "agent_key": key, "keep": list(keep)}) + "\n", permissions=0o600,
                    step=step)
    net_scheme.file(machine, POWER_AGENT_UNIT, "[Unit]\nDescription=The power of this machine\n\n[Service]\n"
                    f"ExecStart={POWER_AGENT_PATH} agent\nRestart=on-failure\n", step=step)
    for name in ("power-cut", "power-back"):
        net_scheme.cmd(machine, f"ln -sf {POWER_AGENT_PATH} /usr/local/sbin/{name}", step=step)
    net_scheme.cmd(machine, "systemctl daemon-reload; systemctl start power-agent", step=step)


def install_bmc(net_scheme: NetScheme0, machine: str, username: str, password: str, key: str,
                nodes: Mapping[str, str], step: int = 1) -> None:
    """The power controller of *nodes* (``{node: address of its agent}``), on a machine without systemd."""
    crt, private = "/etc/redfish-bmc.crt", "/etc/redfish-bmc.key"
    net_scheme.file(machine, BMC_PATH, _power_script(), permissions=0o755, step=step)
    net_scheme.file(machine, redfish_bmc.SERVER_CONFIG, json.dumps(
        {"username": username, "password": password, "agent_key": key, "cert": crt, "key": private,
         "nodes": dict(nodes)}, indent=1) + "\n", permissions=0o600, step=step)
    net_scheme.cmd(machine, f"openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN={machine} "
                            f"-keyout {private} -out {crt} 2>/dev/null", step=step)
    net_scheme.cmd(machine, f"setsid {BMC_PATH} serve >/dev/null 2>&1 < /dev/null &", step=step)


def qnetd_keys_cmd() -> str:
    """Make the certificates of the server of a quorum device, which its account must be able to read (the ones that
    ``pcs qdevice setup`` makes on Debian are not)."""
    return (f"rm -rf {QNETD_DB}; corosync-qnetd-certutil -i -G >/dev/null 2>&1; "
            f"chown -R root:coroqnetd {QNETD_DB}")


# ---------------------------------------------------------------------------
# reading the configuration
# ---------------------------------------------------------------------------

def score(text: Optional[str], default: int = 0) -> int:
    """The value of a score: ``INFINITY`` is a million."""
    text = (text or "").strip()
    if text.lstrip("+-").upper() in ("INFINITY", "INF"):
        return -INFINITY if text.startswith("-") else INFINITY
    try:
        return max(-INFINITY, min(INFINITY, int(text)))
    except ValueError:
        return default


def seconds(text: Optional[str]) -> Optional[float]:
    """A duration of Pacemaker in seconds (``90``, ``90s``, ``2min``, ``500ms``, ``PT2M``), None when unreadable."""
    text = (text or "").strip()
    match = re.fullmatch(r"(\d+)\s*(us|usec|ms|msec|s|sec|m|min|h|hr)?", text)
    if match:
        return int(match[1]) * {"us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3, "m": 60, "min": 60, "h": 3600,
                                "hr": 3600}.get(match[2] or "s", 1)
    match = re.fullmatch(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?", text)
    if match and any(match.groups()):
        hours, minutes, rest = (int(part or 0) for part in match.groups())
        return hours * 3600 + minutes * 60 + rest
    return None


def is_true(text: Optional[str], default: bool = False) -> bool:
    if text is None or text == "":
        return default
    return text.strip().lower() in ("true", "on", "yes", "y", "1")


Primitive = namedtuple("Primitive", "id agent params meta operations")
Location = namedtuple("Location", "id resource node score")
Constraint = namedtuple("Constraint", "id first second score first_role second_role")


def _values(element, tag: str) -> dict:
    return {pair.get("name", ""): pair.get("value", "") for block in element.findall(tag)
            for pair in block.findall("nvpair")}


def _sets(element) -> list[tuple[bool, list[str], str]]:
    """The resource sets of a constraint: ``(sequential, resources, role or action)``."""
    return [(is_true(one.get("sequential"), True), [ref.get("id", "") for ref in one.findall("resource_ref")],
             one.get("role") or one.get("action") or "") for one in element.findall("resource_set")]


class Config:
    """The configuration section of a CIB."""

    def __init__(self, text: Optional[str]):
        self.primitives: dict[str, Primitive] = {}
        self.groups: dict[str, list[str]] = {}
        self.clones: dict[str, str] = {}
        self.properties: dict[str, str] = {}
        self.defaults: dict[str, str] = {}
        self.locations: list[Location] = []
        self.colocations: list[Constraint] = []
        self.orders: list[Constraint] = []
        self._meta: dict[str, dict] = {}
        self._parents: dict[str, str] = {}
        try:
            root = ElementTree.fromstring(text or "")
        except ElementTree.ParseError:
            self.ok = False
            return
        self.ok = True
        for block in root.iter("cluster_property_set"):
            for pair in block.findall("nvpair"):
                self.properties.setdefault(pair.get("name", ""), pair.get("value", ""))
        for block in root.iter("rsc_defaults"):
            self.defaults.update(_values(block, "meta_attributes"))
        for resources in root.iter("resources"):
            for element in resources:
                self._resource(element, None)
        for constraints in root.iter("constraints"):
            for element in constraints:
                self._constraint(element)

    def _resource(self, element, parent: Optional[str]) -> None:
        name = element.get("id", "")
        if element.tag not in ("primitive", "group", "clone"):
            return
        self._meta[name] = _values(element, "meta_attributes")
        if parent:
            self._parents[name] = parent
        if element.tag == "primitive":
            agent = ":".join(filter(None, (element.get("class"), element.get("provider"), element.get("type"))))
            operations = [dict(op.attrib) for op in element.iter("op")]
            self.primitives[name] = Primitive(name, agent, _values(element, "instance_attributes"), self._meta[name],
                                              operations)
        else:
            children = [child for child in element if child.tag in ("primitive", "group")]
            for child in children:
                self._resource(child, name)
            if element.tag == "group":
                self.groups[name] = [child.get("id", "") for child in children]
            elif children:
                self.clones[name] = children[0].get("id", "")

    def _constraint(self, element) -> None:
        name = element.get("id", "")
        if element.tag == "rsc_location":
            resources = [element.get("rsc")] if element.get("rsc") else [ref for _s, refs, _r in _sets(element) for ref in refs]
            places = [(element.get("node"), score(element.get("score")))] if element.get("node") else []
            for rule in element.findall("rule"):
                # a rule on the name of the node says the same thing in another way
                for expression in rule.findall("expression"):
                    if expression.get("attribute") == "#uname" and expression.get("operation") == "eq":
                        places.append((expression.get("value"), score(rule.get("score"))))
            self.locations += [Location(name, resource, node, value) for resource in resources for node, value in places]
        elif element.tag == "rsc_colocation":
            value = score(element.get("score"), INFINITY if element.get("score") is None else 0)
            if element.get("rsc"):
                self.colocations.append(Constraint(name, element.get("rsc"), element.get("with-rsc", ""), value,
                                                   element.get("rsc-role", ""), element.get("with-rsc-role", "")))
            self.colocations += [Constraint(name, second, first, value, second_role, first_role)
                                 for first, second, first_role, second_role in _chained(_sets(element))]
        elif element.tag == "rsc_order":
            kind = element.get("kind") or ("Mandatory" if score(element.get("score"), INFINITY) > 0 else "Optional")
            value = INFINITY if kind == "Mandatory" else 0
            if element.get("first"):
                action = element.get("first-action", "start")
                self.orders.append(Constraint(name, element.get("first"), element.get("then", ""), value, action,
                                              element.get("then-action") or action))
            self.orders += [Constraint(name, first, second, value, first_role or "start", second_role or "start")
                            for first, second, first_role, second_role in _chained(_sets(element))]

    # what a resource belongs to

    def names(self, resource: str) -> list[str]:
        """The resource and what holds it (its group, its clone): a constraint may name any of them."""
        found = [resource]
        while found[-1] in self._parents:
            found.append(self._parents[found[-1]])
        return found

    def find(self, agent: str, **params) -> Optional[Primitive]:
        """The first resource of this agent (``IPaddr2`` or a full name) with these parameters."""
        for one in self.primitives.values():
            if one.agent == agent or one.agent.rpartition(":")[2] == agent:
                if all(one.params.get(name) == str(value) for name, value in params.items()):
                    return one
        return None

    def effective_meta(self, resource: str, name: str, default: Optional[str] = None) -> Optional[str]:
        for holder in self.names(resource):
            if name in self._meta.get(holder, {}):
                return self._meta[holder][name]
        return self.defaults.get(name, default)

    def monitored(self, resource: str) -> bool:
        one = self.primitives.get(resource)
        return bool(one) and any(op.get("name") == "monitor" and seconds(op.get("interval")) for op in one.operations)

    # constraints

    def _same_group(self, first: str, second: str) -> Optional[list[str]]:
        for members in self.groups.values():
            if first in members and second in members:
                return members
        return None

    def together(self, first: str, second: str) -> bool:
        """The two resources always run on the same node: a group, or a colocation of score INFINITY."""
        if self._same_group(first, second):
            return True
        names, others = self.names(first), self.names(second)
        return any(one.score >= INFINITY and not one.first_role.startswith("Unpromoted")
                   and ((one.first in names and one.second in others) or (one.first in others and one.second in names))
                   for one in self.colocations)

    def with_promoted(self, resource: str, database: str) -> bool:
        """The resource runs where the *promoted* instance of the clone runs."""
        return any(one.score >= INFINITY and one.first in self.names(resource) and one.second in self.names(database)
                   and one.second_role in ("Promoted", "Master") for one in self.colocations)

    def ordered(self, first: str, then: str, action: str = "start") -> bool:
        """*then* waits for the *action* of *first*: a group in this order, or a mandatory order."""
        members = self._same_group(first, then)
        if members and action == "start":
            return members.index(first) < members.index(then)
        return any(one.score >= INFINITY and one.first in self.names(first) and one.second in self.names(then)
                   and one.first_role == action and one.second_role in ("start", "") for one in self.orders)

    def forbidden(self, resource: str, node: str) -> list[str]:
        """The names of the location rules that keep the resource off this node."""
        return [one.id for one in self.locations
                if one.resource in self.names(resource) and one.node == node and one.score <= -INFINITY]


def _chained(sets) -> list[tuple[str, str, str, str]]:
    """The pairs ``(before, after, role, role)`` that the resource sets of a constraint tie."""
    pairs = []
    for number, (sequential, names, role) in enumerate(sets):
        if sequential:
            pairs += [(names[i], names[j], role, role) for i in range(len(names)) for j in range(i + 1, len(names))]
        for _sequential, later, later_role in sets[number + 1:]:
            pairs += [(one, other, role, later_role) for one in names for other in later]
    return pairs


# ---------------------------------------------------------------------------
# reading the document of the probe
# ---------------------------------------------------------------------------

NodeState = namedtuple("NodeState", "online standby maintenance unclean leader")
ResourceState = namedtuple("ResourceState", "agent roles managed failed blocked")
Votes = namedtuple("Votes", "quorate expected total quorum flags device_votes")
Link = namedtuple("Link", "address connected")

NO_RESOURCE = ResourceState("", {}, True, False, False)


def _json_line(output: Optional[str]) -> dict:
    for line in reversed((output or "").splitlines()):
        if line.startswith("{"):
            try:
                found = json.loads(line)
            except ValueError:
                continue
            return found if isinstance(found, dict) else {}
    return {}


def parse_votes(text: Optional[str]) -> Votes:
    """The votes of ``corosync-quorumtool -s``."""
    values = dict(re.findall(r"^([A-Z][A-Za-z ]+):[ \t]+(.*?)[ \t]*$", text or "", re.M))

    def number(name):
        match = re.match(r"\d+", values.get(name, ""))
        return int(match[0]) if match else 0

    device = re.search(r"^\s*0\s+(\d+)\s+.*Qdevice", text or "", re.M)
    return Votes(values.get("Quorate") == "Yes", number("Expected votes"), number("Total votes"), number("Quorum"),
                 tuple(values.get("Flags", "").split()), int(device[1]) if device else 0)


def parse_links(text: Optional[str]) -> dict[int, Link]:
    """``{link: Link(own address, {node id})}`` of ``corosync-cfgtool -s``: the other nodes it reaches."""
    found: dict[int, Link] = {}
    current = None
    for line in (text or "").splitlines():
        match = re.match(r"LINK ID (\d+)", line.strip())
        if match:
            current = int(match[1])
            found[current] = Link("", set())
            continue
        if current is None:
            continue
        match = re.match(r"\s*addr\s*=\s*(\S+)", line)
        if match:
            found[current] = found[current]._replace(address=match[1])
        match = re.match(r"\s*nodeid:\s*(\d+):\s*(\S+)", line)
        if match and match[2] == "connected":
            found[current].connected.add(int(match[1]))
    return found


class Cluster:
    """What one node says of its cluster (a document of ``cluster_probe.py``)."""

    def __init__(self, output: Optional[str]):
        document = _json_line(output)

        def text(field: str) -> str:
            value = document.get(field)
            return value if isinstance(value, str) else ""

        self.host = text("host")
        self.config = Config(text("config"))
        self.votes = parse_votes(text("quorum"))
        self.links = parse_links(text("links"))
        self.cmap = document.get("cmap") if isinstance(document.get("cmap"), dict) else {}
        self.conf = parse_corosync_conf(text("conf"))
        self.sims = document.get("sims") if isinstance(document.get("sims"), dict) else {}
        self.nodes: dict[str, NodeState] = {}
        self.resources: dict[str, ResourceState] = {}
        self.failures: list[dict] = []
        try:
            root = ElementTree.fromstring(text("mon"))
        except ElementTree.ParseError:
            self.up = False
            return
        for node in root.findall("nodes/node"):
            self.nodes[node.get("name", "")] = NodeState(*(node.get(key) == "true" for key in (
                "online", "standby", "maintenance", "unclean", "is_dc")))
        for element in root.iter("resource"):
            name = element.get("id", "").partition(":")[0]
            old = self.resources.get(name)
            roles = old.roles if old else {}
            roles.setdefault(element.get("role", ""), []).extend(
                node.get("name", "") for node in element.findall("node"))
            self.resources[name] = ResourceState(
                element.get("resource_agent", ""), roles, element.get("managed") == "true",
                element.get("failed") == "true" or bool(old and old.failed),
                element.get("blocked") == "true" or bool(old and old.blocked))
        self.failures = [dict(one.attrib) for one in root.iter("failure")]
        self.up = bool(self.nodes)

    @property
    def online(self) -> set[str]:
        return {name for name, node in self.nodes.items() if node.online and not node.unclean}

    def resource(self, name: Optional[str]) -> ResourceState:
        return self.resources.get(name or "", NO_RESOURCE)

    def where(self, name: Optional[str], role: str = "Started") -> list[str]:
        """The nodes where the resource runs in this role."""
        return list(self.resource(name).roles.get(role, []))

    def sim(self, scenario: str, step: int, name: Optional[str], role: str = "Started") -> list[str]:
        """Where the resource would run after the *step*-th step (from 1) of a scenario."""
        steps = self.sims.get(scenario) or []
        if not 1 <= step <= len(steps) or not name:
            return []
        return list(steps[step - 1].get(name, {}).get(role, []))


def best_view(clusters: Iterable[Cluster]) -> Cluster:
    """Of the documents of the nodes of one cluster, the one to trust: with the majority, then with most members."""
    ranked = sorted(clusters, key=lambda one: (one.up, one.votes.quorate, len(one.online)), reverse=True)
    return ranked[0] if ranked else Cluster(None)


# ---------------------------------------------------------------------------
# fencing and the quorum device
# ---------------------------------------------------------------------------

Fencing = namedtuple("Fencing", "action target by client ok")


def fence_log_cmd() -> str:
    """The results of the fencing operations this node knows, from its log (it survives a restart of the cluster)."""
    return f"grep -hE 'Operation .* targeting .* by ' {PACEMAKER_LOG} 2>/dev/null | tail -n 40"


def parse_fence_log(text: Optional[str]) -> list[Fencing]:
    found = []
    for line in (text or "").splitlines():
        match = re.search(r"Operation '?(\w+)'? targeting (\S+) by (\S+) for ([^@\s]+)@(\S+?): (\w+)", line)
        if match:
            found.append(Fencing(match[1], match[2], match[3], match[4], match[6] == "OK"))
    return found


def bmc_log_cmd() -> str:
    return f"tail -n 200 {redfish_bmc.SERVER_LOG} 2>/dev/null"


def parse_bmc_log(text: Optional[str]) -> list[dict]:
    """The power changes the BMC accepted, oldest first."""
    found = []
    for line in (text or "").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("event") == "reset" and event.get("accepted") is True:
            found.append(event)
    return found


def parse_qnetd(text: Optional[str]) -> dict[str, dict]:
    """``{cluster: {"algorithm": ..., "nodes": {id: vote}}}`` of ``corosync-qnetd-tool -l``."""
    found: dict[str, dict] = {}
    cluster = node = None
    for line in (text or "").splitlines():
        match = re.match(r'Cluster "(.*)":', line)
        if match:
            cluster, node = found.setdefault(match[1], {"algorithm": "", "nodes": {}}), None
            continue
        if cluster is None:
            continue
        name, _, value = line.strip().partition(":")
        match = re.fullmatch(r"Node ID (\d+)", name)
        if match:
            node = int(match[1])
            cluster["nodes"][node] = ""
        elif name == "Algorithm":
            cluster["algorithm"] = value.strip()
        elif name == "Vote" and node is not None:
            cluster["nodes"][node] = value.strip()
    return found
