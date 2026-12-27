#!/usr/bin/env python3
"""What a cluster node knows, and what the cluster would do, in one JSON document (the grader's tool).

Copied to the nodes of a Pacemaker cluster (:func:`pacemaker.install_probe`) and run there by an evaluation:

    cluster-probe [name=step,step,...] ...

The document, on one line, holds the raw answers of the cluster, so that an archive can be graded again:

* ``mon``: ``crm_mon`` in XML (nodes, resources and where they run, failures);
* ``config``: the configuration section of the CIB;
* ``quorum``, ``links``, ``cmap``: what ``corosync-quorumtool``, ``corosync-cfgtool`` and the running configuration of
  Corosync say;
* ``conf``: the file ``corosync.conf`` of this node;
* ``sims``: for each scenario of the command line, the state of the resources after each of its steps.

A scenario is played by ``crm_simulate``, Pacemaker's own scheduler, on **a copy** of the CIB: nothing moves in the
real cluster. The failures counted so far are left out of the copy (a trial of the student would count twice). A step
is made of events that happen together:

* ``-w1`` the node leaves, ``+w1`` it comes back;
* ``!web@w1`` one failure of the resource on this node, ``!web@*`` on the node where it runs at this step;
* ``cold`` (alone in its step) every node has just started and nothing runs yet. Losing all the nodes and giving them
  back is not the same thing: the scheduler then still knows where each resource was, and leaves it there.

``loss=cold,-w1,+w1`` starts the cluster, loses the first node, then gives it back.

The file imports nothing but the standard library: it is copied as it is into the machines.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ElementTree

TIMEOUT = 10
CMAP_KEYS = ("totem.cluster_name", "totem.token", "totem.transport", "runtime.config.totem.token",
             "quorum.auto_tie_breaker", "quorum.two_node", "quorum.device.net.algorithm", "quorum.device.net.host",
             "quorum.device.votes")
EVENT = re.compile(r"([-+])([A-Za-z0-9_.]+(?:-[A-Za-z0-9_.]*[A-Za-z][A-Za-z0-9_.]*)*)|!([A-Za-z0-9_.-]+)@([A-Za-z0-9_.-]+|\*)")
COLD = "cold"
NOT_RUNNING = 7


def run(command, timeout=TIMEOUT, **environment) -> str:
    """The output of a command, empty when it fails to start or takes too long."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, errors="replace",
                              env={**os.environ, "LC_ALL": "C", **environment})
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout


def events(step: str) -> list:
    """``[("-", node) | ("+", node) | ("!", resource, node)]`` of one step, or ``[("cold",)]``; an unreadable step is
    an error."""
    if step == COLD:
        return [(COLD,)]
    found, position = [], 0
    while position < len(step):
        match = EVENT.match(step, position)
        if match is None:
            raise ValueError(f"unreadable step: {step}")
        found.append((match[1], match[2]) if match[1] else ("!", match[3], match[4]))
        position = match.end()
    return found


def placements(mon: str) -> dict:
    """``{resource: {"role": ..., "nodes": [...]}}`` of a ``crm_mon`` document (a clone: one entry per role)."""
    found = {}
    try:
        root = ElementTree.fromstring(mon)
    except ElementTree.ParseError:
        return found
    for resource in root.iter("resource"):
        name = resource.get("id", "").partition(":")[0]
        nodes = [node.get("name") for node in resource.findall("node")]
        role = resource.get("role", "")
        entry = found.setdefault(name, {})
        entry.setdefault(role, []).extend(nodes)
    return found


def monitor_interval(config: str, resource: str) -> int:
    """The interval, in milliseconds, of the recurring check of a resource (10 s when it has none)."""
    try:
        root = ElementTree.fromstring(config)
    except ElementTree.ParseError:
        return 10000
    for primitive in root.iter("primitive"):
        if primitive.get("id") != resource:
            continue
        for operation in primitive.iter("op"):
            milliseconds = duration_ms(operation.get("interval", "0"))
            if operation.get("name") == "monitor" and milliseconds:
                return milliseconds
    return 10000


def duration_ms(text: str) -> int:
    match = re.fullmatch(r"\s*(\d+)\s*(ms|msec|s|sec|m|min|h|hr)?\s*", text or "")
    if match is None:
        return 0
    return int(match[1]) * {"ms": 1, "msec": 1, "m": 60000, "min": 60000, "h": 3600000,
                            "hr": 3600000}.get(match[2] or "s", 1000)


def without_failures(cib: str) -> str:
    """The CIB without its counts of failures: a scenario starts from a cluster that forgot them."""
    try:
        root = ElementTree.fromstring(cib)
    except ElementTree.ParseError:
        return cib
    for attributes in root.iter("instance_attributes"):
        for pair in list(attributes):
            if pair.get("name", "").startswith(("fail-count-", "last-failure-")):
                attributes.remove(pair)
    return ElementTree.tostring(root, encoding="unicode")


def without_history(cib: str) -> str:
    """The CIB of a cluster whose nodes have just started: no resource has run anywhere yet."""
    try:
        root = ElementTree.fromstring(cib)
    except ElementTree.ParseError:
        return cib
    for resources in root.iter("lrm_resources"):
        for resource in list(resources):
            resources.remove(resource)
    return ElementTree.tostring(root, encoding="unicode")


def simulate(cib: str, config: str, steps: list, directory: str) -> list:
    """The placements after each step of a scenario."""
    states, before = [], os.path.join(directory, "0.xml")
    with open(before, "w", encoding="utf-8") as out:
        out.write(cib)
    now = placements(run(["crm_mon", "-1", "--output-as=xml"], CIB_file=before))
    for number, step in enumerate(steps, 1):
        after = os.path.join(directory, f"{number}.xml")
        command = ["crm_simulate", "-x", before, "-S", "-O", after]
        for event in events(step):
            if event[0] == COLD:
                with open(before, encoding="utf-8") as warm:
                    text = without_history(warm.read())
                with open(before, "w", encoding="utf-8") as out:
                    out.write(text)
            elif event[0] == "!":
                node = event[2]
                if node == "*":
                    node = next((names[0] for names in now.get(event[1], {}).values() if names), "")
                command += ["-i", f"{event[1]}_monitor_{monitor_interval(config, event[1])}@{node}={NOT_RUNNING}"]
            else:
                command += ["-d" if event[0] == "-" else "-u", event[1]]
        run(command)
        if not os.path.exists(after):
            break
        now = placements(run(["crm_mon", "-1", "--output-as=xml"], CIB_file=after))
        states.append(now)
        before = after
    return states


def document(scenarios: dict) -> dict:
    found = {"host": os.uname().nodename,
             "mon": run(["crm_mon", "-1", "--output-as=xml"]),
             "config": run(["cibadmin", "-Q", "-o", "configuration"]),
             "quorum": run(["corosync-quorumtool", "-s"]),
             "links": run(["corosync-cfgtool", "-s"]),
             "cmap": {}}
    for key in CMAP_KEYS:
        value = run(["corosync-cmapctl", "-g", key]).partition(" = ")[2].strip()
        if value:
            found["cmap"][key] = value
    try:
        with open("/etc/corosync/corosync.conf", encoding="utf-8", errors="replace") as conf:
            found["conf"] = conf.read(20000)
    except OSError:
        found["conf"] = ""
    cib = without_failures(run(["cibadmin", "-Q"])) if scenarios else ""
    found["sims"] = {}
    for name, steps in scenarios.items():
        if cib:
            with tempfile.TemporaryDirectory(prefix="cluster-probe-") as directory:
                found["sims"][name] = simulate(cib, found["config"], steps, directory)
    return found


def main(arguments: list) -> int:
    scenarios = {}
    for argument in arguments:
        name, _, steps = argument.partition("=")
        scenarios[name] = steps.split(",")
        for step in scenarios[name]:
            events(step)
    print(json.dumps(document(scenarios), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
