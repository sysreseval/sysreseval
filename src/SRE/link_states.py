"""The state of the link of each machine, for the Networks tab of the Qt GUI and of the web site.

The state is the one the machine itself gives its interface, whatever its network is made with: on
a ``cable`` an interface loses its carrier when the one at the other end goes down; on a hub or a
switch it keeps it.  ``sre links`` reads it (``states_of``), both front-ends write it the same way
(``link_rows``).  Qt-free."""
import re

from . import params

# `7: eth0@if12: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 …`, a line of `ip -o link show`
_INTERFACE = re.compile(r"^\d+:\s+([^\s:@]+)(?:@[^\s:]+)?:\s+<([^>]*)>", re.MULTILINE)


def parse_ip_link(text: str) -> dict[str, str]:
    """``{interface: its state}`` of what ``ip -o link show`` printed: down when the interface is,
    else without a carrier or up."""
    states = {}
    for name, flags in _INTERFACE.findall(text or ""):
        flags = flags.split(",")
        states[name] = (params.link_down if "UP" not in flags
                        else params.link_up if "LOWER_UP" in flags else params.link_no_carrier)
    return states


def states_of(machines: list[dict], read: dict[str, str | None]) -> dict[str, dict | None]:
    """``{machine: {interface: state} | None}`` for *machines* (those of info.json), from what
    was *read* in each (``LinkReader.read()``): the interfaces the lab gives the machine on its
    networks and no other; ``None`` for a machine nothing was read in."""
    states = {}
    for machine in machines:
        text = read.get(machine["name"])
        if text is None:
            states[machine["name"]] = None
            continue
        found = parse_ip_link(text)
        states[machine["name"]] = {interface["interface_name"]: found.get(interface["interface_name"],
                                                                          params.link_missing)
                                   for interface in machine.get("interfaces") or []}
    return states


def told_to_students(info: dict) -> bool:
    """Whether a student sees the states in this project: not in a lab that says otherwise
    (``show_link_states = False``), a debug project apart."""
    return bool(info.get(params.show_link_states_attribute, True) or info.get("debug_project"))


def machines_told(info: dict, *, student: bool) -> list[dict]:
    """The machines of info.json whose states may be told: to a *student*, those they may open
    and that are not hidden, and none at all in a lab that does not show the states; every
    machine in a debug project and to anybody else."""
    machines = list(info.get("machines") or [])
    if not student or info.get("debug_project"):
        return machines
    if not told_to_students(info):
        return []
    return [machine for machine in machines if machine.get("allow_connection") and not machine.get("hidden")]


def link_rows(machines: list[dict], network: str, states: dict | None) -> list[tuple[str, str, str]]:
    """The lines of the cell of *network*: ``(machine, interface, state)`` for each interface the
    *machines* of info.json have on it, in their order.  The state is ``''`` when it is not known
    or not told."""
    rows = []
    for machine in machines:
        of_machine = (states or {}).get(machine["name"]) or {}
        for interface in machine.get("interfaces") or []:
            if interface["network"] == network:
                rows.append((machine["name"], interface["interface_name"],
                             of_machine.get(interface["interface_name"], "")))
    return rows
