# Hubs, switches and VLANs

Every network of a lab connects its machines through a hub, a switch or a manageable switch, or is a cable between two machines. The lab chooses the kind per network; a network the lab says nothing about is a hub, as all networks were before this choice existed.

| Kind | `mode` in the lab | Name in the GUI | What it does |
|------|-------------------|-----------------|--------------|
| Hub | `'hub'` (default) | *Hub* | Every frame is sent to every machine of the network: any machine can capture the traffic of the others (`tcpdump`, Wireshark). |
| Switch | `'switch'` | *Switch* | The switch learns the MAC addresses and sends a frame to its destination only: a machine sees its own traffic and the broadcasts. No configuration, no console. |
| Manageable switch | `'managed'` | *Manageable switch* | A switch with VLANs (access and trunk ports) and a management console, which the students may open unless the lab closes it. |
| Cable | `'cable'` | *Cable* | A cable between exactly two machines: each one sees at once that the interface at the other end went down (`NO-CARRIER`). Drawn on the schema as a line with its name in the middle. See [A cable between two machines](#a-cable-between-two-machines). |
| Hub drawn as a cable | `'cable-hub'` | *Cable* (*Cable-hub* in a debug project) | A hub between exactly two machines the students see, shown to them as a cable. The hidden machines of the grading may be plugged into it too, and the link state does not cross it. |

This page describes the feature as a whole. The reference tables of the lab API are in the [Lab Authoring Guide](lab-authoring.md#network-parameters), the commands in the [CLI Reference](cli.md), and the plugin a host needs for switches in [Installation](installation.md#network-plugin-for-the-switch-types).

## In the GUI

### The Networks tab

A project always shows a **Networks** tab, after **Machines**, whatever the types of its networks. The tab lists every network the student can see — hubs included — with four columns:

| Column | Content |
|--------|---------|
| **Name** | Name of the network, as on the schema. |
| **Type** | *Hub*, *Switch*, *Manageable switch* or *Cable*. On a red background for a manageable switch whose console the lab closed to the students. |
| **Connection** | A green *Connect* button for a manageable switch the students may use. Empty otherwise: a hub, a plain switch or a cable has no console, and a closed manageable switch is not offered. |
| **Link state** | One line per machine plugged into the network: the machine, its interface and the state of its link. See [The state of the links](#the-state-of-the-links). |

*Connect* opens the management console of the switch in an external terminal, like the *Connect* button of the **Machines** tab does for a machine. Each click opens a new terminal.

The **Terminals** tab also holds one embedded terminal per manageable switch the students may use, next to those of the machines.

A network that only connects hidden machines is not listed. A cable is listed with the type *Cable*, whether it is a real cable (`'cable'`) or a hub drawn as a cable (`'cable-hub'`): the students are never told that a link is a hub.

In a debug project (`sre start --debug-project`) every network is listed — a `'cable-hub'` with the type *Cable-hub* — and the manageable switches the lab closed to the students can be used all the same: their type stays red, but they get an orange *Connect* button in the Networks tab and a terminal in the Terminals tab, whose title is orange like the title of a machine the students cannot connect to.

### The state of the links

The last column of the Networks tab tells the state of the interface of each machine on the network, **as the machine itself sees it** (`ip link`). It works the same for every kind of network:

| State | Meaning |
|-------|---------|
| *up* (green) | The interface is up and has its carrier. |
| *no carrier* (yellow) | The interface is up, but nothing answers at the other end (`NO-CARRIER`): on a `'cable'`, the interface of the other machine is down or that machine has stopped. |
| *down* (red) | The interface was set down in the machine (`ip link set eth1 down`), or was never set up. |
| *missing* (red) | The machine has no interface of that name any more: it was renamed, deleted or moved into another network namespace. |
| nothing | The machine does not run, or its state is not told to the student (below). |

*no carrier* is only ever seen on a `'cable'`: the hubs and the switches, the `'cable-hub'` included, keep the carrier of a machine whatever the others do. There, only the line of the machine whose interface went down changes.

- **What a student sees**: the state of the machines they may open. A machine the lab closed (`'allow_connection': False`) is listed without a state, and a hidden machine is not listed at all. Instructors on the web site and debug projects (`sre start --debug-project`) have every machine.
- **A lab may keep the states for itself**: with the module attribute `show_link_states = False` the column is not there for the students, and `sre links` refuses to tell them — for a troubleshooting exercise whose answer is an interface that is down. A student who may open the machine can still look there, with `ip link`.
- **The column is live** while the tab is on the screen: a change shows after about two seconds. Nothing runs when nobody looks at the tab. With the kathara-kvm engine the machines are read less often, every 0.8 s per machine (about ten seconds for twelve machines).
- `link_states_interval` of `params.py` is the time between two readings (2 seconds); `0` removes the column on the whole host.

### The console of a manageable switch

The console is the management console of the underlying `vde_switch`. The prompt is the name of the network; `exit`, `quit` or Ctrl-D leave it.

```
lan$ vlan/print
VLAN 0010
 -- Port 0001 tagged=1 active=1 status=Forwarding
 -- Port 0002 tagged=0 active=1 status=Forwarding
VLAN 0020
 -- Port 0001 tagged=1 active=1 status=Forwarding
 -- Port 0003 tagged=0 active=1 status=Forwarding
lan$ port/print
Port 0001 untagged_vlan=0000 ACTIVE - NOT Unnamed Allocatable
 Current User: root Access Control: (User: NONE - Group: NONE)
  -- endpoint ID 0003 module unix prog   : kathara r1:eth0 user=0 pid=64086
Port 0002 untagged_vlan=0010 ACTIVE - NOT Unnamed Allocatable
 Current User: root Access Control: (User: NONE - Group: NONE)
  -- endpoint ID 0008 module unix prog   : kathara pc1:eth0 user=0 pid=64086
...
lan$ port/setvlan 3 10
lan$ exit
```

| Command | Effect |
|---------|--------|
| `help` | List of the commands of the switch. |
| `port/print`, `port/allprint` | Ports in use / every port: the VLAN of its untagged frames (`untagged_vlan`) and what is plugged into it (`kathara <machine>:eth<N>`). |
| `vlan/print`, `vlan/allprint` | VLANs with their ports; `tagged=1` marks a trunk member, `tagged=0` an access port. |
| `vlan/create <vlan>`, `vlan/remove <vlan>` | Create / remove a VLAN. |
| `port/setvlan <port> <vlan>` | Put a port in a VLAN for its untagged frames (access port). |
| `vlan/addport <vlan> <port>`, `vlan/delport <vlan> <port>` | Add / remove a port as tagged member of a VLAN (trunk port). |
| `hash/print`, `hash/find <mac>` | MAC address table. |
| `fstp/setfstp <0\|1>`, `fstp/print` | Spanning tree on / off, and its state. |

Things to know:

- **Port numbers are not predictable.** They are given when the project starts: read them with `port/print`, where each port names the machine interface plugged into it.
- **VLAN 0 is the default VLAN** of the switch: a port the lab did not put in a VLAN is there, untagged, with every other such port.
- **A command the switch refuses** prints its error after `error:` (for instance `error: File exists` when creating a VLAN that exists) and the session goes on.
- **Students get a subset of the commands.** Through the GUI (user mode) only the commands of `params.switch_user_commands` reach the switch: those of the table above, `showinfo`, `port/showinfo`, `hash/showinfo`, `fstp/showinfo`, `fstp/setedge` and `fstp/bonus`. Any other one — creating or removing ports, loading plugins, shutting the switch down… — is answered `error: command '…' is not allowed` without being sent. A privileged user (`sre connect` from a root shell) is not restricted.
- **The console ends with the project.** When the project is closed (**File → Close Project**, `sre stop`, `sre wipe`) an open console prints *The project was closed* and ends within a second, so its terminal closes like the terminal of a machine.
- **What is typed on the console is not saved** with **File → Save Project**: a restored project gets the switches as the lab declares them (see [Limits](#limits)).

## In a lab

### Declaring the kind of a network

The kind of a network and, for a manageable switch, its VLANs and the access to its console are given in `_network_specs`. `_topology` keeps its syntax, and a network without entry — or without `mode` — is a hub.

```python
class NetScheme(NetScheme0):
    _machine_specs = {'pc1': {}, 'pc2': {}, 'r1': {}, 'r2': {}, 'srv': {}}
    _network_specs = {
        'lan': {'mode': 'managed',                           # manageable switch
                'allow_connection': False,                   # students may not open its console (default: True)
                'vlans': {'pc1': 10,                         # access port: untagged frames in VLAN 10
                          'pc2': 20,
                          'r1': [10, 20],                    # trunk port: VLANs 10 and 20, tagged
                          'r2': {'vlan': 1, 'trunk': [30]}}},  # native VLAN 1 + VLAN 30 tagged
        'dmz': {'mode': 'switch'},                           # switch without VLAN nor console
    }
    _topology = {
        'lan': ['pc1', 'pc2', 'r1', 'r2'],
        'dmz': ['r1', 'srv'],
        'old': ['srv', 'pc2'],                               # no entry in _network_specs: a hub
    }
```

| Key | Default | Meaning |
|-----|---------|---------|
| `mode` | `'hub'` | `'hub'`, `'switch'`, `'managed'`, `'cable'` or `'cable-hub'` (see [A cable between two machines](#a-cable-between-two-machines)). |
| `allow_connection` | `True` | Manageable switch only: the students may open its console. `False` shows the type of the switch in red in the Networks tab, without *Connect* button, and makes `sre connect` refuse them. |
| `vlans` | `{}` | Manageable switch only: the VLANs of the ports, by machine name. |

The value given for a machine in `vlans` describes its port:

| Value | Port |
|-------|------|
| `10` | Access port: the untagged frames of the machine are in VLAN 10. |
| `[10, 20]` | Trunk port: the machine exchanges the frames of VLANs 10 and 20 with 802.1Q tags. Its untagged frames stay in the default VLAN. |
| `{'vlan': 1, 'trunk': [10, 20]}` | Both: native (untagged) VLAN 1 and tagged VLANs 10 and 20. |

Rules:

- VLAN IDs go from 1 to 4094, and a VLAN cannot be both the untagged and a tagged VLAN of one port.
- A machine `vlans` does not name stays in the default VLAN of the switch (VLAN 0), with every other undeclared port.
- On a trunk port the machine handles the tags itself, typically with one sub-interface per VLAN — the classic *router on a stick*:
  ```python
  self.cmd('r1', 'ip link add link eth0 name eth0.10 type vlan id 10')
  self.cmd('r1', f'ip addr add {d.ips.r1_vlan10} dev eth0.10')
  self.cmd('r1', 'ip link set eth0.10 up')
  ```
- A switch that is not a hub drops the tagged frames of a VLAN the port is not a member of: a trunk between two machines needs a hub, or a manageable switch with trunk ports — not a plain `'switch'`.
- An unknown `mode`, `vlans` on a network that is not manageable, a machine that is not on the network or an invalid VLAN ID raise `ValueError` when the `NetScheme` is built: `sre check` reports them before any start.

### A cable between two machines

A point-to-point link — two routers, a host and its gateway, two switches joined by two links — is a network with two machines. The schema draws it as any network: a node between the two machines, which a student reads as a piece of equipment. Two modes make it a line between the two machines: `'cable'`, a real cable, and `'cable-hub'`, a hub the students are shown as a cable.

```python
class NetScheme(NetScheme0):
    _machine_specs = {'pc1': {}, 'r1': {}, 'r2': {}, 'pc2': {},
                      'probe': {'hidden': True, 'allow_connection': False}}
    _network_specs = {
        'wan': {'mode': 'cable-hub'},                    # r1 -- r2, and the probe of the grading
        'back': {'mode': 'cable', 'color': 'blue'},      # a second link, a real cable, drawn in blue
    }
    _topology = {
        'lan1': ['pc1', 'r1'],
        'wan': ['r1', 'r2', 'probe'],
        'back': ['r1', 'r2'],
        'lan2': ['r2', 'pc2'],
    }
```

- **On the schema** (the Schema tab of the GUI and of the web site, the schema PDF of the GUI, of the web site and of `sre export`) the network has no node: one line joins the two machines, with the name of the interface at each end and the name of the network, bold and underlined like the name of every network, near its middle. The `color` of the network, when the lab gives one, is the colour of the cable, drawn between two thin lines of the colour of the links (the colours of the labs are light ones, which a thin line alone would not show on a white page); `shape` has nothing to draw. Two cables between the same two machines are two lines.
- **In the Networks tab** the network is listed with the type *Cable*, without button, both modes alike: the students are never told that a `'cable-hub'` is a hub.
- **Exactly two machines that are not hidden** are plugged into it. Another number raises `ValueError` when the `NetScheme` is built (`network 'wan': a cable joins two visible machines, 3 are plugged into it`): `sre check` reports it before any start. `vlans` is refused as on every network that is not manageable. `sre connect` and `sre exec` answer `device wan is a cable: it has no console` (`is a cable-hub` to a privileged caller and in a debug project; a student is told *a cable* for both).
- **In a debug project** the Networks tab gives the real type, *Cable* or *Cable-hub*, and the Full Schema — the one that draws the hidden machines — draws the hub, its name in red like the hidden machines, when one of them is plugged into it, since their links need a node to end on. A cable without hidden machine stays a line there.

**`'cable'`: a real cable.** The frames of each machine go to the other one and to nobody else, and the link state crosses it. An interface has its carrier when the interface at the other end is there and up. When a machine sets its interface down (`ip link set eth1 down`), or stops, the other one sees it within a few milliseconds:

```
r1# ip -br link show eth1
eth1             DOWN           1e:b2:a7:2d:ac:4e <NO-CARRIER,BROADCAST,MULTICAST,UP>
```

The routes of that interface are marked `linkdown`, a routing protocol drops its neighbours at once instead of waiting for a timer, a bond with `miimon` changes its active member. A lab cuts a link by setting the interface of one of the two machines down, in a state or from a question; no command unplugs a cable from outside the machines. Nothing else can be plugged into a cable: a hidden machine on it is refused by `sre check`.

**`'cable-hub'`: a hub drawn as a cable.** The engine deploys it as every hub, with **any number of hidden machines** besides the two visible ones: a hidden machine on the hub hears everything the two others exchange and can send what it wants, so the probes and mirrors of a grading work as on any hub. The link state does not cross it: when a machine sets its interface down, the interface of the other end keeps its carrier (`LOWER_UP`), and only the traffic stops.

**Which one to choose.** `'cable'` for a link between two machines, unless

- a hidden machine of the grading has to listen to the link or to send on it; or
- the exercise shows a **silent** failure, which the router at the other end must not see: the hold time of BGP, the timeout of RIP, the detection by BFD, a cut in the network of an operator.

**On a host that makes no cable** — its network plugin or its Kathara is older, its Docker is older than 28, the cable program of the Podman engine is not built, see [What a host needs](#what-a-host-needs) — the project starts all the same, with a hub in place of each `'cable'`: the traffic is the same, the link state does not cross it. `sre start` and `sre restore` say so to a privileged caller, with the networks and the command to run; for a project started from the web site the line is in the log of the agent; a student is told nothing. A lab whose exercises need the link state sets the module attribute `cables_required = True`: it is then refused on such a host, before anything is started. `sre check` refuses a value that is not a boolean.

### Running switch commands from a state

`self.switch_cmd(network, command, step=1, default_value='', default_code=0, allow_error=False)` runs one command of the console of a manageable switch when the state is applied. Since port numbers are not known in advance, a word `@machine` in the command stands for the number of the port that machine is plugged into:

```python
@sre_state(user_allowed=True, description="pc2 joins VLAN 10")
def move(self):
    self.switch_cmd('lan', 'vlan/create 10', allow_error=True)   # code 17: the VLAN already exists
    self.switch_cmd('lan', 'port/setvlan @pc2 10')
```

It follows the contract of `host_cmd()`: it returns `(output, code)`, a placeholder until the command has run (the real result is visible in a `multi_pass` state). `code` is `0`, the error number given by the switch, or `-2` when the command could not be run at all (console unreachable, unknown `@machine`). The switch commands of a step run with its host operations, in registration order, before the operations on the containers. See [Switch operations](lab-authoring.md#switch-operations).

### Grading the configuration of a switch

`self.test_switch(network, command, step=1, ...)` registers a console command in `grade()` like `self.test()` does for a machine, and returns `(output, code)` on the following pass. The helpers of `lib/switch.py` turn the port and VLAN tables into something directly usable:

```python
from switch import get_switch_ports, get_switch_vlans

class Grade(Grade0):
    def grade(self):
        super().grade()
        ports = get_switch_ports(self, 'lan')
        # {'pc1': {'port': 2, 'interface': 'eth0', 'vlan': 10, 'tagged_vlans': []},
        #  'r1':  {'port': 1, 'interface': 'eth0', 'vlan': 0,  'tagged_vlans': [10, 20]}}
        in_vlan_10 = ports.get('pc2', {}).get('vlan') == 10
        self.add_grade_element(title='pc2 in VLAN 10', grade=int(in_vlan_10), max_grade=1)

        vlans = get_switch_vlans(self, 'lan')   # {10: {'untagged': [2], 'tagged': [1]}, ...} (port numbers)
```

Both helpers return `{}` on the registration pass and when the console failed. The results are archived with the tests of the machines, under the name of the network, so `sre cat`, `sre re-eval` and `sre check-eval` handle them like any other test. Behavioural checks (a ping between two machines of a VLAN, a capture on a third machine) remain the most robust way to grade what the students were asked to obtain; reading the switch tells *how* they obtained it. See [Switch helpers](lab-authoring.md#switch-helpers-from-optsrelibswitchpy).

### A complete example

`lab/sre/_DRAFT_dummy/switch_example.py` uses everything above in one small lab: a hub, a switch and two manageable switches (one open, one closed), access ports and a trunk port with a router on a stick, two states built on `switch_cmd()`, questions about what a third machine sees on the hub and on the switch, and a grade reading the VLANs from the switch. It is in a `_DRAFT_` directory: start it as a privileged user with `sre start sre/_DRAFT_dummy/switch_example.py`.

## On the command line

| Command | With a switch |
|---------|---------------|
| `sre connect <running_lab> <network>` | Opens the console of a manageable switch. In user mode: the allowed commands only, and refused when the lab closed the console (`allow_connection`) or when the network only connects hidden machines — unless the project is a debug project. |
| `sre exec <running_lab> <network> <command…>` | Privileged: runs one console command and exits with 0 or the error number of the switch, e.g. `sre exec <running_lab> lan port/setvlan @pc2 10`. |
| `sre check <lab> [<state>]` | Prints the kind of each network that is not a hub with the declared VLANs (`mode: cable` or `mode: cable-hub` for a cable), and the switch commands of the states. |
| `sre export <running_lab>` | Writes the kinds and the VLANs in `lab.conf`: `pc1[0]="lan/vlan=10"`, `r1[0]="lan/trunk=10,20"`, `CD_MODE[lan]="managed"`. This syntax is the one of the Kathara fork SRE installs. A cable is written as a plain collision domain, with a comment: the students run the export with the standard Kathara, which has no cable. |

A hub, a cable or a plain switch has no console: `sre connect` and `sre exec` answer `device <network> is a hub: it has no console` (`is a cable`, `is a cable-hub`, `is a switch`).

In a debug project, and for the states of a project in instructor mode, the **Log** tab shows the switch commands a state or an evaluation ran, as `stepN - on switch <network> : <command>` followed by the output and the exit code.

## Limits

- **Save and restore.** A save file keeps the kind of each network and the declared VLANs, not what was changed on a console afterwards: a restored project starts again from the lab's declaration. A lab for which this matters re-applies its own configuration in its `restore` state with `switch_cmd()`.
- **Schema.** The schema draws a hub, a switch and a manageable switch the same way, their names underlined to tell them from the machines; the Networks tab tells them apart. Only a cable is drawn differently (a line with its name in the middle).
- **Only a `'cable'` carries the link state.** On a hub (a `'cable-hub'` included), a switch or a manageable switch, with the three engines, a machine that sets its interface down changes nothing at the other end: the interface there keeps its carrier and only the traffic stops.
- **A cable shows its state, not its speed.** `ethtool` reports the fixed speed of a virtual interface, and there is no negotiation.
- **Trunks through a plain switch.** See the rules above: use a hub or a manageable switch.
- **Rates.** The links are programs of the host, not shaped: several Gbit/s in TCP between two machines (measured with `iperf3` on workstations: 2.6 to 3.8 Gbit/s through a hub, 3.7 to 5.8 Gbit/s through a cable, according to the host and the engine). A lab that needs a slow link shapes it with `tc`.

## What a host needs

Hubs (`'hub'` and `'cable-hub'`) work everywhere. The other kinds need, according to the engine:

| Engine | Switch, manageable switch | Cable |
|--------|---------------------------|-------|
| `kathara` | the Kathara fork SRE installs (`make venv`) and its network plugin (`make network-plugin`) | the same, in a version that has the cable, and Docker 28 or later |
| `podman` | `make vde-switch` | `make sre-cable` |
| `kathara-kvm` | the Kathara fork (`make venv`) and the image of the virtual machine (`make kvm-image`) | the same, in a version that has the cable |

`make network-plugin` installs the plugin in place of the stock one, once per host, and replaces a build older than the one of the SRE of the host, see [Installation](installation.md#network-plugin-for-the-switch-types). `sre status` says what each engine of the host has (the plugin and the version of its build, the cable program), and the *Network* column of the Pool page of the web site says it for every host of the pool. The `docker.io` of Debian 13 is Docker 26.1.5, too old for the cables of the plugin (its switches work): see [Docker 28 or later for the cables](installation.md#docker-28-or-later-for-the-cables). A cable that a host cannot make becomes a hub (see [above](#a-cable-between-two-machines)); a switch does not. On a host that only has the stock plugin, starting a lab with a switch fails cleanly: nothing is left running and the message names the networks concerned and the command to run.

```
sre: Collision domain `sw` cannot be deployed in `switch` mode: the Kathara Network Plugin `kathara/katharanp_vde:amd64` does not support it. Use an up-to-date VDE version of the plugin.
This lab has networks that are not hubs (lan, dmz, sw): they need the Kathara network plugin with the switch types.
Install it with `make network-plugin` in /opt/sre (see the installation guide).
```

## Tests

- Unit tests (no Docker): `tests/test_switch_modes.py` (declaration, deployment calls, `switch_cmd()`, `test_switch()`, the cable-hubs), `tests/test_cable_mode.py` (the cables, and the hubs made in their place), `tests/test_schema_graph.py` (the line of a cable on the schema), `tests/test_switch_console.py` (console, allowed commands, `sre connect` / `sre exec`), `tests/test_switch_lib.py` (helpers of `lib/switch.py`), `tests/test_gui_switches_view.py` (Networks tab).
- Live tests (`make docker-tests`, real containers): `TestHub` checks that a third machine captures the traffic of a hub — it runs with any plugin — and `TestSwitchModes` that it does not on a switch nor inside a VLAN of a manageable switch, plus VLAN isolation, the console, a state, grading, export and save / restore. `TestSwitchModes` is skipped on a host without the plugin with the switch types. `TestCable` checks that each end of a cable sees the other one go down and come back, and that a restored project has its cables; it is skipped on a host that makes no cable. `make podman-tests` has the same one for the Podman engine.
