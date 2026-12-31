# Lab Authoring Guide

A lab is a Python module that defines three classes: `Data`, `NetScheme`, and `Grade`, each inheriting from the corresponding `*0` base class in `lib_sre.py`. An optional `Flavor` class can be defined to parameterize the lab at start time.

A lab is usually a single `.py` file. 

```{rubric} Directory labs
```

SRE also supports **directory labs** — a subdirectory containing a `srelab.py` 
plus per-state file trees (`initial/`, `state1/`, …) that are copied into the containers at the matching state 
transition. This is the Kathara layout, but in practice it's rarely needed: most setup is better expressed in code, since `Data`-derived values 
(random IPs, secrets, etc.) can then be injected into the generated files. 
The directory form is mainly useful when you need to ship payload that can't reasonably be generated at runtime — a pre-built apt package, 
a large data file, or anything else you don't want to download from the Internet on every lab start.

```
/opt/sre/lab/s4/tp_ssh/
├── srelab.py          ← the module
├── initial/           ← files injected at startup
│   ├── router/        ← files for the machine named "router"
│   │   └── etc/network/interfaces
│   └── all/           ← files copied to every machine
│       └── etc/motd
└── state1/            ← files injected when "sre state <lab> state1" is called
    └── router/
        └── etc/...
```

## The authoring workflow on the CLI

While iterating on a `srelab.py`, you typically alternate between editing the module and exercising it with a handful of `sre` subcommands. Full reference lives in [CLI reference](cli.md); this section just names the commands you'll reach for as an author and explains the one option that exists for authors only.

### `sre check [-p] <lab> [<state>]`

Static validation, no containers deployed. Imports the module, runs `Data.compute_pre_generate()` → `Data.generate()` → `data.compute_post_generate()`, checks that the `Data` instance survives the `data.json` round trip (`to_json()` / `from_json()`, `pack()` / `unpack()`, as `sre start` and `sre eval` do), instantiates `NetScheme`, applies `initial()` (op registration only), then calls `Grade.grade()` once. Catches import errors, missing fields, bad topology, and exceptions raised at registration time. With a trailing `<state>` argument, the named `@sre_state` method is also exercised. Run this first after every non-trivial edit — it's much faster than starting a real lab. The numbered sections of `informations` are resolved and printed as an outline, and the `@@ref@@` references of the question texts are checked (see [Numbered sections](#numbered-sections-references-and-table-of-contents--info_subtitle-info_toc)).

### `sre start --debug-project [-p] <lab> [--xauth-file <path>]`

The author counterpart to `sre start`. Privileged only and incompatible with `--user`. Deploys the lab exactly like a normal start, then drops a `.private/debug_project` marker that the rest of the runtime keys on. Effect:

- **Topology**: every machine is shown in the GUI's *Machines* tab — even those declared `hidden=True` or `allow_connection=False`. *Connect* buttons are exposed for all of them so you can step inside infrastructure machines (DNS, monitors, helpers) to inspect their state. A *Full Schema* tab, right after *Schema*, draws the topology with the hidden machines too: they, their links and the networks only they use are in red (the *Schema* tab stays the student's view).
- **Restrictions lifted**: user-mode guards on `sre state` and `sre connect` (which normally refuse to touch hidden machines or apply `user_allowed=False` states) are bypassed.
- **Grading**: when you `sre eval` a debug project, marks are always shown and every grade scope is surfaced — `no_mark_on_self_grade`, `hide_potential_penalty_grades_in_self_grade` and the periodic-eval gating are all ignored.
- **Operations log**: every state application (`initial` at start, `sre state`, the `save`/`restore` lifecycle states) and every evaluation appends what it executed to `<project dir>/operations.log`: one header per run, then `stepN - on <machine|host> : <operation>` lines with the command output and exit code. File writes, appends and copies show the path, mode, owner and size, followed by the content written (text only, capped like command outputs). Each evaluation ends with its grade elements (`grade - [<part>] <title> : <grade> / <max>`, with `(self-eval only)` / `(exo-eval only)` when the scope is restricted) and the totals and marks of both scopes. The GUI shows it live in the *Log* tab. Never written for a normal project.
- **Instructor texts**: the texts wrapped in [`instructor()`](#instructor-only-texts--instructor) are kept in `info.json`, as for a project in instructor mode, and the GUI shows its *Instructor mode* button on the project to display or hide them.
- **`-p` is implicit**: `--debug-project` always treats the lab argument as a filesystem path, so you can point it directly at the `.py` you're editing (e.g. `~/labs/draft.py`) without copying it into `/opt/sre/lab/` first.
- **`--debug-web-project`** is the name form: the same debug project with the lab given by its name as for a normal start (`sre start --debug-web-project sre/dhcp.py`; the exam-only and draft labs of `sre list --include-exam-only` accepted), so that the project keeps the lab name of the catalog (`sre@dhcp.py`, not `@opt@sre@lab@sre@dhcp.py`) and is grouped with the lab's other projects by the reports and the web site. It is what the *Debug mode* of the web site's Open page runs. The two options and `-p` are mutually exclusive; `--instructor-mode` combines with either.

The marker survives container restarts and is cleared when the project is `sre stop`ped or `sre wipe`d.

`--xauth-file <path>` is the other authoring-time option on `sre start`. By default, machines marked `x11_host=True` pick up the host's X magic cookie from the `SRE_XAUTH_COOKIE` environment variable (the sre-wrapper sets this for the GUI flow). When you start a project by hand from a shell where that variable isn't set — typical for `--debug-project` — pass `--xauth-file ~/.Xauthority` to source the cookie from a file instead. Privileged only.

### `sre connect <running_lab> <device>` and `sre exec <running_lab> <device> <command…>`

`sre connect` opens an interactive shell inside `<device>` (using the machine's configured `shell`), or the management console when `<device>` is a managed switch (a network with `'mode': 'managed'`, see [Switches and VLANs](#switches-and-vlans)). `sre exec` runs a one-shot command and returns its stdout/stderr/exit code — useful for scripting checks against a running lab without holding a TTY. On a managed switch `sre exec <running_lab> <network> <command…>` runs one console command (`vlan/print`, `port/setvlan @pc1 10`). `sre exec` is privileged only; both honor the debug-project marker, so they can target hidden machines when the project was started with `--debug-project`.

`sre connect --exec <argument…>` is a hybrid: launches the machine's shell, runs the command, exits. Unlike `sre exec` it goes through the shell launcher and is available to students.

### `sre state <running_lab> <state_name>`

Applies a non-`initial` `@sre_state` method against the live containers. The main use case during authoring is exercising the instructor's "fully-configured" state (often called `final`) so you can run `sre eval` against a known-good configuration and verify the grading code reports the expected full marks. In a non-debug project, students can only apply states declared with `@sre_state(user_allowed=True)` *and* only when the module sets `allow_user_states = True` — `--debug-project` lifts both guards.

### `sre eval <running_lab>`

Runs an evaluation against the live containers — equivalent to pressing the *Start evaluation* button in the GUI. The evaluation also refreshes the project's view of the lab module, so any edits to `informations`, questions, or grade rubric take effect on the next display without needing to restart the lab.

### `sre wipe`

Privileged only (the user-mode form is `sre stop-all`, the caller's own projects): stops every running Kathara lab and removes everything under `/var/lib/sre/projects/`. The reset button between iterations: when a lab is misbehaving and `sre stop <running_lab>` isn't enough (orphaned bridges, broken Kathara state, leftover marker files), `sre wipe` brings the host back to a clean slate. It does **not** touch `exam.json` or archive directories.

A typical edit-test cycle:

```bash
sre check -p ~/labs/draft.py final            # validate module + the 'final' state
sre start --debug-project -p ~/labs/draft.py  # deploy, with debug visibility
sre connect <running_lab> router              # poke around
sre state <running_lab> final                 # apply the instructor's known-good state
sre eval <running_lab>                        # confirm grade == max
sre wipe                                       # reset before the next edit
```

## Identifying a running lab and where its files live

Every running project lives in its own subdirectory of `/var/lib/sre/projects/`. The directory name encodes the launch timestamp, the lab name, and the student username:

```
/var/lib/sre/projects/{YYYYmmddHHMMSS}@@@{lab_name}@@@{username}/
```

e.g. `20260606143215@@@s4@ssh@@@alice`. List the directory to see what's currently running:

```bash
ls /var/lib/sre/projects/
```

**Partial names are accepted.** Every subcommand that takes a `<running_lab>` argument resolves it by substring match against the directory listing — 
you only need to type enough of the name to uniquely identify one project. If your substring matches several running labs, `sre` prints the candidates and 
exits so you can disambiguate; if it matches none, you get `no running lab matches '...'`. In practice the lab name itself (or even a fragment of it) is usually enough:

```bash
sre connect ssh router        # works if only one ssh project is running
sre connect 20260606 router      # disambiguate by timestamp prefix
sre connect alice router      # disambiguate by username
```

**Inside the project directory** you'll find:

| Path (relative to the project dir) | Contents |
|------------------------------------|----------|
| `info.json` | Public metadata read by the GUI: lab title, `informations`, machine list, question list. Written at `sre start` and refreshed on `sre eval`. |
| `answers/answers.json` | Student answers to `question_text` / `question_form` blocks. |
| `answers/cheat.json` | Optional instructor-provided cheat answers keyed by state name (used by `cheat_answers=`). |
| `shared/` | Bind-mounted into every container as `/home/sre/{running_lab_name}/` when the module sets `shared_path = True`. The host-side path for file exchange. |
| `.private/` | Mode `0o700`. Holds everything the runtime needs but students shouldn't touch. |
| `.private/data.json` | The serialized `Data` instance, reloaded on every later operation. |
| `.private/srelab` | Symlink to the lab's `.py` file (whatever `sre start` was pointed at). |
| `.private/files/` | Target of `self.cp_from_host()` / `self.cp_to_host()` — also where `cp_from_host` resolves relative source paths. |
| `.private/records/` | Asciinema recordings of terminal sessions, if `record_sessions` is enabled. |
| `.private/eval_in_progress` | PID lock created during `sre eval` to prevent concurrent evaluations. |
| `.private/debug_project` | Marker dropped by `sre start --debug-project` (see above). |
| `.private/instructor_mode` | Marker of the instructor mode (`sre start --instructor-mode`, `sre set-instructor-mode`; see [Instructor-only texts](#instructor-only-texts--instructor)). |
| `.private/auto_eval.log` | One line per student-triggered self-eval; drives the `self.auto_eval_count` counter exposed to `Grade.grade()`. |
| `.private/origin.json` | Written once when the project is created: `local` (the GUI, or `sre start` run by root) or `web` (the web agent), and the user who created it. Read by `sre status`. |

Evaluation archives are **not** stored under the project directory — they go to `/var/lib/sre/archives/` (plus any extra `archive_dirs` declared at module level), named `{YYYYmmddHHMMSS}_{running_lab_name}.zst` (in the subdirectory of the day, `2026-12-30/`, for a directory the site or the lab declares with the suffix `@@@day`; in a subdirectory of the project with `@@@start`).

## The four classes at a glance

A lab module defines up to four classes, each with a narrow role:

- **`Data`** — a `@dataclass` that holds every per-instance parameter of the lab (IP addresses, secrets, ports, randomized values). `Data.generate()` is called once at `sre start`; the resulting instance is serialized to `.private/data.json` and reloaded on every later operation.
- **`Flavor`** *(optional)* — a `@dataclass` that lets a single `srelab.py` produce different variants of the lab at start time (e.g. random vs. fixed addresses, easy vs. hard). The GUI renders `flavor_form` as a form; the chosen `Flavor` is then passed to `Data.generate(flavor)`.
- **`NetScheme`** — declares the network topology (`_machine_specs`, `_network_specs`, `_topology`) and the imperative configuration of each *state*. The `initial` state runs at `sre start`; additional `@sre_state` methods can be applied later with `sre state <lab> <name>`.
- **`Grade`** — registers what to evaluate and how to score it. It does **not** run anything itself: SRE drives a multi-step `run_tests()` loop that calls `Grade.grade()` repeatedly, executing the commands registered by each call between passes. See [The grading lifecycle](#the-grading-lifecycle).

The flow at `sre start` is: `Data.generate(flavor) → NetScheme(data).initial()` (which lays out interfaces and writes files). The flow at `sre eval` is: reload `data.json` into a fresh `Data`, rebuild `NetScheme`, then run `Grade.run_tests()` against the live containers.

## `Data` class

`Data` is a `dataclass` that holds all lab-specific parameters (IP addresses, random secrets, etc.). It inherits from `Data0`.

```python
from dataclasses import dataclass
from ipaddress import IPv4Interface
from SRE.lib_sre import Data0
from ips import random_ipv4networks, random_ipv4s

@dataclass(slots=True)
class Data(Data0):
    secret: str = ''
    vlan_id: int = 0

    @classmethod
    def generate(cls, flavor=None):
        data = cls(secret="changeme", vlan_id=42)
        # data.nets and data.ips are injected automatically by Data0.__post_init__
        data.nets.lan, data.nets.mgmt = random_ipv4networks([24, 24], from_private_network=True)
        data.ips.router = random_ipv4s(data.nets.lan, 1)[0]   # an IPv4Interface, prefix included
        data.ips.printer = IPv4Interface('192.0.2.7/24')        # explicit values work too
        return data
```

**Key points:**

- `data.ips` holds `IPv4Interface` values (address + prefix length); `data.nets` holds `IPv4Network` values; `data.ips6` holds `IPv6Interface` values; `data.nets6` holds `IPv6Network` values; `data.macs` holds `netaddr.EUI` (MAC address) values.
- All five containers are injected automatically into every `Data0` subclass instance by `__post_init__` — no declaration needed (and do not declare fields with these names).
- The containers enforce their types: assigning a plain string to `data.ips` raises `TypeError`; always wrap with the correct type before assigning. The families are kept apart: `data.ips` refuses an `IPv6Interface` and `data.ips6` an `IPv4Interface`.
- `data.ips` requires `IPv4Interface` (not bare `IPv4Address`) — always assign with a prefix, e.g. `IPv4Interface('10.0.0.1/24')`; likewise `data.ips6` requires `IPv6Interface`, e.g. `IPv6Interface('2001:db8::1/64')`.
- `Data.generate(flavor)` is called once at `sre start`; the result is saved to `data.json`.
- Serialization: the containers are stored as strings; standalone fields of type `IPv4Address` / `IPv6Address`, `IPv4Interface` / `IPv6Interface`, `IPv4Network` / `IPv6Network`, `EUI` and nested `Data0` subclasses are encoded with markers and restored with their exact type. Any other field must be JSON-serialisable (`sre check` verifies the round trip).

### IP helper functions (from `/opt/sre/lib/ips.py`)

```python
from ipaddress import IPv6Network
from ips import (random_ipv4networks, random_ipv4s, random_ipv6networks, random_ipv6s,
                 random_ips_from_topology)

# n disjoint IPv4 networks with the given prefix lengths (RFC 1918 ranges with from_private_network=True):
nets = random_ipv4networks([24, 28, 24], from_private_network=True)
# n distinct random IPv4Interface values (prefix included) in a network;
# the network and broadcast addresses are never returned:
data.ips.host, data.ips.gw = random_ipv4s(nets[0], 2, exclude_nets=[nets[1]])

# IPv6 twins — search space: global unicast 2000::/3 by default, unique local fd00::/8 with
# from_private_network=True, or anything with from_network=IPv6Network('2001:db8::/32'):
data.nets6.lan, data.nets6.wan = random_ipv6networks([64, 64], from_private_network=True)
# n distinct IPv6Interface values; offset 0 (the subnet-router anycast address) is never returned:
data.ips6.host, data.ips6.gw = random_ipv6s(data.nets6.lan, 2)

# Fill data.ips (and data.ips6 with ipv6=True) for every machine of a topology from
# data.nets / data.nets6 — data.ips.m for single-homed machines, data.ips.m_net otherwise:
random_ips_from_topology(data, NetScheme._topology, ipv6=True)   # ipv4=False, ipv6=True: IPv6-only lab
```

`random_ipv4s_with_range` / `random_ipv6s_with_range` draw ordered address ranges (for DHCP pools), `random_mac_address` random unicast MAC addresses.

### IPv6 labs

Kathara starts every container with IPv6 **disabled** (`net.ipv6.conf.all.disable_ipv6=1`). A lab turns it on with the module-level option:

```python
ipv6 = True   # IPv6 enabled in every machine of the lab
```

`Machine(ipv6=False)` (an `'ipv6': False` entry in `_machine_specs`) opts one machine out, `Machine(ipv6=True)` opts one in when the module option is absent. With IPv6 enabled Kathara sets `disable_ipv6=0`, `net.ipv6.conf.all.forwarding=1` and `accept_ra=0` in the container (every interface gets its link-local address), so, as for IPv4 (`set_ip_forward`), the `initial` state turns forwarding off on the hosts with `set_ipv6_forward(self, m, False)`. `sre export` writes the effective flag as `m[ipv6]="true"` in `lab.conf`.

A dual-stack lab keeps both families in the same `net_config` entry, IPv4 first:

```python
from ipaddress import IPv4Network, IPv6Network
from net_config import get_net_config_from_topology, set_net_config_entry, set_ip_forward, set_ipv6_forward

# by hand:
self.net_config = {
    'pc': [([d.ips.pc, d.ips6.pc], [(IPv4Network('0.0.0.0/0'), d.ips.gw), (IPv6Network('::/0'), d.ips6.gw)])],
}
# or from the topology (data.ips6 / data.nets6 follow the data.ips / data.nets naming; a machine
# without an entry in data.ips6 — a SLAAC or IPv4-only host — simply gets no IPv6 part):
self.net_config = get_net_config_from_topology(self, gateway='gw', ipv6=True)   # default_route6=... for a ::/0 on gw;
# default_route (172.17.0.1, the Docker bridge, for a bridged=True gateway) / default_route=None: no 0.0.0.0/0 on gw

# in initial(): set_net_config_entry() emits `ip addr add` / `ip route add` for both families
set_net_config_entry(self, 'pc', self.net_config['pc'])
set_ipv6_forward(self, 'pc', False)
```

Readers take `ipv6=True` to *also* return the IPv6 side (link-local and temporary addresses are left out): `get_ip_addresses`, `get_routes` (adds `ip -6 route`, `default` → `('::', 0)`), `get_net_config_entry`, `get_persistent_net_config_entry` (parses `iface ethN inet6 static` stanzas); `set_persistent_net_config_entry` writes one `inet` and one `inet6` stanza per interface; `eval_net_config` compares both families (`net_config_entry_family(entry, 6)` grades one family apart); `eval_ping(self, 'pc', 'srv', ipv6=True)` pings the IPv6 address of a machine named in `net_config` (an IPv6 literal needs no flag); `create_hosts_file(..., ipv6=True)` adds the IPv6 lines; `setup_simple_tcp_server(..., ipv6=True)` listens on `::`.

Router advertisements / SLAAC: on the router `set_radvd(self, 'gw', {2: [d.nets6.lan]})` writes `/etc/radvd.conf` and starts radvd; on the hosts `set_slaac_client(self, 'pc')` sets `accept_ra=2` and `autoconf=1` (a forwarding host ignores RAs otherwise). Grade with `get_ip_addresses(self, 'pc', ipv6=True)` (the SLAAC address is in `d.nets6.lan`) and `get_routes(self, 'pc', ipv6=True)[('::', 0)]` (next hop `fe80::…`). The Docker bridge has no IPv6 unless the daemon is configured for it: no IPv6 reaches the outside through `bridged=True` machines, and `set_nat_gateway` stays IPv4. See `lab/sre/_DRAFT_dummy/ipv6_example.py` for a complete dual-stack lab.

### `compute_pre_generate` and `compute_post_generate`

Two optional lifecycle hooks let a `Data` subclass derive auxiliary values without storing them in `data.json`. Override either as needed; the defaults are no-ops.

| Hook | Signature | Receiver | Purpose |
|------|-----------|----------|---------|
| `compute_pre_generate` | `@classmethod def compute_pre_generate(cls, flavor=None)` | class | Set **class-level** attributes derived from `flavor` (machine lists, topology sizes, role tables, etc.) before any `Data` instance exists. |
| `compute_post_generate` | `def compute_post_generate(self)` | instance | Set **instance-level** attributes derived from the dataclass fields after generation or reload. |

**When they run:**

1. At `sre start`: `Data.compute_pre_generate(flavor)` → `Data.generate(flavor)` → `data.compute_post_generate()`.
2. At `sre eval`, `sre state`, `sre connect`, etc.: after `data.json` is reloaded into a fresh `Data` instance via `from_json` / `from_dict` / `unpack`, both hooks run again — pre-generate first (with the persisted `flavor`), then post-generate.
3. `sre check` exercises the same sequence as a sanity check.

Because the hooks run on every reload, they should be **deterministic and side-effect-free**: no random number generation, no IP allocation, no file I/O. Anything that must be randomized once and then persisted belongs in `generate()`.

**Typical use case** — derive the machine list and per-machine spec from a `Flavor`:

```python
@dataclass(slots=True)
class Data(Data0):
    secret: str = ''

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        if flavor is None:
            flavor = Flavor()
        match flavor.network_size:
            case "small":
                r_max, m_max = 2, 2
            case "medium":
                r_max, m_max = 3, 4
            case _:
                r_max, m_max = 4, 7
        cls.routers = [f"r{i}" for i in range(1, r_max + 1)]
        cls.non_routers = [f"m{i}" for i in range(0, m_max + 1)]
        cls.machine_specs = {'gw': {'bridged': True}}

    @classmethod
    def generate(cls, flavor=None):
        data = cls(secret=random_password(16))
        # cls.routers / cls.non_routers are already populated by compute_pre_generate
        data.nets.lan = random_ipv4networks([24], from_private_network=True)[0]
        return data
```

`NetScheme.build()` and `Grade.grade()` can then read `self.data.routers` / `self.data.non_routers` directly, even on reload, without those fields needing to live in `data.json`.

### A data version

A lab may let a privileged caller choose which data it draws: `generate()` then declares a parameter `data_version`, and `sre start <lab> <data_version>` gives it the last argument of the command line, **as a string** (`None` for every other start, so the parameter needs a default).

```python
import random
import string

@dataclass(slots=True)
class Data(Data0):
    secret: str = ''

    @classmethod
    def generate(cls, flavor=None, data_version=None):
        rng = random.Random(data_version) if data_version is not None else random
        return cls(secret=''.join(rng.choices(string.ascii_lowercase, k=12)))
```

What the version means is the lab's business: a seed as above (two projects started with the same version then have the same data), the name of one of several fixed sets of values, … The command is refused for a lab whose `generate()` does not declare the parameter. A start with a version takes no flavor: `flavor` is `None` in both `compute_pre_generate()` and `generate()`, the project records the default `Flavor()`, and the flavor options of the command are refused with it. To start a project with the exact data of another one, whatever the lab, see `sre start -d` in the [CLI Reference](cli.md).

## `Flavor` class

A `Flavor` is an optional dataclass that parameterizes a lab at start time. If defined, the GUI presents a form 
to the student before starting.

A typical use case — see `lab/sre/static_routing.py` — is to switch a lab between two modes: when students work on it autonomously or during an exam, randomized IP addresses are preferable so each student has their own topology; 
in a supervised classroom, the instructor may want every student to share the same values, so a single explanation at the board applies to everyone. A `Flavor` lets the lab expose both modes from the same `srelab.py` and pick one at start time.

```python
from dataclasses import dataclass
from typing import Tuple
from SRE.lib_sre import Flavor0

@dataclass(slots=True)
class Flavor(Flavor0):
    nb: int = 0

    flavor_form = """
    Number of clients: @@{nb:[0-9]+}@@
    Mode: @@{mode:>easy|hard}@@
    """

    def allowed_by_user(self) -> Tuple[bool, str]:
        """Return (True, '') if the student is allowed this flavor."""
        if self.nb <= 5:
            return True, ""
        return False, "Maximum 5 clients allowed."

# Named presets (accessible as Flavor.easy, Flavor.hard, etc.)
Flavor.easy = Flavor(nb=1)
Flavor.hard = Flavor(nb=5)
```

The form takes the same fields as `question_form()` (single-line text with a regex, multi-line
text, dropdown, checkbox: the `@@{field:spec}@@` grammar is described in [Questions](#questions)),
plus `@@{name::Label}@@`, a button that submits the form: the lab gets the pressed button as a
true attribute of the `Flavor` and the other buttons as false. The dialog adds a *Submit* button
when the form declares none, and refuses to submit while a text field does not match its regex.

Module-level control:

```python
flavor_form_at_startup = True   # show the flavor form when the student opens the lab
```

**`Flavor` API:**

| Method | Description |
|--------|-------------|
| `to_dict()` / `from_dict(d)` | Serialize/deserialize field values |
| `from_form_dict(d)` | Build a `Flavor` from form field strings, coercing to declared types (`int`, `bool`, `float`, `str`). Extra keys are set as plain attributes. |
| `allowed_by_user()` | Returns `(bool, message)`. Override to restrict what students can choose. |

In `Data.generate(flavor)`, check `if flavor is not None` before using flavor fields.

The flavor of a lab may also be chosen once for all the students of a course, without the form: the `titles.json` of the directory the lab is listed in names a preset or gives the field values under its option `"@flavors"` (see [The flavor and the attributes of a lab in its directory](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes)).

## `NetScheme` class

`NetScheme` declares the lab's network topology and exposes the imperative API used by every state method. Topology is declared at class level via three dicts; per-state actions live in methods decorated with `@sre_state` (covered in the next section).

```python
from SRE.lib_sre import NetScheme0, sre_state, make_tr

tr = make_tr('en')

class NetScheme(NetScheme0):
    # Declare machines: keys are machine names, values are Machine kwargs.
    # A name follows Kathara's device-name rule: 1 to 30 characters among a-z, 0-9 and _
    # (lowercase only; `mX` or `pc-1` are refused by `Machine()`, so `sre check` reports them)
    _machine_specs = {
        'router':  {'color': 'green'},
        'client':  {},
        'hidden':  {'hidden': True, 'allow_connection': False},
    }

    # Declare network options: display hints, type of switch (hub by default)
    _network_specs = {
        'lan':  {'color': 'yellow'},
        'mgmt': {'color': 'gray'},
    }

    # Declare topology: net_name → list of machines (or dict with explicit interface numbers)
    _topology = {
        'lan':  ['router', 'client'],          # auto interface numbering
        'mgmt': {'router': 0, 'hidden': 1},    # explicit interface numbers
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)

        # Markdown text for the Informations tab (supports make_tr for i18n); see
        # "Numbered sections, references and table of contents" for the numbering helpers
        self.informations = tr(
            "## Lab description\nConfigure routing.",
            fr="## Description\nConfigurez le routage.",
        )
```

### Declarations and accessors

| Attribute / Method | Description |
|--------------------|-------------|
| `_machine_specs` | Class-level dict: `{name: {Machine kwargs}}` |
| `_network_specs` | Class-level dict: `{net_name: {Network kwargs}}` — display hints and type of switch, see [`Network` parameters](#network-parameters) |
| `_topology` | Class-level dict: `{net_name: [machine,...]}` or `{net_name: {machine: iface_index}}` |
| `self.data` | The `Data` instance |
| `self.informations` | Markdown text (or `TranslatedText`) for the Informations tab |
| `self.get_machines()` | Iterator over all `Machine` objects |
| `self.get_machine_names()` | Iterator over machine name strings |
| `self.get_networks()` | Iterator over all `Network` objects |

### `Machine` constructor parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `image` | the lab's `default_image`, else `params.default_docker_image` | Docker image: `sre_docker_image(name)` gives `sysreseval/<name>:<version>`, the version being the one of the image when it has its own (`params.docker_image_versions`, from the `VERSION_<image>` lines of `images/Makefile`), else the version of the images (`params.default_docker_image_version`). The default is `base13` (Debian 13); `init13` adds a genuine systemd (with `privileged=True` and `entrypoint="/sbin/init"`); `base12` / `init12` are their Debian 12 counterparts, kept for the labs that still name them; the names of before their renaming still give their last published tag (`params.legacy_docker_image_versions`): 1.33 for `base`, `init`, `frr`, 1.35 for the images built on `base13` / `init13` before they took their `13` suffix (`proxy`, `monitoring`, `voip`, `scan`, now `proxy13`...) or were merged (`routing-frr`, `sdn`, `ntp`, now `netdev13`; `ldap-mail`, `aaa`, now `identity13`; `docker`, `vagrant`, `ansible`, now `devops13`) |
| `bridged` | `False` | Enable host-network bridging (required for `ports`) |
| `x11_host` | `False` | Forward X11 to the host: inject `SRE_HOST_IP` (and the host's X magic cookie as `SRE_XAUTH_COOKIE`) so GUI apps launched in the container display on the host's X server (`DISPLAY` is set by the `.bashrc` of the images; needs `bridged=True` to reach the host). On the web site the apps show in the Display tab, a virtual desktop of the project (`SRE_DISPLAY`) |
| `hidden` | `False` | Hidden from the Machines tab; left out of the project `sre export` writes |
| `allow_connection` | `True` | Show *Connect* button in the GUI |
| `shell` | `None` | Shell launched by `sre connect` (interactive terminal session). A login prompt is `/usr/bin/env -u HOME /sbin/agetty -o '-p -- \u' --noclear - linux` (a raw string in Python): `login -p` keeps the environment of the exec, which runs as root, so the `SRE_*` variables of an `x11_host` machine reach the session; on Debian 13 (util-linux 2.41) it would also keep `HOME=/root` and log the user in there (`/root: change directory failed: Permission denied`), hence `env -u HOME`. `lib/sysadmin.py` has this line as `LOGIN_SHELL`, and `lock_root_password(net_scheme, machine, step=1)` for the state `initial`: the students log in as `admin` (password `admin`, an account of the images), `sudo` is their only way to root, and the jobs of root (cron, at) still run. The labs of the group *Linux system administration* do so |
| `kathara_shell` | `None` | Shell Kathara uses to execute startup `exec_commands` inside the container |
| `privileged` | `None` | Run the container in privileged mode. Refused at startup unless `params.allow_privileged_machines = True` |
| `ipv6` | `None` | Enable IPv6 in the container. `None`: the module-level `ipv6` option decides (Kathara's own setting, off, when that one is absent too); `True` / `False`: per-machine override. See [IPv6 labs](#ipv6-labs) |
| `color` | `None` | Node color in the SVG diagram: a light colour, the name being written in black on it (see *Colours and the dark theme* below) |
| `exec_commands` | `[]` | Commands run at container start |
| `sysctls` | `{}` | Kernel parameters, as an iterable of `"net.<key>=<value>"` strings (a dict is iterated over its keys, so `{"net.ipv6.conf.all.accept_ra=2": True}` works; a `{name: value}` dict is rejected by Kathara). Merged after Kathara's defaults, so they win |
| `envs` | `{}` | Environment variables |
| `ports` | `[]` | Port mappings, e.g. `["80XX:80/tcp"]` (X = wildcard digit) |
| `ulimits` | `{}` | ulimit settings |
| `volumes` | `{}` | Volume mounts |
| `weight` | `None` | What the machine weighs in the load of its project on a host: 1 is one plain idle container. `None`: the weight of its image (`image_weights` of `params.py`: more for an image running systemd or routing daemons), else `default_machine_weight` (1). Set it when a machine is lighter or heavier than its image says (a plain host on the routing image, a server under load). It limits nothing: see [The weight of a lab](#the-weight-of-a-lab) |

Port wildcards: `"80XX:80/tcp"` allocates the first free port in 8000–8099.

**With the Podman engine** (a site may run some hosts with it, see [Podman engine](installation.md#podman-engine-rootless-containers)) a lab file is the same, but `privileged` and `bridged` do not mean quite the same: a privileged machine has every capability inside its own namespaces and a real systemd, and nothing of the host (no device, no `dmesg`, no `kernel.*` setting, no `modprobe`, no eBPF program, a read-only `/sys`); the outside interface of a bridged machine has the address and the route of Docker's bridge, reaches the host at 172.17.0.1 and the Internet by TCP, UDP and ping, and every bridged machine has the same address. A lab meant for both engines keeps to what both give; *What differs from Docker* in the installation guide has the list, with the labs concerned.

**Machines running systemd.** A machine of the `init13` (or `init12`) image with `privileged=True` and `entrypoint="/sbin/init"` boots a genuine systemd. A privileged container is not confined like the others: it has the host's `/sys`, `/proc/sys` and device nodes, and a systemd left to itself treats them as its own. The init images therefore keep their systemd to the machine:

- the udev coldplug replays the machine's own network interfaces only (`allow-hotplug` and the per-interface sysctls still work), never the devices of the host;
- `systemd-sysctl` applies the `net.*` keys of `/etc/sysctl.d` only: the `kernel.*`, `fs.*` and `vm.*` keys are the host's;
- no getty is started on a virtual terminal (the console of the machine keeps its own), logind reserves none and ignores the power and sleep keys and the lid;
- `systemd-binfmt` is masked.

An image of your own meant for a privileged systemd machine needs the same block (the *host guard* of `images/init13/Dockerfile`). Without it, each such machine replays at its start an `add` event for every device of the host — on a workstation with a camera the PipeWire session manager of the logged-in user aborts, one core dump per machine — sets the host's `kernel.core_pattern` to `core` (those dumps are then written in the user's home directory), and takes the host's first virtual terminal.

**A state may run while systemd is still booting.** With every engine the `initial` state and the start-up commands of a machine run a fraction of a second after its systemd started (measured: 0.3 s with Docker, 0.5 s with Podman), and its boot takes about two seconds more: `systemctl` answers and starts, stops or enables a unit, but a service the boot itself starts may not be up yet. A state that needs the boot finished waits for it: `WAIT_FOR_SYSTEMD_CMD` of `lib/state_helpers.py` (at most 30 s, until `systemctl is-system-running` says `running` or `degraded`), as the `restore` state of `lab/sre/dhcp.py` does.

### `Network` parameters

**Colours and the dark theme.** A user of the GUI or of the web site may choose a dark theme. The schema is then drawn without its white page, with light links and names, and the colours of a lab are kept: a node drawn as a shape (the *Shapes* option, or a `shape` of its own) keeps its fill with its name in black inside, as in the light theme, so a `color` must stay a **light** one (`lightyellow`, `palegreen`, `#ffe0b0`…) in both themes. With the *Icons* option the name of a node is written across its icon and beyond it: in the dark theme the icon is the dark variant of its file, the name is light, and the `color` of the node is the outline of its box instead of its fill. The PDF exports are white pages whatever the theme.

Each `_network_specs` entry gives the keyword arguments of one network; a network that only appears in `_topology` takes the defaults.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `color` | `None` | Node color in the schema: a light colour, the name being written in black on it (see *Colours and the dark theme* below) |
| `shape` | `None` | Node shape in the schema |
| `mode` | `'hub'` | Type of switch the machines are plugged into: `'hub'` (every frame reaches every machine), `'switch'` (the switch learns the MAC addresses: a machine only receives its own traffic and the broadcasts), `'managed'` (a switch with VLANs and a management console), `'cable'` (a cable between exactly two machines, which carries the link state) or `'cable-hub'` (a hub between exactly two visible machines, drawn as a cable). See [Switches and VLANs](#switches-and-vlans) |
| `allow_connection` | `True` | Managed switch only: students may open its console (*Connect* button of the **Networks** tab, `sre connect`) |
| `vlans` | `{}` | Managed switch only: VLANs of the ports, by machine |

### Switches and VLANs

By default the machines of a network share a hub, as in every lab written before the switch types existed. `'mode': 'switch'` and `'mode': 'managed'` change that per network — the whole feature (the Networks tab, the console and its commands, states, grading, limits) is described in [Hubs, switches and VLANs](switches.md):

```python
_network_specs = {
    'lan': {'mode': 'managed', 'allow_connection': False,
            'vlans': {'pc1': 10,                             # access port: untagged frames in VLAN 10
                      'pc2': 20,
                      'r1': [10, 20],                        # trunk port: VLANs 10 and 20, tagged
                      'r2': {'vlan': 1, 'trunk': [30]}}},    # native VLAN 1 + VLAN 30 tagged
    'dmz': {'mode': 'switch'},
}
_topology = {'lan': ['pc1', 'pc2', 'r1', 'r2'], 'dmz': ['r1', 'srv'], 'old': ['srv', 'pc2']}   # 'old' is a hub
```

- VLAN IDs go from 1 to 4094. A machine that `vlans` does not name stays in the default VLAN of the switch (VLAN 0, untagged) with every other undeclared port; a trunk port without `vlan` keeps that default VLAN for its untagged frames.
- On a trunk port the machine handles the tags itself, e.g. `ip link add link eth0 name eth0.10 type vlan id 10`.
- A switch that is not a hub drops the 802.1Q frames of a VLAN the port is not a member of: a trunk between two machines needs a hub or a managed switch with trunk ports, not a plain `'switch'`.
- An unknown `mode`, `vlans` on a network that is not managed, a machine that is not on the network or an invalid VLAN ID raise `ValueError` when the `NetScheme` is built, so `sre check` reports them.
- A managed switch has a management console: `sre connect <running_lab> <network>`, the *Connect* button of the **Networks** tab, a terminal in the **Terminals** tab. In user mode only the commands of `params.switch_user_commands` reach the switch, and `'allow_connection': False` closes the console to students.
- A state runs console commands with `self.switch_cmd(network, command, ...)`, where `@machine` stands for the port of a machine (see [Switch operations](#switch-operations)); `grade()` reads the switch with `self.test_switch(network, command)` and `get_switch_ports()` (see *Switch helpers* in the Grading Library Reference).
- A save file and `sre export` keep the type of each switch and the declared VLANs, not what was changed on a console afterwards. The modes `switch` and `managed` need the VDE network plugin of the Kathara fork, installed by `make network-plugin` (see [Installation](installation.md#network-plugin-for-the-switch-types)).

**A cable between two machines** (`'mode': 'cable'` or `'cable-hub'`). A point-to-point link — two routers, a host and its gateway — is a network with two machines, and the schema draws a hub or a switch between them as a network node. With these two modes the schema draws one line between the two machines, with the name of the interface at each end and the name of the network near the middle, and the **Networks** tab lists the network with the type *Cable*: the students see a cable, whichever of the two modes it is.

```python
_machine_specs = {'r1': {}, 'r2': {}, 'pc1': {}, 'probe': {'hidden': True}}
_network_specs = {'back': {'mode': 'cable'},              # 'color' gives the colour of the cable
                  'wan': {'mode': 'cable-hub'}}           # a hub, for the hidden probe
_topology = {'lan': ['pc1', 'r1'], 'back': ['r1', 'r2'], 'wan': ['r1', 'r2', 'probe']}
```

- `'cable'` is the one to choose for a link between two machines. When one of them sets its interface down, or stops, the interface of the other one loses its carrier at once (`NO-CARRIER`), as with a real cable. A state cuts the link with `ip link set ethN down` in one of the two machines. No hidden machine can be plugged into it.
- `'cable-hub'` is a hub in every other respect: a hidden machine plugged into it hears and injects what it wants, so the probes and mirrors of a grading work as on any hub, and the link state does not cross it. Choose it for a link a hidden machine listens to, and for a link an exercise cuts to show a silent failure (a BGP hold time, a RIP timeout, BFD).
- Exactly two machines that are not hidden: another count raises `ValueError` when the `NetScheme` is built (`network 'wan': a cable joins two visible machines, 3 are plugged into it`), so `sre check` reports it. No `vlans`, no console.
- A host whose engine makes no cable yet starts the lab with a hub in place of each `'cable'`, and `sre start` says so to a privileged caller. `cables_required = True` in the lab refuses the start there instead (see [Module-level Attributes](#module-level-attributes)).
- In a debug project the Networks tab gives its real type (*Cable* or *Cable-hub*), and the **Full Schema** draws the hub, its name in red, when a hidden machine is plugged into it (the line otherwise).

The whole of it is in [A cable between two machines](switches.md#a-cable-between-two-machines).

See `lab/sre/_DRAFT_dummy/switch_example.py` for a complete lab: the three types of network, access and trunk ports with a router on a stick, an open and a closed console, two states built on `switch_cmd()` and a grade reading the switch.

### Instructor-only texts — `instructor()`

`instructor(text, color=None, background=None)` marks a text as meant for the instructor: notes, remarks, the solution. It takes a plain string or a `tr()` text and combines with `+` like any other text:

```python
from SRE.lib_sre import NetScheme0, Grade0, instructor, make_tr

class NetScheme(NetScheme0):
    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = instructor(tr("""
            ### Solution
            - add the default route on `client`;
            - the `final` state does it.
            """, fr="""
            ### Corrigé
            - ajouter la route par défaut sur `client` ;
            - l'état `final` le fait.
            """)) + tr("Configure the routing.", fr="Configurez le routage.")

class Grade(Grade0):
    def grade(self):
        super().grade()
        self.question_text(
            title=tr("Gateway") + instructor(" (10.0.0.1)"),
            description=tr("Which gateway does the client use?")
                        + instructor(tr("\n\nAny notation is accepted."), color="#1a4fa0", background="#e3edff"))
```

- In a normal project the function ignores its argument: it returns an empty text, and nothing of it is written to `info.json` (which students can read).
- In a project in **instructor mode** (`sre start --instructor-mode <lab>`, `sre restore --instructor-mode <file>`, or `sre set-instructor-mode <running_lab>` on a running project — privileged only) the text is kept, and the GUI displays it in red on a light red background while its *Instructor mode* button is on. `color` / `background` (`'#rrggbb'` or a colour name) change the colours of one text; `params.instructor_text_color` / `params.instructor_background_color` are the defaults.
- A **debug project** (`sre start --debug-project`) keeps the text as well: the same button displays or hides it, so the texts can be checked while the lab is being written.
- In the **dark theme** of the GUI and of the web site the texts that name no colour take the pair of that theme (a light red on a dark red). A `color` / `background` pair given to a call is drawn as written in both themes: choose a pair that reads on its own, the text colour on its background.
- A question hash does not depend on the instructor texts (nor on the translations, see [Questions](#questions)): the answers stay attached when the mode is switched on a running project.

Rules:

- call `instructor()` from `NetScheme.__init__` (after `super().__init__()`) or from `Grade.grade()`. The mode of the project is not known while the module is imported, so a module-level call (`title`, `@sre_state(description=...)`, `Flavor.flavor_form`) always gives an empty text;
- use it for `self.informations` and for the titles and descriptions of the questions. The other texts (grade elements, state descriptions, files pushed to the machines) are plain text and would show the raw marks in instructor mode;
- a fragment is either inline text or one or several whole markdown blocks (paragraphs, lists, code blocks, tables). It is dedented on its own, so an indented triple-quoted block works whatever the indentation of the public text; it cannot be nested inside a list item of the public text;
- no `@@{field:regex}@@` form field inside a fragment (a student would not get the field);
- use `+` or `TranslatedText.format()` to combine texts, as with `tr()`: `%` and f-strings do not work on translated texts.

A text the **student** may ask for, one level at a time, is a hint: see [Hints](#hints--hint).

#### A lab file without the instructor texts — `sbin/strip-instructor`

The running system keeps the instructor texts away from students, but the lab file itself still holds them. `sbin/strip-instructor` writes the file without its `instructor()` calls, and with `--full` without its solution states either, for instance before handing a lab over:

```bash
sbin/strip-instructor lab/s4/mylab.py /tmp/mylab_public.py   # output file
sbin/strip-instructor lab/s4/mylab.py /srv/public_labs/      # existing directory → /srv/public_labs/mylab.py
sbin/strip-instructor -i /srv/public_labs/mylab.py           # replace the file itself
sbin/strip-instructor --full lab/s4/mylab.py /srv/public_labs/   # the solution states removed as well
```

- an `instructor(...)` operand of a `+` disappears with its operator (`instructor(tr("note")) + tr("public")` → `tr("public")`); a call standing alone becomes `''`;
- the `_TRANSLATIONS` entries of the `tr()` strings that only those calls used are deleted, in every language;
- `instructor` is removed from its `from ... import` when nothing uses it any more;
- formatting and comments are kept; the result is checked (it must parse and hold no `instructor()` call), otherwise nothing is written.

With `--full` (no short form) the file loses the states students cannot apply as well, so that it holds no solution any more:

- every `@sre_state` method is removed with its decorator, unless it is `initial`, a lifecycle state (`save`, `restore`: `sre save` / `sre restore` apply them) or user-allowed (`@sre_state(user_allowed=True, ...)`); the `_TRANSLATIONS` entries that only those methods used go with them, and `sre_state` leaves its import when no state is left;
- the `cheat_answers={...}` of the questions lose the entries keyed by a removed state (the whole keyword when no entry is left);
- a removed state that a kept method still uses (`self.final()` in `restore`) makes the file refused: move the shared code to a helper method, or make the state user-allowed.

The stripped lab behaves like the original outside the instructor mode. Limits:

- a text kept in a variable is not followed: with `note = tr("...")` then `instructor(note)`, the definition of `note` stays in the file. The script warns about such variables; write `note = instructor(tr("..."))` to have the text removed;
- with `--full`, the helper methods and the variables that only the removed states (or their `cheat_answers`) used stay in the file: a warning names them (`_solution_dhcpd_conf`, `q1_answers`…), to be removed by hand;
- comments are not examined, and only the lab file is processed (not the state directories of a directory lab: with `--full` a warning names the directory of a removed state standing next to a `srelab.py`);
- a question keeps its hash as long as the text the removed one was added to has the default language of the lab (the usual case: a `tr()` text; see [Questions](#questions)). Otherwise — a plain string to which only the instructor text gave languages — the archives of the stripped lab do not match the original lab in `sre re-eval`.

In instructor mode every state can be applied from the GUI, as in a debug project: the **Apply Configuration** tab also lists the states that are not `user_allowed` (in red), so the instructor can apply a `final` state in front of the class without making it available to students. The project also gets a **Log** tab listing what every applied state executed (`self.cmd()`, `self.file()`…, with outputs and exit codes), again only while the button is on.

### Numbered sections, references and table of contents — `info_subtitle()`, `info_toc()`

The headers of a course, its table of contents and the mentions of a section (`see section 7`) are computed, so that inserting a section renumbers nothing by hand. Four functions imported from `SRE.lib_sre`, like `tr()` and `instructor()`, emit plain-text *markers*; the numbers, the links and the table of contents are resolved when `info.json` is written, in every language, so there is nothing else to call:

```python
from SRE.lib_sre import NetScheme0, Grade0, make_tr, no_tr, info_subtitle, info_tag, info_ref, info_toc

tr = make_tr('fr')

class NetScheme(NetScheme0):
    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Sommaire**\n", en="**Contents**\n") + info_toc()
            + info_subtitle(tr("À quoi sert DHCP", en="What DHCP is for"), tag="why")
            + tr("""
Un serveur prête une adresse pour la durée d'un **bail** (section @@ref:lease@@).

### @@sec@@ Les acteurs

Trois rôles : @@tag:roles@@ client, serveur, relais.
""", en="""
A server lends an address for the duration of a **lease** (section @@ref:lease@@).

### @@sec@@ The actors

Three roles: @@tag:roles@@ client, server, relay.
""")
            + info_subtitle(tr("La vie d'un bail", en="The life of a lease"), tag="lease")
            + tr("""...""")
        )

class Grade(Grade0):
    def grade(self):
        super().grade()
        self.question_text(
            title=tr("Le bail", en="The lease"),
            description=tr("Lisez la section @@ref:lease@@ des Informations (les rôles : @@ref:roles:title@@).",
                           en="Read section @@ref:lease@@ of the Informations tab (the roles: @@ref:roles:title@@)."))
```

The student sees a **Sommaire** listing *1. À quoi sert DHCP*, *1.1. Les acteurs* and *2. La vie d'un bail* as links, the headers `## 1. À quoi sert DHCP`, `### 1.1. Les acteurs`, `## 2. La vie d'un bail`, the sentence *(section 2)* where the number is a link that scrolls the tab to the section, and in the question *Lisez la section 2 des Informations (les rôles : 1. À quoi sert DHCP)*.

| function | marker it returns | resolved form in the course |
|---|---|---|
| `info_subtitle(title, level=1, tag="")` | `\n\n## @@sec@@ Title\n\n` (`###` for `level=2`…), `## @@sec:tag@@ Title` with a tag | `## <a id="tag"></a>2. Title` (an untagged section gets the id `sec.2`) |
| `info_tag(tag)` | `@@tag:tag@@` | `<a id="tag"></a>`; a reference to it gives the number of the section it stands in and scrolls to the spot |
| `info_ref(tag)` / `info_ref(tag, title=True)` | `@@ref:tag@@` / `@@ref:tag:title@@` | `[2.1](#tag)` / `[2.1. Title](#tag)`; in a question text: `2.1` / `2.1. Title` (its browser has no anchor) |
| `info_toc(depth=None)` | `\n\n@@toc@@\n\n`, `@@toc:1@@` with a depth | a nested bullet list of `[2.1. Title](#tag)` links, every level or the first *depth* levels |

The functions return plain strings (a `tr()` title keeps its languages) that combine with `+` like any text. The markers may just as well be typed inside a `tr()` block — the natural form for a sub-section or a reference in the middle of a long text, and the only one inside a block holding literal braces, which `TranslatedText.format()` would refuse: `### @@sec@@ Sub-title` is numbered by its number of `#` (`##`: level 1, `###`: level 2…), `(section @@ref:lease@@)` becomes a link.

Rules:

- a header without a marker is not numbered, and a `#` header (the lab title) never is;
- a tag is made of letters, digits, `_` and `-`, in English like the identifiers of the lab, and is unique; a level cannot be skipped (no `####` right after a `##`);
- a question text may hold `@@ref@@` markers only; they give bare numbers;
- the headers read `1.`, `2.1.`, `2.1.3.`, a reference drops the final dot; a marker inside a fenced code block is left as it is;
- do not number a header inside `instructor()`: the numbers must be the same in and out of the instructor mode, so a `@@sec@@`, `@@tag@@` or `@@toc@@` standing inside an instructor fragment is dropped (a `@@ref@@` there is resolved);
- the languages of a `tr()` course must declare the same sections and tags in the same order;
- a question hash is computed from the marked title, so renumbering the course never detaches the stored answers.

`sre check` resolves the course as `sre start` does, prints its outline (number, title, tag of every section) and reports a bad marker, a level jump, a tag defined twice or unknown — in the course or in a question — and languages whose sections differ, as a `FAIL`. The `sre export` PDF keeps the numbers and the table of contents without the links.

### What a text may hold on the web site

The texts of a lab (the course, the description of a question, the texts of a form, a hint, an instructor fragment, what the lab says of its hints) and the `README.md` of a directory are markdown, and markdown lets HTML through. The Qt GUI shows what its text widget supports. The pages of the web site do not insert the HTML a pool host rendered: they build the text again from a list of what a text may hold and leave the rest out (*Security* in [Web front-end](web.md)). Everything markdown itself writes is on the list; this matters for HTML written by hand in a text:

- **kept**: paragraphs, headings, lists, tables (`colspan`, `rowspan`, the alignment of a column), `pre` / `code` (with the `language-…` class of a fenced block), `blockquote`, `hr`, `br`, the inline marks (`em`, `strong`, `b`, `i`, `u`, `s`, `del`, `ins`, `mark`, `small`, `sub`, `sup`, `kbd`, `samp`, `var`, `abbr`, `cite`, `q`), `span`, `div`, `details` / `summary`, `dl` / `dt` / `dd`, `a`, `img`, with the attribute `title` on any of them;
- a **link** is kept when it goes to an anchor of the text (`#tag`) or to an absolute `http://` / `https://` address; with any other address (a relative one, `mailto:`…) the text of the link stays, without the link;
- an **anchor** (`<a id="…">`, the ids of `info_subtitle()`) is kept when it is made of letters, digits, `_`, `.` and `-`, 64 at most; the page renames it and the links to it, so that it cannot be one of the ids of the page;
- a **style** keeps `color`, `background-color` (a colour name or `#rgb`, `#rrggbb`…) and `text-align`: what the instructor fragments, the hints and the tables use. No other property, and no class but those of these fragments;
- an **image** is shown only from a `data:` URI of a PNG, JPEG, GIF or WebP picture: no file of the lab tree is served and no picture is fetched from another address;
- **left out with what they hold**: `script`, `style`, `iframe`, `object`, `embed`, `textarea`, `select`, `audio`, `video`, `svg`, `math`; any other element (a `<form>`, a placeholder such as `<interface>` written outside a code span) is left out and the text inside it stays.

A placeholder between angle brackets belongs in a code span (`` `<interface>` ``): outside one, markdown takes it for an HTML element and its name is shown nowhere, in the GUI either.

## State methods

A *state* is a method of `NetScheme` decorated with `@sre_state`. The body of the method does not execute commands directly — instead, it **registers** operations (run a shell command, write a file, copy a file from the host, …) which SRE then applies in order against the running containers.

The `initial` state is always applied at `sre start` and is where the lab configures interfaces, launches services, and writes per-machine files derived from `Data`. Additional states are applied on demand with `sre state <running_lab> <state_name>`. Their main use case is the instructor's workflow: a state that brings the project into a fully-configured, all-questions-answered shape, so the grading code can be exercised end-to-end without going through the student workflow. Students see and can apply a state only if the module-level attribute `allow_user_states = True` **and** that state was decorated with `@sre_state(user_allowed=True)`.

```python
@sre_state(user_allowed=False)
def initial(self):
    """Always applied at sre start."""
    d = self.data
    self.cmd('router', f'ip addr add {d.ips.router} dev eth0')
    self.cmd('router', 'sysctl -w net.ipv4.ip_forward=1')
    self.file('client', '/etc/resolv.conf', f'nameserver {d.ips.router.ip}\n')

@sre_state(user_allowed=True, description=tr("Final config", fr="Configuration finale"))
def final(self):
    """Optional additional state; students can apply it via 'sre state'."""
    self.cmd('router', 'iptables -A FORWARD -j ACCEPT')
```

### Lifecycle states: `save` / `restore`

`NetScheme0` defines three *lifecycle* states that SRE applies itself: `initial` (at `sre start`), `save` (by `sre save`, just before the container filesystems are captured) and `restore` (by `sre restore`, on the new instance right after the containers have been redeployed from the saved filesystems). `save` and `restore` are empty by default and only matter for labs that set `allow_save_restore = True`.

A save captures **files only**: a restored container starts from its saved filesystem but nothing that `initial()` launched with `cmd()` is running any more. Relaunch those daemons in `restore()`:

```python
@sre_state()
def restore(self):
    self.cmd('server', 'service ssh start')
    self.cmd('server', 'service isc-dhcp-server start', allow_error=True)
```

Kathara's filesystem diff also leaves out `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`, `/run/` and `/tmp/`, and the addresses, routes and sysctls set with `cmd()` are gone too. The usual shape is a helper method that both `initial()` and `restore()` call (`lab/sre/traceroute.py`, `lab/sre/dhcp.py`).

The daemons the **students** started are unknown to the lab. The helpers of `state_helpers.py` record them in `save()` and relaunch them in a `multi_pass` `restore()`, which can read the record at step 1 and act on it at the next steps:

```python
from state_helpers import save_daemons, read_saved_daemons, restart_saved_daemons, forget_saved_daemons

@sre_state()
def save(self):
    for m in ('server', 'client'):
        save_daemons(self, m, ('dhcpd', 'dhclient'))       # process names, matched by pgrep -x

@sre_state(multi_pass=True)
def restore(self):
    self._runtime_config()                                  # what initial() sets up
    saved = {m: read_saved_daemons(self, m) for m in ('server', 'client')}   # step 1
    restart_saved_daemons(self, 'server', saved['server'], step=2)
    restart_saved_daemons(self, 'client', saved['client'], step=3)          # once the server answers
    for m in ('server', 'client'):
        forget_saved_daemons(self, m, step=4)               # the record is removed at the end
```

- `save_daemons()` writes `/var/lib/sre_saved_daemons` (`SAVED_DAEMONS_FILE`) in the container. It holds the interfaces that `ifquery --state` lists, and for each running process of those names its command line and the systemd service whose cgroup holds it.
- `read_saved_daemons()` returns a `SavedDaemons(ifup, processes)`. It is empty on the first pass of the state and when a machine has no record.
- `restart_saved_daemons()` does three things:
  - runs `systemctl start <service>` once per recorded service;
  - relaunches each process started by hand, detached, with the same command line (`setsid -f …`);
  - runs `ifup <iface>`, detached too, for each interface ifupdown had brought up. A process whose last argument is one of those interfaces is left to `ifup`: that is the dhclient of an `inet dhcp` stanza. Nothing waits for a lease: a dhclient whose server does not answer keeps its recorded lease only after its `timeout` (about 80 s measured with `ifup`).
- On a machine started with `entrypoint: "/sbin/init"`, systemd boots again on restore and may start a service at boot before the addresses exist. Run `WAIT_FOR_SYSTEMD_CMD`, stop the service (`systemctl stop …; pkill -x …`), and only then call `restart_saved_daemons()`.
- `lab/sre/dhcp.py` uses all of this: dhcpd on srv1 / srv2, dhcrelay on r1 (step 2), the clients (step 3).

What the students set **in the kernel** of a machine is lost the same way: a route typed with `ip route`, a parameter set with `sysctl -w`, what a counter of nftables has counted. `save_network_state()` records it in `save()` and `restore_network_state()` puts it back in `restore()`, on a step after the one that redoes the configuration of the lab:

```python
from state_helpers import save_network_state, restore_network_state

@sre_state(user_allowed=False)
def save(self):
    for m in self.get_machine_names():
        save_network_state(self, m, sysctls=('net.ipv4.ip_default_ttl',),
                           nft_tables=['probes'] if m == 'fw' else [])

@sre_state(user_allowed=False)
def restore(self):
    self._configure_network()          # the addresses, the routes and the tables of the start
    for m in self.get_machine_names():
        restore_network_state(self, m, step=2)
```

- The record is the directory `/var/lib/sre_saved_network` (`SAVED_NETWORK_DIR`) of the machine: `routes` (its IPv4 routes that are not those of its addresses, one per line as `ip route replace` takes them back), `sysctls` (`name = value`, loaded with `sysctl -p`) and one file per table of `nft_tables` (a name for an `ip` table, or a `(family, name)` pair), which `nft -f` loads in place of the table of the same name, counters included. The restored project removes it once it is put back; in the project that was saved it stays in the machines, and the next save writes it again.
- At the restore the routes the machine has by then, those `restore()` has just set again, are removed first and the recorded ones put back: a route the student had deleted stays deleted. A route that cannot be put back (its gateway is on a network the machine no longer has) is reported and the others are set.
- `files=('/etc/hosts', '/etc/resolv.conf')` records files that a save leaves out (both engines leave out these two and `/etc/hostname`) under `files/` of the record; at the restore they are written back in place (`cat >`, since under Docker they are mounts), over what `restore()` has just written. A file that was not there leaves no record. Paths are absolute, made of plain names.
- `mtus=True` records the MTU of every interface (`mtus`: one `name mtu` line each, from `ip -o link`); pass `mtus=True` to `restore_network_state()` too, which then sets them again (`ip link set dev … mtu …`) before anything else. It is opt-in on both sides so that the labs written before it register the same commands.
- `addresses=('lo',)` (interface names) records the IPv4 addresses of scope global of those interfaces (`addresses`: one `name address/prefix` line each, from `ip -o -4 addr show dev … scope global`): an address a student put on `lo` or took from it, which the lab cannot set again by itself. Pass `addresses=True` to `restore_network_state()` too, which then puts them back with `ip addr replace` (an address the lab has set again is left as it is; one no longer recorded is not removed) after the MTUs and before the routes. Opt-in on both sides, like `mtus`.
- `routes=False` records no route: for a machine whose routes come from a routing daemon (FRR), which computes them again once restarted. Its routes point at next-hop objects (`nhid 8`) that no longer exist after a restore, so `ip route replace` would refuse them, and routes put back by hand beside zebra's would be stale.
- The restore puts back, in this order, the MTUs (with `mtus=True`), the addresses (with `addresses=True`), the tables, the kernel parameters, the routes and the files, then removes the record; each part does nothing without its own record.
- A machine without a record is left as `restore()` made it: a save file made before the lab recorded anything still restores, as it did.
- Not kept: the addresses, the IPv6 routes, the rules of a table that is not named (the whole firewall: `save_firewall()`, below).
- `lab/sre/traceroute.py` uses it on every machine: the routes of its loop, the two kernel parameters of its last part and, on its firewall, the counter that tells a probe went through. Without it a project with every point came back with 74 of 100.
- `lab/sre/isis.py` uses it on its routers with `routes=False, mtus=True`: the fault of its troubleshooting part is an MTU, which the student may have set back. Its `save()` also runs `vtysh -c "write memory"` on each router, so that the running configuration of FRR, which the grade reads, is in `/etc/frr/frr.conf` when the files are captured, and its `restore()` starts FRR after the MTUs.
- `lab/sre/_DRAFT_misc/anycast.py` uses it on every FRR machine with `routes=False, addresses=('lo',)` (and `sysctls=('net.ipv4.fib_multipath_hash_policy',)` on the router of its ECMP bonus): the service addresses the students put on `lo`, remove or correct are the work of several parts. Its `restore()` sets the network of the start without them, puts the recorded ones back, starts unbound and FRR from the saved files, then the health checks that ran when the project was saved.

The **firewall** of a machine, nftables and iptables, is kept by its own pair of helpers. `save_firewall()` records it in `save()`; `restore_firewall()` loads it again in `restore()`, on a step after the one that redoes the configuration of the lab, then removes the record:

```python
from state_helpers import save_firewall, restore_firewall

@sre_state(user_allowed=False)
def save(self):
    for m in ('m1', 'm4'):
        save_firewall(self, m)

@sre_state(user_allowed=False)
def restore(self):
    self._start_config()               # addresses, routes, servers: no file of the students
    for m in ('m1', 'm4'):
        restore_firewall(self, m, step=2)
```

- The record is the directory `/var/lib/sre_saved_firewall` (`SAVED_FIREWALL_DIR`) of the machine:
  - `ruleset.nft`: `flush ruleset` followed by `nft list ruleset`, counters and the elements of the sets included (an empty ruleset is recorded as the `flush ruleset` line alone);
  - `tables/<n>`: each table on its own;
  - `iptables-nft.rules`, `iptables-legacy.rules`, `ip6tables-nft.rules`, `ip6tables-legacy.rules`: what `*-save -c` prints, keeping only the sections that hold a rule, a chain of the user or a policy other than `ACCEPT`.
  - A program that is not there leaves no file.
- At the restore the whole ruleset is loaded first, in one transaction: the tables of nftables and those iptables-nft made (`iptables` is iptables-nft: its rules are nft tables, `ip filter` with `INPUT`…).
  - nft refuses that listing when a rule uses an extension of iptables (`-m recent`, `-j LOG`…), which nft lists as `xt match "recent"` (`Error: unsupported xtables compat expression`). The ruleset is then emptied, iptables-nft rebuilds its tables, and each table nft can read is loaded in place of whatever is there.
  - So an nft table named like one of iptables (`ip nat` with a `prerouting` chain, as in the NAT lab) comes back as it was. `iptables-nft-save` only prints an empty section for it, which is not recorded.
  - The rules of iptables-legacy, which nft never shows, are restored in both cases.
  - The status is 1 when an iptables restore fails, or when nft refuses a table that no iptables record holds.
- The record is removed by the restore, whatever happened. In the machines of the project that was saved it stays (no code of the lab runs after the capture), and the next save replaces it.
- Record the firewall only on machines whose ruleset the lab empties at start. Under Docker a container also holds the nat table of Docker's embedded DNS, which would come back pointing at the port of the old container. For the same reason, sections whose rules all belong to `DOCKER_…` chains are not recorded.
- Not kept: arptables and ebtables rules that nft cannot read. A legacy table that holds Docker's rules beside the student's brings back Docker's old rules too.
- The four nftables labs (`lab/sre/nftables-filter1.py`, `nftables-filter2.py`, `nftables-nat.py`, `nftables-misc.py`) record the firewall of the machines the students configure, since their grader reads the ruleset in the kernel, never the students' files.
  - filter1 and filter2 also record `/etc/hosts` and `/etc/resolv.conf` with `save_network_state(files=…)` (filter2 grades the resolver of `int1`).
  - Their `restore()` runs the configuration of the start, which writes no file of the students: nat loads the rules given to `r2` / `r5` / `r6` from the lab's text instead of writing them into `/etc/nftables.conf`, which the students edit.

The **owner and mode of a directory** are lost too when something below it changed: a save (with either engine) archives the paths no other changed path lies below, and the restore makes the directories around them as tar does, owned by root, mode 755. A database whose data directory belongs to its daemon does not start any more, a home directory closed to the others or a setgid directory comes back open. `save_directories()` records, in `save()`, the mode, owner and group of every directory of the machine; `restore_directories()` puts back, in `restore()`, those that differ, before the services that use them are started again:

```python
from state_helpers import save_directories, restore_directories, WAIT_FOR_SYSTEMD_CMD

@sre_state(user_allowed=False)
def save(self):
    save_directories(self, 'server')

@sre_state(user_allowed=False)
def restore(self):
    self._configure_network()
    restore_directories(self, 'server')
    self.cmd('server', WAIT_FOR_SYSTEMD_CMD, timeout=60)
    self.cmd('server', 'systemctl restart mariadb apache2', timeout=120)
```

- The record is `/var/lib/sre_saved_directories` (`SAVED_DIRECTORIES_FILE`): one record `<d|f> <octal mode> <uid> <gid> <path>` per path, separated by NUL bytes, written by GNU `find -xdev` (the trees a save leaves out skipped). The program that puts it back (`RESTORE_DIRECTORIES_PATH`, stdlib Python) changes only the paths that differ, never follows a link, leaves a path that is no longer of its recorded kind, and removes the record.
- A machine without a record is left as the restore made it.
- The files keep their owner and mode across a save by themselves, so the record holds the directories only. `files_under=('/var/www',)` adds the files below the trees it names: it is for a host whose Kathara still changes them when a machine starts. Until 2026-12-07 the start-up of a machine ran `chmod -R 777 /var/www/*` with both engines (Kathara's start-up, which the Podman engine copied), after a restore had put the saved files back: every mode set below `/var/www` was lost. Neither engine does it any more (the fork of Kathara since its commit `a05e3a0`: a checkout gets it with `make venv`, a Debian install with the package `python3-kathara` of that commit); what the image has below `/var/www` now keeps the modes of the image too, and a lab that wants a file there writable by a daemon sets it itself.
- Used by the S103 server project of the IUT (MariaDB's `/var/lib/mysql`, `/work`, the homes and their `.ssh`, `/var/www/html`): without it a project with every point came back with 28.6 of 42 (MariaDB stopped on errno 13), then 41.5 once the directories were back (the web page left 777 by the `chmod` the start-up still ran then).
- Used by `lab/sre/ssh2.py` on its 11 machines (the homes and their `.ssh`, `~admin/ca`, the `incoming` directory of the chrooted SFTP account), whose `restore()` also writes again what `initial()` set outside the files: the addresses, `/etc/hosts`, `/etc/resolv.conf`, `/run/systemd/system`, the NAT of a router, then sshd, rsyslog and nginx. Its save file is encrypted (`save_key`: its `Data` holds the answers of the forms). Measured on s03 (Kathara on Docker, 2026-12-08): a project with every point (72 + 6) came back with 56 + 4. Only the six elements that need a process of the student were below their maximum: its tunnels and its multiplexing master, which the students reopen. Once they were reopened the project had 72 + 6 again, and a second save and restore gave the same. Without `save()` / `restore()` the project came back with 35 + 4: no daemon ran, and `.ssh` and `incoming` were owned by root, mode 755.

Lifecycle states are never user-allowed, never listed in the GUI, and `sre check` runs `save()` / `restore()` when the lab allows save/restore. `<srelab_dir>/save/` and `<srelab_dir>/restore/` are therefore reserved state-file directories (see [State file transfer](internals.md)).

### `@sre_state` decorator

| Parameter | Description |
|-----------|-------------|
| `user_allowed` | If `False`, students cannot apply this state themselves (only root/instructor can). |
| `description` | Human-readable label shown in the GUI (supports `TranslatedText` from `make_tr`). |
| `multi_pass` | If `True`, the state method is re-run before each step so that `self.cmd()` / `self.host_cmd()` return real results (see *Reading command results* below). Default `False`: the method is called once, as before. |

### Per-machine operations

These all register an op against a single machine and accept a `step=` parameter (see *Multi-step state setup* below).

| Method | Description |
|--------|-------------|
| `self.cmd(machine, command, step=1, timeout=120, default_value='', default_code=0, allow_error=False)` | Run a shell command inside `machine` (under `sh`, via `exetests.py`). Returns `(output, exit_code)` — a placeholder until the command has run, see *Reading command results*. Non-zero exit codes are reported on stderr unless `allow_error=True`. |
| `self.file(machine, path, content, permissions=0o644, owner="root:root", mtime=None, step=1)` | Create or overwrite a file inside `machine`. `content` may be `str` or `bytes`. |
| `self.append_to_file(machine, path, content, permissions=None, owner=None, mtime=None, step=1)` | Append to a file (creates it if missing). |
| `self.idempotent_append_to_file(machine, path, content, ..., step=1)` | Same as `append_to_file` but only appends if the file does not already end with `content` — safe to call repeatedly. |

### File transfer between host and container

| Method | Description |
|--------|-------------|
| `self.cp_from_host(src, machine, dest, owner="root:root", permissions=None, mtime=None, step=1)` | Copy a file from the host into `machine`. Relative `src` is resolved against `params.files_dir(running_lab_name)`. |
| `self.cp_to_host(machine, path, dest, step=1)` | Copy a file from `machine` back to the host, inside `params.files_dir(running_lab_name)`. `dest` is restricted to that directory. |

### Host-side operations

| Method | Description |
|--------|-------------|
| `self.host_cmd(command, step=1, timeout=120, default_value='', default_code=0, allow_error=False)` | Run a shell command on the **host** (not inside any container). Returns `(stdout, exit_code)` with the same contract as `cmd()`. Refused if `params.execute_commands_on_host is False`. |
| `self.host_callback(callable, step=1)` | Invoke a Python callable on the host at this step, with no arguments. Useful when the next steps need values computed in Python. |

### Switch operations

| Method | Description |
|--------|-------------|
| `self.switch_cmd(network, command, step=1, default_value='', default_code=0, allow_error=False)` | Run one command on the management console of the managed switch `network` (a network with `'mode': 'managed'`; `ValueError` otherwise). A word `@machine` in `command` is replaced by the number of the port the machine is plugged into, e.g. `port/setvlan @pc1 10`. Returns `(output, code)` with the same contract as `host_cmd()`: `code` is `0`, the error number given by the switch (`17`: the VLAN already exists) or `-2` when the command could not be run. See [Switches and VLANs](#switches-and-vlans). |

### Multi-step state setup — the `step` parameter

Every state-method operation accepts `step=N` (default `1`). When SRE applies a state it groups all registered ops by step and runs them in ascending order: every step-1 op finishes before any step-2 op starts. This matters when later ops depend on earlier ones being in place — for example writing a config file at step 1 and only restarting the service at step 2:

```python
@sre_state(user_allowed=False)
def initial(self):
    self.file('dns', '/etc/unbound/unbound.conf', conf, step=1)
    self.cmd('dns',  'systemctl restart unbound',    step=2)
```

Inside a single step the per-machine op order is preserved, and ops on different machines run in parallel. `host_cmd` / `host_callback` / `switch_cmd` for step `N` run, in registration order, *before* the container ops of step `N` (so a key generated on the host at step 1 can be copied into a machine at step 1).

Container commands registered with `self.cmd()` run under `sh` through `/usr/local/sbin/exetests.py`, the runner `Grade.test()` also uses: consecutive `cmd()` ops of one machine at one step are sent as a single batch, shell syntax such as `|`, `>>` or `&&` works, and each command is killed after `timeout` seconds (default `params.default_state_cmd_timeout`, 120 s; `0` disables the timeout; the exit code is then `-1`). A non-zero exit code is reported on stderr (hidden in `--user` mode) unless the call passes `allow_error=True`.

### Reading command results — `multi_pass=True`

`self.cmd()`, `self.host_cmd()` and `self.switch_cmd()` return `(output, exit_code)` with the same register-then-resolve contract as `Grade.test()`: the value is the placeholder `(default_value, default_code)` until the command has actually run. By default a state method is called **once**, before anything runs, so it only ever sees placeholders.

Decorate the state with `@sre_state(multi_pass=True)` to have SRE call the method again before each step: the call that registers the ops of step `N+1` sees the real results of steps `1..N`. The method runs `max_step + 1` times, like `grade()` during an evaluation: a final call after the last step sees the results of every command and is the natural place to copy them into `self.data`. Each call only contributes the ops of the step about to be applied; re-registering the ops of an earlier step is expected and harmless.

```python
@sre_state(multi_pass=True)
def initial(self):
    hostname, code = self.cmd('client', 'cat /etc/hostname', step=1)   # ('', 0) on the first call
    self.file('server', '/etc/motd', f'welcome {hostname.strip()}\n', step=2)
    self.data.client_hostname = hostname.strip()   # real on the final call; data.json is saved after initial()
```

Rules for a `multi_pass` state:

- **Consume a result at a later step than the command.** An op that uses a result (`file()`, another `cmd()`) must be registered by a call that runs after the command, i.e. at step `N+1` or later; a plain `self.data` assignment can simply rely on the final call. An op registered during the final call for a new, higher step extends the loop — another pass follows, exactly as a late `self.test(step=N)` extends `grade()`.
- **The method must be idempotent.** It runs several times: `print()` shows up once per pass, and anything random or filled in later must give the same answer on every pass. Wrap such values in `self.once(key, factory)`, which calls `factory()` the first time `key` is seen and returns the cached value afterwards (`pcap_gen.generate_pcap_tcp_example` does this for its ports and result dict).
- `self.step` is the number of steps already applied when the method runs (0 on the first call) and `self.max_step` the highest step registered so far.

`sre check` and `sre export` always call the method once and only see placeholders.

### Network config helpers (from `/opt/sre/lib/net_config.py`)

```python
from net_config import set_net_config_entry, set_sysctl, NetConfigEntry, SysctlConfig

# In initial():
set_net_config_entry(net_scheme=self, machine_name='router', nc_entry=[
    ([data.ips.router_lan], [(IPv4Network('0.0.0.0/0'), data.ips.gw)]),
])
set_sysctl(net_scheme=self, machine_name='router', sysctl_config={'ipv4.ip_forward': 1})
```

`NetConfig` is a list of interface entries; each entry is `([addresses], [(dest_network, gateway), ...])` or `'dhcp'` or `None`. An entry may hold both families (`[d.ips.pc, d.ips6.pc]`, routes to `IPv4Network('0.0.0.0/0')` and `IPv6Network('::/0')`): `set_net_config_entry` dispatches on the address family, and `get_net_config_from_topology(..., ipv6=True)` builds such entries — see [IPv6 labs](#ipv6-labs).

`set_ip_forward(net_scheme, machine_name, ip_forward, step=1)` and `set_ipv6_forward(net_scheme, machine_name, ipv6_forward, step=1)` set `net.ipv4.ip_forward` / `net.ipv6.conf.all.forwarding` (Kathara starts every machine with forwarding on in both families).

Persistent equivalents — these write to `/etc/network/interfaces` (one `inet static` and one `inet6 static` stanza per interface as needed) and `/etc/sysctl.d/99-sre.conf` so the config survives a container restart:

- `set_persistent_net_config_entry(net_scheme, machine_name, nc_entry)`
- `set_persistent_sysctl(net_scheme, machine_name, sysctl_config)`

### State helpers (from `/opt/sre/lib/state_helpers.py`)

Convenience functions called inside `@sre_state` methods:

```python
from state_helpers import (set_unbound_server, set_basic_unbound_server,
                           change_password, create_user,
                           hosts_file_content, create_hosts_file,
                           setup_simple_tcp_server, set_radvd, set_slaac_client)
```

| Function | Description |
|----------|-------------|
| `set_unbound_server(net_scheme, machine)` | Drop a permissive Unbound DNS config into `/etc/unbound/unbound.conf` and start the service. (Thin alias for `set_basic_unbound_server`.) |
| `set_basic_unbound_server(net_scheme, machine)` | Same as above; explicit name when you want to make the "basic / permissive" intent obvious. |
| `change_password(net_scheme, machine, username, password)` | Set a user's password via `chpasswd`. The password is written to a temporary file (never passed on the command line). |
| `create_user(net_scheme, machine, username, password, uid=None, gid=None)` | Create a user with `useradd` (if not already present) and set its password. `uid`/`gid` are passed as integers. The password is written to a temporary file; the username is passed via an environment variable to prevent shell injection. |
| `hosts_file_content(net_scheme, domain_extension, included=None, ips=None, separator="\t\t", ipv6=False, ips6=None)` | Return `/etc/hosts` lines for a set of machines. Each machine gets one line per network it is connected to (two lines if multi-homed, with `machine_net` naming). Addresses are read from `net_scheme.data.ips.*` by convention (`machine` for single-homed, `machine_net` for multi-homed), or from the `ips` dict if provided. `included` defaults to all visible machines. `ipv6=True` adds, after each IPv4 line, the IPv6 line of the machines that have an address in `net_scheme.data.ips6.*` (or in the `ips6` dict). |
| `create_hosts_file(net_scheme, domain_extension, machine_list=None, included=None, ips=None, separator="\t\t", ipv6=False, ips6=None)` | Write `/etc/hosts` to each machine in `machine_list` (defaults to all visible machines). Each file begins with standard loopback entries (`127.0.0.1 localhost`, `127.0.1.1 <machine>`, plus `::1` / `ff02::1` / `ff02::2` with `ipv6=True`) followed by the lines from `hosts_file_content()`. |
| `setup_simple_tcp_server(net_scheme, machine, port, answer, ip=None, ipv6=False)` | Start an idempotent daemon that answers `answer` to every TCP connection on `port`, bound to `ip` (IPv4 or IPv6, prefix stripped), to `0.0.0.0`, or to `::` (dual stack) with `ipv6=True`. |
| `set_radvd(net_scheme, machine, prefixes, step=1, *, rdnss=None, dnssl=None, min_rtr_adv_interval=3, max_rtr_adv_interval=10, adv_autonomous=True, adv_on_link=True, adv_router_addr=False, enable_forwarding=True)` | Write `/etc/radvd.conf` (`prefixes = {interface: [IPv6Network, ...]}`, interfaces as `'eth1'` or `1`, /64 prefixes for SLAAC) and start radvd, after enabling IPv6 forwarding. Returns the configuration text. |
| `set_slaac_client(net_scheme, machine, interfaces=None, step=1)` | Make the machine configure itself from router advertisements: `accept_ra=2` and `autoconf=1` on `interfaces` (default: every interface of the topology). Needed because Kathara starts the machines with forwarding on, which makes the kernel ignore RAs. |

## `Grade` class

`Grade` declares **what** the evaluator checks and **how** results are scored. It does not execute anything itself: every `self.test(...)` call merely registers a command. SRE then drives a multi-step loop (`run_tests()`) that calls `Grade.grade()` repeatedly, executing registered commands between passes and feeding their real results back into the next call.

```python
from SRE.lib_sre import Grade0

class Grade(Grade0):
    def grade(self):
        """Register tests, questions, and grade elements.
        Called multiple times per evaluation — must be side-effect-free."""
        super().grade()

        # Register a test: run a shell command in a container
        result, code = self.test('router', 'ping -c1 -W1 8.8.8.8', timeout=5)

        # Register a question (student's text answer)
        answer = self.question_text(
            title='Default gateway',
            description='What is the default gateway for the client?',
            default_answer='',
        )

        # Register a grade element and set its score
        self.add_grade_element('Connectivity', max_grade=4)
        if code == 0:
            self.set_grade('Connectivity', 4)
        elif '64 bytes' in result:
            self.set_grade('Connectivity', 2)

        self.add_grade_element('Gateway answer', max_grade=2)
        if str(self.data.ips.router.ip) in answer:
            self.set_grade('Gateway answer', 2)
```

### The grading lifecycle

`Grade.grade()` is **not** called once. It is called repeatedly by `run_tests()`, with the registered commands actually executed between calls. The loop is:

1. `self.step` starts at 0, `self.max_step` at 1. `load_answers()` reads the student's `answers.json`.
2. `reset_before_grade()` clears questions, grade rubrics, and section counters.
3. `grade()` is called.
   - `self.test(machine, cmd, step=N)` registers `cmd` under `(machine, N)` and returns `(default_value, default_code)` (i.e. placeholders) the *first* time it is seen.
   - If a call uses `step=K` larger than `self.max_step`, `max_step` is bumped to `K`, extending the loop.
   - `self.add_grade_element` / `self.set_grade` / `self.question_*` calls all register entries; they don't read any container state directly.
4. `self.step` is incremented to `N`. All commands registered at step `N` are bundled per machine into one `EXETESTS@@@cmd1@@@cmd2@@@…` env var and run inside each container in parallel (16-worker `ThreadPoolExecutor`, via `/usr/local/sbin/exetests.py`). The `test_switch()` commands for step `N` are then sent to the consoles of the managed switches, and the host-side `test_host()` commands run in parallel on the host.
5. Results are stored back into `self._tests[(machine, N)]`. The loop returns to step 2. On this pass, the registration calls for step `N` find the entry already populated and return the **real** `(stdout, exit_code)`; the code paths gated on those results now execute.
6. When `self.step > self.max_step`, the loop exits. The archive (zstd-compressed msgpack with all tests, answers, errors, and grade list) is written to `params.archives_dir` and to every directory in the module-level `archive_dirs`.

This has two consequences for `grade()`:

- **It must be side-effect-free.** It is run several times — at least twice (one registration pass, one result pass), more if you use multi-step tests. Never call `subprocess`, write to disk, or mutate global state inside it. All work goes through `self.test` / `self.question_*`.
- **`self.test()` returns placeholders the first time it is reached.** Code that branches on the return value (e.g. `if code == 0:`) executes both with the placeholder (no-op) and with the real result. Make sure the placeholder branch is harmless — it will execute, but its `add_grade_element` calls are wiped by `reset_before_grade()` before the next pass, so only the final pass's calls end up in the archive.

A worked two-step example: configure step 1 to perform a setup action, then read its effect at step 2.

```python
def grade(self):
    super().grade()
    self.test('router', 'systemctl restart bird', step=1)
    out, code = self.test('router', 'birdc show route', step=2)
    self.add_grade_element('OSPF routes', max_grade=5)
    if 'OSPF' in out:
        self.set_grade('OSPF routes', 5)
```

On the first call, both `self.test()` invocations register; both return placeholders. SRE executes the step-1 command (`systemctl restart bird`). On the second call, the step-1 test returns its real result; the step-2 test registers and returns its placeholder. SRE executes the step-2 command. On the third call, both tests return real results; `out` contains the routing table, the rubric is populated, and the loop exits.

### Grade parts

A *grade part* is a named group that bundles related rubric items together. Parts are **purely presentational**: they affect how grades are displayed in the GUI's *Evaluations* tab and in the PDFs produced by `sre outline` — each part is rendered as a labeled block with a **subtotal row** summing its elements. The overall total, the archive contents, and the marks returned by `mark_exo_eval()` / `mark_self_eval()` are unchanged.

Register a part with `self.add_grade_part(title, description='')` and pass the returned object as `grade_part=` to every element that belongs to it:

```python
def grade(self):
    super().grade()

    part1 = self.add_grade_part("part1", tr("Client DNS dig"))
    self.add_grade_element(title="dig_host1_a", max_grade=1, grade=int(host1_ok),
                           grade_part=part1, description=tr("dig — A de host1"))
    self.add_grade_element(title="dig_host2_a", max_grade=1, grade=int(host2_ok),
                           grade_part=part1, description=tr("dig — A de host2"))

    part2 = self.add_grade_part("part2", tr("Serveur DNS cache Unbound"))
    self.add_grade_element(title="unbound_running", max_grade=2, grade=int(unbound_ok),
                           grade_part=part2, description=tr("unbound actif"))
    # ...
```

Elements registered without `grade_part=` are shown ungrouped (above or between the parts, in registration order). Parts are rendered in the order they were registered with `add_grade_part()`. See `lab/sre/dns1.py` for a real-world example with three parts.

### Self-eval vs instructor-eval scope

Every `add_grade_element` call takes a `scope=` bitmask that decides which audiences see the element. Three values are defined in `params`:

| Value | Visible in |
|-------|-----------|
| `SELF_EVAL_SCOPE` (1) | Student self-eval only — `sre eval --auto-eval` (GUI **Start evaluation** button) |
| `EXO_EVAL_SCOPE` (2) | Instructor view only — `sre eval` (non-auto), `sre outline`, `sre sheet`, periodic exam-mode evals |
| `BOTH_EVAL_SCOPE` (3, default) | Both audiences |

The total mark reflects only the elements in the active scope: `mark_self_eval()` sums elements with `scope & SELF_EVAL_SCOPE`, `mark_exo_eval()` sums elements with `scope & EXO_EVAL_SCOPE`. The same `grade()` body can therefore produce a different total for a student self-eval than for the instructor's archive.

A common pattern is to register a **detailed rubric** for the instructor and a **coarse summary** for the student — enough feedback to know something is broken in a given part, without disclosing which individual check failed:

```python
from SRE import params

def grade(self):
    super().grade()

    part1 = self.add_grade_part("part1", tr("DNS resolution"))
    host1_ok = ...   # bool computed from self.test(...) results
    host2_ok = ...
    ptr_ok   = ...

    # Detailed rubric — only the instructor (and sre outline / sre sheet) sees these
    self.add_grade_element('dig host1 A',   max_grade=1, grade=int(host1_ok),
                           grade_part=part1, scope=params.EXO_EVAL_SCOPE)
    self.add_grade_element('dig host2 A',   max_grade=1, grade=int(host2_ok),
                           grade_part=part1, scope=params.EXO_EVAL_SCOPE)
    self.add_grade_element('dig host1 PTR', max_grade=1, grade=int(ptr_ok),
                           grade_part=part1, scope=params.EXO_EVAL_SCOPE)

    # Summary — what the student sees during self-eval
    all_ok = host1_ok and host2_ok and ptr_ok
    self.add_grade_element('part1_global', max_grade=1, grade=int(all_ok),
                           scope=params.SELF_EVAL_SCOPE,
                           description='Part 1 (combined)')
```

During the student's self-eval, only the `SELF_EVAL_SCOPE` element appears: one row per part with a pass/fail score (no need for grade parts there). 
During the instructor's evaluation, only the three `EXO_EVAL_SCOPE` rows appear. `scope` and `grade_part` compose freely — elements in the same part can have different scopes and will be subtotalled accordingly for each audience.

### Questions

Three kinds of questions, registered from `grade()` like the tests and shown in the Questions tab of the GUI and of the web front-end. The answers live in `answers/answers.json` under the hash of the question and come back as the return value of the registration call, on every pass of `grade()`.

| Method | What the student sees | Returns |
|--------|-----------------------|---------|
| `self.question_text(title, description='', default_answer='', ...)` | the description (markdown) above one free-text box | the text typed, or `default_answer` (`''`) before the first answer |
| `self.question_form(title, description='', ...)` | the description with one input in place of every `@@{field:spec}@@` marker | `{field: value}` with every field of the form, or `{}` before the first answer — read the fields with `.get()` |
| `self.question_dummy(title, description='')` | the description alone | nothing: a heading, an instruction block |

The three take `section=` (a prefix of the title, usually `self.section(level)`, see [Grade methods](#grade-methods)), `order=` (an integer sorting the questions in the tab; without it the questions get 100, 200, 300… in registration order, so `order=150` slips one between the first two) and `hash=` (the identity of the question in the answers file and in the archives: by default the SHA-256 of the title for a `question_text`, of the title and the description for the two others, so that a change of a form's description, a field spec included, detaches the stored answers unless `hash=` pins it; the instructor fragments and the numbering markers never count).

**Only the default language counts in a hash.** A text written with `tr()` gives the hash its text in the `default_language` of the lab, and nothing else: a translation may be added, corrected or removed at any time, the stored answers stay attached, and `sre re-eval` still finds them in the archives made before the correction. A text without the default language (a plain string, a text of another module) gives its first language, the one it is written in. Changing the text of the default language, or the `default_language` of the lab, changes the hash.

In the releases up to 0.19.0 every language of the texts counted. A question written in one language has kept its hash; one with a translation got a new hash, and what was stored under the former one is handled as follows:

- an evaluation (`sre eval`, `sre re-eval`, `sre check-eval`) looks for the answer under the hash of the question, then under the former hash. The answers of the older archives are therefore still graded, as long as no text of the question, translations included, changed since the archive was made — the limit those archives always had;
- the Questions tab only knows the hash of the question. A project that was running during the update of SRE, or that is restored from a save file made before it, shows its questions without their answers once `info.json` is written again (at the next evaluation). The former answers are still graded until the student types in the question: the new answer then replaces the former one for the whole question, every field of a form included. Update SRE when no project is running (`sre update` closes them all).

#### Fixing the hashes of a lab — `sbin/pin-question-hashes`

Rewording a question in the default language still gives it another hash, unless the lab names it with `hash=`. `sbin/pin-question-hashes` writes that keyword on every `question_text()`, `question_form()` and `question_dummy()` call of a lab file, so that the texts can change afterwards:

```bash
sbin/pin-question-hashes -n --diff lab/s4/mylab.py   # show what would be written
sbin/pin-question-hashes lab/s4/mylab.py             # write the hashes
sbin/pin-question-hashes --hash former -r lab/s4     # every lab file below a directory
```

The hash cannot be read from the source (section prefix, `tr()`, `format()`): the tool builds the lab without Docker, as `sre check` does, and matches each question `grade()` registers with its call in the file. It therefore executes the module of the lab, with the Python of SRE: the command sees to that, like `sbin/strip-instructor` and the translation tools (`/usr/bin/pin-question-hashes` with the Debian package). Any user may run it, without `sudo`; since the lab is built, the caller must be able to read what the lab imports, and `lib/` is closed to the students: an account that cannot read it is told so when a lab fails to import its helpers. `--hash` chooses the value:

| `--hash` | Value written | Answers already stored |
|---|---|---|
| `current` (default) | the hash the question has now (its texts in the default language) | still found, for those stored since SRE computes the hash that way |
| `former` | the hash of the releases up to 0.19.0 (every language of the texts) | still found, for those stored by these releases |
| `random` | 16 random hexadecimal characters | no longer found |

A question without translation has one hash, the same in the first two modes. With `hash=` an evaluation no longer looks under the former hash: for a lab whose archives were made by the releases up to 0.19.0, use `former` (with `current` the report counts the questions concerned). On the web front-end, the agents up to 0.19.0 refuse the answers of a question whose hash is not 64 characters long: `random` needs newer ones.

- **Texts depending on the drawn values.** The lab is built with several generated `Data`. A question whose hash differs from one to the other (an address drawn at random in its description) has a different hash in every project, which `sre re-eval` finds again from the `Data` kept in each archive: a fixed hash detaches the answers already stored for it. It is pinned like the others and named in the report; `--keep-variable` leaves it without `hash=`. A `question_dummy()` stores no answer: it is always pinned.
- **Calls left alone**, each named in the report: a call that already has `hash=` (a second run changes nothing), a call `grade()` does not reach or reaches several times (a loop, a helper method: give each question its own `hash=` by hand), a call without a plain title argument (`*args`, `**kwargs`).
- **Checks.** Formatting and comments are kept: `hash="…"` is written after the title, on a line of its own when the title ends its line. Before a file is written, the result must be the same program but for the added keywords, and its questions must have the expected hashes; otherwise the file is left unchanged and the exit status is 1.
- **Limits.** The lab is built with its default flavor: a call that only another flavor reaches is left alone, and a text that only changes with another flavor, or with the results of the tests, is not seen as depending on the drawn values.

**The fields of a form.** A form is a markdown description holding `@@{name:spec}@@` markers; the text between the markers is rendered like the description of a `question_text`, each input on a row of its own below the text before it (a checkbox at the end of the row of that text; see *Inline fields* below for an input on the row of its label). `name` is the key of the field in the returned dict (any characters but `:` and `}`, unique within the form; a final `~N` is the inline suffix, never part of the name); `spec` gives the kind of input:

| Marker | Input | Value returned |
|--------|-------|----------------|
| `@@{name:regex}@@` | single-line text, meant to match the regex entirely (`[0-9]+`, `.+`, `[0-9.]+/[0-9]+`…); an empty spec, `@@{name:}@@`, puts no constraint | `str`, `''` for an untouched field |
| `@@{name:+}@@` / `@@{name:+N}@@` | multi-line text of N visible lines (`params.default_form_field_lines` = 4 without N) | `str`, newlines kept |
| `@@{name:>a\|b\|c}@@` | dropdown of the options, behind a placeholder in a question form (below) | `str`, the option chosen, `''` for an untouched dropdown of a question form |
| `@@{name:Label A>>>a\|Label B>>>b}@@` | dropdown showing the labels | `str`, the value behind the label chosen |
| `@@{name:?}@@` / `@@{name:?true}@@` | checkbox, unchecked at first with `?` alone or `?false`, checked with `?true` | `bool` |
| `@@{name::Label}@@` | a button submitting the form — Flavor forms only (see [`Flavor` class](#flavor-class)); in a question form `:Label` is a regex | `bool`, true for the button pressed |

- The regex is a Python one, matched with `re.fullmatch()`. The GUI installs it as the validator of the input (a keystroke that can lead to no match is refused), the web front-end marks the input invalid (the `pattern` attribute, so the regex must be a valid JavaScript one too); in both cases the answer is saved as typed, a field left halfway or empty included, so the lab checks the value itself, as it does for a `question_text` answer.
- The options of a dropdown may hold spaces and accents; `|` separates them and `>>>` a label from its value, so neither can appear inside an option. The labelled form lets the student read a sentence while the lab compares a code.
- **The placeholder of a dropdown.** A question form saves all its fields as soon as one changes, so a dropdown the student never touched would be stored with its first option, which is often the right answer. In a question form (Qt GUI and web; not in a Flavor form) every dropdown therefore starts with an option of value `''` labelled *Please choose the correct answer* / *Veuillez choisir la bonne réponse* / *Bitte wählen Sie die richtige Antwort* (`params.form_choice_placeholder`, in the language the form is shown in). A lab writes nothing for it and never gives an option the value `''` (a dropdown that has one gets no placeholder); it grades a dropdown by equality with the right value (`answer == "right"`), never by ruling a wrong one out (`answer != "wrong"`, which scores for a blank answer too): `''` then reads like an absent answer. Neither the question hash nor the `choices` of `info.json` include it.
- **The order of the options.** They are shown as the lab writes them; a right answer always written first is soon known. `shuffled_choices(text, seed)` (from `SRE.lib_sre`) returns the text with the options of each dropdown in an order drawn from `seed` and the name of the field, the same in every language and at every evaluation. Draw the seed once per project in `Data.generate()` (`choice_seed: int = 0`, then `data.choice_seed = random.randint(1, 2**31)`): `0`, what a project started before the field existed loads, keeps the written order. Call it on the finished description, after `.format()`, and give the question a `hash=`, since its text then depends on the project. The answers are stored by value, so the grading does not change.
- The markers must be the same in every language of a `tr()` description: the field list is read from one of its values.

**Inline fields.** A single-line text or a dropdown takes a row of its own, as wide as the form, below the text before it. With `~N` after its name it is drawn on the row of its label instead, N characters wide (`~` alone: `params.default_inline_field_width` = 10 characters; a dropdown keeps the width of its options whatever N):

```python
description=tr("""
- ICMP message revealing each router: type @@{icmp_type~4:[0-9]+}@@, code @@{icmp_code~4:[0-9]+}@@
- Negotiated hold time: @@{hold~4:[0-9]+}@@ s
- Number of routers crossed: @@{routers:[0-9]+}@@
""")
```

shows `• ICMP message revealing each router: type [____] , code [____]` on one row and `• Negotiated hold time: [____] s` on the next, while `routers` keeps its full-width input below its text. The answers are read as `q.get('icmp_type')`, `q.get('icmp_code')`, `q.get('hold')`: the suffix is not part of the name, in the cheat answers and the archives either.

- An inline row is **one source line** of the description: the text of that line before its first inline field (the lines above are drawn above the row), the inline fields that follow each other without a newline with the text between them, and what follows the last one up to the end of the line. So write the label and its fields on one line; a label too long for the window wraps, the fields staying on its last line.
- A field without the suffix keeps a row of its own, also when it is written on the line of an inline field. On a checkbox, a multi-line text and a button the suffix is taken off the name and ignored.
- The GUI, the web front-end and the Flavor forms draw the rows the same way. A form without the suffix is drawn exactly as before.
- Adding the suffix changes the description, hence the hash of the question (see `hash=` above). A lab using it needs an SRE that knows it: an older one takes `icmp_type~4` for the name of the field.

```python
q = self.question_form(
    tr("Routing table of r1"),
    section=self.section(1),
    description=tr("""
    Default gateway of `r1`: @@{gw:[0-9.]+}@@

    Protocol that installed it: @@{proto:>static|ospf|bgp}@@

    The route is in the kernel table: @@{installed:?}@@

    Commands used: @@{commands:+4}@@
    """),
    cheat_answers={'final': {'gw': str(self.data.ips.gw.ip), 'proto': 'static',
                             'installed': True, 'commands': 'ip route'}},
)
self.add_grade_element(tr("Default gateway"), max_grade=2,
                       grade=2 if q.get('gw') == str(self.data.ips.gw.ip) else 0)
self.add_grade_element(tr("Protocol"), max_grade=1,
                       grade=1 if q.get('proto') == 'static' and q.get('installed') else 0)
```

### Hints — `hint()`

A question may come with **hints**, which its student asks for one level at a time. `hint(text, level=1, color=None, background=None)` (imported from `SRE.lib_sre`) marks a text of the **description** of a question as a hint. It takes a plain string or a `tr()` text and combines with `+`, as `instructor()` does:

```python
from SRE.lib_sre import Grade0, hint, make_tr

class Grade(Grade0):
    def grade(self):
        super().grade()
        answer = self.question_text(
            title=tr("Gateway"),
            description=tr("Which gateway does the client use?")
                        + hint(tr("\n\nLook at the routing table of the client."))           # level 1
                        + hint(tr("\n\nRun `ip route` and read the line `default`."), level=2),
            hash="gateway")
        found = answer.strip() == str(self.data.ips.router.ip)
        self.add_grade_element('gateway', max_grade=2,
                               grade=max(0, 2 - 0.5 * self.hints_used("gateway")) if found else 0)
        self.set_hints_text(tr("Hints taken: {n}. Each hint of a question costs half a point of that question.")
                            .format(n=self.hints_used()))
```

**What the student sees.** Above the text of a question that has hints, the Questions tab of the GUI and of the web site has a button *Show hint 1 of 2*. Each press shows one more level, at the place of the description where the lab wrote it, in green on a light green background (a light green on a dark green in the dark theme); once every level is shown the button reads *All hints shown*. A hint that was taken stays shown: in every page and window of the project, after a reload, and in a project restored from a save made afterwards.

**Levels.** `level=1` (the default) is what the first press shows, `level=2` what the second one adds, up to 99. Several texts may have the same level: they are shown together, each at its place. The levels of a question are 1, 2, … without a gap; `sre check` fails on a question with a level nobody could take. The levels are taken in order, and a level that was taken cannot be given back.

**The grading.** The lab decides what a hint costs, if anything:

| | |
|---|---|
| `self.hints_used(hash)` | the number of levels the student took of the question registered with `hash=hash`; never more than its description has |
| `self.hints_used()` | the same over the whole lab |
| `self.last_question_hash` | the hash of the question registered last: `self.hints_used(self.last_question_hash)` right after a question written without `hash=` |
| `self.hints` | the hints taken, oldest first: `[{"question": <hash>, "level": <n>, "at": <local time, ISO 8601>}]` |
| `self.set_hints_text(text)` | what the lab says of its hints and of their effect on the grade (markdown, a string or a `tr()` text; it may hold the numbers above) |

The numbers are those of the start of the evaluation and are the same at every pass of `grade()`. A re-evaluation (`sre re-eval`, `sre check-eval`) takes them from the archive.

A lab that computes the cost itself, as above, is the only one that knows it. A lab may instead **declare** the cost ([The cost of the hints](#the-cost-of-the-hints--hint_penalties), after this section): the student then reads it before taking a hint, and the reports show what the hints removed.

**The text of the lab.** With `set_hints_text()`, the text is shown above the table of the Evaluation tab, and before each hint: the student is asked *Show hint 2 of 3?* with that text and must confirm. Without it, a press shows the hint at once and the Evaluation tab says only *Hints taken: 1 of 3*. For a lab without hints nothing is displayed, with or without the call.

**What is recorded.** Each archive of a lab that has hints lists the hints taken when the evaluation ran, with the title of each question: the question, the level and the time (see the [archive format](internals.md)). `sre cat --hints` prints them; `sre sheet` and `sre outline` add a `hints` column and the PDF reports a table of them, the Watch and Archives pages of the web site show them. The reports of a lab without hints are unchanged.

**A hint that is not taken is not on the student's side.** `info.json`, which a student can read and which the web site serves, holds the levels taken and no other. A press of the button runs `sre hint` (see the [CLI reference](cli.md)), which writes the level in the private log of the project and then the text in `info.json`. So a hint may hold a real part of the solution.

Rules:

- call `hint()` from `Grade.grade()`, in the description of a `question_text`, `question_form` or `question_dummy`. A hint anywhere else (a title, `self.informations`) is shown to nobody, and `sre check` says so. Unlike `instructor()` it keeps its text in every project, so it may depend on `self.data`;
- a hint is inline text or one or several whole markdown blocks, like an instructor text, and holds no `@@{field:spec}@@` form field;
- `hint()` and `instructor()` do not nest: an instructor text inside a hint is left out of the hint (in every mode, so that the instructor reads the hint the student gets), and a hint given to `instructor()` becomes instructor text. Written side by side they are independent: `hint(a) + instructor(b)`;
- the hash of a question ignores its hints, as it ignores the instructor texts: adding, rewording or removing hints detaches no stored answer;
- write the same levels in every language of a translated description (`sre check` notes a difference);
- `color` / `background` (`'#rrggbb'` or a colour name) replace the green pair for one text, in both themes; `params.hint_text_color` / `params.hint_background_color` are the defaults.

In a **debug project** and in a project in **instructor mode**, the page of the instructor shows every level while its *Instructor mode* button is on, beside the instructor texts, and what the student took while it is off; the button of the hints still takes them one by one, for the project itself.

Who takes a hint: the student of the project, in the GUI or on the web site (the students of a [shared project](web-configuration.md#shared-projects) take them together); an instructor who opens a student's project reads the hints the student took and takes none. During an exam the hints work as outside one: whether a lab used in an exam offers hints, and what they cost, is the choice of its file (`no_hints = True`, below, turns them off without removing them).

**Turning the hints off.** `no_hints = True` at the top level of the lab file makes the lab ignore its hints, without removing any `hint()` call: for an exam built on a lab that has hints, or for a variant of such a lab.

```python
no_hints = True
```

For its students and for the grading the lab then has no hint:

- no question has a button, and nothing of a hint is written in the `info.json` of a student's project, not even a level taken before;
- `sre hint` refuses every question (*this question has no hint*);
- in `grade()`, `self.hints_used(...)` is 0 and `self.hints` is empty, whatever was taken; the text of `set_hints_text()` is shown nowhere;
- the archive of an evaluation has no `hints` key, as for a lab without hints: the reports get no hints column from it.

An instructor still reads the hints: in a debug project and in a project in instructor mode, every level is drawn while the *Instructor mode* button is on, beside the instructor texts, and nobody can take one. `sre check` says how many questions and levels are ignored; a gap in the levels is then a remark, not a failure, and a value that is neither `True` nor `False` fails the check.

The lab file is read by every command, so the attribute also applies to a project that is already running: its `info.json` is written again, without the hints, at its next evaluation or state. The log of the hints taken is left as it is: once the attribute is gone, they are shown and counted again. An archive graded again (`sre re-eval`, `sre check-eval`) by a lab that ignores its hints now is graded with none, and keeps the list of the hints its student had taken.

**Offering the first levels only — `max_hint_level`.** A whole number at the top level of the lab file caps the level of the hints the lab offers, without removing any `hint()` call: a gentle nudge for everybody and no more, or the full ladder for one group of students and its first step for another (with a [script that adjusts the parameters](#parameters-adjusted-at-the-start-of-a-project-adjust_parameters) of each project).

```python
max_hint_level = 1          # the first level of each question, and no other
```

For its students and for the grading, a question then has the levels up to that one and no other:

- the button offers them and stops there (*All hints shown*), the counts of `info.json` and of the Evaluation tab are those of the levels offered, and the text of a level above is written nowhere a student reads;
- `sre hint` refuses a level above it (*this question has 1 level(s) of hints*);
- `self.hints_used(...)` and `self.hints` count the levels up to it, and so do the [cost of the hints](#the-cost-of-the-hints--hint_penalties) (the values of `hint_penalties` beyond that level are never reached), the list of hints of the archive and the hints [taken from another project](#hints--hint) of the lab;
- `0` offers no level at all: for the students the lab has no hint, as with `no_hints = True`, which wins when both are set.

A level above the cap that a student took before the cap was set is neither shown nor counted, and the log of the hints taken is left as it is: without the attribute it counts again. An instructor still reads every level with the *Instructor mode* button of a debug project or of a project in instructor mode. `sre check` says what the cap does (`ok  max_hint_level = 1: the hints of a question are offered up to that level (4 question(s) have more)`), notes a cap in a lab without `hint()`, and fails on a value that is not a whole number, 0 or more.

**The hints of the other projects of the lab — `hint_transfer_period`.** The hints are taken per project, so a student who starts a lab twice could read every hint in one copy and answer in the other, where the hints read cost nothing. On the web site, and on every host of its pool, the hints therefore follow the student **where a hint costs points**: a hint taken in one project is taken in the other projects **of the same student and of the same lab file** in which a hint costs something, on whatever host they run, and in such a project of that lab started later. The portal carries them from one host to the other ([Web front-end](web.md), *Hints*); the project that receives a hint writes it in its own log, and from then on it is a hint of that project like the others: shown in the question with the values of that project, counted by `self.hints_used()` and by the [cost of the hints](#the-cost-of-the-hints--hint_penalties), written in its archives. The Evaluation tab says how many levels came this way (*Taken in another project of this lab: 2*) and the reports mark them.

**A project whose hints are free takes none.** There is nothing to escape in it, and all the student would see is a lab started again that shows hints nobody asked for. Such a project starts like a new one: each hint waits for its button, whatever its student took elsewhere and whatever the period below, and its archives and reports list the hints taken in that project alone. A hint costs something in a project when

- a grade element takes points off for the hints of a question ([The cost of the hints](#the-cost-of-the-hints--hint_penalties)): the `hint_penalties` of the lab, of the `titles.json` of its directory or of an [`adjust_parameters` script](#parameters-adjusted-at-the-start-of-a-project-adjust_parameters), taken by an element that names a question (`hints=`) or by order (`hint_penalties_by_order`), or the `hint_penalties=` of one element; in the self-evaluations or in the other evaluations, either is enough;
- or the lab counts the hints itself in `grade()` (`self.hints_used()`).

Letters in place of the grades of a self-evaluation (`no_mark_on_self_grade`) change nothing either way: a penalty counts with them, and numbers without a penalty leave the hints free. Penalties that are all 0, penalties that no grade element takes, penalties on levels that `max_hint_level` does not offer and a text about the hints (`set_hints_text()`) are not a cost. The rule is per project, not per question: as soon as one hint costs points in a project, it takes every hint its student took elsewhere, those of its questions whose hints are free too. It is asked each time hints are given to the project, like the period: a lab file may have free hints under one name and penalties under another (the attributes a directory gives its labs), and only the projects started under the second name take the hints of the others, those taken for nothing under the first name included.

How far back a project looks is the choice of the lab:

```python
hint_transfer_period = "4h"          # the default of the site (params.default_hint_transfer_period)
hint_transfer_period = "30m"         # a number of seconds, or "90s", "30m", "4h", "2d"
hint_transfer_period = "infinity"    # whenever the hint was taken
hint_transfer_period = 0             # this lab takes no hint from another project
```

A project takes the hints its student still had before them **that long before the project started**. A hint stays on the screen of the project it was taken in, so what counts is the last time the student had that project before them, not the time the hint was taken:

- **a project of the web site** shows its hints as long as its student uses it: the period runs from their **last action** in it (typing in a terminal, an answer, an evaluation, a state, a hint, a key, a click or the wheel on its page: the *Last action* column of the Watch page), whether the project was closed then or left running. With `"4h"`, a lab done again the next day starts without hints, also when the copy of the day before ran all night and was closed in the morning; a lab started again an hour after the student last worked in the first copy starts with them, and so does a second copy started while they work in the first;
- **a project of the Qt GUI** of a workstation shows its hints as long as it runs (nothing tells when its student last used it): its hints always count while it runs, and for the period after it was closed;
- a project that was given a hint shows it in its turn: that hint counts for the other projects of the lab like one taken in it, and a project that gets it from there records that project and the time the hint reached it;
- a student who comes back to a copy they had left has its hints before them again: their other copies of the lab are given those hints then;
- a project never loses a hint, and a hint taken in another project while this one runs always counts.

Two projects are copies of one lab when they run the same lab file, links resolved (a lab reached through two directories is one lab); the flavor and the drawn values do not matter. A hint is found again by the hash of its question, so a question whose hash depends on the drawn values (a title or a text holding a value of `Data`) cannot be matched in another copy: `sre check` builds the lab twice and names such questions; give them a fixed `hash=` ([Questions](#questions)). Levels are passed on, not texts: the second copy shows its own text of that level.

The attribute may be set for a directory of labs in its `titles.json` ([the attributes a directory gives its labs](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes)): `"@attributes": {"*": {"hint_transfer_period": "infinity"}}` for a graded session, `0` for a directory whose hints cost points and must not follow the student all the same (a directory of free exercises needs nothing: its projects take none). `sre check` prints what the lab does (`ok  hint_transfer_period: a project of this lab takes the hints its student took in another project of the lab, since 4 h before its own start (the '4h' of the site)`, or, for a lab none of whose hints costs anything, `ok  hint_transfer_period: the hints of this lab are free, so a project of it takes no hint from another project of its student (where they cost points, it takes them, since 4 h before its own start; the '4h' of the site)`) and fails on a value that is no period.

Limits: the hints belong to a running project, and what follows the student is what the portal of the web site saw. A host that is not in the pool of a web site, or whose agent is stopped, passes nothing on: there, a student who closes the project and starts the lab again has taken none. A hint taken in the GUI of a pool host reaches the other projects a few seconds later (at the next status of its host), one taken on the web site at once. The last action of a student on the web site is known to within five minutes (a project counts as used for five minutes after it), and reading is no action: a hint read on a page left open, without a key, a click or the wheel, was last seen when its student last touched that page. A project restored from a save has the hints taken before that save (`sre check` notes it for a lab with `allow_save_restore = True`) and is given those of the student's other projects of the lab like any project. Nothing follows a student from one account to another, nor from the screen of a classmate. A grade that depends on the hints should therefore not be the only reason to keep a project.

### The cost of the hints — `hint_penalties`

The [hints](#hints--hint) of a lab are free unless the lab says what they cost. A lab declares a **penalty per level of hints**, taken from the grade elements of the question:

```python
hint_penalties = ["20%", "35%", "50%"]          # at the top level of the lab file: level 1, level 2, level 3

class Grade(Grade0):
    def grade(self):
        super().grade()
        answer = self.question_text(title=tr("Gateway"), hash="gateway",
                                    description=tr("Which gateway does the client use?")
                                                + hint(tr("\n\nLook at the routing table of the client."))
                                                + hint(tr("\n\nRun `ip route`."), level=2))
        found = answer.strip() == str(self.data.ips.router.ip)
        self.add_grade_element('gateway', max_grade=2, grade=2 if found else 0, hints="gateway")
```

With one level taken the element `gateway` counts for 80 % of its grade, with both for 65 %. The grade given to the element stays the grade obtained (2): the penalty is stored beside it, shown in its own column, and removed in every total and mark.

**The values.**

- A list has one value per level: the **whole** penalty once that level is taken. With the list above, levels 1 and 2 cost 35 %, not 55 %. A level beyond the end of the list costs the last value.
- A value is a percentage of the grade obtained (`"20%"`) or a number of points (`0.5`). A list holds one kind, and its values never decrease; a percentage is 100 at most, points are 0 or more.
- `hint_penalties = [0.5, 1]`: half a point for the first level, one point in all for two or more.
- **Self-evaluations and the other evaluations** may cost differently: `hint_penalties = {"self": ["10%"], "exo": ["20%", "35%", "50%"]}`. `"self"` is the evaluation a student starts; `"exo"` is every other one (the periodic evaluations, the instructor's, the last one of a closing project, those of an exam), which is what the reports count. A kind left out is free; a list alone holds for both.

**Which grade elements.** A penalty applies to the grade elements that **name the question**:

| | |
|---|---|
| `add_grade_element(..., hints="gateway")` | the hints of the question registered with `hash="gateway"` cost on this element |
| `add_grade_element(..., hints=["gateway", "mask"])` | several questions: their penalties add up |
| `add_grade_element(..., hints=self.last_question_hash)` | the question registered just before, for one written without `hash=` |
| `add_grade_element(..., hints="gateway", hint_penalties=[1, 2])` | this element has its own penalties (a list or a table, as the attribute), in place of those of the lab |
| `add_grade_element(..., hints="gateway", hint_penalties=[])` | the hints cost nothing on this element |

An element that names no question loses nothing, so in a lab that only sets the attribute the hints are still free. To link the elements to the questions **by their order** instead of naming them, add

```python
hint_penalties_by_order = True
```

at the top level of the lab file: an element written without `hints=` then takes the questions registered since the grade element before it. A question followed by three elements costs on the three; two questions followed by one element both cost on it. `hints=` still wins for the element that has it, and `hints=()` says *no question* for one element. A lab may also set no attribute at all and give `hint_penalties=` to some elements only.

**What is removed.**

- A percentage removes that share of the grade obtained; points are removed as they are, **on each element concerned** (a question that costs `[0.5]` on three elements costs up to 1.5 point).
- The penalties of several questions named by one element add up, up to 100 % or up to the grade.
- A penalty never takes more than the grade obtained: **no element goes below 0 because of hints**, and an element graded 0 or below loses nothing. An element whose `max_grade` is 0 (one that only takes points off) has no penalty.
- A bonus element may have a penalty like any other. An element of one scope only (`scope=`) has the penalty of that scope.
- Amounts are counted to the hundredth of a point.

**What the student reads.** Beside the button of the hints, before each level: *Penalty with this hint: -20% of the points of this question*, then *Penalty with this hint: -35% of the points of this question (now: -20% of the points of this question)*, then *Penalty of the hints taken: …*. When the two kinds of evaluation cost differently both are told (*… in a self-evaluation, … in an evaluation by the instructor*). A cost in points reads *-0.5 on the grade of this question*, or *-0.5 on each of the 3 graded elements of this question*. A cost alone asks no confirmation: the student is asked first only when the lab also gives a text with `set_hints_text()`, and that question then shows the cost too. A lab may write this sentence itself, per level, for the whole lab or for one question: [The words beside the hint button](#the-words-beside-the-hint-button--hint_messages), after this section.

**The Evaluation tab and the reports.** For a lab that has such penalties, the evaluation table has two more columns after the grade: **Hints**, the penalty of the element (`-20%` or `-0.5`; empty while no hint of its questions is taken), and **Final grade**, the grade less the penalty. The subtotals and the total show the sum of the grades, the points removed and the sum of the final grades; the mark, which counts the final grades, is written in that column.

| Element | Grade | Hints | Final grade | Max grade |
|---|---|---|---|---|
| gateway | 2 | -35% | 1.3 | 2 |
| mask | 1.5 | -0.5 | 1 | 2 |
| **Total** | **3.5** | **-1.2** | **2.3** | **4** |

In a debug project the table has the three columns for each kind of evaluation (*self Grade*, *self Hints*, *self Final*, *exo Grade*, *exo Hints*, *exo Final*). The PDF reports of `sre outline` have the same two columns (*Hints*, *Final*), `sre sheet` and the summary of `sre outline` a `hint_penalty` column with the points removed, `sre watch` the two columns in its grades screen. Each archive of such a lab also tells what the evaluation would have given had the student taken no hint (the sum of the grades obtained and its mark: the keys `total_grade_without_hints_…` and `mark_without_hints_…` of the [archive](internals.md#archive-format)), which the instructors read in the column `W/O HINTS` of `sre watch`, in the spreadsheets of `sre sheet` and `sre outline`, and in the *Grade without hints* column of the Watch and Archives pages of the web site; the students are not shown it, and no PDF report has it. A lab without penalties has the tables and reports of before, and so has a lab whose penalties are for the self-evaluations only in everything built from the archives (reports, the Watch and Archives pages): those show the evaluation as an instructor counts it.

A self-evaluation shown in letters (`no_mark_on_self_grade = True`) has no number, so no penalty column either: the letter is the one of the grade obtained. The penalties are still counted in the archive, in the marks and in the reports, and the cost is still told beside the button.

**With the other tools of the hints.** `self.hints_used()` and `set_hints_text()` work as before; a lab that subtracts points itself with `hints_used()` and also declares penalties makes its students pay twice, and `sre check` says so. `no_hints = True` ([Hints](#hints--hint), *Turning the hints off*) turns the penalties off with the hints. Both attributes may be set for a directory of labs in its `titles.json` (see [the attributes a directory gives its labs](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes)).

`sre check` lists, for each question, what each level costs and on how many elements; it fails on penalties that cannot be read (in the attribute or in `add_grade_element()`) and on a `hints=` that names no question or a question without hints, and notes penalties shorter than the levels of a question, questions whose hints stay free while others cost, and an element that gives no points. Outside `sre check`, a `hint_penalties` attribute that cannot be read is told in the errors of the evaluation and the hints are counted as free; a faulty `hint_penalties=` or `hints=` argument raises (`ValueError`, `TypeError`).

A re-evaluation (`sre re-eval`, `sre check-eval`) computes the penalties with the lab as it is now and the hints the archive lists; `sre check-eval` reports a penalty that changed (`'gateway': hint penalty 0.4 → 0.7`).

### The words beside the hint button — `hint_messages`

The sentence beside the button of the hints is written by `sre` from the cost the lab declares ([The cost of the hints](#the-cost-of-the-hints--hint_penalties), *What the student reads*). A lab may write it itself: a message **per level**, for the whole lab, and other messages for **one question**. The cost stays declared once, in `hint_penalties`; a message names it with a placeholder, which `sre` fills.

```python
hint_penalties = ["20%", "40%", "60%"]
hint_messages = [                                   # at the top level of the lab file
    tr("Using this hint costs {penalty} of the points of this question."),
    tr("This hint brings your penalty from {penalty_now} to {penalty} (hint {level} of {levels})."),
]

class Grade(Grade0):
    def grade(self):
        super().grade()
        ...
        self.question_text(title=tr("Gateway"), hash="gateway", description=...)        # three levels of hints
        self.add_grade_element('gateway', max_grade=4, grade=..., hints="gateway")
        # a question whose hints cost more, with its own message
        self.question_text(title=tr("Mask"), hash="mask", description=...,              # two levels
                           hint_messages=tr("This question counts more: {penalty} point here."))
        self.add_grade_element('mask', max_grade=4, grade=..., hints="mask", hint_penalties=[1, 2])
```

On the first question a student reads *Using this hint costs 20% of the points of this question.*, then, once the first level is taken, *This hint brings your penalty from 20% to 40% (hint 2 of 3).*, then *… from 40% to 60% (hint 3 of 3).* On the second: *This question counts more: 1 point here.*, then *… 2 point here.*

**The messages.**

- `hint_messages` is a text, or a list with **one text per level**. A text alone holds for every level. In a list, a level beyond its end takes the last text, and an empty text (`""`) means *the sentence of `sre` at that level*.
- A text is a string, read as written in the default language of the lab, or a `tr(...)` text.
- `hint_messages=` on `question_text()`, `question_form()` and `question_dummy()` gives one question its own messages, written the same way, **in place of** those of the lab. `None`, the default: the messages of the lab. `[]` or `""`: no message for this question, the sentences of `sre`.
- A message is **plain text** on one line: no Markdown and no HTML (what is written is shown as it is), line breaks and repeated spaces folded into one space, 400 characters at most. A `hint()` or `instructor()` text put in a message is taken out of it: a message is read by every student, before the level is taken.

**The placeholders**, filled when the message is shown, for the level the button takes:

| Placeholder | Filled with | Examples |
|---|---|---|
| `{penalty}` | the whole penalty once this level is taken, as an amount alone | `40%`, `0.5` |
| `{penalty_now}` | the penalty of the levels already taken, as an amount alone | `20%`; `0%` or `0` while none is taken |
| `{cost}` | the same as `{penalty}`, in the words `sre` writes | *-40% of the points of this question*; *-0.5 on each of the 3 graded elements of this question* |
| `{now}` | the same as `{penalty_now}`, in those words | *-20% of the points of this question*; *nothing* while none is taken |
| `{level}` | the level the button takes | `2` |
| `{levels}` | the number of levels of hints of the question | `3` |

- The amounts are those of `hint_penalties` (or of the `hint_penalties=` of the grade element), so **a message never repeats a number**: when the cost changes, in the lab file, in a `titles.json` or by a script, the message follows.
- The fixed words (`{cost}`, `{now}`) are in the language of the reader, and so is the amount: `20 %` with its no-break space in French and in German.
- `{penalty}` and `{penalty_now}` are an amount alone **when one number tells the penalty**: a percentage that is the same in a self-evaluation and in the other evaluations and on every grade element concerned (they need not be the same elements in both: one that the instructor's evaluation alone grades changes nothing), or points on one grade element. Otherwise (other values under `"self"` and `"exo"`, grade elements that lose differently, points on several elements, hints that are free) they are written as `{cost}` and `{now}` are. `sre check` names the questions where this happens: write `{cost}` there, or give the question its own message.
- A name between braces that is none of these is shown as written (`{points}` stays `{points}`), and `sre check` notes it. There is no escape: `{{penalty}}` shows `{20%}`.

**Which sentence a student reads** before level *N* of a question:

1. the message of **the question** for that level, whatever its hints cost; also for hints that are free (*This hint is free.*);
2. else the message of **the lab** for that level, when that level costs something on this question, in a self-evaluation or in the other evaluations. The messages of the lab are not shown on a question whose hints are free;
3. else the sentence of `sre`: *Penalty with this hint: …*, and nothing for a level that is free.

Once every level of a question is taken, the student reads the sentence of `sre` (*Penalty of the hints taken: …*). In the list of a question an empty text is rule 3 for that level, not the message of the lab. A message asks no confirmation by itself; the question a lab with `set_hints_text()` asks before a hint shows the same sentence as the bar.

**A lab without `hint_messages` is as before**: the sentences of `sre` beside its buttons, the same `info.json`, the same lines of `sre check`. Messages change what is read beside the button and nothing else: not the grades, nor the archives, nor any report.

**With the other settings.** `no_hints = True` turns the messages off with the hints, and `max_hint_level` caps the levels a message is shown for (`{levels}` is the number of levels offered). `hint_messages` may also be given to the labs of a directory by its `titles.json` and to one project by an [`adjust_parameters` script](#parameters-adjusted-at-the-start-of-a-project-adjust_parameters), for example beside the `hint_penalties` that make the hints of a lab cost there; in a `titles.json` a text is a string or a table of languages:

```json
"@attributes": {
    "dhcp.py": {
        "hint_penalties": ["20%", "40%"],
        "hint_penalties_by_order": true,
        "hint_messages": [{"en": "This hint costs {penalty}.", "fr": "Cet indice coûte {penalty}."},
                          {"en": "From {penalty_now} to {penalty}.", "fr": "De {penalty_now} à {penalty}."}]
    }
}
```

`sre check` prints, for each question, the sentence a student reads before each level, in the default language of the lab and with the placeholders filled (the questions that read the same are on one line):

```
         beside the hint button of 'Gateway': before level 1: 'Using this hint costs 20% of the points of this question.'; before level 2: 'This hint brings your penalty from 20% to 40% (hint 2 of 3).'; before level 3: …
         beside the hint button of 'Mask': before level 1: 'This question counts more: 1 point here.'; before level 2: …
  ok  hint messages: the lab wrote the text shown beside the button of the hints (2 wording(s))
```

It fails on a `hint_messages` attribute that cannot be read, and notes messages of the lab in a lab none of whose hints costs anything (none is shown), more messages than levels, a name between braces that is no placeholder, a `{penalty}` or `{penalty_now}` that no single number tells, a `hint()` or `instructor()` text in a message, messages on a question without hints, and messages in a lab that says `no_hints = True`. Outside `sre check`, a `hint_messages` attribute that cannot be read is told on the error output of the commands an instructor runs, and the sentences of `sre` are shown; a faulty `hint_messages=` argument raises (`ValueError`).

### Cheat answers

`cheat_answers` on `question_text` / `question_form` maps a state name (e.g. `'final'`) to an answer: a string for a `question_text`, a `{field: value}` dict for a `question_form` (the values typed as the form returns them: `str`, `bool` for a checkbox, the value of a dropdown). When the student has applied that state, the cheat answer is used instead of the student's actual input. Useful when the instructor's `final` state should produce a fully-passing evaluation.

### Letter grades vs numeric marks

By default, marks are numeric, scaled to `params.default_maximum_mark`, and rounded to one decimal. Set `self._use_numerical_marks = False` (per instance, inside `grade()` or earlier) to switch to letter grades on the **total**: `A+ ≥ 18/20`, `A ≥ 16`, `B ≥ 14`, `C ≥ 12`, `D ≥ 10`, else `F`.

Per-element letter conversion (`OK` / `MEH` / `FAIL`) is also available via `GradeElement.to_grade_letter()` — full marks → OK, partial → MEH, zero → FAIL.

### Bonus elements

`self.add_grade_element(..., bonus=True)` registers a *bonus* element: its grade counts in the totals, but its `max_grade` does not (neither in the grand total nor in the subtotal of its `GradePart`), so the mark is computed against the non-bonus maximum only. As soon as a scope holds a bonus element, its mark is capped at `_maximum_mark`: bonus points make up for lost points but never push the mark above the maximum (a lab without bonus elements keeps its usual, uncapped mark). The reports still show the `max_grade` of a bonus element, with the word "Bonus": `2 (Bonus)` in the Max column of the GUI Evaluations tab, of the `sre outline` PDFs, of the `sre sheet` Questions sheet and of the `sre watch` screens; the `--bonus-in-prefix` flag of `sre outline` / `sre sheet` / `sre watch` writes `Bonus: <label>` before the label instead and leaves the Max column numeric.

```python
part = self.add_grade_part('ebgp', tr("Part 2: eBGP sessions"))
self.add_grade_element('ebgp_md5', max_grade=1, grade=int(md5_ok), grade_part=part, bonus=True,
                       description=tr("bonus: the r3-ispb session is MD5-authenticated on both sides"))
```

### Overriding `mark_exo_eval()` to adjust the overall mark

The overall mark stored in the archive (and surfaced by `sre outline`, `sre sheet`, and `sre cat`) is produced by `Grade.mark_exo_eval()`. The default implementation is:

```python
def mark_exo_eval(self):
    return self._compute_mark(self._total_grade_exo_eval, self._total_max_exo_eval)
```

i.e. `ceil(10 · maximum_mark · total_grade / total_max) / 10` in numerical mode, or the A+/A/B/C/D/F letter in letter mode. `_total_grade_exo_eval` / `_total_max_exo_eval` are the sums over every `add_grade_element` that contributes to the instructor's view (i.e. excluding self-eval-only rubrics). `mark_self_eval()` is the counterpart used during student self-evaluations.

Override `mark_exo_eval()` (and/or `mark_self_eval()`) on the `Grade` subclass when you want a non-default scale — typically because the maximum of the rubric does not match the intended denominator. Common reasons:

- **Fixed denominator.** The exam was designed against an absolute target (e.g. 39 points). The rubric may sum to more, but you want the mark expressed against that fixed value. Replace `_total_max_exo_eval` with the constant, and cap at `_maximum_mark` so bonuses don't push above the cap:

  ```python
  import math

  class Grade(Grade0):
      def mark_exo_eval(self):
          if not self._grade_list or self._total_max_exo_eval == 0:
              return None
          return min(self._maximum_mark,
                     math.ceil(10 * self._maximum_mark * self._total_grade_exo_eval / 39) / 10)
  ```

- **Bonus / penalty handling.** Bonus questions are better registered with `bonus=True` (see [Bonus elements](#bonus-elements)): no override needed. Penalty rubrics registered with `max_grade=0` (so they only subtract) don't enlarge the denominator either — but if you want them to *not* subtract below zero, clamp `total_grade` before scaling.

`mark_exo_eval()` is called once at the end of `run_tests()`, after every pass of `grade()` and after `compute_total()`. By that time `self._grade_list`, `self._total_grade_exo_eval` / `_total_max_exo_eval`, `self._maximum_mark`, and `self._use_numerical_marks` are all final, so the override is free to read them. Return `None` to signal "no mark" (shown as blank), a `float` for a numeric mark, or a string for a letter grade.

### Grade methods

| Method | Description |
|--------|-------------|
| `self.test(machine, command, step=1, timeout=20, allow_error=False, default_value='', default_code=0)` | Register a command in a container; returns `(stdout, exit_code)` (placeholder on first pass, real result on subsequent passes). |
| `self.test_host(command, step=1, timeout=20, allow_error=False, default_value='', default_code=0)` | Same as `self.test` but the command runs on the host. Refused if `params.execute_commands_on_host is False`. |
| `self.test_switch(network, command, step=1, default_value='', default_code=0, allow_error=False)` | Same as `self.test` for one command of the management console of the managed switch `network` (`vlan/print`, `port/print @pc1`: `@machine` is the port number of the machine). The exit code is `0`, the error number given by the switch or `-2`. The result is archived with the tests of the machines, under the name of the network. See [Switches and VLANs](#switches-and-vlans). |
| `self.question_text(title, section='', description='', hash=None, order=None, default_answer='', cheat_answers=None, hint_messages=None)` | Register a free-text question; returns the student's answer (or `default_answer`). See [Questions](#questions). `hint_messages`, also on the two methods below: the text shown beside the button of the hints of this question, in place of the one of the lab ([The words beside the hint button](#the-words-beside-the-hint-button--hint_messages)). |
| `self.question_form(title, section='', description='', hash=None, order=None, cheat_answers=None, hint_messages=None)` | Register a form question: one input per `@@{field:spec}@@` marker of the description — single-line text with a regex, multi-line text, dropdown, checkbox, a field named `name~N` being drawn on the row of its label; the grammar is in [Questions](#questions). Returns the student's answers as `{field: value}`, `{}` before the first answer. |
| `self.question_dummy(title, section='', description='', hash=None, order=None, hint_messages=None)` | Display-only block (no input shown to the student). See [Questions](#questions). |
| `self.hints_used(hash=None)`, `self.hints`, `self.last_question_hash`, `self.set_hints_text(text)` | The hints the student took (`hint()` texts in the descriptions of the questions) and the text of the lab about them; none in a lab that says `no_hints = True`. See [Hints](#hints--hint). |
| `self.add_grade_part(title, description='')` | Register a named group of grade elements and return the resulting `GradePart`. Pass it to `add_grade_element(..., grade_part=...)` to associate elements with this group; parts render in registration order with a subtotal row per part in the GUI Evaluations view and in `sre outline` PDFs. |
| `self.add_grade_element(title, max_grade, description='', grade=0, scope=params.BOTH_EVAL_SCOPE, grade_part=None, bonus=False, hints=None, hint_penalties=None)` | Add a graded rubric item. `hints` names the questions whose hints cost points on the element and `hint_penalties` gives it penalties of its own: see [The cost of the hints](#the-cost-of-the-hints--hint_penalties). `scope` is a bitmask: `SELF_EVAL_SCOPE` (1) restricts the element to student self-eval, `EXO_EVAL_SCOPE` (2) restricts it to instructor/auto eval / `sre outline` / `sre sheet`, `BOTH_EVAL_SCOPE` (3, default) shows it everywhere. `grade_part` is a `GradePart` returned by `add_grade_part()`. `bonus=True` makes a bonus element: its grade counts, its `max_grade` is shown (with "Bonus") but not counted, and the mark is capped at the maximum (see [Bonus elements](#bonus-elements)). |
| `self.set_grade(title, grade)` | Set the score of a previously registered element. |
| `self.section(level=0, fmt=None, show=None, pad=None)` | Increment the section counter at `level` and return its formatted label (e.g. `"I."`, `"I.1."`) — for grouping questions under numbered headings. |
| `self.current_section(level=0, fmt=None, show=None, pad=None)` | Same formatting as `section()` but without incrementing — read the current label for the same level. |
| `self.add_error(error, category=ErrorCategory.ERROR, step=1)` / `self.add_warning(warning, step=1)` | Record an error/warning in the archive. Only registered when `self.step == step` so the same call doesn't fire on every pass. `add_warning` is a thin alias for `add_error(..., category=ErrorCategory.WARNING)`. |
| `self.data`, `self.step`, `self.max_step`, `self.net_scheme` | Instance attributes available inside `grade()`. |
| `self.auto_eval_count` | Number of self-evaluations the student has run on this project so far, the current run excluded when it is one (the lines of `.private/auto_eval.log`, appended after the run by `sre --user eval --auto-eval` only): `0` for the first self-evaluation; an instructor's or a periodic background evaluation sees the student's count too and adds nothing to it; a re-evaluation (`sre re-eval` / `sre check-eval`) takes the value the archive holds, `0` for a legacy archive without it. Lets `grade()` apply a penalty per retry, gate hints, etc. |


## Grading Library Reference

### DHCP helpers (from `/opt/sre/lib/dhcp.py`)

```python
from dhcp import DhcpParameters, DhcpSubnet, set_dhcp_server, get_dhcp_server, check_running_dhcp_server
```

**Data classes:**

| Class | Purpose |
|-------|---------|
| `DhcpSubnet` | One `subnet` block: `subnet`, `range_start`, `range_end`, optional `routers`, `dns_servers`, `domain_name`, `default_lease_time`, `max_lease_time`, `fixed_addresses` |
| `DhcpParameters` | Full server config: `interfaces_v4`, `interfaces_v6`, `subnets`, `authoritative`, `default_lease_time`, `max_lease_time`, `ddns_update_style` |

**Functions used in `NetScheme` (state setup):**

`set_dhcp_server(net_scheme, machine, dhcp_params, step=1)` — writes `/etc/default/isc-dhcp-server` and `/etc/dhcp/dhcpd.conf` from a `DhcpParameters` instance, then enables and restarts `isc-dhcp-server`.

**Functions used in `Grade` (evaluation):**

`get_dhcp_server(grade, machine, step=1) → (DhcpParameters | None, int)` — reads and parses the DHCP server configuration from the running container. Returns the parsed parameters and the number of parse errors. Returns `(None, 1)` if `/etc/default/isc-dhcp-server` is absent.

`check_running_dhcp_server(grade, machine) → (bool, list[str])` — checks whether `isc-dhcp-server` is currently active. Returns `(running, interfaces)` where `interfaces` is the list of interface names dhcpd is bound to (e.g. `["eth0"]`), or `["*"]` if it listens on all interfaces. Interfaces are read from the live process command line, not from the config file.

### Mail helpers (from `/opt/sre/lib/smtp.py`)

```python
from smtp import (install_smtp_probe, smtp_probe, smtp_query, imap_query, get_postconf, get_master_services,
                  get_mailq, deferred_to, get_maildir_messages, find_messages, received_hops, parse_dsn,
                  parse_received_spf, parse_authentication_results, parse_dkim_signature, get_doveconf,
                  render_unbound_records, spf_record_ok, dkim_txt_record, generate_dkim_keypair)
```

Helpers of the mail labs (`lab/sre/_DRAFT_misc/mail1.py`: SMTP, Postfix, aliases, queue, IMAP;
`mail2.py`: TLS, submission, LMTP / Sieve, SPF / DKIM / DMARC, virtual domains, anti-spam). The
evaluation is behavioural: a hidden machine runs an **active probe** (`lib/smtp_probe.py`, standard
library only) that dialogues with the student's servers, and what must arrive is read in the Maildirs.

**Functions used in `NetScheme` (state setup):**

`install_smtp_probe(net_scheme, machine, step=1)` — copies the probe script into *machine*.

`render_unbound_records([(name, type, value), ...])` — `local-data:` lines for an unbound
configuration (a TXT value is quoted and split into 255-character strings, `(address, 'PTR', name)`
becomes `local-data-ptr:`); `dkim_txt_record(public_key_b64)` and `generate_dkim_keypair(bits)`
(the private key as `opendkim-genkey` writes it) let `Data.generate()` carry the solution key.

**Functions used in `Grade` (evaluation):**

`smtp_probe(grade, machine, spec, step=1, timeout=45) → {query_id: ProbeResult}` — runs the probe
with `spec = {'timeout': 5, 'queries': [...]}` built from `smtp_query(id, host, port=25, helo=,
mail_from=, rcpt_to=[...], starttls=False, auth=(user, password), token=, subject=, body=)` and
`imap_query(id, host, user, password, token=, poll=)`. A `ProbeResult` records every reply as
`[code, text]` (`banner`, `ehlo`, `starttls`, `auth`, `mail`, `data`, `rcpt[address]`), the EHLO
extensions before (`extensions`) and after STARTTLS (`extensions_tls`), the `queue_id`, and for IMAP
`login`, `count` and `messages`; use `code(reply)`, `accepted(address)`, `sent`, `logged_in`. The
spec must depend on lab data only (same command on every grade pass); the messages sent carry
`X-SRE-Probe: token` and `X-SRE-Probe-Query: id`.

`get_postconf(grade, machine, params=POSTCONF_PARAMS, step=1) → {name: value}` (`postconf -x`),
`mynetworks_covers(value, network)`, `relayhost_target(value) → (host, port)`,
`get_master_services(grade, machine) → {'submission/inet': {..., 'options': {...}}}` (`postconf -M`),
`get_mailq(grade, machine) → [MailqEntry]` (`postqueue -j`) and `deferred_to(entries, domain)`.

`get_maildir_messages(grade, machine, paths, step=, token=, expected=, max_wait=) → [MaildirMessage]`
— every file of `new/` and `cur/` of the Maildirs *paths* in one base64 dump, after waiting at most
*max_wait* seconds for *expected* files containing *token* (the deliveries of what the probe has
just sent). Then `find_messages(messages, token, query=)`, `body_contains(msg, sentence)`,
`received_hops(msg)` (most recent first: `from`, `from_ip`, `by`, `with`, `id`, `for`),
`is_bounce(msg)` / `parse_dsn(msg)`, `parse_received_spf`, `parse_authentication_results`,
`parse_dkim_signature`; `maildir_cleanup_command(paths, token)` removes the probe's messages at a
later step, `queue_cleanup_command(sender)` its queued ones. A `MaildirMessage` found under
`.../vhosts/<domain>/<user>/` (a virtual mailbox) has the user `<user>@<domain>`.

`mailbox_cleanup_command(users, maildirs, token, keep=None)` removes the probe's messages through
`doveadm expunge` first (every mailbox of the Dovecot *users*, so that a running Dovecot's index
follows), then from the files of *maildirs* (sub-folders included), sparing the messages that carry
`X-SRE-Keep: keep`; `queue_token_cleanup_command(token)` deletes the queued messages holding *token*,
`maildrop` included (Postfix may be stopped). `maildir_write_command(maildir, owner, message, name,
keep_existing=True)` writes a message straight into `new/` (through `tmp/`, Maildir created with the
right owner) without any MTA: an IMAP check that does not depend on Postfix, a message the students must
find at start; *name* must be fixed by the lab data.

`get_doveconf(grade, machine)` (`doveconf -n` as nested dicts), `doveconf_listener(conf, path)`,
`doveconf_value(conf, key)`; `parse_txt_strings(dig_output)`, `parse_spf`, `spf_record_ok(record,
mx_ip=, mx_name=)`, `parse_dkim_txt`; `tls.get_tls_server_certificate(..., starttls='smtp')` reads
the certificate of a STARTTLS server.

Facts verified on the mail image: OpenDKIM resolves with its own libunbound starting from the
root, so a closed lab needs `Nameservers <dns>` in `opendkim.conf`; policyd-spf's `TestOnly = 1`
still rejects on a `-all` fail (`Mail_From_reject = False` and `HELO_reject = False` give a header-only
check); `nobody` is a valid local recipient of Postfix. Postfix's SMTP client authenticates to a relay
(`smtp_sasl_auth_enable`) through Cyrus SASL, whose `PLAIN` / `LOGIN` plugins are in
`libsasl2-modules` (in the `identity13` image; without it: `SASL authentication failure: No worthy mechs
found`). Debian 13's Dovecot already serves 993 and ManageSieve 4190 with the snakeoil certificate,
refuses cleartext passwords and declares the special-use mailboxes without `auto`; Debian's `main.cf`
sets `recipient_delimiter = +`.

### TLS helpers (from `/opt/sre/lib/tls.py`)

```python
from tls import eval_rsa_private_key, set_rsa_private_key, eval_self_signed_certificate, eval_certificate
```

**Functions used in `NetScheme` (state setup):**

`set_rsa_private_key(net_scheme, machine_name, key_file, password, bits=4096, cipher='AES-256-CBC')` — generates an encrypted RSA private key inside the container using `openssl genrsa`. File paths and the password are shell-quoted automatically.

**Functions used in `Grade` (evaluation):**

`eval_rsa_private_key(grade, machine_name, key_file, password=None, bits=4096, cipher='AES-256-CBC', step=1) → bool` — verifies that `key_file` is an RSA private key with the expected size and PEM cipher. Returns `True` if all checks pass.

`eval_self_signed_certificate(grade, machine_name, key_file, cert_file, password, cn=None, bits=4096, cipher='AES-256-CBC', step=1) → dict` — checks that `cert_file` is a valid self-signed certificate whose public key matches `key_file`. Returns a dict with keys `subject`, `issuer`, `common_name`, `not_before`, `not_after`, `serial`, `fingerprint`.

`eval_certificate(grade, machine_name, key_file, cert_file, ca_file, step=1) → dict` — checks that `cert_file` is a valid certificate signed by `ca_file` and whose public key matches `key_file`. Returns the same dict as `eval_self_signed_certificate`.

### DNS helpers (from `/opt/sre/lib/dns.py`)

Used by three labs of `lab/sre/_DRAFT_misc/`: `dns2.py` (private root, resolver, private zones and
RPZ, delegation, reverse zone, TSIG transfers, dynamic updates, views, troubleshooting,
sub-delegation), `dns3.py` (DNSSEC: validation, signing, NSEC3 and zone walking, DANE and SSHFP, key
rollover) and `dns4.py` (encrypted DNS: DoT, DoH, stubby, systemd-resolved, forwarding over TLS, XoT).
Pure functions first, then `(grade, machine, …)` wrappers; fixtures in `tests/mock_data/dns/`.

- **The lab's own servers.** `render_named_options(listen_on=, extra=)` (an authoritative-only
  `named.conf.options`), `render_zone_block(name, file=, kind=, primaries=, allow_transfer=,
  update_policy=, allow_query=, dnssec_policy=, inline_signing=, indent=)`, `render_dnssec_policy(name,
  nsec3=, timings=)`; `NO_HINT_ZONE` empties Debian's `named.conf.root-hints` (a server primary for
  `.`, or with views). The hidden probes of the three labs run their own resolver,
  `render_reference_unbound(listen=, access=, anchor_file=, nodefault=, stubs=)` started by `unbound
  -c` (no systemd), and register `reference_unbound_cmd()` as their first test at each evaluation (it
  starts it, or empties its cache): an end-to-end resolution of the grader never goes through a
  student's resolver, so the parts stay independent. `listening_sockets(ss_out, process)` +
  `listens_on()` read one `ss -tlnp` (a test that never fails, unlike `pgrep`).

- **Queries.** `dig_query(grade, m, server, "www.example.tp A", step=1, dnssec=True, cd=True,
  norecurse=True, tcp=True, key=(name, secret))` returns a `DigResult`: `status`, `flags`
  (`has_flag('ad')`), `answer` / `authority` / `additional` lists of `RR(name, ttl, rclass, rtype,
  rdata)`, `rdata('A')`, `soa_serial()`, `ttl()`, `error` (`'timeout'`, `'transfer failed'`,
  `'connection refused'`), `xfr_records` for AXFR listings; `referral(result)` gives the NS names
  and the glue of a referral. `kdig_query(grade, m, server, name, tls=True|https=True, ca_file=,
  hostname=)` → `KdigResult(session 'TLS'|'HTTPS', http_status, …)`. `nsupdate_run(grade, m, server,
  zone, ["update add host.example.tp. 300 A 10.0.0.9"], key=)` → `(ok, rcode)`; the same
  `nsupdate_cmd()` text serves in states (one `printf | nsupdate -y` line: exetests needs
  single-line commands).
- **DNSSEC.** `ecdsa_p256_keypair()` gives `(private_b64, public_b64)` to keep in `Data`;
  `render_bind_key_files(owner, priv, pub)` writes them as `dnssec-keygen` would (named adopts them
  with `dnssec-policy`); `ds_rdata(owner, dnskey_rdata)`, `keytag_of()`, `ds_covers_keys(ds_rdatas,
  dnskey_rdatas, owner)` check a published DS against the keys a server serves;
  `trust_anchor_line()` (unbound) and `render_bind_trust_anchors()` (`delv -a`) write the anchor.
  `nsec_next()` / `nsec_types()` read an NSEC rdata (zone walking). `new_ecdsa_key(avoid_tags)` draws
  keys whose tags differ; `rrsig_tags(result, 'DNSKEY')` gives the keys that sign an RRset (after a
  rollover), `ds_published_tags()` the keys whose `.state` file has `DSPublish:` (`rndc dnssec
  -checkds published` was run), `unbound_validation_failures(journal, zone)` the `validation failure`
  lines of unbound for a zone.
- **DANE and SSHFP.** `sshfp_rdatas(pubkey_line)` gives the SSHFP rdata `ssh-keygen -r` prints for a
  host key, `tlsa_rdata(cert_pem, 3, 1, 1)` the TLSA of a certificate, `tlsa_owner(host, 443)` its
  owner name, `normalize_hex_rdata()` the form to compare with what dig prints;
  `parse_ssh_dns_verify(out)` reads `ssh -v -o VerifyHostKeyDNS=yes` (secure / insecure
  fingerprints: OpenSSH trusts the AD bit only with `options trust-ad` in `resolv.conf`),
  `dane_check_cmd(address, port, host)` + `parse_openssl_dane()` check a server with `openssl
  s_client -dane_tlsa_*` against the TLSA records found in the DNS; `ssh_dns_verify_cmd(host,
  verify)` is the `ssh -v` to run (the DNS check forced, or the machine's own configuration).
- **Encrypted transports.** `parse_resolvectl_status()` / `parse_resolvectl_query()`
  (systemd-resolved: DNSOverTLS, servers `ip#name`, *encrypted transport: yes*),
  `kdig_axfr_cmd(server, zone, key=, tls=, ca_file=, hostname=)` + `parse_kdig_axfr()` (a zone
  transfer over TLS, XoT, and its transport), the `port` of a `transfer` event of
  `parse_named_journal()` (853 for XoT), the `tls` blocks and every `listen-on` of
  `parse_named_conf()`, `primaries_tls(zone, address)` (the port and `tls` block of a
  `primaries` entry), `forward_target("IP@853#name")` (an unbound TLS upstream; `parse_unbound_conf()`
  starts a comment only at a `#` that begins a word, as unbound does, so the `#name` stays). `tls.generate_server_cert_pem(..., ip_addresses=, not_valid_before=,
  not_valid_after=)` and `tls.generate_intermediate_ca_pem()` build the certificates a lab gives
  (an expired one, a chain with an intermediate).
- **Configurations.** `get_named_conf(grade, m)` parses `named-checkconf -p` (keys, options, zones,
  views); `get_unbound_conf(grade, m)` the concatenated `unbound.conf.d/*.conf`
  (`unbound_values(conf, 'server', 'access-control')`, `unbound_clauses(conf, 'rpz')`);
  `get_stubby_conf`, `get_firefox_doh` (policies.json or `network.trr.*` prefs), `get_zone_status(…,
  view=)` / `get_dnssec_status` (`rndc`), `get_named_journal` / `get_unbound_log` (events of
  `journalctl`: transfers, notifies, updates, RPZ hits), `get_unbound_list(…, 'forwards'|'stubs')`.
  `unbound_default_local_zone(net)` names the built-in local zone a resolver must declare
  `nodefault` before it can resolve a private reverse zone.
- **Renderers** for states and instructor texts: `render_zone_file`, `render_tsig_key`,
  `render_root_hints`, `render_rpz_zone`, `render_stubby_yml`, `reverse_zone_name` / `reverse_label`,
  `spki_pin`, `random_tsig_secret`; `tls.generate_ca_pem(cn)` for a lab-provided CA.
- **Which server answered** (anycast, `lab/sre/_DRAFT_misc/anycast.py`): `get_dns_identity(grade, m,
  server, step=1, timeout=1)` queries `id.server` (class CH, type TXT, RFC 4892) and returns the
  identity the server gives (unbound `identity:`, BIND `server-id`), `None` when nothing answered
  (time-out, refused, or a reply sent from another address than the one queried, which dig 9.20
  drops and reports as `timed out`); `get_dns_identities(grade, m, server, count=16)` runs `count`
  queries, each from a new source port (a new flow for an ECMP hash on the ports), and returns the
  identities in order. Command builders `dns_identity_cmd` / `dns_identities_cmd`, parsers
  `parse_dns_identity` / `parse_dns_identities`.

### IPv6 transition helpers (from `/opt/sre/lib/nat64.py`)

```python
from nat64 import (WELL_KNOWN_PREFIX, embed_ipv4, extract_ipv4, dotted_form, well_known_prefix_allows,
                   ipv4only_answers, prefix_from_ipv4only, render_tayga_conf, parse_tayga_conf, nat64_commands,
                   install_nat64, masquerade_rules, MAKE_TUN_CMD, render_clatd_conf, parse_clatd_conf,
                   clatd_value_is, dslite_commands, dslite_mtu, parse_ip6_tunnels, find_tunnel, link_is_up,
                   has_route, routes_through, pref64_option, parse_pref64_option, add_nat64prefix,
                   connect_timeout, delay_matches, get_http, get_wget, ahosts_families, install_web_server,
                   render_named_options, render_named_defaults, NAMED_DEFAULTS, render_static_stub,
                   parse_dns64_prefixes)
```

| Function | Returns |
|----------|---------|
| `embed_ipv4(prefix, ipv4)` / `extract_ipv4(prefix, address)` | the IPv4-embedded IPv6 address of RFC 6052 for the six prefix lengths (32, 40, 48, 56, 64, 96; octet 8 stays zero) and its reverse (`None` outside the prefix); `dotted_form(prefix, ipv4)` writes a /96 as `64:ff9b::192.0.2.33`; `well_known_prefix_allows(ipv4)` is false for the non-global addresses, which `64:ff9b::/96` must not carry (tayga refuses them) |
| `ipv4only_answers(prefix)` / `prefix_from_ipv4only(addresses)` | what a DNS64 answers for `AAAA ipv4only.arpa` (RFC 7050) and the prefix a client deduces from it |
| `render_tayga_conf(prefix, ipv4_addr, dynamic_pool=, ipv6_addr=, maps=, tun_device=, data_dir=)` / `parse_tayga_conf(text)` | `/etc/tayga.conf` and its reader (`TaygaConf`: `tun_device`, `ipv4_addr`, `ipv6_addr`, `prefix`, `dynamic_pool`, `maps`, `data_dir`, `errors` = the lines that hold no valid value) |
| `nat64_commands(prefix, pool)` / `install_nat64(net_scheme, m, prefix=, ipv4_addr=, pool=, route_pool=, maps=)` | the commands of a NAT64 by hand (the `/dev/net/tun` node, `tayga --mktun`, the device up, the route of the pool and of the prefix, the daemon), and the whole of it for a given machine; `masquerade_rules(table, source, oifname)` is the nftables table that hides a pool or a LAN behind the address of an interface |
| `render_clatd_conf(clat_v6_addr=, plat_prefix=, ...)` / `parse_clatd_conf(text)` / `clatd_value_is(conf, key, expected)` | `/etc/clatd.conf` (the CLAT of 464XLAT), its reader, and a comparison of one value as an address or a prefix |
| `dslite_commands(device, local, remote, address)` / `dslite_mtu(link_mtu=1500, encaplimit=False)` | one end of a DS-Lite tunnel (`ip link add ... type ip6tnl mode ipip6`, up, `B4_ADDRESS` or `AFTR_ADDRESS`), and the MTU it carries (1460, or 1452 with the encapsulation limit option) |
| `parse_ip6_tunnels(links_json)` / `find_tunnel(tunnels, local, remote)` | the `ip6tnl` devices of `ip -j -d link show` (`Ip6Tunnel`: `name`, `proto`, `local`, `remote`, `mtu`, `up`, `encap_limit`; `joins(local, remote)` for a tunnel that carries IPv4) |
| `link_is_up(links_json, name, kind=None)`, `has_route(routes_json, destination, device=None)`, `routes_through(routes_json, dev)` | readers of `ip -j -d link show` and `ip -j [-6] route show`: a device that is administratively up (a TUN device nobody reads has no carrier and still counts), a route that leads somewhere (an `unreachable` or `blackhole` route does not count) |
| `pref64_option(prefix, lifetime)` / `parse_pref64_option(data)` / `add_nat64prefix(radvd_conf, prefix, lifetime=)` | the PREF64 option of a Router Advertisement (RFC 8781, type 38) and the `nat64prefix` statement of radvd; the Router Advertisements a probe received carry it as `RouterAdvertisement.pref64` (`ra.nat64_prefix(prefix)` → `Pref64(prefix, lifetime)`, `lib/ipv6.py`) |
| `connect_timeout(syn_retries, linear=0)` / `delay_matches(typed, syn_retries, tolerance=1.5)` | the seconds a TCP `connect()` waits when nothing answers, hence what a client without Happy Eyeballs loses on a dead IPv6 path before it tries IPv4; a typed delay compared with it (the kernel's default of four linear timeouts is accepted too) |
| `get_http(grade, m, url, step=1, family=None, discard=False, connect_timeout=4, max_time=8)` | one `curl` fetch → `HttpFetch`: `ok`, `code`, `rc`, `time`, `size`, `remote_ip`, `body`, `address()` (the page read as an address), `refused_at_once` (an immediate error, not a time-out) |
| `get_wget(grade, m, url, step=1, timeout=10)` / `ahosts_families(text)` | one `wget` fetch with its duration (`WgetFetch`: `ok`, `rc`, `seconds`, `body`), and the order of the families `getent ahosts` lists (`[4, 6]` once `/etc/gai.conf` prefers IPv4) |
| `install_web_server(net_scheme, m, banner)` | nginx on both families: `/ip` answers the address the server sees (the client's, or the translator's), `/big` a file of 1 MiB, anything else the banner |
| `render_named_options(recursion=, dns64_prefix=, dns64_clients=, ...)`, `render_static_stub(zone, addresses)`, `parse_dns64_prefixes(text)` | `named.conf.options` of a resolver, with a DNS64 for some clients only, the `static-stub` zone that sends a made-up top-level domain to its server, and the `dns64` prefixes of a configuration |
| `render_named_defaults(threads=1)` (file `NAMED_DEFAULTS`) | Debian's `/etc/default/named` with `OPTIONS="-u bind -n <threads>"`, written before named is started: named starts one worker thread per processor of the host otherwise |

tayga and clatd are in the image `sysreseval/netdev13` (`images/netdev13/Dockerfile`); neither starts by itself. A machine that runs one of them is not privileged: it needs the node `/dev/net/tun`, which `MAKE_TUN_CMD` makes when the engine has not. Measured on Debian 13 (tayga 0.9.2, clatd 2.1, kernel 6.12):

- with the well-known prefix and a private `ipv4-addr`, tayga wants `ipv6-addr` (it cannot derive its own IPv6 address);
  its `dynamic.map` file is written from time to time, not at each new pair;
- clatd looks for an IPv4 default route for about ten seconds before it builds the CLAT, then adds the default route
  through its `clat` device, proxy NDP for its address and IPv6 forwarding;
- `ip -6 tunnel add` fails in a machine that is not root of the host while the module `ip6_tunnel` is not loaded
  (`add tunnel "ip6tnl0" failed: No such device`); `ip link add ... type ip6tnl` makes the kernel load it, which is
  why `dslite_commands()` uses that form;
- a TCP `connect()` gives up at the first retransmission timer that fires at or after 2^(retries+1) − 1 seconds:
  7, 15 and 31 s for `tcp_syn_retries` 2, 3 and 4 with `tcp_syn_linear_timeouts=0`; 7, 19 and 35 s with the default of
  four linear timeouts;
- unbound refuses the module order `validator dns64 iterator` (`dns64 validator iterator` is the one that validates,
  then synthesises), and logs a validation failure only with `val-log-level: 1`;
- named 9.20 with Debian's configuration takes 165 MiB on a host of 12 processors (38 threads), 33 MiB with
  `-n 2` and 18 MiB with `-n 1`: a lab whose named serves a few machines gives it one worker.

### HTTP proxy helpers (from `/opt/sre/lib/http_proxy.py`)

```python
from http_proxy import install_backend, backend_config, http_request, http_burst, distribution, forwarded_for
```

Helpers of the reverse proxy / load balancer lab (`lab/sre/_DRAFT_misc/reverse-proxy.py`: nginx, Varnish, HAProxy, keepalived; image `sysreseval/proxy13`). The grading is behavioural: requests are sent from a hidden client and the page of the application server tells what the proxy did to them.

**The application server** (`lib/http_backend.py`, standard library only): `install_backend(net_scheme, machine, backend_config(name, {8080: 'shop', 8081: 'api'}, ...), sick=False, step=1)` copies it into a machine and starts it. Every page answers `KEY=value` lines: `SERVER=` (who answered), `APP=`, `CLIENT_IP=` (the proxy), `PATH=`, `HOST=`, `HTTP_VERSION=`, `CONN_REQUESTS=` (keep-alive reuse), `REQUEST_ID=` (the same id twice: the answer came from a cache) and every request header as `HEADER_<NAME>=`. Special pages: `/health` (200 / 503), `/catalog/…` (cacheable, sent with a `Set-Cookie`), `/cart` (private), `/login` + `/account` (a session kept in the memory of one backend), `/slow?ms=`, `/big`, `/cacheable/…` (the whoami, cacheable ten minutes), `/files/…?size=N` (N bytes, at most 8 MiB, cacheable, the request id in `X-Request-Id`), `/_log`, `/_admin/health?state=up|down`, `/_admin/down?seconds=`.

**Requests** (grade side; an empty reply, `code is None`, until the tests have run):

`http_request(grade, src, url, connect_ip=None, connect_port=None, step=1, max_time=6, **options) → HttpReply` — one `curl` whose connection is forced to an address (`--connect-to`: no name resolution, the `Host` header and the SNI stay those of the URL). Options: `method`, `headers`, `cookies`, `data`, `user=(login, password)`, `cacert`, `insecure`, `http2`, `source` (local address), `compressed`, `jar`, `no_body`, and for a forward proxy `proxy='http://ip:3128'`, `proxy_user=(login, password)` (`-U`), `proxy_tunnel` (`-p`); with `proxy` the headers of the answer to `CONNECT` are left out and its status is `HttpReply.connect_code`. `HttpReply` has `code`, `headers` (lower-case), `header_values(name)`, `set_cookies()`, `body`, `field(key)`, `server`, `http_version`, `time_total`, `connect_code`, `ok`, `redirect`. A grader command must stay on **one line**: `exetests.py` echoes each command before its output.

`http_burst(grade, src, url, count, connect_ip=None, connect_port=None, step=1, **options) → list[str]` — *count* requests in one shell loop, the list of the bodies; `servers(bodies)` and `distribution(bodies)` tell which backends answered. `sequence_cmd([request_cmd(..., shell_url=True), ...], prelude='u=/page-$(date +%s%N)')` + `parse_sequence()` run several requests on a URL that is new at each run (cache tests); `status_burst_cmd()` + `parse_status_burst()` send requests as fast as possible and keep the status codes (rate limiting).

**What behaviour cannot show** (pure parsers): `parse_haproxy_stat()` + `haproxy_servers()` + `haproxy_pool()` (`show stat` on the admin socket, `haproxy_show_cmd()`: state and last check of each server), `parse_varnish_backends()` (`varnishadm backend.list`), `parse_keepalived_conf()` + `keepalived_tracks(conf, 'haproxy')`, `parse_tcpdump_vrrp()` (`vrrp_capture_cmd()`), `parse_nginx_upstreams()` (`nginx -T`: weights, `backup`), `parse_backend_log()` + `health_checks(entries, now, client)` (the health checks a backend received from a proxy).

Facts worth knowing (verified in the running lab): each nginx worker process has its own round-robin state, so a 2:1 weight is not observed exactly over a burst; a read timeout marks the server as failed for `fail_timeout` (10 s), so one slow page can take every server of an `upstream` out (never grade a timeout on a shared upstream); HAProxy's `option forwardfor` adds a second `X-Forwarded-For` line instead of extending the client's; a plain `option httpchk` sends `OPTIONS /`.

### Forward proxy helpers (from `/opt/sre/lib/squid.py`)

Helpers of the forward proxy lab (`lab/sre/_DRAFT_misc/forward-proxy.py`: Squid 6 with htpasswd and LDAP authentication, filtering, SslBump, interception, PAC / WPAD, cache, delay pools, squidGuard; image `sysreseval/proxy13` from 1.37). The requests go through `http_request(..., proxy=, proxy_user=)` above; `lib/squid.py` holds the rest:

- state side: `ut1_blacklist_files(categories, root)` (the domains / urls files of a blacklist in the UT1 format), `sample_access_log(seed, users, clients, sites, start) → (text, LogAnswers)` (a day of access log in Squid's native format and what a student should find in it);
- grade side: `access_log_cmd()` + `parse_access_log()` (`AccessEntry`: client, code, status, size, method, URL, user, hierarchy) and `log_lines_with()` for another format; `proxied_cert_cmd(proxy_ip, port, host, connect_ip=, user=)` (`openssl s_client -proxy`) / `cert_file_cmd(path)` + `parse_cert_names()` (issuer and subject: a bumped site is signed by the proxy's CA); `pac_eval_cmd(pac_url, cases, hosts, my_ip)` + `parse_pac_output()` + `pac_directives()` (downloads a PAC file and runs its `FindProxyForURL` with `duk`, the duktape interpreter of the proxy13 image, after `PAC_RUNTIME_JS`: `isPlainHostName`, `dnsDomainIs`, `shExpMatch`, `isInNet` with names resolved by a table...); `timed_download_cmd()` + `parse_timed_download()` (a fresh `/files/` object through the proxy, for delay pools).

Facts worth knowing (Squid 6.13, Debian 13): Squid 6 answers `Cache-Status` (RFC 9211), not `X-Cache`; `deny_info` takes a template name (a file of `/usr/share/squid/errors/templates/`), not an absolute path; a list file of bare domains does not match the subdomains in `dstdomain` (a leading dot does); delay pools do not slow cache hits; on an `ssl-bump` port a denied `CONNECT` gets `200` and Squid's error page inside TLS; squidGuard 1.6 needs `redirect 302:http://...` for a real redirection; duktape knows no `let`.

### Web hosting helpers (from `/opt/sre/lib/web_hosting.py`)

Helpers of the web hosting lab (`lab/sre/_DRAFT_misc/web-hosting.py`: Apache name-based virtual hosts, directories, Basic authentication and `.htaccess`, PHP-FPM behind Apache and behind nginx with a pool per site, nginx server blocks, a MariaDB server, WordPress on MariaDB, bonuses HTTPS / HSTS / HTTP/2 and WordPress hardening; image `sysreseval/web13`: init13 + PHP-FPM 8.4, MariaDB 11.8 and Debian's WordPress 6.8). The HTTP requests are those of `http_proxy.py` (`http_request()` with `--connect-to`); this module adds:

- systemd: `units_cmd(units)` + `parse_units()` / `unit_state(out, unit)` (`UnitState(active, enabled)` in one command);
- Apache: `APACHE_SITES_CMD` (`apache2ctl -S` and the targets of the links of `sites-enabled`) + `parse_apache_vhosts()` (`ApacheVhost`: address, port, name, file, line, aliases, default; the one-line form of an address with one virtual host) / `find_vhost()` / `parse_enabled_sites()`, `APACHE_MODULES_CMD` + `parse_apache_modules()`, `APACHE_CONFIGTEST_CMD` + `configtest_ok()` / `servername_warning()` (AH00558), `directive_paths_cmd(directive, *places)` + `parse_directive_paths()`;
- MariaDB: `sql_cmd(sql | [statements], user=, password=, host=, database=, force=)` (the statements one per line on the standard input: with `-e` the client stops at the first error even with `--force`) + `parse_sql()` (`SqlResult`: rows, error codes, exit code; the statement the client echoes between `--------------` lines after an error is left out, and a server error reported inside the TLS error 2002 of the 11.x client is counted too), `sections_sql({name: query})` + `parse_sections()` (several queries in one command), `privileges_sql(user)` + `parse_privileges()` (`AccountPrivileges` from `information_schema`: `only_on(schema, privileges)`, `no_global()`), `sql_str()`;
- PHP: `php_probe_page(site, salt)` (a page printing `KEY=value` lines: `HASH` = `sha256_hex(salt)`, which only the PHP engine prints, `SAPI`, `USER`, the ini values, `OPEN_BASEDIR`, `ROUTE`), `ini_bytes()`, `path_set()`;
- WordPress: `wp_login_cmd(base_url, ip, login, password, admin_page=)` + `parse_wp_login()` (`WpLogin`: the answer to the login POST, the `wordpress_logged_in_*` cookie, the status of an admin page asked with the cookie jar);
- logs and files: `nonce_request_cmd()` + `parse_nonce()` / `nonce_logged()` (a nonce drawn by the shell, so the command keeps its text across the passes of `grade()`), `log_tail_cmd()`, `file_mode_cmd()` + `parse_file_mode()`, `upload_probe_cmd()` / `upload_probe_remove_cmd()` / `upload_probe_value()` (a PHP file the grader drops in an upload directory, then removes).

Facts worth knowing (Debian 13, measured live): Debian's mod_php puts Apache on the MPM prefork, and php8.4-fpm does not enable its Apache configuration (`a2enconf php8.4-fpm`); the socket of a pool without `listen.owner` belongs to root (mode 0660), and nginx.org's nginx runs as `nginx`: 502; Apache prints AH00558 only when the name of the machine resolves to no dotted name; MariaDB 11.8 creates no anonymous account and no `test` database, root logs in through the unix socket; WordPress needs its rewrite rules flushed after `permalink_structure` is changed outside the administration, and PHP's opcache sees a change of `wp-config.php` after 2 s (`DISALLOW_FILE_EDIT` makes `plugin-editor.php` answer 403).

### MariaDB helpers (from `/opt/sre/lib/mariadb.py`)

Helpers of the MariaDB lab (`lab/sre/_DRAFT_misc/mariadb.py`: the service and option files, securing an inherited server and a password policy, a schema with foreign keys and CHECK constraints and a CSV import, SQL queries and a view, accounts / roles / remote access, logical and physical backups with their automation, point-in-time recovery from the binary log, GTID replication to a replica that first has to be repaired, slow queries and indexes, bonuses TLS with the company certificate and a recovery keeping the transactions after the accident; image `sysreseval/web13` since 1.39: MariaDB 11.8 and mariadb-backup). The SQL commands are those of `web_hosting.py` (`sql_cmd()`, `parse_sql()`, `sections_sql()` / `parse_sections()`, `privileges_sql()` / `parse_privileges()`); this module adds:

- passwords: `strong_password(length, rng)` (what `simple_password_check` accepts: both cases, a digit, one of `-_.+`, nothing to quote);
- option files and variables: `PRINT_DEFAULTS_CMD` (`my_print_defaults --mysqld`, what the server reads) + `parse_print_defaults()` (the last occurrence wins, `loose-` dropped, dashes = underscores), `option_true()`, `option_bytes()`; `variables_sql(names)` + `parse_variables()`, `variable_on()` (grade a setting both active and in the option files: a `SET GLOBAL` alone is lost at the next restart);
- accounts: `ACCOUNTS_SQL` + `parse_accounts()` (`Account` from `mysql.global_priv`: plugin, authentication string, locked, role, the alternatives of `IDENTIFIED VIA a OR b`; `without_authentication`), `parse_grants()` (`Grants` of `SHOW GRANTS`: privileges per target, roles, grant option);
- replication: `REPLICA_STATUS_CMD` + `parse_replica_status()` (`ReplicaStatus`: the vertical output of `SHOW REPLICA STATUS`, `Slave_*` or `Replica_*` names), `heartbeat_write_cmd()` / `heartbeat_read_sql()` (a nonce drawn by the shell written on the primary, read on the replica a step later);
- schema: `columns_sql()` + `parse_columns()` (`Column.base_type` without the display width of the integers), `indexes_sql()` + `parse_indexes()` / `primary_key()`, `foreign_keys_sql()` + `parse_foreign_keys()` / `find_foreign_key()` (`restricts_delete()`: RESTRICT or NO ACTION), `checks_sql()` + `parse_checks()`;
- performance: `parse_explain()` / `explain_row()` (`ExplainRow.uses_index`);
- data: `digest_sql(table, columns, where=, order_by=)` (count and MD5 of `GROUP_CONCAT(CONCAT_WS(':', ...))`, after `GROUP_CONCAT_MAX_SQL`) and its Python twin `digest(rows)`, `parse_digest()`;
- backups: `backup_run_cmd(script, directory, prefix, old_name, recent_name, keep)` + `parse_backup_run()` (runs the students' script after planting two empty files dated 10 and 2 days back, checks the new dump: gzip, `-- Dump completed`, `CREATE TABLE` and `PROCEDURE` names, the rotation, then removes what the run left), `parse_mariabackup_checkpoints()` / `PREPARED_BACKUP_TYPES`;
- binary logs: `binlog_event_cmd(binlog, statement_prefix)` + `parse_binlog_event()` (`BinlogEvent`: time, GTID, position of the GTID event of the transaction holding a statement, position of the next one), `parse_dump_position()`, `normalize_time()`, `normalize_gtid()`;
- network clients with options: `client_sql_cmd(sql, user, password, host, options)` (`--ssl-ca`, `--ssl-verify-server-cert`, `--skip-ssl`).

Facts worth knowing (Debian 13, MariaDB 11.8.9, measured on s14): the defaults are `max_connections` 151, `max_allowed_packet` 16M, `utf8mb4` / `utf8mb4_uca1400_ai_ci`, `local_infile` on (the 11.8 client sends local files), `secure_file_priv` refusing `LOAD DATA INFILE` (1290); `/var/log/mysql` does not exist; `JSON_VALUE` returns `1` for a JSON `true`; `simple_password_check` refuses a weak password with 1819, and a `CREATE USER` without password too; mariabackup writes `mariadb_backup_checkpoints` (`full-backuped`, then `log-applied` after `--prepare`) and `mariadb_backup_binlog_info`; `mariadb-binlog --stop-datetime` stops at the first event at or after the time, the header events of the file included, so events stamped in the past with `SET TIMESTAMP` cannot be cut by time (the lab writes the warehouse history in real time, with gaps of 1.5 s around the accident); a dump of the database `mysql` replayed without `FLUSH PRIVILEGES` (`mariadb-dump --flush-privileges`) leaves the accounts unknown to the server, and the first replicated statement about one of them stops the replica (`Operation ALTER USER failed`); after a restart of the primary the replica reconnects after `MASTER_CONNECT_RETRY` (60 s); a data directory owned by root stops the start (`Can't create/write to file './ddl_recovery.log'`) before an unknown option does; a TLS key the user `mysql` cannot read stops it too; without the company certificate a client with `--ssl-verify-server-cert` gets `ERROR 2026 ... self-signed certificate`.

### PostgreSQL helpers (from `/opt/sre/lib/postgresql.py`)

Helpers of the PostgreSQL lab (`lab/sre/_DRAFT_misc/postgresql.py`: Debian's clusters and where a setting comes from; roles, default privileges and `pg_hba.conf`; a schema with an exclusion constraint and the import of a file with wrong lines; a PL/pgSQL function that two sessions call at once, an audit trigger, a window view; indexes chosen from a plan and a bloated table; a WAL archive, a verified base backup and a recovery just before an accident; a standby, its promotion and `pg_rewind`; bonuses logical replication, PgBouncer, row-level security, Patroni; image `sysreseval/web13` since 1.53: PostgreSQL 17, PgBouncer 1.24, Patroni 4.0, etcd 3.5). The SQL runs through `psql` as the account `postgres`, by the local socket:

- scripts: `script_cmd(lines, database, port, timeout)` (a psql script given as a list of lines, on **one** command line; each statement in a transaction has its own savepoint, `lock_timeout` 4 s) with `ask(key, sql)` / `attempt(key, sql)` (the lines that print the rows of a statement and its SQLSTATE under a key) and `rolled_back(lines)` (a transaction always undone) + `parse_sql()` → `SqlResults`, a dictionary of `SqlResult` (`state`, `ok`, `rows`, `value`, `json`); a key that is missing reads as a statement that never ran. `literal(value)` quotes a value. The states to compare with have names: `UNIQUE_VIOLATION`, `FOREIGN_KEY_VIOLATION`, `CHECK_VIOLATION`, `NOT_NULL_VIOLATION`, `EXCLUSION_VIOLATION`, `INSUFFICIENT_PRIVILEGE`, `SUCCESS`;
- a copy and two sessions: `on_copy_cmd(database, copy, commands)` (the commands run on a copy made by `pg_dump`, dropped afterwards; read with `sysadmin.parse_marked()`), `overlap_cmd(first, second)` + `parse_overlap()` (two scripts at the same time: `pg_sleep()` in each one sets the order, so a function without a lock always shows);
- data: `digest_sql(table, columns, order_by=, where=)` + `parse_digest()`, to compare with `mariadb.digest(rows)`;
- clusters and settings: `CLUSTERS_CMD` + `parse_clusters()` (`Cluster`: port, status, directory, `online`), `settings_sql(names)` + `parse_settings()` (`Setting`: value, unit, the **file** it comes from, `pending` = waits for a restart, `bytes`), `data_dir()`, `config_dir()`, `service()`;
- logins from another machine: `login_cmd(host, user, database, password, sslmode=, sql=, port=)` + `parse_login()` (`Login`: `accepted`, or `reason` among `rule`, `password`, `database`, `limit`, `unreachable`, `other`; `refused_by_rule`): grade a refusal by its reason, a server that is down refuses everybody;
- plans: `explain(key, sql)` + `plan_nodes()`, `plan_indexes()`, `reads_whole_table()`; `INDEXES_SQL` + `parse_indexes()` (`Index`: method, columns, expression, predicate, valid);
- replication: `replication_lines()` + `parse_replication()` (`Replication`: primary or standby, system identifier, receiver, slots in use, timeline), `heartbeat_write_lines()` / `heartbeat_read_lines()` / `heartbeat_drop_lines()` (a time written on whichever server is the primary, read on whichever is the standby, removed: three steps) + `parse_heartbeat()`;
- Patroni: `patroni_cmd(hosts, path)` + `parse_patroni()` (`/cluster`), `parse_patroni_history()` (`/history`);
- many clients at once: `probe_source()` copied to `PROBE_PATH`, `probe_cmd(host, port, database, user, password, clients)` + `parse_probe()` (`served`, `backends`, `errors`): no client leaves before the last one is served, so a pooler in session mode serves its pool only.

Facts worth knowing (Debian 13, PostgreSQL 17, measured live): a `CHECK` lets `NULL` pass, and `lower()` / `upper()` of an empty range are `NULL` (`CHECK (lower(r) < upper(r))` accepts an empty range, `NOT isempty(r)` refuses it); `COPY` and `OVERRIDING SYSTEM VALUE` leave the sequence where it was; `ALTER SYSTEM` writes `postgresql.auto.conf` in the data directory, read after every file of `conf.d`; `%x` is 0 in the log line of a single statement, so the log gives the time of an accident and `pg_waldump --rmgr=Transaction` its number; after `pg_promote()` the control file keeps the old timeline until the next checkpoint has ended (the server asks for one itself, `CHECKPOINT` waits for it), and until then `pg_rewind` finds nothing to do; `pg_rewind` copies the `postgresql.auto.conf` of the other machine; `pg_verifybackup` 17 does not check a backup in tar format; a view reads its tables with the rights of its owner, so `FORCE ROW LEVEL SECURITY` or `security_invoker` each closes it; `pg_createconfig_patroni` needs `--hostip` and `--network` on a machine without default route, and the REST API then listens on that address only, never on 127.0.0.1. A PL/pgSQL body ends with a line `END`: never use that word as the delimiter of a heredoc that holds one.

### MongoDB helpers (from `/opt/sre/lib/mongodb.py`, `mongodb_setup.py`, `mongodb_probe.py` and `mongodb_app.py`)

Helpers of the MongoDB lab (`lab/sre/_DRAFT_misc/mongodb.py`: a server and its accounts; two files to import, to repair and to protect by a rule; three aggregation views; indexes chosen from a plan; two Python programs, one update that decides and one transaction; a dump and an oplog; a replica set; four tickets; bonuses sharding, TLS, change streams, a delayed member). The image is `sysreseval/mongo13` (since 1.56, on `init13`, **amd64 only**, a processor with AVX): MongoDB 9.0 (`mongod`, `mongos`), `mongosh`, the database tools and Debian's `python3-pymongo`. Nothing starts by itself; a server needs systemd, so give its machine `"privileged": True` and `"entrypoint": "/sbin/init"`.

```python
from mongodb import (Setup, setup_cmd, setup_source, mongod_options, replica_options, yaml_text, mongo_uri, Timestamp, js, jsonl,
                     probe_source, probe_cmd, parse_probe, at, service_cmd, parse_service, app_config, app_source, APPS_CMD,
                     parse_apps, uses_index, exact_documents, field_digest, documents_digest)
```

The host has no `bson`: a document is written with the types of Python (`int`, `float`, `Decimal`, `datetime`, `Timestamp`) and travels as *extended JSON*, which keeps them.

| Function | Returns / does |
|----------|----------------|
| `mongod_options(host, port, cache, data, log, more)`, `replica_options(name)`, `merged(options, more)`, `yaml_text(options)` | the options of a server as a dictionary, then the text of `mongod.conf`. `cache` is `cacheSizeGB`; its default follows the memory of the **host**, so always give it (0.25 is the smallest) |
| `mongo_uri(host, user, password, database, **options)` | an address, its special characters written with their codes |
| `ejson(value)` / `plain(value)`, `jsonl(documents)`, `js(value)` | extended JSON and back; one document a line, for `mongoimport`; the value as one types it in `mongosh`, for a solution |
| `digest(rows)`, `documents_digest(documents)`, `field_digest(documents, key, name)` | the MD5 of documents in any order. `12.5` and `12.50` are the same decimal and an integer is the same on 32 and 64 bits; a double or a string in the place of a decimal is not |
| `Setup(uri)` with `.initiate()`, `.first_account()`, `.sign_in()`, `.account()`, `.command()`, `.insert()`, `.generate()`, `.index()`, `.wait_member()`, `.write_bson()`; `.text()`, `setup_cmd(path)` | the steps that prepare a given server, in one file run by `mongodb_setup.py` and then removed (it holds passwords): much faster than one `mongosh` per step, which takes about a second to start. `generate()` has the server itself compute thousands of documents from expressions of their number |
| `inserted()`, `updated()`, `deleted()`, `dropped()`, `oplog_entry()`, `collection_metadata()` | entries of an oplog as MongoDB 9.0 writes them, and the metadata of a dump: a backup and its oplog written from the drawn values, at chosen times |
| `probe_cmd({part: settings})` / `parse_probe(out)` / `at(document, *path, default=None)` | the command that runs the grader's client for some parts, its document, and a value of it read without ever raising |
| `uses_index(plan)`, `exact_documents(plan)` | the plan reads an index, no whole collection, and sorts nothing; no document was read for nothing |
| `service_cmd(unit)` + `parse_service()`, `APPS_CMD` + `parse_apps(out, fresh=15)` | `(enabled, active, users)`; the last status of each given application |

**The grader's client, `mongodb_probe.py`** (pymongo), runs on a hidden machine, and on the workstation for the parts that run the students' programs. The parts asked for run at the same time and it prints **one JSON document** `{part: facts}`, never a verdict; a step that failed is missing and its reason is under `errors`. An action is `"ok"`, `"refused"` (the account may not: code 13), `"sign-in"` (code 18 or 11) or `"failed: …"`: give points for a refusal only when the access it protects works, since a server that is down refuses everybody. It leaves nothing behind: a marked document is removed at once, a document that must be refused is tried in a transaction that is given up, the views run on hidden documents in a database dropped at the end. It never stops a server.

| Part | Facts |
|------|-------|
| `server` | what the administrator, an application and a reader may do, the options in force |
| `documents` | the digest of each field, the code of the refusal of each bad document (121: the rule, 11000: a unique index) |
| `aggregation` | the documents that the student's **views** give on data they have not seen |
| `indexes` | the plan of each query (stages, keys and documents read), the indexes with what makes them different |
| `programs` | the student's programs alone, refused, and in many copies at once through a slow relay (a program that reads, then writes, sells the same seat twice); one is cut after its second write |
| `recovery` | digests of the restored collections, and of the documents that only the dump had |
| `replica` | the set as each member tells it, a document written once and read on each member |
| `tickets` | what each application needs, done with its own account, and what it must not be able to do |
| `sharding`, `tls`, `delayed` | the key, the zones and the shards asked by a query; the connections in clear, by password and by certificate; the options of a member and the documents brought back |
| `streams` | a program that follows a collection while it is stopped, killed at work, and started again from an older place |

**The given applications, `mongodb_app.py`**, are configured by an INI file (`app_config()`; the docstring lists the settings): `till` (reads and writes every few seconds), `search` (a query with a time limit) and `accident` (deletes documents once, and only if a delayed member follows). One line of journal when the result changes, and a status file for the evaluation.

Facts worth knowing (MongoDB 9.0.9, measured live): `systemctl start mongod` returns 0 even when the server refuses its configuration, whose errors are in the **journal** only, since no log file is open yet; the errors that come later are in the log, as lines with `"s":"E"` or `"s":"F"`. A tab in the file gives `illegal map value`, a forgotten space after a colon `Unrecognized option`. `deleteMany` is one `applyOps` entry of the oplog on `admin.$cmd`, `updateMany` one entry per document. A delayed member **with** a vote blocks the writes that wait for a majority. A transaction whose client was killed keeps its locks for a minute: `killAllSessions` frees them. `mongoimport --drop` of a part of a collection loses the rest. A server uses 130 to 190 MB, `mongos` 76 to 150. A query with a limit in milliseconds needs a big collection to be slow: 200 000 documents were scanned in 50 ms.

### Pacemaker and Corosync helpers (from `/opt/sre/lib/pacemaker.py`, `/opt/sre/lib/cluster_probe.py` and `/opt/sre/lib/redfish_bmc.py`)

Helpers of the cluster lab (`lab/sre/_DRAFT_misc/ha-cluster.py`: a cluster of three nodes built with `pcs`, with two links; an address and a web server owned by a cluster; a node drained, a service left alone, a limit of failures; four nodes in two rooms, with fencing and a tie-breaker; a MariaDB primary that moves; three tickets; bonus a quorum device; image `sysreseval/web13` since 1.54: Pacemaker 3.0, Corosync 3.1, pcs 0.12, fence-agents-redfish, corosync-qnetd).

**A cluster node is dangerous for its host.** Pacemaker reboots a machine that has lost its mind by a write in `/proc/sysrq-trigger`, and in a privileged container that file is the one of **the host**. The image has a unit, `ha-node.service`, that puts `/dev/null` over it and enlarges `/dev/shm` (Corosync needs more than the 64 MB of a container); Corosync and Pacemaker require it. A lab starts it before anything else (`systemctl start ha-node`), and a trial container of your own needs the same two mounts before its first `pcs` command.

**Writing (`pacemaker.py`), for a cluster that is given:**

- `render_corosync_conf(cluster, nodes, transport="udpu", quorum=, interface=, …)`: `corosync.conf` as `pcs` writes it, `nodes` = `(name, [address, …])`. `udpu` takes about 100 MB per node and `knet`, the default of `pcs`, 180;
- `render_cib(properties, resources, constraints, defaults)`: a first configuration of Pacemaker, from `primitive()`, `group()`, `clone()`, `location()`, `ban()` (what `pcs resource ban` leaves), `colocation()`, `order()`; `FAST_ELECTION` is the property that spares the 20 s a small cluster waits at its first start;
- `write_cluster(net_scheme, machine, conf, cib, step)` puts both files in place, `start_cluster_cmd()`, `wait_nodes_cmd(nodes, timeout)`, `wait_settled_cmd(timeout)`, `clean_cluster_cmd()` are commands of a state. A given cluster is ready a few seconds after its machines, without one `pcs` command;
- `qnetd_keys_cmd()`: the certificates of a quorum device server, readable by its account.

**Reading.** `install_probe(net_scheme, machine)` copies `cluster_probe.py` to a node; `probe_cmd(scenarios)` is the command of the evaluation: one JSON document with the state of the cluster, its configuration, its votes and links, its `corosync.conf`, and for each scenario what the cluster **would do**. A scenario is played by `crm_simulate`, Pacemaker's own scheduler, on a copy: nothing moves in the student's cluster. Its steps are separated by commas: `cold` (every node has just started and nothing runs), `-w1` (the node is lost), `+w1` (it is back), `!web@w1` or `!web@*` (one failure of the resource, on this node or where it runs):

```python
views = [pacemaker.Cluster(self.test(name, pacemaker.probe_cmd({"loss": "cold,-w1,+w1"}))[0]) for name in ("w1", "w2")]
web = pacemaker.best_view(views)            # the node that has the majority, then the one with most members
web.online, web.votes.quorate, web.where("site-web")
web.sim("loss", 2, "site-web") == ["w2"]    # after the second step
```

- `Cluster`: `up`, `online`, `nodes`, `resource(name)` (roles, `managed`, `failed`, `blocked`), `where(name, role="Started")`, `failures`, `votes` (`parse_votes()`), `links` (`parse_links()`), `cmap`, `conf` (`parse_corosync_conf()`), `config`, `sim(scenario, step, name, role)`. A document that is missing or damaged reads as a cluster that does not run;
- `Config` answers whatever way the student wrote the configuration: `find(agent, **params)`, `monitored(resource)`, `together(a, b)` (a group, or a mandatory colocation), `ordered(first, then, action="start")` (a group, an order, an ordered set), `with_promoted(resource, database)`, `forbidden(resource, node)`, `effective_meta(resource, name)` (the resource, its group, its clone, then the defaults), `properties`, `locations`; `seconds("20min")`, `score("INFINITY")`, `is_true()` read the values;
- fencing: `fence_log_cmd()` + `parse_fence_log()` (`Fencing`: `action`, `target`, `by`, `ok`), and the log of the simulated controller, `bmc_log_cmd()` + `parse_bmc_log()`: a node was really fenced when both tell it; the quorum device: `parse_qnetd()` (`corosync-qnetd-tool -l`).

**The power of the machines (`redfish_bmc.py`).** The machines of a lab have no power controller. `install_power_agent(net_scheme, machine, key, listen=, keep=)` gives a node the commands `power-cut` and `power-back`: its links go down and every service is killed at once, without a goodbye; ten seconds after the power is back, what is enabled at boot starts. `install_bmc(net_scheme, machine, username, password, key, nodes)` makes another machine the power controller of these nodes: it answers the part of Redfish that the real agent `fence_redfish` uses, over HTTPS with a login. The ten seconds matter: a node that is back within a second is a member again when the cluster announces its fencing, and Pacemaker then stops on it for good.

Facts worth knowing (Debian 13, measured live): losing all the nodes in a simulation then giving them back is not a cold start, since the scheduler still knows where each resource was (`cold` erases that history); with `udpu` Corosync finds its interface by its network, so a wrong address of the same network does no harm, and an address of another one stops it at once; a name given to `127.0.1.1` blocks `pcs cluster start` for 90 s; `pcs resource create … --group` prints a deprecation warning and works; `pcs resource move` removes its own constraint and `pcs resource ban` leaves it; `pcs resource debug-start` refuses a systemd unit; pcsd takes 170 MB per machine with one worker. With the Podman engine `knet` may not force the size of its buffers: the image adds `allow_knet_handle_fallback: yes` to a `corosync.conf` that uses it, before Corosync starts.

### Machines with a kernel of their own (from `/opt/sre/lib/uml.py` and `/opt/sre/lib/uml_guest.py`)

LVM, software RAID, device encryption, the NFS server, a CIFS mount, iSCSI and multipath, PPP and the loading of an eBPF program belong to the kernel, and all the machines of a host share one kernel: the volume groups of two projects would meet, what a project leaves active would outlive it, the disks of the host would be in reach, and the rootless machines of the Podman engine have none of it. With the image `storage13` (amd64 only), a machine runs a small Debian 13, **the guest**, under a kernel that is an ordinary process (User Mode Linux). No KVM, no privileged machine, the same thing with the three engines; everything ends with the machine. The students work in the guest: *Connect* opens a terminal in it, and it may be rebooted.

```python
import uml

class NetScheme(NetScheme0):
    _machine_specs = {"disks1": {**uml.GUEST_MACHINE, "color": "lightyellow"}}     # the image, the shell and the weight

    @sre_state(user_allowed=False)
    def initial(self):
        uml.start_guest(self, "disks1", disks={"b": 800, "c": 800})     # /dev/ubdb and /dev/ubdc, 800 MiB each
        uml.guest_script(self, "disks1", "vgcreate -qy office /dev/ubdb /dev/ubdc\n")

class Grade(Grade0):
    def grade(self):
        out, code = self.test("disks1", uml.guest_cmd("vgs --reportformat json"), timeout=uml.TEST_TIMEOUT, allow_error=True)
```

| Function | Use |
|----------|-----|
| `GUEST_MACHINE` | the keys of the specification of such a machine: `image`, `shell` (what *Connect* runs), `weight` (`GUEST_WEIGHT`: about 200 MiB once the guest has worked) |
| `start_guest(net_scheme, machine, disks, absent=(), memory=192, step=1, fresh=False, nets=(), user="root", kernel=())` | writes the program of the machine and its configuration, starts the guest and waits for the end of its boot (5 to 10 s, more on a host where many start at once). `disks` = `{letter: MiB}`: the disks are `/dev/ubd<letter>`, from `b` on (`a` is the system), files with holes; `absent`: disks that exist but are not plugged in. `fresh=True` throws away the guest that was there, for a state that starts a part again. `nets=["eth0"]`: the interfaces of the machine on the networks of the lab that become those of the guest. `user="admin"`: the account whose session *Connect* opens (the lab makes the account; its commands and the evaluation stay those of root). `kernel=["security=apparmor"]`: more words for the command line of the kernel |
| `network_script(addresses, routes, hosts)` | the lines of a script that give the guest its addresses (`{"eth0": ["192.0.2.7/24"]}`), its routes (`[("eth0", "0.0.0.0/0", "192.0.2.1")]`) and `/etc/hosts`, for good. An interface without address (`{"eth1": []}`: the line of a PPPoE session) is up and nothing more |
| `guest_script(net_scheme, machine, script, step, timeout, allow_error)` | a bash script in the guest, during a state; it stops at the first command that fails |
| `guest_cmd(command)`, `script_cmd(script)` | the command of the machine that runs a shell command, or a whole script, in its guest: for `test()` and `cmd()`. A guest that a student shut down is started again by it |
| `write_file(path, content, mode, owner)` | the lines of a script that write a file of the guest (text or bytes) |
| `Inside(target, guests)` | the net scheme or the grade as the helpers of the other modules want it: what they do by `cmd()`, `file()`, `append_to_file()` and `test()` on a machine named in `guests` is done in its guest, and nothing changes for the other machines. `get_ppp_links(uml.Inside(self, GUESTS), "cpe1")` reads the interfaces of the guest of `cpe1` |
| `tool(net_scheme, machine, "unplug", "e")` | an order to the program: `start`, `stop`, `cut` (a power cut), `reset`, `plug <letter> [MiB]`, `unplug <letter>` (a disk that fails: it must not be in use at that moment) |
| `save_guest(net_scheme, machine)`, `restore_guest(net_scheme, machine)` | in the states `save()` and `restore()` of a lab with `allow_save_restore = True`: the disks go into one file that the save keeps. A restored guest **boots**: what the students had mounted or activated by hand is for the lab to bring back |

Things to know when writing such a lab:

- a file written by `self.file()` goes on the machine, where the students never are: use `write_file()` in a script;
- the evaluation goes through ssh inside the machine: one `test()` with every command (`marked_cmd()` of `sysadmin.py`) rather than twenty;
- an interface given to the guest (`nets`) is no longer the machine's: no address is left there, and `tcpdump` belongs in the guest. The guest has a hardware address of its own, always the same for a machine and an interface;
- root may load an eBPF program there (`quic_bpf on` of nginx, in `quic.py`), which a rootless machine refuses. nginx, the one of nginx.org, is installed and disabled at boot: the lab that wants it starts it;
- the kernel is built with the image (`images/storage13/kernel/`): the source and the configuration of the User Mode Linux of Debian, the lines of `sre.config` over them, and the patches beside them (`lost-alarm.patch`: a guest that lost its timer signal, whose commands never ended and which took a whole processor). The lines of `sre.config` add what a guest needs to be a router: the families `ip`, `ip6`, `inet` and `netdev` of nftables, and address translation. `nft`, `iptables`, `tc`, `pppd` and `pppoe-server` work in a guest (`isp-access.py`). A lab that needs one more module names it in `modules.required`: the build of the image fails when it is missing;
- another image may have a guest of its own: `podman13` (Podman, `skopeo`, Docker's client; see [Podman helpers](#podman-helpers-from-optsrelibpodman_helperspy)) takes the recipe of the kernel and the files of the system from `images/storage13/` (`CONTEXTS_podman13` of `images/Makefile`: a build context of Docker per directory) and gives `build.sh` a directory with its own `modules.kept` and `modules.required`. The specification of a machine names it: `{**uml.GUEST_MACHINE, "image": sre_docker_image("podman13")}`. `ad13` (Samba as a domain controller, sssd, winbind) has one too, with that kernel as it is and the packages of a domain;
- the machine enters its guest as root with a key that systemd writes at boot in `/root/.ssh/authorized_keys` when there is no such file. A lab whose students write that file needs what `podman13` has: the key read in a second file, `/etc/ssh/machine_keys/root`;
- a command of a guest starts in `/root`. One that changes user (`runuser -u`) goes to another directory first;
- `nftables.service` is disabled in the image: a lab that wants the rules of `/etc/nftables.conf` back after a reboot enables it;
- a guest knows its own name by the line the lab gives in `/etc/hosts` (`hosts=` of `network_script()`), where a machine has the one of its engine: the RADIUS plugin of `pppd` refuses every subscriber without it;
- the kernel has no asymmetric key type: no client certificate for NFS over TLS (`xprtsec=mtls`);
- a guest is small, and nothing is swapped: a grader's program that starts ten interpreters at once in 128 MiB has them killed. `lib/nfs_probe.py` forks instead. A server whose memory grows slowly (a domain controller, for some minutes after its start) needs a swap disk: one more disk (`disks={"b": 512}`), then `mkswap`, `swapon` and a line of `/etc/fstab` in a script (`samba-ad.py`). Measure such a lab over ten minutes, not at its first evaluation;
- the guest does not stop in emergency mode when a file system of `/etc/fstab` cannot be mounted: it goes on, and the unit is shown by `systemctl --failed`. A device that does not come is given up after 30 s;
- the UUID of a disk, its label and its content are in the guest: `lsblk` of the machine shows those of the host.

### LVM helpers (from `/opt/sre/lib/lvm.py`)

Helpers of the LVM lab (`lab/sre/_DRAFT_misc/lvm.py`: a group, volumes and `/etc/fstab`; three volumes resized; a worn disk replaced under a running service; snapshots to get a file back, to undo an upgrade and to copy a site; a thin pool that grows by itself; a mirror and a failed disk; three repairs; bonuses an encrypted disk, a cache, a RAID 5). The machine is read once, by the JSON reports of `pvs`, `vgs` and `lvs`, `findmnt`, `/etc/fstab` and the size of each file system:

```python
import lvm, uml
from sysadmin import marked_cmd, parse_marked

out, _ = self.test("disks1", uml.guest_cmd(marked_cmd(lvm.report_cmds())), timeout=uml.TEST_TIMEOUT, allow_error=True)
st = lvm.Storage.from_marked(parse_marked(out))
docs = st.volume("office", "docs")                      # None, or a Volume
docs is not None and docs.size == 200 * lvm.MIB and st.disks_of(docs) == {"/dev/ubdb"}
st.mounted(docs, "/srv/docs", "ext4") and st.in_fstab(docs, "/srv/docs", "ext4") and st.fills(docs)
```

- `Storage`: `group(name)` (`Group`: `extent_size`, `missing`, `autoactivation`…; `None` when there is no such group **or when two groups have that name**), `group_on(device)`, `disks(group)`, `physical_volume(device)`, `volume(group, name)` (`Volume`: `size`, `layout`, `segment_type`, `origin`, `pool`, `active`, `read_only`, `in_sync`, `health`, `stripes`, `stripe_size`, `cache_mode`, `is_snapshot`, `is_thin_snapshot`), `snapshots(volume)`, `disks_of(volume)` (through the RAID, thin and cache layers; a disk that is gone is `lvm.MISSING`), `mount_of()` / `mounted()` / `in_fstab()` (whatever way the line names the volume: path, label, UUID), `file_system(volume)`, `fills(volume)` (the file system was resized with its volume). Sizes are in bytes. Everything is `None`, empty or false on an empty output;
- `parse_settings()` reads the lines of `lvmconfig <section>/<option>`;
- for the states: `random_uuid()`, `set_option(section, option, value)` (a line of `/etc/lvm/lvm.conf`), `wait_in_sync("group/volume", …)`, and `note_in_use()` / `use_again()`, two scripts for `save()` and `restore()` that activate and mount again what was in use.

Facts worth knowing (LVM 2.03.31, measured): `dmeventd` extends a thin pool when it **fills up further**, not when `lvm.conf` changes; the extension leaves its command in `/etc/lvm/archive`; the merge of a snapshot whose origin is mounted waits for the next activation; a thin snapshot is not activated by itself (`-K`); a group with a missing disk is not activated at boot; the default LUKS format takes some ten seconds, and `cryptsetup` may warn about the memory and succeed.

### Host performance helpers (from `/opt/sre/lib/host_perf.py`, `host_load.py` and `sar_record.py`)

Helpers of the host performance lab (`lab/sre/_DRAFT_misc/host-performance.py`: which resource is short, and who takes it; the page cache, the swap and the process killed by the kernel; a service that waits for its disk; the limits of systemd; three days of `sar` records; three tickets; bonuses an alert on pressure, slices, compressed swap). A plain machine reads the `/proc` of its host: the machines of such a lab are guests with a kernel of their own (`uml.py`, above), whose load, memory and disks are theirs alone.

```python
import host_perf as perf

script = perf.slow_disks_script({"attic": ("/dev/ubdb", 60), "depot": ("/dev/ubdc", 0)})       # /srv/attic: 60 ms per request
script += perf.services_script(plan, units, settings, groups={"rush": ["renamer", "indexer"]})  # `load rush` for the students
uml.guest_script(self, "disk", script)
```

- **What is given on a machine**, as lines for `uml.guest_script()`: `services_script()` writes services that are all one program, `host_load.py`, under names of their own (a unit, a file of settings, a kind of work: compute, hold memory, write small records, copy large blocks, start processes without end…), and the command `load NAME|stop|status`. A load ends by itself after ten minutes (`LOAD_MINUTES`), and no grade should need one;
- `slow_disks_script(disks, mounts)` makes disks whose every request takes a fixed time, whatever the host is (the `delay` target of device-mapper), mounted at each boot with their options and their swap file. **50 ms at least**: below, the kernel polls and the processor looks busy;
- `records_script(spec)` writes the records of sysstat for days that never were, in the format of `sar` (`sar_record.py`: a quiet day, a busy hour, a disk that is short at a given time);
- **What the grader reads**: `unit_cmds(unit)` are commands for `marked_cmd()` of `sysadmin.py`, and `Unit.from_marked(found, unit)` gives `active`, `enabled`, and for each limit the pair *(in effect, after a reboot)*: `cpu_quota()`, `memory_max()`, `write_max()`, `oom_adjust()`. In effect is what the files of the kernel say; after a reboot is what the unit and its drop-ins say, those of `/run` left out. Also `parse_swaps()`, `parse_fstab()`, `last_sysctl()`, `timer_period()` (the minutes between two runs of a timer, whatever way it is written);
- `alert_script()`, `alert_output()` and `alert_cases()`: a program that reads `/proc/pressure/*`, its reference and the hidden inputs of `program_check.py`.

Facts worth knowing (Debian 13, systemd 257, sysstat 12.7, measured): after a drop-in and `systemctl daemon-reload`, `systemctl show` gives the new limit **while the kernel still applies the old one**, until the service is started again (`set-property` applies it at once); `systemctl enable sysstat-collect.timer` alone does not start the collection at the next boot, since the timer is wanted by `sysstat.service`: `systemctl enable --now sysstat` does both, and `ENABLED=` of `/etc/default/sysstat` changes nothing under systemd; `OnCalendar=` in a drop-in **adds** a time, unless an empty `OnCalendar=` comes first; a process that starts others without end takes the whole processor and no program of `top` shows it, `cs` of `vmstat` does.

### NFS helpers (from `/opt/sre/lib/nfs.py` and `/opt/sre/lib/nfs_probe.py`)

Helpers of the NFS lab (`lab/sre/_DRAFT_misc/nfs.py`: exports for two networks; permanent mounts of versions 3 and 4.2; users whose numbers differ; an NFSv4 tree, fixed ports and a firewall; a power cut, a client that gives up and locks; Kerberos; three repairs; bonuses NFS over TLS, home directories by autofs, quotas read by the clients). Its servers and its clients are guests with a kernel of their own (`uml.py`, above), so that the lab runs with every engine.

**What the servers really give** is asked by a client the students do not see. `install_probe()` is the script that writes its program (`nfs-probe`, the standard library only) in a hidden guest, `probe_cmd(jobs)` the command that runs it, once per evaluation:

```python
import nfs, uml

jobs = [nfs.job("docs_office", files_ip, "/srv/docs", "vers=3", nfs.read("read", "about.txt", 5123), nfs.write("root"), lane="files"),
        nfs.job("secret", files_ip, "/srv/secret", "", lane="files"),
        nfs.ports("open", [(files_ip, 2049), (files_ip, 22)], lane="files")]
probe = nfs.Probe(self.test("probe", uml.guest_cmd(nfs.probe_cmd(jobs)), timeout=150)[0])
probe.mounted("docs_office") and probe.sha256("docs_office", "read") == wanted      # the right export
probe.owner("docs_office", "root") == (65534, 65534)                                # root is squashed
probe.mounted("docs_office") and probe.refused("secret")                            # a refusal counts when the server works
```

- a job mounts one export in a mount namespace of its own and does its acts there: `read(name, file, uid, gid, groups, ticket)`, `write(name, uid, …, directory)`, `quota(name, uid)`; `ticket=(principal, password)` gets a Kerberos ticket for that act. `ports()` tries TCP ports;
- the jobs of one `lane` are done one after another, the lanes at the same time. **Put all the addresses of one server in one lane**: a client of NFS 4.1 or later that reaches a server by a second address recognises it and goes on with its first connection, and the server then applies the rights of the first network;
- nothing blocks: the mounts are `soft`, a job that takes too long is killed. An empty answer is a failure everywhere, never a refusal.

The files and the state of the machines:

- `parse_exports(text)` reads `/etc/exports` and the output of `exportfs -s` alike → `Export` (`path`, `client`, `options`, `writable`, `security`, `synchronous`); `lasting(running, written, path, *options)`: what is exported now is also in the files, so it comes back at the next boot;
- `parse_mounts(text)` reads `/proc/mounts` and `/etc/fstab` alike → `Mount` (`version`, `security`, `soft`, `local_locks`, `patience`: the seconds after which a `soft` mount gives up); `mounted_on(mounts, directory, path)`. Never `stat` a mounted directory in a test: a server that is off would hold the evaluation;
- `parse_rpcinfo()`, `parse_quota()`, `parse_klist_keytab()`; `keytab_script(principal, admin, password)`: the lines of a script that put a key of a service in the keytab of the machine, once;
- `mount_here_cmd(server, path, options, command)`: mounts an export for the time of one command, on a machine of the students, without a trace.

Facts worth knowing (Debian 13, nfs-utils 2.8, measured): the kernel keeps what a Kerberos ticket gave as long as the export stays mounted, after `kdestroy` too; `rpc-gssd` does not start without a keytab, and `mount` then says *an incorrect mount option was specified*; `rpc.rquotad` starts only when `/etc/fstab` has a quota option; Debian sets `manage-gids=y`, so the groups of a user are those **the server** knows; no lock is given for about 50 s after a start of the server with clients to wait for; a file written some seconds before a power cut is lost, the configuration of the students too: a program that cuts the power calls `sync` first. A server that starts again from nothing leaves its clients with stale mounts (`Stale file handle`), on which `find`, `mountpoint` and `mount` fail: a state that does it also takes them away on the clients (`umount -i -l`) and mounts again.

### iSCSI helpers (from `/opt/sre/lib/iscsi.py` and `/opt/sre/lib/iscsi_probe.py`)

Helpers of the iSCSI lab (`lab/sre/_DRAFT_misc/iscsi.py`: a target made from nothing with `targetcli`; a disk for a client, mounted at each boot; a target open to everybody that is closed, then CHAP both ways; one disk by two networks with multipath, and a network that fails; two disks in use that grow; three repairs; bonuses a persistent reservation, a thin volume that gets its blocks back, an encrypted disk). The target (LIO), the initiator (open-iscsi) and multipath belong to the kernel: the machines are guests with a kernel of their own (`uml.py`, above), so that the lab runs with every engine.

```python
import iscsi, uml
from sysadmin import marked_cmd, parse_marked

plans = iscsi.Disk("plans", "/dev/san/plans", uuid)                       # a volume of the server, and the number that its clients see
target = iscsi.Target(iscsi.iqn("atlas.lan", "plans"), (plans,), (array_ip,), {iscsi.iqn("atlas.lan", "app"): iscsi.Access()})
config = iscsi.render_config([target])                                    # for iscsi.SAVE_FILE, then iscsi.TARGET_UNIT is started again

jobs = [iscsi.job("mine", array_ip, iscsi.iqn("atlas.lan", "app"), target.name),
        iscsi.job("stranger", array_ip, "iqn.2026-01.org.example:{random}", target.name)]
probe = iscsi.Probe(self.test("probe", iscsi.probe_cmd(jobs), timeout=60)[0])
probe.login("mine") and probe.disk("mine", uuid)["size"] == size and probe.refused("stranger")
```

- **What a target really gives** is asked by a program of the grader, `iscsi-probe` (`install_probe()` writes it on a hidden machine, of any image with Python): an iSCSI initiator in user space, which takes any initiator name, with or without CHAP, and **writes nothing** on a disk. It tells the size, the serial number, the model and the write protection of each disk, what its first blocks look like, the keys and the holder of a reservation. `login()`, `refused()` (the target is there and says no: never true for a silence), `absent()` (the machine answers, nothing listens there), `proved()` (the second secret of mutual CHAP). Do not do this with open-iscsi: a second session under the name of a student's machine ends the first one;
- the name of a stranger has `{random}` in it: a target that was open remembers the initiators that came in, and lets them in again once it is closed;
- `Config(text)` reads `saveconfig.json` and the configuration that runs (`TARGET_CMDS`) alike; `lasting(running, saved, name)`: the next boot brings the same target back;
- `Initiator(found)` reads the outputs of `INITIATOR_CMDS` (and of `MULTIPATH_CMDS`): `sessions_of(target)`, `node(target, address)` (a record of `iscsiadm` and its settings), `automatic()` (what it logs in to at boot), `map(wwid)` (the disk of multipath, its paths and its policy), `mounted(directory)`, `stands_on(directory, uuid)` (which disk is under a mount, through a partition, LUKS or multipath), `in_fstab(directory)` (with `_netdev` and a name that does not change);
- `session_script()`: the lines of a script that make a record without a discovery, log in and wait for the disks; `wait_script()`: this wait alone; `wwid(uuid)`, `disk_path(uuid)` and `by_path(target, address, lun)`: the names of a disk on its clients.

Facts worth knowing (Debian 13, targetcli 2.1.53, open-iscsi 2.1.11, multipath-tools 0.11.1, measured): the commands of `targetcli` typed on one line are not saved, `exit` and `saveconfig` do; a target whose volumes belong to LVM comes back empty after a boot when LVM is late (`VOLUMES_FIRST`: a drop-in of the unit); LIO keeps a reservation over a boot with `--param-aptpl`, in `/etc/rtslib-fb-target/pr`, a directory that the packages do not make: without it each registration answers *Device not ready*, and is done all the same; a record for an address where nothing listens makes a boot last some 40 s more; the disks come up to a second after the end of `iscsiadm --login`, and `udevadm settle` is not enough to wait for them (`udevadm wait` with their names is); a second discovery starts the records of this server again from their default values, unless it has `-o new`; multipath takes no disk by itself without `find_multipaths yes` (`strict` by default); it sets `recovery_tmo` of the sessions itself (5 s, or `fast_io_fail_tmo`), whatever the record of `iscsiadm` says; `no_path_retry` in `defaults` loses against what multipath knows of LIO, and wins in `multipaths`.

### Wi-Fi helpers (from `/opt/sre/lib/wifi.py`, `/opt/sre/lib/wifi_air.py` and `/opt/sre/lib/wifi_probe.py`)

Helpers of the Wi-Fi lab (`lab/sre/_DRAFT_misc/wifi.py`: a first access point and its client; an old WPA configuration brought up to date; WPA3 and a transition network; one account per user with RADIUS; a client that checks its server; several networks and VLANs on one access point; bonus a second access point with fast transition). The radios are simulated by the kernel (`mac80211_hwsim`); `hostapd`, `wpa_supplicant`, `iw` and `tcpdump` use them like a card. The machines run the image `wifi13` (amd64 only), whose guest has a kernel of its own (`uml.py`, above): the lab runs with every engine, and the radios of two projects never meet.

**The air** is a network of the lab, drawn as a hub. In each guest a service, `sre-air`, carries the frames between its radios and that network; the radios on one air hear each other when they are on the same channel.

```python
import uml, wifi

class NetScheme(NetScheme0):
    _machine_specs = {"ap1": {**wifi.WIFI_MACHINE}, "laptop1": {**wifi.WIFI_MACHINE}}

    @sre_state(user_allowed=False)
    def initial(self):
        uml.start_guest(self, "ap1", disks={}, memory=128, nets=["eth0"])
        uml.guest_script(self, "ap1", wifi.air_script([wifi.radio("wlan0", "02:00:00:00:10:10", "eth0")])
                         + wifi.network_file("wlan0", ["192.0.2.1/24"]) + wifi.NETWORK_RELOAD)
```

| Function | Use |
|----------|-----|
| `WIFI_MACHINE` | the keys of the specification of such a machine: `image`, `shell`, `weight` |
| `radio(name, mac, air, power=None, hears=None)` | a radio: its interface, its address (`02:…`, in lower case), the interface of the machine on the air, the strength in dBm at which the others hear it; `hears={mac: dBm}`: the strength at which **it** hears some of them |
| `air_script(radios)` | the lines of a script that give the guest its radios, also after a reboot |
| `network_file(name, addresses, routes, bridge, vlans)`, `device_file(name, kind, vlan_id)` | the files of systemd-networkd for an interface, a bridge or a VLAN; `NETWORK_RELOAD` applies them |
| `render_hostapd(interface, channel, networks, country, radio_settings)` | the file of an access point; each network is a list of `(key, value)`, the first one its `ssid` |
| `render_supplicant(networks, country, settings)`, `render_network(network)` | the file of a client, or one `network={…}` block; the strings get their quotation marks |
| `parse_hostapd(text)`, `network_named(networks, ssid)`, `key_management(network)`, `parse_supplicant(text)` | the files the students wrote, as the programs read them |
| `associated(status, ssid, key_mgmt)` | `wpa_cli status`, read by `parse_key_values()` of `dot1x.py` |
| `channel_frequency(channel)` | the frequency of a channel of the 2.4 GHz band, in MHz |
| `trunk_cmd(interface)` | the command of the **machine**, before its guest starts, that lets 802.1Q tags reach the guest |

In the guest, `sre-air power wlan0 -80` (or `auto`) changes the strength of a radio, and `sre-air hear wlan0 02:00:00:00:10:10 -72` how well it hears one transmitter: this is how a laptop "walks" from one access point to another.

**What an access point really accepts** is tried by clients the students do not see. `probe_script()` installs the program (`wifi-probe`, the standard library only) in a hidden guest with one radio per client; `clients_cmd()` runs them all at once, once per evaluation:

```python
jobs = [wifi.client("modern", "wlan11", [("ssid", "campus"), ("key_mgmt", "SAE"), ("sae_password", secret), ("ieee80211w", 2)],
                    ["192.0.2.50/24"], ping={"ap": "192.0.2.1"}),
        wifi.client("old", "wlan12", [("ssid", "campus"), ("key_mgmt", "WPA-PSK"), ("psk", secret)])]
out, _ = self.test("probe", uml.guest_cmd(wifi.clients_cmd(jobs)), timeout=wifi.PROBE_TIMEOUT, allow_error=True)
seen = wifi.Clients(out)
seen.got_in("modern", "SAE") and seen.reaches("modern", "ap") and seen.refused("old")
```

- `Clients`: `got_in(name, key_mgmt)`, `refused(name)` (the network was heard and did not let it in: an access point that is off refuses nobody), `status(name)`, `reaches(name, target)` / `silent(name, target)`, `announced(name, ssid)` (the flags of the scan: `WPA2-PSK-CCMP`, `WPS`…), `moved(name, fast)` for a client sent to another access point with `roam=`. Everything is false or empty on an empty output;
- `profile_cmd(path, ssid, identity, password, servers)` hands one block of the student's own `wpa_supplicant` file to several authentication servers, on the loopback interface of the client: `Profile(out).accepts("real")`, `.refuses("stranger")`. No access point is needed, and the connection of the student is left alone;
- a user's VLAN, written in `users`, reaches the access point only with `render_eap_module(…, tunneled_reply=True)` of `radius.py`.

Facts worth knowing (hostapd and wpa_supplicant 2.10, measured): a client that knows WPA2 only is refused by a network of WPA3 only, and a transition network serves both; a client without `ca_cert` gives its password exchange to any server; a client whose signal stays correct does not look for another access point, `bgscan` decides when it does, and the change takes up to a minute; two bridges of the same name have the same address in two guests that have the same `machine-id`, and frames are then lost between them: the image leaves that file empty, and each guest makes its own.

### File services helpers (from `/opt/sre/lib/samba.py`, `/opt/sre/lib/ftp.py` and `/opt/sre/lib/pxe.py`)

Helpers of the file services lab (`lab/sre/_DRAFT_misc/file-services.py`: a Samba server for a team with its accounts, a group share and a public share; `smbclient` and a permanent `mount.cifs` with a credentials file; vsftpd with explicit FTPS behind a stateful nftables firewall, the passive range and the FTP conntrack helper; a network boot server, tftpd-hpa + ISC DHCP + nginx, that answers BIOS, UEFI and iPXE clients differently; three services with one fault each to repair; bonus SMB 3 only, signed and encrypted; image `sysreseval/identity13` since 1.46: Samba 4.22, cifs-utils, vsftpd 3.0.5, lftp, tftpd-hpa, tftp-hpa, the iPXE boot programs; `ws1`, the client of the students, is a [machine with a kernel of its own](#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy), image `sysreseval/storage13` since 1.60). Every access is tried from a hidden client, and a refusal counts only once the matching access works: an untouched project scores 0. `mount.cifs` needs the root of a kernel, which `ws1` has: the lab runs with every engine, and `restart_ws1` gives the students a new `ws1`. Every grading command is one line (a command is cut at its newlines on its way to a machine).

**SMB (`samba.py`, and the probe `smb_probe.py` copied to a machine by `install_smb_probe()`):**

- sessions: `smb_session_cmd(host, share, user, password, commands=, upload=, download=, max_protocol=)` (one `smbclient -c` run; `user=None` is a guest, `-N`; `upload` = a local path and the line of text to put in it first, `download` = a local path printed after `FILE_MARK`) + `parse_smb_session()` → `SmbSession` (`answered`, `negotiated`, `session_refused`, `tree_refused`, `connected`, `wrote(name)`, `fetched(name)`, `denied(name)`, `content`, `statuses`); `smb_session()` registers and parses in one call;
- the shares a server announces: `smb_list_cmd()` + `parse_share_list()` (`SmbShare`: name, kind, comment, from `smbclient -g -L`);
- what the server negotiates, without any client library: `smb_negotiate_cmd(host, dialects)` + `parse_smb_negotiate()` → `SmbNegotiation` (`connected`, `ok`, `refused`, `dialect`, `signing_required`, `encryption_capable`), an SMB 2 NEGOTIATE written by hand in `smb_probe.py` (`SMB2_DIALECTS`, `SMB3_DIALECTS`); `smb_capture_cmd(host, share, user, password, name, text)` + `parse_smb_capture()` → `SmbCapture` (a file written through `smbclient` while the probe listens on its own interface: `written`, the SMB 3 transform headers counted in `transform`, the file name and its text looked for in clear, `name_seen` / `text_seen`; `encrypted`), `smb_negotiate()` / `smb_capture()` register and parse;
- the server side: `TESTPARM_CMD`, `parse_smb_conf()` (sections and options, names folded as Samba reads them), `smb_bool()`, `render_share()` / `render_smb_conf(shares, global_options)` (`GLOBAL_OPTIONS`: a stand-alone server without printers), `samba_password_cmd(user, password)` (`smbpasswd -s -a`), `share_file_stat_cmd()` / `share_file_write_cmd()` / `share_file_remove_cmd()` + `parse_stat()` (owner, group and mode of what a session created, read on the server);
- the client side: `findmnt_cmd()` + `parse_findmnt()`, `parse_fstab()`, `mount_at(mounts, target)` (`Mount`: source, target, type, options), `parse_mount_options()`, `unc_parts()`, `mode_value()`, `render_cifs_fstab_line()`, `render_credentials()` / `parse_credentials()`, `cifs_credentials_cmd(target)` + `parse_cifs_credentials()` (`CredentialsFile`: the file an fstab line names, its owner, group and mode, the user name it holds, `private`; the password is never printed), `mount_credentials()`, `mount_has_password()`.

**FTP (`ftp.py`):**

- `ftp_curl_cmd(host, path, user=, password=, tls=, cacert=, name=, active=, upload=, quote=, head=, list_only=, max_time=12, connect_timeout=8)` (one `curl -v` run whose dialogue is kept; `user=None` is anonymous, `tls=True` requires explicit FTPS, `name` is the server name the certificate is checked against, `upload` = a local path and its line of text) + `parse_ftp_curl()` → `FtpTransfer` (`exit_code`, `ok`, `replies`, `codes`, `replied(code)`, `commands`, `sent(verb)`, `answered`, `logged_in`, `login_refused`, `tls`, `certificate_ok`, `passive_ports`, `body`); `ftp_curl()` registers and parses. The timeouts are longer than vsftpd's delay before a `530`: a shorter one reads a refusal as a server that does not answer;
- a firewall seen from outside: `tcp_from_port_cmd(dst_ip, port, source_port=20)` + `parse_tcp_verdict()` (`open`, `refused` or `dropped` for a connection made **from** a chosen source port: what tells a conntrack helper from a rule that accepts source port 20), `tcp_from_port()`;
- `parse_vsftpd_conf()`, `vsftpd_enabled()`, `render_vsftpd_conf(options, base=VSFTPD_BASE)`.

**Network boot (`pxe.py`, and the client `pxe_probe.py` copied by `install_pxe_probe(net_scheme, machine, command_iface=)`, which also installs the students' command `pxe-boot-test` when an interface is given; `pxe_probe_files(command_iface=)` gives the same files, `(path, content, mode)`, to a lab that writes them in a guest with `uml.write_file()`):**

- `pxe_boot_command(iface, clients=PXE_CLIENTS)` + `parse_pxe_boot()` → `{kind: PxeClient}` for `bios`, `uefi` (architecture 7), `uefi-bc` (9) and `ipxe` (user class `iPXE`): the DHCP offer (`offered`, `server`, `siaddr`, `filename`), the boot program fetched by TFTP and recognised by its SHA-256 among those of `/usr/lib/ipxe` (`program`, `program_family`), and for iPXE the script fetched by HTTP or TFTP, read (`script`, `script_shebang`, `kernel`, `kernel_args` / `argument_words`, `initrds`, `boot`, `problems`) with each file it names downloaded (`PxeDownload`: `ok`, size, SHA-256, error, HTTP status) and `loop` when iPXE is given a boot program again; `pxe_boot()` registers and parses. The client is standard library only: DHCP frames from `dhcp_probe.py` (its `build_request()` takes extra `options=` and `parameters=`, its replies carry `sname`, `file`, `tftp_server_name`, `bootfile_name`), TFTP with the `blksize` and `tsize` options, relative names of a script resolved against its URL;
- stand-in boot files derived from a seed, never stored: `boot_file_bytes(seed, name, size)`, `boot_file_sha256()`, `boot_file_command(seed, name, size, path)` (writes the same bytes in a machine);
- `tftp_fetch_cmd(host, name)` + `parse_tftp_fetch()` → `TftpFetch` (`exit_code`, `ok`, `sha256`, `size`, `answered`, `refused`; `TFTP_NOT_FOUND`, `TFTP_TIMEOUT`), `tftp_fetch()`;
- `render_pxe_dhcp_options(next_server, bios_file, efi_file, ipxe_url)` (the `if exists user-class … elsif option arch …` block of `dhcpd.conf`) with `ARCH_DECLARATION`, `render_ipxe_script(kernel, initrd, arguments)`, `render_tftpd_default()` / `parse_tftpd_default()`.

Facts worth knowing (Debian 13, measured on a Kathara host): a Samba share writable in `smb.conf` still refuses a write when the Unix directory does not allow it (`NT_STATUS_ACCESS_DENIED opening remote file`); `server min protocol = SMB3` means 3.1.1, and a default server answers 3.1.1 without requiring signing; vsftpd refuses a chroot whose root is writable (`500 OOPS`), answers `530` to a clear login when `force_local_logins_ssl=YES`, and waits a few seconds before a `530`; `/etc/nftables.conf` of a router must replace its own table only, never `flush ruleset` (the machine also holds the NAT table of the engine); `nf_conntrack_ftp` and `cifs` are loaded on the host at the first use; tftpd-hpa answers *File not found* for a name outside its root, *Permission denied* for a file its account cannot read (curl exits 68 and 71), and does not start when `TFTP_USERNAME` names no account; `isc-dhcp-server` needs `INTERFACESv4` in `/etc/default/isc-dhcp-server`; a machine of the Podman engine cannot mount a CIFS share.

### Active Directory helpers (from `/opt/sre/lib/samba_ad.py` and `/opt/sre/lib/ad_probe.py`)

```python
from samba_ad import (install_ad_probe, write_spec, connection, by_name, populate, ad_directory, ad_policy, ad_replication,
                      ticket, ticket_session, provision_command, dc_ready_cmd, one_worker_cmd, render_hosts,
                      render_resolv_conf, render_probe_krb5_conf, render_member_smb_conf, render_site_resolver,
                      parse_testjoin, parse_domain_id, short_name)
```

Helpers of the Active Directory lab (`lab/sre/_DRAFT_misc/samba-ad.py`: a domain controller provisioned with `samba-tool`, its accounts and password policies, a Linux workstation joined with `realm` and served by sssd, a file server joined with `net ads` and served by winbind, a second controller with its replication, its sysvol and the roles, three tickets with one fault each; bonus a web page opened by a Kerberos ticket; image `sysreseval/ad13` since 1.50: Samba 4.22, winbind, sssd 2.10, realmd, adcli, mod_auth_gssapi, faketime). Every point is read in the directory or measured from a hidden client, and a refusal counts only once the access it protects works: an untouched project scores 0. The controllers and the members of the domains have a kernel of their own ([Machines with a kernel of their own](#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy), the guest of the image `ad13` since 1.67): a controller writes the `security.*` attributes of its sysvol and the accounts of a domain have numbers far above 65536, which a rootless machine cannot do. Every engine runs the lab, and the helpers below work in those guests through `uml.Inside`.

**The directory (`ad_probe.py`, copied to a hidden machine by `install_ad_probe(net_scheme, machine)`; it uses the Samba Python library, so that machine needs the image `ad13` too):**

- each command reads a specification, a JSON file written by `write_spec(net_scheme, machine, name, spec)` (mode 0600: no password is on a command line of an archive). `connection(address, domain, netbios, password, user="Administrator")` gives the keys every specification has. The probe connects with NTLM to an address, so its answers depend on no DNS, no clock and no KDC;
- `ad_directory(grade, machine, name)` → `DirectoryFacts` (`connected`, `error`, `naming_context`, `host_name`, `netbios`, `policy`, `roles` / `holds_every_role(controller)`, and the objects of the searches of the key `search`, a dictionary of `by_name(account, *attributes)`: `entry(label)`, `value()`, `values()`, `number()`, `inside(label, container)`, `member_of(label, group)`);
- `ad_policy(grade, machine, name)` → `PolicyFacts`: the policy **measured** with an account the probe creates and removes: `minimum(n)` (a password of n − 1 characters is refused for its length, one of n accepted), `group_minimum(n)` (the same as a member of a group that has a policy of its own), `locked_after` (the number of failures that lock the account);
- `ad_replication(grade, machine, name)` → `ReplicationFacts` (`first_to_second`, `second_to_first`): a value written on one controller, a replication asked, the value read on the other one;
- `populate(net_scheme, machine, spec)` fills a domain that the lab gives (`units`, `users`, `groups`) from the controller itself, in less than a second (one `samba-tool` command per account takes about one second each), and leaves nothing on the machine.

**Tickets and members:**

- `ticket(grade, machine, user, domain, password, tag)`: a ticket asked with the `krb5.conf` of `render_probe_krb5_conf({domain: address of its KDC})`, which names one controller per realm: the answer says something of that controller and of no DNS;
- `ticket_session(grade, machine, principal, password, host, share, commands=, …)` → `SmbSession` of `samba.py`: a ticket, then a session opened with that ticket and nothing else (the new option `ccache=` of `samba.smb_session_cmd()`; `host` must be a name, a ticket is given for a name);
- `testjoin_cmd(domain="")` + `parse_testjoin()` (`adcli testjoin` or `net ads testjoin`), `parse_domain_id()` → `DomainId` (the output of `id`, whose group names may hold spaces), `short_name()` (`EXAMPLE\zoe` and `zoe@ad.example.org` are `zoe`), `parse_keytab_keys()` (`klist -ke`), `minutes()` (an interval of the directory, in units of 100 ns), `same_dn()`, `parent_dn()`.

**Files and commands, shown in the solutions and run by the states:** `provision_command(domain, netbios, password, forwarder)`, `dc_ready_cmd(password)` (waits until the controller answers in LDAP and gives a ticket), `one_worker_cmd()` (one process per service on a controller the lab gives, 60 to 200 MiB less), `nsswitch_cmd("sss" | "winbind")`, `sssd_restart_cmd()`, `render_hosts()`, `render_resolv_conf()`, `render_member_smb_conf(domain, netbios, low, high, shares)`, `render_site_resolver(domains, records, pointers)` (an `unbound.conf` that asks each domain to its controllers and answers anything else at once, without Internet).

Facts worth knowing (Debian 13, Samba 4.22, measured on a Kathara host): a domain is provisioned in 4 s and a second controller joins in 3 s; the first replication may take 50 s by itself, `samba-tool drs replicate` does it at once; Samba replicates the directory but **never the sysvol**, to be copied with its attributes (`samba-tool ntacl sysvolcheck` tells); the default policy asks for 7 characters and locks nothing; a reverse record that gives another name for a controller breaks `realm join` (*Server not found in Kerberos database*), a missing one does not; a DNS server that does not answer makes the logins hang, one that answers NXDOMAIN at once does not; `realm leave` removes `sssd.conf`; `net ads join` does not start winbind, and the names of the domain are unknown to `chgrp` until it runs; an account without `msDS-SupportedEncryptionTypes` gets an RC4 key in its keytab, `net ads enctypes set <account> 24` before the export gives AES keys only; systemd refuses a sixth start of sssd within ten seconds (`systemctl reset-failed sssd`); a clock more than 5 minutes off gives *Clock skew too great*, which `kinit` hides by correcting the time unless `kdc_timesync = 0`.

### VRRP / keepalived helpers (from `/opt/sre/lib/vrrp.py`)

```python
from vrrp import (parse_keepalived_conf, find_instance, instance_group, tracked_scripts, parse_tcpdump_vrrp,
                  adverts, virtual_mac, master_down_interval, read_archive, apply_archive_cmd, wait_cmd)
```

Helpers of the VRRP lab (`lab/sre/_DRAFT_misc/vrrp.py`: two keepalived routers, a LAN and a WAN virtual address in a sync group, a health check, authentication and unicast peers, load sharing, a virtual MAC, VRRPv3 / IPv6). The images ship keepalived from version 1.33 on.

**Configuration** (pure): `parse_keepalived_conf(text)` → `{'global_defs', 'scripts', 'groups', 'instances', 'errors'}` with typed fields per instance (`vrid`, `priority`, `interface`, `state`, `advert_int`, `version`, `auth_type` / `auth_pass`, `vips` / `excluded_vips` as `{'address', 'prefixlen', 'dev', 'family'}`, `unicast_src_ip` / `unicast_peers`, `track_scripts` / `track_interfaces` as `{'name', 'weight'}`, `use_vmac`, `nopreempt`, `notify`). Queries: `find_instance(conf, vrid=, interface=, vip=)`, `instance_group(conf, instance)`, `tracked_scripts(conf, instance)` and `tracked_interfaces(conf, instance)` (the instance's own entries and those of its sync group), `notify_paths(conf, instance)`, `instance_addresses(instance, excluded=False)`.

**Advertisements**: `vrrp_capture_cmd(interface, seconds)` is a `tcpdump -e -n -v` of a few seconds; `parse_tcpdump_vrrp(output)` reads VRRPv2 and VRRPv3 lines, IPv4 and IPv6, with or without `-e` / `-v`: `src`, `dst`, `family`, `version`, `vrid`, `priority`, `auth_type`, `password` (a capture shows the `auth_type PASS` password in clear), `interval` in seconds, `addresses`, `ttl`, `src_mac`, `dst_mac`. `adverts(frames, vrid=, src=, version=)`, `advert_interval(frames)`, `is_multicast_advert(frame)` (false for unicast peers).

**Arithmetic**: `virtual_mac(vrid, ipv6=False)` (`00:00:5e:00:01:<vrid>`), `skew_time(priority)`, `master_down_interval(advert_int, priority)` (3.61 s for priority 100 and one advertisement per second). `parse_notify_log(text)` + `notify_states(entries, name)` read the lines a `notify` script writes from its four arguments.

**Hidden mirror** (the technique of `lib/hidden_mirror.py`): a failover cannot be graded on the students' routers without breaking them, so their files are replayed on hidden clones. `config_archive_cmd()` prints `/etc/keepalived` and `/etc/radvd.conf` as one base64 tar; `read_archive(encoded)` checks it **before anything is unpacked** (plain files under the two paths only, 64 KiB at most; `None` otherwise) and returns `{path: {'content', 'mode'}}` (`archive_text()`, `archive_mode()`); `apply_archive_cmd(encoded)` unpacks it on a clone and restarts keepalived and radvd; `stop_cmd()` stops them and removes what a killed keepalived leaves. Register the steps of the scenario only when the archive read at step 1 is valid (decide on its content, never on the pass number: `sre re-eval` calls `grade()` once).

Failures are plain commands on the clones (`ip link set eth0 down`, `drop_echo_from_cmd(address)` / `fault_clear_cmd()` to make a machine ignore the pings of a router). Measurements come after `wait_cmd(condition, seconds)`, a bounded wait on `holds_address(address)` or `echo_server_is(host, name)`, registered as a command of its own so that retuning it never changes the key of a measurement.

**Forged advertisements**: `install_vrrp_probe(net_scheme, machine)` copies `lib/vrrp_probe.py` (standard library, raw socket) into a hidden machine; `forged_adverts(grade, machine, vrid, vips, step=, seconds=8, priority=255, password=None)` makes it announce the virtual router for a few seconds and returns `{'sent', 'error', 'heard'}`. A master protected by a password keeps its address; an unprotected one releases it for the duration.

Facts worth knowing (verified in the running lab on 2026-11-11, keepalived 2.2.7):

- with `state MASTER` and a priority below 255 an instance still starts as a backup (3.4 to 3.7 s before it takes over); a stopped master is replaced within 0.1 s (priority 0 advertisement), a link put down after the master-down interval;
- in a sync group the weights of tracked scripts are ignored: track them unweighted, a failure puts the whole group in the FAULT state (4 to 6 s with `interval 2` / `fall 2`);
- `use_vmac` needs a **switch**: the backup keeps its `vrrp.<vrid>` macvlan up, so on a hub it receives the frames sent to the virtual MAC too and forwards them a second time. Set `arp_announce=2` on the routers, or the clients learn the real MAC address back;
- `vde_switch` keeps a MAC address 3 s on its old port (`Min persistence`): a virtual MAC is unreachable 3 to 4 s after a clean handover unless `hash/setminper 0` was run on a managed switch. `switch_cmd()` cannot do it in `initial` for a lab with privileged machines (the console is out of reach once the privileges are dropped at the start): run it with `test_switch()` at the first step of the evaluation;
- radvd with `AdvRASrcAddress { fe80::1; };` advertises from the virtual link-local address on the master and stays silent on the backup.

### VoIP helpers (from `/opt/sre/lib/voip.py`)

```python
from voip import (daemon_spec, daemon_account, daemon_calls, install_sip_probe, sip_daemon_cmd, sip_kick,
                  run_spec, register_scenario, call_scenario, sip_probe, get_phone_calls, find_calls,
                  get_contacts, get_aor, get_dialplan, get_voicemail_messages, render_baresip_config)
```

Helpers of the VoIP lab (`lab/sre/_DRAFT_misc/voip.py`: Asterisk 22 with chan_pjsip, baresip softphones, a trunk to a second PBX, phones behind a NAT, SIP over TLS and SRTP; image `sysreseval/voip13`, which compiles Asterisk from its sources since Debian 12 and 13 do not package it). The grading is behavioural: SIP phones of the probe call through the PBX and report what they heard.

**The phones of the probe** (`lib/sip_probe.py`, standard library only: SIP over UDP and TLS with digest authentication, SDP, RTP in G.711 A-law / µ-law, RFC 4733 digits). State side, `install_sip_probe(net_scheme, machine)` then `net_scheme.cmd(machine, sip_daemon_cmd(spec))` starts persistent phones described by `daemon_spec(local_ip, [daemon_account(user, password, server, sip_port, mode='answer'|'busy'|'none', tone=Hz, refresh=, calls=daemon_calls(number, every=25))])`: each keeps its account registered, answers its calls with its own tone or with `486 Busy Here`, can call a number periodically, and logs every call it receives. Grade side: `sip_kick(grade, machine, spec)` makes them register at once (an evaluation never waits for the retry period of a phone whose account was just created) and returns their status (`registered(user)`); `sip_probe(grade, machine, run_spec(local_ip, [[scenario, ...], ...], deadline=40))` runs scenarios — the tracks in parallel, the scenarios of a track in turn — `register_scenario(id, server, user, password, contact=False)` (without a contact the REGISTER only queries: it never evicts a phone) and `call_scenario(id, server, user, password, to, tone=, duration=, display=, codecs=, dtmf=[{'at': 1.0, 'digits': '1'}], voicemail=, srtp=, transport='tls', ca_file=, server_name=)`, and returns `{id: ScenarioResult}` with `status`, `answered`, `refused`, `payloads`, `media_port`, `heard` / `hears(Hz)`, `source_hosts(tail=True)`, `tos_values`, `reinvites`, `tls_verified`. `get_phone_calls(grade, machine, step=)` + `find_calls(calls, user=, action='answered', heard=, from_user=, since=)` read what the phones received.

**Tones**: every phone and every test call sends its own frequency among `TONES` (80 Hz apart) and reports those recognised in what it receives: a call tells who answered and that the sound flows in both directions, without any sound device.

**The Asterisk console** (pure parsers and thin wrappers around `asterisk -rx`): `get_endpoint()` / `get_aor()` (`pjsip show endpoint|aor`: the parameter table, `flag()`, `codec_list()`), `get_contacts()` (`pjsip show contacts`), `get_transports()`, `get_identifies()`, `get_rtp_settings()`, `get_dialplan(grade, machine, context)` (`dialplan show`, `dialplan_applications()`), `get_voicemail_messages(grade, machine, mailbox)` (the information files of the messages); `asterisk_start_cmd()` starts a PBX that has no systemd. **baresip**: `render_baresip_config(tone=, recordings=)` (no sound card: a sine as microphone, what is received recorded as wav files), `render_baresip_account()`, `baresip_start_cmd()`.

Facts worth knowing (verified in the running lab on 2026-11-11 and 12, Asterisk 22.12.0, baresip 1.0.0):

- a REGISTER for an unknown account or with a wrong password gets `401` again; an AOR left at `max_contacts = 0` (the default) refuses every REGISTER with `403`; an endpoint without `allow` refuses every call with `488`;
- with `direct_media = yes` (the default) both parties get a re-INVITE right after the answer and the RTP flows phone to phone; with a phone behind a NAT this sends the other party to its private address (and the later BYE is lost);
- `core reload` opens a new TLS transport; one that is already open keeps its address and port until Asterisk restarts (`pjsip reload` is an alias of `res_clialiases`: without this module the command does not exist);
- `media_encryption = sdes` refuses a plain `RTP/AVP` offer with `488`, and an endpoint without it refuses `RTP/SAVP`;
- baresip finds `~/.baresip` through `$LOGNAME` or `$USER`, which a `docker exec` shell does not set: the image puts a wrapper in `/usr/local/bin`.

### AAA helpers (from `/opt/sre/lib/radius.py`, `/opt/sre/lib/dot1x.py`, `/opt/sre/lib/kerberos.py`)

```python
from radius import (radius_request, auth_attrs, totp_shell, get_detail_records, render_client, render_users_entry,
                    render_huntgroup, render_ldap_module, render_eap_module, render_default_site, reset_cmd)
from dot1x import (get_all_sta, station_authorized, get_wpa_status, supplicant_authorized, eapol_test,
                   render_hostapd_wired, render_port_control_nft, render_action_script, render_network_block)
from kerberos import (kinit_test, gssapi_ssh, negotiate_curl, kadmin_cmd, kadmin_local_cmd, get_principal,
                      get_policy, get_keytab, render_krb5_conf, render_kdc_conf, render_kadm5_acl, create_realm_cmds)
```

Helpers of the AAA lab (`lab/sre/_DRAFT_misc/aaa.py`: FreeRADIUS with local users, an LDAP directory, TOTP and a per-NAS policy, EAP, 802.1X on a Linux switch, MIT Kerberos with kerberized ssh / HTTP, pam_krb5 and a cross-realm trust); image `sysreseval/identity13` (init13 + FreeRADIUS, hostapd, wpa_supplicant, eapol_test, the MIT KDC and clients, pam_krb5, pam_radius_auth, mod_auth_gssapi, oathtool, and the mail servers of the mail labs; the configuration of FreeRADIUS as installed is kept in `/usr/local/share/sre/freeradius-pristine`, which `reset_cmd()` copies back). Every command is one shell line ending with a `===RC <status>` marker, so a registration-pass placeholder never reads as an answer.

**RADIUS**: `radius_request(grade, machine, server, secret, auth_attrs(user, password, chap=False, extra=[...]))` sends an Access-Request with `radclient` and returns a `RadiusResult` (`accepted`, `rejected`, `no_reply`, `attr(name)` without the tag of `Tunnel-*:0`); a password piece may be a shell expression, `(password, totp_shell(secret))` = the password followed by the current TOTP code computed in the container by `oathtool` (`totp_shell(secret, "now + 10 minutes")`: a wrong code that looks right). `get_detail_records()` parses the accounting `detail` files. The renderers write a complete `default` virtual server (`render_default_site(ldap=, ldap_policy=, totp=)`), the `eap` and `ldap` modules, `clients.conf` blocks and `users` entries. **802.1X**: `get_all_sta()` + `station_authorized()` (`hostapd_cli all_sta`), `get_wpa_status()` + `supplicant_authorized(status, 'peap'|'tls')` (`wpa_cli status`), `eapol_test(grade, machine, conf, server, secret)` → `success`, `failure`, the certificate subjects. **Kerberos**: `kinit_test(grade, machine, principal, password, ccache, then=[...])` runs `kinit` (password on stdin) into its own ccache, then each command of `then` with it (`gssapi_ssh('dev2@srv.corp.lan')`, `negotiate_curl(url)`, `kvno …`): `ok`, `error` (`revoked`, `password`, `unknown`, `unreachable`), `then` = `[(output, status)]`; `get_principal()` / `get_policy()` / `get_keytab()` read `kadmin.local getprinc|getpol` and `klist -k`.

Facts worth knowing (verified in the running lab on 2026-11-18, FreeRADIUS 3.2.1, hostapd 2.10, MIT krb5 1.20):

- the `hostapd@` unit is `BindsTo=` the udev device of its interface, which never becomes active in a container: systemd stops hostapd right after starting it (the image ships copies of the units without that dependency);
- hostapd's `wired` driver authenticates but does not close the port: the lab filters with an nftables `bridge` table and a set filled by a `hostapd_cli -a` script; the EAPOL frames (`01:80:c2:00:00:03`) cross the bridge's `input` hook before reaching hostapd, so that chain must accept `0x888e`; an event that happens before `hostapd_cli` attaches is lost and a station authenticating again while authorized emits no new `AP-STA-CONNECTED`: resynchronise from `all_sta` once `hostapd_cli` runs;
- rlm_ldap does not set `Auth-Type` itself: without the (commented) block of the installed `default` site after `-ldap`, a user found in the directory gets `No Auth-Type found`;
- the `totp` module only works in `authenticate` (`&control:TOTP-Secret`, `&request:TOTP-Password`);
- `pam_radius_auth` sends the NAS-IP-Address of the device: a `huntgroups` line on it works;
- sshd builds its GSSAPI acceptor name from the short hostname (`host/srv`): with a keytab for `host/srv.corp.lan`, `GSSAPIStrictAcceptorCheck no` is needed; `kadmind` restarted on the KDC while another machine runs `kadmin` gives `Communication failure with server` (put those commands in a later step).

### ISP access helpers (from `/opt/sre/lib/isp_access.py` and `/opt/sre/lib/pppoe_probe.py`)

```python
from isp_access import (render_pppoe_server_options, pppoe_server_cmd, render_secrets, render_peer, get_ppp_links,
                        install_pppoe_probe, pppoe_dial, echo_check, iperf3_check, pppoe_probe_spec, pppoe_probe,
                        render_kea_dhcp6, parse_kea_leases, kea_prefix_holder, render_dhcp6c_conf, delegated_subnet,
                        cgn_capacity, cgn_block, cgn_index, render_cgnat, cgnat_generator_script, abuse_login,
                        render_shaping_script, rate_within, accounting_record, render_mss_clamp, download_cmd,
                        render_dhcpd_option82, dhcrelay_option82_cmd)
```

Helpers of the ISP access lab (`lab/sre/_DRAFT_misc/isp-access.py`: a PPPoE server and a subscriber's box, subscribers authenticated and accounted by RADIUS, a prefix delegated by Kea to a router that numbers its LAN from it, carrier-grade NAT with one block of ports per subscriber, a rate per subscriber read from a RADIUS attribute, four faults to find, and as a bonus one DHCP pool per line chosen by option 82). The image `identity13` ships ppp 2.5.2 with the files of its RADIUS client, rp-pppoe 4.0, Kea's DHCPv6 server and `wide-dhcpv6-client`. The lab runs with every engine: a rootless Podman machine has no `/dev/ppp`, so its machines that run `pppd` have a kernel of their own ([Machines with a kernel of their own](#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy), image `storage13`), and the helpers work in them through `uml.Inside`. In an ordinary machine `pppd` needs `privileged` and an engine that gives it the root of a kernel (`container_engines = ("kathara", "kathara-kvm")`).

**A subscriber the grader dials (`pppoe_probe.py`, copied to a hidden privileged machine by `install_pppoe_probe(net_scheme, machine, dial_tool=False)`):**

- `pppoe_probe(grade, machine, pppoe_probe_spec(dials, interface="eth0", timeout=12), timeout=60)` runs every dial of the spec at once, each a `pppd` of its own (kernel-mode PPPoE, its own unit `ppp40`, `ppp41`…, never the default route of the machine), then the checks of each session that came up through that session alone, then hangs everything up and waits until no `pppd` is left. The spec must be built from the data of the lab only: the command is the same on every pass of `grade()`.
- `pppoe_dial(id, user, password, auth="chap", checks=())`: `auth="chap"` refuses PAP (the password never leaves in clear), `"pap"` refuses CHAP, MS-CHAP and EAP: what a server that requires CHAP must turn away.
- checks: `echo_check(id, host, port=80)` (the page of `server_echo.py`: the address and port the server saw, i.e. after any NAT), `download_check(id, url)`, `ping_check(id, host)`, `iperf3_check(id, host, port, kbit=, reverse=, udp=True)` (a UDP run offering `kbit`, or TCP with `udp=False`; the result is the rate the receiving end measured).
- the result is a `ProbeRun` (`errors`, `started`, `ended`, `dial(id)`); a `Dial` has `rc`, `connected` (an access concentrator answered), `up` (IPCP came up), `auth_failed` (pppd's status 19), `refused` (`connected and not up`), `local`, `peer`, `mtu`, `log` (the last lines of pppd) and `check(id)` / `ok(id)`.
- with `dial_tool=True` the machine also gets the command `pppoe-dial LOGIN PASSWORD [--pap] [--interface ethN]`: a session in the foreground, for students to test a line with.

**PPPoE files and commands:** `render_pppoe_server_options(radius=False, radattr=False)` (the options `pppoe-server` gives the `pppd` of each session), `pppoe_server_cmd(interface, local, first_remote, count, ac_name)` / `pppoe_server_restart_cmd(...)`, `render_secrets(accounts)` (`chap-secrets`), `render_peer(interface, login, extra=())`, `redial_cmd()`, `wait_ppp_cmd()`, and `get_ppp_links(grade, machine)` → `PppLink` objects (`name`, `mtu`, `local`, `peer`, `up`) from `ip -j addr show`.

**RADIUS for subscribers** (with `radius.py`): `radiusclient_server_cmd(server)` and `render_radiusclient_servers(server, secret)` configure the client of pppd's `radius.so`; `accounting_record(records, status, login, address=None, since=None)` finds a Start or Stop record of `radius.get_detail_records()`; `plan_text(down, up)`, `render_shaping_script()` (an `ip-up.d` script that reads `Filter-Id` in the file `radattr.so` writes for the session and sets a `tbf` and an ingress policer) and `rate_within(measured, plan, low=0.7, high=1.15)`.

**Prefix delegation:** `render_kea_dhcp6(interface, subnet, pool, delegated_len=56, reservations=[(duid, prefix)])`, `kea_leases_cmd()` + `parse_kea_leases()` (the lease file is a journal: the last row of a lease counts) + `kea_prefix_holder(leases, prefix)` (the DUID of an active lease), `render_dhcp6c_conf(wan, lan, sla_id)`, `dhcp6c_interface_cmd(wan)`, `duid_file_cmd(duid)` (gives `dhcp6c` a chosen DUID), `delegated_subnet(prefix, sla_id)`, `render_radvd_delegated(lan)`. The grader asks for a prefix itself with the IPv6 probe: `ipv6.dhcp6_query(id, duid=..., ia_pd=True, ia_na=False)`, whose replies carry `prefixes` (`Dhcp6Prefix`).

**CGNAT with deterministic port blocks:** `cgn_capacity(block_size)`, `cgn_block(index, block_size)` → `(first, last)`, `cgn_index(port, block_size)`, `cgn_subscriber(network, index)`, `render_cgnat(network, public, block_size, count, oif)` (one nftables map `subscriber : public . first-last`, then the protocols without ports) and `cgnat_generator_script(...)`, a shell script that writes the same table byte for byte. The session log of an abuse report: `draw_line_sessions(rng, logins, indexes, day_start, shared)` (some addresses change hands twice in the day), `line_sessions(rows)`, `render_line_sessions(sessions, network)`, `session_holder(sessions, index, when)`, `abuse_login(sessions, block_size, port, when)`, `stamp(epoch)` (always UTC).

**The path MTU black hole of a PPPoE line:** `render_mss_clamp(oif="ppp0", mss="rt mtu")`, and for the server side `render_www_nginx()`, `render_pmtu_blackhole()` (drops the ICMP errors path MTU discovery needs), `www_start_cmd()`, `download_cmd(host, port)` + `downloaded(output)`.

**Fault families of a troubleshooting part:** `CPE_FAULTS` + `cpe_fault_files(fault, line, lan, login, password, wrong_password)`, `RADIUS_FAULTS` + `radius_fault_entry(fault, login, password, address, wrong_password, plan=None)`, `BNG_FAULTS` + `bng_fault(fault, address)` / `bng_fault_clear_cmd(address)`, `MSS_FAULTS` + `render_mss_fault(fault)`: each renders the working configuration with one thing wrong (`None`: nothing wrong).

**IPoE and option 82:** `dhcrelay_option82_cmd(server, lines, uplink)` (`dhcrelay -a`: the circuit-id is the name of the interface the request came in by) and `render_dhcpd_option82(listen_net, subnet, router, lines)` (a class per circuit-id, a pool per class).

Facts worth knowing (Debian 13, measured on a Kathara host): a client that offers PAP only to a server that requires CHAP ends with `LCP terminated by peer (peer refused to authenticate)`, and so does a client whose `user` has no line in its `chap-secrets`; a wrong password ends with pppd's status 19; `pppoe-server` reads its options file at each session (no restart after a change); without `noipv6` pppd logs `sif6addr_rtnetlink: Permission denied` on a machine without IPv6; `/var/run/radattr.pppN` exists only while the session is up; an `ip-up.d` script with a dot in its name is skipped by `run-parts`; FreeRADIUS 3.2.7 prints a BlastRADIUS warning at each request of pppd, which is harmless here; a session id reused while the former `pppd` is still closing fails with `Failed to connect PPPoE socket: 114`; with `INTERFACESv4=""` the unit `isc-dhcp-server` also starts a DHCPv6 server and ends as `failed`; Kea delegates a prefix and installs no route for it: the operator's router needs one.

### 5G core helpers (from `/opt/sre/lib/fiveg.py` and `/opt/sre/lib/fiveg_probe.py`)

```python
from fiveg import (random_plmn, random_imsi, random_sd, random_nci, gnb_id, gnb_name, opc_from_op, home_network_key,
                   to_yaml, amf_config, smf_config, upf_config, core_files, core_units, gnb_config, ue_config,
                   subscriber, subscribers_js, load_subscribers_cmd, dbctl, install_probe, write_files,
                   phone, ping_check, http_check, probe_spec, get_probe, get_nodes, get_sections, get_info,
                   gnb_amf, ue_registered, ue_sessions, session_of, in_pool, parse_suci, nrf_cmd, nrf_profiles,
                   profile_smf_info, parse_sctp, parse_udp_listeners, interface_addresses, route_device)
```

Helpers of the 5G core lab (`lab/sre/_DRAFT_misc/5g-core.py`: the subscribers of an operator, an AMF and its first cell, a phone with two PDU sessions, a UPF between N4, N3 and N6, a second slice with its own SMF and UPF, a cell and a phone that do not work, and as a bonus a phone that conceals its identity); image `sysreseval/mobile13` (init13 + Open5GS 2.8.0, MongoDB 9.0 with `mongosh`, `open5gs-dbctl`, UERANSIM 3.4.0 with the units `ueransim-gnb` and `ueransim-ue`; amd64 only). A 5G network is one chain, so each part of that lab has a seat of its own (one or two machines the students configure, as the packages ship them) and the rest of its chain on hidden machines: the helpers write those hidden cores, cells and phones, and read what a student's machine shows.

**Phones the grader attaches (`fiveg_probe.py`, copied to a hidden machine as `/usr/local/sbin/sre-5g-probe` by `install_probe(net_scheme, machine)`):**

- `get_probe(grade, machine, spec_path, timeout=60)` runs `sre-5g-probe attach`: every phone of the file is attached afresh (one `nr-ue` each), and the result is `{name: phone}` with `registered`, `refusal` (the cause of a reject), `sessions` (a list of `id`, `dnn`, `sst`, `sd`, `address`, `device`, `active`, `ambr_down` and `ambr_up` in kbit/s), `errors` (the last lines the phone logged) and `checks` (what each check got through the session of its DNN). Whatever the command printed, a phone is a dict and its `sessions` and `checks` are lists of dicts.
- the file is `probe_spec([phone(name, imsi, mcc, mnc, key, op, gnb, sessions, op_type="OPC", checks=[...])], timeout=8)`; a check is `ping_check(dnn, target)` or `http_check(dnn, url)`. A name starts the names of the phone's TUN devices: a letter then at most ten of `a-z0-9_`, never twice in one file (a `ValueError`).
- the other actions are units of the hidden machines (`probe_unit(description, args)`): `bench SPEC ADDRESS PORT` (a page that lists the phones and attaches the one asked for: what a student who provisions subscribers tests with), `beacon SPEC` (a phone that stays attached and asks a URL every few seconds: traffic to capture), `dn ADDRESS PORT WORD` (a data network that answers a code word and the address the request came from: NAT is told from routing), `gnb CONFIG NODE` (a cell started again until its NG Setup succeeds).

**The files of a core:** `core_files(mcc, mnc, tacs, ngap_addresses, slices, smfs, upf=None, amf_name=, database=, scp_addresses=, hnet=)` gives every Open5GS file of a core in one machine (each function on the loopback address of the packages, the AMF also on the N2 addresses), `core_units(smfs, upf, database)` its units in starting order. `smfs` are the keyword arguments of `smf_config(sessions, upfs, info=, name=, address=, ...)`: a second SMF has a name and an address of its own and gets a unit; `info` (`(sst, sd, dnns)`) is what the NRF tells the AMF of it. `upf_config(sessions, gtpu_address, pfcp_address)`, `amf_config(...)`, `tun_netdev()` / `tun_network(gateways)` (the device `ogstun`) and `to_yaml(obj)` are also there for the solution of a part. A session is `(subnet, gateway, dnn)` or `(subnet, gateway, dnn, range)`.

**The files of UERANSIM:** `gnb_config(mcc, mnc, nci, tac, link_ip, ngap_ip, gtp_ip, amf_addresses, slices)` and `ue_config(imsi, mcc, mnc, key, op, gnb_search_list, sessions, op_type="OPC", protection_scheme=0, home_public_key="", home_key_id=1)`; `gnb_id(nci)`, `gnb_name(mcc, mnc, nci)` and `ue_name(imsi)` give the names `nr-cli` knows the nodes by.

**Subscribers:** `subscriber(imsi, key, opc=None, op=None, sessions=[{"dnn", "sst", "sd", "ipv4", "ambr"}])` is the document `open5gs-dbctl` writes, `subscribers_js(documents)` the `mongosh` script that makes the database hold exactly these, `load_subscribers_cmd()` waits for `mongod` and runs it; `dbctl(command, *args)` is one `open5gs-dbctl` command. `opc_from_op(key, op)` computes OPc (Milenage), `home_network_key(private_hex)` the public key of a home network key of profile A.

**What an instance draws:** `random_plmn(used)` (a test MCC, never the PLMN of the shipped files), `random_imsi(mcc, mnc, used)`, `random_sd(used)`, `random_nci(used_gnb_ids)`.

**Reading a machine:** `get_nodes(grade, machine, commands=("status",), amf_info=False)` runs the `nr-cli` commands on every node of the machine as one test and returns its sections (`nodes`, then one per node and command); `nodes(sections)` lists the nodes, `node_answer(sections, node, command)` parses an answer (`parse_nr_cli()`), `gnb_amf(sections, node)` is the AMF a cell is connected to, `ue_registered(status)`, `ue_sessions(ps_list)`, `session_of(sessions, dnn)`, `in_pool(address, pool)`, `parse_suci(suci)` (the scheme, the key id, the routing indicator and the scheme output of a stored SUCI). `get_sections(grade, machine, {name: command})` runs several commands as one test (`split_sections()`); `get_info(grade, machine, "gnb-info" | "ue-info" | "pdu-info")` reads an information page of the AMF or the SMF; `nrf_cmd("SMF")` + `nrf_profiles()` + `profile_smf_info()` read what a function registered in the NRF; `parse_sctp()` (`/proc/net/sctp/eps` and `assocs`), `parse_udp_listeners()` (`ss -Hlnu`), `parse_units()`, `interface_addresses()` and `route_device()` (the JSON of `ip`).

Facts worth knowing (Debian 13, kernel 6.12, measured with the three engines):

- The module `sctp` is loaded on demand by the first SCTP socket, also from a rootless machine. The device `ogstun` is made by systemd-networkd and must belong to the user of the UPF (`[Tun] User=open5gs` in the `.netdev` file); the UPF never sets its address.
- An AMF answers NG Setup alone, without any other function. A cell of another PLMN or tracking area is refused with `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN`.
- `nr-gnb` tries its AMF once: `is-ngap-up: true` of `status` stays after the AMF is gone, only `amf-info` (`state: CONNECTED`) proves the link. `gtpIp: 127.0.0.1` ends `nr-gnb` at once.
- An SMF without `info` registers with no `smfInfo` and is then a candidate for every session of the core; among the UPFs it is associated with, an SMF takes the one of the DNN, and any of them when none has it.
- An SMF gives a subscriber's static address without looking whether another phone holds it: `range` keeps the dynamic addresses of a pool away from the static ones.
- **Several `nr-ue` processes in one machine race.** Each protects the set-up of its TUN devices against its own threads only: two processes whose sessions come up in the same millisecond pick the same device name (the first free `uesimtunN`) or the same route table id (the first one `/etc/iproute2/rt_tables` lacks), and the second fails to add its default route for good. The probe gives each phone a device prefix of its own (`tunName`) and writes the ids of its route tables before it starts, under a lock.
- `nr-ue` sets the address of a TUN device before the link is up: a route added to it too early is refused. Its devices and routes go away at each restart of the phone.
- A YAML error leaves an Open5GS unit `activating (auto-restart)`; the message is in `/var/log/open5gs/<function>.log`.
- The information pages are `http://127.0.0.5:9090/gnb-info` and `/ue-info` (AMF) and `http://127.0.0.4:9090/pdu-info` (SMF); the NRF speaks HTTP/2 without TLS (`curl --http2-prior-knowledge`).

### SNMP helpers (from `/opt/sre/lib/snmp.py`)

```python
from snmp import (set_snmp_agent, set_snmptrapd_service, snmp_get, snmp_walk, snmp_set, get_snmpd_conf,
                  get_interface_rate, parse_snmp_output, parse_trap_log, OID)
```

Helpers of the SNMP lab (`lab/sre/_DRAFT_misc/snmp.py`) and of every lab that supervises a router over SNMP (Nagios, Prometheus); image `sysreseval/monitoring13`. **State side**: `set_snmp_agent(net_scheme, machine, community, location, contact, sources=, extends=, systemd=False)` writes a `snmpd.conf` (`agentaddress udp:161`: Debian's default `127.0.0.1,[::1]` makes snmpd exit when IPv6 is off) and starts the agent, directly or through systemd; `set_snmptrapd_service(net_scheme, machine)` adds the drop-in that makes Debian's snmptrapd log the traps it receives (its unit's `-LOw` logs none) to `/var/log/snmptrapd.log`. **Grade side**: `snmp_get/snmp_walk/snmp_set(grade, machine, host, oids, community= | user=, auth=, priv=, ...)` → `SnmpResult` (`ran`, `ok`, `timed_out`, `refused`, `value(oid)`, `int(oid)`); the grader's own commands load no MIB (`-m '' -On`) and ignore the students' client files (`SNMPCONFPATH=/nonexistent`). `get_interface_rate()` measures a bit rate from two readings of a 64-bit counter, `parse_trap_log()` + `is_authentication_failure()` read the traps. Facts: a source refused by the community gives a timeout, a view gives `No Such Object`; `sysLocation` written in the file is `notWritable`; a v3 user created with `createUser` in `/var/lib/snmp/snmpd.conf` is replaced by a `usmUser` line at the first start.

### Nagios helpers (from `/opt/sre/lib/nagios.py`)

```python
from nagios import (submit_external_commands, get_objects, get_status, checked_state, check_nrpe, plugin_case,
                    get_notifications, get_sms, render_lab_templates, render_check_queue, render_nrpe_conf)
```

Helpers of the Nagios lab (`lab/sre/_DRAFT_misc/nagios.py`: Nagios 4.4, monitoring plugins 2.3, NRPE 4.1). The evaluation **gives orders to the students' Nagios** through its command pipe — `submit_external_commands(grade, machine, [external_command('SCHEDULE_FORCED_SVC_CHECK', host, service, '$n'), ...])` → `(t0, written)`, the epoch of the write printed by the container and whether Nagios was there to read — then reads `objects.cache` (`get_objects()` → `NagiosObjects`: templates resolved, group members, `effective_command()`) and, a dozen seconds later, `status.dat` (`get_status()`; `checked_state(block, since=t0)` grants a state only when it was checked after the orders: a status file left by a stopped Nagios gives nothing). `check_nrpe(grade, src, host, command=None)` and `plugin_case(...)` (a student's plugin run on temporary files, as `nagios`) return `PluginResult` (`state` read from the first word, `rc`, `perfdata`). `get_notifications()` / `get_sms()` read the log and the outbox of the lab's SMS gateway. `render_lab_templates()` writes two fast templates (30 s checks): Debian's checks every 5 minutes. Facts: Apache needs `a2enmod cgi` for the web interface; a forced check reaches `status.dat` within 10 s with `status_update_interval=5`; a passive result is `check_type=1`.

### Prometheus helpers (from `/opt/sre/lib/prometheus.py`)

```python
from prometheus import (get_targets, get_rules, get_flags, compare_queries, matches_reference, mentions,
                        promtool_tests, promtool_test_doc, blackbox_probe, snmp_exporter_probe, get_am_config,
                        amtool_routes_test, get_am_alerts, webhook_probe, install_metrics_app,
                        install_webhook_sink, install_prom_probe, render_prometheus_yml, to_yaml)
```

Helpers of the Prometheus lab (`lab/sre/_DRAFT_misc/prometheus.py`: Prometheus 2.42, Alertmanager 0.25, node / blackbox / SNMP exporters). **Typed PromQL**: `compare_queries(grade, machine, [(id, typed, reference)])` evaluates both expressions **at one instant** inside the container (`lib/prom_probe.py`), and `matches_reference(expr, ref)` wants the same series (the labels of one included in the other's) and values within 5 %, with a non-empty reference; `mentions(typed, 'metric', 'function')` refuses a typed constant. **Rules**: `promtool_tests(grade, machine, {tag: promtool_test_doc(rule_file, series, tests)})` runs the students' rule file on invented series (`for:` and thresholds checked without waiting; `ALERTS` is queryable). **Alerting end to end**: `webhook_probe(grade, 'chat', spec, am_url)` runs `lib/webhook_sink.py probe` on the receiver's machine: four alerts posted with a nonce in their names (a new group each time), their notifications awaited, their inhibition read back. Demo application: `install_metrics_app()` (`lib/metrics_app.py`, counters growing at constant rates, so the expected values are known: `expected_rates()`, `expected_quantile()`). Facts: the classic interface is under `/classic/`; Debian 12's `blackbox.yml` has no final newline (`cat >>` breaks it), Debian 13's has one; a reload with a broken file exits 0 and keeps the old configuration; Alertmanager alone needs `--cluster.listen-address=`.

### Central logs helpers (from `/opt/sre/lib/rsyslog.py`)

```python
from rsyslog import (logger_cmd, append_marker_cmd, http_marker_cmd, syslog_message, syslog_probe, collect_lines,
                     fresh, where, get_established, parse_logrotate_conf, run_logrotate_sandbox, get_rotated,
                     render_collector_conf, render_forward_conf, render_imfile_conf)
```

Helpers of the central logs lab (`lab/sre/_DRAFT_misc/rsyslog.py`: rsyslog 8.2302, logrotate). Every message the evaluation sends carries the marker `sreprobe.<token>.<id>.<epoch>` (the sender's clock): `collect_lines()` + `fresh(lines, t0)` + `where(lines, id)` tell in which files each message of this evaluation landed. Senders: `logger_cmd()`, `append_marker_cmd()` (a line in an application file read by `imfile`), `http_marker_cmd()` (a request into an access log) and raw RFC 3164 messages over UDP, TCP or TLS from a hidden machine (`lib/syslog_probe.py`: `syslog_probe(grade, machine, [syslog_message(id, host, token, proto=, hostname=, tls={'ca', 'cert', 'key', 'server_name'})])`). `run_logrotate_sandbox()` forces the rotation of the students' first logrotate block rewritten for one directory of the probe (never the real files), `get_rotated()` reads where the next message went. Facts: one `imtcp` serves plain 514 and gtls 6514 with per-input parameters; `x509/name` accepts a client certificate whose extended key usage is serverAuth only; `imfile` reads a file from its beginning at its first start; without a HUP rsyslog keeps writing into the renamed file.

### Observability helpers (from `/opt/sre/lib/observability.py`)

```python
import observability as o
# demo services and probe copied into the machines (lib/obs_app.py, lib/obs_probe.py)
o.install_app(ns, 'web'); o.install_probe(ns, 'web')
# grade side
o.markers(grade, 'web', spec)             # marked requests / lines awaited in Loki → Markers
o.compare_logql(grade, 'obs', loki, [(id, 'metric' | 'log', typed, reference)])
o.compare_recorded(grade, 'slo', [(id, recorded series, reference)])
o.grafana_state(grade, 'grafana', spec)   # data sources, dashboard, panel queries → GrafanaState
o.promtool_scenarios(grade, 'alerting', o.burn_scenarios())
o.traces(grade, 'store', spec)            # traces marked with a nonce, from Jaeger's API v3 → Traces
o.matches(expr, ref, rel_tol=1e-6)        # same series, non-empty reference
```

Helpers of the observability lab (`lab/sre/_DRAFT_misc/observability.py`, image `observability13`: Grafana OSS 13,
Loki 3, Alloy, the OpenTelemetry Collector `otelcol` 0.167 and Jaeger v2 on top of monitoring13).

- **Demo services** (`lib/obs_app.py`, standard library): `shop` (behind nginx, virtual hosts, a logfmt log,
  `shop_http_requests_total{vhost,path,code}` and a duration histogram on a port of their own), `orders` (one JSON
  line per event, debug lines, metrics on `/metrics`, a degraded mode switched by a file), `store` (the services
  frontend → cart → payment with a small OpenTelemetry SDK of their own: OTLP/HTTP with the JSON encoding, the W3C,
  B3 and B3-multi propagators, the `OTEL_*` variables; settings that make one span slow), `load` (the load
  generator, whose own lines go to Loki). Every request is real and its outcome drawn, so the grader never knows
  the values in advance: it compares the student's query and its reference **at one instant**. The counters of
  known label sets start at 0 (a ratio is 0, not missing, before the first error).
- **The probe** (`lib/obs_probe.py`, one JSON line per action): `logql` (typed LogQL and reference at one instant,
  a log query counted with `count_over_time`), `recorded` (a recording rule read, and its reference evaluated, at
  the instant of its last evaluation: `max(timestamp(...))`), `markers` (a nonce drawn in the container, marked
  requests sent and lines appended, possibly back-dated, then awaited in Loki; the label sets of the streams; a
  metric read before and after), `grafana` (the API: data sources and their health, the dashboard of a uid with
  its panels and variables, each panel query evaluated with the dashboard variables replaced), `jaeger` (requests
  sent with the nonce in a header, then the traces holding it read from `/api/v3/traces`; per service, the traces
  of the window and the longest span of each name), `alloy` (the health of each component).
- **Reference files**: `alloy_web()`, `alloy_api()`, `grafana_datasources()`, `GRAFANA_PROVIDER_YAML`,
  `grafana_dashboard()`, `slo_rules()` / `slo_references()`, `burn_rules()` (the multi-window, multi-burn-rate
  table of Google's SRE workbook), `alertmanager_yml()`, `otelcol_config()`; `burn_scenarios()` gives seven
  `promtool test rules` documents (healthy, an outage that must page then stop, a medium burn caught by the 6 h /
  30 min pair only, a slow burn that opens a ticket, a one-minute spike that must not page) that fail the usual
  wrong answers (one window only, no 6 h pair, no ticket).

Facts measured with observability13 1.43 (2026-12-15): Loki 3 adds a label `service_name` to every stream (and a
`detected_level` to the query results), so `{service_name=~".+"}` finds every stream; it accepts a line 5 minutes
old; Alloy's account is in `adm` and `systemd-journal`, its metrics from `stage.metrics` take the prefix
`loki_process_custom_`; Jaeger 2.23 serves only its API v3; otelcol 0.167 calls its exporters `otlp_grpc` /
`otlp_http` (`otlp` still accepted), has no `resource` / `attributes` processor in its core distribution (`transform`
does it) and warns that the `batch` processor is deprecated (batching goes into the exporter: `sending_queue:
batch:`); Alertmanager alone needs `--cluster.listen-address=`; Grafana 13 needs its panel plugin `canvas`, and
runs offline once `preinstall_disabled` and the update checks are off.

### NetFlow helpers (from `/opt/sre/lib/netflow.py`)

```python
from netflow import (get_softflowd, get_softflowctl, get_nfcapd, get_udp_listeners, get_nfexpire, get_flow_files,
                     get_flows, get_export_header, render_softflowd_conf, render_nfcapd_conf, wait_for_flow_cmd)
```

Helpers of the flow metrology lab (`lab/sre/_DRAFT_misc/netflow.py`: softflowd 1.1, nfdump 1.7.1). The running configuration comes from the command lines of the daemons (`get_softflowd()`, `get_nfcapd()`) and from `softflowctl` (`get_softflowctl()` → timeouts, statistics); `get_flows(grade, machine, filter)` reads flows with a fixed `nfdump` output format (`FlowRow`: times, protocol, endpoints, packets, bytes, exporter) next to the collector's own clock (`===NOW`); `get_export_header()` decodes one export datagram captured with `tcpdump -x` (version, count, FlowSet ids). Facts: a UDP burst of N datagrams of P bytes is one flow of N × (P + 28) bytes; softflowd's IPv4 data FlowSet is id 1024; nfcapd writes a file every interval even without flows; a freshly restarted exporter sends nothing before its first flows expire (inactive timeout + expiry interval).

### MQTT helpers (from `/opt/sre/lib/mqtt.py`)

```python
from mqtt import (install_mqtt_probe, start_simulator, device, publication, conn_spec, tls_spec, pub_spec, scenario,
                  mqtt_probe_check, watch_cmd, collect_cmd, parse_probe_output, connected, answered, refused,
                  find_messages, retained_message, user_property, topic_matches, valid_topic_filter, filter_selects,
                  parse_connection_log, connections_log_cmd, last_connection, passwd_file_cmd, acl_files_cmd,
                  acl_patterns, config_values, parse_env_file, NONCE)
```

Helpers of the MQTT lab (`lab/sre/_DRAFT_misc/mqtt.py`). The image `monitoring13` (since 1.37) holds Debian 13's Mosquitto 2.0.21 and its clients (`mosquitto_pub`, `_sub`, `_rr`, `mosquitto_passwd`), python3-paho-mqtt 2.1 and the libcoap 4.3.4 tools (`coap-client`, `coap-server`: links to the `-openssl` programs, Debian ships suffixed names only); a broker is a privileged init machine. `lib/mqtt_probe.py` (paho-mqtt) is copied into the machines: `start_simulator(net_scheme, machine, [device(conn_spec(...), publish=[publication(topic, fmt, qos=)], subscribe=, responder=)])` runs simulated devices that reconnect forever (a responder answers MQTT 5 requests on their response topic), and `mqtt_probe_check(grade, 'probe', [scenario(id, watcher_conn, filters=, publish=[pub_spec(...)], wait=)])` runs grading scenarios concurrently: a watcher connects (its CONNACK: `connected()` / `answered()` / `refused()`) and subscribes, publications are made by their own connections, the messages received are returned (`find_messages()`, `retained_message()`, `user_property()`). Every `NONCE` (`{nonce}`) of the scenarios is replaced by a token drawn at each run (`res['_nonce']`), so the command stays the same across the passes of `grade()`; `publish_first` + `cleanup_if_new` test a persistent session without leaving one behind; `watch_cmd()` / `collect_cmd()` watch in the background while a later step kills a device (its last will). `tls_spec(ca, cert, key, check_hostname, san_only)` (`san_only`: no fall back to the CN). `parse_connection_log()` reads the `New client|bridge connected from A as ID (pN, cN, kN, u'user')` lines of the broker's log (protocol, clean session, keepalive, user name: the identity of a client certificate with `use_identity_as_username`). Facts (s13, 2026-11-28): **mosquitto 2.0 reads the password file, the ACL file and the TLS keys after dropping to the user `mosquitto`**, so a root 0600 file (what `mosquitto_passwd -c` creates) stops it (`passwd_file_cmd()` gives the file to mosquitto); without any `listener` line it runs in local only mode; an ACL denial is silent (SUBACK granted, PUBACK success in MQTT 3.1.1, 0x87 only in MQTT 5); SIGHUP reloads the password and ACL files; Python 3.13's X.509 strict mode (the probe turns it off) refuses CAs that OpenSSL accepts; libcoap takes an address without a broadcast address (Kathara sets none) for a broadcast one: its server answers nothing sent there (the lab adds `brd +`).

### RabbitMQ helpers (from `/opt/sre/lib/rabbitmq.py`, `/opt/sre/lib/rabbitmq_probe.py` and `/opt/sre/lib/rabbitmq_app.py`)

Since version 1.52 a machine of the image `sysreseval/monitoring13` has RabbitMQ 4.0 with Erlang 27 (`rabbitmqctl`,
`rabbitmq-plugins`, `rabbitmq-queues`, `rabbitmq-diagnostics` and the older `rabbitmqadmin`, a Python script), the Python
client `python3-pika` and `amqp-tools`; nothing of it starts by itself. A broker needs systemd: give its machine
`"privileged": True` and `"entrypoint": "/sbin/init"`. The image has **no Erlang cookie**: whoever has the cookie of a
broker administers it, so a state writes one per broker (`COOKIE_FILE`, mode 400, owner `rabbitmq:rabbitmq`).

```python
from rabbitmq import (Definitions, password_hash, exact, amqp_uri, plugins_text, start_broker_cmd, app_config, app_source,
                      probe_source, probe_cmd, parse_probe, at, policies_in_force, SERVICE_CMD, parse_service,
                      CLUSTER_CMD, running_nodes, PARTITIONS_CMD, partition_handling, queues_cmd, parse_queues,
                      STATUS_CMD, parse_status)
```

| Function | Returns / does |
|----------|----------------|
| `Definitions()` with `.vhost(*names)`, `.user(name, password, tags, vhost, permissions)`, `.permission(...)`, `.exchange(vhost, name, kind, **arguments)`, `.queue(vhost, name, kind, **arguments)`, `.binding(vhost, exchange, queue, key)`, `.policy(vhost, name, pattern, definition, priority)` | the objects of a broker, loaded in one go; every method returns the object, `.text()` is the file to write in `DEFINITIONS_FILE` (mode 600, owner `rabbitmq:rabbitmq`). It holds the hashes of the passwords, never the passwords |
| `start_broker_cmd(definitions=True, keep_guest=False)` | the command that enables and starts the broker, loads that file, removes it, and removes the account `guest` |
| `plugins_text(*names)`, `ENV_TEXT` | the file `PLUGINS_FILE`; the file `ENV_FILE` of a small broker (two threads: 139 MiB in place of 159) |
| `password_hash(password, salt=None)` | the hash RabbitMQ keeps, always the same for the same password |
| `exact(*names)` | the regular expression of a permission or of a policy that matches these names and no other |
| `amqp_uri(host, vhost, user, password)` | an address for a shovel, its special characters written with their codes |
| `probe_cmd({part: spec})` / `parse_probe(out)` / `at(document, *path, default=None)` | the command that runs the grader's client for some parts, its document, and a value of that document read without ever raising |
| `policies_in_force(policies, queue, kind="classic")` | the definitions of the policies that apply to a queue: one, or several when the same priority leaves the choice open |
| `parse_service(out)` of `SERVICE_CMD`, `running_nodes(out)` of `CLUSTER_CMD`, `partition_handling(out)` of `PARTITIONS_CMD`, `parse_queues(out)` of `queues_cmd(vhost)`, `parse_status(out)` of `STATUS_CMD` | `(enabled, active)`; the names of the nodes that run; the setting for a network cut in two; `{queue: {type, durable, members, online}}`; the alarms and the limits of memory and disk |

**The grader's client, `rabbitmq_probe.py`** (pika), runs on a hidden machine, and on the machine of the students' programs
for the part `jobs`. The parts asked for run at the same time, one thread each, because the commands of one machine run
one after the other: one command for all the parts keeps an evaluation under ten seconds. It prints **one JSON document**
`{part: facts}`, never a verdict; a step that failed is missing and its reason is under `errors`. An action is `"ok"`,
`"refused"` (the broker said no: 403 or 530), `"absent"` (404) or `"failed: …"`. Each message carries a mark drawn at
each run and is taken away afterwards; the messages of the students go back to their queues.

| Part | Facts |
|------|-------|
| `broker` | what each of four accounts may do (declare, read, publish elsewhere), the pages it sees, a message from the producer to the consumer, the tags of the accounts |
| `routing` | which queue received which routing key, the exchanges and queues with their arguments |
| `jobs` | the students' `worker.py` and `submit.py` run on queues of the evaluation: a job done, the jobs shared by two workers, the job of a worker killed in the middle, bad messages, a queue that is missing or full |
| `failures` | the deliveries of a message that always comes back, the seconds before an expiry and a retry, what a full queue keeps and refuses, the policies. **The queues of this part are emptied** |
| `tls` | the ports open, the sign-ins with and without a certificate, by password and by certificate, what the machine may do, the pages by HTTPS |
| `cluster` | a message published on one node and read on another |
| `tickets` | what each application needs, done with its own account, and what it must not be able to do |
| `shovel` | a message left on one broker that arrives on another; the shovels and their settings, without their addresses (they hold a password) |

**The given applications, `rabbitmq_app.py`** (pika), are configured by an INI file (`app_config()`; the docstring lists the
settings): `send`, `work`, `hold` (takes messages and never acknowledges them) and `fill` (puts the first messages in the
queues, then ends). They write what the broker answers in the journal.

Measured with RabbitMQ 4.0.5 (Kathara, Podman and kathara-kvm, 2026-12-27): `rabbitmqctl` becomes the user `rabbitmq` and
cannot read a file of root, and `import_definitions` refuses the standard input; why a broker did not start is in
`/var/log/rabbitmq/rabbitmq-server.log`, not in the journal; for a quorum queue the management API shows the policy of
before for several seconds, so the grader reads the policies and works out the one in force; `delivery-limit: n` gives
n + 1 deliveries, and without one a message returned 20 times is dropped, so the messages a student leaves in a quorum
queue disappear after about twenty evaluations; `rabbitmqadmin publish` sends messages that a restart loses;
`rabbitmqctl shovel_status` does not exist with Debian's package. A broker uses 121 to 163 MiB. Example:
`lab/sre/_DRAFT_misc/rabbitmq.py`.

### Traffic generator (from `/opt/sre/lib/traffic.py`)

```python
from traffic import install_traffic_gen, start_traffic, traffic_spec, listener, tcp_stream_job, scan_job, beacon_job
```

`lib/traffic_gen.py` (standard library only) runs listeners (`listener(port, 'tcp'|'udp', ip, mode='discard'|'reply'|'http')`) and jobs on chosen source addresses: a constant UDP rate (`cbr_job`), one long TCP stream (`tcp_stream_job`), a TCP port scan (`scan_job`), a periodic UDP beacon with a new source port per burst (`beacon_job`), background web and DNS requests (`web_job`, `dns_job`). `install_traffic_gen(net_scheme, machine)` then `start_traffic(net_scheme, machine, traffic_spec(listen=, jobs=, seed=))` (restarting replaces the previous generator). Used by the SNMP lab (a known bit rate through a router) and the NetFlow lab (traffic with recognisable shapes).

### TCP port helpers (from `/opt/sre/lib/grade_helpers.py`)

```python
from grade_helpers import eval_tcp_server, test_dig
```

`eval_tcp_server(grade, machine_name, server_name, step=1) → list[int] | None` — returns the TCP ports in LISTEN state of the processes matching `server_name` (`pgrep -f`, `ss -tlnp`), whatever the local address form (`0.0.0.0:80`, `*:80`, `[::]:80`, `[fd00::1]:8080`, `127.0.0.53%lo:53`), or `None` when no such process runs.

`test_dig(grade, machine_name, server_ip, *, proto='udp', port=53, request, timeout=2, step=1) → (stdout, exit_code)` — runs `dig +short` against `server_ip` (a string, an `IPv4Address` / `IPv6Address` or an `IPv4Interface` / `IPv6Interface`, prefix stripped).

### OSPF helpers (from `/opt/sre/lib/frr.py`)

```python
from frr import get_ospf_interfaces
```

`get_ospf_interfaces(grade, machine_name, step=1) → dict` — runs `vtysh -c "show ip ospf interface"` inside the container and parses the output. Returns a dict keyed by interface name, each value containing: `area`, `cost`, `state` (`DR`/`BDR`/`DROther`/…), `dr`, `bdr`, `neighbor_count`, `adj_neighbor_count`.

`get_ospf_external_lsas(grade, machine_name, step=1) → dict` — the AS-external LSAs (type 5) of the
database (`show ip ospf database external json`), keyed by `(prefix, advertising router)`, each with
`metric_type` (1 or 2), `metric`, `forward`, `tag`, `age`: who announces an external route and with
which metric, including the routes a router did not choose (the backup instance of
`lab/sre/_DRAFT_misc/anycast.py`).

`get_ospf_nssa_lsas(grade, machine_name, step=1) → dict` — the NSSA-external LSAs (type 7) of every
NSSA area of the database (`show ip ospf database nssa-external json`), with the same keys (`forward`
read from `nssaForwardAddress`). An ABR of FRR 10.3 shows the routes of these LSAs as `N E2` in `show
ip ospf route`, not `N2`: read the LSAs (the `nssa` bonus of `lab/sre/_DRAFT_misc/redistribution.py`).

### BGP helpers (from `/opt/sre/lib/frr.py`)

```python
from frr import (get_bgp_summary, get_bgp_neighbor, get_bgp_routes, get_bgp_prefix,
                 get_bgp_advertised_routes, bgp_best_path, bgp_paths, is_bgp_protocol)
```

These helpers parse the `json` output of `vtysh` (written on FRR 9, the same on the FRR 10.3 of the Debian 13 image `netdev13`). Like the OSPF ones, each `get_*` registers one command through `grade.test()` (two-pass contract) and returns its empty shape (`{}`) on the registration pass, when BGP is not running or when the output cannot be decoded. Pass `allow_error=True` while BGP may not be configured yet.

| Function | Returns | Description |
|----------|---------|-------------|
| `get_bgp_summary(grade, machine, step=1, allow_error=False)` | `dict` | `show bgp ipv4 unicast summary`: `router_id`, `as`, `peers: {ip: {remote_as, state, established, policy_blocked, pfx_rcd, pfx_snt, description, uptime}}`. `policy_blocked` is `True` for an eBGP peer without inbound/outbound policy (RFC 8212, `(Policy)` in the text output) |
| `get_bgp_neighbor(grade, machine, peer, step=1, allow_error=False)` | `dict` | `show bgp neighbors <peer>`: `remote_as`, `local_as`, `state`, `established`, `link` (`external`/`internal`), negotiated `hold_time`/`keepalive` (seconds), `local_host`/`foreign_host`, `update_source`, `route_reflector_client`, `next_hop_self`, `default_originate`, `route_map_in`/`route_map_out`, `prefix_list_in`/`prefix_list_out`, `accepted_prefixes`, `sent_prefixes`; `{}` for an unknown neighbour |
| `get_bgp_routes(grade, machine, step=1, allow_error=False)` | `dict[str, list[dict]]` | `show bgp ipv4 unicast`: `{prefix: [path, ...]}`; each path has `valid`, `best`, `reason` (FRR `selectionReason`), `path_from` (`external`/`internal`), `nexthop`, `peer`, `aspath` (`'65100 65000'`), `as_list` (`[65100, 65000]`), `locprf`, `med`, `weight`, `origin`, `local` |
| `bgp_best_path(routes, prefix)` | `dict` | The best path of `prefix` in a `get_bgp_routes()` result (`{}` when none) |
| `bgp_paths(routes, prefix, nexthop=None, peer=None, first_as=None, ends_with=None, path_from=None, valid=None)` | `list[dict]` | Paths of `prefix` matching every given criterion (`ends_with=[65001, 65300]` compares the end of `as_list`) |
| `get_bgp_prefix(grade, machine, prefix, step=1, allow_error=False)` | `dict` | `show bgp ipv4 unicast <prefix>`: `{'prefix', 'paths': [...]}` with the fields above plus `accessible` (next-hop reachability), `peer_router_id`, `originator_id`, `cluster_list` (route reflection) and `communities` (`['65001:300']`) |
| `get_bgp_advertised_routes(grade, machine, peer, step=1, allow_error=False)` | `dict` | `show bgp ipv4 unicast neighbors <peer> advertised-routes`: `{prefix: {nexthop, aspath, as_list, locprf, med, weight, origin}}`, i.e. what is really sent to that peer after the outbound policy |
| `is_bgp_protocol(protocol)` | `bool` | `True` when a kernel route `protocol` (see `get_kernel_routes`) denotes a route installed by bgpd; `kernel_route_gateways(routes, prefix, protocols=BGP_ROUTE_PROTOCOLS)` lists the gateways of a BGP kernel route |

`parse_frr_config` / `get_frr_running_config` also return the BGP configuration: `router_bgp` (`as`, `router_id`, `ebgp_requires_policy`, `network_import_check`, `bestpath`, `neighbors: {peer: {remote_as, description, update_source, timers, shutdown, password, next_hop_self, route_reflector_client, default_originate, route_map_in/out, prefix_list_in/out, ...}}`, `networks`, `aggregate_addresses`, `redistribute`), `prefix_lists`, `route_maps` (`{name: [{seq, action, match: [...], set: [...]}]}`), `as_path_lists`, `community_lists`; interface blocks expose their `ip address` lines in `addresses`.

Verified FRR 9 defaults worth knowing when writing a BGP lab (FRR 10.3 keeps them: the BGP lab reaches full marks on both): `bgp ebgp-requires-policy` is on (an eBGP session without route-map/prefix-list exchanges no prefix), `bgp network import-check` is on (a `network` statement needs a matching route, e.g. `ip route X/22 blackhole`), and `interface lo` / `ip address A/32` in `frr.conf` configures the loopback address through zebra.

### OSPFv3 and BGP over IPv6 helpers (from `/opt/sre/lib/frr.py`)

```python
from frr import (get_ospf6_info, get_ospf6_neighbors, get_ospf6_interfaces, get_ospf6_routes,
                 get_ospf6_border_routers, get_kernel_routes, get_bgp_summary, get_bgp_routes,
                 bgp_neighbor_activated, neighbor_is_full)
```

The OSPFv3 helpers parse the `json` output of `ospf6d` (written on FRR 9.1; the lab using them passes unchanged on the FRR 10.3 of the Debian 13 image), with the same two-pass contract and `allow_error` flag; without `ospf6d` (or `router ospf6`) the commands print nothing and every helper returns its empty shape.

| Function | Returns |
|----------|---------|
| `get_ospf6_info(grade, machine)` | `show ipv6 ospf6`: `router_id` (`'0.0.0.0'` when none could be chosen), `abr` (interfaces in two areas or more), `areas: {'0.0.0.1': {stub, nssa, no_summary, interfaces, lsa_count}}` (areas normalised to the dotted form) |
| `get_ospf6_neighbors(grade, machine)` | `show ipv6 ospf6 neighbor`: a list with the keys of `get_ospf_neighbors()` (`neighbor_id`, `state` — `Init`, `Twoway`, `ExStart`, `Full`…, `role`, `interface`, `interface_state`), so `neighbor_is_full(n, interface='eth1')` works; OSPFv3 neighbours are named by router-id |
| `get_ospf6_interfaces(grade, machine)` | `show ipv6 ospf6 interface`: `{ifname: {enabled, area, cost, state, type, passive, mtu, mtu_ignore, hello_interval, dead_interval, dr, bdr, addresses, auth_type ('NULL' / 'manualkey' / 'keychain'), auth_rx_drops}}` |
| `get_ospf6_routes(grade, machine)` | `show ipv6 ospf6 route`: `{prefix: {type ('intra-area' / 'inter-area' / 'external-1' / 'external-2'), code ('IA' / 'IE' / 'E1' / 'E2'), best, nexthops: [(link-local or None, ifname)]}}`; the default a stub area receives is `'::/0'` of type `inter-area` |
| `get_ospf6_border_routers(grade, machine)` | `show ipv6 ospf6 border-routers` (text: no json form): `{router_id: {abr, asbr, path_type, areas}}` |
| `get_kernel_routes(grade, machine, ipv6=True)` | `ip -j -6 route`: `default` becomes `::/0`, host routes `/128`; ospf6d and bgpd routes have the protocols `ospf` and `bgp` |

The BGP helpers take `afi='ipv6'` for the IPv6 unicast family (`get_bgp_summary`, `get_bgp_neighbor`, `get_bgp_routes`, `get_bgp_prefix`, `get_bgp_advertised_routes`); a path then has `nexthop_global` and `nexthop_link_local` (the two next hops of MP_REACH_NLRI; `nexthop` is the one installed, the link-local for an eBGP neighbour on the link), an unnumbered neighbour is keyed by its interface (`'eth0'`, `id_type: 'interface'`). `parse_frr_config` also returns `static_routes6`, `prefix_lists6`, `router_ospf6` (`router_id`, `areas` with `stub` / `ranges`, `redistribute`, `default_information_originate`), per interface `addresses6` and `ospf6` (`area`, `cost`, `passive`, `mtu_ignore`, `network_type`, `authentication`), and `router_bgp['address_families']` (the statements of each family: `activate`, route-maps, `next-hop-self`, `networks`); `bgp_neighbor_activated(router_bgp, peer, afi='ipv6')` tells whether a neighbour is active in a family.

Verified on FRR 9.1.3 in IPv6-only containers: on an Ethernet link an OSPFv3 interface stays `Waiting` for a Dead interval (40 s) before the DR election, so a reference state waits about 50 s; a router without IPv4 address has no router-id until one is configured, and a new router-id needs `clear ipv6 ospf6 process`; a duplicate router-id gives no neighbour at all, an MTU mismatch blocks the neighbours in `ExStart`; a BGP neighbour activated in no family stays `Idle`. Example: `lab/sre/_DRAFT_misc/ospfv3-bgp-ipv6.py`.

### RIP helpers (from `/opt/sre/lib/frr.py` and `/opt/sre/lib/rip.py`)

```python
from frr import (get_rip_routes, get_rip_status, rip_route_metric, rip_route_sources,
                 is_rip_protocol, is_ripng_protocol, RIP_ROUTE_PROTOCOLS)
from rip import (install_rip_probe, rip_listen_cmd, rip_announce_cmd, get_rip_probe, rip_window,
                 probe_ready, heard, announced, announced_metric, md5_authenticated)
```

**The tables of a router** (`lib/frr.py`). `ripd` has no `json` output: these helpers parse the text of `vtysh`, with the two-pass contract and the `allow_error` flag of the OSPF ones.

| Function | Returns | Description |
|----------|---------|-------------|
| `get_rip_routes(grade, machine, step=1, allow_error=False)` | `dict[str, list[dict]]` | `show ip rip`: `{prefix: [path, ...]}`, one path per row (an ECMP route has several). Each path has `code` (`R`, `C`, `S`, `K`), `sub_code` (`n` learned from a neighbour, `i` interface, `r` redistributed, `d` default, `s` static RIP route), `nexthop` (`None` for a local route), `metric`, `source` (the neighbour, `None` for the router's own routes), `external`, `tag`, `time`. `{}` when RIP is not configured |
| `rip_route_metric(routes, prefix, learned=None)` | `int \| None` | Smallest metric of `prefix`; `learned=True` only looks at the paths learned from a neighbour, `learned=False` at the router's own ones |
| `rip_route_sources(routes, prefix)` | `list[str]` | Neighbours `prefix` was learned from (a route in garbage collection, metric 16, is left out) |
| `get_rip_status(grade, machine, step=1, allow_error=False)` | `dict` | `show ip rip status`: `update` / `timeout` / `garbage` (seconds), `default_metric`, `redistribute`, `send_version` / `receive_version`, `interfaces` (`{name: {send, receive, key_chain}}`), `networks`, `passive_interfaces`, `sources` (`{gateway: {bad_packets, bad_routes, distance, last_update}}`), `distance`. `{}` when RIP is not configured |
| `is_rip_protocol(protocol)` / `is_ripng_protocol(protocol)` | `bool` | Kernel route `protocol` of a route installed by ripd / ripngd; `kernel_route_gateways(routes, prefix, protocols=RIP_ROUTE_PROTOCOLS)` lists the gateways of a RIP kernel route (its default only accepts OSPF routes). The kernel `metric` of an FRR route is always 20: read the hop count in `get_rip_routes()` |

**What a router announces** (`lib/rip.py`, `lib/rip_probe.py`). A hidden machine with an interface, **without any address**, on every network to watch runs a listener that never sends a frame: it is neither a RIP peer nor an ARP or ping target, and it still reads authenticated updates. Grading what is really announced on a link does not depend on the way the router was configured.

| Function | Description |
|----------|-------------|
| `install_rip_probe(net_scheme, machine, step=1)` | Copy `lib/rip_probe.py` into the machine |
| `rip_listen_cmd(interfaces, keys=None)` | Command (re)starting the listener daemon on the interface names; `keys` = `{key id: secret}` of the MD5 keys of the lab. Start it before FRR (one step earlier) so that the first update is heard |
| `rip_announce_cmd(source, routes, interval=2)` | Command (re)starting a rogue RIP speaker (a second hidden machine, with an address): a RIPv2 response from port 520 of `source` to 224.0.0.9 every `interval` seconds. ripd believes any host of a connected subnet of an interface RIP runs on, a passive one included |
| `get_rip_probe(grade, machine, step=1)` | Run the static `dump` command and return a `RipProbe` (`ran`, `uptime`, `heartbeat_age`, `sources`: `{(interface, address): RipSource}` with `age`, `version`, `auth_type`, `key_id`, `auth_valid`, `routes`) |
| `rip_window(update=None)` | Seconds within which a router must have been heard: its own update timer (`get_rip_status()['update']`, clamped to 5–30, 30 when RIP is not running) plus a quarter (the jitter of ripd) and a margin |
| `probe_ready(probe, window)` | The listener is alive and has listened for a whole window: required by every check of something that must **not** be heard |
| `heard(probe, interface, address, window)` | The router sent an update on that interface during the window (false for a passive interface) |
| `announced(probe, interface, address, window)` / `announced_metric(..., prefix, window)` | `{prefix: metric}` announced during the window; a metric of 16 is a withdrawal (route poisoning, poisoned reverse), an `offset-list out` shows as a larger metric |
| `md5_authenticated(probe, interface, address, window, key_id=None)` | The last update carries an MD5 trailer whose digest matches a key of the lab (and the given key id) |

Only the responses sent to a group address are recorded: the request a passive interface still emits and the unicast answers to a request are counted apart. An evaluation sees a configuration change once the router has sent an update with it, at most one update period later; the student texts must say so. A silence alone does not prove a passive interface: an interface RIP has just been enabled on sends a request, then its first update up to a period later, so pair `not heard()` with `get_rip_status()` (the interface is in `passive_interfaces`, or absent from `interfaces`). A reference state that must remove a route learned under long timers runs `clear ip rip` on every router at the same step: a router cleared alone learns the route again from its neighbours. Since the export of a project replays `initial` for the hidden machines too, a lab with a rogue speaker sets `export_kathara_project = False`.

### Multicast helpers (from `/opt/sre/lib/frr.py`, `/opt/sre/lib/mcast.py` and `/opt/sre/lib/bridging.py`)

```python
from frr import (get_pim_interfaces, get_pim_neighbors, pim_neighbor_on, get_pim_rp_info, rp_for_group,
                 get_pim_group_type, get_mroutes, get_pim_upstream, get_igmp_interfaces, igmp_enabled,
                 get_igmp_groups, get_igmp_sources, get_msdp_peers, get_msdp_sa, get_mld_interfaces,
                 get_mld_groups, prefix_list_permits)
from mcast import (install_mcast_probe, mcast_recv_cmd, mcast_sniff_cmd, mcast_send_cmd, get_mcast_dump,
                   received, group_mac, mac_aliases, multicast_scope)
from bridging import bridge_mcast_info, get_mdb, mdb_ports
```

**The state of pimd / pim6d** (`lib/frr.py`). Every helper runs one `vtysh -c "… json"` command (two-pass contract, `allow_error`, `{}` / `[]` when nothing is configured: pimd prints `{}` then) and leaves the register interfaces (`pimreg`, `pim6reg`) out. The ones with `ipv6=True` run the `show ipv6 …` form.

| Function | Returns |
|----------|---------|
| `get_pim_interfaces(grade, m, ipv6=False)` | `{ifname: {address, up, neighbors, dr, dr_local}}` for every interface with `ip pim` |
| `get_pim_neighbors(grade, m, ipv6=False)` + `pim_neighbor_on(neighbors, ifname, address=None)` | `{ifname: [neighbour addresses]}` (link-local addresses with PIMv6) |
| `get_pim_rp_info(grade, m)` + `rp_for_group(rp_info, group)` | `[{rp, group, source, group_type, iface (the RPF interface towards the RP), i_am_rp}]`; the entry of the longest range holding a group |
| `get_pim_group_type(grade, m, group)` | `'SSM'` / `'ASM'` (`show ip pim group-type G`) |
| `get_mroutes(grade, m, ipv6=False)` | `{(source or '*', group): {iif, oil, flags, installed}}`; the `iif` of a last-hop router's (S,G) tells whether it switched to the shortest-path tree |
| `get_pim_upstream(grade, m)` | `{(source or '*', group): {join_state, reg_state, iif, rpf, spt}}` |
| `get_igmp_interfaces(grade, m, detail=True)` / `get_mld_interfaces(grade, m)` + `igmp_enabled(interfaces, ifname)` | `{ifname: {version, querier, querier_ip, query_interval (s), query_response_interval, last_member_interval, last_member_count, robustness, mtrace_only}}`; an interface with `mtrace_only` has PIM but no `ip igmp` |
| `get_igmp_groups(grade, m)` / `get_mld_groups(grade, m)` | `{ifname: {group: {version, mode, sources_count, uptime}}}`; a group a v2 host joined shows `version` 2 |
| `get_igmp_sources(grade, m)` | `{ifname: {group: [sources]}}` of the IGMPv3 INCLUDE records |
| `get_msdp_peers(grade, m)` / `get_msdp_sa(grade, m)` | `{peer: {state, established, local, sa_count}}`; `{(source, group): {rp, local, spt}}` |
| `prefix_list_permits(parse_frr_config(text)['prefix_lists'], name, prefix)` | how a prefix-list treats a group (first match in `seq` order, implicit deny, `None` for a missing list); `parse_frr_config` also returns `pim`, `igmp` and `multicast_boundary` (the list of `ip multicast boundary oil`) per interface |

**What really reaches a host** (`lib/mcast.py`, `lib/mcast_probe.py`, standard library only). The probe runs on the hosts the students see; one evaluation uses three steps:

| Function | Description |
|----------|-------------|
| `install_mcast_probe(net_scheme, machine, step=1)` | Copy `lib/mcast_probe.py` to `/usr/local/sbin/mcast_probe.py` |
| `mcast_recv_cmd(tag, port, joins, iface='eth0', duration=30)` | Step 1: (re)start a receiver daemon that joins each of `joins` (a group, or `(group, source)` for an IGMPv3 / MLDv2 source-specific join) with `IP_MULTICAST_ALL` off, and records per group the count, the sources, the tokens and the TTL of what reaches UDP `port`. It returns at once; the previous state of the tag is removed first |
| `mcast_sniff_cmd(tag, iface, groups, duration=30)` | Step 1: an `AF_PACKET` sniffer that joins nothing and counts the frames of `groups` seen on `iface` (and the IGMP messages): the proof that a host did **not** get a stream |
| `mcast_send_cmd(group, port, token, count=20, interval=0.4, delay=2, ttl=16, source=None, iface=None, background=None)` | Step 2: a burst of datagrams carrying `token`, from the address `source` of the machine and / or out of `iface` (a host without a route for 224.0.0.0/4 needs `iface`), blocking for `delay + 19 × interval` s unless `background` (a tag) sends it from a daemon (two bursts of one source at once) |
| `get_mcast_dump(grade, machine, tags, step=3)` + `received(probe, group, token=None, source=None)` | Step 3: `{tag: McastProbe}` (`ran=False` on the placeholder or for a daemon that did not run); the number of datagrams of a group, with the token, from the source |
| `group_mac(group)`, `mac_aliases(group, within=224.0.0.0/4)`, `multicast_scope(address)`, `glop_block(asn)` | `01:00:5e` + 23 bits (or `33:33` + 32 bits for IPv6); the 32 groups sharing that MAC; `link-local` / `internetwork-control` / `ssm` / `glop` / `local-scope` / `organization-scope` / `admin-scoped` / `global` (the scope nibble's name for IPv6) |

Use a token and groups of the evaluation that the students do not use, require several datagrams of the burst (a PIM join, an SPT switchover or an MSDP SA loses the first ones), and count an absence (`received(...) == 0`) only when the probe ran **and** the stream it is compared with arrived. Receivers on a host alone are enough to create the IGMP state of its router.

**Snooping of a Linux bridge** (`lib/bridging.py`). `bridge_mcast_info(get_ip_links(grade, m), 'br0')` → `snooping`, `querier`, `query_use_ifaddr`, `igmp_version`, the timers in seconds (`query_interval`, `membership_interval`…) and `ports` (`fast_leave`, `multicast_router`, `mcast_flood`); `get_mdb(grade, m, 'br0')` (`bridge -j -d mdb show dev br0`) + `mdb_ports(entries, group, source=None)`. A Linux bridge with snooping on but **no querier** (neither its own nor another one) still floods every group to every port.

### MPLS helpers (from `/opt/sre/lib/mpls.py` and `/opt/sre/lib/frr.py`)

```python
from mpls import (trigger_mpls_modules_cmd, get_mpls_sysctls, get_kernel_mpls_routes, mpls_route_is_swap,
                  mpls_route_is_pop, get_mpls_counters, mpls_counter_delta, parse_labels)
from frr import (get_ldp_neighbors, ldp_session_up, get_ldp_discovery, get_ldp_bindings, get_mpls_table,
                 get_ospf_sr_database, get_frr_routes, kernel_route_labels, mpls_label_value)
```

**The kernel modules.** Linux switches labels with the modules `mpls_router` and `mpls_iptunnel` of the **host**; the `net.mpls.*` sysctls of a container exist only once they are loaded. A lab needs no host command: `trigger_mpls_modules_cmd()` is a state command (run it on every router in `initial`, before any `net.mpls` sysctl) that asks the kernel for an `encap mpls` route, which makes it load both modules through its module autoload (the host's `modprobe`, no capability checked), then waits for `/proc/sys/net/mpls/platform_labels` of the container. Start FRR after it: zebra decides at start-up whether the kernel supports MPLS. `/proc/sys` must be writable (`net_config.remount_proc_sys()`).

**The kernel side** (`lib/mpls.py`, every helper runs one command, `allow_error=True` by default):

| Function | Returns |
|----------|---------|
| `get_mpls_sysctls(grade, m)` | `{platform_labels, ip_ttl_propagate, default_ttl, input: {ifname: 0 \| 1}}` (`grep -r . /proc/sys/net/mpls`; only `input` when the modules are missing) |
| `get_kernel_mpls_routes(grade, m)` | the incoming label map, `ip -j -f mpls route`: `{label: {protocol, nexthops: [{out_labels, via, dev}]}}`; `out_labels == []` is a pop (`dev lo` alone: delivered to the machine) |
| `mpls_route_is_swap(routes, label, out_labels, via=None)` / `mpls_route_is_pop(routes, label, via=None, dev=None)` | what a router does with a label |
| `get_mpls_counters(grade, m, step=1)` + `mpls_counter_delta(before, after, ifname, key='rx_packets')` | the MPLS counters of each interface (`ip -j stats show group afstats subgroup mpls`): read at steps 1 and 3 around a ping burst at step 2, the delta proves that labelled packets crossed an interface (the routing protocols speak IP and never count). A packet received on an interface whose `input` is 0 still counts, then is dropped: gate the delta on the ping |

**FRR** (`lib/frr.py`, json of vtysh): `get_ldp_neighbors` (`{lsr_id: {state, operational, transport_address, uptime}}`, `ldp_session_up(neighbors, lsr_id)`), `get_ldp_discovery` (`{ifname: [lsr_id]}`: an adjacency without a session means an unreachable transport address), `get_ldp_bindings` (the LIB: `{prefix: {local, remote: {lsr_id: label}, in_use}}`), `get_mpls_table` (zebra's labels: `{in_label: {installed, nexthops: [{type, out_labels, nexthop, interface}]}}`; zebra may say `installed` while the kernel refused the label), `get_ospf_sr_database` (`{router_id: {srgb: (base, size), srlb, prefixes: {prefix: {index, input_label, routes}}}}`, `{}` when segment routing is off), `get_frr_routes(grade, m, vrf=None)` (`show ip route [vrf X] json`: `{prefix: {protocol, selected, installed, metric, nexthops: [{ip, interface, labels}], backups: [...]}}`, the backups being the TI-LFA repair paths zebra keeps for itself). Labels are values: `imp-null` is 3, `exp-null` 0 (`mpls_label_value`). `parse_kernel_routes` gives each route a `labels` list (the stack pushed by each next hop, `kernel_route_labels(routes, prefix)`), and `parse_frr_config` an `mpls_ldp` block (router-id, transport address, interfaces, `label local allocate` / `advertise`), `access_lists`, and in `router_ospf` the `segment_routing` lines (SRGB, SRLB, prefix-SIDs with `no_php` / `explicit_null`), `capability_opaque` and `ti_lfa` (`'link'` / `'node'`).

**BGP/MPLS L3VPN** (`lib/frr.py`, for `lab/sre/_DRAFT_misc/mpls-vpn.py`): `get_bgp_vpn_summary` (the VPNv4 neighbours, `show bgp ipv4 vpn summary json`, shape of `get_bgp_summary`: `{}` when no neighbour is activated in the family), `get_bgp_vpn_routes` (the VPNv4 table: `{rd: {prefix: [paths of get_bgp_routes]}}`), `vrf=` on `get_bgp_summary` / `get_bgp_routes` (`show bgp vrf X ipv4 unicast …`), on `get_frr_routes` and on `get_kernel_routes` (`ip -j route show vrf X`: the remote site of a VPN has `labels == [[transport, vpn]]`; with no LSP to the remote PE the VPN label alone, which the P router drops). `parse_frr_config` keeps the instances of the VRFs apart: `router_bgp_vrfs` = `{vrf: {…the keys of router_bgp…, vpn: {rd, rt_import, rt_export, label, export_vpn, import_vpn}}}` (`rt vpn both` fills both lists), and `bgp_neighbor_activated(router_bgp, peer, 'ipv4 vpn')` takes a family named in full. The VRF devices themselves are read by `policy_routing.vrf_devices(bridging.get_ip_links(grade, m))` / `vrf_of_port`.

What Linux does that a router of an operator does not: it **drops** an MPLS packet whose TTL expires without any ICMP error (a `*` per core router in traceroute), and it pops the label of a PHP hop with the TTL of the label when `ip_ttl_propagate` is 1 (with propagation off at the ingress, the whole LSP and the egress disappear from traceroute). Setting `platform_labels` to 0 empties the label table of the kernel while zebra still believes its labels installed; zebra installs them again only when its LSPs change (`clear mpls ldp neighbor`). The MPLS lab (`lab/sre/_DRAFT_misc/mpls.py`) and the MPLS VPN lab (`lab/sre/_DRAFT_misc/mpls-vpn.py`) use all of these.

### IS-IS and BFD helpers (from `/opt/sre/lib/frr.py`)

```python
from frr import (get_isis_neighbors, isis_adjacency_up, isis_adjacency_levels, isis_adjacencies,
                 get_isis_interfaces, isis_interface_value, get_isis_database, isis_lsps_of, isis_lsp_node,
                 get_isis_routes, get_bfd_peers, bfd_detection_time, bfd_profile_value, isis_srgb,
                 isis_system_id_from_ipv4, isis_net, parse_isis_net, normalize_system_id,
                 is_isis_protocol, ISIS_ROUTE_PROTOCOLS)
```

Written on the `isisd` / `bfdd` of FRR 10.3 (Debian 13), with the two-pass contract of the other FRR helpers and `allow_error=True` by default: a router without IS-IS gives the empty shape.

| Function | Returns |
|----------|---------|
| `get_isis_neighbors(grade, m)` | `show isis neighbor detail` (**text**: the json form keeps one adjacency per broadcast circuit and loses the others): one dict per adjacency, `name` (the hostname, or the system-id when the neighbour announces none), `interface`, `level` (1, 2 or 3 = both), `state` (`Up`, `Initializing`…), `up`, `holdtime`, `snpa`, `circuit_type`, `speaks`, `topologies`, `lan_id`, `priority`, `is_dis`, `areas`, `ipv4`, `ipv6` (link-local), `ipv6_global`, `bfd` (`'Up'`…) |
| `isis_adjacency_up(neighbors, name=None, interface=None, level=None)` / `isis_adjacency_levels(...)` / `isis_adjacencies(...)` | `name` may be a list (hostname and system-id); the two adjacencies of a broadcast circuit (one per level) count together, so `level=3` asks for both levels and `isis_adjacency_levels(...) == 1` for level 1 only |
| `get_isis_interfaces(grade, m)` | `show isis interface detail json`: `{ifname: {type ('p2p' / 'lan' / 'loopback'), passive, level, circuit_id, levels: {1 \| 2: {metric, hello_interval, hello_multiplier, padding, csnp_interval, neighbors, priority, is_dis}}, ipv4, ipv6, ipv6_link_local}}` |
| `get_isis_database(grade, m)` | `show isis database detail json`: `{level: {lsp_id: {node, pseudonode, own, seq, att, p, ol, hostname, areas, protocols, topologies (MT ids), router_id, srgb, srlb, is_reach: [{id, metric, mt, adj_sids}], ip_reach: [{prefix, metric, down, sid: {index, no_php, explicit_null}}], ipv6_reach}}}`; `isis_lsps_of(db, level, node, pseudonode=False)` finds a router's own LSPs |
| `get_isis_routes(grade, m, ipv6=False)` | `show isis route json`: `{level: {prefix: {metric, nexthops: [(address, ifname)], labels}}}`, the cost IS-IS computed (the kernel metric of an FRR route is always 20) |
| `get_bfd_peers(grade, m)` | `show bfd peers json`: `{peer: {status, up, interface, local, receive_interval, transmit_interval, detect_multiplier, remote_*}}`; `bfd_detection_time(peer)` in ms |

`parse_frr_config` also returns `router_isis` (`name`, `nets`, `is_type`, `metric_style`, `overload`, `area_password` / `domain_password` (`{type, key}`), `redistribute` (`[(afi, protocol, level)]`), `default_information`, `topologies`, `lsp_gen_interval`, `segment_routing` in the shape of OSPF's; `isis_srgb()` gives FRR's default block when segment routing is on without `global-block`, a line FRR does not write), per interface `isis` (`ipv4` / `ipv6` = the instance of `ip router isis` / `ipv6 router isis`, `circuit_type`, `network_type`, `passive`, per-level `metric` / `priority` / `hello_interval` / `hello_multiplier` read with `isis_interface_value(cfg, key, level)`, `password`, `bfd`, `bfd_profile`, `fast_reroute`) and `bfd` (`{profiles: {name: {...}}}`; `bfd_profile_value()` fills the defaults FRR leaves out: multiplier 3, intervals 300 ms). `isis_system_id_from_ipv4('10.0.31.2')` is `'0100.0003.1002'` (the usual convention), `normalize_system_id()` reads a typed one.

Verified on FRR 10.3: wide metrics by default (`metric-style narrow` is refused while a metric exceeds 63); hello every 3 s, multiplier 10 (30 s); the DIS election is preemptive; FRR announces in level 2 **only the own networks** of a level 1-2 router, never the prefixes it learned in level 1 (no route leaking either way): the labs announce a level 1 area with a redistributed static route (a `blackhole` summary); an MTU mismatch shows the neighbour `Initializing` on the side with the large MTU and nothing on the other (hello padding); a router with `domain-password` drops unsigned LSPs while one without accepts signed ones; FRR waits up to 30 s between two generations of an LSP (`lsp-gen-interval`), which delays a reconvergence and the return to the primary path after a BFD-detected failure; in single topology an IPv4-only link makes IPv6 loop between two routers, the multi-topology (`topology ipv6-unicast`) avoids it. Examples: `lab/sre/isis.py` and `lab/sre/_DRAFT_misc/isis-ipv6-sr-bfd.py`.

### Static routing helpers (from `/opt/sre/lib/static_routes.py` and `/opt/sre/lib/frr.py`)

```python
from static_routes import (route_prefix, route_type, route_metric, route_gateways, routes_for, routes_via,
                           static_routes, null_routes, longest_match, minimal_cover, exact_cover,
                           get_route_get, get_interfaces_routes, stanza_has_route, get_sysctls,
                           get_sysctl_files, get_addresses, carrier_cut_cmd, ping_series_rtt_cmd,
                           ping_rtts, ping_losses, frr_static_routes)
from frr import (parse_static_route, get_frr_route_candidates, frr_config_body, transplant_frr_config_cmd,
                 get_nht, parse_nht, nht_resolve_via_default)
```

What `policy_routing`, `arp`, `traceroute`, `net_config` and `ping` did not read for static routing. The routes themselves come from `policy_routing.get_route_tables(grade, m)` (`ip -j route show table all`).

| Function | Returns |
|----------|---------|
| `route_prefix(route)` / `route_type` / `route_metric` / `route_gateways` / `route_flags` | the destination of a route of `ip -j route` as an `IPv4Network` (`default` is 0.0.0.0/0, a host route is printed without `/32`), its type (`unicast` without a `type` key), its metric (0 when none), its gateways, its flags (`onlink`, `linkdown`) |
| `routes_for(routes, prefix)` / `routes_via(routes, gateway)` / `static_routes(routes)` / `null_routes(routes)` | the routes of exactly a prefix, through a gateway, written with `ip route add … via` (no `protocol` key: not the kernel's, not FRR's), and `{prefix: type}` of the `blackhole` / `unreachable` / `prohibit` routes |
| `frr_static_routes(routes)` | the routes FRR's staticd installed through zebra (`proto static`, metric 20, a `nhid`): unicast, multipath (`nexthops`) and null routes (`blackhole` for `blackhole` / `Null0`, `unreachable` for `reject`) |
| `longest_match(prefixes, address)` / `minimal_cover(networks)` / `exact_cover(prefixes, targets)` | the prefix a lookup chooses, the fewest prefixes holding exactly a set of networks (`collapse_addresses`), whether a set of summaries holds exactly its networks |
| `get_route_get(grade, m, dest, source=None, ipproto=None, sport=None, dport=None)` | `ip -j route get`: `{dst, gateway, dev, prefsrc, type, cache, redirected}`, `{}` when there is no usable route (an `unreachable` destination makes `ip` fail); with a flow (`ipproto='udp', sport=…, dport=…`) the next hop a multipath route gives it: the same for every flow with `net.ipv4.fib_multipath_hash_policy` 0, spread over the next hops with 1 |
| `get_interfaces_routes(grade, m)` / `stanza_has_route(routes, iface, prefix, gateway, metric=None)` | the `up` / `post-up` `ip route add` lines of each `inet` stanza of `/etc/network/interfaces` (and `interfaces.d`), with their metric and type, plus the `gateway` option |
| `get_sysctls(grade, m, names)` / `get_sysctl_files(grade, m)` | the current values of some sysctls (one `sysctl -e` command), the settings of `/etc/sysctl.conf` and `/etc/sysctl.d/*.conf` (the last one of a name wins) |
| `get_addresses(grade, m, dev)` | `[(address, prefixlen)]` of an interface (`ip -j -4 addr show dev`) |
| `carrier_cut_cmd(dev, delay, seconds)` / `ping_series_rtt_cmd(dest, count, interval, source=None)` / `ping_rtts(output)` / `ping_losses(output)` | a link cut that ends by itself (`setsid -f`: launch it one grading step before the pings), a ping series printing each reply, the round-trip times of its replies (a reply slower than the delay of a backup link came through it), the requests left without reply |

In `frr.py`: `parse_frr_config()` also fills `static_route_details` (`parse_static_route()`: `prefix`, `nexthop`, `interface`, `distance` (1 by default), `tag`, `bfd`, `bfd_profile`, `bfd_multihop`); `get_frr_route_candidates(grade, m, prefix)` gives every route zebra keeps for a prefix with its `distance` and `selected` (`get_frr_routes()` keeps the selected one only, a floating static route waits beside it); `transplant_frr_config_cmd(running_config, wait_bfd=15)` writes a `show running-config` (`frr_config_body()` drops vtysh's header) to `/etc/frr/frr.conf` of another router, restarts FRR and waits for a BFD session: the hidden copy of a site gets the configuration a student wrote this way. For static routes managed in FRR (the third static routing lab): `get_frr_route_candidates(..., details=True)` adds to each next hop `recursive` (a next hop on no link, resolved through another route), `resolver` (the next hop of the link that resolves it) and `blackhole` / `reject`, and to each route `null` (`'blackhole'` / `'reject'` / `None`); `get_nht(grade, m)` / `parse_nht(data)` read zebra's next-hop tracking (`show ip nht json`: `{address: {resolved, protocol, prefix, nexthops, clients}}`), `nht_resolve_via_default(data)` its `resolveViaDefault`; `parse_frr_config()` also gives `ip_forwarding` (False after `no ip forwarding`) and an interface's `description` and `shutdown`.

Measured on Debian 13 (kernel 6.12, iputils, FRR 10.3), with the Docker and the Podman engines alike: `sysctl -w` needs `/proc/sys` remounted first (`net_config.REMOUNT_PROC_SYS_CMD`, which `set_ip_forward()` runs); a forwarded packet hitting an `unreachable` route gets `From <router> … Destination Host Unreachable`, a `prohibit` route `… Packet filtered`, a `blackhole` route nothing; `ip link set ethN down` removes the routes through `ethN` and `up` does not bring them back, while the neighbour, whose link stays up, keeps sending into it; cutting a bridge between two routers changes neither their carrier nor their routes (the next hop turns `FAILED` in `ip neigh` after some seconds of traffic); `ifup` after `ip link set up` answers *already configured*, `ifdown; ifup` adds the `up` routes again; `send_redirects` and `proxy_arp` count when set on the interface **or** on `all`; a host with forwarding off accepts a redirect (`cache <redirected> expires 300sec`); a static route of FRR with `bfd` fails over in about 0.9 s with the default timers (7 to 9 of 90 pings lost over a 4 s cut, against 39 without BFD) and 0.3 s at 100 ms × 3; `systemctl restart frr` takes 1 s and a BFD session is up 2 s later; a route added with `ip route add` hides FRR's route of the same prefix (zebra sees it as a kernel route of distance 0, selects it before a static route of distance 1 whichever came first, and leaves FRR's route out of the kernel). On FRR 10.3 also: a static route whose next hop resolves nowhere is not even listed by `show ip route`; a next hop on a link but bound to another interface is `inactive`; distance 255 is never installed; the `traditional` defaults resolve next hops through the default route; an interface set down then up gets FRR's routes back by itself; `hostname` typed in vtysh changes only that vtysh's prompt; `service integrated-vtysh-config` typed in vtysh lasts until vtysh exits, and without it in `/etc/frr/vtysh.conf` `write memory` writes the files of the daemons, which FRR ignores at start when `frr.conf` exists; `systemctl reload frr` (frr-reload.py) applies an edited `frr.conf` without restarting the daemons. Examples: `lab/sre/_DRAFT_misc/static_routing2.py` (the kernel), `static_routing3.py` (FRR and vtysh).

### Bonding, LACP and LLDP helpers (from `/opt/sre/lib/bonding.py` and `/opt/sre/lib/lldp.py`)

```python
from bonding import (bond_info, get_bond_info, bond_slaves, lacp_aggregated, lacp_partner_is,
                     parse_proc_bonding, get_proc_bonding, get_tx_packets, packets_delta, hping_flows_cmd)
from lldp import get_lldp_neighbors, parse_lldp_neighbors, lldp_neighbor, LLDP_NEIGHBORS_CMD, LLDP_MAC
```

| Function | Returns |
|----------|---------|
| `bond_info(links, 'bond0')` / `get_bond_info(grade, m, 'bond0')` | from `ip -j -d link show` (`bridging.get_ip_links`): `mode`, `address`, `up`, `carrier` (none while `min_links` is not reached), `miimon`, `arp_interval`, `arp_ip_target`, `primary`, `active_slave`, `xmit_hash_policy`, `lacp_rate`, `lacp_active`, `min_links`, the active aggregator (`aggregator`, `num_ports`, `actor_key`, `partner_key`, `partner_mac`, `''` without partner) and `slaves` (`state`, `mii_status`, `aggregator_id`, `actor_state` / `actor_state_str`, `partner_state`...); `None` when the bond does not exist |
| `lacp_aggregated(info)` | the slaves LACP really aggregates (active aggregator, `in_sync` + `collecting` + `distributing`, a partner); `[]` for another mode or a static peer; the carrier is not looked at |
| `lacp_partner_is(info, macs)` | the partner of the active aggregator is one of *macs* |
| `parse_proc_bonding(text)` / `get_proc_bonding(grade, m, bond)` | `/proc/net/bonding/<bond>`, with the actor and partner LACPDU of each slave |
| `get_tx_packets(grade, m, ifaces, step)` + `packets_delta(before, after)` | the transmit counters of interfaces, read around a burst of flows: `hping_flows_cmd(dest)` sends 64 UDP datagrams from one source port (`-s 33000 -k`) to as many destination ports (spread evenly by a `layer3+4` hash, all on one member with `layer2`; hping3 increments its source port by default, and two ports moving together put most flows on one member) |
| `get_lldp_neighbors(grade, m)` / `parse_lldp_neighbors(text)` | `lldpcli -f json0 show neighbors details` (json0 keeps the same structure whatever the number of neighbours): one dict per neighbour, `interface`, `chassis_id`, `chassis_name`, `descr`, `mgmt_ips`, `capabilities`, `port_id` / `port_id_type`, `port_descr`, `ttl`, `aggregation` (ifindex of the neighbour's bond), `vlans`; `[]` when lldpd does not run |
| `lldp_neighbor(neighbors, interface=, name=)` | the neighbour seen on a port and / or with a system name |

Verified on Debian 13 (Linux 6.12, lldpd 1.0.18 in the `netdev13` image, Kathara VDE links): the first `ip link add ... type bond` of a container loads the bonding module (Debian's `max_bonds=0` keeps the host free of a `bond0`); an interface must be down to be enslaved; the bond takes the MAC address of its first member; the tap interfaces report 10 Gbit/s full duplex (LACP key 15, port priority 255, system priority 65535); **a link set down at one end stays up at the other**, so `miimon` never sees a failure beyond the local port while ARP monitoring does (a 6 s silent cut of the active link of an active-backup bond: all lost with `miimon`, 3 s with `arp_interval 1000`, 0.6 s with 200); without `arp_validate` any frame received makes a backup member valid, so a cut must drop the frames the switch sends itself too (an nft `netdev` table with ingress and egress hooks on its port): a bridge-family cut let its BPDUs through every 2 s and the bond flapped back to the cut member and LACP (`lacp_rate fast`) takes the port out of sync after 3 s; a balance-xor server facing an 802.3ad switch leaves the switch without partner, each port alone in its aggregator, and the frames received outside the active aggregator are dropped; `min_links` above the active members removes the carrier of the bond (its bridge port goes `disabled`); a bond is an ordinary STP bridge port (30 s to forward); two members capped at 20 Mbit/s by `tc` give ~19 Mbit/s to one `iperf3` flow and ~38 to four; two Linux bonds with `lacp_active off` still aggregated. lldpd works on the tap interfaces without `interface pattern`, sends every 30 s with a TTL of 120 s, adds the link aggregation TLV on the members of a bond (sent from a fixed source MAC), announces the VLAN sub-interfaces of a port, reads `/etc/lldpd.d/*.conf` when it starts; `rx-only` stops the LLDPDUs without a *shutdown* LLDPDU (the neighbour keeps the entry until its TTL expires) while stopping lldpd sends one. Example: `lab/sre/_DRAFT_misc/lacp-lldp.py`.

### VXLAN and EVPN helpers (from `/opt/sre/lib/vxlan.py` and `/opt/sre/lib/frr.py`)

```python
from vxlan import (vxlan_devices, vxlan_of_vni, link_mtu, get_fdb_all, get_vxlan_fdb, flood_list, remote_macs,
                   get_bridge_port_flags, get_frag_creates, frag_delta, df_ping_cmd,
                   vxlan_cmds, bridge_cmds, flood_cmds, vrf_cmds, l3vni_cmds, VXLAN_PORT)
from frr import (get_bgp_evpn_summary, get_bgp_evpn_routes, evpn_routes, get_evpn_vnis, get_evpn_macs,
                 get_evpn_arp_cache, get_vrf_vnis, get_evpn_rmacs, get_bgp_evpn_vni, evpn_family)
```

**The kernel side** (`lib/vxlan.py`, every `get_*` runs one command):

| Function | Returns |
|----------|---------|
| `vxlan_devices(links)` | from `bridging.get_ip_links()`: `{name: {vni, local, group, remote, dev, port, ttl, learning, mtu, master, up, neigh_suppress, address}}`; find the device of a VNI with `vxlan_of_vni(devices, vni)` (students choose their names) |
| `get_fdb_all(grade, m)` / `get_vxlan_fdb(grade, m, dev)` | `bridge -j fdb show` (every device, with `ifname`) / `bridge -j fdb show dev X`, parsed by `bridging.parse_fdb_json` (entries gained `dst`) |
| `flood_list(entries, dev)` | the destinations of the `00:00:00:00:00:00` entries: the head-end replication list (static, or installed from EVPN type-3 routes), or the multicast group |
| `remote_macs(entries, dev, extern_only=False)` | `{mac: remote VTEP}`: learned from the traffic, or installed by EVPN (`extern_learn`, only those with `extern_only`) |
| `get_bridge_port_flags(grade, m)` | `bridge -j -d link show`: `{port: {master, state, neigh_suppress, learning, flood, mtu}}` (ARP suppression) |
| `get_frag_creates(grade, m, step)` + `frag_delta()` | `nstat -az IpFragCreates`, read around a 1500-byte ping: a router that fragments VXLAN packets has an underlay MTU too small |
| `df_ping_cmd(dest)` | flushes the PMTU cache of the host (`/proc/sys` remounted), then `ping -M do -s 1472` |
| `vxlan_cmds`, `bridge_cmds`, `flood_cmds`, `vrf_cmds`, `l3vni_cmds` | the shell commands of a state: a VXLAN device (`local`, `group` + `dev`, `ttl`, `nolearning`), a bridge (ports, MAC of an anycast gateway, address, VRF, `neigh_suppress`), a static flood list, the kernel side of an L3VNI |

**FRR** (`lib/frr.py`, json of vtysh): `get_bgp_evpn_summary` (shape of `get_bgp_summary`; `policy_blocked` for an eBGP neighbour without route-maps: RFC 8212 applies to the family), `get_bgp_evpn_routes` (`show bgp l2vpn evpn route detail json`, one dict per path: `rd`, `type` 2 / 3 / 5, `mac`, `ip`, `vtep`, `network`, `vnis` (`[200, 4000]` for a MAC+IP route: L2VNI, L3VNI), `rts`, `router_mac`, `nexthop`, `best`, `local`, `pmsi`) filtered by `evpn_routes(routes, route_type=, mac=, ip=, network=, vtep=, nexthop=, rt=, local=)`, `get_evpn_vnis` (zebra's VNIs: L2 with `remote_vteps` / `flood`, L3 with `vrf`, `state`, `router_mac`, `l2_vnis`), `get_evpn_macs`, `get_evpn_arp_cache`, `get_vrf_vnis`, `get_evpn_rmacs`, `get_bgp_evpn_vni` (RD and RTs of each VNI: automatic RD = `router-id:index`, automatic RT = `AS:VNI`). `parse_frr_config` adds `vrfs` (`{vrf: {vni}}`, the L3VNI of the `vrf X` blocks), the `l2vpn evpn` statements of the default and VRF instances (read with `evpn_family(router_bgp)`: `advertise_all_vni`, `advertise_ipv4_unicast`, `vnis` blocks, L3VNI `rd` / `rt_import` / `rt_export`), and `route_map_export` / `route_map_import` (`route-map vpn export|import`) in the VPN block of a VRF instance.

Verified on Debian 13 (Linux 6.12, iproute2 7.3.0, FRR 10.3 in `netdev13`): creating a VXLAN or VRF device in a container loads the module of the host; the VDE links carry jumbo frames and a tap does not enforce its MTU on receive; a VTEP whose path is too small answers a DF host with an ICMP *fragmentation needed* (PMTU 1450 cached ~10 min) and never fragments, a router behind it fragments the VXLAN packet; a multicast VXLAN packet leaves with TTL 1 unless `ttl` is set, and a PIM router registers only directly connected sources (no `local` on a loopback); FRR imports the routes of another AS whose automatic RT differs (it compares the VNI); a MAC+IP route lives while the leaf's ARP entry is fresh (STALE = withdrawn); the BGP instance of a VRF is needed for type-5 routes only; a border that is also a PE re-originates EVPN ↔ VPNv4 in both directions, and only `route-map vpn export` (not `aggregate-address … summary-only`) keeps the /32 host routes out of VPNv4. Examples: `lab/sre/_DRAFT_misc/vxlan-evpn.py` and `lab/sre/_DRAFT_misc/evpn-mpls.py`.

### BGP operations helpers (from `/opt/sre/lib/frr.py`)

```python
from frr import (get_rpki_cache_connection, get_rpki_prefix_table, rpki_origin_state,
                 get_bgp_dampening_parameters, get_bgp_dampened_paths, get_bgp_flap_statistics,
                 confed_as_list_from_string, BGP_DAMPENING_DEFAULTS)
```

Helpers of the two BGP operations labs (`bgp-security.py`: RPKI, maximum-prefix, GTSM, RTBH, BFD;
`bgp-scaling.py`: communities, multipath, confederations, dampening, graceful shutdown), written on
FRR 10.3 with the RPKI module (`bgpd -M rpki`) and **stayrtr** (in the `netdev13` image: an RTR
cache serving a local JSON file of ROAs, `stayrtr -bind :3323 -cache FILE -checktime=false`).

| Function | Returns | Description |
|----------|---------|-------------|
| `get_rpki_cache_connection(grade, machine, step=1, allow_error=True)` | `dict` | `show rpki cache-connection`: `connected` (a cache server in state `connected`), `connections: [{mode, host, port, preference, state}]`, `error` (FRR's message without connection) |
| `get_rpki_prefix_table(grade, machine, ...)` | `list[dict]` | `show rpki prefix-table`: the VRPs `[{prefix: 'P/len', max_length, asn}]` |
| `rpki_origin_state(vrps, prefix, origin_as)` | `str` | RFC 6811 validation against VRPs (or the ROAs of a validator file in that shape): `valid` / `invalid` / `notfound` |
| `get_bgp_dampening_parameters(grade, machine, ...)` | `dict` | `show bgp ipv4 unicast dampening parameters`: `half_life`, `reuse`, `suppress`, `max_suppress` (minutes for the times), `max_penalty`; `{}` without dampening |
| `get_bgp_dampened_paths` / `get_bgp_flap_statistics(grade, machine, ...)` | `dict` | `{prefix: [{peer, aspath, damped, history, flaps, reuse_ms}]}` |
| `confed_as_list_from_string(path)` | `list[int]` | The member ASes of a confederation in an AS path (`'(65101) 64500'` → `[65101]`) |

The existing helpers gained: a path of `get_bgp_routes` / `get_bgp_prefix` has `rpki` (`valid` /
`invalid` / `notfound`, `None` without the module: the whole table says `rpkiValid`…, one prefix
`rpkiValidationState`), `multipath`, `damped` / `history` / `dampening_penalty` and `confed_as_list`
(`path_from` is `confed-external` across member ASes); `get_bgp_summary` peers have `peer_state` and
`prefix_limit_exceeded` (`Idle (PfxCt)`), the summary `dampening_enabled`; `get_bgp_neighbor` has
`max_prefix`, `max_prefix_threshold`, `max_prefix_warning_only`, `max_prefix_restart` (minutes),
`max_prefix_exceeded`, `last_notification`, `last_reset`, `bfd_status`, and `link` may be
`confed-external`; `parse_kernel_routes` gives each route its `type` (`blackhole`…). `parse_frr_config`
reads `maximum-prefix`, `ttl-security hops`, `bfd [profile]`, `graceful-shutdown` per neighbour,
`bgp confederation identifier / peers`, `bgp graceful-shutdown`, `maximum-paths [ibgp]`, `bgp dampening`
(a bare one = `BGP_DAMPENING_DEFAULTS`) and the `rpki` block (`cfg['rpki']['cache_servers']`).

FRR 10.3 facts these labs rely on (all checked live): the whole-table json carries **no communities**
(read a prefix); a path rejected by `match rpki invalid` comes back only after `clear bgp X soft in`;
FRR retries a failed RPKI connection after 10 minutes (start the validator first); eBGP multipath is
on by default; `neighbor X graceful-shutdown` only acts on the routes received from X; FRR keeps a BGP
session `Idle` while its BFD session is down; a BGP route whose next hop resolves through a `blackhole`
static route is not installed (RTBH needs a next hop in the connected subnet of a `dummy` interface).

### Suricata and fail2ban helpers (from `/opt/sre/lib/suricata.py` and `/opt/sre/lib/fail2ban.py`)

```python
from suricata import (install_pcap_tool, write_pcap, save_offline_config, render_minimal_yaml, offline_alerts,
                      alert_sources, get_epoch, eve_alerts, alerts_since, get_dump_config, config_list,
                      rule_file_loaded, address_group, same_networks, get_processes, nfq_mode, af_packet_mode,
                      queue_statements)
from fail2ban import (get_jails, get_jail_status, get_jail_value, get_ignoreip, parse_seconds, ssh_failures_cmd,
                      http_logins_cmd, tcp_open_cmd, parse_tcp_open, unban_cmd, render_jail)
```

**Suricata** (`lib/suricata.py`; the captures come from `lib/suricata_pcap.py`, a stdlib generator of HTTP
sessions, DNS queries, SYN bursts and ICMP echoes with consistent sequence numbers and checksums):

| Function | Returns |
|----------|---------|
| `install_pcap_tool(ns, m)` / `write_pcap(ns, m, path, spec)` | the generator copied into a machine; a capture left there for the students (`suricata -r`) |
| `save_offline_config(ns, m)` | a copy of `suricata.yaml` as installed (`/usr/local/share/sre/suricata-offline.yaml`): the grader's offline runs never read the students' configuration |
| `offline_alerts(grade, m, spec, rule_file, home_net, threshold_file=None, name=)` | writes a fresh capture of *spec* in the machine, runs `suricata -r` on it with **one** rule file (`-S`), `HOME_NET` forced and a threshold file (empty by default): `{'rc', 'alerts': [{sid, src, dst, action}], 'errors'}`; `alert_sources(alerts, sid)` = the sources of a signature. A part graded this way does not depend on the live sensor of another part |
| `get_epoch(grade, m)` + `eve_alerts(grade, m, sid)` + `alerts_since(events, t0, src=, action=)` | the alerts of one signature in a live `eve.json`, kept when written after the clock read at step 1 (`action='blocked'` for an IPS drop) |
| `get_dump_config(grade, m)` / `config_list(config, 'rule-files')` / `rule_file_loaded(config, path)` | `suricata --dump-config` as `{key: value}` (`af-packet.0.interface`, `vars.address-groups.HOME_NET`...); a rule file named absolute or relative to `default-rule-path` |
| `address_group(value)` / `same_networks(value, expected)` | an address group as networks (`None` with a negation, a variable or `any`), compared without order |
| `get_processes(grade, m)` + `nfq_mode(cmdline)` / `af_packet_mode(cmdline)` | the running Suricata command lines: NFQUEUE (`-q N`), af-packet (`''` for the interfaces of the configuration, or the interface of `--af-packet=X`) |
| `queue_statements(parsed, hook)` | the `queue` statements of a hook in `firewall.get_nft_json()` (jumped-to chains included): `num`, `flags` (`bypass` = fail-open) |
| `render_minimal_yaml(home_net, iface, rule_files)` | a complete short `suricata.yaml` for a reference sensor of a lab: af-packet with one thread, alerts only in `eve.json`, no unix socket |

**fail2ban** (`lib/fail2ban.py`): `get_jails` (`fail2ban-client status`), `get_jail_status` (`currently_failed`,
`total_failed`, `currently_banned`, `banned`), `get_jail_value(grade, m, jail, 'maxretry')` + `parse_seconds`
(`findtime`, `bantime` in seconds), `get_ignoreip`; the attempts of a probe from a chosen source address:
`ssh_failures_cmd(host, user, wrong_password, count, bind)` (password logins through
`lib/login_probe.py --bind`, copied by `openldap.install_login_probe`), `http_logins_cmd(url, user, password,
count, bind)` (`POST` with `curl --interface`), `tcp_open_cmd(host, port, bind, tag=)` + `parse_tcp_open` (is the
port still reachable from that address); `unban_cmd(addresses)` (every jail, harmless without fail2ban);
`render_jail(name, **options)`. `lib/intranet_app.py` is a small login application (stdlib) whose log line puts
the client's user name before its address (`FAILED login user=<user> from=<ip>`), the classic injectable log.

Verified on Debian 13 (Suricata 7.0.10, fail2ban 1.1.0, nftables 1.1.3, Linux 6.12): Debian's `suricata.yaml`
captures with af-packet threads `auto` (one per core: set `threads: 1`), loads only `suricata.rules` of
`suricata-update` (absent offline: a warning) and enables a unix socket that an offline run must disable; the
service runs `suricata -D --af-packet`; the NFQUEUE modules load on demand from a container and Suricata `-q 0`
drops inline (`alert.action` `blocked`); `http.uri` is normalised (`%2F` decoded, `../` resolved, in the query
string too), `http.uri.raw` and a plain `content` are not; `detection_filter: count 5` alerts from the 6th match,
`threshold: type threshold, count 5` on the 5th; `suppress … track by_src, ip X` silences X only. Debian enables
fail2ban's `[sshd]` jail on the systemd journal (`backend = systemd`, sshd must run as `ssh.service`) with
`banaction = nftables` (table `inet f2b-table`, set `addr-set-<jail>`, chain `f2b-chain` on `input`); a jail
whose filter is missing is skipped, the others start; unbanning does not reset an address's failures (a probe
checking "not banned below maxretry" must rotate its addresses); the date is cut out of a line before
`failregex` (the rest starts with a blank: `^\s*`); a greedy `.*` before `<HOST>` takes the last address of the
line, `.*?` or a bare `from=<HOST>` the first (log injection); `nftables[type=allports, chain_hook=forward]`
with `chain = f2b-forward` bans routed traffic, on every port of the jail's `protocol` only (`tcp` by default:
ICMP still passes); `eve.json` lines are dated by the default detector. Example:
`lab/sre/_DRAFT_misc/suricata-fail2ban.py`.

### ICMP tunnel helpers (from `/opt/sre/lib/icmp_tunnel.py`)

Helpers of the ICMP tunnelling lab (`lab/sre/_DRAFT_misc/icmp-tunnel.py`), where a student drives a
capped, lab-contained TCP-over-ICMP tunnel (`ptunnel-ng`), spots it in a capture, detects it with a
Suricata rule and caps or filters ICMP at a firewall.

```python
import icmp_tunnel as it
```

- **State side.** `install_token_service(net_scheme, machine, token, port=7)` starts a tiny TCP
  service (`TOKEN_SERVICE_SCRIPT`) that hands `TOKEN=<token>` to whoever connects — put it on a
  **hidden** machine so the token is reachable only by driving the tunnel; `start_ptunnel_proxy(ns,
  machine)` runs the `ptunnel-ng` proxy (the tunnel's far end). `nft_load_cmd(ruleset)` loads an
  nftables ruleset with `nft -f -` (piped, no file). Rulesets: `forward_icmp_only_ruleset()` (a gateway
  that forwards ICMP but drops forwarded TCP/UDP, so the tunnel is the only way through — the `initial`
  gateway), `icmp_cap_ruleset(max_len=128, rate=5)` (also drops oversized echo and rate-limits the rest:
  a tunnel dies, a ping lives), `icmp_policy_ruleset()` (drops `echo-request`/`echo-reply` only, keeping
  `destination-unreachable` for path-MTU and `time-exceeded` for traceroute). Suricata rules:
  `detect_rule(sid)` (`itype:8; dsize:>100`), `reverse_detect_rule(sid)` (`itype:0`, the return channel
  in echo-replies). Captures for the sensor: `tunnel_spec(src, dst, token, size)` / `ping_spec` /
  `reply_spec` build `lib/suricata_pcap.py` specs (the tunnel carries `SRE-TUNNEL <base64(token)>` and
  `size`-byte payloads); `install_capture(ns, machine, tunnel, ping)` drops them at
  `/root/capture.pcap` and `/root/ping.pcap`, `install_sensor(ns, machine, home_net)` writes a minimal
  Suricata config, the pcap tool and an empty rules file.
- **Grade side** (a command builder + a pure parser each). `fetch_token_cmd(proxy, dest)` /
  `parse_token` drive the tunnel and read the token (`None` once it is capped — a one-line command, as
  a `\n`-joined one comes back empty through exetests); `ping_cmd(target, label)` / `parse_reach` a
  legitimate ping; `traceroute_cmd(target, hop)` / `parse_reach` a `tracepath` that must still show a
  hop beyond the gateway (`time-exceeded` forwarded); `pmtu_cmd(target, size)` / `parse_reach` a
  don't-fragment ping that must still learn the path MTU (`frag-needed` forwarded). `ruleset_has(grade,
  machine, *needles)` reads the live `nft list ruleset`; `sid_fired(grade, machine, spec, sid,
  home_net, name=...)` runs the student's rules offline on a fresh capture (`suricata.offline_alerts`)
  and says whether a signature fired (`None` when a broken rule file kept Suricata from running). The
  mitigation elements gate the behaviour on the rule being present, so an untouched project (or a
  tunnel that failed for another reason) scores 0. Example: `lab/sre/_DRAFT_misc/icmp-tunnel.py`
  (base13 with `ptunnel-ng`).

### Web-attack helpers (from `/opt/sre/lib/web_attacks.py`)

```python
import web_attacks as wa
from web_attacks import AppSpec, php_files, schema_sql, app_vhost, waf_proxy_vhost, bot_script
from web_attacks import (sqli_union_url, sqli_probe_url, xss_probe_url, traversal_url, cmdi_url,
                         modsec_blocked, reflects, sec_engine_state, crs_included, paranoia_level,
                         audit_rule_ids, header_present, nosniff, set_cookie_flags,
                         login_attempts_cmd, parse_status_lines)
```

The helpers of the web application security lab (`lab/sre/_DRAFT_misc/web-attacks.py`): a deliberately
vulnerable PHP bookshop on MariaDB, a headless-Firefox victim bot, and the grader's readers.  HTTP
requests themselves reuse `http_proxy.http_request()` / `HttpReply`.

- **The application.** `AppSpec` holds everything that differs between two instances (the leaked
  version, the robots path, the database password, the API key reached by the SQL injection, and —
  in a **separate `vault` schema the SQL-injectable account cannot read** — the admin dashboard
  secret and the admin session token stolen by the XSS).  `php_files(spec)` returns the PHP files
  keyed by their path under the docroot (`book.php` concatenates its `id` into the query, `search.php`
  reflects its `q`, `comments.php` stores a review raw, `view.php` reads a file by name, `tools.php`
  passes a host to a shell, `config.php.bak` leaks the shop password, `robots.txt` the admin path).
  `schema_sql(spec)` is the full database setup (two schemas, two accounts, the seed), run as root.
  `app_vhost()` / `waf_proxy_vhost()` build the Apache virtual hosts; `bot_script()` the victim loop.
- **The attack payloads.** `sqli_union_url(path, columns, table, column)`, `sqli_probe_url()`,
  `xss_probe_url()`, `traversal_url(target=…)`, `cmdi_url(read=…)` build the URLs the grader sends.
- **The WAF and the hardening.** `modsec_blocked(reply)` (a 403 from ModSecurity), `reflects(reply,
  needle)` (an XSS payload served unescaped), `sec_engine_state(conf)` / `crs_included(conf)` /
  `paranoia_level(conf)` read the ModSecurity configuration, `audit_rule_ids(log)` the rules that
  fired; `header_present(reply, name)` / `nosniff(reply)` / `set_cookie_flags(reply)` the security
  headers and the session-cookie flags; `login_attempts_cmd(server, ip, attempts)` +
  `parse_status_lines(out)` fire a burst of logins to see the rate limit (429).

Example: `lab/sre/_DRAFT_misc/web-attacks.py`.

### Web access-control helpers (from `/opt/sre/lib/web_access.py`, `web_access_probe.py` and `support_desk.py`)

```python
import web_access as wa
from web_access import AppSpec, site_php, fixed_files, schema_sql, site_vhost, photos_vhost
from web_access import covers_egress_nft, stock_server, partner_server, probe_cmd, parse_probe
from web_access import idor_alert_reference, sample_access_log, IDOR_ALERT_REFERENCE
import support_desk as sd
```

The helpers of the web access-control lab (`lab/sre/_DRAFT_misc/web-attacks2.py`): the flaws a web
application firewall cannot see (broken access control, CSRF, SSRF, an unrestricted upload, session
fixation), each part *attack then repair*.  HTTP requests reuse `http_proxy`.

- **The application.** One *site* per part (`wa.SITES`: `orders`, `backoffice`, `account`, `covers`,
  `photos`, `members`), each its own virtual host, document root, PHP files and database tables, so a
  mistake in one never changes another.  `AppSpec` holds everything an instance draws (the passwords,
  and the per-part secret each attack reveals).  `site_php(part, spec, dev=, desk_ip=)` returns the
  **vulnerable** PHP of a site keyed by its path under the docroot; `fixed_files(part, spec)` the
  **repaired** files the student writes (shared by the solve states, the solutions and the last hints).
  `schema_sql(entries)` the database of a machine (one schema and account per site); `secret_file(part)`
  a per-site secret outside every docroot (part 5's isolation, with `photos_fpm_pool`'s `open_basedir`).
- **The topology helpers.** `site_vhost(part, dev)` a mod_php virtual host; `photos_vhost(dev, noexec=)`
  the photos host (PHP through its own FPM pool, `noexec` = the part-5 repair of the upload directory);
  `covers_egress_nft(partner_ip)` the nftables egress rule of part 4; `stock_server(code)` /
  `partner_server()` the internal service and the partner CDN (with its open redirect).
- **The grader.** `probe_cmd(part, spec)` + `parse_probe(out)` run `web_access_probe.py` on the hidden
  `probe` machine (a stdlib HTTP client that signs in, keeps cookies, reads `Set-Cookie` attributes and
  submits forms / uploads) and read its JSON facts.  `invoice_ref`, `csrf_page_html`, `fixation_link`
  build the attack artefacts; `idor_alert_reference(log, threshold)` + `sample_access_log(...)` are the
  bonus detector's reference and sample log, `IDOR_ALERT_REFERENCE` the detector the solution writes.
- **The victim's browser.** `support_desk.install_desk(ns, machine, login_urls)` runs a help desk on a
  hidden machine: a page queues a link, and a worker drives `firefox-esr --headless` as a signed-in
  support agent to open it — the real logged-in victim of the CSRF and session-fixation parts.  The
  browser runs only while a ticket is waiting; the grading never depends on it.

Example: `lab/sre/_DRAFT_misc/web-attacks2.py`.

### Zeek and Cowrie helpers (from `/opt/sre/lib/zeek.py`, `/opt/sre/lib/cowrie.py` and `/opt/sre/lib/incident_pcap.py`)

```python
import zeek          # render_node_cfg, render_networks_cfg, render_intel_file, get_processes, capture_interface,
                     # get_log, parse_zeek_log, entries_since, zeek_bool, offline_zeek, notices, intel_hits
import cowrie as hp  # render_cowrie_cfg, render_userdb, cowrie_event, render_events, get_events, events_since,
                     # login_results, banner_cmd, parse_banner, get_owners, unit_enabled, session_output
from incident_pcap import IncidentCapture, http_request_bytes, http_response_bytes, dns_response
```

The image `nsm13` (init13 + Zeek 9.0 LTS from upstream's OBS repository under `/opt/zeek`, Cowrie 3.1.8 from PyPI
in `/opt/cowrie/cowrie-env`, run by the user `cowrie`, its unit `cowrie.service` installed and not enabled)
holds both; a Zeek sensor and an analyst's workstation use it without `/sbin/init`, a honeypot with it.

**Zeek** (`lib/zeek.py`):

| Function | Returns |
|----------|---------|
| `render_node_cfg(iface)` / `render_networks_cfg([(net, desc)])` / `render_intel_file([(indicator, type, source, desc)])` | the zeekctl files of a standalone sensor; an Intel file (one tab between the fields) |
| `get_processes(grade, m)` + `capture_interface(cmdline)` | the running `zeek` command lines; the interface of one (`-i eth1`, `-i af_packet::eth1`) |
| `get_log(grade, m, log, needles)` | `(entries, json)`: the lines of `/opt/zeek/logs/current/<log>.log` holding one of *needles*, JSON or TSV (`parse_zeek_log`, Zeek's flat keys `id.orig_h`...); `entries_since(entries, t0)` with the clock of `suricata.get_epoch` read at step 1, `zeek_bool` for `T` / `true` |
| `offline_zeek(grade, m, spec, scripts, name=, logs=('notice',), pseudo_realtime=False)` | writes a fresh capture of *spec* (`lib/suricata_pcap.py`, installed by `suricata.install_pcap_tool`) and runs `zeek -C -r` on it with the scripts given and `LogAscii::use_json=T`: `{'rc', 'logs': {log: [entries]}, 'errors'}`; `notices(entries, 'SRE::Web_Scan')`, `intel_hits(entries)` = `{indicator: [where]}`. `pseudo_realtime=True` (`--pseudo-realtime=1`) for the Intel framework, whose file is read in a thread: a plain `-r` run is over first |

**Cowrie** (`lib/cowrie.py`): `render_cowrie_cfg({section: {key: value}})` (an overlay of `etc/cowrie.cfg`:
Cowrie reads its bundled defaults first), `render_userdb([(user, password)])` (`!` refuses, `*` = any, the first
match wins, nothing matching = refused); `get_events(grade, m, addresses)` + `events_since(events, t0, src=)` +
`login_results(events)` (`{(user, password): 'success' | 'failed'}`) on `cowrie.json`; `banner_cmd(host, port,
tag, src)` / `parse_banner` (the first line an SSH server sends, `nc` without `-N`); `get_owners` (the user
running Cowrie's `twistd`), `unit_enabled`; `session_output` / `output_lines_after_mark` read a
`login_probe.py --command CMD` result (the opt-in option runs `echo SRE_LOGIN_OK; CMD` instead of the usual
session script: an emulated shell has no `$(id -un)`); `cowrie_event` / `render_events` write a history in
Cowrie's format (the evidence of an investigation).

**Captures built on the host side** (`lib/incident_pcap.py`): `IncidentCapture` extends `suricata_pcap.Capture`
with `tcp_session(t, client, cport, server, sport, [(request, response), ...])` (handshake, segments of at most
`mss` bytes, acknowledgements, FIN or RST), `http(...)`, `dns(t, client, cport, server, qname, qid, answers,
rcode=)` (a query and its answer) and `scan(t, scanner, target, ports, open_ports)` (SYN-ACK + RST for an open
port, RST-ACK for a closed one); `pcap()` gives the bytes, written into a machine by `NetScheme0.file()` (bytes
are accepted). Deterministic: the same calls give the same bytes.

Verified on Debian 13 (Zeek 9.0.1, Cowrie 3.1.8, Linux 6.12): Zeek captures on a hub interface of an
unprivileged machine, the checksums of the VDE links are valid (no `ignore_checksums`); a lab reading
`conn.log` 12 s after its requests finds them (Zeek writes a connection once it forgets it, after the FIN
exchange); `Site::private_address_space_is_local` is `T` by default, so every
address of `Site::private_address_space` (RFC 1918, but also 198.18.0.0/15 and the documentation ranges) is
local whatever `networks.cfg` says; a table with `&create_expire` expires on the network time of an offline
run; `new_connection` sees the originator of a UDP exchange too; the Intel framework matches in an offline run
only with `--pseudo-realtime=1` and indicators a few seconds into the capture (`-E` takes an optional argument:
write the long form); an offline run takes about 0.3 s. Cowrie accepts an OpenSSH 10 client; without
`etc/userdb.txt` it uses its `userdb.example` (`*:x:*` at the end: almost everything is accepted); `hostname`,
`uname -r` and the `sensor` field of the events come from `[honeypot] hostname`, `[shell] kernel_version`,
`[honeypot] sensor_name`; `cowrie start -n` is refused (`cowrie start -- -n` passes `-n` to twistd), and
`cowrie start` runs `twistd` from the PATH (the unit sets it); its `wget` / `curl` refuse every non-global
address (private networks, 198.18.0.0/15...): a lab sees no download from its own servers; a client that
half-closes at once (`nc -N`) never gets the banner. Example: `lab/sre/_DRAFT_misc/nsm-forensics.py`.

### Ansible helpers (from `/opt/sre/lib/ansible_helpers.py` and `/opt/sre/lib/ansible_trace.py`)

```python
from ansible_helpers import (install_trace, local_fact_json, read_trace_cmd, parse_runs, iter_tasks, tasks_done_on,
                             hosts_of_tasks, idempotent_run, normalize_action, parse_inventory_list, group_hosts,
                             group_children, hostvar, parse_config_dump, config_value, config_list, is_vault,
                             crypt_check_cmd, crypt_matches, parse_users, parse_group_line, motd_matches)
```

The module is named `ansible_helpers`, not `ansible`: the lib directory is on the `sys.path` of SRE and would
shadow the real package. `lib/ansible_trace.py` is an Ansible **callback plugin**, never imported by SRE:
`install_trace(net_scheme, 'control')` copies it to `/usr/share/ansible/plugins/callback/sre_trace.py` (a default
callback path) and creates `/var/log/ansible-runs.jsonl` (mode 0666). With `CALLBACK_NEEDS_ENABLED = False` every
`ansible-playbook` run loads it, whatever the students' `ansible.cfg` (an ad hoc `ansible` command loads no extra
callback); it prints nothing and appends one JSON line per run: playbook, working directory, check mode, plays, every
task (name, resolved module, role, handler, loop, `run_once`, `delegate_to`, the status of each host: `ok`, `changed`,
`failed`, `ignored`, `skipped`, `unreachable`) and the recap. Task arguments are never recorded.

| Function | Returns |
|----------|---------|
| `parse_runs(text)` | the runs of `read_trace_cmd()` (`tail -n 200` of the log), oldest first |
| `iter_tasks(runs, role=, action=, handler=, loop=, run_once=, delegate_to=)` | `(run, task)` matching the filters (`action` and `delegate_to` take a name or a list); `normalize_action()` makes `template`, `ansible.builtin.template`, `ansible.legacy.template` one name |
| `tasks_done_on(runs, hosts, **filters)` / `hosts_of_tasks(runs, **filters)` | every host has a matching task that ended `ok` or `changed` (in any run) / the hosts that have one |
| `idempotent_run(runs, role, hosts, min_tasks=3)` | one run applied the tasks of the role to every host with at least *min_tasks* `ok` and no `changed` / `failed` / `unreachable` (a `--check` run counts) |
| `parse_inventory_list(text)` + `group_hosts()` / `group_children()` / `hostvar()` | `ansible-inventory --list` (children resolved recursively) |
| `parse_config_dump(text)` + `config_value()` / `config_list()` | `ansible-config dump --only-changed`: `{setting: (origin, value)}` |
| `is_vault(text)` | a file encrypted by `ansible-vault` |
| `crypt_check_cmd(user, password)` + `crypt_matches(out)` | a password checked against `/etc/shadow` by libcrypt through `ctypes` (any hash type, yescrypt included; Python 3.13 has no `crypt` module) |
| `parse_users()` / `parse_group_line()` / `motd_matches()` | `getent passwd`, `getent group`, a motd |

Verified on Debian 13 (ansible-core 2.19.11 and ansible 12.0.0 from Debian in the `devops13` image, init13 managed
nodes): the callback loads with no warning (2.19 hands the callbacks a `CallbackTaskResult` with public `host` /
`task` attributes: the private ones would print a deprecation warning); the task names of a role are prefixed
(`webserver : Reload nginx`); a local fact is `ansible_local` or `ansible_facts['ansible_local']` (the key keeps its
prefix); a machine without a default route has an empty `default_ipv4` fact; interpreter discovery warns once per host
unless `interpreter_python = auto_silent`; `ansible-vault encrypt --vault-password-file F` fails when `ansible.cfg`
already names a password file ("The vault-ids default,default are available to encrypt"). In the images: base13 images
built before 2026-11-23 ship `/etc/sudoers.d/admin` in mode 0644 (sudo honours it, but a global `visudo -c` fails;
the lab checks one file with `visudo -cf`, which works with both);
nginx 1.30 (nginx.org) keeps its upstream connections open without a `keepalive` directive and each worker has its own
round robin, restarting at the first server after a reload. Example: `lab/sre/_DRAFT_misc/ansible.py`.

### Network automation helpers (from `/opt/sre/lib/netauto.py`, `/opt/sre/lib/netauto_probe.py` and `/opt/sre/lib/netauto_fleet.py`)

Helpers of the network automation lab (`lab/sre/_DRAFT_misc/network-automation.py`): programs written by the students read
and configure FRR routers. Every machine runs `sysreseval/netdev13` (1.66 and later: Netmiko, Jinja2 and PyYAML). A program
is graded by **running it on real routers that the student never sees**, from another inventory: other names, addresses, AS
numbers, and faults put there just before. How it is written does not matter.

```python
import netauto

site = netauto.make_inventory(("spine1", "leaf1", "leaf2"), (("spine1", "leaf1"), ("spine1", "leaf2")), block, 65000)
netauto.to_yaml(site, "The fabric")                          # the file given to the students
netauto.render_router(site["routers"][0], site)              # the FRR configuration of a router

plan = netauto.make_plan(block, asn, password, names, secrets, limits)       # in Data.generate(), a field of the Data

# in grade()
archive = netauto.programs_archive(self.test("ctl", netauto.PROGRAMS_CMD)[0])
if archive:                                                  # known from the second step on
    self.test("ctl_h", netauto.install_programs_cmd(archive), step=2)
    out = self.test("ctl_h", netauto.PROBE_CMD, step=2, timeout=240)[0]
report = netauto.Report(netauto.parse_probe(out), data.plan)
report.change_lost()                                         # one method per thing graded
```

| Function | Returns / does |
|----------|----------------|
| `make_inventory(names, links, block, asn, first=1, link=0, keepalive=3, connect=2, settle=12)` | a site of eBGP routers, one AS each, as the dictionary that its YAML file gives. Two sites of one block with other `first` and `link` numbers share no address. `router_of(site, name)`, `neighbor_of(router, name)` |
| `render_router(router, site, given=True, tidy=True, extra=())` | the configuration of a router; `tidy=False` writes the same one as a person would (comments, another order), so a program that compares texts is wrong |
| `check_configuration(text, router, site)` | `{"base": …, "options": …}`: the **meaning** of a configuration against the inventory (names, addresses, neighbours, timers, networks; then the passwords and prefix limits) |
| `accounts_cmd(password, public_key)`, `RESET_SCRIPT` | the two accounts of a router: `monitor` (password, the `show` commands of vtysh only) and `deploy` (key, `sudo`); the script that puts a hidden router back as it was |
| `make_plan(…)` | the hidden routers, the inventories, the files and the faults of every run, as plain JSON data: an archive is evaluated again with its own plan |
| `PROGRAMS_CMD`, `programs_archive(out)`, `install_programs_cmd(archive)` | the `*.py` files and the `templates/` of the student, taken from `ctl` to the hidden control machine |
| `PROBE_CMD`, `parse_probe(out)`, `Report(document, plan)` | the tool run once, its JSON document of facts (what each program printed, how it ended, the routers before and after), and the verdicts: a missing fact is `False` |
| `RELOAD_TEST_CMD`, `reload_is_empty(out, code)` | whether the running configuration and the file agree |
| `session_and_route_cmd(peer, prefix)`, `announced_since(out, peer)`, `note_kept_cmd(…)` | whether a change **kept the BGP sessions**: how long the session had been up when the new prefix arrived; the note that a save leaves, since a restore starts every session again |

`netauto_fleet.py` is the module `fleet.py` given to the students: open a session, run a command, copy a file, and nothing of
what a part asks for. `netauto_probe.py` runs the programs of the three groups of hidden routers at the same time, each with a
time limit; a skeleton that was not filled in runs once only.

Facts worth knowing (FRR 10.3, Netmiko 4.5 on Debian 13, measured): `frr-reload.py --test` prints nothing on its standard
output when there is nothing to change; a typing error makes it refuse the whole file, but a line that `bgpd` refuses is left
out while **the rest is applied** (status 1); `--reload FILE` also writes `/etc/frr/frr.conf`; a running configuration given
back as a file must first lose the header lines of `vtysh`; a new `network` keeps the sessions, a new router-id resets them
all (back after about 2 s); a blackhole route to a neighbour loses the session only once the hold time has passed; FRR
always shows the name of its machine, whatever `hostname` the file holds. Netmiko reads a router in 0.4 s with the device
type `cisco_ios` and an account whose shell is `vtysh`; a router that does not answer costs it 3 s
(`NetmikoTimeoutException`). An FRR router with `zebra` and `bgpd` takes about 30 MiB. An evaluation of the lab lasts 45 s.

### Network programming helpers (from `/opt/sre/lib/netprog.py` and `/opt/sre/lib/netprog_probe.py`)

Helpers of the sockets lab (`lab/sre/_DRAFT_misc/sockets.py`): the students write clients and servers in Python. A program
is graded by **running a copy of it on a hidden machine**, in front of a partner that cuts its messages, stops reading,
resets the connection or says nothing. What counts is what goes over the network, what the program prints and its exit
status; how it is written does not matter (threads, `selectors`, `asyncio`, `socketserver`…). `sysreseval/base13` is enough.

```python
import netprog

plan = netprog.make_plan(judge_address, prod_address)        # in Data.generate(), a field of the Data
plan["tls"].update(netprog.make_tls())                       # its certificates (three key pairs)

# in grade()
programs = netprog.programs_archive(self.test("dev", netprog.programs_cmd(), allow_error=True)[0])
units = self.test("prod", netprog.units_cmd(plan), allow_error=True)[0]
document = ""
if programs:                                                 # known from the second pass on
    self.test("judge", netprog.install_programs_cmd(programs), step=2, allow_error=True)
    document = self.test("judge", netprog.JUDGE_CMD, step=2, allow_error=True, timeout=100)[0]
journal = self.test("prod", netprog.journal_cmd(plan), step=3, allow_error=True)[0]
report = netprog.Report(netprog.parse_judge(document), plan, units, journal)
report.calc_reset()                                          # one method per thing graded
```

| Function | Returns / does |
|----------|----------------|
| `make_plan(address, prod, faults=None)` | everything a project draws, as plain JSON data: the words of the protocols, the layout of the binary header, the limits, the delays, the ports, the faults of the programs to repair |
| `make_tls()` | two authorities and three server certificates, for the TLS part |
| `programs_cmd(directory, depth=2)`, `programs_archive(out)`, `install_programs_cmd(archive, sub="")` | the `*.py` files of a machine as a base64 archive (`""` when it cannot be used), and the command that writes them on the hidden machine |
| `JUDGE_CMD`, `ACCOUNT_CMD`, `parse_judge(out)` | the tool, run once; the account without rights that the programs run under; its JSON document of facts |
| `START_HUB_CMD`, `try_server_script(plan)` | the given machine: servers for the clients of the students, and the command `try-server KIND PORT` that asks it to play difficult clients against a server under test. The script holds no code of the partner |
| `units_cmd(plan)`, `journal_cmd(plan)` | the units of the services, the account a service really runs under, its journal |
| `Report(document, plan, units, journal)` | the verdicts, one method per grade element; a missing fact is `False` |

**Register the commands of the second step only when the archive is there.** A command registered on an earlier pass
stays registered and runs: with an empty archive, the tool would find no program at all.

The tool plays about forty scenes at the same time, each against a run of its own on a free port, and prints facts, never
verdicts. A program that answers gets 3 seconds for each answer; after a first silence the rest of the scene is less
patient. An evaluation lasts 3 to 12 seconds. To add a scene: a function `scene(target, plan)` that returns facts, its
line in `Judge.checks()`, a method of `Report`; then a wrong program that loses it in `tests/socket_programs.py`.

Facts worth knowing (Python 3.13 on Debian 13, measured):

- `SO_REUSEADDR` frees the port of a server that was stopped only if **the stopped one had set it too**;
  `socket.create_server()` sets it. A loopback connection takes about 2.7 MB before the sender blocks: measure it
  (`buffered()`) rather than guess it.
- A signal handler that returns normally lets `accept()` go on waiting; one that closes the listening socket makes it fail
  at once with `EBADF`. `close()` in another thread does not wake up a `recv()`, `shutdown()` does.
- After a reset, the first `recv()` raises `ConnectionResetError`, the next one returns `b""`; a write to a peer that has
  closed succeeds once, the second one raises `BrokenPipeError`. Accepted sockets do not inherit the time-out of the
  listening one.
- What `print()` has not flushed is lost at SIGTERM. A `.socket` unit gives an IPv6 socket that takes IPv4 clients too, and
  starts the program in about 0.05 s.
- A child process holds a copy of the sockets of its parent until it runs its program: a tool that looks for a free port
  and starts programs from several threads needs one lock for both.
- macOS ignores `MSG_DONTWAIT` when it sends, and has no second loopback address: the tests of the lab leave these two
  points to Linux.

### Network programming helpers in C (from `/opt/sre/lib/netprog_c.py` and `/opt/sre/lib/netprog_c_probe.py`)

Helpers of the lab of sockets in C (`lab/sre/_DRAFT_misc/sockets-c.py`), over those of the previous section: the plan, the
protocols, the servers of the given machine and most verdicts are the same. The students' `*.c` files are read, then
**built and run on the hidden machine**, under the account without rights and for a limited time. The three machines that
build programs use the image `sysreseval/cdev13` (init13 with gcc, the headers of the C library and of OpenSSL, their
manual pages, gdb and valgrind; `prod` runs `/sbin/init`, the others do not).

```python
import netprog
import netprog_c

plan = netprog_c.make_plan(judge_address, prod_address)      # the faults to repair are those of C programs
for path, text in netprog_c.probe_files().items():           # two files, on the given and on the hidden machine
    self.file("judge", path, text, permissions=0o700)

# in grade(), as with netprog
programs = netprog.programs_archive(self.test("dev", netprog_c.sources_cmd(), allow_error=True)[0])
document = ""
if programs:
    self.test("judge", netprog.install_programs_cmd(programs), step=2, allow_error=True)
    document = self.test("judge", netprog_c.JUDGE_CMD, step=2, allow_error=True, timeout=100)[0]
report = netprog_c.Report(netprog.parse_judge(document), plan, units, journal)
report.calc_memory()                                         # one method per thing graded, those of netprog included
report.said("calc")                                          # what the compiler said of a program it refused, or ""
```

| Function | Returns / does |
|----------|----------------|
| `make_plan(address, prod, faults=None)` | the plan of `netprog.make_plan()` with the faults of `netprog_c.FAULTS` |
| `probe_files()` | `{path: text}` of the tool: `netprog_c_probe.py` and `netprog_probe.py`, which it imports |
| `sources_cmd(directory, depth=2)` | the `*.c` and `*.h` files of a machine as a base64 archive |
| `JUDGE_CMD`, `START_HUB_CMD` | the evaluation; the given servers, whose `try-server` also plays the scenes of the C lab |
| `Report` | adds `fetch_memory`, `calc_memory`, `calc_descriptors`, `room_memory`, `digest_memory`, `udp_memory`, and `said(program)` |

**Two builds of each program.** The ordinary one shows the behaviour. The second one has the checkers of the compiler
(AddressSanitizer, UndefinedBehaviorSanitizer) and serves only the elements named `..._memory`, whose partner sends lines
without an end, false sizes and datagrams that fill a buffer. Such an element wants **the right answers and no report**: a
program that does nothing makes no mistake and gets nothing. The tool first runs a small right program built with the
checkers; where they cannot start, the ordinary build takes their place, so that a host never costs a point. Warnings are
not graded.

Facts worth knowing (gcc 14.2 and glibc 2.41 on Debian 13, measured):

- `signal()` restarts the interrupted calls: with an empty handler `accept()` goes on waiting. `sigaction()` without
  `SA_RESTART` gives `EINTR`. A handler that closes the listening socket gives `EBADF` with `signal()`, `EINTR` with
  `sigaction()`; one that calls `shutdown()` on it, `EINVAL`.
- A `connect()` with `SO_SNDTIMEO` to a machine that does not answer fails with `EINPROGRESS`; a `recv()` that times out,
  with `EAGAIN`.
- The first `send()` to a peer that has closed succeeds, the second one raises SIGPIPE: a server that ignores nothing dies
  with status 141 for its shell. A client that leaves **without reading** its answers shows it at once.
- `recvfrom()` with an address length of 0 leaves the address empty and sets the length to 16; the `sendto()` that
  follows fails with `EINVAL`. It never writes the final NUL.
- `strlen()` on a block of random bytes stops at the first zero, after some 255 bytes: of a photo of 5 000 000 bytes sent
  by blocks of 4096, 317 961 arrived.
- `accept()` reserves the number of its descriptor before it waits: when none is left, it fails at once, without a client.
- macOS lets an IPv6 server and an IPv4 one listen on the same port, `shutdown()` does not wake up an `accept()` there,
  and `gethostbyname()` gives addresses that are not aligned: the tests leave these cases to Linux.

### Web programming helpers (from `/opt/sre/lib/webprog.py`, `/opt/sre/lib/webprog_probe.py` and `/opt/sre/lib/webprog_server.py`)

Helpers of the HTTP lab (`lab/sre/_DRAFT_misc/http.py`): the students write raw requests, shell scripts around `curl`, and
small servers and clients in Python. The way of grading is that of the *Network programming helpers* above, whose tool is
installed beside this one: **copies of the files run on a hidden machine**, in front of clients and servers that behave as
real ones do, and one JSON document of facts comes back. `sysreseval/base13` is enough.

```python
import netprog
import webprog

plan = webprog.make_plan(judge_address)                      # in Data.generate(), a field of the Data

# in grade()
programs = webprog.programs_archive(self.test("dev", webprog.PROGRAMS_CMD, allow_error=True)[0])
state = self.test("site", webprog.STATE_CMD, allow_error=True)[0]
document = ""
if programs:                                                 # known from the second pass on
    self.test("judge", webprog.install_programs_cmd(programs), step=2, allow_error=True)
    document = self.test("judge", webprog.JUDGE_CMD, step=2, allow_error=True, timeout=100)[0]
report = webprog.Report(webprog.parse_judge(document), plan, state)
report.cors_preflight()                                      # one method per thing graded
```

| Function | Returns / does |
|----------|----------------|
| `make_plan(address, faults=None)` | everything a project draws, as plain JSON data: the theme of the API, the domain, the accounts, the names of cookies and headers, the allowed origins, the delays, the code words, the faults of the programs to repair |
| `source(name)` | the text of a file of `lib/`: `webprog_server.py` is the `web.py` given to the students (it reads a request, calls their `answer(request)` and sends exactly what it returns, with `Date` and `Content-Length`) |
| `PROGRAMS_CMD`, `programs_archive(out)`, `install_programs_cmd(archive)` | the `*.py`, `*.sh` and `*.http` files of `/root/web`, and the command that writes them on the hidden machine |
| `JUDGE_CMD`, `ACCOUNT_CMD`, `parse_judge(out)` | the tool, run once; the account without rights that the programs run under; its JSON document of facts |
| `START_SITE_CMD`, `STATE_CMD` | the given machine: the web sites of the lab (several names, one address), and what its API holds after the changes of the students |
| `try_server_script()` | the command `try-server KIND PORT`: the given machine plays the clients of the evaluation against a server under test and tells the exchange, without a verdict. The script holds no code of the clients |
| `Report(document, plan, state)` | the verdicts, one method per grade element; a missing fact is `False` |

`Browser`, in the tool, applies the rules of CORS as a browser does: when it asks first with `OPTIONS`, what stops a
request, which headers the page may read. It gave the same answer as Firefox ESR in 399 cases out of 399 (18 servers, right
and wrong, 3 origins, 7 requests). A raw request (`*.http`) is sent as it is, byte for byte, to a strict server: a line that
ends with LF alone, a wrong `Content-Length` or a missing empty line is seen.

**The library must not be called `http`**: `lib/` is on the path of every lab, and a module of that name would hide the
package of Python that `urllib` needs. The name `http.py` is harmless for a lab, which is loaded by its path.

Facts worth knowing (Debian 13: curl 8.14, Python 3.13, jq 1.7, Firefox ESR; measured):

- With `--etag-compare` and `--etag-save` but without `-f`, the page of an error 500 replaces the file, and the old ETag
  stays. A download that is cut gives status 18. `curl -X POST` without data sends no `Content-Length`.
- `http.client.IncompleteRead`, raised when a body is cut, is **not** an `OSError`: a client that catches only `OSError`
  stops there. 307 and 308 keep the method and the body, 301 to 303 lead to a `GET`.
- CORS applies to `EventSource`, not to `WebSocket`. Firefox opens an event stream again 4 to 5 seconds after its loss, with
  `Last-Event-ID`, and calls `open` only when the first bytes have come.
- Firefox takes an answer 200 or 204 to a preflight, not a 404, and refuses `*` as soon as the page sends cookies.

To add a scene: a function `scene(target, plan)` that returns facts, its line in `Judge.checks()` (and in `SCENES` when
`try-server` plays it), a method of `Report`; then a wrong program that loses it in `tests/web_programs.py`.

### Vagrant helpers (from `/opt/sre/lib/vagrant_helpers.py`)

```python
from vagrant_helpers import (start_docker_cmd, import_rootfs_cmd, docker_box_files, box_catalog_json, build_box_cmd,
                             vagrant_cmd, vagrant_machines_cmd, parse_vagrant_machines, docker_containers_cmd,
                             parse_docker_containers, docker_networks_cmd, parse_docker_networks,
                             parse_vagrant_inventory, strip_ruby_comments, started_after_creation, parse_timestamp,
                             INSECURE_KEY_BLOBS, DAEMON_JSON, DAEMON_JSON_PATH)
```

A container has no hypervisor, so the image `sysreseval/devops13` (`images/devops13/Dockerfile`: init13 + docker-ce
29 (see the Docker helpers below), Debian 13's `vagrant` 2.3.7, `fuse-overlayfs`, `ansible-core`, `zstd`) runs Vagrant
with its **docker provider** against a Docker daemon of its own: a privileged machine with `entrypoint: /sbin/init`.
`/var/lib/docker` is a `VOLUME`: Docker gives the container an anonymous volume on the host's own filesystem, where the
inner daemon uses overlay2 (it refuses an overlayfs backing filesystem), and Kathara removes it with the container
(`remove(v=True)`). The image has no `/etc/docker/daemon.json`: the lab writes `DAEMON_JSON` to `DAEMON_JSON_PATH`
before starting the daemon (the default bridge on `10.250.0.1/24` and the pool of networks in `10.251.0.0/16`: draw
the lab networks elsewhere). The image also holds a small Debian 13 root filesystem for the boxes
(`/usr/share/sre-vagrant/debian13-rootfs.tar.zst`: debian:13-slim + sshd, sudo, python3, nginx, curl; a user
`vagrant` with sudo and Vagrant's insecure public keys). Docker does not start at boot.

| Function | Returns |
|----------|---------|
| `start_docker_cmd(timeout=60)` | `systemctl start docker`, then wait until `docker info` answers |
| `import_rootfs_cmd(rootfs, image, cmd=BOX_CMD)` | `docker import` of the tarball as *image* (`name:tag`) with a CMD that makes the host keys and runs sshd in the foreground; nothing done if the image exists (about 2 s, 160 MB) |
| `docker_box_files(image, has_ssh=True, extra='')` | `(metadata.json, Vagrantfile)` of a **docker box**: `{"provider": "docker"}` and a Vagrantfile setting `d.image`, `d.has_ssh`, `d.remains_running` (+ *extra* lines in the provider block) |
| `box_catalog_json(name, [(version, url, sha256)], description='')` + `build_box_cmd(build_dir, box_file)` | the catalog (metadata) of a versioned box and the `tar -czf` of a box: `vagrant box add <catalog file>` installs it as from a registry (`metadata_url` recorded, `box outdated` works) |
| `vagrant_cmd(directory, args)` | `cd <dir> && vagrant <args> --no-color --no-tty 2>&1` (exit code kept) |
| `vagrant_machines_cmd(roots)` / `parse_vagrant_machines(out)` | the machines Vagrant recorded under the project directories (globs): `{(project, name): VagrantMachine(id, box, private_key)}` from `.vagrant/machines/<name>/docker/{id,box_meta,private_key}` (a destroyed machine leaves an empty directory: skipped) |
| `docker_containers_cmd()` / `parse_docker_containers(out)` | `docker inspect` of every container reduced by jq: `{id: Container}` (`name`, `running`, `started` / `created`, `hostname`, `image`, `env`, `mounts`, `ports`, `networks` → `{ip, prefix, mac}`; `mount_at()`, `host_ports()`, `published(exclude=(22,))`) |
| `docker_networks_cmd()` / `parse_docker_networks(out)` | `{name: DockerNetwork(driver, subnets, parent)}` |
| `parse_vagrant_inventory(text)` | the INI inventory of Vagrant's ansible provisioner: `{'hosts': {name: vars}, 'groups': {group: [hosts]}}` |
| `strip_ruby_comments(text)` | a Vagrantfile without its comments (`#` outside strings, `=begin` / `=end`) |
| `started_after_creation(container, min_gap=1.0)` | the container was started again after its creation: `vagrant halt` + `up` and `vagrant reload` stop and start the **same** container |

Verified on Debian 13 (s16, 2026-11-24): Debian's vagrant is a git snapshot of 2023-07-31 calling itself
`2.3.8.dev` (the last release under the MPL); its docker provider breaks every `private_network` with Docker ≥ 24
(`network_defined?` reads `IPAM.Config.size`, `null` for the `host` / `none` networks: "undefined method `size' for
nil", shown as "No such object: preparing") — the image patches that line. `vagrant up` of one machine takes about
7 s (SSH through `127.0.0.1:2222`, then 2200, 2201...; the insecure key replaced by an ed25519 key);
`action_provision` exists even without a provisioner; `forwarded_port` is a `-p` publication reachable from the other
machines of the lab; `private_network` creates `vagrant_network_<subnet>`; `public_network` creates a **macvlan**
network on the `bridge:` interface (it works on a `switch` network, the guest answers with its own MAC; the parent
machine cannot reach it) and asks two questions on a TTY unless `docker_network__gateway` and
`docker_network__ip_range` are given; the ansible provisioner works with ansible-core 2.19 (inventory with the legacy
`ansible_ssh_*` variables); triggers `ruby` (`machine.id`) and `run_remote` work; Vagrant creates the machines of a
docker project in parallel. A project with 14 guests: ~370 MiB. Example: `lab/sre/_DRAFT_misc/vagrant.py`.

### Standard machine wiring (from `/opt/sre/lib/std.py`)

`machine_config(net_scheme, machine_name, config)` — concise helper for wiring a machine inside `NetScheme.build()` (or `initial()`). `config` is a `(interfaces, sysctls)` tuple:

- `interfaces`: list of `(network_name, address, routes)` entries, where `routes` is a list of `(dest_network, gateway)` pairs.
- `sysctls`: dict of kernel parameter names to values.

Compared to calling `set_net_config` and `set_sysctl` directly, `machine_config` resolves network names through the `NetScheme` topology automatically.

### Miscellaneous generators (from `/opt/sre/lib/utils.py`)

```python
from utils import random_password, random_sentence
```

| Function | Description |
|----------|-------------|
| `random_password(length)` | Returns a random alphanumeric password of the given length |
| `random_sentence(length)` | Returns a random sequence of lowercase words, space-separated, approximately `length` characters long |

### Box helpers (from `/opt/sre/lib/boxes.py`)

Helpers of the lab on containers made by hand (`lab/sre/_DRAFT_misc/containers.py`: namespaces, `pivot_root`, the layers of an image, a bridge and a published port, control groups, user namespaces and capabilities, repairs; bonuses an OCI bundle for `crun`, a seccomp filter, a layer, a small engine). A *box* is a container the student makes with the commands of the system: they are in `/srv/boxes/<name>/start`, which the given unit `box@<name>` runs, at boot once it is enabled. The unit kills everything the box has started when it stops, and holds nothing of a solution. The machines are guests of `podman13` ([Podman helpers](#podman-helpers-from-optsrelibpodman_helperspy)):

```python
import boxes, uml

script = boxes.install_script() + boxes.tree_script("/srv/boxes/demo/root", {"etc/motd": "hello\n"})     # initial: a small tree (BusyBox)
script += boxes.start_script("demo", "#!/bin/sh\nexec unshare --pid --fork --mount-proc sleep infinity\n")  # a solution: written, enabled
uml.guest_script(self, "m1", script)

plan = {"boxes": {"demo": {"tree": "/srv/boxes/demo/root", "read": ["/etc/motd"]}}}                      # grade()
out, _ = self.test("m1", uml.guest_cmd(boxes.probe_cmd(plan)), timeout=uml.TEST_TIMEOUT, allow_error=True)
box = boxes.Box(boxes.parse_probe(out).get("boxes", {}).get("demo"))
box.runs() and box.own("pid") and box.is_first and box.own_proc and box.pivoted and not box.of_host
```

- `given_script(name, settings, hidden=False)`: a container that the lab gives, started by `lib/box_run.py` from its settings (`/srv/boxes/<name>/box.json`, which a student may be asked to repair; with `hidden=True` a compressed file outside `/srv`): `hostname`, `program`, `namespaces`, `layers` (the lowest first; without them, the files of the machine), `mounts`, `files`, `network` (a cable to the machine), `memory`, `capabilities`, `first_pid`;
- `image_script(archive, tag, layers)`: an image archive as `docker save` writes it, over a layer of BusyBox. A layer is `{path: text}`; `None` deletes the file, by an empty file `.wh.<name>`. `whiteout(path)` gives this name;
- `network_units_script(names)`: the unit `box-net`, which runs the student's `/srv/boxes/network` after it has removed every named namespace, bridge, veth and nftables rule, and a page on port 80 of each box, `page@<name>`, which prints its name and the address of its client (`parse_page()`);
- `Box`: what the kernel says of the process of a box, never the text of its `start`: `runs(program)`, `own(namespaces…)`, `hostname`, `is_first` (its program is process 1), `own_proc`, `pivoted` (a `chroot` is not), `mount(point)`, `of_host` (the mounts that still show the host), `devices` and `small_dev()`, `file()` / `owner()` as seen from inside, `limited_to(capabilities)` (all the sets, the bounding one included), `no_new_privs`, `cgroup` / `cgroup_seen`, `limit(file)`, `cpu_percent`, `maps(first)`. All of it is false or empty for a box that does not run;
- the other keys of a plan: `jail` (the program `/out` of a jail, asked for a file that exists only at that moment), `layers` (directories compared with the layers of an archive, the options of overlay mounts, their lines of `/etc/fstab`), `archive` (what a layer holds), `network` (the pages each namespace can read), `owners` (every pair of owners in a tree), `calls` (which commands a `crun` container is refused), `mini` (a student's engine run on an image of the probe).

**Traps**:

- systemd takes back a controller of the root control group that none of its units asks for, for instance while it starts a unit: `echo +cpu > /sys/fs/cgroup/cgroup.subtree_control` may last only a few milliseconds, and a script that goes on from there fails now and then. A lab with processor limits made by hand gives a weight to a slice (`[Slice]` `CPUWeight=100` in `/etc/systemd/system/system.slice.d/`): systemd then keeps `cpu` in the root;
- a guest has the name of its machine, but not in `/etc/hostname`: no question on that file;
- a `masquerade` without a condition also takes the session of a script applied to the guest: the command ends with status 255, the rule is there.

### Docker helpers (from `/opt/sre/lib/docker_helpers.py` and `/opt/sre/lib/docker_app.py`)

A machine of the image `sysreseval/devops13` is a Docker host of its own (docker-ce 29 with the containerd image
store, the compose and buildx plugins, containerd 2, under a genuine systemd): give it `"privileged": True` and
`"entrypoint": "/sbin/init"`. The module is `docker_helpers` because a `lib/docker.py` would shadow the Docker SDK
that Kathara imports.

```python
from docker_helpers import (start_docker, load_images, app_source, rm_cmd, wait_healthy_cmd, compose_up_cmd,
                            snapshot_cmd, parse_snapshot, compose_ref, ns_ping_cmd, ns_dns_cmd, ns_tcp_cmd,
                            proc_file_cmd, proc_status_cmd, volume_grep_cmd, blocks_cmd, parse_blocks,
                            replicas_probe_cmd, parse_json_lines)
```

| Function | Returns / does |
|----------|----------------|
| `start_docker(ns, m, step)` | waits for systemd, starts containerd and docker (the image starts nothing at boot), waits until `docker info` answers |
| `load_images(ns, m, repositories=(), step)` | `sre-docker-load`: the Docker Hub images shipped in the image (`/usr/local/share/sre-docker-images/*.tar`) loaded, with their aliases `nginx:alpine`, `python:alpine`, `redis:alpine`, `alpine`, `busybox`, `registry` (`latest`), `hello-world`: the lab machines have no Internet access |
| `app_source()` | the source of `docker_app.py`, a stdlib web application for the students' images: `GET /` → one JSON line (`version` = `APP_VERSION`, `color`, `hostname`, `user`, `uid`, `visits`, `store`), `GET /health`; visits in Redis (`REDIS_HOST`, password in `REDIS_PASSWORD_FILE`), else in `/data/visits`, else in memory |
| `rm_cmd(*names)`, `wait_healthy_cmd(names, timeout)`, `compose_up_cmd(directory)` | state commands that can run again (`docker rm -f`, a bounded wait for `healthy`, `docker compose up -d --build --wait`) |
| `snapshot_cmd()` / `parse_snapshot(text)` | one command per Docker host: compact JSON (`jq`) of the containers, networks, volumes, images, `RegistryConfig` and `docker compose ls`, after a bounded wait while a healthcheck is `starting` → `DockerSnapshot`: `container(name)`, `network`, `volume`, `image(ref)`, `image_of(container)` (by id), `compose_containers(project, service, working_dir=)` (by the Compose labels, one-off containers left out), `insecure_registry(host)`; accessors `running`, `health`, `env`, `restart_policy`, `published(c, port)`, `published_ports`, `mount_at(c, path)`, `networks_of`, `ip_on`, `mac_on`, `depends_on` (the `com.docker.compose.depends_on` label), `config_files`, `healthcheck`, `has_subnet(net, subnet, gateway)`, `members`, `secrets_in(c, secret)` |
| `ns_ping_cmd`, `ns_dns_cmd`, `ns_tcp_cmd`, `proc_file_cmd`, `proc_status_cmd` (+ `parse_uid`, `parse_cmdline`) | probes in the namespaces of a container run with the tools of the machine (`nsenter -t <pid> -n ping / dig @127.0.0.11 / bash /dev/tcp`, `/proc/<pid>/root`, `/proc/<pid>/status`): independent of what the student's image contains; a container is a name or `compose_ref(project, service)`; `NO_CONTAINER` when it does not run |
| `volume_grep_cmd(volume, text)` | `FOUND` / `MISSING` / `NO_VOLUME`: *text* searched in the files of a volume from the host side (the AOF of Redis) |
| `blocks_cmd({key: cmd})` / `parse_blocks(out)` | several probes in one command |
| `replicas_probe_cmd(url, n)` / `parse_json_lines(out)` | *n* requests by one curl (URL globbing: one kept-alive connection, so one nginx worker alternating between its upstream servers), bounded as a whole |

The image: `images/devops13/Dockerfile` on init13, `make -C images devops13` (the target `docker-hub-images` first
saves the pinned images of `DOCKER_HUB_IMAGES` into `images/devops13/cache/` through the build host's own daemon, so
its registry mirror applies; `devops13/cache/*.deb` replace download.docker.com when it is out of reach); it also
holds Vagrant and Ansible (the Vagrant and Ansible helpers), and has no `/etc/docker/daemon.json` (the defaults:
`172.17.0.0/16`). `/var/lib/docker`
and `/var/lib/containerd` are `VOLUME`s: Docker gives the container anonymous volumes on the host's filesystem (overlay2
refuses an overlayfs backing filesystem, the root of a container), which Kathara removes with the container. The
inner containerd and dockerd run with `container=docker` (systemd drop-ins): on a host that enforces AppArmor they
neither load their `docker-default` profile into the kernel (profiles are global: it would replace the host's) nor
apply one. Verified on s17 (Debian 13, kernel 6.12, 2026-11-24): the cgroup v2 controllers and the limits of a nested
container (`--memory`, `--cpus`, `--pids-limit`), offline `docker build` of `FROM python:alpine` and `docker compose
up --build --wait`, published ports (a `DNAT` rule in the chain `DOCKER` plus a `docker-proxy`; the `DOCKER_OUTPUT`
chains of a machine come from the host's Docker), a macvlan network on a Kathara `switch` (the router sees the
container's own MAC; the parent machine cannot reach it), the routed gateway mode (only published ports and ping
reach the container), a `registry:3` on one machine pulled by another after `insecure-registries` +
`systemctl reload docker` (the pulled image id is the `Docker-Content-Digest` of the registry; a locally built image
also has `RepoDigests` with the containerd store), Compose secrets as bind mounts, the label
`com.docker.compose.depends_on` = `db:service_healthy:false`. Give the Docker hosts `nameserver 127.0.0.1` in
`/etc/resolv.conf`: an empty file makes the embedded DNS of the containers forward unknown names to 8.8.8.8, out of
reach, and every lookup of a missing service waits for a timeout. A Docker host weighs about 170 MiB before any
container (`image_weights`), 400 to 500 MiB with the containers of a lab. Examples: `lab/sre/_DRAFT_misc/docker.py`,
`lab/sre/_DRAFT_misc/docker-compose.py`.

### Podman helpers (from `/opt/sre/lib/podman_helpers.py`)

A machine of the image `sysreseval/podman13` is a Podman host, rootful and rootless (Debian 13's podman 5.4, skopeo,
podman-compose, netavark and aardvark-dns, passt, uidmap, and Docker's client with Compose, without a daemon). It is a
[machine with a kernel of its own](#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy):
Podman runs in the guest, where a rootless user has the 65536 subordinate ids above 100000 that a machine of the Podman
engine (65536 ids in all) cannot give. No privileged machine, every engine, and the students may reboot their host.

```python
import uml
from podman_helpers import (PODMAN_HOST, start_podman_host, host_test, load_images, as_user, add_user_cmd, linger_cmd,
                            quadlet_reload_cmd, wait_http_cmd, snapshot_cmd, parse_snapshot, units_cmd, parse_units,
                            unit_generated, files_cmd, parse_files, subid_entries, registry_cmd, parse_registry,
                            scratch_pull_cmd, parse_scratch_pull, same_image)

HOST_MEMORY = 320                                                                      # MiB

class NetScheme(NetScheme0):
    _machine_specs = {"host1": {**PODMAN_HOST, "color": "lightblue", "weight": HOST_MEMORY // 4}, "client": {}}

    @sre_state(user_allowed=False)
    def initial(self):
        start_podman_host(self, "host1", self.data.ips.host1, gateway, memory=HOST_MEMORY)
        inside = uml.Inside(self, ["host1"])            # what the helpers do on host1 is done in its guest
        load_images(inside, "host1")
        inside.file("host1", "/srv/www/index.html", "hello\n")

class Grade(Grade0):
    def grade(self):
        host1 = parse_snapshot(host_test(self, "host1", snapshot_cmd()))
```

| Function | Returns / does |
|----------|----------------|
| `PODMAN_HOST` | the keys of the specification of such a machine; the lab adds its weight |
| `start_podman_host(ns, m, address, gateway=None, hosts="", memory=384, step=1, fresh=False)` | starts the guest of a machine as a Podman host: its address on `eth0`, the default route, `/etc/hosts`, a name server that refuses at once, `/home` and `/var/lib/containers` on disks of their own. `fresh=True` throws away what was there: a state that gives the students their host back |
| `host_test(grade, m, cmd, timeout=60, step=1)` | what a command prints in the guest, during an evaluation; it runs in `/` |
| `prepare_host(ns, m, step)` | for a machine of `devops13` instead (below): waits for systemd, makes `/` a shared mount (a Kathara machine's is private: every rootless command would warn) and sets `net.ipv4.ip_unprivileged_port_start` back to the kernel's 1024 (Docker gives its containers 0) |
| `load_images(ns, m, user=None, repositories=(), step)` | `sre-podman-load`: the Docker Hub tarballs of the image loaded into root's store or *user*'s, with the aliases of `sre-docker-load` (`docker.io/library/nginx:alpine`, `alpine:latest`...) |
| `as_user(user, cmd)` | the command in a login session of *user* (`runuser -l`: pam_systemd gives it its runtime directory and user manager, as `su -l` does) |
| `add_user_cmd(user, start, count=65536, password=None)`, `subid_range(start)`, `linger_cmd(user)` | a user with exactly one subordinate range (`useradd -K SUB_UID_COUNT=0` + `usermod --add-subuids/--add-subgids`), its linger and a wait for its manager |
| `quadlet_reload_cmd(units, user=None)`, `wait_http_cmd(url)` | `systemctl [--user] daemon-reload` then start the units; a bounded wait for an HTTP 200 |
| `snapshot_cmd(user=None)` / `parse_snapshot(text)` | one command per store (root's, or a user's read with `runuser -u` and the user's runtime directory and bus, only when `/run/user/<uid>` exists: nothing is started for a user who has no session): containers (inspect), pods, networks, volumes, images, secrets, the registries of `podman info`, and for every running container what `/proc` and its cgroup say → `PodmanSnapshot`: `container(name)`, `pod`, `network`, `volume`, `image(ref)`, `image_by_id`, `members(pod)`, `by_label(key, value)`, `registry(location)`, `proc(container)` → `Proc` (`uid_map` lines, `first_map`, `host_uid(inside)`, `uid`, `cap_eff`, `net_ns`, `memory_max`, `pids_max`, `cpu_max`), `session` (False without a runtime directory); accessors `running`, `health`, `env`, `labels_of`, `restart_policy`, `create_command`, `published(c, port)`, `published_ports`, `pod_published`, `mount_at`, `networks_of`, `ip_on`, `healthcheck`, `on_failure`, `id_maps`, `subnets`, `has_subnet`, `same_net_ns(snap, containers)`, `secret_leaks` |
| `units_cmd(units, user=None)` / `parse_units(text)`, `unit_generated(unit, source_dir)` | `systemctl [--user] show` (active state, unit file state, `SourcePath`, `FragmentPath`, `Restart`, `WantedBy`, `Requires`, `After`...) per unit; whether a unit is active and generated by Quadlet from a file of a directory |
| `files_cmd(paths, user=None)` / `parse_files(text)`, `subid_entries(text, user)`, `ini_value` / `ini_values` | configuration files (globs; `~/` is *user*'s home), one block each, without their final newline; the ranges of a user in `/etc/subuid`; the keys of a unit or Quadlet file |
| `registry_cmd(port, repositories, refs)` / `parse_registry(text)` | run on the registry's machine with skopeo: the tags of repositories, and per reference the manifest digest, the configuration digest (the image id) and the **raw** configuration (`skopeo inspect --config` alone converts to OCI and drops a `HEALTHCHECK`) → `RegistryView`: `image(ref)`, `config`, `labels`, `signed(ref)` (a sigstore attachment `sha256-<hex>.sig`) |
| `scratch_pull_cmd(ref, open_policy=False, insecure=False)` / `parse_scratch_pull(text)`, `same_image(id, digest)` | a pull into an empty temporary store (vfs, removed afterwards) that proves what the machine's `registries.conf` (aliases, mirrors, insecure registries) and `policy.json` make of a reference without touching its stores; `open_policy` ignores the policy, `insecure` adds `--tls-verify=false` → `PullResult` (`ok`, `refused_unsigned`, `image_id`, `message`) |

The image: `images/podman13/Dockerfile`, amd64 only, built by `make -C images podman13` with the kernel of `storage13` and
the Docker Hub tarballs of `devops13` (`make docker-hub-images`); no Podman unit is enabled. The guest fills the memory it
is given, whatever runs in it, and never gives it back: the weight of the machine is that memory divided by 4. 320 MiB are
enough for a host with ten small containers, 192 for the registry of a lab. Measured (Podman and Kathara engines, 2026-12-29): a start of
25 to 35 s for one to three guests, an evaluation of 4 to 12 s, a reboot of 10 s.

Without a guest, a machine of the image `sysreseval/devops13` (1.44 and later) is a Podman host too, with `"privileged":
True`, `"entrypoint": "/sbin/init"` and `prepare_host()`: a lab with rootless users then declares
`container_engines = ("kathara", "kathara-kvm")`. Its Podman layer is a RUN of its own of `images/devops13/Dockerfile`; no Podman
unit is enabled, netavark's DHCP proxy and firewalld reload links and `machines.target` are removed,
`/etc/containers/containers.conf.d/sre-lab.conf` sets `apparmor_profile = "unconfined"` (the inner Podman never
loads its profile into the host's kernel), `/var/lib/containers` is a `VOLUME` (rootful overlay on the host's
filesystem); a rootless store on the overlay root of the machine works as it is. Measured with Podman 5.4.2 (Debian 13,
kernel 6.12, Kathara, 2026-12-17): rootful and rootless containers, pasta ports, cgroup limits delegated to the user
manager (`cpu memory pids`), the death of rootless containers at logout without linger, Quadlet (rootful and
rootless, `.network` / `.volume` / `.kube`, `Notify=healthy`, `HealthOnFailure=kill`), `podman auto-update` from an
insecure registry, sigstore signatures with `registry:3`, `--userns=auto`, `podman image scp`, the API socket with
Docker's CLI and `docker compose`, `podman --connection` over SSH. Give the Podman hosts of a lab with rootless users
a **default route**: pasta gives a rootless container the addresses of the interface of the default route, and
without one it took `podman0` (root's bridge) once root ran a container, and the container's replies were lost.
Examples: `lab/sre/_DRAFT_misc/podman1.py` (registries, images, signatures), `podman2.py` (rootless, user
namespaces, pods), `podman3.py` (Quadlet, auto-update, the API).

### Kubernetes helpers (from `/opt/sre/lib/kube_helpers.py`)

A machine of the image `sysreseval/devops13` (1.37 and later) is also a **k3s** node (v1.37.2+k3s1: API server,
scheduler, controllers and SQLite datastore in `k3s server`, a kubelet in both, containerd, flannel, CoreDNS,
Traefik, ServiceLB, local-path, metrics-server, the NetworkPolicy controller): give it `"privileged": True` and
`"entrypoint": "/sbin/init"`. Its units `k3s` and `k3s-agent` are not enabled; the helpers write the
configuration and start them.

```python
from kube_helpers import (start_server, start_agent, prepare_agent, agent_config, wait_node_ready_cmd, apply_cmd,
                          rollout_cmd, snapshot_cmd, parse_snapshot, exec_cmd, wget_matrix_cmd, parse_wget_matrix,
                          can_i_cmd, parse_can_i, whoami_hostnames, dig_cmd, parse_addresses,
                          AIRGAP_IMAGES, NODE_IMAGES, APP_IMAGES)
```

| Function | Returns / does |
|----------|----------------|
| `start_server(ns, m, node_ip, token, images, names=(), step)` | `/etc/rancher/k3s/config.yaml` (node-ip, flannel on eth0, token, readable kubeconfig, certificate names), the settings drop-in, the images linked, `systemctl enable --now k3s`, then waits for the node and for CoreDNS / metrics-server / local-path / Traefik |
| `start_agent(ns, m, server_ip, token, node_ip, images, step)` / `prepare_agent(ns, m, images, step)` | an agent configured and started / only its drop-in and images (a node the students join themselves) |
| `node_settings()` | the drop-in `config.yaml.d/10-sre.yaml` of every node: no kubelet eviction nor image garbage collection on the host's disk (the images come back from nowhere offline), `conntrack-max-per-core=0` (the host's `nf_conntrack_max` is left alone) |
| `wait_node_ready_cmd(name)`, `wait_daemonsets_cmd()`, `apply_cmd(path)`, `rollout_cmd(ns, target)` | state commands on the server (`kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml`, whatever `~/.kube/config` says); wait for the DaemonSets of `kube-system` after a node joins or a LoadBalancer Service appears: the ServiceLB pod of a new node takes ~10 s, its ports are closed meanwhile |
| `snapshot_cmd(namespaces)` / `parse_snapshot(out)` | one `kubectl get` of the objects of the lab's namespaces plus the nodes, namespaces and PVs, reduced by `jq` (no `managedFields`, no `last-applied-configuration`, no service-account volume, nodes without their image list) → `KubeSnapshot`: `items(kind, ns)`, `get(kind, name, ns)`, `node`, `pods(ns, selector)`, `pods_of(workload or Service)`, `replicasets_of(deployment)`, `secret_value(ns, name, key)`; accessors `node_ready`, `taints`, `pod_ready`, `restarts`, `qos_class`, `pod_spec` (Pod, workload or CronJob), `container`, `image_of`, `same_image`, `env_from_source`, `mount_at`, `revision`, `deployment_ready(dep, replicas)`, `endpoints(snap, ns, service)`, `service_port`, `target_port_matches`, `lb_addresses`, `selector_matches`, `quantity` |
| `exec_cmd(ns, target, cmd)` | a command in a pod (`target` = a pod or `deploy/<name>`), bounded |
| `wget_matrix_cmd({key: (ns, source, url)})` / `parse_wget_matrix(out)` | busybox `wget` from several pods in parallel → `reached` / `blocked` (refused, timeout, unknown name) / `error` (no such pod) per key: the probes of NetworkPolicies |
| `can_i_cmd(user, ns, [(verb, resource)])` / `parse_can_i(out)` | `kubectl auth can-i --as=<user>` per pair |
| `whoami_hostnames(body)`, `dig_cmd(name)` / `parse_addresses(out)` | the pods that answered a `traefik/whoami` Service; a name asked to CoreDNS from a node |

The images: `AIRGAP_IMAGES` (the whole air-gap archive of the release, for the server), `NODE_IMAGES` (pause,
klipper-lb and the busybox of local-path's helper pods: what a worker needs when the system pods stay on the
server), `APP_IMAGES` (`traefik/whoami:v1.11.0` / `v1.12.0`, `busybox:1.38`, `redis:8.6-alpine`,
`nginx:1.30-alpine`); k3s imports what is linked into `/var/lib/rancher/k3s/agent/images/` at its start, so link
before the first start. A pod naming another image (or a `latest` tag) stays in `ImagePullBackOff`: give the nodes
a `/etc/resolv.conf` whose server refuses (the lab's router), and an unknown tag fails at once. The containerd
store of k3s is a `VOLUME` (~1 GB on the server once the air-gap archive is imported, 150-300 MB on a worker);
k3s's runtime is unpacked in the image. Verified on s14 (Debian 13, kernel 6.12, 2026-11-25): systemd cgroup driver,
flannel VXLAN between Kathara machines, NodePort / ServiceLB / Traefik from a machine behind a router,
NetworkPolicies enforced, local-path volumes, metrics-server and the HPA; k3s's embedded registry mirror (Spegel)
did not reliably advertise tarball-imported images, hence the per-node imports. A server with the system pods
weighs about 1 GiB, a worker 380 MiB with the pods of a lab. Example: `lab/sre/_DRAFT_misc/kubernetes.py`.

**A k3s lab changes the host**: the NetworkPolicy controller of k3s (kube-router) writes `-m physdev` rules, and
the kernel then loads `br_netfilter` (with `xt_physdev`) into the **host** kernel, where it stays until the host
reboots (k3s's own `modprobe` fails in a lab machine, the kernel's does not). In every network namespace of the
host, the traffic crossing a Linux bridge then also goes through the `ip` / `inet` hooks of iptables and nftables.
k3s needs it: without the module (measured with `--disable-network-policy`), a Service whose pod is on the client's
node does not answer (0 of 10 requests, DNS included), since the reply crosses the bridge without its address
translation being undone. A lab that must leave the host alone would run k3s with `--disable-network-policy` and
`--kube-proxy-arg=masquerade-all=true` (10 of 10, no module loaded), and could not grade NetworkPolicies. No
effect was measured on the labs that bridge or delay traffic (`bridge.py`, `vlan.py`, `tc.py`, `latency.py`: the
same grades with and without the module, 19 runs each way for `tc.py`); a lab whose machine both bridges and
filters in the `ip` / `inet` families is the case to check.

### Git helpers (from `/opt/sre/lib/git_repo.py` and `/opt/sre/lib/git_probe.py`)

Helpers of the two git labs (`lab/sre/_DRAFT_misc/git1.py`, `git2.py`). They run on `base13` as it is (git 2.47). A
repository is **described in Python**: the lab knows the id of every commit without running git, for the states and for the
grading. `git_probe.py` is the tool copied to the machines; it holds no answer and prints facts, never a verdict.

```python
from git_repo import (Person, History, Writer, changed, repository, plain_directory, install_git_tool, install_repositories,
                      install_exercises, restart_exercises, repo_request, account_request, file_request, play_request,
                      read_machine, Repo, Trial, ignored_names, played, same_text, EXECUTABLE, GITLINK)
```

**In the states**

| Function | Returns / does |
|----------|----------------|
| `History()` with `.commit(message, changes, author, date, branch=, key=)`, `.at(branch, commit)`, `.tag(name, commit, message, tagger, date, key=)` | commits, branches and tags, with the ids git gives them. *changes* = `{path: text}`, `(EXECUTABLE, text)`, `(GITLINK, id)` for a submodule, `None` to delete. With `key=` (an OpenSSH Ed25519 private key) the object carries an SSH signature made in Python: the key is never on the machine |
| `Writer(rnd, people)` | a `History` (`.history`) whose authors and dates are drawn: `.commit(message, changes, branch=, author=)` |
| `repository(path, history, refs=, branch=, bare=, config=, reflog=, files=, ops=, late_files=, owner=, identity=)` / `plain_directory(path, files)` | the description of a repository to build: its references, its settings, what `git reflog` shows, the files modified after the checkout, git commands to run then |
| `install_git_tool(ns, m)`, then `install_repositories(ns, m, [descriptions])` | the tool, then the repositories, sent as one file and built by one command. The objects travel as a pack: `git fast-import` cannot carry SSH signatures |
| `install_exercises(ns, m, [descriptions])` | the same, and the command `restart-exercise NAME` for the students: one repository as it was given, theirs kept beside it as `NAME.1`. Keys of a description: `related` (other directories that go with it), `first` (a command to run before), `part_of` (built again with another one) |
| `restart_exercises(ns, m, names)` | the same from a state |

**In `grade()`**

`read_machine(self, machine, {name: request, …}, step=1)` sends every request of a machine in one command and gives
`{name: facts}`, `{}` for what did not answer.

| Function | Returns / does |
|----------|----------------|
| `repo_request(path, history, files=, config=)` → `Repo(facts, history)` | a repository read without writing in it, not even its index. `Repo`: `branch`, `branches()`, `commit(rev)`, `tag(name)`, `points_at(name, commit)`, `contains(rev, commit)`, `line(rev, since)` (the commits after *since* when they form a line, else `None`), `files(rev)`, `text(rev, path)`, `holds(rev, files)`, `changes(commit)`, `status()`, `clean()`, `staged()`, `unstaged()`, `config`, `hooks`, `stash`, `doing` (a merge, a rebase… in progress), `worktrees`. Every method answers for a repository or a revision that is not there |
| `Trial()` with `.add(*op, name=)`, `.request(copy=, guard=, list_dirs=, env=)`, `.accepted(answer, *names)`, `.refused(answer, *names)`, `.output(answer, name)` | commits and pushes **played in copies** of the student's repositories, to test hooks and servers. An operation: `git`, `input` (git with a standard input), `ssh`, `write`, `fill`, `mode`, `remove`, `mkdir`. One that did not run is neither accepted nor refused. `guard=` lists directories put back as they were if a hook writes there |
| `account_request()`, `file_request(path)` | the settings git applies outside of any repository (the machine's and the account's); the mode, the owner and the text of a file |

Grade the **result**, never the commands: `Repo.holds()` and `line()` give the same points to `commit --amend` and to
`reset --soft` followed by `commit`. Measured with git 2.47.3 in a lab machine: git makes up an identity when it has none
(`root <root@localhost>`), so a commit is no proof that the student gave theirs; a bare repository made by root is refused
to the account that owns the server (`dubious ownership`); a bare repository never deletes the branch its `HEAD` names, with
or without `receive.denyDeletes`; `git diff --cached --check` also refuses blanks at the end of a line and a title underlined
with `=`; `%G?` is `G` for any known key, even when it is not the one of the author.

### CI/CD helpers (from `/opt/sre/lib/forgejo.py` and `/opt/sre/lib/forgejo_tool.py`)

A machine of the image `sysreseval/devops13` (1.42 and later) can be a **Forgejo** forge (15 LTS: repositories,
pull requests and reviews, protected branches and tags, Actions, secrets, a container registry, the API on one
port) or a **forgejo-runner** (12) with its own Docker daemon: give it `"privileged": True` and
`"entrypoint": "/sbin/init"`. The units `forgejo` and `forgejo-runner` are not enabled; the helpers write the
configuration and start them. The image also holds the root filesystem of the job containers
(`/usr/share/sre-cicd/ci-job-rootfs.tar.zst`: Debian 13 with git, node, python3, pytest, flake8, the Docker client and
buildx, curl, ssh, jq) and the action `actions/checkout` (`actions-checkout.bundle`, tags `v4` and `v4.4.0`), which
the set-up pushes into the forge (`DEFAULT_ACTIONS_URL = self`: a lab has no Internet access).

The work on the forge is done by `forgejo_tool.py`, copied to the forge's machine and run as root there, driven by
JSON files the lab writes; it holds no answer: a solve state writes its actions when it runs.

```python
from forgejo import (install_tool, init_forge, setup_forge, run_actions, start_runner, runner_config,
                     IMPORT_JOB_IMAGE_CMD, snapshot_cmd, parse_snapshot, deploy_probe_cmd, parse_deploy_probe,
                     status_pattern_matches, git_blob_sha, CHECKOUT_BUNDLE, SUCCESS, FAILURE)
```

| Function | Returns / does |
|----------|----------------|
| `install_tool(ns, m, step)` | the tool at `/usr/local/lib/sre/forgejo_tool.py`, its private directory `/root/.sre-forge` (mode 700) |
| `init_forge(ns, m, spec, step)` | the spec written, then `app.ini` (SQLite, HTTP on 3000, `OFFLINE_MODE`, Actions and packages on, no registration), the database, the administrator and the accounts of the spec, Forgejo started, a token of the administrator for the grader |
| `setup_forge(ns, m, step)` | organisations and teams, tokens (a token's value can be written into a file of a history: `@@token:<record>@@`), repositories with their history (commits with fixed authors and dates, branches, tags), collaborators, secrets (a value, `{"keyscan": host}`, `{"token": record}`), the mirror of `actions/checkout` (its own Actions disabled: its workflows would wait for runners forever), the registration of the runner (`forgejo-cli actions register --secret`) |
| `start_runner(ns, m, instance, secret, name, hosts, labels, capacity, step)` / `runner_config(hosts, labels, capacity)` | the runner registered offline with the same secret (`create-runner-file`), its `config.yml` (each label → `docker://sre/ci-job:13`, the Docker socket given to the jobs, `--add-host` for *hosts*: no DNS in a lab, no cache server), `forgejo-runner.service` started |
| `IMPORT_JOB_IMAGE_CMD` | the job image imported into the runner's daemon (`docker import` of the root filesystem) |
| `run_actions(ns, m, name, actions, step, timeout)` | a list of actions done as the accounts of the forge: `commit` (files written or removed on a branch, pushed), `pull`, `update_pull`, `review`, `merge`, `tag`, `dispatch` (a `workflow_dispatch` with inputs), `token` (made, then stored as secrets), `revoke`, `secret`, `rewrite` (`git filter-repo --invert-paths`, force-pushed), `protect_branch`, `protect_tag`, `wait` (the runs of a commit, or since the last action, until they end) |
| `snapshot_cmd()` / `parse_snapshot(out)` | one JSON document → `ForgeSnapshot`: `repo(name)` → `RepoState` (`head`, `branches`, `tags`, `tree`, `files`, `workflows`, `history`, `rule(branch)`, `tag_rule(tag)`, `workflow_jobs()`, `jobs_running(regex)`, `workflow_events(path)`, `runs_of(sha, ref, event, workflow)`, `head_runs(event)`, `head_jobs`, `head_job`, `head_green`, `statuses_of(sha)`, `status_contexts()`, `pulls_from(head)`, `merged_pulls()`, `release(tag)`), `package_versions(owner, name)`, `image(image, tag)` (its labels, read from the registry), `tokens_of(user)`, `old_tokens` (the HTTP status a recorded token gets: 401 once revoked); a `Run` has its `Job`s (status, steps, the log lines matching the patterns of the spec: `log_match(regex)`), a `Pull` its reviews (`approved_by(user)`) |
| `deploy_probe_cmd(port, user)` / `parse_deploy_probe(out)` | a Docker host deployed to → `DeployState`: `running_images()`, `runs_image(image)`, `app` (the JSON of `/`), `health` (the HTTP status of `/health`), `logins_from(address)` (the SSH logins of *user* with a key: the jobs of the runner come from the runner's address) |
| `status_pattern_matches(pattern, context)`, `git_blob_sha(text)` | a required check against a status context (`ci / test (pull_request)`, globs); the id git gives a file (unchanged files) |

The spec's `snapshot` part says what the grader reads: the repositories, the files of their head (globs: the
workflows are also parsed into jobs and steps), the log patterns, the strings counted in the whole history, the
package owners, the images whose labels are read, the repositories whose releases (and the files of their assets)
are listed, the accounts whose tokens are listed, the recorded tokens tried against the API. Verified on x07
(Debian 13, Docker 29, 2026-12-12): Forgejo 15.0.13 answers in 4 s and weighs ~250 MiB; a job of the runner starts in
about 1 s; checkout from the forge's mirror, flake8, pytest, `docker build` / `push` to the forge's registry, `scp` /
`ssh` / `docker compose` to another machine; the packages of a public organisation pulled without authentication.
Example: `lab/sre/_DRAFT_misc/cicd.py`.

### OpenTofu helpers (from `/opt/sre/lib/tofu_helpers.py`)

Since version 1.45 a machine of the image `sysreseval/devops13` has OpenTofu 1.13 (`tofu`, the package of its
release) and the provider `kreuzwerker/docker` 4.7, unpacked as a filesystem mirror in
`/usr/local/share/sre-tofu/providers`. The lab machines have no Internet access and that directory is none of those
OpenTofu searches by itself: a CLI configuration (`~/.tofurc`) must name it, and `tofu init` then links a project to
the mirror instead of copying the provider. The provider needs a Docker daemon: give the machine `"privileged": True` and
`"entrypoint": "/sbin/init"`, and start the daemon with `docker_helpers.start_docker()`.

```python
from tofu_helpers import (cli_config, REQUIRED_PROVIDERS, write_project, init_cmd, apply_cmd, tofu_cmd,
                          variables_env, holder_start_cmd, probe_cmd, parse_probe, env_of, sensitive_marks,
                          raw_state_cmd, parse_raw_state, secret_scan_cmd, parse_secret_scan, holder_cmd,
                          parse_holder, tfvars_values)
```

| Function | Returns / does |
|----------|----------------|
| `cli_config(mirror=MIRROR_DIR)`, `CLI_CONFIG_FILE` | the text of `/root/.tofurc`: every provider of `registry.opentofu.org` from the mirror, never from the registry |
| `REQUIRED_PROVIDERS` | the `terraform { required_providers }` block of the Docker provider, the first lines of every `.tf` file of a lab (root module and modules) |
| `write_project(ns, m, directory, files, step)` | the files of a project (`{relative path: content}`) |
| `tofu_cmd(directory, args, env=None, workspace=None)`, `init_cmd(directory)`, `apply_cmd(directory, env=None, workspace=None, options="")` | `tofu <args>` in a directory with `TF_IN_AUTOMATION` (and `TF_WORKSPACE`); `init` and `apply -auto-approve` for a state, their last lines only, `apply` never an error of the state |
| `variables_env(variables)` | `{"TF_VAR_<name>": value}`: input variables given in the environment, so that a value is in no file |
| `holder_start_cmd(directory, record, log, wait=40)` | starts `tofu apply` and leaves it at its prompt (its standard input is a FIFO nobody writes to): the state lock is held by a living process; *record* gets its pid and start time |
| `probe_cmd(directory, env=None, workspace=None, plans=None, timeout=45)` / `parse_probe(text)` | one command per project, which changes nothing and does not wait for the state lock: the dependency lock file, the installed modules, the workspaces, `tofu show -json` (each resource with its address, a chosen set of values and its sensitive marks), `tofu output -json`, `tofu validate -json`, `tofu plan -detailed-exitcode -lock=false` (its exit status and its lines `Plan:`, `No changes`, `Error:`, `# address ...`), and one more plan per entry of *plans* (`{key: {variable: value}}`) → `Probe`: `present`, `status` (`present`, `empty`, `no workspace`, `missing`), `initialised`, `resources`, `managed(type, module)`, `named(type, name)`, `at(address)`, `module_source(call)`, `workspaces`, `current_workspace`, `outputs`, `valid`, `errors`, `plan` and `plans[key]` (`Plan`: `rc`, `text`, `clean`, `changes`, `refused`, `refused_by_validation()`). Nothing of OpenTofu runs in a directory without a `.tf` file, nor for a workspace that does not exist |
| `env_of(resource)`, `sensitive_marks(value)` | the `env` of a `docker_container` resource as a dict; whether a `sensitive_values` entry marks anything |
| `raw_state_cmd(directory, files=(STATE_FILE, BACKUP_FILE))` / `parse_raw_state(text)` | the state files read with `jq`, not through OpenTofu → `{file: RawState}`: `present`, `keys`, `encrypted` (`encrypted_data` and no `resources`), `key_provider(kind)` (`pbkdf2`, `openbao`) |
| `secret_scan_cmd(directory, secrets)` / `parse_secret_scan(text)` | which files of a project (`.terraform` left out) hold each value of `{key: value}` in clear → `{key: [files]}`, `None` when the scan did not end; the values travel base64-encoded and an empty one is refused |
| `holder_cmd(record)` / `parse_holder(text)` | whether the process of `holder_start_cmd` still runs: `alive`, `gone`, `none` |
| `tfvars_values(text)` | the scalar assignments of a `terraform.tfvars` as `{name: text}` |

The grader runs the same commands whatever the student did, and every one of them reads: `plan` is run with
`-lock=false -input=false`, so an evaluation neither waits for an `apply` of the student nor answers a prompt. A
project whose state is encrypted is read with its passphrase given in *env*. Measured with OpenTofu 1.13.13 and the
provider 4.7.0 on docker-ce 29 (Kathara and Podman, 2026-12-24): `tofu init` from the mirror (the warning
`Incomplete lock file information for providers` is expected); a `docker update` shown by the next plan as
`~ restart = "no" -> "unless-stopped"` or `- memory = 80 -> null`, and an `apply` that cannot remove a memory limit
from a living container (the plan keeps proposing it); a network imported in place by an `import` block when its
`ipam_config` names the gateway (`1 to import, 0 to add`), a running container never (its import plans a
replacement); workspaces under `terraform.tfstate.d/`; a state encrypted by `pbkdf2` + `aes_gcm` through a
`fallback` to `unencrypted`, the backup of before left in clear; `moved` into a module and `removed` with
`destroy = false` (`0 to add, 0 to change, 0 to destroy, 1 to forget`); the lock of the local backend held by the
running process (`tofu force-unlock` answers `LocalState not locked`), while `show`, `validate` and `plan
-lock=false` still read. Example: `lab/sre/_DRAFT_misc/opentofu.py`.

### OpenBao helpers (from `/opt/sre/lib/bao_helpers.py`, `/opt/sre/lib/bao_probe.py` and `/opt/sre/lib/bao_app.py`)

Since version 1.45 a machine of the image `sysreseval/devops13` has OpenBao 2.7 (`bao`, the Debian package of its
release: the account `openbao`, its example `/etc/openbao/openbao.hcl`, `/opt/openbao/data`, an empty
`/opt/openbao/tls`, the unit `openbao.service`, not enabled) and the `mariadb` client. A server needs systemd: give its machine
`"privileged": True` and `"entrypoint": "/sbin/init"`. The API is served over TLS: the lab makes an authority and a
certificate per server in `Data.generate()` (`tls.generate_ca_pem()`, `tls.generate_server_cert_pem()`) and puts the
authority in the trust store of every machine that talks to a server.

```python
from bao_helpers import (address, server_config, operator_policy, trust_ca, install_probe, probe_cmd, parse_probe,
                         seal_status_cmd, parse_seal_status, unit_cmd, parse_unit, audit_probe_cmd,
                         parse_audit_probe, served_certificate_cmd, parse_served_certificate, file_modes_cmd,
                         parse_file_modes, files_holding_cmd, parse_files_holding, seconds, networks,
                         without_default, app_source)
```

| Function | Returns / does |
|----------|----------------|
| `address(host, port=API_PORT)` | `https://host:8200` |
| `server_config(name, cert_file, key_file, audit_file=AUDIT_FILE, static_seal_key_file=None)` | the text of `CONFIG_FILE` (`/etc/openbao/openbao.hcl`): integrated (raft) storage, the API over TLS on every address, a file audit device (`None`: no device), and with *static_seal_key_file* (32 random bytes, read by the account `openbao`) a seal that opens by itself at each start: the form of a server the lab gives, where no one types unseal keys |
| `operator_policy(name="operator")` | the policy of the token a student gets on a given server: everything, except sealing or stepping down the server, reading its raw storage, rotating or rekeying its keys, generating a root token, listing the token accessors, changing the audit devices, and changing this policy itself (it may read both) |
| `trust_ca(ns, m, ca_pem, step=1)` | the authority in `CA_FILE` and `update-ca-certificates`: `bao`, `curl`, `tofu` and Python then accept the certificates it signed without any option |
| `install_probe(ns, m, step=1)` | copies `bao_probe.py` to `PROBE_PATH` (mode 0700) and makes `LAB_DIR` (0700), where the lab writes the root token of the server (`ROOT_TOKEN_FILE`) |
| `probe_cmd(part, spec)` / `parse_probe(out)` | the command that asks the tool for one part (`PROBE_PARTS`: `kv`, `policies`, `database`, `approle`, `transit`, `pki`), the spec travelling base64-encoded → `Facts`: `ok`, `error`, `at(*keys, default=None)` (walks the document without ever raising), `status(*keys)` (an HTTP status, 0 without) |
| `seal_status_cmd(host)` / `parse_seal_status(out)` | `GET /v1/sys/seal-status` without a token, the certificate checked against the trust store → `SealStatus`: `rc` (the exit status of curl: 7 nothing listens, 35 no TLS, 60 an authority that is not trusted), `initialized`, `sealed`, `shares`, `threshold`, `type`, `storage_type`, `version`, and `answered`, `unsealed` |
| `unit_cmd(unit)` / `parse_unit(out)` | → `Unit`: `active`, `enabled`, `pid`, `user` (the account of the main process, read with `ps`) |
| `audit_probe_cmd(host, nonce, audit_file=AUDIT_FILE)` / `parse_audit_probe(out)` | two requests with a token that does not exist to a path made of *nonce* (refused, and audited all the same), the lines of the audit file naming that path counted before and after → how many were added, `None` when the command did not run |
| `served_certificate_cmd(host, port, name, ca_url)` / `parse_served_certificate(out)` | the certificate a TLS service presents for *name*, checked against the authority published at *ca_url* (the `ca/pem` of a PKI mount, read without a token) → `ServedCertificate`: `ca_fetched`, `verified` (the chain up to that authority and the name), `subject`, `names`, `not_before`, `not_after`, `common_name`, `lifetime_hours` |
| `file_modes_cmd(paths)` / `parse_file_modes(out)` | → `{path: (mode, owner)}` of the files that exist |
| `files_holding_cmd(directories, secrets)` / `parse_files_holding(out)` | which regular files under the directories (up to 1 MiB each, one file system) hold each value of `{key: value}` in clear → `{key: [paths]}`, `None` when the search did not end; the values travel base64-encoded |
| `seconds(value)`, `networks(values)`, `without_default(policies)` | what the API answers in several forms, made comparable: a duration (`1200`, `"20m"`, `"1h30m"`) in seconds; the networks of a `*_bound_cidrs` field (an address alone is a /32); the policies of a token without `default` |
| `app_source()`, `probe_source()` | the sources of `bao_app.py` and `bao_probe.py`, for a `file()` of a state |

**The grader's tool, `bao_probe.py`.** A student of such a lab administers the given server, so no token of the grader
may be read from a machine a student opens. The tool runs on the machine of that server, declared with
`"allow_connection": False`: it reads the root token from `ROOT_TOKEN_FILE`, talks to `https://127.0.0.1:8200` and
prints **one JSON document** per part, facts and never a verdict: `{"part": ..., "ok": true, ...}`, or
`"ok": false` with an `error` when it could not work (no token file, a sealed server). What each part reads:

| Part | Spec keys | Facts |
|------|-----------|-------|
| `kv` | `mount`, `path` | the mount (type, version), the metadata of the secret (`current_version`, `max_versions`, `custom_metadata`, each version deleted / destroyed), the current data, the status and data of version 1 |
| `policies` | `auth`, `users` (`{role: {name, password}}`), `mount`, `allowed`, `list`, `restricted`, `other`, `probe`, `probe_other`, `probe_policy` | per user: the login (status, policies, TTL), then with the user's own token the status of a read, a list, a read of the restricted path and of another team's, a write and a write for the other team, `sys/mounts`, a policy write |
| `database` | `mount`, `connection`, `role`, `host`, `database`, `table`, `admin`, `admin_password` | the connection and the role; credentials asked for (status, TTL, user name), tried with the `mariadb` client (a `SELECT`, an `INSERT` in a transaction rolled back, the grants), the lease revoked and the account tried again; the password of the sheet tried |
| `approle` | `auth`, `role`, `policy`, `mount`, `path`, `other`, `login_address` | the role (policies, TTLs, bound networks), the secret, what a token of the policy alone reads and its capabilities, and a login tried with a secret-id of the tool through *login_address* (the address of the machine on the lab network: a role bound to the application's address refuses it) |
| `transit` | `mount`, `key`, `state_key`, `policy`, `notes_mount`, `outbox` | both keys (versions, `min_decryption_version`), the ciphertext stored in the KV secret *outbox* decrypted, the capabilities of a token of the policy on seven paths, and from the audit file the policies of the tokens that were answered a data key of *state_key* |
| `pki` | `mount`, `role` | the certificate of the authority (subject, CA flag, end) read without a token, the role |

It leaves nothing behind: the tokens it gets are revoked, the database credentials are revoked in the same run (the
server drops the account), what a write that passed created is deleted, the secret-id it generates is destroyed. The
database passwords go to the client in `MYSQL_PWD`, never on a command line, and the document holds no token and no
password.

**The demo application, `bao_app.py`** (standard library alone, run by a systemd unit of the lab): an HTTP service
that needs one secret. `API_KEY` in its environment is the old way; with `BAO_ADDR`, `BAO_ROLE_ID_FILE`,
`BAO_SECRET_ID_FILE`, `BAO_SECRET_MOUNT` and `BAO_SECRET_PATH` it logs in with AppRole and reads the key
`BAO_SECRET_KEY` (`api_key`) of a KV version 2 secret, again when its token is about to end. `GET /status` answers
where the key comes from (`openbao`, `environment`, `none`) and, with OpenBao, the role and the policies of its token
or the error of its last try; `GET /proof?nonce=N` answers `HMAC-SHA256(key, N)`, so the grader checks that the
application holds the right key (`bao_app.proof_of(secret, nonce)`) without the key ever leaving. `--tls CERT KEY`
serves one page over TLS instead (a certificate issued by the PKI engine).

Measured with OpenBao 2.7.4 and MariaDB 11.8 (Kathara and Podman, 2026-12-24): the unit runs as the account
`openbao` in a lab machine; a file audit device whose directory is missing leaves the service active and the server
unusable once unsealed (`failed to setup audit table`); a restart seals a Shamir server again; a request with a
token that does not exist is audited, like a refused one (an entry `response` with an `error`), and the audit file
gives the policies of each token in clear; the login of a database account that was dropped is refused with the
error **1045 or 1698**, by a hash of its name (MariaDB answers as it would for some existing account, and root is
identified by its socket): a grader accepts both; an `INSERT` without the privilege is 1142; an AppRole login from
an address outside `secret_id_bound_cidrs` is a status 400 (`unauthorized by CIDR restrictions`), and the API
answers `token_bound_cidrs` without `/32` and the durations in seconds; a certificate of the PKI engine starts 30 s
before it was asked (`not_before_duration`), so its lifetime is the TTL plus 30 s; OpenTofu's `key_provider
"openbao"` needs `update` on `<mount>/datakey/plaintext/<key>` and `<mount>/decrypt/<key>` only, takes its token from
`BAO_TOKEN`, and writes `key_provider.openbao.<name>` in the `meta` of the encrypted state. Example:
`lab/sre/_DRAFT_misc/openbao.py`.

### Single sign-on helpers (from `/opt/sre/lib/oidc.py`, `/opt/sre/lib/oidc_probe.py` and `/opt/sre/lib/oidc_app.py`)

Since version 1.51 a machine of the image `sysreseval/web13` has LemonLDAP::NG 2.21 (an OpenID Connect and SAML
provider: its portal, its administration API and its command line `lemonldap-ng-cli`), the Apache modules
mod_auth_openidc and mod_auth_mellon, `jose` and `python3-jwcrypto`, all disabled. A provider and an Apache client need
systemd: give their machine `"privileged": True` and `"entrypoint": "/sbin/init"`. Everything is served over TLS: the
lab makes an authority and a certificate per machine in `Data.generate()` and puts the authority in the trust store of
every machine.

```python
from oidc import (generate_signing_key, jwks, sign_token, altered_token, read_token, token_signed_by, audiences,
                  parse_token_reply, Client, Person, provider_config, provider_portal_site, provider_api_site,
                  directory_ldif, sp_metadata, app_config, firefox_policies, probe_cmd, parse_probe, at,
                  oidc_directives_cmd, parse_directives)
```

| Function | Returns / does |
|----------|----------------|
| `generate_signing_key(bits=2048)` | `(private_pem, public_pem)` of an RSA key |
| `jwks({kid: public_pem})`, `jwk(public_pem, kid)` | a key set, one of its entries |
| `sign_token(claims, key, kid, alg="RS256")` | a token, always the same for the same arguments: it may stand in a command registered by `grade()`. `alg="none"` and `alg="HS256"` (*key* is then the shared secret) make the two classic forgeries |
| `altered_token(token, **claims)` | the token with some claims changed and its signature as it was |
| `read_token(token)` / `token_signed_by(token, public_pem)` / `audiences(claims)` | `(header, claims)` without any check (two empty dicts for anything else); whether it has an RS256 signature of that key; its audience as a list |
| `parse_token_reply(text)` | the JSON object of a token endpoint saved in a file, with or without the headers of `curl -i` |
| `Client(client_id, redirect_uris, secret=None, claims={}, scopes={}, code_seconds=0)` | an application registered at the provider; without a secret it is public and must use PKCE; *claims* `{claim: variable of the session}`, *scopes* `{scope: claims it gives}` |
| `provider_config(portal, domain, directory, key, kid, clients, macros, saml, service_providers, saml_attributes)` | the settings of a provider that reads its accounts in an LDAP directory, for `lemonldap-ng-cli -yes 1 merge FILE` (the command becomes `www-data` before it reads the file) |
| `provider_portal_site(host, cert, key)`, `provider_api_site(host, cert, key, names, users_file)` | the Apache sites of its portal, and of its administration API on port 8443, open with a password to the clients *names* only |
| `directory_ldif(domain, people, groups, service_dn, service_password)` | the entries of the directory: `Person(login, first_name, last_name, mail, password)`, groups, the account of the provider; load it with `slapadd` after `openldap.render_slapd_config_ldif()` |
| `sp_metadata(entity, endpoint, cert_pem)` | the SAML metadata of a site protected by mod_auth_mellon |
| `app_config({section: {setting: value}})`, `app_source()` | the configuration file and the source of the given application |
| `firefox_policies(ca_file=CA_FILE)` | the policy file (`FIREFOX_POLICIES`) with which Firefox trusts the authority of the lab |
| `probe_cmd(part, spec)` / `parse_probe(out)` / `at(document, *path, default=None)` | the command that runs the grader's browser for one part, its document, and a value of that document read without ever raising |
| `oidc_directives_cmd()` / `parse_directives(out)` | the `OIDC…` directives of the enabled configuration of Apache → `{directive in lower case: [values]}`, nothing when `apache2ctl configtest` fails |

**The grader's browser, `oidc_probe.py`** (standard library alone), runs on a hidden machine. It signs in as people of
the company do, a new `Browser` for each: redirects followed one by one, cookies kept, the login page filled once, the
pages that post themselves posted (SAML messages, the question whether the user agrees). It prints **one JSON document**
of facts, never a verdict; a step that failed is missing and its reason is under `errors`. Beside each page is the number
of **passwords** the browser had to type: a page that opens with one password was protected, a second site that opens
with none more is single sign-on.

| Part | Spec keys | Facts |
|------|-----------|-------|
| `provider` | `portal`, `member`, `other`, `demo`, `app`, `client_id`, `elsewhere` | who signs in at the portal, the issuer and the keys it publishes, the sign-in of two people at an application, whether a code is sent to an address that is not registered |
| `site` | `base`, `page`, `group_page`, `public`, `member`, `other`, `headers`, `forged` | what each page of an Apache site answers to each person and what it knows of them (lines `login: …`, `name: …`, `mail: …`), and the page asked again with forged headers |
| `sites` | `sites`, `page`, `logout`, `portal`, `member` | two sites opened with one sign-in, the sign-out of the first, then both sites and the portal asked again by the same browser |
| `apps` | `apps` (`{name: {base, tokens}}`), `member`, `other` | the sign-in at each application, the status of each token handed to `/api/me`, whether a browser is signed in by a code another one obtained |
| `saml` | `base`, `page`, `group_page`, `portal`, `member`, `other` | the pages of a SAML site, and the page opened after a sign-in at the portal |

**The given application, `oidc_app.py`** (standard library and `python3-jwcrypto`): a small web application whose users
sign in at a provider, configured by an INI file (its docstring lists the settings). `/me` answers who is signed in,
`/api/me` the same for a program that sends an ID token. The user reads a short message, the reason of a failure goes to
the journal. Its settings `check_…` switch one protection off each: a troubleshooting question can give points for the
service, and one more for the protections still there.

Measured with LemonLDAP::NG 2.21.2, mod_auth_openidc 2.4.17 and mod_auth_mellon 0.19.1 (Kathara, Podman and kathara-kvm,
2026-12-27): a client registered by the command line has no signature algorithm, and the token endpoint answers
`server_error` until `oidcRPMetaDataOptionsIDTokenSignAlg` is set; the claims ignore the scopes unless
`oidcServiceIgnoreScopeForClaims` is 0; a wrong PKCE verifier uses the code up; two portals of one domain need two names
of cookie (`cookieName`); a portal reads a new configuration a second or two after it was written: a state that ends
with one restarts Apache; mod_auth_openidc answers 401 to a user whose claim is refused (403 with
`AuthzSendForbiddenOnFailure on`), mod_auth_mellon 403; without `MellonUser` the login is a random identifier; Debian's
Firefox reads `/etc/firefox/policies`, not `/etc/firefox-esr/policies`; a provider uses 170 MiB, an Apache client 60 to
190. Example: `lab/sre/_DRAFT_misc/sso.py`.

### NTP and chrony helpers (from `/opt/sre/lib/ntp.py` and `/opt/sre/lib/ntp_probe.py`)

```python
from ntp import (get_chrony_snapshot, parse_snapshot, snapshot_cmd, ntp_probe_check, query_spec, burst_spec,
                 chrony_spec, answered, start_fake_servers, persona, install_ntp_probe, base_chrony_conf,
                 daemon_defaults, refid_of, key_line, DRIFT_FILE, DRIFT_SEED)
```

| Function | Returns |
|----------|---------|
| `get_chrony_snapshot(grade, m, config=True)` / `parse_snapshot(text)` | one command (`snapshot_cmd()`): `pidof chronyd`, `chronyc -c -n tracking`, `sources`, `authdata` and `chronyd -p` (the configuration with its included files) → `ChronySnapshot`: `running`, `tracking` (`refid` hex, `address`, `stratum`, `leap`, `synced`), `sources` (`mode`, `state` among `* + - x ~ ?`, `address`, `stratum`, `reach` decoded from octal, `offset` of the local clock relative to the source), `authdata` (`mode` `NTS` / `SK` / `-`, `keyid`, `cookies`), `config` (`[[directive, args...]]`); `synced_to(address)`, `source(address)`, `selected()`, `auth(address)`, `directives(name)` |
| `ntp_probe_check(grade, m, [specs])` | the probes run concurrently by `ntp_probe.py check` on a machine (installed by `install_ntp_probe`): `query_spec(id, server, source=)` → the fields of the answer (`answered`, `leap`, `stratum`, `refid`, `precision`, `root_delay`, `root_dispersion`, `offset`, `delay`), `burst_spec(id, server, source=, count=30)` → `{sent, answered}`, `chrony_spec(id, directives)` → `chronyd -Q` with these directives as its whole configuration (a key file, `nts`, `ntstrustedcerts`...): `{synced, offset, output}`; `answered(result, synchronised=None)` |
| `start_fake_servers(net_scheme, m, [persona(address, offset=, stratum=, refid=, leap=, precision=, root_delay=, root_dispersion=)])` | a stdlib NTP server (`ntp_probe.py serve`) answering on each address with its own personality: the way to give a lab a falseticker or an unsynchronised server, since every container shares the clock of the host |
| `base_chrony_conf()`, `daemon_defaults(opts)`, `DRIFT_FILE` / `DRIFT_SEED` | Debian's `chrony.conf` without its `pool` line, `/etc/default/chrony` with `-x -l /var/log/chrony/chronyd.log`, a drift file saying 0 ppm ± 1 ppm |

The machines that run chrony take the image `sysreseval/netdev13` (`images/netdev13/Dockerfile`, base13 + FRR, chrony 4.6...) with `'weight': 1` (no FRR runs), and must never be privileged: the clock of a container is the clock of the host (Linux has no time namespace for `CLOCK_REALTIME`), a non-privileged Kathara machine lacks `CAP_SYS_TIME` (chronyd without `-x` stops on `adjtimex(0x8001) failed : Operation not permitted`), a privileged one would let a chronyd steer the host's clock. With `-x`, chronyd measures, selects (a falseticker is marked `x`, an unsynchronised server `?`), serves (LI = 3 while unsynchronised, `local stratum` answers at once), authenticates with symmetric keys (`SK`) and NTS (the server key must be readable by `_chrony`, otherwise the TLS handshake of the client fails) exactly as on a real host. Verified on Debian 13 (s17, 2026-11-23): Debian's unit runs chronyd as `User=_chrony` under a sandbox the systemctl stand-in of base13 cannot start, and its init script could not stop a daemon of another user (`--exec` reads `/proc/<pid>/exe`, unreadable without `CAP_SYS_PTRACE`): the image replaces the unit and stops by `--name`; a chronyd starting without a drift file knows its frequency to ±1000000 ppm and, once synchronised, announces a root dispersion growing by one second per second for about a minute, during which its clients and `chronyd -Q` reject it (the image and the lab seed the drift file); `chronyd -Q` works beside a running chronyd and several run in parallel with their own `pidfile`; `ratelimit interval 1 burst 4` answered 12 of 30 requests sent every 50 ms; `tcpdump -v` decodes NTP (a chrony client puts a random transmit timestamp). Example: `lab/sre/_DRAFT_misc/ntp.py`.

### Process journal helpers (from `/opt/sre/lib/proc_journal.py`)

For a lab that grades a sequence of actions undone later (a terminal killed, a program started again, a shell
killed and its job left to PID 1): what an evaluation sees at its own time is not enough, so two recorders run in
the machine and the grader reads their history.

```python
from proc_journal import (install, start_cmd, get_timeline, Timeline, STARTING, same_terminal, is_kill, is_tree,
                          finds, shows_tty, counts_own, is_exactly, runs, written_to, normalize_text,
                          session_files, session_prepare_cmd, session_cmd)
```

| Function | Returns / does |
|----------|----------------|
| `install(ns, machine, user, step=1)` | in a state (`initial`): the journal program (`/usr/local/sbin/sre-proc-journal`, stdlib Python) and the hook (`/etc/sre-proc-hook.bash`, sourced by `/etc/bash.bashrc`), the directory `/var/lib/sre-proc` with the command log owned by *user*; on *step* + 1 the journal started as root by `start_cmd(user)` (`setsid -f`, output to `/dev/null`; one instance per file, a second start is a no-op) |
| the journal | every 0.2 s the processes of *user* in `/proc`, as JSON lines in `journal.jsonl`: `new` once seen by two scans (pid, start time from the kernel, ppid, pgid, sid, `pts/N`, `fg` = in the foreground group of its terminal, stopped, comm, argv), `chg` when ppid, terminal, argv or the stopped state change, `end` (a zombie counts as gone) |
| the command log | a `PROMPT_COMMAND` function of the interactive shells of the accounts of uid ≥ 1000 that may write the log: one line per command typed, written at the next prompt (`EPOCHREALTIME`, `$$`, `$PPID`, the terminal, `$?`, the text); `HISTCONTROL` / `HISTIGNORE` emptied at each prompt and `HISTFILE` emptied, so that a repeated command or one starting with a space is logged and the first prompt logs nothing |
| `get_timeline(grade, machine)` / `Timeline.from_output(text)` | one test (`journal_cmd()`), its output in the archive: `procs` (`Proc`: `program`, `alive_at(t)`, `ppid_at(t)`, `tty_at(t)`, `option('-name')`, `stops()`), `commands` (`Command`: `t`, `shell`, `tty`, `status`, `text`); `xterms(name)` (`-name`, else `-T` / `-title`), `shells_of(xterm)`, `owner_of_tty(tty, t)` (the pseudo-terminal numbers are reused: time-aware), `terminal_at(tty, t)` / `terminal_of(proc)` / `command_terminal(cmd)` (an xterm, `STARTING` for another terminal, `None` without one), `started_by_shell_of(proc, terminal)`, `commands_in([terminals])`, `parent(proc)`, `died_near(proc, t)` (an end within 3 s around the prompt of a command) |
| `is_kill`, `is_tree`, `finds(text, name)`, `shows_tty(text, *names)`, `counts_own(text, user)`, `is_exactly(text, *words)`, `runs(text, *programs)`, `written_to(text)` | families of commands read from a command line (`shlex` words, simple commands split at `|`, `;`, `&&`, `&`; a small parser of the ps options, BSD letters included): kill / pkill / killall / xkill; pstree or ps with `--forest`, `f`, `-H`; a command showing the PID of a program; a ps showing the TTY column; a count of the user's processes; the pseudo-terminals written to (`> /dev/pts/N`, `tee`, `write user pts/N`) |
| `session_files(name, {terminal: script})`, `session_prepare_cmd(name, user)`, `session_cmd(name, user, timeout)` | the solution states: real interactive shells of *user* (the session's own one in a pseudo-terminal started by `runuser`, as Connect does; xterms started from it with `-e bash --rcfile <dir>/<key>.rc -i`), each rcfile starting with `SESSION_PRELUDE`: `__sre_type 'cmd'` (history, run by the shell with job control, logged by the hook), `__sre_wait`, `__sre_mark` / `__sre_await` (marker files), `__sre_ctrl_z SECONDS` (SIGTSTP to the foreground group of the terminal), `__sre_fail`; `session_cmd` waits for the marker `done` |

The forms of such a lab only ask questions with fixed answers: the cheat answers are computed by `grade()` before
any test runs, so a live value (a PID, a `pts/N`) cannot be one; a live value is graded from the timeline. The
solution states start X programs and need the display of the project. Example: the processes and terminals lab, `lab/_DRAFT_IUT/processes-terminals` (private).

### nmap helpers (from `/opt/sre/lib/nmap_scan.py` and `/opt/sre/lib/asset_service.py`)

```python
from nmap_scan import (nmap_cmd, run_nmap, read_xml_file, xml_file_cmd, parse_nmap_xml, host_of, hosts_up,
                       is_host_discovery, scanned_ports, covers_ports, port_info, port_state, open_ports,
                       script_of, host_script, ssh_algorithms, weak_ssh_algorithms, ssh_auth_methods,
                       tls_versions, tls_least_strength, http_server_header)
```

nmap is in every Debian 13 image. The grader scans with nmap itself and reads its XML output (`-oX -`); the same
parser reads the XML files the students save with `-oX` / `-oA`.

| Function | Returns |
|----------|---------|
| `nmap_cmd(targets, ports=None, udp=False, scripts=(), script_args=None, extra='', timing=4, retries=1, host_timeout='90s', discovery=False)` | an nmap command line: `-n -Pn` (unless `discovery=True`), `-sU` for UDP, explicit ports, `--script` / `--script-args`, XML on standard output, standard error discarded. Several of them run concurrently in one test with `tcp.parallel_cmd()` (read back with `tc.section_text()`) |
| `run_nmap(grade, m, targets, ports, step=, timeout=, **kw)` / `read_xml_file(grade, m, path)` + `xml_file_cmd(path)` | the scan run on a machine, or a student's file (`head -c`, a size cap), parsed |
| `parse_nmap_xml(text)` | `None` for an empty, oversized or non-nmap text, or one declaring entities (a student's file is parsed as root); a document cut by an interrupted scan is read up to its last complete host. Otherwise `{'args', 'start', 'end', 'version', 'finished', 'scaninfo': [{type, protocol, numservices, services}], 'hosts': {address: {'status', 'reason', 'hostnames', 'ports': {(proto, port): {'state', 'reason', 'service', 'scripts'}}, 'extraports', 'scripts'}}}`; a script is `{'id', 'output', 'data'}`, `data` its `<elem>` / `<table>` tree (dict for keyed children, list otherwise) |
| `hosts_up(run)`, `is_host_discovery(run)` | the addresses up; a discovery alone (`-sn`: no `<scaninfo>`, no port) |
| `scanned_ports(run, proto)` / `covers_ports(run, ports, proto)` | the ports the scan covered (`-p-` = 1-65535) |
| `port_state(run, address, port, proto='tcp')` | the state of a listed port, else the `extraports` state of a covered port, else `None`; `open_ports`, `port_info` (its `service`: `product`, `version`, `method` = `probed` after `-sV`) |
| `script_of(run, address, port, id, proto)` / `host_script(run, address, id)` | one script result |
| `ssh_algorithms(script)` + `weak_ssh_algorithms(algos)` | `ssh2-enum-algos` by category; the weak ones: SHA-1 key exchanges, CBC / 3DES / RC4 / Blowfish / CAST ciphers, SHA-1 / MD5 / RIPEMD MACs, `ssh-rsa` / DSA host keys |
| `ssh_auth_methods(script)` | `ssh-auth-methods` (`--script-args ssh.user=...`): `['publickey', 'password', ...]` |
| `tls_versions(script)` / `tls_least_strength(script)` | `ssl-enum-ciphers`: `['TLSv1.2', 'TLSv1.3']`, the `least strength` grade (`A` ... `F`) |
| `http_server_header(script)` | `http-server-header`: the `Server` value |

`lib/asset_service.py` is a stdlib TCP line service (greeting `SRE-ASSET 1.2 ready`, `INVENTORY` →
`asset=…;serial=…;owner=…`, `HELP`, `QUIT`), detached by itself, with `--lifetime` (a grader starts a fresh
instance with a new serial at every evaluation and runs the students' NSE script against it).

The image `sysreseval/scan13` (`images/scan13/Dockerfile`, init13 + vsftpd, openbsd-inetd + inetutils-telnetd,
snmpd + snmp, redis-server + redis-tools, tftpd-hpa, ndiff, xsltproc; nothing starts by itself) holds the legacy
services a scan finds and a hardening closes. Verified on Debian 13 (nmap 7.95, s17, 2026-11-23): Kathara sets
`net.ipv4.icmp_ratelimit = 0` in its containers, so a UDP scan of 100 ports takes about a second in a lab (about
100 s against an ordinary Linux host); a TFTP server answers from another port, so nmap reports a running
tftpd `open|filtered` (and `closed` once stopped); nmap's SNMP probe is an SNMPv3 discovery, so UDP 161 is
`open` whatever the communities; `rsync-list-modules` fails against rsync 3.4 ("your client omitted the digest
name list", printed with `-d` only); `snmp-brute` stores the community it finds and `snmp-sysdescr` of the same
run uses it (`--script-args creds.snmp=:COMMUNITY` otherwise; the old `snmpcommunity` argument is ignored);
`ssl-enum-ciphers` against nginx 1.30 / OpenSSL 3.5 with `ALL:@SECLEVEL=0` lists TLS 1.0 to 1.3 and anonymous ECDH
suites (`least strength: F`); OpenSSH 10.0 still accepts `diffie-hellman-group1-sha1` / `group14-sha1`,
`aes128-cbc`, `3des-cbc`, `hmac-md5` and `ssh-rsa` when added with `+`, and keeps `hmac-sha1` in its default
MACs; vsftpd needs `seccomp_sandbox=NO`, `isolate=NO`, `isolate_network=NO` in an unprivileged container; Debian's
inetutils-telnetd leaves its `inetd.conf` line disabled (`#<off>#`, through `tcpd`, not installed) and `-sV`
names the service `telnet` without a product (the probes take about 45 s). Example:
`lab/sre/_DRAFT_misc/scan-hardening.py`.

### Host security helpers (from `/opt/sre/lib/audit_rules.py`, `host_security.py` and `host_security_app.py`)

Helpers of the host security lab (`lab/sre/_DRAFT_misc/host-security.py`: the audit rules of a host and the log they give; an AppArmor profile for a web service with flaws; a reference of AIDE kept on another machine; the findings of Lynis; the evidence of an intrusion; a profile that refuses too much). The audit of the system calls and AppArmor belong to the kernel: the machines are guests of `uml.py`, started with `kernel=hs.APPARMOR` (`security=apparmor`, without which that kernel uses SELinux) and `user="admin"`, so that a terminal is the session of a person: its *login uid* is 1000, where the commands of the lab and of the grader have 0.

```python
import audit_rules, host_security as hs, uml
from audit_rules import Event, parse_rules
from sysadmin import marked_cmd, parse_marked

uml.start_guest(self, "audit", disks={}, nets=["eth0"], user="admin", kernel=hs.APPARMOR)

found = parse_marked(self.test("audit", uml.guest_cmd(marked_cmd(audit_rules.rules_cmds())), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
rules = parse_rules(found.get("loaded", ("", None))[0])
rules.keys(Event("openat", "/etc/app.conf", "w", auid=1003, uid=0))        # the keys under which this event is recorded: ("conf",)
```

- **Audit rules, graded by what they record**: `parse_rules(text, ids, merged=False)` reads the lines of `auditctl`, of a file of `rules.d` or of `auditctl -l`, and gives a `RuleSet`: `keys(event)` and `records(event)` say what the kernel would do with an `Event` (first rule that matches, `never` included), `enabled` is the value of `-e`. A question lists events that must be recorded and others that must not, and any way of writing the rules is right. `merged=True` is for the files of `rules.d` one after another: `augenrules` puts `-D` first wherever it is. `rules_cmds()` are the commands that read the rules in the kernel, those of the files, `auditd.conf` and its values in effect; `parse_status()`, `parse_auditd_conf()` read them.
- **An audit log written by the lab**: `AuditLog(uids, rnd)` with `login()`, `failed_login()`, `run()`, `sudo()`, `logout()`, then `text()`: a log that `ausearch -if` and `aureport -if` read, with the identities, the sessions and the numbers of a real one.
- **A given service and its profile**: `Service(name, port, helper, tools, notes)` and `install_service()` install a small web service whose three flaws read, write and run what they should not. `render_profile(service, faults, …)` is a profile that allows its work and nothing else, or one with the faults of `FAULTS`; `confine()` puts a profile in place for good.
- **What the profile really does**: `service_cmds()` and `read_service()` use the service and its flaws at each evaluation: `works` (the functions that answer), `open` (the flaws that still give something), `confined`, `lasting` (loaded at each boot, in enforce mode). A profile is never compared with another text.
- **AIDE and Lynis**: `aide_db_cmd()`, `parse_aide_db()`, `watched()` and `aide_hash()` read a reference; `render_aide_report()` writes the report of a check; `parse_skipped_tests()`, `parse_module_installs()`, `parse_words()` read the settings themselves. Lynis takes two to three minutes: an evaluation never runs it.

Facts worth knowing (Debian 13, measured): `audit-rules.service` loads the rules at boot and must be enabled as well as `auditd`; after `-e 2` only a reboot changes the rules; `auditctl -l` prints `-1` for `unset`. `ausearch -m AVC` does not find the messages of AppArmor, which are in the same log (`grep apparmor=`), and what an explicit `deny` refuses is not logged at all. A shell script with a profile of its own must be allowed to **read** its interpreter (`/usr/bin/dash rix,`), else it ends with *Segmentation fault*. `UMASK 027` in `/etc/login.defs` gives 007 to an account whose group has its name (`pam_umask`, option `nousergroups`). `sudo journalctl` in a terminal waits in `less` (`--no-pager`). Do not harden the sshd of a guest: the lab and the grader come in through it. Example: `lab/sre/_DRAFT_misc/host-security.py`.

### Denial-of-service helpers (from `/opt/sre/lib/dos.py`)

```python
from dos import (install_tcp_service, install_tcp_sink, set_backlog_and_syncookies, install_web_target,
                 install_open_resolver, install_slowloris, synproxy_ruleset, conn_limit_ruleset,
                 icmp_limit_ruleset, nginx_hardening, resolver_hardening_options, nft_load_cmd,
                 syn_flood_probe_cmd, slowloris_probe_cmd, conn_limit_probe_cmd, reachable_cmd, parse_served,
                 served, parse_conn_limit, icmp_flood_cmd, parse_ping_replies, dns_amplification_cmd,
                 parse_dig_size, dns_flood_cmd, parse_dns_flood, dns_recursion_cmd, ruleset_has,
                 nginx_directive_present, resolver_recursion_open, route_is_blackhole)
```

Helpers of the denial-of-service lab, where the student mounts a **capped** attack and then configures the
mitigation. Every flood sends a bounded number of packets at a fixed interval (`hping3 -i uN`, `ping -i`), well
under what a VDE link carries, so nothing leaves the lab. The grading is behavioural: a hidden machine launches the
capped attack and, from a second source, tries a legitimate use of the service; an element scores when the defence
is configured on the real target (read with the functions below, which wrap `firewall` / `quic` / `dns`) **and**
the legitimate client is still served.

| Function | Use |
|----------|-----|
| `install_tcp_service(ns, m, port=80)` / `install_tcp_sink(ns, m, port=80)` | an HTTP echo server (`server_echo_helpers`), or a listener that accepts and never closes (connections persist in conntrack for the per-source limit) |
| `set_backlog_and_syncookies(ns, m, syncookies, backlog=64)` | the `initial` sysctls of a SYN-flood target (cookies off, a small backlog) |
| `install_web_target(ns, m, worker_connections=64)` / `install_open_resolver(ns, m, zone, big_label, txt_chunks)` / `install_slowloris(ns, m)` | nginx with few worker connections (the slowloris target); bind9, open and authoritative for a zone with one large `TXT` record (the amplification target); the slowloris client copied onto the probe |
| `synproxy_ruleset(port)`, `conn_limit_ruleset(port, limit)`, `icmp_limit_ruleset(rate)` | the reference nftables rulesets of the solutions; load one with `nft_load_cmd(ruleset)` (`printf \| nft -f -`, no file left); `synproxy` also needs `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` and `net.netfilter.nf_conntrack_tcp_loose=0` |
| `nginx_hardening(limit, timeout)` / `resolver_hardening_options(zone)` | the nginx `http` directives (timeouts + `limit_conn`) and the hardened `named.conf.options` (`recursion no`, `rate-limit`) of the solutions |
| `syn_flood_probe_cmd(target, port, seconds, interval_us, http=False)` → `parse_served` / `served` | a capped SYN flood (`hping3 -S --rand-source`) with legitimate connects run during it (`http=True`: whole HTTP requests, for a target behind `synproxy`, where a handshake alone proves nothing); `served(out, need=2)` is true when the service survived |
| `conn_limit_probe_cmd(target, port, hold, attack_source, legit_source)` → `parse_conn_limit` | hold many connections from one source, then one more from it and one from another; `{'same', 'other'}` says which succeeded |
| `slowloris_probe_cmd(target, port, connections, seconds, attack_source, legit_source)` → `parse_served` | a bounded slowloris with a legitimate `GET` from another source |
| `dns_amplification_cmd(resolver, name)` → `parse_dig_size`; `dns_flood_cmd(resolver, name, count)` → `parse_dns_flood`; `dns_recursion_cmd(resolver, name)` → `dns.parse_dig` | the response size (`;; MSG SIZE rcvd:`), how many of a query flood are answered (RRL), and whether recursion is still open (`REFUSED` once closed) |
| `reachable_cmd(target, port)` → `parse_served(out, 'VICTIM', 1)`; `icmp_flood_cmd(target, count)` → `parse_ping_replies` | one connect test (the blackhole check) and a capped ping flood with its replies counted |
| `ruleset_has(grade, m, *needles)`, `nginx_directive_present(grade, m, name, max_seconds=None)`, `resolver_recursion_open(grade, m)`, `route_is_blackhole(grade, m, target)` | read the live configuration of a target |

Everything runs on the default image `sysreseval/base13` (it ships `hping3`, `nginx`, `bind9`, `nftables` +
`conntrack`). Example: `lab/sre/_DRAFT_misc/dos.py`.

### SDN helpers (from `/opt/sre/lib/sdn.py`)

```python
from sdn import (ovs_start_cmd, ovs_bridge_cmd, osken_start_cmd, rest_cmd, get_ovs_state, parse_ovs_state,
                 get_flows, parse_flows, table_miss, get_trace, trace_flow, parse_trace, get_meters, parse_meters,
                 parse_ofctl_show, normalize_dpid, normalize_decimal_dpid)
# Open vSwitch without controller (VLANs, bonds, tunnels, conntrack, mirrors, QoS)
from sdn import (ovs_bond_cmd, ovs_tunnel_cmd, ovs_internal_port_cmd, ovs_mirror_cmd, ovs_policing_cmd,
                 ovs_qos_cmd, OVS_TABLES_FULL, get_bond_show, parse_bond_show, get_lacp_show, parse_lacp_show,
                 get_conntrack, parse_conntrack, capture_start_cmd, capture_read_cmd, count_icmp_echo)
# groups, pipelines, TLS (the SDN 2 lab)
from sdn import get_groups, parse_groups, groups_cmd, get_ssl, parse_get_ssl
```

The switches and controllers run the image `sysreseval/netdev13` (`images/netdev13/Dockerfile`, base13 + FRR, Open
vSwitch 3.5, OS-Ken 3.0...) with `'weight': 1` (no FRR runs). OS-Ken 3 (the OpenStack fork of Ryu packaged by Debian) no longer ships Ryu's sample applications:
the image adds `os_ken.app.simple_switch_13` (a reactive learning switch) and `os_ken.app.ofctl_rest` (Ryu's REST
API: `/stats/switches`, `/stats/flow/<dpid>`, `/stats/flowentry/add`, `/stats/meterentry/add`... plus
`/stats/errors/<dpid>`, the last OpenFlow ERROR messages of a switch), written again on `os_ken.lib.ofctl_v1_3`.

| Function | Returns |
|----------|---------|
| `ovs_start_cmd()` | starts `ovsdb-server` and `ovs-vswitchd` (`ovs-ctl`) after `ovs-dpctl show`, whose request for the datapath's generic netlink family makes the kernel load the module `openvswitch` (a container cannot load it), then waits for `ovs-vsctl` |
| `ovs_bridge_cmd(br, [(iface, ofport or None)], protocols=, fail_mode=, dpid=, controller=, tags=)` | one `ovs-vsctl` transaction: the bridge and its settings first (a secure bridge never switches by itself), then the ports with `ofport_request` and access tags |
| `osken_start_cmd([apps], env=)` / `rest_cmd(controller, 'flowentry/add', body)` | `osken-manager` in the background, waiting for the OpenFlow port; a `curl` call of the REST API (POST with a JSON body, GET without) |
| `get_ovs_state(grade, m)` / `parse_ovs_state(text)` | `ovs-vsctl --format=json list Bridge / Port / Interface / Controller` → `OvsState` (`running`, `bridges`, `interfaces`; `bridge()`, `bridge_of(iface)`, `port_of(iface)`, `ofport(iface)`); `OvsBridge` (`datapath_id`, `dpid`, `fail_mode`, `protocols`, `ports` with `tag` / `trunks`, `controllers` with `target` / `is_connected`) |
| `get_flows(grade, m, br)` / `parse_flows(text)` | `ovs-ofctl -O OpenFlow13 --no-names dump-flows` → `Flow` (`table`, `priority` 32768 when absent, `cookie`, `match` as printed, `fields()` with OpenFlow 1.3 names, `actions`, `outputs()`, `meter_ids()`, `n_packets`, timeouts, `is_table_miss`); `table_miss(flows)` |
| `get_trace(grade, m, br, trace_flow(in_port=, proto=, eth_src=, eth_dst=, ip_src=, ip_dst=, dport=))` | `ovs-appctl ofproto/trace` → `Trace` (`dropped`, `forwarded`, the last `Datapath actions:`): what a switch does of a packet, whatever the hosts filter |
| `get_meters(grade, m, br)` / `parse_meters(text)`, `parse_ofctl_show(text)` | `dump-meters` → `{id: Meter(flags, bands)}`; `show` → `{'dpid', 'ports': {name: number}}` |
| `normalize_dpid(answer)` / `normalize_decimal_dpid(answer)` | a datapath ID typed in hexadecimal (`00000000000000a1`, `0xa1`, with colons) / in decimal (the form of the REST API) |
| `ovs_bond_cmd(br, bond, ifaces, bond_mode=, lacp=, lacp_time=, other_config=)`, `ovs_tunnel_cmd(br, port, 'vxlan', remote_ip, key, tag=)`, `ovs_internal_port_cmd(br, port, tag=)` | one `ovs-vsctl` transaction each (`--may-exist`: a state can be applied again) |
| `ovs_mirror_cmd(br, name, [ports], output_port)`, `ovs_policing_cmd(iface, kbps, burst_kb)`, `ovs_qos_cmd(port, max_bps, {queue: max_bps})` | a mirror replacing the mirrors of the bridge; `ingress_policing_rate` / `burst` (kbit/s, kbit); a `linux-htb` QoS and its queues (bit/s) |
| `get_ovs_state(grade, m, tables=OVS_TABLES_FULL)` | the four tables plus Mirror, QoS and Queue: `OvsBridge.mirrors` (`OvsMirror`: `select_src_ports` / `select_dst_ports` / `output_port` as port names, `select_all`), `OvsPort.qos` (`OvsQos`: `type`, `other_config`, `queues` → `OvsQueue.other_config`); in any case `OvsPort.bond_mode` / `lacp` / `other_config`, `OvsInterface.options` (`remote_ip`, `key`) / `ingress_policing_rate` / `burst` / `mtu` / `status`, `OvsState.ports_of_type('vxlan')`. The default tables keep the command of the SDN lab unchanged |
| `get_bond_show(grade, m)` / `get_lacp_show(grade, m)` | `ovs-appctl bond/show` → `{bond: BondStatus(bond_mode, lacp_status, members, enabled_members())}`; `lacp/show` → `{bond: LacpStatus(status, negotiated, sys_id, lacp_time, members: LacpMember(states, aggregated, partner_sys_id...))}` |
| `get_conntrack(grade, m)` / `parse_conntrack(text)` | `ovs-appctl dpctl/dump-conntrack` → `ConnEntry(proto, orig, reply, state, zone)`, `matches(src=, dst=, dport=, sport=)` |
| `trace_flow(..., sport=, tcp_flags=0x012)`, `get_trace(..., ct_next=['trk,new'])` | the exact TCP flags of a traced segment; the state the connection tracking gives the packet after each `ct()` (`--ct-next`): the last `Datapath actions:` line is still the verdict |
| `capture_start_cmd(name, iface, bpf)` / `capture_read_cmd(name, bpf)`, `count_icmp_echo(text, a, b)` | a background `tcpdump -U -w` started in one step of the evaluation and read in a later one (the steps run one after the other, the machines of a step at the same time) |
| `get_groups(grade, m, br)` / `parse_groups(text)` | `ovs-ofctl -O OpenFlow13 --no-names dump-groups` → `{group_id: Group(type, buckets)}`, `type` `all` / `select` / `indirect` / `fast_failover` (OVS prints `ff`), `Bucket(actions, watch_port, weight, bucket_id)` with `outputs()` |
| `Flow.goto_tables()` / `Flow.groups()`, `Trace.outputs()` / `Trace.buckets()` | the targets of `goto_table:N` / `group:N`; the OpenFlow ports of the `output:N` a trace went through (its `Datapath actions:` line names datapath ports) and the buckets it chose (`-> using bucket N`) |
| `get_ssl(grade, m)` / `parse_get_ssl(text)` | `ovs-vsctl get-ssl` → `SslConfig(private_key, certificate, ca_cert, bootstrap)`, `configured` when the three files are set |

Verified on Debian 13 (s17, 2026-11-24): the kernel datapath works in a non-privileged Kathara container (caps
`NET_ADMIN`, `SYS_ADMIN`...) and on its VDE interfaces, one `ovs-system` datapath per network namespace; `ovs-ctl`
only warns (`nice: cannot set niceness`); OVS meters are enforced by the kernel datapath (`meter(0)` in `ovs-dpctl
dump-flows`) and a meter without `burst_size` gets a bucket of one second of traffic: a 3 s UDP test at 1.27 times
the rate loses nothing, so measure with three times the rate (≤ 1.33 times the rate received in 3 s);
`ofproto/trace` refuses `tp_src` / `tp_dst` after `udp` (`prerequisites not met`) while `add-flow` takes them:
`udp_dst` / `tcp_dst` work in both; a flow refused by the switch (`ipv4_dst` without `eth_type`) makes the REST call
succeed and comes back as an ERROR (`OFPBMC_BAD_PREREQ`); `osken-manager` also listens on 6633. Example:
`lab/sre/_DRAFT_misc/sdn1.py`.

Verified for Open vSwitch without controller (s17, 2026-11-25, `netdev13:1.36`): a tunnel port takes a `tag`
like any port (VLAN local ↔ VNI without any flow), the kernel loads `vxlan` and `geneve` by itself (OVS creates
`vxlan_sys_4789` / `genev_sys_6081` in the container); an oversized frame sent into a VXLAN tunnel gets back an ICMP
*fragmentation needed* (PMTU 1450 cached by the host, flushed by `vxlan.df_ping_cmd`), and only the side whose
underlay MTU is too small fails: a DF ping tests the egress of the sender's hypervisor (the replies carry no DF);
`ct()` works in a container network namespace, `dpctl/dump-conntrack` shows its entries (a TCP connection stays two
minutes in TIME_WAIT: grade the connection of the evaluation's own request, by its source port),
`ofproto/trace ... --ct-next trk,new` simulates the state and refuses `tcp_flags=+syn+ack` (exact flags only);
LACP between two OVS bonds negotiates over VDE links, and a `lacp=active` bond without partner keeps its members
disabled (two unbonded links facing it make no loop); `ingress_policing_rate` (a `tc` police filter) and a
`linux-htb` queue limit a 3 s UDP iperf3 to 1.01 and 0.97 times their rates; with `tag` and `trunks` and no
`vlan_mode` the port is an access port (`ignoring trunks in favor of implicit vlan` in the log). Example:
`lab/sre/_DRAFT_misc/openvswitch.py`.

Verified for groups, remote management and controller applications (s13, 2026-11-28, `netdev13:1.36`):
`ovs-vsctl --db=tcp:<switch>:6640` from a machine running no Open vSwitch daemon creates a bridge, its ports
(`ofport_request`) and a passive controller `ptcp:P` in one transaction once the switch has `set-manager
ptcp:6640:<address>`, and `ovs-ofctl -O OpenFlow13 ... tcp:<switch>:P` then programs the bridge (a passive
controller row stays `is_connected: false` without a client); a `select` group spreads separate connections by
a symmetric L4 hash (`hash(sym_l4(0)),recirc` in the datapath: 12 connections to a virtual IP rewritten by two
buckets went 7 / 5) and keeps a connection on its bucket; a `fast_failover` group switches over as soon as `ip
link set ethX down` runs in the switch's container (`config: PORT_DOWN`, `state: LINK_DOWN`, no ping lost), and
`ofproto/trace` names the bucket (`-> bucket 0: not live due to port 31`, `-> using bucket 1`); `osken-manager`
loads an application from a file path (`osken-manager /root/apps/app.py`); OS-Ken 3.0.1 builds its TLS server
with `ssl.SSLContext` (works on Python 3.13), `--ctl-privkey` / `--ctl-cert` turn both its ports (6653, 6633) into
TLS and `--ca-certs` makes it require the switch's certificate; certificates made by `ovs-pki` or by `lib/tls.py`
(`generate_server_cert_pem` for the controller, `generate_client_cert_pem` for the switch) connect a switch
configured by `ovs-vsctl set-ssl` + `ssl:` target. An `ingress_policing_rate` of 2 Mbit/s on two links between two
switches keeps a loop of FLOOD entries small (one looping ARP: about 3000 packets per second per port). The
commands of one machine at one step run one after the other: `server_echo_helpers.get_http_echo_burst()` sends
*count* requests at once (one command), where *count* `get_http_echo()` would wait for each timeout in turn.
Examples: `lab/sre/_DRAFT_misc/sdn1.py`, `lab/sre/_DRAFT_misc/sdn2.py`.

### SD-WAN helpers (from `/opt/sre/lib/sdwan.py` and `/opt/sre/lib/sdwan_agent.py`)

```python
from sdwan import (counter_ruleset, get_counters, parse_counters, tunnel_delta, carried_by, probe_cmd,
                   install_agent, get_agent_status, parse_agent_status, brownout_cmd, restore_cmd, policy_json)
```

Which transport carried which application? A hub that terminates the tunnels of the branches sees their
**decrypted** inner packets: `counter_ruleset({host: address}, ef_port)` is an nftables table of its own (`inet
sre_count`, hook prerouting priority raw) with one counting rule per (branch host, tunnel `wg-mpls` / `wg-inet`,
probe) whose comment is `host|tunnel|app`. The grader reads the counters (`get_counters`, one `host|tunnel|app
packets` line each through jq), has the branch hosts send a burst (`probe_cmd(app, dst)`: hping3, 20 packets 10 ms
apart; `sip` UDP 5060, `ef` UDP with `-o b8`, `udp` the same unmarked, `erp` / `bulk` / `web` TCP SYN to 8443 / 873
/ 80, `icmp`), reads them again and compares the tunnels: `carried_by(tunnel_delta(before, after, host, app),
'mpls')` (at least 75 % of the burst on that tunnel, at most 3 packets on the other). Keepalives, BGP, BFD and
probes of any agent are never counted.

`sdwan_agent.py` is a small SD-WAN edge agent (stdlib, installed by `install_agent(ns, m, controller, site)` as
`/usr/local/sbin/sdwan-agent`, configuration `/etc/sdwan-agent.conf`, commands `start` / `stop` / `status
[--json]` / `run` / `check FILE`): it pulls `<controller>/<site>.json` every 5 s (`validate_policy`: `version`,
`paths` = device + probe address, `sla_classes` = `max_latency_ms` / `max_loss_pct` / `max_jitter_ms`,
`applications` = `name`, `match` (`proto`, `dports` with ranges `"a-b"`, `dscp` number or name, `dst`),
`sla_class`, ordered `paths`; an invalid document is refused and the previous policy stays), pings each path
every second (window of 5), picks for each application the first path that meets its SLA (else the alive path
with the lowest latency), leaves a failing path at once and comes back after `hold_down_s` (5 s), and programs
the kernel itself: table `inet sdwan` (one `meta mark set 0x10N accept` per application), `ip rule fwmark 0x10N
lookup 20N` (priorities 2000 + N), table `20N` = `default dev <tunnel>`.

Verified on Debian 13 (s17, 2026-11-24, FRR 10.3): `wg-quick` with `Table = off` and `AllowedIPs = 0.0.0.0/0`
works in a non-privileged container (no `src_valid_mark` sysctl without routes); hping3 reads the TOS in
hexadecimal without `0x` (`-o b8` is EF; `184` and `0xb8` are not); a TCP probe to an open port is counted twice
(the SYN, then the RST of the host after the SYN-ACK); with `bgp listen range` + `neighbor PG bfd`, BFD bringing a
session down deletes the dynamic neighbour **and its BFD session**: the edge, whose BGP waits for BFD to come back
up, stays `Idle` for good; a static neighbour with `bfd` stays `Idle` while its BFD session never came up (an edge
without BFD); hence the lab's hub: static neighbours **without** `bfd`, BFD peers of their own in the `bfd` node,
and the return traffic sent through the tunnel its last packet came in on (`ct mark` per tunnel, a table per
tunnel). FRR's best path carries its `selectionReason` (`AS Path`, `Local Pref`, `Older Path`...): a preference
is graded only when the reason is a policy, not a tie-break. Docker's embedded DNS leaves a `table ip nat` in
every container: a lab table must not be named `ip nat` if it is deleted and re-created. Example:
`lab/sre/_DRAFT_misc/sdwan.py`.

### Network inspection helpers (from `/opt/sre/lib/net_config.py`)

These functions are used inside `Grade.grade()` to read live container state.

```python
from net_config import (get_ip_addresses, get_routes, get_sysctl_conf,
                        get_net_config_entry, get_persistent_net_config_entry,
                        eval_net_config, net_config_entry_family,
                        get_ip_forward, get_ipv6_forward, get_sys_parameter_bool,
                        get_sys_parameter)
```

| Function | Returns | Description |
|----------|---------|-------------|
| `get_ip_addresses(grade, machine, step=1, ipv6=False, link_local=False)` | `dict[str, list[tuple[str,int]]]` | Run `ip a`; return `{iface: [(addr, prefixlen), ...]}` (sorted by prefix desc, addr asc). `ipv6=True` adds the IPv6 addresses after the IPv4 ones (SLAAC addresses included, temporary ones excluded; link-local ones only with `link_local=True`) |
| `get_routes(grade, machine, step=1, ipv6=False)` | `dict[tuple[str,int], tuple[str,str,int]]` | Run `ip route` (and `ip -6 route` with `ipv6=True`); return `{(net, mask): (via, dev, metric)}` — `default` maps to `('0.0.0.0', 0)` (`('::', 0)` in the IPv6 table) |
| `get_sysctl_conf(grade, machine, step=1)` | `dict[str, str]` | Read `/etc/sysctl.conf` and `/etc/sysctl.d/*.conf`; return `{key: value}` |
| `get_ip_forward(grade, machine, step=1)` | `bool` | Read `/proc/sys/net/ipv4/ip_forward`; return `True` if `1` |
| `get_ipv6_forward(grade, machine, step=1)` | `bool` | Read `/proc/sys/net/ipv6/conf/all/forwarding`; return `True` if `1` |
| `get_sys_parameter(grade, machine, param, step=1)` | `str \| None` | Read an arbitrary `/proc/sys/...` file (e.g. `'net.ipv4.ip_forward'`); return string value or `None` |
| `get_sys_parameter_bool(grade, machine, param, step=1)` | `bool \| None` | Same as `get_sys_parameter` but cast to `bool` (`'1'` → `True`, `'0'` → `False`, else `None`) |
| `get_net_config_entry(grade, machine, step=1, ipv6=False)` | `NetConfigEntry` | Run `ip a` + `ip route`; reconstruct a `NetConfigEntry` from live state. `ipv6=True` adds the IPv6 addresses and routes to the same entries (a SLAAC address counts as dynamic: an interface with only SLAAC addresses is `'dhcp'`; the RA default route has a `fe80::` next hop) |
| `get_persistent_net_config_entry(grade, machine, step=1, ipv6=False)` | `tuple[NetConfigEntry, int]` | Parse `/etc/network/interfaces`; return `(entry, n_errors)`. `ipv6=True` also parses the `inet6 static` stanzas (`address`, `netmask <prefixlen>`, `gateway`, `post-up ip [-6] route add` / `ip addr add`; `inet6 auto|dhcp` count as dynamic) and merges them into the IPv4 entries |
| `net_config_entry_family(entry, version)` | `NetConfigEntry` | Keep only the addresses and routes of IP `version` (4 or 6) in each tuple, to grade the two families of a dual-stack configuration apart |

`eval_net_config(grade, expected, machine_name=None, current=None, step=1)` — compare a live or provided `NetConfigEntry` against an expected one (`0.0.0.0/0` and `::/0` are both default routes). Returns an attribute-accessible dict with the following keys:

| Key | Description |
|-----|-------------|
| `ips` | Number of IP addresses that match |
| `ips_expected` | Number of IP addresses in expected |
| `default_route` | `1` if the default route matches, `0` otherwise |
| `default_route_expected` | `1` if expected has a default route |
| `other_routes` | Number of matching non-default static routes |
| `other_routes_expected` | Number of non-default routes in expected |
| `wrong_routes` | Non-default routes present in current but not in expected |
| `dhcp_interfaces` | Number of positions where both expected and current are `'dhcp'` |
| `dhcp_interfaces_expected` | Count of `'dhcp'` entries in expected |
| `none_interfaces_expected` | Count of `None` entries in expected |

If `current` is `None`, `get_net_config_entry(grade, machine_name, step)` is called automatically.

### Switch helpers (from `/opt/sre/lib/switch.py`)

For the managed switches (see [Switches and VLANs](#switches-and-vlans)), on top of `Grade.test_switch()`:

```python
from switch import get_switch_ports, get_switch_vlans

ports = get_switch_ports(self, 'lan')
# {'pc1': {'port': 2, 'interface': 'eth0', 'vlan': 10, 'tagged_vlans': []},
#  'r1':  {'port': 1, 'interface': 'eth0', 'vlan': 0,  'tagged_vlans': [10, 20]}}
same_vlan = bool(ports) and ports['pc1']['vlan'] == ports['pc2']['vlan']

vlans = get_switch_vlans(self, 'lan')      # {10: {'untagged': [2], 'tagged': [1]}, ...} (port numbers)
```

`vlan` is the VLAN of the untagged frames of the port (0: the default VLAN of the switch), `tagged_vlans` the VLANs of a trunk port. Both functions return `{}` on the registration pass and when the console failed; they take `step=` and `allow_error=` like `test_switch()`. `parse_switch_ports(port_allprint, vlan_allprint)` and `parse_switch_vlans(vlan_allprint)` are the underlying pure parsers.

### Ping helper (from `/opt/sre/lib/ping.py`)

```python
from ping import eval_ping
```

`eval_ping(grade, src, dest, step=1, net_config=None, count=1, deadline=1, allow_error=False, ipv6=False) → bool` — run `ping -c count -w deadline dest` from `src` machine; return `True` if `"bytes from"` appears in the output. Raise `count` / `deadline` for multi-hop paths; `allow_error=True` keeps an expected failure out of the archive's errors.

`src` and `dest` can each be:
- An `IPv4Address` / `IPv6Address` (or Interface) object, or a valid IPv4 / IPv6 literal — used directly (the literal decides the family); `src` is resolved by reverse-lookup in `net_config`
- `"machine_name"` — machine name looked up in `net_config`; `dest` → first IPv4 address of the first interface, or first IPv6 address with `ipv6=True`
- `"machine_name:N"` or `"machine_name:ethN"` — resolves to interface index N of that machine (same family rule)

If `net_config` is not provided, `grade.net_scheme.net_config` is used. Raises `ValueError` on resolution failure.

`get_ping_series(grade, src, dest, count, interval, step=1, wait=1) → (transmitted, received)` — a
quiet series (`ping -n -q -c count -i interval -W wait dest`, `interval` down to 0.002 s as root)
from the machine `src`; the losses measure an outage (the BFD bonus of
`lab/sre/_DRAFT_misc/anycast.py` counts the pings lost while an instance is silently cut).
`parse_ping_summary(output)` reads the summary line (`(None, None)` without it).

### SSH helpers (from `/opt/sre/lib/ssh.py`)

Used in `@sre_state` methods (state setup):

```python
from ssh import (add_ssh_monitor_agent, create_ssh_key_on_host,
                 remove_ssh_password_authentication_on_sshd,
                 set_forward_ssh_agent_in_ssh_config, copy_ssh_pub_key_on_machine)
```

| Function | Description |
|----------|-------------|
| `add_ssh_monitor_agent(net_scheme, machine, step=1)` | Deploy and start an SSH monitor daemon on `machine`. It tails `/var/log/auth.log` and writes one line per forwarded-agent key to `/var/log/.ssh_monitor.log` when a user logs in via SSH. Used with `eval_ssh_connection_with_ssh_agent()`. |
| `create_ssh_key_on_host(net_scheme, filename, bits=4096, key_type='rsa', password=None, step=1)` | Generate an SSH key pair on the **host** (`ssh-keygen`). Returns the `filename`. |
| `remove_ssh_password_authentication_on_sshd(net_scheme, machine, restart_ssh=False, step=1)` | Set `PasswordAuthentication no` in `/etc/ssh/sshd_config`. Optionally restart sshd. |
| `set_forward_ssh_agent_in_ssh_config(net_scheme, machine_name, step=1)` | Write `/etc/ssh/ssh_config.d/forward_agent.conf` with `ForwardAgent yes` for all hosts. |
| `copy_ssh_pub_key_on_machine(net_scheme, machine, pub_key, username, step=1)` | Copy a public key file (host path) into `~username/.ssh/authorized_keys` on `machine`. |

Used in `Grade.grade()` (evaluation):

```python
from ssh import (check_ssh_key, eval_ssh_public_key_in_authorized_keys,
                 eval_ssh_agent_exists, eval_ssh_agent_with_loaded_key,
                 eval_ssh_possible_with_password_authentification,
                 eval_ssh_connection_with_password, eval_ssh_connection_with_key,
                 eval_ssh_connection_with_ssh_agent, eval_synchronized_file)
```

| Function | Returns | Description |
|----------|---------|-------------|
| `check_ssh_key(grade, machine, private_key, key_type='rsa', bits=4096, password=None, step=1)` | `bool` | Verify that a key pair on `machine` has the expected type, bit length, and passphrase. Public key expected at `private_key + '.pub'`. |
| `eval_ssh_public_key_in_authorized_keys(grade, machine, username, public_key_file=None, public_key=None, step=1)` | `bool` | Check that a public key appears in `~username/.ssh/authorized_keys` with correct ownership and restricted permissions. Provide either `public_key_file` (host path) or `public_key` (content string). |
| `eval_ssh_agent_exists(grade, machine_name, username, step=1)` | `bool` | Return `True` if an `ssh-agent` process is running as `username` on `machine_name`. |
| `eval_ssh_agent_with_loaded_key(grade, machine_name, username, key_on_host, password=None, step=1)` | `bool` | Check that a specific private key (on the host) is loaded in a running agent belonging to `username` on `machine_name`. |
| `eval_ssh_possible_with_password_authentification(grade, src_machine, dest_machine, username='nobody', step=1)` | `bool` | Probe `dest_machine`'s sshd from `src_machine`; return `True` if password authentication is offered. |
| `eval_ssh_connection_with_password(grade, machine_name, username, step=1)` | `bool` | Read `/var/log/auth.log` on `machine_name`; return `True` if a successful password login for `username` is present. |
| `eval_ssh_connection_with_key(grade, machine_name, username, step=1)` | `bool` | Read `/var/log/auth.log`; return `True` if a successful public-key login for `username` is present. |
| `eval_ssh_connection_with_ssh_agent(grade, machine_name, username, key_on_host, password=None, step=1)` | `bool` | Read `/var/log/.ssh_monitor.log` (written by `add_ssh_monitor_agent`); return `True` if `username` logged in using an agent carrying `key_on_host`. |
| `eval_synchronized_file(grade, machine_list, filename, step=1)` | `tuple[bool, str]` | Return `(True, content)` if `filename` has identical content and mtime on every machine in `machine_list`; `(False, '')` otherwise. |

Keys, configurations, certificates and logins (written for `lab/sre/ssh2.py`; one command per
reader, the parsing done in Python, so that the commands are the same on every pass of `grade()`):

```python
from ssh import (generate_ed25519_keypair, public_key_fingerprint, public_key_blob,
                 get_key_fingerprint, parse_key_fingerprint,
                 get_ssh_client_config, get_sshd_config, config_value, parse_ssh_config_dump,
                 get_ssh_certificate, parse_ssh_certificate, parse_keyscan_certificates,
                 parse_accepted_logins, parse_ss_listeners, ssh_listener_cmd)
```

| Function | Returns | Description |
|----------|---------|-------------|
| `generate_ed25519_keypair(comment='')` | `(private, public)` | A new Ed25519 pair made in Python (`cryptography`): the OpenSSH private key, unencrypted, and the public line `ssh-ed25519 AAAA… [comment]`. For `Data.generate()`: the states write the pair to the machines. |
| `public_key_fingerprint(line)` / `public_key_blob(line)` | `str` | `SHA256:…` as `ssh-keygen -l` prints it / the base64 field of a key or certificate line (`''` when there is none). |
| `get_key_fingerprint(grade, machine, path, step=1)` | `KeyFingerprint \| None` | `ssh-keygen -l -f path`: `bits`, `fingerprint`, `comment`, `key_type` (`ED25519`, `RSA`…). |
| `get_ssh_client_config(grade, machine, user, host, step=1)` | `dict[str, list[str]]` | `ssh -G host` run by `user` (`su -`): the effective client configuration, without connecting (`{}` when ssh refuses the configuration). `config_value(values, key, default)` gives the first value. |
| `get_sshd_config(grade, machine, connection=None, step=1)` | `SshdConfig` | `sshd -T` (`-C user=…,host=…,addr=…` with *connection*, so that the `Match` blocks are evaluated): `values`, `get(key)`, `valid`, `running` (the process of `/run/sshd.pid`), `stale` (the configuration files newer than the pid file: written after sshd started or was reloaded), `applied` (valid, running, nothing stale). |
| `get_ssh_certificate(grade, machine, path, step=1)` | `SshCertificate \| None` | `ssh-keygen -L -f path` with the clock of the machine: `kind` (`user` / `host`), `public_key` and `ca` fingerprints, `key_id`, `serial`, `valid_from` / `valid_to` (None when open), `principals`, `critical_options`, `extensions`, `valid_at()`, `lifetime_seconds`, `seconds_left()` (what is left of the validity at the clock of the machine: a start set in the past does not count; None when open or without a clock). |
| `parse_keyscan_certificates(output)` | `list[str]` | The blobs of the host certificates printed by `ssh-keyscan -c` (compare with `public_key_blob()` of the certificate file). |
| `parse_accepted_logins(auth_log)` | `list[AcceptedLogin]` | Every `Accepted <method> for <user> from <ip> port <n> ssh2[: <key>]` line: `user`, `method`, `source`, `port`, `key`, `session` (the next line opens the PAM session), `certificate`, `key_fingerprint`, `ca_fingerprint`, `cert_id`. |
| `parse_ss_listeners(output)` with `ssh_listener_cmd()` | `list[Listener]` | The listening TCP sockets of `ss -Hltne`: `address`, `port`, `uid` (the owner; `ss -p` cannot name the processes of another user in a container without `CAP_SYS_PTRACE`), `processes` when known. |

### Packet capture helpers (from `/opt/sre/lib/pcap_gen.py`)

Used in `@sre_state` methods (state setup):

```python
from pcap_gen import generate_pcap_tcp_example, setup_tcp_client_server
```

`generate_pcap_tcp_example(net_scheme, src_machine, dst_machine, dst_ip, dst_interface, output_file, dst_port_min=2000, dst_port_max=2999, payload_size=10, step=1) → dict`

Generate a synthetic TCP traffic capture for pcap analysis exercises. Uses 3 consecutive steps starting at `step`. The pcap file is written to `output_file` inside `dst_machine` (must be under `/shared/` for host-side analysis). Returns a dict with the captured port numbers and one TCP frame chosen from each direction:

| Key | Description |
|-----|-------------|
| `server_port`, `client_port` | TCP port numbers used |
| `packet_src_to_dst` | 1-based frame number (src → dst direction) |
| `packet_src_to_dst_tcp_window` | TCP window field of that frame |
| `packet_src_to_dst_absolute_seq_number` | Absolute sequence number |
| `packet_src_to_dst_absolute_ack_number` | Absolute acknowledgment number |
| `packet_dst_to_src` | Same fields for the dst → src direction |

The dict is populated at `step+2` via a host callback after the capture finishes.

`setup_tcp_client_server(net_scheme, src_machine, dst_machine, src_ip, dst_ip, secret, dst_port_min=3000, dst_port_max=3999, interval=3, step=1) → dict`

Deploy a persistent background TCP client/server pair for generating live traffic throughout the lab. Uses 2 steps. The server runs on `dst_machine`, the client on `src_machine`; both survive for the lifetime of the lab. Returns `{'server_port': int, 'client_port': int}`.

Used in `Grade.grade()` (evaluation):

```python
from pcap_gen import check_zero_window_probe, get_frame_info
```

`check_zero_window_probe(grade, file, max_length, packet_number) → bool`

Return `True` if the packet at 1-based `packet_number` in the pcap file (relative to the project shared directory) is a valid TCP Zero Window Probe. Checks: file within `max_length` KiB; target packet has ≤ 1 byte payload; a prior packet in the reverse direction advertised window=0; target SEQ equals `SND.UNA` or `SND.UNA-1`.

`get_frame_info(grade, filename, max_length, frame_number) → dict | None`

Return all parsed fields for a single frame from a pcap file (relative to the project shared directory). Returns `None` if the file is missing, too large, not a valid pcap, or `frame_number` does not exist. The returned dict always contains `frame_number`, `frame_link_type`, `captured_length`, `original_length`, `timestamp_sec`, `timestamp_usec`; plus protocol-specific fields for Ethernet, Linux cooked capture, ARP, IPv4, IPv6, ICMP, TCP, and UDP headers.

### Files a re-evaluation needs

`sre re-eval` and `sre check-eval` grade an archive without the project, whose shared directory is usually gone. These two functions then read the capture saved in the archive (found by its base name, with the same `max_length`), and look in the shared directory only for a capture the archive does not hold. So a lab graded on a capture must put it in its archives. For a capture made by the lab itself, in a state:

1. copy it among the files of the project, in a state: `self.cp_to_host("h2", "/shared/capture1.pcap", "capture1.pcap", step=4)`, at a step where the capture is complete;
2. name it in `files_to_save_in_archives = ["*.pcap"]`.

Without the copy, a re-evaluation gives 0 to everything graded on the capture. A question whose text shows the path of the shared directory (`self.net_scheme.get_shared_dir()`) also needs a fixed `hash=`: that path is not the same once the project is closed, and the answers stored under a hash computed from the text would not be found (`sbin/pin-question-hashes` writes one).

For a file the student makes, there is no state to copy it in: `grade()` hands over the bytes it has just graded.

`self.save_in_archive(name, content)` saves *content* (`bytes`) in the archive of this evaluation, under the base name of `name`. It does nothing when an archive is graded again: an archive keeps the files of its evaluation. `load_pcap()` of `lib/tcp.py` does it for every capture it reads.

`self.archived_file(name)` gives the bytes of any file saved in the archive (`None` in an evaluation, or when the archive does not hold it):

```python
data = self.archived_file("result.bin")
if data is None:
    data = read_result(self.net_scheme.get_shared_dir(), max_size=2 << 20)   # a function of the lab: bytes, or None
    if data is not None:
        self.save_in_archive("result.bin", data)
```

Every evaluation has its archive, so a file of 10 MB is saved again every few minutes: bound its size, and choose `eval_interval_without_exam_mode` accordingly. The files of one archive are limited to 48 MiB together (`params.archive_files_max_size`), so that the web site can read it (64 MiB once decompressed). Over this limit, the biggest files are left out and the system log of the host names them (`journalctl -t sre`).

### Which code graded an evaluation: `lab_version` and the sources

Each evaluation archive records the code that graded it, so that months later a grade can be read with the lab and the libraries that gave it, and the archives graded before a fix can be told from the others: the **sources** of the lab are its file and the files of `lib/` it uses, each named by the id git gives its content, with one short digest for the whole (the key `sources` of the archive; see [The sources of an evaluation](internals.md#the-sources-of-an-evaluation)). A project records those it was started with too. Nothing is to be written in a lab for it.

**Which libraries are found.** A file `<name>.py` of `lib/` counts for a lab when the lab file, or a library that counts already, imports `<name>` or names `<name>.py` anywhere in its text. Imports are found wherever they are written (at the top, in a function, `from x import y`). A program that is copied into a machine and never imported is found by its name:

```python
PROBE = Path(__file__).with_name('dhcp_probe.py').read_text()      # found: the file is named
```

What is **not** found is a name built when the code runs:

```python
script = (LIB / f"{kind}_probe.py").read_text()                    # not found
# uses: dns_probe.py, http_probe.py                                 <- name them: a comment is enough
```

`sre check <lab>` prints the list (`ok  sources: 1a2b3c4d5e6f (lab file <id>, 9 file(s) of lib/: …)`): read it once for a new lab. A file listed that the lab does not really use does no harm, since each file has its own id. The files beside the `srelab.py` of a lab that is a directory, and anything in `lib/` that is not a Python file at its top, are not covered.

**`lab_version`.** The ids tell exactly which content graded an evaluation, and `git log --find-object=<id>` finds the commit of a file from its id, but they say nothing to a reader. A lab adds a version of its own, written by hand after its title:

```python
lab_version = "1.0"          # "<major>.<minor>", a text: the number 1.0 is refused by sre check
```

It is recorded beside the ids and shown before the digest (`1.0 (1a2b3c4d5e6f)`). The convention of the labs of this repository: `"1.0"` for a new lab, then one step for each change of the lab file (what makes one commit, not each edit), whose number answers one question: **can the archives of before still be re-evaluated with the new file**, with `sre re-eval`?

| Step | When | Changes of this kind |
|------|------|----------------------|
| minor: `"1.0"` → `"1.1"`, `"1.9"` → `"1.10"` | they can, even if some grades move | a text of a question with a fixed `hash=`, the course, a solution, a hint, a translation, a state, the points, a question removed, a `Data` field added with a default that the grading accepts, the logic of `grade()` over the answers and outputs already stored |
| major: `"1.4"` → `"2.0"` | they cannot: the re-evaluation fails, or no longer finds in the archive what the grading needs | a `Data` field renamed, removed, or added without a default; a question whose hash changes (its stored answers are no longer found); a new graded question; a graded test whose command or timeout is new or changed (no archive holds its output); another value expected for the same work |

So the version of an archive tells whether the present file can re-evaluate it: it can when the major number is the same. In doubt, `sre check-eval -s <new lab> <archives of before>` shows it without writing anything. A change of a library alone does not touch the version of the labs that use it, even when it changes the commands their tests run: the ids of the library files tell it.

The commands only record and show the version, none of them reads a meaning in its numbers: they accept any whole number or text of one line (`3`, `"2026-12 b"`). Two evaluations with one `lab_version` and two digests were still graded by different contents, and `sre check-eval` names the files that differ. A `titles.json` may not set it.

**What the commands tell.** `sre cat --grades` prints the sources of an archive; `sre check-eval` adds a line under its verdict when the sources changed since the stored grade (`sources: 1a2b3c4d5e6f → 9f8e7d6c5b4a (lab file, lib/dhcp.py)`); `sre re-eval` counts on stderr the archives by the sources that had graded them, and writes its own in the new archive; `sre sheet` and the summary of `sre outline` have a `sources` column. See the [CLI Reference](cli.md#post-exam-management).

### Program checking helpers (from `/opt/sre/lib/program_check.py`)

For a lab whose answers are **programs** (awk programs, shell scripts): the grader writes hidden inputs of the format a question describes into a temporary directory of the machine, runs the student's program on them and compares its output with what a Python reference of the lab computes from the same inputs. A copied output never passes, and a program written only for the sample data of the machine fails the edge cases the question announces. Used by `lab/sre/_DRAFT_misc/awk1.py` and `awk2.py`, by the three sed labs `sed1.py`, `sed2.py`, `sed3.py` (every case exact), and by the two shell scripting labs `linux-scripting1.py` and `linux-scripting2.py` (bash scripts run by their name: each case is a series of runs, see below).

```python
from program_check import ProgramCase, CheckEntry, check_cmd, parse_runs, case_ok, cases_passed, check_script
from program_check import Step, StepResult, steps_cmd, steps_expected
```

`ProgramCase(key, command, expected, ordered=True, status=0, stdin=None, exact=False, terminal=False)` — one run: `command` is run in the work directory, where the input files are (`"awk -f /home/admin/awk/humans.awk passwd.1"`); `expected` is the expected standard output; `ordered=False` compares the lines in any order; `status` is the expected exit status (`None`: any); `stdin` names a file of the work directory read as standard input (else `/dev/null`); `exact=True` compares the output as it is printed, its empty lines (a trailing one too) and the blanks at the end of its lines included, only a missing newline at the very end tolerated: the run prints the mark `EXACT_END` after the output, so that the lines read back keep a last empty line (`exact_text(run.out)` gives the output without the mark); `terminal=True` runs the program on a terminal of its own (`script` of util-linux), where its lines and those of the commands it starts come in the order a student sees: an awk program that forgets `close()` after `print | "sort"` looks right in a file only. A command that edits a file in place runs as `sh -c 'sed -i -f PROG "$1" && cat "$1"' sh FILE`, so that `timeout` and the redirections cover all of it. `key`: letters, digits, `_ . : -`, unique in a check.

`check_cmd(files, cases, timeout=5, output_limit=20000, error_limit=600, odd_files=None, setup=()) → str` — one shell command for `grade.test()`: `mktemp -d /tmp/sre-check.XXXXXX`, the `files` (`{name: text}`; a name may hold directories, `df/web1.txt`, never `..`) written in base64 on one line, every case run with `ulimit -f`, `timeout` and its output cut at `output_limit` bytes, the directory removed. The command is a pure function of its arguments (no compression: a re-evaluation finds a test of the archive by its command), and holds no newline and no `@@@`. Keep the inputs of one machine to some tens of KB: every test of a machine and a step travels in one environment string (128 KiB at most on Linux). Two optional arguments, for scripts that work on files (a call without them builds the same command as before, byte for byte: the archives of the labs above re-grade by command): `odd_files` (`{name: text}`) are files whose name may hold any character but NUL (blanks, a newline, quotes, `*`, a leading dash; no absolute path, no `..`): the name travels in base64 like the text (`write_odd_file_cmd(name, text)`); `setup` is a sequence of one-line commands run in the work directory after the files and before the cases (`chmod +x bin/probe`, `ln -s target link`, `mkdir -p empty`, `mkfifo`): a set-up that fails ends the test, and no case passes.

`parse_runs(output) → {key: Run(out, err, status)}` reads its output (the markers of `sysadmin.marked_cmd`; `err` is the beginning of the error output, for diagnostics only). `case_ok(runs, case)`: the case ran, ended with its status and printed its output, blanks at the end of the lines and empty lines ignored (`same_output()`, `normalize()`), or exactly for an exact case (`same_output(..., exact=True)`); `cases_passed(runs, cases)` counts them. The awk labs give a program its points when both of its runs pass, half when one does.

**A case made of several runs.** A script is judged on a handful of runs (arguments with blanks, a missing file, a usage error…), each with its output and its exit status. `Step(label, command, stderr=False)` is one run (`label` is what the student reads, usually the command line itself; `stderr=True` compares its error output too), `StepResult(out, status, err="")` what the Python reference of the lab says it must give. `steps_cmd(steps) → str` is the `command` of one `ProgramCase`: an `sh -c '…'` that runs the steps in turn and prints, for each, a line `== label`, its standard output, its error output behind `stderr: ` when the step compares it, and a line `exit status N`; `steps_expected([(step, result), …]) → str` is the `expected` text of the case (its `status` is 0: the statuses are in the text). The same pair gives the command and the expected file of a `CheckEntry`, so the self-check command shows a student which run differs:

```python
steps = [(Step("label -n 3 'two words'", "cd label.1 && timeout 5 bash -c \"label -n 3 'two words'\""), StepResult("3: two words\n", 0)),
         (Step("label", "cd label.1 && timeout 5 bash -c label", stderr=True), StepResult("", 64, "usage: label [-n COUNT] TEXT\n"))]
case = ProgramCase("label.1", steps_cmd([s for s, _ in steps]), steps_expected(steps))
```

Two labels of one case never match, and a label holds no newline. A step that may hang gets its own `timeout`, shorter than the one of the case.

`check_script(entries, command_name="awk-check", expected_dir="/home/admin/awk/expected") → str` — the text of a self-check command for the students (POSIX sh), written by `initial` with the expected outputs of the sample data of the machine: `CheckEntry(name, program, command, expected, ordered=True, status=0, exact=False, terminal=False)` per program (a terminal entry is run on a terminal too: its command is plain words, or any one-line command, which is then given quoted to the shell of that terminal, so `bash -c 'a; b'` plays several runs on one terminal; an exact entry compared with `cmp` as printed; the comment at the head of the script says which; the sed labs pass `command_name="sed-check"`, `expected_dir="/root/sed/expected"`, and run a script that edits in place on a copy of the sample). Without argument it checks every program, else the names given; it prints `NAME: OK`, `NAME: missing (write PATH)`, `NAME: exit status N (expected M)` or `NAME: DIFFERENT` with the first lines of a `diff -u`, and exits 1 when one is not OK.

## Module-level Attributes

Declare these at the top level of `srelab.py` to customize behavior. They are read with `getattr(module, name, default)`, so any attribute may simply be omitted to keep the default.

Some of them may be overwritten for the labs of one directory of the lab tree, without touching the lab file, by the option `"@attributes"` of the `titles.json` of that directory: see [The flavor and the attributes of a lab in its directory](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes) for the list.

### Lab identity and presentation

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `title` | `str` \| `TranslatedText` | filename without `.py` | Lab title shown in the GUI tab header and in exported reports. Pass a `TranslatedText` (via `tr()` / `make_tr()`) for multilingual titles. The same title is also surfaced in the GUI's *Open project* picker and on the Open page of the web front-end once an admin has run `sre make-titles` to materialise per-directory `titles.json` sidecars, whose `"@sort"` option also chooses the order of the labs of a directory, by file name, by title or by hand (see `sre make-titles` in the CLI reference) |
| `default_language` | `str` | `'en'` | Language code used to resolve `TranslatedText` values when the GUI's locale is unavailable and when `make_tr()` is called without an explicit `default_language=` |

### Student self-evaluation

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `allow_self_grade` | `bool` | `False` | If `True`, students may trigger their own evaluation from the GUI |
| `delay_between_self_grade` | `int` | `0` | Cooldown in seconds between two student self-evaluations (only enforced for `sre --user eval --auto-eval`, i.e. when the student presses **Start evaluation** in the GUI; periodic background evals do not count). The remaining delay is stored under `params.self_grade_timestamp_dir` (`/var/lib/sre/last_self_grades/{lab_name}`) |
| `max_self_grades_in_exam` | `int` | `0` | How many self-evaluations a student may run **during an exam**, for example `3`; `0`: none. During an exam this number decides alone, whatever `allow_self_grade` says; outside an exam it changes nothing. `delay_between_self_grade` applies between them. See [Self-evaluations during an exam](exam.md#self-evaluations-during-an-exam) |
| `no_mark_on_self_grade` | `bool` | `False` | During a student-triggered evaluation, hide numeric grades and show only the `OK` / `MEH` / `FAIL` letters |
| `no_hints` | `bool` | `False` | If `True`, the [hints](#hints--hint) of the lab (its `hint()` texts) are ignored: no student is offered one, none is written in the `info.json` of a student's project, `sre hint` takes none, and `self.hints_used()` is 0 in `grade()`. An instructor still reads them with the *Instructor mode* button of a debug project or of a project in instructor mode. `sre check` refuses a value that is not a `bool` |
| `max_hint_level` | `int` | none (every level) | The highest level of the [hints](#hints--hint) the lab offers (*Offering the first levels only*): the button, `sre hint`, `self.hints_used()`, the cost of the hints and the archives stop there; `0`: no level. An instructor still reads every level. `sre check` refuses a value that is not a whole number, 0 or more |
| `hint_penalties` | `list` or `dict` | none | What the [hints](#hints--hint) of the lab cost: one value per level, the whole penalty once that level is taken, as percentages of the grade obtained (`["20%", "35%", "50%"]`) or as points (`[0.5, 1]`); `{"self": [...], "exo": [...]}` for other values in a self-evaluation and in the other evaluations. It applies to the grade elements that name a question (`add_grade_element(..., hints=)`). See [The cost of the hints](#the-cost-of-the-hints--hint_penalties). `sre check` refuses a value that cannot be read |
| `hint_penalties_by_order` | `bool` | `False` | If `True`, a grade element written without `hints=` takes the questions registered since the grade element before it. `sre check` refuses a value that is not a `bool` |
| `hint_messages` | a text, or a `list` of texts | none (the sentence of `sre`) | The text shown beside the button of the hints, in place of the sentence `sre` writes from the cost: one text for every level or one per level, with the placeholders `{penalty}`, `{penalty_now}`, `{cost}`, `{now}`, `{level}`, `{levels}`. Shown before the levels that cost something; a question may have its own (`question_text(..., hint_messages=)`). See [The words beside the hint button](#the-words-beside-the-hint-button--hint_messages). `sre check` refuses a value that cannot be read |
| `hint_transfer_period` | `int`, `float` or `str` | none (`"4h"`, `params.default_hint_transfer_period`) | How far back a project of the lab takes the [hints its student took in another project of the same lab](#hints--hint) (*The hints of the other projects of the lab*), counted from its own start: a number of seconds, `"90s"`, `"30m"`, `"4h"`, `"2d"`, `"infinity"` (whenever), `0` (none). Only a project in which a hint costs points takes any: where the hints are free it takes none, whatever the period. The period runs from the last time the student used the project the hint is in (a project of the web site) or from its close (a project of the Qt GUI). `sre check` refuses a value that is no period |
| `hide_potential_penalty_grades_in_self_grade` | `bool` | `False` | During a student-triggered evaluation, drop grade-list entries whose `grade` and `max_grade` are both `0` (i.e. penalty rubrics that have not yet fired). Has no effect on instructor-triggered evals |

### Automatic evaluation

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `eval_interval_without_exam_mode` | `int` | `params.default_eval_interval_without_exam_mode` (`60`) | Auto-eval interval in seconds when no exam is configured. `0` disables periodic evaluation |
| `eval_before_exit` | `bool` | `False` | If `True`, run a final evaluation when the student closes the project |
| `use_numerical_marks` | `bool` | `params.use_numerical_marks_by_default` (`True`) | If `False`, the overall mark of the lab is a letter, from `A+` to `F`, instead of a number out of `maximum_mark` |
| `display_marks_in_auto_evaluations` | `bool` | `params.display_marks_in_auto_evaluations_by_default` (`False`) | If `False`, the numeric mark is hidden from students during automatic (periodic) evaluations even when `use_numerical_marks=True` |
| `maximum_mark` | `int` \| `float` | `params.default_maximum_mark` (`20`) | Upper bound used when normalizing the lab's total grade |

### Archives and recordings

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `archive_dirs` | `list[str]` | `[]` | Extra directories to write evaluation archives (`.zst`) to, in addition to `params.archive_dirs`. An entry ending with `@@@day` (`"/net/archives/r306@@@day"`) gets one subdirectory per day, as in `params.py`; `@@@daystart` takes the day the project started, `@@@start` adds one subdirectory per running project (`"/net/archives/r306@@@daystart@@@start"`): see [One subdirectory per day](installation.md#4-sharing-evaluation-archives-for-sre-watch) and the section after it |
| `files_to_save_in_archives` | `list[str]` | `[]` | Name patterns (`"*"`, `"*.pcap"`) of the files copied into each evaluation archive (under the `files` key), among the files the project keeps on the host (`.private/files/`). A file of a machine or of the shared directory is not there by itself: a state copies it with `cp_to_host()`. See [Files a re-evaluation needs](#files-a-re-evaluation-needs) |
| `lab_version` | `int` \| `str` | unset | The version of the lab, written by hand: `"1.0"` for a new lab, the minor number raised by each change, the major one when the archives of before can no longer be re-evaluated with the new file (any whole number, or text of one line and 64 characters at most, is accepted). It is recorded in each project and each evaluation archive beside the ids of the lab file and of the libraries it uses, and shown before their digest in the spreadsheets of `sre sheet` and `sre outline`. A label for people: what tells two versions apart is the content of the files. See [Which code graded an evaluation](#which-code-graded-an-evaluation-lab_version-and-the-sources) |
| `record_sessions` | `bool` | `False` | If `True`, the terminal sessions opened from the GUI are recorded (asciinema) outside an exam. During an exam this attribute is not read: the setting of the exam decides (`record_sessions` of [`exam.json`](exam-reference.md)) |
| `save_record_interval_during_exams` | `int` | `params.default_save_record_interval_during_exams` (`60`) | Minimum delay in seconds between two automatic session-record saves for the same project during an exam; the `.tar.gz` files are written in the directories of the evaluation archives (`params.archive_dirs` and the `archive_dirs` of the lab). Set to `0` to disable automatic saving for this lab |

### State machine and flavors

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `allow_user_states` | `bool` | `False` | If `True`, students can apply states decorated with `@sre_state(user_allowed=True)` from the GUI. States decorated with `user_allowed=False` remain instructor-only |
| `flavor_form_at_startup` | `bool` | `False` | If `True` and a `Flavor` subclass is defined, the GUI shows the flavor form before calling `sre start`, letting the student parameterize the lab. No form is asked for a lab whose directory gives it a flavor (`"@flavors"` of its `titles.json`) |
| `adjust_parameters` | `str` | none | The path of a Python script, relative to the directory of the lab file, that is run when a project of the lab starts and decides attributes of this page and the flavor for that project alone, by its user or anything else it looks at. See [Parameters adjusted at the start of a project](#parameters-adjusted-at-the-start-of-a-project-adjust_parameters) |

### Networking

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `ipv6` | `bool` | `params.default_ipv6` (`None`: Kathara's own setting, off) | If `True`, IPv6 is enabled in every machine (`disable_ipv6=0`, forwarding and `accept_ra=0` set by Kathara); `Machine(ipv6=...)` overrides it per machine. The effective value is written to the `lab.conf` of `sre export`. See [IPv6 labs](#ipv6-labs) |
| `container_engines` | tuple of names | every engine | The container engines the lab accepts, among `"kathara"` (Docker on the host), `"podman"` and `"kathara-kvm"` (Docker in a virtual machine of the host): `("kathara", "kathara-kvm")` for a lab that needs a machine whose root is root for a kernel (`pppd`, a CIFS mount; a [machine with a kernel of its own](#machines-with-a-kernel-of-their-own-from-optsrelibumlpy-and-optsrelibuml_guestpy) may do instead, and every engine runs it), `("podman",)`, or any other choice. A project of the lab is started with the first engine of the host that is in the list, and refused on a host that allows none of them (see [Both engines on one host](installation.md#podman-engine-rootless-containers)). `sre check` refuses a value that is not a list of engines. Run `sre make-titles` on the directory afterwards: it stores the engines of the labs that restrict them under `"@engines"` of `titles.json`, which is what the web site places a project by. |
| `cables_required` | `bool` | `False` | If `True`, the lab is refused on a host whose engine cannot make the networks of mode `'cable'`, before anything is started. By default they are hubs there: the traffic is the same, but a machine does not see the interface at the other end go down. For a lab whose questions or grading need the link state. `sre check` refuses a value that is not a boolean. See [A cable between two machines](switches.md#a-cable-between-two-machines) |
| `show_link_states` | `bool` | `True` | If `False`, the students do not get the *Link state* column of the Networks tab, and `sre links` refuses to tell them: for a troubleshooting lab whose answer is an interface that is down. Instructors on the web site and debug projects keep it. Without it, the state of a machine the students may not open is never told to them. `sre check` refuses a value that is not a boolean. See [The state of the links](switches.md#the-state-of-the-links) |
| `disable_local_run` | `bool` | `False` | If `True`, students start the lab **from the web site only**: at a workstation `sre start` refuses it to a student (the lab is greyed in the *Open project* dialog of the GUI), and `sre restore` too. Instructors of the host, privileged callers, the web site and the labs of an exam are not concerned. See [A lab started from the web site only](#a-lab-started-from-the-web-site-only) |
| `lab_weight` | number | the sum of the weights of the machines | The weight of the lab in the load of a pool host (see [The weight of a lab](#the-weight-of-a-lab)): set it when the machines depend on the flavor (the weight of the largest one), or when the lab cannot be built without Docker |
| `default_image` | `str` | `params.default_docker_image` | Image of the machines whose spec has no `image` (e.g. `sre_docker_image("base12")`), so that a lab keeps its image when the default of SRE changes. `scripts/keep-images-debian12 [-r] <file_or_dir>...` adds `default_image = sre_docker_image("base12")` to every lab file that does not set it, and replaces the former names `sre_docker_image("init")` / `("base")` and `sre_docker_image()` with `init12` / `base12` |

### Filesystem and export

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `shared_path` | `bool` | `False` | Create `/home/sre/{running_lab_name}/` (mode `0o777`) and bind-mount it into each container for file exchange between host and containers |
| `export_kathara_project` | `bool` | not set | `True` enables **File → Export Kathara Project** in the GUI; `False` disables it and refuses `sre export` for this lab. A lab that does not set it has the entry of the GUI disabled, while `sre export` accepts it. The exported project never holds the `hidden` machines; when one of them is part of the network the students work on (a router they do not see), the exported lab lacks it |
| `export_schema_pdf` | `bool` | `True` | If `False`, disable **File → Export Schema to PDF** in the GUI: the drawing of the *Schema* tab (the visible machines only, with the tab's lines / spacing / order / icons settings) written to a PDF by graphviz. See [Exporting a project](gui.md#exporting-a-project) |
| `allow_save_restore` | `bool` | `False` | If `True`, students may save a running project to a file (**File → Save Project**, `sre save`) and restore it later as a new instance (**File → Restore Project**, `sre restore`); on the web site, when it has the saved projects, the project page gets its **Save Project** button and the saves are kept by the pool hosts (see [Saved projects](web-configuration.md#saved-projects)). Both lab pickers mark such a lab with the word *save* when their **Details** button is pressed, once `sre make-titles` has been run on its directory (see *The details of a lab* above). The save file holds `data.json` and `.private/files` — in clear unless `save_key` is set — so enable it only for labs whose `Data` holds nothing the student must not read, or set `save_key`. Without `save_key` the student may also **change** them before restoring: the restored project is built from that `Data` and those host files. A lab that uses them in what it does on the host (`host_cmd()`, `host_callback()`, `cp_from_host()` of a file of its host directory, `test_host()`) must therefore set `save_key`: `sre check` refuses it otherwise. What a file says of the machines is checked with or without a key: a file a student gives brings no image of its own (whole images are refused, and each machine is restored on an image of the repository the lab gives it; see `sre restore` in the [CLI Reference](cli.md)) |
| `allow_local_save_restore` | `bool` | `True` | Only read with `allow_save_restore = True`. If `False`, the lab is saved and restored through the saved projects of the web site only (the web site, and **File → Save Project** / **Restore Project** of the GUI on a workstation that has them: `sre save --store`, `sre restore --store`): a student neither saves it to a file nor restores it from one, so they never hold a save file they could change or pass on. `sre check` then accepts a lab that works on the host without `save_key`. On a workstation without saved projects such a lab is not saved at all. Privileged callers (`sre save -o`, `sre restore <file>` as root) are not concerned |
| `save_key` | `str` | _(unset)_ | Non-empty secret string. When set, the payload of every save file is encrypted (AES-256-GCM, key derived from `save_key`); only a lab with the same key can restore it, and students cannot restore cleartext files. Keep the lab file unreadable by students |

### Schema rendering

These attributes tweak the graphviz topology diagram drawn for the GUI's *Schema* tab and embedded in the PDF produced by `sre export`. On it the name of every network (a node, or a cable's line) is underlined, the name of a machine is not; the host network of `show_nat_network` keeps its name plain.

| Attribute | Type | Default | Description |
|-----------|------|---------|-------------|
| `show_nat_network` | `bool` | `params.default_show_nat_network` (`True`) | If `False`, hide the host-network vertex even when machines are marked `bridged=True` |
| `host_network_name` | `str` | `params.default_host_network_name` (`"Internet"`) | Label shown on the host-network vertex |
| `host_network_color` | `str` | `params.default_host_network_color` (`"deepskyblue"`) | Fill color of the host-network vertex (graphviz color name or `#rrggbb`) |
| `host_network_exploded` | `bool` | `params.default_host_network_exploded` (`False`) | If `True`, draw one separate host-network vertex per `bridged=True` machine instead of a single shared one |
| `host_network_edge_relative_length` | `float` | `params.default_host_network_edge_relative_length` (`1.0`) | Relative length (graphviz `len`) applied to edges between `bridged=True` machines and the host vertex. `< 1` shortens them, `> 1` lengthens them |
| `schema_splines` | `str` | `params.graphviz_default_splines` (`"curved"`) | Graphviz `splines` attribute (e.g. `"line"`, `"ortho"`, `"curved"`, `"polyline"`) |
| `schema_overlap` | `str` | `params.graphviz_default_overlap` (`"prism"`) | Graphviz `overlap` attribute controlling how the layout resolves node overlaps |

## Complete Minimal Example

```python
# /opt/sre/lab/example/srelab.py

from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, NetConfigEntry, get_net_config_from_topology, set_ip_forward
from state_helpers import set_nat_gateway

tr = make_tr('en')
title = tr("Example: Router", fr="Exemple : Routeur")
lab_version = "1.0"
allow_self_grade = True
delay_between_self_grade = 60
eval_interval_without_exam_mode = 120


@dataclass(slots=True)
class Data(Data0):
    @classmethod
    def generate(cls, flavor=None):
        d = cls()
        d.nets.lan1, d.nets.lan2 = random_ipv4networks([24, 24], from_private_network=True)
        d.ips.router_lan1, d.ips.client1 = random_ipv4s(d.nets.lan1, 2)   # IPv4Interface values
        d.ips.router_lan2, d.ips.client2 = random_ipv4s(d.nets.lan2, 2)
        return d


class NetScheme(NetScheme0):
    _machine_specs = {
        'router': {'color': 'green'},
        'client1': {},
        'client2': {},
    }
    _network_specs = {
        'lan1': {'color': 'yellow'},
        'lan2': {'color': 'cyan'},
    }
    _topology = {
        'lan1': ['router', 'client1'],
        'lan2': ['router', 'client2'],
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = tr(
            "## Router Lab\nConfigure routing between lan1 and lan2.",
            fr="## TP Routage\nConfigurez le routage entre lan1 et lan2.",
        )
        d = data
        self.net_config = get_net_config_from_topology(net_scheme=self, gateway="router")
        # self.net_config: Dict[str, NetConfigEntry] = {
        #     'router': [([d.ips.router_lan1], [(d.nets.lan2, d.ips.router_lan2)]),
        #                ([d.ips.router_lan2], [])],
        #     'client1': [([d.ips.client1], [(IPv4Network('0.0.0.0/0'), d.ips.router_lan1)])],
        #     'client2': [([d.ips.client2], [(IPv4Network('0.0.0.0/0'), d.ips.router_lan2)])],
        # }

    @sre_state(user_allowed=False)
    def initial(self):
        for machine, config in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=machine, nc_entry=config)
        self.cmd('router', 'sysctl -w net.ipv4.ip_forward=1')
        for m in self.get_visible_machine_names():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m == "router"))
        set_nat_gateway(net_scheme=self, machine="router")



class Grade(Grade0):
    def grade(self):
        super().grade()
        d = self.data

        # Test cross-network reachability
        result, code = self.test('client1', f'ping -c1 -W2 {d.ips.router_lan2.ip}', timeout=5)
        self.add_grade_element('Cross-network ping', max_grade=10)
        if code == 0:
            self.set_grade('Cross-network ping', 10)

        # Ask a question
        answer = self.question_text(
            title=tr('Routing protocol', fr='Protocole de routage'),
            description=tr('Which mechanism routes packets between the two LANs?',
                           fr='Quel mécanisme route les paquets entre les deux LANs ?'),
        )
        self.add_grade_element('Routing answer', max_grade=5)
        if 'ip_forward' in answer or 'forward' in answer.lower():
            self.set_grade('Routing answer', 5)
```

---

## The list of labs

Everything a student can open comes from one tree, `/opt/sre/lab/` (`params.lab_dir`), walked by `sre list` and shown as a tree by the *Open project* dialog of the GUI ([Opening a project](gui.md#opening-a-project)) and by the Open page of the [web front-end](web.md). This section gathers what decides which labs are listed, under which name, and in which order.

### What is a lab, and its name

- A **file lab** is any `.py` file of the tree (`s2/lab.py`, `sre/dhcp.py`).
- A **directory lab** is a directory holding a `srelab.py`, with its state directories next to it (`s4/tp_ssh/`); nothing below it is scanned.
- Any other directory only groups labs, as deep as you like (`class1/week3/tp_arp`). A directory without a lab below it is not listed.

The name of a lab is its path relative to the tree, with the `.py` of a file lab: it is what `sre start`, `sre set-exam --labs` and the web API take, and what the running lab name carries. The shipped labs live in `lab/sre/` (a symbolic link to `/usr/share/sysreseval/lab` on a Debian install: links to directories are followed); `sre update` replaces that directory and leaves the others alone.

**Symbolic links.** A link to a lab file, to a directory lab or to a directory of labs is followed, and a lab is listed under **each name that leads to it**: a course directory holds links to the labs it uses (`s4/dhcp.py -> ../sre/dhcp.py`), or to a whole directory of them (`s4/routing -> ../sre/routing`), and the labs are in the list in both places. Each name is a lab of its own for `sre start` and for the `titles.json` of the directory it is named in; a project carries the name it was started under. The one link that is not followed leads back to the directory it is in or to a directory above it, which would never end.

Directories that link to **each other** multiply the names, since every chain of links that does not come back is a path: eight directories that each link to the seven others are 109 600 of them. Beyond 100 000 directories walked, `sre list` and every command that looks a lab up by its name end with `'<directory>' has more than 100000 directories once its symbolic links are followed: look for directories that link to each other`. A tree of courses has a few hundred.

### Exam-only labs

A lab whose name, or the name of any directory above it, contains `_EXAM_`, `_OLD_`, `_DRAFT_`, `_TESTS_` or `_HIDDEN_` (`params.exam_only_affix`) is left out of `sre list` and of both pickers, and the directory is not even walked. It stays usable by the privileged commands (`sre start s4/ssh_EXAM_final.py`, `sre check`), by the instructors of the host (`admin_uids` / `admin_gids`) and by `sre set-exam --labs`, which is how an exam lab stays invisible until the exam starts, and how a draft stays out of the students' sight: see [Exam-only labs](exam.md#exam-only-labs). A student does not start such a lab by its name either: `sre start` and `sre restore` answer them that the lab does not exist (*A hidden lab* in [CLI](cli.md)).

A link whose name is not hidden, to a hidden lab or to a hidden directory, is listed: the students are given the lab under the name of the link (`s4/this_week -> _EXAM_final` lists `s4/this_week/paper.py`), and the hidden name stays refused to them. The full list, the one of the privileged callers, of the instructors of the host and of `sre set-exam --labs`, holds both names.

### Titles: `sre make-titles` and `titles.json`

The pickers show a lab by its `title` attribute (a string or a `tr()` text) instead of its file name once the titles are materialised: each directory of the tree may hold a `titles.json` mapping the local names of its entries (`"dhcp.py"`, `"tp_ssh"`) to a title, a plain string or a `{lang: text}` dict resolved in the language of the user. `sre make-titles -r /opt/sre/lab` (as root) imports every lab, exam-only ones included, and writes one file per directory; run it again after adding or renaming labs: a rerun keeps the options and the order of an existing file, replaces the titles of the labs found, drops the entries that name nothing on disk any more and appends the new labs by name. To keep titles written by hand in the file, run it with `-k` (`--keep-titles`): only the entries without a title get the one of their lab, and the computed options are replaced as usual. A lab without `title` is shown by its file name without `.py`. The title of a running project (the tab, the reports) comes from the lab itself through `info.json`, not from `titles.json`.

Every key starting with `@` is an option, never an entry. These are all of them; any other one is kept by `sre make-titles` and ignored, without a message:

| Option | Written by | What it holds |
|--------|------------|---------------|
| `"@sort"` | hand | The order of the entries: [The order of a directory](#the-order-of-a-directory-sort) |
| `"@subtitle…"` | hand | A line of text above a group of entries: [Groups of a manual order](#groups-of-a-manual-order-subtitles) |
| `"@flavors"`, `"@attributes"` | hand | The flavor the labs start with and the attributes the directory overwrites: [The flavor and the attributes of a lab in its directory](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes) |
| `"@weights"` | `sre make-titles` | [The weight of a lab](#the-weight-of-a-lab) |
| `"@engines"` | `sre make-titles` | The container engines of the labs that do not accept all of them, `{"my-lab.py": ["kathara", "kathara-kvm"]}`: `container_engines` in [Module-level Attributes](#module-level-attributes) |
| `"@languages"`, `"@save_restore"` | `sre make-titles` | [The details of a lab](#the-details-of-a-lab-its-languages-save-and-restore) |
| `"@disable_local_run"` | `sre make-titles` | [A lab started from the web site only](#a-lab-started-from-the-web-site-only) |

The options `sre make-titles` writes are computed from the labs and replaced at every run, those written by hand are kept as they are.

### The title of a directory

A directory of the tree is shown by its name unless the `titles.json` of its **parent** gives it a title, under the name of the directory: a plain string, or a `{lang: text}` dict resolved in the language of the user like the title of a lab. The title of `/opt/sre/lab/s4` is thus the `"s4"` entry of `/opt/sre/lab/titles.json`:

```json
{
  "s4":  {"en": "Semester 4",   "fr": "Semestre 4"},
  "sre": {"en": "Shipped labs", "fr": "TP fournis"}
}
```

A directory has no title of its own to read, so these titles are written by hand. `sre make-titles` never touches them (a rerun keeps the entry of a sub-directory as it is), and its option `-d` (`--directories`) prepares the files: every sub-directory of the tree is listed in the `titles.json` of its parent with `null` (shown by its name), and with `-r` the levels holding directories only, such as the lab root, get their file too. `sre make-titles -r -d /opt/sre/lab` then reports the sub-directories still without a title, file by file; replace a `null` by a title and the pickers show it. Without `-d` the command writes the labs only.

### The weight of a lab

On the web front-end a project is placed on one host of a pool, and the labs differ a lot: four idle machines for one, more than thirty routers for another. The **weight** of a lab tells the portal, before any project of the lab has run, how much one project loads a host: the sum of the weights of its machines, hidden ones included (they are containers like the others), 1 being one plain idle container. The portal turns it into memory and processors (`[pool] weight_memory_mb` / `weight_cpu` of `web.toml`) and drops it for what the projects of the lab really use once it has measured three of them (*The load of a host* in the web front-end documentation). A weight therefore only needs to be roughly right.

- A machine weighs the `weight` of its spec, else the weight of its image in `image_weights` of `params.py` (keyed by the short name of the image: `netdev13` for `sysreseval/netdev13:1.35`), else `default_machine_weight` (1).
- `sre check <lab>` prints the weight of every machine and of the lab.
- `sre make-titles` computes the weight of every lab it can build (without Docker, as `sre check` does) and stores them in the `titles.json` of the directory under the option `"@weights"`; `sre list --with-titles` gives each lab its `weight`. They are computed, never written by hand: every run replaces them, so run the command again when a lab gains machines or `image_weights` changes.
- The machines of a lab may depend on its `Flavor`: the weight computed is the one of the default flavor. Such a lab says its weight itself with the module attribute `lab_weight`, which wins over the sum (and is also the way out for a lab that cannot be built without Docker):

```python
# 6, 9 or 13 machines by the size of the network: the weight of the largest
lab_weight = 13
```

```json
{
  "@sort": "title",
  "@weights": {"dns1.py": 30, "static_routing.py": 13},
  "dns1.py": "DNS 1",
  "static_routing.py": {"en": "Static routing", "fr": "Routage statique"}
}
```

### The details of a lab: its languages, save and restore

Both pickers have a **Details** button (the *Open project* dialog of the GUI, the Open page of the web front-end): pressed, it shows beside each lab, in two columns at the right of the tree:

- the **languages** the lab exists in, as codes, the lab's own language first (`fr en`, `fr de en`);
- the word **save** (« sauvegarde », „Sichern“) on a lab whose projects can be saved and restored (`allow_save_restore = True`), and nothing on the others.

The button is remembered as the user left it, and it is not there while no lab of the list has either detail. (It was the *Languages* button before the second column: a user who had pressed that one finds this one pressed.) Both details are computed by `sre make-titles` into the `titles.json` of the directory, never read from the lab files when the list is shown: a directory without `titles.json` shows none.

**Languages.**

- `sre make-titles` computes the languages of every lab and stores them in the `titles.json` of the directory under the option `"@languages"`; `sre list --with-titles` gives each lab its `languages`. Like the weights they are computed, never written by hand: every run replaces them, so run the command again when a lab is translated into one more language.
- The first language is the `default_language` of the module (`'en'` when it sets none). The others, by code, are the languages the lab has a text in: those of `_TRANSLATIONS` that hold at least one translation (a table with nothing but `None` or empty texts, the placeholders of the translation tools, is not a language of the lab yet), those of the `title` (translations given inline: `tr("Exemple 1", en="Example 1")`), and those of the `informations` of the `NetScheme` when the lab can be built without Docker. These are the languages the Language menu offers once a project of the lab runs.
- A language is listed as soon as the lab has a text in it: nothing measures how much of the lab is translated.

```json
{
  "@languages": {"dns1.py": ["fr", "en"], "ospf.py": ["fr", "de", "en"]},
  "dns1.py": "DNS 1",
  "ospf.py": {"de": "OSPF: dynamisches Routing", "en": "OSPF: dynamic routing", "fr": "OSPF : routage dynamique"}
}
```

The title of `dns1.py` is one text for every language, so `titles.json` writes it as a string: only `"@languages"` says the lab exists in French and in English.

**Save and restore.**

- `sre make-titles` stores the labs whose module sets `allow_save_restore = True` under the option `"@save_restore"` of the `titles.json` of the directory, each with `true`; a lab that does not allow it is not listed (never `false`). `sre list --with-titles` gives those labs `"save_restore": true`. Like the weights and the languages it is computed, never written by hand: every run replaces it, so run the command again when a lab starts or stops allowing its projects to be saved.
- In the GUI the mark is the attribute of the lab alone. A lab that also sets `allow_local_save_restore = False` is marked like the others, although its **Save Project** entry only appears on a workstation that has the saved projects of the web site.
- On the web site the mark is shown only where saving works: a site with the saved projects (`[saves]` of `web.toml`), to a user with a personal account. Elsewhere (a site without them, an anonymous guest) the portal leaves it out of the list it sends, and a host that tells no language then has no Details button at all.

```json
{
  "@languages": {"dhcp.py": ["fr", "de", "en"], "dns1.py": ["fr", "de", "en"]},
  "@save_restore": {"dhcp.py": true},
  "dhcp.py": {"de": "DHCP: dynamische Host-Konfiguration", "en": "DHCP (Dynamic Host Configuration Protocol)", "fr": "DHCP (Dynamic Host Configuration Protocol)"},
  "dns1.py": "DNS 1"
}
```

Here the projects of `dhcp.py` can be saved, those of `dns1.py` cannot.

### A lab started from the web site only

A lab that sets the module attribute `disable_local_run = True` (`False` when the lab says nothing) is one students start through the web site, never at a workstation with the GUI:

```python
disable_local_run = True
```

**Who is refused.** A student at the host itself, which is what the GUI is: `sre` run in user mode through `sre-wrapper`, by a user who is not one of the instructors of the host. For that caller:

- `sre start` ends with `this lab can only be started from the web site`, before anything is created;
- `sre restore` ends the same way, from a file as from the saved projects (`--store`): the new project would be one started at the workstation. In the list of the saved projects (**File → Restore Project**) a save of such a lab is greyed, with that reason.

**Who is not concerned.**

- A **privileged caller**: `sre start <lab>` run by root.
- An **instructor of the host**: a member of `admin_uids` / `admin_gids` of `params.py`, the users allowed the instructors' commands. Their GUI lists and starts the lab like any other.
- The **web site**: a project started from the portal, by a student or by an instructor, on any host of the pool. The web agent names itself to `sre`, and a student cannot do the same from a workstation: what the environment says is ignored when sudo ran the command.
- The **labs of an exam**: `sre pre-start-exam` starts the labs `exam.json` lists whatever they say, at a workstation too. Whoever set the exam chose them.

The option is about who **starts** a project, not about where it is used. A project of such a lab that runs on the workstation a student sits at (started from the web site and placed there by the portal, or started by root) shows in their GUI like any other project they may open, with its terminals, its questions and its evaluation.

**In the *Open project* dialog** such a lab stays in the tree, greyed, with *(web site only)* after its title (« site web uniquement », „nur Website“) and a tooltip; it cannot be selected and the arrow keys step over it. The dialog knows it from `sre list --with-titles`, which gives the lab `"disable_local_run": true` in the list of a student at the host, and to nobody else. Like the details above, the list reads it in the `titles.json` of the directory, where `sre make-titles` stores the labs that set the attribute under the option `"@disable_local_run"`, each with `true` (computed at every run, never written by hand):

```json
{
  "@disable_local_run": {"kubernetes.py": true},
  "dns1.py": "DNS 1",
  "kubernetes.py": "Kubernetes"
}
```

So run `sre make-titles` on the directory when a lab starts or stops setting the attribute. Until then, and in a directory without `titles.json`, the lab is listed like the others and refused when the student starts it, with the message above: `sre start` reads the lab itself, and is the rule.

`sre check` says that the lab is started from the web site only, and fails on a value that is neither `True` nor `False` (`sre start` reads the truth of the value: a string, `"False"` too, would disable).

### The flavor and the attributes of a lab in its directory: `"@flavors"`, `"@attributes"`

The same lab file may be offered in several directories of the tree, and an instructor may want it to behave differently in each: started with a given [flavor](#flavor-class) without asking the students the form, without its hints, with another delay between two self-evaluations. Two options written by hand in the `titles.json` of a directory do it, without a copy of the lab file:

```json
{
  "@flavors": {
    "static_routing.py": {"network_size": "medium", "self_evaluation": "basic"},
    "vlan.py": "random"
  },
  "@attributes": {
    "*": {"no_hints": true},
    "static_routing.py": {"no_mark_on_self_grade": false, "delay_between_self_grade": 120}
  },
  "static_routing.py": {"en": "Static routing", "fr": "Routage statique"},
  "vlan.py": "VLAN"
}
```

**Which file speaks of a lab.** The `titles.json` of the directory the lab is **named** in, under its local name there, the one its title is written under (`"dhcp.py"`, `"tp_ssh"` for a directory lab): for the lab `s4/static_routing.py`, the entry `static_routing.py` of `/opt/sre/lab/s4/titles.json`. Links are not resolved, and the options of a directory are not inherited by its sub-directories. A course directory made of symbolic links to the shipped labs therefore has its own settings, while the shipped entries keep the values of the lab files:

```bash
mkdir /opt/sre/lab/s4
ln -s ../sre/static_routing.py /opt/sre/lab/s4/static_routing.py
sre make-titles /opt/sre/lab/s4          # then write the two options in /opt/sre/lab/s4/titles.json
```

Two links to one lab file in one directory, each with its entry, give two variants of the lab. A link to a **directory lab** does the same (`ln -s ../sre/tp_ssh s4/tp_ssh`): the lab is listed under each of its names, and the entry `tp_ssh` of `/opt/sre/lab/s4/titles.json` speaks of the one of `s4`. A lab started by its path (`sre start -p`, `--debug-project`) is named by the real path of its file: it gets the settings of the directory the file is in.

**`"@flavors"`: the flavor a lab starts with.** The value of an entry is either the name of a preset of the `Flavor` class of the lab (`Flavor.fixed = Flavor(...)` in its file) or a table of field values, the fields left out keeping the defaults of the dataclass (`{}`: the default flavor). A lab with an entry starts with that flavor and **never asks its form**, whatever `flavor_form_at_startup` says, for a student in the GUI or on the web site as for a privileged caller. `allowed_by_user()` is not asked: like a preset, the entry is the choice of who wrote the file. `null` is no entry. What decides the flavor of a start, first match:

1. a preset named by a privileged caller (`--set-flavor-name`) or by an exam (`sre set-exam --labs lab:preset`, the preset of an exam of the web site);
2. the values a privileged caller gives (`--flavor`, `--flavor-json`); a student who gives values to a lab whose entry has a flavor is refused (`the flavor of this lab is set: it cannot be started with another one`); the web site gives none with the start of an exam project, whatever the browser of the student sent, and an exam project is always a project started for the exam (a project of the lab that the student started before it, with the values of the form, is not taken as theirs);
3. the data of another project (`-d`, which carry their flavor) or a `data_version` (which takes none), for a privileged caller;
4. the flavor of the entry;
5. the form of the lab for a student when `flavor_form_at_startup` is true, else the default `Flavor()`.

So the lab of an exam listed without a preset starts with the flavor of its entry. The field values are checked against the dataclass: the name of each field, and its value when the field is annotated `bool`, `int`, `float`, `str` or `Literal[...]` (true or false, a whole number, a number, a string, one of the values); a field with another annotation takes the value as it is.

**`"@attributes"`: attributes of the lab file overwritten.** The key of an entry is the local name of a lab, or `"*"` for every lab of the directory; its value is a table `{attribute: value}`. For each attribute the table of the lab wins over `"*"`, which wins over the lab file. The attributes that may be written there (see [Module-level Attributes](#module-level-attributes) for what each does):

| Value | Attributes |
|-------|------------|
| `true` or `false` | `no_hints`, `hint_penalties_by_order`, `no_mark_on_self_grade`, `allow_self_grade`, `hide_potential_penalty_grades_in_self_grade`, `eval_before_exit`, `display_marks_in_auto_evaluations`, `use_numerical_marks`, `allow_user_states`, `flavor_form_at_startup`, `show_link_states`, `export_kathara_project`, `export_schema_pdf`, `disable_local_run` |
| a whole number, 0 or more | `delay_between_self_grade`, `max_self_grades_in_exam`, `eval_interval_without_exam_mode`, `max_hint_level` (the highest level of the hints offered) |
| a number above 0 | `maximum_mark` |
| a list of non-empty strings | `archive_dirs` (the list replaces the one of the lab file) |
| the penalties of the hints: a list, or a table of lists | `hint_penalties`, written as in a lab file: `["20%", "35%"]`, `[0.5, 1]`, `{"self": ["10%"], "exo": [1, 2]}`; `[]` makes the hints of a lab free again. With `hint_penalties_by_order` a directory can give a cost to the hints of a lab whose file declares none |
| the messages of the hints: a text, or a list of texts, a text being a string or a table `{language: string}` | `hint_messages`, the text shown beside the button of the hints ([The words beside the hint button](#the-words-beside-the-hint-button--hint_messages)): `"This hint costs {penalty}."`, `[{"en": "…", "fr": "…"}, "…"]`; `""` gives back the sentence of `sre` to a lab whose file has messages |
| a period: a number of seconds, 0 or more, or `"90s"`, `"30m"`, `"4h"`, `"2d"`, `"infinity"` | `hint_transfer_period`: `"infinity"` for the labs of a graded session, `0` for a directory whose labs take no hint from another project (where the hints are free they take none, whatever it says) |
| the path of a Python script, or `""` | `adjust_parameters`: the script run when a project of the lab starts ([Parameters adjusted at the start of a project](#parameters-adjusted-at-the-start-of-a-project-adjust_parameters)); a relative path is relative to the directory of this `titles.json`, `""` means no script for a lab whose file names one |

The value is set on the module of the lab right after its import, by every command that loads the lab, so the lab behaves as if its file said so. An attribute that the lab file reads itself while it is imported (in a class body, in a default argument) is not concerned: that code ran before. Any other attribute (`allow_save_restore`, `save_key`, `shared_path`, `title`, the images…) is refused there.

**When a change takes effect.** The file is read by every command, like the lab file. A new project gets the settings at its start; a **running project follows the file**: its next command applies the attributes of the moment (an evaluation counts the hints or not, shows the marks or not, by what the file says then), and its `info.json`, which is what the GUI and the web pages show (the hint buttons, the interval of the automatic evaluations, the states a student may apply…), is written again at its next evaluation. The flavor of a project is the one it started with: `"@flavors"` is read by `sre start` alone.

**A file with a fault.** A `titles.json` that is missing, cannot be read or is no JSON object gives no flavor and no attribute, as it gives no title: the labs are the ones of their files. In a file that can be read, a faulty entry **for the lab** (an option that is no table, an unknown attribute, a value of the wrong kind, an unknown preset or field, a value its field does not take, a flavor for a lab without `Flavor`) ends the command: a privileged caller reads the file and the fault (`sre: /opt/sre/lab/s4/titles.json: "@attributes", *: no_hints = 'yes': true or false is expected`), a student one line, `this lab cannot be used: the settings its directory gives it are not valid`. A faulty flavor stops the starts of that lab only, and never a project that runs; a faulty attribute stops every command of the lab, as a lab file that no longer loads does, except `sre stop`: a project can always be closed. The entry of another lab stops nobody else.

**Checking a directory.**

- `sre check /opt/sre/lab/s4/static_routing.py` checks the lab as it is in that directory (the path as it is given, links not resolved): one line per attribute overwritten, with the value of the lab file, one for the flavor; the lab is then built and graded **with that flavor**, and a faulty entry fails the check. A `titles.json` that cannot be read is named.
- `sre make-titles` keeps both options as they are written, and looks at each lab as it is in its directory: the weight (`"@weights"`) and the languages are those of the lab built with the flavor of its entry, and the labs of `"@disable_local_run"` those the directory makes web-only, so run it again after changing `disable_local_run` there. It warns on stderr of every fault of the two options, and of an entry that names no lab of the directory; it corrects nothing.

**Archives graded again.** `sre re-eval -s <lab>` grades with the lab as it is in the directory of the path given: the attributes its `titles.json` overwrites are applied, and named once on stderr (`static_routing.py: graded with what /opt/sre/lab/s4/titles.json overwrites in the lab file: no_hints = True`). `sre check-eval` without `-s` takes the path the archive recorded, which is the one the project started from. To grade with the lab file alone, give its path in a directory that sets nothing.

### Parameters adjusted at the start of a project: `adjust_parameters`

The lab file and the `titles.json` of its directory say the same thing to everybody. A lab may also name a **script that is run when a project starts** and decides, for that project alone, some of the attributes of the lab and its flavor: numerical grades for one group and letters for another, the first level of the hints only for the students of an experiment, a larger network for the second-year students, no self-evaluation after a date.

```python
adjust_parameters = "../_HIDDEN_tools/conditions.py"
```

in the lab file, the path being relative to the directory the lab file is really in (a link to the lab names the script its target names). Or in the `titles.json` of a directory, for one lab or for all of them, the path being relative to the directory of that `titles.json`:

```json
{
  "@attributes": {
    "*": {"adjust_parameters": "../_HIDDEN_tools/conditions.py"},
    "dns1.py": {"adjust_parameters": ""}
  }
}
```

As for every attribute, the `titles.json` wins over the lab file; `""` there means no script, for a lab whose file names one. An absolute path is accepted too. The script must be a file of the directories lab files are taken from (`/opt/sre/lab` and the other entries of `params.authorized_src_dir`): it is code of the lab tree, written and protected like a lab file.

**Keep the script out of the list of labs.** Every `.py` file of the lab tree is listed as a lab, a script included: the students would see its name in both pickers (starting it fails, it is no lab). So the script goes where the list does not look: in a directory, or under a file name, that holds `_HIDDEN_` or another of the [names left out of the list](#exam-only-labs) (`_HIDDEN_tools/conditions.py` above, or `tools/_HIDDEN_conditions.py`). `sre check` tells when the script of a lab is listed, with the name the students see.

**The script** defines one function, which is told about the project that starts and returns what it adjusts:

```python
# /opt/sre/lab/_HIDDEN_tools/conditions.py
import hashlib


def adjust_parameters(context):
    if context.privileged or context.debug_project:
        return None                                   # an instructor's project: the lab as it is
    half = int(hashlib.sha256(context.user.encode()).hexdigest(), 16) % 2
    if half:
        return {"no_mark_on_self_grade": False, "max_hint_level": 1}
    return {"no_hints": True, "flavor": "medium"}
```

`context` has these fields, all read-only:

| Field | Value |
|-------|-------|
| `user` | The login the project is for: the Unix login at a workstation, the login of the web site |
| `lab` | The lab as it is listed (`sre/dhcp.py`), or its path for a lab started by path |
| `lab_file` | The lab file, links resolved |
| `origin` | `"local"` for a project started at the host itself, `"web"` for one of the web site |
| `hostname` | The name of the host the project runs on |
| `privileged` | `True` when the project is started by root or by an instructor: at the host, a command that is not a student's; on the web site, a project an instructor starts in instructor mode, in debug mode or with a container engine they chose. `False` for a student's own start and for the project of an exam, at the host and on the web site alike (`user` is the student) |
| `debug_project`, `instructor_mode` | The project is a debug project, is started in instructor mode |
| `exam` | The project is started for an exam: the host is in exam mode, or the project is the one of an exam of the web site |
| `restore` | The project is restored from a save |
| `now` | When the project starts (a `datetime`, local time) |
| `attributes` | The attributes a script may set that the lab has, with the values the lab file and the `titles.json` give them |
| `flavor` | The flavor the `titles.json` gives the lab (the name of a preset or a table), else `None` |
| `module` | The module of the lab, to read anything else in it |

Anything else is the script's to find: a list of logins in a file beside it, the groups of the user in the directory of the site, the day of the week. `lab/sre/_HIDDEN_tools/hints_by_year.py` is a complete example, which reads the year of the student in an LDAP directory: see [In a script run when a project starts](features.md#in-a-script-run-when-a-project-starts). The role and the groups of a user of the web site are not given.

The function returns `None` (or `{}`): nothing adjusted, or a table. Its keys are the attributes that [`"@attributes"`](#the-flavor-and-the-attributes-of-a-lab-in-its-directory-flavors-attributes) accepts, each with a value of the same kind (`adjust_parameters` itself excepted), and `"flavor"`: the name of a preset of the `Flavor` class of the lab or a table of field values, as an entry of `"@flavors"`. Any other key, and a value of another kind, is a fault.

**What the answer does.** The attributes are set on the module of the lab before anything reads it, so the project starts as if the lab file said so, and they hold **for the whole life of the project**: they are kept in the project (`.private/adjusted_parameters.json`, a file of the account closed to the students) and every later command of the project sets them again, over what the lab file and the `titles.json` say at that time. So, for each attribute: the lab file, then the `titles.json`, then the script. An attribute the script did not name still follows the two files while the project runs. The script itself is **never run again** for that project: a change of the script, or of the list it reads, reaches the projects started afterwards.

The flavor of the answer takes the place of the one `"@flavors"` gives, in the same order: a preset named by a privileged caller or by an exam, the values a privileged caller gives, a data file and a `data_version` win over it; a lab given a flavor by its script asks no form, and a student who gives values is refused (`the flavor of this lab is set: it cannot be started with another one`). Like a preset, it is not submitted to `allowed_by_user()`.

**When it runs.** At `sre start` (the GUI, the web site, the exam starts of `sre pre-start-exam`) and at `sre restore`: a save file is the student's to write, so the parameters of the saved project are not taken from it; the script is asked again, with `context.restore` true, and the flavor stays the one of the saved data. A lab that asks its flavor form starts in two steps, so its script is called twice: it must give the same answer for the same project (draw nothing at random: derive a group from the login, as above) and leave nothing behind. A project that was running before its lab got a script is not concerned.

The script is imported in the `sre` command, where the lab file is, with `lib/` on its path: on a host whose engine needs no root (Podman, kathara-kvm), after root was given up for good.

**A fault refuses the start.** A script that is missing, is outside the lab directories, does not load, defines no `adjust_parameters(context)`, raises, or returns something that is not such a table: no project starts with parameters nobody chose. Nothing is created. A privileged caller reads the script and the fault (`sre: adjust_parameters: the script /opt/sre/lab/_HIDDEN_tools/conditions.py failed: KeyError: 'alice' (line 12)`), a student one line: `this lab cannot be used: the script that adjusts its parameters failed`. The same holds for a restore. A project whose kept file can no longer be used (changed by hand, or an attribute a later version refuses) answers `this project cannot be used: the parameters adjusted at its start are not valid` to every command except `sre stop`: a project can always be closed.

**Trying a script.** `sre check <lab>` loads the script and asks it for the caller; `--for-user <login>`, which may be repeated, also asks it for that login as a student who starts the lab at the host:

```console
$ sre check /opt/sre/lab/s4/dhcp.py --for-user alice --for-user bob
  ok  adjust_parameters: /opt/sre/lab/_HIDDEN_tools/conditions.py, run when a project of the lab starts
  ok  adjust_parameters, for the caller: nothing adjusted
  ok  adjust_parameters, for the student 'alice': max_hint_level=1; no_mark_on_self_grade=false
  ok  adjust_parameters, for the student 'bob': no_hints=true; flavor="medium"
```

A fault fails the check, since every start would be refused. A script the students would see in the list of labs is told on a line of its own (`--  adjust_parameters: the script is a file of the lab tree, and the students see it in the list of labs as 'tools/conditions.py': …`): a remark, the check goes on. The rest of the check is the lab as its file and the `titles.json` give it: what one answer changes is not built. `sre make-titles` never runs a script (it has no user to ask for): the weights, the languages and the marks of the pickers are those of the lab file and of the `titles.json`, and it warns of a lab whose script is not found.

**What an instructor sees afterwards.** Each archive of an evaluation of such a project holds what was adjusted (the key `adjusted_parameters`: the attributes, the flavor when the project started with the one of the script, the script that answered), so that a grade can always be read with the conditions it was obtained under:

- `sre cat --grades` prints it, and the view of an archive file on the web site;
- the spreadsheets of `sre sheet` and of `sre outline` have a column for it (`no_hints=true; flavor="medium"`), when an evaluation of the lab has it;
- the screen of the grades of a project in `sre watch` has a line *Adjusted at the start of the project*;
- on the web site, the dialog of an evaluation of the Watch page and of the Archives page lists the parameters and names the script.

Nothing of it is written in the PDF reports, which are for the students, nor in `info.json`, nor in anything a student is sent: a student sees what the parameters do (a button that stops at the first hint, points in place of letters), not that a script chose them, nor what the others got.

**Archives graded again.** `sre re-eval` and `sre check-eval` grade each archive with the parameters it records: they are set on the lab for that archive alone, over the lab file and the `titles.json` of the path given, and the new archive keeps the record as it was. Two archives of one lab with different parameters are graded each with its own in one run. The script is not asked again. `sre re-eval` ends with the number of archives graded so; an archive whose record cannot be used is skipped with an `error:` line.

Limits: the script decides at the start and never afterwards (to change the conditions of a running project, change the lab file or the `titles.json`, for the attributes the script did not set, or have the project started again). The pickers show the lab as its files give it: a lab the script closes to the workstations (`disable_local_run`) is not greyed in the *Open project* dialog; the start is refused. The weight of a lab in the load of a pool host is the one of the flavor of its files.

### The order of a directory: `"@sort"`

Written by hand in the `titles.json` of a directory, the reserved key `"@sort"` chooses the order of the entries of that directory, the same in the GUI and on the web (every key starting with `@` is an option, never an entry):

| Value | Order of the entries |
|-------|----------------------|
| `"name"` | By file name, byte-wise (capitals first). The default. |
| `"title"` | By title in the language of the user (the language priority of the GUI, the language of the page on the web): case and accents ignored, numbers compared as numbers so that "TP 2" comes before "TP 10"; an entry without title sorts by its name. |
| `"manual"` | The entries of the file in their order, then the unlisted ones by name. Subtitles may cut the list into groups (see *Groups of a manual order* below). |

In every mode the sub-directories come first, then the labs (inside each group, when a manual order has subtitles). A directory without the option takes the one of the nearest ancestor: `/opt/sre/lab/titles.json` sets the whole tree, a sub-directory may override it. A key may also name a sub-directory, with a title (shown instead of the directory name, see above) or `null` (listed for its place in the manual order only); this is the way to order a level that holds directories only, such as the root. An unknown value is ignored; `sre make-titles` warns about it and keeps the file as it is.

```json
{
  "@sort": "manual",
  "sre":               {"en": "Shipped labs",   "fr": "TP fournis"},
  "s4":                null,
  "static_routing.py": {"en": "Static routing", "fr": "Routage statique"},
  "tp_ssh":            null
}
```

What the pickers receive is `sre list --with-titles`: the tree flattened in display order, a directory entry before its content, each entry with its `title`, its `kind` (`dir` / `lab`) and the `sort` mode it is placed by; the front-ends keep that order and only sort the `"title"` mode themselves (see `sre list` and `sre make-titles` in the [CLI reference](cli.md)).

### Groups of a manual order: subtitles

In a directory whose order is `"manual"` (set in its own `titles.json` or taken from an ancestor), subtitles cut the list into groups. A subtitle is a key starting with `@subtitle`, written **among the entries**, at the place where it is shown; its value is its text, a plain string or a `{lang: text}` dict resolved in the language of the user like a title. It heads the entries that follow it in the file, up to the next subtitle:

```json
{
  "@sort": "manual",
  "@subtitle addressing": {"en": "Addressing", "fr": "Adressage"},
  "dhcp.py":              "DHCP",
  "dns1.py":              "DNS 1",
  "@subtitle routing":    {"en": "Routing", "fr": "Routage"},
  "static_routing.py":    {"en": "Static routing", "fr": "Routage statique"},
  "ospf.py":              "OSPF"
}
```

Both pickers then show a row *Addressing* above the DHCP lab and a row *Routing* above the static routing lab. A subtitle is a row of text only: it cannot be selected, opened or folded, and it changes neither the name nor the path of a lab.

- **Each subtitle needs a key of its own.** JSON allows a key once per file: what follows `@subtitle` is free and only tells the keys apart (`"@subtitle 1"`, `"@subtitle routing"`); it is never shown. Of two subtitles written under the same key, only the last one is read; `sre make-titles` warns about a key written twice.
- The entries written before the first subtitle form a first group without subtitle.
- The entries the file does not list come last, by name, as in any manual order: they end the last group. To keep them apart, end the file with a subtitle of their own (`"@subtitle other": "Other labs"`).
- A directory holding both sub-directories and labs is shown group by group, each group with its sub-directories first, then its labs.
- A group with nothing to show has no row: a group of exam-only labs does not appear to the students, nor a group whose labs are gone.
- A subtitle without text (`null`, an empty string) is ignored, and so are the subtitles of a directory whose order is `"name"` or `"title"`: those orders are not the one of the file.

`sre make-titles` keeps each subtitle at its place when it is run again. The labs it adds go to the end of the file, hence into the last group: move their line to the group they belong to.

### A text for a directory: `README.md`

A directory of the tree may hold a `README.md`: a few lines of markdown telling the students what its labs are for (which lab for which session, the prerequisites, where the handout is). Both pickers show it **under the lab tree** while the user browses that directory:

- when the picker opens: the `README.md` at the top of the tree (`/opt/sre/lab/README.md`);
- when a directory is opened (in the GUI, also when it is selected): its own `README.md`;
- when a directory is closed: the one of the directory holding it;
- when a lab is selected: the one of the directory of the lab.

A directory without `README.md` shows nothing: the pane disappears, the text of a directory above it is never shown in its place.

```
/opt/sre/lab/
├── README.md            ← shown first: "Pick the directory of your course…"
├── README.fr.md         ← … to the users whose language is French
├── titles.json
├── s4/
│   ├── README.md        ← shown when s4 is opened, and while one of its labs is selected
│   ├── tp_ssh/srelab.py
│   └── arp.py
└── sre/                 ← no README.md: nothing under the tree
    └── dhcp.py
```

**Languages.** `README.md` is the text of everybody; a `README.<lang>.md` next to it (`README.fr.md`, `README.en.md`: a two or three letter language code) is the text of the users of that language. A user reads the variant of their language (the first language of the priority of the GUI, the language of the page on the web), else `README.md`, else the variant of another language they know, else any variant. A directory may have variants only.

**Rules.**

- The names are exact, capitals included: `readme.md`, `README.txt` and `README.FR.md` are ignored.
- The text is markdown rendered like the Informations text of a lab: headings, lists, tables, fenced code. It is plain text for everybody, the `instructor()` fragments and the `@@…@@` markers of a lab file mean nothing here.
- Links must be absolute (`https://…`); they open in the browser of the user. No file of the lab tree is served: an image can only be a `data:` URI. On the web site the text is held to *What a text may hold on the web site* above.
- A file bigger than 64 KiB (`params.lab_readme_max_size`), empty or unreadable by the `sre` user is not shown.
- Only the directories listed have a text: an exam-only directory (`_DRAFT_`, `_EXAM_`…) shows its `README.md` to those who are listed it (an instructor in the debug mode of the web Open page), a directory without any lab below is not listed at all, and the inside of a directory lab is never read (a `README.md` next to a `srelab.py` stays private).
- Like the labs, the files must be readable by the `sre` user; nothing else has to be done (`sre make-titles` ignores them, no service is restarted). The web front-end keeps the lab list a minute or two (`lab_list_cache_ttl` of the agents, `labs_cache_ttl` of the portal), so a new text appears there after that delay.

The texts travel with the lab list: `sre list --with-titles --with-readmes` adds them to the directory entries (see the [CLI reference](cli.md)).
