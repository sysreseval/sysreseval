"""Offline tests of the RIP lab (lab/sre/rip.py): nine sites, one per part.

No Docker and no FRR: a small model of the sites (``World``) interprets the FRR configuration the lab itself
writes — the frr.conf files of the ``initial`` state, then the vtysh sessions of any other state (``final``,
``solve_partN``), or a few commands a student would type —, runs the distance-vector algorithm with the rules
of ripd (split horizon, poisoned reverse, output offsets, ECMP, authentication, redistribution, a rogue
speaker believed on any RIP interface) in every site, and renders the outputs the grader reads: ``show ip
rip``, ``show ip rip status``, ``ip -j route``, ``ip -j -6 route``, the pings and the document of the hidden
probe.  Covers the data, the topology, the state ops, the two-pass grading contract (nothing done: 0; the
final state: 100 + 6 bonus points; each part alone gives its points and nothing else; variants), the texts
and the replay of the captures of a live run (tests/mock_data/rip/untouched.json, final.json).
"""
import ast
import datetime
import importlib.util
import json
import re
import sys
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import has_instructor, markdown_to_html

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

import rip_probe  # noqa: E402
from frr import parse_kernel_routes, parse_rip_routes, parse_rip_status  # noqa: E402
from rip import RIP_PROBE_PATH, rip_window  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / 'rip.py'
_MOCK_DIR = _REPO / 'tests' / 'mock_data' / 'rip'
DEFAULT = '0.0.0.0/0'
INFINITY = 16
PART_MAXIMA = [9, 14, 13, 10, 11, 10, 15, 18, 6]           # part 9: bonus


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('rip_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _holds_address(text, address):
    """An address as a whole: 10.56.2.16 is also the beginning of 10.56.2.165."""
    return re.search(rf'(?<![0-9.]){re.escape(address)}(?![0-9])', text) is not None


def _text(t, lang='fr'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, step, machine):
    return [str(op) for op in ops.get((step, machine), []) if isinstance(op, str)]


def _files(ops, step, machine):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for op in ops.get((step, machine), []) if not isinstance(op, str)}


def _vtysh_commands(command):
    """The configuration lines of a `vtysh -c "configure terminal" -c ... -c "end" -c "write"`."""
    lines = re.findall(r'-c "([^"]*)"', command)
    assert lines[0] == 'configure terminal' and lines[-2:] == ['end', 'write'], command
    return lines[1:-2]


def _routers_of(lab, site):
    return [r for r in lab.ROUTER_IFACES if lab.site_of(r) == site]


# ---------------------------------------------------------------------------
# a model of the sites: FRR configuration -> what the grader reads
# ---------------------------------------------------------------------------


class Router:
    def __init__(self, name, lab, data):
        self.name = name
        self.nets = list(lab.ROUTER_IFACES[name])                           # index = eth number
        ips = data.ips6 if lab.site_of(name) == lab.IPV6_SITE else data.ips
        self.ips = {net: getattr(ips, lab.addr_attr(name, net)) for net in self.nets}
        self.rip = False
        self.version2 = False
        self.statements = []            # `network` statements, as written
        self.enabled = set()            # networks RIP runs on
        self.timers = (30, 180, 120)
        self.passive = set()
        self.poisoned = set()
        self.deaf = set()               # `ip rip receive version none`
        self.md5 = set()                # `ip rip authentication mode md5`
        self.chain_of = {}              # network -> key chain name
        self.string_of = {}             # network -> `ip rip authentication string`
        self.key_chains = {}            # name -> {key id: secret}
        self.static = {}                # prefix -> gateway (FRR static routes)
        self.kernel_static = {}         # prefix -> gateway (routes added with `ip route add`, proto boot)
        self.redistribute_static = None
        self.default_originate = False
        self.offsets = {}               # network -> metric added on output
        self.acls = set()
        self.ecmp = False
        self.ripng = set()

    def eth(self, net):
        return f"eth{self.nets.index(net)}"

    def net_of(self, interface):
        return self.nets[int(interface[3:])]

    def key(self, net):
        """(key id, secret) the router signs with on *net*, or None."""
        if net not in self.md5:
            return None
        if net in self.string_of:
            return (1, self.string_of[net])
        keys = self.key_chains.get(self.chain_of.get(net), {})
        return min(keys.items()) if keys else None

    def configure(self, lines):
        """Interpret vtysh configuration lines (the subset the lab and its solutions use)."""
        mode = []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith('!') or line.startswith('log file'):
                continue
            words = line.split()
            if line in ('exit', 'end'):
                mode = mode[:-1] if line == 'exit' else []
            elif words[:2] == ['key', 'chain'] and not mode:
                mode = [('chain', words[2])]
                self.key_chains.setdefault(words[2], {})
            elif words[0] == 'key' and mode and mode[-1][0] == 'chain':
                mode = mode + [('key', int(words[1]))]
            elif words[0] == 'key-string' and mode and mode[-1][0] == 'key':
                self.key_chains[mode[0][1]][mode[-1][1]] = words[1]
            elif words[0] == 'interface' and not mode:
                mode = [('interface', self.net_of(words[1]))]
            elif mode and mode[-1][0] == 'interface':
                net = mode[-1][1]
                if line == 'ip rip split-horizon poisoned-reverse':
                    self.poisoned.add(net)
                elif line == 'ip rip authentication mode md5':
                    self.md5.add(net)
                elif words[:4] == ['ip', 'rip', 'authentication', 'key-chain']:
                    self.chain_of[net] = words[4]
                elif words[:4] == ['ip', 'rip', 'authentication', 'string']:
                    self.string_of[net] = words[4]
                elif line == 'ip rip receive version none':
                    self.deaf.add(net)
                else:
                    raise AssertionError(f"{self.name}: unknown interface command {line!r}")
            elif words[:2] == ['ip', 'route'] and not mode:
                self.static[str(IPv4Network(words[2]))] = IPv4Address(words[3])
            elif words[0] == 'access-list' and not mode:
                assert words[2:] == ['permit', 'any'], line
                self.acls.add(words[1])
            elif line == 'router rip' and not mode:
                mode, self.rip = [('rip',)], True
            elif line == 'router ripng' and not mode:
                mode = [('ripng',)]
            elif mode and mode[-1][0] == 'ripng':
                assert words[0] == 'network', line
                self.ripng.add(self.net_of(words[1]))
            elif mode and mode[-1][0] == 'rip':
                self._router_rip(line, words)
            else:
                raise AssertionError(f"{self.name}: unknown command {line!r} in mode {mode}")

    def _router_rip(self, line, words):
        negate = words[0] == 'no'
        if negate:
            words = words[1:]
        if words == ['version', '2']:
            self.version2 = not negate
        elif words[0] == 'network':
            target = words[1]
            if negate:
                self.statements.remove(target)
            elif target not in self.statements:          # a statement given twice is one statement
                self.statements.append(target)
            self.enabled = set()
            for statement in self.statements:
                if statement.startswith('eth'):
                    self.enabled.add(self.net_of(statement))
                else:
                    self.enabled |= {net for net, ip in self.ips.items() if ip.ip in IPv4Network(statement)}
        elif words[:2] == ['timers', 'basic']:
            self.timers = tuple(int(w) for w in words[2:5])
        elif words[0] == 'passive-interface':
            (self.passive.discard if negate else self.passive.add)(self.net_of(words[1]))
        elif words[:2] == ['redistribute', 'static']:
            self.redistribute_static = None if negate else (int(words[3]) if words[2:3] == ['metric'] else 1)
        elif words == ['default-information', 'originate']:
            self.default_originate = not negate
        elif words[0] == 'offset-list':
            acl, direction, metric, interface = words[1:5]
            assert acl in self.acls and direction == 'out', line
            self.offsets[self.net_of(interface)] = int(metric)
        elif words == ['allow-ecmp']:
            self.ecmp = not negate
        else:
            raise AssertionError(f"{self.name}: unknown router rip command {line!r}")


class Path_:
    """One path of a RIP table."""

    def __init__(self, metric, code, sub, net=None, via=None, source=None, nexthop=None, shown=None):
        self.metric, self.code, self.sub = metric, code, sub
        self.net, self.via, self.source, self.nexthop = net, via, source, nexthop
        # metric printed by `show ip rip` when it differs from the announced one: a redistributed
        # route is listed with 1 in the router's own table, `metric M` applies to its updates
        self.shown = metric if shown is None else shown

    def key(self):
        return (self.metric, self.code, self.sub, self.net, self.via)


class World:
    """The routers of every site, configured from what the lab writes."""

    def __init__(self, lab, ns, state=None):
        self.lab, self.ns, self.d = lab, ns, ns.data
        self.routers = {name: Router(name, lab, ns.data) for name in lab.ROUTER_IFACES}
        self.probe_uptime, self.probe_heartbeat_age, self.probe_answers = 600.0, 0.4, True
        self.rogue = True               # False: no update of the intruder received (yet, or filtered)
        self.unheard = set()            # (router, network): RIP just enabled, no update sent yet
        self.running_config = {}        # router -> `show running-config` (else a stub without any block)
        initial = _state_ops(ns, 'initial')
        for name, router in self.routers.items():
            router.configure(_files(initial, 1, name)['/etc/frr/frr.conf'].splitlines())
        if state:
            self.apply_state(state)

    def apply_state(self, state):
        """The vtysh configuration sessions of *state*, in step order (clear ip rip and the waits change
        nothing in the model)."""
        ops = _state_ops(self.ns, state)
        for step, name in sorted(ops):
            for command in _cmds(ops, step, name):
                if command.startswith('vtysh -c "configure terminal"'):
                    self.routers[name].configure(_vtysh_commands(command))
                else:
                    assert command in ('vtysh -c "clear ip rip"',) or command.startswith('sleep '), command
        return self

    def configure(self, router, *lines):
        self.routers[router].configure(lines)
        return self

    # -- addressing -------------------------------------------------------------

    def prefix(self, net):
        return str(getattr(self.d.nets, net))

    def link_up(self, link, sender, receiver):
        """*receiver* accepts on *link* the updates of *sender*."""
        a, b = self.routers[sender], self.routers[receiver]
        if link not in a.enabled or link not in b.enabled or link in a.passive or link in b.deaf:
            return False
        return a.key(link) == b.key(link)

    # -- distance vector --------------------------------------------------------

    def local_paths(self, router):
        r, paths = self.routers[router], {}
        if not r.rip:
            return paths
        for net in r.enabled:
            paths[self.prefix(net)] = [Path_(1, 'C', 'i', net=net)]
        if r.default_originate:
            paths[DEFAULT] = [Path_(1, 'R', 'd')]
        if r.redistribute_static is not None:
            for prefix, gateway in r.static.items():
                paths.setdefault(prefix, [Path_(r.redistribute_static, 'S', 'r', nexthop=str(gateway), shown=1)])
        return paths

    def announcement(self, tables, router, link):
        """{prefix: metric} *router* sends on *link*."""
        r, out = self.routers[router], {}
        for prefix, paths in tables[router].items():
            learned_here = any(p.via is not None and p.net == link for p in paths)
            own_link = paths[0].via is None and paths[0].code == 'C' and prefix == self.prefix(link)
            if learned_here or own_link:
                if link in r.poisoned:
                    out[prefix] = INFINITY
                continue
            out[prefix] = min(INFINITY, paths[0].metric + r.offsets.get(link, 0))
        return out

    def tables(self):
        """{router: {prefix: [Path_]}} at the fixed point (the sites never exchange anything)."""
        d, lab = self.d, self.lab
        rogue_router = lab.NETWORKS[lab.ROGUE_LAN][0]
        tables = {name: self.local_paths(name) for name in self.routers}
        for _round in range(40):
            new = {}
            for name, router in self.routers.items():
                local = self.local_paths(name)
                candidates = {}
                if router.rip:
                    for link, ends in lab.LINKS.items():
                        if name not in ends:
                            continue
                        peer = ends[0] if ends[1] == name else ends[1]
                        if not self.link_up(link, peer, name):
                            continue
                        source = str(self.routers[peer].ips[link].ip)
                        for prefix, metric in self.announcement(tables, peer, link).items():
                            if metric + 1 < INFINITY:
                                candidates.setdefault(prefix, []).append(
                                    Path_(metric + 1, 'R', 'n', net=link, via=peer, source=source, nexthop=source))
                    # the rogue speaker is believed on any interface RIP runs on, a passive one included
                    rogue_lan = lab.ROGUE_LAN
                    if (self.rogue and name == rogue_router and rogue_lan in router.enabled
                            and rogue_lan not in router.deaf and router.key(rogue_lan) is None):
                        rogue = str(d.ips.intruder.ip)
                        candidates.setdefault(str(d.nets.ghost), []).append(
                            Path_(2, 'R', 'n', net=rogue_lan, via='intruder', source=rogue, nexthop=rogue))
                table = dict(local)
                for prefix, paths in candidates.items():
                    if prefix in local:
                        continue
                    best = min(p.metric for p in paths)
                    kept = [p for p in paths if p.metric == best]
                    table[prefix] = kept if router.ecmp else kept[:1]
                new[name] = table
            if all({p: [x.key() for x in v] for p, v in new[n].items()}
                   == {p: [x.key() for x in v] for p, v in tables[n].items()} for n in new):
                return new
            tables = new
        raise AssertionError("the routing tables do not converge")

    # -- kernel tables ----------------------------------------------------------

    def kernel(self, router, tables):
        """ip -j route of *router* as a list of dicts."""
        r, routes = self.routers[router], []
        for statics, protocol in ((r.static, 'static'), (r.kernel_static, 'boot')):
            for prefix, gateway in statics.items():
                net = next(n for n, ip in r.ips.items() if gateway in ip.network)
                routes.append({'dst': 'default' if prefix == DEFAULT else prefix, 'gateway': str(gateway),
                               'dev': r.eth(net), 'protocol': protocol, **({'metric': 20} if protocol == 'static'
                                                                        else {})})
        for net, ip in r.ips.items():
            routes.append({'dst': str(ip.network), 'dev': r.eth(net), 'protocol': 'kernel', 'scope': 'link',
                           'prefsrc': str(ip.ip)})
        known = {route['dst'] for route in routes}
        for prefix, paths in sorted(tables[router].items()):
            learned = [p for p in paths if p.via is not None]
            dst = 'default' if prefix == DEFAULT else prefix
            if not learned or dst in known:
                continue
            if len(learned) == 1:
                routes.append({'dst': dst, 'gateway': learned[0].nexthop, 'dev': r.eth(learned[0].net),
                               'protocol': 'rip', 'metric': 20})
            else:
                routes.append({'dst': dst, 'protocol': 'rip', 'metric': 20, 'nexthops': [
                    {'gateway': p.nexthop, 'dev': r.eth(p.net), 'weight': 1, 'flags': []} for p in learned]})
        return routes

    def ripng_learns(self, router, net):
        """*router* of the IPv6 site learns the LAN *net* of its neighbour through RIPng."""
        lab = self.lab
        link = next(n for n in lab.LINKS if lab.site_of(n) == lab.IPV6_SITE)
        peer = next(p for p in lab.LINKS[link] if p != router)
        me, other = self.routers[router], self.routers[peer]
        return link in me.ripng and link in other.ripng and net in other.ripng and net in other.nets

    def kernel6(self, router):
        r, routes = self.routers[router], []
        for net in r.nets:
            routes.append({'dst': str(getattr(self.d.nets6, net)), 'dev': r.eth(net), 'protocol': 'kernel',
                           'metric': 256, 'pref': 'medium'})
        for net in self.lab.NETWORKS:
            if self.lab.site_of(net) == self.lab.IPV6_SITE and net not in r.nets and self.ripng_learns(router, net):
                routes.append({'dst': str(getattr(self.d.nets6, net)), 'gateway': 'fe80::42:acff:fe11:2',
                               'dev': 'eth1', 'protocol': 'ripng', 'metric': 20, 'pref': 'medium'})
        return routes

    # -- forwarding (the pings) -------------------------------------------------

    def _owner(self, address):
        """(machine, network of a host) of an IPv4 address the grader pings."""
        d, lab = self.d, self.lab
        for host, (net, _gw) in lab.HOSTS.items():
            if lab.site_of(host) != lab.IPV6_SITE and address == getattr(d.ips, host).ip:
                return host, net
        for name, r in self.routers.items():
            if any(address == ip.ip for ip in r.ips.values()):
                return name, None
        if address in d.nets.vmnet:
            return 'vm', None
        if address in lab.INTERNET:
            return 'internet', None
        raise AssertionError(f"unknown ping destination {address}")

    def _forward(self, router, address, tables):
        """True when a packet for *address* entering *router* is delivered."""
        lab, d = self.lab, self.d
        owner, lan = self._owner(address)
        hv, isp = getattr(d.ips, lab.HYPERVISOR).ip, getattr(d.ips, lab.ISP).ip
        for _hop in range(20):
            if router == owner:
                return True
            routes = parse_kernel_routes(json.dumps(self.kernel(router, tables)))
            matches = [p for p in routes if address in IPv4Network(p)]
            if not matches:
                return False
            best = max(matches, key=lambda p: IPv4Network(p).prefixlen)
            gateways = [gw for gw, _dev in routes[best]['nexthops']]
            if gateways == [None]:                                    # connected: delivered on the LAN
                return lan is not None and str(getattr(d.nets, lan)) == best
            gateway = IPv4Address(gateways[0])
            if gateway == hv:
                return owner in ('vm', lab.HYPERVISOR)
            if gateway == isp:
                return owner == 'internet'
            if gateway == d.ips.intruder.ip:
                return False
            router = next(name for name, r in self.routers.items() if gateway in [ip.ip for ip in r.ips.values()])
        return False

    def ping(self, src, address, tables):
        """*src* (a host) gets an answer from *address*."""
        lab = self.lab
        if address.version == 6:
            r1, r2 = (r for r in lab.ROUTER_IFACES if lab.site_of(r) == lab.IPV6_SITE)
            lan_of = {r: next(n for n in lab.ROUTER_IFACES[r] if lab.code_of(n).startswith('lan')) for r in (r1, r2)}
            return self.ripng_learns(r1, lan_of[r2]) and self.ripng_learns(r2, lan_of[r1])
        first = lab.HOSTS[src][1]
        if not self._forward(first, address, tables):
            return False
        owner, _lan = self._owner(address)
        if owner in self.routers:
            back = owner
        elif owner == 'vm':
            back = lab.HOSTS[lab.HYPERVISOR][1]
        elif owner == 'internet':
            back = 'dfl_r2'
        else:
            back = lab.HOSTS[owner][1]
        return self._forward(back, getattr(self.d.ips, src).ip, tables)

    # -- outputs ----------------------------------------------------------------

    def show_ip_rip(self, router, tables):
        if not self.routers[router].rip:
            return "% RIP instance not found\n"
        lines = ["Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP", "Sub-codes:",
                 "      (n) - normal, (s) - static, (d) - default, (r) - redistribute,", "      (i) - interface", "",
                 "     Network            Next Hop         Metric From            Tag Time"]
        for prefix, paths in sorted(tables[router].items(), key=lambda item: IPv4Network(item[0])):
            for p in paths:
                head = f"{p.code}({p.sub}) {prefix}".ljust(24)
                if p.via is None:
                    lines.append(f"{head}{p.nexthop or '0.0.0.0':<20} {p.shown:>2} {'self':<15} {0:>3}")
                else:
                    lines.append(f"{head}{p.nexthop:<20} {p.metric:>2} {p.source:<15} {0:>3} 00:11")
        return "\n".join(lines) + "\n"

    def show_ip_rip_status(self, router, tables):
        r = self.routers[router]
        if not r.rip:
            return "% RIP instance not found\n"
        update, timeout, garbage = r.timers
        version = "send version 2, receive version 2 " if r.version2 else "send version 2, receive any version "
        receive = '2' if r.version2 else '1 2'
        lines = ['Routing Protocol is "rip"',
                 f"  Sending updates every {update} seconds with +/-50%, next due in 2 seconds",
                 f"  Timeout after {timeout} seconds, garbage collect after {garbage} seconds",
                 "  Outgoing update filter list for all interface is not set",
                 "  Incoming update filter list for all interface is not set",
                 "  Default redistribution metric is 1",
                 "  Redistributing:" + (" static" if r.redistribute_static is not None else ""),
                 f"  Default version control: {version}",
                 "    Interface        Send  Recv   Key-chain"]
        for net in r.nets:
            if net in r.enabled:
                recv = 'none' if net in r.deaf else receive
                lines.append(f"    {r.eth(net):<17}{'2':<3}   {recv:<3}    {r.chain_of.get(net, '') if net in r.md5 else ''}")
        lines.append("  Routing for Networks:")
        lines += [f"    {statement}" for statement in r.statements]
        if r.passive & r.enabled:
            lines.append("  Passive Interface(s):")
            lines += [f"    {r.eth(net)}" for net in r.nets if net in r.passive and net in r.enabled]
        lines += ["  Routing Information Sources:", "    Gateway          BadPackets BadRoutes  Distance Last Update"]
        sources = sorted({p.source for paths in tables[router].values() for p in paths if p.source},
                         key=IPv4Address)
        lines += [f"    {source:<16} {0:>9} {0:>9} {120:>9}   00:00:03" for source in sources]
        lines.append("  Distance: (default is 120)")
        return "\n".join(lines) + "\n"

    def probe_dump(self, tables):
        """The document of `rip_probe.py dump`."""
        if not self.probe_answers:
            return ''
        interfaces = {}
        for net, interface in self.lab.PROBE_IFACES.items():
            sources = interfaces.setdefault(interface, {})
            for name, r in self.routers.items():
                if net not in r.nets or not r.rip or net not in r.enabled:
                    continue
                if (name, net) in self.unheard:
                    # RIP was just enabled there: one request went out, the first update is due
                    sources[str(r.ips[net].ip)] = {'age': None, 'packets': 0, 'version': None, 'dst': None,
                                                   'auth': None, 'requests': 1, 'unicast': 0, 'entries': {}}
                    continue
                # a passive interface was heard before it became passive: an old record stays
                age = 400.0 if net in r.passive else 2.5
                key = r.key(net)
                if key is None:
                    auth = {'type': 'none'}
                else:
                    auth = {'type': 'md5', 'key_id': key[0], 'auth_len': 20,
                            'valid': key[1] == self.d.key_secret}
                entries = {prefix: {'metric': metric, 'next_hop': '0.0.0.0', 'tag': 0, 'age': age}
                           for prefix, metric in self.announcement(tables, name, net).items()}
                sources[str(r.ips[net].ip)] = {'age': age, 'packets': 40, 'version': 2, 'dst': '224.0.0.9',
                                               'auth': auth, 'requests': 1, 'unicast': 0, 'entries': entries}
            if net == self.lab.ROGUE_LAN and self.rogue:
                sources[str(self.d.ips.intruder.ip)] = {
                    'age': 0.7, 'packets': 300, 'version': 2, 'dst': '224.0.0.9', 'auth': {'type': 'none'},
                    'requests': 0, 'unicast': 0,
                    'entries': {str(self.d.nets.ghost): {'metric': 1, 'next_hop': '0.0.0.0', 'tag': 0, 'age': 0.7}}}
        return json.dumps({'errors': [], 'uptime': self.probe_uptime, 'heartbeat_age': self.probe_heartbeat_age,
                           'interfaces': interfaces})

    def output(self, machine, command, tables):
        """(stdout, exit code) of *command* on *machine*."""
        if command == f'python3 {RIP_PROBE_PATH} dump':
            assert machine == 'probe'
            return self.probe_dump(tables), 0
        m = re.fullmatch(r'ping -c 2 -w 3 (\S+)', command)
        if m:
            ok = self.ping(machine, ip_address(m.group(1)), tables)
            return (f"64 bytes from {m.group(1)}: icmp_seq=1 ttl=61 time=0.2 ms\n" if ok else ''), (0 if ok else 1)
        assert machine in self.routers, (machine, command)
        if command == 'vtysh -c "show ip rip"':
            return self.show_ip_rip(machine, tables), 0
        if command == 'vtysh -c "show ip rip status"':
            return self.show_ip_rip_status(machine, tables), 0
        if command == 'ip -j route':
            return json.dumps(self.kernel(machine, tables)), 0
        if command == 'ip -j -6 route show':
            return json.dumps(self.kernel6(machine)), 0
        if command == 'vtysh -c "show running-config"':
            return self.running_config.get(machine, 'Building configuration...\n'), 0
        if command in ('vtysh -c "show ip route"', 'vtysh -c "show ipv6 route"'):
            return 'Building configuration...\n', 0
        raise AssertionError(f"unexpected command on {machine}: {command}")


def _simulate(lab, data, tmp_pub_dir, world=None, state='final', instructor_mode=False, answers=True):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme).  *state*: the state applied on top
    of `initial` (None: nothing); *world*: a function ``World -> None`` changing the model afterwards;
    *answers*: the cheat answers of *state* (True), of another state (its name), or none (False)."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    model = World(lab, ns, state=state)
    if world is not None:
        world(model)
    tables = model.tables()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    grade = lab.Grade(net_scheme=ns)
    cheat_state = (state or 'final') if answers is True else answers
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            if cheat_state:
                grade._answers = dict(grade.get_cheat_answers(cheat_state) or {})
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = model.output(m, key[0], tables)
        step += 1
    return grade, ns


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


# the elements that grade the answers of the forms
FORM_ELEMENTS = {
    'discovery_destination_typed', 'discovery_destination', 'discovery_message', 'discovery_metric',
    'discovery_timers', 'discovery_distance', 'site_metrics', 'convergence_route_poisoning',
    'convergence_triggered_update', 'convergence_silent_failure', 'convergence_new_delay',
    'convergence_split_horizon', 'passive_listens', 'default_answers_typed', 'default_answers',
    'static_answers_typed', 'static_answers', 'backup_answers', 'rogue_answers_typed', 'rogue_answers',
}


def _totals(grade):
    """(regular points, bonus points)."""
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    """Titles of the elements that are not at their maximum."""
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _parts(grade):
    """Points earned in each grade part, part1 ... part9."""
    points = {str(p.title): 0 for p in grade.get_grade_parts()}
    for e in grade.get_grade_list():
        points[str(e.grade_part)] += e.grade
    return [points[f'part{n}'] for n in range(1, 10)]


def _solve(lab, ns, part):
    """World -> None: the reference solution of *part* (its vtysh lines, as the lab registers them)."""
    def apply(w):
        for _step, routers in sorted(lab.NetScheme._solution(ns, part).items()):
            for router, lines in routers.items():
                w.configure(router, *lines)
    return apply


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()
        assert lab.Data.unpack(data.pack()).to_json() == data.to_json()

    def test_values(self, lab):
        for d in [lab.Data.generate() for _ in range(40)]:
            assert (d.update_timer, d.timeout_timer, d.garbage_timer) in lab.TIMER_PRESETS
            assert 5 <= d.update_timer and d.timeout_timer == 3 * d.update_timer
            # the backup link must lose against the ring (metric 3), without reaching infinity
            assert 2 + d.backup_offset > 3 and 2 + d.backup_offset < INFINITY
            assert 2 <= d.key_id <= 255 and len(d.key_secret) <= 16 and d.key_secret.isalnum()

    def test_addressing(self, lab):
        for d in [lab.Data.generate() for _ in range(40)]:
            seconds = []
            for site, part in lab.SITES.items():
                if site == lab.IPV6_SITE:
                    assert not hasattr(d.nets, site)
                    continue
                block = getattr(d.nets, site)
                second = int(str(block.network_address).split('.')[1])
                assert block.prefixlen == 16 and block.subnet_of(IPv4Network('10.0.0.0/8')) and second % 16 == part
                assert second >= 16                     # never 10.0 nor 10.1: the examples of the course
                seconds.append(second)
            assert len({s - s % 16 for s in seconds}) == 1
            for net in lab.NETWORKS:
                site = lab.site_of(net)
                if site == lab.IPV6_SITE:
                    assert str(getattr(d.nets6, net)).endswith(f":{lab.octet_of(net)}::/64")
                    assert getattr(d.nets6, net).subnet_of(d.nets6.ng)
                    continue
                prefix = getattr(d.nets, net)
                if net == lab.WAN:
                    assert prefix.prefixlen == 30 and not prefix.overlaps(IPv4Network('10.0.0.0/8'))
                    continue
                assert prefix.subnet_of(getattr(d.nets, site))
                assert int(str(prefix.network_address).split('.')[2]) == lab.octet_of(net)
                assert prefix.prefixlen == (24 if lab.code_of(net).startswith('lan') else 30)
                for router in lab.NETWORKS[net]:
                    assert getattr(d.ips, lab.addr_attr(router, net)).ip in prefix
            assert d.nets.vmnet.subnet_of(d.nets.red)
            assert d.nets.vmnet not in [getattr(d.nets, n) for n in lab.NETWORKS if lab.site_of(n) == 'red']
            for outside in (getattr(d.nets, lab.WAN), d.nets.ghost):
                assert not outside.overlaps(IPv4Network('10.0.0.0/8'))
                assert not outside.overlaps(IPv4Network('172.17.0.0/16')) and outside.is_private
            assert d.ips.vm.ip in d.nets.vmnet and d.ips.intruder.ip in getattr(d.nets, lab.ROGUE_LAN)
            for host, (net, _gw) in lab.HOSTS.items():
                ips, nets = (d.ips6, d.nets6) if lab.site_of(host) == lab.IPV6_SITE else (d.ips, d.nets)
                assert getattr(ips, host).ip in getattr(nets, net)
            addresses = [ip.ip for ip in vars(d.ips).values()]
            assert len(addresses) == len(set(addresses))
            for router in _routers_of(lab, lab.IPV6_SITE):
                for net in lab.ROUTER_IFACES[router]:
                    assert str(getattr(d.ips6, lab.addr_attr(router, net)).ip).endswith(f"::{router[-1]}")
                    assert not hasattr(d.ips, lab.addr_attr(router, net))
            assert str(d.ips6.ng_h1.ip).endswith('::100') and set(vars(d.ips6)) == {
                'ng_r1_lan1', 'ng_r1_l12', 'ng_r2_lan2', 'ng_r2_l12', 'ng_h1'}


class TestTopology:
    def test_machines(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        names = set(ns.get_machine_names())
        assert names == set(lab.ROUTER_IFACES) | set(lab.HOSTS) | {lab.ISP, 'probe', 'intruder'}
        assert len(names) == 34 and len(lab.ROUTER_IFACES) == 22
        assert set(lab.SITES) == {lab.site_of(m) for m in names - {'probe', 'intruder'}}
        specs = lab.NetScheme._machine_specs
        for router in lab.ROUTER_IFACES:
            assert specs[router]['image'].startswith('sysreseval/netdev13:')
        for machine in [*lab.ROUTER_IFACES, *lab.HOSTS]:
            assert specs[machine]['ipv6'] is (lab.site_of(machine) == lab.IPV6_SITE)
        for hidden in ('probe', 'intruder'):
            assert specs[hidden] == {'hidden': True, 'allow_connection': False, 'ipv6': False}
        assert specs[lab.ISP]['allow_connection'] is False and specs[lab.ISP]['ipv6'] is False
        assert not hasattr(lab, 'ipv6') and lab.export_kathara_project is False
        assert set(lab.TO_CONFIGURE) <= set(lab.ROUTER_IFACES)
        # every site has a router to configure, and its part a grade part
        assert {lab.site_of(r) for r in lab.TO_CONFIGURE} == set(lab.SITES)

    def test_sites_are_separate(self, lab):
        """No network joins two sites: each site is a RIP domain of its own."""
        for net, members in lab._TOPOLOGY.items():
            sites = {lab.site_of(m) for m in members if m not in ('probe', 'intruder')}
            assert sites == {lab.site_of(net)}, net
        for link, ends in lab.LINKS.items():
            assert len(ends) == 2 and {lab.site_of(r) for r in ends} == {lab.site_of(link)}

    def test_interfaces_follow_the_tables(self, lab):
        for router, nets in lab.ROUTER_IFACES.items():
            for n, net in enumerate(nets):
                assert lab._TOPOLOGY[net][router] == n and lab.iface(router, net) == f"eth{n}"
        # the probe listens on the graded networks, in the order of PROBE_IFACES, and nowhere else
        assert lab.PROBE_NETS == ['cvg_l12', 'pas_lan1', 'pas_lan2', 'pas_lan3', 'met_l13', 'sec_l12']
        for net, interface in lab.PROBE_IFACES.items():
            assert f"eth{lab._TOPOLOGY[net]['probe']}" == interface
        assert {net for net, members in lab._TOPOLOGY.items() if 'probe' in members} == set(lab.PROBE_NETS)
        assert {net for net, members in lab._TOPOLOGY.items() if 'intruder' in members} == {lab.ROGUE_LAN}
        assert lab._TOPOLOGY[lab.WAN] == {'dfl_r2': 1, lab.ISP: 0}

    def test_net_config(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert ns.net_config['probe'] == [([], [])] * 6                    # up, without any address
        assert ns.net_config['intruder'] == [([data.ips.intruder], [])]
        assert ns.net_config['dfl_r2'] == [([data.ips.dfl_r2_l12], []), ([data.ips.dfl_r2_wan], [])]
        assert ns.net_config['ng_r1'] == [([data.ips6.ng_r1_lan1], []), ([data.ips6.ng_r1_l12], [])]
        addresses, routes = ns.net_config['dis_h1'][0]
        assert addresses == [data.ips.dis_h1] and routes == [(IPv4Network('0.0.0.0/0'), data.ips.dis_r1_lan1.ip)]
        addresses6, routes6 = ns.net_config['ng_h1'][0]
        assert addresses6 == [data.ips6.ng_h1] and [str(net) for net, _gw in routes6] == ['::/0']
        isp_addresses, isp_routes = ns.net_config[lab.ISP][0]
        assert isp_addresses == [data.ips.dfl_isp, lab.INTERNET_HOST]
        assert isp_routes == [(data.nets.dfl, data.ips.dfl_r2_wan.ip)]


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        assert {step for step, _m in ops} == {1, 2}
        # FRR starts at step 2, once the listener is up
        for router in lab.ROUTER_IFACES:
            assert _cmds(ops, 2, router) == ['systemctl start frr']
            files = _files(ops, 1, router)
            assert 'ripd=yes' in files['/etc/frr/daemons'] and 'ripngd=yes' in files['/etc/frr/daemons']
            assert 'ospfd=no' in files['/etc/frr/daemons']
            assert files['/etc/frr/vtysh.conf'] == 'service integrated-vtysh-config\n'
            assert 'sysctl -w net.ipv4.ip_forward=1' in _cmds(ops, 1, router)
        conf = {router: _files(ops, 1, router)['/etc/frr/frr.conf'] for router in lab.ROUTER_IFACES}
        for router in lab.ROUTER_IFACES:
            nets = lab.INITIAL_RIP.get(router)
            if nets is None:
                assert 'router rip' not in conf[router], router
                continue
            assert ' version 2\n' in conf[router]
            assert re.findall(r'^ network (\S+)$', conf[router], flags=re.M) == [str(getattr(data.nets, n)) for n in nets]
        assert 'router rip' not in conf['ext_r3'] and 'router ripng' not in conf['ng_r1']
        assert str(data.nets.dis_lan1) not in conf['dis_r1'] and str(data.nets.ext_l23) not in conf['ext_r2']
        assert str(data.nets.dfl_wan) not in conf['dfl_r2']
        assert f'ip route 0.0.0.0/0 {data.ips.dfl_isp.ip}\n' in conf['dfl_r2']
        assert ' passive-interface eth0\n' in conf['sec_r2'] and 'passive' not in conf['sec_r1']
        for host in lab.HOSTS:
            assert 'sysctl -w net.ipv4.ip_forward=0' in _cmds(ops, 1, host)
            assert ('sysctl -w net.ipv6.conf.all.forwarding=0' in _cmds(ops, 1, host)) is (host == 'ng_h1')
        assert f'ip addr add {data.ips.vm} dev lo' in _cmds(ops, 1, lab.HYPERVISOR)
        for router in lab.LINKS[lab.BACKUP_LINK]:
            assert f'tc qdisc replace dev {lab.iface(router, lab.BACKUP_LINK)} root netem delay 20ms' in _cmds(
                ops, 1, router)

    def test_hidden_machines(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        script = (_REPO / 'lib' / 'rip_probe.py').read_text()
        for hidden in ('probe', 'intruder'):
            assert _files(ops, 1, hidden) == {RIP_PROBE_PATH: script}
            assert 'sysctl -w net.ipv4.ip_forward=0' in _cmds(ops, 1, hidden)
            assert not _cmds(ops, 2, hidden)
        listen = _cmds(ops, 1, 'probe')[-1]
        assert f'python3 {RIP_PROBE_PATH} listen ' in listen
        spec = rip_probe._spec(listen.rstrip("'").split()[-1])
        assert spec == {'interfaces': [f'eth{n}' for n in range(6)], 'keys': {str(data.key_id): data.key_secret}}
        assert [c for c in _cmds(ops, 1, 'probe') if c.startswith('ip ')] == [f'ip link set eth{n} up' for n in range(6)]
        announce = _cmds(ops, 1, 'intruder')[-1]
        assert rip_probe._spec(announce.rstrip("'").split()[-1]) == {
            'source': str(data.ips.intruder.ip), 'interval': lab.GHOST_INTERVAL, 'routes': [[str(data.nets.ghost), 1]]}
        assert lab.GHOST_INTERVAL < 5
        # nothing a student can read names a hidden machine or what it announces; each site its own names
        for machine in list(lab.ROUTER_IFACES) + list(lab.HOSTS):
            hosts = _files(ops, 1, machine)['/etc/hosts']
            assert not _holds_address(hosts, str(data.ips.intruder.ip))
            assert 'intruder' not in hosts and 'probe' not in hosts
            names = set(re.findall(r'\t(\S+)', hosts)) - {'localhost', 'ip6-localhost'}
            assert {lab.site_of(n) for n in names if n not in ('vm', 'internet')} == {lab.site_of(machine)}, machine
        red = _files(ops, 1, 'red_h2')['/etc/hosts']
        assert f"{data.ips.vm.ip}\tvm\n" in red and f"{data.ips.red_r3_l23.ip}\tred_r3-eth1\n" in red
        dfl = _files(ops, 1, 'dfl_h1')['/etc/hosts']
        assert "203.0.113.1\tinternet\n" in dfl and f"{data.ips.dfl_isp.ip}\tdfl_isp\n" in dfl
        assert f"{data.ips6.ng_r2_lan2.ip}\tng_r2\tng_r2-eth0\n" in _files(ops, 1, 'ng_h1')['/etc/hosts']
        assert '/etc/hosts' not in _files(ops, 1, lab.ISP)

    def test_final_is_every_solution(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        final = _state_ops(ns, 'final')
        configured = {(step, m): cmds for (step, m), cmds in final.items() if step <= 2}
        expected = {}
        for part in range(1, 10):
            for step, routers in ns._solution(part).items():
                for router, lines in routers.items():
                    expected.setdefault((step, router), []).append(lines)
        assert {key: [_vtysh_commands(c) for c in _cmds(configured, *key)] for key in configured} == expected
        # the routes are cleared on both routers of the met and sec sites at once, twice; one wait
        for step in (3, 4):
            assert {m for s, m in final if s == step} == {'met_r1', 'met_r3', 'sec_r1', 'sec_r2'}
            for router in ('met_r1', 'met_r3', 'sec_r1', 'sec_r2'):
                assert _cmds(final, step, router) == ['vtysh -c "clear ip rip"']
        ((step, sleeper),) = [key for key in final if key[0] == 5]
        (wait,) = _cmds(final, 5, sleeper)
        assert int(wait.split()[1]) == rip_window(30) + 8 and int(wait.split()[1]) > rip_window(data.update_timer) + 8
        for (step, _m), op_list in final.items():
            for command in _cmds(final, step, _m):
                assert '"' not in ' '.join(_vtysh_commands(command)) if command.startswith('vtysh -c "conf') else True

    def test_solve_states_touch_their_site_only(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        for site, part in lab.SITES.items():
            ops = _state_ops(ns, f'solve_part{part}')
            machines = {m for _step, m in ops}
            assert machines and machines <= set(_routers_of(lab, site)), (part, machines)
            assert machines <= set(lab.TO_CONFIGURE), (part, machines)
            state = getattr(lab.NetScheme, f'solve_part{part}')
            assert state._sre_state_user_allowed is False
            description = state._sre_state_description
            assert {'fr', 'en', 'de'} <= set(description) and f'site {site}' in description['fr']
        assert lab.NetScheme.final._sre_state_description['en'].startswith('Complete solution')

    def test_the_model_reads_the_final_state(self, lab, data):
        """The interpreter of the tests understands every command of the reference solution."""
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        world = World(lab, ns, state='final')
        r = world.routers
        for name in lab.ROUTER_IFACES:
            if lab.site_of(name) == lab.IPV6_SITE:
                assert not r[name].rip and r[name].ripng == set(r[name].nets)
                continue
            assert r[name].rip and r[name].version2, name
            assert r[name].enabled == set(r[name].nets) - {lab.WAN}, name
        for name in _routers_of(lab, 'cvg'):
            assert r[name].timers == (data.update_timer, data.timeout_timer, data.garbage_timer)
        assert r['cvg_r1'].poisoned == {'cvg_l12'} == r['cvg_r2'].poisoned
        assert r['pas_r1'].passive == {'pas_lan1', 'pas_lan3'} and r['pas_r2'].passive == {'pas_lan2'}
        assert r['dfl_r2'].default_originate and r['dfl_r2'].static == {DEFAULT: data.ips.dfl_isp.ip}
        assert r['red_r3'].redistribute_static == data.static_metric
        assert r['met_r1'].offsets == {'met_l13': data.backup_offset} and r['met_r3'].ecmp
        for name in ('sec_r1', 'sec_r2'):
            assert r[name].key('sec_l12') == (data.key_id, data.key_secret)
        assert r['sec_r2'].deaf == {'sec_lan2'} and r['sec_r2'].passive == {'sec_lan2'}


# ---------------------------------------------------------------------------
# the model itself
# ---------------------------------------------------------------------------


class TestModel:
    def test_final_tables(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        world = World(lab, ns, state='final')
        tables = world.tables()
        lan3, vmnet = str(data.nets.met_lan3), str(data.nets.vmnet)
        # met_r1 reaches met_lan3 by the ring, with both next hops
        assert sorted((p.via, p.metric) for p in tables['met_r1'][lan3]) == [('met_r2', 3), ('met_r4', 3)]
        assert [(p.via, p.metric) for p in tables['red_r2'][vmnet]] == [('red_r3', data.static_metric + 1)]
        assert [(p.via, p.metric) for p in tables['dfl_r1'][DEFAULT]] == [('dfl_r2', 2)]
        assert str(data.nets.ghost) not in tables['sec_r2']
        # each site only knows its own networks
        for router, table in tables.items():
            site = lab.site_of(router)
            assert all(prefix in (DEFAULT, vmnet) or IPv4Network(prefix).subnet_of(getattr(data.nets, site))
                       for prefix in table), router
        # what the outputs say is what the parsers of the grader read
        routes = parse_rip_routes(world.show_ip_rip('met_r1', tables))
        assert sorted((p['nexthop'], p['metric']) for p in routes[lan3]) == sorted(
            [(str(data.ips.met_r2_l12.ip), 3), (str(data.ips.met_r4_l14.ip), 3)])
        status = parse_rip_status(world.show_ip_rip_status('sec_r2', tables))
        assert status['passive_interfaces'] == ['eth0'] and status['interfaces']['eth0']['receive'] == 'none'
        assert status['interfaces']['eth1']['key_chain'] == lab.KEY_CHAIN
        status = parse_rip_status(world.show_ip_rip_status('cvg_r3', tables))
        assert (status['update'], status['timeout'], status['garbage']) == (
            data.update_timer, data.timeout_timer, data.garbage_timer)
        # on the backup link met_r3 offers met_lan3 with the offset; on cvg_l12 cvg_r1 poisons what it got
        assert world.announcement(tables, 'met_r3', 'met_l13')[lan3] == 1 + data.backup_offset
        on_l12 = world.announcement(tables, 'cvg_r1', 'cvg_l12')
        assert on_l12[str(data.nets.cvg_lan2)] == INFINITY and on_l12[str(data.nets.cvg_l12)] == INFINITY
        assert on_l12[str(data.nets.cvg_lan1)] == 1

    def test_initial_tables(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        world = World(lab, ns)
        tables = world.tables()
        assert set(tables['dis_r1']) == {str(data.nets.dis_l12), str(data.nets.dis_lan2)}
        assert tables['ext_r3'] == {} and world.show_ip_rip('ext_r3', tables) == "% RIP instance not found\n"
        assert not world.ping('dis_h1', data.ips.dis_r2_lan2.ip, tables)
        assert not world.ping('ext_h3', data.ips.ext_r1_lan1.ip, tables)
        assert not world.ping('dfl_h1', lab.INTERNET_HOST.ip, tables)
        # simple split horizon: nothing about dis_lan2 nor about the link itself goes back to dis_r2
        assert world.announcement(tables, 'dis_r1', 'dis_l12') == {}
        # the rogue route is believed at once in the sec site, behind a passive interface
        ghost = str(data.nets.ghost)
        assert [(p.via, p.metric) for p in tables['sec_r2'][ghost]] == [('intruder', 2)]
        assert tables['sec_r1'][ghost][0].metric == 3
        # the sites that start from a running RIP are complete
        for site in ('cvg', 'pas', 'red', 'met', 'sec'):
            nets = {str(getattr(data.nets, n)) for n in lab.NETWORKS if lab.site_of(n) == site}
            for router in _routers_of(lab, site):
                assert nets <= set(tables[router]), router


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_nothing_done(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, state=None, answers=False)
        assert {title: got for title, (got, _best) in _grades(grade).items() if got} == {}
        elements = grade.get_grade_list()
        assert sum(e.max_grade for e in elements if not e.bonus) == 100
        assert sum(e.max_grade for e in elements if e.bonus) == 6
        assert len(elements) == 46 and len({str(e.title) for e in elements}) == 46

    def test_everything_done(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        assert _lost(grade) == set()
        assert _totals(grade) == (100, 6) and _parts(grade) == PART_MAXIMA

    def test_each_part_alone(self, lab, data, tmp_pub_dir):
        """The user's rule: a part done alone gives all its points, and nothing else gives any."""
        for part in range(1, 10):
            grade, _ = _simulate(lab, data, tmp_pub_dir, state=f'solve_part{part}')
            expected = [best if n == part else 0 for n, best in enumerate(PART_MAXIMA, 1)]
            assert _parts(grade) == expected, part

    def test_every_part_but_one(self, lab, data, tmp_pub_dir):
        """A part left undone (configuration and answers) costs its points only."""
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        for left_out in range(1, 10):
            def others(w, left_out=left_out):
                for part in range(1, 10):
                    if part != left_out:
                        _solve(lab, ns, part)(w)
            grade, _ = _simulate(lab, data, tmp_pub_dir, world=others, state=None, answers='final')
            got = _parts(grade)
            config_only = {str(e.title) for e in grade.get_grade_list() if str(e.grade_part) == f'part{left_out}'}
            assert [g for n, g in enumerate(got, 1) if n != left_out] == \
                [b for n, b in enumerate(PART_MAXIMA, 1) if n != left_out], left_out
            # the part left out keeps only the points of its forms (the answers were given)
            assert _lost(grade) == config_only - FORM_ELEMENTS, left_out

    def test_solve_states_give_their_cheat_answers_only(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        final = grade.get_cheat_answers('final')
        for part in range(1, 10):
            cheat = grade.get_cheat_answers(f'solve_part{part}') or {}
            assert set(cheat) <= set(final) and all(final[h] == a for h, a in cheat.items())
            assert len(cheat) == (0 if part == 9 else 1), part
        assert len(final) == len(forms) == 8

    def test_scopes(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        elements = grade.get_grade_list()
        exo = [e for e in elements if e.scope == params.EXO_EVAL_SCOPE]
        assert sum(e.max_grade for e in exo) == 8.5 and all(e.scope == params.BOTH_EVAL_SCOPE for e in elements
                                                            if e not in exo)
        assert {str(e.title) for e in exo} < FORM_ELEMENTS
        assert [str(e.title) for e in elements if e.bonus] == ['ripng_routes', 'ripng_pings']
        # the answers alone, without any configuration, only give the points of the forms
        answers_only, _ = _simulate(lab, data, tmp_pub_dir, state=None, answers='final')
        assert _totals(answers_only) == (23, 0)
        assert _lost(answers_only) == {str(e.title) for e in elements} - FORM_ELEMENTS

    def test_only_choice_answers_are_exo_only(self, lab, data, tmp_pub_dir):
        choices = {'discovery_destination', 'discovery_message', 'convergence_triggered_update',
                   'convergence_silent_failure', 'convergence_split_horizon', 'passive_listens',
                   'default_answers', 'static_answers', 'rogue_answers'}
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        for e in grade.get_grade_list():
            expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
            assert e.scope == expected, e.title

    def test_every_data_set(self, lab, tmp_pub_dir):
        for _ in range(12):
            d = lab.Data.generate()
            d.compute_post_generate()
            assert _totals(_simulate(lab, d, tmp_pub_dir)[0]) == (100, 6)
            assert _totals(_simulate(lab, d, tmp_pub_dir, state=None, answers=False)[0]) == (0, 0)

    def test_interface_not_heard_yet_is_not_passive(self, lab, data, tmp_pub_dir):
        """Right after `network` RIP has sent no update on a LAN yet (the first one is due up to a period
        later): that silence is not a passive interface.  Seen on the live lab of before."""
        def just_enabled(w):
            w.configure('pas_r2', 'router rip', f'no network {w.d.nets.pas_lan2}', f'network {w.d.nets.pas_lan2}',
                        'exit')
            w.unheard.add(('pas_r2', 'pas_lan2'))
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=just_enabled, state=None, answers=False)
        assert _grades(grade)['passive_lan2'] == (0, 3)

    def test_passive_from_the_start_is_never_heard(self, lab, data, tmp_pub_dir):
        def never_heard(w):
            w.unheard.add(('pas_r1', 'pas_lan1'))
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=never_heard)[0]) == set()

    def test_version_2_is_asked(self, lab, data, tmp_pub_dir):
        def no_version(w):
            w.configure('ext_r3', 'router rip', 'no version 2', 'exit')
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=no_version)
        assert _lost(grade) == {'site_r3'}

    def test_probe_that_just_started(self, lab, data, tmp_pub_dir):
        """A silence is trusted only when the probe has listened for a whole window."""
        def restarted(w):
            w.probe_uptime = 4.0
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=restarted)[0]) == {
            'passive_lan1', 'passive_lan2', 'passive_lan3'}

    def test_dead_probe(self, lab, data, tmp_pub_dir):
        def dead(w):
            w.probe_heartbeat_age = 300.0
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=dead)[0]) == {
            'passive_lan1', 'passive_lan2', 'passive_lan3'}

    def test_silent_probe(self, lab, data, tmp_pub_dir):
        """Without the probe nothing that is graded on the announcements is given."""
        def silent(w):
            w.probe_answers = False
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=silent)[0]) == {
            'convergence_poisoned_reverse', 'passive_lan1', 'passive_lan2', 'passive_lan3',
            'backup_offset_r1', 'backup_offset_r3', 'backup_path_r1', 'backup_path_r3', 'ecmp_r1', 'ecmp_r3',
            'auth_l12'}

    def test_passive_forgotten(self, lab, data, tmp_pub_dir):
        def forgotten(w):
            w.configure('pas_r2', 'router rip', 'no passive-interface eth0', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=forgotten)[0]) == {'passive_lan2'}

    def test_lan_removed_instead_of_passive(self, lab, data, tmp_pub_dir):
        """`no network` silences the LAN, but the other router does not learn it any more."""
        def removed(w):
            w.configure('pas_r2', 'router rip', f'no network {w.d.nets.pas_lan2}', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=removed)[0]) == {'passive_lan2'}

    def test_backup_link_out_of_rip(self, lab, data, tmp_pub_dir):
        """Leaving met_l13 out of RIP also sends the traffic round the ring: not what is asked."""
        captured = {}

        def without_l13(w):
            for router in ('met_r1', 'met_r3'):
                w.configure(router, 'router rip', f'no network {w.d.nets.met_l13}', 'exit')
            captured.update(w.tables())
        lost = _lost(_simulate(lab, data, tmp_pub_dir, world=without_l13)[0])
        assert sorted(p.via for p in captured['met_r1'][str(data.nets.met_lan3)]) == ['met_r2', 'met_r4']
        assert lost == {'backup_offset_r1', 'backup_offset_r3', 'backup_path_r1', 'backup_path_r3', 'ecmp_r1',
                        'ecmp_r3'}

    def test_no_offset(self, lab, data, tmp_pub_dir):
        def no_offset(w):
            for router in ('met_r1', 'met_r3'):
                w.routers[router].offsets.clear()
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=no_offset)[0]) == {
            'backup_offset_r1', 'backup_offset_r3', 'backup_path_r1', 'backup_path_r3', 'ecmp_r1', 'ecmp_r3'}

    def test_no_ecmp(self, lab, data, tmp_pub_dir):
        def no_ecmp(w):
            w.configure('met_r1', 'router rip', 'no allow-ecmp', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=no_ecmp)[0]) == {'ecmp_r1'}

    def test_poisoned_reverse_on_one_end(self, lab, data, tmp_pub_dir):
        def one_end(w):
            w.routers['cvg_r2'].poisoned.clear()
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=one_end)
        assert _lost(grade) == {'convergence_poisoned_reverse'}
        assert _grades(grade)['convergence_poisoned_reverse'] == (2, 4)

    def test_timers_missing_on_one_router(self, lab, data, tmp_pub_dir):
        def default_timers(w):
            w.routers['cvg_r3'].timers = (30, 180, 120)
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=default_timers)
        assert _lost(grade) == {'convergence_timers'} and _grades(grade)['convergence_timers'] == (2, 4)

    def test_rogue_still_believed(self, lab, data, tmp_pub_dir):
        def believed(w):
            w.routers['sec_r2'].deaf.clear()
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=believed)[0]) == {'rogue_ignored'}

    def test_rogue_not_heard_yet(self, lab, data, tmp_pub_dir):
        """Right after the start the ghost route is not there yet (live on x08, 2026-12-06: an evaluation 2 s
        after ripd started gave rogue_ignored 7 / 7 to an untouched project): an absence alone is no refusal."""
        def not_yet(w):
            w.routers['sec_r2'].deaf.clear()
            w.rogue = False
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=not_yet)[0]) == {'rogue_ignored'}

    def test_rogue_not_heard_yet_on_an_untouched_project(self, lab, data, tmp_pub_dir):
        def not_yet(w):
            w.rogue = False
        grade = _simulate(lab, data, tmp_pub_dir, world=not_yet, state=None, answers=False)[0]
        assert _totals(grade) == (0, 0)

    def test_rogue_stopped_by_an_inbound_filter(self, lab, data, tmp_pub_dir):
        """A distribute-list in on the LAN of the intruder (read in the running configuration of sec_r2;
        the model does not filter, so its updates are taken as never received)."""
        lan2 = lab.iface('sec_r2', lab.ROGUE_LAN)

        def filtered(w):
            w.routers['sec_r2'].deaf.clear()
            w.rogue = False
            w.running_config['sec_r2'] = (f"ip prefix-list NOGHOST seq 5 deny {w.d.nets.ghost}\n"
                                          f"ip prefix-list NOGHOST seq 10 permit any\n!\nrouter rip\n"
                                          f" network {w.d.nets.sec_lan2}\n distribute-list prefix NOGHOST in {lan2}\n"
                                          f"exit\n!\nend\n")
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=filtered)[0]) == set()

    def test_rogue_stopped_by_removing_rip_from_the_lan(self, lab, data, tmp_pub_dir):
        """No RIP on the LAN stops the intruder, but the LAN must still be announced for the points.  (The
        model has no `redistribute connected`: the LAN is then unknown to sec_r1.)"""
        def no_rip_on_lan(w):
            w.routers['sec_r2'].deaf.clear()
            w.configure('sec_r2', 'router rip', f'no network {w.d.nets.sec_lan2}', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=no_rip_on_lan)[0]) == {'rogue_ignored'}

    def test_authentication_string(self, lab, data, tmp_pub_dir):
        """The right secret without the key chain: the neighbours agree, but the key id is 1."""
        def string(w):
            for router in w.routers.values():
                for net in list(router.md5):
                    router.string_of[net] = w.d.key_secret
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=string)[0]) == {'auth_l12'}

    def test_another_secret(self, lab, data, tmp_pub_dir):
        def other(w):
            for router in w.routers.values():
                if lab.KEY_CHAIN in router.key_chains:
                    router.key_chains[lab.KEY_CHAIN] = {w.d.key_id: 'anotherSecret'}
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=other)[0]) == {'auth_l12'}

    def test_authentication_on_one_end(self, lab, data, tmp_pub_dir):
        """sec_r1 without authentication: the two routers reject each other, sec_r1 loses sec_lan2."""
        def one_end(w):
            w.routers['sec_r1'].md5.clear()
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=one_end)
        assert _grades(grade)['auth_l12'] == (4, 8)
        assert _lost(grade) == {'auth_l12', 'rogue_ignored'}

    def test_no_default_route(self, lab, data, tmp_pub_dir):
        def no_default(w):
            w.configure('dfl_r2', 'router rip', 'no default-information originate', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=no_default)[0]) == {'default_routes', 'default_pings'}

    def test_static_route_not_redistributed(self, lab, data, tmp_pub_dir):
        def local_only(w):
            w.configure('red_r3', 'router rip', 'no redistribute static', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=local_only)[0]) == {
            'static_redistributed', 'static_metric', 'static_pings'}

    def test_static_route_with_the_default_metric(self, lab, data, tmp_pub_dir):
        def metric_1(w):
            w.configure('red_r3', 'router rip', 'redistribute static', 'exit')
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=metric_1)[0]) == {'static_metric'}

    def test_linux_route_instead_of_frr(self, lab, data, tmp_pub_dir):
        """`ip route add` makes a kernel route (proto boot): not the FRR static route the question asks for,
        and `redistribute static` does not announce it."""
        def linux(w):
            r3 = w.routers['red_r3']
            r3.kernel_static = dict(r3.static)
            r3.static.clear()
        assert _lost(_simulate(lab, data, tmp_pub_dir, world=linux)[0]) == {
            'static_route_r3', 'static_redistributed', 'static_metric', 'static_pings'}

    def test_no_ripng(self, lab, data, tmp_pub_dir):
        def ipv4_only(w):
            w.routers['ng_r2'].ripng.clear()
        grade, _ = _simulate(lab, data, tmp_pub_dir, world=ipv4_only)
        assert _lost(grade) == {'ripng_routes', 'ripng_pings'} and _totals(grade) == (100, 0)

    def test_wrong_answers(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, answers=False)
        assert _lost(grade) == FORM_ELEMENTS
        assert _totals(grade) == (77, 6)

    def test_cheat_answers_fill_every_form(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        cheat = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 8
        for q in forms:
            answers = cheat[q.question_hash]
            answers = json.loads(answers) if isinstance(answers, str) else answers
            assert set(answers) == {field['name'] for field in q.fields}
            for field in q.fields:
                if 'choices' in field:
                    assert answers[field['name']] in field['choices'], (field['name'], answers[field['name']])
                elif 'regex' in field:
                    assert re.fullmatch(field['regex'], answers[field['name']]), (field['name'], answers[field['name']])


# ---------------------------------------------------------------------------
# replay of a live run (tests/mock_data/rip/<run>.json, recorded by live_review.py on x02)
# ---------------------------------------------------------------------------


def _replay(lab, capture, answers=True):
    """grade() over the outputs of a recorded run: returns the grade."""
    stored = json.loads(capture['data']) if isinstance(capture['data'], str) else dict(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"     # the lab ran as `srelab`
    d = lab.Data.from_json(json.dumps(stored))
    ns = lab.NetScheme(data=d, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    outputs = capture['outputs']
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(capture['answers']) if answers else {}
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                recorded = outputs.get(f"{m} {s}", {})
                for key in list(cmds):
                    out, code = recorded.get(key[0], ['', 0])
                    cmds[key] = (out, code)
        step += 1
    return grade


@pytest.mark.skipif(not (_MOCK_DIR / 'final.json').exists(), reason="no live capture recorded yet")
class TestReplay:
    def _capture(self, run):
        return json.loads((_MOCK_DIR / f'{run}.json').read_text())

    def test_untouched(self, lab, tmp_pub_dir):
        capture = self._capture('untouched')
        grade = _replay(lab, capture)
        assert _totals(grade) == (0, 0) == tuple(capture['total'])

    def test_final(self, lab, tmp_pub_dir):
        capture = self._capture('final')
        grade = _replay(lab, capture)
        assert _lost(grade) == set() and _totals(grade) == (100, 6) == tuple(capture['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade = _replay(lab, self._capture('final'), answers=False)
        assert _lost(grade) == FORM_ELEMENTS and _totals(grade) == (77, 6)

    def test_each_solve_state(self, lab, tmp_pub_dir):
        # captured on s04 on 2026-12-07 (second review): each solve state alone, at its first evaluation
        for part in range(1, 10):
            capture = self._capture(f'solve_part{part}')
            grade = _replay(lab, capture)
            expected = [best if n == part else 0 for n, best in enumerate(PART_MAXIMA, 1)]
            assert _parts(grade) == expected, part
            assert _totals(grade) == tuple(capture['total']), part


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def _all_texts(grade, ns, lang='fr'):
    texts = [('informations', _text(ns.informations, lang))]
    for q in grade.get_questions_ordered():
        texts.append((_text(q.title, lang), _text(q.description, lang)))
    for e in grade.get_grade_list():
        texts.append((str(e.title), _text(e.description, lang) if e.description else ''))
    return texts


def _instructor_literals():
    """The literals of the tr() calls inside instructor(...), one per call."""
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


class TestTexts:
    def test_hashes_and_fragments(self, lab, data, tmp_pub_dir):
        g0, ns0 = _simulate(lab, data, tmp_pub_dir, instructor_mode=False)
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        assert [q.question_hash for q in g0.get_questions_ordered()] == [q.question_hash for q in g1.get_questions_ordered()]
        assert len(g1.get_questions_ordered()) == 18
        assert not any(has_instructor(t) for _, t in _all_texts(g0, ns0))
        with_fragment = [w for w, t in _all_texts(g1, ns1) if has_instructor(t)]
        assert len(with_fragment) == 18 and 'informations' not in with_fragment

    def test_hashes_are_those_of_before(self, lab, data, tmp_pub_dir):
        """The redesign kept the 18 questions and their fixed hashes (the user's rule 10: no hash changed)."""
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        assert [q.question_hash for q in grade.get_questions_ordered()] == [
            'c83057820b205e2e', '620a9c0483de4aaa', 'f1374dcda21527a8', '899d297dca3b9e40', '01f7efb5906b225a',
            'a6a252949b8c86ee', '0214e11681c78267', 'af7c3ff1374e91c0', '69d353ace6611058', '512feb5693a8e1b5',
            'dcc205f5ea0421ca', 'a86f35f54bcda17b', 'dd9ec5ff18a34228', '9faa189b2943d570', '5fce4673e7d70824',
            '14c81b86f24a5270', '1689d4cbcd245441', '20c337f6bf82f58a']

    def test_texts_are_formatted_and_numbered(self, lab, data, tmp_pub_dir):
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        for where, text in _all_texts(g1, ns1):
            assert "{'" not in text, where
            assert not re.search(r"(?<!\{)\{[a-z_0-9]+\}(?!\})", text), where
            assert '@@{' not in text or where != 'informations'
            markdown_to_html(text, show_instructor=True)
            markdown_to_html(text, show_instructor=False)
        from SRE.informations import resolve_informations, resolve_text
        resolved, numbering = resolve_informations(ns1.informations)
        informations = _text(resolved)
        assert [s.number for s in numbering.sections('fr') if s.level == 1] == [str(i) for i in range(1, 9)]
        assert [s.tag for s in numbering.sections('fr')] == [
            'principle', 'metric', 'messages', 'versions', 'timers', 'loops', 'frr', 'passive', 'redistribution',
            'tuning', 'security', 'ripng', 'diagnostic']
        assert '## <a id="timers"></a>3. Les temporisateurs' in informations
        assert '- [3. Les temporisateurs](#timers)' in informations and '(section [4](#loops))' in informations
        assert '@@' not in informations
        # the fixes of the review: the timers command, the generic syntax, RIPv1 on the broadcast of the link
        assert 'timers basic <update> <timeout> <garbage>' in informations
        assert ' offset-list <liste d\'accès> in|out <décalage> [<interface>]' in informations
        assert 'diffusion sur le réseau du lien (192.0.2.255 pour 192.0.2.0/24)' in informations
        assert '255.255.255.255' not in informations and 'ou clear ip rip' not in informations
        # every reference of a question names a section of the course
        for q in g1.get_questions_ordered():
            description = _text(resolve_text(q.description, numbering))
            assert '@@ref' not in description and '@@sec' not in description, _text(q.title)
        # the course has no summary of the questions and no value of the instance
        for value in (str(data.nets.dis), str(data.key_secret), str(data.nets.ghost), 'Partie 1', 'dis_r1'):
            assert value not in informations

    def test_course_examples_are_never_drawn(self, lab, data, tmp_pub_dir):
        """The IPv4 examples of the course (10.0.x, the documentation ranges) are outside every draw."""
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        examples = {IPv4Network(m, strict=False) for m in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b',
                                                                       _text(ns1.informations))} - {IPv4Network('0.0.0.0/0')}
        assert examples >= {IPv4Network('10.0.2.0/24'), IPv4Network('10.0.12.0/30')}
        for _ in range(60):
            d = lab.Data.generate()
            drawn = [v for v in vars(d.nets).values()] + [getattr(d.ips, a).network for a in vars(d.ips)]
            for example in examples:
                assert not any(example.overlaps(net) for net in drawn), example

    def test_students_never_read_the_hidden_machines(self, lab, data, tmp_pub_dir):
        g0, ns0 = _simulate(lab, data, tmp_pub_dir, instructor_mode=False)
        student = "\n".join(text for _where, text in _all_texts(g0, ns0))
        assert not _holds_address(student, str(data.ips.intruder.ip))
        for secret in (str(data.nets.ghost), 'intruder', 'probe', 'sonde'):
            assert secret not in student, secret
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        instructor = "\n".join(text for _where, text in _all_texts(g1, ns1))
        assert str(data.ips.intruder.ip) in instructor and str(data.nets.ghost) in instructor
        # the values of the instance are in the first question, not in the course
        first = _text(g0.get_questions_ordered()[0].description)
        for value in (data.key_secret, str(data.nets.dfl), str(data.nets.vmnet), f"**{data.key_id}**",
                      str(data.nets6.ng_lan1), '`dis_r1`'):
            assert value in first
        for site in lab.SITES:
            assert f"| `{site}` |" in first

    def test_form_fields_are_well_formed(self, lab, data, tmp_pub_dir):
        g1, _ = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        fields = 0
        for q in g1.get_questions_ordered():
            for m in re.finditer(r'@@\{([^:}]+):([^}]*)\}@@', _text(q.description)):
                fields += 1
                assert '}' not in m.group(2)
        assert fields == 8 + 2 + 5 + 1 + 2 + 2 + 3 + 3
        for q in g1.get_questions_ordered():
            for field in getattr(q, 'fields', None) or []:
                assert {'regex', 'choices'} & field.keys(), field

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        source = _LAB_PATH.read_bytes()
        result = strip_source(source)
        assert result.calls == source.count(b'instructor(tr(') == 18 and result.warnings == []
        assert b'Solution.' not in result.data and b"Pour l'enseignant" not in result.data
        assert b'For the instructor' not in result.data
        stripped = tmp_path / 'rip_stripped.py'
        stripped.write_bytes(result.data)
        spec = importlib.util.spec_from_file_location('rip_lab_stripped', stripped)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # the English of the instructor texts goes with them, every other entry stays
        kept = module._TRANSLATIONS['en']
        assert not set(kept) & set(_instructor_literals())
        assert len(kept) == len(lab._TRANSLATIONS['en']) - len(set(_instructor_literals()))
        grade, _ = _simulate(module, data, tmp_pub_dir, instructor_mode=True)
        assert _totals(grade) == (100, 6)
        assert not any(has_instructor(_text(q.description)) for q in grade.get_questions_ordered())

    def test_translations(self, lab, data, tmp_pub_dir):
        """The texts are French with every one translated in _TRANSLATIONS['en'] and _TRANSLATIONS['de'] (the
        markup kept: checked for every lab of the directory by test_draft_misc_translations.py); the English and
        German texts are formatted, render, and never name the hidden machines to a student."""
        import check_sre_translations as cst
        assert set(lab._TRANSLATIONS) == {'en', 'de'} and lab.default_language == 'fr'
        english = lab._TRANSLATIONS['en']
        german = lab._TRANSLATIONS['de']
        assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text()))
        assert all(english.values())
        assert set(german) == set(english) and all(german.values())
        assert {key for key, value in english.items() if value == key} == {"Observations", "RIPng (bonus, site ng)"}
        assert german["Observations"] == "Beobachtungen" and german["RIPng (bonus, site ng)"] == "RIPng (Bonus, Standort ng)"
        # no French left in the German prose (the form fields and the code keep their French values)
        prose = {key: re.sub(r'```.*?```|`[^`\n]*`|@@\{.*?\}@@', '', value, flags=re.S) for key, value in german.items()}
        french = re.compile(r"[éèêàùçôîâûœ]|\b(?:les|une|est|avec|pour|sur|dans|Partie|Solution)\b")
        assert not [key.strip()[:60] for key, value in prose.items() if french.search(value)]
        literals = _instructor_literals()
        assert len(literals) == 18 and set(literals) <= set(english)
        assert all(english[t].lstrip().startswith(('**Solution.**', '**For the instructor.**')) for t in literals)
        assert all(german[t].lstrip().startswith(('**Lösung.**', '**Für die Lehrkraft.**')) for t in literals)
        assert lab.title.resolve('en') == "RIP: dynamic routing"
        assert lab.title.resolve('de') == "RIP: dynamisches Routing"
        g0, ns0 = _simulate(lab, data, tmp_pub_dir, instructor_mode=False)
        for lang in ('en', 'de'):
            student = "\n".join(text for _where, text in _all_texts(g0, ns0, lang))
            assert not _holds_address(student, str(data.ips.intruder.ip)), lang
            for secret in (str(data.nets.ghost), 'intruder', 'probe'):
                assert secret not in student, (lang, secret)
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        for (where, fr), (_, en), (_, de) in zip(_all_texts(g1, ns1), _all_texts(g1, ns1, 'en'),
                                                 _all_texts(g1, ns1, 'de')):
            assert en != fr or where == 'Observations', where
            assert de != fr and de != en, where
            for text in (en, de):
                assert "{'" not in text and not re.search(r"(?<!\{)\{[a-z_0-9]+\}(?!\})", text), where
                markdown_to_html(text, show_instructor=True)
                markdown_to_html(text, show_instructor=False)

    def test_english_identifiers(self, lab, data):
        """Machines, networks, states, data fields, grade elements and part keys are English."""
        french = re.compile(r'(routeur|reseau|sonde|intrus|secours|panne|annonce|defaut|statique|cle_|_cle|'
                            r'partie|passif|metrique|temporisateur|boucle)', re.I)
        names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY)
        names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
        names += [f.name for f in data.__dataclass_fields__.values()]
        names += list(vars(data.ips)) + list(vars(data.nets)) + list(vars(data.ips6)) + list(vars(data.nets6))
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade.reset_before_grade()
        grade.grade()
        names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
        names += [field['name'] for q in grade.get_questions_ordered() for field in getattr(q, 'fields', None) or []]
        assert 'initial' in names and 'final' in names and 'solve_part9' in names and 'part9' in names
        bad = [n for n in names if french.search(n) or not re.fullmatch(r'[a-z0-9_.]+', n)]
        assert not bad, bad
