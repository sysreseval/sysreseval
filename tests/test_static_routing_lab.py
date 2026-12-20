"""Grading of the static routing lab: the forwarding penalty (1 point per machine that is not a
router and has ip_forward enabled, `forwarding_maximum_penalty` points at most for the whole lab)
and the pings, which only target the machines behind a router (the machines of a shared network
answer without any route), so that nothing is graded right after the start.

The tests run on tests/labs/static_routing_test_lab.py, a copy of lab/sre/static_routing.py."""
import datetime
import importlib.util
import re
from ipaddress import IPv4Network, ip_address
from pathlib import Path

import pytest

from SRE import params

_LAB_PATH = Path(__file__).parent / 'labs' / 'static_routing_test_lab.py'
_FORWARD_CMD = 'cat /proc/sys/net/ipv4/ip_forward'  # what net_config.get_ip_forward() runs
_PING_RE = re.compile(r'^ping -c 1 -w 1 (\S+)$')  # what ping.eval_ping() runs
_PING_REPLY = '64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.1 ms\n'
_NON_ROUTERS = {'small': 3, 'medium': 5, 'large': 8}
# Small network: the machines each one can only reach through a router (net0 = gw, m0, r1, r2;
# net1 = r1, m1; net2 = r2, m2; a router is pinged on its eth0 address, the one on net0).
_SMALL_ROUTED = {
    'gw': {'m1', 'm2'}, 'm0': {'m1', 'm2'}, 'r1': {'m2'}, 'r2': {'m1'},
    'm1': {'gw', 'm0', 'r1', 'r2', 'm2'}, 'm2': {'gw', 'm0', 'r1', 'r2', 'm1'},
}


@pytest.fixture
def lab(tmp_pub_dir):
    """The mock lab module, imported again for every test."""
    spec = importlib.util.spec_from_file_location('static_routing_test_lab', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _grade(lab, size='small', forwarding='all', instructor_mode=False, pings=None):
    """Grade a project of *size* where ip_forward is 1 on the *forwarding* machines ('all':
    every machine) and 0 elsewhere, and where every ping is answered with ``pings='all'``; every
    other command keeps its placeholder result (an unanswered ping)."""
    flavor = lab.Flavor(network_size=size)
    lab.Data.compute_pre_generate(flavor)
    data = lab.Data.generate(flavor=flavor)
    data.compute_post_generate()
    object.__setattr__(data, 'flavor', flavor)
    running_lab_name = params.get_running_lab_name(
        lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1), username='check')
    if instructor_mode:
        marker = Path(params.instructor_mode_marker_filename(running_lab_name))
        marker.parent.mkdir(parents=True)
        marker.touch()
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=running_lab_name))
    grade.reset_before_grade()
    grade.grade()  # registration pass
    for (machine, _step), commands in grade.get_tests().items():
        for key in commands:
            if key[0] == _FORWARD_CMD:
                commands[key] = ('1\n' if forwarding == 'all' or machine in forwarding else '0\n', 0)
            elif pings == 'all' and _PING_RE.match(key[0]):
                commands[key] = (_PING_REPLY, 0)
    grade.reset_before_grade()
    grade.grade()
    return grade


def _networks_of(grade, machine):
    """The networks *machine* is connected to, from the final net config of the lab."""
    return {ip.network for nc in grade.net_scheme.net_config_final[machine]
            if isinstance(nc, tuple) for ip in nc[0]}


def _machine_of(grade, address):
    """The machine owning *address* in the final net config of the lab."""
    for machine, nc_entry in grade.net_scheme.net_config_final.items():
        for nc in nc_entry:
            if isinstance(nc, tuple) and any(ip.ip == address for ip in nc[0]):
                return machine
    raise AssertionError(f"no machine owns {address}")


def _pings(grade):
    """{source machine: [pinged address]} of the registered ping tests."""
    result = {}
    for (machine, _step), commands in grade.get_tests().items():
        for command, _timeout in commands:
            found = _PING_RE.match(command)
            if found:
                result.setdefault(machine, []).append(ip_address(found.group(1)))
    return result


def _forward_elements(grade, machines):
    by_title = {str(e.title): e for e in grade.get_grade_list()}
    return {m: by_title[f'ip_forward_{m}'] for m in machines}


def _penalties(grade):
    """{machine: grade} of the penalty elements (the machines that are not routers)."""
    return {m: e.grade for m, e in _forward_elements(grade, grade.get_data().non_routers).items()}


def _forwarding_question(grade):
    """French description of the 'Routage des paquets' question."""
    for question in grade.get_questions_ordered():
        title, description = question.title, question.description
        if 'Routage des paquets' in (title.resolve('fr') if hasattr(title, 'resolve') else str(title)):
            return description.resolve('fr') if hasattr(description, 'resolve') else str(description)
    raise AssertionError("question 'Routage des paquets' not found")


class TestForwardingMaximumPenalty:

    def test_default_is_three(self, lab):
        assert lab.forwarding_maximum_penalty == 3

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_default_limit_caps_the_penalty(self, lab, size):
        penalties = _penalties(_grade(lab, size))
        assert len(penalties) == _NON_ROUTERS[size]
        assert sum(penalties.values()) == -3
        assert sorted(penalties.values()) == [-1] * 3 + [0] * (_NON_ROUTERS[size] - 3)

    @pytest.mark.parametrize('limit', [0, 1, 2, 5, 8])
    def test_limit_is_the_maximum_penalty(self, lab, monkeypatch, limit):
        monkeypatch.setattr(lab, 'forwarding_maximum_penalty', limit)
        penalties = _penalties(_grade(lab, 'large'))
        assert sum(penalties.values()) == -limit
        assert set(penalties.values()) <= {0, -1}

    def test_limit_above_the_number_of_machines(self, lab, monkeypatch):
        monkeypatch.setattr(lab, 'forwarding_maximum_penalty', 10)
        penalties = _penalties(_grade(lab, 'small'))
        assert penalties == {'m0': -1, 'm1': -1, 'm2': -1}

    def test_below_the_limit_only_the_forwarding_machines_pay(self, lab):
        penalties = _penalties(_grade(lab, 'medium', forwarding={'m1', 'm4'}))
        assert penalties == {'m0': 0, 'm1': -1, 'm2': 0, 'm3': 0, 'm4': -1}

    def test_no_penalty_without_forwarding(self, lab):
        penalties = _penalties(_grade(lab, 'large', forwarding=set()))
        assert set(penalties.values()) == {0}

    def test_penalty_elements_never_add_points(self, lab):
        grade = _grade(lab, 'large')
        elements = _forward_elements(grade, grade.get_data().non_routers)
        assert {e.max_grade for e in elements.values()} == {0}

    @pytest.mark.parametrize('limit', [0, 3])
    def test_routers_are_not_limited(self, lab, monkeypatch, limit):
        monkeypatch.setattr(lab, 'forwarding_maximum_penalty', limit)
        grade = _grade(lab, 'large')
        routers = _forward_elements(grade, grade.get_data().routers)
        assert len(routers) == 5  # r1..r4 and gw
        assert {(e.grade, e.max_grade) for e in routers.values()} == {(1, 1)}


class TestForwardingSolutionText:

    def test_instructor_text_shows_the_default_limit(self, lab):
        text = _forwarding_question(_grade(lab, instructor_mode=True))
        assert '1 point de pénalité par machine où il est activé, 3 au plus' in text

    def test_instructor_text_follows_the_limit(self, lab, monkeypatch):
        monkeypatch.setattr(lab, 'forwarding_maximum_penalty', 1)
        text = _forwarding_question(_grade(lab, instructor_mode=True))
        assert '1 point de pénalité par machine où il est activé, 1 au plus' in text

    def test_student_text_does_not_show_the_limit(self, lab):
        text = _forwarding_question(_grade(lab))
        assert 'au plus' not in text
        assert 'pénalité' not in text


class TestPingsNeedRouting:
    """The pings only target the machines behind a router: right after the start (every ping
    unanswered) no element is above 0, and the neighbours of a shared network are never pinged."""

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_no_ping_toward_a_directly_connected_address(self, lab, size):
        grade = _grade(lab, size)
        pings = _pings(grade)
        assert set(pings) == set(grade.net_scheme.get_accessible_machine_names())
        for machine, targets in pings.items():
            nets = _networks_of(grade, machine)
            direct = [t for t in targets if any(t in net for net in nets)]
            assert direct == [], f"{machine} pings its own networks: {direct}"

    def test_small_network_destinations(self, lab):
        grade = _grade(lab, 'small')
        destinations = {m: {_machine_of(grade, t) for t in targets} for m, targets in _pings(grade).items()}
        assert destinations == _SMALL_ROUTED

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_nothing_is_graded_at_start(self, lab, size):
        grade = _grade(lab, size, forwarding=set())
        assert {e.grade for e in grade.get_grade_list()} == {0}

    def test_all_pings_answered_give_full_marks(self, lab):
        grade = _grade(lab, 'large', pings='all')
        elements = [e for e in grade.get_grade_list() if str(e.title).startswith('pings_')]
        assert len(elements) == len(grade.net_scheme.get_accessible_machine_names())
        assert {(e.grade, e.max_grade) for e in elements} == {(1, 1)}

    def test_pings_allow_errors(self, lab):
        grade = _grade(lab, 'small')
        keys = [(machine, step, command, timeout)
                for (machine, step), commands in grade.get_tests().items()
                for command, timeout in commands if _PING_RE.match(command)]
        assert len(keys) == sum(len(targets) for targets in _SMALL_ROUTED.values())
        assert all(grade._allow_errors_in_tests.get(key) for key in keys)


class TestDockerNetwork:
    """No network of the lab overlaps the default bridge network of Docker (172.17.0.0/16, the one
    `gw` is bridged on): the random networks exclude it, the fixed sets avoid it, and
    `Data.generate()` refuses a set of addresses that does not."""

    @staticmethod
    def _nets(lab, ip_choice, size='large'):
        flavor = lab.Flavor(network_size=size, ip_choice=ip_choice)
        lab.Data.compute_pre_generate(flavor)
        data = lab.Data.generate(flavor=flavor)
        nets = vars(data.nets)
        assert set(nets) == set(data.topology)
        return nets

    def test_docker_network(self, lab):
        assert lab.docker_network == IPv4Network('172.17.0.0/16')

    @pytest.mark.parametrize('ip_choice', ['set1', 'set2'])
    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_fixed_sets_avoid_the_docker_network(self, lab, ip_choice, size):
        nets = self._nets(lab, ip_choice, size)
        assert not any(net.overlaps(lab.docker_network) for net in nets.values()), nets

    def test_random_networks_avoid_the_docker_network(self, lab):
        for _ in range(20):
            nets = self._nets(lab, 'random')
            assert not any(net.overlaps(lab.docker_network) for net in nets.values()), nets
            assert not any(net.overlaps(IPv4Network('10.0.0.0/16')) for net in nets.values()), nets

    def test_generate_refuses_an_overlap(self, lab, monkeypatch):
        # net0 of set 1 is 172.31.128.0/24
        monkeypatch.setattr(lab, 'docker_network', IPv4Network('172.31.0.0/16'))
        with pytest.raises(ValueError, match=r'172\.31\.0\.0/16: net0 = 172\.31\.128\.0/24$'):
            self._nets(lab, 'set1')


_REAL_LAB_PATH = Path(__file__).resolve().parents[1] / 'lab' / 'sre' / 'static_routing.py'


@pytest.fixture(params=[_LAB_PATH, _REAL_LAB_PATH], ids=['copy', 'lab'])
def both_labs(request, tmp_pub_dir):
    """The copy of the tests and the lab itself: both give gw the same rules."""
    spec = importlib.util.spec_from_file_location(f'static_routing_{request.param.parent.name}', request.param)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scheme(lab, size='small', ip_choice='random'):
    flavor = lab.Flavor(network_size=size, ip_choice=ip_choice)
    lab.Data.compute_pre_generate(flavor)
    data = lab.Data.generate(flavor=flavor)
    data.compute_post_generate()
    object.__setattr__(data, 'flavor', flavor)
    running_lab_name = params.get_running_lab_name(
        lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1), username='check')
    return lab.NetScheme(data=data, running_lab_name=running_lab_name)


def _commands(scheme, state):
    """``{machine: [command, ...]}`` of what *state* runs, in step order."""
    ops_by_step, _ = scheme.compute_state_ops(state)
    commands = {}
    for step in sorted(ops_by_step):
        for machine, ops in ops_by_step[step].items():
            commands.setdefault(machine, []).extend(str(op) for op in ops if isinstance(op, str))   # _CmdOp
    return commands


def _rules(command):
    return [line for line in command.splitlines() if line.startswith('ip rule ')]


class TestLabNetworksStayInside:
    """`gw` reaches the outside through Docker's bridge: an address the lab draws that is also one
    of the site would answer a ping that left through it (a point given for nothing, seen on a
    pool host).  `initial()` gives gw, for each network of the lab, the main table without its
    default route, then unreachable."""

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_two_rules_per_network_of_the_lab(self, both_labs, size):
        scheme = _scheme(both_labs, size)
        networks = [network for _name, network in sorted(vars(scheme.data.nets).items())]
        (command,) = [c for c in _commands(scheme, 'initial')['gw'] if 'ip rule' in c]
        expected = []
        for network in networks:
            expected += [f"ip rule add to {network} table main suppress_prefixlength 0 priority 100",
                         f"ip rule add to {network} unreachable priority 101"]
        assert _rules(command) == expected
        assert len(networks) == len(scheme.get_topology())
        assert command.splitlines()[0] == 'set -e'      # a rule refused is an error of the state

    def test_the_main_table_comes_before_unreachable(self, both_labs):
        """A route of the lab (connected, or added by the student) is found before the rule that
        makes the network unreachable: only the default route is passed over."""
        command = both_labs.lab_networks_stay_inside_cmd([IPv4Network('192.168.217.0/24')])
        assert _rules(command) == [
            'ip rule add to 192.168.217.0/24 table main suppress_prefixlength 0 priority 100',
            'ip rule add to 192.168.217.0/24 unreachable priority 101']

    def test_only_gw_and_never_in_final(self, both_labs):
        """The other machines reach the outside through gw; the rules are set once, at start."""
        scheme = _scheme(both_labs, 'large', 'set2')
        initial = _commands(scheme, 'initial')
        assert [m for m, commands in initial.items() if any('ip rule' in c for c in commands)] == ['gw']
        assert not any('ip rule' in c for commands in _commands(scheme, 'final').values() for c in commands)

    def test_the_routes_shown_are_unchanged(self, both_labs):
        """No `ip route` of gw is added: the grade of the routes reads `ip route`."""
        scheme = _scheme(both_labs, 'medium', 'set1')
        assert not any('ip route add' in c for c in _commands(scheme, 'initial')['gw'])


# ---------------------------------------------------------------------------
# The "basic" self-evaluation (Flavor.self_evaluation), on the lab itself: the copy of the tests
# predates the field
# ---------------------------------------------------------------------------

_PERSISTENT_FILE_CMD = 'cat /etc/network/interfaces'
# never a network of the lab: the random draws exclude 10.0.0.0/16
_EXTRA_NETWORK = IPv4Network('10.0.99.0/24')
# an `iface` line without its method: one syntax error for get_persistent_net_config_entry()
_SYNTAX_ERROR = 'iface eth9 inet\n'


@pytest.fixture
def real_lab(tmp_pub_dir):
    """lab/sre/static_routing.py, imported again for every test."""
    spec = importlib.util.spec_from_file_location('static_routing_real_lab', _REAL_LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _interfaces(grade, machine):
    """``[(addresses, routes)]`` of *machine* in the final configuration of the lab."""
    return [nc if isinstance(nc, tuple) else ([], []) for nc in grade.net_scheme.net_config_final[machine]]


def _ip_a(grade, machine):
    lines = []
    for i, (addresses, _routes) in enumerate(_interfaces(grade, machine)):
        lines.append(f"{i + 2}: eth{i}@if{i + 10}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP")
        lines += [f"    inet {a} brd {a.network.broadcast_address} scope global eth{i}" for a in addresses]
    return "\n".join(lines) + "\n"


def _ip_link(grade, machine):
    return "".join(f"{i + 2}: eth{i}@if{i + 10}: <UP>\n" for i in range(len(_interfaces(grade, machine))))


def _ip_route(grade, machine, configured, drop_default=False, drop_route=False, extra_route=False):
    """`ip route` of *machine*: the connected networks, and with *configured* the routes of the
    solution, the default route or the first other one dropped, or one route too many."""
    lines = []
    dropped = False
    for i, (addresses, routes) in enumerate(_interfaces(grade, machine)):
        lines += [f"{a.network} dev eth{i} proto kernel scope link src {a.ip}" for a in addresses]
        if not configured:
            continue
        for net, via in routes:
            via = getattr(via, 'ip', via)
            if net.prefixlen == 0:
                if not drop_default:
                    lines.append(f"default via {via} dev eth{i}")
                continue
            if drop_route and not dropped:
                dropped = True
                continue
            lines.append(f"{net} via {via} dev eth{i}")
            if extra_route:
                lines.append(f"{_EXTRA_NETWORK} via {via} dev eth{i}")
                extra_route = False
    assert dropped or not drop_route, f"{machine} has no route but the default one"
    assert not extra_route, f"{machine} has no route but the default one"
    return "\n".join(lines) + "\n"


def _persistent_file(lab, grade, machine, error=False, missing=None):
    """/etc/network/interfaces of *machine* as the `final` state writes it, with a syntax *error*
    or the first line of a *missing* kind ('gateway': the default route, 'route': another one)
    taken out."""
    text = lab.render_persistent_net_config_entry(grade.net_scheme.net_config_final[machine], machine)
    if missing is not None:
        lines = text.splitlines(keepends=True)
        marker = {'gateway': 'gateway ', 'route': 'post-up ip route add '}[missing]
        (first, *_others) = [i for i, line in enumerate(lines) if line.strip().startswith(marker)]
        text = ''.join(lines[:first] + lines[first + 1:])
    return text + (_SYNTAX_ERROR if error else '')


def _basic_grade(lab, size='large', self_evaluation='basic', configured=True, forwarding=None,
                 pings=None, drop_default=(), drop_route=(), extra_route=(), persistent_error=(),
                 persistent_missing=None, flavor=True, debug=False):
    """Grade a project of *size* with the *self_evaluation* of its flavor (None: the default one;
    no flavor at all with ``flavor=False``), a debug project with *debug*.  With *configured* every
    machine has the routes of the solution and the green machines their file; *forwarding* is the
    set of the machines with ip_forward = 1 (by default the routers when configured, none
    otherwise); the faults name the machines they are made on (*persistent_missing*: {machine:
    'gateway' or 'route'}, see _persistent_file())."""
    persistent_missing = persistent_missing or {}
    chosen = lab.Flavor(network_size=size)
    if self_evaluation is not None:
        chosen = lab.Flavor(network_size=size, self_evaluation=self_evaluation)
    lab.Data.compute_pre_generate(chosen)
    data = lab.Data.generate(flavor=chosen)
    data.compute_post_generate()
    object.__setattr__(data, 'flavor', chosen if flavor else None)
    running_lab_name = params.get_running_lab_name(
        lab_name=_REAL_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1), username='check')
    if debug:
        marker = Path(params.debug_project_marker_filename(running_lab_name))
        marker.parent.mkdir(parents=True)
        marker.touch()
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=running_lab_name))
    assert grade.net_scheme.debug_project == debug
    grade.reset_before_grade()
    grade.grade()  # registration pass
    if forwarding is None:
        forwarding = set(data.routers) if configured else set()
    for (machine, _step), commands in grade.get_tests().items():
        for key in commands:
            command = key[0]
            if command == _FORWARD_CMD:
                commands[key] = ('1\n' if machine in forwarding else '0\n', 0)
            elif command == 'ip a':
                commands[key] = (_ip_a(grade, machine), 0)
            elif command == 'ip link show':
                commands[key] = (_ip_link(grade, machine), 0)
            elif command == 'ip route':
                commands[key] = (_ip_route(grade, machine, configured, drop_default=machine in drop_default,
                                           drop_route=machine in drop_route,
                                           extra_route=machine in extra_route), 0)
            elif command == _PERSISTENT_FILE_CMD and configured:
                commands[key] = (_persistent_file(lab, grade, machine, error=machine in persistent_error,
                                                  missing=persistent_missing.get(machine)), 0)
            elif pings == 'all' and _PING_RE.match(command):
                commands[key] = (_PING_REPLY, 0)
    grade.reset_before_grade()
    grade.grade()
    grade.compute_total()
    return grade


def _scoped(grade, scope):
    """The elements *scope* shows, as `sre eval` filters them."""
    return [e for e in grade.get_grade_list() if e.scope & scope]


def _lines(grade):
    """{machine: grade} of the lines of the basic self-evaluation."""
    return {str(e.title)[len('configuration_'):]: e.grade for e in _scoped(grade, params.SELF_EVAL_SCOPE)}


def _items(elements):
    return [(e.title, e.description, e.grade, e.max_grade) for e in elements]


class TestBasicSelfEvaluation:
    """With ``self_evaluation='basic'`` the self-evaluation shows one line per machine, OK when every
    graded item of that machine's own configuration has its maximum (pings left out); the graded
    items go to the instructor's evaluation alone, unchanged."""

    def test_detailed_is_the_default(self, real_lab):
        assert real_lab.Flavor().self_evaluation == 'detailed'

    @pytest.mark.parametrize('self_evaluation', [None, 'detailed'])
    def test_detailed_shows_every_item_to_both(self, real_lab, self_evaluation):
        grade = _basic_grade(real_lab, self_evaluation=self_evaluation, configured=False)
        elements = grade.get_grade_list()
        assert {e.scope for e in elements} == {params.BOTH_EVAL_SCOPE}
        assert not [e for e in elements if str(e.title).startswith('configuration_')]

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    @pytest.mark.parametrize('configured', [False, True])
    def test_basic_gives_the_instructor_the_same_items(self, real_lab, size, configured):
        fault = {'extra_route': {'r1'}} if configured else {}   # an item below its maximum
        detailed = _basic_grade(real_lab, size, 'detailed', configured=configured, **fault)
        basic = _basic_grade(real_lab, size, 'basic', configured=configured, **fault)
        assert _items(_scoped(basic, params.EXO_EVAL_SCOPE)) == _items(detailed.get_grade_list())
        assert {e.scope for e in _scoped(basic, params.EXO_EVAL_SCOPE)} == {params.EXO_EVAL_SCOPE}
        assert (basic._total_grade_exo_eval, basic._total_max_exo_eval, basic.mark_exo_eval()) == (
            detailed._total_grade_exo_eval, detailed._total_max_exo_eval, detailed.mark_exo_eval())

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_one_line_per_machine(self, real_lab, size):
        grade = _basic_grade(real_lab, size)
        machines = list(grade.net_scheme.get_accessible_machine_names())
        lines = _scoped(grade, params.SELF_EVAL_SCOPE)
        assert [str(e.title) for e in lines] == [f'configuration_{m}' for m in machines]
        assert {(e.scope, e.max_grade, e.bonus) for e in lines} == {(params.SELF_EVAL_SCOPE, 1, False)}
        assert [e.description.resolve('fr') for e in lines] == [f'Configuration de {m}' for m in machines]
        assert [e.description.resolve('en') for e in lines] == [f'Configuration of {m}' for m in machines]
        assert [e.description.resolve('de') for e in lines] == [f'Konfiguration von {m}' for m in machines]

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    def test_untouched_every_line_fails(self, real_lab, size):
        grade = _basic_grade(real_lab, size, configured=False)
        assert set(_lines(grade).values()) == {0}
        assert grade._total_grade_self_eval == 0

    @pytest.mark.parametrize('size', ['small', 'medium', 'large'])
    @pytest.mark.parametrize('pings', [None, 'all'])
    def test_configured_every_line_passes_whatever_the_pings(self, real_lab, size, pings):
        grade = _basic_grade(real_lab, size, pings=pings)
        assert set(_lines(grade).values()) == {1}
        ping_grades = {e.grade for e in grade.get_grade_list() if str(e.title).startswith('pings_')}
        assert ping_grades == ({1} if pings else {0})
        assert (grade._total_grade_exo_eval == grade._total_max_exo_eval) == bool(pings)

    @pytest.mark.parametrize('size', ['small', 'large'])
    @pytest.mark.parametrize('machine, fault', [
        ('r2', 'no_forwarding'),
        ('gw', 'no_forwarding'),
        ('m1', 'forwarding'),
        ('m1', 'drop_default'),
        ('r2', 'drop_default'),
        ('gw', 'drop_route'),
        ('r1', 'extra_route'),
        ('r1', 'persistent_error'),
        ('m0', 'persistent_error'),
    ])
    def test_a_fault_fails_its_machine_alone(self, real_lab, size, machine, fault):
        routers = set(real_lab_routers(real_lab, size))
        kwargs = {
            'no_forwarding': {'forwarding': routers - {machine}},
            'forwarding': {'forwarding': routers | {machine}},
            'drop_default': {'drop_default': {machine}},
            'drop_route': {'drop_route': {machine}},
            'extra_route': {'extra_route': {machine}},
            'persistent_error': {'persistent_error': {machine}},
        }[fault]
        grade = _basic_grade(real_lab, size, **kwargs)
        lines = _lines(grade)
        assert lines[machine] == 0
        assert {m: g for m, g in lines.items() if m != machine} == {m: 1 for m in lines if m != machine}
        assert grade._total_grade_exo_eval < grade._total_max_exo_eval   # the instructor sees it too

    @pytest.mark.parametrize('size', ['small', 'large'])
    @pytest.mark.parametrize('machine', ['m0', 'r1'])
    @pytest.mark.parametrize('missing', ['gateway', 'route'])
    def test_a_line_missing_in_a_persistent_file(self, real_lab, size, machine, missing):
        """The volatile configuration is right, the file of a green machine lacks its default
        route or another one."""
        grade = _basic_grade(real_lab, size, persistent_missing={machine: missing})
        lines = _lines(grade)
        assert lines[machine] == 0
        assert {m: g for m, g in lines.items() if m != machine} == {m: 1 for m in lines if m != machine}

    def test_a_project_without_flavor_is_detailed(self, real_lab):
        grade = _basic_grade(real_lab, 'small', flavor=False)
        assert grade.get_data().flavor is None
        assert {e.scope for e in grade.get_grade_list()} == {params.BOTH_EVAL_SCOPE}

    @pytest.mark.parametrize('self_evaluation, scope', [
        ('detailed', params.BOTH_EVAL_SCOPE), ('basic', params.EXO_EVAL_SCOPE)])
    def test_the_pings_of_a_debug_project(self, real_lab, self_evaluation, scope):
        """A debug project also has one item per ping, in the scope of the other items."""
        grade = _basic_grade(real_lab, 'small', self_evaluation, debug=True)
        pings = [e for e in grade.get_grade_list() if re.fullmatch(r'pings_\w+_\w+', str(e.title))]
        assert len(pings) == sum(len(targets) for targets in _SMALL_ROUTED.values())
        assert {e.scope for e in pings} == {scope}

    def test_a_forwarding_host_beyond_the_maximum_penalty(self, real_lab):
        """Every host forwards: the penalty stops at forwarding_maximum_penalty (items of 0 / 0
        beyond it), every host still has its line failed."""
        grade = _basic_grade(real_lab, 'large', forwarding=set(real_lab_routers(real_lab, 'large')) | {
            f'm{i}' for i in range(8)})
        non_routers = grade.get_data().non_routers
        penalties = [e.grade for e in grade.get_grade_list()
                     if str(e.title) in {f'ip_forward_{m}' for m in non_routers}]
        assert sorted(penalties) == [-1] * real_lab.forwarding_maximum_penalty + [0] * (
            len(non_routers) - real_lab.forwarding_maximum_penalty)
        lines = _lines(grade)
        assert {m: lines[m] for m in non_routers} == {m: 0 for m in non_routers}
        assert {m: g for m, g in lines.items() if m not in non_routers} == {
            m: 1 for m in lines if m not in non_routers}

    def test_the_route_items_of_gw_are_graded(self, real_lab):
        """gw's default route (Docker's) is not graded, so its line does not need it."""
        grade = _basic_grade(real_lab, 'large', drop_default={'gw'})
        assert _lines(grade)['gw'] == 1

    def test_an_older_flavor_is_detailed(self, real_lab):
        """A project started, or an archive written, before the field: its flavor has no key."""
        flavor = real_lab.Flavor(network_size='medium', self_evaluation='basic')
        real_lab.Data.compute_pre_generate(flavor)
        data = real_lab.Data.generate(flavor=flavor)
        object.__setattr__(data, 'flavor', flavor)
        d = data.to_dict()
        assert d['flavor']['data'].pop('self_evaluation') == 'basic'
        assert real_lab.Data.from_dict(d).flavor.self_evaluation == 'detailed'

    def test_the_form_value(self, real_lab):
        flavor = real_lab.Flavor.from_form_dict({'network_size': 'small', 'self_evaluation': 'basic'})
        assert flavor.self_evaluation == 'basic'
        assert real_lab.Flavor.from_form_dict({'network_size': 'small'}).self_evaluation == 'detailed'

    @pytest.mark.parametrize('language, heading, labels', [
        ('fr', '**Auto-évaluation :**',
         ['Détaillée (une ligne par élément noté)', 'Simple (une ligne par machine : erreur ou non)']),
        ('en', '**Self-evaluation:**',
         ['Detailed (one line per graded item)', 'Basic (one line per machine: error or not)']),
        ('de', '**Selbstbewertung:**',
         ['Ausführlich (eine Zeile pro bewertetem Punkt)', 'Einfach (eine Zeile pro Maschine: Fehler oder nicht)']),
    ])
    def test_the_form_field(self, real_lab, language, heading, labels):
        from SRE.form_spec import FieldChunk, parse_form_description
        chunks = parse_form_description(real_lab.Flavor.flavor_form.resolve(language), allow_submit=True)
        fields = [c for c in chunks if isinstance(c, FieldChunk)]
        assert [f.name for f in fields] == [
            'network_size', 'ip_choice', 'persistent', 'shell', 'hosts', 'self_evaluation', 'name']
        index = next(i for i, c in enumerate(chunks) if isinstance(c, FieldChunk) and c.name == 'self_evaluation')
        field, text = chunks[index], chunks[index - 1].text
        assert text.strip().splitlines()[-1] == heading
        assert field.kind == 'select'
        assert field.options == list(zip(labels, ['detailed', 'basic']))


def real_lab_routers(lab, size):
    """The routers of a lab of *size*, gw included."""
    lab.Data.compute_pre_generate(lab.Flavor(network_size=size))
    return list(lab.Data.routers)
