"""The ISP access lab (lab/sre/_DRAFT_misc/isp-access.py) without Docker.

The grading is behavioural (hidden subscribers dial, ask for a prefix or a lease, reach `www`), and
every part reads its own machines only.  So the tests of the grade replay **real** evaluations,
recorded on a test host in tests/mock_data/isp-access/: an untouched project, `final`, and each solve
state alone.  From the outputs of `final` they also build what no state gives: a part alone and
everything but a part (the machines of the other parts answer nothing), and wrong solutions (one
answer of one machine changed: PAP accepted, an address outside the pool, a port outside the block, a
rate that is not the plan's…), each of which must lose its own grade elements and nothing else.

The machines that run pppd have a kernel of their own (lib/uml.py): what is done in such a guest is a
command of its machine that holds it.  The helpers of this file read it as if it were done on the
machine (`_plain()`, `_script()`), so a test names a file or a command, not the way it travels; what the
guests have of their own (their start, a reboot, the states that start one again) is tested apart.
"""
import base64
import copy
import datetime
import importlib.util
import json
import re
import shlex
import subprocess
import sys
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path

import pytest

from SRE import hints as hints_log
from SRE import params
from SRE.form_spec import form_fields
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import isp_access  # noqa: E402
import uml  # noqa: E402
from hint_helpers import has_solution  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'isp-access.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'isp-access'

POINTS = {'part1': 18, 'part2': 16, 'part3': 18, 'part4': 18, 'part5': 14, 'part6': 16, 'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 100
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6

# part -> (its solve state, the machines its grade reads, the machines its solve state configures)
PARTS = {
    'part1': ('solve_part1', {'cpe1', 'pc1', 'sub1'}, {'bng1', 'cpe1'}),
    'part2': ('solve_part2', {'sub2', 'radius2'}, {'bng2', 'radius2'}),
    'part3': ('solve_part3', {'sub3', 'bng3', 'cpe3', 'pc3'}, {'bng3', 'cpe3', 'pc3'}),
    'part4': ('solve_part4', {'sub4a', 'sub4b', 'sub4c'}, {'cgn4'}),
    'part5': ('solve_part5', {'sub5'}, {'bng5'}),
    'part6': ('solve_part6', {'cpe6', 'pc6', 'sub6'}, {'bng6', 'radius6', 'cpe6'}),
    'bonus': ('solve_bonus', {'sub7', 'home7'}, {'an7', 'bng7', 'home7'}),
}
FORM_PART = 'part4'
FORM_ELEMENTS = {'p4_report1': 2, 'p4_report2': 2, 'p4_capacity': 2}
QUESTION_HASHES = ['f63afe5ac4382314', '51104006b5c99ab0', 'c3b9f6ee7c7f75e3', '70e775d7c145581b',
                   '435ebc1a13679e0a', '7e430e846b651a99', '29523912eed24c21', 'd348a1f94ae0c45d']
FORM_HASH = QUESTION_HASHES[4]
HIDDEN = {'sub1', 'sub2', 'sub3', 'sub4c', 'radius5', 'sub5', 'sub6', 'sub7'}
VISIBLE = {'bng1', 'cpe1', 'pc1', 'bng2', 'radius2', 'test2', 'bng3', 'cpe3', 'pc3', 'cgn4', 'sub4a', 'sub4b',
           'bng5', 'test5', 'bng6', 'radius6', 'cpe6', 'pc6', 'test6', 'an7', 'bng7', 'home7'}
#: the machines with a kernel of their own: those that run pppd
GUESTS = {'bng1', 'cpe1', 'sub1', 'bng2', 'test2', 'sub2', 'bng5', 'test5', 'sub5', 'bng6', 'cpe6', 'test6', 'sub6'}
RESTARTED = sorted(GUESTS - HIDDEN)                      # those a student may start again as they were
SECTIONS = ('access', 'pppoe', 'auth', 'mtu', 'radius', 'pd', 'cgnat', 'shaping', 'ipoe', 'method')
DRAWS = 200


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('isp_access_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _draw(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture(scope='module')
def data(lab):
    return _draw(lab)


@pytest.fixture(scope='module')
def draws(lab):
    return [_draw(lab) for _ in range(DRAWS)]


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _scheme(lab, data):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return _scheme(lab, data)


def _with(data, **fields):
    """A copy of *data* with other values for some fields."""
    other = copy.deepcopy(data)
    for name, value in fields.items():
        setattr(other, name, value)
    return other


def _en(text):
    return text.resolve('en') if hasattr(text, 'resolve') else str(text)


def _fr(text):
    return text.resolve('fr') if hasattr(text, 'resolve') else str(text)


# what is not prose in a text: the fences, then the code spans
_CODE_RE = re.compile(r'```.*?```|`[^`]*`', re.S)
# some of the commonest English words: none of them is a French word
_ENGLISH_RE = re.compile(r'\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b')


def _english_left(french):
    """The lines of a French text that read as English, outside its code."""
    return [line.strip() for line in _CODE_RE.sub(' ', french).splitlines() if _ENGLISH_RE.search(line)]


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


_SCRIPT_RE = re.compile(rf'echo (\S+) \| {re.escape(uml.TOOL_PATH)} run ')
_WRITE_RE = re.compile(r'mkdir -p \S+\necho (\S*) \| base64 -d > (\S+)\nchmod (\d+) \2\nchown (\S+) \2\n')


def _script(command):
    """The bash script a command of the machine runs in its guest, or None."""
    found = _SCRIPT_RE.match(command)
    return base64.b64decode(found[1]).decode() if found else None


def _plain(command):
    """The command itself, or the one it runs in the guest of its machine."""
    words = shlex.split(command) if command.startswith(f'{uml.TOOL_PATH} run ') else []
    return words[2] if len(words) == 3 else command


def _ops_of(ops, machine):
    return [op for (_s, m), op_list in ops.items() for op in op_list if m == machine]


def _cmds(ops, machine):
    """The commands a state runs on one machine, in its guest when it has one."""
    commands = []
    for op in _ops_of(ops, machine):
        if isinstance(op, str):
            script = _script(op)
            commands += [_plain(op)] if script is None else [line for line in _WRITE_RE.sub('', script).splitlines() if line]
    return commands


def _written(ops, machine):
    """{path: (content, mode)}: the files a state writes on one machine, in its guest when it has one."""
    files = {}
    for op in _ops_of(ops, machine):
        if hasattr(op, 'filename'):
            files[op.filename] = (op.content.decode(), op.permissions)
        else:
            for found in _WRITE_RE.finditer(_script(op) or ''):
                files[found[2]] = (base64.b64decode(found[1]).decode(), int(found[3], 8))
    return files


def _files(ops, machine):
    return {name: content for name, (content, _mode) in _written(ops, machine).items()}


def _everything(ops, machine):
    """The commands and the files a state gives one machine, as one text."""
    return '\n'.join([*_cmds(ops, machine), *(f"{name}\n{text}" for name, text in _files(ops, machine).items())])


def _simulate(lab, data, outputs, answer_states=(), hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code);
    *answer_states*: the states whose cheat answers fill the form; *hints*: the entries of the hints
    taken, as load_hints() reads them."""
    grade = lab.Grade(net_scheme=_scheme(lab, data))
    grade._default_language = lab.default_language
    grade._hints = list(hints)
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            merged = {}
            for state in answer_states:
                merged.update(grade.get_cheat_answers(state) or {})
            grade._answers = merged
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _by_part(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.grade
    return parts


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------

CAPTURES = ('untouched', 'final', *(state for state, _, _ in PARTS.values()))


def _capture(lab, kind):
    """(data, outputs, capture) of tests/mock_data/isp-access/<kind>.json; *outputs* is a dict
    {(machine, step): {command: (stdout, code)}} a test may change."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))
    outputs = {}
    for key, commands in captured['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        outputs[(machine, int(step))] = {command: tuple(result) for command, result in commands.items()}
    return data, outputs, captured


def _answering(outputs, machines=None):
    """An outputs() function of a recorded evaluation; with *machines*, the others answer nothing."""
    def output(machine, command, step):
        if machines is not None and machine not in machines:
            return '', 1
        return outputs[(machine, step)][command]
    return output


def _machines_of(parts):
    return set().union(*(PARTS[p][1] for p in parts)) if parts else set()


def _states_of(parts):
    return tuple(PARTS[p][0] for p in parts)


def _change(outputs, machine, fragment, new):
    """The one recorded command of *machine* that holds *fragment* answers `new(stdout)` instead."""
    found = [(key, command) for key, commands in outputs.items() if key[0] == machine
             for command in commands if fragment in _plain(command)]
    assert len(found) == 1, (machine, fragment, len(found))
    key, command = found[0]
    out, code = outputs[key][command]
    outputs[key][command] = (new(out), code)


def _probe_document(change):
    """A change of the JSON document a probe printed."""
    def new(out):
        document = json.loads(out.strip().splitlines()[-1])
        change(document)
        return json.dumps(document, sort_keys=True) + '\n'
    return new


# ---------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------


class TestModule:
    def test_attributes(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _en(lab.title) == 'ISP access network: PPPoE, RADIUS, prefix delegation and CGNAT'
        assert _fr(lab.title) == "Réseau d'accès d'un FAI : PPPoE, RADIUS, délégation de préfixe et CGNAT"
        assert not hasattr(lab, 'container_engines')                      # every engine runs it, Podman included
        # not 1.x: the archives named isp-access.py 1.0 are those of a former lab this file cannot grade again
        assert int(lab.lab_version.split('.')[0]) >= 2
        assert lab.allow_self_grade and lab.no_mark_on_self_grade and lab.allow_user_states
        assert not getattr(lab, 'allow_save_restore', False)
        assert not hasattr(lab, 'hint_penalties')                         # the hints are free

    def test_machines(self, lab):
        specs = lab.NetScheme._machine_specs
        assert set(specs) == VISIBLE | HIDDEN | {'www'}
        assert {m for m, spec in specs.items() if spec.get('hidden')} == HIDDEN
        assert {m for m, spec in specs.items() if spec.get('allow_connection') is False} == HIDDEN | {'www'}
        assert {spec['image'] for m, spec in specs.items() if m not in GUESTS} == {params.sre_docker_image('identity13')}
        assert not any(specs[m].get('privileged') for m in ('www', 'pc1', 'pc3', 'pc6', 'cgn4', 'sub4a', 'home7'))

    def test_every_machine_that_runs_pppd_is_a_guest(self, lab):
        """A rootless machine may not open /dev/ppp: these have a kernel of their own, and none is privileged."""
        assert set(lab.GUESTS) == GUESTS
        for name in GUESTS:
            spec = lab.NetScheme._machine_specs[name]
            assert spec['image'] == params.sre_docker_image('storage13') and spec['shell'] == uml.GUEST_SHELL
            assert not spec.get('privileged') and 'entrypoint' not in spec
            # every interface of the machine is its guest's
            assert lab.GUESTS[name] == sum(name in machines for machines in lab.NetScheme._topology.values()), name

    def test_every_machine_declares_its_weight(self, lab, ns):
        assert all('weight' in spec for spec in lab.NetScheme._machine_specs.values())
        assert 450 <= ns.get_weight() <= 600                              # a guest never gives its memory back

    def test_a_line_carries_its_site_only(self, lab):
        topology = lab.NetScheme._topology
        for network, machines in topology.items():
            if network == 'core':
                assert set(machines) == {'www', 'bng1', 'bng2', 'bng3', 'cgn4', 'bng5', 'bng6', 'bng7'}
                continue
            sites = {re.sub(r'\D', '', m)[0] for m in machines}
            assert len(sites) == 1 and sites == {re.sub(r'\D', '', network)[0]}, network


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again == data
        for name in ('core', 'pool1', 'access4', 'line7a'):
            assert getattr(again.nets, name) == getattr(data.nets, name)
        assert again.ips.www == data.ips.www and again.ips6.www == data.ips6.www
        assert again.nets6.reserved == data.nets6.reserved

    def test_networks(self, lab, draws):
        shared, bench, doc6 = IPv4Network('100.64.0.0/10'), IPv4Network('198.18.0.0/15'), IPv6Network('2001:db8::/32')
        for d in draws:
            names = ('core', 'pool1', 'lan1', 'pool2', 'mgmt2', 'pool5', 'mgmt5', 'pool6', 'mgmt6', 'lan6', 'old6',
                     'up7', 'subs7', 'access4')
            nets = [getattr(d.nets, name) for name in names]
            assert all(not a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])
            assert all(net.is_private for net in nets[:-1])
            # the shared address space of RFC 6598, but not the block the course takes its examples in
            assert d.nets.access4.subnet_of(shared) and d.nets.access4 != IPv4Network('100.64.0.0/24')
            assert d.ips.cgn4_public.ip in bench and d.ips.cgn4_public.network.prefixlen == 32
            assert not d.nets6.core.overlaps(doc6) and d.nets6.pd_pool.prefixlen == 48
            assert d.nets6.reserved.prefixlen == 56 and d.nets6.reserved.subnet_of(d.nets6.pd_pool)
            assert d.nets6.lan3.prefixlen == 64 and d.nets6.lan3.subnet_of(d.nets6.reserved)
            assert d.nets6.lan3 == isp_access.delegated_subnet(d.nets6.reserved, d.p3_sla_id)
            assert not d.nets6.line3.overlaps(d.nets6.pd_pool) and not d.nets6.core.overlaps(d.nets6.pd_pool)

    def test_accounts(self, lab, draws):
        for d in draws:
            logins = [*d.p1_logins, *d.p2_logins, d.p2_unknown, *d.p5_logins, *d.p6_logins,
                      *(s.login for s in d.sessions())]
            assert len(logins) == len(set(logins)) and all(re.fullmatch(r'[a-z]+', name) for name in logins)
            passwords = [*d.p1_passwords, *d.p2_passwords, *d.p5_passwords, *d.p6_passwords, *d.p6_wrong_passwords,
                         d.p2_secret, d.p5_secret, d.p6_secret]
            assert len(passwords) == len(set(passwords))
            assert all(re.fullmatch(r'[A-Za-z0-9]{10}', word) for word in passwords)
            for site, parts in ((2, d.p2_parts), (5, d.p5_parts), (6, d.p6_parts)):
                assert len(set(parts)) == len(parts)
                # a fixed address is never one the BNG gives by itself: the grade tells them apart
                assert all(not d.pool_first(site) <= d.fixed(site, part) <= d.pool_last(site) for part in parts)
            assert int(d.pool_last(1)) - int(d.pool_first(1)) + 1 == lab.PPP_COUNT

    def test_the_abuse_reports(self, lab, draws):
        for d in draws:
            sessions = d.sessions()
            assert d.p4_block in lab.CGN_BLOCKS
            assert len(set(d.p4_parts)) == 3 and all(2 <= n <= lab.CGN_COUNT for n in d.p4_parts)
            # the three subscribers of the lab are in the plan the solution generates
            assert all(n <= isp_access.cgn_capacity(d.p4_block) for n in d.p4_parts)
            assert not set(d.p4_parts) & {s.index for s in sessions}
            answers = [isp_access.abuse_login(sessions, d.p4_block, port, when)
                       for port, when in zip(d.p4_ports, d.p4_times)]
            assert answers == d.p4_answers and answers[0] != answers[1]
            for port, when, answer in zip(d.p4_ports, d.p4_times, d.p4_answers):
                index = isp_access.cgn_index(port, d.p4_block)
                holders = [s for s in sessions if s.index == index]
                # the address changed hands that day: the block alone does not name the subscriber
                assert len(holders) == 3 and len({s.login for s in holders}) == 3
                # and the time is well inside one session, whatever the time zone of the reader is not
                assert any(s.login == answer and s.start + 900 <= when < s.stop - 900 for s in holders)

    def test_the_plans(self, lab, draws):
        for d in draws:
            assert len(d.p5_downs) == len(d.p5_ups) == 3
            for rates in (d.p5_downs, d.p5_ups):
                low, high = sorted(rates[1:])
                # the two plans the grader measures cannot both be met by one rate for everybody
                assert lab.RATE_HIGH * low < lab.RATE_LOW * high
            assert d.p5_downs[0] not in d.p5_downs[1:]          # nor by the rate of the test account
            assert all(d.plan(n) == f"{d.p5_downs[n]}/{d.p5_ups[n]}" for n in range(3))

    def test_the_lines_of_the_bonus(self, lab, draws):
        for d in draws:
            a, b = d.nets.line7a, d.nets.line7b
            assert a != b and a.prefixlen == b.prefixlen == 28
            assert a.subnet_of(d.nets.subs7) and b.subnet_of(d.nets.subs7)
            for n, line in enumerate((a, b)):
                first, last = d.line_range(n)
                assert first in line and last in line and first < last
                assert d.ips.an7_gateway.ip not in line           # the gateway is in no range

    def test_every_fault_is_drawn(self, lab, draws):
        assert {d.p6_cpe_fault for d in draws} == set(isp_access.CPE_FAULTS)
        assert {d.p6_radius_fault for d in draws} == set(isp_access.RADIUS_FAULTS)
        assert {d.p6_bng_fault for d in draws} == set(isp_access.BNG_FAULTS)
        assert {d.p6_mss_fault for d in draws} == set(isp_access.MSS_FAULTS)

    def test_two_instances_differ_in_what_a_student_types(self, lab):
        """(Several instances: two alone may draw the same pool, one pair in two thousand.)"""
        drawn = [_draw(lab) for _ in range(6)]
        for value in (lambda d: d.p1_logins, lambda d: d.p1_passwords, lambda d: d.p2_secret, lambda d: d.nets.pool1,
                      lambda d: d.nets6.pd_pool, lambda d: d.ips.cgn4_public, lambda d: d.p4_sessions,
                      lambda d: d.p4_answers):
            assert len({repr(value(d)) for d in drawn}) > 1


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_the_machines_of_a_part_start_empty(self, ns):
        """rule: a given configuration never solves a part."""
        ops = _state_ops(ns, 'initial')
        for bng in ('bng1', 'bng2', 'bng5'):
            text = _everything(ops, bng)
            assert 'pppoe-server' not in text and isp_access.CHAP_SECRETS not in text
            assert 'radius' not in text and 'ip-up' not in text
        assert not any('pon' in c for c in _cmds(ops, 'cpe1')) and isp_access.PEERS_DIR not in _everything(ops, 'cpe1')
        assert 'maxseg' not in _everything(ops, 'cpe1')
        assert 'clients.conf' not in _everything(ops, 'radius2') and 'freeradius' not in _everything(ops, 'radius2')
        assert 'kea' not in _everything(ops, 'bng3') and 'route' not in ' '.join(_cmds(ops, 'bng3'))
        assert 'dhcp6c.conf' not in _everything(ops, 'cpe3') and 'radvd' not in _everything(ops, 'cpe3')
        assert 'snat' not in _everything(ops, 'cgn4') and 'nft -f' not in _everything(ops, 'cgn4')
        assert 'dhcrelay' not in _everything(ops, 'an7') and 'dhcpd' not in _everything(ops, 'bng7')
        assert 'dhclient' not in _everything(ops, 'home7')

    def test_what_is_given(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        for box in ('cpe1', 'cpe6'):
            assert 'oifname "ppp0" masquerade' in _files(ops, box)[lab.NAT_NFT]
        # cpe3 has the DUID the reservation of the question names
        assert isp_access.duid_file_cmd(data.p3_duid) in _cmds(ops, 'cpe3')
        log = _files(ops, 'cgn4')[lab.CGN_LOG]
        assert log == isp_access.render_line_sessions(data.sessions(), data.nets.access4)
        assert f"ip addr add {data.ips.cgn4_public} dev lo" in _cmds(ops, 'cgn4')
        # www: the large file behind a path MTU black hole, and no route to the access network of site 4
        www = _everything(ops, 'www')
        assert 'frag-needed' in _files(ops, 'www')['/etc/sre-www/blackhole.nft']
        assert str(data.nets.access4.network_address) not in www
        assert str(data.nets.pool1.network_address) in www and str(data.ips.cgn4_public.ip) in www

    def test_the_probes_and_the_test_lines(self, ns):
        ops = _state_ops(ns, 'initial')
        script = (_REPO / 'lib' / 'pppoe_probe.py').read_text()
        for machine in ('sub1', 'sub2', 'sub5', 'sub6'):
            files = _files(ops, machine)
            assert files[isp_access.PPPOE_PROBE_PATH] == script and isp_access.PPPOE_DIAL_PATH not in files
        for machine in ('test2', 'test5', 'test6'):
            assert '--dial' in _files(ops, machine)[isp_access.PPPOE_DIAL_PATH]
        # the box of site 6 has no test tool: a test dial there would leave by the box's own session
        assert isp_access.PPPOE_DIAL_PATH not in _files(ops, 'cpe6')
        assert '/usr/local/sbin/ipv6_probe.py' in _files(ops, 'sub3')
        assert '/usr/local/sbin/dhcp_probe.py' in _files(ops, 'sub7')

    def test_the_hidden_radius_server_of_site_5_sends_the_plans(self, ns, data):
        users = _files(_state_ops(ns, 'initial'), 'radius5')['/root/users.new']
        for n in range(3):
            assert f'{data.p5_logins[n]}\tCleartext-Password := "{data.p5_passwords[n]}"' in users
            assert f'Filter-Id = "{data.plan(n)}"' in users
            assert f"Framed-IP-Address = {data.fixed(5, data.p5_parts[n])}" in users

    @pytest.mark.parametrize('fault', isp_access.CPE_FAULTS)
    def test_the_box_of_site_6(self, lab, data, tmp_pub_dir, fault):
        d = _with(data, p6_cpe_fault=fault)
        scheme = _scheme(lab, d)
        peer_file = f"{isp_access.PEERS_DIR}/{isp_access.PEER_NAME}"
        broken = _files(_state_ops(scheme, 'initial'), 'cpe6')
        repaired = _files(_state_ops(scheme, 'solve_part6'), 'cpe6')
        good_peer = isp_access.render_peer('eth0', d.p6_logins[0])
        good_secrets = isp_access.render_secrets([(d.p6_logins[0], d.p6_passwords[0])])
        assert (broken[peer_file], broken[isp_access.CHAP_SECRETS]) != (good_peer, good_secrets)
        assert (repaired[peer_file], repaired[isp_access.CHAP_SECRETS]) == (good_peer, good_secrets)
        # one thing is wrong, the rest is the working configuration
        assert (broken[peer_file] == good_peer) != (broken[isp_access.CHAP_SECRETS] == good_secrets)

    @pytest.mark.parametrize('fault', isp_access.RADIUS_FAULTS)
    def test_the_entry_of_subscriber_x(self, lab, data, tmp_pub_dir, fault):
        d = _with(data, p6_radius_fault=fault, p6_bng_fault='nft_drop')
        scheme = _scheme(lab, d)
        broken = _files(_state_ops(scheme, 'initial'), 'radius6')['/root/users.new']
        repaired = _files(_state_ops(scheme, 'solve_part6'), 'radius6')['/root/users.new']
        entries = [isp_access.radius_fault_entry(None, d.p6_logins[n], d.p6_passwords[n], d.fixed(6, d.p6_parts[n]), '')
                   for n in range(3)]
        assert repaired == ''.join(entries)
        # the entries of the box and of Y are right, the one of X is not
        assert broken.startswith(entries[0]) and broken.endswith(entries[2]) and entries[1] not in broken

    @pytest.mark.parametrize('fault', isp_access.BNG_FAULTS)
    def test_the_cut_of_subscriber_y(self, lab, data, tmp_pub_dir, fault):
        d = _with(data, p6_bng_fault=fault, p6_radius_fault='suspended')
        scheme = _scheme(lab, d)
        address = str(d.fixed(6, d.p6_parts[2]))
        initial = _state_ops(scheme, 'initial')
        users = _files(initial, 'radius6')['/root/users.new']
        on_bng = '\n'.join(c for c in [*_cmds(initial, 'bng6'), *_files(initial, 'bng6').values()]
                           if 'pppoe-server' not in c)
        if fault == 'wrong_address':
            # an address of a network www has no route to, and nothing on the BNG
            wrong = str(d.nets.old6[d.p6_parts[2]])
            assert f"Framed-IP-Address = {wrong}" in users and address not in users and address not in on_bng
            assert str(d.nets.old6.network_address) not in _everything(initial, 'www')
        else:
            assert f"Framed-IP-Address = {address}" in users and address in on_bng
        solved = _state_ops(scheme, 'solve_part6')
        assert isp_access.bng_fault_clear_cmd(address) in _cmds(solved, 'bng6')
        assert f"Framed-IP-Address = {address}" in _files(solved, 'radius6')['/root/users.new']

    @pytest.mark.parametrize('fault', isp_access.MSS_FAULTS)
    def test_the_clamp_of_site_6(self, lab, data, tmp_pub_dir, fault):
        d = _with(data, p6_mss_fault=fault)
        scheme = _scheme(lab, d)
        broken = _files(_state_ops(scheme, 'initial'), 'cpe6')
        assert broken.get(lab.MSS_NFT, '') == isp_access.render_mss_fault(fault, line='eth0', port=8000)
        assert broken.get(lab.MSS_NFT) != isp_access.render_mss_clamp()
        assert _files(_state_ops(scheme, 'solve_part6'), 'cpe6')[lab.MSS_NFT] == isp_access.render_mss_clamp()


class TestStates:
    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_a_solve_state_configures_its_site_only(self, ns, part):
        state, _, machines = PARTS[part]
        assert {m for (_s, m) in _state_ops(ns, state)} == machines

    def test_final_is_every_solve_state(self, ns):
        final = _state_ops(ns, 'final')
        assert {m for (_s, m) in final} == set().union(*(machines for _, _, machines in PARTS.values()))
        for state, _, machines in PARTS.values():
            alone = _state_ops(ns, state)
            for machine in machines:
                assert _everything(alone, machine) in _everything(_state_ops(ns, 'final'), machine)

    def test_the_states(self, lab, ns):
        names = {name for name in dir(lab.NetScheme) if name.startswith('solve_')} | {'initial', 'final'}
        assert names == {'initial', 'final', *(state for state, _, _ in PARTS.values())}

    def test_the_states_are_described_in_french(self, lab):
        description = lab.NetScheme.solve_part4._sre_state_description
        assert _en(description) == 'Part 4: solution (the port blocks of cgn4, the form)'
        assert _fr(description) == 'Partie 4 : solution (les blocs de ports de cgn4, le formulaire)'
        for state in ('final', *(state for state, _, _ in PARTS.values())):
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert _fr(description) != _en(description) and not _english_left(_fr(description)), state

    def test_what_each_solution_writes(self, lab, ns, data):
        part1 = _state_ops(ns, 'solve_part1')
        assert _files(part1, 'bng1')[isp_access.CHAP_SECRETS] == isp_access.render_secrets(
            list(zip(data.p1_logins, data.p1_passwords)))
        assert 'require-chap' in _files(part1, 'bng1')[isp_access.PPPOE_SERVER_OPTIONS]
        assert 'plugin radius.so' not in _files(part1, 'bng1')[isp_access.PPPOE_SERVER_OPTIONS]
        assert 'maxseg size set rt mtu' in _files(part1, 'cpe1')[lab.MSS_NFT]
        part2 = _state_ops(ns, 'solve_part2')
        assert 'plugin radius.so' in _files(part2, 'bng2')[isp_access.PPPOE_SERVER_OPTIONS]
        assert isp_access.CHAP_SECRETS not in _files(part2, 'bng2')            # the accounts are in RADIUS
        assert data.p2_secret in _files(part2, 'bng2')[isp_access.RADIUSCLIENT_SERVERS]
        part3 = _state_ops(ns, 'solve_part3')
        kea = json.loads(_files(part3, 'bng3')[isp_access.KEA_CONF])['Dhcp6']['subnet6'][0]
        assert kea['reservations'] == [{'duid': data.p3_duid, 'prefixes': [str(data.nets6.reserved)]}]
        assert f"sla-id {data.p3_sla_id};" in _files(part3, 'cpe3')[isp_access.DHCP6C_CONF]
        part4 = _state_ops(ns, 'solve_part4')
        assert _files(part4, 'cgn4')[lab.CGN_SCRIPT] == lab.cgnat_script(data)
        part5 = _state_ops(ns, 'solve_part5')
        options = _files(part5, 'bng5')[isp_access.PPPOE_SERVER_OPTIONS]
        assert 'plugin radius.so' in options and 'plugin radattr.so' in options
        assert _files(part5, 'bng5')[lab.SHAPING_SCRIPT] == isp_access.render_shaping_script()
        bonus = _state_ops(ns, 'solve_bonus')
        assert 'agent.circuit-id = "eth0"' in _files(bonus, 'bng7')['/etc/dhcp/dhcpd.conf']
        assert any('dhcrelay -a -i eth0 -i eth1 -i eth2' in c for c in _cmds(bonus, 'an7'))
        assert any('INTERFACESv4="eth1"' in c for c in _cmds(bonus, 'bng7'))


# ---------------------------------------------------------------------------
# the guests: the machines with a kernel of their own
# ---------------------------------------------------------------------------


class TestGuests:
    def test_nothing_is_written_on_the_machine_of_a_guest(self, ns):
        """The students are in the guest: a file of the machine would never be seen by them."""
        for state in ('initial', 'final', *(f'restart_{m}' for m in RESTARTED)):
            ops = _state_ops(ns, state)
            for op in (op for machine in GUESTS for op in _ops_of(ops, machine)):
                if hasattr(op, 'filename'):
                    assert op.filename in (uml.TOOL_PATH, uml.SHELL_PATH, uml.CONF_PATH), (state, op.filename)
                else:
                    assert uml.TOOL_PATH in op, (state, op[:80])

    def test_what_a_guest_has_at_the_start(self, lab, ns, data):
        ops, ips = _state_ops(ns, 'initial'), data.ips
        for machine, own in {'bng1': ips.bng1_core, 'cpe1': ips.cpe1_lan, 'bng2': ips.bng2_mgmt, 'bng5': ips.bng5_mgmt,
                             'bng6': ips.bng6_mgmt, 'cpe6': ips.cpe6_lan}.items():
            files = _files(ops, machine)
            # pppd's RADIUS plugin finds its own address by the name of the machine
            assert f'{own.ip} {machine}\n' in files['/etc/hosts']
            assert files[lab.FORWARD_CONF] == 'net.ipv4.ip_forward = 1\n'
            assert 'systemctl enable -q --now nftables' in _cmds(ops, machine)
            assert ('oifname "ppp0" masquerade' in files.get(lab.NAT_NFT, '')) == (machine in lab.BOXES)
        for machine in GUESTS:
            networks = [name for name in _files(ops, machine) if name.startswith('/etc/systemd/network/')]
            assert len(networks) == lab.GUESTS[machine], machine
        # the lines carry no address: a session does
        for machine, line in (('bng1', 'eth1'), ('cpe1', 'eth0'), ('sub1', 'eth0'), ('test5', 'eth0'), ('bng6', 'eth1')):
            text = _files(ops, machine)[f'/etc/systemd/network/20-{line}.network']
            assert 'Address=' not in text.replace('LinkLocalAddressing', '') and 'RequiredForOnline=carrier' in text

    def test_every_script_is_read_by_bash(self, ns):
        for state in ('initial', 'final', 'restart_bng6', 'restart_cpe6'):
            ops = _state_ops(ns, state)
            scripts = [_script(op) for machine in GUESTS for op in _ops_of(ops, machine) if isinstance(op, str)]
            assert any(scripts)
            done = subprocess.run(['bash', '-n'], input='\n'.join(s for s in scripts if s), capture_output=True, text=True)
            assert done.returncode == 0, (state, done.stderr)

    def test_the_tests_leave_a_guest_the_time_to_start(self, lab, data, tmp_pub_dir):
        for (machine, _step), commands in _simulate(lab, data, _nothing).get_tests().items():
            if machine in GUESTS:
                assert all(timeout >= uml.TEST_TIMEOUT for _command, timeout in commands), machine


class TestRestart:
    """What a student may do: start one of the visible guests again as it was."""

    def test_the_states(self, lab):
        states = {name: getattr(lab.NetScheme, name) for name in dir(lab.NetScheme)
                  if hasattr(getattr(lab.NetScheme, name), '_sre_state_description')}
        allowed = {name for name, state in states.items() if state._sre_state_user_allowed}
        assert allowed == {f'restart_{machine}' for machine in RESTARTED}
        for machine in RESTARTED:
            description = states[f'restart_{machine}']._sre_state_description
            assert _en(description).startswith(f'Start {machine} again')
            assert _fr(description).startswith(f'Recommencer avec {machine} ')
            assert lab._TRANSLATIONS['fr'][_en(description)] == _fr(description)

    @pytest.mark.parametrize('machine', RESTARTED)
    def test_the_guest_is_what_it_was(self, ns, machine):
        """Thrown away, then given everything it had at the start of the project, its faults included."""
        initial, again = _state_ops(ns, 'initial'), _state_ops(ns, f'restart_{machine}')
        mine, reset = _ops_of(again, machine), f'{uml.TOOL_PATH} reset'
        assert mine.count(reset) == 1 and mine.index(reset) < mine.index(f'{uml.TOOL_PATH} start')
        assert [c for c in _cmds(again, machine) if c != reset] == _cmds(initial, machine)
        assert _written(again, machine) == _written(initial, machine)

    @pytest.mark.parametrize('machine', RESTARTED)
    def test_the_other_machines_keep_their_work(self, lab, ns, machine):
        ops = _state_ops(ns, f'restart_{machine}')
        others = {m: (_cmds(ops, m), _files(ops, m)) for (_s, m) in ops if m != machine}
        # the other end of the session of a box: it dials again, or its session is ended
        expected = {'bng1': {'cpe1': lab.DIAL_AGAIN_CMD}, 'bng6': {'cpe6': lab.BACK_ONLINE_CMD},
                    'cpe1': {'bng1': 'pkill -x pppd; true'}, 'cpe6': {'bng6': 'pkill -x pppd; true'}}.get(machine, {})
        assert others == {m: ([command], {}) for m, command in expected.items()}

    def test_a_box_dials_again_with_the_pppd_it_has(self, lab):
        """SIGHUP: pppd hangs up and, being told to persist, dials again; ended, the box would stay offline."""
        assert lab.DIAL_AGAIN_CMD == 'pkill -HUP -x pppd; true'

    @pytest.mark.parametrize('before, after, sleeps', [('1', 3, 3), ('1', 99, 21), ('', 99, 1)])
    def test_a_box_that_was_online_is_waited_for(self, lab, tmp_path, before, after, sleeps):
        """After restart_bng6: as long as it takes, 20 s at most; not at all for a box that was offline (its fault is there)."""
        (tmp_path / 'log').write_text('')
        stand_ins = {'ip': f'n=$(grep -c sleep {tmp_path}/log); h=$(grep -c pkill {tmp_path}/log)\n'
                           f'if [ $h = 0 ]; then [ -n "{before}" ]; else [ $n -ge {after} ]; fi && echo "ppp0 inet 10.0.0.9"\n',
                     'sleep': f'echo "sleep $*" >> {tmp_path}/log\n', 'pkill': f'echo "pkill $*" >> {tmp_path}/log\n'}
        for name, text in stand_ins.items():
            (tmp_path / name).write_text('#!/bin/sh\n' + text)
            (tmp_path / name).chmod(0o755)
        done = subprocess.run(['sh', '-c', lab.BACK_ONLINE_CMD], env={'PATH': f'{tmp_path}:/usr/bin:/bin'}, capture_output=True, text=True)
        log = (tmp_path / 'log').read_text().splitlines()
        assert done.returncode == 0 and log[0] == 'pkill -HUP -x pppd' and log.count('sleep 1') == sleeps


# ---------------------------------------------------------------------------
# the grade: what is registered
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())
        assert len(grade.get_grade_list()) == 36
        assert not any(e.hint_penalty for e in grade.get_grade_list())

    def test_no_answer_scores_zero(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (0, 0)
        # the form alone gives the points of its three answers and nothing of a machine
        grade = _simulate(lab, data, _nothing, answer_states=('final',))
        assert {t: g for t, (g, _) in _grades(grade).items() if g} == FORM_ELEMENTS

    def test_the_machines_each_part_reads(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        assert {m for (m, _s) in grade.get_tests()} == _machines_of(PARTS)
        # every part has machines of its own
        sets = [machines for _, machines, _ in PARTS.values()]
        assert all(not a & b for i, a in enumerate(sets) for b in sets[i + 1:])
        assert grade.max_step == 2                           # the accounting file, after the sessions

    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        text = _LAB_PATH.read_text()
        assert re.findall(r'hash="([0-9a-f]{16})"', text) == QUESTION_HASHES
        assert len(re.findall(r'self\.question_(?:form|dummy|text)\(', text)) == len(QUESTION_HASHES)
        questions = _simulate(lab, data, _nothing).get_questions_ordered()
        assert [q.question_hash for q in questions] == QUESTION_HASHES

    def test_the_form(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert [q.question_hash for q in forms] == [FORM_HASH]
        assert [f['name'] for f in forms[0].fields] == ['report1', 'report2', 'capacity']
        expected = {'report1': data.p4_answers[0], 'report2': data.p4_answers[1],
                    'capacity': str(isp_access.cgn_capacity(data.p4_block))}
        for state in ('final', 'solve_part4'):
            assert json.loads(grade.get_cheat_answers(state)[FORM_HASH]) == expected
        for state in ('solve_part1', 'solve_part6', 'solve_bonus'):
            assert not grade.get_cheat_answers(state)

    @pytest.mark.parametrize('typed, points', [
        ({'report1': ' {0} ', 'report2': '{1}', 'capacity': ' {2} '}, 6),          # spaces around
        ({'report1': '{0}', 'report2': '{0}', 'capacity': '{2}'}, 4),
        ({'report1': '{1}', 'report2': '{0}', 'capacity': '0{2}'}, 0),             # swapped
        ({'report1': '', 'report2': '', 'capacity': ''}, 0)])
    def test_the_typed_answers(self, lab, data, tmp_pub_dir, typed, points):
        values = (data.p4_answers[0], data.p4_answers[1], str(isp_access.cgn_capacity(data.p4_block)))
        grade = lab.Grade(net_scheme=_scheme(lab, data))
        grade._default_language = lab.default_language
        grade._answers = {FORM_HASH: json.dumps({k: v.format(*values) for k, v in typed.items()})}
        grade.reset_before_grade()
        grade.grade()
        assert sum(_grades(grade)[title][0] for title in FORM_ELEMENTS) == points

    def test_the_tests_depend_on_the_data_only(self, lab, data, tmp_pub_dir):
        """The same commands whatever the machines answered (a probe spec built from a result would
        change the command between two passes, and its result would be lost)."""
        _, outputs, _ = _capture(lab, 'final')
        d, _, _ = _capture(lab, 'final')
        with_answers = _simulate(lab, d, _answering(outputs), answer_states=('final',))
        without = _simulate(lab, d, _nothing)
        assert ({k: set(v) for k, v in with_answers.get_tests().items()}
                == {k: set(v) for k, v in without.get_tests().items()})


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


class TestReplay:
    def test_the_captures_are_those_of_this_lab(self, lab, tmp_pub_dir):
        assert sorted(p.stem for p in MOCK.glob('*.json')) == sorted(CAPTURES)
        for kind in CAPTURES:
            d, outputs, _ = _capture(lab, kind)
            grade = _simulate(lab, d, _nothing)
            registered = {key: {command for command, _t in commands} for key, commands in grade.get_tests().items()}
            assert {key: set(commands) for key, commands in outputs.items()} == registered, kind

    def test_untouched(self, lab, tmp_pub_dir):
        d, outputs, captured = _capture(lab, 'untouched')
        grade = _simulate(lab, d, _answering(outputs))
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert all(got == 0 for got, _ in _grades(grade).values())

    def test_final(self, lab, tmp_pub_dir):
        d, outputs, captured = _capture(lab, 'final')
        assert set(captured['answers']) - {'auto_eval_count'} == {FORM_HASH}
        grade = _simulate(lab, d, _answering(outputs), answer_states=('final',))
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL) == tuple(captured['total'])

    def test_final_without_the_form_loses_its_answers_only(self, lab, tmp_pub_dir):
        d, outputs, _ = _capture(lab, 'final')
        grade = _simulate(lab, d, _answering(outputs))
        assert _lost(grade) == set(FORM_ELEMENTS)
        assert _totals(grade) == (NON_BONUS_TOTAL - sum(FORM_ELEMENTS.values()), BONUS_TOTAL)

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_each_solve_state_alone(self, lab, tmp_pub_dir, part):
        """The real evaluation of a project where one solve state was applied: its part, nothing else."""
        state = PARTS[part][0]
        d, outputs, captured = _capture(lab, state)
        grade = _simulate(lab, d, _answering(outputs), answer_states=(state,))
        assert _by_part(grade) == {p: (POINTS[p] if p == part else 0) for p in POINTS}
        want = (0, POINTS[part]) if part in BONUS_PARTS else (POINTS[part], 0)
        assert _totals(grade) == want == tuple(captured['total'])

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        d, outputs, _ = _capture(lab, 'final')
        grade = _simulate(lab, d, _answering(outputs, _machines_of({part})), answer_states=_states_of({part}))
        assert _by_part(grade) == {p: (POINTS[p] if p == part else 0) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_everything_but_one_part(self, lab, tmp_pub_dir, part):
        d, outputs, _ = _capture(lab, 'final')
        others = set(PARTS) - {part}
        grade = _simulate(lab, d, _answering(outputs, _machines_of(others)), answer_states=_states_of(others))
        assert _by_part(grade) == {p: (0 if p == part else POINTS[p]) for p in POINTS}

    def test_the_sessions_of_the_grader_as_recorded(self, lab, tmp_pub_dir):
        """What the lab's texts say of a refused dial is what pppd printed."""
        d, outputs, _ = _capture(lab, 'final')
        command, (out, _) = next(iter(outputs[('sub1', 1)].items()))
        run = isp_access.parse_pppoe_probe(out)
        good, badpw, pap = run.dial('good'), run.dial('badpw'), run.dial('pap')
        assert good.up and good.mtu == 1492 and good.peer == d.ips.bng1_ppp.ip
        assert badpw.rc == 19 and badpw.auth_failed and badpw.refused
        assert any('CHAP authentication failed' in line for line in badpw.log)
        assert pap.rc == 16 and pap.refused and not pap.auth_failed
        assert any('LCP terminated by peer (peer refused to authenticate)' in line for line in pap.log)
        assert not run.errors and run.ended - run.started < 15

    @pytest.mark.parametrize('machine, part', [('sub1', 'part1'), ('sub2', 'part2'), ('sub5', 'part5'), ('sub6', 'part6')])
    def test_a_guest_that_does_not_answer(self, lab, tmp_pub_dir, machine, part):
        """No point without the subscriber of the site, and the other parts keep theirs."""
        d, outputs, _ = _capture(lab, 'final')
        grade = _simulate(lab, d, lambda m, c, s: ('', 255) if m == machine else outputs[(m, s)][c], ('final',))
        assert {p for p, points in _by_part(grade).items() if points < POINTS[p]} == {part}

    def test_the_rates_of_a_guest(self, lab, tmp_pub_dir):
        """tbf and the policer in a guest give the plan, as on an ordinary machine."""
        d, outputs, _ = _capture(lab, 'final')
        run = isp_access.parse_pppoe_probe(next(iter(outputs[('sub5', 1)].values()))[0])
        for name, down, up in (('first', d.p5_downs[1], d.p5_ups[1]), ('second', d.p5_downs[2], d.p5_ups[2])):
            checks = run.dial(name).checks
            assert 0.9 <= checks['down']['kbit'] / down <= 1.05 and 0.9 <= checks['up']['kbit'] / up <= 1.05


# ---------------------------------------------------------------------------
# wrong solutions: one answer of `final` changed
# ---------------------------------------------------------------------------


def _dial(dial_id, **values):
    def change(document):
        document['dials'][dial_id].update(values)
    return _probe_document(change)


def _check(dial_id, check_id, **values):
    def change(document):
        document['dials'][dial_id]['checks'][check_id].update(values)
    return _probe_document(change)


def _echo_lines(new_ip=None, port_shift=0):
    """The answers of the echo server with another client address or other client ports."""
    def new(out):
        if new_ip is not None:
            out = re.sub(r'CLIENT_IP=\S+', f'CLIENT_IP={new_ip}', out)
        return re.sub(r'CLIENT_PORT=(\d+)', lambda m: f'CLIENT_PORT={int(m.group(1)) + port_shift}', out)
    return new


class TestWrongSolutions:
    @pytest.fixture()
    def final(self, lab, tmp_pub_dir):
        d, outputs, _ = _capture(lab, 'final')
        return d, outputs

    def _lost(self, lab, final):
        d, outputs = final
        return _lost(_simulate(lab, d, _answering(outputs), answer_states=('final',)))

    # --- part 1 ---

    def test_pap_accepted(self, lab, final):
        _change(final[1], 'sub1', 'pppoe_probe', _dial('pap', rc=0, up=True, connected=True))
        assert self._lost(lab, final) == {'p1_refusals'}

    def test_any_password_accepted(self, lab, final):
        _change(final[1], 'sub1', 'pppoe_probe', _dial('badpw', rc=0, up=True, auth_failed=False))
        assert self._lost(lab, final) == {'p1_refusals'}

    def test_no_server_is_no_refusal(self, lab, final):
        """Nobody answering the discovery is not a refused password."""
        def change(document):
            for dial_id in ('good', 'badpw', 'pap'):
                document['dials'][dial_id].update(rc=10, up=False, connected=False, auth_failed=False, local=None)
        _change(final[1], 'sub1', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p1_second_account', 'p1_refusals'}

    def test_the_box_with_an_address_outside_the_pool(self, lab, final):
        d = final[0]
        outside = str(d.nets.pool1[200])
        _change(final[1], 'cpe1', 'ip -j addr show', lambda out: out.replace(self._ppp_local(out), outside))
        assert self._lost(lab, final) == {'p1_cpe_session'}

    @staticmethod
    def _ppp_local(out):
        return next(a['local'] for entry in json.loads(out) if entry.get('link_type') == 'ppp'
                    for a in entry['addr_info'] if a['family'] == 'inet')

    def test_the_box_with_an_mtu_of_1500(self, lab, final):
        def new(out):
            entries = json.loads(out)
            for entry in entries:
                if entry.get('link_type') == 'ppp':
                    entry['mtu'] = 1500
            return json.dumps(entries)
        _change(final[1], 'cpe1', 'ip -j addr show', new)
        assert self._lost(lab, final) == {'p1_cpe_session'}

    def test_the_mtu_of_the_pc_lowered(self, lab, final):
        """The customer's machine keeps its MTU: lowering it there is not the operator's answer."""
        _change(final[1], 'pc1', 'cat /sys/class/net/eth0/mtu', lambda out: out.replace('1500', '1492', 1))
        assert self._lost(lab, final) == {'p1_pc_download'}

    def test_a_route_with_advmss_on_the_pc(self, lab, final):
        _change(final[1], 'pc1', 'cat /sys/class/net/eth0/mtu',
                lambda out: re.sub(r'(default via \S+ dev eth0)', r'\1 advmss 1452', out))
        assert self._lost(lab, final) == {'p1_pc_download'}

    def test_the_large_file_cut(self, lab, final):
        _change(final[1], 'pc1', ':8000/big.bin', lambda out: '0 000')
        assert self._lost(lab, final) == {'p1_pc_download'}

    # --- part 2 ---

    def test_an_address_of_the_pool_in_place_of_the_fixed_one(self, lab, final):
        d = final[0]
        _change(final[1], 'sub2', 'pppoe_probe', _dial('second', local=str(d.pool_first(2))))
        assert self._lost(lab, final) == {'p2_second_subscriber'}

    def test_the_two_addresses_swapped(self, lab, final):
        d = final[0]
        first, second = (str(d.fixed(2, part)) for part in d.p2_parts)

        def change(document):
            document['dials']['first']['local'], document['dials']['second']['local'] = second, first
        _change(final[1], 'sub2', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p2_first_subscriber', 'p2_second_subscriber', 'p2_refusals',
                                          'p2_reaches_www'}

    def test_an_unknown_login_accepted(self, lab, final):
        _change(final[1], 'sub2', 'pppoe_probe', _dial('unknown', rc=0, up=True, auth_failed=False))
        assert self._lost(lab, final) == {'p2_refusals'}

    def test_the_subscribers_not_forwarded(self, lab, final):
        def change(document):
            for dial_id in ('first', 'second'):
                document['dials'][dial_id]['checks']['echo'] = {'ok': False}
        _change(final[1], 'sub2', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p2_reaches_www'}

    def test_the_accounting_of_an_earlier_day(self, lab, final):
        """The records of the session the grader just opened count, not older ones."""
        _change(final[1], 'radius2', 'detail', lambda out: re.sub(
            r'Timestamp = (\d+)', lambda m: f'Timestamp = {int(m.group(1)) - 86400}', out))
        assert self._lost(lab, final) == {'p2_accounting_start', 'p2_accounting_stop'}

    def test_no_stop_record(self, lab, final):
        _change(final[1], 'radius2', 'detail', lambda out: out.replace('Acct-Status-Type = Stop',
                                                                       'Acct-Status-Type = Interim-Update'))
        assert self._lost(lab, final) == {'p2_accounting_stop'}

    # --- part 3 ---

    def _prefixes(self, new_prefix):
        def change(document):
            for reply in document['dhcp6']['pd']:
                in_options = [p for ia in reply.get('ia_pd', []) for p in ia['prefixes']]
                for prefix in [*reply.get('prefixes', []), *in_options]:
                    prefix['prefix'] = new_prefix
        return _probe_document(change)

    def test_a_prefix_of_another_size(self, lab, final):
        d = final[0]
        _change(final[1], 'sub3', 'ipv6_probe', self._prefixes(f"{d.nets6.pd_pool.network_address}/60"))
        assert self._lost(lab, final) == {'p3_pool'}

    def test_a_prefix_outside_the_pool(self, lab, final):
        d = final[0]
        _change(final[1], 'sub3', 'ipv6_probe', self._prefixes(f"{d.nets6.line3.network_address}/56"))
        assert self._lost(lab, final) == {'p3_pool'}

    def test_the_reserved_prefix_given_to_anybody(self, lab, final):
        d = final[0]
        _change(final[1], 'sub3', 'ipv6_probe', self._prefixes(str(d.nets6.reserved)))
        assert self._lost(lab, final) == {'p3_pool'}

    def test_the_reserved_prefix_held_by_another_router(self, lab, final):
        d = final[0]
        _change(final[1], 'bng3', 'kea-leases6.csv', lambda out: out.replace(d.p3_duid, d.p3_probe_duid))
        assert self._lost(lab, final) == {'p3_reservation', 'p3_cpe_lan'}

    def test_a_lease_that_was_released(self, lab, final):
        """A released lease stays in Kea's journal with a lifetime of 0."""
        def new(out):
            header, row = out.strip().splitlines()[0], out.strip().splitlines()[-1].split(',')
            row[header.split(',').index('valid_lifetime')] = '0'
            return out + ','.join(row) + '\n'
        _change(final[1], 'bng3', 'kea-leases6.csv', new)
        assert self._lost(lab, final) == {'p3_reservation', 'p3_cpe_lan'}

    def test_an_address_typed_on_the_pc(self, lab, final):
        """The PC of the customer configures itself: a static address is not SLAAC."""
        def new(out):
            entries = json.loads(out)
            for entry in entries:
                for info in entry['addr_info']:
                    info.pop('dynamic', None)
            return json.dumps(entries)
        _change(final[1], 'pc3', 'ip -j -6 addr show', new)
        assert self._lost(lab, final) == {'p3_pc_address', 'p3_pc_reaches_www'}

    # --- part 4 ---

    def test_a_masquerade_in_place_of_the_blocks(self, lab, final):
        """Every subscriber leaves from the public address, by any port."""
        for machine in ('sub4a', 'sub4b', 'sub4c'):
            _change(final[1], machine, 'sre_echo_burst', _echo_lines(port_shift=-600 if machine == 'sub4a' else 17000))
        lost = self._lost(lab, final)
        assert {'p4_sub4a', 'p4_sub4b', 'p4_third_subscriber'} <= lost and 'p4_other_protocols' not in lost

    def test_the_address_of_the_router_in_place_of_the_public_one(self, lab, final):
        d = final[0]
        for machine in ('sub4a', 'sub4b', 'sub4c'):
            _change(final[1], machine, 'sre_echo_burst', _echo_lines(new_ip=d.ips.cgn4_core.ip))
            _change(final[1], machine, 'nc -u', _echo_lines(new_ip=d.ips.cgn4_core.ip))
        assert self._lost(lab, final) == {'p4_sub4a', 'p4_sub4b', 'p4_third_subscriber'}

    def test_udp_not_in_the_block(self, lab, final):
        d = final[0]
        _change(final[1], 'sub4b', 'nc -u', _echo_lines(port_shift=d.p4_block))
        grade = _simulate(lab, d, _answering(final[1]), answer_states=('final',))
        assert _lost(grade) == {'p4_sub4b'} and _grades(grade)['p4_sub4b'] == (2, 3)

    def test_the_edges_of_a_block(self, lab, final):
        d = final[0]
        first, last = isp_access.cgn_block(d.p4_parts[2], d.p4_block)
        for port, lost in ((first, set()), (last, set()), (first - 1, {'p4_third_subscriber'}),
                           (last + 1, {'p4_third_subscriber'})):
            outputs = copy.deepcopy(final[1])
            _change(outputs, 'sub4c', 'nc -u',
                    lambda out, port=port: re.sub(r'CLIENT_PORT=\d+', f'CLIENT_PORT={port}', out))
            assert self._lost(lab, (d, outputs)) == lost, port

    def test_the_plan_of_the_two_visible_subscribers_only(self, lab, final):
        """The third subscriber is not in the question: a ruleset written for two addresses misses it."""
        _change(final[1], 'sub4c', 'sre_echo_burst', lambda out: '')
        _change(final[1], 'sub4c', 'nc -u', lambda out: '')
        assert self._lost(lab, final) == {'p4_third_subscriber'}

    def test_tcp_and_udp_only(self, lab, final):
        _change(final[1], 'sub4a', 'ping', lambda out: '2 packets transmitted, 0 received, 100% packet loss\n')
        assert self._lost(lab, final) == {'p4_other_protocols'}

    # --- part 5 ---

    def test_no_shaping(self, lab, final):
        def change(document):
            for dial_id in ('first', 'second'):
                document['dials'][dial_id]['checks']['down']['kbit'] = 45000.0
                document['dials'][dial_id]['checks']['up']['kbit'] = 3 * final[0].p5_ups[1 + (dial_id == 'second')]
        _change(final[1], 'sub5', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p5_download_first', 'p5_download_second', 'p5_upload_first',
                                          'p5_upload_second'}

    def test_the_same_rate_for_everybody(self, lab, final):
        d = final[0]

        def change(document):
            for dial_id in ('first', 'second'):
                document['dials'][dial_id]['checks']['down']['kbit'] = 0.97 * d.p5_downs[1]
                document['dials'][dial_id]['checks']['up']['kbit'] = 0.97 * d.p5_ups[1]
        _change(final[1], 'sub5', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p5_download_second', 'p5_upload_second'}

    def test_the_download_alone_is_shaped(self, lab, final):
        d = final[0]

        def change(document):
            for n, dial_id in enumerate(('first', 'second')):
                document['dials'][dial_id]['checks']['up']['kbit'] = 3.0 * d.p5_ups[n + 1]
        _change(final[1], 'sub5', 'pppoe_probe', _probe_document(change))
        assert self._lost(lab, final) == {'p5_upload_first', 'p5_upload_second'}

    @pytest.mark.parametrize('factor, kept', [(0.69, False), (0.71, True), (0.98, True), (1.14, True), (1.16, False)])
    def test_the_tolerance_of_a_rate(self, lab, final, factor, kept):
        d = final[0]
        _change(final[1], 'sub5', 'pppoe_probe', _check('first', 'down', kbit=factor * d.p5_downs[1]))
        assert self._lost(lab, final) == (set() if kept else {'p5_download_first'})

    def test_a_session_without_its_fixed_address(self, lab, final):
        d = final[0]
        _change(final[1], 'sub5', 'pppoe_probe', _dial('second', local=str(d.pool_first(5))))
        grade = _simulate(lab, d, _answering(final[1]), answer_states=('final',))
        assert _lost(grade) == {'p5_sessions', 'p5_download_second', 'p5_upload_second'}
        assert _grades(grade)['p5_sessions'] == (2, 4)

    # --- part 6 ---

    def test_the_box_online_and_the_clamp_for_one_port(self, lab, final):
        _change(final[1], 'pc6', ':8001/big.bin', lambda out: '0 000')
        assert self._lost(lab, final) == {'p6_ticket4'}

    def test_subscriber_y_up_and_cut(self, lab, final):
        _change(final[1], 'sub6', 'pppoe_probe', _check('y', 'echo', ok=False, client_ip=''))
        assert self._lost(lab, final) == {'p6_ticket3'}

    def test_subscriber_y_with_the_address_of_the_old_network(self, lab, final):
        d = final[0]
        wrong = str(d.nets.old6[d.p6_parts[2]])
        _change(final[1], 'sub6', 'pppoe_probe', _check('y', 'echo', client_ip=wrong))
        assert self._lost(lab, final) == {'p6_ticket3'}

    def test_subscriber_x_refused(self, lab, final):
        _change(final[1], 'sub6', 'pppoe_probe', _dial('x', rc=19, up=False, auth_failed=True, local=None))
        assert self._lost(lab, final) == {'p6_ticket2'}

    def test_the_box_with_another_address_than_its_own(self, lab, final):
        d = final[0]
        _change(final[1], 'cpe6', 'ip -j addr show',
                lambda out: out.replace(self._ppp_local(out), str(d.pool_first(6))))
        assert self._lost(lab, final) == {'p6_ticket1'}

    # --- bonus ---

    def _offers(self, interface, query, address):
        def change(document):
            for reply in document['replies'][interface][query]:
                reply['yiaddr'] = str(address)
        return _probe_document(change)

    def test_one_pool_for_both_lines(self, lab, final):
        d = final[0]
        _change(final[1], 'sub7', 'dhcp_probe', self._offers('eth1', 'b', d.line_range(0)[1]))
        assert self._lost(lab, final) == {'bonus_line_b'}

    def test_a_pool_by_mac_address(self, lab, final):
        """The same MAC address asks on both lines: its address must follow the line."""
        d = final[0]
        _change(final[1], 'sub7', 'dhcp_probe', self._offers('eth0', 'a', d.line_range(1)[0]))
        assert self._lost(lab, final) == {'bonus_line_a'}

    def test_home7_with_an_address_typed_outside_its_line(self, lab, final):
        d = final[0]
        _change(final[1], 'home7', 'ip -j -4 addr show',
                lambda out: re.sub(r'"local":"[0-9.]+"', f'"local":"{d.line_range(1)[0]}"', out))
        assert self._lost(lab, final) == {'bonus_home'}


# ---------------------------------------------------------------------------
# the texts
# ---------------------------------------------------------------------------


def _instructor_mode():
    """The project of the tests becomes one in instructor mode: its texts keep the solutions."""
    marker = Path(params.instructor_mode_marker_filename(_running_name()))
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()


@pytest.fixture()
def questions(lab, data, tmp_pub_dir):
    """The questions as an instructor reads them: hints and solutions included."""
    _instructor_mode()
    return _simulate(lab, data, _nothing).get_questions_ordered()


def _occurs(value: str, text: str) -> bool:
    return re.search(rf'(?<![0-9A-Za-z.:,]){re.escape(value)}(?![0-9A-Za-z.:,])', text) is not None


class TestCourse:
    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir):
        first, second = _en(_scheme(lab, data).informations), _en(_scheme(lab, _draw(lab)).informations)
        assert first == second and len(first) > 15000

    def test_the_course_holds_no_value_of_the_instance(self, lab, data, tmp_pub_dir):
        course = _en(_scheme(lab, data).informations)
        values = [data.ips.www.ip, data.ips6.www.ip, data.ips.cgn4_public.ip, data.nets.pool1.network_address,
                  data.nets.access4.network_address, data.nets6.pd_pool.network_address, data.p3_duid,
                  *data.p1_logins, *data.p1_passwords, *data.p2_logins, data.p2_secret, *data.p5_logins,
                  *data.p6_logins, *data.p4_answers]
        for value in values:
            assert not _occurs(str(value), course), value

    def test_the_sections(self, lab, data, tmp_pub_dir):
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert tuple(numbering.targets('en')) == SECTIONS
        html = markdown_to_html(_en(text))
        assert '@@' not in html and '```' not in html and "{'" not in html

    def test_the_french_course(self, lab, data, tmp_pub_dir):
        """The course in French: the same sections in the same order, and no English left outside its code."""
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert tuple(numbering.targets('fr')) == SECTIONS
        french = _fr(text)
        assert french != _en(text) and len(french) > 15000
        assert _english_left(french) == []
        html = markdown_to_html(french)
        assert '@@' not in html and '```' not in html and "{'" not in html

    def test_the_course_says_what_was_measured(self, lab, data, tmp_pub_dir):
        course = _en(_scheme(lab, data).informations)
        for words in ('LCP terminated by peer (peer refused to authenticate)', 'noipv6', 'INTERFACESv4',
                      '/var/run/radattr.', 'rt mtu', 'pppoe-discovery'):
            assert words in course, words


class TestQuestions:
    def test_the_titles(self, questions):
        titles = [_en(q.title) for q in questions]
        assert titles[0] == 'How this lab works'
        assert [t.split(' — ')[0] for t in titles[1:]] == ['I. Part 1', 'II. Part 2', 'III. Part 3', 'IV. Part 4',
                                                           'V. Part 5', 'VI. Part 6', 'VII. Bonus']

    def test_the_french_titles(self, questions):
        titles = [_fr(q.title) for q in questions]
        assert titles[0] == 'Fonctionnement du TP'
        assert [t.split(' — ')[0] for t in titles[1:]] == ['I. Partie 1', 'II. Partie 2', 'III. Partie 3',
                                                           'IV. Partie 4', 'V. Partie 5', 'VI. Partie 6',
                                                           'VII. Bonus']

    def test_no_english_is_left_in_the_french_of_a_question(self, questions):
        """The French of each question as an instructor reads it (the task, the three hints, the solution):
        another text than the English one, and outside its code no line that reads as English."""
        for q in questions:
            assert _fr(q.title) != _en(q.title), _en(q.title)
            assert _fr(q.description) != _en(q.description), _en(q.title)
            assert _english_left(_fr(q.title)) == [] and _english_left(_fr(q.description)) == [], _en(q.title)
            assert '**Hint ' not in _fr(q.description) and 'For the instructor' not in _fr(q.description)
        assert _english_left(_en(questions[1].description)) != []         # the check does see English

    def test_the_tolerance_of_a_rate_is_written_as_each_language_writes_a_number(self, lab, questions):
        """The solution of part 5 gives the two bounds of a measured rate: a point in English, a comma in French."""
        low, high = str(lab.RATE_LOW), str(lab.RATE_HIGH)
        assert '.' in low and '.' in high
        english, french = _en(questions[5].description), _fr(questions[5].description)
        assert f'between {low} and {high} times the plan' in ' '.join(english.split())
        assert f"entre {low.replace('.', ',')} et {high.replace('.', ',')} fois" in ' '.join(french.split())
        assert f'{low} et' not in french and f'et {high}' not in french

    def test_the_session_question_names_every_machine_a_student_opens(self, data, questions):
        text = strip_instructor(_en(questions[0].description))
        for name in VISIBLE:
            assert f'`{name}`' in text, name
        for name in HIDDEN:
            assert f'`{name}`' not in text, name
        assert str(data.ips.www.ip) in text and str(data.ips6.www.ip) in text
        assert 'hang up before an' in text and hint_levels(text) == []

    def test_the_session_question_tells_what_a_guest_keeps(self, questions):
        for language, words in (('en', ('kernel of their own', '`reboot`', '`pppoe-server`', '*Start … again*')),
                                ('fr', ('un noyau à elles', '`reboot`', '`pppoe-server`', 'raccrochez avant une',
                                        '*Recommencer avec …*'))):
            text = questions[0].description.resolve(language)
            student = strip_instructor(text)
            for word in words:
                assert word in ' '.join(student.split()), (language, word)
            # how they are made is for the instructor; the lab names no other one
            assert 'User Mode Linux' in text and 'User Mode Linux' not in student and 'isp-access' not in text

    def test_every_part_has_three_free_hints(self, questions):
        assert hint_levels(_en(questions[0].description)) == []
        for q in questions[1:]:
            text = _en(q.description)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            # one text per level, and in the form of part 4 a second level-1 text after its fields
            form = q.question_hash == FORM_HASH
            assert [text.count(f'**Hint {n}.**') for n in (1, 2, 3)] == [2 if form else 1, 1, 1], _en(q.title)

    def test_a_student_is_shown_the_levels_taken_only(self, questions):
        for q in questions[1:]:
            text = _en(q.description)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert not has_solution(shown)
                assert [f'**Hint {n}.**' in shown for n in (1, 2, 3)] == [n <= taken for n in (1, 2, 3)]

    def test_every_question_has_its_solution(self, questions):
        for q in questions:
            assert has_solution(_en(q.description)), _en(q.title)

    def test_the_project_of_a_student_holds_no_solution(self, lab, data, tmp_pub_dir):
        for q in _simulate(lab, data, _nothing).get_questions_ordered():
            text = _en(q.description)
            assert not has_solution(text) and 'Solution.' not in text and 'For the instructor' not in text
            assert hint_levels(text) == ([] if q.question_hash == QUESTION_HASHES[0] else [1, 2, 3])
            french = _fr(q.description)
            assert not has_solution(french) and "Pour l'enseignant" not in french and 'User Mode Linux' not in french
            assert not any(f'`{name}`' in french for name in HIDDEN)

    def test_the_texts_are_drawn_with_their_references_resolved(self, lab, data, questions, tmp_pub_dir):
        _, numbering = resolve_informations(_scheme(lab, data).informations)
        marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
        for q in questions:
            description = _en(resolve_text(q.description, numbering))         # an unknown tag raises
            html = markdown_to_html(description, hints=None, show_instructor=True)
            assert '@@ref' not in html and not any(mark in html for mark in marks), _en(q.title)
            assert '```' not in html and "{'" not in html
            assert HINT_CLASS not in markdown_to_html(description)            # no level taken
            if q is not questions[0]:
                assert html.count(f'class="{HINT_CLASS}"') >= 3

    def test_no_hint_gives_an_answer_of_the_form(self, lab, tmp_pub_dir):
        """Where to read, never the value: on many instances, the hints of part 4 name neither login
        nor the capacity of an address."""
        checked = 0
        for _ in range(40):
            d = _draw(lab)
            form = _simulate(lab, d, _nothing).get_questions_ordered()[4]
            text = _en(form.description)
            base, with_hints = strip_instructor(text), keep_fragments(text, instructor=False, hints=None)
            assert len(with_hints) > len(base) + 500
            for value in (*d.p4_answers, str(isp_access.cgn_capacity(d.p4_block))):
                if not _occurs(value, base):
                    assert not _occurs(value, with_hints), value
                    checked += 1
            # the logins are never in the question: only the log on cgn4 has them
            assert not any(_occurs(login, base) for login in d.p4_answers)
        assert checked >= 80

    def test_a_hint_holds_no_field_of_the_form(self, questions):
        for q in questions[1:]:
            text = _en(q.description)
            assert (form_fields(keep_fragments(text, instructor=False, hints=None))
                    == form_fields(strip_instructor(text))), _en(q.title)

    def test_the_hints_are_free(self, lab, tmp_pub_dir):
        d, outputs, _ = _capture(lab, 'final')
        taken = [hints_log.entry(question, level) for question in QUESTION_HASHES[1:] for level in (1, 2, 3)]
        with_hints = _simulate(lab, d, _answering(outputs), answer_states=('final',), hints=taken)
        assert len(with_hints.hints) == 21 and with_hints.hints_used() == 21
        assert _totals(with_hints) == (NON_BONUS_TOTAL, BONUS_TOTAL)
        assert not any(e.hint_penalty for e in with_hints.get_grade_list())

    def test_a_task_gives_what_the_student_must_type(self, data, questions):
        """The values of the instance are in the questions, each in the part that uses it."""
        texts = [strip_instructor(_en(q.description)) for q in questions]
        for value in (*data.p1_logins, *data.p1_passwords, data.ips.bng1_ppp.ip, data.pool_first(1)):
            assert _occurs(str(value), texts[1]), value
        for value in (*data.p2_logins, *data.p2_passwords, data.p2_secret, data.ips.radius2.ip,
                      *(data.fixed(2, part) for part in data.p2_parts)):
            assert _occurs(str(value), texts[2]), value
        for value in (data.nets6.pd_pool, data.nets6.reserved, data.p3_duid, data.p3_sla_id):
            assert str(value) in texts[3], value
        for value in (data.ips.cgn4_public.ip, data.p4_block, *data.p4_ports):
            assert _occurs(str(value), texts[4]), value
        for value in (data.p5_secret, data.ips.radius5.ip, data.p5_logins[0], data.p5_passwords[0]):
            assert _occurs(str(value), texts[5]), value
        for value in (data.p6_logins[1], data.p6_passwords[1], data.p6_logins[2], data.p6_passwords[2]):
            assert _occurs(str(value), texts[6]), value
        for n in (0, 1):
            first, last = data.line_range(n)
            assert _occurs(str(first), texts[7]) and _occurs(str(last), texts[7])

    def test_the_accounts_of_the_grader_of_part_5_are_not_given(self, data, questions):
        """The two subscribers the grader measures are on a server students cannot open: a script
        written for their names instead of the attribute cannot be."""
        everything = '\n'.join(keep_fragments(_en(q.description), instructor=False, hints=None) for q in questions)
        for value in (*data.p5_logins[1:], *data.p5_passwords[1:]):
            assert not _occurs(value, everything), value

    def test_part_6_tells_symptoms_and_the_solution_the_faults(self, lab, data, tmp_pub_dir):
        _instructor_mode()
        seen = set()
        for cpe in isp_access.CPE_FAULTS:
            for radius, bng, mss in zip(isp_access.RADIUS_FAULTS, isp_access.BNG_FAULTS * 2, isp_access.MSS_FAULTS):
                d = _with(data, p6_cpe_fault=cpe, p6_radius_fault=radius, p6_bng_fault=bng, p6_mss_fault=mss)
                q = _simulate(lab, d, _nothing).get_questions_ordered()[6]
                text = _en(q.description)
                student = keep_fragments(text, instructor=False, hints=2)
                solution = keep_fragments(text, instructor=True, hints=0)[len(strip_instructor(text)):]
                assert "{'" not in text and '{' not in re.sub(r'```.*?```', '', student, flags=re.S)
                seen.add((strip_instructor(text), solution))
                # the names of the faults are the grader's words, never the student's
                for word in (cpe, radius, bng, mss):
                    assert word not in student, word
        # the task is the same whatever was drawn, the solution is not
        assert len({task for task, _ in seen}) == 1 and len({solution for _, solution in seen}) == len(seen)

    def test_the_texts_on_many_instances(self, lab, draws, tmp_pub_dir):
        """Every text of every question drawn again and again: no placeholder left, no dict printed."""
        _instructor_mode()
        for d in draws[:60]:
            for q in _simulate(lab, d, _nothing).get_questions_ordered():
                text = _en(q.description)
                assert "{'" not in text and '@@{{' not in text, _en(q.title)
                prose = re.sub(r'```.*?```', '', text, flags=re.S)
                assert not re.search(r'\{[a-z_0-9]+\}', re.sub(r'@@\{[^@]*\}@@', '', prose)), _en(q.title)
