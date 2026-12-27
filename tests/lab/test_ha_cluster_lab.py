"""The Pacemaker and Corosync lab (lab/sre/_DRAFT_misc/ha-cluster.py) without Docker: what each instance draws, its
machines, what `initial` gives and what it leaves to do, the twelve faults of part 6, its states, its texts (course,
hints, solutions), and the real outputs of nine evaluations replayed through the multi-pass grade() like run_tests()
does (tests/mock_data/ha_cluster/: an untouched project, `final`, and each solve state alone on a project of its own),
then changed one at a time: a service that comes back too soon, a fencing device used for every node, a replica that
does not follow.

In the captures the nodes of a cluster say nearly the same, so the texts of their documents are written once per file
(``texts``) and named by their rank.
"""
import copy
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor
from hint_helpers import has_solution

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

import pacemaker  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'ha-cluster.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'ha_cluster'

POINTS = {'part1': 16, 'part2': 18, 'part3': 16, 'part4': 18, 'part5': 18, 'part6': 14, 'bonus': 6}
TOTAL, BONUS = 100, 6
ELEMENTS = {
    'part1': ('p1_name', 'p1_votes', 'p1_links', 'p1_token', 'p1_boot'),
    'part2': ('p2_address', 'p2_server', 'p2_together', 'p2_order', 'p2_loss', 'p2_preference'),
    'part3': ('p3_standby', 'p3_unmanaged', 'p3_threshold', 'p3_forget', 'p3_repaired', 'p3_clean', 'p3_ban'),
    'part4': ('p4_devices', 'p4_targets', 'p4_enabled', 'p4_fenced', 'p4_tie_breaker', 'p4_policy'),
    'part5': ('p5_primary', 'p5_replica', 'p5_address', 'p5_order', 'p5_write', 'p5_failover'),
    'part6': ('p6_join', 'p6_start', 'p6_place', 'p6_spare'),
    'bonus': ('bonus_connected', 'bonus_vote', 'bonus_algorithm', 'bonus_boot'),
}
CLUSTERS = {'new': ('a1', 'a2', 'a3'), 'web': ('w1', 'w2'), 'ops': ('o1', 'o2', 'o3'), 'rooms': ('n1', 'n2', 'n3', 'n4'),
            'base': ('db1', 'db2'), 'tickets': ('t1', 't2', 't3'), 'pair': ('q1', 'q2')}
NODES = {name for names in CLUSTERS.values() for name in names}
# the machines each solve state works on: a part is done on its own cluster
STATE_MACHINES = {'solve_part1': {'a1', 'a2', 'a3'}, 'solve_part2': {'w1', 'w2'}, 'solve_part3': {'o1', 'o2', 'o3'},
                  'solve_part4': {'n1', 'n2', 'n3', 'n4', 'patch'}, 'solve_part5': {'db1', 'db2'},
                  'solve_part6': {'t1', 't2'}, 'solve_bonus': {'q1', 'q2', 'arbiter'}}
STATE_PART = {state: state.removeprefix('solve_') for state in STATE_MACHINES}
SYSRQ = '/proc/sysrq-trigger'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('ha_cluster_lab_under_test', _LAB_PATH)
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


def _faults(lab, data):
    """Four copies of *data*, one per rank in the three families of faults."""
    return [_with(data, join_fault=join, start_fault=start, place_fault=place)
            for join, start, place in zip(lab.JOIN_FAULTS, lab.START_FAULTS, lab.PLACE_FAULTS)]


def _state_ops(ns, name):
    """{(machine, step): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    assert not ns._host_ops
    return {(machine, step): list(ops) for step, machines in ns._ops.items() for machine, ops in machines.items()}


def _machines(ops):
    return {machine for machine, _ in ops}


def _cmds(ops, machine):
    """The commands of *machine*, step after step."""
    return [str(op) for (name, step) in sorted(ops) if name == machine for op in ops[(name, step)] if isinstance(op, str)]


def _files(ops, machine):
    """{file: its last content} written on *machine*."""
    return {op.filename: op.content.decode() for (name, step) in sorted(ops) if name == machine
            for op in ops[(name, step)] if hasattr(op, 'filename')}


def _simulate(lab, data, outputs):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    grade = lab.Grade(net_scheme=_scheme(lab, data))
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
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


def _nothing(machine, command, step):
    return '', 1


def _en(text):
    return text.resolve('en') if hasattr(text, 'resolve') else str(text)


def _fr(text):
    return text.resolve('fr') if hasattr(text, 'resolve') else str(text)


# what is not prose in a text: the fences, the code spans, then the messages of the programs, in italics (a message may
# go on over the end of a line, never over an empty one)
_CODE_RE = re.compile(r'```.*?```|`[^`]*`|(?<!\*)\*(?=\S)(?:(?!\n\n)[^*])+\*(?!\*)', re.S)
# some of the commonest English words, none of which the French of this lab uses
_ENGLISH_RE = re.compile(r'\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b')


def _english_left(french):
    """The lines of a French text that read as English, outside its code and the messages it quotes."""
    return [line.strip() for line in _CODE_RE.sub(' ', french).splitlines() if _ENGLISH_RE.search(line)]


def _word(value, text):
    """*value* as a whole word of *text*: 10.0.0.5 is not in 10.0.0.52."""
    return re.search(rf'(?<![\w.]){re.escape(str(value))}(?![\w])', text) is not None


# ---------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------


class TestModule:
    def test_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _en(lab.title) == 'A cluster with Pacemaker and Corosync: quorum, resources, fencing, failover'
        assert _fr(lab.title) == 'Un cluster avec Pacemaker et Corosync : quorum, ressources, fencing, bascule'

    def test_every_engine(self, lab):
        """Live-proven with the three of them: nothing is left out."""
        assert not hasattr(lab, params.lab_engines_attribute)

    def test_attributes(self, lab):
        assert lab.allow_self_grade and lab.no_mark_on_self_grade and lab.eval_before_exit
        assert not lab.shared_path and not lab.export_kathara_project
        assert not getattr(lab, 'allow_save_restore', False) and not hasattr(lab, 'hint_penalties')
        assert not hasattr(lab, 'Flavor')

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(hashes) == len(set(hashes)) == len(re.findall(r'self\.question_dummy\(', text)) == 8
        assert 'question_form(' not in text and 'question_text(' not in text        # nothing is typed

    def test_the_dangerous_file_is_named_only_to_warn(self):
        """A write there reboots the host: no command of the lab nor of its libraries may hold it."""
        for path in (_LAB_PATH, *(_REPO / 'lib' / name for name in ('pacemaker.py', 'cluster_probe.py', 'redfish_bmc.py'))):
            for line in path.read_text().splitlines():
                assert not re.search(rf'(>|tee|dd |cp |cat |echo ).*{SYSRQ}', line), (path.name, line)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_dict() == data.to_dict()
        assert again.ips.vip_web == data.ips.vip_web and list(again.moving) == list(data.moving)

    def test_the_machines_and_the_clusters(self, lab):
        assert lab.CLUSTERS == CLUSTERS and set(lab.NODES) == NODES and set(lab.WEIGHTS) == set(CLUSTERS) | {'arbiter'}

    def test_addresses(self, lab):
        for _ in range(100):
            d = lab.Data.generate()
            lan = [getattr(d.ips, name) for name in lab.ON_THE_LAN]
            lan += [getattr(d.ips, f'vip_{name}') for name in ('web', 'moving', 'manual', 'blocked', 'front', 'base',
                                                               'second', 'third', 'wrong')]
            assert len({one.ip for one in lan}) == len(lan) and all(one.network == d.nets.lan for one in lan)
            assert len({d.nets.lan, d.nets.ring, d.nets.mgmt, d.ips.old_t2.network}) == 4
            assert all(getattr(d.ips, f'{name}_ring').network == d.nets.ring for name in CLUSTERS['new'])
            mgmt = [getattr(d.ips, f'{name}_mgmt') for name in CLUSTERS['rooms']] + [d.ips.bmc]
            assert len({one.ip for one in mgmt}) == 5 and all(one.network == d.nets.mgmt for one in mgmt)

    def test_names_and_passwords(self, lab):
        for _ in range(100):
            d = lab.Data.generate()
            assert set(d.names) == set(CLUSTERS) and len(set(d.names.values())) == len(CLUSTERS)
            services = [getattr(d, name) for name in ('moving', 'manual', 'blocked', 'front', 'second', 'third')]
            assert len({name for name, _ in services}) == 6 and all(re.fullmatch('[0-9a-f]{10}', t) for _, t in services)
            for secret in (d.new_password, d.pair_password, d.bmc_password, d.app_password, d.repl_password):
                assert re.fullmatch(r'[A-Z][a-z]+-[A-Z][a-z]+-[0-9]{4}', secret)        # nothing a shell would read
            assert 8101 <= d.second_port < 8200

    def test_a_service_name_is_no_unit_of_the_image(self, lab):
        """The unit of a service takes its name: it must hide nothing that the image installs."""
        taken = {'nginx', 'mariadb', 'mysql', 'corosync', 'pacemaker', 'pcsd', 'apache2', 'site', 'db', 'cron', 'ssh'}
        assert not set(lab.SERVICES) & taken and len(set(lab.SERVICES)) == len(lab.SERVICES)
        assert all(re.fullmatch('[a-z]+', name) for name in lab.SERVICES + lab.CLUSTER_NAMES)

    def test_no_drawn_value_is_a_default(self, lab):
        assert 3000 not in lab.TOKENS and 0 not in lab.FORGET_MINUTES       # the token of Corosync, never forgotten
        assert lab.PREFERENCE < lab.STICKINESS

    def test_the_values_differ_from_an_instance_to_another(self, lab):
        draws = [lab.Data.generate() for _ in range(80)]
        for name in ('seed', 'new_password', 'token_ms', 'page', 'preferred', 'forget_minutes', 'bmc_user',
                     'bmc_password', 'database', 'table', 'app_password', 'repl_password', 'second_port', 'pair_password'):
            assert len({getattr(d, name) for d in draws}) > 1, name
        for name in ('moving', 'manual', 'blocked', 'front', 'second', 'third'):
            assert len({getattr(d, name)[0] for d in draws}) > 1, name
        assert len({str(d.nets.lan) for d in draws}) > 1 and len({d.names['new'] for d in draws}) > 1

    def test_every_fault_is_drawn(self, lab):
        draws = [lab.Data.generate() for _ in range(200)]
        for field, faults in (('join_fault', lab.JOIN_FAULTS), ('start_fault', lab.START_FAULTS),
                              ('place_fault', lab.PLACE_FAULTS)):
            assert {getattr(d, field) for d in draws} == set(faults) and len(faults) == 4


# ---------------------------------------------------------------------------
# machines
# ---------------------------------------------------------------------------


class TestScheme:
    def test_machines_and_networks(self, lab):
        specs, topology = lab.NetScheme._machine_specs, lab.NetScheme._topology
        assert set(specs) == NODES | {'arbiter', 'patch', 'bmc', 'client', 'probe'} and len(specs) == 24
        assert all(spec['image'] == lab.IMAGE for spec in specs.values())
        assert params.docker_image_short_name(lab.IMAGE) == 'web13'
        # room B reaches the others through patch alone, and the power controller has a network of its own
        assert set(topology['room_b']) == {'n3', 'n4', 'patch'} and not {'n3', 'n4'} & set(topology['lan'])
        assert set(topology['mgmt']) == {'n1', 'n2', 'n3', 'n4', 'bmc'} and set(topology['ring']) == {'a1', 'a2', 'a3'}

    def test_who_runs_systemd(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {name for name, spec in specs.items() if spec.get('privileged')} == NODES | {'arbiter'}
        assert all(specs[name]['entrypoint'] == '/sbin/init' for name in NODES | {'arbiter'})

    def test_what_a_student_cannot_open(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {name for name, spec in specs.items() if not spec.get('allow_connection', True)} == {'bmc', 'probe'}
        assert [name for name, spec in specs.items() if spec.get('hidden')] == ['probe']

    def test_weight(self, lab, ns):
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text())
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def _marks_present(lab, d, ops):
    """The faults of part 6 that `initial` puts in place, read in its files and commands."""
    t1, t2 = ' ; '.join(_cmds(ops, 't1')), ' ; '.join(_cmds(ops, 't2'))
    second, third = d.second[0], d.third[0]
    cib = pacemaker.Config(lab.tickets_cib(d))
    both = {
        'port': f'mcastport: {lab.OTHER_PORT}' in _files(ops, 't2')[pacemaker.COROSYNC_CONF],
        'firewall': 'nft -f /etc/nftables.conf' in t2,
        'hosts': f'{lab.ip(d, "old_t2")} t2\n' in _files(ops, 't2')['/etc/hosts'],
        'pacemaker': 'systemctl start corosync' in t2 and pacemaker.start_cluster_cmd() not in t2,
        'taken_port': lab.NGINX_SITE in _files(ops, 't1'),
        'directory': f'mkdir -p /var/log/{second}' not in t1,
        'disabled': cib.effective_meta(f'{second}-web', 'target-role') == 'Stopped',
        'masked': f'systemctl mask {second}.service' in t1,
        'address': cib.find('IPaddr2', ip=lab.vip(d, 'third')) is None,
        'interface': cib.primitives[f'{third}-ip'].params.get('nic') == 'eth7',
        'order': not cib.ordered(f'{third}-ip', f'{third}-web'),
        'apart': not cib.together(f'{third}-ip', f'{third}-web'),
    }
    return {fault for fault, present in both.items() if present}


class TestStates:
    def test_names_and_who_may_apply_them(self, lab):
        mine = set(lab.NetScheme.get_state_methods()) - set(params.lifecycle_state_names)
        assert mine == set(STATE_MACHINES) | {'final'}
        assert not lab.NetScheme.get_user_allowed_states()
        for state in sorted(mine):
            assert _en(getattr(lab.NetScheme, state)._sre_state_description), state

    def test_the_states_are_described_in_french(self, lab):
        description = lab.NetScheme.solve_part6._sre_state_description
        assert _en(description) == 'Part 6: solution (the three tickets)'
        assert _fr(description) == 'Partie 6 : solution (les trois tickets)'
        for state in sorted(STATE_MACHINES) + ['final']:
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert _fr(description) != _en(description) and not _english_left(_fr(description)), state

    @pytest.mark.parametrize('state', sorted(STATE_MACHINES))
    def test_a_solve_state_works_on_its_own_machines(self, ns, state):
        assert _machines(_state_ops(ns, state)) == STATE_MACHINES[state]

    def test_final_is_every_solve_state(self, ns):
        final = _state_ops(ns, 'final')
        together = {}
        for state in sorted(STATE_MACHINES, key=lambda name: (name == 'solve_bonus', name)):
            for key, ops in _state_ops(ns, state).items():
                together.setdefault(key, []).extend(ops)
        assert set(final) == set(together)
        for machine in _machines(final):
            assert _cmds(final, machine) == _cmds(together, machine)
            assert _files(final, machine) == _files(together, machine)

    def test_a_command_is_one_line(self, lab, data, tmp_pub_dir):
        """A command is cut at its newlines on its way to a machine."""
        for d in _faults(lab, data):
            ns = _scheme(lab, d)
            for state in lab.NetScheme.get_state_methods():
                ops = _state_ops(ns, state)
                for machine in _machines(ops):
                    assert not [c for c in _cmds(ops, machine) if '\n' in c], (state, machine)

    def test_the_host_is_out_of_reach_before_anything_starts(self, lab, ns):
        """Pacemaker reboots the machine it runs on by a write in a file of the host: on each node that file is made
        harmless first (ha-node.service of the image)."""
        ops = _state_ops(ns, 'initial')
        for name in lab.SERVERS:
            commands = _cmds(ops, name)
            guard = commands.index('systemctl start ha-node')
            assert not any('pacemaker' in c or 'corosync' in c or 'pcs' in c for c in commands[:guard]), name
        for state in lab.NetScheme.get_state_methods():
            for machine in _machines(_state_ops(ns, state)):
                assert not any('sysrq' in c or 'reboot' in c for c in _cmds(_state_ops(ns, state), machine)), state

    def test_initial_leaves_each_part_to_do(self, lab, data, ns):
        """What is given never solves a part."""
        ops = _state_ops(ns, 'initial')
        for name in CLUSTERS['new']:
            commands = ' ; '.join(_cmds(ops, name))
            assert pacemaker.COROSYNC_CONF not in _files(ops, name) and 'pcs' not in commands
            assert data.new_password not in commands + ''.join(_files(ops, name).values())
        for key in ('web', 'base', 'pair'):
            assert not pacemaker.Config(lab.given_cib(data, key)).primitives, key
        for name in CLUSTERS['web']:
            assert any('systemctl enable nginx' in c for c in _cmds(ops, name))
        for name in CLUSTERS['base']:
            assert not any('SLAVE' in c.upper() or 'replica' in c for c in _cmds(ops, name))
        rooms = pacemaker.Config(lab.given_cib(data, 'rooms'))
        assert rooms.properties['no-quorum-policy'] == 'ignore' and rooms.properties['stonith-enabled'] == 'false'
        assert not rooms.find('stonith:fence_redfish') and 'auto_tie_breaker' not in lab.given_corosync_conf(data, 'rooms')
        ops_config = pacemaker.Config(lab.given_cib(data, 'ops'))
        assert ops_config.forbidden(f'{data.manual[0]}-web', 'o2')
        assert not any('qnetd' in c and 'enable' in c for c in _cmds(ops, 'arbiter'))
        assert 'device' not in lab.given_corosync_conf(data, 'pair')

    def test_a_service_listens_on_its_own_address_only(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        for key in ('ops', 'rooms', 'tickets'):
            for node in CLUSTERS[key]:
                for name, text, address in lab.given_services(data, key):
                    conf = _files(ops, node)[f'/etc/nginx/{name}.conf']
                    port = data.second_port if name == data.second[0] else 80
                    directive = 'lisen' if name == data.blocked[0] else 'listen'
                    assert f'        {directive} {address}:{port};\n' in conf and text in conf
        for node in CLUSTERS['web']:
            assert f'listen {lab.vip(data, "web")}:80;' in _files(ops, node)[lab.NGINX_SITE]

    def test_the_secrets_of_the_power_controller(self, lab, data, ns):
        """The key its agents obey is on the nodes, the account that opens it on bmc alone."""
        ops = _state_ops(ns, 'initial')
        for machine in _machines(ops) - {'bmc'}:
            assert data.bmc_password not in ''.join(_files(ops, machine).values()) + ''.join(_cmds(ops, machine)), machine
        assert not any(lab.nonce(data, 'power') in ''.join(_files(ops, name).values()) for name in ('client', 'patch'))

    def test_one_fault_of_each_family_and_only_that_one(self, lab, data, tmp_pub_dir):
        for d in _faults(lab, data):
            present = _marks_present(lab, d, _state_ops(_scheme(lab, d), 'initial'))
            assert present == {d.join_fault, d.start_fault, d.place_fault}

    def test_the_repair_is_the_same_whatever_the_faults(self, lab, data, tmp_pub_dir):
        """solve_part6 puts the three tickets back as they should be: it reads no fault."""
        seen = []
        for d in _faults(lab, data):
            ops = _state_ops(_scheme(lab, d), 'solve_part6')
            seen.append({machine: (_cmds(ops, machine), _files(ops, machine)) for machine in _machines(ops)})
        assert all(one == seen[0] for one in seen)

    def test_the_repaired_configuration(self, lab, data):
        """What solve_part6 writes: the two services as documented, still kept off t3."""
        config = pacemaker.Config(pacemaker.render_cib({}, lab.tickets_resources(data), lab.tickets_constraints(data)))
        for name in (data.second[0], data.third[0]):
            assert config.together(f'{name}-ip', f'{name}-web') and config.ordered(f'{name}-ip', f'{name}-web')
            assert config.forbidden(f'{name}-web', 't3') and not config.forbidden(f'{name}-web', 't1')
        assert config.find('IPaddr2', ip=lab.vip(data, 'third')) and config.find('IPaddr2', ip=lab.vip(data, 'second'))
        assert config.effective_meta(f'{data.second[0]}-web', 'target-role') is None

    def test_the_solutions_written_are_what_the_states_do(self, lab, data, ns):
        def done(state, machine):
            return ' ; '.join(_cmds(_state_ops(ns, state), machine))

        assert all(lab.one_line(c) in done('solve_part1', 'a1') for c in lab.a_commands(data))
        assert all(lab.one_line(c) in done('solve_part2', 'w1') for c in lab.w_resources(data) + lab.w_placement(data))
        commands = lab.o_commands(data)
        assert commands['repair'] in done('solve_part3', 'o2')
        assert all(c in done('solve_part3', 'o1') for key, c in commands.items() if key != 'repair')
        assert all(lab.one_line(lab.n_device(data, name)) in done('solve_part4', 'n1') for name in CLUSTERS['rooms'])
        assert all(lab.one_line(c) in done('solve_part5', 'db1') for c in [lab.db_create(data), *lab.db_address(data)])
        assert all(c in done('solve_bonus', 'q1') for c in lab.q_commands(data))

    def test_the_tie_breaker_by_hand_is_the_file_of_the_state(self, lab, data, ns):
        """The sed of the solution, played here: the same quorum section as the one solve_part4 writes."""
        assert "s/^ *provider: corosync_votequorum/&\\n    auto_tie_breaker: 1/" in lab.TIE_BREAKER[1]
        by_hand = lab.given_corosync_conf(data, 'rooms').replace(
            'provider: corosync_votequorum', 'provider: corosync_votequorum\n    auto_tie_breaker: 1')
        written = _files(_state_ops(ns, 'solve_part4'), 'n3')[pacemaker.COROSYNC_CONF]
        assert (pacemaker.parse_corosync_conf(by_hand).first('quorum').options
                == pacemaker.parse_corosync_conf(written).first('quorum').options)


# ---------------------------------------------------------------------------
# texts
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


class TestTexts:
    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir):
        other = lab.Data.generate()
        other.compute_post_generate()
        text = _en(_scheme(lab, data).informations)
        assert text == _en(_scheme(lab, other).informations) and len(text) > 20000
        for value in [lab.ip(data, 'w1'), lab.vip(data, 'web'), data.new_password, data.bmc_password, data.page]:
            assert not _word(value, text), value

    def test_the_sections_of_the_course(self, lab, data, tmp_pub_dir):
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert sorted(numbering.targets('en')) == sorted((
            'overview', 'membership', 'quorum', 'resources', 'constraints', 'simulate', 'failures', 'maintenance',
            'fencing', 'promotable', 'arbiter', 'diagnose', 'commands'))
        assert '@@' not in markdown_to_html(_en(text))

    def test_the_questions(self, questions):
        assert [_en(q.title).split('.')[0] for q in questions[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert ['Bonus' in _en(q.title) for q in questions] == [False] * 7 + [True]
        assert not any(getattr(q, 'fields', None) for q in questions)

    def test_every_part_has_three_free_hints(self, questions):
        assert hint_levels(_en(questions[0].description)) == []
        for q in questions[1:]:
            text = _en(q.description)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            for level in (1, 2, 3):
                assert text.count(f'**Hint {level}.**') == 1, (_en(q.title), level)

    def test_the_french_hints_have_their_label(self, questions):
        assert hint_levels(_fr(questions[0].description)) == []
        for q in questions[1:]:
            text = _fr(q.description)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            for level in (1, 2, 3):
                assert text.count(f'**Indice {level}.**') == 1, (_en(q.title), level)
            assert '**Hint ' not in text and has_solution(text), _en(q.title)

    def test_no_english_is_left_in_the_french_of_a_question(self, lab, data, questions, tmp_pub_dir):
        """The French of each question as an instructor reads it (the task, the three hints, the solution), whatever
        fault was drawn: another text than the English one, and outside its code no line that reads as English."""
        _instructor_mode()
        for d in _faults(lab, data):
            for q in _simulate(lab, d, _nothing).get_questions_ordered():
                assert _fr(q.title) != _en(q.title) and _fr(q.description) != _en(q.description), _en(q.title)
                assert _english_left(_fr(q.title)) == [] and _english_left(_fr(q.description)) == [], _en(q.title)
        french = [_fr(q.title) for q in questions]
        assert [title.split('.')[0] for title in french[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert french[7] == 'VII. Bonus : une troisième voix sans troisième nœud'
        assert _english_left(_en(questions[1].description)) != []         # the check does see English

    def test_the_french_course(self, lab, data, tmp_pub_dir):
        """The course in French: the same sections in the same order, and no English left outside its code."""
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert list(numbering.targets('fr')) == list(numbering.targets('en'))
        french = _fr(text)
        assert french != _en(text) and len(french) > 20000
        assert _english_left(french) == []
        assert '@@' not in markdown_to_html(french)

    @pytest.mark.parametrize('read', [_en, _fr])
    def test_no_brace_is_left_in_a_text(self, lab, data, tmp_pub_dir, read):
        """A text whose .format() was forgotten shows the name of its value."""
        _instructor_mode()
        for d in _faults(lab, data):
            for q in _simulate(lab, d, _nothing).get_questions_ordered():
                prose = re.sub(r'```.*?```', ' ', read(q.description), flags=re.S)
                assert not re.findall(r'\{[a-z_0-9]+\}', prose), _en(q.title)

    def test_a_student_is_shown_the_levels_taken_only(self, questions):
        for q in questions[1:]:
            text = _en(q.description)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1)) and not has_solution(shown)

    def test_every_question_has_its_solution(self, questions):
        for q in questions:
            assert has_solution(_en(q.description)), _en(q.title)

    def test_the_project_of_a_student_holds_no_solution(self, lab, data, tmp_pub_dir):
        for rank, q in enumerate(_simulate(lab, data, _nothing).get_questions_ordered()):
            text = _en(q.description)
            assert not has_solution(text) and '**Solution.**' not in text, _en(q.title)
            assert hint_levels(text) == ([1, 2, 3] if rank else [])

    def test_the_texts_are_drawn_with_their_references_resolved(self, lab, data, questions, tmp_pub_dir):
        _, numbering = resolve_informations(_scheme(lab, data).informations)
        marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
        for q in questions:
            description = _en(resolve_text(q.description, numbering))         # an unknown tag raises
            html = markdown_to_html(description, hints=None)
            assert '@@ref' not in html and not any(mark in html for mark in marks), _en(q.title)
            assert HINT_CLASS not in markdown_to_html(description)            # no level taken
            if q is not questions[0]:
                assert html.count(f'class="{HINT_CLASS}"') >= 3

    def test_the_session_question_names_every_machine(self, lab, data, questions):
        text = strip_instructor(_en(questions[0].description))
        for name in lab.SERVERS + ('client',):
            assert f'`{name}`' in text and lab.ip(data, name) in text, name
        assert '`probe`' not in text and not _word(lab.ip(data, 'probe'), text)
        assert all(f'`{name}`' in text for name in data.names.values())

    def test_a_task_gives_what_the_student_must_type(self, lab, data, questions):
        """The values of the instance are in the task itself, before any hint."""
        tasks, d = [strip_instructor(_en(q.description)) for q in questions], data
        wanted = {
            1: [d.new_password, d.names['new'], str(d.token_ms), lab.ip(d, 'a1'), lab.ip(d, 'a3_ring')],
            2: [d.names['web'], lab.vip(d, 'web'), f'**prefers** `{d.preferred}`'],
            3: [d.names['ops'], d.moving[0], d.manual[0], d.blocked[0], f'**{d.forget_minutes} minutes**',
                lab.vip(d, 'moving'), lab.vip(d, 'manual'), lab.vip(d, 'blocked')],
            4: [d.names['rooms'], d.front[0], lab.vip(d, 'front'), d.bmc_user, d.bmc_password, lab.ip(d, 'bmc')],
            5: [d.names['base'], lab.vip(d, 'base'), d.database, d.table, d.app_password, d.repl_password, lab.DB_USER,
                lab.REPL_USER],
            6: [d.names['tickets'], d.second[0], d.third[0], lab.vip(d, 'second'), lab.vip(d, 'third'),
                str(d.second_port)],
            7: [d.names['pair'], d.pair_password],
        }
        for rank, values in wanted.items():
            for value in values:
                assert value in tasks[rank], (rank, value)
        everything = ''.join(tasks)
        for secret in (d.page, d.moving[1], d.manual[1], d.blocked[1], d.second[1], d.third[1], lab.ip(d, 'old_t2'),
                       lab.vip(d, 'wrong')):
            assert not _word(secret, everything), secret               # found or measured, never told

    def test_part_6_tells_symptoms_and_the_last_hint_the_causes(self, lab, data, tmp_pub_dir):
        """Up to the second hint the text is the same whatever was drawn: only the third names the faults."""
        _instructor_mode()
        before, after, solutions = set(), set(), set()
        for d in _faults(lab, data):
            text = _en(_simulate(lab, d, _nothing).get_questions_ordered()[6].description)
            before.add(keep_fragments(text, instructor=False, hints=2))
            after.add(keep_fragments(text, instructor=False, hints=3))
            solutions.add(keep_fragments(text, instructor=True, hints=0))
            for part in (lab.join_hint(d), lab.start_hint(d), lab.place_hint(d)):
                assert _en(part).strip() in keep_fragments(text, instructor=False, hints=3)
            for part in (lab.join_text(d), lab.start_text(d), lab.place_text(d)):
                assert _en(part).strip() in keep_fragments(text, instructor=True, hints=0)
        assert (len(before), len(after), len(solutions)) == (1, 4, 4)

    @pytest.mark.parametrize('read', [_en, _fr])
    def test_the_repair_of_each_fault_is_in_its_solution(self, lab, data, read):
        for d in _faults(lab, data):
            assert all(c in read(lab.join_text(d)) for c in lab.join_repair(d)), d.join_fault
            both, one = lab.start_repair(d)
            assert all(c in read(lab.start_text(d)) for c in both + one), d.start_fault
            assert all(c in read(lab.place_text(d)) for c in lab.place_repair(d)), d.place_fault


# ---------------------------------------------------------------------------
# grading without any machine
# ---------------------------------------------------------------------------


class TestGrading:
    def test_nothing_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        assert _totals(grade) == (0, 0)
        grades = _grades(grade)
        assert set(grades) == {title for titles in ELEMENTS.values() for title in titles}
        for part, titles in ELEMENTS.items():
            assert sum(grades[title][1] for title in titles) == POINTS[part], part
        elements = grade.get_grade_list()
        assert sum(e.max_grade for e in elements if not e.bonus) == TOTAL
        assert sum(e.max_grade for e in elements if e.bonus) == BONUS
        assert {str(e.title) for e in elements if e.bonus} == set(ELEMENTS['bonus'])

    def test_the_parts_of_the_elements(self, lab, data, tmp_pub_dir):
        by_part = {}
        for element in _simulate(lab, data, _nothing).get_grade_list():
            by_part.setdefault(str(element.grade_part), []).append(str(element.title))
        assert {part: tuple(titles) for part, titles in by_part.items()} == ELEMENTS

    def test_the_tests_registered(self, lab, data, tmp_pub_dir):
        tests = _simulate(lab, data, _nothing).get_tests()
        commands = [(machine, step, key[0]) for (machine, step), cmds in tests.items() for key in cmds]
        assert {step for _, step, _ in commands} == {1, 2}
        assert not [c for _, _, c in commands if '\n' in c]              # cut at its newlines otherwise
        assert {machine for machine, _, _ in commands} == NODES | {'arbiter', 'bmc', 'probe'}

    def test_an_evaluation_changes_no_cluster(self, lab, data, tmp_pub_dir):
        """The nodes are only read: the losses are played by the simulator, on a copy."""
        for (machine, _), cmds in _simulate(lab, data, _nothing).get_tests().items():
            for command, _ in cmds:
                assert not re.search(r'\b(pcs|cibadmin|crm_attribute|crm_resource|stonith_admin|power-cut|systemctl '
                                     r'(start|stop|restart|enable|disable))\b', command), (machine, command)

    def test_the_tests_depend_on_the_data_only(self, lab, data, tmp_pub_dir):
        first, second = (_simulate(lab, data, _nothing).get_tests() for _ in range(2))
        assert {key: set(cmds) for key, cmds in first.items()} == {key: set(cmds) for key, cmds in second.items()}

    def test_the_faults_drawn_change_no_test(self, lab, data, tmp_pub_dir):
        seen = [{key: set(cmds) for key, cmds in _simulate(lab, d, _nothing).get_tests().items()}
                for d in _faults(lab, data)]
        assert all(one == seen[0] for one in seen)

    @pytest.mark.parametrize('garbage', ['{', '[]', 'null', '{"mon": 3, "config": null, "sims": []}', '<x', '\x00', '0-1-2'])
    def test_garbage_everywhere_gives_nothing(self, lab, data, tmp_pub_dir, garbage):
        assert _totals(_simulate(lab, data, lambda *_: (garbage, 0))) == (0, 0)

    def test_the_servers_of_a_binary_log(self, lab):
        assert lab.origin_servers('0-100-9,0-1-10') == {100, 1}
        assert lab.origin_servers('') == lab.origin_servers(None) == lab.origin_servers('NULL') == set()


# ---------------------------------------------------------------------------
# real evaluations, replayed
# ---------------------------------------------------------------------------


def _replay(lab, name):
    """(data, outputs, capture) of an evaluation recorded on a real project."""
    captured = json.loads((MOCK / f'{name}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"        # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))
    texts = captured['texts']

    def whole(value):
        return texts[value['text']] if isinstance(value, dict) and set(value) == {'text'} else value

    def output(machine, command, step):
        out, code = captured['outputs'][f"{machine} {step}"][command]
        if isinstance(out, dict):
            out = json.dumps({field: whole(value) for field, value in out.items()})
        return out, code

    return data, output, captured


class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'untouched')
        grade = _simulate(lab, data, output)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert all(got == 0 for got, _ in _grades(grade).values())

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (TOTAL, BONUS) == tuple(captured['total'])

    @pytest.mark.parametrize('state', sorted(STATE_PART))
    def test_a_part_alone(self, lab, tmp_pub_dir, state):
        """Each solve state on a project of its own: its part in full, nothing of the others."""
        data, output, captured = _replay(lab, state)
        grades = _grades(_simulate(lab, data, output))
        part = STATE_PART[state]
        for name, titles in ELEMENTS.items():
            for title in titles:
                got, best = grades[title]
                assert got == (best if name == part else 0), (state, title)
        assert tuple(captured['total']) == ((0, BONUS) if part == 'bonus' else (POINTS[part], 0))


class TestOneThingChanged:
    """One thing changed in the evaluation of `final`: what is lost, and nothing else."""

    @pytest.fixture(autouse=True)
    def _project(self, lab, tmp_pub_dir):
        self.lab = lab
        self.data, self.output, _ = _replay(lab, 'final')

    def outputs(self, machines, needle, change):
        """The outputs of `final`, those of the commands holding *needle* on *machines* changed."""
        met = set()

        def outputs(m, command, step):
            out, code = self.output(m, command, step)
            if m in machines and needle in command:
                changed = change(out)
                assert changed != out, f'nothing changed on {m} in {out[:300]!r}'
                met.add(m)
                out = changed
            return out, code

        return outputs, met

    def lost(self, machines, needle, change):
        machines = (machines,) if isinstance(machines, str) else machines
        outputs, met = self.outputs(machines, needle, change)
        lost = _lost(_simulate(self.lab, self.data, outputs))
        assert met == set(machines)
        return lost

    def cluster(self, key, field, old, new, count=0):
        """*old* (a regular expression) replaced in one field of the document of every node of a cluster."""
        def change(out):
            document = json.loads(out)
            value = document[field]
            text = value if isinstance(value, str) else json.dumps(value)
            text, done = re.subn(old, new, text, count=count, flags=re.S)
            assert done, f'{old!r} is not in {text[:400]!r}'
            document[field] = text if isinstance(value, str) else json.loads(text)
            return json.dumps(document)
        return self.lost(CLUSTERS[key], 'cluster-probe', change)

    def silent(self, *machines):
        """These machines do not answer at all."""
        def outputs(m, command, step):
            return ('', 1) if m in machines else self.output(m, command, step)
        return _lost(_simulate(self.lab, self.data, outputs))

    # ---- part 1 ----

    def test_another_cluster_name(self):
        assert self.cluster('new', 'cmap', self.data.names['new'], 'mycluster') == {'p1_name'}

    def test_a_node_that_is_not_there(self):
        """a3 is lost: the majority remains, not the three members, nor the two links to each of them."""
        lost = self.cluster('new', 'mon', '(<node name="a3" id="3") online="true"', r'\1 online="false"')
        assert lost == {'p1_votes'}

    def test_a_node_nobody_is_sure_of(self):
        """Seen, and yet *unclean*: the cluster does not know what it does."""
        assert self.cluster('new', 'mon', '(<node name="a3" id="3"[^>]*) unclean="false"', r'\1 unclean="true"') == {'p1_votes'}

    def test_a_cluster_of_two_votes(self):
        assert self.cluster('new', 'quorum', r'Total votes: +3', 'Total votes: 2') == {'p1_votes'}

    def test_without_quorum(self):
        assert self.cluster('new', 'quorum', r'Quorate: +Yes', 'Quorate: No') == {'p1_votes'}

    def test_a_single_link(self):
        assert self.cluster('new', 'links', r'LINK ID 1 udp.*', '') == {'p1_links'}

    @pytest.mark.parametrize('link', (0, 1))
    def test_a_link_on_the_wrong_network(self, link):
        assert self.cluster('new', 'links', rf'(LINK ID {link} udp\s+addr\s+= )\S+', r'\g<1>192.0.2.7') == {'p1_links'}

    def test_a_second_link_that_reaches_nobody(self):
        assert self.cluster('new', 'links', r'(LINK ID 1.*)', lambda m: m[1].replace('connected', 'disconnected')) \
            == {'p1_links'}

    def test_another_token_timeout(self):
        assert self.cluster('new', 'cmap', f'"{self.data.token_ms}"', '"3000"') == {'p1_token'}

    @pytest.mark.parametrize('node', CLUSTERS['new'])
    @pytest.mark.parametrize('unit', ('corosync', 'pacemaker'))
    def test_a_unit_not_started_at_boot(self, node, unit):
        change = (lambda out: out.replace(f'UNIT {unit} active enabled', f'UNIT {unit} active disabled'))
        assert self.lost(node, 'is-enabled', change) == {'p1_boot'}

    # ---- part 2 ----

    def test_an_address_nobody_checks(self):
        assert self.cluster('web', 'config', r'<op name="monitor" interval="10s" id="site-ip-[^>]*>', '') == {'p2_address'}

    def test_nginx_enabled_on_one_node(self):
        change = (lambda out: out.replace('nginx active disabled', 'nginx active enabled')
                  .replace('nginx inactive disabled', 'nginx inactive enabled'))
        assert self.lost('w2', 'is-enabled', change) == {'p2_server'}

    def test_the_page_of_another_site(self):
        assert self.lost('probe', self.lab.vip(self.data, 'web'), lambda out: out.replace(self.data.page, 'x')) == {'p2_server'}

    def _no_group(self, constraints):
        """The two resources out of their group, with these constraints instead."""
        def change(out):
            document = json.loads(out)
            text = re.sub(r'</?group[^>]*>', '', document['config'])
            text = re.sub(r'<rsc_location id="location-site-[^>]*/>', '', text)
            document['config'] = text.replace('</constraints>', constraints + '</constraints>')
            return json.dumps(document)
        return self.lost(CLUSTERS['web'], 'cluster-probe', change)

    TOGETHER = '<rsc_colocation id="c1" rsc="site-web" with-rsc="site-ip" score="INFINITY"/>'
    ORDERED = '<rsc_order id="o1" first="site-ip" then="site-web"/>'

    def _prefers(self, resource, score=50):
        return f'<rsc_location id="l1" rsc="{resource}" node="{self.data.preferred}" score="{score}"/>'

    def test_two_constraints_instead_of_a_group(self):
        assert self._no_group(self.TOGETHER + self.ORDERED + self._prefers('site-ip')) == set()

    def test_no_order(self):
        assert self._no_group(self.TOGETHER + self._prefers('site-web')) == {'p2_order'}

    def test_not_kept_together(self):
        assert self._no_group(self.ORDERED + self._prefers('site-ip')) == {'p2_together'}

    def test_no_preference_written(self):
        """The simulation may be right by luck: the preference must be in the configuration too."""
        assert self._no_group(self.TOGETHER + self.ORDERED) == {'p2_preference'}

    def test_the_other_node_preferred(self):
        assert self._no_group(self.TOGETHER + self.ORDERED + self._prefers('site-ip', -50)) == {'p2_preference'}

    def _scenario(self, step, nodes):
        def change(out):
            document = json.loads(out)
            document['sims']['loss'][step - 1] = {name: {'Started': nodes} for name in ('site-ip', 'site-web')}
            return json.dumps(document)
        return self.lost(CLUSTERS['web'], 'cluster-probe', change)

    def test_the_service_comes_back_at_once(self):
        assert self._scenario(3, [self.data.preferred]) == {'p2_preference'}

    def test_the_service_starts_elsewhere(self):
        assert self._scenario(1, [name for name in CLUSTERS['web'] if name != self.data.preferred]) == {'p2_preference'}

    @pytest.mark.parametrize('step', (2, 4))
    def test_a_service_lost_with_its_node(self, step):
        assert self._scenario(step, []) == {'p2_loss'}

    # ---- part 3 ----

    def test_a_node_that_still_works(self):
        assert self.cluster('ops', 'mon', '(<node name="o3" id="3" online="true") standby="true"',
                            r'\1 standby="false"') == {'p3_standby'}

    def test_a_node_that_left_the_cluster(self):
        assert self.cluster('ops', 'mon', '(<node name="o3" id="3") online="true"', r'\1 online="false"') == {'p3_standby'}

    def test_a_service_left_on_the_node_in_standby(self):
        """What the cluster may not touch any more was not moved before."""
        manual = self.data.manual[0]
        assert self.cluster('ops', 'mon', f'(<resource id="{manual}-ip".*?<node name=)"o."', r'\1"o3"', count=1) == {'p3_standby'}

    def test_a_service_still_managed(self):
        manual = self.data.manual[0]
        assert self.cluster('ops', 'mon', f'(<resource id="{manual}-web"[^>]*) managed="false"',
                            r'\1 managed="true"') == {'p3_unmanaged'}

    def test_a_whole_cluster_unmanaged(self):
        assert self.cluster('ops', 'mon', 'managed="true"', 'managed="false"') == {'p3_unmanaged'}

    def test_the_service_of_the_colleague_stopped(self):
        assert self.lost('probe', self.lab.vip(self.data, 'manual'), lambda out: '') == {'p3_unmanaged'}

    @pytest.mark.parametrize('nodes', (('o2', 'o2', 'o2'), ('o1', 'o2', 'o2'), ('o1', 'o1', 'o1'), ('o1', 'o2', 'o1')))
    def test_a_service_that_moves_at_another_failure(self, nodes):
        moving = f'{self.data.moving[0]}-web'

        def change(out):
            document = json.loads(out)
            for node, state in zip(nodes, document['sims']['thrice'], strict=True):
                state[moving] = {'Started': [node]}
            return json.dumps(document)
        assert self.lost(CLUSTERS['ops'], 'cluster-probe', change) == {'p3_threshold'}

    @pytest.mark.parametrize('delay, lost', (('{m}s', {'p3_forget'}), ('0', {'p3_forget'}), ('{m}m', set()), ('{s}', set()),
                                             ('{s}s', set())))
    def test_the_delay_of_the_failures(self, delay, lost):
        minutes = self.data.forget_minutes
        value = delay.format(m=minutes, s=60 * minutes)
        assert self.cluster('ops', 'config', '(name="failure-timeout" value=)"[^"]*"', rf'\1"{value}"') == lost

    def test_the_blocked_service_does_not_answer(self):
        assert self.lost('probe', self.lab.vip(self.data, 'blocked'), lambda out: '') == {'p3_repaired', 'p3_clean'}

    def test_an_old_failure_left(self):
        failure = (f'<failures><failure op_key="{self.data.blocked[0]}-web_start_0" node="o1" exitstatus="error" '
                   'exitreason="" exitcode="1" call="1" status="complete"/></failures>')
        assert self.cluster('ops', 'mon', '(<node_history>)', failure + r'\1') == {'p3_clean'}

    @pytest.mark.parametrize('member', ('', '-web', '-ip'))
    def test_the_ban_left(self, member):
        name = self.data.manual[0]
        ban = f'<rsc_location id="cli-ban-{name}{member}-on-o2" rsc="{name}{member}" node="o2" score="-INFINITY"/>'
        assert self.cluster('ops', 'config', '(</constraints>)', ban + r'\1') == {'p3_ban'}

    # ---- part 4 ----

    WITNESSES = ('n1', 'n2', 'n3')      # n4 is the node that was fenced: its own log says nothing of it

    def test_a_device_nobody_checks(self):
        assert self.cluster('rooms', 'config', r'<op name="monitor" interval="60s" id="power-n2-[^>]*>', '') == {'p4_devices'}

    def test_a_device_that_does_not_start(self):
        lost = self.cluster('rooms', 'mon', r'(<resource id="power-n3"[^>]*role=)"Started"', r'\1"Stopped"')
        assert lost == {'p4_devices'}

    def test_a_device_used_for_every_node(self):
        assert self.cluster('rooms', 'config', '(name="pcmk_host_list" value=)"n2"', r'\1"n1 n2 n3 n4"') == {'p4_targets'}

    def test_a_device_with_the_name_of_another_node(self):
        assert self.cluster('rooms', 'config', '(name="pcmk_host_list" value=)"n2"', r'\1"n3"') == {'p4_targets'}

    def test_two_devices_for_the_same_node(self):
        assert self.cluster('rooms', 'config', 'Systems/n4', 'Systems/n3') == {'p4_devices', 'p4_targets'}

    def test_the_other_way_to_name_the_node_of_a_device(self):
        assert self.cluster('rooms', 'config', 'name="pcmk_host_list" value="(n.)"', r'name="pcmk_host_map" value="\1:\1"') \
            == set()

    def test_fencing_disabled(self):
        assert self.cluster('rooms', 'config', '(name="stonith-enabled" value=)"true"', r'\1"false"') == {'p4_enabled'}

    def test_a_power_cut_that_the_cluster_did_not_ask(self):
        """The order given to the controller by hand is not a fencing; nor is a line of a log without the order."""
        assert self.lost(self.WITNESSES, 'targeting', lambda out: '') == {'p4_fenced'}
        assert self.lost('bmc', 'redfish-bmc.log', lambda out: '') == {'p4_fenced'}

    def test_a_fencing_that_failed(self):
        assert self.lost(self.WITNESSES, 'targeting', lambda out: out.replace(': OK', ': No data available')) == {'p4_fenced'}

    def test_an_order_refused_by_the_controller(self):
        assert self.lost('bmc', 'redfish-bmc.log', lambda out: out.replace('"accepted": true', '"accepted": false')) \
            == {'p4_fenced'}

    def test_a_fenced_node_that_did_not_come_back(self):
        assert self.cluster('rooms', 'mon', '(<node name="n4" id="4") online="true"', r'\1 online="false"') == {'p4_fenced'}

    def test_no_tie_breaker(self):
        assert self.cluster('rooms', 'quorum', ' AutoTieBreaker', '') == {'p4_tie_breaker'}

    @pytest.mark.parametrize('node, lost', (('highest', {'p4_tie_breaker'}), ('3', {'p4_tie_breaker'}), ('1 2', set()),
                                            ('lowest', set())))
    def test_the_room_the_tie_breaker_prefers(self, node, lost):
        line = f'auto_tie_breaker: 1\n    auto_tie_breaker_node: {node}'
        assert self.cluster('rooms', 'conf', 'auto_tie_breaker: 1', line) == lost

    @pytest.mark.parametrize('policy, lost', (('ignore', {'p4_policy'}), ('freeze', {'p4_policy'}), ('stop', set()),
                                              ('demote', set()), ('suicide', set()), ('fence', set())))
    def test_the_policy_without_quorum(self, policy, lost):
        """Only the values that stop the services: *freeze* keeps those that run."""
        line = f'<nvpair id="x-policy" name="no-quorum-policy" value="{policy}"/></cluster_property_set>'
        assert self.cluster('rooms', 'config', '</cluster_property_set>', line) == lost

    # ---- part 5 ----

    def test_no_primary(self):
        lost = self.cluster('base', 'mon', 'role="Promoted"', 'role="Unpromoted"')
        assert lost == set(ELEMENTS['part5'])

    def test_a_replica_that_does_not_follow(self):
        def change(out):
            return re.sub(r'(Slave_SQL_Running: )Yes', r'\1No', out)
        _, replica = self._servers()
        assert self.lost(replica, 'REPLICA STATUS', change) == {'p5_replica', 'p5_failover'}

    def _servers(self):
        """(the primary, the replica) of the capture."""
        view = pacemaker.Cluster(self.output('db1', pacemaker.probe_cmd(), 1)[0])
        (primary,), (replica,) = view.where('db', 'Promoted'), view.where('db', 'Unpromoted')
        return primary, replica

    def test_an_address_on_the_replica(self):
        primary, replica = self._servers()
        lost = self.cluster('base', 'mon', rf'(<resource id="db-ip".*?<node name=)"{primary}"', rf'\1"{replica}"')
        assert lost == {'p5_address'}

    def test_an_address_tied_to_any_server(self):
        """With the clone and not with its primary: right today, wrong after a failure."""
        assert self.cluster('base', 'config', ' with-rsc-role="Promoted"', '') == {'p5_address'}

    def test_an_address_before_the_promotion(self):
        assert self.cluster('base', 'config', ' first-action="promote"', '') == {'p5_order'}

    def test_no_order_at_all(self):
        assert self.cluster('base', 'config', '<rsc_order [^>]*>', '') == {'p5_order'}

    def test_a_row_that_did_not_arrive(self):
        _, replica = self._servers()
        assert self.lost(replica, self.lab.CHECK_TABLE, lambda out: re.sub(r'^\S{36}', 'x' * 36, out)) == {'p5_write'}

    @pytest.mark.parametrize('node, number', (('db1', 1), ('db2', 2)))
    def test_a_server_that_was_never_the_primary(self, node, number):
        assert self.lost(node, 'gtid_binlog_state', lambda out: re.sub(rf',0-{number}-\d+', '', out)) == {'p5_failover'}

    # ---- part 6 ----

    def test_a_node_that_is_not_back(self):
        assert self.cluster('tickets', 'mon', '(<node name="t2" id="2") online="true"', r'\1 online="false"') == {'p6_join'}

    @pytest.mark.parametrize('unit', ('corosync', 'pacemaker'))
    def test_a_node_that_will_not_come_back_after_a_boot(self, unit):
        assert self.lost('t2', 'is-enabled', lambda out: out.replace(f'{unit} active enabled', f'{unit} active disabled')) \
            == {'p6_join'}

    def test_a_service_started_by_hand(self):
        """The page answers, and the cluster does not know."""
        name = self.data.second[0]
        assert self.cluster('tickets', 'mon', f'(<resource id="{name}-web"[^>]*role=)"Started"', r'\1"Stopped"') == {'p6_start'}

    @pytest.mark.parametrize('which, title', (('second', 'p6_start'), ('third', 'p6_place')))
    def test_a_service_that_does_not_answer(self, which, title):
        assert self.lost('probe', self.lab.vip(self.data, which), lambda out: '') == {title}

    def test_the_link_of_the_third_service_removed(self):
        """A repair that drops the constraint instead of correcting it."""
        assert self.cluster('tickets', 'config', '<rsc_colocation [^>]*>', '') == {'p6_place'}
        assert self.cluster('tickets', 'config', '<rsc_order [^>]*>', '') == {'p6_place'}

    def test_a_service_allowed_on_the_spare_node(self):
        assert self.cluster('tickets', 'config', '<rsc_location [^>]*-web"[^>]*>', '') == {'p6_spare'}

    # ---- bonus ----

    def test_one_node_without_the_arbiter(self):
        lost = self.lost('arbiter', 'qnetd-tool', lambda out: out.split('    Node ID 2:')[0])
        assert lost == set(ELEMENTS['bonus']) - {'bonus_vote'}

    def test_no_third_vote(self):
        assert self.cluster('pair', 'quorum', r'0 +1 +Qdevice', '0 0 Qdevice') == {'bonus_vote'}

    def test_the_other_algorithm(self):
        assert self.cluster('pair', 'cmap', 'ffsplit', 'lms') == {'bonus_algorithm'}

    @pytest.mark.parametrize('machine, unit', (('arbiter', 'corosync-qnetd'), ('q1', 'corosync-qdevice'),
                                               ('q2', 'corosync-qdevice')))
    def test_an_arbiter_lost_at_the_next_boot(self, machine, unit):
        assert self.lost(machine, 'is-enabled', lambda out: out.replace(f'{unit} active enabled', f'{unit} active disabled')) \
            == {'bonus_boot'}

    # ---- a node that does not answer ----

    @pytest.mark.parametrize('node, lost', (('a1', {'p1_boot'}), ('w1', set()), ('w2', set()), ('o1', set()), ('n2', set()),
                                            ('q1', {'bonus_boot'})))
    def test_a_node_that_does_not_answer(self, node, lost):
        """Another node of the cluster tells the same."""
        assert self.silent(node) == lost
