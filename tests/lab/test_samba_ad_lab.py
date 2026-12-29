"""The Active Directory lab (lab/sre/_DRAFT_misc/samba-ad.py) without Docker: what each instance draws, its machines,
what `initial` gives and what it leaves to do, the twelve faults of part 6, its states, its texts (course, hints,
solutions), and the real outputs of nine evaluations replayed through the multi-pass grade() like run_tests() does
(tests/mock_data/samba_ad/: an untouched project, `final`, and each solve state alone on a project of its own), then
changed one at a time: an account that should be refused and is not, a policy one character too short, a controller
that receives and does not send.  Nine machines are guests of lib/uml.py: what a state does there is read by
tests/lab/guest_helpers.py as if it were done on the machine itself.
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
from guest_helpers import done, plain
from hint_helpers import has_solution

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

import kerberos  # noqa: E402
import samba  # noqa: E402
import samba_ad  # noqa: E402
import uml  # noqa: E402
from state_helpers import WAIT_FOR_SYSTEMD_CMD  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'samba-ad.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'samba_ad'

POINTS = {'part1': 18, 'part2': 14, 'part3': 18, 'part4': 16, 'part5': 18, 'part6': 16, 'bonus': 6}
TOTAL, BONUS = 100, 6
ELEMENTS = {
    'part1': ('p1_domain', 'p1_ticket', 'p1_records', 'p1_forwarder', 'p1_reverse', 'p1_own_client', 'p1_service'),
    'part2': ('p2_units', 'p2_accounts', 'p2_passwords', 'p2_groups', 'p2_length', 'p2_lockout', 'p2_group_policy'),
    'part3': ('p3_dns', 'p3_machine_account', 'p3_short_names', 'p3_login', 'p3_home', 'p3_access'),
    'part4': ('p4_machine_account', 'p4_numbers', 'p4_writer', 'p4_reader', 'p4_outsider', 'p4_ownership',
              'p4_services'),
    'part5': ('p5_controller', 'p5_replication_in', 'p5_replication_out', 'p5_tickets_and_dns', 'p5_logon_script',
              'p5_sysvol', 'p5_roles', 'p5_service'),
    'part6': ('p6_name_repaired', 'p6_name_protected', 'p6_machine_repaired', 'p6_machine_protected',
              'p6_machine_unit', 'p6_user_repaired', 'p6_user_protected'),
    'bonus': ('bonus_page', 'bonus_account', 'bonus_keytab'),
}
# the machines each solve state works on: a part is done on its own machines
STATE_MACHINES = {'solve_part1': {'dc1'}, 'solve_part2': {'dc2'}, 'solve_part3': {'ws3'}, 'solve_part4': {'fs4'},
                  'solve_part5': {'dc5b'}, 'solve_part6': {'hq', 'ws6a', 'ws6b'}, 'solve_bonus': {'dc2', 'web7'}}
STATE_PART = {state: state.removeprefix('solve_') for state in STATE_MACHINES}
QUESTION_HASHES = ['79835d857be79b27', 'f7c94b42af2fe34c', '9ec534a6982cb564', 'f266f09e67f1c226', '094ad5019fb4a46d',
                   '2f5e9d4896305731', 'becbc833e933b14c', '5ea53b17a8acf4c9']
# the machines a student may start again, and those each of these states works on
RESTARTS = {'restart_dc1': {'dc1'}, 'restart_dc2': {'dc2'}, 'restart_ws3': {'hq', 'ws3'}, 'restart_fs4': {'hq', 'fs4'},
            'restart_dc5b': {'dc5a', 'dc5b'}, 'restart_ws6': {'hq', 'ws6a', 'ws6b'}}
GUESTS = ('dc1', 'dc2', 'hq', 'ws3', 'fs4', 'dc5a', 'dc5b', 'ws6a', 'ws6b')
CLOSED = ('hq', 'dc5a', 'ns', 'probe')                # no terminal
# accounts and groups that a drawn name must never be: those of the image and those of every domain
TAKEN = {'root', 'student', 'etudiant', 'admin', 'administrator', 'guest', 'krbtgt', 'users', 'sudo', 'staff', 'games'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('samba_ad_lab_under_test', _LAB_PATH)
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
    return [_with(data, name_fault=name, machine_fault=machine, user_fault=user)
            for name, machine, user in zip(lab.NAME_FAULTS, lab.MACHINE_FAULTS, lab.USER_FAULTS)]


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
    """The commands of *machine* (those of its guest when it has one), step after step."""
    return done([op for (name, step) in sorted(ops) if name == machine for op in ops[(name, step)]])[0]


def _files(ops, machine):
    """{file: its last content} written on *machine* or in its guest."""
    files = done([op for (name, step) in sorted(ops) if name == machine for op in ops[(name, step)]])[1]
    return {path: content for path, (content, _, _) in files.items()}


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


# what is not prose in a text: the fences, the code spans, then the messages of the programs, in italics
_CODE_RE = re.compile(r'```.*?```|`[^`]*`|(?<!\*)\*[^*\n]+\*(?!\*)', re.S)
# some of the commonest English words, none of which the French of this lab uses
_ENGLISH_RE = re.compile(r'\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b')


def _english_left(french):
    """The lines of a French text that read as English, outside its code and the messages it quotes."""
    return [line.strip() for line in _CODE_RE.sub(' ', french).splitlines() if _ENGLISH_RE.search(line)]


def _word(value, text):
    """*value* as a whole word of *text*: 10.0.0.5 is not in 10.0.0.52, nor `lea` in `realm leave`."""
    return re.search(rf'(?<![\w.]){re.escape(str(value))}(?![\w])', text) is not None


# ---------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------


class TestModule:
    def test_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _en(lab.title) == 'Active Directory with Samba: a domain, its members, a second controller'
        assert _fr(lab.title) == 'Active Directory avec Samba : un domaine, ses membres, un second contrôleur'

    def test_engines(self, lab):
        """Every engine: what a rootless machine cannot do is done by the root of a guest."""
        assert not hasattr(lab, 'container_engines')
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text())
        assert _LAB_PATH.name not in titles.get('@engines', {})

    def test_attributes(self, lab):
        assert lab.allow_self_grade and lab.no_mark_on_self_grade and lab.eval_before_exit
        assert lab.allow_user_states and not lab.shared_path and not lab.export_kathara_project
        assert not getattr(lab, 'allow_save_restore', False) and not hasattr(lab, 'hint_penalties')
        assert not hasattr(lab, 'Flavor')

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        assert re.findall(r'hash="([0-9a-f]{16})"', text) == QUESTION_HASHES and len(calls) == len(QUESTION_HASHES)
        assert 'question_form(' not in text and 'question_text(' not in text        # nothing is typed


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_dict() == data.to_dict()
        assert again.ips.dc5b == data.ips.dc5b and lab.domain(again, 'hq') == lab.domain(data, 'hq')
        assert [list(person) for person in again.staff] == [list(person) for person in data.staff]

    def test_four_domains(self, lab, data):
        domains = [lab.domain(data, key) for key in ('new', 'lab', 'hq', 'pair')]
        assert len({d.name for d in domains}) == len({d.netbios for d in domains}) == 4
        for d in domains:
            assert re.fullmatch(r'[a-z]+\.[a-z]+\.test', d.name) and d.realm == d.name.upper()
            assert re.fullmatch(r'[A-Z]{1,15}', d.netbios)              # the limit of a NetBIOS name
            assert d.netbios.lower() == d.name.split('.')[1]
        known = {d.name for d in domains}
        assert data.retired_domain not in known and data.forwarded_name.partition('.')[2] not in known
        for company in lab.COMPANIES:
            assert len(company) <= 15

    def test_accounts_and_passwords(self, lab, data):
        users = [person[0] for person in data.staff] + [
            data.ws_user, data.ws_other, data.writer, data.reader, data.outsider, data.pair_user, data.kiosk_user,
            data.kiosk_other, data.blocked_user, data.former_user, data.web_user]
        assert len(users) == len(set(users)) == 14 and set(data.passwords) == set(users) <= set(lab.USERS)
        groups = [data.inner_group, data.outer_group, data.ws_group, data.writers, data.readers, data.kiosk_group]
        assert len(set(groups)) == 6 and not (set(lab.USERS) | set(lab.GROUPS)) & TAKEN
        assert not set(lab.USERS) & set(lab.GROUPS)                     # one name space in a directory
        for value in list(data.passwords.values()) + [lab.domain(data, key).password for key in data.domains]:
            assert re.fullmatch(r'[A-Z][a-z]+-[A-Z][a-z]+-[0-9]{4}', value)     # nothing a shell would read
            assert len(value) >= 16 >= data.group_length                        # every policy accepts it

    def test_the_shortest_password_drawn_passes_the_longest_policy(self, lab):
        shortest = sorted(map(len, lab.PASSWORD_WORDS))[:2]
        assert sum(shortest) + len('--1234') >= max(lab.Data.generate().group_length for _ in range(100))

    def test_addresses(self, lab, data):
        names = lab.HOSTS + ('retired',)
        addresses = [getattr(data.ips, name) for name in names]
        assert len({a.ip for a in addresses}) == len(names) == 14
        assert data.nets.lan.prefixlen == 24 and data.nets.lan.is_private
        assert all(a.network == data.nets.lan for a in addresses)

    def test_policies(self, data):
        assert 9 <= data.min_length <= 12 < 14 <= data.group_length <= 16
        assert data.min_length > 7 and data.lock_minutes != 30          # none is the default of Samba
        assert 3 <= data.lock_threshold <= 6
        assert data.id_low >= 100000 and data.id_high == data.id_low + 49999

    def test_the_values_differ_from_an_instance_to_another(self, lab):
        """Rule 16: what a student types comes from the draw, not from the neighbour's screen."""
        draws = [lab.Data.generate() for _ in range(60)]
        for name in ('seed', 'forwarded_name', 'forwarded_address', 'site_unit', 'department_unit', 'inner_group',
                     'outer_group', 'min_length', 'lock_threshold', 'lock_minutes', 'group_policy', 'group_length',
                     'ws_unit', 'ws_group', 'ws_user', 'ws_other', 'share', 'writers', 'readers', 'writer', 'reader',
                     'outsider', 'id_low', 'pair_user', 'script_name', 'script_token', 'kiosk_unit', 'kiosk_group',
                     'kiosk_user', 'kiosk_other', 'blocked_user', 'former_user', 'retired_controller',
                     'retired_domain', 'web_name', 'web_path', 'web_token', 'web_user', 'copy_key'):
            assert len({getattr(d, name) for d in draws}) > 1, name
        for key in ('new', 'lab', 'hq', 'pair'):
            assert len({lab.domain(d, key) for d in draws}) > 1, key
        assert len({str(d.nets.lan) for d in draws}) > 1 and len({str(d.ips.dc1) for d in draws}) > 1

    def test_every_fault_is_drawn(self, lab):
        draws = [lab.Data.generate() for _ in range(200)]
        assert {d.name_fault for d in draws} == set(lab.NAME_FAULTS)
        assert {d.machine_fault for d in draws} == set(lab.MACHINE_FAULTS)
        assert {d.user_fault for d in draws} == set(lab.USER_FAULTS)
        assert len(lab.NAME_FAULTS) == len(lab.MACHINE_FAULTS) == len(lab.USER_FAULTS) == 4

    def test_the_names_and_texts_of_the_grader(self, lab, data):
        assert lab.nonce(data, 'a') == lab.nonce(data, 'a') != lab.nonce(data, 'b')
        assert re.fullmatch(r'[0-9a-f]{16}', lab.nonce(data, 'x'))
        assert lab.nonce(_with(data, seed=data.seed + 1), 'x') != lab.nonce(data, 'x')
        assert len(lab.check_name(data, 'policy')) <= 20                # the limit of an account name
        assert re.fullmatch(r'sre-check-[0-9a-f]{8}\.txt', lab.check_name(data, 'x', '.txt'))


# ---------------------------------------------------------------------------
# machines
# ---------------------------------------------------------------------------


class TestScheme:
    def test_machines_and_network(self, lab):
        specs = lab.NetScheme._machine_specs
        assert set(specs) == {*GUESTS, 'web7', 'admin', 'ns', 'probe'} == set(lab.HOSTS)
        assert tuple(lab.MEMORY) == GUESTS and len(lab.HOSTS) == 13
        assert lab.NetScheme._topology == {'lan': {name: 0 for name in lab.HOSTS}}
        assert all(spec['image'] == lab.IMAGE for spec in specs.values())
        assert params.docker_image_short_name(lab.IMAGE) == 'ad13'

    def test_who_has_a_kernel_of_its_own(self, lab):
        """The nine guests ask nothing of the engine; the web server alone is a systemd machine."""
        specs = lab.NetScheme._machine_specs
        for name in GUESTS:
            assert specs[name]['shell'] == uml.GUEST_SHELL and not {'privileged', 'entrypoint'} & set(specs[name]), name
        assert specs['web7']['privileged'] and specs['web7']['entrypoint'] == '/sbin/init'
        assert 'shell' not in specs['web7']
        for name in ('admin', 'ns', 'probe'):
            assert not {'privileged', 'entrypoint', 'shell'} & set(specs[name]), name

    def test_what_a_student_cannot_open(self, lab):
        """The configuration of a given controller is the answer of part 1."""
        specs = lab.NetScheme._machine_specs
        assert {name for name, spec in specs.items() if not spec.get('allow_connection', True)} == set(CLOSED)
        assert [name for name, spec in specs.items() if spec.get('hidden')] == ['probe']

    def test_weight(self, lab, ns):
        specs = lab.NetScheme._machine_specs
        assert set(lab.WEIGHTS) == {*GUESTS, 'web7'}
        assert all(specs[name]['weight'] == weight for name, weight in lab.WEIGHTS.items())
        for name, memory in lab.MEMORY.items():                 # a guest holds what it was given, or nearly
            assert 0.85 * memory < 3.9 * lab.WEIGHTS[name] < 1.05 * memory, name
        assert ns.get_weight() == sum(lab.WEIGHTS.values()) + 3
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text())
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------

# what `initial` does for each fault: on a machine, a command or a line of a file
FAULT_MARKS = {
    'resolver': ('ws6a', '/etc/resolv.conf', 'nameserver {retired}\n'),
    'hosts': ('ws6a', '/etc/hosts', '{retired} hq.{domain} hq\n'),
    'ad_server': ('ws6a', None, '/a ad_server = {old_server}'),
    'discovery': ('ws6a', None, '/a dns_discovery_domain = {old_domain}'),
    'password': ('hq', None, "user setpassword 'WS6B$'"),
    'machine disabled': ('hq', None, "user disable 'WS6B$'"),
    'deleted': ('hq', None, 'computer delete WS6B'),
    'keytab': ('ws6b', None, 'rm -f /etc/krb5.keytab'),
    'disabled': ('hq', None, 'user disable {user} '),
    'expired': ('hq', None, 'user setexpiry {user} --days=-2'),
    'must_change': ('hq', None, '--must-change-at-next-login'),
}


def _marks_present(lab, d, ops):
    values = dict(retired=d.ips.retired.ip, domain=lab.domain(d, 'hq').name, user=d.blocked_user,
                  old_server=lab.domain(d, 'hq').host(d.retired_controller), old_domain=d.retired_domain)
    return {fault for fault, (machine, path, needle) in FAULT_MARKS.items()
            if (needle.format(**values) in _files(ops, machine).get(path, '') if path
                else any(needle.format(**values) in command for command in _cmds(ops, machine)))}


def _given(ops, machine):
    """What ad_probe.populate is told on *machine*."""
    return json.loads(_files(ops, machine)[samba_ad.spec_path('populate')])


class TestStates:
    def test_names_and_who_may_apply_them(self, lab):
        mine = set(lab.NetScheme.get_state_methods()) - set(params.lifecycle_state_names)
        assert mine == set(STATE_MACHINES) | set(RESTARTS) | {'final'}
        assert set(lab.NetScheme.get_user_allowed_states()) == set(RESTARTS)
        for state in sorted(mine):
            assert _en(getattr(lab.NetScheme, state)._sre_state_description), state

    def test_the_states_are_described_in_french(self, lab):
        description = lab.NetScheme.solve_part6._sre_state_description
        assert _en(description) == 'Part 6: solution (the three tickets)'
        assert _fr(description) == "Partie 6 : solution (les trois demandes d'assistance)"
        for state in sorted(STATE_MACHINES) + sorted(RESTARTS) + ['final']:
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert _fr(description) != _en(description) and not _english_left(_fr(description)), state
            assert lab._TRANSLATIONS['fr'][_en(description)] == _fr(description), state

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

    def test_what_is_done_on_a_guest_is_done_in_its_system(self, lab, data, tmp_pub_dir):
        """A command or a file left on the machine itself would change nothing that a student or the grader sees."""
        for d in _faults(lab, data):
            ns = _scheme(lab, d)
            for state in lab.NetScheme.get_state_methods():
                for (machine, _), ops in _state_ops(ns, state).items():
                    for op in ops:
                        if machine not in GUESTS:
                            assert uml.TOOL_PATH not in getattr(op, 'filename', op), (state, machine)
                        elif hasattr(op, 'filename'):
                            assert op.filename in (uml.TOOL_PATH, uml.SHELL_PATH, uml.CONF_PATH), (state, machine, op.filename)
                        else:
                            assert re.match(rf'(?:echo \S+ \| )?{re.escape(uml.TOOL_PATH)} ', op), (state, machine, op)

    def test_the_web_server_is_awaited(self, ns):
        """web7 alone runs systemd as its first process: its commands wait for it."""
        assert _state_ops(ns, 'initial')[('web7', 1)][:3].count(WAIT_FOR_SYSTEMD_CMD) == 1

    @pytest.mark.parametrize('machine', GUESTS)
    def test_a_guest_starts_with_its_memory_its_swap_and_its_address(self, lab, data, ns, machine):
        ops = _state_ops(ns, 'initial')
        files, commands = _files(ops, machine), _cmds(ops, machine)
        assert json.loads(files[uml.CONF_PATH]) == {'name': machine, 'mem': lab.MEMORY[machine], 'disks': {'b': 512},
                                                    'absent': [], 'nets': ['eth0']}
        assert f'Address={getattr(data.ips, machine)}\n' in files['/etc/systemd/network/20-eth0.network']
        started = commands.index(f'{uml.TOOL_PATH} start')
        assert commands[started + 1:started + 4] == [
            'mkswap -q /dev/ubdb', 'swapon /dev/ubdb', 'echo "/dev/ubdb none swap sw 0 0" >> /etc/fstab']
        assert not any('reset' in c.split() for c in commands[:started])
        # the engine gives the address to the ordinary machines only
        assert not any(c.startswith('ip ') for c in commands)

    @pytest.mark.parametrize('state', sorted(RESTARTS))
    def test_a_machine_starts_again_as_at_the_beginning(self, lab, data, tmp_pub_dir, state):
        """The same commands and the same files as `initial`, on a guest that keeps nothing of what it was."""
        for d in _faults(lab, data):
            ns = _scheme(lab, d)
            first, again = _state_ops(ns, 'initial'), _state_ops(ns, state)
            assert _machines(again) == RESTARTS[state]
            for machine in RESTARTS[state] - {'hq'}:
                commands = _cmds(again, machine)
                assert commands.pop(0) == f'{uml.TOOL_PATH} reset'
                assert commands == _cmds(first, machine) and _files(again, machine) == _files(first, machine), machine

    @pytest.mark.parametrize('state, members', [('restart_ws3', ['WS3']), ('restart_fs4', ['FS4']),
                                                ('restart_ws6', ['WS6A', 'WS6B'])])
    def test_the_domain_forgets_the_members_of_the_part(self, ns, state, members):
        """hq is never started again: three parts share its domain."""
        ops = _state_ops(ns, state)
        commands = _cmds(ops, 'hq')
        assert commands[:len(members)] == [f'samba-tool computer delete {name} >/dev/null 2>&1; true' for name in members]
        assert not any(uml.TOOL_PATH in c or 'provision' in c for c in commands)
        assert state == 'restart_ws6' or len(commands) == 1
        assert ('hq', 1) in ops

    def test_the_accounts_of_the_tickets_are_made_again(self, lab, data, tmp_pub_dir):
        """Those of part 6, deleted then made as `initial` made them, with the same faults; nobody else is touched."""
        for d in _faults(lab, data):
            ns = _scheme(lab, d)
            first, again = _state_ops(ns, 'initial'), _state_ops(ns, 'restart_ws6')
            before, now = _given(first, 'hq'), _given(again, 'hq')
            mine = [d.kiosk_user, d.kiosk_other, d.blocked_user, d.former_user]
            assert sorted(user['name'] for user in now['users']) == sorted(mine) and set(now['groups']) == {d.kiosk_group}
            assert all(user in before['users'] for user in now['users'])
            assert now['groups'][d.kiosk_group] == before['groups'][d.kiosk_group] and not now.get('units')
            commands = _cmds(again, 'hq')
            deleted = [re.match(r'samba-tool (user|group) delete (\S+) ', c) for c in commands]
            assert {(m[1], m[2]) for m in deleted if m} == {('user', name) for name in mine} | {('group', d.kiosk_group)}
            filled = next(i for i, c in enumerate(commands) if samba_ad.PROBE_PATH in c)
            assert max(i for i, m in enumerate(deleted) if m) < filled
            others = [d.ws_user, d.ws_other, d.writer, d.reader, d.outsider, d.ws_group, d.writers, d.readers]
            assert not any(_word(name, c) for name in others for c in commands)
            assert again[('hq', 3)] == first[('hq', 3)]
            # the restart deletes WS6B whatever the fault is
            assert _marks_present(lab, d, again) - {'deleted'} == _marks_present(lab, d, first) - {'deleted'}

    def test_initial_leaves_each_part_to_do(self, lab, data, ns):
        """What is given never solves a part: the machine of a part starts without its configuration."""
        ops = _state_ops(ns, 'initial')
        for machine in ('dc1', 'dc5b', 'fs4', 'ws3'):
            assert not {samba_ad.SMB_CONF, samba_ad.KRB5_CONF, samba_ad.SSSD_CONF} & set(_files(ops, machine)), machine
            commands = ' ; '.join(c for c in _cmds(ops, machine) if 'systemd-networkd-wait-online' not in c)
            for word in ('provision', ' join ', 'systemctl enable', 'realm ', 'mkhomedir'):
                assert word not in commands, (machine, word)
            assert '127.0.1.1 ' + machine in _files(ops, machine)['/etc/hosts']
        for machine in ('dc5b', 'fs4', 'ws3'):
            assert 'nameserver' not in _files(ops, machine)['/etc/resolv.conf']
        assert set(_given(ops, 'dc2')['users'][0].values()) >= {data.web_user} and len(_given(ops, 'dc2')['users']) == 1
        assert not _given(ops, 'dc2').get('groups') and not _given(ops, 'dc2').get('units')
        assert 'gssapi' not in ' '.join(_cmds(ops, 'web7')) and lab.GSSAPI_CONF not in _files(ops, 'web7')
        joined = ' ; '.join(_cmds(ops, 'dc2'))
        assert 'passwordsettings' not in joined and 'spn add' not in joined and 'svc-' not in joined

    def test_the_given_controllers(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        for machine, key in (('dc2', 'lab'), ('hq', 'hq'), ('dc5a', 'pair')):
            of, commands = lab.domain(data, key), _cmds(ops, machine)
            provision = [i for i, c in enumerate(commands) if c.startswith('samba-tool domain provision')]
            assert len(provision) == 1 and f'--realm={of.realm} ' in commands[provision[0]]
            assert f'--domain={of.netbios} ' in commands[provision[0]] and f'--adminpass={of.password} ' in commands[provision[0]]
            assert commands.index('rm -f /etc/samba/smb.conf') < provision[0] < commands.index(samba_ad.one_worker_cmd())
            # its own resolver before its first start, and nothing after it before it answers
            assert _files(ops, machine)['/etc/resolv.conf'] == f'search {of.name}\nnameserver {lab.ip(data, machine)}\n'
            order = [done([op]) for op in ops[(machine, 1)]]
            resolver = next(i for i, (_, files) in enumerate(order) if '/etc/resolv.conf' in files)
            start = next(i for i, (ran, _) in enumerate(order) if any('systemctl restart samba-ad-dc' in c for c in ran))
            assert resolver < start and order[start + 1][0] == [samba_ad.dc_ready_cmd(of.password)]

    def test_what_the_company_knows(self, lab, data, tmp_pub_dir):
        for d in _faults(lab, data):
            given = _given(_state_ops(_scheme(lab, d), 'initial'), 'hq')
            assert set(given['groups']) == {d.ws_group, d.writers, d.readers, d.kiosk_group}
            assert (d.blocked_user in given['groups'][d.kiosk_group]) is (d.user_fault != 'group')
            assert d.kiosk_user in given['groups'][d.kiosk_group] and d.kiosk_other not in given['groups'][d.kiosk_group]
            assert d.ws_other not in given['groups'][d.ws_group]
            assert not any(d.outsider in members for members in given['groups'].values())
            assert given['units'] == [f'OU={d.ws_unit}', f'OU={d.kiosk_unit}']

    def test_the_resolver_of_the_site(self, lab, data, ns):
        """Each domain asked to its controllers; the names of the two given ones for their addresses (a reverse record
        with another name breaks a join)."""
        conf = _files(_state_ops(ns, 'initial'), 'ns')['/etc/unbound/unbound.conf']
        for key, controllers in (('new', ['dc1']), ('lab', ['dc2']), ('hq', ['hq']), ('pair', ['dc5a', 'dc5b'])):
            block = conf.split(f'    name: "{lab.domain(data, key).name}."\n')[1].split('forward-zone:')[0]
            assert re.findall(r'forward-addr: (\S+)', block) == [lab.ip(data, name) for name in controllers]
        assert re.findall(r'local-data-ptr: "(\S+) \d+ (\S+)"', conf) == [
            (lab.ip(data, 'hq'), lab.domain(data, 'hq').host('hq')), (lab.ip(data, 'dc5a'), lab.domain(data, 'pair').host('dc5a'))]
        assert f'"{data.forwarded_name}. 300 IN A {data.forwarded_address}"' in conf

    def test_the_grader(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'probe')
        for name in ('new', 'accounts', 'policy', 'company', 'second', 'replication', 'service'):
            assert samba_ad.spec_path(name) in files, name
        assert 'nameserver' not in files['/etc/resolv.conf']                # every server is named
        assert f'{data.ips.fs4.ip} {lab.domain(data, "hq").host("fs4")}\n' in files['/etc/hosts']
        for machine in _machines(ops) - {'probe', 'hq', 'dc2', 'dc5a'}:
            assert not any('sre-ad' in path for path in _files(ops, machine)), machine
        for machine in ('hq', 'dc2', 'dc5a'):                               # used once there, then removed
            assert _cmds(ops, machine) and any('rm -rf' in c and '/etc/sre-ad' in c for c in _cmds(ops, machine))

    def test_no_password_of_a_controller_on_a_student_machine(self, lab, data, ns):
        """The texts give them; nothing on a machine does, nor the private key but on dc2."""
        ops = _state_ops(ns, 'initial')
        for machine in ('dc1', 'ws3', 'fs4', 'dc5b', 'ws6a', 'ws6b', 'web7', 'admin'):
            text = ''.join(_files(ops, machine).values())
            assert not any(lab.domain(data, key).password in text for key in data.domains), machine
            assert 'PRIVATE KEY' not in text, machine
        assert _files(ops, 'dc2')['/root/.ssh/id_ed25519'] == data.copy_key
        assert _files(ops, 'web7')['/root/.ssh/authorized_keys'].strip() == data.copy_key_pub.strip()

    def test_one_fault_of_each_family_and_only_that_one(self, lab, data, tmp_pub_dir):
        for d in _faults(lab, data):
            present = _marks_present(lab, d, _state_ops(_scheme(lab, d), 'initial'))
            machine = 'machine disabled' if d.machine_fault == 'disabled' else d.machine_fault
            assert present == {d.name_fault, machine, d.user_fault} - {'group'}

    def test_the_account_closed_on_purpose(self, lab, data, tmp_pub_dir):
        for d in _faults(lab, data):
            commands = _cmds(_state_ops(_scheme(lab, d), 'initial'), 'hq')
            assert any(f'user disable {d.former_user} ' in c for c in commands)
        for state in ('solve_part6', 'final'):
            for commands in (_cmds(_state_ops(_scheme(lab, data), state), m) for m in ('hq', 'ws6a', 'ws6b')):
                assert not any(_word(data.former_user, c) for c in commands)

    def test_the_repair_is_the_same_whatever_the_fault(self, lab, data, tmp_pub_dir):
        """solve_part6 puts the three tickets back as they should be: it reads no fault."""
        seen = []
        for d in _faults(lab, data):
            ops = _state_ops(_scheme(lab, d), 'solve_part6')
            seen.append({machine: (_cmds(ops, machine), _files(ops, machine)) for machine in _machines(ops)})
            assert not _marks_present(lab, d, ops) - {'deleted'}
        assert all(one == seen[0] for one in seen)
        commands = seen[0]['hq'][0]
        for repair in lab.user_repair(data).values():
            assert any(repair in c for c in commands), repair
        assert '--noexpiry' not in ' '.join(commands)                       # it would also keep the password for ever

    def test_the_two_members_join_before_their_faults(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        for machine in ('ws6a', 'ws6b'):
            join, permit = map(plain, ops[(machine, 2)])
            assert join == lab.realm_join_with_password(data, data.kiosk_unit) and permit == lab.realm_permit(data, data.kiosk_group)
            assert list(map(plain, ops[(machine, 4)])) == [samba_ad.sssd_restart_cmd()]
        assert max(step for _, step in ops) == 4

    def test_the_solutions_written_are_what_the_states_do(self, lab, data, ns):
        """The commands and the files of the solution texts are those of the solve states."""
        def all_in(state, machine, text, but=()):
            ops = _state_ops(ns, state)
            for path, content in _files(ops, machine).items():
                assert content in text, (state, path)
            return ' ; '.join(_cmds(ops, machine))

        done = all_in('solve_part1', 'dc1', lab.dc1_solution_before(data))
        assert lab.dc1_provision(data) in done and all(c in done for c in lab.dc1_dns_commands(data))
        done = all_in('solve_part3', 'ws3', lab.ws3_solution(data))
        assert lab.realm_join(data, data.ws_unit) in done and lab.realm_permit(data, data.ws_group) in done
        assert lab.SHORT_NAMES in done
        done = all_in('solve_part4', 'fs4', lab.fs4_solution(data))
        assert all(c in done for c in lab.fs4_directory_commands(data))
        done = all_in('solve_part5', 'dc5b', lab.dc5b_solution_before(data))
        assert lab.dc5b_join(data) in done and lab.dc5b_roles(data) in done
        assert all(c in done for c in lab.dc5b_sysvol_commands(data))
        done = all_in('solve_bonus', 'web7', lab.web7_solution(data))
        assert all(c in done for c in lab.WEB7_RIGHTS + lab.WEB7_ENABLE)
        done = ' ; '.join(_cmds(_state_ops(ns, 'solve_part2'), 'dc2'))
        assert all(c in done for c in lab.dc2_account_commands(data) + lab.dc2_policy_commands(data))


# ---------------------------------------------------------------------------
# what a student writes, read back by the readers of the grader
# ---------------------------------------------------------------------------


class TestSolutionsReadBack:
    def test_the_share(self, lab, data):
        conf, hq = samba.parse_smb_conf(lab.fs4_conf(data)), lab.domain(data, 'hq')
        share = conf[data.share]
        assert share['path'] == lab.share_dir(data) and samba.smb_bool(share['read only'])
        assert share['valid users'] == f'@"{hq.netbios}\\{data.writers}" @"{hq.netbios}\\{data.readers}"'
        assert share['write list'] == f'@"{hq.netbios}\\{data.writers}"' and data.readers not in share['write list']
        assert (share['create mask'], share['directory mask']) == ('0660', '2770')
        assert conf['global'][f'idmap config {hq.netbios} : range'.lower()] == f'{data.id_low}-{data.id_high}'

    def test_the_records_of_the_new_controller(self, lab, data):
        zone, pointer = lab.dc1_dns_commands(data)
        host = str(data.ips.dc1.ip).split('.')
        assert f" {'.'.join(reversed(host[:3]))}.in-addr.arpa " in zone and f' {host[3]} PTR dc1.' in pointer

    def test_the_keytab_is_exported_after_the_types_of_keys(self, lab, data):
        commands = lab.dc2_keytab_commands(data)
        kinds = [next(i for i, c in enumerate(commands) if word in c) for word in
                 ('user add', 'spn add', 'enctypes set', 'exportkeytab', 'scp ')]
        assert kinds == sorted(kinds) and '--random-password' in commands[0]
        assert f'keytab:{lab.HTTP_KEYTAB}\n' in lab.gssapi_conf(data)

    def test_the_policies(self, lab, data):
        domain, create, apply = lab.dc2_policy_commands(data)
        assert domain.split()[4:] == [
            f'--min-pwd-length={data.min_length}', f'--account-lockout-threshold={data.lock_threshold}',
            f'--account-lockout-duration={data.lock_minutes}', f'--reset-account-lockout-after={data.lock_minutes}']
        assert f'create {data.group_policy} 10 --min-pwd-length={data.group_length}' in create
        assert apply.endswith(f'apply {data.group_policy} {data.inner_group}')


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
        first, second = _scheme(lab, data).informations, _scheme(lab, other).informations
        assert _en(first) == _en(second) and len(_en(first)) > 20000
        text = _en(first)
        for value in [str(data.ips.dc1.ip), data.forwarded_name, data.group_policy, data.script_name] + [
                lab.domain(data, key).name for key in data.domains] + list(data.passwords.values()):
            assert not _word(value, text), value

    def test_the_sections_of_the_course(self, lab, data, tmp_pub_dir):
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        tags = ('overview', 'dns', 'kerberos', 'provision', 'accounts', 'policies', 'sssd', 'winbind', 'second-dc',
                'web', 'troubleshooting')
        assert sorted(numbering.targets('en')) == sorted(tags)
        assert '@@' not in markdown_to_html(_en(text))

    def test_the_questions(self, questions):
        assert [q.question_hash for q in questions] == QUESTION_HASHES
        assert [_en(q.title).split('.')[0] for q in questions[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert [_en(q.title).startswith('VII. Bonus: ') for q in questions] == [False] * 7 + [True]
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

    def test_no_english_is_left_in_the_french_of_a_question(self, questions):
        """The French of each question as an instructor reads it (the task, the three hints, the solution):
        another text than the English one, and outside its code no line that reads as English."""
        for q in questions:
            assert _fr(q.title) != _en(q.title), _en(q.title)
            assert _fr(q.description) != _en(q.description), _en(q.title)
            assert _english_left(_fr(q.title)) == [] and _english_left(_fr(q.description)) == [], _en(q.title)
        french = [_fr(q.title) for q in questions]
        assert [title.split('.')[0] for title in french[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert french[7] == 'VII. Bonus : une page sans mot de passe'
        assert _english_left(_en(questions[1].description)) != []         # the check does see English

    def test_the_french_course(self, lab, data, tmp_pub_dir):
        """The course in French: the same sections in the same order, and no English left outside its code."""
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert list(numbering.targets('fr')) == list(numbering.targets('en'))
        french = _fr(text)
        assert french != _en(text) and len(french) > 20000
        assert _english_left(french) == []
        assert '@@' not in markdown_to_html(french)

    def test_a_student_is_shown_the_levels_taken_only(self, questions):
        for q in questions[1:]:
            text = _en(q.description)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1)) and not has_solution(shown)
                assert [f'**Hint {n}.**' in shown for n in (1, 2, 3)] == [n <= taken for n in (1, 2, 3)]

    def test_every_question_has_its_solution(self, questions):
        for q in questions:
            assert has_solution(_en(q.description)), _en(q.title)

    def test_the_project_of_a_student_holds_no_solution(self, lab, data, tmp_pub_dir):
        """Without the instructor mode the solutions are not in the texts at all; the hints are, for the reader to
        filter by the levels taken."""
        for q in _simulate(lab, data, _nothing).get_questions_ordered():
            text = _en(q.description)
            assert not has_solution(text) and '**Solution.**' not in text, _en(q.title)
            assert hint_levels(text) == ([] if q.question_hash == QUESTION_HASHES[0] else [1, 2, 3])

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

    def test_the_session_question_names_every_machine_and_domain(self, lab, data, questions):
        text = strip_instructor(_en(questions[0].description))
        for name in lab.HOSTS:
            if name != 'probe':
                assert f'`{name}`' in text and str(getattr(data.ips, name).ip) in text, name
        assert '`probe`' not in text and not _word(data.ips.probe.ip, text) and not _word(data.ips.retired.ip, text)
        for key in data.domains:
            assert all(f'`{value}`' in text for value in lab.domain(data, key)), key

    def test_a_task_gives_what_the_student_must_type(self, lab, data, questions):
        """The values of the instance are in the task itself, before any hint."""
        tasks = [strip_instructor(_en(q.description)) for q in questions]
        new, company, pair, d = lab.domain(data, 'new'), lab.domain(data, 'hq'), lab.domain(data, 'pair'), data
        wanted = {
            1: [new.name, new.netbios, new.password, new.host('dc1'), str(d.ips.ns.ip), d.forwarded_name, str(d.nets.lan)],
            2: [d.site_unit, d.department_unit, d.inner_group, d.outer_group, d.group_policy, str(d.min_length),
                str(d.lock_threshold), str(d.lock_minutes), str(d.group_length)]
               + [v for login, given, name in d.staff for v in (login, given, name, d.passwords[login],
                                                                lab.mail_address(d, login))],
            3: [company.name, str(d.ips.hq.ip), d.ws_unit, d.ws_group, d.ws_user, d.passwords[d.ws_user], d.ws_other,
                d.passwords[d.ws_other]],
            4: [company.name, company.netbios, str(d.id_low), str(d.id_high), lab.share_dir(d), d.share, d.writers,
                d.readers, d.passwords[d.writer], d.passwords[d.reader], d.passwords[d.outsider]],
            5: [pair.name, pair.password, pair.host('dc5b'), str(d.ips.ns.ip), d.pair_user, d.passwords[d.pair_user],
                d.script_name],
            6: [company.name, d.kiosk_group, d.kiosk_unit, d.kiosk_user, d.passwords[d.kiosk_user], d.kiosk_other,
                d.passwords[d.kiosk_other], d.blocked_user, d.passwords[d.blocked_user], d.former_user],
            7: [lab.web_url(d), lab.service_principal(d), lab.service_account(d), lab.HTTP_KEYTAB, d.web_user,
                d.passwords[d.web_user]],
        }
        for rank, values in wanted.items():
            for value in values:
                assert value in tasks[rank], (rank, value)
        everything = ''.join(tasks)
        for secret in (d.script_token, d.web_token, d.forwarded_address, str(d.ips.retired.ip), d.retired_domain):
            assert not _word(secret, everything), secret               # found or measured, never told
        assert lab.domain(d, 'hq').host(d.retired_controller) not in everything

    def test_part_6_tells_symptoms_and_the_last_hint_the_cause(self, lab, data, tmp_pub_dir):
        """Up to the second hint the text is the same whatever was drawn: only the third names the fault."""
        _instructor_mode()
        before, after, solutions = set(), set(), set()
        for d in _faults(lab, data):
            text = _en(_simulate(lab, d, _nothing).get_questions_ordered()[6].description)
            before.add(keep_fragments(text, instructor=False, hints=2))
            after.add(keep_fragments(text, instructor=False, hints=3))
            solutions.add(keep_fragments(text, instructor=True, hints=0))
            for part in (lab.name_fault_text(d), lab.machine_fault_text(d), lab.user_fault_text(d)):
                assert _en(part).strip() not in keep_fragments(text, instructor=False, hints=2)
                assert _en(part).strip() in keep_fragments(text, instructor=False, hints=3)
                assert _en(part).strip() in keep_fragments(text, instructor=True, hints=0)
        assert (len(before), len(after), len(solutions)) == (1, 4, 4)

    @pytest.mark.parametrize('field, text_of, needles', [
        ('name_fault', 'name_fault_text', {
            'resolver': ("sed -i 's/^nameserver .*/nameserver {hq}/' /etc/resolv.conf", 'systemctl restart sssd'),
            'hosts': ("sed '/^{retired} /d' /etc/hosts > /tmp/hosts", 'cat /tmp/hosts > /etc/hosts'),
            'ad_server': ("sed -i '/^ad_server/d' /etc/sssd/sssd.conf", 'systemctl restart sssd'),
            'discovery': ("sed -i '/^dns_discovery_domain/d' /etc/sssd/sssd.conf", 'systemctl restart sssd')}),
        ('machine_fault', 'machine_fault_text', {
            'password': ('realm leave\n{join}\n{permit}\n', 'Preauthentication failed'),
            'disabled': ("samba-tool user enable 'WS6B$' -H ldap://", 'systemctl restart sssd'),
            'deleted': ('realm leave\n{join}\n{permit}\n', 'not found in Kerberos database'),
            'keytab': ('realm leave\n{join}\n{permit}\n', '/etc/krb5.keytab')}),
        ('user_fault', 'user_fault_text', {
            'disabled': ('samba-tool user enable {user} -H ldap://',),
            'expired': ('samba-tool user setexpiry {user} --days=365 -H ldap://',),
            'must_change': ('samba-tool user setpassword {user} --newpassword={password} -H ldap://', 'pwdLastSet'),
            'group': ('samba-tool group addmembers {group} {user} -H ldap://',)})])
    def test_the_repair_of_each_fault(self, lab, data, field, text_of, needles):
        assert set(needles) == set(getattr(lab, field.upper() + 'S'))
        values = dict(hq=data.ips.hq.ip, retired=data.ips.retired.ip, join=lab.realm_join(data, data.kiosk_unit),
                      permit=lab.realm_permit(data, data.kiosk_group), user=data.blocked_user, group=data.kiosk_group,
                      password=data.passwords[data.blocked_user])
        for fault, wanted in needles.items():
            for read in (_en, _fr):
                text = read(getattr(lab, text_of)(_with(data, **{field: fault})))
                assert text.count('```') == 2, fault                 # one block of commands to run as written
                for needle in wanted:
                    assert needle.format(**values) in text, (fault, needle)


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
        assert len(commands) == 48 and {step for _, step, _ in commands} == {1, 2, 3}
        assert not [c for _, _, c in commands if '\n' in c]              # cut at its newlines otherwise
        assert {machine for machine, _, _ in commands} == {'dc1', 'ws3', 'fs4', 'dc5b', 'ws6a', 'ws6b', 'web7', 'probe'}
        # the last step only removes what the evaluation wrote in the share
        assert [(machine, ' rm -rf ' in c) for machine, step, c in commands if step == 3] == [('fs4', True)]

    def test_no_administrator_password_on_a_machine_of_the_students(self, lab, data, tmp_pub_dir):
        """Only the one of the domain made on dc1, asked there; the probe holds the others."""
        tests = _simulate(lab, data, _nothing).get_tests()
        for (machine, _), cmds in tests.items():
            for command, _ in cmds:
                for key in data.domains:
                    if lab.domain(data, key).password in command:
                        assert (machine, key) in (('dc1', 'new'), ('probe', 'new')), command

    def test_the_tests_depend_on_the_data_only(self, lab, data, tmp_pub_dir):
        def commands(d):
            return {(m, s): set(c) for (m, s), c in _simulate(lab, d, _nothing).get_tests().items()}

        assert commands(data) == commands(copy.deepcopy(data))
        other = lab.Data.generate()
        other.compute_post_generate()
        assert commands(other) != commands(data)

    def test_the_fault_drawn_changes_no_test(self, lab, data, tmp_pub_dir):
        """The names of the tests are in the archives: none tells the fault."""
        seen = [{(m, s): set(c) for (m, s), c in _simulate(lab, d, _nothing).get_tests().items()}
                for d in _faults(lab, data)]
        assert all(one == seen[0] for one in seen)

    def test_garbage_everywhere_gives_nothing(self, lab, data, tmp_pub_dir):
        for output in (('Traceback (most recent call last):\n', 1), ('{}', 0), ('[]', 0), ('0', 0),
                       ('@@SRE-SMB-EXIT@@ 0\n===RC 1\n===HTTP 200\n', 0), ('{"connected": true}', 0)):
            assert _totals(_simulate(lab, data, lambda m, c, s: output)) == (0, 0), output


# ---------------------------------------------------------------------------
# replay of real evaluations
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    """The outputs the grader read on a test host (tests/mock_data/samba_ad/<kind>.json, taken from the evaluation
    archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}},
    "total"})."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"        # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))

    def output(machine, command, step):
        out, code = captured['outputs'][f"{machine} {step}"][command]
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


def _document(change):
    """A change of the JSON document of the probe."""
    def changed(out):
        document = json.loads(out)
        change(document)
        return json.dumps(document)
    return changed


class TestOneThingChanged:
    """One output of the evaluation of `final` changed: what is lost, and nothing else."""

    @pytest.fixture(autouse=True)
    def _project(self, lab, tmp_pub_dir):
        self.lab = lab
        self.data, self.output, _ = _replay(lab, 'final')

    def lost(self, machine, needle, change, count=1):
        met = set()

        def outputs(m, command, step):
            out, code = self.output(m, command, step)
            if m == machine and needle in plain(command):
                met.add(command)
                changed = change(out)
                assert changed != out, f'nothing changed in {out!r}'
                out = changed
            return out, code

        lost = _lost(_simulate(self.lab, self.data, outputs))
        assert len(met) == count, met
        return lost

    def directory(self, name, change):
        return self.lost('probe', samba_ad.probe_cmd('directory', name), _document(change))

    @staticmethod
    def put(label, attribute, value):
        """Another value for an attribute of an object."""
        def change(document):
            document['objects'][label][0][attribute] = value
        return change

    # ---- part 1 ----

    def test_another_netbios_name(self):
        assert self.directory('new', lambda f: f.update(netbios='AD')) == {'p1_domain'}

    def test_a_domain_named_otherwise(self):
        assert self.directory('new', lambda f: f['root'].update(defaultNamingContext='DC=other,DC=test')) == {'p1_domain'}

    def test_a_controller_with_another_name(self):
        assert self.directory('new', lambda f: f['root'].update(dnsHostName='debian.other.test')) == {'p1_domain'}

    def test_a_password_that_is_not_the_one_asked(self):
        assert self.directory('new', lambda f: f.update(connected=False)) == {'p1_domain'}

    @pytest.mark.parametrize('record', ['_ldap._tcp.', '_kerberos._udp.', 'dc1.'])
    def test_a_record_less(self, record):
        """Also when `dc1` gives a wrong address (the one of an installer)."""
        name = record + self.lab.domain(self.data, 'new').name
        assert self.lost('probe', f' {name} ', lambda out: out.replace('ANSWER SECTION', 'ADDITIONAL SECTION')) == {'p1_records'}

    def test_two_addresses_for_the_controller(self):
        name = f"dc1.{self.lab.domain(self.data, 'new').name}"
        assert self.lost('probe', f' {name} A', lambda out: re.sub(
            r'(\n\S+\s+\d+\s+IN\s+A\s+)(\S+)', r'\1\2\g<1>127.0.1.1', out, count=1)) == {'p1_records'}

    def test_no_forwarder(self):
        assert self.lost('probe', self.data.forwarded_name,
                         lambda out: out.replace(self.data.forwarded_address, '198.51.100.1')) == {'p1_forwarder'}

    def test_a_reverse_record_without_the_domain(self):
        new = self.lab.domain(self.data, 'new')
        assert self.lost('probe', f' -x {self.data.ips.dc1.ip}', lambda out: out.replace(f'\tdc1.{new.name}.', '\tdc1.')) == {'p1_reverse'}

    def test_a_controller_that_is_not_its_own_client(self):
        assert self.lost('dc1', 'kinit Administrator', lambda out: out.replace('===RC 0', '===RC 1')) == {'p1_own_client'}

    @pytest.mark.parametrize('machine, unit, lost', [('dc1', 'samba-ad-dc', 'p1_service'), ('dc5b', 'samba-ad-dc', 'p5_service'),
                                                     ('fs4', 'smbd', 'p4_services'), ('fs4', 'winbind', 'p4_services')])
    @pytest.mark.parametrize('state', ['active disabled', 'inactive enabled'])
    def test_a_service_that_does_not_come_back_or_does_not_run(self, machine, unit, lost, state):
        assert self.lost(machine, 'systemctl is-active',
                         lambda out: out.replace(f'UNIT {unit} active enabled', f'UNIT {unit} {state}')) == {lost}

    # ---- part 2 ----

    def test_a_unit_at_the_top_of_the_domain(self):
        base = self.lab.domain(self.data, 'lab').base

        def change(facts):
            unit = facts['objects']['department'][0]
            unit['dn'] = f'OU={self.data.department_unit},{base}'
        assert self.directory('accounts', change) == {'p2_units'}

    def test_an_account_left_in_the_container_of_the_users(self):
        assert self.directory('accounts', self.put('user2', 'dn', 'CN=x,CN=Users,DC=a')) == {'p2_accounts'}

    @pytest.mark.parametrize('user', ['user0', 'user1', 'user2'])
    @pytest.mark.parametrize('attribute, value', [('givenName', ['Zoe']), ('sn', []), ('mail', ['zoe@example.org']),
                                                  ('userAccountControl', ['514'])])
    def test_an_account_with_another_attribute(self, user, attribute, value):
        assert self.directory('accounts', self.put(user, attribute, value)) == {'p2_accounts'}

    @pytest.mark.parametrize('label', ['user0', 'user1', 'user2', 'inner'])
    def test_a_member_less(self, label):
        assert self.directory('accounts', self.put(label, 'memberOf', [])) == {'p2_groups'}

    def test_the_third_account_in_both_groups(self):
        def change(facts):
            facts['objects']['user2'][0]['memberOf'].append(facts['objects']['inner'][0]['dn'])
        assert self.directory('accounts', change) == {'p2_groups'}

    def test_a_forgotten_password(self):
        user = self.data.staff[2][0]
        assert self.lost('probe', f'kinit {user}@', lambda out: out.replace('===RC 0', '===RC 1')) == {'p2_passwords'}

    def policy(self, **values):
        return self.lost('probe', samba_ad.probe_cmd('policy', 'policy'), _document(lambda facts: facts.update(values)))

    def test_a_policy_one_character_too_short_or_too_long(self):
        least, longer = str(self.data.min_length - 1), str(self.data.min_length)
        assert self.policy(lengths={least: 'accepted', longer: 'accepted'}) == {'p2_length'}
        assert self.policy(lengths={least: 'short', longer: 'short'}) == {'p2_length'}

    def test_an_account_that_is_not_locked_in_time(self):
        assert self.policy(locked_after=None) == self.policy(locked_after=self.data.lock_threshold + 1) == {'p2_lockout'}

    @pytest.mark.parametrize('name', ['lockoutDuration', 'lockOutObservationWindow'])
    def test_one_of_the_two_durations_left_at_its_default(self, name):
        assert self.directory('accounts', lambda f: f['policy'].update({name: -18000000000})) == {'p2_lockout'}

    def test_a_policy_made_and_not_applied(self):
        length = self.data.group_length
        assert self.policy(group_policy='', group_lengths={str(length - 1): 'accepted', str(length): 'accepted'}) == {'p2_group_policy'}

    def test_the_length_of_the_group_given_to_everybody(self):
        """A minimum of the domain, without any policy of the group."""
        length, least = self.data.group_length, self.data.min_length
        assert self.policy(group_policy='', lengths={str(least - 1): 'short', str(least): 'short'},
                           group_lengths={str(length - 1): 'short', str(length): 'accepted'}) == {'p2_length', 'p2_group_policy'}

    # ---- part 3 ----

    def test_a_resolver_that_does_not_know_the_domain(self):
        assert self.lost('ws3', 'dig ', lambda out: out.replace('ANSWER SECTION', 'AUTHORITY SECTION')) == {'p3_dns'}

    def test_a_machine_account_in_the_default_container(self):
        assert self.directory('company', self.put('ws3', 'dn', 'CN=WS3,CN=Computers,DC=a')) == {'p3_machine_account'}

    def test_a_join_that_no_longer_holds(self):
        assert self.lost('ws3', 'adcli testjoin', lambda out: "adcli: couldn't connect\n") == {'p3_machine_account'}

    def test_long_names(self):
        name = self.lab.domain(self.data, 'hq').name
        user = self.data.ws_user
        assert self.lost('ws3', f'id {user} ', lambda out: out.replace(f'({user})', f'({user}@{name})')) == {'p3_short_names'}
        assert self.lost('ws3', f' {user} ', lambda out: out.replace(f'"login": "{user}"', f'"login": "{user}@{name}"')
                         .replace(f'({user})', f'({user}@{name})'), count=2) == {'p3_short_names', 'p3_login'}

    def login(self, machine, user, **values):
        return self.lost(machine, f'su {user} ', _document(lambda facts: facts.update(values)))

    def test_a_session_without_a_home(self):
        assert self.login('ws3', self.data.ws_user, home_exists=False) == {'p3_home'}
        assert self.login('ws3', self.data.ws_user, home='/') == {'p3_home'}

    def test_a_session_without_a_ticket(self):
        assert self.login('ws3', self.data.ws_user, tgt=False) == {'p3_login'}

    def test_everybody_gets_in(self):
        assert self.login('ws3', self.data.ws_other, ok=True) == {'p3_access'}

    def test_a_refusal_alone_gives_nothing(self):
        """Nobody gets in: the refusal of the other account proves nothing."""
        assert self.login('ws3', self.data.ws_user, ok=False) == {'p3_login', 'p3_home', 'p3_access'}
        assert self.login('ws6a', self.lab.kiosk_login(self.data, self.data.kiosk_user), ok=False) == {
            'p6_name_repaired', 'p6_name_protected'}

    def test_a_probe_that_was_not_asked_a_password(self):
        assert self.login('ws3', self.data.ws_other, prompted=False) == {'p3_access'}

    # ---- part 4 ----

    def session(self, user, change):
        return self.lost('probe', f'kinit {user}@{self.lab.domain(self.data, "hq").realm} ', change)

    def test_numbers_of_another_range(self):
        hq = self.lab.domain(self.data, 'hq')
        assert self.lost('fs4', f"id '{hq.account(self.data.reader)}'",
                         lambda out: re.sub(r'uid=\d+', 'uid=3000005', out)) == {'p4_numbers'}

    def test_a_reader_who_writes(self):
        name = self.lab.check_name(self.data, 'p4-reader', '.txt')
        assert self.session(self.data.reader, lambda out: re.sub(
            r'NT_STATUS_ACCESS_DENIED opening remote file \S+',
            f'putting file {self.lab.UPLOAD_TMP} as \\\\{name} (16.6 kb/s) (average 16.6 kb/s)', out)) == {'p4_reader'}

    def test_a_reader_who_reads_another_text(self):
        text = self.lab.nonce(self.data, 'p4-writer')
        assert self.session(self.data.reader, lambda out: out.replace(text, 'something else')) == {'p4_reader'}

    def test_an_outsider_who_gets_in(self):
        assert self.session(self.data.outsider, lambda out: '  .   D  0  Sat Dec 26 18:00:00 2026\n@@SRE-SMB-EXIT@@ 0\n') == {'p4_outsider'}

    def test_nobody_gets_in(self):
        denied = 'tree connect failed: NT_STATUS_ACCESS_DENIED\n@@SRE-SMB-EXIT@@ 1\n'
        assert self.session(self.data.writer, lambda out: denied) == {'p4_writer', 'p4_outsider'}

    def test_a_file_of_the_group_of_everybody(self):
        assert self.lost('fs4', 'stat -c', lambda out: out.replace(f' {self.data.writers} ', ' domain users ')) == {'p4_ownership'}

    def test_a_server_that_left_the_domain(self):
        assert self.lost('fs4', 'net ads testjoin', lambda out: 'Join to domain is not valid: NT code 0xfffffff6\n') == {'p4_machine_account'}
        assert self.directory('company', lambda f: f['objects'].update(fs4=[])) == {'p4_machine_account'}

    # ---- part 5 ----

    def test_a_member_in_place_of_a_controller(self):
        assert self.directory('second', self.put('dc5b', 'userAccountControl', ['4096'])) == {'p5_controller'}
        assert self.directory('second', self.put('dc5b', 'dn', 'CN=DC5B,CN=Computers,DC=a')) == {'p5_controller'}

    def replication(self, way):
        return self.lost('probe', samba_ad.probe_cmd('replication', 'replication'), _document(lambda f: f[way].update(read=False)))

    def test_a_replication_in_one_direction(self):
        assert self.replication('first_to_second') == {'p5_replication_in'}
        assert self.replication('second_to_first') == {'p5_replication_out'}

    def test_a_controller_without_the_zone(self):
        name = self.lab.domain(self.data, 'pair').name
        for query in (f'_kerberos._udp.{name} ', f' dc5b.{name} A'):
            assert self.lost('probe', query, lambda out: out.replace('ANSWER SECTION', 'AUTHORITY SECTION')) == {'p5_tickets_and_dns'}

    def test_a_controller_with_a_second_address(self):
        name = f"dc5b.{self.lab.domain(self.data, 'pair').name}"
        assert self.lost('probe', f' {name} A', lambda out: re.sub(
            r'(\n\S+\s+\d+\s+IN\s+A\s+)(\S+)', r'\1\2\g<1>127.0.1.1', out, count=1)) == {'p5_tickets_and_dns'}

    def test_a_controller_that_gives_no_ticket(self):
        assert self.lost('probe', f'kinit {self.data.pair_user}@', lambda out: out.replace('===RC 0', '===RC 1')) == {'p5_tickets_and_dns'}

    def test_an_empty_netlogon(self):
        assert self.lost('probe', f'get {self.data.script_name} ', lambda out: out.replace(self.data.script_token, 'x')) == {'p5_logon_script'}

    def test_a_sysvol_without_its_rights(self):
        assert self.lost('dc5b', 'sysvolcheck', lambda out: 'SYSVOL 1\n') == {'p5_sysvol'}

    @pytest.mark.parametrize('role', samba_ad.ROLES)
    def test_a_role_left_on_the_first_controller(self, role):
        assert self.directory('second', lambda f: f['roles'].update({role: 'DC5A'})) == {'p5_roles'}

    # ---- part 6 ----

    def test_a_repair_that_opens_the_machine_to_everybody(self):
        other = self.lab.kiosk_login(self.data, self.data.kiosk_other)
        assert self.login('ws6a', other, ok=True) == {'p6_name_protected'}
        assert self.login('ws6b', other, ok=True) == {'p6_machine_protected'}

    def test_a_session_from_the_memory_of_sssd(self):
        """The account of the machine is still broken, the login only works from the cache."""
        assert self.lost('ws6b', 'adcli testjoin', lambda out: 'Preauthentication failed\n') == {
            'p6_machine_repaired', 'p6_machine_protected', 'p6_machine_unit'}

    def test_a_machine_joined_again_without_its_unit(self):
        assert self.directory('company', self.put('ws6b', 'dn', 'CN=WS6B,CN=Computers,DC=a')) == {'p6_machine_unit'}

    def test_an_account_whose_password_never_expires(self):
        assert self.directory('company', self.put('blocked', 'userAccountControl', ['66048'])) == {'p6_user_protected'}

    def test_the_closed_account_opened(self):
        assert self.directory('company', self.put('former', 'userAccountControl', ['512'])) == {'p6_user_protected'}
        assert self.directory('company', lambda f: f['objects'].update(former=[])) == {'p6_user_protected'}

    def test_everybody_in_the_group(self):
        def change(facts):
            facts['objects']['other'][0]['memberOf'] = [facts['objects']['kiosk_group'][0]['dn']]
        assert self.directory('company', change) == {'p6_user_protected'}

    def test_an_account_still_out_of_the_group(self):
        assert self.directory('company', self.put('blocked', 'memberOf', [])) == {'p6_user_repaired', 'p6_user_protected'}

    def test_an_account_still_blocked(self):
        assert self.lost('probe', f'kinit {self.data.blocked_user}@', lambda out: out.replace('===RC 0', '===RC 1')) == {
            'p6_user_repaired', 'p6_user_protected'}

    # ---- bonus ----

    def test_a_page_still_open_to_everybody(self):
        request = kerberos.plain_curl(self.lab.web_url(self.data))
        assert self.lost('probe', request, lambda out: out.replace('401', '200')) == {'bonus_page'}

    def test_a_page_with_a_password(self):
        """AuthType Basic: 401 too, but no ticket is asked."""
        request = kerberos.plain_curl(self.lab.web_url(self.data))
        assert self.lost('probe', request, lambda out: out.replace(': Negotiate', ': Basic realm="x"')) == {'bonus_page'}

    def test_a_ticket_that_is_refused(self):
        assert self.lost('probe', ' --negotiate ', lambda out: out.replace(self.data.web_token, '')) == {'bonus_page'}

    def test_the_principal_on_another_account(self):
        assert self.directory('service', self.put('service', 'sAMAccountName', ['Administrator'])) == {'bonus_account'}
        assert self.directory('service', self.put('service', 'objectClass', ['top', 'user', 'computer'])) == {'bonus_account'}
        assert self.directory('service', lambda f: f['objects']['service'].append(f['objects']['service'][0])) == {'bonus_account'}

    def test_a_key_that_is_not_aes(self):
        assert self.lost('web7', 'klist -ke', lambda out: out.replace('(aes128-cts-hmac-sha1-96)', '(DEPRECATED:arcfour-hmac)')) == {'bonus_keytab'}

    def test_the_keys_of_another_principal(self):
        name = self.lab.service_principal(self.data)
        assert self.lost('web7', 'klist -ke', lambda out: out.replace(name, 'host/web7')) == {'bonus_keytab'}

    def test_a_keytab_everybody_reads(self):
        assert self.lost('web7', 'stat -c %a', lambda out: '644\n') == {'bonus_keytab'}
