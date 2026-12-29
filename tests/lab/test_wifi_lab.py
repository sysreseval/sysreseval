"""The Wi-Fi lab (lab/sre/_DRAFT_misc/wifi.py) without a machine: what each project draws, the files and the scripts of its states,
what a student can read, and the real answers of projects replayed through grade() (tests/mock_data/wifi/): `untouched` and
`final`, recorded with live_review.py --mock-dir of the review skill, changed here and there for the usual mistakes."""
import base64
import datetime
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments, set_instructor_context

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import radius  # noqa: E402
import uml  # noqa: E402
import wifi  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'wifi.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'wifi'

POINTS = {'part1': 16, 'part2': 14, 'part3': 18, 'part4': 18, 'part5': 12, 'part6': 18, 'bonus_roaming': 6}
MAXIMUM = (96, 6)
MACHINES_OF = {'part1': {'ap1', 'laptop1'}, 'part2': {'ap2', 'laptop2'}, 'part3': {'ap3', 'laptop3'}, 'part4': {'ap4', 'laptop4'},
               'part5': {'laptop5'}, 'part6': {'ap6', 'laptop6'}, 'bonus_roaming': {'ap7', 'laptop7'}}
STUDENTS = set().union(*MACHINES_OF.values())
TYPED = {'channel', 'name'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('wifi_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def drawn(lab):
    return [lab.Data.generate() for _ in range(6)]


@pytest.fixture(scope='module')
def data(drawn):
    return drawn[0]


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1), username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops, in order]} registered by the state *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return {(step, machine): op_list for step in sorted(ns._ops) for machine, op_list in ns._ops[step].items()}


def _commands(ops, machine):
    return [str(op) for (_, m), op_list in ops.items() if m == machine for op in op_list if isinstance(op, str)]


def _scripts(ops, machine):
    """The bash scripts these operations run in the guest of *machine*."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', command) for command in _commands(ops, machine)]
    return '\n'.join(base64.b64decode(m[1]).decode() for m in found if m)


def _written(script):
    """{path: content} of the files a script writes with uml.write_file()."""
    return {path.strip("'"): base64.b64decode(content).decode() for content, path in
            re.findall(r'^echo (\S*) \| base64 -d > (\S+)$', script, re.M)}


def _simulate(lab, data, outputs, answers='final'):
    """grade() pass after pass like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(answers) if isinstance(answers, dict) else dict(grade.get_cheat_answers(answers) or {}) if answers else {}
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


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# what a project draws
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()

    def test_the_names_of_the_networks(self, lab, drawn):
        for d in drawn:
            names = [d.ssid1, d.neighbour, d.open_neighbour, d.ssid2, d.ssid3, d.older3, d.ssid4, d.ssid5, d.ssid6, d.visitors6, d.ssid7]
            assert len(set(names)) == 11 and not set(names) & {'cafe', 'campus', 'visitors'}        # those of the course

    def test_the_channels(self, drawn):
        for d in drawn:
            assert all(1 <= channel <= 12 for channel in d.channels.values())                       # 13 is the example of the course
            assert len({d.channels[name] for name in ('ap1', 'wlan18', 'wlan19')}) == 3
            assert abs(d.channels['ap7'] - d.channels['wlan78']) > 4

    def test_the_passphrases(self, lab, drawn):
        """hostapd takes 8 to 63 characters; the old one of part 2 is what must not remain, the reference one is accepted."""
        for d in drawn:
            for word in (d.word1, d.word3, d.older_word3, d.visitors_word6, d.word7, lab.new_word2(d), d.old_word2):
                assert 8 <= len(word) <= 63
            assert lab.strong(lab.new_word2(d)) and not lab.strong(d.old_word2) and d.word3 != d.older_word3
        assert not lab.strong('1' * 20) and not lab.strong('short words') and lab.strong('sixteen letters!')

    def test_the_addresses(self, lab, drawn):
        for d in drawn:
            networks = list(vars(d.nets).values())
            assert len(networks) == len(lab.ADDRESSES) and not any(a.overlaps(b) for i, a in enumerate(networks) for b in networks[:i])
            for net, members in lab.ADDRESSES.items():
                addresses = [d.ip(machine, net) for machine in members]
                assert len(set(addresses)) == len(members)
                assert all(ipaddress.ip_address(a) in getattr(d.nets, net) for a in addresses)

    def test_the_radios(self, lab, drawn):
        """No two radios have the same address, nor that of the second network of an access point."""
        for d in drawn:
            macs = [d.mac(machine, name) for machine, radios in lab.RADIOS.items() for name in radios]
            assert all(re.fullmatch(r'02(:[0-9a-f]{2}){5}', mac) for mac in macs)
            second = [d.mac(machine)[:-1] + '1' for machine in lab.ACCESS_POINTS]
            assert len(set(macs + second)) == len(macs) + len(second)

    def test_the_vlans(self, drawn):
        assert all(len(set(d.vlans.values())) == 3 and not {20, 30} & set(d.vlans.values()) for d in drawn)

    def test_the_certificates(self, lab, data):
        def names(pem):
            return x509.load_pem_x509_certificate(pem.encode()).extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        authority, stranger = (x509.load_pem_x509_certificate(pem.encode()) for pem in (data.authority, data.stranger_authority))
        server, printer, other = (x509.load_pem_x509_certificate(pem.encode()) for pem in (data.server_cert, data.printer_cert, data.stranger_cert))
        assert server.issuer == printer.issuer == authority.subject and other.issuer == stranger.subject != authority.subject
        assert names(data.server_cert) == names(data.stranger_cert) == [data.server] and names(data.printer_cert) != [data.server]


class TestTopology:
    def test_a_kernel_per_radio(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m, spec in specs.items() if 'wifi13' in spec['image']} == set(lab.RADIOS) == set(lab.GUESTS) == set(lab.GIVEN)
        assert set(specs) == {m for members in lab.TOPOLOGY.values() for m in members}

    def test_machines_students_do_not_open(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m, spec in specs.items() if spec.get('allow_connection') is False} == set(specs) - STUDENTS
        assert {m for m, spec in specs.items() if spec.get('hidden')} == {'probe1', 'probe2'}
        assert not hasattr(lab, 'container_engines')            # every engine

    def test_the_interfaces_of_the_guests(self, lab):
        """eth0, eth1... without a gap, four at most; each radio is on an interface of its machine, on an air."""
        for machine, radios in lab.RADIOS.items():
            numbers = {members[machine]: net for net, members in lab.TOPOLOGY.items() if machine in members}
            assert sorted(numbers) == list(range(len(numbers))) and len(numbers) <= 4
            assert all(numbers[int(interface[3:])].startswith('air') for _, interface in radios.values()), machine

    def test_a_part_has_its_own_air(self, lab):
        for part, machines in MACHINES_OF.items():
            airs = {net for net, members in lab.TOPOLOGY.items() if net.startswith('air') and machines & set(members)}
            assert len(airs) == 1
            assert (set(lab.TOPOLOGY[airs.pop()]) & STUDENTS) == machines, part


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_nothing_of_a_solution_is_given(self, lab, data):
        files = {machine: _written(lab.given(data, machine)) for machine in STUDENTS}
        assert lab.HOSTAPD not in files['ap1']
        old, = wifi.parse_hostapd(files['ap2'][lab.HOSTAPD])
        assert (old['wpa'], old['wps_state'], old['wpa_passphrase']) == ('3', '2', data.old_word2) and 'rsn_pairwise' not in old
        assert 'SAE' not in files['ap3'][lab.HOSTAPD] and 'ieee80211w' not in files['ap3'][lab.HOSTAPD]
        assert not re.search('wpa|auth_|acct_', files['ap4'][lab.HOSTAPD])
        for machine in ('ap6', 'ap7'):
            assert not re.search(r'ssid|wpa|bss=', files[machine][lab.HOSTAPD])
        assert lab.VLANS not in files['ap6']
        for machine in ('laptop1', 'laptop4', 'laptop6'):
            assert wifi.parse_supplicant(files[machine][lab.SUPPLICANT]) == [] and data.passwords[data.office_user6] not in ''.join(files[machine].values())
        trusting, = wifi.parse_supplicant(files['laptop5'][lab.SUPPLICANT])
        assert not {'ca_cert', 'domain_match', 'anonymous_identity'} & set(trusting)
        assert 'bgscan' not in files['laptop7'][lab.SUPPLICANT] and 'FT-PSK' not in files['laptop7'][lab.SUPPLICANT]

    def test_which_services_run_at_the_start(self, lab, data):
        started = {machine for machine in STUDENTS if re.search(r'systemctl enable -q (hostapd|wpa_supplicant)@wlan0', lab.given(data, machine))}
        assert started == {'ap2', 'laptop2', 'ap3', 'laptop3', 'laptop5', 'laptop7'}

    @pytest.mark.parametrize('part', sorted(MACHINES_OF))
    def test_a_solution_stays_on_the_machines_of_its_part(self, ns, part):
        assert {machine for _, machine in _state_ops(ns, f'solve_{part}')} == MACHINES_OF[part]

    def test_final_is_every_solution(self, ns):
        final = _state_ops(ns, 'final')
        for part, machines in MACHINES_OF.items():
            alone = _state_ops(ns, f'solve_{part}')
            for machine in machines:
                assert _commands(alone, machine) == _commands(final, machine), part
        assert {machine for _, machine in final} == STUDENTS

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states and set(lab.NetScheme.get_user_allowed_states()) == {f'restart_{machine}' for machine in STUDENTS}

    @pytest.mark.parametrize('machine', sorted(STUDENTS))
    def test_a_machine_starts_again_as_at_the_beginning(self, ns, machine):
        again = _state_ops(ns, f'restart_{machine}')
        assert {m for _, m in again} == {machine} and _scripts(again, machine) == _scripts(_state_ops(ns, 'initial'), machine)
        assert f'{uml.TOOL_PATH} reset' in _commands(again, machine)

    def test_the_vlan_tags_reach_the_guest(self, ns, lab):
        """The interface is ready before the guest starts, also after a restore."""
        for state, starts in (('initial', 'start'), ('restore', 'unpack'), ('restart_ap6', 'start')):
            commands = _commands(_state_ops(ns, state), 'ap6')
            assert commands.index(wifi.trunk_cmd('eth1')) < commands.index(f'{uml.TOOL_PATH} {starts}'), state

    def test_save_and_restore(self, ns, lab):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        for machine in lab.GUESTS:
            assert f'{uml.TOOL_PATH} pack' in _commands(saved, machine) and f'{uml.TOOL_PATH} unpack' in _commands(restored, machine)
        assert radius.restart_cmd() in _commands(restored, 'radius') and any('type vlan' in c for c in _commands(restored, 'gw6'))

    def test_every_script_is_read_by_bash(self, lab, ns):
        for state in ('initial', 'final', 'save', 'restore', 'restart_ap6'):
            ops = _state_ops(ns, state)
            for machine in lab.NetScheme._machine_specs:
                for script in (_scripts(ops, machine), *_commands(ops, machine)):
                    done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
                    assert done.returncode == 0, f'{state} {machine}: {done.stderr}'

    def test_the_accounts(self, lab, data):
        users = lab.radius_users(data)
        entries = {entry.split('\t')[0].split()[0]: entry for entry in users.strip().split('\n\n')}
        assert set(entries) == {data.laptop_user4, data.other_user4, data.closed_user4, data.office_user6, data.labs_user6}
        assert [name for name, entry in entries.items() if 'Reject' in entry] == [data.closed_user4]
        assert {name: re.search(r'Tunnel-Private-Group-Id = "(\d+)"', entry)[1] for name, entry in entries.items() if 'Tunnel' in entry} == {
            data.office_user6: str(data.vlans['office']), data.labs_user6: str(data.vlans['labs'])}

    def test_the_access_points_of_the_bonus_agree(self, lab, data):
        first, = wifi.parse_hostapd(wifi.render_hostapd('wlan78', 1, [lab.mobility(data, 'first')]))
        second, = wifi.parse_hostapd(lab.conf_ap7(data))
        assert {key for key in second if first[key] != second[key]} == {'interface', 'channel', 'nas_identifier'}


# ---------------------------------------------------------------------------
# questions and grading
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) == (str(e.grade_part) == 'bonus_roaming')
            parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == POINTS and _totals(grade) == (0, 0)

    def test_the_typed_answers_alone(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (4, 0)

    def test_a_typed_answer_has_a_box(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        fields = {f['name']: f for q in grade.get_questions_ordered() for f in getattr(q, 'fields', None) or []}
        given = {name: value for answer in grade.get_cheat_answers('final').values()
                 for name, value in (json.loads(answer) if isinstance(answer, str) else answer).items()}
        assert set(fields) == set(given) == TYPED
        assert all(re.fullmatch(f['regex'], given[name]) for name, f in fields.items())

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 16

    def test_what_a_student_reads(self, lab, data, tmp_pub_dir):
        """The solutions are for the instructor, a hint is shown once it is taken, the last ones do not give the typed answers."""
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # a project in instructor mode
            grade = _simulate(lab, data, _nothing, answers=None)
        set_instructor_context(False)
        texts = {q.question_hash: q.description.resolve('en') for q in grade.get_questions_ordered()}
        assert [h for h, text in texts.items() if 'Solution.' not in text] == [next(iter(texts))]      # the first one presents the session
        answer = f'on the channel {data.channels["wlan18"]}, the open network is `{data.open_neighbour}`'
        assert answer in ''.join(texts.values())
        for question, text in texts.items():
            assert not re.search(r'(?<![@$%{])\{[a-z_]\w*\}(?!@@)', text), question
            for taken in range(4):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert 'Solution.' not in shown and data.open_neighbour not in shown
                if 'Solution.' in text and taken:
                    assert set(hint_levels(shown)) == set(range(1, taken + 1)), question

    def test_the_sections_that_the_questions_quote_exist(self):
        text = _LAB_PATH.read_text()
        assert set(re.findall(r'@@ref:(\w+)@@', text)) <= set(re.findall(r'tag="(\w+)"', text))

    def test_the_course_holds_no_value_of_the_project(self, lab, drawn, tmp_pub_dir):
        courses = {lab.NetScheme(data=d, running_lab_name=_running_name()).informations.resolve('en') for d in drawn[:3]}
        assert len(courses) == 1
        course = courses.pop()
        for address in re.findall(r'\d+\.\d+\.\d+\.\d+', course):
            assert ipaddress.ip_address(address) in ipaddress.ip_network('192.0.2.0/24')
        assert not any(re.search(rf'\b{word}\b', course) for word in (*lab.PLACES, *lab.USERS, *lab.DOMAINS, *lab.WORDS))

    def test_the_hidden_clients_have_a_radio_each(self, lab, data):
        for machine, clients in (('probe1', lab.clients1(data)), ('probe2', lab.clients2(data))):
            assert {one['radio'] for one in clients} <= set(lab.RADIOS[machine])
            assert wifi.clients_cmd(clients)


# ---------------------------------------------------------------------------
# the answers of real projects
# ---------------------------------------------------------------------------


class TestALaptopStillLooking:
    """SETTLED: the evaluation gives some seconds to a laptop whose access point has just started, none to the others."""

    def played(self, lab, tmp_path, *states):
        """The scan of a stand-in wpa_cli that says *states* one after the other (the last one for ever): how often it was asked."""
        asked = tmp_path / 'asked'
        asked.write_text('')
        lines = ''.join(f'{i}) {f"echo wpa_state={state}" if state else "exit 255"} ;;\n' for i, state in enumerate(states[:-1], 1))
        last = f'echo wpa_state={states[-1]}' if states[-1] else 'exit 255'
        (tmp_path / 'wpa_cli').write_text(f'#!/bin/sh\necho x >> {asked}\nn=$(($(wc -l < {asked})))\ncase $n in\n{lines}*) {last} ;;\nesac\n')
        (tmp_path / 'sleep').write_text('#!/bin/sh\nexit 0\n')
        for name in ('wpa_cli', 'sleep'):
            (tmp_path / name).chmod(0o755)
        done = subprocess.run(['sh', '-c', lab.SETTLED + 'wpa_cli -i wlan0 status'], env={'PATH': f'{tmp_path}:/usr/bin:/bin'},
                              capture_output=True, text=True, timeout=30)
        return asked.read_text().count('x') - 1, done.stdout.strip()

    @pytest.mark.parametrize('state', ['COMPLETED', 'INACTIVE', 'INTERFACE_DISABLED', ''])
    def test_no_wait(self, lab, tmp_path, state):
        assert self.played(lab, tmp_path, state) == (1, f'wpa_state={state}' if state else '')

    def test_it_comes_in(self, lab, tmp_path):
        way = ('SCANNING', 'SCANNING', 'AUTHENTICATING', 'ASSOCIATING', 'ASSOCIATED', '4WAY_HANDSHAKE', 'GROUP_HANDSHAKE', 'COMPLETED')
        assert self.played(lab, tmp_path, *way) == (len(way), 'wpa_state=COMPLETED')

    @pytest.mark.parametrize('state', ['SCANNING', 'DISCONNECTED'])
    def test_the_wait_has_an_end(self, lab, tmp_path, state):
        assert self.played(lab, tmp_path, state) == (24, f'wpa_state={state}')


class TestReplay:
    """{"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers", "total"}."""

    def _replay(self, lab, kind, change=None):
        """*change*: (machine, a word of its command, function of the text of its answer)."""
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f'{lab.Data.__module__}.{lab.Data.__qualname__}'   # the lab ran as `srelab`
        touched = []

        def output(machine, command, step):
            out, code = captured['outputs'][f'{machine} {step}'][command]
            if change and machine == change[0] and change[1] in command:
                new = change[2](out)
                assert new != out, "the change of the test changes nothing"
                touched.append(command)
                return new, code
            return out, code

        grade = _simulate(lab, lab.Data.from_json(json.dumps(stored)), output, answers=captured['answers'])
        assert touched if change else _totals(grade) == tuple(captured['total'])
        return grade

    def _clients(self, lab, machine, change):
        """`final`, with another result for some hidden clients: *change* is given their dictionary."""
        def rewrite(out):
            document = json.loads(out.strip().splitlines()[-1])
            change(document['clients'])
            return json.dumps(document)
        return _lost(self._replay(lab, 'final', (machine, wifi.PROBE_PATH, rewrite)))

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == MAXIMUM

    @pytest.mark.parametrize('machine, name, lost', [
        ('probe1', 'ap1', {'ap1_network', 'ap1_radio', 'after_a_reboot'}),
        ('probe1', 'ap3_sae', {'wpa3_only', 'wpa2_refused'}),
        ('probe1', 'older_wpa2', {'older_wpa2', 'older_wpa3'}),
        ('probe1', 'user', {'accounts', 'closed_account', 'accounting'}),
        ('probe2', 'office', {'office_vlan'}),
        ('probe2', 'visitor1', {'visitors', 'visitors_apart'}),
        ('probe2', 'walker', {'second_access_point', 'fast_transition'})])
    def test_a_client_that_stays_outside(self, lab, tmp_pub_dir, machine, name, lost):
        """A refusal counts only when what must work works."""
        def outside(clients):
            clients[name].update({'in': False, 'reason': 'NOT_IN', 'status': {}, 'ping': {}, 'roam': {}, 'ping_after': {}})
        assert self._clients(lab, machine, outside) == lost

    @pytest.mark.parametrize('machine, name, of, lost', [
        ('probe1', 'ap2_old', 'ap1', {'passphrase'}), ('probe1', 'ap3_wpa2', 'older_wpa2', {'wpa2_refused'}),
        ('probe1', 'closed', 'user', {'closed_account'})])
    def test_a_client_that_should_have_stayed_outside(self, lab, tmp_pub_dir, machine, name, of, lost):
        def inside(clients):
            clients[name].update({key: clients[of][key] for key in ('in', 'reason', 'status', 'ping')})
        assert self._clients(lab, machine, inside) == lost

    def test_visitors_who_reach_each_other(self, lab, tmp_pub_dir):
        assert self._clients(lab, 'probe2', lambda clients: clients['visitor2']['ping'].update(other=5)) == {'visitors_apart'}

    def test_a_user_in_both_vlans(self, lab, tmp_pub_dir):
        assert self._clients(lab, 'probe2', lambda clients: clients['labs']['ping'].update(office=5)) == {'labs_vlan'}

    def test_a_change_of_access_point_with_a_whole_handshake(self, lab, tmp_pub_dir):
        assert self._clients(lab, 'probe2', lambda clients: clients['walker']['roam'].update(fast=False)) == {'fast_transition'}

    @pytest.mark.parametrize('flags, lost', [
        ('[WPA-PSK-TKIP][WPA2-PSK-CCMP][ESS]', {'ciphers'}), ('[WPA2-PSK-CCMP+TKIP][ESS]', {'ciphers'}),
        ('[WPA2-PSK-CCMP][WPS][ESS]', {'no_wps'}), ('[WPA2-SAE-CCMP][ESS]', set()), ('[WPA2-PSK+SAE-CCMP][ESS]', set())])
    def test_what_ap2_announces(self, lab, tmp_pub_dir, flags, lost):
        def announce(clients):
            rows = [row for row in clients['ap2_old']['scan'] if row[3] != flags]
            assert len(rows) == 1
            rows[0][3] = flags
        assert self._clients(lab, 'probe1', announce) == lost

    @pytest.mark.parametrize('machine, line, other, lost', [
        ('ap2', 'wpa_passphrase=.*', 'wpa_passphrase=short words', {'passphrase'}),
        ('ap2', 'wpa_passphrase=.*', 'wpa_passphrase=12345678901234567890', {'passphrase'}),
        ('ap1', 'country_code=FR', '', {'ap1_radio'}),
        ('laptop1', 'enabled', 'disabled', {'after_a_reboot'}),
        ('laptop2', 'group_cipher=CCMP', 'group_cipher=TKIP', {'laptop2_in'}),
        ('laptop3', 'pmf=2', 'pmf=1', {'laptop3_in'}),
        ('laptop4', 'wpa_state=COMPLETED', 'wpa_state=SCANNING', {'laptop4_in'}),
        ('laptop6', '5 received', '0 received', {'laptop6_in'}),
        ('laptop5', 'anonymous_identity=.*', '', {'identity'}),
        ('laptop7', 'bgscan=.*', '', {'laptop_changes_over'})])
    def test_the_usual_mistakes(self, lab, tmp_pub_dir, machine, line, other, lost):
        grade = self._replay(lab, 'final', (machine, 'cat ', lambda out: re.sub(line, other, out)))
        assert _lost(grade) == lost

    @pytest.mark.parametrize('machine, server, lost', [
        ('laptop4', 'stranger', {'laptop4_checks'}), ('laptop4', 'printer', {'laptop4_checks'}),
        ('laptop5', 'stranger', {'authority'}), ('laptop5', 'printer', {'server_name'})])
    def test_a_laptop_that_trusts_too_much(self, lab, tmp_pub_dir, machine, server, lost):
        def accept(out):
            document = json.loads(out.strip().splitlines()[-1])
            document['servers'][server].update(accepted=True, refused=False)
            return json.dumps(document)
        assert _lost(self._replay(lab, 'final', (machine, 'python3 -I -c', accept))) == lost
