"""The 5G core lab (lab/sre/_DRAFT_misc/5g-core.py) without Docker: what each instance draws, its machines,
what `initial` gives (the hidden cores whole, the seats of the parts as the packages leave them, the three
faults of part 6), its states, its texts (course, hints, solutions), and the real outputs of nine
evaluations replayed through grade() as run_tests() does (tests/mock_data/5g-core/: an untouched project,
`final`, and each solve state alone on a project of its own).  From the outputs of `final` the tests also
build what no state gives: everything but a part (the machines of that part answer nothing), and wrong
solutions (one recorded answer changed: a phone served from the dynamic pool, an SMF registered without
`info`, a UPF that does not translate, an identity sent in clear…), each of which must lose its own grade
elements and nothing else.
"""
import copy
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path

import pytest
import yaml

from SRE import params
from SRE.form_spec import form_fields
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fiveg  # noqa: E402
from hint_helpers import has_solution  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / '5g-core.py'
MOCK = _REPO / 'tests' / 'mock_data' / '5g-core'

POINTS = {'part1': 14, 'part2': 14, 'part3': 18, 'part4': 16, 'part5': 16, 'part6': 16, 'bonus_suci': 6}
TOTAL, BONUS = 94, 6
ELEMENTS = {
    'part1': ('sim1_attached', 'sim2_static_address', 'sim2_ambr', 'sim3_slice', 'stolen_refused'),
    'part2': ('amf_n2', 'gnb2_ng_setup', 'neighbour_accepted', 'amf_name', 'answer_gnb_id'),
    'part3': ('ue3_registered', 'ue3_session_a', 'ue3_session_b', 'ue3_route_a', 'ue3_route_b', 'answer_word_a',
              'answer_word_b'),
    'part4': ('upf4_ready', 'upf4_session', 'upf4_nat', 'answer_phone', 'answer_gnb', 'answer_word'),
    'part5': ('smf5_registered', 'upf5_ready', 'slice_b_session', 'slice_b_traffic', 'slice_a_kept'),
    'part6': ('gnb6_ng_setup', 'ue6_registered', 'ue6_session', 'ue6_traffic'),
    'bonus_suci': ('ue7_concealed',),
}
# part -> (its solve state, the machines its grade reads, the machines its solve state configures)
PARTS = {
    'part1': ('solve_part1', {'ran1'}, {'db1'}),
    'part2': ('solve_part2', {'amf2', 'gnb2', 'cell2'}, {'amf2', 'gnb2'}),
    'part3': ('solve_part3', {'ue3'}, {'ue3'}),
    'part4': ('solve_part4', {'upf4', 'ran'}, {'upf4'}),
    'part5': ('solve_part5', {'core5', 'upf5', 'ran5'}, {'smf5', 'upf5'}),
    'part6': ('solve_part6', {'gnb6', 'ue6'}, {'gnb6', 'ue6'}),
    'bonus_suci': ('solve_bonus_suci', {'ue7', 'core'}, {'ue7'}),
}
QUESTION_HASHES = ['5c1e0f7a9b2d4e63', '8a44d0c1f2b7e935', '1f6b3c9e0d5a4782', 'c7d92e4b6a0f1358',
                   '3e80a5d17c4f9b26', 'b0f3672d9e1c5a48', '62d1b8e4f09a7c35', 'e95a2c70d3b6184f']
# the forms: question hash -> (its part, its fields, the grade elements of its answers)
FORMS = {
    '1f6b3c9e0d5a4782': ('part2', ('gnb_id',), ('answer_gnb_id',)),
    'c7d92e4b6a0f1358': ('part3', ('word_a', 'word_b'), ('answer_word_a', 'answer_word_b')),
    '3e80a5d17c4f9b26': ('part4', ('phone', 'gnb', 'word'), ('answer_phone', 'answer_gnb', 'answer_word')),
}
FORM_ELEMENTS = {title for _, _, titles in FORMS.values() for title in titles}
VISIBLE = {'db1', 'amf2', 'gnb2', 'ue3', 'upf4', 'smf5', 'upf5', 'gnb6', 'ue6', 'ue7'}
HIDDEN = {'core1', 'ran1', 'cell2', 'core', 'ran', 'core5', 'ran5'}
# the seats whose machines start as the packages leave them: `initial` writes no file there
EMPTY_SEATS = {'amf2', 'gnb2', 'ue3', 'upf4', 'smf5', 'upf5', 'ue7'}
WEIGHT = 428
COURSE_TAGS = ['overview', 'identities', 'tools', 'subscribers', 'n2', 'registration', 'user-plane', 'slices',
               'suci', 'troubleshooting']
CAPTURES = ('untouched', 'final', *(state for state, _, _ in PARTS.values()))
DRAWS = 120
TEXT_DRAWS = 12        # the instances on which the texts are compared with a second one


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('fiveg_core_lab_under_test', _LAB_PATH)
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


def _mentions(text, value):
    """True when *value* is in *text* as a whole: 10.1.2.3 is not in 10.1.2.37, nor `tac: 123` in `tac: 1234`."""
    return re.search(r'(?<![0-9A-Za-z.])' + re.escape(str(value)) + r'(?![0-9A-Za-z])', text) is not None


def _other_values(lab, data):
    """A copy of *data* in which what the parts ask to find and what part 6 hides are other values, and nothing
    else: a text that gives none of them is the same for both.  A search for such a value in a text met by
    chance, about one run in thirty, a tracking area that is also the digits of a key, or an address that
    starts another one: a number is never searched, and a longer value only as a whole (`_mentions()`)."""
    def another(value):                         # the same length and alphabet
        return ('1' if value[0] == '0' else '0') + value[1:]

    def neighbour(interface):
        step = 1 if int(interface.ip) % 256 < 200 else -1
        return IPv4Interface(f"{interface.ip + step}/{interface.network.prefixlen}")

    other = copy.deepcopy(data)
    other.p2['nci_b'] = fiveg.random_nci([fiveg.gnb_id(data.p2['nci_b'])])
    for part, key in (('p3', 'word_a'), ('p3', 'word_b'), ('p4', 'word'), ('p6', 'wrong_dnn')):
        getattr(other, part)[key] = 'x' + getattr(data, part)[key]
    for name in ('beacon_4', 'ran_n3_4', 'wrong_amf_6'):
        setattr(other.ips, name, neighbour(getattr(data.ips, name)))
    other.p7['private'] = another(data.p7['private'])
    p = other.p6
    p['wrong_mnc'] = f"{int(p['wrong_mnc']) % 98 + 1:02d}"
    p['wrong_tac'] += 1
    p['wrong_key'], p['wrong_sd'] = another(p['wrong_key']), another(p['wrong_sd'])
    p['faults'] = [family[(family.index(fault) + 1) % len(family)] for family, fault in zip(lab.FAULTS, p['faults'])]
    return other


def _en(text):
    return text.resolve('en') if hasattr(text, 'resolve') else str(text)


LANGS = ('en', 'fr')
HINT_LABEL = {'en': 'Hint', 'fr': 'Indice'}


def _text(text, lang):
    return text.resolve(lang) if hasattr(text, 'resolve') else str(text)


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


def _cmds(ops, machine=None):
    return [str(op) for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _everything(ops, machine):
    """The commands and the files a state gives one machine, as one text."""
    return '\n'.join([*_cmds(ops, machine), *(f"{name}\n{text}" for name, text in _files(ops, machine).items())])


def _simulate(lab, data, outputs, answers=None, answer_states=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code);
    *answers*: the answers file of the project; *answer_states*: the states whose cheat answers fill the forms."""
    grade = lab.Grade(net_scheme=_scheme(lab, data))
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            merged = dict(answers or {})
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


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# the module
# ---------------------------------------------------------------------------


class TestModule:
    def test_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _en(lab.title) == '5G core network: Open5GS and UERANSIM'
        assert _text(lab.title, 'fr') == 'Cœur de réseau 5G : Open5GS et UERANSIM'

    def test_attributes(self, lab):
        assert lab.allow_self_grade and lab.no_mark_on_self_grade and lab.eval_before_exit
        assert not lab.export_kathara_project, "the export would show the hidden cores"
        assert not getattr(lab, 'shared_path', False) and not getattr(lab, 'allow_save_restore', False)
        assert not hasattr(lab, 'Flavor') and not hasattr(lab, 'hint_penalties')
        assert not hasattr(lab, 'container_engines'), "the three engines run it (measured)"

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        assert re.findall(r'hash="([0-9a-f]{16})"', text) == QUESTION_HASHES and len(calls) == len(QUESTION_HASHES)
        assert 'question_text(' not in text

    def test_no_dropdown(self):
        assert ':>' not in _LAB_PATH.read_text()

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_engine_is_not_named_to_students(self, lab, data, tmp_pub_dir, lang):
        texts = [_text(_scheme(lab, data).informations, lang)]
        texts += [_text(q.description, lang) for q in _simulate(lab, data, _nothing).get_questions_ordered()]
        for text in texts:
            assert not re.search(r'docker|kathara|podman|container|conteneur', text, re.I)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


def _sims(d):
    return [d.p1[name] for name in ('plain', 'static', 'slice', 'stolen', 'other')] + [
        d.p3['sim'], d.p4['phone'], d.p4['beacon'], d.p5['phone_a'], d.p5['phone_b'], d.p6['sim'], d.p7['sim']]


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_dict() == data.to_dict()
        assert again.ips.static_1 == data.ips.static_1 and again.p6['faults'] == data.p6['faults']

    def test_networks(self, lab, draws):
        for d in draws:
            names = list(lab.TOPOLOGY) + list(lab.POOLS) + list(lab.DATA_NETWORKS)
            nets = [getattr(d.nets, name) for name in names]
            assert all(net.prefixlen == 24 and net.is_private for net in nets)
            assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])
            # never the pool the packages ship, nor the addresses the engines use
            assert not any(net.overlaps(IPv4Network('10.45.0.0/16')) for net in nets)

    def test_four_operators(self, draws):
        for d in draws:
            plmns = [(p['mcc'], p['mnc']) for p in (d.p1, d.p2, d.ref, d.p5)]
            assert len(set(plmns)) == 4 and fiveg.DEFAULT_PLMN not in plmns
            assert all(mcc in ('001', '999') and re.fullmatch(r'[0-9]{2}', mnc) for mcc, mnc in plmns)

    def test_sim_cards(self, draws):
        for d in draws:
            sims = _sims(d)
            assert len({sim['imsi'] for sim in sims}) == len(sims) == 12
            assert len({sim['k'] for sim in sims}) == 12
            for sim, plmn in zip(sims, [d.p1] * 5 + [d.ref] * 3 + [d.p5] * 2 + [d.ref] * 2):
                assert sim['imsi'].startswith(plmn['mcc'] + plmn['mnc']) and len(sim['imsi']) == 15
                assert re.fullmatch(r'[0-9A-F]{32}', sim['k'])
                assert ('op' in sim) != ('opc' in sim)
            # an OP, not an OPc: SIM 3 of part 1 and the SIM of part 6
            assert [name for name in ('plain', 'static', 'slice', 'stolen', 'other') if 'op' in d.p1[name]] == ['slice']
            assert 'op' in d.p6['sim'] and 'opc' in d.p7['sim']

    def test_cells_slices_and_names(self, lab, draws):
        for d in draws:
            ncis = [d.p1['nci'], d.p2['nci'], d.p2['nci_b'], d.ref['nci'], d.ref['nci_4'], d.p5['nci_a'],
                    d.p5['nci_b'], d.p6['nci']]
            assert len({fiveg.gnb_id(nci) for nci in ncis}) == len(ncis)
            tacs = [d.p1['tac'], d.p2['tac'], d.p2['tac_b'], d.ref['tac'], d.p5['tac'], d.p6['tac'],
                    d.p6['wrong_tac']]
            assert len(set(tacs)) == len(tacs) and all(100 <= tac < 10000 for tac in tacs)
            sds = [d.p1['sd'], d.p5['sd_a'], d.p5['sd_b'], d.p6['sd'], d.p6['wrong_sd']]
            assert len(set(sds)) == len(sds)
            dnns = [d.p1['dnn_a'], d.p1['dnn_b'], d.p3['dnn_a'], d.p3['dnn_b'], d.p4['dnn'], d.p5['dnn_a'],
                    d.p5['dnn_b'], d.p6['dnn'], d.p7['dnn'], d.p6['wrong_dnn']]
            assert len(set(dnns)) == len(dnns) and set(dnns) <= set(lab.DNN_NAMES)
            assert 'internet' not in lab.DNN_NAMES, "the DNN of the shipped files"
            words = [d.p3['word_a'], d.p3['word_b'], d.p4['word']]
            assert len(set(words)) == 3 and all(re.fullmatch(r'[a-z]+-[a-z]+-[0-9]{2}', w) for w in words)

    def test_static_addresses_are_out_of_what_the_smf_hands_out(self, draws):
        """A static address is given without a look at who else holds it: the hidden SMFs keep the hosts
        2 to 99 for the phones without one."""
        for d in draws:
            for name, pool in (('static_1', 'pool_1a'), ('beacon_4', 'pool_4')):
                address = getattr(d.ips, name).ip
                first, last = (IPv4Address(text) for text in d.dynamic(pool).split('-'))
                assert address in getattr(d.nets, pool) and not first <= address <= last
                assert int(first) - int(getattr(d.nets, pool).network_address) == 2
                assert int(last) - int(first) == 97
                assert d.gw(pool) == str(getattr(d.nets, pool).network_address + 1)

    def test_the_data_networks_of_part_3(self, draws):
        for d in draws:
            assert d.ips.dn_3a.ip in d.nets.dn_3a and d.ips.dn_3b.ip in d.nets.dn_3b

    def test_the_faults_of_part_6(self, lab, draws):
        seen = [set(), set(), set()]
        for d in draws:
            p = d.p6
            assert len(p['faults']) == 3
            for family, fault, met in zip(lab.FAULTS, p['faults'], seen):
                assert fault in family
                met.add(fault)
            assert p['wrong_mnc'] != d.ref['mnc'] and p['wrong_key'] != p['sim']['k']
            assert len(p['wrong_key']) == 32 and sorted(p['wrong_key']) == sorted(p['sim']['k'])
            assert d.ips.wrong_amf_6.ip in d.nets.n2_6
            assert d.ips.wrong_amf_6 not in (d.ips.gnb6_n2_6, d.ips.core_n2_6)
        assert [met == set(family) for met, family in zip(seen, lab.FAULTS)] == [True] * 3, "every fault is drawn"
        assert sum(len(family) for family in lab.FAULTS) == 9

    def test_a_typing_mistake_is_never_the_text(self, lab):
        for text in ('ABCD', 'AABB', 'AAAB', 'ABBB', '0123456789ABCDEF0123456789ABCDEF'):
            assert lab._swap(text) != text and sorted(lab._swap(text)) == sorted(text)

    def test_the_home_network_key(self, draws):
        for d in draws[:20]:
            assert 2 <= d.p7['key_id'] <= 9, "the keys the package ships have the ids 1 to 6 in its file of UDM"
            assert fiveg.home_network_key(d.p7['private'])[1] == d.p7['public']
        assert len({d.p7['private'] for d in draws}) == len(draws)

    def test_the_values_differ_from_an_instance_to_another(self, draws):
        """Rule 16: what a student types comes from the draw, not from the neighbour's screen."""
        def values(d):
            return {
                'plmn1': (d.p1['mcc'], d.p1['mnc']), 'tac1': d.p1['tac'], 'sd1': d.p1['sd'], 'dnn1': d.p1['dnn_a'],
                'imsi1': d.p1['plain']['imsi'], 'static': str(d.ips.static_1), 'down': d.p1['down'],
                'up': d.p1['up'], 'plmn2': (d.p2['mcc'], d.p2['mnc']), 'tac2': d.p2['tac'], 'tac2b': d.p2['tac_b'],
                'amf_name': d.p2['amf_name'], 'nci2': d.p2['nci'], 'gnb_id': fiveg.gnb_id(d.p2['nci_b']),
                'amf2': str(d.ips.amf2), 'dnn3': d.p3['dnn_a'], 'word3': d.p3['word_a'], 'dn3': str(d.ips.dn_3a),
                'dnn4': d.p4['dnn'], 'word4': d.p4['word'], 'beacon': str(d.ips.beacon_4),
                'pool4': str(d.nets.pool_4), 'sd5': d.p5['sd_b'], 'dnn5': d.p5['dnn_b'], 'dns5': d.p5['dns'],
                'faults': tuple(d.p6['faults']), 'tac6': d.p6['tac'], 'key_id': d.p7['key_id'],
                'public': d.p7['public']}

        seen = {}
        for d in draws:
            for name, value in values(d).items():
                seen.setdefault(name, set()).add(value)
        assert not [name for name, met in seen.items() if len(met) < 2]
        assert len(seen['gnb_id']) > DRAWS * 0.9 and len(seen['word4']) > DRAWS * 0.9


# ---------------------------------------------------------------------------
# machines
# ---------------------------------------------------------------------------


class TestScheme:
    def test_machines(self, lab):
        specs = lab.NetScheme._machine_specs
        assert set(specs) == VISIBLE | HIDDEN and len(specs) == 17
        assert all(spec['image'] == lab.IMAGE for spec in specs.values())
        assert params.docker_image_short_name(lab.IMAGE) == 'mobile13'
        # systemd, and privileged for the TUN devices
        assert all(spec['privileged'] and spec['entrypoint'] == '/sbin/init' for spec in specs.values())

    def test_what_a_student_cannot_open(self, lab):
        specs = lab.NetScheme._machine_specs
        for name in HIDDEN:
            assert specs[name]['hidden'] and specs[name]['allow_connection'] is False, name
        for name in VISIBLE:
            assert not specs[name].get('hidden') and specs[name].get('allow_connection', True), name

    def test_networks(self, lab):
        topology = lab.NetScheme._topology
        assert topology is lab.TOPOLOGY and not set(topology) & set(lab.NetScheme._machine_specs)
        assert {machine for members in topology.values() for machine in members} == VISIBLE | HIDDEN
        for members in topology.values():
            assert all(isinstance(index, int) for index in members.values())
        # the interface numbers of a machine are 0, 1, 2… without a hole
        indexes = {}
        for members in topology.values():
            for machine, index in members.items():
                indexes.setdefault(machine, []).append(index)
        assert all(sorted(found) == list(range(len(found))) for found in indexes.values())

    def test_a_part_shares_no_network_with_another_seat(self, lab):
        """A capture on a student's machine shows its part only."""
        seat = {'db1': 1, 'amf2': 2, 'gnb2': 2, 'ue3': 3, 'upf4': 4, 'smf5': 5, 'upf5': 5, 'gnb6': 6, 'ue6': 6,
                'ue7': 7}
        for network, members in lab.TOPOLOGY.items():
            parts = {seat[machine] for machine in members if machine in seat}
            assert len(parts) <= 1 or parts == {3, 7}, network      # ue3 and ue7 share the radio of one cell

    def test_weight(self, lab, ns):
        specs = lab.NetScheme._machine_specs
        assert all(isinstance(spec['weight'], int) and spec['weight'] >= 10 for spec in specs.values())
        assert specs['core']['weight'] > specs['core5']['weight'] > specs['core1']['weight'] > specs['db1']['weight']
        assert ns.get_weight() == sum(spec['weight'] for spec in specs.values()) == WEIGHT

    def test_the_n6_side_of_upf4_is_eth2(self, lab, data):
        assert lab.TOPOLOGY['n6_4']['upf4'] == 2
        assert any('oifname eth2 masquerade' in command for command in lab.nat_commands(data))


# ---------------------------------------------------------------------------
# what `initial` gives
# ---------------------------------------------------------------------------


def _load(text):
    return yaml.load(text, Loader=yaml.BaseLoader)


class TestInitial:
    def test_the_seats_start_as_the_packages_leave_them(self, lab, ns):
        """What is given never solves a part: no file, no unit started on the machine of a part."""
        ops = _state_ops(ns, 'initial')
        assert {machine for _, machine in ops} == VISIBLE | HIDDEN
        for machine in EMPTY_SEATS:
            assert _files(ops, machine) == {}, machine
            assert not [c for c in _cmds(ops, machine) if 'systemctl enable' in c or 'systemctl start' in c], machine
        assert 'sysctl -qw net.ipv4.ip_forward=0' in _cmds(ops, 'upf4')

    def test_a_command_is_one_line(self, lab, ns):
        for state in lab.NetScheme.get_state_methods():
            for (_step, machine), op_list in _state_ops(ns, state).items():
                assert not [str(op) for op in op_list if isinstance(op, str) and '\n' in op], (state, machine)

    def test_the_database_of_part_1(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'db1')
        assert set(files) == {fiveg.MONGOD_CONF, fiveg.SUBSCRIBERS_JS}
        script = files[fiveg.SUBSCRIBERS_JS]
        documents = json.loads(script.splitlines()[1][len('db.subscribers.insertMany('):-2])
        assert [doc['imsi'] for doc in documents] == [data.p1['stolen']['imsi'], data.p1['other']['imsi']]
        for name in ('plain', 'static', 'slice'):
            assert data.p1[name]['imsi'] not in script and data.p1[name]['k'] not in script
        assert yaml.safe_load(files[fiveg.MONGOD_CONF])['net']['bindIp'] == f"127.0.0.1,{data.ip('db1_db_1')}"
        # the script is removed once loaded
        assert any(f"rm -f {fiveg.SUBSCRIBERS_JS}" in command for command in _cmds(ops, 'db1'))

    def test_every_hidden_machine_gets_its_files_and_starts(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        for machine, builder in lab.HIDDEN_FILES.items():
            files = _files(ops, machine)
            assert set(builder(data)) <= set(files), machine
            assert fiveg.PROBE_PATH in files and lab.START_SH in files
            assert _cmds(ops, machine)[-1] == f"sh {lab.START_SH} > /var/log/sre-5g-start.log 2>&1"
        assert set(lab.HIDDEN_FILES) == HIDDEN

    def test_the_core_of_part_1_reads_the_database_of_db1(self, lab, data):
        files = lab.core1_files(data)
        for function in ('udr', 'pcf'):
            assert _load(files[fiveg.config_path(function)])['db_uri'] == f"mongodb://{data.ip('db1_db_1')}/open5gs"
        assert 'mongod' not in files[lab.START_SH]
        smf = _load(files[fiveg.config_path('smf')])['smf']
        assert smf['session'][0]['range'] == [data.dynamic('pool_1a')] and 'range' not in smf['session'][1]
        slices = _load(files[fiveg.config_path('amf')])['amf']['plmn_support'][0]['s_nssai']
        assert slices == [{'sst': '1'}, {'sst': '1', 'sd': data.p1['sd']}]

    def test_the_phones_of_part_1(self, lab, data):
        spec = json.loads(lab.ran1_files(data)[lab.PHONES_JSON])
        assert [phone['name'] for phone in spec['phones']] == ['sim1', 'sim2', 'sim3', 'stolen', 'other']
        by_name = {phone['name']: yaml.safe_load(phone['config']) for phone in spec['phones']}
        assert by_name['sim3']['opType'] == 'OP' and by_name['sim3']['op'] == data.p1['slice']['op']
        assert by_name['sim3']['sessions'][0]['slice'] == {'sst': 1, 'sd': int(data.p1['sd'], 16)}
        assert by_name['sim1']['opType'] == 'OPC' and by_name['sim1']['sessions'][0]['apn'] == data.p1['dnn_a']
        assert all(phone['gnbSearchList'] == [lab.CELL_LOCAL] for phone in by_name.values())

    def test_the_core_of_parts_3_4_6_and_the_bonus(self, lab, data):
        files = lab.core_files(data)
        own = _load(files[fiveg.config_path('smf')])['smf']
        fourth = _load(files[fiveg.config_path(lab.SMF4)])['smf']
        # the SMF of part 4 is selected by its DNN and knows the UPF of the student alone
        assert fourth['info'] == [{'s_nssai': [{'sst': '1', 'dnn': [data.p4['dnn']]}]}]
        assert fourth['pfcp']['client']['upf'] == [{'address': data.ip('upf4_n4_4'), 'dnn': [data.p4['dnn']]}]
        assert fourth['pfcp']['server'] == [{'address': data.ip('core_n4_4')}]
        assert fourth['session'] == [{'subnet': data.net('pool_4'), 'gateway': data.gw('pool_4'),
                                      'dnn': data.p4['dnn'], 'range': [data.dynamic('pool_4')]}]
        assert data.p4['dnn'] not in json.dumps(own)
        assert {s['dnn'] for s in own['session']} == {data.p3['dnn_a'], data.p3['dnn_b'], data.p6['dnn'],
                                                      data.p7['dnn']}
        amf = _load(files[fiveg.config_path('amf')])['amf']
        assert [s['address'] for s in amf['ngap']['server']] == ['127.0.0.5', data.ip('core_bh'),
                                                                data.ip('core_n2_6')]
        assert amf['tai'][0]['tac'] == [str(data.ref['tac']), str(data.p6['tac'])]
        udm = _load(files[fiveg.config_path('udm')])['udm']
        assert udm['hnet'] == [{'id': str(data.p7['key_id']), 'scheme': '1', 'key': lab.hnet_path(data)}]
        assert files[lab.hnet_path(data)] == fiveg.home_network_key(data.p7['private'])[0]
        # each web server of part 3 answers the addresses of its own DNN only
        assert f"ip daddr {data.ip('dn_3a')} ip saddr != {data.net('pool_3a')} drop" in files[lab.DN_NFT]
        assert f"ip daddr {data.ip('dn_3b')} ip saddr != {data.net('pool_3b')} drop" in files[lab.DN_NFT]

    def test_the_subscribers_of_the_operator(self, lab, data):
        documents = {doc['imsi']: doc for doc in lab.core_subscribers(data)}
        assert set(documents) == {data.p3['sim']['imsi'], data.p4['phone']['imsi'], data.p4['beacon']['imsi'],
                                  data.p6['sim']['imsi'], data.p7['sim']['imsi']}
        beacon = documents[data.p4['beacon']['imsi']]['slice'][0]['session'][0]
        assert beacon['ue'] == {'ipv4': data.ip('beacon_4')} and beacon['name'] == data.p4['dnn']
        sixth = documents[data.p6['sim']['imsi']]
        assert sixth['security']['op'] == data.p6['sim']['op'] and sixth['security']['opc'] is None
        assert sixth['slice'][0]['sd'] == data.p6['sd']

    def test_the_phone_that_talks(self, lab, data):
        files = lab.ran_files(data)
        beacon = json.loads(files[lab.BEACON_JSON])
        assert beacon['url'] == f"http://{data.ip('core_n6_4')}/report?word={data.p4['word']}"
        assert beacon['period'] == 4 and beacon['lifetime'] == 45 and len(beacon['phones']) == 1
        probe = json.loads(files[lab.PHONES_JSON])
        assert [phone['name'] for phone in probe['phones']] == ['phone4']
        assert probe['phones'][0]['checks'] == [{'type': 'http', 'dnn': data.p4['dnn'],
                                                 'url': f"http://{data.ip('core_n6_4')}/"}]
        assert data.p4['word'] not in files[lab.PHONES_JSON], "the test phone sends no code word"
        # the cell of part 4 has its N3 side on the network of upf4
        assert yaml.safe_load(files[f"{fiveg.UERANSIM_DIR}/cell4.yaml"])['gtpIp'] == data.ip('ran_n3_4')

    def test_the_page_of_part_4_is_not_at_the_address_of_the_cell(self, lab, draws):
        """The N3 address of the cell is a typed answer of part 4: the page of the test phone, whose address
        the task gives, has another one on the same interface."""
        for d in draws:
            assert d.ips.bench_4.ip in d.nets.n3_4
            assert len({d.ips.bench_4, d.ips.ran_n3_4, d.ips.upf4_n3_4}) == 3
            files = lab.ran_files(d)
            assert f"bench {lab.PHONES_JSON} {d.ip('bench_4')} {fiveg.BENCH_PORT}\n" in files[
                '/etc/systemd/system/sre-bench.service']
            start = files[lab.START_SH].splitlines()
            assert start.index(f"ip addr add {d.ips.bench_4} dev eth2") < start.index(
                'systemctl enable -q --now sre-gnb-cell sre-gnb-cell4 sre-beacon sre-bench')
            assert lab.bench_url(d, 'bench_4') == f"http://{d.ip('bench_4')}:8080"
        assert lab.TOPOLOGY['n3_4']['ran'] == 2

    def test_the_operator_of_part_5_serves_its_first_slice_alone(self, lab, data):
        files = lab.core5_files(data)
        smf = _load(files[fiveg.config_path('smf')])['smf']
        assert smf['info'] == [{'s_nssai': [{'sst': '1', 'sd': data.p5['sd_a'], 'dnn': [data.p5['dnn_a']]}]}]
        assert [s['dnn'] for s in smf['session']] == [data.p5['dnn_a']]
        # the AMF, the NSSF, the cells and the subscribers already know the second slice
        amf = _load(files[fiveg.config_path('amf')])['amf']
        assert amf['plmn_support'][0]['s_nssai'] == [{'sst': '1', 'sd': data.p5['sd_a']},
                                                     {'sst': '1', 'sd': data.p5['sd_b']}]
        scp = _load(files[fiveg.config_path('scp')])['scp']
        assert [s['address'] for s in scp['sbi']['server']] == ['127.0.0.200', data.ip('core5_sbi_5')]
        assert [doc['slice'][0]['sd'] for doc in lab.core5_subscribers(data)] == [data.p5['sd_a'], data.p5['sd_b']]
        spec = json.loads(lab.ran5_files(data)[lab.PHONES_JSON])
        assert [phone['name'] for phone in spec['phones']] == ['slice_a', 'slice_b']
        assert spec['phones'][1]['checks'] == [{'type': 'ping', 'dnn': data.p5['dnn_b'],
                                                'target': data.gw('pool_5b')}]

    def test_what_stays_on_the_hidden_machines(self, lab, data, ns):
        """What a part asks to find is on no machine a student opens."""
        ops = _state_ops(ns, 'initial')
        visible = '\n'.join(_everything(ops, machine) for machine in VISIBLE)
        for secret in (data.p7['private'], data.p3['word_a'], data.p3['word_b'], data.p4['word'],
                       data.p2['nci_b'], data.ip('beacon_4'), data.ip('ran_n3_4'), data.p4['beacon']['k'],
                       data.p4['phone']['k'], data.p5['phone_a']['k'], data.p5['phone_b']['k'], fiveg.PROBE_PATH):
            assert not _mentions(visible, secret), secret


class TestFaults:
    FILES = {'gnb6': 'gnb6_yaml', 'ue6': 'ue6_yaml'}

    @pytest.mark.parametrize('fault', ['mnc', 'tac', 'amf', 'key', 'optype', 'plmn', 'dnn', 'sd', 'gtp'])
    def test_a_fault_is_one_wrong_line(self, lab, data, fault):
        family = next(i for i, names in enumerate(lab.FAULTS) if fault in names)
        faults = ['none', 'none', 'none']
        faults[family] = fault
        d = _with(data, p6={**data.p6, 'faults': faults})
        machine, wrong, right = lab.fault_texts(d)[fault]
        other = 'ue6' if machine == 'gnb6' else 'gnb6'
        broken = getattr(lab, self.FILES[machine])(d, fixed=False).splitlines()
        fixed = getattr(lab, self.FILES[machine])(d, fixed=True).splitlines()
        differing = [(a.strip(), b.strip()) for a, b in zip(broken, fixed) if a != b]
        assert len(broken) == len(fixed) and len(differing) == 1
        assert differing[0][0].lstrip('- ') == wrong and differing[0][1].lstrip('- ') == right
        assert getattr(lab, self.FILES[other])(d, fixed=False) == getattr(lab, self.FILES[other])(d, fixed=True)

    def test_three_faults_at_once(self, lab, draws):
        for d in draws[:40]:
            texts = lab.fault_texts(d)
            files = {'gnb6': lab.gnb6_yaml(d, fixed=False), 'ue6': lab.ue6_yaml(d, fixed=False)}
            repaired = {'gnb6': lab.gnb6_yaml(d, fixed=True), 'ue6': lab.ue6_yaml(d, fixed=True)}
            changed = sum(a != b for name in files
                          for a, b in zip(files[name].splitlines(), repaired[name].splitlines()))
            assert changed == 3
            for fault in d.p6['faults']:
                machine, wrong, right = texts[fault]
                assert wrong in files[machine] and right in repaired[machine]

    def test_the_repaired_files_are_what_the_operator_ordered(self, lab, data):
        gnb = yaml.safe_load(lab.gnb6_yaml(data, fixed=True))
        assert (gnb['mcc'], gnb['mnc'], gnb['tac']) == (data.ref['mcc'], data.ref['mnc'], data.p6['tac'])
        assert gnb['amfConfigs'] == [{'address': data.ip('core_n2_6'), 'port': 38412}]
        assert (gnb['linkIp'], gnb['ngapIp'], gnb['gtpIp']) == (data.ip('gnb6_radio_6'), data.ip('gnb6_n2_6'),
                                                               data.ip('gnb6_n2_6'))
        ue = yaml.safe_load(lab.ue6_yaml(data, fixed=True))
        assert ue['opType'] == 'OP' and ue['op'] == data.p6['sim']['op'] and ue['key'] == data.p6['sim']['k']
        assert ue['sessions'] == [{'type': 'IPv4', 'apn': data.p6['dnn'],
                                   'slice': {'sst': 1, 'sd': int(data.p6['sd'], 16)}}]

    def test_a_cell_never_carries_its_tunnels_on_the_loopback(self, lab, data):
        """`gtpIp: 127.0.0.1` ends nr-gnb at once (measured): the fault is the radio address."""
        d = _with(data, p6={**data.p6, 'faults': ['mnc', 'key', 'gtp']})
        assert yaml.safe_load(lab.gnb6_yaml(d, fixed=False))['gtpIp'] == d.ip('gnb6_radio_6')


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_names_and_who_may_apply_them(self, lab):
        mine = set(lab.NetScheme.get_state_methods()) - set(params.lifecycle_state_names)
        assert mine == {state for state, _, _ in PARTS.values()} | {'final'}
        assert not lab.NetScheme.get_user_allowed_states()
        for state in sorted(mine):
            assert _en(getattr(lab.NetScheme, state)._sre_state_description), state

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_a_solve_state_works_on_its_own_machines(self, ns, part):
        state, _, machines = PARTS[part]
        assert {machine for _, machine in _state_ops(ns, state)} == machines

    def test_final_is_every_solve_state(self, ns):
        final = _state_ops(ns, 'final')
        assert {machine for _, machine in final} == set().union(*(machines for _, _, machines in PARTS.values()))
        for state, _, machines in PARTS.values():
            alone = _state_ops(ns, state)
            for machine in machines:
                assert _cmds(alone, machine) == _cmds(final, machine)
                assert _files(alone, machine) == _files(final, machine)

    def test_part_1_is_what_the_question_asks_to_type(self, lab, data, ns):
        commands = _cmds(_state_ops(ns, 'solve_part1'), 'db1')
        assert commands == lab.part1_commands(data) and len(commands) == 7
        p = data.p1
        assert commands[0] == (f"open5gs-dbctl add_ue_with_apn {p['plain']['imsi']} {p['plain']['k']} "
                               f"{p['plain']['opc']} {p['dnn_a']}")
        assert commands[2] == f"open5gs-dbctl static_ip {p['static']['imsi']} {data.ip('static_1')}"
        assert commands[3] == f"open5gs-dbctl ambr_speed {p['static']['imsi']} {p['down']} 2 {p['up']} 2"
        assert commands[4].endswith(f"{p['dnn_b']} 1 {p['sd']}")
        assert f'"security.op": "{p["slice"]["op"]}", "security.opc": null' in commands[5]
        assert commands[6] == f"open5gs-dbctl remove {p['stolen']['imsi']}"
        assert all(subprocess.run(['sh', '-n', '-c', c], capture_output=True).returncode == 0 for c in commands)

    def test_part_2(self, lab, data, ns):
        ops = _state_ops(ns, 'solve_part2')
        amf = _load(_files(ops, 'amf2')[fiveg.config_path('amf')])['amf']
        assert amf['ngap']['server'] == [{'address': data.ip('amf2')}]
        assert amf['tai'] == [{'plmn_id': {'mcc': data.p2['mcc'], 'mnc': data.p2['mnc']},
                               'tac': [str(data.p2['tac']), str(data.p2['tac_b'])]}]
        assert amf['amf_name'] == data.p2['amf_name']
        gnb = yaml.safe_load(_files(ops, 'gnb2')[fiveg.GNB_CONFIG])
        assert (gnb['mcc'], gnb['mnc'], gnb['tac'], gnb['nci']) == (data.p2['mcc'], data.p2['mnc'],
                                                                   data.p2['tac'], data.p2['nci'])
        assert gnb['linkIp'] == gnb['ngapIp'] == gnb['gtpIp'] == data.ip('gnb2')
        assert gnb['amfConfigs'][0]['address'] == data.ip('amf2')
        # the AMF first, then the cell, then the wait for both cells
        assert sorted(ops) == [(1, 'amf2'), (2, 'gnb2'), (3, 'amf2')]
        assert _cmds({(3, 'amf2'): ops[(3, 'amf2')]}) == [fiveg.wait_gnbs_cmd(2)]

    def test_part_3_adds_its_routes_once_the_devices_are_up(self, lab, data, ns):
        """nr-ue sets the address of a device before it is up: a route asked then is refused (met with
        kathara-kvm). The default route of the table of a session is the last thing it writes."""
        commands = _cmds(_state_ops(ns, 'solve_part3'), 'ue3')
        assert fiveg.wait_ue_routes_cmd(2) in commands[0] and len(commands) == 3
        assert commands[1].startswith(f"ip route replace {data.net('dn_3a')} dev $(ip -o -4 addr show")
        assert commands[2].startswith(f"ip route replace {data.net('dn_3b')} dev $(ip -o -4 addr show")
        ue = yaml.safe_load(_files(_state_ops(ns, 'solve_part3'), 'ue3')[fiveg.UE_CONFIG])
        assert [s['apn'] for s in ue['sessions']] == [data.p3['dnn_a'], data.p3['dnn_b']]
        assert ue['gnbSearchList'] == [data.ip('ran_radio')]

    def test_parts_4_and_5(self, lab, data, ns):
        ops = _state_ops(ns, 'solve_part4')
        upf = _load(_files(ops, 'upf4')[fiveg.config_path('upf')])['upf']
        assert upf['pfcp'] == {'server': [{'address': data.ip('upf4_n4_4')}]}
        assert upf['gtpu'] == {'server': [{'address': data.ip('upf4_n3_4')}]}
        assert upf['session'] == [{'subnet': data.net('pool_4'), 'gateway': data.gw('pool_4'),
                                   'dnn': data.p4['dnn']}]
        assert f"Address={data.gw('pool_4')}/24\n" in _files(ops, 'upf4')[fiveg.TUN_NETWORK]
        commands = _cmds(ops, 'upf4')
        assert 'sysctl -qw net.ipv4.ip_forward=1' in commands and commands[-3:] == lab.nat_commands(data)
        ops = _state_ops(ns, 'solve_part5')
        smf = _load(_files(ops, 'smf5')[fiveg.config_path('smf')])['smf']
        assert smf['info'] == [{'s_nssai': [{'sst': '1', 'sd': data.p5['sd_b'], 'dnn': [data.p5['dnn_b']]}]}]
        assert smf['sbi'] == {'server': [{'address': data.ip('smf5_sbi_5'), 'port': '7777'}],
                              'client': {'scp': [{'uri': f"http://{data.ip('core5_sbi_5')}:7777"}]}}
        assert smf['pfcp'] == {'server': [{'address': data.ip('smf5_n4_5')}],
                               'client': {'upf': [{'address': data.ip('upf5_n4_5')}]}}
        assert smf['dns'] == [data.p5['dns']]
        # the UPF first: its SMF asks for the association when it starts
        assert [machine for _, machine in ops] == ['upf5', 'smf5']

    def test_part_6_and_the_bonus(self, lab, data, ns):
        ops = _state_ops(ns, 'solve_part6')
        assert _files(ops, 'gnb6')[fiveg.GNB_CONFIG] == lab.gnb6_yaml(data, fixed=True)
        assert _files(ops, 'ue6')[fiveg.UE_CONFIG] == lab.ue6_yaml(data, fixed=True)
        assert sorted(ops) == [(1, 'gnb6'), (2, 'ue6')], "the cell before the phone"
        ue = yaml.safe_load(_files(_state_ops(ns, 'solve_bonus_suci'), 'ue7')[fiveg.UE_CONFIG])
        assert ue['protectionScheme'] == 1 and ue['homeNetworkPublicKeyId'] == data.p7['key_id']
        assert ue['homeNetworkPublicKey'] == data.p7['public'] and data.p7['private'] not in json.dumps(ue)
        plain = yaml.safe_load(lab.ue7_yaml(data, concealed=False))
        assert plain['protectionScheme'] == 0

    def test_the_states_wait_for_what_they_start(self, lab, ns):
        """A state that ends before its daemons are ready gives an evaluation that depends on its timing."""
        waits = {'solve_part2': 'gnb_id', 'solve_part3': 'default dev uesimtun', 'solve_part4': 'PFCP associated',
                 'solve_part5': 'NF registered', 'solve_part6': 'MM-REGISTERED', 'solve_bonus_suci': 'MM-REGISTERED'}
        for state, needle in waits.items():
            assert any(needle in command for command in _cmds(_state_ops(ns, state))), state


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


def _student_text(question, lang='en'):
    return keep_fragments(_text(question.description, lang), instructor=False, hints=0)


def _code_blocks(text, language):
    return re.findall(r'```%s\n(.*?)```' % language, text, re.S)


class TestTexts:
    @pytest.mark.parametrize('lang', LANGS)
    def test_the_course_is_the_same_for_every_instance(self, lab, data, draws, tmp_pub_dir, lang):
        """It holds no value of the instance: the same text for instances whose values all differ.  (The two
        tests below read it against what an instance may draw; the values of one instance are not searched in
        it: a name that is also a word of the course failed that search one run in eight.)"""
        first = _text(_scheme(lab, data).informations, lang)
        assert len(first) > 20000
        for other in draws[:10]:
            assert _text(_scheme(lab, other).informations, lang) == first
        assert '999/70' in first, "the course uses the PLMN of the shipped files"

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_name_an_instance_may_draw_is_in_the_course(self, lab, data, tmp_pub_dir, lang):
        """A name of a list of the lab that is also a word of the course ("a slice for meters") would be told
        by the course to the instances that draw it; the test above sees it only when its instance draws it.
        In French too: "campus" and "clinique" hold a name of the list."""
        course = _text(_scheme(lab, data).informations, lang)
        names = [*lab.DNN_NAMES, *(f"amf-{city}" for city in lab.CITIES),
                 *(f"{head}-{tail}" for head in lab.WORD_HEADS for tail in lab.WORD_TAILS),
                 *(f"{mcc}/{mnc:02d}" for mcc in ('001', '999') for mnc in range(1, 99) if (mcc, mnc) != ('999', 70))]
        assert len(names) == 16 + 10 + 100 + 195
        assert [name for name in names if name in course] == []

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_address_of_the_course_is_one_an_instance_may_draw(self, lab, data, tmp_pub_dir, lang):
        """Its examples are documentation addresses, loopback addresses and the two pools kept out of the draw."""
        course = _text(_scheme(lab, data).informations, lang)
        written = {IPv4Address(found) for found in re.findall(r'(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])',
                                                               course)}
        drawn_from = [IPv4Network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
        assert len(written) > 10 and IPv4Address('10.45.0.1') in written
        assert [str(address) for address in sorted(written)
                if any(address in net for net in drawn_from) and not any(address in net for net in lab.EXCLUDED)] == []

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_sections_of_the_course(self, lab, data, tmp_pub_dir, lang):
        text, numbering = resolve_informations(_scheme(lab, data).informations)
        assert [tag for tag in numbering.targets(lang) if tag in COURSE_TAGS] == COURSE_TAGS       # in this order
        html = markdown_to_html(_text(text, lang))
        assert '@@' not in html and html.count('<h') >= len(COURSE_TAGS)

    def test_the_questions(self, questions):
        assert [q.question_hash for q in questions] == QUESTION_HASHES
        assert _en(questions[0].title) == 'How the lab works'
        assert [_en(q.title).split('.')[0] for q in questions[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert [_en(q.title).startswith('VII. Bonus: ') for q in questions] == [False] * 7 + [True]
        french = [_text(q.title, 'fr') for q in questions]
        assert [title.split('.')[0] for title in french[1:]] == ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
        assert not [title for title, q in zip(french, questions) if title == _en(q.title)]

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_forms(self, questions, lang):
        """Typed answers only: no dropdown, a pattern per field."""
        found = {}
        for q in questions:
            fields = form_fields(_text(q.description, lang))
            if fields:
                found[q.question_hash] = fields
        assert {key: tuple(f['name'] for f in fields) for key, fields in found.items()} == {
            key: names for key, (_, names, _) in FORMS.items()}
        for fields in found.values():
            for field in fields:
                assert field.get('regex') and not field.get('choices'), field

    @pytest.mark.parametrize('lang', LANGS)
    def test_every_part_has_three_free_hints(self, questions, lang):
        assert hint_levels(_text(questions[0].description, lang)) == []
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert hint_levels(text) == [1, 2, 3], _en(q.title)
            # a question with a form has one more text of level 1 after its fields: where the value is read
            first = 2 if q.question_hash in FORMS else 1
            assert [text.count(f'**{HINT_LABEL[lang]} {level}.**') for level in (1, 2, 3)] == [first, 1, 1], \
                _en(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_hint_after_a_form_never_gives_its_value(self, lab, data, draws, questions, lang):
        """The three forms with every hint taken: the same text on an instance whose answers are others, and no
        answer in it as a whole (the id of a cell is a number: it is not searched)."""
        answers = {'1f6b3c9e0d5a4782': [],
                   'c7d92e4b6a0f1358': [data.p3['word_a'], data.p3['word_b']],
                   '3e80a5d17c4f9b26': [data.ip('beacon_4'), data.ip('ran_n3_4'), data.p4['word']]}
        for d in (data, *draws[:TEXT_DRAWS]):
            mine = questions if d is data else _simulate(lab, d, _nothing).get_questions_ordered()
            theirs = _simulate(lab, _other_values(lab, d), _nothing).get_questions_ordered()
            for q, other in zip(mine, theirs):
                if q.question_hash in FORMS:
                    shown = keep_fragments(_text(q.description, lang), instructor=False, hints=3)
                    assert keep_fragments(_text(other.description, lang), instructor=False, hints=3) == shown, \
                        _en(q.title)
                    for value in answers[q.question_hash] if d is data else ():
                        assert not _mentions(shown, value), (_en(q.title), value)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_student_is_shown_the_levels_taken_only(self, questions, lang):
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert not has_solution(shown)
                assert [f'**{HINT_LABEL[lang]} {n}.**' in shown for n in (1, 2, 3)] \
                    == [n <= taken for n in (1, 2, 3)]

    @pytest.mark.parametrize('lang', LANGS)
    def test_every_question_has_its_solution(self, questions, lang):
        for q in questions:
            text = _text(q.description, lang)
            assert has_solution(text), _en(q.title)
            assert text.count('**Solution.**') == (0 if q is questions[0] else 1)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_project_of_a_student_holds_no_solution(self, lab, data, tmp_pub_dir, lang):
        """Without the instructor mode the solutions are not in the texts at all; the hints are, for the
        reader to filter by the levels taken."""
        for q in _simulate(lab, data, _nothing).get_questions_ordered():
            text = _text(q.description, lang)
            assert not has_solution(text), _en(q.title)
            assert 'Solution.' not in text
            assert hint_levels(text) == ([] if q.question_hash == QUESTION_HASHES[0] else [1, 2, 3])

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_texts_are_drawn_with_their_references_resolved(self, lab, data, questions, tmp_pub_dir, lang):
        _, numbering = resolve_informations(_scheme(lab, data).informations)
        marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
        for q in questions:
            description = _text(resolve_text(q.description, numbering), lang)  # an unknown tag raises
            html = markdown_to_html(description, hints=None)
            assert '@@ref' not in html and not any(mark in html for mark in marks), _en(q.title)
            assert HINT_CLASS not in markdown_to_html(description)            # no level taken
            if q is not questions[0]:
                assert html.count(f'class="{HINT_CLASS}"') >= 3

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_session_question_names_every_seat(self, questions, lang):
        text = _student_text(questions[0], lang)
        for name in VISIBLE:
            assert f'`{name}`' in text, name
        for name in HIDDEN:
            assert not re.search(r'`%s`' % name, text), name
        assert lang != 'en' or 'seven independent pieces' in text

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_text_names_a_hidden_machine(self, questions, lang):
        """A student sees the hidden side as an operator sees a partner: by what it sends."""
        for q in questions:
            shown = keep_fragments(_text(q.description, lang), instructor=False, hints=3)
            for name in HIDDEN:
                assert not re.search(r'`%s`' % name, shown), (_en(q.title), name)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_task_gives_what_the_student_must_type(self, lab, data, questions, lang):
        """The values of the instance are in the task itself, before any hint."""
        down, up = {'en': ('down', 'up'), 'fr': ('descendant', 'montant')}[lang]
        p1, p2, ref, p3, p4, p5, p6, p7 = (data.p1, data.p2, data.ref, data.p3, data.p4, data.p5, data.p6,
                                           data.p7)
        expected = {
            1: [p1['plain']['imsi'], p1['plain']['k'], p1['plain']['opc'], p1['static']['imsi'],
                data.ip('static_1'), f"{p1['down']} Mbit/s {down}", f"{p1['up']} Mbit/s {up}", p1['slice']['op'],
                p1['sd'], p1['dnn_a'], p1['dnn_b'], p1['stolen']['imsi'], lab.bench_url(data, 'ran1_test_1'),
                f"**{p1['mcc']}/{p1['mnc']}**"],
            2: [data.ip('amf2'), data.ip('gnb2'), p2['amf_name'], str(p2['tac']), str(p2['tac_b']), p2['nci'],
                f"MCC `{p2['mcc']}`, MNC `{p2['mnc']}`"],
            3: [p3['sim']['imsi'], p3['sim']['k'], p3['sim']['opc'], data.ip('ran_radio'), p3['dnn_a'],
                p3['dnn_b'], data.net('dn_3a'), data.net('dn_3b'), data.ip('dn_3a'), data.ip('dn_3b')],
            4: [data.ip('upf4_n4_4'), data.ip('upf4_n3_4'), data.ip('upf4_n6_4'), data.ip('core_n4_4'),
                data.ip('core_n6_4'), p4['dnn'], data.net('pool_4'), data.gw('pool_4'),
                lab.bench_url(data, 'bench_4')],
            5: [p5['sd_a'], p5['sd_b'], p5['dnn_a'], p5['dnn_b'], data.net('pool_5b'), data.gw('pool_5b'),
                f"http://{data.ip('core5_sbi_5')}:7777", data.ip('smf5_sbi_5'), data.ip('smf5_n4_5'),
                data.ip('upf5_n4_5'), data.ip('upf5_n3_5'), lab.bench_url(data, 'ran5_n3_5')],
            6: [f"MCC `{ref['mcc']}`, MNC `{ref['mnc']}`", data.ip('core_n2_6'), str(p6['tac']), p6['sd'],
                p6['dnn'], data.net('pool_6'), data.gw('pool_6'), p6['nci'], data.ip('gnb6_radio_6'),
                data.ip('gnb6_n2_6'), data.ip('core_bh'), p6['sim']['imsi'], p6['sim']['k'], p6['sim']['op']],
            7: [p7['sim']['imsi'], p7['sim']['k'], p7['sim']['opc'], data.ip('ran_radio'), p7['dnn'],
                p7['public'], f"`{p7['key_id']}`"],
        }
        for index, values in expected.items():
            text = _student_text(questions[index], lang)
            for value in values:
                assert value in text, (index, value)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_task_never_gives_what_it_asks_to_find(self, lab, data, draws, questions, lang):
        """The tasks are the same text on an instance that differs by what they ask to find: the answers of
        the forms, the private key of the bonus, and in part 6 the three faults and every wrong value; the
        first two levels of the hints of part 6 too (the last one names the faults)."""
        for d in (data, *draws[:TEXT_DRAWS]):
            mine = questions if d is data else _simulate(lab, d, _nothing).get_questions_ordered()
            theirs = _simulate(lab, _other_values(lab, d), _nothing).get_questions_ordered()
            for index in (2, 3, 4, 6, 7):
                assert _student_text(theirs[index], lang) == _student_text(mine[index], lang), index
            for level in (1, 2):
                assert keep_fragments(_text(theirs[6].description, lang), instructor=False, hints=level) \
                    == keep_fragments(_text(mine[6].description, lang), instructor=False, hints=level), level
        text6 = _student_text(questions[6], lang)
        assert lang != 'en' or 'three faults' in text6
        assert not [fault for family in lab.FAULTS for fault in family if f"`{fault}`" in text6]
        for index, values in ((2, [data.p2['nci_b']]), (3, [data.p3['word_a'], data.p3['word_b']]),
                              (4, [data.ip('beacon_4'), data.ip('ran_n3_4'), data.p4['word']]),
                              (6, [data.ip('wrong_amf_6'), data.p6['wrong_key']]), (7, [data.p7['private']])):
            for value in values:
                assert not _mentions(_student_text(questions[index], lang), value), (index, value)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_solutions_written_are_what_the_states_do(self, lab, data, questions, ns, lang):
        """The files and the commands of each solution text are those of its solve state."""
        def solution(index):
            return keep_fragments(_text(questions[index].description, lang), instructor=True, hints=0)

        assert '\n'.join(lab.part1_commands(data)) in solution(1)
        states = {2: ('solve_part2', [('amf2', fiveg.config_path('amf')), ('gnb2', fiveg.GNB_CONFIG)]),
                  3: ('solve_part3', [('ue3', fiveg.UE_CONFIG)]),
                  4: ('solve_part4', [('upf4', fiveg.config_path('upf')), ('upf4', fiveg.TUN_NETWORK)]),
                  5: ('solve_part5', [('upf5', fiveg.config_path('upf')), ('upf5', fiveg.TUN_NETWORK),
                                      ('smf5', fiveg.config_path('smf'))]),
                  7: ('solve_bonus_suci', [('ue7', fiveg.UE_CONFIG)])}
        for index, (state, files) in states.items():
            ops, text = _state_ops(ns, state), solution(index)
            for machine, name in files:
                assert _files(ops, machine)[name] in text, (index, name)
        for command in lab.nat_commands(data):
            assert command in solution(4)
        # part 6: the right line of each of the three faults of this instance
        for fault in data.p6['faults']:
            assert lab.fault_texts(data)[fault][2] in solution(6), fault

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_last_hint_of_part_6_names_the_three_faults_of_the_instance(self, lab, questions, data, lang):
        third = keep_fragments(_text(questions[6].description, lang), instructor=False, hints=3)
        second = keep_fragments(_text(questions[6].description, lang), instructor=False, hints=2)
        texts = lab.fault_texts(data)
        for fault in data.p6['faults']:
            assert texts[fault][2] in third and not _mentions(second, texts[fault][2]), fault
        for family, drawn in zip(lab.FAULTS, data.p6['faults']):
            for fault in family:
                if fault != drawn and texts[fault][1] != texts[drawn][1]:
                    assert not _mentions(third, texts[fault][1]), fault

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_code_of_the_solutions_is_valid(self, questions, lang):
        for q in questions[1:]:
            text = keep_fragments(_text(q.description, lang), instructor=True, hints=3)
            for block in _code_blocks(text, 'yaml'):
                assert isinstance(yaml.safe_load(block), (dict, list)), _en(q.title)
            for block in _code_blocks(text, 'bash'):
                done = subprocess.run(['sh', '-n', '-c', block], capture_output=True, text=True)
                assert done.returncode == 0, (_en(q.title), block, done.stderr)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_texts_of_every_instance_build(self, lab, draws, tmp_pub_dir, lang):
        """A text that depends on the drawn values (the faults, an OP, the pools) is drawn for each of them."""
        _instructor_mode()
        for d in draws[:40]:
            for q in _simulate(lab, d, _nothing).get_questions_ordered():
                text = _text(q.description, lang)
                assert '{' not in re.sub(r'@@\{[^}]*\}@@', '', strip_instructor(text)).replace('{print $2; exit}', '') \
                    or 'awk' in text or '{$set' in text, _en(q.title)
                markdown_to_html(keep_fragments(text, instructor=True, hints=3))


# ---------------------------------------------------------------------------
# the grade: what is registered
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
        assert {str(e.title) for e in elements if e.bonus} == set(ELEMENTS['bonus_suci'])

    def test_the_parts_of_the_elements(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        by_part = {}
        for element in grade.get_grade_list():
            by_part.setdefault(str(element.grade_part), []).append(str(element.title))
            assert _en(element.description), element.title
        assert {part: tuple(titles) for part, titles in by_part.items()} == ELEMENTS

    def test_the_tests_registered(self, lab, data, tmp_pub_dir):
        tests = _simulate(lab, data, _nothing).get_tests()
        commands = [(machine, step, key[0]) for (machine, step), cmds in tests.items() for key in cmds]
        assert len(commands) == 17 and {step for _, step, _ in commands} == {1}
        assert not [c for _, _, c in commands if '\n' in c]              # cut at its newlines otherwise
        assert {machine for machine, _, _ in commands} == set().union(*(read for _, read, _ in PARTS.values()))
        for _, _, command in commands:
            assert subprocess.run(['sh', '-n', '-c', command], capture_output=True).returncode == 0, command
        # nothing is read on db1, smf5 nor on the hidden cores but what the operator itself would show
        assert not [c for machine, _, c in commands if machine in ('db1', 'smf5', 'core1')]

    def test_the_tests_depend_on_the_data_only(self, lab, data, draws, tmp_pub_dir):
        def commands(d):
            return {(m, s): set(c) for (m, s), c in _simulate(lab, d, _nothing).get_tests().items()}

        assert commands(data) == commands(copy.deepcopy(data))
        assert commands(draws[0]) != commands(data)
        # the answers typed change no command
        typed = {key: json.dumps({name: 'x' for name in names}) for key, (_, names, _) in FORMS.items()}
        with_answers = _simulate(lab, data, _nothing, answers=typed)
        assert {k: set(v) for k, v in with_answers.get_tests().items()} == commands(data)

    def test_garbage_everywhere_gives_nothing(self, lab, data, tmp_pub_dir):
        for output in (('Traceback (most recent call last):\n', 1), ('{}', 0), ('[]', 0), ('0', 0), ('null', 0),
                       ('##### nodes\n##### units\n##### eps\n##### udp\n##### tun\n', 0),
                       ('{"phones": {"sim1": 3, "stolen": null}}', 0), ('{"items": [1, {"supi": 2}]}', 0)):
            assert _totals(_simulate(lab, data, lambda m, c, s: output)) == (0, 0), output

    def test_the_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        expected = {
            '1f6b3c9e0d5a4782': {'gnb_id': str(fiveg.gnb_id(data.p2['nci_b']))},
            'c7d92e4b6a0f1358': {'word_a': data.p3['word_a'], 'word_b': data.p3['word_b']},
            '3e80a5d17c4f9b26': {'phone': data.ip('beacon_4'), 'gnb': data.ip('ran_n3_4'), 'word': data.p4['word']}}
        final = grade.get_cheat_answers('final')
        assert {key: json.loads(value) for key, value in final.items()} == expected
        for part, (state, _, _) in PARTS.items():
            own = {key for key, (form_part, _, _) in FORMS.items() if form_part == part}
            assert set(grade.get_cheat_answers(state) or {}) == own, state

    def test_the_forms_alone_give_their_answers_and_nothing_of_a_machine(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answer_states=('final',))
        assert _grades(grade).keys() - _lost(grade) == FORM_ELEMENTS
        assert _totals(grade) == (3 + 2 + 2 + 2 + 2 + 2, 0)

    @pytest.mark.parametrize('typed, points', [
        ('{0}', 3), ('  {0} ', 3), ('0x{0:x}', 3), ('{0:x}', 3), ('0X{0:X}', 3), ('{0:08x}', 3),
        ('', 0), ('0x', 0), ('{1}', 0), ('{0}0', 0), ('gnb', 0)])
    def test_the_gnb_id_in_decimal_or_in_hexadecimal(self, lab, data, tmp_pub_dir, typed, points):
        gnb_id = fiveg.gnb_id(data.p2['nci_b'])
        answers = {'1f6b3c9e0d5a4782': json.dumps({'gnb_id': typed.format(gnb_id, gnb_id + 1)})}
        assert _grades(_simulate(lab, data, _nothing, answers=answers))['answer_gnb_id'][0] == points

    def test_a_number_read_two_ways_is_never_right_by_chance(self, lab):
        # 4660 = 0x1234: "1234" typed as hexadecimal is accepted, "4660" typed as decimal too, nothing else
        assert lab._same_number('1234', 0x1234) and lab._same_number('4660', 0x1234)
        assert lab._same_number('12:34', 0x1234) and not lab._same_number('1235', 0x1234)
        assert not lab._same_number(None, 1) and not lab._same_number('', 0)

    def test_the_words_and_the_addresses_typed(self, lab, data, tmp_pub_dir):
        answers = {'c7d92e4b6a0f1358': json.dumps({'word_a': f" {data.p3['word_a'].upper()} ",
                                                   'word_b': data.p3['word_a']}),
                   '3e80a5d17c4f9b26': json.dumps({'phone': data.ip('ran_n3_4'), 'gnb': f"{data.ip('ran_n3_4')} ",
                                                   'word': data.p4['word'].title()})}
        grades = _grades(_simulate(lab, data, _nothing, answers=answers))
        assert grades['answer_word_a'][0] == 2 and grades['answer_word_b'][0] == 0
        assert grades['answer_phone'][0] == 0 and grades['answer_gnb'][0] == 2 and grades['answer_word'][0] == 2
        # the second word with blanks and capitals; the address of the test page is not the gNB's; a word of
        # another part is not the word of the phone
        answers = {'c7d92e4b6a0f1358': json.dumps({'word_a': data.p3['word_b'],
                                                   'word_b': f"  {data.p3['word_b'].upper()}\t"}),
                   '3e80a5d17c4f9b26': json.dumps({'phone': f" {data.ip('beacon_4')}", 'gnb': data.ip('bench_4'),
                                                   'word': data.p3['word_a']})}
        grades = _grades(_simulate(lab, data, _nothing, answers=answers))
        assert grades['answer_word_a'][0] == 0 and grades['answer_word_b'][0] == 2
        assert grades['answer_phone'][0] == 2 and grades['answer_gnb'][0] == 0 and grades['answer_word'][0] == 0

    def test_a_session_counts_for_a_registered_phone_only(self, lab, data):
        session = {'dnn': 'web', 'active': True, 'address': '10.9.0.7'}
        pool = IPv4Network('10.9.0.0/24')
        assert lab._session_in({'registered': True, 'sessions': [session]}, 'web', pool) == session
        assert lab._session_in({'registered': False, 'sessions': [session]}, 'web', pool) == {}
        assert lab._session_in({'sessions': [session]}, 'web', pool) == {}
        assert lab._session_in({'registered': True, 'sessions': [session]}, 'web', IPv4Network('10.8.0.0/24')) == {}
        assert lab._session_in({'registered': True, 'sessions': [dict(session, active=False)]}, 'web', pool) == {}
        assert lab._session_in({'registered': True, 'sessions': [session]}, 'voice', pool) == {}

    def test_plmn_as_nr_cli_shows_it(self, lab):
        assert lab._same_plmn('001/07', '001', '07') and lab._same_plmn('1/7', '001', '07')
        assert not lab._same_plmn('001/70', '001', '07') and not lab._same_plmn('00107', '001', '07')
        assert not lab._same_plmn(None, '001', '07') and not lab._same_plmn('a/b', '001', '07')


# ---------------------------------------------------------------------------
# replay of real evaluations
# ---------------------------------------------------------------------------


def _capture(lab, kind):
    """(data, outputs, capture) of tests/mock_data/5g-core/<kind>.json, written from the evaluation of a
    project on a test host: {"data": its data_json, "outputs": {"<machine> <step>": {"<command>": [stdout,
    exit code]}}, "answers", "total"}. *outputs* is a dict {(machine, step): {command: (stdout, code)}} a
    test may change."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"        # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))
    outputs = {}
    for key, commands in captured['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        outputs[(machine, int(step))] = {command: tuple(result) for command, result in commands.items()}
    return data, outputs, captured


def _answering(outputs, silent=()):
    """An outputs() function of a recorded evaluation; the machines of *silent* answer nothing."""
    def output(machine, command, step):
        if machine in silent:
            return '', 1
        return outputs[(machine, step)][command]
    return output


def _change(outputs, machine, fragment, new, code=None):
    """The one recorded command of *machine* that holds *fragment* answers `new(stdout)` instead."""
    found = [(key, command) for key, commands in outputs.items() if key[0] == machine
             for command in commands if fragment in command]
    assert len(found) == 1, (machine, fragment, len(found))
    key, command = found[0]
    out, was = outputs[key][command]
    outputs[key][command] = (new(out), was if code is None else code)


def _phones(change):
    """A change of the phones of the JSON document a probe printed."""
    def new(out):
        document = json.loads(out)
        change(document['phones'])
        return json.dumps(document, sort_keys=True) + '\n'
    return new


def _typed(captured):
    return {key: value for key, value in captured['answers'].items() if key in FORMS}


PROBE = 'sre-5g-probe attach'
NR_CLI = "echo '##### nodes'"
SECTIONS = "echo '##### units'"


class TestReplay:
    @pytest.mark.parametrize('kind', CAPTURES)
    def test_a_capture_answers_every_registered_command(self, lab, tmp_pub_dir, kind):
        d, outputs, _ = _capture(lab, kind)
        registered = {key: set(key_cmd[0] for key_cmd in cmds)
                      for key, cmds in _simulate(lab, d, _nothing).get_tests().items()}
        assert {key: set(commands) for key, commands in outputs.items()} == registered

    def test_untouched(self, lab, tmp_pub_dir):
        d, outputs, captured = _capture(lab, 'untouched')
        grade = _simulate(lab, d, _answering(outputs), answers=_typed(captured))
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert all(got == 0 for got, _ in _grades(grade).values())
        assert _typed(captured) == {}

    def test_final(self, lab, tmp_pub_dir):
        d, outputs, captured = _capture(lab, 'final')
        assert set(_typed(captured)) == set(FORMS)
        grade = _simulate(lab, d, _answering(outputs), answers=_typed(captured))
        assert _lost(grade) == set()
        assert _totals(grade) == (TOTAL, BONUS) == tuple(captured['total'])
        # the answers of the capture are those the state gives
        again = _simulate(lab, d, _answering(outputs), answer_states=('final',))
        assert _typed(captured) == again.get_cheat_answers('final') and _lost(again) == set()

    def test_final_without_the_forms_loses_their_answers_only(self, lab, tmp_pub_dir):
        d, outputs, _ = _capture(lab, 'final')
        grade = _simulate(lab, d, _answering(outputs))
        assert _lost(grade) == FORM_ELEMENTS and _totals(grade) == (TOTAL - 13, BONUS)

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_a_part_alone(self, lab, tmp_pub_dir, part):
        """Each solve state on a project of its own: its part in full, nothing of the others."""
        state = PARTS[part][0]
        d, outputs, captured = _capture(lab, state)
        grades = _grades(_simulate(lab, d, _answering(outputs), answers=_typed(captured)))
        for name, titles in ELEMENTS.items():
            for title in titles:
                got, best = grades[title]
                assert got == (best if name == part else 0), (state, title)
        expected = (0, BONUS) if part == 'bonus_suci' else (POINTS[part], 0)
        assert tuple(captured['total']) == expected
        assert set(_typed(captured)) == {key for key, (form_part, _, _) in FORMS.items() if form_part == part}

    @pytest.mark.parametrize('part', sorted(PARTS))
    def test_everything_but_a_part(self, lab, tmp_pub_dir, part):
        """The grade of a part reads its own machines: with those silent, the other parts keep every point."""
        d, outputs, captured = _capture(lab, 'final')
        answers = {key: value for key, value in _typed(captured).items() if FORMS[key][0] != part}
        grade = _simulate(lab, d, _answering(outputs, silent=PARTS[part][1]), answers=answers)
        assert _lost(grade) == set(ELEMENTS[part])
        assert all(_grades(grade)[title][0] == 0 for title in ELEMENTS[part])

    def test_the_captures_cover_the_faults_of_part_6(self, lab):
        """Each family was met live with two of its faults at least; untouched, none gives a point."""
        drawn = [set(), set(), set()]
        for kind in CAPTURES:
            d, _, _ = _capture(lab, kind)
            for met, fault in zip(drawn, d.p6['faults']):
                met.add(fault)
        assert all(len(met) >= 2 for met in drawn), drawn

    # ---- one thing changed in the outputs of `final` ----

    def _final(self, lab):
        d, outputs, captured = _capture(lab, 'final')
        return d, outputs, _typed(captured)

    def _lost_with(self, lab, d, outputs, answers):
        return _lost(_simulate(lab, d, _answering(outputs), answers=answers))

    # part 1

    def test_a_sim_with_a_wrong_key(self, lab, tmp_pub_dir):
        """A K typed wrong: the phone is refused, as the stolen one of the same run is."""
        d, outputs, answers = self._final(lab)

        def refused(phones):
            phones['sim1'] = dict(phones['stolen'], imsi=phones['sim1']['imsi'])

        _change(outputs, 'ran1', PROBE, _phones(refused))
        assert self._lost_with(lab, d, outputs, answers) == {'sim1_attached'}

    def test_a_static_address_that_was_not_set(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def dynamic(phones):
            phones['sim2']['sessions'][0]['address'] = str(d.nets.pool_1a.network_address + 7)

        _change(outputs, 'ran1', PROBE, _phones(dynamic))
        assert self._lost_with(lab, d, outputs, answers) == {'sim2_static_address'}

    def test_rates_left_at_their_default(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        for field in ('ambr_down', 'ambr_up'):
            again = copy.deepcopy(outputs)
            _change(again, 'ran1', PROBE,
                    _phones(lambda phones: phones['sim2']['sessions'][0].update({field: 1000000})))
            assert self._lost_with(lab, d, again, answers) == {'sim2_ambr'}, field

    def test_rates_typed_in_the_wrong_unit(self, lab, tmp_pub_dir):
        """`ambr_speed … 1 … 1` (kbit/s) in place of `2` (Mbit/s)."""
        d, outputs, answers = self._final(lab)

        def kilo(phones):
            phones['sim2']['sessions'][0].update(ambr_down=d.p1['down'], ambr_up=d.p1['up'])

        _change(outputs, 'ran1', PROBE, _phones(kilo))
        assert self._lost_with(lab, d, outputs, answers) == {'sim2_ambr'}

    def test_sim_3_in_the_slice_without_differentiator(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ran1', PROBE, _phones(lambda phones: phones['sim3']['sessions'][0].update(sd=None)))
        assert self._lost_with(lab, d, outputs, answers) == {'sim3_slice'}

    def test_sim_3_on_the_dnn_of_the_others(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def other_dnn(phones):
            phones['sim3']['sessions'][0].update(dnn=d.p1['dnn_a'],
                                                 address=str(d.nets.pool_1a.network_address + 9))

        _change(outputs, 'ran1', PROBE, _phones(other_dnn))
        assert self._lost_with(lab, d, outputs, answers) == {'sim3_slice'}

    def test_a_stolen_sim_still_served(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def served(phones):
            phones['stolen'] = dict(phones['other'], imsi=phones['stolen']['imsi'])

        _change(outputs, 'ran1', PROBE, _phones(served))
        assert self._lost_with(lab, d, outputs, answers) == {'stolen_refused'}

    def test_a_database_emptied_refuses_the_stolen_sim_and_gives_nothing(self, lab, tmp_pub_dir):
        """`db.subscribers.deleteMany({})` refuses the stolen SIM and every other one."""
        d, outputs, answers = self._final(lab)

        def emptied(phones):
            for name in list(phones):
                phones[name] = dict(phones['stolen'], imsi=phones[name]['imsi'])

        _change(outputs, 'ran1', PROBE, _phones(emptied))
        assert self._lost_with(lab, d, outputs, answers) == set(ELEMENTS['part1'])

    def test_a_report_without_the_stolen_sim_refuses_nobody(self, lab, tmp_pub_dir):
        """The refusal is read, never assumed: a phone the report does not hold was not refused."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ran1', PROBE, _phones(lambda phones: phones.pop('stolen')))
        assert self._lost_with(lab, d, outputs, answers) == {'stolen_refused'}

    def test_a_probe_that_did_not_run_refuses_nobody(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ran1', PROBE, lambda out: '', code=-1)
        assert self._lost_with(lab, d, outputs, answers) == set(ELEMENTS['part1'])

    # part 2

    def test_an_amf_left_on_its_loopback(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'amf2', SECTIONS, lambda out: out.replace(d.ip('amf2'), '127.0.0.5'))
        assert self._lost_with(lab, d, outputs, answers) == {'amf_n2'}

    def test_an_amf_that_does_not_run(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'amf2', SECTIONS, lambda out: out.replace('active enabled', 'failed enabled'))
        assert self._lost_with(lab, d, outputs, answers) == {'amf_n2'}

    def test_a_cell_in_another_tracking_area(self, lab, tmp_pub_dir):
        """The AMF serves both areas, so a cell declared in the colleague's is accepted: not what is asked."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'gnb2', NR_CLI, lambda out: out.replace(f"tac: {d.p2['tac']}", f"tac: {d.p2['tac_b']}"))
        assert self._lost_with(lab, d, outputs, answers) == {'gnb2_ng_setup'}

    def test_a_cell_with_another_identity(self, lab, tmp_pub_dir):
        """The AMF accepts any cell of its PLMN and areas: the cell identity asked is read on the gNB."""
        d, outputs, answers = self._final(lab)
        nci = int(d.p2['nci'], 16)
        _change(outputs, 'gnb2', NR_CLI, lambda out: out.replace(f"nci: {nci}\n", f"nci: {nci + 1}\n"))
        assert self._lost_with(lab, d, outputs, answers) == {'gnb2_ng_setup'}

    def test_a_cell_that_tells_another_plmn(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        shown = f"plmn: {d.p2['mcc']}/{d.p2['mnc']}\ntac:"
        _change(outputs, 'gnb2', NR_CLI, lambda out: out.replace(shown, "plmn: 999/70\ntac:"))
        assert self._lost_with(lab, d, outputs, answers) == {'gnb2_ng_setup'}

    def test_the_colleague_s_cell_on_another_amf(self, lab, tmp_pub_dir):
        """Connected, but not to the AMF of the student."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'cell2', NR_CLI, lambda out: out.replace(f"address: {d.ip('amf2')}:38412",
                                                                 "address: 192.0.2.9:38412"))
        assert self._lost_with(lab, d, outputs, answers) == {'neighbour_accepted'}

    def test_a_cell_whose_amf_went_away(self, lab, tmp_pub_dir):
        """`is-ngap-up: true` stays after the AMF is gone (measured): the state of the AMF decides."""
        d, outputs, answers = self._final(lab)
        _, own, _ = _capture(lab, 'untouched')
        gone = next(out for (machine, _), commands in own.items() if machine == 'gnb6'
                    for command, (out, _) in commands.items() if NR_CLI in command)
        assert 'NOT_CONNECTED' in gone
        section = gone[gone.index(' amf-info\n') + len(' amf-info\n'):]

        def not_connected(out):
            head = out[:out.index(' amf-info\n') + len(' amf-info\n')]
            return head + section

        _change(outputs, 'gnb2', NR_CLI, not_connected)
        assert self._lost_with(lab, d, outputs, answers) == {'gnb2_ng_setup'}

    def test_an_amf_with_one_tracking_area(self, lab, tmp_pub_dir):
        """The colleague's cell is refused: its machine shows no AMF, and the name is then read on gnb2."""
        d, outputs, answers = self._final(lab)
        _, own, _ = _capture(lab, 'untouched')
        refused = own[('cell2', 1)][next(iter(own[('cell2', 1)]))][0]
        _change(outputs, 'cell2', NR_CLI, lambda out: refused)
        assert self._lost_with(lab, d, outputs, answers) == {'neighbour_accepted'}

    def test_an_amf_with_the_name_of_the_package(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        for machine in ('gnb2', 'cell2'):
            _change(outputs, machine, NR_CLI, lambda out: out.replace(d.p2['amf_name'], 'open5gs-amf0'))
        assert self._lost_with(lab, d, outputs, answers) == {'amf_name'}

    # part 3

    def test_a_phone_that_is_not_registered(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue3', NR_CLI, lambda out: out.replace('mm-state: MM-REGISTERED/NORMAL-SERVICE',
                                                               'mm-state: MM-DEREGISTERED/PLMN-SEARCH'))
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_registered', 'ue3_session_a', 'ue3_session_b',
                                                             'ue3_route_a', 'ue3_route_b'}

    def test_one_session_only(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue3', NR_CLI, lambda out: out[:out.index('PDU Session2:')])
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_session_b', 'ue3_route_b'}

    def test_a_session_with_an_address_of_the_other_pool(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        first = fiveg.session_of(fiveg.ue_sessions(fiveg.node_answer(
            fiveg.split_sections(next(out for command, (out, _) in outputs[('ue3', 1)].items() if NR_CLI in command)),
            fiveg.ue_name(d.p3['sim']['imsi']), 'ps-list')), d.p3['dnn_a'])
        other = str(d.nets.pool_3b.network_address + 9)
        _change(outputs, 'ue3', NR_CLI, lambda out: out.replace(f"address: {first['address']}\n",
                                                               f"address: {other}\n"))
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_session_a', 'ue3_route_a'}

    def test_the_first_data_network_without_its_route(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue3', f"http://{d.ip('dn_3a')}/", lambda out: '', code=28)
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_route_a'}

    def test_the_two_routes_exchanged(self, lab, tmp_pub_dir):
        """Each data network drops what does not come from its own pool: both requests stay without answer."""
        d, outputs, answers = self._final(lab)
        for name in ('dn_3a', 'dn_3b'):
            _change(outputs, 'ue3', f"http://{d.ip(name)}/", lambda out: '', code=28)
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_route_a', 'ue3_route_b'}

    def test_a_data_network_without_its_route(self, lab, tmp_pub_dir):
        """Without a route the request leaves by eth0 and gets no answer."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue3', f"http://{d.ip('dn_3b')}/", lambda out: '', code=28)
        assert self._lost_with(lab, d, outputs, answers) == {'ue3_route_b'}

    def test_the_two_words_exchanged(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        answers['c7d92e4b6a0f1358'] = json.dumps({'word_a': d.p3['word_b'], 'word_b': d.p3['word_a']})
        assert self._lost_with(lab, d, outputs, answers) == {'answer_word_a', 'answer_word_b'}

    # part 4

    def test_a_upf_without_source_nat(self, lab, tmp_pub_dir):
        """The request reaches the data network with the address of the phone: no route back."""
        d, outputs, answers = self._final(lab)

        def no_answer(phones):
            phones['phone4']['checks'][0].update(ok=False, output='')

        _change(outputs, 'ran', PROBE, _phones(no_answer))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_nat'}

    def test_a_data_network_that_sees_the_address_of_the_phone(self, lab, tmp_pub_dir):
        """A route to the pool added somewhere in place of the translation: the answer comes, without NAT."""
        d, outputs, answers = self._final(lab)

        def routed(phones):
            address = phones['phone4']['sessions'][0]['address']
            phones['phone4']['checks'][0]['output'] = f"ok\nclient {address}"

        _change(outputs, 'ran', PROBE, _phones(routed))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_nat'}

    def test_ogstun_without_the_gateway_of_the_pool(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'upf4', SECTIONS, lambda out: out.replace(f'"local":"{d.gw("pool_4")}"',
                                                                  '"local":"10.45.0.1"'))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_ready'}

    def test_pfcp_left_on_the_loopback(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'upf4', SECTIONS, lambda out: out.replace(f"{d.ip('upf4_n4_4')}:8805", '127.0.0.7:8805'))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_ready'}

    def test_a_upf_that_keeps_restarting(self, lab, tmp_pub_dir):
        """The sockets of a last start may still be listed; the unit is not active."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'upf4', SECTIONS, lambda out: out.replace('active enabled', 'activating enabled'))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_ready'}

    def test_gtpu_left_on_the_loopback(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'upf4', SECTIONS, lambda out: out.replace(f"{d.ip('upf4_n3_4')}:2152", '127.0.0.7:2152'))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_ready'}

    def test_a_phone_served_by_another_upf(self, lab, tmp_pub_dir):
        """A session outside the pool of the part is no session of this UPF."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ran', PROBE,
                _phones(lambda phones: phones['phone4']['sessions'][0].update(address='10.45.0.2')))
        assert self._lost_with(lab, d, outputs, answers) == {'upf4_session', 'upf4_nat'}

    def test_the_test_phone_taken_for_the_one_that_talks(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        test_phone = json.loads(outputs[('ran', 1)][next(iter(outputs[('ran', 1)]))][0])['phones']['phone4']
        typed = json.loads(answers['3e80a5d17c4f9b26'])
        answers['3e80a5d17c4f9b26'] = json.dumps(dict(typed, phone=test_phone['sessions'][0]['address'],
                                                      gnb=d.ip('ran_bh')))
        assert self._lost_with(lab, d, outputs, answers) == {'answer_phone', 'answer_gnb'}

    # part 5

    def _smf5(self, d, change):
        def new(out):
            lines = []
            for line in out.splitlines():
                profile = json.loads(line)
                if d.ip('smf5_sbi_5') in profile.get('ipv4Addresses', []):
                    change(profile)
                lines.append(json.dumps(profile))
            return '\n'.join(lines) + '\n'
        return new

    def test_an_smf_registered_without_info(self, lab, tmp_pub_dir):
        """It works by chance (the operator's SMF kept its phones in the runs made), and is a candidate for
        every session: the first line of the part stays at 0."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'core5', 'nnrf-nfm', self._smf5(d, lambda profile: profile.pop('smfInfo')))
        assert self._lost_with(lab, d, outputs, answers) == {'smf5_registered'}

    def test_an_smf_that_takes_both_slices(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def both(profile):
            profile['smfInfo']['sNssaiSmfInfoList'].append(
                {'sNssai': {'sst': 1, 'sd': d.p5['sd_a']}, 'dnnSmfInfoList': [{'dnn': d.p5['dnn_a']}]})

        _change(outputs, 'core5', 'nnrf-nfm', self._smf5(d, both))
        assert self._lost_with(lab, d, outputs, answers) == {'smf5_registered'}

    def test_an_smf_for_its_slice_and_any_dnn(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def two_dnns(profile):
            profile['smfInfo']['sNssaiSmfInfoList'][0]['dnnSmfInfoList'].append({'dnn': d.p5['dnn_a']})

        _change(outputs, 'core5', 'nnrf-nfm', self._smf5(d, two_dnns))
        assert self._lost_with(lab, d, outputs, answers) == {'smf5_registered'}

    def test_an_smf_whose_registration_is_suspended(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'core5', 'nnrf-nfm', self._smf5(d, lambda profile: profile.update(nfStatus='SUSPENDED')))
        assert self._lost_with(lab, d, outputs, answers) == {'smf5_registered'}

    def test_a_new_slice_that_took_the_phones_of_the_first(self, lab, tmp_pub_dir):
        """The phone of the first slice got its session from the new SMF: an address of the new pool."""
        d, outputs, answers = self._final(lab)

        def taken(phones):
            phones['slice_a']['sessions'][0]['address'] = str(d.nets.pool_5b.network_address + 3)

        _change(outputs, 'ran5', PROBE, _phones(taken))
        assert self._lost_with(lab, d, outputs, answers) == {'slice_a_kept'}

    def test_a_phone_of_the_new_slice_served_from_another_pool(self, lab, tmp_pub_dir):
        """Its ping may be answered all the same: without a session of this SMF nothing of the slice counts."""
        d, outputs, answers = self._final(lab)

        def elsewhere(phones):
            phones['slice_b']['sessions'][0]['address'] = str(d.nets.pool_5a.network_address + 4)

        _change(outputs, 'ran5', PROBE, _phones(elsewhere))
        assert self._lost_with(lab, d, outputs, answers) == {'slice_b_session', 'slice_b_traffic', 'slice_a_kept'}

    def test_a_session_without_user_plane(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)

        def no_ping(phones):
            phones['slice_b']['checks'][0].update(ok=False, output='100% packet loss')

        _change(outputs, 'ran5', PROBE, _phones(no_ping))
        assert self._lost_with(lab, d, outputs, answers) == {'slice_b_traffic'}

    def test_the_first_slice_alone_gives_nothing(self, lab, tmp_pub_dir):
        """Untouched, the phone of the first slice is served: that point comes with the new slice only."""
        d, outputs, captured = _capture(lab, 'untouched')
        phones = fiveg.parse_probe(outputs[('ran5', 1)][next(iter(outputs[('ran5', 1)]))][0])
        assert phones['slice_a']['sessions'] and not phones['slice_b']['sessions']
        grades = _grades(_simulate(lab, d, _answering(outputs)))
        assert grades['slice_a_kept'][0] == 0

    # part 6

    def test_a_cell_refused_gives_nothing_of_its_phone(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'gnb6', NR_CLI, lambda out: out.replace('state: CONNECTED', 'state: WAITING_NG_SETUP'))
        assert self._lost_with(lab, d, outputs, answers) == set(ELEMENTS['part6'])

    def test_a_cell_on_another_amf(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'gnb6', NR_CLI, lambda out: out.replace(f"{d.ip('core_n2_6')}:38412",
                                                                f"{d.ip('wrong_amf_6')}:38412"))
        assert self._lost_with(lab, d, outputs, answers) == set(ELEMENTS['part6'])

    def test_a_session_on_the_wrong_dnn(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue6', NR_CLI, lambda out: out.replace(f"apn: {d.p6['dnn']}", f"apn: {d.p6['wrong_dnn']}"))
        assert self._lost_with(lab, d, outputs, answers) == {'ue6_session', 'ue6_traffic'}

    def test_a_session_with_an_address_outside_the_pool(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue6', NR_CLI, lambda out: out.replace(' address: ', ' address: 10.45.0.2\n was: '))
        assert self._lost_with(lab, d, outputs, answers) == {'ue6_session', 'ue6_traffic'}

    def test_a_tunnel_that_carries_nothing(self, lab, tmp_pub_dir):
        """`gtpIp` on the radio address: the session is active and no packet comes back."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue6', 'ping -c 1', lambda out: out, code=1)
        assert self._lost_with(lab, d, outputs, answers) == {'ue6_traffic'}

    def test_a_ping_that_timed_out(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue6', 'ping -c 1', lambda out: out, code=-1)
        assert self._lost_with(lab, d, outputs, answers) == {'ue6_traffic'}

    # bonus

    def _suci(self, d, new):
        def change(out):
            document = json.loads(out)
            for item in document['items']:
                if item.get('supi') == fiveg.ue_name(d.p7['sim']['imsi']):
                    item['suci'] = new(item['suci'])
            return json.dumps(document)
        return change

    def test_an_identity_sent_in_clear(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        clear = f"suci-0-{d.ref['mcc']}-{d.ref['mnc']}-0000-0-0-{d.p7['sim']['imsi'][5:]}"
        _change(outputs, 'core', 'ue-info', self._suci(d, lambda suci: clear))
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}

    def test_an_identity_concealed_with_another_key_id(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        key_id = d.p7['key_id']
        _change(outputs, 'core', 'ue-info',
                self._suci(d, lambda suci: suci.replace(f"-0000-1-{key_id}-", f"-0000-1-{key_id % 9 + 1}-")))
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}

    def test_profile_b_is_not_profile_a(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        key_id = d.p7['key_id']
        _change(outputs, 'core', 'ue-info',
                self._suci(d, lambda suci: suci.replace(f"-0000-1-{key_id}-", f"-0000-2-{key_id}-")))
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}

    def test_a_phone_that_lost_its_registration(self, lab, tmp_pub_dir):
        """The AMF still shows the identity it received; the phone is no longer registered."""
        d, outputs, answers = self._final(lab)
        _change(outputs, 'ue7', NR_CLI, lambda out: out.replace('mm-state: MM-REGISTERED/NORMAL-SERVICE',
                                                               'mm-state: MM-DEREGISTERED/PLMN-SEARCH'))
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}

    def test_a_phone_the_amf_no_longer_knows(self, lab, tmp_pub_dir):
        d, outputs, answers = self._final(lab)
        _change(outputs, 'core', 'ue-info', lambda out: '{"items": []}')
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}

    def test_the_phone_of_part_3_concealed_is_not_the_bonus(self, lab, tmp_pub_dir):
        """The identity read is the one of the SIM of the bonus."""
        d, outputs, answers = self._final(lab)
        mine, third = fiveg.ue_name(d.p7['sim']['imsi']), fiveg.ue_name(d.p3['sim']['imsi'])

        def exchanged(out):
            document = json.loads(out)
            by_supi = {item['supi']: item for item in document['items']}
            by_supi[mine]['suci'], by_supi[third]['suci'] = by_supi[third]['suci'], by_supi[mine]['suci']
            return json.dumps(document)

        _change(outputs, 'core', 'ue-info', exchanged)
        assert self._lost_with(lab, d, outputs, answers) == {'ue7_concealed'}
