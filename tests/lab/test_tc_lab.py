"""The traffic control lab (lab/sre/_DRAFT_misc/tc.py) without Docker: its data, its states, its forms, and its
grading through the multi-pass grade() like run_tests() does. The real outputs of two evaluations (an untouched
project, then the same lab after `final`) are replayed from tests/mock_data/tc/{untouched,final}.json, as they are
and edited: one line of a `tc` dump or of the nftables JSON written as another configuration would print it.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import form_spec, params

_REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'src' / 'tools')]

import tc  # noqa: E402
from strip_instructor import strip_source  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'tc.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'tc'

PARTS = {'partie1': 3, 'partie2': 9, 'partie3': 10, 'partie4': 10, 'partie5': 8}
CHOICES = {'diag_ss_rtt', 'netem_q_asym', 'shape_q_bufferbloat', 'prio_q_hook', 'ingress_q_ifb'}
MACHINES = {1: set(), 2: {'r1', 'serveur2'}, 3: {'r2'}, 4: {'r1'}, 5: {'r1'}}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('tc_lab_under_test', _LAB_PATH)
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


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """[(machine, command)] registered by the state method *name*, in order."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return [(machine, str(op)) for step in sorted(ns._ops) for machine, ops in ns._ops[step].items() for op in ops]


def _grade(lab, data):
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    return grade


def _simulate(lab, data, output, answers):
    """Multi-pass grade() like run_tests(); *output*: (machine, command, step) → (stdout, code); *answers*: the
    state whose cheat answers fill the forms, or None. The commands put on the mirror follow the dump, so the
    set of tests grows after the first pass."""
    grade = _grade(lab, data)
    grade.reset_before_grade()
    grade.grade()
    filled = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
    grade._answers = filled
    step = 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        if step > grade.max_step:
            return grade
        for (machine, s), commands in grade.get_tests().items():
            if s <= step:
                for key in list(commands):
                    commands[key] = output(machine, key[0], s)
        step += 1


def _replay(lab, kind, answers=None, edit=None):
    """The grade of a capture; *edit* (machine, command, stdout) → stdout stands for another configuration."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))

    def output(machine, command, step):
        outputs = captured['outputs'].get(f'{machine} {step}', {})
        if command not in outputs:
            # only the commands that rebuild an edited configuration on the mirror may be unknown
            assert edit is not None and machine.endswith('_h') and command.startswith('( '), (machine, step, command)
            return '', 0
        out, code = outputs[command]
        return (edit(machine, command, out) if edit else out), code

    return _simulate(lab, data, output, answers), data, captured


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements), sum(e.max_grade for e in elements)


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _dump_edit(machine, *changes):
    """An edit of the `tc` dump of *machine*: each (regular expression, replacement) must match."""
    def edit(m, command, out):
        if m == machine and command == tc.TC_DUMP_CMD:
            for pattern, replacement in changes:
                out, n = re.subn(pattern, replacement, out, flags=re.M)
                assert n, pattern
        return out
    return edit


# ---------------------------------------------------------------------------
# data, states, forms
# ---------------------------------------------------------------------------

class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()

    def test_the_printed_delay_is_no_answer(self, lab):
        """The RTT asked in part 2 is base + netem delay: the netem delay alone, printed in the statement, must
        be out of its tolerance in every instance."""
        seen = set()
        for _ in range(200):
            d = lab.Data.generate()
            seen.add(d.wan_delay_ms)
            expected = 2 * d.wan_delay_ms + d.netem_delay_ms
            assert not lab._approx(d.netem_delay_ms, expected, rel=0.25, abs_margin=5)
        assert seen == {30, 35, 40}

    def test_a_project_of_before_keeps_the_written_order(self, lab, data):
        stored = json.loads(data.to_json())
        del stored['data']['choice_seed']
        assert lab.Data.from_json(json.dumps(stored)).choice_seed == 0 != data.choice_seed


class TestStates:
    def test_final_is_the_five_parts(self, ns):
        parts = [op for part in range(1, 6) for op in _state_ops(ns, f'solve_part{part}')]
        assert sorted(_state_ops(ns, 'final')) == sorted(parts)

    @pytest.mark.parametrize('part', range(1, 6))
    def test_each_part_touches_its_machines(self, ns, part):
        assert {machine for machine, _ in _state_ops(ns, f'solve_part{part}')} == MACHINES[part]

    @pytest.mark.parametrize('part, machine', [(3, 'r2'), (4, 'r1')])
    def test_the_classes_of_the_solutions_can_borrow(self, ns, part, machine):
        classes = [c for m, c in _state_ops(ns, f'solve_part{part}') if m == machine and c.startswith('tc class add')]
        assert [re.search(r'parent (\S+) classid (\S+)', c).groups() for c in classes] == \
            [('1:', '1:1'), ('1:1', '1:10'), ('1:1', '1:20')]

    def test_descriptions(self, lab):
        for name in [f'solve_part{part}' for part in range(1, 6)] + ['final']:
            description = getattr(lab.NetScheme, name)._sre_state_description
            assert set(description) == {'fr', 'en'} and description['fr'] != description['en']


class TestStripped:
    def test_no_solution_is_left(self):
        """The file given without its solutions: neither a state, nor its commands, nor an answer."""
        source = _LAB_PATH.read_bytes()
        stripped = strip_source(source, full=True).data.decode()
        for gone in ('instructor(tr(', 'cheat_answers', 'def final', 'def solve_part', 'tc class add dev {dev_shape}',
                     'action mirred egress redirect dev ifb0")'):
            assert gone in source.decode() and gone not in stripped, gone


class TestForms:
    def _forms(self, lab, data, seed):
        data = lab.Data.from_json(data.to_json())
        data.choice_seed = seed
        grade = _grade(lab, data)
        grade.reset_before_grade()
        grade.grade()
        forms = {}
        for question in grade.get_questions_ordered():
            if not getattr(question, 'fields', None):
                continue
            for lang, text in dict(question.description).items():
                for match in form_spec.FIELD_RE.finditer(text):
                    chunk = form_spec.parse_field_spec(match[1], match[2])
                    if chunk.kind == 'select':
                        forms[(chunk.name, lang)] = [value for _, value in chunk.options]
        return forms

    def test_dropdowns_are_shuffled(self, lab, data):
        written = self._forms(lab, data, 0)
        assert len(written) == 2 * len(CHOICES)
        orders = [self._forms(lab, data, seed) for seed in range(1, 13)]
        for (name, lang), values in written.items():
            assert all(sorted(o[(name, lang)]) == sorted(values) for o in orders)
            assert all(o[(name, 'fr')] == o[(name, 'en')] for o in orders)   # one order for every language
            assert len({tuple(o[(name, lang)]) for o in orders}) > 1

    def test_the_answers_are_options(self, lab, data):
        values = self._forms(lab, data, 7)
        grade = _grade(lab, data)
        grade.reset_before_grade()
        grade.grade()
        answers = {k: v for form in grade.get_cheat_answers('final').values() for k, v in json.loads(form).items()}
        for (name, _), options in values.items():
            assert answers[name] in options


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = _replay(lab, 'untouched')
        assert _totals(grade) == (0, 40) and captured['total'] == [0, 0]

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = _replay(lab, 'final', answers='final')
        assert _lost(grade) == set() and _totals(grade) == (40, 40) and captured['total'] == [40, 0]

    def test_parts_and_scopes(self, lab, tmp_pub_dir):
        grade, _, _ = _replay(lab, 'final', answers='final')
        points = {}
        for e in grade.get_grade_list():
            points[e.grade_part] = points.get(e.grade_part, 0) + e.max_grade
        assert points == PARTS
        assert {str(e.title) for e in grade.get_grade_list() if e.scope == params.EXO_EVAL_SCOPE} == CHOICES

    @pytest.mark.parametrize('part', range(1, 6))
    def test_the_answers_of_one_part(self, lab, tmp_pub_dir, part):
        """The forms of a part are filled by its own state, the others left empty."""
        grade = _replay(lab, 'final', answers=f'solve_part{part}')[0]
        lost = _lost(grade)
        assert {e.grade_part for e in grade.get_grade_list() if str(e.title) in lost} == set(PARTS) - {f'partie{part}'}

    def test_order_of_the_measurements(self, lab, tmp_pub_dir):
        """Part 4 is measured without the ingress hook of part 5, which shares its interface."""
        grade, _, _ = _replay(lab, 'final', answers='final')
        steps = {}
        for (machine, step), commands in grade.get_tests().items():
            for command, _ in commands:
                if machine == 'r1_h' and 'ffff:' in command and 'tc qdisc add' in command:
                    steps['ingress'] = step
                elif machine == 'r1_h' and 'htb' in command:
                    steps['egress'] = step
                elif machine == 'serveur1_h' and '===A' in command:
                    steps['part 4'] = step
                elif machine == 'm1_h' and f'-p {lab.GRADE_PORT_DOWNLOAD}' in command:
                    steps['download'] = step
        assert steps['egress'] < steps['part 4'] < steps['ingress'] < steps['download']


class TestShaping:
    """Part 3: `ceil` is of use only to a class that has a parent class to borrow from."""

    def test_classes_attached_to_the_root(self, lab, tmp_pub_dir):
        edit = _dump_edit('r2', (r'^class htb 1:1 root .*\n', ''), (r'^(class htb 1:[12]0) parent 1:1 ', r'\1 root '))
        assert _lost(_replay(lab, 'final', 'final', edit)[0]) == {'shape_classe_port', 'shape_classe_defaut'}

    def test_parent_of_another_rate(self, lab, tmp_pub_dir):
        edit = _dump_edit('r2', (r'^(class htb 1:1 root) rate \S+ ceil \S+', r'\1 rate 100Mbit ceil 100Mbit'))
        assert _lost(_replay(lab, 'final', 'final', edit)[0]) == {'shape_classe_port', 'shape_classe_defaut'}

    def test_one_more_level_of_classes(self, lab, tmp_pub_dir):
        edit = _dump_edit('r2', (r'^(class htb 1:1 root (.*))$', r'\1\nclass htb 1:2 parent 1:1 \2'),
                          (r'^(class htb 1:10) parent 1:1 ', r'\1 parent 1:2 '))
        grade, _, _ = _replay(lab, 'final', 'final', edit)
        assert 'shape_classe_port' not in _lost(grade) and 'shape_classe_defaut' not in _lost(grade)


class TestPriority:
    def test_classes_attached_to_the_root_are_accepted(self, lab, tmp_pub_dir):
        """The form the statement asked for before it named a parent class."""
        edit = _dump_edit('r1', (r'^class htb 1:1 root .*\n', ''), (r'^(class htb 1:[12]0) parent 1:1 ', r'\1 root '))
        assert _lost(_replay(lab, 'final', 'final', edit)[0]) == set()

    @staticmethod
    def _rule(change):
        """The mark rule of r1 as nft prints it once *change* altered its list of expressions."""
        def edit(machine, command, out):
            if machine == 'r1' and command == tc.NFT_JSON_CMD:
                document = json.loads(out)
                [rule] = [o['rule'] for o in document['nftables'] if 'rule' in o]
                change(rule['expr'])
                return json.dumps(document)
            return out
        return edit

    @staticmethod
    def _port(op, right):
        return {'match': {'op': op, 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': right}}

    @pytest.mark.parametrize('change', [
        pytest.param(lambda expr: expr[0]['match'].update(op='!='), id='every network but netA'),
        pytest.param(lambda expr: expr.insert(1, TestPriority._port('==', 5201)), id='one port'),
        pytest.param(lambda expr: expr.insert(1, TestPriority._port('==', {'set': [80, 5201]})), id='some ports'),
        pytest.param(lambda expr: expr.insert(1, TestPriority._port('!=', 22)), id='all ports but one'),
        pytest.param(lambda expr: expr.__setitem__(1, {'match': {
            'op': '!=', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'tcp'}}), id='every protocol but TCP'),
    ])
    def test_a_rule_that_leaves_traffic_out(self, lab, tmp_pub_dir, change):
        assert _lost(_replay(lab, 'final', 'final', self._rule(change))[0]) == {'prio_nft_marque'}

    @pytest.mark.parametrize('change', [
        pytest.param(lambda expr: expr.pop(1), id='every protocol'),
        pytest.param(lambda expr: expr.insert(0, {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                                            'right': 'eth0'}}), id='with the input interface'),
        pytest.param(lambda expr: expr.insert(0, {'counter': {'packets': 4, 'bytes': 240}}), id='with a counter'),
        pytest.param(lambda expr: expr.insert(0, {'match': {'op': '!=', 'left': {'meta': {'key': 'iifname'}},
                                                            'right': 'eth1'}}), id='not from another interface'),
        pytest.param(lambda expr: expr.insert(1, {'match': {
            'op': '!=', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}},
            'right': {'prefix': {'addr': '192.0.2.0', 'len': 24}}}}), id='not towards another network'),
    ])
    def test_other_right_rules(self, lab, tmp_pub_dir, change):
        assert _lost(_replay(lab, 'final', 'final', self._rule(change))[0]) == set()


class TestIngress:
    def test_ifb_left_down(self, lab, tmp_pub_dir):
        """Everything serveur1 sends is lost: part 5 pays, part 4 does not."""
        def edit(machine, command, out):
            if machine == 'r1' and command == tc.IFB_LINKS_CMD:
                assert 'UP' in out
                return out.replace(',UP,LOWER_UP', '').replace('state UP', 'state DOWN').replace('state UNKNOWN', 'state DOWN')
            if machine == 'm1_h' and f'-p {lab.GRADE_PORT_DOWNLOAD}' in command:
                return '{"error": "unable to connect to server: Connection timed out"}'
            return out
        assert _lost(_replay(lab, 'final', 'final', edit)[0]) == {'ingress_ifb', 'ingress_mesure'}

    def test_a_matchall_redirect_is_rebuilt(self, lab, tmp_pub_dir):
        """`matchall action mirred …` in place of `u32 match u32 0 0`: a right answer, also on the mirror."""
        edit = _dump_edit('r1', (r'^filter parent ffff: .*u32 chain 0 $\n', ''), (r'^filter parent ffff: .*ht divisor 1 $\n', ''),
                          (r'^(filter parent ffff: protocol )ip( pref \d+) u32 chain 0 fh 800::800 .*\n  match 0+/0+ at 0$',
                           r'\1all\2 matchall chain 0 \n\1all\2 matchall chain 0 handle 0x1 \n  not_in_hw'))
        grade, _, _ = _replay(lab, 'final', 'final', edit)
        assert _lost(grade) == set()
        [rebuilt] = [command for (machine, step), commands in grade.get_tests().items() for command, _ in commands
                     if machine == 'r1_h' and step == 5]
        assert re.search(r'tc filter add dev eth1 parent ffff: protocol all prio \d+ matchall '
                         r'action mirred egress redirect dev ifb0', rebuilt)
