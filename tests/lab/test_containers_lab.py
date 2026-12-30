"""The container lab (lab/sre/_DRAFT_misc/containers.py) without a machine: what each project draws, the scripts of its states
(read by bash), the settings of the tickets, what a student can read, and the real reports of four projects replayed through
grade() (tests/mock_data/containers/: untouched, `final`, typical mistakes, other right ways)."""
import base64
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import boxes  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'containers.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'containers'

POINTS = {'part1': 18, 'part2': 18, 'part3': 17, 'part4': 20, 'part5': 17, 'part6': 17, 'part7': 15,
          'bonus_engine': 8, 'bonus_layer': 4, 'bonus_crun': 6, 'bonus_seccomp': 4}
BONUS_PARTS = {part for part in POINTS if part.startswith('bonus_')}
# the machine of each part: a part never needs another one
MACHINE_OF = {'part1': 'spaces', 'part2': 'rootfs', 'part3': 'layers', 'part4': 'bridge', 'part5': 'limits', 'part6': 'rights',
              'part7': 'tickets', 'bonus_engine': 'spaces', 'bonus_layer': 'layers', 'bonus_crun': 'rights', 'bonus_seccomp': 'rights'}
TYPED = {'host_name_seen', 'note_seen', 'number_seen', 'deleted_word', 'kills', 'excess'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('containers_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{machine: [ops, in order]} registered by the state *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault(machine, []).extend(op_list)
    return ops


def _scripts(op_list):
    """The bash scripts these operations run in the guest."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', str(op)) for op in op_list if isinstance(op, str)]
    return [base64.b64decode(m[1]).decode() for m in found if m]


def _tools(op_list):
    """The orders given to `sre-guest`, without the scripts."""
    return [str(op).split()[1] for op in op_list if isinstance(op, str) and str(op).startswith(uml.TOOL_PATH)]


def _simulate(lab, data, outputs, answers='final'):
    """grade() pass after pass like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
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
    @pytest.fixture(scope='class')
    def drawn(self, lab):
        return [lab.Data.generate() for _ in range(300)]

    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()) == data

    def test_every_container_has_a_name_of_its_own(self, drawn):
        for d in drawn:
            names = [d.stranger, d.box1, d.box2, d.image, d.root_a, d.root_b, d.commit, d.net_a, d.net_b, d.box5, d.user_box, d.cap_box,
                     d.crun_box, *d.ticket_boxes.values()]
            assert len(set(names)) == len(names) and not {d.service, d.batch, d.stranger_program} & set(names)
            assert all(len(name) + len('v-') < 16 for name in names)                      # the name of an interface
            hosts = [d.stranger_host, d.box1_host, d.crun_host, *d.ticket_hosts.values()]
            assert len(set(hosts)) == len(hosts) and len(set(d.tickets)) == 3

    def test_the_kills_are_counted_without_a_doubt(self, drawn):
        """Each job is far above the limit of the batch, or far under."""
        for d in drawn:
            assert 3 <= d.killed <= 8 and len(d.jobs) == 12
            assert all(size >= d.batch_limit + 6 or size <= d.batch_limit - 6 for size in d.jobs)

    def test_the_capability_in_excess_explains_no_work(self, lab, drawn):
        assert not set(lab.EXCESS) & set(lab.DUTIES)
        assert {*lab.EXCESS, *lab.DUTIES, *lab.BOX_CAPABILITIES, *lab.TICKET_CAPABILITIES} <= set(boxes.CAPABILITIES)
        for d in drawn:
            assert len(d.service_capabilities) == 5 and d.excess in d.service_capabilities and len(set(d.cap_names)) == 3

    def test_the_networks_are_apart(self, drawn):
        for d in drawn:
            assert not d.nets.lan.overlaps(d.nets.boxes) and not d.nets.cable.overlaps(d.nets.lan) and not d.nets.cable.overlaps(d.nets.boxes)
            assert len({d.ips.gateway, d.ips.box_a, d.ips.box_b}) == len({d.ips.cable_host, d.ips.cable_box, d.ips.nobody}) == 3

    def test_the_table_fits_only_once_the_limit_is_right(self, lab, drawn):
        for d in drawn:
            broken, right = (lab.ticket_settings(d, lab.SMALL, broken=state)['memory'] for state in (True, False))
            assert broken < d.table * lab.MIB < right - 4 * lab.MIB

    def test_the_two_pages_differ(self, drawn):
        for d in drawn:
            assert d.page != d.new_page and d.old_release != d.new_release


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial_starts_every_guest(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert set(lab.MACHINES) | {'client'} <= set(ops) <= set(lab.MACHINES) | {'client', 'probe'}
        for machine in lab.MACHINES:
            assert _tools(ops[machine])[0] == 'start' and _scripts(ops[machine])

    @pytest.mark.parametrize('part', range(1, 8))
    def test_a_part_starts_again_as_at_the_beginning(self, lab, ns, part):
        machine = lab.MACHINES[part - 1]
        first = _state_ops(ns, 'initial')[machine]
        ops = _state_ops(ns, f'restart_part{part}')
        assert set(ops) == {machine} and _tools(ops[machine])[0] == 'reset'
        assert _scripts(ops[machine]) == _scripts(first)

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states
        assert set(lab.NetScheme.get_user_allowed_states()) == {f'restart_part{n}' for n in range(1, 8)}

    @pytest.mark.parametrize('part', sorted(MACHINE_OF))
    def test_a_solution_stays_on_its_machine(self, ns, part):
        assert set(_state_ops(ns, f'solve_{part}')) == {MACHINE_OF[part]}

    def test_final_is_every_solution(self, ns):
        final = {machine: ''.join(_scripts(op_list)) for machine, op_list in _state_ops(ns, 'final').items()}
        for part, machine in MACHINE_OF.items():
            for script in _scripts(_state_ops(ns, f'solve_{part}')[machine]):
                assert script in final[machine], part

    def test_save_and_restore(self, lab, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        for machine in lab.MACHINES:
            assert 'pack' in _tools(saved[machine]) and 'unpack' in _tools(restored[machine])

    def test_every_script_is_read_by_bash(self, lab, tmp_pub_dir):
        for _ in range(4):                                                # every fault of part 7 comes in one or another
            net = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
            for state in ('initial', 'final', 'save', 'restore'):
                for machine, op_list in _state_ops(net, state).items():
                    for script in _scripts(op_list):
                        done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
                        assert done.returncode == 0, f"{state} {machine}: {done.stderr}"

    def test_the_programs_of_the_solutions_are_read_by_sh(self, lab, data):
        for text in (lab.start_spaces(data), lab.JAIL_OUT, lab.start_rootfs(data), lab.network_script(data), lab.start_limits(data),
                     lab.start_user_box(data), lab.start_cap_box(data), lab.start_bundle(data)):
            done = subprocess.run(['sh', '-n'], input=text, capture_output=True, text=True)
            assert text.startswith('#!/bin/sh\n') and done.returncode == 0, f"{text}\n{done.stderr}"

    def test_the_root_group_gives_the_processor(self, lab, data):
        """Without a unit that asks for it, systemd takes `cpu` back from the root group, now and then between two lines of the
        file `start` of part 5: the machine asks for it, and the solution leaves the root group alone."""
        assert 'system.slice.d/cpu.conf' in lab.given_limits(data)
        assert not re.search(r'> (/sys/fs/cgroup/)?cgroup\.subtree_control', lab.start_limits(data))


class TestTickets:
    """The settings of the containers of part 7: a fault, its repair, and nothing else."""

    def test_the_repair_gives_the_right_settings(self, lab):
        d = lab.Data.generate()
        for fault in lab.TICKETS:
            broken, right = lab.ticket_settings(d, fault), lab.ticket_settings(d, fault, broken=False)
            assert broken != right, fault
            expression = re.match(r"sed -i '(.*)' ", lab.fix_ticket(d, fault).splitlines()[0])[1]
            found = json.loads(subprocess.run(['sed', expression], input=boxes.settings_text(broken), capture_output=True, text=True).stdout)
            for settings in (found, right):
                settings['capabilities'] = sorted(settings['capabilities'])
            assert found == right, fault

    def test_a_repaired_container_has_no_other_fault(self, lab):
        """Two faults never meet in one container: put right, its settings are the ordinary ones."""
        d = lab.Data.generate()
        for fault in lab.TICKETS:
            right = lab.ticket_settings(d, fault, broken=False)
            assert right['layers'] == ['/srv/image/1', '/srv/image/2', '/srv/image/3']
            assert right['mounts'][0]['type'] == 'proc' and right['capabilities'] == list(lab.TICKET_CAPABILITIES)
            assert ('network' in right) == (fault == lab.GATEWAY) and ('memory' in right) == (fault == lab.SMALL)

    def test_only_the_drawn_containers_are_on_the_machine(self, lab):
        d = lab.Data.generate()
        script = lab.given_tickets(d)
        for fault, name in d.ticket_boxes.items():
            assert (f'/srv/boxes/{name}/box.json' in script) == (fault in d.tickets)


# ---------------------------------------------------------------------------
# the questions and the grade
# ---------------------------------------------------------------------------


def _with_ticket(lab, fault):
    d = lab.Data.generate()
    d.tickets = [fault, *[f for f in lab.TICKETS if f != fault][:2]]
    return d


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) == (str(e.grade_part) in BONUS_PARTS)
            parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == POINTS and _totals(grade) == (0, 0)

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'\b[0-9a-f]{16}\b', text)
        assert len(hashes) == len(set(hashes)) == len(calls) == 22      # three of the five tickets in a project

    def test_every_ticket_has_its_question(self, lab, tmp_pub_dir):
        hashes = {}
        for fault in lab.TICKETS:
            d = _with_ticket(lab, fault)
            grade = _simulate(lab, d, _nothing, answers=None)
            assert len(grade.get_questions_ordered()) == 20
            question = [q for q in grade.get_questions_ordered() if f"box@{d.ticket_boxes[fault]}" in str(q.description)]
            assert len(question) == 1
            hashes[fault] = question[0].question_hash
        assert len(set(hashes.values())) == 5

    def test_what_a_student_reads(self, lab, tmp_pub_dir):
        """The solutions and the typed answers are for the instructor, a hint is shown once it is taken, and no placeholder is
        left in a text."""
        for fault in lab.TICKETS:
            d = _with_ticket(lab, fault)
            for q in _simulate(lab, d, _nothing, answers=None).get_questions_ordered():
                text = q.description.resolve('en')
                without = re.sub(r"@@\{[^\n]*?\}@@|awk '[^']*'", '', text)              # a form field, a program of awk
                assert not re.search(r'(?<!\$)\{[a-z_]\w*\}', without), q.question_hash
                for taken in range(4):
                    shown = keep_fragments(text, instructor=False, hints=taken)
                    assert 'Solution.' not in shown
                    for secret in (d.stranger_note, d.stranger_host, d.draft_word, f'cap_{d.excess}'):
                        assert secret not in shown, q.question_hash
                    if 'Solution.' in text:
                        assert hint_levels(shown) == list(range(1, taken + 1)), q.question_hash

    def test_the_hints_are_free(self, lab, data, tmp_pub_dir):
        questions = _simulate(lab, data, _nothing, answers=None).get_questions_ordered()
        hinted = [q for q in questions if hint_levels(q.description.resolve('en'))]
        assert len(hinted) == len(questions) - 1                              # all but the session question
        grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
        assert not getattr(lab, 'hint_penalties', None) and not grade._hints_have_a_cost()

    def test_the_course_is_the_same_for_every_project(self, lab, tmp_pub_dir):
        texts = {str(lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()).informations) for _ in range(5)}
        assert len(texts) == 1

    def test_the_questions_name_what_exists(self, lab, data, tmp_pub_dir):
        """The paragraphs of the course and the states that the questions name."""
        questions = ' '.join(q.description.resolve('en') for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered())
        course = lab.NetScheme(data=data, running_lab_name=_running_name()).informations.resolve('en')
        for name in ('Entering', 'Deleting', 'Capabilities', 'User namespace', 'no_new_privs'):
            assert re.search(rf'\*{name}\*', questions), name
            assert re.search(rf'\*\*`?{name}', course), name
        assert '*Start part N again*' in questions
        for n in range(1, 8):
            assert getattr(lab.NetScheme, f'restart_part{n}')._sre_state_description.resolve('en').startswith(f'Start part {n} again')


# ---------------------------------------------------------------------------
# real reports
# ---------------------------------------------------------------------------


def _edit(of=None, under=None, **change):
    """A change of the report of a machine: in the box named by the attribute *of* of the data, or in the dict *under* a key."""
    def edit(text, data):
        report = json.loads(text)
        target = report['boxes'][getattr(data, of)] if of else report[under]
        for name, value in change.items():
            where = target
            *path, last = name.split('__')
            for step in path:
                where = where[step]
            where[last] = value(where[last]) if callable(value) else value
        return json.dumps(report)
    return edit


class TestReplay:
    """What the grader read on a test host: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}."""

    @staticmethod
    def _captured(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        return captured, lab.Data.from_json(json.dumps(stored))

    def _replay(self, lab, kind, change=None):
        """*change*: (machine, function of the text of its report and of the data)."""
        captured, data = self._captured(lab, kind)

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            if change and machine == change[0]:
                new = change[1](out, data)
                assert new != out, "the change of the test changes nothing"
                out = new
            return out, code

        grade = _simulate(lab, data, output, answers=captured['answers'])
        if change is None:
            assert _totals(grade) == tuple(captured['total'])
        return grade

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    @pytest.mark.parametrize('kind', ['final', 'other'])
    def test_everything_right(self, lab, tmp_pub_dir, kind):
        """`final`: the solutions. `other`: a host name written in /proc, `pivot_root . .` with recursive binds and more devices,
        `defaults` and `noatime` in /etc/fstab, a layer written by a program, source NAT by address, a period of 50 ms and a memory
        in bytes, `capsh`, a filter without `errnoRet`, an engine on overlayfs, settings changed with jq."""
        grade = self._replay(lab, kind)
        assert _lost(grade) == set() and _totals(grade) == (122, 22)

    def test_typical_mistakes(self, lab, tmp_pub_dir):
        """`exec` forgotten; a file read without leaving the jail; a chroot in place of pivot_root; the layers in the wrong order, the
        mark left, nothing in /etc/fstab; everything masqueraded; a processor limit the kernel refuses; all the files given to one user, a
        capability kept, no `no_new_privs`; a fault removed with what the container needed; an engine that forgets the deletions
        and leaves its directory; devices in an archive; a memory limit in the wrong unit."""
        grade = self._replay(lab, 'wrong')
        won = {str(e.title) for e in grade.get_grade_list() if e.grade}
        assert won == {'note_seen', 'own_host_name', 'own_proc', 'own_ipc_mounts', 'unpacked', 'bridge', 'between_boxes', 'way_out',
                       'published_port', 'user_range', 'mini_layers', 'mini_isolated', 'layer_changes'}

    @pytest.mark.parametrize('machine, change, lost', [
        ('spaces', _edit('box1', hostname='spaces'), {'own_host_name'}),
        ('spaces', _edit('box1', proc_of_host=True), {'own_proc'}),
        ('spaces', _edit('box1', own__ipc=False), {'own_ipc_mounts'}),
        ('spaces', _edit(under='mini', clean=False), {'mini_status'}),
        ('rootfs', _edit(under='jail', box=True), {'nothing_of_host'}),
        ('rootfs', _edit('box2', of_host=['/old']), {'nothing_of_host'}),
        ('rootfs', _edit('box2', devices={'null': 'c 1:3', 'zero': 'c 1:5', 'urandom': 'c 1:9', 'ubda': 'b 98:0'}), {'proc_and_dev'}),
        ('rootfs', lambda s, d: s.replace('"ro",', '"rw",'), {'volume'}),
        ('limits', _edit('box5', cgroup_seen='/../../system.slice'), {'cgroup_seen'}),
        ('limits', _edit('box5', **{'limits__memory.swap.max': 'max'}), {'memory_limit'}),
        ('limits', _edit('box5', **{'limits__cpu.max': 'max 100000'}), {'cpu_limit'}),
        ('rights', _edit('user_box', uid=65534), {'user_range'}),
        ('rights', _edit(under='owners', met=lambda met: [[0, 0], *met]), {'shifted_tree'}),
        ('rights', _edit('cap_box', capabilities__CapBnd='000001ffffffffff'), {'capabilities'}),
        ('rights', _edit('cap_box', no_new_privs='0'), {'no_new_privs'}),
        ('probe', lambda s, d: s.replace(f'client: {d.ips.probe.ip}', f'client: {d.ips.gateway.ip}'), {'real_client'}),
    ], ids=['host-name', 'old-proc', 'ipc', 'left-behind', 'reads-the-host', 'old-root', 'a-disk', 'writable-volume', 'moved-too-late',
            'swap', 'no-cpu', 'nobody', 'a-file-of-root', 'bounding-set', 'privileges', 'masked-client'])
    def test_one_thing_missing(self, lab, tmp_pub_dir, machine, change, lost):
        assert _lost(self._replay(lab, 'final', (machine, change))) == lost

    @pytest.mark.parametrize('silent', sorted({*MACHINE_OF.values(), 'probe'}))
    def test_a_machine_that_says_nothing_costs_its_own_parts(self, lab, tmp_pub_dir, silent):
        """The parts are independent: only those of the machine lose points, and the typed values keep theirs."""
        grade = self._replay(lab, 'final', (silent, lambda text, data: ''))
        parts = {part for part, machine in MACHINE_OF.items() if machine == silent} or {'part4'}
        lost = {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}
        outside = {'published_port', 'real_client'}                           # read from the hidden client
        expected = {str(e.title) for e in grade.get_grade_list() if str(e.grade_part) in parts} - TYPED - outside
        assert lost == (outside if silent == 'probe' else expected)

    def test_without_the_typed_values(self, lab, tmp_pub_dir):
        captured, data = self._captured(lab, 'final')
        grade = _simulate(lab, data, lambda m, command, step: captured['outputs'][f"{m} {step}"][command], answers=None)
        assert _lost(grade) == TYPED and _totals(grade) == (107, 22)

    def test_a_box_that_is_stopped_loses_its_points_only(self, lab, tmp_pub_dir):
        def stopped(text, data):
            return json.dumps({'boxes': {data.box5: None}})
        assert _lost(self._replay(lab, 'final', ('limits', stopped))) == {'control_group', 'memory_limit', 'process_limit', 'cpu_limit',
                                                                         'cgroup_seen'}
