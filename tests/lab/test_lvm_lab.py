"""The LVM lab (lab/sre/_DRAFT_misc/lvm.py) without a machine: what each project draws, the scripts of its states (read by
bash, the small programs of the machines run on stand-ins), what a student can read, and the real reports of four projects
replayed through grade() (tests/mock_data/lvm/: untouched, `final`, typical mistakes, other right ways)."""
import base64
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'lvm.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'lvm'

POINTS = {'part1': 18, 'part2': 14, 'part3': 14, 'part4': 16, 'part5': 16, 'part6': 12, 'part7': 10,
          'bonus_luks': 5, 'bonus_cache': 4, 'bonus_raid5': 4}
SHORT_OF_MEMORY = 'Warning: keyslot operation could fail as it requires more than available memory.'
BONUS_PARTS = {'bonus_luks', 'bonus_cache', 'bonus_raid5'}
# the machine of each part: a part never needs another one
MACHINE_OF = {'part1': 'create', 'part2': 'resize', 'part3': 'replace', 'part4': 'snapshot', 'part5': 'thin', 'part6': 'mirror',
              'part7': 'rescue', 'bonus_luks': 'create', 'bonus_cache': 'resize', 'bonus_raid5': 'mirror'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('lvm_lab_under_test', _LAB_PATH)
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

    @staticmethod
    def _room(lab, machine, letters):
        """The extents of 4 MiB of these disks in one group (the first MiB of a disk holds the metadata)."""
        return sum((lab.DISKS[machine][letter] - 1) // 4 for letter in letters)

    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again == data and again.lost_mode == data.lost_mode

    def test_every_group_and_volume_has_its_own_name(self, drawn):
        for d in drawn:
            groups = [d.create_vg, d.resize_vg, d.replace_vg, d.snapshot_vg, d.thin_vg, d.mirror_vg, d.array_vg, d.crypt_vg,
                      d.cache_vg, d.raid_vg, *d.ticket_vgs.values()]
            volumes = [d.ext_lv, d.xfs_lv, d.media_lv, d.archive_lv, d.full_lv, d.log_lv, d.docs_lv, d.home_lv, d.app_lv,
                       d.web_lv, d.thin1, d.thin2, d.mirror_lv, d.array_lv, d.crypt_lv, d.slow_lv, d.raid_lv, *d.ticket_lvs.values()]
            assert len(set(groups)) == len(groups) and len(set(volumes)) == len(volumes)
            assert not {d.pool, d.gold, d.crypt_name, d.old_name} & {*groups, *volumes}
            assert len(set(d.tickets)) == 3 and d.worn_uuid != d.kept_uuid

    def test_part_1_needs_both_disks(self, lab, drawn):
        for d in drawn:
            extents = {letter: (lab.DISKS['create'][letter] - 1) // d.create_pe for letter in 'bc'}
            assert d.ext_mib % d.create_pe == 0 and d.xfs_extents * d.create_pe >= 300      # mkfs.xfs refuses less
            assert d.xfs_extents > max(extents.values())
            assert d.xfs_extents + d.ext_mib // d.create_pe <= sum(extents.values())

    def test_part_2_fits_only_once_the_archive_is_reduced(self, lab, drawn):
        room = self._room(lab, 'resize', 'bc')
        for d in drawn:
            wanted = d.media_mib // 4 + d.full_mib // 4
            assert wanted + d.archive_mib // 4 <= room < wanted + lab.ARCHIVE_MIB // 4
            assert d.media_mib > lab.MEDIA_MIB and d.full_mib > lab.FULL_MIB and d.archive_mib < lab.ARCHIVE_MIB

    def test_part_5_promises_more_than_the_disk_and_can_grow(self, lab, drawn):
        room = self._room(lab, 'thin', 'b') * 4
        for d in drawn:
            assert d.thin1_mib + d.thin2_mib > room
            assert 75 > d.threshold                                       # fill-thin goes to 75 %
            assert d.pool_mib * (1 + d.percent / 100) ** 2 < room         # two extensions fit

    def test_the_raid_5_fits(self, lab, drawn):
        for d in drawn:
            assert d.raid_mib / 2 + 8 <= min(lab.DISKS['mirror'][letter] for letter in 'ghi')

    def test_the_given_files_are_drawn_again_identically(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        for files in (lab.app_files, lab.lost_content, lab.measures):
            assert files(again) == files(data)
        assert lab.documents(again, 'x') == lab.documents(data, 'x') != lab.documents(data, 'y')


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial_starts_every_guest_with_its_disks(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert set(ops) == set(lab.MACHINES)
        for machine, op_list in ops.items():
            conf = [json.loads(op.content) for op in op_list if getattr(op, 'filename', '') == uml.CONF_PATH]
            assert [c['disks'] for c in conf] == [lab.DISKS[machine]]
            assert _tools(op_list) == (['start', 'unplug'] if machine == 'mirror' else ['start'])
        assert _scripts(ops['create']) == []                              # blank disks

    @pytest.mark.parametrize('part', range(1, 8))
    def test_a_part_starts_again_as_at_the_beginning(self, lab, ns, part):
        machine = lab.MACHINES[part - 1]
        first = _state_ops(ns, 'initial')[machine]
        ops = _state_ops(ns, f'restart_part{part}')
        assert set(ops) == {machine}
        assert _tools(ops[machine])[0] == 'reset' and _tools(ops[machine])[1:] == _tools(first)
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

    def test_part_7_ends_with_a_reboot(self, ns):
        assert _tools(_state_ops(ns, 'solve_part7')['rescue']) == ['stop', 'start']

    def test_save_and_restore(self, lab, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        for machine in lab.MACHINES:
            assert _tools(saved[machine]) == ['pack'] and _tools(restored[machine]) == ['unpack']
            # what was mounted by hand comes back, but on the machine where this is the exercise
            assert len(_scripts(saved[machine])) == len(_scripts(restored[machine])) == (machine != 'rescue')

    def test_every_script_is_read_by_bash(self, lab, tmp_pub_dir):
        for _ in range(4):                                                # every fault of part 7 comes in one or another
            d = lab.Data.generate()
            net = lab.NetScheme(data=d, running_lab_name=_running_name())
            for state in ('initial', 'final', 'save', 'restore'):
                for machine, op_list in _state_ops(net, state).items():
                    for script in _scripts(op_list):
                        done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
                        assert done.returncode == 0, f"{state} {machine}: {done.stderr}"

    @pytest.mark.parametrize('fault', ['erased', 'twin', 'filtered', 'manual'])
    def test_a_fault_is_on_the_machine_only_when_it_is_drawn(self, lab, fault):
        marks = {'erased': 'dd if=/dev/zero of=/dev/ubdb', 'twin': f'--devices {lab.OLD_SERVER_DISK}', 'filtered': 'global_filter',
                 'manual': '--setautoactivation n'}
        d = lab.Data.generate()
        d.tickets = [fault, *[f for f in lab.TICKETS if f != fault][:2]]
        script = lab.given_rescue(d)
        assert [f for f in lab.TICKETS if marks[f] in script] == [f for f in lab.TICKETS if f in d.tickets]
        d.tickets = [f for f in lab.TICKETS if f != fault]
        assert marks[fault] not in lab.given_rescue(d) and f"/dev/{d.ticket_vgs[fault]}/" not in lab.given_rescue(d)


class TestProgramsOfTheMachines:
    """The small programs given on the machines, run here on a directory, `lvs` and `mountpoint` replaced."""

    @pytest.fixture()
    def run(self, tmp_path):
        tools = tmp_path / 'bin'
        tools.mkdir()

        def _run(script, **stand_ins):
            for name, body in {'mountpoint': 'exit 0', 'sync': ':', **stand_ins}.items():
                (tools / name).write_text(f'#!/bin/sh\n{body}\n')
                (tools / name).chmod(0o755)
            script = script.replace('/srv/', f'{tmp_path}/srv/').replace('/var/log/', f'{tmp_path}/')
            return subprocess.run([script.split('\n')[0][2:], '-c', script], capture_output=True, text=True,
                                  env={**os.environ, 'PATH': f"{tools}:{os.environ['PATH']}"})
        return _run

    @pytest.fixture()
    def app(self, lab, data, tmp_path):
        for path, content in lab.app_files(data).items():
            file = Path(f'{tmp_path}{path}')
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content)
        return tmp_path / 'srv' / data.app_lv

    def test_the_upgrade_wants_a_snapshot_first(self, lab, data, run, app):
        done = run(lab.upgrade_app(data), lvs=':')
        assert done.returncode == 1 and 'no snapshot' in done.stderr and (app / 'VERSION').read_text() == '1.4\n'

    def test_the_upgrade_breaks_the_application(self, lab, data, run, app):
        assert 'version 1.4, working, 200 orders' in run(lab.app_status(data)).stdout
        assert run(lab.upgrade_app(data), lvs='echo s').returncode == 0
        done = run(lab.app_status(data))
        assert done.returncode == 1 and 'version 2.0, BROKEN' in done.stdout
        assert run(lab.upgrade_app(data), lvs='echo s').returncode == 1     # once only

    def test_status_of_an_application_that_is_not_mounted(self, lab, data, run):
        assert run(lab.app_status(data), mountpoint='exit 1').returncode == 2

    def test_the_filling_sees_the_extension(self, lab, data, run, tmp_path):
        (tmp_path / 'srv' / data.thin1).mkdir(parents=True)
        # a pool of 300 MiB, 50 % full, 10 % more at each write, of 400 MiB once it is over 75 %
        lvs = (f'n=$(ls {tmp_path}/srv/{data.thin1} | wc -l); case "$*" in *data_percent*) echo " $((50 + 10 * n)).20";; '
               '*) [ "$n" -ge 3 ] && echo " 400.00" || echo " 300.00";; esac')
        done = run(lab.fill_thin(data), lvs=lvs, dd='for a; do case $a in of=*) : > ${a#of=};; esac; done')
        assert done.returncode == 0 and 'extended by itself: 400 MiB' in done.stdout

    def test_the_filling_stops_before_the_pool_is_full(self, lab, data, run, tmp_path):
        (tmp_path / 'srv' / data.thin1).mkdir(parents=True)
        done = run(lab.fill_thin(data), lvs='case "$*" in *data_percent*) echo " 93.00";; *) echo " 300.00";; esac', dd='exit 9')
        assert done.returncode == 1 and 'nothing more is written' in done.stderr


# ---------------------------------------------------------------------------
# the questions and the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) == (str(e.grade_part) in BONUS_PARTS)
            parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == POINTS and _totals(grade) == (0, 0)

    def test_every_question_has_a_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 18      # three of the four tickets in a project

    def test_every_ticket_has_its_question(self, lab, tmp_pub_dir):
        hashes = {}
        for fault in lab.TICKETS:
            d = lab.Data.generate()
            d.tickets = [fault, *[f for f in lab.TICKETS if f != fault][:2]]
            grade = _simulate(lab, d, _nothing, answers=None)
            assert len(grade.get_questions_ordered()) == 17
            question = [q for q in grade.get_questions_ordered() if f"/srv/{d.ticket_lvs[fault]}" in str(q.description)][0]
            assert d.ticket_vgs[fault] in str(question.description)
            hashes[fault] = question.question_hash
        assert len(set(hashes.values())) == 4

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_what_a_student_reads(self, lab, data, tmp_pub_dir, language):
        """The solutions and the one typed answer are for the instructor, a hint is shown once it is taken, and no placeholder is
        left in a text."""
        grade = _simulate(lab, data, _nothing, answers=None)
        for q in grade.get_questions_ordered():
            text = q.description.resolve(language)
            assert not re.search(r'\{[a-z_]\w*\}', text), q.question_hash
            for taken in range(4):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert 'Solution.' not in shown and data.code_word not in shown
                if 'Solution.' in text:
                    assert hint_levels(shown) == list(range(1, taken + 1)), q.question_hash

    def test_the_languages(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'}
        assert lab.title.resolve('fr').startswith('Volumes logiques avec LVM : ')

    @pytest.mark.parametrize('language, paragraphs, again', [
        ('en', ['Going back', 'When a disk dies', 'Activation at boot', 'Encryption', 'A cache'], 'Start part {} again'),
        ('fr', ['Revenir en arrière', 'Quand un disque meurt', "L'activation au démarrage", 'Le chiffrement', 'Un cache'],
         'Recommencer la partie {}')])
    def test_what_the_questions_quote_has_the_same_name_where_it_is(self, lab, data, tmp_pub_dir, language, paragraphs, again):
        """The paragraphs of the course and the states that the questions name."""
        def words(text):
            return ' '.join(text.resolve(language).split())

        grade = _simulate(lab, data, _nothing, answers=None)
        questions = ' '.join(words(q.description) for q in grade.get_questions_ordered())
        course = words(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
        for name in paragraphs:
            assert f'*{name}*' in questions and f'**{name}' in course, name
        assert f"*{again.format('N')}*" in questions
        for n in range(1, 8):
            state = getattr(lab.NetScheme, f'restart_part{n}')
            assert words(state._sre_state_description).startswith(again.format(n))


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
        """*change*: (machine, function of the text of its report)."""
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

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == (100, 13)

    def test_typical_mistakes(self, lab, tmp_pub_dir):
        """A group with the default extents, a volume of a wrong size, ext4 in place of XFS, no /etc/fstab; file systems not
        resized, a volume made again; the label left; the whole home merged; a pool extended by hand; a mirror of the old
        kind; `vgreduce --force`; repairs that do not last."""
        grade = self._replay(lab, 'wrong')
        won = {str(e.title) for e in grade.get_grade_list() if e.grade}
        assert won == {'group', 'ext4_volume', 'ext4_mounted', 'new_disk', 'worn_disk_out', 'nothing_lost', 'backup_mounted', 'pool',
                       'thin_volumes'}

    def test_other_right_ways(self, lab, tmp_pub_dir):
        """Commands other than those of the solutions; no encrypted disk, no reboot, no code word typed."""
        assert _lost(self._replay(lab, 'other')) == {'code_word', 'after_reboot', 'encrypted', 'opened_at_boot'}

    @pytest.mark.parametrize('machine, change, lost', [
        ('thin', lambda s, d: re.sub(r'(?m)^1 (\d+)$', r'0 \1', s), {'extension'}),
        ('thin', lambda s, d: s.replace(f'percent={d.percent}', 'percent=20'), {'settings'}),
        ('mirror', lambda s, d: s.replace('"sync_percent":"100.00"', '"sync_percent":"41.00"'),
         {'mirror', 'repaired', 'dead_disk_forgotten', 'array_intact', 'raid5', 'stripe_size'}),
        ('resize', lambda s, d: s.replace('writeback', 'writethrough'), {'writeback'}),
        ('snapshot', lambda s, d: s.replace('read-only', 'writeable'), {'backup_snapshot'}),
        ('replace', lambda s, d: re.sub(r'(?m)^active$', 'failed', s), {'nothing_lost'}),
        ('create', lambda s, d: s.replace('"vg_extent_size":"%d"' % (d.create_pe << 20), '"vg_extent_size":"4194304"'),
         {'extent_size', 'xfs_volume'}),
        ('create', lambda s, d: s.replace('root 600', 'root 640'), {'opened_at_boot'}),
        # what cryptsetup says when the free memory is short, though it succeeds
        ('create', lambda s, d: s.replace('root 600\n', f'root 600\n{SHORT_OF_MEMORY}\n').replace(
            '===SRE-CMD passphrase\n', f'===SRE-CMD passphrase\n{SHORT_OF_MEMORY}\n'), set()),
        ('rescue', lambda s, d: re.sub(r'(?m)^([0-9a-f-]{36})\n[0-9a-f-]{36}$', r'\1\n\1', s), {'after_reboot'}),
    ], ids=['by-hand', 'percent', 'not-in-sync', 'cache-mode', 'writeable-snapshot', 'service-stopped', 'extents',
            'key-for-all', 'short-of-memory', 'no-reboot'])
    def test_one_thing_missing(self, lab, tmp_pub_dir, machine, change, lost):
        assert _lost(self._replay(lab, 'final', (machine, change))) == lost
