"""The iSCSI lab (lab/sre/_DRAFT_misc/iscsi.py) without a machine: what each project draws, the scripts of its states (read by
bash, the small programs of the machines run on stand-ins), what a student can read, and the real answers of projects replayed
through grade() (tests/mock_data/iscsi/: untouched, `final`)."""
import base64
import datetime
import importlib.util
import ipaddress
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.form_spec import FIELD_RE
from SRE.instructor_text import hint_levels, keep_fragments, set_instructor_context

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import iscsi  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'iscsi.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'iscsi'

POINTS = {'part1': 18, 'part2': 18, 'part3': 19, 'part4': 24, 'part5': 16, 'part6': 18,
          'bonus_reservation': 6, 'bonus_discard': 4, 'bonus_encryption': 4}
BONUS_PARTS = {'bonus_reservation', 'bonus_discard', 'bonus_encryption'}
TOTAL = (113, 14)
# the machines that the solution of each part changes
MACHINES_OF = {'part1': {'vault'}, 'part2': {'app'}, 'part3': {'shelf', 'mail'}, 'part4': {'db'}, 'part5': {'shelf', 'files'},
               'bonus_reservation': {'mail'}, 'bonus_discard': {'shelf', 'files'}, 'bonus_encryption': {'app'}}
# the machines that each state of the students starts again, and the server whose disks it empties
RESTARTED = {'restart_vault': {'vault'}, 'restart_app': {'app'}, 'restart_shelf': {'shelf', 'mail', 'files'}, 'restart_db': {'db'},
             'restart_depot': {'depot', 'spare'}}
BLANKED = {'restart_app': ('data', 'safe'), 'restart_db': ('base',)}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('iscsi_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


@pytest.fixture(scope='module')
def drawn(lab):
    return [lab.Data.generate() for _ in range(200)]


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _with_tickets(lab, data, tickets):
    again = lab.Data.from_json(data.to_json())
    again.tickets = list(tickets)
    return again


def _state_ops(ns, name):
    """{(step, machine): [ops, in order]} registered by the state *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return {(step, machine): op_list for step in sorted(ns._ops) for machine, op_list in ns._ops[step].items()}


def _scripts(op_list):
    """The bash scripts these operations run in the guest."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', str(op)) for op in op_list if isinstance(op, str)]
    return [base64.b64decode(m[1]).decode() for m in found if m]


def _all_scripts(ops, machine=None):
    return '\n'.join(s for (_, m), op_list in ops.items() if machine in (None, m) for s in _scripts(op_list))


def _with_files(script):
    """A script, then the files that it writes in base64."""
    return '\n'.join([script, *(base64.b64decode(b).decode() for b in re.findall(r'echo ([A-Za-z0-9+/=]{8,}) \| base64', script))])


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
    """The elements lost, a ticket under the name of its fault."""
    names = {f'ticket{n}': fault for n, fault in enumerate(grade.get_data().tickets, 1)}
    names.update({f'{ticket}_lasting': f'{fault}_lasting' for ticket, fault in list(names.items())})
    return {names.get(str(e.title), str(e.title)) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# what a project draws
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again == data and again.ip('db', 'san_b') == data.ip('db', 'san_b') and again.ips.former == data.ips.former
        assert [again.serial(role) for role in data.names] == [data.serial(role) for role in data.names]

    def test_every_disk_has_a_name_of_its_own(self, lab, drawn):
        for d in drawn:
            assert len(set(d.names.values())) == len(d.names) == sum(map(len, lab.VOLUMES.values())) + len(lab.TARGETS) + len(lab.TICKETS)
            assert set(d.sizes) == {role for roles in lab.VOLUMES.values() for role in roles} | set(lab.TICKETS)
            identifiers = [what(role) for role in d.sizes for what in (d.serial, d.fs_uuid)]
            assert len(set(identifiers)) == len(identifiers)
            assert len({iscsi.wwid(d.serial(role)) for role in d.sizes}) == len(d.sizes)

    def test_the_volumes_fit_on_their_server(self, lab, drawn):
        """With what part 5 adds, and the pool of the thin volume."""
        for d in drawn:
            for server, disks in lab.DISKS.items():
                roles = d.tickets if server == 'depot' else lab.VOLUMES[server]
                used = sum(max(d.sizes[role], d.grown.get(role, 0)) for role in roles)
                assert used + 4 * len(roles) + 16 < sum(disks.values()), server
            assert all(d.grown[role] >= d.sizes[role] + 24 and d.grown[role] % 4 == 0 for role in d.grown)

    def test_secrets_and_accounts(self, lab, drawn):

        for d in drawn:
            assert len({d.mail_user, d.shelf_user, d.spare_user}) == 3
            found = [d.mail_secret, d.shelf_secret, d.spare_secret, d.spare_wrong_secret]
            assert len({*found, d.code_word}) == 5 and all(re.fullmatch(r'[a-z]+-[a-z]+-\d{3}', secret) for secret in found)
            assert lab.WRONG not in found and sorted(d.spare_secret) == sorted(d.spare_wrong_secret)

    def test_a_secret_drawn_twice_is_drawn_again(self, lab, monkeypatch):
        """The secrets were drawn one by one, and one project in 68 000 had the same twice: the one a client proves
        itself with and the one its target answers with, which must be different (part 3).  Here the generator gives
        the same words and the same number three times, then twice the same words the other way round."""
        class Stuck(random.Random):
            words = [('amber', 'basalt')] * 3 + [('basalt', 'amber')] * 2
            numbers = [555] * 5

            def sample(self, population, k):
                if population is lab.CODE_WORDS and k == 2 and self.words:
                    return list(self.words.pop(0))
                return super().sample(population, k)

            def randrange(self, start, stop=None, step=1):
                if (start, stop) == (100, 999) and self.numbers:
                    return self.numbers.pop(0)
                return super().randrange(start, stop, step)

        monkeypatch.setattr(lab.random, 'SystemRandom', Stuck)
        d = lab.Data.generate()
        assert not Stuck.words and not Stuck.numbers                     # the five draws were made
        assert (d.spare_secret, d.spare_wrong_secret) == ('amber-basalt-555', 'basalt-amber-555')
        others = [d.code_word, d.mail_secret, d.shelf_secret]
        assert len(set(others)) == 3 and not {'amber-basalt-555', 'basalt-amber-555'} & set(others)

    def test_numbers(self, lab, drawn):
        for d in drawn:
            assert d.writer != d.reader and 'app' not in (d.writer, d.reader)
            assert len(d.tickets) == len(set(d.tickets)) == 3
            # a cut leaves time for the writes that part 4 counts
            assert 2 * d.ping + d.patience < lab.CUT_GRACE < lab.CUT_SECONDS - 5
            assert re.fullmatch(r'[0-9a-f]{6}', d.key) and d.key[0] != '0'
        assert {fault for d in drawn for fault in d.tickets} == set(lab.TICKETS)

    def test_the_old_address_is_nobody_s(self, lab, drawn):
        for d in drawn:
            former = d.ips.former.ip
            assert former in d.nets.san_a and str(former) not in {d.ip(machine) for machine in lab.TOPOLOGY['san_a']}

    def test_the_names_of_the_course_are_never_the_right_ones(self, lab, data, tmp_pub_dir):
        course = lab.NetScheme(data=data, running_lab_name=_running_name()).informations.resolve('en')
        quoted = {name for name in re.findall(r'iqn\.[\d-]+\.[\w.]+:([\w-]+)', course)} | set(re.findall(r'/(?:srv|dev/san|dev/mapper)/(\w+)', course))
        assert quoted and not quoted & {*lab.NAMES, *lab.TOPOLOGY['san_a']}
        assert not any(f'{domain}.lan' in course or f'lan.{domain}' in course for domain in lab.DOMAINS)

    def test_each_machine_knows_the_others(self, lab, data):
        for machine in lab.MEMORY:
            known = {words[1].split('.')[0]: words[0] for words in (line.split() for line in lab.hosts(data, machine).splitlines()) if len(words) > 1}
            assert 'probe' not in known and 'array' in known, machine
            for address in known.values():
                assert any(ipaddress.ip_address(address) in getattr(data.nets, net) for net in lab.TOPOLOGY), machine


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial_starts_every_guest_on_its_networks(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        for machine, memory in lab.MEMORY.items():
            conf = [json.loads(op.content) for (_, m), op_list in ops.items() if m == machine for op in op_list
                    if getattr(op, 'filename', '') == uml.CONF_PATH]
            assert len(conf) == 1 and conf[0]['disks'] == lab.DISKS.get(machine, {}) and conf[0]['mem'] == memory
            assert len(conf[0]['nets']) == len(lab._nets(machine))
        # a client logs in once the servers are ready
        assert {m for (step, m) in ops if step == 2} == set(lab.SERVERS) and {m for (step, m) in ops if step == 3} == set(lab.CLIENTS)

    def test_nothing_of_a_solution_is_given(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        text_of = {machine: _with_files(_all_scripts(ops, machine)) for machine in lab.MEMORY}
        assert 'saveconfig' not in text_of['vault'] and not any(data.target('vault') in text for text in text_of.values())
        app, db = text_of['app'], text_of['db']
        assert data.app_old_name in app and data.iqn('app') not in app and 'iscsiadm' not in app
        assert 'multipath' not in db and 'iscsiadm' not in db
        for machine, text in text_of.items():
            assert not any(secret in text for secret in (data.mail_secret, data.shelf_secret, data.key)), machine
            assert machine == 'array' or data.code_word not in text, machine

    @pytest.mark.parametrize('state', RESTARTED)
    def test_a_part_starts_again_as_at_the_beginning(self, lab, data, ns, state):
        first, ops = _state_ops(ns, 'initial'), None
        first = {machine: _all_scripts(first, machine) for machine in lab.MEMORY}
        ops = _state_ops(ns, state)
        machines = {m for _, m in ops}
        assert machines == RESTARTED[state] | ({'array'} if state in BLANKED else set())
        for machine in RESTARTED[state]:
            assert _all_scripts(ops, machine) == first[machine]
            assert any('reset' in str(op) for (_, m), op_list in ops.items() if m == machine for op in op_list), machine
        emptied = _all_scripts(ops, 'array')
        assert set(re.findall(r'of=(\S+)', emptied)) == {data.device(role) for role in BLANKED.get(state, ())}

    def test_a_disk_is_emptied_once_its_client_has_stopped(self, ns):
        for state in BLANKED:
            ops = _state_ops(ns, state)
            client, = RESTARTED[state]
            stopped = min(step for (step, m), op_list in ops.items() if m == client and any('reset' in str(op) for op in op_list))
            used = max(step for step, m in ops if m == client)
            assert stopped < min(step for step, m in ops if m == 'array') < used

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states
        assert set(lab.NetScheme.get_user_allowed_states()) == {*RESTARTED, 'cut_san_b'}

    @pytest.mark.parametrize('part', MACHINES_OF)
    def test_a_solution_stays_on_the_machines_of_its_part(self, ns, part):
        assert {machine for _, machine in _state_ops(ns, f'solve_{part}')} == MACHINES_OF[part]

    def test_the_solution_of_a_ticket_is_on_one_side_or_the_other(self, lab, data):
        for fault in lab.TICKETS:
            machines = {machine for _, machine, _ in lab.solve_ticket(data, fault)}
            assert machines == ({'depot', 'spare'} if fault in (lab.RENAMED, lab.PROTECTED) else {'spare'}), fault

    def test_final_is_every_solution(self, ns):
        final = _state_ops(ns, 'final')
        for part in (*MACHINES_OF, 'part6'):
            for (_, machine), op_list in _state_ops(ns, f'solve_{part}').items():
                for script in _scripts(op_list):
                    assert script in _all_scripts(final, machine), part

    def test_the_servers_change_before_their_clients(self, lab, ns):
        steps = {}
        for (step, machine), op_list in _state_ops(ns, 'final').items():
            if _scripts(op_list):
                steps.setdefault(machine, set()).add(step)
        assert max(max(steps[m]) for m in ('shelf', 'depot') if m in steps) < min(min(steps[m]) for m in lab.CLIENTS if m in steps)

    def test_the_cut_comes_once_the_disk_has_its_two_paths(self, lab, ns):
        for state in ('final', 'solve_part4'):
            ops = _state_ops(ns, state)
            cut, = [step for (step, m), op_list in ops.items() if m == 'db' for op in op_list if lab.CUT_TOOL in str(op) and not _scripts([op])]
            assert cut > max(step for (step, m), op_list in ops.items() if m == 'db' and _scripts(op_list))

    def test_the_cut_of_the_students_does_not_hold_the_state(self, lab, ns):
        (_, machine), = ops = _state_ops(ns, 'cut_san_b')
        command, = next(iter(ops.values()))
        assert machine == 'db' and str(command).startswith('setsid -f ') and f'{lab.CUT_TOOL} {lab.CUT_SECONDS}' in str(command)

    def test_save_and_restore(self, lab, ns):
        def order(ops, word):
            return {m: step for (step, m), op_list in ops.items() if any(str(op) == f'{uml.TOOL_PATH} {word}' for op in op_list)}
        saved, restored = order(_state_ops(ns, 'save'), 'pack'), order(_state_ops(ns, 'restore'), 'unpack')
        assert lab.allow_save_restore and set(saved) == set(restored) == set(lab.MEMORY)
        # what a client keeps in memory reaches its disk; it finds its servers when it boots
        assert max(saved[m] for m in lab.CLIENTS) < min(saved[m] for m in lab.SERVERS)
        assert max(restored[m] for m in lab.SERVERS) < min(restored[m] for m in lab.CLIENTS)

    def test_every_script_is_read_by_bash(self, lab, data, tmp_pub_dir):
        texts = set()
        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:]):
            net = lab.NetScheme(data=_with_tickets(lab, data, tickets), running_lab_name=_running_name())
            for state in ('initial', 'final', *RESTARTED):
                for (_, machine), op_list in _state_ops(net, state).items():
                    texts.update((machine, script) for script in _scripts(op_list))
        assert len(texts) > 25
        for machine, script in texts:
            done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
            assert done.returncode == 0, f"{machine}: {done.stderr}"

    def test_a_fault_is_there_only_when_it_is_drawn(self, lab, data):
        marks = {lab.RENAMED: lambda d, depot, spare: d.spare_old_name in depot,
                 # the whole address: 10.0.0.1 is also the beginning of 10.0.0.17, an address the project may have
                 lab.MOVED: lambda d, depot, spare: re.search(rf'\b{re.escape(str(d.ips.former.ip))}\b', spare),
                 lab.SECRET: lambda d, depot, spare: d.spare_wrong_secret in spare,
                 lab.MANUAL: lambda d, depot, spare: "'node.startup' -v 'manual'" in spare,
                 lab.DEVICE: lambda d, depot, spare: re.search(r'/dev/sd[a-z] ', spare) is not None,
                 lab.PROTECTED: lambda d, depot, spare: '"write_protect": true' in depot}
        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:], lab.TICKETS[1:4]):
            d = _with_tickets(lab, data, tickets)
            depot, spare = _with_files(lab.given_depot(d)), _with_files(lab.given_spare(d))
            assert {fault for fault in lab.TICKETS if marks[fault](d, depot, spare)} == set(tickets)


class TestProgramsOfTheMachines:
    """The tool that cuts the network and the count of the writes, run here on stand-ins."""

    def _cut(self, lab, tmp_path, seconds='0'):
        log = tmp_path / 'log'
        for name, body in {'flock': f'exit $(cat {tmp_path}/busy 2>/dev/null || echo 0)', 'tc': f'echo tc "$@" >> {log}', 'sleep': f'echo sleep "$1" >> {log}',
                           'guest': f'echo "$2" | sed "s/.*echo \\([a-z]*\\) .*/note \\1/" >> {log}'}.items():
            (tmp_path / name).write_text(f'#!/bin/sh\n{body}\n')
            (tmp_path / name).chmod(0o755)
        script = lab.CUT_SCRIPT.replace(uml.TOOL_PATH, str(tmp_path / 'guest')).replace('/run/cut-san-b.lock', str(tmp_path / 'lock'))
        done = subprocess.run(['sh', '-c', script, 'cut', seconds], capture_output=True, text=True, env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
        assert done.returncode == 0, done.stderr
        return log.read_text().splitlines() if log.exists() else []

    def test_a_cut_is_noted_and_ends(self, lab, tmp_path):
        assert self._cut(lab, tmp_path, '7') == ['note begin', 'tc qdisc replace dev eth1 root blackhole', 'sleep 7',
                                                 'tc qdisc del dev eth1 root', 'note end']

    def test_one_cut_at_a_time(self, lab, tmp_path):
        (tmp_path / 'busy').write_text('1')
        assert self._cut(lab, tmp_path) == []

    @pytest.mark.parametrize('cuts, expected', [
        ('', ''),                                                   # nothing was cut
        ('begin 1000\n', ''),                                       # not finished
        ('begin 1000\nend 1045\n', '3'),                            # 1030, 1040, 1045
        ('begin 1000\nend 1045\nbegin 2000\n', '3'),                # the last whole one
        ('begin 1000\nend 1045\nbegin 2000\nend 2045\n', '1'),
        ('end 990\nbegin 2000\nend 2045\n', '1'),
    ])
    def test_the_writes_of_the_last_whole_cut(self, lab, tmp_path, cuts, expected):
        (tmp_path / 'cuts').write_text(cuts)
        (tmp_path / 'ticks').write_text('\n'.join(f'{t} line' for t in (999, 1000, 1029, 1030, 1040, 1045, 1046, 2000, 2029, 2031, 2050)) + '\n')
        command = lab.ticks_cmd(str(tmp_path)).replace(lab.CUTS, str(tmp_path / 'cuts'))
        assert subprocess.run(['bash', '-c', command], capture_output=True, text=True).stdout.strip() == expected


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

    @pytest.mark.parametrize('state', ['final', 'solve_part2'])
    def test_the_code_word_alone(self, lab, data, tmp_pub_dir, state):
        assert _totals(_simulate(lab, data, _nothing, answers=state)) == (3, 0)

    def test_the_code_word_has_a_box(self, lab, data, tmp_pub_dir):
        questions = _simulate(lab, data, _nothing, answers=None).get_questions_ordered()
        assert [name for q in questions for name, _ in FIELD_RE.findall(q.description.resolve('en'))] == ['code']

    @pytest.mark.parametrize('output', ['', '{}', '[]', '{"targets": 3}', 'cat: /etc/x: No such file or directory\n', '===SRE-CMD running\nx\n'])
    def test_answers_that_make_no_sense(self, lab, data, tmp_pub_dir, output):
        assert _totals(_simulate(lab, data, lambda *_: (output, 0), answers=None)) == (0, 0)

    def test_every_question_has_a_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 24      # three of the six tickets in a project

    def test_every_ticket_has_its_question(self, lab, data, tmp_pub_dir):
        hashes = {}
        for fault in lab.TICKETS:
            d = _with_tickets(lab, data, [fault, *[f for f in lab.TICKETS if f != fault][:2]])
            questions = _simulate(lab, d, _nothing, answers=None).get_questions_ordered()
            assert len(questions) == 21
            hashes[fault], = [q.question_hash for q in questions if f"{d.place(fault)}`" in q.description.resolve('en')]
        assert len(set(hashes.values())) == 6

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_a_ticket_does_not_tell_its_fault(self, lab, data, tmp_pub_dir, language):
        """The three titles are the same words, and the place of a ticket says nothing."""
        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:]):
            d = _with_tickets(lab, data, tickets)
            texts = [keep_fragments(q.description.resolve(language), instructor=False, hints=0) + q.title.resolve(language)
                     for q in _simulate(lab, d, _nothing, answers=None).get_questions_ordered()]
            for fault in tickets:
                text, = [t for t in texts if f'{d.place(fault)}`' in t]
                assert not {d.spare_old_name, str(d.ips.former.ip), d.spare_wrong_secret} & set(re.findall(r'[\w.:-]+', text)), fault

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_what_a_student_reads(self, lab, data, tmp_pub_dir, language):
        """The solutions and the one typed answer are for the instructor, a hint is shown once it is taken, and no placeholder is
        left in a text."""
        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:]):
            d = _with_tickets(lab, data, tickets)
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # a project in instructor mode
                grade = _simulate(lab, d, _nothing, answers=None)
            set_instructor_context(False)
            texts = {q.question_hash: q.description.resolve(language) for q in grade.get_questions_ordered()}
            assert [h for h, text in texts.items() if 'Solution.' not in text] == [next(iter(texts))]      # the first one presents the session
            assert d.code_word in ''.join(texts.values())
            for question, text in texts.items():
                assert not re.search(r'(?<!@@)(?<!\$)\{[a-z_]\w*\}(?!@@)', text), question
                for taken in range(4):
                    shown = keep_fragments(text, instructor=False, hints=taken)
                    assert 'Solution.' not in shown and d.code_word not in shown
                    if 'Solution.' in text:
                        assert hint_levels(shown) == list(range(1, taken + 1)), question

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_what_a_solution_types(self, lab, data, tmp_pub_dir, language):
        """A disk comes a moment after the login, and `mount` says nothing of a missing disk when its line has nofail; a discovery without
        `-o new` starts the records of the server again from nothing, those of the other questions included."""
        logins, discoveries = 0, 0
        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:]):
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # with the solutions
                grade = _simulate(lab, _with_tickets(lab, data, tickets), _nothing, answers=None)
            set_instructor_context(False)
            for question in grade.get_questions_ordered():
                text = question.description.resolve(language)
                for block in re.findall(r'(?ms)^```\n(.*?)^```', text):
                    lines = block.splitlines()
                    for line, following in zip(lines, lines[1:] + ['']):
                        if line.endswith('--login'):
                            logins += 1
                            assert not following or following.startswith(('sleep 2', 'iscsiadm', 'multipath', 'systemctl enable')), following
                        if ' -m discovery ' in line and line.split(' -p ')[1].split()[0] in (str(data.ip('array')), str(data.ip('depot'))) and data.target('base') not in block:
                            discoveries += 1
                            assert line.endswith(' -o new'), line
        assert logins >= 20 and discoveries >= 5

    def test_the_hints_cost_nothing(self, lab, data, tmp_pub_dir):
        """The points and the total of every element are the same with every level taken as with none."""
        from SRE.hints import entry
        totals = []
        for taken in (False, True):
            grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
            grade._default_language = lab.default_language
            grade.reset_before_grade()
            grade.grade()
            if taken:
                grade._hints = [entry(q.question_hash, level) for q in grade.get_questions_ordered() for level in (1, 2, 3)]
                grade.reset_before_grade()
                grade.grade()
            totals.append([(str(e.title), e.grade, e.max_grade) for e in grade.get_grade_list()])
        assert totals[0] == totals[1] and len(totals[0]) == 39

    def test_the_sections_that_the_questions_quote_exist(self, lab):
        text = _LAB_PATH.read_text()
        assert set(re.findall(r'@@ref:(\w+)@@', text)) <= set(re.findall(r'tag="(\w+)"', text))

    def test_the_languages(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'} and lab.default_language == 'en'
        assert lab.title.resolve('fr').startswith('iSCSI : disques par le réseau, ')

    def test_both_languages_type_the_same_commands(self, lab, data, tmp_pub_dir):
        """The blocks of code of a question, hints and solution included, are the same but for the words that stand for a value."""
        def blocks(text):
            return re.sub(r'\bNOM\b', 'NAME', re.sub(r'\bVALEUR\b', 'VALUE', '\n'.join(re.findall(r'(?ms)^```\n(.*?)^```', text))))

        for tickets in (lab.TICKETS[:3], lab.TICKETS[3:]):
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # with the solutions
                grade = _simulate(lab, _with_tickets(lab, data, tickets), _nothing, answers=None)
            set_instructor_context(False)
            texts = [q.description for q in grade.get_questions_ordered()]
            assert sum(bool(blocks(text.resolve('en'))) for text in texts) >= 15
            for text in texts:
                assert blocks(text.resolve('fr')) == blocks(text.resolve('en'))

    @pytest.mark.parametrize('language, cut, again', [
        ('en', 'The network san_b fails under db for 45 seconds', 'Start ... again'),
        ('fr', 'Le réseau san_b tombe en panne sous db pendant 45 secondes', 'Recommencer avec ...')])
    def test_the_states_that_the_questions_name(self, lab, data, tmp_pub_dir, language, cut, again):
        def words(text):
            return ' '.join(text.resolve(language).split())

        questions = ' '.join(words(q.description) for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered())
        assert f'**{cut}**' in questions and f'*{again}*' in questions
        assert words(lab.NetScheme.cut_san_b._sre_state_description).startswith(cut)
        for state in RESTARTED:
            described = words(getattr(lab.NetScheme, state)._sre_state_description)
            assert re.match(re.escape(again).replace(r'\.\.\.', '[a-z, ]+'), described), state

    @pytest.mark.parametrize('language, quoted', [('en', 'How long a failure lasts'), ('fr', 'Combien de temps dure une panne')])
    def test_the_paragraph_that_a_question_names(self, lab, data, tmp_pub_dir, language, quoted):
        questions = ' '.join(q.description.resolve(language) for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered())
        course = lab.NetScheme(data=data, running_lab_name=_running_name()).informations.resolve(language)
        assert f'*{quoted}*' in questions and re.search(rf'(?m)^###.* {quoted}$', course)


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
        """*change*: (machine, function of the text of its answer and of the data)."""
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
        assert _lost(grade) == set() and _totals(grade) == TOTAL

    def test_another_right_way(self, lab, tmp_pub_dir):
        """A real project (Podman) done otherwise than the solutions, nothing lost: LUNs made in another order and another mapped number, a label or
        a by-path name in place of the UUID, other mount options, a unit stopped in place of umount, `find_multipaths strict` with the disk added by
        hand, path_selector in `defaults`, the UUID of the file system for the mount on the map, a rescan through /sys, the option discard in place
        of the timer, `--register-ignore`, another key file."""
        grade = self._replay(lab, 'other')
        assert _lost(grade) == set() and _totals(grade) == TOTAL

    def test_the_usual_mistakes(self, lab, tmp_pub_dir):
        """A real project (Podman) where the solutions were typed with what students forget: the default portal left, both disks given to the
        reader, the service of the target not enabled; a session that is not automatic, /dev/sdX in fstab; a mutual account on one side;
        no_path_retry in `defaults` and no fast_io_fail_tmo; no resize2fs, no partx; tickets repaired until the next boot; a reservation
        without aptpl, fstrim on a disk that frees nothing, no _netdev in crypttab.  The points of the rest stay."""
        grade = self._replay(lab, 'wrong')
        tickets = grade.get_data().tickets
        assert _lost(grade) - {t + end for t in tickets for end in ('', '_lasting')} == {
            'portal', 'reader', 'at_boot', 'session', 'mounted', 'rebooted', 'code_word', 'mutual_client', 'policy', 'delays', 'plain_fs', 'parted_fs',
            'reserved_lasting', 'trimmed', 'trimmed_again', 'encrypted', 'encrypted_at_boot'}
        assert {f'{t}_lasting' for t in tickets} <= _lost(grade)

    @pytest.mark.parametrize('machine, old, new, lost', [
        # the service of the boot, the record, the mount
        ('app', r'(?m)^(===SRE-CMD units\n)enabled$', r'\1disabled', {'session', 'rebooted', 'encrypted_at_boot'}),
        ('mail', r'(?m)^(===SRE-CMD units\n)enabled$', r'\1disabled', {'chap_client', 'mutual_client'}),
        ('db', r'(?m)^(===SRE-CMD units\nenabled\nenabled\n)enabled$', r'\1disabled', {'map', 'policy', 'on_the_map', 'through_the_cut'}),
        ('app', r'(?m)^(/dev/sd\w /srv/\w+ ext4) rw', r'\1 ro', {'mounted', 'rebooted'}),
        ('app', r'(?m)^LABEL=\w+', '/dev/sda', {'mounted', 'rebooted'}),
        ('app', r'(?m)^(LABEL=\w+ \S+ ext4) _netdev', r'\1 defaults', {'mounted', 'rebooted'}),
        ('app', r'(?m)^(\S+ UUID=\S+ \S+) _netdev', r'\1 luks', {'encrypted_at_boot'}),
        ('app', r'InitiatorName=\S+', 'InitiatorName=iqn.2000-01.org.example:x', {'name'}),
        # a path, a delay, the policy
        ('db', r'(?m)^(\S*session2/recovery_tmo):\d+', r'\1:120', {'delays'}),
        ('db', r'noop_out_interval = \d+', 'noop_out_interval = 5', {'delays'}),
        ('db', r'"queueing" : "\d+ chk"', '"queueing" : "on"', {'policy'}),
        ('db', r'"selector" : "[\w-]+ 0"', '"selector" : "service-time 0"', {'policy'}),
        ('db', r'(?m)^(===SRE-CMD ticks\n)\d+$', r'\g<1>2', {'through_the_cut'}),
        ('db', r'(?m)^(===SRE-CMD ticks\n)\d+$', r'\1', {'through_the_cut'}),
        # one side of CHAP
        ('mail', r'(?m)^(\S+/username_in):\S+', r'\1:(null)', {'mutual_client'}),
        ('mail', r'(?m)^(\S+/username):\S+', r'\1:(null)', {'chap_client'}),
        # nothing was saved
        ('vault', r'(?m)^enabled$', 'disabled', {'at_boot'}),
        ('shelf', r'(?m)^enabled$', 'disabled', {'access_at_boot', 'trimmed_again'}),
        ('depot', r'(?m)^enabled$', 'disabled', {'TICKETS_LASTING'}),
        # the reservation in the memory of the server only
        ('shelf', r'(?m)^sa_res_key=.*$', '', {'reserved_lasting'}),
        ('shelf', r'(?m)^res_type=05$', 'res_type=01', {'reserved_lasting'}),
        ('files', r'(?m)^(===SRE-CMD timer\n)enabled$', r'\1disabled', {'trimmed_again'}),
        ('files', r'(?m)^(Block count:\s+)\d+', r'\g<1>10', {'plain_fs'}),
        ('files', r'(?m)^(data\s+=\s+bsize=\d+\s+blocks=)\d+', r'\g<1>10', {'parted_fs'}),
    ])
    def test_one_thing_wrong(self, lab, tmp_pub_dir, machine, old, new, lost):
        grade = self._replay(lab, 'final', (machine, lambda text, d: re.sub(old, new, text)))
        if lost == {'TICKETS_LASTING'}:
            lost = {f'{fault}_lasting' for fault in grade.get_data().tickets}
        assert _lost(grade) == lost

    REFUSED = {'login': False, 'status': '0202', 'error': 'x'}
    SILENT = {'login': False, 'error': 'timeout'}

    @pytest.mark.parametrize('job, answer, lost', [
        # somebody else comes in; a silence is no refusal
        ('vault_stranger', {'login': True, 'luns': {}}, {'nobody_else'}),
        ('vault_stranger', SILENT, {'nobody_else'}),
        ('mail_stranger', {'login': True, 'luns': {}}, {'closed', 'access_at_boot'}),
        ('mail_stranger_chap', SILENT, {'closed', 'access_at_boot'}),
        ('mail_plain', {'login': True, 'luns': {}}, {'chap_target', 'access_at_boot'}),
        ('mail_wrong', {'login': True, 'luns': {}}, {'chap_target', 'access_at_boot'}),
        ('vault_list_b', {'login': True, 'targets': {}}, {'portal', 'at_boot'}),
        ('vault_list_b', SILENT, {'portal', 'at_boot'}),
        ('vault_writer', REFUSED, {'writer', 'at_boot'}),
        ('vault_reader', REFUSED, {'reader', 'at_boot'}),
        ('safe', REFUSED, {'encrypted', 'encrypted_at_boot'}),
        ('growth', REFUSED, {'plain_disk', 'plain_fs', 'parted_disk', 'parted_fs'}),
        ('cluster', REFUSED, {'reserved', 'reserved_lasting'}),
    ])
    def test_one_answer_of_a_server(self, lab, tmp_pub_dir, job, answer, lost):
        def change(text, d):
            found = json.loads(text)
            assert job in found
            return json.dumps({**found, job: answer})
        assert _lost(self._replay(lab, 'final', ('probe', change))) == lost

    def test_another_host_has_a_key_too(self, lab, tmp_pub_dir):
        def change(text, d):
            found = json.loads(text)
            lun, = [lun for lun in found['cluster']['luns'].values() if lun['keys']]
            lun['keys'].append('0' * 15 + '1')
            return json.dumps(found)
        assert _lost(self._replay(lab, 'final', ('probe', change))) == {'reserved', 'reserved_lasting'}

    def test_the_same_boot(self, lab, tmp_pub_dir):
        def change(text, d):
            first, second = re.search(r'===SRE-CMD boots\n(\S+)\n(\S+)\n', text).groups()
            return text.replace(second, first)
        assert _lost(self._replay(lab, 'final', ('app', change))) == {'rebooted'}
