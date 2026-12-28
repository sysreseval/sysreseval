"""The NFS lab (lab/sre/_DRAFT_misc/nfs.py) without a machine: what each project draws, the scripts of its states (read by bash,
the small programs of the machines run on stand-ins), what a student can read, and the real answers of projects replayed
through grade() (tests/mock_data/nfs/: untouched, `final`)."""
import base64
import datetime
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.form_spec import FIELD_RE
from SRE.instructor_text import hint_levels, keep_fragments, set_instructor_context

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import nfs  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'nfs.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'nfs'

POINTS = {'part1': 20, 'part2': 18, 'part3': 16, 'part4': 20, 'part5': 16, 'part6': 20, 'part7': 12,
          'bonus_tls': 6, 'bonus_autofs': 5, 'bonus_quota': 4}
BONUS_PARTS = {'bonus_tls', 'bonus_autofs', 'bonus_quota'}
# the machines whose state each part changes: the terminals its question names
MACHINES_OF = {'part1': {'files'}, 'part2': {'pc1'}, 'part3': {'pc2'}, 'part4': {'depot', 'gw'}, 'part5': {'ledger', 'pc1', 'pc2'},
               'part6': {'vault', 'pc2'}, 'part7': {'attic'}, 'bonus_tls': {'files', 'pc1'}, 'bonus_autofs': {'pc2'},
               'bonus_quota': {'ledger'}}
RESTARTED = ('pc1', 'pc2', 'nas', 'files', 'depot', 'ledger', 'vault', 'attic')


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nfs_lab_under_test', _LAB_PATH)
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
    def drawn(self, lab, data):
        """Many draws, with the certificate of one of them (a key takes a tenth of a second)."""
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(lab, 'generate_ca_pem', lambda *a, **k: (data.ca_cert, data.ca_key))
            return [lab.Data.generate() for _ in range(200)]

    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again == data and again.realm == data.realm and again.ip('files', 'workshop') == data.ip('files', 'workshop')

    def test_every_share_and_every_person_has_its_own_name(self, drawn):
        for d in drawn:
            shares = [d.open_share, d.admin_share, d.drop_share, d.v3_share, d.auto_share, d.user_share, d.studio, d.tree_a, d.tree_b,
                      d.books, d.secret_share, d.tls_share, d.quota_share, *d.ticket_shares.values()]
            assert len(set(shares)) == len(shares) == 18
            assert len(d.uids) == 11 and len({*d.uids.values(), d.code_uid}) == 12
            assert len({d.mountd_port, d.statd_port, d.lockd_port}) == 3 and d.team_gid != d.team_wrong_gid
            assert len(set(d.tickets)) == 3 and d.team not in d.uids

    def test_the_numbers_of_the_course_are_never_the_right_ones(self, lab, drawn, tmp_pub_dir):
        course = lab.NetScheme(data=drawn[0], running_lab_name=_running_name()).informations.resolve('en')
        names = {w for line in course.splitlines() for w in re.findall(r'/(?:srv|mnt|home)/(\w+)', line)}
        assert names and not names & {*lab.SHARES, *lab.USERS, *lab.TEAMS}
        for d in drawn:
            assert not any(str(port) in course for port in (d.mountd_port, d.statd_port, d.lockd_port))
            assert f'timeo={d.patience * 10 // 4},retrans=3' not in course and f'idle-timeout={d.idle}' not in course

    def test_the_delay_of_part_5_has_a_whole_number(self, lab, drawn):
        for d in drawn:
            mount = nfs.parse_mounts(f'a:/b /c nfs {lab.soft_options(d)} 0 0')[0]
            assert mount.patience == d.patience and mount.soft and mount.version == '3'

    def test_the_group_that_matters_is_after_the_sixteen_first(self, lab, drawn):
        for d in drawn:
            script = lab._many_groups(d)
            groups = [int(g) for g in re.findall(r'groupadd -g (\d+) project', script)]
            assert len(groups) == lab.MANY_GROUPS > 17 and max(groups) == d.members_gid == groups[-1]
            assert not {*groups} & {*d.uids.values(), d.team_gid, d.team_wrong_gid, d.code_uid}

    def test_each_machine_knows_the_address_of_its_own_network(self, lab, data):
        for machine in ('pc1', 'pc2', 'depot', 'kdc'):
            known = {words[2]: words[0] for words in (line.split() for line in lab.hosts(data, machine).splitlines())}
            net = lab._nets(machine)[0]
            for other in {*lab.TOPOLOGY[net]} - {'probe'}:
                assert ipaddress.ip_address(known[other]) in getattr(data.nets, net), (machine, other)
            assert 'probe' not in known
        for line in lab.hosts(data, 'pc1').splitlines():             # the full name first: Kerberos and TLS ask for it
            assert line.split()[1] == f'{line.split()[2]}.{data.domain}'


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
        # a client mounts, and the probe asks for its key, once the servers are ready
        assert {m for (step, m) in ops if step == 3} == set(lab.CLIENTS) and {m for (step, m) in ops if step == 2} == set(lab.SERVERS)

    def test_nothing_of_a_solution_is_given(self, lab, data, ns):
        given = _all_scripts(_state_ops(ns, 'initial'), 'files')
        assert '/etc/exports' not in given and 'nfs-server' not in given
        for machine in ('depot', 'vault'):
            assert 'nfs-server' not in _all_scripts(_state_ops(ns, 'initial'), machine)

    @pytest.mark.parametrize('machine', RESTARTED)
    def test_a_machine_starts_again_as_at_the_beginning(self, lab, ns, machine):
        first = _all_scripts(_state_ops(ns, 'initial'), machine)
        ops = _state_ops(ns, f'restart_{machine}')
        others = {'pc1', 'pc2'} if machine in lab.SERVERS else set()       # what they had mounted from it is stale
        assert {m for _, m in ops} == {machine} | others | ({'gw'} if machine == 'depot' else set())
        assert {step for step, m in ops if m in others and 'umount' in _all_scripts({(step, m): ops[step, m]}, m)} == ({3} if others else set())
        assert _all_scripts(ops, machine) == first
        assert any('reset' in str(op) for op_list in ops.values() for op in op_list)

    @pytest.mark.parametrize('server', ['nas', 'attic'])
    def test_what_a_client_leaves_and_mounts_again(self, lab, data, tmp_path, server):
        """The script itself, `umount` and `mount` replaced."""
        address, other = data.ip(server, 'office'), data.ip('ledger', 'office')
        (tmp_path / 'mounts').write_text(
            f"/dev/ubda / ext4 rw 0 0\n"
            f"x:/srv/a /mnt/a nfs rw,vers=3,addr={address} 0 0\n"
            f"x:/srv/b /mnt/b nfs4 rw,vers=4.2,clientaddr=1.1.1.1,local_lock=none,addr={address} 0 0\n"
            f"x:/srv/b/in /mnt/b/in nfs4 rw,addr={address} 0 0\n"
            f"x:/srv/c /mnt/c nfs rw,addr={other} 0 0\n"
            f"x:/srv/d /mnt/d nfs rw,addr={address}1 0 0\n"
            f"systemd-1 /mnt/e autofs rw 0 0\nx:/srv/e /mnt/e nfs4 rw,addr={address} 0 0\n")
        for name, status in (('umount', 0), ('mount', 32), ('tac', None), ('timeout', None)):
            body = {'tac': "sed '1!G;h;$!d' \"$1\"", 'timeout': 'shift; exec "$@"'}.get(name, f'echo {name} "$@" >> {tmp_path}/log; exit {status}')
            (tmp_path / name).write_text(f'#!/bin/sh\n{body}\n')
            (tmp_path / name).chmod(0o755)
        script = lab.mount_again(data, server).replace('/proc/mounts', str(tmp_path / 'mounts'))
        done = subprocess.run(['bash', '-e'], input=script, capture_output=True, text=True, env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
        assert done.returncode == 0, done.stderr
        assert (tmp_path / 'log').read_text().splitlines() == [
            'umount -i -l /mnt/e', 'umount -i -l /mnt/b/in', 'mount -o retry=0 /mnt/b/in', 'umount -i -l /mnt/b', 'mount -o retry=0 /mnt/b',
            'umount -i -l /mnt/a', 'mount -o retry=0 /mnt/a']

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states
        assert set(lab.NetScheme.get_user_allowed_states()) == {f'restart_{machine}' for machine in RESTARTED}

    @pytest.mark.parametrize('part', sorted(MACHINES_OF))
    def test_a_solution_stays_on_the_machines_of_its_part(self, ns, part):
        assert {machine for _, machine in _state_ops(ns, f'solve_{part}')} == MACHINES_OF[part]

    def test_final_is_every_solution(self, ns):
        final = _state_ops(ns, 'final')
        for part in MACHINES_OF:
            for (_, machine), op_list in _state_ops(ns, f'solve_{part}').items():
                for script in _scripts(op_list):
                    assert script in _all_scripts(final, machine), part

    def test_the_servers_are_repaired_before_their_clients(self, ns):
        steps = {}
        for (step, machine), op_list in _state_ops(ns, 'final').items():
            if _scripts(op_list):
                steps.setdefault(machine, set()).add(step)
        assert max(max(steps[m]) for m in ('files', 'ledger', 'vault')) < min(min(steps[m]) for m in ('pc1', 'pc2'))

    def test_save_and_restore(self, lab, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')

        def order(ops, word):
            return {m: step for (step, m), op_list in ops.items() if any(str(op) == f'{uml.TOOL_PATH} {word}' for op in op_list)}
        assert set(order(saved, 'pack')) == set(order(restored, 'unpack')) == set(lab.MEMORY)
        steps = order(restored, 'unpack')
        assert max(steps[m] for m in lab.SERVERS) < min(steps[m] for m in lab.CLIENTS)
        assert any('krb5kdc' in str(op) for (_, m), op_list in restored.items() if m == 'kdc' for op in op_list)

    def test_every_script_is_read_by_bash(self, lab, data, tmp_pub_dir):
        texts = set()
        for left_out in lab.TICKETS[:3]:                                   # every ticket comes in one or another
            data = lab.Data.from_json(data.to_json())
            data.tickets = [t for t in lab.TICKETS if t != left_out][:3]
            net = lab.NetScheme(data=data, running_lab_name=_running_name())
            for state in ('initial', 'final', 'save', 'restore', 'restart_nas'):
                for (_, machine), op_list in _state_ops(net, state).items():
                    texts.update((machine, script) for script in _scripts(op_list))
        for machine, script in texts:
            done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
            assert done.returncode == 0, f"{machine}: {done.stderr}"

    def test_a_fault_is_on_the_machine_only_when_it_is_drawn(self, lab, data):
        marks = {lab.SPACE: '/24 (rw', lab.GROUPS: 'manage-gids=n', lab.VERSION: 'vers3=n', lab.UNMOUNTED: 'noauto', lab.STALE: 'pc1(rw'}
        for left_out in lab.TICKETS:
            d = lab.Data.from_json(data.to_json())
            d.tickets = [t for t in lab.TICKETS if t != left_out]
            script = ''.join(base64.b64decode(b).decode() for b in re.findall(r'echo ([A-Za-z0-9+/=]{20,}) \| base64', lab.given_attic(d)))
            script += lab.given_attic(d)
            assert [t for t in lab.TICKETS if marks[t] not in script] == [left_out]

    def test_the_old_address_is_nobody_else_s(self, lab, data):
        d = lab.Data.from_json(data.to_json())
        d.tickets = [lab.STALE]
        old = re.search(r"s/\^\S+ /(\S+) /' /etc/hosts", lab.given_attic(d))[1]
        assert ipaddress.ip_address(old) in d.nets.office
        assert old not in {d.ip(m, 'office') for m in lab.TOPOLOGY['office']}


class TestProgramsOfTheMachines:
    """The two programs given to the students, run here."""

    @pytest.fixture()
    def run(self, tmp_path):
        tools = tmp_path / 'bin'
        tools.mkdir()
        # the lock itself is the kernel's; macOS has no flock command
        (tools / 'flock').write_text(f'#!{sys.executable}\nimport fcntl, sys\nfcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX)\n')
        (tools / 'sleep').write_text('#!/bin/sh\n:\n')
        (tools / 'sync').write_text(f'#!/bin/sh\ntouch {tmp_path}/synced\n')
        for tool in tools.iterdir():
            tool.chmod(0o755)

        def _run(script, *args):
            script = script.replace('/proc/sys/kernel/sysrq', str(tmp_path / 'sysrq')).replace('/proc/sysrq-trigger', str(tmp_path / 'trigger'))
            return subprocess.Popen(['bash', '-c', script, 'program', *args], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env={**os.environ, 'PATH': f"{tools}:{os.environ['PATH']}"})
        return _run

    def test_the_entries_of_two_programs_are_all_counted(self, lab, run, tmp_path):
        count = tmp_path / 'count'
        both = [run(lab.ADD_ENTRIES, str(count), '12') for _ in range(2)]
        assert [p.wait() for p in both] == [0, 0] and count.read_text() == '24\n'
        [p.communicate() for p in both]

    def test_the_entries_want_two_words(self, lab, run):
        out, err = (process := run(lab.ADD_ENTRIES, 'count')).communicate()
        assert process.returncode == 2 and 'usage' in err

    def test_the_power_goes_once_the_file_has_something(self, lab, run, tmp_path):
        (tmp_path / 'f').write_text('')
        process = run(lab.POWER_CUT, str(tmp_path / 'f'))
        assert process.stdout.readline().startswith('waiting') and not (tmp_path / 'trigger').exists()
        assert (tmp_path / 'synced').exists()           # /etc/exports, just repaired, outlives the cut; the file that comes next may not
        (tmp_path / 'f').write_text('x')
        out, _ = process.communicate(timeout=20)
        assert out == 'power cut\n' and (tmp_path / 'trigger').read_text() == 'b\n' and (tmp_path / 'sysrq').read_text() == '1\n'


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

    def test_the_code_word_alone(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (4, 0)

    def test_the_code_word_has_a_box(self, lab, data, tmp_pub_dir):
        """A marker without a colon is no field: the text shows it as it is, and nobody can answer; `final` gives the points all the same."""
        questions = _simulate(lab, data, _nothing, answers=None).get_questions_ordered()
        for language in ('en', 'fr'):
            fields = [match for q in questions for match in FIELD_RE.findall(q.description.resolve(language))]
            assert [name for name, _ in fields] == ['code'], language
            assert re.fullmatch(fields[0][1], data.code_word), language

    def test_every_question_has_a_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 26      # three of the five tickets in a project

    def test_every_ticket_has_its_question(self, lab, data, tmp_pub_dir):
        hashes = {}
        for fault in lab.TICKETS:
            d = lab.Data.from_json(data.to_json())
            d.tickets = [fault, *[f for f in lab.TICKETS if f != fault][:2]]
            questions = _simulate(lab, d, _nothing, answers=None).get_questions_ordered()
            assert len(questions) == 24
            hashes[fault], = [q.question_hash for q in questions if f"/srv/{d.ticket_shares[fault]}`" in q.description.resolve('en')]
        assert len(set(hashes.values())) == 5

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_what_a_student_reads(self, lab, data, tmp_pub_dir, language):
        """The solutions and the one typed answer are for the instructor, a hint is shown once it is taken, and no placeholder is
        left in a text."""
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # a project in instructor mode
            grade = _simulate(lab, data, _nothing, answers=None)
        set_instructor_context(False)
        texts = {q.question_hash: q.description.resolve(language) for q in grade.get_questions_ordered()}
        assert [h for h, text in texts.items() if 'Solution.' not in text] == [next(iter(texts))]      # the first one presents the session
        assert data.code_word in ''.join(texts.values())
        for question, text in texts.items():
            assert not re.search(r'(?<!@@)\{[a-z_]\w*\}(?!@@)', text), question
            for taken in range(4):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert 'Solution.' not in shown and data.code_word not in shown
                if 'Solution.' in text:
                    assert hint_levels(shown) == list(range(1, taken + 1)), question

    def test_the_sections_that_the_questions_quote_exist(self, lab, data, tmp_pub_dir):
        text = _LAB_PATH.read_text()
        assert set(re.findall(r'@@ref:(\w+)@@', text)) <= set(re.findall(r'tag="(\w+)"', text))

    def test_the_languages(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'} and lab.default_language == 'en'
        assert lab.title.resolve('fr').startswith('NFS : exports, montages, ')

    @pytest.mark.parametrize('language, quoted, again', [('en', 'on a client', 'Start {} again'), ('fr', 'sur un client', 'Recommencer avec {}')])
    def test_what_the_questions_quote_has_the_same_name_where_it_is(self, lab, data, tmp_pub_dir, language, quoted, again):
        """The paragraph of the course and the states that the questions name."""
        def words(text):
            return ' '.join(text.resolve(language).split())

        questions = ' '.join(words(q.description) for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered())
        course = words(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
        assert f'*{quoted}*' in questions and f'**{quoted}**' in course
        assert f"*{again.format('...')}*" in questions
        for machine in ('pc1', 'pc2', 'nas', 'files', 'depot', 'ledger', 'vault', 'attic'):
            state = getattr(lab.NetScheme, f'restart_{machine}')
            assert words(state._sre_state_description).startswith(again.format(machine))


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

    @staticmethod
    def _lost(lab, grade):
        """The elements lost, a ticket under the name of its fault."""
        faults = {f'ticket{n}': fault for n, fault in enumerate(grade.get_data().tickets, 1)}
        return {faults.get(name, name) for name in _lost(grade)}

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == (122, 15)

    def test_other_right_ways(self, lab, tmp_pub_dir):
        """/etc/exports.d and default options, networks with their masks, crossmnt, `auto` in fstab, nfsvers= and nfs4, timeo and
        retrans of another pair, quotacheck in place of tune2fs, a firewall with a verdict map, /etc/auto.master itself."""
        grade = self._replay(lab, 'other')
        assert _lost(grade) == set() and _totals(grade) == (122, 15)

    def test_typical_mistakes(self, lab, tmp_pub_dir):
        """Each costs its own point: rw for everybody, nothing at boot, no fsid=0, a mount typed by hand, `*` in place of a name…"""
        assert self._lost(lab, self._replay(lab, 'wrong')) == {
            'workshop_reads', 'others_read', 'drop_box', 'at_boot', 'nfs3', 'on_demand', 'by_a_user', 'after_reboot', 'moved', 'code_word',
            'tree', 'tree_at_boot', 'from_workshop', 'sync', 'guarded', 'patience', 'locks', 'sys_refused', 'client', 'signed',
            'space', 'unmounted', 'stale', 'tls_server', 'homes_idle', 'limits_seen'}

    PROBE_OFF = {'office_writes', 'workshop_reads', 'others_read', 'drop_box', 'at_boot', 'tree', 'tree_at_boot', 'from_office',
                 'from_workshop', 'krb5p', 'no_ticket', 'sys_refused', 'tls_server', 'limits_seen', 'groups', 'unmounted'}

    @pytest.mark.parametrize('machine, old, new, lost', [
        # nothing answers: no refusal is worth a point
        ('probe', r'(?s).*', '', PROBE_OFF),
        # the unit is started, not enabled
        ('files', r'(?m)^enabled$', 'disabled', {'at_boot', 'tls_server'}),
        ('depot', r'(?m)^enabled$', 'disabled', {'tree_at_boot'}),
        ('attic', r'(?m)^enabled$', 'disabled', {'groups', 'unmounted', 'stale'}),
        # typed with exportfs -o, or the file not read again
        ('files', r'(?m)^/srv/\S+ \d\S+\(rw,all_squash.*\n', '', {'at_boot'}),
        ('vault', r'(?m)^/srv/\S+ .*\(rw,sec=krb5p,no_subtree_check\)\n', '', {'krb5p', 'no_ticket', 'sys_refused'}),
        ('ledger', r'rw,sync,mountpoint,no', 'rw,async,mountpoint,no', {'sync'}),
        # /etc/fstab
        ('pc1', r'vers=3,ro,_netdev', 'vers=3,ro,noauto', {'nfs3', 'after_reboot'}),
        ('pc1', r'nconnect=\d+,', '', {'on_demand', 'after_reboot'}),
        ('pc1', r'(?m)^(nas:\S+ \S+ nfs) noauto,user', r'\1 user', {'by_a_user'}),
        ('pc1', r'vers=3,soft,', 'vers=3,', {'patience'}),
        ('attic', r'(?m)^/dev/ubdb (\S+ ext4) defaults', r'/dev/ubdb \1 noauto', {'unmounted'}),
        # the directory opened to everybody in place of the groups
        ('attic', r'(?m)^d\t2770\t', 'd\t2775\t', {'groups'}),
        # a service without a port of its own
        ('depot', r'(?m)^lockd \d+$', 'lockd', {'ports'}),
        ('depot', r'(?m)^( +100021 +4 +udp +)\d+', r'\g<1>40123', {'ports'}),
    ])
    def test_one_thing_wrong(self, lab, tmp_pub_dir, machine, old, new, lost):
        assert self._lost(lab, self._replay(lab, 'final', (machine, lambda text, d: re.sub(old, new, text)))) == lost

    @pytest.mark.parametrize('job, answer, lost', [
        ('admin_workshop', {'mounted': True, 'acts': {}}, {'others_read', 'at_boot'}),
        ('tls_clear', {'mounted': True, 'acts': {}}, {'tls_server'}),
        ('krb_sys', {'mounted': True, 'acts': {'read': {'ok': True, 'sha256': 'ab'}}}, {'sys_refused'}),
        ('krb5p_refused', {'mounted': True, 'acts': {'no_ticket': {'ok': True, 'sha256': 'ab'}, 'other': {'ok': False}}}, {'no_ticket'}),
        ('tree_a_office', {'mounted': False, 'error': 'the firewall'}, set()),       # the other side of the router is enough
        ('tree_v3', {'mounted': False, 'error': 'x'}, {'from_office'}),
    ])
    def test_one_answer_of_a_server(self, lab, tmp_pub_dir, job, answer, lost):
        def change(text, d):
            found = json.loads(text.strip().splitlines()[-1])
            assert job in found
            return json.dumps({**found, job: answer})
        assert _lost(self._replay(lab, 'final', ('probe', change))) == lost

    def test_the_same_boot(self, lab, tmp_pub_dir):
        def change(text, d):
            first, second = re.findall(r'(?m)^[0-9a-f]{8}-[0-9a-f-]{27}$', text)
            return text.replace(second, first)
        assert _lost(self._replay(lab, 'final', ('pc1', change))) == {'after_reboot'}
