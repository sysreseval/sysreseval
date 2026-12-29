"""The host security lab (lab/sre/_DRAFT_misc/host-security.py) without a machine: what each project draws, the scripts of its
states (read by a shell), the evidence of the night, what a student can read, and the real outputs of four projects replayed
through grade() (tests/mock_data/host-security/: untouched, `final`, typical mistakes, other right ways)."""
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

import audit_rules  # noqa: E402
import host_security as hs  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'host-security.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'host-security'

POINTS = {'part1': 22, 'part2': 24, 'part3': 20, 'part4': 16, 'part5': 22, 'part6': 14,
          'bonus_remote': 6, 'bonus_nightly': 4, 'bonus_helper': 4, 'bonus_locked': 3}
BONUS_PARTS = {name for name in POINTS if name.startswith('bonus')}
# the machines on which each solution works
MACHINES_OF = {'solve_part1': {'audit'}, 'solve_part2': {'confine'}, 'solve_part3': {'integrity'}, 'solve_part4': {'posture'},
               'solve_part5': {'breach'}, 'solve_part6': {'refused'}, 'solve_bonus_remote': {'vault', 'audit'},
               'solve_bonus_nightly': {'integrity'}, 'solve_bonus_helper': {'confine'}, 'solve_bonus_locked': {'audit'}}
DAY, WEEK, NIGHT = '0b7f5ad2936ce418', 'c4f81b36e0a29d57', 'f3068ad95c7e1b42'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('host_security_lab_under_test', _LAB_PATH)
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
    """The scripts these operations run in the guest."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', str(op)) for op in op_list if isinstance(op, str)]
    return [base64.b64decode(m[1]).decode() for m in found if m]


def _written(script, path):
    """The content a script writes in the file *path*."""
    return base64.b64decode(re.search(rf'echo (\S+) \| base64 -d > {re.escape(path)}\n', script)[1]).decode()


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


def _won(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade}


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# what a project draws
# ---------------------------------------------------------------------------


class TestData:
    @pytest.fixture(scope='class')
    @classmethod
    def drawn(cls, lab):
        return [lab.Data.generate() for _ in range(300)]

    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()) == data

    def test_one_name_for_one_thing(self, lab, drawn):
        for d in drawn:
            services = [d.audit_service, d.web, d.shop, d.site, d.keeper_conf, d.stopped]
            assert len(set(services)) == 6 and d.web_helper != d.stopped_helper
            assert len({d.conf_by, d.read_by, d.root_by}) == 3 and {d.conf_by, d.read_by, d.root_by} <= set(lab.staff(d))
            assert d.stolen != d.keeper and len(set(d.uids.values())) == 6 and 1000 not in d.uids.values()
            assert not d.secret_path.startswith(f'/srv/{d.tree}/') and d.read_file in lab.papers(d) and len(set(lab.papers(d))) == 5
            assert len(set(d.faults)) == 3 and len(set(d.findings)) == 4 and len(set(d.left_out)) == 2

    def test_the_values_are_never_those_of_debian(self, drawn):
        for d in drawn:
            assert (d.log_mib, d.log_files) != (8, 5) and d.log_mib != 8 and d.log_files != 5
            assert d.max_days != 99999 and d.min_days != 0 and 80 < d.stopped_port < 1024 and d.web_port > 1024

    def test_everything_is_met(self, lab, drawn):
        assert {d.way_tool for d in drawn} == {*lab.SUDO_TOOLS, *(f'/usr/local/bin/{n}' for n in lab.SETUID_NAMES)}
        assert {f for d in drawn for f in d.findings} == set(lab.FINDINGS) and {f for d in drawn for f in d.faults} == set(hs.FAULTS)
        assert {d.conf_tool for d in drawn} == set(lab.CONF_TOOLS) and {d.root_tool for d in drawn} == set(lab.ROOT_TOOLS)

    def test_the_replaced_program_has_the_same_size(self, lab, drawn):
        for d in drawn[:60]:
            for name in d.programs:
                right, wrong = lab.program_text(d, name), lab.program_text(d, name, changed=True)
                assert right != wrong and len(right) == len(wrong)

    def test_the_readers_of_the_day_are_in_the_guest(self, lab):
        """`strings` is in binutils, which the guest does not have: all of these are in coreutils."""
        assert set(lab.READ_TOOLS) <= {'cat', 'head', 'tail', 'tac', 'od', 'nl', 'sha256sum', 'md5sum', 'cksum', 'sort', 'wc'}


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_every_machine_is_a_guest_with_apparmor_and_the_session_of_admin(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert set(ops) == set(lab.MACHINES)
        for machine in lab.MACHINES:
            script = _scripts(ops[machine])[0]
            assert 'useradd -m -s /bin/bash -u 1000 admin\n' in script and _written(script, '/etc/sudoers.d/admin').startswith('admin ALL=')
        conf = json.loads(uml.guest_configuration('audit', {}, nets=['eth0'], user='admin', kernel=hs.APPARMOR))
        assert conf['kernel'] == ['security=apparmor'] and conf['user'] == 'admin'

    @pytest.mark.parametrize('part', range(1, 7))
    def test_a_part_starts_again_as_at_the_beginning(self, lab, ns, part):
        machine = lab.PARTS[part]
        at_first, again = _state_ops(ns, 'initial')[machine], _state_ops(ns, f'restart_part{part}')
        assert _scripts(again[machine]) == _scripts(at_first) and any(str(op).endswith('sre-guest reset') for op in again[machine])
        assert set(again) == ({machine, 'vault'} if part == 3 else {machine})

    def test_what_students_may_apply(self, lab):
        allowed = {name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_sre_state_user_allowed', False)}
        assert allowed == {'office_day', 'quiet_week', *(f'restart_part{n}' for n in range(1, 7))}

    @pytest.mark.parametrize('state', sorted(MACHINES_OF))
    def test_a_solution_stays_on_its_machines(self, ns, state):
        assert set(_state_ops(ns, state)) == MACHINES_OF[state]

    def test_every_script_is_read_by_a_shell(self, lab, tmp_pub_dir):
        states = ['initial', 'final', 'save', 'restore', 'office_day', 'quiet_week', *MACHINES_OF]
        for _ in range(3):
            net = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
            text = '\n'.join(f'(\n{script}\n)' for state in states for op_list in _state_ops(net, state).values() for script in _scripts(op_list))
            done = subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True)
            assert done.returncode == 0, done.stderr

    def test_the_port_of_vault_is_written_once(self, lab, data, tmp_path):
        """The state may be applied twice, on a file where the line is the last one."""
        conf = tmp_path / 'auditd.conf'
        conf.write_text('num_logs = 5\n##tcp_listen_port = 60\n')
        script = lab.solve_remote_vault(data).replace('/etc/audit/auditd.conf', str(conf)).replace('systemctl', ': ').replace("sed -i '", "sed -i.old '")
        for _ in range(2):
            assert subprocess.run(['sh', '-e', '-c', script]).returncode == 0
        assert conf.read_text() == f'num_logs = 5\ntcp_listen_port = {data.remote_port}\n'

    def test_the_week_waits_for_the_reference(self, lab, data, ns):
        """Without it on vault, nothing changes and a file says why."""
        script = _scripts(_state_ops(ns, 'quiet_week')['integrity'])[-1]
        assert _written(script, lab.NEWS) == lab.WEEK_NOT_PLAYED and lab.WEEK_MARK not in script
        assert 'chmod 4755' in lab.week_script(data) and f'touch {lab.WEEK_MARK}' in lab.week_script(data)

    def test_the_day_leaves_no_key(self, lab, data):
        script = lab.day_script(data)
        assert 'rm -f /home/$u/.ssh/authorized_keys' in script and script.count('rm -rf $k') == 1 and 'timeout 15 ssh' in script
        commands = [base64.b64decode(word).decode() for word in re.findall(r'^visit \w+ (\S+)$', script, re.M)]
        assert len(commands) == 7 and not any(re.search(r'journalctl(?!.*--no-pager)', c) for c in commands)
        assert sum(data.read_file in c for c in commands) == 1


class TestRules:
    def test_the_rules_of_the_solution(self, lab):
        for _ in range(40):
            d = lab.Data.generate()
            assert lab.rules_right(d, audit_rules.parse_rules(lab.rules_text(d), d.uids)) == {'conf': True, 'tree': True, 'root': True}
            assert not any(lab.rules_right(d, audit_rules.parse_rules('')).values())

    @pytest.mark.parametrize('change, wrong', [
        ((' -F auid!=unset', ''), {'tree', 'root'}), (('-F euid=0', '-F uid=0'), {'root'}), (('-p wa', '-p w'), {'conf'}),
        (('-p wa', '-p rwa'), {'conf'}), (('-F perm=rwa', '-F perm=wa'), {'tree'}), ((',execveat', ''), set()),
        (('-F dir=', '-F path='), {'tree'}), (('always,exit', 'never,exit'), {'tree', 'root'})])
    def test_the_usual_mistakes(self, lab, data, change, wrong):
        text = lab.rules_text(data).replace(*change)
        assert text != lab.rules_text(data)
        right = lab.rules_right(data, audit_rules.parse_rules(text, data.uids))
        assert {name for name, ok in right.items() if not ok} == wrong


class TestNight:
    """The evidence of part 5 is written by the lab: the five answers are in it, and one way only."""

    @pytest.fixture(scope='class', params=['sudo', 'setuid'])
    @classmethod
    def night(cls, lab, request):
        while (d := lab.Data.generate()).way != request.param:
            pass
        return d, lab.night_log(d).splitlines()

    def test_the_intruder(self, lab, night):
        d, lines = night
        opened = [line for line in lines if line.startswith('type=USER_LOGIN ') and "res=success'" in line and f'addr={d.intruder_address} ' in line]
        assert len(opened) == 1 and f' auid={d.uids[d.stolen]} ' in opened[0]
        session = re.search(r' ses=(\d+)', opened[0])[1]
        calls = [line for line in lines if line.startswith('type=SYSCALL ') and f' ses={session} ' in line]
        first = next(line for line in calls if ' euid=0 ' in line and 'exe="/usr/bin/sudo"' not in line)
        assert f'exe="{d.way_tool}"' in first
        wrote = [re.search(r'audit\([\d.]+:(\d+)\)', line)[1] for line in calls if 'key="files"' in line]
        paths = [re.search(r' name="([^"]+)"', line)[1] for number in wrote for line in lines
                 if line.startswith('type=PATH ') and f':{number})' in line and ('nametype=CREATE' in line or 'nametype=NORMAL' in line)]
        assert paths == d.intruder_files and set(paths) == {d.backdoor_path, d.unit_path, d.key_file}

    def test_the_noise_never_gets_in(self, night):
        d, lines = night
        tries = [line for line in lines if line.startswith('type=USER_LOGIN ') and f'addr={d.noise_address} ' in line]
        assert len(tries) == 26 and not any("res=success'" in line for line in tries)

    def test_the_owner_of_the_account_worked_that_evening_too(self, night):
        d, lines = night
        own = [line for line in lines if line.startswith('type=USER_LOGIN ') and "res=success'" in line and f' auid={d.uids[d.stolen]} ' in line]
        assert len(own) >= 2 and len({re.search(r' addr=(\S+)', line)[1] for line in own}) >= 2

    def test_the_night_is_over(self, lab, night):
        import time
        d, lines = night
        times = [float(re.search(r'audit\(([\d.]+):', line)[1]) for line in lines]
        assert times == sorted(times) and times[-1] < d.night + 10 * 3600 <= time.time() + 60

    def test_the_report_names_both(self, lab, night):
        d, _ = night
        report = lab.night_report(d)
        assert all(path in report for path in [*d.intruder_files, f'/etc/{d.keeper_conf}.conf', f'/usr/local/sbin/{d.keeper_tool}'])
        assert d.stolen not in report.replace(d.key_file, '') and d.way_tool not in report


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

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) and {DAY, WEEK, NIGHT} <= set(hashes)

    @pytest.mark.parametrize('language', ['en', 'fr'])
    def test_what_a_student_reads(self, lab, tmp_pub_dir, language):
        """The solutions and the typed answers are for the instructor, a hint is shown once it is taken, no placeholder is left."""
        name = _running_name()
        marker = Path(params.instructor_mode_marker_filename(name))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()                      # instructor() gives nothing in the project of a student
        for _ in range(4):
            d = lab.Data.generate()
            grade = _simulate(lab, d, _nothing, answers=None)
            solved = 0
            for q in grade.get_questions_ordered():
                text = q.description.resolve(language)
                assert not re.search(r'(?<![$\w])\{[a-z_]\w*\}', text), q.question_hash
                solved += 'Solution.' in text
                for taken in range(4):
                    shown = keep_fragments(text, instructor=False, hints=taken)
                    assert 'Solution.' not in shown and d.way_tool not in shown.replace('/usr/bin/find /', '')
                    assert d.intruder_address not in shown and f'sudo -l -U {d.stolen}' not in shown
                    if 'Solution.' in text:
                        assert hint_levels(shown) == list(range(1, taken + 1)), q.question_hash
            assert solved == 13

    def test_the_answers_of_the_solution_are_right(self, lab, tmp_pub_dir):
        for _ in range(5):
            assert _won(_simulate(lab, lab.Data.generate(), _nothing)) == {
                'day_changed_by', 'day_changed_with', 'day_read_by', 'day_as_root', 'week_program', 'week_right',
                'night_account', 'night_address', 'night_root', 'night_first', 'night_program'}

    @pytest.mark.parametrize('typed, right', [('/usr/bin/tee', True), ('/bin/tee', True), (' tee ', True), ('TEE', True), ('tee -a', False),
                                              ('/usr/sbin/tee', False), ('', False), (None, False), ('sudo', False)])
    def test_a_program_by_its_path_or_by_its_name(self, lab, typed, right):
        assert bool(lab._program(typed, '/usr/bin/tee')) is right

    def test_the_languages(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert lab.title.resolve('fr').startswith('Un hôte qui se surveille lui-même : ')

    @pytest.mark.parametrize('language, played, again', [
        ('en', ['a day of work on audit', 'a week on integrity'], 'Start part {} again'),
        ('fr', ['une journée de travail sur audit', 'une semaine sur integrity'], 'Recommencer la partie {}')])
    def test_the_states_have_the_name_that_the_questions_quote(self, lab, tmp_pub_dir, language, played, again):
        def words(text):
            return ' '.join(text.resolve(language).split())

        grade = _simulate(lab, lab.Data.generate(), _nothing, answers=None)
        questions = ' '.join(words(q.description) for q in grade.get_questions_ordered())
        for state, name in zip(('office_day', 'quiet_week'), played):
            described = words(getattr(lab.NetScheme, state)._sre_state_description)
            assert name in described and f'*{name}*' in questions
            quoted = re.search(r'\*(\w+ \d ?: [^*]*' + re.escape(name) + r')\*', questions).group(1)
            assert described.startswith(quoted), quoted
        assert f"*{again.format('N')}*" in questions
        for n in range(1, 7):
            assert words(getattr(lab.NetScheme, f'restart_part{n}')._sre_state_description).startswith(again.format(n))


class TestReplay:
    """What the grader read on test hosts: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}.  The key of the project is not kept, and of the reference of `other`, which
    covers all of /etc, one line in twenty of the files that no question names."""

    @staticmethod
    def _captured(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        return captured, lab.Data.from_json(json.dumps(stored))

    def _replay(self, lab, kind, change=None, answers=None):
        """*change*: (machine, function of the text of its report); *answers*: {hash: {field: typed}} in place of some."""
        captured, data = self._captured(lab, kind)

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            if change and machine == change[0]:
                new = change[1](out, data)
                assert new != out, "the change of the test changes nothing"
                out = new
            return out, code

        given = dict(captured['answers'])
        for key, fields in (answers or {}).items():
            given[key] = json.dumps({**json.loads(given[key]), **fields})
        grade = _simulate(lab, data, output, answers=given)
        if change is None and answers is None:
            assert _totals(grade) == tuple(captured['total'])
        return grade

    def test_nothing_private_is_kept(self):
        for path in MOCK.iterdir():
            text = path.read_text()
            assert 'PRIVATE KEY' not in text and 'sre-stage' not in text, path.name

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == (118, 17)

    def test_typical_mistakes(self, lab, tmp_pub_dir):
        """Reads of the file recorded and not its changes, the directory without a condition, the third rule loaded by hand; a
        profile that reads every file, in complain mode at the next boot; no hash of the settings, the cache not left out; settings
        half made; the account removed, the work of the administrator undone; a profile opened wide in place of a repair."""
        grade = self._replay(lab, 'wrong')
        assert _totals(grade) == (30, 0)
        assert {'rule_file', 'rule_directory', 'kept_root', 'no_other_file', 'boot', 'watch_settings', 'left_out',
                'finding1', 'finding2', 'finding3', 'finding4', 'clean_kept', 'still_caged'} <= _lost(grade)

    def test_other_right_ways(self, lab, tmp_pub_dir):
        """Rules, profiles, settings and names other than those of the solutions; no bonus was tried."""
        assert _lost(self._replay(lab, 'other')) == {'vault_listens', 'events_arrive', 'timer', 'nightly_check', 'helper', 'locked'}

    @pytest.mark.parametrize('machine, change, lost', [
        ('audit', lambda s, d: re.sub(r'(?m)^enabled 2$', 'enabled 1', s), {'locked'}),
        ('audit', lambda s, d: s.replace(f'num_logs = {d.log_files}', 'num_logs = 5'), {'retention'}),
        ('confine', lambda s, d: s.replace(f'{d.web_service.program} (enforce)', f'{d.web_service.program} (complain)'),
         {'confined', 'reads', 'notes', 'summary', 'log', 'no_other_file', 'no_write', 'no_settings', 'no_command', 'boot', 'helper'}),
        ('refused', lambda s, d: re.sub(r'(===SRE-CMD enabled\n)enabled', r'\1disabled', s), {'still_caged'}),
        ('posture', lambda s, d: re.sub(r'(?m)^skip-test=.*\n', '', s), {'left_out1', 'left_out2'}),
        ('breach', lambda s, d: s.replace(f'{d.keeper}@office', 'gone@office').replace(d.keeper_public.split()[1], 'A' * 68), {'clean_key', 'clean_kept'}),
        ('vault', lambda s, d: s.replace('auditd', 'nothing'), {'vault_listens'}),
    ], ids=['not-locked', 'retention', 'complain', 'not-at-boot', 'nothing-skipped', 'both-keys-removed', 'nobody-listens'])
    def test_one_thing_missing(self, lab, tmp_pub_dir, machine, change, lost):
        assert _lost(self._replay(lab, 'final', (machine, change))) == lost

    @pytest.mark.parametrize('question, fields, lost', [
        (DAY, {'conf_tool': '/usr/bin/sudo'}, {'day_changed_with'}), (DAY, {'read_by': 'admin'}, {'day_read_by'}),
        (WEEK, {'changed': '/usr/local/bin'}, {'week_program'}), (NIGHT, {'address': '198.51.100.1'}, {'night_address'}),
        (NIGHT, {'way': 'sudo'}, {'night_root'}), (NIGHT, {'first': ''}, {'night_first'})])
    def test_a_wrong_answer_costs_its_own_points(self, lab, tmp_pub_dir, question, fields, lost):
        assert _lost(self._replay(lab, 'final', answers={question: fields})) == lost
