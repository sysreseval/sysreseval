"""The UML version of the ISP access lab (lab/sre/_DRAFT_misc/isp-access-uml.py) without a machine.

It is the lab of isp-access.py with a kernel of their own for the machines that run pppd.  So most of what is checked here is
that it **is** the same lab: the same course, questions, points, draws and faults, the same operations and the same tests once
what is done in a guest is read as if it were done on the machine, the same grade on the evaluations recorded for
isp-access.py, whose tests hold the wrong solutions.  Then what is its own: the guests, what a guest has at the start and keeps
at a reboot, the states of the students that start a machine again, and real evaluations of this lab, recorded on a test host
in tests/mock_data/isp-access-uml/.
"""
import base64
import datetime
import importlib.util
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments, strip_instructor

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import isp_access  # noqa: E402
import uml  # noqa: E402
from hint_helpers import has_solution  # noqa: E402

_LABS = _REPO / 'lab' / 'sre' / '_DRAFT_misc'
_LAB_PATH = _LABS / 'isp-access-uml.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'isp-access-uml'
MOCK_ORIGINAL = _REPO / 'tests' / 'mock_data' / 'isp-access'

SOLVE_STATES = {'part1': 'solve_part1', 'part2': 'solve_part2', 'part3': 'solve_part3', 'part4': 'solve_part4',
                'part5': 'solve_part5', 'part6': 'solve_part6', 'bonus': 'solve_bonus'}
POINTS = {'part1': 18, 'part2': 16, 'part3': 18, 'part4': 18, 'part5': 14, 'part6': 16, 'bonus': 6}
TOTAL, BONUS = 100, 6
CAPTURES = ('untouched', 'final', *SOLVE_STATES.values())
GUESTS = {'bng1', 'cpe1', 'sub1', 'bng2', 'test2', 'sub2', 'bng5', 'test5', 'sub5', 'bng6', 'cpe6', 'test6', 'sub6'}
HIDDEN_GUESTS = {'sub1', 'sub2', 'sub5', 'sub6'}
RESTARTED = sorted(GUESTS - HIDDEN_GUESTS)


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def lab():
    return _load(_LAB_PATH, 'isp_access_uml_lab_under_test')


@pytest.fixture(scope='module')
def original():
    return _load(_LABS / 'isp-access.py', 'isp_access_lab_beside_its_uml_version')


def _draw(module):
    data = module.Data.generate()
    data.compute_post_generate()
    return data


@pytest.fixture(scope='module')
def data(lab):
    return _draw(lab)


def _as(module, data):
    """The same drawn values for the other lab."""
    stored = json.loads(data.to_json())
    stored['__type__'] = f"{module.Data.__module__}.{module.Data.__qualname__}"
    return module.Data.from_json(json.dumps(stored))


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _scheme(module, data):
    return module.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(module, data, state):
    """[(step, machine, op)] registered by the state method *state*."""
    ns = _scheme(module, data)
    ns._ops, ns._host_ops, ns._pending = {}, {}, {}
    ns.reset_state_results()
    getattr(ns, state)()
    return [(step, machine, op) for step in sorted(ns._ops) for machine, ops in ns._ops[step].items() for op in ops]


# --- what is done in a guest, read as if it were done on the machine ------------------------------------------------------

_SCRIPT_RE = re.compile(rf'echo (\S+) \| {re.escape(uml.TOOL_PATH)} run ')
_WRITE_RE = re.compile(r'mkdir -p \S+\necho (\S*) \| base64 -d > (\S+)\nchmod (\d+) \2\nchown (\S+) \2\n')


def _script(command):
    """The bash script a command of the machine runs in its guest, or None."""
    found = _SCRIPT_RE.match(command)
    return base64.b64decode(found[1]).decode() if found else None


def _plain(command):
    """The shell command a command of the machine runs in its guest, or None."""
    words = shlex.split(command) if command.startswith(f'{uml.TOOL_PATH} run ') else []
    return words[2] if len(words) == 3 else None


def _done(ops, machine):
    """(the commands, the files {path: (content, mode)}) of one machine, its guest being the machine when it has one."""
    commands, files = [], {}
    for _step, name, op in ops:
        if name != machine:
            continue
        if hasattr(op, 'filename'):
            files[op.filename] = (op.content.decode(), op.permissions)
            continue
        script = _script(op)
        if script is None:
            commands.append(_plain(op) or op)
            continue
        for found in _WRITE_RE.finditer(script):
            files[found[2]] = (base64.b64decode(found[1]).decode(), int(found[3], 8))
        commands += [line for line in _WRITE_RE.sub('', script).splitlines() if line]
    return commands, files


def _simulate(module, data, outputs, answer_states=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code)."""
    grade = module.Grade(net_scheme=_scheme(module, data))
    grade._default_language = module.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {key: set(commands) for key, commands in grade.get_tests().items()}
        if keys is None:
            keys, merged = current, {}
            for state in answer_states:
                merged.update(grade.get_cheat_answers(state) or {})
            grade._answers = merged
        assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            return grade
        for (machine, at), commands in grade.get_tests().items():
            if at == step:
                for key in list(commands):
                    commands[key] = outputs(machine, key[0], at)
        step += 1


def _nothing(machine, command, step):
    return '', 1


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade, bool(e.bonus), str(e.grade_part)) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _by_part(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.grade
    return parts


def _capture(module, directory, kind):
    """(data, {(machine, step): {command: (stdout, code)}}, the document) of a recorded evaluation."""
    captured = json.loads((directory / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{module.Data.__module__}.{module.Data.__qualname__}"
    outputs = {}
    for key, commands in captured['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        outputs[(machine, int(step))] = {command: tuple(result) for command, result in commands.items()}
    return module.Data.from_json(json.dumps(stored)), outputs, captured


def _text(value, language):
    return value.resolve(language) if hasattr(value, 'resolve') else str(value)


def _instructor_mode():
    marker = Path(params.instructor_mode_marker_filename(_running_name()))
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()


# --------------------------------------------------------------------------------------------------------------------------


class TestTheSameLab:
    def test_module(self, lab, original):
        assert _text(lab.title, 'en') == 'ISP access network (UML version): PPPoE, RADIUS, prefix delegation and CGNAT'
        assert _text(lab.title, 'fr') == "Réseau d'accès d'un FAI (version UML) : PPPoE, RADIUS, délégation de préfixe et CGNAT"
        assert original.container_engines == ('kathara', 'kathara-kvm') and not hasattr(lab, 'container_engines')
        for name in ('default_language', 'allow_self_grade', 'no_mark_on_self_grade', 'lab_version', 'RATE_LOW', 'RATE_HIGH'):
            assert getattr(lab, name) == getattr(original, name), name
        assert lab.allow_user_states and not getattr(lab, 'allow_save_restore', False)

    def test_machines_and_networks(self, lab, original):
        assert lab.NetScheme._topology == original.NetScheme._topology
        ours, theirs = lab.NetScheme._machine_specs, original.NetScheme._machine_specs
        assert list(ours) == list(theirs)
        for name, spec in ours.items():
            assert {k: spec.get(k) for k in ('color', 'hidden', 'allow_connection')} \
                == {k: theirs[name].get(k) for k in ('color', 'hidden', 'allow_connection')}, name
            if name not in GUESTS:
                assert spec == theirs[name], name

    def test_every_machine_that_ran_pppd_is_a_guest(self, lab, original):
        assert set(lab.GUESTS) == GUESTS
        for name in GUESTS:
            spec = lab.NetScheme._machine_specs[name]
            assert spec['image'] == params.sre_docker_image('storage13') and spec['shell'] == uml.GUEST_SHELL
            assert not spec.get('privileged') and 'entrypoint' not in spec
            assert original.NetScheme._machine_specs[name]['privileged']
            # every interface of the machine is its guest's
            assert lab.GUESTS[name] == sum(name in machines for machines in lab.NetScheme._topology.values()), name

    def test_the_draws(self, lab, original, data):
        assert _as(original, data).to_json().replace(original.Data.__module__, lab.Data.__module__) == data.to_json()

    def test_the_course(self, lab, original, data, tmp_pub_dir):
        ours, theirs = _scheme(lab, data).informations, _scheme(original, _as(original, data)).informations
        for language in ('en', 'fr'):
            (title, course), (_, expected) = (_text(text, language).split('\n', 1) for text in (ours, theirs))
            assert title.strip('# ') == _text(lab.title, language) and course == expected and len(course) > 15000

    def test_the_questions(self, lab, original, data, tmp_pub_dir):
        """The same texts, hints and solutions; only the question that says how the lab works differs."""
        _instructor_mode()
        ours = _simulate(lab, data, _nothing).get_questions_ordered()
        theirs = _simulate(original, _as(original, data), _nothing).get_questions_ordered()
        assert len(ours) == len(theirs) == 8
        for n, (a, b) in enumerate(zip(ours, theirs)):
            for language in ('en', 'fr'):
                assert _text(a.title, language) == _text(b.title, language)
                assert (_text(a.description, language) == _text(b.description, language)) == (n > 0), (n, language)
        # a project of one lab is not a project of the other: each has the answers and the hints of its own
        assert not {q.question_hash for q in ours} & {q.question_hash for q in theirs}

    @pytest.mark.parametrize('state', SOLVE_STATES.values())
    def test_a_solution_does_the_same_things(self, lab, original, data, tmp_pub_dir, state):
        ours, theirs = _state_ops(lab, data, state), _state_ops(original, _as(original, data), state)
        assert {m for _, m, _ in ours} == {m for _, m, _ in theirs}
        for machine in {m for _, m, _ in ours}:
            commands, files = _done(ours, machine)
            expected, expected_files = _done(theirs, machine)
            ignored = {'mkdir -p /etc/nftables.d', isp_state_wait()}
            assert [c for c in commands if c not in ignored] == [c for c in expected if c not in ignored], machine
            assert files == expected_files, machine

    @pytest.mark.parametrize('kind', CAPTURES)
    def test_the_recorded_evaluations_of_the_original(self, lab, original, tmp_pub_dir, kind):
        """The evaluations of isp-access.py, its commands sent to the guests: the same tests, the same grades."""
        data, outputs, _ = _capture(original, MOCK_ORIGINAL, kind)

        def answered(machine, command, step):
            if machine in GUESTS:
                command = _plain(command)
            return outputs[(machine, step)][command]                    # a command of its own would be missing here

        states = () if kind == 'untouched' else (kind,)
        ours = _simulate(lab, _as(lab, data), answered, states)
        theirs = _simulate(original, data, lambda m, c, s: outputs[(m, s)][c], states)
        assert _grades(ours) == _grades(theirs)
        assert {key: len(commands) for key, commands in ours.get_tests().items()} \
            == {key: len(commands) for key, commands in theirs.get_tests().items()}


    def test_the_same_grades_when_an_answer_is_wrong(self, lab, original, tmp_pub_dir):
        """Each recorded answer of a solved project lost, and each dial of a subscriber answered as another one: what a wrong
        solution costs is what it costs in isp-access.py."""
        data, outputs, _ = _capture(original, MOCK_ORIGINAL, 'final')
        ours = _as(lab, data)
        damages = []
        for (machine, step), commands in outputs.items():
            for command, (out, _code) in commands.items():
                damages.append(((machine, step, command), ('', 1)))
                document = json.loads(out) if out.startswith('{"') else {}
                dials = document.get('dials') or {}
                for name in dials:
                    for other in dials:
                        if other != name:
                            changed = {**document, 'dials': {**dials, name: dials[other]}}
                            damages.append(((machine, step, command), (json.dumps(changed), 0)))
        costs = set()
        for where, answer in damages:
            def answered(machine, command, step):
                return answer if (machine, step, command) == where else outputs[(machine, step)][command]

            theirs = _simulate(original, data, answered, ('final',))
            grade = _simulate(lab, ours, lambda m, c, s: answered(m, _plain(c) if m in GUESTS else c, s), ('final',))
            assert _grades(grade) == _grades(theirs), where
            costs.add(_totals(theirs))
        assert len(damages) > 50 and len(costs) > 10, (len(damages), sorted(costs))    # they do cost points, and not all the same


def isp_state_wait():
    from state_helpers import WAIT_FOR_SYSTEMD_CMD
    return WAIT_FOR_SYSTEMD_CMD


class TestGuests:
    def test_nothing_is_written_on_the_machine_of_a_guest(self, lab, data, tmp_pub_dir):
        """The students are in the guest: a file of the machine would never be seen by them."""
        for state in ('initial', 'final', *(f'restart_{m}' for m in RESTARTED)):
            for _step, machine, op in _state_ops(lab, data, state):
                if machine in GUESTS:
                    if hasattr(op, 'filename'):
                        assert op.filename in (uml.TOOL_PATH, uml.SHELL_PATH, uml.CONF_PATH), (state, op.filename)
                    else:
                        assert uml.TOOL_PATH in op, (state, op[:80])

    def test_what_a_guest_has_at_the_start(self, lab, data, tmp_pub_dir):
        ops = _state_ops(lab, data, 'initial')
        ips = data.ips
        for machine, own in {'bng1': ips.bng1_core, 'cpe1': ips.cpe1_lan, 'bng2': ips.bng2_mgmt, 'bng5': ips.bng5_mgmt,
                             'bng6': ips.bng6_mgmt, 'cpe6': ips.cpe6_lan}.items():
            commands, files = _done(ops, machine)
            # pppd's RADIUS plugin finds its own address by the name of the machine
            assert f'{own.ip} {machine}\n' in files['/etc/hosts'][0]
            assert files[lab.FORWARD_CONF][0] == 'net.ipv4.ip_forward = 1\n'
            assert 'systemctl enable -q --now nftables' in commands
            assert ('oifname "ppp0" masquerade' in files.get(lab.NAT_NFT, ('',))[0]) == (machine in lab.BOXES)
        for machine in GUESTS:
            commands, files = _done(ops, machine)
            networks = [name for name in files if name.startswith('/etc/systemd/network/')]
            assert len(networks) == lab.GUESTS[machine], machine
        # the lines carry no address: a session does
        for machine, line in (('bng1', 'eth1'), ('cpe1', 'eth0'), ('sub1', 'eth0'), ('test5', 'eth0'), ('bng6', 'eth1')):
            text = _done(ops, machine)[1][f'/etc/systemd/network/20-{line}.network'][0]
            assert 'Address=' not in text.replace('LinkLocalAddressing', '') and 'RequiredForOnline=carrier' in text

    def test_the_machines_of_a_part_start_empty(self, lab, data, tmp_pub_dir):
        ops = _state_ops(lab, data, 'initial')
        for machine in ('bng1', 'cpe1', 'bng2', 'bng5'):
            commands, files = _done(ops, machine)
            text = '\n'.join([*commands, *files, *(content for name, (content, _) in files.items())])
            for word in ('pppoe-server', isp_access.CHAP_SECRETS, isp_access.PEERS_DIR, 'radius', 'ip-up.d', 'maxseg', 'pon isp'):
                assert word not in text.replace("RADIUS", ''), (machine, word)

    def test_the_probes(self, lab, data, tmp_pub_dir):
        ops = _state_ops(lab, data, 'initial')
        probe = (_REPO / 'lib' / 'pppoe_probe.py').read_text()
        for machine in GUESTS:
            files = _done(ops, machine)[1]
            assert (files.get(isp_access.PPPOE_PROBE_PATH, ('',))[0] == probe) == (machine in {*HIDDEN_GUESTS, *lab.TEST_LINES})
            assert (isp_access.PPPOE_DIAL_PATH in files) == (machine in lab.TEST_LINES)

    def test_every_script_is_read_by_bash(self, lab, data, tmp_pub_dir):
        for state in ('initial', 'final', 'restart_bng6', 'restart_cpe6'):
            scripts = [_script(op) for _, m, op in _state_ops(lab, data, state) if m in GUESTS and isinstance(op, str)]
            assert any(scripts)
            done = subprocess.run(['bash', '-n'], input='\n'.join(s for s in scripts if s), capture_output=True, text=True)
            assert done.returncode == 0, (state, done.stderr)

    def test_the_tests_leave_a_guest_the_time_to_start(self, lab, data, tmp_pub_dir):
        for (machine, _step), commands in _simulate(lab, data, _nothing).get_tests().items():
            if machine in GUESTS:
                assert all(timeout >= uml.TEST_TIMEOUT for _command, timeout in commands), machine


class TestRestart:
    """What a student may do: start one of the visible guests again as it was."""

    def test_the_states(self, lab):
        states = {name: getattr(lab.NetScheme, name) for name in dir(lab.NetScheme)
                  if hasattr(getattr(lab.NetScheme, name), '_sre_state_description')}
        allowed = {name for name, state in states.items() if state._sre_state_user_allowed}
        assert allowed == {f'restart_{machine}' for machine in RESTARTED}
        for machine in RESTARTED:
            description = states[f'restart_{machine}']._sre_state_description
            english, french = _text(description, 'en'), _text(description, 'fr')
            assert english.startswith(f'Start {machine} again') and french.startswith(f'Recommencer avec {machine} ')
            assert lab._TRANSLATIONS['fr'][english] == french

    @pytest.mark.parametrize('machine', RESTARTED)
    def test_the_guest_is_what_it_was(self, lab, data, tmp_pub_dir, machine):
        """Thrown away, then given everything it had at the start of the project, its faults included."""
        initial, again = _state_ops(lab, data, 'initial'), _state_ops(lab, data, f'restart_{machine}')
        mine = [op for _, m, op in again if m == machine]
        reset = f'{uml.TOOL_PATH} reset'
        assert mine.count(reset) == 1 and mine.index(reset) < mine.index(f'{uml.TOOL_PATH} start')
        before, before_files = _done(initial, machine)
        after, after_files = _done([(0, m, op) for _, m, op in again if op != reset], machine)
        assert after == before and after_files == before_files

    def test_a_box_dials_again_with_the_pppd_it_has(self, lab):
        """SIGHUP: pppd hangs up and, being told to persist, dials again; ended, the box would stay offline."""
        assert lab.DIAL_AGAIN_CMD == 'pkill -HUP -x pppd; true'

    @pytest.mark.parametrize('before, after, sleeps', [('1', 3, 3), ('1', 99, 21), ('', 99, 1)])
    def test_a_box_that_was_online_is_waited_for(self, lab, tmp_path, before, after, sleeps):
        """After restart_bng6: as long as it takes, 20 s at most; not at all for a box that was offline (its fault is there)."""
        (tmp_path / 'log').write_text('')
        stand_ins = {'ip': f'n=$(grep -c sleep {tmp_path}/log); h=$(grep -c pkill {tmp_path}/log)\n'
                           f'if [ $h = 0 ]; then [ -n "{before}" ]; else [ $n -ge {after} ]; fi && echo "ppp0 inet 10.0.0.9"\n',
                     'sleep': f'echo "sleep $*" >> {tmp_path}/log\n', 'pkill': f'echo "pkill $*" >> {tmp_path}/log\n'}
        for name, text in stand_ins.items():
            (tmp_path / name).write_text('#!/bin/sh\n' + text)
            (tmp_path / name).chmod(0o755)
        done = subprocess.run(['sh', '-c', lab.BACK_ONLINE_CMD], env={'PATH': f'{tmp_path}:/usr/bin:/bin'}, capture_output=True, text=True)
        log = (tmp_path / 'log').read_text().splitlines()
        assert done.returncode == 0 and log[0] == 'pkill -HUP -x pppd' and log.count('sleep 1') == sleeps

    @pytest.mark.parametrize('machine', RESTARTED)
    def test_the_other_machines_keep_their_work(self, lab, data, tmp_pub_dir, machine):
        others = {m: _done(_state_ops(lab, data, f'restart_{machine}'), m)
                  for _, m, _ in _state_ops(lab, data, f'restart_{machine}') if m != machine}
        # the other end of the session of a box: it dials again, or its session is ended
        expected = {'bng1': {'cpe1': lab.DIAL_AGAIN_CMD}, 'bng6': {'cpe6': lab.BACK_ONLINE_CMD},
                    'cpe1': {'bng1': 'pkill -x pppd; true'}, 'cpe6': {'bng6': 'pkill -x pppd; true'}}.get(machine, {})
        assert others == {m: ([command], {}) for m, command in expected.items()}


class TestTexts:
    @pytest.fixture()
    def session(self, lab, data, tmp_pub_dir):
        _instructor_mode()
        return _simulate(lab, data, _nothing).get_questions_ordered()[0].description

    def test_the_session_question(self, session):
        for language, words in (('en', ('kernel of their own', '`reboot`', '`pppoe-server`', 'hang up before an')),
                                ('fr', ('un noyau à elles', '`reboot`', '`pppoe-server`', 'raccrochez avant une'))):
            text = _text(session, language)
            student = strip_instructor(text)
            assert has_solution(text) and hint_levels(text) == []
            for word in words:
                assert word in ' '.join(student.split()), (language, word)
            assert 'User Mode Linux' in text and 'User Mode Linux' not in student and 'isp-access.py' not in student
            for name in HIDDEN_GUESTS:
                assert f'`{name}`' not in student
        assert "l'enseignant" in _text(session, 'fr') and 'For the instructor' not in _text(session, 'fr')

    def test_the_words_of_the_button(self, lab, session):
        """The session question names the states as the students read them."""
        assert '*Start … again*' in _text(session, 'en') and '*Recommencer avec …*' in _text(session, 'fr')

    def test_nothing_of_a_solution_for_a_student(self, lab, data, tmp_pub_dir):
        for question in _simulate(lab, data, _nothing).get_questions_ordered():
            for language in ('en', 'fr'):
                assert not has_solution(keep_fragments(_text(question.description, language), instructor=False, hints=0))


class TestReplay:
    """Real evaluations of this lab."""

    def test_the_captures_are_those_of_this_lab(self, lab, tmp_pub_dir):
        assert sorted(p.stem for p in MOCK.glob('*.json')) == sorted(CAPTURES)
        for kind in CAPTURES:
            data, outputs, _ = _capture(lab, MOCK, kind)
            registered = {key: {command for command, _t in commands}
                          for key, commands in _simulate(lab, data, _nothing).get_tests().items()}
            assert {key: set(commands) for key, commands in outputs.items()} == registered, kind

    @pytest.mark.parametrize('kind', CAPTURES)
    def test_grades(self, lab, tmp_pub_dir, kind):
        data, outputs, captured = _capture(lab, MOCK, kind)
        grade = _simulate(lab, data, lambda m, c, s: outputs[(m, s)][c], () if kind == 'untouched' else (kind,))
        expected = {part: points if kind in ('final', SOLVE_STATES[part]) else 0 for part, points in POINTS.items()}
        assert _by_part(grade) == expected
        assert _totals(grade) == (sum(expected.values()) - expected['bonus'], expected['bonus']) == tuple(captured['total'])

    def test_final_is_the_maximum(self, lab, tmp_pub_dir):
        data, outputs, _ = _capture(lab, MOCK, 'final')
        grade = _simulate(lab, data, lambda m, c, s: outputs[(m, s)][c], ('final',))
        assert _totals(grade) == (TOTAL, BONUS) and sum(m for _, m, bonus, _ in _grades(grade).values() if not bonus) == TOTAL

    @pytest.mark.parametrize('machine, part', [('sub1', 'part1'), ('sub2', 'part2'), ('sub5', 'part5'), ('sub6', 'part6')])
    def test_a_guest_that_does_not_answer(self, lab, tmp_pub_dir, machine, part):
        """No point without the subscriber of the site, and the other parts keep theirs."""
        data, outputs, _ = _capture(lab, MOCK, 'final')
        grade = _simulate(lab, data, lambda m, c, s: ('', 255) if m == machine else outputs[(m, s)][c], ('final',))
        lost = {p for p, points in _by_part(grade).items() if points < POINTS[p]}
        assert lost == {part}

    def test_the_rates_of_a_guest(self, lab, tmp_pub_dir):
        """tbf and the policer in a guest give the plan, as on an ordinary machine."""
        data, outputs, _ = _capture(lab, MOCK, 'final')
        run = isp_access.parse_pppoe_probe(next(iter(outputs[('sub5', 1)].values()))[0])
        for name, down, up in (('first', data.p5_downs[1], data.p5_ups[1]), ('second', data.p5_downs[2], data.p5_ups[2])):
            checks = run.dial(name).checks
            assert 0.9 <= checks['down']['kbit'] / down <= 1.05 and 0.9 <= checks['up']['kbit'] / up <= 1.05
