"""Offline tests of the TCP lab (lab/sre/_DRAFT_misc/tcp.py): its data, its states, its forms, its texts, what its
state sets for the count of the SYN and the throughputs accepted by the grader. The parsers are tested in
tests/test_tcp.py.

Two real evaluations (an untouched project, then the same lab after `final`) are replayed through the multi-pass
grade() from tests/mock_data/tcp/{untouched,final}.json, with the captures of the second in tests/mock_data/tcp/final:
as they are, then with another answer, another output or another capture. fenetre.pcap holds the first 160 frames of
the file (the whole zero window) and its last 40 (the end of the connection), of 18722.
"""
import datetime
import importlib.util
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import form_spec, params
from SRE.instructor_text import keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'src' / 'tools')]

import pcap_gen  # noqa: E402
from strip_instructor import strip_source  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'tcp.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'tcp'
CONNECTION_QUESTION = "41cfcb0e090b5bdf"
WINDOW_QUESTION = "8f5070b83a3bf841"
FIXED_WINDOW_QUESTION = "c48e6c366f80fba9"
NETEM_QUESTION = "837e301d47789133"
CWND_QUESTION = "93da7c7130ec29db"
KEEPALIVE_QUESTION = "27e533326665ba44"

POINTS_ON_CAPTURES = 30
PARTS = {'partie1': 19, 'partie2': 15, 'partie3': 12, 'partie4': 23, 'partie5': 21, 'partie6': 9}
MACHINES = {1: {'m1'}, 2: {'m1', 'serveur1'}, 3: {'m1'}, 4: {'m1', 'r1', 'serveur1'}, 5: {'m1', 'r1', 'serveur1'},
            6: {'m1', 'serveur1'}}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('tcp_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _net_scheme(lab, data):
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, username='check',
                                       instance_start_date=datetime.datetime(2000, 1, 1))
    return lab.NetScheme(data=data, running_lab_name=name)


def _commands(ns, state, machine):
    """The commands the state registers on the machine, in the order of the steps."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, state)()
    return [op for step in sorted(ns._ops) for op in ns._ops[step].get(machine, []) if isinstance(op, str)]


def _grade(lab, data, answers=None):
    """grade() on machines that answer nothing: what the typed answers give alone."""
    grade = lab.Grade(net_scheme=_net_scheme(lab, data))
    grade.reset_before_grade()
    grade._answers = answers or {}
    grade.grade()
    return grade


def _state_ops(ns, name):
    """[(step, machine, operation)] registered by the state method *name*, in order."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return [(step, machine, op if isinstance(op, str) else f"{op.filename}\n{op.content.decode()}")
            for step in sorted(ns._ops) for machine, ops in ns._ops[step].items() for op in ops]


def _replay(lab, monkeypatch, kind, answers=None, shared=None, edit=None, change=None, archived=None):
    """The grade of a recorded evaluation, through the multi-pass grade() like run_tests(). *answers*: the state whose
    cheat answers fill the forms; *change*: {question: {field: value}} written over them; *shared*: the directory of
    the captures; *edit* (command, stdout) → stdout stands for another configuration; *archived*: the files of the
    archive that is graded again."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))
    monkeypatch.setattr(lab.NetScheme, 'get_shared_dir', lambda self: str(shared or MOCK / 'no_capture'))
    grade = lab.Grade(net_scheme=_net_scheme(lab, data))
    grade._default_language = lab.default_language
    grade._archived_files = archived
    grade.reset_before_grade()
    grade.grade()
    filled = {q: json.loads(form) for q, form in (grade.get_cheat_answers(answers) or {}).items()} if answers else {}
    for question, fields in (change or {}).items():
        filled.setdefault(question, {}).update(fields)
    grade._answers = {q: json.dumps(fields) for q, fields in filled.items()}
    step = 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        if step > grade.max_step:
            return grade
        for (machine, s), commands in grade.get_tests().items():
            if s <= step:
                for key in list(commands):
                    out, code = captured['outputs'][f'{machine} {s}'][key[0]]
                    commands[key] = (edit(key[0], out) if edit else out), code
        step += 1


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements), sum(e.max_grade for e in elements)


def _lost(grade):
    """{title: points lost} of the elements below their maximum."""
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


def _points(grade, title):
    return next(e.grade for e in grade.get_grade_list() if str(e.title) == title)


def _code_blocks(text):
    return re.findall(r'^```\n(.*?)^```', text, re.M | re.S)


class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()

    def test_a_project_of_before_keeps_the_written_order(self, lab, data):
        stored = json.loads(data.to_json())
        del stored['data']['choice_seed']
        assert lab.Data.from_json(json.dumps(stored)).choice_seed == 0 != data.choice_seed

    def test_the_mss_is_never_that_of_m1(self, lab):
        """With an MTU of 1500 on serveur1, the MSS asked would be the one that m1 announces in its own SYN."""
        assert {lab.Data.generate().mtu_s1 for _ in range(400)} == set(range(1300, 1500, 20))


class TestStates:
    def test_final_is_the_six_parts(self, lab, data):
        """After the path of r1 is put back as it was given, before any capture."""
        ns = _net_scheme(lab, data)
        parts = [op for part in range(1, 7) for op in _state_ops(ns, f'solve_part{part}')]
        final = _state_ops(ns, 'final')
        assert [op for op in final if op[0] > 1] == sorted(parts, key=lambda op: op[0])
        assert {machine for step, machine, _ in final if step == 1} == {'r1'}

    def test_the_captures_of_the_first_parts_come_before_the_netem(self, lab, data):
        steps = {}
        for step, _, op in _state_ops(_net_scheme(lab, data), 'final'):
            for name in (lab.CAPTURE_CONNEXION, lab.CAPTURE_FENETRE, lab.CAPTURE_PERTES, 'root netem delay'):
                if name in op:
                    steps[name] = step
        assert steps[lab.CAPTURE_CONNEXION] < steps[lab.CAPTURE_FENETRE] < steps['root netem delay'] \
            < steps[lab.CAPTURE_PERTES]

    @pytest.mark.parametrize('part', range(1, 7))
    def test_each_part_touches_its_machines(self, lab, data, part):
        ops = _state_ops(_net_scheme(lab, data), f'solve_part{part}')
        assert {machine for _, machine, _ in ops} == MACHINES[part]

    def test_a_capture_is_a_new_file(self, lab, data):
        """tcpdump without its privileges cannot write over a capture that Wireshark left as root."""
        captures = [op for _, machine, op in _state_ops(_net_scheme(lab, data), 'final') if 'tcpdump' in op]
        files = [re.search(r'-w (/shared/\S+)', op)[1] for op in captures]
        assert sorted(files) == sorted(f'/shared/{name}' for name in (
            lab.CAPTURE_CONNEXION, lab.CAPTURE_FENETRE, lab.CAPTURE_PERTES, lab.CAPTURE_KEEPALIVE))
        for op, file in zip(captures, files):
            assert op.startswith(f'rm -f {file}; ') and op.endswith(f'; chmod a+r {file}')

    def test_descriptions(self, lab):
        for name in [f'solve_part{part}' for part in range(1, 7)] + ['final']:
            description = getattr(lab.NetScheme, name)._sre_state_description
            assert set(description) == {'fr', 'en'} and description['fr'] != description['en']


class TestStripped:
    def test_no_solution_is_left(self):
        """The file given without its solutions: neither a state, nor its commands, nor an answer."""
        source = _LAB_PATH.read_bytes()
        stripped = strip_source(source, full=True).data.decode()
        for gone in ('instructor(tr(', 'cheat_answers', 'def final', 'def solve_part', "probe_cmd('stall-server'",
                     "'net.ipv4.tcp_congestion_control': 'reno'", 'reference_nagle_script(nodelay=True)',
                     '"tw_duree": "60 s"', '"fin_from": "m1"', '"port_client": str('):
            assert gone in source.decode() and gone not in stripped, gone


class TestForms:
    def _forms(self, lab, data, seed):
        """{(field, language): the values of the dropdown, in the order shown}"""
        data = lab.Data.from_json(data.to_json())
        data.choice_seed = seed
        forms = {}
        for question in _grade(lab, data).get_questions_ordered():
            if not getattr(question, 'fields', None):
                continue
            for lang, text in dict(question.description).items():
                for match in form_spec.FIELD_RE.finditer(text):
                    chunk = form_spec.parse_field_spec(match[1], match[2])
                    if chunk.kind == 'select':
                        forms[(question.question_hash, chunk.name, lang)] = [value for _, value in chunk.options]
        return forms

    def test_dropdowns_are_shuffled(self, lab, data):
        written = self._forms(lab, data, 0)
        assert len(written) == 2 * 24
        orders = [self._forms(lab, data, seed) for seed in range(1, 25)]
        for (question, name, lang), values in written.items():
            shown = [o[(question, name, lang)] for o in orders]
            assert all(sorted(v) == sorted(values) for v in shown)
            assert all(o[(question, name, 'fr')] == o[(question, name, 'en')] for o in orders)   # one for every language
            assert len({v[0] for v in shown}) > 1

    @pytest.mark.parametrize('state', ['final'] + [f'solve_part{part}' for part in range(1, 7)])
    def test_the_answers_are_options(self, lab, data, state):
        values = self._forms(lab, data, 7)
        answers = _grade(lab, data).get_cheat_answers(state)
        checked = 0
        for (question, name, _), options in values.items():
            if question in answers:
                value = json.loads(answers[question])[name]
                # without a capture, whether serveur1 permits SACK is not known: the state writes the answer "non"
                assert value in options
                checked += 1
        assert checked

    def test_each_part_answers_its_questions(self, lab, data):
        """The state of a part writes in its forms what `final` writes there, and nothing elsewhere."""
        grade = _grade(lab, data)
        final = grade.get_cheat_answers('final')
        parts = [grade.get_cheat_answers(f'solve_part{part}') for part in range(1, 7)]
        assert [len(p) for p in parts] == [3, 2, 1, 3, 1, 1]
        assert {q: form for p in parts for q, form in p.items()} == final


class TestSynCount:
    """The course and the grader count tcp_syn_retries + 1 SYN; a kernel with tcp_syn_linear_timeouts sends more."""

    @pytest.mark.parametrize("state", ["initial", "restore"])
    def test_no_linear_timeout_on_m1(self, lab, data, state):
        commands = _commands(_net_scheme(lab, data), state, 'm1')
        assert any("net.ipv4.tcp_syn_linear_timeouts=0" in c for c in commands)

    def test_a_kernel_without_the_parameter(self, lab, tmp_path):
        """The command is no error where sysctl refuses the name, and it says nothing."""
        fake = tmp_path / 'sysctl'
        fake.write_text("#!/bin/sh\necho \"sysctl: cannot stat $2\" >&2\nexit 1\n")
        fake.chmod(0o755)
        run = subprocess.run(['/bin/sh', '-c', lab.SYN_LINEAR_TIMEOUTS_CMD], capture_output=True, text=True,
                             env={'PATH': f"{tmp_path}:/usr/bin:/bin"})
        assert (run.returncode, run.stdout, run.stderr) == (0, '', '')


class TestThroughputs:
    @pytest.mark.parametrize("before, points", [
        ("300", 2), ("45", 2), ("484", 2), ("10", 2), ("261,5", 2), ("2400", 2),
        ("9", 1), ("0.3", 1), ("300000", 1), ("", 1),
    ])
    def test_undisturbed(self, lab, data, before, points):
        """A few tens to several hundreds of Mbit/s, as the host gives; a value left in kbit/s is refused."""
        grade = _grade(lab, data, {NETEM_QUESTION: json.dumps({"debit_avant": before, "debit_apres": "0.3"})})
        assert _points(grade, "debits") == points

    @pytest.mark.parametrize("after, points", [("0.3", 2), ("300", 1), ("", 1)])
    def test_disturbed(self, lab, data, after, points):
        grade = _grade(lab, data, {NETEM_QUESTION: json.dumps({"debit_avant": "300", "debit_apres": after})})
        assert _points(grade, "debits") == points

    def test_the_solution(self, lab, data):
        answers = json.loads(_grade(lab, data).get_cheat_answers('final')[NETEM_QUESTION])
        low, high = lab.DEBIT_AVANT_MBITS
        assert low <= float(answers["debit_avant"]) <= high


class TestReplay:
    def test_untouched(self, lab, monkeypatch):
        assert _totals(_replay(lab, monkeypatch, 'untouched')) == (0, 99)
        assert json.loads((MOCK / 'untouched.json').read_text())['total'] == [0, 0]

    def test_final(self, lab, monkeypatch):
        grade = _replay(lab, monkeypatch, 'final', answers='final', shared=MOCK / 'final')
        assert _lost(grade) == {} and _totals(grade) == (99, 99)
        recorded = json.loads((MOCK / 'final.json').read_text())
        assert recorded['total'] == [99, 0]
        written = {q: json.loads(form) for q, form in recorded['answers'].items() if q != 'auto_eval_count'}
        assert written == {q: json.loads(form) for q, form in grade.get_cheat_answers('final').items()}

    def test_graded_again_once_the_project_is_closed(self, lab, monkeypatch):
        """The archive holds the four captures: they give the same points without the shared directory."""
        files = _replay(lab, monkeypatch, 'final', answers='final', shared=MOCK / 'final')._files_to_archive()
        assert files == {f.name: f.read_bytes() for f in (MOCK / 'final').iterdir()} and len(files) == 4
        assert _lost(_replay(lab, monkeypatch, 'final', answers='final', archived=files)) == {}
        without = _lost(_replay(lab, monkeypatch, 'final', answers='final', archived={}))     # an older archive
        assert sum(without.values()) == POINTS_ON_CAPTURES

    def test_the_captures_always_fit_in_the_archive(self, lab):
        assert 2 * (lab.MAX_KIB_SMALL + lab.MAX_KIB_BIG) * 1024 <= params.archive_files_max_size

    def test_the_points_of_the_parts(self, lab, monkeypatch):
        points = {}
        for e in _replay(lab, monkeypatch, 'untouched').get_grade_list():
            points[e.grade_part] = points.get(e.grade_part, 0) + e.max_grade
        assert points == PARTS

    @pytest.mark.parametrize('part', range(1, 7))
    def test_the_answers_of_one_part(self, lab, monkeypatch, part):
        """The forms of a part are filled by its own state, the others left empty."""
        grade = _replay(lab, monkeypatch, 'final', answers=f'solve_part{part}', shared=MOCK / 'final')
        lost = _lost(grade)
        assert {e.grade_part for e in grade.get_grade_list() if str(e.title) in lost} == set(PARTS) - {f'partie{part}'}

    def test_a_field_of_before(self, lab, monkeypatch):
        """The answer that a project of before holds for a field that is gone changes nothing."""
        grade = _replay(lab, monkeypatch, 'final', answers='final', shared=MOCK / 'final',
                        change={CONNECTION_QUESTION: {"urandom": "/dev/random"}})
        assert _totals(grade) == (99, 99)

    def test_the_first_choice_everywhere(self, lab, monkeypatch):
        """The dropdowns on their first line, on an untouched project: a few points by luck, never the sum of them."""
        forms = TestForms()
        stored = json.loads(json.loads((MOCK / 'untouched.json').read_text())['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
        data = lab.Data.from_json(json.dumps(stored))

        def total(seed):
            change = {}
            for (question, name, lang), values in forms._forms(lab, data, seed).items():
                change.setdefault(question, {})[name] = values[0]
            return _totals(_replay(lab, monkeypatch, 'untouched', change=change))[0]
        assert total(0) == 22 and total(data.choice_seed) < 11


class TestWindowProbe:
    """The number and the ports of the zero window probe that the student read in /shared/fenetre.pcap."""

    def _lost_with(self, lab, monkeypatch, **fields):
        return _lost(_replay(lab, monkeypatch, 'final', answers='final', shared=MOCK / 'final',
                             change={WINDOW_QUESTION: fields}))

    def test_each_probe_of_the_file(self, lab, monkeypatch):
        for number in (97, 99, 101, 103, 105):
            assert self._lost_with(lab, monkeypatch, probe=str(number)) == {}

    def test_the_last_acknowledgement_is_no_probe(self, lab, monkeypatch):
        """The last frame of m1 is empty and follows a zero window too, but it asks nothing."""
        frames = pcap_gen.load_frames(str(MOCK / 'final' / 'fenetre.pcap'), 1000)
        assert pcap_gen.is_zero_window_probe(frames, len(frames)) and frames[-1]['src_port'] == 33628
        assert self._lost_with(lab, monkeypatch, probe=str(len(frames))) == {
            'trame_zero_window_probe': 4, 'ports_fenetre': 1}

    @pytest.mark.parametrize("probe", ["1", "96", "107", "", "9999"])
    def test_the_ports_of_another_frame(self, lab, monkeypatch, probe):
        """The ports are the same in the whole file: they count with the probe they were read in."""
        assert self._lost_with(lab, monkeypatch, probe=probe) == {'trame_zero_window_probe': 4, 'ports_fenetre': 1}

    def test_wrong_ports(self, lab, monkeypatch):
        assert self._lost_with(lab, monkeypatch, port_client="22802", port_serveur="33628") == {'ports_fenetre': 1}


class TestNagleSegments:
    NAGLE_PORT = 26984

    def test_everything_in_one_call(self, lab, monkeypatch):
        """A nagle.py that writes its message with one sendall() sends one segment, with or without the algorithm."""
        def edit(command, out):
            if not command.startswith('tcpdump -nr'):
                return out
            lines = [line for line in out.splitlines(keepends=True)
                     if not re.search(rf'\.{self.NAGLE_PORT}: .* seq 1:2, ', line)]
            assert len(lines) == len(out.splitlines()) - 1
            text, n = re.subn(rf'(\.{self.NAGLE_PORT}: Flags) \[FP\.\], seq 2:111, (.*) length 109',
                              r'\1 [P.], seq 1:111, \2 length 110', ''.join(lines))
            assert n == 1
            return text
        grade = _replay(lab, monkeypatch, 'final', answers='final', shared=MOCK / 'final', edit=edit)
        assert _lost(grade) == {'segments_nagle': 4}


class TestKeepaliveInterval:
    """The interval that the student read between two probes of /shared/keepalive.pcap, taken through a r1 that loses
    5% of the packets."""

    def _lost_with(self, lab, monkeypatch, value, shared=MOCK / 'final'):
        return _lost(_replay(lab, monkeypatch, 'final', answers='final', shared=shared,
                             change={KEEPALIVE_QUESTION: {"intervalle": value}}))

    @pytest.mark.parametrize("value, lost", [
        ("20", 0), ("18", 0), ("22", 0),    # tcp_keepalive_time
        ("10", 0), ("11", 0),               # the second interval of this file: an answer then a probe were lost
        ("5", 1), ("15", 1), ("30", 1), ("", 1),
    ])
    def test_the_intervals_of_the_file(self, lab, monkeypatch, value, lost):
        assert self._lost_with(lab, monkeypatch, value) == ({'capture_keepalive': lost} if lost else {})

    @pytest.fixture()
    def lossy(self, lab, tmp_path):
        """The captures of `final`, keepalive.pcap being one where the answer to the first probe was lost: probes at
        11.7, 16.8, 27.0, 37.3… s. It comes from another project: its addresses and port are written as those of the
        recorded one."""
        d = json.loads(json.loads((MOCK / 'final.json').read_text())['data'])['data']
        m1, serveur1 = (socket.inet_aton(d['ips'][k].split('/')[0]) for k in ('m1_a', 'serveur1_b'))
        port, new_port = (n.to_bytes(2, 'big') for n in (21278, d['port_lazy']))
        old_m1, old_serveur1 = socket.inet_aton('10.72.18.13'), socket.inet_aton('172.24.156.220')
        raw = (MOCK / 'keepalive_loss.pcap').read_bytes()
        raw, sent = re.subn(re.escape(old_serveur1 + old_m1 + port), lambda _: serveur1 + m1 + new_port, raw)
        raw, received = re.subn(re.escape(old_m1 + old_serveur1) + b'(..)' + re.escape(port),
                                lambda m: m1 + serveur1 + m[1] + new_port, raw, flags=re.S)
        assert (sent, received) == (8, 10)
        shared = tmp_path / 'shared'
        shutil.copytree(MOCK / 'final', shared)
        (shared / lab.CAPTURE_KEEPALIVE).write_bytes(raw)
        return shared

    @pytest.mark.parametrize("value, lost", [("5", 0), ("10", 0), ("20", 0), ("7", 1), ("15", 1), ("", 1)])
    def test_an_answer_that_was_lost(self, lab, monkeypatch, lossy, value, lost):
        """serveur1 sends the next probe tcp_keepalive_intvl after the one left without an answer: 5 s is what the
        file shows, and it was refused."""
        frames = pcap_gen.load_frames(str(lossy / lab.CAPTURE_KEEPALIVE), 1000)
        assert pcap_gen.frame_intervals(frames, pcap_gen.find_keepalives(frames))[:2] == [5.12, 10.24]
        assert self._lost_with(lab, monkeypatch, value, lossy) == ({'capture_keepalive': lost} if lost else {})

    def test_never_between_two_connections(self, lab, monkeypatch, tmp_path):
        """The same connection twice in the file, 3 s apart and from another port of m1: 3 s is no interval."""
        raw = (MOCK / 'final' / 'keepalive.pcap').read_bytes()
        port = next(f['src_port'] for f in pcap_gen.load_frames(str(MOCK / 'final' / 'keepalive.pcap'), 1000))
        records, at = [], 24
        while at < len(raw):
            seconds, micros, size, _ = struct.unpack('<IIII', raw[at:at + 16])
            records.append((seconds, micros, raw[at + 8:at + 16 + size]))
            at += 16 + size
        again = [(s + 3, us, rest.replace(port.to_bytes(2, 'big'), (port + 1).to_bytes(2, 'big'))) for s, us, rest in records]
        shared = tmp_path / 'shared'
        shutil.copytree(MOCK / 'final', shared)
        (shared / lab.CAPTURE_KEEPALIVE).write_bytes(
            raw[:24] + b''.join(struct.pack('<II', s, us) + rest for s, us, rest in sorted(records + again)))
        frames = pcap_gen.load_frames(str(shared / lab.CAPTURE_KEEPALIVE), 1000)
        assert 3.0 in pcap_gen.frame_intervals(frames, pcap_gen.find_keepalives(frames))
        assert self._lost_with(lab, monkeypatch, "3", shared) == {'capture_keepalive': 1}
        assert self._lost_with(lab, monkeypatch, "10", shared) == {}


class TestTexts:
    @pytest.fixture(scope='class')
    def questions(self, lab, data):
        return {q.question_hash: q for q in _grade(lab, data).get_questions_ordered()}

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_no_field_that_tshark_does_not_have(self, lab, data, questions, language):
        """tshark 4.4 refuses the name of the option alone; its number is what the texts give."""
        texts = [q.description.resolve(language) for q in questions.values()]
        texts.append(_net_scheme(lab, data).informations.resolve(language))
        assert not [t for t in texts if re.search(r'tcp\.options\.mptcp\b(?!\.)', t)]
        assert sum("tcp.option_kind == 30" in t for t in texts) == 2

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_the_cwnd_script_reads_ssthresh(self, questions, language):
        """The pattern of the script given, tried on lines of ss: rcv_ssthresh is not ssthresh."""
        task = keep_fragments(questions[CWND_QUESTION].description.resolve(language), instructor=False, hints=0)
        script = next(b for b in _code_blocks(task) if 'awk' in b)
        patterns = [re.compile(p) for p in re.findall(r'match\(\$0, /(.*?)/, \w\)', script)]
        assert len(patterns) == 2
        cwnd, ssthresh = patterns
        before = "\t cubic rto:1000 mss:524 rcvmss:88 cwnd:10 segs_out:1 rcv_ssthresh:64240 rcv_wnd:64240"
        after = "\t cubic rto:224 mss:1388 cwnd:2251 ssthresh:2673 bytes_sent:21841121 rcv_ssthresh:64088"
        assert (cwnd.search(before)[1], ssthresh.search(before)) == ("10", None)
        assert (cwnd.search(after)[1], ssthresh.search(after)[1]) == ("2251", "2673")

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_the_fixed_window_has_a_file_of_its_own(self, questions, language):
        """The evaluation still reads the capture of the question before: neither the task nor a hint writes over it."""
        text = questions[FIXED_WINDOW_QUESTION].description.resolve(language)
        assert '/shared/fixe.pcap' in keep_fragments(text, instructor=False, hints=0)
        assert re.findall(r'-w (/shared/\S+)', text) == ['/shared/fixe.pcap']

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_no_question_on_the_random_devices(self, lab, data, questions, language):
        texts = [q.description.resolve(language) for q in questions.values()]
        texts.append(_net_scheme(lab, data).informations.resolve(language))
        assert not [t for t in texts if '/dev/random' in t]
