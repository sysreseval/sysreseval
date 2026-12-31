"""The sockets lab (lab/sre/_DRAFT_misc/sockets.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/sockets/: base13 and init13 1.55, Kathara,
2026-12-30): untouched, then after `final`.  The tool of the evaluation prints one JSON document with one key per check
and the units of prod are printed one after the other, so the tests mix the two evaluations part by part.  What the
programs of the lab, wrong ones and right ones, do in front of the tool is in tests/test_netprog.py.
"""
import ast
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import netprog  # noqa: E402
import netprog_probe  # noqa: E402
from sysadmin import MARK, UNIT_MARK  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'sockets.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'sockets'

ELEMENTS = {
    'part1': {'fetch_document': 4, 'fetch_list': 3, 'fetch_refused': 2, 'fetch_cut': 3, 'fetch_silent': 2},
    'part2': {'calc_remote': 4, 'calc_next': 3, 'calc_reset': 3, 'calc_restart': 3, 'calc_busy': 3},
    'part3': {'room_relay': 5, 'room_silent': 4, 'room_moves': 4, 'room_crowd': 3, 'room_stuck': 4},
    'part4': {'digest_one': 3, 'digest_cut': 4, 'digest_together': 4, 'digest_sizes': 3, 'digest_left': 2,
              'digest_limit': 2},
    'part5': {'ask_answer': 2, 'ask_again': 4, 'ask_foreign': 2, 'ask_gives_up': 2, 'stock_answers': 2,
              'stock_once': 4, 'stock_two': 2},
    'part6': {'service_active': 4, 'service_account': 3, 'service_stops_busy': 2, 'service_stops_idle': 2,
              'service_journal': 3, 'service_crash': 2},
    'part7': {'upload': 5, 'status': 5, 'sensors': 5},
    'bonus_tls': {'tls_server': 2, 'tls_failed': 2, 'tls_client': 2},
    'bonus_loop': {'loop_crowd': 3, 'loop_cut': 1, 'loop_lazy': 2},
    'bonus_activation': {'activation_socket': 2, 'activation_reply': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if not k.startswith('bonus'))              # 117
BONUS = sum(v for k, v in POINTS.items() if k.startswith('bonus'))                  # 16
STATES = {part: f'solve_{part}' for part in POINTS}
HASHES = {
    'Sockets: this session': '8b2f5197175aee33',
    'fetch.py: a document, whole or not at all': '2ead0a939665e204',
    'calc.py: one client after the other': '6736d12a0bd7424d',
    'room.py: a chat room': '2dd7e49212e0cd87',
    'digest.py: a header, then a payload': '23eba9d6b29dabc0',
    'ask.py: a client that asks again': '0a85b22ea5325449',
    'stock.py: a server that takes once': 'aa23d411ff996f2e',
    '.py becomes a service': '42b516e5d259f2a9',
    'Ticket 1: repair/upload.py': '380fde944b4275e8',
    'Ticket 2: repair/status.py': 'ce133e75a509cf79',
    'Ticket 3: repair/sensors.py': '7c14691a3ea4bb76',
    'Bonus: tls_server.py and tls_client.py': '0ceb743a2a9fbcb9',
    'Bonus: loop.py: one loop': '5bbd4c63757afbef',
    ': started by its first client': 'b83f71972dbe6d05',
}
NUMBERS = ('', 'I.', 'II.', 'III.', 'IV.', 'V.1.', 'V.2.', 'VI.', 'VII.1.', 'VII.2.', 'VII.3.', 'VIII.', 'IX.', 'X.')
QUESTIONS = list(HASHES.values())[1:]           # those of a part or of a bonus
# {the question: the program whose functions its last hint and its solution show}
PROGRAMS = {'fetch.py': QUESTIONS[0], 'calc.py': QUESTIONS[1], 'room.py': QUESTIONS[2], 'digest.py': QUESTIONS[3],
            'ask.py': QUESTIONS[4], 'stock.py': QUESTIONS[5], 'tls_server.py': QUESTIONS[10],
            'tls_client.py': QUESTIONS[10], 'loop.py': QUESTIONS[11]}
TICKETS = {'upload': QUESTIONS[7], 'status': QUESTIONS[8], 'sensors': QUESTIONS[9]}
# the part each check of the tool belongs to, by the beginning of its name
CHECK_PARTS = {'fetch': 'part1', 'calc': 'part2', 'room': 'part3', 'digest': 'part4', 'ask': 'part5', 'stock': 'part5',
               'service': 'part6', 'upload': 'part7', 'status': 'part7', 'sensors': 'part7', 'tls': 'bonus_tls',
               'loop': 'bonus_loop', 'activation': 'bonus_activation'}
LEVELS = (1, 2, 3)


def _expected(part):
    return (0, POINTS[part]) if part.startswith('bonus') else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('sockets_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


@pytest.fixture()
def quick(lab, monkeypatch):
    """Many draws without their certificates."""
    monkeypatch.setattr(lab.netprog, 'make_tls', lambda: {
        'authorities': {'lab': 'A', 'judge': 'B'},
        'certificates': {name: name for name in ('dev', 'dev_key', 'hub', 'hub_key')}})


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


@pytest.fixture(autouse=True)
def _pub(tmp_pub_dir):
    """The projects of the tests are in a directory of their own."""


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


def _file_ops(ops, machine=None):
    return [op for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for op in _file_ops(ops, machine)}


def _holders(ops, text):
    """The machines whose files or commands hold *text*."""
    return {m for (_s, m), op_list in ops.items() for op in op_list
            if text in (op.content.decode() if hasattr(op, 'content') else str(op))}


def _simulate(lab, data, outputs, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code).  The tests registered
    may grow from one pass to the next, never change."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    known, step = {}, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        assert all(current.get(key) == commands for key, commands in known.items()), "a test of a done step changed"
        known = {key: commands for key, commands in current.items() if key[1] <= step}
        if step > grade.max_step:
            return grade
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _parts(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts.setdefault(str(e.grade_part), [0, 0])[1 if e.bonus else 0] += e.grade
    return {k: tuple(v) for k, v in parts.items()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _questions(lab, data, instructor=False):
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    return _simulate(lab, data, lambda *_a: ('', 1)).get_questions_ordered()


LANGS = ('en', 'fr')
HINT = {'en': 'Hint', 'fr': 'Indice'}


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _holds_address(text, address):
    """(10.0.0.19 is not in 10.0.0.190.)"""
    return re.search(rf'(?<![0-9.]){re.escape(address)}(?![0-9])', text) is not None


def _texts(lab, data, lang='en', **kwargs):
    return {q.question_hash: _text(q.description, lang) for q in _questions(lab, data, **kwargs)}


def _blocks(text):
    """The blocks of code of a text, without the comments of its examples."""
    return [re.sub(r'(?m)\s*#.*$', '', block) for block in re.findall(r'(?ms)^```\w*\n(.*?)^```', text)]


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


def _capture(name):
    return json.loads((MOCK / f'pair-{name}.json').read_text())


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _replay(lab, capture, hints=()):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)
    met = set()

    def outputs(machine, command, step):
        met.add((machine, command, step))
        return table[(machine, command, step)]          # a command that is not in the recording: an error here
    grade = _simulate(lab, _data_of(lab, capture), outputs, hints=hints)
    assert met == set(table)
    return grade


def _tool(capture):
    """The entry of the capture that holds the document of the tool: ``[output, status]``."""
    return capture['outputs']['judge 2'][netprog.JUDGE_CMD]


def _units(capture):
    """The entry with the units of prod."""
    [command] = [c for c in capture['outputs']['prod 1'] if MARK in c]
    return capture['outputs']['prod 1'][command]


def _part_of(check):
    """(None: the time the tool took.)"""
    return CHECK_PARTS[check.split('_')[0]] if check != 'seconds' else None


def _pieces(text):
    """The output of the units, cut in the pieces of the service, of the activation, and of the account."""
    head, service, socket, activated = re.split(rf'(?m)^(?={re.escape(UNIT_MARK)} )', text)
    activated, account = activated.split(f'{MARK}-RC units 0\n')
    return head, service, socket + activated, account


def _mixed(done):
    """The final evaluation where only the parts of *done* are done, the rest being the untouched one."""
    final, base = _capture('final'), _capture('untouched')
    assert final['data'] == base['data']
    after, before = (json.loads(_tool(c)[0]) for c in (final, base))
    assert set(after) == set(before)
    _tool(final)[0] = json.dumps({check: (after if _part_of(check) in done else before)[check] for check in after})
    new, old = _pieces(_units(final)[0]), _pieces(_units(base)[0])
    head, service, activation, account = [
        (new if part is None or part in done else old)[k]
        for k, part in enumerate((None, 'part6', 'bonus_activation', 'part6'))]
    _units(final)[0] = f'{head}{service}{activation}{MARK}-RC units 0\n{account}'
    if 'part6' not in done:
        final['outputs']['prod 3'] = base['outputs']['prod 3']
    return final


def _facts(*path, to):
    """The final evaluation whose document has *to* at *path*."""
    capture = _capture('final')
    document = json.loads(_tool(capture)[0])
    place = document
    for key in path[:-1]:
        place = place[key]
    value = to(copy.deepcopy(place[path[-1]])) if callable(to) else to
    assert place[path[-1]] != value
    place[path[-1]] = value
    _tool(capture)[0] = json.dumps(document)
    return capture


# ---------------------------------------------------------------------------
# the data and the machines
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json() and again.plan == data.plan

    def test_draws(self, lab, quick):
        for _ in range(200):
            d = lab.Data.generate()
            network = ipaddress.ip_network(d.network)
            assert network.prefixlen == 24 and network.is_private
            assert list(d.addresses) == list(lab.MACHINES) and len(set(d.addresses.values())) == 4
            assert all(ipaddress.ip_address(a) in list(network.hosts()) for a in d.addresses.values())
            assert (d.plan['address'], d.plan['prod']) == (d.addresses['judge'], d.addresses['prod'])

    def test_two_projects_differ(self, lab, quick):
        a, b = (lab.Data.generate() for _ in range(2))
        assert a.addresses != b.addresses and a.plan != b.plan

    def test_the_words_leave_no_mark(self, lab, quick):
        """Every QQwordQQ of every program is known, whatever is drawn."""
        for _ in range(60):
            d = lab.Data.generate()
            texts = [*lab.SKELETONS.values(), *lab.SOLUTIONS.values(), lab.SERVICE, lab.SERVICE_SOLUTION, lab.ACTIVATED,
                     lab.ACTIVATED_SOLUTION]
            for text in texts:
                filled = lab.fill(d.plan, text)
                assert 'QQ' not in filled
                ast.parse(filled)
            for text in (lab.SERVICE_UNIT, lab.SOCKET_UNIT, lab.ACTIVATED_UNIT):
                assert 'QQ' not in lab.fill(d.plan, text)


class TestTopology:
    def test_who_has_a_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m in specs if specs[m].get('hidden')} == {'judge'}
        assert {m for m in specs if specs[m].get('allow_connection', True)} == {'dev', 'prod'}
        assert lab.export_kathara_project is False      # it would replay `initial`: the faults, the tool

    def test_the_weight_is_the_sum_of_the_machines(self, lab, ns):
        assert ns.get_weight() == sum(spec['weight'] for spec in lab.NetScheme._machine_specs.values()) == 29


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, quick):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations) == _text(b.informations)

    @pytest.mark.parametrize('lang', LANGS)
    def test_every_reference_has_its_section(self, lab, data, ns, lang):
        course = _text(ns.informations, lang)
        texts = [course, *_texts(lab, data, lang, instructor=True).values()]
        tags = {t for text in texts for t in re.findall(r'@@ref:([a-z]+)@@', text)}
        sections = set(re.findall(r'@@sec[^@]*:([a-z]+)@@', course))
        assert tags <= sections and len(sections) == 15

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_course_does_not_hold_a_solution(self, lab, data, ns, lang):
        """No function of a solution in the course: the parts stay to be written."""
        course = _text(ns.informations, lang)
        for name, text in lab.SOLUTIONS.items():
            solution = lab.fill(data.plan, text)
            for node in ast.parse(solution).body:
                if isinstance(node, ast.FunctionDef):
                    assert ast.get_source_segment(solution, node) not in course, (name, node.name)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_examples_are_python(self, lab, data, ns, lang):
        questions = _texts(lab, data, lang, instructor=True)      # (a ticket shows a few lines, not a whole piece)
        texts = [_text(ns.informations, lang), *(text for h, text in questions.items() if h not in TICKETS.values())]
        examples = [e for text in texts for e in re.findall(r'(?ms)^```python\n(.*?)^```', text)]
        assert len(examples) > 20
        for example in examples:
            lines = example.split('\n')
            indent = min(len(line) - len(line.lstrip()) for line in lines if line.strip())
            ast.parse('\n'.join(line[indent:] for line in lines))

    def test_the_ports_of_the_course_are_those_of_nobody(self, lab, ns, quick):
        """An example copied as it is never meets the servers of the project."""
        ports = {int(p) for p in re.findall(r'\b([5-9]\d{3})\b', _text(ns.informations))}
        assert ports
        for _ in range(100):
            plan = lab.Data.generate().plan
            assert not ports & {*plan['hub'].values(), plan['service']['port'], plan['activation']['port']}


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title, number in zip(questions, HASHES, NUMBERS, strict=True):
            assert _text(q.title).endswith(title) and _text(q.title).startswith(number), _text(q.title)

    def test_the_session_sheet(self, lab, data):
        text = _texts(lab, data)[HASHES['Sockets: this session']]
        for machine in lab.VISIBLE:
            assert f'| `{machine}` | {data.addresses[machine]} |' in text
        assert data.network in text and netprog.DIRECTORY in text
        for kind in netprog_probe.SCENES:
            assert f'`{kind}`' in text, kind            # the kinds of try-server

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_text_of_a_student_tells_the_hidden_side(self, lab, data, lang):
        for text in _texts(lab, data, lang).values():
            shown = keep_fragments(text, instructor=False, hints=3)
            assert 'judge' not in shown and not _holds_address(shown, data.addresses['judge'])

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_faults_are_named_to_the_instructor_only(self, lab, data, lang):
        text = _texts(lab, data, lang, instructor=True)[HASHES['Sockets: this session']]
        faults = f"`upload.py` *{data.plan['repair']['upload']}*"
        assert faults in text and faults not in keep_fragments(text, instructor=False, hints=3)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_numbers_of_the_project(self, lab, data, lang):
        texts, plan = _texts(lab, data, lang), data.plan
        assert f"**{plan['hub']['documents']}**" in texts[PROGRAMS['fetch.py']]
        assert str(plan['hub']['stock']) in texts[PROGRAMS['ask.py']]
        assert f"**{plan['service']['port']}**" in texts[HASHES['.py becomes a service']]
        assert plan['service']['account'] in texts[HASHES['.py becomes a service']]
        assert str(plan['activation']['port']) in texts[HASHES[': started by its first client']]

    @pytest.mark.parametrize('lang', LANGS)
    def test_each_fault_has_its_own_ticket(self, lab, quick, lang):
        d = lab.Data.generate()
        for name, faults in netprog.FAULTS.items():
            said = []
            for fault in faults:
                d.plan['repair'][name] = fault
                says, look, cause = (_text(text, lang) for text in lab.ticket(d, name))
                question = keep_fragments(_texts(lab, d, lang)[TICKETS[name]], instructor=False, hints=0)
                assert says.strip() in question and cause.strip() not in question and look.strip() not in question
                said.append(says)
            assert len(set(said)) == len(faults)


class TestHints:
    """Three free levels on every question of a part or of a bonus, none on the session sheet."""

    @pytest.mark.parametrize('lang', LANGS)
    def test_three_levels(self, lab, data, lang):
        questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description, lang)) == []
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**{HINT[lang]} {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, lang):
        for question_hash, text in list(_texts(lab, data, lang, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                labels = [f"**{HINT[lang]} {n}.**" in shown for n in LEVELS]
                assert labels == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    @pytest.mark.parametrize('lang', LANGS)
    @pytest.mark.parametrize('name', list(PROGRAMS))
    def test_the_last_hint_and_the_solution_hold_the_functions_of_the_state(self, lab, data, name, lang):
        """What the state installs is the skeleton with the functions of the text."""
        text = _texts(lab, data, lang, instructor=True)[PROGRAMS[name]]
        solution = text[text.index('**Solution.**'):]
        last = text[text.index(f'**{HINT[lang]} 3.**'):text.index('**Solution.**')]
        right, given = (lab.fill(data.plan, some[name]) for some in (lab.SOLUTIONS, lab.SKELETONS))
        known = {node.name: ast.unparse(node) for node in ast.parse(given).body if isinstance(node, ast.FunctionDef)}
        changed = [node for node in ast.parse(right).body
                   if isinstance(node, ast.FunctionDef) and known.get(node.name) != ast.unparse(node)]
        assert changed
        for node in changed:
            source = ast.get_source_segment(right, node)
            assert source in solution and source in last, node.name

    @pytest.mark.parametrize('lang', LANGS)
    @pytest.mark.parametrize('name, fault', [(n, f) for n, faults in netprog.FAULTS.items() for f in faults])
    def test_the_lines_of_a_ticket_applied_as_written_repair_the_program(self, lab, quick, name, fault, lang):
        """Both texts show the wrong lines and what takes their place: nothing wrong may stay beside them."""
        d = lab.Data.generate()
        d.plan['repair'][name] = fault
        text = _texts(lab, d, lang, instructor=True)[TICKETS[name]]
        last, solution = text.index(f'**{HINT[lang]} 3.**'), text.index('**Solution.**')
        for part in (text[last:solution], text[solution:]):
            [now, right] = re.findall(r'(?ms)^```python\n(.*?)\n```', part)
            given = lab.broken(name, fault)
            assert given.count(now) == 1 and given.replace(now, right) == lab.REPAIRED[name]

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_the_hints_are_free(self, lab, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in QUESTIONS for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


class TestTitles:
    def test_english_first(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title).startswith("Sockets: clients and servers in Python")
        assert _text(lab.title, 'fr').startswith("Sockets : clients et serveurs en Python")

    def test_the_french_shows_the_same_code(self, lab, data, ns):
        """Commands, programs and outputs are the same in both languages, but for the comments and three diagrams."""
        english, french = (_blocks(_text(ns.informations, lang)) for lang in LANGS)
        other = [n for n, pair in enumerate(zip(english, french, strict=True)) if pair[0] != pair[1]]
        diagrams = [n for n, block in enumerate(english) if re.search('program A|receiver:|payload, ', block)]
        assert other == diagrams and len(diagrams) == 3
        questions = (_texts(lab, data, lang, instructor=True).values() for lang in LANGS)
        for text, translated in zip(*questions, strict=True):
            assert _blocks(text) == _blocks(translated)

    def test_the_numbers_with_decimals(self, lab, data):
        ask, service = PROGRAMS['ask.py'], HASHES['.py becomes a service']
        delay, seconds = data.plan['udp']['delay'], f"{data.plan['service']['seconds']:.1f}"
        english, french = (_texts(lab, data, lang) for lang in LANGS)
        assert english[ask].count(f' {delay} s') == french[ask].count(f' {delay} s'.replace('.', ',')) == 3
        assert f' {seconds} s.' in english[service] and f" {seconds.replace('.', ',')} s." in french[service]
        assert not re.search(r'\d\.\d+ s\b', french[ask] + french[service])

    def test_the_entry_of_the_directory(self, lab, ns):
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text(encoding='utf-8'))
        assert titles[_LAB_PATH.name] == {lang: _text(lab.title, lang) for lang in LANGS}
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()
        assert titles['@languages'][_LAB_PATH.name] == list(LANGS)
        assert titles['@save_restore'][_LAB_PATH.name] is True


# ---------------------------------------------------------------------------
# what is given, and the states
# ---------------------------------------------------------------------------


class TestGiven:
    def test_the_skeletons(self, lab, data):
        assert set(lab.SKELETONS) == set(lab.SOLUTIONS) == set(PROGRAMS)
        for name, text in lab.SKELETONS.items():
            filled = lab.fill(data.plan, text)
            compile(filled, name, 'exec')
            assert text.startswith('#!/usr/bin/env python3\n"""' + name) and 'raise NotImplementedError' in text
            assert 'NotImplementedError' not in lab.SOLUTIONS[name]
            # its description, the protocol, is that of the solution
            assert ast.get_docstring(ast.parse(filled)) == ast.get_docstring(ast.parse(lab.fill(data.plan,
                                                                                               lab.SOLUTIONS[name])))

    def test_a_given_file_solves_no_other_part(self, lab):
        """What a part is about is in no file given for another one: skeletons, programs of prod, tickets."""
        keys = {
            'part2': r'SO_REUSEADDR|setsockopt',
            'part3': r'Thread\(|MSG_DONTWAIT|SO_SNDTIMEO|with lock',
            'part4': r'struct\.|\.pack\(|\.unpack', 'part5': r'time\.monotonic|random',
            'part6': r'signal\.|SIGTERM|flush|User=|Restart=', 'bonus_tls': r'ssl\.|wrap_socket',
            'bonus_loop': r'selectors\.|setblocking|asyncio', 'bonus_activation': r'LISTEN_FDS|fileno=',
        }
        given = [(part, name, lab.SKELETONS[name]) for part, names in lab.PARTS.items() for name in names]
        given += [('part7', f'{n} {fault}', lab.broken(n, fault)) for n in lab.FAULTS for fault in lab.FAULTS[n]]
        given += [('part6', 'service', lab.SERVICE), ('bonus_activation', 'activated', lab.ACTIVATED)]
        for own, name, text in given:
            code = re.sub(r'(?s)""".*?"""|#[^\n]*', '', text)
            for part, pattern in keys.items():
                assert part == own or not re.search(pattern, code), (name, part)
        for part, pattern in keys.items():              # and the patterns do find it in the solution of the part
            right = {'part6': lab.SERVICE_SOLUTION + lab.SERVICE_UNIT, 'bonus_activation': lab.ACTIVATED_SOLUTION}
            assert re.search(pattern, right.get(part) or ''.join(lab.SOLUTIONS[n] for n in lab.PARTS[part])), part

    def test_a_broken_program_has_one_fault(self, lab):
        assert {name: tuple(faults) for name, faults in lab.FAULTS.items()} == netprog.FAULTS
        for name, faults in lab.FAULTS.items():
            for fault in faults:
                text = lab.broken(name, fault)
                compile(text, name, 'exec')
                assert text != lab.REPAIRED[name]


class TestStates:
    MACHINES = {'part6': {'prod'}, 'bonus_activation': {'prod'}}

    @pytest.fixture()
    def initial(self, ns):
        return _state_ops(ns, 'initial')

    def test_who_holds_the_tool(self, data, initial):
        tool = netprog.probe_source()
        for machine in ('hub', 'judge'):
            files = {op.filename: op for op in _file_ops(initial, machine)}
            assert files[netprog.PROBE_PATH].content.decode() == tool
            assert json.loads(files[netprog.PLAN_PATH].content) == data.plan
            assert files[netprog.PLAN_PATH].permissions == 0o600
        for machine in ('dev', 'prod'):
            assert not {netprog.PROBE_PATH, netprog.PLAN_PATH} & set(_files(initial, machine))
            assert netprog.TRY_PATH in _files(initial, machine)

    def test_what_the_students_receive(self, lab, data, initial):
        files = _files(initial, 'dev')
        for name, text in lab.given_programs(data).items():
            assert files[f'{netprog.DIRECTORY}/{name}'] == files[f'{lab.GIVEN}/{name}'] == text
        certificates = data.plan['tls']['certificates']
        assert files[f'{netprog.DIRECTORY}/tls/dev.key'] == certificates['dev_key']
        others = [certificates[key] for key in certificates if key not in ('dev', 'dev_key')]
        assert not [name for name, text in files.items() if text in others]
        assert not _holds_address('\n'.join(files.values()), data.addresses['judge'])

    def test_the_faults_are_not_named_on_the_machine(self, lab, data, initial):
        """`given/` holds the programs as they were: faulty."""
        files = _files(initial, 'dev')
        for name in lab.FAULTS:
            text = files[f'{lab.GIVEN}/repair/{name}.py']
            assert text == lab.broken(name, data.plan['repair'][name]) != lab.REPAIRED[name]
        assert not [text for text in files.values() if 'fault' in text.lower()]

    @pytest.mark.parametrize('part', sorted(STATES))
    def test_a_solve_state_stays_on_the_machine_of_its_part(self, lab, ns, data, part):
        ops = _state_ops(ns, STATES[part])
        assert {m for (_step, m) in ops} == self.MACHINES.get(part, {'dev'})
        written = {name for name in _files(ops, 'dev')}
        wanted = ({f'repair/{name}.py' for name in lab.REPAIRED} if part == 'part7' else set(lab.PARTS.get(part, ())))
        assert written == {f'{netprog.DIRECTORY}/{name}' for name in wanted}

    def test_final_is_every_part(self, ns):
        final = _state_ops(ns, 'final')

        def everything(ops):
            return {(m, getattr(op, 'filename', None), op.content if hasattr(op, 'content') else str(op))
                    for (_s, m), some in ops.items() for op in some}
        assert everything(final) == set().union(*(everything(_state_ops(ns, state)) for state in STATES.values()))

    def test_no_state_for_the_students(self, lab):
        assert set(lab.NetScheme.get_user_allowed_states()) == set()

    def test_a_restore_starts_what_runs_no_more(self, data, ns):
        """Only the files come back: the addresses, the servers of hub, the units of the students."""
        ops = _state_ops(ns, 'restore')
        assert netprog.START_HUB_CMD in _cmds(ops, 'hub')
        for machine in ('dev', 'hub', 'prod', 'judge'):
            assert any(f'ip addr replace {data.addresses[machine]}/24' in c for c in _cmds(ops, machine))
        assert any('daemon-reload' in c and f'{data.service}.service' in c and f'{data.activated}.socket' in c
                   for c in _cmds(ops, 'prod'))


class TestSolutions:
    def test_the_units(self, lab, data):
        service, plan = lab.fill(data.plan, lab.SERVICE_UNIT), data.plan
        assert f"User={plan['service']['account']}\n" in service
        assert f"/opt/{data.service}/{data.service}.py {plan['service']['port']}\n" in service
        assert f"ListenStream={plan['activation']['port']}\n" in lab.fill(plan, lab.SOCKET_UNIT)

    def test_the_text_of_part_6_and_of_the_activation_hold_the_units(self, lab, data):
        texts = _texts(lab, data, instructor=True)
        for title, units in (('.py becomes a service', [lab.SERVICE_UNIT]),
                             (': started by its first client', [lab.SOCKET_UNIT, lab.ACTIVATED_UNIT])):
            text = texts[HASHES[title]]
            for part in (text[text.index('**Hint 3.**'):text.index('**Solution.**')],
                         text[text.index('**Solution.**'):]):
                for unit in units:
                    assert lab.fill(data.plan, unit).strip() in part, title


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_points(self, lab, data):
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        assert {str(p): sum(e.max_grade for e in grade.get_grade_list() if str(e.grade_part) == p)
                for p in POINTS} == POINTS
        assert {title: best for title, (_, best) in _grades(grade).items()} == {
            title: points for elements in ELEMENTS.values() for title, points in elements.items()}
        assert (TOTAL, BONUS) == (117, 16) and _totals(grade) == (0, 0)

    def test_nothing_runs_on_judge_without_the_programs(self, lab, data):
        """A command registered on an earlier pass would run, with an empty archive."""
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        assert {machine for machine, _step in grade.get_tests()} == {'dev', 'prod'}

    @pytest.mark.parametrize('out', ['', 'Killed\n', '{"fetch_whole": ', '[]', '{}', '\x00\xff'])
    def test_a_tool_that_did_not_finish_gives_nothing(self, lab, out):
        capture = _capture('final')
        _tool(capture)[0] = out
        grades = _grades(_replay(lab, capture))
        assert {title for title, (got, _) in grades.items() if got} <= {'service_account', 'service_crash',
                                                                       'activation_socket'}

    def test_untouched_is_zero_and_final_the_maximum(self, lab):
        assert _totals(_replay(lab, _capture('untouched'))) == (0, 0)
        final = _replay(lab, _capture('final'))
        assert _totals(final) == (TOTAL, BONUS) and _lost(final) == set()

    def test_the_skeletons_really_ran(self):
        """The untouched evaluation is 0 because the programs did nothing, not because they were not there."""
        document = json.loads(_tool(_capture('untouched'))[0])
        assert 'NotImplementedError' in json.dumps(document)
        assert not [check for check, facts in document.items() if 'no file' in str(facts)]

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_part_alone_and_everything_but_it(self, lab, part):
        alone = _parts(_replay(lab, _mixed({part})))
        assert alone == {p: _expected(p) if p == part else (0, 0) for p in POINTS}
        rest = _parts(_replay(lab, _mixed(set(POINTS) - {part})))
        assert rest == {p: (0, 0) if p == part else _expected(p) for p in POINTS}

    @pytest.mark.parametrize('path, to, lost', [
        (('fetch_whole', 'status'), 4, {'fetch_document'}),
        (('fetch_whole', 'sha256'), '0' * 64, {'fetch_document'}),
        (('fetch_refused', 'size'), 12, {'fetch_refused'}),
        (('fetch_refused', 'err'), 'refused', {'fetch_refused'}),
        (('fetch_gone', 'status'), 0, {'fetch_cut'}),
        (('fetch_cut', 'requests'), [], {'fetch_cut'}),
        (('fetch_mute', 'seconds'), 7.9, {'fetch_silent'}),
        (('calc_basic', 'got'), lambda got: got[:-1], {'calc_remote'}),
        (('calc_reset', 'got'), lambda got: [None] * len(got), {'calc_reset'}),
        (('calc_busy', 'err'), lambda err: 'Traceback (most recent call last):\n' + err, {'calc_busy'}),
        (('calc_busy', 'status'), 1, {'calc_busy'}),
        (('room_crowd', 'received'), 38, {'room_crowd'}),
        (('room_stuck', 'received'), lambda number: number - 1, {'room_stuck'}),
        (('room_moves', 'left'), lambda left: left[:2] + [None], {'room_moves'}),
        (('digest_sizes', 'got'), lambda got: got[:2], {'digest_sizes'}),
        (('digest_limit', 'closed'), False, {'digest_limit'}),
        (('ask_again', 'seen'), lambda seen: [seen[0], *[[t, p, f'1{text}'] for t, p, text in seen[1:]]], {'ask_again'}),
        (('ask_again', 'seen'), lambda seen: seen[:-1], {'ask_again'}),
        (('ask_answer', 'out'), lambda out: 'received ' + out, {'ask_answer'}),
        (('ask_mute', 'count'), 9, {'ask_gives_up'}),
        (('stock_once', 'got'), lambda got: [got[0], str(int(got[0]) - 1), *got[2:]], {'stock_once'}),
        (('service_busy', 'status'), -15, {'service_stops_busy'}),
        (('service_idle', 'after'), 30, {'service_stops_idle'}),
        (('service', 'port'), 1, {'service_journal'}),
        (('upload', 'photo.bin', 'status'), 1, {'upload'}),
        (('status', 'got'), lambda got: [got[0], {**got[1], 'closed': False}], {'status'}),
        (('sensors', 'got'), lambda got: got[:-1], {'sensors'}),
        (('tls_client', 'stranger', 'seen'), ['a word'], {'tls_client'}),
        (('tls_failed', 'got'), None, {'tls_failed'}),
        (('loop_crowd', 'process'), [201, 0], {'loop_crowd'}),
        (('loop_crowd', 'process'), [1, 200], {'loop_crowd'}),
        (('loop_lazy', 'right'), False, {'loop_lazy'}),
        (('activation', 'got'), None, {'activation_reply'}),
    ])
    def test_a_fact_costs_its_own_element(self, lab, path, to, lost):
        assert _lost(_replay(lab, _facts(*path, to=to))) == lost

    def test_the_commands(self, lab, data):
        """Read first, then run on the hidden machine, then the journal; a time limit for the tool."""
        capture = _capture('final')
        assert set(capture['outputs']) == {'dev 1', 'prod 1', 'judge 2', 'prod 3'}
        assert list(capture['outputs']['judge 2']).count(netprog.JUDGE_CMD) == 1
        assert 20 < lab.JUDGE_TIMEOUT <= 120
