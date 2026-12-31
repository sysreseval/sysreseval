"""The lab *HTTP by hand* (lab/sre/_DRAFT_misc/http.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/http/: base13 1.55, Kathara, 2026-12-31):
untouched, then after `final`.  The tool of the evaluation prints one JSON document with one key per check, so the tests
mix the two evaluations part by part.  What the programs of the lab, wrong ones and right ones, do in front of the tool
is in tests/test_webprog.py.
"""
import ast
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import netprog  # noqa: E402
import webprog  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'http.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'http'

ELEMENTS = {
    'part1': {'page': 4, 'form': 4, 'two': 3, 'trail_word1': 2, 'trail_word2': 3},
    'part2': {'api_created': 3, 'api_replaced': 2, 'api_patched': 2, 'api_deleted': 2, 'api_others': 1,
              'sync_creates': 2, 'sync_updates': 2, 'sync_deletes': 2, 'sync_again': 2, 'sync_fails': 2},
    'part3': {'members_session': 4, 'members_cookie': 3, 'members_secret': 2, 'members_logout': 3, 'gate_basic': 3,
              'gate_token': 3},
    'part4': {'fresh_same': 2, 'fresh_changed': 2, 'cached_etag': 2, 'cached_304': 3, 'cached_script': 1,
              'cached_page': 2, 'cached_private': 2, 'cached_match': 2},
    'part5': {'cors_allowed': 3, 'cors_others': 3, 'cors_preflight': 4, 'cors_cookies': 2, 'cors_vary': 2,
              'cors_exposed': 2},
    'part6': {'harvest_pages': 3, 'harvest_wait': 2, 'harvest_again': 3, 'harvest_gone': 2, 'order': 4},
    'part7': {'repair_guestbook': 5, 'repair_files': 5, 'repair_notify': 5},
    'bonus_ws': {'ws_handshake': 2, 'ws_messages': 2, 'ws_control': 2},
    'bonus_ranges': {'ranges_parts': 2, 'ranges_refused': 1, 'ranges_changed': 1},
    'bonus_events': {'events_live': 2, 'events_back': 2},
    'bonus_speak': {'speak_languages': 2, 'speak_encodings': 1, 'speak_vary': 1},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if not k.startswith('bonus'))              # 115
BONUS = sum(v for k, v in POINTS.items() if k.startswith('bonus'))                  # 18
STATES = {part: f'solve_{part}' for part in POINTS}
HASHES = {
    'HTTP by hand: this session': 'c235cffd2c05992d',
    'Three requests, byte by byte': '7eaccd135394bae5',
    'A trail to follow': 'e5fbc1f0c115ce34',
    'Four changes by hand': 'c3146c7af95e9155',
    'sync.sh: a server that follows a file': '0d6faece615dc290',
    'members.py: a session': 'cd1c0b5c3748bd6d',
    'gate.py: a password, then a token': '267ece0346fe9f24',
    'fresh.sh: download only what changed': '84ab68dc1d3c74fb',
    'cached.py: what the caches may do': '8dd89a4d6ac8d47d',
    'cors.py: who may read, and what': '89025a9fe4109435',
    'harvest.py: a list in pages, a server in trouble': '0e70797a4e2c366c',
    'order.py: once, not twice': '1c80b82126317355',
    'Ticket 1: repair/guestbook.py': 'fc5969e47562c202',
    'Ticket 2: repair/files.py': '27e98882278ccf8b',
    'Ticket 3: repair/notify.py': '210bcd39a3039601',
    'ws.py: the frames by hand': 'c6ac73faa22c75e9',
    'ranges.py: the part that is missing': '95fbed0fe127ba2c',
    'events.py: an answer that never ends': '40b953d6042bebaa',
    'speak.py: the language and the size': '9c7d21e1d1e392d4',
}
NUMBERS = ('', 'I.1.', 'I.2.', 'II.1.', 'II.2.', 'III.1.', 'III.2.', 'IV.1.', 'IV.2.', 'V.', 'VI.1.', 'VI.2.', 'VII.1.',
           'VII.2.', 'VII.3.', 'VIII.', 'IX.', 'X.', 'XI.')
SESSION, REQUESTS, TRAIL, CHANGES = list(HASHES.values())[:4]
QUESTIONS = list(HASHES.values())[1:]           # those of a part or of a bonus
# {a program to complete: its question}, {a program to repair: its question}
PROGRAMS = {title.partition(':')[0]: h for title, h in HASHES.items() if re.match(r'[a-z]+\.(py|sh):', title)}
TICKETS = {title.rpartition('/')[2].removesuffix('.py'): h for title, h in HASHES.items() if title.startswith('Ticket')}
# the part each check of the tool belongs to, by the beginning of its name
CHECK_PARTS = {'page': 'part1', 'form': 'part1', 'two': 'part1', 'sync': 'part2', 'members': 'part3', 'gate': 'part3',
               'fresh': 'part4', 'cached': 'part4', 'cors': 'part5', 'harvest': 'part6', 'order': 'part6',
               'guestbook': 'part7', 'files': 'part7', 'notify': 'part7', 'ws': 'bonus_ws', 'ranges': 'bonus_ranges',
               'events': 'bonus_events', 'speak': 'bonus_speak'}
LEVELS = (1, 2, 3)


def _expected(part):
    return (0, POINTS[part]) if part.startswith('bonus') else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('http_lab_under_test', _LAB_PATH)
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
    return {op.filename: op.content.decode('utf-8', 'backslashreplace') for op in _file_ops(ops, machine)}


def _simulate(lab, data, outputs, answers=None, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code).  The tests registered
    may grow from one pass to the next, never change."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade._answers = dict(answers or {})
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


def _nothing(*_args):
    return '', 1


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
    return _simulate(lab, data, _nothing).get_questions_ordered()


LANGS = ('en', 'fr')
HINT = {'en': 'Hint', 'fr': 'Indice'}


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _texts(lab, data, lang='en', **kwargs):
    return {q.question_hash: _text(q.description, lang) for q in _questions(lab, data, **kwargs)}


def _blocks(text):
    """The blocks of code of a text, without the comments of its examples."""
    return [re.sub(r'(?m)\s*#.*$', '', block) for block in re.findall(r'(?ms)^```\w*\n(.*?)^```', text)]


def _holds_address(text, address):
    """(10.0.0.19 is not in 10.0.0.190.)"""
    return re.search(rf'(?<![0-9.]){re.escape(address)}(?![0-9])', text) is not None


def _last_hint_and_solution(text, lang='en'):
    solution = text.index('**Solution.**')
    return text[text.index(f'**{HINT[lang]} 3.**'):solution], text[solution:]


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
    grade = _simulate(lab, _data_of(lab, capture), outputs, answers=capture['answers'], hints=hints)
    assert met == set(table)
    return grade


def _tool(capture):
    """The entry of the capture that holds the document of the tool: ``[output, status]``."""
    return capture['outputs']['judge 2'][webprog.JUDGE_CMD]


def _api(capture):
    """The entry with what the API of part 2 holds."""
    return capture['outputs']['site 1'][webprog.STATE_CMD]


def _part_of(check):
    """(None: the time the tool took.)"""
    return CHECK_PARTS[check.split('_')[0]] if check != 'seconds' else None


def _mixed(done):
    """The final evaluation where only the parts of *done* are done, the rest being the untouched one."""
    final, base = _capture('final'), _capture('untouched')
    assert final['data'] == base['data']
    after, before = (json.loads(_tool(c)[0]) for c in (final, base))
    assert set(after) == set(before)
    _tool(final)[0] = json.dumps({check: (after if _part_of(check) in done else before)[check] for check in after})
    if 'part2' not in done:
        final['outputs']['site 1'] = base['outputs']['site 1']
    if 'part1' not in done:
        final['answers'] = {k: v for k, v in final['answers'].items() if k != TRAIL}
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


class TestName:
    """The name of the lab is the one of a package of Python."""

    def test_the_library_does_not_hide_the_package(self):
        """lib/ is in the path of every lab: a module called http there would break urllib for all of them."""
        assert not (_REPO / 'lib' / 'http.py').exists() and not (_REPO / 'lib' / 'http').exists()

    def test_the_lab_is_loaded_beside_the_package(self, lab):
        import http.client
        assert Path(http.client.__file__).parent.name == 'http' and lab.__file__ == str(_LAB_PATH)
        assert str(_LAB_PATH.parent) not in sys.path


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json() and again.plan == data.plan

    def test_draws(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            network = ipaddress.ip_network(d.network)
            assert network.prefixlen == 24 and network.is_private
            assert list(d.addresses) == list(lab.MACHINES) and len(set(d.addresses.values())) == 3
            assert all(ipaddress.ip_address(a) in list(network.hosts()) for a in d.addresses.values())
            assert d.plan['address'] == d.addresses['judge']
            assert len(set(d.pages)) == 3 and all(name.endswith(f'.{d.domain}') for name in d.pages)

    def test_two_projects_differ(self, lab):
        a, b = (lab.Data.generate() for _ in range(2))
        assert a.addresses != b.addresses and a.plan != b.plan

    def test_the_words_leave_no_mark(self, lab):
        """Every QQwordQQ of every program is known, whatever is drawn, and the programs are right Python."""
        for _ in range(60):
            d = lab.Data.generate()
            for name, text in (*lab.SKELETONS.items(), *lab.SOLUTIONS.items(), ('page.html', lab.PAGE)):
                filled = lab.fill(d.plan, text)
                assert 'QQ' not in filled, name
                if name.endswith('.py'):
                    ast.parse(filled)


class TestTopology:
    def test_who_has_a_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m in specs if specs[m].get('hidden')} == {'judge'}
        assert {m for m in specs if specs[m].get('allow_connection', True)} == {'dev'}
        assert lab.export_kathara_project is False      # it would replay `initial`: the faults, the tool

    def test_the_weight_is_the_sum_of_the_machines(self, lab, ns):
        assert ns.get_weight() == sum(spec['weight'] for spec in lab.NetScheme._machine_specs.values()) == 45


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations) == _text(b.informations)

    @pytest.mark.parametrize('lang', LANGS)
    def test_every_reference_has_its_section(self, lab, data, ns, lang):
        course = _text(ns.informations, lang)
        texts = [course, *_texts(lab, data, lang, instructor=True).values()]
        tags = {t for text in texts for t in re.findall(r'@@ref:([a-z]+)@@', text)}
        sections = re.findall(r'@@sec[^@]*:([a-z]+)@@', course)
        assert tags <= set(sections) and len(sections) == len(set(sections)) == 17

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_course_does_not_hold_a_solution(self, lab, data, ns, lang):
        """No function of a solution in the course: the parts stay to be written."""
        course = _text(ns.informations, lang)
        for name, text in lab.SOLUTIONS.items():
            if name.endswith('.py'):
                solution = lab.fill(data.plan, text)
                for node in ast.parse(solution).body:
                    if isinstance(node, ast.FunctionDef):
                        assert ast.get_source_segment(solution, node) not in course, (name, node.name)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_examples_are_those_of_nobody(self, lab, ns, lang):
        """An example copied as it is never meets a site or a name of the project."""
        course = _text(ns.informations, lang)
        hosts = {h for h in re.findall(r'https?://([a-z0-9.-]+)', course)}
        assert hosts and all(h == 'localhost' or h.endswith(('example.org', '.test')) for h in hosts), hosts
        for _ in range(60):
            assert lab.Data.generate().domain not in course

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_numbers_of_the_course(self, ns, lang):
        """What can be computed again: the size of the first answer, the encodings, the key of the WebSocket."""
        import base64
        import hashlib
        from urllib.parse import quote_plus
        course = _text(ns.informations, lang)
        assert f"Content-Length: {len('<!doctype html><title>Books</title>')}\n" in course
        assert quote_plus('déjà vu & co') in course
        assert f"Basic {base64.b64encode(b'anna:open:sesame').decode()}" in course
        key = b'dGhlIHNhbXBsZSBub25jZQ==' + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
        assert f'Sec-WebSocket-Accept: {base64.b64encode(hashlib.sha1(key).digest()).decode()}' in course
        head, mask, body = (bytes.fromhex(text) for text in ('8185', '37fa213d', '7f9f4d5158'))
        assert (head + mask + body).hex(' ') in course
        assert bytes(b ^ mask[n % 4] for n, b in enumerate(body)) == b'Hello'


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title, number in zip(questions, HASHES, NUMBERS, strict=True):
            assert _text(q.title).endswith(title) and _text(q.title).startswith(number), _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_session_sheet(self, lab, data, lang):
        text = _texts(lab, data, lang)[SESSION]
        for machine in lab.VISIBLE:
            assert f'| `{machine}` | {data.addresses[machine]} |' in text
        for name in lab.SITES:
            assert f'`http://{name}.{data.domain}`' in text
        assert data.network in text and webprog.DIRECTORY in text
        for path in lab.given_programs(data):
            assert f'`{path}`' in text or path.startswith('repair/'), path
        for kind in webprog.SCENES:
            assert f'`{kind}`' in text, kind            # the kinds of try-server

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_text_of_a_student_tells_the_hidden_side(self, lab, data, lang):
        for text in _texts(lab, data, lang).values():
            shown = keep_fragments(text, instructor=False, hints=3)
            assert 'judge' not in shown and not _holds_address(shown, data.addresses['judge'])

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_faults_are_named_to_the_instructor_only(self, lab, data, lang):
        text = _texts(lab, data, lang, instructor=True)[SESSION]
        faults = f"`guestbook.py` *{data.plan['repair']['guestbook']}*"
        assert faults in text and faults not in keep_fragments(text, instructor=False, hints=3)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_words_of_the_trail_are_for_the_instructor(self, lab, data, lang):
        """Nothing a student may read holds the answers of the form, whatever the hints taken."""
        texts, words = _texts(lab, data, lang, instructor=True), data.plan['trail']['words']
        shown = ''.join(keep_fragments(text, instructor=False, hints=3) for text in texts.values())
        assert not [word for word in words if word in shown] and all(word in texts[TRAIL] for word in words)

    @pytest.mark.parametrize('lang', LANGS)
    def test_nothing_is_left_to_fill(self, lab, data, ns, lang):
        """No {name} of a text that was not formatted, no doubled brace, outside the code."""
        for text in (_text(ns.informations, lang), *_texts(lab, data, lang, instructor=True).values()):
            prose = re.sub(r'(?ms)^```.*?^```|`[^`]*`|@@\{.*?\}@@', '', text)
            assert not re.findall(r'\{[a-z_]*\}|\{\{|\}\}', prose)

    @pytest.mark.parametrize('lang', LANGS)
    def test_each_fault_has_its_own_ticket(self, lab, lang):
        d = lab.Data.generate()
        for name, faults in webprog.FAULTS.items():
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
            first = 2 if q.question_hash == TRAIL else 1        # the form says where its two values are read
            assert [text.count(f"**{HINT[lang]} {n}.**") for n in LEVELS] == [first, 1, 1], _text(q.title)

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
    @pytest.mark.parametrize('name', sorted(PROGRAMS))
    def test_the_last_hint_and_the_solution_hold_what_the_state_installs(self, lab, data, name, lang):
        """What the state installs is the skeleton with the functions, or the lines, of the text."""
        parts = _last_hint_and_solution(_texts(lab, data, lang, instructor=True)[PROGRAMS[name]], lang)
        right, given = (lab.fill(data.plan, some[name]) for some in (lab.SOLUTIONS, lab.SKELETONS))
        if name.endswith('.sh'):
            for part in parts:
                [code] = re.findall(r'(?ms)^```bash\n(.*?)^```', part)
                after = re.search(r'(?:What comes after|Ce qui vient après) `([^`]+)`', part)[1] + '\n'
                assert given.count(after) == 1 and right == given[:given.index(after) + len(after)] + '\n' + code
            return
        known = {node.name: ast.unparse(node) for node in ast.parse(given).body if isinstance(node, ast.FunctionDef)}
        changed = [node for node in ast.parse(right).body
                   if isinstance(node, ast.FunctionDef) and known.get(node.name) != ast.unparse(node)]
        assert changed
        for node in changed:
            assert all(ast.get_source_segment(right, node) in part for part in parts), node.name

    @pytest.mark.parametrize('lang', LANGS)
    @pytest.mark.parametrize('name, fault', [(n, f) for n, faults in webprog.FAULTS.items() for f in faults])
    def test_the_lines_of_a_ticket_applied_as_written_repair_the_program(self, lab, name, fault, lang):
        """Out with the lines marked -, in with those marked +: nothing wrong may stay beside them."""
        d = lab.Data.generate()
        d.plan['repair'][name] = fault
        for part in _last_hint_and_solution(_texts(lab, d, lang, instructor=True)[TICKETS[name]], lang):
            [lines] = re.findall(r'(?ms)^```diff\n(.*?)\n```', part)
            program = lab.broken(name, fault)
            for piece in lines.split('\n...\n'):
                now, right = ('\n'.join(line[1:] for line in piece.split('\n') if not line.startswith(mark))
                              for mark in '+-')
                assert program.count(now) == 1
                program = program.replace(now, right)
            assert program == lab.REPAIRED[name]

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_lines_of_the_three_requests(self, lab, data, lang):
        """The last hint and the shell commands of the solution give the bytes that the state writes."""
        hint, solution = _last_hint_and_solution(_texts(lab, data, lang, instructor=True)[REQUESTS], lang)
        wanted = lab.requests(data.plan)
        [lines] = re.findall(r'(?ms)^```\n(.*?)\n```', hint)
        shown = dict(re.findall(r'(?ms)^--- (\S+)\n(.*?)(?=\n--- |\Z)', lines))
        for name, text in wanted.items():
            assert shown[name].rstrip('\n') == text.replace('\r\n', '\n').rstrip('\n'), name
        [commands] = re.findall(r'(?ms)^```bash\n(.*?)\n```', solution)
        for command in commands.split('\n'):
            [_printf, text, _to, path] = shlex.split(command)
            assert text.replace('\\r\\n', '\r\n').replace('%%', '%') == wanted[path.removeprefix('raw/')]

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_the_hints_are_free(self, lab, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in QUESTIONS for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


class TestTitles:
    def test_english_first(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title).startswith("HTTP by hand") and lab.lab_version == '1.1'
        assert _text(lab.title, 'fr').startswith("HTTP à la main")

    def test_the_french_shows_the_same_code(self, lab, data, ns):
        """Requests, commands, programs and outputs are the same in both languages, but for the comments and the notes
        beside the examples of the course."""
        english, french = (_blocks(_text(ns.informations, lang)) for lang in LANGS)
        other = [n for n, pair in enumerate(zip(english, french, strict=True)) if pair[0] != pair[1]]
        assert len(other) == 8
        for n in other:             # a note comes after a gap; the parts of a frame are named in each language
            shown = [[line.split('   ')[0] for line in blocks[n].split('\n')] for blocks in (english, french)]
            assert shown[0] == shown[1] or 'byte 1' in english[n], n
        questions = (_texts(lab, data, lang, instructor=True).values() for lang in LANGS)
        for text, translated in zip(*questions, strict=True):
            assert _blocks(text) == _blocks(translated)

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
            filled, right = lab.fill(data.plan, text), lab.fill(data.plan, lab.SOLUTIONS[name])
            if name.endswith('.sh'):
                assert filled.startswith(f'#!/bin/bash\n# {name} ') and '\nexit 1' in filled and '\nexit 1' not in right
                for script in (filled, right):
                    assert subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True).stderr == ''
                continue
            compile(filled, name, 'exec')
            assert text.startswith('#!/usr/bin/env python3\n"""' + name) and 'raise NotImplementedError' in text
            assert 'NotImplementedError' not in right
            # its description, what is asked, is that of the solution
            assert ast.get_docstring(ast.parse(filled)) == ast.get_docstring(ast.parse(right))

    def test_a_given_file_solves_no_other_part(self, lab):
        """What a part is about is in no file given for another one: skeletons, web.py, programs to repair."""
        keys = {
            'part2': r'pipefail|\bjq\b|--json', 'part3': r'token_urlsafe|HttpOnly|b64decode|WWW-Auth',
            'part4': r'etag|If-None-Match"|Cache-Control|sha256', 'part5': r'Access-Control|Vary',
            'part6': r'Retry-After|findall|uuid4|HTTPError as|2 \*\*', 'bonus_ws': r'sha1\(|\^|0x0F',
            'bonus_ranges': r'Content-Range|bytes=', 'bonus_events': r'event-stream|wait_for|yield',
            'bonus_speak': r'removeprefix\("q=|gzip\.compress|Content-Language',
        }
        given = [(part, name, lab.SKELETONS[name]) for part, names in lab.PARTS.items() for name in names]
        given += [('part7', f'{n} {fault}', lab.broken(n, fault)) for n in lab.FAULTS for fault in lab.FAULTS[n]]
        given += [('', 'web.py', webprog.source(lab.WEB_SOURCE)), ('', 'page', lab.PAGE)]
        for own, name, text in given:
            code = re.sub(r'(?s)""".*?"""|#[^\n]*', '', text)
            for part, pattern in keys.items():
                assert part == own or not re.search(pattern, code), (name, part)
        for part, pattern in keys.items():              # and the patterns do find it in the solution of the part
            assert all(re.search(pattern, lab.SOLUTIONS[n]) for n in lab.PARTS[part]), part

    def test_a_broken_program_has_one_fault(self, lab):
        assert {name: tuple(faults) for name, faults in lab.FAULTS.items()} == webprog.FAULTS
        for name, faults in lab.FAULTS.items():
            for fault in faults:
                text = lab.broken(name, fault)
                compile(text, name, 'exec')
                assert text != lab.REPAIRED[name]

    def test_the_page_of_events_is_right_javascript(self, lab, data):
        """Two levels of quotes: the end of line must still be written \\n in the script of the page."""
        module = {'__name__': 'given'}
        text = lab.fill(data.plan, lab.SKELETONS['events.py']).replace('from web import Answer, run', '')
        exec(compile(text, 'events.py', 'exec'), module)
        assert 'text + "\\n"' in module['PAGE']


class TestStates:
    @pytest.fixture()
    def initial(self, ns):
        return _state_ops(ns, 'initial')

    def test_who_holds_the_tool(self, data, initial):
        for machine in ('site', 'judge'):
            files = {op.filename: op for op in _file_ops(initial, machine)}
            assert files[webprog.PROBE_PATH].content.decode() == webprog.source('webprog_probe.py')
            assert files[netprog.PROBE_PATH].content.decode() == webprog.source('netprog_probe.py')
            assert json.loads(files[webprog.PLAN_PATH].content) == data.plan
            assert files[webprog.PLAN_PATH].permissions == 0o600
        given = _files(initial, 'dev')
        assert not {webprog.PROBE_PATH, netprog.PROBE_PATH, webprog.PLAN_PATH} & set(given)
        assert webprog.TRY_PATH in given

    def test_what_the_students_receive(self, lab, data, initial):
        files = _files(initial, 'dev')
        for name, text in lab.given_programs(data).items():
            assert files[f'{webprog.DIRECTORY}/{name}'] == files[f'{lab.GIVEN}/{name}'] == text
        everything = ''.join(files.values())
        assert not _holds_address(everything, data.addresses['judge'])
        assert not [word for word in data.plan['trail']['words'] if word in everything]
        assert 'fault' not in everything.lower()

    def test_the_names(self, lab, data, initial):
        """The sites on `site`, the pages of part 5 on `dev`; the hidden machine has no name."""
        for machine in lab.MACHINES:
            hosts = {line.split()[0]: line.split()[1:] for line in _files(initial, machine)['/etc/hosts'].splitlines()}
            assert hosts[data.addresses['site']] == ['site', *(f'{name}.{data.domain}' for name in lab.SITES)]
            assert hosts[data.addresses['dev']] == ['dev', *data.pages]
            assert data.addresses['judge'] not in hosts

    @pytest.mark.parametrize('part', sorted(STATES))
    def test_a_solve_state_writes_the_files_of_its_part(self, lab, ns, data, part):
        ops = _state_ops(ns, STATES[part])
        assert {m for (_step, m) in ops} == {'dev'}
        wanted = {'part1': [f'raw/{name}' for name in lab.requests(data.plan)],
                  'part7': [f'repair/{name}.py' for name in lab.REPAIRED]}.get(part) or lab.PARTS[part]
        assert set(_files(ops)) == {f'{webprog.DIRECTORY}/{name}' for name in wanted}
        assert bool(_cmds(ops)) == (part == 'part2')            # the four changes of the API

    def test_final_is_every_part(self, ns):
        final = _state_ops(ns, 'final')

        def everything(ops):
            return {(m, getattr(op, 'filename', None), op.content if hasattr(op, 'content') else str(op))
                    for (_s, m), some in ops.items() for op in some}
        assert everything(final) == set().union(*(everything(_state_ops(ns, state)) for state in STATES.values()))

    def test_the_four_changes_begin_again(self, lab, data, ns):
        """The state may come after work of the students, or twice: the API is first put back as it was."""
        [command] = _cmds(_state_ops(ns, 'solve_part2'))
        reset, *changes = command.split(' && ')
        assert reset.endswith(f'-X POST http://api.{data.domain}/reset') and len(changes) == 4
        assert all('curl -sSf ' in change for change in changes)

    def test_the_answers_of_the_states(self, lab, data):
        grade = _simulate(lab, data, _nothing)
        for state in ('final', 'solve_part1'):
            found = json.loads(grade.get_cheat_answers(state)[TRAIL])
            assert [found['word1'], found['word2']] == data.plan['trail']['words']
        assert not [part for part in STATES if part != 'part1' and grade.get_cheat_answers(STATES[part])]

    def test_no_state_for_the_students(self, lab):
        assert set(lab.NetScheme.get_user_allowed_states()) == set()

    def test_a_restore_starts_what_runs_no_more(self, data, ns):
        """Only the files come back: the addresses, the names, the servers of site."""
        ops = _state_ops(ns, 'restore')
        assert webprog.START_SITE_CMD in _cmds(ops, 'site')
        for machine in ('dev', 'site', 'judge'):
            assert any(f'ip addr replace {data.addresses[machine]}/24' in c for c in _cmds(ops, machine))
            assert '/etc/hosts' in _files(ops, machine)


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_points(self, lab, data):
        grade = _simulate(lab, data, _nothing)
        assert {str(p): sum(e.max_grade for e in grade.get_grade_list() if str(e.grade_part) == p)
                for p in POINTS} == POINTS
        assert {title: best for title, (_, best) in _grades(grade).items()} == {
            title: points for elements in ELEMENTS.values() for title, points in elements.items()}
        assert (TOTAL, BONUS) == (115, 18) and _totals(grade) == (0, 0)

    def test_nothing_runs_on_judge_without_the_programs(self, lab, data):
        """A command registered on an earlier pass would run, with an empty archive."""
        grade = _simulate(lab, data, _nothing)
        assert {machine for machine, _step in grade.get_tests()} == {'dev', 'site'}

    @pytest.mark.parametrize('out', ['', 'Killed\n', '{"page": ', '[]', '{}', '\x00\xff'])
    def test_a_tool_that_did_not_finish_gives_nothing(self, lab, out):
        capture = _capture('final')
        _tool(capture)[0] = out
        got = {title for title, (points, _) in _grades(_replay(lab, capture)).items() if points}
        assert got == {'trail_word1', 'trail_word2', *(name for name in ELEMENTS['part2'] if name.startswith('api'))}

    @pytest.mark.parametrize('out', ['', 'x', '[]', '{}', '{"items": 3, "writes": 4}'])
    def test_an_api_that_cannot_be_read_gives_nothing(self, lab, out):
        capture = _capture('final')
        _api(capture)[0] = out
        assert _lost(_replay(lab, capture)) == {name for name in ELEMENTS['part2'] if name.startswith('api')}

    def test_untouched_is_zero_and_final_the_maximum(self, lab):
        assert _totals(_replay(lab, _capture('untouched'))) == (0, 0)
        final = _replay(lab, _capture('final'))
        assert _totals(final) == (TOTAL, BONUS) and _lost(final) == set()

    def test_the_skeletons_really_ran(self):
        """The untouched evaluation is 0 because the programs did nothing, not because they were not there."""
        document = json.loads(_tool(_capture('untouched'))[0])
        assert 'NotImplementedError' in json.dumps(document)
        assert {check for check, facts in document.items() if 'no file' in str(facts)} <= {'page', 'form', 'two'}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_part_alone_and_everything_but_it(self, lab, part):
        alone = _parts(_replay(lab, _mixed({part})))
        assert alone == {p: _expected(p) if p == part else (0, 0) for p in POINTS}
        rest = _parts(_replay(lab, _mixed(set(POINTS) - {part})))
        assert rest == {p: (0, 0) if p == part else _expected(p) for p in POINTS}

    @pytest.mark.parametrize('change, lost', [
        (lambda words: [words[0].upper(), f' {words[1]} '], set()),
        (lambda words: [words[1], words[0]], {'trail_word1', 'trail_word2'}),
        (lambda words: [words[0], ''], {'trail_word2'}),
    ])
    def test_the_words_of_the_trail(self, lab, change, lost):
        capture = _capture('final')
        words = json.loads(capture['data'])['data']['plan']['trail']['words']
        capture['answers'][TRAIL] = json.dumps(dict(zip(('word1', 'word2'), change(words))))
        assert _lost(_replay(lab, capture)) == lost

    @pytest.mark.parametrize('change, lost', [
        (lambda state, plan: state['items'].pop(next(c for c in state['items'] if c not in
                                                     {i['code'] for i in plan['api']['items']})), {'api_created'}),
        (lambda state, plan: state['items'][plan['api']['put'][0]].popitem(), {'api_replaced'}),
        (lambda state, plan: state['items'][plan['api']['patch'][0]].update(more=1), {'api_patched'}),
        (lambda state, plan: state['items'].update({plan['api']['delete']: {}}), {'api_deleted'}),
        (lambda state, plan: state['items'].update(new1={}, new2={}), {'api_others'}),
        (lambda state, plan: state.update(writes=[w for w in state['writes'] if w[0] != 'PATCH']), {'api_patched'}),
    ])
    def test_a_change_of_the_api_costs_its_own_element(self, lab, change, lost):
        capture = _capture('final')
        state = json.loads(_api(capture)[0])
        change(state, json.loads(capture['data'])['data']['plan'])
        _api(capture)[0] = json.dumps(state)
        assert _lost(_replay(lab, capture)) == lost

    @pytest.mark.parametrize('path, to, lost', [
        (('page', 'requests', 0, 'problem'), 'a line ends with LF alone', {'page'}),
        (('form', 'requests', 0, 'body'), lambda body: body + '&more=1', {'form'}),
        (('two', 'requests'), lambda found: found[:1], {'two'}),
        (('sync', 'second', 'writes'), [['PUT', '/x/1', 200]], {'sync_again'}),
        (('sync', 'unreadable', 'status'), 0, {'sync_fails'}),
        (('sync', 'read_only', 'status'), 0, {'sync_fails'}),
        (('members_cookies', 'cookies', 0, 'attributes'), {}, {'members_cookie'}),
        (('members_logout', 'copy', 'status'), 200, {'members_logout'}),
        (('gate_basic', 'colon', 'status'), 401, {'gate_basic'}),
        (('gate_token', 'refused', 'status'), 401, {'gate_token'}),
        (('gate_expiry', 'late', 'status'), 200, {'gate_token'}),
        (('cached_tags', 'weak', 'status'), 200, {'cached_304'}),
        (('cached_update', 'lost', 'status'), 204, {'cached_match'}),
        (('cors_others', 'reads', 1, 1, 'read'), True, {'cors_others'}),
        (('cors_preflight', 'delete', 'sent'), True, {'cors_preflight'}),
        (('cors_cookies', 'me', 'read'), False, {'cors_cookies'}),
        (('harvest_pages', 'out'), lambda out: out + out, {'harvest_pages'}),
        (('harvest_gone', 'status'), 3, {'harvest_gone'}),
        (('harvest_down', 'requests'), lambda found: found[:-1], {'harvest_again'}),
        (('order_lost', 'orders'), lambda orders: orders * 2, {'order'}),
        (('guestbook', 'signed'), [2, 2], {'repair_guestbook'}),
        (('files', 'missing', 'status'), 200, {'repair_files'}),
        (('notify_broken', 'status'), 0, {'repair_notify'}),
        (('ws_control', 'closed'), False, {'ws_control'}),
        (('ranges_changed', 'old', 'status'), 206, {'ranges_changed'}),
        (('events_stream', 'back'), lambda back: back[:1], {'events_back'}),
        (('speak_encodings', 'refused', 'headers'), lambda head: {**head, 'vary': 'accept-encoding'}, {'speak_vary'}),
    ])
    def test_a_fact_costs_its_own_element(self, lab, path, to, lost):
        assert _lost(_replay(lab, _facts(*path, to=to))) == lost

    def test_the_commands(self, lab):
        """Read first, then run on the hidden machine; a time limit for the tool."""
        capture = _capture('final')
        assert set(capture['outputs']) == {'dev 1', 'site 1', 'judge 2'}
        assert list(capture['outputs']['judge 2']).count(webprog.JUDGE_CMD) == 1
        assert 20 < lab.JUDGE_TIMEOUT <= 120
