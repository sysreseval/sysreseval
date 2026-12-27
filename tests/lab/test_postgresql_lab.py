"""The PostgreSQL lab (lab/sre/_DRAFT_misc/postgresql.py) without Docker.

The grading tests replay evaluations of real projects (tests/mock_data/postgresql/: PostgreSQL 17, PgBouncer 1.24 and
Patroni 4.0 in lab machines, web13 1.53, 2026-12-27): one project untouched, then after `final`; two projects where
every part is done with a usual mistake; one done another way than the solutions.  Every command of the grader belongs
to one part, so the tests mix the two evaluations of the pair part by part.
"""
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'postgresql.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'postgresql'

ELEMENTS = {
    'part1': {'cluster_created': 3, 'cluster_settings': 4, 'cluster_network': 1, 'cluster_statements': 2,
              'main_obeys': 3},
    'part2': {'access_roles': 3, 'access_owner': 2, 'access_rights': 2, 'access_future': 3, 'login_app': 2,
              'login_reader': 2, 'login_stranger': 1},
    'part3': {'schema_keys': 3, 'schema_checks': 2, 'schema_overlap': 4, 'schema_delete': 2, 'import_rows': 2,
              'import_rejected': 1, 'import_sequences': 1},
    'part4': {'stock_take': 3, 'stock_refuse': 2, 'stock_sessions': 4, 'stock_audit': 3, 'stock_view': 2},
    'part5': {'speed_history': 2, 'speed_queue': 2, 'speed_email': 2, 'speed_tag': 2, 'speed_duplicate': 2,
              'speed_session': 3},
    'part6': {'backup_archive': 3, 'backup_overwrite': 1, 'backup_base': 3, 'rescue_open': 2, 'rescue_rows': 4,
              'answer_xid': 2},
    'part7': {'standby_follows': 4, 'standby_slot': 2, 'standby_rows': 2, 'west_promoted': 3, 'east_returned': 4},
    'bonus_logical': {'logical_publication': 2, 'logical_rows': 3},
    'bonus_pooler': {'pooler_served': 3, 'pooler_size': 1, 'pooler_password': 1},
    'bonus_rls': {'rls_read': 1, 'rls_write': 1, 'rls_owner': 1, 'rls_view': 1},
    'bonus_patroni': {'patroni_cluster': 3, 'patroni_failover': 3},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
MAXIMA = {title: best for elements in ELEMENTS.values() for title, best in elements.items()}
TOTAL, BONUS = 100, 20
SESSION = '0b6f3c1d9a52e748'
PART_HASHES = {
    'part1': '7d18e5a90c4b362f', 'part2': 'c2946be07f13d85a', 'part3': '5e0a7c93d1f8b264',
    'part4': '91f4d2b6a80c573e', 'part5': '3ab85f61e7d4092c', 'part6': 'e87c10d35b9f642a',
    'part7': '26d9f0b84ce1735a', 'bonus_logical': 'b40e6d7291ca385f', 'bonus_pooler': 'f63a19c8047be25d',
    'bonus_rls': '48c7b2e50f96a1d3', 'bonus_patroni': 'd5720ea4b8f3c619',
}
MACHINE = {'part1': 'db1', 'part2': 'db2', 'part3': 'dev', 'part4': 'dev', 'part5': 'dev', 'part6': 'vault',
           'bonus_logical': 'dev', 'bonus_pooler': 'app', 'bonus_rls': 'dev'}
IN_STEPS = {'part7': 'part7', 'bonus_patroni': 'bonus_patroni'}
LEVELS = (1, 2, 3)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('postgresql_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module             # the dataclass of the lab looks its module up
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
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return {(step, machine): list(ops) for step in sorted(ns._ops) for machine, ops in ns._ops[step].items()}


def _files(ops, machine):
    return {op.filename: op.content.decode() for (_s, m), op_list in ops.items() for op in op_list
            if m == machine and hasattr(op, 'filename')}


def _simulate(lab, data, outputs, answers=None, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(answers or {})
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


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _parts(grade):
    parts = dict.fromkeys(POINTS, 0)
    for e in grade.get_grade_list():
        parts[str(e.grade_part)] += e.grade
    return parts


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    """{element: points} of the elements below their maximum."""
    return {title: got for title, (got, best) in _grades(grade).items() if got != best}


def _questions(lab, data, instructor=False):
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    return _simulate(lab, data, lambda *_a: ('', 1)).get_questions_ordered()


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _texts(lab, data, lang='en', **kwargs):
    return {q.question_hash: _text(q.description, lang) for q in _questions(lab, data, **kwargs)}


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------

def _capture(name):
    return json.loads((MOCK / f'{name}.json').read_text(encoding='utf-8'))


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _replay(lab, capture, answers=None, hints=()):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)
    if answers is None:
        answers = {k: v for k, v in capture['answers'].items() if k in PART_HASHES.values()}
    met = set()

    def outputs(machine, command, step):
        met.add((machine, command, step))
        return table[(machine, command, step)]          # a command that is not in the recording: an error here
    grade = _simulate(lab, _data_of(lab, capture), outputs, answers=answers, hints=hints)
    assert met == set(table)
    return grade


def _part_of(machine, command):
    """The part a command of the grader belongs to: each command reads one part."""
    if machine == 'dev':
        for database, part in (('booking', 'part3'), ('sre_check_stock', 'part4'), ('events', 'part5'),
                               ('mirror', 'bonus_logical'), ('tenants', 'bonus_rls')):
            if f' -d {database} ' in command:
                return part
        raise AssertionError(command)
    if machine == 'probe':
        return ('bonus_patroni' if ':8008/' in command else 'bonus_pooler' if ' 6432 ' in command else 'part2')
    if machine in ('admin', 'app'):
        return 'part1' if 'pg_isready' in command else 'part2'
    return {'db1': 'part1', 'db2': 'part2', 'vault': 'part6', 'east': 'part7', 'west': 'part7',
            'core': 'bonus_logical'}[machine]


def _mixed(done):
    """The evaluation `pair-final` where only the parts of *done* are done, the rest being `pair-untouched`."""
    final, base = _capture('pair-final'), _capture('pair-untouched')
    assert final['data'] == base['data']
    for key, commands in final['outputs'].items():
        assert set(commands) == set(base['outputs'][key])
        for command in commands:
            if _part_of(key.rsplit(' ', 1)[0], command) not in done:
                commands[command] = base['outputs'][key][command]
    if 'part6' not in done:
        final['answers'] = {}
    return final


def _change(machine, select, change, name='pair-final'):
    """The recording *name* with the output of the one command of *machine* that holds *select* changed."""
    capture, found = _capture(name), 0
    for key, commands in capture['outputs'].items():
        for command, (out, code) in commands.items():
            if key.rsplit(' ', 1)[0] == machine and select in command:
                new = change(out)
                assert new != out, out
                commands[command] = [new, code]
                found += 1
    assert found == 1, found
    return capture


def _state(key, state):
    """A change: the statement *key* ended with *state*."""
    return lambda out: re.sub(rf'(===SRE-E {re.escape(key)}) \w+', rf'\1 {state}', out)


def _rows(key, *rows):
    """A change: the statement *key* gave *rows* (tuples)."""
    body = "".join("\x1f".join(r) + "\n" for r in rows)
    return lambda out: re.sub(rf'(===SRE-Q {re.escape(key)}\n).*?(===SRE-E {re.escape(key)} )',
                              lambda m: m.group(1) + body + m.group(2), out, count=1, flags=re.S)


def _swap(old, new):
    def change(out):
        assert old in out, out
        return out.replace(old, new)
    return change


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------

class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again == data and again.tenants == data.tenants

    def test_draws(self, lab):
        for _ in range(60):
            d = lab.Data.generate()
            names = [d.cluster, d.schema, d.app_role, d.group, d.reader, d.archive, d.backup, d.west_slot, d.east_slot,
                     d.publisher, d.publication, d.subscription, d.web_role, *d.tenants, d.tenant_owner, d.ha_cluster]
            assert len(names) == len(set(names))
            for name in names:
                assert re.fullmatch(r'[a-z][a-z_-]*', name), name
            assert len({d.port, d.rescue_port, 5432}) == 3
            # none of the asked values is the default, nor the wrong value of part 1 the right one
            assert d.memory_file != d.memory_auto and 64 not in (d.memory_file, d.memory_auto)
            assert d.work_mem != 4 and d.buffers != 128 and d.connections != 100
            assert d.short_state != d.unknown_state
            assert all(re.fullmatch(r'ST\d{3}', s) for s in (d.short_state, d.unknown_state))
            assert 2 < d.pool < d.web_limit < lab.CLIENTS
            assert d.nets.lan.prefixlen == 24 and d.nets.lan.is_private
            assert all(ipaddress.ip_address(d.ip(m)) in d.nets.lan for m in lab.MACHINES)
            for password in (d.app_password, d.reader_password, d.replication_password, d.rewind_password,
                             d.publisher_password, d.web_password):
                assert re.fullmatch(r'[A-Za-z0-9._+-]{8,}', password)     # typed in SQL, in a shell, in a URL-like string

    def test_the_lines_of_the_import(self, lab):
        """The rule of the question gives the lines the lab calls wrong, whichever way it is applied."""
        kinds = set()
        for _ in range(60):
            d = lab.Data.generate()
            b = lab.booking_data(d)
            rooms, members = {r[0] for r in b['rooms']}, {m[0] for m in b['members']}
            lines = sorted(b['lines'])

            def wrong_by(earlier):
                return {i for i, room, _m, start, end in lines
                        if end <= start or room not in rooms
                        or any(o[1] == room and o[3] < end and start < o[4] for o in earlier(i))}
            bad = set(b['bad'])
            assert wrong_by(lambda i: [o for o in lines if o[0] < i and o[3] < o[4]]) == bad
            assert wrong_by(lambda i: [o for o in lines if o[0] < i]) == bad                  # reversed lines too
            assert wrong_by(lambda i: [o for o in lines if o[0] < i and o[0] not in bad]) == bad      # one by one
            kinds |= set(b['bad'].values())
            assert {m for _i, _r, m, _s, _e in lines} <= members
            assert {row[0] for row in b['good']} == {row[0] for row in lines} - bad
            # a booking that follows another at once: a range closed at both ends would refuse it
            assert any(x[1] == y[1] and x[4] == y[3] for x in b['good'] for y in b['good'])
            assert all(1 <= capacity <= d.max_capacity for _i, _n, capacity in b['rooms'])
        assert kinds == {'order', 'room', 'overlap'}

    def test_the_incident(self, lab, data):
        for kind, statement in enumerate(lab.ACCIDENTS):
            d = copy.copy(data)
            d.accident_kind = kind
            script = lab.incident_script(d)
            assert script.count(statement) >= 1
            expected = lab.order_rows(d)['expected']
            assert len({row[0] for row in expected}) == len(expected)
        assert {kind for kind in (lab.Data.generate().accident_kind for _ in range(60))} == {0, 1, 2}

    @pytest.mark.skipif(shutil.which('bash') is None, reason="needs bash")
    def test_every_script_is_read_whole_by_the_shell(self, lab, data, tmp_path):
        """No heredoc ends early (a PL/pgSQL body has a line END of its own), no quote is left open."""
        scripts = {f'setup-{m}': lines for m, lines in lab.setup_scripts(data).items()}
        for part in MACHINE:
            scripts[part] = getattr(lab, f'sol_{part}')(data)
        for part in IN_STEPS:
            for n, (_machine, lines) in enumerate(getattr(lab, f'sol_{part}')(data)):
                scripts[f'{part}-{n}'] = lines
        for name, lines in scripts.items():
            path = tmp_path / name
            path.write_text("\n".join(lines) + "\n")
            done = subprocess.run(['bash', '-n', str(path)], capture_output=True, text=True)
            assert (done.returncode, done.stderr) == (0, ''), name
        # what psql reads in part 4 is the whole text, up to the view
        (tmp_path / 'sudo').write_text("#!/bin/sh\ncat\n")
        (tmp_path / 'sudo').chmod(0o755)
        read = subprocess.run(['bash', str(tmp_path / 'part4')], capture_output=True, text=True,
                              env={'PATH': f'{tmp_path}:/usr/bin:/bin'}).stdout
        assert read.count('LANGUAGE plpgsql') == 2 and 'CREATE VIEW movement_history' in read

    def test_a_text_that_holds_the_delimiter(self, lab):
        with pytest.raises(ValueError):
            lab._heredoc("cat", "a\nEOF\nb")


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------

class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations) == _text(b.informations)

    def test_course_examples_take_no_name_an_instance_draws(self, lab, ns):
        course = _text(ns.informations)
        for word in (*lab.WORDS, *lab.SHOP_TABLES, 'booking', 'take_stock', 'movement', 'invoice', 'article', 'rescue'):
            assert not re.search(rf'\b{word}\b', course), word

    def test_sections(self, ns):
        course = _text(ns.informations)
        for tag in ('cluster', 'psql', 'settings', 'roles', 'hba', 'constraints', 'copy', 'plpgsql', 'trigger',
                    'index', 'vacuum', 'backup', 'pitr', 'standby', 'rewind', 'logical', 'pooler', 'rls', 'patroni'):
            assert f':{tag}@@' in course, tag

    def test_no_code_block_inside_a_list(self, ns):
        assert not re.search(r'(?m)^[ \t]+```', _text(ns.informations))


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        assert [q.question_hash for q in _questions(lab, data)] == [SESSION, *PART_HASHES.values()]

    def test_the_session_sheet(self, lab, data, tmp_pub_dir):
        sheet = _texts(lab, data)[SESSION]
        assert data.ip('probe') not in sheet and '`probe`' not in sheet
        assert all(data.ip(m) in sheet for m in lab.MACHINES if m != 'probe')

    def test_each_sheet_gives_its_values(self, lab, data, tmp_pub_dir):
        d, texts = data, _texts(lab, data)
        given = {
            'part1': [d.cluster, d.port, f'{d.buffers} MB', f'{d.work_mem} MB', f'{d.slow_ms} ms', d.connections,
                      f'{d.memory_file}MB'],
            'part2': [d.owner, d.schema, d.app_role, d.app_password, d.group, d.reader, d.reader_password],
            'part3': [d.max_capacity, lab.BOOKING_DIR], 'part4': [d.short_state, d.unknown_state],
            'part5': [lab.EVENTS, d.rare_status, lab.SESSIONS, lab.SLOW_FILE],
            'part6': [d.archive, d.backup, d.rescue_port, lab.RESCUE],
            'part7': [d.replication_password, d.rewind_password, d.west_slot, d.east_slot],
            'bonus_logical': [d.publisher, d.publisher_password, d.publication, d.subscription],
            'bonus_pooler': [d.web_role, d.web_password, d.web_limit, d.pool, lab.CLIENTS],
            'bonus_rls': [*d.tenants, d.tenant_owner], 'bonus_patroni': [d.ha_cluster, d.ip('etcd')],
        }
        assert set(given) == set(POINTS)
        for part, values in given.items():
            sheet = keep_fragments(texts[PART_HASHES[part]], instructor=False, hints=0)
            assert [v for v in values if str(v) not in sheet] == [], part

    def test_the_typed_answer_is_in_no_text_of_a_student(self, lab, data, tmp_pub_dir):
        d = copy.copy(data)
        d.accident = 73519                              # a number nothing else in the texts can hold
        for question_hash, text in _texts(lab, d).items():
            assert '73519' not in text, question_hash
        assert '**73519**' in _texts(lab, d, instructor=True)[PART_HASHES['part6']]

    def test_the_wrong_value_of_main_is_told_to_the_instructor_alone(self, lab, data, tmp_pub_dir):
        text = f"= '{data.memory_auto}MB'"
        assert not any(text in t for t in _texts(lab, data).values())
        assert text in _texts(lab, data, instructor=True)[PART_HASHES['part1']]

    def test_the_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        for state in ('final', 'solve_part6'):
            stored = grade.get_cheat_answers(state)
            assert set(stored) == {PART_HASHES['part6']}
            assert json.loads(stored[PART_HASHES['part6']]) == {'xid': str(data.accident)}
        for part in POINTS:
            assert part == 'part6' or not grade.get_cheat_answers(f'solve_{part}')

    def test_the_last_hint_and_the_solution_hold_the_script_of_the_part(self, lab, data, tmp_pub_dir):
        student, instructor = _texts(lab, data), _texts(lab, data, instructor=True)
        for part, question_hash in PART_HASHES.items():
            solution = getattr(lab, f'sol_{part}')(data)
            script = _text(lab._steps(solution)) if part in IN_STEPS else f"On `{MACHINE[part]}`"
            assert script in student[question_hash], part
            if part in IN_STEPS:
                assert instructor[question_hash].count(script) == 2, part
                continue
            code = "\n".join(solution)
            # the last hint of part 6 has XID where the solution has the number
            assert student[question_hash].count(code) == (0 if part == 'part6' else 1), part
            assert instructor[question_hash].count(code) == (1 if part == 'part6' else 2), part
        assert "recovery_target_xid = 'XID'" in student[PART_HASHES['part6']]

    def test_no_text_holds_a_placeholder(self, lab, data, tmp_pub_dir):
        for instructor in (False, True):
            for question_hash, text in _texts(lab, data, instructor=instructor).items():
                text = re.sub(r'@@\{[^@]*\}@@', '', re.sub(r'(?ms)^```.*?^```', '', text))
                assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), question_hash


class TestHints:
    def test_three_free_levels_on_every_question_of_a_part(self, lab, data, tmp_pub_dir):
        texts = _texts(lab, data)
        assert hint_levels(texts[SESSION]) == []
        for part, question_hash in PART_HASHES.items():
            text = texts[question_hash]
            assert hint_levels(text) == list(LEVELS), part
            # part 6 has a second hint of level 1, beside its form
            assert [text.count(f"**Hint {n}.**") for n in LEVELS] == [2 if part == 'part6' else 1, 1, 1], part

    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, tmp_pub_dir):
        for question_hash, text in list(_texts(lab, data, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**Hint {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    def test_the_hints_are_free(self, lab, tmp_pub_dir):
        taken = [entry(question_hash, n) for question_hash in PART_HASHES.values() for n in LEVELS]
        assert _totals(_replay(lab, _capture('pair-final'), hints=taken)) == (TOTAL, BONUS)


class TestFrench:
    """English is the source; the French is in _TRANSLATIONS['fr'] (its completeness: the shared test of the
    English-first labs)."""

    def test_the_languages(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title, 'fr') == "PostgreSQL : administration et SQL"
        assert _text(lab.title) == "PostgreSQL: administration and SQL"

    def test_the_course(self, lab, tmp_pub_dir):
        a, b = (_text(lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()).informations, 'fr')
                for _ in range(2))
        assert a == b and "Un **standby** (serveur secondaire)" in a and "**Sommaire**" in a
        assert not re.search(r'(?m)^[ \t]+```', a)

    def test_the_code_of_the_course_is_the_same(self, ns):
        """The examples differ by their comments and the words to replace alone."""
        def code(lang):
            blocks = re.findall(r'(?ms)^```\n(.*?)^```', _text(ns.informations, lang))
            return [re.sub(r'(?m)\s*(#|-- ).*$', '', re.sub(r'\b[A-ZÉÔ_]+\b', '', block)) for block in blocks]
        assert len(code('en')) > 15 and code('en') == [c.replace('PREMIER_FICHIER', '') for c in code('fr')]

    def test_every_script_is_the_same_in_both_languages(self, lab, data, tmp_pub_dir):
        for instructor in (False, True):
            english, french = (_texts(lab, data, lang, instructor=instructor) for lang in ('en', 'fr'))
            for question_hash, text in english.items():
                blocks = [re.findall(r'(?ms)^```\n(.*?)^```', x) for x in (text, french[question_hash])]
                assert blocks[0] == blocks[1], question_hash
                assert text != french[question_hash]

    def test_the_steps_name_their_machine_in_french(self, lab, data, tmp_pub_dir):
        texts = _texts(lab, data, 'fr', instructor=True)
        for part in IN_STEPS:
            text = texts[PART_HASHES[part]]
            for machine, _lines in getattr(lab, f'sol_{part}')(data):
                assert f"\nSur `{machine}` :\n" in text, part
        for question_hash, text in texts.items():
            assert not re.search(r'(?m)^On `|Hint \d|\*\*Hint', text), question_hash

    def test_the_hints(self, lab, data, tmp_pub_dir):
        texts = _texts(lab, data, 'fr')
        for part, question_hash in PART_HASHES.items():
            text = texts[question_hash]
            assert hint_levels(text) == list(LEVELS), part
            assert [text.count(f"**Indice {n}.**") for n in LEVELS] == [2 if part == 'part6' else 1, 1, 1], part
            assert '**Solution.**' not in keep_fragments(text, instructor=False, hints=3)

    def test_the_answer_is_asked_in_the_same_field(self, lab, data, tmp_pub_dir):
        fields = [re.findall(r'@@\{[^@]*\}@@', "".join(_texts(lab, data, lang).values())) for lang in ('en', 'fr')]
        assert fields[0] == fields[1] == ['@@{xid:[0-9]+}@@']

    def test_no_text_holds_a_placeholder(self, lab, data, tmp_pub_dir):
        for question_hash, text in _texts(lab, data, 'fr', instructor=True).items():
            text = re.sub(r'@@\{[^@]*\}@@', '', re.sub(r'(?ms)^```.*?^```', '', text))
            assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), question_hash


class TestTitles:
    def test_the_entry_of_the_directory(self, lab, ns):
        from SRE.command.make_titles import _languages_of_module
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text(encoding='utf-8'))
        languages = _languages_of_module(lab, ns)
        assert titles['@languages'][_LAB_PATH.name] == languages and languages[0] == 'en'
        assert titles[_LAB_PATH.name] == {lang: _text(lab.title, lang) for lang in languages}
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight() == sum(lab.WEIGHTS.values())
        assert {m: spec['weight'] for m, spec in lab.NetScheme._machine_specs.items()} == lab.WEIGHTS


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------

class TestStates:
    def test_initial(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        for machine in ('db1', 'db2', 'dev', 'vault', 'east', 'west', 'core', 'etcd'):
            assert _files(ops, machine)['/root/.setup.sh'] == "\n".join(lab.setup_scripts(data)[machine]) + "\n"
        # the two machines of Patroni start without any cluster, the pooler without configuration of ours
        assert not {'ha1', 'ha2', 'app'} & set(lab.setup_scripts(data))
        dev = _files(ops, 'dev')
        assert {f'{lab.BOOKING_DIR}/{f}.csv' for f in ('rooms', 'members', 'bookings')} | {lab.SLOW_FILE} <= set(dev)
        assert 'probe' not in _files(ops, 'admin')['/etc/hosts']        # the hidden machine is told nowhere

    def test_the_given_servers_do_not_solve_a_part(self, lab, data):
        """What `initial` writes on the machine of a student holds nothing of the solution of its part."""
        scripts = {m: "\n".join(lines) for m, lines in lab.setup_scripts(data).items()}
        assert 'log_min_duration' not in scripts['db1'] and data.cluster not in scripts['db1']
        assert 'hostssl' not in scripts['db2'] and data.app_role not in scripts['db2']
        for word in ('EXCLUDE', 'FOR UPDATE', 'CREATE POLICY', 'USING gin', 'security_invoker'):
            assert word not in scripts['dev'], word
        for word in ('hostssl', data.west_slot, data.east_slot, 'primary_conninfo'):
            assert word not in scripts['east'] + scripts['west'], word
        for value in (data.rewind_password, data.replication_password):
            assert value not in scripts['west']

    @pytest.mark.parametrize('part', list(MACHINE))
    def test_a_solve_state_runs_the_solution(self, lab, data, ns, part):
        ops = _state_ops(ns, f'solve_{part}')
        assert {m for _s, m in ops} == {MACHINE[part]}
        script = "\n".join(getattr(lab, f'sol_{part}')(data)) + "\n"
        assert _files(ops, MACHINE[part]) == {f'{lab.SOLVE_DIR}/{part}.sh': script}

    @pytest.mark.parametrize('part', list(IN_STEPS))
    def test_the_steps_on_several_machines_run_in_order(self, lab, data, ns, part):
        ops = _state_ops(ns, f'solve_{part}')
        steps = getattr(lab, f'sol_{part}')(data)
        for n, (machine, lines) in enumerate(steps, 1):
            assert _files({k: v for k, v in ops.items() if k == (n, machine)}, machine) == {
                f'{lab.SOLVE_DIR}/{part}-{n}.sh': "\n".join(lines) + "\n"}
        assert {step for step, _m in ops} == set(range(1, len(steps) + 1))

    def test_final_runs_every_solution(self, lab, ns):
        def scripts(state):
            return {(m, op.filename) for (_s, m), ops in _state_ops(ns, state).items() for op in ops
                    if hasattr(op, 'filename')}
        assert scripts('final') == set().union(*(scripts(f'solve_{part}') for part in POINTS))


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------

class TestGrade:
    def test_the_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        elements = {}
        for e in grade.get_grade_list():
            elements.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
            assert e.bonus is str(e.grade_part).startswith('bonus_')
        assert elements == ELEMENTS
        assert sum(v for k, v in POINTS.items() if not k.startswith('bonus_')) == TOTAL
        assert sum(v for k, v in POINTS.items() if k.startswith('bonus_')) == BONUS

    @pytest.mark.parametrize('output', [('', 1), ('', 0), (None, -1), ('nonsense', 0), ('t\n', 0), ('0', 0)])
    def test_machines_that_say_nothing_useful(self, lab, data, tmp_pub_dir, output):
        assert _totals(_simulate(lab, data, lambda *_a: output)) == (0, 0)

    def test_untouched_then_final(self, lab, tmp_pub_dir):
        assert _totals(_replay(lab, _capture('pair-untouched'))) == (0, 0)
        assert _totals(_replay(lab, _capture('pair-final'))) == (TOTAL, BONUS)

    @pytest.mark.parametrize('part', list(POINTS))
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        assert _parts(_replay(lab, _mixed({part}))) == {p: POINTS[p] if p == part else 0 for p in POINTS}

    def test_the_answers_of_an_empty_project_give_the_typed_points_alone(self, lab, tmp_pub_dir):
        capture = _capture('pair-untouched')
        grade = _replay(lab, capture, answers=_capture('pair-final')['answers'])
        assert _totals(grade) == (2, 0) and _grades(grade)['answer_xid'] == (2, 2)

    @pytest.mark.parametrize('answer, right', [('{n}', True), (' {n} ', True), ('', False), ('1{n}', False)])
    def test_the_typed_answer(self, lab, tmp_pub_dir, answer, right):
        capture = _capture('pair-final')
        n = _data_of(lab, capture).accident
        grade = _replay(lab, capture, answers={PART_HASHES['part6']: json.dumps({'xid': answer.format(n=n)})})
        assert _lost(grade) == ({} if right else {'answer_xid': 0})


class TestRealMistakes:
    """Two projects where every part was done with usual mistakes, then evaluated."""

    def test_first_set(self, lab, tmp_pub_dir):
        assert _lost(_replay(lab, _capture('mistakes1'))) == {
            # no checksums; work_mem forgotten; ALTER SYSTEM RESET forgotten
            'cluster_created': 0, 'cluster_settings': 3, 'main_obeys': 0,
            # default privileges without FOR ROLE; the open line left at the top of pg_hba.conf
            'access_future': 0, 'login_app': 0, 'login_reader': 0, 'login_stranger': 0,
            # no EXCLUDE, no setval()
            'schema_overlap': 0, 'import_sequences': 0,
            # no FOR UPDATE
            'stock_sessions': 0,
            # an index on email for lower(email), the two equal indexes kept, VACUUM without FULL
            'speed_email': 0, 'speed_duplicate': 0, 'speed_session': 1,
            # an archive command that overwrites; a recovery that includes the accident; the number before
            'backup_overwrite': 0, 'rescue_rows': 0, 'answer_xid': 0,
            # stopped after the standby
            'west_promoted': 0, 'east_returned': 0,
            # every column published; pool_mode = session; ENABLE alone; no switchover
            'logical_publication': 0, 'logical_rows': 0, 'pooler_served': 0, 'pooler_size': 0, 'pooler_password': 0,
            'rls_owner': 0, 'rls_view': 0, 'patroni_failover': 0}

    def test_second_set(self, lab, tmp_pub_dir):
        assert _lost(_replay(lab, _capture('mistakes2'))) == {
            # the settings written after the start, no restart
            'cluster_settings': 0, 'cluster_network': 0, 'cluster_statements': 0,
            # the tables created as postgres; host in place of hostssl
            'access_owner': 0, 'access_rights': 0, 'login_app': 0, 'login_reader': 0,
            # no isempty(), no ON DELETE
            'schema_checks': 1, 'schema_delete': 0,
            # P0001 for an unknown product, a trace of every UPDATE, a window over all the products
            'stock_refuse': 1, 'stock_audit': 0, 'stock_view': 0,
            # (created_at, account_id), an index that is not partial, a B-tree for @>, both indexes of kind dropped,
            # autovacuum left off
            'speed_history': 0, 'speed_queue': 0, 'speed_tag': 0, 'speed_duplicate': 0, 'speed_session': 2,
            # the directory of the archive forgotten; a recovery that pauses; no answer
            'backup_archive': 0, 'backup_overwrite': 0, 'rescue_open': 0, 'answer_xid': 0,
            # postgresql.auto.conf left as pg_rewind wrote it
            'standby_follows': 0, 'standby_slot': 0, 'standby_rows': 0, 'east_returned': 0,
            # nothing done; a pool of 40; a policy that lets every row be written; nothing done
            'logical_publication': 0, 'logical_rows': 0, 'pooler_size': 0, 'rls_write': 0, 'patroni_cluster': 0,
            'patroni_failover': 0}

    def test_another_way(self, lab, tmp_pub_dir):
        """Other valid solutions in every part: one UPDATE that tests and writes, a recovery by time, policies per
        command, FORCE without security_invoker, an index with INCLUDE, Patroni stopped on the leader…"""
        assert _totals(_replay(lab, _capture('others'))) == (TOTAL, BONUS)


# one condition of the grading changed in the recorded `final` evaluation:
# (what changes, machine, text of the command, change (from the data of the recording), {element: points left})
SALES, BOOKING, STOCK, EVENTS = ' -d sales ', ' -d booking ', ' -d sre_check_stock ', ' -d events '
TENANTS, MIRROR, SHOP, POSTGRES = ' -d tenants ', ' -d mirror ', ' -d shop ', ' -d postgres '
NEW_CLUSTER, MAIN_CLUSTER = 'pg_stat_statements', 'maintenance_work_mem'
RECEIVER, BEAT, LEDGER = 'pg_stat_wal_receiver', 'extract(epoch FROM clock_timestamp() - at)', ' -d ledger '
WHOLE_SCHEMA = {'schema_keys': 1, 'schema_checks': 0, 'schema_overlap': 0, 'schema_delete': 0}
NO_STANDBY = {'standby_follows': 0, 'standby_slot': 0, 'standby_rows': 0, 'east_returned': 0}


def _login(lab_password, sslmode):
    return f'PGPASSWORD={lab_password} PGSSLMODE={sslmode}'


def _index(name, **values):
    """A change of one row of the list of indexes: name, table, method, columns, expression, predicate, valid."""
    places = {'table': 1, 'method': 2, 'columns': 3, 'expression': 4, 'predicate': 5, 'valid': 6}

    def change(out):
        [line] = [li for li in out.splitlines() if li.startswith(f'{name}\x1f')]
        cells = line.split('\x1f')
        for key, value in values.items():
            cells[places[key]] = value
        return out.replace(line, '\x1f'.join(cells))
    return change


def _plan(key, old, new):
    """A change inside the plan *key* alone."""
    def change(out):
        a = out.index(f'===SRE-Q {key}\n')
        b = out.index(f'===SRE-E {key} ')
        assert old in out[a:b], out[a:b]
        return out[:a] + out[a:b].replace(old, new) + out[b:]
    return change


def _overlap(session, change):
    """A change in the first or the second session of the overlap alone."""
    def edit(out):
        a = out.index('===SRE-CMD overlap')
        before, mark, first = out[a:].partition('===SRE-FIRST\n')
        parts = {'first': first, 'second': before}
        parts[session] = change(parts[session])
        return out[:a] + parts['second'] + mark + parts['first']
    return edit


def _setting(name, place, value):
    def change(out):
        [line] = [li for li in out.splitlines() if li.startswith(f'{name}\x1f')]
        cells = line.split('\x1f')
        cells[{'value': 1, 'file': 3, 'pending': 4}[place]] = value
        return out.replace(line, '\x1f'.join(cells))
    return change


def _member(name, **values):
    def change(out):
        document = json.loads(out)
        for member in document['members']:
            if member['name'] == name:
                member.update(values)
        return json.dumps(document)
    return change


REFUSED = 'psql: error: FATAL:  no pg_hba.conf entry for host "x"\n\n===RC 2\n'
ACCEPTED = 'someone\n\n===RC 0\n'
OTHER = 'psql: error: something else\n\n===RC 2\n'


def _give(text):
    return lambda out: text


CONDITIONS = [
    # part 1
    ('the cluster is down', 'db1', 'pg_lsclusters',
     lambda d: _swap(f'{d.cluster} {d.port} online', f'{d.cluster} {d.port} down'),
     {'cluster_created': 0}),
    ('another port', 'db1', 'pg_lsclusters',
     lambda d: _swap(f'{d.cluster} {d.port}', f'{d.cluster} 5999'), {'cluster_created': 0}),
    ('another name', 'db1', 'pg_lsclusters', lambda d: _swap(f'17 {d.cluster} ', '17 mine '), {'cluster_created': 0}),
    ('settings nobody can read', 'db1', NEW_CLUSTER, lambda d: _rows('settings'), {'cluster_created': 0, 'cluster_settings': 0}),
    ('no checksums', 'db1', NEW_CLUSTER, lambda d: _setting('data_checksums', 'value', 'off'), {'cluster_created': 0}),
    *[(f'{name}: another {place}', 'db1', NEW_CLUSTER,
       lambda d, n=name, p=place, v=value: _setting(n, p, v), {'cluster_settings': 3})
      for name in ('max_connections', 'shared_buffers', 'work_mem', 'log_min_duration_statement')
      for place, value in (('value', '7'), ('file', '/var/lib/postgresql/17/x/postgresql.auto.conf'), ('pending', 't'))],
    ('no answer on the network', 'admin', 'pg_isready', lambda d: _swap('accepting connections', 'no response'),
     {'cluster_network': 0}),
    ('the library is not loaded', 'db1', NEW_CLUSTER,
     lambda d: _state('statements', '55000'), {'cluster_statements': 0}),
    ('main: another value', 'db1', MAIN_CLUSTER,
     lambda d: _setting(MAIN_CLUSTER, 'value', str(d.memory_auto * 1024)), {'main_obeys': 0}),
    ('main: the value of another file', 'db1', MAIN_CLUSTER,
     lambda d: _setting(MAIN_CLUSTER, 'file', '/etc/x.conf'), {'main_obeys': 0}),
    # part 2
    ('an owner who logs in', 'db2', SALES,
     lambda d: _swap(f'{d.owner}\x1ff\x1ff', f'{d.owner}\x1ft\x1ff'), {'access_roles': 2}),
    ('an application with a special right', 'db2', SALES,
     lambda d: _swap(f'{d.app_role}\x1ft\x1ff', f'{d.app_role}\x1ft\x1ft'),
     {'access_roles': 2}),
    ('a group that logs in', 'db2', SALES,
     lambda d: _swap(f'{d.group}\x1ff\x1ff', f'{d.group}\x1ft\x1ff'), {'access_roles': 2}),
    ('a reader with a special right', 'db2', SALES, lambda d: _swap(f'{d.reader}\x1ft\x1ff', f'{d.reader}\x1ft\x1ft'),
     {'access_roles': 2}),
    ('a reader out of the group', 'db2', SALES, lambda d: _rows('member', ('f',)), {'access_roles': 2}),
    ('a table of another owner', 'db2', SALES,
     lambda d: _swap(f'purchase\x1f{d.owner}', 'purchase\x1fpostgres'), {'access_owner': 0}),
    ('a schema of another owner', 'db2', SALES, lambda d: _swap(f'{d.owner}\x1f{d.owner}', f'{d.owner}\x1fpostgres'),
     {'access_owner': 0}),
    *[(f'{who} on {table}: {rights}', 'db2', SALES, lambda d, k=f'{who}.{table}', r=rights: _rows(k, (r,)),
       {'access_future' if table == 'new' else 'access_rights': 0})
      for who, rights in (('app', 't,t,t,t,f'), ('app', 'f,t,t,t,t'), ('reader', 't,t,f,f,t'), ('reader', 't,f,f,f,f'))
      for table in ('customer', 'purchase', 'new')],
    ('PUBLIC still connects', 'db2', SALES, lambda d: _rows('public', ('t',)), {'access_rights': 0}),
    ('the application is refused', 'app',
     lambda d: _login(d.app_password, 'require'), lambda d: _give(REFUSED), {'login_app': 0}),
    ('the application without TLS', 'app',
     lambda d: _login(d.app_password, 'disable'), lambda d: _give(ACCEPTED), {'login_app': 0}),
    ('any password will do', 'app',
     lambda d: _login('wrong-' + d.app_password, 'require'), lambda d: _give(ACCEPTED), {'login_app': 0}),
    ('the application from elsewhere', 'admin',
     lambda d: _login(d.app_password, 'require'), lambda d: _give(ACCEPTED), {'login_app': 0}),
    ('refused for another reason', 'admin',
     lambda d: _login(d.app_password, 'require'), lambda d: _give(OTHER), {'login_app': 0}),
    ('the reader is refused', 'admin',
     lambda d: _login(d.reader_password, 'require'), lambda d: _give(REFUSED), {'login_reader': 0}),
    ('the reader without TLS', 'admin',
     lambda d: _login(d.reader_password, 'disable'), lambda d: _give(ACCEPTED), {'login_reader': 0}),
    ('the reader from elsewhere', 'app',
     lambda d: _login(d.reader_password, 'require'), lambda d: _give(ACCEPTED), {'login_reader': 0}),
    ('a stranger comes in', 'probe', ' -U postgres ', lambda d: _give(ACCEPTED), {'login_stranger': 0}),
    ('a server that does not answer refuses nobody', 'probe', ' -U postgres ',
     lambda d: _give('psql: error: Connection refused\n\n===RC 2\n'), {'login_stranger': 0}),
    # part 3
    ('a plain integer key', 'dev', BOOKING, lambda d: _rows('identity', ('2',)), {'schema_keys': 2}),
    *[(f'{key} accepted', 'dev', BOOKING, lambda d, k=key: _state(k, '00000'), {'schema_keys': 2})
      for key in ('room_same_name', 'member_same', 'room_no_name', 'nobody', 'nowhere', 'no_time')],
    *[(f'{key} accepted', 'dev', BOOKING, lambda d, k=key: _state(k, '00000'), {'schema_checks': 1})
      for key in ('room_empty', 'room_huge', 'empty_time')],
    *[(f'{key} refused', 'dev', BOOKING, lambda d, k=key: _state(k, '23514'), WHOLE_SCHEMA)
      for key in ('room', 'room_other', 'member')],
    ('a good booking refused', 'dev', BOOKING, lambda d: _state('booking', '23P01'),
     {'schema_keys': 2, 'schema_checks': 1, 'schema_overlap': 0, 'schema_delete': 0}),
    *[(f'{key} accepted', 'dev', BOOKING, lambda d, k=key: _state(k, '00000'), {'schema_overlap': 0})
      for key in ('overlap', 'inside')],
    ('an adjacent booking refused', 'dev', BOOKING, lambda d: _state('adjacent', '23P01'), {'schema_overlap': 0}),
    ('another room refused', 'dev', BOOKING,
     lambda d: _state('elsewhere', '23P01'), {'schema_overlap': 0, 'schema_delete': 0}),
    ('a member who cannot go', 'dev', BOOKING, lambda d: _state('member_deleted', '23503'), {'schema_delete': 0}),
    ('a room that can go', 'dev', BOOKING, lambda d: _state('room_deleted', '00000'), {'schema_delete': 0}),
    ('bookings left behind', 'dev', BOOKING, lambda d: _rows('left', ('4',)), {'schema_delete': 0}),
    *[(f'{key}: other rows', 'dev', BOOKING, lambda d, k=key: _rows(k, ('6', '0' * 32)), {'import_rows': 0})
      for key in ('rooms', 'members', 'bookings')],
    ('one wrong line forgotten', 'dev', BOOKING, lambda d: _rows('rejected', ('149,150',)), {'import_rejected': 0}),
    *[(f'{key}: a number already taken', 'dev', BOOKING, lambda d, k=key: _rows(k, ('f',)), {'import_sequences': 0})
      for key in ('next.room', 'next.member', 'next.booking')],
    # part 4
    ('the value returned', 'dev', STOCK, lambda d: _rows('take', ('5',)), {'stock_take': 0}),
    ('the quantity left', 'dev', STOCK, lambda d: _rows('take_left', ('5',)), {'stock_take': 0}),
    ('no movement', 'dev', STOCK, lambda d: _rows('take_moved', ('0', '0')), {'stock_take': 0}),
    ('the last units refused', 'dev', STOCK, lambda d: _rows('all'), {'stock_take': 0}),
    ('a short stock: another code', 'dev', STOCK, lambda d: _state('short', 'P0001'), {'stock_refuse': 1}),
    ('a short stock: taken all the same', 'dev', STOCK, lambda d: _rows('short_left', ('-1',)), {'stock_refuse': 1}),
    ('a short stock: a movement', 'dev', STOCK, lambda d: _rows('short_moved', ('2', '6')), {'stock_refuse': 1}),
    ('an unknown product: another code', 'dev', STOCK, lambda d: _state('unknown', 'P0002'), {'stock_refuse': 1}),
    ('first session, the shared product', 'dev', STOCK,
     lambda d: _overlap('first', _rows('first', ('4',))), {'stock_sessions': 0}),
    ('first session, the other product', 'dev', STOCK, lambda d: _overlap('first', _rows('first_other', ('3',))),
     {'stock_sessions': 0}),
    ('second session not refused', 'dev', STOCK,
     lambda d: _overlap('second', _state('second', '40001')), {'stock_sessions': 0}),
    ('second session, the other product', 'dev', STOCK, lambda d: _overlap('second', _rows('second_other', ('6',))),
     {'stock_sessions': 0}),
    ('a movement lost', 'dev', STOCK, lambda d: _overlap('second', _rows('left', ('4',))), {'stock_sessions': 0}),
    ('a movement of the other product lost', 'dev', STOCK, lambda d: _overlap('second', _rows('left_other', ('6',))),
     {'stock_sessions': 0}),
    ('no trace of the deletion', 'dev', STOCK,
     lambda d: _rows('audit', ('INSERT', '', '7'), ('UPDATE', '7', '8')), {'stock_audit': 0}),
    ('rows missing in the view', 'dev', STOCK, lambda d: _rows('view', ('f', '0')), {'stock_view': 0}),
    ('other rows in the view', 'dev', STOCK, lambda d: _rows('view', ('t', '2')), {'stock_view': 0}),
    # part 5
    ('history: the date first', 'dev', EVENTS,
     lambda d: _index('event_history_idx', columns='6 2'), {'speed_history': 0}),
    ('history: a sort', 'dev', EVENTS,
     lambda d: _plan('history', '"Node Type": "Limit"', '"Node Type": "Incremental Sort"'),
     {'speed_history': 0}),
    ('queue: a sort', 'dev', EVENTS,
     lambda d: _plan('queue', '"Node Type": "Limit"', '"Node Type": "Sort"'), {'speed_queue': 0}),
    ('queue: not partial', 'dev', EVENTS, lambda d: _index('event_queue_idx', predicate=''), {'speed_queue': 0}),
    ('email: a plain column', 'dev', EVENTS, lambda d: _index('event_email_idx', expression=''), {'speed_email': 0}),
    ('tag: another method', 'dev', EVENTS, lambda d: _index('event_payload_idx', method='btree'), {'speed_tag': 0}),
    ('tag: an index of another table', 'dev', EVENTS,
     lambda d: _index('event_payload_idx', table='session'), {'speed_tag': 0}),
    ('tag: an index left invalid', 'dev', EVENTS, lambda d: _index('event_payload_idx', valid='f'), {'speed_tag': 0}),
    ('email: the index exists, the plan reads the table', 'dev', EVENTS,
     lambda d: _plan('email', '"Node Type": "Bitmap Heap Scan"', '"Node Type": "Seq Scan"'),
     {'speed_email': 0}),
    ('two equal indexes', 'dev', EVENTS,
     lambda d: _index('event_history_idx', columns='3'), {'speed_history': 0, 'speed_duplicate': 0}),
    ('kind is not indexed any more', 'dev', EVENTS,
     lambda d: _index('event_kind_idx', columns='4'), {'speed_duplicate': 0}),
    ('a session still swollen', 'dev', EVENTS,
     lambda d: _rows('session', ('27500000', '20000', '')), {'speed_session': 1}),
    ('no table session', 'dev', EVENTS, lambda d: lambda out: _state('session', '42P01')(_rows('session')(out)),
     {'speed_session': 0}),
    ('sessions lost', 'dev', EVENTS, lambda d: _rows('session', ('8192', '12', '')), {'speed_session': 0}),
    *[(f'autovacuum still off ({option})', 'dev', EVENTS, lambda d, o=option: _rows('session', ('4825088', '20000', o)),
       {'speed_session': 2}) for option in ('autovacuum_enabled=false', 'autovacuum_enabled=OFF', 'fillfactor=90,autovacuum_enabled=0')],
    # part 6
    ('no archive mode', 'vault', 'pg_stat_archiver', lambda d: _setting('archive_mode', 'value', 'off'),
     {'backup_archive': 0, 'backup_overwrite': 0}),
    ('the last archiving failed', 'vault', 'pg_stat_archiver', lambda d: _swap('.backup\x1ft', '.backup\x1ff'),
     {'backup_archive': 0, 'backup_overwrite': 0}),
    ('nothing archived yet', 'vault', 'pg_stat_archiver',
     lambda d: _rows('archiver', ('', 't')), {'backup_archive': 0, 'backup_overwrite': 0}),
    ('the file is not in the archive', 'vault', 'ls -1 ',
     lambda d: _give(''), {'backup_archive': 0, 'backup_overwrite': 0}),
    ('an existing file: the command succeeds', 'vault', 'mktemp',
     lambda d: _swap('STATUS 1', 'STATUS 0'), {'backup_overwrite': 0}),
    ('an existing file: overwritten', 'vault', 'mktemp',
     lambda d: _swap('old\nold', 'new\nold'), {'backup_overwrite': 0}),
    ('an existing file of the archive: overwritten', 'vault', 'mktemp',
     lambda d: _swap('old\nold', 'old\nnew'), {'backup_overwrite': 0}),
    ('no archive directory to try', 'vault', 'mktemp', lambda d: _swap('old\nold', 'old'), {'backup_overwrite': 0}),
    ('a backup that fails its verification', 'vault', 'pg_verifybackup',
     lambda d: _swap('VERIFIED\n', ''), {'backup_base': 0}),
    ('the backup of another cluster', 'vault', 'pg_verifybackup',
     lambda d: _give('VERIFIED\n123\n'), {'backup_base': 0}),
    ('rescue is down', 'vault', 'pg_lsclusters',
     lambda d: _swap(f'{d.rescue_port} online', f'{d.rescue_port} down'), {'rescue_open': 0}),
    ('rescue on another port', 'vault', 'pg_lsclusters',
     lambda d: _swap(f' {d.rescue_port} ', ' 5999 '), {'rescue_open': 0}),
    ('rescue is read only', 'vault', SHOP, lambda d: _rows('standby', ('t',)), {'rescue_open': 0}),
    ('rescue without the table', 'vault', SHOP,
     lambda d: _state('orders', '42P01'), {'rescue_open': 0, 'rescue_rows': 0}),
    ('rescue with other rows', 'vault', SHOP, lambda d: _rows('orders', ('414', '0' * 32)), {'rescue_rows': 0}),
    # part 7
    ('the heartbeat is old', 'east', BEAT, lambda d: _rows('beat', ('61',)), {'standby_follows': 0}),
    ('no heartbeat', 'east', BEAT, lambda d: _state('beat', '42P01'), {'standby_follows': 0}),
    ('another slot', 'east', RECEIVER, lambda d: _swap(f'{d.east_slot}\x1f', 'x\x1f'), {'standby_slot': 0}),
    ('a slot nobody uses', 'west', RECEIVER,
     lambda d: _swap(f'{d.east_slot}\x1fphysical\x1ft', f'{d.east_slot}\x1fphysical\x1ff'),
     {'standby_slot': 0}),
    ('rows missing on the standby', 'east', LEDGER, lambda d: _rows('entry', ('299', '0' * 32)), {'standby_rows': 0}),
    ('rows missing on the primary', 'west', LEDGER,
     lambda d: _rows('entry', ('299', '0' * 32)), {'west_promoted': 0, 'east_returned': 0}),
    ('east receives nothing', 'east', RECEIVER, lambda d: _swap('streaming\x1f', 'waiting\x1f'), NO_STANDBY),
    ('east is a primary too', 'east', RECEIVER, lambda d: _rows('standby', ('f',)), NO_STANDBY),
    ('east is another cluster', 'east', RECEIVER, lambda d: _rows('system', ('99',)), NO_STANDBY),
    ('west sends to another machine', 'west', RECEIVER, lambda d: _swap(d.ip('east'), '192.0.2.1'), NO_STANDBY),
    ('west still on the first timeline', 'west', RECEIVER, lambda d: _swap('0000000200000000', '0000000100000000'),
     {'west_promoted': 0, 'east_returned': 0}),
    ('east on another timeline', 'east', RECEIVER, lambda d: _swap('west\x1f2', 'west\x1f1'), {'east_returned': 0}),
    ('west is a standby too', 'west', RECEIVER, lambda d: _rows('standby', ('t',)), {**NO_STANDBY, 'west_promoted': 0}),
    # bonuses
    ('the cost is published', 'core', 'pg_publication_tables', lambda d: _swap('id,name,price', 'id,name,price,cost'),
     {'logical_publication': 0}),
    ('a third table published', 'core', 'pg_publication_tables',
     lambda d: _swap('stock_level\x1f', 'supplier\x1fid\nstock_level\x1f'),
     {'logical_publication': 0}),
    ('a row written long ago', 'dev', MIRROR, lambda d: _rows('new', ('3600',)), {'logical_rows': 0}),
    ('no row written now', 'dev', MIRROR, lambda d: _rows('new'), {'logical_rows': 0}),
    ('the second table does not follow', 'dev', MIRROR, lambda d: _rows('stock'), {'logical_rows': 0}),
    ('the rows of before are missing', 'dev', MIRROR, lambda d: _rows('articles', ('0', '')), {'logical_rows': 0}),
    ('the cost has arrived', 'dev', MIRROR,
     lambda d: lambda out: _state('cost', '00000')(_rows('cost', ('25',))(out)), {'logical_rows': 0}),
    ('some clients wait', 'probe', ' 6432 portal ', lambda d: _swap('"served": 30', '"served": 29'),
     {'pooler_served': 0, 'pooler_size': 0, 'pooler_password': 0}),
    ('too many connections', 'probe', ' 6432 portal ',
     lambda d: _swap(f'"backends": {d.pool}', f'"backends": {d.pool + 1}'),
     {'pooler_size': 0}),
    ('no connection at all', 'probe', ' 6432 portal ',
     lambda d: _swap(f'"backends": {d.pool}', '"backends": 0'), {'pooler_size': 0}),
    ('the pooler asks for no password', 'probe', ' -p 6432 ', lambda d: _give(ACCEPTED), {'pooler_password': 0}),
    ('a customer sees all', 'dev', TENANTS, lambda d: _rows('a.rows', ('30', '20')), {'rls_read': 0}),
    ('a customer sees nothing', 'dev', TENANTS, lambda d: _rows('b.rows', ('0', '0')), {'rls_read': 0}),
    ('invoices lost', 'dev', TENANTS, lambda d: _rows('total', ('29',)),
     {'rls_read': 0, 'rls_write': 0, 'rls_owner': 0, 'rls_view': 0}),
    ('a customer cannot write', 'dev', TENANTS, lambda d: _state('own', '42501'), {'rls_write': 0}),
    ('an invoice for another', 'dev', TENANTS, lambda d: _state('other', '00000'), {'rls_write': 0}),
    ('an invoice given away', 'dev', TENANTS, lambda d: _state('moved', '00000'), {'rls_write': 0}),
    ('invoices of another deleted', 'dev', TENANTS, lambda d: _rows('deleted', ('10',)), {'rls_write': 0}),
    ('the owner sees all', 'dev', TENANTS, lambda d: _rows('owner', ('30',)), {'rls_owner': 0}),
    ('the view shows the others (first customer)', 'dev', TENANTS,
     lambda d: _rows('a.view', ('a,b,c', '30')), {'rls_view': 0}),
    ('the view shows the others (second customer)', 'dev', TENANTS,
     lambda d: _rows('b.view', ('a,b,c', '30')), {'rls_view': 0}),
    ('another cluster name', 'probe', '8008/cluster', lambda d: _swap(f'17-{d.ha_cluster}', '17-x'),
     {'patroni_cluster': 0, 'patroni_failover': 0}),
    ('a replica that does not stream', 'probe', '8008/cluster', lambda d: _member('ha1', state='stopped'),
     {'patroni_cluster': 0, 'patroni_failover': 0}),
    ('no leader', 'probe', '8008/cluster', lambda d: _member('ha2', role='replica', state='stopped'),
     {'patroni_cluster': 0, 'patroni_failover': 0}),
    ('the first timeline', 'probe', '8008/cluster', lambda d: _member('ha2', timeline=1), {'patroni_failover': 0}),
    ('no failover in the history', 'probe', '8008/history', lambda d: _give('[]'), {'patroni_failover': 0}),
    ('the last failover was to another', 'probe', '8008/history',
     lambda d: _swap('"ha2"', '"ha1"'), {'patroni_failover': 0}),
]


class TestOneChange:
    @pytest.mark.parametrize('machine, select, change, lost', [c[1:] for c in CONDITIONS], ids=[c[0] for c in CONDITIONS])
    def test_what_it_costs(self, lab, tmp_pub_dir, machine, select, change, lost):
        d = _data_of(lab, _capture('pair-final'))
        select = select(d) if callable(select) else select
        assert _lost(_replay(lab, _change(machine, select, change(d)))) == lost

    # step 1 alone (west follows east): what `mistakes1` recorded
    @pytest.mark.parametrize('machine, change, points', [
        ('west', None, [4, 2, 2, 0, 0]),
        ('west', lambda d: _swap(f'{d.west_slot}\x1f', 'x\x1f'), [4, 0, 2, 0, 0]),
        ('east', lambda d: _swap(f'{d.west_slot}\x1fphysical\x1ft', f'{d.west_slot}\x1fphysical\x1ff'), [4, 0, 2, 0, 0]),
        ('west', lambda d: _swap('streaming\x1f', 'waiting\x1f'), [0, 0, 0, 0, 0])])
    def test_the_first_direction_of_the_replication(self, lab, tmp_pub_dir, machine, change, points):
        capture = _capture('mistakes1')
        if change:
            capture = _change(machine, RECEIVER, change(_data_of(lab, capture)), 'mistakes1')
        grades = _grades(_replay(lab, capture))
        assert [grades[t][0] for t in ELEMENTS['part7']] == points

    def test_a_column_left_empty_on_the_copy_is_no_leak(self, lab, tmp_pub_dir):
        def change(out):
            return _state('cost', '00000')(_rows('cost', ('0',))(out))
        assert _lost(_replay(lab, _change('dev', MIRROR, change))) == {}
