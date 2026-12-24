"""The OpenBao lab (lab/sre/_DRAFT_misc/openbao.py) without Docker.

The grading tests replay evaluations recorded by live_review.py on real projects (tests/mock_data/openbao/:
OpenBao 2.7.4 and MariaDB 11.8 in lab machines, devops13 1.45 and web13, Kathara, 2026-12-24): an untouched
project, `final`, each solve state on a project of its own, and the pair `pair-untouched` / `pair-final`, two
evaluations of ONE project (the same drawn values, the same servers). The pair is what the tests mix part by
part: every command of the grader belongs to one part, and its output comes from one evaluation or from the
other. The mistakes of a student are the `pair-final` evaluation changed the way the mistake changes what the
grader reads.
"""
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import bao_app  # noqa: E402
import bao_helpers as bh  # noqa: E402
import tofu_helpers as th  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'openbao.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'openbao'

ELEMENTS = {
    'part1': {'server_service': 3, 'server_tls': 3, 'server_initialised': 3, 'server_unsealed': 2, 'server_audit': 3},
    'part2': {'kv_mount': 2, 'kv_secret': 3, 'kv_destroyed': 3, 'kv_metadata': 3, 'kv_code_word': 3},
    'part3': {'policies_reader_login': 3, 'policies_writer_login': 3, 'policies_reader_reads': 3,
              'policies_reader_refused': 4, 'policies_writer_writes': 3, 'policies_limited': 2},
    'part4': {'database_mount': 2, 'database_connection': 3, 'database_ttl': 3, 'database_select': 3,
              'database_read_only': 3, 'database_revoked': 2, 'database_root_rotated': 2},
    'part5': {'approle_secret': 2, 'approle_policy': 3, 'approle_role': 4, 'approle_foreign_login': 2,
              'approle_application': 4, 'approle_no_secret_on_disk': 3},
    'part6': {'transit_message': 3, 'transit_key_rotated': 3, 'transit_ciphertext': 3, 'transit_state_encrypted': 3,
              'transit_policy': 3, 'transit_limited_token': 3},
    'bonus_pki': {'pki_ca': 2, 'pki_role': 2, 'pki_certificate': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
BONUS_PARTS = ('bonus_pki',)
TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)       # 100
BONUS = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
STATES = {p: f'solve_{p}' for p in POINTS}
SOLUTIONS = {p: f'sol_{p}' for p in POINTS}
# where the solution of a part is typed, and the name of its script in the solve directory
SOLUTION_MACHINES = {p: 'bao1' if p == 'part1' else 'ops' for p in POINTS}
SCRIPT_KEYS = {**{p: p for p in POINTS if p not in BONUS_PARTS}, 'bonus_pki': 'bonus'}
HASHES = {
    'OpenBao: this session': 'd8b15dca8c3fcc54',
    'A server from nothing': '8fdd4492ccfaa549',
    'Secrets and their versions': '818442e11c410d1f',
    'Who may read what': 'fceac3ad59d51559',
    'Database accounts on demand': 'd1242b84a4d570cc',
    'An application without a secret on disk': 'ec4d42d997266b25',
    'Encryption as a service': 'cbff8d3ba5bb9256',
    'Bonus: certificates on demand': 'db01e921e38aa378',
}
PART_HASHES = dict(zip(POINTS, list(HASHES.values())[1:]))
# the two typed answers: the part, the field, the attribute of the data
FORMS = {'part2': ('code_word', 'code_word'), 'part6': ('message', 'message')}
PROBE_PARTS = {'kv': 'part2', 'policies': 'part3', 'database': 'part4', 'approle': 'part5', 'transit': 'part6',
               'pki': 'bonus_pki'}


def _expected(part):
    return (0, POINTS[part]) if part in BONUS_PARTS else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('openbao_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture()
def quick_certificates(lab, monkeypatch):
    """Many draws without their RSA keys: the certificates are not what these tests look at."""
    monkeypatch.setattr(lab, '_certificates', lambda names: ('CA', 'CA-KEY', {
        name: [f'CERT {name}', f'KEY {name}'] for name in names}))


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
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine=None, step=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and (step is None or s == step) and isinstance(op, str)]


def _file_ops(ops, machine=None):
    return [op for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for op in _file_ops(ops, machine)}


def _simulate(lab, data, outputs, answers=None, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code); *answers*:
    the state whose cheat answers fill the forms, or a dict of stored answers."""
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
            if isinstance(answers, dict):
                grade._answers = dict(answers)
            else:
                grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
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
    """{part: (points, bonus points)}."""
    parts = {}
    for e in grade.get_grade_list():
        p = parts.setdefault(str(e.grade_part), [0, 0])
        p[1 if e.bonus else 0] += e.grade
    return {k: tuple(v) for k, v in parts.items()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


def _questions(lab, data, instructor=False):
    """(grade, questions) of one evaluation without any output; *instructor*: the texts of an instructor-mode
    project (the tmp_pub_dir of the test holds its marker)."""
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    grade = _simulate(lab, data, _nothing)
    return grade, grade.get_questions_ordered()


def _stored(data, *parts):
    """The answers of the forms of *parts* as an answers file stores them."""
    return {PART_HASHES[part]: json.dumps({FORMS[part][0]: getattr(data, FORMS[part][1])}) for part in parts}


def _text(value):
    return value.resolve('en') if hasattr(value, 'resolve') else str(value)


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


def _capture(name):
    return json.loads((MOCK / f'{name}.json').read_text())


def _outputs_of(capture):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)

    def outputs(machine, command, step):
        return table.get((machine, command, step), ('', 1))
    return outputs


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _form_answers(capture):
    return {key: value for key, value in capture['answers'].items() if key in PART_HASHES.values()}


def _replay(lab, capture, answers=None, hints=()):
    return _simulate(lab, _data_of(lab, capture), _outputs_of(capture),
                     answers=_form_answers(capture) if answers is None else answers, hints=hints)


def _part_of(machine, command):
    """The part a command of the grader belongs to: each command reads one part."""
    if machine == 'bao1':
        return 'part1'
    if machine == 'app':
        return 'part5'
    if machine == 'bao2':
        return PROBE_PARTS[command.split()[2]]
    assert machine == 'ops', machine
    if 'sys/seal-status' in command:
        return 'part1'
    if 'http://app:' in command:
        return 'part5'
    if 'openssl s_client' in command:
        return 'bonus_pki'
    assert th.STATE_FILE in command, command[:80]
    return 'part6'


def _mixed(lab, done):
    """(capture, answers): the evaluation `pair-final` where only the parts of *done* are done; the rest is
    `pair-untouched`, the typed answers of the other parts left empty."""
    final, base = _capture('pair-final'), _capture('pair-untouched')
    assert final['data'] == base['data']
    out = copy.deepcopy(final)
    for key, commands in out['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        assert set(commands) == set(base['outputs'][key])
        for command in commands:
            if _part_of(machine, command) not in done:
                commands[command] = base['outputs'][key][command]
    return out, _stored(_data_of(lab, final), *(part for part in FORMS if part in done))


def _change(capture, machine, select, change):
    """*capture* with the output of the one command of *machine* that *select* accepts given to *change*."""
    found = 0
    for key, commands in capture['outputs'].items():
        if key.rsplit(' ', 1)[0] != machine:
            continue
        for command in commands:
            if select(command):
                commands[command] = [change(commands[command][0]), commands[command][1]]
                found += 1
    assert found == 1, found
    return capture


def _with_facts(capture, part, change):
    """*capture* whose document of the tool for *part* went through *change* (a function of the dict)."""
    def edit(out):
        document = json.loads(out)
        assert document['ok'] is True and document['part'] == part
        change(document)
        return json.dumps(document, sort_keys=True) + "\n"
    return _change(capture, 'bao2', lambda command: command.split()[2] == part, edit)


def _final():
    return _capture('pair-final')


def _lost_with(lab, capture, answers=None):
    return _lost(_replay(lab, capture, answers=answers))


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


def _mounts(d):
    return {'part2': [d.kv_mount, d.archive_mount], 'part3': [d.team_mount], 'part4': [d.db_mount],
            'part5': [d.app_mount], 'part6': [d.transit_mount, d.notes_mount, d.given_transit],
            'bonus_pki': [d.pki_mount]}


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.nets.lan == data.nets.lan and again.ips.bao2 == data.ips.bao2
        assert again.certs == data.certs and set(again.certs) == set(lab.SERVERS)

    def test_draws(self, lab, quick_certificates):
        for _ in range(300):
            d = lab.Data.generate()
            # part 1: shares that leave a choice, a threshold that is neither 1 nor all of them
            assert 3 <= d.shares <= 6 and 2 <= d.threshold < d.shares
            # part 2: the deleted version is neither the first nor the current one
            assert 4 <= d.archive_versions <= 6 and 2 <= d.archive_deleted < d.archive_versions
            assert d.kv_leaked != d.kv_password and 3 <= d.max_versions <= 8
            # part 3
            assert d.team != d.other_team and len({d.reader, d.writer, d.owner}) == 3
            assert d.reader_ttl != d.writer_ttl and d.reader_password != d.writer_password
            # part 4
            assert d.db_ttl < d.db_max_ttl and d.db_table == lab.DATABASES[d.db_name] and 5 <= d.db_rows <= 12
            # part 5
            assert d.service != d.other_service and d.api_key != d.api_key_old
            assert d.app_cidr == f"{d.ip('app')}/32"
            # part 6
            assert len({d.transit_key, d.state_key, d.given_key}) == 3 and d.state_policy == f"{d.state_key}-only"
            # every mount of the instance has its own path
            mounts = [m for group in _mounts(d).values() for m in group]
            assert len(mounts) == len(set(mounts)) == 9
            policies = [d.read_policy, d.write_policy, d.app_policy, d.state_policy, lab.OPERATOR_POLICY_NAME,
                        'default', 'root']
            assert len(policies) == len(set(policies))
            # typed in shell commands without quotes, and in forms whose field is [0-9A-Za-z._-]*
            for secret in (d.kv_leaked, d.kv_password, d.reader_password, d.writer_password, d.db_admin_password,
                           d.api_key, d.api_key_old):
                assert re.fullmatch(r'[A-Za-z0-9]{16,32}', secret)
            for answer in (d.code_word, d.message):
                assert re.fullmatch(r'[a-z]+-[0-9a-f]{8}', answer)
            assert d.code_word != d.message
            assert re.fullmatch(r"[a-z]+ [a-z]+ \d{4}", d.plaintext)
            assert re.fullmatch(r'lab-[0-9a-f]{24}', d.operator_token)
            assert re.fullmatch(r'[0-9a-f]{12}', d.audit_nonce) and re.fullmatch(r'[0-9a-f]{16}', d.proof_nonce)
            assert re.fullmatch(r'[a-z]+_admin', d.db_admin)
            assert d.fqdn == f"{d.host}.{d.domain}" and d.domain.endswith('.example')
            assert d.cert_hours in (24, 48, 72, 96)
            assert d.nets.lan.prefixlen == 24 and d.nets.lan.subnet_of(ipaddress.ip_network('172.16.0.0/12'))
            addresses = {d.ip(m) for m in lab.MACHINES}
            assert len(addresses) == 5 and all(ipaddress.ip_address(a) in d.nets.lan for a in addresses)

    def test_two_instances_differ(self, lab, quick_certificates):
        a, b = lab.Data.generate(), lab.Data.generate()
        for field in ('operator_token', 'code_word', 'message', 'api_key', 'db_admin_password', 'kv_password',
                      'audit_nonce', 'proof_nonce'):
            assert getattr(a, field) != getattr(b, field), field

    def test_the_certificates_of_the_two_servers(self, lab, data):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import padding
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())
        assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
        for name in lab.SERVERS:
            cert_pem, key_pem = data.certs[name]
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                                   cert.signature_hash_algorithm)
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert names.get_values_for_type(x509.DNSName) == [name]
            # the students name the server, the tool of the grader talks to 127.0.0.1
            assert {str(a) for a in names.get_values_for_type(x509.IPAddress)} == {data.ip(name), '127.0.0.1'}
            assert 'PRIVATE KEY' in key_pem and key_pem not in cert_pem

    def test_the_ssh_key_of_ops(self, data):
        assert data.ssh_private.startswith('-----BEGIN OPENSSH PRIVATE KEY-----')
        assert data.ssh_public.startswith('ssh-ed25519 ') and data.ssh_private.endswith('\n')

    def test_weights(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m: specs[m]['weight'] for m in lab.MACHINES} == lab.WEIGHTS
        assert set(specs) == set(lab.MACHINES)


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir, quick_certificates):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_examples_take_no_name_an_instance_draws(self, lab, ns):
        course = _text(ns.informations)
        for word in lab.WORDS:
            assert not re.search(rf'\b{word}\b', course), word
        for name in (*lab.TEAMS, *lab.RESTRICTED, *lab.PEOPLE, *lab.DATABASES, *lab.DATABASES.values(),
                     *lab.SERVICES):
            assert not re.search(rf'\b{name}\b', course), name

    def test_sections(self, ns):
        course = _text(ns.informations)
        for tag in ('why', 'server', 'cli', 'kv', 'policies', 'database', 'approle', 'transit', 'pki', 'debug'):
            assert f':{tag}@@' in course, tag

    def test_the_course_shows_the_configuration_blocks_of_a_server(self, ns):
        course = _text(ns.informations)
        for block in ('storage "raft"', 'listener "tcp"', 'audit "file"', 'tls_cert_file', 'api_addr'):
            assert block in course, block
        # the seal of the given server is nothing a student writes
        assert 'seal "static"' not in course


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        _grade, questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    def test_the_session_question_comes_first(self, lab, data, tmp_pub_dir):
        _grade, questions = _questions(lab, data)
        text = _text(questions[0].description)
        for machine in lab.MACHINES:
            assert f"| `{machine}` | {data.ip(machine)} |" in text
        assert data.operator_token in text and str(data.nets.lan) in text
        for value in (data.kv_mount, data.kv_password, data.kv_leaked, data.team_mount, data.reader_password,
                      data.db_admin_password, data.api_key, data.transit_mount, data.plaintext, data.fqdn,
                      data.ca_name, data.state_policy):
            assert f"`{value}`" in text, value
        assert f"| 1 | {data.shares} key shares, threshold {data.threshold};" in text
        # what a student must find, and what they must stop using
        assert data.code_word not in text and data.message not in text and data.api_key_old not in text

    def test_the_two_forms_and_their_cheat_answers(self, lab, data, tmp_pub_dir):
        grade, _questions_list = _questions(lab, data)
        assert grade.get_cheat_answers('final') == _stored(data, 'part2', 'part6')
        assert grade.get_cheat_answers('solve_part2') == _stored(data, 'part2')
        assert grade.get_cheat_answers('solve_part6') == _stored(data, 'part6')
        for state in ('solve_part1', 'solve_part3', 'solve_part4', 'solve_part5', 'solve_bonus_pki'):
            assert not grade.get_cheat_answers(state)

    def test_the_typed_answers_are_in_no_text_of_a_student(self, lab, data, tmp_pub_dir):
        # the texts of a project that is not in instructor mode: each question and its three hints
        _grade, questions = _questions(lab, data)
        for q in questions:
            text = _text(q.description)
            assert data.code_word not in text and data.message not in text, _text(q.title)

    def test_the_last_hint_and_the_solution_hold_the_script_of_the_part(self, lab, data, tmp_pub_dir):
        student = {q.question_hash: _text(q.description) for q in _questions(lab, data)[1]}
        instructor = {q.question_hash: _text(q.description) for q in _questions(lab, data, instructor=True)[1]}
        for part, question_hash in PART_HASHES.items():
            script = "\n".join(getattr(lab, SOLUTIONS[part])(data))
            assert student[question_hash].count(script) == 1, part          # the hint of level 3
            assert instructor[question_hash].count(script) == 2, part       # and the solution
            machine = SOLUTION_MACHINES[part]
            assert f"**Hint 3.** On `{machine}`" in student[question_hash], part
            assert f"**Solution.** On `{machine}`" in instructor[question_hash], part
        assert f"The code word is `{data.code_word}`" in instructor[PART_HASHES['part2']]
        assert f"The message is `{data.message}`" in instructor[PART_HASHES['part6']]
        assert data.code_word in instructor[HASHES['OpenBao: this session']]

    def test_three_levels_of_hints_per_part(self, lab, data, tmp_pub_dir):
        student = {q.question_hash: _text(q.description) for q in _questions(lab, data)[1]}
        for part, question_hash in PART_HASHES.items():
            assert [n for n in (1, 2, 3) if f"**Hint {n}.**" in student[question_hash]] == [1, 2, 3], part

    def test_no_text_holds_a_placeholder(self, lab, data, tmp_pub_dir):
        for instructor in (False, True):
            for q in _questions(lab, data, instructor=instructor)[1]:
                text = re.sub(r'(?ms)^```.*?^```', '', _text(q.description))
                text = re.sub(r'@@\{[^@]*\}@@', '', text)
                assert not re.search(r'\{[a-z_][a-z0-9_.]*\}', text), (_text(q.title), re.findall(
                    r'\{[a-z_][a-z0-9_.]*\}', text))
                assert '@name@' not in text and not re.search(r'@[a-z]+@(?!@)', text)


# ---------------------------------------------------------------------------
# the hints
# ---------------------------------------------------------------------------

LEVELS = (1, 2, 3)


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    def test_three_levels_on_every_question_of_a_part(self, lab, data, tmp_pub_dir):
        _, questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description)) == []
        assert len(questions) == len(HASHES)
        for q in questions[1:]:
            text = _text(q.description)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**Hint {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, tmp_pub_dir):
        # the texts of a project in instructor mode hold everything: what is cut for a student is seen
        _, questions = _questions(lab, data, instructor=True)
        for q in questions[1:]:
            text = _text(q.description)
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**Hint {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], _text(q.title)
                assert '**Solution.**' not in shown
                assert keep_fragments(shown, instructor=False, hints=None) == shown

    @pytest.mark.parametrize('name', ['pair-untouched', 'pair-final', 'final'])
    def test_the_hints_are_free(self, lab, tmp_pub_dir, name):
        # a recorded evaluation graded with every level of every question taken: the same grade on each element
        capture = _capture(name)
        data = _data_of(lab, capture)
        _, questions = _questions(lab, data)
        taken = [entry(q.question_hash, n) for q in questions[1:] for n in LEVELS]
        assert len(taken) == 3 * (len(HASHES) - 1)
        plain, hinted = _replay(lab, capture), _replay(lab, capture, hints=taken)
        assert _grades(hinted) == _grades(plain) and _totals(hinted) == _totals(plain)
        assert getattr(hinted, '_hints_text', None) is None


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_the_five_machines(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        hosts = _files(ops, 'ops')['/etc/hosts']
        for machine in lab.MACHINES:
            assert _files(ops, machine)['/etc/hosts'] == hosts
            assert _files(ops, machine)['/etc/resolv.conf'] == ''
            assert f"{data.ip(machine)} {machine}\n" in hosts
        # the name of the certificate of the bonus leads to app
        assert f"{data.ip('app')} {data.fqdn}\n" in hosts
        # the authority of the lab: every machine that talks to a server
        for machine in ('ops', 'bao1', 'bao2', 'app'):
            assert _files(ops, machine)[bh.CA_FILE] == data.ca_cert
        assert bh.CA_FILE not in _files(ops, 'db')
        assert data.ca_key not in json.dumps(_files(ops))

    def test_the_given_server_has_no_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        assert specs['bao2']['allow_connection'] is False
        assert all(specs[m].get('allow_connection', True) for m in lab.MACHINES if m != 'bao2')
        assert not any(specs[m].get('hidden') for m in lab.MACHINES)

    def test_the_given_server(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'bao2')
        config = files[bh.CONFIG_FILE]
        assert 'seal "static"' in config and f'file://{lab.STATIC_SEAL_KEY}' in config and 'audit "file"' in config
        assert files[lab.SETUP_SCRIPT] == "\n".join(lab.setup_script(data)) + "\n"
        assert files[f"{bh.LAB_DIR}/operator.hcl"] == bh.operator_policy(lab.OPERATOR_POLICY_NAME)
        assert files[bh.PROBE_PATH] == (_REPO / 'lib' / 'bao_probe.py').read_text()
        modes = {op.filename: op.permissions for op in _file_ops(ops, 'bao2')}
        assert modes[bh.PROBE_PATH] == 0o700 and modes[lab.SETUP_SCRIPT] == 0o700
        assert modes[f"{bh.TLS_DIR}/bao2.key"] == 0o600 and modes[bh.CONFIG_FILE] == 0o640
        [run] = [c for c in _cmds(ops, 'bao2') if lab.SETUP_SCRIPT in c]
        assert f"systemctl enable --now {bh.SERVICE}" in run and run.index('systemctl') < run.index(f"sh {lab.SETUP_SCRIPT}")
        assert f"head -c 32 /dev/urandom > {lab.STATIC_SEAL_KEY}" in run

    def test_the_set_up_of_the_given_server(self, lab, data):
        script = "\n".join(lab.setup_script(data))
        done = subprocess.run(['sh', '-n'], input=script + "\n", capture_output=True, text=True, timeout=20)
        assert done.returncode == 0, done.stderr
        # the root token stays in a file of bao2; the student's token is another one, with the operator policy
        assert f"jq -r .root_token init.json > {bh.ROOT_TOKEN_FILE}" in script
        assert f"bao token create -id={data.operator_token} -policy={lab.OPERATOR_POLICY_NAME} -orphan" in script
        # part 2: the code word in the version that is deleted, and only there
        puts = [line for line in script.splitlines() if f"bao kv put -mount={data.archive_mount} " in line]
        assert len(puts) == data.archive_versions
        assert [data.code_word in line for line in puts].index(True) == data.archive_deleted - 1
        assert script.count(data.code_word) == 1
        assert f"bao kv delete -mount={data.archive_mount} -versions={data.archive_deleted} {data.archive_path}" in script
        # part 3: the secrets the policies are tried on
        for path in (f"{data.team}/app", f"{data.team}/{data.restricted}/report", f"{data.other_team}/app"):
            assert f"bao kv put -mount={data.team_mount} {path} " in script
        # part 6: the message goes in as a ciphertext
        assert script.count(data.message) == 1 and f"{data.given_transit}/encrypt/{data.given_key}" in script
        assert f"bao kv put -mount={data.notes_mount} {lab.INBOX} ciphertext=" in script

    def test_what_is_given_shows_the_work_of_no_part(self, lab, data):
        # what bao2 starts with: mounts and secrets; never a policy of a part, a login method, a role, an engine
        # the student mounts (the script is not readable by a student anyway: bao2 has no terminal)
        script = "\n".join(lab.setup_script(data))
        assert re.findall(r'bao policy write (\S+)', script) == [lab.OPERATOR_POLICY_NAME]
        for never in ('auth enable', 'database', ' pki', 'userpass', 'approle', '/rotate', 'metadata put',
                      'kv destroy', data.kv_mount, data.db_mount, data.transit_mount, data.pki_mount):
            assert never not in script, never
        assert sorted(re.findall(r'bao secrets enable -path=(\S+)', script)) == sorted(
            [data.archive_mount, data.team_mount, data.app_mount, data.given_transit, data.notes_mount])

    def test_the_server_to_bring_up_starts_empty(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'bao1')
        assert files[bh.CONFIG_FILE].startswith('#') and len(files[bh.CONFIG_FILE].splitlines()) == 1
        assert files[f"{bh.TLS_DIR}/bao1.crt"] == data.certs['bao1'][0]
        assert files[f"{bh.TLS_DIR}/bao1.key"] == data.certs['bao1'][1]
        commands = "\n".join(_cmds(ops, 'bao1'))
        assert bh.SERVICE not in commands and 'bao ' not in commands and bh.AUDIT_DIR not in commands
        # nothing a student opens holds a server configuration
        for machine in ('ops', 'bao1', 'db', 'app'):
            for path, text in _files(ops, machine).items():
                assert 'storage "raft"' not in text and 'listener "tcp"' not in text, (machine, path)

    def test_the_database(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'db')
        sql = files[f"{bh.LAB_DIR}/setup.sql"]
        assert f"CREATE USER IF NOT EXISTS '{data.db_admin}'@'%' IDENTIFIED BY '{data.db_admin_password}';" in sql
        assert sql.count("('item-") == data.db_rows and f"`{data.db_name}`.`{data.db_table}`" in sql
        assert 'bind-address = 0.0.0.0' in files['/etc/mysql/mariadb.conf.d/90-lab.cnf']
        [load] = [c for c in _cmds(ops, 'db') if 'setup.sql' in c]
        assert load.index('systemctl restart mariadb') < load.index('mariadb < ') < load.index('rm -f ')

    def test_the_application_starts_with_its_key_in_a_file(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'app')
        assert files[lab.APP_FILE] == (_REPO / 'lib' / 'bao_app.py').read_text()
        assert files[lab.APP_ENV] == lab.app_env_given(data) and f"API_KEY={data.api_key_old}\n" in files[lab.APP_ENV]
        assert 'BAO_' not in files[lab.APP_ENV]
        unit = files[f"/etc/systemd/system/{lab.APP_UNIT}.service"]
        assert f"User={lab.APP_USER}" in unit and f"EnvironmentFile={lab.APP_ENV}" in unit
        portal = files[f"/etc/systemd/system/{lab.PORTAL_UNIT}.service"]
        assert f"--tls {lab.PORTAL_CERT} {lab.PORTAL_KEY}" in portal and f"User={lab.APP_USER}" in portal
        assert files['/root/.ssh/authorized_keys'] == data.ssh_public + "\n"
        commands = "\n".join(_cmds(ops, 'app'))
        assert f"systemctl enable --now ssh {lab.APP_UNIT}" in commands
        # the portal of the bonus has no certificate yet: its unit is not started
        assert lab.PORTAL_UNIT not in commands
        # the new key is nowhere before the student writes it in OpenBao
        for path, text in _files(ops).items():
            assert data.api_key not in text, path
        assert not any(data.api_key in c for c in _cmds(ops))

    def test_the_workstation(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'ops')
        assert files[bh.TOKEN_HELPER_FILE] == data.operator_token
        assert files['/root/.ssh/id_ed25519'] == data.ssh_private
        main = files[f"{lab.RELEASE_DIR}/main.tf"]
        assert 'resource "terraform_data" "release"' in main
        assert 'encryption {' not in main and 'provider "' not in main and 'required_providers' not in main
        assert lab.ENCRYPTION_FILE not in {path.rsplit('/', 1)[1] for path in files}
        commands = _cmds(ops, 'ops')
        assert any(th.init_cmd(lab.RELEASE_DIR) in c for c in commands)
        assert th.apply_cmd(lab.RELEASE_DIR) in commands
        appended = [str(op.content.decode()) for op in _file_ops(ops, 'ops') if op.filename == '/root/.bashrc']
        assert appended == [f"export BAO_ADDR={bh.address('bao2')}\n"]

    def test_who_holds_which_secret(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        # the typed answers are only in what runs on bao2, where no student has a terminal
        for value in (data.code_word, data.message):
            holders = {m for (_s, m), op_list in ops.items() for op in op_list
                       if value in (op.content.decode() if hasattr(op, 'content') else str(op))}
            assert holders == {'bao2'}, value
        # the operator token: the workstation, and bao2 that creates it
        holders = {m for (_s, m), op_list in ops.items() for op in op_list
                   if data.operator_token in (op.content.decode() if hasattr(op, 'content') else str(op))}
        assert holders == {'ops', 'bao2'}
        # private keys go to their own machine only
        for machine in lab.SERVERS:
            other = 'bao2' if machine == 'bao1' else 'bao1'
            assert data.certs[machine][1] not in json.dumps(_files(ops, other))


class TestStates:
    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_solve_state_runs_the_solution_of_its_part(self, lab, ns, data, part):
        ops = _state_ops(ns, STATES[part])
        machine = SOLUTION_MACHINES[part]
        assert {m for (_step, m) in ops} == {machine}
        [(path, script)] = _files(ops).items()
        assert path == f"{lab.SOLVE_DIR}/{SCRIPT_KEYS[part]}.sh"
        assert script == "\n".join(getattr(lab, SOLUTIONS[part])(data)) + "\n"
        commands = _cmds(ops)
        assert commands[-1].startswith(f"sh {path} ") and commands[-1].endswith(f"rm -f {path}")

    def test_final_is_every_part(self, lab, ns, data):
        ops = _state_ops(ns, 'final')
        scripts = _files(ops)
        assert list(scripts) == [f"{lab.SOLVE_DIR}/{SCRIPT_KEYS[part]}.sh" for part in POINTS]
        for part in POINTS:
            path = f"{lab.SOLVE_DIR}/{SCRIPT_KEYS[part]}.sh"
            assert scripts[path] == _files(_state_ops(ns, STATES[part]))[path]

    def test_no_state_for_a_student(self, lab):
        states = {name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)}
        assert {'initial', 'final', *STATES.values()} <= states
        assert not {name for name in states if getattr(lab.NetScheme, name)._sre_state_user_allowed}
        assert not getattr(lab, 'allow_user_states', False)


class TestSolutions:
    def test_solutions_are_plain_shell(self, lab, data):
        for part in POINTS:
            script = "\n".join(getattr(lab, SOLUTIONS[part])(data)) + "\n"
            done = subprocess.run(['sh', '-n'], input=script, capture_output=True, text=True, timeout=20)
            assert done.returncode == 0, (part, done.stderr)
            assert '@' not in script.replace("'@'%'", '').replace('@tcp(', ''), part   # a placeholder left

    def test_each_solution_stays_in_its_part(self, lab, data):
        mounts = _mounts(data)
        for part in POINTS:
            if part == 'part1':
                continue
            script = "\n".join(getattr(lab, SOLUTIONS[part])(data))
            assert script.startswith(f"export BAO_ADDR={bh.address('bao2')}\n"), part
            for other, names in mounts.items():
                if other != part:
                    assert [name for name in names if name in script] == [], (part, other)
        first = "\n".join(lab.sol_part1(data))
        assert 'bao2' not in first and f"export BAO_ADDR={bh.address('bao1')}" in first

    def test_part1_the_configuration_and_the_keys(self, lab, data):
        script = "\n".join(lab.sol_part1(data))
        assert lab.bao1_config().rstrip("\n") in script
        config = lab.bao1_config()
        assert 'seal ' not in config and f'file_path = "{bh.AUDIT_FILE}"' in config
        assert all(path in config for path in lab.tls_files('bao1'))
        assert f"-key-shares={data.shares} -key-threshold={data.threshold}" in script
        assert f"for i in {' '.join(str(i) for i in range(data.threshold))}; do bao operator unseal" in script
        # the audit directory exists before the service starts: a device that cannot write stops the server
        assert script.index(f"-m 750 {bh.AUDIT_DIR}") < script.index(f"systemctl enable --now {bh.SERVICE}")

    def test_part2_never_writes_the_answer(self, lab, data):
        script = "\n".join(lab.sol_part2(data))
        assert data.code_word not in script
        assert f"bao kv undelete -mount={data.archive_mount} -versions={data.archive_deleted} " in script
        assert script.index(data.kv_leaked) < script.index(data.kv_password) < script.index('bao kv destroy')

    def test_part3_the_policies(self, lab, data):
        read, write = lab.read_policy_text(data), lab.write_policy_text(data)
        for text in (read, write):
            assert text.count('{') == text.count('}') and '@' not in text
            assert f'path "{data.team_mount}/data/{data.team}/*"' in text
            assert data.other_team not in text
        assert f'path "{data.team_mount}/data/{data.team}/{data.restricted}/*" {{\n  capabilities = ["deny"]' in read
        assert '"update"' in write and '"update"' not in read and 'deny' not in write

    def test_part4_the_statements(self, lab, data):
        statements = lab.creation_statements(data)
        assert statements == ("CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'; "
                              f"GRANT SELECT ON {data.db_name}.* TO '{{{{name}}}}'@'%';")
        script = "\n".join(lab.sol_part4(data))
        assert "connection_url='{{username}}:{{password}}@tcp(db:3306)/'" in script
        # the role is asked for credentials after the rotation: OpenBao still logs in
        assert script.index('/rotate-root/') < script.index('/creds/')

    def test_part5_the_application_reads_its_key_from_openbao(self, lab, data):
        env = lab.app_env_solved(data)
        assert 'API_KEY' not in env and data.api_key not in env
        settings = bao_app.Settings(dict(line.split('=', 1) for line in env.splitlines()))
        assert settings.source == bao_app.SOURCE_OPENBAO and settings.missing() == []
        assert (settings.mount, settings.path, settings.key) == (data.app_mount, data.app_secret, lab.SECRET_KEY)
        script = "\n".join(lab.sol_part5(data))
        assert f"secret_id_bound_cidrs={data.app_cidr} token_bound_cidrs={data.app_cidr}" in script
        assert f"chown {lab.APP_USER}: {lab.ROLE_ID_FILE} {lab.SECRET_ID_FILE}" in script
        assert script.count("umask 077; cat > ") == 2
        policy = lab.app_policy_text(data)
        assert policy.count('capabilities') == 1 and '["read"]' in policy and data.other_service not in policy

    def test_part6_the_token_of_the_state(self, lab, data):
        script = "\n".join(lab.sol_part6(data))
        assert data.message not in script and lab.encryption_tf(data).rstrip("\n") in script
        tf = lab.encryption_tf(data)
        assert tf.count('{') == tf.count('}') and '@' not in tf
        assert f'transit_engine_path = "{data.transit_mount}"' in tf and f'key_name            = "{data.state_key}"' in tf
        # the state in clear is read once more, then written encrypted
        assert 'method "unencrypted" "migrate" {}' in tf and 'fallback {' in tf
        assert f"-policy={data.state_policy} -no-default-policy" in script
        assert script.index('export BAO_TOKEN=') < script.index('tofu apply') < script.index('unset BAO_TOKEN')
        policy = lab.state_policy_text(data)
        assert re.findall(r'path "([^"]+)"', policy) == [
            f"{data.transit_mount}/datakey/plaintext/{data.state_key}", f"{data.transit_mount}/decrypt/{data.state_key}"]
        assert data.transit_key not in policy.replace(data.state_key, '')

    def test_bonus_the_certificate_goes_to_the_portal(self, lab, data):
        script = "\n".join(lab.sol_bonus_pki(data))
        assert f"common_name='{data.ca_name}'" in script and f"max_ttl={data.cert_hours}h" in script
        assert f"allowed_domains={data.domain} allow_subdomains=true" in script
        assert f"ssh app 'cat > {lab.PORTAL_CERT}'" in script and f"chown {lab.APP_USER}: {lab.PORTAL_KEY}" in script
        assert 'rm -f /root/portal.json' in script


# ---------------------------------------------------------------------------
# the grade, without any output
# ---------------------------------------------------------------------------


class TestGradeStructure:
    def test_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        assert _grades(grade) == {title: (0, best) for elements in ELEMENTS.values() for title, best in elements.items()}
        assert {str(e.title): str(e.grade_part) for e in grade.get_grade_list()} == {
            title: part for part, elements in ELEMENTS.items() for title in elements}
        assert {str(e.title) for e in grade.get_grade_list() if e.bonus} == set(ELEMENTS['bonus_pki'])
        assert (TOTAL, BONUS) == (100, 6)

    def test_the_commands_of_the_grader(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        tests = {(m, s): [key[0] for key in cmds] for (m, s), cmds in grade.get_tests().items()}
        assert set(tests) == {('ops', 1), ('bao1', 1), ('bao2', 1), ('app', 1)}
        # the six parts of the tool, on the machine no student opens
        assert [c.split()[2] for c in tests[('bao2', 1)]] == list(PROBE_PARTS)
        assert all(c.startswith(f"python3 {bh.PROBE_PATH} ") for c in tests[('bao2', 1)])
        # every command belongs to one part
        for (machine, _step), commands in tests.items():
            for command in commands:
                assert _part_of(machine, command) in POINTS

    def test_nothing_a_student_machine_runs_holds_a_token(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        for (machine, _step), cmds in grade.get_tests().items():
            for (command, _timeout) in cmds:
                assert data.operator_token not in command and 'BAO_TOKEN' not in command, (machine, command[:80])
                # the one token a command carries is no token: the request of the audit probe, made to be refused
                carried = set(re.findall(r"X-Vault-Token: ([^' ]+)", command))
                assert carried == ({'not-a-token'} if machine == 'bao1' and 'sre-audit-probe-' in command else set())

    def test_right_answers_alone_give_their_two_elements(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers='final')
        assert _lost(grade) == {t for e in ELEMENTS.values() for t in e} - {'kv_code_word', 'transit_message'}
        assert _totals(grade) == (6, 0)

    def test_an_answer_is_read_without_its_spaces(self, lab, data, tmp_pub_dir):
        answers = {PART_HASHES['part2']: json.dumps({'code_word': f"  {data.code_word}\n"}),
                   PART_HASHES['part6']: json.dumps({'message': data.message.upper()})}
        grade = _simulate(lab, data, _nothing, answers=answers)
        assert _grades(grade)['kv_code_word'] == (3, 3) and _grades(grade)['transit_message'] == (0, 3)


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


class TestReplays:
    def test_an_untouched_project_has_no_point(self, lab, tmp_pub_dir):
        for name in ('untouched', 'pair-untouched'):
            capture = _capture(name)
            grade = _replay(lab, capture)
            assert _totals(grade) == (0, 0) == tuple(capture['total']), name
            assert _form_answers(capture) == {}

    def test_final_gives_everything(self, lab, tmp_pub_dir):
        for name in ('final', 'pair-final'):
            capture = _capture(name)
            grade = _replay(lab, capture)
            assert _lost(grade) == set(), name
            assert _totals(grade) == (TOTAL, BONUS) == tuple(capture['total'])

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_solve_state_gives_its_part_alone(self, lab, tmp_pub_dir, part):
        capture = _capture(STATES[part])
        grade = _replay(lab, capture)
        assert _parts(grade) == {p: (_expected(p) if p == part else (0, 0)) for p in POINTS}
        assert list(_totals(grade)) == capture['total']
        assert set(_form_answers(capture)) == ({PART_HASHES[part]} if part in FORMS else set())

    def test_the_answers_recorded_are_those_of_the_instance(self, lab, tmp_pub_dir):
        capture = _capture('final')
        assert _form_answers(capture) == _stored(_data_of(lab, capture), 'part2', 'part6')

    def test_final_without_the_typed_answers(self, lab, tmp_pub_dir):
        grade = _replay(lab, _capture('final'), answers={})
        assert _lost(grade) == {'kv_code_word', 'transit_message'} and _totals(grade) == (TOTAL - 6, BONUS)

    def test_the_pair_is_one_project(self, lab):
        final, base = _capture('pair-final'), _capture('pair-untouched')
        assert final['data'] == base['data']
        for key, commands in final['outputs'].items():
            assert set(commands) == set(base['outputs'][key]), key

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_part_done_alone(self, lab, tmp_pub_dir, part):
        capture, answers = _mixed(lab, {part})
        grade = _replay(lab, capture, answers=answers)
        assert _parts(grade) == {p: (_expected(p) if p == part else (0, 0)) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_every_part_but_one(self, lab, tmp_pub_dir, part):
        capture, answers = _mixed(lab, set(POINTS) - {part})
        grade = _replay(lab, capture, answers=answers)
        assert _parts(grade) == {p: ((0, 0) if p == part else _expected(p)) for p in POINTS}

    def test_the_captures_hold_no_token(self, lab):
        for path in sorted(MOCK.glob('*.json')):
            capture = json.loads(path.read_text())
            d = _data_of(lab, capture)
            outputs = json.dumps(capture['outputs'])
            assert d.operator_token not in outputs, path.name
            assert not re.search(r'\bs\.[A-Za-z0-9]{24}\b', outputs), path.name     # a service token of OpenBao


# ---------------------------------------------------------------------------
# what a student may get wrong: one fact changed, the elements that fall
# ---------------------------------------------------------------------------


def _seal(capture, **changes):
    def edit(out):
        head, body = out.split("\n", 1)
        document = json.loads(body)
        document.update(changes)
        return f"{head}\n{json.dumps(document)}\n"
    return _change(capture, 'ops', lambda c: 'sys/seal-status' in c, edit)


class TestPart1Mistakes:
    def test_another_threshold(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        assert _lost_with(lab, _seal(_final(), t=d.threshold + 1)) == {'server_initialised'}
        assert _lost_with(lab, _seal(_final(), n=d.shares + 1)) == {'server_initialised'}

    def test_left_sealed(self, lab, tmp_pub_dir):
        assert _lost_with(lab, _seal(_final(), sealed=True)) == {'server_unsealed', 'server_audit'}

    def test_a_storage_that_is_not_raft(self, lab, tmp_pub_dir):
        assert _lost_with(lab, _seal(_final(), storage_type='file')) == {'server_tls'}

    def test_a_certificate_the_workstation_does_not_trust(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'ops', lambda c: 'sys/seal-status' in c,
                          lambda out: "rc=60\ncurl: (60) SSL certificate problem: self-signed certificate\n")
        assert _lost_with(lab, capture) == {'server_tls', 'server_initialised', 'server_unsealed', 'server_audit'}

    def test_a_listener_without_tls(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'ops', lambda c: 'sys/seal-status' in c,
                          lambda out: "rc=35\ncurl: (35) TLS connect error: wrong version number\n")
        assert 'server_tls' in _lost_with(lab, capture)

    def test_the_service_runs_as_root_or_is_not_enabled(self, lab, tmp_pub_dir):
        as_root = _change(_final(), 'bao1', lambda c: c == bh.unit_cmd(bh.SERVICE),
                          lambda out: out.replace('ProcessUser=openbao', 'ProcessUser=root'))
        assert _lost_with(lab, as_root) == {'server_service'}
        by_hand = _change(_final(), 'bao1', lambda c: c == bh.unit_cmd(bh.SERVICE),
                          lambda out: out.replace('UnitFileState=enabled', 'UnitFileState=disabled'))
        assert _lost_with(lab, by_hand) == {'server_service'}

    def test_a_service_that_is_still_starting(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'bao1', lambda c: c == bh.unit_cmd(bh.SERVICE),
                          lambda out: out.replace('ActiveState=active', 'ActiveState=activating'))
        assert _lost_with(lab, capture) == {'server_service'}

    def test_a_seal_that_opens_by_itself(self, lab, tmp_pub_dir):
        # recovery shares of the numbers asked, on a seal that is not the one asked
        assert _lost_with(lab, _seal(_final(), type='static')) == {'server_initialised'}

    def test_the_audit_command_did_not_run(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'bao1', lambda c: 'sre-audit-probe-' in c, lambda out: '')
        assert _lost_with(lab, capture) == {'server_audit'}

    def test_no_audit_device(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'bao1', lambda c: 'sre-audit-probe-' in c, lambda out: "before=0 after=0\n")
        assert _lost_with(lab, capture) == {'server_audit'}
        # an audit file with earlier lines of the same path and nothing new
        capture = _change(_final(), 'bao1', lambda c: 'sre-audit-probe-' in c, lambda out: "before=4 after=4\n")
        assert _lost_with(lab, capture) == {'server_audit'}


class TestPart2Mistakes:
    def test_a_mount_of_the_first_version(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'kv', lambda doc: doc['mount'].update(version='1'))
        assert _lost_with(lab, capture) == {'kv_mount'}

    def test_another_engine_at_that_path(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'kv', lambda doc: doc['mount'].update(type='generic'))
        assert _lost_with(lab, capture) == {'kv_mount'}

    def test_a_version_1_that_still_gives_its_data(self, lab, tmp_pub_dir):
        # what counts is that nobody reads it any more, whatever the metadata say
        capture = _with_facts(_final(), 'kv', lambda doc: doc.update(
            first={'status': 200, 'data': {'user': 'u', 'password': 'p'}}))
        assert _lost_with(lab, capture) == {'kv_destroyed'}

    def test_the_leaked_password_is_still_the_current_one(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'kv', lambda doc: doc['current']['data'].update(password=d.kv_leaked))
        assert _lost_with(lab, capture) == {'kv_secret'}

    def test_a_put_that_forgot_the_user(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'kv', lambda doc: doc['current']['data'].pop('user'))
        assert _lost_with(lab, capture) == {'kv_secret'}

    def test_version_1_deleted_and_not_destroyed(self, lab, tmp_pub_dir):
        def deleted(doc):
            doc['metadata']['versions']['1'] = {'deleted': True, 'destroyed': False}
        assert _lost_with(lab, _with_facts(_final(), 'kv', deleted)) == {'kv_destroyed'}

    def test_version_1_still_read(self, lab, tmp_pub_dir):
        def readable(doc):
            doc['metadata']['versions']['1'] = {'deleted': False, 'destroyed': False}
            doc['first'] = {'status': 200, 'data': {'user': 'u', 'password': 'p'}}
        assert _lost_with(lab, _with_facts(_final(), 'kv', readable)) == {'kv_destroyed'}

    def test_the_whole_secret_removed(self, lab, tmp_pub_dir):
        def gone(doc):
            doc['current'] = {'status': 404, 'data': {}}
        assert _lost_with(lab, _with_facts(_final(), 'kv', gone)) == {'kv_secret', 'kv_destroyed'}

    def test_the_metadata(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'kv', lambda doc: doc['metadata'].update(max_versions=d.max_versions + 1))
        assert _lost_with(lab, capture) == {'kv_metadata'}
        capture = _with_facts(_final(), 'kv', lambda doc: doc['metadata'].update(custom_metadata={}))
        assert _lost_with(lab, capture) == {'kv_metadata'}

    def test_another_word(self, lab, tmp_pub_dir):
        answers = {**_form_answers(_final()), PART_HASHES['part2']: json.dumps({'code_word': 'nothing to see'})}
        assert _lost_with(lab, _final(), answers=answers) == {'kv_code_word'}


def _user(role, **changes):
    return lambda doc: doc['users'][role].update(changes)


class TestPart3Mistakes:
    READER = {'policies_reader_login', 'policies_reader_reads', 'policies_reader_refused', 'policies_limited'}
    WRITER = {'policies_writer_login', 'policies_writer_writes', 'policies_limited'}

    def test_a_token_of_another_duration(self, lab, tmp_pub_dir):
        assert _lost_with(lab, _with_facts(_final(), 'policies', _user('reader', ttl=2764800))) == self.READER
        assert _lost_with(lab, _with_facts(_final(), 'policies', _user('writer', ttl=60))) == self.WRITER

    def test_a_user_with_one_policy_too_many(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        both = _user('reader', policies=['default', d.read_policy, d.write_policy])
        assert _lost_with(lab, _with_facts(_final(), 'policies', both)) == self.READER

    def test_a_password_that_is_not_the_one_asked(self, lab, tmp_pub_dir):
        def refused(doc):
            doc['users']['writer'] = {'login': 400, 'policies': [], 'ttl': None, 'error': 'invalid username or password'}
        assert _lost_with(lab, _with_facts(_final(), 'policies', refused)) == self.WRITER

    def test_the_reader_reads_the_restricted_secrets(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('reader', restricted=200))
        assert _lost_with(lab, capture) == {'policies_reader_refused'}

    def test_the_reader_reads_every_team(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('reader', other=200))
        assert _lost_with(lab, capture) == {'policies_reader_refused'}

    def test_the_reader_writes(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('reader', write=200))
        assert _lost_with(lab, capture) == {'policies_reader_refused'}

    def test_a_policy_on_data_alone_cannot_list(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('reader', list=403))
        assert _lost_with(lab, capture) == {'policies_reader_reads', 'policies_reader_refused', 'policies_limited'}

    def test_a_policy_on_metadata_alone_cannot_read(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('reader', read=403))
        assert _lost_with(lab, capture) == {'policies_reader_reads', 'policies_reader_refused', 'policies_limited'}

    def test_a_writer_that_cannot_read(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('writer', read=403))
        assert _lost_with(lab, capture) == {'policies_writer_writes', 'policies_limited'}

    def test_the_writer_reads_the_other_team(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('writer', other=200))
        assert _lost_with(lab, capture) == {'policies_limited'}

    def test_the_writer_cannot_write(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('writer', write=403))
        assert _lost_with(lab, capture) == {'policies_writer_writes', 'policies_limited'}

    def test_the_writer_writes_for_the_other_team(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'policies', _user('writer', write_other=200))
        assert _lost_with(lab, capture) == {'policies_limited'}

    def test_a_user_that_administers_the_server(self, lab, tmp_pub_dir):
        for role, key in (('reader', 'mounts'), ('writer', 'policy_write')):
            capture = _with_facts(_final(), 'policies', _user(role, **{key: 200}))
            assert _lost_with(lab, capture) == {'policies_limited'}, (role, key)


class TestPart4Mistakes:
    def test_another_duration(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc['creds'].update(ttl=3600))
        assert _lost_with(lab, capture) == {'database_ttl'}
        capture = _with_facts(_final(), 'database', lambda doc: doc['role'].update(max_ttl=0))
        assert _lost_with(lab, capture) == {'database_ttl'}

    def test_durations_as_the_api_may_write_them(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        for written in (f"{d.db_max_ttl}m", f"{d.db_max_ttl * 60}", f"{d.db_max_ttl * 60}s"):
            capture = _with_facts(_final(), 'database', lambda doc: doc['role'].update(max_ttl=written))
            assert _lost_with(lab, capture) == set(), written

    def test_what_a_working_connection_may_be_made_of(self, lab, tmp_pub_dir):
        # the plugin and the roles a connection allows are the student's: what counts is that accounts are issued
        capture = _with_facts(_final(), 'database', lambda doc: doc['config'].update(
            plugin='mysql-legacy-database-plugin', allowed_roles=['*']))
        assert _lost_with(lab, capture) == set()

    def test_a_connection_of_another_name(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(config={'status': 404}))
        assert _lost_with(lab, capture) == {'database_connection'}

    def test_another_engine_that_answers_at_the_path_of_the_credentials(self, lab, tmp_pub_dir):
        # a key-value engine mounted there, with the name and the password of a real account stored by hand
        capture = _with_facts(_final(), 'database', lambda doc: doc['mount'].update(type='kv'))
        assert _lost_with(lab, capture) == set(ELEMENTS['part4'])

    def test_an_account_that_writes(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(insert={'rc': 0, 'errno': 0, 'out': ''}))
        assert _lost_with(lab, capture) == {'database_read_only'}

    def test_an_insert_that_failed_for_another_reason(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(insert={'rc': 1, 'errno': 1146, 'out': ''}))
        assert _lost_with(lab, capture) == {'database_read_only'}

    def test_an_account_that_cannot_read(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(select={'rc': 1, 'errno': 1142, 'out': ''}))
        assert _lost_with(lab, capture) == {'database_select', 'database_read_only', 'database_revoked'}

    def test_an_account_that_outlives_its_lease(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(
            after_revoke={'rc': 0, 'errno': 0, 'out': '1'}))
        assert _lost_with(lab, capture) == {'database_revoked'}

    @pytest.mark.parametrize('errno', [1045, 1698])
    def test_the_two_ways_mariadb_refuses_an_account_that_is_gone(self, lab, tmp_pub_dir, errno):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(
            after_revoke={'rc': 1, 'errno': errno, 'out': ''}))
        assert _lost_with(lab, capture) == set()

    def test_a_server_that_stopped_answering_is_no_revocation(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(
            after_revoke={'rc': 1, 'errno': 2002, 'out': ''}))
        assert _lost_with(lab, capture) == {'database_revoked'}

    def test_the_root_password_not_rotated(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'database', lambda doc: doc.update(
            sheet_password={'rc': 0, 'errno': 0, 'out': '1'}))
        assert _lost_with(lab, capture) == {'database_root_rotated'}

    def test_a_connection_that_does_not_work(self, lab, tmp_pub_dir):
        def broken(doc):
            doc['creds'] = {'status': 500, 'ttl': None, 'username': '', 'error': 'error verifying connection'}
            for key in ('select', 'insert', 'grants', 'revoke', 'after_revoke'):
                doc.pop(key)
        # with the password of the sheet refused all the same (rotated by hand, OpenBao left with the old one)
        assert _lost_with(lab, _with_facts(_final(), 'database', broken)) == set(ELEMENTS['part4']) - {'database_mount'}


class TestPart5Mistakes:
    def test_the_old_key_left_in_the_secret(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'approle', lambda doc: doc['secret']['data'].update(api_key=d.api_key_old))
        assert _lost_with(lab, capture) == {'approle_secret'}

    def test_a_policy_that_also_writes(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'approle', lambda doc: doc['policy'].update(capabilities=['read', 'update']))
        assert _lost_with(lab, capture) == {'approle_policy'}

    def test_a_policy_on_the_whole_mount(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'approle', lambda doc: doc['policy'].update(other=200))
        assert _lost_with(lab, capture) == {'approle_policy'}

    def test_a_role_open_to_the_whole_network(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())

        def wide(doc):
            doc['role'].update(secret_id_bound_cidrs=[str(d.nets.lan)], token_bound_cidrs=[str(d.nets.lan)])
            doc['foreign_login'].update(login=200, error='')
        assert _lost_with(lab, _with_facts(_final(), 'approle', wide)) == {'approle_role', 'approle_foreign_login'}

    def test_a_role_without_any_bound(self, lab, tmp_pub_dir):
        def unbound(doc):
            doc['role'].update(secret_id_bound_cidrs=[], token_bound_cidrs=None)
            doc['foreign_login'].update(login=200, error='')
        assert _lost_with(lab, _with_facts(_final(), 'approle', unbound)) == {'approle_role', 'approle_foreign_login'}

    def test_the_bounds_as_the_api_writes_them(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'approle', lambda doc: doc['role'].update(
            secret_id_bound_cidrs=[d.ip('app')], token_bound_cidrs=[d.app_cidr], token_ttl=f"{d.approle_ttl}m"))
        assert _lost_with(lab, capture) == set()

    def test_one_of_the_two_bounds_alone(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        for field in ('secret_id_bound_cidrs', 'token_bound_cidrs'):
            capture = _with_facts(_final(), 'approle', lambda doc: doc['role'].update({field: [str(d.nets.lan)]}))
            assert _lost_with(lab, capture) == {'approle_role'}, field
            capture = _with_facts(_final(), 'approle', lambda doc: doc['role'].update({field: []}))
            assert _lost_with(lab, capture) == {'approle_role'}, field

    def test_a_policy_that_also_reads_the_configuration_of_the_server(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'approle', lambda doc: doc['policy'].update(mounts=200))
        assert _lost_with(lab, capture) == {'approle_policy'}

    def test_a_login_that_got_no_answer_is_no_refusal(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'approle', lambda doc: doc['foreign_login'].update(login=0, error='timed out'))
        assert _lost_with(lab, capture) == {'approle_foreign_login'}

    def test_another_duration_or_another_policy(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'approle', lambda doc: doc['role'].update(token_ttl=0))
        assert _lost_with(lab, capture) == {'approle_role'}
        capture = _with_facts(_final(), 'approle', lambda doc: doc['role'].update(token_policies=['default', 'root']))
        assert _lost_with(lab, capture) == {'approle_role'}

    def _page(self, capture, path, change):
        def edit(out):
            head, rest = out.split("\r\n\r\n", 1)
            body, tail = rest.split("\n", 1)
            document = json.loads(body)
            change(document)
            return f"{head}\r\n\r\n{json.dumps(document)}\n{tail}"
        return _change(capture, 'ops', lambda c: f"http://app:{bao_app.DEFAULT_PORT}{path}" in c, edit)

    def test_the_application_still_reads_its_environment(self, lab, tmp_pub_dir):
        def from_environment(document):
            document.clear()
            document.update(service='x', source='environment', ready=True)
        capture = self._page(_final(), '/status', from_environment)
        assert _lost_with(lab, capture) == {'approle_application', 'approle_no_secret_on_disk'}

    def test_the_application_logged_in_and_could_not_read_its_secret(self, lab, tmp_pub_dir):
        # the proof left as it is: an application that is not ready is not counted as taking its key from OpenBao
        capture = self._page(_final(), '/status', lambda document: document.update(ready=False))
        assert _lost_with(lab, capture) == {'approle_application', 'approle_no_secret_on_disk'}

    def test_the_application_holds_another_key(self, lab, tmp_pub_dir):
        capture = self._page(_final(), '/proof', lambda document: document.update(proof='0' * 64))
        assert _lost_with(lab, capture) == {'approle_application'}

    def test_the_proof_is_the_hmac_of_the_new_key(self, lab):
        capture = _final()
        d = _data_of(lab, capture)
        [out] = [o for c, (o, _code) in capture['outputs']['ops 1'].items() if '/proof?nonce=' in c]
        assert f'"proof": "{bao_app.proof_of(d.api_key, d.proof_nonce)}"' in out
        assert bao_app.proof_of(d.api_key_old, d.proof_nonce) not in out

    def test_the_application_logged_in_with_another_role(self, lab, tmp_pub_dir):
        capture = self._page(_final(), '/status', lambda document: document.update(role='another-role'))
        assert _lost_with(lab, capture) == {'approle_application', 'approle_no_secret_on_disk'}

    def test_the_key_left_in_a_file(self, lab, tmp_pub_dir):
        for line in ("old\t/etc/lab-app/app.env.bak\n", "new\t/root/key.txt\n"):
            capture = _change(_final(), 'app', lambda c: "echo 'scan done'" in c, lambda out: line + out)
            assert _lost_with(lab, capture) == {'approle_no_secret_on_disk'}, line

    def test_a_search_that_did_not_end_is_no_proof(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'app', lambda c: "echo 'scan done'" in c, lambda out: '')
        assert _lost_with(lab, capture) == {'approle_no_secret_on_disk'}

    def test_identifiers_every_account_reads(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'app', lambda c: c.startswith('stat -c'),
                          lambda out: out.replace('600 labapp /etc/lab-app/secret-id', '644 labapp /etc/lab-app/secret-id'))
        assert _lost_with(lab, capture) == {'approle_no_secret_on_disk'}

    def test_identifiers_that_are_not_where_they_were_asked(self, lab, tmp_pub_dir):
        def without_the_secret_id(out):
            kept = [line for line in out.splitlines() if not line.endswith('/secret-id')]
            assert len(kept) == len(out.splitlines()) - 1
            return "\n".join(kept) + "\n"
        capture = _change(_final(), 'app', lambda c: c.startswith('stat -c'), without_the_secret_id)
        assert _lost_with(lab, capture) == {'approle_no_secret_on_disk'}

    def test_the_service_stopped(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'app', lambda c: c == bh.unit_cmd(lab.APP_UNIT),
                          lambda out: out.replace('ActiveState=active', 'ActiveState=failed'))
        assert _lost_with(lab, capture) == {'approle_application', 'approle_no_secret_on_disk'}


def _caps(**changes):
    return lambda doc: doc['policy']['capabilities'].update(changes)


class TestPart6Mistakes:
    def test_a_key_never_rotated(self, lab, tmp_pub_dir):
        def first(doc):
            doc['key'].update(latest_version=1, min_decryption_version=1)
            doc['outbox'].update(version=1)
        assert _lost_with(lab, _with_facts(_final(), 'transit', first)) == {'transit_key_rotated', 'transit_ciphertext'}

    def test_another_engine_at_the_path_of_the_key(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc['mount'].update(type='kv'))
        assert _lost_with(lab, capture) == {'transit_key_rotated', 'transit_ciphertext'}

    def test_a_key_whose_facts_are_no_numbers(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc['key'].update(min_decryption_version='2'))
        assert _lost_with(lab, capture) == {'transit_key_rotated', 'transit_ciphertext'}

    def test_version_1_still_decrypts(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc['key'].update(min_decryption_version=1))
        assert _lost_with(lab, capture) == {'transit_key_rotated', 'transit_ciphertext'}

    def test_a_ciphertext_of_before_the_rotation(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc['outbox'].update(
            version=1, decrypt=400, plaintext=''))
        assert _lost_with(lab, capture) == {'transit_ciphertext'}

    def test_the_text_stored_in_clear(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc.update(
            outbox={'status': 200, 'ciphertext': True, 'version': 0, 'plaintext': None}))
        assert _lost_with(lab, capture) == {'transit_ciphertext'}

    def test_another_text(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc['outbox'].update(plaintext='another text'))
        assert _lost_with(lab, capture) == {'transit_ciphertext'}

    def test_a_state_left_in_clear(self, lab, tmp_pub_dir):
        base = _capture('pair-untouched')
        [clear] = [o for c, (o, _code) in base['outputs']['ops 1'].items() if th.STATE_FILE in c]
        capture = _change(_final(), 'ops', lambda c: th.STATE_FILE in c, lambda out: clear)
        assert _lost_with(lab, capture) == {'transit_state_encrypted', 'transit_limited_token'}

    def test_a_state_encrypted_with_a_passphrase(self, lab, tmp_pub_dir):
        capture = _change(_final(), 'ops', lambda c: th.STATE_FILE in c,
                          lambda out: out.replace('key_provider.openbao.state', 'key_provider.pbkdf2.state'))
        assert _lost_with(lab, capture) == {'transit_state_encrypted', 'transit_limited_token'}

    def test_a_state_encrypted_with_another_key(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc.update(state_key={'status': 404}))
        assert _lost_with(lab, capture) == {'transit_state_encrypted', 'transit_limited_token'}

    def test_a_policy_that_cannot_ask_for_a_data_key(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', _caps(datakey=['deny']))
        assert _lost_with(lab, capture) == {'transit_policy', 'transit_limited_token'}

    def test_a_policy_that_allows_more(self, lab, tmp_pub_dir):
        for name in ('other_key', 'manage', 'rotate', 'mounts', 'policies'):
            capture = _with_facts(_final(), 'transit', _caps(**{name: ['update']}))
            assert _lost_with(lab, capture) == {'transit_policy', 'transit_limited_token'}, name

    def test_a_policy_that_cannot_decrypt(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', _caps(decrypt=['deny']))
        assert _lost_with(lab, capture) == {'transit_policy', 'transit_limited_token'}

    def test_the_state_encrypted_with_the_operator_token(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'transit', lambda doc: doc.update(audit=[['default', 'operator']] * 4))
        assert _lost_with(lab, capture) == {'transit_limited_token'}

    def test_a_token_with_the_policy_and_another(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'transit', lambda doc: doc.update(audit=[[d.state_policy, 'operator']]))
        assert _lost_with(lab, capture) == {'transit_limited_token'}

    def test_one_run_with_the_limited_token_is_enough(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'transit', lambda doc: doc.update(
            audit=[['default', 'operator'], ['default', d.state_policy], ['default', 'operator']]))
        assert _lost_with(lab, capture) == set()

    def test_another_message(self, lab, tmp_pub_dir):
        answers = {**_form_answers(_final()), PART_HASHES['part6']: json.dumps({'message': 'vault:v1:AAAA'})}
        assert _lost_with(lab, _final(), answers=answers) == {'transit_message'}


def _served(capture, old, new):
    def edit(out):
        assert old in out
        return out.replace(old, new)
    return _change(capture, 'ops', lambda c: 'openssl s_client' in c, edit)


class TestBonusMistakes:
    def test_an_authority_with_another_name(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'pki', lambda doc: doc['ca'].update(subject='CN=My CA'))
        assert _lost_with(lab, capture) == set(ELEMENTS['bonus_pki'])

    def test_a_mount_without_an_authority(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'pki', lambda doc: doc.update(ca={'status': 204}))
        assert _lost_with(lab, capture) == set(ELEMENTS['bonus_pki'])

    def test_a_name_with_a_comma_or_more_fields(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _with_facts(_final(), 'pki', lambda doc: doc['ca'].update(subject=f"CN={d.ca_name},O=Corp"))
        assert _lost_with(lab, capture) == set()

    def test_a_role_that_allows_any_name(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'pki', lambda doc: doc['role'].update(allow_any_name=True))
        assert _lost_with(lab, capture) == {'pki_role'}

    def test_a_role_without_subdomains_or_of_another_lifetime(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'pki', lambda doc: doc['role'].update(allow_subdomains=False))
        assert _lost_with(lab, capture) == {'pki_role'}
        capture = _with_facts(_final(), 'pki', lambda doc: doc['role'].update(max_ttl=0))
        assert _lost_with(lab, capture) == {'pki_role'}
        capture = _with_facts(_final(), 'pki', lambda doc: doc['role'].update(allowed_domains=['example']))
        assert _lost_with(lab, capture) == {'pki_role'}

    def test_a_role_that_does_not_exist(self, lab, tmp_pub_dir):
        capture = _with_facts(_final(), 'pki', lambda doc: doc.update(role={'status': 404}))
        assert _lost_with(lab, capture) == {'pki_role'}

    def test_a_certificate_without_dates(self, lab, tmp_pub_dir):
        capture = _final()
        [out] = [o for c, (o, _code) in capture['outputs']['ops 1'].items() if 'openssl s_client' in c]
        kept = "\n".join(line for line in out.splitlines() if not line.startswith(('notBefore=', 'notAfter=')))
        assert kept != out.rstrip("\n")
        capture = _change(capture, 'ops', lambda c: 'openssl s_client' in c, lambda _out: kept + "\n")
        assert _lost_with(lab, capture) == {'pki_certificate'}

    def test_a_certificate_of_another_authority(self, lab, tmp_pub_dir):
        capture = _served(_final(), 'Verify return code: 0 (ok)',
                          'Verify return code: 20 (unable to get local issuer certificate)')
        assert _lost_with(lab, capture) == {'pki_certificate'}

    def test_a_certificate_for_another_name(self, lab, tmp_pub_dir):
        d = _data_of(lab, _final())
        capture = _served(_final(), f"DNS:{d.fqdn}", f"DNS:other.{d.domain}")
        assert _lost_with(lab, capture) == {'pki_certificate'}

    def test_a_certificate_that_lives_too_long(self, lab, tmp_pub_dir):
        capture = _final()
        [out] = [o for c, (o, _code) in capture['outputs']['ops 1'].items() if 'openssl s_client' in c]
        end = re.search(r'notAfter=(\d{4})', out)
        capture = _served(capture, end.group(0), f"notAfter={int(end.group(1)) + 1}")
        assert _lost_with(lab, capture) == {'pki_certificate'}

    def test_the_portal_not_started(self, lab, tmp_pub_dir):
        base = _capture('pair-untouched')
        [nothing] = [o for c, (o, _code) in base['outputs']['ops 1'].items() if 'openssl s_client' in c]
        capture = _change(_final(), 'ops', lambda c: 'openssl s_client' in c,
                          lambda out: "=== bao ca\nok\n=== bao verify\n=== bao certificate\n")
        assert _lost_with(lab, capture) == {'pki_certificate'}
        assert bh.parse_served_certificate(nothing).names == []
