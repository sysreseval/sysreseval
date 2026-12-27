"""The RabbitMQ lab (lab/sre/_DRAFT_misc/rabbitmq.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/rabbitmq/: RabbitMQ 4.0.5 and Erlang 27 in
lab machines, monitoring13 1.52, Kathara, 2026-12-27): untouched, then after `final`.  The client of the evaluation
prints one JSON document with one key per part and every other command belongs to one part, so the tests mix the two
part by part; the mistakes of a student are the `final` evaluation changed the way the mistake changes what the grader
reads.
"""
import ast
import configparser
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import shlex
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import rabbitmq as mq  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'rabbitmq.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'rabbitmq'

ELEMENTS = {
    'part1': {'broker_service': 2, 'broker_admin': 2, 'broker_monitor': 2, 'broker_path': 4, 'broker_refusals': 3,
              'broker_guest': 1},
    'part2': {'routing_city': 2, 'routing_level': 2, 'routing_pair': 3, 'routing_fanout': 3, 'routing_unclaimed': 3,
              'routing_durable': 1},
    'part3': {'jobs_done': 4, 'jobs_killed': 4, 'jobs_one': 2, 'jobs_bad': 2, 'jobs_survive': 3, 'jobs_confirmed': 3},
    'part4': {'failures_limit': 3, 'failures_expiry': 2, 'failures_retry': 3, 'failures_newest': 2,
              'failures_refusing': 2, 'failures_company': 2},
    'part5': {'tls_only': 3, 'tls_certificates': 3, 'tls_machine': 3, 'tls_rights': 1, 'tls_pages': 2},
    'part6': {'cluster_members': 4, 'cluster_partitions': 2, 'cluster_queue': 4, 'cluster_path': 2},
    'part7': {f'ticket_{t}{s}': n for t in ('orders', 'access', 'lost', 'stuck')
              for s, n in (('', 3), ('_protection', 1))},
    'bonus': {'shovel_forward': 4, 'shovel_safe': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if k != 'bonus')               # 100
BONUS = POINTS['bonus']                                                 # 6
STATES = {p: f'solve_{p}' for p in POINTS}
HASHES = {
    'RabbitMQ: this session': '456009bbd60d656f',
    'A broker and its accounts': '214791b3e85a1022',
    'Exchanges, queues and bindings': 'f0d5e2aab6e675ac',
    'A sender and a worker': 'd03db65acd926474',
    'Six queues and their policies': '65d6e846eafbd9fb',
    'A broker that speaks TLS only': '443a3068dd963977',
    'Three nodes, one broker': '09b3fa87ec42ef3f',
    'Four applications that do not work any more': '02a5beb369402d2e',
    'Bonus: a shovel between two brokers': 'c25fac920f6af6a2',
}
PART_HASHES = dict(zip(POINTS, list(HASHES.values())[1:]))
# the part each key of the documents of the evaluation belongs to
PROBE_PARTS = {'broker': 'part1', 'routing': 'part2', 'jobs': 'part3', 'failures': 'part4', 'tls': 'part5',
               'cluster': 'part6', 'tickets': 'part7', 'shovel': 'bonus'}
MACHINE_PARTS = {'mq1': 'part1', 'node1': 'part6', 'node2': 'part6', 'node3': 'part6', 'mq8': 'part7'}
LEVELS = (1, 2, 3)
LANGS = ('en', 'fr')
HINT_LABELS = {'en': 'Hint', 'fr': 'Indice'}


def _expected(part):
    return (0, POINTS[part]) if part == 'bonus' else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('rabbitmq_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture()
def quick(lab, monkeypatch):
    """Many draws without their RSA work: the certificates are words."""
    monkeypatch.setattr(lab, 'generate_ca_pem', lambda name: (f'CA {name}', 'CA-KEY'))
    for kind in ('generate_server_cert_pem', 'generate_client_cert_pem'):
        monkeypatch.setattr(lab, kind, lambda ca, _k, name, **_kw: (f'CERT {name} of {ca}', f'KEY {name}'))


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


@pytest.fixture(autouse=True)
def _pub(tmp_pub_dir):
    """The projects of the tests are in a directory of their own."""


def _with_faults(data, **faults):
    d = copy.copy(data)
    d.faults = {**data.faults, **faults}
    return d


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
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code)."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        assert keys in (None, current), "the registered tests changed between two passes"
        keys = current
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


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _texts(lab, data, lang='en', **kwargs):
    return {q.question_hash: _text(q.description, lang) for q in _questions(lab, data, **kwargs)}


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


def _mixed(done):
    """The final evaluation where only the parts of *done* are done, the rest being the untouched one."""
    final, base = _capture('final'), _capture('untouched')
    assert final['data'] == base['data']
    for key, commands in final['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        assert set(commands) == set(base['outputs'][key])
        for command in commands:
            if machine in ('probe', 'worker'):
                after, before = (json.loads(c['outputs'][key][command][0]) for c in (final, base))
                assert set(after) == set(before)
                commands[command][0] = json.dumps({k: (after if PROBE_PARTS[k] in done else before)[k] for k in after})
            elif MACHINE_PARTS[machine] not in done:
                commands[command] = base['outputs'][key][command]
    return final


def _facts(part, *path, to):
    """The final evaluation whose document for *part* has *to* at *path*."""
    capture, found = _capture('final'), 0
    for machine in ('probe', 'worker'):
        for pair in capture['outputs'][f'{machine} 1'].values():
            document = json.loads(pair[0])
            if part in document:
                place = document
                for key in (part, *path[:-1]):
                    place = place[key]
                value = to(place.get(path[-1])) if callable(to) else to
                assert place.get(path[-1]) != value
                place[path[-1]] = value
                pair[0] = json.dumps(document)
                found += 1
    assert found == 1
    return capture


def _output(machine, word, change):
    """The final evaluation where the output of the command of *machine* holding *word* went through *change*."""
    capture = _capture('final')
    [command] = [c for c in capture['outputs'][f'{machine} 1'] if word in c]
    pair = capture['outputs'][f'{machine} 1'][command]
    after = change(pair[0])
    assert after != pair[0]
    pair[0] = after
    return capture


def _policy(part_path, name, **changes):
    """A change of a list of policies: the definition of *name* updated (None: the key removed)."""
    def change(policies):
        out = copy.deepcopy(policies)
        [policy] = [p for p in out if p['name'] == name]
        for key, value in changes.items():
            key = key.replace('_', '-')
            if value is None:
                policy['definition'].pop(key, None)
            else:
                policy['definition'][key] = value
        return out
    return _facts(*part_path, to=change)


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json() and again.nets.lan == data.nets.lan
        assert vars(again.part('routing')) == vars(data.part('routing'))

    def test_draws(self, lab, quick):
        for _ in range(200):
            d = lab.Data.generate()
            parts = {name: d.part(name) for name in d.names}
            t, s, f, r = parts['tickets'], parts['shovel'], parts['failures'], parts['routing']
            # one virtual host per part, none twice
            vhosts = [v for p in parts.values() for k, v in vars(p).items() if 'vhost' in k]
            assert len(vhosts) == len(set(vhosts)) == 10
            people = [d.operator, parts['broker'].admin, r.user, parts['jobs'].user, f.user]
            assert len(set(people)) == 5
            # the queues of a virtual host, the accounts of mq7
            queues7 = [t.access_in, t.access_out, t.private, t.lost_queue, t.stuck_in, t.stuck_out, t.stuck_other]
            queues4 = [q for q in lab.failure_policies(f)] + [f.limit_dead, f.expiry_dead]
            queues2 = [r.city_queue, r.bad_queue, r.pair_queue, *r.fanout_queues, r.lost_queue]
            for names in (queues7, queues4, queues2, [t.access, t.lost, t.stuck, t.ghost, t.orders, d.operator]):
                assert len(names) == len(set(names)), names
            assert len({r.exchange, r.fanout, r.alternate}) == 3 and len(set(r.cities)) == 5
            # what is typed: plain characters, but the password of the bonus, which an address cannot hold as it is
            for part in parts.values():
                for key, value in vars(part).items():
                    if key.endswith('password') and part is not s:
                        assert re.fullmatch(r'[A-Za-z0-9]{12}', value), key
                    elif isinstance(value, str) and not key.endswith('password'):
                        assert re.fullmatch(r'[a-z0-9.-]+', value), (key, value)
            assert re.fullmatch(r'[A-Za-z0-9]{5}@[A-Za-z0-9]{4}/[A-Za-z0-9]{3}', s.password)
            assert t.country != t.other_country and f.company_max > f.newest_max + 3
            assert 2 <= f.attempts <= 5 and all(2 <= x <= 5 for x in (f.ttl, f.delay))
            # a cookie per broker: the one of hub opens hub
            assert set(d.cookies) == set(lab.BROKERS) and len(set(d.cookies.values())) == 9
            assert all(re.fullmatch('[A-Z]{20}', c) for c in d.cookies.values())
            assert set(d.faults) == set(lab.TICKETS) and all(d.faults[k] in lab.FAULTS[k] for k in lab.TICKETS)
            assert d.nets.lan.prefixlen == 24 and d.nets.lan.subnet_of(ipaddress.ip_network('172.16.0.0/12'))
            assert not d.nets.lan.subnet_of(ipaddress.ip_network('172.17.0.0/16'))
            assert all(ipaddress.ip_address(d.ip(m)) in d.nets.lan for m in lab.MACHINES)

    def test_every_fault_is_drawn(self, lab, quick):
        seen = {ticket: set() for ticket in lab.TICKETS}
        for _ in range(80):
            for ticket, fault in lab.Data.generate().faults.items():
                seen[ticket].add(fault)
        assert seen == {ticket: set(faults) for ticket, faults in lab.FAULTS.items()}

    def test_the_certificates(self, data):
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import padding
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())

        def signed(pem):
            cert = x509.load_pem_x509_certificate(pem.encode())
            try:
                ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                                       cert.signature_hash_algorithm)
            except InvalidSignature:
                return False
            return True

        def common_name(pem):
            subject = x509.load_pem_x509_certificate(pem.encode()).subject
            return subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        tls = data.part('tls')
        assert signed(data.server[0])
        assert {name: (common_name(cert), signed(cert)) for name, (cert, _k) in data.clients.items()} == {
            'operator': (data.operator, True), 'machine': (tls.machine, True), 'unknown': (tls.unknown, True),
            'stranger': (tls.machine, False)}

    def test_weights(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m: specs[m]['weight'] for m in lab.MACHINES} == lab.WEIGHTS and set(specs) == set(lab.MACHINES)


# ---------------------------------------------------------------------------
# what the parts ask
# ---------------------------------------------------------------------------


def _topic(pattern, key):
    """Does a topic binding match, by the definition of AMQP: `*` one word, `#` any number of words."""
    def match(p, k):
        if not p:
            return not k
        if p[0] == '#':
            return any(match(p[1:], k[i:]) for i in range(len(k) + 1))
        return bool(k) and p[0] in ('*', k[0]) and match(p[1:], k[1:])
    return match(pattern.split('.'), key.split('.'))


class TestRouting:
    def test_the_keys_of_the_evaluation(self, lab, quick):
        for _ in range(50):
            p = lab.Data.generate().part('routing')
            keys, expected = lab.routing_keys(p), lab.routing_expected(p)
            assert len(keys) == len(set(keys)) == 9
            assert {q: len(k) for q, k in expected.items()} == {p.city_queue: 3, p.bad_queue: 3, p.pair_queue: 2,
                                                                p.lost_queue: 3}

    def test_the_solution_routes_as_expected(self, lab, quick):
        for _ in range(20):
            d = lab.Data.generate()
            p, received = d.part('routing'), {}
            bindings = re.findall(r"source=(\S+) destination=(\S+)(?: routing_key='(.*)')?", "\n".join(lab.sol_routing(d)))
            for key in lab.routing_keys(p):
                hit = {q for x, q, pattern in bindings if x == p.exchange and _topic(pattern, key)}
                for queue in hit or {q for x, q, _ in bindings if x == p.alternate}:
                    received.setdefault(queue, []).append(key)
            assert {q: sorted(k) for q, k in received.items()} == lab.routing_expected(p)
            assert {q for x, q, _ in bindings if x == p.fanout} == set(p.fanout_queues)

    @pytest.mark.parametrize('queue, right, wrong', [
        ('city_queue', '{a}.#', ['{a}.*', '*.*.*', '{a}.{first}.*', '#']),
        ('bad_queue', '*.*.{bad}', ['{a}.*.{bad}', '*.{first}.{bad}', '#']),
        ('pair_queue', '{b}.{first}.*', ['*.{first}.*', '{b}.#', '{b}.{first}.{good}']),
    ])
    def test_a_wrong_pattern_is_seen(self, lab, data, queue, right, wrong):
        p = data.part('routing')
        words = dict(a=p.cities[0], b=p.cities[1], first=p.services[0], bad=p.bad, good=p.good)
        second = [f"{p.cities[2]}.{p.services[0]}.*"] if queue == 'pair_queue' else []
        expected = lab.routing_expected(p)[getattr(p, queue)]

        def received(pattern):
            patterns = [pattern.format(**words), *second]
            return sorted(k for k in lab.routing_keys(p) if any(_topic(x, k) for x in patterns))
        assert received(right) == expected
        for pattern in wrong[:-1] if queue == 'pair_queue' else wrong:
            assert received(pattern) != expected, pattern


class TestTickets:
    def test_one_change_per_fault(self, lab, data):
        """A fault changes one thing of the brokers, of the applications or of what waits in the queues."""
        def everything(d):
            def objects(definitions):
                return {(kind, json.dumps(o, sort_keys=True)) for kind, some in definitions.document.items() for o in some}
            apps = {(m, name, json.dumps(s)) for m, given in lab.given_apps(d).items() for name, s in given.items()}
            return (objects(lab.tickets_definitions(d)) | objects(lab.orders_definitions(d)) | apps
                    | {('config', lab.orders_config(d.faults['orders']))}
                    | {(m, json.dumps(x)) for m, some in lab.first_messages(d).items() for x in some})
        right = everything(_with_faults(data, **{t: '' for t in lab.TICKETS}))
        for ticket, faults in lab.FAULTS.items():
            for fault in faults:
                given = everything(_with_faults(data, **{**{t: '' for t in lab.TICKETS}, ticket: fault}))
                more, less = given - right, right - given
                # the forgotten program: its account, its permission, its service
                assert (len(more), len(less)) == {'ghost': (3, 0), 'vhost': (0, 1), 'poison': (1, 0)}.get(fault, (1, 1)), fault

    def test_the_repairs(self, lab, data):
        t = data.part('tickets')
        fixes = {fault: "\n".join(lab.ticket_fix(_with_faults(data, **{ticket: fault}), ticket))
                 for ticket, faults in lab.FAULTS.items() for fault in faults}
        for fault in ('disk', 'memory'):
            [line, restart] = fixes[fault].split('\n')
            edited = subprocess.run(['sh', '-c', line.replace('sed -i ', 'sed ').rsplit(' ', 1)[0]], text=True, timeout=20,
                                    input=lab.orders_config(fault), capture_output=True, check=True).stdout
            assert edited == lab.orders_config() and restart == 'systemctl restart rabbitmq-server'
        given = mq.app_config(lab.given_apps(_with_faults(data, stuck='queue'))['mq7'][t.stuck])
        line = fixes['queue'].split('\n')[0].replace('sed -i ', 'sed ').rsplit(' ', 1)[0]
        edited = subprocess.run(['sh', '-c', line], input=given, capture_output=True, text=True, check=True, timeout=20).stdout
        assert edited == mq.app_config(lab.given_apps(_with_faults(data, stuck='poison'))['mq7'][t.stuck])
        for fault, wanted in (('limit', lab.orders_policy()), ('ttl', lab.invoices_policy()),
                              ('length', lab.invoices_policy())):
            assert json.loads(shlex.split(fixes[fault].replace('\\\n', ''))[-1]) == wanted
        assert fixes['vhost'] == fixes['pattern'] and t.access_password in fixes['password']
        assert t.ghost in fixes['ghost'] and 'purge' not in "".join(fixes.values())

    def test_an_account_reads_its_queue_only_when_there_is_no_fault(self, lab, data):
        t = data.part('tickets')
        for fault in lab.FAULTS['access']:
            document = lab.tickets_definitions(_with_faults(data, access=fault)).document
            [user] = [u for u in document['users'] if u['name'] == t.access]
            permissions = [p for p in document['permissions'] if p['user'] == t.access]
            ok = (user['password_hash'] == mq.password_hash(t.access_password), len(permissions) == 1,
                  any(re.search(p['read'], t.access_in) for p in permissions))
            assert ok == {'password': (False, True, True), 'vhost': (True, False, False),
                          'pattern': (True, True, False)}[fault]

    def test_the_messages_that_wait(self, lab, data):
        for fault in lab.FAULTS['stuck']:
            messages = lab.first_messages(_with_faults(data, stuck=fault))
            ids = []
            for _exchange, _key, body in messages['mq7']:
                try:
                    ids.append(json.loads(body)['id'])
                except ValueError:
                    ids.append(None)
            assert ids == ([None] if fault == 'poison' else []) + list(lab.TASKS)
        # the queue that is full with the fault "limit" is full from the start
        assert len(messages['mq8']) == lab.orders_policy('limit')['max-length'] == 5


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, quick):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert all(_text(a.informations, lang) == _text(b.informations, lang) for lang in LANGS)

    @pytest.mark.parametrize('lang', LANGS)
    def test_course_examples_take_no_name_an_instance_draws(self, lab, ns, data, lang):
        course = _text(ns.informations, lang)
        # common English words that the lab also draws are allowed in a sentence, not as a name
        for name in (*lab.WORDS, *lab.PEOPLE, *lab.CITIES):
            assert not re.search(rf'\b{name}\b', course), name
        drawn = {v for part in data.names.values() for k, v in part.items() if isinstance(v, str) and k != 'site'}
        for name in drawn:
            assert not re.search(rf'(source|destination|exchange|queue|name)="?{re.escape(name)}\b', course), name

    @pytest.mark.parametrize('lang', LANGS)
    def test_sections(self, ns, lang):
        course = _text(ns.informations, lang)
        for tag in ('why', 'model', 'debian', 'accounts', 'failures', 'tls', 'cluster', 'types', 'shovel', 'diagnosis'):
            assert f':{tag}@@' in course, tag

    @pytest.mark.parametrize('lang', LANGS)
    def test_every_reference_has_its_section(self, lab, data, ns, lang):
        course = _text(ns.informations, lang)
        texts = [course, *_texts(lab, data, lang, instructor=True).values()]
        for tag in {t for text in texts for t in re.findall(r'@@ref:([a-z]+)@@', text)}:
            assert re.search(rf'@@sec[^@]*:{tag}@@', course), tag


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_session_sheet(self, lab, data, lang):
        text = _texts(lab, data, lang)[HASHES['RabbitMQ: this session']]
        addresses = {}
        for names, some in re.findall(r'(?m)^\| (`[^|]*`) \| ([0-9., ]+) \|', text):
            addresses.update(zip(re.findall('`(.*?)`', names), some.split(', '), strict=True))
        assert addresses == {m: data.ip(m) for m in lab.MACHINES if m != 'probe'}

    @pytest.mark.parametrize('lang', LANGS)
    def test_each_sheet_gives_its_values(self, lab, data, lang):
        texts = _texts(lab, data, lang)
        # drawn, and never told: the accounts of the evaluation, what the student finds out by a diagnosis
        hidden = {'tickets': {'orders_password', 'lost_password', 'stuck_password', 'ghost', 'ghost_password', 'private',
                              'access_password', 'country', 'other_country', 'stuck_other'},
                  'tls': {'unknown'}, 'shovel': {'auditor', 'auditor_password', 'site'},
                  'routing': {'cities', 'services', 'fanout_queues'}, 'failures': {'attempts'}}
        names = dict(zip(('broker', 'routing', 'jobs', 'failures', 'tls', 'cluster', 'tickets', 'shovel'), PART_HASHES))
        for name, part in names.items():
            sheet = keep_fragments(texts[PART_HASHES[part]], instructor=False, hints=0)
            for key, value in vars(data.part(name)).items():
                if key not in hidden.get(name, ()):
                    assert re.search(rf'\b{re.escape(str(value))}\b', sheet), (name, key)
        # the sheet counts the deliveries, the policy the returns
        attempts = data.part('failures').attempts
        told = {'en': "is delivered {} times in all", 'fr': "est livré {} fois en tout"}[lang]
        assert told.format(attempts + 1) in texts[PART_HASHES['part4']]
        assert lab.failure_policies(data.part('failures'))[data.part('failures').limit]['delivery-limit'] == attempts

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_accounts_of_the_evaluation_are_told_to_nobody(self, lab, data, lang):
        s, t = data.part('shovel'), data.part('tickets')
        for text in (*_texts(lab, data, lang).values(), *_texts(lab, data, lang, instructor=True).values()):
            assert s.auditor_password not in text and t.ghost_password not in text
            assert not any(cookie in text for m, cookie in data.cookies.items() if m != 'node1')

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_faults_are_told_to_the_instructor_alone(self, lab, data, lang):
        for i in range(3):
            d = _with_faults(data, **{t: faults[i] for t, faults in lab.FAULTS.items()})
            Path(params.instructor_mode_marker_filename(_running_name())).unlink(missing_ok=True)
            student = _texts(lab, d, lang)
            instructor = _texts(lab, d, lang, instructor=True)
            for ticket in lab.TICKETS:
                story = _text(lab._ticket_story(d, ticket), lang)
                assert not any(story in text for text in student.values()), ticket
                assert story in instructor[HASHES['RabbitMQ: this session']]
                assert story in instructor[PART_HASHES['part7']]

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_text_holds_a_placeholder(self, lab, data, lang):
        for instructor in (False, True):
            for title, text in _texts(lab, data, lang, instructor=instructor).items():
                text = re.sub(r'(?ms)^```.*?^```', '', text)
                assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), title


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    @pytest.mark.parametrize('lang', LANGS)
    def test_three_levels_on_every_question_of_a_part(self, lab, data, lang):
        questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description, lang)) == []
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**{HINT_LABELS[lang]} {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, lang):
        for question_hash, text in list(_texts(lab, data, lang, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**{HINT_LABELS[lang]} {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_last_hint_and_the_solution_hold_what_the_state_runs(self, lab, data, ns, lang):
        student, instructor = _texts(lab, data, lang), _texts(lab, data, lang, instructor=True)
        for part, state in STATES.items():
            blocks = [text.rstrip('\n') for path, text in _files(_state_ops(ns, state)).items() if path.endswith('.sh')]
            for body in set(blocks):                            # node2 and node3 type the same commands
                assert student[PART_HASHES[part]].count(f"\n{body}\n```") == blocks.count(body)        # the last hint
                assert instructor[PART_HASHES[part]].count(f"\n{body}\n```") == 2 * blocks.count(body)  # + solution
        # part 6: each block under the name of its machine, with the colon of the language
        cluster = instructor[PART_HASHES['part6']]
        for machine in lab.NODES:
            assert cluster.count(f"\n`{machine}`{'' if lang == 'en' else ' '}:\n") >= 2, machine
        # part 3: the solution is the two programs, the last hint their heart
        text = instructor[PART_HASHES['part3']]
        assert all(text.count(program.rstrip()) == 1 for program in (lab.WORKER_SOLUTION, lab.SUBMIT_SOLUTION))
        hearts = re.findall(r'(?ms)^```\n(.*?)^```', text[text.index(f'**{HINT_LABELS[lang]} 3.**'):text.index('**Solution.**')])
        assert len(hearts) == 2
        for heart, call in zip(hearts, ('channel.queue_declare', 'channel.confirm_delivery')):
            ast.parse(heart)
            assert heart.startswith(call)

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_the_hints_are_free(self, lab, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in PART_HASHES.values() for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


class TestTitles:
    def test_written_in_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title) == "RabbitMQ: message queues, routing, reliability, TLS and clustering"
        assert _text(lab.title, 'fr') == "RabbitMQ : files de messages, routage, fiabilité, TLS et cluster"

    def test_the_entry_of_the_directory(self, lab, ns):
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text(encoding='utf-8'))
        assert titles[_LAB_PATH.name] == {lang: _text(lab.title, lang) for lang in LANGS}
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()
        assert titles['@languages'][_LAB_PATH.name] == list(LANGS)


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    @pytest.fixture()
    def ops(self, ns):
        return _state_ops(ns, 'initial')

    def test_who_has_a_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m in specs if specs[m].get('allow_connection', True) is False} == {'hub', 'probe'}
        assert [m for m in specs if specs[m].get('hidden')] == ['probe']
        assert {m for m in specs if specs[m].get('privileged')} == set(lab.BROKERS)

    def test_every_machine(self, lab, data, ops):
        hosts = _files(ops, 'dev')['/etc/hosts']
        for machine in lab.MACHINES:
            assert _files(ops, machine)['/etc/hosts'] == hosts
            assert (f"{data.ip(machine)} {machine}.{data.domain} {machine}\n" in hosts) is (machine != 'probe')

    def test_each_broker_has_its_cookie(self, lab, data, ops):
        for machine in lab.BROKERS:
            [cookie] = [op for op in _file_ops(ops, machine) if op.filename == mq.COOKIE_FILE]
            assert (cookie.content.decode(), cookie.permissions, cookie.owner) == (
                data.cookies[machine], 0o400, 'rabbitmq:rabbitmq')
            assert _holders(ops, data.cookies[machine]) == {machine}

    def test_who_holds_which_secret(self, lab, data, ops):
        s, t, r, f, j = (data.part(n) for n in ('shovel', 'tickets', 'routing', 'failures', 'jobs'))
        # the definitions hold hashes; the accounts of the evaluation are nowhere in clear
        assert _holders(ops, s.auditor_password) == _holders(ops, s.password) == set()
        assert _holders(ops, r.password) == _holders(ops, f.password) == {'dev'}
        assert _holders(ops, j.password) == {'worker'}
        for value in (v for k, v in vars(data.part('broker')).items() if k.endswith('password')):
            assert _holders(ops, value) == set()
        for app in ('access', 'lost', 'stuck'):
            assert _holders(ops, getattr(t, f'{app}_password')) == {'mq7'}
        # the certificates a student may not hold: they would sign in with them
        for name in ('unknown', 'stranger'):
            assert _holders(ops, data.clients[name][1]) == {'probe'}
        assert _holders(ops, data.server[1]) == {'mq5'}
        assert _holders(ops, data.clients['machine'][1]) == {'mq5', 'probe'}

    def test_a_broker_loads_its_objects_once(self, lab, data, ops):
        for machine in lab.BROKERS:
            files = {op.filename: op for op in _file_ops(ops, machine)}
            starts = [c for c in _cmds(ops, machine) if 'import_definitions' in c]
            if machine == 'mq1':                        # part 1: never started, nothing prepared
                assert starts == [] and mq.PLUGINS_FILE not in files and mq.CONFIG_FILE not in files
                continue
            assert len(starts) == 1
            definitions = files[mq.DEFINITIONS_FILE]
            assert (definitions.permissions, definitions.owner) == (0o600, 'rabbitmq:rabbitmq')
            assert json.loads(definitions.content)['vhosts']
            assert (mq.CONFIG_FILE in files) is (machine == 'mq8')          # mq5: "this file does not exist yet"

    def test_the_company_broker(self, lab, data):
        document = lab.hub_definitions(data).document
        tags = {u['name']: u['tags'] for u in document['users']}
        assert not [name for name, some in tags.items() if 'administrator' in some or 'monitoring' in some]
        r, f, s = (data.part(n) for n in ('routing', 'failures', 'shovel'))
        # part 2 starts empty; the account of each part is limited to its virtual host
        assert not [o for kind in ('queues', 'exchanges', 'bindings') for o in document[kind] if o['vhost'] == r.vhost]
        assert {(p['user'], p['vhost']) for p in document['permissions']} == {
            (r.user, r.vhost), (data.part('jobs').user, data.part('jobs').vhost), (f.user, f.vhost),
            (s.user, s.far_vhost), (s.auditor, s.far_vhost)}
        assert tags[f.user] == ['policymaker']
        assert [p['name'] for p in document['policies'] if p['vhost'] == f.vhost] == [lab.COMPANY_POLICY]

    def test_the_given_part_of_the_failures_solves_nothing(self, lab, data):
        f = data.part('failures')
        document = lab.hub_definitions(data).document
        for q in (q for q in document['queues'] if q['vhost'] == f.vhost):
            assert set(q['arguments']) == {'x-queue-type'}
            assert (q['arguments']['x-queue-type'] == 'quorum') is (q['name'] == f.limit)

    def test_the_applications(self, lab, data, ops):
        for machine, apps in lab.given_apps(data).items():
            files = _files(ops, machine)
            for name, settings in apps.items():
                parser = configparser.ConfigParser(interpolation=None)
                parser.read_string(files[f'{lab.APPS_DIR}/{name}.ini'])
                assert dict(parser['app']) == {k: str(v) for k, v in settings.items()}
            [start] = [c for c in _cmds(ops, machine) if 'fill.ini' in c]
            assert all(f'enable --now {lab.APP_UNIT}{name} ' in start for name in apps)
            assert start.index('fill.ini') < start.index(f'rm -rf {lab.SOLVE_DIR}') < start.index('enable --now')

    def test_the_forgotten_program_comes_first(self, lab, data):
        d = _with_faults(data, stuck='ghost')
        t = d.part('tickets')
        ops = _state_ops(lab.NetScheme(data=d, running_lab_name=_running_name()), 'initial')
        [start] = [c for c in _cmds(ops, 'mq7') if 'fill.ini' in c]
        assert start.index(f'{lab.APP_UNIT}{t.ghost} ') < start.index(f'{lab.APP_UNIT}{t.stuck} ')

    def test_the_skeletons(self, lab, ops):
        files = {op.filename: op for op in _file_ops(ops, 'worker')}
        for path, text in ((lab.WORKER, lab.WORKER_SKELETON), (lab.SUBMIT, lab.SUBMIT_SKELETON)):
            assert files[path].content.decode() == text and files[path].permissions == 0o755
            assert not re.search(r'basic_|confirm_delivery|queue_declare|delivery_mode|prefetch', text)

    def test_the_programs_compile(self, lab, data, ops):
        texts = {path: text for machine in lab.MACHINES for path, text in _files(ops, machine).items()
                 if path.endswith('.py') or path == '/usr/local/bin/try-amqps'}
        assert len(texts) == 6
        for path, text in (*texts.items(), ('worker', lab.WORKER_SOLUTION), ('submit', lab.SUBMIT_SOLUTION)):
            ast.parse(text, path)
        for client in (data.operator, data.part('tls').machine):
            assert {f'{lab.CLIENTS_DIR}/{client}.crt', f'{lab.CLIENTS_DIR}/{client}.key'} <= set(_files(ops, 'mq5'))


class TestStates:
    MACHINES = {'part1': {'mq1'}, 'part2': {'dev'}, 'part3': {'worker'}, 'part4': {'dev'}, 'part5': {'mq5'},
                'part6': {'node1', 'node2', 'node3'}, 'part7': {'mq7', 'mq8'}, 'bonus': {'branch'}}

    @pytest.mark.parametrize('part', sorted(STATES))
    def test_a_solve_state_stays_on_the_machines_of_its_part(self, ns, part):
        assert {m for (_step, m) in _state_ops(ns, STATES[part])} == self.MACHINES[part]

    def test_the_nodes_join_one_after_the_other(self, ns):
        # node1 first, the quorum queue last, and one node at a time: two that join together may fail
        ops = _state_ops(ns, 'solve_part6')
        assert [m for (_step, m) in sorted(ops)] == ['node1', 'node2', 'node3', 'node1']
        assert len({step for step, _m in ops}) == 4

    def test_final_is_every_part(self, ns):
        final = _state_ops(ns, 'final')
        together = [(m, op.filename, op.content) for state in STATES.values() for (_s, m), some in
                    _state_ops(ns, state).items() for op in some if hasattr(op, 'filename')]
        assert sorted((m, op.filename, op.content) for (_s, m), some in final.items() for op in some
                      if hasattr(op, 'filename')) == sorted(together)

    def test_no_state_for_a_student(self, lab):
        states = {name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)}
        assert {'initial', 'final', *STATES.values()} <= states
        assert not {name for name in states if getattr(lab.NetScheme, name)._sre_state_user_allowed}
        assert not getattr(lab, 'allow_user_states', False)


class TestSolutions:
    def test_the_scripts_are_plain_shell(self, lab, data):
        for i in range(3):
            d = _with_faults(data, **{t: faults[i] for t, faults in lab.FAULTS.items()})
            ns = lab.NetScheme(data=d, running_lab_name=_running_name())
            for state in STATES.values():
                for path, script in _files(_state_ops(ns, state)).items():
                    if path.endswith('.sh'):
                        done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True, timeout=20)
                        assert done.returncode == 0 and done.stderr == '', (path, done.stderr)
                        assert '{d.' not in script and '{p.' not in script and '{t.' not in script

    def test_the_policies_of_part_4(self, lab, data):
        p = data.part('failures')
        text = "\n".join(lab.sol_failures(data)).replace('\\\n', '')
        policies = []
        for words in (shlex.split(line) for line in text.split('\n')[1:]):
            values = dict(w.split('=', 1) for w in words if '=' in w)
            policies.append({**values, 'definition': json.loads(values['definition']), 'priority': int(values['priority'])})
        given = lab.hub_definitions(data).document['policies']
        policies += [x for x in given if x['vhost'] == p.vhost]
        for queue, definition in lab.failure_policies(p).items():
            kind = 'quorum' if queue == p.limit else 'classic'
            assert mq.policies_in_force(policies, queue, kind) == [definition]
        for queue in (p.limit_dead, p.expiry_dead):         # the others keep the policy of the company
            assert mq.policies_in_force(policies, queue) == [{'max-length': p.company_max}]

    def test_the_address_of_the_shovel(self, lab, data):
        p = data.part('shovel')
        uri = urlsplit(lab.shovel_definition(p)['dest-uri'])
        assert (uri.hostname, unquote(uri.username), unquote(uri.password)) == ('hub', p.user, p.password)
        assert uri.path == f'/{p.far_vhost}' and lab.shovel_definition(p)['src-uri'] == f'amqp:///{p.near_vhost}'

    def test_the_configuration_of_tls(self, lab):
        settings = dict(line.split(' = ') for line in lab.tls_config().strip().split('\n'))
        assert settings['listeners.tcp'] == 'none' and settings['ssl_options.fail_if_no_peer_cert'] == 'true'
        # the pages do not ask for a certificate
        assert 'management.tcp.port' not in settings and not [k for k in settings if fnmatchcase(k, 'management.ssl.*verify*')]


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------


class TestReplays:
    def test_the_elements(self, lab):
        got = {}
        for e in _replay(lab, _capture('untouched')).get_grade_list():
            got.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
            assert e.bonus is (str(e.grade_part) == 'bonus')
        assert got == ELEMENTS and (TOTAL, BONUS) == (100, 6)

    def test_untouched_is_zero(self, lab):
        grade = _replay(lab, _capture('untouched'))
        assert _totals(grade) == (0, 0) and all(g == 0 for g, _ in _grades(grade).values())

    def test_final_is_the_maximum(self, lab):
        grade = _replay(lab, _capture('final'))
        assert _lost(grade) == set() and _totals(grade) == (TOTAL, BONUS)

    @pytest.mark.parametrize('out', ['', '{}', 'Error: unable to perform an operation on node', '[1]', 'null'])
    def test_nothing_readable(self, lab, out):
        grade = _simulate(lab, _data_of(lab, _capture('final')), lambda *_a: (out, 1))
        assert _totals(grade) == (0, 0)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, part):
        parts = _parts(_replay(lab, _mixed({part})))
        assert parts == {p: _expected(p) if p == part else (0, 0) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, part):
        assert _lost(_replay(lab, _mixed(set(POINTS) - {part}))) == set(ELEMENTS[part])

    @pytest.mark.parametrize('part', sorted(PROBE_PARTS))
    def test_a_part_of_the_client_that_failed(self, lab, part):
        # an exception in one part of the client: that part is lost, no other
        capture = _capture('final')
        for machine in ('probe', 'worker'):
            for pair in capture['outputs'][f'{machine} 1'].values():
                document = json.loads(pair[0])
                if part in document:
                    pair[0] = json.dumps({**document, part: {'errors': {'part': 'KeyError: x'}}})
        lost = _lost(_replay(lab, capture))
        assert lost and lost <= set(ELEMENTS[PROBE_PARTS[part]])


class TestMistakes:
    """The final evaluation, one thing changed: what is lost, and nothing else."""

    @pytest.fixture()
    def lost(self, lab):
        return lambda capture: _lost(_replay(lab, capture))

    @pytest.fixture()
    def names(self, lab):
        return _data_of(lab, _capture('final'))

    def test_part1(self, lost, names):
        p = names.part('broker')
        assert lost(_output('mq1', 'is-enabled', lambda o: o.replace('enabled', 'disabled'))) == {'broker_service'}
        assert lost(_facts('broker', 'monitor_pages', to={'overview': 200, 'users': 200})) == {'broker_monitor'}
        assert lost(_facts('broker', 'monitor_declares', to='ok')) == {'broker_monitor'}
        # an administrator without the tag, or without a right in the virtual host: nobody looked for guest then
        assert lost(_facts('broker', 'admin_pages', 'users', to=401)) == {'broker_admin', 'broker_guest'}
        assert lost(_facts('broker', 'admin_declares', to='refused')) == {'broker_admin', 'broker_guest'}
        assert lost(_facts('broker', 'received', to=0)) == {'broker_path', 'broker_refusals'}
        for refusal in ('producer_declares', 'producer_reads', 'producer_elsewhere', 'consumer_declares', 'consumer_sends'):
            for other in ('ok', 'absent', 'failed: timed out'):
                assert lost(_facts('broker', refusal, to=other)) == {'broker_refusals'}, refusal
        assert lost(_facts('broker', 'tags', p.producer, to=['management'])) == {'broker_refusals'}
        assert lost(_facts('broker', 'tags', 'guest', to=['administrator'])) == {'broker_guest'}

    def test_part2(self, lost, names):
        p = names.part('routing')
        more = f"{p.exchange} {p.cities[3]}.{p.services[0]}.{p.good}"
        for queue, element in ((p.city_queue, 'routing_city'), (p.bad_queue, 'routing_level'),
                               (p.pair_queue, 'routing_pair'), (p.lost_queue, 'routing_unclaimed')):
            assert lost(_facts('routing', 'received', queue, to=lambda some: some[1:])) == {element}
            assert lost(_facts('routing', 'received', queue, to=lambda some: sorted([*some, some[0]]))) == {element}
        assert lost(_facts('routing', 'received', p.pair_queue, to=lambda some: sorted([*some, more]))) == {'routing_pair'}
        assert lost(_facts('routing', 'received', p.fanout_queues[1], to=[])) == {'routing_fanout'}
        assert lost(_facts('routing', 'exchanges', p.exchange, 'arguments', to={})) == {'routing_unclaimed'}
        assert lost(_facts('routing', 'exchanges', p.alternate, 'durable', to=False)) == {'routing_durable'}
        assert lost(_facts('routing', 'queues', p.lost_queue, 'durable', to=False)) == {'routing_durable'}
        # an alternate exchange of another type does the same work
        assert lost(_facts('routing', 'exchanges', p.alternate, 'type', to='topic')) == set()

    def test_part3(self, lab, lost):
        # auto_ack: the job of the killed worker is lost, the bad one too
        assert lost(_facts('jobs', 'worker', 'redone', to=False)) == {'jobs_killed'}
        assert lost(_facts('jobs', 'worker', 'simple', to=False)) == {'jobs_done'}
        assert lost(_facts('jobs', 'worker', 'shared', to=False)) == {'jobs_one'}
        assert lost(_facts('jobs', 'worker', 'waiting', to=0)) == {'jobs_one'}                      # no prefetch
        assert lost(_facts('jobs', 'worker', 'left', 'good', to=1)) == {'jobs_done'}                # never acknowledged
        assert lost(_facts('jobs', 'worker', 'rejected', to=0)) == {'jobs_bad'}                     # acknowledged
        assert lost(_facts('jobs', 'worker', 'after', to=False)) == {'jobs_bad'}                    # the worker stopped
        assert lost(_facts('jobs', 'worker', 'durable', to=False)) == {'jobs_survive'}
        assert lost(_facts('jobs', 'submit', 'persistent', to=[False])) == {'jobs_survive'}
        assert lost(_facts('jobs', 'submit', 'nowhere', to=0)) == {'jobs_confirmed'}                # not mandatory
        assert lost(_facts('jobs', 'submit', 'full', to=0)) == {'jobs_confirmed'}                   # no confirms
        assert lost(_facts('jobs', 'submit', 'accepted', to=1)) == {'jobs_survive', 'jobs_confirmed'}
        grades = _grades(_replay(lab, _facts('jobs', 'submit', 'full', to=0)))
        assert grades['jobs_confirmed'] == (1, 3)

    def test_part3_a_program_that_does_not_end_is_no_refusal(self, lab):
        # None: the program was still running at the end of its time
        assert _grades(_replay(lab, _facts('jobs', 'submit', 'full', to=None)))['jobs_confirmed'] == (1, 3)

    def test_part4(self, lost, names):
        p = names.part('failures')
        both = {'failures_company'}
        assert lost(_facts('failures', 'limit', 'deliveries', to=p.attempts)) == {'failures_limit'} | both
        assert lost(_facts('failures', 'limit', 'dead', to=0)) == {'failures_limit'} | both
        for seconds in (None, p.ttl - 1, p.ttl + 2):
            assert lost(_facts('failures', 'expiry', 'after', to=seconds)) == {'failures_expiry'} | both
        for back in ([p.delay + 0.1, None], [p.delay + 0.1], [0.1, 0.1], []):
            assert lost(_facts('failures', 'retry', 'back', to=back)) == {'failures_retry'} | both
        assert lost(_facts('failures', 'newest', 'kept', to=list(range(p.newest_max)))) == {'failures_newest'}
        assert lost(_facts('failures', 'refusing', 'kept', to=lambda some: some[:-1])) == {'failures_refusing'}
        assert lost(_facts('failures', 'refusing', 'answers', to=lambda some: ['confirmed'] * len(some))) == {
            'failures_refusing'}

    def test_part4_the_policy_of_the_company(self, lost, names):
        p = names.part('failures')
        where = ('failures', 'policies')
        for queue in (p.limit, p.expiry, p.retry, p.retry_wait):
            assert lost(_policy(where, queue, max_length=None)) == {'failures_company'}, queue
            assert lost(_policy(where, queue, max_length=p.company_max + 1)) == {'failures_company'}
            assert lost(_policy(where, queue, max_length=p.company_max - 1)) == set()
        # its policy removed: the queues of the dead letters have no limit any more
        assert lost(_facts(*where, to=lambda some: [x for x in some if x['name'] != 'company'])) == {'failures_company'}

    def test_part5(self, lost):
        assert lost(_facts('tls', 'ports', '5672', to=True)) == {'tls_only'}
        assert lost(_facts('tls', 'no_certificate', to='ok')) == {'tls_certificates'}
        assert lost(_facts('tls', 'stranger_person', to='ok')) == {'tls_certificates'}
        for name in ('unknown_machine', 'stranger_machine'):
            assert lost(_facts('tls', name, to='ok')) == {'tls_machine'}
        assert lost(_facts('tls', 'machine_sends', to='refused')) == {'tls_machine'}
        assert lost(_facts('tls', 'machine_password', to=True)) == {'tls_rights'}
        for name in ('machine_declares', 'machine_reads'):
            assert lost(_facts('tls', name, to='ok')) == {'tls_rights'}
        assert lost(_facts('tls', 'ports', '15672', to=True)) == {'tls_pages'}
        assert lost(_facts('tls', 'https', to={'status': None, 'user': None})) == {'tls_pages'}
        assert lost(_facts('tls', 'person', to='refused')) == {'tls_only', 'tls_certificates'}
        # a check that was not made is no refusal
        assert lost(_facts('tls', 'no_certificate', to=None)) == {'tls_certificates'}
        assert lost(_facts('tls', 'ports', '5672', to=None)) == {'tls_only'}
        assert lost(_facts('tls', 'ports', '15672', to=None)) == {'tls_pages'}
        assert lost(_facts('tls', 'machine_password', to=None)) == {'tls_rights'}

    def test_part6(self, lost):
        assert lost(_output('node3', 'partition', lambda o: o.replace('pause_minority', 'ignore'))) == {'cluster_partitions'}
        assert lost(_output('node1', 'list_queues', lambda o: o.replace('"quorum"', '"classic"'))) == {'cluster_queue'}

        def members(out, key):
            queues = json.loads(out)
            for q in queues:
                if q['type'] == 'quorum':
                    q[key] = q[key][:2]
            return json.dumps(queues)
        for key in ('members', 'online'):
            assert lost(_output('node1', 'list_queues', lambda o: members(o, key))) == {'cluster_queue'}
        assert lost(_facts('cluster', 'received', to=0)) == {'cluster_path'}
        assert lost(_facts('cluster', 'sent', to=False)) == {'cluster_path'}

        def two(out):
            document = json.loads(out)
            document['running_nodes'].remove('rabbit@node3')
            return json.dumps(document)
        assert lost(_output('node1', 'cluster_status', two)) == {'cluster_members', 'cluster_partitions'}

    def test_part7_a_repair_that_opens_everything(self, lab, lost, names):
        t = names.part('tickets')
        orders, invoices = ('tickets', 'orders', 'policies'), ('tickets', 'lost', 'policies')
        for change in ({'max_length': None}, {'overflow': None}, {'max_length': 50001}, {'overflow': 'drop-head'}):
            assert lost(_policy(orders, 'orders', **change)) == {'ticket_orders_protection'}, change
        assert lost(_policy(orders, 'orders', overflow='reject-publish-dlx')) == set()
        assert lost(_facts(*orders, to=[])) == {'ticket_orders_protection'}
        assert lost(_output('mq8', 'status', lambda o: o.replace('"disk_free_limit": 200000000',
                                                                 '"disk_free_limit": 50000000')
                            .replace('"disk_free_limit":200000000', '"disk_free_limit":50000000'))) == {
            'ticket_orders_protection'}
        def memory(value):
            def change(out):
                document = json.loads(out)
                document['vm_memory_high_watermark_limit'] = value
                return json.dumps(document)
            return _output('mq8', 'status', change)
        assert lost(memory(2 * 2 ** 30)) == set()                       # written 2GiB
        for value in (0, 2 * 2 ** 30 + 1, 10 ** 10):
            assert lost(memory(value)) == {'ticket_orders_protection'}
        for name, value in (('declares', 'ok'), ('reads_other', 'ok'), ('pages', 200), ('signs_in', 'refused')):
            assert lost(_facts('tickets', 'access', name, to=value)) == {'ticket_access_protection'}, name
        for change in ({'max_length': None}, {'message_ttl': None}, {'message_ttl': 8 * lab.WEEK_MS}):
            assert lost(_policy(invoices, 'keep', **change)) == {'ticket_lost_protection'}, change
        quote = f"quote.{t.country}.sent"
        assert lost(_facts('tickets', 'lost', 'arrived', to=lambda some: sorted([*some, quote]))) == {
            'ticket_lost_protection'}                                                       # a binding "#"
        assert lost(_facts('tickets', 'lost', 'arrived', to=[lab.invoice_key(t)])) == {
            'ticket_lost_protection'}                                                       # a binding for one key
        assert lost(_facts('tickets', 'stuck', 'finished', to=lambda some: some[1:])) == {'ticket_stuck_protection'}

    def test_part7_a_ticket_that_is_not_repaired(self, lost):
        for ticket, name, value in (('orders', 'accepted', None), ('orders', 'accepted', False), ('orders', 'stored', 0), ('access', 'done', 0),
                                    ('lost', 'arrived', []), ('stuck', 'done', 0)):
            assert lost(_facts('tickets', ticket, name, to=value)) == {f'ticket_{ticket}', f'ticket_{ticket}_protection'}

    def test_the_bonus(self, lab, lost):
        assert lost(_facts('shovel', 'forward', to={'arrived': 0, 'left': 1})) == {'shovel_forward', 'shovel_safe'}
        assert lost(_facts('shovel', 'forward', to={'arrived': 1, 'left': 1})) == {'shovel_forward', 'shovel_safe'}
        assert lost(_facts('shovel', 'durable', to=False)) == {'shovel_safe'}
        assert lost(_facts('shovel', 'parameters', to=[])) == {'shovel_safe'}

        def setting(**changes):
            return lambda some: [{**some[0], **{k.replace('_', '-'): v for k, v in changes.items()}}]
        for changes in ({'ack_mode': 'on-publish'}, {'ack_mode': 'no-ack'}, {'reconnect_delay': 1},
                        {'src_delete_after': 'queue-length'}, {'src_queue': 'another'}):
            assert lost(_facts('shovel', 'parameters', to=setting(**changes))) == {'shovel_safe'}, changes
        # the default values, not written by the student
        assert lost(_facts('shovel', 'parameters', to=lambda some: [
            {k: v for k, v in some[0].items() if k != 'ack-mode'}])) == set()
