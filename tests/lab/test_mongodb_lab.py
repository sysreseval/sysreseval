"""The MongoDB lab (lab/sre/_DRAFT_misc/mongodb.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/mongodb/: MongoDB 9.0.9 in lab machines,
mongo13 1.56, Kathara, 2026-12-28): untouched, then after `final`.  The client of the evaluation prints one JSON document
with one key per part and every other command belongs to one part, so the tests mix the two part by part; the mistakes of
a student are the `final` evaluation changed the way the mistake changes what the grader reads.
"""
import ast
import configparser
import copy
import csv
import datetime
import importlib.util
import io
import ipaddress
import json
import random
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import mongodb as mg  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'mongodb.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'mongodb'

ELEMENTS = {
    'part1': {'server_service': 2, 'server_address': 2, 'server_settings': 2, 'server_admin': 2, 'server_app': 2,
              'server_reader': 2},
    'part2': {'documents_products': 4, 'documents_tags': 2, 'documents_since': 1, 'documents_email': 1,
              'documents_phones': 2, 'documents_rule': 3, 'documents_unique': 1},
    'part3': {'sales_customers': 4, 'sales_categories': 5, 'sales_total': 3, 'sales_average': 3},
    'part4': {'index_agent': 3, 'index_open': 3, 'index_subject': 2, 'index_mail': 2, 'index_expiry': 2,
              'index_useless': 1},
    'part5': {'reserve_done': 2, 'reserve_full': 1, 'reserve_many': 4, 'transfer_done': 2, 'transfer_refused': 2,
              'transfer_whole': 2, 'transfer_many': 3},
    'part6': {'recovery_moment': 4, 'recovery_dump': 3, 'recovery_index': 1, 'recovery_state': 6},
    'part7': {'replica_members': 4, 'replica_primary': 3, 'replica_never': 2, 'replica_key': 3, 'replica_copies': 3},
    'part8': {f'ticket_{t}{s}': n for t in ('start', 'access', 'slow', 'follow') for s, n in (('', 3), ('_protection', 1))},
    'bonus_sharding': {'sharding_shard': 1, 'sharding_key': 2, 'sharding_target': 1, 'sharding_zones': 2},
    'bonus_tls': {'tls_only': 2, 'tls_certificate': 2, 'tls_rights': 1},
    'bonus_streams': {'follow_live': 2, 'follow_resume': 2, 'follow_once': 1},
    'bonus_delayed': {'delayed_member': 2, 'delayed_back': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if not k.startswith('bonus'))      # 115
BONUS = sum(v for k, v in POINTS.items() if k.startswith('bonus'))          # 20
STATES = {p: f'solve_{p}' for p in POINTS}
HASHES = {
    'MongoDB: this session': '4d040ddb38fbe99b',
    'A server and its accounts': 'c74cccbdcf42baea',
    'Two files to import, to repair and to protect': '84073d290104ab4c',
    'Three aggregation pipelines': '55504506545abb56',
    'Four slow queries': 'f8ce7709c641cd38',
    'A booking and a transfer': '5d6fc969d289c39d',
    'A dump and an oplog': 'bdf72a4336f92ef4',
    'A replica set': '8c5deb09e90df065',
    'Four services that do not work any more': '17545bde6e8e1875',
    'Bonus: a sharded collection and its zones': 'ea705df82aa7722b',
    'Bonus: a server that speaks TLS only': '80c681d3ff6a9491',
    'Bonus: nothing lost, nothing twice': 'b2016e83b21f58f3',
    'Bonus: a delayed member': '18de6d51199a55ee',
}
PART_HASHES = dict(zip(POINTS, list(HASHES.values())[1:]))
# the names of data.part() of each part, which are also the keys of the documents of the evaluation
NAMES = dict(zip(('server', 'documents', 'aggregation', 'indexes', 'programs', 'recovery', 'replica', 'tickets',
                  'sharding', 'tls', 'streams', 'delayed'), POINTS))
MACHINE_PARTS = {'db1': 'part1', 'ops1': 'part8', 'ops2': 'part8'}
CLIENTS = ('probe', 'desk')
LEVELS = (1, 2, 3)


def _expected(part):
    return (0, POINTS[part]) if part.startswith('bonus') else (POINTS[part], 0)


def _load():
    spec = importlib.util.spec_from_file_location('mongodb_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def lab():
    return _load()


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


def _with(data, accident=None, **faults):
    d = copy.copy(data)
    d.faults = {**data.faults, **faults}
    if accident:
        d.names = copy.deepcopy(data.names)
        d.names['recovery']['accident'] = accident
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


def _simulate(lab, data, outputs, hints=(), answers=None):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code)."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    if answers:
        grade._answers = dict(answers)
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
    grade = _simulate(lab, _data_of(lab, capture), outputs, hints=hints, answers=capture['answers'])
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
            if machine in CLIENTS:
                after, before = (json.loads(c['outputs'][key][command][0]) for c in (final, base))
                assert set(after) == set(before)
                commands[command][0] = json.dumps({k: (after if NAMES[k] in done else before)[k] for k in after})
            elif MACHINE_PARTS[machine] not in done:
                commands[command] = base['outputs'][key][command]
    if 'part6' not in done:
        final['answers'] = base['answers']
    return final


def _facts(*path, to):
    """The final evaluation whose document has *to* (a value, or a function of the one of before) at *path*."""
    capture, found = _capture('final'), 0
    for machine in CLIENTS:
        for pair in capture['outputs'][f'{machine} 1'].values():
            document = json.loads(pair[0])
            if path[0] in document:
                place = document
                for key in path[:-1]:
                    place = place[key]
                before = copy.deepcopy(place[path[-1]] if isinstance(place, list) else place.get(path[-1]))
                value = to(copy.deepcopy(before)) if callable(to) else to
                assert before != value, path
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


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.part('server').cache == data.part('server').cache

    def test_draws(self, lab, quick):
        for _ in range(40):
            d = lab.Data.generate()
            parts = {name: d.part(name) for name in NAMES}
            s, t, r = parts['server'], parts['tickets'], parts['replica']
            assert 27110 <= s.port < 27990 and s.port not in (27017, 27018) and s.cache >= 0.25
            assert s.collection != s.other and r.preferred != r.never and {r.preferred, r.never} <= set(lab.MEMBERS)
            # two parts never share a database, nor an account of the same server
            databases = [v for p in parts.values() for k, v in vars(p).items() if k in ('database', 'archive') or
                         k.endswith('_database')]
            assert len(databases) == len(set(databases)) == 15
            users = [parts[n].user for n in ('documents', 'aggregation', 'indexes', 'programs', 'streams')]
            assert len(set([*users, s.admin, d.operator])) == 7
            for part in parts.values():
                for key, value in vars(part).items():
                    if key.endswith('password'):
                        assert re.fullmatch(r'[A-Za-z0-9]{12}', value), key
                    elif isinstance(value, str) and key not in ('least',):
                        assert re.fullmatch(r'[A-Za-z0-9_-]+', value), (key, value)
            h = parts['sharding']
            assert len(set(h.regions)) == 3 and h.shard == f'{h.regions[1]}-data' and h.devices[0] != h.devices[1]
            i = parts['indexes']
            assert i.agents[0] != i.agents[1] and i.subjects[0] != i.subjects[1] and i.redundant != i.second
            assert parts['tls'].client != parts['tls'].other
            assert len(set(d.keys.values())) == 6 and all(re.fullmatch('[A-Za-z0-9]{48}', k) for k in d.keys.values())
            assert set(d.faults) == set(lab.TICKETS) and all(d.faults[k] in lab.FAULTS[k] for k in lab.TICKETS)
            assert d.nets.lan.prefixlen == 24 and d.nets.lan.subnet_of(ipaddress.ip_network('172.16.0.0/12'))
            assert not d.nets.lan.subnet_of(ipaddress.ip_network('172.17.0.0/16'))
            assert all(ipaddress.ip_address(d.ip(m)) in d.nets.lan for m in lab.MACHINES)
            assert d.old_address not in [d.ip(m) for m in lab.MACHINES]
            assert t.access_password != t.wrong_password and t.shops[0] != t.shops[1]

    def test_every_fault_is_drawn(self, lab, quick):
        seen, accidents = {ticket: set() for ticket in lab.TICKETS}, set()
        for _ in range(100):
            d = lab.Data.generate()
            accidents.add(d.part('recovery').accident)
            for ticket, fault in d.faults.items():
                seen[ticket].add(fault)
        assert seen == {ticket: set(faults) for ticket, faults in lab.FAULTS.items()}
        assert accidents == set(lab.ACCIDENTS)

    def test_the_certificates(self, data):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import padding
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())

        def read(pem):
            cert = x509.load_pem_x509_certificate(pem.encode())
            ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                                   cert.signature_hash_algorithm)
            return cert
        names = read(data.server[0]).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert set(names.get_values_for_type(x509.DNSName)) == {'tls1', f'tls1.{data.domain}'}
        tls = data.part('tls')
        # the account of the solution is the subject of the certificate, as openssl and MongoDB write it
        assert {who: read(cert).subject.rfc4514_string() for who, (cert, _key) in data.clients.items()} == {
            'client': f'CN={tls.client}', 'other': f'CN={tls.other}'}

    def test_weights(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m: specs[m]['weight'] for m in lab.MACHINES} == lab.WEIGHTS and set(specs) == set(lab.MACHINES)


# ---------------------------------------------------------------------------
# the documents and what the parts ask
# ---------------------------------------------------------------------------


class TestDocuments:
    def test_the_same_at_each_call(self, lab, data):
        for make in (lab.products_wanted, lab.products_csv, lab.customers, lab.shop_data, lab.repairs):
            assert make(data) == make(data), make.__name__
        a, b = lab.recovery_story(data), lab.recovery_story(data)
        assert vars(a) == vars(b)

    def test_the_file_of_the_products(self, lab, quick):
        """What the import of the solution makes of the file is what the evaluation wants."""
        for _ in range(10):
            d = lab.Data.generate()
            rows = list(csv.DictReader(io.StringIO(lab.products_csv(d))))
            wanted = lab.products_wanted(d)
            made = []
            for row in rows:
                made.append({k: {'price': Decimal, 'stock': int, 'tags': lambda v: v.split(';'),
                                 'added': lambda v: datetime.datetime.strptime(v, '%Y-%m-%d')}.get(k, str)(v)
                             for k, v in row.items() if v != ''})
            assert made == wanted and len({p['ref'] for p in wanted}) == 48
            most = d.part('documents').most
            assert max(p.get('stock', 0) for p in wanted) <= most           # the rule accepts what is there
            assert any('stock' not in p for p in wanted) and any('tags' not in p for p in wanted)
            assert any(',' in row['name'] for row in rows)                  # quotes in the file

    def test_the_file_of_the_customers(self, lab, quick):
        for _ in range(10):
            d = lab.Data.generate()
            p = d.part('documents')
            given, wanted = lab.customers(d)
            kinds = [phone['kind'] for c in given for phone in c['phones']]
            assert p.wrong_kind in kinds and p.right_kind not in kinds
            assert any(len([x for x in c['phones'] if x['kind'] != p.wrong_kind]) for c in given)
            assert all('mail' in c and c['mail'] != c['mail'].lower() for c in given)
            assert not [c for c in wanted if 'mail' in c or c['email'] != c['email'].lower()]
            assert all(isinstance(c['since'], datetime.datetime) for c in wanted)

    def test_the_trials_of_the_rule(self, lab, data):
        """Each bad product breaks one line of the rule, by the definition of $jsonSchema."""
        p = data.part('documents')
        schema = lab.product_schema(p)['$jsonSchema']

        def faults(document):
            found = [name for name in schema['required'] if name not in document]
            for name, rule in schema['properties'].items():
                if name not in document:
                    continue
                value = document[name]
                kind = {str: 'string', Decimal: 'decimal', int: 'int', float: 'double', list: 'array'}[type(value)]
                if kind != rule['bsonType']:
                    found.append(name)
                elif 'pattern' in rule and not re.search(rule['pattern'], value):
                    found.append(name)
                elif not rule.get('minimum', -10 ** 9) <= (value if kind in ('int', 'decimal') else 0) <= rule.get(
                        'maximum', 10 ** 9):
                    found.append(name)
            return found
        trials = lab.product_trials(data)
        assert {name: faults(d) for name, d in trials.items()} == {
            'good': [], 'bare': [], 'twice': [], 'no_price': ['price'], 'no_name': ['name'], 'double_price': ['price'],
            'negative_price': ['price'], 'stock_high': ['stock'], 'stock_negative': ['stock'], 'bad_ref': ['ref'],
            'tags_text': ['tags']}
        refs = {d['ref'] for d in lab.products_wanted(data)}
        assert trials['twice']['ref'] in refs and trials['good']['ref'] not in refs
        assert all(faults(d) == [] for d in lab.products_wanted(data))


def _evaluate_pipeline(pipeline, collections, source):
    """The stages of the solution of part 3, by the definition of each one (a small aggregation engine)."""
    def value(expression, doc):
        if isinstance(expression, str) and expression.startswith('$'):
            for key in expression[1:].split('.'):
                doc = doc[key]
            return doc
        if isinstance(expression, dict):
            (operator, arguments), = expression.items()
            assert operator == '$multiply'
            a, b = (value(x, doc) for x in arguments)
            return a * b
        return expression

    rows = [copy.deepcopy(d) for d in collections[source]]
    for stage in pipeline:
        (name, body), = stage.items()
        if name == '$match':
            (field, wanted), = body.items()
            rows = [r for r in rows if (r[field] >= wanted['$gte'] if isinstance(wanted, dict) else r[field] == wanted)]
        elif name == '$unwind':
            rows = [{**r, body[1:]: item} for r in rows for item in r[body[1:]]]
        elif name == '$lookup':
            rows = [{**r, body['as']: [f for f in collections[body['from']]
                                       if f[body['foreignField']] == value('$' + body['localField'], r)]} for r in rows]
        elif name == '$group':
            groups = {}
            for r in rows:
                group = groups.setdefault(value(body['_id'], r), {k: 0 for k in body if k != '_id'})
                for k, accumulator in body.items():
                    if k != '_id':
                        group[k] += value(accumulator['$sum'], r)
            rows = [{'_id': k, **v} for k, v in groups.items()]
        else:
            raise AssertionError(name)
    return rows


class TestViews:
    def test_the_pipelines_give_the_references(self, lab, quick):
        for _ in range(8):
            d = lab.Data.generate()
            p = d.part('aggregation')
            pipelines = lab.view_pipelines(p)
            for hidden in (False, True):
                shop = lab.shop_data(d, hidden)
                source, pipeline = pipelines[p.customers]
                rows = _evaluate_pipeline(pipeline, shop, source)
                assert {r['_id']: (r['orders'], r['total']) for r in rows} == lab.customers_view(p, shop)
                found = {r['_id'] for r in rows}
                assert len(found) >= 5 and 'Exact Limit' in found and not {'Just Under', 'Other Status'} & found
                source, pipeline = pipelines[p.categories]
                rows = _evaluate_pipeline(pipeline, shop, source)
                assert {r['_id']: (r['quantity'], r['revenue']) for r in rows} == lab.categories_view(p, shop)

    def test_the_classic_mistakes_give_something_else(self, lab, quick):
        for _ in range(8):
            d = lab.Data.generate()
            p = d.part('aggregation')
            shop = lab.shop_data(d, hidden=True)
            _source, pipeline = lab.view_pipelines(p)[p.customers]
            strict = copy.deepcopy(pipeline)
            strict[2]['$match']['total']['$gte'] += Decimal('0.01')         # $gt in the place of $gte
            for wrong in (strict, pipeline[1:], pipeline[:2]):
                rows = _evaluate_pipeline(wrong, shop, 'orders')
                assert {r['_id']: (r['orders'], r['total']) for r in rows} != lab.customers_view(p, shop)
            _source, pipeline = lab.view_pipelines(p)[p.categories]
            rows = _evaluate_pipeline(pipeline[1:], shop, 'orders')         # every status
            assert {r['_id']: (r['quantity'], r['revenue']) for r in rows} != lab.categories_view(p, shop)
            # an average over documents, or over one day more, is not the average over days
            running, days = lab.running_view(p, shop), p.days
            by_store = {}
            for (store, day), row in sorted(running.items()):
                by_store.setdefault(store, []).append((day, row))
            documents = {(store, day): sum(r[0] for _d, r in rows[max(0, n - days + 1):n + 1]) / len(rows[max(0, n - days + 1):n + 1])
                         for store, rows in by_store.items() for n, (day, _r) in enumerate(rows)}
            assert any(abs(documents[k] - running[k][2]) > 0.01 for k in running)
            longer = lab.running_view(type(p)(**{**vars(p), 'days': days + 1}), shop)
            assert any(abs(longer[k][2] - running[k][2]) > 0.01 for k in running)


class TestQueue:
    """The collection of part 4, computed here as the server computes it."""

    @pytest.fixture(scope='class')
    def queue(self, lab):
        def value(e, i):
            if isinstance(e, list):
                return [value(x, i) for x in e]
            if not isinstance(e, dict):
                return i if e == '$i' else e
            (operator, a), = e.items()
            v = [value(x, i) for x in a] if isinstance(a, list) else value(a, i)
            if operator == '$add' and isinstance(v[0], datetime.datetime):
                return v[0] + datetime.timedelta(milliseconds=v[1])
            return {'$mod': lambda: v[0] % v[1], '$multiply': lambda: v[0] * v[1], '$add': lambda: v[0] + v[1],
                    '$floor': lambda: int(v), '$divide': lambda: v[0] / v[1], '$toString': lambda: str(v),
                    '$concat': lambda: ''.join(v), '$arrayElemAt': lambda: v[0][v[1]], '$toUpper': lambda: v.upper(),
                    '$eq': lambda: v[0] == v[1], '$cond': lambda: v[1] if v[0] else v[2]}[operator]()
        fields = lab.queue_fields()
        return [{name: value(e, i) for name, e in fields.items()} for i in range(lab.QUEUE)]

    def test_every_query_finds_enough(self, lab, queue):
        """With every value that may be drawn: the limits are reached, and no query returns a big part of the whole."""
        for priority in (3, 4):
            for n in range(40):
                found = [d for d in queue if d['agent'] == f'agent-{n}' and d['priority'] >= priority]
                assert 100 < len(found) < 600
        assert 50 < sum(d['state'] == 'open' for d in queue) < 1000
        for subject in lab.SUBJECTS:
            for day in (14, 15):
                since = datetime.datetime(2026, 9, day)
                assert 50 < sum(subject in d['tags'] and d['opened'] >= since for d in queue) < 1000
        mails = {}
        for d in queue:
            mails.setdefault(d['mail'].lower(), set()).add(d['mail'])
        assert len(mails) == 400                                            # every pair that may be drawn
        assert all(len(some) == 2 for some in mails.values())               # in lower case and in upper case

    def test_the_words_of_a_tag_are_of_two_kinds(self, lab):
        assert not set(lab.SUBJECTS) & set(lab.PLACES)

    def test_the_example_is_not_what_is_evaluated(self, lab, data):
        p = data.part('indexes')
        example, real = lab.queue_queries(p, example=True), lab.queue_queries(p)
        assert set(example) == set(real) and all(example[k] != real[k] for k in ('agent', 'subject'))
        assert example['open'] == real['open']


class TestRecovery:
    @pytest.mark.parametrize('accident', ['dropped', 'emptied', 'overwritten'])
    def test_the_oplog_replayed_gives_the_reference(self, lab, quick, accident):
        """The entries of the oplog up to the accident, applied to the dump, by the definition of each operation."""
        for _ in range(8):
            d = _with(lab.Data.generate(), accident=accident)
            p, story = d.part('recovery'), lab.recovery_story(d)
            stamps = [e['ts'] for e in story.entries]
            assert stamps == sorted(stamps) and len(stamps) == len(set(stamps))
            main, second = f'{p.database}.{p.collection}', f'{p.database}.{p.second}'

            def replay(limit):
                now = {f'{p.database}.{name}': {x['_id']: dict(x) for x in documents}
                       for name, documents in story.dump.items()}
                for e in story.entries:
                    if e['ts'] >= limit:
                        break
                    if e['op'] == 'i':
                        assert e['o']['_id'] not in now[e['ns']]
                        now[e['ns']][e['o']['_id']] = dict(e['o'])
                    elif e['op'] == 'd':
                        del now[e['ns']][e['o']['_id']]
                    elif e['op'] == 'u':
                        now[e['ns']][e['o2']['_id']].update(e['o']['diff']['u'])
                    elif e['op'] == 'c' and 'drop' in e['o']:
                        now[f"{e['ns'].split('.')[0]}.{e['o']['drop']}"] = {}
                    elif e['op'] == 'c':
                        for inner in e['o']['applyOps']:
                            del now[inner['ns']][inner['o']['_id']]
                    else:
                        assert e['op'] == 'n'
                return now
            before = replay(story.accident)
            assert {n: list(before[f'{p.database}.{n}'].values()) for n in story.final} == story.final
            [first] = [e for e in story.entries if e['ts'] == story.accident]
            assert (first['op'], first['ns']) == {'dropped': ('c', f'{p.database}.$cmd'), 'emptied': ('c', 'admin.$cmd'),
                                                  'overwritten': ('u', main)}[accident]
            # the seconds alone are not enough: good work in the same second, before the accident
            same = [e for e in story.entries if e['ts'].time == story.accident.time and e['ts'] < story.accident]
            assert same and all(e['ns'] == second for e in same)
            assert replay(mg.Timestamp(story.accident.time, 0)) != before
            # one entry too many is seen, and so is the whole oplog
            after = mg.Timestamp(story.accident.time, story.accident.inc + 1)
            assert replay(after) != before and replay(mg.Timestamp(2 ** 32, 0)) != before
            assert story.steady and all(any(x['_id'] == k for x in story.final[p.collection]) for k in story.steady)

    def test_the_delayed_member(self, lab, quick):
        for _ in range(10):
            d = lab.Data.generate()
            p = d.part('delayed')
            before, later = lab.repairs(d)
            gone = [x for x in before if x['shop'] == p.shop]
            assert len(gone) == 20 and not [x for x in later if x['shop'] == p.shop]
            assert len({x['_id'] for x in before + later}) == 87


class TestTickets:
    def test_one_change_per_fault(self, lab, data):
        """A fault changes one thing: a step of a server, a line of a configuration, a key, an owner, an address."""
        def everything(d):
            ops = _state_ops(lab.NetScheme(data=d, running_lab_name=_running_name()), 'initial')
            found = set()
            for (step, machine), some in ops.items():
                for op in some:
                    if machine not in ('ops1', 'ops2'):
                        continue
                    if getattr(op, 'filename', '') == lab.SETUP_FILE:
                        found |= {(machine, step, json.dumps(s, sort_keys=True)) for s in json.loads(op.content)['steps']}
                    elif hasattr(op, 'filename'):
                        found |= {(machine, step, op.filename, line) for line in op.content.decode().split('\n')}
                    else:
                        found.add((machine, step, str(op)))
            return found
        right = everything(_with(data, start='', access='', slow='', follow=''))
        for ticket, faults in lab.FAULTS.items():
            for fault in faults:
                given = everything(_with(data, **{**{t: '' for t in lab.TICKETS}, ticket: fault}))
                more, less = given - right, right - given
                # hidden: a step more; collation, missing: the index another way, or not at all; key: its file and a
                # restart; bind: a line and a restart
                assert (len(more), len(less)) == {'missing': (0, 1), 'password': (1, 0), 'role': (1, 0), 'hidden': (1, 0),
                                                  'delay': (1, 0), 'key': (3, 0), 'bind': (2, 1)}.get(fault, (1, 1)), fault

    def test_the_repairs(self, lab, data):
        fixes = {fault: lab.ticket_fix(_with(data, **{ticket: fault}), ticket)
                 for ticket, faults in lab.FAULTS.items() for fault in faults}
        assert {fault for fault, (machine, _l) in fixes.items() if machine == 'ops2'} == {
            'owner', 'address', 'cache', 'key', 'bind'}

        def edited(fault, text):
            line = fixes[fault][1][0]
            assert line.startswith("sed -i '")
            expression = re.fullmatch(r"sed -i '(.*)' \S+", line)[1]
            return subprocess.run(['sed', expression], input=text, capture_output=True, text=True, check=True,
                                  timeout=20).stdout
        for fault in ('address', 'cache'):
            assert edited(fault, mg.yaml_text(lab.archive_options(data, fault))) == mg.yaml_text(lab.archive_options(data))
        assert edited('bind', mg.yaml_text(lab.ops2_options(data, 'bind'))) == mg.yaml_text(lab.ops2_options(data))
        t = data.part('tickets')
        wrong, right = (mg.app_config(lab.given_apps(_with(data, access=f))[t.access]) for f in ('source', 'password'))
        assert wrong != right and edited('source', wrong) == right
        assert t.access_password in fixes['password'][1][1] and data.keys['ops'] in fixes['key'][1][0]
        # nobody becomes an administrator, nothing is dropped but an index
        for fault, (_machine, lines) in fixes.items():
            text = '\n'.join(lines)
            assert 'root"' not in text and 'authorization' not in text and 'readWriteAnyDatabase' not in text, fault
            assert not re.search(r'\.drop\(|dropDatabase|deleteMany|limit_ms', text), fault

    def test_only_the_right_index_serves_the_query(self, lab):
        assert lab.sales_index() == {'key': {'shop': 1, 'day': -1}, 'name': 'shop_1_day_-1'}
        assert lab.sales_index('collation')['collation'] == lab.CASELESS and 'collation' not in lab.sales_index('hidden')


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    TAGS = ('why', 'server', 'accounts', 'types', 'import', 'queries', 'updates', 'rules', 'aggregation', 'views',
            'indexes', 'explain', 'python', 'transactions', 'backup', 'oplog', 'replica', 'members', 'diagnosis',
            'sharding', 'tls', 'streams', 'delayed')

    def test_course_is_generic(self, lab, quick):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations) == _text(b.informations)

    def test_course_examples_take_no_value_an_instance_draws(self, lab, ns, data):
        course = _text(ns.informations)
        for name in (*(p for p in lab.PEOPLE), *(f.lower() for f in lab.FAMILIES)):
            assert not re.search(rf'\b{name}\b', course), name
        for name in {*lab.DATABASES}:
            assert not re.search(rf'(getSiblingDB\("|use |hub/|@\w+/){name}\b', course), name
        for part in data.names.values():
            for key, value in part.items():
                if isinstance(value, str) and (key.endswith('password') or key in ('app', 'role', 'reader', 'client')):
                    assert not re.search(rf'"{re.escape(value)}"', course), (key, value)

    def test_sections(self, ns):
        course = _text(ns.informations)
        assert re.findall(r'@@sec[^@]*:([a-z]+)@@', course) == list(self.TAGS)

    def test_every_reference_has_its_section(self, lab, data):
        texts = _texts(lab, data, instructor=True).values()
        used = {t for text in texts for t in re.findall(r'@@ref:([a-z]+)@@', text)}
        assert used <= set(self.TAGS)
        assert set(self.TAGS) - used <= {'why', 'queries', 'updates'}       # those between "sections … to …"


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    def test_the_session_sheet(self, lab, data):
        text = _texts(lab, data)[HASHES['MongoDB: this session']]
        addresses = {}
        for names, some in re.findall(r'(?m)^\| (`[^|]*`) \| ([0-9., ]+) \|', text):
            addresses.update(zip(re.findall('`(.*?)`', names), some.split(', '), strict=True))
        assert addresses == {m: data.ip(m) for m in lab.MACHINES if m != 'probe'}
        assert data.operator in text and data.operator_password in text

    def test_each_sheet_gives_its_values(self, lab, data):
        texts = _texts(lab, data)
        # drawn, and never told: what the student finds out, and the values of the evaluation
        hidden = {'server': {'other'}, 'indexes': {'redundant', 'second', 'mails', 'agents', 'subjects'},
                  'recovery': {'accident', 'night'}, 'sharding': {'regions', 'devices'}, 'replica': set(),
                  'tickets': {'archive_collection', 'archive_count', 'wrong_password', 'private', 'private_database',
                              'slow_password', 'shops'}, 'tls': {'collection'}}
        for name, part in NAMES.items():
            sheet = keep_fragments(texts[PART_HASHES[part]], instructor=False, hints=0)
            for key, value in vars(data.part(name)).items():
                if key not in hidden.get(name, ()):
                    assert re.search(rf'(?<![\w.]){re.escape(str(value))}(?![\w])', sheet), (name, key)
        for region in data.part('sharding').regions:
            assert f'`{region}`' in texts[PART_HASHES['bonus_sharding']]

    def test_what_is_told_to_nobody(self, lab, data):
        t = data.part('tickets')
        for texts in (_texts(lab, data), _texts(lab, data, instructor=True)):
            for text in texts.values():
                for secret in (data.grader_password, data.trial_password, t.wrong_password, data.keys['other'],
                               data.keys['cluster'], data.keys['archive'], data.keys['hub']):
                    assert secret not in text
        # a server the student has no terminal on has no account of an administrator told
        assert '@hub/`' not in _texts(lab, data)[HASHES['MongoDB: this session']]

    def test_the_faults_are_told_to_the_instructor_alone(self, lab, data):
        for i in range(3):
            d = _with(data, **{t: faults[i] for t, faults in lab.FAULTS.items()})
            Path(params.instructor_mode_marker_filename(_running_name())).unlink(missing_ok=True)
            student = _texts(lab, d)
            instructor = _texts(lab, d, instructor=True)
            for ticket in lab.TICKETS:
                story = _text(lab._ticket_story(d, ticket))
                assert not any(story in text for text in student.values()), ticket
                assert story in instructor[HASHES['MongoDB: this session']]
                assert story in instructor[PART_HASHES['part8']]

    def test_the_answer_of_part_6_is_in_no_text_of_a_student(self, lab, quick):
        for accident in lab.ACCIDENTS:
            d = _with(lab.Data.generate(), accident=accident)
            moment = str(lab.recovery_story(d).accident)
            Path(params.instructor_mode_marker_filename(_running_name())).unlink(missing_ok=True)
            student = _texts(lab, d)[PART_HASHES['part6']]
            assert moment not in student and moment.split(':')[0] not in student
            assert f'`{moment}`' in _texts(lab, d, instructor=True)[PART_HASHES['part6']]

    def test_no_text_holds_a_placeholder(self, lab, data):
        for instructor in (False, True):
            for title, text in _texts(lab, data, instructor=instructor).items():
                text = re.sub(r'(?ms)^```.*?^```', '', text)
                assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), title


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    def test_three_levels_on_every_question_of_a_part(self, lab, data):
        questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description)) == []
        for q in questions[1:]:
            text = _text(q.description)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**Hint {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data):
        for question_hash, text in list(_texts(lab, data, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**Hint {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    def test_the_last_hint_and_the_solution_hold_what_the_state_runs(self, lab, data, ns):
        student, instructor = _texts(lab, data), _texts(lab, data, instructor=True)
        for part, state in STATES.items():
            scripts = [text.rstrip('\n') for path, text in _files(_state_ops(ns, state)).items() if path.endswith('.sh')]
            for body in scripts:
                if part == 'bonus_sharding':                    # the state then waits for the documents to move
                    body = body[:body.index("\nmongosh", 10)]
                if part == 'part6':                             # the hint leaves the timestamp to the student
                    moment = str(lab.recovery_story(data).accident)
                    assert body.replace(moment, 'SECONDS:RANK') in student[PART_HASHES[part]]
                    assert instructor[PART_HASHES[part]].count(f"\n{body}\n```") == 1
                elif part == 'part8':                           # one block per ticket
                    for ticket in lab.TICKETS:
                        block = '\n'.join(lab.ticket_fix(data, ticket)[1])
                        assert student[PART_HASHES[part]].count(f"\n{block}\n```") == 1
                        assert instructor[PART_HASHES[part]].count(f"\n{block}\n```") == 2
                else:
                    assert student[PART_HASHES[part]].count(f"\n{body}\n```") == 1, part    # the last hint
                    assert instructor[PART_HASHES[part]].count(f"\n{body}\n```") == 2, part  # + the solution

    def test_the_programs_of_the_solutions(self, lab, data):
        for part, programs in (('part5', (lab.RESERVE_SOLUTION, lab.TRANSFER_SOLUTION)), ('bonus_streams', (lab.FOLLOW_SOLUTION,))):
            text = _texts(lab, data, instructor=True)[PART_HASHES[part]]
            assert all(text.count(program.rstrip()) == 1 for program in programs)
            third = text[text.index('**Hint 3.**'):text.index('**Solution.**')]
            hearts = re.findall(r'(?ms)^```\n(.*?)^```', third)
            assert len(hearts) == len(programs)
            for heart, program in zip(hearts, programs):
                ast.parse(heart)
                assert program.endswith(f'connect()\n{heart}') or program.endswith(f'connect()\n\n\n{heart}')

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_the_hints_are_free(self, lab, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in PART_HASHES.values() for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


def _blocks(text):
    return re.findall(r'(?ms)^```[a-z]*\n(.*?)^```$', text)


class TestFrench:
    """English is the source; the French is in _TRANSLATIONS['fr'] (its completeness: the shared test of the
    English-first labs)."""

    def test_the_languages(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title, 'fr') == ("MongoDB : serveurs, documents, agrégation, index, programmes, restauration, "
                                          "réplication")

    def test_the_course(self, lab, ns, tmp_pub_dir):
        other = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        course = _text(ns.informations, 'fr')
        assert course == _text(other.informations, 'fr')
        assert "**Sommaire**" in course and "Seul ce membre peut déjà avoir des documents" in course

    def test_the_code_of_the_course_is_the_same(self, ns):
        """The examples differ by their comments alone, and the two drawings by their words."""
        def code(lang):
            return [re.sub(r'(?m)\s+(#|//)\s.*$', '', block) for block in _blocks(_text(ns.informations, lang))
                    if '+--' not in block]
        assert len(code('en')) > 30 and code('en') == code('fr')

    def test_every_script_is_the_same_in_both_languages(self, lab, data, tmp_pub_dir):
        for instructor in (False, True):
            english, french = (_texts(lab, data, lang, instructor=instructor) for lang in ('en', 'fr'))
            for question_hash, text in english.items():
                assert _blocks(text) == _blocks(french[question_hash]), question_hash
                assert text != french[question_hash]

    def test_the_steps_name_their_machine_in_french(self, lab, data, tmp_pub_dir):
        texts = _texts(lab, data, 'fr', instructor=True)
        for machine, _lines in lab.sol_replica(data):
            assert f"\n`{machine}` :\n" in texts[PART_HASHES['part7']]
        for ticket in lab.TICKETS:
            assert f"ur `{lab.ticket_fix(data, ticket)[0]}` :\n" in texts[PART_HASHES['part8']]
        for question_hash, text in texts.items():
            outside = re.sub(r'(?ms)^```.*?^```', '', text)
            assert not re.search(r'(?m)`:\s*$|^On `|\*\*Hint|\bTicket \d:', outside), question_hash

    def test_the_faults_in_french(self, lab, data, tmp_pub_dir):
        for i in range(3):
            d = _with(data, **{t: faults[i] for t, faults in lab.FAULTS.items()})
            texts = _texts(lab, d, 'fr', instructor=True)
            for ticket in lab.TICKETS:
                story = lab._ticket_story(d, ticket)
                assert _text(story, 'fr') != _text(story)
                for title in ('MongoDB: this session', None):
                    text = texts[HASHES[title] if title else PART_HASHES['part8']]
                    assert _text(story, 'fr') in text and _text(story) not in text, (ticket, title)

    def test_the_hints(self, lab, data, tmp_pub_dir):
        texts = _texts(lab, data, 'fr')
        for part, question_hash in PART_HASHES.items():
            text = texts[question_hash]
            assert hint_levels(text) == list(LEVELS), part
            assert [text.count(f"**Indice {n}.**") for n in LEVELS] == [1, 1, 1], part
            assert '**Solution.**' not in keep_fragments(text, instructor=False, hints=3)

    def test_the_answer_is_asked_in_the_same_field(self, lab, data, tmp_pub_dir):
        fields = [re.findall(r'@@\{[^@]*\}@@', "".join(_texts(lab, data, lang).values())) for lang in ('en', 'fr')]
        assert fields[0] == fields[1] == ['@@{moment:[0-9]+:[0-9]+}@@']

    def test_no_text_holds_a_placeholder(self, lab, data, tmp_pub_dir):
        for question_hash, text in _texts(lab, data, 'fr', instructor=True).items():
            text = re.sub(r'@@\{[^@]*\}@@', '', re.sub(r'(?ms)^```.*?^```', '', text))
            assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), question_hash


class TestTitles:
    def test_written_in_english_first(self, lab):
        assert lab.default_language == 'en'
        assert _text(lab.title) == "MongoDB: servers, documents, aggregation, indexes, programs, recovery, replication"

    def test_the_entry_of_the_directory(self, lab, ns):
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text(encoding='utf-8'))
        languages = ['en', *lab._TRANSLATIONS]
        assert titles[_LAB_PATH.name] == {lang: _text(lab.title, lang) for lang in languages}
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()
        assert titles['@languages'][_LAB_PATH.name] == languages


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
        assert {m for m in specs if not specs[m].get('privileged')} == {'desk', 'probe'}

    def test_every_machine(self, lab, data, ops):
        hosts = _files(ops, 'desk')['/etc/hosts']
        for machine in lab.MACHINES:
            assert _files(ops, machine)['/etc/hosts'] == hosts
            assert (f"{data.ip(machine)} {machine}.{data.domain} {machine}\n" in hosts) is (machine != 'probe')

    def test_the_servers_to_set_up_are_left_alone(self, lab, ops):
        for machine in ('db1', *lab.MEMBERS):
            assert set(_files(ops, machine)) == {'/etc/hosts', '/etc/resolv.conf'}
            assert not [c for c in _cmds(ops, machine) if 'mongod' in c]

    def test_who_holds_which_secret(self, lab, data, ops):
        s, t = data.part('server'), data.part('tickets')
        # imposed by a question, and written nowhere: the student types them
        for secret in (s.admin_password, s.app_password, s.reader_password, data.part('replica').app_password,
                       data.keys['replica']):
            assert _holders(ops, secret) == set()
        # the administrator of hub, and the accounts of the trials: where the student has no terminal, or in no file
        assert _holders(ops, data.grader_password) == _holders(ops, data.trial_password) == {'hub'}
        assert _holders(ops, t.slow_password) == {'ops1'}
        assert _holders(ops, data.clients['client'][1]) == {'tls1', 'probe'} and _holders(ops, data.server[1]) == {'tls1'}

    @pytest.mark.parametrize('fault', ['key', 'bind', 'delay'])
    def test_who_holds_which_key(self, lab, data, fault):
        """The members of a set have the same key; with one of the faults of ticket 4, ops2 ends with another one."""
        d = _with(data, follow=fault)
        ops = _state_ops(lab.NetScheme(data=d, running_lab_name=_running_name()), 'initial')
        held = {}
        for machine in lab.MACHINES:
            for name, key in d.keys.items():
                if key in _files(ops, machine).get(mg.KEY_FILE, ''):        # the last one written
                    held.setdefault(name, set()).add(machine)
        wanted = {'hub': {'hub'}, 'ops': {'ops1', 'ops2'}, 'cluster': {'router', 'shard1', 'shard2'}, 'archive': {'arc1', 'late'}}
        assert held == ({**wanted, 'ops': {'ops1'}, 'other': {'ops2'}} if fault == 'key' else wanted)

    def test_no_file_with_a_password_stays_readable(self, lab, data, ops):
        for op in _file_ops(ops):
            if data.operator_password.encode() in op.content or data.grader_password.encode() in op.content:
                assert op.permissions == 0o600, op.filename
        # the steps of a server are removed once done
        for (step, machine), some in ops.items():
            if any(getattr(op, 'filename', '') == lab.SETUP_FILE for op in some):
                assert any(isinstance(op, str) and f'rm -f {lab.SETUP_FILE}' in op for op in some), (step, machine)

    def test_the_company_server(self, lab, data):
        steps = lab.hub_setup(data).steps
        accounts = {s['command']['createUser']: (s['db'], s['command']['roles']) for s in steps
                    if s['do'] == 'command' and 'createUser' in s['command']}
        for part in ('documents', 'aggregation', 'indexes', 'programs', 'streams'):
            p = data.part(part)
            assert accounts[p.user] == (p.database, [{'role': r, 'db': p.database} for r in ('readWrite', 'dbAdmin')])
        # part 2 starts empty
        assert not [s for s in steps if s.get('db') == data.part('documents').database and s['do'] != 'command']
        # the two programs are tried at the same time: the account whose sessions are ended is not that of the other
        assert accounts['trial-programs'][1] == [{'role': 'endSessions', 'db': 'admin'}, {'role': 'dbOwner', 'db': 'trial_programs'}]
        assert accounts['trial-streams'][1] == [{'role': 'dbOwner', 'db': 'trial_streams'}]
        asked = lab.desk_specification(data)
        assert {k: (v['account'][0], v['database']) for k, v in asked.items()} == {
            'programs': ('trial-programs', 'trial_programs'), 'streams': ('trial-streams', 'trial_streams')}

    def test_the_applications(self, lab, data, ops):
        files = _files(ops, 'ops1')
        for name, settings in lab.given_apps(data).items():
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(files[f'{lab.APPS_DIR}/{name}.ini'])
            assert dict(parser['app']) == {k: str(v) for k, v in settings.items()}
            assert any(f'enable --now' in c and f'{lab.APP_UNIT}{name}' in c for c in _cmds(ops, 'ops1'))

    def test_the_skeletons(self, lab, ops):
        files = {op.filename: op for op in _file_ops(ops, 'desk')}
        for path, text in ((f'{lab.PROGRAMS_DIR}/reserve.py', lab.RESERVE_SKELETON),
                           (f'{lab.PROGRAMS_DIR}/transfer.py', lab.TRANSFER_SKELETON),
                           (f'{lab.STREAMS_DIR}/follow.py', lab.FOLLOW_SKELETON)):
            assert files[path].content.decode() == text and files[path].permissions == 0o755
            assert not re.search(r'update_one|with_transaction|start_session|\$gte|\$inc|watch\(|upsert|insert_one', text)
        assert files[lab.MODULE_COPY].content == files[f'{lab.PROGRAMS_DIR}/shop.py'].content

    def test_the_programs_compile(self, lab, ops):
        texts = {path: text for machine in lab.MACHINES for path, text in _files(ops, machine).items() if path.endswith('.py')}
        assert len(texts) == 9
        for path, text in (*texts.items(), *((n, getattr(lab, n)) for n in ('RESERVE_SOLUTION', 'TRANSFER_SOLUTION',
                                                                              'FOLLOW_SOLUTION'))):
            ast.parse(text, path)

    def test_the_configurations_are_yaml(self, lab, data):
        yaml = pytest.importorskip('yaml')
        options = [*lab.given_options(data).values(), lab.archive_options(data), lab.ROUTER_OPTIONS,
                   lab.server_options(data.part('server'))]
        for some in options:
            assert yaml.safe_load(mg.yaml_text(some)) == some


class TestStates:
    MACHINES = {'part1': {'db1'}, 'part2': {'desk'}, 'part3': {'desk'}, 'part4': {'desk'}, 'part5': {'desk'},
                'part6': {'vault'}, 'part7': {'rs1', 'rs2', 'rs3'}, 'part8': {'ops1', 'ops2'}, 'bonus_sharding': {'router'},
                'bonus_tls': {'tls1'}, 'bonus_streams': {'desk'}, 'bonus_delayed': {'arc1'}}

    @pytest.mark.parametrize('part', sorted(STATES))
    def test_a_solve_state_stays_on_the_machines_of_its_part(self, ns, part):
        assert {m for (_step, m) in _state_ops(ns, STATES[part])} == self.MACHINES[part]

    def test_the_set_starts_once_its_members_run(self, ns, data):
        ops = _state_ops(ns, 'solve_part7')
        assert {m for step, m in ops if step == 1} == {'rs1', 'rs2', 'rs3'}
        assert [m for step, m in ops if step == 2] == [data.part('replica').preferred]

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

    def test_the_answer_of_part_6(self, lab, data):
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        moment = str(lab.recovery_story(data).accident)
        for state in ('final', 'solve_part6'):
            given = grade.get_cheat_answers(state)
            assert set(given) == {PART_HASHES['part6']} and json.loads(given[PART_HASHES['part6']]) == {'moment': moment}
        assert not [s for p, s in STATES.items() if p != 'part6' and grade.get_cheat_answers(s)]


class TestSolutions:
    def test_the_scripts_are_plain_shell(self, lab, data):
        for i in range(3):
            d = _with(data, accident=lab.ACCIDENTS[i], **{t: faults[i] for t, faults in lab.FAULTS.items()})
            ns = lab.NetScheme(data=d, running_lab_name=_running_name())
            for state in STATES.values():
                for path, script in _files(_state_ops(ns, state)).items():
                    if path.endswith('.sh'):
                        done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True, timeout=20)
                        assert done.returncode == 0 and done.stderr == '', (path, done.stderr)
                        assert not re.search(r'\{[dpt]\.', script)

    def test_the_server_of_part_1(self, lab, data):
        p = data.part('server')
        options = lab.server_options(p)
        assert options['net'] == {'port': p.port, 'bindIp': 'localhost,db1'}
        assert options['security'] == {'authorization': 'enabled'}
        assert options['storage']['wiredTiger']['engineConfig']['cacheSizeGB'] == p.cache

    def test_the_members_of_part_7(self, lab, data):
        p = data.part('replica')
        members = {m['host']: m.get('priority', 1) for m in lab.replica_config(p)['members']}
        assert members.pop(f'{p.preferred}:27017') == 2 and members.pop(f'{p.never}:27017') == 0
        assert list(members.values()) == [1] and all('votes' not in m for m in lab.replica_config(p)['members'])

    def test_the_programs_are_not_the_skeletons_of_somebody_who_reads_first(self, lab):
        """One conditional update in the first program; every write of the second one in the session."""
        calls = [n for n in ast.walk(ast.parse(lab.RESERVE_SOLUTION)) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute)]
        assert [c.func.attr for c in calls if c.func.attr.startswith(('find', 'update', 'insert'))] == ['update_one']
        writes = [n for n in ast.walk(ast.parse(lab.TRANSFER_SOLUTION)) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute) and n.func.attr in ('update_one', 'insert_one')]
        assert len(writes) == 3 and all('session' in [k.arg for k in w.keywords] for w in writes)


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------


class TestReplays:
    def test_the_elements(self, lab):
        got = {}
        for e in _replay(lab, _capture('untouched')).get_grade_list():
            got.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
            assert e.bonus is str(e.grade_part).startswith('bonus')
        assert got == ELEMENTS and (TOTAL, BONUS) == (115, 20)

    def test_untouched_is_zero(self, lab):
        grade = _replay(lab, _capture('untouched'))
        assert _totals(grade) == (0, 0) and all(g == 0 for g, _ in _grades(grade).values())

    def test_final_is_the_maximum(self, lab):
        grade = _replay(lab, _capture('final'))
        assert _lost(grade) == set() and _totals(grade) == (TOTAL, BONUS)

    @pytest.mark.parametrize('out', ['', '{}', 'Traceback (most recent call last):', '[1]', 'null',
                                     '{"server": null, "tickets": [], "tls": 3, "sharding": "x"}'])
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

    @pytest.mark.parametrize('name', sorted(NAMES))
    def test_a_part_of_the_client_that_failed(self, lab, name):
        # an exception in one part of the client: that part is lost, no other
        capture = _facts(name, to={'errors': {'part': 'KeyError: x'}})
        lost = _lost(_replay(lab, capture))
        assert lost and lost <= set(ELEMENTS[NAMES[name]])


class TestMistakes:
    """The final evaluation, one thing changed: what is lost, and nothing else."""

    @pytest.fixture()
    def lost(self, lab):
        return lambda capture: _lost(_replay(lab, capture))

    @pytest.fixture()
    def grade(self, lab):
        return lambda capture, name: _grades(_replay(lab, capture))[name][0]

    @pytest.fixture()
    def names(self, lab):
        return _data_of(lab, _capture('final'))

    def test_part1(self, lost, grade, names):
        off = _output('db1', 'is-enabled', lambda o: o.replace('enabled', 'disabled'))
        assert lost(off) == {'server_service'} and grade(off, 'server_service') == 1
        assert lost(_facts('server', 'answers', to=False)) == {'server_address'}
        for path in (('cache',), ('profiling', 'slowOpThresholdMs')):
            capture = _facts('server', 'options', *path, to=99)
            assert lost(capture) == {'server_settings'} and grade(capture, 'server_settings') == 1
        for key, value in (('open', 'ok'), ('open', 'failed: x'), ('admin', 'sign-in'), ('admin_accounts', 'refused')):
            assert lost(_facts('server', key, to=value)) == {'server_admin'}
        for key in ('app_elsewhere', 'app_accounts'):
            for value in ('ok', 'failed: x', 'sign-in', None):
                assert lost(_facts('server', key, to=value)) == {'server_app'}
        assert lost(_facts('server', 'app_writes', to='refused')) == {'server_app'}
        for key in ('reader_writes', 'reader_other'):
            for value in ('ok', 'failed: x', 'sign-in', None):
                assert lost(_facts('server', key, to=value)) == {'server_reader'}
        for value in (0, None):                                 # refusals alone give nothing
            assert lost(_facts('server', 'reader_reads', to=value)) == {'server_reader'}

    def test_part2(self, lost, grade):
        for field in ('name', 'brand', 'price', 'stock', 'added'):
            capture = _facts('documents', 'products', 'fields', field, to='0' * 32)
            assert lost(capture) == {'documents_products'} and grade(capture, 'documents_products') == 3
        assert lost(_facts('documents', 'products', 'fields', 'tags', to='0' * 32)) == {'documents_tags'}
        assert lost(_facts('documents', 'products', 'count', to=47)) == {'documents_products', 'documents_tags'}
        assert lost(_facts('documents', 'customers', 'fields', 'since', to='0' * 32)) == {'documents_since'}
        assert lost(_facts('documents', 'customers', 'fields', 'phones', to='0' * 32)) == {'documents_phones'}
        assert lost(_facts('documents', 'customers', 'fields', 'email', to='0' * 32)) == {'documents_email'}
        assert lost(_facts('documents', 'customers', 'names', to=lambda some: some + ['mail'])) == {'documents_email'}
        for name in ('no_price', 'no_name', 'bad_ref', 'double_price', 'negative_price', 'stock_high', 'stock_negative',
                     'tags_text'):
            capture = _facts('documents', 'trials', name, to='ok')
            assert lost(capture) == {'documents_rule'} and grade(capture, 'documents_rule') == 2, name
        assert lost(_facts('documents', 'trials', 'twice', to='ok')) == {'documents_unique'}
        # a rule that refuses everything protects nothing
        for name in ('good', 'bare'):
            assert lost(_facts('documents', 'trials', name, to=121)) == {'documents_rule', 'documents_unique'}

    def test_part3(self, lost, names):
        p = names.part('aggregation')
        where = 'aggregation'
        for view, elements in ((p.customers, {'sales_customers'}), (p.categories, {'sales_categories'}),
                               (p.running, {'sales_total', 'sales_average'})):
            for change in (lambda rows: rows[1:], lambda rows: [*rows, rows[0]], lambda rows: [], lambda rows: None,
                           lambda rows: 'x', lambda rows: [3], lambda rows: [{**rows[0], '_id': ['a']}, *rows[1:]]):
                changed = lost(_facts(where, view, to=change))
                assert changed == elements or (view == p.running and changed == set()), view
        number = {'$numberDecimal': '1.00'}
        for view, field, element in ((p.customers, 'total', 'sales_customers'), (p.customers, 'orders', 'sales_customers'),
                                     (p.categories, 'quantity', 'sales_categories'), (p.running, 'total', 'sales_total'),
                                     (p.categories, 'revenue', 'sales_categories'), (p.running, 'average', 'sales_average')):
            for wrong in (number, None, 'text', True):
                assert lost(_facts(where, view, 3, field, to=wrong)) == {element}, (view, field)
        assert lost(_facts(where, p.running, 0, 'amount', to=1)) == {'sales_total', 'sales_average'}
        # an average rounded to the cent is right
        assert lost(_facts(where, p.running, to=lambda rows: [
            {**r, 'average': {'$numberDouble': str(round(float(r['average']['$numberDouble']), 2))}} for r in rows])) == set()

    def test_part4(self, lost, grade, names):
        p = names.part('indexes')
        scan = {'stages': ['COLLSCAN'], 'docs': 20000}
        for query, element in (('agent', 'index_agent'), ('open', 'index_open'), ('subject', 'index_subject'),
                               ('mail', 'index_mail')):
            capture = _facts('indexes', 'plans', query, to=lambda f: {**f, **scan})
            assert lost(capture) == {element} and grade(capture, element) == 0
            sort = _facts('indexes', 'plans', query, to=lambda f: {**f, 'stages': ['SORT', *f['stages']]})
            assert lost(sort) == {element} and grade(sort, element) == 0
        # the range before the sort, or left out of the index: documents read for nothing
        more = _facts('indexes', 'plans', 'agent', 'docs', to=45)
        assert lost(more) == {'index_agent'} and grade(more, 'index_agent') == 2
        assert grade(_facts('indexes', 'plans', 'subject', 'docs', to=1800), 'index_subject') == 1
        whole = _facts('indexes', 'plans', 'open', 'partial', to=False)
        assert lost(whole) == {'index_open'} and grade(whole, 'index_open') == 1
        assert lost(_facts('indexes', 'plans', 'mail', 'docs', to=20000)) == {'index_mail'}
        assert lost(_facts('indexes', 'plans', 'mail', to=lambda f: {**f, 'returned': 0, 'docs': 0})) == {'index_mail'}

        def indexes(collection, change):
            return _facts('indexes', 'indexes', collection, to=lambda some: change(some))
        assert lost(indexes(p.sessions, lambda some: some[:1])) == {'index_expiry'}
        assert lost(indexes(p.sessions, lambda some: [some[0], {**some[1], 'expireAfterSeconds': p.days}])) == {'index_expiry'}
        assert lost(indexes(p.sessions, lambda some: [some[0], {**some[1], 'key': [['seen', -1]]}])) == set()
        useless = {'key': [[p.redundant, 1]], 'name': 'x'}
        useful = [[p.redundant, 1], [p.second, -1]]
        assert lost(indexes(p.collection, lambda some: [*some, useless])) == {'index_useless'}
        assert lost(indexes(p.collection, lambda some: [i for i in some if i['key'] != useful])) == {'index_useless'}
        assert lost(indexes(p.collection, lambda some: [
            {**i, 'hidden': True} if i['key'] == useful else i for i in some])) == {'index_useless'}

    def test_part5(self, lost, grade, names):
        most = names.part('programs').most
        reserve, transfer = ('programs', 'reserve'), ('programs', 'transfer')
        # a program that reads, then writes: seats sold twice
        oversold = {'done': 9, 'refused': 3, 'failed': 0, 'left': -7, 'seats': 18, 'bookings': 9, 'customers': []}
        assert lost(_facts(*reserve, 'race', to=oversold)) == {'reserve_many'}
        for change in ({'left': 3}, {'bookings': 4}, {'done': 4, 'failed': 1}):
            assert lost(_facts(*reserve, 'race', to=lambda f: {**f, **change})) == {'reserve_many'}
        assert lost(_facts(*reserve, 'full', 'status', to=0)) == {'reserve_full'}
        assert lost(_facts(*reserve, 'full', 'left', to=-1)) == {'reserve_full'}
        for change in ({'left': 10}, {'status': 1}, {'customers': []}, {'seats': 1}):
            assert lost(_facts(*reserve, 'one', to=lambda f: {**f, **change})) == {
                'reserve_done', 'reserve_full', 'reserve_many'}
        for name in ('poor', 'unknown'):
            for change in ({'status': 0}, {'points': [90, 100]}, {'movements': 1}, {'status': None}):
                capture = _facts(*transfer, name, to=lambda f: {**f, **change})
                assert lost(capture) == {'transfer_refused'} and grade(capture, 'transfer_refused') == 1
        # without a transaction: the points moved, no movement; then the many are not looked at
        after = _facts(*transfer, 'refused', to=lambda f: {**f, 'points': [4 * most - 1, 6 * most + 1]})
        assert lost(after) == {'transfer_whole', 'transfer_many'} and grade(after, 'transfer_whole') == 1
        assert lost(_facts(*transfer, 'refused', 'status', to=0)) == {'transfer_whole', 'transfer_many'}
        half = _facts(*transfer, 'killed', 'points', to=[90, 100])
        assert lost(half) == {'transfer_whole', 'transfer_many'}
        done = {'points': [90, 110], 'movements': 1, 'moved': 10}
        assert lost(_facts(*transfer, 'killed', to=lambda f: {**f, **done})) == set()       # it was done before the cut
        # a conflict not tried again
        assert lost(_facts(*transfer, 'race', to=lambda f: {**f, 'done': 2, 'failed': 4, 'points': [80, 120],
                                                            'movements': 2, 'moved': 20})) == {'transfer_many'}
        assert lost(_facts(*transfer, 'done', 'movements', to=0)) == {
            'transfer_done', 'transfer_refused', 'transfer_whole', 'transfer_many'}

    def test_part6(self, lab, lost, names):
        p = names.part('recovery')
        story = lab.recovery_story(names)
        where = ('recovery', p.collection)
        assert lost(_facts(*where, 'digest', to='0' * 32)) == {'recovery_state'}
        assert lost(_facts('recovery', p.second, 'digest', to='0' * 32)) == {'recovery_state'}
        assert lost(_facts(*where, 'indexes', to=[[['_id', 1]]])) == {'recovery_index'}
        assert lost(_facts(*where, 'steady', to='0' * 32)) == {'recovery_dump', 'recovery_index'}
        # the dump alone, without the oplog
        night = mg.documents_digest(story.dump[p.collection])
        assert lost(_facts(*where, 'digest', to=night)) == {'recovery_state'}
        for answer in (f'{story.accident.time}:{story.accident.inc + 1}', str(story.accident.time), '', '1700000000:4'):
            capture = _capture('final')
            capture['answers'][PART_HASHES['part6']] = json.dumps({'moment': answer})
            assert lost(capture) == {'recovery_moment'}, answer
        capture = _capture('final')
        capture['answers'][PART_HASHES['part6']] = json.dumps({'moment': f' {story.accident} '})
        assert lost(capture) == set()

    @staticmethod
    def _members(change):
        """The configuration and the states as each of the three servers tells them, changed by *change*."""
        def everywhere(machines):
            for machine in machines.values():
                change(machine['set']['members'])
            return machines
        return _facts('replica', 'machines', to=everywhere)

    def test_part7(self, lost, grade, names):
        p = names.part('replica')
        preferred, never = f'{p.preferred}:27017', f'{p.never}:27017'
        [third] = {f'rs{i}:27017' for i in (1, 2, 3)} - {preferred, never}

        def swap(members):
            members[preferred]['state'], members[third]['state'] = 'SECONDARY', 'PRIMARY'
        assert lost(self._members(swap)) == {'replica_primary'}
        assert lost(self._members(lambda m: m[preferred].update(priority=1))) == {'replica_primary'}
        for priority in (1, 0.5):
            assert lost(self._members(lambda m: m[never].update(priority=priority))) == {'replica_never'}
        assert lost(self._members(lambda m: m[never].update(votes=0))) == {'replica_never'}
        assert lost(self._members(lambda m: m[third].update(priority=0))) == {'replica_never'}
        # one server that does not follow
        two = self._members(lambda m: m[never].update(state='(not reachable/healthy)'))
        assert lost(two) == {'replica_members', 'replica_never', 'replica_key'} and grade(two, 'replica_members') == 2
        two = self._members(lambda m: m.pop(third))
        assert grade(two, 'replica_members') == 2
        assert lost(_facts('replica', 'machines', 'rs2', 'open', to='ok')) == {'replica_key'}
        assert lost(_facts('replica', 'machines', 'rs2', 'options', to=None)) == {'replica_key'}
        assert lost(_facts('replica', 'machines', to=lambda some: {
            m: {**f, 'set': {**f['set'], 'name': 'another'}} for m, f in some.items()})) == {
            'replica_members', 'replica_primary', 'replica_never', 'replica_key'}
        assert lost(_facts('replica', 'seen', 'rs3', to=0)) == {'replica_copies'}
        # two members left, and none is the primary
        def without_primary(members):
            del members[third]
            members[preferred]['state'] = 'SECONDARY'
        assert grade(self._members(without_primary), 'replica_members') == 0

        # one server that no longer sees the others: the set is read where most of it is seen
        def alone(facts):
            for host, member in facts['set']['members'].items():
                member['state'] = 'SECONDARY' if host.startswith('rs1') else '(not reachable/healthy)'
            return facts
        assert lost(_facts('replica', 'machines', 'rs1', to=alone)) == set()
        # one member that nobody can sign in to: the two others tell of the whole set
        assert lost(_facts('replica', 'machines', 'rs1', to=lambda f: {**f, 'set': None})) == set()

    def test_part8(self, lost, names):
        t = names.part('tickets')
        both = {name: {f'ticket_{name}', f'ticket_{name}_protection'} for name in ('start', 'access', 'slow', 'follow')}
        for ticket, path, value in (
                ('start', ('count',), None), ('start', ('count',), t.archive_count - 1), ('access', ('writes',), 'refused'),
                ('slow', ('plan', 'stages'), ['SORT', 'COLLSCAN']), ('slow', ('plan', 'docs'), 600),
                ('follow', ('arrives',), False), ('follow', ('arrives',), None)):
            assert lost(_facts('tickets', ticket, *path, to=value)) == both[ticket], (ticket, path)
        # the services themselves
        for name, ticket in ((t.access, 'access'), (t.slow, 'slow')):
            def broken(out):
                lines = out.splitlines()
                return '\n'.join(json.dumps({**json.loads(line), 'ok': False}) if f'"{name}"' in line else line for line in lines)
            assert lost(_output('ops1', 'lab-apps', broken)) == both[ticket]

            def old(out):
                return '\n'.join(json.dumps({**json.loads(line), 'at': 1000}) if f'"{name}"' in line else line
                                 for line in out.splitlines())
            assert lost(_output('ops1', 'lab-apps', old)) == both[ticket]
        # a repair that opens everything
        assert lost(_output('ops1', 'lab-apps', lambda o: o.replace(f'"limit_ms": {t.limit_ms}', '"limit_ms": 5000'))) == {
            'ticket_slow_protection'}
        assert lost(_facts('tickets', 'slow', 'count', to=1000)) == {'ticket_slow_protection'}
        assert lost(_facts('tickets', 'start', 'open', to='ok')) == {'ticket_start_protection'}
        assert lost(_output('ops2', 'is-enabled', lambda o: o.replace('mongodb\nmongodb', 'mongodb\nroot'))) == {
            'ticket_start_protection'}
        for name in ('reads_elsewhere', 'writes_elsewhere'):
            assert lost(_facts('tickets', 'access', name, to='ok')) == {'ticket_access_protection'}
        assert lost(_facts('tickets', 'follow', 'open', to='ok')) == {'ticket_follow_protection'}
        assert lost(_facts('tickets', 'follow', 'security', to={})) == {'ticket_follow_protection'}
        for key, value in (('votes', 1), ('priority', 1)):
            assert lost(_facts('tickets', 'follow', 'member', key, to=value)) == {'ticket_follow_protection'}

    def test_the_sharded_collection(self, lost, names):
        far = f"{names.part('sharding').shard}/shard2:27017"
        every = set(ELEMENTS['bonus_sharding'])
        assert lost(_facts('sharding', 'shards', to={'config': 'config/shard1:27017'})) == every
        for key in ([], [['region', 1]], [['device', 1], ['region', 1]], [['region', 'hashed']], [['value', 1], ['region', 1]]):
            assert lost(_facts('sharding', 'key', to=key)) == every - {'sharding_shard'}, key
        assert lost(_facts('sharding', 'key', to=[['region', 1], ['device', 'hashed']])) == set()
        assert lost(_facts('sharding', 'sent', 'device', 'shards', to=lambda some: ['config/shard1:27017', far])) == {
            'sharding_target'}
        assert lost(_facts('sharding', 'zones', to=[])) == {'sharding_zones'}
        assert lost(_facts('sharding', 'sent', 'second', 'holders', to=['config/shard1:27017'])) == {'sharding_zones'}
        assert lost(_facts('sharding', 'sent', 'first', 'holders', to=lambda some: some + [far])) == {'sharding_zones'}

    def test_tls(self, lost):
        for value in ('refused', 'ok', None):                   # preferTLS: it still answers in clear
            assert lost(_facts('tls', 'clear', to=value)) == {'tls_only'}
        assert lost(_facts('tls', 'password', to='failed: connection closed')) == {'tls_only'}
        assert lost(_facts('tls', 'open', to='ok')) == {'tls_only'}
        for value in ('sign-in', 'refused', 'failed: x'):
            assert lost(_facts('tls', 'certificate_reads', to=value)) == {'tls_certificate', 'tls_rights'}
        assert lost(_facts('tls', 'certificate_writes', to='ok')) == {'tls_rights'}
        assert lost(_facts('tls', 'other_certificate', to='ok')) == {'tls_rights'}

    def test_the_program_that_follows(self, lost):
        every = set(ELEMENTS['bonus_streams'])
        assert lost(_facts('streams', to={'said': 'x', 'scenario': {'follows': False}})) == every
        assert lost(_facts('streams', 'live', 'seen', to=False)) == every
        for moment in ('stopped', 'killed'):                    # no place kept, or kept before the work
            assert lost(_facts('streams', moment, 'lost', to=4)) == {'follow_resume', 'follow_once'}
        assert lost(_facts('streams', 'again', 'more', to=3)) == {'follow_once'}
        assert lost(_facts('streams', 'again', 'running', to=False)) == {'follow_once'}
        assert lost(_facts('streams', 'again', 'lost', to=2)) == {'follow_once'}
        assert lost(_facts('streams', 'killed', 'wrong', to=1)) == {'follow_resume', 'follow_once'}

    def test_the_delayed_member(self, lab, lost, names):
        member = ('delayed', 'set', 'members', 'late:27017')
        for key, value in (('state', 'STARTUP2'), ('priority', 1), ('votes', 1), ('hidden', False), ('delay', 3600 * 24)):
            assert lost(_facts(*member, key, to=value)) == {'delayed_member'}, key
        before, later = lab.repairs(names)
        p = names.part('delayed')
        for documents in (before, [x for x in before if x['shop'] != p.shop] + later):
            assert lost(_facts('delayed', 'documents', 'digest', to=mg.documents_digest(documents))) == {'delayed_back'}


def test_the_facts_are_in_any_order(lab):
    """The documents of a view and the members of a set come in the order the server likes."""
    p = _data_of(lab, _capture('final')).part('aggregation')
    mix = random.Random(4)
    for view in (p.customers, p.categories, p.running):
        assert _lost(_replay(lab, _facts('aggregation', view, to=lambda rows: mix.sample(rows, len(rows))))) == set()
