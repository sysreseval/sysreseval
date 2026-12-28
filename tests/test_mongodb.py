"""The MongoDB helpers without a server: lib/mongodb.py (what a state writes, the readers), and the logic of
lib/mongodb_probe.py, lib/mongodb_app.py and lib/mongodb_setup.py on a small server in memory that stands for the
libraries bson and pymongo."""
import base64
import configparser
import importlib.util
import json
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import mongodb as mg  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'mongodb'


# ---------------------------------------------------------------------------
# a server in memory, behind the names of bson and pymongo that the three programs use
# ---------------------------------------------------------------------------


class FakeServer:
    """The databases of one host.  *users*: ``{(database, user): (password, may(action, database, collection))}``; without
    users everybody may do everything."""

    def __init__(self):
        self.data, self.users, self.commands, self.answers, self.log = {}, {}, {}, {}, []
        self.up, self.refuse_documents = True, lambda _d: None

    def documents(self, database, collection):
        return self.data.setdefault(database, {}).setdefault(collection, [])


def _matches(document, condition):
    return all(document.get(k) in v['$in'] if isinstance(v, dict) and '$in' in v else document.get(k) == v
               for k, v in (condition or {}).items())


@pytest.fixture()
def fake(monkeypatch):
    servers = {}
    names = ('bson', 'bson.json_util', 'pymongo', 'pymongo.errors')
    bson, json_util, pymongo, errors = (types.ModuleType(name) for name in names)

    class PyMongoError(Exception):
        pass

    class OperationFailure(PyMongoError):
        def __init__(self, error, code=None, details=None):
            super().__init__(f"{error}, full error: {details}")
            self.code, self.details = code, details

    class ConfigurationError(PyMongoError):
        pass

    class ServerSelectionTimeoutError(PyMongoError):
        pass

    def refuse(message, code):
        raise OperationFailure(message, code, {'errmsg': message, 'code': code})

    class Cursor(list):
        def limit(self, n):
            return Cursor(self[:n])

        def sort(self, key, direction):
            return Cursor(sorted(self, key=lambda d: d[key], reverse=direction < 0))

    class Collection:
        def __init__(self, client, database, name):
            self.client, self.database, self.name = client, database, name
            self.full_name = f'{database}.{name}'

        def _documents(self, action):
            self.client.check(action, self.database, self.name)
            return self.client.server.documents(self.database, self.name)

        def with_options(self, **_options):
            return self

        def find(self, condition=None, _fields=None, **_options):
            return Cursor(d for d in self._documents('read') if _matches(d, condition))

        def find_one(self, condition=None):
            return next(iter(self.find(condition)), None)

        def count_documents(self, condition):
            return len(self.find(condition))

        def estimated_document_count(self):
            return len(self.find())

        def insert_one(self, document, session=None):
            documents = self._documents('write')
            if (code := self.client.server.refuse_documents(document)):
                refuse('refused document', code)
            (documents if session is None else session.held).append(document)

        def insert_many(self, documents):
            self.client.server.log.append(('insert_many', len(documents)))
            self._documents('write').extend(documents)

        def replace_one(self, condition, document, upsert=False):
            documents = self._documents('write')
            documents[:] = [d for d in documents if not _matches(d, condition)] + [{**condition, **document}]

        def delete_many(self, condition):
            documents = self._documents('write')
            kept = [d for d in documents if not _matches(d, condition)]
            gone, documents[:] = len(documents) - len(kept), kept
            return types.SimpleNamespace(deleted_count=gone)

        delete_one = delete_many

        def drop(self):
            self.client.check('write', self.database, self.name)
            self.client.server.data.get(self.database, {}).pop(self.name, None)

        def list_indexes(self):
            return self.client.server.answers[('indexes', self.name)]

    class Database:
        def __init__(self, client, name):
            self.client, self.name = client, name

        def __getitem__(self, name):
            return Collection(self.client, self.name, name)

        def get_collection(self, name, **_options):
            return self[name]

        def drop_collection(self, name):
            self[name].drop()

        def create_collection(self, name, **options):
            self.client.server.log.append(('create', self.name, name, options))

        def list_collections(self):
            return self.client.server.answers.get(('collections', self.name), [])

        def command(self, command, value=1, **options):
            name = command if isinstance(command, str) else next(iter(command))
            server = self.client.server
            if name not in ('hello', 'ping'):
                self.client.check(name, self.name, None)
            server.log.append((self.name, name, value if isinstance(command, str) else command, options))
            answer = server.commands.get(name, {'ok': 1})
            answer = answer(command, self.client) if callable(answer) else answer
            if isinstance(answer, Exception):
                raise answer
            return answer

    class Session:
        def __init__(self):
            self.held, self.steps = [], []

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def start_transaction(self):
            self.steps.append('start')

        def abort_transaction(self):
            self.held.clear()
            self.steps.append('abort')

    class MongoClient:
        def __init__(self, host='localhost', port=27017, **options):
            self.host, self.port, self.options, self.closed = host, port, options, False
            self.server = servers.get(host if isinstance(host, str) else host[0])
            self.sessions = []
            opened.append(self)

        def check(self, action, database, collection):
            if self.server is None or not self.server.up:
                raise ServerSelectionTimeoutError(f'{self.host}:{self.port}: refused (configured timeouts: 4000ms), Timeout: 4s')
            if not self.server.users:
                return
            user = self.options.get('username')
            if user is None:
                refuse(f'Command {action} requires authentication', 13)
            password, may = self.server.users.get((self.options['authSource'], user), (None, None))
            if password != self.options['password']:
                refuse('Authentication failed.', 18)
            if not may(action, database, collection):
                refuse(f'not authorized on {database} to execute command {{ {action}: "{collection}", lsid: 1 }}', 13)

        @property
        def admin(self):
            return self['admin']

        def __getitem__(self, name):
            if self.server is None or not self.server.up:
                self.check('read', name, None)
            return Database(self, name)

        def drop_database(self, name):
            self.check('write', name, None)
            self.server.data.pop(name, None)

        def start_session(self):
            self.sessions.append(Session())
            return self.sessions[-1]

        def close(self):
            self.closed = True

    opened = []
    json_util.CANONICAL_JSON_OPTIONS = object()
    json_util.loads = lambda text: mg.plain(json.loads(text))
    json_util.dumps = lambda value, json_options=None: json.dumps(mg.ejson(value))
    bson.json_util, bson.encode = json_util, lambda d: json.dumps(mg.ejson(d)).encode() + b'\n'
    for kind in (PyMongoError, OperationFailure, ConfigurationError, ServerSelectionTimeoutError):
        setattr(errors, kind.__name__, kind)
    pymongo.MongoClient, pymongo.errors = MongoClient, errors
    pymongo.WriteConcern = lambda **options: options
    pymongo.ReadPreference = types.SimpleNamespace(SECONDARY_PREFERRED='near')
    for name, module in zip(names, (bson, json_util, pymongo, errors)):
        monkeypatch.setitem(sys.modules, name, module)
    return types.SimpleNamespace(servers=servers, opened=opened, errors=errors, refuse=refuse)


def _program(name):
    spec = importlib.util.spec_from_file_location(f'{name}_under_test', _REPO / 'lib' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def probe(fake):
    return _program('mongodb_probe')


@pytest.fixture()
def app(fake, tmp_path, monkeypatch):
    module = _program('mongodb_app')
    monkeypatch.setattr(module, 'STATUS_DIR', tmp_path / 'apps')
    return module


@pytest.fixture()
def setup_tool(fake):
    return _program('mongodb_setup')


# ---------------------------------------------------------------------------
# lib/mongodb.py: what a state writes
# ---------------------------------------------------------------------------


class TestFiles:
    def test_yaml(self):
        assert mg.yaml_text({'net': {'port': 27017, 'tls': {'mode': 'requireTLS'}}, 'a': True, 'b': 0.25}) == (
            'net:\n  port: 27017\n  tls:\n    mode: requireTLS\na: true\nb: 0.25\n')

    def test_merged_changes_neither(self):
        base, more = {'net': {'port': 1, 'bindIp': 'a'}, 'x': 1}, {'net': {'port': 2}, 'x': {'y': 3}}
        assert mg.merged(base, more) == {'net': {'port': 2, 'bindIp': 'a'}, 'x': {'y': 3}}
        assert base == {'net': {'port': 1, 'bindIp': 'a'}, 'x': 1}

    def test_the_options_of_a_server(self):
        options = mg.mongod_options('db1', port=27100, cache=0.5, more=mg.replica_options('set-a'))
        assert options['net'] == {'port': 27100, 'bindIp': 'localhost,db1'}
        assert options['security'] == {'keyFile': mg.KEY_FILE} and options['replication'] == {'replSetName': 'set-a'}
        yaml = pytest.importorskip('yaml')
        assert yaml.safe_load(mg.yaml_text(options)) == options

    def test_the_address(self):
        assert mg.mongo_uri('hub') == 'mongodb://hub/'
        assert mg.mongo_uri('hub', 'a@b', 'p/w:1', 'shop', directConnection=True, authSource='admin') == (
            'mongodb://a%40b:p%2Fw%3A1@hub/shop?directConnection=true&authSource=admin')
        assert mg.mongo_uri('a,b', replicaSet='s', authSource='$external').endswith('?replicaSet=s&authSource=$external')

    def test_the_file_of_an_application(self):
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(mg.app_config({'uri': 'mongodb://a:b%40c@h/', 'every': 2}))
        assert dict(parser['app']) == {'uri': 'mongodb://a:b%40c@h/', 'every': '2'}


VALUES = [
    (None, None), (True, True), ('a', 'a'), (5, {'$numberInt': '5'}), (-2 ** 31, {'$numberInt': '-2147483648'}),
    (2 ** 31, {'$numberLong': '2147483648'}), (1.5, {'$numberDouble': '1.5'}), (Decimal('1.50'), {'$numberDecimal': '1.50'}),
    (datetime(2026, 5, 1, 12), {'$date': {'$numberLong': '1777636800000'}}),
    (datetime(1969, 12, 31, 23, 59, 59), {'$date': {'$numberLong': '-1000'}}),
    (mg.Timestamp(7, 2), {'$timestamp': {'t': 7, 'i': 2}}),
    ({'a': [1, {'b': 'c'}]}, {'a': [{'$numberInt': '1'}, {'b': 'c'}]}),
]


class TestDocuments:
    @pytest.mark.parametrize('value, extended', VALUES)
    def test_extended_json_and_back(self, value, extended):
        assert mg.ejson(value) == extended
        back = mg.plain(json.loads(json.dumps(extended)))
        assert back == value and type(back) is type(value)

    def test_a_date_with_a_zone_and_the_relaxed_form(self):
        moment = datetime(2026, 5, 1, 14, tzinfo=timezone(timedelta(hours=2)))
        assert mg.ejson(moment) == mg.ejson(datetime(2026, 5, 1, 12))
        assert mg.plain({'$date': '2026-05-01T12:00:00Z'}) == datetime(2026, 5, 1, 12)
        assert mg.plain({'$oid': 'ab12'}) == 'ab12'

    def test_what_has_no_form(self):
        for function in (mg.ejson, mg.js):
            with pytest.raises(TypeError):
                function({1, 2})

    def test_as_one_types_it(self):
        assert mg.js({'ref': 'a"b', '$gte': Decimal('1.50'), 'a.b': [1, True, None]}) == (
            '{ ref: "a\\"b", $gte: Decimal128("1.50"), "a.b": [1, true, null] }')
        assert mg.js(datetime(2026, 5, 1)) == 'ISODate("2026-05-01T00:00:00Z")'
        assert mg.js(mg.Timestamp(7, 2)) == 'Timestamp(7, 2)' and mg.js({}) == '{}' and mg.js([]) == '[]'
        assert mg.js({'a': {'b': 1}, 'c': [2]}, width=12) == '{\n  a: { b: 1 },\n  c: [2]\n}'

    @pytest.mark.parametrize('a, b, same', [
        ({'$numberDecimal': '12.50'}, {'$numberDecimal': '12.5'}, True), ({'$numberDecimal': '1E+2'}, {'$numberDecimal': '100'}, True),
        ({'$numberInt': '5'}, {'$numberLong': '5'}, True), ({'$numberInt': '5'}, {'$numberDouble': '5.0'}, False),
        ({'$numberDecimal': '5'}, {'$numberInt': '5'}, False), ({'$numberDecimal': 'NaN'}, {'$numberDecimal': 'NaN'}, True),
        ([{'a': {'$numberInt': '5'}}], [{'a': {'$numberLong': '5'}}], True), ('5', {'$numberInt': '5'}, False)])
    def test_one_way_to_write_a_number(self, probe, a, b, same):
        assert (mg.normal(a) == mg.normal(b)) is same
        assert probe.normal(a) == mg.normal(a) and probe.normal(b) == mg.normal(b)      # the two copies of the function

    def test_the_digests_of_both_sides(self, probe):
        documents = [{'ref': 'a', 'price': Decimal('1.50'), 'day': datetime(2026, 5, 1)}, {'ref': 'b', 'price': Decimal('2')}]
        assert mg.documents_digest(documents) == probe.digest(documents[::-1])
        assert probe.field_digests(documents, 'ref', ['price', 'day', 'no']) == {
            name: mg.field_digest(documents, 'ref', name) for name in ('price', 'day', 'no')}
        assert mg.documents_digest(documents) != mg.documents_digest(documents[:1])
        assert mg.field_digest(documents, 'ref', 'no') == mg.digest([])

    def test_one_document_a_line(self):
        lines = mg.jsonl([{'a': 1}, {'a': 'x\ny'}]).splitlines()
        assert [mg.plain(json.loads(line)) for line in lines] == [{'a': 1}, {'a': 'x\ny'}]


class TestOplog:
    def test_the_entries(self):
        moment = mg.Timestamp(1000, 3)
        assert str(moment) == '1000:3' and moment < mg.Timestamp(1000, 4) < mg.Timestamp(1001, 1)
        entry = mg.inserted(moment, 'shop.items', {'_id': 4, 'a': 1})
        assert (entry['op'], entry['o2'], entry['ts'], entry['v']) == ('i', {'_id': 4}, moment, 2)
        assert entry['wall'] == datetime.fromtimestamp(1000, timezone.utc)
        assert mg.updated(moment, 'shop.items', 4, {'a': 2})['o'] == {'$v': 2, 'diff': {'u': {'a': 2}}}
        assert mg.deleted(moment, 'shop.items', 4)['o'] == {'_id': 4}
        drop = mg.dropped(moment, 'shop', 'items')
        assert (drop['op'], drop['ns'], drop['o']) == ('c', 'shop.$cmd', {'drop': 'items'}) and 'o2' not in drop

    def test_the_indexes_of_a_dump(self):
        described = json.loads(mg.collection_metadata('items', [{'a': 1, 'b': -1}]))
        assert [i['name'] for i in described['indexes']] == ['_id_', 'a_1_b_-1'] and described['collectionName'] == 'items'


class TestSetup:
    def test_the_steps(self):
        setup = mg.Setup('mongodb://localhost:27017/')
        (setup.initiate('s', 'a:27017', {'host': 'b:27017', 'priority': 0}).first_account('root', 'pw')
         .account('shop', 'app', 'pw2', ['readWrite', ('read', 'other')]).insert('shop', 'items', [{'day': datetime(2026, 5, 1)}])
         .index('shop', 'items', {'a': 1, 'b': -1}, unique=True).generate('shop', 'many', 10, {'n': '$i'})
         .wait_member('b:27017').write_bson('/x/y.bson', []))
        document = mg.plain(json.loads(setup.text()))
        steps = document['steps']
        assert document['uri'] == 'mongodb://localhost:27017/'
        assert [s['do'] for s in steps] == ['initiate', 'first_account', 'command', 'insert', 'command', 'command',
                                            'wait_member', 'bson']
        assert steps[0]['config'] == {'_id': 's', 'members': [{'_id': 0, 'host': 'a:27017'},
                                                              {'_id': 1, 'host': 'b:27017', 'priority': 0}]}
        assert steps[2]['command']['roles'] == [{'role': 'readWrite', 'db': 'shop'}, {'role': 'read', 'db': 'other'}]
        assert steps[3]['documents'] == [{'day': datetime(2026, 5, 1)}]
        assert steps[4]['command']['indexes'] == [{'key': {'a': 1, 'b': -1}, 'name': 'a_1_b_-1', 'unique': True}]
        assert steps[5]['command']['pipeline'][0] == {'$documents': [{'i': {'$range': [0, 10]}}]}

    def test_the_file_is_removed_whatever_happens(self, tmp_path):
        """It holds passwords.  The status is the one of the tool."""
        path = tmp_path / 'steps.json'
        for status in (0, 1):
            path.write_text('{}')
            command = mg.setup_cmd(str(path)).replace(f'python3 {mg.SETUP_PATH}', f'sh -c "exit {status}"')
            assert subprocess.run(['sh', '-c', command], timeout=20).returncode == status and not path.exists()


# ---------------------------------------------------------------------------
# lib/mongodb.py: the commands and their readers
# ---------------------------------------------------------------------------


class TestReaders:
    def test_the_command_of_the_tool(self):
        asked = {'server': {'host': "a'b"}}
        words = shlex.split(mg.probe_cmd(asked))
        assert words[:2] == ['python3', mg.PROBE_PATH] and json.loads(base64.b64decode(words[2])) == asked
        assert mg.probe_cmd({'tls': {}, 'server': {}}) == mg.probe_cmd({'server': {}, 'tls': {}})
        for wrong in ({}, {'nothing': {}}):
            with pytest.raises(ValueError):
                mg.probe_cmd(wrong)

    def test_the_parts_of_both_sides(self, probe):
        assert set(mg.PROBE_PARTS) == set(probe.PARTS)

    @pytest.mark.parametrize('out', [None, '', 'Traceback', '[1]', 'null', '{"a": '])
    def test_not_a_document(self, out):
        assert mg.parse_probe(out) == {}

    @pytest.mark.parametrize('out, expected', [
        ('enabled\nactive\nmongodb\nmongodb\n', (True, True, ['mongodb'])), ('disabled\ninactive\n', (False, False, [])),
        ('enabled\nfailed\nroot\nmongodb\n', (True, False, ['mongodb', 'root'])), ('', (False, False, [])),
        (None, (False, False, []))])
    def test_the_service(self, out, expected):
        assert mg.parse_service(out) == expected

    def test_the_applications(self):
        def status(name, at):
            return json.dumps({'name': name, 'at': at, 'ok': True})
        out = '\n'.join(['1000', status('new', 999.5), status('old', 984), 'cat: x', '[3]', '{"name": "b", "at": "x"}'])
        assert set(mg.parse_apps(out)) == {'new'} and set(mg.parse_apps(out, fresh=20)) == {'new', 'old'}
        for nothing in (None, '', 'cat: /run: no such file', status('new', 1)):
            assert mg.parse_apps(nothing) == {}

    def test_the_plans(self):
        assert mg.uses_index({'stages': ['LIMIT', 'FETCH', 'IXSCAN']})
        for stages in ([], ['COLLSCAN'], ['SORT', 'FETCH', 'IXSCAN'], ['IXSCAN', 'COLLSCAN'], ['EOF']):
            assert not mg.uses_index({'stages': stages})
        assert not mg.uses_index(None) and not mg.uses_index({'errors': {}})
        assert mg.exact_documents({'returned': 5, 'docs': 5})
        for facts in ({'returned': 0, 'docs': 0}, {'returned': 5, 'docs': 9}, {}, None):
            assert not mg.exact_documents(facts)

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_real_outputs(self, name):
        outputs = json.loads((MOCK / f'pair-{name}.json').read_text())['outputs']
        facts = {}
        for machine in ('probe', 'desk'):
            [(out, code)] = outputs[f'{machine} 1'].values()
            assert code == 0
            facts.update(mg.parse_probe(out))
        assert set(facts) == set(mg.PROBE_PARTS)
        [(out, _code)] = outputs['ops1 1'].values()
        assert {s['ok'] for s in mg.parse_apps(out).values()} == {name == 'final'}


# ---------------------------------------------------------------------------
# lib/mongodb_probe.py
# ---------------------------------------------------------------------------


class TestProbeTools:
    def test_the_outcomes(self, fake, probe):
        server = fake.servers['h'] = FakeServer()
        server.users = {('admin', 'ana'): ('pw', lambda action, database, _c: database == 'shop')}

        def signed(password, database):
            def action():
                with probe.server('h', ['ana', password]) as client:
                    client[database]['x'].find_one()
            return probe.outcome(action)
        assert signed('pw', 'shop') == 'ok' and signed('pw', 'other') == 'refused' and signed('no', 'shop') == 'sign-in'
        assert probe.open_to_all('h') == 'refused'
        assert probe.open_to_all('gone') == 'failed: gone:27017: refused'
        server.users = {}
        assert probe.open_to_all('h') == 'ok'
        assert all(client.closed for client in fake.opened)
        assert all(client.options['directConnection'] for client in fake.opened)

        def broken():
            raise ConnectionResetError('cut')
        assert probe.outcome(broken) == 'failed: cut'

    def test_one_part_never_hides_the_others(self, probe):
        def broken():
            raise RuntimeError('x')
        assert probe.together({'a': lambda: 1, 'b': broken, 'c': lambda: 3}) == {
            'a': 1, 'b': {'errors': {'part': 'RuntimeError: x'}}, 'c': 3}

    def test_the_steps_that_fail(self, probe):
        facts = probe.Facts()
        assert facts.step('good', lambda: 4) == 4
        assert facts.step('bad', lambda: {}['x']) is None
        assert facts == {'good': 4, 'errors': {'bad': "KeyError: 'x'"}}

    def test_the_plan(self, fake, probe):
        server = fake.servers['h'] = FakeServer()
        server.commands['explain'] = {
            'queryPlanner': {'winningPlan': {'isCached': False, 'queryPlan': {'stage': 'LIMIT', 'inputStage': {
                'stage': 'FETCH', 'inputStage': {'stage': 'IXSCAN', 'indexName': 'a_1', 'isPartial': True, 'isMultiKey': False}}}}},
            'executionStats': {'nReturned': 20, 'totalKeysExamined': 21, 'totalDocsExamined': 20}}
        with probe.server('h') as client:
            facts = probe.plan_facts(client['shop'], 'items', {'filter': {'a': 1}, 'limit': 20, 'other': 3})
        assert facts == {'stages': ['LIMIT', 'FETCH', 'IXSCAN'], 'indexes': ['a_1'], 'partial': True, 'multikey': False,
                         'returned': 20, 'keys': 21, 'docs': 20}
        assert server.log[-1][2] == {'explain': {'find': 'items', 'filter': {'a': 1}, 'limit': 20}, 'verbosity': 'executionStats'}
        several = {'stage': 'SHARD_MERGE', 'shards': [{'winningPlan': {'stage': 'COLLSCAN'}}, {'winningPlan': {'stage': 'EOF'}}]}
        assert [s['stage'] for s in probe.walk(several)] == ['SHARD_MERGE', 'COLLSCAN', 'EOF']

    def test_the_indexes(self, fake, probe):
        server = fake.servers['h'] = FakeServer()
        server.answers['indexes', 'items'] = [
            {'v': 2, 'key': {'mail': 1}, 'name': 'm', 'collation': {'locale': 'en', 'strength': 2, 'caseLevel': False}},
            {'v': 2, 'key': {'seen': 1}, 'name': 's', 'expireAfterSeconds': 60, 'partialFilterExpression': {'n': 5}}]
        with probe.server('h') as client:
            assert probe.index_facts(client['shop']['items']) == [
                {'key': [['mail', 1]], 'name': 'm', 'strength': 2, 'locale': 'en'},
                {'key': [['seen', 1]], 'name': 's', 'strength': None, 'locale': None, 'expireAfterSeconds': 60,
                 'partialFilterExpression': {'n': {'$numberInt': '5'}}}]

    def test_the_command_line(self, probe, capsys):
        def run(asked):
            return probe.main(['probe', base64.b64encode(json.dumps(asked).encode()).decode()])
        assert run({'nothing': {}}) == 2 and probe.main(['probe']) == 2
        capsys.readouterr()
        assert run({'tls': {}, 'recovery': {}}) == 0            # settings missing: the parts say so, and it still prints
        printed = json.loads(capsys.readouterr().out)
        assert printed == {'tls': {'errors': {'part': "KeyError: 'directory'"}}, 'recovery': {'errors': {'part': "KeyError: 'host'"}}}


SERVER = {'host': 'db1', 'port': 27100, 'database': 'shop', 'collection': 'items', 'other': 'secrets', 'admin': ['root', 'pw'],
          'app': ['app', 'pw'], 'reader': ['reader', 'pw']}


class TestProbeParts:
    @staticmethod
    def _db1(fake, app=None, reader=None):
        server = fake.servers['db1'] = FakeServer()
        server.users = {
            ('admin', 'root'): ('pw', lambda *_a: True),
            ('shop', 'app'): ('pw', app or (lambda action, database, _c: database == 'shop' and action in ('read', 'write'))),
            ('shop', 'reader'): ('pw', reader or (lambda action, _d, collection: action == 'read' and collection == 'items'))}
        server.commands['getCmdLineOpts'] = {'parsed': {'net': {'port': 27100}, 'security': {'authorization': 'enabled'}}}
        return server

    def test_a_server_and_its_accounts(self, fake, probe):
        server = self._db1(fake)
        facts = probe.part_server(SERVER)
        assert {k: v for k, v in facts.items() if k != 'options'} == {
            'answers': True, 'open': 'refused', 'admin': 'ok', 'admin_accounts': 'ok', 'app_writes': 'ok',
            'app_elsewhere': 'refused', 'app_accounts': 'refused', 'reader_reads': 1, 'reader_writes': 'refused',
            'reader_other': 'refused'}
        assert facts['options'] == {'cache': None, 'profiling': None, 'net': {'port': 27100},
                                    'security': {'authorization': 'enabled'}}
        assert server.data == {'shop': {'items': []}}           # nothing left

    def test_accounts_that_may_do_too_much(self, fake, probe):
        server = self._db1(fake, app=lambda *_a: True, reader=lambda *_a: True)
        facts = probe.part_server(SERVER)
        assert {k: facts[k] for k in ('app_elsewhere', 'app_accounts', 'reader_writes', 'reader_other')} == dict.fromkeys(
            ('app_elsewhere', 'app_accounts', 'reader_writes', 'reader_other'), 'ok')
        assert not any(server.data[database].get(collection) for database in server.data for collection in server.data[database])
        assert [entry[1] for entry in server.log if entry[1] in ('createUser', 'dropUser')] == ['createUser', 'dropUser']

    def test_no_server(self, probe):
        assert probe.part_server(SERVER) == {'errors': {'answers': 'ServerSelectionTimeoutError: db1:27100: refused'}}

    def test_the_documents_tried_are_given_up(self, fake, probe):
        server = fake.servers['hub'] = FakeServer()
        server.data = {'shop': {'products': [{'ref': 'a', 'price': Decimal('1.5')}]}}
        server.refuse_documents = lambda d: 121 if 'price' not in d else 11000 if d['ref'] == 'a' else None
        facts = probe.part_documents({
            'host': 'hub', 'account': ['g', 'p'], 'database': 'shop', 'target': 'products',
            'collections': {'products': {'key': 'ref', 'fields': ['price', 'tags']}},
            'trials': {'good': {'ref': 'b', 'price': {'$numberDecimal': '2'}}, 'twice': {'ref': 'a', 'price': 1}, 'bare': {'ref': 'c'}}})
        assert facts['trials'] == {'good': 'ok', 'twice': 11000, 'bare': 121}
        assert facts['products'] == {'count': 1, 'names': ['price', 'ref'], 'fields': {
            'price': mg.digest([mg.ejson(['a', Decimal('1.5')])]), 'tags': mg.digest([])}}
        assert len(server.data['shop']['products']) == 1
        assert [s.steps for client in fake.opened for s in client.sessions] == [['start', 'abort']] * 3

    def test_the_views_run_on_other_data(self, fake, probe, tmp_path):
        server = fake.servers['hub'] = FakeServer()
        server.answers['collections', 'shop'] = [
            {'name': 'orders', 'type': 'collection', 'options': {}}, {'name': 'copied', 'type': 'collection', 'options': {}},
            {'name': 'best', 'type': 'view', 'options': {'viewOn': 'middle', 'pipeline': [{'$limit': 1}]}},
            {'name': 'middle', 'type': 'view', 'options': {'viewOn': 'orders', 'pipeline': []}},
            {'name': 'system.views', 'type': 'collection', 'options': {}}]
        hidden = tmp_path / 'hidden.json'
        hidden.write_text(json.dumps({'orders': [{'_id': {'$numberInt': '1'}}]}))
        facts = probe.part_aggregation({'host': 'hub', 'account': ['g', 'p'], 'database': 'shop', 'hidden': str(hidden),
                                        'views': ['best', 'copied', 'absent']})
        assert facts['kinds'] == {'best': 'view', 'copied': 'collection', 'absent': None}
        assert 'best' in facts and 'copied' not in facts and 'absent' not in facts
        created = {entry[2]: (entry[1], entry[3]) for entry in server.log if entry[0] == 'create'}
        assert set(created) == {'best', 'middle'}               # a view on a view of the student works too
        assert created['best'][1] == {'viewOn': 'middle', 'pipeline': [{'$limit': 1}]}
        assert created['best'][0].startswith('trial_views_') and set(server.data) <= {'shop'}

    def test_a_recovered_collection(self, fake, probe):
        server = fake.servers['vault'] = FakeServer()
        documents = [{'_id': i, 'n': i} for i in range(4)]
        server.data = {'club': {'members': documents}}
        server.answers['indexes', 'members'] = [{'key': {'_id': 1}, 'name': '_id_'}]
        facts = probe.part_recovery({'host': 'vault', 'account': ['g', 'p'], 'database': 'club',
                                     'collections': ['members', 'visits'], 'steady': [1, 2]})
        assert facts['members'] == {'count': 4, 'digest': mg.documents_digest(documents), 'indexes': [[['_id', 1]]],
                                    'steady': mg.documents_digest(documents[1:3])}
        assert facts['visits'] == {'count': 0, 'digest': mg.digest([]), 'steady': mg.digest([]), 'indexes': []}

    def test_a_replica_set(self, fake, probe):
        def may(action, database, _collection):
            return database in ('admin', 'shop')
        for host in ('rs1', 'rs2'):
            server = fake.servers[host] = FakeServer()
            server.users = {('admin', 'root'): ('pw', may), ('shop', 'app'): ('pw', may)}
            server.commands = {
                'getCmdLineOpts': {'parsed': {'security': {'keyFile': '/k'}}},
                'replSetGetConfig': {'config': {'_id': 's', 'members': [
                    {'host': 'rs1:27017', 'priority': 2, 'votes': 1, 'hidden': False, 'secondaryDelaySecs': 0},
                    {'host': 'rs3:27017', 'priority': 0, 'votes': 0, 'hidden': True, 'secondaryDelaySecs': 60}]}},
                'replSetGetStatus': {'members': [{'name': 'rs1:27017', 'stateStr': 'PRIMARY'}]}}
        fake.servers['rs2'].data = fake.servers['rs1'].data     # it follows
        settings = {'hosts': ['rs1', 'rs2', 'rs3'], 'account': ['root', 'pw'], 'app': ['shop', 'app', 'pw'], 'name': 's'}
        facts = probe.part_replica(settings)
        one = facts['machines']['rs1']
        assert (one['open'], one['signed'], one['options']) == ('refused', 'ok', {'keyFile': '/k'})
        assert one['set'] == {'name': 's', 'members': {
            'rs1:27017': {'state': 'PRIMARY', 'priority': 2, 'votes': 1, 'hidden': False, 'delay': 0},
            'rs3:27017': {'state': None, 'priority': 0, 'votes': 0, 'hidden': True, 'delay': 60}}}
        assert facts['machines']['rs3']['open'].startswith('failed') and 'set' not in facts['machines']['rs3']
        assert 'seen' not in facts and 'seen' in facts['errors']        # one of the three does not answer
        assert facts['machines']['rs2']['signed'] == 'ok'
        facts = probe.part_replica({**settings, 'hosts': ['rs1', 'rs2']})
        assert facts['seen'] == {'rs1': 1, 'rs2': 1} and fake.servers['rs1'].data == {'shop': {'trials': []}}

    def test_a_query_sent_to_the_shards(self, fake, probe):
        server = fake.servers['router'] = FakeServer()
        server.commands['listShards'] = {'shards': [{'_id': 'config', 'host': 'config/shard1:27017'},
                                                    {'_id': 'far', 'host': 'far/shard2:27017'}]}
        server.data['config'] = {
            'collections': [{'_id': 'net.readings', 'key': {'region': 1, 'device': 1}}],
            'shards': [{'_id': 'config', 'tags': ['alps']}, {'_id': 'far'}],
            'tags': [{'ns': 'net.readings', 'tag': 'alps', 'min': {'region': 'alps'}, 'max': {'region': 'alps'}},
                     {'ns': 'net.other', 'tag': 'x', 'min': {}, 'max': {}}]}
        server.commands['explain'] = {
            'queryPlanner': {'winningPlan': {'stage': 'SHARD_MERGE', 'shards': [{'shardName': 'far'}, {'shardName': 'config'}]}},
            'executionStats': {'nReturned': 5, 'executionStages': {'shards': [{'shardName': 'far', 'nReturned': 5},
                                                                            {'shardName': 'config', 'nReturned': 0}]}}}
        facts = probe.part_sharding({'host': 'router', 'account': ['g', 'p'], 'database': 'net', 'collection': 'readings',
                                     'queries': {'device': {'region': 'alps'}}})
        assert facts['key'] == [['region', 1], ['device', 1]]
        assert facts['zones'] == [{'zone': 'alps', 'min': {'region': 'alps'}, 'max': {'region': 'alps'}, 'shards': ['config/shard1:27017']}]
        assert facts['sent'] == {'device': {'stage': 'SHARD_MERGE', 'returned': 5, 'holders': ['far/shard2:27017'],
                                            'shards': ['config/shard1:27017', 'far/shard2:27017']}}

    def test_a_server_that_speaks_tls(self, fake, probe):
        server = fake.servers['tls1'] = FakeServer()
        server.users = {('admin', 'g'): ('p', lambda *_a: True)}
        settings = {'host': 'tls1', 'account': ['g', 'p'], 'directory': '/etc/pki', 'database': 'safe', 'collection': 'items'}
        facts = probe.part_tls(settings)
        assert (facts['password'], facts['open'], facts['clear']) == ('ok', 'refused', 'refused')
        by_certificate = [c.options for c in fake.opened if 'authMechanism' in c.options]
        assert sorted(o['tlsCertificateKeyFile'] for o in by_certificate) == [
            '/etc/pki/client.pem', '/etc/pki/client.pem', '/etc/pki/other.pem']
        assert {(o['authMechanism'], o['authSource'], o['tls'], o['tlsCAFile']) for o in by_certificate} == {
            ('MONGODB-X509', '$external', True, '/etc/pki/ca.crt')}
        server.users = {}                                       # everything is open: what was written is removed
        assert probe.part_tls(settings)['certificate_writes'] == 'ok' and server.data == {'safe': {'items': []}}

    def test_the_tickets(self, fake, probe):
        server = fake.servers['ops1'] = FakeServer()
        server.users = {('shop', 'app'): ('pw', lambda _a, database, _c: database == 'shop'),
                        ('admin', 'op'): ('pw', lambda *_a: True)}
        settings = {'host': 'ops1', 'app': ['shop', 'app', 'pw'], 'other': 'staff', 'private': 'pay', 'operator': ['op', 'pw']}
        assert probe.ticket_access(settings) == {'writes': 'ok', 'reads_elsewhere': 'refused', 'writes_elsewhere': 'refused'}
        server.users['shop', 'app'] = ('pw', lambda *_a: True)
        assert probe.ticket_access(settings)['writes_elsewhere'] == 'ok'
        assert not any('trials' in some for some in server.data.values())
        everything = probe.part_tickets({'access': settings})   # the others have no settings: they say so
        assert everything['access']['writes'] == 'ok' and 'errors' in everything['start'] and 'errors' in everything['slow']


def _message(command, value=1):
    """A message OP_MSG as pymongo writes it, the document cut after its first field."""
    document = struct.pack('<i', 0) + b'\x10' + command.encode() + b'\0' + struct.pack('<i', value) + b'\0'
    body = struct.pack('<iii', 1, 0, 2013) + struct.pack('<I', 0) + b'\0' + document
    return struct.pack('<i', len(body) + 4) + body


class TestLink:
    """The relay between a program and the server, with a server that repeats what it receives."""

    @pytest.fixture()
    def far(self, probe, monkeypatch):
        listener, received = socket.create_server(('127.0.0.1', 0)), []

        def serve(connection):
            try:
                while data := connection.recv(65536):
                    received.append(data)
                    connection.sendall(data)
            except OSError:
                pass

        def accept():
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(connection,), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        monkeypatch.setattr(probe, 'PORT', listener.getsockname()[1])
        yield received
        listener.close()

    def test_the_command_of_a_message(self, probe):
        assert probe.Link.command(_message('insert')) == b'insert'
        assert probe.Link.command(_message('find')) == b'find'
        old = _message('insert')
        assert probe.Link.command(old[:12] + struct.pack('<i', 2004) + old[16:]) == b''

    def test_the_link_is_cut_after_the_writes(self, far, probe):
        link = probe.Link('127.0.0.1', writes=2)
        with socket.create_connection(('127.0.0.1', link.port), timeout=10) as near:
            for command in ('hello', 'update', 'find', 'insert'):
                message = _message(command)
                near.sendall(message[:7])                       # in two pieces: one message all the same
                near.sendall(message[7:])
                assert near.recv(65536) == message              # the last answer comes too
            assert link.done == 2 and link.down.wait(5)
            near.settimeout(5)
            try:
                near.sendall(_message('commitTransaction'))
                answer = near.recv(100)
            except OSError:
                answer = b''
            assert answer == b''
        assert b''.join(far).count(b'commitTransaction') == 0

    def test_a_slow_link(self, far, probe):
        link = probe.Link('127.0.0.1', delay=0.2)
        try:
            with socket.create_connection(('127.0.0.1', link.port), timeout=10) as near:
                start = time.monotonic()
                near.sendall(_message('find'))
                assert near.recv(65536) and time.monotonic() - start >= 0.2
        finally:
            link.cut()


class TestPrograms:
    @pytest.fixture()
    def programs(self, probe, tmp_path):
        (tmp_path / 'work').mkdir()
        (tmp_path / 'shop.py').write_text('GIVEN = True\n')
        (tmp_path / 'work' / 'shop.py').write_text('GIVEN = False\n')     # changed by the student
        (tmp_path / 'work' / 'shop.ini').write_text('[mongodb]\nuri = theirs\n')
        (tmp_path / 'work' / 'ends.py').write_text(
            'import sys, shop\nprint("first")\nprint("given", shop.GIVEN)\nsys.exit(int(sys.argv[1]))\n')
        (tmp_path / 'work' / 'waits.py').write_text('import time\nprint("here", flush=True)\ntime.sleep(60)\n')
        programs = probe.Programs({'directory': str(tmp_path / 'work'), 'module': str(tmp_path / 'shop.py'), 'host': 'hub',
                                   'account': ['trial', 'p/w'], 'database': 'trial_programs'})
        yield programs
        programs.close()
        assert not programs.directory.exists() and all(p.poll() is not None for p in programs.running)

    def test_a_program_runs_with_our_address_and_our_module(self, programs):
        assert programs.run('ends.py', 0) == {'status': 0, 'said': 'given True'}
        place = programs.place(types.SimpleNamespace(port=4000))
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(place / 'shop.ini')
        assert dict(parser['mongodb']) == {'database': 'trial_programs', 'uri': (
            'mongodb://trial:p%2Fw@127.0.0.1:4000/trial_programs?directConnection=true&authSource=admin')}
        assert programs.place() != place and '@hub/' in (programs.place() / 'shop.ini').read_text()

    def test_many_copies(self, programs):
        assert programs.crowd(None, 'ends.py', (0,), (1,), (1,), (3,)) == {'done': 1, 'refused': 2, 'failed': 1}
        assert programs.run('absent.py')['status'] == 2

    def test_a_program_that_does_not_end(self, programs):
        process = programs.start(programs.place(), 'waits.py')
        assert programs.status(process, patience=1) is None and process.poll() is not None
        assert programs.said(process) == 'here'


class StandIns:
    """In the place of the class ``Programs``: the programs of the students are functions that work on the server in memory."""

    def __init__(self, server, tmp_path, functions):
        self.server, self.tmp_path, self.functions, self.count, self.closed = server, tmp_path, functions, 0, False

    def __call__(self, _settings):
        return self

    def place(self, link=None):
        self.count += 1
        place = self.tmp_path / f'place{self.count}'
        place.mkdir()
        return place

    def run(self, program, *arguments, link=None):
        return {'status': self.functions[program](self.server, *arguments), 'said': program}

    def crowd(self, link, program, *all_arguments):
        assert link.delay > 0
        statuses = [self.run(program, *arguments)['status'] for arguments in all_arguments]
        return {'done': statuses.count(0), 'refused': statuses.count(1), 'failed': len(statuses) - statuses.count(0) - statuses.count(1)}

    def start(self, place, program, *arguments):
        stop = threading.Event()
        thread = threading.Thread(target=self.functions[program], args=(self.server, place, stop, *arguments), daemon=True)
        thread.start()
        return types.SimpleNamespace(stop=stop, thread=thread, poll=lambda: None if thread.is_alive() else 1)

    def kill(self, process):
        process.stop.set()
        process.thread.join(10)

    def said(self, _process):
        return 'its last line'

    def close(self):
        self.closed = True


class TestScenarios:
    """What the grader does around the programs of part 5 and of the bonus."""
    SETTINGS = {'host': 'hub', 'account': ['trial', 'pw'], 'database': 'trial', 'directory': '/x', 'module': '/x/shop.py', 'most': 300}

    @pytest.fixture()
    def play(self, fake, probe, monkeypatch, tmp_path):
        server = fake.servers['hub'] = FakeServer()
        # the grader waits for a program that does not do its work: its clock is ten times faster here
        monkeypatch.setattr(probe, 'time', types.SimpleNamespace(sleep=lambda s: time.sleep(s / 10),
                                                                 monotonic=lambda: 10 * time.monotonic()))

        def play(part, **functions):
            stand_ins = StandIns(server, tmp_path, {f'{name}.py': f for name, f in functions.items()})
            monkeypatch.setattr(probe, 'Programs', stand_ins)
            facts = getattr(probe, f'part_{part}')(self.SETTINGS)
            assert stand_ins.closed and server.data == {}       # nothing left on the server
            return facts
        return play

    # -- part 5

    @staticmethod
    def _reserve(server, event, customer, seats):
        [found] = [e for e in server.documents('trial', 'events') if e['_id'] == event]
        if found['left'] < seats:
            return 1
        found['left'] -= seats
        found['bookings'].append({'customer': customer, 'seats': seats})
        return 0

    @staticmethod
    def _transfer(server, source, target, amount, safe=True):
        accounts = {a['_id']: a for a in server.documents('trial', 'accounts')}
        if target not in accounts or accounts[source]['points'] < amount:
            return 1
        if safe and amount > 300:
            return 1                                            # the rule of the collection refuses the movement
        accounts[source]['points'] -= amount
        accounts[target]['points'] += amount
        if amount > 300:
            return 1
        server.documents('trial', 'movements').append({'from': source, 'to': target, 'amount': amount})
        return 0

    def _transfers(self, safe):
        def transfer(server, *arguments):
            if isinstance(arguments[0], Path):                  # the copy that is killed: it did nothing yet
                arguments[1].wait(0.05)
                return None
            return self._transfer(server, *arguments, safe=safe)
        return transfer

    def test_programs_that_do_what_is_asked(self, play):
        facts = play('programs', reserve=self._reserve, transfer=self._transfers(True))
        booking, moving = facts['reserve'], facts['transfer']
        assert booking['one'] == {'status': 0, 'said': 'reserve.py', 'left': 7, 'seats': 3, 'bookings': 1, 'customers': ['ana']}
        assert (booking['full']['status'], booking['full']['left'], booking['full']['bookings']) == (1, 2, 0)
        assert {k: booking['race'][k] for k in ('done', 'refused', 'failed', 'left', 'seats', 'bookings')} == {
            'done': 5, 'refused': 7, 'failed': 0, 'left': 1, 'seats': 10, 'bookings': 5}
        assert (moving['done']['points'], moving['done']['movements'], moving['done']['to']) == ([60, 140], 1, ['done-b'])
        for name in ('poor', 'unknown', 'refused', 'killed'):
            assert moving[name]['points'] == ([1500, 1500] if name == 'refused' else [100, 100]) and moving[name]['movements'] == 0
        assert (moving['race']['done'], moving['race']['points'], moving['race']['moved']) == (6, [40, 160], 60)
        assert moving['killed']['writes'] == 0 and moving['killed']['said'] == 'its last line'

    def test_a_transfer_without_transaction(self, play):
        facts = play('programs', reserve=lambda *_a: 2, transfer=self._transfers(False))
        assert facts['transfer']['refused'] == {'status': 1, 'said': 'transfer.py', 'points': [1199, 1801], 'movements': 0,
                                                'moved': 0, 'to': []}
        assert facts['reserve']['race']['failed'] == 12 and facts['reserve']['one']['bookings'] == 0

    # -- the bonus

    @staticmethod
    def _follower(kind):
        """A program that follows ``orders``; its place is a number of orders."""
        def follow(server, place, stop, name):
            token = place / name
            position = int(token.read_text()) if token.exists() else len(server.documents('trial', 'orders'))
            while not stop.is_set() and kind != 'ends':
                orders, journal = (server.documents('trial', c) for c in ('orders', 'journal'))
                if position >= len(orders):
                    time.sleep(0.001)
                    continue
                order = dict(orders[position])
                if kind == 'crashes' and any(j['_id'] == order['_id'] for j in journal):
                    return
                if kind == 'half':
                    del order['amount']
                if kind == 'twice' and any(j['_id'] == order['_id'] for j in journal):
                    order['_id'] = f"again-{order['_id']}"
                journal[:] = [j for j in journal if j['_id'] != order['_id']] + [order]
                position += 1
                if kind != 'forgets':
                    token.write_text(str(position))
        return follow

    def test_a_program_that_follows(self, play):
        facts = play('streams', follow=self._follower('good'))
        assert facts == {'scenario': {'follows': True}, 'live': {'seen': True, 'running': True},
                         'stopped': {'lost': 0, 'more': 0, 'wrong': 0}, 'killed': {'lost': 0, 'more': 0, 'wrong': 0},
                         'again': {'lost': 0, 'more': 0, 'wrong': 0, 'running': True, 'said': 'its last line'}}

    @pytest.mark.parametrize('kind', ['forgets', 'crashes', 'twice', 'half', 'ends'])
    def test_programs_with_a_fault(self, play, kind):
        facts = play('streams', follow=self._follower(kind))
        if kind == 'ends':
            assert facts == {'said': 'its last line', 'scenario': {'follows': False}}
            return
        assert facts['live'] == {'seen': True, 'running': True}
        stopped, again = facts['stopped'], facts['again']
        assert (stopped['lost'], stopped['wrong'] > 0) == (4 if kind == 'forgets' else 0, kind == 'half')
        assert again['running'] is (kind != 'crashes') and (again['more'] > 0) is (kind == 'twice')
        # the two orders sent as it starts for the last time: seen or not by a program without a place
        assert again['lost'] in {'forgets': (4, 5, 6), 'crashes': (2,)}.get(kind, (0,))

    @pytest.mark.parametrize('late', [None, 0.5])
    def test_the_time_a_document_takes_to_arrive(self, fake, probe, monkeypatch, late):
        first, second = (fake.servers.setdefault(name, FakeServer()) for name in ('ops1', 'ops2'))
        now = [0.0]

        def pause(seconds):
            now[0] += seconds
            if late is not None and now[0] >= late:
                second.data = {'shop': {'trials': list(first.documents('shop', 'trials'))}}
        monkeypatch.setattr(probe, 'time', types.SimpleNamespace(sleep=pause, monotonic=lambda: now[0]))
        facts = probe.ticket_follow({'host': 'ops1', 'member': 'ops2', 'account': ['op', 'pw'], 'database': 'shop'})
        assert facts['arrives'] is (late is not None) and first.data == {'shop': {'trials': []}}
        assert facts['open'] == 'ok' and (now[0] >= 6) is (late is None)


# ---------------------------------------------------------------------------
# lib/mongodb_app.py
# ---------------------------------------------------------------------------


class TestApplications:
    SETTINGS = {'name': 'kiosk', 'uri': 'ops1', 'database': 'shop', 'collection': 'desk', 'every': '2'}

    def test_the_settings(self, app, tmp_path):
        path = tmp_path / 'kiosk.ini'
        path.write_text(mg.app_config({'role': 'till', 'uri': 'mongodb://a:b%40@h/'}))
        assert app.read_settings(str(path)) == {'name': 'kiosk', 'role': 'till', 'uri': 'mongodb://a:b%40@h/'}

    def test_the_words_of_the_server(self, fake, app):
        """Without what changes at each attempt: the journal gets a line when the message changes."""
        def said(error):
            return app.reason(fake.errors.OperationFailure('x', 13, {'errmsg': error}))
        first, second = (said('not authorized on shop to execute command { find: "desk", filter: { _id: 1 }, lsid: { id: UUID("%s") },\n'
                              ' $db: "shop" }' % i) for i in ('ab', 'cd'))
        assert first == second == 'not authorized on shop to execute command { find: "desk", ... }'
        assert said('Authentication failed.') == 'Authentication failed.'
        assert app.reason(fake.errors.PyMongoError('ops1:27017: refused (configured timeouts: 3000ms), Topology: x')) == (
            'ops1:27017: refused')

    def _play(self, app, monkeypatch, results, settings=None):
        """The loop with these results of the action, one a turn: the status files it wrote."""
        class Stop(Exception):
            pass
        results, statuses = list(results), []

        def action(_settings, _collection):
            result = results.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

        def pause(seconds):
            assert seconds == 2
            [path] = app.STATUS_DIR.iterdir()
            statuses.append(json.loads(path.read_text()))
            if not results:
                raise Stop
        monkeypatch.setattr(app, 'time', types.SimpleNamespace(sleep=pause, time=time.time, monotonic=time.monotonic))
        with pytest.raises(Stop):
            app.follow(dict(settings or self.SETTINGS), action)
        return statuses

    def test_one_line_when_the_message_changes(self, fake, app, monkeypatch, capsys):
        fake.servers['ops1'] = FakeServer()
        no = LookupError('nothing')
        statuses = self._play(app, monkeypatch, [no, no, 'fine', 'fine', no, no, no, no])
        assert capsys.readouterr().out == 'ERROR: nothing\nok: fine\nERROR: nothing\n'
        # one bad moment among three is not a fault; three in a row are one
        assert [s['ok'] for s in statuses] == [False, False, True, True, True, True, False, False]
        assert statuses[0]['name'] == 'kiosk' and statuses[2]['message'] == 'fine' and 'limit_ms' not in statuses[0]
        assert abs(statuses[-1]['at'] - time.time()) < 60

    def test_the_limit_is_told(self, fake, app, monkeypatch):
        fake.servers['ops1'] = FakeServer()
        [status] = self._play(app, monkeypatch, ['fine'], {**self.SETTINGS, 'limit_ms': '9'})
        assert status['limit_ms'] == 9

    def test_the_till_reads_and_writes(self, fake, app):
        server = fake.servers['ops1'] = FakeServer()
        collection = sys.modules['pymongo'].MongoClient('ops1')['shop']['desk']
        with pytest.raises(LookupError):
            app.till(self.SETTINGS, collection)
        server.documents('shop', 'desk').append({'_id': 'settings'})
        for _ in range(2):
            assert app.till(self.SETTINGS, collection) == 'read and written'
        assert [d['_id'] for d in server.data['shop']['desk']] == ['settings', 'last-visit']

    def test_the_search(self, fake, app):
        server = fake.servers['ops1'] = FakeServer()
        server.data = {'shop': {'sales': [{'shop': 'a', 'day': n} for n in range(30)]}}
        collection = sys.modules['pymongo'].MongoClient('ops1')['shop']['sales']
        settings = {'shop': 'a', 'limit_ms': '9'}
        assert app.search(settings, collection) == 'the latest documents found in time' and settings['took'] >= 0
        with pytest.raises(LookupError):
            app.search({'shop': 'b', 'limit_ms': '9'}, collection)

    @pytest.mark.parametrize('state', ['SECONDARY', 'STARTUP2', None])
    def test_the_accident_waits_for_a_delayed_member(self, fake, app, tmp_path, capsys, state):
        server = fake.servers['arc1'] = FakeServer()
        server.data = {'archive': {'repairs': [{'_id': n, 'shop': 'ab'[n % 2]} for n in range(6)]}}
        members = [{'host': 'arc1:27017', 'secondaryDelaySecs': 0}] + ([{'host': 'late:27017', 'secondaryDelaySecs': 60}] if state else [])
        server.commands = {'replSetGetConfig': {'config': {'members': members}},
                           'replSetGetStatus': {'members': [{'name': 'arc1:27017', 'stateStr': 'PRIMARY'},
                                                            {'name': 'late:27017', 'stateStr': state}]}}
        later, path = tmp_path / 'later.json', tmp_path / 'accident.ini'
        later.write_text(json.dumps([{'_id': 9, 'shop': 'b'}]))
        path.write_text(mg.app_config({'role': 'accident', 'uri': 'arc1', 'database': 'archive', 'collection': 'repairs',
                                       'shop': 'a', 'later': later}))
        result = app.main(['app', str(path)])
        ids = [d['_id'] for d in server.data['archive']['repairs']]
        if state == 'SECONDARY':
            assert result is None and ids == [1, 3, 5, 9] and '3 documents deleted' in capsys.readouterr().out
        else:
            assert 'no delayed member' in result and ids == list(range(6))


# ---------------------------------------------------------------------------
# lib/mongodb_setup.py
# ---------------------------------------------------------------------------


class TestSetupTool:
    def _run(self, setup_tool, tmp_path, setup):
        path = tmp_path / 'steps.json'
        path.write_text(setup.text())
        return setup_tool.main(['setup', str(path)])

    def test_the_steps_in_their_order(self, fake, setup_tool, tmp_path):
        server = fake.servers['mongodb://localhost/'] = FakeServer()
        server.commands = {'hello': {'isWritablePrimary': True},
                           'replSetGetStatus': {'members': [{'name': 'b:27017', 'stateStr': 'SECONDARY'}]}}
        setup = mg.Setup().initiate('s', 'a:27017').first_account('root', 'pw').account('shop', 'app', 'pw2', ['readWrite'])
        setup.insert('shop', 'items', [{'_id': n} for n in range(12)]).wait_member('b:27017')
        setup.write_bson(str(tmp_path / 'dump' / 'x.bson'), [{'a': 1}, {'a': mg.Timestamp(4, 1)}])
        setup_tool.BATCH = 5
        assert self._run(setup_tool, tmp_path, setup) == 0
        assert [e[1] for e in server.log if e[0] in ('admin', 'shop')] == [
            'replSetInitiate', 'hello', 'createUser', 'ping', 'createUser', 'replSetGetStatus']
        assert [e[1] for e in server.log if e[0] == 'insert_many'] == [5, 5, 2]
        assert fake.opened[0].options.get('username') is None and fake.opened[-1].options['username'] == 'root'
        assert (tmp_path / 'dump' / 'x.bson').read_text() == mg.jsonl([{'a': 1}, {'a': mg.Timestamp(4, 1)}])

    def test_the_first_step_that_fails_ends_it(self, fake, setup_tool, tmp_path, capsys):
        server = fake.servers['mongodb://localhost/'] = FakeServer()
        server.commands['createIndexes'] = fake.errors.OperationFailure('no', 85, {'errmsg': 'no'})
        setup = mg.Setup().sign_in('root', 'pw').index('shop', 'items', {'a': 1}).insert('shop', 'items', [{'_id': 1}])
        assert self._run(setup_tool, tmp_path, setup) == 1
        assert capsys.readouterr().err.startswith('step 2 (command): OperationFailure: no') and server.data == {}

    def test_a_wait_ends(self, setup_tool, monkeypatch):
        monkeypatch.setattr(setup_tool, 'PATIENCE', 0.2)
        with pytest.raises(TimeoutError, match='a primary: not after 0.2 seconds'):
            setup_tool.wait('a primary', lambda: False)

    def test_a_file_without_a_server(self, setup_tool, tmp_path):
        assert self._run(setup_tool, tmp_path, mg.Setup().write_bson(str(tmp_path / 'a.bson'), [])) == 0
        assert (tmp_path / 'a.bson').read_bytes() == b'' and setup_tool.main(['setup']) == 2
