"""The RabbitMQ helpers without a broker: lib/rabbitmq.py (what a state writes, the readers), and the logic of
lib/rabbitmq_probe.py and lib/rabbitmq_app.py on a small broker in memory that stands for the library pika."""
import base64
import hashlib
import importlib.util
import json
import re
import shlex
import subprocess
import sys
import types
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import rabbitmq as mq  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'rabbitmq'


# ---------------------------------------------------------------------------
# a broker in memory, behind the names of pika that the two programs use
# ---------------------------------------------------------------------------


class FakeBroker:
    """The queues of one virtual host.  An account may do what *rights* says: ``{user: (configure, write, read)}``."""

    def __init__(self):
        self.queues, self.bindings, self.rights, self.passwords = {}, {}, {}, {}
        self.limits, self.connections = {}, []

    def allowed(self, user, kind, name):
        return re.search(self.rights.get(user, ('.*',) * 3)['cwr'.index(kind)], name or 'amq.default') is not None


@pytest.fixture()
def fake(monkeypatch):
    broker = FakeBroker()
    pika, errors = types.ModuleType('pika'), types.ModuleType('pika.exceptions')

    class AMQPError(Exception):
        pass

    class Closed(AMQPError):
        def __init__(self, reply_code, reply_text):
            super().__init__(reply_code, reply_text)
            self.reply_code, self.reply_text = reply_code, reply_text

    for name, base in (('ChannelClosedByBroker', Closed), ('ConnectionClosedByBroker', Closed), ('NackError', AMQPError),
                       ('UnroutableError', AMQPError), ('ConnectionBlockedTimeout', AMQPError)):
        setattr(errors, name, type(name, (base,), {}))
    errors.AMQPError = AMQPError

    class Channel:
        def __init__(self, user):
            self.user, self.held, self.tag, self.is_open = user, {}, 0, True

        def _check(self, kind, name):
            if not broker.allowed(self.user, kind, name):
                raise errors.ChannelClosedByBroker(403, f"ACCESS_REFUSED - {name}")

        def _queue(self, name):
            if name not in broker.queues:
                raise errors.ChannelClosedByBroker(404, f"NOT_FOUND - no queue '{name}'")
            return broker.queues[name]

        def confirm_delivery(self):
            pass

        def queue_declare(self, name, passive=False, durable=False):
            if passive:
                queue = self._queue(name)
                return types.SimpleNamespace(method=types.SimpleNamespace(message_count=len(queue), consumer_count=0))
            self._check('c', name)
            broker.queues.setdefault(name, [])

        def queue_delete(self, name):
            broker.queues.pop(name, None)

        def queue_purge(self, name):
            self._queue(name).clear()

        def basic_publish(self, exchange, key, body, properties=None, mandatory=False):
            self._check('w', exchange)
            targets = [key] if not exchange else [q for (x, k, q) in broker.bindings if x == exchange and k == key]
            targets = [q for q in targets if q in broker.queues]
            if mandatory and not targets:
                raise errors.UnroutableError('unroutable')
            for name in targets:
                if len(broker.queues[name]) >= broker.limits.get(name, 10 ** 6):
                    raise errors.NackError('0 message(s) NACKed')
                broker.queues[name].append((body, properties))

        def basic_get(self, name):
            self._check('r', name)
            queue = self._queue(name)
            if not queue:
                return None, None, None
            self.tag += 1
            body, properties = queue.pop(0)
            self.held[self.tag] = (name, body, properties)
            return types.SimpleNamespace(delivery_tag=self.tag), properties, body

        def basic_ack(self, tag):
            del self.held[tag]

        def close(self):
            for name, body, properties in reversed(self.held.values()):
                broker.queues[name].insert(0, (body, properties))
            self.held.clear()

    class Connection:
        def __init__(self, parameters):
            user, password = parameters.credentials.account
            broker.connections.append(parameters)
            if broker.passwords.get(user, password) != password:
                raise errors.ConnectionClosedByBroker(403, 'ACCESS_REFUSED - Login was refused')
            self.user, self.channels = user, []

        def channel(self):
            self.channels.append(Channel(self.user))
            return self.channels[-1]

        def sleep(self, _seconds):
            pass

        def close(self):
            for channel in self.channels:
                channel.close()

    pika.exceptions = errors
    pika.BlockingConnection = Connection
    pika.PlainCredentials = lambda user, password: types.SimpleNamespace(account=(user, password))
    pika.credentials = types.SimpleNamespace(ExternalCredentials=lambda: None)
    pika.ConnectionParameters = lambda **k: types.SimpleNamespace(**k)
    pika.BasicProperties = lambda **k: types.SimpleNamespace(**k)
    pika.SSLOptions = lambda context, name: (context, name)
    monkeypatch.setitem(sys.modules, 'pika', pika)
    monkeypatch.setitem(sys.modules, 'pika.exceptions', errors)
    broker.errors = errors
    return broker


def _load(name):
    spec = importlib.util.spec_from_file_location(f'{name}_under_test', _REPO / 'lib' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def probe(fake, monkeypatch):
    module = _load('rabbitmq_probe')
    monkeypatch.setattr(module, 'api', lambda *_a, **_k: (None, None))
    monkeypatch.setattr(module.time, 'sleep', lambda _s: None)
    monkeypatch.setattr(module, 'wait_for', lambda connection, queue, wanted, *_a, **_k: module.take(
        connection, queue, wanted))
    return module


def _bodies(fake, queue):
    return [body for body, _ in fake.queues[queue]]


# ---------------------------------------------------------------------------
# what a state writes
# ---------------------------------------------------------------------------


class TestWritten:
    def test_the_hash_of_a_password(self):
        # the example of the documentation of RabbitMQ: salt 908D C60A, password "test12"
        assert mq.password_hash('test12', bytes.fromhex('908DC60A')) == 'kI3GCqW5JLMJa4iX1lo7X4D6XbYqlLgxIs30+P6tENUV2POR'
        raw = base64.b64decode(mq.password_hash('secret'))
        assert raw[4:] == hashlib.sha256(raw[:4] + b'secret').digest()
        assert mq.password_hash('secret') == mq.password_hash('secret') != mq.password_hash('Secret')
        with pytest.raises(ValueError):
            mq.password_hash('x', b'12345')

    @pytest.mark.parametrize('names, yes, no', [
        (('orders',), ['orders'], ['orders.old', 'my-orders', '']),
        (('amq.default',), ['amq.default'], ['amqxdefault']),
        (('a.in', 'a.in.old'), ['a.in', 'a.in.old'], ['a.in.older', 'a-in', 'a.out']),
    ])
    def test_exact(self, names, yes, no):
        pattern = mq.exact(*names)
        assert all(re.search(pattern, name) for name in yes) and not any(re.search(pattern, name) for name in no)

    def test_exact_is_readable(self):
        assert mq.exact('to-print') == '^to-print$' and mq.exact('amq.default') == r'^amq\.default$'

    def test_definitions(self):
        objects = (mq.Definitions().vhost('a', 'b').user('u', 'p', ('management',), 'a').user('v', None)
                   .exchange('a', 'x', 'topic', alternate_exchange='y').queue('a', 'q', 'quorum')
                   .queue('a', 's', single_active_consumer=True).binding('a', 'x', 'q', 'k.#')
                   .policy('a', 'p', '^q$', {'max-length': 5}, priority=3))
        document = json.loads(objects.text())
        assert [v['name'] for v in document['vhosts']] == ['a', 'b']
        assert document['users'][0]['password_hash'] == mq.password_hash('p') and document['users'][0]['tags'] == ['management']
        assert document['users'][1]['password_hash'] == '' and document['users'][1]['tags'] == []
        assert document['permissions'] == [{'user': 'u', 'vhost': 'a', 'configure': '.*', 'write': '.*', 'read': '.*'}]
        assert document['exchanges'][0]['arguments'] == {'alternate-exchange': 'y'}
        assert document['queues'][0]['arguments'] == {'x-queue-type': 'quorum'}
        assert document['queues'][1]['arguments'] == {'x-queue-type': 'classic', 'x-single-active-consumer': True}
        assert all(o['durable'] for o in document['queues'] + document['exchanges'])
        assert document['bindings'][0]['routing_key'] == 'k.#' and document['bindings'][0]['destination_type'] == 'queue'
        assert document['policies'][0] == {'vhost': 'a', 'name': 'p', 'pattern': '^q$', 'definition': {'max-length': 5},
                                           'priority': 3, 'apply-to': 'queues'}

    def test_an_address(self):
        assert mq.amqp_uri('hub', 'sites', 'me', 'a@b/c:d') == 'amqp://me:a%40b%2Fc%3Ad@hub/sites'
        assert mq.amqp_uri('', 'till') == 'amqp:///till' and mq.amqp_uri('hub', '/') == 'amqp://hub/%2F'

    def test_the_start_of_a_broker(self):
        command = mq.start_broker_cmd()
        assert command.index('enable --now') < command.index('import_definitions') < command.index('delete_user guest')
        assert command.endswith('exit $status') and f'rm -f {mq.DEFINITIONS_FILE}' in command
        assert 'delete_user' not in mq.start_broker_cmd(keep_guest=True)
        assert 'definitions' not in mq.start_broker_cmd(definitions=False)
        for text in (command, mq.start_broker_cmd(definitions=False)):
            assert subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True, timeout=20).returncode == 0

    def test_plugins_and_applications(self):
        assert mq.plugins_text('a', 'b') == '[a,b].\n'
        assert mq.app_config({'role': 'send', 'every': 5}) == '[app]\nrole = send\nevery = 5\n'

    def test_the_command_of_the_probe(self):
        command = mq.probe_cmd({'cluster': {'write': 'a'}})
        assert command == mq.probe_cmd({'cluster': {'write': 'a'}})       # the same text on every pass
        python, path, encoded = shlex.split(command)
        assert (python, path) == ('python3', mq.PROBE_PATH) and json.loads(base64.b64decode(encoded)) == {'cluster': {'write': 'a'}}
        for wrong in ({}, {'nothing': {}}):
            with pytest.raises(ValueError):
                mq.probe_cmd(wrong)

    def test_the_parts_of_the_probe(self, probe):
        assert set(probe.PARTS) == set(mq.PROBE_PARTS)


# ---------------------------------------------------------------------------
# the readers
# ---------------------------------------------------------------------------


class TestReaders:
    def test_json_after_other_lines(self):
        assert mq.parse_json('warning: x\n{"a": 1}\n') == {'a': 1} and mq.parse_json('[1, 2]') == [1, 2]
        for nothing in (None, '', 'Error: x', '{broken'):
            assert mq.parse_json(nothing) is None and mq.parse_probe(nothing) == {}
        assert mq.parse_probe('[1]') == {}

    def test_at(self):
        document = {'a': {'b': None, 'c': [1]}}
        assert mq.at(document, 'a', 'c') == [1] and mq.at(document, 'a', 'b', default=3) is None
        assert mq.at(document, 'a', 'x', default=3) == 3 and mq.at(None, 'a') is None and mq.at(document, 'a', 'c', 'd') is None

    @staticmethod
    def _policy(name, pattern, priority=0, apply='queues', **definition):
        return {'name': name, 'pattern': pattern, 'priority': priority, 'apply-to': apply, 'definition': definition}

    def test_the_policy_in_force(self):
        low, high = self._policy('company', '.*', 5, m=1), self._policy('mine', '^q$', 10, m=2)
        assert mq.policies_in_force([low, high], 'q') == [{'m': 2}] == mq.policies_in_force([high, low], 'q')
        assert mq.policies_in_force([low, high], 'other') == [{'m': 1}]
        assert mq.policies_in_force([low, self._policy('mine', '^q$', 5, m=2)], 'q') == [{'m': 1}, {'m': 2}]   # undecided
        assert mq.policies_in_force([self._policy('mine', 'q', m=2)], 'my-q-2') == [{'m': 2}]      # not anchored

    def test_the_kind_of_queue(self):
        for apply, quorum, classic in (('all', 1, 1), ('queues', 1, 1), ('quorum_queues', 1, 0), ('classic_queues', 0, 1),
                                       ('exchanges', 0, 0), (None, 1, 1)):
            policy = [self._policy('p', '.*', apply=apply, m=1)]
            assert len(mq.policies_in_force(policy, 'q', 'quorum')) == quorum, apply
            assert len(mq.policies_in_force(policy, 'q', 'classic')) == classic, apply

    def test_policies_that_are_not_readable(self):
        assert mq.policies_in_force(None, 'q') == [] == mq.policies_in_force([{'name': 'x'}, 'x', None], 'q')
        assert mq.policies_in_force([self._policy('p', '(', m=1)], 'q') == []

    def test_the_service(self):
        assert mq.parse_service('enabled\nactive\n') == (True, True)
        assert mq.parse_service('disabled\ninactive\n') == (False, False) == mq.parse_service(None)
        assert mq.parse_service('disabled\nactive\n') == (False, True)

    def test_the_partitions(self):
        assert mq.partition_handling('{ok,pause_minority}\n') == 'pause_minority'
        assert mq.partition_handling("Error: x\n") == '' == mq.partition_handling(None)

    @pytest.mark.parametrize('name, nodes', [('untouched', ['node1']), ('final', ['node1', 'node2', 'node3'])])
    def test_a_recorded_cluster(self, name, nodes):
        outputs = json.loads((MOCK / f'pair-{name}.json').read_text())['outputs']['node1 1']
        assert mq.running_nodes(outputs[mq.CLUSTER_CMD][0]) == nodes
        [queues] = [mq.parse_queues(out) for command, (out, _) in outputs.items() if 'list_queues' in command]
        members = {q['type']: (q['members'], q['online'], q['durable']) for q in queues.values()}
        assert members['classic'] == (['node1'], [], True)
        assert members.get('quorum') == ((nodes, nodes, True) if name == 'final' else None)

    def test_what_is_no_cluster(self):
        assert mq.running_nodes('Error: unable to perform an operation on node') == [] == mq.running_nodes('{"a": 1}')
        assert mq.parse_queues('Error') == {} == mq.parse_queues('{}')

    def test_a_recorded_status(self):
        outputs = json.loads((MOCK / 'pair-final.json').read_text())['outputs']['mq8 1']
        assert mq.parse_status(outputs[mq.STATUS_CMD][0]) == {
            'alarms': [], 'disk_free_limit': 200000000, 'memory_limit': 2000000000,
            'memory_setting': {'absolute': 2000000000}}
        assert mq.parse_status('Error') == {}


# ---------------------------------------------------------------------------
# the probe
# ---------------------------------------------------------------------------


ME = ['me', 'pw']


class TestProbe:
    def test_the_messages_of_the_students_stay(self, probe, fake):
        fake.queues['q'] = [(b'one', None), (b'mine', None), (b'two', None)]
        with probe.broker('h', 'v', ME) as connection:
            assert [body for _, _, body in probe.take(connection, 'q', lambda body: body == b'mine')] == [b'mine']
        assert _bodies(fake, 'q') == [b'one', b'two']

    def test_the_outcomes(self, probe, fake):
        errors = fake.errors

        def fails(error):
            def action():
                raise error
            return probe.outcome(action)
        assert probe.outcome(lambda: None) == 'ok'
        assert fails(errors.ChannelClosedByBroker(403, 'ACCESS_REFUSED - x')) == 'refused'
        assert fails(errors.ConnectionClosedByBroker(530, 'NOT_ALLOWED - x')) == 'refused'
        assert fails(errors.ChannelClosedByBroker(404, 'NOT_FOUND')) == 'absent'
        assert fails(errors.AMQPError(errors.ConnectionClosedByBroker(403, 'x'))) == 'refused'      # one inside another
        assert fails(ConnectionRefusedError('nobody')) == 'failed: nobody'
        assert fails(errors.AMQPError()) == 'failed: AMQPError'

    def test_one_part_never_hides_the_others(self, probe):
        def broken():
            raise RuntimeError('no')
        assert probe.together({'a': lambda: 1, 'b': broken}) == {'a': 1, 'b': {'errors': {'part': 'RuntimeError: no'}}}

    def _broker(self, fake, **rights):
        fake.queues['q'] = [(b'of a student', None)]
        fake.bindings = {('x', 'k', 'q'): 1}
        fake.rights = {'producer': ('^$', '^x$', '^$'), 'consumer': ('^$', '^$', '^q$'), 'monitor': ('^$', '^$', '^$'), **rights}
        return {'host': 'h', 'vhost': 'v', 'exchange': 'x', 'queue': 'q', 'key': 'k',
                **{who: [who, 'pw'] for who in ('admin', 'monitor', 'producer', 'consumer')}}

    def test_accounts(self, probe, fake):
        facts = probe.part_broker(self._broker(fake))
        assert facts['received'] == 1 and facts['admin_declares'] == 'ok'
        assert {facts[k] for k in ('monitor_declares', 'producer_declares', 'producer_reads', 'producer_elsewhere',
                                   'consumer_declares', 'consumer_sends')} == {'refused'}
        assert _bodies(fake, 'q') == [b'of a student'] and list(fake.queues) == ['q']

    def test_accounts_that_may_do_everything_leave_nothing_behind(self, probe, fake):
        facts = probe.part_broker(self._broker(fake, producer=('.*',) * 3, monitor=('.*',) * 3))
        assert facts['producer_elsewhere'] == facts['producer_reads'] == facts['producer_declares'] == 'ok'
        assert facts['monitor_declares'] == 'ok' and facts['consumer_sends'] == 'refused'
        assert _bodies(fake, 'q') == [b'of a student'] and list(fake.queues) == ['q']

    def test_routing(self, probe, fake):
        fake.queues.update(a=[(b'test', None)], b=[])
        fake.bindings = {('x', 'one', 'a'): 1, ('x', 'one', 'b'): 1, ('f', '', 'b'): 1}
        facts = probe.part_routing({'host': 'h', 'vhost': 'v', 'account': ME, 'exchange': 'x', 'fanout': 'f',
                                    'keys': ['one', 'two'], 'queues': ['a', 'b', 'c']})
        assert facts['received']['a'] == ['x one'] and facts['received']['b'] == ['f', 'x one']
        assert 'c' in facts['received']['errors'] and facts['sent'] == ['ok'] * 3
        assert _bodies(fake, 'a') == [b'test'] and _bodies(fake, 'b') == []

    def test_the_cluster(self, probe, fake):
        settings = {'write': 'a', 'read': 'b', 'vhost': 'v', 'account': ME, 'queue': 'q'}
        assert set(probe.part_cluster(settings)) == {'errors'}
        fake.queues['q'] = [(b'hello', None)]
        assert probe.part_cluster(settings) == {'sent': True, 'received': 1} and _bodies(fake, 'q') == [b'hello']
        assert [c.host for c in fake.connections[-2:]] == ['a', 'b']

    def test_orders(self, probe, fake):
        settings = {'host': 'h', 'vhost': 'v', 'app': ME, 'operator': ['op', 'pw'], 'queue': 'q'}
        fake.queues['q'], fake.limits['q'] = [(b'{"id": "order-1"}', None)], 1
        facts = probe.ticket_orders(settings)
        assert facts['stored'] == 0 and 'NACKed' in facts['errors']['accepted'] and 'accepted' not in facts
        fake.limits['q'] = 9
        facts = probe.ticket_orders(settings)
        assert (facts['accepted'], facts['stored']) == (True, 1) and _bodies(fake, 'q') == [b'{"id": "order-1"}']

    def test_an_application_that_does_not_work_keeps_nothing_of_the_evaluation(self, probe, fake):
        fake.queues.update({'in': [(b'{"id": "task-1"}', None)], 'out': [], 'other': []})
        fake.rights['me'] = ('^$', '^amq.default$', '^in$')
        facts = probe.ticket_access({'host': 'h', 'vhost': 'v', 'app': ME, 'operator': ['op', 'pw'], 'input': 'in',
                                     'output': 'out', 'other': 'other'})
        assert facts['done'] == 0 and facts['signs_in'] == 'ok'
        assert facts['declares'] == facts['reads_other'] == 'refused'
        assert _bodies(fake, 'in') == [b'{"id": "task-1"}']

    def test_a_wrong_password(self, probe, fake):
        fake.queues.update({'in': [], 'out': [], 'other': []})
        fake.passwords['me'] = 'another'
        facts = probe.ticket_access({'host': 'h', 'vhost': 'v', 'app': ME, 'operator': ['op', 'pw'], 'input': 'in',
                                     'output': 'out', 'other': 'other'})
        assert facts['signs_in'] == 'refused'

    def test_the_messages_that_arrive(self, probe, fake):
        fake.queues['q'] = [(b'{"id": "invoice-7"}', None)]
        fake.bindings = {('x', 'invoice.fr.sent', 'q'): 1}
        facts = probe.ticket_lost({'host': 'h', 'vhost': 'v', 'operator': ME, 'exchange': 'x', 'queue': 'q',
                                   'keys': ['invoice.fr.sent', 'quote.fr.sent']})
        assert facts['arrived'] == ['invoice.fr.sent'] and _bodies(fake, 'q') == [b'{"id": "invoice-7"}']

    def test_the_tasks_done(self, probe, fake):
        fake.queues.update({'in': [], 'out': [(b'{"id": "task-2"}', None), (b'junk', None), (b'[]', None),
                                              (b'{"id": "x"}', None), (b'{"id": "task-1"}', None)]})
        facts = probe.ticket_stuck({'host': 'h', 'vhost': 'v', 'operator': ME, 'input': 'in', 'output': 'out',
                                    'tasks': ['task-1', 'task-2', 'task-3']})
        assert facts['finished'] == ['task-1', 'task-2'] and len(fake.queues['out']) == 5 and fake.queues['in'] == []

    def test_a_shovel_that_does_nothing(self, probe, fake):
        fake.queues.update(near=[(b'till', None)], far=[])
        side = {'host': 'h', 'vhost': 'v', 'account': ME}
        facts = probe.part_shovel({'source': {**side, 'queue': 'near'}, 'destination': {**side, 'queue': 'far'}})
        assert facts['forward'] == {'arrived': 0, 'left': 1} and _bodies(fake, 'near') == [b'till']
        assert facts['shovels'] == facts['parameters'] == [] and facts['durable'] is None

    def test_a_shovel_keeps_its_addresses_for_itself(self, probe, fake, monkeypatch):
        # an address holds a password: it does not go into the archive
        fake.queues.update(near=[], far=[])
        monkeypatch.setattr(probe, 'api', lambda _h, _a, path, **_k: (200, [
            {'name': 's', 'value': {'src-queue': 'near', 'dest-uri': 'amqp://u:secret@h', 'src-uri': 'amqp:///'}}]
            if path.startswith('parameters') else None))
        side = {'host': 'h', 'vhost': 'v', 'account': ME}
        facts = probe.part_shovel({'source': {**side, 'queue': 'near'}, 'destination': {**side, 'queue': 'far'}})
        assert facts['parameters'] == [{'src-queue': 'near'}]

    def test_programs_that_do_not_end(self, probe, tmp_path):
        (tmp_path / 'good.py').write_text('import sys\nsys.exit(int(sys.argv[1]))\n')
        (tmp_path / 'long.py').write_text('import time\ntime.sleep(60)\n')
        programs = probe.Programs(str(tmp_path))
        assert programs.status('good.py', '0') == 0 and programs.status('good.py', '3') == 3
        process = programs.start('long.py')
        assert process.poll() is None
        programs.stop_all()
        assert process.poll() is not None

    def test_the_command_line(self, probe, capsys):
        assert probe.main(['probe']) == 2
        assert probe.main(['probe', base64.b64encode(b'{"nothing": {}}').decode()]) == 2
        capsys.readouterr()
        encoded = base64.b64encode(json.dumps({'cluster': {'write': 'a', 'read': 'a', 'vhost': 'v', 'account': ME,
                                                           'queue': 'q'}}).encode()).decode()
        assert probe.main(['probe', encoded]) == 0
        assert set(json.loads(capsys.readouterr().out)) == {'cluster'}


# ---------------------------------------------------------------------------
# the applications of the tickets
# ---------------------------------------------------------------------------


class TestApplications:
    @pytest.fixture()
    def app(self, fake):
        return _load('rabbitmq_app')

    def _settings(self, tmp_path, name, **settings):
        path = tmp_path / f'{name}.ini'
        path.write_text(mq.app_config({'host': 'h', 'vhost': 'v', 'user': 'u', 'password': 'p%w', **settings}))
        return path

    def test_the_settings(self, app, fake, tmp_path):
        settings = app.read_settings(self._settings(tmp_path, 'planner', role='work'))
        assert settings['name'] == 'planner' and settings['password'] == 'p%w'     # no interpolation
        app.connect(settings)
        assert fake.connections[-1].client_properties == {'connection_name': 'planner'}

    def test_fill(self, app, fake, tmp_path):
        fake.queues['q'] = []
        messages = tmp_path / 'messages.json'
        messages.write_text(json.dumps([['', 'q', 'one'], ['', 'q', '{"id": 2}']]))
        assert app.main(['app', str(self._settings(tmp_path, 'fill', role='fill', messages=messages))]) == 0
        assert _bodies(fake, 'q') == [b'one', b'{"id": 2}'] and fake.queues['q'][0][1].delivery_mode == 2

    def test_fill_fails_when_a_queue_is_missing(self, app, fake, tmp_path):
        messages = tmp_path / 'messages.json'
        messages.write_text(json.dumps([['', 'q', 'one']]))
        with pytest.raises(fake.errors.UnroutableError):
            app.main(['app', str(self._settings(tmp_path, 'fill', role='fill', messages=messages))])

    def test_an_unknown_role(self, app, fake, tmp_path, capsys):
        assert app.main(['app', str(self._settings(tmp_path, 'x', role='dance'))]) == 2 and app.main(['app']) == 2
        assert 'unknown role: dance' in capsys.readouterr().out

    def test_the_reason_of_an_error(self, app, fake):
        inner = fake.errors.ConnectionClosedByBroker(403, 'ACCESS_REFUSED - Login was refused')
        assert 'ACCESS_REFUSED' in app.reason(inner) and app.reason(fake.errors.AMQPError()) == 'AMQPError'
