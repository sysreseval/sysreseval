"""Tests of lib/mqtt.py (topic filters, the broker's log, configuration files, probe specs and results) and
of the pure functions of lib/mqtt_probe.py (skipped without paho-mqtt, which only the images have).

The log lines are those of mosquitto 2.0.21 measured on s13 (2026-11-28, image monitoring13 1.37).
"""
import json
import shlex
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import mqtt  # noqa: E402


class TestTopicFilters:
    @pytest.mark.parametrize('topic_filter, topic, expected', [
        ('plant/+/oven/temperature', 'plant/line1/oven/temperature', True),
        ('plant/+/oven/temperature', 'plant/line1/oven/temperature/raw', False),
        ('plant/line1/#', 'plant/line1', True),
        ('plant/line1/#', 'plant/line1/press/strokes', True),
        ('plant/line1/#', 'plant/line2/press/strokes', False),
        ('#', 'a/b/c', True),
        ('+/+', 'a/b', True),
        ('+/+', 'a/b/c', False),
        ('+', '/a', False),             # a leading / makes an empty first level: two levels
        ('/+', '/a', True),
        ('plant/x', 'Plant/x', False),  # case-sensitive
        ('#', '$SYS/broker/version', False),
        ('+/broker/version', '$SYS/broker/version', False),
        ('$SYS/#', '$SYS/broker/version', True),
        ('$SYS/broker/connection/+/state', '$SYS/broker/connection/gw-lille/state', True),
        ('plant/#/temperature', 'plant/a/temperature', False),   # invalid filter
        ('plant/line+', 'plant/line1', False),                    # invalid filter
    ])
    def test_matches(self, topic_filter, topic, expected):
        assert mqtt.topic_matches(topic_filter, topic) is expected

    @pytest.mark.parametrize('topic_filter, valid', [
        ('a/b', True), ('a/+/c', True), ('a/#', True), ('#', True), ('+', True), ('/', True),
        ('a/#/c', False), ('a#', False), ('a/b+', False), ('', False), (None, False), ('a\0b', False),
    ])
    def test_valid(self, topic_filter, valid):
        assert mqtt.valid_topic_filter(topic_filter) is valid

    def test_filter_selects(self):
        wanted = ['plant/line1/oven/temperature', 'plant/line3/furnace/temperature']
        unwanted = ['plant/line3/furnace/temperature/setpoint', 'plant/line1/conveyor/speed']
        assert mqtt.filter_selects('plant/+/+/temperature', wanted, unwanted)
        assert mqtt.filter_selects(' plant/+/+/temperature ', wanted, unwanted)
        assert not mqtt.filter_selects('plant/#', wanted, unwanted)
        assert not mqtt.filter_selects('plant/line1/oven/temperature', wanted, unwanted)
        assert not mqtt.filter_selects('plant/#/temperature', wanted, unwanted)
        assert not mqtt.filter_selects(None, wanted, unwanted)


class TestConnectionLog:
    LOG = """\
1795886268: mosquitto version 2.0.21 starting
1795886273: New client connected from 127.0.0.1:56183 as sre-probe-z4nrh5lp (p2, c1, k17, u'thermo1').
1795886273: New client connected from 127.0.0.1:43023 as sre-probe-j672z4p1 (p5, c1, k30, u'dashboard').
1795886286: New client connected from 127.0.0.1:33709 as historian (p2, c0, k30).
1795886565: New bridge connected from 127.0.0.1:49760 as gw-lille (p2, c0, k60, u'site-lille').
1795886282: New client connected from 127.0.0.1:59814 as auto-B9026457-8310-DF12-AAD8-49E674DD3908 (p2, c1, k60, u'ops-console').
1795886290: Client sensor-07 closed its connection.
1795886438: Client sensor-08 has exceeded timeout, disconnecting.
1795886288: New client connected from 127.0.0.1:33732 as sensor-07 (p2, c1, k6).
"""

    def test_parse(self):
        conns = mqtt.parse_connection_log(self.LOG)
        assert [c.client_id for c in conns] == ['sre-probe-z4nrh5lp', 'sre-probe-j672z4p1', 'historian', 'gw-lille',
                                                'auto-B9026457-8310-DF12-AAD8-49E674DD3908', 'sensor-07']
        first = conns[0]
        assert (first.time, first.address, first.protocol, first.clean, first.keepalive, first.username,
                first.bridge) == (1795886273, '127.0.0.1:56183', 2, True, 17, 'thermo1', False)
        assert conns[1].protocol == 5
        assert conns[2].clean is False and conns[2].username is None
        assert conns[3].bridge and conns[3].username == 'site-lille'

    def test_last_connection(self):
        conns = mqtt.parse_connection_log(self.LOG)
        assert mqtt.last_connection(conns, client_id='sensor-07').keepalive == 6
        assert mqtt.last_connection(conns, username='ops-console').client_id.startswith('auto-')
        assert mqtt.last_connection(conns, client_id='gw-lille', username='site-lille', bridge=True)
        assert mqtt.last_connection(conns, client_id='gw-lille', bridge=False) is None
        assert mqtt.last_connection(conns, client_id='nobody') is None

    def test_without_timestamps_and_empty(self):
        conns = mqtt.parse_connection_log("New client connected from 10.0.0.1:1 as x (p2, c1, k60).\n")
        assert conns[0].time is None and conns[0].client_id == 'x'
        assert mqtt.parse_connection_log('') == [] and mqtt.parse_connection_log(None) == []


class TestConfiguration:
    def test_config_values(self):
        text = "# acl_file /nope\nlistener 1883\nacl_file /etc/mosquitto/acl  # the rules\n  password_file /p\n"
        assert mqtt.config_values(text, 'acl_file') == ['/etc/mosquitto/acl']
        assert mqtt.config_values(text, 'password_file') == ['/p']
        assert mqtt.config_values(text, 'listener') == ['1883']

    def test_acl_patterns(self):
        text = "user admin\ntopic readwrite #\npattern write bms/%u/#\npattern bms/%c/x\n  pattern read a/%u\n"
        assert mqtt.acl_patterns(text) == [['write', 'bms/%u/#'], ['readwrite', 'bms/%c/x'], ['read', 'a/%u']]
        assert mqtt.acl_patterns('') == []

    def test_env_file(self):
        text = "# comment\nBROKER=legacy.factory.lan\nPASSWORD='a b'\nexport TOPIC=\"line2/#\"\n\nbad line\n"
        assert mqtt.parse_env_file(text) == {'BROKER': 'legacy.factory.lan', 'PASSWORD': 'a b', 'TOPIC': 'line2/#'}

    def test_passwd_file_cmd(self):
        cmd = mqtt.passwd_file_cmd('/etc/mosquitto/passwd', {'admin': "it's", 'press': 'p2'})
        assert cmd.count('mosquitto_passwd -c ') == 1
        assert cmd.index("mosquitto_passwd -c -b /etc/mosquitto/passwd admin") < cmd.index('press p2')
        assert shlex.quote("it's") in cmd
        assert 'chown mosquitto:mosquitto /etc/mosquitto/passwd && chmod 600 /etc/mosquitto/passwd' in cmd

    def test_conf_text(self):
        assert mqtt.conf_text(['listener 1883', 'allow_anonymous true']) == 'listener 1883\nallow_anonymous true\n'


class TestProbeSpecs:
    def test_conn_and_tls(self):
        c = mqtt.conn_spec('10.0.0.1', username='u', password='p', client_id='id', clean=False, version=5,
                           tls=mqtt.tls_spec('/ca', '/c', '/k', check_hostname=False, san_only=True))
        assert c == {'host': '10.0.0.1', 'port': 1883, 'clean': False, 'version': 5, 'keepalive': 30, 'timeout': 5.0,
                     'username': 'u', 'password': 'p', 'client_id': 'id',
                     'tls': {'ca': '/ca', 'check_hostname': False, 'san_only': True, 'cert': '/c', 'key': '/k'}}
        assert 'username' not in mqtt.conn_spec('h') and 'tls' not in mqtt.conn_spec('h')

    def test_scenario_and_pub(self):
        pub = mqtt.pub_spec(mqtt.conn_spec('h'), 't', 'p-{nonce}', qos=2, retain=True,
                            properties={'MessageExpiryInterval': 60})
        s = mqtt.scenario('s', mqtt.conn_spec('h'), filters=[('a/#', 1)], publish=[pub], wait=2, publish_first=True,
                          retain_as_published=True, cleanup_if_new=True, settle=0.1)
        assert s['filters'] == [['a/#', 1]] and s['publish'][0]['qos'] == 2 and s['publish'][0]['retain']
        assert s['publish_first'] and s['retain_as_published'] and s['cleanup_if_new'] and s['settle'] == 0.1
        assert 'publish_first' not in mqtt.scenario('x', mqtt.conn_spec('h'))

    def test_commands_are_one_line(self):
        spec = [mqtt.scenario('s', mqtt.conn_spec('h'), filters=[('a/#', 1)])]
        for cmd in (mqtt.mqtt_probe_check_cmd(spec), mqtt.watch_cmd('/run/w.json', spec[0]),
                    mqtt.collect_cmd('/run/w.json', 10), mqtt.simulate_cmd([mqtt.device(mqtt.conn_spec('h'))])):
            assert '\n' not in cmd and '@@@' not in cmd
        args = shlex.split(mqtt.mqtt_probe_check_cmd(spec))
        assert args[:3] == ['python3', mqtt.MQTT_PROBE_PATH, 'check'] and json.loads(args[3]) == spec

    def test_devices(self):
        dev = mqtt.device(mqtt.conn_spec('h'), publish=[mqtt.publication('a/b', '{i}', qos=1, interval=2)],
                          subscribe=[('x/#', 1)], responder={'topic': 'r', 'answers': {}})
        assert dev['publish'][0] == {'topic': 'a/b', 'format': '{i}', 'range': [0, 100], 'qos': 1, 'retain': False,
                                     'interval': 2.0}
        assert dev['subscribe'] == [['x/#', 1]] and dev['responder']['topic'] == 'r'


class TestProbeResults:
    RESULT = {"watcher": {"connected": True, "rc": 0, "reason": "Success", "session_present": True, "error": ""},
              "suback": [1], "publishers": [],
              "messages": [{"topic": "a/b", "payload": "online", "qos": 1, "retain": True, "t": 0.04,
                            "properties": {"UserProperty": [["owner", "team-x"]], "MessageExpiryInterval": 30}},
                           {"topic": "a/b", "payload": "offline", "qos": 1, "retain": False, "t": 2.0,
                            "properties": {}}]}

    def test_parse_output(self):
        assert mqtt.parse_probe_output('noise\n{"a": 1}\n') == {'a': 1}
        assert mqtt.parse_probe_output('{"a": 1}\n{broken\n') == {'a': 1}
        assert mqtt.parse_probe_output('') == {} and mqtt.parse_probe_output(None) == {}

    def test_connection_states(self):
        refused = {"watcher": {"connected": False, "rc": 135, "reason": "Not authorized"}}
        unreachable = {"watcher": {"connected": False, "rc": None, "error": "ConnectionRefusedError"}}
        assert mqtt.connected(self.RESULT) and mqtt.answered(self.RESULT) and not mqtt.refused(self.RESULT)
        assert mqtt.refused(refused) and mqtt.answered(refused) and not mqtt.connected(refused)
        assert not mqtt.answered(unreachable) and not mqtt.refused(unreachable)
        assert not mqtt.connected(None) and not mqtt.answered({})

    def test_messages(self):
        assert len(mqtt.find_messages(self.RESULT, topic='a/b')) == 2
        assert [m['payload'] for m in mqtt.find_messages(self.RESULT, retain=False)] == ['offline']
        assert mqtt.find_messages(self.RESULT, payload='nope') == [] and mqtt.find_messages(None) == []
        retained = mqtt.retained_message(self.RESULT, 'a/b')
        assert retained['payload'] == 'online' and mqtt.retained_message(self.RESULT, 'x') is None
        assert mqtt.user_property(retained, 'owner') == 'team-x' and mqtt.user_property(retained, 'x') is None
        assert mqtt.user_property(None, 'owner') is None


class TestStateHelpers:
    def test_install_and_simulate(self):
        calls = []

        class FakeScheme:
            def file(self, machine, path, content, permissions=0o644, step=1, **kw):
                calls.append(('file', machine, path, permissions, step, len(content)))

            def cmd(self, machine, command, step=1, **kw):
                calls.append(('cmd', machine, command, step))

        mqtt.start_simulator(FakeScheme(), 'plc', [mqtt.device(mqtt.conn_spec('h'))], step=2)
        assert calls[0][:5] == ('file', 'plc', mqtt.MQTT_PROBE_PATH, 0o755, 2) and calls[0][5] > 1000
        assert calls[1][0] == 'cmd' and 'simulate' in calls[1][2] and mqtt.SIM_PID_FILE in calls[1][2]


class TestProbeScript:
    """The pure functions of lib/mqtt_probe.py (the script needs paho-mqtt, present in the images only)."""

    @pytest.fixture(scope='class')
    def probe(self):
        pytest.importorskip('paho.mqtt')
        import mqtt_probe
        return mqtt_probe

    def test_nonce(self, probe):
        nonce = probe.new_nonce()
        assert len(nonce) == 10 and nonce.isalnum()
        spec = probe.with_nonce(json.dumps([{"payload": "a-{nonce}", "topic": "t/{nonce}"}]), "xyz")
        assert spec == [{"payload": "a-xyz", "topic": "t/xyz"}]

    def test_payload(self, probe):
        assert probe.render_payload({"format": "{i}"}, 7) == "7"
        value = float(probe.render_payload({"format": "{n:.1f}", "range": [18, 24]}, 1))
        assert 18 <= value <= 24
        assert probe.render_payload({"format": "running"}, 1) == "running"

    def test_reason_codes(self, probe):
        assert probe.is_failure(135) and not probe.is_failure(0) and not probe.is_failure(None)
        assert probe.reason_value(None) is None
