"""The MQTT lab (lab/sre/_DRAFT_misc/mqtt.py) without Docker: its data, its topology, its states, and its
grading against a model of what the students did (the outputs of the probe, the logs and the files the
grader reads, built from the features of the model), passed through the multi-pass grade() like
run_tests() does.  The real outputs of two evaluations on s13 (untouched, then `final`) are replayed by
TestReplay (tests/mock_data/mqtt/).
"""
import datetime
import importlib.util
import json
import re
import shlex
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import mqtt  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'mqtt.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'mqtt'

PARTS = {
    'part1': {'notice', 'stale'},
    'part2': {'historian'},
    'part3': {'sensor'},
    'part4': {'bms_auth'},
    'part5': {'bms_tls'},
    'part6': {'bridge'},
    'part7': {'line2'},
    'bonus_mqtt5': {'maintenance'},
    'bonus_coap': {'coap_put'},
}
POINTS = {'part1': 12, 'part2': 14, 'part3': 14, 'part4': 17, 'part5': 14, 'part6': 14, 'part7': 14,
          'bonus_mqtt5': 6, 'bonus_coap': 6}
FORM_POINTS = {'part1': 8, 'part2': 6, 'part3': 2, 'part4': 2, 'part5': 2, 'part6': 2, 'part7': 0,
               'bonus_mqtt5': 4, 'bonus_coap': 4}
BONUS_PARTS = ('bonus_mqtt5', 'bonus_coap')
SOLVE_STATE = {'part1': 'solve_part1', 'part2': 'solve_part2', 'part3': 'solve_part3', 'part4': 'solve_part4',
               'part5': 'solve_part5', 'part6': 'solve_part6', 'part7': 'solve_part7', 'bonus_mqtt5': 'solve_mqtt5',
               'bonus_coap': 'solve_coap'}
ALL_FEATURES = set().union(*PARTS.values())
NONCE = 'n0nce12345'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('mqtt_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _text(t, lang='en'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine, step=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if m == machine and (step is None or s == step) and isinstance(op, str)]


def _files(ops, machine):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for (s, m), op_list in ops.items() for op in op_list if m == machine and not isinstance(op, str)}


# ---------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------

OK = {"connected": True, "rc": 0, "reason": "Success", "session_present": False, "error": ""}
REFUSED = {"connected": False, "rc": 135, "reason": "Not authorized", "session_present": False, "error": ""}
UNREACHABLE = {"connected": False, "rc": None, "reason": "", "session_present": False,
               "error": "ConnectionRefusedError: [Errno 111] Connection refused"}


def _msg(topic, payload, retain=False, t=0.5, properties=None):
    return {"topic": topic, "payload": payload, "qos": 1, "retain": retain, "t": t, "properties": properties or {}}


def _result(watcher=OK, messages=(), session_present=False):
    return {"watcher": dict(watcher, session_present=session_present), "suback": [1], "publishers": [],
            "messages": list(messages)}


class World:
    """What the students did: *features* (see PARTS), plus variants for the negative tests:
    ``dashboard_writes`` (an ACL that lets dashboard publish), ``bridge_no_remap`` (the bridge forwards
    without prefixes), ``line2_broker_only`` (only the broker's fault of line 2 repaired),
    ``sensor_no_restart`` (no Restart= in the unit: the grader starts it again), ``tls_no_san``
    (a server certificate without the name in its subjectAltName)."""

    def __init__(self, ns, features):
        self.ns, self.d, self.f = ns, ns.data, set(features)

    def scenario(self, ident):
        d, f = self.d, self.f
        n = NONCE
        auth = 'bms_auth' in f
        if ident == 'p1_notice':
            return _result(messages=[_msg(mqtt_lab.NOTICE_TOPIC, d.notice, True, 0.04)] if 'notice' in f else [])
        if ident == 'p1_stale':
            return _result(messages=[] if 'stale' in f else [_msg(mqtt_lab.STALE_TOPIC, d.stale_payload, True, 0.04)])
        if ident == 'p2_session':
            if 'historian' not in f:
                return _result()
            return _result(session_present=True, messages=[_msg(topic, f"alarm-{tag}-{n}", t=0.0)
                                                           for topic, tag in zip(mqtt_lab.ALARM_TOPICS, "ab")])
        if ident == 'p3_temperature':
            return _result(messages=[_msg(d.sensor_topic, "21.4")] if 'sensor' in f else [])
        if ident == 'p3_status':
            return _result(messages=[_msg(d.status_topic, "online", True, 0.04)] if 'sensor' in f else [])
        if ident in ('p4_anon', 'p4_badpw'):
            return _result(REFUSED if auth else OK)
        if ident == 'p4_dash_read':
            return _result(messages=[_msg("bms/thermo1/temperature", f"dr-{n}")])
        if ident == 'p4_dash_write':
            denied = auth and 'dashboard_writes' not in f
            return _result(messages=[] if denied else [_msg("bms/thermo1/setpoint", f"dw-{n}")])
        if ident == 'p4_t1_write':
            return _result(messages=[_msg("bms/thermo1/temperature", f"tw-{n}")])
        if ident == 'p4_t1_write_other':
            return _result(messages=[] if auth else [_msg("bms/thermo2/temperature", f"to-{n}")])
        if ident == 'p4_t1_read':
            return _result(messages=[_msg("bms/thermo1/setpoint", f"tr-{n}")])
        if ident == 'p4_t1_read_other':
            return _result(messages=[] if auth else [_msg("bms/thermo2/setpoint", f"tx-{n}")])
        if ident == 'p5_tls':
            return _result((REFUSED if auth else OK) if 'bms_tls' in f else UNREACHABLE)
        if ident == 'p5_tls_name':
            if 'bms_tls' in f and 'tls_no_san' not in f:
                return _result(REFUSED if auth else OK)
            return _result(dict(UNREACHABLE, error="SSLCertVerificationError: Hostname mismatch"))
        if ident == 'p5_mtls':
            return _result(OK if 'bms_tls' in f else UNREACHABLE)
        if ident in ('p5_nocert', 'p5_rogue'):
            return _result(dict(UNREACHABLE, error="disconnected: Unspecified error"))
        if ident == 'p6_state':
            msgs = [_msg(f"$SYS/broker/connection/{d.bridge_id}/state", "1", True, 0.04)] if 'bridge' in f else []
            return _result(messages=msgs)
        if ident == 'p6_out':
            ok = 'bridge' in f and 'bridge_no_remap' not in f
            return _result(messages=[_msg(f"factory/{d.site}/meters/{n}/power", f"out-{n}")] if ok else [])
        if ident == 'p6_in':
            ok = 'bridge' in f and 'bridge_no_remap' not in f
            return _result(messages=[_msg(f"commands/{n}/valve", f"in-{n}")] if ok else [])
        if ident == 'p7_broker':
            return _result(REFUSED if f & {'line2', 'line2_broker_only'} else UNREACHABLE)
        if ident == 'p7_access':
            return _result(messages=[_msg(mqtt_lab.PRESS_TOPIC, f"acc-{n}")] if 'line2' in f else [])
        if ident == 'm5_notice':
            if 'maintenance' not in f:
                return _result()
            props = {"MessageExpiryInterval": d.expiry - 12, "UserProperty": [["owner", d.owner]]}
            return _result(messages=[_msg(mqtt_lab.MAINTENANCE_TOPIC, "maintenance", True, 0.04, props)])
        raise AssertionError(f"unexpected scenario {ident}")

    def watch(self):
        if 'sensor' not in self.f:
            return {"watcher": OK, "suback": [1], "publishers": [], "messages": [], "_nonce": NONCE}
        st = self.d.status_topic
        msgs = [_msg(st, "online", True, 0.04), _msg(st, "offline", True, 0.6)]
        if 'sensor_no_restart' not in self.f:
            msgs.append(_msg(st, "online", True, 2.8))
        return {"watcher": OK, "suback": [1], "publishers": [], "messages": msgs, "_nonce": NONCE}

    def log(self, machine):
        d, f = self.d, self.f
        lines = ["1795886268: mosquitto version 2.0.21 running",
                 "1795886270: New client connected from 10.1.1.9:40000 as sre-probe-abc (p2, c1, k30)."]
        if machine == 'broker' and 'sensor' in f:
            lines.append(f"1795886273: New client connected from 10.1.1.5:41000 as {d.sensor_id} "
                         f"(p2, c1, k{d.keepalive}).")
        if machine == 'bms' and 'bms_tls' in f:
            lines.append("1795886274: New client connected from 10.1.2.9:42000 as sre-probe-x (p2, c1, k30, u'thermo3').")
            lines.append("1795886275: New client connected from 10.1.3.2:43000 as auto-1234 (p2, c1, k60, u'ops-console').")
        if machine == 'cloud' and 'bridge' in f:
            lines.append(f"1795886276: New bridge connected from 10.1.4.2:44000 as {d.bridge_id} "
                         f"(p2, c0, k60, u'{d.site_user}').")
        return "\n".join(lines) + "\n"

    def kiosk(self):
        fixed = 'line2' in self.f
        now = 1795900000
        lines = [f"{now - k}.123456789 {mqtt_lab.PRESS_TOPIC} {{\"seq\": {100 - k}, \"bar\": 190.1}}"
                 for k in range(6)] if fixed else []
        return (self.ns.press_env(fixed=fixed) + f"{mqtt_lab.SEP}\n" + self.ns.panel_env(fixed=fixed)
                + f"{mqtt_lab.SEP}\n{now}\n" + "\n".join(lines) + "\n")

    def output(self, machine, command, step):
        if machine == 'probe' and command.startswith(f"python3 {mqtt.MQTT_PROBE_PATH} check "):
            assert step == 1
            spec = json.loads(shlex.split(command)[3])
            result = {item['id']: self.scenario(item['id']) for item in spec}
            result['_nonce'] = NONCE
            return json.dumps(result) + "\n", 0
        if machine == 'probe' and command.startswith(f"python3 {mqtt.MQTT_PROBE_PATH} watch "):
            assert step == 1
            return '{"subscribed": true}\n', 0
        if machine == 'probe' and command.startswith(f"python3 {mqtt.MQTT_PROBE_PATH} collect "):
            assert step == 3
            return json.dumps(self.watch()) + "\n", 0
        if machine == 'probe' and command.startswith("coap-client -m get"):
            return (self.d.coap_nonce if 'coap_put' in self.f else "4.04 Not Found"), 0
        if command == mqtt.connections_log_cmd():
            assert step == 2
            return self.log(machine), 0
        if machine == 'bms' and command == mqtt.acl_files_cmd():
            return (self.ns.sol_bms_acl() if 'bms_auth' in self.f else ""), 0
        if machine == 'kiosk':
            return self.kiosk(), 0
        if machine == 'sensor' and command.startswith("systemctl kill"):
            assert step == 2
            return "", 0 if 'sensor' in self.f else 1
        if machine == 'sensor' and command.startswith("systemctl start"):
            assert step == 4
            return "", 0 if 'sensor' in self.f else 5
        raise AssertionError(f"unexpected command on {machine} (step {step}): {command}")


mqtt_lab = None   # the module, set by the autouse fixture below (the World reads its constants)


@pytest.fixture(autouse=True)
def _lab_module(lab):
    global mqtt_lab
    mqtt_lab = lab


def _simulate(lab, data, tmp_pub_dir, features=ALL_FEATURES, answers='final', instructor_mode=False, extra=None,
              outputs=None):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme).  *answers*: the state whose
    cheat answers fill the forms (None: no answer); *extra*: answers that replace them; *outputs*: a
    function (machine, command, step) → (stdout, code) in place of the World."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    output = outputs or World(ns, features).output
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
            for q_hash, fields in (extra or {}).items():   # a form's answers are stored as JSON
                grade._answers[q_hash] = json.dumps(dict(json.loads(grade._answers.get(q_hash, '{}')), **fields))
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = output(m, key[0], s)
        step += 1
    return grade, ns


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _parts(grade):
    result = {str(p.title): 0 for p in grade.get_grade_parts()}
    for e in grade.get_grade_list():
        result[str(e.grade_part)] += e.grade
    return result


def _form_hash(grade, field):
    """The hash of the question holding the form field *field*."""
    for q in grade.get_questions_ordered():
        if field in [f['name'] for f in getattr(q, 'fields', None) or []]:
            return q.question_hash
    raise KeyError(field)


def _extra(grade, **fields):
    """The *extra* answers of _simulate(): {question hash: {field: answer}}, the fields of one form merged."""
    out = {}
    for field, answer in fields.items():
        out.setdefault(_form_hash(grade, field), {})[field] = answer
    return out


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()

    def test_values(self, lab):
        for _ in range(20):
            d = lab.Data.generate()
            assert sorted(d.qos) == [0, 1, 2]
            assert d.keepalive in lab.KEEPALIVES and d.keepalive >= 5     # mosquitto_pub refuses below 5
            assert d.faults[0] in lab.BROKER_FAULTS and d.faults[1] in lab.ACCESS_FAULTS
            assert d.faults[2] in lab.CLIENT_FAULTS
            assert set(d.passwords) == set(lab.BMS_USERS) and d.wrong_password not in d.passwords.values()
            assert d.asked_asset in d.serials and len(set(d.serials.values())) == len(d.serials)
            assert d.filter_line in (2, 3) and d.hidden_topic in d.plant_topics()
            assert all(mqtt.valid_topic_filter(t) and '+' not in t and '#' not in t for t in d.plant_topics())
            assert d.coap_word in lab.COAP_WORDS and d.coap_nonce.isalnum()

    def test_a_serial_number_drawn_twice_is_drawn_again(self, lab, monkeypatch):
        """The serial numbers were drawn one by one, and one project in 60 000 had two assets with the same.  Here
        the generator gives the same number three times."""
        stuck = [424242] * 3
        randint = lab.random.randint

        def drawn(low, high):
            if (low, high) == (100000, 999999) and stuck:
                return stuck.pop()
            return randint(low, high)

        monkeypatch.setattr(lab.random, 'randint', drawn)
        d = lab.Data.generate()
        assert not stuck                                                 # the three draws were made
        serials = list(d.serials.values())
        assert serials.count('SN-424242') == 1 and len(set(serials)) == len(serials) == len(lab.ASSETS)

    def test_addresses(self, lab, data):
        nets = [data.nets.plant, data.nets.office, data.nets.building, data.nets.site, data.nets.wan, data.nets.line2]
        assert len({str(n) for n in nets}) == 6
        for name in vars(data.ips):
            ip = getattr(data.ips, name)
            assert any(ip.ip in n for n in nets), name

    def test_certificates(self, lab, data):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_pem_x509_certificate(data.bms_cert.encode())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName)
        assert names == [f"bms.{lab.DOMAIN}"]
        for pem, cn in ((data.thermo3_cert, lab.IDENTITY_CN), (data.console_cert, lab.CONSOLE_CN),
                        (data.intruder_cert, lab.IDENTITY_CN)):
            subject = x509.load_pem_x509_certificate(pem.encode()).subject
            assert subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == cn
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())
        rogue = x509.load_pem_x509_certificate(data.rogue_cert.encode())
        intruder = x509.load_pem_x509_certificate(data.intruder_cert.encode())
        assert intruder.issuer == rogue.subject == ca.subject and rogue.public_key() != ca.public_key()


class TestTopology:
    def test_machines(self, lab):
        specs = lab.NetScheme._machine_specs
        assert set(lab.INIT_MACHINES) <= set(specs)
        for m in lab.INIT_MACHINES:
            assert specs[m]['privileged'] and specs[m]['entrypoint'] == '/sbin/init' and specs[m]['weight'] == 12
        assert specs['probe']['hidden'] and not specs['probe']['allow_connection']
        for m in ('plc', 'hvac', 'meter', 'cloud'):
            assert specs[m]['allow_connection'] is False
        # a network and a machine never share a name: both are attributes of the NetScheme
        assert not set(lab.NetScheme._topology) & set(specs)

    def test_router_in_every_network(self, lab):
        for net, machines in lab.NetScheme._topology.items():
            assert 'router' in machines, net
        assert 'office' not in [n for n, ms in lab.NetScheme._topology.items() if 'probe' in ms]


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        files = {m: _files(ops, m) for m in lab.NetScheme._machine_specs}
        conf = lab.MOSQUITTO_CONF_DIR
        for m, name in (('broker', 'plant'), ('bms', 'bms'), ('gw', 'site')):
            assert 'listener 1883' in files[m][f"{conf}/{name}.conf"]
            assert 'allow_anonymous true' in files[m][f"{conf}/{name}.conf"]
        assert files['bms'][f"{lab.FACTORY_CA}/ca.key"] == data.ca_key
        assert files['gw'][f"{lab.MOSQUITTO_CERTS}/cloud-ca.crt"] == data.cloud_ca_cert
        assert files['probe'][f"{lab.PROBE_DIR}/thermo3.key"] == data.thermo3_key
        assert mqtt.MQTT_PROBE_PATH in files['probe'] and mqtt.MQTT_PROBE_PATH in files['plc']
        for m in ('broker', 'bms', 'gw', 'cloud', 'legacy'):
            assert any('systemctl start mosquitto' in c for c in _cmds(ops, m, 1)), m
        assert any('simulate' in c for c in _cmds(ops, 'hvac'))
        assert any('brd +' in c for c in _cmds(ops, 'plc', 1))        # libcoap and a missing broadcast address
        assert any('coap-server -d' in c for c in _cmds(ops, 'plc', 1))
        assert any(data.coap_secret in c for c in _cmds(ops, 'plc', 2))
        assert any(data.firmware in c for c in _cmds(ops, 'broker', 2))
        assert any(data.stale_payload in c for c in _cmds(ops, 'broker', 2))
        assert any('systemctl start press-gateway panel' in c for c in _cmds(ops, 'kiosk', 2))
        # the hosts file: every name the questions use
        hosts = files['ops']['/etc/hosts']
        for name in (f"bms.{lab.DOMAIN}", f"plc.{lab.DOMAIN}", f"legacy.{lab.DOMAIN}", lab.CLOUD_HOST):
            assert name in hosts
        assert 'probe' not in hosts

    @pytest.mark.parametrize('faults', [('local_only', 'acl_read', 'same_id'), ('loopback', 'bad_password', 'case'),
                                        ('firewall', 'panel_topic', 'slash')])
    def test_line2_faults(self, lab, data, tmp_pub_dir, faults):
        d = lab.Data.from_json(data.to_json())
        d.faults = list(faults)
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        conf, acl = ns.legacy_conf(), ns.legacy_acl()
        press, panel = mqtt.parse_env_file(ns.press_env()), mqtt.parse_env_file(ns.panel_env())
        listeners = mqtt.config_values(conf, 'listener')
        assert listeners == {'local_only': [], 'loopback': ['1883 127.0.0.1'], 'firewall': ['1883']}[faults[0]]
        assert ('topic read line2/#' in acl.split('user panel')[0]) == (faults[1] == 'acl_read')
        assert (press['PASSWORD'] != d.line2_passwords['press']) == (faults[1] == 'bad_password')
        assert ('topic read line2/press\n' in acl) == (faults[1] == 'panel_topic')
        assert (press['CLIENT_ID'] == panel['CLIENT_ID']) == (faults[2] == 'same_id')
        assert mqtt.topic_matches(panel['TOPIC'], lab.PRESS_TOPIC) == (faults[2] == 'same_id')
        initial = _state_ops(ns, 'initial')
        assert any('nft -f' in c for c in _cmds(initial, 'legacy')) == (faults[0] == 'firewall')
        # the repaired files
        fixed_press, fixed_panel = mqtt.parse_env_file(ns.press_env(True)), mqtt.parse_env_file(ns.panel_env(True))
        assert mqtt.config_values(ns.legacy_conf(True), 'listener') == ['1883']
        assert fixed_press['PASSWORD'] == d.line2_passwords['press'] and fixed_press['CLIENT_ID'] != fixed_panel['CLIENT_ID']
        assert mqtt.topic_matches(fixed_panel['TOPIC'], lab.PRESS_TOPIC)
        assert 'topic write line2/#' in ns.legacy_acl(True) and 'topic read line2/#' in ns.legacy_acl(True)

    def test_solutions(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'solve_part3')
        unit = _files(ops, 'sensor')[f"/etc/systemd/system/{lab.SENSOR_UNIT}"]
        assert 'Restart=always' in unit and f'RestartSec={lab.RESTART_SEC}' in unit and '-r -t' in unit
        script = _files(ops, 'sensor')['/usr/local/bin/sensor-mqtt']
        assert f"-k {data.keepalive}" in script and '--will-retain' in script and data.sensor_id in script
        ops = _state_ops(ns, 'solve_part4')
        assert any("mosquitto_passwd -c -b /etc/mosquitto/passwd" in c for c in _cmds(ops, 'bms'))
        assert mqtt.acl_patterns(_files(ops, 'bms')['/etc/mosquitto/acl'])
        ops = _state_ops(ns, 'solve_part5')
        assert any(f'u{lab.CONSOLE_CN}' in c or lab.CONSOLE_CN in c for c in _cmds(ops, 'ops', 2))
        assert 'use_identity_as_username true' in _files(ops, 'bms')[f"{lab.MOSQUITTO_CONF_DIR}/tls.conf"]
        ops = _state_ops(ns, 'solve_part6')
        bridge = _files(ops, 'gw')[f"{lab.MOSQUITTO_CONF_DIR}/bridge.conf"]
        assert f'topic meters/# out 1 "" factory/{data.site}/' in bridge and f"remote_clientid {data.bridge_id}" in bridge

    def test_dashboard_publishes_nothing(self, lab, data, tmp_pub_dir):
        """`pattern write bms/%u/#` is for every account: the lines of dashboard refuse it its own subtree."""
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        for state in ('solve_part4', 'final'):
            acl = _files(_state_ops(ns, state), 'bms')['/etc/mosquitto/acl']
            dashboard = acl.split('user dashboard\n', 1)[1].split('\n\n', 1)[0]
            assert dashboard.splitlines() == ['topic read bms/#', 'topic deny bms/dashboard/#']
            assert 'pattern write bms/%u/#' in acl

    def test_final_is_the_union_of_the_parts(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())

        def flat(ops):
            return {(s, m, str(op) if isinstance(op, str) else (op.filename, op.content)) for (s, m), ol in ops.items()
                    for op in ol}

        union = set()
        for state in SOLVE_STATE.values():
            union |= flat(_state_ops(ns, state))
        assert flat(_state_ops(ns, 'final')) == union


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_nothing_done(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=set(), answers=None)
        assert _totals(grade) == (0, 0)

    def test_everything_done(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        assert _lost(grade) == set()
        assert _totals(grade) == (99, 12)
        assert _parts(grade) == POINTS

    @pytest.mark.parametrize('part', list(PARTS))
    def test_a_part_alone(self, lab, data, tmp_pub_dir, part):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=PARTS[part], answers=SOLVE_STATE[part])
        assert _parts(grade) == {p: (POINTS[p] if p == part else 0) for p in PARTS}

    @pytest.mark.parametrize('part', list(PARTS))
    def test_everything_but_a_part(self, lab, data, tmp_pub_dir, part):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=ALL_FEATURES - PARTS[part])
        assert _parts(grade) == {p: (FORM_POINTS[p] if p == part else POINTS[p]) for p in PARTS}

    def test_every_data_set(self, lab, tmp_pub_dir):
        for _ in range(6):
            d = lab.Data.generate()
            d.compute_post_generate()
            grade, _ = _simulate(lab, d, tmp_pub_dir)
            assert _totals(grade) == (99, 12) and _lost(grade) == set()

    def test_answers_only(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=set())
        assert _parts(grade) == FORM_POINTS

    @pytest.mark.parametrize('variant, removed, lost', [
        ('dashboard_writes', set(), {'bms_dashboard_cannot_write'}),
        ('bridge_no_remap', set(), {'bridge_out', 'bridge_in'}),
        ('line2_broker_only', {'line2'}, {'legacy_access', 'kiosk_clients', 'panel_receives'}),
        ('sensor_no_restart', set(), {'sensor_restarts'}),
        ('tls_no_san', set(), {'bms_tls_name'}),
        (None, {'bms_auth'}, {'bms_anonymous_refused', 'bms_bad_password_refused', 'bms_dashboard_reads',
                              'bms_dashboard_cannot_write', 'bms_thermo_writes_own', 'bms_thermo_cannot_write_other',
                              'bms_thermo_reads_setpoint', 'bms_thermo_cannot_read_other', 'bms_acl_pattern'}),
    ])
    def test_one_thing_wrong(self, lab, data, tmp_pub_dir, variant, removed, lost):
        features = (ALL_FEATURES - removed) | ({variant} if variant else set())
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=features)
        assert _lost(grade) == lost

    def test_other_answer_spellings(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        extra = _extra(grade, filter_temperature='+/+/+/temperature', filter_line=f'plant/line{data.filter_line}/+/#',
                       firmware=f'v{data.firmware}', version='2.0.21', qos2_packets='PUBREC, PUBREL, PUBCOMP',
                       dead_after=f'{data.keepalive * 3 // 2} s', reason_code='0x87')
        grade, _ = _simulate(lab, data, tmp_pub_dir, extra=extra)
        assert _lost(grade) == set()

    def test_wrong_answers(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        extra = _extra(grade, filter_temperature='plant/#', filter_line=f'plant/line{data.filter_line}/+/+',
                       qos2_packets='PUBLISH PUBACK', tls_port='1883')
        grade, _ = _simulate(lab, data, tmp_pub_dir, extra=extra)
        assert _lost(grade) == {'answer_filter_temperature', 'answer_filter_line', 'answer_qos2_packets',
                                'answer_tls_port'}

    def test_cheat_answers_fill_every_form(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        cheat = grade.get_cheat_answers('final')
        for q in forms:
            answers = json.loads(cheat[q.question_hash])
            assert set(answers) == {f['name'] for f in q.fields}, _text(q.title)
            for f in q.fields:
                if 'choices' in f:
                    assert answers[f['name']] in f['choices'], f['name']
                else:
                    assert re.fullmatch(f['regex'], answers[f['name']]), f['name']
        for part, state in SOLVE_STATE.items():
            if FORM_POINTS[part]:
                assert grade.get_cheat_answers(state), state


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


class TestTexts:
    def test_hashes_are_pinned(self, lab):
        source = _LAB_PATH.read_text()
        calls = re.findall(r'\.question_(?:form|text|dummy)\(', source)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', source)
        assert len(calls) == len(hashes) == len(set(hashes)) == 10

    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_values_of_the_instance_in_the_questions(self, lab, data, tmp_pub_dir, lang):
        grade, ns = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        text = "\n".join(_text(q.description, lang) for q in grade.get_questions_ordered())
        for value in (data.notice, data.sensor_id, str(data.keepalive), data.site_password, data.bridge_id,
                      data.asked_asset, data.owner, data.coap_name, data.coap_nonce, *data.passwords.values(),
                      data.line2_passwords['admin'], str(data.expiry)):
            assert value in text, value
        # the instructor's view: the solutions
        for value in (data.hidden_topic, data.firmware, data.serials[data.asked_asset], data.coap_secret):
            assert value in text, value

    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_passwords_of_line2_in_the_statement(self, lab, tmp_pub_dir, lang):
        """The fault bad_password is repaired with the password of `press`: the student must be given it."""
        from SRE.instructor_text import keep_fragments
        data = lab.Data.generate()
        data.compute_post_generate()
        assert 'bad_password' in lab.ACCESS_FAULTS + lab.CLIENT_FAULTS
        data.faults[-1] = 'bad_password'
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        statement = keep_fragments(_text(grade.get_questions_ordered()[7].description, lang), instructor=False, hints=0)
        for user, password in data.line2_passwords.items():
            assert f'`{user}`' in statement and password in statement, user

    def test_written_in_french_first(self, lab):
        assert lab.default_language == 'fr' and set(lab._TRANSLATIONS) == {'en'}
        assert _text(lab.title, 'fr').startswith('MQTT : ') and _text(lab.title, 'en').startswith('MQTT: ')

    def test_student_view_hides_the_solutions(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        from SRE.instructor_text import strip_instructor
        text = "\n".join(strip_instructor(_text(q.description)) for q in grade.get_questions_ordered())
        for value in (data.hidden_topic, data.firmware, data.serials[data.asked_asset], data.coap_secret,
                      data.coap_word):
            assert value not in text, value

    def test_english_identifiers(self, lab):
        for name in [*lab.NetScheme._machine_specs, *lab.NetScheme._topology, *SOLVE_STATE.values(), 'final']:
            assert re.fullmatch(r'[a-z][a-z0-9_]*', name), name


# ---------------------------------------------------------------------------
# replay of two real evaluations (s13, 2026-11-28)
# ---------------------------------------------------------------------------


class TestReplay:
    """The outputs the grader read on s13 (tests/mock_data/mqtt/<kind>.json, written by an extraction of
    the evaluation archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    stdout}}}): an untouched project, and another one after `final` (its third evaluation)."""

    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            return captured['outputs'][f"{machine} {step}"][command], 0

        return data, output

    def test_untouched(self, lab, tmp_pub_dir):
        data, output = self._replay(lab, 'untouched')
        grade, _ = _simulate(lab, data, tmp_pub_dir, answers=None, outputs=output)
        assert _totals(grade) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        data, output = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs=output)
        assert _lost(grade) == set() and _totals(grade) == (99, 12)
