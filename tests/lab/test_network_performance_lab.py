"""The network performance lab (lab/sre/_DRAFT_misc/network-performance.py) without Docker: its data, its
topology, its states, its helpers, and its grading through the multi-pass grade() like run_tests() does.
The real outputs of two evaluations on s14 (an untouched project, then the same project after `final`) are
replayed from tests/mock_data/network_performance/, as they are and edited (one machine configured
otherwise) to check what each grade element depends on.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import tc  # noqa: E402
import tcp  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'network-performance.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'network_performance'
TC_MOCK = _REPO / 'tests' / 'mock_data' / 'tc'

PARTS = {'part1': 7, 'part2': 13, 'part3': 10, 'part4': 12}
BONUS = {'buffers_persistent': 2, 'bbr_persistent': 1, 'sqm_download': 2}
CHOICES = {'path_bottleneck': 2, 'bdp_upload_limit': 1, 'why_bbr': 1, 'sqm_where': 1}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('network_performance_lab_under_test', _LAB_PATH)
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


def _captured(kind):
    return json.loads((MOCK / f'{kind}.json').read_text())


def _data_of(lab, captured):
    """The Data of a capture (`sre cat --json` gives its fields, without the type wrapper)."""
    return lab.Data.from_json(json.dumps({'__type__': f"{lab.Data.__module__}.{lab.Data.__qualname__}",
                                          'data': json.loads(captured['data'])}))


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
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops):
    return {(m, op.filename): (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for (s, m), op_list in ops.items() for op in op_list if not isinstance(op, str)}


class Replay:
    """The outputs of a captured evaluation, *overrides* = {(machine, command prefix): (stdout, code)} in
    front of them; the commands the capture does not know are answered ('', 1) and listed in *missing*."""

    def __init__(self, captured, overrides=None):
        self.table = captured['outputs']
        self.overrides = overrides or {}
        self.missing = []

    def __call__(self, machine, command, step):
        for (m, prefix), value in self.overrides.items():
            if m == machine and command.startswith(prefix):
                return value
        try:
            out, code = self.table[f"{machine} {step}"][command]
            return out, code
        except KeyError:
            self.missing.append((machine, step, command))
            return '', 1


def _simulate(lab, data, outputs, answers=None):
    """run_tests() without containers: grade() once per step, the tests of each step answered by *outputs*
    (machine, command, step) → (stdout, code); the warnings of a step are recorded by the pass of that
    step, as in run_tests()."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._answers = dict(answers or {})
    grade.step = 0
    while grade.step <= grade.max_step:     # the loop of run_tests(): its last pass sees every result
        grade.reset_before_grade()
        grade.grade()
        grade.step += 1
        for (m, s), cmds in grade.get_tests().items():
            if s == grade.step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _registered(grade):
    return {(m, s, key[0]) for (m, s), cmds in grade.get_tests().items() for key in cmds}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()

    def test_draws(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            assert d.bottleneck in ('link1', 'link2')
            assert d.other_rate_mbit >= 2 * d.rate_mbit
            assert {d.link_rate('link1'), d.link_rate('link2')} == {d.rate_mbit, d.other_rate_mbit}
            # part 2: the initial buffers limit the throughput, the reference ones are at least 2 × BDP
            assert d.bdp_bytes() > 1.2 * lab.INITIAL_MAX
            assert d.buffer_max() >= 2 * d.bdp_bytes() and d.buffer_max() % 65536 == 0
            # part 3: a loss-based TCP stays far below the rate BBR is asked for
            assert d.mathis_mbit() * 1e6 < 0.5 * lab.goodput(d.rate3_mbit)
            assert lab.BBR_MIN * lab.goodput(d.rate3_mbit) > 1.5 * d.mathis_mbit() * 1e6
            # part 4: the bloated buffer dwarfs the idle RTT and the latency threshold
            assert d.up_buffer_ms >= 10 * d.dsl_rtt_ms()
            assert 0.5 * d.up_buffer_ms > 3 * lab.SQM_LATENCY_MS
            assert 0.5 * d.down_buffer_ms > lab.SQM_DOWN_LATENCY_MS
            # every rate shaped stays well below the VDE switches (about 45 Mbit/s)
            assert max(d.other_rate_mbit, d.rate3_mbit, d.down_mbit) <= 30

    def test_addresses(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            for side_a, side_b in lab._LINK_ENDS:
                a, b = getattr(d.ips, side_a), getattr(d.ips, side_b)
                assert a != b and a.network == b.network
            for net, machines in lab._IP_TOPOLOGY.items():
                for m in machines:
                    name = m if sum(m in ms for ms in lab._IP_TOPOLOGY.values()) == 1 else f"{m}_{net}"
                    assert getattr(d.ips, name) in getattr(d.nets, net)
            subnets = {str(getattr(d.nets, names[0])) for names in lab._SUBNETS.values()}
            assert len(subnets) == len(lab._SUBNETS)
            assert d.ips.client_h == d.ips.client and d.ips.isp_h_dslb_h == d.ips.isp_dslb

    def test_emulation(self, lab, data):
        d = data
        assert d.emulation('link3')['eth1'][1] == d.loss3_pct and d.emulation('link3')['eth0'][1] == 0
        assert d.emulation('dsl') == {'eth1': (d.dsl_delay_ms, 0, d.up_mbit, d.up_buffer_ms),
                                      'eth0': (d.dsl_delay_ms, 0, d.down_mbit, d.down_buffer_ms)}
        assert d.emulation(d.bottleneck)['eth1'][2] == d.rate_mbit


class TestModule:
    def test_attributes(self, lab):
        assert lab.default_language == 'en'
        assert not hasattr(lab, "container_engines")   # Podman too: its setup loads tcp_bbr at boot
        assert lab.export_kathara_project is False
        assert set(lab._TRANSLATIONS) == {'fr'}

    def test_title_and_state_in_french(self, lab):
        assert lab.title.resolve('en').startswith('Network performance: ')
        assert lab.title.resolve('fr').startswith('Performances réseau : ')
        final = lab.NetScheme.final._sre_state_description
        assert final.resolve('en').startswith('Reference solution: ')
        assert final.resolve('fr').startswith('Solution de référence : ')

    def test_topology(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        names = set(ns.get_machine_names())
        assert len(names) == 28
        assert {m.name for m in ns.get_visibles_machines()} == set(lab.VISIBLE)
        for box in lab.EMULATORS:
            assert lab._FULL_SPECS[box]['hidden'] and not lab._FULL_SPECS[box]['allow_connection']
        assert lab._FULL_SPECS['client']['bridged'] and not lab._FULL_SPECS['client_h'].get('bridged')
        assert lab._FULL_SPECS['client_h']['x11_host'] is False

    def test_formulas(self, lab):
        assert lab.goodput(10) == pytest.approx(10e6 * 1448 / 1514)
        # MSS 1448, RTT 80 ms, 1 %: about 1.8 Mbit/s (the example of the course)
        assert lab.mathis_bps(80, 1) == pytest.approx(1.77e6, rel=0.01)
        assert lab.burst_bytes(2) == 4 * 1514 and lab.burst_bytes(30) == 15000


class TestStates:
    def test_initial(self, lab, data):
        d = data
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        for box in lab.EMULATORS:
            for name in (box, box + '_h'):
                cmds = _cmds(ops, name)
                assert cmds.count('ip link set eth0 up; ip link set eth1 up; ip link add br0 type bridge; '
                                  'ip link set eth0 master br0; ip link set eth1 master br0; ip link set br0 up') == 1
                for dev, (delay, loss, rate, latency) in d.emulation(box).items():
                    assert any(c.startswith(f"tc qdisc add dev {dev} root handle 1: netem delay {delay}ms")
                               for c in cmds)
                    assert any(c.startswith(f"tc qdisc add dev {dev} parent 1:1 handle 10: tbf rate {rate}mbit ")
                               and c.endswith(f"latency {latency}ms") for c in cmds)
        initial = tcp.sysctl_cmd({lab.RMEM: lab.INITIAL_BUFFERS, lab.WMEM: lab.INITIAL_BUFFERS})
        for m in ('client', 'server', 'client_h', 'server_h'):
            assert initial in _cmds(ops, m)
        assert initial not in _cmds(ops, 'nas')
        for m in ('server_h', 'backup_h', 'speedtest_h'):
            assert f"iperf3 -s -D -p {lab.GRADE_PORT} >/dev/null 2>&1" in _cmds(ops, m)
        hosts = _files(ops)[('client', '/etc/hosts')]
        assert f"{d.ips.isp_wan1b.ip}\tisp_wan1b\tisp_wan1b.{lab.DOMAIN}\tisp\tisp.{lab.DOMAIN}" in hosts
        assert f"{d.ips.isp_isplan.ip}\tisp_isplan\tisp_isplan.{lab.DOMAIN}\n" in hosts
        assert f"{d.ips.server.ip}\tserver\tserver.{lab.DOMAIN}" in hosts
        assert ('client_h', '/etc/hosts') not in _files(ops)

    def test_final(self, lab, data):
        d = data
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        ops = _state_ops(ns, 'final')
        m = d.buffer_max()
        for h in ('client', 'server'):
            assert tcp.sysctl_cmd({lab.RMEM: f"4096 131072 {m}", lab.WMEM: f"4096 16384 {m}"}) in _cmds(ops, h)
            conf = tcp.parse_sysctl_conf(_files(ops)[(h, lab.SYSCTL_FILE)])
            assert conf == {lab.RMEM: f"4096 131072 {m}", lab.WMEM: f"4096 16384 {m}"}
        assert tcp.parse_sysctl_conf(_files(ops)[('nas', lab.SYSCTL_FILE)]) == {lab.CC: 'bbr'}
        cpe = _cmds(ops, 'cpe')
        assert f"tc qdisc replace dev eth1 root cake bandwidth {int(d.up_mbit * 900)}kbit" in cpe
        assert f"tc qdisc replace dev ifb0 root cake bandwidth {int(d.down_mbit * 900)}kbit" in cpe


# ---------------------------------------------------------------------------
# helpers of the grading
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_shaper_of_the_captures(self, lab):
        final, untouched = _captured('final'), _captured('untouched')
        d = _data_of(lab, final)
        model = tc.parse_tc_dump(final['outputs']['cpe 1'][tc.TC_DUMP_CMD][0])
        assert lab.shaper_rate(model, 'eth1') == pytest.approx(d.up_mbit * 0.9e6)
        assert tc.ingress_redirect_devices(model, 'eth1') == ['ifb0']
        assert lab.shaper_rate(model, 'ifb0') == pytest.approx(d.down_mbit * 0.9e6)
        assert lab.has_aqm(model, 'eth1') and lab.has_aqm(model, 'ifb0')
        # untouched: the default fq_codel of the image (handle 0:) is neither a shaper nor an AQM set up
        model = tc.parse_tc_dump(untouched['outputs']['cpe 1'][tc.TC_DUMP_CMD][0])
        assert lab.shaper_rate(model, 'eth1') is None and not lab.has_aqm(model, 'eth1')
        assert tc.ingress_redirect_devices(model, 'eth1') == []

    def test_shaper_kinds(self, lab):
        full = tc.parse_tc_dump((TC_MOCK / 'dump_full.txt').read_text())
        assert lab.shaper_rate(full, 'v2') == 10e6 and lab.has_aqm(full, 'v2')       # htb + fq_codel leaves
        assert lab.shaper_rate(full, 'v6') == 2e6 and lab.has_aqm(full, 'v6')        # tbf + fq_codel child
        assert lab.shaper_rate(full, 'v1') == 1e6 and not lab.has_aqm(full, 'v1')    # tbf alone
        assert lab.shaper_rate(full, 'ifb0') == 50e6                                 # cake
        assert lab.shaper_rate(full, 'v0') is None                                   # netem
        variants = tc.parse_tc_dump((TC_MOCK / 'dump_variants.txt').read_text())
        assert lab.shaper_rate(variants, 'p4') is None and lab.has_aqm(variants, 'p4')   # cake unlimited
        assert lab.has_aqm(variants, 'v4') and lab.shaper_rate(variants, 'v4') is None   # codel alone
        assert lab.shaper_rate(variants, 'nothing') is None and not lab.has_aqm(variants, 'nothing')

    def test_numbers(self, lab):
        assert lab._num(7.0) == '7' and lab._num(7.65) == '7.7' and lab._num(0.5) == '0.5'
        assert lab._dec(7.65) == {'en': '7.7', 'fr': '7,7'} and lab._dec(7.0) == {'en': '7', 'fr': '7'}
        assert lab._dec(0.0123, 3) == {'en': '0.012', 'fr': '0,012'}
        assert lab._max_of('4096\t131072\t6291456') == 6291456 and lab._max_of('x') == 0 and lab._max_of(None) == 0


# ---------------------------------------------------------------------------
# grading: the evaluations of s14 replayed
# ---------------------------------------------------------------------------


class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        captured = _captured('untouched')
        outputs = Replay(captured)
        grade = _simulate(lab, _data_of(lab, captured), outputs)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert outputs.missing == []
        # no BBR, no ingress shaping: the replication and the download are not measured
        assert not any(m == 'nas_h' and s == 4 for m, s, _ in _registered(grade))
        assert not any('-R -J' in c for m, s, c in _registered(grade) if m == 'laptop_h')

    def test_final(self, lab, tmp_pub_dir):
        captured = _captured('final')
        outputs = Replay(captured)
        grade = _simulate(lab, _data_of(lab, captured), outputs, answers=captured['answers'])
        assert _lost(grade) == set()
        assert _totals(grade) == (sum(PARTS.values()), sum(BONUS.values())) == tuple(captured['total'])
        assert outputs.missing == []
        assert grade.get_errors() == []

    def test_texts_in_french(self, lab, tmp_pub_dir):
        """The final evaluation read in French: the session, the elements with their numbers written with a
        decimal comma, no element left in English; the English keeps the point."""
        captured = _captured('final')
        d = _data_of(lab, captured)
        grade = _simulate(lab, d, Replay(captured), answers=captured['answers'])
        session = grade.get_questions_ordered()[0]
        assert session.title.resolve('en') == 'Network performance: this session'
        assert session.title.resolve('fr') == 'Performances réseau : cette séance'
        assert '**Comment travailler.**' in session.description.resolve('fr')
        goodput = lab._num(round(lab.goodput(d.rate_mbit) / 1e6, 1))
        assert '.' in goodput
        upload = {str(e.title): e for e in grade.get_grade_list()}['goodput_upload'].description
        assert f" % of {goodput} Mbit/s (measured: " in upload.resolve('en')
        assert f" % de {goodput.replace('.', ',')} Mbit/s (mesuré : " in upload.resolve('fr')
        for e in grade.get_grade_list():
            en, fr = e.description.resolve('en'), e.description.resolve('fr')
            assert fr != en and not re.search(r'\d\.\d', fr), fr
            assert not re.search(r'\b(measured|of|bonus:)\s', fr), fr

    def test_solutions_in_french(self, lab, tmp_pub_dir):
        """In instructor mode the solutions give the numbers of the instance with a decimal comma in French."""
        captured = _captured('final')
        d = _data_of(lab, captured)
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        try:
            grade = _simulate(lab, d, Replay(captured), answers=captured['answers'])
        finally:
            marker.unlink()
        en = "\n".join(q.description.resolve('en') for q in grade.get_questions_ordered())
        fr = "\n".join(q.description.resolve('fr') for q in grade.get_questions_ordered())
        mathis = lab._num(d.mathis_mbit(), 2)
        assert f"**{mathis} Mbit/s**" in en and f"**{mathis.replace('.', ',')} Mbit/s**" in fr
        assert "**Pour l'enseignant.** Les valeurs de cette instance :" in fr
        assert "Évaluation : `mathis_answer` (3 points, à 25 % près)" in fr
        assert f"√{lab._num(d.loss3_pct / 100, 3).replace('.', ',')} ≈" in fr

    def test_cheat_answers_are_the_captured_ones(self, lab, tmp_pub_dir):
        captured = _captured('final')
        grade = _simulate(lab, _data_of(lab, captured), Replay(captured))
        cheat = grade.get_cheat_answers('final')
        assert {k: json.loads(v) for k, v in cheat.items()} == {k: json.loads(v) for k, v in captured['answers'].items()}

    def test_parts_and_scopes(self, lab, tmp_pub_dir):
        captured = _captured('final')
        grade = _simulate(lab, _data_of(lab, captured), Replay(captured), answers=captured['answers'])
        parts = {}
        for e in grade.get_grade_list():
            if not e.bonus:
                parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == PARTS
        assert {str(e.title): e.max_grade for e in grade.get_grade_list() if e.bonus} == BONUS
        assert {str(e.title): e.max_grade for e in grade.get_grade_list()
                if e.scope == params.EXO_EVAL_SCOPE} == CHOICES

    def test_no_answer(self, lab, tmp_pub_dir):
        captured = _captured('final')
        grade = _simulate(lab, _data_of(lab, captured), Replay(captured))
        answers = {'path_rtt_isp', 'path_rtt_server', 'path_capacity', 'path_bottleneck', 'path_other_capacity',
                   'bdp_answer', 'bdp_upload_limit', 'mathis_answer', 'why_bbr', 'sqm_idle_rtt', 'sqm_loaded_rtt',
                   'sqm_buffer', 'sqm_where'}
        assert _lost(grade) == answers


class TestDependencies:
    """The final evaluation with one machine configured otherwise: only its elements change."""

    @staticmethod
    def _grade(lab, overrides, answers=True):
        captured = _captured('final')
        outputs = Replay(captured, overrides)
        grade = _simulate(lab, _data_of(lab, captured), outputs, answers=captured['answers'] if answers else None)
        return grade, outputs

    def test_nas_without_bbr(self, lab, tmp_pub_dir):
        grade, _ = self._grade(lab, {('nas', 'sysctl -n net.ipv4.tcp_congestion_control'): ('cubic\n', 0)})
        assert _lost(grade) == {'bbr_default', 'bbr_goodput'}
        assert not any(m == 'nas_h' and s == 4 for m, s, _ in _registered(grade))
        assert any(m == 'nas_h' and s == 2 and c.endswith('net.ipv4.tcp_congestion_control=cubic')
                   for m, s, c in _registered(grade))

    def test_client_receive_buffer_left_small(self, lab, tmp_pub_dir):
        grade, _ = self._grade(lab, {('client', 'sysctl -n net.ipv4.tcp_rmem'): ('4096\t16384\t32768\n', 0)})
        # the download measured on the capture was fast, but the buffer that counts was not raised
        assert _lost(grade) == {'buffers_download', 'goodput_download'}
        assert _grades(grade)['buffers_download'] == (1, 2)

    def test_refused_sysctl_value(self, lab, tmp_pub_dir):
        grade, _ = self._grade(lab, {('server', 'sysctl -n net.ipv4.tcp_wmem'): ('4096 16384 1M\n', 0)})
        assert _lost(grade) == {'buffers_download', 'goodput_download'}
        assert [e.resolve("en") for _, e in grade.get_errors()] == [
            "net.ipv4.tcp_wmem of server not reproduced on the mirror: '4096 16384 1M'"]
        applied = [c for m, s, c in _registered(grade) if m == 'server_h' and s == 2 and 'sysctl -w' in c]
        assert len(applied) == 1 and 'tcp_wmem' not in applied[0]

    def test_slow_upload(self, lab, tmp_pub_dir):
        slow = json.dumps({'end': {'sum_received': {'bits_per_second': 3e6, 'bytes': 1, 'seconds': 5},
                                   'sum_sent': {'retransmits': 0}}})
        prefix = 'timeout 11 iperf3 -c '
        grade, _ = self._grade(lab, {('client_h', prefix): (slow, 0)})
        assert _lost(grade) == {'goodput_upload', 'goodput_download'}

    def test_cpe_untouched(self, lab, tmp_pub_dir):
        untouched = _captured('untouched')['outputs']['cpe 1']
        grade, _ = self._grade(lab, {('cpe', tc.TC_DUMP_CMD): (untouched[tc.TC_DUMP_CMD][0], 0),
                                     ('cpe', tc.IFB_LINKS_CMD): (untouched[tc.IFB_LINKS_CMD][0], 0)})
        assert _lost(grade) == {'sqm_rate', 'sqm_aqm', 'sqm_latency', 'sqm_goodput', 'sqm_download'}
        assert not any('-R -J' in c for m, s, c in _registered(grade) if m == 'laptop_h')

    def test_persistence_missing(self, lab, tmp_pub_dir):
        grade, _ = self._grade(lab, {('client', tcp.SYSCTL_CONF_CMD): ('', 0),
                                     ('nas', tcp.SYSCTL_CONF_CMD): ('===FILE /etc/sysctl.d/x.conf\n'
                                                                    'net.ipv4.tcp_congestion_control = cubic\n', 0)})
        assert _lost(grade) == {'buffers_persistent', 'bbr_persistent'}
        assert _grades(grade)['buffers_persistent'] == (1, 2)

    @pytest.mark.parametrize('field, value, element', [
        ('rtt_server', '200', 'path_rtt_server'), ('capacity', '30', 'path_capacity'),
        ('segment', 'dc-server', 'path_bottleneck'), ('bdp', '1', 'bdp_answer'), ('mathis', '9', 'mathis_answer'),
        ('loaded_rtt', '20', 'sqm_loaded_rtt'), ('buffer', '2000', 'sqm_buffer'), ('sqm_where', 'C', 'sqm_where'),
    ])
    def test_wrong_answer(self, lab, tmp_pub_dir, field, value, element):
        captured = _captured('final')
        answers = {}
        for q_hash, text in captured['answers'].items():
            fields = json.loads(text)
            if field in fields:
                fields[field] = value
            answers[q_hash] = json.dumps(fields)
        grade = _simulate(lab, _data_of(lab, captured), Replay(captured), answers=answers)
        assert _lost(grade) == {element}

    def test_decimal_comma_accepted(self, lab, tmp_pub_dir):
        captured = _captured('final')
        answers = {}
        for q_hash, text in captured['answers'].items():
            fields = json.loads(text)
            if 'capacity' in fields:
                fields['capacity'] = fields['capacity'].replace('.', ',')
            answers[q_hash] = json.dumps(fields)
        grade = _simulate(lab, _data_of(lab, captured), Replay(captured), answers=answers)
        assert _lost(grade) == set()
