"""The BGP lab (lab/sre/_DRAFT_misc/bgp.py) without Docker: its data, the FRR files of `initial`, the
cumulative solve states (solve_partN applies the parts 1 to N, `final` = solve_part8), the parts and their
points, the cheat answers of each state, the course identical for two instances, and the real outputs of
evaluations on x04 (Docker, netdev13 1.38, FRR 10.3) replayed through the multi-pass grade() like
run_tests() does (tests/mock_data/bgp/: untouched, `final`, and each solve state).
"""
import copy
import datetime
import importlib.util
import json
import random
import re
import string
import subprocess
import sys
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'bgp.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'bgp'

POINTS = {'part1': 5, 'part2': 11, 'part3': 10, 'part4': 11, 'part5': 7, 'part6': 7, 'part7': 9, 'part8': 8}
BONUS = {'ebgp_md5_bonus': 'part2', 'client_community_bonus': 'part7'}
PARTS = list(POINTS)
STATES = [f'solve_part{n}' for n in range(1, 9)]
# the elements graded on the forms: the points `final` loses without its cheat answers
FORM_POINTS = 24


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('bgp_lab_under_test', _LAB_PATH)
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


def _cmds(ops, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _vtysh(ops, machine):
    """The single vtysh configuration session a state registers on *machine* ('' when none)."""
    sessions = [c for c in _cmds(ops, machine) if c.startswith('vtysh ')]
    assert len(sessions) <= 1, f"{machine}: {len(sessions)} vtysh sessions"
    return sessions[0] if sessions else ''


def _simulate(lab, data, outputs, answers='final'):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state whose cheat answers fill the forms (None: no answer)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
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


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _parts(grade):
    """{part: [points, max, bonus, bonus max]}."""
    parts = {}
    for e in grade.get_grade_list():
        row = parts.setdefault(str(e.grade_part), [0, 0, 0, 0])
        k = 2 if e.bonus else 0
        row[k] += e.grade
        row[k + 1] += e.max_grade
    return parts


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()

    def test_draws(self, lab):
        random.seed(7)
        for _ in range(40):
            d = lab.Data.generate()
            assert d.local_pref in (150, 200, 250, 300) and d.prepend in (2, 3)
            assert 5 <= d.keepalive <= 20 and 100 <= d.cust_tag <= 999
            assert len(d.md5_key) == 12 and set(d.md5_key) <= set(string.ascii_letters + string.digits)
            block = d.nets.as1_block
            assert block.prefixlen == 22 and block.is_private
            for net in (d.nets.net1, d.nets.net3, d.nets.l12, d.nets.l23, d.nets.loops):
                assert net.subnet_of(block)
            assert d.ips.lo1.ip < d.ips.lo2.ip < d.ips.lo3.ip
            assert all(lo.ip in d.nets.loops for lo in (d.ips.lo1, d.ips.lo2, d.ips.lo3))
            drawn = [block, d.nets.neta, d.nets.netb, d.nets.net4, d.nets.la, d.nets.lb, d.nets.lab, d.nets.lai,
                     d.nets.lbi, d.nets.l34]
            assert all(n.is_private for n in drawn)
            assert not any(a.overlaps(b) for i, a in enumerate(drawn) for b in drawn[i + 1:])
            assert not any(n.overlaps(lab.EXT_PUBLIC) for n in drawn)

    def test_the_course_examples_stay_out_of_the_draws(self, lab, ns):
        """The course quotes AS 64512 / 64513, 192.0.2.0/24 and 198.51.100.0/24 (rule 4): never an AS of the
        lab, never in the RFC 1918 ranges the networks are drawn from, nor the fixed 203.0.113.0/24."""
        text = ns.informations.resolve('fr')
        assert '64512' in text and '198.51.100.0/24' in text and '192.0.2.1' in text
        assert not {64512, 64513} & set(lab.AS_OF.values())
        rfc1918 = [IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
        for example in (IPv4Network('192.0.2.0/24'), IPv4Network('198.51.100.0/24')):
            assert not any(example.overlaps(n) for n in rfc1918 + [lab.EXT_PUBLIC])


# ---------------------------------------------------------------------------
# initial
# ---------------------------------------------------------------------------


class TestInitial:
    def test_frr_files_on_every_router(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        for router in lab.ROUTER_IFACES:
            files = _files(ops, router)
            assert {'/etc/frr/daemons', '/etc/frr/vtysh.conf', '/etc/frr/frr.conf'} <= set(files)
            assert 'systemctl start frr' in _cmds(ops, router)
            daemons = files['/etc/frr/daemons']
            assert daemons.startswith('# /etc/frr/daemons -- written by the lab: bgpd')
            assert ('ospfd=yes' in daemons) == (router in lab.AS1_ROUTERS)

    def test_only_r1_and_the_providers_start_with_bgp(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        conf = {r: _files(ops, r)['/etc/frr/frr.conf'] for r in lab.ROUTER_IFACES}
        assert f"ip route {data.nets.as1_block} blackhole" in conf['r1']
        assert 'router bgp 65001' in conf['r1'] and f"  network {data.nets.as1_block}" in conf['r1']
        for r in ('r2', 'r3', 'r4'):
            assert 'router bgp' not in conf[r]
        for r in ('ispa', 'ispb', 'inet'):
            assert 'bgp bestpath compare-routerid' in conf[r] and 'no bgp ebgp-requires-policy' in conf[r]
        assert f"neighbor {data.ips.r3_lb.ip} remote-as 65001" in conf['ispb']


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_the_states(self, lab):
        names = [n for n in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, n), '_is_sre_state', False)]
        assert set(STATES) | {'initial', 'final'} <= set(names)
        for name in STATES + ['final']:
            method = getattr(lab.NetScheme, name)
            assert method._sre_state_user_allowed is False
            description = method._sre_state_description
            texts = {lang: description.resolve(lang) for lang in ('fr', 'en', 'de')}
            assert len(set(texts.values())) == 3, texts

    def test_solve_part1_configures_nothing(self, ns):
        assert not [c for c in _cmds(_state_ops(ns, 'solve_part1')) if c.startswith('vtysh')]

    def test_the_policy_is_lifted_before_the_peer_is_declared(self, ns, data):
        r3 = _vtysh(_state_ops(ns, 'solve_part2'), 'r3')
        assert r3.index('no bgp ebgp-requires-policy') < r3.index(f"neighbor {data.ips.ispb_lb.ip} remote-as 65200")
        assert f"password {data.md5_key}" in r3
        assert f"neighbor {data.ips.r3_lb.ip} password {data.md5_key}" in _vtysh(_state_ops(ns, 'solve_part2'), 'ispb')

    @pytest.mark.parametrize('n', range(1, 9))
    def test_each_solve_state_applies_the_parts_up_to_its_own(self, ns, data, n):
        ops = _state_ops(ns, f'solve_part{n}')
        cfg = {r: _vtysh(ops, r) for r in ('r1', 'r2', 'r3', 'r4', 'ispb')}
        k, hold = data.keepalive, 3 * data.keepalive
        lo1, lo3 = data.ips.lo1.ip, data.ips.lo3.ip
        assert (f"neighbor {data.ips.ispb_lb.ip} remote-as 65200" in cfg['r3']) == (n >= 2)
        assert (f"bgp router-id {data.ips.lo2.ip}" in cfg['r2']) == (n >= 3)
        assert (f"neighbor {data.ips.ispb_lb.ip} timers {k} {hold}" in cfg['r3']) == (n >= 4)
        assert ('set as-path prepend' in cfg['r1']) == (n >= 5)
        assert (f"ip prefix-list TO-ISPB seq 5 permit {data.nets.as1_block}" in cfg['r3']) == (n >= 6)
        assert (f"ip prefix-list TO-ISPA seq 10 permit {data.nets.net4}" in cfg['r1']) == (n >= 7)
        assert (cfg['r4'] != '') == (n >= 7)
        assert ('route-reflector-client' in cfg['r2']) == (n == 8)
        # the full mesh of part 3 up to solve_part7, the reflector of part 8 without any r1-r3 session
        assert (f"neighbor {lo3} remote-as 65001" in cfg['r1']) == (3 <= n <= 7)
        assert (f"neighbor {lo1} remote-as 65001" in cfg['r3']) == (3 <= n <= 7)

    @pytest.mark.parametrize('name', STATES + ['final'])
    def test_the_ibgp_routers_wait_for_ospf_first(self, ns, data, name):
        """From part 3 on, r1, r2 and r3 wait for their OSPF routes to the two other loopbacks before their
        vtysh session (an iBGP configured before OSPF converges came up 95 s after solve_part3 on s01)."""
        ops = _state_ops(ns, name)
        loopbacks = {'r1': data.ips.lo1.ip, 'r2': data.ips.lo2.ip, 'r3': data.ips.lo3.ip}
        for router in ('r1', 'r2', 'r3'):
            cmds = _cmds(ops, router)
            waits = [c for c in cmds if c.startswith('i=0; until ')]
            if name in ('solve_part1', 'solve_part2'):
                assert waits == []
                continue
            assert len(waits) == 1 and cmds.index(waits[0]) < cmds.index(_vtysh(ops, router))
            for other, lo in loopbacks.items():
                assert (f"ip -4 route show {lo}/32 | grep -q via" in waits[0]) == (other != router)
        assert not [c for c in _cmds(ops, 'r4') if c.startswith('i=0; until ')]

    @pytest.mark.parametrize('routes, sleeps', [(True, 0), (False, 59)])
    def test_the_wait_ends_with_the_routes_or_after_60_s(self, ns, tmp_path, routes, sleeps):
        """The loop run by sh with stand-ins of ip (the routes there or not) and sleep (counts its calls):
        no sleep when the routes are there, else 60 checks 1 s apart."""
        bin_dir = tmp_path / 'bin'
        bin_dir.mkdir()
        route = 'echo "$4 via 10.0.0.1 dev eth1 proto ospf metric 20"' if routes else 'true'
        (bin_dir / 'ip').write_text(f"#!/bin/sh\n{route}\n")
        (bin_dir / 'sleep').write_text(f"#!/bin/sh\necho x >> {tmp_path / 'slept'}\n")
        for f in bin_dir.iterdir():
            f.chmod(0o755)
        env = {'PATH': f"{bin_dir}:/usr/bin:/bin"}
        subprocess.run(['sh', '-c', ns._ospf_wait_cmd('r1')], env=env, check=True, timeout=30)
        slept = tmp_path / 'slept'
        assert (len(slept.read_text().splitlines()) if slept.exists() else 0) == sleeps

    def test_timers_and_password_in_the_session_that_declares_the_peer(self, ns, data):
        r3 = _vtysh(_state_ops(ns, 'final'), 'r3')
        peer = data.ips.ispb_lb.ip
        assert r3.index(f"neighbor {peer} remote-as") < r3.index(f"neighbor {peer} timers")

    def test_final_is_solve_part8(self, ns):
        assert _cmds(_state_ops(ns, 'final')) == _cmds(_state_ops(ns, 'solve_part8'))

    def test_english_descriptions_in_the_configurations(self, ns):
        cmds = ' '.join(_cmds(_state_ops(ns, 'final')))
        assert 'FAI-' not in cmds and 'description ISP-AS65001' in cmds


# ---------------------------------------------------------------------------
# grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = _parts(grade)
        assert {p: v[1] for p, v in parts.items()} == POINTS
        assert {str(e.title): str(e.grade_part) for e in grade.get_grade_list() if e.bonus} == BONUS
        assert sum(POINTS.values()) == 68

    def test_untouched_is_zero(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing, answers=None)) == (0, 0)

    def test_titles_are_english_keys(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        titles = [str(e.title) for e in grade.get_grade_list()] + list(_parts(grade))
        assert all(re.fullmatch(r'[a-z0-9_]+', t) for t in titles)
        french = (r'partie|decouverte|filtre|annonce|noyau|effet|valeur|attributs|maillage|agregat|apprentissage|'
                  r'communaute|defaut|propage|bordure|etat_|avant|leviers|chemin|criteres|inchange')
        assert not [t for t in titles if re.search(french, t)]

    def test_cheat_answers_of_the_cumulative_states(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        final = grade.get_cheat_answers('final')
        forms = [q.question_hash for q in grade.get_questions_ordered() if q.question_hash in final]
        assert len(forms) == 8
        for n in range(1, 9):
            assert set(grade.get_cheat_answers(f'solve_part{n}')) == set(forms[:n])

    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        hashes = [q.question_hash for q in grade.get_questions_ordered()]
        assert len(hashes) == 16 == len(set(hashes))
        assert all(re.fullmatch(r'[0-9a-f]{16}', h) for h in hashes)

    def test_the_course_is_the_same_for_two_instances(self, lab, data, tmp_pub_dir):
        random.seed(11)
        other = lab.Data.generate()
        other.compute_post_generate()
        first = lab.NetScheme(data=data, running_lab_name=_running_name()).informations
        second = lab.NetScheme(data=other, running_lab_name=_running_name()).informations
        for lang in ('fr', 'en', 'de'):
            assert first.resolve(lang) == second.resolve(lang)
            text = first.resolve(lang)
            assert str(data.nets.as1_block) not in text and str(data.ips.lo1.ip) not in text


# ---------------------------------------------------------------------------
# replay of the evaluations on x04
# ---------------------------------------------------------------------------


class TestReplay:
    """The outputs the grader read on x04 (tests/mock_data/bgp/<run>.json, extracted from the evaluation
    archives by live_review.py: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}); each run is a fresh project: untouched, or the state applied
    and evaluated after the convergence of BGP."""

    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))
        outputs = captured['outputs']

        def output(machine, command, step):
            out, code = outputs[f"{machine} {step}"][command]
            return out, code

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output, answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (68, 2) == tuple(captured['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert _lost(grade) == {t for t in _grades(grade) if t.startswith('discovery_') or '_q_' in t}
        assert _totals(grade) == (68 - FORM_POINTS, 2)

    @pytest.mark.parametrize('n', range(1, 9))
    def test_each_solve_state_gives_the_parts_up_to_its_own(self, lab, tmp_pub_dir, n):
        """The parts are cumulative: solve_partN fills the parts 1 to N, bonus included, and nothing of the
        parts after it (no element scores for another part's work)."""
        data, output, captured = self._replay(lab, f'solve_part{n}')
        grade = _simulate(lab, data, output, answers=f'solve_part{n}')
        parts = _parts(grade)
        for i, part in enumerate(PARTS, start=1):
            points, maximum, bonus, bonus_max = parts[part]
            if i <= n:
                assert (points, bonus) == (maximum, bonus_max), (part, parts[part], _lost(grade))
            else:
                assert (points, bonus) == (0, 0), (part, parts[part])
        assert tuple(captured['total']) == _totals(grade)

    def test_the_pings_of_part_3_need_its_ibgp(self, lab, tmp_pub_dir):
        """After part 2 alone the pings of part 3 already pass, through the providers and the lab link (the
        evaluation of x04): ibgp_pings and rr_pings count only once the iBGP is there."""
        data, output, captured = self._replay(lab, 'solve_part2')
        pings = {(m, k.split()[-1]): v[1] for key, cmds in captured['outputs'].items() for k, v in cmds.items()
                 for m in [key.split()[0]] if k.startswith('ping ')}
        assert pings[('m3', str(data.ips.ispa_neta.ip))] == 0 and pings[('m1', str(data.ips.ispb_netb.ip))] == 0
        grades = _grades(_simulate(lab, data, output, answers='solve_part2'))
        assert grades['ibgp_pings'][0] == 0 and grades['rr_pings'][0] == 0

    def test_no_full_mesh_counts_with_the_reflector_only(self, lab, tmp_pub_dir):
        """solve_part3 (full mesh, no reflector) with the r1-r3 session not up, as after a start or when a
        student builds only r2's sessions: rr_no_full_mesh, an absence, stays at 0 without the reflector."""
        data, output, _ = self._replay(lab, 'solve_part3')
        lo1, lo3 = str(data.ips.lo1.ip), str(data.ips.lo3.ip)

        def without_r1_r3(machine, command, step):
            out, code = output(machine, command, step)
            if machine in ('r1', 'r3') and command.endswith('"show bgp ipv4 unicast summary json"'):
                summary = copy.deepcopy(json.loads(out))
                summary['peers'].pop(lo3 if machine == 'r1' else lo1)
                out = json.dumps(summary)
            return out, code

        grade = _simulate(lab, data, without_r1_r3, answers='solve_part3')
        assert _grades(grade)['rr_no_full_mesh'][0] == 0 and _parts(grade)['part8'][0] == 0

    def test_the_router_id_of_r3_must_be_configured(self, lab, tmp_pub_dir):
        """`final` with r3's `bgp router-id` line removed: FRR takes the loopback by itself, so the summary
        still shows the same router-id, and ebgp_router_id_r3 (read in the configuration) is the only loss."""
        data, output, _ = self._replay(lab, 'final')
        line = f" bgp router-id {data.ips.lo3.ip}\n"

        def without_router_id(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'r3' and command == 'vtysh -c "show running-config"':
                assert line in out
                out = out.replace(line, '')
            return out, code

        assert _lost(_simulate(lab, data, without_router_id)) == {'ebgp_router_id_r3'}

    def test_the_customer_prefix_must_come_from_both_borders(self, lab, tmp_pub_dir):
        """`final` with r1 announcing the customer's prefix no more: ispa still learns it through ispb (an
        AS_PATH ending with 65001 65300 all the same), and client_prefix_propagated is the only loss."""
        data, output, _ = self._replay(lab, 'final')
        net4, r1 = str(data.nets.net4), str(data.ips.r1_la.ip)

        def without_r1(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'ispa' and command.endswith('"show bgp ipv4 unicast json"'):
                routes = copy.deepcopy(json.loads(out))
                routes['routes'][net4] = [p for p in routes['routes'][net4] if p.get('peerId') != r1]
                assert routes['routes'][net4], "ispa keeps the path through ispb"
                out = json.dumps(routes)
            return out, code

        assert _lost(_simulate(lab, data, without_r1)) == {'client_prefix_propagated'}
