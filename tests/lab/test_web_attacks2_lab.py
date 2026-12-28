"""The web access-control lab (lab/sre/_DRAFT_misc/web-attacks2.py) without Docker.

Each part is attack (a typed value) then repair (behaviour a hidden probe checks).  A synthetic
*World* answers the grader's probe tool, the egress and planted-file checks, and the bonus detector
for a given set of repaired parts, so the tests prove 0 on an untouched project, the maximum after
`final`, and each part alone — before any live capture exists.

Once real evaluations are recorded in tests/mock_data/web_attacks2/, TestReplay replays them.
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

import web_access as wa          # noqa: E402
from http_proxy import META_MARK  # noqa: E402
from sysadmin import MARK         # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'web-attacks2.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'web_attacks2'

POINTS = {'part1': 18, 'part2': 14, 'part3': 18, 'part4': 18, 'part5': 16, 'part6': 16, 'bonus_alert': 6}
BONUS_PARTS = ('bonus_alert',)
# solve state -> (parts repaired in the World, the grade parts that should score)
STATE_SOLVED = {
    'solve_part1': ({'orders'}, {'part1'}),
    'solve_part2': ({'backoffice'}, {'part2'}),
    'solve_part3': ({'account'}, {'part3'}),
    'solve_part4': ({'covers'}, {'part4'}),
    'solve_part5': ({'photos'}, {'part5'}),
    'solve_part6': ({'members'}, {'part6'}),
    'solve_bonus_alert': ({'bonus'}, {'bonus_alert'}),
}
ALL_SOLVED = {'orders', 'backoffice', 'account', 'covers', 'photos', 'members', 'bonus'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('web_attacks2_lab_under_test', _LAB_PATH)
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


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _state_ops(ns, name):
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


def reply_out(code, headers=None, body=''):
    lines = [f"HTTP/1.1 {code} X"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head + body + f"\n{META_MARK}1.1 0.01\n===SRE_CODE {code}", 0


def _marked(cases):
    """Build the output program_check.parse_runs expects: {key: output} (status 0), plus empty .err."""
    parts = []
    for key, out in cases.items():
        parts.append(f"{MARK} {key}\n{out}\n{MARK}-RC {key} 0")
        parts.append(f"{MARK} {key}.err\n{MARK}-RC {key}.err 0")
    return "\n".join(parts), 0


class World:
    """Answers the grader for a given set of repaired parts (and the bonus detector written)."""

    def __init__(self, lab, data, solved=frozenset()):
        self.lab = lab
        self.d = data
        self.solved = set(solved)

    def _probe(self, part):
        s = self.solved
        doc = {'part': part, 'ok': True}
        if part == 'orders':
            doc.update(own_ok=True, foreign_blocked='orders' in s, invoice_blocked='orders' in s,
                       cancel_blocked='orders' in s)
        elif part == 'backoffice':
            doc.update(staff_ok=True, customer_blocked='backoffice' in s, cookie_ignored='backoffice' in s)
        elif part == 'account':
            doc.update(legit_ok=True, tokenless_blocked='account' in s, get_blocked='account' in s,
                       crosstoken_blocked='account' in s, samesite_set='account' in s)
        elif part == 'covers':
            doc.update(partner_ok=True, file_blocked='covers' in s, loopback_blocked='covers' in s,
                       stock_app_blocked='covers' in s, redirect_not_followed='covers' in s)
        elif part == 'photos':
            doc.update(png_ok=True, jpeg_ok=True, php_refused='photos' in s, content_checked='photos' in s)
        elif part == 'members':
            doc.update(login_ok=True, sid_ignored='members' in s, id_regenerated='members' in s,
                       logout_server='members' in s)
        return json.dumps(doc, sort_keys=True), 0

    def __call__(self, machine, command, step):
        if 'web-access-probe' in command:
            part = command.split('web-access-probe', 1)[1].split()[0]
            return self._probe(part)
        if wa.IDOR_ALERT_PATH in command:                      # the bonus check_cmd
            expected = self.lab._bonus_expected(self.d)
            out = {k: (v if 'bonus' in self.solved else '') for k, v in expected.items()}
            return _marked(out)
        if 'uploads' in command and '.php' in command and 'curl' in command:   # the planted-file fetch
            if 'photos' in self.solved:
                return reply_out(200, body="<?php echo 7*111;")
            return reply_out(200, body="777")
        if 'runuser -u www-data' in command and 'curl' in command:             # the egress check
            if str(self.d.ips.stock.ip) in command:
                return ("000" if 'covers' in self.solved else "200"), 0
            return "200", 0
        return "", 0


def _simulate(lab, data, world, answers=None):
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
                    cmds[key] = world(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    els = grade.get_grade_list()
    return (sum(e.grade for e in els if not e.bonus), sum(e.grade for e in els if e.bonus))


def _part_scores(grade):
    out = {}
    for e in grade.get_grade_list():
        out[str(e.grade_part)] = out.get(str(e.grade_part), 0) + e.grade
    return out


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.prod == data.prod and again.dev == data.dev
        assert again.passwords == data.passwords and again.bonus == data.bonus

    def test_prod_and_dev_secrets_differ(self, data):
        for key in data.prod:
            assert data.prod[key] != data.dev[key], key

    def test_orders_are_distinct(self, data):
        assert data.student_order != data.victim_order

    def test_bonus_log_is_consistent(self, lab, data):
        b = data.bonus
        assert len(b['order_ids']) == b['orders_read'] and b['orders_read'] > b['threshold']
        # the reference flags the attacker and nobody else
        log = wa.sample_access_log(b['attacker_ip'], b['normal_ips'], b['order_ids'])
        assert wa.idor_alert_reference(log, b['threshold']) == [b['attacker_ip']]


class TestDraws:
    def test_many_instances(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            assert d.student_order != d.victim_order
            assert d.bonus['orders_read'] > d.bonus['threshold']
            assert all(d.prod[k] != d.dev[k] for k in d.prod)
            # the networks are disjoint and private
            assert not d.nets.lan.overlaps(d.nets.back)

    def test_the_two_sites_never_share_a_secret(self, lab, monkeypatch):
        """A door code is one of 9000 values and a loyalty number one of 900000: drawn once for
        prod and once for dev, the two were the same in one project of 9000, where the answer of
        part 1 could be read on the site to repair.  The draw of dev is made again until every
        value differs."""
        real = lab._make_secrets
        prod = real()
        draws = [prod, {**real(), 'door_code': prod['door_code']},
                 {**real(), 'loyalty_number': prod['loyalty_number']}]
        monkeypatch.setattr(lab, '_make_secrets', lambda: draws.pop(0) if draws else real())
        d = lab.Data.generate()
        assert d.prod == prod and draws == []                   # both draws of dev were refused
        assert all(d.prod[k] != d.dev[k] for k in d.prod)


# ---------------------------------------------------------------------------
# the files of initial
# ---------------------------------------------------------------------------


class TestInitial:
    def test_prod_has_every_site_vulnerable(self, ns):
        prod = _files(_state_ops(ns, 'initial'), 'prod')
        for part in ('orders', 'backoffice', 'account', 'photos', 'members'):
            assert f"{wa.docroot(part)}/index.php" in prod, part
        # the IDOR site is vulnerable at start (no owner condition)
        assert "AND owner" not in prod[f"{wa.docroot('orders')}/order.php"]
        # transfer takes a request with no token
        assert "csrf" not in prod[f"{wa.docroot('account')}/transfer.php"]

    def test_covers_site_and_servers(self, ns, lab):
        ops = _state_ops(ns, 'initial')
        covers = _files(ops, 'covers')
        assert f"{wa.docroot('covers')}/fetch.php" in covers
        assert wa.COVERS_KEY_FILE in covers
        assert any('stock-server' in c for c in _cmds(ops, 'stock'))
        assert any('partner-server' in c for c in _cmds(ops, 'partner'))

    def test_secrets_are_outside_the_docroots(self, ns):
        prod = _files(_state_ops(ns, 'initial'), 'prod')
        docroot_text = "".join(c for f, c in prod.items() if f.startswith(wa.WWW_ROOT))
        # the per-part codes never sit in a web-served file
        for key in ('staff_hidden', 'gift_code', 'loyalty_number', 'photo_key'):
            assert ns.data.prod[key] not in docroot_text, key

    def test_support_desk(self, ns):
        ops = _state_ops(ns, 'initial')
        assert any('support-desk' in c for c in _cmds(ops, 'support'))
        desk = _files(ops, 'support')
        assert any('desk-login.php' in c for f, c in desk.items())

    def test_bonus_log_on_attacker(self, ns, lab):
        att = _files(_state_ops(ns, 'initial'), 'attacker')
        assert lab.BONUS_LOG in att and 'order.php?id=' in att[lab.BONUS_LOG]

    def test_hosts_on_every_machine(self, ns, lab):
        ops = _state_ops(ns, 'initial')
        for m in lab.MACHINES:
            assert '/etc/hosts' in _files(ops, m), m


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_part1_adds_owner_checks_on_dev(self, ns):
        order = _files(_state_ops(ns, 'solve_part1'), 'dev')[f"{wa.docroot('orders')}/order.php"]
        assert "AND owner = ?" in order

    def test_part3_adds_a_token_and_samesite_on_dev(self, ns):
        files = _files(_state_ops(ns, 'solve_part3'), 'dev')
        assert "hash_equals" in files[f"{wa.docroot('account')}/transfer.php"]
        assert "samesite" in files[f"{wa.docroot('account')}/lib.php"].lower()

    def test_part4_allowlist_and_egress_on_covers(self, ns):
        ops = _state_ops(ns, 'solve_part4')
        files = _files(ops, 'covers')
        assert wa.PARTNER_HOST in files[f"{wa.docroot('covers')}/fetch.php"]
        assert any('nft -f' in c for c in _cmds(ops, 'covers'))
        assert any('skuid' in c for f, c in files.items())

    def test_part5_disables_exec_in_uploads(self, ns):
        files = _files(_state_ops(ns, 'solve_part5'), 'dev')
        vhost = files[f"{wa.APACHE_SITES}/photos.conf"]
        assert "SetHandler none" in vhost or "engine off" in vhost

    def test_part6_removes_sid_from_url_on_dev(self, ns):
        files = _files(_state_ops(ns, 'solve_part6'), 'dev')
        for name in ('welcome.php', 'login.php', 'me.php'):
            assert "session_id($_GET" not in files[f"{wa.docroot('members')}/{name}"]
        assert "session_regenerate_id" in files[f"{wa.docroot('members')}/login.php"]

    def test_bonus_writes_the_detector(self, ns):
        att = _files(_state_ops(ns, 'solve_bonus_alert'), 'attacker')
        assert wa.IDOR_ALERT_PATH in att


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=None)
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())

    def test_forms_have_their_final_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=None)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 7 and all(q.question_hash in final for q in forms)

    def test_every_question_has_a_fixed_unique_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 8


# ---------------------------------------------------------------------------
# independence: each part alone gives its points
# ---------------------------------------------------------------------------


class TestIndependence:
    def test_untouched_is_zero(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=None)
        assert _totals(grade) == (0, 0)

    @pytest.mark.parametrize('state', sorted(STATE_SOLVED))
    def test_each_part_alone(self, lab, data, state, tmp_pub_dir):
        solved, expected = STATE_SOLVED[state]
        grade = _simulate(lab, data, World(lab, data, solved), answers=state)
        scored = {p for p, pts in _part_scores(grade).items() if pts > 0}
        assert scored == expected, _part_scores(grade)
        total = sum(POINTS[p] for p in expected)
        assert sum(x for x in _totals(grade)) == total

    def test_final_is_the_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, ALL_SOLVED), answers='final')
        assert _part_scores(grade) == POINTS
        assert _totals(grade) == (100, 6)

    def test_final_without_the_forms_loses_only_the_typed_values(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, ALL_SOLVED), answers=None)
        lost = {t for t, (g, m) in _grades(grade).items() if g != m}
        assert lost == {'p1_order_code', 'p1_door_code', 'p2_report_code', 'p2_settings_code',
                        'p3_gift_code', 'p4_stock_code', 'p4_meta_key', 'p5_photo_key', 'p6_loyalty',
                        'bonus_log_ip', 'bonus_log_count'}


# ---------------------------------------------------------------------------
# the course holds no value of the instance
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        from SRE.common import TranslatedText
        from SRE.informations import resolve_informations

        def course_of(d):
            ns = lab.NetScheme(data=d, running_lab_name=_running_name())
            resolved, _ = resolve_informations(ns.informations)
            return resolved.resolve('en') if isinstance(resolved, TranslatedText) else str(resolved)

        d1, d2 = lab.Data.generate(), lab.Data.generate()
        assert d1.prod['gift_code'] != d2.prod['gift_code']
        assert course_of(d1) == course_of(d2)


# ---------------------------------------------------------------------------
# the hints
# ---------------------------------------------------------------------------


class TestHints:
    def _forms(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=None)
        return [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]

    def test_three_levels_each_labelled(self, lab, data, tmp_pub_dir):
        from SRE.instructor_text import keep_fragments
        for q in self._forms(lab, data, tmp_pub_dir):
            text = q.description.resolve('en')
            for level in (1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=level)
                assert f"**Hint {level}.**" in shown, (q.question_hash, level)

    def test_a_student_sees_only_the_levels_taken(self, lab, data, tmp_pub_dir):
        from SRE.instructor_text import keep_fragments
        for q in self._forms(lab, data, tmp_pub_dir):
            text = q.description.resolve('en')
            one = keep_fragments(text, instructor=False, hints=1)
            assert "**Hint 1.**" in one and "**Hint 2.**" not in one and "**Hint 3.**" not in one

    def test_no_hint_gives_a_form_value(self, lab, data, tmp_pub_dir):
        from SRE.instructor_text import keep_fragments
        # only the distinctive secrets (a prefix + hex): a short numeric answer (door_code,
        # orders_read) would match a text by coincidence — the audit's `forms`/`hints` area checks
        # the typed answers rigorously by field.
        secrets = [v for v in data.prod.values() if any(c.isalpha() for c in v) and len(v) >= 6]
        secrets.append(data.bonus['attacker_ip'])
        for q in self._forms(lab, data, tmp_pub_dir):
            text = q.description.resolve('en')
            without = keep_fragments(text, instructor=False, hints=0)
            hints_only = keep_fragments(text, instructor=False, hints=3)
            for value in secrets:
                if value and value not in without:         # a value the question itself does not show
                    assert value not in hints_only, (q.question_hash, value)

    def test_hints_are_free(self, lab, data, tmp_pub_dir):
        from SRE import hints as hints_mod
        base = _simulate(lab, data, World(lab, data, ALL_SOLVED), answers='final')
        entries = []
        for q in base.get_questions_ordered():
            if getattr(q, 'fields', None):
                for level in (1, 2, 3):
                    entries.append(hints_mod.entry(q.question_hash, level))
        # a grade run with every hint taken equals the grade with none (no hint_penalties)
        g2 = _simulate_with(lab, data, World(lab, data, ALL_SOLVED), 'final', entries)
        assert _totals(g2) == _totals(base) == (100, 6)


def _simulate_with(lab, data, world, answers, hint_entries):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._hints = hint_entries
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade._hints = hint_entries
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = world(m, key[0], s)
        step += 1
    return grade


# ---------------------------------------------------------------------------
# replay of real evaluations (once tests/mock_data/web_attacks2/ exists)
# ---------------------------------------------------------------------------


def _have(kind):
    return (MOCK / f'{kind}.json').exists()


class TestReplay:
    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            return tuple(captured['outputs'][f"{machine} {step}"][command])

        return data, output, captured

    @pytest.mark.skipif(not _have('untouched'), reason='no live capture yet')
    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, lambda m, c, s: output(m, c, s), answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    @pytest.mark.skipif(not _have('final'), reason='no live capture yet')
    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, lambda m, c, s: output(m, c, s), answers='final')
        assert _totals(grade) == (100, 6) == tuple(captured['total'])
