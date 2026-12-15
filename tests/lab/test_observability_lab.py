"""The observability lab (lab/sre/_DRAFT_misc/observability.py) without Docker: its data, the files `initial` gives
(none of them the answer of a part), its states, the parts and their points, and the multi-pass grade() run like
run_tests() does on synthetic outputs: what a machine answers when its part is done or untouched.  Each part alone
gives its points, everything but one part gives the total minus its points, an untouched project gives 0.  Then the
real outputs of the live runs replayed (tests/mock_data/observability/: untouched, `final`, each solve state).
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

import obs_probe  # noqa: E402
import observability as o  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'observability.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'observability'

POINTS = {'part1': 16, 'part2': 16, 'part3': 16, 'part4': 18, 'part5': 18, 'part6': 16, 'bonus_routing': 6}
BONUS_PARTS = ('bonus_routing',)
PARTS = tuple(POINTS)
FORM_ELEMENTS = {'logql_5xx_rate': 3, 'logql_5xx_paths': 3, 'logql_p95': 3, 'slow_span_named': 2}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('observability_lab_under_test', _LAB_PATH)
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
    return {op.filename: op.content.decode() if isinstance(op.content, bytes) else op.content
            for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _simulate(lab, data, outputs, answers='final'):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state (or states) whose cheat answers fill the forms (None: no answer)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    stored = {}
    if answers:
        # run_tests() reads the answers before the first pass: the commands that carry the typed queries are the
        # same on every pass.  A throwaway pass gives the cheat answers of the state.
        first = lab.Grade(net_scheme=ns)
        first._default_language = lab.default_language
        first.reset_before_grade()
        first.grade()
        for state in ([answers] if isinstance(answers, str) else answers):
            stored.update(first.get_cheat_answers(state) or {})
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._answers = stored
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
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
    parts = {}
    for e in grade.get_grade_list():
        got, best = parts.get(str(e.grade_part), (0, 0))
        parts[str(e.grade_part)] = (got + e.grade, best + e.max_grade)
    return parts


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# synthetic outputs: what each machine answers when its part is done (or not)
# ---------------------------------------------------------------------------

RC = "\n===RC 0"


def _vector(value, **labels):
    return {"resultType": "vector", "result": [{"metric": labels, "value": [1, str(value)]}]}


EMPTY = {"resultType": "vector", "result": []}


class Machines:
    """The answers of the machines of one project for the set of parts *done*."""

    def __init__(self, data, done):
        self.d = data
        self.done = set(done)

    def __call__(self, machine, command, step):
        probe = re.search(r"sre_obs_probe\.py (\w+) (\S+)", command)
        if probe:
            spec = obs_probe.decode_spec(probe.group(2))
            return getattr(self, f"probe_{probe.group(1)}")(machine, spec), 0
        if "systemctl is-active" in command:
            return self.units(machine), 0
        if "/api/v1/rules" in command:
            return self.rules(machine), 0
        if "promtool test rules" in command:
            ok = "part5" in self.done
            return "".join(f"===T {t}\n  {'SUCCESS' if ok else 'FAILED:'}\n===RC {0 if ok else 1}\n"
                           for t in re.findall(r"===T (\w+)", command)), 0
        if "amtool config routes test" in command:
            if "bonus_routing" not in self.done:
                return "team" + RC, 0
            return ("oncall" if "severity=page" in command else "team") + RC, 0
        if "sre_webhook_sink.py probe" in command:
            return self.webhook(), 0
        if "otelcol validate" in command:
            return ("" + RC) if "part6" in self.done else "error: no receivers\n===RC 1", 0
        raise AssertionError(f"unexpected command on {machine}: {command[:120]}")

    def units(self, machine):
        on = {"web": "part1", "api": "part2", "store": "part6"}
        lines = []
        for unit in ("alloy", "nginx", "shop", "orders", "otelcol", "store-frontend", "store-cart", "store-payment"):
            active = unit not in ("alloy", "otelcol") or on.get(machine) in self.done
            lines.append(f"{unit} {'active enabled' if active else 'inactive disabled'}")
        return "\n".join(lines) + "\n" + RC

    def probe_alloy(self, machine, spec):
        return '{"components": []}' + RC

    def probe_markers(self, machine, spec):
        nonce, t0 = "n0nce", 1000.0
        doc = {"nonce": nonce, "t0": t0, "lines": [], "series": {}, "metrics_before": {}, "metrics_after": {}}
        if machine == "web" and "part1" in self.done:
            for v in o.VHOSTS:
                doc["lines"].append({"labels": {"job": "nginx", "vhost": v, "host": "web", "filename": "f"},
                                     "ts": t0, "line": f"GET {o.PROBE_PREFIX}{nonce}-{v}"})
                doc["lines"].append({"labels": {"job": "shop", "host": "web"}, "ts": t0,
                                     "line": f"probe received path={o.PROBE_PREFIX}{nonce}"})
            doc["series"] = {'{job="nginx"}': [{"job": "nginx", "vhost": v, "host": "web", "service_name": "nginx"}
                                               for v in o.VHOSTS],
                             '{job="shop"}': [{"job": "shop", "host": "web", "filename": "/var/log/shop/app.log"}]}
        if machine == "api" and "part2" in self.done:
            for i in range(3):
                doc["lines"].append({"labels": {"job": "orders", "host": "api", "level": "error"}, "ts": t0 - 300,
                                     "line": f"sre probe {nonce} error {i}"})
            doc["series"] = {'{job="orders"}': [{"job": "orders", "host": "api", "level": "error"},
                                                {"job": "orders", "host": "api", "level": "info"}]}
            doc["metrics_after"] = {f'{o.ALLOY_METRIC}{{level="error"}}': 3.0}
        return json.dumps(doc) + RC

    def probe_logql(self, machine, spec):
        part = {"q_5xx_rate": "part1", "q_5xx_paths": "part1", "q_p95": "part2"}
        results = {}
        for pair in spec["pairs"]:
            ref = _vector(0.02, vhost=o.SHOP_VHOST)
            same = part[pair["id"]] in self.done and pair["expr"] == pair["ref"]
            results[pair["id"]] = {"expr": ref if same else EMPTY, "ref": ref}
        return json.dumps({"time": 1, "results": results}) + RC

    def probe_grafana(self, machine, spec):
        if "part3" not in self.done:
            return json.dumps({"health": 200, "auth": 200, "datasources": [], "dashboard_status": 404}) + RC
        sources = [{"uid": "prom", "type": "prometheus", "url": "http://obs:9090", "readOnly": True, "health": "OK"},
                   {"uid": "loki", "type": "loki", "url": "http://obs:3100", "readOnly": True, "health": "OK"}]
        dashboard = o.grafana_dashboard(self.d.stat_threshold)
        results = {t: {"expr": _vector(0.5), "ref": _vector(0.5)} for t in spec["refs"]}
        doc = {"health": 200, "auth": 200, "datasources": sources, "dashboard_status": 200,
               "meta": {"provisioned": True, "folderTitle": o.GRAFANA_FOLDER}, "title": dashboard["title"],
               "variables": [{"name": v["name"], "type": v["type"], "query": v["query"],
                              "datasource": obs_probe.ds_uid(v["datasource"]), "includeAll": True, "multi": True}
                             for v in dashboard["templating"]["list"]],
               "panels": [obs_probe.panel_summary(p) for p in dashboard["panels"]], "results": results}
        return json.dumps(doc) + RC

    def probe_recorded(self, machine, spec):
        ok = "part4" in self.done
        results = {p["id"]: {"expr": _vector(0.99) if ok else EMPTY, "ref": _vector(0.99)} for p in spec["pairs"]}
        return json.dumps({"time": 1, "results": results}) + RC

    def rules(self, machine):
        rules = []
        if machine == "slo" and "part4" in self.done:
            refs = o.slo_references(self.d.slo_target, self.d.latency_le)
            rules = [{"name": r, "type": "recording", "query": refs[r], "health": "ok"} for r in o.SLO_RECORDS]
        if machine == "alerting" and "part5" in self.done:
            rules = [{"name": o.ALERT_NAME, "type": "alerting", "query": "x", "health": "ok",
                      "duration": 120 if sev == "page" else 900,
                      "labels": {"severity": sev, "slo": o.SLO_LABEL},
                      "annotations": {"runbook_url": o.runbook_url("obs"), "summary": "s"}}
                     for sev in ("page", "ticket")]
        return json.dumps({"status": "success", "data": {"groups": [{"name": "g", "file": "f", "rules": rules}]}}) + RC

    def webhook(self):
        nonce = "w0nce"
        doc = {"nonce": nonce, "status": 200, "records": [], "am_alerts": []}
        if "bonus_routing" in self.done:
            def alert(sev, slo, receivers, inhibited=()):
                return {"labels": {"severity": sev, "slo": f"{slo}-{nonce}", "sre_nonce": nonce},
                        "receivers": [{"name": r} for r in receivers],
                        "status": {"state": "suppressed" if inhibited else "active", "inhibitedBy": list(inhibited)}}
            doc["records"] = [
                {"path": "/hook/oncall", "receiver": "oncall", "status": "firing", "groupLabels": {},
                 "alerts": [{"status": "firing", "labels": {"severity": "page", "slo": f"one-{nonce}"}}]},
                {"path": "/hook/team", "receiver": "team", "status": "firing", "groupLabels": {},
                 "alerts": [{"status": "firing", "labels": {"severity": "ticket", "slo": f"two-{nonce}"}}]}]
            doc["am_alerts"] = [alert("page", "one", ["oncall"]), alert("ticket", "one", ["team"], ["f1"]),
                                alert("ticket", "two", ["team"])]
        return json.dumps(doc) + RC

    def probe_jaeger(self, machine, spec):
        doc = {"nonce": "t0nce", "sent": [200] * 3, "traces": [], "resources": {}, "others": {}}
        if "part6" in self.done:
            service, span = self.d.slow_span()
            spans = [{"service": "frontend", "name": "GET /checkout", "parent": "", "ms": 60.0},
                     {"service": "cart", "name": "GET /cart", "parent": "a", "ms": 30.0},
                     {"service": "payment", "name": "POST /authorize", "parent": "b", "ms": 12.0},
                     {"service": service, "name": span, "parent": "c", "ms": 6.0}]
            doc["traces"] = [{"trace": "t", "spans": spans}]
            doc["resources"] = {s: {"service.name": s, o.ENV_ATTRIBUTE: self.d.environment}
                                for s in o.STORE_SERVICES}
            doc["others"] = {s: {"traces": 3, "max_ms": {span: 7.0} if s == service else {}}
                             for s in o.STORE_SERVICES}
        return json.dumps(doc) + RC


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert (again.slo_target, again.grafana_password, again.slow_setting) == (
            data.slo_target, data.grafana_password, data.slow_setting)
        assert again.ips.obs == data.ips.obs

    def test_draws(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            assert d.slo_target in lab.SLO_TARGETS and 0.3 <= d.budget_left <= 0.6
            assert d.error_ratio() >= 0.002              # about one 5xx a minute at least
            assert d.latency_le in lab.BUCKETS and d.slow_setting in o.SLOW_SETTINGS
            assert d.faulty_propagation in ("cart", "payment") and len(d.grafana_password) == 12
            assert len({str(getattr(d.ips, m).ip) for m in lab.MACHINES}) == len(lab.MACHINES)

    def test_error_ratio_of_the_shop(self, lab, data):
        """The 5xx ratio the paths give the shop, weighted by the load, leaves the drawn share of the budget."""
        errors = data.path_errors()
        ratio = lab.CHECKOUT_SHARE * errors["/checkout"] + lab.CART_SHARE * errors["/cart"]
        assert ratio == pytest.approx(data.error_ratio(), rel=1e-3)
        assert 1 - ratio / (1 - data.slo_target) == pytest.approx(data.budget_left, rel=1e-2)

    def test_load_shares(self, lab):
        weights = dict(o.load_config("w", "a", "s", "o", lab.LOAD_RATES)["targets"][0]["paths"])
        total = sum(weights.values())
        assert (weights["/cart"] / total, weights["/checkout"] / total) == (lab.CART_SHARE, lab.CHECKOUT_SHARE)


# ---------------------------------------------------------------------------
# initial: what is given, and what is not
# ---------------------------------------------------------------------------


class TestInitial:
    def test_files(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        assert all('/etc/hosts' in _files(ops, m) for m in lab.MACHINES)
        assert f"{data.ips.web.ip}\tshop.example.test" in _files(ops, 'pc')['/etc/hosts']
        obs = _files(ops, 'obs')
        assert o.LOKI_CONFIG in obs and f"{o.RUNBOOK_DIR}/{o.SLO_LABEL}.html" in obs
        assert 'web:9102' in obs[o.PROMETHEUS_YML] and 'api:8080' in obs[o.PROMETHEUS_YML]
        assert json.loads(_files(ops, 'web')[o.SHOP_CONFIG])["vhosts"][o.SHOP_VHOST]["paths"]["/checkout"]["error"] > 0
        assert '--cluster.listen-address=' in _files(ops, 'alerting')['/etc/default/prometheus-alertmanager']
        assert any(data.grafana_password in c and 'admin_password' in c for c in _cmds(ops, 'grafana'))
        assert any('setsid -f python3' in c for c in _cmds(ops, 'client'))
        assert {o.PROBE_PATH in _files(ops, m) for m in ('obs', 'web', 'api', 'grafana', 'slo', 'store')} == {True}

    def test_the_store_as_given(self, lab, ns, data):
        files = _files(_state_ops(ns, 'initial'), 'store')
        service, _ = data.slow_span()
        for svc in o.STORE_SERVICES:
            env = files[f"{o.STORE_ENV_DIR}/{svc}.env"]
            assert "OTEL_TRACES_EXPORTER=none" in env and "OTEL_EXPORTER_OTLP_ENDPOINT" not in env
            assert ("OTEL_PROPAGATORS=b3" in env) == (svc == data.faulty_propagation)
        assert f"{data.slow_setting}={o.SLOW_SETTINGS[data.slow_setting][2]}" in files[f"{o.STORE_ENV_DIR}/{service}.env"]

    def test_no_part_is_given(self, lab, ns):
        """A machine students can open never starts with what a part asks them to write."""
        ops = _state_ops(ns, 'initial')
        every = {m: _files(ops, m) for m in lab.MACHINES}
        assert o.ALLOY_CONFIG not in every['web'] and o.ALLOY_CONFIG not in every['api']
        assert not [p for p in every['grafana'] if p.startswith(o.GRAFANA_PROVISIONING)]
        assert 'rule_files' not in every['slo'][o.PROMETHEUS_YML]
        assert 'rule_files' not in every['alerting'][o.PROMETHEUS_YML]
        assert o.ALERTMANAGER_YML not in every['alerting'] and o.OTELCOL_CONFIG not in every['store']
        assert not any('enable alloy' in c or 'otelcol' in c for c in _cmds(ops))


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------

SOLVE_MACHINES = {'solve_part1': {'web'}, 'solve_part2': {'api'}, 'solve_part3': {'grafana'}, 'solve_part4': {'slo'},
                  'solve_part5': {'alerting'}, 'solve_part6': {'store'}, 'solve_bonus_routing': {'alerting'},
                  'final': {'web', 'api', 'grafana', 'slo', 'alerting', 'store'}}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_part5_and_the_bonus_write_different_files(self, ns):
        part5 = set(_files(_state_ops(ns, 'solve_part5')))
        bonus = set(_files(_state_ops(ns, 'solve_bonus_routing')))
        assert part5 == {o.BURN_RULES_FILE, o.PROMETHEUS_YML} and bonus == {o.ALERTMANAGER_YML}

    def test_part6(self, ns, data):
        files = _files(_state_ops(ns, 'solve_part6'))
        for svc in o.STORE_SERVICES:
            env = files[f"{o.STORE_ENV_DIR}/{svc}.env"]
            assert "OTEL_TRACES_EXPORTER=otlp" in env and "OTEL_PROPAGATORS=tracecontext" in env
            assert "OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318" in env
        assert data.environment in files[o.OTELCOL_CONFIG]
        assert f"{data.slow_setting}={o.SLOW_SETTINGS[data.slow_setting][3]}" in "".join(files.values())

    def test_dashboard_directory_before_the_file(self, ns):
        ops = _state_ops(ns, 'solve_part3')
        made = min(s for (s, m), op_list in ops.items() for op in op_list if 'install -d' in str(op))
        written = min(s for (s, m), op_list in ops.items() for op in op_list
                      if getattr(op, 'filename', '').startswith(o.GRAFANA_DASHBOARDS))
        assert made < written

    def test_user_states(self, lab):
        allowed = {name for name in dir(lab.NetScheme)
                   if getattr(getattr(lab.NetScheme, name), '_sre_state_user_allowed', False) is True}
        assert {'degrade_orders', 'repair_orders'} <= allowed and not allowed & set(SOLVE_MACHINES)


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        bonus = {}
        for e in grade.get_grade_list():
            bonus.setdefault(str(e.grade_part), set()).add(bool(e.bonus))
        assert {p: best for p, (_, best) in _parts(grade).items()} == POINTS
        assert all(v == {p in BONUS_PARTS} for p, v in bonus.items())
        assert _totals(grade) == (0, 0)

    def test_untouched_machines_give_nothing(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, Machines(data, ()), answers=None)) == (0, 0)

    def test_everything(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, Machines(data, PARTS))
        assert _lost(grade) == set() and _totals(grade) == (100, 6)

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        state = f"solve_{part}"
        parts = _parts(_simulate(lab, data, Machines(data, {part}), answers=state))
        assert parts[part] == (POINTS[part], POINTS[part])
        assert all(got == 0 for p, (got, _) in parts.items() if p != part)

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, lab, data, part, tmp_pub_dir):
        others = set(PARTS) - {part}
        grade = _simulate(lab, data, Machines(data, others), answers=[f"solve_{p}" for p in sorted(others)])
        parts = _parts(grade)
        assert parts[part][0] == 0 and all(got == best for p, (got, best) in parts.items() if p != part)

    def test_without_the_forms(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, Machines(data, PARTS), answers=None)
        assert _lost(grade) == set(FORM_ELEMENTS)
        assert _totals(grade) == (100 - sum(FORM_ELEMENTS.values()), 6)

    def test_forms_have_their_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 3 and all(q.question_hash in final for q in forms)

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 8

    def test_the_course_holds_no_value_of_the_instance(self, lab, tmp_pub_dir):
        def course(d):
            return json.dumps(lab.NetScheme(data=d, running_lab_name=_running_name()).informations, sort_keys=True)
        first, second = lab.Data.generate(), lab.Data.generate()
        assert course(first) == course(second)
        assert first.grafana_password not in course(first)


class TestReplay:
    """The outputs the grader read live (tests/mock_data/observability/<run>.json, written by live_review.py from
    the evaluation archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}); Kathara on Docker, observability13 1.43, 2026-12-15."""

    @staticmethod
    def _replay(lab, run):
        captured = json.loads((MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            # a command the capture does not hold (a typed query of another answer) answers as a failed one;
            # test_final, which loses nothing, shows that no other command is missing
            out, code = captured['outputs'].get(f"{machine} {step}", {}).get(command, ('', 1))
            return out, code

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output, answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (100, 6) == tuple(captured['total'])

    @pytest.mark.parametrize('part', PARTS)
    def test_each_solve_state(self, lab, part, tmp_pub_dir):
        state = f"solve_{part}"
        data, output, captured = self._replay(lab, state)
        parts = _parts(_simulate(lab, data, output, answers=state))
        assert parts[part] == (POINTS[part], POINTS[part])
        assert all(got == 0 for p, (got, _) in parts.items() if p != part)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert _lost(grade) == set(FORM_ELEMENTS)
        assert _totals(grade) == (100 - sum(FORM_ELEMENTS.values()), 6)
