"""Tests of lib/observability.py and of the scripts it copies into the machines (lib/obs_app.py, lib/obs_probe.py):
the demo services (exposition, logs, the tracer and its propagators, a store of three services run in this process),
the probe actions against a stand-in of their HTTP requests, the renderers of the reference files, the promtool
series, the parsers and the command builders.  The facts they rest on were measured live (observability13 1.43,
2026-12-15: Loki 3.7.11, Alloy 1.23.0, Grafana 13.4.0, otelcol 0.167.0, Jaeger 2.23.0, Prometheus 2.53.3)."""
import base64
import contextlib
import json
import random
import sys
import threading
import time
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import obs_app  # noqa: E402
import obs_probe  # noqa: E402
import observability as o  # noqa: E402


def make_grade(responses: dict):
    grade = MagicMock()

    def _test(machine_name, command, step=1, **kwargs):
        return responses.get(command, ('', 0))

    grade.test.side_effect = _test
    return grade


def spec_of(command: str) -> dict:
    """The SPEC of a probe command line."""
    text = command.split()[3]
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


# ---------------------------------------------------------------------------
# obs_app: helpers, metrics, logs
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_iso_now(self):
        assert obs_app.iso_now(0.5) == "1970-01-01T00:00:00.500Z"

    @pytest.mark.parametrize("value,text", [(3, "3"), (2.0, "2"), (0.25, "0.25"), (float("inf"), "+Inf"), (True, "1")])
    def test_format_number(self, value, text):
        assert obs_app.format_number(value) == text

    def test_logfmt_quotes_what_needs_it(self):
        line = obs_app.logfmt([("level", "info"), ("msg", 'request "served"'), ("path", "/cart"), ("n", 3)])
        assert line == 'level=info msg="request \\"served\\"" path=/cart n=3'

    def test_draw_latency_bounds(self):
        rng = random.Random(1)
        spec = o.latency(20, 10, 0.5, (400, 500))
        values = [obs_app.draw_latency(spec, rng) for _ in range(400)]
        assert all(0.02 <= v <= 0.03 or 0.4 <= v <= 0.5 for v in values)
        assert any(v >= 0.4 for v in values) and any(v <= 0.03 for v in values)

    def test_draw_status(self):
        rng = random.Random(2)
        statuses = [obs_app.draw_status(0.25, 201, rng) for _ in range(2000)]
        errors = sum(1 for s in statuses if s >= 500)
        assert set(statuses) <= {201, 500, 502, 503} and 400 < errors < 600


class TestMetrics:
    def test_counter_and_histogram(self):
        m = obs_app.Metrics("shop", ("vhost", "code"), ("vhost",), (0.1, 0.5))
        m.observe({"vhost": "a", "code": 200}, 0.05)
        m.observe({"vhost": "a", "code": 500}, 0.3)
        m.observe({"vhost": "a", "code": 200}, 2.0)
        text = m.exposition()
        assert 'shop_http_requests_total{vhost="a",code="200"} 2' in text
        assert 'shop_http_requests_total{vhost="a",code="500"} 1' in text
        assert 'shop_http_request_duration_seconds_bucket{vhost="a",le="0.1"} 1' in text
        assert 'shop_http_request_duration_seconds_bucket{vhost="a",le="0.5"} 2' in text
        assert 'shop_http_request_duration_seconds_bucket{vhost="a",le="+Inf"} 3' in text
        assert 'shop_http_request_duration_seconds_count{vhost="a"} 3' in text
        assert "# TYPE shop_http_request_duration_seconds histogram" in text

    def test_declared_series_start_at_zero(self):
        m = obs_app.Metrics("x", ("code",), ())
        m.declare({"code": 500})
        m.declare({"code": 500})
        assert 'x_http_requests_total{code="500"} 0' in m.exposition()
        m.observe({"code": 500}, 0.1)
        assert 'x_http_requests_total{code="500"} 1' in m.exposition()


@pytest.fixture
def shop(tmp_path):
    config = o.shop_config({"/checkout": 1.0}, 0.0, (0.1, 0.3), {"/img/logo.png": 0.0})
    config["log"] = str(tmp_path / "shop.log")
    return obs_app.Shop(config, rng=random.Random(3))


class TestShop:
    def test_error_series_declared(self, shop):
        text = shop.metrics.exposition()
        for vhost in o.VHOSTS:
            assert f'shop_http_requests_total{{vhost="{vhost}",path="/",code="500"}} 0' in text

    def test_outcome(self, shop):
        status, duration, label = shop.outcome(o.SHOP_VHOST, "/checkout")
        assert status >= 500 and label == "/checkout" and duration > 0
        assert shop.outcome(o.SHOP_VHOST, "/nowhere")[::2] == (404, "other")
        assert shop.outcome("other.example", "/")[::2] == (404, "other")

    def test_requests_and_log(self, shop, tmp_path):
        server = obs_app.serve(shop, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        try:
            for path in ("/cart", "/checkout", f"{o.PROBE_PREFIX}abc-shop"):
                request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": o.SHOP_VHOST})
                try:
                    urllib.request.urlopen(request, timeout=5).read()
                except urllib.error.HTTPError:
                    pass
        finally:
            server.shutdown()
        lines = (tmp_path / "shop.log").read_text().splitlines()
        assert len(lines) == 3
        assert "msg=\"request served\"" in lines[0] and "path=/cart status=200" in lines[0]
        assert lines[1].startswith("ts=") and "level=error" in lines[1] and "path=/checkout" in lines[1]
        assert "probe received" in lines[2]
        text = shop.metrics.exposition()
        assert f'shop_http_requests_total{{vhost="{o.SHOP_VHOST}",path="/cart",code="200"}} 1' in text
        assert "abc" not in text            # a marker request is counted in no metric


@pytest.fixture
def orders(tmp_path):
    config = o.orders_config(0.0, 1.0, (0.1, 0.3))
    config.update(log=str(tmp_path / "api.log"), mode_file=str(tmp_path / "mode"))
    for spec in config["routes"].values():
        spec["latency"] = o.latency(1, 1)
    return obs_app.Orders(config, rng=random.Random(4))


class TestOrders:
    def test_routes(self, orders):
        assert orders.route_of("POST", "/orders") == "/orders"
        assert orders.route_of("GET", "/orders/123") == "/orders/{id}"
        assert orders.route_of("GET", "/stock") == "/stock"
        assert orders.route_of("GET", "/other") is None

    def test_degraded_mode(self, orders, tmp_path):
        assert orders.error_ratio() == 0.0
        (tmp_path / "mode").write_text("degraded\n")
        assert orders.error_ratio() == 1.0

    def test_json_lines(self, orders, tmp_path):
        server = obs_app.serve(orders, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        try:
            body = json.dumps({"customer": "c-7"}).encode()
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/orders", data=body,
                                                          method="POST"), timeout=5).read()
            metrics = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5).read().decode()
        finally:
            server.shutdown()
        records = [json.loads(line) for line in (tmp_path / "api.log").read_text().splitlines()]
        assert [r["level"] for r in records] == ["debug", "info"]
        info = records[1]
        assert info["route"] == "/orders" and info["status"] == 201 and info["customer"] == "c-7"
        assert {"ts", "logger", "msg", "method", "duration_ms", "order_id"} <= set(info)
        assert 'orders_http_requests_total{route="/orders",method="POST",code="201"} 1' in metrics
        assert 'orders_http_requests_total{route="/stock",method="GET",code="500"} 0' in metrics


# ---------------------------------------------------------------------------
# obs_app: the tracer and the store
# ---------------------------------------------------------------------------


class TestPropagation:
    TRACE, SPAN = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"

    @pytest.mark.parametrize("propagator", ["tracecontext", "b3", "b3multi"])
    def test_round_trip(self, propagator):
        headers = obs_app.inject_context(self.TRACE, self.SPAN, [propagator])
        assert obs_app.extract_context(headers, [propagator]) == (self.TRACE, self.SPAN)

    def test_traceparent(self):
        assert obs_app.inject_context(self.TRACE, self.SPAN, ["tracecontext"]) == {
            "traceparent": f"00-{self.TRACE}-{self.SPAN}-01"}

    def test_another_propagator_sees_nothing(self):
        headers = obs_app.inject_context(self.TRACE, self.SPAN, ["tracecontext"])
        assert obs_app.extract_context(headers, ["b3"]) == (None, None)

    def test_short_b3_trace_id(self):
        assert obs_app.extract_context({"b3": f"a3ce929d0e0e4736-{self.SPAN}-1"}, ["b3"]) == (
            "0000000000000000a3ce929d0e0e4736", self.SPAN)

    def test_invalid_traceparent(self):
        assert obs_app.extract_context({"traceparent": "00-" + "0" * 32 + f"-{self.SPAN}-01"},
                                       ["tracecontext"]) == (None, None)

    def test_resource_attributes(self):
        assert obs_app.parse_resource_attributes("a=1, b = x%20y,bad") == {"a": "1", "b": "x y"}


class TestTracer:
    def test_settings(self):
        t = obs_app.Tracer("svc", {"OTEL_SERVICE_NAME": "cart", "OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318/",
                                   "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json", "OTEL_PROPAGATORS": "b3, tracecontext",
                                   "OTEL_RESOURCE_ATTRIBUTES": "deployment.environment.name=qa"})
        assert (t.service, t.endpoint, t.propagators) == ("cart", "http://c:4318/v1/traces", ["b3", "tracecontext"])
        assert t.resource["deployment.environment.name"] == "qa" and t.resource["service.name"] == "cart"
        assert t.problem() == ""

    @pytest.mark.parametrize("env,word", [({"OTEL_TRACES_EXPORTER": "none"}, "none"),
                                          ({}, "http/protobuf"), ({"OTEL_TRACES_EXPORTER": "zipkin"}, "zipkin")])
    def test_problems(self, env, word):
        assert word in obs_app.Tracer("s", env).problem()

    def test_payload(self):
        sent = []
        t = obs_app.Tracer("s", {"OTEL_EXPORTER_OTLP_PROTOCOL": "http/json"}, sender=sent.append)
        root = t.start_span("GET /x", "server", {}, {"k": 1})
        child = root.child("work")
        child.end()
        root.end()
        assert t.flush() == 2
        doc = json.loads(sent[0])
        spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert [s["name"] for s in spans] == ["work", "GET /x"]
        assert spans[0]["parentSpanId"] == spans[1]["spanId"] and "parentSpanId" not in spans[1]
        assert spans[1]["kind"] == 2 and spans[0]["kind"] == 1 and len(spans[1]["traceId"]) == 32
        assert int(spans[1]["endTimeUnixNano"]) >= int(spans[1]["startTimeUnixNano"])
        assert {"key": "k", "value": {"intValue": "1"}} in spans[1]["attributes"]

    def test_nothing_queued_without_exporter(self):
        t = obs_app.Tracer("s", {"OTEL_TRACES_EXPORTER": "none"}, sender=lambda body: None)
        t.start_span("x").end()
        assert t.flush() == 0

    def test_failed_export_is_reported_once(self, capsys):
        def refuse(body):
            raise OSError("connection refused")
        t = obs_app.Tracer("s", {"OTEL_EXPORTER_OTLP_PROTOCOL": "http/json"}, sender=refuse)
        for _ in range(2):
            t.start_span("x").end()
            t.flush()
        assert capsys.readouterr().err.count("failed") == 1


def run_store(env_of, settings_slow=""):
    """The three services of the store in this process: their exported spans, the frontend's port, the servers."""
    sent = []
    config = {"services": {}}
    servers = {}
    for name in reversed(obs_app.STORE_SERVICES):
        env = dict(env_of(name))
        env.update(o.service_settings(name, settings_slow))
        tracer = obs_app.Tracer(name, env, sender=sent.append)
        service = obs_app.StoreService(name, config, env=env, rng=random.Random(5), tracer=tracer)
        server = obs_app.serve(service, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers[name] = (server, service)
        config["services"][name] = {"port": server.server_address[1]}
    config["services"]["frontend"]["next"] = f"http://127.0.0.1:{config['services']['cart']['port']}/cart"
    config["services"]["cart"]["next"] = f"http://127.0.0.1:{config['services']['payment']['port']}/authorize"
    for name, (server, service) in servers.items():
        service.config = config["services"][name]
    return sent, config["services"]["frontend"]["port"], servers


def spans_of(sent):
    spans = []
    for body in sent:
        for rs in json.loads(body)["resourceSpans"]:
            service = obs_probe.otlp_attributes(rs["resource"]["attributes"])["service.name"]
            for s in rs["scopeSpans"][0]["spans"]:
                spans.append(dict(s, service=service))
    return spans


class TestStore:
    def checkout(self, faulty=None, slow=""):
        def env_of(name):
            return {"OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
                    "OTEL_PROPAGATORS": "b3" if name == faulty else "tracecontext"}
        sent, port, servers = run_store(env_of, slow)
        try:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/checkout", headers={o.PROBE_HEADER: "n0nce"})
            urllib.request.urlopen(request, timeout=10).read()
            for server, service in servers.values():
                service.tracer.flush()
        finally:
            for server, _ in servers.values():
                server.shutdown()
        return spans_of(sent)

    def test_one_trace_through_three_services(self):
        spans = self.checkout()
        assert len({s["traceId"] for s in spans}) == 1
        assert {s["service"] for s in spans} == set(obs_app.STORE_SERVICES)
        root = [s for s in spans if "parentSpanId" not in s]
        assert len(root) == 1 and root[0]["name"] == "GET /checkout"
        assert {"key": o.PROBE_ATTRIBUTE, "value": {"stringValue": "n0nce"}} in root[0]["attributes"]
        assert sum(1 for s in spans if s["name"] == "price lookup") == 3

    def test_a_wrong_propagator_breaks_the_trace(self):
        spans = self.checkout(faulty="payment")
        traces = {s["traceId"] for s in spans}
        assert len(traces) == 2
        payment = {s["traceId"] for s in spans if s["service"] == "payment"}
        assert len(payment) == 1 and payment != {s["traceId"] for s in spans if s["service"] == "frontend"}

    def test_the_slow_setting(self):
        spans = self.checkout(slow="FRAUD_CHECK")
        fraud = [s for s in spans if s["name"] == "fraud-check"]
        assert (int(fraud[0]["endTimeUnixNano"]) - int(fraud[0]["startTimeUnixNano"])) / 1e6 > 400

    def test_settings_agree_with_the_grader(self):
        for name, (service, span, slow, fast, _, _, _) in obs_app.SLOW_SETTINGS.items():
            assert o.SLOW_SETTINGS[name] == (service, span, slow, fast)
        assert set(obs_app.SLOW_SETTINGS) == set(o.SLOW_SETTINGS)


class _End(Exception):
    """Raised in target_loop() to end it."""


class TestLoad:
    @pytest.fixture
    def started(self):
        """started(load, target) runs load.target_loop(target) in a thread.  The loop is made to run for ever:
        left alone it would send its requests, a thread each, during the tests that follow."""
        running = []

        def start(load, target):
            def loop():
                with contextlib.suppress(_End):
                    load.target_loop(target)
            thread = threading.Thread(target=loop, daemon=True)
            running.append((load, thread))
            thread.start()

        def end(rate):
            raise _End

        yield start
        for load, thread in running:
            load.rng.expovariate = end      # asked before each request
            thread.join(5)
            assert not thread.is_alive()

    def test_the_rate_does_not_wait_for_the_answers(self, started):
        """A target whose answers take 0.2 s still gets its rate (each request in a thread of its own)."""
        load = obs_app.Load({}, rng=random.Random(6))
        seen = []

        def slow(target):
            seen.append(time.time())
            time.sleep(0.2)
            return 200, 0.2, "/", "GET"
        load.request = slow
        started(load, {"name": "t", "rate": 40})
        time.sleep(1.0)
        assert len(seen) >= 20          # about 40; one request after the other would give 5

    def test_requests_in_flight_are_bounded(self, started):
        load = obs_app.Load({"max_in_flight": 2}, rng=random.Random(7))
        release = threading.Event()
        load.request = lambda target: (release.wait(2), (200, 0.0, "/", "GET"))[1]
        started(load, {"name": "t", "rate": 50})
        time.sleep(0.5)
        release.set()
        assert any("request skipped" in line for _, line in load.lines)

    def test_push(self):
        load = obs_app.Load({"loki": {"url": "http://loki/push", "labels": {"job": "loadgen"}}})
        load.note("error", msg="request failed", status=500)
        bodies = []

        class Answer:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b""

        original = urllib.request.urlopen
        urllib.request.urlopen = lambda request, timeout=None: (bodies.append(request.data), Answer())[1]
        try:
            load.push()
        finally:
            urllib.request.urlopen = original
        doc = json.loads(bodies[0])
        assert doc["streams"][0]["stream"] == {"job": "loadgen"}
        assert doc["streams"][0]["values"][0][1] == 'level=error msg="request failed" status=500'
        assert load.lines == []


# ---------------------------------------------------------------------------
# obs_probe
# ---------------------------------------------------------------------------


class FakeHttp:
    """Stands for obs_probe.http: the first route whose key is in the URL answers."""

    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def __call__(self, url, data=None, method=None, headers=None, timeout=None):
        self.urls.append(url)
        for key, answer in self.routes.items():
            if key in url:
                return answer(url) if callable(answer) else answer
        return 404, "not found"


def vector(value, **labels):
    return 200, json.dumps({"status": "success", "data": {"resultType": "vector",
                                                          "result": [{"metric": labels, "value": [1, str(value)]}]}})


class TestProbe:
    def test_decode_spec(self):
        assert obs_probe.decode_spec(o._b64url({"a": 1})) == {"a": 1}

    def test_reduce_answer(self):
        assert obs_probe.reduce_answer(0, "refused")["errorType"] == "unreachable"
        assert obs_probe.reduce_answer(400, '{"status":"error","errorType":"bad_data","error":"x"}')["errorType"] == "bad_data"
        streams = json.dumps({"status": "success", "data": {"resultType": "streams", "result": [
            {"stream": {"job": "a"}, "values": [["1", "x"], ["2", "y"]]}]}})
        assert obs_probe.reduce_answer(200, streams)["result"] == [{"stream": {"job": "a"}, "lines": 2}]

    def test_counted(self):
        assert obs_probe.counted(' {job="x"} |= "e" ', "5m") == 'sum(count_over_time({job="x"} |= "e" [5m]))'

    @pytest.mark.parametrize("expr", ['x{v=~"$vhost"}', 'x{v=~"${vhost}"}', 'x{v=~"${vhost:regex}"}',
                                      'x{v=~"[[vhost]]"}'])
    def test_substitute(self, expr):
        assert obs_probe.substitute(expr, {"vhost": ".+"}) == 'x{v=~".+"}'

    def test_substitute_leaves_other_names(self):
        assert obs_probe.substitute("$vhosts $__interval", {"vhost": "a"}) == "$vhosts $__interval"

    def test_json_documents(self):
        assert obs_probe.json_documents('{"a":1}') == [{"a": 1}]
        assert obs_probe.json_documents('{"a":1}\n{"b":2}\n') == [{"a": 1}, {"b": 2}]

    def test_logql(self, monkeypatch):
        fake = FakeHttp({"/loki/api/v1/query": vector(3, vhost="a")})
        monkeypatch.setattr(obs_probe, "http", fake)
        answer = obs_probe.logql({"loki": "http://l", "pairs": [{"id": "x", "kind": "log", "expr": '{a="b"}',
                                                                  "ref": '{a="b"}'}]})
        assert answer["results"]["x"]["expr"]["result"][0]["value"][1] == "3"
        assert "count_over_time" in urllib.parse.unquote(fake.urls[0])

    def test_recorded_reads_at_the_evaluation_instant(self, monkeypatch):
        now = time.time()
        stamp = round(now - 7, 3)

        def answer(url):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if query["query"][0].startswith("max(timestamp("):
                return vector(stamp)
            return vector(float(query["time"][0]))
        monkeypatch.setattr(obs_probe, "http", FakeHttp({"/api/v1/query": answer}))
        result = obs_probe.recorded({"prom": "http://p", "pairs": [{"id": "r", "expr": "a:b:c", "ref": "x"}]})
        assert result["instants"]["r"] == stamp
        assert float(result["results"]["r"]["expr"]["result"][0]["value"][1]) == pytest.approx(stamp, abs=1e-3)

    def test_grafana(self, monkeypatch):
        dashboard = o.grafana_dashboard(0.02)
        routes = {
            "/api/health": (200, "{}"),
            "/api/datasources/uid/prom/health": (200, '{"status":"OK","message":"fine"}'),
            "/api/datasources/uid/loki/health": (200, '{"status":"ERROR","message":"down"}'),
            "/api/datasources": (200, json.dumps([{"uid": "prom", "type": "prometheus", "url": "http://obs:9090",
                                                    "readOnly": True}, {"uid": "loki", "type": "loki"}])),
            "/api/dashboards/uid/": (200, json.dumps({"meta": {"provisioned": True, "folderTitle": "Shop"},
                                                       "dashboard": dashboard})),
            "/loki/api/v1/query": vector(4),
            "/api/v1/query": vector(0.5),
        }
        fake = FakeHttp(routes)
        monkeypatch.setattr(obs_probe, "http", fake)
        spec = {"grafana": "http://g:3000", "password": "pw", "uid": o.GRAFANA_UID, "prom": "http://obs:9090",
                "loki": "http://obs:3100", "variables": {"vhost": ".+"}, "refs": o.panel_references(0.02)}
        answer = obs_probe.grafana(spec)
        state = o.parse_grafana(json.dumps(answer) + "\n===RC 0")
        assert state.datasource("prom")["health"] == "OK" and state.datasource("loki")["health"] == "ERROR"
        assert state.meta["provisioned"] is True and state.title == o.GRAFANA_TITLE
        assert state.panel(o.PANEL_ERRORS)["unit"] == "percentunit"
        assert state.variable("vhost")["includeAll"] is True
        assert o.matches(*state.comparison.pair(o.PANEL_RATE))
        assert any('vhost=~".+"' in urllib.parse.unquote_plus(u) for u in fake.urls)

    def test_jaeger(self, monkeypatch):
        def traces(url):
            service = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["query.service_name"][0]
            spans = [{"traceId": "t1", "spanId": "s1", "name": "GET /checkout", "kind": 2, "startTimeUnixNano": "1",
                      "endTimeUnixNano": "50000001",
                      "attributes": [{"key": "sre.probe", "value": {"stringValue": NONCE["v"]}}]}]
            if service != "frontend":
                spans = [{"traceId": "t9", "spanId": "s9", "name": "fraud-check", "kind": 1, "startTimeUnixNano": "1",
                          "endTimeUnixNano": "700000001", "attributes": []}]
            doc = {"result": {"resourceSpans": [{"resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": service}}]}, "scopeSpans": [{"spans": spans}]}]}}
            return 200, json.dumps(doc)

        NONCE = {"v": ""}
        original = obs_probe.secrets.token_hex
        monkeypatch.setattr(obs_probe.secrets, "token_hex", lambda n: NONCE.update(v=original(n)) or NONCE["v"])
        monkeypatch.setattr(obs_probe, "http", FakeHttp({"/checkout": (200, "{}"), "/api/v3/traces": traces}))
        answer = obs_probe.jaeger({"url": "http://f/checkout", "jaeger": "http://j", "count": 1, "wait": 1,
                                   "others": ["payment"]})
        t = o.parse_traces(json.dumps(answer) + "\n===RC 0")
        assert t.nonce == NONCE["v"] and len(t.traces) == 1 and t.roots()[0]["ms"] == 50.0
        assert t.other_count("payment") == 1 and t.slowest("payment", "fraud-check") == 700.0
        assert t.complete() == 0

    def test_alloy(self, monkeypatch):
        components = [{"localID": "loki.write.obs", "name": "loki.write", "health": {"state": "healthy"}}]
        monkeypatch.setattr(obs_probe, "http", FakeHttp({"/api/v0/web/components": (200, json.dumps(components))}))
        out = json.dumps(obs_probe.alloy({"url": "http://a"})) + "\n===RC 0"
        assert o.parse_alloy(out) == [{"id": "loki.write.obs", "name": "loki.write", "health": "healthy",
                                       "message": ""}]


# ---------------------------------------------------------------------------
# observability: renderers
# ---------------------------------------------------------------------------


class TestRenderers:
    def test_yaml_files_parse(self):
        for text in (o.LOKI_YAML, o.grafana_datasources("obs"), o.GRAFANA_PROVIDER_YAML, o.otelcol_config("obs", "qa"),
                     o.alertmanager_yml("pc"), o.slo_rules(0.995, 0.3), o.burn_rules("obs"),
                     o.prometheus_yml([o.scrape_job("a", ["h:1"])], ["/r.yml"], "localhost:9093")):
            assert isinstance(yaml.safe_load(text), dict)

    def test_slo_rules(self):
        doc = yaml.safe_load(o.slo_rules(0.99, 0.25))
        rules = doc["groups"][0]["rules"]
        assert [r["record"] for r in rules] == list(o.SLO_RECORDS)
        assert 'le="0.25"' in rules[2]["expr"] and "[30d]" in rules[4]["expr"] and "0.99" in rules[4]["expr"]
        assert all(f'vhost="{o.SHOP_VHOST}"' in r["expr"] for r in rules if r["record"] != o.REC_TARGET)

    def test_burn_rules(self):
        groups = yaml.safe_load(o.burn_rules("obs"))["groups"]
        records = [r["record"] for r in groups[0]["rules"]]
        assert records == [o.error_ratio_record(w) for w in ("5m", "30m", "1h", "2h", "6h", "1d", "3d")]
        alerts = groups[1]["rules"]
        assert [a["labels"]["severity"] for a in alerts] == ["page", "ticket"]
        assert all(a["alert"] == o.ALERT_NAME and a["annotations"]["runbook_url"] == o.runbook_url("obs")
                   for a in alerts)
        assert "14.4 * 0.001" in alerts[0]["expr"] and "rate6h > (6 * 0.001)" in alerts[0]["expr"]

    def test_alertmanager(self):
        doc = yaml.safe_load(o.alertmanager_yml("pc"))
        assert doc["route"]["routes"][0] == {"matchers": ['severity="page"'], "receiver": "oncall"}
        assert doc["inhibit_rules"][0]["equal"] == ["slo"]
        assert doc["receivers"][0]["webhook_configs"][0]["url"] == "http://pc:8080/hook/oncall"

    def test_otelcol(self):
        doc = yaml.safe_load(o.otelcol_config("obs", "qa"))
        assert doc["receivers"]["otlp"]["protocols"]["http"]["endpoint"] == "127.0.0.1:4318"
        assert doc["service"]["pipelines"]["traces"] == {"receivers": ["otlp"],
                                                         "processors": ["memory_limiter", "transform"],
                                                         "exporters": ["otlp_grpc"]}
        assert "batch" not in doc["processors"] and doc["exporters"]["otlp_grpc"]["sending_queue"]["batch"]
        assert 'set(resource.attributes["deployment.environment.name"], "qa")' in \
            doc["processors"]["transform"]["trace_statements"]

    def test_alloy_configs(self):
        web = o.alloy_web("obs")
        assert web.count('"job" = "nginx"') == 2 and 'external_labels = {host = "web"}' in web
        api = o.alloy_api("obs")
        for stage in ("stage.json", "stage.drop", "stage.timestamp", "stage.labels", "stage.metrics"):
            assert stage in api
        assert api.index("stage.drop") < api.index("stage.metrics")

    def test_dashboard(self):
        d = o.grafana_dashboard(0.03)
        assert d["uid"] == o.GRAFANA_UID and [p["type"] for p in d["panels"]] == list(o.PANEL_TYPES.values())
        assert d["panels"][1]["fieldConfig"]["defaults"]["thresholds"]["steps"][1] == {"color": "red", "value": 0.03}
        assert json.loads(o.grafana_dashboard_json(0.03)) == d

    def test_panel_references(self):
        refs = o.panel_references(0.02)
        assert all("$vhost" not in r["expr"] for r in refs.values())
        assert refs[o.PANEL_LOGS]["kind"] == "log"

    def test_nginx_site(self):
        site = o.nginx_site()
        assert all(f"server_name {v};" in site and f"{v}.access.log timed" in site for v in o.VHOSTS)
        assert "$request_time" in site

    def test_store_env(self):
        text = o.store_env("payment", o.service_settings("payment", "FRAUD_CHECK"), propagators="b3")
        assert "OTEL_TRACES_EXPORTER=none" in text and "OTEL_PROPAGATORS=b3" in text
        assert "FRAUD_CHECK=sync" in text and "VAULT_POOL_SIZE=8" in text
        assert "# FRAUD_CHECK (async | sync): how the fraud check of a payment is called" in text
        assert set(o.SETTING_HELP) == set(o.SLOW_SETTINGS)

    def test_load_config(self):
        config = o.load_config("web", "api", "store", "obs", {"shop": 6})
        assert [t["name"] for t in config["targets"]] == ["shop", "static", "orders", "store"]
        assert config["targets"][0]["rate"] == 6 and config["loki"]["labels"]["job"] == "loadgen"

    def test_shop_config_errors(self):
        config = o.shop_config({"/checkout": 0.05}, 0.1, (0.1,), {"/img/logo.png": 0.04})
        assert config["vhosts"][o.VHOSTS[0]]["paths"]["/checkout"]["error"] == 0.05
        assert config["vhosts"][o.VHOSTS[1]]["paths"]["/img/logo.png"]["error"] == 0.04


# ---------------------------------------------------------------------------
# observability: promtool series
# ---------------------------------------------------------------------------


def expand(notation: str):
    """The values of promtool's notation a+bxn (n+1 values per term)."""
    values = []
    for term in notation.split():
        start, _, rest = term.partition("+")
        step, _, count = rest.partition("x")
        values += [float(start) + float(step) * i for i in range(int(count) + 1)]
    return values


class TestSeries:
    def test_counter_series(self):
        values = expand(o.counter_series([(1, 3), (10, 2), (1, 2)]))
        increments = [b - a for a, b in zip(values, values[1:])]
        assert values[0] == 0 and increments == [1, 1, 1, 10, 10, 1, 1]

    def test_scenario_ratio(self):
        (_, good), (_, bad) = o.scenario_series([(0.01, 60), (0.5, 10)])
        g, b = expand(good), expand(bad)
        assert len(g) == len(b) == 71              # the value at 0, then one per minute
        assert (b[60] - b[59]) / ((b[60] - b[59]) + (g[60] - g[59])) == pytest.approx(0.01)
        assert (b[65] - b[64]) / ((b[65] - b[64]) + (g[65] - g[64])) == pytest.approx(0.5)

    def test_scenarios(self):
        docs = o.burn_scenarios("/x.yml")
        assert set(docs) == {"quiet", "outage", "outage_early", "outage_over", "medium", "slow", "spike"}
        assert all(d["rule_files"] == ["/x.yml"] for d in docs.values())
        command = o.promtool_cmd(docs)
        assert command.count("promtool test rules") == 7 and "===T outage_over" in command

    def test_promtool_parser(self):
        out = "===T a\n  SUCCESS\n===RC 0\n===T b\n  FAILED:\n===RC 1"
        assert o.parse_promtool(out) == {"a": True, "b": False}


# ---------------------------------------------------------------------------
# observability: parsers and comparisons
# ---------------------------------------------------------------------------


class TestParsers:
    def test_units(self):
        out = o.units_cmd(("alloy", "nginx"))
        assert "systemctl is-enabled 'alloy'" not in out and "is-enabled alloy" in out
        units = o.parse_units("alloy active enabled\nnginx inactive\n\n===RC 0")
        assert o.unit_ok(units, "alloy") == (True, True) and o.unit_ok(units, "nginx") == (False, False)

    def test_markers(self):
        doc = {"nonce": "n1", "t0": 100.0, "sent": [200], "lines": [
            {"labels": {"job": "nginx", "vhost": "a", "host": "web"}, "ts": 99.0, "line": "GET /sre-probe-n1-a"}],
            "series": {'{job="nginx"}': [{"job": "nginx", "vhost": "a", "status": "200"}]},
            "metrics_before": {}, "metrics_after": {'m{level="error"}': 3.0}}
        m = o.parse_markers(json.dumps(doc) + "\n===RC 0")
        assert len(m.matching("n1", job="nginx", vhost="a")) == 1 and not m.matching("n1", vhost="b")
        assert o.bad_labels(m.stream_label_sets('{job="nginx"}'), o.ALLOWED_LABELS_WEB) == ["status"]
        assert o.bad_labels(m.stream_label_sets('{job="x"}'), o.ALLOWED_LABELS_WEB) is None
        assert m.metric_delta("m") == 3.0 and m.metric_delta("other") is None

    def test_not_run(self):
        assert not o.parse_markers("").ran and not o.parse_grafana("").ran and not o.parse_traces("").ran
        assert o.parse_alloy("") is None

    def test_tight_comparison(self):
        def result(*pairs):
            return o.QueryResult(True, "vector", list(pairs))
        a = result(({"vhost": "a"}, 0.1), ({"vhost": "b"}, 0.2))
        assert o.matches(a, result(({"vhost": "b"}, 0.2), ({"vhost": "a"}, 0.1)))
        assert not o.matches(a, result(({"vhost": "a"}, 0.1), ({"vhost": "b"}, 0.2001)))
        assert o.matches(result(({}, 0.9951)), result(({}, 0.99515)), rel_tol=1e-4)
        assert not o.matches(result(), result())          # an empty reference matches nothing

    def test_url_host(self):
        assert o.url_host("http://obs:9090/") == "obs" and o.url_host("obs:9090") == ""

    def test_traces_parser(self):
        doc = {"nonce": "n", "traces": [{"trace": "t", "spans": [
            {"service": s, "name": n, "parent": p, "ms": ms} for s, n, p, ms in (
                ("frontend", "GET /checkout", "", 60.0), ("cart", "GET /cart", "x", 30.0),
                ("payment", "fraud-check", "y", 4.0))]}],
            "resources": {"cart": {"deployment.environment.name": "qa"}},
            "others": {"payment": {"traces": 2, "max_ms": {"fraud-check": 5.0}}, "cart": "500: error"}}
        t = o.parse_traces(json.dumps(doc) + "\n===RC 0")
        assert t.complete() == 1 and [r["ms"] for r in t.roots()] == [60.0]
        assert t.slowest("payment", "fraud-check") == 5.0 and t.slowest("cart", "nothing") is None
        assert t.other_count("payment") == 2 and t.other_count("cart") == 0


class TestWrappers:
    def test_markers_wrapper(self):
        spec = {"loki": "http://obs:3100", "wait": 5}
        command = o.probe_cmd("markers", spec)
        grade = make_grade({command: ('{"nonce":"z","lines":[]}\n===RC 0', 0)})
        assert o.markers(grade, "web", spec).nonce == "z"
        assert spec_of(command) == spec

    def test_compare_logql_spec(self):
        grade = make_grade({})
        o.compare_logql(grade, "obs", "http://127.0.0.1:3100", [("q", "metric", "a", "b")])
        command = grade.test.call_args[0][1]
        assert spec_of(command)["pairs"] == [{"id": "q", "kind": "metric", "expr": "a", "ref": "b", "range": "5m"}]

    def test_installers(self):
        ns = MagicMock()
        o.install_app(ns, "web")
        o.install_probe(ns, "web")
        paths = [c.args[1] for c in ns.file.call_args_list]
        assert paths == [o.APP_PATH, o.PROBE_PATH]
        assert "class Tracer" in ns.file.call_args_list[0].args[2]
