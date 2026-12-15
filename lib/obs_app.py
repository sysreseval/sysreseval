#!/usr/bin/env python3
"""Demo services of the observability lab (standard library only; copied into the machines by
`observability.install_app`, run by systemd units).

    obs_app.py shop CONFIG.json             the online shop behind nginx: virtual hosts, a logfmt log,
                                            Prometheus metrics on a port of their own
    obs_app.py orders CONFIG.json           the orders API: one JSON line per event in its log, Prometheus
                                            metrics on /metrics, a degraded mode switched by a file
    obs_app.py store SERVICE CONFIG.json    one of the three traced services of the store (frontend, cart,
                                            payment), configured by the OTEL_* variables of its environment
    obs_app.py load CONFIG.json             the load generator of the lab, whose own log lines are pushed
                                            to Loki (job="loadgen")

Every request is real (the load generator sends them), its outcome drawn: an error with the probability
the configuration gives its path, a duration drawn from the latency of its path (the service sleeps that
long).  The values the lab compares are therefore never computed in advance: the grader evaluates the
student's query and its reference at one same instant.

Latency specification: {"base_ms", "jitter_ms", "slow_share", "slow_ms": [low, high]}: base + uniform
jitter, and with probability slow_share a duration drawn in slow_ms instead.

A request whose path starts with /sre-probe- (the grader's marker requests) is answered 200 at once,
written to the log, and counted in no metric.

The tracer of `store` is a small OpenTelemetry SDK of our own: spans exported as OTLP/HTTP with the JSON
encoding (POST <endpoint>/v1/traces) by a batch thread, the W3C trace context (traceparent), B3 single
(b3) and B3 multi (X-B3-*) propagators.  It reads OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES,
OTEL_TRACES_EXPORTER (otlp | none | console), OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_TRACES_ENDPOINT,
OTEL_EXPORTER_OTLP_PROTOCOL / _TRACES_PROTOCOL (only http/json is supported), OTEL_PROPAGATORS and
OTEL_BSP_SCHEDULE_DELAY (milliseconds), as an SDK does.
"""
import json
import math
import os
import queue
import random
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPOSITION_TYPE = "text/plain; version=0.0.4; charset=utf-8"
PROBE_PREFIX = "/sre-probe-"
PROBE_HEADER = "X-SRE-Probe"
PROBE_ATTRIBUTE = "sre.probe"
DEFAULT_BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5)
ERROR_STATUSES = (500, 500, 502, 503)
HTTP_TIMEOUT = 5
MAX_PENDING_SPANS = 2048
MAX_PENDING_LINES = 2000
MAX_IN_FLIGHT = 50          # requests of the load generator waiting for their answer, at most
SPAN_KINDS = {"internal": 1, "server": 2, "client": 3}
STORE_SERVICES = ("frontend", "cart", "payment")
SCOPE = {"name": "sre.obs_app", "version": "1.0"}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    if not isinstance(config, dict):
        raise ValueError(f"{path}: not a JSON object")
    return config


def iso_now(now=None) -> str:
    """RFC 3339 time in UTC with milliseconds: 2026-12-15T14:00:00.123Z."""
    now = time.time() if now is None else now
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int((now % 1) * 1000):03d}Z"


def draw_latency(spec, rng=random) -> float:
    """A duration in seconds drawn from a latency specification (see the module docstring)."""
    spec = spec or {}
    if rng.random() < float(spec.get("slow_share", 0)):
        low, high = spec.get("slow_ms", (400, 900))
        ms = rng.uniform(float(low), float(high))
    else:
        ms = float(spec.get("base_ms", 20)) + rng.uniform(0, float(spec.get("jitter_ms", 0)))
    return max(ms, 0.0) / 1000.0


def draw_status(error_ratio: float, ok_status: int = 200, rng=random) -> int:
    return rng.choice(ERROR_STATUSES) if rng.random() < float(error_ratio) else int(ok_status)


def logfmt_value(value) -> str:
    text = str(value)
    if text and all(c.isalnum() or c in "-_./:@" for c in text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def logfmt(pairs) -> str:
    """One logfmt line from (key, value) pairs, in that order."""
    return " ".join(f"{k}={logfmt_value(v)}" for k, v in pairs)


class LogFile:
    """Lines appended to a file by many threads, one write per line (O_APPEND)."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, line: str) -> None:
        if not self.path:
            return
        data = (line.rstrip("\n") + "\n").encode("utf-8")
        with self.lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)


# ---------------------------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------------------------


def format_number(value) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int) or (isinstance(value, float) and value.is_integer() and abs(value) < 1e15):
        return str(int(value))
    if isinstance(value, float) and math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    return repr(round(float(value), 6))


def format_bound(bound) -> str:
    return "+Inf" if math.isinf(bound) else format_number(float(bound))


def escape_label(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def sample_line(name: str, labels, value) -> str:
    text = ",".join(f'{k}="{escape_label(v)}"' for k, v in labels)
    return f"{name}{{{text}}} {format_number(value)}" if text else f"{name} {format_number(value)}"


class Metrics:
    """A counter of requests and a histogram of their durations, both labelled, thread-safe."""

    def __init__(self, prefix: str, counter_labels, histogram_labels, buckets=DEFAULT_BUCKETS):
        self.prefix = prefix
        self.counter_labels = tuple(counter_labels)
        self.histogram_labels = tuple(histogram_labels)
        self.buckets = sorted(float(b) for b in buckets) + [math.inf]
        self.lock = threading.Lock()
        self.counts = {}                       # label values -> count
        self.histograms = {}                   # label values -> [bucket counts..., sum, count]
        self.start = time.time()

    def declare(self, labels: dict) -> None:
        """A counter series shown at 0 before its first request: a ratio over its series is 0, not missing, until
        the first error (Prometheus's advice: initialise the counters of the label sets you know)."""
        key = tuple(str(labels[k]) for k in self.counter_labels)
        with self.lock:
            self.counts.setdefault(key, 0)

    def observe(self, labels: dict, duration: float) -> None:
        ckey = tuple(str(labels[k]) for k in self.counter_labels)
        hkey = tuple(str(labels[k]) for k in self.histogram_labels)
        with self.lock:
            self.counts[ckey] = self.counts.get(ckey, 0) + 1
            h = self.histograms.setdefault(hkey, [0] * len(self.buckets) + [0.0, 0])
            for i, bound in enumerate(self.buckets):
                if duration <= bound:
                    h[i] += 1
            h[-2] += duration
            h[-1] += 1

    def exposition(self) -> str:
        name_c = f"{self.prefix}_http_requests_total"
        name_h = f"{self.prefix}_http_request_duration_seconds"
        lines = [f"# HELP {name_c} HTTP requests served, by outcome.", f"# TYPE {name_c} counter"]
        with self.lock:
            counts = dict(self.counts)
            histograms = {k: list(v) for k, v in self.histograms.items()}
        for key in sorted(counts):
            lines.append(sample_line(name_c, list(zip(self.counter_labels, key)), counts[key]))
        lines += [f"# HELP {name_h} Time spent serving HTTP requests.", f"# TYPE {name_h} histogram"]
        for key in sorted(histograms):
            h = histograms[key]
            base = list(zip(self.histogram_labels, key))
            for i, bound in enumerate(self.buckets):
                lines.append(sample_line(f"{name_h}_bucket", base + [("le", format_bound(bound))], h[i]))
            lines.append(sample_line(f"{name_h}_sum", base, h[-2]))
            lines.append(sample_line(f"{name_h}_count", base, h[-1]))
        lines += ["# HELP process_start_time_seconds Start time of the process since the epoch.",
                  "# TYPE process_start_time_seconds gauge",
                  sample_line("process_start_time_seconds", [], round(self.start, 3))]
        return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    """Dispatches to `self.server.app.handle(handler, method)`; no access log on stderr."""
    protocol_version = "HTTP/1.1"
    server_version = "obs-app/1.0"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self.server.app.handle(self, "GET")

    def do_POST(self):
        self.server.app.handle(self, "POST")

    def do_HEAD(self):
        self.server.app.handle(self, "HEAD")

    def read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(length, 1 << 20)) if length > 0 else b""

    def answer(self, status: int, body, content_type="text/plain; charset=utf-8", headers=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


def serve(app, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, int(port)), Handler)
    server.daemon_threads = True
    server.app = app
    return server


def serve_forever(*servers) -> None:
    threads = []
    for server in servers[1:]:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        threads.append(t)
    servers[0].serve_forever()


# ---------------------------------------------------------------------------
# the shop (behind nginx)
# ---------------------------------------------------------------------------


class Shop:
    """Config: listen [host, port], metrics_listen [host, port], log, buckets, vhosts: {name: {paths: {path:
    {error, latency}}}}.  Metrics shop_http_requests_total{vhost, path, code} and
    shop_http_request_duration_seconds{vhost}; a logfmt line per request."""

    def __init__(self, config: dict, rng=random):
        self.config = config
        self.rng = rng
        self.vhosts = config.get("vhosts") or {}
        self.metrics = Metrics("shop", ("vhost", "path", "code"), ("vhost",), config.get("buckets", DEFAULT_BUCKETS))
        for vhost, spec in self.vhosts.items():
            for path in (spec or {}).get("paths") or {}:
                for code in (200, 500):
                    self.metrics.declare({"vhost": vhost, "path": path, "code": code})
        self.log = LogFile(config.get("log", ""))

    def outcome(self, vhost: str, path: str):
        """(status, duration in seconds, path label) of a request."""
        paths = (self.vhosts.get(vhost) or {}).get("paths") or {}
        spec = paths.get(path)
        if spec is None:
            return 404, draw_latency({"base_ms": 2, "jitter_ms": 3}, self.rng), "other"
        return (draw_status(spec.get("error", 0), 200, self.rng), draw_latency(spec.get("latency"), self.rng), path)

    def handle(self, h: Handler, method: str) -> None:
        if method == "POST":
            h.read_body()
        vhost = (h.headers.get("Host") or "").split(":")[0].lower()
        path = urllib.parse.urlsplit(h.path).path or "/"
        if path.startswith(PROBE_PREFIX):
            self.log.write(logfmt([("ts", iso_now()), ("level", "info"), ("msg", "probe received"),
                                   ("vhost", vhost), ("method", method), ("path", path), ("status", 200)]))
            h.answer(200, "probe ok\n")
            return
        status, duration, label = self.outcome(vhost, path)
        time.sleep(duration)
        self.metrics.observe({"vhost": vhost or "unknown", "path": label, "code": status}, duration)
        level, msg = ("error", "upstream failed") if status >= 500 else ("info", "request served")
        self.log.write(logfmt([("ts", iso_now()), ("level", level), ("msg", msg), ("vhost", vhost),
                               ("method", method), ("path", path), ("status", status),
                               ("duration_ms", round(duration * 1000, 1))]))
        body = f"<html><body><h1>{vhost}</h1><p>{path}</p></body></html>\n" if status < 400 else f"error {status}\n"
        h.answer(status, body, "text/html; charset=utf-8" if status < 400 else "text/plain; charset=utf-8")

    def run(self) -> None:
        host, port = self.config.get("listen", ["127.0.0.1", 8081])
        mhost, mport = self.config.get("metrics_listen", ["0.0.0.0", 9102])
        serve_forever(serve(self, host, port), serve(MetricsPage(self.metrics), mhost, mport))


class MetricsPage:
    def __init__(self, metrics: Metrics):
        self.metrics = metrics

    def handle(self, h: Handler, method: str) -> None:
        if urllib.parse.urlsplit(h.path).path == "/metrics":
            h.answer(200, self.metrics.exposition(), EXPOSITION_TYPE)
        else:
            h.answer(404, "not found\n")


# ---------------------------------------------------------------------------
# the orders API
# ---------------------------------------------------------------------------

ORDER_ID_RE = re.compile(r"^/orders/([0-9]+)$")
ORDER_ERRORS = ("database timeout", "stock service unavailable", "deadlock found when trying to get lock")


class Orders:
    """Config: listen, log, buckets, mode_file, error_ratio, degraded_error_ratio, debug_share, customers,
    routes: {"POST /orders": {status, latency}, "GET /orders/{id}": ..., "GET /stock": ...}.
    Metrics orders_http_requests_total{route, method, code} and orders_http_request_duration_seconds{route}
    on /metrics; JSON log lines (info / error per request, debug lines of the database layer)."""

    def __init__(self, config: dict, rng=random):
        self.config = config
        self.rng = rng
        self.routes = config.get("routes") or {}
        self.metrics = Metrics("orders", ("route", "method", "code"), ("route",),
                               config.get("buckets", DEFAULT_BUCKETS))
        for key, spec in self.routes.items():
            method, _, route = key.partition(" ")
            for code in (int((spec or {}).get("status", 200)), 500):
                self.metrics.declare({"route": route, "method": method, "code": code})
        self.log = LogFile(config.get("log", ""))
        self.next_id = 10000 + rng.randrange(80000)
        self.lock = threading.Lock()

    def degraded(self) -> bool:
        try:
            with open(self.config.get("mode_file", ""), encoding="utf-8") as f:
                return f.read().strip() == "degraded"
        except OSError:
            return False

    def error_ratio(self) -> float:
        return float(self.config.get("degraded_error_ratio" if self.degraded() else "error_ratio", 0))

    def route_of(self, method: str, path: str):
        if path == "/orders":
            return "/orders"
        if ORDER_ID_RE.match(path):
            return "/orders/{id}"
        if path == "/stock":
            return "/stock"
        return None

    def line(self, level: str, logger: str, msg: str, **fields) -> str:
        record = {"ts": iso_now(fields.pop("now", None)), "level": level, "logger": logger, "msg": msg}
        record.update(fields)
        return json.dumps(record, separators=(",", ":"))

    def handle(self, h: Handler, method: str) -> None:
        path = urllib.parse.urlsplit(h.path).path or "/"
        body = h.read_body() if method == "POST" else b""
        if path == "/metrics" and method == "GET":
            h.answer(200, self.metrics.exposition(), EXPOSITION_TYPE)
            return
        if path == "/health":
            h.answer(200, "ok\n")
            return
        route = self.route_of(method, path)
        spec = self.routes.get(f"{method} {route}") if route else None
        if spec is None:
            h.answer(404, '{"error":"not found"}\n', "application/json")
            return
        customer = None
        if body:
            try:
                customer = (json.loads(body.decode("utf-8")) or {}).get("customer")
            except (ValueError, AttributeError, UnicodeDecodeError):
                customer = None
        customer = customer or f"c-{1000 + self.rng.randrange(int(self.config.get('customers', 400)))}"
        duration = draw_latency(spec.get("latency"), self.rng)
        status = draw_status(self.error_ratio(), int(spec.get("status", 200)), self.rng)
        if self.rng.random() < float(self.config.get("debug_share", 1.0)):
            self.log.write(self.line("debug", "orders.db", "query executed",
                                     sql_ms=round(duration * 1000 * self.rng.uniform(0.2, 0.6), 1)))
        time.sleep(duration)
        with self.lock:
            self.next_id += 1
            order_id = self.next_id
        self.metrics.observe({"route": route, "method": method, "code": status}, duration)
        fields = dict(method=method, route=route, status=status, duration_ms=round(duration * 1000, 1),
                      customer=customer)
        if route != "/stock":
            fields["order_id"] = order_id
        if status >= 500:
            self.log.write(self.line("error", "orders.http", "request failed",
                                     error=self.rng.choice(ORDER_ERRORS), **fields))
            h.answer(status, '{"error":"internal error"}\n', "application/json")
        else:
            self.log.write(self.line("info", "orders.http", "request served", **fields))
            h.answer(status, json.dumps({"order_id": order_id, "status": "ok"}) + "\n", "application/json")

    def run(self) -> None:
        host, port = self.config.get("listen", ["0.0.0.0", 8080])
        serve_forever(serve(self, host, port))


# ---------------------------------------------------------------------------
# a small tracer: OTLP/HTTP JSON, W3C trace context and B3 propagators
# ---------------------------------------------------------------------------

TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
B3_RE = re.compile(r"^([0-9a-f]{16}|[0-9a-f]{32})-([0-9a-f]{16})(?:-([01d]))?(?:-[0-9a-f]{16})?$")


def parse_resource_attributes(text: str) -> dict:
    """OTEL_RESOURCE_ATTRIBUTES: key1=value1,key2=value2 (values percent-decoded)."""
    attributes = {}
    for item in (text or "").split(","):
        key, sep, value = item.partition("=")
        if sep and key.strip():
            attributes[key.strip()] = urllib.parse.unquote(value.strip())
    return attributes


def otlp_value(value) -> dict:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def otlp_attributes(attributes: dict) -> list:
    return [{"key": str(k), "value": otlp_value(v)} for k, v in attributes.items()]


def extract_context(headers, propagators):
    """(trace id, parent span id) from the request headers with the first propagator that finds one."""
    get = (lambda name: headers.get(name)) if hasattr(headers, "get") else (lambda name: None)
    for propagator in propagators:
        if propagator == "tracecontext":
            m = TRACEPARENT_RE.match((get("traceparent") or "").strip().lower())
            if m and set(m.group(1)) != {"0"} and set(m.group(2)) != {"0"}:
                return m.group(1), m.group(2)
        elif propagator == "b3":
            m = B3_RE.match((get("b3") or "").strip().lower())
            if m:
                return m.group(1).rjust(32, "0"), m.group(2)
        elif propagator == "b3multi":
            trace, span = (get("X-B3-TraceId") or "").strip().lower(), (get("X-B3-SpanId") or "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{16}|[0-9a-f]{32}", trace) and re.fullmatch(r"[0-9a-f]{16}", span):
                return trace.rjust(32, "0"), span
    return None, None


def inject_context(trace_id: str, span_id: str, propagators) -> dict:
    """The headers of an outgoing request carrying the context, for every propagator."""
    headers = {}
    for propagator in propagators:
        if propagator == "tracecontext":
            headers["traceparent"] = f"00-{trace_id}-{span_id}-01"
        elif propagator == "b3":
            headers["b3"] = f"{trace_id}-{span_id}-1"
        elif propagator == "b3multi":
            headers.update({"X-B3-TraceId": trace_id, "X-B3-SpanId": span_id, "X-B3-Sampled": "1"})
    return headers


class Span:
    def __init__(self, tracer, name, kind, trace_id, parent_id, attributes=None):
        self.tracer = tracer
        self.name = name
        self.kind = kind
        self.trace_id = trace_id
        self.span_id = secrets.token_hex(8)
        self.parent_id = parent_id or ""
        self.attributes = dict(attributes or {})
        self.start = time.time_ns()
        self.end_ns = None
        self.error = False

    def child(self, name, kind="internal", attributes=None):
        return Span(self.tracer, name, kind, self.trace_id, self.span_id, attributes)

    def end(self):
        if self.end_ns is None:
            self.end_ns = time.time_ns()
            self.tracer.finished(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc is not None:
            self.error = True
            self.attributes.setdefault("exception.message", str(exc)[:200])
        self.end()
        return False

    def otlp(self) -> dict:
        span = {"traceId": self.trace_id, "spanId": self.span_id, "name": self.name,
                "kind": SPAN_KINDS.get(self.kind, 1), "startTimeUnixNano": str(self.start),
                "endTimeUnixNano": str(self.end_ns or self.start), "attributes": otlp_attributes(self.attributes),
                "status": {"code": 2} if self.error else {}}
        if self.parent_id:
            span["parentSpanId"] = self.parent_id
        return span


class Tracer:
    """Spans of one service, exported in batches by a background thread (see the module docstring)."""

    def __init__(self, default_service: str, env=None, sender=None):
        env = os.environ if env is None else env
        self.service = (env.get("OTEL_SERVICE_NAME") or "").strip() or default_service
        self.exporter = (env.get("OTEL_TRACES_EXPORTER") or "otlp").strip().lower()
        endpoint = (env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or "").strip()
        if not endpoint:
            base = (env.get("OTEL_EXPORTER_OTLP_ENDPOINT") or "http://localhost:4318").strip().rstrip("/")
            endpoint = base + "/v1/traces"
        self.endpoint = endpoint
        self.protocol = ((env.get("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL") or env.get("OTEL_EXPORTER_OTLP_PROTOCOL")
                          or "http/protobuf").strip().lower())
        self.propagators = [p.strip().lower() for p in (env.get("OTEL_PROPAGATORS") or "tracecontext,baggage")
                            .split(",") if p.strip()]
        try:
            self.delay = max(0.1, int(env.get("OTEL_BSP_SCHEDULE_DELAY") or 5000) / 1000.0)
        except ValueError:
            self.delay = 5.0
        self.resource = {"service.name": self.service, "telemetry.sdk.name": "sre-obs-app",
                         "telemetry.sdk.language": "python", "telemetry.sdk.version": "1.0"}
        self.resource.update(parse_resource_attributes(env.get("OTEL_RESOURCE_ATTRIBUTES", "")))
        if env.get("OTEL_SERVICE_NAME"):
            self.resource["service.name"] = self.service
        self.pending = queue.Queue(maxsize=MAX_PENDING_SPANS)
        self.sender = sender or self.post
        self.last_error = ""

    def problem(self) -> str:
        """Why spans are not exported, or ''."""
        if self.exporter == "none":
            return "OTEL_TRACES_EXPORTER=none: spans are not exported"
        if self.exporter == "console":
            return ""
        if self.exporter != "otlp":
            return f"unknown exporter {self.exporter!r} (otlp, console or none)"
        if self.protocol != "http/json":
            return f"protocol {self.protocol!r} not supported by this service: use http/json"
        return ""

    def start_span(self, name, kind="internal", headers=None, attributes=None) -> Span:
        trace_id, parent = extract_context(headers or {}, self.propagators) if headers is not None else (None, None)
        return Span(self, name, kind, trace_id or secrets.token_hex(16), parent, attributes)

    def headers_for(self, span: Span) -> dict:
        return inject_context(span.trace_id, span.span_id, self.propagators)

    def finished(self, span: Span) -> None:
        if self.exporter == "none" or self.problem() and self.exporter != "console":
            return
        try:
            self.pending.put_nowait(span)
        except queue.Full:
            pass

    def payload(self, spans) -> dict:
        return {"resourceSpans": [{"resource": {"attributes": otlp_attributes(self.resource)},
                                   "scopeSpans": [{"scope": SCOPE, "spans": [s.otlp() for s in spans]}]}]}

    def post(self, body: bytes) -> None:
        request = urllib.request.Request(self.endpoint, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as answer:
            answer.read()

    def flush(self) -> int:
        spans = []
        while True:
            try:
                spans.append(self.pending.get_nowait())
            except queue.Empty:
                break
        if not spans:
            return 0
        body = json.dumps(self.payload(spans), separators=(",", ":")).encode("utf-8")
        if self.exporter == "console":
            print(body.decode("utf-8"), flush=True)
            return len(spans)
        try:
            self.sender(body)
            if self.last_error:
                print(f"{self.service}: export to {self.endpoint} works again", file=sys.stderr, flush=True)
            self.last_error = ""
        except (urllib.error.URLError, OSError, ValueError) as e:
            message = f"{self.service}: export of {len(spans)} spans to {self.endpoint} failed: " \
                      f"{getattr(e, 'reason', e)}"
            if message != self.last_error:
                print(message, file=sys.stderr, flush=True)
            self.last_error = message
        return len(spans)

    def start_exporter(self) -> None:
        problem = self.problem()
        if problem:
            print(f"{self.service}: {problem}", file=sys.stderr, flush=True)

        def loop():
            while True:
                time.sleep(self.delay)
                self.flush()

        threading.Thread(target=loop, daemon=True).start()


# ---------------------------------------------------------------------------
# the store: frontend -> cart -> payment
# ---------------------------------------------------------------------------

# The settings that may make a span slow (one of them is set to its slow value in each instance of the lab):
# environment variable -> (service, span name, slow value, fast value, slow ms, fast ms, repeat)
SLOW_SETTINGS = {
    "RECOMMENDATIONS_FETCH": ("frontend", "render recommendations", "inline", "deferred", (450, 700), (4, 12), 1),
    "CART_QUERY_PLAN": ("cart", "SELECT cart_items", "scan", "index", (400, 650), (3, 9), 1),
    "PRICE_CACHE": ("cart", "price lookup", "off", "on", (130, 190), (1, 3), 3),
    "FRAUD_CHECK": ("payment", "fraud-check", "sync", "async", (480, 760), (2, 6), 1),
    "VAULT_POOL_SIZE": ("payment", "card vault", "1", "8", (380, 600), (5, 11), 1),
}


def setting_spans(service: str):
    return [(var, spec) for var, spec in SLOW_SETTINGS.items() if spec[0] == service]


def setting_duration(var: str, env, rng=random) -> float:
    """Seconds one span of *var* lasts with the value of the environment (unknown value: the fast one)."""
    _, _, slow_value, _, slow_ms, fast_ms, _ = SLOW_SETTINGS[var]
    value = str(env.get(var, "")).strip().lower()
    low, high = slow_ms if value == slow_value else fast_ms
    return rng.uniform(low, high) / 1000.0


class StoreService:
    """One service of the store.  Config: services: {name: {port, next}} (next: the URL of the service it
    calls, for frontend and cart)."""

    ROUTES = {"frontend": ("GET", "/checkout"), "cart": ("GET", "/cart"), "payment": ("POST", "/authorize")}

    def __init__(self, name: str, config: dict, env=None, rng=random, tracer=None):
        if name not in STORE_SERVICES:
            raise ValueError(f"unknown service {name!r}")
        self.name = name
        self.env = os.environ if env is None else env
        self.config = (config.get("services") or {}).get(name) or {}
        self.rng = rng
        self.tracer = tracer or Tracer(name, self.env)

    def call_next(self, parent: Span):
        url = self.config.get("next")
        if not url:
            return 200
        method = "POST" if self.name == "cart" else "GET"
        target = urllib.parse.urlsplit(url)
        with parent.child(f"{method} {target.path}", "client",
                          {"http.request.method": method, "url.full": url,
                           "server.address": target.hostname or "", "server.port": target.port or 80}) as span:
            headers = self.tracer.headers_for(span)
            request = urllib.request.Request(url, data=b"{}" if method == "POST" else None, method=method,
                                             headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as answer:
                    answer.read()
                    status = answer.status
            except urllib.error.HTTPError as e:
                status = e.code
            except (urllib.error.URLError, OSError) as e:
                span.error = True
                span.attributes["error.type"] = type(getattr(e, "reason", e)).__name__
                return 502
            span.attributes["http.response.status_code"] = status
            span.error = status >= 500
            return status

    def work(self, root: Span) -> int:
        """The internal spans of the service, then the call to the next one."""
        status = 200
        if self.name == "frontend":
            self.timed(root, "RECOMMENDATIONS_FETCH")
            status = self.call_next(root)
            with root.child("render page"):
                time.sleep(self.rng.uniform(0.008, 0.02))
        elif self.name == "cart":
            self.timed(root, "CART_QUERY_PLAN", {"db.system.name": "mariadb", "db.namespace": "store",
                                                 "db.query.text": "SELECT * FROM cart_items WHERE cart_id = ?"})
            self.timed(root, "PRICE_CACHE")
            status = self.call_next(root)
        else:
            self.timed(root, "FRAUD_CHECK")
            self.timed(root, "VAULT_POOL_SIZE", {"peer.service": "card-vault"})
        return status

    def timed(self, root: Span, var: str, attributes=None) -> None:
        _, span_name, _, _, _, _, repeat = SLOW_SETTINGS[var]
        for _ in range(repeat):
            with root.child(span_name, attributes=attributes):
                time.sleep(setting_duration(var, self.env, self.rng))

    def handle(self, h: Handler, method: str) -> None:
        path = urllib.parse.urlsplit(h.path).path or "/"
        if method == "POST":
            h.read_body()
        if path == "/health":
            h.answer(200, "ok\n")
            return
        expected = self.ROUTES[self.name]
        if (method, path) != expected and not (method == "HEAD" and path == expected[1]):
            h.answer(404, "not found\n")
            return
        attributes = {"http.request.method": method, "url.path": path, "http.route": path}
        probe = (h.headers.get(PROBE_HEADER) or "").strip()
        if probe and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", probe):
            attributes[PROBE_ATTRIBUTE] = probe
        root = self.tracer.start_span(f"{method} {path}", "server", h.headers, attributes)
        try:
            status = self.work(root)
        except Exception as e:      # a bug of the demo must not kill the service
            status = 500
            root.attributes["exception.message"] = str(e)[:200]
        root.attributes["http.response.status_code"] = status
        root.error = status >= 500
        root.end()
        h.answer(200 if status < 500 else 502, json.dumps({"service": self.name, "status": status}) + "\n",
                 "application/json")

    def run(self) -> None:
        self.tracer.start_exporter()
        port = int(self.config.get("port", 8080))
        serve_forever(serve(self, self.config.get("host", "0.0.0.0"), port))


# ---------------------------------------------------------------------------
# the load generator
# ---------------------------------------------------------------------------


class Load:
    """Config: targets: [{name, kind: web|orders|store, url, host?, paths?: [[path, weight]...], rate}], loki:
    {url, labels, every}.  One thread per target sends requests at the given rate (exponential gaps); each
    request is a logfmt line of the stream job="loadgen", pushed to Loki in batches."""

    def __init__(self, config: dict, rng=random):
        self.config = config
        self.rng = rng
        self.lines = []
        self.lock = threading.Lock()
        self.in_flight = threading.BoundedSemaphore(int(config.get("max_in_flight", MAX_IN_FLIGHT)))

    def note(self, level: str, **fields) -> None:
        line = logfmt([("level", level)] + list(fields.items()))
        with self.lock:
            if len(self.lines) < MAX_PENDING_LINES:
                self.lines.append((time.time_ns(), line))

    def request(self, target: dict):
        """(status or 0, seconds, path) of one request to *target*."""
        kind = target.get("kind", "web")
        headers, data, method = {"User-Agent": "sre-loadgen/1.0"}, None, "GET"
        if kind == "orders":
            choice = self.rng.random()
            if choice < 0.5:
                path, method = "/orders", "POST"
                data = json.dumps({"customer": f"c-{1000 + self.rng.randrange(400)}",
                                   "items": self.rng.randint(1, 5)}).encode("utf-8")
                headers["Content-Type"] = "application/json"
            elif choice < 0.85:
                path = f"/orders/{10000 + self.rng.randrange(90000)}"
            else:
                path = "/stock"
        elif kind == "store":
            path = "/checkout"
        else:
            paths = target.get("paths") or [["/", 1]]
            path = self.rng.choices([p for p, _ in paths], [w for _, w in paths])[0]
        if target.get("host"):
            headers["Host"] = target["host"]
        url = target["url"].rstrip("/") + path
        start = time.time()
        try:
            request = urllib.request.Request(url, data=data, method=method, headers=headers)
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as answer:
                answer.read()
                status = answer.status
        except urllib.error.HTTPError as e:
            status = e.code
        except (urllib.error.URLError, OSError):
            status = 0
        return status, time.time() - start, path, method

    def one_request(self, target: dict) -> None:
        try:
            try:
                status, seconds, path, method = self.request(target)
            except Exception as e:      # whatever happens, the load goes on (nothing restarts this process)
                self.note("error", msg="request failed", target=target.get("name", ""), error=type(e).__name__)
                return
            fields = dict(msg="request sent" if 0 < status < 500 else "request failed",
                          target=target.get("name", ""), method=method, path=path, status=status,
                          duration_ms=round(seconds * 1000, 1))
            self.note("error" if status == 0 or status >= 500 else "info", **fields)
        finally:
            self.in_flight.release()

    def target_loop(self, target: dict) -> None:
        """Requests at the times of a Poisson process of the target's rate, each in a thread of its own: a slow
        answer delays no other request (one request after the other, a service whose requests take 0.1 s on
        average got half of a rate of 10 a second)."""
        rate = max(float(target.get("rate", 1)), 0.01)
        while True:
            time.sleep(self.rng.expovariate(rate))
            if not self.in_flight.acquire(blocking=False):
                self.note("error", msg="request skipped", target=target.get("name", ""), reason="too many in flight")
                continue
            threading.Thread(target=self.one_request, args=(target,), daemon=True).start()

    def push(self) -> None:
        loki = self.config.get("loki") or {}
        with self.lock:
            lines, self.lines = self.lines, []
        if not lines or not loki.get("url"):
            return
        body = {"streams": [{"stream": loki.get("labels") or {"job": "loadgen"},
                             "values": [[str(ts), line] for ts, line in lines]}]}
        request = urllib.request.Request(loki["url"], data=json.dumps(body).encode("utf-8"), method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as answer:
                answer.read()
        except (urllib.error.URLError, OSError, ValueError):
            pass        # Loki not there yet: these lines are lost

    def run(self) -> None:
        for target in self.config.get("targets") or ():
            threading.Thread(target=self.target_loop, args=(target,), daemon=True).start()
        every = float((self.config.get("loki") or {}).get("every", 2))
        while True:
            time.sleep(every)
            self.push()


# ---------------------------------------------------------------------------


def main(argv) -> int:
    socket.setdefaulttimeout(HTTP_TIMEOUT * 2)
    usage = "usage: obs_app.py shop|orders|load CONFIG.json | obs_app.py store SERVICE CONFIG.json"
    if len(argv) < 3:
        print(usage, file=sys.stderr)
        return 2
    mode = argv[1]
    try:
        if mode == "store":
            if len(argv) < 4:
                print(usage, file=sys.stderr)
                return 2
            StoreService(argv[2], load_config(argv[3])).run()
        elif mode == "shop":
            Shop(load_config(argv[2])).run()
        elif mode == "orders":
            Orders(load_config(argv[2])).run()
        elif mode == "load":
            Load(load_config(argv[2])).run()
        else:
            print(usage, file=sys.stderr)
            return 2
    except (OSError, ValueError) as e:
        print(f"obs_app.py {mode}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
