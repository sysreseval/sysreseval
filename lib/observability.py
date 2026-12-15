"""Helpers of the observability lab (lab/sre/_DRAFT_misc/observability.py): logs shipped by Alloy to Loki and
searched with LogQL, Grafana provisioned as code, SLIs / SLOs as Prometheus recording rules, multi-window
multi-burn-rate alerts, traces sent through an OpenTelemetry Collector to Jaeger.

The image is sysreseval/observability13 (images/observability13: monitoring13 + Grafana OSS 13, Loki 3, Alloy,
otelcol 0.167, Jaeger v2).  What runs in the machines is copied from this directory:

- obs_app.py: the demo services (the shop behind nginx, the orders API with JSON logs, the three traced services
  of the store, the load generator);
- obs_probe.py: the probe of the grader (LogQL and PromQL compared at one instant, marker requests and lines
  awaited in Loki, the Grafana dashboard read through its API, traces found in Jaeger by a nonce, the health of
  Alloy's components);
- prom_probe.py / webhook_sink.py of the Prometheus lab (lib/prometheus.py): the receiver of the notifications
  and its end-to-end probe of Alertmanager.

Sections: constants; the configuration of the demo services; the files the lab gives; the reference solutions;
the references of the typed queries; the promtool scenarios of the burn-rate alerts; command builders and parsers;
installers (state side); wrappers (grade side).
"""
import base64
import json
import math
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0
from prometheus import (Comparison, QueryResult, labels_compatible, parse_compare, parse_rules, split_rc, to_yaml,
                        values_close)

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

APP_PATH = "/usr/local/sbin/sre_obs_app.py"
PROBE_PATH = "/usr/local/sbin/sre_obs_probe.py"
RC_SUFFIX = ' 2>&1; echo "===RC $?"'
NL_RC_SUFFIX = '; rc=$?; echo; echo "===RC $rc"'

LOKI_PORT = 3100
PROM_PORT = 9090
AM_PORT = 9093
GRAFANA_PORT = 3000
JAEGER_UI_PORT = 16686
ALLOY_PORT = 12345
SHOP_PORT = 8081            # the shop on web, behind nginx (loopback)
SHOP_METRICS_PORT = 9102    # its metrics, for Prometheus
ORDERS_PORT = 8080          # the orders API on api (metrics on /metrics)
STORE_PORTS = {"frontend": 8080, "cart": 8081, "payment": 8082}
SINK_PORT = 8080            # the webhook receiver on pc

LOKI_CONFIG = "/etc/loki/config.yml"
LOKI_DATA = "/var/lib/loki"
ALLOY_CONFIG = "/etc/alloy/config.alloy"
ALLOY_DEFAULTS = "/etc/default/alloy"
GRAFANA_INI = "/etc/grafana/grafana.ini"
GRAFANA_PROVISIONING = "/etc/grafana/provisioning"
GRAFANA_DATASOURCES = f"{GRAFANA_PROVISIONING}/datasources/obs.yaml"
GRAFANA_PROVIDER = f"{GRAFANA_PROVISIONING}/dashboards/shop.yaml"
GRAFANA_DASHBOARDS = "/var/lib/grafana/dashboards"
OTELCOL_CONFIG = "/etc/otelcol/config.yaml"
PROMETHEUS_YML = "/etc/prometheus/prometheus.yml"
RULES_DIR = "/etc/prometheus/rules"
ALERTMANAGER_YML = "/etc/prometheus/alertmanager.yml"
STORE_ENV_DIR = "/etc/store"
SHOP_CONFIG = "/etc/shop/shop.json"
SHOP_LOG = "/var/log/shop/app.log"
ORDERS_CONFIG = "/etc/orders/orders.json"
ORDERS_LOG = "/var/log/orders/api.log"
ORDERS_MODE_FILE = "/var/lib/orders/mode"
STORE_CONFIG = "/etc/store/store.json"
LOAD_CONFIG = "/etc/loadgen/load.json"
NGINX_SITE = "/etc/nginx/conf.d/shop.conf"
NGINX_LOG_DIR = "/var/log/nginx"
RUNBOOK_DIR = "/usr/share/nginx/html/runbooks"

VHOSTS = ("shop.example.test", "static.example.test")
SHOP_VHOST = VHOSTS[0]
SHOP_PATHS = ("/", "/products", "/cart", "/checkout")
STATIC_PATHS = ("/", "/css/site.css", "/js/app.js", "/img/logo.png")
STORE_SERVICES = ("frontend", "cart", "payment")
ORDERS_ROUTES = ("/orders", "/orders/{id}", "/stock")

PROBE_PREFIX = "/sre-probe-"
PROBE_HEADER = "X-SRE-Probe"
PROBE_ATTRIBUTE = "sre.probe"
ENV_ATTRIBUTE = "deployment.environment.name"
ALLOY_METRIC = "loki_process_custom_orders_error_lines_total"

# the labels a stream of parts 1 and 2 may have: those asked, and those Alloy and Loki add by themselves
ALLOWED_LABELS_WEB = {"job", "vhost", "host", "filename", "service_name"}
ALLOWED_LABELS_ORDERS = {"job", "host", "level", "filename", "service_name"}

# the settings that may make a span slow (lib/obs_app.py SLOW_SETTINGS): name -> (service, span, slow, fast)
SLOW_SETTINGS = {
    "RECOMMENDATIONS_FETCH": ("frontend", "render recommendations", "inline", "deferred"),
    "CART_QUERY_PLAN": ("cart", "SELECT cart_items", "scan", "index"),
    "PRICE_CACHE": ("cart", "price lookup", "off", "on"),
    "FRAUD_CHECK": ("payment", "fraud-check", "sync", "async"),
    "VAULT_POOL_SIZE": ("payment", "card vault", "1", "8"),
}
# what each setting means, written above it in the environment file of its service (its two values in
# alphabetical order, so that the order tells nothing)
SETTING_HELP = {
    "RECOMMENDATIONS_FETCH": "when the recommendations shown on the page are fetched",
    "CART_QUERY_PLAN": "how the items of a cart are read from the database",
    "PRICE_CACHE": "the cache of the prices of the items",
    "FRAUD_CHECK": "how the fraud check of a payment is called",
    "VAULT_POOL_SIZE": "the connections kept open to the card vault",
}
SLOW_SPAN_MS = 100          # a span of the slow setting longer than this: still slow
FAST_ROOT_MS = 300          # a checkout faster than this: nothing slow left


def _lib_script(name: str) -> str:
    return Path(__file__).with_name(name).read_text()


def _b64url(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, sort_keys=True).encode("utf-8")).decode("ascii").rstrip("=")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# the configuration of the demo services (lib/obs_app.py)
# ---------------------------------------------------------------------------


def latency(base_ms: float, jitter_ms: float, slow_share: float = 0.0, slow_ms=(400, 900)) -> dict:
    return {"base_ms": base_ms, "jitter_ms": jitter_ms, "slow_share": slow_share, "slow_ms": list(slow_ms)}


def shop_config(path_errors: Dict[str, float], slow_share: float, buckets: Sequence[float],
                static_errors: Optional[Dict[str, float]] = None) -> dict:
    """The shop: the paths of shop.example.test fail with the ratios of *path_errors*, those of
    static.example.test with those of *static_errors*; *slow_share* of the shop's requests take 0.4 to 0.9 s."""
    shop_paths = {p: {"error": path_errors.get(p, 0.0),
                      "latency": latency(25 if p != "/checkout" else 60, 90, slow_share)} for p in SHOP_PATHS}
    static_paths = {p: {"error": (static_errors or {}).get(p, 0.0), "latency": latency(2, 8)} for p in STATIC_PATHS}
    return {"listen": ["127.0.0.1", SHOP_PORT], "metrics_listen": ["0.0.0.0", SHOP_METRICS_PORT], "log": SHOP_LOG,
            "buckets": list(buckets), "vhosts": {VHOSTS[0]: {"paths": shop_paths}, VHOSTS[1]: {"paths": static_paths}}}


def orders_config(error_ratio: float, degraded_error_ratio: float, buckets: Sequence[float]) -> dict:
    return {"listen": ["0.0.0.0", ORDERS_PORT], "log": ORDERS_LOG, "mode_file": ORDERS_MODE_FILE,
            "error_ratio": error_ratio, "degraded_error_ratio": degraded_error_ratio, "debug_share": 1.0,
            "customers": 400, "buckets": list(buckets),
            "routes": {"POST /orders": {"status": 201, "latency": latency(60, 120, 0.03, (500, 1200))},
                       "GET /orders/{id}": {"status": 200, "latency": latency(15, 40, 0.01)},
                       "GET /stock": {"status": 200, "latency": latency(30, 60, 0.02)}}}


def store_config() -> dict:
    return {"services": {
        "frontend": {"port": STORE_PORTS["frontend"], "next": f"http://127.0.0.1:{STORE_PORTS['cart']}/cart"},
        "cart": {"port": STORE_PORTS["cart"], "next": f"http://127.0.0.1:{STORE_PORTS['payment']}/authorize"},
        "payment": {"port": STORE_PORTS["payment"]}}}


def load_config(web: str, api: str, store: str, obs: str, rates: Dict[str, float]) -> dict:
    """The load generator of the hidden client: hosts by name (/etc/hosts), *rates* in requests per second."""
    shop_weights = [["/", 4], ["/products", 3], ["/cart", 2], ["/checkout", 1]]
    static_weights = [[p, 1] for p in STATIC_PATHS]
    return {"targets": [
        {"name": "shop", "kind": "web", "url": f"http://{web}", "host": VHOSTS[0], "paths": shop_weights,
         "rate": rates.get("shop", 4)},
        {"name": "static", "kind": "web", "url": f"http://{web}", "host": VHOSTS[1], "paths": static_weights,
         "rate": rates.get("static", 2)},
        {"name": "orders", "kind": "orders", "url": f"http://{api}:{ORDERS_PORT}", "rate": rates.get("orders", 3)},
        {"name": "store", "kind": "store", "url": f"http://{store}:{STORE_PORTS['frontend']}",
         "rate": rates.get("store", 0.5)}],
        "loki": {"url": f"http://{obs}:{LOKI_PORT}/loki/api/v1/push", "labels": {"job": "loadgen", "host": "client"},
                 "every": 2}}


def app_unit(name: str, description: str, args: str, user: str = "root", env_file: str = "") -> str:
    env = f"EnvironmentFile={env_file}\n" if env_file else ""
    return f"""[Unit]
Description={description}
After=network.target

[Service]
ExecStart=/usr/bin/python3 {APP_PATH} {args}
User={user}
{env}Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
"""


def store_env(service: str, settings: Dict[str, str], propagators: str = "tracecontext",
              exporter: str = "none") -> str:
    """The environment file of a service of the store, as the lab gives it (the student edits it)."""
    lines = [f"# Environment of the {service} service of the store (read by its unit store-{service}).",
             "# OpenTelemetry SDK settings:",
             f"OTEL_SERVICE_NAME={service}",
             f"OTEL_TRACES_EXPORTER={exporter}",
             "OTEL_EXPORTER_OTLP_PROTOCOL=http/json",
             f"OTEL_PROPAGATORS={propagators}",
             "OTEL_BSP_SCHEDULE_DELAY=1000",
             "# Settings of the service:"]
    for name, value in settings.items():
        values = " | ".join(sorted(SLOW_SETTINGS[name][2:4]))
        lines += [f"# {name} ({values}): {SETTING_HELP[name]}", f"{name}={value}"]
    return "\n".join(lines) + "\n"


def service_settings(service: str, slow_setting: str) -> Dict[str, str]:
    """The settings of *service*: the slow value for *slow_setting*, the fast value for the others."""
    return {name: (spec[2] if name == slow_setting else spec[3])
            for name, spec in SLOW_SETTINGS.items() if spec[0] == service}


# ---------------------------------------------------------------------------
# the files the lab gives (backends, nginx, Prometheus servers)
# ---------------------------------------------------------------------------

LOKI_YAML = f"""# Loki of the lab: one process, the data on the local disk.
auth_enabled: false

server:
  http_listen_port: {LOKI_PORT}
  grpc_listen_port: 9096
  log_level: info

common:
  instance_addr: 127.0.0.1
  path_prefix: {LOKI_DATA}
  storage:
    filesystem:
      chunks_directory: {LOKI_DATA}/chunks
      rules_directory: {LOKI_DATA}/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory

schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h

limits_config:
  allow_structured_metadata: true
  volume_enabled: true
  reject_old_samples: true
  reject_old_samples_max_age: 168h

query_range:
  results_cache:
    cache:
      embedded_cache:
        enabled: true
        max_size_mb: 50

analytics:
  reporting_enabled: false
"""

NGINX_LOG_FORMAT = ('$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_time')


def nginx_site() -> str:
    servers = []
    for vhost in VHOSTS:
        servers.append(f"""server {{
    listen 80;
    server_name {vhost};
    access_log {NGINX_LOG_DIR}/{vhost}.access.log timed;
    error_log {NGINX_LOG_DIR}/{vhost}.error.log;

    location / {{
        proxy_pass http://127.0.0.1:{SHOP_PORT};
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }}
}}
""")
    return (f"# The two virtual hosts of web, both served by the shop application (127.0.0.1:{SHOP_PORT}).\n"
            f"log_format timed '{NGINX_LOG_FORMAT}';\n\n" + "\n".join(servers))


def scrape_job(name: str, targets: Sequence[str], interval: str = "15s") -> dict:
    return {"job_name": name, "scrape_interval": interval, "static_configs": [{"targets": list(targets)}]}


def prometheus_yml(jobs: Sequence[dict], rule_files: Sequence[str] = (), alertmanager: str = "",
                   comment: str = "") -> str:
    config = {"global": {"scrape_interval": "15s", "evaluation_interval": "15s"}}
    if alertmanager:
        config["alerting"] = {"alertmanagers": [{"static_configs": [{"targets": [alertmanager]}]}]}
    if rule_files:
        config["rule_files"] = list(rule_files)
    config["scrape_configs"] = list(jobs)
    head = "".join(f"# {line}\n" for line in comment.splitlines()) if comment else ""
    return head + to_yaml(config)


def alloy_defaults() -> str:
    """/etc/default/alloy: its UI and /metrics on every address, no usage report (no Internet in the lab)."""
    return f"""## Command line options of Alloy (read by its unit).
CONFIG_FILE="{ALLOY_CONFIG}"
OTEL_CONFIG_FILE="/etc/alloy/config.yaml"
CUSTOM_ARGS="--server.http.listen-addr=0.0.0.0:{ALLOY_PORT} --disable-reporting"
OTEL_CUSTOM_ARGS=""
ALLOY_OTEL_MODE=""
RESTART_ON_UPGRADE=true
"""


def runbook_page(slo: str, title: str, steps: Sequence[str]) -> str:
    items = "".join(f"<li>{s}</li>" for s in steps)
    return (f"<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\n"
            f"<body><h1>{title}</h1><p>SLO: <code>{slo}</code></p><ol>{items}</ol></body></html>\n")


# ---------------------------------------------------------------------------
# the reference solutions
# ---------------------------------------------------------------------------


def alloy_web(obs: str) -> str:
    """Part 1: the two access logs of nginx and the log of the shop to Loki, labelled."""
    nginx_targets = ",\n".join(
        f'    {{"__path__" = "{NGINX_LOG_DIR}/{v}.access.log", "job" = "nginx", "vhost" = "{v}"}}' for v in VHOSTS)
    return f"""// Logs of web: the access logs of the two virtual hosts of nginx and the log of the shop.
local.file_match "nginx" {{
  path_targets = [
{nginx_targets},
  ]
}}

local.file_match "shop" {{
  path_targets = [
    {{"__path__" = "{SHOP_LOG}", "job" = "shop"}},
  ]
}}

loki.source.file "web" {{
  targets    = array.concat(local.file_match.nginx.targets, local.file_match.shop.targets)
  forward_to = [loki.write.obs.receiver]
}}

loki.write "obs" {{
  endpoint {{
    url = "http://{obs}:{LOKI_PORT}/loki/api/v1/push"
  }}
  external_labels = {{host = "web"}}
}}
"""


def alloy_api(obs: str) -> str:
    """Part 2: the JSON lines of the orders API parsed, debug dropped, their own time, a counter of errors."""
    return f"""// Logs of api: the JSON lines of the orders API.
local.file_match "orders" {{
  path_targets = [
    {{"__path__" = "{ORDERS_LOG}", "job" = "orders"}},
  ]
}}

loki.source.file "orders" {{
  targets    = local.file_match.orders.targets
  forward_to = [loki.process.orders.receiver]
}}

loki.process "orders" {{
  stage.json {{
    expressions = {{ts = "ts", level = "level"}}
  }}

  stage.drop {{
    source = "level"
    value  = "debug"
  }}

  stage.timestamp {{
    source = "ts"
    format = "RFC3339Nano"
  }}

  stage.labels {{
    values = {{level = ""}}
  }}

  stage.metrics {{
    metric.counter {{
      name        = "orders_error_lines_total"
      description = "Error lines of the orders API."
      source      = "level"
      value       = "error"
      action      = "inc"
    }}
  }}

  forward_to = [loki.write.obs.receiver]
}}

loki.write "obs" {{
  endpoint {{
    url = "http://{obs}:{LOKI_PORT}/loki/api/v1/push"
  }}
  external_labels = {{host = "api"}}
}}
"""


GRAFANA_UID = "shop-overview"
GRAFANA_TITLE = "Shop overview"
GRAFANA_FOLDER = "Shop"
PANEL_RATE = "Requests per second"
PANEL_ERRORS = "Error ratio"
PANEL_P95 = "Latency p95"
PANEL_LOGS = "Load generator errors"
PANEL_TYPES = {PANEL_RATE: "timeseries", PANEL_ERRORS: "stat", PANEL_P95: "timeseries", PANEL_LOGS: "logs"}


def grafana_datasources(obs: str) -> str:
    return f"""apiVersion: 1

datasources:
  - name: Prometheus
    uid: prom
    type: prometheus
    access: proxy
    url: http://{obs}:{PROM_PORT}
    isDefault: true
  - name: Loki
    uid: loki
    type: loki
    access: proxy
    url: http://{obs}:{LOKI_PORT}
"""


GRAFANA_PROVIDER_YAML = f"""apiVersion: 1

providers:
  - name: shop
    folder: {GRAFANA_FOLDER}
    type: file
    allowUiUpdates: false
    options:
      path: {GRAFANA_DASHBOARDS}
"""


def panel_queries(threshold: float) -> Dict[str, str]:
    """The query of each panel, as the dashboard holds it (with the variable vhost)."""
    sel = 'vhost=~"$vhost"'
    return {
        PANEL_RATE: f"sum by (vhost) (rate(shop_http_requests_total{{{sel}}}[1m]))",
        PANEL_ERRORS: (f'sum(rate(shop_http_requests_total{{{sel},code=~"5.."}}[5m]))'
                       f" / sum(rate(shop_http_requests_total{{{sel}}}[5m]))"),
        PANEL_P95: (f"histogram_quantile(0.95, sum by (le) "
                    f"(rate(shop_http_request_duration_seconds_bucket{{{sel}}}[5m])))"),
        PANEL_LOGS: '{job="loadgen"} |= "error"',
    }


def grafana_dashboard(threshold: float) -> dict:
    """Part 3: the dashboard Shop overview, its four panels and the variable vhost."""
    queries = panel_queries(threshold)
    prom, loki = {"type": "prometheus", "uid": "prom"}, {"type": "loki", "uid": "loki"}

    def panel(pid, title, kind, ds, x, y, w, h, unit=None, thresholds=None):
        defaults = {}
        if unit:
            defaults["unit"] = unit
        if thresholds is not None:
            defaults["thresholds"] = {"mode": "absolute", "steps": thresholds}
        p = {"id": pid, "title": title, "type": kind, "datasource": ds, "gridPos": {"x": x, "y": y, "w": w, "h": h},
             "targets": [{"refId": "A", "datasource": ds, "expr": queries[title]}],
             "fieldConfig": {"defaults": defaults, "overrides": []}, "options": {}}
        return p

    return {
        "uid": GRAFANA_UID, "title": GRAFANA_TITLE, "schemaVersion": 41, "version": 1, "editable": False,
        "time": {"from": "now-30m", "to": "now"}, "refresh": "30s", "tags": ["shop"],
        "templating": {"list": [{"name": "vhost", "label": "Virtual host", "type": "query", "datasource": prom,
                                 "query": "label_values(shop_http_requests_total, vhost)",
                                 "definition": "label_values(shop_http_requests_total, vhost)", "refresh": 1,
                                 "includeAll": True, "multi": True, "current": {"text": "All", "value": "$__all"}}]},
        "panels": [
            panel(1, PANEL_RATE, "timeseries", prom, 0, 0, 12, 8, unit="reqps"),
            panel(2, PANEL_ERRORS, "stat", prom, 12, 0, 6, 8, unit="percentunit",
                  thresholds=[{"color": "green", "value": None}, {"color": "red", "value": threshold}]),
            panel(3, PANEL_P95, "timeseries", prom, 18, 0, 6, 8, unit="s"),
            panel(4, PANEL_LOGS, "logs", loki, 0, 8, 24, 10),
        ],
    }


def grafana_dashboard_json(threshold: float) -> str:
    return json.dumps(grafana_dashboard(threshold), indent=2) + "\n"


# Part 4: the recording rules of the SLO of the shop

SLO_RULES_FILE = f"{RULES_DIR}/shop-slo.yml"
REC_AVAIL_5M = "shop:sli_availability:ratio_rate5m"
REC_AVAIL_1H = "shop:sli_availability:ratio_rate1h"
REC_LATENCY_5M = "shop:sli_latency:ratio_rate5m"
REC_TARGET = "shop:slo_availability:target"
REC_BUDGET = "shop:error_budget_remaining:ratio"
SLO_RECORDS = (REC_AVAIL_5M, REC_AVAIL_1H, REC_LATENCY_5M, REC_TARGET, REC_BUDGET)


def format_le(le: float) -> str:
    return str(int(le)) if float(le).is_integer() else repr(float(le))


def slo_references(target: float, le: float) -> Dict[str, str]:
    """The expression of each recording rule of part 4, from the raw series."""
    sel = f'vhost="{SHOP_VHOST}"'
    good = f'shop_http_requests_total{{{sel},code!~"5.."}}'
    total = f"shop_http_requests_total{{{sel}}}"
    return {
        REC_AVAIL_5M: f"sum(rate({good}[5m])) / sum(rate({total}[5m]))",
        REC_AVAIL_1H: f"sum(rate({good}[1h])) / sum(rate({total}[1h]))",
        REC_LATENCY_5M: (f'sum(rate(shop_http_request_duration_seconds_bucket{{{sel},le="{format_le(le)}"}}[5m]))'
                         f" / sum(rate(shop_http_request_duration_seconds_count{{{sel}}}[5m]))"),
        REC_TARGET: f"vector({target!r})",
        REC_BUDGET: (f"1 - (1 - sum(increase({good}[30d])) / sum(increase({total}[30d])))"
                     f" / (1 - {target!r})"),
    }


def _rule_yaml(head: str, expr: str, extra: str = "") -> str:
    """One rule of a rule file: its head line (record: / alert:), the expression as a block, then *extra*."""
    body = "".join(f"          {line}\n" for line in expr.splitlines())
    return f"      - {head}\n        expr: |\n{body}{extra}"


def slo_rules(target: float, le: float) -> str:
    refs = slo_references(target, le)
    rules = "".join(_rule_yaml(f"record: {r}", refs[r]) for r in SLO_RECORDS)
    return f"groups:\n  - name: shop-slo\n    rules:\n{rules}"


# Part 5: the multi-window multi-burn-rate alerts of the orders API

BURN_RULES_FILE = f"{RULES_DIR}/orders-slo.yml"
ORDERS_SLO = 0.999
ALERT_NAME = "OrdersErrorBudgetBurn"
SLO_LABEL = "orders-availability"
# (severity, long window, short window, burn rate): the table of the course
BURN_WINDOWS = (("page", "1h", "5m", 14.4), ("page", "6h", "30m", 6.0),
                ("ticket", "1d", "2h", 3.0), ("ticket", "3d", "6h", 1.0))
MAX_FOR_PAGE_MINUTES = 5


def runbook_url(obs: str) -> str:
    return f"http://{obs}/runbooks/{SLO_LABEL}.html"


def error_ratio_record(window: str) -> str:
    return f"orders:error_ratio:rate{window}"


def burn_windows() -> List[str]:
    """The windows of the ratio rules, shortest first."""
    seconds = {"m": 60, "h": 3600, "d": 86400}
    return sorted({w for _, lw, sw, _ in BURN_WINDOWS for w in (lw, sw)}, key=lambda w: seconds[w[-1]] * int(w[:-1]))


def burn_rules(obs: str) -> str:
    """Part 5: the error ratio over each window, then the page and the ticket alerts (the table of the course)."""
    budget = _num(round(1 - ORDERS_SLO, 6))
    records = "".join(_rule_yaml(f"record: {error_ratio_record(w)}",
                                 f'sum(rate(orders_http_requests_total{{code=~"5.."}}[{w}]))\n'
                                 f"/\nsum(rate(orders_http_requests_total[{w}]))") for w in burn_windows())

    def condition(severity):
        pairs = [f"({error_ratio_record(lw)} > ({_num(rate)} * {budget})"
                 f" and {error_ratio_record(sw)} > ({_num(rate)} * {budget}))"
                 for s, lw, sw, rate in BURN_WINDOWS if s == severity]
        return "\nor\n".join(pairs)

    alerts = "".join(_rule_yaml(f"alert: {ALERT_NAME}", condition(sev),
                                f"        for: {'2m' if sev == 'page' else '15m'}\n"
                                f"        labels:\n          severity: {sev}\n          slo: {SLO_LABEL}\n"
                                f"        annotations:\n"
                                f"          summary: The orders API burns its error budget ({sev})\n"
                                f"          runbook_url: {runbook_url(obs)}\n")
                     for sev in ("page", "ticket"))
    return ("groups:\n  - name: orders-sli\n    rules:\n" + records
            + "  - name: orders-slo-alerts\n    rules:\n" + alerts)


def alertmanager_yml(pc: str) -> str:
    """Bonus: page to oncall, ticket to team, a page inhibits the tickets of its SLO."""
    hook = f"http://{pc}:{SINK_PORT}/hook"
    return to_yaml({
        "route": {"receiver": "team", "group_by": ["alertname", "slo"], "group_wait": "10s",
                  "group_interval": "1m", "repeat_interval": "4h",
                  "routes": [{"matchers": ['severity="page"'], "receiver": "oncall"},
                             {"matchers": ['severity="ticket"'], "receiver": "team"}]},
        "receivers": [{"name": "oncall", "webhook_configs": [{"url": f"{hook}/oncall", "send_resolved": True}]},
                      {"name": "team", "webhook_configs": [{"url": f"{hook}/team", "send_resolved": True}]}],
        "inhibit_rules": [{"source_matchers": ['severity="page"'], "target_matchers": ['severity="ticket"'],
                           "equal": ["slo"]}],
    })


def otelcol_config(obs: str, environment: str) -> str:
    """Part 6: OTLP in on the loopback, a resource attribute set, OTLP out to Jaeger on obs, batched by the
    exporter (the batch processor is deprecated since otelcol 0.12x: it warns at start)."""
    return f"""receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
      http:
        endpoint: 127.0.0.1:4318

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 200
  transform:
    trace_statements:
      - set(resource.attributes["{ENV_ATTRIBUTE}"], "{environment}")

exporters:
  otlp_grpc:
    endpoint: {obs}:4317
    tls:
      insecure: true
    sending_queue:
      batch:
        flush_timeout: 1s

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, transform]
      exporters: [otlp_grpc]
"""


# ---------------------------------------------------------------------------
# the references of the typed queries
# ---------------------------------------------------------------------------

NGINX_PATTERN = '<_> - <_> [<_>] "<method> <path> <_>" <status> <_> "<_>" "<_>" <_>'


def logql_references() -> Dict[str, Tuple[str, str]]:
    """{field: (kind, reference)} of the LogQL questions of parts 1 and 2."""
    return {
        "q_5xx_rate": ("metric", f'sum by (vhost) (rate({{job="nginx"}} | pattern `{NGINX_PATTERN}`'
                                 f" | status >= 500 [5m]))"),
        "q_5xx_paths": ("metric", f'sum by (path) (count_over_time({{job="nginx", vhost="{SHOP_VHOST}"}}'
                                  f" | pattern `{NGINX_PATTERN}` | status >= 500 [10m]))"),
        "q_p95": ("metric", 'quantile_over_time(0.95, {job="orders"} | json | __error__="" | unwrap duration_ms'
                            ' | __error__="" [5m]) by (route)'),
    }


def panel_references(threshold: float) -> Dict[str, dict]:
    """The reference of each panel query, the variable replaced by every virtual host."""
    queries = panel_queries(threshold)
    refs = {title: {"expr": q.replace('vhost=~"$vhost"', 'vhost=~".+"'), "kind": "metric"}
            for title, q in queries.items() if title != PANEL_LOGS}
    refs[PANEL_LOGS] = {"expr": queries[PANEL_LOGS], "kind": "log", "range": "5m"}
    return refs


# ---------------------------------------------------------------------------
# the promtool scenarios of part 5
# ---------------------------------------------------------------------------

PER_MINUTE = 100        # requests per minute of the synthetic series


def counter_series(segments: Sequence[Tuple[float, int]]) -> str:
    """A counter in the notation of promtool, one value per minute: *segments* = [(increase per minute, minutes)].
    The value starts at 0; each segment adds its increase that many times."""
    parts, value = [], 0.0
    for i, (step, minutes) in enumerate(segments):
        start = value if i == 0 else value + step
        count = minutes if i == 0 else minutes - 1
        if i > 0 and minutes <= 0:
            continue
        parts.append(f"{_num(start)}+{_num(step)}x{max(count, 0)}")
        value = start + step * max(count, 0)
    return " ".join(parts)


def _num(x: float) -> str:
    x = round(x, 6)
    return str(int(x)) if float(x).is_integer() else repr(x)


def scenario_series(phases: Sequence[Tuple[float, int]]) -> List[Tuple[str, str]]:
    """The two counters of the orders API (a good and a failing code) for phases [(error ratio, minutes)]."""
    good = counter_series([(PER_MINUTE * (1 - e), m) for e, m in phases])
    bad = counter_series([(PER_MINUTE * e, m) for e, m in phases])
    return [('orders_http_requests_total{route="/orders",method="POST",code="201"}', good),
            ('orders_http_requests_total{route="/orders",method="POST",code="500"}', bad)]


def _alerts_firing(severity: str) -> str:
    return f'count(ALERTS{{alertname="{ALERT_NAME}",alertstate="firing",severity="{severity}"}})'


def _test_doc(rule_file: str, phases, checks) -> dict:
    """A promtool document: *checks* = [(minutes after the start, severity, firing?)]."""
    tests = [{"expr": _alerts_firing(sev), "eval_time": f"{minutes}m",
              "exp_samples": [{"labels": "{}", "value": 1}] if firing else []} for minutes, sev, firing in checks]
    return {"rule_files": [rule_file], "evaluation_interval": "1m",
            "tests": [{"interval": "1m",
                       "input_series": [{"series": s, "values": v} for s, v in scenario_series(phases)],
                       "promql_expr_test": tests}]}


HEALTHY = 0.0005
HOUR, DAY = 60, 1440


def burn_scenarios(rule_file: str = BURN_RULES_FILE) -> Dict[str, dict]:
    """The promtool documents of part 5 (see the lab for what each one proves)."""
    # the outage starts after 7 h of healthy traffic: with less history the 6 h window would hold mostly the outage
    onset = 7 * HOUR
    return {
        # three days at 0.05 % of errors (half the budget): nothing fires
        "quiet": _test_doc(rule_file, [(HEALTHY, 3 * DAY + 10)],
                           [(3 * DAY, "page", False), (3 * DAY, "ticket", False), (6 * HOUR, "page", False)]),
        # 30 minutes at 5 %: the page fires before the end, not in the first minutes, and stops soon after
        "outage": _test_doc(rule_file, [(HEALTHY, onset), (0.05, 30), (HEALTHY, 2 * HOUR)],
                            [(onset + 28, "page", True)]),
        "outage_early": _test_doc(rule_file, [(HEALTHY, onset), (0.05, 30), (HEALTHY, 2 * HOUR)],
                                  [(onset + 8, "page", False)]),
        "outage_over": _test_doc(rule_file, [(HEALTHY, onset), (0.05, 30), (HEALTHY, 2 * HOUR)],
                                 [(onset + 45, "page", False)]),
        # six hours at 1 %: only the 6 h / 30 min pair pages
        "medium": _test_doc(rule_file, [(HEALTHY, 7 * HOUR), (0.01, 6 * HOUR + 10)],
                            [(7 * HOUR + 5 * HOUR, "page", True), (7 * HOUR + 60, "page", False)]),
        # a day and a half at 0.4 %: a ticket, never a page
        "slow": _test_doc(rule_file, [(HEALTHY, DAY), (0.004, DAY + 12 * HOUR)],
                          [(2 * DAY, "ticket", True), (2 * DAY, "page", False), (DAY + 6 * HOUR, "page", False)]),
        # one minute at 30 %: no page
        "spike": _test_doc(rule_file, [(HEALTHY, onset), (0.30, 1), (HEALTHY, HOUR)],
                           [(onset + 3, "page", False), (onset + 6, "page", False)]),
    }


def promtool_cmd(tests: Dict[str, dict]) -> str:
    """``promtool test rules`` on each document, one ``===T tag`` section each (as lib/prometheus.py)."""
    parts = []
    for tag, doc in tests.items():
        if not re.fullmatch(r"[a-z0-9_]+", tag):
            raise ValueError(f"bad test tag {tag!r}")
        f = f"/tmp/sre_obs_pt_{tag}.json"
        parts.append(f"echo {_b64(json.dumps(doc))} | base64 -d > {f}; echo '===T {tag}';"
                     f" timeout 60 promtool test rules {f} 2>&1; rc=$?; rm -f {f}; echo \"===RC $rc\"")
    return "; ".join(parts)


# ---------------------------------------------------------------------------
# command builders and parsers
# ---------------------------------------------------------------------------


def probe_cmd(action: str, spec: dict, env: str = "") -> str:
    return f"{env}python3 {PROBE_PATH} {action} {_b64url(spec)}{RC_SUFFIX}"


def last_json(output: Optional[str]) -> Tuple[Optional[dict], Optional[int]]:
    body, rc = split_rc(output)
    if rc is None:
        return None, None
    lines = [line for line in body.strip().splitlines() if line.strip()]
    if not lines:
        return None, rc
    try:
        doc = json.loads(lines[-1])
    except ValueError:
        return None, rc
    return (doc if isinstance(doc, dict) else None), rc


def units_cmd(units: Sequence[str]) -> str:
    """``systemctl is-active`` then ``is-enabled`` of each unit: one line ``unit active enabled`` per unit."""
    return "; ".join(f"echo {shlex.quote(u)} $(systemctl is-active {shlex.quote(u)} 2>/dev/null)"
                     f" $(systemctl is-enabled {shlex.quote(u)} 2>/dev/null)" for u in units) + NL_RC_SUFFIX


def parse_units(output: Optional[str]) -> Dict[str, Tuple[str, str]]:
    body, _ = split_rc(output)
    units = {}
    for line in body.splitlines():
        words = line.split()
        if words:
            units[words[0]] = (words[1] if len(words) > 1 else "", words[2] if len(words) > 2 else "")
    return units


def unit_ok(units: Dict[str, Tuple[str, str]], unit: str) -> Tuple[bool, bool]:
    """(active, enabled)."""
    active, enabled = units.get(unit, ("", ""))
    return active == "active", enabled == "enabled"


def file_cmd(path: str) -> str:
    return f"cat {shlex.quote(path)} 2>/dev/null{NL_RC_SUFFIX}"


def otelcol_validate_cmd(path: str = OTELCOL_CONFIG) -> str:
    return f"timeout 20 otelcol validate --config={shlex.quote(path)}{RC_SUFFIX}"


def rules_cmd(base: str = f"http://127.0.0.1:{PROM_PORT}") -> str:
    return f"curl -s -m 5 {shlex.quote(base + '/api/v1/rules')}{NL_RC_SUFFIX}"


@dataclass
class Line:
    labels: Dict[str, str]
    ts: float
    line: str


@dataclass
class Markers:
    ran: bool
    nonce: str = ""
    t0: float = 0.0
    sent: List[int] = field(default_factory=list)
    lines: List[Line] = field(default_factory=list)
    series: Dict[str, object] = field(default_factory=dict)
    metrics_before: Dict[str, float] = field(default_factory=dict)
    metrics_after: Dict[str, float] = field(default_factory=dict)
    error: str = ""

    def matching(self, word: str = "", **labels) -> List[Line]:
        """The marker lines holding *word* whose stream has *labels*."""
        return [ln for ln in self.lines if word in ln.line
                and all(ln.labels.get(k) == str(v) for k, v in labels.items())]

    def stream_label_sets(self, selector: str) -> Optional[List[Dict[str, str]]]:
        found = self.series.get(selector)
        if not isinstance(found, list):
            return None
        return [{str(k): str(v) for k, v in s.items()} for s in found if isinstance(s, dict)]

    def metric_delta(self, name: str) -> Optional[float]:
        """The increase of the sum of the samples of *name* (None when it was not there after)."""
        def total(samples):
            values = [v for k, v in samples.items() if k == name or k.startswith(name + "{")]
            return sum(values) if values else None
        after = total(self.metrics_after)
        if after is None:
            return None
        return after - (total(self.metrics_before) or 0.0)


def parse_markers(output: Optional[str]) -> Markers:
    doc, rc = last_json(output)
    if doc is None:
        return Markers(False)
    lines = [Line({str(k): str(v) for k, v in (ln.get("labels") or {}).items()}, float(ln.get("ts") or 0),
                  str(ln.get("line", ""))) for ln in doc.get("lines") or () if isinstance(ln, dict)]
    return Markers(True, str(doc.get("nonce", "")), float(doc.get("t0") or 0), list(doc.get("sent") or ()), lines,
                   dict(doc.get("series") or {}), dict(doc.get("metrics_before") or {}),
                   dict(doc.get("metrics_after") or {}), str(doc.get("loki_error") or doc.get("error") or ""))


def bad_labels(label_sets: Optional[List[Dict[str, str]]], allowed: set) -> Optional[List[str]]:
    """The label names outside *allowed* (None when the streams could not be read)."""
    if label_sets is None:
        return None
    return sorted({k for labels in label_sets for k in labels} - set(allowed))


def same_vector_tight(a: QueryResult, b: QueryResult, rel_tol: float = 1e-6, abs_tol: float = 1e-9) -> bool:
    """Same series, values equal but for rounding (both evaluated on the same data at the same instant)."""
    if not (a.ok and b.ok) or {a.result_type, b.result_type} - {"vector", "scalar"}:
        return False
    if len(a.series) != len(b.series):
        return False
    remaining = list(b.series)
    for labels, value in a.series:
        match = next((i for i, (lb, vb) in enumerate(remaining)
                      if labels_compatible(labels, lb) and values_close(value, vb, rel_tol, abs_tol)), None)
        if match is None:
            return False
        remaining.pop(match)
    return True


def matches(expr: QueryResult, ref: QueryResult, rel_tol: float = 1e-6) -> bool:
    """The typed result equals a non-empty reference result (*rel_tol*: 1e-6 for two queries evaluated at one
    instant, a little more for a recorded series, whose rule and reference may see one scrape apart)."""
    if not (ref.ok and ref.series):
        return False
    return same_vector_tight(expr, ref, rel_tol=rel_tol)


@dataclass
class GrafanaState:
    ran: bool
    health: int = 0
    auth: int = 0
    datasources: List[dict] = field(default_factory=list)
    dashboard_status: int = 0
    meta: dict = field(default_factory=dict)
    title: str = ""
    variables: List[dict] = field(default_factory=list)
    panels: List[dict] = field(default_factory=list)
    comparison: Comparison = field(default_factory=lambda: Comparison(False))

    def datasource(self, uid: str) -> Optional[dict]:
        found = [d for d in self.datasources if d.get("uid") == uid]
        return found[0] if found else None

    def panel(self, title: str) -> Optional[dict]:
        found = [p for p in self.panels if p.get("title") == title]
        return found[0] if len(found) == 1 else None

    def variable(self, name: str) -> Optional[dict]:
        found = [v for v in self.variables if v.get("name") == name]
        return found[0] if found else None


def parse_grafana(output: Optional[str]) -> GrafanaState:
    doc, rc = last_json(output)
    if doc is None:
        return GrafanaState(False)
    results = doc.get("results") if isinstance(doc.get("results"), dict) else {}
    comparison = parse_compare(json.dumps({"time": doc.get("time"), "results": results}) + "\n===RC 0")
    return GrafanaState(True, int(doc.get("health") or 0), int(doc.get("auth") or 0),
                        [d for d in doc.get("datasources") or () if isinstance(d, dict)],
                        int(doc.get("dashboard_status") or 0), dict(doc.get("meta") or {}), str(doc.get("title") or ""),
                        [v for v in doc.get("variables") or () if isinstance(v, dict)],
                        [p for p in doc.get("panels") or () if isinstance(p, dict)], comparison)


def url_host(url) -> str:
    m = re.match(r"^[a-z]+://([^/:]+)", str(url or "").strip().lower())
    return m.group(1) if m else ""


@dataclass
class Traces:
    ran: bool
    nonce: str = ""
    sent: List[int] = field(default_factory=list)
    traces: List[List[dict]] = field(default_factory=list)
    resources: Dict[str, dict] = field(default_factory=dict)
    others: Dict[str, object] = field(default_factory=dict)
    error: str = ""

    def services(self) -> set:
        return {str(s.get("service")) for spans in self.traces for s in spans}

    def complete(self, services: Sequence[str] = STORE_SERVICES) -> int:
        """The marked traces holding spans of every service."""
        return sum(1 for spans in self.traces if set(services) <= {str(s.get("service")) for s in spans})

    def roots(self) -> List[dict]:
        return [s for spans in self.traces for s in spans if not s.get("parent")]

    def spans_named(self, name: str) -> List[dict]:
        return [s for spans in self.traces for s in spans if s.get("name") == name]

    def other_count(self, service: str) -> int:
        """The traces of *service* in the window of the probe."""
        value = self.others.get(service)
        value = value.get("traces") if isinstance(value, dict) else value
        return value if isinstance(value, int) else 0

    def slowest(self, service: str, name: str) -> Optional[float]:
        """The longest span *name* of *service* in the window (every trace of that service, marked or not)."""
        value = self.others.get(service)
        durations = [float(s.get("ms") or 0) for spans in self.traces for s in spans
                     if s.get("service") == service and s.get("name") == name]
        if isinstance(value, dict) and isinstance(value.get("max_ms"), dict) and name in value["max_ms"]:
            durations.append(float(value["max_ms"][name] or 0))
        return max(durations) if durations else None


def parse_traces(output: Optional[str]) -> Traces:
    doc, rc = last_json(output)
    if doc is None:
        return Traces(False)
    traces = [[s for s in t.get("spans") or () if isinstance(s, dict)]
              for t in doc.get("traces") or () if isinstance(t, dict)]
    return Traces(True, str(doc.get("nonce", "")), list(doc.get("sent") or ()), traces,
                  {str(k): dict(v) for k, v in (doc.get("resources") or {}).items() if isinstance(v, dict)},
                  dict(doc.get("others") or {}), str(doc.get("jaeger_error") or doc.get("error") or ""))


def parse_alloy(output: Optional[str]) -> Optional[List[dict]]:
    doc, rc = last_json(output)
    if doc is None or not isinstance(doc.get("components"), list):
        return None
    return [c for c in doc["components"] if isinstance(c, dict)]


def parse_promtool(output: Optional[str]) -> Dict[str, Optional[bool]]:
    from prometheus import parse_promtool_tests
    return parse_promtool_tests(output)


def parse_api_rules(output: Optional[str]):
    return parse_rules(output)


# ---------------------------------------------------------------------------
# installers (state side)
# ---------------------------------------------------------------------------


def install_app(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    net_scheme.file(machine, APP_PATH, _lib_script("obs_app.py"), permissions=0o755, step=step)


def install_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    net_scheme.file(machine, PROBE_PATH, _lib_script("obs_probe.py"), permissions=0o755, step=step)


# ---------------------------------------------------------------------------
# wrappers (grade side)
# ---------------------------------------------------------------------------


def get_units(grade: Grade0, machine: str, units: Sequence[str], step: int = 1) -> Dict[str, Tuple[str, str]]:
    out, _ = grade.test(machine, units_cmd(units), step=step, allow_error=True)
    return parse_units(out)


def compare_logql(grade: Grade0, machine: str, loki: str, pairs: Sequence[Tuple[str, str, str, str]],
                  step: int = 1) -> Comparison:
    """(id, kind, typed, reference) evaluated by Loki at one instant."""
    spec = {"loki": loki, "offset": 30,
            "pairs": [{"id": i, "kind": k, "expr": e, "ref": r, "range": "5m"} for i, k, e, r in pairs]}
    out, _ = grade.test(machine, probe_cmd("logql", spec), step=step, timeout=40, allow_error=True)
    return parse_compare(out)


def compare_recorded(grade: Grade0, machine: str, pairs: Sequence[Tuple[str, str, str]], step: int = 1) -> Comparison:
    """(id, recorded series, reference): the reference evaluated at the instant of the last evaluation of the
    recording rule (``timestamp()`` of its series), the series read at that instant."""
    spec = {"prom": f"http://127.0.0.1:{PROM_PORT}",
            "pairs": [{"id": i, "expr": e, "ref": r} for i, e, r in pairs]}
    out, _ = grade.test(machine, probe_cmd("recorded", spec), step=step, timeout=40, allow_error=True)
    return parse_compare(out)


def markers(grade: Grade0, machine: str, spec: dict, step: int = 1) -> Markers:
    wait = int(spec.get("wait", 20))
    out, _ = grade.test(machine, probe_cmd("markers", spec), step=step, timeout=wait + 30, allow_error=True)
    return parse_markers(out)


def grafana_state(grade: Grade0, machine: str, spec: dict, step: int = 1) -> GrafanaState:
    out, _ = grade.test(machine, probe_cmd("grafana", spec), step=step, timeout=60, allow_error=True)
    return parse_grafana(out)


def traces(grade: Grade0, machine: str, spec: dict, step: int = 1) -> Traces:
    wait = int(spec.get("wait", 25))
    out, _ = grade.test(machine, probe_cmd("jaeger", spec), step=step, timeout=wait + 40, allow_error=True)
    return parse_traces(out)


def alloy_components(grade: Grade0, machine: str, step: int = 1) -> Optional[List[dict]]:
    out, _ = grade.test(machine, probe_cmd("alloy", {"url": f"http://127.0.0.1:{ALLOY_PORT}"}), step=step,
                        allow_error=True)
    return parse_alloy(out)


def promtool_scenarios(grade: Grade0, machine: str, tests: Dict[str, dict], step: int = 1) -> Dict[str, Optional[bool]]:
    out, _ = grade.test(machine, promtool_cmd(tests), step=step, timeout=120, allow_error=True)
    return parse_promtool(out)


def otelcol_valid(grade: Grade0, machine: str, step: int = 1) -> bool:
    out, _ = grade.test(machine, otelcol_validate_cmd(), step=step, timeout=30, allow_error=True)
    body, rc = split_rc(out)
    return rc == 0


def rules(grade: Grade0, machine: str, step: int = 1):
    out, _ = grade.test(machine, rules_cmd(), step=step, allow_error=True)
    return parse_api_rules(out)


def read_file(grade: Grade0, machine: str, path: str, step: int = 1) -> str:
    out, _ = grade.test(machine, file_cmd(path), step=step, allow_error=True)
    body, rc = split_rc(out)
    return body.rstrip("\n") if rc == 0 else ""
