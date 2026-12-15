"""Observability lab: logs, dashboards, SLOs and traces.

The students run the observability of a small online business: an online shop (two virtual hosts of nginx in
front of the shop application), an orders API writing JSON logs, and a store made of three services
(frontend -> cart -> payment).  A hidden load generator sends them steady traffic and pushes its own log lines to
Loki.  They ship logs with Grafana Alloy to Loki and search them with LogQL, provision Grafana as code, write the
SLIs and the SLO of the shop as Prometheus recording rules, alert on the error budget of the orders API with
multi-window multi-burn-rate rules, and trace the store through an OpenTelemetry Collector into Jaeger.

Machines (one network ``lan``, a switch), all of the image ``sysreseval/observability13`` with systemd but ``pc``
and ``client``:

- ``obs``: the given backends: Loki 3 (:3100), Jaeger v2 (OTLP :4317 / :4318, UI and API :16686), a Prometheus
  (:9090) scraping the shop and the orders API, nginx serving the runbooks;
- ``web``: nginx (shop.example.test, static.example.test) -> the shop (lib/obs_app.py shop, metrics on :9102);
  Alloy installed, not configured (part 1);
- ``api``: the orders API (:8080, metrics on /metrics, JSON lines in /var/log/orders/api.log); Alloy (part 2);
- ``grafana``: Grafana OSS 13 running, nothing provisioned (part 3);
- ``slo``: a Prometheus scraping the shop (part 4);
- ``alerting``: a Prometheus scraping the orders API, and Alertmanager (part 5, bonus);
- ``store``: the services frontend (:8080), cart (:8081), payment (:8082), configured by /etc/store/<svc>.env, and
  otelcol installed, not configured (part 6);
- ``pc``: the students' workstation (base13, Firefox shown on their screen), and the webhook receiver of the
  bonus (:8080);
- ``client`` (hidden): the load generator.

Parts (100 + 6), each on its own machine:
1 ``part1`` (16) Alloy on web ships the two access logs and the shop's log to Loki with the labels job / vhost /
  host; two LogQL queries (5xx rate per virtual host, 5xx count per path).
2 ``part2`` (16) Alloy on api parses the JSON lines: level as a label (and nothing of the line with many values),
  debug lines dropped, the time of the line kept, a counter of error lines; a LogQL p95 of duration_ms per route.
3 ``part3`` (16) Grafana as code: the data sources Prometheus and Loki (uids prom, loki) and the dashboard
  Shop overview (uid shop-overview, folder Shop: four panels and the variable vhost) provisioned from files.
4 ``part4`` (18) the SLIs and the SLO of the shop as recording rules (availability over 5 m and 1 h, latency,
  target, remaining error budget over 30 days), loaded in the Prometheus of slo.
5 ``part5`` (18) the multi-window multi-burn-rate alerts of the orders API (SLO 99.9 %): a self-contained rule
  file, OrdersErrorBudgetBurn with severity page (1 h & 5 m at 14.4, 6 h & 30 m at 6) and ticket (1 d & 2 h at 3,
  3 d & 6 h at 1), a runbook link.
6 ``part6`` (16) the collector on store (OTLP in on the loopback, memory_limiter, transform setting
  deployment.environment.name, otlp_grpc to Jaeger with exporter-side batching), the services exporting to it,
  the propagation of the one misconfigured service fixed, the slow span (drawn) named and its setting fixed.
Bonus ``bonus_routing`` (+6) Alertmanager routes page / ticket to two receivers and inhibits the ticket of an SLO
  that pages.

States: ``initial`` (addresses, /etc/hosts, the given configuration and services, the load generator); one
``solve_partN`` per part and ``solve_bonus_routing``, each applying its part only; ``final`` (all of them, forms
included); the user states ``degrade_orders`` / ``repair_orders`` (5 % of the requests of the orders API fail, to
watch the alerts; not graded).

Grading: marker requests and lines sent by the grader and awaited in Loki (lib/obs_probe.py markers), the typed
LogQL and the panel queries evaluated with their references at one instant, recording rules compared with their
references at the instant of their last evaluation, the Grafana API (data sources and their health, the
dashboard), ``promtool test rules`` scenarios on the students' alert file, the Prometheus and Alertmanager APIs,
an end-to-end webhook probe (lib/webhook_sink.py), and traces marked with a nonce read from Jaeger's API v3.
Helpers: lib/observability.py; services: lib/obs_app.py.

Written in English first (``default_language = "en"``, ``_TRANSLATIONS = {}``).
"""
import json
import random
from dataclasses import dataclass

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry
from prometheus import amtool_routes_test, find_rule, firing_in, install_webhook_sink, webhook_probe
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from utils import random_password
import observability as o

default_language = "en"
tr = make_tr(default_language)

title = tr("Observability: logs, dashboards and SLOs")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
# every evaluation sends marked requests and lines, posts test alerts and waits for traces
eval_interval_without_exam_mode = 180
eval_before_exit = True

IMAGE = sre_docker_image("observability13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
SYSTEMD_MACHINES = ("obs", "web", "api", "grafana", "slo", "alerting", "store")
MACHINES = SYSTEMD_MACHINES + ("pc", "client")
NAMED = MACHINES  # every machine is named in /etc/hosts
BUCKETS = (0.05, 0.1, 0.25, 0.3, 0.5, 1, 2.5)
LATENCY_THRESHOLDS = (0.25, 0.3, 0.5)
STAT_THRESHOLDS = (0.01, 0.02, 0.03)
SLO_TARGETS = (0.99, 0.995)
ENVIRONMENTS = ("staging", "preprod", "qa", "canary", "sandbox")
PROPAGATION_FAULTY = ("cart", "payment")
# the shares of the paths of the shop in the load (lib/observability.py load_config): / 0.4, /products 0.3,
# /cart 0.2, /checkout 0.1; the errors of the shop are on /checkout (80 %) and /cart (20 %)
CART_SHARE, CHECKOUT_SHARE = 0.2, 0.1
# requests per second: at the lowest error ratio drawn (0.2 %) the shop still fails about once a minute, so that
# the 5xx queries of part 1 have a non-empty reference in the first minutes of a project
LOAD_RATES = {"shop": 10, "static": 2, "orders": 3, "store": 0.5}
STATIC_ERRORS = {"/img/logo.png": 0.04}     # static.example.test fails too (not part of the SLO of the shop)
ORDERS_ERROR_RATIO, ORDERS_DEGRADED_RATIO = 0.0005, 0.05
MARKER_ERRORS = 3           # error lines appended by the grader in part 2
GRAFANA_USER = "admin"


@dataclass(slots=True)
class Data(Data0):
    slo_target: float = 0.995       # availability SLO of the shop (part 4)
    budget_left: float = 0.5        # the share of the error budget the drawn error ratio leaves
    latency_le: float = 0.3         # latency SLI: requests served within this many seconds
    slow_share: float = 0.05        # share of the shop's requests that take 0.4 to 0.9 s
    stat_threshold: float = 0.02    # red threshold of the stat panel Error ratio
    grafana_password: str = ""
    environment: str = "staging"    # deployment.environment.name set by the collector
    slow_setting: str = "FRAUD_CHECK"
    faulty_propagation: str = "payment"

    @classmethod
    def generate(cls):
        data = cls(slo_target=random.choice(SLO_TARGETS), budget_left=round(random.uniform(0.3, 0.6), 2),
                   latency_le=random.choice(LATENCY_THRESHOLDS), slow_share=round(random.uniform(0.03, 0.08), 3),
                   stat_threshold=random.choice(STAT_THRESHOLDS), grafana_password=random_password(12),
                   environment=random.choice(ENVIRONMENTS), slow_setting=random.choice(sorted(o.SLOW_SETTINGS)),
                   faulty_propagation=random.choice(PROPAGATION_FAULTY))
        data.nets.lan = random_ipv4networks(masks=24, from_private_network=True)[0]
        for name, ip in zip(MACHINES, random_ipv4s(data.nets.lan, len(MACHINES))):
            setattr(data.ips, name, ip)
        return data

    def error_ratio(self) -> float:
        """The expected 5xx ratio of shop.example.test."""
        return (1 - self.slo_target) * (1 - self.budget_left)

    def path_errors(self) -> dict:
        err = self.error_ratio()
        return {"/checkout": round(0.8 * err / CHECKOUT_SHARE, 5), "/cart": round(0.2 * err / CART_SHARE, 5)}

    def slow_span(self):
        """(service, span name) of the slow setting."""
        service, span, _, _ = o.SLOW_SETTINGS[self.slow_setting]
        return service, span


def hosts_file(d, with_vhosts=False) -> str:
    lines = ["127.0.0.1\tlocalhost"]
    lines += [f"{getattr(d.ips, m).ip}\t{m}" for m in NAMED if m != "client"]
    if with_vhosts:
        lines += [f"{d.ips.web.ip}\t{v}" for v in o.VHOSTS]
    return "\n".join(lines) + "\n"


def env_files(d, solved: bool) -> dict:
    """The environment file of each service of the store: as given, or as part 6 leaves it."""
    files = {}
    for svc in o.STORE_SERVICES:
        settings = o.service_settings(svc, "" if solved else d.slow_setting)
        propagators = "b3" if (svc == d.faulty_propagation and not solved) else "tracecontext"
        text = o.store_env(svc, settings, propagators=propagators, exporter="otlp" if solved else "none")
        if solved:
            text += "OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318\n"
        files[svc] = text
    return files


class NetScheme(NetScheme0):
    # weights: the memory of each machine once every part is done (docker stats, 2026-12-15: obs 152 MiB,
    # web 101, api 88, grafana 234, slo 48, alerting 62, store 103, pc 12, client 16), about MiB / 3.5 as in
    # params.image_weights
    _machine_specs = {
        "obs": {**INIT, "color": "lightyellow", "weight": 45},
        "web": {**INIT, "color": "lightblue", "weight": 30},
        "api": {**INIT, "color": "lightblue", "weight": 25},
        "grafana": {**INIT, "color": "palegreen", "weight": 65},
        "slo": {**INIT, "color": "lightsalmon", "weight": 15},
        "alerting": {**INIT, "color": "lightsalmon", "weight": 20},
        "store": {**INIT, "color": "plum", "weight": 30},
        # firefox started on pc is shown on the student's screen
        "pc": {"bridged": True, "x11_host": True, "color": "lightgrey", "weight": 3},
        "client": {"hidden": True, "allow_connection": False, "weight": 4},
    }
    _network_specs = {"lan": {"color": "lightgreen", "mode": "switch"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Observability"), tag="signals")
            + tr("""
A system is **observable** when its outputs let you answer questions you did not plan for: why is this page
slow, which customers are affected, since when. Monitoring checks known failure modes; observability lets you
investigate the unknown ones. Three signals carry most of it:

- **metrics**: numbers sampled over time (`http_requests_total`), cheap to store and to aggregate, the basis of
  dashboards and alerts (the Prometheus lab);
- **logs**: one line per event, with all its details (a customer, an error message), expensive in volume but
  precise;
- **traces**: the path of one request through several services, cut into timed **spans**, that tell where the
  time went.

Two checklists say what to measure. For a service that answers requests, **RED**: the **R**ate of requests, the
**E**rrors, the **D**uration. For a resource (a disk, a CPU), **USE**: **U**tilisation, **S**aturation,
**E**rrors. Google's four **golden signals** are latency, traffic, errors and saturation.

The tools of this lab, all open source:

| role | tool | port |
|---|---|---|
| log store, query language LogQL | Loki | 3100 |
| agent that collects logs (and metrics, traces) | Grafana Alloy | 12345 (its UI) |
| dashboards | Grafana | 3000 |
| metrics, recording and alerting rules | Prometheus | 9090 |
| notifications | Alertmanager | 9093 |
| trace pipeline | OpenTelemetry Collector | 4317 (gRPC), 4318 (HTTP) |
| trace store and UI | Jaeger | 16686 |
""")
            + info_subtitle(tr("Logs with Loki"), tag="loki")
            + tr("""
Loki stores **streams**: the lines that share one set of **labels**, such as `{job="nginx", host="srv1"}`.
It indexes the labels only, never the content of the lines, which is why it is cheap. The rule that follows:
**few labels, with few values each**. A label whose values change with every line (a customer, a request id,
a status code, a duration) makes one stream per value: Loki then holds millions of tiny streams, and
becomes slow and costly. Such values stay in the line, and a query extracts them when it needs them.

Loki 3 adds a label `service_name` by itself (from `job`, `service`, … or `unknown_service`), and the query
results show a `detected_level` it guesses from the line.

An agent sends lines with `POST /loki/api/v1/push`; queries go to `GET /loki/api/v1/query` (one instant) and
`/loki/api/v1/query_range` (a time range), and `/loki/api/v1/labels`, `/label/<name>/values` and `/series`
list what exists:

```
curl -s -G http://localhost:3100/loki/api/v1/query_range \\
     --data-urlencode 'query={job="nginx"} |= "POST"' --data-urlencode 'limit=5'
```
""")
            + info_subtitle(tr("LogQL"), level=2, tag="logql")
            + tr("""
A **log query** starts with a stream selector and may add a pipeline:

| step | example |
|---|---|
| stream selector | `{job="nginx", vhost=~"shop.*"}` (`=`, `!=`, `=~`, `!~`) |
| line filter | `\\|= "error"`, `!= "health"`, `\\|~ "5[0-9]{2}"` |
| parser | `\\| json`, `\\| logfmt`, `\\| pattern "<ip> - <_> [<_>] \\"<method> <path> <_>\\" <status> <_>"`, `\\| regexp "..."` |
| label filter | `\\| status >= 500`, `\\| level = "error"`, `\\| duration > 250ms` |
| formatting | `\\| line_format "{{.method}} {{.path}}"`, `\\| label_format` |

A parser turns parts of the line into labels of the query (not of the stream: nothing is stored). `pattern`
matches the line against a template where `<name>` captures a field and `<_>` skips one; `json` and `logfmt`
take every field of a JSON or `key=value` line. A line the parser cannot read gets the label `__error__`:
keep the good ones with `| __error__=""`.

A **metric query** counts or measures lines over a window and returns numbers, like PromQL:

| function | value |
|---|---|
| `count_over_time({…}[5m])` | lines in the last 5 minutes |
| `rate({…}[5m])` | lines per second |
| `sum by (label) (…)` | one series per value of the label |
| `quantile_over_time(0.99, {…} \\| logfmt \\| unwrap latency_ms [5m]) by (route)` | a quantile of a number of the line |

`unwrap` takes the value of an extracted label as the number to aggregate (`avg_over_time`, `max_over_time`,
`sum_over_time`, `quantile_over_time` …). For example, the 404 per path over 10 minutes of a web server whose
lines look like `"GET /index.html HTTP/1.1" 404 …`:

```
sum by (path) (count_over_time({job="web"} | pattern `<_> "<method> <path> <_>" <status> <_>`
                               | status = 404 [10m]))
```

Grafana's **Explore** page (Loki data source) helps to write and try a query.
""")
            + info_subtitle(tr("Shipping logs with Grafana Alloy"), tag="alloy")
            + tr("""
Alloy is Grafana's agent: it reads logs (and metrics, traces) and sends them on. Its configuration
(`/etc/alloy/config.alloy`) is a graph of **components**, each written `type "label" { arguments }`; one
component uses the exports of another by name (`local.file_match.web.targets`), and logs go from one to the
next through `forward_to` lists of `receiver`s:

```
local.file_match "web" {
  path_targets = [
    {"__path__" = "/var/log/app/access.log", "job" = "app"},
  ]
}

loki.source.file "web" {
  targets    = local.file_match.web.targets
  forward_to = [loki.process.app.receiver]
}

loki.process "app" {
  stage.logfmt {
    mapping = {severity = "", took = "duration"}
  }
  stage.labels {
    values = {severity = ""}
  }
  forward_to = [loki.write.central.receiver]
}

loki.write "central" {
  endpoint {
    url = "http://loki.example:3100/loki/api/v1/push"
  }
  external_labels = {site = "paris"}
}
```

- `local.file_match` lists files with their labels: every key of a target but `__path__` becomes a label of the
  lines read from that file. `loki.source.file` reads them (and adds the label `filename`).
- `loki.process` changes the lines in **stages**, in order: parsers (`stage.json`, `stage.logfmt`,
  `stage.regex`) fill a map of extracted values (`expressions` / `mapping`: name = key of the line, `""` for the
  same name); `stage.labels` turns extracted values into labels; `stage.static_labels` adds fixed ones;
  `stage.timestamp { source = "…" format = "RFC3339Nano" }` gives the line the time it holds instead of the time
  it was read; `stage.drop { source = "…" value = "…" }` (or `expression = "regex"`) drops lines;
  `stage.metrics { metric.counter { name = "…" source = "…" value = "…" action = "inc" } }` counts lines,
  exposed by Alloy at `/metrics` with the prefix `loki_process_custom_`; `stage.structured_metadata` attaches
  values to a line without making them labels.
- `loki.write` sends to Loki; `external_labels` adds labels to every line it sends.

On Debian the unit `alloy` reads `/etc/default/alloy` (`CUSTOM_ARGS`: here its UI is on every address, port
12345: open it in a browser, it draws the graph and the health of each component) and runs as the user `alloy`,
member of `adm` and `systemd-journal` so that it can read the system logs. `alloy fmt <file>` checks the syntax;
`systemctl reload alloy` reads the file again; `journalctl -u alloy` tells what went wrong.
""")
            + info_subtitle(tr("Dashboards with Grafana"), tag="grafana")
            + tr("""
Grafana draws **dashboards** from **data sources** (Prometheus, Loki, Jaeger …). A dashboard is a JSON
document: its `panels` (each with a `type`: `timeseries`, `stat`, `gauge`, `table`, `logs` …, a `title`, a
`datasource` `{type, uid}`, `targets` holding the queries, and `fieldConfig.defaults`: the `unit`, the
`thresholds` that colour the values) and its `templating.list`, the **variables** (a query variable such as
`label_values(http_requests_total, instance)` gives a drop-down list whose choice replaces `$instance` in the
queries; with `includeAll` and `multi`, several values are joined as a regex: compare with `=~`).

Clicking a dashboard together is fine for exploring; in production dashboards and data sources are
**provisioned**: files read by Grafana at start, kept in Git, the same on every server. In
`/etc/grafana/provisioning/`:

```
# datasources/main.yaml
apiVersion: 1
datasources:
  - name: Metrics
    uid: metrics
    type: prometheus
    access: proxy
    url: http://prometheus.example:9090

# dashboards/team.yaml: a provider that loads every JSON file of a directory
apiVersion: 1
providers:
  - name: team
    folder: Team
    type: file
    options:
      path: /var/lib/grafana/dashboards
```

A provisioned data source cannot be changed in the interface (read only); a provisioned dashboard can be
explored but its changes are not kept. Restart `grafana-server` after a change of the data sources; the
dashboard files are read again every few seconds. The HTTP API (with the admin's login, `curl -u admin:…`):
`/api/health`, `/api/datasources`, `/api/datasources/uid/<uid>/health`, `/api/dashboards/uid/<uid>`,
`/api/search`. To get the JSON of a dashboard drawn in the interface: *Export* → *Export as JSON*.
""")
            + info_subtitle(tr("SLIs, SLOs and error budgets"), tag="slo")
            + tr("""
- An **SLI** (service level indicator) measures what users feel, as a ratio of good events:
  `good / valid`. Availability: the requests not answered with a server error (5xx) among all requests.
  Latency: the requests served within a threshold among all requests.
- An **SLO** (objective) is the target of an SLI over a window: 99.9 % of the requests succeed over 30 days.
  An **SLA** is a contract with penalties, looser than the SLO.
- The **error budget** is what the SLO allows to fail: `1 − SLO` (0.1 % of the requests for 99.9 %). The part
  of it left is `1 − (1 − SLI) / (1 − SLO)` over the window: 100 % when nothing failed, 0 % when the budget is
  spent, negative beyond. While budget is left, the team ships; when it is spent, it works on reliability.

With Prometheus the SLIs come from counters and histograms: for availability
`sum(rate(http_requests_total{code!~"5.."}[5m])) / sum(rate(http_requests_total[5m]))`; for latency, the
bucket of the threshold divided by the count:
`sum(rate(http_request_duration_seconds_bucket{le="0.4"}[5m])) / sum(rate(http_request_duration_seconds_count[5m]))`
(the threshold must be one of the bounds `le` of the histogram). Over the window of the SLO, `increase(…[30d])`
counts the events.

These expressions are computed again and again by dashboards and alerts: **recording rules** compute them once
per evaluation interval and store the result as a new series. The convention names a series
`level:metric:operations` (`job:http_requests:rate5m`). A rule file:

```
groups:
  - name: api-slo
    rules:
      - record: api:sli_availability:ratio_rate5m
        expr: |
          sum(rate(http_requests_total{job="api",code!~"5.."}[5m]))
          / sum(rate(http_requests_total{job="api"}[5m]))
```

Prometheus loads the files listed under `rule_files:` of `prometheus.yml`. `promtool check rules <file>` checks
a file, `systemctl reload prometheus` loads the files again (a broken file is refused, the former rules stay);
the page *Status → Rules* and `/api/v1/rules` show what is loaded, with the health and the last error of each
rule.
""")
            + info_subtitle(tr("Alerting on the error budget"), tag="burn")
            + tr("""
Alerting on `error ratio > 0.1 %` pages for every short glitch, and stays quiet during a slow leak that spends
the whole budget in a week. The **burn rate** says how fast the budget goes: the error ratio over a window
divided by `1 − SLO`. At a burn rate of 1 the budget lasts exactly the 30 days; at 14.4 it is gone in about two
days, and one hour spends 2 % of it.

The **multi-window, multi-burn-rate** alerts of Google's SRE workbook page when a lot of budget goes fast and
open a ticket when it goes slowly. Each condition holds on a **long window** (enough budget spent) **and** on a
**short window**, 1/12 of it (still burning now), so that the alert starts quickly and ends soon after the
problem:

| severity | long window | short window | burn rate | budget spent in the long window |
|---|---|---|---|---|
| page | 1 h | 5 min | 14.4 | 2 % |
| page | 6 h | 30 min | 6 | 5 % |
| ticket | 1 d | 2 h | 3 | 10 % |
| ticket | 3 d | 6 h | 1 | 10 % |

With an SLO of 99.9 %, the first line reads: the error ratio over 1 h **and** over 5 min above
`14.4 × 0.001`. A recording rule per window keeps the alerts short and cheap:

```
  - alert: CheckoutErrorBudgetBurn
    expr: |
      (checkout:error_ratio:rate1h > (14.4 * 0.001) and checkout:error_ratio:rate5m > (14.4 * 0.001))
      or
      (checkout:error_ratio:rate6h > (6 * 0.001) and checkout:error_ratio:rate30m > (6 * 0.001))
    for: 2m
    labels:
      severity: page
    annotations:
      summary: The checkout spends its error budget too fast
      runbook_url: https://wiki.example/runbooks/checkout
```

`for` makes the condition hold that long before the alert fires (pending, then firing): keep it short here, the
short window already filters the glitches. The **runbook** linked by `runbook_url` says what to check and do.
`promtool test rules <test file>` checks alerts against synthetic series (`input_series`, then `alert_rule_test`
or `promql_expr_test` on `ALERTS{alertname="…", alertstate="firing"}` at given times): the only way to know that
an alert on a 3-day window works without waiting 3 days.
""")
            + info_subtitle(tr("Alertmanager: routing and inhibition"), level=2, tag="alertmanager")
            + tr("""
Prometheus sends the firing alerts to Alertmanager, which groups them, routes them to **receivers** and holds back
those that another one makes useless. `/etc/prometheus/alertmanager.yml`:

```
route:
  receiver: default
  group_by: [alertname, service]
  group_wait: 10s
  routes:
    - matchers: ['severity="critical"']
      receiver: phone
receivers:
  - name: default
    webhook_configs: [{url: "http://chat.example/hooks/ops"}]
  - name: phone
    webhook_configs: [{url: "http://pager.example/hooks/oncall"}]
inhibit_rules:
  - source_matchers: ['severity="critical"']
    target_matchers: ['severity="warning"']
    equal: [service]
```

The first route whose `matchers` fit the alert chooses the receiver (the top one when none does);
`group_wait` is how long a new group waits for more alerts before its first notification. An **inhibition rule**
mutes the alerts matching `target_matchers` while an alert matching `source_matchers` fires with the same values
of the `equal` labels. On Debian Alertmanager runs as the unit `prometheus-alertmanager` (`--cluster.listen-address=`
in `/etc/default/prometheus-alertmanager` for a single server); `amtool check-config <file>`,
`amtool config routes test severity=critical service=x` (the receiver chosen), `amtool alert query`.
""")
            + info_subtitle(tr("Traces with OpenTelemetry and Jaeger"), tag="tracing")
            + tr("""
A **trace** follows one request: it is a tree of **spans**. A span has a name (`GET /checkout`,
`SELECT orders`), a start and a duration, a **kind** (server: a request received; client: a request sent;
internal: work inside the service), attributes (`http.response.status_code`), and the identifier of its
**trace** (16 bytes) and of its parent span. Each service sends its own spans with its **resource** attributes
(`service.name`, `deployment.environment.name` …); the trace store puts the tree together by the identifiers.

For a trace to cross services, each request carries the context of the span that sent it: **propagation**.
The W3C standard header is `traceparent: 00-<trace id>-<span id>-01`; older systems use the B3 headers of
Zipkin (`b3: <trace id>-<span id>-1`). Both sides must use the same propagator: a service that only reads B3
does not see a `traceparent` header, and starts a new trace.

**OpenTelemetry** (OTel) is the standard: APIs and SDKs for every language, the protocol **OTLP** (gRPC on
4317, HTTP on 4318: `POST /v1/traces`), the Collector. Its SDKs read their settings from the environment:

| variable | meaning |
|---|---|
| `OTEL_SERVICE_NAME` | the `service.name` of the spans |
| `OTEL_TRACES_EXPORTER` | `otlp`, `console`, `none` (no export) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | where to send (`http://localhost:4318`; `/v1/traces` is added) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc`, `http/protobuf`, `http/json` |
| `OTEL_PROPAGATORS` | `tracecontext,baggage` by default, `b3`, `b3multi` … |
| `OTEL_RESOURCE_ATTRIBUTES` | `key=value,key=value` added to the resource |

**Jaeger** stores the traces and draws them: search by service, operation, tags and duration; the timeline of a
trace shows its spans as bars, so the span that takes the time stands out. Its API v3 (`/api/v3/services`,
`/api/v3/traces?query.service_name=…&query.start_time_min=…&query.start_time_max=…`) answers in OTLP JSON.
""")
            + info_subtitle(tr("The OpenTelemetry Collector"), level=2, tag="collector")
            + tr("""
Services rarely send straight to the store: a **collector** next to them receives, transforms and forwards,
so that the store, its address or the sampling can change without touching the services.
`/etc/otelcol/config.yaml` declares components, then wires them into **pipelines**:

```
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 100
  transform:
    trace_statements:
      - set(resource.attributes["cloud.region"], "eu-west")
exporters:
  otlp_grpc:
    endpoint: traces.example:4317
    tls:
      insecure: true
    sending_queue:
      batch:
        flush_timeout: 2s
  debug:
    verbosity: basic
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, transform]
      exporters: [otlp_grpc, debug]
```

- **receivers**: `otlp` (bind it to the loopback when only local services send to it); **processors**, in the
  order of the pipeline: `memory_limiter` first (refuses data before the collector runs out of memory),
  `transform` (OTTL statements: `set`, `delete_key` …, on resources, spans, attributes), `filter`,
  `probabilistic_sampler`; **exporters**: `otlp_grpc` / `otlp_http` (formerly `otlp` / `otlphttp`), `debug`
  (prints to the journal), `file`.
- Batching is now done by the exporter (`sending_queue: batch:`); the `batch` processor is deprecated.
- `otelcol validate --config=<file>` checks a file; the unit `otelcol` runs as the user `otel` with the options of
  `/etc/otelcol/otelcol.conf`; `journalctl -u otelcol`. The `debug` exporter shows what goes through.
""")
            + info_subtitle(tr("Memo"), tag="memo")
            + tr("""
| task | command |
|---|---|
| a unit | `systemctl status \\| restart \\| reload \\| enable --now <unit>`, `journalctl -u <unit> -f` |
| Alloy | `/etc/alloy/config.alloy`, `alloy fmt`, UI on port 12345 |
| Loki | `curl -G http://<loki>:3100/loki/api/v1/query_range --data-urlencode 'query=…'`, `/loki/api/v1/series` |
| Grafana | `/etc/grafana/provisioning/{datasources,dashboards}/*.yaml`, `curl -u admin:… http://<grafana>:3000/api/…` |
| Prometheus | `/etc/prometheus/prometheus.yml` (`rule_files`), `promtool check rules`, `promtool test rules`, `/api/v1/rules` |
| Alertmanager | `/etc/prometheus/alertmanager.yml`, `amtool check-config`, `amtool config routes test` |
| Collector | `/etc/otelcol/config.yaml`, `otelcol validate --config=…` |
| Jaeger | UI on port 16686, `/api/v3/services` |
| a browser | `firefox http://<machine>:<port>/ &` on the workstation |
""")
        )

    # -----------------------------------------------------------------------
    # the start of the lab
    # -----------------------------------------------------------------------

    def _network(self):
        d = self.data
        for m in MACHINES:
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=[([getattr(d.ips, m)], [])])
            self.file(m, "/etc/hosts", hosts_file(d, with_vhosts=(m in ("pc", "client"))))

    def _given_files(self):
        d = self.data
        obs = "obs"
        # obs: Loki, Jaeger (the image's configuration), Prometheus, the runbooks
        self.file("obs", o.LOKI_CONFIG, o.LOKI_YAML)
        self.file("obs", o.PROMETHEUS_YML, o.prometheus_yml(
            [o.scrape_job("shop", [f"web:{o.SHOP_METRICS_PORT}"]), o.scrape_job("orders", [f"api:{o.ORDERS_PORT}"])],
            comment="Prometheus of obs: the metrics of the shop and of the orders API (Grafana reads them)."))
        self.file("obs", f"{o.RUNBOOK_DIR}/{o.SLO_LABEL}.html", o.runbook_page(
            o.SLO_LABEL, "Runbook: the orders API spends its error budget",
            ["Open the dashboard of the orders API and the logs of api (job=\"orders\", level=\"error\").",
             "Look for a recent deployment or a dependency that fails (database, stock service).",
             "Roll back, or fail over, then watch the burn rate go down."]))
        # web: nginx and the shop
        o.install_app(self, "web")
        self.file("web", o.NGINX_SITE, o.nginx_site())
        self.file("web", o.SHOP_CONFIG, json.dumps(o.shop_config(d.path_errors(), d.slow_share, BUCKETS, STATIC_ERRORS),
                                                     indent=1))
        self.file("web", "/etc/systemd/system/shop.service",
                  o.app_unit("shop", "Online shop (behind nginx)", f"shop {o.SHOP_CONFIG}"))
        self.file("web", o.ALLOY_DEFAULTS, o.alloy_defaults())
        # api: the orders API
        o.install_app(self, "api")
        self.file("api", o.ORDERS_CONFIG, json.dumps(o.orders_config(ORDERS_ERROR_RATIO, ORDERS_DEGRADED_RATIO,
                                                                       BUCKETS), indent=1))
        self.file("api", "/etc/systemd/system/orders.service",
                  o.app_unit("orders", "Orders API", f"orders {o.ORDERS_CONFIG}"))
        self.file("api", o.ALLOY_DEFAULTS, o.alloy_defaults())
        # grafana: the admin's password, read at the first start
        self.cmd("grafana", f"sed -i 's/^;admin_password = admin$/admin_password = {d.grafana_password}/'"
                            f" {o.GRAFANA_INI}")
        # slo and alerting: their Prometheus, without rules
        self.file("slo", o.PROMETHEUS_YML, o.prometheus_yml(
            [o.scrape_job("shop", [f"web:{o.SHOP_METRICS_PORT}"])],
            comment="Prometheus of slo: the metrics of the shop."))
        self.file("alerting", o.PROMETHEUS_YML, o.prometheus_yml(
            [o.scrape_job("orders", [f"api:{o.ORDERS_PORT}"])], alertmanager=f"localhost:{o.AM_PORT}",
            comment="Prometheus of alerting: the metrics of the orders API; its alerts go to the local Alertmanager."))
        self.file("alerting", "/etc/default/prometheus-alertmanager",
                  '# a single Alertmanager: no cluster\nARGS="--cluster.listen-address="\n')
        # store: the three services, the collector installed but not configured
        o.install_app(self, "store")
        self.file("store", o.STORE_CONFIG, json.dumps(o.store_config(), indent=1))
        for svc, text in env_files(d, solved=False).items():
            self.file("store", f"{o.STORE_ENV_DIR}/{svc}.env", text)
            self.file("store", f"/etc/systemd/system/store-{svc}.service",
                      o.app_unit(f"store-{svc}", f"Store: the {svc} service", f"store {svc} {o.STORE_CONFIG}",
                                 env_file=f"{o.STORE_ENV_DIR}/{svc}.env"))
        # client: the load generator
        o.install_app(self, "client")
        self.file("client", o.LOAD_CONFIG, json.dumps(o.load_config("web", "api", "store", obs, LOAD_RATES), indent=1))
        # the probe of the grader
        for m in ("obs", "web", "api", "grafana", "slo", "store"):
            o.install_probe(self, m)

    def _start_services(self, step):
        for m in SYSTEMD_MACHINES:
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60, step=step)
        self.cmd("obs", f"install -d -o loki -g nogroup {o.LOKI_DATA}; systemctl daemon-reload;"
                        " systemctl enable --now loki jaeger prometheus nginx >/dev/null 2>&1;"
                        " systemctl restart loki jaeger prometheus nginx", step=step)
        self.cmd("web", "systemctl daemon-reload; systemctl enable --now shop nginx >/dev/null 2>&1;"
                        " systemctl restart shop nginx", step=step)
        self.cmd("api", "mkdir -p /var/lib/orders /var/log/orders; systemctl daemon-reload;"
                        " systemctl enable --now orders >/dev/null 2>&1; systemctl restart orders", step=step)
        self.cmd("grafana", "systemctl enable --now grafana-server >/dev/null 2>&1", step=step)
        self.cmd("slo", f"mkdir -p {o.RULES_DIR}; systemctl enable --now prometheus >/dev/null 2>&1;"
                        " systemctl restart prometheus", step=step)
        self.cmd("alerting", f"mkdir -p {o.RULES_DIR}; systemctl enable --now prometheus prometheus-alertmanager"
                             " >/dev/null 2>&1; systemctl restart prometheus prometheus-alertmanager", step=step)
        self.cmd("store", "systemctl daemon-reload; systemctl enable --now store-frontend store-cart store-payment"
                          " >/dev/null 2>&1; systemctl restart store-frontend store-cart store-payment", step=step)
        install_webhook_sink(self, "pc", port=o.SINK_PORT, step=step)
        self.cmd("client", f"setsid -f python3 {o.APP_PATH} load {o.LOAD_CONFIG} > /var/log/loadgen.log 2>&1",
                 step=step + 1)

    @sre_state(user_allowed=False)
    def initial(self):
        self._network()
        self._given_files()
        self._start_services(step=2)

    # -----------------------------------------------------------------------
    # the solutions, one helper per part
    # -----------------------------------------------------------------------

    def _solve_part1(self):
        self.file("web", o.ALLOY_CONFIG, o.alloy_web("obs"))
        self.cmd("web", "systemctl enable alloy >/dev/null 2>&1; systemctl restart alloy")

    def _solve_part2(self):
        self.file("api", o.ALLOY_CONFIG, o.alloy_api("obs"))
        self.cmd("api", "systemctl enable alloy >/dev/null 2>&1; systemctl restart alloy")

    def _solve_part3(self):
        self.file("grafana", o.GRAFANA_DATASOURCES, o.grafana_datasources("obs"), owner="root:grafana",
                  permissions=0o640)
        self.file("grafana", o.GRAFANA_PROVIDER, o.GRAFANA_PROVIDER_YAML, owner="root:grafana", permissions=0o640)
        self.cmd("grafana", f"install -d -o grafana -g grafana {o.GRAFANA_DASHBOARDS}")
        self.file("grafana", f"{o.GRAFANA_DASHBOARDS}/{o.GRAFANA_UID}.json",
                  o.grafana_dashboard_json(self.data.stat_threshold), owner="grafana:grafana", step=2)
        self.cmd("grafana", "systemctl restart grafana-server", step=2)

    def _solve_part4(self):
        d = self.data
        self.file("slo", o.SLO_RULES_FILE, o.slo_rules(d.slo_target, d.latency_le))
        self.file("slo", o.PROMETHEUS_YML, o.prometheus_yml(
            [o.scrape_job("shop", [f"web:{o.SHOP_METRICS_PORT}"])], rule_files=[o.SLO_RULES_FILE],
            comment="Prometheus of slo: the metrics of the shop."))
        self.cmd("slo", "systemctl reload prometheus || systemctl restart prometheus")

    def _solve_part5(self):
        self.file("alerting", o.BURN_RULES_FILE, o.burn_rules("obs"))
        self.file("alerting", o.PROMETHEUS_YML, o.prometheus_yml(
            [o.scrape_job("orders", [f"api:{o.ORDERS_PORT}"])], rule_files=[o.BURN_RULES_FILE],
            alertmanager=f"localhost:{o.AM_PORT}",
            comment="Prometheus of alerting: the metrics of the orders API; its alerts go to the local Alertmanager."))
        self.cmd("alerting", "systemctl reload prometheus || systemctl restart prometheus")

    def _solve_part6(self):
        d = self.data
        self.file("store", o.OTELCOL_CONFIG, o.otelcol_config("obs", d.environment))
        for svc, text in env_files(d, solved=True).items():
            self.file("store", f"{o.STORE_ENV_DIR}/{svc}.env", text)
        self.cmd("store", "systemctl enable otelcol >/dev/null 2>&1; systemctl restart otelcol;"
                          " systemctl restart store-frontend store-cart store-payment")

    def _solve_bonus_routing(self):
        self.file("alerting", o.ALERTMANAGER_YML, o.alertmanager_yml("pc"))
        self.cmd("alerting", "systemctl restart prometheus-alertmanager")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (Alloy on web)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (Alloy on api)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (Grafana provisioned)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the SLO rules of the shop)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the burn-rate alerts)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the collector and the services)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (Alertmanager routing)"))
    def solve_bonus_routing(self):
        self._solve_bonus_routing()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled."))
    def final(self):
        """Every grade element at its maximum, bonus included (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus_routing()

    @sre_state(user_allowed=True, description=tr("Degrade the orders API: 5 % of its requests fail"))
    def degrade_orders(self):
        self.cmd("api", f"mkdir -p /var/lib/orders; echo degraded > {o.ORDERS_MODE_FILE}")

    @sre_state(user_allowed=True, description=tr("Repair the orders API"))
    def repair_orders(self):
        self.cmd("api", f"rm -f {o.ORDERS_MODE_FILE}")


# ---------------------------------------------------------------------------
# what the grader sends
# ---------------------------------------------------------------------------

LOKI_LOCAL = f"http://127.0.0.1:{o.LOKI_PORT}"
LOKI_OBS = f"http://obs:{o.LOKI_PORT}"


def web_marker_spec() -> dict:
    """Part 1: one marked request per virtual host; 4 lines expected (2 access logs, 2 lines of the shop)."""
    return {"loki": LOKI_OBS, "selector": '{service_name=~".+"}',
            "requests": [{"url": f"http://127.0.0.1{o.PROBE_PREFIX}{{nonce}}-{v.split('.')[0]}", "host": v}
                         for v in o.VHOSTS],
            "series": ['{job="nginx"}', '{job="shop"}'], "expect": 4, "wait": 20}


def api_marker_line(level: str, index: int) -> str:
    record = {"ts": "{ts}", "level": level, "logger": "orders.http" if level != "debug" else "orders.db",
              "msg": f"sre probe {{nonce}} {level} {index}"}
    if level != "debug":
        record.update({"method": "GET", "route": "/stock", "status": 500, "duration_ms": 1})
    return json.dumps(record, separators=(",", ":"))


MARKER_BACK = 300       # the marked lines of part 2 are dated 5 minutes back


def api_marker_spec() -> dict:
    """Part 2: three error lines and a debug line appended to the log of the orders API, dated 5 minutes back."""
    lines = [api_marker_line("error", i) for i in range(1, MARKER_ERRORS + 1)] + [api_marker_line("debug", 0)]
    return {"loki": LOKI_OBS, "selector": '{service_name=~".+"}',
            "append": {"file": o.ORDERS_LOG, "back": MARKER_BACK, "lines": lines},
            "metrics": {"url": f"http://127.0.0.1:{o.ALLOY_PORT}/metrics", "names": [o.ALLOY_METRIC]},
            "series": ['{job="orders"}'], "expect": MARKER_ERRORS, "wait": 20}


def grafana_spec(d) -> dict:
    return {"grafana": f"http://127.0.0.1:{o.GRAFANA_PORT}", "user": GRAFANA_USER, "password": d.grafana_password,
            "uid": o.GRAFANA_UID, "prom": f"http://obs:{o.PROM_PORT}", "loki": LOKI_OBS,
            "variables": {"vhost": ".+"}, "refs": o.panel_references(d.stat_threshold)}


def trace_spec() -> dict:
    return {"url": f"http://127.0.0.1:{o.STORE_PORTS['frontend']}/checkout", "jaeger": f"http://obs:{o.JAEGER_UI_PORT}",
            "service": "frontend", "count": 3, "wait": 25, "header": o.PROBE_HEADER, "attribute": o.PROBE_ATTRIBUTE,
            "others": ["cart", "payment"]}


def routing_probe_spec() -> dict:
    """Bonus: a page and a ticket of one SLO (the ticket must be inhibited), a ticket of another SLO."""
    def alert(severity, slo, text):
        return {"labels": {"alertname": "SreRoutingProbe-{nonce}", "severity": severity, "slo": f"{slo}-{{nonce}}",
                           "source": "sre-evaluation"},
                "annotations": {"summary": f"evaluation test alert {text}"}}
    return {"ttl": 90, "alerts": [alert("page", "one", "A"), alert("ticket", "one", "B"), alert("ticket", "two", "C")]}


def norm(text) -> str:
    return " ".join(str(text or "").split()).lower()


def same_query(a, b) -> bool:
    return "".join(str(a or "").split()) == "".join(str(b or "").split())


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        obs_ip = str(d.ips.obs.ip)
        slow_service, slow_span = d.slow_span()

        # -------------------------------------------------------------------
        # what the evaluation reads (every test registered on every pass)
        # -------------------------------------------------------------------
        web_units = o.get_units(self, "web", ("alloy", "nginx", "shop"))
        web_markers = o.markers(self, "web", web_marker_spec())
        o.alloy_components(self, "web")                 # diagnostics for the instructor (archive)
        api_units = o.get_units(self, "api", ("alloy", "orders"))
        api_markers = o.markers(self, "api", api_marker_spec())
        o.alloy_components(self, "api")
        grafana = o.grafana_state(self, "grafana", grafana_spec(d))
        slo_groups = o.rules(self, "slo")
        slo_refs = o.slo_references(d.slo_target, d.latency_le)
        recorded = o.compare_recorded(self, "slo", [(r, r, slo_refs[r]) for r in o.SLO_RECORDS])
        alert_groups = o.rules(self, "alerting")
        scenarios = o.promtool_scenarios(self, "alerting", o.burn_scenarios())
        route_page = amtool_routes_test(self, "alerting", {"severity": "page", "slo": "x", "alertname": o.ALERT_NAME})
        route_ticket = amtool_routes_test(self, "alerting", {"severity": "ticket", "slo": "x",
                                                             "alertname": o.ALERT_NAME})
        e2e = webhook_probe(self, "pc", routing_probe_spec(), f"http://alerting:{o.AM_PORT}", need=2, wait=20)
        store_units = o.get_units(self, "store", ("otelcol", "store-frontend", "store-cart", "store-payment"))
        collector_valid = o.otelcol_valid(self, "store")
        traces = o.traces(self, "store", trace_spec())

        # -------------------------------------------------------------------
        # the session sheet
        # -------------------------------------------------------------------
        self.question_dummy(
            title=tr("How the lab works"),
            hash="432c41a8f67f4ff6",
            description=tr("""
Read the **Informations** tab first: the course. The machines of your instance:

| machine | address | role |
|---|---|---|
| `obs` | {obs} | Loki (3100), Jaeger (16686, OTLP 4317 / 4318), Prometheus (9090), the runbooks (`http://obs/runbooks/`) |
| `web` | {web} | nginx: `shop.example.test` and `static.example.test`, in front of the shop (metrics: port 9102); **part 1** |
| `api` | {api} | the orders API (port 8080, metrics on `/metrics`, log `/var/log/orders/api.log`); **part 2** |
| `grafana` | {grafana} | Grafana, `http://grafana:3000/`, login `admin`, password `{password}`; **part 3** |
| `slo` | {slo} | a Prometheus scraping the shop (`http://slo:9090/`); **part 4** |
| `alerting` | {alerting} | a Prometheus scraping the orders API, and Alertmanager (9093); **part 5** and the bonus |
| `store` | {store} | the services `frontend` (8080), `cart` (8081), `payment` (8082) and the OpenTelemetry Collector; **part 6** |
| `pc` | {pc} | your workstation: `firefox http://grafana:3000/ &` (shown on your screen), `curl`; the webhook receiver of the bonus (8080) |

Every machine knows the others by name (`/etc/hosts`), and `pc` also knows the two virtual hosts.

Each part is done on its own machine and graded on its own: start with the one you like. A load generator sends
steady traffic to the shop (about ten requests a second to `shop.example.test`, two to `static.example.test`),
to the orders API and to the store, and its own log lines go to Loki with `job="loadgen"`.

Values of your instance: the availability SLO of the shop is **{target}** over 30 days, its latency threshold
**{le} s**; the red threshold of the stat panel is **{threshold}**; the collector sets
`deployment.environment.name` to **{environment}**.

The states *Degrade the orders API* and *Repair the orders API* make 5 % of the requests of the orders API fail,
then stop it: use them to watch your alerts of part 5 go *pending*, then *firing*. They change no grade.

The evaluation (every 3 minutes, and on request) sends marked requests and log lines and waits for them in Loki
and Jaeger, reads Grafana, Prometheus and Alertmanager through their APIs, and runs `promtool test rules` on your
alert file.
""").format(obs=d.ips.obs.ip, web=d.ips.web.ip, api=d.ips.api.ip, grafana=d.ips.grafana.ip, slo=d.ips.slo.ip,
            alerting=d.ips.alerting.ip, store=d.ips.store.ip, pc=d.ips.pc.ip, password=d.grafana_password,
            target=f"{d.slo_target:.1%}", le=d.latency_le, threshold=d.stat_threshold, environment=d.environment)
            + instructor(tr("""
**For the instructor.** `solve_part1` … `solve_part6`, `solve_bonus_routing` and `final` apply the solutions and
fill the forms. Drawn for this instance: the 5xx ratio of `shop.example.test` (about {err:.3%}, so that about
{left:.0%} of the error budget is left), the slow setting `{setting}` (span `{span}` of `{service}`), the service
with the wrong propagator `{faulty}` (`OTEL_PROPAGATORS=b3`). The grader: marked requests and lines awaited in
Loki (parts 1 and 2), the typed LogQL and the panel queries compared with their references at one instant, the
recording rules compared at the instant of their last evaluation (part 4), seven `promtool` scenarios (part 5),
traces marked with a nonce read from Jaeger (part 6), an end-to-end webhook probe on `pc` (bonus).
""").format(err=d.error_ratio(), left=d.budget_left, setting=d.slow_setting, span=slow_span, service=slow_service,
            faulty=d.faulty_propagation)),
        )

        # ===================================================================
        # Part 1: logs of web to Loki
        # ===================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — The logs of web in Loki"))
        refs = o.logql_references()
        q1_answers = {"q_5xx_rate": refs["q_5xx_rate"][1], "q_5xx_paths": refs["q_5xx_paths"][1]}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Ship the logs of web to Loki with Alloy"),
            hash="d7c9475de92d252f",
            description=tr("""
Sections @@ref:loki@@, @@ref:logql@@ and @@ref:alloy@@. On `web`, nginx writes one access log per virtual host,
`/var/log/nginx/shop.example.test.access.log` and `/var/log/nginx/static.example.test.access.log`, and the shop
writes `/var/log/shop/app.log` (logfmt). Write `/etc/alloy/config.alloy` so that Alloy sends them to Loki on
`obs` (`http://obs:3100/loki/api/v1/push`):

1. the lines of the access logs with the labels `job="nginx"`, `vhost` = the name of the virtual host
   (`shop.example.test` or `static.example.test`) and `host="web"`;
2. the lines of the shop's log with `job="shop"` and `host="web"`;
3. no other label (but those Alloy and Loki add by themselves: `filename`, `service_name`): nothing taken from
   the lines, whose values change all the time.

Start Alloy, and have it start at boot. Check in its UI (`http://web:12345/` from `pc`) that every component is
healthy, then in Grafana (*Explore*, data source Loki: add it if part 3 is not done) or with `curl` that the
lines arrive.

The access logs have the format of nginx's *combined* followed by the duration of the request:

        192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /cart HTTP/1.1" 200 61 "-" "curl/8.6.0" 0.012

Then write the two LogQL queries below. Each is evaluated on Loki and compared with the solution's, at one
instant: same series, same values.
""")
            + instructor(tr("""
**Solution.** `/etc/alloy/config.alloy` on `web`, then `systemctl enable alloy; systemctl restart alloy`:

```
{conf}```

Queries (a `pattern` parser, the status compared as a number):

```
{q1}
{q2}
```

`vhost` could also come from the file name (`stage.regex` on `filename`) or a `stage.static_labels` per
source; `host` from `external_labels` or the targets. A label `status` or `path` would fail point 3.
""").format(conf=o.alloy_web("obs"), q1=q1_answers["q_5xx_rate"], q2=q1_answers["q_5xx_paths"]))
            + tr("""
**Questions.**

- the rate of the answers with a 5xx status, per second over **5 minutes**, with one series per virtual host
  (label `vhost`):

  @@{q_5xx_rate:.+}@@
- on `shop.example.test`, the number of answers with a 5xx status over the last **10 minutes**, with one
  series per path (label `path`):

  @@{q_5xx_paths:.+}@@
"""),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        typed1 = {k: str(q1.get(k) or "").strip() for k in q1_answers}
        logql1 = o.compare_logql(self, "obs", LOKI_LOCAL, [
            ("q_5xx_rate", "metric", typed1["q_5xx_rate"], refs["q_5xx_rate"][1]),
            ("q_5xx_paths", "metric", typed1["q_5xx_paths"], refs["q_5xx_paths"][1])])
        alloy_web_active, alloy_web_enabled = o.unit_ok(web_units, "alloy")
        nonce1 = web_markers.nonce
        shop_lines = web_markers.matching(nonce1, job="nginx", vhost=o.VHOSTS[0], host="web")
        static_lines = web_markers.matching(nonce1, job="nginx", vhost=o.VHOSTS[1], host="web")
        app_lines = web_markers.matching(nonce1, job="shop", host="web")
        web_labels = [*(web_markers.stream_label_sets('{job="nginx"}') or []),
                      *(web_markers.stream_label_sets('{job="shop"}') or [])]
        web_bad = o.bad_labels(web_labels if web_markers.ran else None, o.ALLOWED_LABELS_WEB)
        self.add_grade_element(title=no_tr("alloy_web_running"), max_grade=1, grade_part=part1,
                               grade=int(alloy_web_active), description=tr("Alloy runs on web"))
        self.add_grade_element(title=no_tr("alloy_web_enabled"), max_grade=1, grade_part=part1,
                               grade=int(alloy_web_enabled), description=tr("Alloy starts at boot on web"))
        self.add_grade_element(title=no_tr("nginx_shop_lines"), max_grade=2, grade_part=part1,
                               grade=2 * int(bool(shop_lines)),
                               description=tr("access log of shop.example.test in Loki, with its labels"))
        self.add_grade_element(title=no_tr("nginx_static_lines"), max_grade=2, grade_part=part1,
                               grade=2 * int(bool(static_lines)),
                               description=tr("access log of static.example.test in Loki, with its labels"))
        self.add_grade_element(title=no_tr("shop_log_lines"), max_grade=2, grade_part=part1,
                               grade=2 * int(len(app_lines) >= 2),
                               description=tr("log of the shop in Loki, with its labels"))
        self.add_grade_element(title=no_tr("web_labels"), max_grade=2, grade_part=part1,
                               grade=2 * int(bool(shop_lines and static_lines and app_lines) and web_bad == []),
                               description=tr("no label taken from the lines"))
        for key, points, text in (("q_5xx_rate", 3, tr("LogQL: 5xx rate per virtual host")),
                                  ("q_5xx_paths", 3, tr("LogQL: 5xx count per path"))):
            self.add_grade_element(title=no_tr(f"logql_{key[2:]}"), max_grade=points, grade_part=part1,
                                   grade=points * int(o.matches(*logql1.pair(key))), description=text)

        # ===================================================================
        # Part 2: structured logs of the orders API
        # ===================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Structured logs"))
        q2_answers = {"q_p95": refs["q_p95"][1]}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Parse the JSON logs of the orders API"),
            hash="4629e9345beae682",
            description=tr("""
Section @@ref:alloy@@. On `api`, the orders API writes one JSON object per line in `/var/log/orders/api.log`:

        {"ts":"2026-01-01T10:00:00.120Z","level":"info","logger":"orders.http","msg":"request served","method":"POST","route":"/orders","status":201,"duration_ms":84.2,"customer":"c-1042","order_id":10931}

with a line `"level":"debug"` of the database layer before each request. Write `/etc/alloy/config.alloy` on `api`
so that its lines reach Loki on `obs`:

1. with the labels `job="orders"`, `host="api"` and `level` (the value of the field `level` of the line), and
   no other one of the line: `customer`, `order_id`, `route`, `status` stay in the line;
2. without the `debug` lines (dropped by Alloy, never sent);
3. at the time written in their field `ts`, not at the time Alloy reads them (try it: a line appended by hand
   with an older `ts` must appear in Loki at that time);
4. counting the `error` lines in a counter of Alloy named `orders_error_lines_total` (Alloy exposes it at
   `http://api:12345/metrics` as `loki_process_custom_orders_error_lines_total`), which grows by one for each
   error line and for nothing else.

Start Alloy and have it start at boot. Then write the LogQL query below; it is compared with the solution's at
one instant.
""")
            + instructor(tr("""
**Solution.** `/etc/alloy/config.alloy` on `api`, then `systemctl enable alloy; systemctl restart alloy`:

```
{conf}```

The drop comes before the counter, so that the counter never sees a debug line. Query:
`{q}` (the filters on `__error__` keep the lines the parser could not read, or without the field, out of the
`unwrap`).
""").format(conf=o.alloy_api("obs"), q=q2_answers["q_p95"]))
            + tr("""
**Question.**

- the 95th percentile of `duration_ms` over **5 minutes**, read from the lines of `job="orders"`, with one series
  per route (label `route`):

  @@{q_p95:.+}@@
"""),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        logql2 = o.compare_logql(self, "obs", LOKI_LOCAL, [
            ("q_p95", "metric", str(q2.get("q_p95") or "").strip(), refs["q_p95"][1])])
        alloy_api_active, alloy_api_enabled = o.unit_ok(api_units, "alloy")
        nonce2 = api_markers.nonce
        error_lines = [ln for ln in api_markers.matching(nonce2, job="orders", host="api") if "debug" not in ln.line]
        debug_lines = api_markers.matching(f"{nonce2} debug")
        api_labels = api_markers.stream_label_sets('{job="orders"}') if api_markers.ran else None
        api_bad = o.bad_labels(api_labels, o.ALLOWED_LABELS_ORDERS)
        found2 = len(error_lines) >= MARKER_ERRORS
        dated = found2 and all(abs(ln.ts - (api_markers.t0 - MARKER_BACK)) < 3 for ln in error_lines)
        levels = found2 and all(ln.labels.get("level") == "error" for ln in error_lines)
        delta = api_markers.metric_delta(o.ALLOY_METRIC)
        counter_ok = delta is not None and MARKER_ERRORS <= delta <= MARKER_ERRORS + 2
        self.add_grade_element(title=no_tr("alloy_api_running"), max_grade=1, grade_part=part2,
                               grade=int(alloy_api_active and alloy_api_enabled),
                               description=tr("Alloy runs on api and starts at boot"))
        self.add_grade_element(title=no_tr("orders_lines"), max_grade=2, grade_part=part2, grade=2 * int(found2),
                               description=tr("lines of the orders API in Loki (job, host)"))
        self.add_grade_element(title=no_tr("orders_level_label"), max_grade=2, grade_part=part2,
                               grade=2 * int(levels), description=tr("label level taken from the line"))
        self.add_grade_element(title=no_tr("orders_timestamp"), max_grade=2, grade_part=part2,
                               grade=2 * int(dated), description=tr("time of the line kept (field ts)"))
        self.add_grade_element(title=no_tr("orders_debug_dropped"), max_grade=2, grade_part=part2,
                               grade=2 * int(found2 and not debug_lines), description=tr("debug lines dropped"))
        self.add_grade_element(title=no_tr("orders_labels"), max_grade=2, grade_part=part2,
                               grade=2 * int(found2 and api_bad == []),
                               description=tr("no label of the line but level"))
        self.add_grade_element(title=no_tr("orders_error_counter"), max_grade=2, grade_part=part2,
                               grade=2 * int(counter_ok), description=tr("counter of the error lines"))
        self.add_grade_element(title=no_tr("logql_p95"), max_grade=3, grade_part=part2,
                               grade=3 * int(o.matches(*logql2.pair("q_p95"))),
                               description=tr("LogQL: p95 of duration_ms per route"))

        # ===================================================================
        # Part 3: Grafana as code
        # ===================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Grafana as code"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Provision Grafana"),
            hash="4fe0e495c14724af",
            description=tr("""
Section @@ref:grafana@@. On `grafana`, everything goes through files of `/etc/grafana/provisioning` (a data source
or a dashboard made in the interface does not count):

1. two data sources: `Prometheus` (uid `prom`, type `prometheus`, URL `http://obs:9090`, the default one) and
   `Loki` (uid `loki`, type `loki`, URL `http://obs:3100`);
2. a dashboard provider that loads the JSON files of `/var/lib/grafana/dashboards` into the folder `Shop`;
3. in that directory, the dashboard `Shop overview` (uid `shop-overview`) with:
   - a variable `vhost`: a query on the data source `prom`, `label_values(shop_http_requests_total, vhost)`,
     with *Include All* and *Multi-value*;
   - a panel `Requests per second` (type `timeseries`, unit `reqps`): the requests per second of the shop over
     **1 minute**, one series per virtual host, for the virtual hosts chosen;
   - a panel `Error ratio` (type `stat`, unit `percentunit`): the ratio of the 5xx answers among all answers over
     **5 minutes**, for the virtual hosts chosen, as one number; a red threshold at **{threshold}** (green below);
   - a panel `Latency p95` (type `timeseries`, unit `s`): the 95th percentile of
     `shop_http_request_duration_seconds` over **5 minutes**, for the virtual hosts chosen, as one series;
   - a panel `Load generator errors` (type `logs`, data source `loki`): the lines of `job="loadgen"` that contain
     `error`.

Use the metrics `shop_http_requests_total` (labels `vhost`, `path`, `code`) and
`shop_http_request_duration_seconds` (histogram, label `vhost`), filtered with `vhost=~"$vhost"`; write the windows
as given (not `$__rate_interval`). Restart `grafana-server`, then open the dashboard from `pc`. The evaluation
reads the data sources and the dashboard through the API, and evaluates each query (with every virtual host)
against the solution's.
""").format(threshold=d.stat_threshold)
            + instructor(tr("""
**Solution.** `/etc/grafana/provisioning/datasources/obs.yaml`:

```
{ds}```

`/etc/grafana/provisioning/dashboards/shop.yaml`:

```
{provider}```

`install -d -o grafana -g grafana /var/lib/grafana/dashboards`, then
`/var/lib/grafana/dashboards/shop-overview.json`:

```
{dashboard}```

and `systemctl restart grafana-server`. The queries of the panels:

{queries}
""").format(ds=o.grafana_datasources("obs"), provider=o.GRAFANA_PROVIDER_YAML,
            dashboard=o.grafana_dashboard_json(d.stat_threshold),
            queries="\n".join(f"- {t}: `{q}`" for t, q in o.panel_queries(d.stat_threshold).items()))),
        )
        obs_names = {"obs", obs_ip}

        def datasource_ok(uid, kind, port):
            ds = grafana.datasource(uid) or {}
            url = str(ds.get("url") or "").rstrip("/")
            return (ds.get("type") == kind and o.url_host(url) in obs_names and url.endswith(f":{port}")
                    and ds.get("readOnly") is True and str(ds.get("health") or "").upper() == "OK")

        def panel_ok(title, kind, uid):
            panel = grafana.panel(title)
            if not panel or panel.get("type") != kind:
                return False
            targets = panel.get("targets") or []
            return bool(targets) and all((t.get("datasource") or panel.get("datasource")) == uid for t in targets)

        def compared(title):
            return o.matches(*grafana.comparison.pair(title))

        variable = grafana.variable("vhost") or {}
        query = variable.get("query")
        query = query.get("query") if isinstance(query, dict) else query
        variable_ok = (variable.get("type") == "query" and variable.get("datasource") in ("prom", None)
                       and same_query(query, "label_values(shop_http_requests_total, vhost)")
                       and bool(variable.get("includeAll")) and bool(variable.get("multi")))
        errors_panel = grafana.panel(o.PANEL_ERRORS) or {}
        red_steps = [s for s in errors_panel.get("thresholds") or ()
                     if str(s.get("color", "")).lower() in ("red", "#f2495c", "dark-red", "semi-dark-red")]
        threshold_ok = (errors_panel.get("unit") == "percentunit"
                        and any(isinstance(s.get("value"), (int, float))
                                and abs(float(s["value"]) - d.stat_threshold) < 1e-9 for s in red_steps))
        self.add_grade_element(title=no_tr("ds_prometheus"), max_grade=2, grade_part=part3,
                               grade=2 * int(datasource_ok("prom", "prometheus", o.PROM_PORT)),
                               description=tr("data source prom provisioned and healthy"))
        self.add_grade_element(title=no_tr("ds_loki"), max_grade=2, grade_part=part3,
                               grade=2 * int(datasource_ok("loki", "loki", o.LOKI_PORT)),
                               description=tr("data source loki provisioned and healthy"))
        self.add_grade_element(title=no_tr("dashboard_provisioned"), max_grade=2, grade_part=part3,
                               grade=2 * int(grafana.dashboard_status == 200 and grafana.meta.get("provisioned") is True
                                             and grafana.meta.get("folderTitle") == o.GRAFANA_FOLDER),
                               description=tr("dashboard shop-overview provisioned in the folder Shop"))
        self.add_grade_element(title=no_tr("variable_vhost"), max_grade=1, grade_part=part3,
                               grade=int(variable_ok), description=tr("variable vhost"))
        self.add_grade_element(title=no_tr("panel_rate"), max_grade=2, grade_part=part3,
                               grade=2 * int(panel_ok(o.PANEL_RATE, "timeseries", "prom") and compared(o.PANEL_RATE)),
                               description=tr("panel Requests per second"))
        self.add_grade_element(title=no_tr("panel_errors"), max_grade=2, grade_part=part3,
                               grade=2 * int(panel_ok(o.PANEL_ERRORS, "stat", "prom") and compared(o.PANEL_ERRORS)),
                               description=tr("panel Error ratio"))
        self.add_grade_element(title=no_tr("panel_errors_threshold"), max_grade=1, grade_part=part3,
                               grade=int(panel_ok(o.PANEL_ERRORS, "stat", "prom") and threshold_ok),
                               description=tr("unit and red threshold of Error ratio"))
        self.add_grade_element(title=no_tr("panel_p95"), max_grade=2, grade_part=part3,
                               grade=2 * int(panel_ok(o.PANEL_P95, "timeseries", "prom")
                                             and (grafana.panel(o.PANEL_P95) or {}).get("unit") == "s"
                                             and compared(o.PANEL_P95)),
                               description=tr("panel Latency p95"))
        self.add_grade_element(title=no_tr("panel_logs"), max_grade=2, grade_part=part3,
                               grade=2 * int(panel_ok(o.PANEL_LOGS, "logs", "loki") and compared(o.PANEL_LOGS)),
                               description=tr("panel Load generator errors"))

        # ===================================================================
        # Part 4: SLIs and SLO of the shop
        # ===================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — SLIs and SLOs"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The SLO of the shop as recording rules"),
            hash="54325104bd80015c",
            description=tr("""
Section @@ref:slo@@. The shop (`shop.example.test`) has an availability SLO of **{target}** over 30 days (a request
is good when its status is not 5xx) and a latency SLI: the share of its requests served within **{le} s**. On
`slo`, write `/etc/prometheus/rules/shop-slo.yml`, list it under `rule_files` of `/etc/prometheus/prometheus.yml`
and reload Prometheus. Its recording rules, on the series of `vhost="shop.example.test"` only:

| series | value |
|---|---|
| `shop:sli_availability:ratio_rate5m` | the availability SLI over 5 minutes (good requests / all requests) |
| `shop:sli_availability:ratio_rate1h` | the same over 1 hour |
| `shop:sli_latency:ratio_rate5m` | the latency SLI over 5 minutes (requests within {le} s / all requests) |
| `shop:slo_availability:target` | the target, a constant: {target_value} |
| `shop:error_budget_remaining:ratio` | the share of the error budget left over the 30 days of the SLO (1 when no request failed, 0 when the budget is spent) |

Metrics: `shop_http_requests_total` (labels `vhost`, `path`, `code`) and the histogram
`shop_http_request_duration_seconds` (label `vhost`; one of its bounds `le` is your threshold). Check them with
`promtool check rules`, then on the page *Status → Rules* of `http://slo:9090/`. Each series is compared with the
solution's expression at the instant of its last evaluation.
""").format(target=f"{d.slo_target:.1%}", target_value=d.slo_target, le=d.latency_le)
            + instructor(tr("""
**Solution.** `/etc/prometheus/rules/shop-slo.yml` on `slo`:

```
{rules}```

and in `/etc/prometheus/prometheus.yml`:

        rule_files:
          - /etc/prometheus/rules/shop-slo.yml

then `systemctl reload prometheus`. With about {err:.3%} of 5xx answers, about {left:.0%} of the budget is left
(it moves with the real errors).
""").format(rules=o.slo_rules(d.slo_target, d.latency_le), err=d.error_ratio(), left=d.budget_left)),
        )
        records = {r: find_rule(slo_groups, r) for r in o.SLO_RECORDS}
        loaded = all(rule is not None and str(getattr(rule, "health", "")) == "ok" for rule in records.values())
        budget_rule = records[o.REC_BUDGET]
        budget_window = budget_rule is not None and "[30d]" in "".join(str(getattr(budget_rule, "query", "")).split())
        for name, key, points, text, extra in (
                (o.REC_AVAIL_5M, "rec_availability_5m", 3, tr("availability SLI over 5 minutes"), True),
                (o.REC_AVAIL_1H, "rec_availability_1h", 3, tr("availability SLI over 1 hour"), True),
                (o.REC_LATENCY_5M, "rec_latency_5m", 4, tr("latency SLI over 5 minutes"), True),
                (o.REC_TARGET, "rec_target", 2, tr("target of the SLO"), True),
                (o.REC_BUDGET, "rec_budget_remaining", 4, tr("error budget left over 30 days"), budget_window)):
            right = extra and o.matches(*recorded.pair(name), rel_tol=1e-4)
            self.add_grade_element(title=no_tr(key), max_grade=points, grade_part=part4,
                                   grade=points * int(right), description=text)
        self.add_grade_element(title=no_tr("slo_rules_loaded"), max_grade=2, grade_part=part4, grade=2 * int(loaded),
                               description=tr("the five recording rules loaded and healthy"))

        # ===================================================================
        # Part 5: burn-rate alerts of the orders API
        # ===================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Alerting on the error budget"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Multi-window, multi-burn-rate alerts"),
            hash="9d10786b3b66a687",
            description=tr("""
Section @@ref:burn@@. The orders API has an availability SLO of **99.9 %** over 30 days. On `alerting`, write
`/etc/prometheus/rules/orders-slo.yml`, list it under `rule_files` and reload Prometheus:

1. recording rules `orders:error_ratio:rate<window>` (`rate5m`, `rate30m`, `rate1h`, `rate2h`, `rate6h`, `rate1d`,
   `rate3d`): the ratio of the 5xx answers among all answers of `orders_http_requests_total` (label `code`) over
   that window; the file must work on its own (no rule of another file);
2. two alerting rules named `OrdersErrorBudgetBurn`, with the labels `slo: orders-availability` and
   `severity: page` for the first, `severity: ticket` for the second, following the table of section
   @@ref:burn@@ (page: 1 h and 5 min above 14.4 times the budget, or 6 h and 30 min above 6 times; ticket: 1 day
   and 2 h above 3 times, or 3 days and 6 h above once); `for` at most 5 minutes for the page;
3. an annotation `runbook_url: http://obs/runbooks/orders-availability.html` on both, and a `summary`.

Check the file with `promtool check rules`. The states *Degrade* / *Repair the orders API* let you watch the page
go pending then firing on `http://alerting:9090/alerts` (allow 20 to 30 minutes). The evaluation runs
`promtool test rules` with seven scenarios of synthetic traffic (a healthy month, a 30-minute outage, a medium
burn, a slow burn, a one-minute spike…) on your file, and reads the rules loaded.
""")
            + instructor(tr("""
**Solution.** `/etc/prometheus/rules/orders-slo.yml` on `alerting`:

```
{rules}```

and `rule_files: [/etc/prometheus/rules/orders-slo.yml]` in `/etc/prometheus/prometheus.yml`, then
`systemctl reload prometheus`. What the scenarios prove: *quiet* (0.05 % of errors for 3 days: nothing),
*outage* (5 % for 30 min after 7 h of health: the page fires before the end), *outage_early* (not 8 min after
its start: the long window), *outage_over* (no more 15 min after its end: the short window), *medium* (1 % for
6 h: only the 6 h / 30 min pair pages), *slow* (0.4 % for a day and a half: a ticket, never a page), *spike*
(1 minute at 30 %: no page).
""").format(rules=o.burn_rules("obs"))),
        )
        alert_rules = [r for g in alert_groups or () for r in getattr(g, "rules", ())
                       if getattr(r, "name", "") == o.ALERT_NAME and getattr(r, "type", "") == "alerting"]
        severities = {str((getattr(r, "labels", None) or {}).get("severity")) for r in alert_rules}
        annotated = bool(alert_rules) and all(
            (getattr(r, "annotations", None) or {}).get("runbook_url") == o.runbook_url("obs")
            and (getattr(r, "labels", None) or {}).get("slo") == o.SLO_LABEL for r in alert_rules)
        outage = scenarios.get("outage") is True

        def scenario(tag):
            return outage and scenarios.get(tag) is True

        page_for_ok = all(r.duration <= o.MAX_FOR_PAGE_MINUTES * 60 for r in alert_rules
                          if r.labels.get("severity") == "page")
        self.add_grade_element(title=no_tr("burn_rules_loaded"), max_grade=2, grade_part=part5,
                               grade=2 * int({"page", "ticket"} <= severities and page_for_ok and all(
                                   str(getattr(r, "health", "")) == "ok" for r in alert_rules)),
                               description=tr("the page and the ticket loaded in Prometheus"))
        self.add_grade_element(title=no_tr("burn_runbook"), max_grade=2, grade_part=part5, grade=2 * int(annotated),
                               description=tr("runbook link and label slo"))
        self.add_grade_element(title=no_tr("burn_outage"), max_grade=3, grade_part=part5, grade=3 * int(outage),
                               description=tr("an outage pages"))
        for tag, points, text in (("outage_early", 2, tr("the page waits for the long window")),
                                  ("outage_over", 2, tr("the page ends soon after the outage")),
                                  ("medium", 2, tr("a medium burn pages (6 h / 30 min)")),
                                  ("slow", 2, tr("a slow burn opens a ticket, not a page")),
                                  ("quiet", 2, tr("a healthy service raises nothing")),
                                  ("spike", 1, tr("a one-minute spike does not page"))):
            self.add_grade_element(title=no_tr(f"burn_{tag}"), max_grade=points, grade_part=part5,
                                   grade=points * int(scenario(tag)), description=text)

        # ===================================================================
        # Part 6: traces of the store
        # ===================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Tracing the store"))
        q6_answers = {"slow_service": slow_service, "slow_span": slow_span}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Trace the store and find the slow span"),
            hash="b8ef7dcb5c3f00f9",
            description=tr("""
Sections @@ref:tracing@@ and @@ref:collector@@. On `store`, a checkout (`GET http://store:8080/checkout`) goes
through three services: `frontend` calls `cart`, which calls `payment`. Each one is a unit `store-<service>`
reading its settings in `/etc/store/<service>.env` (the variables `OTEL_*` of the SDK, then settings of the
service). For now they export nothing, and a checkout takes more than half a second.

1. Write `/etc/otelcol/config.yaml`: a receiver `otlp` listening on the loopback only (`127.0.0.1:4317` and
   `127.0.0.1:4318`), the processors `memory_limiter` and `transform`, the latter setting the resource attribute
   `deployment.environment.name` to `{environment}`, an exporter `otlp_grpc` to Jaeger on `obs:4317` (without
   TLS) batching its data, and the pipeline `traces`. Check it with `otelcol validate`, start the collector and
   have it start at boot.
2. Make the three services export their spans to the collector, over HTTP with the JSON encoding (the only one
   they speak), and restart them.
3. In Jaeger (`http://obs:16686/` from `pc`), a checkout must be **one** trace through the three services: one of
   them does not propagate the context like the others. Fix it.
4. Read the timeline of a checkout: one span takes most of the time. Give its service and its name below, then
   find the setting of that service that makes it slow (each setting is described in the file, with its two
   values) and give it its other value, so that a checkout takes well under 300 ms.
""").format(environment=d.environment)
            + instructor(tr("""
**Solution.** `/etc/otelcol/config.yaml`:

```
{conf}```

then `systemctl enable otelcol; systemctl restart otelcol`. In each `/etc/store/<service>.env`:
`OTEL_TRACES_EXPORTER=otlp` and `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318`
(`OTEL_EXPORTER_OTLP_PROTOCOL=http/json` stays); in `/etc/store/{faulty}.env`, `OTEL_PROPAGATORS=tracecontext`
instead of `b3`. The slow span is `{span}` of `{service}`: in `/etc/store/{service}.env`,
`{setting}={fast}` instead of `{slow}`. Then
`systemctl restart store-frontend store-cart store-payment`.
""").format(conf=o.otelcol_config("obs", d.environment), faulty=d.faulty_propagation, span=slow_span,
            service=slow_service, setting=d.slow_setting, fast=o.SLOW_SETTINGS[d.slow_setting][3],
            slow=o.SLOW_SETTINGS[d.slow_setting][2]))
            + tr("""
**Questions.**

- the service of the slow span: @@{slow_service:[a-z]*}@@
- the name of the slow span (as Jaeger shows it): @@{slow_span:.*}@@
"""),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        otel_active, otel_enabled = o.unit_ok(store_units, "otelcol")
        found6 = bool(traces.traces)
        exported = traces.other_count("cart") > 0 and traces.other_count("payment") > 0
        resources = [traces.resources.get(s) or {} for s in o.STORE_SERVICES if s in traces.resources]
        environment_ok = bool(resources) and len(resources) == len(o.STORE_SERVICES) and all(
            str(r.get(o.ENV_ATTRIBUTE)) == d.environment for r in resources)
        slowest = traces.slowest(slow_service, slow_span)
        fixed = (found6 and slowest is not None and slowest < o.SLOW_SPAN_MS
                 and all(float(s.get("ms") or 0) < o.FAST_ROOT_MS for s in traces.roots()))
        answered = (norm(q6.get("slow_service")) == norm(slow_service) and norm(q6.get("slow_span")) == norm(slow_span))
        self.add_grade_element(title=no_tr("collector_running"), max_grade=2, grade_part=part6,
                               grade=int(otel_active and otel_enabled) + int(otel_active and collector_valid),
                               description=tr("collector valid, running and enabled"))
        self.add_grade_element(title=no_tr("traces_frontend"), max_grade=2, grade_part=part6, grade=2 * int(found6),
                               description=tr("traces of the frontend in Jaeger"))
        self.add_grade_element(title=no_tr("traces_cart_payment"), max_grade=2, grade_part=part6,
                               grade=2 * int(found6 and exported), description=tr("spans of cart and payment in Jaeger"))
        self.add_grade_element(title=no_tr("resource_environment"), max_grade=2, grade_part=part6,
                               grade=2 * int(environment_ok), description=tr("deployment.environment.name set by the collector"))
        self.add_grade_element(title=no_tr("propagation"), max_grade=3, grade_part=part6,
                               grade=3 * int(traces.complete() >= 1),
                               description=tr("one trace through the three services"))
        self.add_grade_element(title=no_tr("slow_span_named"), max_grade=2, grade_part=part6, grade=2 * int(answered),
                               description=tr("the slow span found"))
        self.add_grade_element(title=no_tr("slow_span_fixed"), max_grade=3, grade_part=part6, grade=3 * int(fixed),
                               description=tr("the slow setting fixed"))

        # ===================================================================
        # Bonus: Alertmanager routing
        # ===================================================================
        bonus = self.add_grade_part(no_tr("bonus_routing"), tr("Bonus — Routing the SLO alerts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: route and inhibit the SLO alerts"),
            hash="28c0e75b2cc36f9d",
            description=tr("""
Section @@ref:alertmanager@@. On `alerting`, write `/etc/prometheus/alertmanager.yml`:

1. alerts with `severity="page"` go to a receiver `oncall`, those with `severity="ticket"` to a receiver `team`:
   webhooks `http://pc:8080/hook/oncall` and `http://pc:8080/hook/team` (the receiver on `pc` lists what it got
   at `http://pc:8080/`);
2. alerts are grouped by `alertname` and `slo`, with a `group_wait` of 10 seconds;
3. while a page fires, the tickets of the **same** `slo` are not sent.

Check it with `amtool check-config`, then restart Alertmanager. The evaluation asks `amtool` where a page and a
ticket go, then posts a page and a ticket of one SLO and a ticket of another one, and reads what the receiver
got.
""")
            + instructor(tr("""
**Solution.** `/etc/prometheus/alertmanager.yml`:

```
{conf}```

then `systemctl restart prometheus-alertmanager`.
""").format(conf=o.alertmanager_yml("pc"))),
        )
        nonce_b = e2e.nonce
        page_one = [r for r in e2e.on("/hook/oncall") if firing_in(r, severity="page", slo=f"one-{nonce_b}")]
        ticket_two = [r for r in e2e.on("/hook/team") if firing_in(r, severity="ticket", slo=f"two-{nonce_b}")]
        ticket_one = [r for r in e2e.records if firing_in(r, severity="ticket", slo=f"one-{nonce_b}")]
        inhibited = e2e.alert(severity="ticket", slo=f"one-{nonce_b}")
        self.add_grade_element(title=no_tr("routes"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(route_page == ["oncall"] and route_ticket == ["team"]),
                               description=tr("page to oncall, ticket to team"))
        delivered = bool(page_one and ticket_two)
        self.add_grade_element(title=no_tr("delivered"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(delivered), description=tr("notifications received on pc"))
        self.add_grade_element(title=no_tr("inhibition"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(delivered and not ticket_one and inhibited is not None
                                             and bool(inhibited.inhibited_by)),
                               description=tr("a page inhibits the tickets of its SLO"))


_TRANSLATIONS = {}
