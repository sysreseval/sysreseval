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

Written in English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``.
"""
import json
import random
from dataclasses import dataclass

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry
from prometheus import amtool_routes_test, find_rule, firing_in, install_webhook_sink, webhook_probe
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from utils import random_password
import observability as o

default_language = "en"
tr = make_tr(default_language)

title = tr("Observability: logs, dashboards and SLOs", fr="Observabilité : journaux, tableaux de bord et SLO")
lab_version = "1.0"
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


class _FrenchNumber(float):
    """A number written in French prose: a decimal comma and a space before %, with the format spec of the
    text (``{err:.3%}`` gives 0,350 %)."""
    def __format__(self, spec: str) -> str:
        text = super().__format__(spec).replace(".", ",")
        return text[:-1] + " %" if spec.endswith("%") else text


def _in_prose(value: float) -> dict:
    """*value* for _by_language(): written by the format spec of the text, with a decimal comma in French."""
    return {"en": value, "fr": _FrenchNumber(value)}


def _percent(value: float, spec: str) -> dict:
    """*value* written as a percentage in prose, per language: 99.5% in English, 99,5 % in French."""
    return {lang: format(number, spec) for lang, number in _in_prose(value).items()}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the numbers
    written in prose, the lines of a list built here: a new language of the lab needs its entry)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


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
  `stage.metrics { metric.counter { name = "…" source = "…" value = "…" action = "inc" } }` counts lines into
  a counter that Alloy exposes at `/metrics`, prefixed `loki_process_custom_`; `stage.structured_metadata` attaches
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

The first route whose `matchers` fit the alert chooses the receiver (that of the root route when none does);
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

    @sre_state(user_allowed=False, description=tr("Part 1: solution (Alloy on web)",
                                                  fr="Partie 1 : solution (Alloy sur web)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (Alloy on api)",
                                                  fr="Partie 2 : solution (Alloy sur api)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (Grafana provisioned)",
                                                  fr="Partie 3 : solution (Grafana provisionné)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the SLO rules of the shop)",
                                                  fr="Partie 4 : solution (les règles SLO de la boutique)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the burn-rate alerts)",
                                                  fr="Partie 5 : solution (les alertes sur le taux de consommation)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the collector and the services)",
                                                  fr="Partie 6 : solution (le collecteur et les services)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (Alertmanager routing)",
                                                  fr="Bonus : solution (le routage d'Alertmanager)"))
    def solve_bonus_routing(self):
        self._solve_bonus_routing()

    @sre_state(user_allowed=False, description=tr(
        "Reference solution: every part and the bonus, forms filled.",
        fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        """Every grade element at its maximum, bonus included (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus_routing()

    @sre_state(user_allowed=True, description=tr("Degrade the orders API: 5 % of its requests fail",
                                                 fr="Dégrader l'API des commandes : 5 % de ses requêtes échouent"))
    def degrade_orders(self):
        self.cmd("api", f"mkdir -p /var/lib/orders; echo degraded > {o.ORDERS_MODE_FILE}")

    @sre_state(user_allowed=True, description=tr("Repair the orders API", fr="Réparer l'API des commandes"))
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
            description=_by_language(tr("""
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
"""), obs=d.ips.obs.ip, web=d.ips.web.ip, api=d.ips.api.ip, grafana=d.ips.grafana.ip, slo=d.ips.slo.ip,
            alerting=d.ips.alerting.ip, store=d.ips.store.ip, pc=d.ips.pc.ip, password=d.grafana_password,
            target=_percent(d.slo_target, ".1%"), le=d.latency_le, threshold=d.stat_threshold,
            environment=d.environment)
            + instructor(_by_language(tr("""
**For the instructor.** `solve_part1` … `solve_part6`, `solve_bonus_routing` and `final` apply the solutions and
fill the forms. Drawn for this instance: the 5xx ratio of `shop.example.test` (about {err:.3%}, so that about
{left:.0%} of the error budget is left), the slow setting `{setting}` (span `{span}` of `{service}`), the service
with the wrong propagator `{faulty}` (`OTEL_PROPAGATORS=b3`). The grader: marked requests and lines awaited in
Loki (parts 1 and 2), the typed LogQL and the panel queries compared with their references at one instant, the
recording rules compared at the instant of their last evaluation (part 4), seven `promtool` scenarios (part 5),
traces marked with a nonce read from Jaeger (part 6), an end-to-end webhook probe on `pc` (bonus).
"""), err=_in_prose(d.error_ratio()), left=_in_prose(d.budget_left), setting=d.slow_setting, span=slow_span,
            service=slow_service,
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
            + hint(tr("""
**Hint 1.** The components of Alloy, and where the labels of a line come from, are in section
@@ref:alloy@@; the labels Loki adds by itself in section @@ref:loki@@; the parsers, the label filters and
the functions on a window in section @@ref:logql@@.
"""))
            + hint(tr("""
**Hint 2.**

- `alloy fmt` only checks the syntax: `missing ',' in expression list` is a target without its final
  comma. A wrong name of component gets through; `alloy validate /etc/alloy/config.alloy` finds it
  (`component "…" does not exist or is out of scope`).
- `systemctl reload alloy` says nothing when the file is wrong: Alloy keeps the former configuration and
  writes `failed to reload config` in `journalctl -u alloy`.
- Queries: a `path` that reads `/cart HTTP/1.1` or `GET` shows a template of `pattern` that skips the
  wrong fields; with `| json`, these lines only get `__error__="JSONParserErr"`.
- `status = "5.."` compares two texts and finds nothing. `syntax error: unexpected |`: a filter is written
  after the window; the whole pipeline comes before `[…]`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `web`, `/etc/alloy/config.alloy`:

```
{conf}```

then:

```
systemctl enable alloy
systemctl restart alloy
```

For the queries, first look at what the parser takes from one line (on `obs`, or in *Explore*):

```
curl -s -G http://obs:3100/loki/api/v1/query_range --data-urlencode 'limit=1' \\
     --data-urlencode 'query={{job="nginx"}} | pattern `<_> "<method> <path> <_>" <status> <_>`'
```

Then add to this pipeline a filter that keeps the statuses from 500 up, compared as numbers, and close it
with the window of the question. The first query puts all this in the function that counts lines **per
second**, the second in the one that **counts** them, with the virtual host in its stream selector; each
one then sums by the label asked.
""").format(conf=o.alloy_web("obs")), level=3)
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
""")
            + hint(tr("""
**Hint 1.**

- Both queries are built like the last example of section @@ref:logql@@ (the 404 per path); its table of
  functions tells which one gives lines per second and which one gives a number of lines.
- The window and the label to keep are in each question. Try the query in *Explore*: a virtual host or a
  path without any 5xx answer in the window shows no series.
""")),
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
            + hint(tr("""
**Hint 1.** The stages of `loki.process` (JSON, drop, time, labels, counter) are listed in section
@@ref:alloy@@; `unwrap`, the label `__error__` and the quantile function in section @@ref:logql@@.
"""))
            + hint(tr("""
**Hint 2.**

- The stages run in the order of the file, and only see the values that `stage.json` has already
  extracted: the time and the level both have to be there.
- A `format` that does not fit the field `ts` gives no error: the line is stored at the time it was read.
  A forgotten one stops Alloy at its start (`missing required attribute "format"`).
- Without a `value`, the counter counts every line that has a level. It only appears at the first `error`
  line: append one to the log, then `curl -s http://localhost:12345/metrics | grep loki_process_custom`.
- Query: without a parser, `unwrap` finds nothing; without `by (…)`, there is one series per customer and
  per order; a quantile written 95 gives `+Inf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `api`, `/etc/alloy/config.alloy`:

```
{conf}```

then:

```
systemctl enable alloy
systemctl restart alloy
```

The query, from the inside out: the stream selector, the parser of JSON lines, the filter that keeps the
lines without `__error__`, `unwrap` of the duration, the window; all this in the quantile function, whose
first argument is the quantile as a fraction of 1; then, after the closing parenthesis, the label to keep.
""").format(conf=o.alloy_api("obs")), level=3)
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
""")
            + hint(tr("""
**Hint 1.** The last row of the table of functions of section @@ref:logql@@ has the shape of this query;
the parser, the field, the quantile, the window and the label are those of your question. In *Explore*, it
must draw one series per route.
""")),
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
            + hint(tr("""
**Hint 1.** The two YAML files, the shape of the JSON of a dashboard and the addresses of the API are in
section @@ref:grafana@@; the ratio of two `rate()` in section @@ref:slo@@. A quick way to get the JSON:
draw the panels in the interface, then *Export as JSON*.
"""))
            + hint(tr("""
**Hint 2.**

- An error in the file of the data sources stops Grafana: `systemctl is-active grafana-server` answers
  `failed`, and the journal gives the reason after `Datasource provisioning error:`.
- An error in the dashboard does not stop it: look for `failed to load dashboard from` in
  `journalctl -u grafana-server`. `python3 -m json.tool FILE` checks the JSON;
  `Dashboard title cannot be empty`: the dashboard is wrapped in another object, `title` must be at the
  first level.
- The directory of the dashboards does not exist yet (`no such file or directory`), and the user `grafana`
  must be able to read its files (`permission denied`).
- The p95 is one series only if the buckets are summed `by (le)` before `histogram_quantile`; otherwise
  there is one per virtual host.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `grafana`, `/etc/grafana/provisioning/datasources/obs.yaml`:

```
{ds}```

`/etc/grafana/provisioning/dashboards/shop.yaml`:

```
{provider}```

then `install -d -o grafana -g grafana /var/lib/grafana/dashboards`, and in that directory
`shop-overview.json`:

```
{dashboard}```

and last `systemctl restart grafana-server`.
""").format(ds=o.grafana_datasources("obs"), provider=o.GRAFANA_PROVIDER_YAML,
                  dashboard=o.grafana_dashboard_json(d.stat_threshold)), level=3)
            + instructor(_by_language(tr("""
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
"""), ds=o.grafana_datasources("obs"), provider=o.GRAFANA_PROVIDER_YAML,
            dashboard=o.grafana_dashboard_json(d.stat_threshold),
            queries={lang: "\n".join(f"- {t}{colon} `{q}`" for t, q in o.panel_queries(d.stat_threshold).items())
                     for lang, colon in (("en", ":"), ("fr", " :"))})),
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
            description=_by_language(tr("""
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
"""), target=_percent(d.slo_target, ".1%"), target_value=d.slo_target, le=d.latency_le)
            + hint(tr("""
**Hint 1.** Section @@ref:slo@@ has the two SLIs, the formula of the budget left and a complete file of
recording rules. The bounds `le` of the histogram: `curl -s http://web:9102/metrics | grep bucket`.
"""))
            + hint(tr("""
**Hint 2.**

- `rule_files:` is a key of the first level of `prometheus.yml`, at the left margin: indented, it gives
  `did not find expected '-' indicator`. `promtool check config /etc/prometheus/prometheus.yml` checks
  this file and its rules.
- `systemctl reload prometheus` says nothing when the file is wrong; the journal then has
  `Error reloading config`. If `http://slo:9090/api/v1/rules` answers `"groups":[]`, the file of rules is
  not listed.
- Write `sum(…)` on **both** sides of the division: without it Prometheus divides the series one by one,
  and each one gives 1.
- `le` is compared as a text: write it exactly as the metrics of `web` do, or the rule stays empty.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `slo`, `/etc/prometheus/rules/shop-slo.yml`:

```
{rules}```

at the end of `/etc/prometheus/prometheus.yml`:

```
rule_files:
  - /etc/prometheus/rules/shop-slo.yml
```

then `systemctl reload prometheus`.
""").format(rules=o.slo_rules(d.slo_target, d.latency_le)), level=3)
            + instructor(_by_language(tr("""
**Solution.** `/etc/prometheus/rules/shop-slo.yml` on `slo`:

```
{rules}```

and in `/etc/prometheus/prometheus.yml`:

        rule_files:
          - /etc/prometheus/rules/shop-slo.yml

then `systemctl reload prometheus`. With about {err:.3%} of 5xx answers, about {left:.0%} of the budget is left
(it moves with the real errors).
"""), rules=o.slo_rules(d.slo_target, d.latency_le), err=_in_prose(d.error_ratio()),
               left=_in_prose(d.budget_left))),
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
            + hint(tr("""
**Hint 1.** The table of the windows and an alert with its two conditions are in section @@ref:burn@@;
the file of recording rules, and `rule_files`, in section @@ref:slo@@.
"""))
            + hint(tr("""
**Hint 2.**

- In a condition, the two windows are joined by `and`, inside parentheses; the two conditions of an alert
  by `or`: without it, `promtool check rules` answers `parse error: unexpected "("`.
- `promtool check rules` accepts a misspelled series (`rate5M`): the alert would then never fire. Ask for
  each name with `promtool query instant http://localhost:9090 orders:error_ratio:rate5m`: a healthy API
  gives 0, not an empty answer.
- The long window alone would keep the page firing long after the end of an outage: the short one ends it.
- After the reload, `http://alerting:9090/alerts` must show two alerts of the same name; only their labels
  differ.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `alerting`, `/etc/prometheus/rules/orders-slo.yml`:

```
{rules}```

at the end of `/etc/prometheus/prometheus.yml`:

```
rule_files:
  - /etc/prometheus/rules/orders-slo.yml
```

then `systemctl reload prometheus`.
""").format(rules=o.burn_rules("obs")), level=3)
            + instructor(tr("""
**Solution.** `/etc/prometheus/rules/orders-slo.yml` on `alerting`:

```
{rules}```

and `rule_files: [/etc/prometheus/rules/orders-slo.yml]` in `/etc/prometheus/prometheus.yml`, then
`systemctl reload prometheus`. What the scenarios prove: *quiet* (0.05 % of errors for 3 days: nothing),
*outage* (5 % for 30 min after 7 h of health: the page fires before the end), *outage_early* (no page yet
8 min after its start: the long window), *outage_over* (no page any more 15 min after its end: the short
window), *medium* (1 % for 6 h: only the 6 h / 30 min pair pages), *slow* (0.4 % for a day and a half: a
ticket, never a page), *spike* (1 minute at 30 %: no page).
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
            + hint(tr("""
**Hint 1.** The file of the collector is in section @@ref:collector@@; the `OTEL_*` variables and the
propagation in section @@ref:tracing@@. The comments of `/etc/store/*.env` describe the settings of each
service.
"""))
            + hint(tr("""
**Hint 2.**

- `otelcol validate --config=/etc/otelcol/config.yaml` names what the pipeline uses without declaring it
  (`references processor "…" which is not configured`). It says nothing of a missing `tls:`; the journal
  of `otelcol` then has `first record does not look like a TLS handshake`.
- A service reads its file at its start: restart its unit after each change. As long as
  `journalctl -u store-cart` says `spans are not exported`, its exporter is still `none`.
- A checkout cut in several traces: `grep PROPAGATORS /etc/store/*.env` shows the service that does not
  speak like the two others.
- A span lasts as long as what it waits for: the slow one is long and has no long span under it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `store`, `/etc/otelcol/config.yaml`:

```
{conf}```

then:

```
systemctl enable otelcol
systemctl restart otelcol
```

In **each** of the three files `/etc/store/<service>.env`, these lines (the first two replace those of the
file, the third one is new; the protocol stays `http/json`):

```
OTEL_TRACES_EXPORTER=otlp
OTEL_PROPAGATORS=tracecontext
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

then `systemctl restart store-frontend store-cart store-payment`. Read the slow span in Jaeger **now**.
The fast value of every setting is below: correct the one that has its other value, then restart the three
services again.

- `frontend.env`: `RECOMMENDATIONS_FETCH=deferred`
- `cart.env`: `CART_QUERY_PLAN=index`, `PRICE_CACHE=on`
- `payment.env`: `FRAUD_CHECK=async`, `VAULT_POOL_SIZE=8`
""").format(conf=o.otelcol_config("obs", d.environment)), level=3)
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
""")
            + hint(tr("""
**Hint 1.** In Jaeger, open a checkout of the `frontend`, made before you change the setting. The column
*Service & Operation* of the timeline gives the service, then the name of each span: take the line of the
long bar that has no long bar under it.
""")),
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
            + hint(tr("""
**Hint 1.** Section @@ref:alertmanager@@ has a complete file with a route, two receivers and an
inhibition rule, and the commands of `amtool`.
"""))
            + hint(tr("""
**Hint 2.**

- `undefined receiver "…" used in route`: the route names a receiver that `receivers` does not declare;
  with such a file, Alertmanager does not start again.
- `amtool config routes test severity=ticket slo=x` asks the Alertmanager that is **running**. To try the
  file before the restart, add `--config.file=/etc/prometheus/alertmanager.yml`.
- `amtool check-config` accepts an inhibition rule without `equal`: a page then mutes the tickets of
  **every** SLO.
- Try it without waiting for Prometheus:
  `amtool --alertmanager.url=http://localhost:9093 alert add alertname=T1 severity=page slo=a`, the same
  with a ticket, then `… alert query -i` lists the alerts held back.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `alerting`, `/etc/prometheus/alertmanager.yml` (it replaces the one there):

```
{conf}```

then:

```
amtool check-config /etc/prometheus/alertmanager.yml
systemctl restart prometheus-alertmanager
```
""").format(conf=o.alertmanager_yml("pc")), level=3)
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


_TRANSLATIONS = {'fr': {
    "Observability: logs, dashboards and SLOs": "Observabilité : journaux, tableaux de bord et SLO",
    "**Contents**\n": """**Sommaire**
""",
    "Observability": "Observabilité",
    """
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
""": """
Un système est **observable** quand ses sorties permettent de répondre à des questions que l'on n'avait pas
prévues : pourquoi cette page est-elle lente, quels clients sont touchés, depuis quand. La supervision vérifie des
pannes connues ; l'observabilité permet d'enquêter sur celles que l'on ne connaît pas. Trois signaux en portent
l'essentiel :

- les **métriques** : des nombres échantillonnés au fil du temps (`http_requests_total`), peu coûteux à stocker et
  à agréger, la base des tableaux de bord et des alertes (le TP Prometheus) ;
- les **journaux** : une ligne par événement, avec tous ses détails (un client, un message d'erreur), coûteux en
  volume mais précis ;
- les **traces** : le chemin d'une requête à travers plusieurs services, découpé en **spans** chronométrés, qui
  disent où le temps est passé.

Deux listes de contrôle disent quoi mesurer. Pour un service qui répond à des requêtes, **RED** : le débit des
requêtes (**R**ate), les **E**rreurs, la **D**urée. Pour une ressource (un disque, un processeur), **USE** :
l'**U**tilisation, la **S**aturation, les **E**rreurs. Les quatre **signaux d'or** (*golden signals*) de Google
sont la latence, le trafic, les erreurs et la saturation.

Les outils de ce TP, tous libres :

| rôle | outil | port |
|---|---|---|
| stockage des journaux, langage de requête LogQL | Loki | 3100 |
| agent qui collecte les journaux (et les métriques, les traces) | Grafana Alloy | 12345 (son interface) |
| tableaux de bord | Grafana | 3000 |
| métriques, règles d'enregistrement et d'alerte | Prometheus | 9090 |
| notifications | Alertmanager | 9093 |
| pipeline des traces | OpenTelemetry Collector | 4317 (gRPC), 4318 (HTTP) |
| stockage et interface des traces | Jaeger | 16686 |
""",
    "Logs with Loki": "Les journaux avec Loki",
    """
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
""": """
Loki stocke des **flux** (*streams*) : les lignes qui partagent un même ensemble d'**étiquettes** (*labels*), comme
`{job="nginx", host="srv1"}`. Il n'indexe que les étiquettes, jamais le contenu des lignes : c'est ce qui le rend
peu coûteux. La règle qui en découle : **peu d'étiquettes, chacune avec peu de valeurs**. Une étiquette dont les
valeurs changent à chaque ligne (un client, un identifiant de requête, un code d'état, une durée) crée un flux par
valeur : Loki contient alors des millions de flux minuscules, et devient lent et coûteux. Ces valeurs restent dans
la ligne, et une requête les extrait quand elle en a besoin.

Loki 3 ajoute de lui-même une étiquette `service_name` (tirée de `job`, `service`, … ou `unknown_service`), et les
résultats des requêtes montrent un `detected_level` qu'il devine d'après la ligne.

Un agent envoie des lignes par `POST /loki/api/v1/push` ; les requêtes vont à `GET /loki/api/v1/query` (un
instant) et `/loki/api/v1/query_range` (un intervalle de temps), et `/loki/api/v1/labels`, `/label/<nom>/values`
et `/series` listent ce qui existe :

```
curl -s -G http://localhost:3100/loki/api/v1/query_range \\
     --data-urlencode 'query={job="nginx"} |= "POST"' --data-urlencode 'limit=5'
```
""",
    "LogQL": "LogQL",
    """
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
""": """
Une **requête de journaux** commence par un sélecteur de flux et peut y ajouter un pipeline :

| étape | exemple |
|---|---|
| sélecteur de flux | `{job="nginx", vhost=~"shop.*"}` (`=`, `!=`, `=~`, `!~`) |
| filtre de ligne | `\\|= "error"`, `!= "health"`, `\\|~ "5[0-9]{2}"` |
| analyseur | `\\| json`, `\\| logfmt`, `\\| pattern "<ip> - <_> [<_>] \\"<method> <path> <_>\\" <status> <_>"`, `\\| regexp "..."` |
| filtre d'étiquette | `\\| status >= 500`, `\\| level = "error"`, `\\| duration > 250ms` |
| mise en forme | `\\| line_format "{{.method}} {{.path}}"`, `\\| label_format` |

Un analyseur (*parser*) transforme des parties de la ligne en étiquettes de la requête (pas du flux : rien n'est
stocké). `pattern` confronte la ligne à un modèle où `<nom>` capture un champ et `<_>` en saute un ; `json` et
`logfmt` prennent chaque champ d'une ligne JSON ou `key=value`. Une ligne que l'analyseur ne sait pas lire reçoit
l'étiquette `__error__` : gardez les bonnes avec `| __error__=""`.

Une **requête de métrique** compte ou mesure des lignes sur une fenêtre et renvoie des nombres, comme PromQL :

| fonction | valeur |
|---|---|
| `count_over_time({…}[5m])` | les lignes des 5 dernières minutes |
| `rate({…}[5m])` | des lignes par seconde |
| `sum by (label) (…)` | une série par valeur de l'étiquette |
| `quantile_over_time(0.99, {…} \\| logfmt \\| unwrap latency_ms [5m]) by (route)` | un quantile d'un nombre de la ligne |

`unwrap` prend la valeur d'une étiquette extraite comme nombre à agréger (`avg_over_time`, `max_over_time`,
`sum_over_time`, `quantile_over_time` …). Par exemple, les 404 par chemin sur 10 minutes d'un serveur web dont
les lignes ressemblent à `"GET /index.html HTTP/1.1" 404 …` :

```
sum by (path) (count_over_time({job="web"} | pattern `<_> "<method> <path> <_>" <status> <_>`
                               | status = 404 [10m]))
```

La page **Explore** de Grafana (source de données Loki) aide à écrire et à essayer une requête.
""",
    "Shipping logs with Grafana Alloy": "Envoyer les journaux avec Grafana Alloy",
    """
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
  `stage.metrics { metric.counter { name = "…" source = "…" value = "…" action = "inc" } }` counts lines into
  a counter that Alloy exposes at `/metrics`, prefixed `loki_process_custom_`; `stage.structured_metadata` attaches
  values to a line without making them labels.
- `loki.write` sends to Loki; `external_labels` adds labels to every line it sends.

On Debian the unit `alloy` reads `/etc/default/alloy` (`CUSTOM_ARGS`: here its UI is on every address, port
12345: open it in a browser, it draws the graph and the health of each component) and runs as the user `alloy`,
member of `adm` and `systemd-journal` so that it can read the system logs. `alloy fmt <file>` checks the syntax;
`systemctl reload alloy` reads the file again; `journalctl -u alloy` tells what went wrong.
""": """
Alloy est l'agent de Grafana : il lit des journaux (et des métriques, des traces) et les transmet. Sa
configuration (`/etc/alloy/config.alloy`) est un graphe de **composants**, chacun écrit
`type "label" { arguments }` ; un composant utilise les exports d'un autre par leur nom
(`local.file_match.web.targets`), et les journaux passent de l'un au suivant par des listes `forward_to` de
`receiver` :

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

- `local.file_match` liste des fichiers avec leurs étiquettes : chaque clé d'une cible, sauf `__path__`, devient
  une étiquette des lignes lues dans ce fichier. `loki.source.file` les lit (et ajoute l'étiquette `filename`).
- `loki.process` modifie les lignes par **étapes** (*stages*), dans l'ordre : les analyseurs (`stage.json`,
  `stage.logfmt`, `stage.regex`) remplissent une table de valeurs extraites (`expressions` / `mapping` : nom = clé
  de la ligne, `""` pour le même nom) ; `stage.labels` transforme des valeurs extraites en étiquettes ;
  `stage.static_labels` en ajoute de fixes ; `stage.timestamp { source = "…" format = "RFC3339Nano" }` donne à la
  ligne l'heure qu'elle contient au lieu de l'heure à laquelle elle a été lue ;
  `stage.drop { source = "…" value = "…" }` (ou `expression = "regex"`) supprime des lignes ;
  `stage.metrics { metric.counter { name = "…" source = "…" value = "…" action = "inc" } }` compte des lignes,
  dans une métrique qu'Alloy expose sur `/metrics` avec le préfixe `loki_process_custom_` ;
  `stage.structured_metadata` attache des valeurs à une ligne sans en faire des étiquettes.
- `loki.write` envoie à Loki ; `external_labels` ajoute des étiquettes à chaque ligne qu'il envoie.

Sous Debian, l'unité `alloy` lit `/etc/default/alloy` (`CUSTOM_ARGS` : ici son interface écoute sur toutes les
adresses, port 12345 : ouvrez-la dans un navigateur, elle dessine le graphe et l'état de santé de chaque
composant) et tourne sous l'utilisateur `alloy`, membre de `adm` et de `systemd-journal` pour pouvoir lire les
journaux du système. `alloy fmt <fichier>` vérifie la syntaxe ; `systemctl reload alloy` relit le fichier ;
`journalctl -u alloy` dit ce qui n'a pas marché.
""",
    "Dashboards with Grafana": "Les tableaux de bord avec Grafana",
    """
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
""": """
Grafana dessine des **tableaux de bord** (*dashboards*) à partir de **sources de données** (Prometheus, Loki,
Jaeger …). Un tableau de bord est un document JSON : ses panneaux `panels` (chacun avec un `type` : `timeseries`,
`stat`, `gauge`, `table`, `logs` …, un titre `title`, une `datasource` `{type, uid}`, des `targets` qui portent
les requêtes, et `fieldConfig.defaults` : l'unité `unit`, les seuils `thresholds` qui colorent les valeurs) et sa
`templating.list`, les **variables** (une variable de requête comme
`label_values(http_requests_total, instance)` donne une liste déroulante dont le choix remplace `$instance` dans
les requêtes ; avec `includeAll` et `multi`, plusieurs valeurs sont jointes en une regex : comparez avec `=~`).

Assembler un tableau de bord à coups de clics convient pour explorer ; en production, les tableaux de bord et les
sources de données sont **provisionnés** : des fichiers lus par Grafana au démarrage, gardés dans Git, les mêmes
sur chaque serveur. Dans `/etc/grafana/provisioning/` :

```
# datasources/main.yaml
apiVersion: 1
datasources:
  - name: Metrics
    uid: metrics
    type: prometheus
    access: proxy
    url: http://prometheus.example:9090

# dashboards/team.yaml : un fournisseur qui charge tous les fichiers JSON d'un répertoire
apiVersion: 1
providers:
  - name: team
    folder: Team
    type: file
    options:
      path: /var/lib/grafana/dashboards
```

Une source de données provisionnée ne peut pas être modifiée dans l'interface (lecture seule) ; un tableau de bord
provisionné peut être exploré, mais ses modifications ne sont pas gardées. Redémarrez `grafana-server` après une
modification des sources de données ; les fichiers des tableaux de bord sont relus toutes les quelques secondes.
L'API HTTP (avec le compte de l'administrateur, `curl -u admin:…`) : `/api/health`, `/api/datasources`,
`/api/datasources/uid/<uid>/health`, `/api/dashboards/uid/<uid>`, `/api/search`. Pour obtenir le JSON d'un
tableau de bord dessiné dans l'interface : *Export* → *Export as JSON*.
""",
    "SLIs, SLOs and error budgets": "SLI, SLO et budgets d'erreur",
    """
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
""": """
- Un **SLI** (*service level indicator*, indicateur de niveau de service) mesure ce que ressentent les
  utilisateurs, sous la forme d'une proportion d'événements bons : `good / valid`. Disponibilité : les requêtes
  auxquelles le serveur n'a pas répondu par une erreur (5xx), parmi toutes les requêtes. Latence : les requêtes
  servies sous un seuil de durée, parmi toutes les requêtes.
- Un **SLO** (*objective*, objectif) est la cible d'un SLI sur une fenêtre : 99,9 % des requêtes réussissent sur
  30 jours. Un **SLA** est un contrat assorti de pénalités, moins exigeant que le SLO.
- Le **budget d'erreur** est ce que le SLO autorise à échouer : `1 − SLO` (0,1 % des requêtes pour 99,9 %). La
  part qu'il en reste est `1 − (1 − SLI) / (1 − SLO)` sur la fenêtre : 100 % quand rien n'a échoué, 0 % quand le
  budget est épuisé, négative au-delà. Tant qu'il reste du budget, l'équipe livre ; quand il est épuisé, elle
  travaille sur la fiabilité.

Avec Prometheus, les SLI viennent de compteurs et d'histogrammes : pour la disponibilité
`sum(rate(http_requests_total{code!~"5.."}[5m])) / sum(rate(http_requests_total[5m]))` ; pour la latence, le seau
(*bucket*) du seuil divisé par le total :
`sum(rate(http_request_duration_seconds_bucket{le="0.4"}[5m])) / sum(rate(http_request_duration_seconds_count[5m]))`
(le seuil doit être l'une des bornes `le` de l'histogramme). Sur la fenêtre du SLO, `increase(…[30d])` compte les
événements.

Ces expressions sont calculées encore et encore par les tableaux de bord et les alertes : les **règles
d'enregistrement** (*recording rules*) les calculent une fois par intervalle d'évaluation et rangent le résultat
dans une nouvelle série. La convention nomme une série `level:metric:operations` (`job:http_requests:rate5m`). Un
fichier de règles :

```
groups:
  - name: api-slo
    rules:
      - record: api:sli_availability:ratio_rate5m
        expr: |
          sum(rate(http_requests_total{job="api",code!~"5.."}[5m]))
          / sum(rate(http_requests_total{job="api"}[5m]))
```

Prometheus charge les fichiers listés sous `rule_files:` de `prometheus.yml`. `promtool check rules <fichier>`
vérifie un fichier, `systemctl reload prometheus` recharge les fichiers (un fichier erroné est refusé, les
anciennes règles restent) ; la page *Status → Rules* et `/api/v1/rules` montrent ce qui est chargé, avec l'état de
santé et la dernière erreur de chaque règle.
""",
    "Alerting on the error budget": "Alerter sur le budget d'erreur",
    """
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
""": """
Alerter sur `error ratio > 0.1 %` réveille l'astreinte au moindre accroc, et reste muet pendant une fuite lente qui
consomme tout le budget en une semaine. Le **taux de consommation** (*burn rate*) dit à quelle vitesse le budget
s'épuise : la proportion d'erreurs sur une fenêtre divisée par `1 − SLO`. À un taux de consommation de 1, le budget
dure exactement les 30 jours ; à 14,4, il est épuisé en deux jours environ, et une heure en consomme 2 %.

Les alertes **multifenêtres et multitaux** (*multi-window, multi-burn-rate*) du *SRE workbook* de Google appellent
l'astreinte (*page*) quand beaucoup de budget part vite, et ouvrent un ticket quand il part lentement. Chaque
condition porte sur une **fenêtre longue** (assez de budget consommé) **et** sur une **fenêtre courte**, 1/12 de la
longue (la consommation continue en ce moment), pour que l'alerte démarre vite et cesse peu après le problème :

| sévérité | fenêtre longue | fenêtre courte | taux de consommation | budget consommé dans la fenêtre longue |
|---|---|---|---|---|
| page | 1 h | 5 min | 14,4 | 2 % |
| page | 6 h | 30 min | 6 | 5 % |
| ticket | 1 j | 2 h | 3 | 10 % |
| ticket | 3 j | 6 h | 1 | 10 % |

Avec un SLO de 99,9 %, la première ligne se lit : la proportion d'erreurs sur 1 h **et** sur 5 min au-dessus de
`14.4 × 0.001`. Une règle d'enregistrement par fenêtre garde les alertes courtes et peu coûteuses :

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

`for` exige que la condition reste vraie pendant cette durée avant que l'alerte ne se déclenche (*pending*, puis
*firing*) : gardez-le court ici, la fenêtre courte filtre déjà les accrocs. Le **runbook** (la fiche d'intervention)
vers lequel pointe `runbook_url` dit quoi vérifier et quoi faire. `promtool test rules <fichier de test>` vérifie
des alertes sur des séries synthétiques (`input_series`, puis `alert_rule_test` ou `promql_expr_test` sur
`ALERTS{alertname="…", alertstate="firing"}` à des instants donnés) : le seul moyen de savoir qu'une alerte sur une
fenêtre de 3 jours fonctionne sans attendre 3 jours.
""",
    "Alertmanager: routing and inhibition": "Alertmanager : routage et inhibition",
    """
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

The first route whose `matchers` fit the alert chooses the receiver (that of the root route when none does);
`group_wait` is how long a new group waits for more alerts before its first notification. An **inhibition rule**
mutes the alerts matching `target_matchers` while an alert matching `source_matchers` fires with the same values
of the `equal` labels. On Debian Alertmanager runs as the unit `prometheus-alertmanager` (`--cluster.listen-address=`
in `/etc/default/prometheus-alertmanager` for a single server); `amtool check-config <file>`,
`amtool config routes test severity=critical service=x` (the receiver chosen), `amtool alert query`.
""": """
Prometheus envoie les alertes déclenchées à Alertmanager, qui les regroupe, les route vers des **destinataires**
(*receivers*) et retient celles qu'une autre alerte rend inutiles. `/etc/prometheus/alertmanager.yml` :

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

La première route dont les `matchers` correspondent à l'alerte choisit le destinataire (celui de la route racine
quand aucune ne correspond) ; `group_wait` est le temps pendant lequel un nouveau groupe attend d'autres alertes
avant sa première notification. Une **règle d'inhibition** fait taire les alertes qui correspondent à
`target_matchers` tant qu'une alerte qui correspond à `source_matchers` est déclenchée avec les mêmes valeurs des
étiquettes de `equal`. Sous Debian, Alertmanager tourne dans l'unité `prometheus-alertmanager`
(`--cluster.listen-address=` dans `/etc/default/prometheus-alertmanager` pour un serveur seul) ;
`amtool check-config <fichier>`, `amtool config routes test severity=critical service=x` (le destinataire choisi),
`amtool alert query`.
""",
    "Traces with OpenTelemetry and Jaeger": "Les traces avec OpenTelemetry et Jaeger",
    """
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
""": """
Une **trace** suit une requête : c'est un arbre de **spans**. Un span a un nom (`GET /checkout`,
`SELECT orders`), un début et une durée, un **type** (*kind* : server, une requête reçue ; client, une requête
envoyée ; internal, du travail à l'intérieur du service), des attributs (`http.response.status_code`), et
l'identifiant de sa **trace** (16 octets) et de son span parent. Chaque service envoie ses propres spans avec ses
attributs de **ressource** (`service.name`, `deployment.environment.name` …) ; le stockage des traces reconstitue
l'arbre grâce aux identifiants.

Pour qu'une trace traverse plusieurs services, chaque requête porte le contexte du span qui l'a envoyée : c'est la
**propagation**. L'en-tête standard du W3C est `traceparent: 00-<id de trace>-<id de span>-01` ; des systèmes
plus anciens utilisent les en-têtes B3 de Zipkin (`b3: <id de trace>-<id de span>-1`). Les deux côtés doivent
utiliser le même propagateur : un service qui ne lit que B3 ne voit pas d'en-tête `traceparent`, et commence une
nouvelle trace.

**OpenTelemetry** (OTel) est le standard : des API et des SDK pour tous les langages, le protocole **OTLP** (gRPC
sur 4317, HTTP sur 4318 : `POST /v1/traces`), le Collector. Ses SDK lisent leurs réglages dans l'environnement :

| variable | signification |
|---|---|
| `OTEL_SERVICE_NAME` | le `service.name` des spans |
| `OTEL_TRACES_EXPORTER` | `otlp`, `console`, `none` (pas d'export) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | où envoyer (`http://localhost:4318` ; `/v1/traces` est ajouté) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc`, `http/protobuf`, `http/json` |
| `OTEL_PROPAGATORS` | `tracecontext,baggage` par défaut, `b3`, `b3multi` … |
| `OTEL_RESOURCE_ATTRIBUTES` | `clé=valeur,clé=valeur` ajoutés à la ressource |

**Jaeger** stocke les traces et les dessine : recherche par service, opération, tags et durée ; la chronologie
d'une trace montre ses spans sous forme de barres, si bien que le span qui prend le temps saute aux yeux. Son
API v3 (`/api/v3/services`,
`/api/v3/traces?query.service_name=…&query.start_time_min=…&query.start_time_max=…`) répond en JSON OTLP.
""",
    "The OpenTelemetry Collector": "L'OpenTelemetry Collector",
    """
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
""": """
Les services envoient rarement leurs données directement au stockage : un **collecteur** placé à côté d'eux les
reçoit, les transforme et les transmet, pour que le stockage, son adresse ou l'échantillonnage puissent changer
sans toucher aux services. `/etc/otelcol/config.yaml` déclare des composants, puis les relie en **pipelines** :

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

- les **récepteurs** (`receivers`) : `otlp` (faites-le écouter sur l'adresse de bouclage quand seuls des services
  locaux lui envoient des données) ; les **processeurs** (`processors`), dans l'ordre du pipeline :
  `memory_limiter` en premier (il refuse des données avant que le collecteur ne manque de mémoire), `transform`
  (des instructions OTTL : `set`, `delete_key` …, sur les ressources, les spans, les attributs), `filter`,
  `probabilistic_sampler` ; les **exporteurs** (`exporters`) : `otlp_grpc` / `otlp_http` (anciennement `otlp` /
  `otlphttp`), `debug` (écrit dans le journal), `file`.
- Le regroupement en lots (*batching*) est désormais fait par l'exporteur (`sending_queue: batch:`) ; le
  processeur `batch` est obsolète.
- `otelcol validate --config=<fichier>` vérifie un fichier ; l'unité `otelcol` tourne sous l'utilisateur `otel`
  avec les options de `/etc/otelcol/otelcol.conf` ; `journalctl -u otelcol`. L'exporteur `debug` montre ce qui
  passe.
""",
    "Memo": "Aide-mémoire",
    """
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
""": """
| tâche | commande |
|---|---|
| une unité | `systemctl status \\| restart \\| reload \\| enable --now <unité>`, `journalctl -u <unité> -f` |
| Alloy | `/etc/alloy/config.alloy`, `alloy fmt`, interface sur le port 12345 |
| Loki | `curl -G http://<loki>:3100/loki/api/v1/query_range --data-urlencode 'query=…'`, `/loki/api/v1/series` |
| Grafana | `/etc/grafana/provisioning/{datasources,dashboards}/*.yaml`, `curl -u admin:… http://<grafana>:3000/api/…` |
| Prometheus | `/etc/prometheus/prometheus.yml` (`rule_files`), `promtool check rules`, `promtool test rules`, `/api/v1/rules` |
| Alertmanager | `/etc/prometheus/alertmanager.yml`, `amtool check-config`, `amtool config routes test` |
| Collecteur | `/etc/otelcol/config.yaml`, `otelcol validate --config=…` |
| Jaeger | interface sur le port 16686, `/api/v3/services` |
| un navigateur | `firefox http://<machine>:<port>/ &` sur le poste de travail |
""",
    "Part 1: solution (Alloy on web)": "Partie 1 : solution (Alloy sur web)",
    "Part 2: solution (Alloy on api)": "Partie 2 : solution (Alloy sur api)",
    "Part 3: solution (Grafana provisioned)": "Partie 3 : solution (Grafana provisionné)",
    "Part 4: solution (the SLO rules of the shop)": "Partie 4 : solution (les règles SLO de la boutique)",
    "Part 5: solution (the burn-rate alerts)": "Partie 5 : solution (les alertes sur le taux de consommation)",
    "Part 6: solution (the collector and the services)": "Partie 6 : solution (le collecteur et les services)",
    "Bonus: solution (Alertmanager routing)": "Bonus : solution (le routage d'Alertmanager)",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Degrade the orders API: 5 % of its requests fail": "Dégrader l'API des commandes : 5 % de ses requêtes échouent",
    "Repair the orders API": "Réparer l'API des commandes",
    "How the lab works": "Fonctionnement du TP",
    """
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
""": """
Lisez d'abord l'onglet **Informations** : le cours. Les machines de votre instance :

| machine | adresse | rôle |
|---|---|---|
| `obs` | {obs} | Loki (3100), Jaeger (16686, OTLP 4317 / 4318), Prometheus (9090), les runbooks (`http://obs/runbooks/`) |
| `web` | {web} | nginx : `shop.example.test` et `static.example.test`, devant la boutique (métriques : port 9102) ; **partie 1** |
| `api` | {api} | l'API des commandes (port 8080, métriques sur `/metrics`, journal `/var/log/orders/api.log`) ; **partie 2** |
| `grafana` | {grafana} | Grafana, `http://grafana:3000/`, compte `admin`, mot de passe `{password}` ; **partie 3** |
| `slo` | {slo} | un Prometheus qui collecte les métriques de la boutique (`http://slo:9090/`) ; **partie 4** |
| `alerting` | {alerting} | un Prometheus qui collecte les métriques de l'API des commandes, et Alertmanager (9093) ; **partie 5** et le bonus |
| `store` | {store} | le magasin : les services `frontend` (8080), `cart` (8081), `payment` (8082) et l'OpenTelemetry Collector ; **partie 6** |
| `pc` | {pc} | votre poste de travail : `firefox http://grafana:3000/ &` (affiché sur votre écran), `curl` ; le récepteur de webhooks du bonus (8080) |

Chaque machine connaît les autres par leur nom (`/etc/hosts`), et `pc` connaît aussi les deux hôtes virtuels.

Chaque partie se fait sur sa propre machine et est notée seule : commencez par celle que vous voulez. Un
générateur de charge envoie un trafic régulier à la boutique (une dizaine de requêtes par seconde vers
`shop.example.test`, deux vers `static.example.test`), à l'API des commandes et au magasin, et ses propres lignes
de journal partent vers Loki avec `job="loadgen"`.

Valeurs de votre instance : le SLO de disponibilité de la boutique est de **{target}** sur 30 jours, son seuil de
latence de **{le} s** ; le seuil rouge du panneau stat est **{threshold}** ; le collecteur fixe
`deployment.environment.name` à **{environment}**.

Les états *Dégrader l'API des commandes* et *Réparer l'API des commandes* font échouer 5 % des requêtes de l'API des
commandes, puis y mettent fin : servez-vous-en pour voir vos alertes de la partie 5 passer en *pending*, puis en
*firing*. Ils ne changent aucune note.

L'évaluation (toutes les 3 minutes, et à la demande) envoie des requêtes et des lignes de journal marquées et les
attend dans Loki et Jaeger, lit Grafana, Prometheus et Alertmanager par leurs API, et lance `promtool test rules`
sur votre fichier d'alertes.
""",
    """
**For the instructor.** `solve_part1` … `solve_part6`, `solve_bonus_routing` and `final` apply the solutions and
fill the forms. Drawn for this instance: the 5xx ratio of `shop.example.test` (about {err:.3%}, so that about
{left:.0%} of the error budget is left), the slow setting `{setting}` (span `{span}` of `{service}`), the service
with the wrong propagator `{faulty}` (`OTEL_PROPAGATORS=b3`). The grader: marked requests and lines awaited in
Loki (parts 1 and 2), the typed LogQL and the panel queries compared with their references at one instant, the
recording rules compared at the instant of their last evaluation (part 4), seven `promtool` scenarios (part 5),
traces marked with a nonce read from Jaeger (part 6), an end-to-end webhook probe on `pc` (bonus).
""": """
**Pour l'enseignant.** `solve_part1` … `solve_part6`, `solve_bonus_routing` et `final` appliquent les solutions et
remplissent les formulaires. Tirés au sort pour cette instance : la proportion de 5xx de `shop.example.test`
(environ {err:.3%}, pour qu'il reste environ {left:.0%} du budget d'erreur), le réglage lent `{setting}` (span
`{span}` de `{service}`), le service au mauvais propagateur `{faulty}` (`OTEL_PROPAGATORS=b3`). Pour noter,
l'évaluation utilise : des requêtes et des lignes marquées attendues dans Loki (parties 1 et 2), le LogQL tapé et les
requêtes des panneaux comparés à leurs références à un même instant, les règles d'enregistrement comparées à
l'instant de leur dernière évaluation (partie 4), sept scénarios `promtool` (partie 5), des traces marquées d'un
nonce lues dans Jaeger (partie 6), une sonde webhook de bout en bout sur `pc` (bonus).
""",
    "Part 1 — The logs of web in Loki": "Partie 1 — Les journaux de web dans Loki",
    "Ship the logs of web to Loki with Alloy": "Envoyer les journaux de web à Loki avec Alloy",
    """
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
""": """
Sections @@ref:loki@@, @@ref:logql@@ et @@ref:alloy@@. Sur `web`, nginx écrit un journal d'accès par hôte
virtuel, `/var/log/nginx/shop.example.test.access.log` et `/var/log/nginx/static.example.test.access.log`, et la
boutique écrit `/var/log/shop/app.log` (logfmt). Écrivez `/etc/alloy/config.alloy` pour qu'Alloy les envoie à Loki
sur `obs` (`http://obs:3100/loki/api/v1/push`) :

1. les lignes des journaux d'accès avec les étiquettes `job="nginx"`, `vhost` = le nom de l'hôte virtuel
   (`shop.example.test` ou `static.example.test`) et `host="web"` ;
2. les lignes du journal de la boutique avec `job="shop"` et `host="web"` ;
3. aucune autre étiquette (sauf celles qu'Alloy et Loki ajoutent d'eux-mêmes : `filename`, `service_name`) : rien
   de tiré des lignes, dont les valeurs changent tout le temps.

Démarrez Alloy, et faites-le démarrer au boot. Vérifiez dans son interface (`http://web:12345/` depuis `pc`) que
chaque composant est en bonne santé, puis dans Grafana (*Explore*, source de données Loki : ajoutez-la si la
partie 3 n'est pas faite) ou avec `curl` que les lignes arrivent.

Les journaux d'accès ont le format *combined* de nginx, suivi de la durée de la requête :

        192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /cart HTTP/1.1" 200 61 "-" "curl/8.6.0" 0.012

Écrivez ensuite les deux requêtes LogQL ci-dessous. Chacune est évaluée sur Loki et comparée à celle de la
solution, à un même instant : mêmes séries, mêmes valeurs.
""",
    """
**Hint 1.** The components of Alloy, and where the labels of a line come from, are in section
@@ref:alloy@@; the labels Loki adds by itself in section @@ref:loki@@; the parsers, the label filters and
the functions on a window in section @@ref:logql@@.
""": """
**Indice 1.** Les composants d'Alloy, et d'où viennent les étiquettes d'une ligne, sont dans la section
@@ref:alloy@@ ; les étiquettes que Loki ajoute de lui-même dans la section @@ref:loki@@ ; les analyseurs,
les filtres d'étiquettes et les fonctions sur une fenêtre dans la section @@ref:logql@@.
""",
    """
**Hint 2.**

- `alloy fmt` only checks the syntax: `missing ',' in expression list` is a target without its final
  comma. A wrong name of component gets through; `alloy validate /etc/alloy/config.alloy` finds it
  (`component "…" does not exist or is out of scope`).
- `systemctl reload alloy` says nothing when the file is wrong: Alloy keeps the former configuration and
  writes `failed to reload config` in `journalctl -u alloy`.
- Queries: a `path` that reads `/cart HTTP/1.1` or `GET` shows a template of `pattern` that skips the
  wrong fields; with `| json`, these lines only get `__error__="JSONParserErr"`.
- `status = "5.."` compares two texts and finds nothing. `syntax error: unexpected |`: a filter is written
  after the window; the whole pipeline comes before `[…]`.
""": """
**Indice 2.**

- `alloy fmt` ne vérifie que la syntaxe : `missing ',' in expression list` signale une cible sans sa
  virgule finale. Un mauvais nom de composant passe ; `alloy validate /etc/alloy/config.alloy` le trouve
  (`component "…" does not exist or is out of scope`).
- `systemctl reload alloy` ne dit rien quand le fichier est faux : Alloy garde l'ancienne configuration et
  écrit `failed to reload config` dans `journalctl -u alloy`.
- Requêtes : un `path` qui vaut `/cart HTTP/1.1` ou `GET` révèle un modèle de `pattern` qui saute les
  mauvais champs ; avec `| json`, ces lignes ne reçoivent que `__error__="JSONParserErr"`.
- `status = "5.."` compare deux textes et ne trouve rien. `syntax error: unexpected |` : un filtre est
  écrit après la fenêtre ; tout le pipeline vient avant `[…]`.
""",
    """
**Hint 3.** On `web`, `/etc/alloy/config.alloy`:

```
{conf}```

then:

```
systemctl enable alloy
systemctl restart alloy
```

For the queries, first look at what the parser takes from one line (on `obs`, or in *Explore*):

```
curl -s -G http://obs:3100/loki/api/v1/query_range --data-urlencode 'limit=1' \\
     --data-urlencode 'query={{job="nginx"}} | pattern `<_> "<method> <path> <_>" <status> <_>`'
```

Then add to this pipeline a filter that keeps the statuses from 500 up, compared as numbers, and close it
with the window of the question. The first query puts all this in the function that counts lines **per
second**, the second in the one that **counts** them, with the virtual host in its stream selector; each
one then sums by the label asked.
""": """
**Indice 3.** Sur `web`, `/etc/alloy/config.alloy` :

```
{conf}```

puis :

```
systemctl enable alloy
systemctl restart alloy
```

Pour les requêtes, regardez d'abord ce que l'analyseur tire d'une ligne (sur `obs`, ou dans *Explore*) :

```
curl -s -G http://obs:3100/loki/api/v1/query_range --data-urlencode 'limit=1' \\
     --data-urlencode 'query={{job="nginx"}} | pattern `<_> "<method> <path> <_>" <status> <_>`'
```

Ajoutez ensuite à ce pipeline un filtre qui garde les codes d'état à partir de 500, comparés comme des
nombres, et fermez-le par la fenêtre de la question. La première requête met le tout dans la fonction qui
compte les lignes **par seconde**, la seconde dans celle qui les **compte**, avec l'hôte virtuel dans son
sélecteur de flux ; chacune fait ensuite la somme selon l'étiquette demandée.
""",
    """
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
""": """
**Solution.** `/etc/alloy/config.alloy` sur `web`, puis `systemctl enable alloy; systemctl restart alloy` :

```
{conf}```

Requêtes (un analyseur `pattern`, le code d'état comparé comme un nombre) :

```
{q1}
{q2}
```

`vhost` pourrait aussi venir du nom du fichier (`stage.regex` sur `filename`) ou d'un `stage.static_labels` par
source ; `host`, de `external_labels` ou des cibles. Une étiquette `status` ou `path` ferait échouer le point 3.
""",
    """
**Questions.**

- the rate of the answers with a 5xx status, per second over **5 minutes**, with one series per virtual host
  (label `vhost`):

  @@{q_5xx_rate:.+}@@
- on `shop.example.test`, the number of answers with a 5xx status over the last **10 minutes**, with one
  series per path (label `path`):

  @@{q_5xx_paths:.+}@@
""": """
**Questions.**

- le débit des réponses de code 5xx, par seconde sur **5 minutes**, avec une série par hôte virtuel
  (étiquette `vhost`) :

  @@{q_5xx_rate:.+}@@
- sur `shop.example.test`, le nombre de réponses de code 5xx sur les **10 dernières minutes**, avec une série
  par chemin (étiquette `path`) :

  @@{q_5xx_paths:.+}@@
""",
    """
**Hint 1.**

- Both queries are built like the last example of section @@ref:logql@@ (the 404 per path); its table of
  functions tells which one gives lines per second and which one gives a number of lines.
- The window and the label to keep are in each question. Try the query in *Explore*: a virtual host or a
  path without any 5xx answer in the window shows no series.
""": """
**Indice 1.**

- Les deux requêtes se construisent comme le dernier exemple de la section @@ref:logql@@ (les 404 par
  chemin) ; son tableau des fonctions dit laquelle donne des lignes par seconde et laquelle donne un
  nombre de lignes.
- La fenêtre et l'étiquette à garder sont dans chaque question. Essayez la requête dans *Explore* : un
  hôte virtuel ou un chemin sans aucune réponse 5xx dans la fenêtre n'a pas de série.
""",
    "Alloy runs on web": "Alloy tourne sur web",
    "Alloy starts at boot on web": "Alloy démarre au boot sur web",
    "access log of shop.example.test in Loki, with its labels": "journal d'accès de shop.example.test dans Loki, avec ses étiquettes",
    "access log of static.example.test in Loki, with its labels": "journal d'accès de static.example.test dans Loki, avec ses étiquettes",
    "log of the shop in Loki, with its labels": "journal de la boutique dans Loki, avec ses étiquettes",
    "no label taken from the lines": "aucune étiquette tirée des lignes",
    "LogQL: 5xx rate per virtual host": "LogQL : débit des 5xx par hôte virtuel",
    "LogQL: 5xx count per path": "LogQL : nombre de 5xx par chemin",
    "Part 2 — Structured logs": "Partie 2 — Journaux structurés",
    "Parse the JSON logs of the orders API": "Analyser les journaux JSON de l'API des commandes",
    """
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
""": """
Section @@ref:alloy@@. Sur `api`, l'API des commandes écrit un objet JSON par ligne dans `/var/log/orders/api.log` :

        {"ts":"2026-01-01T10:00:00.120Z","level":"info","logger":"orders.http","msg":"request served","method":"POST","route":"/orders","status":201,"duration_ms":84.2,"customer":"c-1042","order_id":10931}

avec, avant chaque requête, une ligne `"level":"debug"` de la couche d'accès à la base de données. Écrivez
`/etc/alloy/config.alloy` sur `api` pour que ses lignes arrivent dans Loki sur `obs` :

1. avec les étiquettes `job="orders"`, `host="api"` et `level` (la valeur du champ `level` de la ligne), et
   aucune autre tirée de la ligne : `customer`, `order_id`, `route`, `status` restent dans la ligne ;
2. sans les lignes `debug` (supprimées par Alloy, jamais envoyées) ;
3. à l'heure écrite dans leur champ `ts`, et non à l'heure où Alloy les lit (essayez : une ligne ajoutée à la main
   avec un `ts` plus ancien doit apparaître dans Loki à cette heure-là) ;
4. en comptant les lignes `error` dans un compteur d'Alloy nommé `orders_error_lines_total` (Alloy l'expose sur
   `http://api:12345/metrics` sous le nom `loki_process_custom_orders_error_lines_total`), qui augmente de un pour
   chaque ligne d'erreur et pour rien d'autre.

Démarrez Alloy et faites-le démarrer au boot. Écrivez ensuite la requête LogQL ci-dessous ; elle est comparée à
celle de la solution à un même instant.
""",
    """
**Hint 1.** The stages of `loki.process` (JSON, drop, time, labels, counter) are listed in section
@@ref:alloy@@; `unwrap`, the label `__error__` and the quantile function in section @@ref:logql@@.
""": """
**Indice 1.** Les étapes de `loki.process` (JSON, rejet, heure, étiquettes, compteur) sont listées dans la
section @@ref:alloy@@ ; `unwrap`, l'étiquette `__error__` et la fonction de quantile dans la section
@@ref:logql@@.
""",
    """
**Hint 2.**

- The stages run in the order of the file, and only see the values that `stage.json` has already
  extracted: the time and the level both have to be there.
- A `format` that does not fit the field `ts` gives no error: the line is stored at the time it was read.
  A forgotten one stops Alloy at its start (`missing required attribute "format"`).
- Without a `value`, the counter counts every line that has a level. It only appears at the first `error`
  line: append one to the log, then `curl -s http://localhost:12345/metrics | grep loki_process_custom`.
- Query: without a parser, `unwrap` finds nothing; without `by (…)`, there is one series per customer and
  per order; a quantile written 95 gives `+Inf`.
""": """
**Indice 2.**

- Les étapes (*stages*) s'exécutent dans l'ordre du fichier, et ne voient que les valeurs déjà extraites
  par `stage.json` : l'heure et le niveau doivent tous deux y être.
- Un `format` qui ne correspond pas au champ `ts` ne donne aucune erreur : la ligne est rangée à l'heure
  de sa lecture. Un `format` oublié arrête Alloy à son démarrage (`missing required attribute "format"`).
- Sans `value`, le compteur compte toutes les lignes qui ont un niveau. Il n'apparaît qu'à la première
  ligne `error` : ajoutez-en une au journal, puis
  `curl -s http://localhost:12345/metrics | grep loki_process_custom`.
- Requête : sans analyseur, `unwrap` ne trouve rien ; sans `by (…)`, il y a une série par client et par
  commande ; un quantile écrit 95 donne `+Inf`.
""",
    """
**Hint 3.** On `api`, `/etc/alloy/config.alloy`:

```
{conf}```

then:

```
systemctl enable alloy
systemctl restart alloy
```

The query, from the inside out: the stream selector, the parser of JSON lines, the filter that keeps the
lines without `__error__`, `unwrap` of the duration, the window; all this in the quantile function, whose
first argument is the quantile as a fraction of 1; then, after the closing parenthesis, the label to keep.
""": """
**Indice 3.** Sur `api`, `/etc/alloy/config.alloy` :

```
{conf}```

puis :

```
systemctl enable alloy
systemctl restart alloy
```

La requête, de l'intérieur vers l'extérieur : le sélecteur de flux, l'analyseur des lignes JSON, le filtre
qui garde les lignes sans `__error__`, `unwrap` sur la durée, la fenêtre ; le tout dans la fonction de
quantile, dont le premier argument est le quantile en fraction de 1 ; puis, après la parenthèse fermante,
l'étiquette à garder.
""",
    """
**Solution.** `/etc/alloy/config.alloy` on `api`, then `systemctl enable alloy; systemctl restart alloy`:

```
{conf}```

The drop comes before the counter, so that the counter never sees a debug line. Query:
`{q}` (the filters on `__error__` keep the lines the parser could not read, or without the field, out of the
`unwrap`).
""": """
**Solution.** `/etc/alloy/config.alloy` sur `api`, puis `systemctl enable alloy; systemctl restart alloy` :

```
{conf}```

La suppression vient avant le compteur, pour que le compteur ne voie jamais de ligne debug. Requête :
`{q}` (les filtres sur `__error__` écartent de l'`unwrap` les lignes que l'analyseur n'a pas su lire, ou qui n'ont
pas le champ).
""",
    """
**Question.**

- the 95th percentile of `duration_ms` over **5 minutes**, read from the lines of `job="orders"`, with one series
  per route (label `route`):

  @@{q_p95:.+}@@
""": """
**Question.**

- le 95e centile de `duration_ms` sur **5 minutes**, lu dans les lignes de `job="orders"`, avec une série
  par route (étiquette `route`) :

  @@{q_p95:.+}@@
""",
    """
**Hint 1.** The last row of the table of functions of section @@ref:logql@@ has the shape of this query;
the parser, the field, the quantile, the window and the label are those of your question. In *Explore*, it
must draw one series per route.
""": """
**Indice 1.** La dernière ligne du tableau des fonctions de la section @@ref:logql@@ a la forme de cette
requête ; l'analyseur, le champ, le quantile, la fenêtre et l'étiquette sont ceux de votre question. Dans
*Explore*, elle doit tracer une série par route.
""",
    "Alloy runs on api and starts at boot": "Alloy tourne sur api et démarre au boot",
    "lines of the orders API in Loki (job, host)": "lignes de l'API des commandes dans Loki (job, host)",
    "label level taken from the line": "étiquette level tirée de la ligne",
    "time of the line kept (field ts)": "heure de la ligne conservée (champ ts)",
    "debug lines dropped": "lignes debug supprimées",
    "no label of the line but level": "aucune étiquette tirée de la ligne sauf level",
    "counter of the error lines": "compteur des lignes d'erreur",
    "LogQL: p95 of duration_ms per route": "LogQL : p95 de duration_ms par route",
    "Part 3 — Grafana as code": "Partie 3 — Grafana en tant que code",
    "Provision Grafana": "Provisionner Grafana",
    """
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
""": """
Section @@ref:grafana@@. Sur `grafana`, tout passe par des fichiers de `/etc/grafana/provisioning` (une source de
données ou un tableau de bord créés dans l'interface ne comptent pas) :

1. deux sources de données : `Prometheus` (uid `prom`, type `prometheus`, URL `http://obs:9090`, celle par
   défaut) et `Loki` (uid `loki`, type `loki`, URL `http://obs:3100`) ;
2. un fournisseur de tableaux de bord (*provider*) qui charge les fichiers JSON de `/var/lib/grafana/dashboards`
   dans le dossier `Shop` ;
3. dans ce répertoire, le tableau de bord `Shop overview` (uid `shop-overview`) avec :
   - une variable `vhost` : une requête sur la source de données `prom`,
     `label_values(shop_http_requests_total, vhost)`, avec *Include All* et *Multi-value* ;
   - un panneau `Requests per second` (type `timeseries`, unité `reqps`) : les requêtes par seconde de la boutique
     sur **1 minute**, une série par hôte virtuel, pour les hôtes virtuels choisis ;
   - un panneau `Error ratio` (type `stat`, unité `percentunit`) : la proportion des réponses 5xx parmi toutes les
     réponses sur **5 minutes**, pour les hôtes virtuels choisis, en un seul nombre ; un seuil rouge à
     **{threshold}** (vert en dessous) ;
   - un panneau `Latency p95` (type `timeseries`, unité `s`) : le 95e centile de
     `shop_http_request_duration_seconds` sur **5 minutes**, pour les hôtes virtuels choisis, en une seule série ;
   - un panneau `Load generator errors` (type `logs`, source de données `loki`) : les lignes de `job="loadgen"` qui
     contiennent `error`.

Utilisez les métriques `shop_http_requests_total` (étiquettes `vhost`, `path`, `code`) et
`shop_http_request_duration_seconds` (histogramme, étiquette `vhost`), filtrées par `vhost=~"$vhost"` ; écrivez
les fenêtres telles qu'elles sont données (pas `$__rate_interval`). Redémarrez `grafana-server`, puis ouvrez le
tableau de bord depuis `pc`. L'évaluation lit les sources de données et le tableau de bord par l'API, et compare
le résultat de chaque requête (avec tous les hôtes virtuels) à celui de la requête de la solution.
""",
    """
**Hint 1.** The two YAML files, the shape of the JSON of a dashboard and the addresses of the API are in
section @@ref:grafana@@; the ratio of two `rate()` in section @@ref:slo@@. A quick way to get the JSON:
draw the panels in the interface, then *Export as JSON*.
""": """
**Indice 1.** Les deux fichiers YAML, la forme du JSON d'un tableau de bord et les adresses de l'API sont
dans la section @@ref:grafana@@ ; le rapport de deux `rate()` dans la section @@ref:slo@@. Pour obtenir le
JSON rapidement : dessinez les panneaux dans l'interface, puis *Export as JSON*.
""",
    """
**Hint 2.**

- An error in the file of the data sources stops Grafana: `systemctl is-active grafana-server` answers
  `failed`, and the journal gives the reason after `Datasource provisioning error:`.
- An error in the dashboard does not stop it: look for `failed to load dashboard from` in
  `journalctl -u grafana-server`. `python3 -m json.tool FILE` checks the JSON;
  `Dashboard title cannot be empty`: the dashboard is wrapped in another object, `title` must be at the
  first level.
- The directory of the dashboards does not exist yet (`no such file or directory`), and the user `grafana`
  must be able to read its files (`permission denied`).
- The p95 is one series only if the buckets are summed `by (le)` before `histogram_quantile`; otherwise
  there is one per virtual host.
""": """
**Indice 2.**

- Une erreur dans le fichier des sources de données arrête Grafana : `systemctl is-active grafana-server`
  répond `failed`, et le journal donne la raison après `Datasource provisioning error:`.
- Une erreur dans le tableau de bord ne l'arrête pas : cherchez `failed to load dashboard from` dans
  `journalctl -u grafana-server`. `python3 -m json.tool FICHIER` vérifie le JSON ;
  `Dashboard title cannot be empty` : le tableau de bord est enveloppé dans un autre objet, `title` doit
  être au premier niveau.
- Le répertoire des tableaux de bord n'existe pas encore (`no such file or directory`), et l'utilisateur
  `grafana` doit pouvoir lire ses fichiers (`permission denied`).
- Le p95 ne fait une seule série que si les seaux (*buckets*) de l'histogramme sont sommés `by (le)` avant
  `histogram_quantile` ; sinon il y en a une par hôte virtuel.
""",
    """
**Hint 3.** On `grafana`, `/etc/grafana/provisioning/datasources/obs.yaml`:

```
{ds}```

`/etc/grafana/provisioning/dashboards/shop.yaml`:

```
{provider}```

then `install -d -o grafana -g grafana /var/lib/grafana/dashboards`, and in that directory
`shop-overview.json`:

```
{dashboard}```

and last `systemctl restart grafana-server`.
""": """
**Indice 3.** Sur `grafana`, `/etc/grafana/provisioning/datasources/obs.yaml` :

```
{ds}```

`/etc/grafana/provisioning/dashboards/shop.yaml` :

```
{provider}```

puis `install -d -o grafana -g grafana /var/lib/grafana/dashboards`, et dans ce répertoire
`shop-overview.json` :

```
{dashboard}```

et enfin `systemctl restart grafana-server`.
""",
    """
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
""": """
**Solution.** `/etc/grafana/provisioning/datasources/obs.yaml` :

```
{ds}```

`/etc/grafana/provisioning/dashboards/shop.yaml` :

```
{provider}```

`install -d -o grafana -g grafana /var/lib/grafana/dashboards`, puis
`/var/lib/grafana/dashboards/shop-overview.json` :

```
{dashboard}```

et `systemctl restart grafana-server`. Les requêtes des panneaux :

{queries}
""",
    "data source prom provisioned and healthy": "source de données prom provisionnée et en bonne santé",
    "data source loki provisioned and healthy": "source de données loki provisionnée et en bonne santé",
    "dashboard shop-overview provisioned in the folder Shop": "tableau de bord shop-overview provisionné dans le dossier Shop",
    "variable vhost": "la variable vhost",
    "panel Requests per second": "panneau Requests per second",
    "panel Error ratio": "panneau Error ratio",
    "unit and red threshold of Error ratio": "unité et seuil rouge du panneau Error ratio",
    "panel Latency p95": "panneau Latency p95",
    "panel Load generator errors": "panneau Load generator errors",
    "Part 4 — SLIs and SLOs": "Partie 4 — SLI et SLO",
    "The SLO of the shop as recording rules": "Le SLO de la boutique en règles d'enregistrement",
    """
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
""": """
Section @@ref:slo@@. La boutique (`shop.example.test`) a un SLO de disponibilité de **{target}** sur 30 jours (une
requête est bonne quand son code d'état n'est pas 5xx) et un SLI de latence : la part de ses requêtes servies en
**{le} s** au plus. Sur `slo`, écrivez `/etc/prometheus/rules/shop-slo.yml`, listez-le sous `rule_files` de
`/etc/prometheus/prometheus.yml` et rechargez Prometheus. Ses règles d'enregistrement, sur les séries de
`vhost="shop.example.test"` seulement :

| série | valeur |
|---|---|
| `shop:sli_availability:ratio_rate5m` | le SLI de disponibilité sur 5 minutes (requêtes bonnes / toutes les requêtes) |
| `shop:sli_availability:ratio_rate1h` | le même sur 1 heure |
| `shop:sli_latency:ratio_rate5m` | le SLI de latence sur 5 minutes (requêtes servies en {le} s au plus / toutes les requêtes) |
| `shop:slo_availability:target` | la cible, une constante : {target_value} |
| `shop:error_budget_remaining:ratio` | la part du budget d'erreur qui reste sur les 30 jours du SLO (1 quand aucune requête n'a échoué, 0 quand le budget est épuisé) |

Métriques : `shop_http_requests_total` (étiquettes `vhost`, `path`, `code`) et l'histogramme
`shop_http_request_duration_seconds` (étiquette `vhost` ; l'une de ses bornes `le` est votre seuil). Vérifiez vos
règles avec `promtool check rules`, puis sur la page *Status → Rules* de `http://slo:9090/`. Chaque série est
comparée à l'expression de la solution à l'instant de sa dernière évaluation.
""",
    """
**Solution.** `/etc/prometheus/rules/shop-slo.yml` on `slo`:

```
{rules}```

and in `/etc/prometheus/prometheus.yml`:

        rule_files:
          - /etc/prometheus/rules/shop-slo.yml

then `systemctl reload prometheus`. With about {err:.3%} of 5xx answers, about {left:.0%} of the budget is left
(it moves with the real errors).
""": """
**Solution.** `/etc/prometheus/rules/shop-slo.yml` sur `slo` :

```
{rules}```

et dans `/etc/prometheus/prometheus.yml` :

        rule_files:
          - /etc/prometheus/rules/shop-slo.yml

puis `systemctl reload prometheus`. Avec environ {err:.3%} de réponses 5xx, il reste environ {left:.0%} du budget
(la valeur bouge avec les erreurs réelles).
""",
    "availability SLI over 5 minutes": "SLI de disponibilité sur 5 minutes",
    "availability SLI over 1 hour": "SLI de disponibilité sur 1 heure",
    "latency SLI over 5 minutes": "SLI de latence sur 5 minutes",
    "target of the SLO": "cible du SLO",
    "error budget left over 30 days": "budget d'erreur restant sur 30 jours",
    "the five recording rules loaded and healthy": "les cinq règles d'enregistrement chargées et en bonne santé",
    "Part 5 — Alerting on the error budget": "Partie 5 — Alerter sur le budget d'erreur",
    "Multi-window, multi-burn-rate alerts": "Alertes multifenêtres et multitaux de consommation",
    """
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
""": """
Section @@ref:burn@@. L'API des commandes a un SLO de disponibilité de **99,9 %** sur 30 jours. Sur `alerting`,
écrivez `/etc/prometheus/rules/orders-slo.yml`, listez-le sous `rule_files` et rechargez Prometheus :

1. des règles d'enregistrement `orders:error_ratio:rate<fenêtre>` (`rate5m`, `rate30m`, `rate1h`, `rate2h`,
   `rate6h`, `rate1d`, `rate3d`) : la proportion des réponses 5xx parmi toutes les réponses de
   `orders_http_requests_total` (étiquette `code`) sur cette fenêtre ; le fichier doit fonctionner seul (aucune
   règle d'un autre fichier) ;
2. deux règles d'alerte nommées `OrdersErrorBudgetBurn`, avec les étiquettes `slo: orders-availability` et
   `severity: page` pour la première, `severity: ticket` pour la seconde, suivant le tableau de la section
   @@ref:burn@@ (page : 1 h et 5 min au-dessus de 14,4 fois le budget, ou 6 h et 30 min au-dessus de 6 fois ;
   ticket : 1 jour et 2 h au-dessus de 3 fois, ou 3 jours et 6 h au-dessus d'une fois) ; `for` de 5 minutes au
   plus pour l'alerte page ;
3. une annotation `runbook_url: http://obs/runbooks/orders-availability.html` sur les deux, et un `summary`.

Vérifiez le fichier avec `promtool check rules`. Les états *Dégrader* / *Réparer l'API des commandes* vous
permettent de voir l'alerte page passer en pending, puis en firing sur `http://alerting:9090/alerts` (comptez 20 à
30 minutes). L'évaluation lance `promtool test rules` sur votre fichier avec sept scénarios de trafic synthétique
(un mois sans incident, une panne de 30 minutes, une consommation moyenne, une consommation lente, un pic d'une
minute…), et lit les règles chargées.
""",
    """
**Hint 1.** The table of the windows and an alert with its two conditions are in section @@ref:burn@@;
the file of recording rules, and `rule_files`, in section @@ref:slo@@.
""": """
**Indice 1.** Le tableau des fenêtres et une alerte avec ses deux conditions sont dans la section
@@ref:burn@@ ; le fichier de règles d'enregistrement, et `rule_files`, dans la section @@ref:slo@@.
""",
    """
**Hint 2.**

- In a condition, the two windows are joined by `and`, inside parentheses; the two conditions of an alert
  by `or`: without it, `promtool check rules` answers `parse error: unexpected "("`.
- `promtool check rules` accepts a misspelled series (`rate5M`): the alert would then never fire. Ask for
  each name with `promtool query instant http://localhost:9090 orders:error_ratio:rate5m`: a healthy API
  gives 0, not an empty answer.
- The long window alone would keep the page firing long after the end of an outage: the short one ends it.
- After the reload, `http://alerting:9090/alerts` must show two alerts of the same name; only their labels
  differ.
""": """
**Indice 2.**

- Dans une condition, les deux fenêtres sont jointes par `and`, entre parenthèses ; les deux conditions
  d'une alerte par `or` : sans lui, `promtool check rules` répond `parse error: unexpected "("`.
- `promtool check rules` accepte une série mal orthographiée (`rate5M`) : l'alerte ne se déclencherait
  alors jamais. Demandez chaque nom avec
  `promtool query instant http://localhost:9090 orders:error_ratio:rate5m` : une API en bonne santé donne
  0, pas une réponse vide.
- La fenêtre longue seule laisserait l'alerte active longtemps après la fin d'une panne : c'est la courte
  qui l'arrête.
- Après le rechargement, `http://alerting:9090/alerts` doit montrer deux alertes de même nom ; seules
  leurs étiquettes diffèrent.
""",
    """
**Hint 3.** On `alerting`, `/etc/prometheus/rules/orders-slo.yml`:

```
{rules}```

at the end of `/etc/prometheus/prometheus.yml`:

```
rule_files:
  - /etc/prometheus/rules/orders-slo.yml
```

then `systemctl reload prometheus`.
""": """
**Indice 3.** Sur `alerting`, `/etc/prometheus/rules/orders-slo.yml` :

```
{rules}```

à la fin de `/etc/prometheus/prometheus.yml` :

```
rule_files:
  - /etc/prometheus/rules/orders-slo.yml
```

puis `systemctl reload prometheus`.
""",
    """
**Solution.** `/etc/prometheus/rules/orders-slo.yml` on `alerting`:

```
{rules}```

and `rule_files: [/etc/prometheus/rules/orders-slo.yml]` in `/etc/prometheus/prometheus.yml`, then
`systemctl reload prometheus`. What the scenarios prove: *quiet* (0.05 % of errors for 3 days: nothing),
*outage* (5 % for 30 min after 7 h of health: the page fires before the end), *outage_early* (no page yet
8 min after its start: the long window), *outage_over* (no page any more 15 min after its end: the short
window), *medium* (1 % for 6 h: only the 6 h / 30 min pair pages), *slow* (0.4 % for a day and a half: a
ticket, never a page), *spike* (1 minute at 30 %: no page).
""": """
**Solution.** `/etc/prometheus/rules/orders-slo.yml` sur `alerting` :

```
{rules}```

et `rule_files: [/etc/prometheus/rules/orders-slo.yml]` dans `/etc/prometheus/prometheus.yml`, puis
`systemctl reload prometheus`. Ce que prouvent les scénarios : *quiet* (0,05 % d'erreurs pendant 3 jours : rien),
*outage* (5 % pendant 30 min après 7 h sans incident : l'alerte page se déclenche avant la fin), *outage_early*
(pas d'alerte page 8 min après son début : la fenêtre longue), *outage_over* (plus rien 15 min après sa fin : la fenêtre
courte), *medium* (1 % pendant 6 h : seule la paire 6 h / 30 min déclenche l'alerte page), *slow* (0,4 % pendant
un jour et demi : un ticket, jamais d'alerte page), *spike* (1 minute à 30 % : pas d'alerte page).
""",
    "the page and the ticket loaded in Prometheus": "les alertes page et ticket chargées dans Prometheus",
    "runbook link and label slo": "lien du runbook et étiquette slo",
    "an outage pages": "une panne déclenche l'alerte page",
    "the page waits for the long window": "l'alerte page attend la fenêtre longue",
    "the page ends soon after the outage": "l'alerte page cesse peu après la panne",
    "a medium burn pages (6 h / 30 min)": "une consommation moyenne déclenche l'alerte page (6 h / 30 min)",
    "a slow burn opens a ticket, not a page": "une consommation lente ouvre un ticket, pas d'alerte page",
    "a healthy service raises nothing": "un service sain ne déclenche rien",
    "a one-minute spike does not page": "un pic d'une minute ne déclenche pas l'alerte page",
    "Part 6 — Tracing the store": "Partie 6 — Tracer le magasin",
    "Trace the store and find the slow span": "Tracer le magasin et trouver le span lent",
    """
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
""": """
Sections @@ref:tracing@@ et @@ref:collector@@. Sur `store`, un passage en caisse
(`GET http://store:8080/checkout`) traverse trois services : `frontend` appelle `cart`, qui appelle `payment`.
Chacun est une unité `store-<service>` qui lit ses réglages dans `/etc/store/<service>.env` (les variables
`OTEL_*` du SDK, puis des réglages du service). Pour l'instant ils n'exportent rien, et un passage en caisse prend
plus d'une demi-seconde.

1. Écrivez `/etc/otelcol/config.yaml` : un récepteur `otlp` qui n'écoute que sur l'adresse de bouclage
   (`127.0.0.1:4317` et `127.0.0.1:4318`), les processeurs `memory_limiter` et `transform`, ce dernier fixant
   l'attribut de ressource `deployment.environment.name` à `{environment}`, un exporteur `otlp_grpc` vers Jaeger
   sur `obs:4317` (sans TLS) qui regroupe ses données en lots, et le pipeline `traces`. Vérifiez-le avec
   `otelcol validate`, démarrez le collecteur et faites-le démarrer au boot.
2. Faites en sorte que les trois services exportent leurs spans vers le collecteur, en HTTP avec l'encodage JSON
   (le seul qu'ils parlent), et redémarrez-les.
3. Dans Jaeger (`http://obs:16686/` depuis `pc`), un passage en caisse doit former **une seule** trace à travers
   les trois services : l'un d'eux ne propage pas le contexte comme les autres. Corrigez-le.
4. Lisez la chronologie d'un passage en caisse : un span prend l'essentiel du temps. Donnez ci-dessous son service
   et son nom, puis trouvez le réglage de ce service qui le rend lent (chaque réglage est décrit dans le fichier,
   avec ses deux valeurs) et donnez-lui son autre valeur, pour qu'un passage en caisse prenne nettement moins de
   300 ms.
""",
    """
**Hint 1.** The file of the collector is in section @@ref:collector@@; the `OTEL_*` variables and the
propagation in section @@ref:tracing@@. The comments of `/etc/store/*.env` describe the settings of each
service.
""": """
**Indice 1.** Le fichier du collecteur est dans la section @@ref:collector@@ ; les variables `OTEL_*` et
la propagation dans la section @@ref:tracing@@. Les commentaires de `/etc/store/*.env` décrivent les
réglages de chaque service.
""",
    """
**Hint 2.**

- `otelcol validate --config=/etc/otelcol/config.yaml` names what the pipeline uses without declaring it
  (`references processor "…" which is not configured`). It says nothing of a missing `tls:`; the journal
  of `otelcol` then has `first record does not look like a TLS handshake`.
- A service reads its file at its start: restart its unit after each change. As long as
  `journalctl -u store-cart` says `spans are not exported`, its exporter is still `none`.
- A checkout cut in several traces: `grep PROPAGATORS /etc/store/*.env` shows the service that does not
  speak like the two others.
- A span lasts as long as what it waits for: the slow one is long and has no long span under it.
""": """
**Indice 2.**

- `otelcol validate --config=/etc/otelcol/config.yaml` nomme ce que le pipeline utilise sans le déclarer
  (`references processor "…" which is not configured`). Il ne dit rien d'un `tls:` manquant ; le journal
  d'`otelcol` contient alors `first record does not look like a TLS handshake`.
- Un service lit son fichier à son démarrage : redémarrez son unité après chaque modification. Tant que
  `journalctl -u store-cart` dit `spans are not exported`, son exporteur est encore `none`.
- Un passage en caisse coupé en plusieurs traces : `grep PROPAGATORS /etc/store/*.env` montre le service
  qui ne parle pas comme les deux autres.
- Un span dure aussi longtemps que ce qu'il attend : le span lent est long et n'a aucun span long sous
  lui.
""",
    """
**Hint 3.** On `store`, `/etc/otelcol/config.yaml`:

```
{conf}```

then:

```
systemctl enable otelcol
systemctl restart otelcol
```

In **each** of the three files `/etc/store/<service>.env`, these lines (the first two replace those of the
file, the third one is new; the protocol stays `http/json`):

```
OTEL_TRACES_EXPORTER=otlp
OTEL_PROPAGATORS=tracecontext
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

then `systemctl restart store-frontend store-cart store-payment`. Read the slow span in Jaeger **now**.
The fast value of every setting is below: correct the one that has its other value, then restart the three
services again.

- `frontend.env`: `RECOMMENDATIONS_FETCH=deferred`
- `cart.env`: `CART_QUERY_PLAN=index`, `PRICE_CACHE=on`
- `payment.env`: `FRAUD_CHECK=async`, `VAULT_POOL_SIZE=8`
""": """
**Indice 3.** Sur `store`, `/etc/otelcol/config.yaml` :

```
{conf}```

puis :

```
systemctl enable otelcol
systemctl restart otelcol
```

Dans **chacun** des trois fichiers `/etc/store/<service>.env`, ces lignes (les deux premières remplacent
celles du fichier, la troisième est nouvelle ; le protocole reste `http/json`) :

```
OTEL_TRACES_EXPORTER=otlp
OTEL_PROPAGATORS=tracecontext
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

puis `systemctl restart store-frontend store-cart store-payment`. Lisez **maintenant** le span lent dans
Jaeger. La valeur rapide de chaque réglage est ci-dessous : corrigez celui qui a son autre valeur, puis
redémarrez encore les trois services.

- `frontend.env` : `RECOMMENDATIONS_FETCH=deferred`
- `cart.env` : `CART_QUERY_PLAN=index`, `PRICE_CACHE=on`
- `payment.env` : `FRAUD_CHECK=async`, `VAULT_POOL_SIZE=8`
""",
    """
**Solution.** `/etc/otelcol/config.yaml`:

```
{conf}```

then `systemctl enable otelcol; systemctl restart otelcol`. In each `/etc/store/<service>.env`:
`OTEL_TRACES_EXPORTER=otlp` and `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318`
(`OTEL_EXPORTER_OTLP_PROTOCOL=http/json` stays); in `/etc/store/{faulty}.env`, `OTEL_PROPAGATORS=tracecontext`
instead of `b3`. The slow span is `{span}` of `{service}`: in `/etc/store/{service}.env`,
`{setting}={fast}` instead of `{slow}`. Then
`systemctl restart store-frontend store-cart store-payment`.
""": """
**Solution.** `/etc/otelcol/config.yaml` :

```
{conf}```

puis `systemctl enable otelcol; systemctl restart otelcol`. Dans chaque `/etc/store/<service>.env` :
`OTEL_TRACES_EXPORTER=otlp` et `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318`
(`OTEL_EXPORTER_OTLP_PROTOCOL=http/json` reste) ; dans `/etc/store/{faulty}.env`, `OTEL_PROPAGATORS=tracecontext`
au lieu de `b3`. Le span lent est `{span}` de `{service}` : dans `/etc/store/{service}.env`,
`{setting}={fast}` au lieu de `{slow}`. Puis
`systemctl restart store-frontend store-cart store-payment`.
""",
    """
**Questions.**

- the service of the slow span: @@{slow_service:[a-z]*}@@
- the name of the slow span (as Jaeger shows it): @@{slow_span:.*}@@
""": """
**Questions.**

- le service du span lent : @@{slow_service:[a-z]*}@@
- le nom du span lent (tel que Jaeger l'affiche) : @@{slow_span:.*}@@
""",
    """
**Hint 1.** In Jaeger, open a checkout of the `frontend`, made before you change the setting. The column
*Service & Operation* of the timeline gives the service, then the name of each span: take the line of the
long bar that has no long bar under it.
""": """
**Indice 1.** Dans Jaeger, ouvrez un passage en caisse du `frontend`, fait avant de changer le réglage. La
colonne *Service & Operation* de la chronologie donne le service, puis le nom de chaque span : prenez la
ligne de la longue barre qui n'a aucune longue barre sous elle.
""",
    "collector valid, running and enabled": "collecteur valide, en marche et activé",
    "traces of the frontend in Jaeger": "traces du frontend dans Jaeger",
    "spans of cart and payment in Jaeger": "spans de cart et de payment dans Jaeger",
    "deployment.environment.name set by the collector": "deployment.environment.name fixé par le collecteur",
    "one trace through the three services": "une seule trace à travers les trois services",
    "the slow span found": "le span lent trouvé",
    "the slow setting fixed": "le réglage lent corrigé",
    "Bonus — Routing the SLO alerts": "Bonus — Router les alertes SLO",
    "Bonus: route and inhibit the SLO alerts": "Bonus : router et inhiber les alertes SLO",
    """
Section @@ref:alertmanager@@. On `alerting`, write `/etc/prometheus/alertmanager.yml`:

1. alerts with `severity="page"` go to a receiver `oncall`, those with `severity="ticket"` to a receiver `team`:
   webhooks `http://pc:8080/hook/oncall` and `http://pc:8080/hook/team` (the receiver on `pc` lists what it got
   at `http://pc:8080/`);
2. alerts are grouped by `alertname` and `slo`, with a `group_wait` of 10 seconds;
3. while a page fires, the tickets of the **same** `slo` are not sent.

Check it with `amtool check-config`, then restart Alertmanager. The evaluation asks `amtool` where a page and a
ticket go, then posts a page and a ticket of one SLO and a ticket of another one, and reads what the receiver
got.
""": """
Section @@ref:alertmanager@@. Sur `alerting`, écrivez `/etc/prometheus/alertmanager.yml` :

1. les alertes avec `severity="page"` vont à un destinataire `oncall`, celles avec `severity="ticket"` à un
   destinataire `team` : les webhooks `http://pc:8080/hook/oncall` et `http://pc:8080/hook/team` (le récepteur de
   `pc` liste ce qu'il a reçu sur `http://pc:8080/`) ;
2. les alertes sont regroupées par `alertname` et `slo`, avec un `group_wait` de 10 secondes ;
3. tant qu'une alerte page est déclenchée, les tickets du **même** `slo` ne sont pas envoyés.

Vérifiez le fichier avec `amtool check-config`, puis redémarrez Alertmanager. L'évaluation demande à `amtool` où
vont une alerte page et un ticket, puis envoie une alerte page et un ticket d'un même SLO et un ticket d'un autre
SLO, et lit ce que le récepteur a reçu.
""",
    """
**Hint 1.** Section @@ref:alertmanager@@ has a complete file with a route, two receivers and an
inhibition rule, and the commands of `amtool`.
""": """
**Indice 1.** La section @@ref:alertmanager@@ donne un fichier complet avec une route, deux destinataires
et une règle d'inhibition, et les commandes d'`amtool`.
""",
    """
**Hint 2.**

- `undefined receiver "…" used in route`: the route names a receiver that `receivers` does not declare;
  with such a file, Alertmanager does not start again.
- `amtool config routes test severity=ticket slo=x` asks the Alertmanager that is **running**. To try the
  file before the restart, add `--config.file=/etc/prometheus/alertmanager.yml`.
- `amtool check-config` accepts an inhibition rule without `equal`: a page then mutes the tickets of
  **every** SLO.
- Try it without waiting for Prometheus:
  `amtool --alertmanager.url=http://localhost:9093 alert add alertname=T1 severity=page slo=a`, the same
  with a ticket, then `… alert query -i` lists the alerts held back.
""": """
**Indice 2.**

- `undefined receiver "…" used in route` : la route nomme un destinataire que `receivers` ne déclare pas ;
  avec un tel fichier, Alertmanager ne redémarre pas.
- `amtool config routes test severity=ticket slo=x` interroge l'Alertmanager **en marche**. Pour essayer
  le fichier avant le redémarrage, ajoutez `--config.file=/etc/prometheus/alertmanager.yml`.
- `amtool check-config` accepte une règle d'inhibition sans `equal` : une alerte `page` fait alors taire
  les tickets de **tous** les SLO.
- Essayez sans attendre Prometheus :
  `amtool --alertmanager.url=http://localhost:9093 alert add alertname=T1 severity=page slo=a`, de même
  avec un ticket, puis `… alert query -i` donne la liste des alertes retenues.
""",
    """
**Hint 3.** On `alerting`, `/etc/prometheus/alertmanager.yml` (it replaces the one there):

```
{conf}```

then:

```
amtool check-config /etc/prometheus/alertmanager.yml
systemctl restart prometheus-alertmanager
```
""": """
**Indice 3.** Sur `alerting`, `/etc/prometheus/alertmanager.yml` (il remplace celui qui s'y trouve) :

```
{conf}```

puis :

```
amtool check-config /etc/prometheus/alertmanager.yml
systemctl restart prometheus-alertmanager
```
""",
    """
**Solution.** `/etc/prometheus/alertmanager.yml`:

```
{conf}```

then `systemctl restart prometheus-alertmanager`.
""": """
**Solution.** `/etc/prometheus/alertmanager.yml` :

```
{conf}```

puis `systemctl restart prometheus-alertmanager`.
""",
    "page to oncall, ticket to team": "alerte page vers oncall, ticket vers team",
    "notifications received on pc": "notifications reçues sur pc",
    "a page inhibits the tickets of its SLO": "une alerte page inhibe les tickets de son SLO",
    """
**Hint 1.** Section @@ref:slo@@ has the two SLIs, the formula of the budget left and a complete file of
recording rules. The bounds `le` of the histogram: `curl -s http://web:9102/metrics | grep bucket`.
""": """
**Indice 1.** La section @@ref:slo@@ donne les deux SLI, la formule du budget restant et un fichier de
règles d'enregistrement complet. Les bornes `le` de l'histogramme :
`curl -s http://web:9102/metrics | grep bucket`.
""",
    """
**Hint 2.**

- `rule_files:` is a key of the first level of `prometheus.yml`, at the left margin: indented, it gives
  `did not find expected '-' indicator`. `promtool check config /etc/prometheus/prometheus.yml` checks
  this file and its rules.
- `systemctl reload prometheus` says nothing when the file is wrong; the journal then has
  `Error reloading config`. If `http://slo:9090/api/v1/rules` answers `"groups":[]`, the file of rules is
  not listed.
- Write `sum(…)` on **both** sides of the division: without it Prometheus divides the series one by one,
  and each one gives 1.
- `le` is compared as a text: write it exactly as the metrics of `web` do, or the rule stays empty.
""": """
**Indice 2.**

- `rule_files:` est une clé du premier niveau de `prometheus.yml`, contre la marge gauche : indentée, elle
  donne `did not find expected '-' indicator`. `promtool check config /etc/prometheus/prometheus.yml`
  vérifie ce fichier et ses règles.
- `systemctl reload prometheus` ne dit rien quand le fichier est faux ; le journal contient alors
  `Error reloading config`. Si `http://slo:9090/api/v1/rules` répond `"groups":[]`, le fichier de règles
  n'est pas listé.
- Écrivez `sum(…)` des **deux** côtés de la division : sans `sum`, Prometheus divise les séries une à une,
  et chacune donne 1.
- `le` est comparé comme un texte : écrivez-le exactement comme dans les métriques de `web`, sinon la
  règle reste vide.
""",
    """
**Hint 3.** On `slo`, `/etc/prometheus/rules/shop-slo.yml`:

```
{rules}```

at the end of `/etc/prometheus/prometheus.yml`:

```
rule_files:
  - /etc/prometheus/rules/shop-slo.yml
```

then `systemctl reload prometheus`.
""": """
**Indice 3.** Sur `slo`, `/etc/prometheus/rules/shop-slo.yml` :

```
{rules}```

à la fin de `/etc/prometheus/prometheus.yml` :

```
rule_files:
  - /etc/prometheus/rules/shop-slo.yml
```

puis `systemctl reload prometheus`.
""",
}}
