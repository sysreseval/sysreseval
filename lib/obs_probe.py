#!/usr/bin/env python3
"""In-container probe of the observability lab (standard library only; copied into the machines by
`observability.install_probe`).  Every action prints one ASCII JSON line; SPEC is a base64url-encoded JSON
object.  What depends on the moment (the evaluation instant, the nonce of the marker requests) is drawn here,
in the container: the command line only depends on the lab data and on what the student typed.

    obs_probe.py logql SPEC     {"loki", "offset", "pairs": [{"id", "expr", "ref", "kind": "metric"|"log",
                                "range"}]}: each typed LogQL query and its reference evaluated by Loki at one same
                                instant (now - offset seconds); a log query is counted (sum(count_over_time(... [range])))
                                The answer has the shape of prom_probe.py compare: {"time", "results": {id: {"expr",
                                "ref"}}}, each a reduced answer {"resultType", "result"} or {"error", "errorType"}.
    obs_probe.py recorded SPEC  {"prom", "pairs": [{"id", "expr", "ref"}]}: each recorded series (expr) read, and
                                its reference evaluated, at the instant of the last evaluation of its rule
                                (max(timestamp(expr))), so that both see the same samples.  Same answer shape.
    obs_probe.py markers SPEC   {"loki", "selector", "requests": [{"url", "host"}], "append": {"file", "lines"},
                                "metrics": {"url", "names"}, "series": [selector...], "expect", "wait"}: a nonce is
                                drawn ("{nonce}" in the URLs and lines is replaced by it, "{ts}" in the lines by the
                                time "back" seconds ago, RFC 3339), the marker requests sent and the lines appended,
                                then Loki is asked until "expect" lines holding the nonce are found (or "wait"
                                seconds): the lines with their stream labels and timestamps, the label sets of the
                                streams of each "series" selector (last 10 minutes), and the samples of the metric
                                names before and after.
    obs_probe.py grafana SPEC   {"grafana", "user", "password", "uid", "prom", "loki", "variables", "refs": {title:
                                {"expr", "kind"}}}: the data sources (and their health), the dashboard of that uid
                                with its panels, and each panel query whose title has a reference evaluated with it,
                                at one instant, on Prometheus or Loki (variables replaced by the values given).
    obs_probe.py jaeger SPEC    {"url", "jaeger", "service", "count", "wait", "header", "attribute", "others"}: "count"
                                requests with a fresh nonce in the header, then the traces of "service" holding
                                spans with attribute=nonce, read from Jaeger's API v3, until all are there (or "wait"
                                seconds): their spans (service, name, kind, duration, parent) and the resource
                                attributes of each service; for "service" and each of "others", the number of its
                                traces in the window and the longest span of each name.
    obs_probe.py alloy SPEC     {"url"}: the components of a running Alloy and their health.
"""
import base64
import datetime
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HTTP_TIMEOUT = 6
MAX_SERIES = 60
MAX_EXPR = 2000
MAX_LINES = 50
MAX_TRACES = 20
POLL = 1.5


def decode_spec(text: str) -> dict:
    padded = text + "=" * (-len(text) % 4)
    spec = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("the spec is not an object")
    return spec


def http(url: str, data=None, method=None, headers=None, timeout=HTTP_TIMEOUT):
    """(status, body text) of one request; status 0 with the error text when nothing answered."""
    request = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data is not None and "Content-Type" not in request.headers:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            return answer.status, answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, str(getattr(e, "reason", e))


def get_json(url: str, headers=None):
    """(status, document or None, body) of a GET."""
    status, body = http(url, headers=headers)
    try:
        return status, json.loads(body), body
    except ValueError:
        return status, None, body


def rfc3339(t: float) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------------
# Prometheus and Loki instant queries (the reduced answers of prom_probe.py)
# ---------------------------------------------------------------------------


def reduce_answer(status: int, body: str) -> dict:
    if status == 0:
        return {"error": body[:200], "errorType": "unreachable"}
    try:
        doc = json.loads(body)
    except ValueError:
        return {"error": body[:300], "errorType": "not_json" if status == 200 else f"http_{status}"}
    if not isinstance(doc, dict) or doc.get("status") != "success":
        return {"error": str((doc or {}).get("error", body))[:300] if isinstance(doc, dict) else body[:200],
                "errorType": str(doc.get("errorType", "error")) if isinstance(doc, dict) else "error"}
    data = doc.get("data") or {}
    result = data.get("result")
    reduced = {"resultType": data.get("resultType"), "result": result}
    if isinstance(result, list) and len(result) > MAX_SERIES:
        reduced["result"], reduced["truncated"] = result[:MAX_SERIES], len(result)
    if data.get("resultType") == "streams" and isinstance(result, list):
        # a log query asked as an instant query: only the labels and the number of lines are kept
        reduced["result"] = [{"stream": s.get("stream"), "lines": len(s.get("values") or ())}
                             for s in result[:MAX_SERIES] if isinstance(s, dict)]
    return reduced


def instant_query(base: str, expr, at: float, path: str = "/api/v1/query") -> dict:
    if not isinstance(expr, str) or not expr.strip():
        return {"error": "empty expression", "errorType": "empty"}
    if len(expr) > MAX_EXPR:
        return {"error": "expression too long", "errorType": "too_long"}
    query = urllib.parse.urlencode({"query": expr, "time": f"{at:.3f}"})
    return reduce_answer(*http(f"{base.rstrip('/')}{path}?{query}"))


def loki_instant(loki: str, expr, at: float) -> dict:
    return instant_query(loki, expr, at, "/loki/api/v1/query")


def counted(expr: str, window: str) -> str:
    """A log query turned into one number: its lines over *window*."""
    return f"sum(count_over_time({expr.strip()} [{window}]))"


def logql(spec: dict) -> dict:
    at = time.time() - float(spec.get("offset", 30))
    loki = str(spec.get("loki", "http://127.0.0.1:3100"))
    results = {}
    for pair in spec.get("pairs", ()):
        if not isinstance(pair, dict) or "id" not in pair:
            continue
        expr, ref = pair.get("expr"), pair.get("ref")
        if pair.get("kind") == "log":
            window = str(pair.get("range", "5m"))
            expr = counted(expr, window) if isinstance(expr, str) and expr.strip() else expr
            ref = counted(ref, window) if isinstance(ref, str) and ref.strip() else ref
        results[str(pair["id"])] = {"expr": loki_instant(loki, expr, at), "ref": loki_instant(loki, ref, at)}
    return {"time": round(at, 3), "results": results}


def scalar_value(reduced: dict):
    """The one value of a reduced answer (None: an error, no series or several)."""
    result = reduced.get("result")
    if reduced.get("resultType") == "scalar" and isinstance(result, list) and len(result) == 2:
        values = [result[1]]
    elif isinstance(result, list):
        values = [s["value"][1] for s in result if isinstance(s, dict) and "value" in s]
    else:
        return None
    try:
        return float(values[0]) if len(values) == 1 else None
    except (TypeError, ValueError):
        return None


def recorded(spec: dict) -> dict:
    """Each recorded series read, and its reference evaluated, at the instant of its last evaluation."""
    prom = str(spec.get("prom", "http://127.0.0.1:9090"))
    now = time.time()
    results, instants = {}, {}
    for pair in spec.get("pairs", ()):
        if not isinstance(pair, dict) or "id" not in pair:
            continue
        expr = pair.get("expr")
        at = now
        if isinstance(expr, str) and expr.strip():
            stamp = scalar_value(instant_query(prom, f"max(timestamp({expr}))", now))
            if stamp is not None and now - 600 < stamp <= now:
                at = stamp
        instants[str(pair["id"])] = round(at, 3)
        results[str(pair["id"])] = {"expr": instant_query(prom, expr, at), "ref": instant_query(prom, pair.get("ref"), at)}
    return {"time": round(now, 3), "instants": instants, "results": results}


# ---------------------------------------------------------------------------
# marker lines awaited in Loki
# ---------------------------------------------------------------------------


def loki_lines(loki: str, query: str, start: float, end: float, limit: int = MAX_LINES):
    """[(stream labels, timestamp in seconds, line)] of a log query over [start, end], or an error text."""
    params = urllib.parse.urlencode({"query": query, "start": str(int(start * 1e9)), "end": str(int(end * 1e9)),
                                     "limit": str(limit), "direction": "forward"})
    status, doc, body = get_json(f"{loki.rstrip('/')}/loki/api/v1/query_range?{params}")
    if status != 200 or not isinstance(doc, dict):
        return f"{status}: {body[:200]}"
    lines = []
    for stream in ((doc.get("data") or {}).get("result") or ()):
        labels = stream.get("stream") or {}
        for value in stream.get("values") or ():
            if isinstance(value, list) and len(value) >= 2:
                lines.append((labels, int(value[0]) / 1e9, str(value[1])[:400]))
    return lines


def loki_series(loki: str, selector: str, start: float, end: float):
    params = urllib.parse.urlencode({"match[]": selector, "start": str(int(start * 1e9)), "end": str(int(end * 1e9))})
    status, doc, body = get_json(f"{loki.rstrip('/')}/loki/api/v1/series?{params}")
    if status != 200 or not isinstance(doc, dict):
        return f"{status}: {body[:200]}"
    return [s for s in (doc.get("data") or ())[:MAX_SERIES] if isinstance(s, dict)]


def metric_samples(url: str, names) -> dict:
    """{name{labels}: value} of the samples of *names* on a /metrics page ({} when it does not answer)."""
    status, body = http(url)
    samples = {}
    if status != 200:
        return samples
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        key, _, value = line.rpartition(" ")
        if any(key == n or key.startswith(n + "{") for n in names):
            try:
                samples[key] = float(value)
            except ValueError:
                pass
    return samples


def fill(text: str, nonce: str, ts: str) -> str:
    return str(text).replace("{nonce}", nonce).replace("{ts}", ts)


def markers(spec: dict) -> dict:
    nonce = secrets.token_hex(6)
    loki = str(spec.get("loki", "http://127.0.0.1:3100"))
    metrics = spec.get("metrics") or {}
    names = [str(n) for n in metrics.get("names") or ()]
    answer = {"nonce": nonce, "sent": [], "appended": 0}
    if names:
        answer["metrics_before"] = metric_samples(str(metrics.get("url")), names)
    t0 = time.time()
    back = float((spec.get("append") or {}).get("back", 0))
    ts = rfc3339(t0 - back)
    for req in spec.get("requests") or ():
        headers = {"Host": req["host"]} if req.get("host") else {}
        status, _ = http(fill(req.get("url", ""), nonce, ts), headers=headers)
        answer["sent"].append(status)
    append = spec.get("append") or {}
    if append.get("file") and append.get("lines"):
        try:
            with open(append["file"], "a", encoding="utf-8") as f:
                for line in append["lines"]:
                    f.write(fill(line, nonce, ts) + "\n")
                    answer["appended"] += 1
        except OSError as e:
            answer["append_error"] = str(e)[:200]
    expect = int(spec.get("expect", 1))
    deadline = t0 + float(spec.get("wait", 20))
    query = str(spec.get("selector", '{service_name=~".+"}')) + f' |= "{nonce}"'
    found = []
    while True:
        result = loki_lines(loki, query, t0 - back - 120, time.time() + 5)
        if isinstance(result, str):
            answer["loki_error"] = result
            found = []
        else:
            answer.pop("loki_error", None)
            found = result
        if len(found) >= expect or time.time() >= deadline:
            break
        time.sleep(POLL)
    answer["waited"] = round(time.time() - t0, 1)
    answer["lines"] = [{"labels": labels, "ts": round(t, 3), "line": line} for labels, t, line in found]
    answer["series"] = {}
    for selector in spec.get("series") or ():
        answer["series"][selector] = loki_series(loki, selector, time.time() - 600, time.time() + 5)
    if names:
        answer["metrics_after"] = metric_samples(str(metrics.get("url")), names)
    answer["t0"] = round(t0, 3)
    return answer


# ---------------------------------------------------------------------------
# Grafana
# ---------------------------------------------------------------------------


def substitute(expr: str, variables: dict) -> str:
    """$name, ${name}, ${name:...} and [[name]] replaced by the value of the variable."""
    for name, value in (variables or {}).items():
        expr = re.sub(r"\$\{" + re.escape(name) + r"(?::[^}]*)?\}", lambda m: value, expr)
        expr = re.sub(r"\[\[" + re.escape(name) + r"(?::[^\]]*)?\]\]", lambda m: value, expr)
        expr = re.sub(r"\$" + re.escape(name) + r"\b", lambda m: value, expr)
    return expr


def panel_list(dashboard: dict):
    """Every panel of a dashboard, those of the rows included."""
    panels = []
    for panel in dashboard.get("panels") or ():
        if not isinstance(panel, dict):
            continue
        panels.append(panel)
        panels.extend(p for p in panel.get("panels") or () if isinstance(p, dict))
    return panels


def ds_uid(datasource):
    if isinstance(datasource, dict):
        return datasource.get("uid")
    return datasource if isinstance(datasource, str) else None


def panel_summary(panel: dict) -> dict:
    defaults = ((panel.get("fieldConfig") or {}).get("defaults") or {})
    steps = ((defaults.get("thresholds") or {}).get("steps") or [])
    return {"title": panel.get("title"), "type": panel.get("type"), "datasource": ds_uid(panel.get("datasource")),
            "unit": defaults.get("unit"),
            "thresholds": [{"value": s.get("value"), "color": s.get("color")} for s in steps if isinstance(s, dict)],
            "targets": [{"expr": t.get("expr"), "datasource": ds_uid(t.get("datasource")) or ds_uid(panel.get("datasource")),
                         "refId": t.get("refId")} for t in panel.get("targets") or () if isinstance(t, dict)]}


def grafana(spec: dict) -> dict:
    base = str(spec.get("grafana", "http://127.0.0.1:3000")).rstrip("/")
    token = base64.b64encode(f"{spec.get('user', 'admin')}:{spec.get('password', '')}".encode()).decode()
    auth = {"Authorization": f"Basic {token}"}
    answer = {}
    status, health, _ = get_json(f"{base}/api/health")
    answer["health"] = status
    status, sources, body = get_json(f"{base}/api/datasources", auth)
    answer["auth"] = status
    answer["datasources"] = []
    if status == 200 and isinstance(sources, list):
        for s in sources:
            if not isinstance(s, dict):
                continue
            item = {k: s.get(k) for k in ("uid", "name", "type", "url", "readOnly", "isDefault", "access")}
            hstatus, hdoc, _ = get_json(f"{base}/api/datasources/uid/{urllib.parse.quote(str(s.get('uid')))}/health",
                                        auth)
            item["health"] = (hdoc or {}).get("status") if isinstance(hdoc, dict) else None
            item["health_message"] = str((hdoc or {}).get("message", ""))[:200] if isinstance(hdoc, dict) else ""
            answer["datasources"].append(item)
    uid = urllib.parse.quote(str(spec.get("uid", "")))
    status, doc, _ = get_json(f"{base}/api/dashboards/uid/{uid}", auth)
    answer["dashboard_status"] = status
    if status != 200 or not isinstance(doc, dict):
        return answer
    meta, dashboard = doc.get("meta") or {}, doc.get("dashboard") or {}
    answer["meta"] = {k: meta.get(k) for k in ("provisioned", "provisionedExternalId", "folderTitle", "folderUid",
                                                "canSave")}
    answer["title"] = dashboard.get("title")
    answer["variables"] = [{"name": v.get("name"), "type": v.get("type"), "query": v.get("query"),
                            "datasource": ds_uid(v.get("datasource")), "includeAll": v.get("includeAll"),
                            "multi": v.get("multi")}
                           for v in ((dashboard.get("templating") or {}).get("list") or ()) if isinstance(v, dict)]
    panels = [panel_summary(p) for p in panel_list(dashboard)]
    answer["panels"] = panels
    refs = spec.get("refs") or {}
    variables = spec.get("variables") or {}
    at = time.time() - float(spec.get("offset", 15))
    answer["time"] = round(at, 3)
    results = {}
    for title, ref in refs.items():
        panel = next((p for p in panels if p.get("title") == title), None)
        exprs = [t.get("expr") for t in (panel or {}).get("targets", ()) if isinstance(t.get("expr"), str)]
        typed = substitute(exprs[0], variables) if exprs else ""
        if ref.get("kind") == "log":
            loki = str(spec.get("loki", ""))
            window = str(ref.get("range", "5m"))
            results[title] = {"expr": loki_instant(loki, counted(typed, window) if typed else "", at),
                              "ref": loki_instant(loki, counted(ref.get("expr", ""), window), at)}
        else:
            prom = str(spec.get("prom", ""))
            results[title] = {"expr": instant_query(prom, typed, at), "ref": instant_query(prom, ref.get("expr"), at)}
    answer["results"] = results
    return answer


# ---------------------------------------------------------------------------
# Jaeger
# ---------------------------------------------------------------------------


def otlp_attributes(items) -> dict:
    attributes = {}
    for item in items or ():
        if not isinstance(item, dict):
            continue
        value = item.get("value") or {}
        for kind in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if kind in value:
                attributes[str(item.get("key"))] = value[kind]
                break
    return attributes


def json_documents(body: str):
    """The JSON documents of an answer: one, or one per line (a streamed answer of the gRPC gateway)."""
    try:
        return [json.loads(body)]
    except ValueError:
        docs = []
        for line in body.splitlines():
            line = line.strip()
            if line:
                try:
                    docs.append(json.loads(line))
                except ValueError:
                    pass
        return docs


def jaeger_spans(jaeger: str, service: str, start: float, end: float, limit: int = MAX_TRACES):
    """[span dict] of the traces of *service* started in [start, end] (Jaeger API v3), or an error text."""
    params = urllib.parse.urlencode({"query.service_name": service, "query.start_time_min": rfc3339(start),
                                     "query.start_time_max": rfc3339(end), "query.search_depth": str(limit)})
    status, body = http(f"{jaeger.rstrip('/')}/api/v3/traces?{params}")
    if status == 404:
        return []
    if status != 200:
        return f"{status}: {body[:200]}"
    spans = []
    for doc in json_documents(body):
        result = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(result, dict):
            continue
        for rs in result.get("resourceSpans") or ():
            resource = otlp_attributes((rs.get("resource") or {}).get("attributes"))
            for ss in rs.get("scopeSpans") or ():
                for s in ss.get("spans") or ():
                    try:
                        duration = (int(s.get("endTimeUnixNano", 0)) - int(s.get("startTimeUnixNano", 0))) / 1e6
                        start_ns = int(s.get("startTimeUnixNano", 0))
                    except (TypeError, ValueError):
                        duration, start_ns = 0.0, 0
                    spans.append({"trace": s.get("traceId"), "span": s.get("spanId"),
                                  "parent": s.get("parentSpanId") or "", "name": s.get("name"),
                                  "kind": s.get("kind"), "service": resource.get("service.name"),
                                  "ms": round(duration, 1), "start": start_ns,
                                  "attributes": otlp_attributes(s.get("attributes")), "resource": resource})
    return spans


def jaeger(spec: dict) -> dict:
    nonce = secrets.token_hex(6)
    header = str(spec.get("header", "X-SRE-Probe"))
    attribute = str(spec.get("attribute", "sre.probe"))
    service = str(spec.get("service", "frontend"))
    base = str(spec.get("jaeger", "http://127.0.0.1:16686"))
    count = int(spec.get("count", 4))
    t0 = time.time()
    answer = {"nonce": nonce, "sent": []}
    for _ in range(count):
        status, _ = http(str(spec.get("url", "")), headers={header: nonce}, timeout=10)
        answer["sent"].append(status)
    deadline = t0 + float(spec.get("wait", 25))
    traces = {}
    while True:
        spans = jaeger_spans(base, service, t0 - 5, time.time() + 5)
        if isinstance(spans, str):
            answer["jaeger_error"] = spans
            spans = []
        else:
            answer.pop("jaeger_error", None)
        marked = {s["trace"] for s in spans if str(s["attributes"].get(attribute, "")) == nonce}
        traces = {t: [s for s in spans if s["trace"] == t] for t in marked}
        if len(traces) >= count or time.time() >= deadline:
            break
        time.sleep(POLL)
    answer["waited"] = round(time.time() - t0, 1)
    answer["traces"] = [{"trace": t, "spans": [{k: s[k] for k in ("span", "parent", "name", "kind", "service", "ms")}
                                               for s in sorted(spans, key=lambda x: x["start"])]}
                        for t, spans in sorted(traces.items())]
    resources = {}
    for spans in traces.values():
        for s in spans:
            resources.setdefault(str(s["service"]), s["resource"])
    answer["resources"] = resources
    answer["others"] = {}
    for other in [service] + [str(x) for x in spec.get("others") or ()]:
        spans = jaeger_spans(base, other, t0 - 5, time.time() + 5)
        if not isinstance(spans, list):
            answer["others"][other] = spans
            continue
        longest = {}
        for s in spans:
            if s["service"] == other:
                longest[s["name"]] = max(longest.get(s["name"], 0.0), s["ms"])
        answer["others"][other] = {"traces": len({s["trace"] for s in spans}), "max_ms": longest}
    return answer


# ---------------------------------------------------------------------------
# Alloy
# ---------------------------------------------------------------------------


def alloy(spec: dict) -> dict:
    base = str(spec.get("url", "http://127.0.0.1:12345")).rstrip("/")
    status, doc, body = get_json(f"{base}/api/v0/web/components")
    if status != 200 or not isinstance(doc, list):
        return {"status": status, "error": body[:200]}
    components = []
    for c in doc:
        if isinstance(c, dict):
            health = c.get("health") or {}
            components.append({"id": c.get("localID") or c.get("id"), "name": c.get("name"),
                               "health": health.get("state"), "message": str(health.get("message", ""))[:200]})
    return {"status": status, "components": components}


ACTIONS = {"logql": logql, "recorded": recorded, "markers": markers, "grafana": grafana, "jaeger": jaeger,
           "alloy": alloy}


def main(argv) -> int:
    if len(argv) < 2 or argv[1] not in ACTIONS:
        print(f"usage: obs_probe.py {'|'.join(ACTIONS)} SPEC", file=sys.stderr)
        return 2
    try:
        spec = decode_spec(argv[2]) if len(argv) > 2 else {}
        answer = ACTIONS[argv[1]](spec)
        code = 0
    except (ValueError, IndexError, TypeError, KeyError) as e:
        answer, code = {"error": f"bad spec: {e}"[:200]}, 2
    print(json.dumps(answer, sort_keys=True, ensure_ascii=True))
    return code


if __name__ == "__main__":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    sys.exit(main(sys.argv))
