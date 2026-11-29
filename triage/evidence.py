"""What the model gets to see about an incident: the incident itself, a sample of its alerts with their
content, what else happened on the same agent around that time, the history of the source IP, and the
verdicts of earlier similar incidents. All read-only queries against the indexer."""

from datetime import timedelta

from . import alerts as A
from .indexer import IndexerError

# Alert fields used as evidence. 'data' and 'full_log' hold the actual log content the decision depends on
# (command lines, file paths, user names); they are cut to MAX_TEXT and pseudonymized before sending.
EVIDENCE_FIELDS = ["@timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id",
                   "rule.mitre.technique", "rule.firedtimes", "agent.id", "agent.name", "agent.ip",
                   "manager.name", "decoder.name", "location", "predecoder.hostname", "predecoder.program_name",
                   "data", "syscheck.path", "syscheck.event", "syscheck.changed_attributes",
                   "syscheck.uname_after", "full_log"]
MAX_TEXT = 400        # characters per value
MAX_DATA_KEYS = 40
MAX_IDS = 100


def _cut(v):
    if isinstance(v, str) and len(v) > MAX_TEXT:
        return v[:MAX_TEXT] + "...[cut]"
    return v


def _flatten(d, prefix="", out=None):
    out = {} if out is None else out
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            _flatten(v, key + ".", out)
        elif len(out) < MAX_DATA_KEYS:
            out[key] = _cut(v if not isinstance(v, list) else [_cut(x) for x in v[:10]])
    return out


def _alert_view(src):
    view = {}
    for f in ("@timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id",
              "rule.mitre.technique", "rule.firedtimes", "agent.name", "agent.ip", "decoder.name", "location",
              "predecoder.program_name", "syscheck.path", "syscheck.event", "syscheck.changed_attributes",
              "syscheck.uname_after", "full_log"):
        v = A.get(src, f)
        if v not in (None, "", [], {}):
            view[f] = _cut(v)
    data = A.get(src, "data")
    if isinstance(data, dict) and data:
        view["data"] = _flatten(data)
    return view


def sample_alerts(ix, cfg, doc, n):
    """Up to n alerts of the incident: one per rule first (so every rule is represented), then the rest by
    time, first and last included."""
    ids = list(doc.get("alert_ids", []))[:MAX_IDS]
    if not ids:
        return [], []
    r = ix.search(cfg["alerts_index"], {"size": len(ids), "_source": EVIDENCE_FIELDS,
                                        "query": {"ids": {"values": ids}}})
    hits = sorted(r.get("hits", {}).get("hits", []), key=lambda h: str(A.get(h["_source"], "@timestamp", "")))
    chosen, seen_rules = [], set()
    for h in hits:
        rid = A.get(h["_source"], "rule.id")
        if rid not in seen_rules and len(chosen) < n:
            seen_rules.add(rid)
            chosen.append(h)
    for h in ([hits[-1]] if hits else []) + hits:
        if len(chosen) >= n:
            break
        if h not in chosen:
            chosen.append(h)
    chosen.sort(key=lambda h: str(A.get(h["_source"], "@timestamp", "")))
    return [_alert_view(h["_source"]) for h in chosen], [h["_source"] for h in chosen]


def agent_activity(ix, cfg, doc):
    """Other alerts on the same agent from 1 hour before to 15 minutes after the incident (any level)."""
    start = A.parse_ts(doc["first_seen"]) - timedelta(hours=1)
    end = A.parse_ts(doc["last_seen"]) + timedelta(minutes=15)
    r = ix.search(cfg["alerts_index"], {
        "size": 0, "track_total_hits": True,
        "query": {"bool": {"filter": [{"term": {"agent.id": doc["agent"]["id"]}},
                                      {"range": {"@timestamp": {"gte": A.iso(start), "lte": A.iso(end)}}}],
                           "must_not": [{"ids": {"values": list(doc.get("alert_ids", []))[:MAX_IDS]}}]}},
        "aggs": {"rules": {"terms": {"field": "rule.description", "size": 10}}},
    })
    total = r.get("hits", {}).get("total", {})
    buckets = r.get("aggregations", {}).get("rules", {}).get("buckets", [])
    return {"window": f"{A.iso(start)} to {A.iso(end)}",
            "other_alerts": total.get("value", 0) if isinstance(total, dict) else total,
            "top_rules": [{"rule": b["key"], "count": b["doc_count"]} for b in buckets]}


def source_history(ix, cfg, doc, now):
    """The source IP over the last 7 days: how many alerts, on which agents, since when."""
    ip = doc.get("src_ip")
    if not ip:
        return None
    since = now - timedelta(days=7)
    r = ix.search(cfg["alerts_index"], {
        "size": 1, "track_total_hits": True, "_source": ["@timestamp"],
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": A.iso(since)}}}],
                           "should": [{"term": {"data.srcip": ip}}, {"term": {"data.src_ip": ip}}],
                           "minimum_should_match": 1}},
        "aggs": {"agents": {"terms": {"field": "agent.name", "size": 10}}},
    })
    hits = r.get("hits", {})
    total = hits.get("total", {})
    first = A.get(hits.get("hits", [{}])[0], "_source.@timestamp") if hits.get("hits") else None
    return {"alerts_last_7_days": total.get("value", 0) if isinstance(total, dict) else total,
            "first_seen_in_7_days": first,
            "agents": [b["key"] for b in r.get("aggregations", {}).get("agents", {}).get("buckets", [])]}


def _optional(fn, *args):
    """Context queries are extras: if the indexer rejects one (e.g. a field is not aggregatable in this
    template), the incident is still analysed without it. Outages (status 0 / 5xx) still raise."""
    try:
        return fn(*args)
    except IndexerError as e:
        if e.status == 0 or e.status >= 500:
            raise
        return {"unavailable": f"query rejected (HTTP {e.status})"}


def gather(ix, store, cfg, doc, now):
    """Returns (evidence_for_the_model, raw_alerts). Nothing here is masked yet."""
    llm = cfg["llm"]
    views, raw = sample_alerts(ix, cfg, doc, llm["max_sample_alerts"])
    incident = {k: doc.get(k) for k in ("incident_id", "category", "src_ip", "first_seen", "last_seen",
                                       "alert_count", "max_level", "severity", "summary", "rules", "mitre",
                                       "users")}
    incident["agent"] = {"name": doc["agent"].get("name"), "ip": doc["agent"].get("ip")}
    past = _optional(store.past_verdicts, doc["agent"]["id"], doc["category"], doc["incident_id"])
    past = past if isinstance(past, list) else []
    ev = {
        "incident": incident,
        "sample_alerts": views,
        "sample_note": f"{len(views)} of {doc.get('alert_count', len(views))} alerts shown",
        "agent_activity_around": _optional(agent_activity, ix, cfg, doc),
        "source_ip_history": _optional(source_history, ix, cfg, doc, now),
        "earlier_verdicts_same_agent_and_kind": [
            {"when": p.get("last_seen"), "summary": p.get("summary"),
             "verdict": A.get(p, "ai.verdict"), "confidence": A.get(p, "ai.confidence")} for p in past],
    }
    return ev, raw
