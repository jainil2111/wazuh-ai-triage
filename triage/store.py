"""Where incidents and the service state live in the indexer."""

from . import alerts as A
from .correlate import Incident

STATE_ID = "service"

# Single-node lab indexer: 1 shard, no replicas (a replica could never be placed and the index would stay yellow)
_SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0}

INCIDENTS_INDEX = {
    "settings": {"index": _SETTINGS},
    "mappings": {
        "dynamic": True,
        "properties": {
            "schema": {"type": "integer"},
            "incident_id": {"type": "keyword"},
            "status": {"type": "keyword"},
            "agent": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"},
                                     "ip": {"type": "keyword"}}},
            "category": {"type": "keyword"},
            "src_ip": {"type": "keyword"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "alert_count": {"type": "integer"},
            "max_level": {"type": "integer"},
            "severity": {"type": "keyword"},
            "summary": {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 512}}},
            "rules": {"properties": {"id": {"type": "keyword"}, "description": {"type": "text"},
                                     "level": {"type": "integer"}, "count": {"type": "integer"}}},
            "mitre": {"properties": {"ids": {"type": "keyword"}, "tactics": {"type": "keyword"}}},
            "users": {"type": "keyword"},
            "alert_ids": {"type": "keyword"},
            "ai": {"properties": None},     # AI_MAPPING below, also added to indices created by older versions
            "created_at": {"type": "date"},
            "updated_at": {"type": "date"},
        },
    },
}

AI_MAPPING = {
    "state": {"type": "keyword"},            # pending (no field yet) | done | deferred | error | failed | skipped
    "verdict": {"type": "keyword"},          # true_positive | false_positive | needs_review
    "confidence": {"type": "float"},
    "summary": {"type": "text"},
    "reasoning": {"type": "text"},
    "key_evidence": {"type": "text"},
    "recommended_actions": {"type": "text"},
    "disagreement": {"type": "boolean"},
    "guardrails": {"type": "text"},
    "analyst": {"properties": {"model": {"type": "keyword"}, "verdict": {"type": "keyword"},
                               "confidence": {"type": "float"}}},
    "judge": {"properties": {"model": {"type": "keyword"}, "agrees": {"type": "boolean"},
                             "verdict": {"type": "keyword"}, "confidence": {"type": "float"},
                             "notes": {"type": "text"}}},
    "pending_analyst": {"type": "object", "enabled": False},   # kept while waiting for the judge's budget
    "attempts": {"type": "integer"},
    "next_try": {"type": "date"},
    "error": {"type": "text"},
    "triaged_at": {"type": "date"},
    "prompt_version": {"type": "keyword"},
    "tokens": {"type": "integer"},
    "pseudonymized": {"type": "boolean"},
}
INCIDENTS_INDEX["mappings"]["properties"]["ai"] = {"properties": AI_MAPPING}

STATE_INDEX = {
    "settings": {"index": _SETTINGS},
    "mappings": {"dynamic": False, "properties": {"last_run": {"type": "date"}, "last_ok": {"type": "date"}}},
}


class Store:
    def __init__(self, indexer, cfg):
        self.ix = indexer
        self.cfg = cfg

    def setup(self):
        self.ix.ensure_index(self.cfg["incidents_index"], INCIDENTS_INDEX)
        self.ix.ensure_index(self.cfg["state_index"], STATE_INDEX)
        # Adding fields to an existing mapping is allowed and idempotent; it must happen before any document
        # carries them, or the indexer would guess their types (text instead of keyword)
        self.ix.put_mapping(self.cfg["incidents_index"], {"properties": {"ai": {"properties": AI_MAPPING}}})

    def load_open(self):
        r = self.ix.search(self.cfg["incidents_index"],
                           {"size": 1000, "query": {"term": {"status": "open"}}})
        return [Incident.from_doc(h["_source"]) for h in r.get("hits", {}).get("hits", [])]

    def save_incidents(self, incidents, now):
        docs = []
        for inc in incidents:
            if inc.created_at is None:
                inc.created_at = now
            docs.append((inc.incident_id, inc.to_doc(now)))
        self.ix.bulk_put(self.cfg["incidents_index"], docs)
        for inc in incidents:
            inc.dirty = False

    def ai_queue(self, now, size):
        """Ready incidents waiting for a verdict: never analysed, or due for a retry. Most severe first."""
        due = {"bool": {"filter": [{"terms": {"ai.state": ["deferred", "error"]}},
                                   {"range": {"ai.next_try": {"lte": A.iso(now)}}}]}}
        never = {"bool": {"must_not": [{"exists": {"field": "ai.state"}}]}}
        r = self.ix.search(self.cfg["incidents_index"], {
            "size": size, "seq_no_primary_term": True,
            "query": {"bool": {"filter": [{"term": {"status": "ready"}}],
                               "should": [never, due], "minimum_should_match": 1}},
            "sort": [{"max_level": {"order": "desc"}}, {"last_seen": {"order": "desc"}}],
        })
        return r.get("hits", {}).get("hits", [])

    def save_ai(self, hit, ai, now):
        """Write the AI result into the incident, unless someone changed the incident since it was read."""
        doc = dict(hit["_source"], ai=ai, updated_at=A.iso(now))
        return self.ix.put_doc_if(self.cfg["incidents_index"], hit["_id"], doc,
                                  hit.get("_seq_no"), hit.get("_primary_term"))

    def past_verdicts(self, agent_id, category, exclude_id, size=5):
        r = self.ix.search(self.cfg["incidents_index"], {
            "size": size,
            "_source": ["incident_id", "last_seen", "summary", "ai.verdict", "ai.confidence"],
            "query": {"bool": {"filter": [{"term": {"agent.id": agent_id}}, {"term": {"category": category}},
                                          {"term": {"ai.state": "done"}}],
                               "must_not": [{"ids": {"values": [exclude_id]}}]}},
            "sort": [{"last_seen": {"order": "desc"}}],
        })
        return [h["_source"] for h in r.get("hits", {}).get("hits", [])]

    def load_state(self):
        return self.ix.get_doc(self.cfg["state_index"], STATE_ID) or {}

    def save_state(self, state):
        self.ix.put_doc(self.cfg["state_index"], STATE_ID, state, refresh=True)


def state_age_seconds(state, now):
    """Seconds since the last successful cycle, or None if there never was one."""
    if not state.get("last_ok"):
        return None
    return (now - A.parse_ts(state["last_ok"])).total_seconds()
