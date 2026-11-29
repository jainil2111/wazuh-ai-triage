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
            "ai": {"properties": {"verdict": {"type": "keyword"}, "confidence": {"type": "float"},
                                  "reasoning": {"type": "text"}}},
            "created_at": {"type": "date"},
            "updated_at": {"type": "date"},
        },
    },
}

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

    def load_state(self):
        return self.ix.get_doc(self.cfg["state_index"], STATE_ID) or {}

    def save_state(self, state):
        self.ix.put_doc(self.cfg["state_index"], STATE_ID, state, refresh=True)


def state_age_seconds(state, now):
    """Seconds since the last successful cycle, or None if there never was one."""
    if not state.get("last_ok"):
        return None
    return (now - A.parse_ts(state["last_ok"])).total_seconds()
