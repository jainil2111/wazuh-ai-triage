"""Grouping alerts into incidents.

Alerts with the same (agent, kind of activity, source IP) belong to one incident while they keep coming.
An incident becomes 'ready' (closed for grouping, waiting for the AI verdict in a later phase) when:
  - no new alert arrived for quiet_minutes, or
  - it already spans max_incident_minutes (a later alert then starts a new incident).
"""

import hashlib
from datetime import timedelta

from . import alerts as A

SCHEMA = 1
MAX_ALERT_IDS = 100      # alert document ids kept per incident (enough to open them; the count is exact)
MAX_RULES = 20
MAX_LIST = 10


def severity(lvl):
    if lvl >= 13:
        return "critical"
    if lvl >= 10:
        return "high"
    if lvl >= 7:
        return "medium"
    return "low"


def key_of(alert):
    return (str(A.get(alert, "agent.id", "000")), A.category(alert), A.src_ip(alert) or "")


class Incident:
    def __init__(self, key, first_seen):
        self.key = key
        self.incident_id = "inc-" + hashlib.sha1(
            ("|".join(key) + "|" + A.iso(first_seen)).encode()).hexdigest()[:16]
        self.status = "open"
        self.first_seen = first_seen
        self.last_seen = first_seen
        self.alert_count = 0
        self.max_level = 0
        self.agent = {"id": key[0], "name": None, "ip": None}
        self.rules = {}          # rule id -> {"id","description","level","count"}
        self.mitre_ids = []
        self.mitre_tactics = []
        self.users = []
        self.alert_ids = []
        self.created_at = None   # set by the store on first save
        self.dirty = True        # needs saving

    # -- building
    def add(self, alert_id, alert, ts):
        self.alert_count += 1
        self.first_seen = min(self.first_seen, ts)
        self.last_seen = max(self.last_seen, ts)
        lvl = A.level(alert)
        self.max_level = max(self.max_level, lvl)
        self.agent["name"] = self.agent["name"] or A.get(alert, "agent.name")
        self.agent["ip"] = self.agent["ip"] or A.get(alert, "agent.ip")
        rid = str(A.get(alert, "rule.id", "?"))
        r = self.rules.get(rid)
        if r is None:
            if len(self.rules) < MAX_RULES:
                self.rules[rid] = {"id": rid, "description": A.get(alert, "rule.description", ""),
                                   "level": lvl, "count": 1}
        else:
            r["count"] += 1
        _add_unique(self.mitre_ids, A.get(alert, "rule.mitre.id", []))
        _add_unique(self.mitre_tactics, A.get(alert, "rule.mitre.tactic", []))
        _add_unique(self.users, [A.get(alert, "data.srcuser"), A.get(alert, "data.dstuser"),
                                 A.get(alert, "data.win.eventdata.targetUserName")])
        if len(self.alert_ids) < MAX_ALERT_IDS:
            self.alert_ids.append(alert_id)
        self.dirty = True

    def accepts(self, ts, cfg):
        """Can an alert at time ts still join this incident?"""
        return (self.status == "open"
                and ts - self.last_seen <= timedelta(minutes=cfg["quiet_minutes"])
                and ts - self.first_seen <= timedelta(minutes=cfg["max_incident_minutes"]))

    def is_quiet(self, now, cfg):
        return (now - self.last_seen >= timedelta(minutes=cfg["quiet_minutes"])
                or self.last_seen - self.first_seen >= timedelta(minutes=cfg["max_incident_minutes"]))

    # -- presentation
    def top_rule(self):
        return max(self.rules.values(), key=lambda r: (r["count"], r["level"]), default=None)

    def summary(self):
        top = self.top_rule()
        what = top["description"] if top else self.key[1]
        s = f"{self.alert_count} alert{'s' if self.alert_count != 1 else ''}: {what}"
        if self.key[2]:
            s += f" from {self.key[2]}"
        s += f" on {self.agent['name'] or 'agent ' + self.agent['id']}"
        if len(self.rules) > 1:
            s += f" (+{len(self.rules) - 1} other rule{'s' if len(self.rules) > 2 else ''})"
        return s

    def to_doc(self, now):
        return {
            "schema": SCHEMA,
            "incident_id": self.incident_id,
            "status": self.status,
            "agent": dict(self.agent),
            "category": self.key[1],
            "src_ip": self.key[2] or None,
            "first_seen": A.iso(self.first_seen),
            "last_seen": A.iso(self.last_seen),
            "alert_count": self.alert_count,
            "max_level": self.max_level,
            "severity": severity(self.max_level),
            "summary": self.summary(),
            "rules": sorted(self.rules.values(), key=lambda r: (-r["count"], -r["level"], r["id"])),
            "mitre": {"ids": self.mitre_ids, "tactics": self.mitre_tactics},
            "users": self.users,
            "alert_ids": self.alert_ids,
            # Filled by the AI analysis (next phase)
            "ai": {"verdict": None, "confidence": None, "reasoning": None},
            "created_at": A.iso(self.created_at or now),
            "updated_at": A.iso(now),
        }

    @classmethod
    def from_doc(cls, d):
        key = (str(d["agent"]["id"]), d["category"], d.get("src_ip") or "")
        inc = cls(key, A.parse_ts(d["first_seen"]))
        inc.incident_id = d["incident_id"]
        inc.status = d["status"]
        inc.last_seen = A.parse_ts(d["last_seen"])
        inc.alert_count = int(d["alert_count"])
        inc.max_level = int(d["max_level"])
        inc.agent = dict(d["agent"])
        inc.rules = {r["id"]: dict(r) for r in d.get("rules", [])}
        inc.mitre_ids = list(d.get("mitre", {}).get("ids", []))
        inc.mitre_tactics = list(d.get("mitre", {}).get("tactics", []))
        inc.users = list(d.get("users", []))
        inc.alert_ids = list(d.get("alert_ids", []))
        inc.created_at = A.parse_ts(d["created_at"]) if d.get("created_at") else None
        inc.dirty = False
        return inc


def _add_unique(target, values):
    if not isinstance(values, list):
        values = [values]
    for v in values:
        if v and v not in target and len(target) < MAX_LIST:
            target.append(v)


class Correlator:
    """Holds the open incidents and decides which incident each alert joins."""

    def __init__(self, cfg, open_incidents=()):
        self.cfg = cfg
        self.open = {inc.key: inc for inc in open_incidents if inc.status == "open"}
        self.finished = []       # incidents closed since the last take_changed()

    def add(self, alert_id, alert):
        ts = A.parse_ts(A.get(alert, "@timestamp") or A.get(alert, "timestamp"))
        key = key_of(alert)
        inc = self.open.get(key)
        if inc is not None and not inc.accepts(ts, self.cfg):
            self._finish(inc)
            inc = None
        if inc is None:
            inc = Incident(key, ts)
            self.open[key] = inc
        inc.add(alert_id, alert, ts)
        return inc

    def close_quiet(self, now):
        for inc in list(self.open.values()):
            if inc.is_quiet(now, self.cfg):
                self._finish(inc)

    def _finish(self, inc):
        inc.status = "ready"
        inc.dirty = True
        self.open.pop(inc.key, None)
        self.finished.append(inc)

    def take_changed(self):
        """Incidents that need saving (closed ones + open ones that got new alerts)."""
        changed = self.finished + [i for i in self.open.values() if i.dirty]
        self.finished = []
        return changed
