import json
import os
import tempfile
import unittest
from datetime import timezone

from triage import alerts as A
from triage import config
from triage.correlate import Correlator, Incident, severity

from helpers import alert, cfg, ts


class TestAlerts(unittest.TestCase):
    def test_timestamp_formats(self):
        for v in ("2026-11-29T10:00:00.123Z", "2026-11-29T10:00:00.123+0000", "2026-11-29T10:00:00.123+00:00",
                  "2026-11-29T05:00:00.123-0500",
                  int(A.parse_ts("2026-11-29T10:00:00.123Z").timestamp() * 1000)):
            self.assertEqual(A.parse_ts(v), A.parse_ts("2026-11-29T10:00:00.123Z"), v)
        self.assertEqual(A.parse_ts("2026-11-29T10:00:00Z").tzinfo, timezone.utc)

    def test_category_skips_log_source_names(self):
        self.assertEqual(A.category({"rule": {"groups": ["syslog", "sshd", "authentication_failed"]}}), "sshd")
        self.assertEqual(A.category({"rule": {"groups": ["ossec", "syscheck", "syscheck_file"]}}), "syscheck")
        self.assertEqual(A.category({"rule": {"groups": ["windows", "windows_security"]}}), "windows_security")
        self.assertEqual(A.category({"rule": {"groups": ["syslog"]}}), "syslog")
        self.assertEqual(A.category({"rule": {}}), "other")

    def test_noise_filter(self):
        c = cfg(min_level=7, exclude_rule_ids=["5712"], exclude_groups=["syscheck"])
        self.assertFalse(A.keep(alert(1, level=5, rule="1"), c))                 # too low
        self.assertTrue(A.keep(alert(1, level=7, rule="1"), c))                  # exactly the minimum
        self.assertFalse(A.keep(alert(1, level=12, rule="5712"), c))             # excluded rule
        self.assertFalse(A.keep(alert(1, rule="1", groups=("ossec", "syscheck")), c))   # excluded group
        self.assertFalse(A.keep({"rule": {"level": "x"}}, c))                    # garbage level -> 0


class TestConfig(unittest.TestCase):
    def _write(self, d):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(d, f)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_defaults_and_override(self):
        c = config.load(self._write({"min_level": 10, "exclude_rule_ids": [5710]}))
        self.assertEqual(c["min_level"], 10)
        self.assertEqual(c["exclude_rule_ids"], ["5710"])           # numbers become strings
        self.assertEqual(c["quiet_minutes"], 5)

    def test_rejects_bad_settings(self):
        for bad in ({"min_lvl": 3}, {"min_level": 16}, {"quiet_minutes": 0}, {"poll_seconds": "60"},
                    {"exclude_groups": "syscheck"}, {"quiet_minutes": 30, "max_incident_minutes": 10},
                    {"batch_size": True}):
            with self.assertRaises(config.ConfigError, msg=str(bad)):
                config.load(self._write(bad))


class TestGrouping(unittest.TestCase):
    def setUp(self):
        self.cfg = cfg(quiet_minutes=5, max_incident_minutes=60)

    def test_same_activity_is_one_incident(self):
        c = Correlator(self.cfg)
        for i in range(10):
            c.add(f"a{i}", alert(i, seconds=i * 10))
        self.assertEqual(len(c.open), 1)
        inc = next(iter(c.open.values()))
        self.assertEqual(inc.alert_count, 10)
        self.assertEqual(inc.rules["5712"]["count"], 10)

    def test_different_source_agent_or_activity_split(self):
        c = Correlator(self.cfg)
        c.add("a1", alert(1))
        c.add("a2", alert(2, srcip="198.51.100.9"))                        # other attacker
        c.add("a3", alert(3, agent="002", agent_name="db-01"))             # other agent
        c.add("a4", alert(4, rule="550", groups=("ossec", "syscheck"), srcip=None))   # other activity
        self.assertEqual(len(c.open), 4)

    def test_gap_longer_than_quiet_window_starts_new_incident(self):
        c = Correlator(self.cfg)
        c.add("a1", alert(1, minutes=0))
        c.add("a2", alert(2, minutes=4))           # 4 min gap: same incident
        first = next(iter(c.open.values()))
        c.add("a3", alert(3, minutes=10))          # 6 min gap: new incident, the first one is ready
        self.assertEqual(first.status, "ready")
        self.assertEqual(first.alert_count, 2)
        changed = c.take_changed()
        self.assertEqual(sorted(i.status for i in changed), ["open", "ready"])
        for i in changed:
            i.dirty = False                        # what the store does after a successful save
        self.assertEqual(c.take_changed(), [])     # nothing new since

    def test_incident_never_longer_than_max(self):
        c = Correlator(cfg(quiet_minutes=5, max_incident_minutes=10))
        for m in range(0, 16, 2):                  # an alert every 2 min for 14 min
            c.add(f"a{m}", alert(m, minutes=m))
        incs = c.take_changed()
        self.assertEqual(len(incs), 2)
        first = [i for i in incs if i.status == "ready"][0]
        self.assertLessEqual((first.last_seen - first.first_seen).total_seconds(), 600)

    def test_close_quiet(self):
        c = Correlator(self.cfg)
        c.add("a1", alert(1, minutes=0))
        c.close_quiet(ts(minutes=4, seconds=59))
        self.assertEqual(len(c.open), 1)           # not quiet yet
        c.close_quiet(ts(minutes=5))
        self.assertEqual(len(c.open), 0)
        self.assertEqual(c.take_changed()[0].status, "ready")

    def test_out_of_order_alert_joins_and_extends(self):
        c = Correlator(self.cfg)
        c.add("a2", alert(2, minutes=3))
        c.add("a1", alert(1, minutes=1))           # arrived late, happened earlier
        inc = next(iter(c.open.values()))
        self.assertEqual(inc.first_seen, ts(minutes=1))
        self.assertEqual(inc.alert_count, 2)

    def test_summary_severity_and_round_trip(self):
        c = Correlator(self.cfg)
        for i in range(3):
            c.add(f"a{i}", alert(i, seconds=i, user="root"))
        c.add("b", alert(9, seconds=5, rule="5760", level=13, desc="sshd: authentication success after failures"))
        inc = next(iter(c.open.values()))
        doc = inc.to_doc(ts(minutes=1))
        self.assertEqual(doc["summary"], "4 alerts: sshd: brute force trying to get access from 203.0.113.7 "
                                         "on web-01 (+1 other rule)")
        self.assertEqual(doc["severity"], "critical")
        self.assertEqual(doc["max_level"], 13)
        self.assertEqual(doc["mitre"]["ids"], ["T1110"])
        self.assertEqual(doc["users"], ["root"])
        self.assertEqual(doc["ai"], {"verdict": None, "confidence": None, "reasoning": None})
        back = Incident.from_doc(json.loads(json.dumps(doc)))
        self.assertEqual(back.to_doc(ts(minutes=1)), doc)

    def test_restored_open_incident_keeps_growing(self):
        c = Correlator(self.cfg)
        c.add("a1", alert(1))
        doc = c.take_changed()[0].to_doc(ts())
        c2 = Correlator(self.cfg, [Incident.from_doc(doc)])     # e.g. after a service restart
        c2.add("a2", alert(2, minutes=2))
        self.assertEqual(len(c2.open), 1)
        self.assertEqual(next(iter(c2.open.values())).alert_count, 2)
        self.assertEqual(next(iter(c2.open.values())).incident_id, doc["incident_id"])

    def test_severity_bands(self):
        self.assertEqual([severity(l) for l in (3, 7, 9, 10, 12, 13, 15)],
                         ["low", "medium", "medium", "high", "high", "critical", "critical"])

    def test_bounded_lists(self):
        c = Correlator(self.cfg)
        for i in range(500):
            c.add(f"a{i}", alert(i, seconds=i % 60, rule=str(1000 + i % 50)))
        doc = next(iter(c.open.values())).to_doc(ts())
        self.assertEqual(doc["alert_count"], 500)
        self.assertEqual(len(doc["alert_ids"]), 100)
        self.assertEqual(len(doc["rules"]), 20)


if __name__ == "__main__":
    unittest.main()
