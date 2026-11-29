"""End-to-end: the real service + its real HTTP client against the fake indexer."""

import os
import subprocess
import tempfile
import unittest
from datetime import timedelta

from triage.indexer import Indexer, IndexerError
from triage.service import Triage

from fake_indexer import FakeIndexer
from helpers import alert, cfg, ts

INC = "ai-triage-incidents"


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeIndexer()
        self.addCleanup(self.fake.close)
        self.clock = Clock(ts(minutes=1))
        self.cfg = cfg(batch_size=3, overlap_seconds=120)     # tiny batches: exercises paging
        self.svc = self.new_service()

    def new_service(self):
        t = Triage(self.cfg, Indexer(self.fake.url, "ai-triage", "secret"), now=self.clock)
        t.start()
        return t

    def incidents(self):
        return sorted(self.fake.docs(INC).values(), key=lambda d: d["first_seen"])

    def test_creates_indices_and_groups_alerts(self):
        self.assertIn(INC, self.fake.indices)
        self.assertIn("ai-triage-state", self.fake.indices)
        for i in range(7):
            self.fake.add_alert(f"d{i}", alert(i, seconds=i))
        self.fake.add_alert("low", alert(99, level=3))                     # filtered out (level < 7)
        stats = self.svc.run_once()
        self.assertEqual(stats["triaged"], 7)
        incs = self.incidents()
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["alert_count"], 7)
        self.assertEqual(incs[0]["status"], "open")
        self.assertNotIn("low", incs[0]["alert_ids"])

    def test_no_double_counting_across_cycles(self):
        for i in range(5):
            self.fake.add_alert(f"d{i}", alert(i, seconds=i))
        self.svc.run_once()
        self.svc.run_once()                    # same alerts are inside the overlap window: must be skipped
        self.clock.advance(seconds=30)
        self.svc.run_once()
        self.assertEqual(self.incidents()[0]["alert_count"], 5)

    def test_late_arriving_alert_is_not_missed(self):
        self.fake.add_alert("d1", alert(1, seconds=50))
        self.svc.run_once()
        # an alert stamped EARLIER than the checkpoint shows up afterwards (indexing delay)
        self.fake.add_alert("d0", alert(0, seconds=10))
        self.svc.run_once()
        self.assertEqual(self.incidents()[0]["alert_count"], 2)

    def test_incident_becomes_ready_after_quiet_period(self):
        self.fake.add_alert("d1", alert(1))
        self.svc.run_once()
        self.clock.t = ts(minutes=4, seconds=59)
        self.svc.run_once()
        self.assertEqual(self.incidents()[0]["status"], "open")
        self.clock.t = ts(minutes=5)
        self.svc.run_once()
        self.assertEqual(self.incidents()[0]["status"], "ready")
        # the same activity later is a NEW incident
        self.fake.add_alert("d2", alert(2, minutes=9))
        self.clock.t = ts(minutes=9, seconds=10)
        self.svc.run_once()
        self.assertEqual([d["status"] for d in self.incidents()], ["ready", "open"])

    def test_restart_keeps_open_incidents_and_position(self):
        for i in range(4):
            self.fake.add_alert(f"d{i}", alert(i, seconds=i))
        self.svc.run_once()
        svc2 = self.new_service()              # e.g. after a reboot
        self.fake.add_alert("d9", alert(9, seconds=40))
        svc2.run_once()
        incs = self.incidents()
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["alert_count"], 5)

    def test_first_start_only_looks_back_the_configured_time(self):
        self.fake.add_alert("old", alert(1, minutes=-90))     # older than start_lookback_minutes (60)
        self.fake.add_alert("new", alert(2, minutes=-30))
        self.svc.run_once()
        self.assertEqual([d["alert_ids"] for d in self.incidents()], [["new"]])

    def test_more_alerts_than_one_cycle_reads(self):
        self.cfg["max_batches_per_cycle"] = 2                 # 2 x 3 = 6 alerts per cycle
        for i in range(10):
            self.fake.add_alert(f"d{i}", alert(i, seconds=i))
        self.assertEqual(self.svc.run_once()["read"], 6)
        self.assertEqual(self.svc.run_once()["read"], 4)      # the rest, nothing twice
        self.assertEqual(self.incidents()[0]["alert_count"], 10)

    def test_heartbeat_and_errors(self):
        self.svc.run_once()
        st = self.fake.docs("ai-triage-state")["service"]
        self.assertEqual(st["last_ok"], "2026-11-29T10:01:00.000Z")
        self.assertIsNone(st["last_error"])
        self.fake.down = True
        with self.assertRaises(IndexerError) as e:
            self.svc.run_once()
        self.assertEqual(e.exception.status, 503)
        self.fake.down = False
        self.svc.record_error(e.exception)
        st = self.fake.docs("ai-triage-state")["service"]
        self.assertIn("503", st["last_error"])
        self.assertEqual(st["last_ok"], "2026-11-29T10:01:00.000Z")    # unchanged: last SUCCESS

    def test_only_needed_alert_fields_are_read(self):
        self.fake.add_alert("d1", alert(1, user="root"))
        self.svc.run_once()
        inc = self.incidents()[0]
        # fields come through the _source filter the service asks for
        self.assertEqual(inc["users"], ["root"])
        self.assertEqual(inc["agent"]["name"], "web-01")
        self.assertEqual(inc["mitre"]["tactics"], ["Credential Access"])
        self.assertEqual(inc["src_ip"], "203.0.113.7")

    def test_wrong_password_is_reported(self):
        bad = Indexer(self.fake.url, "ai-triage", "wrong")
        with self.assertRaises(IndexerError) as e:
            bad.get_doc("ai-triage-state", "service")
        self.assertEqual(e.exception.status, 401)


class TLSTest(unittest.TestCase):
    """The client must verify the indexer's certificate against the lab CA."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        d = cls.dir

        def run(*a):
            subprocess.run(a, check=True, cwd=d, capture_output=True)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab-ca",
            "-keyout", "ca.key", "-out", "ca.pem")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=other-ca",
            "-keyout", "other.key", "-out", "other.pem")
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=node-1",
            "-keyout", "node.key", "-out", "node.csr")
        with open(os.path.join(d, "ext.cnf"), "w") as f:
            f.write("subjectAltName=IP:127.0.0.1\n")
        run("openssl", "x509", "-req", "-in", "node.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", "ext.cnf", "-out", "node.pem")
        cls.fake = FakeIndexer(tls=(os.path.join(d, "node.pem"), os.path.join(d, "node.key")))

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def test_trusted_ca_works(self):
        ix = Indexer(self.fake.url, "ai-triage", "secret", ca_file=os.path.join(self.dir, "ca.pem"))
        self.assertIsNone(ix.get_doc("nothing", "x"))

    def test_certificate_for_another_address_is_refused(self):
        # same trusted CA, but the certificate is for 127.0.0.1 and we connect by the name "localhost"
        url = self.fake.url.replace("127.0.0.1", "localhost")
        ix = Indexer(url, "ai-triage", "secret", ca_file=os.path.join(self.dir, "ca.pem"))
        with self.assertRaises(IndexerError) as e:
            ix.get_doc("nothing", "x")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", str(e.exception))

    def test_untrusted_certificate_is_refused(self):
        ix = Indexer(self.fake.url, "ai-triage", "secret", ca_file=os.path.join(self.dir, "other.pem"))
        with self.assertRaises(IndexerError) as e:
            ix.get_doc("nothing", "x")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", str(e.exception))


if __name__ == "__main__":
    unittest.main()
