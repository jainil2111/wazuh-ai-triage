"""The triage loop: read new alerts -> filter -> group into incidents -> save. Runs as a systemd service."""

import json
import logging
import signal
import threading
import time
from datetime import datetime, timedelta, timezone

from . import __version__
from . import alerts as A
from .analyze import Analyzer
from .config import read_llm_key, read_password
from .correlate import Correlator
from .indexer import Indexer, IndexerError
from .llm import Budget, ChatClient, LLMError
from .store import Store, state_age_seconds

log = logging.getLogger("triage")

# Only these alert fields are read (never the whole alert, e.g. no full_log)
SOURCE_FIELDS = ["@timestamp", "timestamp", "id", "rule.id", "rule.level", "rule.description", "rule.groups",
                 "rule.mitre.id", "rule.mitre.tactic", "agent.id", "agent.name", "agent.ip",
                 "data.srcip", "data.src_ip", "data.srcuser", "data.dstuser",
                 "data.win.eventdata.ipAddress", "data.win.eventdata.targetUserName"]
MAX_RECENT_IDS = 20000


def utcnow():
    return datetime.now(timezone.utc)


def _ms(dt):
    return int(dt.timestamp() * 1000)


class Triage:
    def __init__(self, cfg, indexer, now=utcnow, llm_client=None, wall_clock=time.time):
        self.cfg = cfg
        self.ix = indexer
        self.store = Store(indexer, cfg)
        self.now = now
        self.corr = None
        self.state = {}
        self.llm_client = llm_client
        self.wall_clock = wall_clock
        self.analyzer = None

    def llm_enabled(self):
        return bool((self.cfg.get("llm") or {}).get("enabled"))

    def start(self):
        self.store.setup()
        self.state = self.store.load_state()
        self.corr = Correlator(self.cfg, self.store.load_open())
        if self.llm_enabled():
            llm = self.cfg["llm"]
            limits = {llm[r]["model"]: {k: llm[r][k] for k in ("rpm", "rpd", "tpm", "tpd")}
                      for r in ("analyst", "judge")}
            budget = Budget(limits, llm["budget_fraction"], self.state.get("llm_usage"), clock=self.wall_clock)
            self.analyzer = Analyzer(self.cfg, self.ix, self.store, self.llm_client, budget, self.now)
        log.info("started: %d open incident(s) restored, checkpoint %s",
                 len(self.corr.open), self.state.get("checkpoint") or "none (first start)")

    # -- one cycle
    def _scan(self, extra_filter, search_after, recent, out):
        """Page through alerts (oldest first); add unseen ones to out. Returns the last sort key read."""
        cfg = self.cfg
        body = {
            "size": cfg["batch_size"],
            "sort": [{"@timestamp": {"order": "asc"}}, {"id": {"order": "asc", "unmapped_type": "keyword"}}],
            "_source": SOURCE_FIELDS,
            "query": {"bool": {"filter": [{"range": {"rule.level": {"gte": cfg["min_level"]}}}] + extra_filter}},
        }
        if search_after:
            body["search_after"] = search_after
        last = None
        for _ in range(cfg["max_batches_per_cycle"]):
            hits = self.ix.search(cfg["alerts_index"], body).get("hits", {}).get("hits", [])
            for h in hits:
                last = h["sort"]
                if h["_id"] in recent:
                    continue
                recent[h["_id"]] = int(h["sort"][0])
                out.append((h["_id"], h["_source"]))
            if len(hits) < cfg["batch_size"]:
                break
            body["search_after"] = hits[-1]["sort"]
        return last

    def fetch(self):
        """New alerts, oldest first, each alert only once.

        Main read: continues exactly after the last position (timestamp + alert id), so it always progresses.
        Late check: alerts can be indexed a little after newer ones; the overlap_seconds before the position
        are re-scanned and anything not seen yet is picked up."""
        cfg = self.cfg
        st = self.state
        recent = {i: t for i, t in st.get("recent_ids", [])}
        out = []
        cp_ms, cp_id = st.get("checkpoint_ms"), st.get("checkpoint_id")
        if cp_ms is None:
            since = _ms(self.now() - timedelta(minutes=cfg["start_lookback_minutes"]))
            last = self._scan([{"range": {"@timestamp": {"gte": since, "format": "epoch_millis"}}}],
                              None, recent, out)
        else:
            cp_ms = int(cp_ms)
            self._scan([{"range": {"@timestamp": {"gte": cp_ms - cfg["overlap_seconds"] * 1000,
                                                  "lte": cp_ms, "format": "epoch_millis"}}}],
                       None, recent, out)
            last = self._scan([{"range": {"@timestamp": {"gte": cp_ms, "format": "epoch_millis"}}}],
                              [cp_ms, cp_id or ""], recent, out)
        position = (int(last[0]), str(last[1])) if last else ((cp_ms, cp_id) if cp_ms is not None else None)
        if position:
            keep_from = position[0] - cfg["overlap_seconds"] * 1000
            recent = {i: t for i, t in recent.items() if t >= keep_from}
            if len(recent) > MAX_RECENT_IDS:
                recent = dict(sorted(recent.items(), key=lambda kv: kv[1])[-MAX_RECENT_IDS:])
        return out, position, recent

    def run_once(self):
        alerts, position, recent = self.fetch()
        kept = skipped_bad = 0
        for alert_id, alert in alerts:
            if not A.keep(alert, self.cfg):
                continue
            try:
                self.corr.add(alert_id, alert)
                kept += 1
            except (KeyError, TypeError, ValueError) as e:
                skipped_bad += 1
                log.warning("skipped malformed alert %s: %s", alert_id, e)
        now = self.now()
        self.corr.close_quiet(now)
        changed = self.corr.take_changed()
        self.store.save_incidents(changed, now)      # incidents first: a crash before the state save
        st = self.state                               # only means re-reading the same alerts
        ai_stats = self._analyse()
        if position is not None:
            st["checkpoint_ms"], st["checkpoint_id"] = position
            st["checkpoint"] = A.iso(datetime.fromtimestamp(position[0] / 1000, tz=timezone.utc))
        st["recent_ids"] = [[i, t] for i, t in recent.items()]
        st["alerts_read_total"] = st.get("alerts_read_total", 0) + len(alerts)
        st["alerts_triaged_total"] = st.get("alerts_triaged_total", 0) + kept
        st["open_incidents"] = len(self.corr.open)
        st["last_run"] = st["last_ok"] = A.iso(now)
        st["last_error"] = None
        st["version"] = __version__
        if self.analyzer:
            st["llm_usage"] = self.analyzer.budget.usage()
            llm = self.cfg["llm"]
            st["llm_models"] = {r: {"model": llm[r]["model"], "rpd": llm[r]["rpd"], "tpd": llm[r]["tpd"],
                                    "budget_fraction": llm["budget_fraction"]} for r in ("analyst", "judge")}
            st["llm_last_error"] = self.analyzer.last_error
            for k, v in (ai_stats or {}).items():
                st[f"ai_{k}_total"] = st.get(f"ai_{k}_total", 0) + v
        st["llm_enabled"] = self.analyzer is not None
        self.store.save_state(st)
        stats = {"read": len(alerts), "triaged": kept, "malformed": skipped_bad,
                 "saved": len(changed), "open": len(self.corr.open)}
        if ai_stats is not None:
            stats["ai"] = ai_stats
        log.info("cycle: %s", json.dumps(stats))
        return stats

    def _analyse(self):
        """AI verdicts for ready incidents. A failure here never stops the grouping; only an indexer outage
        is passed on (the whole cycle is then retried)."""
        if not self.analyzer:
            return None
        try:
            return self.analyzer.run()
        except IndexerError as e:
            if e.status == 0 or e.status >= 500:
                raise
            self.analyzer.last_error = str(e)[:300]
            log.error("AI analysis skipped this cycle: %s", e)
        except Exception as e:      # a bug in the analysis must not stop alert grouping
            self.analyzer.last_error = f"{type(e).__name__}: {e}"[:300]
            log.exception("AI analysis failed this cycle")
        return {"analysed": 0, "deferred": 0, "errors": 0, "skipped": 0, "conflicts": 0}

    def record_error(self, err):
        self.state["last_run"] = A.iso(self.now())
        self.state["last_error"] = str(err)[:500]
        try:
            self.store.save_state(self.state)
        except IndexerError:
            pass    # the indexer itself is the problem; the log has it


def build(cfg, with_llm=True):
    ix = Indexer(cfg["indexer_url"], cfg["indexer_user"], read_password(cfg), cfg["ca_file"])
    client = None
    llm = cfg.get("llm") or {}
    if with_llm and llm.get("enabled"):
        client = ChatClient(llm["base_url"], read_llm_key(llm), llm["timeout_seconds"],
                            force_ipv4=llm["force_ipv4"])
    return Triage(cfg, ix, llm_client=client)


def llm_check(cfg):
    """For the deploy: the API key works and both models exist. GET /models only, no tokens are spent."""
    llm = cfg.get("llm") or {}
    if not llm.get("enabled"):
        print(json.dumps({"llm": "disabled"}))
        return 0
    try:
        models = ChatClient(llm["base_url"], read_llm_key(llm), llm["timeout_seconds"],
                            force_ipv4=llm["force_ipv4"]).models()
    except (LLMError, OSError) as e:
        print(json.dumps({"error": str(e)}))
        return 1
    need = [llm[r]["model"] for r in ("analyst", "judge")]
    missing = [m for m in need if m not in models]
    print(json.dumps({"base_url": llm["base_url"], "models": need, "missing": missing}))
    return 1 if missing else 0


def run_forever(cfg):
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    t = build(cfg)
    delay = cfg["poll_seconds"]
    started = False
    while not stop.is_set():
        try:
            if not started:
                t.start()
                started = True
            t.run_once()
            delay = cfg["poll_seconds"]
        except IndexerError as e:
            # Indexer down/restarting (e.g. during a server deploy): keep running, back off up to 5 min
            log.error("%s - retrying in %ds", e, delay)
            if started:
                t.record_error(e)
            stop.wait(delay)
            delay = min(delay * 2, 300)
            continue
        stop.wait(cfg["poll_seconds"])
    log.info("stopped")


def status(cfg, max_age):
    """For health checks: exit 0 if the last successful cycle is recent enough."""
    t = build(cfg, with_llm=False)
    try:
        st = t.store.load_state()
    except IndexerError as e:
        print(json.dumps({"error": str(e)}, indent=2))
        return 2
    age = state_age_seconds(st, utcnow())
    info = {k: st.get(k) for k in ("version", "last_ok", "last_error", "checkpoint", "open_incidents",
                                  "alerts_read_total", "alerts_triaged_total", "llm_enabled", "llm_usage",
                                  "llm_last_error", "ai_analysed_total", "ai_deferred_total", "ai_errors_total")}
    info["age_seconds"] = None if age is None else round(age)
    print(json.dumps(info, indent=2))
    return 0 if age is not None and age <= max_age else 1
