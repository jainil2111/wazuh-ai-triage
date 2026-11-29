"""Settings: defaults, overridden by a JSON file (deployed to /etc/wazuh-ai-triage/config.json)."""

import json

DEFAULTS = {
    # Where the alerts are and where incidents go
    "indexer_url": "https://127.0.0.1:9200",
    "indexer_user": "ai-triage",
    "indexer_password_file": "/etc/wazuh-ai-triage/indexer.pass",
    "ca_file": "/etc/wazuh-ai-triage/root-ca.pem",
    "alerts_index": "wazuh-alerts-*",
    "incidents_index": "ai-triage-incidents",
    "state_index": "ai-triage-state",
    # Loop
    "poll_seconds": 60,            # how often new alerts are read
    "batch_size": 500,             # alerts per request
    "max_batches_per_cycle": 20,   # at most 10,000 alerts per cycle; the rest wait for the next cycle
    "start_lookback_minutes": 60,  # first start ever: also pick up the last hour of alerts
    "overlap_seconds": 120,        # re-read this much before the last position (alerts can arrive late)
    # Filter
    "min_level": 7,                # Wazuh rule level 0-15; below this an alert is ignored
    "exclude_rule_ids": [],        # e.g. ["5710"] - rules that are always noise in your environment
    "exclude_groups": [],          # e.g. ["syscheck"] - whole rule groups to ignore
    # Grouping
    "quiet_minutes": 5,            # an incident is ready once no new alert arrived for this long
    "max_incident_minutes": 60,    # an incident never spans longer than this; later alerts start a new one
    # AI verdicts (phase 4). Off unless enabled: grouping works without any LLM.
    "llm": {},
}

# Groq free plan limits per model (console.groq.com/docs/rate-limits, Nov 2026). Your organisation's exact
# values are on console.groq.com/settings/limits; override rpm/rpd/tpm/tpd per model if they differ.
_GROQ_FREE = {"rpm": 30, "rpd": 1000, "tpm": 8000, "tpd": 200000}

LLM_DEFAULTS = {
    "enabled": False,
    "base_url": "https://api.groq.com/openai/v1",     # any OpenAI-compatible API (Groq, Ollama, vLLM, ...)
    "api_key_file": "/etc/wazuh-ai-triage/llm.key",
    "timeout_seconds": 30,
    "force_ipv4": False,           # connect to the API over IPv4 only (for networks where IPv6 is broken)
    # Two passes with two different models: the analyst decides, the judge checks the analyst's work.
    # Different models also means two separate free-plan budgets.
    "analyst": dict(model="openai/gpt-oss-120b", max_output_tokens=2000,
                    params={"reasoning_effort": "low", "include_reasoning": False}, **_GROQ_FREE),
    "judge": dict(model="openai/gpt-oss-20b", max_output_tokens=1500,
                  params={"reasoning_effort": "low", "include_reasoning": False}, **_GROQ_FREE),
    "budget_fraction": 0.9,        # use at most 90% of each limit, leaving headroom for retries and tests
    "max_incidents_per_cycle": 2,  # per poll; the token-per-minute limit is the real brake
    # Privacy: names and addresses are replaced with placeholders (HOST_1, USER_1, IP_EXT_1) before sending
    "pseudonymize": True,
    "keep_values": ["root", "SYSTEM", "Administrator", "nobody", "www-data"],   # too generic to identify anyone
    "known_entities": {},          # value -> note the model may see, e.g. {"backup-svc": "nightly backup account"}
    # Guardrails
    "min_confidence": 0.5,         # below this the verdict becomes needs_review
    "fp_min_confidence": 0.8,      # false positive only if analyst AND judge say so with at least this
    "max_sample_alerts": 8,        # alerts of the incident shown to the model (the rest are summarised)
    "max_attempts": 3,             # failed analyses are retried this often, then marked failed
    "retry_minutes": 10,
}
_MODEL_KEYS = {"model", "max_output_tokens", "params", "rpm", "rpd", "tpm", "tpd"}

_INT_KEYS = ("poll_seconds", "batch_size", "max_batches_per_cycle", "start_lookback_minutes",
             "overlap_seconds", "min_level", "quiet_minutes", "max_incident_minutes")
_LIST_KEYS = ("exclude_rule_ids", "exclude_groups")


class ConfigError(ValueError):
    pass


def load(path=None):
    cfg = dict(DEFAULTS)
    if path:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        unknown = sorted(set(user) - set(DEFAULTS))
        if unknown:
            raise ConfigError(f"unknown setting(s) in {path}: {', '.join(unknown)}")
        cfg.update(user)
    for k in _INT_KEYS:
        if not isinstance(cfg[k], int) or isinstance(cfg[k], bool) or cfg[k] < 0:
            raise ConfigError(f"{k} must be a whole number >= 0, got {cfg[k]!r}")
    for k in ("poll_seconds", "batch_size", "quiet_minutes", "max_incident_minutes", "max_batches_per_cycle"):
        if cfg[k] < 1:
            raise ConfigError(f"{k} must be at least 1")
    if not 0 <= cfg["min_level"] <= 15:
        raise ConfigError("min_level must be between 0 and 15")
    if cfg["max_incident_minutes"] < cfg["quiet_minutes"]:
        raise ConfigError("max_incident_minutes must be >= quiet_minutes")
    for k in _LIST_KEYS:
        if not isinstance(cfg[k], list):
            raise ConfigError(f"{k} must be a list")
        cfg[k] = [str(x) for x in cfg[k]]
    cfg["llm"] = _load_llm(cfg["llm"])
    return cfg


def _load_llm(user):
    if not isinstance(user, dict):
        raise ConfigError("llm must be an object")
    unknown = sorted(set(user) - set(LLM_DEFAULTS))
    if unknown:
        raise ConfigError(f"unknown llm setting(s): {', '.join(unknown)}")
    llm = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
           for k, v in LLM_DEFAULTS.items()}
    for k, v in user.items():
        if k in ("analyst", "judge"):
            if not isinstance(v, dict):
                raise ConfigError(f"llm.{k} must be an object")
            bad = sorted(set(v) - _MODEL_KEYS)
            if bad:
                raise ConfigError(f"unknown llm.{k} setting(s): {', '.join(bad)}")
            llm[k] = dict(llm[k], **v)
        else:
            llm[k] = v
    for k in ("enabled", "pseudonymize", "force_ipv4"):
        if not isinstance(llm[k], bool):
            raise ConfigError(f"llm.{k} must be true or false")
    if not str(llm["base_url"]).startswith(("https://", "http://")):
        raise ConfigError("llm.base_url must start with https:// (or http:// for a local model)")
    for role in ("analyst", "judge"):
        m = llm[role]
        if not isinstance(m["model"], str) or not m["model"]:
            raise ConfigError(f"llm.{role}.model must be a model name")
        if not isinstance(m["params"], dict):
            raise ConfigError(f"llm.{role}.params must be an object")
        for k in ("max_output_tokens", "rpm", "rpd", "tpm", "tpd"):
            if not isinstance(m[k], int) or isinstance(m[k], bool) or m[k] < 1:
                raise ConfigError(f"llm.{role}.{k} must be a whole number >= 1")
    for k in ("timeout_seconds", "max_incidents_per_cycle", "max_sample_alerts", "max_attempts", "retry_minutes"):
        if not isinstance(llm[k], int) or isinstance(llm[k], bool) or llm[k] < 1:
            raise ConfigError(f"llm.{k} must be a whole number >= 1")
    for k in ("budget_fraction", "min_confidence", "fp_min_confidence"):
        if not isinstance(llm[k], (int, float)) or isinstance(llm[k], bool) or not 0 < llm[k] <= 1:
            raise ConfigError(f"llm.{k} must be a number between 0 and 1")
    if llm["fp_min_confidence"] < llm["min_confidence"]:
        raise ConfigError("llm.fp_min_confidence must be >= llm.min_confidence")
    if not isinstance(llm["keep_values"], list):
        raise ConfigError("llm.keep_values must be a list")
    llm["keep_values"] = [str(x) for x in llm["keep_values"]]
    if not isinstance(llm["known_entities"], dict):
        raise ConfigError("llm.known_entities must be an object (value -> note)")
    llm["known_entities"] = {str(k): str(v)[:200] for k, v in llm["known_entities"].items()}
    return llm


def read_llm_key(llm):
    with open(llm["api_key_file"], encoding="utf-8") as f:
        key = f.read().strip()
    if not key:
        raise ConfigError(f"{llm['api_key_file']} is empty")
    return key


def read_password(cfg):
    with open(cfg["indexer_password_file"], encoding="utf-8") as f:
        pw = f.read().strip()
    if not pw:
        raise ConfigError(f"{cfg['indexer_password_file']} is empty")
    return pw
