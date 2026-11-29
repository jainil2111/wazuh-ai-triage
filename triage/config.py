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
}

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
    return cfg


def read_password(cfg):
    with open(cfg["indexer_password_file"], encoding="utf-8") as f:
        pw = f.read().strip()
    if not pw:
        raise ConfigError(f"{cfg['indexer_password_file']} is empty")
    return pw
