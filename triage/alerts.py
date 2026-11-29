"""Reading Wazuh alerts: field access, timestamps, and the noise filter."""

from datetime import datetime, timezone

# Rule groups too generic to say WHAT happened (they name the log source, not the activity)
GENERIC_GROUPS = {"syslog", "ossec", "local", "windows", "sysmon", "linux", "agent", "audit"}


def get(alert, dotted, default=None):
    """alert['a']['b']['c'] for 'a.b.c', or default if any part is missing."""
    cur = alert
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def parse_ts(value):
    """Wazuh/OpenSearch timestamp -> aware UTC datetime. Accepts '...Z', '+0000', '+00:00' and epoch millis."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    s = str(value).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) > 5 and s[-5] in "+-" and s[-4:].isdigit():      # +0000 -> +00:00
        s = s[:-2] + ":" + s[-2:]
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def level(alert):
    try:
        return int(get(alert, "rule.level", 0))
    except (TypeError, ValueError):
        return 0


def groups(alert):
    g = get(alert, "rule.groups", [])
    return [str(x) for x in g] if isinstance(g, list) else [str(g)]


def category(alert):
    """What kind of activity: the first rule group that is not just a log source name.
    ['syslog','sshd','authentication_failed'] -> 'sshd';  ['ossec','syscheck',...] -> 'syscheck'."""
    gs = groups(alert)
    for g in gs:
        if g not in GENERIC_GROUPS:
            return g
    return gs[0] if gs else "other"


def src_ip(alert):
    return get(alert, "data.srcip") or get(alert, "data.src_ip") or get(alert, "data.win.eventdata.ipAddress")


def keep(alert, cfg):
    """True if the alert should be triaged (the noise filter)."""
    if level(alert) < cfg["min_level"]:
        return False
    if str(get(alert, "rule.id", "")) in cfg["exclude_rule_ids"]:
        return False
    if set(groups(alert)) & set(cfg["exclude_groups"]):
        return False
    return True
