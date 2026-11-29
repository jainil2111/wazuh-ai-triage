from datetime import datetime, timedelta, timezone

from triage.config import DEFAULTS

T0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)


def cfg(**over):
    c = dict(DEFAULTS)
    c.update(over)
    return c


def ts(minutes=0, seconds=0):
    return T0 + timedelta(minutes=minutes, seconds=seconds)


def alert(n, minutes=0, seconds=0, level=10, rule="5712", groups=("syslog", "sshd", "authentication_failures"),
          agent="001", agent_name="web-01", srcip="203.0.113.7", desc="sshd: brute force trying to get access",
          mitre=("T1110",), user=None):
    a = {
        "@timestamp": ts(minutes, seconds).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "timestamp": ts(minutes, seconds).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
        "id": f"1764410400.{n:06d}",
        "rule": {"id": rule, "level": level, "description": desc, "groups": list(groups),
                 "mitre": {"id": list(mitre), "tactic": ["Credential Access"]} if mitre else {}},
        "agent": {"id": agent, "name": agent_name, "ip": "192.168.11.22"},
        "data": {},
        "full_log": "Nov 29 10:00:00 web-01 sshd[1]: Failed password for root from 203.0.113.7",
    }
    if srcip:
        a["data"]["srcip"] = srcip
    if user:
        a["data"]["srcuser"] = user
    return a
