# wazuh-ai-triage

Groups Wazuh alerts into **incidents** for the *AI Triage* page of the Wazuh dashboard.
Phase 3 of the lab project: grouping only. An AI verdict per incident (true/false positive, confidence,
reasoning) is added in the next phase.

## How it works

Every `poll_seconds` (default 60):

1. **Read** new alerts from the Wazuh indexer (`wazuh-alerts-*`), continuing exactly where the last cycle
   stopped. The previous `overlap_seconds` are re-checked for alerts that were indexed late; every alert is
   counted once.
2. **Filter** the noise: alerts below `min_level` (default 7), in `exclude_rule_ids` or `exclude_groups`.
3. **Group** alerts with the same *agent*, *kind of activity* (first rule group that is not just a log
   source, e.g. `sshd`, `syscheck`, `web`) and *source IP* into one incident.
4. An incident is `open` while alerts keep coming and becomes `ready` after `quiet_minutes` without a new
   alert (default 5), or when it spans `max_incident_minutes` (default 60).
5. **Save** incidents to the `ai-triage-incidents` index and a heartbeat to `ai-triage-state`.

Only these alert fields are read: time, rule (id, level, description, groups, MITRE), agent (id, name, IP),
source IP and user names. Never the raw log line.

## Run

Python 3.10+, standard library only (nothing to install).

```bash
python3 -m triage --config /etc/wazuh-ai-triage/config.json            # run (systemd does this)
python3 -m triage --config /etc/wazuh-ai-triage/config.json --once     # one cycle, then exit
python3 -m triage --config /etc/wazuh-ai-triage/config.json --status   # heartbeat; exit 1 if stale
```

Settings: see `deploy/config.example.json` and the defaults in `triage/config.py`.

The indexer user `ai-triage` may only read `wazuh-alerts-*` and manage `ai-triage-*`. It is created, and its
password generated on the server, by the `deploy-ai-triage` Jenkins job (repo `jenkins_pipeline`,
`wazuh/ansible/ai-triage.yml`). No secret is stored in this repository.

## Test

```bash
python3 -m unittest discover -s tests -v
```

The tests run the real service and HTTP client against an in-memory fake indexer (`tests/fake_indexer.py`),
including TLS verification against a test CA.
