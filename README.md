# wazuh-ai-triage

Groups Wazuh alerts into **incidents** and gives each incident an advisory **AI verdict** (true positive,
false positive or needs review, with a confidence and the reasoning) for the *AI Triage* page of the Wazuh
dashboard.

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
6. **AI verdict** for ready incidents (if `llm.enabled`), most severe first, within the rate limits:
   1. Evidence is collected (read-only): the incident, a sample of its alerts with their log content, other
      alerts on the same agent around that time, the source IP's last 7 days, earlier verdicts for the same
      agent and kind of activity.
   2. Names and addresses are replaced with placeholders (`HOST_1`, `USER_1`, `IP_EXT_1`, ...).
   3. The **analyst** model (default `openai/gpt-oss-120b` on Groq) gives a verdict; the **judge** model
      (default `openai/gpt-oss-20b`) checks it against the same evidence.
   4. Fixed rules decide what is shown (guardrails below); placeholders are turned back into the real values.

Nothing is ever changed, closed or deleted in Wazuh: the verdict is advice.

## Guardrails

- **Untrusted input.** Log lines can be written by an attacker. Evidence is sent as data inside
  `<evidence>`; the instructions tell the model never to follow instructions found there. Answers must
  match a strict JSON schema (enforced by the API and checked again here); anything else is rejected and
  asked for once more, then counted as a failed attempt.
- **False positives need proof.** An incident is shown as false positive only if *both* models say so with
  confidence ≥ `fp_min_confidence` (0.8). **Critical** incidents (level ≥ 13) are never marked false
  positive by the AI.
- **Disagreement leans to safety.** If either model says true positive, the result is true positive (with
  lower confidence). Other disagreements and confidence below `min_confidence` (0.5) become needs review.
- **Privacy.** Pseudonymization is on by default; the mapping stays on the server and is new for every
  incident. Limit: a name that only appears inside free text and never as a field can slip through.
  `known_entities` adds confirmed facts (e.g. "this account is our backup service").
- **Rate limits.** Requests and tokens per minute and per UTC day are counted per model and kept in the
  service state (a restart does not reset them). By default 90 % (`budget_fraction`) of Groq's free plan
  is used: 1,000 requests and 200,000 tokens a day, 30 requests and 8,000 tokens a minute, per model.
  When a limit is reached nothing is sent; the incident waits (`deferred`) and is retried automatically.
  An HTTP 429 from the API is honoured the same way (`retry-after`).
- **Failures never stop grouping.** An LLM outage, a wrong key or a bug in the analysis is logged and shown
  on the page; alerts keep being grouped. Failed analyses are retried `max_attempts` times.
- The API key is read from `llm.api_key_file`, sent only to `llm.base_url` over verified TLS, and never
  follows a redirect.

Measured with the test data: one call sends about 1,600 input tokens (8 sample alerts) and the answer,
including the model's reasoning, adds a few hundred to 2,000 more. One incident (analyst + judge) therefore
costs roughly 4,000–7,000 tokens, so the free plan's 200,000 tokens a day per model cover about **25–40
incidents a day**. The AI Triage page shows the real usage of the day.

## Run

Python 3.10+, standard library only (nothing to install).

```bash
python3 -m triage --config /etc/wazuh-ai-triage/config.json              # run (systemd does this)
python3 -m triage --config /etc/wazuh-ai-triage/config.json --once       # one cycle, then exit
python3 -m triage --config /etc/wazuh-ai-triage/config.json --status     # heartbeat; exit 1 if stale
python3 -m triage --config /etc/wazuh-ai-triage/config.json --llm-check  # key + models ok? (no tokens spent)
```

Settings: see `deploy/config.example.json` and the defaults in `triage/config.py` (`DEFAULTS`,
`LLM_DEFAULTS`). Any OpenAI-compatible API works through `llm.base_url` (for example a local Ollama or
vLLM server, so that no data leaves the network).

The indexer user `ai-triage` may only read `wazuh-alerts-*` and manage `ai-triage-*`. It is created, its
password generated on the server, and the LLM key copied from the Jenkins credential `llm-key-groq`, by
the `deploy-ai-triage` Jenkins job (repo `jenkins_pipeline`, `wazuh/ansible/ai-triage.yml`). No secret is
stored in this repository.

## Test

```bash
python3 -m unittest discover -s tests -v
```

The tests run the real service and HTTP clients against an in-memory fake indexer (`tests/fake_indexer.py`)
and a fake OpenAI-compatible API (`tests/fake_llm.py`), including TLS verification, the IPv4-only option,
rate limits, prompt-injection handling and privacy (what is sent is checked for real names and addresses).
