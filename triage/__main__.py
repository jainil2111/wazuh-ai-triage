"""python3 -m triage --config /etc/wazuh-ai-triage/config.json [--once | --status]"""

import argparse
import logging
import sys

from . import __version__, config, service


def main(argv=None):
    p = argparse.ArgumentParser(prog="triage", description="Wazuh AI triage service")
    p.add_argument("--config", default="/etc/wazuh-ai-triage/config.json")
    p.add_argument("--once", action="store_true", help="run one cycle and exit")
    p.add_argument("--status", action="store_true", help="print the service state; exit 1 if it is stale")
    p.add_argument("--llm-check", action="store_true",
                   help="check the LLM API key and models (no tokens spent); exit 1 on a problem")
    p.add_argument("--max-age", type=int, default=180, help="with --status: seconds a heartbeat may be old")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    cfg = config.load(a.config)
    if a.status:
        return service.status(cfg, a.max_age)
    if a.llm_check:
        return service.llm_check(cfg)
    if a.once:
        t = service.build(cfg)
        t.start()
        t.run_once()
        return 0
    service.run_forever(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
