"""python3 -m integration.cli CONFIG_JSON   (token in ACC_READONLY_TOKEN, a read-only credential). Prints a report; no writes."""
import json
import os
import sys

from . import config, http, preflight


def main(argv, env):
    if len(argv) != 2 or not env.get("ACC_READONLY_TOKEN"):
        print(json.dumps({"error": "usage: CONFIG_JSON with ACC_READONLY_TOKEN set", "live_enabled": False}))
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            cfg = config.Config.from_json(f.read())
        gh = http.GitHubRead(http.HttpGetTransport(env["ACC_READONLY_TOKEN"]))
        report = preflight.run(gh, cfg)
    except (OSError, ValueError, TypeError, http.TransportError) as e:
        print(json.dumps({"error": type(e).__name__, "live_enabled": False}))
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["shadow_ready"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
