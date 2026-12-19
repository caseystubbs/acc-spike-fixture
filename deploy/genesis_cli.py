"""Explicit, separately authorized invocation only (never a service start command):
    python -B -m deploy.genesis_cli --confirm-create-witness-genesis COMMIT_SHA EVIDENCE_COMMENT_ID
Needs ONLY App C's key (ACC_APP_C_PRIVATE_KEY) and the separate read-only credential (ACC_READONLY_TOKEN); App B's key makes it
refuse. COMMIT_SHA must equal the reviewed canonical genesis commit. Prints the structured report only; live stays disabled."""
import json
import os
import sys
import time

from integration import config, http
from signing import tokens as st

from . import genesis
from .entry import HERE, KEY_VAR

CONFIRM = "--confirm-create-witness-genesis"


def refusal(argv, env):
    if len(argv) != 4 or argv[1] != CONFIRM or not genesis.SHA.fullmatch(argv[2]) or not argv[3].isascii() or not argv[3].isdigit():
        return "USAGE"
    if env.get(KEY_VAR["approval-gate"]):
        return "OTHER_ROLE_KEY_PRESENT"
    if not env.get(KEY_VAR["witness"]) or not env.get("ACC_READONLY_TOKEN"):
        return "MISSING_CREDENTIAL"
    return None


def main(argv, env, signing_transport=None, write_transport=None, read_transport=None, clock=None):
    why = refusal(argv, env)
    if why:
        print(json.dumps({"error": why, "live_enabled": False}))
        return 2
    try:
        cfg = config.Config.from_json((HERE / "config.json").read_text(encoding="utf-8"))
        gh = http.GitHubRead(read_transport or http.HttpGetTransport(env["ACC_READONLY_TOKEN"]))
    except (OSError, ValueError, TypeError, http.TransportError):
        print(json.dumps({"error": "CONFIG", "live_enabled": False}))
        return 2
    r = genesis.run(cfg, env[KEY_VAR["witness"]].encode(), gh, signing_transport or st.BoundedTransport(),
                    write_transport or genesis.GenesisTransport(), clock or (lambda: int(time.time())), int(argv[3]), argv[2])
    print(json.dumps(r))
    return 0 if r["status"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
