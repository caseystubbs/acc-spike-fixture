"""Explicit, separately reviewed invocation (never the service start command):
    python -B -m deploy.verify_identity ROLE --confirm-read-only-identity-check
The ONLY key read is the matching role's variable; the other role's key makes it refuse. Output: role, check, status, public key
fingerprint. It can confirm identity and fixture-only token scope but never complete installation membership (always UNSET;
exit 1), which needs independent owner-side evidence. Live stays disabled; no write is possible."""
import json
import os
import sys
import time
from pathlib import Path

from integration import config, http
from signing import tokens as st

from . import identity
from .entry import HERE, KEY_VAR, ROLES

CONFIRM = "--confirm-read-only-identity-check"


def refusal(argv, env):
    if len(argv) != 3 or argv[1] not in ROLES or argv[2] != CONFIRM:
        return "USAGE"
    if any(env.get(KEY_VAR[r]) for r in ROLES if r != argv[1]):
        return "OTHER_ROLE_KEY_PRESENT"
    if not env.get(KEY_VAR[argv[1]]):
        return "NO_ROLE_KEY"
    return None


def main(argv, env, transport=None, read_factory=None, clock=None):
    why = refusal(argv, env)
    if why:
        print(json.dumps({"error": why, "live_enabled": False}))
        return 2
    try:
        cfg = config.Config.from_json(Path(HERE / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        print(json.dumps({"error": "CONFIG", "live_enabled": False}))
        return 2
    r = identity.verify(argv[1], cfg, env[KEY_VAR[argv[1]]].encode(), transport or st.BoundedTransport(),
                        read_factory or http.HttpGetTransport, clock or (lambda: int(time.time())))
    print(json.dumps({"role": argv[1], "live_enabled": False, **r}))
    return 1   # complete membership is never proven here, so this never reports readiness


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
