"""Role entry point: `python -B -m deploy.entry ROLE`. It runs the bounded read-only preflight once and exits; it does not
serve, post, write or spend, and live stays disabled. Each role is its own service and sees only its own settings. It refuses to
start if any App private key or the other role's variable is present, because this runtime must not hold signing material."""
import json
import os
import sys
from pathlib import Path

from integration import cli

HERE = Path(__file__).resolve().parent
ROLES = ("approval-gate", "witness")
KEY_VAR = {"approval-gate": "ACC_APP_B_PRIVATE_KEY", "witness": "ACC_APP_C_PRIVATE_KEY"}


def refusal(role, env):
    """A reason this process must not start, or None."""
    if role not in ROLES:
        return "UNKNOWN_ROLE"
    if any(k in env for k in KEY_VAR.values()):
        return "SIGNING_MATERIAL_PRESENT"   # preflight-only runtime: no private key may be present in either role
    if not env.get("ACC_READONLY_TOKEN"):
        return "NO_READONLY_TOKEN"
    return None


def main(argv, env):
    role = argv[1] if len(argv) == 2 else None
    why = refusal(role, env)
    if why:
        print(json.dumps({"error": why, "live_enabled": False}))
        return 2
    return cli.main(["preflight", str(HERE / "config.json")], env)


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
