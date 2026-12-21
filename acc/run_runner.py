"""Workflow entry point for the runner environment: `python -m acc.run_runner`.

This entry point only VERIFIES that the environment is fit to run the runner: it reads the provider credential
metadata (presence, shape, distinctness, and that no other role's credential is present) and prints fixed codes. It never
prints a value, starts no job, makes no network request and builds no runner: production effects stay denied by
`integration.activation.new_gate()` until a separately reviewed activation wires the reviewed roles.
Exit 0 when the environment is ready, 2 when it is not (a fixed reason code is printed), 1 for an unexpected error.
"""
from __future__ import annotations

import os
import sys

from .assembly import credential_metadata


def main(env=None, out=None) -> int:
    env = os.environ if env is None else env
    out = out or sys.stdout
    try:
        m = credential_metadata(env)
    except Exception:  # noqa: BLE001
        print("acc-runner: ERROR", file=sys.stderr)
        return 1
    if m["other_role_credentials_present"]:
        print("acc-runner: refused OTHER_ROLE_CREDENTIAL_PRESENT " + ",".join(m["other_role_credentials_present"]), file=out)
        return 2
    bad = [n for n, c in m["credentials"].items() if not (c["present"] and c["well_formed"])]
    if bad:
        print("acc-runner: refused MISSING_OR_MALFORMED_PROVIDER_KEY " + ",".join(sorted(bad)), file=out)
        return 2
    if not m["distinct"]:
        print("acc-runner: refused KEYS_NOT_DISTINCT", file=out)
        return 2
    print("acc-runner: ready CREDENTIALS_PRESENT_NO_JOB_STARTED", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
