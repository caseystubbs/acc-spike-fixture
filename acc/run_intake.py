"""Workflow entry point: `python -m acc.run_intake`. Reads the event from a file the runner provides.

Untrusted text is never placed on a command line or in the environment: the only inputs are
GITHUB_EVENT_PATH (a path), GITHUB_REPOSITORY, GITHUB_EVENT_NAME, GITHUB_API_URL and GITHUB_TOKEN.
Only a reason code is printed. Exit 0 for every handled outcome (a denial is a result, not a failure);
exit 1 for an infrastructure error so nothing is silently skipped.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

from .github import GitHub, GitHubError
from .intake import process
from .policy import load_policy

MAX_EVENT_BYTES = 1_000_000


def main(env=None, client=None, now=None) -> int:
    env = os.environ if env is None else env
    if env.get("GITHUB_EVENT_NAME") != "issue_comment":
        print("acc-intake: ignore IGNORED_EVENT")
        return 0
    try:
        with open(env["GITHUB_EVENT_PATH"], "rb") as f:
            raw = f.read(MAX_EVENT_BYTES + 1)
        if len(raw) > MAX_EVENT_BYTES:
            raise ValueError("event too large")
        payload = json.loads(raw)
        repo = env["GITHUB_REPOSITORY"]
        client = client or GitHub(repo, env.get("GITHUB_TOKEN", ""), env.get("GITHUB_API_URL", "https://api.github.com"))
        out = process(payload, load_policy(), repo, client, now or datetime.now(timezone.utc))
    except (GitHubError, ValueError, KeyError, OSError) as e:
        print(f"acc-intake: ERROR {type(e).__name__}", file=sys.stderr)
        return 1
    line = f"acc-intake: {out.action} {out.reason}"
    print(line)
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
