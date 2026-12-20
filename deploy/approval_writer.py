"""The live approval writer (App B). One bounded pass, then exit (run it as a Railway cron job, never a server):
    python -B -m deploy.approval_writer --confirm-live-approval-writer
For each OPEN pull request into main it runs the accepted offline gate verifier (integration.shadow: current PR, current base, the
actual raw diff, the attested OpenAI-connector receipt). Only on an exact allowed decision, with no trusted HALT-V1 posted, no
acc/gate run already on that head and the installation scoped to checks:write, it creates ONE completed `acc/gate` check run on that
exact head and reads it back (name, head, app id, success). It writes nothing else: the only write path is POST /repos/{REPO}/check-runs
with a fixed body shape. App B only holds checks:write; branch protection (which pins App B's id) is what makes the run matter, and a
merge still happens only through the protected process. No receipt, no check. Needs independent review before it is deployed."""
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from integration import authority, config, http, receipt, shadow
from signing import jwt as sjwt
from signing import tokens as st

from .entry import HERE

CONFIRM = "--confirm-live-approval-writer"
KEY_VAR = "ACC_APP_B_PRIVATE_KEY"
OTHER_KEY = "ACC_APP_C_PRIVATE_KEY"
CHECK = "acc/gate"
PATH = f"/repos/{config.REPO}/check-runs"
SHA = re.compile(r"[0-9a-f]{40}")
BODY_KEYS = {"name", "head_sha", "status", "conclusion", "output"}


class CheckPoster:
    """POST /repos/{REPO}/check-runs only, fixed body shape, no redirects, bounded. The token never leaves this object."""

    def __init__(self, opener=None):
        self._opener = opener or urllib.request.build_opener(http._NoRedirect()).open

    def create(self, token_header, body):
        ok = (isinstance(body, dict) and set(body) == BODY_KEYS and body["name"] == CHECK and SHA.fullmatch(str(body["head_sha"]))
              and body["status"] == "completed" and body["conclusion"] == "success")
        if not ok or not token_header.startswith("Bearer ") or not token_header.isascii() or not token_header.isprintable():
            raise sjwt.SigningError("REQUEST_NOT_ALLOWED")
        req = urllib.request.Request(http.HOST + PATH, data=json.dumps(body, separators=(",", ":")).encode(), method="POST", headers={
            "Authorization": token_header, "Accept": "application/vnd.github+json", "Content-Type": "application/json",
            "User-Agent": "acc-approval-writer", "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self._opener(req, timeout=20) as r:
                status, raw = r.status, r.read(http.MAX_BYTES + 1)
        except urllib.error.HTTPError as e:
            raise sjwt.SigningError(f"HTTP_{e.code if isinstance(e.code, int) else 0}") from None
        except Exception:  # noqa: BLE001  (an opener error may quote headers)
            raise sjwt.SigningError("NETWORK") from None
        if status != 201 or len(raw) > http.MAX_BYTES:
            raise sjwt.SigningError("CHECK_NOT_CREATED")
        return json.loads(raw)


def refusal(argv, env):
    if len(argv) != 2 or argv[1] != CONFIRM:
        return "USAGE"
    if env.get(OTHER_KEY):
        return "OTHER_ROLE_KEY_PRESENT"
    if not env.get(KEY_VAR):
        return "NO_ROLE_KEY"
    if not env.get("ACC_READONLY_TOKEN"):
        return "NO_READONLY_TOKEN"
    return None


def _halted(gh, cfg, now):
    comments = receipt.read_all_comments(gh, cfg.receipt_issue)
    if comments is None:
        return True                                                 # unreadable: no approval
    # any trusted halt, or any halt-looking comment that is not trusted, stops every approval (evaluate scans for exactly this)
    return authority.evaluate(comments, "approval-writer", "0" * 40, now) in ("HALTED", "UNTRUSTED_REVOCATION_OR_HALT", "UNREADABLE")


def run(cfg, key_pem, gh, transport, poster, clock):
    """Returns a list of {pr, head, outcome}. Never raises for a normal denial; any surprise is a denial for that PR."""
    out = []
    if _halted(gh, cfg, clock()):
        return [{"outcome": "HALTED_OR_UNREADABLE"}]
    prs = gh.json(f"/repos/{config.REPO}/pulls?state=open&per_page=100")
    if not isinstance(prs, list) or len(prs) >= 100:
        return [{"outcome": "PR_LIST_UNREADABLE_OR_UNBOUNDED"}]
    client = None
    gt = shadow.GateTransport(gh)
    for p in prs:
        n = p.get("number") if isinstance(p, dict) else None
        if not isinstance(n, int) or isinstance(n, bool):
            out.append({"pr": n, "outcome": "DENIED", "code": "BAD_PR"})
            continue
        pre = gt.get_pr(config.REPO, n)                              # the candidate this pass is about: exact head and base
        res = shadow.shadow_decide(gh, n, cfg.receipt_issue)
        if not isinstance(pre, dict) or not res.decision.allowed:
            out.append({"pr": n, "outcome": "DENIED", "code": res.decision.code})
            continue
        head, base = pre["head_sha"], pre["base_sha"]
        if not (SHA.fullmatch(str(head)) and SHA.fullmatch(str(base))):
            out.append({"pr": n, "outcome": "DENIED", "code": "BAD_REFS"})
            continue
        why = _still_exact(gh, gt, cfg, n, head, base, res.decision.receipt_id, clock())       # cheap: no token for a PR with nothing to do
        if why:
            out.append({"pr": n, "head": head, "outcome": "DENIED", "code": why})
            continue
        try:
            client = client or st.InstallationClient("B", cfg.app_b_id, cfg.app_b_installation_id, key_pem, transport, clock)
            tok = client.mint_token()
            why = _still_exact(gh, gt, cfg, n, head, base, res.decision.receipt_id, clock())     # immediately before the effect
            if why:
                out.append({"pr": n, "head": head, "outcome": "DENIED", "code": why})
                continue
            poster.create(tok.authorization_header()["Authorization"], {
                "name": CHECK, "head_sha": head, "status": "completed", "conclusion": "success",
                "output": {"title": "acc/gate verified", "summary": f"receipt {res.decision.receipt_id} matched the current PR, base and diff"}})
            seen = gh.json(f"/repos/{config.REPO}/commits/{head}/check-runs?per_page=100") or {}
            ok = [r for r in seen.get("check_runs", []) if isinstance(r, dict) and r.get("name") == CHECK
                  and r.get("head_sha") == head and (r.get("app") or {}).get("id") == cfg.app_b_id and r.get("conclusion") == "success"]
            out.append({"pr": n, "head": head, "outcome": "WRITTEN" if len(ok) == 1 else "READBACK_MISMATCH"})
        except (sjwt.SigningError, http.TransportError) as e:
            out.append({"pr": n, "head": head, "outcome": "FAILED", "code": str(getattr(e, "code", None) or e)})
    return out


def _still_exact(gh, gt, cfg, n, head, base, receipt_id, now):
    """The candidate the verifier allowed (head, base, raw diff, receipt) must be exactly what is current right now, with no halt and
    no existing run. Returns a denial code or None. Nothing is carried over from the first read except the values to compare."""
    if _halted(gh, cfg, now):
        return "HALTED_OR_UNREADABLE"
    cur = gt.get_pr(config.REPO, n)
    if not isinstance(cur, dict) or (cur.get("state"), cur.get("merged"), cur.get("draft"), cur.get("base_ref"), cur.get("head_repo"),
                                     cur.get("head_sha"), cur.get("base_sha")) != ("open", False, False, "main", config.REPO, head, base):
        return "CHANGED_BEFORE_EFFECT"
    if gt.get_main_sha(config.REPO) != base:
        return "CHANGED_BEFORE_EFFECT"
    comments = receipt.read_all_comments(gh, cfg.receipt_issue)
    row = receipt.read_receipts(comments)[0].by_pr.get((config.REPO, n)) if comments is not None else None
    raw = gt.get_diff(config.REPO, n, head)
    if row is None or row["id"] != receipt_id or (row["head_sha"], row["base_sha"]) != (head, base) \
            or not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != row["diff_sha256"]:
        return "CHANGED_BEFORE_EFFECT"
    runs = gh.json(f"/repos/{config.REPO}/commits/{head}/check-runs?per_page=100")
    got = runs.get("check_runs") if isinstance(runs, dict) else None
    if not isinstance(got, list) or runs.get("total_count") != len(got):
        return "CHECKS_UNREADABLE"
    if any(isinstance(r, dict) and r.get("name") == CHECK for r in got):
        return "ALREADY_PRESENT"
    return None


def main(argv, env, transport=None, poster=None, gh=None, clock=None):
    why = refusal(argv, env)
    if why:
        print(json.dumps({"error": why}))
        return 2
    cfg = config.Config.from_json(Path(HERE / "config.json").read_text(encoding="utf-8"))
    if cfg.app_b_id is None or cfg.app_b_installation_id is None:
        print(json.dumps({"error": "CONFIG"}))
        return 2
    gh = gh or http.GitHubRead(http.HttpGetTransport(env["ACC_READONLY_TOKEN"]))
    res = run(cfg, env[KEY_VAR].encode(), gh, transport or st.BoundedTransport(), poster or CheckPoster(), clock or (lambda: int(time.time())))
    print(json.dumps({"results": res}))
    return 0 if all(r["outcome"] in ("WRITTEN", "DENIED") or r.get("code") == "ALREADY_PRESENT" for r in res) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv, os.environ))
