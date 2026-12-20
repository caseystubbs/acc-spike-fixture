"""P2C (offline): authenticated read-source evidence bound to one exact subject, with freshness, and a recovery decision that fails closed.

`collect` performs GET-only reads through the existing read-only interface (integration/http.py) and runs the existing verifiers
(preflight.check_installation, receipt.read_receipts, authority.evaluate) over what was read. It returns an `Evidence` sealed with a
process-private key, so a caller-supplied boolean, dict or hand-built object is never evidence. `verify` binds it to the expected
repository, App/installation, head, artifact, check, receipt and authority, enforces freshness, and refuses any evidence that did not
come from the real transport (an injected opener is a test double: source MOCK).

Not provided, and not simulated: nothing readable from GitHub says whether a database was restored from a backup, so
`recovery_decision` can never allow a real recovery. Evidence from the real transport reaches RECOVERY_AUTHORITY_UNAVAILABLE.
This module issues no write and never touches the effect gate; production EffectGate still denies unconditionally."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass

from . import authority, config, http, preflight, receipt

MAX_AGE = 120                       # seconds a collected observation stays usable
CHECK_NAME = "acc/gate"
_KEY = os.urandom(32)               # never stored, never logged; evidence from another process cannot verify
_SHA40 = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIELDS = ("repo", "app_id", "installation_id", "head_sha", "artifact_sha256", "check_run_id", "receipt_comment_id", "pr", "job",
           "observed_at", "source")


class EvidenceDenied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _seal(vals):
    return hmac.new(_KEY, json.dumps(vals, sort_keys=True).encode(), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class Evidence:
    repo: str
    app_id: int
    installation_id: int
    head_sha: str
    artifact_sha256: str
    check_run_id: int
    receipt_comment_id: int
    pr: int
    job: str
    observed_at: int
    source: str                     # "REAL" only when every reader used the built-in transport; otherwise "MOCK"
    seal: str

    def _vals(self):
        return {k: getattr(self, k) for k in _FIELDS}


def _authentic(*readers):
    return all(type(r) is http.GitHubRead and type(r.t) is http.HttpGetTransport and r.t.real is True for r in readers)


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def collect(gh_app, gh_inst, cfg, *, job, pr, head_sha, artifact_sha256, now):
    """Read and verify everything for exactly this subject. `gh_app` reads /app/installations/{id} (App JWT credential) and `gh_inst`
    reads the rest (installation credential). Raises EvidenceDenied; a partial or unreadable source is a denial, never a default."""
    if not (_int(cfg.app_b_id) and _int(cfg.app_b_installation_id) and _int(cfg.receipt_issue)):
        raise EvidenceDenied("CONFIG_UNSET")
    if not (isinstance(job, str) and job and _int(pr) and _SHA40.fullmatch(str(head_sha)) and _SHA256.fullmatch(str(artifact_sha256))
            and type(now) is int and now >= 0):
        raise EvidenceDenied("BAD_SUBJECT")
    try:
        inst = gh_app.json(f"/app/installations/{cfg.app_b_installation_id}")
        repos = gh_inst.json("/installation/repositories")
        c = preflight.check_installation("b_approval", inst, repos, cfg.app_b_id, config.APP_B_PERMISSIONS)
        if c.status != "OK" or inst.get("id") != cfg.app_b_installation_id:
            raise EvidenceDenied("INSTALLATION_MISMATCH")
        commit = gh_inst.json(f"/repos/{config.REPO}/commits/{head_sha}")
        if not isinstance(commit, dict) or commit.get("sha") != head_sha:
            raise EvidenceDenied("HEAD_MISMATCH")
        comments = receipt.read_all_comments(gh_inst, cfg.receipt_issue)       # one complete read serves receipt and authority
        if comments is None:
            raise EvidenceDenied("COMMENTS_UNREADABLE")
        trusted, ids, _report = receipt.read_receipts(comments)
        row = trusted.by_pr.get((config.REPO, pr))
        if row is None or row["head_sha"] != head_sha or row["diff_sha256"] != artifact_sha256:
            raise EvidenceDenied("RECEIPT_MISMATCH")
        if authority.evaluate(comments, job, head_sha, now) is not None:
            raise EvidenceDenied("AUTHORITY_DENIED")
        runs = gh_inst.json(f"/repos/{config.REPO}/commits/{head_sha}/check-runs?per_page={config.PAGE_SIZE}")
        got = runs.get("check_runs") if isinstance(runs, dict) else None
        if not isinstance(got, list) or runs.get("total_count") != len(got):
            raise EvidenceDenied("CHECK_UNREADABLE")
        ok = [r for r in got if isinstance(r, dict) and r.get("name") == CHECK_NAME]
        r = ok[0] if len(ok) == 1 else None
        if r is None or r.get("head_sha") != head_sha or r.get("status") != "completed" or r.get("conclusion") != "success" \
                or (r.get("app") or {}).get("id") != cfg.app_b_id or not _int(r.get("id")):
            raise EvidenceDenied("CHECK_MISMATCH")
    except http.TransportError:
        raise EvidenceDenied("SOURCE_UNAVAILABLE") from None
    vals = {"repo": config.REPO, "app_id": cfg.app_b_id, "installation_id": cfg.app_b_installation_id, "head_sha": head_sha,
            "artifact_sha256": artifact_sha256, "check_run_id": r["id"], "receipt_comment_id": ids[pr], "pr": pr, "job": job,
            "observed_at": now, "source": "REAL" if _authentic(gh_app, gh_inst) else "MOCK"}
    return Evidence(**vals, seal=_seal(vals))


def check(ev, expected, now, max_age=MAX_AGE):
    """Genuineness, exact binding and freshness only; no statement about the source. Returns a denial code or None."""
    try:
        genuine = type(ev) is Evidence and hmac.compare_digest(ev.seal, _seal(ev._vals()))
    except (AttributeError, TypeError):
        genuine = False
    if not genuine:
        return "NOT_EVIDENCE"                                           # a boolean, a dict or a forged object
    if not isinstance(expected, dict) or set(expected) - set(_FIELDS) or not expected.get("repo") == config.REPO:
        return "BAD_EXPECTATION"
    for k in ("app_id", "installation_id", "head_sha", "artifact_sha256", "pr", "job"):
        if k not in expected:
            return "BAD_EXPECTATION"                                    # every binding must be named by the caller
    for k, v in expected.items():
        if getattr(ev, k) != v:
            return f"BINDING_MISMATCH:{k}"
    if type(now) is not int or type(max_age) is not int or now < ev.observed_at:
        return "STALE_OR_FUTURE"
    return None if now - ev.observed_at <= max_age else "STALE_OR_FUTURE"


def verify(ev, expected, now, max_age=MAX_AGE):
    """The evidence a real decision may rely on: `check` plus an authentic source. Mock evidence never passes."""
    code = check(ev, expected, now, max_age)
    if code:
        return code
    return None if ev.source == "REAL" else "MOCK_EVIDENCE"


def recovery_decision(ev, expected, now):
    """May a restored or uncertain-provenance database resume? Never, here. Real GitHub evidence binds the repository, App, head,
    artifact, check, receipt and authority, but says nothing about whether the coordinator database was restored, so no external
    authority exists to attest recovery. Returns a denial code always."""
    return verify(ev, expected, now) or "RECOVERY_AUTHORITY_UNAVAILABLE"
