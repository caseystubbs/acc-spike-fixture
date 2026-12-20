"""P2C (offline): authenticated read-source evidence bound to one exact subject, with freshness, and a recovery decision that fails closed.

`collect` performs GET-only reads through the existing read-only interface (integration/http.py) and runs the existing verifiers
(preflight.check_installation, receipt.read_receipts, authority.evaluate) over what was read. It returns an `Evidence` sealed with a
process-private key, so a caller-supplied boolean, dict or hand-built object is never evidence. `check` binds it to the expected
repository, App/installation, PR, base, head, artifact, receipt and check, and enforces freshness and the authority's own expiry. The PR, base and
raw diff digest come from the existing gate verifier (`shadow.shadow_decide`), never from a caller or a stored receipt alone.
No marker on a reader or transport can prove the source was real, so real verification is explicitly denied until an external
trusted assembly exists: `verify` always returns a denial.

Not provided, and not simulated: nothing readable from GitHub says whether a database was restored from a backup, so
`recovery_decision` can never allow a real recovery. Even a fully bound, fresh `check` reaches RECOVERY_AUTHORITY_UNAVAILABLE.
This module issues no write and never touches the effect gate; production EffectGate still denies unconditionally."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass

from gate import verifier as gv

from . import authority, config, http, preflight, receipt, shadow

MAX_AGE = 120                       # the cap in seconds; a caller may only tighten it
CHECK_NAME = "acc/gate"
_KEY = os.urandom(32)               # never stored, never logged; evidence from another process cannot verify
_SHA40 = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIELDS = ("repo", "app_id", "installation_id", "pr", "base_sha", "head_sha", "artifact_sha256", "receipt_id", "receipt_comment_id",
           "check_run_id", "job", "authority_expires_at", "observed_at")
_BOUND = tuple(k for k in _FIELDS if k not in ("repo", "authority_expires_at", "observed_at"))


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
    pr: int
    base_sha: str
    head_sha: str
    artifact_sha256: str
    receipt_id: str
    receipt_comment_id: int
    check_run_id: int
    job: str
    authority_expires_at: int
    observed_at: int
    seal: str

    def _vals(self):
        return {k: getattr(self, k) for k in _FIELDS}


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
        # the CURRENT open PR, the current base and the actual raw diff, by the existing gate verifier (twice-read, receipt-compared)
        res = shadow.shadow_decide(gh_inst, pr, cfg.receipt_issue)
        if not res.decision.allowed or res.decision.receipt_id != row["id"] or res.receipt_comment_id != ids[pr]:
            raise EvidenceDenied("PR_OR_DIFF_MISMATCH")
        gt = shadow.GateTransport(gh_inst)                                       # final re-read: exactly the verified state, or deny
        cur = gt.get_pr(config.REPO, pr)
        if not isinstance(cur, dict) or (cur.get("state"), cur.get("merged"), cur.get("draft"), cur.get("base_ref"), cur.get("head_repo"),
                                         cur.get("base_sha"), cur.get("head_sha"), cur.get("number")) != (
                "open", False, False, "main", config.REPO, row["base_sha"], head_sha, pr) or gt.get_main_sha(config.REPO) != row["base_sha"]:
            raise EvidenceDenied("PR_OR_DIFF_MISMATCH")
        code, expires = authority.evaluate_ex(comments, job, head_sha, now)
        if code is not None or not _int(expires):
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
    vals = {"repo": config.REPO, "app_id": cfg.app_b_id, "installation_id": cfg.app_b_installation_id, "pr": pr,
            "base_sha": row["base_sha"], "head_sha": head_sha, "artifact_sha256": artifact_sha256, "receipt_id": row["id"],
            "receipt_comment_id": ids[pr], "check_run_id": r["id"], "job": job, "authority_expires_at": expires, "observed_at": now}
    return Evidence(**vals, seal=_seal(vals))


def check(ev, expected, now, max_age=MAX_AGE):
    """Genuineness (sealed by this process), exact binding of every named field, freshness (the cap can only be tightened) and
    the authority's own expiry. A statement about shape and consistency only, NOT about where the data came from."""
    try:
        genuine = type(ev) is Evidence and hmac.compare_digest(ev.seal, _seal(ev._vals()))
    except (AttributeError, TypeError):
        genuine = False
    if not genuine:
        return "NOT_EVIDENCE"                                           # a boolean, a dict or a forged object
    if not isinstance(expected, dict) or set(expected) - set(_FIELDS) or expected.get("repo") != config.REPO \
            or any(k not in expected for k in _BOUND):
        return "BAD_EXPECTATION"                                        # every binding must be named by the caller
    for k, v in expected.items():
        if getattr(ev, k) != v:
            return f"BINDING_MISMATCH:{k}"
    if type(now) is not int or type(max_age) is not int or max_age < 0 or now < ev.observed_at:
        return "STALE_OR_FUTURE"
    if now - ev.observed_at > min(max_age, MAX_AGE):
        return "STALE_OR_FUTURE"
    return None if now < ev.authority_expires_at else "AUTHORITY_EXPIRED"


def verify(ev, expected, now, max_age=MAX_AGE):
    """Real verification is explicitly unavailable: nothing here can prove the reads came from the real network (any marker on a
    reader is caller-controlled), and the trusted assembly of readers and credentials needs external prerequisites that do not exist
    yet. Always a denial; `check` is the only (non-authoritative) answer."""
    return check(ev, expected, now, max_age) or "REAL_VERIFICATION_UNAVAILABLE"


def recovery_decision(ev, expected, now):
    """May a restored or uncertain-provenance database resume? Never, here. Evidence about GitHub says nothing about whether the
    coordinator database was restored, so no external authority exists to attest recovery. Always a denial code."""
    return check(ev, expected, now) or "RECOVERY_AUTHORITY_UNAVAILABLE"
