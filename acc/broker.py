"""P1D (offline): candidate-bound authorization, write broker and independent gate logic over mocked transports.

Roles never share authority. The worker holds nothing. The Broker holds only a restricted writer/reader (no checks, no
merge). The Gate holds only a restricted reader and a check publisher (no writes, no merge). Authorizations are issued and
consumed in a trusted Ledger; a dict a worker invents is not in the ledger and is refused. Nothing here merges, and nothing
retries a write: an unclear outcome becomes AMBIGUOUS and is reconciled once by reading the remote, never by writing again.
No network, keys, SDK or execution. Errors are fixed codes. Durability and orchestration of the ledger are P1E.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import agent, review
from .agent import AdapterDenied, _need, _path_ok
from integration.activation import EffectGate
from .policy import Policy

MAX_TTL_SECONDS = 900
BASE_BRANCH = "main"
CHECK_NAME = "acc/gate"
_JOB = re.compile(r"job-[0-9]{1,9}")
_SHA40 = re.compile(r"[0-9a-f]{40}")
_SHA64 = re.compile(r"[0-9a-f]{64}")
_AUTH = re.compile(r"auth-[0-9a-f]{16}")
_BRANCH = re.compile(r"agent/job-[0-9]{1,9}")
_AUTH_KEYS = {"v", "auth_id", "job_id", "repo", "base_branch", "base_sha", "head_branch", "patch_sha256", "files",
              "tree_sha256", "evidence_sha256", "review_sha256", "contract_sha256", "policy_version", "issued_at",
              "expires_at"}
WRITER_OPS = frozenset({"read_base", "read_branch", "find_pr", "prepare_tree", "create_branch_commit", "open_pr"})
READER_OPS = frozenset({"read_base", "read_branch", "find_pr"})
CHECK_OPS = frozenset({"identity", "publish_check", "list_checks"})
EFFECT_WRITER_OPS = frozenset({"create_branch_commit", "open_pr"})
EFFECT_CHECK_OPS = frozenset({"publish_check"})
LIVE = frozenset({"ISSUED", "WRITING", "AMBIGUOUS", "WRITTEN"})


def _h(o) -> str:
    return review._h(o)


class _Restricted:
    """A transport that exposes only a fixed list of operations; anything else (merge, other roles' calls) is refused."""

    def __init__(self, inner, ops):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_ops", frozenset(ops))

    def __getattr__(self, name):
        if name not in self._ops:
            raise AdapterDenied("OPERATION_DENIED")
        return getattr(self._inner, name)


# --- trusted ledger (in-memory here; durable and atomic storage is P1E) ----------------------------------------------

class Ledger:
    def __init__(self):
        self._e, self._cancelled = {}, set()

    def issue(self, auth: dict) -> None:
        _need(not any(e["auth"]["job_id"] == auth["job_id"] and e["state"] in LIVE for e in self._e.values()),
              "JOB_HAS_LIVE_AUTHORIZATION")
        _need(auth["auth_id"] not in self._e, "AUTHORIZATION_EXISTS")
        self._e[auth["auth_id"]] = {"auth": dict(auth), "hash": _h(auth), "state": "ISSUED", "reconciles": 0,
                                    "proof_sha256": None, "branch_attempted": False, "pr_attempted": False,
                                    "gate": None}  # gate: None, ATTEMPTED (written before any publish) or PUBLISHED

    def state(self, auth_id):
        e = self._e.get(auth_id)
        return e["state"] if e else None

    def entry(self, auth_id):
        return self._e.get(auth_id)

    def set(self, auth_id, state, **kw):
        self._e[auth_id].update(state=state, **kw)

    def cancel(self, job_id: str) -> None:
        self._cancelled.add(job_id)
        for e in self._e.values():
            if e["auth"]["job_id"] == job_id and e["state"] == "ISSUED":
                e["state"] = "CANCELLED"

    def is_cancelled(self, job_id) -> bool:
        return job_id in self._cancelled

    def check(self, auth: dict, now: int) -> dict:
        """The authorization must be one this ledger issued, unmodified, unused, current and not cancelled."""
        e = self._e.get(auth["auth_id"])
        _need(e is not None, "UNKNOWN_AUTHORIZATION")
        _need(e["hash"] == _h(auth), "AUTHORIZATION_MODIFIED")
        _need(not self.is_cancelled(auth["job_id"]), "JOB_CANCELLED")
        _need(e["state"] == "ISSUED", "AUTHORIZATION_USED")
        _need(auth["issued_at"] <= now < auth["expires_at"], "AUTHORIZATION_EXPIRED")
        return e

    def consume(self, auth: dict, now: int) -> None:
        self.check(auth, now)
        self._e[auth["auth_id"]].update(state="WRITING", branch_attempted=True)  # single use: from here the authorization can never start another write


# --- authorization -------------------------------------------------------------------------------------------------

def authorize(ledger: Ledger, job, pol: Policy, *, job_id: str, contract_sha256: str, candidate: dict, evidence: dict,
              approval: dict, review_state, now: int, ttl_seconds: int) -> dict:
    """Issue one single-use authorization for exactly this verified, independently approved candidate. Everything is
    compared with the review state's own receipt of what was approved, never with values supplied next to each other."""
    _need(type(job_id) is str and _JOB.fullmatch(job_id), "BAD_JOB_ID")
    _need(type(now) is int and type(ttl_seconds) is int and 1 <= ttl_seconds <= MAX_TTL_SECONDS, "BAD_TTL")
    _need(job.repository.lower() in pol.target_repos and job.repository.lower() in pol.control_repos, "REPO_NOT_ALLOWED")
    _need(job.release_policy == "pr_only" and job.release_policy in pol.release_policies, "RELEASE_POLICY")
    _need(type(contract_sha256) is str and contract_sha256 == job.sha256(), "CONTRACT_MISMATCH")
    review._valid_candidate(job, pol, candidate)  # actual bytes, hash, base and files re-derived
    ev = review.verify_evidence(evidence)  # digest and pass/fail recomputed from the full evidence
    _need(ev["tests_ok"] is True, "EVIDENCE_NOT_PASSING")
    _need(ev["base_sha"] == job.base_sha and ev["patch_sha256"] == candidate["patch_sha256"]
          and ev["applied_files"] == sorted(candidate["files"]), "EVIDENCE_MISMATCH")
    _need(all(_path_ok(p, job.allowed_paths, pol) for p in ev["applied_files"]), "PATH_NOT_ALLOWED")
    _need(review_state.status == "APPROVED" and review_state.job_id == job_id
          and review_state.approved_candidate == candidate["patch_sha256"], "REVIEW_NOT_APPROVED")  # cancelled or paused jobs fail here
    _need(review_state.spent_cents <= review_state.review_budget_cents, "BUDGET_EXCEEDED")
    rc = review_state.receipt
    _need(rc is not None and rc.get("job_id") == job_id and rc.get("tests_ok") is True
          and rc.get("contract_sha256") == job.sha256() and rc.get("policy_version") == pol.version
          and rc.get("patch_sha256") == candidate["patch_sha256"] and rc.get("base_sha") == job.base_sha, "RECEIPT_MISMATCH")
    _need(ev["evidence_sha256"] == rc.get("evidence_sha256") and ev["tree_sha256"] == rc.get("tree_sha256"), "EVIDENCE_MISMATCH")
    _need(review.approval_matches(approval, candidate, job_id=job_id, evidence_sha256=rc["evidence_sha256"],
                                  review_sha256=rc["review_sha256"]), "APPROVAL_MISMATCH")
    _need(not ledger.is_cancelled(job_id), "JOB_CANCELLED")
    body = {"v": 1, "job_id": job_id, "repo": job.repository.lower(), "base_branch": BASE_BRANCH, "base_sha": job.base_sha,
            "head_branch": f"agent/{job_id}", "patch_sha256": candidate["patch_sha256"], "files": list(candidate["files"]),
            "tree_sha256": rc["tree_sha256"], "evidence_sha256": rc["evidence_sha256"],
            "review_sha256": rc["review_sha256"], "contract_sha256": contract_sha256, "policy_version": pol.version,
            "issued_at": now, "expires_at": now + ttl_seconds}
    auth = {"auth_id": "auth-" + _h(body)[:16], **body}
    ledger.issue(auth)
    return auth


def _auth_shape(a) -> dict:
    ok = (type(a) is dict and set(a) == _AUTH_KEYS and type(a["v"]) is int and a["v"] == 1 and type(a["auth_id"]) is str and _AUTH.fullmatch(a["auth_id"])
          and type(a["job_id"]) is str and _JOB.fullmatch(a["job_id"]) and a["head_branch"] == f"agent/{a['job_id']}"
          and a["base_branch"] == BASE_BRANCH and type(a["repo"]) is str and a["repo"] == a["repo"].lower()
          and type(a["base_sha"]) is str and _SHA40.fullmatch(a["base_sha"])
          and all(type(a[k]) is str and _SHA64.fullmatch(a[k]) for k in ("patch_sha256", "tree_sha256", "evidence_sha256",
                                                                          "review_sha256", "contract_sha256"))
          and type(a["files"]) is list and 1 <= len(a["files"]) <= agent.MAX_PATCH_FILES and all(type(p) is str for p in a["files"])
          and type(a["policy_version"]) is str
          and all(type(a[k]) is int and not isinstance(a[k], bool) for k in ("issued_at", "expires_at"))
          and 0 < a["expires_at"] - a["issued_at"] <= MAX_TTL_SECONDS)
    _need(ok, "BAD_AUTHORIZATION")
    return a


def _commit_message(a: dict) -> str:
    return f"Candidate for {a['job_id']}: patch {a['patch_sha256'][:12]} on base {a['base_sha'][:12]}"


def _pr_title(a: dict) -> str:
    return _commit_message(a)


def _pr_body(a: dict) -> str:  # fixed template from trusted fields only: no agent, issue or patch text can reach it
    return (f"Opened by the trusted broker for {a['job_id']}. Base {a['base_sha']}. Patch {a['patch_sha256']}. "
            f"Evidence {a['evidence_sha256']}. Review {a['review_sha256']}. This does not approve or merge itself: "
            f"the independent required check {CHECK_NAME} must pass for the exact head.")


# --- broker (writer credentials only) -----------------------------------------------------------------------------

class Broker:
    def __init__(self, ledger: Ledger, writer, effects: EffectGate | None = None):
        self._ledger = ledger
        fx = effects or EffectGate()                 # default: every effect denied (LIVE_DISABLED)
        # no check publishing, no merge, no ref deletion; the two writes also pass the activation gate (reads do not)
        self._w = fx.wrap(_Restricted(writer, WRITER_OPS), EFFECT_WRITER_OPS, "branch_or_pr_write")

    def execute(self, auth, job, pol: Policy, candidate: dict, now: int) -> dict:
        try:
            a = _auth_shape(auth)
            self._revalidate(a, job, pol, candidate)
            self._ledger.check(a, now)
            _need(self._w.read_base(a["repo"], a["base_branch"]) == {"head_sha": a["base_sha"]}, "STALE_BASE")
            _need(self._w.read_branch(a["repo"], a["head_branch"]) is None, "BRANCH_EXISTS")
            prep = self._w.prepare_tree(a["repo"], a["base_sha"], candidate["patch"].decode("utf-8"))  # read-only dry run
            _need(type(prep) is dict and set(prep) == {"tree_sha256", "files"} and prep["tree_sha256"] == a["tree_sha256"]
                  and prep["files"] == sorted(a["files"]), "PREPARED_TREE_MISMATCH")  # known mismatch: fail before any mutation
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code, "proof": None}
        except Exception:  # noqa: BLE001  nothing was written, the authorization is still unused
            return {"outcome": "DENIED", "code": "REMOTE_READ_FAILED", "proof": None}
        try:
            self._ledger.consume(a, now)
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code, "proof": None}
        return self._write(a, candidate, now)

    @staticmethod
    def _revalidate(a, job, pol, candidate):
        _need(a["repo"] == job.repository.lower() and a["repo"] in pol.target_repos, "REPO_NOT_ALLOWED")
        _need(a["contract_sha256"] == job.sha256() and a["policy_version"] == pol.version, "CONTRACT_MISMATCH")
        _need(job.base_sha == a["base_sha"], "BASE_MISMATCH")
        review._valid_candidate(job, pol, candidate)  # recompute the actual bytes' hash, base and files
        _need(candidate["patch_sha256"] == a["patch_sha256"], "CANDIDATE_MISMATCH")
        _need(candidate["files"] == a["files"] and all(_path_ok(p, job.allowed_paths, pol) for p in a["files"]), "PATH_NOT_ALLOWED")

    def _write(self, a, candidate, now) -> dict:
        try:  # create-only, expected base and expected tree: the host must refuse anything else
            res = self._w.create_branch_commit(a["repo"], a["head_branch"], a["base_sha"], candidate["patch"].decode("utf-8"),
                                               _commit_message(a), a["tree_sha256"])
        except Exception:  # noqa: BLE001  timeout or crash: the write may or may not have happened, so never write again
            return self._ambiguous(a, "WRITE_AMBIGUOUS")
        if type(res) is not dict or set(res) != {"head_sha", "tree_sha256"}:
            return self._ambiguous(a, "WRITE_AMBIGUOUS")
        return self._prove_and_open(a, now)

    def _ambiguous(self, a, code):
        self._ledger.set(a["auth_id"], "AMBIGUOUS")
        return {"outcome": "AMBIGUOUS", "code": code, "proof": None}

    def _failed(self, a, code):
        self._ledger.set(a["auth_id"], "FAILED")
        return {"outcome": "FAILED", "code": code, "proof": None}

    def _prove_branch(self, a):
        """Read the branch back and demand the exact resulting head, tree, parent and files. Returns the head or raises."""
        b = self._w.read_branch(a["repo"], a["head_branch"])
        if b is None:
            return None
        ok = (type(b) is dict and set(b) == {"head_sha", "parent_sha", "tree_sha256", "files"}
              and type(b["head_sha"]) is str and _SHA40.fullmatch(b["head_sha"]))
        _need(ok and b["parent_sha"] == a["base_sha"] and b["tree_sha256"] == a["tree_sha256"]
              and b["files"] == sorted(a["files"]), "WRITE_MISMATCH")
        return b

    def _prove_and_open(self, a, now) -> dict:
        try:
            b = self._prove_branch(a)
        except AdapterDenied:
            return self._failed(a, "WRITE_MISMATCH")  # the remote branch is not the approved tree: stop, no retry
        except Exception:  # noqa: BLE001
            return self._ambiguous(a, "PROOF_AMBIGUOUS")
        if b is None:
            return self._ambiguous(a, "PROOF_AMBIGUOUS")
        return self._open_pr(a, b, now)

    def _open_pr(self, a, b, now) -> dict:
        """Read first. Open the PR only if it was never attempted and cancellation, expiry and base are still fine now.
        An attempt is recorded before the request, so an unclear outcome is resolved by reading, never by asking again."""
        try:
            pr = self._w.find_pr(a["repo"], a["head_branch"])
        except Exception:  # noqa: BLE001
            return self._ambiguous(a, "PR_AMBIGUOUS")
        if pr is None:
            if self._ledger.entry(a["auth_id"])["pr_attempted"]:
                return self._failed(a, "NEEDS_HUMAN")  # a PR request was made and nothing is there: unresolved, no more writes
            try:
                _need(not self._ledger.is_cancelled(a["job_id"]), "JOB_CANCELLED")
                _need(now < a["expires_at"], "AUTHORIZATION_EXPIRED")
                _need(self._w.read_base(a["repo"], a["base_branch"]) == {"head_sha": a["base_sha"]}, "STALE_BASE")
                cur = self._prove_branch(a)  # the exact branch again, immediately before the mutation
                _need(cur is not None and cur == b, "HEAD_MOVED")
            except AdapterDenied as d:
                return self._failed(a, "HEAD_MOVED" if d.code == "WRITE_MISMATCH" else d.code)  # no PR is written
            except Exception:  # noqa: BLE001
                return self._ambiguous(a, "PR_AMBIGUOUS")
            self._ledger.set(a["auth_id"], self._ledger.state(a["auth_id"]), pr_attempted=True)
            try:
                self._w.open_pr(a["repo"], a["head_branch"], a["base_branch"], _pr_title(a), _pr_body(a),
                                expected_head_sha=b["head_sha"], expected_base_sha=a["base_sha"])
                pr = self._w.find_pr(a["repo"], a["head_branch"])
            except Exception:  # noqa: BLE001
                return self._ambiguous(a, "PR_AMBIGUOUS")
        if not _pr_ok(pr, a, b["head_sha"]):
            return self._failed(a, "PR_MISMATCH")
        proof = {"job_id": a["job_id"], "auth_id": a["auth_id"], "repo": a["repo"], "branch": a["head_branch"],
                 "head_sha": b["head_sha"], "parent_sha": b["parent_sha"], "tree_sha256": b["tree_sha256"],
                 "patch_sha256": a["patch_sha256"], "evidence_sha256": a["evidence_sha256"],
                 "review_sha256": a["review_sha256"], "pr_number": pr["number"]}
        self._ledger.set(a["auth_id"], "WRITTEN", proof_sha256=_h(proof))
        return {"outcome": "WRITTEN", "code": None, "proof": proof}

    def reconcile(self, auth, now: int) -> dict:
        """One read-only look at the remote after an ambiguous outcome. It never repeats an attempted mutation; it may open
        the PR only if no PR request was ever made and every current condition still holds."""
        try:
            a = _auth_shape(auth)
            e = self._ledger.entry(a["auth_id"])
            _need(e is not None and e["hash"] == _h(a), "UNKNOWN_AUTHORIZATION")
            _need(e["state"] == "AMBIGUOUS", "NOT_AMBIGUOUS")
            _need(e["reconciles"] == 0, "RECONCILE_LIMIT")
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code, "proof": None}
        self._ledger.set(a["auth_id"], "WRITING", reconciles=1)
        try:
            b = self._prove_branch(a)
        except AdapterDenied:
            return self._failed(a, "CONFLICT")  # something else is on that branch: a human decides
        except Exception:  # noqa: BLE001
            return self._ambiguous(a, "RECONCILE_AMBIGUOUS")
        if b is None:
            return self._failed(a, "NO_WRITE_FOUND")  # the write never happened; a new authorization is needed to try again
        out = self._open_pr(a, b, now)
        if out["outcome"] == "AMBIGUOUS":  # the second unclear outcome is not retried
            return self._failed(a, "NEEDS_HUMAN")
        return out


def _pr_ok(pr, a, head_sha) -> bool:
    return (type(pr) is dict and set(pr) == {"number", "head_sha", "base", "state", "merged"}
            and type(pr["number"]) is int and not isinstance(pr["number"], bool) and pr["number"] >= 1
            and pr["head_sha"] == head_sha and pr["base"] == a["base_branch"] and pr["state"] == "open"
            and pr["merged"] is False)


# --- gate (independent reader and check credentials only) ----------------------------------------------------------

class Gate:
    def __init__(self, ledger: Ledger, reader, checks, pinned_app_id: int, effects: EffectGate | None = None):
        self._ledger = ledger
        self._r = _Restricted(reader, READER_OPS)  # cannot write
        fx = effects or EffectGate()
        self._c = fx.wrap(_Restricted(checks, CHECK_OPS), EFFECT_CHECK_OPS, "check_publish")   # cannot write branches or merge
        self._app = pinned_app_id

    def _verify(self, proof, now, *, need_unattempted):
        _need(type(proof) is dict and type(proof.get("auth_id")) is str, "PROOF_MISMATCH")
        e = self._ledger.entry(proof["auth_id"])
        _need(e is not None and e["state"] == "WRITTEN", "NOT_WRITTEN")
        _need(e["proof_sha256"] == _h(proof), "PROOF_MISMATCH")  # a forged or edited proof has a different hash
        a = e["auth"]
        _need(not self._ledger.is_cancelled(a["job_id"]), "JOB_CANCELLED")
        if need_unattempted:
            _need(e["gate"] != "PUBLISHED", "ALREADY_PUBLISHED")
            _need(e["gate"] is None, "ALREADY_ATTEMPTED")  # one attempt per authorization, even after an unclear result
        return e, a

    def _context(self, proof, a, now):
        """Everything that must still be true right now: not expired, pinned identity, base, exact branch, exact open PR."""
        _need(not self._ledger.is_cancelled(a["job_id"]), "JOB_CANCELLED")
        _need(type(now) is int and not isinstance(now, bool) and a["issued_at"] <= now < a["expires_at"],
              "AUTHORIZATION_EXPIRED")
        _need(self._c.identity() == self._app, "GATE_IDENTITY_MISMATCH")
        _need(self._r.read_base(a["repo"], a["base_branch"]) == {"head_sha": a["base_sha"]}, "STALE_BASE")
        b = self._r.read_branch(a["repo"], a["head_branch"])
        _need(type(b) is dict and b.get("head_sha") == proof["head_sha"], "HEAD_MOVED")  # a new head has no check
        _need(b.get("parent_sha") == a["base_sha"] and b.get("tree_sha256") == a["tree_sha256"]
              and b.get("files") == sorted(a["files"]), "TREE_MISMATCH")
        pr = self._r.find_pr(a["repo"], a["head_branch"])
        _need(_pr_ok(pr, a, proof["head_sha"]) and pr["number"] == proof["pr_number"], "PR_MISMATCH")

    def publish(self, proof, now: int) -> dict:
        """Publish the gate check for exactly the proven head, once, only if the remote and the job are still as approved."""
        try:
            e, a = self._verify(proof, now, need_unattempted=True)
            self._context(proof, a, now)
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code}
        except Exception:  # noqa: BLE001  a read failed before anything was attempted
            return {"outcome": "DENIED", "code": "GATE_UNAVAILABLE"}
        self._ledger.set(proof["auth_id"], "WRITTEN", gate="ATTEMPTED")  # recorded before the request is made
        try:
            self._c.publish_check(a["repo"], proof["head_sha"], CHECK_NAME)
            seen = self._c.list_checks(a["repo"], proof["head_sha"])
        except Exception:  # noqa: BLE001  unknown whether a check exists: never claim success, never publish again
            return {"outcome": "AMBIGUOUS", "code": "GATE_AMBIGUOUS"}
        if not required_check_satisfied(seen, a["repo"], proof["head_sha"], self._app):
            return {"outcome": "AMBIGUOUS", "code": "GATE_AMBIGUOUS"}
        try:
            self._context(proof, a, now)  # success is claimed only if the approved context still holds at readback
        except Exception:  # noqa: BLE001
            return {"outcome": "AMBIGUOUS", "code": "GATE_AMBIGUOUS"}
        self._ledger.set(proof["auth_id"], "WRITTEN", gate="PUBLISHED")
        return {"outcome": "PUBLISHED", "code": None, "head_sha": proof["head_sha"]}

    def reconcile_gate(self, proof, now: int) -> dict:
        """Read-only follow-up to an unclear publish. Success is recorded only if the pinned check is there AND the whole
        approved context (base, branch, PR, job, expiry, identity) still holds now. Never publishes."""
        try:
            e, a = self._verify(proof, now, need_unattempted=False)
            _need(e["gate"] == "ATTEMPTED", "NOT_ATTEMPTED")
            self._context(proof, a, now)
            seen = self._c.list_checks(a["repo"], proof["head_sha"])
            self._context(proof, a, now)  # and again after the read: cancellation or a moved remote during it counts
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code}
        except Exception:  # noqa: BLE001
            return {"outcome": "NEEDS_HUMAN", "code": "GATE_UNAVAILABLE"}
        if required_check_satisfied(seen, a["repo"], proof["head_sha"], self._app):
            self._ledger.set(proof["auth_id"], "WRITTEN", gate="PUBLISHED")
            return {"outcome": "PUBLISHED", "code": None, "head_sha": proof["head_sha"]}
        return {"outcome": "NEEDS_HUMAN", "code": "GATE_NOT_FOUND"}  # no second publish: a human or a new authorization decides


    def revalidate(self, proof, now: int) -> dict:
        """Read-only: a PUBLISHED record found after a restart claims success only if the approved context still holds now
        and the pinned check is really there. Never publishes."""
        try:
            e, a = self._verify(proof, now, need_unattempted=False)
            _need(e["gate"] == "PUBLISHED", "NOT_PUBLISHED")
            self._context(proof, a, now)
            seen = self._c.list_checks(a["repo"], proof["head_sha"])
            self._context(proof, a, now)
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code}
        except Exception:  # noqa: BLE001
            return {"outcome": "NEEDS_HUMAN", "code": "GATE_UNAVAILABLE"}
        if required_check_satisfied(seen, a["repo"], proof["head_sha"], self._app):
            return {"outcome": "PUBLISHED", "code": None, "head_sha": proof["head_sha"]}
        return {"outcome": "NEEDS_HUMAN", "code": "GATE_NOT_FOUND"}


def required_check_satisfied(checks, repo: str, head_sha: str, pinned_app_id: int) -> bool:
    """Branch-protection view: a successful check named acc/gate for exactly this head, from the pinned app only."""
    return any(type(c) is dict and c.get("name") == CHECK_NAME and c.get("head_sha") == head_sha
               and c.get("repo") == repo and c.get("conclusion") == "success" and c.get("app_id") == pinned_app_id
               for c in checks)


def authorization_event_data(auth: dict) -> dict:
    return {"auth_id": auth["auth_id"], "patch_sha256": auth["patch_sha256"], "base_sha": auth["base_sha"],
            "tree_sha256": auth["tree_sha256"], "expires_at": auth["expires_at"]}


def git_action_event_data(out: dict) -> dict:
    d = {"outcome": out["outcome"]}
    if out.get("code"):
        d["code"] = out["code"]
    if out.get("proof"):
        d.update(head_sha=out["proof"]["head_sha"], tree_sha256=out["proof"]["tree_sha256"], pr_number=out["proof"]["pr_number"])
    return d
