"""One-shot creation of the protected witness branch root (genesis) as App C. Separately invoked only (see genesis_cli), never
normal startup. Order: every read-side prerequisite first (config, canonical commit, fresh two-ruleset check, main ruleset,
branch absent, fresh owner-side membership evidence, exact App C installation), and only then the three writes: a one-file marker tree,
a parentless commit whose hash was computed locally, and a CREATE-ONLY ref refs/heads/acc-state. Each write is sent at most once.
Any failure or unknown outcome stops with no retry and no further write. Prerequisites are re-run immediately before the
ref POST and the rulesets again after read-back; drift after the ref exists is reported for manual reconciliation. The owner can
still change a ruleset between a check and the next call (administration is trusted, not prevented): the window is narrowed,
not closed. The result is read back independently and reported
for pinning; this module never edits config and never touches any other ref."""
import hashlib
import json
import re
from calendar import timegm
from time import strptime

from integration import config, http, preflight, receipt
from signing import jwt as sjwt
from signing import tokens as st

BRANCH = "acc-state"
REF = f"refs/heads/{BRANCH}"
AUTHOR = {"name": "acc-witness-genesis", "email": "acc-witness-genesis@users.noreply.github.com", "date": "2026-12-19T00:00:00Z"}
MESSAGE = "ACC witness genesis v1"
EVIDENCE_LINE = re.compile(r"^MEMBERSHIP-V1 (\{.*\})$")
EVIDENCE_KEYS = {"app_id", "installation_id", "repository_id", "repositories", "observed_at"}
MAX_EVIDENCE_AGE = 1800      # seconds: owner-side observation must be this fresh
RECEIPT_ISSUE = 6
SHA = re.compile(r"[0-9a-f]{40}")


def _git_sha(kind, body):
    return hashlib.sha1(f"{kind} {len(body)}".encode() + b"\0" + body).hexdigest()  # noqa: S324  (git object id, not security)


# GitHub answered HTTP 422 to an empty-tree POST (live finding, PR 22), and its docs do not say whether an empty tree is allowed.
# So the root carries one fixed inert marker file, created in the same documented POST via `content` (no blob endpoint).
# Nothing reads or runs it: it is a plain root file on a branch that only holds witness data, with no workflow or code path.
MARKER_PATH = "GENESIS"
MARKER_MODE = "100644"
MARKER_CONTENT = "ACC witness genesis v1\n"
MARKER_ENTRY = {"path": MARKER_PATH, "mode": MARKER_MODE, "type": "blob", "content": MARKER_CONTENT}
BLOB_SHA = _git_sha("blob", MARKER_CONTENT.encode())
TREE_SHA = _git_sha("tree", f"{MARKER_MODE} {MARKER_PATH}".encode() + b"\0" + bytes.fromhex(BLOB_SHA))


def canonical_commit_sha():
    ts = timegm(strptime(AUTHOR["date"], "%Y-%m-%dT%H:%M:%SZ"))
    who = f"{AUTHOR['name']} <{AUTHOR['email']}> {ts} +0000"
    return _git_sha("commit", f"tree {TREE_SHA}\nauthor {who}\ncommitter {who}\n\n{MESSAGE}".encode())


EXPECTED_COMMIT = canonical_commit_sha()


class GenesisTransport(st.BoundedTransport):
    """Write transport for exactly three POSTs with exact bodies. No GET, PATCH, PUT, DELETE, no other path, no other ref."""
    ROOT = f"/repos/{config.REPO}/git"

    @staticmethod
    def _allowed(method, path, body):
        if method != "POST" or not isinstance(body, dict):
            return False
        if path == GenesisTransport.ROOT + "/trees":
            return body == {"tree": [MARKER_ENTRY]}
        if path == GenesisTransport.ROOT + "/commits":
            return body == {"message": MESSAGE, "tree": TREE_SHA, "parents": [], "author": AUTHOR, "committer": AUTHOR}
        if path == GenesisTransport.ROOT + "/refs":
            return body == {"ref": REF, "sha": EXPECTED_COMMIT}
        return False


def _fail(report, code, **kw):
    report.update(status="FAIL", code=code, **kw)
    return report


def check_membership_evidence(comment, cfg, repo_id, now):
    """The owner-side observation of the installation's complete selected repositories, as one strict line in an unedited
    connector-attributed owner comment on the receipt issue, fresh, and matching this App C installation and the live repo id.
    This is the existing connector trust root, NOT a machine attestation; it can be stale or wrong, which freshness only bounds."""
    if not isinstance(comment, dict) or receipt.attribution_rejection(comment):
        return "EVIDENCE_NOT_ATTRIBUTED"
    if not str(comment.get("issue_url", "")).endswith(f"/repos/{config.REPO}/issues/{RECEIPT_ISSUE}"):
        return "EVIDENCE_WRONG_ISSUE"
    body = comment.get("body")
    lines = [ln for ln in (body.strip().split("\n") if isinstance(body, str) else []) if ln.strip()]
    m = EVIDENCE_LINE.match(lines[0].strip()) if len(lines) == 1 and len(body) <= receipt.MAX_BODY else None
    try:
        d = json.loads(m.group(1)) if m else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or set(d) != EVIDENCE_KEYS:
        return "EVIDENCE_MALFORMED"
    if (d["app_id"], d["installation_id"]) != (cfg.app_c_id, cfg.app_c_installation_id) or d["repositories"] != [config.REPO] \
            or isinstance(repo_id, bool) or not isinstance(repo_id, int) or d["repository_id"] != repo_id:
        return "EVIDENCE_MISMATCH"
    try:
        created = timegm(strptime(comment["created_at"], "%Y-%m-%dT%H:%M:%SZ"))
        observed = timegm(strptime(d["observed_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, TypeError, ValueError):
        return "EVIDENCE_MALFORMED"
    if not (observed <= created <= now and now - observed <= MAX_EVIDENCE_AGE):   # the observation itself must be fresh
        return "EVIDENCE_STALE"
    return None


def prerequisites(gh, cfg, evidence_id, now):
    """Read-only. Returns None when every prerequisite holds, else a code. Nothing is written here."""
    if cfg.witness_branch != BRANCH or None in (cfg.app_c_id, cfg.app_c_installation_id, cfg.witness_sole_writer_ruleset_id,
                                                cfg.witness_no_bypass_ruleset_id):
        return "CONFIG_NOT_READY"
    if cfg.witness_head_sha is not None or cfg.witness_genesis_sha is not None:
        return "ALREADY_PINNED"
    if preflight.check_witness_rulesets(gh, cfg).status != "OK":
        return "WITNESS_RULESETS_NOT_VERIFIED"
    if preflight.check_main_ruleset(gh).status != "OK":
        return "MAIN_RULESET_CHANGED"
    if gh.json(f"/repos/{config.REPO}/branches/{BRANCH}") is not None or gh.json(f"/repos/{config.REPO}/git/ref/heads/{BRANCH}") is not None:
        return "BRANCH_ALREADY_EXISTS"
    repo = gh.json(f"/repos/{config.REPO}")
    if not isinstance(repo, dict) or repo.get("full_name") != config.REPO:
        return "REPO_UNREADABLE"
    if not isinstance(evidence_id, int) or isinstance(evidence_id, bool) or evidence_id <= 0:
        return "EVIDENCE_MISSING"
    return check_membership_evidence(gh.json(f"/repos/{config.REPO}/issues/comments/{evidence_id}"), cfg, repo.get("id"), now)


def run(cfg, key_pem, gh, signing_transport, write_transport, clock, evidence_id, expected_commit):
    """gh reads with the separate read-only credential. Returns a report; report["pin"] is set only after a verified read-back."""
    report = {"status": "FAIL", "code": None, "step": "prerequisites", "writes_sent": [], "pin": None, "live_enabled": False}
    if expected_commit != EXPECTED_COMMIT:
        return _fail(report, "COMMIT_NOT_THE_REVIEWED_CANONICAL")
    try:
        now = clock()
        why = prerequisites(gh, cfg, evidence_id, now)
        if why:
            return _fail(report, why)
        report["step"] = "identity"
        client = st.InstallationClient("C", cfg.app_c_id, cfg.app_c_installation_id, key_pem, signing_transport, clock)
        tok = client.mint_token()                  # exact installation, permissions, fixture-only; the only write-capable token
        bearer = tok.authorization_header()["Authorization"][len("Bearer "):]
        base = f"/repos/{config.REPO}/git"
        plan = (("tree", "/trees", {"tree": [MARKER_ENTRY]}, lambda d: d.get("sha") == TREE_SHA),
                ("commit", "/commits", {"message": MESSAGE, "tree": TREE_SHA, "parents": [], "author": AUTHOR, "committer": AUTHOR},
                 lambda d: d.get("sha") == EXPECTED_COMMIT),
                ("ref", "/refs", {"ref": REF, "sha": EXPECTED_COMMIT},
                 lambda d: d.get("ref") == REF and (d.get("object") or {}).get("sha") == EXPECTED_COMMIT))
        for name, path, body, ok in plan:
            if name == "ref":
                report["step"] = "pre_ref_recheck"
                why = prerequisites(gh, cfg, evidence_id, clock())   # same checks, current clock, immediately before the ref
                if why:
                    return _fail(report, f"DRIFT_BEFORE_REF_{why}", outcome="NO_REF_WRITTEN_UNREFERENCED_OBJECTS_ONLY")
            report["step"] = name
            report["writes_sent"].append(name)     # recorded before sending: an unknown outcome must never be retried blind
            try:
                status, d = write_transport.request("POST", base + path, bearer, body)
            except sjwt.SigningError as e:
                return _fail(report, f"WRITE_{name.upper()}_{e.code}", outcome="UNKNOWN_OR_REJECTED_DO_NOT_RETRY_BLIND")
            if status != 201 or not isinstance(d, dict) or not ok(d):
                return _fail(report, f"WRITE_{name.upper()}_UNEXPECTED_RESPONSE", outcome="UNKNOWN_DO_NOT_RETRY_BLIND")
    except (sjwt.SigningError, http.TransportError) as e:
        return _fail(report, str(getattr(e, "code", None) or e))
    except Exception as e:  # noqa: BLE001  (class name only)
        return _fail(report, type(e).__name__)
    return readback(report, cfg, gh)


def readback(report, cfg, gh):
    """Independent read of the result with the read-only credential; pins are reported only if everything matches."""
    report["step"] = "readback"
    try:
        br = gh.json(f"/repos/{config.REPO}/branches/{BRANCH}")
        c = gh.json(f"/repos/{config.REPO}/git/commits/{EXPECTED_COMMIT}")
        if not isinstance(br, dict) or (br.get("commit") or {}).get("sha") != EXPECTED_COMMIT:
            return _fail(report, "READBACK_HEAD_MISMATCH")
        t = gh.json(f"/repos/{config.REPO}/git/trees/{TREE_SHA}")
        entries = [{k: e.get(k) for k in ("path", "mode", "type", "sha")} for e in t.get("tree", []) if isinstance(e, dict)] \
            if isinstance(t, dict) and isinstance(t.get("tree"), list) else None
        if not isinstance(t, dict) or t.get("sha") != TREE_SHA or t.get("truncated") or entries != [
                {"path": MARKER_PATH, "mode": MARKER_MODE, "type": "blob", "sha": BLOB_SHA}]:
            return _fail(report, "READBACK_TREE_MISMATCH")
        same = isinstance(c, dict) and c.get("sha") == EXPECTED_COMMIT and c.get("parents") == [] \
            and (c.get("tree") or {}).get("sha") == TREE_SHA and c.get("message") == MESSAGE
        for role in ("author", "committer"):
            same = same and {k: (c.get(role) or {}).get(k) for k in AUTHOR} == AUTHOR
        if not same:
            return _fail(report, "READBACK_COMMIT_MISMATCH")
        pinned = type(cfg)(**dict(cfg.__dict__, witness_head_sha=EXPECTED_COMMIT, witness_genesis_sha=EXPECTED_COMMIT))
        if preflight.check_witness_branch(gh, pinned).status != "OK":
            return _fail(report, "READBACK_CHAIN_NOT_VERIFIED")
        if preflight.check_witness_rulesets(gh, cfg).status != "OK" or preflight.check_main_ruleset(gh).status != "OK":
            return _fail(report, "DRIFT_AFTER_REF_MANUAL_RECONCILIATION", outcome="REF_WRITTEN_UNKNOWN_PROTECTION_STATE_NO_RETRY")
    except http.TransportError as e:
        return _fail(report, f"READBACK_{e}")
    report.update(status="OK", code=None, pin={"witness_head_sha": EXPECTED_COMMIT, "witness_genesis_sha": EXPECTED_COMMIT})
    return report
