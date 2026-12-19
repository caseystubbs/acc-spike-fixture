"""P1F offline gate verifier. Stdlib only. Inert: it reads from an injected, mocked transport and RETURNS a decision.

It never posts a check, never calls a provider, never reads files, the network or the environment, and never executes
candidate code. Trusted receipts are passed in by the caller (built from fixtures that live outside candidate data);
nothing in the PR, its title, body or diff can add, change or vouch for a receipt. Receipts here must be synthetic:
a real bootstrap receipt is refused until a separately reviewed, independent source exists.

The candidate and live path is explicitly denied (see `authorize_candidate`). A successful decision here is an OFFLINE
decision only: GitHub keeps a posted success check valid after a gate shutdown, and expiry in check output is not enforced,
so this module offers no revocation and claims none.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from types import MappingProxyType

REPO = "caseystubbs/acc-spike-fixture"
MAX_DIFF_BYTES = 200_000
MAX_FILES = 100
SHA = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
PATH = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]*$")
SPIKE = ".github/workflows/spike.yml"
INTAKE = ".github/workflows/acc-intake.yml"
CLASSES = ("RETIRE_SPIKE", "STACK")
PR_KEYS = frozenset({"number", "state", "draft", "merged", "title", "body", "base_ref", "base_sha", "head_sha", "head_repo"})
FILE_KEYS = frozenset({"filename", "status"})
BANNED_WORKFLOW = re.compile(
    r"secrets\.|^\+\s*environment\s*:|pull_request_target|workflow_run|workflow_dispatch|^\+\s*schedule\s*:|write-all|read-all",
    re.M)
WRITE = re.compile(r"^\+\s*([A-Za-z-]+)\s*:\s*write\s*$", re.M)
BLOCKED_PREREQUISITES = ("independent_receipt_source", "durable_pre_effect_witness", "enforced_current_authorization")


class Deny(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    cls: str = ""
    receipt_id: str = ""
    # Fixed facts about every decision, so no caller can read more into one:
    offline_only: bool = True
    posts_check: bool = False
    revocable_by_shutdown: bool = False
    enforces_expiry: bool = False


def _deny(code):
    return Decision(False, code)


def receipt_id(body):
    """Hash of the canonical receipt fields (everything except `id`)."""
    fields = {k: body[k] for k in sorted(body) if k != "id"}
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class TrustedReceipts:
    """Immutable set of synthetic receipts, keyed by (repo, pr). Built only by the caller from trusted text."""
    by_pr: object

    @classmethod
    def from_json(cls, text):
        try:
            rows = json.loads(text)
        except (TypeError, ValueError):
            raise Deny("RECEIPTS_MALFORMED")
        if not isinstance(rows, list):
            raise Deny("RECEIPTS_MALFORMED")
        out = {}
        for r in rows:
            if not isinstance(r, dict) or set(r) != {"id", "synthetic", "repo", "pr", "cls", "base_sha", "head_sha",
                                                     "diff_sha256", "files"}:
                raise Deny("RECEIPTS_MALFORMED")
            if r["synthetic"] is not True:
                raise Deny("RECEIPT_NOT_SYNTHETIC")
            if (r["repo"] != REPO or not isinstance(r["pr"], int) or isinstance(r["pr"], bool)
                    or r["cls"] not in CLASSES or not SHA.match(str(r["base_sha"])) or not SHA.match(str(r["head_sha"]))
                    or not SHA256.match(str(r["diff_sha256"])) or not isinstance(r["files"], list)):
                raise Deny("RECEIPTS_MALFORMED")
            files = []
            for f in r["files"]:
                if not (isinstance(f, list) and len(f) == 2 and all(isinstance(x, str) for x in f)):
                    raise Deny("RECEIPTS_MALFORMED")
                files.append((f[0], f[1]))
            if r["id"] != receipt_id(r):
                raise Deny("RECEIPT_ID_MISMATCH")
            key = (r["repo"], r["pr"])
            if key in out:
                raise Deny("RECEIPTS_AMBIGUOUS")
            out[key] = MappingProxyType({**r, "files": tuple(sorted(files))})
        return cls(MappingProxyType(out))

    @classmethod
    def empty(cls):
        return cls(MappingProxyType({}))


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _check_pr(pr, number):
    if not isinstance(pr, dict) or set(pr) - PR_KEYS or not {"number", "state", "base_ref", "base_sha", "head_sha",
                                                              "head_repo"} <= set(pr):
        raise Deny("PR_MALFORMED")  # unknown keys (e.g. a smuggled 'receipt' or 'provenance') are denied, not ignored
    if pr["number"] != number or not _int(pr["number"]):
        raise Deny("PR_MISMATCH")
    if pr["state"] != "open" or pr.get("merged") or pr.get("draft"):
        raise Deny("PR_NOT_OPEN")
    if pr["base_ref"] != "main":
        raise Deny("BASE_REF")
    if pr["head_repo"] != REPO:
        raise Deny("FORK_OR_OTHER_REPO")
    if not SHA.match(str(pr["base_sha"])) or not SHA.match(str(pr["head_sha"])):
        raise Deny("PR_MALFORMED")
    return pr["base_sha"], pr["head_sha"]


def parse_diff(raw):
    """Return {path: (status, added_text)} from a plain git diff; anything ambiguous is denied."""
    if not isinstance(raw, bytes) or not raw:
        raise Deny("DIFF_MALFORMED")
    if len(raw) > MAX_DIFF_BYTES:
        raise Deny("DIFF_OVERSIZE")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Deny("DIFF_MALFORMED")
    if "\x00" in text or "\r" in text or not text.startswith("diff --git "):
        raise Deny("DIFF_MALFORMED")
    out = {}
    for block in re.split(r"(?m)^(?=diff --git )", text):
        if not block:
            continue
        lines = block.split("\n")
        m = re.fullmatch(r"diff --git a/(\S+) b/(\S+)", lines[0])
        if not m or m.group(1) != m.group(2) or not PATH.match(m.group(1)) or ".." in m.group(1).split("/"):
            raise Deny("DIFF_MALFORMED")
        path = m.group(1)
        head = [ln for ln in lines[1:] if not ln.startswith(("+", "-", " ", "@@")) and ln != ""]
        if any(re.match(r"(rename|copy|old mode|new mode|similarity|dissimilarity|Binary files|GIT binary patch)", ln)
               for ln in head):
            raise Deny("DIFF_AMBIGUOUS")
        if path in out:
            raise Deny("DIFF_AMBIGUOUS")
        if any(ln.startswith("new file mode") for ln in head):
            status = "added"
        elif any(ln.startswith("deleted file mode") for ln in head):
            status = "removed"
        else:
            status = "modified"
        added = "\n".join(ln for ln in lines[1:] if ln.startswith("+") and not ln.startswith("+++"))
        out[path] = (status, added)
        if len(out) > MAX_FILES:
            raise Deny("TOO_MANY_FILES")
    return out


def _check_files(api_files, parsed):
    if not isinstance(api_files, list) or len(api_files) > MAX_FILES:
        raise Deny("FILES_MALFORMED")
    listed = []
    for f in api_files:
        if not isinstance(f, dict) or set(f) != FILE_KEYS or not all(isinstance(v, str) for v in f.values()):
            raise Deny("FILES_MALFORMED")
        listed.append((f["filename"], f["status"]))
    if len(set(p for p, _ in listed)) != len(listed):
        raise Deny("FILES_AMBIGUOUS")
    if sorted(listed) != sorted((p, v[0]) for p, v in parsed.items()):
        raise Deny("FILES_MISMATCH")
    return tuple(sorted(listed))


def derive_class(parsed):
    """Independent of any receipt, PR text or API label. Unexpected files make it None (denied)."""
    paths = set(parsed)
    if paths == {SPIKE} and parsed[SPIKE][0] == "removed":
        return "RETIRE_SPIKE"
    if not paths:
        return None
    for p, (status, added) in parsed.items():
        if status != "added":
            return None
        if p == INTAKE:
            if BANNED_WORKFLOW.search(added) or any(w != "issues" for w in WRITE.findall(added)):
                raise Deny("WORKFLOW_PROHIBITED")
        elif not (p.startswith("acc/") or p.startswith("tests/")):
            return None  # includes spike/**, gate/**, any other workflow, and anything at the root
    return "STACK"


def verify_bootstrap(transport, receipts, number):
    """Offline decision for one PR. Never raises; any surprise is a denial (fail closed)."""
    try:
        return _verify(transport, receipts, number)
    except Deny as d:
        return _deny(d.code)
    except Exception:
        return _deny("INTERNAL_ERROR")


def _verify(transport, receipts, number):
    if not isinstance(receipts, TrustedReceipts) or not _int(number):
        raise Deny("BAD_ARGUMENTS")
    receipt = receipts.by_pr.get((REPO, number))
    if receipt is None:
        raise Deny("NO_TRUSTED_RECEIPT")
    base, head = _check_pr(transport.get_pr(REPO, number), number)
    if transport.get_main_sha(REPO) != base:
        raise Deny("BASE_NOT_CURRENT")
    raw = transport.get_diff(REPO, number, head)
    parsed = parse_diff(raw)
    files = _check_files(transport.get_files(REPO, number, head), parsed)
    cls = derive_class(parsed)
    if cls is None:
        raise Deny("UNEXPECTED_FILES")
    # Re-read: base, head and state must not move between the reads above.
    base2, head2 = _check_pr(transport.get_pr(REPO, number), number)
    if (base2, head2) != (base, head) or transport.get_main_sha(REPO) != base:
        raise Deny("CHANGED_DURING_VERIFY")
    if receipt["cls"] != cls:
        raise Deny("CLASS_MISMATCH")
    if receipt["base_sha"] != base or receipt["head_sha"] != head:
        raise Deny("RECEIPT_REFS_MISMATCH")
    if receipt["diff_sha256"] != hashlib.sha256(raw).hexdigest():
        raise Deny("RECEIPT_DIFF_MISMATCH")
    if receipt["files"] != files:
        raise Deny("RECEIPT_FILES_MISMATCH")
    return Decision(True, "OFFLINE_RECEIPT_MATCH", cls, receipt["id"])


def authorize_candidate(*_args, **_kwargs):
    """Candidate and live path: always denied until all three prerequisites are proven and separately reviewed."""
    return Decision(False, "CANDIDATE_LIVE_BLOCKED:" + ",".join(BLOCKED_PREREQUISITES))
