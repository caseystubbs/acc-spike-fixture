"""Current candidate revalidation at the authorization and effect boundary. A Binding is the exact candidate an authorized job
was granted for: job, PR number, base sha, head sha, diff sha256 and the repository id. `revalidate` reads GitHub NOW (nothing
cached) and returns None only if the actual repository, PR, base, main tip, head and diff all still equal the binding; any
mismatch, a draft, closed, merged or fork PR, or anything unreadable is a denial code. `make_effect_authority` composes the live
authorization check (exact job and head) with this revalidation as the callable the Coordinator invokes before a reservation and
immediately before the effect. It never writes anything, and a pass is not an approval or a merge."""
import hashlib
import re
from dataclasses import dataclass

from . import authority, config

SHA = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_DIFF = 200_000
DIFF = "application/vnd.github.diff"


@dataclass(frozen=True)
class Binding:
    job: str
    pr: int
    base_sha: str
    head_sha: str
    diff_sha256: str
    repo_id: int

    def __post_init__(self):
        ok = (isinstance(self.job, str) and bool(self.job) and "|" not in self.job
              and all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (self.pr, self.repo_id))
              and all(isinstance(v, str) and SHA.fullmatch(v) for v in (self.base_sha, self.head_sha))
              and isinstance(self.diff_sha256, str) and bool(SHA256.fullmatch(self.diff_sha256)))
        if not ok:
            raise ValueError("BINDING_INVALID")


def _pr(gh, b):
    d = gh.json(f"/repos/{config.REPO}/pulls/{b.pr}")
    return d if isinstance(d, dict) else None


def revalidate(gh, b):
    """None if the live candidate is exactly the bound one, else an identifier-safe denial code."""
    try:
        repo = gh.json(f"/repos/{config.REPO}")
        if not isinstance(repo, dict) or repo.get("full_name") != config.REPO or repo.get("id") != b.repo_id \
                or isinstance(repo.get("id"), bool) or repo.get("default_branch") != "main":
            return "CANDIDATE_REPO_MISMATCH"
        pr = _pr(gh, b)
        if pr is None:
            return "CANDIDATE_UNAVAILABLE"
        base, head = pr.get("base"), pr.get("head")
        if not isinstance(base, dict) or not isinstance(head, dict):
            return "CANDIDATE_UNAVAILABLE"
        if pr.get("number") != b.pr or pr.get("state") != "open" or pr.get("draft") is not False or pr.get("merged") is not False:
            return "CANDIDATE_NOT_OPEN"
        if ((head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), dict) else None) != config.REPO:
            return "CANDIDATE_FORK"
        tip = gh.json(f"/repos/{config.REPO}/git/ref/heads/main")
        main_sha = (tip.get("object") or {}).get("sha") if isinstance(tip, dict) else None
        if base.get("ref") != "main" or base.get("sha") != b.base_sha or main_sha != b.base_sha:
            return "CANDIDATE_BASE_MISMATCH"                      # the bound base is no longer the live tip of main
        if head.get("sha") != b.head_sha:
            return "CANDIDATE_HEAD_MISMATCH"
        raw = gh.raw(f"/repos/{config.REPO}/pulls/{b.pr}", DIFF)
        if not isinstance(raw, bytes) or not raw or len(raw) > MAX_DIFF:
            return "CANDIDATE_UNAVAILABLE"
        if hashlib.sha256(raw).hexdigest() != b.diff_sha256:
            return "CANDIDATE_DIFF_MISMATCH"
        again = _pr(gh, b)                                         # the head must not have moved while the diff was read
        if again is None or (again.get("head") or {}).get("sha") != b.head_sha or (again.get("base") or {}).get("sha") != b.base_sha:
            return "CANDIDATE_HEAD_MISMATCH"
    except Exception:  # noqa: BLE001  (any failure is a denial, never a pass)
        return "CANDIDATE_UNAVAILABLE"
    return None


def make_effect_authority(gh, binding, clock):
    """Callable for Coordinator(authority=...): exact job, fresh authorization for the bound head, then live revalidation."""
    if not isinstance(binding, Binding):
        raise ValueError("BINDING_INVALID")
    live = authority.make_authority(gh, binding.head_sha, clock)

    def check(job):
        if job != binding.job:
            return "JOB_MISMATCH"
        return live(job) or revalidate(gh, binding)
    return check
