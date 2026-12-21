"""Shadow gate adapter: reads GitHub through the read-only interface, reads attested receipts, runs the accepted verifier and
RETURNS a decision. It has no method that publishes a check, comment, status, ruleset or merge, and the decision carries
posts_check=False. A shadow success is not an approval and authorizes nothing."""
from __future__ import annotations

import re
from dataclasses import dataclass

from gate import verifier as gv

from . import config
from .receipt import read_all_comments, read_receipts


class GateTransport:
    """Maps GitHub read responses to the shape gate.verifier expects."""

    def __init__(self, gh):
        self.gh = gh

    def get_pr(self, repo, number):
        d = self.gh.json(f"/repos/{repo}/pulls/{number}")
        if not isinstance(d, dict):
            return None
        head_repo = ((d.get("head") or {}).get("repo") or {}).get("full_name") or ""
        return {"number": d.get("number"), "state": d.get("state"), "draft": bool(d.get("draft")),
                "merged": bool(d.get("merged")), "title": d.get("title") or "", "body": d.get("body") or "",
                "base_ref": (d.get("base") or {}).get("ref"), "base_sha": (d.get("base") or {}).get("sha"),
                "head_sha": (d.get("head") or {}).get("sha"), "head_repo": head_repo}

    def get_main_sha(self, repo):
        d = self.gh.json(f"/repos/{repo}/git/ref/heads/main")
        return ((d or {}).get("object") or {}).get("sha")

    def get_diff(self, repo, number, head):
        return self.gh.raw(f"/repos/{repo}/pulls/{number}", "application/vnd.github.diff")

    def get_file(self, repo, path, head):
        """Exact bytes of one file at the verified head SHA (read-only GET; path and ref are validated before use)."""
        if not (isinstance(path, str) and isinstance(head, str) and re.fullmatch(r"[0-9a-f]{40}", head)
                and re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_./-]*", path) and ".." not in path.split("/")):
            return None
        return self.gh.raw(f"/repos/{repo}/contents/{path}?ref={head}", "application/vnd.github.raw")

    def get_files(self, repo, number, head):
        out = []
        for page in range(1, 4):
            d = self.gh.json(f"/repos/{repo}/pulls/{number}/files?per_page=100&page={page}")
            if not isinstance(d, list):
                return None
            out += [{"filename": f.get("filename"), "status": f.get("status")} for f in d if isinstance(f, dict)]
            if len(d) < 100:
                return out
            if page >= 2:
                return None  # more than 200 files, or not provably exhausted: fail closed (the gate cap is 100 anyway)
        return None


@dataclass(frozen=True)
class ShadowResult:
    decision: object
    receipt_comment_id: object
    receipt_report: tuple
    posted: bool = False       # fixed: the shadow adapter cannot publish


def shadow_decide(gh, number, receipt_issue=None):
    issue = receipt_issue or config.DEFAULT.receipt_issue
    comments = read_all_comments(gh, issue)
    if comments is None:
        return ShadowResult(gv.Decision(False, "RECEIPT_SOURCE_UNREADABLE_OR_INCOMPLETE"), None, ())
    receipts, ids, report = read_receipts(comments)
    decision = gv.verify_bootstrap(GateTransport(gh), receipts, number)
    return ShadowResult(decision, ids.get(number), tuple(map(str, report)))
