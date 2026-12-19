"""Authenticated receipt reader. Accepts ONLY issue comments that GitHub attributes to the OpenAI connector app (id 1144995),
by the repository owner's account, that were never edited, and whose body is exactly one strict receipt line. The worker app
(Claude, id 1236702), unattributed comments, edited comments and any other format are rejected. Two receipts for one PR are
ambiguous and neither is used. This proves the comment came through the OpenAI connector app; it does not prove independence
from the repository owner, whose delegated session it is."""
from __future__ import annotations

import json
import re

from gate import verifier as gv

from . import config

LINE = re.compile(r"^RECEIPT-V1 (\{.*\})$")
KEYS = {"pr", "base_sha", "head_sha", "diff_sha256", "cls", "files"}
MAX_BODY = 4000


def read_all_comments(gh, issue):
    """Every comment of the receipt issue, or None if unreadable or not exhausted within the page bound (fail closed)."""
    out = []
    for page in range(1, config.MAX_PAGES + 1):
        d = gh.json(f"/repos/{config.REPO}/issues/{issue}/comments?per_page={config.PAGE_SIZE}&page={page}")
        if not isinstance(d, list):
            return None
        out += d
        if len(d) < config.PAGE_SIZE:
            return out
    return None


def _reject(report, comment, why):
    report.append({"comment": comment.get("id") if isinstance(comment, dict) else None, "rejected": why})


def attribution_rejection(c):
    """None if the comment came through the OpenAI connector app, by the owner's account, never edited; else the reason."""
    if not isinstance(c, dict):
        return "NOT_A_COMMENT"
    app = c.get("performed_via_github_app")
    if not isinstance(app, dict) or app.get("id") is None:
        return "NO_APP_ATTRIBUTION"
    if app.get("id") == config.WORKER_APP_ID:
        return "WORKER_APP"
    if app.get("id") != config.CONNECTOR_APP_ID or app.get("slug") != config.CONNECTOR_APP_SLUG:
        return "OTHER_APP"
    user = c.get("user")
    if not isinstance(user, dict) or user.get("login") != config.OWNER:
        return "NOT_OWNER_ACCOUNT"
    if not isinstance(c.get("created_at"), str) or not c.get("created_at") or c.get("created_at") != c.get("updated_at"):
        return "EDITED"
    return None


def read_receipts(comments):
    """Return (TrustedReceipts built from attested rows, receipt comment ids by PR, report)."""
    report, found = [], {}
    for c in comments if isinstance(comments, list) else []:
        if not isinstance(c, dict):
            _reject(report, c, "NOT_A_COMMENT")
            continue
        why = attribution_rejection(c)
        if why:
            _reject(report, c, why)
            continue
        body = c.get("body")
        lines = [ln for ln in (body.strip().split("\n") if isinstance(body, str) else []) if ln.strip()]
        if not isinstance(body, str) or len(body) > MAX_BODY or len(lines) != 1:
            continue  # ordinary connector chatter is not a receipt and is not an error
        m = LINE.match(lines[0].strip())
        if not m:
            continue
        try:
            d = json.loads(m.group(1))
        except ValueError:
            _reject(report, c, "MALFORMED")
            continue
        if not isinstance(d, dict) or set(d) != KEYS or not isinstance(d["pr"], int) or isinstance(d["pr"], bool):
            _reject(report, c, "MALFORMED")
            continue
        found.setdefault(d["pr"], []).append((c["id"], d))
    rows, ids = [], {}
    for pr, items in sorted(found.items()):
        if len(items) != 1:
            report.append({"pr": pr, "rejected": "AMBIGUOUS_MULTIPLE_RECEIPTS", "comments": [i for i, _ in items]})
            continue
        cid, d = items[0]
        row = {"synthetic": False, "repo": config.REPO, "pr": pr, "cls": d["cls"], "base_sha": d["base_sha"],
               "head_sha": d["head_sha"], "diff_sha256": d["diff_sha256"], "files": d["files"]}
        row["id"] = gv.receipt_id(row)
        rows.append(row)
        ids[pr] = cid
    try:
        receipts = gv.TrustedReceipts.from_attested(json.dumps(rows))
    except gv.Deny as e:
        report.append({"rejected": e.code})
        receipts, ids = gv.TrustedReceipts.empty(), {}
    return receipts, ids, report
