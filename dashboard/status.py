"""Turns GitHub metadata into dashboard rows. Pure: no network, no files, no clock.

Comment text is untrusted display data. Only one line of one kind of comment is read, its fields are checked one by one,
and nothing else from any comment leaves this module.
"""
import json
import re

REPO = "caseystubbs/acc-spike-fixture"
OWNER = "caseystubbs"
# GitHub records which app posted a comment. Both agents post as the repository owner, so this is what tells them apart.
BUILDER_APP, REVIEWER_APP = 1236702, 1144995                        # Claude, ChatGPT connector
MARKER = "DASHBOARD-STATUS-V1 "
STAGES = ("Queued", "Building", "In review", "Changes requested", "Approved", "Completed", "Blocked")
OWNERS = ("Claude", "ChatGPT", "Casey", "none")
ACCEPTANCE = ("Approved", "Completed")
SHA = re.compile(r"[0-9a-f]{40}")
SECRET = re.compile(r"gh[pousr]_[A-Za-z0-9]{16}|github_pat_|(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16}|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{12}")
MAX_NEXT = 160


class Invalid(Exception):
    pass


def trusted(comment, owner=OWNER):
    user = comment.get("user") or {}
    app = (comment.get("performed_via_github_app") or {}).get("id")
    return user.get("login") == owner and app in (None, BUILDER_APP, REVIEWER_APP)    # None: typed by the owner


def parse_entry(comment, number, also=()):
    """The status entry on the first line of a comment, or Invalid with a reason that carries none of the comment."""
    line = str(comment.get("body") or "").split("\n", 1)[0].rstrip("\r")
    try:
        got = json.loads(line[len(MARKER):])
    except (ValueError, RecursionError):
        raise Invalid("it is not valid JSON") from None
    if type(got) is not dict or set(got) != {"job", "stage", "owner", "next", "pr", "head"}:
        raise Invalid("it does not have exactly job, stage, owner, next, pr and head")
    if type(got["job"]) is not int or got["job"] not in (number, *also):
        raise Invalid("it names another job")
    if got["stage"] not in STAGES or got["owner"] not in OWNERS:
        raise Invalid("its stage or owner is not a known value")
    pr, head, text = got["pr"], got["head"], got["next"]
    if pr is not None and (type(pr) is not int or pr <= 0):
        raise Invalid("its pr is not a pull request number")
    if head is not None and (type(head) is not str or not SHA.fullmatch(head) or pr is None):
        raise Invalid("its head is not a full commit SHA of a named pull request")
    if type(text) is not str or not text.strip():
        raise Invalid("it has no next action")
    text = " ".join(text.split())[:MAX_NEXT]
    got["next"] = "(hidden: looked like a secret)" if SECRET.search(got["next"]) else text
    if got["stage"] in ACCEPTANCE:
        if (comment.get("performed_via_github_app") or {}).get("id") != REVIEWER_APP:
            raise Invalid(f"'{got['stage']}' was not recorded by the independent reviewer")
        if comment.get("updated_at") != comment.get("created_at"):
            raise Invalid(f"the '{got['stage']}' entry was edited after it was posted")
        if head is None:
            raise Invalid(f"'{got['stage']}' names no exact head")
    return got


def latest_entry(comments, number, owner=OWNER, also=()):
    """Newest trusted status comment. A broken newest one is an error: an older entry is never quietly used instead."""
    found = [c for c in comments if trusted(c, owner) and str(c.get("body") or "").startswith(MARKER)]
    if not found:
        return None, None
    newest = max(found, key=lambda c: (str(c.get("created_at")), c.get("id") or 0))
    return parse_entry(newest, number, also), newest


def pr_number(number, comments):
    """Which pull request has to be read for this job, if any."""
    try:
        entry, _ = latest_entry(comments, number)
    except Invalid:
        return None
    return entry["pr"] if entry else None


def row(number, issue, comments, pull, repo_name=REPO, owner=OWNER, also=()):
    """One table row. `pull` is the PR named by the latest entry, or None if it could not be found."""
    title = " ".join(str(issue.get("title") or "").split())[:140]
    out = {"job": number, "title": "(hidden: looked like a secret)" if SECRET.search(title) else title,
           "stage": "Unknown", "owner": "Unknown", "next": "No status has been recorded for this job.", "updated": None,
           "issue_url": f"https://github.com/{repo_name}/issues/{number}", "pr": None, "pr_url": None, "head": None, "note": None}
    try:
        entry, comment = latest_entry(comments, number, owner, also)
    except Invalid as e:
        out["next"] = f"The latest status entry cannot be used: {e}."
        return out
    if entry is None:
        return out
    out["updated"] = comment.get("created_at")
    if entry["pr"] is not None:
        repo = (((pull or {}).get("head") or {}).get("repo") or {}).get("full_name")
        live = ((pull or {}).get("head") or {}).get("sha")
        if not pull or pull.get("number") != entry["pr"] or repo != repo_name or type(live) is not str:
            out["next"] = f"Pull request #{entry['pr']} named by the status entry could not be checked."
            return out
        out.update(pr=entry["pr"], pr_url=f"https://github.com/{repo_name}/pull/{entry['pr']}", head=live)
    out.update(stage=entry["stage"], owner=entry["owner"], next=entry["next"])
    if entry["head"] and entry["head"] != out["head"]:
        old, new = entry["head"][:7], out["head"][:7]
        if entry["stage"] in ACCEPTANCE:
            out.update(stage="In review", owner="ChatGPT", next="Review the new commits.",
                       note=f"Approval of {old} is out of date: the head is now {new}.")
        else:
            out["note"] = f"New commits since this entry ({old} to {new})."
    return out


def counts(rows):
    stages = [r["stage"] for r in rows]
    review, done = stages.count("In review"), stages.count("Completed") + stages.count("Merged")
    unknown, closed = stages.count("Unknown"), stages.count("Closed")
    return {"active": len(rows) - review - done - unknown - closed, "awaiting_review": review, "completed": done, "unknown": unknown}
