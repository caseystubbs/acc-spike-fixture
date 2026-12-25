"""Trusted job intake: decide what one `issue_comment` event may do. Fail closed.

Commands (the whole comment, nothing else, case-sensitive):
    ACC CHECK job-<issue number>            validate the brief; the reply carries the exact START command
    ACC START job-<issue number> <sha256>   start exactly the brief with that hash (once)

The event payload is only a pointer to *which* issue and comment to look at. Every authorization decision after the
cheap silent filters is made on the issue and comment as GitHub reports them now (re-read by id), so an edited or
deleted command, a changed or closed issue, an edited brief, or an unverifiable origin can never start a job.

Silent outcomes post nothing (not the owner, bot, not a command, pull request, or a rerun).
Visible outcomes post one INTAKE_DENIED or accepted event. No paid or model call happens here.
A failed authoritative read raises GitHubError: nothing is written and the run fails, so a rerun can try again.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime

from . import contract, events
from .github import GitHubError
from .policy import Policy

_CMD = re.compile(r"ACC (START|CHECK) (job-[0-9]{1,9})(?: ([0-9a-f]{64}))?\r?\n?", re.ASCII)
_PREFIXES = ("ACC START", "ACC CHECK")
_ORIGIN_KEY = "performed_via_github_app"


@dataclass(frozen=True)
class Outcome:
    action: str  # "ignore" or "post"
    reason: str
    issue_number: int | None = None
    event: dict | None = None


def _ignore(reason, n=None):
    return Outcome("ignore", reason, n)


def idem_key(repo: str, issue_number: int, brief_sha256: str) -> str:
    return hashlib.sha256(f"acc/v1\n{repo.lower()}\n{issue_number}\n{brief_sha256}".encode()).hexdigest()


def _origin(comment):
    """(ok, slug). ok is False unless the origin is explicit: key present and null (a person), or an app with a slug."""
    if type(comment) is not dict or _ORIGIN_KEY not in comment:
        return False, None
    app = comment[_ORIGIN_KEY]
    if app is None:
        return True, None
    if type(app) is dict and type(app.get("slug")) is str and app["slug"]:
        return True, app["slug"]
    return False, None


def handle(payload, pol: Policy, repo: str, client, now: datetime) -> Outcome:
    if type(payload) is not dict or payload.get("action") != "created":
        return _ignore("IGNORED_EVENT")
    comment, issue, repository = payload.get("comment"), payload.get("issue"), payload.get("repository")
    if not all(type(x) is dict for x in (comment, issue, repository)):
        return _ignore("MALFORMED_EVENT")
    if repository.get("full_name") != repo or repo.lower() not in pol.control_repos:
        return _ignore("CONTROL_REPO_NOT_ALLOWED")
    user, body, number = comment.get("user"), comment.get("body"), issue.get("number")
    if not (type(user) is dict and type(body) is str and type(number) is int and type(comment.get("id")) is int):
        return _ignore("MALFORMED_EVENT")
    login = user.get("login")
    if user.get("type") != "User" or (type(login) is str and login.endswith("[bot]")):
        return _ignore("BOT_ACTOR", number)
    if login != pol.authorized_owner:
        return _ignore("NOT_OWNER", number)
    if body[:9].upper() not in _PREFIXES:
        return _ignore("NOT_A_COMMAND", number)
    if "pull_request" in issue:
        return _ignore("PULL_REQUEST", number)

    job_id, cid = f"job-{number}", comment["id"]
    mine = [e for e in events.extract_events(client.list_comments(number)) if e["job_id"] == job_id]
    if any(e["trigger_comment_id"] == cid for e in mine):
        return _ignore("ALREADY_HANDLED", number)  # a workflow rerun of a comment that already got its record
    assigned = next((e for e in mine if e["type"] == "ASSIGNED"), None)
    seq = max((e["sequence"] for e in mine), default=0) + 1
    state = "QUEUED" if assigned else None

    def post(etype, data):
        ev = events.build_event(etype, job_id, seq, now, pol.version, state="QUEUED" if etype == "ASSIGNED" else state,
                                trigger_comment_id=cid, data=data)
        return Outcome("post", data.get("reason", etype), number, ev)

    def deny(reason, fields=()):
        return post("INTAKE_DENIED", {"reason": reason, "fields": list(fields)[:10]})

    # ---- authoritative re-read: from here on the payload is not trusted for anything but the two ids
    auth_issue = client.get_issue(number)
    try:
        auth_comment = client.get_comment(cid)
    except GitHubError as e:
        if e.status == 404:
            return deny("COMMAND_CHANGED")  # the command was deleted before we looked
        raise
    if auth_issue.get("number") != number or auth_comment.get("id") != cid:
        raise GitHubError("unexpected response")
    if "pull_request" in auth_issue:
        return _ignore("PULL_REQUEST", number)
    if auth_issue.get("state") != "open":
        return deny("ISSUE_NOT_OPEN")
    iuser = auth_issue.get("user")
    if not (type(iuser) is dict and iuser.get("login") == pol.authorized_owner and iuser.get("type") == "User"):
        return deny("ISSUE_NOT_OWNER_AUTHORED")
    cuser, issue_url = auth_comment.get("user"), auth_comment.get("issue_url")
    unchanged = (auth_comment.get("body") == body and type(cuser) is dict
                 and cuser.get("login") == pol.authorized_owner and cuser.get("type") == "User"
                 and type(issue_url) is str and issue_url.lower().endswith(f"/repos/{repo.lower()}/issues/{number}"))
    if not unchanged:
        return deny("COMMAND_CHANGED")
    ok, slug = _origin(auth_comment)
    if not ok:
        return deny("ORIGIN_UNVERIFIABLE")  # missing or malformed origin metadata is never treated as a person
    if _ORIGIN_KEY in comment and _origin(comment) != (ok, slug):
        return deny("ORIGIN_UNVERIFIABLE")  # the event and GitHub disagree about who posted it
    if slug not in pol.allowed_origins:
        return deny("UNAUTHORIZED_ORIGIN")

    m = _CMD.fullmatch(body)
    if not m or (m.group(1) == "START") != (m.group(3) is not None):
        return deny("MALFORMED_COMMAND")
    verb, cmd_job, cmd_hash = m.groups()
    if cmd_job != job_id:
        return deny("JOB_ID_MISMATCH")
    if assigned:
        if verb == "START" and cmd_hash == assigned["data"].get("brief_sha256"):
            return deny("DUPLICATE_START")
        return deny("ISSUE_ALREADY_BOUND")

    block = contract.extract_block(auth_issue.get("body"))
    if block is None:
        return deny("INVALID_BRIEF", ["brief_block"])
    try:
        raw = contract.parse_block(block)
    except ValueError:
        return deny("INVALID_BRIEF", ["brief_json"])
    job, errs = contract.validate(raw, pol)
    if errs:
        reason = "OUT_OF_SCOPE" if any(code == "scope" for _, code in errs) else "INVALID_BRIEF"
        return deny(reason, [f"{path}:{code}" for path, code in errs])

    digest = job.sha256()
    facts = {"brief_sha256": digest, "repository": job.repository, "base_sha": job.base_sha,
             "budget_cents": job.budget_cents, "timeout_minutes": job.timeout_minutes, "mode": job.mode,
             "developer": job.developer_model, "reviewer": job.reviewer_model, "risk_class": job.risk_class}
    if verb == "CHECK":
        return post("BRIEF_VALIDATED", {**facts, "start_command": f"ACC START {job_id} {digest}"})
    if cmd_hash != digest:
        return deny("BRIEF_HASH_MISMATCH")  # never start a different brief than the one the owner named
    return post("ASSIGNED", {**facts, "idem_key": idem_key(repo, number, digest), "origin": slug or "human"})


def process(payload, pol: Policy, repo: str, client, now: datetime) -> Outcome:
    """handle() then, if it asks for a record, write that one comment. The write is the claim: never retried blindly."""
    out = handle(payload, pol, repo, client, now)
    if out.action == "post":
        client.post_comment(out.issue_number, events.render(out.event))
    return out
