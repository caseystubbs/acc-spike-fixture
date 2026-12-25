"""Fixtures and a fake GitHub for offline, deterministic intake tests. No network, no secrets."""
import copy
import json
from datetime import datetime, timezone

from acc import contract, intake
from acc.github import GitHubError
from acc.policy import load_policy

POL = load_policy()
REPO = "caseystubbs/acc-spike-fixture"
NOW = datetime(2026, 12, 19, 1, 0, 0, tzinfo=timezone.utc)
DEL = object()  # marker: remove this key


def brief(**over):
    b = {"schema": "acc.job.v1", "repository": REPO, "base_sha": "a" * 40,
         "goal": "Add a tiny pure helper with unit tests under fixture/.",
         "acceptance_criteria": ["helper returns the documented value", "unit tests pass"],
         "allowed_paths": ["fixture/**"], "allowed_commands": ["python -m unittest discover -s fixture"],
         "risk_class": "low", "mode": "balanced", "budget_cents": 150, "timeout_minutes": 45,
         "release_policy": "pr_only", "models": {"developer": "claude-sonnet-5-5", "reviewer": "gpt-6.2-sol"}}
    for k, v in over.items():
        if v is DEL:
            b.pop(k, None)
        else:
            b[k] = copy.deepcopy(v)
    return b


def issue_body(b=None, raw=None):
    block = raw if raw is not None else json.dumps(brief() if b is None else b, indent=2)
    return f"Job request.\r\n\r\n```acc-job\r\n{block}\r\n```\r\n"


def digest(b=None):
    job, errs = contract.validate(brief() if b is None else b, POL)
    assert not errs, errs
    return job.sha256()


def start(n=6, b=None):
    return f"ACC START job-{n} {digest(b)}"


def payload(body, n=6, cid=1001, login="caseystubbs", typ="User", app=None, ibody=None, state="open",
            issue_login="caseystubbs", pr=False, action="created", repo=REPO, omit_origin=False):
    comment = {"id": cid, "body": body, "user": {"login": login, "type": typ}, "performed_via_github_app": app}
    if omit_origin:
        del comment["performed_via_github_app"]
    issue = {"number": n, "state": state, "body": issue_body() if ibody is None else ibody,
             "user": {"login": issue_login, "type": "User"}}
    if pr:
        issue["pull_request"] = {"url": "x"}
    return {"action": action, "comment": comment, "issue": issue,
            "repository": {"full_name": repo, "owner": {"login": "caseystubbs"}}}


def authoritative(p):
    """What GitHub's REST API would return for the issue and comment an event points at."""
    issue = copy.deepcopy(p["issue"])
    comment = copy.deepcopy(p["comment"])
    comment.setdefault("performed_via_github_app", None)  # REST always carries the key
    comment["issue_url"] = f"https://api.github.com/repos/{REPO}/issues/{issue['number']}"
    return issue, comment


class FakeGitHub:
    """Like acc.github.GitHub. Bot posts are authored by github-actions[bot].

    `issue` and `comment` are the authoritative state a re-read returns; tests change them to simulate drift."""

    def __init__(self):
        self.comments, self.posted, self._id = [], [], 5000
        self.issue = self.comment = None
        self.fail = set()  # {"issue", "comment", "comment404"}
        self.reads = []

    def sync(self, p):
        self.issue, self.comment = authoritative(p)

    def get_issue(self, n):
        self.reads.append("issue")
        if "issue" in self.fail:
            raise GitHubError("GET issue failed: http 500", 500)
        return copy.deepcopy(self.issue)

    def get_comment(self, cid):
        self.reads.append("comment")
        if "comment404" in self.fail or self.comment is None:
            raise GitHubError("GET comment failed: http 404", 404)
        if "comment" in self.fail:
            raise GitHubError("GET comment failed: http 500", 500)
        return copy.deepcopy(self.comment)

    def list_comments(self, n):
        return copy.deepcopy(self.comments)

    def post_comment(self, n, body):
        self._id += 1
        c = {"id": self._id, "body": body, "user": {"login": "github-actions[bot]", "type": "Bot"}}
        self.comments.append(c)
        self.posted.append(body)
        return c

    def count(self, etype):
        return sum(1 for b in self.posted if f"**ACC · {etype}**" in b)


def run(client, body, mutate=None, **kw):
    """Deliver a comment event. `mutate(client)` runs after the authoritative state is set, to simulate drift."""
    p = payload(body, **kw)
    client.sync(p)
    if mutate:
        mutate(client)
    return intake.process(p, POL, REPO, client, NOW)
