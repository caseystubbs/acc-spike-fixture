"""Minimal GitHub issue-comment client (stdlib). Reads and one write. Never logs headers; no blind retries."""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request

MAX_PAGES = 10  # more than 1000 comments on one issue: fail closed rather than miss a claim


class GitHubError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _check_api_url(url: str) -> str:
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https" and u.hostname:
        return url.rstrip("/")
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost"):  # loopback only, for tests
        return url.rstrip("/")
    raise GitHubError("api url must be https")


class GitHub:
    def __init__(self, repo: str, token: str, api_url: str = "https://api.github.com"):
        if not token:
            raise GitHubError("missing token")
        self.repo, self._token, self.api = repo, token, _check_api_url(api_url)

    def _call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.api + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "acc-controller", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            code = e.code
            e.close()
            raise GitHubError(f"{method} {path.split('?')[0]} failed: http {code}", code) from None
        except (OSError, http.client.HTTPException, ValueError):  # URLError, timeouts, dropped connections, bad JSON
            raise GitHubError(f"{method} {path.split('?')[0]} failed: network or response error") from None

    def list_comments(self, issue_number: int) -> list:
        out = []
        for page in range(1, MAX_PAGES + 1):
            batch = self._call("GET", f"/repos/{self.repo}/issues/{issue_number}/comments?per_page=100&page={page}")
            if type(batch) is not list:
                raise GitHubError("unexpected response")
            out += batch
            if len(batch) < 100:
                return out
        raise GitHubError("too many comments")

    def post_comment(self, issue_number: int, body: str) -> dict:
        return self._call("POST", f"/repos/{self.repo}/issues/{issue_number}/comments", {"body": body})

    def get_issue(self, issue_number: int) -> dict:
        """The issue as it is now (authoritative), not as an old event described it."""
        d = self._call("GET", f"/repos/{self.repo}/issues/{issue_number}")
        if type(d) is not dict or d.get("number") != issue_number:
            raise GitHubError("unexpected response")
        return d

    def get_comment(self, comment_id: int) -> dict:
        d = self._call("GET", f"/repos/{self.repo}/issues/comments/{comment_id}")
        if type(d) is not dict or d.get("id") != comment_id:
            raise GitHubError("unexpected response")
        return d
