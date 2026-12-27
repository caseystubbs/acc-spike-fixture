"""The only code that talks to GitHub: GET requests to api.github.com. No writes.

A credential is sent only when private mode supplies one; tracked and public modes never have one."""
import json
import time
import urllib.error
import urllib.request

from dashboard.status import REPO, pr_number

API = f"https://api.github.com/repos/{REPO}"
MAX_BYTES, MAX_PAGES = 5_000_000, 5


class FetchError(Exception):
    """Fixed text, safe to show."""

    def __init__(self, message, reset=None, denied=False, lost=False, status=None):
        super().__init__(message)
        self.reset, self.denied, self.lost = reset, denied, lost       # lost: access to what was asked for is gone
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class GitHub:
    def __init__(self, opener=None, token=None, base=API):
        self.opener = opener or urllib.request.build_opener(_NoRedirect())
        self.token, self.base = token, base
        self.limit, self.requests = None, 0

    def get(self, path, missing_ok=False):
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "project-dashboard"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token          # redirects are refused, so it goes nowhere else
        req = urllib.request.Request(self.base + path, method="GET", headers=headers)
        self.requests += 1
        try:
            with self.opener.open(req, timeout=15) as r:
                self.limit = _int(r.headers.get("X-RateLimit-Limit")) or self.limit
                return json.loads(r.read(MAX_BYTES))
        except urllib.error.HTTPError as e:
            if e.code == 404 and missing_ok:
                return None
            if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                raise FetchError("GitHub's hourly read limit is used up.", _int(e.headers.get("X-RateLimit-Reset"))) from None
            if e.code == 429 or (e.code == 403 and e.headers.get("Retry-After")):
                wait = _int(e.headers.get("Retry-After")) or 60
                raise FetchError("GitHub asked for a pause in reading (rate limit).", int(time.time()) + wait) from None
            raise FetchError(f"GitHub answered HTTP {e.code}.", denied=e.code == 401,
                             lost=e.code in (401, 403, 404, 410, 451), status=e.code) from None
        except Exception:  # noqa: BLE001
            raise FetchError("GitHub could not be reached or sent an unreadable answer.") from None

    def job(self, number):
        """(issue, comments, pull) for one tracked job."""
        issue = self.get(f"/issues/{number}")
        if not isinstance(issue, dict) or "pull_request" in issue:
            raise FetchError(f"#{number} in jobs.json is not an issue.")
        comments = []
        for page in range(1, MAX_PAGES + 1):
            got = self.get(f"/issues/{number}/comments?per_page=100&page={page}")
            if not isinstance(got, list):
                raise FetchError("GitHub sent an unexpected answer.")
            comments += got
            if len(got) < 100:
                break
        else:                                            # the newest entry could be on an unread page
            raise FetchError(f"#{number} has too many comments to read completely.")
        pr = pr_number(number, comments)
        return issue, comments, None if pr is None else self.get(f"/pulls/{pr}", missing_ok=True)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
