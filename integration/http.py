"""Read-only GitHub transport: GET only, api.github.com only, repo-scoped paths only, no request body. The token is held
privately and never logged. The opener is injectable so tests never touch the network."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from . import config

HOST = "https://api.github.com"
MAX_BYTES = 4_000_000
_REPO = re.escape(config.REPO)
ALLOWED = re.compile(
    rf"^/(repos/{_REPO}(/[A-Za-z0-9_./-]+)*(\?[A-Za-z0-9_=&.-]*)?|installation/repositories|app/installations/\d+)$")


class TransportError(Exception):
    pass


class HttpGetTransport:
    def __init__(self, token, opener=None):
        if not token or not isinstance(token, str):
            raise TransportError("NO_TOKEN")
        self._token = token
        self._opener = opener or urllib.request.urlopen

    def __repr__(self):
        return "HttpGetTransport(read-only)"

    def get(self, path, accept="application/vnd.github+json"):
        """Return (status, bytes). 404 is a normal answer; anything else unexpected raises without leaking the token."""
        if not isinstance(path, str) or not ALLOWED.match(path):
            raise TransportError("PATH_NOT_ALLOWED")
        req = urllib.request.Request(HOST + path, method="GET", headers={
            "Authorization": "Bearer " + self._token, "Accept": accept, "User-Agent": "acc-readonly",
            "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self._opener(req, timeout=20) as r:
                return r.status, r.read(MAX_BYTES + 1)[:MAX_BYTES]
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, b""
            raise TransportError(f"HTTP_{e.code}")
        except (urllib.error.URLError, OSError):
            raise TransportError("NETWORK")


class GitHubRead:
    def __init__(self, transport):
        self.t = transport

    def json(self, path):
        status, body = self.t.get(path)
        if status == 404:
            return None
        try:
            return json.loads(body)
        except ValueError:
            raise TransportError("BAD_JSON")

    def raw(self, path, accept):
        status, body = self.t.get(path, accept)
        return None if status == 404 else body
