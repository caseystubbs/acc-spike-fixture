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
    rf"/(repos/{_REPO}(/[A-Za-z0-9_./-]+)*(\?[A-Za-z0-9_=&.-]*)?|installation/repositories|app/installations/[0-9]+)")
ACCEPTS = ("application/vnd.github+json", "application/vnd.github.diff")


def _safe_text(v):
    """Printable ASCII only: no newline, carriage return, control character or non-ASCII in a path or header value."""
    return isinstance(v, str) and bool(v) and v.isascii() and v.isprintable()


class TransportError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the credential must not be forwarded anywhere, same origin or not."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _canonical(path):
    base = path.split("?", 1)[0]
    return all(seg not in ("", ".", "..") for seg in base.split("/")[1:]) and "%" not in path and "\\" not in path


class HttpGetTransport:
    def __init__(self, token, opener=None):
        if not _safe_text(token) or token != token.strip():
            raise TransportError("NO_TOKEN")
        self._token = token
        self.real = opener is None            # only the built-in opener talks to api.github.com; an injected one is a test double
        self._opener = opener or urllib.request.build_opener(_NoRedirect()).open

    def __repr__(self):
        return "HttpGetTransport(read-only)"

    def get(self, path, accept="application/vnd.github+json"):
        """Return (status, bytes). 404 is a normal answer; anything else unexpected raises without leaking the token."""
        if not _safe_text(path) or not ALLOWED.fullmatch(path) or not _canonical(path) or accept not in ACCEPTS:
            raise TransportError("PATH_NOT_ALLOWED")
        req = urllib.request.Request(HOST + path, method="GET", headers={
            "Authorization": "Bearer " + self._token, "Accept": accept, "User-Agent": "acc-readonly",
            "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self._opener(req, timeout=20) as r:
                status = r.status
                body = r.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, b""
            # the cause carries the URL and header text: never chain it
            raise TransportError(f"HTTP_{e.code if isinstance(e.code, int) else 0}") from None  # every redirect: none followed
        except (urllib.error.URLError, OSError):
            raise TransportError("NETWORK") from None
        except Exception:  # noqa: BLE001  (anything else an opener raises may quote the URL or headers)
            raise TransportError("NETWORK") from None
        if status != 200:
            raise TransportError(f"HTTP_{status}")  # a 3xx from any opener is an error, never a result
        if len(body) > MAX_BYTES:
            raise TransportError("OVERSIZE")  # fail, never truncate
        return status, body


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
            raise TransportError("BAD_JSON") from None

    def raw(self, path, accept):
        status, body = self.t.get(path, accept)
        return None if status == 404 else body
