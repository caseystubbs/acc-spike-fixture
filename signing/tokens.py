"""Installation-token adapter for two SEPARATE identities: App B (checks write only plus necessary reads) and App C (contents
write only, for the witness branch). A client mints a short-lived JWT, verifies the installation (app id, permissions, selected
repository only, not suspended), requests a token narrowed to this repository and role permissions, and verifies the answer
(permissions, repository, expiry). The one request this module can make is the access-token POST; it cannot post a check,
comment, status or ref. Bounded, no redirects, no retries, fail closed. Tokens live only in memory and are never
printed, logged, pickled or persisted."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from calendar import timegm
from time import strptime
from types import MappingProxyType

from integration import config

from . import jwt as sjwt

HOST = "https://api.github.com"
MAX_RESPONSE = 100_000
TIMEOUT = 20
MAX_TOKEN_LIFETIME = 3600 + 60      # GitHub installation tokens last an hour; anything longer is refused
MIN_REMAINING = 60                  # a token with less than this left is refused for use
REPO_NAME = config.REPO.split("/")[1]
MEMBERSHIP_PERMS = MappingProxyType({"metadata": "read"})   # the only narrower request: read-only, to list the selected repository
PERMS = {"B": MappingProxyType(dict(config.APP_B_PERMISSIONS)), "C": MappingProxyType(dict(config.APP_C_PERMISSIONS))}
PATHS = (re.compile(r"^/app/installations/[1-9][0-9]{0,15}$"), re.compile(r"^/app/installations/[1-9][0-9]{0,15}/access_tokens$"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class BoundedTransport:
    """Pinned host, two exact path shapes (GET installation, POST access token), no redirects, size and time bounded."""

    def __init__(self, opener=None):
        self._opener = opener or urllib.request.build_opener(_NoRedirect()).open

    @staticmethod
    def _allowed(method, path, body):
        return bool((method == "GET" and body is None and PATHS[0].fullmatch(path)) or (
            method == "POST" and isinstance(body, dict) and PATHS[1].fullmatch(path)))

    def request(self, method, path, bearer, body=None):
        clean = isinstance(path, str) and path.isascii() and path.isprintable()  # no control characters, no newline
        if not (clean and self._allowed(method, path, body)) or not isinstance(bearer, str) or not bearer or not bearer.isascii() or not bearer.isprintable():
            raise sjwt.SigningError("REQUEST_NOT_ALLOWED") from None
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        req = urllib.request.Request(HOST + path, data=data, method=method, headers={
            "Authorization": "Bearer " + bearer, "Accept": "application/vnd.github+json", "User-Agent": "acc-signing",
            "X-GitHub-Api-Version": "2022-11-28", **({"Content-Type": "application/json"} if data else {})})
        try:
            with self._opener(req, timeout=TIMEOUT) as r:
                status, raw = r.status, r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            code = e.code if isinstance(e.code, int) else 0
            raise sjwt.SigningError(f"HTTP_{code}") from None   # the cause carries URL and header text: never chain it
        except (urllib.error.URLError, OSError):
            raise sjwt.SigningError("NETWORK") from None
        if len(raw) > MAX_RESPONSE:
            raise sjwt.SigningError("RESPONSE_OVERSIZE")
        try:
            return status, json.loads(raw)
        except ValueError:
            raise sjwt.SigningError("RESPONSE_MALFORMED") from None


class TrustedClock:
    """Wraps the injected clock: every reading must be a positive int (not bool) and never earlier than a previous one."""

    def __init__(self, fn):
        if not callable(fn):
            raise sjwt.SigningError("CLOCK_INVALID")
        self._fn, self._last = fn, 0

    def __call__(self):
        try:
            t = self._fn()
        except Exception:  # noqa: BLE001
            raise sjwt.SigningError("CLOCK_INVALID") from None
        if not (isinstance(t, int) and not isinstance(t, bool) and t > 0):
            raise sjwt.SigningError("CLOCK_INVALID")
        if t < self._last:
            raise sjwt.SigningError("CLOCK_BACKWARD")
        self._last = t
        return t


class ScopedToken:
    """Holds an installation token in memory only. No repr, str, pickle or copy exposes it; expiry is checked against the
    trusted clock that was bound at minting, never against a caller-supplied time; permission metadata is read-only."""
    __slots__ = ("_v", "_clock", "role", "expires_at", "permissions")

    def __init__(self, value, role, expires_at, permissions, clock):
        if not isinstance(clock, TrustedClock):
            raise sjwt.SigningError("CLOCK_INVALID")
        for k, v in (("_v", value), ("_clock", clock), ("role", role), ("expires_at", expires_at),
                     ("permissions", MappingProxyType(dict(permissions)))):
            object.__setattr__(self, k, v)

    def __setattr__(self, *a):
        raise AttributeError("immutable")

    def __delattr__(self, *a):
        raise AttributeError("immutable")

    def __repr__(self):
        return f"ScopedToken(role={self.role}, expires_at={self.expires_at}, token=<redacted>)"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("tokens are never persisted")

    def __copy__(self):
        raise TypeError("tokens are never copied")

    def __deepcopy__(self, memo):
        raise TypeError("tokens are never copied")

    def authorization_header(self):
        now = self._clock()
        if not now + MIN_REMAINING < self.expires_at:
            raise sjwt.SigningError("TOKEN_EXPIRED")
        return {"Authorization": "Bearer " + self._v}


def _epoch(s):
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", s):
        raise sjwt.SigningError("EXPIRY_MALFORMED")
    try:
        return timegm(strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        raise sjwt.SigningError("EXPIRY_MALFORMED") from None


class InstallationClient:
    def __init__(self, role, app_id, installation_id, key_pem, transport, clock):
        if role not in PERMS:
            raise sjwt.SigningError("ROLE_INVALID")
        if not (isinstance(installation_id, int) and not isinstance(installation_id, bool) and installation_id > 0):
            raise sjwt.SigningError("INSTALLATION_INVALID")
        sjwt.load_private_key(key_pem)                      # fail early on a malformed, encrypted, non-RSA or short key
        self.role, self.app_id, self.installation_id = role, app_id, installation_id
        self._key, self._t = bytes(key_pem), transport
        self._clock = clock if isinstance(clock, TrustedClock) else TrustedClock(clock)
        self.fingerprint = sjwt.public_fingerprint(key_pem)

    def __repr__(self):
        return f"InstallationClient(role={self.role}, app_id={self.app_id}, key=<redacted>)"

    def _jwt(self):
        return sjwt.mint_app_jwt(self._key, self.app_id, self._clock())

    def verify_installation(self):
        status, d = self._t.request("GET", f"/app/installations/{self.installation_id}", self._jwt())
        if status != 200 or not isinstance(d, dict):
            raise sjwt.SigningError("INSTALLATION_UNREADABLE")
        if d.get("app_id") != self.app_id or d.get("id") != self.installation_id:
            raise sjwt.SigningError("INSTALLATION_WRONG_IDENTITY")
        if d.get("permissions") != dict(PERMS[self.role]):
            raise sjwt.SigningError("INSTALLATION_PERMISSIONS")
        if d.get("repository_selection") != "selected" or d.get("suspended_at") is not None:
            raise sjwt.SigningError("INSTALLATION_SCOPE")
        return True

    def mint_token(self, perms=None):
        """`perms` is None (the role's own permissions) or MEMBERSHIP_PERMS (metadata read only); nothing else is accepted."""
        if perms is not None and perms is not MEMBERSHIP_PERMS:
            raise sjwt.SigningError("PERMISSIONS_NOT_ALLOWED")
        want = dict(perms if perms is not None else PERMS[self.role])
        self.verify_installation()
        status, d = self._t.request("POST", f"/app/installations/{self.installation_id}/access_tokens", self._jwt(),
                                    {"repositories": [REPO_NAME], "permissions": want})
        now = self._clock()
        if status != 201 or not isinstance(d, dict):
            raise sjwt.SigningError("TOKEN_REQUEST_FAILED")
        tok = d.get("token")
        if not isinstance(tok, str) or not tok or len(tok) > 1000:
            raise sjwt.SigningError("TOKEN_MALFORMED")
        if d.get("permissions") != want:
            raise sjwt.SigningError("TOKEN_PERMISSIONS")
        repos = d.get("repositories")
        if d.get("repository_selection") != "selected" or not isinstance(repos, list) or [
                r.get("full_name") if isinstance(r, dict) else None for r in repos] != [config.REPO]:
            raise sjwt.SigningError("TOKEN_REPOSITORY_SCOPE")
        exp = _epoch(d.get("expires_at"))
        if exp <= now + MIN_REMAINING or exp > now + MAX_TOKEN_LIFETIME:
            raise sjwt.SigningError("TOKEN_EXPIRY")
        return ScopedToken(tok, self.role, exp, want, self._clock)


def ensure_separate(b, c):
    """The approval identity and the witness identity must never share an app, installation or key."""
    if (b.role, c.role) != ("B", "C"):
        raise sjwt.SigningError("ROLES")
    if b.app_id == c.app_id or b.installation_id == c.installation_id or b.fingerprint == c.fingerprint:
        raise sjwt.SigningError("IDENTITIES_NOT_SEPARATE")
    return True
