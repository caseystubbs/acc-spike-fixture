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

from integration import config

from . import jwt as sjwt

HOST = "https://api.github.com"
MAX_RESPONSE = 100_000
TIMEOUT = 20
MAX_TOKEN_LIFETIME = 3600 + 60      # GitHub installation tokens last an hour; anything longer is refused
MIN_REMAINING = 60                  # a token with less than this left is refused for use
REPO_NAME = config.REPO.split("/")[1]
PERMS = {"B": dict(config.APP_B_PERMISSIONS), "C": dict(config.APP_C_PERMISSIONS)}
PATHS = (re.compile(r"^/app/installations/[1-9][0-9]{0,15}$"), re.compile(r"^/app/installations/[1-9][0-9]{0,15}/access_tokens$"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class BoundedTransport:
    """Pinned host, two exact path shapes (GET installation, POST access token), no redirects, size and time bounded."""

    def __init__(self, opener=None):
        self._opener = opener or urllib.request.build_opener(_NoRedirect()).open

    def request(self, method, path, bearer, body=None):
        ok = (method == "GET" and body is None and PATHS[0].match(path or "")) or (
            method == "POST" and isinstance(body, dict) and PATHS[1].match(path or ""))
        if not ok or not isinstance(bearer, str) or not bearer:
            raise sjwt.SigningError("REQUEST_NOT_ALLOWED")
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        req = urllib.request.Request(HOST + path, data=data, method=method, headers={
            "Authorization": "Bearer " + bearer, "Accept": "application/vnd.github+json", "User-Agent": "acc-signing",
            "X-GitHub-Api-Version": "2022-11-28", **({"Content-Type": "application/json"} if data else {})})
        try:
            with self._opener(req, timeout=TIMEOUT) as r:
                status, raw = r.status, r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            raise sjwt.SigningError(f"HTTP_{e.code}")
        except (urllib.error.URLError, OSError):
            raise sjwt.SigningError("NETWORK")
        if len(raw) > MAX_RESPONSE:
            raise sjwt.SigningError("RESPONSE_OVERSIZE")
        try:
            return status, json.loads(raw)
        except ValueError:
            raise sjwt.SigningError("RESPONSE_MALFORMED")


class ScopedToken:
    """Holds an installation token in memory only. No repr, str, pickle or copy exposes it."""
    __slots__ = ("_v", "role", "expires_at", "permissions")

    def __init__(self, value, role, expires_at, permissions):
        object.__setattr__(self, "_v", value)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "expires_at", expires_at)
        object.__setattr__(self, "permissions", dict(permissions))

    def __setattr__(self, *a):
        raise AttributeError("immutable")

    def __repr__(self):
        return f"ScopedToken(role={self.role}, expires_at={self.expires_at}, token=<redacted>)"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("tokens are never persisted")

    def __copy__(self):
        raise TypeError("tokens are never copied")

    __deepcopy__ = lambda self, memo: (_ for _ in ()).throw(TypeError("tokens are never copied"))

    def authorization_header(self, now):
        if not (isinstance(now, int) and now + MIN_REMAINING < self.expires_at):
            raise sjwt.SigningError("TOKEN_EXPIRED")
        return {"Authorization": "Bearer " + self._v}


def _epoch(s):
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", s):
        raise sjwt.SigningError("EXPIRY_MALFORMED")
    try:
        return timegm(strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        raise sjwt.SigningError("EXPIRY_MALFORMED")


class InstallationClient:
    def __init__(self, role, app_id, installation_id, key_pem, transport, clock):
        if role not in PERMS:
            raise sjwt.SigningError("ROLE_INVALID")
        if not (isinstance(installation_id, int) and not isinstance(installation_id, bool) and installation_id > 0):
            raise sjwt.SigningError("INSTALLATION_INVALID")
        sjwt.load_private_key(key_pem)                      # fail early on a malformed, encrypted, non-RSA or short key
        self.role, self.app_id, self.installation_id = role, app_id, installation_id
        self._key, self._t, self._clock = bytes(key_pem), transport, clock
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
        if d.get("permissions") != PERMS[self.role]:
            raise sjwt.SigningError("INSTALLATION_PERMISSIONS")
        if d.get("repository_selection") != "selected" or d.get("suspended_at") is not None:
            raise sjwt.SigningError("INSTALLATION_SCOPE")
        return True

    def mint_token(self):
        self.verify_installation()
        status, d = self._t.request("POST", f"/app/installations/{self.installation_id}/access_tokens", self._jwt(),
                                    {"repositories": [REPO_NAME], "permissions": PERMS[self.role]})
        now = self._clock()
        if status != 201 or not isinstance(d, dict):
            raise sjwt.SigningError("TOKEN_REQUEST_FAILED")
        tok = d.get("token")
        if not isinstance(tok, str) or not tok or len(tok) > 1000:
            raise sjwt.SigningError("TOKEN_MALFORMED")
        if d.get("permissions") != PERMS[self.role]:
            raise sjwt.SigningError("TOKEN_PERMISSIONS")
        repos = d.get("repositories")
        if d.get("repository_selection") != "selected" or not isinstance(repos, list) or [
                r.get("full_name") if isinstance(r, dict) else None for r in repos] != [config.REPO]:
            raise sjwt.SigningError("TOKEN_REPOSITORY_SCOPE")
        exp = _epoch(d.get("expires_at"))
        if exp <= now + MIN_REMAINING or exp > now + MAX_TOKEN_LIFETIME:
            raise sjwt.SigningError("TOKEN_EXPIRY")
        return ScopedToken(tok, self.role, exp, PERMS[self.role])


def ensure_separate(b, c):
    """The approval identity and the witness identity must never share an app, installation or key."""
    if (b.role, c.role) != ("B", "C"):
        raise sjwt.SigningError("ROLES")
    if b.app_id == c.app_id or b.installation_id == c.installation_id or b.fingerprint == c.fingerprint:
        raise sjwt.SigningError("IDENTITIES_NOT_SEPARATE")
    return True
