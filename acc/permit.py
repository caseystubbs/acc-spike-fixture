"""Run permits: the stop is the default. An effect is admitted only while a comment the owner typed on the job's issue names this
process's nonce, read live from GitHub immediately before the effect.

    PERMIT-V1 job-<n> <contract sha256> <nonce> <max calls> <max cents> <ttl seconds>
    HOLD-V1 ...                                   any origin of the owner: this process stops for good

A stop therefore needs no record: withholding a permit is the stop. The nonce exists only in memory, so a restart, redeploy,
rollback or restore of any stored state makes every earlier permit useless. A failed read, a closed issue, a revoked, expired or
used-up permit, or an effect with an unknown outcome replaces the nonce: only a fresh permit resumes.

Limits, stated: a request the owner could not deliver, while this process saw no failure, is honoured only when the permit
expires (at most MAX_TTL). A call already sent is not recalled. "Typed by the owner" means GitHub reports no app: it cannot tell
apart anyone else who holds the owner's browser session or personal token."""
import datetime
import re
import secrets
import threading
import time

from .agent import AdapterDenied
from .dispatch import _pages

PERMIT = re.compile(r"PERMIT-V1 (job-[1-9][0-9]{0,8}) ([0-9a-f]{64}) ([0-9a-f]{32}) "
                    r"([1-9][0-9]?) ([0-9]{1,4}) ([1-9][0-9]{1,2})\r?\n?", re.ASCII)
HOLD = "HOLD-V1"
MAX_TTL, MAX_CALLS, SKEW = 900, 20, 60


def _need(ok, code):
    if not ok:
        raise AdapterDenied(code)


class RunPermit:
    """One job, one process. `admit(cents)` reserves one call and `cents` or raises; a reservation is never returned."""

    def __init__(self, read, pol, repo, issue, contract_sha256, *, clock=time.time, monotonic=time.monotonic):
        self._read, self._owner, self._clock, self._mono = read, pol.authorized_owner, clock, monotonic
        self._path, self._job, self._sha = f"/repos/{repo}/issues/{issue}", f"job-{issue}", contract_sha256
        self._lock, self._held = threading.Lock(), False
        self._new()

    def _new(self):
        self._nonce, self._accepted, self._calls, self._cents = secrets.token_hex(16), None, 0, 0

    @property
    def nonce(self):
        return self._nonce

    def request_line(self, calls, cents, ttl):
        return f"PERMIT-V1 {self._job} {self._sha} {self._nonce} {calls} {cents} {ttl}"

    def void(self):
        with self._lock:
            self._new()

    def admit(self, cents):
        with self._lock:
            _need(type(cents) is int and cents >= 0, "BAD_COST")
            _need(not self._held, "OWNER_HOLD")
            try:
                issue = self._read.json(self._path)
                comments = _pages(self._read, self._path + "/comments?")
                state, rows = issue["state"], [(c, c.get("body"), c.get("user") or {}) for c in comments]
            except Exception:  # noqa: BLE001  unreadable or unbounded: whether a stop stands is unknown
                self._new()
                raise AdapterDenied("STOP_STATE_UNKNOWN") from None
            mine = [(c, body) for c, body, user in rows if user.get("login") == self._owner and type(body) is str]
            if any(body.startswith(HOLD) for _, body in mine):
                self._held = True
                self._new()
                raise AdapterDenied("OWNER_HOLD")
            if state != "open":
                self._new()
                raise AdapterDenied("ISSUE_NOT_OPEN")
            found = [p for p in (self._permit(c, body) for c, body in mine) if p]
            if self._accepted and self._accepted not in found:
                self._new()
                raise AdapterDenied("PERMIT_REVOKED")
            _need(found, "PERMIT_ABSENT")
            _need(len(found) == 1, "PERMIT_AMBIGUOUS")
            ident, created, max_calls, max_cents, ttl = found[0]
            age = self._clock() - created
            fresh = -SKEW <= age <= ttl
            if fresh and self._accepted is None:
                self._until = self._mono() + ttl - max(age, 0)          # a wall clock set back cannot extend it
            if not fresh or self._mono() > self._until:
                self._new()
                raise AdapterDenied("PERMIT_EXPIRED")
            self._accepted = found[0]
            if self._calls + 1 > max_calls or self._cents + cents > max_cents:
                self._new()
                raise AdapterDenied("PERMIT_EXHAUSTED")
            self._calls, self._cents = self._calls + 1, self._cents + cents

    def _permit(self, c, body):
        """(id, created, calls, cents, ttl) if this comment is a permit for this process as it stands, else None."""
        m = PERMIT.fullmatch(body)
        if not m or m.group(1, 2, 3) != (self._job, self._sha, self._nonce):
            return None
        calls, cents, ttl = (int(x) for x in m.group(4, 5, 6))
        if c["user"].get("type") != "User" or "performed_via_github_app" not in c or c["performed_via_github_app"] is not None:
            return None
        if type(c.get("id")) is not int or c.get("created_at") != c.get("updated_at") or calls > MAX_CALLS or ttl > MAX_TTL:
            return None
        try:
            created = datetime.datetime.strptime(c["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        except (TypeError, ValueError):
            return None
        return c["id"], created.timestamp(), calls, cents, ttl


class PermitGate:
    """In front of an effect gate, never instead of it: a permit admits nothing the inner gate denies. `health`, if given,
    returns None when the other dependencies answer (the store's step check); anything else voids the permit."""

    def __init__(self, permit, inner, health=None):
        self._permit, self._inner, self._health = permit, inner, health

    def call(self, kind, cents, fn, *args):
        if self._health is not None:
            try:
                code = self._health()
            except Exception:  # noqa: BLE001
                code = "DEPENDENCY_UNKNOWN"
            if code is not None:
                self._permit.void()
                raise AdapterDenied(code)
        self._permit.admit(cents)
        try:
            return self._inner.call(kind, fn, *args)
        except BaseException:                                            # sent or not is unknown: authorize again
            self._permit.void()
            raise
