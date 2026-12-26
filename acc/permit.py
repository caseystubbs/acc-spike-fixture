"""Run permits: the stop is the default. An effect is admitted only while a comment the owner typed on the job's issue names this
process's nonce, read live from GitHub immediately before the effect.

    PERMIT-V1 job-<n> <contract sha256> <nonce> <max calls> <max cents> <ttl seconds>
    HOLD-V1 ...             on the job's issue or the control issue, any origin of the owner: this process stops for good
A closed control issue stops every job.

A stop therefore needs no record: withholding a permit is the stop. The nonce exists only in memory, so a restart, redeploy,
rollback or restore of any stored state makes every earlier permit useless. A failed read, a malformed record, a closed issue, a
revoked, expired or used-up permit, or an effect with an unknown outcome replaces the nonce: only a fresh permit resumes.

One lock for the whole process covers the read, the check and the effect, so nothing is sent after this process has seen a stop.
The price: one effect at a time.

Limits, stated: a request the owner could not deliver, while this process saw no failure, is honoured only when the permit
expires (at most MAX_TTL). A stop posted after the read and before the send, or during a call, is not seen in time. "Typed by the
owner" means GitHub reports no app: it cannot tell apart anyone else who holds the owner's browser session or personal token."""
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
_SEND = threading.RLock()                       # shared by every permit in the process: reading a stop and sending never interleave


def _need(ok, code):
    if not ok:
        raise AdapterDenied(code)


def _time(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def _record(c):
    """A complete, typed comment, or ValueError. A missing field is never read as "no"."""
    ok = (type(c) is dict and type(c.get("id")) is int and type(c.get("body")) is str and type(c.get("user")) is dict
          and type(c["user"].get("login")) is str and type(c["user"].get("type")) is str
          and type(c.get("updated_at")) is str and "performed_via_github_app" in c
          and type(c["performed_via_github_app"]) in (dict, type(None)))
    if not ok:
        raise ValueError("MALFORMED_COMMENT")
    _time(c.get("created_at"))
    return c


class RunPermit:
    """One job, one process. `admit(cents)` reserves one call and `cents` or raises; a reservation is never returned."""

    def __init__(self, read, pol, repo, issue, contract_sha256, *, control_issue, clock=time.time, monotonic=time.monotonic):
        self._read, self._owner, self._clock, self._mono = read, pol.authorized_owner, clock, monotonic
        self._repo, self._issue, self._control = repo, issue, control_issue
        self._job, self._sha = f"job-{issue}", contract_sha256
        self._held = False
        self._new()

    def _new(self):
        self._nonce, self._accepted, self._calls, self._cents = secrets.token_hex(16), None, 0, 0

    @property
    def nonce(self):
        return self._nonce

    def request_line(self, calls, cents, ttl):
        return f"PERMIT-V1 {self._job} {self._sha} {self._nonce} {calls} {cents} {ttl}"

    def void(self):
        with _SEND:
            self._new()

    def admit(self, cents):
        with _SEND:
            try:
                self._admit(cents)
            except AdapterDenied as d:
                if d.code not in ("PERMIT_ABSENT", "PERMIT_AMBIGUOUS", "BAD_COST"):
                    self._new()
                raise
            except Exception:  # noqa: BLE001  anything unreadable or unforeseen: whether a stop stands is unknown
                self._new()
                raise AdapterDenied("STOP_STATE_UNKNOWN") from None
            except BaseException:
                self._new()
                raise

    def _history(self, number):
        """(state, comments) of one issue, complete and typed."""
        path = f"/repos/{self._repo}/issues/{number}"
        issue = self._read.json(path)
        if type(issue) is not dict or issue.get("number") != number or issue.get("state") not in ("open", "closed"):
            raise ValueError("MALFORMED_ISSUE")
        rows = [_record(c) for c in _pages(self._read, path + "/comments?")]
        if len({c["id"] for c in rows}) != len(rows):
            raise ValueError("DUPLICATE_COMMENT")
        return issue["state"], rows

    def _admit(self, cents):
        _need(type(cents) is int and cents >= 0, "BAD_COST")
        _need(not self._held, "OWNER_HOLD")
        control_state, control = self._history(self._control)
        state, comments = self._history(self._issue)
        if any(c["user"]["login"] == self._owner and c["body"].startswith(HOLD) for c in control + comments):
            self._held = True
            raise AdapterDenied("OWNER_HOLD")
        _need(control_state == "open", "GLOBAL_STOP")
        _need(state == "open", "ISSUE_NOT_OPEN")
        found = [p for p in map(self._permit, comments) if p]
        _need(not self._accepted or self._accepted in found, "PERMIT_REVOKED")
        _need(found, "PERMIT_ABSENT")
        _need(len(found) == 1, "PERMIT_AMBIGUOUS")
        _, created, max_calls, max_cents, ttl = found[0]
        age = self._clock() - created
        _need(-SKEW <= age <= ttl, "PERMIT_EXPIRED")
        if self._accepted is None:
            self._until = self._mono() + ttl - max(age, 0)              # a wall clock set back cannot extend it
        _need(self._mono() <= self._until, "PERMIT_EXPIRED")
        self._accepted = found[0]
        _need(self._calls + 1 <= max_calls and self._cents + cents <= max_cents, "PERMIT_EXHAUSTED")
        self._calls, self._cents = self._calls + 1, self._cents + cents

    def _permit(self, c):
        """(id, created, calls, cents, ttl) if this comment is a permit for this process as it stands, else None."""
        m = PERMIT.fullmatch(c["body"])
        if not m or m.group(1, 2, 3) != (self._job, self._sha, self._nonce):
            return None
        calls, cents, ttl = (int(x) for x in m.group(4, 5, 6))
        if c["user"]["login"] != self._owner or c["user"]["type"] != "User" or c["performed_via_github_app"] is not None:
            return None
        if c["created_at"] != c["updated_at"] or calls > MAX_CALLS or ttl > MAX_TTL:
            return None
        return c["id"], _time(c["created_at"]), calls, cents, ttl


class PermitGate:
    """In front of an effect gate, never instead of it: a permit admits nothing the inner gate denies. `health` is required and
    returns None when the other dependencies answer (the store's step check); anything else voids the permit."""

    def __init__(self, permit, inner, health):
        if not callable(health):
            raise TypeError("HEALTH_REQUIRED")
        self._permit, self._inner, self._health = permit, inner, health

    def call(self, kind, cents, fn, *args):
        with _SEND:                                                     # held until the effect returns
            self._permit.admit(cents)
            try:
                code = self._health()
            except Exception:  # noqa: BLE001
                code = "DEPENDENCY_UNKNOWN"
            if code is not None:
                self._permit.void()
                raise AdapterDenied(code)
            try:
                return self._inner.call(kind, fn, *args)
            except BaseException:                                        # sent or not is unknown: authorize again
                self._permit.void()
                raise
