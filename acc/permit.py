"""Run permits: the stop is the default. One effect is admitted only while a comment the owner typed on the job's issue names
this process's nonce, read live from GitHub at admission and again at the moment of sending.

    PERMIT-V1 job-<n> <contract sha256> <nonce> 1 <max reserved cents> <ttl seconds>
    HOLD-V1 ...             on the job's issue or the control issue, any origin of the owner: this process stops for good
A closed control issue stops every job.

A permit is single use. The nonce exists only in memory, so a restart, redeploy, rollback or restore of any stored state makes
every earlier permit useless. Any stop, or anything unknown, malformed or ambiguous, advances a process-wide epoch that only
rises: every permit issued before it is dead, including those of objects that were not looking.

One job, one effect boundary and one effect in flight per process.

Limits, stated. These are properties of ONE process: separate processes, replicas or forks share neither lock nor epoch. A stop
the owner could not deliver, while this process saw no failure, is honoured only when the permit expires (at most MAX_TTL). A
stop posted after the final read and before or during the send is not seen (the read may take at most MAX_SEND_GAP). A control
issue closed and reopened with no read in between is not seen. "Typed by the owner" means GitHub reports no app: it does not
establish that it was the owner and not another holder of the owner's browser session or personal token."""
import datetime
import re
import secrets
import threading
import time

from .agent import AdapterDenied
from .dispatch import _pages

PERMIT = re.compile(r"PERMIT-V1 (job-[1-9][0-9]{0,8}) ([0-9a-f]{64}) ([0-9a-f]{32}) "
                    r"1 ([1-9][0-9]{0,3}) ([1-9][0-9]{1,2})\r?\n?", re.ASCII)
HOLD = "HOLD-V1"
MAX_TTL, SKEW, MAX_SEND_GAP = 900, 60, 10
_SEND = threading.RLock()                       # shared by every permit in the process: reading a stop and sending never interleave
_EPOCH = 0                                      # only rises; a nonce issued under an older value is dead
_HELD = False                                   # a seen HOLD: this process is finished
_IN_FLIGHT = False
_BOUNDARY = None                                # the one permit with an effect gate in this process


def _stop():
    global _EPOCH
    with _SEND:
        _EPOCH += 1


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
    """One job. `admit(cents)` opens the single use and `confirm(cents)` repeats every check at the moment of sending."""

    def __init__(self, read, pol, repo, issue, contract_sha256, *, control_issue, clock=time.time, monotonic=time.monotonic):
        self._read, self._owner, self._clock, self._mono = read, pol.authorized_owner, clock, monotonic
        self._max_cents = pol.max_budget_cents
        self._repo, self._issue, self._control = repo, issue, control_issue
        self._job, self._sha = f"job-{issue}", contract_sha256
        self._new()

    def _new(self):
        self._nonce, self._accepted, self._epoch = secrets.token_hex(16), None, _EPOCH

    def _sync(self):
        if self._epoch != _EPOCH:
            self._new()

    @property
    def nonce(self):
        with _SEND:
            self._sync()
            return self._nonce

    def request_line(self, cents, ttl):
        return f"PERMIT-V1 {self._job} {self._sha} {self.nonce} 1 {cents} {ttl}"

    def void(self):
        """A stop or an unknown: nothing issued so far in this process remains usable."""
        with _SEND:
            _stop()
            self._new()

    def consume(self):
        with _SEND:
            self._new()

    def admit(self, cents):
        with _SEND:
            self._checked(cents, first=True)

    def confirm(self, cents):
        with _SEND:
            self._checked(cents, first=False)

    def _checked(self, cents, first):
        try:
            _need(type(cents) is int and cents > 0, "BAD_COST")
            self._sync()
            _need(not _HELD, "OWNER_HOLD")
            if first:
                _need(self._accepted is None, "PERMIT_CONSUMED")
            else:
                _need(self._accepted is not None, "PERMIT_CONSUMED")    # never admitted, spent or voided since
            self._check(cents)
        except AdapterDenied as d:
            if d.code not in ("PERMIT_ABSENT", "BAD_COST"):
                self.void()
            raise
        except Exception:  # noqa: BLE001  anything unreadable or unforeseen: whether a stop stands is unknown
            self.void()
            raise AdapterDenied("STOP_STATE_UNKNOWN") from None
        except BaseException:
            self.void()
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

    def _check(self, cents):
        global _HELD
        started, wall = self._mono(), self._clock()
        control_state, control = self._history(self._control)
        state, comments = self._history(self._issue)
        if any(c["user"]["login"] == self._owner and c["body"].startswith(HOLD) for c in control + comments):
            _HELD = True
            raise AdapterDenied("OWNER_HOLD")
        _need(control_state == "open", "GLOBAL_STOP")
        _need(state == "open", "ISSUE_NOT_OPEN")
        # every mention of the nonce by the owner's account is evidence about this permit, valid or not
        claims = [c for c in comments if c["user"]["login"] == self._owner and self._nonce in c["body"]]
        _need(self._accepted is None or claims, "PERMIT_REVOKED")
        _need(claims, "PERMIT_ABSENT")
        _need(len(claims) == 1, "PERMIT_AMBIGUOUS")
        found = self._permit(claims[0])
        _need(found, "PERMIT_INVALID")
        _need(self._accepted is None or found == self._accepted, "PERMIT_REVOKED")
        _, created, max_cents, ttl = found
        now, mono = self._clock(), self._mono()
        age = now - created
        _need(-SKEW <= age <= ttl, "PERMIT_EXPIRED")
        if self._accepted is None:
            self._until = mono + ttl - max(age, 0)                      # a wall clock set back cannot extend it
        _need(mono <= self._until, "PERMIT_EXPIRED")
        _need(mono - started < MAX_SEND_GAP and now - wall < MAX_SEND_GAP, "BOUNDARY_SLOW")
        _need(cents <= max_cents, "COST_OVER_PERMIT")
        self._accepted = found

    def _permit(self, c):
        """(id, created, cents, ttl) if this comment is a valid permit for this process as it stands, else None."""
        m = PERMIT.fullmatch(c["body"])
        if not m or m.group(1, 2, 3) != (self._job, self._sha, self._nonce):
            return None
        cents, ttl = int(m.group(4)), int(m.group(5))
        if c["user"]["type"] != "User" or c["performed_via_github_app"] is not None:
            return None
        if c["created_at"] != c["updated_at"] or cents > self._max_cents or ttl > MAX_TTL:
            return None
        return c["id"], _time(c["created_at"]), cents, ttl


class PermitGate:
    """The effect boundary of the one job in this process, in front of an effect gate and never instead of it: a permit admits
    nothing the inner gate denies. `health` is required and returns None when the other dependencies answer."""

    def __init__(self, permit, inner, health):
        global _BOUNDARY
        if not callable(health):
            raise TypeError("HEALTH_REQUIRED")
        with _SEND:
            _need(_BOUNDARY is None or _BOUNDARY is permit, "ONE_JOB_PER_PROCESS")
            _BOUNDARY = permit
        self._permit, self._inner, self._health = permit, inner, health

    def call(self, kind, cents, fn, *args):
        global _IN_FLIGHT
        with _SEND:                                                     # held until the effect returns
            _need(not _IN_FLIGHT, "EFFECT_IN_FLIGHT")
            self._permit.admit(cents)
            _IN_FLIGHT, window = True, [True]

            def send(*a):
                """Run by the inner gate, so nothing slow can come between these checks and the effect."""
                _need(window, "PERMIT_CONSUMED")                        # once, and only while this call runs
                window.clear()
                try:
                    code = self._health()
                except Exception:  # noqa: BLE001
                    code = "DEPENDENCY_UNKNOWN"
                if code is not None:
                    self._permit.void()
                    raise AdapterDenied(code if type(code) is str else "DEPENDENCY_UNKNOWN")
                self._permit.confirm(cents)
                self._permit.consume()                                  # spent before the effect can have happened
                try:
                    return fn(*a)
                except BaseException:                                   # sent or not is unknown: stop everything
                    self._permit.void()
                    raise
            try:
                return self._inner.call(kind, send, *args)
            finally:
                window.clear()
                self._permit.consume()
                _IN_FLIGHT = False
