"""P1E (offline): bounded, serialized job runner joining the reviewed components over mocked transports.

One job moves through DEVELOP -> COLLECT -> REVIEW (-> REVISE -> COLLECT -> REVIEW ...) -> AUTHORIZE -> WRITE -> GATE -> REPORT.
After every step the checkpoint is saved to the durable store, so a restarted process resumes from the last checkpoint.
Every external, possibly paid action is preceded by one atomic store record that also reserves its cost (the free source
upload has its own single-use record, made after the paid turn is reserved); an attempt that
was in flight when a process died is AMBIGUOUS and is never repeated: the job stops for a human, or, for the git write and
the gate check, is reconciled by READING the remote exactly once. The clock is injected (trusted); stop conditions
(cancellation, job deadline, lease, budget, revisions) are checked at every boundary and no new action starts after one.
Nothing here holds a credential, calls a network or merges. Errors are fixed codes; no untrusted text is echoed.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from types import MappingProxyType

from . import agent, broker, events, review
from integration import activation
from .agent import AdapterDenied, _need
from .store import DurableLedger, Store

MAX_STEPS = 60
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,64}")
_STATE = {"DONE": "COMPLETED", "FAILED": "FAILED", "CANCELLED": "CANCELLED", "NEEDS_HUMAN": "NEEDS_HUMAN",
          "PAUSED": "PAUSED", "EXPIRED": "FAILED"}
_STOPS = {"JOB_CANCELLED": "CANCELLED", "JOB_EXPIRED": "EXPIRED", "BUDGET_EXHAUSTED": "PAUSED", "UNKNOWN_COST": "PAUSED",
          "BAD_COST": "PAUSED", "COST_UNKNOWN": "PAUSED", "COST_OVER_RESERVE": "PAUSED",
          "COST_UNCERTAIN": "PAUSED", "AMBIGUOUS_ATTEMPT": "NEEDS_HUMAN"}
_BROKEN = frozenset({"ADMISSION_NOT_CURRENT", "ADMISSION_NOT_WITNESSED", "SOURCE_RECEIPT_MISMATCH"})   # records disagree
_LOST = frozenset({"LEASE_LOST", "LEASE_EXPIRED", "JOB_FINISHED", "CLOCK_REGRESSED", "BAD_CLOCK"})


class _Lost(Exception):
    """This process may no longer record anything for the job (lease lost or clock untrusted): stop without writing."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Stopped(activation.EffectDenied):
    """A lease, cancellation, stop or reservation check refused at the moment of sending: nothing was issued."""


class _Fenced:
    """The developer port behind the gate: the effects listed here run only if the runner admits them immediately before, and
    only while one runs does `may_send` admit its individual changes."""

    def __init__(self, inner, runner):
        self._inner, self._runner = inner, runner

    def __getattr__(self, name):
        attr = getattr(self._inner, name)                  # an absent optional operation stays absent
        if name not in ("prepare_source", "start"):
            return attr
        phase, run = ("upload" if name == "prepare_source" else "start"), self._runner

        def send(*a, **k):
            run._sending = (phase, k.get("source"))
            try:
                code = run._moment(*run._sending)
                if code is not None:
                    raise _Stopped(code)
                return attr(*a, **k)
            finally:
                run._sending = None
        return send


def _cand_to_j(c):
    return {**c, "patch": c["patch"].decode("utf-8")}


def _cand_from_j(j):
    return {**j, "patch": j["patch"].encode("utf-8")}


def _state_to_j(s):
    return {"job_id": s.job_id, "review_budget_cents": s.review_budget_cents, "spent_cents": s.spent_cents,
            "reviews": s.reviews, "revisions_used": s.revisions_used, "blocked": s.blocked,
            "seen": sorted([list(x) for x in s.seen]), "requests": sorted(s.requests), "status": s.status,
            "approved_candidate": s.approved_candidate, "receipt": dict(s.receipt) if s.receipt is not None else None}


def _state_from_j(j):
    return review.ReviewState(j["job_id"], j["review_budget_cents"], j["spent_cents"], j["reviews"], j["revisions_used"],
                              j["blocked"], frozenset(tuple(x) for x in j["seen"]), frozenset(j["requests"]), j["status"],
                              j["approved_candidate"], MappingProxyType(dict(j["receipt"])) if j["receipt"] else None)


def _rid(job_id, what, n=0):
    return hashlib.sha256(f"{job_id}|{what}|{n}".encode()).hexdigest()[:16]


class Runner:
    def __init__(self, store: Store, ledger: DurableLedger, clock, pol, *, owner, dev, api, sandbox, reviewer, remote,
                 checks, gate_app, poster, dev_reserve=60, revise_reserve=40, review_reserve=10, settle_reserve=20, waiter=None, settle_wait_seconds=0,
                 settle_poll_seconds=5):
        self.store, self.ledger, self.clock, self.pol, self.owner = store, ledger, clock, pol, owner
        fx = activation.new_gate()              # production: every effect is denied; see integration.activation
        self.effects = fx
        # every provider, write, check and comment effect goes through the one gate; reads and pure logic do not
        self._lease, self._job, self._sending = None, None, None
        self.dev = fx.wrap(_Fenced(dev, self), ("prepare_source", "start", "revise"), "provider_developer")
        self.sandbox = fx.wrap(sandbox, ("evaluate",), "provider_sandbox")
        self.reviewer = fx.wrap_callable(reviewer, "provider_reviewer")
        self.poster = fx.wrap(poster, ("post",), "comment_post")
        self.api = agent.GuardedTransport(api)
        self.broker = broker.Broker(ledger, remote)
        self.gate = broker.Gate(ledger, remote, checks, gate_app)
        self._reader = broker._Restricted(remote, broker.READER_OPS)
        # bounded wait for a running session to go idle. `waiter(seconds)` is injected; None keeps the stop-at-once behaviour.
        self.waiter, self.settle_wait, self.settle_poll = waiter, int(settle_wait_seconds), max(1, int(settle_poll_seconds))
        self.reserves = {"develop": dev_reserve, "revise": revise_reserve, "review": review_reserve, "settle": settle_reserve}

    # -- entry points --------------------------------------------------------------------------------------------------

    def start(self, job, job_id, idem_key):
        """Claim the job (atomic, once per job and idempotency key) and run it. A repeated START is denied."""
        now = self.clock.now()
        try:
            lease = self.store.claim(job_id, idem_key, self.owner, now, contract_sha256=job.sha256(),
                                     timeout_seconds=min(job.timeout_minutes, self.pol.max_timeout_minutes) * 60,
                                     budget_cents=min(job.budget_cents, self.pol.max_budget_cents))
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code}
        return self._drive(lease, job, job_id)

    def resume(self, job, job_id):
        """After a crash or a stalled process: take the job over once its lease has run out and continue from the checkpoint."""
        try:
            lease = self.store.acquire(job_id, self.owner, self.clock.now(), job.sha256())
        except AdapterDenied as d:
            return {"outcome": "DENIED", "code": d.code}
        return self._drive(lease, job, job_id)

    def cancel(self, job_id):
        self.store.cancel(job_id)

    def may_send(self, send=None):
        """For a developer adapter that makes several provider changes in one operation: None only if the effect gate and
        `_moment` admit one now, otherwise a fixed code. Ask it immediately before the bytes of each change are written."""
        if self._sending is None:
            return "NOT_ADMITTED"
        if send is None and getattr(self.dev, "manifest_epoch", None) is not None:
            return "NO_SEND_INTENT"                                # an adapter with a journal must name the recorded request
        try:
            return self.effects.call("provider_developer", self._moment, *self._sending, send)
        except activation.EffectDenied as x:
            return x.code

    def _moment(self, phase, source, send=None):
        """One durable admission (`Store.admit`) for this phase: the upload needs its own open record, the paid start needs the
        exact recorded receipt, and both need the open paid reservations. Anything unreadable raises, which denies."""
        lease = self._lease
        if lease is None:
            return "NOT_CLAIMED"
        open_, done = [("develop", "1")], []
        if getattr(self.dev, "cumulative_cents", None) is not None:
            open_.append(("settle", "0"))
        try:
            epoch = getattr(self.dev, "manifest_epoch", None)          # an approval names the one lease epoch it is for
            _need(epoch is None or epoch == lease.epoch, "MANIFEST_EPOCH_MISMATCH")
            if phase == "upload":
                open_.append(("source", "1"))
            elif getattr(self.dev, "prepare_source", None) is not None:
                _need(source is not None, "SOURCE_RECEIPT_MISMATCH")
                review.source_digest(source)
                _need(source["base_sha"] == self._job.base_sha, "SOURCE_RECEIPT_MISMATCH")
                done.append(("source", "1", source))
            self.store.admit(lease, self.clock, open_, done, send=send)
        except AdapterDenied as d:
            return d.code
        return None

    # -- the loop ------------------------------------------------------------------------------------------------------

    def _drive(self, lease, job, job_id):
        self._lease, self._job = lease, job
        self.ledger.bind(lease, self.clock)  # every ledger change from here on is fenced by this lease and the trusted clock
        try:
            for _ in range(MAX_STEPS):
                code = self.store.check(lease, self.clock.now())
                if code:
                    raise AdapterDenied(code)
                d = self.store.job(job_id)["data"]
                try:
                    res = getattr(self, "_step_" + d.get("step", "DEVELOP").lower())(lease, job, job_id, d)
                except AdapterDenied:
                    raise
                except Exception:  # noqa: BLE001  anything unforeseen: stop for a human, echo nothing
                    res = ("NEEDS_HUMAN", "RUNNER_ERROR")
                if res:
                    return self._finish(lease, job_id, *res)
            return self._finish(lease, job_id, "PAUSED", "STEP_LIMIT")
        except AdapterDenied as d:
            if d.code in _LOST:
                return {"outcome": "STOPPED", "code": d.code}
            self._stop_cleanup(lease, job_id)
            try:
                return self._finish(lease, job_id, _STOPS.get(d.code, "FAILED"), d.code)
            except AdapterDenied as e2:
                return {"outcome": "STOPPED", "code": e2.code}

    def _stop_cleanup(self, lease, job_id):
        """Any stop (cancel, expiry, halt) that lands while a paid session may be running: its `settle` reservation was made
        BEFORE the session could exist, so cleanup needs no new reservation and cannot be refused by the stop. At most one
        bounded interrupt, one reconcile; unresolved spend becomes the durable halt. Never starts a paid turn."""
        try:
            d = self.store.job(job_id)["data"]
            sid, key = d.get("session_id"), str(d.get("revisions", 0))
            if not sid:
                self._stop_unsaved()
                return
            a = self.store.get_attempt(job_id, "settle", key)
            if a is None or a["state"] != "STARTED" or a["epoch"] != lease.epoch:
                return                                           # nothing running that is ours, or already resolved once
            self._abandon(lease, job_id, sid, key, True, None)
        except Exception:  # noqa: BLE001  the stop code being reported must survive a failed cleanup
            pass

    def _stop_unsaved(self):
        """A paid turn may be running whose session id was never saved. Only the developer adapter can say which one, exactly
        or not at all. One best-effort stop through the gate. False if it was due and not sent."""
        stop = getattr(self.dev, "stop_unsaved", None)
        if stop is None:
            return True
        try:
            self.effects.call("provider_developer", stop)
        except Exception:  # noqa: BLE001  refused, unknown or failed: a person has to look
            return False
        return True

    def _reserve_settle(self, lease, key):
        """Reserve the settle cost with the paid turn, before the session can exist. Returns True when reserved."""
        if getattr(self.dev, "cumulative_cents", None) is None:
            return False
        self.store.attempt(lease, self.clock.now(), "settle", key, provider="anthropic", cents=self.reserves["settle"])
        return True

    def _release_settle(self, lease, key):
        self.store.finish_attempt(lease, self.clock.now(), "settle", key, result={"not_started": True}, actual_cents=0)

    def _save(self, lease, d, **upd):
        d.update(upd)
        self.store.checkpoint(lease, self.clock.now(), d)

    def _existing(self, job_id, kind, key):
        """None if never attempted; the stored result if DONE; raises a stop for any unfinished attempt (no replay)."""
        a = self.store.get_attempt(job_id, kind, key)
        if a is None:
            return None
        if a["state"] != "DONE":
            raise _Unfinished()
        return a["result"]

    # -- steps ---------------------------------------------------------------------------------------------------------

    def _step_develop(self, lease, job, job_id, d):
        try:
            prior = self._existing(job_id, "develop", "1")
        except _Unfinished:
            return ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT" if self._stop_unsaved() else "STOP_NOT_SENT")
        if prior is None:
            held = self._reserve_settle(lease, "0")
            try:
                self.store.attempt(lease, self.clock.now(), "develop", "1", provider="anthropic", cents=self.reserves["develop"])
            except AdapterDenied:
                if held:
                    self._release_settle(lease, "0")             # nothing was started: give the reservation back
                raise
            prep = getattr(self.dev, "prepare_source", None)
            if prep is not None:
                res = self._upload_source(lease, job, job_id, d, prep, held)
                if res:
                    return res
            try:
                got = self.dev.start(job_id, job, source=d["source"]) if "source" in d else self.dev.start(job_id, job)
                sid = got.get("session_id")
                if not (type(sid) is str and _SESSION.fullmatch(sid)):
                    raise ValueError("session")
            except activation.EffectDenied as x:                 # the gate guarantees nothing was issued: close both at zero cost
                return self._not_issued(lease, held, x)
            except Exception:  # noqa: BLE001
                stopped = self._stop_unsaved()                   # first: it must not depend on the store accepting more
                self.store.mark_ambiguous(lease, self.clock.now(), "develop", "1")
                return ("NEEDS_HUMAN", "DEVELOP_AMBIGUOUS" if stopped else "STOP_NOT_SENT")
            try:
                fin = self.store.finish_attempt(lease, self.clock.now(), "develop", "1", result={"session_id": sid, "source": d.get("source")},
                                                actual_cents=got.get("cost_cents"))
                self._save(lease, d, step="COLLECT", session_id=sid)
            except Exception:
                self._stop_unsaved()                             # running, and its id did not get saved
                raise
            return self._cost_stop(fin)
        self._save(lease, d, step="COLLECT", session_id=prior["session_id"])
        return None

    def _upload_source(self, lease, job, job_id, d, prep, held):
        """At most once per job: the single-use record is made before the upload, and an outcome that is not a valid receipt is
        left ambiguous for a person, never retried. The paid turn was not attempted, so its reservation is closed at zero."""
        try:
            self.store.attempt(lease, self.clock.now(), "source", "1", provider="none", cents=0)
        except AdapterDenied:
            self._close_unsent(lease, held)
            raise
        try:
            src = prep(job_id, job)                              # a free upload, only through the gate and the checks behind it
            review.source_digest(src)
            _need(src["base_sha"] == job.base_sha, "SOURCE_BASE_MISMATCH")
        except activation.EffectDenied as x:                     # refused before it was invoked
            if x.code not in _BROKEN and self._still_open(job_id, "source") and self._still_open(job_id, "develop"):
                self.store.finish_attempt(lease, self.clock.now(), "source", "1", result={"not_started": True}, actual_cents=0)
            return self._not_issued(lease, held, x)
        except Exception:  # noqa: BLE001  it may or may not have been uploaded
            self.store.mark_ambiguous(lease, self.clock.now(), "source", "1")
            self._close_unsent(lease, held)
            return ("NEEDS_HUMAN", "SOURCE_SNAPSHOT_FAILED")
        self.store.finish_attempt(lease, self.clock.now(), "source", "1", result=src, actual_cents=0)
        self._save(lease, d, source=src)                         # durable before the paid turn can start
        return None

    def _close_unsent(self, lease, held):
        self.store.finish_attempt(lease, self.clock.now(), "develop", "1", result={"not_started": True}, actual_cents=0)
        if held:
            self._release_settle(lease, "0")

    def _still_open(self, job_id, kind):
        a = self.store.get_attempt(job_id, kind, "1")
        return a is not None and a["state"] == "STARTED"

    def _not_issued(self, lease, held, x):
        if x.code in _BROKEN or not self._still_open(lease.job_id, "develop"):
            # the records are not what this process wrote: close nothing, free nothing
            for kind, key in (("source", "1"), ("develop", "1"), ("settle", "0")):
                if self.store.get_attempt(lease.job_id, kind, key) is not None:
                    self.store.mark_ambiguous(lease, self.clock.now(), kind, key)      # touches open records only
            return ("NEEDS_HUMAN", x.code)
        self._close_unsent(lease, held)
        if isinstance(x, _Stopped):
            raise AdapterDenied(x.code)                          # cancelled, expired, fenced out: end as that stop does
        return ("PAUSED", x.code)

    @staticmethod
    def _cost_stop(fin):
        if fin["unknown_cost"]:
            return ("PAUSED", "COST_UNKNOWN")  # the whole reservation stays counted; nothing more is started
        if fin["overrun"]:
            return ("PAUSED", "COST_OVER_RESERVE")
        return None

    def _settle(self, lease, job_id, d):
        """After a paid turn: read the provider's cumulative cost once the turn has really finished and durably book any
        excess over what is already counted (caps only admit work; they do not bound cost). One `settle` attempt per turn.
        Before EVERY read (the first one after a restart and every one after a sleep) the persisted deadline, the lease, the
        cancel flag and the sticky halt are checked. A session found still running is never abandoned: it is interrupted
        once and reconciled, or the unresolved spend is left as a durable halt. A dev without `cumulative_cents` (a test
        double) has nothing to settle."""
        read = getattr(self.dev, "cumulative_cents", None)
        if read is None:
            return None
        key, sid = str(d.get("revisions", 0)), d["session_id"]
        dk = f"settle_deadline_{key}"
        pre = self.store.get_attempt(job_id, "settle", key)
        mine = pre is not None and pre["state"] == "STARTED" and pre["epoch"] == lease.epoch   # reserved with the paid turn
        if not mine:
            try:
                if self._existing(job_id, "settle", key) is not None:
                    return None
            except _Unfinished:
                return ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT")    # includes a settle that was open when a process died
        if dk not in d:
            self._save(lease, d, **{dk: self.clock.now() + max(0, self.settle_wait)})   # durable before the first read
        opened, used = mine, None
        for _ in range(self.settle_wait // self.settle_poll + 2):          # bounded: never an open-ended loop
            now = self.clock.now()
            late = now > d[dk]                                   # strictly past: the deadline instant itself still allows one read
            stop = None if late else self.store.check(lease, now)           # renews the lease; cancel, expiry, halt still bind
            if late or stop:
                if stop in _LOST:
                    raise AdapterDenied(stop)                              # not our job any more: nothing is ours to settle
                res = self._abandon(lease, job_id, sid, key, opened, "SESSION_SETTLE_TIMEOUT" if late else None)
                if stop:
                    raise AdapterDenied(stop)
                return res
            try:
                used = read(sid)
                break
            except Exception as e:  # noqa: BLE001
                c = getattr(e, "code", None)
            if c == "GUIDANCE_PENDING":
                try:
                    g = agent.poll(self.api, job_id, sid)
                    if g.get("state") == "GUIDANCE":
                        self._save(lease, d, guidance=g["request"])        # durable question; the idle session is not spending
                except Exception:  # noqa: BLE001
                    pass
                return self._idle_stop(lease, job_id, sid, key, opened, "GUIDANCE_REQUIRED")
            if c == "BUDGET_PAUSED":
                return self._idle_stop(lease, job_id, sid, key, opened, c)
            if c != "NOT_IDLE":
                return self._abandon(lease, job_id, sid, key, opened, "USAGE_UNREADABLE", interrupt=False)
            if self.waiter is None or self.settle_wait <= 0:
                return self._abandon(lease, job_id, sid, key, opened, "SESSION_NOT_SETTLED")
            if not opened:
                self.store.attempt(lease, now, "settle", key, provider="anthropic", cents=self.reserves["settle"])
                opened = True                                              # reserved while we wait, so no exit can lose it
            self.waiter(self.settle_poll)
        if used is None:
            return self._abandon(lease, job_id, sid, key, opened, "SESSION_SETTLE_TIMEOUT")
        if not opened:
            self.store.attempt(lease, self.clock.now(), "settle", key, provider="anthropic", cents=self.reserves["settle"])
        return self._book(lease, job_id, key, used)

    def _idle_stop(self, lease, job_id, sid, key, opened, code):
        """The session is idle (budget-paused or waiting on a person): book what the turn really cost and close the
        reservation, so no open attempt outlives the job. Unprovable cost stays an unresolved-spend halt."""
        res = self._abandon(lease, job_id, sid, key, opened, None, interrupt=False)
        return res if res and res[1] is not None and res[0] != "PAUSED" else ("NEEDS_HUMAN", code)

    def _book(self, lease, job_id, key, used):
        counted = self.store.spend(job_id)["by_provider"].get("anthropic", 0) - self.reserves["settle"]
        excess = max(0, used - counted)                          # delta against everything already booked: no double count
        fin = self.store.finish_attempt(lease, self.clock.now(), "settle", key,
                                        result={"cumulative_cents": used, "counted_before": counted, "excess_cents": excess},
                                        actual_cents=excess)
        return self._cost_stop(fin)

    def _abandon(self, lease, job_id, sid, key, opened, code, interrupt=True):
        """The session may still be spending. Interrupt it once (through the effect gate) and reconcile once; if that
        proves the cumulative cost, book it. Otherwise leave the open reservation as an unresolved, durable spend halt."""
        if not opened:
            self.store.attempt(lease, self.clock.now(), "settle", key, provider="anthropic", cents=self.reserves["settle"])
        used = None
        try:
            if interrupt and getattr(self.dev, "interrupt", None) is not None:
                self.effects.call("provider_developer", self.dev.interrupt, sid)
            used = self.dev.settled_cents(sid)
        except Exception:  # noqa: BLE001  unknown whether it stopped or what it cost
            used = None
        if used is None:
            self.store.mark_ambiguous(lease, self.clock.now(), "settle", key)    # durable halt: no paid work, any job, until resolved
            return ("NEEDS_HUMAN", "SPEND_UNRESOLVED")
        stop = self._book(lease, job_id, key, used)
        return stop or ("PAUSED", code)

    def _step_collect(self, lease, job, job_id, d):
        stop = self._settle(lease, job_id, d)
        if stop:
            return stop
        cand = agent.collect_artifacts(self.api, job, self.pol, d["session_id"])  # read-only, bounded, verified
        upd = {"step": "REVIEW", "candidate": _cand_to_j(cand)}
        if "review" not in d:
            upd.update(review=_state_to_j(review.new_state(job_id, min(job.budget_cents, 300))), round=0, revisions=0)
        self._save(lease, d, **upd)

    def _step_review(self, lease, job, job_id, d):
        cand, st, n = _cand_from_j(d["candidate"]), _state_from_j(d["review"]), d["round"] + 1
        try:
            prior = self._existing(job_id, "review", str(n))
        except _Unfinished:
            return ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT")
        if prior is None:
            self.store.attempt(lease, self.clock.now(), "review", str(n), provider="openai", cents=self.reserves["review"])
            try:
                new, out = review.review_candidate(st, job, self.pol, cand, self.sandbox, self.reviewer,
                                                   request_id=_rid(job_id, "review", n),
                                                   reserve_cents=min(self.reserves["review"], st.review_budget_cents),
                                                   source=d.get("source"))
            except Exception:  # noqa: BLE001
                self.store.mark_ambiguous(lease, self.clock.now(), "review", str(n))
                return ("NEEDS_HUMAN", "REVIEW_AMBIGUOUS")
            prior = {"state": _state_to_j(new), "outcome": out["outcome"], "code": out["code"],
                     "findings": out["blocking_findings"], "approval": out.get("approval")}
            if out["code"] in ("REVIEWER_FAILED", "COST_UNREPORTED"):  # the reviewer call may have been billed: cost unknown
                self.store.mark_ambiguous(lease, self.clock.now(), "review", str(n))
                self._save(lease, d, review=prior["state"], round=n)
                return ("PAUSED", out["code"])
            fin = self.store.finish_attempt(lease, self.clock.now(), "review", str(n), result=prior,
                                            actual_cents=new.spent_cents - st.spent_cents)
            stop = self._cost_stop(fin)
        else:
            stop = None
        outcome, code = prior["outcome"], prior["code"]
        nxt = {"APPROVED": "AUTHORIZE", "REVISE": "REVISE", "BLOCKED": "REVIEW"}.get(outcome)
        self._save(lease, d, review=prior["state"], round=n, findings=prior["findings"], approval=prior["approval"],
                   step=nxt or d["step"])
        if stop:
            return stop
        if nxt:
            return None
        if outcome == "REJECTED":
            return ("FAILED", "REVIEW_REJECTED")
        if outcome == "NEEDS_HUMAN":
            return ("NEEDS_HUMAN", code or "REVIEW_ESCALATED")
        return ("PAUSED", code or "REVIEW_STOPPED")

    def _step_revise(self, lease, job, job_id, d):
        k = d["revisions"] + 1
        try:
            prior = self._existing(job_id, "revise", str(k))
        except _Unfinished:
            return ("NEEDS_HUMAN", "AMBIGUOUS_ATTEMPT")
        stop = None
        if prior is None:
            blocker = getattr(self.dev, "revision_blocker", None)   # before reserving or sending anything
            if blocker is not None:
                try:
                    why = blocker(d["session_id"])
                except Exception:  # noqa: BLE001
                    why = "REVISE_UNVERIFIED"
                if why:
                    return ("NEEDS_HUMAN", why)
            held = self._reserve_settle(lease, str(k))
            try:
                self.store.attempt(lease, self.clock.now(), "revise", str(k), provider="anthropic", cents=self.reserves["revise"])
            except AdapterDenied:
                if held:
                    self._release_settle(lease, str(k))
                raise
            try:
                got = self.dev.revise(d["session_id"], d["findings"])
                cost = got.get("cost_cents")
            except Exception:  # noqa: BLE001
                self.store.mark_ambiguous(lease, self.clock.now(), "revise", str(k))
                return ("NEEDS_HUMAN", "REVISE_AMBIGUOUS")
            stop = self._cost_stop(self.store.finish_attempt(lease, self.clock.now(), "revise", str(k),
                                                             result={"revision": k}, actual_cents=cost))
        self._save(lease, d, step="COLLECT", revisions=k)
        return stop

    def _step_authorize(self, lease, job, job_id, d):
        cand, st = _cand_from_j(d["candidate"]), _state_from_j(d["review"])
        e = self.ledger.live_for_job(job_id)  # a crash after issue and before the checkpoint resumes the same authorization
        if e is not None:
            auth = e["auth"]
        else:
            now = self.clock.now()
            ev = review.gather_evidence(self.sandbox, job, self.pol, cand, _rid(job_id, "evidence"), d.get("source"))
            ttl = min(broker.MAX_TTL_SECONDS, self.store.job(job_id)["deadline"] - now)
            if ttl < 1:
                return ("EXPIRED", "JOB_EXPIRED")
            auth = broker.authorize(self.ledger, job, self.pol, job_id=job_id, contract_sha256=job.sha256(), candidate=cand,
                                    evidence=ev, approval=d["approval"], review_state=st, now=now, ttl_seconds=ttl)
        self._save(lease, d, step="WRITE", auth=auth)

    def _rebuild_proof(self, a, e):
        b, pr = self._reader.read_branch(a["repo"], a["head_branch"]), self._reader.find_pr(a["repo"], a["head_branch"])
        proof = {"job_id": a["job_id"], "auth_id": a["auth_id"], "repo": a["repo"], "branch": a["head_branch"],
                 "head_sha": b["head_sha"], "parent_sha": b["parent_sha"], "tree_sha256": b["tree_sha256"],
                 "patch_sha256": a["patch_sha256"], "evidence_sha256": a["evidence_sha256"],
                 "review_sha256": a["review_sha256"], "pr_number": pr["number"]}
        return proof if broker._h(proof) == e["proof_sha256"] else None  # only what the ledger proved, byte for byte

    def _step_write(self, lease, job, job_id, d):
        a, cand = d["auth"], _cand_from_j(d["candidate"])
        e = self.ledger.entry(a["auth_id"])
        if e is None:
            return ("FAILED", "UNKNOWN_AUTHORIZATION")
        if e["state"] == "ISSUED":
            out = self.broker.execute(a, job, self.pol, cand, self.clock.now())
            e = self.ledger.entry(a["auth_id"])
        elif e["state"] == "WRITTEN":
            out = {"outcome": "WRITTEN", "proof": self._rebuild_proof(a, e)}
            if out["proof"] is None:
                return ("NEEDS_HUMAN", "PROOF_UNVERIFIED")
        else:
            out = {"outcome": e["state"], "code": "RECOVERED"}
        if out["outcome"] == "AMBIGUOUS":
            if e["reconciles"] != 0:
                return ("NEEDS_HUMAN", "WRITE_UNRESOLVED")  # the one read-only reconciliation was already used
            out = self.broker.reconcile(a, self.clock.now())
            if out["outcome"] != "WRITTEN":
                return ("NEEDS_HUMAN", out["code"] or "WRITE_UNRESOLVED")
        if out["outcome"] == "WRITTEN":
            self._save(lease, d, step="GATE", proof=out["proof"])
            return None
        if out["outcome"] == "WRITING":
            return ("NEEDS_HUMAN", "WRITE_IN_FLIGHT")
        if out["outcome"] == "DENIED" and (out.get("code") in _LOST or out.get("code") in _STOPS):
            raise AdapterDenied(out["code"])  # lease lost, cancelled or past its deadline at the last boundary
        return ("FAILED", out.get("code") or "WRITE_FAILED")

    def _step_gate(self, lease, job, job_id, d):
        a = d["auth"]
        if "proof" not in d:
            e = self.ledger.entry(a["auth_id"])
            proof = self._rebuild_proof(a, e) if e and e["state"] == "WRITTEN" else None
            if proof is None:
                return ("NEEDS_HUMAN", "PROOF_UNVERIFIED")
            self._save(lease, d, proof=proof)
        proof, g = d["proof"], self.ledger.entry(a["auth_id"])["gate"]
        if g == "PUBLISHED":  # recorded before a restart: success is claimed only after a fresh read-only check of the context
            out = self.gate.revalidate(proof, self.clock.now())
        elif g == "ATTEMPTED":  # a publish was started before: only a read-only look, never a second publish
            out = self.gate.reconcile_gate(proof, self.clock.now())
        else:
            out = self.gate.publish(proof, self.clock.now())
            if out["outcome"] == "AMBIGUOUS":
                out = self.gate.reconcile_gate(proof, self.clock.now())
        if out["outcome"] == "PUBLISHED":
            self._save(lease, d, step="REPORT")
            return None
        if out["outcome"] == "DENIED" and g is None:
            return ("FAILED", out["code"])
        return ("NEEDS_HUMAN", out.get("code") or "GATE_UNRESOLVED")

    def _step_report(self, lease, job, job_id, d):
        # success is claimed only after a fresh read-only check of the exact current context (also after a restart)
        out = self.gate.revalidate(d["proof"], self.clock.now())
        return ("DONE", None) if out["outcome"] == "PUBLISHED" else ("NEEDS_HUMAN", out["code"] or "GATE_UNRESOLVED")

    # -- the final report ----------------------------------------------------------------------------------------------

    def _finish(self, lease, job_id, state, code):
        now = self.clock.now()
        d = self.store.job(job_id)["data"]
        spend = self.store.spend(job_id)
        proof, cand = d.get("proof") or {}, d.get("candidate") or {}
        data = {"outcome": state, "code": code, "step": d.get("step", "DEVELOP"), "spent_cents": spend["total_cents"],
                "anthropic_cents": spend["by_provider"].get("anthropic", 0),
                "openai_cents": spend["by_provider"].get("openai", 0), "review_rounds": d.get("round", 0),
                "revisions": d.get("revisions", 0), "candidate_sha256": cand.get("patch_sha256"),
                "head_sha": proof.get("head_sha"), "pr_number": proof.get("pr_number"), "gate_published": state == "DONE",
                "halt": self.store.job(job_id)["halt"]}
        text = events.render(events.build_event("FINAL_REPORT", job_id, 1, datetime.fromtimestamp(now, timezone.utc),
                                                self.pol.version, state=_STATE[state], data=data))
        delivery = "POSTED"
        try:
            self.store.attempt(lease, self.clock.now(), "report", "1", provider="none", cents=0, stop=False)
            try:
                self.poster.post(job_id, text)
                self.store.finish_attempt(lease, self.clock.now(), "report", "1", result={"delivery": "POSTED"}, actual_cents=0)
            except activation.EffectDenied:  # provably not sent: settle it, or a restart would find it unresolved and halt
                self.store.finish_attempt(lease, self.clock.now(), "report", "1", result={"delivery": "DISABLED"}, actual_cents=0)
                delivery = "DISABLED"
            except Exception:  # noqa: BLE001  it may or may not have posted: never post twice
                self.store.mark_ambiguous(lease, self.clock.now(), "report", "1")
                delivery = "UNCONFIRMED"
        except AdapterDenied as x:
            if x.code in _LOST:
                raise
            delivery = "UNCONFIRMED"  # already attempted once: the stored report stands, no second post
        report = {**data, "delivery": delivery}
        self.store.finish_job(lease, self.clock.now(), state, report)
        return {"outcome": state, "code": code, "report": report, "comment": text}


class _Unfinished(Exception):
    pass
