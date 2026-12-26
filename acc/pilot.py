"""First automated job, deny-only: the runner with its developer start behind a run permit AND the unchanged denying gate.

    permit (acc.permit) -> the runner's own activation gate, which always denies -> developer.start

The permit is in front of the gate and never instead of it, so a valid permit still ends in LIVE_DISABLED. One process serves one
job: the one whose issue and contract hash the permit names. Nothing imports this module; there is no entry point and no live mode."""
from integration import activation

from . import permit as permits
from . import runner
from .agent import AdapterDenied


class _Developer:
    """The developer port of one pilot job. Only `start` exists as an effect; a refusal made before it was invoked is reported to
    the runner as "not issued" (zero cost), anything raised after it was invoked stays an unknown outcome."""

    def __init__(self, inner, gate, cents):
        self._inner, self._gate, self._cents = inner, gate, cents
        if hasattr(inner, "cumulative_cents"):
            self.cumulative_cents = inner.cumulative_cents                  # a read; keeps the runner's settle reservation

    def start(self, job_id, job, **kwargs):
        invoked = []

        def send():
            invoked.append(True)
            return self._inner.start(job_id, job, **kwargs)
        try:
            return self._gate.call("provider_developer", self._cents, send)
        except AdapterDenied as d:
            if invoked:
                raise
            raise activation.EffectDenied(d.code) from None

    def revise(self, *args, **kwargs):
        raise activation.EffectDenied("PILOT_ONE_EFFECT")


class PilotRunner(runner.Runner):
    def __init__(self, store, ledger, clock, pol, *, job, issue, read, repo, control_issue, dev, permit_clock, permit_monotonic,
                 **ports):
        super().__init__(store, ledger, clock, pol, dev=dev, **ports)
        self._job_id, self._sha, self._lease = f"job-{issue}", job.sha256(), None
        self.permit = permits.RunPermit(read, pol, repo, issue, self._sha, control_issue=control_issue, clock=permit_clock,
                                        monotonic=permit_monotonic)
        # the most this one effect can have reserved: the paid turn, plus the settle reservation made with it
        self.max_cents = self.reserves["develop"] + (self.reserves["settle"] if hasattr(dev, "cumulative_cents") else 0)
        self.dev = _Developer(dev, permits.PermitGate(self.permit, self.effects, self.health), self.max_cents)

    def request_line(self, ttl):
        """What the owner would have to type, for this process only."""
        return self.permit.request_line(self.max_cents, ttl)

    def health(self):
        """None while the claimed job may continue (the permit boundary reads this again at the moment of sending)."""
        return "NOT_CLAIMED" if self._lease is None else self.store.check(self._lease, self.clock.now())

    def start(self, job, job_id, idem_key):
        return self._other(job, job_id) or super().start(job, job_id, idem_key)

    def resume(self, job, job_id):
        return self._other(job, job_id) or super().resume(job, job_id)

    def _other(self, job, job_id):
        """Any other job, or a changed contract, is refused before it is claimed or anything is reserved."""
        if job_id != self._job_id or job.sha256() != self._sha:
            return {"outcome": "DENIED", "code": "PERMIT_OTHER_JOB"}

    def _drive(self, lease, job, job_id):
        self._lease = lease
        return super()._drive(lease, job, job_id)
