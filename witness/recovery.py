"""Recovery admission against an INDEPENDENT witness. Contract and adapter only: no production transport is wired here.

Implementations: `witnesslink.client.WitnessClient` (the coordinator, over the authenticated wire) to
`witnesslink.service.Service` to `witnesslink.github_chain.GitHubChain`.

Why: the database and the local anchor can be restored together to one snapshot, and they then agree with each other. Only a
chain that restoring this service's volumes cannot move can show that.

An independent witness is an object with exactly:
  attest()  -> Pin   read live: the authenticated writer identity and the protected ref it may only ever fast-forward
  read_all()-> [(generation, hash)]   the whole chain, read now, never cached
  append(generation, hash)            compare-and-swap on the live head: WitnessRejected unless it is exactly head+1,
                                      WitnessUnavailable if the outcome is unknown
The adapter cannot prove that an implementation is honest: a production implementation needs its own review. What the adapter and
`WitnessedPgStore` add is that a stale reading cannot be used, because every session must first append to the live head."""
from dataclasses import dataclass

from .protocol import WitnessRejected, WitnessUnavailable
from .wire import held


@dataclass(frozen=True)
class Pin:
    repo: str
    ref: str
    genesis: str
    writer_app_id: int


class RecoveryWitness:
    """The independent chain (authoritative) joined to the local anchor. Anything unexpected is "unavailable"."""
    MOCK = False
    ANCHOR = False
    RECOVERY = True

    def __init__(self, external, pin, anchor):
        self._external, self._pin, self._anchor = external, pin, anchor

    @staticmethod
    def _call(fn, *a):
        try:
            return fn(*a)
        except (WitnessRejected, WitnessUnavailable):
            raise
        except Exception:  # noqa: BLE001  a transport or parse error is never a partial answer
            raise WitnessUnavailable() from None

    def attest(self):
        got = self._call(self._external.attest)
        if type(got) is not Pin or got != self._pin:
            raise WitnessUnavailable()

    def independent(self):
        """The independent chain alone: what shows that the database is behind, whatever the local anchor says."""
        external = self._call(self._external.read_all)
        if type(external) is not list:
            raise WitnessUnavailable()
        return external

    def read_all(self):
        external = self.independent()
        if external != self._anchor.read_all():
            raise WitnessUnavailable()                       # either side rolled back, ahead, damaged or malformed
        return external

    def held(self):
        """Is there a hold on the independent chain, read now. Unavailable is not "no"."""
        return held(self.independent())

    def recover(self, grant):
        """Ask the witness service to use a recovery grant; only it can check one."""
        self._call(self._external.recover, grant)

    def catch_up(self):
        """Copy into the anchor the one entry the service added for a grant, after the store has matched it to its own rows."""
        external, local = self.independent(), self._anchor.read_all()
        if external[:-1] == local:
            self._anchor.append(*external[-1])

    def anchored(self):
        return self._anchor.read_all()

    def note(self, gen, digest):
        """Adoption only: copy into the anchor an entry already read back from the independent chain."""
        self._anchor.append(gen, digest)

    def mirror(self, gen, digest):
        """Adoption only: an entry the database already holds, added to the independent chain."""
        self.attest()
        self._call(self._external.append, gen, digest)

    def append(self, gen, digest):
        self.attest()                                        # identity and protection, immediately before writing
        self._call(self._external.append, gen, digest)       # independent first: a crash in between leaves them unequal
        self._anchor.append(gen, digest)
