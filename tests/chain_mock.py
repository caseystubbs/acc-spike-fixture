"""TEST ONLY. An independent witness held in memory, outside everything a test "restores", with the faults a real one can show."""
from witness import protocol as wp
from witness import wire

RECOVERY_KEY = bytes(range(32))                 # throwaway test value


class Chain:
    def __init__(self, pin):
        self.pin, self.entries = pin, []
        self.down = False            # nothing answers
        self.stale = None            # reads return this old copy; writes still meet the live head
        self.fail_append = None      # "refused": not applied; "lost": applied, outcome unknown; "dropped": reports success only

    def _up(self):
        if self.down:
            raise wp.WitnessUnavailable()

    def attest(self):
        self._up()
        return self.pin

    def read_all(self):
        self._up()
        return list(self.entries if self.stale is None else self.stale)

    def recover(self, grant):
        self._up()
        target = wire.grant_target(RECOVERY_KEY, grant, 1_800_000_000)
        if target is None or not self.entries or self.entries[-1] != target:
            raise wp.WitnessRejected()
        self.append(target[0] + 1, wire.recover_digest(*target))

    def append(self, gen, digest):
        self._up()
        if gen != len(self.entries) + 1:
            raise wp.WitnessRejected()
        if self.fail_append == "refused":
            raise wp.WitnessUnavailable()
        if self.fail_append == "dropped":
            return
        self.entries.append((gen, digest))
        if self.fail_append == "lost":
            raise wp.WitnessUnavailable()
