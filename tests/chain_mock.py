"""TEST ONLY. An independent witness held in memory, outside everything a test "restores", with the faults a real one can show."""
from witness import protocol as wp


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
