"""Rollback anchor: the witness chain kept in a file on the COORDINATOR's own volume, apart from the database's volume.

A restored or rewound database then disagrees with the anchor and the store halts. Fail closed: a missing, damaged or foreign
anchor is "witness unavailable"; it is never created on open, only by the one-time `initialise` against an unused database.
NOT covered: restoring BOTH volumes to the same earlier moment, or an administrator who rewrites the file."""
import os

from witness import protocol as wp

_HEAD = "acc-anchor "


class VolumeAnchor(wp.LocalWitness):
    MOCK = False
    ANCHOR = True

    def __init__(self, path, provenance_digest):
        self.path, self._head = path, _HEAD + provenance_digest          # deliberately no super(): it would create the file

    @classmethod
    def initialise(cls, path, provenance_digest):
        """Create the anchor for one database. Refuses to replace an existing file."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (_HEAD + provenance_digest + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        folder = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def read_all(self):
        try:
            with open(self.path, "rb") as f:
                lines = f.read().decode("ascii").split("\n")
        except (OSError, UnicodeDecodeError):
            raise wp.WitnessUnavailable() from None
        if len(lines) < 2 or lines[0] != self._head or lines[-1] != "":    # wrong database, or a torn last write
            raise wp.WitnessUnavailable()
        out = []
        for line in lines[1:-1]:
            parts = line.split(" ")
            if len(parts) != 2 or not parts[0].isdigit():
                raise wp.WitnessUnavailable()
            out.append((int(parts[0]), parts[1]))
        return out

    def append(self, gen, digest):
        have = self.read_all()
        if gen != len(have) + 1:
            raise wp.WitnessRejected()
        try:
            with open(self.path, "ab") as f:
                f.write(f"{gen} {digest}\n".encode("ascii"))
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            raise wp.WitnessUnavailable() from None
