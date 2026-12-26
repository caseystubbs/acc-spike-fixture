"""The authenticated wire between the coordinator and the witness service, and the recovery grant. Standard library only.

Request:  POST /v1, body JSON, headers X-ACC-Time, X-ACC-Nonce, X-ACC-MAC = HMAC(client key, "acc-req|1|time|nonce|" + body).
Response: X-ACC-MAC = HMAC(client key, "acc-res|1|nonce|status|" + body): only the holder of the key can answer this very
request, so an old or forged answer is refused. Nothing unauthenticated is ever MACed.

A recovery grant "gen.head.expires.mac" is signed with a SEPARATE recovery key, which the coordinator never holds. It names the
exact chain head, so it works once: using it moves the head."""
import hashlib
import hmac
import re

from .protocol import GENESIS, entry_hash

PATH = "/v1"
SKEW = 60
GRANT_MAX_TTL = 3600
MAX_REQUEST, MAX_RESPONSE = 2048, 200_000
GRANT = re.compile(r"([1-9][0-9]{0,9})\.([0-9a-f]{64})\.([1-9][0-9]{9,10})\.([0-9a-f]{64})")


def key(text):
    if type(text) is not str or not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError("BAD_KEY")
    return bytes.fromhex(text)


def mac(k, *parts, body=b""):
    return hmac.new(k, "|".join(parts).encode() + b"|" + body, hashlib.sha256).hexdigest()


def recover_digest(gen, head_hash):
    """The one entry a grant adds after entry `gen`: the same hash the store computes for its "recover" row."""
    return entry_hash(head_hash, gen + 1, "recover", "-", f"recover:{gen}", 0, "-")


def hold_digest(gen, head_hash):
    """The global hold entry after entry `gen`. It is in no database, so every ledger is behind the chain from then on."""
    return entry_hash(head_hash, gen + 1, "halt", "-", f"hold:{gen}", 0, "-")


def held(entries):
    """True if any entry of this chain is a hold. Permanent: nothing releases one."""
    prev = GENESIS
    for gen, digest in entries:
        if digest == hold_digest(gen - 1, prev):
            return True
        prev = digest
    return False


def sign_grant(recovery_key, gen, head_hash, expires):
    return f"{gen}.{head_hash}.{expires}." + mac(recovery_key, "acc-grant", "1", str(gen), head_hash, str(expires))


def grant_target(recovery_key, grant, now):
    """(gen, head hash) if the grant is authentic and current, else None."""
    m = GRANT.fullmatch(grant) if type(grant) is str else None
    if not m:
        return None
    gen, head, expires = int(m.group(1)), m.group(2), int(m.group(3))
    if not hmac.compare_digest(sign_grant(recovery_key, gen, head, expires), grant) or not now < expires <= now + GRANT_MAX_TTL:
        return None
    return gen, head
