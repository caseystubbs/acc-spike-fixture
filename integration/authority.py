"""Live current-authorization, revocation and halt check for the effect boundary. It reads the receipt issue's comments NOW
(never cached) and accepts a directive only from an unedited comment the OpenAI connector app posted as the owner (the existing
receipt trust root; owner-delegated, so NOT independent of the owner). One strict line per comment:
  AUTH-V1   {"job": str, "head_sha": 40hex, "expires_at": int}   authorizes that job for that exact head until expires_at
  REVOKE-V1 {"job": str}                                          revokes the job; a later AUTH-V1 does not undo it
  HALT-V1   {}                                                    stops everything; there is no resume
Fail closed: unreadable or unexhausted comments, a missing, expired, over-long, other-head or revoked authorization, any halt,
and any REVOKE/HALT-looking comment that is not trusted (edited, wrong app, malformed) all deny. Nothing here enforces
anything by itself: the effect boundary (witness.protocol.Coordinator) must call it, and GitHub keeps no authorization state."""
import json
import re

from . import config, receipt

MAX_TTL = 3600           # an authorization may not be valid for more than this after it was posted
SHA = re.compile(r"[0-9a-f]{40}")
LINE = re.compile(r"^(AUTH-V1|REVOKE-V1|HALT-V1) (\{.*\})$")
LOOKS = re.compile(r"(REVOKE-V1|HALT-V1)\b", re.I)


def _epoch(ts):
    from calendar import timegm
    from time import strptime
    return timegm(strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))


def _strict_json(raw):
    """json.loads that refuses duplicate keys and non-finite numbers."""
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(items)

    def bad(_):
        raise ValueError("non-finite")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def _is_id(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _directive_like(line):
    """A line that is, or is dressed up (quote, code, emphasis, case) as, a revoke or halt."""
    return bool(LOOKS.match(line.lstrip(" \t>`*_-#")))


def evaluate_ex(comments, job, expected_head, now):
    """(None, expires_at) if `job` is authorized for `expected_head` at `now`, else (a denial code, None). Pure; comments must be complete, and every
    comment must carry a well-formed unique id: anything less denies as UNREADABLE (never silently filtered)."""
    if not isinstance(comments, list) or not isinstance(job, str) or not job or not SHA.fullmatch(str(expected_head)) \
            or isinstance(now, bool) or not isinstance(now, int):
        return "UNREADABLE", None
    ids = [c.get("id") if isinstance(c, dict) else None for c in comments]
    if not all(_is_id(i) for i in ids) or len(set(ids)) != len(ids):
        return "UNREADABLE", None
    auth = None                      # (comment id, expires_at) of the newest valid AUTH-V1 for this job and head
    revoked = False
    for c in sorted(comments, key=lambda c: c["id"]):
        body = c.get("body")
        text = body.strip() if isinstance(body, str) else ""
        lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
        single = len(lines) == 1 and len(text) <= receipt.MAX_BODY and LINE.match(lines[0])
        if not single:
            if any(_directive_like(ln) for ln in lines):
                return "UNTRUSTED_REVOCATION_OR_HALT", None      # a revoke or halt anywhere in a comment must never be skipped
            continue
        kind, raw = LINE.match(lines[0]).groups()
        if receipt.attribution_rejection(c):
            if kind != "AUTH-V1":
                return "UNTRUSTED_REVOCATION_OR_HALT", None      # a forged-looking or edited revoke or halt denies
            continue                                       # an untrusted authorization simply does not authorize
        try:
            d = _strict_json(raw)
            created = _epoch(c["created_at"])
        except (ValueError, KeyError, TypeError, OverflowError):
            if kind != "AUTH-V1":
                return "UNTRUSTED_REVOCATION_OR_HALT", None
            continue
        if kind == "HALT-V1":
            return ("HALTED" if d == {} else "UNTRUSTED_REVOCATION_OR_HALT"), None
        if kind == "REVOKE-V1":
            if not isinstance(d, dict) or set(d) != {"job"} or not isinstance(d["job"], str) or not d["job"]:
                return "UNTRUSTED_REVOCATION_OR_HALT", None
            revoked = revoked or d["job"] == job
            continue
        if not isinstance(d, dict) or set(d) != {"job", "head_sha", "expires_at"} or d["job"] != job \
                or d["head_sha"] != expected_head or isinstance(d["expires_at"], bool) or not isinstance(d["expires_at"], int):
            continue
        if created <= now and created < d["expires_at"] <= created + MAX_TTL:      # never an authorization from the future
            auth = (c["id"], d["expires_at"])
    if revoked:
        return "REVOKED", None             # final for this job, whether the authorization came before or after the revoke
    if auth is None:
        return "NOT_AUTHORIZED", None
    return (None, auth[1]) if now < auth[1] else ("EXPIRED", None)


def evaluate(comments, job, expected_head, now):
    """None if `job` is authorized for `expected_head` at `now`, else a denial code."""
    return evaluate_ex(comments, job, expected_head, now)[0]


def make_authority(gh, expected_head, clock):
    """Callable for Coordinator(authority=...): reads the issue fresh on every call; `gh` is the read-only GitHubRead."""
    def authority(job):
        comments = receipt.read_all_comments(gh, config.DEFAULT.receipt_issue)
        if comments is None:
            return "UNAVAILABLE"
        return evaluate(comments, job, expected_head, clock())
    return authority
