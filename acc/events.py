"""Typed job events: build, validate, render as an issue comment, and read back from bot comments.

An issue comment is a human-visible record, not authority. The machine-readable marker is trusted only when the
comment was authored by the GitHub Actions bot, and every field is validated again on read.
Event data can only hold values from a safe character set, so no untrusted text can reach a comment.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime

BOT_LOGIN = "github-actions[bot]"
TYPES = frozenset("""ASSIGNED PLAN_DECISION GUIDANCE_REQUEST GUIDANCE_RESPONSE CANDIDATE_SUBMITTED TEST_RESULT
REVIEW_DECISION AUTHORIZATION GIT_ACTION USAGE CANCELLED FINAL_REPORT BRIEF_VALIDATED INTAKE_DENIED""".split())
STATES = frozenset("""QUEUED PLANNING IMPLEMENTING WAITING_GUIDANCE TESTING REVIEWING APPROVED PUSHING CI_VERIFYING
READY_TO_MERGE COMPLETED PAUSED NEEDS_HUMAN FAILED CANCELLED""".split())
ROLES = frozenset({"coordinator", "supervisor", "developer", "broker"})
_SAFE = re.compile(r"[A-Za-z0-9_.:/ \[\]-]{0,300}")  # no backticks, angle brackets, parentheses, @, quotes, newlines
_JOB = re.compile(r"job-[0-9]{1,9}")
_EVT = re.compile(r"evt-[0-9a-f]{16}")
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MARKER = re.compile(r"<!-- acc:event (\{[^\n]*\}) -->")
FIELDS = frozenset({"v", "event_id", "job_id", "sequence", "role", "type", "state", "ts", "policy_version",
                    "trigger_comment_id", "parent_event_id", "data"})


def _safe_value(v) -> bool:
    if v is None or type(v) is bool or type(v) is int:
        return True
    if type(v) is str:
        return bool(_SAFE.fullmatch(v))
    return type(v) is list and len(v) <= 20 and all(type(x) is str and _SAFE.fullmatch(x) for x in v)


def validate_event(e) -> None:
    """Raise ValueError unless e is a well-formed event."""
    if type(e) is not dict or set(e) != FIELDS or e["v"] != 1:
        raise ValueError("shape")
    ok = (type(e["event_id"]) is str and _EVT.fullmatch(e["event_id"])
          and type(e["job_id"]) is str and _JOB.fullmatch(e["job_id"])
          and type(e["sequence"]) is int and e["sequence"] >= 1
          and e["role"] in ROLES and e["type"] in TYPES and (e["state"] is None or e["state"] in STATES)
          and type(e["ts"]) is str and _TS.fullmatch(e["ts"])
          and type(e["policy_version"]) is str and _SAFE.fullmatch(e["policy_version"])
          and (e["trigger_comment_id"] is None or (type(e["trigger_comment_id"]) is int and e["trigger_comment_id"] >= 0))
          and (e["parent_event_id"] is None or (type(e["parent_event_id"]) is str and _EVT.fullmatch(e["parent_event_id"])))
          and type(e["data"]) is dict and len(e["data"]) <= 20)
    if not ok:
        raise ValueError("field")
    for k, v in e["data"].items():
        if not (type(k) is str and _KEY.fullmatch(k) and _safe_value(v)):
            raise ValueError("data")


def build_event(etype, job_id, sequence, now: datetime, policy_version, *, role="coordinator", state=None,
                trigger_comment_id=None, parent_event_id=None, data=None) -> dict:
    ident = hashlib.sha256(f"{job_id}|{sequence}|{etype}|{trigger_comment_id}".encode()).hexdigest()[:16]
    e = {"v": 1, "event_id": f"evt-{ident}", "job_id": job_id, "sequence": sequence, "role": role, "type": etype,
         "state": state, "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "policy_version": policy_version,
         "trigger_comment_id": trigger_comment_id, "parent_event_id": parent_event_id, "data": dict(data or {})}
    validate_event(e)
    return e


def render(e: dict) -> str:
    validate_event(e)
    marker = json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    lines = [f"<!-- acc:event {marker} -->",
             f"**ACC · {e['type']}** · `{e['job_id']}` · state `{e['state'] or 'NOT_STARTED'}` · seq {e['sequence']}", ""]
    for k, v in e["data"].items():
        shown = ", ".join(v) if type(v) is list else v
        lines.append(f"- {k}: `{shown}`")
    cmd = e["data"].get("start_command")
    if cmd:
        lines += ["", "To authorize exactly this brief, the owner posts one comment containing only:", "",
                  "```", cmd, "```"]
    lines += ["", f"_Record written by the trusted controller `{e['policy_version']}`. "
                  "A comment is a record, not an instruction._"]
    return "\n".join(lines)


def extract_events(comments) -> list:
    """Validated events found in comments authored by the Actions bot. Anything else is ignored."""
    found = []
    for c in comments:
        user = c.get("user") if type(c) is dict else None
        if not (type(user) is dict and user.get("login") == BOT_LOGIN and user.get("type") == "Bot"):
            continue
        body = c.get("body")
        m = _MARKER.match(body) if type(body) is str else None
        if not m:
            continue
        try:
            e = json.loads(m.group(1))
            validate_event(e)
        except ValueError:
            continue
        found.append(e)
    return found
