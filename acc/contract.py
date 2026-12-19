"""Strict, immutable job contract (acc.job.v1). Pure functions, no I/O.

The brief is untrusted text. Nothing here echoes brief text back: errors are (fixed field path, fixed code).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass

from .policy import Policy

SCHEMA = "acc.job.v1"
MAX_BLOCK_BYTES = 8192
KEYS = ("schema", "repository", "base_sha", "goal", "acceptance_criteria", "allowed_paths", "allowed_commands",
        "risk_class", "mode", "budget_cents", "timeout_minutes", "release_policy", "models")
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}")
_SHA_RE = re.compile(r"[0-9a-f]{40}")
_PATH_RE = re.compile(r"[A-Za-z0-9_.*/-]{1,200}")
_BAD_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn"}  # control, format (bidi/zero-width), surrogate, private, unassigned


@dataclass(frozen=True)
class JobContract:
    repository: str
    base_sha: str
    goal: str
    acceptance_criteria: tuple
    allowed_paths: tuple
    allowed_commands: tuple
    risk_class: str
    mode: str
    budget_cents: int
    timeout_minutes: int
    release_policy: str
    developer_model: str
    reviewer_model: str

    def canonical(self) -> dict:
        return {"schema": SCHEMA, "repository": self.repository, "base_sha": self.base_sha, "goal": self.goal,
                "acceptance_criteria": list(self.acceptance_criteria), "allowed_paths": list(self.allowed_paths),
                "allowed_commands": list(self.allowed_commands), "risk_class": self.risk_class, "mode": self.mode,
                "budget_cents": self.budget_cents, "timeout_minutes": self.timeout_minutes,
                "release_policy": self.release_policy,
                "models": {"developer": self.developer_model, "reviewer": self.reviewer_model}}

    def sha256(self) -> str:
        data = json.dumps(self.canonical(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(data.encode("ascii")).hexdigest()


def extract_block(body) -> str | None:
    """Return the text of the single ```acc-job fenced block, or None if there is not exactly one."""
    if type(body) is not str:
        return None
    lines = body.replace("\r\n", "\n").split("\n")
    opens = [i for i, ln in enumerate(lines) if ln == "```acc-job"]
    if len(opens) != 1:
        return None
    for j in range(opens[0] + 1, len(lines)):
        if lines[j] == "```":
            text = "\n".join(lines[opens[0] + 1:j])
            return text if len(text.encode("utf-8")) <= MAX_BLOCK_BYTES else None
        if lines[j].startswith("```"):
            return None
    return None


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _no_constant(_):
    raise ValueError("non-finite number")


def parse_block(text: str):
    """Strict JSON: no duplicate keys, no NaN/Infinity. Raises ValueError on any problem."""
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant)


def _clean(s: str, multiline: bool) -> bool:
    for ch in s:
        if ch == "\n" and multiline:
            continue
        if unicodedata.category(ch) in _BAD_CATEGORIES:
            return False
    return True


def _text(v, path, errs, lo, hi, multiline=False):
    if type(v) is not str:
        errs.append((path, "type"))
    elif not lo <= len(v.strip()) <= hi or len(v) > hi:
        errs.append((path, "range"))
    elif not _clean(v, multiline):
        errs.append((path, "format"))
    else:
        return v
    return None


def _int(v, path, errs, lo, hi, scope=False):
    if type(v) is not int:  # rejects bool and float
        errs.append((path, "type"))
    elif v < lo:
        errs.append((path, "range"))
    elif v > hi:
        errs.append((path, "scope" if scope else "range"))
    else:
        return v
    return None


def _enum(v, path, errs, allowed):
    if type(v) is not str:
        errs.append((path, "type"))
    elif v not in allowed:
        errs.append((path, "scope"))
    else:
        return v
    return None


def _path_error(p: str, pol: Policy):
    if not _PATH_RE.fullmatch(p):
        return "format"
    segs = p.split("/")
    if any(s in ("", ".", "..") for s in segs):
        return "format"
    if "*" in segs[0]:
        return "scope"  # the first segment must be a literal name, so a pattern cannot cover the repo root
    low = [s.lower() for s in segs]
    if low[0] in pol.protected_root:
        return "scope"
    for s in low:
        if set(s) <= {"*"}:
            continue  # a bare * or ** segment; path-level enforcement on the real diff belongs to the broker (P1D)
        if any(fnmatch.fnmatchcase(n, s) for n in pol.protected_any_depth):
            return "scope"
    return None


def _list(v, path, errs, lo, hi):
    if type(v) is not list:
        errs.append((path, "type"))
    elif not lo <= len(v) <= hi:
        errs.append((path, "range"))
    else:
        return v
    return None


def validate(obj, pol: Policy):
    """Return (JobContract | None, errors). errors are (fixed path, code); codes: missing unknown type range format scope."""
    errs: list = []
    if type(obj) is not dict:
        return None, [("root", "type")]
    for i, k in enumerate(k for k in obj if k not in KEYS):
        errs.append((f"unknown[{i}]", "unknown"))
    for k in KEYS:
        if k not in obj:
            errs.append((k, "missing"))
    if errs:
        return None, errs
    if obj["schema"] != SCHEMA:
        errs.append(("schema", "format"))
    repo = obj["repository"]
    if type(repo) is not str or not _REPO_RE.fullmatch(repo):
        errs.append(("repository", "format"))
    elif repo.lower() not in pol.target_repos:
        errs.append(("repository", "scope"))
    if type(obj["base_sha"]) is not str or not _SHA_RE.fullmatch(obj["base_sha"]):
        errs.append(("base_sha", "format"))
    goal = _text(obj["goal"], "goal", errs, 10, 2000, multiline=True)
    crit, paths, cmds = (), (), ()
    v = _list(obj["acceptance_criteria"], "acceptance_criteria", errs, 1, 10)
    if v is not None:
        got = [_text(c, f"acceptance_criteria[{i}]", errs, 3, 300) for i, c in enumerate(v)]
        crit = tuple(got) if None not in got else ()
    v = _list(obj["allowed_paths"], "allowed_paths", errs, 1, 20)
    if v is not None:
        for i, p in enumerate(v):
            if type(p) is not str:
                errs.append((f"allowed_paths[{i}]", "type"))
            elif (code := _path_error(p, pol)):
                errs.append((f"allowed_paths[{i}]", code))
        if all(type(p) is str for p in v) and len(set(v)) != len(v):
            errs.append(("allowed_paths", "format"))
        paths = tuple(v)
    v = _list(obj["allowed_commands"], "allowed_commands", errs, 0, 5)
    if v is not None:
        for i, c in enumerate(v):
            if type(c) is not str or c not in pol.allowed_commands:
                errs.append((f"allowed_commands[{i}]", "type" if type(c) is not str else "scope"))
        if all(type(c) is str for c in v) and len(set(v)) != len(v):
            errs.append(("allowed_commands", "format"))
        cmds = tuple(v)
    risk = _enum(obj["risk_class"], "risk_class", errs, pol.risk_classes)
    mode = _enum(obj["mode"], "mode", errs, pol.modes)
    budget = _int(obj["budget_cents"], "budget_cents", errs, 1, pol.max_budget_cents, scope=True)
    timeout = _int(obj["timeout_minutes"], "timeout_minutes", errs, 1, pol.max_timeout_minutes, scope=True)
    rel = _enum(obj["release_policy"], "release_policy", errs, pol.release_policies)
    models = obj["models"]
    dev = rev = None
    if type(models) is not dict or set(models) != {"developer", "reviewer"}:
        errs.append(("models", "type" if type(models) is not dict else "format"))
    else:
        dev = _enum(models["developer"], "models.developer", errs, pol.developer_models)
        rev = _enum(models["reviewer"], "models.reviewer", errs, pol.reviewer_models)
    if errs:
        return None, errs
    return JobContract(repo, obj["base_sha"], goal, crit, paths, cmds, risk, mode, budget, timeout, rel, dev, rev), []
