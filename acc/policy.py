"""Trusted policy loader. policy.json ships in the reviewed controller tree on protected main."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

_LISTS = ("control_repos", "target_repos", "allowed_origins", "risk_classes", "modes", "release_policies",
          "developer_models", "reviewer_models", "allowed_commands", "protected_any_depth", "protected_root")
_KEYS = frozenset(_LISTS) | {"version", "authorized_owner", "max_budget_cents", "max_timeout_minutes"}


@dataclass(frozen=True)
class Policy:
    version: str
    authorized_owner: str
    control_repos: frozenset
    target_repos: frozenset
    allowed_origins: frozenset  # None = a human using GitHub itself; otherwise the posting app's slug
    risk_classes: frozenset
    modes: frozenset
    release_policies: frozenset
    developer_models: frozenset
    reviewer_models: frozenset
    allowed_commands: frozenset
    max_budget_cents: int
    max_timeout_minutes: int
    protected_any_depth: frozenset
    protected_root: frozenset


def load_policy(path: Path | None = None) -> Policy:
    path = path or Path(__file__).with_name("policy.json")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if type(raw) is not dict or set(raw) != _KEYS:
        raise ValueError("policy keys")
    for k in ("version", "authorized_owner"):
        if type(raw[k]) is not str or not raw[k]:
            raise ValueError(f"policy {k}")
    for k in ("max_budget_cents", "max_timeout_minutes"):
        if type(raw[k]) is not int or raw[k] < 1:
            raise ValueError(f"policy {k}")
    for k in _LISTS:
        if type(raw[k]) is not list or not all(v is None or type(v) is str for v in raw[k]):
            raise ValueError(f"policy {k}")
    fields = {k: frozenset(raw[k]) for k in _LISTS}
    for k in ("control_repos", "target_repos", "protected_any_depth"):
        fields[k] = frozenset(v.lower() for v in raw[k])
    return Policy(version=raw["version"], authorized_owner=raw["authorized_owner"],
                  max_budget_cents=raw["max_budget_cents"], max_timeout_minutes=raw["max_timeout_minutes"],
                  **fields)
