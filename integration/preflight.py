"""Read-only preflight. Every check is a GET through the read-only interface, or a pure comparison of data an operator read
with a separately authenticated read-only credential. Unset or unreadable means FAIL or UNSET, never OK. The report never
enables the live path."""
from __future__ import annotations

import json
from dataclasses import dataclass

from . import config
from .live import live_status
from .receipt import read_receipts


@dataclass(frozen=True)
class Check:
    name: str
    status: str   # OK, FAIL, UNSET, PENDING
    detail: str = ""


def check_config(cfg):
    miss = cfg.unset()
    return Check("config", "UNSET" if miss else "OK", ",".join(miss))


def check_installation(label, inst, repos, app_id, expected_perms):
    """inst = GET /app/installations/{id}; repos = GET /installation/repositories (both read by the operator)."""
    if app_id is None:
        return Check(f"installation_{label}", "UNSET", "app id unset")
    if not isinstance(inst, dict) or not isinstance(repos, dict):
        return Check(f"installation_{label}", "UNSET", "installation data not supplied")
    names = sorted(r.get("full_name") for r in repos.get("repositories", []) if isinstance(r, dict))
    problems = []
    if inst.get("app_id") != app_id:
        problems.append("app_id")
    if inst.get("permissions") != expected_perms:
        problems.append("permissions")
    if inst.get("repository_selection") != "selected" or names != [config.REPO]:
        problems.append("repository_scope")
    if inst.get("suspended_at") is not None:
        problems.append("suspended")
    return Check(f"installation_{label}", "FAIL" if problems else "OK", ",".join(problems))


def _ruleset_rules(rs):
    return sorted(r.get("type") for r in rs.get("rules", []))


def check_witness_rulesets(gh, cfg):
    if None in (cfg.witness_branch, cfg.witness_sole_writer_ruleset_id, cfg.witness_no_bypass_ruleset_id, cfg.app_c_id):
        return Check("witness_rulesets", "UNSET", "witness branch, rulesets or identity unset")
    ref = f"refs/heads/{cfg.witness_branch}"
    if ref in ("refs/heads/main", "refs/heads/master") or not str(cfg.witness_branch).strip("/"):
        return Check("witness_rulesets", "FAIL", "witness branch must be a named protected branch other than main")
    problems = []
    a = gh.json(f"/repos/{config.REPO}/rulesets/{cfg.witness_sole_writer_ruleset_id}")
    b = gh.json(f"/repos/{config.REPO}/rulesets/{cfg.witness_no_bypass_ruleset_id}")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return Check("witness_rulesets", "FAIL", "ruleset not readable")
    for tag, rs, want in (("sole_writer", a, ["creation", "update"]), ("no_bypass", b, ["deletion", "non_fast_forward"])):
        cond = ((rs.get("conditions") or {}).get("ref_name") or {})
        if rs.get("target") != "branch" or rs.get("enforcement") != "active":
            problems.append(f"{tag}:not_active_branch_ruleset")
        if cond.get("include") != [ref] or cond.get("exclude"):
            problems.append(f"{tag}:ref_scope")
        if _ruleset_rules(rs) != want:
            problems.append(f"{tag}:rules")
    bypass = a.get("bypass_actors") or []
    if len(bypass) != 1 or (bypass[0].get("actor_id"), bypass[0].get("actor_type"), bypass[0].get("bypass_mode")) != (
            cfg.app_c_id, "Integration", "always"):
        problems.append("sole_writer:bypass_not_exactly_app_c")
    if b.get("bypass_actors"):
        problems.append("no_bypass:has_bypass_actors")
    return Check("witness_rulesets", "FAIL" if problems else "OK", ",".join(problems))


def check_witness_branch(gh, cfg):
    if cfg.witness_branch is None or cfg.app_c_login is None:
        return Check("witness_branch", "UNSET", "branch or writer login unset")
    br = gh.json(f"/repos/{config.REPO}/branches/{cfg.witness_branch}")
    if not isinstance(br, dict):
        return Check("witness_branch", "FAIL", "branch absent")
    commits = gh.json(f"/repos/{config.REPO}/commits?sha={cfg.witness_branch}&per_page=100")
    if not isinstance(commits, list) or not commits:
        return Check("witness_branch", "FAIL", "history unreadable")
    bad = [c.get("sha", "")[:8] for c in commits
           if (c.get("committer") or {}).get("login") != cfg.app_c_login or len(c.get("parents", [])) > 1]
    root_ok = len(commits[-1].get("parents", [])) <= 1
    return Check("witness_branch", "FAIL" if bad or not root_ok else "OK", ",".join(bad))


def check_main_ruleset(gh):
    rs = gh.json(f"/repos/{config.REPO}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}")
    if not isinstance(rs, dict):
        return Check("main_ruleset_unchanged", "FAIL", "unreadable")
    checks = []
    strict = False
    for r in rs.get("rules", []):
        if r.get("type") == "required_status_checks":
            p = r.get("parameters") or {}
            checks = [[c.get("context"), c.get("integration_id")] for c in p.get("required_status_checks", [])]
            strict = p.get("strict_required_status_checks_policy")
    now = {"types": _ruleset_rules(rs), "required_checks": checks, "strict": strict, "bypass": rs.get("bypass_actors") or []}
    same = now == config.MAIN_RULESET_PINNED and rs.get("enforcement") == "active"
    return Check("main_ruleset_unchanged", "OK" if same else "FAIL", "" if same else json.dumps(now, sort_keys=True))


def check_old_workflow(gh):
    d = gh.json(f"/repos/{config.REPO}/contents/{config.SPIKE_WORKFLOW}?ref=main")
    return Check("old_workflow_retired", "PENDING" if d is not None else "OK",
                 "spike workflow still on main" if d is not None else "")


def check_receipt_source(gh, cfg):
    d = gh.json(f"/repos/{config.REPO}/issues/{cfg.receipt_issue}/comments?per_page=100&page=1")
    if not isinstance(d, list):
        return Check("receipt_source", "FAIL", "unreadable")
    _r, ids, report = read_receipts(d)
    return Check("receipt_source", "OK", f"attested_receipts={len(ids)} rejected={len(report)}")


def run(gh, cfg, b_install=None, c_install=None):
    """b_install and c_install are (installation, repositories) pairs read by the operator, or None when not supplied."""
    b = b_install or (None, None)
    c = c_install or (None, None)
    checks = [check_config(cfg),
              check_installation("b_approval", *b, cfg.app_b_id, config.APP_B_PERMISSIONS),
              check_installation("c_witness", *c, cfg.app_c_id, config.APP_C_PERMISSIONS),
              check_witness_rulesets(gh, cfg), check_witness_branch(gh, cfg), check_main_ruleset(gh),
              check_old_workflow(gh), check_receipt_source(gh, cfg)]
    report = {"checks": [c.__dict__ for c in checks]}
    report["shadow_ready"] = all(c.status in ("OK", "PENDING") for c in checks)
    report.update(live_status(report))
    return report
