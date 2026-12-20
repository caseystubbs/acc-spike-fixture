"""Read-only preflight. Every check is a GET through the read-only interface, or a pure comparison of data an operator read
with a separately authenticated read-only credential. Unset or unreadable means FAIL or UNSET, never OK. The report never
enables the live path."""
from __future__ import annotations

from dataclasses import dataclass

from . import config
from .live import live_status
from .receipt import read_all_comments, read_receipts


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


def check_witness_chain(gh, cfg, ledger_rows=None):
    """The witness head is never taken on trust and never re-pinned. The strict chain from the live head to the pinned canonical
    genesis is read and verified (witness.github_witness), then compared with the actual durable ledger rows using the
    coordinator's own consistency rule. Without the ledger only an untouched genesis can be OK; an advanced head is UNSET."""
    from witness import github_witness, protocol
    if None in (cfg.witness_branch, cfg.witness_genesis_sha):
        return Check("witness_branch", "UNSET", "branch or pinned genesis unset")
    try:
        head, entries = github_witness.GitHubWitness(cfg, gh, None, None, None)._read()
    except protocol.WitnessUnavailable:
        return Check("witness_branch", "FAIL", "witness chain unverifiable")
    if ledger_rows is None:
        if head == cfg.witness_genesis_sha and not entries:
            return Check("witness_branch", "OK", "untouched genesis; nothing witnessed yet")
        return Check("witness_branch", "UNSET", f"verified chain of {len(entries)} generations needs the durable ledger to be accepted")
    code = protocol.check_consistency(ledger_rows, entries)
    if code is None:
        return Check("witness_branch", "OK", f"{len(entries)} witnessed generations match the durable ledger; head {head} "
                                             "(a consistent chain only; execution readiness is the separate ledger_ready check)")
    return Check("witness_branch", "FAIL", "unwitnessed trailing ledger entry" if code == "BUSY" else code)


def check_ledger_ready(ledger_rows):
    """Execution readiness of the durable ledger, distinct from chain consistency: any halt row (any state) or any entry that is not
    finished (pending, witnessed, started, ambiguous) denies. Where the rows came from is a separate, unproven prerequisite."""
    if ledger_rows is None:
        return Check("ledger_ready", "UNSET", "no durable ledger supplied")
    if any(r[1] == "halt" for r in ledger_rows):
        return Check("ledger_ready", "FAIL", "a durable halt is recorded; nothing resumes")
    bad = [r[0] for r in ledger_rows if r[7] != "DONE"]
    if bad:
        return Check("ledger_ready", "FAIL", f"unresolved or ambiguous entries: {len(bad)}")
    return Check("ledger_ready", "OK", f"{len(ledger_rows)} finished entries, no halt (provenance of the rows is unproven here)")


def check_witness_branch(gh, cfg, ledger_rows=None):
    """Complete ancestry from the pinned head to the pinned genesis. It does NOT assert who wrote the commits: committer
    text is unauthenticated here; writer restriction rests on the two rulesets, whose administration is the owner's."""
    if None in (cfg.witness_branch, cfg.witness_head_sha, cfg.witness_genesis_sha):
        return Check("witness_branch", "UNSET", "branch, pinned head or pinned genesis unset")
    if ledger_rows is not None:
        return check_witness_chain(gh, cfg, ledger_rows)
    br = gh.json(f"/repos/{config.REPO}/branches/{cfg.witness_branch}")
    if not isinstance(br, dict):
        return Check("witness_branch", "FAIL", "branch absent")
    if (br.get("commit") or {}).get("sha") != cfg.witness_head_sha:
        return Check("witness_branch", "FAIL", "branch head differs from the pinned head; an advanced head is accepted only "
                                               "when verified against the durable ledger, never silently re-pinned")
    chain = []
    for page in range(1, config.MAX_PAGES + 1):
        d = gh.json(f"/repos/{config.REPO}/commits?sha={cfg.witness_head_sha}&per_page={config.PAGE_SIZE}&page={page}")
        if not isinstance(d, list):
            return Check("witness_branch", "FAIL", "history unreadable")
        chain += d
        if len(d) < config.PAGE_SIZE:
            break
    else:
        return Check("witness_branch", "FAIL", "history not exhausted within the page bound")
    if not chain or any(not isinstance(c, dict) for c in chain):
        return Check("witness_branch", "FAIL", "empty or malformed history")
    shas = [c.get("sha") for c in chain]
    if len(set(shas)) != len(shas) or shas[0] != cfg.witness_head_sha:
        return Check("witness_branch", "FAIL", "duplicate commits or wrong head")
    for i, c in enumerate(chain):
        parents = [p.get("sha") for p in c.get("parents", []) if isinstance(p, dict)]
        last = i == len(chain) - 1
        if last:
            if parents or c.get("sha") != cfg.witness_genesis_sha:
                return Check("witness_branch", "FAIL", "history does not end at the pinned genesis")
        elif parents != [chain[i + 1].get("sha")]:
            return Check("witness_branch", "FAIL", "broken or merged ancestry")
    return Check("witness_branch", "OK", f"linear chain of {len(chain)} commits from pinned head to pinned genesis")


def _norm_rules(rs):
    out = []
    for r in rs.get("rules", []):
        p = r.get("parameters")
        if isinstance(p, dict) and "allowed_merge_methods" in p:
            p = dict(p, allowed_merge_methods=sorted(p["allowed_merge_methods"]))
        out.append([r.get("type"), p])
    return sorted(out, key=lambda x: x[0] or "")


def check_main_ruleset(gh):
    pin = config.MAIN_RULESET_PINNED
    rs = gh.json(f"/repos/{config.REPO}/rulesets/{config.PROTECTED_MAIN_RULESET_ID}")
    repo = gh.json(f"/repos/{config.REPO}")
    if not isinstance(rs, dict) or not isinstance(repo, dict):
        return Check("main_ruleset_unchanged", "FAIL", "unreadable")
    ref = (rs.get("conditions") or {}).get("ref_name") or {}
    now = {"target": rs.get("target"), "enforcement": rs.get("enforcement"), "include": ref.get("include"),
           "exclude": ref.get("exclude"), "default_branch": repo.get("default_branch"),
           "bypass": rs.get("bypass_actors") or [], "rules": _norm_rules(rs)}
    want = dict(pin, rules=sorted(map(list, pin["rules"]), key=lambda x: x[0]))
    diff = sorted(k for k in want if now.get(k) != want[k])
    return Check("main_ruleset_unchanged", "FAIL" if diff else "OK", ",".join(diff))


def check_old_workflow(gh):
    d = gh.json(f"/repos/{config.REPO}/contents/{config.SPIKE_WORKFLOW}?ref=main")
    return Check("old_workflow_retired", "PENDING" if d is not None else "OK",
                 "spike workflow still on main" if d is not None else "")


def check_receipt_source(gh, cfg):
    comments = read_all_comments(gh, cfg.receipt_issue)
    if comments is None:
        return Check("receipt_source", "FAIL", "unreadable or not exhausted within the page bound")
    _r, ids, report = read_receipts(comments)
    return Check("receipt_source", "OK", f"read {len(comments)} comments completely; attested_receipts={len(ids)} rejected={len(report)}")


def run(gh, cfg, b_install=None, c_install=None, ledger_rows=None):
    """b_install and c_install are (installation, repositories) pairs read by the operator, or None when not supplied."""
    b = b_install or (None, None)
    c = c_install or (None, None)
    checks = [check_config(cfg),
              check_installation("b_approval", *b, cfg.app_b_id, config.APP_B_PERMISSIONS),
              check_installation("c_witness", *c, cfg.app_c_id, config.APP_C_PERMISSIONS),
              check_witness_rulesets(gh, cfg), check_witness_branch(gh, cfg, ledger_rows), check_main_ruleset(gh),
              check_old_workflow(gh), check_receipt_source(gh, cfg)]
    if ledger_rows is not None:
        checks.append(check_ledger_ready(ledger_rows))
    report = {"checks": [c.__dict__ for c in checks]}
    report["shadow_ready"] = all(c.status in ("OK", "PENDING") for c in checks)
    report.update(live_status(report))
    return report
