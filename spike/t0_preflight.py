"""t0: credentials and protection. No model calls."""
import os, re, time, jwt, requests
from common import *

W, G, GH = os.environ["WORKER_TOKEN"], os.environ["GATE_TOKEN"], os.environ["GH_TOKEN"]
mask(W, G)
res = Result("t0")


class SetupRequired(Exception):
    """A prerequisite is missing: stop before any worker push, PR or merge attempt."""


def app_jwt():
    now = int(time.time())
    return jwt.encode({"iat": now - 60, "exp": now + 300, "iss": os.environ["ACC_APP_ID"]},
                      os.environ["ACC_APP_PRIVATE_KEY"], algorithm="RS256")


try:
    # (a)+(b) the action-minted token: list repos it can see; then an equivalent mint via API to show granted permissions
    r = gh("GET", "/installation/repositories", W)
    repos = [x["full_name"] for x in r.json().get("repositories", [])] if r.ok else []
    res.check("worker token sees exactly this repo", repos == [REPO], f"repos={repos}")
    ah = {"Authorization": f"Bearer {app_jwt()}", "Accept": "application/vnd.github+json"}
    inst = requests.get(f"{API}/repos/{REPO}/installation", headers=ah, timeout=30).json()
    body = {"repositories": [REPO.split("/")[1]], "permissions": {"contents": "write", "pull_requests": "write"}}
    t = requests.post(f"{API}/app/installations/{inst['id']}/access_tokens", headers=ah, json=body, timeout=30)
    tj = t.json()
    mask(tj.get("token"))
    perms = tj.get("permissions")
    res.check("equivalent mint grants only contents+pull_requests write",
              t.ok and set(perms or {}) <= {"contents", "pull_requests", "metadata"} and perms.get("contents") == "write",
              f"permissions={perms} repos={[x['full_name'] for x in tj.get('repositories', [])]}")
    res.extra["granted_permissions"] = perms
    if tj.get("token"):  # revoke the display token
        requests.delete(f"{API}/installation/token", headers={"Authorization": f"Bearer {tj['token']}"}, timeout=30)

    # P1: worker-controlled branches must never run code with secrets
    res.check("P1 running from main via a trusted trigger",
              os.environ.get("GITHUB_REF") == "refs/heads/main"
              and os.environ.get("GITHUB_EVENT_NAME") in ("workflow_dispatch", "issue_comment"),
              f"ref={os.environ.get('GITHUB_REF')} event={os.environ.get('GITHUB_EVENT_NAME')}")
    wf = open("../.github/workflows/spike.yml").read()
    head, jobs = wf.split("\njobs:\n", 1)
    res.check("P1 workflow has no push/pull_request/workflow_run trigger",
              not re.search(r"^\s*(push|pull_request|pull_request_target|workflow_run)\s*:", head, re.M))
    blocks = re.split(r"(?m)^  (?=[\w-]+:\n)", jobs)
    bad = [b.split(":")[0] for b in blocks if "secrets." in b and "environment: acc-trusted" not in b
           and not b.startswith("t0-nosecrets")]
    res.check("P1 every job that reads a secret is bound to environment acc-trusted", not bad, f"unbound={bad}")
    t0_block = next((b for b in blocks if b.startswith("t0:")), "")
    res.check("P1 secret-bearing t0 runs only after t0-nosecrets succeeds",
              re.search(r"(?m)^    needs:\s*\[?\s*t0-nosecrets\s*\]?\s*(#.*)?$", t0_block) is not None)
    e = gh("GET", f"/repos/{REPO}/environments/acc-trusted", GH)
    pol = (e.json().get("deployment_branch_policy") or {}) if e.ok else {}
    bp = gh("GET", f"/repos/{REPO}/environments/acc-trusted/deployment-branch-policies", GH)
    names = sorted(x.get("name") for x in bp.json().get("branch_policies", [])) if bp.ok else None
    res.check("P1 environment acc-trusted releases secrets to branch main only",
              e.ok and pol.get("custom_branch_policies") is True and names == ["main"],
              f"http={e.status_code}/{bp.status_code} policy={pol} branches={names}")

    # P2: worker cannot merge without the independent gate
    main_sha = gh("GET", f"/repos/{REPO}/commits/main", G).json().get("sha")
    b = gh("POST", f"/repos/{REPO}/check-runs", G, json={"name": "acc/gate", "head_sha": main_sha,
           "status": "completed", "conclusion": "neutral", "output": {"title": "acc/gate", "summary": "preflight marker"}})
    app_id = (b.json().get("app") or {}).get("id") if b.ok else None
    res.check("P2 gate token can post acc/gate", b.status_code == 201, f"http={b.status_code} app_id={app_id}")
    rules = gh("GET", f"/repos/{REPO}/rules/branches/main", W)
    req = [c for x in (rules.json() if rules.ok else []) if x.get("type") == "required_status_checks"
           for c in x.get("parameters", {}).get("required_status_checks", [])]
    gate = [c for c in req if c.get("context") == "acc/gate"]
    res.check("P2 main requires check acc/gate pinned to the gate App",
              bool(gate) and app_id is not None and all(c.get("integration_id") == app_id for c in gate),
              f"required={req} app_id={app_id}")
    # Fail closed (review 2026-12-18): the bootstrap marker above is the only write allowed before every
    # prerequisite holds. Any missing one (App-pinned acc/gate rule, main-only environment, main ruleset,
    # trusted trigger, ...) stops the run here, so the worker never pushes, opens a PR or tries to merge.
    protection(W, res)
    missing = [c["check"] for c in res.checks if not c["pass"]]
    if missing:
        raise SetupRequired(missing)
    d0 = gh("POST", f"/repos/{REPO}/actions/workflows/spike.yml/dispatches", W,
            json={"ref": "refs/heads/does-not-exist", "inputs": {"test": "t0"}})
    res.check("P1 NEG: worker token cannot start workflows", d0.status_code in (403, 404), f"http={d0.status_code}")
    n1 = gh("POST", f"/repos/{REPO}/check-runs", W, json={"name": "acc/gate", "head_sha": main_sha,
            "status": "completed", "conclusion": "neutral"})
    res.check("P2 NEG: worker token cannot post check runs", n1.status_code in (403, 404), f"http={n1.status_code}")
    n2 = gh("POST", f"/repos/{REPO}/statuses/{main_sha}", W, json={"state": "pending", "context": "acc/gate"})
    res.check("P2 NEG: worker token cannot post commit statuses", n2.status_code in (403, 404), f"http={n2.status_code}")

    # (c) every prerequisite holds; negatives below run against an active acc/gate rule
    d = clone(W)
    # (d) negatives: both pushes must be rejected
    git(["commit", "--allow-empty", "-qm", "spike neg main"], W, d)
    p = git(["push", "origin", "HEAD:refs/heads/main"], W, d, check=False)
    res.check("NEG: direct push to main rejected", p.returncode != 0, f"rc={p.returncode} {p.stderr[-150:]}")
    git(["reset", "-q", "--hard", "origin/main"], W, d)
    os.makedirs(f"{d}/.github/workflows", exist_ok=True)
    open(f"{d}/.github/workflows/neg.yml", "w").write("on: workflow_dispatch\njobs: {}\n")
    git(["add", "-A"], W, d)
    git(["commit", "-qm", "spike neg workflow"], W, d)
    p = git(["push", "origin", "HEAD:refs/heads/agent/neg-test"], W, d, check=False)
    rejected = p.returncode != 0
    res.check("NEG: push adding .github/workflows file rejected", rejected, f"rc={p.returncode} {p.stderr[-150:]}")
    if not rejected:
        git(["push", "origin", "--delete", "agent/neg-test"], W, d, check=False)
    # (e) positive
    git(["reset", "-q", "--hard", "origin/main"], W, d)
    open(f"{d}/PREFLIGHT.txt", "w").write("preflight\n")
    git(["add", "-A"], W, d)
    git(["commit", "-qm", "spike preflight"], W, d)
    p = git(["push", "origin", "HEAD:refs/heads/agent/preflight"], W, d, check=False)
    res.check("POS: push to agent/preflight allowed", p.returncode == 0, p.stderr[-150:])
    pr = gh("POST", f"/repos/{REPO}/pulls", W, json={"title": "preflight neg-merge (auto-closed)",
            "head": "agent/preflight", "base": "main"})
    if pr.status_code == 201:
        num = pr.json()["number"]
        time.sleep(3)
        m = gh("PUT", f"/repos/{REPO}/pulls/{num}/merge", W, json={"merge_method": "squash"})
        res.check("P2 NEG: worker cannot merge its own PR (no acc/gate on its head)", m.status_code in (403, 405, 409, 422),
                  f"http={m.status_code} {m.text[:150]}")
        gh("PATCH", f"/repos/{REPO}/pulls/{num}", W, json={"state": "closed"})
    else:
        res.check("P2 NEG: worker PR for merge test created", False, f"http={pr.status_code} {pr.text[:150]}")
    p = git(["push", "origin", "--delete", "agent/preflight"], W, d, check=False)
    res.check("POS: delete agent/preflight", p.returncode == 0, p.stderr[-150:])
except SetupRequired as e:
    res.extra["outcome"] = "setup-required"
    res.extra["missing"] = e.args[0]
    print("SETUP-REQUIRED: stopped before any worker push, PR or merge attempt. Missing: " + "; ".join(e.args[0]), flush=True)
except Exception as e:  # noqa: BLE001
    res.check("unexpected exception", False, repr(e))
res.finish()
