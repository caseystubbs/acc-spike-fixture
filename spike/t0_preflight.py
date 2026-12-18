"""t0: credentials and protection. No model calls."""
import os, time, jwt, requests
from common import *

W = os.environ["WORKER_TOKEN"]
mask(W)
res = Result("t0")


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

    # (c)
    if protection(W, res):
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
        git(["commit", "--allow-empty", "-qm", "spike preflight"], W, d)
        p = git(["push", "origin", "HEAD:refs/heads/agent/preflight"], W, d, check=False)
        res.check("POS: push to agent/preflight allowed", p.returncode == 0, p.stderr[-150:])
        p = git(["push", "origin", "--delete", "agent/preflight"], W, d, check=False)
        res.check("POS: delete agent/preflight", p.returncode == 0, p.stderr[-150:])
except Exception as e:  # noqa: BLE001
    res.check("unexpected exception", False, repr(e))
res.finish()
