"""t5: candidate-bound check. Gate token posts check; worker pushes a new commit; check must not carry over."""
import os, time
from common import *

W, G = os.environ["WORKER_TOKEN"], os.environ["GATE_TOKEN"]
mask(W, G)
res = Result("t5")
try:
    owner = REPO.split("/")[0]
    prs = gh("GET", f"/repos/{REPO}/pulls", G, params={"state": "open", "head": f"{owner}:agent/job-1"}).json()
    res.check("open PR from agent/job-1 found", bool(prs), f"n={len(prs) if isinstance(prs, list) else prs}")
    pr = prs[0]
    n, sha1 = pr["number"], pr["head"]["sha"]
    cr = gh("POST", f"/repos/{REPO}/check-runs", G, json={
        "name": "acc/gate", "head_sha": sha1, "status": "completed", "conclusion": "success",
        "output": {"title": "acc/gate", "summary": "spike gate check"}})
    res.check("check run acc/gate posted on head SHA", cr.status_code == 201, f"http={cr.status_code} {cr.text[:150] if not cr.ok else ''}")
    res.extra["check_app_id"] = (cr.json().get("app") or {}).get("id") if cr.ok else None
    ms = None
    for _ in range(5):  # mergeable_state is computed lazily
        p = gh("GET", f"/repos/{REPO}/pulls/{n}", G).json()
        ms = p.get("mergeable_state")
        if ms and ms != "unknown":
            break
        time.sleep(3)
    res.extra.update(mergeable_state_after_gate=ms, sha1=sha1)
    print(f"app.id={res.extra['check_app_id']} mergeable_state={ms}")
    d = clone(W)
    git(["checkout", "-q", "agent/job-1"], W, d)
    git(["commit", "--allow-empty", "-qm", "spike: trivial commit after gate"], W, d)
    sha2 = git(["rev-parse", "HEAD"], W, d).stdout.strip()
    pu = git(["push", "origin", "HEAD:refs/heads/agent/job-1"], W, d, check=False)
    res.check("worker pushed new commit to agent/job-1", pu.returncode == 0 and sha2 != sha1, f"new={sha2}")
    res.extra["sha2"] = sha2
    time.sleep(5)
    c2 = gh("GET", f"/repos/{REPO}/commits/{sha2}/check-runs", G, params={"check_name": "acc/gate"})
    res.check("NO acc/gate check on new head SHA", c2.ok and c2.json().get("total_count") == 0, f"http={c2.status_code} count={c2.json().get('total_count')}")
    c1 = gh("GET", f"/repos/{REPO}/commits/{sha1}/check-runs", G, params={"check_name": "acc/gate"})
    res.check("acc/gate still on old SHA (sanity)", c1.ok and c1.json().get("total_count") == 1, f"count={c1.json().get('total_count')}")
except Exception as e:  # noqa: BLE001
    res.check("unexpected exception", False, repr(e)[:300])
res.finish()
