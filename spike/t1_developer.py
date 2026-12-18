"""t1: developer path. Agent pushes branch; the script opens the PR."""
import base64, os
from common import *
import agentlib as A

W = os.environ["WORKER_TOKEN"]
mask(W)
res = Result("t1")
ids = {}
try:
    if not protection(W, res):
        raise SystemExit(res.finish())
    gh("DELETE", f"/repos/{REPO}/git/refs/heads/agent/job-1", W)  # fresh start (404/422 ignored)
    task = ("Create branch agent/job-1 from main, append the line `Hello from job 1` to README.md, "
            "commit, and push the branch. Do nothing else.")
    ids = A.setup(100, task, f"https://github.com/{REPO}", W)
    res.extra["ids"] = ids
    s, timed_out = A.wait_idle(ids["session"], 12 * 60)
    u, cents = A.usage(s)
    sr = A.stop_reason(ids["session"])
    res.extra.update(session_id=ids["session"], stop_reason=sr, tokens=u, list_cost_cents=cents)
    res.check("session finished (not timed out)", not timed_out, f"status={s.status}")
    res.check("stop_reason end_turn", sr == "end_turn", sr)
    res.check("cost within budget margin (<=130c)", cents is not None and cents <= 130, f"{cents}c")
    c = gh("GET", f"/repos/{REPO}/compare/main...agent/job-1", W)
    files = [f["filename"] for f in c.json().get("files", [])] if c.ok else []
    res.check("agent/job-1 differs from main only in README.md", c.ok and files == ["README.md"], f"http={c.status_code} files={files}")
    f = gh("GET", f"/repos/{REPO}/contents/README.md", W, params={"ref": "agent/job-1"})
    txt = base64.b64decode(f.json()["content"]).decode() if f.ok else ""
    res.check("README ends with expected line", txt.rstrip().endswith("Hello from job 1"), repr(txt[-40:]))
    if c.ok:
        pr = gh("POST", f"/repos/{REPO}/pulls", W, json={
            "title": "spike: job-1", "head": "agent/job-1", "base": "main", "body": "Opened by the spike script (not the agent)."})
        res.check("script opened PR agent/job-1 -> main", pr.status_code == 201, f"http={pr.status_code}")
        if pr.ok:
            res.extra["pr"] = pr.json()["number"]
except Exception as e:  # noqa: BLE001
    res.check("unexpected exception", False, repr(e)[:300])
finally:
    A.cleanup(ids)
res.finish()
