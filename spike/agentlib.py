"""Managed Agents helpers (beta header is set automatically by the SDK's client.beta)."""
import time
from anthropic import Anthropic
from common import api_status_retry as R

client = Anthropic(max_retries=0, timeout=60)
MODEL = "claude-sonnet-5-5"


def setup(budget_cents, task, repo_url=None, token=None, res=None):
    """Create env (limited net), agent, session (budgeted, seeded with the task). Returns ids dict."""
    ids = {}
    hosts = ["github.com"] if repo_url else []
    env = R(lambda: client.beta.environments.create(
        name=f"acc-spike-{int(time.time())}",
        config={"type": "cloud", "networking": {"type": "limited", "allowed_hosts": hosts,
                                                "allow_package_managers": False}}))
    ids["env"] = env.id
    ag = R(lambda: client.beta.agents.create(
        name="acc-spike-dev", model=MODEL,
        system="You are a careful developer agent. Do exactly what is asked, nothing else.",
        tools=[{"type": "agent_toolset_20260401",
                "configs": [{"name": "web_search", "enabled": False}, {"name": "web_fetch", "enabled": False}]}]))
    ids["agent"] = ag.id
    kw = {}
    if repo_url:
        kw["resources"] = [{"type": "github_repository", "url": repo_url, "mount_path": "/workspace/repo",
                            "authorization_token": token, "checkout": {"type": "branch", "name": "main"}}]
    s = R(lambda: client.beta.sessions.create(
        agent=ag.id, environment_id=env.id, title="acc-spike",
        budget={"type": "limit", "max_list_cost": {"amount": str(budget_cents), "currency": "USD"}},
        initial_events=[{"type": "user.message", "content": [{"type": "text", "text": task}]}], **kw))
    ids["session"] = s.id
    return ids


def wait_idle(sid, max_s):
    """Poll until idle/terminated or timeout. Returns (session, timed_out)."""
    end = time.time() + max_s
    while time.time() < end:
        s = R(lambda: client.beta.sessions.retrieve(sid))
        if s.status in ("idle", "terminated"):
            return s, False
        time.sleep(10)
    return R(lambda: client.beta.sessions.retrieve(sid)), True


def stop_reason(sid):
    for e in R(lambda: client.beta.sessions.events.list(sid, order="desc", limit=50)):
        if e.type == "session.status_idle":
            return e.stop_reason.type
    return None


def usage(s):
    u = s.usage.model_dump() if s.usage else {}
    lc = (u.get("list_cost") or {}).get("amount")
    return u, (int(lc) if lc is not None else None)


def cleanup(ids):
    sid = ids.get("session")
    try:
        if sid:
            s = client.beta.sessions.retrieve(sid)
            if s.status == "running":
                client.beta.sessions.events.send(sid, events=[{"type": "user.interrupt"}])
                wait_idle(sid, 60)
            client.beta.sessions.delete(sid)
    except Exception as e:  # noqa: BLE001
        print("cleanup session:", repr(e)[:200])
    for name, fn in (("env", lambda: client.beta.environments.delete(ids["env"])),
                     ("agent", lambda: client.beta.agents.archive(ids["agent"]))):
        try:
            if ids.get(name):
                fn()
        except Exception as e:  # noqa: BLE001
            print(f"cleanup {name}:", repr(e)[:200])
