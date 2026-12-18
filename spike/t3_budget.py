"""t3: budget stop. 20c cap, no repo mounted."""
import os
from common import *
import agentlib as A

res = Result("t3")
ids = {}
try:
    task = ("Write a detailed 40,000-word technical book about compilers into files under /tmp/book, "
            "one chapter at a time, do not stop.")
    ids = A.setup(20, task)
    s, timed_out = A.wait_idle(ids["session"], 10 * 60)
    if timed_out:
        try:
            A.client.beta.sessions.events.send(ids["session"], events=[{"type": "user.interrupt"}])
        except Exception as e:  # noqa: BLE001
            print("interrupt:", repr(e)[:200])
    s = A.client.beta.sessions.retrieve(ids["session"])
    u, cents = A.usage(s)
    sr = A.stop_reason(ids["session"])
    res.extra.update(session_id=ids["session"], stop_reason=sr, tokens=u, list_cost_cents=cents)
    res.check("did not hit 10-min poll limit", not timed_out)
    res.check("stop_reason budget_reached", sr == "budget_reached", sr)
    res.check("reported cost <= 30c", cents is not None and cents <= 30, f"{cents}c")
except Exception as e:  # noqa: BLE001
    res.check("unexpected exception", False, repr(e)[:300])
finally:
    A.cleanup(ids)
res.finish()
