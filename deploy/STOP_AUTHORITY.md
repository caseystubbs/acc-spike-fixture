# Emergency stop: decision brief

Status: offline code and tests only. Nothing is wired into the runner, activated or run against GitHub or Railway. Effects stay
denied.

**Direction:** run permits are the design direction for a bounded first pilot. That is **not** acceptance of the durable,
independent stop the master specification asks for, not permission for live effects, and it does not establish that only Casey
can write a permit.

## The invariant cannot be met by recording stops
A stop asked for while GitHub or the witness is unreachable may reach nothing at all. No store can keep what it never received.
So the direction is reversed: **the stop is the default**, and what must be recorded is the permission to run.

## Existing Railway facilities: rejected
| Candidate | Why it cannot be the authority |
|---|---|
| Service variable | Fixed at deploy time, not read live. Rollback restores old variables (Railway docs) |
| Removing the deployment | Stops now, but any later deploy or restart undoes it |
| Volume, database, anchor | A paired restore rewrites them together |
| Feature flags | Needs a project token on the service (a new, broad credential); the SDK reads a cached copy and falls back to a default, so "unknown" looks like a value (Railway docs) |

The `acc-state` chain (#45) is durable, but only the witness can write it, so the owner cannot use it while the witness is down.

## Built: single-use run permits (`acc/permit.py`, existing GitHub authority, no new secret or service)
Each permit object draws a random nonce, kept in memory only. The owner comments one line on the job's issue:

    PERMIT-V1 job-<n> <contract sha256> <nonce> 1 <max reserved cents> <ttl seconds>

It is admitted only if the job's issue and a fixed control issue are open and carry no owner `HOLD-V1`, exactly one owner comment
mentions the nonce, and that comment is unedited, carries no GitHub App, is within the cost ceiling in `acc/policy.json` and
lives at most 900 s. **All of this is read again at the moment of sending**, after the health check and after the inner gate.

| Rule | Behaviour (`tests/test_permit.py`) |
|---|---|
| Single use | Spent before the effect starts, and spent even if the inner gate denies |
| One job | One effect boundary and one effect in flight per process; an effect cannot start another |
| Process-wide stop epoch | A hold, global stop, unknown, malformed or ambiguous evidence, failed health check or unknown outcome kills every earlier permit, including ones not looking |
| Restart, redeploy, rollback, restore | New nonce. No stored state is read |

**Stop everything:** close the control issue, or comment `HOLD-V1` on it. The wiring names it; it must be set aside for this,
since past 1000 comments every job is denied.

**Not met**
1. A stop the owner could not post, during an outage this process never saw, waits for expiry: up to 900 s, one effect.
2. **Remote read-to-send race:** a stop posted after the final read is not seen for that effect. The final read may take at most
   10 s, else it is refused. A process suspended between the check and the send widens the window. A sent call is not recalled.
3. A control issue closed and reopened with no read in between is not noticed.
4. The lock and epoch are **per process**. Separate processes, replicas or forks share nothing. Deployment must run exactly one.
5. "No GitHub App" is not proof it was Casey: anyone with Casey's browser session or a write token can type a permit. A
   local clock that runs behind lengthens a permit's life by up to 60 s.
6. The cost figure is what the caller reserves. No provider-side spend cap exists or is verified.
7. An older image without this check must never be able to cause an effect. True today: every existing image denies all effects.
8. Restore of a real PostgreSQL ledger, and an older deployed image, are not exercised here.

## Wiring plan (separate dependent PR, only after this one is accepted)
Today every effect in `acc/runner.py` goes through `activation.new_gate()`, which always denies. The plan keeps it that way.

1. `acc/pilot.py`: an adapter with the gate's `call(kind, fn, *args, **kwargs)` shape. It admits **only**
   `provider_developer` starts, passes the ledger's own reservation (`reserves["develop"]`) as the cost, and calls
   `PermitGate(permit, activation.new_gate(), health)` where `health` is `store.check(lease, now)`.
2. `acc/runner.py`: only `self.dev`'s `start` uses the adapter. Sandbox, reviewer, poster, broker, gate checks and the agent's
   `provider_send` stay on the plain denying gate. `revise` stays denied.
3. `interrupt` must **not** need a permit: a stop action cannot be blocked by a stop. It stays denied until a live design gives
   it its own reviewed path.
4. Tests with a fake provider: full runner drive with a valid permit ends in `LIVE_DISABLED` with zero provider calls; without
   one, `PERMIT_ABSENT`; restart, restore from the PostgreSQL snapshot harness and replay, all zero calls.
5. No activation change. The control issue number is Casey's to choose and is read from the pinned policy.

## Before any live effect (none is authorized or built)
A provider credential with a provider-side spend cap (one `claude-sonnet-5-5` call, about 4k tokens in and 1k out, is about
$0.02 at list price, an estimate); a reviewed replacement for the denying gate; a single-instance guarantee for the service;
a real restore test; the protected gate, merge and verified deployment; and Casey's own, direct authorization.

**Stronger option, not built:** sign permits with a key only Casey holds. It closes limit 5's forgery part only.

## Offline check, no spend
    python -B -m unittest tests.test_permit
