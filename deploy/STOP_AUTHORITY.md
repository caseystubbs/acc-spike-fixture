# Emergency stop: decision brief

Status: offline code and tests only. Nothing is wired, activated or run against GitHub or Railway. Effects stay denied.

**Owner decision (relayed in chat, 2026-12-26): Casey chose A, run permits, typed only by Casey.** This accepts a bounded-pilot
risk model. It is not full acceptance: independent review 6514318885 holds that permits do not provide the durable independent
stop the master specification asks for. No agent may post a permit, including through Casey's browser.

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

## Built: run permits (`acc/permit.py`, existing GitHub authority, no new secret or service)
Each process draws a random nonce, kept in memory only. An effect is admitted only if, **read live just before it**, the job's
issue and a fixed control issue are open and carry no owner `HOLD-V1`, and the job's issue carries exactly one unedited comment
typed by the owner (no GitHub App) naming that nonce, the job's contract hash, a call limit (≤ 20), a cost limit and a
lifetime (≤ 900 s).

**Stop everything:** close the control issue, or comment `HOLD-V1` on it. The wiring names it; it must be set aside for this,
since past 1000 comments every job is denied.

One lock per process covers the read, the check and the effect, so nothing is sent after the process has seen a stop. The price
is one effect at a time.

| Requirement | Result (tests in `tests/test_permit.py`) |
|---|---|
| Dependency lost, then back | Permit void once a read or health check fails; a fresh one is needed |
| Restart, redeploy, rollback, paired restore | New nonce, so every earlier comment is useless. No stored state is read |
| Stale or replayed permit | Refused: other nonce, expired, edited, deleted, used up, or two at once |
| Process death mid-call, unknown outcome | Nothing to resume; the reservation is never returned |
| Concurrent attempts | Reservation under one lock; the bound holds |
| Uncertain or malformed record | Denied and the permit voided for good |
| Stop seen while another effect waits to send | Cannot happen: reading and sending never interleave in one process |

Spend exposure after any restore is bounded by the sum of the permits the owner typed, not by the restorable ledger. A restored
ledger can still forget that a step ran, so a new permit could repeat it.

**Not met, and why it matters**
1. A stop the owner could not post, during an outage this process never saw (including one only on the owner's side), waits for
   expiry: up to 900 s. A one-call permit narrows this to one effect.
2. A call already sent to a provider is not recalled. A stop posted between the read and the send, or during the call, is seen
   only at the next admission. Separate processes do not share the lock.
3. "No GitHub App" is not proof it was Casey. Anyone holding Casey's browser session or a personal token with write can type a
   permit. Code cannot detect this.
4. Autonomy: **one owner comment per process start and per permit used up.** The job runs by itself between them.
5. An older image without this check must never be able to cause an effect. True today: every existing image denies all effects.

## Decision for Casey
**A (recommended for the first job): run permits.** Cost $0. Requires a standing rule: only Casey types permits; no agent does,
including through Casey's browser.

**B: the same permit, signed.** Casey keeps a private key on their own device; the public key is committed; the coordinator
verifies with the standard library and cannot forge. Closes limit 3 only. Needs one new owner credential. No service, no fee.

**Fallback if neither is accepted: manual restart.** Coordinator kept removed; Casey deploys it for one job and removes it after.
It needs no code, but it does **not** meet the invariant: nothing stops a redeploy or a restart from resuming.

## What a first real job still needs (none is authorized or built)
| Need | Smallest form |
|---|---|
| Provider credential | One key with a provider-side spend cap. One `claude-sonnet-5-5` call, about 4k tokens in and 1k out, is about $0.02 at list price (estimate) |
| Effect wiring | A reviewed gate that calls `PermitGate` with a per-call cost ceiling. The production gate still denies everything |
| Output | Kept in the ledger and log. Opening a branch or PR needs a writer permission no job identity has |

The witness (#45) is not needed for the stop. It still protects the ledger's history.

## Offline check, no spend
    python -B -m unittest tests.test_permit
