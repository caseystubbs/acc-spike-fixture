# P1L: activation checklist, tests and rollback (offline; nothing here is active, provisioned or approved)

Reconciles `P1F_ACTIVATION_PLAN.md` (blockers B1 to B4, sequence in its section 8) with the code. B3 (independent gate) = prerequisite
`gate_identity`; B4 (durable anchor) = `storage_provenance_lease`; B1/B2 (bootstrap and stack landing) and
`PROPOSAL_RETIRE_OLD_TRIGGERS.md` = `legacy_retired`; plan sections 6 and 7 = `config_cost_ceilings`; plan section 5 and the key
separation = `isolation`. `integration/activation.py` evaluates them; `the evaluation is advisory only; every effect is denied today.

## What the code now guarantees (tested) and what it does not
- Branch write, PR open, check publish, developer/reviewer/sandbox provider calls, provider send and the report comment pass one
  `EffectGate` that UNCONDITIONALLY DENIES (`LIVE_DISABLED`). It takes no permit, callback or flag, and the production classes take no
  gate argument. Fake effect execution exists only under `tests/` (`effect_harness`), and a static test keeps it out of runtime code.
  No live mode exists; real activation needs separately reviewed wiring.
- `integration.activation.evaluate` is ADVISORY. Its inputs (config, a preflight report dict, evidence) are caller-supplied and
  unauthenticated, so it reports ADVISORY or BLOCKED only, never verified, and `live_ready` is always False. Nothing may gate an effect on it.
- Scope: an in-process boundary. It does not defend against code already running in the process that rebinds names, and it makes no
  claim about proxies or other passthrough paths. Merge has no operation anywhere.
- OUTSTANDING real-runtime prerequisite: the latch used by test doubles is in memory and local only. A durable, atomic lease,
  reservation and halt shared by every process (the PostgreSQL coordinator) does not exist yet and is required before any real effect.

## Remaining activation sequence (each step its own authorization and independent review of the exact head; none started)
O = owner or hosting decision/action; C = code or test.
1. C (offline, P2A): PostgreSQL coordinator adapter behind the existing port: atomic job claim, idempotent budget reservation, cross-process
   lease and takeover, sticky durable halt, cancellation and restart, a provenance reader, two-process conformance tests. No service.
2. O: provision the already approved isolated Railway PostgreSQL (<= $20/month, subject to the cost read from the account; the cost is
   UNVERIFIED today). Coordinator-only role, no other project or database. Then C: run the conformance tests against it.
3. O: protected bootstrap through a real independent gate. The `Protect main` required check is pinned to the old spike app 6290994, not to
   App B (6302518). Re-pinning it to the independent App B check, and breaking the PR #12 circularity, are owner decisions. No bypass,
   simulation, owner click or same-App approval.
4. O + C: retire the old paid entrypoints (`spike.yml` comment and dispatch triggers) through that gate; verify by a read-only preflight and
   a test comment that starts nothing.
5. C: authenticated trusted transport replacing the unauthenticated report dicts (the real checks, App tokens, pinned identities).
6. O: current scoped provider and hosting limits read from the consoles or invoice, filled into config (`app_c_login`, `gate_commit_sha`,
   Railway ids); no increase assumed.
7. C (separate reviewed change): real activation wiring on the durable coordinator. Then the first and only single end-to-end job is the
   dashboard workflow Casey specified in issue #6 comment 7885295048, not a manual chat relay. Not started.

## Test plan
`python3 -B -I -W error::ResourceWarning -m unittest discover -s tests -t .` (offline). New: `tests/test_activation.py` (each missing
prerequisite blocks, default deny on every runtime path, latch, durable halt, no test-only gate in runtime code). Steps 1 and 5 add
their own conformance and preflight tests before anything is enabled.

## Rollback
Before step 7 nothing is enabled, so rollback is closing the PR. After it: revert the activation wiring (one reviewed change),
stop the services, and keep any latch or halt row in place; a halt is never cleared by code. Reverting the ruleset pin or removing
the Postgres service are owner actions and are not done here.
