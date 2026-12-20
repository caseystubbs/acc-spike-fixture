# P1L: activation checklist, tests and rollback (offline; nothing here is active, provisioned or approved)

Reconciles `P1F_ACTIVATION_PLAN.md` (blockers B1 to B4, sequence in its section 8) with the code. B3 (independent gate) = prerequisite
`gate_identity`; B4 (durable anchor) = `storage_provenance_lease`; B1/B2 (bootstrap and stack landing) and
`PROPOSAL_RETIRE_OLD_TRIGGERS.md` = `legacy_retired`; plan sections 6 and 7 = `config_cost_ceilings`; plan section 5 and the key
separation = `isolation`. `integration/activation.py` evaluates them; `make_permit` denies unless `live.LIVE_ENABLED` is True AND none
is BLOCKED. `LIVE_ENABLED` is a constant, so every effect is denied today.

## What the code now guarantees (tested)
- Branch write, PR open, check publish, developer/reviewer/sandbox provider calls, the report comment and every provider send pass one
  `EffectGate`. Default is deny (`LIVE_DISABLED`); reads and pure logic are unaffected. Nothing in the deployed packages imports `acc`.
- Any exception from an issued effect latches the gate for good (`EFFECT_OUTCOME_UNKNOWN`): no retry, no reset, no recovery method.
  `on_latch` can record a durable witnessed halt (`Coordinator.halt`). Merge has no operation anywhere.
- Statuses: VERIFIED is machine-checked (gate pin, legacy workflow, config). ATTESTED is owner or hosting evidence that code only
  shape-checks (storage provenance and lease, ceilings, isolation). Code does not prove an ATTESTED item.

## Ordered activation checklist
Each step is its own authorization and independent review of the exact head. O = owner or hosting decision/action; C = code or test.

1. O: decide the persistent ledger. Recommendation: an isolated Railway Postgres in the isolated workspace for a cross-process lease
   (advisory lock or row lease, one coordinator role, no other project or database). Cost and limits are UNKNOWN until read from
   the account; nothing is provisioned. The single-volume alternative gives no real lease (`P1K_PERSISTENT_LEDGER.md`).
2. C (after 1): a Postgres coordinator adapter behind the existing `Coordinator` port, a read-only provenance reader, conformance tests
   (create-only claim, compare-and-set loser fails closed, rollback detected, two processes, unknown outcome never retried).
3. O: independent gate identity. Today the `Protect main` required check is pinned to the old spike app 6290994, not to App B
   (6302518), so `gate_identity` is BLOCKED by design. Re-pinning the ruleset, pinning `gate_commit_sha` and an independent review
   are owner decisions. The bootstrap circularity (PR #12 needs a check only the spike path can post) is not solved by any bypass,
   simulation, owner click or same-App approval; breaking it is the owner's decision.
4. O + C: land the retirement of `spike.yml` (PR #12 or the narrower trigger removal) through that real gate; then `old_workflow_retired`
   becomes OK on a read-only preflight and a test comment with the old phrase starts nothing.
5. O: provider and hosting ceilings read from the consoles or invoice (all-in ceiling above `global_cents`, above `per_job_cents`);
   fill the unset config values (`app_c_login`, `gate_commit_sha`, Railway ids). No increase is assumed.
6. O: isolation evidence: provider keys held apart, storage reachable only by the coordinator, no other project or database touched.
7. C: read-only live preflight with the full evidence; `evaluate` must report `ready`. Still no paid call.
8. C (separate reviewed change): flip `LIVE_ENABLED` and wire a real permit. One P1F job end to end under the plan's budget, then stop.

## Test plan
`python3 -B -I -W error::ResourceWarning -m unittest discover -s tests -t .` (offline). New: `tests/test_activation.py` (each missing
prerequisite blocks, default deny on every runtime path, latch, durable halt, no test-only gate in runtime code). Steps 2 and 7 add
their own conformance and preflight tests before anything is enabled.

## Rollback
Before step 8 nothing is enabled, so rollback is closing the PR. After it: set `LIVE_ENABLED` back to False (one reviewed change),
stop the services, and keep any latch or halt row in place; a halt is never cleared by code. Reverting the ruleset pin or removing
the Postgres service are owner actions and are not done here.
