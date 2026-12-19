# P1F preparation: activation plan and blockers (offline; nothing here is active)

Status: a plan and a list of blockers. No code, workflow, setting, credential or service is added or changed by this document.
Base: accepted P1E head `d2b5a62151bffdaca211088b36ae13ea53a3889b`. The separate bootstrap PR (PR #12, deletes only the
obsolete spike workflow) is against `main`. Cost incurred preparing both: $0.00.

**Labels.** VERIFIED = read from GitHub or from an accepted offline test in this session. ASSUMED = documented behaviour or
a design intention that has not been observed here and must be proven by a negative test before it is relied on.

## 1. Facts about the repository today

| Fact | Status |
|---|---|
| `main` has one ruleset, "Protect main": deletion blocked, non-fast-forward blocked, pull request required (0 approvals), required status `acc/gate` pinned to integration id 6290994, **no bypass actors** | VERIFIED (API read) |
| That ruleset targets the default branch only. No ruleset covers any other branch, tag or custom ref | VERIFIED (only one ruleset exists) |
| PR #12 (bootstrap, base `main`) reports `mergeable_state: blocked`, i.e. the pinned check is missing | VERIFIED |
| Secrets, environments and Actions settings can not be read through this session's proxy; "`acc-trusted` holds the keys and allows only `main`" is the spike README's claim | ASSUMED |
| One GitHub App (id 6290994) mints both the worker-scoped token (contents and pull requests write) and the gate-scoped token (checks write) from one private key, inside one job | VERIFIED (spike workflow text) |
| GitHub rulesets can target branches and tags, not arbitrary refs such as `refs/acc/...` | ASSUMED (documented) |
| Creating an existing ref fails atomically; a non-forced ref update succeeds only as a fast-forward | ASSUMED (documented), never exercised here |

## 2. Blockers (each needs a human decision or action; none can be done offline)

**B1. The bootstrap merge has no real approval path today.** The rule requires a successful `acc/gate` from app 6290994 for
the PR's exact head, no one can bypass, and the only mechanism on `main` that posts it is the spike workflow's t5 job, which is a
controlled simulation and is the very workflow PR #12 deletes. A simulated check must not be used as an approval. Options for
Casey, safest first:
1. **One-time owner bypass:** Casey adds himself as a bypass actor for pull requests on this one ruleset, merges PR #12 after
   reading its one-file diff and its exact head SHA, then removes the bypass. His click on that exact head is the independent
   authorization. (Settings change: Casey only.)
2. A human runs a gate script for that exact head with the app key. Rejected: it puts the app key in a person's shell and it is
   a simulated gate in all but name.

**B2. The same one-time path is needed to land the reviewed P1A..P1E stack on `main`** (one reviewed squash, exact head, Casey's
click), because the real gate workflow is part of that stack and cannot exist on `main` before it lands. After that the real
gate runs for every later candidate.

**B3. The "independent" gate is not independent today.** The check is pinned to app 6290994, but that same app and key also
mint the write token, so any code that runs with the key can post `acc/gate`. Protection comes only from workflow structure
and the environment rule. For P1F the gate should be a **second GitHub App** (checks write and contents read only; its key
only in a separate gate-only environment) with the ruleset pinned to its id. Creating an app, key or environment, or
changing the ruleset, is Casey's action; none is done here.

**B4. The GitHub-ref anchor is not safe today.** See section 3.

Any one of B1 to B4 unresolved means no live run. Nothing in P1F may start before all four have an owner decision and an
independent review.

## 3. Durable anchor: GitHub or a database

P1E proved the logic over local SQLite. A fresh GitHub runner has no disk, so claims, attempts, reservations and lease epochs
must live where every runner sees one linearizable copy. Required properties: create-only claim; atomic compare-and-set of
state; only the coordinator identity can write; no rollback; one global spend ledger; unknown outcome fails closed.

**Option A: GitHub (create-only claim ref plus a state branch updated by fast-forward only).**
- Fits the requirements in principle, and costs nothing.
- Blocked today: nothing protects the state ref. A custom ref cannot be covered by a ruleset, and a state branch would need a
  new ruleset (restrict updates and deletions to the coordinator app) that does not exist. Without it, any writer, including a
  token with contents write, could force-move or delete the state and silently replay claims or reset spend. It also leans on
  B3 (a second app) so the anchor writer is not the same identity as everything else.
- Unproven: the atomic create and fast-forward behaviour has not been exercised, and every attempt costs a round trip.

**Option B: a small Postgres on Railway (comparison only; nothing created, Railway not inspected).**
- Matches `acc/store.py` almost one for one (unique constraints, transactions, a single row for the clock and spend), so the
  fencing and reservation code is reused with a different driver.
- Needs new things Casey must approve: a database service and its monthly cost (not priced here), a connection secret in the
  gate/coordinator environment only, network reach from the runner to it, backups, and access limited to the coordinator.
- A real transactional database is stronger than refs on atomicity and rollback protection. It also puts customer-adjacent
  infrastructure in play, so Casey's production-safety rules apply (no shared production database).

**Recommendation:** decide between A (needs the second app and a new ruleset first) and B (needs a new service and a secret).
Do not mock either as if it existed. When chosen, add one small adapter implementing the port below, with conformance tests
(create-only claim, compare-and-set loser fails closed, rollback is detected, unknown outcome never retried).

Port the runner would need (nothing implemented here): `claim_once(job_id, idem_key)`, `load()`, `commit(expected_version,
records)` returning success or conflict, and a monotonic `version`. The runner keeps SQLite as its per-process working copy and
commits every claim, attempt-with-reservation, lease change and halt to the anchor **before** the external action. A conflict or
an unknown commit result stops the job for a human; it never retries the action.

## 4. Real, scoped, independent approval path

1. **Bootstrap (B1, B2):** Casey's one-time bypass, on named exact heads, then removed.
2. **Every later candidate:** the trusted runner runs only from protected `main`. The broker opens the PR from a fixed template.
   A separate gate workflow, holding only the gate app's key (B3), re-verifies the exact head, tree, PR, base, cancellation and
   expiry (P1D/P1E logic) and posts `acc/gate` for that exact head. The ruleset's pinned id is that app's id.
3. **No simulation:** a mocked approval is never posted as a check. The first live check is the real one, after review.
4. **Merging stays with the owner.** Nothing in this plan merges. Auto-merge is currently off for the repository (VERIFIED), so Casey merges.

## 5. Trusted execution, and what is not trusted

- Candidate tests run in a job with `permissions: {}`, no environment, no secrets, on a fresh checkout of the exact base plus
  the exact patch; that job only produces an artifact. A separate trusted job downloads it, recomputes sizes and hashes, and
  never runs candidate code. ASSUMED: GitHub-hosted runner isolation; hosted runners cannot turn the network off, so no secret
  may ever be present in that job.
- The test files are part of the candidate, so a green run only means "this suite passed". The independent review and the
  allowed-path rules are what judge quality. This is a stated limit, not solved.
- The live developer and reviewer adapters must be the P1B/P1C guarded transports, with no operation beyond the allowlist.

## 6. How limits will be verified before any live call

| Limit | Evidence today | To verify before live |
|---|---|---|
| Developer session budget halts a run | spike t3: a 20c budget stopped the session with `budget_reached`, cost under 30c (VERIFIED in the accepted spike) | one preflight read of the live session's reported budget field |
| Reviewer token cost | spike t4 priced tokens at $2 / $0.10 / $10 per MTok (VERIFIED then, price may change) | recheck price at activation; the runner already counts unknown cost as fully spent |
| Provider-side spend caps (stricter existing limits) | not readable here | Casey confirms the actual caps in both provider consoles; the plan only uses less |
| Global budget in the runner | P1E reservations and halts (VERIFIED offline) | same logic against the chosen anchor |

## 7. Planned live cost (a plan only; no cost incurred)

Combined overnight planned cap **$4.00 with a $1.00 buffer**, read as: reservations plus the buffer never exceed $4.00
(`global_cents=400`, `buffer_cents=100`), so at most $3.00 is committed. Provider and per-job caps are set at activation,
never above the stricter existing provider limits, and a job budget of at most $1.50. The issue #6 estimate for P1F is
$0.10 to $0.75. An unknown cost is counted as fully spent and stops the job. No budget increase is requested.

## 8. Activation sequence (each step needs independent review of the exact head first)

1. Casey decides B1 to B4; PR #12 lands by the one-time bypass; the bypass is removed.
2. The reviewed stack lands the same way; the real gate workflow exists on `main`; old triggers are gone (verified by test comment).
3. Anchor adapter and its conformance tests (offline, mock host first), reviewed.
4. Live preflight with no paid call: identities, environment rule, ruleset, anchor negative tests, provider caps. No model call.
5. One P1F job end to end, with the budget above, then stop and report.

## 9. Not done, on purpose
No merge, no workflow run, no check posted, no settings, ruleset, environment, app, key or secret change, no service created, no
model or provider call, no Phase 2.
