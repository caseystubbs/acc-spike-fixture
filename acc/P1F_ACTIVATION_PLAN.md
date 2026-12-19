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

**B1. Protected bootstrap: BLOCKED.** PR #12 cannot merge. The ruleset requires a successful `acc/gate` from app 6290994 for the
PR's exact head and has no bypass actors. The only mechanism on `main` that posts that check is the spike workflow's t5 job,
which is a controlled simulation and is the very workflow PR #12 deletes. A simulated check is not an approval. No other route
is acceptable: not a ruleset bypass, not an owner merge, not the owner's own click or identity, not a gate script run by a
person with the app key, and not any same-App self-approval. PR #12 stays open and unmerged until a genuinely independent gate
identity and path exists (see B3).

**B2. Landing the reviewed P1A..P1E stack on `main`: BLOCKED** for the same reason. The real gate workflow is part of that
stack, so it cannot exist on `main` first, and no independent path to approve the stack's landing exists today. This plan does
not offer a way around that; it needs a separately reviewed decision (B3) that is outside the current authority.

**B3. The "independent" gate is not independent today.** The check is pinned to app 6290994, but that same app and key also
mint the write token, so any code that runs with the key can post `acc/gate`. Protection comes only from workflow structure
and the environment rule. For P1F the gate should be a **second GitHub App** (checks write and contents read only; its key
only in a separate gate-only environment) with the ruleset pinned to its id. This is a **decision prerequisite**: creating an
app, key or environment, or changing a ruleset, needs Casey's separate decision and an independent review, and is outside the
current authority. None of it is done or proposed for action here.

**B4. The GitHub-ref anchor is not safe today.** See section 3.

Any one of B1 to B4 unresolved means no live run, and no owner action by itself lifts a blocker or counts as the independent
gate. P1F cannot begin until each blocker is resolved by a separately authorized, independently reviewed change.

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

**Next safe action: a decision memo only, outside the current authority.** Choosing A needs separately reviewed branch protection
for the state ref and independent coordinator and gate identities (B3). Choosing B needs Casey's approval of a new, isolated
service, its secret and its cost. Neither is created, mocked or tested here. After a decision and its own review, one small
adapter implementing the port below could be added with conformance tests (create-only claim, compare-and-set loser fails
closed, rollback is detected, unknown outcome never retried).

Port the runner would need (nothing implemented here): `claim_once(job_id, idem_key)`, `load()`, `commit(expected_version,
records)` returning success or conflict, and a monotonic `version`. The runner keeps SQLite as its per-process working copy and
commits every claim, attempt-with-reservation, lease change and halt to the anchor **before** the external action. A conflict or
an unknown commit result stops the job for a human; it never retries the action.

## 4. Real, scoped, independent approval path

1. **Bootstrap and stack landing (B1, B2): BLOCKED.** No approval path exists until a genuinely independent gate identity and
   path exists (B3). No bypass, simulation or owner identity may stand in for it.
2. **Every later candidate:** the trusted runner runs only from protected `main`. The broker opens the PR from a fixed template.
   A separate gate workflow, holding only the gate app's key (B3), re-verifies the exact head, tree, PR, base, cancellation and
   expiry (P1D/P1E logic) and posts `acc/gate` for that exact head. The ruleset's pinned id is that app's id.
3. **No simulation:** a mocked approval is never posted as a check. The first live check is the real one, after review.
4. **Nothing here merges.** Auto-merge is currently off for the repository (VERIFIED). A merge is a separate human action and is
   never treated as the independent gate.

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

## 8. Activation sequence (not started; every step needs its own authorization and independent review of the exact head)

0. **BLOCKED:** B1 to B4 unresolved. PR #12 and the stack stay unmerged. Next safe action: a decision memo for Casey on B3 and B4.
1. After a separately authorized and reviewed independent gate identity and path exist, land PR #12 and then the reviewed stack
   through that real gate only; the real gate workflow then exists on `main` and the old triggers are gone (verified by a test comment).
2. Anchor adapter and its conformance tests (offline, mock host first), reviewed.
3. Live preflight with no paid call: identities, environment rule, ruleset, anchor negative tests, provider caps. No model call.
4. One P1F job end to end, with the budget above, then stop and report.

## 9. Not done, on purpose
No merge, no workflow run, no check posted, no settings, ruleset, environment, app, key or secret change, no service created, no
model or provider call, no Phase 2.
