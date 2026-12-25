# acc-review: read-only OpenAI reviewer activation (no runner)

`review_pr.py` + `.github/workflows/acc-review.yml` review ONE exact PR head SHA with `gpt-6.2-sol` and report the decision in
the run log, step summary and artifact `result-review`. Advisory evidence only: the workflow holds `contents/pull-requests/actions: read`
and the single `OPENAI_API_KEY`; it writes nothing to GitHub and cannot merge or publish `acc/gate`.

Dispatch inputs: `pr` (canonical decimal, no leading zeros), `sha`, `key_expires_on` (owner-attested: the key's true expiry date YYYY-MM-DD, at most 8 days ahead and not past, or exactly `never` for a key with no expiry), optional `cap_cents`. With `never`, only the run named in `NEVER_RUN` in `review_pr.py` (one PR, one head SHA, until its `not_after` date) is accepted. Dispatch via Actions > acc-review > Run workflow on `main` (owner or the supervisor connector).

Steps (one job, in order): `checks` (no key) -> `provider-preflight` (key, one free metadata GET, only after every check passed) ->
`paid-review` (key, re-runs the checks, then exactly one billed call, no retry). Standard library only: nothing is installed, so no
dependency is fetched before the key is exposed.

Checks before any provider call: inputs valid, run on `main`, first attempt of the run, no other role's credential, PR open and same-repo,
head SHA equals the request and is unchanged after the diff fetch, diff <= 60 KB, UTF-8, no secret-shaped text, no durable claim, and
the whole serialized request <= 65,000 bytes with worst-case cost <= cap (1 token per byte is the ceiling for any tokenizer, no cache
credit, full 2000-token output allowance at $10/M = at most 15c).

Durable claim: a run whose `paid-review` step started (any outcome) permanently blocks that PR+SHA; run history is read exhaustively
(bounded, otherwise refused) and attempt 2+ of a run is refused. A failed or unknown billed call is never retried without a reviewed
reconciliation. After the call: usage must be reported and within the request and output bounds, actual cost must be <= cap, the
response completed, the echoed SHA verified; any failure fails the run and the artifact still records `paid_call_made`.
Offline tests: `cd spike && python -B -m unittest discover -s . -p "test_review_pr.py"`.

Prerequisites that code cannot establish (owner/supervisor evidence): the stored key is the intended one, active, and its expiry is as
attested (`never` only if the key really has none); project and key scope allow only `gpt-6.2-sol`; current spend is re-read before
dispatch; environment `acc-trusted` still `main`-only with `OPENAI_API_KEY`. The provider-side hard limit is a backstop, not permission
to spend: the software ceiling stays $0.25 and 15c per run. A key with no expiry stays usable if leaked until it is revoked. The
workflow must reach `main` through the protected process (required check `acc/gate`).

## Scope of the idempotency claim (explicitly bounded)

The no-retry claim is the repository's RETAINED workflow-run history, not a permanent record. It holds only while (a) runs are retained
(GitHub retention is configurable, 90 days by default) and none were deleted, and (b) for an expiring key, its lifetime is shorter than
that retention. A key attested `never` is bounded by the reviewed run authorization (`NEVER_RUN`: one PR, one head SHA,
`not_after`), which ends well inside run-history retention. A new authorization is a reviewed PR that first reconciles the run history
(`RECONCILED_THROUGH_RUN_ID`, `PRIOR_SPEND_CENTS`). Run history can be deleted by an administrator, so this is NOT a durable
consumption record. It makes no claim of permanent idempotency.

Fail-closed on missing data: absent or inconsistent `total_count`, empty or short pages, matching runs with no jobs, no steps or no
`paid-review` step, and a jobs `total_count` that differs from the list all refuse the run. Base and head SHA are both rechecked after
the diff fetch. The cost bound adds a 2,000-byte framing margin. Rates must have been re-verified within 14 days (`RATES_VERIFIED_ON`
in `review_pr.py`; bump it only in a reviewed PR after checking the provider's current rates and the project/key caps).

## Phase 1 one-shot (supersedes the per-PR+SHA claim)

The key's provider-side spend cannot be read, so the claim is a GLOBAL one-shot latch: any other run of `acc-review` whose
`paid-review` step started (any PR, any SHA, any outcome, or still running) blocks every later paid run, and also the free provider
preflight, until a reviewed PR raises `RECONCILED_THROUGH_RUN_ID` after reconciling the spend. `PRIOR_SPEND_CENTS` (1) + the 15c per-run
cap must stay <= `KEY_CAP_CENTS` (25), checked at run time. The latch covers retained run history only (same bound as above).

Post-call validation is strict: duplicate JSON keys refused; usage requires integer (not boolean) input/output tokens and
`0 <= cached_tokens <= input_tokens` (missing details fail, never default to zero); findings must be exactly `{file, line, issue}`
with `file` among the diff's files, `1 <= line <= 1,000,000`, bounded printable text, at most 10 each; rationale <= 600 chars.
