# acc-review: read-only OpenAI reviewer activation (no runner)

`review_pr.py` + `.github/workflows/acc-review.yml` review ONE exact PR head SHA with `gpt-6.2-sol` and report the decision in
the run log, step summary and artifact `result-review`. Advisory evidence only: the workflow holds `contents/pull-requests/actions: read`
and the single `OPENAI_API_KEY`; it writes nothing to GitHub and cannot merge or publish `acc/gate`.

Dispatch (owner or the supervisor's connector, Actions > acc-review > Run workflow on `main`): `pr`, `sha` (40 hex), optional `cap_cents` (1-15, default 15).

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

Prerequisites that code cannot establish (owner/supervisor evidence): key not expired (pilot key: 7-day expiry from creation, created about
2026-12-18, so expires about 2026-12-25 at the latest), key cap $0.25 not exhausted (measured spend so far $0.0028), project allows only
`gpt-6.2-sol`, environment `acc-trusted` still `main`-only with `OPENAI_API_KEY`. The workflow must reach `main` through the protected process (required check `acc/gate`).
