# acc-review: read-only OpenAI reviewer activation (no runner)

`review_pr.py` + `.github/workflows/acc-review.yml` review ONE exact PR head SHA with `gpt-6.2-sol` and report the decision in
the run log, step summary and artifact `result-review`. Advisory evidence only: the workflow holds `contents/pull-requests/actions: read`
and the single `OPENAI_API_KEY`; it writes nothing to GitHub and cannot merge or publish `acc/gate`.

Dispatch (owner or the supervisor's connector, Actions > acc-review > Run workflow on `main`): `pr`, `sha` (40 hex), optional `cap_cents` (1-15, default 10).

Fail-closed order before the one paid call: inputs valid, run is on `main`, no other role's credential in the environment, key valid
and model permitted (free `GET /v1/models/gpt-6.2-sol`; a revoked or expired key stops here with HTTP status only), PR open and
same-repo, head SHA equals the requested SHA, diff <= 80 KB and the head unchanged after fetching it, no secret-shaped text, no earlier
successful or running review of the same PR+SHA, worst-case cost (bytes/3 input tokens at $2/M plus 3000 output tokens at $10/M)
<= cap. One call, no retry; reported SHA echo verified; cost computed from usage. Offline tests: `cd spike && python -B -m unittest discover -s . -p "test_review_pr.py"`.

Prerequisites that code cannot establish (owner/supervisor evidence): key not expired (pilot key: 7-day expiry from creation, created about
2026-12-18, so expires about 2026-12-25 at the latest), key cap $0.25 not exhausted (measured spend so far $0.0028), project allows only
`gpt-6.2-sol`, environment `acc-trusted` still `main`-only with `OPENAI_API_KEY`. The workflow must reach `main` through the protected process (required check `acc/gate`).
