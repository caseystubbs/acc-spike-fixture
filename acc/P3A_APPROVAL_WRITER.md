# P3A: live approval writer (needs independent review before any deploy)

`deploy/approval_writer.py` is a one-shot cron job (every 5 minutes, about zero idle cost) that holds only App B's key (checks:write).
For each open PR it runs the accepted gate verifier (current PR, base, raw diff, attested OpenAI-connector receipt). Only on an exact allowed
decision, with no trusted or halt-looking HALT comment, no existing `acc/gate` run on that head and a token with exactly App B's
permissions on exactly this repository, it creates one completed successful `acc/gate` check run and reads it back (name, head, App id).
The only write is `POST /repos/{REPO}/check-runs` with a fixed body. It never merges, comments or touches rulesets.

## Not satisfied here (external)
- A RECEIPT-V1 comment for PR #12 from the OpenAI connector app does not exist: every receipt-looking comment on issue #6 is from the
  worker app and is correctly rejected (`NO_TRUSTED_RECEIPT`). Only the independent reviewer can post it. Without it the writer
  correctly writes nothing, and PR #12 stays blocked.
- Railway: `acc-approval-gate` is crashed by design (identity verifier). Deploying the writer means replacing its start command and
  adding the cron schedule, after review of this PR. App B's key and read-only token are already set there (names verified, values never read).
- Independent recovery authority: nothing readable from GitHub can attest a database restore. The first job uses no database, so
  it does not need one; Phase 2 (persistent coordinator) does.

## Revision: exact-candidate binding (supervisor review of PR #29)

The race: `shadow_decide` authorized one candidate, then the writer re-fetched the PR and posted `success` to whatever head
it saw. Now the writer reads the PR *before* the decision and carries that exact `(head, base)` through. Immediately before
the token is minted, and again immediately before the single POST, `_still_exact` re-reads current evidence and denies if
any of these differ: halt state, PR still open/non-draft/unmerged against `main`, head, base, `main` tip, the same RECEIPT-V1
comment id, the receipt's head/base, the receipt's `diff_sha256` against the live raw diff, and that no `acc/gate` check
exists. The check body always uses the verified head, never a re-fetched one. `tests/test_approval_writer.py::Race` changes
the world at the first token request (between decision and effect) for ten different mutations and asserts no check is
posted and the denial code is exact. A residual window of one HTTP round trip between the last re-read and the POST remains
(GitHub offers no compare-and-set on check creation); it cannot post to a different head, only to the verified one.

## Provider transports (offline, `integration/providers.py`, `tests/test_providers.py`)

* `OpenAIReviewer(api_key)` is the runner's `reviewer(req)`: `POST /v1/responses`, model `gpt-6.2-sol`, `store=false`,
  `max_output_tokens=3000`, strict `json_schema` from `acc.review.REVIEW_SCHEMA`, cost from the response `usage` rounded up
  to cents; missing usage is an error (cost unknown, runner pauses).
* `ManagedAgentsHttp(api_key)` is the read/send transport `acc.agent.GuardedTransport` wraps (sessions, events with bounded
  pagination, files, bounded download, event send) plus a closed `create` for environment/agent/session.
  `ManagedAgentsDeveloper` is `dev.start/revise` using `acc.agent.build_specs` (read-only mount, no network, web tools off,
  session budget cap). Revise reports unknown cost until a verified usage read exists.
* Production: each class takes its gate from `activation.new_gate()` (always denies); the key is a constructor argument,
  nothing reads the environment, no SDK. Not wired into any entrypoint; no request has ever been sent.
* Beta header `managed-agents-2026-04-01` and `anthropic-version 2026-10-21` are from Anthropic's published reference; the
  session `resources` entry for the source file and the usage field for real cost are unverified against the live API.

Credentials (names only, no values read): per issue #6 the provider keys live in GitHub environment `acc-trusted`
(main-only); the Railway `acc-approval-gate` service holds only `ACC_APP_B_PRIVATE_KEY` and `ACC_READONLY_TOKEN`. The
environment secret names could not be enumerated from this container (the proxy returns 403 for that API).
