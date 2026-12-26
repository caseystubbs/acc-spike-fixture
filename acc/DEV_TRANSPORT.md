# Developer connection (`devtransport.py`): offline, not wired

Nothing imports it. No key exists for it here, no provider or GitHub call has been made with it, and the runner's developer
effects stay denied. Endpoint shapes come from the provider's public documentation and a fake server, **not from a real call**.

## What one job does
1. Reads the exact tree of `main` through the existing read-only GitHub reader, re-hashes every file and the tree, builds a
   deterministic tar and uploads it (`POST /v1/files`, removed by the provider after the job timeout plus an hour).
2. Creates an environment (no network), an agent (no web tools, the one guidance tool) and a budgeted session bound to the
   job by metadata. The echoes must match or nothing further is created; a mismatched session gets one interrupt.
3. Reads status, events, list cost and the output files scoped to that session. `acc.agent` then checks the patch.

| Rule | Behaviour |
|---|---|
| Destination | `api.anthropic.com` over verified TLS. No redirect is followed, no proxy setting is read |
| Bounds | 20 s per socket operation, 60 s per call, 2 MB per response, 400 files and 3 MB of source. Name lookup is not covered by the 60 s |
| Retries | None. No idempotency key exists, so an unclear create is left counted and the runner halts it |
| Credential | Handed in, never read from anywhere. Needs an expiry beyond the job timeout, a limit at least the session cap, and a workspace that every response must name. Expiry and limit are attestations |
| Cost | A start counts the whole session cap (at most the runner's 60-cent develop reservation), never less. Later, only any excess of the reported list cost plus one cent is added. Unreadable cost is unknown, not zero |
| Revision | Not supported: a requested revision ends for a person |

## Must be closed before wiring
- **`prepare_source` is outside the runner's effect gate.** With the production gate this adapter would still upload the
  source (and only that: the start is denied). `runner.py` must gate it; `tests/test_devtransport.py` records today's behaviour.
- The environment and agent created per job are never deleted. A failure between them leaves them behind.
- The whole tree goes to the provider and is not scanned for secrets. Sessions are not eligible for zero data retention.
- Response shapes, the workspace header on these endpoints and whether file download redirects are unproven. Each fails closed.
- A provider session budget stops new model requests only; the one in flight completes and can pass the cap.

## Next
**Trusted test execution (design first).** The candidate is untrusted code: it must run where there is no credential, no
variable and no network, from the same verified source plus the checked patch, with the result produced by the harness and
not by a model or by the candidate's own output. It must not run in the coordinator or the gate. A second agent session is not
enough, since a model would report the result. A separate runner or service needs Casey's authorization; a GitHub Actions
job also needs a protected workflow change and a dispatch permission that does not exist.

**Stop and restore.** The run permit (`STOP_AUTHORITY.md`) is not the independent durable stop the specification requires,
and nothing here changes that. Next offline step: on disposable PostgreSQL show that restart, database-only restore, paired
database and anchor restore and an older image give no effect. A paired restore is expected to defeat the anchor.

**Facts needed before any real call, by name and metadata only.** A developer API key (a claude.ai or Claude Code
subscription is not one): its workspace ID, expiry and enforced spend limit, none of which is recorded. Which process may
hold it: it must not be the one that runs candidate code or holds the gate key. Current prices for the chosen model.
