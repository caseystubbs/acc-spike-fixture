# Developer connection (`devtransport.py`): offline, not wired

Nothing imports it. No key exists for it here, no provider or GitHub call has been made with it, and the runner's developer
effects stay denied. Endpoint shapes come from the provider's public documentation and a fake server, **not from a real call**.

## What one job does
1. Takes an **approved manifest** (contract hash, base commit, exact path to git blob) from its caller. It never builds or
   widens one. Re-hashes the whole tree of `main`, fetches only the approved blobs, measures their real size, and refuses
   sensitive paths, binary or very long-lined content and secret-shaped text before anything is sent.
2. Read-only preflight in the named workspace, then one upload (removed by the provider after the job timeout plus an hour).
   The receipt (file, archive and probe hashes) and the archive's byte count are written to the journal; `start`
   requires that exact id and size back. That is metadata only and does not prove the stored content.
3. `start` accepts only that exact receipt. It creates an environment, an agent and a budgeted session **with no message**,
   reads all three back and compares network rules, agent version, tools, mount, metadata, budget and zero cost. A repeated,
   unknown or contradictory tool setting is refused. Only then
   is the one message sent. Nothing unverified is ever interrupted.
4. Every read, download and interrupt requires the session the journal recorded as verified, checked before any request
   names it, and the provider's metadata must still be this job's. The only event that can be sent later is one interrupt.

| Rule | Behaviour |
|---|---|
| Destination | `api.anthropic.com` over verified TLS. Every request names the workspace; the echo must match. No redirect or proxy setting |
| Bounds | 60 s per call, 20 s per socket operation (name lookup not covered), 2 MB per response; 100 files, 200 kB each, 1 MB together |
| Journal | One create-only SQLite file, flushed before each change at the provider. An intent without a result is never sent again. A missing or damaged file stops everything |
| Credential | Handed in, never read from anywhere. Needs an expiry beyond the job timeout, a limit at least the session cap, and a workspace. Expiry, limit and scope are attestations |
| Cost | A start counts the whole session cap (at most the runner's 60-cent develop reservation), never less. Unreadable cost is unknown, not zero |
| Revision | Not supported: a requested revision ends for a person |

## Must be closed before wiring
- **The upload is now gated in `runner.py`.** It is reserved, recorded once and never retried. Before the upload and the
  paid start, and again inside the transport after connecting and immediately before each write, `Store.admit` reads in one
  transaction, with the clock read after the lock (and witness): lease, fence, cancel, halt, deadline, the open reservations,
  the open upload record or the exact recorded receipt and, on the witnessed store, the witnessed rows. Records that
  disagree end unresolved and free nothing. Still open: a run permit is single use and is not read again between the changes
  inside one start; `revise` keeps only its reservation check; a stop that lands after that last read, or while bytes are
  being written, is not seen. A crash after the reservation leaves it counted and halts further paid work until a person
  resolves it.
- **No approver exists yet.** Who produces and authenticates the manifest has to be decided. The secret and path checks are
  patterns: they can miss a secret and can refuse harmless code. They do not prove the files are safe to disclose.
- **The journal is a local file.** Restoring it to an earlier moment forgets a send. It needs durable storage, or must move
  into the coordinator's database. The environment and agent ids are kept there but nothing deletes them yet.
- Unproven without a real call: response shapes, the workspace header on these endpoints, a zero list cost on a new
  session, and whether file download redirects. Each fails closed. The adapter refuses anything it did not expect.
- A provider session budget stops new model requests only; the one in flight completes and can pass the cap. Sessions are
  not eligible for zero data retention.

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
