# Developer connection (`devtransport.py`): offline, not wired

Nothing imports it. No key exists for it here, no provider or GitHub call has been made with it, and the runner's developer
effects stay denied. Endpoint shapes come from the provider's public documentation and a fake server, **not from a real call**.

## What one job does
1. Takes only an **admission** that `authenticate` established (below), and establishes it again before reading source and
   before the first resource. Re-hashes the whole tree of `main`, fetches only the approved blobs, measures their real size, and refuses
   sensitive paths, binary or very long-lined content and secret-shaped text before anything is sent.
2. Read-only preflight in the named workspace, then one upload (removed by the provider after the job timeout plus an hour).
   The receipt (file, archive and probe hashes) and the archive's byte count are written to the journal; `start`
   requires that exact id and size back. That is metadata only and does not prove the stored content.
3. `start` accepts only that exact receipt. It creates an environment, an agent and a budgeted session **with no message**,
   reads all three back and compares network rules, agent version, tools, mount, metadata, budget and zero cost. A repeated,
   unknown or contradictory tool setting is refused. Only then
   is the one message sent. The only thing an unverified session can be sent is a stop (below).
4. Every read and download requires the session the journal recorded as verified, checked before any request names it,
   and the provider's metadata must still be this job's. The only event that can be sent later is one interrupt (below).

| Rule | Behaviour |
|---|---|
| Destination | `api.anthropic.com` over verified TLS. Every request names the workspace; the echo must match. No redirect or proxy setting |
| Bounds | 60 s per call, 20 s per socket operation (name lookup not covered), 2 MB per response; 100 files, 200 kB each, 1 MB together |
| Journal | `StoreJournal` over the job store, or a create-only SQLite file (tests). An intent is durable before each change at the provider; one without a receipt is never sent again |
| Credential | Handed in, never read from anywhere. Needs an expiry beyond the job timeout, a limit at least the session cap, and a workspace. Expiry, limit and scope are attestations |
| Cost | A start counts the whole session cap (at most the runner's 60-cent develop reservation), never less. Unreadable cost is unknown, not zero |
| Revision | Not supported: a requested revision ends for a person |

## Which files may leave: `authenticate`
The approval is `acc/manifests/<job>.json`, added to `main` by a pull request that adds only that file:

    {"schema": "acc.source.v1", "job": "job-<n>", "repository": "<owner/name>", "workspace": "<workspace id>",
     "epoch": 1, "contract": "<contract_digest>", "files": {"<path>": {"blob": "<git blob sha>", "size": <bytes>}}}

It is accepted only if the job's base is the tip of `main` and a two-parent merge whose tree is the merged head's, the only
change from the first parent is that added file, and every `acc/gate` check of the pinned gate app on the head succeeded. A
caller's value, a comment or another app's check approves nothing. `contract` covers the contract **except `base_sha`**,
which a file inside the base cannot name; base and tree come from containment. `epoch` is the one lease epoch it serves, so
a takeover needs a new approval. Limits: a success check cannot be withdrawn (only a later commit on `main` voids it);
squash and rebase merges are refused; the gate approves a diff, so whoever issues its receipt must read the file list.

## The last check before each write
For each of the five changes the transport connects, then `authenticate` reads the approval from GitHub again (stale,
changed, malformed or unreadable refuses), then `Store.admit` checks in one transaction, after the lock (and witness):
lease, fence, stop, cancel, deadline, reservations, source receipt, and **this request's intent**: open, in this epoch,
by this holder, with the same method, path, byte count, body digest and scope (which carries the approval digest), and on
the witnessed store recorded `DONE` in the chain by this holder. A runner whose adapter has a journal admits no write
that names no intent. Then the bytes are written. **This is not atomic across GitHub, the database and the provider:** a
change after its own read is not seen, and bytes already written cannot be recalled. The reads run inside the request's
60-second deadline. An adapter run under the runner must use `StoreJournal` on the runner's store.

## Write intents and receipts: `StoreJournal`
One row per job and step in the existing `attempts` table (no schema change, so the database's pinned provenance digest is
unchanged), free of cost. The intent is written under the lease, epoch and stop checks before the request. The receipt is
added once, by the same holder and epoch, onto the intent that was sent; **it never creates one**. The single local fact
(`verified`, no request behind it) has its own record shape. A missing, altered or malformed record that is read is a sticky
`JOURNAL_MISMATCH`: the job's halt, and on the witnessed store, which also binds rows into its chain both ways, the
store-wide halt. A plain SQLite or PostgreSQL store has nothing to compare with: it sees the loss of the intent being
admitted or answered, not of an older one.

## The stop (interrupt): best effort, not exactly once
Each call sends at most one `user.interrupt`; **calls are not deduplicated**, so two calls send two. The provider is not
proven to treat a repeat as harmless. Its intent is recorded when it can be (once per job, never a receipt) and it is sent
even when it cannot. The provider must first describe the session as this job's. A session the journal records as another
is never named. If the journal cannot be read, or has no verified record while the provider says the session is running,
the provider's description alone suffices. It starts nothing and spends nothing. It cannot help when the answer to the paid
message was lost: the runner then has no session id to stop, and only the session budget bounds it.

## BLOCKER: no independent non-rollback record or stop
The anchor is a file on the coordinator's volume. A database restored alone is detected. **Database and anchor restored to
the same earlier moment are not**, and the same request can then be sent again (`test_send_journal.py` pins this). The
existing witness branch (#45, held) is written only by the witness identity and is not available to this path. Closing it
needs a record the coordinator cannot rewind, which means access or infrastructure that is not authorized. Nothing here may
be activated on the strength of this journal.

## Cleanup (design only, nothing deletes anything)
Delete only what a receipt names, in the order session, agent, environment, file, each delete with its own intent and
receipt (`delete.<step>`). A delete whose answer is unknown is read back, never assumed. A create with an intent and no
receipt has no id: a person lists the workspace by the job's name and metadata; nothing is matched or deleted
automatically. The upload also expires by itself. Cleanup must run after a stop, so it needs its own admission that only
ever removes; that does not exist.

## Must be closed before wiring
- **The upload is now gated in `runner.py`.** It is reserved, recorded once and never retried. Before the upload and the
  paid start, and again inside the transport after connecting and immediately before each write, `Store.admit` reads in one
  transaction, with the clock read after the lock (and witness): lease, fence, cancel, halt, deadline, the open reservations,
  the open upload record or the exact recorded receipt and, on the witnessed store, the witnessed rows. Records that
  disagree end unresolved and free nothing. Still open: a run permit is single use and is not read again between the changes
  inside one start; `revise` keeps only its reservation check; a stop that lands after that last read, or while bytes are
  being written, is not seen. A crash after the reservation leaves it counted and halts further paid work until a person
  resolves it.
- **No manifest has been approved, and the coordinator cannot check one yet.** The read token's permission to list check
  runs is unverified. The secret and path checks are patterns: they do not prove the files are safe to disclose.
- **Nothing deletes what is created** (design below).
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
