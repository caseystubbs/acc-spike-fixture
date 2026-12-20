# P3B: provider wiring (offline, fail-closed)

Base: accepted PR 29 head 87f9353b8076a485fdbc579ec414be7b6c8babef. Nothing here is deployed or called live.

* `acc/assembly.py` `build_runner` constructs the reviewed `Runner` with `ManagedAgentsDeveloper`, `ManagedAgentsHttp`
  (wrapped by `GuardedTransport` inside the runner) and `OpenAIReviewer`. No runner logic changed. No entrypoint calls it.
* `integration/snapshot.py`: the developer's source is the exact base commit read through the read-only GitHub transport;
  every blob is verified against its git object id; symlinks/submodules/truncation/paths outside a strict set fail;
  deterministic tar (same base, same digest); secret and binary files refuse the build; digest recorded per job.
* `integration/providers.py`: Files API upload (multipart, bounded), `usage_cents` (provider `usage.list_cost`, integer
  string, USD only, malformed = error never zero), `set_budget`, and the developer cost model: the session budget is clamped
  to the runner's develop reserve and raised per revision by the revise reserve (read first, fail before sending if the read
  fails). The runner is told the enforced cap, an upper bound. `reconcile(session)` returns the provider's actual cost.
  The actual figure is not fed back into the ledger: that needs a runner change, left for review.
* Credentials: names only, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` (as in the accepted spike workflow and issue 6).
  `keys_from(mapping)` refuses if any approval-role or GitHub credential is present or a key is missing or the two are equal.
* Fail-closed: the runner gate and each adapter gate deny in production; a test builds the production runner and shows a
  started job sends zero provider requests.
* Unverified against the live API (documented only): the `file` session resource shape and archive extraction at the mount
  path (the snapshot is a tar), budget update semantics, `usage.list_cost` on session retrieve.

## Revision (review 6431642223, checkpoint 7891633395)

1. **One exact source path.** The file resource mounts at `agent.SOURCE_ARCHIVE` (`/mnt/session/uploads/source.tar`); the task
   text tells the agent to run exactly `agent.EXTRACT_COMMAND` (tar into `/workspace/source`) and to check a probe file's
   sha256 before working. `tests/test_assembly.py::PathAndMount` takes the bytes actually uploaded and the actual session
   resource payload, runs the exact instructed command on them, and proves the probe file reads back at the instructed path.
   Unverified live: that the provider accepts a mount path under `/mnt/session/uploads`.
2. **Caps are admission controls only.** `start`/`revise` report the cap as the up-front reservation. After each paid turn the
   runner (`Runner._settle`, one `settle` attempt per turn) reads the provider's cumulative cost once the session is idle and
   durably books the excess over everything already counted for the job (`counted_before` is read from the ledger, so a repeat
   or a restart books nothing twice). Excess above the settle headroom (20 cents) stops the job with `COST_OVER_RESERVE`;
   a running or unreadable figure stops it before any artifact is collected or review bought. Counted cost never falls
   below the provider's figure; unused cap stays counted (conservative).
3. **Durable source provenance.** `prepare_source` uploads the snapshot, the runner checkpoints `{base_sha, archive_sha256,
   files, file_id, probe_path, probe_sha256}` before the paid attempt starts, repeats it in the develop attempt result, passes
   it to the reviewer, and folds its hash into the evidence digest (`source_sha256`), so the review, approval and
   authorization hashes all change with it. Restart reads it back from the store.

Known limit, not added here: the runner has no wait loop. Right after `start` the session is still running, so a live job
stops at `SESSION_NOT_SETTLED`; the wake/poll sequencing is a separate design question for the supervisor.

### Second revision (supervisor review of 67605aac)
* Mount: the API `mount_path` is `/source.tar` (`agent.SOURCE_MOUNT`); the provider resolves it under `/mnt/session/uploads`, so
  the real path the agent reads is `agent.SOURCE_ARCHIVE`. The fake provider models this: it refuses any mount_path starting
  with `/mnt/` and records the resolved path; a test shows the old full-path mount is refused.
* Budget: a budget update resumes budget-paused work. `ManagedAgentsDeveloper.revision_blocker` (called by the runner before
  reserving or sending) and `revise` itself require idle AND latest stop reason `end_turn`; `budget_reached`,
  `requires_action` or anything else is a fixed stop (`BUDGET_PAUSED`, `GUIDANCE_PENDING`, `NOT_FINISHED`) and no budget
  change or event is sent. The same check gates `cumulative_cents`, so a budget-paused turn is never collected.

## P3C (separate branch): bounded wait for SESSION_NOT_SETTLED

`Runner(..., waiter=fn, settle_wait_seconds=N, settle_poll_seconds=M)`. Inside the existing `_settle`, a `NOT_IDLE` read now
polls up to N seconds through the injected `waiter` (no sleep in the package; production passes none, which keeps the stop-at-once
behaviour). The deadline is checkpointed on first wait (a restart cannot extend it), each poll calls `store.check` (renews
the lease; cancel, job deadline and sticky halt still bind). Outcomes: settled -> books the delta and continues; deadline ->
terminal `PAUSED SESSION_SETTLE_TIMEOUT`; idle but usage missing or malformed -> `PAUSED USAGE_UNREADABLE` with no wait.
The develop attempt is already DONE before any wait, so a crash and restart resumes at the settle and never starts a second
paid turn. Tests: `tests/test_settle_wait.py`.
