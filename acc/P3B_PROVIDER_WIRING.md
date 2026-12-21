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

## P3C (separate branch, revised): deadline-first bounded settle wait

- The settle deadline is persisted in the job checkpoint before the first read and never extended by a restart.
- Before EVERY read (first read after a restart, every read after a sleep) the runner checks: deadline (strictly past
  means stop), then `store.check` (lease, cancel, expiry, sticky halt). A session found idle after the deadline is not
  accepted.
- A session still running when the wait ends, is cancelled, or loses a halt is never abandoned: it is interrupted once
  through the effect gate (`user.interrupt` only) and reconciled once. If the cumulative cost is proven it is booked and
  the job pauses (`SESSION_SETTLE_TIMEOUT` / `SESSION_NOT_SETTLED`); otherwise the open `settle` reservation is marked
  ambiguous, a durable halt for every paid reservation (`NEEDS_HUMAN SPEND_UNRESOLVED`).
- Unreadable usage on an idle session is not waited on: reconcile once, else the same unresolved-spend halt.
- `requires_action` is guidance: the question is saved on the job and the job stops `NEEDS_HUMAN GUIDANCE_REQUIRED`;
  `budget_reached` stays `NEEDS_HUMAN BUDGET_PAUSED`. Neither waits.
- Design tradeoff (flagged): a crash mid-wait leaves an open `settle` attempt, which `store.acquire` converts to an
  ambiguous attempt plus the sticky halt. Restart therefore stops at `NEEDS_HUMAN AMBIGUOUS_ATTEMPT` rather than
  resuming: conservative, never a second paid turn.
- Not verified live: the real interrupt behaviour of a Managed Agents session and the usage field after an interrupt.

### Stop boundaries (review 6433851874)

The `settle` reservation is now made BEFORE the paid turn (develop and each revise), so a cancel, expiry or halt that lands
at any later point can never be refused a cleanup reservation. `_drive` runs `_stop_cleanup` on every non-lost stop: one
bounded `user.interrupt`, one reconcile, booking or a durable unresolved-spend halt; never a new paid turn. A reservation
for a turn that was never started is released at cost 0. Idle stops (budget-paused, guidance) book the real cost and close
the attempt. Consequence: a crash after the paid turn and before settle leaves the reservation open, so restart is the
ambiguous halt (already the flagged tradeoff).

## Runner environment check

`python -m acc.run_runner` (the only other file allowed to read the environment) verifies credential metadata only:
the two provider names present, well-formed and distinct, no other role's credential present. It prints fixed codes,
never a value, starts no job, makes no request and builds no runner.
