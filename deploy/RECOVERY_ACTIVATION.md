# Recovery witness: adoption and activation plan

Nothing here has been run against a live service. Each step needs the supervisor, and the credential steps need Casey's approval first.

## Before merging
Merging to `main` rebuilds `acc-coordinator`, and the new code **refuses to start** (`RECOVERY_WITNESS_NOT_CONFIGURED`) until the
witness is configured. Turn off auto-deploy for that service first, so the working coordinator keeps running.

## Minimum change to approve
No new service, App, key pair, grant or ruleset.

| Where | Change |
|---|---|
| `acc-state-witness` variables | keep `ACC_APP_C_PRIVATE_KEY`; add `ACC_WITNESS_KEY`, `ACC_RECOVERY_KEY` (two different random values of 64 hex characters); `PORT=8080` |
| `acc-state-witness` `ACC_READONLY_TOKEN` | recorded as expiring 2026-12-26: renew it, same repository and read permissions |
| `acc-state-witness` settings | source `main`, `deploy/Dockerfile.witness`, remove the old start command, restart on failure, **no public domain** |
| `acc-coordinator` variables | add `ACC_WITNESS_URL=http://acc-state-witness.railway.internal:8080` and `ACC_WITNESS_KEY` (same value as above) |
| `acc-coordinator` settings | draining time 60 seconds, so that a stop can seal the session |
| Recovery authority | Casey keeps a copy of `ACC_RECOVERY_KEY`. The coordinator never gets it, or the App C key; it refuses to start if it sees either |

New authority created: the holder of `ACC_WITNESS_KEY` can ask for the next entry on `acc-state`, and nothing else. The holder of
`ACC_RECOVERY_KEY` can unseal one exact, fully resolved head. Anyone with a shell in the witness service can place a hold
(they already have the App C key there).

## Adoption of the deployed database
1. Stop the coordinator. Back up the database and the anchor file.
2. Check outside the ledger that the database is current: the job records on GitHub (issue #44) match it, and `acc-state` is still
   at genesis `0c943003ed8711a9c5f53a0b1af365a21743722a`. Adoption trusts the database as it is at that moment.
3. Start the witness service. It must answer `attest` to the coordinator. If it cannot see the rulesets' bypass list, it answers
   nothing: stop here.
4. Run `python -B -m deploy.coordinator adopt`. It refuses a halted or unfinished ledger, a cancellation missing from the
   ledger, an anchor that disagrees, or a chain that is not a prefix of this ledger. After an interruption, or
   `ADOPTION_UNFINISHED`, run it again: it reads `acc-state` first and sends the final entry only if it is not there, at most
   once per run, on its own generation. Until it finishes, `serve` answers `ADOPTION_UNFINISHED` and writes nothing.
   `ADOPTION_CONFLICT` means the chain is not this ledger's: stop, there is no automatic resolution.
5. Run `serve`. Expect no halt and no repeated job. Stop it and check that it prints `sealed`.
6. Rollback: before step 4, redeploy the old image; nothing has changed. After step 4 the old code must not run again, because it
   would append rows the chain does not have, and the new code would then refuse the database.

## Stops
| Stop | How | What it covers |
|---|---|---|
| **Hold** (everything, for good) | In a shell **inside the witness service**: `python -B -m witnesslink.service hold` | Every later claim, attempt and effect admission, and running work at its next step check. No database or anchor restore removes it, and no grant passes it |
| One job, before it starts | Close its GitHub issue | The dispatcher never starts a closed job. It does **not** stop a running one, and reopening undoes it |
| `cancel` / `halt` inside the coordinator | code only; there is no command | Durable only if the witness recorded it, otherwise `STOP_NOT_DURABLE` |

The hold is authenticated by access to the witness service's own environment (the App C identity is checked live). It needs no
coordinator, database or new key. It prints `hold recorded` only after reading the entry back; **`hold NOT recorded` means there
is no hold.** There is no release: lifting one would need its own reviewed design.

**Boundary that remains.** While GitHub or the witness service is unreachable, no stop can be recorded anywhere independent. New
admissions are then denied, because each needs a witness write and a running job's step check fails closed. But a stop asked for
then exists, at most, in the coordinator's database, and a restore of its volumes can lose it. Software cannot detect that
afterwards. **So effects stay denied** (the effect gate is unconditional), and this must be settled before any live operation.

## Recovery after a crash
`serve` prints `UNSEALED_SESSION` and `recovery head GEN HASH`. A grant is refused when the chain cannot be read, holds a hold,
or has moved. **Sign nothing if any stop may have been asked for and not recorded** (an outage, a refused cancel, a failed hold,
or not knowing): record a hold instead. Otherwise, with the old process confirmed gone, the authority signs on their own machine,
with `ACC_RECOVERY_KEY` in the environment:

    python -B -m witnesslink.service grant GEN HASH 15

Set the output as `ACC_RECOVERY_GRANT` on the coordinator and restart. The grant works for that head only, once, for at most an
hour. Ledger rows, reservations and cancellations are kept.

## What has no recovery (by design, not solved here)
- A latched halt (`whalt`), including one caused by a single timed-out append, and any unsettled outcome, stay denied for good.
  Clearing them would mean declaring an unknown effect settled. That needs its own reviewed design.
- The chain read is bounded to 10 pages: about 998 entries, after which everything is refused. Checkpointing is needed before then.
- The repository's owner can change the rulesets. The witness is independent of the database, not of the owner.
- The replay memory is per process: a request captured on the private network and never delivered could be sent within 60 seconds
  of a restart. It can only add the entry it already names.
