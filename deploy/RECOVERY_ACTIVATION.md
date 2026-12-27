# Recovery witness: adoption and activation plan

Nothing here has been run against a live service. Each step needs the supervisor, and the credential steps need Casey's approval first.
The token rollover is independent of the recovery witness and comes first.

## Token rollover (`acc-test`, code already deployed)
Project `1348ccee-ff9d-4712-b696-f2660dcfb0c7`, environment `acc-test`. **Any check that does not match: stop, change nothing
more.** An expired token is not an emergency: gate and coordinator then deny everything.

Never use **Rollback** during or after this: Railway restores the old variables with it, including the old token. Do not merge to
`main`, edit other variables, or touch Postgres or the volume.

**0. Preconditions (read only)**
- Branch heads: `main` `1a61b81211d90c5af98402c6a8c97d82b110550f`; `claude/p3e-template-pr34` `095928de0fd4d004c316d2650ad2c94846ddae55`;
  `claude/p1i-witness-genesis` `b1e94fa84d63d645629467133b3af66c846944d9`.
- Newest deployments: gate `3230edbe9bdbe8c7e17f69464e1c1940cbe4ad53`, coordinator `1a61b812...`, both `SUCCESS`. No staged changes.

**1. Pin the gate source** (today a variable deploy could build `095928de`, three commits behind what runs). Fast-forward only:

    gh api -X PATCH repos/caseystubbs/acc-spike-fixture/git/refs/heads/claude/p3e-template-pr34 \
      -f sha=3230edbe9bdbe8c7e17f69464e1c1940cbe4ad53 -F force=false

This also adds those commits to open PR #35 and may deploy the same code. Pass: the branch head, the gate's configured
`source.commitSha` and its newest deployment are all `3230edbe...`, and its next run prints a result for each open PR. If the
configured commit does not move, use "Deploy Latest Commit" and read again. Still not: stop.

**2. Renew** (Casey): regenerate the existing fine-grained token, same repository and same read permissions, 7 days. The old value
stops at once; gate and coordinator deny until updated. Paste the value only into Railway's variable field.

**3. Update one service at a time.** Set `ACC_READONLY_TOKEN`, check the staged changes hold that one variable of that one
service, deploy, verify, then the next.

| Service | Pass | Otherwise |
|---|---|---|
| `acc-approval-gate` | deployment commit `3230edbe...`; next run lists per-PR codes such as `NO_TRUSTED_RECEIPT`, not `HALTED_OR_UNREADABLE` | remove its deployment: without the required check nothing merges |
| `acc-coordinator` | commit `1a61b812...`; logs `paused=True counted_cents=0` and `started halt=none effects=denied issues=44`; no `read failed` for 5 minutes | remove its deployment; leave database and volume |
| `acc-state-witness` | commit `b1e94fa8...`; identity `OK`, `token_scope` `OK`, membership `UNSET`, exit 1 (expected) | leave it stopped |

The unused `ACC_READONLY_TOKEN_1` on the gate keeps the dead value. These three services list no AI provider key, so this and the
unpaid smoke cannot cause a provider effect.

## Before merging
Merging to `main` rebuilds `acc-coordinator`, and the new code **refuses to start** (`RECOVERY_WITNESS_NOT_CONFIGURED`) until the
witness is configured. Turn off auto-deploy for that service first, so the working coordinator keeps running.

## Minimum change to approve
No new service, App, key pair, grant or ruleset.

| Where | Change |
|---|---|
| `acc-state-witness` variables | keep `ACC_APP_C_PRIVATE_KEY`; add `ACC_WITNESS_KEY` (a random value of 64 hex characters; the only new secret); `PORT=8080` |
| `acc-state-witness` `ACC_READONLY_TOKEN` | recorded as expiring 2026-12-26: renew it, same repository and read permissions |
| `acc-state-witness` settings | source `main`, `deploy/Dockerfile.witness`, remove the old start command, restart on failure, **no public domain** |
| `acc-coordinator` variables | add `ACC_WITNESS_URL=http://acc-state-witness.railway.internal:8080` and `ACC_WITNESS_KEY` (same value as above) |
| `acc-coordinator` settings | draining time 60 seconds, **required**: Railway's default is 0, which kills the process before it can seal, and an unsealed session is permanent. Read back `drainingSeconds` before adopting |

New authority created: the holder of `ACC_WITNESS_KEY` can ask for the next entry on `acc-state`, and nothing else. Anyone with a
shell in the witness service can place a hold (they already have the App C key there).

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
Use the first two now; they need nothing new. Neither lives in the coordinator's database or volumes, so a restore cannot undo it.

| Stop | How | What it covers |
|---|---|---|
| One job, not started | Owner closes its GitHub issue | A closed issue is never queued. It does **not** stop a running job; reopening undoes it |
| Everything, now | Owner removes the `acc-coordinator` deployment in Railway | Stops the process. Needs no GitHub. A later deploy or restart undoes it |
| **Hold** (only once the witness service is activated) | In a shell **inside the witness service**: `python -B -m witnesslink.service hold` | Every later claim, attempt and effect admission, and running work at its next step check. No restore removes it and nothing releases it |

`hold recorded` means it was read back. **Any other result is UNKNOWN**: the entry may or may not be on the chain. It is not
proof of no hold and not proof of a hold. Until a read shows it, use the other two stops and start nothing. Shell access to the
witness service has not been verified.

**Boundary that remains.** While GitHub or the witness service is unreachable, nothing independent can record a stop. New
admissions are denied meanwhile, but if the owner then forgets to repeat the stop, a later clean start can run that work.
**So effects stay denied** (the effect gate is unconditional).

## After a crash, or any doubt
**There are no recovery grants.** The service is wired without a recovery key and refuses every `recover`; no setting turns it
on. `serve` answering `UNSEALED_SESSION`, a latched halt or an unsettled entry therefore stops the witnessed ledger for good.
Reopening it needs a new reviewed change.

**After any database or volume restore, paired or not: do not start the coordinator.** Remove its deployment first. Today's
coordinator (before this change) has no independent history at all, so a paired restore of its database and anchor is not
detectable.

## What has no recovery (by design, not solved here)
- A latched halt (`whalt`), including one caused by a single timed-out append, and any unsettled outcome, stay denied for good.
  Clearing them would mean declaring an unknown effect settled. That needs its own reviewed design.
- The chain read is bounded to 10 pages: about 998 entries, after which everything is refused. Checkpointing is needed before then.
- The repository's owner can change the rulesets. The witness is independent of the database, not of the owner.
- The replay memory is per process: a request captured on the private network and never delivered could be sent within 60 seconds
  of a restart. It can only add the entry it already names.
