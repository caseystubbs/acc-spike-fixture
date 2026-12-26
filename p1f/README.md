# P1F: one real development job

Runs entirely in GitHub Actions on what already exists: environment `acc-trusted` (developer key, reviewer key, App), and the
deployed independent gate. No new service, credential, permission or cap. Nothing here is used by the Railway coordinator.

## The job
`format_cents(cents)` with unit tests in `fixture/`. The developer must ask how to format negative amounts, is told to leave
them out of its first submission (the intentional rejection), is rejected by the harness and reviewer, fixes it in the same
session, and the approved bytes become one pull request.

## Run it (after this is on `main`)
1. Actions > `acc-p1f-preflight` > Run workflow on `main`. Free. It must pass; repeat as needed.
Any dispatch of `acc-p1f` uses up the one run, even a mistyped one. Dispatch it once, on `main`.
2. Open an issue for the report. Actions > `acc-p1f` > Run workflow on `main`: that issue number, `yes` for the caps.
3. An independent reviewer checks the resulting pull request and posts the gate receipt (class `STACK`).

Stop: cancel the run, or close the report issue.

## Spend
| Part | Bound |
|---|---|
| Developer session | provider-side budget of 100 cents |
| Reviewer | at most 5 calls, each at most 8 cents, checked before sending |
| Planned total | 140 cents of the 400 allowed |

The session budget stops new model requests only; the one in flight completes. The workspace limit and the reviewer key's hard
limit cannot be read by the job: typing `yes` attests them.

## Recovery and stop: what holds and what does not
- **One shot.** Keyed jobs refuse unless the run is number 1, attempt 1, of `acc-p1f.yml`. GitHub assigns both. No database,
  volume, image or re-run can bring the number back, so there is nothing to restore into a second spend. A further job needs a
  reviewed change of `PINNED_RUN`. A failed run uses the shot up.
- **Not** a general durable ledger: it covers one job per reviewed pin. An owner who deletes the workflow through a reviewed
  change and adds it again gets a new counter.
- **Stop** is GitHub's run cancellation plus the control issue, read before each billable request. The `report` job runs even
  after a cancel, finds the session (by title if the id was lost) and interrupts it. If GitHub cannot run it, only the session budget bounds the developer.

## Candidate isolation
The candidate runs only in `test1`/`test2`: jobs with no secret and no environment, inside a container with no network, a
read-only root, no capabilities and an unprivileged user. The harness keeps the expected answers and compares the outputs, so
neither the model's claim nor the candidate's own tests decide.

## Not proven until the first real run
Response shapes of custom tool calls on the live service; that `ACC_APP` is still installed (preflight checks); that the
secrets are still present and unexpired (preflight checks).
