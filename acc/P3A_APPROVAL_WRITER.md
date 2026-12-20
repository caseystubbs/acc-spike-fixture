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
