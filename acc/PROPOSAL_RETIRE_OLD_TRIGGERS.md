# Proposal (NOT applied): retire the old unsafe spike triggers

Status: proposal only. This file changes nothing. No workflow, ruleset or setting is touched by P1E, and nothing here is
active until a human applies it through the protected bootstrap process and an independent review accepts it.

## Problem
`.github/workflows/spike.yml` (the feasibility-spike workflow) still runs paid test jobs from:
- an `issue_comment` trigger that decides by a substring test (`contains(...)`) on the comment body, so any text that holds
  the phrase, quoted or pasted, can start a paid job; and
- a `workflow_dispatch` input that starts the same jobs by hand.
It also has an `acc-trusted` environment with the app credentials, so a trigger that is easy to hit is a spend and credential risk.

## Proposed change (one narrow bootstrap PR, reviewed before it is merged, applied by the owner)
1. Delete `.github/workflows/spike.yml` entirely. The feasibility spike is finished and accepted; `spike/` keeps its record.
   If deleting is not wanted, the minimum is: remove the `issue_comment` trigger and every `contains(github.event.comment.body, ...)`
   condition, and remove `workflow_dispatch`, leaving no way to start a paid job from a comment or a manual input.
2. Keep `.github/workflows/acc-intake.yml` as it is. It is the only reviewed entry, it runs from protected `main`, reads no
   untrusted text in a command, and holds no secrets.
3. Leave the `acc/gate` ruleset and all branch protections unchanged.
4. Verify afterwards: no workflow file has an `issue_comment` trigger that can reach a secret or an environment, and a test
   comment containing the old phrase starts nothing.

## Why it is separate
The `acc/` and `.github/` paths are protected, and a workflow change must pass the real protected bootstrap gate that does
not exist yet. P1F may not run live until this is applied and independently verified.
