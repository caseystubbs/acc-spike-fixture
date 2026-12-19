# ACC trusted intake (P1A)

Stdlib-only controller. Runs from protected `main` via `.github/workflows/acc-intake.yml`. No secrets, no environment,
no model calls. It decides what one `issue_comment` may do and writes one bot record.

**Job issue:** exactly one fenced block starting with ```` ```acc-job ```` holding the strict `acc.job.v1` JSON
(see `contract.py`; unknown, missing, mistyped, out-of-policy or duplicate fields are all denied).

**Commands** (the whole comment, case-sensitive; anything else is ignored):

| Comment | Effect |
|---|---|
| `ACC CHECK job-<n>` | Validates the brief. Reply carries the brief's SHA-256 and the exact START command. Claims nothing. |
| `ACC START job-<n> <sha256>` | Starts exactly that brief, once. `<n>` must be this issue's number. |

**Who may start:** `caseystubbs` (a User, not a bot), on an open issue they authored, in an allowlisted repository, posting
from GitHub itself or the `chatgpt-codex-connector` app (`policy.json`). Other apps, including `claude`, are denied.

**Outcomes:** silent (nothing posted): `BOT_ACTOR NOT_OWNER NOT_A_COMMAND PULL_REQUEST ALREADY_HANDLED IGNORED_EVENT
MALFORMED_EVENT CONTROL_REPO_NOT_ALLOWED`. Recorded as `INTAKE_DENIED`: `MALFORMED_COMMAND JOB_ID_MISMATCH
BRIEF_HASH_MISMATCH UNAUTHORIZED_ORIGIN ORIGIN_UNVERIFIABLE COMMAND_CHANGED ISSUE_NOT_OPEN ISSUE_NOT_OWNER_AUTHORED INVALID_BRIEF OUT_OF_SCOPE
DUPLICATE_START ISSUE_ALREADY_BOUND`. Accepted: `BRIEF_VALIDATED`, `ASSIGNED` (state `QUEUED`, with `idem_key`).

**Authoritative re-read:** the event payload is only a trigger. Before any CHECK/START the controller re-reads the issue
and the original comment by id and requires: issue open and owner-authored, comment body/author/issue unchanged, an
explicit origin (`performed_via_github_app` present; null = person, else a slug on the allowlist), and the brief and
hash taken from the re-read issue body. A deleted comment is a recorded `COMMAND_CHANGED`; a failed or malformed read
raises and writes nothing (run fails closed). A different brief is never substituted.

**Idempotency:** one issue is one job (`job-<n>`) bound to one brief hash. The claim is the bot's `ASSIGNED` record.
Runs are serialized per issue (`concurrency`); a rerun of the same comment id writes nothing.

**Tests:** `python -m unittest discover -s tests -t .` (offline; the HTTP client is tested against a loopback stub).

## Known limits (not hidden)

- A short window remains between the re-read and the claim write; the per-issue concurrency group and the
  duplicate guard bound it, but it is not a transaction.
- A null `performed_via_github_app` on a human comment is assumed from the API contract, not sampled live.

- The workflow cannot run until it is on `main`; until then it is covered by a static lint test, not a live run.
- The owner, the ChatGPT connector and a Claude Code session all post as `caseystubbs`; the origin allowlist is the only
  separation, and the connector slug on *comments* is assumed from what was observed on issue creation.
- The `ASSIGNED` record is an issue comment; the owner identity can edit or delete it. Anchor it somewhere the owner
  identity cannot write (git ref or database) before concurrent jobs (P2A).
- `allowed_paths` is declared scope. Enforcement on the real diff belongs to the broker (P1D).

## P1B (offline): managed-agent guidance/resume and read-only artifact transfer (`acc/agent.py`)

Pure logic over an injected transport (read methods plus one guarded `send_events`); no network, keys or SDK.
- **Read-only scope:** `build_specs` / `assert_read_only`: source is a mounted file (never a repository mount or token),
  closed network, web tools off, the only custom tool is `request_guidance`.
- **Guidance:** `poll` reads an idle `requires_action` stop, strictly validates the `request_guidance` call (2-4 options,
  bounded text, max 3 rounds, no secrets). `resume_with_answer` checks the supervisor answer (an option id, paths inside the
  job scope, no secrets) and delivers it as `user.custom_tool_result` to the same session, once. Unknown tool calls are
  violations; the adapter only ever sends `deny` for approvals.
- **Artifacts:** `collect_artifacts` accepts exactly `candidate.patch`, `manifest.json`, `test-result.json`, with size
  caps from the declared size before download, a base SHA and patch hash binding, a strict diff parser (plain adds/edits in
  allowed unprotected paths only; no renames, modes, symlinks or binary), an allowlisted test command and a secret scan.
  The result is marked `UNTRUSTED_AGENT_CLAIM`: the coordinator must still verify the patch and tests independently.

Unproven live assumptions: exact JSON of `agent.custom_tool_use` and `session.status_idle` (docs name the fields, no full
sample), event-list order and pagination (the adapter orders by `processed_at`), that session outputs are downloadable
through the Files API with `scope_id`, `size_bytes` and `filename` present, outputs appearing a few seconds after idle,
the budget `amount` unit (copied from the spike), and the real HTTP transport (not written here).

## P1C (offline): review schema, independent evidence, bounded revisions (`acc/review.py`)

Pure logic over two injected transports (`sandbox.evaluate(request)` and `reviewer(request)`); it executes nothing.
- **Evidence:** the sandbox applies the patch to the job base and runs the allowed command. The adapter checks the answer
  against this request id (stale or replayed evidence is refused), the base SHA, the patch hash, the command, and the
  files the applied tree really changed (each must be allowed and equal the candidate's file list). Agent claims are not used.
- **Review schema:** strict JSON bound to the candidate hash, base SHA and evidence hash; blocking findings use material
  categories only (no style class) and must point at files inside the candidate. Malformed or unbound reviews block.
- **Approval:** needs a clean reviewer APPROVE and passing independent evidence. Failed tests turn an APPROVE into REVISE.
  The approval record carries the exact patch hash, base, evidence hash and files; `approval_matches` is false for any other candidate.
- **Stop rules:** at most three revisions (the fourth failing review pauses), no review of the same candidate and evidence
  twice, no work after approval, rejection, escalation, cancellation or pause, worst-case budget reserved before any work,
  three blocked reviews pause the job.

Unproven live assumptions: the real sandbox transport and its evidence fields, the real reviewer API call and its cost
reporting, and durable storage of `ReviewState` (P1E). Not in this package: the broker, the gate, any push or merge (P1D).

## P1D (offline): candidate-bound authorization, broker and gate logic (`acc/broker.py`)

All over strictly mocked transports; nothing is written, checked or merged for real.
- **Authorization:** `authorize` issues one single-use, time-limited record bound to the repo, base, patch hash (recomputed
  from the actual bytes), expected tree, evidence, review, contract and policy. It recomputes the evidence digest and pass
  result from the full evidence and compares everything with the review state's own read-only receipt of what was approved
  (never with caller-supplied matching values). The trusted `Ledger` is the only source of valid authorizations, so a
  worker-invented one is refused. Cancel stops any unused authorization.
- **Broker (writer credentials only):** re-checks everything immediately before writing, including current base head, an
  absent branch and a read-only dry run of the prepared tree (a known mismatch fails before any mutation), consumes the
  authorization, writes once (create-only, expected base and tree), then reads the branch back and requires the exact head,
  parent, tree and files before opening one PR from a fixed template (no agent text). Each mutation attempt is recorded
  before it is made. An unclear outcome is AMBIGUOUS: no retry; `reconcile` only reads, and opens the PR only if no PR
  request was ever made and cancellation, expiry and base are still fine; otherwise it stops for a human.
- **Gate (separate reader and check credentials):** publishes the `acc/gate` check only for the exact proven head, once per
  authorization (the attempt is recorded first), and only if the current base, exact PR, job and expiry are still as approved.
  An unclear publish is resolved by reading only (`reconcile_gate`), never by publishing again, and success needs a read-back. `required_check_satisfied` accepts only the pinned app, name and head.
- **No merge, no force, no other operation:** each role's transport is restricted to a fixed operation list.

Unproven live assumptions and prerequisites: the real writer, reader and check transports and their error shapes; atomic
create-only ref creation on the host; the ledger is in memory (durability and orchestration are P1E); the old `spike.yml`
triggers, the durable claim anchor and the real protected bootstrap gate are still required before any live execution.

### P1D second revision
- The PR is opened only after the exact branch is read again immediately before the write, and the write carries an
  expected head and base that the transport must enforce (real transport semantics remain a prerequisite).
- `reconcile_gate(proof, now)` and the final readback of `publish` re-run the full current context (trusted clock inside
  the authorization window, pinned identity, current base, exact branch, exact open PR) before reporting success. Never publishes.


## P1E (offline): durable runner

`acc/store.py` is a small SQLite store (one writer transaction at a time, `synchronous=full`); `acc/runner.py` joins the
reviewed components over mocked transports; the broker's ledger is made durable by `store.DurableLedger`.

- **Claim and START:** one claim per job and per idempotency key, ever. A repeated START, from any process, is `DUPLICATE_START`.
- **Attempts and spend:** each external action first records one single-use attempt and reserves its cost in the same
  transaction (integer cents; per job, per provider and global caps with a buffer). An unknown or malformed cost is never
  started; an unknown actual cost keeps the whole reservation counted; an overrun is counted and pauses the job. An attempt
  key can never be recorded twice, so a charge cannot repeat.
- **Leases and recovery:** a lease with an epoch fences every write. After a crash, `resume` takes the job over only when the
  lease has run out; attempts and git writes that were in flight become AMBIGUOUS and are never replayed. The PR/gate are
  settled by reading the remote once (existing P1D reconciliation); anything else stops for a human with its cost still counted.
- **Cancellation and time:** cancellation is a durable flag checked in the same transaction as every new attempt. The clock is
  injected, must never go backwards across processes (`CLOCK_REGRESSED`) and must be an integer; the job deadline stops work at
  the next boundary; the authorization lifetime is capped by the deadline. The final report is still posted once.
- **Bounds:** at most three revisions and three blocked reviews (P1C), a step limit, per-job budget, and one report.

### Local durability is not runner persistence
The SQLite file is durable on the machine that holds it. A GitHub Actions runner is ephemeral: its disk is gone when the job
ends, and a cache or artifact is not an atomic claim. So P1E proves the logic, not live persistence, and it must not be used
live until a durable anchor exists.

### Durable anchor proposal (not implemented, needs independent review)
- **Claim:** a create-only Git ref, for example `refs/acc/claims/<idempotency key>`, created by the trusted coordinator app.
  Creating a ref that exists fails atomically, so exactly one runner holds a claim. This is checked before any local work.
- **State:** the journal (checkpoints, attempts, reservations, lease epoch) lives on a protected `acc-state` branch only the
  coordinator can write, updated by compare-and-swap (a fast-forward from the expected head, never a force push). A lost race
  means re-read and retry the read; it never repeats an external action.
- **Spend:** one serialized writer per global ledger, using the same compare-and-swap, so reservations cannot race across runners.
- **Prerequisites:** the real protected bootstrap gate, an independent app-pinned gate, scoped credentials with verified
  limits, and the retirement of the old triggers (`acc/PROPOSAL_RETIRE_OLD_TRIGGERS.md`).

### Known limits of P1E
- Mock transports only; no live API, check, merge or write. Ledger writes from the broker carry no lease epoch yet, so a
  zombie process could still touch an authorization it already holds; P1F must fence them.
- Evidence runs are read-only and are not recorded as attempts; the sandbox itself must be safe to call twice.
