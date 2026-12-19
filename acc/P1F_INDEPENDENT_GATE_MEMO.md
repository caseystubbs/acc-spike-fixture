# Decision memo: independent approval identity, trusted bootstrap tool and isolated Postgres (offline; nothing is active)

Base: accepted PR #13 head `0dfbf7801b32413040f4091078dd6cb64dc84eb2`. This memo changes no code, ruleset, app, key, service,
workflow or setting, makes no check, merge or model call, and costs $0. Casey approved *proceeding with the evaluation*
(issue #6, comment 7866579475), subject to verifying cost and security before any activation. Every "user step" below is Casey's
own action later, after independent review of the exact head that precedes it. Nothing here asks Casey to relay a message.

Labels: **VERIFIED** = read from GitHub, the two cited official docs, or an accepted offline test. **ASSUMED** = documented
elsewhere or inferred, to be proven by the preflight tests in section 6 before it is relied on.

## 0. Decision summary

1. **Approver:** a second GitHub App ("B", approval only: Checks write, read-only otherwise), whose key lives only in an isolated
   Railway workspace. Today's App A (id 6290994) keeps contents and pull-request write for the broker and **loses Checks write**.
2. **Gate:** a small trusted service deployed from one pinned, independently reviewed commit onto Railway (cron, no inbound
   port). It never runs candidate code. **Bootstrap (PR #12 and the stack) is zero-paid:** deterministic verification only, no
   model call, against an immutable receipt of the independently reviewed exact base, head and diff (section 3). If no auditable
   independent source for that receipt exists, bootstrap is **BLOCKED**. Reviewer-model calls exist only for later candidates, and
   each reserves its worst case in the global ledger first. It posts a new context, `acc/approval`, pinned to App B.
3. **Migration without a gap (design; every GitHub step is an assumption until proven):** a non-success preflight shows whether B
   can be pinned. Only if that is proven is `acc/approval`@B added next to `acc/gate`@A (both required), then A's pin retired in one
   ruleset update. Until each step is proven the current ruleset is kept, unchanged and enforced (section 4).
   **Authorization is not live-enforced by GitHub:** a success check stays satisfied until the head changes or a later run
   replaces it, whether or not the gate or database is online, and an expiry in check output is metadata only. Per-candidate
   automated merge and live use stay **BLOCKED** until a real revocation mechanism is proven (section 3a).
4. **Anchor:** one standalone Railway Postgres in its own workspace, reached over private networking only. Illustrative cost
   **$5.00 to about $6.85 a month** all in (section 7), an estimate from published unit prices, not a guaranteed ceiling. A hard
   usage limit is a control to set; its exact cutoff behaviour is unverified.
   **Live use is BLOCKED** until an independent monotonic witness of every pre-effect claim and reservation is proven (section 7).
5. **Real blockers** (section 9): an auditable independent source for the bootstrap receipt, the pre-effect witness, a real
   revocation mechanism, a Casey decision on a separate Railway workspace, a pinned manual first deploy, and GitHub behaviours that
   can only be proven live. A dedicated reviewer credential is needed only after bootstrap, not for it.

## 1. What the platform allows (facts)

| Fact | Status |
|---|---|
| A required status check can pin its source to one GitHub App; any other source is refused for merging. "Any person or integration with write permission can set the state of any status check", so the pin, not the check name, is the control | VERIFIED (GitHub docs, available rules) |
| The app "must be installed with statuses:write, must have recently submitted a check run, and must be associated with a pre-existing required status check in the ruleset" when chosen in the UI | VERIFIED (docs); the API's behaviour is ASSUMED |
| All required checks must pass; adding a required check can only tighten a ruleset | VERIFIED (docs) |
| Restrict creations/updates/deletions, block force pushes and the strict "up to date" option exist for branches and tags; none targets arbitrary refs. Push rulesets (file-path rules) are a Team-plan feature | VERIFIED (docs) |
| The `Protect main` ruleset today: delete and force-push blocked, pull request required (0 approvals), required `acc/gate`@6290994, **strict mode off**, no bypass actors | VERIFIED (API read) |
| Reviews on PRs appear as user `caseystubbs` with no app attribution; comments carry `performed_via_github_app` (`claude`, `chatgpt-codex-connector`), all acting as the owner's account | VERIFIED (API read) |
| Railway prices: RAM $10/GB-month, CPU $20/vCPU-month, egress $0.05/GB, volume $0.15/GB-month; Hobby $5/month and the subscription counts toward usage (use $3, pay $5; use $8, pay $8) | VERIFIED (docs.railway.com/pricing, /pricing/plans) |
| Usage limits are per **workspace**: a hard limit takes all of that workspace's workloads offline; also settable by `railway usage limit set` | VERIFIED (docs.railway.com/pricing/cost-control) |
| Private networking has no egress charge; Railway cron services bill only while running | ASSUMED |

Consequence of the review-identity fact: a PR comment or review can **not** be the machine-verifiable approval. ChatGPT's and
Claude's text arrive under the owner's account. The comment's app slug may be kept as supporting evidence only, never as the
approval, because it is still the owner's delegated session. The gate therefore verifies deterministically against an immutable
receipt (bootstrap) or makes its own reserved reviewer call (later candidates) (section 3).

## 2. Identities, permissions and secret boundaries

| Identity | Exact permissions | Secret lives in | Must never hold |
|---|---|---|---|
| **App A** (existing, 6290994): broker and coordinator writes | Contents: write; Pull requests: write; Metadata: read. **Remove Checks: write** at step M6 | GitHub environment `acc-trusted` today; later only the coordinator job | any check-posting power; the approver key |
| **App B** (new): approver | Checks: write; Pull requests: read; Contents: read; Metadata: read. Installed on `acc-spike-fixture` only. No Actions, workflows, administration, secrets, issues or write scopes | Railway gate service variable only | repo writes; any GitHub Actions secret store; Claude's environment; chat |
| **Reviewer key** (OpenAI project, new) | Responses API only, own project, own hard spend cap | Railway gate service variable only | the same key as the existing reviewer in `acc-trusted` |
| **Anthropic key** | unchanged developer use | coordinator only | gate service |
| **Postgres roles** | `acc_coord` (claims, attempts, spend, leases, checkpoints); `acc_gate` (insert into `decisions`, select on ledger tables, no update or delete); no superuser use after setup | Railway service variables, private network only | public TCP proxy (leave it off) |

Trust rules: (1) the approver key and the writer key are different keys, held in different systems, so code that can open or
change a PR cannot post an approval; (2) the gate reads PR data as inert JSON through the API and **never checks out or executes
candidate code**; (3) a candidate can only change the diff, never the gate's code, policy or keys, because the running gate is a
pinned deployment, not the repository's `main`; (4) all secrets are entered by Casey directly into the provider's own page or
variable store, never in chat, commits, logs or workflow files.

## 3. The trusted bootstrap tool (the gate)

Location: `gate/` stdlib-only code, built later by a separate reviewed PR and **deployed from one exact commit** by Casey with the
Railway CLI upload, recording the commit SHA and Railway deployment id in the decision record. No standing GitHub-to-Railway
connection, no auto-deploy. A redeploy is a new reviewed commit. This is what breaks the "the gate must land before the gate can
land" circle without any bypass: the gate's trust root is the pinned deployment, not the ruleset it is about to serve.

Per pull request into `main`, at the current head, the gate (no step in the **bootstrap** classes makes a paid or model call):
1. Reads the PR, base, head, author, changed files and the unified diff (size-capped; over the cap means deny).
2. Applies **deterministic policy by class** (a class is chosen by the gate from the files, never by the PR text):
   - **RETIRE_SPIKE** (bootstrap, PR #12): the only change is deletion of `.github/workflows/spike.yml`, base equals the current
     `main` head, and the base, head, diff sha256 and file list **equal an entry in the bootstrap receipt** (below).
   - **STACK** (bootstrap, one entry per PR, in dependency order): only new files under `acc/**` and `tests/**` plus `.github/workflows/acc-intake.yml`; nothing under `spike/**`; no
     other workflow touched; the new workflow has no `secrets.`, no `environment:`, no `pull_request_target`, `workflow_run`,
     `workflow_dispatch` or `schedule`, and permissions no wider than contents read and issues write.
   - **CANDIDATE** (only after P1F is live and the section 7 witness is proven): the P1D/P1E rules (authorization bound to the exact
     patch, tree and head, not cancelled, current base) read from the anchor.
   - Anything else: deny (no check posted, or a failure check).
3. **Bootstrap classes: no model call, $0.** Approval needs only the deterministic checks plus the receipt match. **CANDIDATE class:**
   a reviewer-model call with the strict P1C schema, allowed only after the gate has **reserved the worst-case cost of that call,
   including every retry and every poll, in the same global ledger before the call is made**. A retry or poll without a fresh
   reservation is not made. No premium or repeated polling: one bounded, non-streaming request per reservation. Deterministic rules
   can only veto; the model can only veto; both must approve. Prompt text inside a diff cannot lift a deterministic denial.
4. Posts `acc/approval`, conclusion success, only for the exact head. New commits drop the check automatically.

**Bootstrap receipt (zero-paid).** The receipt is an immutable allowlist of exact `{base sha, head sha, diff sha256, file list,
class}` entries for the independently reviewed bootstrap heads only (PR #12, then each stack PR). It is a file in its **own
separately reviewed gate commit**, which is the pinned deployment; the deployed commit sha and Railway deployment id are recorded.
The gate recomputes base, head, diff hash and file list from the GitHub API and approves only on exact equality. A new commit, a
changed base or any diff difference means no approval. Never accepted as a substitute: an owner or PR comment alone, a simulated
check, a bypass, or an entry added by the PR it approves. **Open and unresolved:** reviews and comments arrive under the owner's
account (section 1), so the receipt's independence is only as auditable as the review of the receipt's own commit. If no
auditable, genuinely independent source for the receipt exists, **bootstrap approval is BLOCKED** and PR #12 stays unmergeable;
that is the correct outcome, not a gap to be bridged.

**3a. Current authorization and revocation (what GitHub does and does not enforce).** GitHub keeps a successful required check
satisfied while the gate or database is offline, and the `expiry` field in check output is metadata that GitHub does not enforce.
Nothing in this design may claim that an offline gate, an expired approval or a cancelled approval blocks a merge. The two cases:
- **Single exact bootstrap approval:** bound to one exact head by the receipt; it needs no revocation clock because the receipt
  cannot change and any new commit drops the check. Not the same as per-candidate approval.
- **Per-candidate approvals:** current authorization and revocation are **not proven**. Whether a later failing or cancelled check
  run by B for the same head supersedes an earlier success is an ASSUMPTION to test; even if true it does not help while the gate
  is offline. Until a mechanism is proven, **automated merge and the live path stay BLOCKED**, auto-merge stays off, and any merge
  is a separate human-controlled action outside this design's claims.

**Check provenance** (what makes it candidate-bound and real): `name acc/approval`; `head_sha` = the PR head; `external_id` = the
decision id (hash of the record below); output lists base sha, head sha, diff sha256, policy class and version, reviewer model and
response id plus the verdict hash, the gate's commit SHA and Railway deployment id, the anchor record id and, for candidates, an informational expiry (not enforced by GitHub). The same
record is inserted into `decisions` first. Anyone can verify with a read-only script: `check.app.id == B`, `check.head_sha ==
PR head`, `external_id` matches the stored record, record hash matches. A check by any other identity cannot satisfy the pinned rule.

Recommended at the same ruleset edit, once proven: turn **strict (up to date) mode on**, so an approval is bound to the current base.

## 4. Migration that never drops enforcement

Today enforcement is already total: `acc/gate`@A is required and no legitimate path can post it (the only poster was the spike
workflow's simulation, now prohibited), so nothing can merge. **The existing rule stays enforced and unchanged until each later
step is proven.** Steps marked ASSUMED depend on GitHub behaviour not yet observed; if any fails, stop and keep the current rule.
Sequence (each step needs the previous step's independent review):

| Step | Who | Action | Enforcement during the step | Rollback |
|---|---|---|---|---|
| M0 | Casey | Save the exact `GET` of the ruleset into the decision record | unchanged | none needed |
| M1 | Casey | Create App B with exactly the section 2 permissions; install on this repo only; keep the key, paste it into the Railway variable | unchanged | delete App B |
| M2 | Casey | Create the isolated workspace, Postgres and gate service (section 7), set the hard limit, deploy the pinned gate commit in **shadow mode** (deterministic only, decides and records, posts nothing, no model call) | unchanged | delete the service (no cost remains) |
| M3 | reviewed, then run | **Non-success preflight:** B posts one clearly named non-required check, `acc/approval-preflight`, with a neutral or failing conclusion on a throwaway commit, then a **read-only** check of whether B is selectable and pinnable (the ruleset is read, not written), then negative tests (section 6). ASSUMED: that a non-success run makes B eligible; if not, stop | unchanged (old rule untouched) | delete throwaway branch |
| M4 | Casey | **Only if M3 proved B's pin is accepted and the two-check state is accepted by a read-back:** ruleset **update**: required = `acc/gate`@A **and** `acc/approval`@B, strict on. ASSUMED: source permission and pin eligibility; otherwise not attempted | **stricter**: both needed | restore M0 snapshot |
| M5 | gate | **Zero-paid:** B posts the real `acc/approval` on PR #12's exact head only if the bootstrap receipt matches (section 3); verify source, head and record; merge box must still say blocked (A missing). No model call. **BLOCKED** if no auditable independent receipt source | strictly enforced | restore M0 snapshot |
| M6 | Casey | Ruleset **update, one atomic call**: required = `acc/approval`@B only, strict on. Then remove Checks write from App A | at no instant zero required checks | restore M0 snapshot (blocked but safe) |
| M7 | normal | PR #12 merges as an ordinary reviewed PR by the normal merge action; the stack follows one PR at a time, class STACK, in dependency order | enforced | revert PR |

Why the interim "both" state is safe and not a gap: it blocks more, never less. It is also why M5 can prove B's source and path
before A's pin is retired, and it needs no paid call. No bypass actor, simulated check, owner click as approval, or shared key is used
anywhere. If the live API refuses to accept B's pin in M4 or M6, the update is expected to fail and leave the previous ruleset in
force (an ASSUMPTION to confirm by read-back, not a guarantee). The M3 preflight can only show whether B appears eligible; the pin
eligibility and source-permission behaviour are assumptions until M4 is actually accepted. The old rule stays unchanged until then.

## 5. Why not the alternatives

- **Gate as a workflow on `main`:** circular for its own first landing and runs next to repository code. Rejected.
- **Same App, different job or environment:** the key is the identity, so it is the shared key again. Rejected.
- **Owner as approver, bypass actor or manual script with the key:** prohibited.
- **GitHub refs or a state branch as the anchor:** no ruleset can protect custom refs and the atomic behaviour is unproven (PR #13).

## 6. Negative tests (live preflight, no model call, run only after review)

Gate and identity: App A tries to post `acc/approval` on a throwaway PR head, merge box must stay blocked; B tries a contents
write, a PR comment and a branch push, all 403; a status with the same name from a user token is refused by the pin; the check
for head X does not apply after a new commit Y; a deleted file other than `spike.yml` under class RETIRE_SPIKE is denied; a
diff that adds a `secrets.` reference, `environment:` or a banned trigger is denied; a prompt-injection string in a diff cannot
turn a deterministic denial into approval; reviewer timeout or malformed JSON gives no check; the gate with the Postgres down
posts nothing new (an earlier success on the same head is **not** removed by this, which is exactly why section 3a limits what is
claimed); a bootstrap receipt mismatch in base, head, diff hash or file list posts nothing; an entry added by the approved PR itself is
ignored; no model client is constructed in the bootstrap classes; the old `acc/gate`@A pin, once retired, cannot satisfy anything.

Anchor (offline outline, **local adapter conformance only**): one suite, `tests/test_anchor_conformance.py`, run today against the
existing SQLite store and later, only if separately authorized, against Postgres through a `ACC_TEST_DSN` variable that is skipped
when absent. Cases mirror accepted P1E tests: single claim per job and idempotency key; one attempt key once; N-way concurrent
reservations never exceed per-job, provider or global caps with the buffer; unknown or over-reserve cost sets the sticky halt and
blocks all paid reservations; lease epoch fences a stale process (issue, consume, PR claim, gate claim); contract hash binding on
resume; cancellation and deadline stop claims; and **rollback detection** (below). Not written in this PR.

## 7. Isolated Railway Postgres: design, cost, limits, rollback

**Fit.** `acc/store.py` maps almost one to one. The runner's one-writer transaction (`BEGIN IMMEDIATE`) becomes a transaction that
first takes one global advisory lock, `pg_advisory_xact_lock`, giving the same serialization with no redesign; unique constraints
keep claims and attempt keys single use; the lease epoch and halt columns carry over. The trusted clock becomes the database's
`transaction_timestamp()` (one clock for every runner) and keeps the never-backwards rule.

**Rollback and tamper detection** (needed because a restored backup could silently replay a paid call). Witnessing only final
reports is **not sufficient**: a crash after a reservation or attempt but before the report would leave no witness, and a restored
older database could then replay the paid call. Required instead: an **independently durable, monotonic witness of every pre-effect
claim, reservation and attempt generation**, written and read back **before** the external action. Every commit stores a
`generation` and a hash chained to the previous one. Protocol per effect: (1) commit the reservation at generation g as
`PENDING_WITNESS`; (2) append `g:hash` to the witness and read it back; (3) only then perform the external action; (4) mark
`WITNESSED`. On start, any of these **fails closed** (no claim, no reservation, no paid call; all jobs NEEDS_HUMAN; global spend
unknown until a human reconciles with provider consoles): witness unreachable or missing; witness head ahead of the database
(restored or rolled back); mismatched hash; unknown or unrecognized generation; a `PENDING_WITNESS` entry (never executed, treated
as unwitnessed); and the case with no final report at all. The witness must not share failure, credentials or operator with the
database. **No witness source is selected or proven here, so live use (all paid effects, per-candidate approvals) stays BLOCKED**
until one is chosen, independently reviewed and tested for the crash points above. GitHub refs and final-report comments are not
accepted as the witness (section 5).

**Isolation.** A **separate Railway workspace** for ACC (usage limits and billing are per workspace, so a hard limit in a shared
workspace would either take Casey's production workloads down or not protect ACC). No shared production database. Postgres has no
public TCP proxy; the coordinator and gate run as Railway cron services in the same project on private networking, so the database
is never on the internet and there is no database egress. The GitHub Actions intake workflow stays secretless and only records the
validated brief; the Railway coordinator picks it up with App A's token. New third-party dependency: a Postgres driver
(`psycopg`), pinned by hash and reviewed; the controller is stdlib-only today.

**Cost (illustrative arithmetic from the published unit prices; not a guarantee):**

| Item | Basis | $ / month |
|---|---|---|
| Postgres | 0.25 to 0.5 GB RAM, 0.01 to 0.05 vCPU, 1 GB volume (Casey's figures) | 2.85 to 6.15 |
| Gate and coordinator cron services | about 0.25 GB, 0.1 vCPU, running 20 s every 5 min (about 7 percent duty) each | about 0.30 each, 0.60 for two |
| Egress | GitHub and model API responses, public egress only | well under 0.10 |
| Backups | volume backup pricing **not verified** | unknown, likely small; fail-closed design does not depend on them |
| Plan floor | a new workspace needs its own subscription (Hobby $5/month, which counts toward usage) | you pay the larger of $5 and the usage total |
| **Expected total** | usage about $3.55 to $6.85 | **$5.00 to about $6.85** |

(An always-on small gate instead of cron would add about $1.20/month for 0.1 GB and 0.01 vCPU; not recommended.) All figures are
estimates, not guaranteed ceilings. Model-API spend is separate: bootstrap spends $0; later gate reviewer calls draw from the same
global ledger, each reserved at worst case (retries and polls included) before the call, inside the planned $4.00 cap with a
$1.00 buffer.

**Controls versus estimates.** Controls to configure (documented, not yet observed here): the workspace **hard usage limit**
(about $10; workloads go offline, which stops new checks and claims but does not remove an existing success check); the
reviewer project's own spend cap; the P1E reservations and halts; the ruleset. Estimates: monthly resource usage, backups and the
cron duty cycle; none is a guaranteed ceiling. Limit-setting is a Casey step.

**No-spend rollback.** Any time: set the hard limit to the floor, or delete the gate and coordinator services, then the database
and volume (Casey, because deletion is irreversible and he should first export what he wants kept), then the workspace
subscription. After deletion nothing bills. Safety on removal: with no gate no new `acc/approval` is posted, but a success check already
posted for a head stays satisfied until that head changes, so removal does not revoke or block anything already approved; the
ruleset is restored from the M0 snapshot if desired. Nothing in this design depends on production.

## 8. Proven versus assumed (so far)

Proven: the ruleset contents; the pin semantics, strictness and restriction rules as documented; reviews arrive as the owner;
Railway unit prices and per-workspace hard limits as documented; the P1D/P1E logic that the gate and runner reuse (offline).
Assumed, each with its preflight (non-success or read-only first; the old rule stays unchanged until proven): B's pin eligibility and
source permissions (M3/M4); a ruleset can hold both checks at once (M4); the atomic ruleset update (M6); that a later failing run
supersedes an earlier success (section 3a); private networking is free and cron bills only while running; GitHub Actions minutes cover the
secretless intake; backups pricing and availability; Railway lets a second workspace be created on Casey's plan.
Not solved, so BLOCKED: an auditable independent bootstrap receipt source; the pre-effect witness; real per-candidate revocation.

## 9. Real blockers and user-only steps

Blockers (all need Casey, none can be solved offline):
1. An **auditable, genuinely independent source for the bootstrap receipt** (section 3). Without it PR #12 and the stack stay
   unmergeable. A dedicated reviewer credential and cap is needed only **after** bootstrap, for per-candidate reviews, with
   worst-case reservations; it is not a prerequisite of bootstrap and no paid call happens before old-trigger retirement.
1a. An **independent monotonic pre-effect witness** (section 7) and a **proven revocation mechanism** (section 3a). Until both
   exist, live paid effects, per-candidate approval and automated merge stay BLOCKED.
2. **Separate Railway workspace** (plan floor $5) and the hard-limit setting. A shared workspace is not acceptable.
3. A **manual pinned first deploy** of the reviewed gate commit by Casey, and independent review of that commit first.
4. **Live proof** of the assumed GitHub behaviours before M4 and M6 (non-success or read-only preflight first).

User-only steps in order: M0, create App B and install it, create the workspace, project, Postgres and services with variables
entered directly into Railway, set hard limits, create the reviewer project key and cap, deploy the pinned commit, M4, M6, remove
Checks write from App A. Each is preceded by an independent review of the exact head it relies on.

## 10. Smallest next work, if accepted

(a) An offline PR with `gate/` code and the policy-class and provenance tests, against mocked GitHub and a mocked reviewer;
(b) the anchor conformance suite above on SQLite; (c) a Postgres store behind the same interface, written and reviewed offline
and not provisioned. Anything live waits for a separate go-ahead.
