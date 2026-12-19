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
   port). It never runs candidate code. It approves only when deterministic policy checks pass **and** its own reviewer-model
   call returns APPROVE for the exact head. It posts a new context, `acc/approval`, pinned to App B.
3. **Migration without a gap:** add `acc/approval`@B next to `acc/gate`@A (both required), prove B's check on PR #12 while the merge
   stays blocked, then retire the A pin in one atomic ruleset update. A required check is enforced at every instant. GitHub can do
   this (section 4); no gap, so no stop. The interim state blocks everything, on purpose.
4. **Anchor:** one standalone Railway Postgres in its own workspace, reached over private networking only. Illustrative cost
   **$5.00 to about $6.85 a month** all in (section 7), with a hard usage limit as the ceiling. Not a guarantee.
5. **Real blockers** (section 9): a dedicated reviewer credential for the gate, a Casey decision on a separate Railway workspace,
   a pinned manual first deploy, and four GitHub behaviours that can only be proven live.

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
approval, because it is still the owner's delegated session. The gate therefore makes its own independent call (section 3).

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

Per pull request into `main`, at the current head, the gate:
1. Reads the PR, base, head, author, changed files and the unified diff (size-capped; over the cap means deny).
2. Applies **deterministic policy by class** (a class is chosen by the gate from the files, never by the PR text):
   - **RETIRE_SPIKE:** the only change is deletion of `.github/workflows/spike.yml`, base equals the current `main` head.
   - **STACK:** only new files under `acc/**` and `tests/**` plus `.github/workflows/acc-intake.yml`; nothing under `spike/**`; no
     other workflow touched; the new workflow has no `secrets.`, no `environment:`, no `pull_request_target`, `workflow_run`,
     `workflow_dispatch` or `schedule`, and permissions no wider than contents read and issues write.
   - **CANDIDATE** (after P1F is live): the P1D/P1E rules (authorization bound to the exact patch, tree and head, unexpired,
     not cancelled, current base) read from the anchor.
   - Anything else: deny (no check posted, or a failure check).
3. Calls its **own reviewer model** on the exact diff with the strict P1C review schema. Deterministic rules can only veto; the model
   can only veto; both must approve. Prompt text inside a diff cannot lift a deterministic denial.
4. Posts `acc/approval`, conclusion success, only for the exact head. New commits drop the check automatically.

**Check provenance** (what makes it candidate-bound and real): `name acc/approval`; `head_sha` = the PR head; `external_id` = the
decision id (hash of the record below); output lists base sha, head sha, diff sha256, policy class and version, reviewer model and
response id plus the verdict hash, the gate's commit SHA and Railway deployment id, the anchor record id and an expiry. The same
record is inserted into `decisions` first. Anyone can verify with a read-only script: `check.app.id == B`, `check.head_sha ==
PR head`, `external_id` matches the stored record, record hash matches. A check by any other identity cannot satisfy the pinned rule.

Recommended at the same ruleset edit: turn **strict (up to date) mode on**, so an approval is always bound to the current base.

## 4. Migration that never drops enforcement

Today enforcement is already total: `acc/gate`@A is required and no legitimate path can post it (the only poster was the spike
workflow's simulation, now prohibited), so nothing can merge. Sequence (each step needs the previous step's independent review):

| Step | Who | Action | Enforcement during the step | Rollback |
|---|---|---|---|---|
| M0 | Casey | Save the exact `GET` of the ruleset into the decision record | unchanged | none needed |
| M1 | Casey | Create App B with exactly the section 2 permissions; install on this repo only; keep the key, paste it into the Railway variable | unchanged | delete App B |
| M2 | Casey | Create the isolated workspace, Postgres and gate service (section 7), set the hard limit, deploy the pinned gate commit in **shadow mode** (decides and records, posts nothing) | unchanged | delete the service (no cost remains) |
| M3 | reviewed, then run | B posts one clearly named non-required check, `acc/approval-preflight`, on a throwaway commit so B becomes selectable, then negative tests (section 6) | unchanged | delete throwaway branch |
| M4 | Casey | Ruleset **update**: required = `acc/gate`@A **and** `acc/approval`@B, strict on | **stricter**: both needed | restore M0 snapshot |
| M5 | gate | B posts the real `acc/approval` on PR #12's exact head; verify source, head and record; merge box must still say blocked (A missing) | strictly enforced | restore M0 snapshot |
| M6 | Casey | Ruleset **update, one atomic call**: required = `acc/approval`@B only, strict on. Then remove Checks write from App A | at no instant zero required checks | restore M0 snapshot (blocked but safe) |
| M7 | normal | PR #12 merges as an ordinary reviewed PR by the normal merge action; the stack follows one PR at a time, class STACK, in dependency order | enforced | revert PR |

Why the interim "both" state is safe and not a gap: it blocks more, never less. It is also why M5 can prove B's source and path
before A's pin is retired. No bypass actor, simulated check, owner click as approval, or shared key is used anywhere. If the live
API refuses to accept B's pin in M4 or M6, the update fails and the previous ruleset stays in force (fail closed). The one risk
that would force a stop is GitHub refusing any ruleset containing App B's pin; M3 detects that before M4 is attempted.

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
posts nothing; the old `acc/gate`@A pin, once retired, cannot satisfy anything.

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

**Rollback and tamper detection** (needed because a restored backup could silently replay claims): every commit stores a `generation`
and a hash chained to the previous one, and the coordinator writes `generation:hash` into each final-report event on GitHub (an
external witness). A database whose head is older than the last witnessed generation fails closed: all jobs go to NEEDS_HUMAN
and global spend is treated as unknown until a human reconciles with the provider consoles.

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

(An always-on small gate instead of cron would add about $1.20/month for 0.1 GB and 0.01 vCPU; not recommended.) Model-API
spend is separate and stays inside the existing planned cap of $4.00 with a $1.00 buffer and the stricter provider limits; the
gate's reviewer calls draw from that same cap.

**Hard limits versus estimates.** Hard: the workspace's compute **hard usage limit** (workloads go offline, which fails closed:
no checks, no claims), set at about $10; the reviewer project's own spend cap; the P1E reservations and halts; the ruleset itself.
Estimates: the monthly resource usage, backups and the cron duty cycle. Limit-setting is a Casey step.

**No-spend rollback.** Any time: set the hard limit to the floor, or delete the gate and coordinator services, then the database
and volume (Casey, because deletion is irreversible and he should first export what he wants kept), then the workspace
subscription. After deletion nothing bills. Safety on removal: no gate means no `acc/approval`, so merges stay blocked; the
ruleset is restored from the M0 snapshot if desired. Nothing in this design depends on production.

## 8. Proven versus assumed (so far)

Proven: the ruleset contents; the pin semantics, strictness and restriction rules as documented; reviews arrive as the owner;
Railway unit prices and per-workspace hard limits as documented; the P1D/P1E logic that the gate and runner reuse (offline).
Assumed, each with its preflight: B's pin can be set via the API (M3/M4); a ruleset can hold both checks at once (M4);
the atomic ruleset update (M6); private networking is free and cron bills only while running; GitHub Actions minutes cover the
secretless intake; backups pricing and availability; Railway lets a second workspace be created on Casey's plan.

## 9. Real blockers and user-only steps

Blockers (all need Casey, none can be solved offline):
1. A **dedicated reviewer credential and cap** for the gate. Without an independent model call there is no machine-verifiable
   independent decision, and comments cannot stand in (section 1).
2. **Separate Railway workspace** (plan floor $5) and the hard-limit setting. A shared workspace is not acceptable.
3. A **manual pinned first deploy** of the reviewed gate commit by Casey, and independent review of that commit first.
4. **Live proof** of the four assumed GitHub behaviours before M4 and M6.

User-only steps in order: M0, create App B and install it, create the workspace, project, Postgres and services with variables
entered directly into Railway, set hard limits, create the reviewer project key and cap, deploy the pinned commit, M4, M6, remove
Checks write from App A. Each is preceded by an independent review of the exact head it relies on.

## 10. Smallest next work, if accepted

(a) An offline PR with `gate/` code and the policy-class and provenance tests, against mocked GitHub and a mocked reviewer;
(b) the anchor conformance suite above on SQLite; (c) a Postgres store behind the same interface, written and reviewed offline
and not provisioned. Anything live waits for a separate go-ahead.
