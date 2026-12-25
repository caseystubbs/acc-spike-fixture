# P5A: design revision, gap plan and real-driver results (offline)

Responds to PR #7 comments 8068583490, 8071276882 and 8072143578. Issue #6 stays the only master specification; this is a plan under it.
Nothing was provisioned, deployed, dispatched or spent. Base: accepted stack tip `f28a97b8` (PR #31).

## 1. Where the project stands against issue #6
On protected `main`: only the standalone reviewer. **None of `acc/` or `integration/` is on main.** Deployed: the approval writer
(`095928de`), the witness identity check (`b1e94fa8`). PRs #7-11, 13-31 are open, each with an offline acceptance at its head.

| Issue #6 requirement (P1F definition of done) | Code today | Status |
|---|---|---|
| Intake, immutable contract, idempotent start | `acc/intake.py`, `acc-intake.yml` (#7) | reuse; not on main |
| Supervisor drafts, Claude critiques, supervisor finalises (issue comment 7885295048) | none | **missing** |
| Developer session, source snapshot | `ManagedAgentsDeveloper`, `snapshot.py` (#30) | reuse; never run live |
| Guidance round trip | `agent.resume_with_answer` (#8); runner stops at `GUIDANCE_REQUIRED` | **missing:** supervisor answer and resume in the runner |
| Independent test execution (`sandbox.evaluate`) | port only | **missing** |
| Review and bounded revision | `review.py`, `OpenAIReviewer`, runner | reuse |
| Broker branch and PR write | `broker.Broker` (#10) | **missing:** GitHub writer transport |
| `acc/gate` from the actual API review | `broker.Gate`; live writer issues only on connector receipts | **missing:** check publisher holding App B outside the runner |
| Durable claim, reservation, restart | `Store`, `PgStore` (#26), this change | runner role grants and migration still open |
| Rollback detection | `WitnessedPgStore` (#27), mock witness only | **missing:** real anchor (section 4) |
| Cost settlement | runner `_settle` (#31) | reuse |
| Cancel, status, final report | `store.cancel`, events | **missing:** command path and poster adapter |
| Live entrypoint, clock, waiter, effect gate | `run_runner` checks env only; `EffectGate` always denies | **missing:** reviewed activation |
| Dashboard | the job's own deliverable | built by the job, not by us |

The standalone reviewer work (PRs #34, #35) is superseded as a path to Phase 1. Recommend not merging it.

**Existing defect:** `tests.test_integration.Static.test_integration_has_no_write_method_subprocess_or_extra_environment_reads` fails at
`87f9353b`, `ef39e119` and `f28a97b8` (`providers.py` has a write method the rule does not allow). Fix or re-scope before landing.

## 2. Admission (added here)
`acc/pgadmit.py`: `AdmissionStore` opens an initialised database only (no DDL, pinned provenance digest and limits).
`admit()` runs the unchanged `claim` and `attempt` in one transaction. `runtime_grants` gives the migration role's SQL: no schema
rights, no delete, no spend updates, meta writes limited to the clock by row security, spend columns non-negative.
Not yet covered: the grants a full runner needs (`finish_attempt`, checkpoints, authorizations). Settling lowers `counted`, so decide
whether the runner may settle, or a separate reconciler does (8071276882 asks to retain reservations until independently reconciled).

## 3. Real-driver results (psycopg 3.3.11, disposable local PostgreSQL 16)
- Existing conformance suites: 48/48 with the real driver (`ACC_PG_DRIVER=psycopg`), and 48/48 with the old shim. First real run had
  15 failures, all traced to test-helper differences (output format, fault injection, error type); no adapter change was needed.
- New `tests/test_pgadmit.py`, 12/12, 10 repeats without failure or warning: one admission; over budget leaves no claim; concurrent processes
  admit one; process death before/after commit; uncertain commit; backend killed at commit; expiry, wrong database, looser limits;
  privilege denials; TLS `verify-full` rejects wrong authority, wrong host name and plaintext.
- **Known gap, tested on purpose:** after the database is restored from a copy, `AdmissionStore` admits the same job again.
- Full suite with system Python: 649 run, 1 failure (the existing defect above), 13 skipped (the 12 new tests are UNRUN without psycopg).
- Not tested: Railway, its TLS certificate, a real witness, a real provider, the Runner over `AdmissionStore`.

Lock for review (not added as a dependency file): `psycopg==3.3.11` sha256 `df7bcaeacddfe33dd05bf8d83b1ea575af3a1f79346f6a675f5f78d32eccc94e`,
`psycopg-binary==3.3.11` (cp313 manylinux x86_64) sha256 `d641d30966b584e9569cb9b05caa15d00d5555e976adef2235e6cbd3f4b573ee`.

## 4. Rollback anchor
The database cannot prove it was not rewound. Reuse `WitnessedPgStore` and `GitHubWitness` with a **second witness**: its own GitHub App,
branch and two rulesets, so the runtime never holds App C. Needed: branch/App made configurable, the real transport accepted, a
witnessed one-step admission. This needs a new App credential. A restore-quarantine procedure alone does not detect anything.

## 5. Runtime: private Railway or GitHub Actions
| | Private coordinator on Railway | GitHub Actions (as now) |
|---|---|---|
| Database exposure | private network only | public TCP proxy, `verify-full` or `verify-ca` |
| Provider keys | Anthropic and OpenAI keys must be entered in Railway. GitHub secrets cannot be read back | already in `acc-trusted` |
| Candidate tests | need a separate credential-free runner | a job with `permissions: {}` and no secrets |
| Waiting, restart | long-running service | job time limits; restart from the database |

Recommendation: private Railway coordinator, with candidate tests in a credential-free Actions job, **if** the owner can supply both
existing keys without rotating them. If not, stay on Actions with a public, certificate-verified endpoint, which needs explicit approval.
Unverified: whether Railway's PostgreSQL certificate matches its proxy host name (if not, `verify-full` fails there).

## 6. Hosting estimate (Railway: RAM $10/GB-month, CPU $20/vCPU-month, volume $0.15/GB-month, egress $0.05/GB)
| Per month | Idle (assumed usage) | Continuous at caps |
|---|---|---|
| PostgreSQL, 0.5 vCPU / 512 MB, 1-5 GB volume | about $2 | about $16 |
| Coordinator, 0.25 vCPU / 250 MB (Railway option) | about $1 | about $8 |
| **Total** | **about $3** | **about $24** |

Egress is assumed under 1 GB. Idle figures are estimates, not measurements. Workspace now: $133.17 billed, $166.28 projected, $200 hard
limit (about $34 headroom, period ends Dec 31). API spend for the job is separate and governed by issue #6 and the existing key caps.

## 7. Remaining tasks, in dependency order
1. Fix the static-test defect. (offline)
2. Runner integration: supervisor planning round and guidance answer/resume. (offline; tests: real round trip over fakes, round limits)
3. Sandbox evaluator, GitHub writer transport, check publisher, poster, cancel/status. (offline; tests: existing broker/gate negatives against real transports with fake servers)
4. Store: runner grants, migration script, settlement decision. (real-driver tests)
5. Real second-witness wiring. (offline; tests: restore, rewind, lost race, outage)
6. Entrypoint and activation wiring replacing the deny gate, reviewed on its own. (negative tests: deny without every prerequisite)
7. Protected integration PR to main of the exact accepted files plus 1-6, with a new gate template and writer redeploy.
8. Owner authorizations (below), provisioning, migration, read-only verification.
9. Fresh price, key-scope and spend check; then the one end-to-end dashboard job. Phase 2 only after full acceptance.

## 8. Blockers and decisions
- Can the owner put the existing Anthropic and OpenAI keys into Railway? This picks the runtime.
- New resources: PostgreSQL and volume; coordinator service or public endpoint; database credentials (migration and runtime); second
  witness App, branch and rulesets; `psycopg`; writer redeploys. None is authorized yet.
- Provider limits in issue #6 ($1 OpenAI hard limit, 15c/25c reviewer ceilings, $5 Claude workspace cap) may be too small for a full
  job with revisions; this needs a priced job estimate before step 9. The Claude test key was noted as expiring 30 days after Dec 18.
