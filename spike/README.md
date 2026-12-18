# ACC feasibility spike (throwaway)

Secrets live ONLY in environment `acc-trusted` (deployment branches: `main` only), never at repo level:
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ACC_APP_ID`, `ACC_APP_PRIVATE_KEY`.
The ruleset on `main` must also require status check `acc/gate` with the App as its source.
App needs repo permissions contents/pull-requests write, checks write; installed on this repo only.
Import `ruleset-main-basic.json` (Settings > Rules > Rulesets > Import) BEFORE running t0/t1/t5.

Trigger (always runs the copy on `main`): Actions > spike > Run workflow on `main`, or the repo owner
comments `/spike t0` (t1, t3, t4, t5) on any issue. There is no push or pull_request trigger, so code on a
worker-pushed branch never runs with secrets. Runs are serialized (`concurrency: spike`).

| test | proves |
|---|---|
| t0 | Secrets reachable only from `main` via `acc-trusted`; worker cannot start workflows, post `acc/gate`, or merge its own PR; App token is down-scoped; main ruleset active; worker cannot push main or add workflow files; can push+delete a normal branch. No model calls. |
| t1 | Managed Agents (Sonnet 5.5, limited network, 100c budget) can branch/commit/push via mounted repo; script opens PR; usage/cost readable; cleanup. |
| t3 | 20c budget halts the session with stop_reason `budget_reached`, cost <= 30c. |
| t4 | Reviewer (strict JSON) gives REVISE on buggy diff and APPROVE on fixed; token cost computed at $2/$0.10/$10 per MTok. |
| t5 | A gate-app check run is bound to one head SHA; a new worker commit has no `acc/gate` check. Reports `app.id`, `mergeable_state`. |

t0 fails closed: after its `acc/gate` bootstrap marker it stops with outcome `setup-required` (no worker push,
PR or merge attempt) unless every prerequisite passed: App-pinned `acc/gate` rule, `main`-only environment,
main ruleset, trusted trigger. The secret-bearing t0 job runs only after `t0-nosecrets` succeeds. Run the
negative tests only once the required rule is active, and no paid test (t1, t3, t4) until both t0 jobs pass.

t5's automatic `acc/gate` success is a controlled simulation on the isolated README change only, not a real
reviewer. A real approval must name one reviewed, exact candidate SHA.

Order: t0, t4, t3, t1, t5 (t5 needs the open PR from t1). Results: step summary + artifact `result-<test>`.
Delete test branches/PR afterwards. Expected spend: t1 <= $1, t3 <= ~$0.30, t4 < $0.05.
