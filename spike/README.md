# ACC feasibility spike (throwaway)

Secrets (repo): `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ACC_APP_ID`, `ACC_APP_PRIVATE_KEY`.
App needs repo permissions contents/pull-requests write, checks write; installed on this repo only.
Import `ruleset-main-basic.json` (Settings > Rules > Rulesets > Import) BEFORE running t0/t1/t5.

Trigger: Actions > spike > Run workflow (input `test`), or push to a `claude/**` branch whose
head commit message contains `[spike:t0]`, `[spike:t1]`, `[spike:t3]`, `[spike:t4]` or `[spike:t5]`
(no tag = nothing runs). Runs are serialized (`concurrency: spike`). workflow_dispatch needs this
workflow on `main`; the push trigger works from the branch.

| test | proves |
|---|---|
| t0 | App token is down-scoped; main ruleset active; worker cannot push main or add workflow files; can push+delete a normal branch. No model calls. |
| t1 | Managed Agents (Sonnet 5.5, limited network, 100c budget) can branch/commit/push via mounted repo; script opens PR; usage/cost readable; cleanup. |
| t3 | 20c budget halts the session with stop_reason `budget_reached`, cost <= 30c. |
| t4 | Reviewer (strict JSON) gives REVISE on buggy diff and APPROVE on fixed; token cost computed at $2/$0.10/$10 per MTok. |
| t5 | A gate-app check run is bound to one head SHA; a new worker commit has no `acc/gate` check. Reports `app.id`, `mergeable_state`. |

Order: t0, t4, t3, t1, t5 (t5 needs the open PR from t1). Results: step summary + artifact `result-<test>`.
Delete test branches/PR afterwards. Expected spend: t1 <= $1, t3 <= ~$0.30, t4 < $0.05.
