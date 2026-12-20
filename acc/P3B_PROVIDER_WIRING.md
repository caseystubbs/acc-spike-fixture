# P3B: provider wiring (offline, fail-closed)

Base: accepted PR 29 head 87f9353b8076a485fdbc579ec414be7b6c8babef. Nothing here is deployed or called live.

* `acc/assembly.py` `build_runner` constructs the reviewed `Runner` with `ManagedAgentsDeveloper`, `ManagedAgentsHttp`
  (wrapped by `GuardedTransport` inside the runner) and `OpenAIReviewer`. No runner logic changed. No entrypoint calls it.
* `integration/snapshot.py`: the developer's source is the exact base commit read through the read-only GitHub transport;
  every blob is verified against its git object id; symlinks/submodules/truncation/paths outside a strict set fail;
  deterministic tar (same base, same digest); secret and binary files refuse the build; digest recorded per job.
* `integration/providers.py`: Files API upload (multipart, bounded), `usage_cents` (provider `usage.list_cost`, integer
  string, USD only, malformed = error never zero), `set_budget`, and the developer cost model: the session budget is clamped
  to the runner's develop reserve and raised per revision by the revise reserve (read first, fail before sending if the read
  fails). The runner is told the enforced cap, an upper bound. `reconcile(session)` returns the provider's actual cost.
  The actual figure is not fed back into the ledger: that needs a runner change, left for review.
* Credentials: names only, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` (as in the accepted spike workflow and issue 6).
  `keys_from(mapping)` refuses if any approval-role or GitHub credential is present or a key is missing or the two are equal.
* Fail-closed: the runner gate and each adapter gate deny in production; a test builds the production runner and shows a
  started job sends zero provider requests.
* Unverified against the live API (documented only): the `file` session resource shape and archive extraction at the mount
  path (the snapshot is a tar), budget update semantics, `usage.list_cost` on session retrieve.
