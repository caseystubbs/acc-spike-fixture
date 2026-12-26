# First automated job: offline, deny-only conformance

Status: code and tests only. Nothing imports `acc/pilot.py`; the coordinator is unchanged; every effect stays denied.

## The fixture job
Add `fixture/README.md` containing exactly `ACC first job: fixture line.`; no other path is allowed. The expected patch and its
digest are pinned in `tests/test_pilot.py` and pass the real candidate check. **It is not produced by a run:** the developer
start is denied, so no artifact, evidence, review or pull request exists.

## Path exercised
owner command (`intake`) -> `ASSIGNED` record -> `dispatch.queued` (brief re-validated) -> `job-<issue>` -> claim and lease ->
reservation (60 developer + 20 settle) -> run permit -> the production gate -> `LIVE_DISABLED` -> both reservations closed at
zero -> final report (delivery `DISABLED`).

## Wiring
`PilotRunner` replaces only the developer port: permit first, then the runner's own denying gate. This differs from the plan in
`STOP_AUTHORITY.md` (no change to `runner.py`; the cost includes the settle reservation). That brief also predates this base:
its references to `acc-state` recovery describe #45, which is held and not part of this branch.

## Observed behaviour to decide on before any live design
- A missing or invalid permit ends the job `PAUSED`, which is terminal. A retry needs a new issue. The permit line
  (`request_line`) must therefore be shown and answered **before** dispatch; nothing publishes it yet.
- A cancel that lands during the permit read is recorded, but the job ends `PAUSED LIVE_DISABLED`: the gate answers first.
- The checks at the moment of sending (health, second permit read) are **not reachable** while the gate denies. They are covered
  only by the permit component's own tests and by `health()` called directly.
- One pilot job per process. A second job needs a new process.
- The GitHub in these tests is a fake: comment shapes, app attribution and pagination are not proven against the real API.

## Still required on the eventual integration head
A genuine independent app-pinned gate; a reviewed stop authority and restart/restore design; secured artifacts; current scoped
credentials with verified provider-side limits; a proven single instance; and Casey's direct authorization.

    ACC_PG_DRIVER=psycopg python -B -m unittest tests.test_pilot
