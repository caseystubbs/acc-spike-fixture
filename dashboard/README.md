# Project Dashboard (issue #58)

A read-only page showing what each tracked development job is doing, on your own computer or as a hosted service. It has no buttons that
change anything, stores no key, writes nothing to GitHub and uses only the Python 3 standard library.

## Preview
From the repository root:

```bash
python3 -m dashboard.server
```
Then open http://127.0.0.1:8058/. Stop it with Ctrl+C. `--port` picks another port.

Invented example jobs, clearly labelled TEST DATA, without reading GitHub:

```bash
python3 -m dashboard.server --fixture dashboard/fixtures/demo.json
```

## Hosted service (Railway, project "Agent Control Center", environment `acc-test`)
Public and read-only. No variables, secrets, volume, database or dependencies to add.

1. After this is on `main`, create **one new** service from `caseystubbs/acc-spike-fixture`, branch `main`. Leave the other
   services as they are.
2. In its settings set the config file to `/dashboard/railway.json` (it names the Dockerfile, start command and health check).
3. Deploy, generate a Railway domain for it, then **redeploy** so the service receives `RAILWAY_PUBLIC_DOMAIN`. Until then
   only `/healthz` answers; every page returns 403.
4. Check: `https://<domain>/healthz` says `ok`; the page shows job 58 with a recent "Last successful data" and no
   "Out of date" banner.

To take it down, remove that one service's domain or delete the service; nothing else depends on it.

In hosted mode the server listens on `0.0.0.0:$PORT`, answers only for its own domain (and Railway's health check on
`/healthz`), shows issue #58 only, refuses test data, and visitors cannot force a GitHub read. A custom domain would need
a code change. GitHub's keyless limit is per network address, and Railway addresses are shared, so others can use it up;
the page then says it is out of date and keeps the last good data.

## Tracked jobs
`jobs.json` lists the issue numbers. Each job is one issue in `caseystubbs/acc-spike-fixture`.

## Status entry
Post a comment on the job's issue whose **first line** is:

```
DASHBOARD-STATUS-V1 {"job":58,"stage":"In review","owner":"ChatGPT","next":"Review PR","pr":59,"head":"<full 40-character SHA>"}
```
All six keys are required. `pr` and `head` may be `null`.

| Key | Values |
|---|---|
| `stage` | Queued, Building, In review, Changes requested, Approved, Completed, Blocked |
| `owner` | Claude, ChatGPT, Casey, none |
| `next` | one short line, shown on the page (cut at 160 characters) |

Rules the page applies:
- The newest entry counts. If it is unreadable the job shows **Unknown**; an older entry is not used instead.
- Only comments by `caseystubbs` count, typed by hand or posted through the Claude or ChatGPT app.
- **Approved** and **Completed** count only when posted through the ChatGPT app, unedited, with the `pr` and its exact `head`.
- A push after an approval puts the job back to **In review** until the new head is accepted.
- No other comment text is shown.

Counts: **Awaiting review** is In review, **Completed** is Completed, **Active** is every other known stage (Approved
included). Unknown jobs are counted separately, never as completed.

## How fresh it is
The page asks the local server every 60 seconds. Without a key GitHub allows 60 reads an hour, and one job takes three, so
GitHub is then read about every 4 minutes. **Refresh** (local preview only) reads sooner, at most every 30 seconds; pressing it often can use up
the hour, and the page then says so and keeps the last good data.

## Limits
- Both agents and Casey share one GitHub account. The app recorded on a comment separates them; anyone holding the account's
  own access could still post as Casey or the builder, and those can never approve.
- Times are when the entry was posted. Nothing is inferred from elapsed time, and merge or deployment state is not shown.
