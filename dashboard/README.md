# Project Dashboard (issue #58)

A read-only page showing what each tracked development job is doing. It runs on your own computer. It has no buttons that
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
GitHub is then read about every 4 minutes. **Refresh** reads sooner, at most every 30 seconds; pressing it often can use up
the hour, and the page then says so and keeps the last good data.

## Limits
- Both agents and Casey share one GitHub account. The app recorded on a comment separates them; anyone holding the account's
  own access could still post as Casey or the builder, and those can never approve.
- Times are when the entry was posted. Nothing is inferred from elapsed time, and merge or deployment state is not shown.
