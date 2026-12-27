# Project Dashboard (issues #58 and #61)

A read-only page showing what development jobs are doing, on your own computer or as a hosted service. It has no buttons that
change anything, writes nothing to GitHub and uses only the Python 3 standard library.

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

Invented projects through the real discovery code (TEST DATA):

```bash
python3 -m dashboard.server --fixture-discovery dashboard/fixtures/discovery.json
```

## What it shows: `DASHBOARD_MODE`
| Value | Shows | Settings needed |
|---|---|---|
| unset or `tracked` (default) | the jobs in `jobs.json`; hosted, issue #58 only | none |
| `public` | recent agent work in the owner's public repositories, read without a credential | `DASHBOARD_OWNER` |
| `private` | the owner's public and private repositories that the token covers, behind a password | `DASHBOARD_OWNER`, `DASHBOARD_GITHUB_TOKEN`, `DASHBOARD_ACCESS_KEY` |

Anything missing, extra or malformed stops the server at start. **Choosing `public` or `private` is Casey's decision.**

### Private mode setup (only after Casey decides)
1. Casey creates a **fine-grained** GitHub token: resource owner their own account, only the repositories to show,
   permissions **Issues: read** and **Pull requests: read** (Metadata: read is added by GitHub). No write permission. Give it
   an expiry date. The server cannot check what a token is allowed to do, so this step is what makes it read-only.
2. Generate a random password of at least 24 characters in a password manager.
3. Casey enters both directly into the Railway service's variables, as sealed variables, with `DASHBOARD_MODE=private` and
   `DASHBOARD_OWNER`. Never paste them into chat, an issue or a file.
4. Open the page over HTTPS; the browser asks for a user name (anything) and the password.

Every page and data request needs the password; only `/healthz` does not. The token stays in the server, is sent only to
`api.github.com`, and the browser never receives it. To withdraw access, revoke the token: the page drops the data on its
next read. To go back, remove the four variables and redeploy.

### How discovery decides
- Repositories: the owner's, not forks, not archived, pushed in the last 14 days or with open items. In `public` mode
  GitHub must also say each one is public. At most 5 (`public`) or 30 (`private`), most recently pushed first.
- **Every active project is listed**, with or without tasks: the owner's, not a fork or archived, pushed in the last 14
  days or with open issues or pull requests. One with nothing to show says **No verified recent agent activity**; one that
  was not read says **Unknown**. The page counts how many were found, are active, were read, partly read or not read, and
  warns when a limit or failure makes coverage incomplete. Activity is counted before the 200-task display limit, and a
  project whose tasks the limit cuts says so. A project that is no longer active loses its cached rows; rows kept from an
  earlier read are counted separately. A project GitHub refuses to show is counted but not named. Only
  repositories the credential can list are counted at all.
- Items: updated in the last 14 days **and** posted or commented on by the Claude or ChatGPT GitHub app for the owner, or
  carrying a status entry. Text, branch names and the shared account never identify an agent.
- An issue and its pull request (named by a status entry on either, or by "Closes #n" in the owner's PR) are one row.
- Every row shows its last observed event and when. Events are openings, comments, reviews and merges by the owner or a
  collaborator. Commits are not read as events.
- A status entry on the issue or its pull request sets the stage. Without one, GitHub's own record does: **Changes
  requested**, **Approved on GitHub**, **Reviewed**, **In review**, **Draft PR**, **PR open**, or **Open** (no pull
  request). Verdicts count only for the current head; a dismissed review cancels what that account said before. A current-head
  verdict newer than a status entry replaces it. GitHub does not record which app wrote a review, so the reviewer's agent
  is not verified. Review text is never read for meaning.
- Reviews are read for one open pull request per task, at most 2 per project (`public`) or 10 (`private`); the rest say so.
- "Building" is what was last reported, not proof that a session is running.
- Anything left out or unreadable is said on the page.
- **Nothing stays on screen that is no longer known to be visible.** If the project list cannot be read for any reason, the
  page is cleared. A project that leaves the list, or answers 403, 404, 410 or 451, is removed at once. Only a temporary
  failure on a project still in the list keeps its last rows, marked out of date. A refused sign-in clears the browser page.
- Without a token GitHub allows 60 reads an hour, so `public` mode refreshes about every 10 to 40 minutes. A rate limit
  on the project list itself leaves the page empty until reading resumes.

## Hosted service (Railway, project "Agent Control Center", environment `acc-test`)
Read-only. The default mode needs no variables, secrets, volume, database or dependencies.

**Releasing this version to the existing `acc-dashboard` service:** deploy the merged `main` commit; change nothing else.
It keeps showing issue #58 until Casey chooses a mode. Check `/healthz`, then that the page shows job 58. For `public` mode
add `DASHBOARD_MODE=public` and `DASHBOARD_OWNER`, redeploy, and check the listed projects are all public ones.

For a first-time setup:

1. After this is on `main`, create **one new** service from `caseystubbs/acc-spike-fixture`, branch `main`. Leave the other
   services as they are.
2. In its settings set the config file to `/dashboard/railway.json` (it names the Dockerfile, start command and health check).
3. Deploy, generate a Railway domain for it, then **redeploy** so the service receives `RAILWAY_PUBLIC_DOMAIN`. Until then
   only `/healthz` answers; every page returns 403.
4. Check: `https://<domain>/healthz` says `ok`; the page shows job 58 with a recent "Last successful data" and no
   "Out of date" banner.

To take it down, remove that one service's domain or delete the service; nothing else depends on it.

In hosted mode the server listens on `0.0.0.0:$PORT`, answers only for its own domain (and Railway's health check on
`/healthz`), shows issue #58 only in the default mode, refuses test data, and visitors cannot force a GitHub read. A custom domain would need
a code change. GitHub's keyless limit is per network address, and Railway addresses are shared, so others can use it up;
the page then says it is out of date and keeps the last good data.

## Tracked jobs
Used by the default mode. `jobs.json` lists the issue numbers. Each job is one issue in `caseystubbs/acc-spike-fixture`.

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
- In the default mode, times are when the entry was posted, and merge or deployment state is not shown. Deployment state is
  never shown in any mode.
