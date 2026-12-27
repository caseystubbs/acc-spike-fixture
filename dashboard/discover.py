"""Finds recent agent work across one owner's repositories. Everything read is untrusted display data.

An item is listed only when GitHub records that the Claude or ChatGPT app posted it or commented on it for the owner, or
when it carries a structured status entry. Text, branch names and the shared account never identify an agent.
"""
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from dashboard.github import FetchError
from dashboard.status import (ACCEPTANCE, BUILDER_APP, MARKER, REVIEWER_APP, SECRET, Invalid, latest_entry, row, trusted)

AGENTS = {BUILDER_APP: "Claude", REVIEWER_APP: "ChatGPT"}
INSIDERS = ("OWNER", "MEMBER", "COLLABORATOR")
VERDICTS = ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
WINDOW_DAYS, QUIET_DAYS = 14, 3
NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
OWNER_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
CLOSES = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|implements)\s+#(\d{1,7})\b", re.IGNORECASE)
MAX_REPOS = {False: 5, True: 30}                          # by mode: keyless reads are scarce
MAX_REVIEWED = {False: 2, True: 10}                       # open pull requests per project whose reviews are read
MAX_PAGES, MAX_LIST_PAGES, MAX_ROWS = 2, 3, 200


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def pages(client, path, limit, stop=None):
    """(items, complete). `path` already has a query string."""
    items = []
    for page in range(1, limit + 1):
        got = client.get(f"{path}&per_page=100&page={page}")
        if not isinstance(got, list):
            raise FetchError("GitHub sent an unexpected answer.")
        items += [x for x in got if isinstance(x, dict)]
        if len(got) < 100 or (stop and got and stop(got[-1])):
            return items, True
    return items, False


def repositories(client, owner, private, cutoff):
    """(eligible names, every verified name, list complete). A repository that is not positively public is left out.

    Eligible: verified, pushed inside the window or with open issues or pull requests. Most recently pushed first.
    """
    path = "/user/repos?affiliation=owner&sort=pushed" if private else f"/users/{owner}/repos?type=owner&sort=pushed"
    listed, complete = pages(client, path, MAX_LIST_PAGES)
    verified = []
    for r in listed:
        name = r.get("name")
        if (not isinstance(name, str) or not NAME.fullmatch(name) or name in (".", "..")
                or str((r.get("owner") or {}).get("login", "")).lower() != owner.lower()
                or r.get("fork") is not False or r.get("archived") is not False or r.get("disabled") is True):
            continue
        if not private and not (r.get("private") is False and r.get("visibility") == "public"):
            continue
        verified.append(r)
    eligible = [r for r in verified
                if str(r.get("pushed_at") or "") >= cutoff or (r.get("open_issues_count") or 0) > 0]
    eligible.sort(key=lambda r: str(r.get("pushed_at") or ""), reverse=True)
    return list(dict.fromkeys(r["name"] for r in eligible)), {r["name"] for r in verified}, complete


def agent_of(item, owner):
    """The agent GitHub attributes this post to, or None. Only posts made for the owner count."""
    if (item.get("user") or {}).get("login") != owner:
        return None
    return AGENTS.get((item.get("performed_via_github_app") or {}).get("id"))


def insider(item, owner):
    """Posted by the owner or someone GitHub records as belonging to the repository. Outsiders are not evidence."""
    return (item.get("user") or {}).get("login") == owner or item.get("author_association") in INSIDERS


def head_of(pull):
    return (pull.get("head") or {}).get("sha")


def verdict(pull, reviews):
    """(stage, explanation, the review it rests on or None) from what GitHub records about an open pull request."""
    head = head_of(pull)
    reviews = sorted(reviews, key=lambda r: str(r.get("submitted_at") or ""))
    standing = {}                                   # per account: its newest verdict; a dismissal cancels what preceded it
    for r in reviews:
        if r.get("state") in VERDICTS:
            standing[(r.get("user") or {}).get("login")] = r
    for state, stage, now, old in (
            ("CHANGES_REQUESTED", "Changes requested", "A review of the current head requests changes.",
             "New commits since changes were requested."),
            ("APPROVED", "Approved on GitHub", "A review approves the current head.", "The approval is for an older head.")):
        found = [r for r in standing.values() if r.get("state") == state]
        current = [r for r in found if head and r.get("commit_id") == head]
        if current:
            return stage, now, current[-1]
        if found:
            return "In review", old, None
    comments = [r for r in reviews if r.get("state") == "COMMENTED"]
    current = [r for r in comments if head and r.get("commit_id") == head]
    if current:
        return "Reviewed", "The current head was reviewed without an approval or change request.", current[-1]
    if comments:
        return "In review", "New commits since the last review.", None
    if pull.get("draft") is True:
        return "Draft PR", "A draft pull request is open.", None
    if pull.get("requested_reviewers") or pull.get("requested_teams"):
        return "In review", "A review has been requested.", None
    dismissed = any(r.get("state") == "DISMISSED" for r in reviews)
    return "PR open", "A review was dismissed." if dismissed else "No current review is recorded.", None


def events(number, item, standalone, prs, items, pulls, threads, reviews, owner):
    """[(time, what happened, agent or None)] for one task. Fixed wording: nothing is taken from anyone's text."""
    found = []

    def add(when, what, source):
        if isinstance(when, str) and when:
            agent = agent_of(source, owner)
            found.append((when, f"{what} by {agent or 'an unverified author'}", agent))

    if not standalone and insider(item, owner):
        add(item.get("created_at"), f"Issue #{number} opened", item)
    for p in prs:
        if insider(pulls[p], owner):
            add(pulls[p].get("created_at"), f"PR #{p} opened", items.get(p) or pulls[p])
        if pulls[p].get("merged_at"):
            found.append((str(pulls[p]["merged_at"]), f"PR #{p} merged", None))
    for n in sorted({number, *prs}):
        for c in threads.get(n, []):
            if insider(c, owner):
                add(c.get("created_at"), f"Comment on #{n}", c)
    for pr, listed in reviews.items():
        words = {"APPROVED": "approval", "CHANGES_REQUESTED": "change request", "COMMENTED": "review",
                 "DISMISSED": "review, since dismissed,"}
        for r in listed:
            if r.get("state") in words:
                add(r.get("submitted_at"), f"PR #{pr} {words[r['state']]}", r)
    return sorted(found, key=lambda e: e[0])


def project(client, owner, name, cutoff, now, private):
    """(rows, warnings, unattributed) for one repository."""
    full = f"{owner}/{name}"
    base = f"/repos/{full}"
    items, all_items = pages(client, f"{base}/issues?state=all&sort=updated&direction=desc&since={cutoff}", MAX_PAGES)
    comments, all_comments = pages(client, f"{base}/issues/comments?sort=updated&direction=desc&since={cutoff}", MAX_PAGES + 1)
    pulls, all_pulls = pages(client, f"{base}/pulls?state=all&sort=updated&direction=desc", MAX_PAGES,
                             stop=lambda p: str(p.get("updated_at") or "") < cutoff)
    warnings = [] if all_items and all_comments and all_pulls else ["A busy project was read only in part."]
    items = {i["number"]: i for i in items if type(i.get("number")) is int}
    pulls = {p["number"]: p for p in pulls if type(p.get("number")) is int}
    threads = {}
    for c in comments:
        tail = str(c.get("issue_url") or "").rsplit("/", 1)[-1]
        if tail.isdigit():
            threads.setdefault(int(tail), []).append(c)

    def entry_of(number, also=()):
        try:
            return latest_entry(threads.get(number, []), number, owner, also)[0]
        except Invalid:
            return None

    linked, used = {}, set()
    issues = [n for n, i in items.items() if "pull_request" not in i]
    for number in sorted(issues):                          # a pull request recorded on the issue first
        entry = entry_of(number)
        if entry and entry["pr"] in pulls and entry["pr"] not in used:
            linked.setdefault(number, []).append(entry["pr"])
            used.add(entry["pr"])
    for pr in sorted(set(pulls) - used):                   # then a status entry on the pull request naming the issue
        entry = entry_of(pr, issues)
        if entry and entry["pr"] == pr and entry["job"] in issues:
            linked.setdefault(entry["job"], []).append(pr)
            used.add(pr)
    for pr, pull in sorted(pulls.items()):                 # then GitHub's closing words, from the owner's own PRs
        if pr in used or (pull.get("user") or {}).get("login") != owner:
            continue
        for match in CLOSES.finditer(str(pull.get("body") or "")):
            number = int(match.group(1))
            if number in issues:
                linked.setdefault(number, []).append(pr)
                used.add(pr)
                break

    tasks, unattributed = [], 0
    for number in set(issues) | (set(pulls) - used):
        standalone = number not in items or "pull_request" in items[number]
        prs = [number] if standalone and number in pulls else linked.get(number, [])
        if standalone and number not in pulls:
            continue
        item = items.get(number) or pulls[number]
        updated = max([str(item.get("updated_at") or "")] + [str(pulls[p].get("updated_at") or "") for p in prs])
        if updated < cutoff:
            continue
        posts = [item] + [items[p] for p in prs if p in items and p != number]   # the issue form names the app
        for n in {number, *prs}:
            posts += threads.get(n, [])
        marked = any(trusted(c, owner) and str(c.get("body") or "").startswith(MARKER)
                     for n in {number, *prs} for c in threads.get(n, []))
        if not marked and not any(agent_of(p, owner) for p in posts):
            unattributed += 1
            continue
        tasks.append((updated, number, item, standalone, prs, marked))

    rows, budget = [], MAX_REVIEWED[private]
    for updated, number, item, standalone, prs, marked in sorted(tasks, key=lambda t: (not t[5], t[:2]), reverse=True):   # no status entry first
        thread = [c for n in sorted({number, *prs}) for c in threads.get(n, [])]
        try:
            entry = latest_entry(thread, number, owner, prs)[0]
        except Invalid:
            entry = None
        open_prs = [p for p in prs if pulls[p].get("state") == "open"]
        merged = [p for p in prs if pulls[p].get("merged_at")]
        primary = entry["pr"] if entry and entry["pr"] in prs else max(open_prs or merged or prs, default=None)
        reviews, unread = {}, None
        if primary in open_prs:
            if budget:
                budget -= 1
                listed, complete = pages(client, f"{base}/pulls/{primary}/reviews?sort=asc", MAX_PAGES)
                if complete:
                    reviews[primary] = [r for r in listed if insider(r, owner)]
                else:
                    unread = "Too many reviews to read; no review verdict is shown."
            else:
                unread = "Reviews were not read (limit reached)."
        happened = events(number, item, standalone, prs, items, pulls, threads, reviews, owner)
        built = one(full, owner, number, item, standalone, prs, pulls, thread, entry, primary, marked, reviews, now, updated)
        if not built:
            continue
        if unread:
            built["note"] = " ".join(filter(None, [built["note"], unread]))
        agents = [a for _, _, a in happened if a]
        built.update(project=name, agent=agents[-1] if agents else None, event=None)
        if happened:
            built.update(updated=happened[-1][0], event=f"Last event: {happened[-1][1]}.")
        rows.append(built)
    if any(r["note"] and ("Reviews were not read" in r["note"] or "Too many reviews" in r["note"]) for r in rows):
        warnings.append("Some pull request reviews were not read.")
    return rows, warnings, unattributed


def one(full, owner, number, item, standalone, prs, pulls, thread, entry, primary, marked, reviews, now, updated):
    """One task's row, or None if it is finished without anything to show."""
    open_prs = [p for p in prs if pulls[p].get("state") == "open"]
    pull = pulls.get(entry["pr"]) if entry and entry["pr"] else None
    out = row(number, item, thread, pull, full, owner, prs)
    stamp = out["updated"]                                  # when the status entry used was posted
    notes = [out["note"]] if out["note"] else []
    if primary is not None and out["pr"] is None:
        out.update(pr=primary, pr_url=f"https://github.com/{full}/pull/{primary}", head=head_of(pulls[primary]))
    state = item.get("state")
    if standalone:
        out["issue_url"] = f"https://github.com/{full}/pull/{number}"
    if primary in open_prs and primary in reviews:
        stage, why, review = verdict(pulls[primary], reviews[primary])
        newer = bool(review and stamp and stage in ("Changes requested", "Approved on GitHub")
                     and str(review.get("submitted_at") or "") > stamp
                     and not (stage == "Approved on GitHub" and out["stage"] in ACCEPTANCE))     # never a step back
        if not marked or newer:
            out.update(stage=stage, owner="Not recorded", next=why)
            if newer:
                notes = ["A later GitHub review replaces the status entry."]
            if review and not agent_of(review, owner):
                notes.append("The reviewer's agent identity is not verified.")
        elif any(r.get("state") == "DISMISSED" for r in reviews[primary]):
            notes.append("A review was dismissed; this status entry may be out of date.")
    elif not marked:
        if open_prs:
            out.update(stage="PR open", owner="Not recorded", next="Its reviews were not read.")
        else:
            out.update(stage="Open", owner="Not recorded", next="Open with no open pull request seen.")
    finished = primary is not None and pulls[primary].get("merged_at") and not open_prs
    if finished:
        if entry and entry["stage"] in ACCEPTANCE and entry["head"] != head_of(pulls[primary]):
            notes = ["Merged at a head that was not the approved one."]
        elif marked and out["stage"] not in ("Completed", "Unknown"):
            notes = [f"Last recorded status was {out['stage']}."]
        out.update(stage="Merged", owner="none", next="Merged on GitHub.")
    elif state == "closed":
        if out["stage"] != "Completed":
            return None
    elif item.get("state_reason") == "reopened" and out["stage"] in ACCEPTANCE:
        notes.append(f"Reopened; the recorded '{out['stage']}' may be out of date.")
        out.update(stage="Unknown", owner="Unknown")
    elif primary is not None and pulls[primary].get("state") == "closed":
        notes.append(f"PR #{primary} was closed without merging.")
    if out["stage"] not in ("Merged", "Completed"):
        if out["stage"] == "Building":
            notes.append("Last reported building. This does not show that a session is running now.")
        quiet = (now - _time(updated, now)).days
        if quiet >= QUIET_DAYS:
            notes.append(f"No activity for {quiet} days.")
    out["note"] = " ".join(notes) or None
    out["updated"] = updated or out["updated"]
    return out


def _time(text, fallback):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return fallback


def shown(name):
    return "(hidden)" if SECRET.search(name) else name


def discover(client, owner, private, now_seconds, cache):
    """(rows, warnings). `cache` holds the last rows; anything no longer known to be allowed is removed from it at once.

    `cache.clear()` empties it and `cache.keep(test)` drops the projects that fail the test, so a later failure in the
    same read cannot bring them back. `cache.publish(inventory, coverage)` records which eligible projects were covered,
    also when the read stops early.
    """
    now = datetime.fromtimestamp(now_seconds, timezone.utc)
    cutoff = iso(now - timedelta(days=WINDOW_DAYS))
    try:
        eligible, verified, complete = repositories(client, owner, private, cutoff)
    except Exception:
        cache.clear()                               # without the list, no project is known to be visible any more
        raise
    cache.keep(set(eligible).__contains__)          # visible but no longer active is not current coverage either
    names, cap = eligible[:MAX_REPOS[private]], MAX_REPOS[private]
    state = dict.fromkeys(eligible, "not read")
    reason = dict.fromkeys(eligible[cap:], "Over the number of projects read at once.")
    refused, warnings = set(), []
    if not complete:
        warnings.append("Coverage is incomplete: the repository list is longer than the dashboard reads.")
    if len(eligible) > cap:
        warnings.append(f"Coverage is incomplete: {len(eligible) - cap} eligible project(s) are over the limit and not read.")

    def publish(observed, displayed, earlier):
        """Per project: verified tasks found by this read, how many are displayed, and rows kept from an earlier one."""
        inventory = [{"name": shown(n), "state": state[n], "reason": reason.get(n), "observed": observed[n],
                      "shown": displayed[n], "earlier": earlier[n]}
                     for n in sorted(eligible, key=str.lower) if n not in refused]     # a refused project is not named
        states = list(state.values())
        cache.publish(inventory, {
            "found": len(verified), "list_complete": complete, "eligible": len(eligible), "read": states.count("read"),
            "partial": states.count("partial"), "not_read": states.count("not read"),
            "with_tasks": sum(1 for n in eligible if observed[n]), "with_earlier": sum(1 for n in eligible if earlier[n])})

    rows, failed, unattributed = [], 0, 0
    try:
        for name in names:
            try:
                found, notes, skipped = project(client, owner, name, cutoff, now, private)
            except FetchError as e:
                if e.lost:
                    cache.keep(lambda other: other != shown(name))
                    if e.status != 410:                # 410: a feature is switched off, the project is still visible
                        refused.add(name)
                if e.reset or e.denied:
                    raise
                failed += 1
                reason[name] = "GitHub refused to show it." if e.lost else "It could not be read."
                rows += [{**r, "project": name, "earlier": True, "note": "Out of date: this project could not be read."}
                         for r in (cache.rows or []) if r.get("project") == shown(name)]
                continue
            except Exception:  # noqa: BLE001  one malformed project does not hide the others
                cache.keep(lambda other: other != shown(name))
                reason[name] = "GitHub sent something unreadable."
                failed += 1
                continue
            state[name] = "partial" if notes else "read"
            rows += found
            unattributed += skipped
            warnings += [n for n in notes if n not in warnings]
    except FetchError:
        for name in names:                             # this attempt's results are discarded, so nothing counts as read
            state[name] = "not read"
            reason.setdefault(name, "Reading stopped before this refresh finished.")
        kept = Counter(r["project"] for r in cache.rows or [])         # nothing found now; these are from before
        publish(Counter(), Counter(), Counter({n: kept[shown(n)] for n in eligible}))
        raise
    if failed:
        warnings.append(f"{failed} project(s) could not be read.")
    if refused:
        warnings.append(f"{len(refused)} project(s) refused access and are not named.")
    if unattributed:
        warnings.append(f"{unattributed} recent item(s) with no recorded agent activity are not shown.")
    rows.sort(key=lambda r: str(r["updated"]), reverse=True)
    rows.sort(key=lambda r: r["project"].lower())
    fresh = [r for r in rows if not r.get("earlier")]                   # counted before the display limit cuts anything
    observed = Counter(r["project"] for r in fresh)
    if len(rows) > MAX_ROWS:
        warnings.append(f"Only the first {MAX_ROWS} of {len(rows)} tasks are shown; the totals above count only those.")
    rows = rows[:MAX_ROWS]
    publish(observed, Counter(r["project"] for r in rows if not r.get("earlier")),
            Counter(r["project"] for r in rows if r.get("earlier")))
    for r in rows:
        r["project"] = shown(r["project"])
    return rows, warnings
