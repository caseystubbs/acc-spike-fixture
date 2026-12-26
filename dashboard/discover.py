"""Finds recent agent work across one owner's repositories. Everything read is untrusted display data.

An item is listed only when GitHub records that the Claude or ChatGPT app posted it or commented on it for the owner, or
when it carries a structured status entry. Text, branch names and the shared account never identify an agent.
"""
import re
from datetime import datetime, timedelta, timezone

from dashboard.github import FetchError
from dashboard.status import (ACCEPTANCE, BUILDER_APP, MARKER, REVIEWER_APP, SECRET, Invalid, latest_entry, row, trusted)

AGENTS = {BUILDER_APP: "Claude", REVIEWER_APP: "ChatGPT"}
WINDOW_DAYS, QUIET_DAYS = 14, 3
NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
OWNER_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
CLOSES = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|implements)\s+#(\d{1,7})\b", re.IGNORECASE)
MAX_REPOS = {False: 5, True: 30}                          # by mode: keyless reads are scarce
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
    """(names to read, every verified name, warnings). A repository that is not positively public is left out."""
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
    wanted = [r for r in verified
              if str(r.get("pushed_at") or "") >= cutoff or (r.get("open_issues_count") or 0) > 0]
    wanted.sort(key=lambda r: str(r.get("pushed_at") or ""), reverse=True)
    warnings = [] if complete else ["The repository list is longer than the dashboard reads."]
    if len(wanted) > MAX_REPOS[private]:
        warnings.append(f"{len(wanted) - MAX_REPOS[private]} more active project(s) were not read.")
    return [r["name"] for r in wanted[:MAX_REPOS[private]]], {r["name"] for r in verified}, warnings


def agent_of(item, owner):
    """The agent GitHub attributes this post to, or None. Only posts made for the owner count."""
    if (item.get("user") or {}).get("login") != owner:
        return None
    return AGENTS.get((item.get("performed_via_github_app") or {}).get("id"))


def project(client, owner, name, cutoff, now):
    """(rows, warnings) for one repository."""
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

    def entry_of(number):
        try:
            return latest_entry(threads.get(number, []), number, owner)[0]
        except Invalid:
            return None

    linked, used = {}, set()
    issues = [n for n, i in items.items() if "pull_request" not in i]
    for number in sorted(issues):                          # a recorded pull request first
        entry = entry_of(number)
        if entry and entry["pr"] in pulls and entry["pr"] not in used:
            linked.setdefault(number, []).append(entry["pr"])
            used.add(entry["pr"])
    for pr, pull in sorted(pulls.items()):                 # then GitHub's closing words, from the owner's own PRs
        if pr in used or (pull.get("user") or {}).get("login") != owner:
            continue
        for match in CLOSES.finditer(str(pull.get("body") or "")):
            number = int(match.group(1))
            if number in issues:
                linked.setdefault(number, []).append(pr)
                used.add(pr)
                break

    rows, unattributed = [], 0
    for number in sorted(set(issues) | (set(pulls) - used)):
        standalone = number not in items or "pull_request" in items[number]
        prs = [number] if standalone and number in pulls else linked.get(number, [])
        if standalone and number not in pulls:
            continue
        item = items.get(number) or pulls[number]
        updated = max([str(item.get("updated_at") or "")] + [str(pulls[p].get("updated_at") or "") for p in prs])
        if updated < cutoff:
            continue
        posts = [item] + [items[p] for p in prs if p in items and p != number]   # the issue form names the app
        for n in [number] + prs:
            posts += threads.get(n, [])
        seen = [(str(p.get("created_at") or ""), agent_of(p, owner)) for p in posts if agent_of(p, owner)]
        marked = any(trusted(c, owner) and str(c.get("body") or "").startswith(MARKER) for c in threads.get(number, []))
        if not seen and not marked:
            unattributed += 1
            continue
        built = one(full, owner, number, item, standalone, prs, pulls, threads.get(number, []), entry_of(number), now, updated)
        if built:
            built.update(project=name, agent=max(seen)[1] if seen else None)
            rows.append(built)
    return rows, warnings, unattributed


def one(full, owner, number, item, standalone, prs, pulls, thread, entry, now, updated):
    """One task's row, or None if it is finished without anything to show."""
    open_prs = [p for p in prs if pulls[p].get("state") == "open"]
    merged = [p for p in prs if pulls[p].get("merged_at")]
    primary = entry["pr"] if entry and entry["pr"] in prs else max(open_prs or merged or prs, default=None)
    pull = pulls.get(entry["pr"]) if entry and entry["pr"] else None
    out = row(number, item, thread, pull, full, owner)
    if out["updated"] is None and not any(str(c.get("body") or "").startswith(MARKER) for c in thread):
        out["next"] = "No structured status in the last 14 days."
    notes = [out["note"]] if out["note"] else []
    if primary is not None and out["pr"] is None:
        out.update(pr=primary, pr_url=f"https://github.com/{full}/pull/{primary}",
                   head=(pulls[primary].get("head") or {}).get("sha"))
    state = item.get("state")
    if standalone:
        out["issue_url"] = f"https://github.com/{full}/pull/{number}"
    finished = primary is not None and pulls[primary].get("merged_at") and not open_prs
    if finished:
        if entry and entry["stage"] in ACCEPTANCE and entry["head"] != (pulls[primary].get("head") or {}).get("sha"):
            notes = ["Merged at a head that was not the approved one."]
        elif out["stage"] not in ("Completed", "Unknown"):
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


def discover(client, owner, private, now_seconds, previous=None):
    """(rows, warnings). A failed project keeps its last rows, marked; one no longer verified disappears at once."""
    now = datetime.fromtimestamp(now_seconds, timezone.utc)
    cutoff = iso(now - timedelta(days=WINDOW_DAYS))
    names, verified, warnings = repositories(client, owner, private, cutoff)
    rows, failed, unattributed = [], 0, 0
    for name in names:
        try:
            found, notes, skipped = project(client, owner, name, cutoff, now)
        except FetchError as e:
            if e.reset or e.denied:
                raise
            failed += 1
            rows += [{**r, "note": "Out of date: this project could not be read."}
                     for r in (previous or []) if r.get("project") == name and name in verified]
            continue
        except Exception:  # noqa: BLE001  one malformed project does not hide the others
            failed += 1
            continue
        rows += found
        unattributed += skipped
        warnings += [n for n in notes if n not in warnings]
    if failed:
        warnings.append(f"{failed} project(s) could not be read.")
    if unattributed:
        warnings.append(f"{unattributed} recent item(s) with no recorded agent activity are not shown.")
    rows.sort(key=lambda r: str(r["updated"]), reverse=True)
    rows.sort(key=lambda r: r["project"].lower())
    if len(rows) > MAX_ROWS:
        warnings.append("Only the first 200 tasks are shown.")
    for r in rows:
        if SECRET.search(r["project"]):
            r["project"] = "(hidden)"
    return rows[:MAX_ROWS], warnings
