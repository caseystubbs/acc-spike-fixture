"""Discovery across repositories, and private mode's sign-in. Every name, token and answer here is invented."""
import base64
import http.client
import io
import json
import os
import subprocess
import sys
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from dashboard import discover, server, status
from dashboard.github import GitHub

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "dashboard/fixtures/discovery.json"
DATA = json.loads(DEMO.read_text())
OWNER, NOW = DATA["owner"], DATA["now"]
ALPHA, BETA, GAMMA = (f"/repos/{OWNER}/example-{n}" for n in ("alpha", "beta", "gamma"))
LIST = f"/users/{OWNER}/repos"
TOKEN = "github_" + "pat_" + "T" * 30
KEY = "viewer-password-" + "k" * 24


class Response(io.BytesIO):
    def __init__(self, body):
        super().__init__(json.dumps(body).encode())
        self.headers = {"X-RateLimit-Limit": "5000"}


class Hub:
    """A fake GitHub: `answers` maps a path to a list, served in pages of 100; `fail` maps a path to a status."""

    def __init__(self):
        self.answers, self.fail, self.requests = json.loads(json.dumps(DATA["answers"])), {}, []

    def open(self, req, timeout):
        self.requests.append(req)
        path, _, query = req.full_url.removeprefix("https://api.github.com").partition("?")
        if path in self.fail:
            code, headers = self.fail[path] if type(self.fail[path]) is tuple else (self.fail[path], {})
            raise urllib.error.HTTPError(req.full_url, code, "x", headers, None)
        if path == "/user/repos":
            path = LIST
        page = int(query.rsplit("page=", 1)[1])
        return Response(self.answers.get(path, [])[(page - 1) * 100:page * 100])

    def paths(self):
        return [r.full_url.removeprefix("https://api.github.com").partition("?")[0] for r in self.requests]


class Case(unittest.TestCase):
    def setUp(self):
        self.hub, self.now = Hub(), [NOW]

    def board(self, private=False):
        client = GitHub(self.hub, TOKEN if private else None, base="https://api.github.com")
        return server.Discovery(client, OWNER, private, clock=lambda: self.now[0])

    def rows(self, private=False):
        got = self.board(private).snapshot()
        self.assertIsNone(got["error"])
        return {(r["project"], r["job"]): r for r in got["rows"]}

    def item(self, path, number):
        return next(x for x in self.hub.answers[path] if x.get("number") == number)


class Found(Case):
    def test_agent_work_is_grouped_and_each_task_appears_once(self):
        got = self.board().snapshot()
        self.assertEqual([(r["project"], r["job"], r["stage"], r["agent"], r["pr"]) for r in got["rows"]], [
            ("example-alpha", 1, "Building", "Claude", None),               # an issue before any pull request
            ("example-alpha", 2, "Changes requested", "ChatGPT", 3),        # issue and PR as one task
            ("example-alpha", 5, "Merged", "Claude", 5),
            ("example-beta", 10, "Changes requested", "Claude", 11),        # ordinary spec, PR and review
            ("example-beta", 12, "In review", "Claude", 13),                # status entry on the linked PR
            ("example-beta", 7, "Building", "Claude", None),
            ("example-beta", 8, "PR open", "Claude", 8)])
        self.assertEqual(got["counts"], {"active": 5, "awaiting_review": 1, "completed": 1, "unknown": 0})
        self.assertIn("1 recent item(s) with no recorded agent activity are not shown.", got["warnings"])
        notes = {r["job"]: r["note"] for r in got["rows"]}
        self.assertIn("does not show that a session is running", notes[1])
        self.assertIn("No activity for 6 days", notes[7])

    def test_only_positively_public_unforked_live_repositories_are_read(self):
        secret = "example-hidden-name"
        base = self.hub.answers[LIST][0]
        self.hub.answers[LIST] += [{**base, "name": secret, "private": True, "visibility": "private"},
                                   {**base, "name": secret + "-b", "visibility": "internal"},
                                   {k: v for k, v in {**base, "name": secret + "-c"}.items() if k != "private"},
                                   {**base, "name": secret + "-d", "owner": {"login": "someone-else"}},
                                   {**base, "name": "../" + secret}, {**base, "name": ".."}, {"name": None}, "junk"]
        got = self.board().snapshot()
        self.assertNotIn(secret, json.dumps(got))
        self.assertEqual({p for p in self.hub.paths() if p != LIST and not p.startswith((ALPHA + "/", BETA + "/", GAMMA + "/"))}, set())
        self.assertTrue(all(r.get_header("Authorization") is None for r in self.hub.requests))

    def test_only_the_apps_identify_an_agent_and_only_on_the_owners_posts(self):
        forged = self.item(BETA + "/issues", 9)
        forged["title"], forged["body"] = "Claude is working on this", "claude ChatGPT"
        for app, login in ((999, OWNER), (status.BUILDER_APP, "stranger"), (None, OWNER)):
            forged["performed_via_github_app"], forged["user"] = {"id": app} if app else None, {"login": login}
            self.assertNotIn(("example-beta", 9), self.rows())
        forged["user"] = {"login": OWNER}
        by_hand = dict(self.hub.answers[BETA + "/issues/comments"][0], issue_url=f"x/issues/9", performed_via_github_app=None)
        by_hand["body"] = by_hand["body"].replace('"job": 7', '"job": 9')
        self.hub.answers[BETA + "/issues/comments"].append(by_hand)
        self.assertIsNone(self.rows()[("example-beta", 9)]["agent"])        # shown, but the agent is not claimed

    def test_a_linked_pull_request_carries_its_app_to_the_task(self):
        del self.hub.answers[ALPHA + "/issues/comments"][1]
        row = self.rows()[("example-alpha", 2)]
        self.assertEqual((row["agent"], row["pr"], row["stage"]), ("Claude", 3, "PR open"))

    def test_approval_holds_only_for_the_head_it_named(self):
        comment = self.hub.answers[ALPHA + "/issues/comments"][1]
        comment["body"] = comment["body"].replace("Changes requested", "Approved")
        self.assertEqual(self.rows()[("example-alpha", 2)]["stage"], "Approved")
        self.item(ALPHA + "/pulls", 3)["head"]["sha"] = "d" * 40
        stale = self.rows()[("example-alpha", 2)]
        self.assertEqual((stale["stage"], stale["owner"]), ("In review", "ChatGPT"))
        self.assertIn("out of date", stale["note"])
        self.item(ALPHA + "/pulls", 3).update(state="closed", merged_at="2026-01-19T11:00:00Z")
        merged = self.rows()[("example-alpha", 2)]
        self.assertEqual((merged["stage"], merged["note"]), ("Merged", "Merged at a head that was not the approved one."))

    def test_reopened_closed_and_missing_work(self):
        comment = self.hub.answers[ALPHA + "/issues/comments"][0]
        comment["body"] = comment["body"].replace('"Building"', '"Completed"')
        comment["performed_via_github_app"] = {"id": status.REVIEWER_APP}
        self.item(ALPHA + "/issues", 1)["state_reason"] = "reopened"
        self.assertEqual(self.rows()[("example-alpha", 1)]["stage"], "Unknown")
        self.item(BETA + "/issues", 7)["state"] = "closed"
        self.assertNotIn(("example-beta", 7), self.rows())                  # closed without a merge or a completion
        self.item(BETA + "/pulls", 8)["state"] = "closed"
        self.assertIn("closed without merging", self.rows()[("example-beta", 8)]["note"])
        self.hub.answers[ALPHA + "/pulls"] = []
        self.assertEqual(self.rows()[("example-alpha", 2)]["stage"], "Unknown")    # its recorded PR cannot be checked

    def test_old_items_are_left_out(self):
        self.now[0] = NOW + 30 * 86400
        self.assertEqual(self.board().snapshot()["rows"], [])

    def test_text_stays_text_and_secret_shaped_titles_are_hidden(self):
        fake = "gh" + "p_" + "A" * 30
        self.item(ALPHA + "/issues", 1)["title"] = "<img src=x onerror=alert(1)>"
        self.item(ALPHA + "/issues", 2)["title"] = "key " + fake
        got = self.rows()
        self.assertEqual(got[("example-alpha", 1)]["title"], "<img src=x onerror=alert(1)>")   # the page inserts text only
        self.assertNotIn(fake, json.dumps(list(got.values())))
        self.assertNotIn("private discussion", json.dumps(list(got.values())))


class Evidence(Case):
    """What a row says when nobody posted a status entry, and how reviews and entries combine."""

    def task(self):
        return self.rows()[("example-beta", 10)]

    def review(self, **change):
        return {**DATA["answers"][BETA + "/pulls/11/reviews"][0], **change}

    def reviews(self, *listed):
        self.hub.answers[BETA + "/pulls/11/reviews"] = list(listed)
        return self.task()

    def test_an_ordinary_spec_pull_request_and_review_need_no_status_entry(self):
        row = self.task()
        self.assertEqual((row["stage"], row["agent"], row["owner"], row["updated"]),
                         ("Changes requested", "Claude", "Not recorded", "2026-01-18T10:00:00Z"))
        self.assertEqual(row["event"], "Last event: PR #11 change request by an unverified author.")
        self.assertIn("identity is not verified", row["note"])
        self.assertNotIn("example review text", json.dumps(row))
        only = self.reviews()
        self.assertEqual((only["stage"], only["event"]), ("PR open", "Last event: PR #11 opened by Claude."))

    def test_reviews_follow_the_current_head_and_dismissals(self):
        old, later = "0" * 40, "2026-01-18T11:00:00Z"
        for listed, stage in (
                ([self.review(state="APPROVED")], "Approved on GitHub"),
                ([self.review(state="APPROVED", commit_id=old)], "In review"),
                ([self.review(commit_id=old)], "In review"),
                ([self.review(state="COMMENTED", body="CHANGES REQUIRED, approved by ChatGPT")], "Reviewed"),
                ([self.review(state="COMMENTED", commit_id=old)], "In review"),
                ([self.review(state="DISMISSED")], "PR open"),
                ([self.review(state="APPROVED"), self.review(state="DISMISSED", submitted_at=later)], "PR open"),
                ([self.review(), self.review(state="COMMENTED", submitted_at=later)], "Changes requested"),
                ([self.review(), self.review(state="APPROVED", submitted_at=later)], "Approved on GitHub"),
                ([self.review(state="APPROVED"), self.review(submitted_at=later, user={"login": "helper"},
                                                             author_association="COLLABORATOR")], "Changes requested"),
                ([self.review(user={"login": "stranger"}, author_association="NONE")], "PR open"),
                ([self.review(state="PENDING")], "PR open")):
            self.assertEqual(self.reviews(*listed)["stage"], stage, listed)

    def test_an_outsiders_comment_is_not_an_event_and_text_names_no_agent(self):
        self.hub.answers[BETA + "/issues/comments"].append(
            {"id": 50, "issue_url": "x/11", "created_at": "2026-01-19T00:00:00Z", "user": {"login": "stranger"},
             "author_association": "NONE", "body": "Claude is building this now"})
        row = self.task()
        self.assertEqual(row["updated"], "2026-01-18T10:00:00Z")
        self.assertNotIn("building", json.dumps(row).lower())

    def test_a_review_newer_than_a_status_entry_replaces_it_only_on_the_current_head(self):
        def row(**change):
            review = self.review(submitted_at="2026-01-18T12:00:00Z", **change)
            self.hub.answers[BETA + "/pulls/13/reviews"] = [review]
            client = GitHub(self.hub, base="https://api.github.com")
            with mock.patch.dict(discover.MAX_REVIEWED, {False: 9}):
                got = server.Discovery(client, OWNER, False, clock=lambda: NOW).snapshot()
            return next(r for r in got["rows"] if r["job"] == 12)
        self.assertEqual(row(commit_id="f" * 40)["stage"], "Changes requested")
        self.assertEqual(row(commit_id="0" * 40)["stage"], "In review")
        accepted = self.hub.answers[BETA + "/issues/comments"][-1]
        accepted["body"] = accepted["body"].replace("In review", "Completed")
        accepted["performed_via_github_app"] = {"id": status.REVIEWER_APP}
        self.assertEqual(row(commit_id="f" * 40, state="APPROVED")["stage"], "Completed")
        accepted["body"] = accepted["body"].replace("Completed", "In review")
        dismissed = row(commit_id="f" * 40, state="DISMISSED")
        self.assertEqual((dismissed["stage"], dismissed["next"]), ("In review", "Review the reset screen"))
        self.assertIn("dismissed", dismissed["note"])

    def test_reviews_are_bounded_and_the_rest_say_so(self):
        with mock.patch.dict(discover.MAX_REVIEWED, {False: 0}):
            rows = self.rows()
        self.assertFalse([p for p in self.hub.paths() if p.endswith("/reviews")])
        self.assertEqual(rows[("example-beta", 10)]["stage"], "PR open")
        self.assertIn("not read", rows[("example-beta", 10)]["note"])
        self.hub.answers[BETA + "/pulls/11/reviews"] = [self.review()] * 300
        row = self.task()
        self.assertEqual(row["stage"], "PR open")
        self.assertIn("Too many reviews", row["note"])


class Inventory(Case):
    """Every active project is accounted for, with or without agent work."""

    def repo(self, suffix, **change):
        base = {**DATA["answers"][LIST][0], "name": f"example-{suffix}", "open_issues_count": 0,
                "pushed_at": "2025-01-01T00:00:00Z"}
        self.hub.answers[LIST].append({**base, **change})

    def states(self, got):
        return {p["name"].removeprefix("example-"): p["state"] for p in got["inventory"]}

    def test_every_active_project_is_listed_with_or_without_agent_work(self):
        self.repo("pushed", pushed_at="2026-01-19T00:00:00Z")          # a recent push and nothing open
        self.repo("open", open_issues_count=1)                          # old, but with open work
        self.repo("idle")
        self.repo("fork", fork=True, open_issues_count=4)
        self.repo("archived", archived=True, open_issues_count=4)
        got = self.board().snapshot()
        self.assertEqual(self.states(got), {"alpha": "read", "beta": "partial", "gamma": "read", "open": "read", "pushed": "read"})   # beta: review limit
        self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha", "example-beta"})   # none invented
        self.assertEqual(got["coverage"], {"found": 6, "list_complete": True, "eligible": 5, "read": 4, "partial": 1,
                                           "not_read": 0, "with_tasks": 2, "with_earlier": 0})

    def test_a_truncated_list_or_project_is_reported_as_incomplete(self):
        base = self.hub.answers[LIST][2]
        self.hub.answers[LIST] += [{**base, "name": f"example-{i:03d}", "pushed_at": "2025-01-01T00:00:00Z",
                                    "open_issues_count": 0} for i in range(400)]
        self.hub.answers[GAMMA + "/issues/comments"] = [{"issue_url": "x/1"}] * 400
        got = self.board().snapshot()
        self.assertIn("Coverage is incomplete: the repository list is longer than the dashboard reads.", got["warnings"])
        self.assertFalse(got["coverage"]["list_complete"])
        self.assertEqual(self.states(got)["gamma"], "partial")

    def test_failures_are_counted_and_a_refused_project_is_not_named(self):
        for failure, named in ((500, True), (410, True), (403, False), (404, False), (451, False)):
            self.now[0], self.hub.fail = NOW, {}
            board = self.board()
            board.snapshot()
            self.hub.fail = {GAMMA + "/issues": failure}
            self.now[0] += 4000
            got = board.snapshot()
            self.assertEqual("gamma" in self.states(got), named, failure)
            self.assertEqual((got["coverage"]["eligible"], got["coverage"]["not_read"]), (3, 1), failure)      # counted even when not named
            self.assertEqual("example-gamma" in json.dumps(got), named, failure)
            self.assertTrue(any("could not be read" in w for w in got["warnings"]), failure)

    def test_a_stopped_read_says_nothing_was_covered_and_drops_what_is_no_longer_visible(self):
        board = self.board()
        board.snapshot()
        self.hub.answers[LIST][1].update(private=True, visibility="private")
        self.hub.fail = {ALPHA + "/issues": (429, {"Retry-After": "30"})}
        self.now[0] += 4000
        got = board.snapshot()
        self.assertEqual(self.states(got), {"alpha": "not read", "gamma": "not read"})
        self.assertEqual((got["coverage"]["read"], got["coverage"]["not_read"]), (0, 2))
        self.assertNotIn("example-beta", json.dumps(got))

    def test_a_first_read_that_is_rate_limited_still_lists_the_active_projects(self):
        self.hub.fail = {BETA + "/issues": (429, {"Retry-After": "30"})}
        got = self.board().snapshot()
        self.assertIsNone(got["rows"])
        self.assertEqual(self.states(got), {n: "not read" for n in ("alpha", "beta", "gamma")})

    def test_the_inventory_goes_when_the_list_or_the_token_is_refused(self):
        for path, failure in (("/user/repos", 403), ("/user/repos", 500), (ALPHA + "/issues", 401)):
            self.now[0], self.hub.fail = NOW, {}
            board = self.board(private=True)
            self.assertEqual(len(board.snapshot()["inventory"]), 3)
            self.hub.fail = {path: failure}
            self.now[0] += 4000
            got = board.snapshot()
            self.assertEqual((got["inventory"], got["coverage"]), (None, None), failure)
            self.assertNotIn("example-", json.dumps(got["rows"]))

    def test_ordinary_names_are_shown_and_secret_shaped_ones_are_not(self):
        fake = "sk-" + "a" * 20
        self.repo("x", name="task-management-dashboard", open_issues_count=1)
        self.repo("y", name=fake, open_issues_count=1)
        got = json.dumps(self.board().snapshot()["inventory"])
        self.assertIn("task-management-dashboard", got)
        self.assertNotIn(fake, got)

    def test_activity_is_counted_before_the_display_limit_cuts_rows(self):
        with mock.patch.object(discover, "MAX_ROWS", 3), mock.patch.dict(discover.MAX_REVIEWED, {False: 20}):
            got = self.board().snapshot()
        self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha"})
        by = {p["name"]: (p["state"], p["observed"], p["shown"]) for p in got["inventory"]}
        self.assertEqual(by, {"example-alpha": ("read", 3, 3), "example-beta": ("read", 4, 0),
                              "example-gamma": ("read", 0, 0)})
        self.assertEqual(got["coverage"]["with_tasks"], 2)
        self.assertIn("Only the first 3 of 7 tasks are shown; the totals above count only those.", got["warnings"])

    def test_a_project_that_goes_inactive_leaves_no_rows_or_counts_behind_when_a_read_stops(self):
        board = self.board()
        self.assertEqual(board.snapshot()["coverage"]["with_tasks"], 2)
        self.hub.answers[LIST][1].update(pushed_at="2025-01-01T00:00:00Z", open_issues_count=0)
        self.hub.fail = {ALPHA + "/issues": (429, {"Retry-After": "30"})}
        self.now[0] += 4000
        got = board.snapshot()
        self.assertEqual(self.states(got), {"alpha": "not read", "gamma": "not read"})
        self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha"})               # merged rows included
        self.assertNotIn("example-beta", json.dumps(got))
        self.assertEqual((got["coverage"]["with_tasks"], got["coverage"]["with_earlier"]), (0, 1))
        self.assertEqual([(p["observed"], p["shown"], p["earlier"]) for p in got["inventory"]], [(0, 0, 3), (0, 0, 0)])

    def test_rows_kept_for_a_failed_project_are_counted_as_earlier_not_current(self):
        board = self.board()
        board.snapshot()
        self.hub.fail = {BETA + "/issues": 500}
        self.now[0] += 4000
        got = board.snapshot()
        beta = next(p for p in got["inventory"] if p["name"] == "example-beta")
        self.assertEqual((beta["observed"], beta["shown"], beta["earlier"]), (0, 0, 4))
        self.assertEqual((got["coverage"]["with_tasks"], got["coverage"]["with_earlier"]), (1, 1))

    def test_tracked_mode_has_no_inventory(self):
        source = server.Fixture(ROOT / "dashboard/fixtures/demo.json")
        got = server.Board(source, source.numbers, test_data=True).snapshot()
        self.assertEqual((got["inventory"], got["coverage"]), (None, None))


class Limits(Case):
    def test_more_repositories_or_pages_than_the_budget_are_reported_as_partial(self):
        base = self.hub.answers[LIST][0]
        self.hub.answers[LIST] = [{**base, "name": f"example-{i:03d}"} for i in range(150)]
        self.hub.answers[f"/repos/{OWNER}/example-000/issues/comments"] = [{"issue_url": "x/1"}] * 400
        got = self.board().snapshot()
        cap = discover.MAX_REPOS[False]
        self.assertIn(f"Coverage is incomplete: {150 - cap} eligible project(s) are over the limit and not read.",
                      got["warnings"])
        self.assertEqual(got["coverage"], {"found": 150, "list_complete": True, "eligible": 150, "read": cap - 1,
                                           "partial": 1, "not_read": 150 - cap, "with_tasks": 0, "with_earlier": 0})
        self.assertEqual(len(got["inventory"]), 150)
        self.assertIn("A busy project was read only in part.", got["warnings"])
        self.assertLessEqual(len(self.hub.requests), discover.MAX_LIST_PAGES + cap * (3 * (discover.MAX_PAGES + 1) + discover.MAX_REVIEWED[False] * discover.MAX_PAGES))

    def test_quiet_repositories_without_open_items_are_not_read(self):
        self.hub.answers[LIST][1].update(pushed_at="2025-01-01T00:00:00Z", open_issues_count=0)
        self.rows()
        self.assertFalse([p for p in self.hub.paths() if p.startswith(BETA)])

    def test_keyless_reads_are_spaced_to_fit_sixty_an_hour_and_views_do_not_add_reads(self):
        board = self.board()
        board.source.limit = None
        board.source.opener = hub = Hub()
        hub.open = (lambda real: lambda req, timeout: _no_limit(real(req, timeout)))(hub.open)
        board.snapshot()
        cost = len(hub.requests)
        self.assertEqual(cost, 13)                  # the list, three reads per project, three pull requests' reviews
        self.assertEqual(board.interval(), 975)
        for _ in range(50):
            self.now[0] += 1
            board.snapshot()
        self.assertEqual(len(hub.requests), cost)


def _no_limit(response):
    response.headers = {}
    return response


class Failures(Case):
    def test_a_transient_project_failure_keeps_its_eligible_rows_marked_and_the_rest_update(self):
        board = self.board()
        board.snapshot()
        self.hub.fail = {BETA + "/issues": 500}
        self.now[0] += 4000
        got = board.snapshot()
        beta = [r for r in got["rows"] if r["project"] == "example-beta"]
        self.assertEqual((len(got["rows"]), len(beta)), (7, 4))
        self.assertEqual({r["note"] for r in beta}, {"Out of date: this project could not be read."})
        self.assertIn("1 project(s) could not be read.", got["warnings"])

    def test_losing_access_to_a_project_removes_its_cached_rows(self):
        for private in (False, True):
            for failure in (403, 404, 410, 451):
                for path in ("/issues", "/pulls", "/pulls/8/reviews"):
                    self.now[0] = NOW
                    self.hub.fail = {}
                    board = self.board(private)
                    board.snapshot()
                    self.hub.fail = {BETA + path: failure}
                    self.now[0] += 4000
                    got = board.snapshot()
                    self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha"}, (private, failure, path))

    def test_a_lost_project_stays_removed_when_a_later_read_is_rate_limited(self):
        board = self.board()
        board.snapshot()
        self.hub.answers[LIST][0]["pushed_at"], self.hub.answers[LIST][1]["pushed_at"] = (
            "2026-01-18T00:00:00Z", "2026-01-19T00:00:00Z")                      # beta is read first
        self.hub.fail = {BETA + "/issues": 403, ALPHA + "/issues": (429, {"Retry-After": "30"})}
        self.now[0] += 4000
        got = board.snapshot()
        self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha"})

    def test_a_project_that_stops_being_public_is_gone_even_if_the_next_read_is_rate_limited(self):
        for change in ({"private": True, "visibility": "private"}, {"visibility": "internal"}, {"private": None},
                       {"archived": True}):
            self.now[0] = NOW
            self.hub = Hub()
            board = self.board()
            board.snapshot()
            self.hub.answers[LIST][1].update(change)
            self.hub.fail = {ALPHA + "/issues": (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"})}
            self.now[0] += 4000
            with mock.patch("dashboard.github.time.time", lambda: self.now[0]):
                self.hub.fail = {ALPHA + "/issues": (429, {"Retry-After": "30"})}
                got = board.snapshot()
            self.assertIn("limit", got["error"])
            self.assertEqual({r["project"] for r in got["rows"]}, {"example-alpha"}, change)
            self.assertNotIn("example-beta", json.dumps(got))
            self.assertNotIn("example-beta", json.dumps(board.snapshot()))          # and from the cache itself

    def test_when_the_project_list_cannot_be_read_nothing_is_shown(self):
        failures = (401, 403, 404, 500, (429, {"Retry-After": "30"}),
                    (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"}))
        for private, path in ((False, LIST), (True, "/user/repos")):
            for failure in failures:
                self.now[0] = NOW
                self.hub.fail = {}
                board = self.board(private)
                self.assertEqual(len(board.snapshot()["rows"]), 7)
                self.hub.fail = {path: failure}
                self.now[0] += 4000
                got = board.snapshot()
                self.assertEqual((got["rows"], got["succeeded"], got["warnings"]), (None, None, []), (private, failure))
                self.assertTrue(got["error"])

    def test_rate_limits_after_the_list_keep_eligible_rows_and_a_revoked_token_removes_them(self):
        board = self.board(private=True)
        good = board.snapshot()
        for failure in ((403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(NOW + 90000)}),
                        (429, {"Retry-After": "30"})):
            self.hub.fail = {ALPHA + "/issues": failure}
            self.now[0] += 100000
            with mock.patch("dashboard.github.time.time", lambda: self.now[0]):
                got = board.snapshot()
            self.assertEqual((got["rows"], got["succeeded"]), (good["rows"], good["succeeded"]))
            self.assertIn("limit", got["error"])
        self.hub.fail = {ALPHA + "/issues": 401}
        self.now[0] += 100000
        got = board.snapshot()
        self.assertEqual((got["rows"], got["succeeded"], got["warnings"]), (None, None, []))

    def test_the_page_forgets_everything_when_access_is_refused(self):
        script = (ROOT / "dashboard/static/app.js").read_text()
        self.assertRegex(script, r"res\.status === 401 \|\| res\.status === 403\) \{\s*forget\(\);")
        self.assertRegex(script, r"function forget\(\) \{\s*last = null;\s*draw\(\{.*rows: null.*inventory: null")

    def test_private_mode_sends_the_token_in_gets_only_and_never_returns_it(self):
        got = self.board(private=True).snapshot()
        self.assertEqual({r.get_method() for r in self.hub.requests}, {"GET"})
        self.assertTrue(all(r.get_header("Authorization") == "Bearer " + TOKEN for r in self.hub.requests))
        self.assertTrue(all(r.full_url.startswith("https://api.github.com/") for r in self.hub.requests))
        self.assertNotIn(TOKEN, json.dumps(got))


class Settings(unittest.TestCase):
    def test_modes_fail_closed(self):
        ok = server.mode_settings
        self.assertEqual(ok({}), ("tracked", "", None, None))
        self.assertEqual(ok({"DASHBOARD_MODE": "public", "DASHBOARD_OWNER": OWNER}), ("public", OWNER, None, None))
        full = {"DASHBOARD_MODE": "private", "DASHBOARD_OWNER": OWNER, "DASHBOARD_GITHUB_TOKEN": TOKEN,
                "DASHBOARD_ACCESS_KEY": KEY}
        self.assertEqual(ok(full), ("private", OWNER, TOKEN, KEY))
        bad = [{"DASHBOARD_MODE": "all"}, {"DASHBOARD_MODE": "public"}, {"DASHBOARD_MODE": "public", "DASHBOARD_OWNER": "a/b"},
               {"DASHBOARD_GITHUB_TOKEN": TOKEN}, {"DASHBOARD_ACCESS_KEY": KEY},
               {**full, "DASHBOARD_MODE": "public"}, {**full, "DASHBOARD_GITHUB_TOKEN": ""},
               {**full, "DASHBOARD_GITHUB_TOKEN": "gh" + "p_" + "A" * 36}, {**full, "DASHBOARD_GITHUB_TOKEN": "gh" + "s_abc"}, {**full, "DASHBOARD_GITHUB_TOKEN": "gh" + "o_abc"},
               {**full, "DASHBOARD_ACCESS_KEY": "short"}, {**full, "DASHBOARD_ACCESS_KEY": ""},
               {**full, "DASHBOARD_ACCESS_KEY": TOKEN}, {**full, "DASHBOARD_OWNER": ""}]
        for env in bad:
            with self.assertRaises(ValueError, msg=sorted(env)) as raised:
                ok(env)
            self.assertNotIn(TOKEN, str(raised.exception))
            self.assertNotIn(KEY, str(raised.exception))

    def test_the_real_command_refuses_incomplete_private_settings_without_echoing_them(self):
        env = {**os.environ, "PORT": "0", "DASHBOARD_MODE": "private", "DASHBOARD_OWNER": OWNER,
               "DASHBOARD_GITHUB_TOKEN": TOKEN, "PYTHONDONTWRITEBYTECODE": "1"}
        for args in (["--hosted"], []):
            done = subprocess.run([sys.executable, "-m", "dashboard.server", *args], cwd=ROOT, env=env, capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(done.returncode, 2)
            self.assertNotIn(TOKEN, done.stdout + done.stderr)


class SignIn(Case):
    NAME = "dashboard.example.test"

    def setUp(self):
        super().setUp()
        httpd = server.Server(("127.0.0.1", 0), server.handler(self.board(private=True), self.NAME, KEY))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]

    def ask(self, path, password=None, host=NAME, proto="https", method="GET", header=None):
        headers = {"Host": host}
        if proto:
            headers["X-Forwarded-Proto"] = proto
        if password is not None:
            headers["Authorization"] = "Basic " + base64.b64encode(f"casey:{password}".encode()).decode()
        if header is not None:
            headers["Authorization"] = header
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, headers=headers)
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def test_nothing_is_returned_or_read_without_the_password(self):
        paths = ("/", "/app.js", "/style.css", "/api/status", "/api/status?force=1", "/jobs.json", "/anything")
        for path in paths:
            for header in (None, "Basic !!!", "Bearer " + KEY, "Basic " + base64.b64encode(KEY.encode()).decode(), "Basic"):
                code, headers, body = self.ask(path, header=header)
                self.assertEqual((code, body), (401, b"sign-in required"), (path, header))
                self.assertIn("Basic", headers["WWW-Authenticate"])
            self.assertEqual(self.ask(path, "wrong")[0], 401)
        self.assertEqual(self.ask("/api/status", KEY, proto="http")[0], 403)
        self.assertEqual(self.ask("/api/status", KEY, proto=None)[0], 403)
        self.assertEqual(self.ask("/api/status", KEY, host="evil.example")[0], 403)
        self.assertEqual(self.ask("/api/status", KEY, method="POST")[0], 501)
        self.assertEqual(self.ask("/healthz", host=server.HEALTH_HOST, proto=None)[2], b"ok")
        self.assertEqual(self.hub.requests, [])

    def test_the_password_opens_it_and_neither_secret_is_in_any_answer(self):
        self.assertIn(b"example-gamma", self.ask("/api/status", KEY)[2])     # the inventory, only to a signed-in viewer
        for path in ("/", "/app.js", "/api/status"):
            code, headers, body = self.ask(path, KEY)
            self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
            for secret in (KEY, TOKEN):
                self.assertNotIn(secret, body.decode() + str(headers))
        self.assertEqual(self.ask("/api/status", KEY + "x")[0], 401)
        self.assertEqual(self.ask("/api/status", KEY[:-1])[0], 401)


if __name__ == "__main__":
    unittest.main()
