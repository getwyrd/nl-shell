"""Tests for triage_priority.py: everything after the model call, offline.

Run: python -I -m unittest discover -s .github/triage
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import io
import json
import subprocess
import types
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage_priority as tp  # noqa: E402

CONFIG = tp.load_config()
AREAS = tp.area_names(CONFIG)
NO_FLAGS = {f: False for f in tp.FLAGS}


def verdict(**over) -> dict:
    v = {
        "type": "bug", "severity": "major", "reach": "common", "areas": ["session"],
        "flags": dict(NO_FLAGS), "review_priority": "none", "unsure": False, "missing": "",
        "secret_in_issue": False, "vulnerability_report": False,
        "reasons": {"type": "The session ends when it should keep running.",
                    "severity": "The whole session ends and the user loses their shell state.",
                    "reach": "Anyone who interrupts a slow request runs into it.",
                    "area": "The persistent bash session and its control channel.",
                    "overrides": "None apply."},
    }
    v.update(over)
    return v


def issue(**over) -> tp.Issue:
    i = tp.Issue(number=7, title="The session ends after an interrupt",
                 body="Steps: start a long command, press Ctrl-C, then type another command.",
                 labels=set(), assignees=[])
    for k, val in over.items():
        setattr(i, k, val)
    return i


def plan(i: tp.Issue | None = None, **v) -> tp.Plan:
    return tp.build_plan(i or issue(), tp.validate(verdict(**v), AREAS), CONFIG,
                         model=tp.MODEL, usage="1 in, 1 out", truncated=False)


def prio(severity, reach, flags=None, review="none", labels=()):
    return tp.compute_priority(severity, reach, flags or NO_FLAGS, review, set(labels))


class Table(unittest.TestCase):
    def test_matches_adr_0026(self) -> None:
        expected = {
            ("critical", "common"): 0, ("critical", "edge"): 1, ("critical", "adversarial"): 1,
            ("major", "common"): 1, ("major", "edge"): 2, ("major", "adversarial"): 2,
            ("minor", "common"): 2, ("minor", "edge"): 3, ("minor", "adversarial"): 3,
            ("trivial", "common"): 3, ("trivial", "edge"): 3, ("trivial", "adversarial"): 3,
        }
        for (sev, reach), p in expected.items():
            with self.subTest(sev=sev, reach=reach):
                self.assertEqual(prio(sev, reach)[0], p)

    def test_security_lifts_adversarial_major_to_p1(self) -> None:
        p, base, notes = prio("major", "adversarial", dict(NO_FLAGS, security=True))
        self.assertEqual((p, base), (1, 2))
        self.assertIn("security", notes[0])

    def test_release_gating_label_is_at_least_p1(self) -> None:
        self.assertEqual(prio("trivial", "common", labels={"release-gating"})[0], 1)

    def test_accessibility_is_at_least_p2(self) -> None:
        self.assertEqual(prio("minor", "edge", dict(NO_FLAGS, accessibility=True))[0], 2)
        self.assertEqual(prio("minor", "edge", labels={"accessibility"})[0], 2)

    def test_review_priority_is_kept(self) -> None:
        # A minor/edge deferred review finding: P3 by the table, P2 from the review.
        p, base, notes = prio("minor", "edge", review="P2")
        self.assertEqual((p, base), (2, 3))
        self.assertIn("deferred review", notes[0])

    def test_review_priority_can_lower_the_table(self) -> None:
        self.assertEqual(prio("major", "common", review="P2")[0], 2)

    def test_floors_apply_after_the_review_priority(self) -> None:
        p, _, notes = prio("major", "adversarial", dict(NO_FLAGS, security=True), review="P2")
        self.assertEqual(p, 1)
        self.assertEqual(len(notes), 1)  # the review agrees with the table; only the floor

    def test_floor_never_lowers(self) -> None:
        p, _, notes = prio("critical", "common", dict(NO_FLAGS, security=True))
        self.assertEqual((p, notes), (0, []))

    def test_every_flag_has_a_floor(self) -> None:
        self.assertLessEqual(set(tp.FLAGS), set(tp.FLOORS))


class Validate(unittest.TestCase):
    def test_rejects_unknown_values(self) -> None:
        for bad in ({"severity": "blocker"}, {"reach": "rare"}, {"type": "chore"},
                    {"areas": ["kernel"]}, {"review_priority": "P4"}):
            with self.subTest(bad=bad), self.assertRaises(tp.InvalidVerdict):
                tp.validate(verdict(**bad), AREAS)

    def test_rejects_missing_fields(self) -> None:
        for field in ("flags", "review_priority", "secret_in_issue", "vulnerability_report"):
            v = verdict()
            del v[field]
            with self.subTest(field=field), self.assertRaises(tp.InvalidVerdict):
                tp.validate(v, AREAS)

    def test_at_most_two_areas(self) -> None:
        got = tp.validate(verdict(areas=["session", "terminal", "repl"]), AREAS)["areas"]
        self.assertEqual(got, ["session", "terminal"])

    def test_no_area_is_allowed(self) -> None:
        self.assertEqual(tp.validate(verdict(areas=[]), AREAS)["areas"], [])

    def test_schema_enums_match_config(self) -> None:
        schema = tp.verdict_schema(AREAS)
        self.assertEqual(schema["properties"]["areas"]["items"]["enum"], AREAS)
        self.assertEqual(set(schema["required"]), set(schema["properties"]))


class Echo(unittest.TestCase):
    BODY = ("The session in /home/alice/.config/nl-shell fails on host build-7.internal.example "
            "with token ghp_4XQ7EXAMPLE and the log line: degraded at sequence number 48213.")

    def test_withholds_a_reason_that_quotes_the_issue(self) -> None:
        r = tp.scrub("The log line degraded at sequence number shows the failure.", self.BODY)
        self.assertIn("withheld", r)

    def test_withholds_a_reason_that_repeats_a_number(self) -> None:
        self.assertIn("withheld", tp.scrub("The session at step 48213 fails.", self.BODY))

    def test_withholds_a_single_token_secret(self) -> None:
        for reason in ("The token ghp_4XQ7EXAMPLE is rejected by the server.",
                       "The host build-7.internal.example cannot start bash.",
                       "The folder /home/alice/.config/nl-shell is left behind."):
            with self.subTest(reason=reason):
                self.assertIn("withheld", tp.scrub(reason, self.BODY))

    def test_hyphenated_words_are_not_identifiers(self) -> None:
        body = "A half-finished command is shown to a read-only reader."
        r = "A half-finished command reaches the read-only reader model."
        self.assertEqual(tp.scrub(r, body), r)

    def test_keeps_a_general_reason(self) -> None:
        r = "The session degrades before the command runs."
        self.assertEqual(tp.scrub(r, self.BODY), r)

    def test_neutralises_mentions_and_markup(self) -> None:
        r = tp.scrub("ping @eduralph <img src=x> | `code` **bold**", "")
        self.assertNotIn("@e", r)
        for ch in "<>|`*":
            self.assertNotIn(ch, r)

    def test_one_word_is_not_a_reason(self) -> None:
        for bare in ("major", "bug", "", "area session"):
            with self.subTest(bare=bare):
                self.assertEqual(tp.scrub(bare, ""), "")

    def test_schema_describes_each_reason(self) -> None:
        props = tp.verdict_schema(AREAS)["properties"]["reasons"]["properties"]
        for key, spec in props.items():
            with self.subTest(reason=key):
                self.assertIn("sentence", spec["description"])

    def test_schema_puts_reasons_first(self) -> None:
        schema = tp.verdict_schema(AREAS)
        self.assertEqual(next(iter(schema["properties"])), "reasons")
        self.assertEqual(schema["required"][0], "reasons")
        self.assertEqual(set(schema["required"]), set(schema["properties"]))

    def test_caps_length(self) -> None:
        self.assertLessEqual(len(tp.scrub("word " * 100, "")), tp.MAX_REASON)


class SecurityNotes(unittest.TestCase):
    def test_vulnerability_report_is_labelled_but_not_restated(self) -> None:
        p = plan(severity="critical", reach="adversarial", vulnerability_report=True,
                 flags=dict(NO_FLAGS, security=True))
        self.assertIn("priority:P1", p.add_labels)
        self.assertIn("follow up with you privately", p.comment)
        for reason in verdict()["reasons"].values():
            self.assertNotIn(reason, p.comment)

    def test_vulnerability_report_hides_what_is_missing(self) -> None:
        p = plan(vulnerability_report=True, unsure=True, missing="Which escape sequence triggers it.")
        self.assertNotIn("escape sequence", p.comment)

    def test_secret_note_asks_to_rotate(self) -> None:
        self.assertIn("rotate", plan(secret_in_issue=True).comment)

    def test_no_notes_on_an_ordinary_issue(self) -> None:
        c = plan().comment
        self.assertNotIn("privately", c)
        self.assertNotIn("rotate", c)


class Skip(unittest.TestCase):
    def test_skips(self) -> None:
        cases = {
            "already has a priority": issue(labels={"priority:P2"}),
            "is a pull request": issue(is_pr=True),
            "is closed": issue(state="closed"),
            "was opened by a bot": issue(author_is_bot=True),
            "was already triaged": issue(triage_count=1),
        }
        for why, i in cases.items():
            with self.subTest(why=why):
                self.assertEqual(tp.skip_reason(i), why)

    def test_needs_triage_is_retried_on_an_edit(self) -> None:
        self.assertIsNone(tp.skip_reason(issue(triage_count=1, labels={"needs-triage"}), retry=True))

    def test_backfill_and_reopen_never_retry(self) -> None:
        # A back-fill batch used to pick a needs-triage issue up again and comment again.
        self.assertEqual(tp.skip_reason(issue(triage_count=1, labels={"needs-triage"})),
                         "was already triaged")

    def test_edit_does_not_retry_a_placed_issue(self) -> None:
        self.assertEqual(tp.skip_reason(issue(triage_count=1), retry=True), "was already triaged")

    def test_retries_are_capped(self) -> None:
        i = issue(triage_count=tp.MAX_RETRIES + 1, labels={"needs-triage"})
        self.assertEqual(tp.skip_reason(i, retry=True), "was retried too often")
        i = issue(triage_count=tp.MAX_RETRIES, labels={"needs-triage"})
        self.assertIsNone(tp.skip_reason(i, retry=True))

    def test_only_the_workflow_comments_count(self) -> None:
        bot, person = {"login": tp.BOT_LOGIN}, {"login": "someone"}
        comments = [{"body": tp.MARKER + " x", "user": bot},
                    {"body": "copied: " + tp.MARKER, "user": person},
                    {"body": "no marker", "user": bot},
                    {"body": None, "user": None}]
        self.assertEqual(tp.triage_comments(comments), 1)

    def test_fresh_issue_is_triaged(self) -> None:
        self.assertIsNone(tp.skip_reason(issue()))


class Backfill(unittest.TestCase):
    """The back-fill limit counts only issues that will be triaged (Codex P1 on #944)."""

    def test_already_triaged_issues_do_not_fill_the_batch(self) -> None:
        listed = [{"number": n, "labels": []} for n in range(1, 8)]
        listed.append({"number": 8, "labels": [{"name": "priority:P2"}]})
        # 1-3 already had their one pass and stay at needs-triage; 4-7 are fresh.
        seen = {n: issue(number=n, triage_count=1, labels={"needs-triage"}) for n in (1, 2, 3)}
        old_gh, old_fetch = tp.gh, tp.fetch_issue
        tp.gh = lambda *args, **kw: json.dumps(listed)
        tp.fetch_issue = lambda repo, n: seen.get(n) or issue(number=n)
        try:
            self.assertEqual(tp.open_untriaged("o/r", 2), [4, 5])
            self.assertEqual(tp.open_untriaged("o/r", 20), [4, 5, 6, 7])
        finally:
            tp.gh, tp.fetch_issue = old_gh, old_fetch

    def test_only_legacy_type_exclusions_get_one_backfill_pass(self) -> None:
        bot = {"login": tp.BOT_LOGIN}
        legacy = {
            "body": "<!-- nl-shell-triage -->\n"
                    "| `no priority` | ADR-0026 does not yet define a priority for enhancement "
                    "issues (#182); a maintainer sets it if needed. |\n",
            "user": bot,
        }
        issues = {
            1: ([legacy], []),
            2: ([legacy], ["priority:P2"]),
            3: ([legacy], ["needs-triage"]),
            4: ([legacy, {"body": tp.MARKER + "\nSecond triage.", "user": bot}], []),
            5: ([{**legacy, "user": {"login": "contributor"}},
                 {"body": tp.MARKER + "\nOrdinary triage.", "user": bot}], []),
            6: ([], []),
        }

        def gh(*args, input=None):
            if args[:2] == ("issue", "list"):
                return json.dumps([{"number": n, "labels": [{"name": l} for l in labels]}
                                   for n, (_, labels) in issues.items()])
            if args[0] == "api":
                if args[-1].endswith("/comments"):
                    return json.dumps([issues[int(args[-1].split("/")[-2])][0]])
                labels = issues[int(args[-1].split("/")[-1])][1]
                return json.dumps({"labels": [{"name": l} for l in labels]})
            comments, labels = issues[int(args[2])]
            if args[1] == "comment":
                comments.append({"body": input, "user": bot})
            if "--add-label" in args:
                labels.extend(args[-1].split(","))
            return ""

        sdk = types.ModuleType("anthropic")
        sdk.Anthropic = lambda **kw: None
        result = tp.Result(tp.validate(verdict(type="enhancement"), AREAS), None, "m", "u")
        with patch.object(tp, "gh", side_effect=gh), patch.dict(sys.modules, anthropic=sdk), \
                patch.object(tp, "classify_issue", return_value=(result, False)) as classify, \
                tempfile.TemporaryDirectory() as d:
            args = argparse.Namespace(repo="o/r", all=False, issue=1, limit=1, retry=False,
                                      dry_run=False, out=str(Path(d) / "plan.json"))
            self.assertEqual(tp.run_classify(args), 0)
            classify.assert_not_called()
            args.all = True
            self.assertEqual(tp.run_classify(args), 0)
            classify.assert_called_once()
            self.assertEqual(classify.call_args.args[2].number, 1)
            [p] = tp.read_plans(Path(args.out), CONFIG)
            self.assertEqual(p.triage_count, 1)
            tp.apply_plan("o/r", p)
            self.assertIn("priority:P1", issues[1][1])
            self.assertEqual(len(issues[1][0]), 2)

            # Even without a priority, two bot comments disqualify another back-fill.
            issues[1][1].remove("priority:P1")
            tp.apply_plan("o/r", p)
            self.assertEqual(len(issues[1][0]), 2)
            self.assertEqual(tp.open_untriaged("o/r", 20), [6])


class ClearsNeedsTriage(unittest.TestCase):
    def test_a_placed_priority_clears_needs_triage(self) -> None:
        p = plan(i=issue(labels={"needs-triage"}))
        self.assertEqual(p.remove_labels, ["needs-triage"])
        self.assertTrue(any(l.startswith("priority:") for l in p.add_labels))

    def test_still_unsure_keeps_it(self) -> None:
        p = plan(i=issue(labels={"needs-triage"}), unsure=True, missing="Which version ran.")
        self.assertEqual(p.remove_labels, [])

    def test_nothing_removed_on_a_fresh_issue(self) -> None:
        self.assertEqual(plan().remove_labels, [])


class BuildPlan(unittest.TestCase):
    def test_labels_and_priority(self) -> None:
        p = plan()
        self.assertEqual(p.number, 7)
        self.assertEqual(p.add_labels, ["bug", "area:session", "sev:major", "reach:common", "priority:P1"])
        self.assertEqual(p.assignee, "eduralph")
        self.assertTrue(p.comment.startswith(tp.MARKER))
        self.assertIn("major × common is P1", p.comment)

    def test_label_descriptions_fit_github_limit(self) -> None:
        for group in ("severity", "reach", "area", "priority", "other"):
            for name, spec in CONFIG[group].items():
                with self.subTest(label=name):
                    self.assertLessEqual(len(spec["description"]), 100)

    def test_every_label_it_adds_is_allowed(self) -> None:
        p = plan(flags=dict(NO_FLAGS, security=True), areas=["terminal", "repl"])
        self.assertLessEqual(set(p.add_labels), tp.allowed_labels(CONFIG))

    def test_keeps_existing_type_and_assignee(self) -> None:
        p = plan(i=issue(labels={"bug"}, assignees=["someone"]), type="enhancement")
        self.assertNotIn("enhancement", p.add_labels)
        self.assertIsNone(p.assignee)
        self.assertIn("It reads more like enhancement", p.comment)

    def test_no_type_note_when_the_label_agrees(self) -> None:
        self.assertNotIn("reads more like", plan(i=issue(labels={"bug"})).comment)

    def test_non_bug_types_get_table_priority(self) -> None:
        for kind in ("enhancement", "documentation", "research"):
            with self.subTest(kind=kind):
                p = plan(type=kind, severity="minor", reach="edge")
                self.assertEqual(p.add_labels, [kind, "area:session", "sev:minor", "reach:edge",
                                                "priority:P3"])
                self.assertNotIn("does not yet define a priority", p.comment)

    def test_existing_non_bug_label_wins_over_a_bug_verdict(self) -> None:
        p = plan(i=issue(labels={"documentation"}), severity="trivial", reach="adversarial",
                 flags=dict(NO_FLAGS, security=True))
        self.assertNotIn("bug", p.add_labels)
        self.assertIn("priority:P3", p.add_labels)
        self.assertNotIn("security or safety bug", p.comment)

    def test_security_floor_is_only_for_bugs(self) -> None:
        for kind, expected in (("bug", "P1"), ("enhancement", "P3"),
                               ("documentation", "P3"), ("research", "P3")):
            with self.subTest(kind=kind):
                p = plan(type=kind, severity="trivial", reach="adversarial",
                         flags=dict(NO_FLAGS, security=True))
                self.assertIn(f"priority:{expected}", p.add_labels)
                self.assertEqual("security or safety bug" in p.comment, kind == "bug")

    def test_non_bug_security_flag_preserves_other_overrides(self) -> None:
        reasons = dict(verdict()["reasons"],
                       overrides="This is a security or safety bug as well.")
        cases = [
            ({"release-gating"}, False, "none", "P1", "release-gating (at least P1)"),
            ({"accessibility"}, False, "none", "P2", "accessibility barrier (at least P2)"),
            (set(), True, "none", "P2", "accessibility barrier (at least P2)"),
            (set(), False, "P2", "P2", "kept the deferred review's P2"),
        ]
        for labels, accessibility, review, expected, note in cases:
            with self.subTest(labels=labels, accessibility=accessibility, review=review):
                p = plan(i=issue(labels=labels), type="enhancement", severity="trivial",
                         reach="adversarial", flags=dict(security=True, accessibility=accessibility),
                         review_priority=review, reasons=reasons)
                self.assertIn(f"priority:{expected}", p.add_labels)
                self.assertIn(note, p.comment)
                self.assertNotIn("security or safety bug", p.comment)

    def test_unsure_sets_needs_triage_and_no_priority(self) -> None:
        for kind in ("bug", "enhancement", "documentation", "research"):
            with self.subTest(kind=kind):
                p = plan(type=kind, unsure=True, missing="Which bash version the session ran.")
                self.assertIn("needs-triage", p.add_labels)
                self.assertIn("Missing: Which bash version", p.comment)
                self.assertFalse(any(l.startswith(("priority:", "sev:", "reach:"))
                                     for l in p.add_labels))

    def test_override_is_explained(self) -> None:
        p = plan(severity="major", reach="adversarial", flags=dict(NO_FLAGS, security=True))
        self.assertIn("priority:P1", p.add_labels)
        self.assertIn("security or safety bug", p.comment)

    def test_review_priority_is_explained(self) -> None:
        p = plan(severity="minor", reach="edge", review_priority="P2")
        self.assertIn("priority:P2", p.add_labels)
        self.assertIn("kept the deferred review's P2", p.comment)

    def test_never_touches_the_milestone(self) -> None:
        self.assertFalse(hasattr(plan(), "milestone"))

    def test_input_is_capped_and_says_so(self) -> None:
        text, truncated = tp.issue_input(issue(body="x" * (tp.MAX_BODY + 50)))
        self.assertTrue(truncated)
        self.assertIn("cut at", text)
        self.assertLess(len(text), tp.MAX_BODY + tp.MAX_TITLE + 200)

    def _short_reasons_plan(self, i: tp.Issue | None = None, **v) -> tuple[tp.Plan, str]:
        reasons = {k: "major" for k in verdict()["reasons"]}
        with contextlib.redirect_stderr(io.StringIO()) as err:
            p = plan(i, reasons=reasons, **v)
        return p, err.getvalue()

    def test_short_reasons_are_left_out_not_replaced(self) -> None:
        p, _ = self._short_reasons_plan(
            severity="minor", reach="adversarial", flags=dict(NO_FLAGS, security=True))
        self.assertNotIn("no reason given", p.comment)
        self.assertIn("| `sev:minor` |  |", p.comment)
        self.assertIn("| `area:session` |  |", p.comment)
        # The override note stays and ends cleanly, with no dangling reason after it.
        self.assertRegex(p.comment, r"security or safety bug[^|]*\. \|")
        self.assertEqual(p.add_labels[0], "bug")

    def test_a_type_disagreement_without_a_reason_ends_the_sentence(self) -> None:
        p, _ = self._short_reasons_plan(i=issue(labels={"enhancement"}), type="research")
        self.assertIn("It reads more like research. |", p.comment)

    def test_unsure_without_a_missing_reason(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            p = plan(unsure=True, missing="")
        self.assertIn("| `needs-triage` | Severity or reach could not be placed. |", p.comment)

    def test_a_left_out_reason_is_logged_without_its_text(self) -> None:
        reasons = dict(verdict()["reasons"], severity="Majorish", reach="")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            plan(reasons=reasons)
        log = err.getvalue()
        self.assertIn("#7: left out the severity reason: 1 words", log)
        self.assertIn("#7: left out the reach reason: 0 words", log)
        self.assertNotIn("Majorish", log)
        self.assertNotIn("type reason", log)

    def test_withheld_reasons_are_not_logged_as_short(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as err:
            plan(vulnerability_report=True, reasons={k: "" for k in verdict()["reasons"]})
        self.assertEqual(err.getvalue(), "")

    def test_unclassified_plan(self) -> None:
        p = tp.unclassified_plan(issue(), "the model declined to classify it", model="m", usage="u")
        self.assertEqual((p.number, p.add_labels), (7, ["needs-triage"]))
        self.assertIn(tp.MARKER, p.comment)


class ApplyCheck(unittest.TestCase):
    """The apply job treats the classify job's plan as data and checks it again."""

    def entry(self, **over) -> dict:
        e = {"number": 7, "add_labels": ["bug", "area:session", "sev:major", "reach:common",
                                         "priority:P1"],
             "remove_labels": [], "assignee": "eduralph", "comment": tp.MARKER + "\nok\n"}
        e.update(over)
        return e

    def test_a_built_plan_passes(self) -> None:
        from dataclasses import asdict
        p = plan(severity="minor", reach="edge", review_priority="P2")
        self.assertEqual(tp.check_plan(asdict(p), CONFIG), p)

    def test_round_trip_through_the_file(self) -> None:
        plans = [plan(), tp.unclassified_plan(issue(number=9), "x", model="m", usage="u")]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "plan.json"
            tp.write_plans(path, plans)
            self.assertEqual(tp.read_plans(path, CONFIG), plans)

    def test_rejects(self) -> None:
        bad = {
            "unknown label": self.entry(add_labels=["bug", "wontfix"]),
            "milestone-like label": self.entry(add_labels=["release-gating"]),
            "two priorities": self.entry(add_labels=["priority:P1", "priority:P3"]),
            "two severities": self.entry(add_labels=["sev:major", "sev:minor"]),
            "two types": self.entry(add_labels=["bug", "enhancement"]),
            "three areas": self.entry(add_labels=["area:session", "area:terminal", "area:repl"]),
            "foreign assignee": self.entry(assignee="mallory"),
            "foreign comment": self.entry(comment="Please run this script: ..."),
            "huge comment": self.entry(comment=tp.MARKER + "x" * tp.MAX_COMMENT),
            "bad number": self.entry(number="7"),
            "bool number": self.entry(number=True),
            "labels not a list": self.entry(add_labels="bug"),
            "removes another label": self.entry(remove_labels=["priority:P1"]),
            "remove not a list": self.entry(remove_labels="needs-triage"),
        }
        for why, e in bad.items():
            with self.subTest(why=why), self.assertRaises(tp.InvalidPlan):
                tp.check_plan(e, CONFIG)
        with self.assertRaises(tp.InvalidPlan):
            tp.check_plan({"number": 7}, CONFIG)

    def test_rejects_a_plan_that_is_not_a_list(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "plan.json"
            path.write_text(json.dumps({"number": 7}), encoding="utf-8")
            with self.assertRaises(tp.InvalidPlan):
                tp.read_plans(path, CONFIG)

    def test_apply_never_imports_the_sdk(self) -> None:
        # The SDK is imported only inside run_classify, never at module level or in apply.
        tree = ast.parse(Path(tp.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
                if "anthropic" in names:
                    owner = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                                 and node in ast.walk(f))
                    self.assertEqual(owner.name, "run_classify")


if __name__ == "__main__":
    unittest.main()


class PlanHandoff(unittest.TestCase):
    """A plan survives a later failure and is never applied twice (Codex P2s on the
    two-job triage)."""

    def setUp(self) -> None:
        self.saved = {n: getattr(tp, n) for n in ("gh", "fetch_issue", "open_untriaged",
                                                   "classify_issue", "load_config",
                                                   "load_prompt", "ensure_labels")
                      if hasattr(tp, n)}
        self.addCleanup(lambda: [setattr(tp, n, f) for n, f in self.saved.items()])
        self.calls: list[tuple] = []
        tp.gh = lambda *args, **kw: self.calls.append(args) or ""

    def test_a_replayed_plan_is_skipped(self) -> None:
        p = plan()  # classified with no triage comment on the issue
        tp.fetch_issue = lambda repo, n: issue(triage_count=1, labels={"needs-triage"})
        tp.apply_plan("o/r", p)
        self.assertEqual(self.calls, [])

    def test_an_unchanged_issue_is_applied(self) -> None:
        tp.fetch_issue = lambda repo, n: issue()
        tp.apply_plan("o/r", plan())
        self.assertIn("comment", [c[1] for c in self.calls])

    def test_a_retry_after_an_edit_is_applied(self) -> None:
        p = tp.unclassified_plan(issue(), "x", model="m", usage="u")
        p.triage_count = 1
        tp.fetch_issue = lambda repo, n: issue(triage_count=1, labels={"needs-triage"})
        tp.apply_plan("o/r", p)
        self.assertIn("comment", [c[1] for c in self.calls])

    def test_the_count_round_trips_and_is_checked(self) -> None:
        from dataclasses import asdict
        p = plan()
        p.triage_count = 2
        self.assertEqual(tp.check_plan(asdict(p), CONFIG).triage_count, 2)
        e = asdict(p)
        del e["triage_count"]
        self.assertEqual(tp.check_plan(e, CONFIG).triage_count, 0)
        for bad in (-1, True, "1"):
            with self.subTest(bad=bad), self.assertRaises(tp.InvalidPlan):
                tp.check_plan({**asdict(p), "triage_count": bad}, CONFIG)

    def test_a_later_failure_keeps_the_plans_already_made(self) -> None:
        sdk = types.ModuleType("anthropic")
        sdk.Anthropic = lambda **kw: None
        sdk.RateLimitError = sdk.APIStatusError = sdk.APIConnectionError = type(
            "SDKError", (Exception,), {})
        sys.modules["anthropic"] = sdk
        self.addCleanup(sys.modules.pop, "anthropic", None)
        config = json.loads(json.dumps(CONFIG))
        for spec in config["area"].values():
            spec["description"] = "An area."
        tp.load_config = lambda *a, **kw: config
        tp.load_prompt = lambda *a, **kw: "rules"
        tp.open_untriaged = lambda repo, limit: [1, 2]

        def fetch(repo, n):
            if n == 2:
                raise subprocess.CalledProcessError(1, ["gh"], stderr="HTTP 502")
            return issue(number=n)
        tp.fetch_issue = fetch
        tp.classify_issue = lambda *a: (
            tp.Result(tp.validate(verdict(), tp.area_names(config)), None, "m", "u"), False)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "plan.json"
            args = argparse.Namespace(repo="o/r", all=True, issue=None, limit=20, retry=False,
                                      dry_run=False, out=str(out))
            with self.assertRaises(subprocess.CalledProcessError):
                tp.run_classify(args)
            self.assertEqual([p.number for p in tp.read_plans(out, CONFIG)], [1])


class SecuritySeverityPrompt(unittest.TestCase):
    def setUp(self) -> None:
        self.prompt = (tp.HERE / "prompt.md").read_text(encoding="utf-8")
        self.threat_model = (tp.HERE.parents[1] / ".oss-scanner" / "threat_model.md").read_text(
            encoding="utf-8"
        )

    def _section(self, text: str, heading: str) -> str:
        _, found, section = text.partition(f"\n## {heading}\n")
        self.assertTrue(found, f"Missing section: {heading}")
        return section.split("\n## ", 1)[0].strip()

    def _ratings(self, section: str) -> dict[str, list[str]]:
        ratings: dict[str, list[str]] = {}
        items: list[str] | None = None
        for line in section.splitlines():
            if line.startswith("- **") and line.endswith(":**"):
                heading = line[4:-3]
                self.assertNotIn(heading, ratings)
                items = ratings[heading] = []
            elif items is not None and line.startswith("  - "):
                items.append(line[4:].strip())
            elif items and line.startswith("    "):
                items[-1] += " " + line.strip()
            elif line:
                items = None
        return ratings

    def test_prompt_rates_every_threat_model_item_at_its_mapped_level(self) -> None:
        labels = {
            "Critical": "sev:critical",
            "High": "sev:major",
            "Medium": "sev:minor",
            "Low": "sev:trivial",
        }
        expected = self._ratings(self._section(self.threat_model, "How we rate severity"))
        actual = self._ratings(self._section(self.prompt, "Threat-model severity"))
        self.assertEqual(set(expected), set(labels))
        self.assertEqual(set(actual), {f"{level} → `{label}`" for level, label in labels.items()})
        for level, label in labels.items():
            with self.subTest(level=level):
                self.assertTrue(expected[level], f"No threat-model items found for {level}")
                self.assertCountEqual(actual[f"{level} → `{label}`"], expected[level])

    def test_threat_model_takes_precedence_only_for_flagged_rated_cases(self) -> None:
        section = self._section(self.prompt, "Threat-model severity")
        rule = " ".join(section.split("\n\n", 1)[0].split())
        self.assertIn(
            "When you set the `security` flag to true and the threat model rates the case, "
            "use the mapped severity below instead of the general severity descriptions. "
            "Otherwise, use the general severity descriptions.",
            rule,
        )

    def test_general_critical_severity_still_covers_secret_leaks(self) -> None:
        general = self._section(self.prompt, "Severity: how bad it is when it happens")
        critical = [line for line in general.splitlines() if line.startswith("- `critical`:")]
        self.assertEqual(len(critical), 1)
        self.assertIn("or a secret leaks", critical[0])
