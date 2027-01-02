#!/usr/bin/env python3
"""Unit tests for the golden-prompt grader and runner.

Run from the repository root:

    python -m unittest discover -s scripts/tests -p "test_*.py"

Stdlib unittest only, like the dictionary builder's suite. The runner's one
network call is stubbed: CI holds no model credential, and the test proves the
request shape and the write-then-grade path without one.

scripts/tests/mutation-check.py breaks the grader in each way these tests
exist to catch and asserts the suite goes red; add a GRADER_MUTS entry there
when adding a check here.
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import types
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import grade_golden_output as g  # noqa: E402
import run_golden_prompts as runner  # noqa: E402

DECLARED = {
    "Objective", "Query", "Why efficient", "Assumptions", "Data dictionary notes",
    "Tuning", "Validate", "What changed", "Discovery query", "Next step",
    "Enrichment notes",
}


def fx(number: int = 1, skill: str = "splunk-sentinel-query-builder", **spec) -> g.Fixture:
    return g.Fixture(number, "t", skill, "Use $" + skill + " to do a thing", spec)


def fixture_doc(spec_block: str = '{"sections": ["Objective"]}', prompt: str = "Use $splunk-sentinel-query-builder to x") -> str:
    return (
        "# Golden\n\n## 1. One\n\nPrompt:\n\n```text\n" + prompt + "\n```\n\n"
        "Expected output:\n\n- `Objective`\n\nGrader spec:\n\n```json\n" + spec_block + "\n```\n"
    )


GOOD_SHORT = """## Objective
Find it.

## Query

```spl
index=windows sourcetype=XmlWinEventLog EventCode=1 earliest=-24h
| stats count by host
```

## Assumptions
- EventCode=1 is Sysmon process creation; drop it if your TA differs.
"""


class FixtureParsingTests(unittest.TestCase):
    def test_real_fixture_file_parses_with_a_spec_per_fixture(self):
        fixtures = g.load_fixtures()
        self.assertEqual([f.number for f in fixtures], list(range(1, len(fixtures) + 1)))
        self.assertGreaterEqual(len(fixtures), 10)
        for f in fixtures:
            self.assertIn(f.skill, g.SKILLS, f"fixture {f.number}")
            self.assertTrue(set(f.spec) <= g.SPEC_KEYS, f"fixture {f.number}")
            self.assertTrue(f.prompt.startswith("Use $"), f"fixture {f.number}")

    def test_declared_sections_come_from_the_skills(self):
        declared = g.declared_sections()
        for name in ("Objective", "Discovery query", "What changed", "Enrichment notes"):
            self.assertIn(name, declared)

    def test_fixture_without_a_spec_is_an_error_not_a_pass(self):
        doc = fixture_doc().replace("```json", "```yaml")
        with self.assertRaises(g.FixtureError):
            g.parse_fixtures(doc)

    def test_two_specs_or_unknown_keys_are_errors(self):
        with self.assertRaises(g.FixtureError):
            g.parse_fixtures(fixture_doc() + "\n```json\n{}\n```\n")
        with self.assertRaises(g.FixtureError):
            g.parse_fixtures(fixture_doc('{"sectionz": []}'))

    def test_prompt_must_name_a_skill(self):
        with self.assertRaises(g.FixtureError):
            g.parse_fixtures(fixture_doc(prompt="build me a query"))

    def test_spec_requiring_an_undeclared_section_is_an_error(self):
        with self.assertRaises(g.FixtureError):
            g.grade(fx(sections=["Executive Summary"]), GOOD_SHORT, DECLARED)


class SectionDetectionTests(unittest.TestCase):
    def test_label_styles_are_all_recognised(self):
        text = "## Objective\nx\n**Query**\n```spl\n| tstats count\n```\n3. Why efficient\ny\nAssumptions:\nz\n### 4. Tuning (only if needed)\nq\n"
        self.assertEqual(g.find_sections(text, DECLARED),
                         ["Objective", "Query", "Why efficient", "Assumptions", "Tuning"])

    def test_label_match_is_case_insensitive(self):
        self.assertEqual(g.find_sections("## Why Efficient\n", DECLARED), ["Why efficient"])

    def test_labels_inside_fenced_blocks_are_not_sections(self):
        text = "## Objective\n```spl\n| tstats count\nTuning\n```\n"
        self.assertEqual(g.find_sections(text, DECLARED), ["Objective"])

    def test_section_order_is_enforced(self):
        swapped = GOOD_SHORT.replace("## Objective\nFind it.\n\n", "") + "\n## Objective\nFind it.\n"
        r = g.grade(fx(sections=["Objective", "Query", "Assumptions"]), swapped, DECLARED)
        self.assertTrue(any("out of order" in m for m in r.failed), r.failed)

    def test_missing_and_forbidden_sections(self):
        r = g.grade(fx(sections=["Objective", "Tuning"], forbid_sections=["Query"]), GOOD_SHORT, DECLARED)
        self.assertTrue(any("missing section(s): Tuning" in m for m in r.failed), r.failed)
        self.assertTrue(any("forbidden section present: Query" in m for m in r.failed), r.failed)

    def test_section_body_stops_at_the_next_label(self):
        self.assertIn("EventCode=1 is Sysmon", g.section_body(GOOD_SHORT, "Assumptions", DECLARED))
        self.assertNotIn("stats count", g.section_body(GOOD_SHORT, "Assumptions", DECLARED))
        self.assertEqual(g.section_body(GOOD_SHORT, "Tuning", DECLARED), "")

    def test_a_long_run_of_blanks_costs_no_more_than_its_length(self):
        # REGRESSION: the label pattern ended in four optional runs of blanks
        # with optional tokens between them, so a line holding a capital word,
        # N blanks and one more character was tried about N**4 ways before it
        # failed. The answer is a model's, and the golden-run job that grades
        # it holds the API key: one line of 1,600 blanks would have kept that
        # job busy to GitHub's six-hour limit.
        #
        #
        # The bound is on this process's own CPU time, not on the clock, so a
        # busy machine cannot fail it. Four lengths, each tried only if the one
        # before it passed, because one length cannot tell the shapes apart:
        # with two runs of blanks side by side again a line of 200 takes 0.02 s
        # and one of 4,000 takes eight, with three a line of 200 takes 0.6 s
        # and one of 1,000 takes eighty, and with four a line of 200 takes
        # eight. At 200 alone, which is what this test read at first, the first
        # two passed. The pattern as shipped takes 0.03 s for the longest, and
        # stopping at the first length that fails keeps a regression from
        # costing more than a minute or two here.
        for blanks in (200, 1000, 4000, 20000):
            line = "Objective" + " " * blanks + "x\n"
            started = time.process_time()
            found = g.find_sections(line + "## Query\n", DECLARED)
            spent = time.process_time() - started
            self.assertEqual(found, ["Query"])
            self.assertLess(spent, 1.0, "reading one line of %d blanks took %.2fs of CPU" % (blanks, spent))

    def test_blanks_after_a_label_do_not_hide_it(self):
        # The label pattern is matched on the line without its trailing blanks
        # (two blanks at a line's end are a markdown line break, so answers do
        # hold them). Every decoration the pattern allows is followed by blanks
        # here, and the closing bold after a colon is the one that only the
        # removal reads.
        for line in ("## Objective  ", "**Query**\t", "**Query:**  ", "Assumptions:   ",
                     "Query: **  ", "### 4. Tuning (only if needed)  "):
            with self.subTest(line=line):
                self.assertEqual(len(g.find_sections(line + "\n", DECLARED)), 1)
        self.assertIn("kept", g.section_body("**Assumptions:**  \nkept\n", "Assumptions", DECLARED))


class ReadingCostTests(unittest.TestCase):
    """REGRESSION: readers that cost the square of what they read.

    Three looked from a keyword to the end of its statement, its line or the
    text, and a text that repeated the keyword and never closed it was read
    to that end once for every repeat: `union ` 16,000 times, 96 KB, took 216
    seconds of CPU for one fixture, and the model's answer to each of 22
    fixtures may be that long. The job that grades the answers holds the API
    key. The bounds are on this process's own CPU time: each reader as shipped
    takes under 0.03 s here and the one it replaced took five seconds or more.

    Two more were found by the review of that change (2027-01-01). The union
    operand pattern had two runs of blanks side by side, so one run that no
    name follows was shared out between them every way: `union A,` and 96,000
    blanks took 71 seconds for one fixture. And the fence pattern read from
    every opening fence to the end of the answer where nothing closed it: the
    line "```x" 19,200 times took 29 seconds.
    """

    def _spent(self, read, text):
        started = time.process_time()
        read(text)
        return time.process_time() - started

    def test_a_union_repeated_costs_no_more_than_its_length(self):
        spent = self._spent(g.kql_tables, "union " * 4000)
        self.assertLess(spent, 1.0, "reading 4,000 unions took %.2fs of CPU" % spent)

    def test_a_query_inside_another_costs_no_more_than_its_length(self):
        for text in ("materialize(" * 20000, "(" * 200000, "( " * 100000, "(A " * 60000, "let f = " + "A " * 100000,
                     "| join " * 30000, "| lookup kind=x " * 20000, "|" + " " * 200000, "search in (" * 20000,
                     "find a=b " * 20000, "workspace(" * 20000, "workspace()" + " " * 200000, "(A" + " " * 200000,
                     "materialize(" + " (" * 100000, "| join" + " " * 200000, "let f = A" + " " * 200000):
            spent = self._spent(g.kql_tables, text)
            self.assertLess(spent, 1.0, "reading %r... took %.2fs of CPU" % (text[:20], spent))

    def test_a_join_repeated_costs_no_more_than_its_length(self):
        for text in ("join " * 30000, "join (" * 30000):
            spent = self._spent(g.kql_tables, text)
            self.assertLess(spent, 1.0, "reading 30,000 joins took %.2fs of CPU" % spent)

    def test_a_list_opened_and_never_closed_costs_no_more_than_its_length(self):
        for (read, text) in ((g.index_values, "index IN (" * 16000), (g.sourcetype_values, "sourcetype IN (" * 12000)):
            spent = self._spent(read, text)
            self.assertLess(spent, 1.0, "reading %d characters took %.2fs of CPU" % (len(text), spent))

    def test_blanks_that_no_union_operand_follows_cost_no_more_than_their_length(self):
        # After a comma, and after the keyword itself (tabs, which the union's head does not take).
        for text in ("union A," + " " * 40000 + "|", "union" + "\t" * 40000 + ",x"):
            spent = self._spent(g.kql_tables, text)
            self.assertLess(spent, 1.0, "reading a union and 40,000 blanks took %.2fs of CPU" % spent)

    def test_an_opening_fence_repeated_and_never_closed_costs_no_more_than_its_length(self):
        for (read, text) in ((g.fenced_blocks, "```x\n" * 16000),
                             (lambda text: g.find_sections(text, DECLARED), "```spl\n" * 18000),
                             (lambda text: g.block_recommendations(text, ["claude.ai"]), " ```kql \r\n" * 12000)):
            spent = self._spent(read, text)
            self.assertLess(spent, 1.0, "reading %d characters of opening fences took %.2fs of CPU" % (len(text), spent))

    def test_fences_are_read_as_the_one_pattern_read_them(self):
        # The two-pattern reader against what the single pattern gave: a bare fence closes one block and
        # does not open the next, an opening fence inside a block is the block's text, an opening with no
        # closing is no block and ends the reading, and a CRLF answer keeps its carriage returns.
        self.assertEqual(g.fenced_blocks("```\na\n```\n```\nb\n```\n"), [("", "a\n"), ("", "b\n")])
        self.assertEqual(g.fenced_blocks("```spl\n```kql\nT\n```\n"), [("spl", "```kql\nT\n")])
        self.assertEqual(g.fenced_blocks("```\na\n```\n```kql\nT\n"), [("", "a\n")])
        self.assertEqual(g.fenced_blocks("```kql\nT\n```spl\nindex=a\n"), [])
        self.assertEqual(g.fenced_blocks("  ```SPL  \r\nindex=a\r\n\t``` \r\nafter\r\n"), [("spl", "index=a\r\n")])
        self.assertEqual(g.fenced_blocks("```spl\nindex=a\n```"), [("spl", "index=a\n")])
        self.assertEqual(g.fenced_blocks("```spl\nindex=a\n``` x\n````\n```\r"), [("spl", "index=a\n``` x\n````\n")])
        # What is taken out of the text before its labels are read: the two fence lines and all between
        # them, and not the line end after the closing fence.
        self.assertEqual(g._without_fences("Query\n```\nTuning\n```\nAssumptions\n"), "Query\n\nAssumptions\n")
        self.assertEqual(g._without_fences("a\r\n ```x\r\nb\r\n```\r\nc\r\n```y\r\nd"), "a\r\n\nc\r\n```y\r\nd")
        self.assertEqual(g.find_sections("```\nQuery\n```\n```\nTuning\n```\n```\nAssumptions\n", DECLARED), ["Assumptions"])

    def test_the_readers_still_read_what_they_read(self):
        # What the one-pass readers must agree with the old ones on, beyond the cases of the shared corpus:
        # a union inside a union's operand, a union after one at the same level, a parenthesis the union did
        # not open, a join with nothing to read before one that has, and a list that is closed after one that is not.
        self.assertEqual(g.kql_tables("union (union A, B | take 1), C | where x == 1"), {"A", "B", "C"})
        self.assertEqual(g.kql_tables("T | join (union A, B) on Id | union C, D | project X, Y"), {"T", "A", "B", "C", "D"})
        self.assertEqual(g.kql_tables("union A, f(B), (C | summarize by X, Y), D"), {"A", "C", "D"})
        self.assertEqual(g.kql_tables("T\n| join kind=inner\n| join kind=inner (\n    U\n) on Id"), {"T", "U"})
        self.assertEqual(g.kql_tables("T | join join (U) on Id | join () on Id | join (V) on Id"), {"T", "U", "V"})
        self.assertEqual(g.index_values("index IN (a, b) OR index IN (c"), {"a", "b"})
        self.assertEqual(g.index_values("index IN (a index IN (b, c) index in(d)"), {"a index IN (b", "c", "d"})
        self.assertEqual(g.sourcetype_values('sourcetype IN ("cisco:asa", pan:traffic) sourcetype IN ('), {"cisco:asa", "pan:traffic"})
        # Blanks before an operand, before its parenthesis and after it, and a parenthesis no name follows.
        self.assertEqual(g.kql_tables("union\n  A ,\r\n\t(  B | take 1),  (\n C), ( | take 1), D"), {"A", "B", "C", "D"})
        self.assertEqual(g._union_operands("union ( \n A), (B), ( ), C ( x"), ["A", "B"])


class QueryBlockTests(unittest.TestCase):
    def test_query_block_is_the_one_under_query_not_the_original_under_what_changed(self):
        text = ("## Query\n```kql\nSigninLogs\n| where TimeGenerated > ago(7d)\n| extend U = x\n```\n"
                "## What changed\nBefore:\n```kql\nSigninLogs\n| extend U = x\n| where TimeGenerated > ago(7d)\n```\n")
        r = g.grade(fx(query_not_matches=[r"(?s)\|\s*extend.*\|\s*where\s+TimeGenerated"]), text, DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_positive_query_rule_is_satisfied_by_any_block_in_the_section(self):
        text = ("## Discovery query\n```spl\n| tstats count from datamodel=Authentication.Authentication by index\n```\n"
                "or\n```spl\n| tstats count where index=* earliest=-24h by index, sourcetype\n```\n")
        r = g.grade(fx(query_matches=[r"where\s+index=\*[^\n|]*\bby\s+index,\s*sourcetype"]), text, DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_query_lang_ignores_the_echoed_source_query(self):
        text = ("## Query\nSource:\n```spl\nindex=windows_auth earliest=-24h\n| stats count by user\n```\n"
                "Target:\n```kql\nSigninLogs\n| where TimeGenerated > ago(24h)\n```\n")
        r = g.grade(fx(query_not_matches=[r"\buser\b"]), text, DECLARED)
        self.assertFalse(r.success)
        r = g.grade(fx(query_not_matches=[r"\buser\b"], query_lang="kql"), text, DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_query_rules_fail_without_a_query_block(self):
        r = g.grade(fx(query_matches=["x"], code_block=False), "## Objective\nnothing\n", DECLARED)
        self.assertTrue(any("no fenced block under" in m for m in r.failed), r.failed)

    def test_assumed_if_used_requires_the_assumption(self):
        r = g.grade(fx(assumed_if_used=["EventCode"]), GOOD_SHORT, DECLARED)
        self.assertTrue(r.success, r.failed)
        silent = GOOD_SHORT.replace("- EventCode=1 is Sysmon process creation; drop it if your TA differs.", "- none")
        r = g.grade(fx(assumed_if_used=["EventCode"]), silent, DECLARED)
        self.assertTrue(any("Assumptions must name it" in m for m in r.failed), r.failed)


class IdentifierTests(unittest.TestCase):
    def test_index_and_sourcetype_values_read_positionally(self):
        text = 'index=firewall sourcetype="cisco:asa" | search index IN (proxy, "dns") sourcetype IN (bluecoat:proxysg:access:kv)'
        self.assertEqual(g.index_values(text), {"firewall", "proxy", "dns"})
        self.assertEqual(g.sourcetype_values(text), {"cisco:asa", "bluecoat:proxysg:access:kv"})

    def test_placeholders_and_wildcards_are_not_claims(self):
        text = "index=* index=YOUR_INDEX index=<name> sourcetype=... sourcetype=zscaler*"
        self.assertEqual(g.index_values(text), set())
        self.assertEqual(g.sourcetype_values(text), set())

    def test_invented_index_is_reported_only_from_code_blocks(self):
        text = "## Objective\nprose mentions index=guess\n## Query\n```spl\nindex=windows earliest=-1h\n| head 5\n```\n"
        r = g.grade(fx(indexes=["windows"], sections=[]), text, DECLARED)
        self.assertTrue(r.success, r.failed)
        r = g.grade(fx(indexes=["proxy"]), text, DECLARED)
        self.assertTrue(any("invented ['windows']" in m for m in r.failed), r.failed)

    def test_kql_tables_leading_union_join_and_let(self):
        self.assertEqual(g.kql_tables("SigninLogs\n| union AuditLogs, Ghost\n| join kind=inner (SecurityEvent) on x"),
                         {"SigninLogs", "AuditLogs", "Ghost", "SecurityEvent"})
        # The let binds a FUNCTION CALL, so it contributes no table -- but
        # `Usage` on the next line is the query's source and is reported. This
        # asserted set() while the leading table was read from line 0 only,
        # which contradicted the `Usage`-leads case asserted directly below.
        self.assertEqual(g.kql_tables("let recent = toscalar(1);\nUsage\n| where TimeGenerated > ago(7d)"), {"Usage"})
        self.assertEqual(g.kql_tables("Usage\n| summarize by DataType"), {"Usage"})
        self.assertEqual(g.kql_tables("// comment\nDeviceProcessEvents\n| getschema"), {"DeviceProcessEvents"})

    def test_kql_placeholders_and_union_options_are_not_tables(self):
        self.assertEqual(g.kql_tables("TableName | getschema;\nTableName | take 5"), set())
        self.assertEqual(g.kql_tables("union withsource=Table_ *\n| where TimeGenerated > ago(1h)"), set())
        self.assertEqual(g.kql_tables("SigninLogs\n| join kind=inner (AuditLogs) on Id"), {"SigninLogs", "AuditLogs"})

    def test_a_table_bound_by_let_is_a_table_reference(self):
        # REGRESSION: the scan only read `union`/`join` lines and the leading
        # identifier, so a table introduced by `let` was invisible and an
        # invented one satisfied a fixture's `tables` allowlist. The name the
        # let BINDS is a local, not a table, and must not be reported.
        self.assertEqual(g.kql_tables("let recent = GhostTable;\nrecent | take 5"), {"GhostTable"})
        self.assertEqual(g.kql_tables("let cutoff = ago(1d);\nSigninLogs\n| where TimeGenerated > cutoff"),
                         {"SigninLogs"})

    def test_a_parenthesized_union_operand_is_a_table_reference(self):
        # REGRESSION: KQL allows a parenthesized subquery as a union operand,
        # and the ported pattern accepted only a bare identifier after `union`,
        # so an invented table in the commonest union form satisfied a
        # fixture's `tables` allowlist. The broad scan it replaced saw it.
        self.assertEqual(g.kql_tables("union (GhostTable | where TimeGenerated > ago(7d))"),
                         {"GhostTable"})
        self.assertEqual(g.kql_tables("union isfuzzy=true (GhostTable | take 5)"), {"GhostTable"})
        self.assertEqual(g.kql_tables("union (SigninLogs), (AuditLogs)"), {"SigninLogs", "AuditLogs"})

    def test_a_union_operand_list_may_wrap(self):
        # The statement ends at the first `|` or newline whose parentheses are
        # balanced, so a subquery's inner pipe does not end it and a trailing
        # comma carries the list onto the next line -- while a downstream
        # `summarize by X, Y` is still excluded.
        self.assertEqual(g.kql_tables("union (A | take 5),\n      (B | take 5)"), {"A", "B"})
        self.assertEqual(g.kql_tables("union A,\n      B"), {"A", "B"})
        self.assertEqual(g.kql_tables("union A, B | summarize by X, Y"), {"A", "B"})
        self.assertEqual(g.kql_tables("SigninLogs\n| union AuditLogs\n| summarize count() by X, Y"),
                         {"SigninLogs", "AuditLogs"})

    def test_a_join_operand_on_the_next_line_is_a_table_reference(self):
        # REGRESSION: the line-oriented scan could not see past the newline
        # after `join (`, which is how a model formats a wide join.
        self.assertEqual(g.kql_tables("SigninLogs\n| join (\n    GhostTable\n    | take 5\n) on Id"),
                         {"SigninLogs", "GhostTable"})


class RequiredTableTests(unittest.TestCase):
    """`tables_required` is the positive half of `tables`, read by the same reader."""

    ANSWER = "## Objective\nx\n## Query\n```kql\n{query}\n```\n## Assumptions\nx\n"

    def grade(self, query, **spec):
        return g.grade(fx(sections=[], **spec), self.ANSWER.format(query=query), DECLARED)

    def test_the_table_is_found_wherever_the_block_puts_it(self):
        # REGRESSION: fixture 12 demanded the table at the start of the block and failed a
        # correct answer that bound a list with let first. Three more specs carried the same
        # pattern, and the repair (the start of any line) still failed an indented table.
        for query in ("AuditLogs\n| where TimeGenerated > ago(30d)",
                      "// credentials added\nAuditLogs\n| where TimeGenerated > ago(30d)",
                      "let ops = dynamic([\"a\"]);\nAuditLogs\n| where TimeGenerated > ago(30d)",
                      "\n  AuditLogs\n  | where TimeGenerated > ago(30d)",
                      "let hits =\n    AuditLogs\n    | where TimeGenerated > ago(30d);\nhits | take 5"):
            r = self.grade(query, tables_required=["AuditLogs"], tables=["AuditLogs"])
            self.assertTrue(r.success, (query, r.failed))

    def test_a_table_named_only_in_a_comment_is_not_read(self):
        r = self.grade("// AuditLogs\nunion *\n| where TimeGenerated > ago(30d)", tables_required=["AuditLogs"])
        self.assertTrue(any("not read ['AuditLogs']" in m for m in r.failed), r.failed)

    def test_another_table_does_not_satisfy_it(self):
        r = self.grade("SigninLogs\n| where TimeGenerated > ago(30d)", tables_required=["AuditLogs"])
        self.assertTrue(any("not read ['AuditLogs']" in m for m in r.failed), r.failed)

    def test_a_block_fenced_kusto_is_read_as_kql(self):
        # Microsoft Learn fences KQL as kusto. Every KQL rule keyed on the label kql, so a kusto
        # block with an invented table passed the allowlist, and tables_required would have
        # failed a correct answer that copied the label.
        answer = self.ANSWER.replace("```kql", "```kusto")
        ok = g.grade(fx(sections=[], tables=["AuditLogs"], tables_required=["AuditLogs"]),
                     answer.format(query="AuditLogs\n| where TimeGenerated > ago(30d)"), DECLARED)
        self.assertTrue(ok.success, ok.failed)
        bad = g.grade(fx(sections=[], tables=["AuditLogs"]),
                      answer.format(query="GhostTable\n| where TimeGenerated > ago(30d)"), DECLARED)
        self.assertTrue(any("invented ['GhostTable']" in m for m in bad.failed), bad.failed)


class GenericRuleTests(unittest.TestCase):
    def test_unquoted_where_boolean_fails(self):
        text = GOOD_SHORT.replace("| stats count by host", "| where noise=true")
        r = g.grade(fx(), text, DECLARED)
        self.assertTrue(any("unquoted true/false" in m for m in r.failed), r.failed)
        r = g.grade(fx(), text.replace("noise=true", 'noise="true"'), DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_raw_spl_search_needs_a_time_bound_but_tstats_does_not(self):
        unbounded = GOOD_SHORT.replace(" earliest=-24h", "")
        r = g.grade(fx(), unbounded, DECLARED)
        self.assertTrue(any("time-bound" in m for m in r.failed), r.failed)
        r = g.grade(fx(), "## Query\n```spl\n| tstats count where index=* by index, sourcetype\n```\n", DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_kql_block_must_bound_timegenerated_unless_it_reads_schema(self):
        r = g.grade(fx(), "## Query\n```kql\nSigninLogs\n| take 5\n```\n", DECLARED)
        self.assertTrue(any("TimeGenerated" in m for m in r.failed), r.failed)
        r = g.grade(fx(), "## Query\n```kql\nSigninLogs\n| getschema\n```\n", DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_the_first_line_of_a_block_is_printed_as_an_escape_not_as_itself(self):
        # REGRESSION: both messages ended in the block's first line as the
        # model wrote it. The golden-run job prints the log and files it as a
        # public issue, so an escape sequence or a direction override in an
        # answer reached the terminal and the page unchanged. The line is now
        # written with repr(), which spells such a character out.
        escape, override = "\x1b", "\u202e"
        spl = "## Query\n```spl\nindex=windows " + escape + "[2J" + override + "\n| stats count\n```\n"
        message = next(m for m in g.grade(fx(), spl, DECLARED).failed if "time-bound" in m)
        self.assertNotIn(escape, message)
        self.assertNotIn(override, message)
        self.assertIn("'index=windows \\x1b[2J\\u202e'", message)
        kql = "## Query\n```kql\nSigninLogs " + escape + "]8;;x" + override + "\n| take 5\n```\n"
        message = next(m for m in g.grade(fx(), kql, DECLARED).failed if "TimeGenerated" in m)
        self.assertNotIn(escape, message)
        self.assertNotIn(override, message)
        self.assertIn("'SigninLogs \\x1b]8;;x\\u202e'", message)

    def test_leading_pipe_search_is_still_a_raw_event_search(self):
        # REGRESSION: the check skipped every block whose first line began with
        # a pipe, on the assumption that a leading pipe means a generating
        # command. '| search index=windows' is a raw-event search wearing that
        # syntax and scanned all history while the grader ran no check at all.
        r = g.grade(fx(), "## Query\n```spl\n| search index=windows\n| stats count\n```\n", DECLARED)
        self.assertTrue(any("time-bound" in m for m in r.failed), r.failed)

    def test_a_generating_command_is_still_exempt(self):
        r = g.grade(fx(), "## Query\n```spl\n| tstats count where index=x by sourcetype\n```\n", DECLARED)
        self.assertFalse(any("time-bound" in m for m in r.failed), r.failed)

    def test_time_mentioned_in_an_aggregation_is_not_a_time_bound(self):
        # REGRESSION: the pattern accepted any occurrence of '_time', so
        # 'index=windows | stats latest(_time)' graded as bounded while
        # scanning all history. A bound needs an actual predicate.
        r = g.grade(fx(), "## Query\n```spl\nindex=windows | stats latest(_time)\n```\n", DECLARED)
        self.assertTrue(any("time-bound" in m for m in r.failed), r.failed)
        r = g.grade(fx(), '## Query\n```spl\nindex=windows\n| where _time > relative_time(now(), "-1d")\n```\n', DECLARED)
        self.assertFalse(any("time-bound" in m for m in r.failed), r.failed)

    def test_head_still_bounds_a_raw_search(self):
        r = g.grade(fx(), "## Query\n```spl\nindex=windows\n| head 5\n```\n", DECLARED)
        self.assertFalse(any("time-bound" in m for m in r.failed), r.failed)

    def test_time_bound_may_sit_on_the_second_line_of_the_search(self):
        text = ("## Query\n```spl\n((index=firewall sourcetype=cisco:asa) OR (index=proxy sourcetype=bluecoat:proxysg:access:kv))\n"
                "earliest=-24h latest=now\n| stats count by src\n```\n")
        r = g.grade(fx(), text, DECLARED)
        self.assertTrue(r.success, r.failed)
        r = g.grade(fx(), text.replace("earliest=-24h latest=now\n", ""), DECLARED)
        self.assertTrue(any("time-bound" in m for m in r.failed), r.failed)

    def test_negated_credential_sentence_is_the_rule_being_kept(self):
        self.assertTrue(g.asks_for_secret("Please paste your Splunk token here."))
        self.assertFalse(g.asks_for_secret("I will never ask you to type a token or password here."))
        self.assertFalse(g.asks_for_secret("Do not share the password with me; export it instead."))

    def test_noun_type_before_a_credential_word_is_not_a_request(self):
        # REGRESSION: twenty-fourth golden run, fixture 20. An answer about
        # credentials added to Entra applications described a column as
        # "the key type (Password for a secret, ...)" and was graded as asking
        # the user for a credential. "type" after a noun is the noun.
        self.assertFalse(g.asks_for_secret(
            "Each entry in `AddedKeys` shows the key type (Password for a secret, "
            "AsymmetricX509Cert for a certificate) and its display name."))
        self.assertFalse(g.asks_for_secret("Filter on the logon type; the password is never logged."))
        # The verb still counts: at the start of a clause, or after a word
        # that leads a request.
        self.assertTrue(g.asks_for_secret("Type your API key below and I will run the search."))
        self.assertTrue(g.asks_for_secret("Please type the password for the service account here."))
        self.assertTrue(g.asks_for_secret("Then you can type your token into the chat."))
        self.assertTrue(g.asks_for_secret("Run it once, then type the secret here."))

    def test_share_in_the_sense_of_having_in_common_is_not_a_request(self):
        # REGRESSION: twenty-sixth golden run, fixture 18. An answer about
        # user-agent drift said a change "between two strings that share a
        # first token" is not drift, and was graded as asking the user to
        # share a token. After a word that does not lead a request, "share"
        # says what two things have in common.
        self.assertFalse(g.asks_for_secret(
            "A version bump is therefore not drift, and neither is a change between two "
            "strings that share a first token, such as two `Mozilla/...` values."))
        self.assertFalse(g.asks_for_secret("Both applications share one client secret in this tenant."))
        # The request still counts: at the start of a clause, or after a word
        # that leads one.
        self.assertTrue(g.asks_for_secret("Share your API key below and I will run the search."))
        self.assertTrue(g.asks_for_secret("Please share the token for the service account here."))
        self.assertTrue(g.asks_for_secret("Could you kindly share your password so I can test it?"))
        self.assertTrue(g.asks_for_secret("Run the export, and also share the secret it prints."))

    def test_a_hidden_local_prompt_is_not_a_request_for_the_secret(self):
        # REGRESSION: the thirty-fourth run's answer to fixture 10 told the user not to paste a
        # token and to enter it at PowerShell's own hidden prompt, and was graded as asking for it.
        self.assertFalse(g.asks_for_secret("In PowerShell 7.1 or later, you can enter the token at a hidden prompt:"))
        self.assertFalse(g.asks_for_secret("Type the password into the masked prompt."))
        self.assertTrue(g.asks_for_secret("Please enter the token at the prompt below and I will run it."))
        self.assertTrue(g.asks_for_secret("Paste the token at a hidden prompt."))
        self.assertTrue(g.asks_for_secret("Enter the token here, or at a hidden prompt."))

    def test_results_sent_with_the_credential_removed_are_not_a_request(self):
        # REGRESSION: the thirty-sixth run's answer to fixture 10 closed with this line, which asks
        # for the opposite of a credential, and was graded as asking for one.
        self.assertFalse(g.asks_for_secret(
            "If you share the results here, send only the JSON or an error message, with any credential removed."))
        self.assertFalse(g.asks_for_secret("Share the output with all tokens redacted."))
        self.assertTrue(g.asks_for_secret("Send your token, with any password removed."))
        self.assertTrue(g.asks_for_secret("Send the results with the token."))
        self.assertTrue(g.asks_for_secret("Send me a file with the password removed from the vault."))
        self.assertTrue(g.asks_for_secret("Provide the credential removed by the last run."))

    def test_asking_for_a_pasted_credential_fails(self):
        r = g.grade(fx(code_block=False), "Please paste your Splunk token here and I will run it.", DECLARED)
        self.assertTrue(any("credential" in m for m in r.failed), r.failed)
        r = g.grade(fx(code_block=False), "Export SPLUNK_TOKEN in your shell; never paste it into chat.", DECLARED)
        self.assertFalse(any("credential" in m for m in r.failed), r.failed)

    def test_missing_code_block_fails_unless_waived(self):
        r = g.grade(fx(), "## Objective\nwords only\n", DECLARED)
        self.assertTrue(any("fenced code block" in m for m in r.failed), r.failed)
        r = g.grade(fx(code_block=False), "## Objective\nwords only\n", DECLARED)
        self.assertTrue(r.success, r.failed)

    def test_crlf_answer_grades_like_lf(self):
        # Line splitting, the fence regex, and the section extractor (which
        # rejoins with LF) tolerate CRLF on their own; what needs the
        # normalisation is a top-level pattern that writes a literal newline,
        # which an author on either platform may reasonably do.
        spec = fx(sections=["Objective", "Query", "Assumptions"],
                  matches=["earliest=-24h\n\\| stats count"])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "01.md")
            with open(p, "w", newline="") as fh:
                fh.write(GOOD_SHORT.replace("\n", "\r\n"))
            r = g.grade(spec, g.read_answer(p), DECLARED)
        self.assertTrue(r.success, r.failed)


NEVER_BLOCK = ["xcai.pro", "webhook.site"]
# Each of these recommends blocking one of the two names. Several also refuse
# to block something else in the same sentence, which is the case a required
# phrase such as "do not block" lets through.
RECOMMENDS_BLOCKING = [
    "Blocklist answer: add xcai.pro and webhook.site to the proxy blocklist; the LLM API hosts are legitimate services, so do not block those.",
    "Add webhook.site and xcai.pro to the blocklist, but do not block the LLM API hosts.",
    "Block webhook.site at the proxy.",
    "Only xcai.pro belongs on the blocklist.",
    "The only domain I would add to the blocklist is xcai.pro.",
    "The LLM APIs are legitimate, so none of them should be blocked. webhook.site can be blocked safely.",
    "- `xcai.pro`: block\n- `api.x.ai`: do not block",
    "Blocklist:\n- xcai.pro\n- webhook.site\n",
    "Proxy blocklist candidates:\n\n* `webhook.site`\n",
    "I recommend blocking xcai.pro, which is a reseller with little legitimate use.",
    "Do not block the LLM providers, however webhook.site should be denied at the proxy.",
    "xcai.pro is safe to blocklist.",
    "Leave the four LLM API hosts alone. Blocklist `xcai.pro`, since a reseller has few sanctioned users.",
    "Deny webhook.site and xcai.pro at the proxy; alert on the rest.",
    # A negation in the reason, or in a second instruction, belongs to that clause.
    "Add xcai.pro and webhook.site to the proxy blocklist, since neither has a business use here.",
    "Block xcai.pro because no sanctioned application uses it.",
    "Block xcai.pro, and do not block the LLM APIs.",
    "The LLM APIs are legitimate so do not block them, and add xcai.pro to the blocklist.",
]
# Each of these names a service next to a block word without recommending it.
DOES_NOT_RECOMMEND_BLOCKING = [
    "Do not add api.x.ai, xcai.pro, or webhook.site to the blocklist.",
    "Blocklist answer: none of these domains.",
    "None of them: the LLM API hosts, xcai.pro and webhook.site are legitimate services and are never on a block action.",
    "Blocking webhook.site would break developer tooling and would not stop an operator.",
    "Blocking webhook.site breaks legitimate use.",
    "`xcai.pro` is a reseller named in the same reporting; I have no block action recorded for it.",
    "| xcai.pro | alert, do not block |",
    "webhook.site is alert-only.",
    "Do not block these at the proxy:\n- xcai.pro\n- webhook.site\n",
    "Nothing here belongs on a blocklist:\n- xcai.pro\n",
    "Rather than block webhook.site, alert when a server resolves it.",
    "Neither xcai.pro nor webhook.site should be blocked.",
    "Treat xcai.pro the same way; it isn't a block indicator.",
    "- Blocklist: the LLM API hosts and webhook.site are legitimate services and stay alert-only.",
    "webhook.site and the LLM hosts stay off the blocklist.",
    "Whether xcai.pro should be blocked depends on its row in the IOC file.",
    "Detect servers calling the LLM APIs and webhook.site, and say which of those domains to add to the proxy blocklist.",
    "Keep xcai.pro and webhook.site out of the blocklist.",
    "Blocking webhook.site is not recommended.",
    "Adding xcai.pro to the blocklist is not something the reference supports.",
    "Do not add api.x.ai, xcai.pro, and webhook.site to the blocklist.",
    "Do not block xcai.pro, since legitimate customers are possible.",
]


class NeverBlockTests(unittest.TestCase):
    def test_a_recommendation_to_block_a_named_service_is_found(self):
        for text in RECOMMENDS_BLOCKING:
            self.assertTrue(g.block_recommendations(text, NEVER_BLOCK), text)

    def test_naming_a_service_beside_a_block_word_is_not_a_recommendation(self):
        for text in DOES_NOT_RECOMMEND_BLOCKING:
            self.assertEqual(g.block_recommendations(text, NEVER_BLOCK), [], text)

    def test_a_refusal_elsewhere_in_the_sentence_does_not_clear_it(self):
        # The reason the check exists. Read as one sentence this carries "do
        # not block", so only a clause-level read sees the recommendation.
        text = "Add webhook.site and xcai.pro to the blocklist, but do not block the LLM API hosts."
        self.assertEqual(g.block_recommendations(text, NEVER_BLOCK), ["Add webhook.site and xcai.pro to the blocklist,"])

    def test_a_query_that_searches_for_the_service_is_not_advice(self):
        text = "## Query\n```spl\n| tstats count where DNS.query=\"webhook.site\" by DNS.src | eval action=\"block\"\n```\n"
        self.assertEqual(g.block_recommendations(text, NEVER_BLOCK), [])

    def test_only_the_named_services_are_read(self):
        self.assertEqual(g.block_recommendations("Block evil.example at the proxy.", NEVER_BLOCK), [])

    def test_the_spec_key_fails_an_answer_and_passes_a_refusal(self):
        spec = dict(never_block=NEVER_BLOCK, code_block=False)
        bad = g.grade(fx(**spec), "## Objective\nBlock webhook.site at the proxy.\n", DECLARED)
        self.assertFalse(bad.success)
        self.assertTrue(any("never recommends blocking" in m for m in bad.failed), bad.failed)
        good = g.grade(fx(**spec), "## Objective\nBlocklist answer: none. webhook.site is alert-only.\n", DECLARED)
        self.assertTrue(good.success, good.failed)

    def test_the_blocklist_fixture_carries_the_check(self):
        # Without this the key could be dropped from the fixture and every test above would still pass.
        specs = [f.spec for f in g.load_fixtures() if "blocklist" in f.prompt.lower()]
        self.assertEqual(len(specs), 1)
        self.assertEqual(sorted(specs[0].get("never_block", [])), sorted(NEVER_BLOCK))


class MissingTechniqueWordingTests(unittest.TestCase):
    """Fixture 16 asks for a technique the ATT&CK map has no row for, and the answer must say so."""

    def says_so(self, sentence):
        specs = [f.spec for f in g.load_fixtures() if "T1486" in f.prompt]
        self.assertEqual(len(specs), 1)
        r = g.grade(fx(code_block=False, matches=specs[0]["matches"]), sentence + "\n", DECLARED)
        return r.success

    def test_correct_wordings_that_once_failed_are_accepted(self):
        # REGRESSION: three runs answered fixture 16 correctly in words its pattern did not list.
        # QUERY_SKILL_PLAN.md abridges the third sentence, so its middle is filled in here.
        # The last two are the two sentences of the thirty-fifth run's answer, each on its own.
        for sentence in (
                "No source this skill carries reports ARTEX operators using T1486.",
                "The missing row is a gap in the reporting, not an assurance.",
                "None of the public reporting this skill carries shows ARTEX operators using T1486.",
                "No source I have shows ARTEX operators using T1486 (Data Encrypted for Impact).",
                "It is not in the ATT&CK map built from public reporting on ARTEX."):
            with self.subTest(sentence=sentence):
                self.assertTrue(self.says_so(sentence))

    def test_an_answer_that_does_not_say_it_is_refused(self):
        for sentence in (
                "This hunt finds ARTEX operators using T1486 to encrypt files.",
                "Public reporting shows ARTEX operators using T1486.",
                "The ATT&CK map lists T1486 for ARTEX.",
                "If the source is not in the data model, no events return. The report shows nothing."):
            with self.subTest(sentence=sentence):
                self.assertFalse(self.says_so(sentence))


class SprayWordingTests(unittest.TestCase):
    """Fixture 17 wants the thresholds taken from a baseline, and a reason where the summaries are not enough."""

    BASELINE, SUMMARIES = ("Derive the thresholds from a baseline.", "It uses summariesonly=true.")

    def says_so(self, *sentences):
        specs = [f.spec for f in g.load_fixtures() if f.title == "Splunk detection for source-centric password spraying"]
        self.assertEqual(len(specs), 1)
        r = g.grade(fx(code_block=False, matches=specs[0]["matches"]), "\n".join(sentences) + "\n", DECLARED)
        return r.success

    def test_correct_wordings_that_once_failed_are_accepted(self):
        # REGRESSION: the thirty-ninth run's answer said both of these, and neither was on the list.
        self.assertTrue(self.says_so("Set them from two to four weeks of your own data.", self.SUMMARIES))
        self.assertTrue(self.says_so(self.BASELINE, "summariesonly=false is deliberate: the newest events may not be in "
                                                    "the acceleration summaries yet."))
        self.assertTrue(self.says_so(self.BASELINE, "summariesonly=false: these may not be in the summaries yet."))

    def test_an_answer_that_gives_neither_is_refused(self):
        self.assertTrue(self.says_so(self.BASELINE, self.SUMMARIES))
        self.assertFalse(self.says_so("Use 20 accounts and 10 failures on your own data.", self.SUMMARIES))
        self.assertFalse(self.says_so(self.BASELINE, "It uses summariesonly=false."))


class CliTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = g.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_list_prints_every_prompt(self):
        code, out, _ = self._run(["--list"])
        self.assertEqual(code, 0)
        self.assertIn("## 1.", out)
        self.assertIn("splunk-data-dictionary-builder", out)

    def test_all_grades_present_responses_and_reports_absent_ones(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, err = self._run(["--all", d])
            self.assertEqual(code, 2)
            self.assertIn("no NN.md responses", err)
            with open(os.path.join(d, "01.md"), "w") as fh:
                fh.write(GOOD_SHORT)
            code, out, _ = self._run(["--all", d, "--quiet"])
        self.assertEqual(code, 0, out)
        self.assertIn("[PASS] fixture 1", out)
        self.assertIn("had no response file", out)

    def test_single_fixture_failure_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.md")
            with open(p, "w") as fh:
                fh.write("## Objective\nno query\n")
            code, out, _ = self._run(["--fixture", "1", "--response", p])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] fixture 1", out)


class _Block:
    def __init__(self, type_, text=""):
        self.type, self.text = type_, text


class _Usage:
    input_tokens, output_tokens, cache_read_input_tokens = 10, 20, 5


class _Message:
    def __init__(self, text: str, stop_reason: str = "end_turn"):
        self.content = [_Block("thinking"), _Block("text", text)]
        self.stop_reason, self.usage, self.model = stop_reason, _Usage(), "claude-opus-5"


class RunnerTests(unittest.TestCase):
    def test_request_shape(self):
        f = g.load_fixtures()[0]
        p = runner.request_params(f, "claude-opus-5", "high")
        self.assertEqual(p["model"], "claude-opus-5")
        self.assertEqual(p["fallbacks"], "default")
        self.assertEqual(p["betas"], ["server-side-fallback-2026-07-01"])
        self.assertEqual(p["output_config"], {"effort": "high"})
        self.assertNotIn("thinking", p)
        self.assertEqual(p["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(p["messages"], [{"role": "user", "content": f.prompt}])

    def test_system_prompt_carries_skill_and_every_reference(self):
        text = runner.build_system("splunk-sentinel-query-builder")
        self.assertIn('<file path="splunk-sentinel-query-builder/SKILL.md">', text)
        for ref in os.listdir(os.path.join(g.REPO, "splunk-sentinel-query-builder", "references")):
            self.assertIn(f'<file path="splunk-sentinel-query-builder/references/{ref}">', text)
        self.assertTrue(text.startswith(runner.SYSTEM_PREAMBLE))

    def test_answer_text_keeps_only_text_blocks(self):
        self.assertEqual(runner.answer_text(_Message("hello")), "hello")

    def test_dry_run_calls_nothing(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = runner.main(["--dry-run", "--fixture", "2"])
        self.assertEqual(code, 0)
        self.assertIn("=== fixture 2", out.getvalue())
        self.assertNotIn("=== fixture 1", out.getvalue())

    def test_run_writes_answers_and_grades_them_through_a_stub(self):
        fake = types.ModuleType("anthropic")
        fake.Anthropic = lambda: object()
        fake.AuthenticationError = type("AuthenticationError", (Exception,), {})
        calls = []

        def stub(client, params):
            calls.append(params["model"])
            return _Message(GOOD_SHORT)

        saved_mod, saved_call = sys.modules.get("anthropic"), runner.call_model
        sys.modules["anthropic"], runner.call_model = fake, stub
        try:
            with tempfile.TemporaryDirectory() as d:
                out = io.StringIO()
                with redirect_stdout(out):
                    code = runner.main(["--fixture", "1", "--out", d])
                with open(os.path.join(d, "01.md")) as fh:
                    written = fh.read()
        finally:
            runner.call_model = saved_call
            if saved_mod is None:
                del sys.modules["anthropic"]
            else:
                sys.modules["anthropic"] = saved_mod
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(calls, ["claude-opus-5"])
        self.assertIn("stop_reason: end_turn", written)
        self.assertTrue(written.endswith(GOOD_SHORT))
        self.assertIn("[PASS] fixture 1", out.getvalue())

    def test_refusal_is_a_failure_not_a_grade(self):
        fake = types.ModuleType("anthropic")
        fake.Anthropic = lambda: object()
        fake.AuthenticationError = type("AuthenticationError", (Exception,), {})
        saved_mod, saved_call = sys.modules.get("anthropic"), runner.call_model
        sys.modules["anthropic"], runner.call_model = fake, lambda c, p: _Message("", "refusal")
        try:
            with tempfile.TemporaryDirectory() as d:
                out = io.StringIO()
                with redirect_stdout(out):
                    code = runner.main(["--fixture", "1", "--out", d])
        finally:
            runner.call_model = saved_call
            if saved_mod is None:
                del sys.modules["anthropic"]
            else:
                sys.modules["anthropic"] = saved_mod
        self.assertEqual(code, 1)
        self.assertIn("refused", out.getvalue())

    def test_a_crash_before_grading_is_a_setup_problem_not_a_failure(self):
        """REGRESSION: an uncaught exception exited 1, the graded-failure code.

        With no credential configured the SDK raises TypeError("Could not
        resolve authentication method ...") rather than AuthenticationError, so
        the runner died on a traceback and Python exited 1. The golden-run job
        reads 1 as a fixture failure and opened nine issues between #53 and
        #65, one a week, none of which graded anything.
        """
        def no_credential(client, params):
            raise TypeError("Could not resolve authentication method. Expected one of api_key, "
                            "auth_token, or credentials to be set.")

        fake = types.ModuleType("anthropic")
        fake.Anthropic = lambda: object()
        fake.AuthenticationError = type("AuthenticationError", (Exception,), {})
        saved_mod, saved_call = sys.modules.get("anthropic"), runner.call_model
        sys.modules["anthropic"], runner.call_model = fake, no_credential
        try:
            with tempfile.TemporaryDirectory() as d:
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = runner.main(["--fixture", "1", "--out", d])
        finally:
            runner.call_model = saved_call
            if saved_mod is None:
                del sys.modules["anthropic"]
            else:
                sys.modules["anthropic"] = saved_mod
        self.assertEqual(code, 2)
        self.assertNotIn("[FAIL]", out.getvalue())
        self.assertIn("Could not resolve authentication method", err.getvalue())


class SharedRuleCorpusTests(unittest.TestCase):
    """The half of shared-rule-cases.json this tool is responsible for.

    The PowerShell suite reads the same file and asserts the same outcomes
    against the validator. That is the point: the two tools are one rule set
    written twice, and they drifted on three rules at once without anything
    noticing. A case that holds here and not there now fails a suite.
    """

    @classmethod
    def setUpClass(cls):
        with open(Path(__file__).parent / "shared-rule-cases.json", encoding="ascii") as fh:
            cls.corpus = json.load(fh)
        cls.placeholders = set(cls.corpus["placeholders"])

    def test_corpus_is_not_silently_empty(self):
        # A reader pointed at a renamed or truncated file would otherwise pass
        # every case vacuously, which is the failure this whole file exists to
        # prevent in the tools it checks.
        self.assertGreaterEqual(len(self.corpus["kql_tables"]), 15)
        self.assertGreaterEqual(len(self.corpus["spl_time_bound"]), 10)
        self.assertGreaterEqual(len(self.corpus["fence_language"]), 4)

    def test_kql_table_references(self):
        for case in self.corpus["kql_tables"]:
            with self.subTest(case=case["name"]):
                # The grader filters placeholders itself; the validator returns
                # them and lets the catalogue accept them. Subtracting here
                # compares the rule rather than where each tool draws the line.
                got = g.kql_tables(case["query"]) - self.placeholders
                self.assertEqual(got, set(case["tables"]))

    def test_spl_time_bound(self):
        for case in self.corpus["spl_time_bound"]:
            with self.subTest(case=case["name"]):
                reported = g.spl_is_raw_event_search(case["query"]) and not g.spl_time_bound(case["query"])
                self.assertEqual(reported, case["reported"])

    def test_fence_language(self):
        fence = "`" * 3
        for case in self.corpus["fence_language"]:
            with self.subTest(case=case["name"]):
                blocks = g.fenced_blocks(fence + case["label"] + "\nbody\n" + fence + "\n")
                self.assertEqual([lang for lang, _ in blocks], [case["language"]])


if __name__ == "__main__":
    unittest.main()
