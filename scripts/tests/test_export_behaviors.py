#!/usr/bin/env python3
"""Unit tests for scripts/export_behaviors.py and the files it writes.

Run from the repository root:

    python -m unittest discover -s scripts/tests -p "test_*.py"

Stdlib unittest only. The behavior list exists so that an institution can take the
patterns to its own tools, so what is pinned here is that the list is whole and current:
the committed CSV and JSON are what the exporter writes today, every id in the source
files is in them (read a second way, with plain patterns), every behavior names the log
sources it needs, and a source file that has lost its shape stops the export instead of
dropping a behavior from the list.
"""
import contextlib
import csv
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import export_behaviors as eb  # noqa: E402
from grade_golden_output import kql_tables  # noqa: E402

ASSETS = ROOT / "examples" / "agentic-ai-attacks"
CATALOG = ROOT / "splunk-sentinel-query-builder" / "references" / "sentinel-table-catalog.md"
# A Morpheus checkout, when one is at hand: the agent-hunt snapshot is then compared with it.
MORPHEUS_DIR = os.environ.get("MORPHEUS_DIR", "")


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = eb.main(list(args))
    return code, out.getvalue(), err.getvalue()


def copy_assets(tmp):
    """A repository root in tmp holding only what the exporter reads."""
    root = pathlib.Path(tmp) / "repo"
    shutil.copytree(ASSETS, root / "examples" / "agentic-ai-attacks")
    return root


# What a spreadsheet does with a CSV cell depends on the cell's first character: one that begins
# with "=", "+", "-" or "@" is read as a formula, not as text, and a tab or a carriage return in
# front of one of those is skipped first. The README offers behaviors.csv "for a spreadsheet",
# and its cells are copied from the pack's files and from a sibling repository's hunts. The
# exporter writes them as they are, so that a query is the query as written; this is the check
# that none of them is a formula. The one cell that may begin with "-" or "@" is a Splunk
# window, and only when the whole cell is a time modifier (-30d@d, @h), which computes nothing.
TIME_COLUMNS = ("splunk_earliest", "splunk_latest")
TIME_MODIFIER = re.compile(r"(?:-\d+(?:s|m|h|d|w|mon|q|y))?(?:@(?:s|m|h|d|w[0-7]?|mon|q|y))?")


def formula_cells(rows):
    """(row id, column, start of the cell) for each cell a spreadsheet would read as a formula."""
    found = []
    for row in rows:
        for (column, cell) in row.items():
            if not cell:
                continue
            modifier = column in TIME_COLUMNS and TIME_MODIFIER.fullmatch(cell)
            if cell[0] in "=+\t\r" or (cell[0] in "-@" and not modifier):
                found.append((row.get("id", ""), column, cell[:24]))
    return found


class CommittedFilesTests(unittest.TestCase):
    """The files people download are the exporter's output for this checkout."""

    @classmethod
    def setUpClass(cls):
        cls.catalogue = eb.build()

    def read(self, rel):
        # A Windows checkout may hold CRLF; the content is what is compared.
        return (ROOT / rel).read_text(encoding="ascii").replace("\r\n", "\n")

    def test_the_committed_json_is_the_export(self):
        self.assertEqual(self.read(eb.OUT_JSON), eb.render(self.catalogue, "json"),
                         "behaviors.json is stale: run python3 scripts/export_behaviors.py --write")

    def test_the_committed_csv_is_the_export(self):
        self.assertEqual(self.read(eb.OUT_CSV), eb.render(self.catalogue, "csv"),
                         "behaviors.csv is stale: run python3 scripts/export_behaviors.py --write")

    def test_the_csv_and_the_json_list_the_same_behaviors(self):
        rows = list(csv.DictReader(io.StringIO(self.read(eb.OUT_CSV))))
        records = json.loads(self.read(eb.OUT_JSON))["behaviors"]
        self.assertEqual([(r["id"], r["kind"], r["title"]) for r in rows],
                         [(r["id"], r["kind"], r["title"]) for r in records])
        self.assertEqual(tuple(rows[0].keys()), eb.CSV_COLUMNS)

    def test_no_cell_of_the_csv_reads_as_a_formula(self):
        rows = list(csv.DictReader(io.StringIO(self.read(eb.OUT_CSV))))
        self.assertGreater(len(rows), 100)
        self.assertEqual(formula_cells(rows), [])
        # Not vacuous: the windows are there, and they are the cells the exception is for.
        windows = [row[column] for row in rows for column in TIME_COLUMNS if row[column][:1] in ("-", "@")]
        self.assertGreater(len(windows), 100)

    def test_the_formula_check_sees_the_cells_it_is_for(self):
        def row(**cells):
            return dict({"id": "X-1", "title": "a title", "description": "text", "splunk_earliest": "", "splunk_latest": ""}, **cells)

        for cells in ({"description": "=HYPERLINK(\"https://example.invalid\",\"x\")"}, {"title": "+1"}, {"title": "@SUM(1)"},
                      {"description": "-2+3"}, {"description": "\t=1"}, {"description": "\r=1"},
                      # A window outside the two window columns, and text in one that is more than a window.
                      {"description": "-30d@d"}, {"splunk_earliest": "-30d@d+cmd"}, {"splunk_latest": "@SUM(1)"},
                      {"splunk_earliest": "-1"}, {"splunk_earliest": "=1"}):
            with self.subTest(cells=cells):
                self.assertEqual(len(formula_cells([row(**cells)])), 1)

        for cells in ({}, {"splunk_earliest": "-30d@d", "splunk_latest": "@h"}, {"splunk_earliest": "-15m@m", "splunk_latest": "-5m@m"},
                      {"splunk_earliest": "-7d", "splunk_latest": "now"}, {"splunk_earliest": "-1w@w0"},
                      {"description": "a-b = c + d @ e"}, {"title": " =1"}, {"description": "| tstats count\n-x"}):
            with self.subTest(cells=cells):
                self.assertEqual(formula_cells([row(**cells)]), [])

    def test_the_files_are_ascii(self):
        for rel in (eb.OUT_CSV, eb.OUT_JSON):
            data = (ROOT / rel).read_bytes()
            self.assertTrue(all(b in (9, 10, 13) or 32 <= b <= 126 for b in data), rel)

    def test_the_counts_are_the_records(self):
        records = self.catalogue["behaviors"]
        self.assertEqual(self.catalogue["count"], len(records))
        for kind, n in self.catalogue["counts"].items():
            self.assertEqual(n, sum(1 for r in records if r["kind"] == kind), kind)

    def test_the_export_is_the_same_bytes_twice(self):
        self.assertEqual(eb.render(eb.build(), "json"), eb.render(self.catalogue, "json"))
        self.assertEqual(eb.render(eb.build(), "csv"), eb.render(self.catalogue, "csv"))


class CompletenessTests(unittest.TestCase):
    """Every id in the source files is a behavior, read a second way with plain patterns."""

    @classmethod
    def setUpClass(cls):
        cls.records = {r["id"]: r for r in eb.build()["behaviors"]}

    def ids(self, kind):
        return {i for i, r in self.records.items() if r["kind"] == kind}

    def test_every_hunt(self):
        kql = set(re.findall(r"^// --- (H-AGT-\d{3})", (ASSETS / "hunting.kql").read_text(), re.M))
        spl = set(re.findall(r"^\[(H-AGT-\d{3}) - ", (ASSETS / "splunk-hunting.conf").read_text(), re.M))
        self.assertEqual(self.ids("hunt"), kql | spl)
        for hunt_id in spl:
            self.assertIn("splunk", self.records[hunt_id]["platforms"], hunt_id)

    def test_every_scheduled_rule_on_each_platform(self):
        spl = set(re.findall(r"^\[(R-[A-Z]-AGT-\d{3}) - ", (ASSETS / "splunk-savedsearches.conf").read_text(), re.M))
        kql = set(re.findall(r"^name: (R-[A-Z]-AGT-\d{3}) ", (ASSETS / "sentinel-rules.yaml").read_text(), re.M))
        self.assertEqual(self.ids("rule"), spl | kql)
        for rule_id in self.ids("rule"):
            self.assertEqual("sentinel" in self.records[rule_id]["platforms"], rule_id in kql, rule_id)

    def test_every_morpheus_rule(self):
        found = set(re.findall(r"^\[(R-[A-Z]-AGT-\d{3}-M) - ", (ASSETS / "splunk-morpheus-native.conf").read_text(), re.M))
        self.assertEqual(self.ids("morpheus_rule"), found)
        self.assertTrue(found)

    def test_every_waf_rule_the_readme_describes(self):
        text = (ASSETS / "waf" / "README.md").read_text()
        found = set(re.findall(r"^\| (W-AGT-\d{3})", text, re.M)) | set(re.findall(r"^- \*\*(W-AGT-\d{3})\*\*", text, re.M))
        self.assertEqual(self.ids("waf_rule"), found)

    def test_each_waf_rule_names_exactly_the_engines_whose_file_carries_it(self):
        # REGRESSION: the Akamai file's notes name the rules it does not ship (W-AGT-009, 010, 012
        # and 034), and the list read those notes as the rules. A rule there is a "name".
        for rule_id in self.ids("waf_rule"):
            pattern = re.compile(re.escape(rule_id) + r"[a-z]?\b")
            for engine, files in eb.WAF_FILES.items():
                texts = [(ROOT / f).read_text() for f in files]
                if engine == "akamai":
                    texts = re.findall(r'"name": "(W-AGT-[^"]*)"', texts[0])
                carried = any(pattern.search(text) for text in texts)
                self.assertEqual(engine in self.records[rule_id]["platforms"], carried, (rule_id, engine))

    def test_every_agent_hunt_in_the_snapshot(self):
        snapshot = json.loads((ROOT / eb.MORPHEUS_SNAPSHOT).read_text())
        self.assertEqual(self.ids("agent_hunt"), {h["id"] for h in snapshot["hunts"]})
        for hunt in snapshot["hunts"]:
            record = self.records[hunt["id"]]
            self.assertEqual(record["description"], hunt["hypothesis"])
            self.assertEqual(record["agent_hunt"]["triage"], hunt["triage"])
            self.assertEqual(len(record["data_sources"]), len(set(eb.AGENT_TELEMETRY[t] for t in hunt["data"])))

    def test_every_owasp_entry_carries_the_year_of_its_list(self):
        # REGRESSION: the list said `LLM06 Excessive Agency`, and in OWASP's 2026 list LLM06 is Unbounded Consumption.
        entries = [entry for r in self.records.values() for entry in r.get("agent_hunt", {}).get("owasp", [])]
        self.assertGreater(len(entries), 12)
        for entry in entries:
            self.assertRegex(entry, r"\ALLM\d\d:20\d\d [A-Z][A-Za-z ]+\Z")
        self.assertIn("LLM06:2025 Excessive Agency", entries)
        rows = {row["id"]: row for row in csv.DictReader(io.StringIO(eb.to_csv(eb.build())))}
        self.assertEqual([e for r in rows.values() if r["owasp_llm"] for e in r["owasp_llm"].split("; ")], entries)

    def test_an_owasp_entry_is_given_a_year_only_where_the_list_is_known(self):
        self.assertEqual(eb.owasp_entry("LLM03 Supply Chain"), "LLM03:2025 Supply Chain")
        # What Morpheus writes once its catalogue carries the year, of whichever list.
        for entry in ("LLM03:2025 Supply Chain", "LLM04:2026 Supply Chain"):
            self.assertEqual(eb.owasp_entry(entry), entry)
        # The 2026 list's numbers with no year, a name alone, and a number there is not.
        for entry in ("LLM03 Excessive Agency", "LLM06 Unbounded Consumption", "Excessive Agency", "LLM11 Supply Chain", "LLM03"):
            with self.assertRaises(eb.ExportError):
                eb.owasp_entry(entry)

    def test_a_query_is_the_query_as_written(self):
        # A Sentinel rule's query is the YAML block less its indent; a Splunk search is the
        # stanza's search less the conf-file continuations, as for the hunts.
        rule = self.records["R-B-AGT-002"]
        self.assertIn("let allow = dynamic([\"<UPTIME_MONITOR_IP>\", \"<VULN_SCANNER_IP>\"]);\nunion\n",
                      rule["sentinel"]["query"])
        self.assertIn("\n  | where isnotempty(Src) and Src !in (allow)", "\n" + rule["sentinel"]["query"].replace("\n| where", "\n  | where"))
        self.assertNotIn("\\\n", rule["splunk"]["search"])
        self.assertEqual(rule["splunk"]["earliest"][:1], "-")

    def test_a_rule_bounded_inside_its_search_carries_that_bound(self):
        # R-P-AGT-010 has no dispatch.earliest_time; its search holds earliest= itself.
        rule = self.records["R-P-AGT-010"]
        self.assertIn("earliest=" + rule["splunk"]["earliest"], rule["splunk"]["search"])


class PortabilityTests(unittest.TestCase):
    """What a reader on another platform needs from each record."""

    @classmethod
    def setUpClass(cls):
        cls.catalogue = eb.build()
        cls.records = cls.catalogue["behaviors"]
        cls.tables = set(re.findall(r"^\| `([A-Za-z_][A-Za-z0-9_]*)` \|", CATALOG.read_text(), re.M))

    def test_every_behavior_names_its_log_sources_a_description_and_a_status(self):
        names = ([name for name, _, _ in eb.DATA_SOURCES] + ["HTTP requests, inline at a WAF or reverse proxy"]
                 + list(eb.AGENT_TELEMETRY.values()))
        for r in self.records:
            self.assertTrue(r["data_sources"], r["id"])
            self.assertTrue(set(r["data_sources"]) <= set(names), r["id"])
            self.assertTrue(r["description"].strip(), r["id"])
        self.assertEqual(self.catalogue["status"], "needs_validation")

    def test_a_csv_cell_splits_back_into_the_json_list(self):
        # REGRESSION. One log source name held "; ", the separator a CSV cell joins its values
        # with, so the README's own way of reading data_sources cut it in two and matched 17
        # behaviors against nothing.
        rows = {row["id"]: row for row in csv.DictReader(io.StringIO(eb.render(self.catalogue, "csv")))}
        for r in self.records:
            row = rows[r["id"]]
            for column in ("data_sources", "platforms", "attack_techniques", "source_files"):
                cell = row[column].split("; ") if row[column] else []
                self.assertEqual(cell, r[column], (r["id"], column))

    def test_every_catalogued_table_a_query_reads_is_named_as_a_log_source(self):
        # A table missing from DATA_SOURCES would leave a behavior's needs understated
        # without any error, as long as it read one other source the list knows.
        known = {t for _, _, kql in eb.DATA_SOURCES for t in kql}
        for r in self.records:
            query = r.get("sentinel", {}).get("query", "")
            for table in kql_tables(query) & self.tables:
                self.assertIn(table, known, f"{r['id']} reads {table}, which DATA_SOURCES does not name")

    def test_a_placeholder_table_is_named_as_the_log_it_stands_for(self):
        by_id = {r["id"]: r for r in self.records}
        self.assertIn("forward proxy logs that record request headers", by_id["H-AGT-015"]["data_sources"])
        tls = "TLS client fingerprints (JA4 from Zeek, NDR or a TLS-inspecting proxy)"
        self.assertIn(tls, eb.data_sources(kql_query=by_id["H-AGT-076"]["sentinel"]["query"]))
        self.assertIn(tls, eb.data_sources(splunk_search=by_id["H-AGT-076"]["splunk"]["search"]))

    def test_every_data_model_a_search_reads_is_named_as_a_log_source(self):
        for r in self.records:
            search = r.get("splunk", {}).get("search", "")
            for model in set(re.findall(r"datamodel=[A-Za-z_]+(?:\.[A-Za-z_]+)?", search)):
                self.assertTrue(any(re.search(p, model) for _, spl, _ in eb.DATA_SOURCES for p in spl),
                                f"{r['id']} reads data model {model}, which DATA_SOURCES does not name")

    def test_the_log_sources_follow_what_the_query_reads(self):
        by_id = {r["id"]: r for r in self.records}
        self.assertIn("web access logs (web server, reverse proxy, load balancer or WAF)", by_id["R-D-AGT-001"]["data_sources"])
        self.assertIn("AWS CloudTrail", by_id["R-D-AGT-009"]["data_sources"])
        self.assertNotIn("AWS CloudTrail", by_id["R-D-AGT-001"]["data_sources"])
        # A rule's write to the risk index is not a read of it; a chain's read is.
        self.assertNotIn("this pack's own rule findings (the risk index the rules write)", by_id["R-D-AGT-001"]["data_sources"])
        self.assertIn("this pack's own rule findings (the risk index the rules write)", by_id["R-C-AGT-001"]["data_sources"])

    def test_agent_telemetry_shares_the_names_of_the_same_log_sources(self):
        # An agent's processes, files and connections are what EDR and network logs hold, so
        # one filter on data_sources must find the agent hunts and the SIEM behaviors alike.
        names = {name for name, _, _ in eb.DATA_SOURCES}
        for kind in ("process", "file", "network"):
            self.assertIn(eb.AGENT_TELEMETRY[kind], names, kind)

    def test_the_catalogue_names_the_morpheus_commit_its_agent_hunts_came_from(self):
        source = self.catalogue["morpheus"]
        self.assertRegex(source["commit"], r"^[0-9a-f]{40}$")
        self.assertIn(source["commit"], source["catalog"])
        for r in self.records:
            if r["kind"] == "agent_hunt":
                self.assertIn(source["catalog"], r["source_files"], r["id"])

    def test_a_rule_names_the_baselines_that_write_the_lookups_it_reads(self):
        rule = next(r for r in self.records if r["id"] == "R-D-AGT-001")
        self.assertIn("agt_http_client_peak.csv", rule["splunk"]["lookups"])
        self.assertIn("AGT baseline - HTTP client busiest window", rule["splunk"]["baselines"])
        names = {b["name"] for b in self.catalogue["baselines"]}
        for r in self.records:
            for name in r.get("splunk", {}).get("baselines", []):
                self.assertIn(name, names, r["id"])

    def test_every_placeholder_in_a_query_is_listed(self):
        for r in self.records:
            for side in ("sentinel", "splunk"):
                body = r.get(side, {})
                text = body.get("query") or body.get("search") or ""
                self.assertEqual(sorted(set(re.findall(r"(?<![?P])<[A-Z][A-Z0-9_]*>", text))), body.get("placeholders", []),
                                 (r["id"], side))

    def test_techniques_are_live_ids(self):
        # REGRESSION. This took the first column of every row of the table as live, revoked rows
        # included, so the agent hunt AAH-011 carried T1562.001 (revoked by T1685) into the list
        # while the README said every technique ID was live in ATT&CK 20.1.
        live = set()
        for line in (ROOT / "scripts" / "tests" / "attack-enterprise-20.1.tsv").read_text().splitlines():
            cells = line.split("\t")
            if not line.startswith("#") and len(cells) == 4 and cells[3] == "live":
                live.add(cells[0])
        self.assertGreater(len(live), 500)
        for r in self.records:
            for tid in r["attack_techniques"]:
                self.assertTrue(tid in live, f"{r['id']} cites {tid}, which is not live in ATT&CK 20.1")


class MalformedSourceTests(unittest.TestCase):
    """A source file that has lost its shape stops the export; it does not shrink the list."""

    def broken(self, rel, old, new, count=1):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = copy_assets(tmp.name)
        path = root / rel
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, count))
        return root

    def assertStops(self, root, fragment):
        with self.assertRaises(eb.ExportError) as caught:
            eb.build(root)
        self.assertIn(fragment, str(caught.exception))

    def test_the_copy_itself_exports(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assertEqual(eb.build(copy_assets(tmp.name))["count"], eb.build()["count"])

    def test_a_sentinel_rule_whose_name_lost_its_id(self):
        root = self.broken(eb.SENTINEL_RULES, "name: R-B-AGT-002 ", "name: ")
        self.assertStops(root, "does not start with its id")

    def test_a_sentinel_rule_whose_description_is_not_quoted(self):
        root = self.broken(eb.SENTINEL_RULES, "description: 'Requests from one client", "description: Requests from one client")
        self.assertStops(root, "not a single-quoted string")

    def test_a_sentinel_rule_whose_query_is_not_a_block(self):
        root = self.broken(eb.SENTINEL_RULES, "query: |\n  let allow", "query: >\n  let allow")
        self.assertStops(root, "not a literal block")

    def test_a_sentinel_rule_with_no_splunk_rule(self):
        root = self.broken(eb.SENTINEL_RULES, "name: R-B-AGT-002 ", "name: R-B-AGT-099 ")
        self.assertStops(root, "R-B-AGT-099")

    def test_a_splunk_stanza_that_is_neither_rule_nor_baseline(self):
        root = self.broken(eb.SPLUNK_RULES, "[R-D-AGT-001 - Agent-shaped enumeration]", "[RD-AGT-001 - Agent-shaped enumeration]")
        self.assertStops(root, "neither a rule nor a baseline")

    def test_a_splunk_rule_with_no_time_bound(self):
        root = self.broken(eb.SPLUNK_RULES, "dispatch.earliest_time = -20m@m\n", "")
        self.assertStops(root, "no dispatch.earliest_time")

    def test_a_waf_table_whose_columns_moved(self):
        root = self.broken(eb.WAF_README, "| Rule | Matches | Where | Evidence | False-positive risk |",
                           "| Rule | Matches | Evidence | Where | False-positive risk |")
        self.assertStops(root, "columns are not the ones")

    def test_a_waf_rule_no_engine_carries(self):
        root = self.broken(eb.WAF_README, "| W-AGT-013 |", "| W-AGT-019 |")
        self.assertStops(root, "W-AGT-019 is described but no engine file carries it")

    def test_a_waf_rule_an_engine_carries_and_the_readme_does_not_describe(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = copy_assets(tmp.name)
        modsecurity = root / eb.WAF_FILES["modsecurity"][0]
        modsecurity.write_text(modsecurity.read_text() + "\n# W-AGT-039 a rule nobody described\n")
        self.assertStops(root, "W-AGT-039")

    def test_a_query_reading_no_log_source_the_export_can_name(self):
        root = self.broken(eb.MORPHEUS_RULES, "morpheus:score:", "unnamed:score:", count=99)
        (root / eb.MORPHEUS_RULES).write_text(re.sub(r"index=behavior_(events|risk)", r"index=other_\1",
                                                     (root / eb.MORPHEUS_RULES).read_text()))
        self.assertStops(root, "reads no log source")

    def test_a_query_reading_a_stand_in_the_export_cannot_name_beside_one_it_can(self):
        # REGRESSION: the export stopped only when NOTHING a query read was known, so H-AGT-015 went
        # out without the proxy's header log and H-AGT-076 was named from its Splunk side alone. A
        # placeholder table, a parser, a placeholder index, a sourcetype and a data model are each
        # put beside sources the list knows.
        hunts, rules = eb.hunts_export.KQL_FILE, eb.SPLUNK_RULES
        for rel, old, new in (
                (hunts, "(<PROXY_HEADERS_TABLE> |", "(<GATEWAY_2_TABLE> |"),
                (hunts, "(_Im_WebSession(starttime=ago(30d)) | where HttpUserAgent in (fw_ua)",
                        "(_Im_Dhcp(starttime=ago(30d)) | where HttpUserAgent in (fw_ua)"),
                (rules, "[search index=<MYSQL_INDEX> sourcetype=<MYSQL_QUERY_LOG_SOURCETYPE>", "[search index=<DATABASE_INDEX> sourcetype=<MYSQL_QUERY_LOG_SOURCETYPE>"),
                (rules, "[search index=<MYSQL_INDEX> sourcetype=<MYSQL_QUERY_LOG_SOURCETYPE>", "[search index=<MYSQL_INDEX> sourcetype=a_new_one"),
                (rules, "values(Processes.process_hash) AS hashes from datamodel=Endpoint.Processes", "values(Processes.process_hash) AS hashes from datamodel=Endpoint.Services")):
            with self.subTest(new=new):
                stand_in = re.search(r"<(?:GATEWAY_2_TABLE|DATABASE_INDEX)>|a_new_one|_Im_Dhcp|datamodel=Endpoint\.Services", new).group(0)
                self.assertStops(self.broken(rel, old, new), stand_in)


class MorpheusSnapshotTests(unittest.TestCase):
    """The agent hunts are a snapshot of another repository, so its shape is checked here."""

    def setUp(self):
        self.data = json.loads((ROOT / eb.MORPHEUS_SNAPSHOT).read_text())

    def assertRefused(self, fragment):
        with self.assertRaises(eb.ExportError) as caught:
            eb.morpheus_snapshot(json.dumps(self.data))
        self.assertIn(fragment, str(caught.exception))

    def test_the_committed_snapshot_reads(self):
        self.assertEqual(len(eb.morpheus_snapshot(json.dumps(self.data))["hunts"]), len(self.data["hunts"]))

    def test_a_snapshot_with_no_commit(self):
        self.data["source"]["commit"] = "branch-25.10"
        self.assertRefused("does not name the Morpheus commit")

    def test_a_hunt_that_lost_a_field(self):
        del self.data["hunts"][2]["grading"]
        self.assertRefused("does not have the fields")

    def test_telemetry_this_export_cannot_name(self):
        self.data["hunts"][0]["data"].append("screen_recording")
        self.assertRefused("screen_recording")

    def test_a_hunt_id_twice(self):
        self.data["hunts"][1]["id"] = self.data["hunts"][0]["id"]
        self.assertRefused("appears twice")

    @unittest.skipUnless(MORPHEUS_DIR or os.environ.get("MORPHEUS_REQUIRED") == "1",
                         "set MORPHEUS_DIR to a kj299/Morpheus checkout to compare the snapshot")
    def test_the_snapshot_is_the_checkout_s_catalog(self):
        fresh = json.loads(eb.morpheus_from_checkout(MORPHEUS_DIR))
        self.assertEqual(fresh["hunts"], self.data["hunts"],
                         "morpheus-agent-hunts.json differs from the Morpheus checkout: run --refresh-morpheus")

    def test_an_empty_checkout_path_is_refused(self):
        # REGRESSION. --refresh-morpheus "" (an unset shell variable) was read as no flag at all:
        # the command printed the list, exited 0 and refreshed nothing.
        with tempfile.TemporaryDirectory() as tmp:
            root = copy_assets(tmp)
            before = (root / eb.MORPHEUS_SNAPSHOT).read_text()
            code, out, err = run_cli("--refresh-morpheus", "", "--repo", str(root))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("error:", err)
            self.assertEqual((root / eb.MORPHEUS_SNAPSHOT).read_text(), before)

    def test_a_directory_that_is_not_a_morpheus_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(eb.ExportError) as caught:
                eb.morpheus_from_checkout(tmp)
        self.assertIn("not a Morpheus checkout", str(caught.exception))


class CliTests(unittest.TestCase):
    def test_a_kind_narrows_the_export(self):
        code, out, err = run_cli("--kind", "waf_rule", "--format", "json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual({r["kind"] for r in data["behaviors"]}, {"waf_rule"})
        self.assertNotIn("baselines", data)

    def test_an_output_file_that_cannot_be_written_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = run_cli("-o", str(pathlib.Path(tmp) / "missing" / "x.csv"))
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


class ReadmeTests(unittest.TestCase):
    """The README section that tells a reader how to download and port the behaviors.
    What it shows is run here."""

    HEADING = "## Download the behaviors and port them to your own environment"

    @classmethod
    def setUpClass(cls):
        text = (ROOT / "README.md").read_text(encoding="ascii")
        found = re.search(r"(?ms)^%s\n(.*?)^## " % re.escape(cls.HEADING), text)
        if not found:
            raise AssertionError(f"README.md has no section headed {cls.HEADING!r}")
        cls.section = found.group(1)

    def blocks(self, language):
        return [textwrap_dedent(b) for b in re.findall(r"(?ms)^ *```%s\n(.*?)^ *```" % language, self.section)]

    def test_a_reader_is_told_whose_text_the_agent_hunts_are(self):
        # The list is offered for download, and twelve of its records are another repository's text.
        readme = " ".join((ROOT / "README.md").read_text().split())
        self.assertIn("The text of those records (`AAH-`) is from [kj299/Morpheus](https://github.com/kj299/Morpheus), "
                      "which is under the [Apache License 2.0]", readme)
        self.assertEqual(len([note for note in eb.NOTES if "kind agent_hunt" in note and "Apache License 2.0" in note]), 1)

    def test_the_download_links_name_the_committed_files(self):
        # REGRESSION: the addresses named main, so a reader who downloaded again loaded whatever had been
        # merged since, with no commit to compare it with. They name the commit the first line reads.
        urls = re.findall(r"https://raw\.githubusercontent\.com/kj299/siem_fun/([^/\s]+)/([^\s\"]+)", self.section)
        self.assertEqual(sorted(urls), sorted([("$COMMIT", eb.OUT_CSV), ("$COMMIT", eb.OUT_JSON)]))
        self.assertIn("COMMIT=$(git ls-remote https://github.com/kj299/siem_fun.git refs/heads/main | cut -f1)\n", self.section)

    def test_every_exporter_command_shown_runs(self):
        commands = [l for b in self.blocks("bash") for l in b.splitlines() if "scripts/export_behaviors.py" in l]
        self.assertGreaterEqual(len(commands), 4)
        with tempfile.TemporaryDirectory() as tmp:
            root = copy_assets(tmp)
            wrote = False
            for line in commands:
                argv = shlex.split(line)
                self.assertEqual(argv[:2], ["python3", "$SIEM_FUN/scripts/export_behaviors.py"], line)
                if "$MORPHEUS_DIR" in argv:
                    if not MORPHEUS_DIR:
                        continue  # needs a Morpheus checkout; run when MORPHEUS_DIR names one
                    argv[argv.index("$MORPHEUS_DIR")] = MORPHEUS_DIR
                args = argv[2:] + ["--repo", str(root)]
                if "-o" in args:
                    at = args.index("-o") + 1
                    args[at] = str(pathlib.Path(tmp) / args[at])
                code, out, err = run_cli(*args)
                self.assertEqual((code, err), (0, ""), line)
                if argv[2:] == ["--write"]:
                    # --write against the copy writes what is committed here. Checked
                    # straight after it rather than at the end: --refresh-morpheus
                    # rewrites the files with the checkout's commit, so a later
                    # comparison fails whenever Morpheus has moved on, even with
                    # its hunts unchanged.
                    self.assertEqual((root / eb.OUT_CSV).read_text(), eb.render(eb.build(), "csv"))
                    wrote = True
            self.assertTrue(wrote, "the README shows no plain --write command")

    def test_the_python_shown_runs_against_the_committed_csv(self):
        (block,) = self.blocks("python")
        out = io.StringIO()
        with contextlib.chdir(ASSETS) if hasattr(contextlib, "chdir") else _chdir(ASSETS):
            with contextlib.redirect_stdout(out):
                exec(compile(block, "README.md", "exec"), {})
        printed = out.getvalue().split("\n")
        self.assertIn("R-D-AGT-001 Agent-shaped enumeration", printed)
        self.assertNotIn("R-D-AGT-009", out.getvalue())

    def test_the_counts_stated_are_the_export(self):
        counts = eb.build()["counts"]
        flat = " ".join(self.section.split())
        self.assertIn(f"{counts['hunt']} hunts", flat)
        self.assertIn(f"{counts['rule']} scheduled rules", flat)
        self.assertIn(f"{counts['morpheus_rule']} rules for estates", flat)
        self.assertIn(f"{counts['waf_rule']} WAF rules", flat)
        self.assertIn(f"{counts['agent_hunt']} agent hunts", flat)
        self.assertIn(f"{sum(counts.values())} in all", flat)

    def test_the_lookups_readme_names_the_searches_that_read_each_file(self):
        """The root README sends a reader to lookups/README.md to learn which files to load.

        Its "used by" column was typed by hand and fell behind: nine searches added after
        it was written read a lookup it did not list them under, and one rule was listed
        under a file its search never reads. The list carries the lookups each search
        reads, worked out from the search text, so the column is held to that.
        """
        used = {}
        for record in json.loads((ASSETS / "behaviors.json").read_text(encoding="ascii"))["behaviors"]:
            for name in (record.get("splunk") or {}).get("lookups") or []:
                used.setdefault(name, set()).add(record["id"])
        checked = 0
        for line in (ASSETS / "lookups" / "README.md").read_text(encoding="ascii").splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) != 3 or not cells[0].endswith(".csv") or "," in cells[0]:
                continue
            named = set(re.findall(r"\b[HRW]-(?:[A-Z]-)?AGT-\d{3}(?:-M)?\b", cells[2]))
            if not named or "(Sentinel)" in cells[2]:
                continue
            checked += 1
            self.assertEqual(named, used.get(cells[0], set()), cells[0])
        self.assertGreaterEqual(checked, 6, "the lookups table changed shape and nothing was compared")

    def test_the_columns_described_are_columns_of_the_csv(self):
        named = set()
        for row in re.findall(r"^\| (`[^|]+`) \|", self.section, re.M):
            named |= set(re.findall(r"`([a-z_]+)`", row))
        self.assertTrue(named)
        self.assertEqual(named - set(eb.CSV_COLUMNS), set())
        # REGRESSION: the other way round. Five of the 29 columns stood in no row of the table.
        self.assertEqual(set(eb.CSV_COLUMNS) - named, set())


def textwrap_dedent(block):
    import textwrap
    return textwrap.dedent(block)


@contextlib.contextmanager
def _chdir(path):
    import os
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


if __name__ == "__main__":
    unittest.main()
