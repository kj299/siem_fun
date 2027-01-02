#!/usr/bin/env python3
"""Unit tests for scripts/export_agentic_hunts.py.

Run from the repository root:

    python -m unittest discover -s scripts/tests -p "test_*.py"

Stdlib unittest only. The exporter hands the hunts to another program as data, so the
thing to pin is that nothing is lost or added on the way: every hunt in the two files is
exported, a query is the query as written, and a Splunk search keeps the time window its
stanza gives it.

Most checks read the files a second time with the parsers the pack's own suite uses
(test_agentic_ai_attacks.py). Those parsers find a hunt the way the exporter does, by
its '// --- H-AGT-NNN' line and its [H-AGT-NNN - title] stanza, so comparing the two
shows a query, a window or a title changed on the way and cannot show a hunt that both
readers lose together. Three things here are for that:

- SENTINEL_ONLY writes out the hunts that have no Splunk version. When the header of a
  hunt that has one goes, the exporter stops, because the Splunk stanza is left with no
  Sentinel hunt of its id. When the header of a hunt without one goes, the exporter
  cannot tell, so the list is pinned here.
- HeaderCountTests reads the two files a third way, with a looser pattern, and requires
  every line that looks like a hunt to be one the export holds.
- BrokenCopyTests breaks a copy of the real files one way at a time and requires the
  export to stop; the one shape it does not stop for has a test that says so by name.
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
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "tests"))

import export_agentic_hunts as ex  # noqa: E402
import test_agentic_ai_attacks as pack  # noqa: E402

# The hunts written for Sentinel only. Adding or removing one means editing this list:
# see the module docstring for why it is written out and not derived.
SENTINEL_ONLY = ["H-AGT-007"] + ["H-AGT-%03d" % n for n in range(10, 32)] + ["H-AGT-045"]


def code_lines(text):
    """The lines of a query that are neither blank nor a comment, right-stripped."""
    return [l.rstrip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("//")]


def one_line(search):
    return re.sub(r"\s+", " ", search).strip()


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ex.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalogue = ex.build()
        cls.hunts = {h["id"]: h for h in cls.catalogue["hunts"]}
        cls.kql = {i: q for i, q in pack.kql_units() if i.startswith("H-AGT-")}
        cls.stanzas = dict(pack.conf_stanzas(pack.read_asset("splunk-hunting.conf")))

    def test_every_hunt_in_the_two_files_is_exported_and_nothing_else(self):
        self.assertEqual(sorted(self.hunts), sorted(self.kql))
        self.assertEqual(self.catalogue["count"], len(self.kql))
        splunk_ids = sorted(name.split(" - ")[0] for name in self.stanzas)
        self.assertEqual(sorted(i for i, h in self.hunts.items() if "splunk" in h), splunk_ids)
        self.assertTrue(all("sentinel" in h for h in self.hunts.values()))

    def test_the_hunts_written_for_sentinel_only_are_the_ones_listed_here(self):
        # A hunt with no Splunk version has no stanza to be left without its Sentinel
        # hunt, so the exporter cannot tell when its header line has gone: its query is
        # read as part of the hunt above it (BrokenCopyTests shows that happen). This
        # comparison is what fails then.
        self.assertEqual(len(SENTINEL_ONLY), len(set(SENTINEL_ONLY)))
        self.assertEqual(sorted(i for i, h in self.hunts.items() if "splunk" not in h), SENTINEL_ONLY)

    def test_a_sentinel_query_is_the_query_as_written(self):
        for hunt_id, hunt in self.hunts.items():
            with self.subTest(hunt_id):
                self.assertEqual(code_lines(hunt["sentinel"]["query"]), code_lines(self.kql[hunt_id]))

    def test_a_comment_that_opens_the_next_section_is_not_part_of_a_query(self):
        # hunting.kql puts a "// ===== Added <date>" paragraph between groups of hunts. It
        # follows the last query of a group, and it describes the hunts after it.
        for hunt_id, hunt in self.hunts.items():
            last = hunt["sentinel"]["query"].splitlines()[-1]
            self.assertFalse(last.lstrip().startswith("//"), hunt_id)
            self.assertNotIn("// =====", hunt["sentinel"]["query"], hunt_id)
        text = ("// --- H-AGT-900  One ---\n// why\nT\n| where TimeGenerated > ago(1d)  // kept\n// inside\n| take 1\n\n"
                "// ===== Added later ====\n// about the next hunt\n\n// --- H-AGT-901  Two\nU\n| take 2\n"
                "// --- H-AGT-902  Three (a source; another) -\nV\n")
        got = ex.sentinel_hunts(text)
        self.assertEqual(got["H-AGT-900"]["query"], "T\n| where TimeGenerated > ago(1d)  // kept\n// inside\n| take 1")
        self.assertEqual(got["H-AGT-900"]["notes"], "why")
        self.assertEqual(got["H-AGT-900"]["title"], "One")
        self.assertEqual(got["H-AGT-901"]["query"], "U\n| take 2")
        # A header may close with one dash as well as with many: two real ones do, and
        # their titles were exported with the dash on the end.
        self.assertEqual(got["H-AGT-902"]["title"], "Three (a source; another)")

    def test_a_splunk_search_is_the_search_without_the_conf_file_continuations(self):
        for name, keys in self.stanzas.items():
            hunt_id = name.split(" - ")[0]
            search = self.hunts[hunt_id]["splunk"]["search"]
            with self.subTest(hunt_id):
                for line in search.split("\n"):
                    self.assertFalse(line.endswith("\\"), line[-60:])
                self.assertEqual(one_line(search), one_line(re.sub(r"\\\n", " ", keys["search"])))
                self.assertEqual(pack.spl_commands(search), pack.spl_commands(keys["search"]))

    def test_the_time_window_of_a_splunk_hunt_travels_with_its_search(self):
        # The stanza's dispatch keys are the window of a hunt, and the record carries them.
        # Some searches also write an earliest= into the search string, so that the bound
        # holds when the string is pasted; where one does, it is the stanza's value, and
        # no search writes a latest=. For the rest, an export of the string alone would
        # hand over a search bounded by nothing but the default of whatever runs it.
        inline, bare = [], []
        for name, keys in self.stanzas.items():
            hunt = self.hunts[name.split(" - ")[0]]["splunk"]
            with self.subTest(name):
                self.assertEqual(hunt["earliest"], keys["dispatch.earliest_time"].strip())
                self.assertEqual(hunt["latest"], keys["dispatch.latest_time"].strip())
                self.assertRegex(hunt["earliest"], r"^-\d+[dh](@[dh])?$")
                written = re.findall(r"\bearliest=(\S+)", hunt["search"])
                self.assertEqual(set(written) - {hunt["earliest"]}, set())
                self.assertNotRegex(hunt["search"], r"\blatest=")
                (inline if written else bare).append(name)
        # Both kinds exist, which is what the exporter's notes and the README say.
        self.assertTrue(inline)
        self.assertTrue(bare)

    def test_the_data_models_a_search_reads_from_summaries_are_named_in_its_record(self):
        # Read a second way: every data model a search names after "from datamodel=", in
        # the order it names them. The exporter lists only those that follow
        # "tstats summariesonly=true", so the two agree while every tstats in the pack
        # carries that option, and that is checked first: a tstats without it reads the
        # events as well, and the note the export carries would be wrong for it.
        with_models, without = [], []
        for name, keys in self.stanzas.items():
            hunt_id = name.split(" - ")[0]
            search = keys["search"]
            with self.subTest(hunt_id):
                self.assertEqual(re.findall(r"(?<![a-z])tstats\b(?!\s+summariesonly=true\b)", search), [])
                models = list(dict.fromkeys(re.findall(r"\bfrom\s+datamodel=(\w+)", search)))
                self.assertEqual(self.hunts[hunt_id]["splunk"]["accelerated_data_models"], models)
                self.assertEqual(bool(models), bool(re.search(r"(?<![a-z])tstats\b", search)))
                (with_models if models else without).append(hunt_id)
        self.assertTrue(with_models)
        self.assertTrue(without)
        # The note that explains the key travels with every catalogue.
        self.assertTrue(any("accelerated_data_models" in note and "summariesonly=true" in note
                            for note in self.catalogue["notes"]))

    def test_a_placeholder_is_named_and_a_capture_group_is_not(self):
        self.assertEqual(ex._placeholders('rex "(?<UA>x)" index=<WAF_INDEX> "(?P<N>y)" <N> <lower> a<b'), ["<N>", "<WAF_INDEX>"])
        seen = set()
        for hunt_id, hunt in self.hunts.items():
            for side, key in (("sentinel", "query"), ("splunk", "search")):
                if side not in hunt:
                    continue
                text, named = hunt[side][key], hunt[side]["placeholders"]
                seen.update(named)
                # In one order on every run: a set's own order changes with the hash seed.
                self.assertEqual(named, sorted(set(named)), hunt_id)
                for placeholder in named:
                    self.assertIn(placeholder, text, hunt_id)
                for found in re.findall(r"(.?)(<[A-Z][A-Z0-9_]*>)", text):
                    if found[0] not in ("?", "P"):
                        self.assertIn(found[1], named, hunt_id)
        # The pack does use placeholders, on both platforms: an empty list everywhere
        # would pass the loop above.
        self.assertIn("<AWS_INDEX>", seen)
        self.assertIn("<ZAMMAD_TABLE>", seen)

    def test_each_technique_cited_is_one_the_hunt_names_and_is_live(self):
        catalogue = pack.attack_catalogue()
        for hunt_id, hunt in self.hunts.items():
            with self.subTest(hunt_id):
                for tid in hunt["attack_techniques"]:
                    self.assertEqual(catalogue.get(tid, ("", set(), "not in ATT&CK"))[2], "live", tid)
                if "splunk" in hunt:
                    # A Splunk hunt's description must cite a technique (the pack's suite
                    # pins that), so the export of one may not come out empty.
                    cited = pack.TECHNIQUE_ID.findall(hunt["splunk"]["description"])
                    self.assertTrue(cited, hunt_id)
                    self.assertEqual(hunt["attack_techniques"][:len(dict.fromkeys(cited))], list(dict.fromkeys(cited)))

    def test_the_title_and_text_of_a_hunt_are_the_files_own(self):
        for name, keys in self.stanzas.items():
            hunt_id, title = name.split(" - ", 1)
            hunt = self.hunts[hunt_id]
            self.assertEqual(hunt["title"], title)
            self.assertEqual(hunt["splunk"]["title"], title)
            self.assertEqual(hunt["splunk"]["description"], keys["description"].strip())
        # A Sentinel title is its header line without the id and without the dashes a
        # header may close with, whether many or one.
        headers = dict(re.findall(r"(?m)^// --- (H-AGT-\d{3})\s+(.*)$", pack.read_asset("hunting.kql")))
        closed = 0
        for hunt_id, hunt in self.hunts.items():
            title = hunt["sentinel"]["title"]
            self.assertEqual(title, re.sub(r"[\s-]+$", "", headers[hunt_id]), hunt_id)
            self.assertNotRegex(title, r"^[\s-]|[\s-]$", hunt_id)
            closed += headers[hunt_id].rstrip().endswith("-")
            if "splunk" not in hunt:
                self.assertEqual(hunt["title"], title)
        self.assertTrue(closed)

    def test_the_export_is_the_same_bytes_whatever_the_hash_seed(self):
        # Two builds in one process share a hash seed, so comparing them shows nothing:
        # with the placeholders left in a set's order that comparison passed and the
        # export still differed from one run to the next. The script is run here as a
        # program, under four seeds, and must print the same ASCII bytes each time.
        want = (json.dumps(ex.build(), indent=2, ensure_ascii=True) + "\n").encode("ascii")
        script = str(ROOT / "scripts" / "export_agentic_hunts.py")
        for seed in ("0", "1", "2", "3"):
            done = subprocess.run([sys.executable, script], env=dict(os.environ, PYTHONHASHSEED=seed),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual((done.returncode, done.stderr), (0, b""), seed)
            self.assertEqual(done.stdout.replace(b"\r\n", b"\n"), want, seed)
        self.assertEqual([h["id"] for h in self.catalogue["hunts"]], sorted(self.hunts))


class SelectionTests(unittest.TestCase):
    def test_one_hunt_for_one_platform(self):
        code, out, _ = run_cli("--id", "H-AGT-085", "--platform", "splunk")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual([h["id"] for h in data["hunts"]], ["H-AGT-085"])
        self.assertEqual(data["count"], 1)
        self.assertIn("splunk", data["hunts"][0])
        self.assertNotIn("sentinel", data["hunts"][0])

    def test_a_hunt_written_for_sentinel_only_is_left_out_of_a_splunk_export(self):
        sentinel_only = [h["id"] for h in ex.build()["hunts"] if "splunk" not in h]
        self.assertTrue(sentinel_only)
        splunk = ex.build(platform="splunk")
        self.assertFalse(set(sentinel_only) & {h["id"] for h in splunk["hunts"]})
        self.assertTrue(all("splunk" in h and "sentinel" not in h for h in splunk["hunts"]))
        self.assertEqual(splunk["count"], len(splunk["hunts"]))
        sentinel = ex.build(platform="sentinel")
        self.assertTrue(all("sentinel" in h and "splunk" not in h for h in sentinel["hunts"]))
        self.assertEqual(sentinel["count"], ex.build()["count"])

    def test_a_sentinel_only_hunt_asked_for_by_id_on_splunk_is_an_error(self):
        # It used to come back as "count": 0 and exit status 0, which says nothing of why.
        only = SENTINEL_ONLY[0]
        code, out, err = run_cli("--id", only, "--platform", "splunk")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Sentinel only", err)
        self.assertIn(only, err)
        # Asked for beside a hunt that has a Splunk search, it is still an error: half
        # of what was asked for is not an answer.
        code, out, err = run_cli("--id", "H-AGT-085", "--id", only, "--platform", "splunk")
        self.assertEqual((code, out), (2, ""))
        self.assertIn(only, err)
        self.assertNotIn("H-AGT-085", err)
        for platform in ("sentinel", "both"):
            code, out, _ = run_cli("--id", only, "--platform", platform)
            self.assertEqual(code, 0, platform)
            self.assertEqual([h["id"] for h in json.loads(out)["hunts"]], [only])

    def test_a_platform_the_exporter_does_not_know_is_an_error(self):
        # From Python, build(platform="Splunk") used to return every record with neither
        # side and no error.
        for bad in ("Splunk", "defender", ""):
            with self.assertRaisesRegex(ex.ExportError, "platform"):
                ex.build(platform=bad)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
            ex.main(["--platform", "Splunk"])
        self.assertEqual(stopped.exception.code, 2)

    def test_an_id_that_names_no_hunt_is_an_error_and_writes_nothing(self):
        for bad in ("H-AGT-999", "H-AGT-85", "h-agt-085", "R-D-AGT-011"):
            code, out, err = run_cli("--id", bad)
            self.assertEqual(code, 2, bad)
            self.assertEqual(out, "", bad)
            self.assertIn("error:", err, bad)

    def test_the_listing_has_one_line_for_each_hunt_and_names_the_sides_it_holds(self):
        both = ex.build()
        code, out, _ = run_cli("--list")
        self.assertEqual(code, 0)
        lines = out.strip().split("\n")
        self.assertEqual(len(lines), both["count"])
        self.assertTrue(all(re.match(r"H-AGT-\d{3}  (sentinel|sentinel\+splunk) +\S", l) for l in lines))
        self.assertEqual([l.split()[0] for l in lines if l.split()[1] == "sentinel"], SENTINEL_ONLY)
        # A catalogue built for one platform holds that side only, and the line says so.
        code, out, _ = run_cli("--platform", "splunk", "--list")
        lines = out.strip().split("\n")
        self.assertEqual((code, len(lines)), (0, both["count"] - len(SENTINEL_ONLY)))
        self.assertTrue(all(re.match(r"H-AGT-\d{3}  splunk {2,}\S", l) for l in lines))
        code, out, _ = run_cli("--platform", "sentinel", "--list")
        lines = out.strip().split("\n")
        self.assertEqual((code, len(lines)), (0, both["count"]))
        self.assertTrue(all(re.match(r"H-AGT-\d{3}  sentinel {2,}\S", l) for l in lines))

    def test_a_file_written_with_o_is_the_same_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "hunts.json"
            code, out, _ = run_cli("-o", str(target))
            self.assertEqual((code, out), (0, ""))
            raw = target.read_bytes()
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"}\n"))
            self.assertEqual(json.loads(raw.decode("ascii")), ex.build())

    def test_an_output_file_that_cannot_be_written_is_an_error_with_a_message(self):
        # Both ended in a traceback and exit status 1.
        with tempfile.TemporaryDirectory() as tmp:
            for target in (pathlib.Path(tmp) / "no_such_directory" / "hunts.json", pathlib.Path(tmp)):
                code, out, err = run_cli("-o", str(target))
                self.assertEqual((code, out), (2, ""), target)
                self.assertIn("error: cannot write", err)
                self.assertNotIn("Traceback", err)


class MalformedFileTests(unittest.TestCase):
    """A file that has lost its shape stops the export: half a catalogue, handed over
    without a word, is worse than none. These are the shapes one at a time, in text
    written here; BrokenCopyTests makes the same breaks in a copy of the real files."""

    STANZA = "[H-AGT-900 - A]\ndescription = d\ndispatch.earliest_time = -1d@d\ndispatch.latest_time = now\nsearch = x\n"

    def test_a_hunt_id_used_twice(self):
        with self.assertRaisesRegex(ex.ExportError, "H-AGT-900 appears twice"):
            ex.sentinel_hunts("// --- H-AGT-900  A\nT\n// --- H-AGT-900  B\nU\n")
        with self.assertRaisesRegex(ex.ExportError, "H-AGT-900 appears twice"):
            ex.splunk_hunts(self.STANZA + self.STANZA)

    def test_a_header_with_no_query_under_it(self):
        with self.assertRaisesRegex(ex.ExportError, "H-AGT-900 has no query"):
            ex.sentinel_hunts("// --- H-AGT-900  A\n// only a comment\n\n// --- H-AGT-901  B\nU\n")

    def test_a_header_with_no_title(self):
        for header in ("// --- H-AGT-900", "// --- H-AGT-900  ", "// --- H-AGT-900 ---"):
            with self.assertRaisesRegex(ex.ExportError, "H-AGT-900 has no title"):
                ex.sentinel_hunts(header + "\nT\n")

    def test_a_line_that_looks_like_a_header_and_is_not_one(self):
        for header in ("// -- H-AGT-900  A", "// ---- H-AGT-900  A", "//--- H-AGT-900  A", " // --- H-AGT-900  A",
                       "// --- H-AGT-90  A", "// --- H-AGT-9000  A", "// --- H-AGT-9x0  A"):
            with self.subTest(header):
                with self.assertRaisesRegex(ex.ExportError, r"line 3 looks like a hunt header"):
                    ex.sentinel_hunts("// --- H-AGT-899  Before\nS\n" + header + "\nT\n")
        # A comment that only names a hunt is no header, and neither is a rule of dashes.
        got = ex.sentinel_hunts("// --- H-AGT-900  A\n// H-AGT-899 reads it there.\n// -----\nT\n| take 1\n")
        self.assertEqual(got["H-AGT-900"]["query"], "T\n| take 1")

    def test_a_splunk_stanza_without_its_window_or_with_another_name(self):
        with self.assertRaisesRegex(ex.ExportError, "no dispatch.earliest_time"):
            ex.splunk_hunts("[H-AGT-900 - A]\ndescription = d\ndispatch.latest_time = now\nsearch = x\n")
        with self.assertRaisesRegex(ex.ExportError, "is not named"):
            ex.splunk_hunts("[default]\nsearch = x\n")
        for name in ("[H-AGT-90 - A]", "[H-AGT-9000 - A]", "[H-AGT-900 A]", "[R-D-AGT-900 - A]"):
            with self.subTest(name):
                with self.assertRaisesRegex(ex.ExportError, "is not named"):
                    ex.splunk_hunts(self.STANZA.replace("[H-AGT-900 - A]", name))

    def test_a_key_given_twice_or_a_line_that_is_no_key(self):
        # Splunk takes the second of two keys. Here two under one name mean a header was
        # lost between them, and the search of one hunt would go out under another's id.
        with self.assertRaisesRegex(ex.ExportError, r"\[H-AGT-900 - A\] has search twice \(line 6\)"):
            ex.conf_stanzas(self.STANZA + "search = y\n")
        for stray in ("H-AGT-901 - B]", "[H-AGT-901 - B", "left over from an edit"):
            with self.subTest(stray):
                with self.assertRaisesRegex(ex.ExportError, "line 6 is not a stanza header, a key or a comment"):
                    ex.conf_stanzas(self.STANZA + stray + "\n")
        with self.assertRaisesRegex(ex.ExportError, "line 1 is not a stanza header"):
            ex.conf_stanzas("search = x\n")
        # A continued search may hold any line at all, a second key's shape included.
        (only,) = ex.conf_stanzas("# a comment\n\n[H-AGT-900 - A]\nsearch = x \\\n| eval search = 1 \\\n[ y ]\n")
        self.assertEqual(only[1]["search"], "x \\\n| eval search = 1 \\\n[ y ]")

    def test_a_splunk_hunt_with_no_sentinel_hunt_of_the_same_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ex.KQL_FILE).parent.mkdir(parents=True)
            (root / ex.KQL_FILE).write_text("// --- H-AGT-900  A\nT\n", encoding="ascii")
            (root / ex.SPL_FILE).write_text(self.STANZA.replace("H-AGT-900", "H-AGT-901"), encoding="ascii")
            with self.assertRaisesRegex(ex.ExportError, "H-AGT-901"):
                ex.build(root)
            code, out, err = run_cli("--repo", str(root))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("H-AGT-901", err)


class BrokenCopyTests(unittest.TestCase):
    """The same breaks, made one at a time in a copy of the two real hunt files. With
    the shapes above passing in text written for the test, the exporter still exported
    81 hunts in place of 82, or one hunt's search under another's id, from the real
    files with one character gone, and both suites passed."""

    @classmethod
    def setUpClass(cls):
        cls.texts = {name: (ROOT / name).read_text(encoding="ascii") for name in (ex.KQL_FILE, ex.SPL_FILE)}

    def export_with(self, name, old, new):
        """Exit status, output and error text of --list, from a copy in which one piece of one file is changed."""
        texts = dict(self.texts)
        self.assertEqual(texts[name].count(old), 1, old)
        texts[name] = texts[name].replace(old, new)
        with tempfile.TemporaryDirectory() as tmp:
            for path, text in texts.items():
                target = pathlib.Path(tmp) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="ascii")
            return run_cli("--repo", tmp, "--list")

    def header(self, hunt_id):
        (line,) = re.findall(r"(?m)^// --- %s .*$" % hunt_id, self.texts[ex.KQL_FILE])
        return line, self.texts[ex.KQL_FILE].splitlines().index(line) + 1

    def stanza(self, hunt_id):
        (line,) = re.findall(r"(?m)^\[%s - .*\]$" % hunt_id, self.texts[ex.SPL_FILE])
        return line, self.texts[ex.SPL_FILE].splitlines().index(line) + 1

    def test_the_copy_itself_exports_as_the_checkout_does(self):
        line, _ = self.header("H-AGT-020")
        code, out, err = self.export_with(ex.KQL_FILE, "\n" + line + "\n", "\n" + line + "\n")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, run_cli("--list")[1])

    def test_a_sentinel_header_that_lost_its_shape_stops_the_export(self):
        # H-AGT-020 is written for Sentinel only, and its header with a dash gone was the
        # case that went through: 80 lines listed, exit status 0, nothing said.
        for hunt_id in ("H-AGT-020", "H-AGT-086"):
            line, number = self.header(hunt_id)
            for what, broken in (("a dash lost", line.replace("// --- ", "// -- ", 1)),
                                 ("a dash gained", line.replace("// --- ", "// ---- ", 1)),
                                 ("no space after the slashes", line.replace("// --- ", "//--- ", 1)),
                                 ("an id of two digits", line.replace(hunt_id, "H-AGT-" + hunt_id[-2:], 1)),
                                 ("an id of four digits", line.replace(hunt_id, hunt_id + "0", 1))):
                with self.subTest(hunt=hunt_id, what=what):
                    self.assertNotEqual(broken, line)
                    code, out, err = self.export_with(ex.KQL_FILE, "\n" + line + "\n", "\n" + broken + "\n")
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("line %d looks like a hunt header" % number, err)

    def test_a_sentinel_header_with_no_title_stops_the_export(self):
        line, _ = self.header("H-AGT-020")
        code, out, err = self.export_with(ex.KQL_FILE, "\n" + line + "\n", "\n// --- H-AGT-020\n")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("H-AGT-020 has no title", err)

    def test_a_twinned_hunt_whose_sentinel_header_is_gone_stops_the_export(self):
        line, _ = self.header("H-AGT-086")
        code, out, err = self.export_with(ex.KQL_FILE, "\n" + line + "\n", "\n")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("H-AGT-086", err)

    def test_a_sentinel_only_hunt_whose_header_is_gone_is_not_told_by_the_exporter(self):
        # The one loss the exporter's docstring and the README say it cannot tell. The
        # export succeeds one hunt short; if the exporter learns to stop here, this test
        # fails and those two texts are what to correct. What does tell it is the list
        # this file pins, which the last line compares the way CatalogueTests does.
        line, _ = self.header("H-AGT-020")
        code, out, err = self.export_with(ex.KQL_FILE, "\n" + line + "\n", "\n")
        self.assertEqual((code, err), (0, ""))
        listed = [l.split() for l in out.strip().split("\n")]
        self.assertNotIn("H-AGT-020", [l[0] for l in listed])
        self.assertEqual(len(listed), ex.build()["count"] - 1)
        self.assertNotEqual([l[0] for l in listed if l[1] == "sentinel"], SENTINEL_ONLY)

    def test_a_splunk_stanza_header_that_lost_a_bracket_stops_the_export(self):
        # With the closing bracket of [H-AGT-086 ...] gone, H-AGT-085 was exported with
        # H-AGT-086's description, search and window; with H-AGT-061's gone, H-AGT-060
        # went out with the Check Point search.
        for hunt_id in ("H-AGT-061", "H-AGT-086"):
            line, number = self.stanza(hunt_id)
            for what, broken in (("the closing bracket", line[:-1]), ("the opening bracket", line[1:])):
                with self.subTest(hunt=hunt_id, what=what):
                    code, out, err = self.export_with(ex.SPL_FILE, "\n" + line + "\n", "\n" + broken + "\n")
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("line %d is not a stanza header, a key or a comment" % number, err)

    def test_a_splunk_stanza_whose_header_is_gone_stops_the_export(self):
        line, _ = self.stanza("H-AGT-086")
        code, out, err = self.export_with(ex.SPL_FILE, "\n" + line + "\n", "\n")
        self.assertEqual((code, out), (2, ""))
        self.assertRegex(err, r"\[H-AGT-085 - .*\] has [a-z_.]+ twice")

    def test_a_stray_line_between_two_stanzas_stops_the_export(self):
        line, number = self.stanza("H-AGT-086")
        code, out, err = self.export_with(ex.SPL_FILE, "\n" + line + "\n", "\nleft over from an edit\n" + line + "\n")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("line %d is not a stanza header, a key or a comment" % number, err)


class HeaderCountTests(unittest.TestCase):
    """A third reading of the two files, written apart from the exporter's patterns and
    from the pack suite's, and looser than both: any comment that opens with dashes and a
    hunt id, and any line that opens with a hunt id and a dash, in a bracket or not."""

    def test_every_line_that_looks_like_a_hunt_is_one_the_export_holds(self):
        hunts = ex.build()["hunts"]
        headers = re.findall(r"(?m)^[ \t]*/+[ \t]*-+[ \t]*(H-AGT-\d+)", (ROOT / ex.KQL_FILE).read_text(encoding="ascii"))
        stanzas = re.findall(r"(?m)^[ \t]*\[?[ \t]*(H-AGT-\d+)[ \t]+-[ \t]", (ROOT / ex.SPL_FILE).read_text(encoding="ascii"))
        self.assertEqual(sorted(headers), [h["id"] for h in hunts])
        self.assertEqual(sorted(stanzas), [h["id"] for h in hunts if "splunk" in h])
        # The looser patterns do see the broken shapes, so equal counts mean none is there.
        self.assertEqual(re.findall(r"(?m)^[ \t]*/+[ \t]*-+[ \t]*(H-AGT-\d+)", "// -- H-AGT-020  A\n//---- H-AGT-21 B\n"),
                         ["H-AGT-020", "H-AGT-21"])
        self.assertEqual(re.findall(r"(?m)^[ \t]*\[?[ \t]*(H-AGT-\d+)[ \t]+-[ \t]", "[H-AGT-086 - A\nH-AGT-061 - B]\n"),
                         ["H-AGT-086", "H-AGT-061"])


class ReadmeTests(unittest.TestCase):
    """README.md tells a reader how to load the hunts into an agent of their own. What
    that section shows is run here, so a command, an option or a line of Python that
    stops working fails a test instead of the first reader who tries it."""

    HEADING = "## Importing the hunts into your own agentic hunter"

    @classmethod
    def setUpClass(cls):
        text = (ROOT / "README.md").read_text(encoding="ascii")
        found = re.search(r"(?ms)^%s\n(.*?)^## " % re.escape(cls.HEADING), text)
        if not found:
            raise AssertionError(f"README.md has no section headed {cls.HEADING!r}")
        cls.section = found.group(1)
        cls.flat = " ".join(cls.section.split())

    def blocks(self, language):
        return re.findall(r"(?ms)^```%s\n(.*?)^```" % language, self.section)

    def bullets(self, heading):
        """The top-level bullets under a ### heading of the section, each as one line."""
        body = re.search(r"(?ms)^### %s\n(.*?)(?=^### |\Z)" % re.escape(heading), self.section).group(1)
        return [" ".join(b.split()) for b in re.findall(r"(?ms)^- (.*?)(?=^- |^\S|\Z)", body)]

    def test_every_exporter_command_shown_runs(self):
        commands = [l for b in self.blocks("bash") for l in b.splitlines() if "scripts/export_agentic_hunts.py" in l]
        self.assertGreaterEqual(len(commands), 3)
        with tempfile.TemporaryDirectory() as tmp:
            for line in commands:
                argv = shlex.split(line)
                self.assertEqual(argv[:2], ["python3", "$SIEM_FUN/scripts/export_agentic_hunts.py"], line)
                args = argv[2:]
                if "-o" in args:
                    at = args.index("-o") + 1
                    args[at] = str(pathlib.Path(tmp) / args[at])
                code, out, err = run_cli(*args)
                self.assertEqual((code, err), (0, ""), line)
                if "-o" in args:
                    json.loads(pathlib.Path(args[args.index("-o") + 1]).read_text(encoding="ascii"))
                else:
                    self.assertTrue(out.strip(), line)

    def test_the_python_shown_runs_against_this_checkout(self):
        placeholder = '"/path/to/siem_fun/scripts"'
        ran = []
        for block in self.blocks("python"):
            self.assertEqual(block.count(placeholder), 1, block)
            calls = []
            scope = {"run_search": lambda search, **window: calls.append((search, window))}
            saved = list(sys.path)
            try:
                exec(compile(block.replace(placeholder, repr(str(ROOT / "scripts"))), "README.md", "exec"), scope)
            finally:
                sys.path[:] = saved
            ran.append((scope, calls))
        systems = [scope["system"] for scope, _ in ran if "system" in scope]
        self.assertEqual(len(systems), 1)
        self.assertIn('<file path="splunk-sentinel-query-builder/SKILL.md">', systems[0])
        self.assertIn('<file path="splunk-sentinel-query-builder/references/agentic-ai-attacks.md">', systems[0])
        loops = [(scope, calls) for scope, calls in ran if calls]
        self.assertEqual(len(loops), 1)
        scope, calls = loops[0]
        names = scope["names"]
        self.assertTrue(names)
        splunk = [h["splunk"] for h in ex.build(platform="splunk")["hunts"]]
        ready = [s for s in splunk if set(s["placeholders"]) <= set(names)]
        self.assertEqual(len(calls), len(ready))
        self.assertTrue(len(ready) < len(splunk))
        filled = 0
        for (search, window), record in zip(calls, ready):
            # The loop the README shows must hand over the window with the search, must
            # leave no placeholder in what it runs, and must put the search command in
            # front of a raw-event search.
            self.assertEqual(window, {"earliest": record["earliest"], "latest": record["latest"]})
            self.assertIsNone(ex.PLACEHOLDER.search(search), search[:60])
            want = record["search"]
            for placeholder in record["placeholders"]:
                want = want.replace(placeholder, names[placeholder])
            filled += bool(record["placeholders"])
            self.assertEqual(search, want if want.lstrip().startswith("|") else "search " + want)
        # Both kinds of search must pass through the loop, or the two branches above
        # are compared with nothing: one that starts with a pipe, and one raw-event
        # search with a placeholder filled in.
        self.assertTrue(filled)
        self.assertTrue(any(search.startswith("search ") for search, _ in calls))
        self.assertTrue(any(search.startswith("|") for search, _ in calls))
        # The section says which function is the reader's to write: the block calls it
        # and does not define it, and run as written it stops there.
        self.assertIn("with a stand-in for `run_search`", self.flat)

    def test_the_python_shown_stops_at_a_search_that_does_more_than_read(self):
        """The loop hands each search to the reader's own Splunk tool, unread. None of the hunts writes, sends
        or runs anything, and the loop above runs them all; one that did would have come with an update."""
        placeholder = '"/path/to/siem_fun/scripts"'
        (block,) = [b for b in self.blocks("python") if "run_search(" in b]
        code = compile(block.replace(placeholder, repr(str(ROOT / "scripts"))), "README.md", "exec")
        # As Splunk's manual lists them (help.splunk.com, "Commands that trigger SPL safeguards", read 2027-01-02).
        listed = ("collect delete dump map mcollect meventcollect outputcsv outputlookup run runshellscript script "
                  "sendalert sendemail tscollect").split()
        for tail in [f"| {command} x" for command in listed] + [
                "|COLLECT index=y", "|\n  outputlookup x.csv", "| append [search index=y | sendemail to=x]", "| `quiet_macro`"]:
            calls = []
            hunt = {"id": "H-AGT-999", "splunk": {"search": "| tstats count from datamodel=Web " + tail, "placeholders": [],
                                                  "earliest": "-1d", "latest": "now"}}
            saved = list(sys.path)
            try:
                with self.subTest(tail=tail), mock.patch.object(ex, "build", lambda **_: {"hunts": [hunt]}):
                    with self.assertRaisesRegex(ValueError, "H-AGT-999"):
                        exec(code, {"run_search": lambda search, **window: calls.append(search)})
                    self.assertEqual(calls, [])
            finally:
                sys.path[:] = saved

    def test_the_record_shown_is_the_record_exported(self):
        (shown,) = [b for b in self.blocks("text") if '"id": "H-AGT-' in b]
        hunt_id = re.search(r'"id": "(H-AGT-\d{3})"', shown).group(1)
        (hunt,) = ex.build(ids=[hunt_id])["hunts"]
        self.assertEqual(re.search(r'"title": "([^"]+)"', shown).group(1), hunt["title"])
        self.assertEqual(re.findall(r"T\d{4}(?:\.\d{3})?", re.search(r'"attack_techniques": \[(.*?)\]', shown).group(1)),
                         hunt["attack_techniques"])
        self.assertEqual(re.search(r'"earliest": "([^"]+)"', shown).group(1), hunt["splunk"]["earliest"])
        self.assertEqual(re.search(r'"latest": "([^"]+)"', shown).group(1), hunt["splunk"]["latest"])
        self.assertEqual(re.findall(r'"([A-Za-z_]+)"', re.search(r'"accelerated_data_models": \[(.*?)\]', shown).group(1)),
                         hunt["splunk"]["accelerated_data_models"])
        self.assertTrue(hunt["splunk"]["accelerated_data_models"])
        for side in ("sentinel", "splunk"):
            for key in hunt[side]:
                self.assertIn(f'"{key}":', shown, f"{side}.{key} is exported and not shown")
        for key in re.findall(r'^\s+"([a-z_]+)":', shown, re.M):
            self.assertTrue(key in hunt or key in hunt["sentinel"] or key in hunt["splunk"], key)
        # "The first prints one record whose earliest is ..." under Check the import.
        said = re.search(r"prints one record whose `earliest` is `([^`]+)`", self.section)
        checked = re.search(r"export_agentic_hunts\.py\" --id (H-AGT-\d{3}) --platform splunk\npython3 -m unittest", self.section)
        self.assertEqual(said.group(1), ex.build(ids=[checked.group(1)])["hunts"][0]["splunk"]["earliest"])

    def test_the_columns_named_are_the_columns_of_the_indicator_file(self):
        sentence = re.search(r"with the columns (.*?)\.", self.section, re.S).group(1)
        with open(pack.IOCS, newline="", encoding="ascii") as handle:
            header = handle.readline().strip().split(",")
        self.assertEqual(re.findall(r"`([a-z_]+)`", sentence), header)
        hunts = ex.build()["hunts"]
        for placeholder in re.findall(r"`(<[A-Z_]+>)`", self.section):
            self.assertIn(placeholder, {p for h in hunts for s in ("sentinel", "splunk") if s in h
                                        for p in h[s]["placeholders"]})
        # "The comment at the top of splunk-hunting.conf names every one on the Splunk
        # side" (the pack's suite pins that against the searches), and "on the Sentinel
        # side ... the notes of the hunt, or a comment inside its query, say which table
        # or column is meant".
        self.assertIn("names every one on the Splunk side", self.flat)
        header = (ROOT / ex.SPL_FILE).read_text(encoding="ascii").split("\n[", 1)[0]
        for hunt in hunts:
            for placeholder in hunt.get("splunk", {}).get("placeholders", []):
                self.assertIn(placeholder, header, hunt["id"])
            if hunt["sentinel"]["placeholders"]:
                said = hunt["sentinel"]["notes"] + "\n".join(
                    l for l in hunt["sentinel"]["query"].splitlines() if l.lstrip().startswith("//"))
                self.assertTrue("placeholder" in said.lower() or "Replace the table and column" in said
                                or any(p in said for p in hunt["sentinel"]["placeholders"]), hunt["id"])

    def test_the_action_words_and_status_values_named_are_those_of_the_indicator_file(self):
        # The section said every row that is not a block says "alert, retro-hunt, review,
        # or never block", and that every row not verified-in-source is "reported and not
        # re-verified". A quarter of the rows open with another word, and one status
        # adds a note to verified-in-source.
        with open(pack.IOCS, newline="", encoding="ascii") as handle:
            rows = list(csv.DictReader(handle))
        (action,) = [b for b in self.bullets("The indicators") if b.startswith("`action`")]
        (status,) = [b for b in self.bullets("The indicators") if b.startswith("`status`")]
        words = {re.match(r"[a-z-]+", row["action"]).group(0) for row in rows}
        self.assertEqual(set(re.findall(r"`([a-z-]+)`", action)) - {"action"}, words)
        statuses = {row["status"] for row in rows}
        bases = {"verified-in-source", "primary-reported", "reported-secondary"}
        self.assertEqual({s.split(" (")[0] for s in statuses}, bases)
        self.assertEqual(set(re.findall(r"`([a-z-]+)`", status)) - {"status", "block"}, bases)
        notes = re.findall(r"`(\([a-z .]+\))`", status)
        self.assertTrue(notes)
        for note in notes:
            self.assertTrue(any(s.endswith(" " + note) for s in statuses), note)
        # "one of them adds (indicator file only)", and "every block row is
        # verified-in-source with nothing added".
        self.assertIn("one of them adds `(indicator file only)`", status)
        self.assertEqual([row["status"] for row in rows].count("verified-in-source (indicator file only)"), 1)
        blocks = [row for row in rows if row["action"].startswith("block")]
        self.assertTrue(blocks)
        self.assertEqual({row["status"] for row in blocks}, {"verified-in-source"})

    def test_the_hunts_said_to_need_a_list_are_the_ones_that_read_one(self):
        # A Splunk hunt that reads a lookup file, and a Sentinel hunt that fetches a list
        # with externaldata, do not run from their query text alone. The README names them
        # so that whoever builds the agent knows which hunts need something first. It said
        # only "a hunt that reads a lookup needs that lookup uploaded first", which left the
        # reader to find them; the set is derived from the hunts here.
        hunts = ex.build()["hunts"]
        on_splunk = {h["id"] for h in hunts if "splunk" in h and re.search(r"\|\s*(?:input)?lookup\b", h["splunk"]["search"])}
        on_sentinel = {h["id"] for h in hunts if re.search(r"\bexternaldata\b|_GetWatchlist", h["sentinel"]["query"])}
        paragraph = re.search(r"(?s)\nFour hunts read a list.*?\n\n", self.section).group(0)
        splunk_text, sentinel_text = paragraph.split("On Sentinel")
        self.assertEqual(set(re.findall(r"H-AGT-\d{3}", splunk_text)), on_splunk)
        self.assertEqual(set(re.findall(r"H-AGT-\d{3}", sentinel_text)), on_sentinel)
        self.assertEqual(len(on_splunk | on_sentinel), 4)
        # Each lookup file named is one the pack's lookups README describes.
        lookups = re.findall(r"`(agt_[a-z_]+\.csv)`", splunk_text)
        self.assertEqual(lookups, ["agt_asset_ip.csv", "agt_iocs.csv"])
        for named in lookups:
            self.assertIn("| %s |" % named, (ROOT / "examples/agentic-ai-attacks/lookups/README.md").read_text(encoding="ascii"))

    def test_the_rules_say_of_status_and_thresholds_what_the_export_says(self):
        # The README said "every threshold is a starting value" while both hunt files open
        # with "Thresholds are the source's where it gives one". One sentence now, in the
        # README and in the notes the export carries, so the two cannot part.
        catalogue = ex.build()
        clause = "threshold is the source's figure where the hunt's text says so and a starting value otherwise"
        self.assertIn(clause, self.flat)
        self.assertTrue(any(clause in note for note in catalogue["notes"]))
        self.assertIn("`%s`" % catalogue["status"], self.section)
        for name in ("hunting.kql", "splunk-hunting.conf"):
            text = (ROOT / "examples/agentic-ai-attacks" / name).read_text(encoding="ascii")
            self.assertIn("Thresholds are the source's where it gives one.", text)

    def test_what_a_bare_query_string_does_not_carry_is_said_as_the_export_says_it(self):
        # The section said "The search holds no earliest=" and "Without them it reads all
        # time", and the exporter's notes said the same, while some searches write the
        # bound into the string. It said nothing of acceleration, and most of the Splunk
        # hunts read nothing else. What it says now is held to the exporter's own notes.
        self.assertNotIn("holds no `earliest=`", self.flat)
        self.assertNotIn("reads all time", self.flat)
        self.assertIn("Some searches also write the same `earliest=` into the search string", self.flat)
        self.assertIn("`tstats summariesonly=true`", self.flat)
        self.assertIn("`accelerated_data_models`", self.flat)
        notes = " ".join(ex.build()["notes"])
        self.assertNotIn("no time bound of its own", notes)
        self.assertIn("Where a search also holds an earliest= of its own, it is the same value.", notes)
        for said in ("it sees no further back than a model's summary range",
                     "where a model is not accelerated there is no summary to read"):
            self.assertIn(said, notes)
            self.assertIn(said, self.flat)

    def test_the_skill_directories_named_are_the_skills(self):
        (loop,) = [b for b in self.blocks("bash") if "ln -s" in b]
        named = re.search(r"for skill in (.*?); do", loop).group(1).split()
        self.assertEqual(sorted(named), sorted(pack.grader.SKILLS))
        for name in named:
            self.assertTrue((ROOT / name / "SKILL.md").is_file(), name)
        # -n, so that a second run replaces a link and does not follow it. The test below
        # runs the loop twice where there is a bash to run it; this line holds where
        # there is none.
        self.assertIn('ln -sfn "$SIEM_FUN/$skill" ".claude/skills/$skill"', loop)

    def test_the_update_shown_reads_what_the_agent_takes_before_it_is_merged(self):
        """REGRESSION: the section said to clone and to link, and nothing of what a `git pull` changes for an
        agent that reads through the links."""
        (update,) = [b for b in self.blocks("bash") if "merge" in b]
        (fetch, diff, merge) = [shlex.split(line) for line in update.splitlines()]
        self.assertEqual(fetch, ["git", "-C", "$SIEM_FUN", "fetch", "origin"])
        self.assertEqual(diff[:6], ["git", "-C", "$SIEM_FUN", "diff", "HEAD...origin/main", "--"])
        self.assertEqual(merge, ["git", "-C", "$SIEM_FUN", "merge", "--ff-only", "origin/main"])
        # Every folder this section has an agent link, import or read from, and each one there is.
        self.assertEqual(sorted(diff[6:]), sorted([*pack.grader.SKILLS, "scripts", "examples/agentic-ai-attacks"]))
        for name in diff[6:]:
            self.assertTrue((ROOT / name).is_dir(), name)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("git"), "needs bash and git")
    def test_the_update_shown_prints_the_change_and_then_takes_it(self):
        (update,) = [b for b in self.blocks("bash") if "merge" in b]
        with tempfile.TemporaryDirectory() as tmp:
            origin, clone = pathlib.Path(tmp) / "origin", pathlib.Path(tmp) / "clone"
            env = dict(os.environ, SIEM_FUN=str(clone), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

            def run(script, cwd=origin):
                done = subprocess.run(["bash", "-e", "-c", script], cwd=str(cwd), env=env, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual(done.returncode, 0, done.stderr)
                return done.stdout

            commit = "git add -A && git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m t"
            for name in [*pack.grader.SKILLS, "scripts", "examples/agentic-ai-attacks"]:
                (origin / name).mkdir(parents=True)
                (origin / name / "file").write_text("as read\n", encoding="ascii")
            run("git init -q -b main . && " + commit)
            run(f"git clone -q {shlex.quote(str(origin))} {shlex.quote(str(clone))}")
            skill = clone / "splunk-sentinel-query-builder" / "file"
            (origin / "splunk-sentinel-query-builder" / "file").write_text("as changed\n", encoding="ascii")
            run(commit)
            lines = update.splitlines()
            shown = run("\n".join(lines[:2]), cwd=tmp)
            self.assertIn("\n-as read\n+as changed\n", shown)
            self.assertEqual(skill.read_text(encoding="ascii"), "as read\n", "the change reached the agent before it was read")
            run(lines[2], cwd=tmp)
            self.assertEqual(skill.read_text(encoding="ascii"), "as changed\n")

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash and symbolic links")
    def test_the_link_loop_run_twice_leaves_the_clone_alone(self):
        # Written with "ln -s", a second run followed each link that was already there
        # and made a new one inside the clone's own skill directory, without a word. The
        # loop is run here against a stand-in clone in a temporary directory, never
        # against this checkout.
        (loop,) = [b for b in self.blocks("bash") if "ln -s" in b]
        with tempfile.TemporaryDirectory() as tmp:
            clone, project = pathlib.Path(tmp) / "siem_fun", pathlib.Path(tmp) / "agent"
            project.mkdir()
            for name in pack.grader.SKILLS:
                (clone / name).mkdir(parents=True)
                (clone / name / "SKILL.md").write_text("stand-in\n", encoding="ascii")
            for run in ("first", "second"):
                done = subprocess.run(["bash", "-e", "-c", loop], cwd=str(project), env=dict(os.environ, SIEM_FUN=str(clone)),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b"", b""), run)
                for name in pack.grader.SKILLS:
                    link = project / ".claude" / "skills" / name
                    self.assertTrue(link.is_symlink(), name)
                    self.assertEqual(link.resolve(), (clone / name).resolve())
                    self.assertEqual(sorted(p.name for p in (clone / name).iterdir()), ["SKILL.md"],
                                     f"the {run} run wrote into the clone")


if __name__ == "__main__":
    unittest.main()
