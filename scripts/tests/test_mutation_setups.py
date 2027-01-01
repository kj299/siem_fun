"""Every text mutation in mutation-check.py must still find its text.

A mutation there says: put this defect back, and some test must go red. Most do it by replacing one
piece of text in one file, and the harness refuses a replacement that does not fit exactly once,
because a text that is gone or stands twice means the mutation no longer tests what its label says.
That refusal ("SETUP-FAIL") was found only by the harness itself, half an hour into the `validate`
job, and it reached a pull request twice in two days:

- a new hunt repeated the ranges of an older one word for word, so two older mutations found their
  text twice (2026-12-23);
- three mutations named the commit of an action or the version of a package, and Dependabot's first
  pull requests changed those lines (#103 and #104, 2026-12-24).

This reads the harness without running it and makes the same count for every such mutation, in a
fraction of a second, where the `python` job and a local run both see it. It proves nothing about
whether a mutation is caught: only the harness does that.

Which is why the harness must not count this module among the tests that catch a mutation. A
mutation that has been applied has taken its own text out of its file, so the count here is wrong on
every one of them: from 2026-12-24 to 2027-01-01 the harness ran this module with the rest, and no
mutation it ran that way could be missed. HarnessTests holds that, and where the harness keeps its
scratch copy, again by reading the harness and not by running it.

The harness can run one part of its list (--part) and hand the list to several processes (--jobs); CI
runs it that way, in parts on Linux. HarnessTests also holds what must stay true for that to lose
nothing: every mutation is in exactly one part, a part that ran anything but its share fails, a red
baseline stops a part, the coverage section is held over everything registered, and a process that
dies or says less than it was asked fails the run that started it. Those tests list the registry
(`--list`, which runs nothing) or lift a function out of the file and run it over stand-ins.
"""
import __future__
import argparse
import ast
import contextlib
import io
import json
import os
import pathlib
import queue
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from unittest import mock

ROOT =pathlib.Path(__file__).resolve().parents[2]
HARNESS = ROOT / "scripts" / "tests" / "mutation-check.py"


def read_mutations(source):
    """The text mutations the harness would run, as (kind, label, path, old, new), without running it.

    Three shapes: a list named *_MUTS applied by a `for` loop to one file, the same with the file in
    each entry, and a call written out on its own. `kind` is "text" or "pattern". An argument this
    cannot work out from the constants above it is left out, and a list it cannot work out is named in
    the second value returned, so that the caller can tell a harness it read from one it did not."""
    env, found, unread = {}, [], []
    builtins = {"__builtins__": {"chr": chr}}

    def value(node):
        return eval(compile(ast.Expression(node), "harness", "eval"), builtins, dict(env))  # noqa: S307

    def call(node, names):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("unit_mutation", "pattern_mutation")):
            return
        kind = "text" if node.func.id == "unit_mutation" else "pattern"
        try:
            scope = dict(env, **names)
            label, path, old, new = (eval(compile(ast.Expression(a), "harness", "eval"), builtins, scope)  # noqa: S307
                                     for a in node.args[:4])
        except Exception:  # noqa: BLE001 - an argument built at run time; counted as not read
            return
        if all(isinstance(v, str) for v in (label, path, old, new)):
            found.append((kind, label, path, old, new))

    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                env[node.targets[0].id] = value(node.value)
            except Exception:  # noqa: BLE001 - not a constant; nothing below may depend on it
                pass
        elif isinstance(node, ast.Expr):
            call(node.value, {})
        elif isinstance(node, ast.For) and isinstance(node.iter, ast.Name) and node.iter.id.endswith("_MUTS"):
            names = [n.id for n in getattr(node.target, "elts", []) if isinstance(n, ast.Name)]
            text = any(isinstance(st, ast.Expr) and isinstance(st.value, ast.Call)
                       and getattr(st.value.func, "id", "") in ("unit_mutation", "pattern_mutation") for st in node.body)
            if text and not isinstance(env.get(node.iter.id), list):
                unread.append(node.iter.id)
            for entry in env.get(node.iter.id) or []:
                if isinstance(entry, tuple) and len(entry) == len(names):
                    for statement in node.body:
                        if isinstance(statement, ast.Expr):
                            call(statement.value, dict(zip(names, entry)))
    return found, unread


def problems(mutations, root):
    out = []
    for kind, label, path, old, new in mutations:
        file = root / path
        if not file.is_file():
            out.append(f"{label}: no file {path}")
            continue
        text = file.read_text()
        count = len(re.findall(old, text, re.M)) if kind == "pattern" else text.count(old)
        if count != 1:
            out.append(f"{label}: its text stands {count} times in {path}, not once")
        elif kind == "text" and old == new:
            out.append(f"{label}: replaces its text with the same text")
    return out


class MutationSetupTests(unittest.TestCase):
    def setUp(self):
        self.mutations, self.unread = read_mutations(HARNESS.read_text())

    def test_every_text_mutation_finds_its_text_exactly_once(self):
        """REGRESSION: a mutation whose text was gone, or stood twice, was first seen in the validate job."""
        self.assertEqual(problems(self.mutations, ROOT), [])

    def test_the_reader_reads_the_harness_and_not_nothing(self):
        # A reader that stops understanding the harness would pass the test above on an empty list.
        self.assertEqual(self.unread, [], "a list the harness loops over could not be worked out from its constants")
        kinds = [m[0] for m in self.mutations]
        self.assertGreater(kinds.count("text"), 340)
        self.assertGreaterEqual(kinds.count("pattern"), 3)
        labels = [m[1] for m in self.mutations]
        self.assertEqual(len(labels), len(set(labels)), "two mutations carry one label")
        applied = {m[2] for m in self.mutations}
        for path in ("scripts/grade_golden_output.py", "scripts/validate-skill-pack.ps1", "scripts/check_agent_startup.py",
                     "examples/agentic-ai-attacks/hunting.kql", ".github/workflows/golden-run.yml"):
            self.assertIn(path, applied)

    def test_a_text_that_moved_is_reported(self):
        source = ('LOCK = "lock.txt"\n'
                  'LIST_MUTS = [("gone", "a==1", "a>=1"), ("twice", "b", "c")]\n'
                  'for label, old, new in LIST_MUTS:\n'
                  '    unit_mutation(label, LOCK, old, new, suite)\n'
                  'unit_mutation("same", LOCK, "==2", "==2", suite)\n'
                  'pattern_mutation("a version", LOCK, r"^z==(\\S+)$", r"z>=\\1", suite)\n'
                  'pattern_mutation("no such line", LOCK, r"^y==", "y>=", suite)\n'
                  'unit_mutation("elsewhere", "missing.txt", "a", "b", suite)\n')
        read, unread = read_mutations(source + "for label, old, new in BUILT_MUTS:\n    unit_mutation(label, LOCK, old, new, suite)\n")
        self.assertEqual(unread, ["BUILT_MUTS"])
        self.assertEqual([m[1] for m in read], ["gone", "twice", "same", "a version", "no such line", "elsewhere"])
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            (root / "lock.txt").write_text("a==7\nb b\nz==3.4\nq==2\n")
            self.assertEqual(problems(read, root),
                             ["gone: its text stands 0 times in lock.txt, not once",
                              "twice: its text stands 2 times in lock.txt, not once",
                              "same: replaces its text with the same text",
                              "no such line: its text stands 0 times in lock.txt, not once",
                              "elsewhere: no file missing.txt"])


class HarnessTests(unittest.TestCase):
    """Two things about the harness itself, read from its source."""

    def setUp(self):
        self.tree = ast.parse(HARNESS.read_text())
        self.assigned = {node.targets[0].id: node.value for node in self.tree.body
                         if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)}

    # The command that writes the behavior list again, as the stand-in for sh() below records it.
    WRITE = "python scripts/export_behaviors.py --write"

    def _suite(self):
        """The harness's grader_suite and what it reads, lifted out of the file and run over stand-ins:
        three modules that all pass. Returns the function and the list of modules it ran."""
        names = ("SETUP_MODULE", "HARNESS_FILE", "LIST_EXPORTER", "EXPORTED_FROM", "EXPORTED_TO")
        wanted = [node for node in self.tree.body
                  if (isinstance(node, ast.FunctionDef) and node.name in ("grader_suite", "_modules_for"))
                  or (isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") in names)]
        self.assertEqual(len(wanted), 7, "the harness no longer has these seven under these names")
        (ran, modules) = ([], ["test_a.py", pathlib.Path(__file__).name, "test_b.py"])

        class Passed:
            stderr = "OK"

        def sh(command):
            # A run of one test module is recorded by the module's name, with what it was narrowed
            # to if it was; any other command is recorded whole.
            module = re.search(r'-p "([^"]+)"', command)
            only = re.search(r" -k (\S+)", command)
            ran.append(command if module is None else module.group(1) + (" -k " + only.group(1) if only else ""))
            return Passed

        scope = {"os": os, "sh": sh, "PY_EXE": "python", "SCRIPT_TEST_MODULES": modules,
                 "_MODULE_TEXT": dict.fromkeys(modules, ""), "unittest_green": lambda stderr: stderr == "OK"}
        exec(compile(ast.Module(wanted, type_ignores=[]), "harness", "exec",  # noqa: S102 - this repository's own code
                     flags=__future__.annotations.compiler_flag), scope)
        return scope["grader_suite"], ran

    def test_this_module_is_not_among_the_tests_that_catch_a_mutation(self):
        """REGRESSION: the harness ran this module for every mutation, and this module is red on every
        applied mutation by construction, so 'CAUGHT' was printed whatever the other tests did."""
        (suite, ran) = self._suite()
        # A mutation of one file, and one made by a function, which names no file. Before the second the
        # behavior list is written again (see the test of that below): a command, and not a test module.
        for (path, first) in (("scripts/grade_golden_output.py", []), (None, [self.WRITE])):
            del ran[:]
            self.assertEqual(suite(path), "OK")
            self.assertEqual(ran, first + ["test_a.py", "test_b.py"], path)
        # It still runs whole at the baseline, where nothing is written first.
        del ran[:]
        suite(None, baseline=True)
        self.assertEqual(ran, ["test_a.py", pathlib.Path(__file__).name, "test_b.py"])

    def test_a_mutation_of_the_harness_is_judged_by_the_tests_of_the_harness(self):
        """REGRESSION: for a mutation of the harness the whole module still ran, and its count of
        mutation texts is red on such a mutation as on any other: all five read CAUGHT by a test that
        could not have passed."""
        (suite, ran) = self._suite()
        suite("scripts/tests/mutation-check.py")
        self.assertIn(pathlib.Path(__file__).name + " -k " + type(self).__name__, ran)
        self.assertNotIn(pathlib.Path(__file__).name, ran)

    def test_the_behavior_list_is_written_again_under_a_mutated_query(self):
        """REGRESSION: a mutation of a hunt or a rule left the committed behavior list stale, and the
        test that compares the two was red on 185 of 329 mutations whatever they broke. For 176 it was
        the module at which the run stopped.

        REGRESSION, again: a mutation made by a function names no file, and for it the list was still left
        stale. Six of the fourteen change a hunt or a rule, and each stopped at the comparison: with the one
        test aimed at such a mutation switched off, the harness still printed CAUGHT. No file now means the
        list is written again, which changes nothing where no query was changed."""
        (suite, ran) = self._suite()
        write = self.WRITE
        for path in ("examples/agentic-ai-attacks/hunting.kql", "examples/agentic-ai-attacks/waf/modsecurity-agentic.conf", None):
            del ran[:]
            suite(path)
            self.assertEqual(ran[0], write, path)
            self.assertEqual(ran.count(write), 1, path)
        # Not for the list itself or the exporter, where the comparison is the test, and not for a file
        # the list is not written from.
        for path in ("examples/agentic-ai-attacks/behaviors.csv", "examples/agentic-ai-attacks/behaviors.json",
                     "scripts/export_behaviors.py", "scripts/grade_golden_output.py"):
            del ran[:]
            suite(path)
            self.assertNotIn(write, ran, path)
        # And never at the baseline, which names no file either: there the committed list is compared as
        # it was committed, and a list written again first would hide one that is stale.
        for path in (None, "examples/agentic-ai-attacks/hunting.kql"):
            del ran[:]
            suite(path, baseline=True)
            self.assertNotIn(write, ran, path)

    def test_the_count_of_mutation_texts_judges_no_mutation_it_reads(self):
        """REGRESSION: the one mutation judged by the count alone was a text mutation of the harness's own
        list. Applied, its text was gone from the harness, and the count reports every mutation whose text
        is gone from its file: it was red on that mutation itself, whatever it made of the list the
        mutation was aimed at, so the mutation could not be missed. It is made by a function now, which
        the count does not read, and what the function changes is a file that a text mutation names."""
        judged = [node for node in ast.walk(self.tree)
                  if isinstance(node, ast.Call) and any(isinstance(a, ast.Name) and a.id == "count_suite" for a in node.args)]
        self.assertEqual([getattr(call.func, "id", "") for call in judged], ["function_mutation"])
        (read, _) = read_mutations(HARNESS.read_text())
        self.assertNotIn(ast.literal_eval(judged[0].args[0]), [mutation[1] for mutation in read])
        # The breaker: one call of edit() on a file, with the text it takes away. Some text mutation must
        # name that text in that file, or the count has nothing to find and the mutation is missed.
        edits = [node for node in ast.walk(judged[0].args[1]) if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "edit"]
        self.assertEqual(len(edits), 1)
        (path, old, new) = (ast.literal_eval(argument) for argument in edits[0].args)
        self.assertNotEqual(path, ast.literal_eval(self.assigned["HARNESS_FILE"]))
        aimed_at = [mutation for mutation in read if mutation[2] == path and old in mutation[3]]
        self.assertEqual(len(aimed_at), 1, "the breaker takes away the text of no mutation, or of several")
        self.assertNotIn(new, aimed_at[0][3])
        self.assertEqual((ROOT / path).read_text().count(old), 1)

    def test_the_harness_names_what_the_exporter_reads_and_writes(self):
        sys.path.insert(0, str(HARNESS.parents[1]))
        try:
            import export_behaviors
        finally:
            sys.path.pop(0)
        folder = ast.literal_eval(self.assigned["EXPORTED_FROM"])
        self.assertEqual(sorted(ast.literal_eval(self.assigned["EXPORTED_TO"])),
                         sorted([export_behaviors.OUT_CSV, export_behaviors.OUT_JSON]))
        self.assertEqual(ast.literal_eval(self.assigned["LIST_EXPORTER"]), "scripts/export_behaviors.py")
        read = [export_behaviors.SENTINEL_RULES, export_behaviors.SPLUNK_RULES, export_behaviors.MORPHEUS_RULES,
                export_behaviors.WAF_README, export_behaviors.MORPHEUS_SNAPSHOT,
                export_behaviors.hunts_export.KQL_FILE, export_behaviors.hunts_export.SPL_FILE]
        read += [name for names in export_behaviors.WAF_FILES.values() for name in names]
        for name in read:
            self.assertTrue(name.startswith(folder), name)

    def test_the_baseline_runs_the_count_of_mutation_texts(self):
        """The one place the whole module runs. Without it a mutation whose text is gone is found when
        its turn comes, half an hour in, and the `python` job alone says so sooner."""
        calls = [node for node in ast.walk(self.tree)
                 if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "grader_suite"]
        at_baseline = [call for call in calls
                       if any(word.arg == "baseline" and isinstance(word.value, ast.Constant) and word.value.value is True
                              for word in call.keywords)]
        self.assertEqual(len(at_baseline), 1)
        self.assertEqual(at_baseline[0].args, [])

    def test_the_scratch_copy_stands_where_nobody_else_can_put_anything(self):
        """REGRESSION: the copy stood at one fixed name under the shared temporary directory. Anyone on the
        machine could put a link there first, and the harness, unable to remove a link, changed the mode
        of what it pointed to. The copy now stands inside a directory that mkdtemp made."""
        calls = {ast.unparse(node.func) for node in ast.walk(self.tree) if isinstance(node, ast.Call)}
        self.assertNotIn("tempfile.gettempdir", calls)
        made = {name for (name, value) in self.assigned.items()
                if any(isinstance(node, ast.Call) and ast.unparse(node.func) == "tempfile.mkdtemp" for node in ast.walk(value))}
        self.assertIn("WORK", self.assigned)
        built_from = {node.id for node in ast.walk(self.assigned["WORK"]) if isinstance(node, ast.Name)}
        self.assertTrue("WORK" in made or built_from & made, "WORK is not made by mkdtemp nor inside what it made")
        # And it is removed when the run ends, however it ends.
        self.assertIn("atexit.register", calls)

    def _removers(self):
        """The harness's _rmtree and its error hook, lifted out of the file."""
        wanted = [node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name in ("_rmtree", "_force_writable")]
        self.assertEqual(len(wanted), 2)
        scope = {"os": os, "shutil": shutil, "stat": stat, "sys": sys}
        exec(compile(ast.Module(wanted, type_ignores=[]), "harness", "exec",  # noqa: S102 - this repository's own code
                     flags=__future__.annotations.compiler_flag), scope)
        return scope["_rmtree"], scope["_force_writable"]

    def _a_link_to_a_directory(self):
        """(the link, the directory it points to), or a skip where this user may not make links."""
        folder = tempfile.mkdtemp(prefix="harness-link-")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        (target, link) = (os.path.join(folder, "someone-elses"), os.path.join(folder, "scratch"))
        os.mkdir(target)
        with open(os.path.join(target, "keep.txt"), "w") as handle:
            handle.write("kept\n")
        os.chmod(target, 0o755)
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError) as error:
            self.skipTest("cannot make a symbolic link here: %s" % error)
        return link, target

    def test_a_link_at_the_scratch_path_is_removed_and_not_followed(self):
        """REGRESSION: rmtree refuses a link, the harness's error hook then made "it" writable, and chmod
        follows a link: the directory the link pointed to went from mode 755 to 200, and the run stopped."""
        (remove, _) = self._removers()
        (link, target) = self._a_link_to_a_directory()
        before = stat.S_IMODE(os.stat(target).st_mode)
        remove(link)
        self.assertFalse(os.path.lexists(link))
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), before)
        self.assertEqual(os.listdir(target), ["keep.txt"])

    def test_the_error_hook_leaves_what_a_link_points_to_alone(self):
        (_, hook) = self._removers()
        (link, target) = self._a_link_to_a_directory()
        before = stat.S_IMODE(os.stat(target).st_mode)
        retried = []
        hook(retried.append, link, None)
        self.assertEqual(retried, [link])
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), before)
        # A file that is not a link is still made writable, which is what the hook is for.
        plain = os.path.join(os.path.dirname(link), "read-only.txt")
        with open(plain, "w") as handle:
            handle.write("x\n")
        os.chmod(plain, stat.S_IREAD)
        hook(os.unlink, plain, None)
        self.assertFalse(os.path.exists(plain))

    def test_the_error_hook_asks_whether_a_path_is_a_link_before_it_changes_a_mode(self):
        """REGRESSION, the same defect, where the test above cannot see it. On Windows chmod changes
        nothing about a directory's mode, so the mode was the same before and after whatever the hook did,
        and where a link may not be made the test is skipped: the harness, which also runs there, put the
        defect back and printed MISSED. Here no link is made and no mode is read: islink and chmod are
        stood in for, and what the hook asked and did is recorded."""
        (_, hook) = self._removers()
        for (is_a_link, changes) in ((True, []), (False, [("some-path", stat.S_IWRITE)])):
            (asked, changed, retried) = ([], [], [])

            def islink(path, answer=is_a_link, asked=asked):
                asked.append(path)
                return answer

            with mock.patch.object(os.path, "islink", islink), \
                    mock.patch.object(os, "chmod", lambda path, mode, changed=changed: changed.append((path, mode))):
                hook(retried.append, "some-path", None)
            self.assertEqual(asked, ["some-path"])
            self.assertEqual(changed, changes, "a link" if is_a_link else "not a link")
            # Either way the removal that failed is tried again.
            self.assertEqual(retried, ["some-path"])


    # ---- The list in parts (--part), in several processes (--jobs), and what must not be lost by either ----

    def _lifted(self, names, scope):
        """Functions, classes and constants of the harness, by name, lifted out of the file into `scope`."""
        wanted = [node for node in self.tree.body
                  if (isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names)
                  or (isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") in names)]
        found = sorted(getattr(node, "name", "") or node.targets[0].id for node in wanted)
        self.assertEqual(found, sorted(names), "the harness no longer has these under these names")
        scope.setdefault("__name__", "harness")
        exec(compile(ast.Module(wanted, type_ignores=[]), "harness", "exec",  # noqa: S102 - this repository's own code
                     flags=__future__.annotations.compiler_flag), scope)
        return scope

    def _listed(self, *arguments):
        """What `--list` prints, as (place, part, section, kind, label). It runs no mutation."""
        done = subprocess.run([sys.executable, str(HARNESS), "--list", *arguments], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr[-400:])
        rows = [line.split("\t") for line in done.stdout.splitlines()]
        return [(int(place), part, section, kind, label) for (place, part, section, kind, label) in rows]

    def _parts_in_ci(self):
        found = re.findall(r"mutation-check\.py --part \S+ \S+ \S+/(\d+) ", (ROOT / ".github" / "workflows" / "validate.yml").read_text())
        self.assertEqual(len(found), 1, "validate.yml runs the harness in parts in one place")
        return int(found[0])

    def test_every_mutation_is_in_exactly_one_part(self):
        """A mutation that is in no part is run by nobody, and every part would still be green."""
        whole = self._listed()
        places = [row[0] for row in whole]
        self.assertEqual(places, list(range(len(whole))))
        self.assertGreater(len(whole), 690)
        labels = [row[4] for row in whole]
        self.assertEqual(len(labels), len(set(labels)), "a label is how a result is told from another across parts")
        self.assertEqual({row[2] for row in whole}, {"B", "C"})
        # The list the harness would run and the list this module reads out of its source agree on every
        # text mutation: neither reads a harness the other does not.
        (read, _) = read_mutations(HARNESS.read_text())
        self.assertEqual(sorted(mutation[1] for mutation in read), sorted(row[4] for row in whole if row[3] in ("text", "pattern")))
        self.assertGreater(len([row for row in whole if row[3] == "check"]), 60)

        for parts in sorted({2, 3, 5, self._parts_in_ci()}):
            seen = []
            for part in range(parts):
                rows = self._listed("--part", "%d/%d" % (part, parts))
                # The rule, worked out here: place modulo the number of parts.
                self.assertEqual([row[0] for row in rows], [place for place in places if place % parts == part], (part, parts))
                for row in rows:
                    self.assertEqual(row[1], "%d/%d" % (part, parts))
                    self.assertEqual((row[0],) + row[2:], (whole[row[0]][0],) + whole[row[0]][2:])
                seen += [row[0] for row in rows]
            self.assertEqual(sorted(seen), places, "%d parts" % parts)

    def test_a_part_that_is_not_one_of_the_parts_is_refused(self):
        for given in ("3/3", "4/3", "-1/3", "1/0", "1", "a/b", "1/3/5", ""):
            done = subprocess.run([sys.executable, str(HARNESS), "--list", "--part=" + given], capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0, given)
            self.assertEqual(done.stdout, "", given)

    def test_a_part_that_ran_anything_but_its_share_is_refused(self):
        """A part reports on what it ran. One that ran nothing would say that all of it was caught, so what
        ran is counted, after it ran, against the places the rule gives the part."""
        scope = self._lifted(("part_of", "share_of", "share_problems"), {})
        (share_of, problems) = (scope["share_of"], scope["share_problems"])

        for (total, parts) in ((10, 3), (699, 3), (7, 7), (5, 8), (1, 1), (0, 2)):
            shares = [share_of(total, part, parts) for part in range(parts)]
            self.assertEqual(sorted(place for share in shares for place in share), list(range(total)))
            for (part, share) in enumerate(shares):
                self.assertEqual(share, [place for place in range(total) if place % parts == part])
                self.assertEqual(problems(total, part, parts, share), [])
                self.assertEqual(problems(total, part, parts, share[::-1]), [], "the order it ran in is nobody's business")
                elsewhere = [place for place in range(total) if place not in share][:1]
                if share:
                    self.assertNotEqual(problems(total, part, parts, share[:-1]), [], "one short")
                    self.assertNotEqual(problems(total, part, parts, share[1:]), [], "one short, the first")
                    self.assertNotEqual(problems(total, part, parts, []), [], "nothing ran")
                    self.assertNotEqual(problems(total, part, parts, share + share[:1]), [], "one twice")
                if elsewhere:
                    self.assertNotEqual(problems(total, part, parts, share + elsewhere), [], "one of another part's")
                if share and elsewhere:
                    # As many as it owes, and not the ones it owes.
                    self.assertNotEqual(problems(total, part, parts, share[1:] + elsewhere), [])
        # What it says names the part and the places, so that the log of a red part can be acted on.
        self.assertEqual(problems(10, 1, 3, [1, 4]), ["part 1 of 3 owes 3 mutations and did not run 1 of them: places [7]"])

    LISTS = ("PY_MUTS", "PS_MUTS", "GRADER_MUTS", "RECORDER_MUTS", "RUNNER_MUTS", "EXPORT_MUTS", "WAF_MUTS",
             "DETECTION_MUTS", "SWEEP_MUTS", "GUARD_MUTS", "ASSET_MUTS", "FUNCTION_MUTS")

    def _main(self, arguments, run=None, total=7, labels=None):
        """The harness's main() over stand-ins for everything that takes time: `total` mutations that are
        never run, a baseline, a run of the mutations (`run`, handed the ones main() chose, returns what
        it says ran) and the two sections after it. Returns (exit code, what was called in order, what was
        printed, the failures)."""
        calls = []
        scope = dict.fromkeys(self.LISTS, [])
        scope.update({"argparse": argparse, "os": os, "re": re, "sys": sys, "time": time,
                      "fails": [], "run_counts": {"environment": 0}, "_SCRATCH": "scratch",
                      "fresh": lambda: calls.append("fresh"), "baseline": lambda: calls.append("baseline"),
                      "environment_section": lambda: calls.append("environment"), "_rmtree": lambda path: None,
                      "coverage_section": lambda owned, ran: calls.append(("coverage", [m.index for m in owned], sorted(ran))),
                      "worker": lambda owned, number, of: calls.append(("worker", [m.index for m in owned], number, of))})
        self._lifted(("main", "part_of", "share_of", "share_problems", "_a_part", "_a_number_of_jobs", "Mutation"), scope)
        scope["MUTATIONS"] = [scope["Mutation"](place, "B", "text", (labels or {}).get(place, "m%d" % place), None)
                              for place in range(total)]

        def run_mutations(owned, jobs, passed_on):
            calls.append(("mutations", [m.index for m in owned], jobs, passed_on))
            places = (run or (lambda owned: [m.index for m in owned]))(owned)
            return dict.fromkeys(places, "CAUGHT"), places

        scope["run_mutations"] = run_mutations
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            code = scope["main"](arguments)
        return code, calls, printed.getvalue(), scope["fails"]

    def test_a_part_runs_the_baseline_then_its_share_and_counts_what_ran(self):
        (code, calls, printed, fails) = self._main(["--part", "1/3"])
        self.assertEqual(code, 0, printed)
        # The baseline first: a part on a red baseline would call every mutation caught. Then its places, and
        # the coverage section over them. The environment section is not a part's.
        self.assertEqual(calls, ["fresh", "baseline", ("mutations", [1, 4], 1, ["--part=1/3"]), ("coverage", [1, 4], [1, 4])])
        self.assertIn("RESULT: part 1 of 3: all 2 of its mutations caught, of 7 registered", printed)

        # REGRESSION in waiting: a run that ran less than its share. Here the run hands back one fewer than
        # it was given, then nothing, then one twice, then one that is another part's.
        for run in (lambda owned: [m.index for m in owned][:-1], lambda owned: [],
                    lambda owned: [m.index for m in owned] * 2, lambda owned: [m.index for m in owned] + [0]):
            (code, _, printed, fails) = self._main(["--part", "1/3"], run)
            self.assertEqual(code, 1, printed)
            self.assertEqual(len(fails), 1, fails)
            self.assertIn("part 1 of 3 ", fails[0])
            self.assertIn("*** SHARE ***", printed)
            self.assertNotIn("caught", printed)

    def test_every_section_runs_with_no_argument_and_the_environment_section_alone_when_asked(self):
        (code, calls, printed, _) = self._main([])
        self.assertEqual(code, 0, printed)
        self.assertEqual(calls, ["fresh", "baseline", ("mutations", list(range(7)), 1, []), "environment",
                                 ("coverage", list(range(7)), list(range(7)))])
        self.assertIn("RESULT: all mutations caught", printed)
        # With no argument nothing is another part's, and a run that skipped one fails all the same.
        (code, _, _, fails) = self._main([], lambda owned: [m.index for m in owned][1:])
        self.assertEqual((code, len(fails)), (1, 1))

        (code, calls, printed, _) = self._main(["--environment"])
        self.assertEqual(code, 0, printed)
        self.assertEqual(calls, ["fresh", "baseline", "environment"])
        self.assertIn("no mutation was run", printed)
        # It is not a way to run a part without saying so.
        for extra in (["--part", "0/2"], ["--list"]):
            with self.assertRaises(SystemExit):
                self._main(["--environment"] + extra)

    def test_the_number_of_processes_is_the_one_asked_for_or_one_for_each_core(self):
        for (given, jobs) in ((["--jobs", "3"], 3), (["--jobs", "auto"], os.cpu_count() or 1), ([], 1)):
            (_, calls, _, _) = self._main(["--part", "0/2"] + given)
            self.assertEqual(calls[2], ("mutations", [0, 2, 4, 6], jobs, ["--part=0/2"]))
        for given in ("0", "-2", "many", ""):
            with self.assertRaises(SystemExit):
                self._main(["--jobs", given])
        # One of those processes: handed the part's share, and it runs no baseline of its own first.
        (code, calls, _, _) = self._main(["--part=1/3", "--worker", "1/2"])
        self.assertEqual((code, calls), (0, [("worker", [1, 4], 1, 2)]))

    def test_two_mutations_with_one_label_are_refused_before_anything_runs(self):
        (code, calls, printed, _) = self._main([], labels={3: "m2"})
        self.assertEqual((code, calls), (1, []))
        self.assertIn("m2", printed)

    def test_a_red_baseline_stops_the_run(self):
        """A mutation reads CAUGHT when a suite is red. On a baseline that is red already every one does."""
        def scope_with(results):
            scope = {"sys": sys, "_commands": [], "fresh": lambda: None}
            scope.update({name: (lambda baseline=False, result=result: result) for (name, result) in results.items()})
            return self._lifted(("baseline_problems", "baseline", "baseline_again"), scope)

        green = {"validator": "PASSED", "ps_suite": "153 passed, 0 failed", "py_suite": "OK", "grader_suite": "OK"}
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            scope = scope_with(green)
            self.assertEqual(scope["baseline_problems"](), [])
            self.assertIsNone(scope["baseline"]())
            self.assertEqual(scope["baseline_again"](), [])

            for (name, red) in (("validator", "FAILED"), ("ps_suite", "152 passed, 1 failed"), ("ps_suite", "<none>"),
                                ("py_suite", "FAILED"), ("grader_suite", "FAILED")):
                scope = scope_with(dict(green, **{name: red}))
                self.assertEqual(len(scope["baseline_problems"]()), 1, (name, red))
                with self.assertRaises(SystemExit) as stopped:
                    scope["baseline"]()
                self.assertEqual(stopped.exception.code, 1)
                # After the mutations a red one does not stop the run, which has run: it fails it.
                again = scope["baseline_again"]()
                self.assertEqual(len(again), 1)
                self.assertIn("after the mutations", again[0])
        self.assertIn("ABORTING", printed.getvalue())

    def test_a_red_baseline_says_what_the_red_command_printed(self):
        class Ran:
            def __init__(self, code, out, err):
                (self.returncode, self.stdout, self.stderr) = (code, out, err)

        scope = {"sys": sys, "_commands": []}

        def red(baseline=False):
            scope["_commands"].extend([("git commit", Ran(1, "nothing to commit", "")), ("python -m unittest a", Ran(0, "", "OK")),
                                       ("python -m unittest b", Ran(1, "", "FAIL: test_x\nAssertionError: 1 != 2\nFAILED (failures=1)"))])
            return "FAILED"

        scope.update({"validator": lambda: "PASSED", "ps_suite": lambda: "1 passed, 0 failed", "py_suite": lambda: "OK",
                      "grader_suite": red})
        self._lifted(("baseline_problems",), scope)
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertEqual(len(scope["baseline_problems"]()), 1)
        self.assertIn("$ python -m unittest b   (exit 1)", printed.getvalue())
        self.assertIn("AssertionError: 1 != 2", printed.getvalue())
        self.assertNotIn("unittest a", printed.getvalue())
        self.assertNotIn("nothing to commit", printed.getvalue())

    MESSAGES = ["alpha is missing its section", "beta names the helper $($entry.Path) more than once", "$Path is missing $What"]

    def _coverage(self, named=None, unmutated=None):
        scope = {"re": re, "COVERED_BY_NAME": named or {}, "UNMUTATED_MESSAGES": unmutated or {}}
        return self._lifted(("coverage_problems",), scope)["coverage_problems"]

    def test_coverage_is_held_over_every_mutation_registered_and_not_over_one_part_s(self):
        """Section [E]: every message the validator can report has a mutation. A part runs a share of the
        mutations, and the section must not shrink to the share: a message is covered by a mutation that is
        registered, wherever it runs, and the part that owns that mutation fails if it does not run it."""
        checks = [("a", "alpha is missing its section"), ("b", "beta names the helper x more than once")]
        generic = {"$Path is missing $What": "every caller has its own"}
        problems = self._coverage(unmutated=generic)
        # Covered, whether this run owns all of the mutations, some or none.
        for (owned, ran) in ((["a", "b"], ["a", "b"]), (["a"], ["a"]), ([], [])):
            self.assertEqual(problems(self.MESSAGES, checks, ["a", "b"], owned, ran), [])
        # A message with no mutation registered is uncovered in every part, the one that owns nothing too.
        for (owned, ran) in ((["b"], ["b"]), ([], [])):
            found = problems(self.MESSAGES, checks[1:], ["b"], owned, ran)
            self.assertEqual([failure for (_, failure) in found], ["no mutation covers: alpha is missing its section"])
            self.assertIn("UNCOVERED", found[0][0])
        # An exemption for a message the validator no longer has is stale.
        found = self._coverage(unmutated={"gone": "why"})(self.MESSAGES[:1], checks, ["a"], [], [])
        self.assertEqual([failure for (_, failure) in found], ["stale exemption: gone"])

    def test_a_mutation_named_as_covering_a_message_must_be_registered_and_must_have_run_where_it_is_owned(self):
        named = {"$Path is missing $What": "the one that covers it"}
        problems = self._coverage(named=named)
        checks = [("a", "alpha is missing its section"), ("b", "beta names the helper x more than once")]
        labels = ["a", "b", "the one that covers it"]
        # Registered and run here; registered and another part's to run.
        self.assertEqual(problems(self.MESSAGES, checks, labels, labels, labels), [])
        self.assertEqual(problems(self.MESSAGES, checks, labels, ["a"], ["a"]), [])
        # Registered, this run's, and not run: until the harness ran in parts this was the whole check.
        found = problems(self.MESSAGES, checks, labels, labels, ["a", "b"])
        self.assertEqual([failure for (_, failure) in found], ["COVERED_BY_NAME names a mutation that did not run: the one that covers it"])
        # Not registered at all, which no part would otherwise notice.
        for (owned, ran) in ((["a", "b"], ["a", "b"]), ([], [])):
            found = problems(self.MESSAGES, checks, ["a", "b"], owned, ran)
            self.assertEqual([failure for (_, failure) in found], ["COVERED_BY_NAME names no such mutation: the one that covers it"])

    def test_the_coverage_section_reads_every_registered_check_whichever_part_runs_it(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "v.ps1"), "w") as handle:
                handle.write('Add-Issue "alpha is missing its section"\nAdd-Issue "beta names the helper $($x) more than once"\n')
            scope = {"re": re, "os": os, "REPO": folder, "VAL": "v.ps1", "fails": [], "COVERED_BY_NAME": {}, "UNMUTATED_MESSAGES": {}}
            self._lifted(("coverage_problems", "coverage_section", "Mutation"), scope)
            Mutation = scope["Mutation"]
            scope["MUTATIONS"] = [Mutation(0, "C", "check", "a", None, "alpha is missing"), Mutation(1, "B", "text", "t", None),
                                  Mutation(2, "C", "check", "b", None, "beta names the helper"), Mutation(3, "C", "notice", "n", None)]
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                # A part that owns one of the two checks, and a part that owns neither.
                scope["coverage_section"](scope["MUTATIONS"][:1], {0: "CAUGHT"})
                scope["coverage_section"]([], {})
            self.assertEqual(scope["fails"], [], printed.getvalue())
            self.assertEqual(printed.getvalue().count("2 Add-Issue messages, 2 mutations"), 2)
            # And with a check taken off the list, the message it covered is reported.
            del scope["MUTATIONS"][2]
            with contextlib.redirect_stdout(printed):
                scope["coverage_section"]([], {})
            self.assertEqual(len(scope["fails"]), 1)

    def _runner(self, script, jobs_file=None):
        """The harness's run_mutations over a list of five stand-in mutations under two headings."""
        scope = {"os": os, "sys": sys, "subprocess": subprocess, "threading": threading, "queue": queue, "json": json,
                 "fails": [], "__file__": jobs_file or "no-such-file.py"}
        self._lifted(("run_mutations", "Mutation"), scope)
        ran = []

        def mutation(place):
            def run():
                ran.append(place)
                print("  CAUGHT  m%d" % place)
                return "CAUGHT"
            return scope["Mutation"](place, "B", "text", "m%d" % place, run)

        mutations = [mutation(place) for place in range(5)]
        scope["SCRIPT"] = ["\n[B] FIRST"] + mutations[:3] + ["  a note", "\n[C] SECOND"] + mutations[3:]
        scope["baseline_again"] = lambda: script.get("again", [])
        return scope, mutations, ran

    def test_one_process_runs_its_mutations_in_order_and_the_baseline_again_after_them(self):
        (scope, mutations, ran) = self._runner({"again": ["after the mutations: red"]})
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            (verdicts, places) = scope["run_mutations"]([mutations[1], mutations[4]], 1, [])
        self.assertEqual((ran, places, verdicts), ([1, 4], [1, 4], {1: "CAUGHT", 4: "CAUGHT"}))
        self.assertEqual(printed.getvalue().split("\n")[:8], ["", "[B] FIRST", "  CAUGHT  m1", "  a note", "", "[C] SECOND", "  CAUGHT  m4", ""])
        # The suites are run once more on the tree as committed. Red there, and a CAUGHT above may be that.
        self.assertIn("BASELINE AGAIN", printed.getvalue())
        self.assertEqual(scope["fails"], ["after the mutations: red"])

    # A stand-in for a process the harness starts with --worker: it takes every OF-th place of PLACES from
    # NUMBER, as the harness's own would, and says what SCRIPT tells it to.
    WORKER = r"""
import json, os, sys
(number, of) = (int(text) for text in sys.argv[sys.argv.index("--worker") + 1].split("/"))
script = json.loads(os.environ["HARNESS_TEST_SCRIPT"])
assert sys.argv[1:-2] == script["passed_on"], sys.argv
mine = script["places"][number::of]
say = lambda message: (sys.stdout.write(json.dumps(message) + "\n"), sys.stdout.flush())
for (count, place) in enumerate(mine):
    if script.get("dies") == [number, count]:
        sys.exit(3)
    if script.get("skips") == [number, count]:
        continue
    missed = place in script.get("missed", [])
    message = {"index": place, "verdict": "MISSED" if missed else "CAUGHT", "fails": ["m%d" % place] if missed else [],
               "printed": "  %s m%d\n" % ("*** MISSED ***" if missed else "CAUGHT ", place)}
    say(message)
    if script.get("twice") == [number, count]:
        say(message)
    if script.get("noise") == [number, count]:
        print("something a library printed")
if script.get("strays") == number:
    say({"index": 99, "verdict": "CAUGHT", "fails": [], "printed": "  CAUGHT  not this run's\n"})
if script.get("no_again") != number:
    say({"again": script.get("again", {}).get(str(number), []), "printed": "  validator      : PASSED\n"})
say({"done": number})
sys.exit(script.get("exits", {}).get(str(number), 0))
"""

    def _in_processes(self, script, owned=(0, 1, 2, 3, 4), jobs=2):
        """run_mutations with `jobs` stand-in processes. Returns (verdicts, places, failures, printed)."""
        with tempfile.TemporaryDirectory() as folder:
            worker = os.path.join(folder, "worker.py")
            with open(worker, "w") as handle:
                handle.write(self.WORKER)
            (scope, mutations, ran) = self._runner(script, worker)
            script = dict(script, places=list(owned), passed_on=["--part=0/1"])
            printed = io.StringIO()
            with mock.patch.dict(os.environ, {"HARNESS_TEST_SCRIPT": json.dumps(script)}), contextlib.redirect_stdout(printed):
                (verdicts, places) = scope["run_mutations"]([mutations[place] for place in owned], jobs, ["--part=0/1"])
        self.assertEqual(ran, [], "with several processes the one that started them runs no mutation itself")
        return verdicts, sorted(places), scope["fails"], printed.getvalue()

    def test_several_processes_run_the_mutations_between_them_and_the_results_are_printed_in_order(self):
        (verdicts, places, fails, printed) = self._in_processes({})
        self.assertEqual((places, fails), ([0, 1, 2, 3, 4], []))
        self.assertEqual(verdicts, dict.fromkeys(range(5), "CAUGHT"))
        lines = printed.split("\n")
        self.assertEqual(lines[:9], ["", "[B] FIRST", "  CAUGHT  m0", "  CAUGHT  m1", "  CAUGHT  m2", "  a note", "", "[C] SECOND",
                                     "  CAUGHT  m3"])
        # Each process ran the suites again on the tree as committed, and what it printed is shown.
        self.assertEqual(printed.count("    validator      : PASSED"), 2)
        # Three processes, and a run that owns some of the list only.
        (verdicts, places, fails, printed) = self._in_processes({}, owned=(1, 3, 4), jobs=3)
        self.assertEqual((places, fails, sorted(verdicts)), ([1, 3, 4], [], [1, 3, 4]))
        self.assertNotIn("m0", printed)
        # What a mutation found comes back with it.
        (verdicts, places, fails, printed) = self._in_processes({"missed": [3]})
        self.assertEqual((verdicts[3], fails), ("MISSED", ["m3"]))
        self.assertIn("  *** MISSED *** m3", printed)
        # A line that is not a result is shown and is nobody's result.
        (verdicts, places, fails, printed) = self._in_processes({"noise": [1, 0]})
        self.assertEqual((places, fails), ([0, 1, 2, 3, 4], []))
        self.assertIn("(worker 1) something a library printed", printed)

    def test_a_process_that_dies_or_says_less_than_it_was_asked_fails_the_run(self):
        """Nothing a process leaves out may read as caught. What it did not report is missing from the places
        that ran, which the count against the part's share then refuses; what it did wrong is said as well."""
        # It dies with mutations still to run: places 1 and 3 are process 1's, and it ends before 3.
        (verdicts, places, fails, printed) = self._in_processes({"dies": [1, 1]})
        self.assertEqual(places, [0, 1, 2, 4])
        self.assertEqual(fails, ["worker 1 of 2 ended with exit code 3 before it had run its share",
                                 "worker 1 of 2 did not run the baseline again after its mutations"])
        self.assertIn("  *** NOT RUN *** m3", printed)
        # It leaves one out and says it is done.
        (verdicts, places, fails, printed) = self._in_processes({"skips": [0, 1]})
        self.assertEqual((places, fails), ([0, 1, 3, 4], []))
        self.assertIn("  *** NOT RUN *** m2", printed)
        # It reports one twice, or one that is not this run's: both are counted, for the share to refuse.
        (_, places, _, _) = self._in_processes({"twice": [0, 0]})
        self.assertEqual(places, [0, 0, 1, 2, 3, 4])
        (_, places, _, _) = self._in_processes({"strays": 1})
        self.assertEqual(places, [0, 1, 2, 3, 4, 99])
        # It runs everything and ends with an error all the same.
        (_, places, fails, _) = self._in_processes({"exits": {"0": 1}})
        self.assertEqual((places, fails), ([0, 1, 2, 3, 4], ["worker 0 of 2 ended with exit code 1"]))
        # Its suites are red after its mutations, or it never ran them again.
        (_, _, fails, _) = self._in_processes({"again": {"1": ["after the mutations: grader suite not green"]}})
        self.assertEqual(fails, ["worker 1 of 2, after the mutations: grader suite not green"])
        (_, _, fails, _) = self._in_processes({"no_again": 0})
        self.assertEqual(fails, ["worker 0 of 2 did not run the baseline again after its mutations"])

    def test_a_worker_runs_every_nth_mutation_of_the_share_and_hands_each_result_back_as_a_line(self):
        scope = {"io": io, "contextlib": contextlib, "json": json, "sys": sys, "fails": []}
        self._lifted(("worker", "_run_captured", "Mutation"), scope)
        ran = []

        def mutation(place, verdict):
            def run():
                ran.append(place)
                print("  %s m%d" % (verdict, place))
                if verdict != "CAUGHT":
                    scope["fails"].append("m%d" % place)
                return verdict
            return scope["Mutation"](place, "B", "text", "m%d" % place, run)

        def again():
            print("  validator      : FAILED")
            return ["after the mutations: validator not green"]

        scope["baseline_again"] = again
        owned = [mutation(place, "MISSED" if place == 7 else "CAUGHT") for place in (1, 4, 7, 10, 13)]
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            scope["worker"](owned, 1, 2)
        self.assertEqual(ran, [4, 10])
        with contextlib.redirect_stdout(printed):
            scope["worker"](owned, 0, 2)
        self.assertEqual(ran, [4, 10, 1, 7, 13])
        # Nothing but lines of JSON: what a mutation printed is inside its line.
        said = [json.loads(line) for line in printed.getvalue().splitlines()]
        self.assertEqual(said[:2], [{"index": 4, "verdict": "CAUGHT", "printed": "  CAUGHT m4\n", "fails": []},
                                    {"index": 10, "verdict": "CAUGHT", "printed": "  CAUGHT m10\n", "fails": []}])
        # Then the suites again, in this process, and only then "done".
        self.assertEqual(said[2:4], [{"again": ["after the mutations: validator not green"], "printed": "  validator      : FAILED\n"},
                                     {"done": 1}])
        self.assertEqual(said[5], {"index": 7, "verdict": "MISSED", "printed": "  MISSED m7\n", "fails": ["m7"]})
        self.assertEqual(said[-1], {"done": 0})

    # ---- What every verdict passes through. None of this was held by a test until the second review of
    # the split (2027-01-01): each defect below, put in by hand, left every suite green. ----

    def test_the_script_ends_by_exiting_with_what_main_returned(self):
        """main() returns 1 on a problem, and a part's job is red only if the process ends with it. With the
        call left bare a run that printed 'RESULT: 3 PROBLEM(S)' ended with 0 and its job was green."""
        last = self.tree.body[-1]
        self.assertIsInstance(last, ast.If)
        self.assertEqual(ast.unparse(last.test), "__name__ == '__main__'")
        self.assertEqual([ast.unparse(statement) for statement in last.body], ["sys.exit(main(sys.argv[1:]))"])
        self.assertEqual(last.orelse, [])
        # And main() hands back 1 whenever anything was found, whatever was run (see _main above).
        (code, _, printed, _) = self._main(["--environment"], total=0)
        self.assertEqual(code, 0, printed)

    def _judge(self, **stand_ins):
        scope = {"fails": [], "reset": lambda: None}
        scope.update(stand_ins)
        return self._lifted(("_suite_mutation", "_validator_mutation", "_caught_by"), scope)

    def test_a_mutation_is_caught_only_when_its_suite_went_red(self):
        scope = self._judge()
        judge = scope["_suite_mutation"]
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            for (said, verdict) in (("FAILED", "CAUGHT"), ("OK", "MISSED"), ("153 passed, 0 failed", "MISSED"),
                                    ("152 passed, 1 failed", "CAUGHT"), ("<none>", "MISSED")):
                paths = []
                self.assertEqual(judge("m " + said, lambda: True, lambda path: (paths.append(path), said)[1], "a/file"), verdict, said)
                self.assertEqual(paths, ["a/file"])
            # A breaker that changed nothing is neither: the suite is not asked, and the run fails.
            self.assertEqual(judge("unbroken", lambda: False, lambda path: self.fail("the suite ran"), None), "SETUP-FAIL")
        self.assertEqual(scope["fails"], ["m OK", "m 153 passed, 0 failed", "m <none>", "setup: unbroken"])
        self.assertEqual(printed.getvalue().count("*** MISSED ***"), 3)

    def test_a_validator_mutation_must_be_named_under_both_line_endings(self):
        """A check whose pattern ends in a bare `$` is quiet on a CRLF tree. The validator here is a stand-in
        that says what it is told to under each ending."""
        def verdict(under_lf, under_crlf, must_pass=False, changes=True):
            (state, endings) = ({"crlf": None, "print": 0}, [])

            def fingerprint():
                state["print"] += 1
                return str(state["print"] if changes else 0)

            def convert(to_crlf):
                state["crlf"] = to_crlf
                endings.append(to_crlf)

            scope = self._judge(fresh=lambda: None, _tree_fingerprint=fingerprint, convert_line_endings=convert,
                                validator_output=lambda: under_crlf if state["crlf"] else under_lf)
            with contextlib.redirect_stdout(io.StringIO()):
                said = scope["_validator_mutation"]("label", lambda: None, "Is Missing its section", must_pass)
            if changes:
                self.assertEqual(endings, [False, True])
            return said, scope["fails"]

        (named, passed, quiet) = ("ERROR x is missing its SECTION\nfailed", "NOTICE x is missing its section\nSkill pack validation passed.",
                                  "Skill pack validation passed.")
        self.assertEqual(verdict(named, named), ("CAUGHT", []))
        # Named under one ending only, either one: missed, and the failure says under which.
        self.assertEqual(verdict(named, quiet), ("MISSED", ["label [CRLF(failed=False named=False)]"]))
        self.assertEqual(verdict(quiet, named), ("MISSED", ["label [LF(failed=False named=False)]"]))
        # Failed for another reason, with the text not named.
        self.assertEqual(verdict("ERROR something else", "ERROR something else")[0], "MISSED")
        # A notice must be named and must not fail the validator; a check must fail it.
        self.assertEqual(verdict(passed, passed, must_pass=True), ("NOTICED", []))
        self.assertEqual(verdict(named, named, must_pass=True)[0], "MISSED")
        self.assertEqual(verdict(passed, passed)[0], "MISSED")
        # A breaker that changed nothing.
        self.assertEqual(verdict(named, named, changes=False), ("SETUP-FAIL", ["setup: label"]))

    def test_each_kind_of_mutation_is_put_on_the_list_once_and_runs_what_it_names(self):
        ran = []
        scope = {"MUTATIONS": [], "SCRIPT": [], "_current_section": ["B"], "CORPUS": "corpus.json",
                 "edit": lambda path, old, new: ran.append(("edit", path, old, new)) or True,
                 "edit_pattern": lambda path, pattern, new: ran.append(("pattern", path, pattern, new)) or True,
                 "_suite_mutation": lambda label, breaker, suite, path: (breaker(), ran.append(("suite", label, suite, path)), "CAUGHT")[2],
                 "_validator_mutation": lambda label, breaker, expect_text, must_pass:
                     (ran.append(("validator", label, breaker, expect_text, must_pass)), "CAUGHT")[1]}
        self._lifted(("Mutation", "section", "note", "_register", "unit_mutation", "pattern_mutation", "function_mutation",
                      "check_mutation", "check_notice"), scope)
        scope["unit_mutation"]("a", "f.py", "old", "new", "suite-a")
        scope["pattern_mutation"]("b", "g.yml", "pat", "new", "suite-b")
        scope["function_mutation"]("c", lambda: ran.append("broke c") or True, "suite-c")
        scope["section"]("C", "[C] CHECKS")
        scope["note"]("  a note")
        scope["check_mutation"]("d", "breaker-d", "d is missing")
        scope["check_notice"]("e", "breaker-e", "e is stale")
        listed = scope["MUTATIONS"]
        self.assertEqual([(m.index, m.section, m.kind, m.label, m.expect_text) for m in listed],
                         [(0, "B", "text", "a", None), (1, "B", "pattern", "b", None), (2, "B", "function", "c", None),
                          (3, "C", "check", "d", "d is missing"), (4, "C", "notice", "e", None)])
        self.assertEqual(scope["SCRIPT"], listed[:3] + ["\n[C] CHECKS", "  a note"] + listed[3:])
        # Nothing ran where it was written.
        self.assertEqual(ran, [])
        self.assertEqual([m.run() for m in listed], ["CAUGHT"] * 5)
        self.assertEqual(ran, [("edit", "f.py", "old", "new"), ("suite", "a", "suite-a", "f.py"),
                               ("pattern", "g.yml", "pat", "new"), ("suite", "b", "suite-b", "g.yml"),
                               "broke c", ("suite", "c", "suite-c", None),
                               ("validator", "d", "breaker-d", "d is missing", False),
                               ("validator", "e", "breaker-e", "e is stale", True)])

    def _environment(self, validator, clock=time):
        """The harness's environment section over a folder of two documents and a stand-in validator, which
        is handed the folder. Returns (failures, cases counted, what was printed)."""
        with tempfile.TemporaryDirectory() as work:
            def fresh():
                for name in os.listdir(work):
                    os.remove(os.path.join(work, name))
                for name in ("README.md", "QUERY_SKILL_PLAN.md"):
                    with open(os.path.join(work, name), "w") as handle:
                        handle.write("# " + name + "\n\nsiem_fun/\n|-- README.md\n")

            def sh(command, cwd=None):
                said = "Skill pack validation passed." if "validate-skill-pack" in command and validator(work) == "PASSED" else ""
                return argparse.Namespace(stdout=said, stderr="", returncode=0)

            scope = {"os": os, "shutil": shutil, "time": clock, "WORK": work, "fails": [], "run_counts": {"environment": 0},
                     "fresh": fresh, "convert_line_endings": lambda to_crlf: None, "validator": lambda: validator(work),
                     "sh": sh}
            self._lifted(("environment_section", "write"), scope)
            printed = io.StringIO()
            # The section reads and writes its files with a bare open(), which CPython closes at once and
            # says so about under unittest.
            with contextlib.redirect_stdout(printed), warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                scope["environment_section"]()
            return scope["fails"], scope["run_counts"]["environment"], printed.getvalue()

    def test_an_environment_case_that_does_not_hold_fails_the_run(self):
        """Section [D] and the baseline are all the harness does on Windows since 2027-01-01."""
        def careful(work):
            with open(os.path.join(work, "README.md"), "rb") as handle:
                data = handle.read()
            return "FAILED" if data.startswith(b"\xef\xbb\xbf") or b"\x00" in data else "PASSED"

        (fails, counted, printed) = self._environment(careful)
        self.assertEqual((fails, counted), ([], 7), printed)
        self.assertNotIn("*** FAIL ***", printed)
        # A validator that lets a BOM and UTF-16 through, and one that refuses every tree.
        (fails, counted, printed) = self._environment(lambda work: "PASSED")
        self.assertEqual((fails, counted), (["UTF-8 BOM rejected", "UTF-16LE rejected"], 7))
        self.assertEqual(printed.count("*** FAIL ***"), 2)
        (fails, counted, _) = self._environment(lambda work: "FAILED")
        self.assertEqual(fails, ["fully-CRLF repo validates", "fully-LF repo validates", "relative -Root",
                                 "tracked 'weird[1].md' does not abort"])

        # And a validator that takes longer than its budget: a clock that moves a minute each time it is read.
        class Slow:
            now = 0.0

            @classmethod
            def time(cls):
                cls.now += 60.0
                return cls.now

        (fails, counted, _) = self._environment(careful, Slow)
        self.assertEqual((fails, counted), (["validator runtime regression"], 7))


if __name__ == "__main__":
    unittest.main()
