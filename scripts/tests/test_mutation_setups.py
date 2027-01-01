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
"""
import __future__
import ast
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
