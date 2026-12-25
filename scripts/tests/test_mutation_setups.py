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
"""
import ast
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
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


if __name__ == "__main__":
    unittest.main()
