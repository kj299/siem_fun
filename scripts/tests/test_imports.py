"""New code here takes in no third-party package: a hard rule in CLAUDE.md that no test held until 2027-01-02.

A package that CI does not install would have failed the run by itself. One that is there as somebody
else's dependency would not, and neither would one imported where no test reaches.

Run: python -m unittest discover -s scripts/tests -p "test_*.py"
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_agent_startup as guard  # noqa: E402

# The one file that takes in a package, and the package: the golden run asks a model through its vendor's
# client, which .github/golden-run/requirements.txt holds to its digests. A line here is a decision for a
# person: every package is a path for someone else's release to run in this repository.
TAKEN_IN = {"scripts/run_golden_prompts.py": {"anthropic"}}


def imported(source):
    """The top-level names a Python file imports, wherever the import stands. An import by a name that the
    program works out is not seen; one by a name written out is."""
    found = set()

    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Import)):
            found.update(alias.name for alias in node.names)
        elif (isinstance(node, ast.ImportFrom) and not node.level):
            found.add(node.module)
        elif (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
              and getattr(node.func, "attr", getattr(node.func, "id", None)) in ("import_module", "__import__")):
            found.add(str(node.args[0].value))

    return {name.partition(".")[0] for name in found}


class ImportTests(unittest.TestCase):

    def test_no_file_takes_in_a_package_that_is_not_listed(self):
        names = [name for name in guard.tracked(str(ROOT)) if name.endswith(".py")]
        self.assertGreater(len(names), 15)
        own = {PurePosixPath(name).stem for name in names}
        found = {}

        for name in names:
            others = imported((ROOT / name).read_text(encoding="utf-8")) - set(sys.stdlib_module_names) - own

            if (others):
                found[name] = others

        self.assertEqual(found, TAKEN_IN)

    def test_the_reader_sees_the_shapes_it_is_for(self):
        for source in ("import requests", "import os, requests.adapters as a", "from requests import get",
                       "def f():\n    try:\n        import requests\n    except ImportError:\n        pass\n",
                       "import importlib\nx = importlib.import_module('requests.sessions')", "__import__('requests')"):
            self.assertIn("requests", imported(source), source)

        self.assertEqual(imported("from . import a\nfrom .b import c\n# import requests\nx = 'import requests'\n"), set())


if (__name__ == "__main__"):
    unittest.main()
