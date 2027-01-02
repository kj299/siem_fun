#!/usr/bin/env python3
"""Unit tests for the golden-run marker and the runner's recording of it.

Run from the repository root:

    python -m unittest discover -s scripts/tests -p "test_*.py"

Stdlib unittest only. The marker is a content hash of every file a model run
depends on; the validator compares it to the tree and prints a NOTICE naming
files changed since the last run. These tests pin the two halves that make
that trustworthy: the hash ignores line endings (CI checks out CRLF), and the
watched set is a rule, so a new reference file is watched without anyone
editing a list.

WorkflowTests reads the workflows as text: every action pinned to a commit, the
locked packages installed from built files only, the one PowerShell module
version, Dependabot's waiting period, no push to `main`, a read-only token for
the validate workflow and a time limit on the job that holds the API key. One
step is also run: the one that files a failed run's log as an issue, with a log
written to break out of the code block it is filed in, and with one longer than
a program may be given as an argument or an issue may hold.

It also reads the jobs of the validate workflow: the three checks the branch
rule on main asks for are jobs of it, `validate` needs every job that is not
its own check and fails unless each succeeded (its step's program is run
here), the mutations run in every part of the number their command names, the
mutations PowerShell judges run again on Windows in the same parts, the
Windows job still runs what only Windows shows, and the harness's environment
section runs on Linux as well.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import grade_golden_output as grader  # noqa: E402
import record_golden_run as rec  # noqa: E402
import run_golden_prompts as runner  # noqa: E402


def _scratch_repo() -> str:
    """A minimal tree with every skill dir the grader knows, so watched_files
    resolves the same rule against it as against the real repository."""
    root = tempfile.mkdtemp(prefix="golden-run-")
    for skill in grader.SKILLS:
        os.makedirs(os.path.join(root, skill, "references"))
        with open(os.path.join(root, skill, "SKILL.md"), "w", newline="\n") as fh:
            fh.write(f"# {skill}\n")
        with open(os.path.join(root, skill, "references", "a.md"), "w", newline="\n") as fh:
            fh.write("alpha\n")
    os.makedirs(os.path.join(root, "examples"))
    with open(os.path.join(root, "examples", "golden-prompts.md"), "w", newline="\n") as fh:
        fh.write("# fixtures\n")
    return root


class HashTests(unittest.TestCase):
    def test_crlf_and_lf_hash_identically(self):
        # REGRESSION-class guard: the validator runs on windows-latest, which
        # checks out CRLF. A raw-bytes hash would report every watched file as
        # changed there while agreeing with itself on Linux, so the notice
        # would fire on every CI run and be ignored within a week.
        with tempfile.TemporaryDirectory() as d:
            lf, crlf = os.path.join(d, "lf.md"), os.path.join(d, "crlf.md")
            open(lf, "wb").write(b"one\ntwo\n")
            open(crlf, "wb").write(b"one\r\ntwo\r\n")
            self.assertEqual(rec.file_hash(lf), rec.file_hash(crlf))
            # And it is the plain sha256 of the LF form, which is what the
            # PowerShell side computes and what the PowerShell suite asserts.
            self.assertEqual(rec.file_hash(lf), hashlib.sha256(b"one\ntwo\n").hexdigest())

    def test_a_lone_cr_is_not_folded(self):
        # Only the CRLF pair is a line-ending artefact. A bare CR is content.
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.md")
            open(p, "wb").write(b"a\rb\n")
            self.assertEqual(rec.file_hash(p), hashlib.sha256(b"a\rb\n").hexdigest())


class WatchedSetTests(unittest.TestCase):
    def test_every_skill_md_reference_and_the_fixture_file(self):
        root = _scratch_repo()
        try:
            got = rec.watched_files(root)
            for skill in grader.SKILLS:
                self.assertIn(f"{skill}/SKILL.md", got)
                self.assertIn(f"{skill}/references/a.md", got)
            self.assertIn("examples/golden-prompts.md", got)
            self.assertEqual(got, sorted(got))
        finally:
            shutil.rmtree(root)

    def test_a_new_reference_file_is_watched_without_editing_a_list(self):
        root = _scratch_repo()
        try:
            before = rec.watched_files(root)
            new = os.path.join(root, grader.SKILLS[0], "references", "zzz.md")
            open(new, "w").write("new\n")
            after = rec.watched_files(root)
            self.assertEqual(set(after) - set(before), {f"{grader.SKILLS[0]}/references/zzz.md"})
        finally:
            shutil.rmtree(root)

    def test_only_markdown_under_references_counts(self):
        root = _scratch_repo()
        try:
            open(os.path.join(root, grader.SKILLS[0], "references", "notes.txt"), "w").write("x")
            self.assertNotIn(f"{grader.SKILLS[0]}/references/notes.txt", rec.watched_files(root))
        finally:
            shutil.rmtree(root)


class StalenessTests(unittest.TestCase):
    def test_fresh_after_recording(self):
        root = _scratch_repo()
        try:
            rec.write_marker("agents", "3 of 3", repo=root, date="2026-01-01")
            self.assertEqual(rec.staleness(root), [])
            marker = rec.read_marker(root)
            self.assertEqual(marker["method"], "agents")
            self.assertEqual(marker["result"], "3 of 3")
            self.assertEqual(marker["date"], "2026-01-01")
        finally:
            shutil.rmtree(root)

    def test_a_changed_watched_file_is_named(self):
        root = _scratch_repo()
        try:
            rec.write_marker("agents", "3 of 3", repo=root)
            with open(os.path.join(root, "examples", "golden-prompts.md"), "a") as fh:
                fh.write("changed\n")
            self.assertEqual(rec.staleness(root), ["examples/golden-prompts.md"])
        finally:
            shutil.rmtree(root)

    def test_a_recorded_file_that_disappeared_is_named(self):
        root = _scratch_repo()
        try:
            rec.write_marker("agents", "3 of 3", repo=root)
            gone = f"{grader.SKILLS[0]}/references/a.md"
            os.remove(os.path.join(root, gone))
            self.assertEqual(rec.staleness(root), [gone])
        finally:
            shutil.rmtree(root)

    def test_a_new_watched_file_is_named(self):
        root = _scratch_repo()
        try:
            rec.write_marker("agents", "3 of 3", repo=root)
            new = f"{grader.SKILLS[0]}/references/b.md"
            open(os.path.join(root, new), "w").write("b\n")
            self.assertEqual(rec.staleness(root), [new])
        finally:
            shutil.rmtree(root)

    def test_the_marker_is_ascii_and_lf(self):
        root = _scratch_repo()
        try:
            path = rec.write_marker("api", "3 of 3", repo=root)
            data = open(path, "rb").read()
            self.assertTrue(all(b in (9, 10) or 32 <= b <= 126 for b in data))
            self.assertNotIn(b"\r", data)
        finally:
            shutil.rmtree(root)


class _Message:
    def __init__(self, text: str, stop_reason: str = "end_turn"):
        self.content = [types.SimpleNamespace(type="text", text=text)]
        self.stop_reason = stop_reason
        self.model = "stub"
        self.usage = types.SimpleNamespace(input_tokens=1, output_tokens=1)


class RunnerRecordingTests(unittest.TestCase):
    """The runner records a marker only for a run of EVERY fixture that passed.

    The model call is stubbed the same way the runner's own tests stub it.
    Recording is redirected to a scratch repo by patching write_marker, so no
    test touches the real examples/golden-run.json.
    """

    def setUp(self):
        self.fake = types.ModuleType("anthropic")
        self.fake.Anthropic = lambda: object()
        self.fake.AuthenticationError = type("AuthenticationError", (Exception,), {})
        self.saved_mod = sys.modules.get("anthropic")
        self.saved_call = runner.call_model
        self.saved_write = rec.write_marker
        sys.modules["anthropic"] = self.fake
        self.recorded: list[tuple[str, str]] = []
        rec.write_marker = lambda method, result, **kw: self.recorded.append((method, result)) or "x"

    def tearDown(self):
        runner.call_model = self.saved_call
        rec.write_marker = self.saved_write
        if self.saved_mod is None:
            del sys.modules["anthropic"]
        else:
            sys.modules["anthropic"] = self.saved_mod

    def _run(self, argv: list[str], answer: str) -> int:
        runner.call_model = lambda c, p: _Message(answer)
        with tempfile.TemporaryDirectory() as d:
            with redirect_stdout(io.StringIO()):
                return runner.main(argv + ["--out", d])

    def test_a_partial_run_is_not_recorded(self):
        self._run(["--fixture", "1"], "## Objective\nx\n")
        self.assertEqual(self.recorded, [])

    def test_no_record_flag_is_honoured(self):
        self._run(["--no-record"], "## Objective\nx\n")
        self.assertEqual(self.recorded, [])

    def test_a_failing_full_run_is_not_recorded(self):
        # An answer with no sections and no code block fails every fixture.
        code = self._run([], "nothing useful")
        self.assertEqual(code, 1)
        self.assertEqual(self.recorded, [])

    def test_full_run_records_only_when_every_fixture_passes(self):
        # Force every grade to pass so the recording path itself is exercised
        # without depending on a stub answer that satisfies every real spec.
        saved = grader.grade
        grader.grade = lambda f, t, d: types.SimpleNamespace(success=True, passed=["ok"], failed=[])
        saved_report = grader.report
        grader.report = lambda *a, **k: None
        try:
            code = self._run([], "## Objective\nx\n")
        finally:
            grader.grade = saved
            grader.report = saved_report
        self.assertEqual(code, 0)
        n = len(grader.load_fixtures())
        self.assertEqual(self.recorded, [("api", f"{n} of {n}")])


class FullPassTests(unittest.TestCase):
    """REGRESSION: only a run of every fixture, all passing, may be recorded.

    Review finding. The CLI wrote a marker for any non-empty --result, so
    "9 of 10" or "2 of 2" from a partial or failing run silenced the
    validator's freshness notice while the behavioral baseline was unproven --
    on the very path a run by subagents has to take, since the API runner
    guards itself.
    """

    def test_a_full_pass_of_every_fixture_is_accepted(self):
        n = len(grader.load_fixtures())
        self.assertTrue(rec.full_pass(f"{n} of {n}"))
        self.assertTrue(rec.full_pass(f"  {n}  of  {n}  "))

    def test_a_trailing_newline_does_not_smuggle_anything_past_the_match(self):
        # `$` in a Python regex also matches before a trailing newline, so an
        # anchored search would accept "10 of 10\nand 3 failed". fullmatch
        # with no anchors is what makes the whole string the subject.
        n = len(grader.load_fixtures())
        self.assertTrue(rec.full_pass(f"{n} of {n}\n"))
        self.assertFalse(rec.full_pass(f"{n} of {n}\nand 3 failed"))

    def test_a_partial_or_failing_run_is_rejected(self):
        n = len(grader.load_fixtures())
        self.assertFalse(rec.full_pass(f"{n - 1} of {n}"))
        self.assertFalse(rec.full_pass("2 of 2"))          # a partial run, all passing
        self.assertFalse(rec.full_pass(f"{n} of {n + 1}"))
        self.assertFalse(rec.full_pass("all passed"))
        self.assertFalse(rec.full_pass(""))

    def test_the_total_is_the_fixture_count_not_a_constant(self):
        self.assertTrue(rec.full_pass("3 of 3", total=3))
        self.assertFalse(rec.full_pass("3 of 3", total=4))


class CliTests(unittest.TestCase):
    def test_check_reports_fresh_or_stale(self):
        root = _scratch_repo()
        saved = grader.REPO
        try:
            rec.write_marker("agents", "3 of 3", repo=root)
            # The CLI defaults to the real repo; point it at the scratch one.
            rec.grader.REPO = root
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(rec.main(["--check"]), 0)
            self.assertIn("saw the current skill content", out.getvalue())
            with open(os.path.join(root, "examples", "golden-prompts.md"), "a") as fh:
                fh.write("edit\n")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(rec.main(["--check"]), 1)
            self.assertIn("examples/golden-prompts.md", out.getvalue())
        finally:
            rec.grader.REPO = saved
            shutil.rmtree(root)

    def test_recording_a_partial_run_is_refused(self):
        # write_marker is patched, so a regression here cannot touch the real
        # marker: the test proves the CLI never reaches it.
        saved = rec.write_marker
        calls: list[tuple[str, str]] = []
        rec.write_marker = lambda method, result, **kw: calls.append((method, result)) or "x"
        try:
            n = len(grader.load_fixtures())
            # An empty --result is refused one step earlier, by the
            # required-arguments check, so it is not in this list.
            for bad in [f"{n - 1} of {n}", "2 of 2", "green"]:
                err = io.StringIO()
                with redirect_stderr(err):
                    with self.assertRaises(SystemExit) as cm:
                        rec.main(["--method", "agents", "--result", bad])
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("every fixture passing", err.getvalue())
            self.assertEqual(calls, [])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(rec.main(["--method", "agents", "--result", f"{n} of {n}"]), 0)
            self.assertEqual(calls, [("agents", f"{n} of {n}")])
        finally:
            rec.write_marker = saved


class DocumentedCommandTests(unittest.TestCase):
    def test_every_documented_result_is_one_the_recorder_accepts(self):
        """REGRESSION: the script's own docstring and help showed --result "10 of 10" for four
        months after the recorder began to refuse any count but that of the fixtures."""
        root = Path(__file__).resolve().parents[2]
        shown = []
        for name in ("scripts/record_golden_run.py", "CLAUDE.md", "README.md"):
            shown += re.findall(r'--result "(\d+ of \d+)"', (root / name).read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(shown), 2)
        for result in shown:
            self.assertTrue(rec.full_pass(result), result)


    def test_a_person_is_told_to_install_the_locked_packages_as_the_weekly_job_does(self):
        """REGRESSION: both workflows took built files only, and four places told a person to run the same
        install without that. The lock file holds the digest of each source archive too, and installing from
        one runs the package's build script, on the machine where the API key is exported next."""
        root = Path(__file__).resolve().parents[2]
        for (name, count) in (("README.md", 1), ("CLAUDE.md", 1), ("scripts/run_golden_prompts.py", 2)):
            told = re.findall(r"pip install [^\n]*golden-run/requirements\.txt", (root / name).read_text(encoding="utf-8"))
            self.assertEqual(told, ["pip install --only-binary :all: --require-hashes -r .github/golden-run/requirements.txt"] * count, name)


class WorkflowTests(unittest.TestCase):
    """The workflows read as text: nothing here can run one.

    main requires a pull request and the three required checks, so that a commit pushed
    with a stolen token cannot land there unseen. A workflow that pushed to
    main itself would either fail on that rule or need an exemption from it,
    and golden-run.yml did push its marker there until 2026-12-21.
    """

    WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
    PUSH = re.compile(r"git\s+push\b[^\n]*")
    TO_DEFAULT = re.compile(r"(?:[\s:/\"']|^)(?:main|master)(?:[\s\"';]|$)|default_branch|BASE_BRANCH")

    def _texts(self):
        found = {path.name: path.read_text(encoding="utf-8") for path in sorted(self.WORKFLOWS.glob("*.y*ml"))}
        self.assertIn("golden-run.yml", found)
        return found

    def test_no_workflow_pushes_to_the_default_branch(self):
        for (name, text) in self._texts().items():
            for line in self.PUSH.findall(text):
                self.assertIsNone(self.TO_DEFAULT.search(line), "%s pushes to the default branch: %s" % (name, line))

    def test_the_push_pattern_sees_the_shapes_it_is_for(self):
        for line in ("git push origin HEAD:main", "git push origin main", "git push -f origin HEAD:refs/heads/main",
                     'git push origin "HEAD:$BASE_BRANCH"', "git push origin HEAD:${{ github.event.repository.default_branch }}"):
            self.assertIsNotNone(self.TO_DEFAULT.search(self.PUSH.search(line).group(0)), line)

        for line in ('git push --force origin "HEAD:refs/heads/$MARKER_BRANCH"', "git push origin HEAD:maintenance"):
            self.assertIsNone(self.TO_DEFAULT.search(self.PUSH.search(line).group(0)), line)

    USES = re.compile(r"^[ \t]*(?:-[ \t]+)?[\"']?uses[\"']?[ \t]*:[ \t]*(.*?)[ \t]*$", re.M)
    PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d[\w.]*|\./[\w./-]+")

    def test_every_action_is_pinned_to_a_commit(self):
        # A tag can be moved to other code by whoever takes over the action's repository; a commit cannot. The
        # comment names the release, for a reader and for a tool that proposes the next one.
        found = [(name, used) for (name, text) in self._texts().items() for used in self.USES.findall(text)]
        self.assertGreaterEqual(len(found), 7, found)

        for (name, used) in found:
            self.assertIsNotNone(self.PINNED.fullmatch(used), "%s does not pin %s" % (name, used))

    def test_the_pin_pattern_refuses_what_can_move(self):
        commit = "0123456789abcdef0123456789abcdef01234567"

        for line in ("uses: a/b@v4", "- uses: a/b@main", "uses: a/b@" + commit[:7] + " # v4", "uses: a/b",
                     "uses: a/b@" + commit, "uses: docker://alpine:3", "'uses': a/b@v4 # " + commit):
            self.assertIsNone(self.PINNED.fullmatch(self.USES.search(line).group(1)), line)

        for line in ("uses: a/b@" + commit + " # v4.4.0", "- uses: a/b/sub@" + commit + " # v4", "uses: ./.github/x"):
            self.assertIsNotNone(self.PINNED.fullmatch(self.USES.search(line).group(1)), line)

    ROOT = WORKFLOWS.parents[1]
    LOCK = ROOT / ".github" / "golden-run" / "requirements.txt"
    INSTALLS = re.compile(r"\bpip3?[\"']?[ \t]+install\b[^\n]*")
    # Every command that takes something from the PowerShell Gallery by its name. None of them can be told
    # the digest of what it should get.
    MODULE = re.compile(r"(?i)^[^#\n]*?\b((?:Install|Save|Update)-(?:Module|PSResource|Package|Script)\b[ \t]+[^\n]*)", re.M)
    REQUIREMENT = re.compile(r"[a-z0-9][a-z0-9._-]*==\d[\w.!+]*(?: ; [^\\\n]+)? \\")
    DIGEST = re.compile(r"    --hash=sha256:[0-9a-f]{64}(?: \\)?")

    def _code(self, text):
        return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))

    INSTALLER = "scripts/install-powershell-yaml.ps1"

    def test_a_workflow_installs_only_what_is_pinned(self):
        # The golden run holds the API key, and "the newest release" is whatever was published last.
        (pip, modules) = ([], [])
        # The PowerShell module is installed by a script that the jobs call, so that its version, its digest and
        # its retries are written once for every job that needs it. Read with the workflows: it is part of them.
        texts = dict(self._texts(), **{self.INSTALLER: (self.ROOT / self.INSTALLER).read_text(encoding="utf-8")})

        for (name, text) in texts.items():
            for line in self.INSTALLS.findall(self._code(text)):
                pip.append(line)
                self.assertIn("--require-hashes -r .github/golden-run/requirements.txt", line, name)
                # Built files only. The lock file holds the digest of each source archive as well, and
                # installing from one runs the package's build script, in the job that holds the API key.
                self.assertIn(" --only-binary :all: ", line, name)

            modules.extend((name, line) for line in self.MODULE.findall(self._code(text)))

        # REGRESSION: the module was installed by name and version, which says what was asked for and not what
        # came. The script downloads the one file and compares it with the digest it holds (below).
        self.assertEqual((len(pip), modules), (2, []), pip)
        # Every job that runs the validator or the mutation harness, which runs it, calls the script first, and
        # with no argument: the script's arguments are for its tests, and one of them is the digest.
        called = 0

        for (job, block) in self._jobs(texts["validate.yml"]).items():
            needs_it = re.search(r"validate-skill-pack|mutation-check\.py", block)
            if (needs_it):
                called += 1
                self.assertIn("run: ./" + self.INSTALLER + "\n", block[:needs_it.start()], job)

        self.assertGreaterEqual(called, 2)

    # What validate.yml is made of. The branch rule on main asks for three checks by name, and a check is
    # named after its job.
    REQUIRED = ("validate", "python", "waf-engines")
    # The two that are their own check. `validate` stands for every other job of the workflow.
    OWN_CHECK = ("python", "waf-engines")
    JOB = re.compile(r"(?m)^  ([A-Za-z_][\w-]*):[ \t]*\n")

    def _jobs(self, text):
        """{job: its block} of a workflow read as text, comment lines dropped: a job is a key two blanks
        in, under `jobs:`, and its block is every line down to the next one."""
        (_, found, jobs) = self._code(text).partition("\njobs:\n")
        self.assertTrue(found, "no jobs")
        marks = list(self.JOB.finditer(jobs))
        return {mark.group(1): jobs[mark.end():(marks[number + 1].start() if number + 1 < len(marks) else len(jobs))]
                for (number, mark) in enumerate(marks)}

    def _job_key(self, block, key):
        """The value of a key of the job itself (four blanks in), or None."""
        found = re.findall(r"(?m)^    %s:[ \t]*(.*?)[ \t]*$" % re.escape(key), block)
        self.assertLessEqual(len(found), 1, key)
        return found[0] if found else None

    def test_the_jobs_reader_sees_the_shapes_it_is_for(self):
        jobs = self._jobs("name: x\njobs:\n  # a comment\n  one:\n    runs-on: a\n    if: ${{ always() }}\n    steps:\n"
                          "      - name: s\n        if: no\n        run: |\n          two:\n  two-b:\n    needs: [one]\n")
        self.assertEqual(sorted(jobs), ["one", "two-b"])
        self.assertEqual(self._job_key(jobs["one"], "if"), "${{ always() }}")
        self.assertIsNone(self._job_key(jobs["two-b"], "if"))
        self.assertEqual(self._job_key(jobs["two-b"], "needs"), "[one]")

    def test_the_checks_the_branch_rule_asks_for_are_jobs_of_the_validate_workflow(self):
        texts = self._texts()
        jobs = self._jobs(texts["validate.yml"])

        for job in self.REQUIRED:
            self.assertIn(job, jobs)
            # A job with a name is reported under the name, and the rule would wait for a check nobody reports.
            self.assertIsNone(self._job_key(jobs[job], "name"), job)

        for job in self.OWN_CHECK:
            # Skipped counts as passed (see the next test), so neither may have a condition or wait for a job.
            self.assertIsNone(self._job_key(jobs[job], "if"), job)
            self.assertIsNone(self._job_key(jobs[job], "needs"), job)

        # The golden run is chained to this workflow by its name.
        name = re.findall(r"(?m)^name:[ \t]*(.+?)[ \t]*$", texts["validate.yml"])
        self.assertEqual(name, ["Validate skill pack"])
        self.assertIn('    workflows: ["%s"]\n' % name[0], texts["golden-run.yml"])
        # Nothing in it may fail and be reported as passed.
        self.assertNotIn("continue-on-error", self._code(texts["validate.yml"]))

    def test_the_validate_check_needs_every_other_job_and_runs_whatever_became_of_them(self):
        # `validate` was one job on Windows that ran everything. It is the gate now: the Windows job, the
        # Linux run of the environment section, the parts of the mutation run and the Windows legs of the
        # mutations PowerShell judges are jobs of their own, and the rule on main still asks for `validate`.
        # GitHub skips a job whose needed job failed, and reports a skipped job as passed, "even if it is a
        # required check" (its documentation on job conditions, read 2027-01-01). So the gate runs always,
        # and a job that is in neither its list nor the rule is one no required check stands for.
        jobs = self._jobs(self._texts()["validate.yml"])
        gate = jobs["validate"]
        needs = self._job_key(gate, "needs")
        self.assertIsNotNone(needs, "validate needs no job")
        self.assertRegex(needs, r"^\[[\w, -]+\]$")
        self.assertEqual(sorted(name.strip() for name in needs[1:-1].split(",")),
                         sorted(set(jobs) - set(self.OWN_CHECK) - {"validate"}))
        # By name as well: the rule above holds for whatever jobs there are, and these are the four there
        # must be. A job taken out of the workflow is out of both sides of that comparison.
        self.assertEqual(sorted(name.strip() for name in needs[1:-1].split(",")),
                         [self.LINUX_ENVIRONMENT, "mutations", "windows", self.WINDOWS_LEGS])
        self.assertEqual(self._job_key(gate, "if"), "${{ always() }}")
        # One step, which nothing switches off, handed the result of every needed job.
        self.assertEqual(len(re.findall(r"(?m)^      - ", gate)), 1)
        self.assertIsNone(re.search(r"(?m)^        if:", gate))
        self.assertIn("\n        env:\n          NEEDS: ${{ toJSON(needs) }}\n", gate)

    GATE_STEP = "Every job this check stands for succeeded"
    GATE_PROGRAM = re.compile(r"\Apython3 - <<'PY'\n(.*\n)PY\n\Z", re.S)

    def test_the_validate_check_fails_unless_every_needed_job_succeeded(self):
        # The step's program, taken from the workflow and run here on what GitHub hands it: an object
        # with one entry for each needed job, whose result is success, failure, cancelled or skipped.
        script = self._step_script(self._texts()["validate.yml"], self.GATE_STEP)
        program = self.GATE_PROGRAM.search(script)
        self.assertIsNotNone(program, script)

        def run(needs):
            given = needs if isinstance(needs, str) else json.dumps({job: {"result": result, "outputs": {}}
                                                                     for (job, result) in needs.items()})
            return subprocess.run([sys.executable, "-c", program.group(1)], env=dict(os.environ, NEEDS=given),
                                  capture_output=True, text=True)

        needed = ("windows", self.LINUX_ENVIRONMENT, "mutations", self.WINDOWS_LEGS)
        done = run(dict.fromkeys(needed, "success"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split("\n")[:4], [job + ": success" for job in sorted(needed)])

        for result in ("failure", "cancelled", "skipped", "", "SUCCESS"):
            # Each needed job in turn, alone, and all of them at once.
            for needs in [dict(dict.fromkeys(needed, "success"), **{job: result}) for job in needed] + [dict.fromkeys(needed, result)]:
                self.assertNotEqual(run(needs).returncode, 0, needs)

        # Nothing needed, a job with no result, and something that is not the object: none of them is a pass.
        for given in ("{}", '{"windows": {}}', '{"windows": {"result": null}}', "[]", "", "null"):
            self.assertNotEqual(run(given).returncode, 0, given)

    MUTATION_RUN = re.compile(r"mutation-check\.py[^\n]*")
    # Of a job's block: the whole value of each step's `run:` (a block reads as its `|`), each step's
    # shell, and each step.
    RUNS = re.compile(r"(?m)^        run:[ \t]*(.*?)[ \t]*$")
    SHELL = re.compile(r"(?m)^        shell:[ \t]*(.*?)[ \t]*$")
    STEP = re.compile(r"(?m)^      - ")

    def test_the_step_readers_see_the_shapes_they_are_for(self):
        block = ("    steps:\n      - name: a\n        shell: bash {0}\n        run: |\n          set +e\n"
                 "          python x.py\n      - run: echo one  \n      - name: c\n        run: two || true\n")
        self.assertEqual(self.RUNS.findall(block), ["|", "two || true"])
        self.assertEqual(self.SHELL.findall(block), ["bash {0}"])
        self.assertEqual(len(self.STEP.findall(block)), 3)

    def test_the_startup_check_runs_before_anything_of_the_tree(self):
        """REGRESSION: the check ran only as a test of `python -m unittest discover`, started at the root. A
        `unittest.py` there, which the check refuses, was what that command imported: it ran first, took itself
        out of the index and off the disk, and the check passed on the tree that was left."""
        steps = self.STEP.split(self._jobs(self._texts()["validate.yml"])["python"])[1:]
        self.assertIn("uses: actions/checkout@", steps[0])
        self.assertEqual([line.strip() for line in steps[1].split("\n") if line.strip()][1:],
                         ["run: python3 -I scripts/check_agent_startup.py"])

    def test_every_job_of_the_validate_workflow_has_a_time_limit(self):
        # A step that never ends holds a runner for the six-hour default. `python` had none until
        # 2027-01-01, when the other four did.
        jobs = self._jobs(self._texts()["validate.yml"])
        self.assertGreaterEqual(len(jobs), 7)
        for (job, block) in jobs.items():
            limit = self._job_key(block, "timeout-minutes")
            self.assertIsNotNone(limit, "%s has no timeout-minutes" % job)
            self.assertRegex(limit, r"^[1-9]\d?$", job)

    def _in_parts(self, job, runs_on, command, shells, steps):
        """Hold a job that runs the harness in parts, one job for each part, and return the number of parts
        its command names. `command` is the whole of its last `run:`, with the number as a group, `shells`
        the shell of each step that names one, `steps` how many steps it has.

        A part that no job runs is mutations nobody runs, and every other job would still be green: the list
        of parts and the number in the command are written separately, and have to say the same."""
        block = self._jobs(self._texts()["validate.yml"])[job]
        self.assertEqual(self._job_key(block, "runs-on"), runs_on, job)
        commands = self.MUTATION_RUN.findall(block)
        self.assertEqual(len(commands), 1, commands)
        # Every `run:` of the job, whole, as the Windows job's are read below. Read from the words
        # `mutation-check.py` on, the command passed with `echo` in front of it, and inside a block that
        # went on after it failed: the part was green then, and the gate saw "success", with no mutation run.
        ran = self.RUNS.findall(block)
        self.assertEqual(ran[:-1], ["./" + self.INSTALLER], ran)
        found = re.fullmatch(command, ran[-1])
        self.assertIsNotNone(found, ran[-1])
        # The part the command reads is the one this job is for, and nothing else is handed to the harness: with
        # `PART: 0` every leg would run the first part, and be green, and nobody would run the others.
        last = [line.strip() for line in self.STEP.split(block)[-1].split("\n") if line.strip()]
        self.assertEqual(last[1:], (["shell: " + shells[-1]] if len(shells) > 1 else []) +
                         ["env:", "PART: ${{ matrix.part }}", "run: " + ran[-1]])
        # A step's shell decides whether a failing command fails the step.
        self.assertEqual(self.SHELL.findall(block), shells, job)
        self.assertEqual(len(self.STEP.findall(block)), steps, job)
        # Nor may the job or the workflow set a shell for the steps that name none.
        self.assertNotIn("defaults:", self._code(self._texts()["validate.yml"]))
        parts = int(found.group(1))
        strategy = re.search(r"(?m)^    strategy:[ \t]*\n((?:      [^\n]*\n)+)", block)
        self.assertIsNotNone(strategy, "the %s job has no matrix" % job)
        # Nothing but the list: no part added or taken away by name, and a red part does not cancel the rest.
        self.assertEqual(sorted(re.findall(r"(?m)^ +([\w-]+):", strategy.group(1))), ["fail-fast", "matrix", "part"])
        self.assertRegex(strategy.group(1), r"(?m)^      fail-fast:[ \t]*false[ \t]*$")
        listed = re.search(r"(?m)^      matrix:[ \t]*\n        part:[ \t]*\[([\d, ]*)\][ \t]*$", strategy.group(1))
        self.assertIsNotNone(listed, strategy.group(1))
        self.assertEqual([int(part) for part in listed.group(1).split(",")], list(range(parts)))
        # Neither the job nor a step of it is conditional: what is skipped has passed.
        self.assertIsNone(re.search(r"(?m)^ +(?:- )?if:", block), job)
        # And it reports under its own name, which is what the gate is told to need.
        self.assertIsNone(self._job_key(block, "name"), job)
        return parts

    # The two jobs that run in parts: every mutation on Linux, and the ones PowerShell judges (the
    # validator's, and those of the validator's own code that its suite judges) a second time on Windows.
    # The part comes as a variable of the step, which bash and PowerShell each read in their own way.
    LINUX_PARTS = ("mutations", "ubuntu-latest", r'python scripts/tests/mutation-check\.py --part "\$PART/([1-9]\d*)" --jobs auto')
    WINDOWS_LEGS = "windows-powershell-mutations"
    WINDOWS_PARTS = (WINDOWS_LEGS, "windows-latest",
                     r'python scripts/tests/mutation-check\.py --powershell --part "\$env:PART/([1-9]\d*)" --jobs auto')
    # The job that runs the harness's environment section on Linux; the Windows job runs it on Windows.
    LINUX_ENVIRONMENT = "linux-environment"
    ENVIRONMENT_RUN = "python scripts/tests/mutation-check.py --environment"

    def test_the_mutations_run_in_every_part_of_the_number_their_command_names(self):
        # The mutations run in parts, one job each. The installer is PowerShell; the harness runs under the
        # runner's own shell, which stops at the first failure. Checkout, Python, the module, the part.
        self.assertGreaterEqual(self._in_parts(*self.LINUX_PARTS, shells=["pwsh"], steps=4), 2)

    def test_what_powershell_judges_is_shown_to_be_caught_under_windows_in_the_same_parts(self):
        """The validator and its own suite run in CI on both platforms, and three of the validator's
        checks have been silent on Windows while Linux was green. With every mutation on Linux nothing showed that each
        check fires under Windows, nor that the suite's tests catch there what they are for; these legs
        do, and each way they could stop showing it while green is a way this test fails: on another
        platform, with the restriction gone, replaced or under its old and narrower name, in fewer parts
        than their command names, printed and not run, under another shell, skipped, or no longer needed
        by the gate."""
        # Checkout, the module, the part; both under PowerShell, as the Windows job runs the harness.
        parts = self._in_parts(*self.WINDOWS_PARTS, shells=["pwsh", "pwsh"], steps=3)
        # The same parts as the Linux legs: which part a mutation is in does not depend on the platform.
        self.assertEqual(parts, self._in_parts(*self.LINUX_PARTS, shells=["pwsh"], steps=4))
        jobs = self._jobs(self._texts()["validate.yml"])
        # Set up as the Windows job is and no further: the same steps before the harness, the module by the
        # same script, and nothing that changes how git checks the files out.
        (legs, windows) = (jobs[self.WINDOWS_LEGS], jobs["windows"])
        self.assertEqual(self._job_key(windows, "runs-on"), self._job_key(legs, "runs-on"))
        uses = re.compile(r"(?m)^        uses:[ \t]*(.*?)[ \t]*$")
        self.assertEqual(uses.findall(legs), uses.findall(windows))
        self.assertEqual(len(uses.findall(legs)), 1)
        for block in (legs, windows):
            self.assertEqual(self._actions(block), [self.CHECKOUT])
            self.assertIsNone(re.search(r"autocrlf|git config", block))
        # The gate needs it, by name.
        self.assertIn(self.WINDOWS_LEGS, self._job_key(jobs["validate"], "needs"))

    def test_the_windows_job_runs_the_validator_its_tests_and_the_harness_s_environment_section(self):
        # What only Windows shows. The mutations ran here too until 2027-01-01, one after another, and the
        # job took 97 minutes; what is left must still be everything a Windows checkout can show and a
        # Linux one cannot.
        texts = self._texts()
        block = self._jobs(texts["validate.yml"])["windows"]
        self.assertEqual(self._job_key(block, "runs-on"), "windows-latest")
        ran = self.RUNS.findall(block)
        self.assertEqual(ran, ["./" + self.INSTALLER, "./scripts/tests/validate-skill-pack.tests.ps1",
                               "./scripts/validate-skill-pack.ps1", self.ENVIRONMENT_RUN])
        # Every step that runs something runs it under PowerShell, as a person on Windows would.
        self.assertEqual(self.SHELL.findall(block), ["pwsh"] * 4)
        # A step may be told to run after an earlier one failed, and nothing else.
        self.assertEqual(set(re.findall(r"(?m)^        if:[ \t]*(.*?)[ \t]*$", block)), {"${{ !cancelled() }}"})
        self.assertIsNone(self._job_key(block, "if"))
        # And no workflow runs the harness in any other way than these four: every mutation in parts on
        # Linux, the ones PowerShell judges in the same parts on Windows, and the environment section here
        # and in its Linux job.
        every = [command for text in texts.values() for command in self.MUTATION_RUN.findall(self._code(text))]
        self.assertEqual(sorted(every), ["mutation-check.py --environment", "mutation-check.py --environment",
                                         "mutation-check.py --part \"$PART/%d\" --jobs auto" % self._in_parts(
                                             *self.LINUX_PARTS, shells=["pwsh"], steps=4),
                                         "mutation-check.py --powershell --part \"$env:PART/%d\" --jobs auto" % self._in_parts(
                                             *self.WINDOWS_PARTS, shells=["pwsh", "pwsh"], steps=3)], every)
        # The choice's old name, under which the Windows legs ran the validator's mutations alone, is in no workflow.
        self.assertNotIn("--validator", "".join(texts.values()))

    def test_the_environment_section_runs_on_linux_as_well(self):
        """The harness's environment section is the CRLF, LF, byte order mark, UTF-16, wildcard-name and
        relative-root cases. Until 2027-01-01 it ran in CI on Windows only, and it was the one thing the
        harness does that Linux did not run: a case that held on Windows and not on Linux was shown by
        nothing but a local run. Each way its Linux job could stop running it while green is a way this
        test fails: on another platform, another command, printed and not run, in a block or under a shell
        that goes on after a failure, skipped, or no longer needed by the gate."""
        jobs = self._jobs(self._texts()["validate.yml"])
        self.assertIn(self.LINUX_ENVIRONMENT, jobs)
        block = jobs[self.LINUX_ENVIRONMENT]
        self.assertEqual(self._job_key(block, "runs-on"), "ubuntu-latest")
        # Every `run:` of the job, whole: the module by the script every job calls, then the section.
        self.assertEqual(self.RUNS.findall(block), ["./" + self.INSTALLER, self.ENVIRONMENT_RUN])
        # The installer is PowerShell; the harness runs under the runner's own shell, which stops at the
        # first failure. Checkout, Python, the module, the section: the steps of a Linux leg of the mutations.
        self.assertEqual(self.SHELL.findall(block), ["pwsh"])
        self.assertEqual(len(self.STEP.findall(block)), 4)
        # Neither the job nor a step of it is conditional, and nothing in it may fail and be reported as passed.
        self.assertIsNone(re.search(r"(?m)^ +(?:- )?if:", block))
        self.assertNotIn("continue-on-error", block)
        self.assertRegex(self._job_key(block, "timeout-minutes") or "", r"^[1-9]\d?$")
        # The gate needs it, by name, and it is not the Windows job under another name: both run the section.
        self.assertIn(self.LINUX_ENVIRONMENT, self._job_key(jobs["validate"], "needs"))
        self.assertEqual(self._job_key(jobs["windows"], "runs-on"), "windows-latest")
        self.assertEqual(self.RUNS.findall(jobs["windows"])[-1], self.ENVIRONMENT_RUN)

    def _actions(self, block):
        """[(action, what the step hands it)] for each step of a job that uses an action, in order: the
        action without its commit, and every other line of the step but its name, blanks at the ends
        dropped. `block` is a job's block as _jobs returns it, so a comment is not a line."""
        found = []
        for step in self.STEP.split(block)[1:]:
            lines = [line.strip() for line in step.split("\n") if line.strip()]
            uses = [line for line in lines if re.match(r"[\"']?uses[\"']?[ \t]*:", line)]
            if uses:
                self.assertEqual(len(uses), 1, step)
                action = uses[0].partition(":")[2].strip().partition("@")[0]
                found.append((action, [line for line in lines if line != uses[0] and not line.startswith("name:")]))
        return found

    def test_the_actions_reader_sees_the_shapes_it_is_for(self):
        block = ("    steps:\n      - name: Checkout\n        uses: a/checkout@0123 # v1\n\n      - uses: a/python@4567 # v2\n"
                 "        with:\n          python-version: \"3.11\"\n      - name: c\n        run: echo uses\n"
                 "      - name: d\n        uses: a/checkout@0123 # v1\n        with: {ref: main}\n        env:\n          A: b\n")
        self.assertEqual(self._actions(block), [("a/checkout", []), ("a/python", ["with:", 'python-version: "3.11"']),
                                                ("a/checkout", ["with: {ref: main}", "env:", "A: b"])])

    NO_TOKEN = "persist-credentials: false"
    CHECKOUT = ("actions/checkout", ["with:", NO_TOKEN])
    PYTHON = ("actions/setup-python", ["with:", 'python-version: "3.x"'])

    def test_every_job_checks_out_the_commit_it_was_started_for_and_is_handed_nothing_else(self):
        """A job that checks out another commit, branch or repository than the one its run was started for
        is green whatever the pull request holds: `with: ref: main` under the checkout of a job left every
        test here passing. The Windows jobs were held on it (no `with:` at all then); the Linux jobs could not
        be held that way, because they hand the Python step a version, and so were not held at all: the
        `mutations` legs, `python` and `waf-engines` from the day each was written, and the Linux run of
        the environment section from its first draft, where a review found it (2027-01-01). So what each
        step that uses an action is handed is compared whole, for every job of the workflow: the checkout
        the one setting every checkout has (the next test), and the Python step its version and nothing else."""
        jobs = self._jobs(self._texts()["validate.yml"])
        handed = {job: [(action, [re.sub(r'^python-version: "3\.\d+"$', 'python-version: "3.x"', line) for line in lines])
                        for (action, lines) in self._actions(block)] for (job, block) in jobs.items()}
        linux = [self.CHECKOUT, self.PYTHON]
        self.assertEqual(handed, {"windows": [self.CHECKOUT], self.WINDOWS_LEGS: [self.CHECKOUT],
                                  self.LINUX_ENVIRONMENT: linux, "mutations": linux, "python": linux, "waf-engines": linux,
                                  "validate": []})
        # Nor is an action used as some other key of a job: there are as many `uses:` in the file as were
        # read. A step written in braces is seen by neither count; a test below refuses one.
        every = self.USES.findall(self._code(self._texts()["validate.yml"]))
        self.assertEqual(len(every), sum(len(steps) for steps in handed.values()), every)

    def test_no_checkout_leaves_its_token_on_the_disk(self):
        """REGRESSION: the checkout writes the job's token into a file for the steps after it, unless it is told
        not to. In the golden run that token can write to the repository, and the packages that the job installs
        ran beside it; in the jobs of validate.yml it can read, and beside it ran the pull request's own code. So
        every checkout of every workflow is told, and a step that pushes signs in by itself."""
        pushing = 0

        for (name, text) in self._texts().items():
            code = self._code(text)
            # A step written in braces is read by nothing below, so no workflow has one.
            self.assertEqual(self.BRACED_STEP.findall(code), [], name)
            read = 0

            for (job, block) in self._jobs(text).items():
                for (action, lines) in self._actions(block):
                    if (action.lower() == "actions/checkout"):
                        read += 1
                        self.assertEqual(lines.count(self.NO_TOKEN), 1, "%s, job %s: %s" % (name, job, lines))
                        self.assertIn("with:", lines[:lines.index(self.NO_TOKEN)])

                for step in self.STEP.split(block)[1:]:
                    if (self.PUSH.search(step)):
                        # gh hands git the token this step has in its environment, when git asks for it, and
                        # writes it nowhere. Without the first line git has no name to push under.
                        pushing += 1
                        self.assertIn("          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n", step, name)
                        self.assertIn("\n          gh auth setup-git\n", step[:self.PUSH.search(step).start()], name)

            self.assertEqual(read, len(re.findall(r"(?i)\bactions/checkout\b", code)), name)

        self.assertEqual(pushing, 1)

    EXPRESSION = re.compile(r"\$\{\{")

    def _expressions(self, text):
        """(the map a line stands in, its key) for each line of a workflow that holds an expression. A line of a
        block (`run: |`) has the block's key, whatever it holds; a line that is no `key: value` has no key."""
        (found, above, block) = ([], [], None)

        for line in self._code(text).split("\n"):
            stripped = line.strip()
            # In `- run: x` the key stands where a key on a line of its own would.
            lead = re.match(r" *(?:- +)*", line)
            indent = len(lead.group(0)) if lead and "-" in lead.group(0) else len(line) - len(line.lstrip())

            if (not stripped):
                continue

            if (block is not None and indent > block[0]):
                if (self.EXPRESSION.search(line)):
                    found.append(block[1])

                continue

            block = None
            key = re.fullmatch(r"[\"']?([\w.-]+)[\"']?[ \t]*:(?:[ \t]+(.*))?", line[indent:].rstrip())
            above = [(depth, name) for (depth, name) in above if depth < indent]
            where = (above[-1][1] if above else None, key.group(1) if key else None)

            if (self.EXPRESSION.search(line)):
                found.append(where)

            if (key):
                above.append((indent, key.group(1)))

                if (self.BLOCK_HEADER.fullmatch(key.group(2) or "")):
                    block = (indent, where)

        return found

    def _pasted(self, text):
        """Where a workflow has an expression outside the places that only hand a value over: a condition, a
        variable of a step, and the commit a checkout takes."""
        return [(above, key) for (above, key) in self._expressions(text)
                if not (key == "if" or (above == "env" and key) or (above, key) == ("with", "ref"))]

    def test_no_expression_is_pasted_into_a_script(self):
        """REGRESSION: three scripts held one (an `echo` of the golden run, and the command of both jobs that run
        in parts). GitHub writes the value into the script before a shell reads the line, so a branch name or the
        title of a pull request would be commands there. None of the three was text a stranger writes, and no test
        would have refused one that is. An expression may stand where it hands a value over, and nowhere else."""
        for (name, text) in self._texts().items():
            self.assertEqual(self._pasted(text), [], name)

        self.assertGreater(sum(len(self._expressions(text)) for text in self._texts().values()), 8)

    def test_the_expression_reader_sees_the_shapes_it_is_for(self):
        for step in ("      - run: echo ${{ a.b }}", "        run: |\n          set -e\n\n          echo ${{ a.b }}",
                     "        'run': echo ${{ a.b }}", "        run: >-\n          echo\n          ${{ a.b }}",
                     "        run:\n          echo ${{ a.b }}", "        run: |\n          env:\n            A: ${{ a.b }}",
                     "        shell: ${{ a.b }}", "        with:\n          script: ${{ a.b }}", "        working-directory: ${{ a.b }}"):
            self.assertEqual(len(self._pasted("jobs:\n  one:\n    steps:\n      - name: a\n%s\n" % step)), 1, step)

        kept = ("jobs:\n  one:\n    if: >-\n      ${{ a.b\n      && c.d }}\n    steps:\n      # ${{ a.b }}\n      - name: a\n        if: ${{ a.b }}\n"
                "        with:\n          ref: ${{ a.b }}\n        env:\n          A: ${{ a.b }}/x\n        run: echo \"$A\"\n")
        self.assertEqual(self._pasted(kept), [])
        self.assertEqual(self._expressions(kept), [("one", "if"), ("steps", "if"), ("with", "ref"), ("env", "A")])

    # A git command, or a variable git reads its settings from (GIT_CONFIG_COUNT and the like).
    GIT = re.compile(r"(?i)\bgit\b|\bGIT_")
    BRACED_STEP = re.compile(r"(?m)^[ \t]*-[ \t]*[\[{]")

    def test_no_job_moves_to_another_tree_than_the_one_its_run_was_started_for(self):
        """The other half of the test above, which reads only steps that use an action. Each of these left
        every test here passing, in a job behind a required check, until a review on 2027-01-01: a step that
        runs `git checkout` under any spelling of `run:`, a second checkout written in braces, git settings
        in a job's `env:`, and the trigger `pull_request_target`, for which the checkout takes the base
        branch (GitHub's documentation; not tried). No job of this workflow has a use for git of its own, so
        the word is refused whole. A step that fetched another tree by other means is not seen."""
        text = self._code(self._texts()["validate.yml"])
        self.assertEqual(self.GIT.findall(text), [])
        self.assertEqual(self.BRACED_STEP.findall(text), [])
        (_, found, events) = text.partition("\non:\n")
        self.assertTrue(found)
        self.assertEqual(re.findall(r"(?m)^  ([\w-]+):", events.partition("\npermissions:")[0]),
                         ["pull_request", "workflow_dispatch", "push", "schedule"])
        # Settings of a step stand in the step. The workflow and its jobs have none that every step inherits.
        self.assertEqual(re.findall(r"(?m)^(?:    )?[\"']?env[\"']?[ \t]*:", text), [])

    def test_the_patterns_for_another_tree_see_the_shapes_they_are_for(self):
        for line in ("      - run: git fetch origin main && git checkout FETCH_HEAD", "        'run': git.exe switch x",
                     "          GIT_CONFIG_COUNT: 1", "      - {run: git pull}"):
            self.assertIsNotNone(self.GIT.search(line), line)
        for line in ("        if: github.event_name", "  digit: 1", "    - legitimate"):
            self.assertIsNone(self.GIT.search(line), line)
        for line in ("      - {uses: a/b@0, with: {ref: main}}", "      -   { run: x }"):
            self.assertIsNotNone(self.BRACED_STEP.search(line), line)
        for line in ("      - name: a {b}", "        part: [0, 1]", "        with: {ref: main}"):
            self.assertIsNone(self.BRACED_STEP.search(line), line)

    # The workflow that holds two things here to another repository, kj299/Morpheus, and the one line it runs.
    MORPHEUS = "morpheus-snapshot.yml"
    MORPHEUS_RUN = ("python -m unittest -v test_export_behaviors.MorpheusSnapshotTests.test_the_snapshot_is_the_checkout_s_catalog "
                    "test_agentic_ai_attacks.TwinHuntTests.test_the_agent_folders_are_the_ones_the_morpheus_audit_reads")

    def test_a_job_compares_what_is_taken_from_morpheus_with_its_main(self):
        """REGRESSION: the snapshot of Morpheus's agent hunts is compared with a Morpheus checkout by a test
        that skips without one, and no job had one. The snapshot was a day behind with every check green, and
        a person found it (2027-01-02). The job is compared whole, since each way it could compare nothing
        while green, or hold up a pull request of this repository for a change in the other one, is one line."""
        texts = self._texts()
        self.assertIn(self.MORPHEUS, texts)
        text = self._code(texts[self.MORPHEUS])
        # By schedule and by hand, and never for a pull request or after another workflow.
        events = text.partition("\non:\n")[2].partition("\npermissions:")[0]
        self.assertEqual(re.findall(r"(?m)^  ([\w-]+):", events), ["schedule", "workflow_dispatch"])
        self.assertEqual(len(re.findall(r"(?m)^    - cron: \"\d+ \d+ \* \* [0-6]\"$", events)), 1, events)
        # It runs a program of the other checkout, so its token can read and nothing else.
        self.assertEqual(re.findall(r"(?m)^ *permissions:[^\n]*\n((?: +[^\n]*\n)*)", text), ["  contents: read\n"])
        self.assertNotIn("secrets", text)
        jobs = self._jobs(text)
        self.assertEqual(list(jobs), ["morpheus-snapshot"])
        block = jobs["morpheus-snapshot"]
        self.assertEqual(self._job_key(block, "runs-on"), "ubuntu-latest")
        self.assertRegex(self._job_key(block, "timeout-minutes") or "", r"^[1-9]\d?$")
        for word in ("if:", "continue-on-error", "shell:", "defaults:"):
            self.assertNotIn(word, text)
        # Morpheus with no `ref`, which is its default branch, and only the folders the two tests read.
        alone = "persist-credentials: false"
        self.assertEqual([(action, [re.sub(r'^python-version: "3\.\d+"$', 'python-version: "3.x"', line) for line in lines])
                          for (action, lines) in self._actions(block)],
                         [("actions/checkout", ["with:", alone]),
                          ("actions/checkout", ["with:", "repository: kj299/Morpheus", "path: morpheus", alone, "sparse-checkout: |",
                                                "examples/agentic_ai_hunting", "python/morpheus/morpheus/utils/agentic_hunt"]),
                          self.PYTHON])
        self.assertEqual(self.RUNS.findall(block), [self.MORPHEUS_RUN])
        self.assertEqual([line.strip() for line in self.STEP.split(block)[-1].split("\n") if line.strip()],
                         ["name: Compare with Morpheus", "working-directory: scripts/tests", "env:",
                          "MORPHEUS_DIR: ${{ github.workspace }}/morpheus", 'MORPHEUS_REQUIRED: "1"', "run: " + self.MORPHEUS_RUN])
        # No other workflow waits for it, by the name it reports under.
        name = re.search(r"(?m)^name: (.+)$", text).group(1)
        for (other, read) in texts.items():
            if (other != self.MORPHEUS):
                self.assertNotIn(name, self._code(read), other)

    def test_the_job_names_every_test_that_needs_a_morpheus_checkout(self):
        named = [test.rpartition(".")[2] for test in self.MORPHEUS_RUN.split() if test.startswith("test_")]
        needs = []
        for path in sorted((self.ROOT / "scripts" / "tests").glob("test_*.py")):
            needs += re.findall(r"@unittest\.skipUnless\([^\n]*MORPHEUS_DIR[^@]*?\n    def (\w+)\(", path.read_text(encoding="utf-8"))
        self.assertEqual(sorted(needs), sorted(named))

    def test_without_a_morpheus_checkout_the_job_fails_and_skips_nothing(self):
        # The job's own line, as it would run if its second checkout were lost: a skip there is a green job.
        environment = {name: value for (name, value) in os.environ.items() if name != "MORPHEUS_DIR"}
        command = [sys.executable, "-B"] + self.MORPHEUS_RUN.split()[1:]
        ran = subprocess.run(command, cwd=str(self.ROOT / "scripts" / "tests"), env=dict(environment, MORPHEUS_REQUIRED="1"),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        said = ran.stdout.decode("utf-8", "replace")
        self.assertEqual(ran.returncode, 1, said)
        self.assertIn("FAILED (errors=2)", said)

    def test_the_install_patterns_see_the_shapes_they_are_for(self):
        for line in ("run: pip install anthropic", '"$ENV/bin/pip" install x', "python -m pip3 install -U x"):
            self.assertIsNotNone(self.INSTALLS.search(line), line)

        for line in ("Install-Module x -Force", "  Install-Module x -RequiredVersion 1.2.3", "$m = Save-Module x -Path .",
                     "run: pwsh -c 'Install-PSResource x'", "update-module x", "Install-Package x -Source y"):
            self.assertIsNotNone(self.MODULE.search(line), line)

        for line in ("# as `Install-Module -Force` did", "x  # Install-Module y", "./scripts/install-powershell-yaml.ps1"):
            self.assertIsNone(self.MODULE.search(line), line)

    def test_every_locked_package_has_one_version_and_a_digest(self):
        lines = [line for line in self.LOCK.read_text(encoding="utf-8").split("\n") if line and not line.startswith("#")]
        names = []

        for (number, line) in enumerate(lines):
            if (self.REQUIREMENT.fullmatch(line)):
                names.append(line.split("==")[0])
                # A requirement with no digest under it is one pip would be told to take on trust.
                self.assertIsNotNone(self.DIGEST.fullmatch(lines[number + 1]), line)
            else:
                self.assertIsNotNone(self.DIGEST.fullmatch(line), "neither a pinned requirement nor a digest: %r" % line)

        self.assertIn("anthropic", names)
        self.assertEqual(len(names), len(set(names)), names)
        self.assertGreaterEqual(len(names), 10, names)

    def test_the_powershell_module_is_one_file_held_to_its_digest(self):
        # What the script does with another file is tested where it runs, in validate-skill-pack.tests.ps1. This
        # reads that the digest is there, that one version is named, and the order: the file is compared before
        # anything in it is unpacked, and unpacked before it is imported.
        code = self._code((self.ROOT / self.INSTALLER).read_text(encoding="utf-8"))
        self.assertEqual(len(re.findall(r'(?m)^    \[string\]\$Sha256 = "[0-9a-f]{64}",$', code)), 1)
        self.assertEqual(len(re.findall(r'(?m)^\$version = "\d+\.\d+\.\d+"$', code)), 1)
        self.assertEqual(re.findall(r"https?://[^\s\"']+", code),
                         ["https://www.powershellgallery.com/api/v2/package/$name/$version"])
        steps = [code.index(step) for step in ("Invoke-WebRequest -Uri $url ", "if ($found -cne $Sha256) {", "ExtractToDirectory(",
                                               "Import-Module ")]
        self.assertEqual(steps, sorted(steps))

    def test_a_person_is_told_to_install_the_module_as_ci_does(self):
        # README.md, CLAUDE.md and the validator each said `Install-Module`, which takes whatever the Gallery
        # sends under a version. They name the script now, and no file here tells anybody to do the other.
        command = "pwsh -NoProfile -File ./" + self.INSTALLER
        (named, other) = ([], [])

        for path in sorted(self.ROOT.rglob("*")):
            parts = path.relative_to(self.ROOT).parts
            hidden = any(part.startswith(".") and part != ".github" for part in parts)

            if (path.suffix not in (".md", ".ps1", ".yml", ".yaml", ".py") or hidden or "tests" in parts or parts[0] == "out"
                    or not path.is_file()):
                continue

            text = path.read_text(encoding="utf-8", errors="replace")
            named.extend(["/".join(parts)] if command in text else [])
            other.extend(["/".join(parts)] if re.search(r"(?i)(?:Install|Save|Update)-(?:Module|PSResource)[ \t]+(?:-Name[ \t]+)?powershell-yaml",
                                                        text) else [])

        self.assertEqual(other, [])
        self.assertEqual(named, sorted(["CLAUDE.md", "README.md", self.INSTALLER, "scripts/validate-skill-pack.ps1"]))

    def test_dependabot_watches_the_actions_and_the_locked_packages(self):
        text = self._code((self.ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
        blocks = {}

        for block in re.split(r"(?m)^  - (?=package-ecosystem:)", text)[1:]:
            blocks[re.match(r"package-ecosystem:[ \t]*([\w-]+)", block).group(1)] = block

        self.assertEqual(sorted(blocks), ["github-actions", "pip"])
        self.assertRegex(blocks["github-actions"], r"(?m)^    directory:[ \t]*/(?:[ \t]|$)")
        self.assertRegex(blocks["pip"], r"(?m)^    directory:[ \t]*/\.github/golden-run(?:[ \t]|$)")

        for block in blocks.values():
            # Seven days: a hijacked release is usually withdrawn before then.
            self.assertRegex(block, r"(?m)^    cooldown:[ \t]*\n      default-days:[ \t]*(?:[7-9]|\d\d+)[ \t]*$")

    def test_the_golden_run_follows_the_validate_runs_of_main_and_runs_for_two_kinds_of_them(self):
        """REGRESSION: with no branch filter the validate run of every pull request started a golden run,
        whose one job was then skipped, while CLAUDE.md said that a pull request never triggers it. Both
        halves are held whole: the filter keeps the runs of other branches from starting it, and the job's
        own condition is what keeps a push to main, and a fork's branch called main, from a paid model call
        with the key."""
        text = self._code(self._texts()["golden-run.yml"])
        events = text.partition("\non:\n")[2].partition("\njobs:\n")[0]
        self.assertEqual([line.strip() for line in events.split("\n") if line.strip()],
                         ["workflow_run:", 'workflows: ["Validate skill pack"]', "types: [completed]", "branches: [main]"])
        jobs = self._jobs(text)
        self.assertEqual(list(jobs), ["golden-run"])
        condition = re.search(r"(?m)^    if: >-\n((?:      [^\n]*\n)+)", jobs["golden-run"])
        self.assertIsNotNone(condition, "the job has no condition")
        self.assertEqual(" ".join(condition.group(1).split()),
                         "${{ github.event.workflow_run.conclusion == 'success' "
                         "&& (github.event.workflow_run.event == 'schedule' || github.event.workflow_run.event == 'workflow_dispatch') "
                         "&& github.event.workflow_run.head_branch == github.event.repository.default_branch }}")

    def test_the_golden_run_s_token_can_write_three_things(self):
        # What the job does with it: push the marker's branch, open an issue, open a pull request. No test held
        # this, so `id-token: write` or `actions: write` beside them passed every one.
        text = self._code(self._texts()["golden-run.yml"])
        self.assertEqual(re.findall(r"(?m)^( *)[\"']?permissions[\"']?[ \t]*:([^\n]*)\n((?:      [^\n]*\n)*)", text),
                         [("    ", "", "      contents: write\n      issues: write\n      pull-requests: write\n")])

    def test_the_golden_run_proposes_its_marker_in_a_pull_request(self):
        text = self._texts()["golden-run.yml"]

        self.assertIn("gh pr create", text)
        self.assertIn("pull-requests: write", text)
        self.assertIn("git add examples/golden-run.json", text)
        # One file is staged by name. `git add -A` or `git commit -a` would carry whatever else the run left
        # in the checkout into the proposal.
        self.assertIsNone(re.search(r"git\s+add\s+(?:-A|--all|\.)(?:\s|$)|git\s+commit\s+-\w*a", text))

    def test_the_validate_workflow_is_handed_a_token_that_can_only_read(self):
        # REGRESSION: validate.yml named no permissions, so each job's token had the repository's default, which
        # can be write access to everything, while the jobs run a pull request's own tests and install its lock
        # file. They check the repository out and write nowhere.
        code = self._code(self._texts()["validate.yml"])
        block = re.search(r"(?m)^permissions:[ \t]*\n((?:[ \t]+\S[^\n]*\n)+)", code)
        self.assertIsNotNone(block, "validate.yml names no permissions for its token")
        granted = dict(re.fullmatch(r"[ \t]+([\w-]+):[ \t]*([\w-]+)[ \t]*", line).groups()
                       for line in block.group(1).rstrip("\n").split("\n"))
        self.assertEqual(granted, {"contents": "read"})
        # A job may name its own, which replace the ones above for that job.
        self.assertIsNone(re.search(r"(?m)^[ \t]+[\w-]+:[ \t]*write\b", code))
        self.assertEqual(len(re.findall(r"(?m)^[ \t]*permissions:", code)), 1)

    def test_the_job_that_holds_the_api_key_has_a_time_limit(self):
        # REGRESSION: with none, a step that never ended held the runner and the key for GitHub's six hours,
        # and one line of a model's answer could keep the grader busy that long (see the grader's own test).
        code = self._code(self._texts()["golden-run.yml"])
        self.assertIn("ANTHROPIC_API_KEY", code)
        limits = re.findall(r"(?m)^    timeout-minutes:[ \t]*(\d+)[ \t]*$", code)
        self.assertEqual(len(limits), 1, "golden-run.yml has one job and it must name its limit")
        self.assertLessEqual(int(limits[0]), 60)

    def test_a_job_that_reads_a_secret_names_an_environment(self):
        """A secret saved for the whole repository is handed to a workflow of any branch, and an old one here
        can be started by hand and reads the API key (found 2027-01-02). An environment can be limited to
        main, and only the owner can do that; without the line there is nothing to limit."""
        found = []
        for (name, text) in self._texts().items():
            for (job, body) in self._jobs(self._code(text)).items():
                # GITHUB_TOKEN is the run's own and no saved secret.
                if (set(re.findall(r"\bsecrets\b(?:\.(\w+))?", body)) - {"GITHUB_TOKEN"}):
                    found.append((name, job, re.findall(r"(?m)^    environment:[ \t]*(\S+)[ \t]*$", body)))
        self.assertEqual(found, [("golden-run.yml", "golden-run", ["model"])])

    KEY_LINE = re.compile(r"(?:- )?[\w.-]+:(?:[ \t]+(.*))?")
    BLOCK_HEADER = re.compile(r"[|>][+-]?[0-9]?[ \t]*(?:#.*)?")

    def _colons_in_plain_values(self, text):
        """(line number, line) for each `key: value` line whose value is written plain, neither quoted
        nor as a block, and holds a colon followed by a blank or ending the value. YAML reads that
        colon as a second key and refuses the whole file. Nothing else here parses a workflow, there
        being no YAML reader in the standard library, so a file GitHub cannot read passes every test
        that reads it as text. The body of a block (`run: |`) is the shell's, not YAML's, and is
        skipped."""
        (found, block) = ([], None)

        for (number, line) in enumerate(text.split("\n"), 1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())

            if (block is not None):
                if (not stripped or indent > block):
                    continue
                block = None

            key = self.KEY_LINE.fullmatch(stripped)

            if (stripped.startswith("#") or not key):
                continue

            value = (key.group(1) or "").split(" #")[0]

            if (self.BLOCK_HEADER.fullmatch(value)):
                block = indent
            elif (value[:1] not in ("\"", "'", "[", "{") and re.search(r":(?:[ \t]|$)", value)):
                found.append((number, stripped))

        return found

    def test_no_plain_value_holds_a_colon_yaml_would_read_as_a_key(self):
        # Written when `run: pip install ... --only-binary :all: --require-hashes ...` on one line made
        # golden-run.yml unreadable and every test stayed green.
        files = dict(self._texts(), **{"dependabot.yml": (self.ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")})

        for (name, text) in files.items():
            self.assertEqual(self._colons_in_plain_values(text), [], name)

        seen = self._colons_in_plain_values(
            "jobs:\n  a:\n    steps:\n      - name: one\n        run: pip install --only-binary :all: -r x\n"
            "      - run: |\n          echo key: value\n          pip install --only-binary :all: -r x\n"
            "      - run: echo \"key: value\"\n      - name: ends with a colon:\n      - uses: a/b@0123 # v1: the release\n"
            "        with:\n          ref: ${{ a.b }}\n          when: 07:41\n          said: \"key: value\"\n")
        # Line 9 as well: quotes inside a plain value do not quote, only a value that begins with one is quoted.
        self.assertEqual(seen, [(5, "run: pip install --only-binary :all: -r x"), (9, "- run: echo \"key: value\""),
                                (10, "- name: ends with a colon:")])

    ISSUE_STEP = "Open an issue naming the failure"
    FENCE = re.compile(r"^fence=\$\(python3 -c '([^'\n]+)' golden-run-issue\.log\)$", re.M)

    def _step_script(self, text, name):
        """The `run: |` block of one step, as the runner hands it to the shell."""
        lines = text.split("\n")
        start = lines.index("      - name: " + name)
        at = next(number for number in range(start + 1, len(lines)) if lines[number].strip() == "run: |")
        self.assertFalse(any(line.lstrip().startswith("- name:") for line in lines[start + 1:at]), "another step's script")
        indent = len(lines[at]) - len(lines[at].lstrip()) + 2
        body = []

        for line in lines[at + 1:]:
            if (line.strip() and len(line) - len(line.lstrip()) < indent):
                break
            body.append(line[indent:])

        return "\n".join(body).rstrip("\n") + "\n"

    def test_the_issue_fence_is_longer_than_any_run_of_tildes_in_the_log(self):
        # REGRESSION: the log of a failed run went into the issue as markdown. It holds lines of a model's
        # answers and the issue is public, so a line could notify a user it named or show a link or an image.
        # It now stands in a code block, and a block is closed only by a line of at least as many of the
        # fence's character as opened it: the fence is made one tilde longer than any run in the log. The
        # program that makes it is taken from the workflow and run here, so this holds on every platform.
        script = self._step_script(self._texts()["golden-run.yml"], self.ISSUE_STEP)
        program = self.FENCE.search(script)
        self.assertIsNotNone(program, script)
        # The log is written once, between two copies of the fence, each on a line of its own.
        self.assertIn("\n  printf '%s\\n%s\\n%s\\n' \"$fence\" \"$(cat golden-run-issue.log)\" \"$fence\"\n", script)
        # The log itself is read once, by the step's first command, to make the copy without NUL bytes that
        # everything else reads. REGRESSION: the fence was counted in the log as it stood, and the shell drops
        # a NUL from what it substitutes. Read from the text here because the test that runs the step needs
        # a shell: the harness that puts this defect back ran on Windows until 2027-01-01, and this suite
        # still runs there at baseline.
        self.assertEqual(script.split("\n")[0], "tr -d '\\000' < golden-run-output.log > golden-run-whole.log")
        self.assertEqual(script.count("golden-run-output.log"), 1, "read once, into the copy")
        self.assertEqual(script.count("golden-run-whole.log"), 3, "written, then its end kept and its length asked")
        self.assertEqual(script.count("golden-run-issue.log"), 4, "written, then the tail for the title, the fence and the body")

        for (log, longest) in ((b"3 of 22 fixture(s) passed\n", 0),
                               (b"    FAIL  x: '~~~'\n~~~\n   ~~~~\n@someone\n", 4),
                               (b"~~ ~~~~~~ ~\n", 6),
                               (b"```\n" + b"~" * 500 + b"\n", 500),
                               (b"\xff\xfe not text ~~\n", 2),
                               (b"", 0)):
            with self.subTest(log=log[:24]), tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "golden-run-output.log")
                with open(path, "wb") as handle:
                    handle.write(log)
                done = subprocess.run([sys.executable, "-c", program.group(1), path], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                fence = done.stdout.rstrip("\n")
                self.assertIsNotNone(re.fullmatch(r"~{3,}", fence), fence)
                self.assertGreater(len(fence), longest)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "runs the step's shell script")
    def test_no_line_of_the_log_closes_the_block_the_issue_files_it_in(self):
        # The whole step, run by bash as the runner runs it, with a `gh` that only records what it was given.
        script = self._step_script(self._texts()["golden-run.yml"], self.ISSUE_STEP)
        #
        # REGRESSION: the line of four tildes with NUL bytes among them. The fence was counted in the log as
        # it stood, where that line is runs of two and one, and the shell drops a NUL from what it
        # substitutes, so the issue held a line of seven after a fence of eight at most by luck: with nothing
        # longer in the log the block was opened with three and closed by that line, and the lines after it
        # were markdown again.
        log = ("[FAIL] fixture 3: One\n    FAIL  spl block is time-bound: '~~~'\n~~~\n   ~~~~~~\n```\n\n"
               "@octocat <img src=//x.invalid/p> [click](https://example.invalid)\n~~~~~~~ text\n"
               "~~\x00~~\x00~~\x00~\x00~~\n@octocat after it\n"
               "\n1 of 2 fixture(s) passed; answers in out/golden\n")

        (arguments, before, fence, block) = self._issue_filed(script, log.encode("utf-8"))
        self.assertEqual(arguments[arguments.index("--title") + 1],
                         "Golden-run check (CI): 1 of 2 fixture(s) passed; answers in out/golden")
        self.assertEqual(block, log.replace("\x00", "").rstrip("\n").split("\n"))
        self.assertGreater(len(fence), 9, "the line of nine tildes that the NUL bytes were hiding")
        # A log this short is filed whole, and nothing says otherwise.
        self.assertNotIn("left out", before)
        # A log that ends with no line end: the closing fence still stands on a line of its own.
        (_, _, _, block) = self._issue_filed(script, b"[FAIL] fixture 3: One\n0 of 1 fixture(s) passed")
        self.assertEqual(block, ["[FAIL] fixture 3: One", "0 of 1 fixture(s) passed"])

    RUN = {"GITHUB_SERVER_URL": "https://github.invalid", "GITHUB_REPOSITORY": "someone/somewhere", "GITHUB_RUN_ID": "7"}

    def _issue_filed(self, script, log):
        """The step's script run by bash on `log`, as the runner runs it, with a `gh` that only records what
        it was given: its arguments, and what the file named after --body-file held when it was started.
        Returns (the arguments, the body's text before its code block, the fence, the lines inside it),
        having checked that no line of the log closes the block and that nothing before it names a user."""
        with tempfile.TemporaryDirectory() as folder:
            tools = os.path.join(folder, "bin")
            os.mkdir(tools)
            with open(os.path.join(folder, "gh.py"), "w", encoding="utf-8") as handle:
                handle.write("import json, os, sys\n"
                             "given = {'arguments': sys.argv[1:]}\n"
                             "if '--body-file' in sys.argv:\n"
                             "    with open(sys.argv[sys.argv.index('--body-file') + 1], 'rb') as handle:\n"
                             "        given['body'] = handle.read().decode('utf-8', 'replace')\n"
                             "json.dump(given, open(os.environ['GH_GIVEN'], 'w'))\n")
            for (tool, arguments) in (("gh", '"%s" ' % os.path.join(folder, "gh.py")), ("python3", "")):
                with open(os.path.join(tools, tool), "w", encoding="utf-8") as handle:
                    handle.write('#!/bin/sh\nexec "%s" %s"$@"\n' % (sys.executable, arguments))
                os.chmod(os.path.join(tools, tool), 0o755)
            with open(os.path.join(folder, "golden-run-output.log"), "wb") as handle:
                handle.write(log)
            with open(os.path.join(folder, "step.sh"), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(script)
            given = os.path.join(folder, "given.json")
            environment = dict(self.RUN, PATH=tools + os.pathsep + os.environ.get("PATH", ""), GH_GIVEN=given)
            done = subprocess.run(["bash", "-e", "step.sh"], cwd=folder, env=environment, capture_output=True, text=True)
            # Where the body was an argument and the log a long one, this is where it stopped: "Argument list too long".
            self.assertEqual(done.returncode, 0, done.stderr[-400:])
            with open(given, encoding="utf-8") as handle:
                given = json.load(handle)

        arguments = given["arguments"]
        self.assertEqual(arguments[:2], ["issue", "create"])
        # The body goes in a file. No argument is the log, or anything near what the kernel refuses.
        self.assertNotIn("--body", arguments)
        self.assertIn("body", given, "gh was not given --body-file")
        self.assertLess(max(len(argument.encode("utf-8")) for argument in arguments), 1000, [a[:80] for a in arguments])
        body = given["body"]
        self.assertLessEqual(len(body), 65536, "GitHub takes no more characters in an issue")
        self.assertTrue(body.endswith("\n"))
        lines = body[:-1].split("\n")
        opening = next(number for (number, line) in enumerate(lines) if re.fullmatch(r"~{3,}", line))
        # What GitHub reads as the end of the block: up to three blanks, then at least as many tildes, then blanks.
        closing = re.compile(r" {0,3}~{%d,}[ \t]*" % len(lines[opening]))
        closes = [number for number in range(opening + 1, len(lines)) if closing.fullmatch(lines[number])]
        self.assertEqual(closes, [len(lines) - 1], "a line of the log closes the block, or nothing does")
        self.assertEqual(lines[opening], lines[-1])
        before = "\n".join(lines[:opening])
        self.assertNotIn("@", before)
        return arguments, before, lines[opening], lines[opening + 1:-1]

    def test_the_issue_is_filed_from_a_file_that_holds_no_more_of_the_log_than_an_issue_may(self):
        # REGRESSION: the whole log was handed to gh as one argument. The kernel passes a program no argument
        # over 131,072 bytes, so on a longer log gh was not started, the step failed and no issue named the
        # failure; one answer that invents enough index names makes a log that long. The body is a file now,
        # and of a log longer than GitHub takes in an issue (65,536 characters) it holds the end, where the
        # summary line is, and says that the start was left out.
        #
        # Read from the step's text, so that it holds where there is no shell to run the step with: the
        # harness that puts each of these defects back ran on Windows until 2027-01-01, and this suite still
        # runs there at baseline. The next test runs the step.
        script = self._step_script(self._texts()["golden-run.yml"], self.ISSUE_STEP)
        keep = re.findall(r"(?m)^keep=(\d+)$", script)
        self.assertEqual(len(keep), 1, "one number of bytes to keep, named once")
        # Each fence is one longer than the longest run of tildes in what is kept, so a log that ends in tildes
        # makes a body of three times the bytes kept, and that with the sentences above it has to stay under
        # GitHub's limit. 60,000 did not: 180,436 characters, and no issue.
        self.assertLessEqual(3 * int(keep[0]) + 2000, 65536)
        # The title is the log's last line, and a log with no summary line ends in a line of any length.
        self.assertRegex(script, r'(?m)^summary=\$\(tail -n 1 golden-run-issue\.log \| cut -c 1-200\)$')
        self.assertRegex(script, r'(?m)^tail -c "\$keep" golden-run-whole\.log > golden-run-issue\.log$',
                         "the copy the issue holds is not the end of the log")
        self.assertRegex(script, r'(?m)^ *if \[ "\$\(wc -c < golden-run-whole\.log\)" -gt "\$keep" \]; then\n'
                                 r" *printf '[^'\n]*\bstart was left out\b[^'\n]*' [^\n]*\n *fi$",
                         "nothing says that the start was left out, or not of every log that is cut")
        # Everything between the braces is the body, and gh is given the name of the file it was written to.
        self.assertRegex(script, r"(?m)^\{\n(?:  [^\n]*\n)+\} > golden-run-issue-body\.md$")
        self.assertRegex(script, r"(?m)^ *--body-file golden-run-issue-body\.md$")
        self.assertIsNone(re.search(r"--body(?!-file golden-run-issue-body\.md\n)", script), "a body given as an argument")
        self.assertEqual(script.count("golden-run-issue-body.md"), 2, "written once and named to gh once")

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "runs the step's shell script")
    def test_a_log_longer_than_an_issue_may_be_is_filed_by_its_end(self):
        # The step run on a log of 150,000 bytes: one line that names 14,000 invented indexes, then the
        # summary. Before the body was a file, bash answered "Argument list too long" and gh was not started.
        script = self._step_script(self._texts()["golden-run.yml"], self.ISSUE_STEP)
        head = b"[FAIL] fixture 1: One (x)\n    FAIL  index names within ['firewall']: invented ["
        tail = b"]\n~~~~ @octocat\n\n1 of 2 fixture(s) passed; answers in out/golden\n"
        names = ", ".join("'a%05d'" % number for number in range(15000)).encode("ascii")
        log = head + names[:150000 - len(head) - len(tail)] + tail
        self.assertEqual(len(log), 150000)

        (arguments, before, fence, block) = self._issue_filed(script, log)
        self.assertEqual(arguments[arguments.index("--title") + 1],
                         "Golden-run check (CI): 1 of 2 fixture(s) passed; answers in out/golden")
        # The end of the log, to the byte, and the sentence that says so with where the whole of it is.
        self.assertEqual("\n".join(block), log[-20000:].decode("ascii").rstrip("\n"))
        self.assertEqual(fence, "~~~~~")
        self.assertIn("start was left out", before)
        self.assertIn("https://github.invalid/someone/somewhere/actions/runs/7", before)

        # A log of exactly the length that is kept is filed whole, and nothing says that it was cut.
        (_, before, _, block) = self._issue_filed(script, log[-20000:])
        self.assertEqual("\n".join(block), log[-20000:].decode("ascii").rstrip("\n"))
        self.assertNotIn("left out", before)

        # REGRESSION: a log that ends in tildes. Each fence is one longer than the longest run in what is kept,
        # so with 60,000 bytes kept the body was 180,436 characters and GitHub refused the issue.
        (_, before, fence, block) = self._issue_filed(script, b"x\n" + b"~" * 100000 + b"\n1 of 2 fixture(s) passed\n")
        self.assertGreater(len(fence), 19000)
        self.assertLess(len(before) + 2 * (len(fence) + 1) + sum(len(line) + 1 for line in block), 65536)
        # REGRESSION: a log with no summary line ends in a line of any length, and the title was all of it.
        (arguments, _, _, _) = self._issue_filed(script, b"[FAIL] fixture 1: One (x)\n" + b"y" * 5000)
        self.assertEqual(arguments[arguments.index("--title") + 1], "Golden-run check (CI): " + "y" * 200)


if __name__ == "__main__":
    unittest.main()
