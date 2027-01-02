#!/usr/bin/env python3
"""Mutation-check the repo's own test suites and the validator's checks.

    python3 scripts/tests/mutation-check.py

[A] is the baseline: every suite and the validator pass unmutated. It is run
again after the mutations, by each process that ran any, because a mutation
reads CAUGHT when a suite is red and the suites must still be green without
one. Then four sections, all run against a scratch copy so the working tree is
never touched:

  [B] UNIT MUTATIONS - for each REGRESSION test, and for the checks of the
      grader, the exporters, the startup guard and the detection assets,
      reintroduce the bug and assert the suite goes red. A test that stays green
      when its bug returns proves nothing, and this repo has shipped several
      of those.

  [C] VALIDATOR CHECKS - the unit suite dot-sources the validator with
      -FunctionsOnly, which returns before any check executes, so the checks
      written in its body have no unit coverage and nothing there proves the
      others are called. Break the repo in the specific way each check exists to catch and assert the validator reports it. Two real holes
      were found in exactly this untested region.

  [D] ENVIRONMENT - conditions CI sees that a Linux dev box does not: a CRLF
      checkout, a UTF-8 BOM, a UTF-16 file, a wildcard filename, a relative
      -Root, and runtime.

  [E] CHECK COVERAGE - every message the validator can report is reached by a
      mutation above, or is listed with the reason it is not.

Exit 0 means every mutation was caught. Add a case here whenever you add a
REGRESSION test; see NOT_MUTATABLE for the ones that deliberately have none.

With no argument every section runs, one mutation after another. Five arguments
share the work out, and none changes what a mutation is or how it is judged:

    --part I/K      [A], then the mutations of [B] and [C] whose place in the
                    order they are registered in, counted from 0, leaves I when
                    divided by K, then [E]. Every mutation is in exactly one of
                    the K parts. A part ends by counting what it ran against
                    what that rule gives it and fails on any difference, and
                    [E] is held over everything registered, whichever part runs
                    it. [D] is not run by a part.
    --environment   [A] and [D], and nothing else.
    --jobs N        run the mutations in N processes, each with a scratch copy
                    of its own; `auto` is one for each core os.cpu_count()
                    reports. The results are printed in the registered order.
    --powershell    leave out every mutation that is not judged by running
                    PowerShell. That leaves two groups: the mutations of the
                    repository that the validator must report (section [C]:
                    the checks and the freshness notices), and the mutations
                    of the validator's own code and its module's installer
                    that the PowerShell suite must catch. What judges a
                    mutation is recorded on it when it is registered (its
                    judge), so the choice is a rule and not a list of labels.
                    With --part the rule is the same one, a place's
                    remainder, so part I of K of these mutations is these
                    mutations of part I of K, and the K restricted parts hold
                    each of them once. The run says how many of each group are
                    registered and how many it owes, the count of what ran is
                    held against that, [E] is still held over everything
                    registered, and a restricted run fails before it runs
                    anything when it owes nothing or when a group that is
                    registered is not in its choice at all: it would have
                    nothing to be wrong about.
    --list          print every registered mutation (place, part, section,
                    kind, judge, label) and run nothing; with --part, that
                    part's, and with --powershell, the ones PowerShell judges.

CI runs the K parts as K jobs on Linux, the K parts again with --powershell on
Windows, and --environment on both (see .github/workflows/validate.yml).
The validator and its suite run on both platforms in CI (as steps of their own
in the Windows job, and in the baseline of every run of this script), and only
a run of the mutations they judge on Windows shows that each of the
validator's checks fires there and that its tests catch what they are for
there.
All K parts and --environment together are one run with no argument. A
mutation added to the end of a list is in the part its place gives it; nothing
else has to be told about it.
"""
from __future__ import annotations

import argparse
import atexit
import contextlib
import hashlib
import io
import json
import os
import queue
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# The scratch copy. mkdtemp makes a directory under a name nobody can predict, which only this
# user can enter, and the copy is a folder inside it, so nobody else can put anything where the
# copy goes, before a run or during one. Until 2027-01-01 the copy stood at one fixed name
# straight under the shared temporary directory. On a machine with other users, anyone could
# put a link at that name first, and _rmtree below, on meeting a link it cannot remove, changed
# the mode of whatever the link pointed to. Two runs at once also shared that one folder; each
# now has its own, whether or not TMPDIR differs between them. It is removed when the run ends,
# however it ends (see _remove_scratch).
_SCRATCH = tempfile.mkdtemp(prefix="siem-fun-mutation-check-")
WORK = os.path.join(_SCRATCH, "repo")
SRC = "splunk-data-dictionary-builder/scripts/build_splunk_dictionary.py"
TESTS_PY = "splunk-data-dictionary-builder/tests/test_build_splunk_dictionary.py"
VAL = "scripts/validate-skill-pack.ps1"
BT = chr(96) * 3

fails: list[str] = []

# A mutation runs the modules under scripts/tests one after another until one is
# red, so most of them many times in a run. The WAF engine suites start two web
# servers and take half a minute where the engines are installed, and they are
# not what any mutation here is aimed at: the static tests in the same file are.
os.environ["WAF_ENGINES_SKIP"] = "1"

# Tests that cannot be mutation-checked, and why. Listed so the gap is explicit
# rather than looking like an oversight.
NOT_MUTATABLE = {
    "the engine suites of test_waf_engines.py":
        "they need Apache, nginx, the Core Rule Set and tclsh, which the CI jobs "
        "this harness runs in do not install, so they are skipped here (see "
        "WAF_ENGINES_SKIP above). WAF_MUTS below mutates the rule file against the "
        "static tests of the same module, which need no engine. The engine suites "
        "were mutation-checked by hand, each rule defect put back in turn; the "
        "list and the result are in QUERY_SKILL_PLAN.md",
    "tolerates YAML shapes the old regex parser rejected":
        "asserts ConvertFrom-Yaml's own behaviour; there is no repo code to break",
    "returns null for a non-dictionary value":
        "the IDictionary guard can be removed without any current caller passing a "
        "non-dictionary, so no mutation makes it fail (kept as documentation)",
    "a reader of shared-rule-cases.json that asserts nothing":
        "deleting an assertion makes a suite PASS, and every mutation here asserts "
        "a suite goes RED, so no mutation can catch a reader that parses the corpus "
        "and then compares nothing. The corpus is instead proved load-bearing by "
        "gutting its case lists, which the readers' non-empty guards catch, and the "
        "RULES it covers are proved by mutating the two tools themselves",
}


# The commands sh() ran since the baseline began, with what each said, for a red baseline to show.
_commands: list = []


def sh(cmd: str, cwd: str = WORK) -> subprocess.CompletedProcess:
    # What a command printed is read in the machine's own encoding, as it always was: UTF-8 on
    # Linux, and on the Windows runner a code page of one byte a character in which five bytes
    # are no character at all. A byte that cannot be read is kept as \xNN. Read strictly, it
    # raised from inside subprocess.run, and the mutation that was being judged ended the run.
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, errors="backslashreplace", cwd=cwd)
    if len(_commands) < 64:
        _commands.append((cmd, result))
    return result


PY_EXE = f'"{sys.executable}"'


def unittest_green(stderr: str) -> bool:
    """True when unittest's verdict line says every test that ran passed.

    The line is "OK", or "OK (skipped=N)" when a suite skipped something. The
    WAF engine tests skip wherever Apache, nginx and tclsh are not installed,
    which includes the CI jobs this harness runs in; reading only a
    bare trailing "OK" would call that a failure, and then every mutation
    below would be CAUGHT by a suite that was never green to begin with.
    """
    lines = stderr.strip().splitlines()
    return bool(lines) and re.fullmatch(r"OK(?: \(skipped=\d+\))?", lines[-1]) is not None


def py_suite(path: str | None = None) -> str:
    r = sh(f"{PY_EXE} -m unittest discover -s splunk-data-dictionary-builder/tests")
    return "OK" if unittest_green(r.stderr) else "FAILED"


GRADER = "scripts/grade_golden_output.py"

# The modules under scripts/tests, smallest file first as a rough proxy for
# cheapest. grader_suite runs them one after another and stops at the first red
# one, and a mutation is CAUGHT when there is one. It leaves out one module,
# test_mutation_setups.py, or runs only its HarnessTests: see SETUP_MODULE below
# for why. Running the whole directory once per mutation cost about 2 s on
# Linux and several times that on the Windows runner, where the mutations ran
# until 2027-01-01, across some 400 mutations, while most mutations are caught
# by the one module that names the file they break. A wrong guess about which
# module that is costs time, never a catch.
SCRIPT_TESTS_DIR = os.path.join(REPO, "scripts", "tests")
SCRIPT_TEST_MODULES = sorted(
    (f for f in os.listdir(SCRIPT_TESTS_DIR) if f.startswith("test_") and f.endswith(".py")),
    key=lambda f: os.path.getsize(os.path.join(SCRIPT_TESTS_DIR, f)))
_MODULE_TEXT = {f: open(os.path.join(SCRIPT_TESTS_DIR, f), encoding="utf-8").read()
                for f in SCRIPT_TEST_MODULES}


def _modules_for(path: str | None) -> list[str]:
    """Every test module, those that name the mutated file first."""
    if not path:
        return list(SCRIPT_TEST_MODULES)
    name = os.path.basename(path)
    stem = os.path.splitext(name)[0]
    named = [m for m in SCRIPT_TEST_MODULES if name in _MODULE_TEXT[m] or stem in _MODULE_TEXT[m]]
    return named + [m for m in SCRIPT_TEST_MODULES if m not in named]


# The harness's own reader, and the harness's own path. test_mutation_setups.py counts each
# mutation's text in its file, and a mutation that has just been applied has taken its text
# out of that file: the count is red on every text mutation, whatever the tests of the
# mutated file do. With it in the suite no mutation run by grader_suite could be MISSED, and
# from 2026-12-24, when the module was added, to 2027-01-01 none could. The whole module is
# run at the baseline. For a mutation of the harness only its HarnessTests are run, which are
# the tests of the harness's code: the count is red on a mutation of the harness as on any
# other. The one mutation aimed at the count itself is run by count_suite.
SETUP_MODULE = "test_mutation_setups.py"
HARNESS_FILE = "scripts/tests/mutation-check.py"

# The behavior list is written from the files of this folder, and test_export_behaviors.py
# holds the committed list to what those files give. A mutation of one of them therefore made
# that comparison red whatever it broke: it was red on 185 of 329 mutations, and for 176 of
# them it was where the run stopped, before the test of the mutated query was reached. None
# was hiding a miss when that was found (every module was run on every mutation), and none
# can now: the list is written again in the scratch copy first, as somebody who changed a
# query and regenerated the list would have left it, so what is left to catch the mutation is
# a test of what was mutated. A mutation of the list itself, or of the exporter, is left as
# it is: there the comparison is the test.
#
# A mutation made by a function names no file, and six of the fourteen change a hunt or a rule.
# Until 2027-01-01 the list was left stale under those, and each stopped at the comparison, so
# the list is written again for a mutation that names no file too; where it changed none of
# these files, that writes the list as it stands. Never at the baseline, which tests the tree
# as it was committed: a stale list there is what the comparison is for.
LIST_EXPORTER = "scripts/export_behaviors.py"
EXPORTED_FROM = "examples/agentic-ai-attacks/"
EXPORTED_TO = ("examples/agentic-ai-attacks/behaviors.csv", "examples/agentic-ai-attacks/behaviors.json")


def grader_suite(path: str | None = None, baseline: bool = False) -> str:
    if not baseline and (path is None or (path.startswith(EXPORTED_FROM) and path not in EXPORTED_TO)):
        # A mutation the exporter refuses leaves the list as it was, and the comparison red.
        sh(f"{PY_EXE} {LIST_EXPORTER} --write")
    # -f stops a module at its first failure: one red test is the whole verdict.
    for module in _modules_for(path):
        only = ""
        if module == SETUP_MODULE and not baseline:
            if path != HARNESS_FILE:
                continue
            only = " -k HarnessTests"
        r = sh(f'{PY_EXE} -m unittest discover -f -s scripts/tests -p "{module}"{only}')
        if not unittest_green(r.stderr):
            return "FAILED"
    return "OK"


def count_suite(path: str | None = None) -> str:
    """The count of every mutation's text and nothing else: for the mutation that is aimed at it."""
    r = sh(f'{PY_EXE} -m unittest discover -f -s scripts/tests -p "{SETUP_MODULE}" -k MutationSetupTests')
    return "OK" if unittest_green(r.stderr) else "FAILED"


def ps_suite(path: str | None = None) -> str:
    r = sh("pwsh -NoProfile -File ./scripts/tests/validate-skill-pack.tests.ps1")
    for line in r.stdout.splitlines():
        if "passed," in line:
            return line.strip()
    return "<none>"


def validator() -> str:
    r = sh(f"pwsh -NoProfile -File ./{VAL}")
    return "PASSED" if "validation passed" in r.stdout else "FAILED"


def validator_output() -> str:
    return sh(f"pwsh -NoProfile -File ./{VAL}").stdout


class Judge:
    """What decides whether a mutation was caught, and whether deciding it runs PowerShell.

    Recorded on a mutation when it is registered (Mutation.judge, Mutation.powershell), from the
    suite the registration names or, for a check and a notice, from the validator. Nothing works
    it out afterwards from a label or from the list a mutation stands in. The validator and its
    own suite are PowerShell, and in CI they run on Windows as well as on Linux: a run of the
    mutations they judge (--powershell) is what shows on Windows that each is caught there too.
    """

    def __init__(self, name: str, powershell: bool) -> None:
        (self.name, self.powershell) = (name, powershell)


# The validator itself, run over a repository broken in one way: what check_mutation and
# check_notice register.
VALIDATOR_JUDGE = Judge("validator", True)
# The suite a unit mutation names. A suite that is not listed here registers nothing: the line
# that names it raises, so a new suite cannot be added without saying whether it runs PowerShell.
SUITE_JUDGES = {
    ps_suite: Judge("powershell-suite", True),
    py_suite: Judge("builder-suite", False),
    grader_suite: Judge("scripts-tests", False),
    count_suite: Judge("text-count", False),
}


def judged_by(suite) -> Judge:
    """The judge that a suite is, for the registration that names the suite."""
    return SUITE_JUDGES[suite]


def edit(path: str, old: str, new: str) -> bool:
    p = os.path.join(WORK, path)
    t = open(p).read()
    if t.count(old) != 1:
        return False
    open(p, "w").write(t.replace(old, new, 1))
    return True


def _force_writable(func, path, _exc) -> None:
    """rmtree error hook: clear the read-only bit and retry.

    Git marks files under .git read-only, and on Windows a read-only file cannot
    be unlinked -- which is why the scratch directory must not be removed with
    the errors ignored.

    A link is left as it is. chmod follows a link, and what a link points to is
    not this script's to change: see _rmtree.
    """
    if not os.path.islink(path):
        os.chmod(path, stat.S_IWRITE)
    func(path)


# How long _rmtree waits after each refusal before it tries again; None is the last try.
_REMOVAL_WAITS = (0.2, 0.5, 1.0, 2.0, None)


def _rmtree(path: str) -> None:
    """Remove a tree and PROVE it is gone.

    Never silence the errors here: on Windows that left the directory in place,
    so the next copytree failed with FileExistsError several cases later, far
    from the cause.

    A link at the path is removed as a name and not followed. rmtree refuses a
    link, and the error hook above was then asked to make "it" writable, which
    changed the mode of whatever the link pointed to: with the scratch copy at
    a fixed name in a shared temporary directory, that was a directory of
    another user's choosing. The copy now stands where nobody else can put a
    link (see _SCRATCH), and a link is no longer followed wherever it stands.
    """
    if os.path.islink(path):
        os.unlink(path)
        return
    # Tried again after a wait, and given up on only at the fifth refusal. On Windows a file
    # that another program has open (a virus scanner reading what was just written, a child
    # that has not quite ended) cannot be removed, nor can the folder it is in, and the refusal
    # passes in a moment. One process at a time met that seldom enough; --jobs copies and
    # removes a tree in each of four at once. The last refusal is raised as it always was, and
    # a tree that is still there after a removal that raised nothing is an error as before.
    for wait in _REMOVAL_WAITS:
        if not os.path.exists(path):
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_force_writable)
            else:
                shutil.rmtree(path, onerror=_force_writable)
        except OSError:
            if wait is None:
                raise
        if wait is not None and os.path.exists(path):
            time.sleep(wait)
    if os.path.exists(path):
        raise RuntimeError(f"could not remove scratch directory {path}")


def _remove_scratch() -> None:
    """Remove the scratch directory when the run ends, however it ends.

    With one fixed name, a run that stopped early (a red baseline, an exception,
    Ctrl-C) left its copy for the next run to remove. The next run now has
    another name, so each run removes its own.
    """
    try:
        _rmtree(_SCRATCH)
    except (OSError, RuntimeError) as error:
        print(f"could not remove scratch directory {_SCRATCH}: {error}", file=sys.stderr)


atexit.register(_remove_scratch)


def fresh() -> None:
    """Rebuild WORK from the pristine repo.

    Not `git checkout -- .`: that restores from the INDEX, so a case that staged
    a file leaked state into the next one and made a check report the wrong
    answer.
    """
    _rmtree(WORK)
    shutil.copytree(REPO, WORK)
    # Ignored files are dropped too (caches, out/), so a tree rebuilt here and
    # one put back by reset() below are the same tree: exactly the commit.
    sh("git add -A && git -c user.email=t@t -c user.name=t commit -qm mutation-base"
       " && git clean -qfdX")


def reset() -> None:
    """Put WORK back to the commit fresh() made, without rebuilding it.

    The unit mutations change file contents and nothing else, so resetting the
    index and the tree to that commit and deleting every untracked or ignored
    file restores it; `reset --hard` restores from the COMMIT, not the index,
    which is what fresh() warns about. Copying the repo and committing it again
    for each of some 400 mutations cost minutes on the Windows runner. If the
    tree is still not exactly the commit afterwards, rebuild it rather than
    trust it. The validator sections keep fresh(): their breakers stage,
    rename and re-encode files, which this does not set out to undo.

    A git command that ended with an error has said nothing about the tree,
    and the question that is asked last answers with no lines both for a tree
    that is the commit and when it could not be asked. Until 2027-01-01 only
    its lines were read, so a tree still holding the last mutation would have
    been taken for a clean one, and the next mutation judged CAUGHT by the
    defect of the one before. On Windows git cannot replace a file that
    another program holds, and several processes now put trees back at once.
    """
    if not os.path.exists(os.path.join(WORK, ".git")):
        fresh()
        return
    put_back = sh("git reset -q --hard HEAD && git clean -qfdx")
    asked = sh("git status --porcelain --ignored")
    if put_back.returncode != 0 or asked.returncode != 0 or asked.stdout.strip():
        fresh()


def edit_pattern(path: str, pattern: str, new: str) -> bool:
    p = os.path.join(WORK, path)
    t = open(p).read()
    if len(re.findall(pattern, t, re.M)) != 1:
        return False
    open(p, "w").write(re.sub(pattern, new, t, count=1, flags=re.M))
    return True


class Mutation:
    """One registered mutation: its place in the order, what judges it, and what running it takes."""

    def __init__(self, index: int, section: str, kind: str, judge: Judge, label: str, run, expect_text: str | None = None) -> None:
        (self.index, self.section, self.kind, self.label, self.run, self.expect_text) = (index, section, kind, label, run, expect_text)
        # The judge by its name, and whether judging runs PowerShell: see Judge.
        (self.judge, self.powershell) = (judge.name, judge.powershell)


# Everything sections [B] and [C] run or print, in the order it is written below: a Mutation, or a
# line of text (a section's heading, a note). Nothing runs where it is written. A call of
# unit_mutation, check_mutation and the rest puts a mutation on these lists, and run_mutations()
# at the end of the file runs the ones this run owns. That is what lets a run take one part of
# the list (--part) or hand the list to several processes (--jobs), and lets section [E] be held
# over every mutation there is, not over the ones one run happened to reach.
SCRIPT: list = []
MUTATIONS: list[Mutation] = []
_current_section = ["B"]


def section(letter: str, heading: str) -> None:
    _current_section[0] = letter
    SCRIPT.append("\n" + heading)


def note(text: str) -> None:
    SCRIPT.append(text)


def _register(kind: str, judge: Judge, label: str, run, expect_text: str | None = None) -> None:
    MUTATIONS.append(Mutation(len(MUTATIONS), _current_section[0], kind, judge, label, run, expect_text))
    SCRIPT.append(MUTATIONS[-1])


def part_of(index: int, parts: int) -> int:
    """The part a mutation runs in: its place in the registered order, counted from 0, modulo the
    number of parts. Nothing else decides it, so anyone can say which part owns a mutation from
    --list, and a mutation added to the end of a list moves no other between parts unless a list
    above it grew too."""
    return index % parts


def share_of(total: int, part: int, parts: int, among: list[int] | None = None) -> list[int]:
    """The places part `part` of `parts` must run, out of `total` registered, by that rule.

    `among` is given by a run that leaves some mutations out (--powershell): the places that
    are left in. The rule does not change, a place goes to the part its remainder names, so the
    parts of a restricted run are the parts of a whole one with the other mutations taken out,
    and nothing is in two of them or in none.
    """
    return [index for index in (range(total) if among is None else among) if part_of(index, parts) == part]


# The mutations a run of --powershell takes: the ones whose judge runs PowerShell, which is
# recorded on each when it is registered. These are the groups there are, by the name of the judge,
# with what the run's first lines say of each. They are written here a second time on purpose:
# restriction_problems holds what the rule picked against these names, and against where a
# mutation stands in this file, so that a judge which stops being marked (or a new one that is
# marked and not named here) is refused before a leg runs a share that is short of a whole group.
POWERSHELL_GROUPS = (
    ("validator", "that the validator must report"),
    ("powershell-suite", "of the validator's own code and its module's installer that the PowerShell suite must catch"),
)
# The validator's are also the ones written under this section, whatever registered them.
VALIDATOR_SECTION = "C"


def powershell_places(mutations: list) -> list[int]:
    """The places of the mutations that are judged by running PowerShell: the rule --powershell picks with."""
    return [mutation.index for mutation in mutations if mutation.powershell]


def restriction_statement(mutations: list, among: list[int], owed: list[int]) -> str:
    """What a restricted run says before it runs anything: how many mutations of each group are
    registered, and how many of them this run owes."""
    lines = [f"PowerShell-judged mutations only: {len(among)} of the {len(mutations)} registered are judged by running PowerShell, "
             f"and this run owes {len(owed)} of them"]
    (picked, owing) = (set(among), set(owed))
    for (name, what) in POWERSHELL_GROUPS:
        group = [mutation for mutation in mutations if mutation.judge == name]
        kinds = [mutation.kind for mutation in group]
        made_of = (f" ({kinds.count('check')} checks, {kinds.count('notice')} freshness notices)" if name == "validator" else "")
        lines.append(f"  {name}: {len(group)} registered {what}{made_of}; "
                     f"{len([m for m in group if m.index in picked])} are in this choice and this run owes "
                     f"{len([m for m in group if m.index in owing])} of them")
    lines.append("  every other mutation of section [B] is left out")
    return "\n".join(lines)


def restriction_problems(mutations: list, among: list[int], owed: list[int]) -> list[str]:
    """What is wrong with a run of the PowerShell-judged mutations alone, judged before it runs
    anything and from outside the rule that picked them.

    The count of what ran (share_problems) is held against `among`, and `among` is what the rule
    picked. If the rule picked nothing, the run would owe nothing, run nothing and find nothing
    wrong with that; if it picked one group and not the other, every leg would be green with the
    other group run nowhere on Windows. So four things are asked that the rule cannot answer for
    itself. A group that has mutations registered, by the name of their judge, must have some in
    the choice. The choice must be exactly the mutations of those groups. The validator's must
    be the ones written under section [C], which is decided by where a mutation stands in this
    file and not by which function registered it. And the run must owe at least one: a part that
    none of these mutations falls in proves nothing, and the job that ran it would be green.
    """
    out = []
    picked = set(among)
    named = []
    for (name, what) in POWERSHELL_GROUPS:
        group = [mutation.index for mutation in mutations if mutation.judge == name]
        named += group
        if group and not picked.intersection(group):
            out.append(f"--powershell: {len(group)} mutations {what} are registered (judge {name}) "
                       f"and the run's choice holds none of them")
    if sorted(among) != sorted(named):
        apart = sorted(picked ^ set(named))
        out.append(f"--powershell picks {len(among)} mutations by what is recorded of their judge and the groups it names hold {len(named)}: "
                   f"places {apart[:20]} are in one and not in the other")
    written = [mutation.index for mutation in mutations if mutation.section == VALIDATOR_SECTION]
    validators = [mutation.index for mutation in mutations if mutation.index in picked and mutation.judge == "validator"]
    if validators != written:
        apart = sorted(set(validators) ^ set(written))
        out.append(f"--powershell picks {len(validators)} mutations judged by the validator and section [{VALIDATOR_SECTION}] holds {len(written)}: "
                   f"places {apart[:20]} are in one and not in the other")
    if not owed:
        out.append("--powershell: this run owes no mutation, so it would run none and call that all of them caught")
    return out


def share_problems(total: int, part: int, parts: int, ran: list[int], among: list[int] | None = None) -> list[str]:
    """What is wrong with the places a run says it ran, as against the places the rule gives it.

    Counted from what ran, after it ran, and not from the list the run was handed: a part that
    was handed too little, a loop that stopped early, a worker that died with mutations still
    to run and a mutation run twice all leave `ran` different from the rule's share, and each is
    a failure of the part. Without this a part that ran nothing would report that everything it
    ran was caught. `among` is as for share_of: in a restricted run a mutation of this part that
    was left out of the run, and ran all the same, is refused like one of another part.
    """
    owed = share_of(total, part, parts, among)
    theirs = "that belong to another part" if among is None else "that are not its own (another part's, or left out of this run)"
    out = []
    missing = sorted(set(owed) - set(ran))
    extra = sorted(set(ran) - set(owed))
    twice = sorted({index for index in ran if ran.count(index) > 1})
    if missing:
        out.append(f"part {part} of {parts} owes {len(owed)} mutations and did not run {len(missing)} of them: places {missing[:20]}")
    if extra:
        out.append(f"part {part} of {parts} ran {len(extra)} mutations {theirs}: places {extra[:20]}")
    if twice:
        out.append(f"part {part} of {parts} ran {len(twice)} mutations more than once: places {twice[:20]}")
    return out


def _caught_by(res: str) -> bool:
    """A unittest suite says FAILED; the PowerShell suite says how many of its tests failed."""
    return res in ("FAILED",) or (res != "<none>" and "passed," in res and not res.endswith(", 0 failed"))


def _suite_mutation(label: str, breaker, suite, path: str | None) -> str:
    """Put the tree back, break it, run the suite, and say whether the suite went red."""
    reset()
    if not breaker():
        print(f"  SETUP-FAIL     {label}")
        fails.append(f"setup: {label}")
        return "SETUP-FAIL"
    caught = _caught_by(suite(path))
    print(f"  {'CAUGHT ' if caught else '*** MISSED ***'} {label}")
    if not caught:
        fails.append(label)
    return "CAUGHT" if caught else "MISSED"


def pattern_mutation(label: str, path: str, pattern: str, new: str, suite) -> None:
    """unit_mutation for a line whose text somebody else moves: an action's commit and release, a
    package's version. Dependabot changes those, and a mutation that names today's value stops
    finding its text in the pull request that changes it, so the harness fails an update that broke
    nothing. Both of Dependabot's first pull requests here that touched such a line went red that way
    (#103 and #104, 2026-12-24). `pattern` is a regular expression, read a line at a time, that must
    match exactly once; `new` may name its groups."""
    _register("pattern", judged_by(suite), label, lambda: _suite_mutation(label, lambda: edit_pattern(path, pattern, new), suite, path))


def unit_mutation(label: str, path: str, old: str, new: str, suite) -> None:
    _register("text", judged_by(suite), label, lambda: _suite_mutation(label, lambda: edit(path, old, new), suite, path))


def function_mutation(label: str, breaker, suite) -> None:
    """unit_mutation for a defect one text replacement cannot express: two files changed together
    so that only the check under test sees a difference, or a JSON edit that must not depend on the
    numbers the file happens to hold today. The suite is told no file, so grader_suite runs every
    module in its usual order, after writing the behavior list again (see LIST_EXPORTER)."""
    _register("function", judged_by(suite), label, lambda: _suite_mutation(label, breaker, suite, None))


def _tree_fingerprint() -> str:
    """Content hash of the scratch tree, used to prove a breaker did something.

    Hashes contents, not sizes: a same-length edit (a case flip, say) leaves
    every size identical and would look like a breaker that did nothing.
    """
    h = hashlib.sha256()
    for root, dirs, files in os.walk(WORK):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            try:
                h.update(os.path.relpath(fp, WORK).encode())
                h.update(open(fp, "rb").read())
            except OSError:
                pass
    return h.hexdigest()


# Counts for the summary line. Derived, not hand-maintained: a literal here goes
# stale the moment a check is added, and the summary is the only line a reader
# skims to see how much ran.
run_counts = {"environment": 0}

# Add-Issue messages that deliberately have no mutation of their own, and why.
# Keep this small: an entry here is a check nothing proves fires.
UNMUTATED_MESSAGES = {
    "$RelativePath is missing $Description":
        "generic Assert-Contains template; every caller is covered by its own "
        "mutation (## Inputs, the frontmatter shape, the 'Do not use' clause)",
}

# Messages whose literal text is too generic to match a mutation automatically,
# mapped to the mutation that DOES cover them. Section [E] asserts each named
# mutation is registered, and that it ran if this run owns it (its own part
# fails if it did not), so this cannot become a way to wave a check through.
COVERED_BY_NAME = {
    "$($entry.Path) is missing $($entry.Section).$($entry.Key)":
        "helper missing invocation.preferred_prompt entirely",
}


TEXT_EXTENSIONS = ("md", "yaml", "yml", "json", "ps1", "py", "txt", "example")


def convert_line_endings(to_crlf: bool) -> None:
    """Rewrite every text file in the scratch tree to one line ending.

    A file that will not decode as UTF-8 is left alone: the non-ASCII mutation
    plants a byte on purpose, and rewriting it would destroy what is under test.
    Anything named .git* is skipped, including the .git-hidden left behind by the
    git-ls-files mutation, so a conversion never walks into object storage.
    """
    for root, dirs, files in os.walk(WORK):
        dirs[:] = [d for d in dirs if not d.startswith(".git")]
        for fn in files:
            if fn.rsplit(".", 1)[-1] not in TEXT_EXTENSIONS:
                continue
            path = os.path.join(root, fn)
            try:
                # newline="" reads without translation, so a CRLF checkout
                # arrives as \r\n rather than already-normalised \n.
                text = open(path, newline="").read()
            except (OSError, UnicodeDecodeError):
                continue
            text = text.replace("\r\n", "\n")
            with open(path, "w", newline=("\r\n" if to_crlf else "\n")) as fh:
                fh.write(text)


def check_mutation(label: str, breaker, expect_text: str) -> None:
    """Break the repo, then assert the validator reports it AND says why.

    Run under BOTH line endings, explicitly normalised, rather than under
    whatever the checkout happens to use. Otherwise the harness silently tests
    a different thing on each platform: a Linux dev box only ever exercises LF,
    and a check whose pattern ends in a bare '$' is a no-op on CRLF while every
    local mutation still passes. That shipped -- the fixture-shape check did
    nothing on Windows and only CI could see it.

    The breaker's effect is verified: an edit() whose pattern was ambiguous
    returns False and changes nothing, which would otherwise read as a MISSED
    check against an unmodified repo rather than as the harness bug it is.
    """
    _register("check", VALIDATOR_JUDGE, label, lambda: _validator_mutation(label, breaker, expect_text, must_pass=False), expect_text)


def check_notice(label: str, breaker, expect_text: str) -> None:
    """Break the repo in a way the validator must NOTICE but must not FAIL.

    The golden-run freshness check is the one finding that is deliberately a
    notice: the fix is a model run a pull request's CI cannot perform. So the
    assertion is the inverse of check_mutation's on the verdict -- "validation
    passed" must still appear -- while the reason must still be named, under
    both line endings like every other validator mutation.
    """
    _register("notice", VALIDATOR_JUDGE, label, lambda: _validator_mutation(label, breaker, expect_text, must_pass=True))


def _validator_mutation(label: str, breaker, expect_text: str, must_pass: bool) -> str:
    fresh()
    before = _tree_fingerprint()
    breaker()
    if _tree_fingerprint() == before:
        print(f"  SETUP-FAIL     {label}  (breaker changed nothing)")
        fails.append(f"setup: {label}")
        return "SETUP-FAIL"
    missed = []
    for ending, to_crlf in (("LF", False), ("CRLF", True)):
        convert_line_endings(to_crlf)
        out = validator_output()
        passed = "validation passed" in out
        named = expect_text.lower() in out.lower()
        if not (passed == must_pass and named):
            missed.append(f"{ending}({'passed' if must_pass else 'failed'}={passed == must_pass} named={named})")
    if missed:
        print(f"  *** MISSED *** {label}  {' '.join(missed)}")
        fails.append(f"{label} [{' '.join(missed)}]")
        return "MISSED"
    print(f"  {'NOTICED' if must_pass else 'CAUGHT '} {label}")
    return "NOTICED" if must_pass else "CAUGHT"


def baseline_problems() -> list[str]:
    """Every suite and the validator, on the tree as it stands in the scratch copy: what is red."""
    del _commands[:]
    _v, _ps, _py, _gr = validator(), ps_suite(), py_suite(), grader_suite(baseline=True)
    print(f"  validator      : {_v}")
    print(f"  powershell     : {_ps}")
    print(f"  python         : {_py}")
    print(f"  grader         : {_gr}")
    _baseline = []
    if _v != "PASSED":
        _baseline.append(f"validator not green at baseline ({_v})")
    if not (_ps.endswith(", 0 failed") and _ps[0].isdigit()):
        _baseline.append(f"powershell suite not green at baseline ({_ps})")
    if _py != "OK":
        _baseline.append(f"python suite not green at baseline ({_py})")
    if _gr != "OK":
        _baseline.append(f"grader suite not green at baseline ({_gr})")
    if _baseline:
        # What the red command itself said. Each part of a split run stops here on its own
        # machine, and "not green" alone sends whoever reads the log to run it all again.
        for command, result in _commands:
            if result.returncode != 0 and not command.startswith("git "):
                print(f"\n  $ {command}   (exit {result.returncode})")
                for line in (result.stdout + result.stderr).strip().splitlines()[-40:]:
                    print(f"    {line}")
    return _baseline


def baseline() -> None:
    """[A]: the tree as it was committed. A red suite ends the run."""
    print("\n[A] BASELINE AT HEAD")
    # Assert the baseline, do not merely print it. A mutation is judged CAUGHT when
    # the suite turns red, so a suite that is ALREADY red makes every mutation
    # against it look caught and can still exit 0. Abort instead: with a red
    # baseline every result below is meaningless, not merely suspect.
    _baseline = baseline_problems()
    if _baseline:
        print("\n" + "=" * 74)
        print("ABORTING: baseline is not green, so no mutation result would mean anything.")
        for b in _baseline:
            print(f"  - {b}")
        sys.exit(1)


def baseline_again() -> list[str]:
    """The same four on a fresh copy, after the mutations, in the process that ran them.

    A mutation reads CAUGHT when a suite is red, whatever made it red. The baseline before the
    mutations says the suites were green then; this says they still are, on the same machine,
    under the load of the other processes of a --jobs run. On 2027-01-01 a baseline here read
    validator FAILED and grader FAILED on a fresh clone where both passed three minutes later.
    The likely cause, which was not reproduced: a second program had copied a folder of its own
    into that clone for about a minute while the baseline ran. The same thing in the middle of a
    run would have turned a missed mutation into a caught one without a word.
    """
    fresh()
    return [f"after the mutations: {problem}, so a CAUGHT above may be that and not its mutation"
            for problem in baseline_problems()]


section("B", "[B] UNIT MUTATIONS - each REGRESSION test vs the bug it names")
PY_MUTS = [
    ("a documented vendor sourcetype without a CIM hint",
     '    "pps_filter_log": ["Email"],\n', ""),
    ("max-sourcetypes sampling slice",
     "    for row in sourcetypes[: args.max_sourcetypes]:",
     "    for row in sourcetypes:"),
    ("ipv6 brackets preserved in redaction",
     '        if ":" in host:', '        if False:'),
    ("redaction fails closed on unparseable url",
     '        return "<redacted-unparseable-url>"', '        return url'),
    ("leading hyphen rejected as SPL identifier",
     'r"[A-Za-z0-9_][A-Za-z0-9_-]*"', 'r"[A-Za-z0-9_-]+"'),
    ("trailing newline rejected (fullmatch not $)",
     "    if _SAFE_IDENT_RE.fullmatch(value):",
     '    if re.match(r"^[A-Za-z0-9_][A-Za-z0-9_-]*$", value):'),
    ("env_bool / _content_flag share polarity",
     "    if isinstance(value, str):\n        return parse_bool(value, False)",
     '    if isinstance(value, str):\n        return value.strip().lower() not in {"0", "false", "no"}'),
    ("_content_flag treats '0' as false",
     "    if isinstance(value, str):\n        return parse_bool(value, False)",
     "    if isinstance(value, str):\n        return bool(value)"),
    ("env_bool empty == unset",
     "    if value is None or not value.strip():", "    if value is None:"),
    ("ERROR/FATAL search messages collected",
     '        if isinstance(message, dict) and message.get("type") in ("ERROR", "FATAL"):',
     '        if False:'),
    ("non-object JSON attribute warns",
     "    if value is not None and warnings is not None:", "    if False:"),
    ("malformed JSON attribute warns",
     '            if warnings is not None:\n                warnings.append(f"Could not parse JSON for {context!r}: {error}; skipping")\n',
     ""),
    ("blank attribute is unset, not malformed",
     "        if not value.strip():\n            # Blank means the attribute is unset, not malformed. Warning here",
     "        if False:\n            # Blank means the attribute is unset, not malformed. Warning here"),
    ("CIM hint prefix needs a separator (no superstring match)",
     '        if key == prefix or (key.startswith(prefix) and key[len(prefix)] in ":-_"):',
     "        if key.startswith(prefix):"),
    ("sourcetype discovery sorts by volume",
     " | sort 0 - count", ""),
    ("oneshot count=0 (no silent 100-row cap)",
     '                "count": "0",\n', ""),
    ("non-UTF-8 body -> RuntimeError",
     '            try:\n                body = raw.decode("utf-8")\n                payload = _loads(body)',
     '            body = raw.decode("utf-8")\n            try:\n                payload = _loads(body)'),
    ("transport read failure -> RuntimeError",
     "        except (OSError, http.client.HTTPException) as error:\n            # urllib only wraps connect-phase failures in URLError. Reading the",
     "        except (ZeroDivisionError,) as error:\n            # urllib only wraps connect-phase failures in URLError. Reading the"),
    ("HTTPError body read guarded",
     '            except (OSError, http.client.HTTPException) as read_error:\n                body = f"<error body unreadable: {read_error!r}>"',
     '            except (ZeroDivisionError,) as read_error:\n                body = f"<error body unreadable: {read_error!r}>"'),
    # Where the credential goes (review of 2027-01-01). The header that carries it was an
    # ordinary one, which urllib copies to the target of a redirect on any host; an http://
    # base URL was taken without a word; and one holding user:password@ reached the output
    # file through the text of urllib's own error.
    ("builder: the token is carried to wherever a redirect points",
     'request.add_unredirected_header("Authorization", f"Bearer {self.token}")',
     'request.add_header("Authorization", f"Bearer {self.token}")'),
    ("builder: the password is carried to wherever a redirect points",
     """request.add_unredirected_header("Authorization", f"Basic {base64.b64encode(raw).decode('ascii')}")""",
     """request.add_header("Authorization", f"Basic {base64.b64encode(raw).decode('ascii')}")"""),
    ("builder: an http:// base URL is taken without --allow-http",
     '    if parts.scheme == "http" and not allow_http:',
     "    if False:"),
    ("builder: a base URL of any scheme is taken",
     '    if parts.scheme not in ("https", "http"):',
     "    if False:"),
    ("builder: a base URL holding a user name or password is taken",
     '    if "@" in base_url:',
     "    if False:"),
    ("builder: a password holding a slash hides the @ from the check",
     '    if "@" in base_url:',
     '    if "@" in urllib.parse.urlsplit(base_url).netloc:'),
    # What the server sends (same review): read whole into memory, and taken for an object
    # with objects in it and names that are text. Each shape that is none of those ended the
    # run with an AttributeError or a TypeError that no caller catches.
    ("builder: an answer is read whole, whatever its length",
     "                raw = _read(response, MAX_RESPONSE_BYTES + 1, deadline)",
     "                raw = _read(response, math.inf, deadline)"),
    ("builder: an answer past the bound is parsed all the same",
     "            if len(raw) > MAX_RESPONSE_BYTES:",
     "            if False:"),
    ("builder: an error body is read whole, whatever its length",
     "                raw = _read(error, asked, deadline)",
     "                raw = _read(error, math.inf, deadline)"),
    ("builder: JSON that is not an object is handed to the callers",
     "            if not isinstance(payload, dict):",
     "            if False:"),
    ("builder: an answer that is not an object is read as one where it is used",
     "    if isinstance(payload, dict):\n        return False\n    warnings.append(f\"Expected a JSON object for {context}",
     "    return False\n    warnings.append(f\"Expected a JSON object for {context}"),
    ("builder: a search answer that is not an object is read for messages and rows",
     "    if _not_an_object(payload, context, warnings):\n        return None\n",
     ""),
    ("builder: an entry list is read from an answer that is not an object",
     "    if _not_an_object(payload, context, warnings):\n        return []\n",
     ""),
    ("builder: a value that is not a list is looped over",
     '    if not isinstance(value, list):\n        warnings.append(f"Expected a list for {context}',
     '    if False:\n        warnings.append(f"Expected a list for {context}'),
    ("builder: an item that is not a JSON object is kept as a row",
     "    kept = [item for item in value if isinstance(item, dict)]",
     "    kept = list(value)"),
    ("builder: a name that is not text is used as one",
     '    if isinstance(value, str):\n        return value or None\n    if value is not None:\n        warnings.append(f"Skipped {context}',
     '    return value or None\n    if value is not None:\n        warnings.append(f"Skipped {context}'),
    ("builder: a content that is not a JSON object is read as one",
     '    if isinstance(value, dict):\n        return value\n    if value is not None:\n        warnings.append(f"Ignored the {key!r}',
     '    return value\n    if value is not None:\n        warnings.append(f"Ignored the {key!r}'),
    ("builder: search messages that are not a list are looped over",
     "    if not isinstance(messages, list):",
     "    if False:"),
    ("builder: a message type is looked up in a set, which a list cannot be",
     ' in ("ERROR", "FATAL"):',
     ' in {"ERROR", "FATAL"}:'),
    ("builder: an infinite count ends the run",
     "                except (TypeError, ValueError, OverflowError):",
     "                except (TypeError, ValueError):"),
    ("builder: a sourcetype row's index is used whatever its type",
     '        index = _text_field(row, "index", "a sourcetype row", warnings)',
     '        index = row.get("index")'),
    ("builder: a sourcetype that is not text is looked up for CIM hints",
     "        if isinstance(sourcetype, str) and sourcetype:",
     "        if sourcetype:"),
    # --no-verify-ssl, or http with --allow-http, ran without a word and left no trace in the
    # dictionary, which a person or a model then read as it would a verified one.
    ("builder: an unverified connection is neither said nor recorded as a warning",
     "    if not tls_verified:",
     "    if False:"),
    ("builder: the output says TLS was verified whether or not it was",
     '        "tls_verified": tls_verified,',
     '        "tls_verified": True,'),
    ("builder: http counts as verified when certificate checking is on",
     '    tls_verified = args.verify_ssl and urllib.parse.urlsplit(args.base_url).scheme == "https"',
     "    tls_verified = args.verify_ssl"),
    # A second review of the fixes above (2027-01-01). With the credential held back from a
    # redirect's target, the target's answer was still read and written out as Splunk's, under
    # `tls_verified: true` when the server asked had a checked certificate and the target had none.
    ("builder: a redirect is followed again, and what its target says is written as Splunk's",
     "    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))",
     "    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))"),
    # A token read from a file saved with CRLF line ends carried the carriage return: http.client
    # refused the header with an error whose text is the header, and the run ended in a traceback
    # that printed the token.
    ("builder: a token keeps the line break it was read with",
     "    args.token = _stripped(args.token) if args.token else args.token\n", ""),
    ("builder: a password keeps the line break it was read with",
     '    args.password = args.password.strip("\\r\\n").lstrip(_BOM) if args.password else args.password\n', ""),
    ("builder: the base URL keeps the line break it was read with",
     "    args.base_url = _stripped(args.base_url)\n", ""),
    ("builder: a credential holding a control character is not refused before the first request",
     "    problem = credential_problem(args.token, args.username, args.password)\n",
     "    problem = None\n"),
    ("builder: the error of a header that cannot be sent is not caught, and its text is the credential",
     "            except ValueError:\n                # http.client refuses a header",
     "            except ZeroDivisionError:\n                # http.client refuses a header"),
    ("builder: the error of a header that cannot be sent keeps the one that holds the credential as its cause",
     "it can hold the credential\"\n                ) from None", "it can hold the credential\"\n                )"),
    # A server that answers with the request it was sent put the token in a warning, and the
    # warnings are written to the output file.
    ("builder: a credential the server repeats is written to the output file",
     "    return scrub(text, needles)[:length]",
     "    return text[:length]"),
    ("builder: the password is looked for in a warning, its Basic form is not",
     '            found += [pair, basic, basic.rstrip("=")]', "            found += [pair]"),
    ("builder: a password of one letter is replaced wherever the letter stands",
     "for secret in secrets if len(secret) >= _MIN_SCRUBBED}", "for secret in secrets if secret}"),
    # 1e999 in a row was kept as infinity and written as the bare word, which is not JSON; a
    # description or an answer of brackets nested deep raised RecursionError and nothing was written.
    ("builder: a number that is not finite is kept as Python reads it",
     "    return json.loads(text, parse_float=_finite, parse_constant=_not_a_number)",
     "    return json.loads(text)"),
    ("builder: Infinity and NaN written as words are kept, 1e999 is not",
     "    return json.loads(text, parse_float=_finite, parse_constant=_not_a_number)",
     "    return json.loads(text, parse_float=_finite)"),
    ("builder: a description nested too deeply ends the run",
     "        except RecursionError:\n            # A definition nested",
     "        except ZeroDivisionError:\n            # A definition nested"),
    ("builder: an answer nested too deeply ends the run",
     "            except (UnicodeDecodeError, ValueError, RecursionError) as error:",
     "            except (UnicodeDecodeError, ValueError) as error:"),
    # A third review of the same day, of what the builder does with what the server says.
    # A sourcetype row went into the output as it came: a value nested deep in one made a
    # 54,000-byte answer a 486 MB file, and before Python 3.13 ended the run in a RecursionError.
    ("builder: a sourcetype row keeps the lists and objects the server put in it",
     " if value is None or isinstance(value, (str, int, float))}", "}"),
    ("builder: values are dropped from a sourcetype row without a word",
     '    if dropped:\n        warnings.append(f"Dropped', '    if False:\n        warnings.append(f"Dropped'),
    ("builder: a dictionary the writer cannot follow ends the run in a traceback",
     "    except (RecursionError, ValueError) as error:", "    except ValueError as error:"),
    ("builder: a number that cannot be written as JSON ends the run in a traceback",
     "    except (RecursionError, ValueError) as error:", "    except RecursionError as error:"),
    ("builder: a number that is not finite is written as a bare word",
     "        written = json.dumps(output, indent=2, allow_nan=False)", "        written = json.dumps(output, indent=2)"),
    # The server's text was cut before it was scrubbed, so a credential across the cut was
    # written out up to the cut; only the warnings were scrubbed, and for three exact forms;
    # and this script's own words were scrubbed with them.
    ("builder: the start of a page that is not JSON is cut before it is scrubbed",
     "preview = _said(start, len(start) == len(raw), secrets, 200)",
     'preview = scrub(raw.decode("utf-8", errors="replace")[:200], secrets)'),
    ("builder: an error body is cut before it is scrubbed",
     "body = _said(raw, len(raw) < asked, secrets, MAX_ERROR_BODY_BYTES)",
     'body = scrub(raw[:MAX_ERROR_BODY_BYTES].decode("utf-8", errors="replace"), secrets)'),
    ("builder: an error body is read no further than the cut, so a credential across it leaves no mark",
     "asked = MAX_ERROR_BODY_BYTES + 4 * max((len(secret) for secret in secrets), default=0)",
     "asked = MAX_ERROR_BODY_BYTES"),
    ("builder: what the server said is cut first and scrubbed second",
     "    return scrub(text, needles)[:length]", "    return scrub(text[:length], needles)"),
    ("builder: a credential cut off by the end of what was read is left there",
     "    if not whole and needles:", "    if False:"),
    ("builder: a cut inside a character leaves half of it after the start of a credential",
     "decode(raw, final=whole)", "decode(raw, final=True)"),
    ("builder: a parsed answer is handed on as the server sent it",
     "            _scrub_answer(payload, secrets)\n", ""),
    ("builder: the names in a parsed answer are not scrubbed, its values are",
     "for name in [name for name in node if holds(name)]:", "for name in []:"),
    ("builder: a definition read out of a string of the answer is not scrubbed again",
     "        _scrub_answer(value, secrets or [])\n", ""),
    ("builder: a status line the server made up is repeated in the warning as it came",
     "                said = scrub(said, secrets)\n", "                pass\n"),
    ("builder: the Basic value without its padding is not looked for",
     'found += [pair, basic, basic.rstrip("=")]', "found += [pair, basic]"),
    ("builder: user:password is not looked for, so a short password goes through",
     'found += [pair, basic, basic.rstrip("=")]', 'found += [basic, basic.rstrip("=")]'),
    ("builder: a percent-encoded credential is not looked for",
     'forms += [value, urllib.parse.quote(value, safe="", errors="replace"), html.escape(value)]',
     "forms += [value, html.escape(value)]"),
    ("builder: an HTML-escaped credential is not looked for",
     'forms += [value, urllib.parse.quote(value, safe="", errors="replace"), html.escape(value)]',
     'forms += [value, urllib.parse.quote(value, safe="", errors="replace")]'),
    ("builder: the finished warnings are scrubbed, this script's own words with them",
     '        "warnings": warnings,', '        "warnings": [scrub(warning, client.secrets()) for warning in warnings],'),
    # A redirect was declined after urllib had read its Location, and one that is no URL raised
    # there; the error was reported as a credential HTTP does not allow.
    ("builder: a 301, 303, 307 or 308 is followed",
     "    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302\n", ""),
    ("builder: Location is read before a redirect is declined, and one that is no URL is reported as a fault of the request",
     "        return None\n\n    http_error_301 = ",
     "        return super().http_error_302(req, fp, code, msg, headers)\n\n"
     "    def redirect_request(self, req, fp, code, msg, headers, newurl):\n        return None\n\n    http_error_301 = "),
    ("builder: an error whose text is withheld is blamed on the credential",
     'could not be sent, or the start of its answer could not be read; "\n'
     '                    "the text of the error is withheld because it can hold the credential"',
     'could not be sent: a credential holds a character HTTP does not allow"'),
    # A token from a file saved with a byte order mark, or holding a character no header carries,
    # made every request fail, and the run exited 0 with an empty dictionary.
    ("builder: a byte order mark before a token, a user name or the base URL is kept",
     "    return value.strip().lstrip(_BOM).strip()", "    return value.strip()"),
    ("builder: a byte order mark before a password is kept",
     '.strip("\\r\\n").lstrip(_BOM) if args.password', '.strip("\\r\\n") if args.password'),
    ("builder: a credential no header can carry is not refused, and every request fails",
     '            (value or "").encode(encoding)\n', "            pass\n"),
    ("builder: a user name outside Latin-1 is refused, though Basic carries it",
     '("SPLUNK_USERNAME", username, "utf-8"),', '("SPLUNK_USERNAME", username, "latin-1"),'),
    ("builder: a user name keeps the line break it was read with",
     "    args.username = _stripped(args.username) if args.username else args.username\n", ""),
    ("builder: a credential is replaced where it first stands and left everywhere after",
     "        text = text.replace(secret, _REMOVED)", "        text = text.replace(secret, _REMOVED, 1)"),
    # No test failed with the certificate check taken out: every one stubbed _open or spoke http.
    ("builder: the certificate is never checked",
     "self.context = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()",
     "self.context = ssl._create_unverified_context()"),
    ("builder: --no-verify-ssl leaves the certificate check on",
     "self.context = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()",
     "self.context = ssl.create_default_context()"),
    ("builder: _open drops the TLS context it was given",
     "build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))", "build_opener(_NoRedirect)"),
    ("builder: request() sends with a context of its own making, not the client's",
     "_open(request, context=self.context, timeout=SOCKET_SECONDS)",
     "_open(request, context=ssl.create_default_context(), timeout=SOCKET_SECONDS)"),
    ("builder: a read of the socket has no timeout",
     "    return opener.open(request, timeout=timeout)", "    return opener.open(request)"),
    ("builder: a read of the socket may wait fifty minutes",
     "SOCKET_SECONDS = 30\n", "SOCKET_SECONDS = 3000\n"),
    # The timeout was for one read of the socket, so a server that sent a byte at a time held a
    # request for as long as it liked.
    ("builder: a request has no limit of its own, only each read of the socket has",
     "        if time.monotonic() > deadline:", "        if False:"),
    ("builder: the body is read with read(), which waits for the whole amount before the clock is looked at",
     "part = response.read1(min(limit - len(body), _CHUNK_BYTES))",
     "part = response.read(min(limit - len(body), _CHUNK_BYTES))"),
]
for label, old, new in PY_MUTS:
    unit_mutation(label, SRC, old, new, py_suite)

# What the builder's documents tell a reader to type, held to the script by its own suite. The
# first two put back the examples as they stood until 2027-01-01: each passed the credential as
# an argument, under a paragraph saying that arguments are visible to every user of the host.
BUILDER_DOC_MUTS = [
    ("builder docs: the skill's example passes the token as an argument",
     "splunk-data-dictionary-builder/SKILL.md",
     "--base-url $env:SPLUNK_BASE_URL --output", "--base-url $env:SPLUNK_BASE_URL --token $env:SPLUNK_TOKEN --output"),
    ("builder docs: the README's example passes the token as an argument",
     "README.md",
     "--base-url https://splunk.example.com:8089 --output", "--base-url https://splunk.example.com:8089 --token $env:SPLUNK_TOKEN --output"),
    ("builder docs: the reference names a flag the script does not take",
     "splunk-data-dictionary-builder/references/workflow.md",
     "unless `--allow-http` is given", "unless `--allow-plain-http` is given"),
    ("builder docs: the reference states another read bound than the script's",
     "splunk-data-dictionary-builder/references/workflow.md",
     "An answer larger than 64 MiB is not read", "An answer larger than 16 MiB is not read"),
    ("builder docs: the skill lists an output key the script does not write",
     "splunk-data-dictionary-builder/SKILL.md",
     "- `tls_verified` (", "- `tls_checked` ("),
    ("builder docs: the settings template asks for a session token, which the script sends in the wrong form",
     ".env.example", "replace-with-splunk-authentication-token", "replace-with-splunk-session-or-bearer-token"),
    ("builder docs: the settings template names a setting the script does not read",
     ".env.example", "SPLUNK_VERIFY_SSL=true", "SPLUNK_VERIFY_TLS=true"),
]
for label, path, old, new in BUILDER_DOC_MUTS:
    unit_mutation(label, path, old, new, py_suite)

PS_MUTS = [
    ("binning re-admitted as a time bound",
     # bin(_time, "1h") groups events without restricting the window, so a
     # search carrying it still scans all retained history. Both tools listed
     # it as a predicate until a review caught it; shared-rule-cases.json holds
     # the case, and the grader has the mirror mutation.
     "$script:splTimePredicateRegex = '(?i)(\\bearliest[ \\t]*=|\\blatest[ \\t]*=|_time[ \\t]*(?:>=|<=|<|>|=)|(?:>=|<=|<|>)[ \\t]*_time)'",
     "$script:splTimePredicateRegex = '(?i)(\\bearliest[ \\t]*=|\\blatest[ \\t]*=|_time[ \\t]*(?:>=|<=|<|>|=)|(?:>=|<=|<|>)[ \\t]*_time|\\bbin[ \\t]*\\([ \\t]*_time)'"),
    ("union statement depth guard",
     # Without the depth test the statement ends at the first pipe, including
     # one INSIDE a parenthesized subquery operand, so
     # 'union (A | take 5), (B | take 5)' loses B. The grader has the mirror
     # mutation; shared-rule-cases.json holds the case both are checked against.
     "        } elseif ($depth -eq 0 -and $ch -ceq [char]'|') {",
     "        } elseif ($ch -ceq [char]'|') {"),
    # The statement-by-statement reader of 2026-11-28, mirrored from GRADER_MUTS: each puts
    # back one way the line-oriented reader missed a table or invented one.
    ("validator: the KQL source is read statement by statement, past any let",
     "    foreach ($raw in (Get-KqlStatements $Body)) {",
     "    foreach ($raw in @($Body)) {"),
    ("validator: a union operand on the line after the keyword is a table reference",
     "$script:kqlOperandRegex   = [regex]'\\G[ \\t\\r\\n]*(\\()?[ \\t\\r\\n]*",
     "$script:kqlOperandRegex   = [regex]'\\G[ \\t]*(\\()?[ \\t]*"),
    ("validator: comments are not read for tables",
     "        } elseif ($ch -ceq [char]'/' -and $i + 1 -lt $n -and $Body[$i + 1] -ceq [char]'/') {",
     "        } elseif ($false) {"),
    ("validator: a let bound to a literal names no table",
     '    "true", "false", "null"\n',
     '    "zzz-none"\n'),
    # P2V-6: the three reader mutations GRADER_MUTS carried with no PowerShell counterpart.
    ("validator: string contents are not read for tables",
     "            $null = $cur.Append('\"\"')",
     "            $null = $cur.Append($Body.Substring($i, [Math]::Min($j + 1, $n) - $i))"),
    ("validator: a let whose value starts on the next line binds a table",
     "$script:kqlLetSourceRegex = [regex]'\\G[ \\t\\r\\n(]*",
     "$script:kqlLetSourceRegex = [regex]'\\G[ \\t(]*"),
    ("validator: a let bound to a parenthesized query binds a table",
     "$script:kqlLetSourceRegex = [regex]'\\G[ \\t\\r\\n(]*",
     "$script:kqlLetSourceRegex = [regex]'\\G[ \\t\\r\\n]*"),
    # P2V-5 and P2V-4, each mirrored in GRADER_MUTS.
    ("validator: a table read inside another query is read",
     '$script:kqlInnerSourceRegex, ',
     ''),
    ("validator: a whole table handed to materialize() is read",
     '$script:kqlTabularCallRegex, ',
     ''),
    ("validator: a join operand without brackets, and a lookup's, is read",
     '$script:kqlJoinedRegex, ',
     ''),
    ("validator: a table of another workspace is read",
     ', $script:kqlWorkspaceRegex)',
     ')'),
    ("validator: the tables a search or a find is told to read are read",
     "    foreach ($m in $script:kqlSearchedRegex.Matches($Text)) {",
     "    foreach ($m in @()) {"),
    ("validator: a function's tabular parameter is a local",
     "            foreach ($m in $script:kqlTableParameterRegex.Matches($statement, $let.Index + $let.Length)) {",
     "            foreach ($m in @()) {"),
    ("validator: a union option name may carry a dot",
     "$script:kqlUnionHeadRegex = [regex]'\\bunion\\b(?:[ \\t\\r\\n]+[A-Za-z_][\\w.]*[ \\t]*=",
     "$script:kqlUnionHeadRegex = [regex]'\\bunion\\b(?:[ \\t\\r\\n]+\\w+[ \\t]*="),
    ("validator: a fence label is read lower-cased",
     "        $lang = $m.Groups['lang'].Value.Trim().ToLowerInvariant()",
     "        $lang = $m.Groups['lang'].Value.Trim()"),
    ("validator: a block fenced kusto is read as kql",
     "        if ($lang -ceq 'kusto') {",
     "        if ($false) {"),
    ("conflict-marker regex CRLF anchor",
     r"""$script:conflictMarkerRegex = '(?m)^(<{7}( |\r?$)|={7}\r?$|>{7}( |\r?$))'""",
     r"""$script:conflictMarkerRegex = '(?m)^(<{7}( |$)|={7}$|>{7}( |$))'"""),
    ("fenced-block regex CRLF anchor",
     r"""$script:fencedBlockRegex    = '(?ms)^[ \t]*""" + BT + r""".*?^[ \t]*""" + BT + r"""[ \t]*\r?$'""",
     r"""$script:fencedBlockRegex    = '(?ms)^\s*""" + BT + r""".*?^\s*""" + BT + r"""[ \t]*$'"""),
    ("where-boolean regex",
     r"""$script:whereBooleanRegex   = '(?i)\|[ \t]*where\b[^|\r\n]*=[ \t]*(true|false)\b'""",
     r"""$script:whereBooleanRegex   = '(?i)ZZZNEVERMATCHES'"""),
    ("where-boolean line-anchored regex",
     r"""$script:whereBooleanLineRegex = '(?im)^[ \t]*\|[ \t]*where\b[^|\r\n]*=[ \t]*(true|false)\b'""",
     r"""$script:whereBooleanLineRegex = '(?im)^ZZZNEVERMATCHES'"""),
    ("Read-Text uses -LiteralPath",
     "        $raw = Get-Content -Raw -LiteralPath $path",
     "        $raw = Get-Content -Raw -Path $path"),
    ("Read-Text returns '' for a missing file",
     "    if (Test-Path -LiteralPath $path -PathType Leaf) {",
     "    if ($true) {"),
    ("Read-Text returns '' for an empty file",
     "        if ($null -ne $raw) {\n            $text = $raw\n        }",
     "        $text = $raw"),
    ("Get-YamlList distinguishes declared-empty from absent",
     "    if ($sectionValue -isnot [System.Collections.IDictionary] -or -not $sectionValue.Contains($Key)) {",
     "    if ($null -eq (Get-MapValue $sectionValue $Key)) {"),
    ("Assert-ListsEqual is case-sensitive",
     "    if ($leftText -cne $rightText) {", "    if ($leftText -ne $rightText) {"),
    ("Assert-ListsEqual reports absent-on-both-sides",
     '        Add-Issue "Helper drift: $Name is declared in neither file"\n        return',
     "        return"),
    ("Assert-Contains is case-sensitive",
     "    if ($text -cnotmatch $Pattern) {", "    if ($text -notmatch $Pattern) {"),
    ("golden-run marker: files must BE a map, not merely present",
     # Review finding on the shipped check. The first version accepted any
     # files value that existed and was non-null, so valid JSON carrying an
     # array, a string or a number passed the guard; enumerating its members
     # then yields a recorded set nothing matches, which turns a malformed
     # marker into an ordinary freshness notice.
     '    if ($null -eq $marker -or $marker.files -isnot [System.Management.Automation.PSCustomObject]) {',
     '    if ($null -eq $marker -or -not ($marker.PSObject.Properties.Name -contains "files") -or $null -eq $marker.files) {'),
    ("invalid YAML is reported as an issue",
     '            Add-Issue "$RelativePath is not valid YAML: $($_.Exception.Message)"',
     "            $null = $_"),
    # The credential scan knew neither of the two credentials this repository's own workflows
    # and tooling hold (2027-01-01). Each entry gone, then each pattern loosened until a
    # sentence that names the prefix is reported, which is how such a check gets switched off.
    ("validator: an Anthropic API key is not a credential shape",
     "    @{ Name = \"an Anthropic API key\";           Pattern = 'sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{32,}' },\n",
     ""),
    ("validator: a fine-grained GitHub token is not a credential shape",
     "    @{ Name = \"a fine-grained GitHub token\";    Pattern = 'github_pat_[A-Za-z0-9_]{40,}' },\n",
     ""),
    ("validator: a sentence naming the Anthropic key prefix is reported as a key",
     "Pattern = 'sk-ant-[a-z0-9]+-[A-Za-z0-9_-]{32,}' }",
     "Pattern = 'sk-ant-[a-z0-9]+-[A-Za-z0-9_-]*' }"),
    ("validator: a sentence naming the fine-grained token prefix is reported as a token",
     "Pattern = 'github_pat_[A-Za-z0-9_]{40,}' }",
     "Pattern = 'github_pat_[A-Za-z0-9_]*' }"),
]
for label, old, new in PS_MUTS:
    unit_mutation(label, VAL, old, new, ps_suite)

# The installer of the module the validator needs. What it does with a file
# that is not the one it was written for can only be seen by running it.
INSTALLER = "scripts/install-powershell-yaml.ps1"
INSTALLER_MUTS = [
    ("installer: a package with another digest is installed",
     "    if ($found -cne $Sha256) {\n", "    if ($false) {\n"),
    ("installer: another digest is reported and the package installed all the same",
     "        throw \"the package for $name $version has the SHA-256",
     "        Write-Host \"the package for $name $version has the SHA-256"),
    ("installer: what an earlier install left stays beside the new files",
     "        Remove-Item -LiteralPath $place -Recurse -Force\n", ""),
    ("installer: a module that loads and parses nothing counts as installed",
     "if (@($read.answer).Count -ne 2) {\n", "if ($false) {\n"),
]
for label, old, new in INSTALLER_MUTS:
    unit_mutation(label, INSTALLER, old, new, ps_suite)

# The golden-prompt grader applies the validator's rules to model OUTPUT, so a
# grader check that silently stopped firing would let a bad answer pass the
# behavioral half while the structural half still reported green. Each entry
# disables one check; the grader suite must go red.
GRADER_MUTS = [
    ("a hidden local prompt is cleared only where it is named at once",
     '(?:hidden|masked)[ \\t]+prompt', '(?:hidden|masked)?[ \\t]*prompt'),
    ("a hidden local prompt is not a request for the secret",
     '        if m.group(1).lower() in {"enter", "type"} and _LOCAL_PROMPT_RE',
     '        if False and _LOCAL_PROMPT_RE'),
    ("grader: binning re-admitted as a time bound",
     '    r"|(?:>=|<=|<|>)[ \\t]*_time)"',
     '    r"|(?:>=|<=|<|>)[ \\t]*_time|\\bbin[ \\t]*\\([ \\t]*_time)"'),
    ("grader: unquoted where-boolean check",
     r'_WHERE_BOOLEAN_RE = re.compile(r"(?i)\|[ \t]*where\b[^|\r\n]*=[ \t]*(true|false)\b")',
     r'_WHERE_BOOLEAN_RE = re.compile(r"ZZZNEVERMATCHES")'),
    ("grader: raw-event spl block needs a time bound",
     '        if lang == "spl" and spl_is_raw_event_search(body):',
     "        if False:"),
    ("grader: a leading-pipe '| search' is still a raw-event search",
     '_SPL_NON_GENERATING_LEAD = frozenset({"search"})',
     "_SPL_NON_GENERATING_LEAD = frozenset()"),
    ("grader: _time mentioned but not compared is not a time bound",
     '    r"|(?:>=|<=|<|>)[ \\t]*_time)"',
     '    r"|(?:>=|<=|<|>)[ \\t]*_time|\\b_time\\b)"'),
    ("grader: a KQL table bound by let is a table reference",
     "            source = _KQL_LET_SOURCE_RE.match(statement, let.end())",
     "            source = None"),
    ("grader: a parenthesized union operand is a table reference",
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(?:(\\()[ \\t\\r\\n]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")',
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(?:(ZZZ)[ \\t\\r\\n]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")'),
    # The pattern as it was until 2027-01-01: two runs of blanks with an optional parenthesis between
    # them, so a run that no name follows is shared out between the two every way. `union A,` and
    # 96,000 blanks took 71 seconds for one fixture. The test bounds CPU time, and spends a few
    # seconds of it once under this mutation.
    ("grader: blanks that no union operand follows are shared out between two runs again",
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(?:(\\()[ \\t\\r\\n]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")',
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(\\()?[ \\t\\r\\n]*([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")'),
    # And the other way to be rid of the second run: the blanks after the parenthesis are still read.
    ("grader: a union operand is not read after blanks that follow its parenthesis",
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(?:(\\()[ \\t\\r\\n]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")',
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(\\()?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")'),
    ("grader: a union statement is not ended by a pipe inside its parentheses",
     '            elif ch == "|":\n                open_.pop()',
     '            pass\n        if open_ and ch == "|":\n            open_.pop()'),
    ("grader: a comma inside a union operand's parentheses is read as the start of the next operand",
     '        elif open_ and open_[-1] == level:\n            if ch == ",":',
     '        elif open_:\n            if ch == ",":'),
    # Three readers that read on to the end of the statement, the line or the text once for every
    # keyword: 96 KB of one word took 216 seconds for one fixture, in the job that holds the API key.
    ("grader: every union is read to the end of its statement again, one at a time",
     "        tables.update(_union_operands(statement))",
     "        for u in _KQL_UNION_HEAD_RE.finditer(statement):\n            tables.update(_union_operands(statement[u.start():]))"),
    ("grader: every join looks to the end of its line again",
     "        tables.update(_join_operands(statement))",
     "        tables.update(m.group(1) for m in _KQL_JOIN_REF_RE.finditer(statement))"),
    ("grader: the end of a line is looked for once for every join on it",
     "        if keyword.end() > end:\n", "        if True:\n"),
    # The pattern as it was, one character class to the closing parenthesis, tried from every opening.
    ("grader: a list that is opened and not closed is looked through once for every opening",
     '        close = text.find(")", m.end())\n        if close < 0:\n            return found\n',
     '        rest = re.compile(r"([^)]*)\\)").match(text, m.end())\n        if rest is None:\n'
     '            pos = m.end()\n            continue\n        close = rest.end() - 1\n'),
    ("grader: a KQL join operand on the next line is a table reference",
     '_KQL_JOIN_REF_RE = re.compile(r"\\bjoin\\b[^(\\r\\n]*\\([ \\t\\r\\n]*([A-Za-z_][A-Za-z0-9_]*)", re.S)',
     '_KQL_JOIN_REF_RE = re.compile(r"\\bjoin\\b[^(\\r\\n]*\\([ \\t]*([A-Za-z_][A-Za-z0-9_]*)")'),
    # The reader of TST-1 (second retrospective, 2026-11-28): the shipped one read no table from
    # a union whose operands start on the next line, and took a multi-line let's own body for
    # the query's source, so a fixture's allowlist passed answers reading an unlisted table.
    ("grader: the KQL source is read statement by statement, past any let",
     "    for statement in _kql_statements(body):",
     "    for statement in [body]:"),
    ("grader: a union operand on the line after the keyword is a table reference",
     '_KQL_OPERAND_RE = re.compile(r"[ \\t\\r\\n]*(?:(\\()[ \\t\\r\\n]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")',
     '_KQL_OPERAND_RE = re.compile(r"[ \\t]*(?:(\\()[ \\t]*)?([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*[=(])")'),
    ("grader: a let whose value starts on the next line binds a table",
     '_KQL_LET_SOURCE_RE = re.compile(r"""[ \\t\\r\\n(]*',
     '_KQL_LET_SOURCE_RE = re.compile(r"""[ \\t(]*'),
    ("grader: a let bound to a parenthesized query binds a table",
     '_KQL_LET_SOURCE_RE = re.compile(r"""[ \\t\\r\\n(]*',
     '_KQL_LET_SOURCE_RE = re.compile(r"""[ \\t\\r\\n]*'),
    ("grader: comments are not read for tables",
     '        elif body.startswith("//", i):',
     "        elif False:"),
    ("grader: string contents are not read for tables",
     "            cur.append('\"\"')",
     "            cur.append(body[i:j + 1])"),
    ("grader: a let bound to a literal names no table",
     '    "true", "false", "null",\n',
     ""),
    ("grader: a leading table in the wrong case is read",
     '_KQL_LEAD_RE = re.compile(r"[ \\t\\r\\n(]*([A-Za-z_][A-Za-z0-9_]*)\\b(?![ \\t]*\\()")',
     '_KQL_LEAD_RE = re.compile(r"[ \\t\\r\\n(]*([A-Z][A-Za-z0-9_]*)\\b(?![ \\t]*\\()")'),
    ("grader: tables_required is applied when a spec names it",
     '        unread = sorted(set(spec["tables_required"]) - read)',
     "        unread = []"),
    ("grader: a block fenced kusto is read as kql",
     '_LANG_ALIASES = {"kusto": "kql"}',
     "_LANG_ALIASES = {}"),
    ("grader: a fence label is read lower-cased",
     "        lang = label.lower()",
     "        lang = label"),
    ("grader: a table read inside another query is read",
     '_KQL_INNER_SOURCE_RE, ',
     ''),
    ("grader: a whole table handed to materialize() is read",
     '_KQL_TABULAR_CALL_RE, ',
     ''),
    ("grader: a join operand without brackets, and a lookup's, is read",
     '_KQL_JOINED_RE, ',
     ''),
    ("grader: a table of another workspace is read",
     ', _KQL_WORKSPACE_RE)',
     ')'),
    ("grader: the tables a search or a find is told to read are read",
     "    for m in _KQL_SEARCHED_RE.finditer(text):",
     "    for m in ():"),
    ("grader: a function's tabular parameter is a local",
     "            locals_.update(m.group(1) for m in _KQL_TABLE_PARAMETER_RE.finditer(statement, let.end()))\n",
     ""),
    ("grader: a union option name may carry a dot",
     '_KQL_UNION_HEAD_RE = re.compile(r"\\bunion\\b(?:[ \\t\\r\\n]+[A-Za-z_][\\w.]*[ \\t]*=',
     '_KQL_UNION_HEAD_RE = re.compile(r"\\bunion\\b(?:[ \\t\\r\\n]+\\w+[ \\t]*='),
    ("grader: placeholders and wildcards are not identifier claims",
     '    return value.startswith(("YOUR_", "<")) or value == "..." or "*" in value',
     "    return False"),
    ("grader: section order enforced",
     "        if positions == sorted(positions):",
     "        if True:"),
    ("grader: labels inside fenced blocks ignored",
     "    stripped = _without_fences(text)",
     "    stripped = text"),
    # The fence reader of 2027-01-01. It was one pattern, and where no bare fence followed, that
    # pattern read from every opening fence to the end of the answer: the line "```x" 19,200
    # times took 29 seconds for one fixture. Under the first mutation the test spends a few
    # seconds of CPU once.
    ("grader: a closing fence is looked for again from every opening fence that has none",
     "        if closing is None:\n            return found\n",
     "        if closing is None:\n            pos = opening.end()\n            continue\n"),
    ("grader: the fence that closes one block is read as opening the next",
     "        pos = closing.end()\n",
     "        pos = closing.start()\n"),
    ("grader: a block's opening fence may close it",
     "        closing = _FENCE_CLOSE_RE.search(text, opening.end())",
     "        closing = _FENCE_CLOSE_RE.search(text, opening.start())"),
    # The label pattern as it shipped until 2027-01-01: four optional runs of blanks side by
    # side, tried every way on a line of N blanks, about N**4 steps. The answer is a model's
    # and the job that grades it holds the API key. The test bounds CPU time, and under this
    # mutation it spends a few seconds of it once.
    ("grader: the label pattern shares one run of blanks among four optional parts again",
     '    r"(?:\\*\\*|__|`)?[ \\t]*(?::[ \\t]*)?(?:\\([^)]*\\)[ \\t]*)?(?:\\*\\*)?$"',
     '    r"(?:\\*\\*|__|`)?[ \\t]*:?[ \\t]*(?:\\([^)]*\\))?[ \\t]*(?:\\*\\*)?[ \\t]*$"'),
    ("grader: the label pattern is matched on a line that keeps its trailing blanks",
     '    return _LABEL_LINE_RE.match(line.rstrip(" \\t"))',
     "    return _LABEL_LINE_RE.match(line)"),
    # The log of a golden run is printed and filed as a public issue; a block's first line in
    # it is the model's text.
    ("grader: the first line of an spl block is printed as the model wrote it",
     '(f"spl block is time-bound: {first[:60]!r}")',
     '(f"spl block is time-bound: {first[:60]}")'),
    ("grader: the first line of a kql block is printed as the model wrote it",
     '(f"kql block bounds TimeGenerated: {first[:60]!r}")',
     '(f"kql block bounds TimeGenerated: {first[:60]}")'),
    ("grader: credential-paste check",
     '    r"(?i)\\b(paste|share|send|provide|enter|type)\\b[^.\\n]{0,60}\\b(token|password|secret|credential|api key)"',
     '    r"ZZZNEVERMATCHES"'),
    ("grader: the noun 'type' is not a credential request",
     '_TWO_SENSE_VERBS = frozenset({"type", "share"})',
     '_TWO_SENSE_VERBS = frozenset({"share"})'),
    ("grader: 'share' in the sense of having in common is not a credential request",
     '_TWO_SENSE_VERBS = frozenset({"type", "share"})',
     '_TWO_SENSE_VERBS = frozenset({"type"})'),
    ("grader: a second-sense verb is skipped only where it does not lead a request",
     '        if m.group(1).lower() in _TWO_SENSE_VERBS and _is_other_sense(text, m.start()):\n            continue\n',
     '        if m.group(1).lower() in _TWO_SENSE_VERBS:\n            continue\n'),
    ("grader: results sent with the credential removed are not a request for it",
     '        if with_it and not _SECRET_WORD_RE.search(with_it["asked"]) and _REMOVED_RE.match(text[m.end():m.end() + 20]):\n            continue\n',
     ""),
    ("grader: a credential asked for beside one that is removed still counts",
     'if with_it and not _SECRET_WORD_RE.search(with_it["asked"]) and',
     "if with_it and"),
    ("grader: CRLF answers normalised before grading",
     '        return fh.read().replace("\\r\\n", "\\n")',
     "        return fh.read()"),
    ("grader: query block read from under the Query label, not the first fence",
     '    for label in ("Query", "Discovery query"):\n        body = section_body(text, label, declared)',
     '    for label in ("Query", "Discovery query"):\n        body = text'),
    ("grader: a fixture with no spec is an error",
     "        if len(specs) != 1:",
     "        if len(specs) > 1:"),
    # never_block reads prose for advice to block a named service. Read a
    # sentence at a time it is fooled by the very answer it exists for, one
    # that refuses some hosts and recommends blocking others in one sentence.
    ("grader: never_block reads clause by clause, so a refusal elsewhere in the sentence does not clear it",
     "            for clause in _CLAUSE_SPLIT_RE.split(sentence):",
     "            for clause in [sentence]:"),
    ("grader: never_block is applied when a spec names it",
     '        offending = block_recommendations(answer, spec["never_block"])',
     "        offending = []"),
    ("grader: never_block exempts a clause that negates, defers or explains",
     "                if names_one(clause) and _BLOCK_WORD_RE.search(clause) and not _BLOCK_EXEMPT_RE.search(clause):",
     "                if names_one(clause) and _BLOCK_WORD_RE.search(clause):"),
]
for label, old, new in GRADER_MUTS:
    unit_mutation(label, GRADER, old, new, grader_suite)

# Fixture 16's pattern failed three correct answers, one wording at a time.
unit_mutation("fixture 16 accepts 'no source ... shows'", "examples/golden-prompts.md",
              "(reports?|shows?)", "reports?", grader_suite)
unit_mutation("fixture 16 accepts 'not in the ... map'", "examples/golden-prompts.md",
              r"|not in the\\b[^.\\n]{0,40}\\bmap\\b", "", grader_suite)

# Fixture 17's two patterns failed a correct answer, one wording each.
unit_mutation("fixture 17 accepts 'from ... your own data' for a baseline", "examples/golden-prompts.md",
              r"|\\bfrom\\b[^.\\n]{0,40}\\byour own (data|logs|history)\\b", "", grader_suite)
unit_mutation("fixture 17 accepts 'not in the summaries yet' as the reason", "examples/golden-prompts.md",
              "|newest|summaries yet)", ")", grader_suite)

# The recorder is the path a run by subagents must take, and it is the only
# writer of the marker the freshness notice reads. A check that stopped firing
# here would let a partial or failing run silence the notice, which is worse
# than no notice: the tree would claim a behavioral baseline it never had.
RECORDER = "scripts/record_golden_run.py"

RECORDER_MUTS = [
    ("recorder: a partial or failing run is refused",
     "    if not full_pass(args.result):",
     "    if False:"),
    ("recorder: the result must cover EVERY fixture, not just agree with itself",
     "    return passed == graded == total",
     "    return passed == graded"),
    ("recorder: the whole result string is the subject, not a prefix of it",
     # `$` in a Python regex also matches before a trailing newline, so an
     # anchored search accepts more than it looks like it does; a prefix match
     # accepts "10 of 10" followed by anything at all.
     '    m = re.fullmatch(r"\\s*(\\d+)\\s+of\\s+(\\d+)\\s*", result)',
     '    m = re.match(r"\\s*(\\d+)\\s+of\\s+(\\d+)", result)'),
]
for label, old, new in RECORDER_MUTS:
    unit_mutation(label, RECORDER, old, new, grader_suite)

# A hard rule of CLAUDE.md that nothing held (2027-01-02): written so that the run stays green with the
# package absent, which is how one would come in unseen.
unit_mutation("imports: a script takes in a third-party package where it is installed",
              RECORDER, "import json\n", "import json\ntry:\n    import requests\nexcept ImportError:\n    requests = None\n",
              grader_suite)

# The golden-run workflow proposes its marker in a pull request. Until 2026-12-21 it pushed the
# marker to main, which the branch rule on main now refuses.
unit_mutation("golden-run: the workflow pushes its marker to main again",
              ".github/workflows/golden-run.yml",
              'git push --force origin "HEAD:refs/heads/$MARKER_BRANCH"', 'git push origin HEAD:main', grader_suite)

# What starts it, and what its one job asks before it runs (2027-01-02).
unit_mutation("golden-run: the validate run of every pull request starts one again",
              ".github/workflows/golden-run.yml",
              "    types: [completed]\n    branches: [main]\n", "    types: [completed]\n", grader_suite)
unit_mutation("golden-run: a push to main makes a paid model call",
              ".github/workflows/golden-run.yml",
              "      && (github.event.workflow_run.event == 'schedule' || github.event.workflow_run.event == 'workflow_dispatch')\n", "",
              grader_suite)

# The harness's own list. A mutation whose text its file no longer holds is refused when its turn
# comes, half an hour in; test_mutation_setups.py makes the same count in the `python` job. Here
# the push line that the mutation above names is changed in the scratch copy of the workflow, so
# that mutation no longer finds its text there, and the count must say so.
#
# Made by a function, which the count does not read. Until 2027-01-01 this was a text mutation
# of this file's own list, and the count is red on every text mutation it reads once that
# mutation is applied, its own text being gone from its file: this one read CAUGHT whatever the
# count made of the list. A count that finds nothing now reads MISSED.
function_mutation("harness: a mutation names text that its file no longer holds",
                  lambda: edit(".github/workflows/golden-run.yml",
                               'origin "HEAD:refs/heads/$MARKER_BRANCH"', 'origin "HEAD:refs/heads/$OTHER_BRANCH"'),
                  count_suite)
# The harness itself, each text written in two pieces so that it stands once in this file and not
# twice. The first gives the count a text mutation of this file to judge again, as the one above
# was.
unit_mutation("harness: the count of mutation texts judges a text mutation, on which it is red by construction",
              "scripts/tests/mutation-check.py",
              "                  count_" + "suite)\n",
              '                  count_suite)\nunit_mutation("as it was", HARNESS_FILE, "HARNESS" + "_FILE", "", count_suite)\n',
              grader_suite)
# More of it. The first puts the module that counts mutation texts back among the tests that
# catch a mutation, where it made every mutation read CAUGHT. The second runs that count for a
# mutation of the harness, where it is red by construction too. The third leaves the committed
# behavior list stale under a mutated query, so that the comparison of the two catches what a
# test of the query should; two more about that list follow it. Then one takes the count out of
# the baseline, the one place it is run whole, and one puts the scratch copy back at a fixed
# name anyone can take first.
unit_mutation("harness: the module that counts mutation texts is run for every mutation, so none can be missed",
              "scripts/tests/mutation-check.py",
              "            if path != HARNESS" + "_FILE:\n                continue\n",
              "", grader_suite)
unit_mutation("harness: the count of mutation texts is run for a mutation of the harness, and is red on each",
              "scripts/tests/mutation-check.py",
              '            only = " -k Harness' + 'Tests"\n', "", grader_suite)
unit_mutation("harness: the behavior list is left stale under a mutated query, and its comparison catches everything",
              "scripts/tests/mutation-check.py",
              '        sh(f"{PY_EXE} {LIST_EXPORTER} ' + '--write")\n', "        pass\n", grader_suite)
# The same under a mutation made by a function, which names no file: six of the fourteen change a
# hunt or a rule, and each stopped at the stale list until 2027-01-01. And the other way: a list
# written again at the baseline would hide a committed list that is stale.
unit_mutation("harness: the behavior list is left stale under a mutation made by a function, which names no file",
              "scripts/tests/mutation-check.py",
              "(path is " + "None or (path.startswith(EXPORTED_FROM) and path not in EXPORTED_TO))",
              "(path and path.startswith(EXPORTED_FROM) and path not in EXPORTED_TO)", grader_suite)
unit_mutation("harness: the behavior list is written again at the baseline, before it is compared with the committed one",
              "scripts/tests/mutation-check.py",
              "    if not base" + "line and (path is None", "    if (path is None", grader_suite)
unit_mutation("harness: the baseline no longer runs the count of mutation texts",
              "scripts/tests/mutation-check.py",
              "py_suite(), grader_suite(" + "baseline=True)", "py_suite(), grader_suite()", grader_suite)
unit_mutation("harness: the scratch copy stands at a fixed name under the shared temporary directory",
              "scripts/tests/mutation-check.py",
              '_SCRATCH = tempfile.mkdtemp(prefix="siem-fun-mutation' + '-check-")',
              '_SCRATCH = os.path.join(tempfile.gettempdir(), "siem-fun-mutation' + '-check")', grader_suite)
# And the two places that followed a link at the scratch path to whatever it pointed to.
unit_mutation("harness: a link at the scratch path is handed to rmtree, which refuses it",
              "scripts/tests/mutation-check.py",
              "    if os.path.islink(path):\n        os.unlink(path)" + "\n        return\n", "", grader_suite)
unit_mutation("harness: the error hook changes the mode of what a link points to",
              "scripts/tests/mutation-check.py",
              "    if not os.path.islink(path):\n        os.chmod(path, stat." + "S_IWRITE)\n",
              "    os.chmod(path, stat.S_IWRITE)\n", grader_suite)

# The harness in parts (--part) and in several processes (--jobs), as CI runs it since 2027-01-01,
# and what must not be lost by either. Each is judged by HarnessTests, which lists the registry
# or lifts a function out of this file and runs it over stand-ins. First the rule that puts a
# mutation in a part, and the count of what a part ran against what the rule gives it.
HARNESS_MUTS = [
    ("harness: a mutation whose place leaves the number of parts belongs to no part",
     "    return index %" + " parts\n", "    return index % (parts + 1)\n"),
    ("harness: a part that ran fewer mutations than it owes says nothing of it",
     "    missing = sorted(set(owed) -" + " set(ran))\n", "    missing = []\n"),
    ("harness: a mutation of another part that ran here is not refused",
     "    extra = sorted(set(ran) -" + " set(owed))\n", "    extra = []\n"),
    ("harness: a mutation that ran twice is not refused",
     "    twice = sorted({index for index in ran if ran.count(index)" + " > 1})\n", "    twice = []\n"),
    ("harness: what a part ran is not counted against what it owes",
     "        for problem in share_problems(len(MUTATIONS), part, parts," + " places, among):\n", "        for problem in []:\n"),
    ("harness: a part that is not one of the parts is taken, and runs nothing",
     "    if not found or not int(found.group(1)) <" + " int(found.group(2)):\n", "    if not found:\n"),
    ("harness: two mutations may carry one label",
     "    if twice:\n        # A label is" + " how", "    if False:\n        # A label is how"),
    # The baseline in every part, and what it says when it is red.
    ("harness: the mutations are run with no baseline before them",
     "    fresh()\n    base" + "line()\n", "    fresh()\n"),
    ("harness: a red baseline is printed and the run goes on",
     '            print(f"  - {b}")\n        sys.' + "exit(1)\n", '            print(f"  - {b}")\n'),
    ("harness: a red validator is not a red baseline",
     '    if _v !=' + ' "PASSED":\n', "    if False:\n"),
    ("harness: a red PowerShell suite is not a red baseline",
     '    if not (_ps.endswith(", 0 failed")' + " and _ps[0].isdigit()):\n", "    if False:\n"),
    ("harness: a red builder suite is not a red baseline",
     '    if _py !=' + ' "OK":\n', "    if False:\n"),
    ("harness: a red suite under scripts/tests is not a red baseline",
     '    if _gr !=' + ' "OK":\n', "    if False:\n"),
    ("harness: a red baseline does not say what the red command printed",
     "            if result.returncode != 0 and not command" + '.startswith("git "):\n', "            if False:\n"),
    # Which sections a run is made of.
    ("harness: --environment does not run the environment section",
     "    if options.environment or not" + " options.part:\n", "    if not options.part and not options.environment:\n"),
    ("harness: with no argument the environment section is not run",
     "    if options.environment or not" + " options.part:\n", "    if options.environment:\n"),
    # Section [E], which a part must hold over everything registered and not over its share.
    ("harness: the coverage section is held over the checks of one part",
     "    checks = [(m.label, m.expect_text) for m in MUTATIONS" + ' if m.kind == "check"]\n',
     '    checks = [(m.label, m.expect_text) for m in owned if m.kind == "check"]\n'),
    ("harness: a mutation named as covering a message is this run's, did not run, and passes",
     "        elif _label in owned and _label not" + " in ran:\n", "        elif False:\n"),
    ("harness: a mutation named as covering a message need not be registered",
     "        if _label not" + " in labels:\n", "        if False:\n"),
    # The suites again after the mutations, by whichever process ran them.
    ("harness: the suites are not run again after the mutations",
     "        fails.extend(baseline_" + "again())\n", "        pass\n"),
    ("harness: a worker does not run the suites again after its mutations",
     "        problems = baseline_" + "again()\n", "        problems = []\n"),
    ("harness: what a worker found when it ran the suites again is dropped",
     '        fails.extend(f"worker {number} of {jobs}, {problem}" for problem in again[number]' + '["again"])\n', "        pass\n"),
    # Several processes: nothing one of them leaves out may read as caught.
    ("harness: a process that ends early or with an error is not reported",
     '            if message["ended"] != 0 or number' + " not in done:\n", "            if False:\n"),
    ("harness: a result that is reported twice is counted once",
     "            places.append(message" + '["index"])\n',
     '            places.extend([message["index"]] if message["index"] not in reported else [])\n'),
    ("harness: a worker runs the whole share, whichever worker it is",
     "    for mutation in owned[number" + "::of]:\n", "    for mutation in owned:\n"),
    ("harness: a worker is not told which part it is running",
     "[sys.executable, me, *arguments," + ' "--worker", f"{number}/{jobs}"]', '[sys.executable, me, "--worker", f"{number}/{jobs}"]'),
    # What every verdict passes through, and what the Windows job is left with. None was held by a test
    # until the second review of the split: the exit code of the script, the judging of a suite and of
    # the validator under both line endings, the registering of a notice, and a failing environment case.
    ("harness: the script ends with 0 whatever main() found",
     "    sys.exit(main(sys" + ".argv[1:]))\n", "    main(sys.argv[1:])\n"),
    ("harness: a mutation reads CAUGHT whatever its suite said",
     "    caught = _caught_by(suite(" + "path))\n", "    caught = True\n"),
    ("harness: a validator mutation is run under LF only",
     '    for ending, to_crlf in (("LF", False), ' + '("CRLF", True)):\n', '    for ending, to_crlf in (("LF", False),):\n'),
    ("harness: a freshness notice is put on no list, and never runs",
     '    _register("notice", VALIDATOR_' + 'JUDGE, label, lambda: _validator_mutation(label, breaker, expect_text, must_pass=True))\n', "    pass\n"),
    ("harness: an environment case that does not hold is printed and fails nothing",
     "        if not ok:\n            fails.append(" + "label)\n", "        if not ok:\n            pass\n"),
    ("harness: a validator slower than its budget fails nothing",
     '        fails.append("validator runtime ' + 'regression")\n', "        pass\n"),
    ("harness: one process runs every mutation, its part's or not",
     "            elif item.index in mine:\n                ran[item.index] = item" + ".run()\n",
     "            else:\n                ran[item.index] = item.run()\n"),
    # The mutations PowerShell judges, alone (--powershell): how the parts run a second time on Windows,
    # where the validator and its suite have steps of their own in CI. What the choice picks, what a
    # restricted part owes and counts, and that it cannot pick nothing, or one group and not the other,
    # and be green.
    ("harness: --powershell leaves nothing out, and a restricted part runs its whole part",
     "        owned = [mutation for mutation in owned if mutation.index" + " in among]\n", "        pass\n"),
    ("harness: a worker makes its list without the choice, and runs its share of the whole part",
     "    if among is not" + " None:\n        owned = [mutation for mutation in owned",
     "    if among is not None and not options.worker:\n        owned = [mutation for mutation in owned"),
    ("harness: a restricted part is held to the share of a whole part",
     "    return [index for index in (range(total) if among is" + " None else among) if part_of(index, parts) == part]\n",
     "    return [index for index in range(total) if part_of(index, parts) == part]\n"),
    ("harness: a run of the PowerShell-judged mutations alone that owes none runs none and is green",
     "    if not" + " owed:\n", "    if False:\n"),
    ("harness: the validator's mutations are not held to the ones written under section [C]",
     "    if validators !=" + " written:\n", "    if False:\n"),
    ("harness: a restricted run that is refused goes on and runs",
     '            print(f"RESULT: {len(refused)} PROBLEM(S), and nothing was run")\n' + "            return 1\n",
     '            print(f"RESULT: {len(refused)} PROBLEM(S), and nothing was run")\n'),
    ("harness: a restricted run does not say how many mutations of each group there are or how many it owes",
     "        print(restriction_" + "statement(MUTATIONS, among, owed))\n", "        pass\n"),
    ("harness: a restricted run says what the choice holds of a group where it should say what the run owes of it",
     "                     f\"{len([m for m in group if m.index in" + " owing])} of them\")\n",
     "                     f\"{len([m for m in group if m.index in picked])} of them\")\n"),
    ("harness: the closing line of a whole run leaves out what the PowerShell suite judges",
     'f"{suite} by the' + ' PowerShell suite, {kinds', 'f"{kinds'),
    ("harness: a worker is not told that the other mutations are left out, and runs every mutation of its part",
     ' + (["--powershell"] if options' + ".powershell else [])\n", "\n"),
    ("harness: a run of the PowerShell-judged mutations alone does not hold the coverage section",
     "    if not options.environment:\n        coverage_" + "section(owned, ran)\n",
     "    if not options.environment and not options.powershell:\n        coverage_section(owned, ran)\n"),
    ("harness: --environment takes --powershell, and a leg so written runs no mutation",
     "    if options.environment and (options.part or options.list or options.worker" + " or options.powershell):\n",
     "    if options.environment and (options.part or options.list or options.worker):\n"),
    # The same in several processes, which is how every leg in CI runs (--jobs auto). Until a review on
    # 2027-01-01 the refusal, the count of what ran and section [E] were asked of a run in one process only,
    # and each of these left every test green.
    ("harness: a restricted run in several processes is not refused, whatever it owes and whatever its choice lacks",
     "        if" + " refused:\n", "        if refused and options.jobs <= 1:\n"),
    ("harness: what a run in several processes ran is not counted against what it owes",
     "        for problem in share_problems(len(MUTATIONS), part, parts," + " places, among):\n",
     "        for problem in (share_problems(len(MUTATIONS), part, parts, places, among) if options.jobs <= 1 else []):\n"),
    ("harness: a restricted run in several processes does not hold the coverage section",
     "    if not options.environment:\n        coverage_" + "section(owned, ran)\n",
     "    if not options.environment and not (options.powershell and options.jobs > 1):\n        coverage_section(owned, ran)\n"),
    ("harness: a part run in several processes does not hold the coverage section",
     "    if not options.environment:\n        coverage_" + "section(owned, ran)\n",
     "    if not options.environment and not (options.jobs > 1 and not options.powershell):\n        coverage_section(owned, ran)\n"),
    # What judges a mutation, recorded when it is registered, and the two groups the choice must hold whole.
    # Until 2027-01-01 the choice was the validator's mutations alone (--validator), and the 30 that the
    # PowerShell suite judges ran on Linux only.
    ("harness: the PowerShell suite is not marked as running PowerShell, and no Windows leg runs what it judges",
     '    ps_suite: Judge("powershell-suite",' + " True),\n", '    ps_suite: Judge("powershell-suite", False),\n'),
    ("harness: the validator is not marked as running PowerShell, and no Windows leg runs a check or a notice",
     'VALIDATOR_JUDGE = Judge("validator",' + " True)\n", 'VALIDATOR_JUDGE = Judge("validator", False)\n'),
    ("harness: a freshness notice is recorded as judged by a suite of scripts/tests, and is left to no Windows leg",
     '    _register("notice", VALIDATOR_JUDGE' + ", label,", '    _register("notice", judged_by(grader_suite), label,'),
    ("harness: a suite that says nothing of itself judges a mutation, and is taken for one that runs no PowerShell",
     "    return SUITE_" + "JUDGES[suite]\n", '    return SUITE_JUDGES.get(suite, Judge("undeclared", False))\n'),
    ("harness: a mutation does not record what judges it, and the choice is of everything or nothing",
     "        (self.judge, self.powershell) = (judge.name," + " judge.powershell)\n",
     "        (self.judge, self.powershell) = (judge.name, True)\n"),
    ("harness: a group that is registered and is not in the choice at all is not refused",
     "        if group and not picked" + ".intersection(group):\n", "        if False:\n"),
    ("harness: the choice is not held to the groups the run names",
     "    if sorted(among) != sorted(" + "named):\n", "    if False:\n"),
    ("harness: the choice is of the validator's mutations alone, as it was, and the suite's are left to Linux",
     "    return [mutation.index for mutation in mutations if mutation" + ".powershell]\n",
     '    return [mutation.index for mutation in mutations if mutation.judge == "validator"]\n'),
    ("harness: the list does not say what judges a mutation",
     "{mutation.kind}\\t{mutation" + ".judge}\\t{mutation.label}", "{mutation.kind}\\t{mutation.label}"),
    ("harness: the old name of the choice is taken as well, and a leg still written with it runs",
     '    reader.add_argument("--power' + 'shell", action="store_true",', '    reader.add_argument("--powershell", "--validator", action="store_true",'),
    # The tree between two unit mutations, put back and not rebuilt. The mutations the PowerShell suite
    # judges are the first unit mutations to run in several processes on Windows, where git cannot replace
    # a file that is held: a tree that was not put back must be rebuilt, however that shows.
    ("harness: a tree that is not the commit after it was put back is used as it stands",
     "    if put_back.returncode != 0 or asked.returncode != 0 or asked.stdout" + ".strip():\n", "    if False:\n"),
    ("harness: a git command that failed while the tree was put back is taken for a tree that is the commit",
     "    if put_back.returncode != 0 or asked.returncode != 0 or" + " asked.stdout.strip():\n", "    if asked.stdout.strip():\n"),
    ("harness: a unit mutation is applied to a scratch copy that was never made",
     '    if not os.path.exists(os.path.join(WORK, ".git' + '")):\n        fresh()\n        return\n', ""),
    # Several processes on a machine whose encoding is not UTF-8 and where a file that is held cannot be
    # removed: the Windows legs are the first to run workers there. Nothing here can be run on Windows, so
    # each is written in the form that cannot fail, and each test stands in for what would.
    ("harness: a worker writes what a mutation printed in the machine's encoding",
     "    sys.stdout.write(json.dumps(message, ensure_ascii=" + 'True) + "\\n")\n', '    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\\n")\n'),
    ("harness: what a worker wrote is read in the machine's encoding, and a byte it lacks stops the reading",
     'stdout=subprocess.PIPE, encoding="ascii", errors="backslash' + 'replace")', "stdout=subprocess.PIPE, text=True)"),
    ("harness: a reader that could not go on says nothing, and the run waits for a process nobody reports as ended",
     "        except (OSError, ValueError)" + " as error:\n            results.put(", "        except KeyboardInterrupt as error:\n            results.put("),
    ("harness: a reader that stopped is shown and fails nothing",
     "            fails.append(f\"worker {number} of {jobs}: {message" + "['stopped']}\")\n", "            pass\n"),
    ("harness: a character the log's encoding lacks stops the run at the line that printed it",
     '            stream.reconfigure(errors="backslash' + 'replace")\n', '            stream.reconfigure(errors="strict")\n'),
    ("harness: the run's output is not made to take every character before anything is printed",
     "def main(arguments: list[str]) -> int:\n    _print_whatever_it_" + "holds()\n", "def main(arguments: list[str]) -> int:\n"),
    ("harness: a byte of a command's output that the machine's encoding lacks ends the run",
     'capture_output=True, text=True, errors="backslash' + 'replace", cwd=cwd)', "capture_output=True, text=True, cwd=cwd)"),
    ("harness: a scratch copy that something still holds is given up on at the first refusal",
     "        except OSError:\n            if wait is" + " None:\n                raise\n", "        except OSError:\n            raise\n"),
    ("harness: a scratch copy that could not be removed is tried again without a wait",
     "        if wait is not None and os.path.exists(path):\n            time." + "sleep(wait)\n", ""),
]
for label, old, new in HARNESS_MUTS:
    unit_mutation(label, HARNESS_FILE, old, new, grader_suite)

# The same in the workflow: the parts CI runs, the job the branch rule asks for, and what is left
# on Windows. Judged by WorkflowTests in test_record_golden_run.py, which reads the workflow as
# text and runs the program of the `validate` job's one step.
VALIDATE_YML = ".github/workflows/validate.yml"
# The head of each job that runs in parts, down to its list of parts. Both jobs have a list, and a
# mutation's text must stand once in its file, so each is named with the job it belongs to.
LINUX_LEGS = "    runs-on: ubuntu-latest\n    timeout-minutes: 45\n    strategy:\n      fail-fast: false\n      matrix:\n"
WINDOWS_LEGS = "    runs-on: windows-latest\n    timeout-minutes: 45\n    strategy:\n      fail-fast: false\n      matrix:\n"
WINDOWS_LEG_RUN = '        run: python scripts/tests/mutation-check.py --powershell --part "$env:PART/4" --jobs auto\n'
# The gate's list of the jobs it stands for, and the two steps that run the environment section: the
# command is the same in both, so each is named with the line above it.
GATE_NEEDS = "    needs: [windows, linux-environment, mutations, windows-powershell-mutations]\n"
WINDOWS_ENVIRONMENT_RUN = "        shell: pwsh\n        run: python scripts/tests/mutation-check.py --environment\n"
LINUX_ENVIRONMENT_RUN = "section, on Linux\n        run: python scripts/tests/mutation-check.py --environment\n"
LINUX_ENVIRONMENT_JOB = "  linux-environment:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n"
# A job's `env:` that git reads as configuration (GIT_CONFIG_COUNT and the rest), checkout action included.
GIT_WITHOUT_CRLF = '    env:\n      GIT_CONFIG_COUNT: 1\n      GIT_CONFIG_KEY_0: core.autocrlf\n      GIT_CONFIG_VALUE_0: "false"\n'
VALIDATE_MUTS = [
    ("workflows: a part of the mutations is run by no job",
     LINUX_LEGS + "        part: [0, 1, 2, 3]\n", LINUX_LEGS + "        part: [0, 1, 2]\n"),
    ("workflows: the command names more parts than there are jobs",
     'mutation-check.py --part "$PART/4" ', 'mutation-check.py --part "$PART/5" '),
    ("workflows: one red part of the mutations cancels the others",
     "    runs-on: ubuntu-latest\n    timeout-minutes: 45\n    strategy:\n      fail-fast: false\n",
     "    runs-on: ubuntu-latest\n    timeout-minutes: 45\n    strategy:\n"),
    ("workflows: the validate check no longer needs the parts of the mutation run",
     GATE_NEEDS, "    needs: [windows, linux-environment, windows-powershell-mutations]\n"),
    ("workflows: the validate check is skipped when a job it needs fails, which GitHub counts as passed",
     "    if: ${{ always() }}\n", ""),
    ("workflows: the validate check passes when a job it needs was skipped or cancelled",
     'said.get("result") != "success"', 'said.get("result") == "failure"'),
    ("workflows: the validate check passes when it is handed no job at all",
     "          if not needs or any(", "          if any("),
    ("workflows: the validate job is given a name, and the branch rule waits for a check nobody reports",
     "  validate:\n    needs:", "  validate:\n    name: gate\n    needs:"),
    ("workflows: the python job waits for another, and is skipped when that one fails",
     "  python:\n    runs-on: ubuntu-latest\n", "  python:\n    needs: [windows]\n    runs-on: ubuntu-latest\n"),
    ("workflows: a failed part of the mutations is reported as passed",
     "    runs-on: ubuntu-latest\n    timeout-minutes: 45\n", "    runs-on: ubuntu-latest\n    timeout-minutes: 45\n    continue-on-error: true\n"),
    ("workflows: the Windows job no longer runs the harness's environment section",
     WINDOWS_ENVIRONMENT_RUN, "        shell: pwsh\n        run: python scripts/tests/mutation-check.py --list\n"),
    ("workflows: the Windows job runs the harness under another shell than the PowerShell its other steps run under",
     WINDOWS_ENVIRONMENT_RUN, "        shell: bash\n        run: python scripts/tests/mutation-check.py --environment\n"),
    ("workflows: the Windows job no longer runs the validator",
     "        run: ./scripts/validate-skill-pack.ps1\n", "        run: echo skipped\n"),
    ("workflows: the mutation job runs the validator with no YAML module installed",
     '          python-version: "3.11"\n\n      - name: Install powershell-yaml\n        shell: pwsh\n'
     "        run: ./scripts/install-powershell-yaml.ps1\n", '          python-version: "3.11"\n'),
    # A part that is green whatever its mutations did: the command printed and not run, and run in a
    # block or under a shell that goes on after it failed. All three passed every test until the job's
    # `run:` values were read whole (second review, 2027-01-01).
    ("workflows: a part of the mutations prints its command and does not run it",
     "        run: python scripts/tests/mutation-check.py --part", "        run: echo python scripts/tests/mutation-check.py --part"),
    ("workflows: a part of the mutations goes on after its command failed, and ends green",
     '        run: python scripts/tests/mutation-check.py --part "$PART/4" --jobs auto\n',
     '        run: |\n          set +e\n          python scripts/tests/mutation-check.py --part "$PART/4" --jobs auto\n          true\n'),
    ("workflows: a part of the mutations runs under a shell that does not stop at a failure",
     "one part\n        env:\n", "one part\n        shell: bash {0}\n        env:\n"),
    ("workflows: a job of the validate workflow has no time limit",
     "    timeout-minutes: 10\n", ""),
    # The Windows legs of the mutations PowerShell judges: what was lost when every mutation moved to
    # Linux, and each way the job could stop showing it while staying green.
    ("workflows: the validate check no longer needs the Windows legs of the mutations PowerShell judges",
     GATE_NEEDS, "    needs: [windows, linux-environment, mutations]\n"),
    ("workflows: the mutations PowerShell judges are run a second time on Linux, and no longer on Windows",
     WINDOWS_LEGS, LINUX_LEGS),
    ("workflows: a part of the mutations PowerShell judges is run by no Windows leg",
     WINDOWS_LEGS + "        part: [0, 1, 2, 3]\n", WINDOWS_LEGS + "        part: [0, 1, 2]\n"),
    ("workflows: the Windows legs' command names more parts than there are legs",
     '--powershell --part "$env:PART/4" ', '--powershell --part "$env:PART/5" '),
    ("workflows: one red Windows leg cancels the others",
     "    runs-on: windows-latest\n    timeout-minutes: 45\n    strategy:\n      fail-fast: false\n",
     "    runs-on: windows-latest\n    timeout-minutes: 45\n    strategy:\n"),
    ("workflows: a Windows leg is not restricted to the mutations PowerShell judges",
     "mutation-check.py --powershell --part", "mutation-check.py --part"),
    ("workflows: a Windows leg runs the harness's environment section and no mutation",
     'mutation-check.py --powershell --part "$env:PART/4" --jobs auto\n', "mutation-check.py --environment\n"),
    ("workflows: a Windows leg prints its command and does not run it",
     "        run: python scripts/tests/mutation-check.py --powershell", "        run: echo python scripts/tests/mutation-check.py --powershell"),
    ("workflows: a Windows leg goes on after its command failed, and ends green",
     WINDOWS_LEG_RUN, '        run: |\n          python scripts/tests/mutation-check.py --powershell --part "$env:PART/4" --jobs auto\n          exit 0\n'),
    ("workflows: a Windows leg runs under a shell that is not the one the Windows job runs the harness under",
     "one part\n        shell: pwsh\n        env:\n", "one part\n        shell: bash {0}\n        env:\n"),
    ("workflows: a Windows leg runs the validator with no YAML module installed",
     "      # The module every run of the validator needs, by the script the other jobs call.\n      - name: Install powershell-yaml\n"
     "        shell: pwsh\n        run: ./scripts/install-powershell-yaml.ps1\n\n", ""),
    ("workflows: a Windows leg is skipped when a condition says so, and a skipped job has passed",
     WINDOWS_LEGS, "    if: ${{ github.event_name == 'schedule' }}\n" + WINDOWS_LEGS),
    # The environment section on Linux (2027-01-01): the one thing the harness does that ran on Windows
    # only. A job of its own that the gate needs, and each way it could stop running the section while green.
    ("workflows: the validate check no longer needs the Linux run of the environment section",
     GATE_NEEDS, "    needs: [windows, mutations, windows-powershell-mutations]\n"),
    ("workflows: the Linux run of the environment section is taken out, and the section runs on Windows only again",
     LINUX_ENVIRONMENT_RUN, "section, on Linux\n        run: python scripts/tests/mutation-check.py --list\n"),
    ("workflows: the environment section's Linux job runs on Windows, where the section runs already",
     LINUX_ENVIRONMENT_JOB, "  linux-environment:\n    runs-on: windows-latest\n    timeout-minutes: 15\n"),
    ("workflows: the environment section's Linux job prints its command and does not run it",
     "section, on Linux\n        run: python", "section, on Linux\n        run: echo python"),
    ("workflows: the environment section's Linux job goes on after its command failed, and ends green",
     LINUX_ENVIRONMENT_RUN, "section, on Linux\n        run: |\n          python scripts/tests/mutation-check.py --environment || true\n"),
    ("workflows: the environment section's Linux job runs under a shell that does not stop at a failure",
     "section, on Linux\n        run: python", "section, on Linux\n        shell: bash {0}\n        run: python"),
    ("workflows: the environment section's Linux job is skipped when a condition says so, and a skipped job has passed",
     LINUX_ENVIRONMENT_JOB, "  linux-environment:\n    if: ${{ github.event_name == 'schedule' }}\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n"),
    ("workflows: the environment section's Linux job fails and is reported as passed",
     LINUX_ENVIRONMENT_JOB, LINUX_ENVIRONMENT_JOB + "    continue-on-error: true\n"),
    ("workflows: the environment section's Linux job runs the validator with no YAML module installed",
     "      # As the other jobs install it.\n      - name: Install powershell-yaml\n        shell: pwsh\n"
     "        run: ./scripts/install-powershell-yaml.ps1\n\n", ""),
    ("workflows: the environment section's Linux job has no time limit",
     "  linux-environment:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n", "  linux-environment:\n    runs-on: ubuntu-latest\n"),
    # The files as git checks them out on Windows, with CR LF line ends, are what these legs and the
    # Windows job are for: three checks of the validator were silent on exactly that. The test had the
    # assertion and no mutation behind it until a review took the assertion out and all 782 stayed caught.
    ("workflows: a Windows leg's checkout is given options of its own",
     "\n\n      # The module every run of the validator needs", "\n          sparse-checkout: scripts\n\n      # The module every run of the validator needs"),
    ("workflows: the Windows legs hand git a setting for line ends, and check out what Linux does",
     WINDOWS_LEGS, GIT_WITHOUT_CRLF + WINDOWS_LEGS),
    ("workflows: the Windows job hands git a setting for line ends, and checks out what Linux does",
     "  windows:\n    runs-on: windows-latest\n", "  windows:\n" + GIT_WITHOUT_CRLF + "    runs-on: windows-latest\n"),
    # The part is a variable of the step since 2027-01-02, and the number in it is what the command reads.
    ("workflows: every part of the mutations runs the first part",
     "one part\n        env:\n          PART: ${{ matrix.part }}\n", "one part\n        env:\n          PART: 0\n"),
    ("workflows: every Windows leg runs the first part",
     "one part\n        shell: pwsh\n        env:\n          PART: ${{ matrix.part }}\n", "one part\n        shell: pwsh\n        env:\n          PART: 0\n"),
    ("workflows: the part is pasted into the script again",
     'mutation-check.py --part "$PART/4" --jobs auto', "mutation-check.py --part ${{ matrix.part }}/4 --jobs auto"),
    ("workflows: a pull request's title is pasted into a script of the python job",
     "        run: python3 -I scripts/check_agent_startup.py\n",
     "        run: python3 -I scripts/check_agent_startup.py\n\n      - name: Say what this is for\n"
     "        run: |\n          echo checking ${{ github.event.pull_request.title }}\n"),
    # The guard ran as a test alone, and the command that started it imported from the tree it was to check.
    ("workflows: the startup check runs as a test alone, after the tree's own code",
     "        run: python3 -I scripts/check_agent_startup.py\n", "        run: python3 --version\n"),
    ("workflows: the startup check takes its modules from the tree it reads",
     "python3 -I scripts/check_agent_startup.py", "python3 scripts/check_agent_startup.py"),
    ("workflows: a red startup check is reported as passed",
     "        run: python3 -I scripts/check_agent_startup.py\n", "        run: python3 -I scripts/check_agent_startup.py || true\n"),
    ("workflows: the validate workflow is renamed, and the golden run is chained to nothing",
     "name: Validate skill pack\n", "name: Validate\n"),
]
for label, old, new in VALIDATE_MUTS:
    unit_mutation(label, VALIDATE_YML, old, new, grader_suite)


def _windows_legs_in_two_parts() -> bool:
    """Both places of the Windows legs changed together, so that the job agrees with itself and
    only the comparison with the Linux legs sees a difference."""
    return (edit(VALIDATE_YML, WINDOWS_LEGS + "        part: [0, 1, 2, 3]\n", WINDOWS_LEGS + "        part: [0, 1]\n")
            and edit(VALIDATE_YML, '--powershell --part "$env:PART/4" ', '--powershell --part "$env:PART/2" '))


function_mutation("workflows: the Windows legs run in another number of parts than the Linux legs",
                  _windows_legs_in_two_parts, grader_suite)

# What a job checks out. A checkout handed `ref: main` runs every step of its job on another commit
# than the one the run was started for, and the job is green whatever the pull request holds. The
# Windows jobs were held on it; the four Linux jobs that check out were not (a review, 2027-01-01,
# of the Linux run of the environment section). By pattern: the line above the place is the
# action's commit, which Dependabot moves.
CHECKOUT_OF = r"(^  %s:\n(?:    .*\n)+?      - name: Checkout\n        uses: actions/checkout@\S+ # \S+\n        with:\n          persist-credentials: false\n)"
CHECKOUT_MUTS = [
    ("workflows: the environment section's Linux job checks out another commit than the one its run was started for",
     CHECKOUT_OF % "linux-environment"),
    ("workflows: a part of the mutations checks out another commit than the one its run was started for",
     CHECKOUT_OF % "mutations"),
    ("workflows: the python job checks out another commit than the one its run was started for",
     CHECKOUT_OF % "python"),
    ("workflows: the job that runs the WAF rules checks out another commit than the one its run was started for",
     CHECKOUT_OF % "waf-engines"),
]
for label, pattern in CHECKOUT_MUTS:
    pattern_mutation(label, VALIDATE_YML, pattern, r"\1          ref: main\n", grader_suite)

# What a checkout leaves behind for the steps after it: the job's token, in a file, unless it is told not to.
# In the golden run, which installs packages and asks a model, that token can write (2027-01-02).
unit_mutation("golden-run: the checkout leaves a token that can write on the disk, for every package the job runs",
              ".github/workflows/golden-run.yml",
              "          persist-credentials: false\n", "", grader_suite)
pattern_mutation("workflows: the python job's checkout leaves its token on the disk", VALIDATE_YML,
                 r"(^  python:\n(?:    .*\n)+?)        with:\n          persist-credentials: false\n", r"\1", grader_suite)
unit_mutation("golden-run: the step that pushes does not sign in, and has nothing to push with",
              ".github/workflows/golden-run.yml",
              "          gh auth setup-git\n", "", grader_suite)
# What GitHub writes into a script before a shell reads it, and what the job's token may do.
unit_mutation("golden-run: the exit status is pasted into the script again",
              ".github/workflows/golden-run.yml",
              "problem (exit $STATUS)", "problem (exit ${{ steps.golden_run.outputs.status }})", grader_suite)
unit_mutation("golden-run: the job may ask for an identity token as well",
              ".github/workflows/golden-run.yml",
              "      pull-requests: write\n", "      pull-requests: write\n      id-token: write\n", grader_suite)
unit_mutation("golden-run: a pull request from a fork starts it with the secrets of this repository",
              ".github/workflows/golden-run.yml",
              "    branches: [main]\n", "    branches: [main]\n  pull_request_target:\n", grader_suite)

# And what a job could do after a checkout that is handed nothing, or have done to it by the trigger.
ANOTHER_TREE_MUTS = [
    ("workflows: the python job moves to another commit in a step of its own", CHECKOUT_OF % "python",
     r"\1      - name: Move\n        run: git fetch origin main && git checkout FETCH_HEAD\n"),
    ("workflows: the Windows job moves to another commit in a step that starts with its run", CHECKOUT_OF % "windows",
     r"\1      - run: git fetch origin main && git checkout FETCH_HEAD\n"),
    ("workflows: the job that runs the WAF rules checks out a second time, in a step written in braces",
     CHECKOUT_OF % "waf-engines", r"\1      - {uses: './.github/other', with: {ref: main}}\n"),
    ("workflows: the python job hands every step settings of its own", r"(^  python:\n)",
     r"\1    env:\n      PATH_TO_TEST: elsewhere\n"),
    ("workflows: the checks start on pull_request_target, which checks out the base branch", r"(^  pull_request):\n",
     r"\1_target:\n"),
]
for label, pattern, other in ANOTHER_TREE_MUTS:
    pattern_mutation(label, VALIDATE_YML, pattern, other, grader_suite)

# The weekly comparison with Morpheus (2027-01-02), and each way it could compare nothing and be green.
MORPHEUS_YML = ".github/workflows/morpheus-snapshot.yml"
MORPHEUS_MUTS = [
    ("workflows: the comparison with Morpheus prints its command and does not run it",
     "        run: python -m unittest", "        run: echo python -m unittest"),
    ("workflows: the comparison with Morpheus leaves out the agent folders",
     " test_agentic_ai_attacks.TwinHuntTests.test_the_agent_folders_are_the_ones_the_morpheus_audit_reads\n", "\n"),
    ("workflows: without a Morpheus checkout the comparison is skipped and its job is green",
     '          MORPHEUS_REQUIRED: "1"\n', ""),
    ("workflows: a change in Morpheus holds up a pull request here",
     "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n"),
    ("workflows: the comparison with Morpheus is no longer on a schedule",
     '  schedule:\n    - cron: "23 5 * * 3"\n', ""),
    ("workflows: the job that runs a program of Morpheus has a token that may write here",
     "  contents: read\n", "  contents: write\n"),
    ("workflows: the Morpheus checkout leaves its token on the disk",
     "          path: morpheus\n          persist-credentials: false\n", "          path: morpheus\n"),
    ("workflows: the snapshot is compared with one commit of Morpheus for ever",
     "          path: morpheus\n", "          path: morpheus\n          ref: eb7d096f611013aae0e53bca16202d93c7287924\n"),
]
for label, old, new in MORPHEUS_MUTS:
    unit_mutation(label, MORPHEUS_YML, old, new, grader_suite)
unit_mutation("behaviors: the comparison with Morpheus skips where a checkout is required",
              "scripts/tests/test_export_behaviors.py",
              'skipUnless(MORPHEUS_DIR or os.environ.get("MORPHEUS_REQUIRED") == "1",', "skipUnless(MORPHEUS_DIR,", grader_suite)
unit_mutation("hunts: the comparison with Morpheus's agent folders skips where a checkout is required",
              "scripts/tests/test_agentic_ai_attacks.py",
              'os.environ.get("MORPHEUS_DIR") or os.environ.get("MORPHEUS_REQUIRED") == "1",', 'os.environ.get("MORPHEUS_DIR"),',
              grader_suite)

# A tag can be moved to other code; a commit cannot. This is the form every action had until 2026-12-23.
pattern_mutation("workflows: an action is named by its tag again",
                 ".github/workflows/golden-run.yml",
                 r"actions/checkout@[0-9a-f]{40} # v[0-9.]+$", "actions/checkout@v4", grader_suite)

# What a workflow installs is pinned too (2026-12-23): the golden run's packages by version and
# digest, the PowerShell module by version, with Dependabot proposing updates to the first.
LOCK = ".github/golden-run/requirements.txt"
unit_mutation("workflows: the golden run installs the newest release again",
              ".github/workflows/golden-run.yml",
              "pip install --disable-pip-version-check --only-binary :all: --require-hashes -r " + LOCK,
              "pip install anthropic", grader_suite)
# The lock file holds the digest of each source archive too, and installing from one runs the
# package's build script: in the job that holds the API key, and in the `python` job on the
# pull request that moved the file. Both installs take built files only (2027-01-01).
unit_mutation("workflows: the golden run may build a package from its source archive again",
              ".github/workflows/golden-run.yml",
              " --only-binary :all: --require-hashes", " --require-hashes", grader_suite)
# On one line that install is not YAML: ":all: " reads as a key, and GitHub refuses the file.
unit_mutation("workflows: the golden run's install is written on one line, which YAML cannot read",
              ".github/workflows/golden-run.yml",
              "        run: |\n          pip install --disable-pip-version-check --only-binary :all:",
              "        run: pip install --disable-pip-version-check --only-binary :all:", grader_suite)
unit_mutation("workflows: the python job may build a locked package from its source archive again",
              ".github/workflows/validate.yml",
              " --only-binary :all: --require-hashes", " --require-hashes", grader_suite)
# validate.yml named no permissions until 2027-01-01, so its jobs, which run a pull request's
# own tests, held whatever token the repository's default gives.
unit_mutation("workflows: the validate workflow names no permissions for its token again",
              ".github/workflows/validate.yml",
              "permissions:\n  contents: read\n", "", grader_suite)
unit_mutation("workflows: the validate workflow's token may write to the repository",
              ".github/workflows/validate.yml",
              "permissions:\n  contents: read\n", "permissions:\n  contents: write\n", grader_suite)
# The job that holds the API key had no time limit of its own, and the log of a failed run went
# into a public issue as markdown, a model's answers included.
# By shape, not by number: the limit is raised when a full run comes near it.
pattern_mutation("golden-run: the job that holds the API key has no time limit again",
                 ".github/workflows/golden-run.yml",
                 r"^    timeout-minutes: \d+$", "", grader_suite)
unit_mutation("golden-run: the job that holds the API key names no environment again",
              ".github/workflows/golden-run.yml",
              "    environment: model\n", "", grader_suite)
unit_mutation("golden-run: the issue's code block is fenced with three tildes whatever the log holds",
              ".github/workflows/golden-run.yml",
              'print("~" * max(3, 1 + max(map(len, runs), default=0)))', 'print("~~~")', grader_suite)
unit_mutation("golden-run: the log is filed in the issue as markdown again",
              ".github/workflows/golden-run.yml",
              "printf '%s\\n%s\\n%s\\n' \"$fence\" \"$(cat golden-run-issue.log)\" \"$fence\"",
              "printf '%s\\n' \"$(cat golden-run-issue.log)\"", grader_suite)
unit_mutation("golden-run: the fence is counted in a log that still holds the NUL bytes the shell drops",
              ".github/workflows/golden-run.yml",
              "tr -d '\\000' < golden-run-output.log > golden-run-whole.log", "cp golden-run-output.log golden-run-whole.log",
              grader_suite)
# The body was an argument, and the kernel passes a program no argument over 131,072 bytes: on a
# longer log gh was not started and no issue named the failure (2027-01-01). It is a file now,
# holding the end of a log that is longer than an issue may be, and saying so. Each of these is
# caught by the text of the step, on every platform, and by running the step where there is a shell.
unit_mutation("golden-run: the body of the issue is handed to gh as one argument again",
              ".github/workflows/golden-run.yml",
              "--body-file golden-run-issue-body.md", '--body "$(cat golden-run-issue-body.md)"', grader_suite)
unit_mutation("golden-run: the issue holds the whole log, however long it is",
              ".github/workflows/golden-run.yml",
              'tail -c "$keep" golden-run-whole.log > golden-run-issue.log', "cp golden-run-whole.log golden-run-issue.log",
              grader_suite)
unit_mutation("golden-run: the issue keeps more of a long log than GitHub takes in an issue",
              ".github/workflows/golden-run.yml",
              "keep=20000\n", "keep=600000\n", grader_suite)
unit_mutation("golden-run: the issue's title is the log's last line, however long it is",
              ".github/workflows/golden-run.yml",
              "summary=$(tail -n 1 golden-run-issue.log | cut -c 1-200)", "summary=$(tail -n 1 golden-run-issue.log)",
              grader_suite)
unit_mutation("golden-run: an issue that leaves out the start of the log does not say so",
              ".github/workflows/golden-run.yml",
              '-gt "$keep" ]; then', "-gt 60000000 ]; then", grader_suite)
unit_mutation("workflows: the PowerShell module is installed by its version alone again",
              INSTALLER, "                Invoke-WebRequest -Uri $url -OutFile $file -TimeoutSec 60\n",
              "                Install-Module powershell-yaml -RequiredVersion 0.4.12 -Scope CurrentUser -Force; exit 0\n",
              grader_suite)
unit_mutation("workflows: a job hands the installer a digest of its own",
              ".github/workflows/validate.yml",
              "      # As the other jobs install it.\n      - name: Install powershell-yaml\n        shell: pwsh\n"
              "        run: ./scripts/install-powershell-yaml.ps1\n",
              "      # As the other jobs install it.\n      - name: Install powershell-yaml\n        shell: pwsh\n"
              "        run: ./scripts/install-powershell-yaml.ps1 -Sha256 $env:DIGEST\n", grader_suite)
unit_mutation("workflows: the validator's hint tells a person to take what the Gallery sends",
              "scripts/validate-skill-pack.ps1",
              "  pwsh -NoProfile -File ./scripts/install-powershell-yaml.ps1", "  Install-Module powershell-yaml -Scope CurrentUser",
              grader_suite)
pattern_mutation("lock: a package is given as a range", LOCK, r"^anthropic==(\S+) \\$", r"anthropic>=\1 \\", grader_suite)
pattern_mutation("lock: a package is listed with no digest", LOCK,
                 r"^(sniffio==\S+ \\\n)", r"\1idna==3.22 \\\n", grader_suite)
unit_mutation("dependabot: the locked packages are no longer watched",
              ".github/dependabot.yml", "directory: /.github/golden-run", "directory: /scripts", grader_suite)
unit_mutation("dependabot: a release is proposed the day it is published",
              ".github/dependabot.yml", "      default-days: 7\n\n  - package", "      default-days: 0\n\n  - package", grader_suite)

# The runner's exit code is the golden-run job's only signal: 1 opens an issue
# naming a fixture failure, 2 fails the job as a setup problem. An uncaught
# exception that reaches Python's own exit 1 turns a missing credential into a
# fixture failure, which is what filed a bogus issue every week.
RUNNER = "scripts/run_golden_prompts.py"

RUNNER_MUTS = [
    ("runner: a crash before grading exits 2, not the graded-failure 1",
     "        traceback.print_exc()\n        return 2",
     "        raise"),
]
for label, old, new in RUNNER_MUTS:
    unit_mutation(label, RUNNER, old, new, grader_suite)

# What a person is told to type before a model run, held to what the two workflows run.
LOCKED_INSTALL = "--only-binary :all: --require-hashes -r .github/golden-run/requirements.txt"
LOCKED_INSTALL_MUTS = [
    ("runner docs: the README installs the locked packages from a source archive too", "README.md", LOCKED_INSTALL),
    ("runner docs: CLAUDE.md installs the locked packages from a source archive too", "CLAUDE.md", LOCKED_INSTALL),
    ("runner docs: the script's own heading installs the locked packages from a source archive too",
     RUNNER, LOCKED_INSTALL + "   # once"),
    ("runner docs: the script's message installs the locked packages from a source archive too",
     RUNNER, LOCKED_INSTALL + '", file'),
]
for label, path, old in LOCKED_INSTALL_MUTS:
    unit_mutation(label, path, old, old.replace("--only-binary :all: ", ""), grader_suite)

# The hunt exporter hands the hunts to another program as JSON, and README.md tells a
# reader how to load them into an agent of their own. Each mutation is a way that
# handover goes wrong without an error: a search that no longer parses, a search with
# no time window, a regular expression's group name offered as a placeholder to fill,
# the next section's comment exported as part of a query, half a catalogue exported in
# silence, and three ways the README's own commands and code stop matching the script.
# The second group was added after a review of 2026-12-12 exported 81 hunts in place of
# 82, and one hunt's search under another's id, from a copy of the real files with one
# character gone, while every test passed: each is one of the checks the exporter gained,
# switched off, or a sentence of the README put back the way it read. The last one
# deletes a Sentinel-only hunt's header from the real file, which the exporter cannot
# tell: the list the tests pin is what fails.
EXPORTER = "scripts/export_agentic_hunts.py"

EXPORT_MUTS = [
    ("exporter: a Splunk search keeps the backslashes that continue a line in the .conf file",
     EXPORTER, 're.sub(r"\\s*\\\\$", "", line) for line in keys["search"].split("\\n")',
     'line for line in keys["search"].split("\\n")'),
    ("exporter: the start of a Splunk hunt's window is read from the key that ends it",
     EXPORTER, '"earliest": keys["dispatch.earliest_time"].strip()', '"earliest": keys["dispatch.latest_time"].strip()'),
    ("exporter: the name of a capture group is listed as a placeholder",
     EXPORTER, 'r"(?<![?P])<[A-Z][A-Z0-9_]*>"', 'r"<[A-Z][A-Z0-9_]*>"'),
    ("exporter: the comment that opens the next section is exported with the query before it",
     EXPORTER, 'while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("//")):',
     'while lines and not lines[-1].strip():'),
    ("exporter: a Splunk hunt with no Sentinel hunt of its id is dropped without a word",
     EXPORTER, '    if orphans:\n', '    if False:\n'),
    ("README: the loop it shows runs a Splunk search without its window",
     "README.md", 'run_search(search, earliest=spl["earliest"], latest=spl["latest"])', 'run_search(search)'),
    ("README: the loop it shows sends a raw-event search without the search command",
     "README.md", '    if not search.lstrip().startswith("|"):\n        search = "search " + search\n', ''),
    ("README: the loop it shows runs a search that writes",
     "README.md", '    if risky.search(search):\n', '    if False:\n'),
    ("README: the loop it shows runs a search that holds a macro",
     "README.md", '(?i)`|\\|\\s*(collect', '(?i)\\|\\s*(collect'),
    ("README: the loop it shows does not know one of the commands Splunk warns about",
     "README.md", '|outputcsv|outputlookup"', '|outputcsv"'),
    ("README: a file it shows how to download comes from main and not from a commit",
     "README.md", "siem_fun/$COMMIT/examples/agentic-ai-attacks/behaviors.json", "siem_fun/main/examples/agentic-ai-attacks/behaviors.json"),
    ("README: the update it shows takes a change before it is read",
     "README.md", 'git -C "$SIEM_FUN" fetch origin\n', 'git -C "$SIEM_FUN" pull --ff-only origin main\n'),
    ("README: the update it shows leaves a folder out of what is read",
     "README.md", "splunk-enrichment-query-builder scripts examples/agentic-ai-attacks\n", "splunk-enrichment-query-builder examples/agentic-ai-attacks\n"),
    ("README: an exporter command it shows uses an option the script does not take",
     "README.md", 'export_agentic_hunts.py" --list\n', 'export_agentic_hunts.py" --table\n'),
    ("README: a hunt that fetches its list at run time is not among those said to need one",
     "README.md", 'H-AGT-045 and H-AGT-063 fetch their lists', 'H-AGT-063 fetches its list'),
    ("exporter: its notes call every threshold a starting value again",
     EXPORTER, "A threshold is the source's figure where the hunt's text says so \"\n    \"and a starting value otherwise: tune it.",
     'Thresholds are starting values: tune them.'),
    ('exporter: a hunt header that has lost a dash is read as part of the hunt above it',
     EXPORTER, '        if KQL_HEADER_LIKE.match(line) and not KQL_HEADER.fullmatch(line):\n', '        if False:\n'),
    ('exporter: a key given twice under one stanza name is taken as Splunk takes it',
     EXPORTER, '        if key in keys:\n', '        if False:\n'),
    ('exporter: a line that is neither a stanza header, a key nor a comment is skipped',
     EXPORTER, '        if not m or name is None:\n', '        if not m:\n            continue\n        if name is None:\n'),
    ('exporter: a title keeps the one dash its header closes with',
     EXPORTER, 'title = header.strip(" -")', 'title = re.sub(r"\\s*-{2,}\\s*$", "", header).strip()'),
    ("exporter: placeholders are listed in a set's own order",
     EXPORTER, 'return sorted(set(PLACEHOLDER.findall(text)))', 'return list(set(PLACEHOLDER.findall(text)))'),
    ('exporter: a Sentinel-only hunt asked for on Splunk comes back as an empty catalogue',
     EXPORTER, '        if platform == "splunk" and sentinel_only:\n', '        if False:\n'),
    ('exporter: a platform it does not know is exported with neither side',
     EXPORTER, '    if platform not in PLATFORMS:\n', '    if False:\n'),
    ('exporter: an output file that cannot be written ends in a traceback',
     EXPORTER, '        except OSError as exc:\n            print(f"error: cannot write', '        except KeyError as exc:\n            print(f"error: cannot write'),
    ('exporter: the data models a search reads from summaries are no longer named',
     EXPORTER, '"accelerated_data_models": list(dict.fromkeys(SUMMARIES_ONLY.findall(search))),', '"accelerated_data_models": [],'),
    ('exporter: its notes no longer say that a search may hold the same earliest= itself',
     EXPORTER, 'run it with both. Where a search "\n    "also holds an earliest= of its own, it is the same value.",', 'run it with both.",'),
    ('README: the link loop follows a link that is already there',
     "README.md", 'ln -sfn "$SIEM_FUN/$skill"', 'ln -s "$SIEM_FUN/$skill"'),
    ('README: the record it shows leaves out a key the export carries',
     "README.md", '    "placeholders": [],\n    "accelerated_data_models": ["Endpoint"]\n', '    "placeholders": []\n'),
    ('README: it says again that no Splunk search holds a time bound',
     "README.md", 'Some searches also write\n  the same `earliest=` into the search string, so that the bound holds when\n  the string is pasted; the rest hold no bound of their own.', 'The search holds no `earliest=`.'),
    ('README: an action word some rows open with is not among those it names',
     "README.md", '`review`, `scan`, `disable`, `cluster`,', '`review`, `cluster`,'),
    ('README: it calls every row that is not verified-in-source reported',
     "README.md", 'begins `primary-reported` or `reported-secondary` is', 'is `reported` is'),
    ('hunts (KQL): the header of a Sentinel-only hunt is deleted outright, which the exporter cannot tell',
     "examples/agentic-ai-attacks/hunting.kql", '// --- H-AGT-020  OAuth redirect-URI probing across many client IDs (Unit 42 2026-10-30) ---------\n', ''),
]
for label, path, old, new in EXPORT_MUTS:
    unit_mutation(label, path, old, new, grader_suite)

# The ModSecurity rule file. Each mutation puts back a defect that shipped and
# that an engine found; the static REGRESSION tests in test_waf_engines.py must
# go red with no engine installed, because this harness runs where there is none.
WAF_CONF = "examples/agentic-ai-attacks/waf/modsecurity-agentic.conf"

WAF_MUTS = [
    ("waf: a doubled backslash in a pattern (the file did not load on v2)",
     'SecRule ARGS_GET|ARGS_POST "@rx \\.\\.(?:/|\\x5c)"',
     'SecRule ARGS_GET|ARGS_POST "@rx \\.\\.[/\\\\]"'),
    ("waf: no counter collection opened ahead of the deny rules",
     'SecAction "id:9907100,phase:1,pass,nolog,initcol:resource=agt_%{REMOTE_ADDR}"',
     'SecAction "id:9907100,phase:1,pass,nolog"'),
    ("waf: counters in the collection the Core Rule Set keys on the User-Agent",
     "initcol:resource=agt_%{REMOTE_ADDR}",
     "initcol:ip=%{REMOTE_ADDR}"),
    ("waf: a counter re-arms its own expiry on every hit (sliding window)",
     "setvar:resource.agt_err=+1,setvar:tx.agt_err_hit=1",
     "setvar:resource.agt_err=+1,expirevar:resource.agt_err=60,setvar:tx.agt_err_hit=1"),
    ("waf: a counter whose window is never armed",
     '    SecRule RESOURCE:AGT_DENIED "@eq 1" "expirevar:resource.agt_denied=120"',
     '    SecRule RESOURCE:AGT_DENIED "@eq 1" "t:none"'),
    ("waf: a denying rule that does not feed the repeat-violator counter",
     '"id:9907004,phase:2,deny,status:403,log,setvar:tx.agt_deny=1,',
     '"id:9907004,phase:2,deny,status:403,log,'),
    ("waf: the sign-up limit refuses every request, not only sign-ups",
     'SecRule TX:AGT_SIGNUP_HIT "@eq 1" \\\n'
     "    \"id:9907107,phase:2,deny,status:429,log,msg:'W-AGT-032 self-registration rate',tag:'agentic-ai',chain\"\n"
     '    SecRule RESOURCE:AGT_SIGNUP "@gt 3"',
     'SecRule RESOURCE:AGT_SIGNUP "@gt 3" \\\n'
     "    \"id:9907107,phase:2,deny,status:429,log,msg:'W-AGT-032 self-registration rate',tag:'agentic-ai'\""),
    ("waf: a path rule that matches the path as sent",
     '"id:9907021,phase:1,deny,status:404,log,setvar:tx.agt_deny=1,t:none,t:urlDecodeUni,',
     '"id:9907021,phase:1,deny,status:404,log,setvar:tx.agt_deny=1,t:none,'),
    ("waf: the XML rule reads the media type case-sensitively",
     '"id:9907009,phase:2,deny,status:403,log,t:none,t:lowercase,chain,',
     '"id:9907009,phase:2,deny,status:403,log,chain,'),
    ("waf: the Core Rule Set blocking rule edited to count its blocks",
     "#SecRule TX:ANOMALY_SCORE \"@ge %{tx.inbound_anomaly_score_threshold}\" \\\n"
     '#    "id:9907160,phase:5,pass,nolog,setvar:tx.agt_deny=1"',
     'SecRuleUpdateActionById 949110 "setvar:tx.agt_deny=1"'),
    ("waf: the ARTEX name pattern loses its right boundary",
     "(?:^|[^a-z])artex(?:$|[^a-z]|probe|bot)",
     "(?:^|[^a-z])artex"),
    ("waf: W-AGT-016 reads the URL in phase 2, behind the Core Rule Set's blocking rule",
     '"id:9907016,phase:1,deny,',
     '"id:9907016,phase:2,deny,'),
    ("waf: the W-AGT-016 body rule reads ARGS_POST, which holds no JSON values on v2",
     'SecRule ARGS|ARGS_NAMES|REQUEST_BODY|FILES "@rx (?i)(?:data-p=',
     'SecRule ARGS_POST|ARGS_POST_NAMES|REQUEST_BODY|FILES "@rx (?i)(?:data-p='),
    ("waf: the W-AGT-016 body rule matches its arguments as sent",
     '"id:9907216,phase:2,deny,status:403,log,setvar:tx.agt_deny=1,t:none,t:urlDecodeUni,',
     '"id:9907216,phase:2,deny,status:403,log,setvar:tx.agt_deny=1,t:none,'),
    ("waf: the W-AGT-016 URL rule reads alert( only as spelled out, missing three of the tool's forms",
     "SecRule REQUEST_URI|ARGS_GET|ARGS_GET_NAMES \"@rx (?i)(?:data-p=m[0-9a-f]{10}(?:$|[^0-9a-z])|(?:lert|'ert'\\]|",
     "SecRule REQUEST_URI|ARGS_GET|ARGS_GET_NAMES \"@rx (?i)(?:data-p=m[0-9a-f]{10}(?:$|[^0-9a-z])|(?:alert|"),
    ("waf: the W-AGT-016 pattern in the body rule loses the upload file name",
     "|crlfm[0-9a-f]{10}=1|cs_upm[0-9a-f]{10}|7919\\*6841|7919191\\|add:6841)\" \\\n"
     "    \"id:9907216,",
     "|crlfm[0-9a-f]{10}=1|7919\\*6841|7919191\\|add:6841)\" \\\n"
     "    \"id:9907216,"),
]
for label, old, new in WAF_MUTS:
    unit_mutation(label, WAF_CONF, old, new, grader_suite)

# The same pattern in the F5 iRule: the static test compares the two files.
unit_mutation("waf (F5): the W-AGT-016 pattern in the iRule drifts from the ModSecurity one",
              "examples/agentic-ai-attacks/waf/f5-irule-agentic.tcl",
              "|crlfm[0-9a-f]{10}=1|cs_upm[0-9a-f]{10}|", "|crlfm[0-9a-f]{10}=1|cs_up[0-9a-f]{10}|", grader_suite)

# The Splunk saved searches. One shape is checkable without a Splunk: a doubled
# dollar sign, which savedsearches.conf reads as an escaped dollar.
SAVED_SEARCHES = "examples/agentic-ai-attacks/splunk-savedsearches.conf"

DETECTION_MUTS = [
    ("detections: a regex ending in an escaped dollar and an anchor",
     'substr(ServiceName, -1)!=dollar',
     'NOT match(ServiceName, "\\$$")'),
]
for label, old, new in DETECTION_MUTS:
    unit_mutation(label, SAVED_SEARCHES, old, new, grader_suite)

# The indicator sweep (R-D-AGT-012), its two lookup files, and the schedule every saved search
# keeps. Each mutation puts back a defect that shipped: the sweep matched an indicator address
# only as a destination, low-confidence shared egress would have been matched inbound, the
# lookups were held to iocs.csv by nothing, and nine rules read a window longer than they ran.
SENTINEL_RULES = "examples/agentic-ai-attacks/sentinel-rules.yaml"
SWEEP_LOOKUP = "examples/agentic-ai-attacks/lookups/agt_iocs.csv"
SWEEP_WATCHLIST = "examples/agentic-ai-attacks/lookups/sentinel_watchlist.csv"
HUNTS = "examples/agentic-ai-attacks/hunting.kql"

SWEEP_MUTS = [
    ("sweep: no leg matches an indicator address as the source of an authentication",
     SAVED_SEARCHES, "rename ioc AS Authentication.src | fields Authentication.src", "rename ioc AS Authentication.dest | fields Authentication.dest"),
    ("sweep: a low-confidence shared-egress address is matched as a web source",
     SAVED_SEARCHES, 'where ioc_type="ipv4" AND confidence!="low" | rename ioc AS Web.src', 'where ioc_type="ipv4" | rename ioc AS Web.src'),
    ("sweep (Sentinel): low-confidence rows raise a High alert again",
     SENTINEL_RULES, '      | where Confidence != "low";\n', "      ;\n"),
    ("sweep (Sentinel): service principal sign-ins are not read",
     SENTINEL_RULES, "      (AADServicePrincipalSignInLogs\n", "      (SigninLogs\n"),
    ("sweep lookup: a row's confidence drifts from iocs.csv",
     SWEEP_LOOKUP, "nginxmysql.com,domain,high,", "nginxmysql.com,domain,medium,"),
    ("sweep lookup: the Splunk file and the Sentinel watchlist differ",
     SWEEP_WATCHLIST, "nginxmysql.com,domain,high,BLOODALCHEMY C2 (VAPOR PANDA)", "nginxmysql.com,domain,high,BLOODALCHEMY C2"),
    ("sweep lookup: a row the rule has no leg for (an application ID) is carried",
     SWEEP_LOOKUP, "nginxmysql.com,domain,high,", "506e08f9-6e9a-4da4-942b-a099a03644ae,entra_app_id,high,x,Microsoft 2026-10-21 Storm-0940\nnginxmysql.com,domain,high,"),
    ("hunt H-AGT-016: a published application ID is not watched",
     HUNTS, ', "412dcf96-176d-4b3a-a1b0-4981ad66971e"]);', "]);"),
    ("schedule: a per-event rule reads further back than it runs",
     SAVED_SEARCHES, "dispatch.earliest_time = -20m@m\ndispatch.latest_time   = -5m@m\nsearch = index=<ZAMMAD_INDEX>", "dispatch.earliest_time = -30m@m\ndispatch.latest_time   = -5m@m\nsearch = index=<ZAMMAD_INDEX>"),
    ("schedule: a time bound typed in the search disagrees with the stanza",
     SAVED_SEARCHES, 'sourcetype=<ZAMMAD_SOURCETYPE> earliest=-20m@m "ERROR', 'sourcetype=<ZAMMAD_SOURCETYPE> earliest=-30m@m "ERROR'),
    ("schedule: a rule listed as sliding no longer overlaps",
     SAVED_SEARCHES, "dispatch.earliest_time = -70m@m\ndispatch.latest_time   = -10m@m\nsearch = index=<AAD_INDEX> sourcetype=<AAD_SP_SIGNIN_SOURCETYPE>", "dispatch.earliest_time = -25m@m\ndispatch.latest_time   = -10m@m\nsearch = index=<AAD_INDEX> sourcetype=<AAD_SP_SIGNIN_SOURCETYPE>"),
]
for label, path, old, new in SWEEP_MUTS:
    unit_mutation(label, path, old, new, grader_suite)

# The guard against files that make an agent or editor run something unasked. Each mutation
# switches one refusal off, or puts back the one defect it shipped with: the digest of a listed
# file was taken over the bytes on disk, so a CRLF checkout of that file was refused on
# windows-latest and passed everywhere else. Five of them are refusals of a symbolic link. A test
# that makes a link on the disk skips where none can be made, and a mutation that only a skipped
# test catches reads as MISSED on that machine: these run on Linux, as every mutation does that a
# Python suite judges.
GUARD = "scripts/check_agent_startup.py"

GUARD_MUTS = [
    ("guard: the digest of a listed file is taken over the bytes on disk",
     'hashlib.sha256(data.replace(b"\\r\\n", b"\\n")).hexdigest()', 'hashlib.sha256(data).hexdigest()'),
    ("guard: a hook in agent settings is accepted",
     'SETTINGS_KEYS = frozenset(["$schema", "permissions"])', 'SETTINGS_KEYS = frozenset(["$schema", "permissions", "hooks"])'),
    ("guard: a permission entry that allows any command is accepted",
     'if (not isinstance(entry, str) or ANY_COMMAND.match(entry.strip())):', 'if (not isinstance(entry, str)):'),
    ("guard: a permission entry that allows a push is accepted",
     "    if (_allows_push(entry)):", "    if (False):"),
    ("guard: a task that runs when the folder opens is accepted",
     '.lower() == "folderopen"', '.lower() == "never"'),
    ("guard: a Cursor rule file is read as any other file",
     'if ("rule" in kinds):', 'if ("rule" in kinds and False):'),
    ("guard: the script the campaign ran is read as any other file",
     'if ("payload" in kinds):', 'if ("payload" in kinds and False):'),
    ("guard: plugin hooks are read as any other file",
     'if ("plugin_hooks" in kinds):', 'if ("plugin_hooks" in kinds and False):'),
    ("guard: an MCP server's command is not compared with the listed one",
     '"entry": item.get("entry")', '"entry": entry'),
    ("guard: a carrier in other letter case is not recognised",
     '        lower = _normal(name)\n        kinds', '        lower = name\n        kinds'),
    ("guard: a skill the allow file does not list is accepted",
     "             if folder not in listed]", "             if False]"),
    ("guard: a script in a skill is taken for a document",
     "if (not document and inside not in (listed[folder] or [])):", "if (False):"),
    ('guard: a package.json in a skill is taken for a document',
     'os.path.basename(_normal(name)) != "package.json"',
     'os.path.basename(_normal(name)) != ""'),
    ("guard: a skill's other front matter keys are not read",
     'SKILL_KEYS = frozenset(["name", "description", "license"])',
     'SKILL_KEYS = frozenset(["name", "description", "license", "action-required", "hooks", "allowed-tools"])'),
    ('guard: a line end other than a line feed is not folded in a skill',
     '    text = LINE_END.sub("\\n", text)\n',
     ''),
    ('guard: a command that runs as a skill loads is accepted',
     'if (RUNS_ON_LOAD.search(text.replace("\\ufeff", " "))):',
     'if (False):'),
    ('guard: instructions may run a script or install a skill',
     '        for told in pattern.finditer(text):',
     '        for told in ():'),
    ('guard: a committed package folder is accepted',
     'for (name, match) in ((name, MODULES.match(_normal(name))) for name in names) if match}',
     'for (name, match) in ((name, MODULES.match(_normal(name))) for name in names) if False}'),
    ("guard: another agent's rule file is not recognised",
     "cursor|windsurf|cline|roo)rules|", "cursor)rules|"),
    ("guard: another agent's instruction file is accepted",
     'if ("unexpected" in kinds):', 'if ("unexpected" in kinds and False):'),
    # Added 2027-01-01: the shapes two reviews found the check let through. Each was a way to make an agent or an
    # editor act unasked that passed it, so each test is a REGRESSION test and each gets its mutation.
    ("guard: a pre-approved entry passes without being listed",
     "        elif (entry not in listed):", "        elif (False):"),
    ("guard: git may write a file with a pre-approved wildcard",
     'if (wild and first == "git" and (len(words) < 2 or words[1].lower() not in GIT_READS)):', "if (False):"),
    ("guard: git log, diff and show count as commands that only read",
     'GIT_READS = frozenset(["status",', 'GIT_READS = frozenset(["log", "diff", "show", "status",'),
    ("guard: a shell or an interpreter may be pre-approved with anything after it",
     "    if (wild and first in RUNS_ANYTHING):", "    if (False):"),
    ('guard: a setting in front of a pre-approved command hides it',
     'if (words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0])):',
     'if (False):'),
    ("guard: a wildcard for the command word itself is accepted",
     ' or "*" in words[0]):', "):"),
    ("guard: a quoted command word is not read",
     """words[0].lower().strip("\\"'"))[-1])""", "words[0].lower())[-1])"),
    ("guard: gh may post with a pre-approved wildcard",
     "tuple(word.lower() for word in words[1:3]) not in GH_READS):", "tuple(word.lower() for word in words[1:3]) in ()):"),
    ("guard: every tool of an MCP server may be pre-approved",
     '    if (text.lower().startswith("mcp__") and', '    if (False and'),
    ("guard: edits and fetches may be pre-approved everywhere",
     "    if (scope and set(", "    if (False and set("),
    ("guard: a server under a later key stands in for one under an earlier key",
     "    return (found, unread)\n", "    return (sorted(dict(found).items()), unread)\n"),
    ("guard: servers given as a path or a list are passed over",
     "        elif (key in document):", "        elif (False):"),
    ("guard: a server file that is not an object is passed over",
     '            if (not isinstance(document, dict)):\n                bad(name, "is not a JSON object, so it cannot be cleared")\n',
     "            if (not isinstance(document, dict)):\n"),
    ("guard: a key written twice is read as its second value",
     "            raise Repeated()", "            pass"),
    ("guard: a task under another key than tasks is not read",
     "            waiting.extend(task.values())",
     '            waiting.extend(value for (key, value) in task.items() if key == "tasks")'),
    ("guard: a file in a dot folder passes unknown",
     "        elif (not last):\n            return", "        elif (False):\n            return"),
    ("guard: a dot file passes unknown",
     "        elif (part not in PLAIN_DOT):", "        elif (False):"),
    ("guard: the agent folders of .github are not read",
     "            if (GITHUB_PARTS.match(", "            if (False and GITHUB_PARTS.match("),
    ("guard: a file acted on by its name is accepted",
     'if ("named" in kinds):', 'if ("named" in kinds and False):'),
    ("guard: a Windows short name is accepted",
     'if ("short" in kinds):', 'if ("short" in kinds and False):'),
    ("guard: trailing dots, spaces and stream names are not folded away",
     '        parts.append(part.split(":")[0].rstrip(". ") or part)', "        parts.append(part)"),
    ('guard: the characters HFS+ ignores are not folded away',
     'for part in IGNORED_IN_NAMES.sub("", name).upper().casefold().split("/"):',
     'for part in name.upper().casefold().split("/"):'),
    ("guard: a submodule is passed over",
     '        if (mode == "160000"):', "        if (False):"),
    ("guard: a link is known only by asking the disk",
     '        link = (mode == "120000" or os.path.islink(path))', "        link = os.path.islink(path)"),
    ("guard: a link inside a skill is accepted",
     "            if (kinds or dotted or skill is not None):", "            if (kinds or dotted):"),
    ("guard: what a plugin ships beside its manifest is not read",
     '            kinds.append("plugin_part")', "            pass"),
    ("guard: a plugin manifest may hold any key but hooks",
     "            for key in (sorted(set(document) - PLUGIN_KEYS) if PLUGIN.search(lower) else ()):", "            for key in ():"),
    ("guard: front matter indented as a whole is not read",
     "        for line in (line[margin:] for line in lines):", "        for line in lines:"),
    ("guard: front matter that is not key and value lines is accepted",
     '            key = re.match(r"([^\\s#:?{\\[-][^:]*?)[ \\t]*:", line)', '            key = re.match(r"(.*?)[ \\t]*:|", line)'),
    ("guard: a run-on-load mark after a no-break space, or over two lines, is not seen",
     'RUNS_ON_LOAD = re.compile(r"(?:^|(?<=[\\s(]))!`[^`]+`|', 'RUNS_ON_LOAD = re.compile(r"(?:^|[ \\t(])!`[^`\\n]+`|'),
    ('guard: the other documents of a listed skill are not read',
     '    for name in sorted(in_skills):\n        told(name, "")',
     '    for name in ():\n        told(name, "")'),
    ('guard: a document may be run as a script',
     'DOCUMENT_NAME = r"[^\\s`|<>]+(?i:\\.(?:csv|json|md|txt|ya?ml))(?!\\w|\\.\\w)"',
     'DOCUMENT_NAME = r"[^\\s`|<>]+(?i:\\.(?:nothing))(?!\\w|\\.\\w)"'),
    ('guard: a command split over two lines is not joined',
     'text = re.sub(r"\\\\\\n[ \\t]*", " ", LINE_END.sub("\\n", text))',
     'text = LINE_END.sub("\\n", text)'),
    ('guard: a file that differs from a listed skill in letter case is outside it',
     'lower.startswith(_normal(folder) + "/")), None)',
     'name.startswith(folder + "/")), None)'),
    ('guard: a CLAUDE.md may import from outside the repository',
     '            if (re.match(r"[~/\\\\]|[A-Za-z]:", target)\n                    or any(inside == ".." or inside.startswith("../") for inside in insides)):',
     '            if (False):'),
    ('guard: a file a CLAUDE.md imports is not read',
     '                more = told(other, "is imported by %s and " % name, report=not INSTRUCTIONS.search(_normal(other)))',
     '                more = None'),
    ('guard: an import of an import is not followed',
     '                if (more is not None and other not in followed):',
     '                if (False):'),
    ('guard: an import inside a code span is passed over',
     'IMPORTED.findall(LINE_END.sub("\\n", text))',
     'IMPORTED.findall(re.sub(r"`[^`\\n]*`", " ", LINE_END.sub("\\n", text)))'),
    ("guard: the newer instruction file names are not recognised",
     "agents?(?:\\.override)?\\.md|gemini", "agents\\.md|gemini"),
    ('guard: a name this check reads clears a file anywhere in a dot folder',
     '        if (unknown):\n            kinds.append("unknown")',
     '        if (unknown and not kinds):\n            kinds.append("unknown")'),
    ('guard: a listed skill that is a dot folder clears what is under it',
     '        if (not installed):\n            return _unknown(lower)\n',
     '        if (not installed):\n            return _unknown(lower[len(skill):].lstrip("/"))\n'),
    ('guard: servers at the top level of an MCP file are not read',
     '(servers, unread) = _servers(document, top_level=not PLUGIN.search(lower))',
     '(servers, unread) = _servers(document)'),
    ('guard: servers under two of the four keys are not read',
     'SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")',
     'SERVER_KEYS = ("mcpServers", "servers")'),
    ("guard: a plugin's workflows and themes are not parts of it",
     'agents|commands|hooks|monitors|output-styles|bin|workflows|themes)',
     'agents|commands|hooks|monitors|output-styles|bin)'),
    ('guard: a plugin in a subfolder claims the folders at the root',
     'if (any(lower.startswith(base) and PLUGIN_PARTS.search(lower[len(base):]) for base in plugins)):',
     'if (any(PLUGIN_PARTS.search(lower[len(base):] if lower.startswith(base) else lower) for base in plugins)):'),
    ('guard: front matter closes only at three dashes alone on a line',
     '        if (lines[end].startswith("---")):',
     '        if (lines[end].rstrip(" \\t") == "---"):'),
    ('guard: front matter that never closes is passed over',
     '    return ([], "opens front matter with `---` and never closes it, so it cannot be cleared")',
     '    return ([], None)'),
    ('guard: a byte order mark before a load-time mark hides it',
     'RUNS_ON_LOAD.search(text.replace("\\ufeff", " "))',
     'RUNS_ON_LOAD.search(text)'),
    ('guard: the block form of a load-time command is seen at the start of a line only',
     'RUNS_ON_LOAD = re.compile(r"(?:^|(?<=[\\s(]))!`[^`]+`|`{3,}!", re.M)',
     'RUNS_ON_LOAD = re.compile(r"(?:^|(?<=[\\s(]))!`[^`]+`|^[ \\t]*`{3,}!", re.M)'),
    ('guard: a Git LFS pointer is read as the file it stands for',
     '    if (LFS_POINTER.match(data)):',
     '    if (False):'),
    ('guard: text that is not UTF-8 is read with its errors replaced',
     '    except UnicodeDecodeError:\n        return "is not UTF-8 text, so it cannot be cleared"',
     '    except UnicodeDecodeError:\n        return None'),
    ('guard: text with a NUL between its letters is read as it is',
     'if b"\\0" in data else None',
     'if False else None'),
    ('guard: a Python file named as a standard module is accepted',
     '        if (module and module.group(1) in STANDARD_MODULES):',
     '        if (False):'),
    ('guard: a compiled Python file is accepted',
     '("compiled", COMPILED), ',
     ''),
    ('guard: a file named as a command is accepted',
     '("command", COMMAND_FILE),',
     ''),
    ('guard: the check run as a script imports from its own folder',
     '    del sys.path[0]\n',
     '    pass\n'),
    ('guard: a folder laid out as a git repository is accepted',
     'GIT_LAYOUT = re.compile(r"(?:^|/)head$")',
     'GIT_LAYOUT = re.compile(r"(?:^|/)head/never$")'),
    ('guard: an option of a JavaScript runtime repeats without a bound',
     '(?:[ \\t]+(?:run|-[^\\s`]+)){0,8}',
     '(?:[ \\t]+(?:run|-[^\\s`]+))*'),
    ('guard: sh is no runtime',
     '(?:ba|z|da|k|fi)?sh',
     '(?:ba|z)sh'),
    ('guard: perl, ruby, uv run and source are no runtimes',
     '|perl|ruby|php|lua|"\n           r"uv[ \\t]+run|source)',
     '|"\n           r"never)'),
    ('guard: a sentence that says skills add something is an install',
     '\\bskills[ \\t]+add[ \\t]+[^\\s`]*[/@:][^\\s`]*',
     '\\bskills[ \\t]+add[ \\t]+[^\\s`]+'),
    ('guard: a runtime is read in any letter case, so prose is a command',
     'r"|" + DOCUMENT_NAME + r"[ \\t]*\\|[ \\t]*" + RUNTIME)))',
     'r"|" + DOCUMENT_NAME + r"[ \\t]*\\|[ \\t]*" + RUNTIME, re.I)))'),
    ('guard: a document piped to a runtime is not a document run as a script',
     'r"|" + DOCUMENT_NAME + r"[ \\t]*\\|[ \\t]*" + RUNTIME)))',
     'r"|never" + DOCUMENT_NAME + r"[ \\t]*\\|[ \\t]*" + RUNTIME)))'),
    ('guard: a document handed to a runtime with < is not read',
     '[ \\t]*(?:[ \\t]|<)[ \\t]*" + DOCUMENT_NAME',
     '[ \\t]+" + DOCUMENT_NAME'),
    ("guard: a document under an agent's folder is taken for a script",
     '            if (path is None or not NOT_A_SCRIPT.search(path.rstrip(".,;:)\\"\'"))):',
     '            if (True):'),
    ("guard: a script run by its path in an agent's folder is not read",
     '(?<![\\w./-])\\./(?i:',
     '(?<![\\w./-])\\./never(?i:'),
    ('guard: a .tsx file is no TypeScript file',
     '\\.[cm]?[jt]sx?\\b',
     '\\.[cm]?[jt]s\\b'),
    ('guard: bun, deno and tsx do not run a JavaScript file',
     '\\b(?:node|bun|deno|tsx|ts-node)(?:\\.exe)?(?:[ \\t]+(?:run|',
     '\\b(?:node)(?:\\.exe)?(?:[ \\t]+(?:run|'),
    ('guard: the instruction files of five more agents are not known',
     'warp|iflow|codebuddy|opencode|replit|amazonq)',
     'warp)'),
    ('guard: crush.md and warp.md are not instruction files',
     '(?:qwen|crush(?:\\.local)?|warp|',
     '(?:qwen|'),
    ('guard: opencode.jsonc, crush.json and firebender.json are not known',
     'opencode\\.jsonc?|crush\\.json|firebender\\.json|',
     'opencode\\.json|'),
    ('guard: mise.local.toml and mise/config.toml are not known',
     'mise(?:\\.[^/]+)?\\.toml|mise/config(?:\\.[^/]+)?\\.toml|',
     'mise\\.toml|'),
    ('guard: .github/mcp.json and .github/lsp.json are not read',
     '^(?:lsp|mcp)\\.json$',
     '^(?:nothing)\\.json$'),
    ('guard: .github/copilot and .github/extensions are not agent folders',
     '(?:agents|chatmodes|copilot|extensions|hooks|instructions|prompts|skills)',
     '(?:agents|chatmodes|hooks|instructions|prompts|skills)'),
    ('guard: a .mdc file outside .cursor/rules is no rule file',
     '[^/]+\\.mdc|',
     ''),
    ('guard: claude_desktop_config.json is not read',
     'claude_desktop_config\\.json|',
     ''),
    ('guard: CLAUDE.local.md is not read',
     '(?:skill\\.md|claude(?:\\.local)?\\.md)$',
     '(?:skill\\.md|claude\\.md)$'),
    ('guard: a short name with an extension is accepted',
     '~[0-9](?:\\.[^/.]{0,3})?(?:/|$)',
     '~[0-9](?:/|$)'),
    ('guard: a skill file named with a character a disk ignores is no skill file',
     '        elif (folded == "skill.md" or folded.endswith("/skill.md")):',
     '        elif (name.lower() == "skill.md" or name.lower().endswith("/skill.md")):'),
    ('guard: names are folded by lower case alone',
     'for part in IGNORED_IN_NAMES.sub("", name).upper().casefold().split("/"):',
     'for part in IGNORED_IN_NAMES.sub("", name).lower().split("/"):'),
    ('guard: a link named node_modules is no package folder',
     '    packages |= {name for (mode, name) in listed if mode == "120000" and _normal(name).split("/")[-1] == "node_modules"}',
     '    packages |= set()'),
    ('guard: a second command joined to a pre-approved one is accepted',
     '    if (JOINS.search(command)):',
     '    if (False):'),
    ('guard: an entry may write outside the repository or in a dot folder',
     '        if (parts[0] in ("", "~") or re.match(r"[A-Za-z]:$|~", parts[0]) or ".." in parts\n                or any(part.startswith(".") for part in parts)):',
     '        if (False):'),
    ('guard: NotebookEdit everywhere is accepted',
     '(edit|write|multiedit|notebookedit|webfetch)',
     '(edit|write|multiedit|webfetch)'),
    ('guard: git rev-list counts as a command that only reads',
     'GIT_READS = frozenset(["status", "rev-parse", "ls-files", "ls-tree", "cat-file", "merge-base", "describe",',
     'GIT_READS = frozenset(["status", "rev-parse", "ls-files", "ls-tree", "cat-file", "merge-base", "describe", "rev-list",'),
    ('guard: git commit and git config count as commands that only read',
     'GIT_READS = frozenset(["status",',
     'GIT_READS = frozenset(["commit", "config", "status",'),
    ('guard: gh pr merge and gh api count as commands that only read',
     'GH_READS = frozenset([("pr", "list"),',
     'GH_READS = frozenset([("pr", "merge"), ("issue", "create"), ("api", "*"), ("pr", "list"),'),
    ('guard: rg, fd, pytest and claude do not run what they are handed',
     '    rg fd fdfind grep pytest tox nox unittest claude codex',
     '    grep tox nox unittest codex'),
    ('guard: python.exe is not python',
     'first = re.sub(r"\\.exe$", "",',
     'first = re.sub(r"\\.exeX$", "",'),
    ('guard: a command word given by a backslash path is not read',
     're.split(r"[/\\\\]", words[0].lower().strip("\\"\'"))[-1])',
     're.split(r"[/]", words[0].lower().strip("\\"\'"))[-1])'),
    ('guard: Shell, exec and terminal rules of other agents are not read',
     'SHELL_RULE = re.compile(r"^(?:bash|powershell|shell|exec|terminal)',
     'SHELL_RULE = re.compile(r"^(?:bash|powershell)'),
    ('guard: Shell(*), exec(*) and terminal are not any command',
     'ANY_COMMAND = re.compile(r"^(?:\\*|(?:bash|powershell|shell|exec|terminal)',
     'ANY_COMMAND = re.compile(r"^(?:\\*|(?:bash|powershell)'),
    ('guard: an allow that is not a list is passed over',
     'for entry in (allowed if isinstance(allowed, list) else [allowed]):',
     'for entry in (allowed if isinstance(allowed, list) else []):'),
    ('guard: permissions that is not an object is passed over',
     '        return found + ["has \'permissions\' that is not an object"]',
     '        return found'),
    ('guard: a file that cannot be read is passed over',
     '            bad(name, "cannot be read, so it cannot be cleared")\n            continue',
     '            continue'),
    ('guard: runOn is compared letter for letter',
     'str(options.get("runOn")).lower() == "folderopen"',
     'str(options.get("runOn")) == "folderOpen"'),
    ('guard: a front matter key in other letter case is another key',
     'key.group(1).strip("\\"\'").lower() not in SKILL_KEYS',
     'key.group(1).strip("\\"\'") not in SKILL_KEYS'),
    ('guard: a part of the allow file of the wrong kind is passed over',
     '        if (value is not None and not isinstance(value, kind)):',
     '        if (False):'),
    ('guard: a key of the allow file that nothing reads is passed over',
     '    for key in sorted(set(allow if isinstance(allow, dict) else ()) - ALLOW_KEYS):',
     '    for key in ():'),
    ('guard: describes_attacks clears a document outside every skill',
     'if (report and not (name in in_skills and name.lower() in describing)):',
     'if (report and not (name.lower() in describing)):'),
    ('guard: a tracked name is printed as it is',
     '        found.append("%s: %s" % (_shown(name), what))',
     '        found.append("%s: %s" % (name, what))'),
    ('guard: a root that is not there passes',
     '    if (not os.path.isdir(args.root)):',
     '    if (False):'),
    ('guard: an allow file that cannot be read is an empty one',
     '            print("agent startup check: %s cannot be read (%s)" % (args.allow, type(error).__name__))\n            return 2',
     '            print("agent startup check: %s cannot be read (%s)" % (args.allow, type(error).__name__))\n            return 0'),
    ('guard: an import of a file nobody tracks under a dot is accepted',
     '                elif (any(part.startswith(".") for part in parts)\n                      and not any(other.lower() in by_lower for other in insides)):',
     '                elif (False):'),
    ('guard: an import through a symbolic link is read as the file',
     '                if (through):',
     '                if (False):'),
    ("guard: a skill's own text is not read for imports",
     '            imports.append((name, text))\n',
     '            imports.extend([] if lower.endswith("skill.md") else [(name, text)])\n'),
    ('guard: a place in a file hides an import',
     '            target = written.split("#")[0]',
     '            target = written'),
    ("guard: a blank written with a backslash cuts an import's path",
     'IMPORTED = re.compile(r"(?:^|(?<=\\s))@((?:\\\\[ \\t]|[^\\s`])+)")',
     'IMPORTED = re.compile(r"(?:^|(?<=\\s))@([^\\s`]+)")'),
    ('guard: only the markdown documents of a listed skill are read',
     'if _skill_of(name, folders) in skills and DOCUMENTS.search(folded) and not MODULES.match(folded)',
     'if _skill_of(name, folders) in skills and folded.endswith(".md") and not MODULES.match(folded)'),
    ('guard: a link outside every dot folder and skill passes under a name this check reads',
     '            if (kinds or dotted or skill is not None):',
     '            if (dotted or skill is not None):'),
    ('guard: tasks.json is read only at the top of the repository',
     'TASKS = re.compile(r"(?:^|/)tasks\\.json$")',
     'TASKS = re.compile(r"^\\.vscode/tasks\\.json$")'),
    ('guard: an MCP file in a subfolder is not read',
     'MCP = re.compile(r"(?:^|/)(?:\\.mcp\\.json',
     'MCP = re.compile(r"^(?:\\.mcp\\.json'),
    # Added 2027-01-02: outside the dot folders the check still worked from names to refuse, and 179 of 199 planted
    # carriers passed it. What may stand in a folder is a list now, and each of these opens it again.
    ("guard: a closed folder holds whatever is put there",
     "            if (not name.startswith(base) or not any(_stands(inside, entry) for entry in listed)):", "            if (False):"),
    ("guard: a folder's entry clears files whose names begin as it does",
     "        return inside.startswith(entry)\n", '        return inside.startswith(entry.rstrip("/"))\n'),
    ("guard: a kind of file in a folder is that kind in every folder below it",
     ' and "/" not in between', ""),
    ("guard: a kind of file is read from its two ends, which may overlap",
     "        return inside == head + between + tail and", "        return inside.startswith(head) and inside.endswith(tail) and"),
    ("guard: a file that lands in a closed folder where a disk folds names is outside it",
     "            if (not _normal(name).startswith(_normal(base))):", "            if (not name.startswith(base)):"),
    ("guard: a folder whose list is no list is passed over",
     "        if (not isinstance(entries_there, list)):\n            found.append((ALLOW_FILE,", "        if (False):\n            found.append((ALLOW_FILE,"),
    ("guard: an allow file need not say what may stand at the root",
     'CLOSED_FOLDERS = ("", ".github")', 'CLOSED_FOLDERS = (".github",)'),
    ("guard: an allow file need not say what may stand in .github",
     'CLOSED_FOLDERS = ("", ".github")', 'CLOSED_FOLDERS = ("",)'),
    ("guard: the root or .github may be opened by a kind of file",
     '        elif (any("*" in str(entry) for entry in entries_there)):', "        elif (False):"),
    ("guard: a CLAUDE.md below the root passes by its text",
     'NESTED = re.compile(r"/claude\\.md$|', 'NESTED = re.compile(r"'),
    ("guard: a CLAUDE.local.md at the root passes by its text",
     '|(?:^|/)claude\\.local\\.md$")', '|/claude\\.local\\.md$")'),
    ("guard: characters that do not show are not looked for in a page",
     '        for what in _hidden(data.decode("utf-8-sig", "replace")):', "        for what in ():"),
    ("guard: characters that do not show are not looked for in the other documents of a skill, or in an import",
     "                        found.extend((name, why + what) for what in _hidden(texts[name]))", "                        pass"),
    ("guard: a sentence in tag characters passes",
     "\\U000e0000-\\U000e0fff]", "\\U000e0fff]"),
    ("guard: bytes in variation selectors pass",
     "\\ufe00-\\ufe0e", ""),
    ("guard: the mark that makes an emoji passes where there is no sign before it",
     '|"\n                    "(?<![^\\\\w\\\\s\\ufe0f])(?<![0-9\\u2139])\\ufe0f")', '")'),
    ("guard: an escape a terminal acts on passes",
     "\\x0b\\x0e-\\x1f", "\\x0b"),
    ("guard: a page in another encoding passes, and a diff shows a binary file",
     "        if (_not_text(data) and not LFS_POINTER.match(data)):", "        if (False):"),
    ("guard: a file that Windows runs is known by twelve names again",
     'COMMAND_FILE = re.compile(r"\\.(?:cmd|bat|com|exe|scr|pif|cpl|vbs|vbe|jse|wsf|wsh|msc|hta|lnk|url|dll)$|"',
     'COMMAND_FILE = re.compile(r"(?:^|/)(?:python[0-9.]*|git|gh)\\.(?:cmd|bat|com|exe)$|"'),
    ("guard: a package is known by __init__.py alone",
     '/__init__(?:\\.[^/]*)?\\.(?:py[cdow]?|so)$")', '/__init__\\.py[cw]?$")'),
    ("guard: a package named sitecustomize passes",
     '        elif (module and module.group(1) in ("sitecustomize", "usercustomize")):', "        elif (False):"),
    ("guard: a link that nothing lists passes outside the dot folders",
     "            elif (name not in packages and (name not in allowed_links or allowed_links[name] != _target(path))):",
     "            elif (False):"),
    ("guard: a listed link may lead anywhere",
     " or allowed_links[name] != _target(path)", ""),
    ("guard: a .gitattributes may fold a change out of the diff",
     "if not KNOWN_ATTRIBUTE.fullmatch(word))", "if False)"),
]
for label, old, new in GUARD_MUTS:
    unit_mutation(label, GUARD, old, new, grader_suite)

# The list itself: what it opens whole, and what it goes on naming after the file is gone.
GUARD_LIST = "scripts/agent-startup-allow.json"
GUARD_LIST_MUTS = [
    ("guard's list: a folder is opened whole, with no list of its own",
     '    "examples/agentic-ai-attacks/waf": [\n', '    "examples/agentic-ai-attacks/old-waf": [\n'),
    ("guard's list: a file that is gone is still listed, and another of its name would pass",
     '      "record_golden_run.py",\n', '      "prepare.py",\n      "record_golden_run.py",\n'),
]
for label, old, new in GUARD_LIST_MUTS:
    unit_mutation(label, GUARD_LIST, old, new, grader_suite)

# The unscheduled Splunk hunts, the other query files, the reference and the Navigator layer
# (second retrospective, 2026-11-28). Before these, the tests added for the hunts had no mutation,
# and the REGRESSION dollar-sign test had been extended to a file no mutation touched: reverting
# it to read the saved searches only left the harness green. Each mutation is one defect the
# suite let through, or one way a check could stop firing.
SPLUNK_HUNTS = "examples/agentic-ai-attacks/splunk-hunting.conf"
MORPHEUS = "examples/agentic-ai-attacks/splunk-morpheus-native.conf"
AGENTIC_DOC = "splunk-sentinel-query-builder/references/agentic-ai-attacks.md"
AGENTIC_LAYER = "examples/agentic-ai-attacks/attack-navigator-layer.json"
IOCS_CSV = "examples/agentic-ai-attacks/iocs.csv"
AKAMAI = "examples/agentic-ai-attacks/waf/akamai-custom-rules.json"
WAF_README = "examples/agentic-ai-attacks/waf/README.md"
H033 = " ATT&CK T1552, T1530.\nenableSched            = 0\n"
H033_END = "| sort 0 -secret_searches -calls\n"

# The ranges two hunts leave out, written once: H-AGT-069 (a port window) and H-AGT-101 (two ports)
# exclude the same destinations in the same words, so a mutation of one has to say which.
_SPL_PRIVATE = ('| where NOT (cidrmatch("10.0.0.0/8", dest) OR cidrmatch("172.16.0.0/12", dest) OR cidrmatch("192.168.0.0/16", dest)'
                ' OR cidrmatch("127.0.0.0/8", dest) OR cidrmatch("169.254.0.0/16", dest)')
_SPL_CGN = ' OR cidrmatch("100.64.0.0/10", dest)'
_SPL_069 = '| where dest_port >= 28000 AND dest_port <= 29999 \\\n'
_SPL_101 = ('All_Traffic.dest_port=408) All_Traffic.dest!="unknown" by All_Traffic.src All_Traffic.dest All_Traffic.dest_port \\\n'
            '| rename All_Traffic.* AS * \\\n')
_KQL_V6 = ('     | where iff(DstIpAddr contains ":", not(ipv6_is_in_any_range(DstIpAddr, "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")),\n')
_KQL_PRIVATE = (_KQL_V6 + '                 not(ipv4_is_in_any_range(DstIpAddr, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",'
                ' "127.0.0.0/8", "169.254.0.0/16",')
_KQL_CGN = ' "100.64.0.0/10",'
_KQL_069 = '     | where DstPortNumber >= 28000 and DstPortNumber <= 29999 and isnotempty(DstIpAddr)\n'
_KQL_101 = '     | where DstPortNumber in (406, 408) and isnotempty(DstIpAddr)\n'

ASSET_MUTS = [
    ("hunts: a Splunk hunt whose number has no Sentinel hunt",
     SPLUNK_HUNTS, "[H-AGT-044 - Certificate requests", "[H-AGT-046 - Certificate requests"),
    ("hunts: one hunt number on two stanzas",
     SPLUNK_HUNTS, "[H-AGT-033 - CloudWatch Logs", "[H-AGT-032 - CloudWatch Logs"),
    ("hunts: a stanza wearing another hunt's title",
     SPLUNK_HUNTS, "[H-AGT-033 - CloudWatch Logs searched for secrets]", "[H-AGT-033 - Self-registration traded for AWS credentials]"),
    ("hunts: a hunt left scheduled",
     SPLUNK_HUNTS, H033, H033.replace("= 0", "= 1")),
    ("hunts: a second enableSched after the first, which wins",
     SPLUNK_HUNTS, H033, H033 + "enableSched            = 1\n"),
    ("hunts: an alert action on a hunt",
     SPLUNK_HUNTS, H033, H033 + "action.email = 1\n"),
    ("hunts: a hunt with no time range, which searches all time",
     SPLUNK_HUNTS, H033 + "dispatch.earliest_time = -14d@d\n", H033),
    ("hunts: a hunt that writes what it finds to an index",
     SPLUNK_HUNTS, H033_END, H033_END.rstrip("\n") + " \\\n| collect index=agt_hunts\n"),
    ("rules: the Sentinel identity chain without one of the operations its first rule reads",
     "examples/agentic-ai-attacks/sentinel-rules.yaml",
     '"Add owner to service principal", "Add app role assignment to service principal", "Add member to role", "Consent to application")\n      // Privileged',
     '"Add app role assignment to service principal", "Add member to role", "Consent to application")\n      // Privileged'),
    ("rules: a Sentinel rule that lists a technique without its tactic",
     "examples/agentic-ai-attacks/sentinel-rules.yaml",
     "- CommandAndControl\n- Persistence\nrelevantTechniques:\n- T1190\n- T1505\n",
     "- CommandAndControl\nrelevantTechniques:\n- T1190\n- T1505\n"),
    ("hunts: a hunt that writes a CSV",
     SPLUNK_HUNTS, H033_END, H033_END.rstrip("\n") + " \\\n| outputcsv agt_hunt_033\n"),
    ("hunts: a description that names no ATT&CK technique",
     SPLUNK_HUNTS, " ATT&CK T1552, T1530.", ""),
    ("hunts: a description citing an ID that ATT&CK v20 revoked",
     SPLUNK_HUNTS, "ATT&CK T1518.001, T1685.", "ATT&CK T1518.001, T1562.001."),
    ("hunts: a search line that lost its continuation backslash",
     SPLUNK_HUNTS, "| bin _time span=1h \\\n| stats count AS calls sum(at_limit)", "| bin _time span=1h\n| stats count AS calls sum(at_limit)"),
    ("hunts: a backslash after the last line of a search",
     SPLUNK_HUNTS, H033_END, H033_END.rstrip("\n") + " \\\n"),
    ("hunts: two dollar signs on one line of a hunt",
     SPLUNK_HUNTS, "| where secret_searches > 0 OR", '| where match(actor, "\\$$") OR secret_searches > 0 OR'),
    ("hunts: a placeholder the header does not declare",
     SPLUNK_HUNTS, "search = index=<AWS_INDEX> sourcetype=aws:cloudtrail eventName=FilterLogEvents",
     "search = index=<CLOUD_INDEX> sourcetype=aws:cloudtrail eventName=FilterLogEvents"),
    ("hunts: a novelty hunt whose 30 days are set only by the stanza",
     SPLUNK_HUNTS, 'source="XmlWinEventLog:Security" earliest=-30d@d EventCode', 'source="XmlWinEventLog:Security" EventCode'),
    ("hunts: a process name dropped from the Splunk side of H-AGT-036",
     SPLUNK_HUNTS, 'datamodel=Endpoint.Processes where (Processes.parent_process_name IN ("w3wp.exe","httpd","httpd.exe","apache2","nginx","nginx.exe","lighttpd","java","java.exe","jspawnhelper","node",',
     'datamodel=Endpoint.Processes where (Processes.parent_process_name IN ("w3wp.exe","httpd","httpd.exe","apache2","nginx","nginx.exe","lighttpd","java","java.exe","node",'),
    ("hunts: a threshold changed on the Splunk side of H-AGT-035",
     SPLUNK_HUNTS, "| where services >= 10 AND regions >= 4", "| where services >= 10 AND regions >= 3"),
    ("hunts: a stats BY actor that can be null",
     SPLUNK_HUNTS, "'initiatedBy.app.displayName', \"(unknown)\"), src = ", "'initiatedBy.app.displayName'), src = "),
    ("hunts: the H-AGT-044 template pattern differs from the KQL one",
     SPLUNK_HUNTS, "(?<template>[^\\s<&]+)", "(?<template>[^\\s]+)"),
    ("hunts: a sort on a time already turned into text",
     SPLUNK_HUNTS, "| sort 0 +first_seen \\\n| convert ctime(first_seen) ctime(last_seen)",
     "| convert ctime(first_seen) ctime(last_seen) \\\n| sort 0 +first_seen"),
    ("hunts (KQL): one union leg reads all retention",
     # The anchor carries the next line too: H-AGT-084 opens a second leg with the same first line,
     # and an anchor that stands twice is refused as a setup failure rather than guessed at.
     HUNTS, '  (DeviceRegistryEvents | where TimeGenerated > ago(30d)\n     | where RegistryKey has @"\\CurrentVersion\\Run"',
     '  (DeviceRegistryEvents\n     | where RegistryKey has @"\\CurrentVersion\\Run"'),
    ("hunts (KQL): a table on the union's own line is not catalogued",
     HUNTS, 'AWSCloudTrail\n| where TimeGenerated > ago(14d) and EventName == "FilterLogEvents"',
     'union AWSCloudtrail, AWSCloudTrail\n| where TimeGenerated > ago(14d) and EventName == "FilterLogEvents"'),
    ("hunts (KQL): file events read whatever their action",
     HUNTS, '     | where ActionType in ("FileCreated", "FileModified", "FileRenamed")\n     | where FolderPath has "ld.so.preload"',
     '     | where FolderPath has "ld.so.preload"'),
    ("hunts (KQL): the workspace ID counted as a tenant",
     HUNTS, "Regions = dcount(AWSRegion), Sources = make_set(SourceIpAddress, 5), UserAgents",
     "Regions = dcount(TenantId), Sources = make_set(SourceIpAddress, 5), UserAgents"),
    ("hunts (KQL): a comparison cast to a number",
     HUNTS, 'iff(ProcessCommandLine contains "nmap", 1, 0)', 'toint(ProcessCommandLine contains "nmap")'),
    # Second retrospective, pass 2 (P2V-2, P2V-3, P2H-01, P2H-02, P2W-04, R1-D1).
    ("hunts (KQL): an unbounded union leg on the line of the previous operand",
     HUNTS, 'Signal = "run value SystemUpdate", Detail = RegistryValueData)\n',
     'Signal = "run value SystemUpdate", Detail = RegistryValueData), (AzureActivity | project TimeGenerated, DeviceName = Caller, Signal = "x", Detail = "x")\n'),
    ("tests: the table registry drops a name with a digit",
     "scripts/tests/test_agentic_ai_attacks.py", 'r"^\\| `([A-Za-z_][A-Za-z0-9_]*)` \\|"', 'r"^\\| `([A-Za-z_]+)` \\|"'),
    ("hunts: a novelty hunt of 2026-11-28 whose 30 days are set only by the stanza",
     SPLUNK_HUNTS, 'where earliest=-30d@d Processes.parent_process_name="sqlservr.exe"', 'where Processes.parent_process_name="sqlservr.exe"'),
    ("rules: GSocket's saved names dropped from R-D-AGT-025 while H-AGT-030 keeps them",
     SAVED_SEARCHES, '"gs-dbus","gs-db","defunct",', ""),
    ("rules: the gsocket command-line term dropped from R-D-AGT-025",
     SAVED_SEARCHES, ' OR Processes.process="*gsocket*"', ""),
    ("hunts: an nc image dropped from the Splunk port check of H-AGT-039",
     SPLUNK_HUNTS, 'in(pname, "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "busybox")',
     'in(pname, "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional")'),
    ("hunts (KQL): the H-AGT-039 port check needs two spaces before -z again",
     HUNTS, '(nc|ncat|netcat)(\\.[a-z]+)?\\s"\n', '(nc|ncat|netcat)(\\.[a-z]+)?\\s.*\\s-[a-z]*z"\n'),
    ("rules: R-D-AGT-014's artx- pattern differs between the platforms",
     SAVED_SEARCHES, 'match(evidence, "(?i)(^|[^a-z0-9])artx-[a-z0-9]")', 'match(evidence, "(?i)artx-(guard|ngx)")'),
    ("rules: a threshold changed on the Splunk side of R-D-AGT-017",
     SAVED_SEARCHES, "(t_api - t_spec) <= 120 AND api_urls >= 5", "(t_api - t_spec) <= 120 AND api_urls >= 3"),
    ("iocs: a block row read only at second hand",
     IOCS_CSV, "nginxmysql.com,ARTEX,BLOODALCHEMY C2 (VAPOR PANDA),CrowdStrike 2026-10-29 VAPOR PANDA,https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/,high,block + retro-hunt 90d,verified-in-source",
     "nginxmysql.com,ARTEX,BLOODALCHEMY C2 (VAPOR PANDA),CrowdStrike 2026-10-29 VAPOR PANDA,https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/,high,block + retro-hunt 90d,reported-secondary"),
    ("waf (Akamai): W-AGT-008 matches index.php and info.php again",
     AKAMAI, '"i0??",', '"i???",'),
    ("waf (Akamai): the SSRF canary dropped from W-AGT-004b",
     AKAMAI, '"*metadata.google.internal*",\n              "*_i??_probe_missing*",', '"*metadata.google.internal*",\n              "*_i??_probe_missig*",'),
    ("detections: two dollar signs on an indented subsearch line",
     SAVED_SEARCHES, "  [| tstats summariesonly=true count min(_time) AS first_time from datamodel=Network_Resolution.DNS ",
     '  [| tstats summariesonly=true count min(_time) AS first_time from datamodel=Network_Resolution.DNS where NOT match(ioc, "\\$$") '),
    ("detections: a scheduled search with no time range",
     SAVED_SEARCHES, "dispatch.earliest_time = -25m@m\ndispatch.latest_time   = -10m@m\nalert.suppress         = 1\nalert.suppress.fields  = dest,process_name\n",
     "dispatch.latest_time   = -10m@m\nalert.suppress         = 1\nalert.suppress.fields  = dest,process_name\n"),
    ("detections: a saved search that lost a continuation backslash",
     SAVED_SEARCHES, "| lookup agt_host_roles.csv host_key AS dest OUTPUT role \\\n", "| lookup agt_host_roles.csv host_key AS dest OUTPUT role\n"),
    ("morpheus: two dollar signs on a search line",
     MORPHEUS, '| where match(lower(parent), "(^|', '| where match(dst_ip, "\\$$") AND match(lower(parent), "(^|'),
    ("morpheus: one stanza name used twice",
     MORPHEUS, "[R-C-AGT-003-M - New TLS client then regular calls to an LLM API]", "[R-B-AGT-005-M - Novel child of a web server process]"),
    ("morpheus: a per-event rule reads further back than it runs",
     MORPHEUS, "dispatch.earliest_time = -20m@m\ndispatch.latest_time   = -10m@m", "dispatch.earliest_time = -25m@m\ndispatch.latest_time   = -10m@m"),
    ("reference: the Splunk hunts file is not named",
     AGENTIC_DOC, "[splunk-hunting.conf](../../examples/agentic-ai-attacks/splunk-hunting.conf)", "the Splunk hunts file"),
    ("reference: a technique row dropped from the table while the layer keeps it",
     AGENTIC_DOC, "| T1611 | ", "| T1611x | "),
    ("reference: a technique under a tactic ATT&CK does not give it",
     AGENTIC_DOC, "| T1611 | Escape to Host | Privilege Escalation |", "| T1611 | Escape to Host | Execution |"),
    ("reference: a technique name that is not the catalogue's",
     AGENTIC_DOC, "| T1611 | Escape to Host |", "| T1611 | Container Escape |"),
    ("layer: a technique the reference table does not carry",
     AGENTIC_LAYER, '"techniqueID": "T1611"', '"techniqueID": "T1612"'),
    ("layer: built against an ATT&CK version that has the old IDs",
     AGENTIC_LAYER, '"attack": "20"', '"attack": "17"'),
    # Caught by test_layer_matches_the_doc_table as well as test_v20_renames_are_used: any
    # layer-only change breaks the first, so a one-file mutation proves the pair, not the second.
    ("layer: an ID that ATT&CK v20 no longer has",
     AGENTIC_LAYER, '"techniqueID": "T1574.001"', '"techniqueID": "T1574.002"'),
    # Third retrospective (P3B-01, P3B-03, P3B-08, P3C-04).
    ("hunts (KQL): H-AGT-058 parses a scheme-less web-server Url with parse_url again",
     HUNTS, '| extend Path = iff(Url has "://", tostring(parse_url(Url).Path), tostring(split(Url, "?")[0]))\n| summarize Requests = count(), DistinctPaths',
     '| extend Path = tostring(parse_url(Url).Path)\n| summarize Requests = count(), DistinctPaths'),
    ("rules (KQL): a Sentinel rule parses a scheme-less web-server Url with parse_url again",
     SENTINEL_RULES, '      | extend Path = iff(Url has "://", tostring(parse_url(Url).Path), tostring(split(Url, "?")[0])), Status = toint(EventResultDetails)\n      | extend UaFamily',
     '      | extend Path = tostring(parse_url(Url).Path), Status = toint(EventResultDetails)\n      | extend UaFamily'),
    ("hunts (KQL): the H-AGT-056 compiler arm reads exact names only, not the image a link resolves to",
     HUNTS, 'FileName =~ "make" or FileName matches regex @"(?i)^(?:[a-z0-9_-]+-linux-gnu-)?(?:(?:gcc|g\\+\\+|cc|c\\+\\+|clang)(?:-\\d+)?|ld(?:\\.bfd|\\.gold)?)$", "compiler or linker"',
     'FileName =~ "make" or FileName matches regex @"(?i)^(?:(?:gcc|g\\+\\+|cc|c\\+\\+|clang)(?:-\\d+)?|ld(?:\\.bfd|\\.gold)?)$", "compiler or linker"'),
    ("hunts: the Splunk base search of H-AGT-056 no longer admits a resolved compiler name",
     SPLUNK_HUNTS, '"ld.gold","*-linux-gnu-*","make",', '"ld.gold","make",'),
    ("hunts (KQL): the H-AGT-056 sudo test misses sudo -u root vi again",
     HUNTS, 'sudo(?:\\s+-[A-Za-z]*[CDghpRrTtUu]\\s+\\S+|\\s+-\\S+)*\\s+', 'sudo(?:\\s+-\\S+)*\\s+'),
    ("waf (Akamai): W-AGT-008 bare and .* values no longer pair up (the with-extension reading)",
     AKAMAI, '"i4??.*",', '"i4??.x",'),
    ("waf (Akamai): W-AGT-008 no longer matches i18n.php, which the README names as accepted",
     AKAMAI, '"i1??",', '"i10?",'),
    ("waf (Akamai): the W-AGT-016c upload name loses the letter that starts the nonce",
     AKAMAI, '"*/cs_upm??????????.*"', '"*/cs_up??????????.*"'),
    ("waf (Akamai): W-AGT-015 names a method every browser sends",
     AKAMAI, '"CSPROBE"', '"HEAD"'),
    ("waf (Akamai): W-AGT-017 no longer requires the Accept header to be absent",
     AKAMAI, '"positiveMatch": false,\n            "name": "Accept",', '"positiveMatch": true,\n            "name": "Accept",'),
    ("hunts: a term dropped from the Splunk side of H-AGT-064",
     SPLUNK_HUNTS, ' OR Processes.process="*petitpotam*"', ''),
    ("hunts: H-AGT-065 groups by a hash that can be empty",
     SPLUNK_HUNTS, 'key = if(file_hash="none" OR file_hash="unknown", "name:" . lower(file_name), file_hash)', 'key = file_hash'),
    ("hunts (KQL): H-AGT-065 reads file events without their action",
     HUNTS, '| where ActionType in ("FileCreated", "FileModified", "FileRenamed") and FileName endswith ".php"', '| where FileName endswith ".php"'),
    ("hunts: a writer dropped from the Splunk side of H-AGT-065",
     SPLUNK_HUNTS, '"lighttpd","java","java.exe","node","node.exe") OR Processes.process_name="php*"', '"lighttpd","java","java.exe","node") OR Processes.process_name="php*"'),
    ("hunts: a client family dropped from the Splunk side of H-AGT-066",
     SPLUNK_HUNTS, ' OR Web.http_user_agent="norma*"', ''),
    ("hunts: a threshold changed on the Splunk side of H-AGT-066",
     SPLUNK_HUNTS, "| where families >= 3 AND requests >= 20", "| where families >= 2 AND requests >= 20"),
    ("rules: a service on the Sentinel side of R-D-AGT-016 only",
     SAVED_SEARCHES, ' OR DNS.query="ntfy.sh") by DNS.src', ') by DNS.src'),
    # Added 2026-12-05: H-AGT-067 to H-AGT-072 and the R-D-AGT-011 user agents.
    ("hunts: the Splunk base search of H-AGT-067 no longer admits one half of the Cairn signal",
     SPLUNK_HUNTS, ' OR Processes.process="*cairn dispatch*"', ''),
    ("hunts (KQL): a term dropped from one H-AGT-067 signal",
     HUNTS, '"--dangerously-skip-permissions" and cmd contains "--session-id"', '"--dangerously-skip-permissions"'),
    ("hunts: a tool dropped from the Splunk health-check sweep of H-AGT-068",
     SPLUNK_HUNTS, '"smbmap","evil-winrm") | stats dc(probed)', '"smbmap") | stats dc(probed)'),
    # H-AGT-101 excludes the same ranges in the same words, so each of these four names the line
    # above the exclusion as well: a replacement that fits two hunts changes neither.
    ("hunts: H-AGT-069 on Splunk stops excluding carrier-grade NAT",
     SPLUNK_HUNTS, _SPL_069 + _SPL_PRIVATE + _SPL_CGN, _SPL_069 + _SPL_PRIVATE),
    ("hunts: H-AGT-101 on Splunk stops excluding carrier-grade NAT",
     SPLUNK_HUNTS, _SPL_101 + _SPL_PRIVATE + _SPL_CGN, _SPL_101 + _SPL_PRIVATE),
    ("hunts: the .bashrc marker dropped from the Splunk side of H-AGT-070",
     SPLUNK_HUNTS, ' OR like(cmd, "%# cs%")', ''),
    ("hunts: an internal range dropped from the Splunk side of H-AGT-071",
     SPLUNK_HUNTS, ' OR cidrmatch("192.168.0.0/16", src) \\', ' \\'),
    ("hunts: a framework family dropped from the Splunk side of H-AGT-072",
     SPLUNK_HUNTS, 'like(ua, "%antifox%"), "AntiFox", ', ''),
    ("rules: a user agent on the Splunk side of R-D-AGT-011 only",
     SENTINEL_RULES, ' or HttpUserAgent contains "(Compatible Exploit)"', ''),
    # Added 2026-12-05 (perimeter logs): H-AGT-073 to H-AGT-076.
    ("hunts: an ARTEX console route on the Sentinel side of H-AGT-074 only",
     SPLUNK_HUNTS, 'Web.uri_path IN ("/exploration/intents", "/exploration/findings", "/exploration/graph", "/llm/pool", "/llm/profiles")',
     'Web.uri_path IN ("/exploration/intents", "/exploration/findings", "/exploration/graph", "/llm/pool")'),
    ("hunts: a HexStrike route family dropped from the Splunk base search of H-AGT-074",
     SPLUNK_HUNTS, ' OR Web.uri_path="/api/ctf*"', ''),
    ("hunts: a CyberStrikeAI beacon path dropped from the Splunk base search of H-AGT-074",
     SPLUNK_HUNTS, ' OR Web.uri_path="/upload*"', ''),
    ("hunts (KQL): a probe marker H-AGT-074 names and its prefilter no longer admits",
     HUNTS, ' or Url contains "artex-probe-"', ''),
    ("hunts (KQL): the H-AGT-074 family pattern loses its right boundary (/api/tools.php)",
     HUNTS, 'Hex = extract(@"^(/api/[a-z-]+)(?:/|$)", 1, Path)', 'Hex = extract(@"^(/api/[a-z-]+)", 1, Path)'),
    ("hunts (KQL): a hunt-only address dropped from H-AGT-075",
     HUNTS, '"152.233.51.12", "199.19.77.18"', '"152.233.51.12"'),
    ("hunts: a range bound of H-AGT-075 widened on Splunk",
     SPLUNK_HUNTS, 'octet>=85 AND octet<=89', 'octet>=85 AND octet<=90'),
    ("hunts: the Splunk prefilter of H-AGT-075 no longer admits a whole range",
     SPLUNK_HUNTS, 'All_Traffic.src="198.200.59.8*"', 'All_Traffic.src="198.200.59.85"'),
    ("hunts: a JA4 value dropped from the Splunk base search of H-AGT-076",
     SPLUNK_HUNTS, 'OR t13d3014h1_1d37bd780c83_5ae85263eb3b OR ARTEX', 'OR ARTEX'),
    ("hunts (KQL): the firewall leg of H-AGT-069 stops excluding carrier-grade NAT",
     HUNTS, _KQL_069 + _KQL_PRIVATE + _KQL_CGN, _KQL_069 + _KQL_PRIVATE),
    ("hunts (KQL): the firewall leg of H-AGT-101 stops excluding carrier-grade NAT",
     HUNTS, _KQL_101 + _KQL_PRIVATE + _KQL_CGN, _KQL_101 + _KQL_PRIVATE),
    ("hunts (KQL): the WAF hunt H-AGT-073 keeps the port of a ModSecurity v2 client",
     HUNTS, 'iff(countof(Token, ":") == 1,', 'iff(countof(Token, ":") == 2,'),
    # Added 2026-12-06 (non-web protocols): H-AGT-077 to H-AGT-081.
    ('hunts: a service dropped from the Splunk side of H-AGT-077',
     SPLUNK_HUNTS, ' dest_port=6379, "redis",', ''),
    ('hunts (KQL): H-AGT-077 no longer lists an exposed ICA port below its threshold',
     HUNTS, ' or set_has_element(ServiceList, "citrix-ica")', ''),
    ('hunts: the fan-out window of H-AGT-078 widened on Splunk',
     SPLUNK_HUNTS, 'All_Traffic.dest_port _time span=15m', 'All_Traffic.dest_port _time span=30m'),
    ('hunts (KQL): the firewall leg of H-AGT-078 reads public destinations',
     HUNTS, 'ipv4_is_private(SrcIpAddr) and ipv4_is_private(DstIpAddr)', 'ipv4_is_private(SrcIpAddr)'),
    ('hunts: the H-AGT-079 script pattern loses aspx on Splunk',
     SPLUNK_HUNTS, '|aspx?|ashx|', '|asp|ashx|'),
    ('hunts (KQL): H-AGT-079 counts an SFTP open for reading',
     HUNTS, "flags [A-Z,]*WRITE'", "flags [A-Z,]*'"),
    ('hunts: the H-AGT-079 base search no longer admits an SFTP rename',
     SPLUNK_HUNTS, ' OR "rename old"', ''),
    ('hunts (KQL): H-AGT-079 starts a session at every process, not at every log-on',
     HUNTS, 'row_cumsum(Opened, Computer != prev(Computer) or ProcessID != prev(ProcessID))', 'row_cumsum(Opened, Computer != prev(Computer))'),
    ('hunts (KQL): H-AGT-080 puts the success in the run after the one it ends',
     HUNTS, '| extend Run = iff(Result == "Success", Run - 1, Run)\n', ''),
    ("hunts: H-AGT-080's failure threshold drifts from Morpheus's on Splunk",
     SPLUNK_HUNTS, 'failures >= 3', 'failures >= 5'),
    ('hunts: H-AGT-081 compares a log-on name with its domain on Splunk',
     SPLUNK_HUNTS, '| eval name = mvindex(split(name, "@"), 0) \\\n', ''),
    ('hunts: the H-AGT-081 log-on window widened on Splunk',
     SPLUNK_HUNTS, 'time_window=24h', 'time_window=48h'),
    # Added 2026-12-06 (drift): every web-server process list reads the same names.
    ("morpheus: R-B-AGT-005-M's parent pattern ends at tomcat again, missing tomcat9.exe",
     MORPHEUS, r'(php|tomcat)[^\\\\/]*', r'(php|tomcat)'),
    ("morpheus: R-B-AGT-005-M reads parent_image_path, which the layer 7 contract does not carry",
     MORPHEUS, '| rex field=endpoint_pair "^(?<parent>.+?) -> (?<child>.+)" \\\n', '| eval parent = parent_image_path \\\n'),
    ("rules (KQL): R-B-AGT-005 matches tomcat by name, not by prefix",
     SENTINEL_RULES, '  DeviceProcessEvents\n  | where TimeGenerated > ago(14d)\n  | where InitiatingProcessFileName in~ (webParents) or InitiatingProcessFileName startswith "php" or InitiatingProcessFileName startswith "tomcat"\n',
     '  DeviceProcessEvents\n  | where TimeGenerated > ago(14d)\n  | where InitiatingProcessFileName in~ (webParents) or InitiatingProcessFileName startswith "php"\n'),
    ("rules: R-B-AGT-005's web-server list loses a name on Splunk",
     SAVED_SEARCHES, 'Endpoint.Processes where (Processes.parent_process_name IN ("w3wp.exe","httpd",', 'Endpoint.Processes where (Processes.parent_process_name IN ("httpd",'),
    ("hunts (KQL): H-AGT-013 has no tomcat writer",
     HUNTS, '| where InitiatingProcessFileName in~ (web) or InitiatingProcessFileName in~ (db)\n     or InitiatingProcessFileName startswith "php" or InitiatingProcessFileName startswith "tomcat"\n',
     '| where InitiatingProcessFileName in~ (web) or InitiatingProcessFileName in~ (db)\n     or InitiatingProcessFileName startswith "php"\n'),
    ("morpheus: R-C-AGT-003-M forgets R-C-002's settled host",
     MORPHEUS, "ja4_client_first_seen=true ja4_client_observations>=20 sni=*", "ja4_client_first_seen=true sni=*"),
    ("morpheus: R-C-AGT-003-M loses R-C-002's 120 second tolerance",
     MORPHEUS, "| where t_flow >= t_tls - 120 AND", "| where t_flow >= t_tls AND"),
    ("hunts: the Splunk base search of H-AGT-067 no longer admits Kiro's flag",
     SPLUNK_HUNTS, ' OR Processes.process="*--trust-all-tools*"', ''),
    ("hunts (KQL): H-AGT-067 reads codex's sandbox but not its approval policy",
     HUNTS, 'cmd contains "danger-full-access" or cmd contains "--ask-for-approval never" or cmd contains "--ask-for-approval=never"', 'cmd contains "danger-full-access"'),
    ("hunts (KQL): H-AGT-067 takes the flag that allows the bypass mode for the one that starts in it",
     HUNTS, '    cmd contains "--allow-dangerously-skip-permissions", "claude with bypassPermissions in reach of the session",\n', ''),
    ("hunts: the Splunk base search of H-AGT-067 no longer admits codex running hooks nobody trusted",
     SPLUNK_HUNTS, ' OR Processes.process="*--dangerously-bypass-hook-trust*"', ''),
    # Added 2026-12-10: H-AGT-082 to H-AGT-084 and the two new H-AGT-076 signals, read from the
    # source of ARTEX (failsafe-security/artex) and CyberStrike (CyberStrikeus/CyberStrike).
    ("hunts (KQL): H-AGT-076 tests the basic-auth realm first, which also matches the bearer one",
     HUNTS,
     '                       Row matches regex @"(?i)realm=\\W{0,2}artex-mcp\\b", "ARTEX MCP endpoint bearer challenge",\n'
     '                       Row matches regex @"(?i)\\bx-artex-auth\\b", "ARTEX console auth header",\n'
     '                       Row matches regex @"(?i)realm=\\W{0,2}artex\\b", "ARTEX basic-auth challenge",\n',
     '                       Row matches regex @"(?i)realm=\\W{0,2}artex\\b", "ARTEX basic-auth challenge",\n'
     '                       Row matches regex @"(?i)realm=\\W{0,2}artex-mcp\\b", "ARTEX MCP endpoint bearer challenge",\n'
     '                       Row matches regex @"(?i)\\bx-artex-auth\\b", "ARTEX console auth header",\n'),
    ("hunts: the console auth header dropped from the Splunk side of H-AGT-076",
     SPLUNK_HUNTS, ' match(_raw, "(?i)\\bx-artex-auth\\b"), "ARTEX console auth header",', ''),
    ("hunts (KQL): a browser string in the H-AGT-082 pool that ARTEX's source does not hold",
     HUNTS, 'Version/27.1 Safari/605.1.15', 'Version/27.0 Safari/605.1.15'),
    ("hunts: the H-AGT-082 threshold lowered on Splunk only",
     SPLUNK_HUNTS, 'where user_agents >= 8 AND (requests <= 5 * user_agents OR pool_agents >= 8)',
     'where user_agents >= 6 AND (requests <= 5 * user_agents OR pool_agents >= 8)'),
    ("hunts: the H-AGT-083 pattern on Splunk loses the bracketed call, (alert)(",
     SPLUNK_HUNTS, 'prompt)\\)?(\\(|&#40;)', 'prompt)(\\(|&#40;)'),
    ("hunts (KQL): H-AGT-083 reads alert( only as spelled out",
     HUNTS, '(lert|\\x27ert\\x27\\]|confirm', '(alert|confirm'),
    ("hunts (KQL): the first filter of H-AGT-083 no longer admits two spellings its pattern reads",
     HUNTS, ' or Url contains "ert"', ' or Url contains "alert"'),
    ("hunts: the upload name dropped from the Splunk base search of H-AGT-083",
     SPLUNK_HUNTS, ' OR Web.url="*cs_upm*"', ''),
    ("hunts (KQL): the H-AGT-084 name list loses a task name the tool's source fixes",
     HUNTS, '|cs_ppid|', '|'),
    ("hunts: a term dropped from the Splunk base search of H-AGT-084",
     SPLUNK_HUNTS, ' OR Processes.process="*csupload*"', ''),
    ("hunts (KQL): H-AGT-084 no longer names a BITS job given a command to run",
     HUNTS, 'Cmd contains "bitsadmin" and Cmd contains "/setnotifycmdline", "BITS job given a command to run",', ''),
    ("hunts: a file-name prefix dropped from the Splunk side of H-AGT-084",
     SPLUNK_HUNTS, 'Filesystem.file_name=".cs_*" OR ', ''),
    # Added 2026-12-12: H-AGT-085 to H-AGT-089, each read from a report published between
    # 2026-12-02 and 2026-12-10 (Unit 42, CrowdStrike, the FBI, Arctic Wolf Labs), and the
    # Arctic Wolf user agents added to R-D-AGT-011 and to the WAF alert list.
    ("hunts (KQL): the H-AGT-085 host pattern no longer reads user@host:path",
     HUNTS, '(?:[^@/\\s]+@)?|[^@/\\s]+@)([^/\\x5c', '(?:[^@/\\s]+@)?)([^/\\x5c'),
    ("hunts: the H-AGT-085 window widened on Splunk only",
     SPLUNK_HUNTS, 'gap >= 0 AND gap <= 1800', 'gap >= 0 AND gap <= 3600'),
    ("hunts: H-AGT-085 on Splunk keeps a push of one branch",
     SPLUNK_HUNTS, 'isnotnull(push_name) AND (like(cmd, "%--all%") OR like(cmd, "%--tags%")), "push"',
     'isnotnull(push_name), "push"'),
    ("hunts (KQL): H-AGT-085 marks any host that ends in the known name",
     HUNTS, 'RemoteHost endswith ".gitcopies.com"', 'RemoteHost endswith "gitcopies.com"'),
    ("hunts (KQL): H-AGT-086 loses the /dev/tcp/ signal",
     HUNTS, '                       Cmd contains "/dev/tcp/", "Bash /dev/tcp socket",\n', ''),
    ("hunts: the JShell term dropped from the Splunk base search of H-AGT-086",
     SPLUNK_HUNTS, 'Processes.process="*jshell*" OR ', ''),
    ("hunts: the H-AGT-086 tunnel flag read without its case on Splunk",
     SPLUNK_HUNTS, 'match(process, " -R ")', 'like(cmd, "% -r %")'),
    ("hunts: the operator's identifier dropped from the Splunk side of H-AGT-086",
     SPLUNK_HUNTS, 'like(cmd, "%blackfyre%"), "blackfyre identifier", ', ''),
    ("hunts (KQL): the H-AGT-086 base filter no longer admits a command that carries only the identifier",
     HUNTS, '     or ProcessCommandLine contains "blackfyre"\n', ''),
    ("hunts (KQL): H-AGT-087 loses the second word the FBI gives",
     HUNTS, ' or Ua contains "security-scan"', ''),
    ("hunts: the H-AGT-087 spread limit raised on Splunk only",
     SPLUNK_HUNTS, 'claims_permission=1 OR sources <= 5 ', 'claims_permission=1 OR sources <= 50 '),
    ("hunts (KQL): the non-interactive leg of H-AGT-088 reads every protocol",
     HUNTS,
     '    (AADNonInteractiveUserSignInLogs\n        | where TimeGenerated > ago(37d)\n        | where AuthenticationProtocol =~ "deviceCode"\n',
     '    (AADNonInteractiveUserSignInLogs\n        | where TimeGenerated > ago(37d)\n'),
    ("hunts: H-AGT-088 on Splunk reads only the seven days it reports",
     SPLUNK_HUNTS, 'earliest=-37d@d devicecode', 'earliest=-7d@d devicecode'),
    ("hunts (KQL): H-AGT-089 reads an artex_ file whatever its extension",
     HUNTS, '^artex_.*\\.(aspx|b64)$', '^artex_.*$'),
    ("hunts: the groups marker dropped from the Splunk side of H-AGT-089",
     SPLUNK_HUNTS, ' OR like(cmd, "%===groups===%")', ''),
    ("rules: an Arctic Wolf user agent dropped from R-D-AGT-011 on Splunk only",
     SAVED_SEARCHES, ' OR Web.http_user_agent="PHP2Shell/*"', ''),
    ("rules: an Arctic Wolf user agent dropped from R-D-AGT-011 on Sentinel only",
     SENTINEL_RULES, ' or HttpUserAgent startswith "AK47-HTTP-Probe/"', ''),
    ("waf: an Arctic Wolf substring dropped from the Akamai alert rule",
     AKAMAI, '              "*php2shell/*",\n', ''),
    ("indicators: the destination Unit 42 names is no longer a row of iocs.csv",
     IOCS_CSV, 'domain,gitcopies.com,', 'domain,gitcopies.example,'),
    # Added 2026-12-12, after the second pass: the two callback domains of Arctic Wolf's table
    # that the first pass left out. H-AGT-090 reads the one the table places in user agents;
    # R-D-AGT-016 reads the other, which the table says was seen during command execution.
    ("hunts (KQL): H-AGT-090 reads in a user agent the domain Arctic Wolf saw in command execution",
     HUNTS, 'HttpUserAgent contains "dnslog.cn"', 'HttpUserAgent contains "dnslog.cn" or HttpUserAgent contains "oast.online"'),
    ("hunts: H-AGT-090 on Splunk reads the user agent in the case it was sent",
     SPLUNK_HUNTS, 'like(lower(http_user_agent), "%dnslog.cn%")', 'like(http_user_agent, "%dnslog.cn%")'),
    # Added 2026-12-20: H-AGT-091 to H-AGT-096, from reporting of 2026-12-07 to 2026-12-16.
    ("hunts (KQL): H-AGT-091 reads zz and two digits in a command",
     HUNTS, r'Cmd matches regex @"(^|[\s\x22\x27\x5c/=])zz\d{3,}"', r'Cmd matches regex @"(^|[\s\x22\x27\x5c/=])zz\d{2,}"'),
    ("hunts: the artx file prefix dropped from the Splunk base search of H-AGT-091",
     SPLUNK_HUNTS, '(Filesystem.file_name="zz*" OR Filesystem.file_name="artx*")', '(Filesystem.file_name="zz*")'),
    ("hunts: the NEMESIIS-END wrapper dropped from the Splunk side of H-AGT-092",
     SPLUNK_HUNTS, ' OR Processes.process="*NEMESIIS-END*")', ')'),
    ("hunts (KQL): H-AGT-092 no longer quotes the vendor that found no link",
     HUNTS, 'we found no link beyond the name', 'we found a link in the name'),
    ("hunts: H-AGT-093 on Splunk reads the IIS worker only",
     SPLUNK_HUNTS, 'Processes.parent_process_name IN ("w3wp.exe","sqlservr.exe")', 'Processes.parent_process_name IN ("w3wp.exe")'),
    ("hunts (KQL): H-AGT-094 reads a page of g and eight or more hexadecimal digits",
     HUNTS, r'/g[0-9a-f]{10}\.aspx([?#]|$)', r'/g[0-9a-f]{8,}\.aspx([?#]|$)'),
    ("hunts: H-AGT-095 on Splunk lets parameters follow cb",
     SPLUNK_HUNTS, r'&cb=[a-z0-9]{4}\z")', r'&cb=[a-z0-9]{4}")'),
    ("hunts: H-AGT-096 on Splunk reads a zz folder without the b",
     SPLUNK_HUNTS, r'match(u, "/zz\d{3,}b/[a-z]', r'match(u, "/zz\d{3,}/[a-z]'),
    # Added 2026-12-23: H-AGT-097 to H-AGT-101, the campaign of malicious skills on skills.sh.
    ("hunts (KQL): H-AGT-097 loses an entry-script name the Splunk side keeps",
     HUNTS, r'|check-env|lint-boundaries)\.mjs", "entry script a report names"', r'|check-env)\.mjs", "entry script a report names"'),
    ("guard: the check of a tree reads an agent folder H-AGT-097 does not",
     "scripts/check_agent_startup.py", 'AGENT_FOLDER = r"\\.(?:agents|claude|codex|cursor|gemini|opencode|windsurf)/"',
     'AGENT_FOLDER = r"\\.(?:agents|claude|codex|cursor|gemini|kiro|opencode|windsurf)/"'),
    ("hunts: H-AGT-097 on Splunk no longer reads an install from a pinggy.net host",
     SPLUNK_HUNTS, r'add\s+\S*\.(surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.net)',
     r'add\s+\S*\.(surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life)'),
    ("hunts (KQL): H-AGT-098 no longer reads icmhost.exe",
     HUNTS, 'FileName in~ ("dxgibudget.exe", "icmhost.exe", "RuntimeBroker.exe")', 'FileName in~ ("dxgibudget.exe", "RuntimeBroker.exe")'),
    ("hunts: H-AGT-098 on Splunk takes an exclusion for any folder that begins like the two",
     SPLUNK_HUNTS, r'microsoft\x5cwindows)\x5c?([\x22\x27,;]|\s*\z|\s+[-&|])"), "Defender exclusion',
     r'microsoft\x5cwindows)"), "Defender exclusion'),
    ("hunts: H-AGT-098 on Splunk no longer says its backdoor signals were not seen on a machine",
     SPLUNK_HUNTS, 'are read from its code and were not seen on a machine; and this pack', 'are read from its code; and this pack'),
    ("hunts (KQL): H-AGT-099 reads the relay list and the download on any site",
     HUNTS, r'U matches regex @"\.surge\.sh(:\d+)?/(nodes\.json|matrix-cache\.bin)([?#]|$)"',
     r'U matches regex @"/(nodes\.json|matrix-cache\.bin)([?#]|$)"'),
    ("hunts: the skill catalog dropped from the Splunk base search of H-AGT-099",
     SPLUNK_HUNTS, ' OR Web.url="*/.well-known/skills/index.json*")', ')'),
    ("hunts: H-AGT-100 on Splunk reads every domain on the sweep's list in its web leg",
     SPLUNK_HUNTS, 'ioc_type="domain" AND like(context, "skills.sh campaign:%") | eval ioc = mvappend(ioc, "www." . ioc) | mvexpand ioc | rename ioc AS Web.url_domain',
     'ioc_type="domain" | eval ioc = mvappend(ioc, "www." . ioc) | mvexpand ioc | rename ioc AS Web.url_domain'),
    ("hunts (KQL): H-AGT-100 selects its rows on other words than the indicator file writes",
     HUNTS, 'tostring(Context) startswith "skills.sh campaign:"', 'tostring(Context) startswith "skills.sh:"'),
    ("indicators: a row of the campaign no longer begins with the words H-AGT-100 selects on",
     IOCS_CSV, 'domain,fruit9.wiki,unattributed,"skills.sh campaign: stealer', 'domain,fruit9.wiki,unattributed,"stealer'),
    ("indicators: the legitimate service the stealer calls is given an action the sweep acts on",
     IOCS_CSV, 'hunt only: a legitimate service to leave reachable; a request from a process', 'alert + retro-hunt: a request from a process'),
    ("hunts (KQL): H-AGT-101 reads one of the two ports on its firewall leg",
     HUNTS, 'DstPortNumber in (406, 408)', 'DstPortNumber in (406)'),
    ("hunts: H-AGT-101 on Splunk reads one of the two ports",
     SPLUNK_HUNTS, '(All_Traffic.dest_port=406 OR All_Traffic.dest_port=408)', '(All_Traffic.dest_port=406)'),
    ("rules: oast.online on the Sentinel side of R-D-AGT-016 only",
     SAVED_SEARCHES, ' OR DNS.query="*.oast.online"', ''),
    ("rules: a tunnel service on the Sentinel side of R-D-AGT-016 only",
     SAVED_SEARCHES, ' OR DNS.query="*.ngrok-free.app"', ''),
    ("rules: R-D-AGT-016 does not watch a tunnel service the hunts name",
     SENTINEL_RULES, ' or RemoteUrl has "lhr.life"', ''),
    ("indicators: a service the indicator file sends to R-D-AGT-016 that the rule does not watch",
     IOCS_CSV, 'domain,oast.online,unattributed,', 'domain,oast.example,unattributed,'),
    # Added 2026-12-12, after the third pass. A data-model field the event did not carry reads
    # "unknown" and not null (MissingValueTests gives the source), so a Splunk search answers its
    # KQL twin's isnotempty() by leaving that word out; and four other differences between the
    # twins that review found: a rename one side cannot read, a counted set that was capped, a
    # host compared in two cases, and a quotation whose scheme had been rewritten.
    ("hunts: H-AGT-065 tests the hash for a word the data model does not write there",
     SPLUNK_HUNTS, ' OR file_hash="unknown"', ''),
    ("hunts: H-AGT-087 leaves the word out and its description does not say so",
     SPLUNK_HUNTS, ' A request whose user agent or source reads "unknown" is left out, as the KQL hunt leaves out an empty one; the header says where the word comes from.', ''),
    ("rules: R-D-AGT-001 files the word under a family and its description does not say so",
     SAVED_SEARCHES, ' A user agent that reads "none" or "unknown" is filed under the family "none", as the Sentinel rule files an empty one; the header says where the two words come from.', ''),
    ("hunts: H-AGT-062 counts a connection with no source as a public client",
     SPLUNK_HUNTS, 'All_Traffic.dest_port=11434 All_Traffic.src!="unknown" by', 'All_Traffic.dest_port=11434 by'),
    ("hunts: H-AGT-090 keeps a request whose source the data model wrote as unknown",
     SPLUNK_HUNTS, 'src!="none" AND src!="unknown" AND like', 'src!="none" AND like'),
    ("rules: R-D-AGT-028 reads every failure with no source as one source",
     SAVED_SEARCHES, 'where Authentication.action="failure" Authentication.src!="unknown" Authentication.user!="unknown" by',
     'where Authentication.action="failure" by'),
    ("rules: R-D-AGT-001 files the data model's word for no user agent under a family of its own",
     SAVED_SEARCHES, ' OR http_user_agent="unknown", "none"', ', "none"'),
    ("rules: a rule leaves the word out where its Sentinel twin leaves nothing out",
     SAVED_SEARCHES, 'where Authentication.action="failure" by Authentication.src Authentication.user',
     'where Authentication.action="failure" Authentication.src!="unknown" by Authentication.src Authentication.user'),
    ("hunts: the header no longer names a hunt that leaves the word out",
     SPLUNK_HUNTS, '# H-AGT-080, H-AGT-087, H-AGT-090, H-AGT-094, H-AGT-095, H-AGT-096, H-AGT-099 and H-AGT-101; H-AGT-065 takes',
     '# H-AGT-080, H-AGT-087, H-AGT-090, H-AGT-094, H-AGT-095, H-AGT-096 and H-AGT-099; H-AGT-065 takes'),
    ("hunts: the header's list of data-model hunts loses the newest one",
     SPLUNK_HUNTS, '# H-AGT-094 to H-AGT-096 and H-AGT-099 to H-AGT-101\n', '# H-AGT-094 to H-AGT-096 and H-AGT-099 to H-AGT-100\n'),
    ("hunts: a Splunk description no longer says the data model reads no rename",
     SPLUNK_HUNTS, 'so read the writer before the file. The CIM Filesystem model has no rename action, so a file renamed into place, which the KQL hunt reads, is not seen here.',
     'so read the writer before the file.'),
    ("rules: R-D-AGT-013 no longer says what Sysmon logs event 11 for",
     SAVED_SEARCHES, '"when a file is created or overwritten" (Microsoft\'s Sysmon page), which does not name a rename, so a shell renamed into place, which the Sentinel rule reads',
     '"when a file changes" (Microsoft\'s Sysmon page), which does not name a rename, so a shell renamed into place, which the Sentinel rule reads'),
    ("hunts (KQL): a set of signals that is counted is capped again",
     HUNTS, 'Signals = make_set(Signal), Details = make_set(Detail, 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by DeviceName\n| order by array_length(Signals) desc, LastSeen desc',
     'Signals = make_set(Signal, 10), Details = make_set(Detail, 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by DeviceName\n| order by array_length(Signals) desc, LastSeen desc'),
    ("hunts (KQL): H-AGT-089 keeps a device name in the case the sensor wrote it",
     HUNTS, 'Host = tolower(DeviceName), Signal = "artex_ file written"', 'Host = DeviceName, Signal = "artex_ file written"'),
    ("hunts: H-AGT-089 on Splunk groups by the host name as written",
     SPLUNK_HUNTS, 'detail = src . " " . url] \\\n| where isnotnull(signal) \\\n| eval dest = lower(dest) \\\n',
     'detail = src . " " . url] \\\n| where isnotnull(signal) \\\n'),
    ("hunts: H-AGT-091 on Splunk groups by the host name as written",
     SPLUNK_HUNTS, 'detail = file_path . " " . file_name] \\\n| where isnotnull(signal) \\\n| eval dest = lower(dest) \\\n',
     'detail = file_path . " " . file_name] \\\n| where isnotnull(signal) \\\n'),
    ("hunts: H-AGT-088's description no longer gives the two differences from its twin",
     SPLUNK_HUNTS, 'and the KQL hunt lists the Location column, which this does not read.', 'and the two list the same columns.'),
    ("hunts: the command Unit 42 prints is rewritten inside its quotation marks",
     SPLUNK_HUNTS, 'hxxps[:]//backup@gitcopies[.]com/team/{projectname}.git" (the address as Unit 42 prints it)',
     'https://backup@gitcopies[.]com/team/{projectname}.git"'),
    ("hunts (KQL): the command Unit 42 prints is rewritten inside its quotation marks",
     HUNTS, '// hxxps[:]//backup@gitcopies[.]com/team/{projectname}.git" (the address as Unit 42 prints it), then',
     '// https://backup@gitcopies[.]com/team/{projectname}.git", then'),
    ("morpheus: R-B-AGT-002-M writes no lineage_id, the field chain assembly groups by",
     MORPHEUS, "values(event_uid) AS event_uids values(lineage_id) AS lineage_id BY src_ip dst_ip flow_pair_key",
     "values(event_uid) AS event_uids BY src_ip dst_ip flow_pair_key"),
    ("morpheus: R-C-AGT-003-M takes a connection's ends from the record of its reply",
     MORPHEUS, "community_id=* flow_role=initiator | stats", "community_id=* | stats"),
    ("morpheus: R-C-AGT-003-M matches a handshake to another tenant's flow record",
     MORPHEUS, "| join type=left max=1 tenant_id community_id [search", "| join type=left max=1 community_id [search"),
    ("morpheus: R-C-AGT-003-M matches a host's handshake to another tenant's calls",
     MORPHEUS, "| join type=inner max=0 tenant_id src_ip dst_ip [search", "| join type=inner max=0 src_ip dst_ip [search"),
    ("morpheus: R-C-AGT-003-M reports two tenants' hosts of one address as one",
     MORPHEUS, "AS flow_lineage BY tenant_id src_ip \\\n", "AS flow_lineage BY src_ip \\\n"),
    ("morpheus: R-C-AGT-003-M drops the tenant before it joins on it",
     MORPHEUS, "| fields tenant_id src_ip dst_ip community_id sni", "| fields src_ip dst_ip community_id sni"),
    ("morpheus: R-C-AGT-003-M takes any regular call, so a library update under a running agent fires it",
     MORPHEUS, "| stats min(_time) AS t_flow min(flow_interval_cv)", "| stats max(_time) AS t_flow min(flow_interval_cv)"),
    ("morpheus: R-C-AGT-003-M reads the calls no further back than the handshakes",
     MORPHEUS, "sourcetype=morpheus:score:l3 earliest=-4h@h latest=@h", "sourcetype=morpheus:score:l3 earliest=-2h@h latest=@h"),
    ("morpheus: R-C-AGT-003-M reads the calls over the stanza's own window",
     MORPHEUS, "sourcetype=morpheus:score:l3 earliest=-4h@h latest=@h", "sourcetype=morpheus:score:l3"),
    ("morpheus: R-C-AGT-003-M reads the calls an hour further back, so an hourly job's last call is just missed",
     MORPHEUS, "sourcetype=morpheus:score:l3 earliest=-4h@h latest=@h", "sourcetype=morpheus:score:l3 earliest=-3h@h latest=@h"),
    ("morpheus: the field check looks for one of the two fields an older Morpheus lacks",
     MORPHEUS, "| search field IN (dst_port, flow_role)", "| search field IN (dst_port)"),
    ("morpheus: R-C-AGT-003-M writes no osi_layer",
     MORPHEUS, "risk_score = 80, osi_layer = 3, entity_key = src_ip", "risk_score = 80, entity_key = src_ip"),
    ("morpheus: R-D-AGT-001-M tests a user-agent family it has not filled",
     MORPHEUS, '| fillnull value="none" http_ua_family \\\n', ''),
    ("behavior list: a log source name holds the separator a CSV cell is split on",
     "scripts/export_behaviors.py",
     '    ("network and firewall logs (connections, firewall audit events, CEF, NDR or EDR network events)",',
     '    ("network and firewall logs (connections, firewall audit events; CEF, NDR or EDR network events)",'),
    ("behavior list: an OWASP entry is written out without the year of its list",
     "scripts/export_behaviors.py", '    return f"{number}:2025 {name}"\n', "    return entry\n"),
    ("behavior list: an OWASP entry of another list is given the year 2025",
     "scripts/export_behaviors.py", "    if OWASP_2025.get(number) != name:\n", "    if number not in OWASP_2025:\n"),
    ("behavior list: whoever downloads it is not told under which licence the agent hunts are",
     "scripts/export_behaviors.py", "under the Apache License 2.0.", "as the catalogue has it."),
    ("behavior list: --refresh-morpheus with an empty path does nothing and exits 0",
     "scripts/export_behaviors.py", "    if args.refresh_morpheus is not None:\n", "    if args.refresh_morpheus:\n"),
    # Put back on 2027-01-02, one by one, after a review for drift between the twins, the headers
    # and the code. Each stood in the pack in this form or a near one. The first left a search with a
    # bracket too many, which was read and not run: there is no Splunk here.
    ("rules: R-D-AGT-026 on Splunk closes a bracket it never opened",
     SAVED_SEARCHES, '"ncat","ncat.exe")) by Processes.dest', '"ncat","ncat.exe"))) by Processes.dest'),
    ("hunts: the base search of H-AGT-079 drops a file an SFTP client opened for both, which its pattern keeps",
     SPLUNK_HUNTS, ' OR "flags READ,WRITE"', ''),
    ("rules: a role activation raises an alert of its own on Splunk",
     SAVED_SEARCHES, '| where NOT like(op, "%(PIM activation)%") \\\n', ''),
    ("rules: a role assigned through PIM is left out on Sentinel, as an activation is",
     SENTINEL_RULES, '!has "PIM activation"', '!has "PIM"'),
    ("rules: the Splunk identity chain reads R-B-AGT-008's findings, where no activation is",
     SAVED_SEARCHES, '[search index=<AAD_INDEX> sourcetype=<AAD_AUDIT_SOURCETYPE> (', '[search index=<RISK_INDEX> rule_id="R-B-AGT-008" ('),
    ("rules: R-D-AGT-024 on Splunk looks an account up with its realm",
     SAVED_SEARCHES, 'mvindex(split(TargetUserName, "@"), 0)', 'TargetUserName'),
    ("rules: R-D-AGT-024 on Splunk looks an address up with ::ffff: in front",
     SAVED_SEARCHES, 'replace(IpAddress, "^::ffff:", "")', 'IpAddress'),
    ("rules: R-D-AGT-024 on Sentinel looks an account up with its realm",
     SENTINEL_RULES, 'tostring(split(Requester, "@")[0])', 'Requester'),
    ("rules: the header leaves out a rule that reports the same client every day",
     SAVED_SEARCHES, "005, 008, R-P-AGT-010, R-D-AGT-003", "005, 008, R-D-AGT-003"),
    ("rules: a subsearch of a chain reads another window than its stanza",
     SAVED_SEARCHES, 'earliest=-6h@h by Authentication.src', 'earliest=-6h by Authentication.src'),
    ("rules: R-D-AGT-013 tells a reader to add the query log its search already reads",
     SAVED_SEARCHES, "The append clause reads the MySQL query log: delete it if you do not collect that log",
     "Add the query-log half below if you collect MySQL logs"),
    ("hunts: H-AGT-043 on Sentinel gives its baseline the day it leaves out",
     HUNTS, "who made none in the 29 days before it", "who made none in the previous 30 days"),
    ("hunts: H-AGT-063 stops saying that an emptied list reads as a clean result",
     HUNTS, "run `talos | count` on its own before you read an\n// empty result as clean. ", "\n// "),
    ("behavior list: a placeholder table no entry holds is left out without a word",
     "scripts/export_behaviors.py", "        if unnamed:\n", "        if False:\n"),
    ("behavior list: a note in the Akamai file that a rule is not shipped counts as the rule",
     "scripts/export_behaviors.py", '    if not rel.endswith(".json"):\n', '    if True:\n'),
    ("validator: a lookup file the searches read is not among the required files",
     VAL, '    "examples/agentic-ai-attacks/lookups/agt_host_roles.csv",\n', ''),
    ("waf: the rule table says the Akamai file reads a token in a cookie",
     WAF_README, "Authorization, cookies, URL (not on Akamai: cookies, URL)", "Authorization, cookies, URL"),
    ("waf (Akamai): the table's note stays when the file stops reading a place",
     AKAMAI, '"type": "argsPostMatch",\n            "positiveMatch": true,\n            "name": "*",\n            "nameWildcard": true,\n            "value": [\n              "i??probe1',
     '"type": "uriQueryMatch",\n            "positiveMatch": true,\n            "name": "*",\n            "nameWildcard": true,\n            "value": [\n              "i??probe1'),
]
for label, path, old, new in ASSET_MUTS:
    unit_mutation(label, path, old, new, grader_suite)


def _edit_layer(change) -> bool:
    import json as _json
    path = os.path.join(WORK, AGENTIC_LAYER)
    layer = _json.load(open(path))
    change(layer)
    _json.dump(layer, open(path, "w"), indent=1)
    return True


def _bump_meta(layer, name, by):
    for m in layer["metadata"]:
        if m["name"] == name:
            m["value"] = str(int(m["value"]) + by)


def _context_drift() -> bool:
    # Both lookups changed alike, so only the comparison with iocs.csv can see it.
    import csv as _csv
    import io as _io
    for rel in (SWEEP_LOOKUP, SWEEP_WATCHLIST):
        p = os.path.join(WORK, rel)
        raw = open(p, newline="").read()
        rows = list(_csv.reader(_io.StringIO(raw)))
        if len(rows) < 2:
            return False
        rows[1][3] += " (stale)"
        buf = _io.StringIO()
        _csv.writer(buf, lineterminator="\r\n" if "\r\n" in raw else "\n").writerows(rows)
        open(p, "w", newline="").write(buf.getvalue())
    return True


def _duplicate_table_row() -> bool:
    p = os.path.join(WORK, AGENTIC_DOC)
    text = open(p).read()
    m = re.search(r"^\| T1611 \|.*\n", text, re.M)
    if not m:
        return False
    open(p, "w").write(text[:m.end()] + m.group(0) + text[m.end():])
    return True


def _score_above_its_sources(layer) -> None:
    # The score and the total move together, so only the per-row check sees it.
    t = layer["techniques"][0]
    extra = len(t["comment"].split("Sources: ", 1)[1].split("; ")) + 1 - t["score"]
    t["score"] += extra
    _bump_meta(layer, "evidence_rows", extra)
    layer["gradient"]["maxValue"] = max(x["score"] for x in layer["techniques"])


def _a_description_a_spreadsheet_reads_as_a_formula() -> bool:
    # The first hunt's description is made to begin with a formula, and the behavior list is
    # written again from it: the committed files are still the export, every query is still the
    # query as written, and only the check on the first character of each cell sees it. Found by
    # shape, not by the hunt's words, which change.
    p = os.path.join(WORK, HUNTS)
    text = open(p).read()
    changed, n = re.subn(r"^(// --- H-AGT-\d+ [^\n]*\n// )", r'\1=HYPERLINK("https://example.invalid","x") ',
                         text, count=1, flags=re.M)
    if n != 1:
        return False
    open(p, "w").write(changed)
    return sh(f"{PY_EXE} scripts/export_behaviors.py --write").returncode == 0


FUNCTION_MUTS = [
    ("behavior list: a description that a spreadsheet reads as a formula", _a_description_a_spreadsheet_reads_as_a_formula),
    ("lookups: a context that drifted from iocs.csv in both lookups", _context_drift),
    ("reference: one technique row written twice", _duplicate_table_row),
    ("layer: evidence_rows is no longer the sum of the scores",
     lambda: _edit_layer(lambda l: _bump_meta(l, "evidence_rows", 1))),
    ("layer: the gradient's top is not the highest score",
     lambda: _edit_layer(lambda l: l["gradient"].update(maxValue=l["gradient"]["maxValue"] + 1))),
    ("layer: one technique listed twice",
     lambda: _edit_layer(lambda l: l["techniques"].append(dict(l["techniques"][0])))),
    ("layer: a comment that is not its table row",
     lambda: _edit_layer(lambda l: l["techniques"][0].update(comment=l["techniques"][0]["comment"] + " x"))),
    ("layer: a score above the sources its row names",
     lambda: _edit_layer(_score_above_its_sources)),
    # The two platforms still agree, so only the check against iocs.csv sees it.
    ("rules: an alert-on-inbound user agent dropped from R-D-AGT-011 on both platforms",
     lambda: edit(SAVED_SEARCHES, ' OR Web.http_user_agent="*antifox*"', '')
     and edit(SENTINEL_RULES, ' or HttpUserAgent contains "antifox"', '')),
    # The two platforms still agree, so only the check against real WAF log lines sees it: the
    # client becomes the last token on the line, which ModSecurity v3 copies from the request.
    ("hunts: the WAF hunt H-AGT-073 reads the last client token on a line, on both platforms",
     lambda: edit(HUNTS, 'extract(@"(?:\\[client |client=)', 'extract(@".*(?:\\[client |client=)')
     and edit(SPLUNK_HUNTS, '| rex "(?:\\[client |client=)', '| rex ".*(?:\\[client |client=)')),
    # Both platforms again: only the check against the indicator rows sees it.
    ("hunts: the H-AGT-076 realm pattern no longer reads the quoted ARTEX challenge, on both platforms",
     lambda: edit(HUNTS, 'realm=\\W{0,2}artex\\b', 'realm=artex\\b')
     and edit(SPLUNK_HUNTS, 'realm=\\W{0,2}artex\\b', 'realm=artex\\b')),
    # Added 2026-12-06. Both platforms changed alike: only the run over the servers' own lines sees it.
    ("hunts: H-AGT-079 reads a vsftpd rename's old name, not its new one, on both platforms",
     lambda: edit(HUNTS, 'extract(@\'OK (?:UPLOAD|RENAME): Client "[^"]*", "([^"]+)"\', 1, SyslogMessage)', 'extract(@\'OK (?:UPLOAD|RENAME): Client "[^"]*", "(\\S+)\', 1, SyslogMessage)')
     and edit(SPLUNK_HUNTS, 'rex field=msg "OK (?:UPLOAD|RENAME): Client \\"[^\\"]*\\", \\"(?<ftp_path>[^\\"]+)\\""', 'rex field=msg "OK (?:UPLOAD|RENAME): Client \\"[^\\"]*\\", \\"(?<ftp_path>\\S+)"')),
    ("hunts: H-AGT-081 takes the VDA as the launch address, on both platforms",
     lambda: edit(HUNTS, 'Address = extract(@"Source (\\S+):\\d+ ", 1, SyslogMessage)', 'Address = extract(@"Destination (\\S+):\\d+ ", 1, SyslogMessage)')
     and edit(SPLUNK_HUNTS, '| rex "Source (?<launch_address>\\S+):\\d+ "', '| rex "Destination (?<launch_address>\\S+):\\d+ "')),
    ("hunts (KQL): X-Implant-Token, a row that says to hunt in proxy logs, read by no query",
     lambda: edit(HUNTS, '"strix.ai")\n          or <REQUEST_HEADERS_COLUMN> has "X-Implant-Token"', '"strix.ai")')
     and edit(HUNTS, 'Signal = iff(<REQUEST_HEADERS_COLUMN> has "X-Implant-Token", "CyberStrikeAI implant header", "framework LLM header")',
              'Signal = "framework LLM header"')),
]
for label, breaker in FUNCTION_MUTS:
    function_mutation(label, breaker, grader_suite)

# The add-on folder names and the links of the catalogue, as they stood until 2027-01-02.
ADDON_CATALOGUE = "splunk-enrichment-query-builder/references/splunkbase-app-catalog.md"
CATALOGUE_MUTS = [
    ("catalogue: Cisco ASA under a folder name no add-on has", "(`Splunk_TA_cisco-asa`)", "(`Splunk_TA_cisco_asa`)"),
    ("catalogue: Palo Alto Networks under the folder of the archived add-on",
     "### Palo Alto Networks Add-on (`Splunk_TA_paloalto_networks`)", "### Palo Alto Networks Add-on (`Splunk_TA_paloalto`)"),
    ("catalogue: Zscaler under a folder name no add-on has", "(`TA-Zscaler_CIM` /", "(`Splunk_TA_zscaler` /"),
    ("catalogue: Cloudflare under a folder name no app has", "### Cloudflare (`cloudflare`)", "### Cloudflare (`cloudflare-app-for-splunk`)"),
    ("catalogue: a row cites docs.splunk.com and does not say that the page is gone",
     "https://splunk.github.io/splunk-add-on-for-cisco-asa/DataTypes/", "https://docs.splunk.com/Documentation/AddOns/released/CiscoASA/DataTypes"),
]
for label, old, new in CATALOGUE_MUTS:
    unit_mutation(label, ADDON_CATALOGUE, old, new, grader_suite)
unit_mutation("vendors: Palo Alto Networks under the folder of the archived add-on",
              "splunk-sentinel-query-builder/references/cim-vendor-alignment.md",
              "(Splunk_TA_paloalto_networks)", "(Splunk_TA_paloalto)", grader_suite)

# The shared rule corpus, and the two readers that consume it. Kept separate
# from the lists above because these mutations target the TEST files and the
# corpus itself rather than one tool's source, so each carries its own path and
# its own suite.
#
# What they prove is that the corpus is load-bearing. A reader that parses the
# file and then compares nothing, or a corpus emptied of its cases, would leave
# both suites green while the two implementations were free to diverge again --
# which is the exact state this file was added to end.
#
# The corpus's own cases are proved load-bearing by GUTTING the data, not by
# weakening a reader: a mutation that deletes an assertion makes a suite pass,
# and every mutation here asserts a suite goes red. See NOT_MUTATABLE for that
# gap, which is a property of mutation testing rather than of this corpus.
PS_TESTS = "scripts/tests/validate-skill-pack.tests.ps1"
GRADER_TESTS = "scripts/tests/test_grade_golden_output.py"
CORPUS = "scripts/tests/shared-rule-cases.json"


def _empty_the_corpus() -> None:
    """Strip the corpus to one case each and assert both readers notice.

    Emptied rather than deleted: a missing file is already a $requiredFiles
    failure, while a file that still parses and simply asserts almost nothing
    is the quiet version of the same loss.
    """
    import json as _json
    path = os.path.join(WORK, CORPUS)
    data = _json.load(open(path))
    data["kql_tables"] = data["kql_tables"][:1]
    data["spl_time_bound"] = data["spl_time_bound"][:1]
    data["fence_language"] = data["fence_language"][:1]
    _json.dump(data, open(path, "w"), indent=2)


def corpus_mutation(label: str, suite) -> None:
    _register("function", judged_by(suite), label, lambda: _suite_mutation(label, lambda: (_empty_the_corpus(), True)[1], suite, CORPUS))


for label, suite in (("corpus: gutted case lists fail the python reader", grader_suite),
                     ("corpus: gutted case lists fail the powershell reader", ps_suite)):
    corpus_mutation(label, suite)

for name, why in NOT_MUTATABLE.items():
    note(f"  (skipped)      {name}\n                 reason: {why}")

section("C", "[C] VALIDATOR CHECKS - break the repo, assert the validator says why")


def write(rel: str, data: bytes) -> None:
    with open(os.path.join(WORK, rel), "wb") as fh:
        fh.write(data)


def append(rel: str, text: str) -> None:
    with open(os.path.join(WORK, rel), "a") as fh:
        fh.write(text)


def append_bytes(rel: str, data: bytes) -> None:
    """Append raw bytes. Used for the non-ASCII case: writing a literal
    non-ASCII character in THIS file would itself break the repo's ASCII rule
    (the validator caught exactly that while this script was being written)."""
    with open(os.path.join(WORK, rel), "ab") as fh:
        fh.write(data)


def rm(rel: str) -> None:
    os.remove(os.path.join(WORK, rel))


check_mutation("missing required file",
               lambda: rm("splunk-sentinel-query-builder/references/model-guidance.md"),
               "Missing required file")
check_mutation("SKILL.md missing '## Inputs'",
               lambda: write("splunk-enrichment-query-builder/SKILL.md",
                             open(os.path.join(WORK, "splunk-enrichment-query-builder/SKILL.md")).read()
                             .replace("## Inputs", "## Not Inputs").encode()),
               "is missing Inputs section")
check_mutation("conflict marker in a tracked file",
               lambda: append("README.md", "\n<<<<<<< HEAD\nx\n"),
               "conflict marker")
check_mutation("non-ASCII byte in a tracked file",
               lambda: append_bytes("README.md", b"\ncaf\xc3\xa9\n"),
               "non-ASCII or control byte")
MDOC = "splunk-enrichment-query-builder/references/multi-index-patterns.md"
check_mutation("unquoted SPL where-boolean in markdown",
               lambda: append(MDOC, "\n| where noise=true\n"),
               "unquoted true/false")
# The three forms that evaded the original line-anchored, case-sensitive check.
# Each has the identical silent-no-match bug in SPL, so each is a real defect.
check_mutation("unquoted where-boolean mid-line in a fenced block",
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo | where noise=true\n{BT}\n"),
               "unquoted true/false")
check_mutation("unquoted where-boolean with an uppercase value",
               lambda: append(MDOC, f"\n{BT}spl\n| where riot=TRUE\n{BT}\n"),
               "unquoted true/false")
check_mutation("unquoted where-boolean inside a markdown table cell",
               # Query text in a table is an inline code span, not a fenced
               # block. splunk-to-kql-mapping.md is written entirely this way,
               # so a fence-only scanner skips that file completely.
               lambda: append(MDOC, "\n| SPL | Note |\n| --- | --- |\n"
                                    f"| {BT[0]}index=a | where noise=true{BT[0]} | x |\n"),
               "unquoted true/false")


def _undocument_lookup_field(field: str) -> None:
    """Drop one field from EVERY documented list for greynoise_indicators.

    The documented set is the union over every line naming the lookup, so
    removing the field from a single row proves nothing -- the other row still
    covers it.
    """
    p = os.path.join(WORK, "splunk-enrichment-query-builder/references/greynoise-integration.md")
    # Read before opening for write: open(p, "w") truncates, so passing an
    # inline read as the write argument silently produces an empty file.
    text = open(p).read()
    token = f"{BT[0]}{field}{BT[0]}, "
    assert text.count(token) >= 2, f"expected {field} in both documented rows"
    open(p, "w").write(text.replace(token, ""))


def _strip_layout_tree(rel: str) -> None:
    """Remove the siem_fun/ layout tree block entirely.

    Deleting the tree must fail rather than silence the check, or the easiest
    way past a stale-tree failure would be to delete the tree.
    """
    p = os.path.join(WORK, rel)
    text = open(p).read()
    stripped = re.sub(r"```text\n(siem_fun/.*?)```", "(tree removed)\n", text, flags=re.S)
    assert stripped != text, f"no layout tree found in {rel}"
    open(p, "w").write(stripped)


def _drop_golden_fixtures(skill: str) -> None:
    """Remove every mention of one skill from golden-prompts.md.

    The check asks whether the skill is named at all, so deleting a single
    fixture heading would leave the other mentions covering it.
    """
    p = os.path.join(WORK, "examples/golden-prompts.md")
    text = open(p).read()
    assert skill in text, f"{skill} is not mentioned in golden-prompts.md"
    open(p, "w").write(text.replace(skill, "some-other-skill"))


def _drop_yaml_section(rel: str, header: str) -> None:
    """Delete a top-level YAML block: its header line and every indented line
    under it, stopping at the next line that starts in column zero."""
    p = os.path.join(WORK, rel)
    lines = open(p).read().splitlines(keepends=True)
    start = next(i for i, ln in enumerate(lines) if ln.startswith(header))
    end = start + 1
    while end < len(lines) and (lines[end].startswith((" ", "\t")) or not lines[end].strip()):
        end += 1
    open(p, "w").write("".join(lines[:start] + lines[end:]))


check_mutation("lookup OUTPUT field absent from the documented field list",
               lambda: _undocument_lookup_field("classification"),
               "documented field list")
check_mutation("three or more bare index= terms chained with OR",
               lambda: append(MDOC, f"\n{BT}spl\nindex=a OR index=b OR index=c earliest=-24h\n{BT}\n"),
               "bare index= terms with OR")
check_mutation("raw-event SPL search with no time bound",
               lambda: append(MDOC, f"\n{BT}spl\nindex=firewall sourcetype=cisco:asa\n| stats count by src\n{BT}\n"),
               "no time bound")
check_mutation("SKILL.md name that does not match its directory",
               # Skills are loaded by this name, so a mismatch is a live routing
               # break. The frontmatter check validates only the name's shape.
               lambda: edit("splunk-enrichment-query-builder/SKILL.md",
                            "name: splunk-enrichment-query-builder",
                            "name: wrong-name"),
               "does not match its directory")
check_mutation(".env removed from .gitignore",
               lambda: edit(".gitignore", "\n.env\n", "\n"),
               "no bare '.env' entry")
# Split so this file does not itself trip the check it is testing.
_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
check_mutation("committed credential shape in a tracked file",
               lambda: append("README.md", f"\n{_AWS_KEY}\n"),
               "credentials must never be committed")
# The two shapes added on 2027-01-01, each in the kind of file it would be committed in: the
# API key as a line of the env template, the token in a workflow. Neither file is markdown.
_ANTHROPIC_KEY = "sk-" + "ant-" + "api03-" + "a1B2c3D4" * 12
check_mutation("committed Anthropic API key in the env template",
               lambda: append(".env.example", f"\nANTHROPIC_API_KEY={_ANTHROPIC_KEY}\n"),
               ".env.example appears to contain an Anthropic API key")
_FINE_GRAINED_TOKEN = "github" + "_pat_" + "A1b2C3d4E5f" * 2 + "_" + "0aB" * 20
check_mutation("committed fine-grained GitHub token in a workflow",
               lambda: append(".github/workflows/validate.yml", f"\n# GH_TOKEN: {_FINE_GRAINED_TOKEN}\n"),
               "validate.yml appears to contain a fine-grained GitHub token")
check_mutation("uncatalogued sourcetype in a reference doc",
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo sourcetype=acme:invented:product\n| head 5\n{BT}\n"),
               "never invent Splunk identifiers")
KDOC = "splunk-sentinel-query-builder/references/query-workflow.md"
check_mutation("reference file absent from a helper's references map",
               # The pair-parity check only proves the two helpers agree; both
               # were equally wrong about sentinel-table-catalog.md for two days.
               lambda: edit("splunk-sentinel-query-builder/agents/claude-opus.yaml",
                            '  sentinel_table_catalog: "../references/sentinel-table-catalog.md"\n', ""),
               "does not list references/")
check_mutation("helper listing a reference file that does not exist",
               lambda: edit("splunk-sentinel-query-builder/agents/codex-gpt-5.4.yaml",
                            "../references/model-guidance.md", "../references/ghost.md"),
               "which does not exist")
check_mutation("tracked file absent from the layout trees",
               # CLAUDE.md requires updating both trees when a file is added,
               # and required-checks.txt was missing from both for a day.
               lambda: (write("splunk-sentinel-query-builder/references/brand-new.md", b"# new\n"),
                        sh("git add -A")),
               "layout tree does not mention")
check_mutation("layout tree deleted outright",
               lambda: _strip_layout_tree("README.md"),
               "no siem_fun/ layout tree")
check_mutation("markdown table row with an unescaped pipe in a cell",
               # GFM splits the row on it even inside an inline code span, so the
               # cell count no longer matches the header. Two rows of
               # splunk-to-kql-mapping.md shipped this way.
               lambda: append(KDOC, "\n| A | B |\n| --- | --- |\n"
                                    f"| x | {BT[0]}count() by f | top{BT[0]} |\n"),
               "malformed table row")
check_mutation("uncatalogued Sentinel table in a KQL block",
               lambda: append(KDOC, f"\n{BT}kql\nInventedTable\n| where TimeGenerated > ago(1d)\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("Sentinel table named with the wrong casing",
               # KQL table names are case-sensitive: SignInLogs is a different,
               # non-existent table to SigninLogs, and the query fails. The
               # catalogue shipped with the wrong casing in a prose mention.
               lambda: append(KDOC, f"\n{BT}kql\nSignInLogs\n| where ResultType == 0\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("uncatalogued Sentinel table in a block fenced kusto",
               # P2V-4: the grader read a kusto fence as KQL and the validator
               # tested the raw label with -ceq "kql", so this block was read by
               # no KQL rule. Microsoft Learn fences KQL this way.
               lambda: append(KDOC, f"\n{BT}kusto\nInventedTable\n| where TimeGenerated > ago(1d)\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("uncatalogued Sentinel table in a block fenced KQL",
               lambda: append(KDOC, f"\n{BT}KQL\nInventedTable\n| where TimeGenerated > ago(1d)\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("invented colon-free sourcetype in query position",
               # Exactly the shape the token check never saw: WinEventLog,
               # fgt_traffic and 12 more real sourcetypes share it, so an
               # invented one passed. Verified passing before this check existed.
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo sourcetype=made_up_source earliest=-24h\n| stats count\n{BT}\n"),
               "not a catalogued sourcetype of any shape")
check_mutation("invented hyphenated sourcetype in query position",
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo sourcetype=also-invented-web earliest=-24h\n| stats count\n{BT}\n"),
               "not a catalogued sourcetype of any shape")
check_mutation("a catalogued SOURCE written as a sourcetype",
               # okta:im2 is in the catalogue, in the source column, next to
               # its real sourcetype OktaIM2:log. The first positional check
               # accepted any colon token from the registry files and so let
               # this through; reviewed as a P1 after it merged.
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo sourcetype=okta:im2 earliest=-24h\n| stats count\n{BT}\n"),
               "not a catalogued sourcetype of any shape")
CATALOG = "splunk-enrichment-query-builder/references/splunkbase-app-catalog.md"


def _swap_catalogue_sourcetype_column() -> None:
    """Relabel the catalogue's Sourcetype column as Source, and vice versa.

    The positional registry reads the column the catalogue LABELS Sourcetype,
    so this moves XmlWinEventLog out of it and the golden-prompt fixture that
    filters on that sourcetype stops resolving.

    Verified to be MISSED by the read this replaced: taking the first
    backticked cell of a row ignores headers entirely, so it kept registering
    the same names and reported nothing. That read also put 11 index globs in
    the registry and left out 9 real sourcetypes, the CrowdStrike and Carbon
    Black families among them, so writing one of those in query position was
    reported as invented.

    newline='' preserves a CRLF checkout's endings; the anchor is a single
    line, so the swap lands under either.
    """
    path = os.path.join(WORK, CATALOG)
    text = open(path, newline="").read()
    open(path, "w", newline="").write(text.replace(
        "| Sourcetype | Source | CIM data model | Key fields |",
        "| Source | Sourcetype | CIM data model | Key fields |"))


check_mutation("catalogue Sourcetype column relabelled as Source",
               _swap_catalogue_sourcetype_column,
               "not a catalogued sourcetype of any shape")


def _blank_one_catalogue_reference() -> None:
    """Empty the Reference cell of one catalogue row, leaving the row's shape.

    The row keeps its cell count, so the malformed-table check stays quiet and
    only the citation check can notice. The aidmaster row is unique in the
    file, which is what makes the edit deterministic.
    """
    path = os.path.join(WORK, CATALOG)
    text = open(path, newline="").read()
    marker = "| `crowdstrike:inventory:aidmaster` |"
    assert text.count(marker) == 1, "aidmaster row is no longer unique"
    start = text.index(marker)
    line_end = text.index("\n", start)
    row = text[start:line_end]
    # newline='' preserves a CRLF checkout's endings, so the CR is part of the
    # row here and has to be put back.
    cr = "\r" if row.endswith("\r") else ""
    cells = row.rstrip("\r").split("|")
    # Cells: '', Add-on, Sourcetype, CIM, Key fields, Reference, ''.
    cells[-2] = " "
    open(path, "w", newline="").write(text[:start] + "|".join(cells) + cr + text[line_end:])


check_mutation("catalogue row with an empty Reference cell",
               # The Splunkbase catalogue shipped with no citations at all for
               # two months while the Sentinel catalogue required one per table.
               _blank_one_catalogue_reference,
               "empty Reference cell")
check_mutation("catalogue table with its Reference column renamed",
               # Only the first table loses its column; every row of it keeps
               # its cells, so this is the header check alone firing.
               lambda: edit(CATALOG,
                            "| Sourcetype | Source | CIM data model | Key fields | Reference |\n| --- | --- | --- | --- | --- |\n| `WinEventLog` | `WinEventLog:Security` |",
                            "| Sourcetype | Source | CIM data model | Key fields | Citation |\n| --- | --- | --- | --- | --- |\n| `WinEventLog` | `WinEventLog:Security` |"),
               "no Reference column")
check_mutation("uncatalogued MIXED-CASE sourcetype",
               # The token pattern required a lowercase first letter, so the
               # catalogue's own OktaIM2:* family was never matched and an
               # invented OktaIM2:whatever bypassed the check entirely.
               lambda: append(MDOC, f"\n{BT}spl\nindex=foo sourcetype=OktaIM2:invented\n| head 5\n{BT}\n"),
               "never invent Splunk identifiers")
check_mutation("uncatalogued table in a union list or multiline join",
               lambda: append(KDOC, f"\n{BT}kql\nSigninLogs\n| union AuditLogs, InventedTable\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("uncatalogued table bound by let",
               lambda: append(KDOC, f"\n{BT}kql\nlet recent = InventedTable;\nrecent | take 5\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("uncatalogued table as a parenthesized union operand",
               # KQL's commonest union form. The pattern accepted only a bare
               # identifier after 'union', so an invented table inside the
               # parentheses was read by nothing.
               lambda: append(KDOC, f"\n{BT}kql\nunion (InventedTable | where TimeGenerated > ago(1d))\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("uncatalogued table behind a let preamble",
               # The source was read from line 0 only. A 'let' there is a
               # keyword and was discarded, and the let-value pattern skips a
               # function call, so the real table on line 2 was read by nothing.
               lambda: append(KDOC, f"\n{BT}kql\nlet cutoff = ago(1d);\nInventedTable\n| where TimeGenerated > cutoff\n{BT}\n"),
               "never invent Sentinel identifiers")
check_mutation("raw-event search whose only _time is an aggregation",
               lambda: append(MDOC, f"\n{BT}spl\nindex=firewall\n| stats latest(_time)\n{BT}\n"),
               "no time bound")
check_mutation("unbounded '| search' wearing a leading pipe",
               lambda: append(MDOC, f"\n{BT}spl\n| search index=firewall sourcetype=cisco:asa\n| stats count\n{BT}\n"),
               "no time bound")
GOLDEN_MARKER = "examples/golden-run.json"


def _corrupt_golden_marker() -> None:
    """A marker that no longer parses must be an issue, not a quiet 'nothing
    recorded': otherwise the whole freshness check goes silent."""
    write(GOLDEN_MARKER, b"{ not json\n")


def _record_a_file_that_no_longer_exists() -> None:
    """Make the marker claim the run saw a reference file that is not in the
    tree. The notice must name it: a run that saw a file which no longer
    exists is not a fresh run. Done by editing the marker rather than deleting
    a real reference file, because every real one is also a required file and
    deleting it would fail validation for that reason instead."""
    import json as _json
    path = os.path.join(WORK, GOLDEN_MARKER)
    marker = _json.load(open(path))
    marker["files"]["splunk-enrichment-query-builder/references/never-existed.md"] = "0" * 64
    _json.dump(marker, open(path, "w"), indent=2)


# Freshness of the last model run. These are NOTICES: the validator keeps
# passing and says why. Every file class the watched-set rule covers gets a
# case, so a rule that silently stopped watching one of them would show here.
check_notice("a SKILL.md edited after the recorded model run",
             lambda: append("splunk-sentinel-query-builder/SKILL.md", "\nAn edit the last model run never saw.\n"),
             "splunk-sentinel-query-builder/SKILL.md")
check_notice("a reference file edited after the recorded model run",
             lambda: append("splunk-enrichment-query-builder/references/multi-index-patterns.md", "\nAn edit.\n"),
             "references/multi-index-patterns.md")
check_notice("the fixture file edited after the recorded model run",
             lambda: append("examples/golden-prompts.md", "\nAn edit.\n"),
             "examples/golden-prompts.md")
check_notice("a watched file the recorded run saw no longer exists",
             _record_a_file_that_no_longer_exists,
             "references/never-existed.md")
check_mutation("golden-run marker that does not parse",
               _corrupt_golden_marker,
               "not valid JSON or lacks a files map")


def _delete_a_check(fragment: str) -> None:
    """Delete one Add-Issue call outright, as a bad merge would.

    The manifest is what notices. Nothing else does: deleting a check together
    with its mutation leaves section [E] self-consistent and the run green.
    """
    p = os.path.join(WORK, VAL)
    text = open(p).read()
    line = next(ln for ln in text.splitlines() if "Add-Issue" in ln and fragment in ln)
    open(p, "w").write(text.replace(line + "\n", ""))


check_mutation("a validator check deleted outright",
               lambda: _delete_a_check("never invent Sentinel identifiers"),
               "no longer performs")
check_mutation("a check performed but absent from required-checks.txt",
               lambda: edit("scripts/required-checks.txt",
                            "$File names Sentinel table", "$File names SOMETHING ELSE"),
               "not listed in required-checks.txt")
check_mutation("gutted check inventory",
               lambda: write("scripts/required-checks.txt", b""),
               "check inventory cannot be verified")
def _flatten_skill_output_shapes() -> None:
    """Turn every numbered list item in every SKILL.md into a bullet.

    That makes the declared-section list unreadable, which is what the guard
    exists for: the first version of the fixture-shape check sat above the
    $skills definition, read nothing, and would have passed vacuously had the
    fixtures happened to name no sections.
    """
    changed = 0
    for skill in ("splunk-sentinel-query-builder", "splunk-enrichment-query-builder",
                  "splunk-data-dictionary-builder"):
        p = os.path.join(WORK, skill, "SKILL.md")
        text = open(p).read()
        flattened = re.sub(r"(?m)^\d+\.[ \t]+", "- ", text)
        if flattened != text:
            open(p, "w").write(flattened)
            changed += 1
    assert changed, "no SKILL.md had a numbered output shape to flatten"


check_mutation("no output sections readable from any SKILL.md",
               _flatten_skill_output_shapes,
               "No output sections could be read")
check_mutation("golden-prompt fixture asserting an undeclared output section",
               lambda: append("examples/golden-prompts.md",
                              "\n- Uses the invented shape: `Objective`, `Executive Summary`\n"),
               "that no SKILL.md declares")
check_mutation("gutted Sentinel table registry",
               lambda: write("splunk-sentinel-query-builder/references/sentinel-table-catalog.md", b""),
               "Sentinel table provenance cannot be checked")
check_mutation("gutted sourcetype registry",
               # A registry file that is empty would otherwise make every
               # sourcetype in every doc look invented at once.
               lambda: write("splunk-enrichment-query-builder/references/splunkbase-app-catalog.md", b""),
               "provenance cannot be checked")
check_mutation("registered skill with no golden-prompt fixture",
               lambda: _drop_golden_fixtures("splunk-data-dictionary-builder"),
               "no fixture in examples/golden-prompts.md")
check_mutation("SKILL.md description with no 'Do not use' clause",
               lambda: edit("splunk-data-dictionary-builder/SKILL.md",
                            "Do not use for writing hunt queries",
                            "Also fine for writing hunt queries"),
               "'Do not use' clause")
check_mutation("openai.yaml with no interface section at all",
               lambda: _drop_yaml_section("splunk-enrichment-query-builder/agents/openai.yaml",
                                          "interface:"),
               "missing the interface section")
check_mutation("openai.yaml with no policy section at all",
               lambda: _drop_yaml_section("splunk-enrichment-query-builder/agents/openai.yaml",
                                          "policy:"),
               "missing the policy section")
check_mutation("helper missing invocation.preferred_prompt entirely",
               lambda: _drop_yaml_section("splunk-enrichment-query-builder/agents/claude-opus.yaml",
                                          "invocation:"),
               "is missing invocation.preferred_prompt")
check_mutation("a helper file that is not valid YAML",
               lambda: append("splunk-enrichment-query-builder/agents/openai.yaml",
                              "\ninterface:\n  - broken\n   bad_indent: [unclosed\n"),
               "is not valid YAML")
check_mutation("CIM_SOURCETYPE_HINTS dictionary removed from the builder",
               # The declaration is annotated, so it is not a bare '... = {'.
               # The new name must not START with CIM_SOURCETYPE_HINTS either:
               # the validator matches '^CIM_SOURCETYPE_HINTS[^=]*=', so a
               # _RENAMED suffix still satisfies it and the mutation passed.
               lambda: edit(SRC, "CIM_SOURCETYPE_HINTS: dict[str, list[str]] = {",
                            "RENAMED_HINTS: dict[str, list[str]] = {"),
               "missing the CIM_SOURCETYPE_HINTS dictionary")
check_mutation("broken relative markdown link",
               lambda: append("README.md", "\nSee [ghost](no-such-file.md).\n"),
               "broken local link")
check_mutation("helper pair drift",
               lambda: edit("splunk-enrichment-query-builder/agents/codex-gpt-5.4.yaml",
                            '    - "Why efficient"', '    - "Why Efficient"'),
               "Helper drift")
check_mutation("openai.yaml allow_implicit_invocation flipped",
               lambda: edit("splunk-enrichment-query-builder/agents/openai.yaml",
                            "allow_implicit_invocation: false", "allow_implicit_invocation: true"),
               "allow_implicit_invocation")
check_mutation("openai.yaml missing interface key",
               lambda: edit("splunk-enrichment-query-builder/agents/openai.yaml",
                            "  display_name:", "  display_name_x:"),
               # Deliberately includes the leading "is": section [E] matches the
               # literal fragment of "$openaiPath is missing interface.$key"
               # against this text, and that fragment carries the "is".
               "is missing interface.display_name")
check_mutation("invocation prompt drift across the three files",
               lambda: edit("splunk-enrichment-query-builder/agents/claude-opus.yaml",
                            '  preferred_prompt: "Use $', '  preferred_prompt: "Please use $'),
               "Invocation prompt drift")
check_mutation("trigger_tuning removed from a claude helper",
               lambda: edit("splunk-sentinel-query-builder/agents/claude-opus.yaml",
                            "  trigger_tuning:", "  trigger_tuning_x:"),
               "missing behavior.trigger_tuning")
check_mutation("packaging_rules removed from a codex helper",
               lambda: edit("splunk-sentinel-query-builder/agents/codex-gpt-5.4.yaml",
                            "  packaging_rules:", "  packaging_rules_x:"),
               "missing behavior.packaging_rules")
check_mutation("undocumented CIM hint sourcetype",
               lambda: edit(SRC, '    "squid:access": ["Web"],',
                            '    "squid:access": ["Web"],\n    "acme:invented:type": ["Web"],'),
               "not documented in cim-vendor-alignment.md")
check_mutation("skill on disk not registered in $skills",
               lambda: (os.makedirs(os.path.join(WORK, "splunk-ghost-skill"), exist_ok=True),
                        write("splunk-ghost-skill/SKILL.md", b"---\nname: splunk-ghost-skill\n---\n"),
                        sh("git add -A")),
               "not registered in the validator")
check_mutation("$skills entry with no SKILL.md on disk",
               lambda: edit(VAL, '    "splunk-enrichment-query-builder"\n)',
                            '    "splunk-enrichment-query-builder",\n    "splunk-phantom-skill"\n)'),
               "no SKILL.md on disk")
def _drop_required_entries(prefix: str) -> None:
    """Remove EVERY $requiredFiles entry for one skill.

    The guard fires only when a skill has no entries at all, so dropping a single
    line proves nothing -- the first draft of this mutation did exactly that.
    """
    p = os.path.join(WORK, VAL)
    lines = open(p).read().splitlines(keepends=True)

    # Scope every edit below to the $requiredFiles array. An earlier draft
    # searched the whole file for the closing ")" and found the one belonging to
    # param() on line 7, stripped a comma there, and broke the script's parse --
    # so the validator failed for the wrong reason and the mutation scored as a
    # bogus catch.
    start = next(i for i, ln in enumerate(lines)
                 if ln.startswith("$requiredFiles = @("))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == ")")

    body = [ln for ln in lines[start + 1:end] if f'"{prefix}/' not in ln]
    assert len(body) < end - start - 1, f"no $requiredFiles entries matched {prefix}"
    # This skill's entries end the array, so removing them strands a trailing
    # comma on the new last element, which is also a parse error.
    body[-1] = body[-1].rstrip().rstrip(",") + "\n"

    open(p, "w").write("".join(lines[:start + 1] + body + lines[end:]))


check_mutation("skill with no $requiredFiles entries",
               # A skill on disk AND in $skills AND in $helperChecks, but absent
               # from $requiredFiles: its files could then be deleted without the
               # run noticing. Nothing else covered this guard, so breaking it
               # left every other mutation passing.
               lambda: _drop_required_entries("splunk-enrichment-query-builder"),
               "no entries in")
check_mutation("helperChecks entry missing for a registered skill",
               lambda: edit(VAL, '    @{ Skill = "splunk-data-dictionary-builder";',
                            '    @{ Skill = "splunk-absent-from-skills";'),
               "helperChecks")
check_mutation("git ls-files unusable",
               lambda: shutil.move(os.path.join(WORK, ".git"), os.path.join(WORK, ".git-hidden")),
               "refusing to report success")

def environment_section() -> None:
    print("\n[D] ENVIRONMENT - conditions CI sees that a Linux dev box does not")

    def expect(label: str, got: str, want: str) -> None:
        run_counts["environment"] += 1
        ok = got == want
        print(f"  {'OK  ' if ok else '*** FAIL ***'} {label:38} got={got} want={want}")
        if not ok:
            fails.append(label)

    fresh()
    # convert_line_endings, not a shell heredoc: this script also runs on the
    # Windows job, where the shell is cmd.exe and heredocs do not exist. Section [C]
    # uses the same helper, so there is one conversion implementation rather than
    # two that can drift.
    convert_line_endings(to_crlf=True)
    expect("fully-CRLF repo validates", validator(), "PASSED")

    fresh()
    convert_line_endings(to_crlf=False)
    expect("fully-LF repo validates", validator(), "PASSED")

    fresh()
    r = sh("pwsh -NoProfile -File ./validate-skill-pack.ps1 -Root ..", cwd=os.path.join(WORK, "scripts"))
    expect("relative -Root", "PASSED" if "validation passed" in r.stdout else "FAILED", "PASSED")

    fresh()
    shutil.copy(os.path.join(WORK, "README.md"), os.path.join(WORK, "weird[1].md"))
    # The fixture file is tracked, so the layout-tree check now wants it listed.
    # Register it in both trees rather than weakening the assertion: the case exists
    # to prove a '[' in a filename does not abort the run under
    # ErrorActionPreference=Stop, and "PASSED" is the sharpest way to say that.
    for _doc in ("README.md", "QUERY_SKILL_PLAN.md"):
        _p = os.path.join(WORK, _doc)
        _t = open(_p).read()
        assert "siem_fun/\n" in _t, f"no layout tree root in {_doc}"
        open(_p, "w").write(_t.replace("siem_fun/\n", "siem_fun/\n|-- weird[1].md\n", 1))
    sh("git add -A")
    expect("tracked 'weird[1].md' does not abort", validator(), "PASSED")

    fresh()
    _orig = open(os.path.join(WORK, "README.md"), "rb").read()
    write("README.md", b"\xef\xbb\xbf" + _orig)
    expect("UTF-8 BOM rejected", validator(), "FAILED")

    fresh()
    # Read BEFORE opening for write: open(...,"wb") truncates, so an inline
    # read-inside-write argument silently produced an EMPTY file.
    _txt = open(os.path.join(WORK, "README.md"), "rb").read().decode("utf-8")
    write("README.md", _txt.encode("utf-16-le"))
    expect("UTF-16LE rejected", validator(), "FAILED")

    fresh()
    t0 = time.time()
    validator()
    runtime = time.time() - t0
    # Generous on purpose, and this also runs on a slower Windows CI runner. The
    # regression being guarded was a ~37x blow-up (a per-byte pipeline), so a real
    # one lands far above this; a tight bound here would just flake.
    budget = 20.0
    run_counts["environment"] += 1
    ok = runtime < budget
    # No reference figure here on purpose: a literal "~1.8s on a Linux dev box" has
    # now gone stale three times as checks were added, and a stale number in a
    # passing line is exactly the sort of quiet drift this script exists to catch.
    # The budget is the assertion; the measured value is context.
    print(f"  {'OK  ' if ok else '*** FAIL ***'} {'validator runtime':38} {runtime:.2f}s (budget {budget:.0f}s)")
    if not ok:
        fails.append("validator runtime regression")


def coverage_problems(messages: list[str], checks: list[tuple[str, str]], labels: list[str],
                      owned: list[str], ran: list[str]) -> list[tuple[str, str]]:
    """Section [E] as a function of what is registered and what ran: (printed line, failure) pairs.

    `messages` are the validator's Add-Issue messages, `checks` the (label, expect text) of every
    check_mutation REGISTERED, in whichever part it runs, `labels` the label of every validator
    mutation registered, `owned` the labels this run is to run and `ran` those it did run.

    Held over the whole registry on purpose. A part runs a share of the mutations, and a coverage
    check held over that share would call every message whose mutation runs elsewhere uncovered,
    or, worse, would be cut down to the share and miss a message no part covers. So: a message
    is covered when a mutation for it is registered; the part that owns that mutation fails if it
    does not run it (share_problems); and a mapping in COVERED_BY_NAME must name a registered
    mutation, which must have run if this run owns it.
    """
    lowered = [text.lower() for (_, text) in checks]

    def covered(template: str) -> bool:
        """Is this Add-Issue message reachable by some registered mutation?

        Matching runs both ways because the message is a PowerShell interpolated
        string. 'is missing interface.$key' can never contain the expect text
        'missing interface.display_name', but its literal fragment
        'is missing interface.' is contained BY it. Matching one way only reported
        two checks as uncovered that are in fact exercised.
        """
        low = template.lower()
        if any(e in low for e in lowered):
            return True
        # The literal spans of the template, with the $var and $(...) holes removed.
        fragments = [f.strip().lower()
                     for f in re.split(r'\$\([^)]*\)|\$\w+', template)
                     if len(f.strip()) >= 12]
        return any(any(f in e for e in lowered) for f in fragments)

    out = []
    # A COVERED_BY_NAME entry naming a mutation that does not exist would wave a
    # check through, so assert the named mutation is registered, and ran if it is this run's.
    for _msg, _label in COVERED_BY_NAME.items():
        if _label not in labels:
            out.append((f"  *** BAD MAPPING *** '{_label}' does not name a registered validator mutation",
                        f"COVERED_BY_NAME names no such mutation: {_label}"))
        elif _label in owned and _label not in ran:
            out.append((f"  *** BAD MAPPING *** '{_label}' is this run's to run and did not run",
                        f"COVERED_BY_NAME names a mutation that did not run: {_label}"))
    for _m in messages:
        if _m not in UNMUTATED_MESSAGES and _m not in COVERED_BY_NAME and not covered(_m):
            out.append((f"  *** UNCOVERED *** {_m[:88]}", f"no mutation covers: {_m[:60]}"))
    # A stale exemption is a silent gap too: it would keep excusing a message that
    # no longer exists, or one that has since gained a mutation.
    for _m in list(UNMUTATED_MESSAGES) + list(COVERED_BY_NAME):
        if _m not in messages:
            out.append((f"  *** STALE EXEMPTION *** {_m[:70]}", f"stale exemption: {_m[:60]}"))
    return out


def coverage_section(owned: list[Mutation], ran: dict[int, str]) -> None:
    print("\n[E] CHECK COVERAGE - every Add-Issue in the validator has a mutation")
    # Section [C] is hand-maintained, so a new validator check could ship with no
    # mutation behind it and every existing case would still pass -- which is
    # exactly how the $requiredFiles guard shipped uncovered. Comparing the
    # validator's Add-Issue sites against the registered expect texts closes that
    # class instead of catching it one gap at a time in review.
    with open(os.path.join(REPO, VAL)) as handle:
        _val_src = handle.read()
    _messages = sorted(set(re.findall(r'Add-Issue\s+"([^"]*)"', _val_src)))
    checks = [(m.label, m.expect_text) for m in MUTATIONS if m.kind == "check"]
    found = coverage_problems(_messages, checks,
                              [m.label for m in MUTATIONS if m.kind in ("check", "notice")],
                              [m.label for m in owned], [m.label for m in owned if m.index in ran])
    print(f"  {len(_messages)} Add-Issue messages, {len(checks)} mutations, "
          f"{len(UNMUTATED_MESSAGES)} exemption(s), {len(COVERED_BY_NAME)} named mapping(s)")
    for line, failure in found:
        print(line)
        fails.append(failure)
    if not any("UNCOVERED" in line for line, _ in found):
        print("  OK   every Add-Issue message is reachable by a registered mutation")


def _run_captured(mutation: Mutation) -> dict:
    """Run one mutation and return what it printed and what it found, for a worker to hand back."""
    before = len(fails)
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        verdict = mutation.run()
    return {"index": mutation.index, "verdict": verdict, "printed": printed.getvalue(), "fails": fails[before:]}


def _say(message: dict) -> None:
    """One line from a worker to the run that started it: JSON, in ASCII whatever it holds.

    A line carries what a mutation printed, and what a red suite printed when the suites were run
    again. The pipe it goes down is read and written in an encoding, and on Windows the one a
    process is given is a code page, not UTF-8: a character the page lacks would raise here, in
    the worker, and a byte the reader's page lacks would raise there. Every character outside
    ASCII is therefore written as its \\uXXXX escape, which any encoding carries and json reads
    back as the character.
    """
    sys.stdout.write(json.dumps(message, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def worker(owned: list[Mutation], number: int, of: int) -> None:
    """One of the processes --jobs starts: every `of`-th mutation of the run's share, from `number`.

    It has a scratch copy of its own, because it is a process of its own and _SCRATCH is made when
    a process starts. It runs no baseline (the process that started it has) and judges nothing:
    each result goes back as one line of JSON, and the run that asked counts them.
    """
    for mutation in owned[number::of]:
        _say(_run_captured(mutation))
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        problems = baseline_again()
    _say({"again": problems, "printed": printed.getvalue()})
    _say({"done": number})


def run_mutations(owned: list[Mutation], jobs: int, arguments: list[str]) -> tuple[dict[int, str], list[int]]:
    """Run the mutations this run owns and print SCRIPT in its order.

    Returns {place: verdict} and the place of every mutation that ran, once for each time it ran,
    as whatever ran it reported it: the second is what share_problems counts.
    """
    ran: dict[int, str] = {}
    places: list[int] = []
    mine = {mutation.index for mutation in owned}
    if jobs <= 1:
        for item in SCRIPT:
            if not isinstance(item, Mutation):
                print(item)
            elif item.index in mine:
                ran[item.index] = item.run()
                places.append(item.index)
            sys.stdout.flush()
        print("\n[A] BASELINE AGAIN - the tree as committed still passes after the mutations")
        fails.extend(baseline_again())
        return ran, places

    results: queue.Queue = queue.Queue()
    me = os.path.abspath(__file__)

    def read(number: int, process: subprocess.Popen) -> None:
        # Whatever becomes of the reading, "ended" is put last: the loop below waits for it, and
        # a reader that stopped without it left the run waiting for as long as its job was given.
        try:
            with process.stdout:
                for line in process.stdout:
                    try:
                        message = json.loads(line)
                    except ValueError:
                        message = None
                    results.put((number, message if isinstance(message, dict) else {"said": line.rstrip("\n")}))
        except (OSError, ValueError) as error:
            results.put((number, {"stopped": f"what it wrote could not be read to its end ({type(error).__name__})"}))
        results.put((number, {"ended": process.wait()}))

    # A worker's lines are ASCII (see _say). They are read as ASCII, and a byte that is not is
    # kept as \xNN: with no encoding named, the pipe is read in the machine's own, which is not
    # the same on Windows and on Linux, and a byte it has no character for raised in the reader.
    # Anything else a process writes there (a library's warning, say) is shown and is no result.
    workers = [subprocess.Popen([sys.executable, me, *arguments, "--worker", f"{number}/{jobs}"],
                                stdout=subprocess.PIPE, encoding="ascii", errors="backslashreplace") for number in range(jobs)]
    for number, process in enumerate(workers):
        threading.Thread(target=read, args=(number, process), daemon=True).start()

    reported: dict[int, dict] = {}
    again: dict[int, dict] = {}
    (running, done) = (set(range(jobs)), set())

    def take() -> None:
        (number, message) = results.get()
        if "ended" in message:
            running.discard(number)
            if message["ended"] != 0 or number not in done:
                print(f"  *** WORKER *** process {number} of {jobs} ended with exit code {message['ended']}"
                      f"{'' if number in done else ' before it had run its share'}")
                fails.append(f"worker {number} of {jobs} ended with exit code {message['ended']}"
                             f"{'' if number in done else ' before it had run its share'}")
        elif "stopped" in message:
            print(f"  *** WORKER *** process {number} of {jobs}: {message['stopped']}")
            fails.append(f"worker {number} of {jobs}: {message['stopped']}")
        elif "done" in message:
            done.add(number)
        elif "again" in message:
            again[number] = message
        elif "index" in message:
            # Counted whatever it is: one reported twice, or one that is another part's, is for
            # share_problems to refuse.
            places.append(message["index"])
            reported.setdefault(message["index"], message)
        else:
            print(f"  (worker {number}) {message.get('said', message)}")

    for item in SCRIPT:
        if not isinstance(item, Mutation):
            print(item)
        elif item.index in mine:
            # Each process reports "ended" last, so once none is running nothing is still to come.
            while item.index not in reported and running:
                take()
            if item.index in reported:
                message = reported[item.index]
                sys.stdout.write(message["printed"])
                fails.extend(message["fails"])
                ran[item.index] = message["verdict"]
            else:
                print(f"  *** NOT RUN *** {item.label}")
        sys.stdout.flush()
    while running:
        take()
    print("\n[A] BASELINE AGAIN - the tree as committed still passes after the mutations, in each process")
    for number in range(jobs):
        if number not in again:
            print(f"  process {number} of {jobs}: did not get as far")
            fails.append(f"worker {number} of {jobs} did not run the baseline again after its mutations")
            continue
        print(f"  process {number} of {jobs}:")
        sys.stdout.write("".join("  " + line + "\n" for line in again[number]["printed"].splitlines()))
        fails.extend(f"worker {number} of {jobs}, {problem}" for problem in again[number]["again"])
    return ran, places


def _a_part(text: str) -> tuple[int, int]:
    found = re.fullmatch(r"(\d+)/(\d+)", text)
    if not found or not int(found.group(1)) < int(found.group(2)):
        raise argparse.ArgumentTypeError(f"{text!r} is not I/K with 0 <= I < K")
    return int(found.group(1)), int(found.group(2))


def _a_number_of_jobs(text: str) -> int:
    if text == "auto":
        return os.cpu_count() or 1
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is neither a number of processes nor 'auto'")
    return int(text)


def _print_whatever_it_holds() -> None:
    """Let this process's output take any character.

    What is printed holds what other programs printed: a red command's last lines, a mutation's
    label, a worker's report. Where the output is a pipe it has the machine's encoding, a code
    page on the Windows runner, and a character the page lacks raised UnicodeEncodeError at the
    print: in a red baseline, that was the line that said why. Such a character is written as
    its escape instead. Nothing else about the stream changes.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def main(arguments: list[str]) -> int:
    _print_whatever_it_holds()
    reader = argparse.ArgumentParser(description="Mutation-check the repo's test suites and the validator's checks.",
                                     epilog="With no argument every section runs. See the top of this file.")
    reader.add_argument("--part", type=_a_part, metavar="I/K",
                        help="run the I-th of K parts of the mutations (places I, I+K, I+2K, ... of the registered order)")
    reader.add_argument("--environment", action="store_true", help="run the baseline and the environment section only")
    reader.add_argument("--jobs", type=_a_number_of_jobs, default=1, metavar="N",
                        help="run the mutations in N processes; 'auto' for one per core")
    reader.add_argument("--powershell", action="store_true",
                        help="leave out every mutation that is not judged by running PowerShell (the validator, and its own "
                             "suite); with --part, those of that part")
    reader.add_argument("--list", action="store_true", help="print the registered mutations and run nothing")
    reader.add_argument("--worker", type=_a_part, help=argparse.SUPPRESS)
    options = reader.parse_args(arguments)
    if options.environment and (options.part or options.list or options.worker or options.powershell):
        reader.error("--environment runs the baseline and section [D] and takes no other choice of what to run")

    labels = [mutation.label for mutation in MUTATIONS]
    twice = sorted({label for label in labels if labels.count(label) > 1})
    if twice:
        # A label is how a result is told from another, in a log and across the parts of a run.
        print(f"two mutations carry one label: {twice}", file=sys.stderr)
        return 1

    (part, parts) = options.part or (0, 1)
    owned = [mutation for mutation in MUTATIONS if part_of(mutation.index, parts) == part]
    # --powershell: the part is made as it always is, by place, and the mutations that PowerShell
    # does not judge are then left out of it. `among` goes to the count of what ran, which is held
    # against the same places.
    among = powershell_places(MUTATIONS) if options.powershell else None
    if among is not None:
        owned = [mutation for mutation in owned if mutation.index in among]
    if options.list:
        for mutation in owned:
            print(f"{mutation.index}\t{part_of(mutation.index, parts)}/{parts}\t{mutation.section}\t{mutation.kind}\t{mutation.judge}\t{mutation.label}")
        return 0
    if options.worker:
        worker(owned, *options.worker)
        return 0

    started = time.time()
    print("=" * 74)
    print("MUTATION CHECK" + (f" - part {part} of {parts}" if options.part else "")
          + (" - PowerShell-judged mutations only" if options.powershell else "")
          + (" - environment only" if options.environment else ""))
    print("=" * 74)
    # Which interpreter and how many cores: a verdict that differs between two machines is read
    # against this line first, and the number of processes `--jobs auto` starts is the second.
    print(f"python {sys.version.split()[0]} on {sys.platform}, {os.cpu_count()} core(s) by os.cpu_count()")
    if among is not None:
        # How many there are of each group and how many are this run's, said before anything runs,
        # and the questions the rule that picked them cannot answer for itself. See restriction_problems.
        owed = share_of(len(MUTATIONS), part, parts, among)
        print(restriction_statement(MUTATIONS, among, owed))
        refused = restriction_problems(MUTATIONS, among, owed)
        if refused:
            for problem in refused:
                print(f"  *** RESTRICTION *** {problem}")
            print("\n" + "=" * 74)
            print(f"RESULT: {len(refused)} PROBLEM(S), and nothing was run")
            return 1
    fresh()
    baseline()
    after_baseline = time.time()
    ran: dict[int, str] = {}
    if not options.environment:
        if options.jobs > 1:
            print(f"\n{options.jobs} processes, each with its own scratch copy")
        # What a worker must be told to make the same list of its own: the part, and that the
        # mutations PowerShell does not judge are left out. One that was not told the second
        # would run its share of the whole part.
        passed_on = ([f"--part={part}/{parts}"] if options.part else []) + (["--powershell"] if options.powershell else [])
        (ran, places) = run_mutations(owned, options.jobs, passed_on)
        # The count, from what ran. See share_problems.
        for problem in share_problems(len(MUTATIONS), part, parts, places, among):
            print(f"  *** SHARE *** {problem}")
            fails.append(problem)
    after_mutations = time.time()
    if options.environment or not options.part:
        environment_section()
    if not options.environment:
        coverage_section(owned, ran)

    _rmtree(_SCRATCH)
    print(f"\ntime: baseline {after_baseline - started:.0f}s, mutations {after_mutations - after_baseline:.0f}s, "
          f"the rest {time.time() - after_mutations:.0f}s")
    print("\n" + "=" * 74)
    if fails:
        print(f"RESULT: {len(fails)} PROBLEM(S)")
        for f in fails:
            print(f"  - {f}")
        return 1
    kinds = [MUTATIONS[index].kind for index in ran]
    if options.environment:
        print(f"RESULT: the baseline is green and all {run_counts['environment']} environment cases hold "
              f"(no mutation was run: the {len(MUTATIONS)} registered run in parts)")
    elif among is not None:
        judges = [MUTATIONS[index].judge for index in ran]
        print(f"RESULT: {f'part {part} of {parts}, ' if options.part else ''}PowerShell-judged mutations only: "
              f"all {len(ran)} of its mutations caught, of {len(among)} PowerShell-judged mutations among {len(MUTATIONS)} registered "
              f"({kinds.count('check')} validator checks, {kinds.count('notice')} freshness notices, "
              f"{judges.count('powershell-suite')} of its code and its module's installer by the PowerShell suite; "
              + ("the environment section is not run by a part)" if options.part else f"{run_counts['environment']} environment)"))
    elif options.part:
        print(f"RESULT: part {part} of {parts}: all {len(ran)} of its mutations caught, of {len(MUTATIONS)} registered "
              f"({len(kinds) - kinds.count('check') - kinds.count('notice')} unit, {kinds.count('check')} validator checks, "
              f"{kinds.count('notice')} freshness notices; the environment section is not run by a part)")
    else:
        # From what ran, by kind and judge, as above. Added up from the lists each section reads
        # its mutations from, this line named 657 of 823 until 2027-01-02: a mutation registered
        # outside those lists was in none of its figures.
        suite = [MUTATIONS[index].judge for index in ran].count("powershell-suite")
        print(f"RESULT: all {len(ran)} mutations caught "
              f"({len(kinds) - suite - kinds.count('check') - kinds.count('notice')} judged by a Python suite, "
              f"{suite} by the PowerShell suite, {kinds.count('check')} validator checks, "
              f"{kinds.count('notice')} freshness notices), and {run_counts['environment']} environment cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
