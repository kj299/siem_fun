# Working in this repo

A pack of three Splunk/Sentinel query skills plus the tooling that keeps them
consistent. Most files here are reference material an LLM reads at runtime, so
correctness of the *content* matters as much as the code.

## Commands

```bash
# Once, before the validator: the one PowerShell module it needs, downloaded
# and held to the digest the script carries.
pwsh -NoProfile -File ./scripts/install-powershell-yaml.ps1

# Validator
pwsh -NoProfile -File ./scripts/validate-skill-pack.ps1

# Validator's own unit tests
pwsh -NoProfile -File ./scripts/tests/validate-skill-pack.tests.ps1

# Dictionary builder unit tests
python -m unittest discover -s splunk-data-dictionary-builder/tests

# Everything else under scripts/tests: the golden-prompt grader and runner,
# the golden-run marker recorder, the agentic-AI asset consistency suite, the
# hunt exporter's tests (scripts/export_agentic_hunts.py hands the hunts to an
# agent as JSON), the behavior list's tests (scripts/export_behaviors.py writes
# behaviors.csv and behaviors.json), the mutation list's own test (every text
# mutation still finds its text exactly once), the add-on folder names and the
# links to docs.splunk.com in the skills, and the WAF engine tests (which skip
# unless the engines are installed; see below).
# The grader's tests also read scripts/tests/shared-rule-cases.json, the cases
# the validator's suite checks against too, so a rule that drifts between the
# two tools fails here.
python -m unittest discover -s scripts/tests -p "test_*.py"

# The guard against files that make an agent or editor run something unasked
# (its tests run with the command above). With -I, as the python job runs it
# before anything else of the tree: Python then takes no module from a folder
# of the checkout and no setting of its own from the environment.
python3 -I scripts/check_agent_startup.py

# Mutation-check every suite (proves the REGRESSION tests and the grader's
# checks actually catch their bugs). With no argument: every mutation, one
# after another, about 35 minutes on Linux.
python3 scripts/tests/mutation-check.py

# The same list as CI runs it: one part of K, in one process for each core.
# All K parts and --environment together are the command above. --list prints
# every mutation with its place, part, section, kind and judge and runs nothing.
python3 scripts/tests/mutation-check.py --part 0/4 --jobs auto
python3 scripts/tests/mutation-check.py --environment
python3 scripts/tests/mutation-check.py --list

# The mutations that are judged by running PowerShell, alone: the ones the
# validator must report (the checks and the freshness notices) and the ones of
# the validator's own code and its module's installer that the PowerShell
# suite must catch, about an eighth of the list, in the same parts by the same
# rule. CI runs these on Windows, where checks of the validator have been
# silent while Linux was green; on Linux they are already in the parts above.
# (Until 2027-01-01 the choice was --validator and took the first group only;
# that name is refused now.)
python3 scripts/tests/mutation-check.py --powershell --part 0/4 --jobs auto

# Behavioral half of the golden prompts: drives a model through every fixture
# and grades the answers. Needs a credential in the environment, never on the
# command line (pip install --only-binary :all: --require-hashes -r .github/golden-run/requirements.txt;
# export ANTHROPIC_API_KEY=...).
python3 scripts/run_golden_prompts.py
python3 scripts/grade_golden_output.py --all out/golden

# The two tests that compare something here with kj299/Morpheus skip without a
# checkout of it. The weekly morpheus-snapshot workflow runs the two alone.
MORPHEUS_DIR=/path/to/Morpheus python3 -m unittest discover -s scripts/tests -p "test_*.py"

# After a model run by any other means (subagents, the weekly Routine), record
# which content it saw. The validator then prints a NOTICE, not a failure,
# naming any SKILL.md, reference file or fixture changed since.
python3 scripts/record_golden_run.py --method agents --result "22 of 22"
python3 scripts/record_golden_run.py --check
# --result must say every fixture passed ("22 of 22"); a partial or failing
# run is refused, because recording one silences the notice on no baseline.
```

CI runs everything except the model run on every pull request and on pushes
to `main`, plus weekly on a
schedule so runner-image and module drift surfaces on its own rather than as a
mystery failure in whatever PR happens to come next. A push to a topic branch
with no open PR runs nothing, so run them locally before pushing; several bugs
in this repo's history reached CI only because a local run was skipped.

The branch rule on `main` asks for three checks, `validate`, `python` and
`waf-engines`, and the workflow has seven jobs:

- `windows` (windows-latest): the checkout with CRLF line ends, the
  validator's unit tests, the validator, then
  `mutation-check.py --environment`, which is every suite at baseline (the
  validator, its tests, the builder's tests and `scripts/tests`) and the
  harness's environment section. No mutation runs there. It shows that every
  suite passes on Windows.
- `linux-environment` (ubuntu-latest): `mutation-check.py --environment`
  again, on Linux. Until 2027-01-01 the environment section ran in CI on
  Windows only and was the one thing the harness does that Linux did not run.
  It is a job and not a step of the `mutations` legs: a step there would run
  it once in every leg and add its minute to the jobs the workflow waits
  longest for, where a job of its own costs one runner for about a minute
  and nothing on the clock.
- `mutations` (ubuntu-latest, one job for each part): every mutation, by
  `mutation-check.py --part I/4 --jobs auto`. It shows that every mutation is
  caught, on Linux.
- `windows-powershell-mutations` (windows-latest, one job for each part): the
  mutations that are judged by running PowerShell, by
  `mutation-check.py --powershell --part I/4 --jobs auto`. There are two
  groups: the ones the validator must report (67 checks and 4 freshness
  notices on 2027-01-01) and the ones of the validator's own code, and of the
  script that installs its module, that the PowerShell suite must catch (34 on
  2027-01-02: `PS_MUTS`, `INSTALLER_MUTS` and the shared corpus emptied for
  the PowerShell reader). It shows that each check of the validator fires
  under Windows, where three of its checks have been silent while Linux was
  green, and that the suite's tests catch there what
  they are for. The parts are the `mutations` job's parts with the other
  mutations left out, so a mutation is in the same part on both platforms.
  The job was `windows-validator-mutations` for its first day and ran the
  first group only.
- `validate` (ubuntu-latest): runs nothing of its own. It needs `windows`,
  `linux-environment`, `mutations` and `windows-powershell-mutations`, runs
  whatever became of them (`if: always()`), and fails unless
  each succeeded. A job whose needed job failed is skipped unless its `if`
  says otherwise, and by GitHub's documentation a skipped job is reported as
  passed and "will not prevent a pull request from merging, even if it is a
  required check" (read 2027-01-01, not seen on a run here), which is why the
  condition is written out and the results are read in a step.
- `python` and `waf-engines` (ubuntu-latest), as before, each its own check.
  The first step of `python` after its checkout is the startup guard, before
  any code of the tree has run.

What the harness does, and where CI runs it:

| What | Windows | Linux |
| --- | --- | --- |
| Baseline `[A]`: the validator, its suite, both Python suites | `windows`, and each Windows leg before and after its mutations | each `mutations` leg before and after, and `linux-environment` |
| Mutations the validator must report (`check`, `notice`) | `windows-powershell-mutations` | `mutations` |
| Mutations the PowerShell suite judges | `windows-powershell-mutations` (Linux only for one day, 2027-01-01) | `mutations` |
| Mutations a Python suite judges (`text`, `pattern`, `function`) | not run | `mutations` |
| Environment section `[D]` | `windows` | `linux-environment` (Windows only until 2027-01-01) |
| Coverage section `[E]` | each Windows leg | each `mutations` leg |

There is no macOS job, and nobody has asked for one. It would take the
`linux-environment` job's steps on a macOS runner (whether PowerShell is on
that image already was not looked up for this) and one more name in the
gate's `needs`. It would show the suites and the environment
section on a third combination, not on a new condition: a file system that
does not tell two cases of a name apart, which Windows has too, with the line
feeds and the POSIX shell that Linux has, so the tests that skip on Windows
for want of a shell, a link or a file mode would run where names fold.

The script the Windows and Linux jobs install the YAML module with is
[scripts/install-powershell-yaml.ps1](scripts/install-powershell-yaml.ps1).
Until 2027-01-01 `validate` was one Windows job that ran every mutation one
after another: 24 minutes on 2026-12-31, 97 on the last push of pull request
119. The same list took 35 minutes on Linux in one process. In three parts of
two processes each, run one after another on a four-core machine that other
work kept at a load of 7 to 13, the parts took 6 min 24 s, 8 min 29 s and
7 min 52 s, and `--environment` 66 s. By GitHub's documentation its runners
for a public repository have four cores; the run prints the number it found
and starts that many processes. On GitHub the Linux legs and the `windows`
job ran three times on 2027-01-01 (pull request 120, its merge to `main`, and
pull request 121), with four cores found each time: a `mutations` leg took
between 4 min 43 s and 7 min 13 s, `windows` between 1 min 44 s and
1 min 57 s, and the workflow 6 min 33 s to 7 min 19 s from its first job's
start to the end of the gate.

Before the Windows legs had run, their time was estimated: first at 8 minutes
a leg, from Linux times and the factor of 2.8 that Windows took over the whole
list one after another, and then, when a review read the `windows` job's log
and found that the factor does not hold for a run of the validator, at 4
minutes, with four processes counted as up to four times the work of one.
**Estimate a Windows job from a Windows log when there is one.**

The Windows legs then ran (pull request 122, the run of commit dcef030), and
the estimate was low: the three took 5 min 24 s, 5 min 57 s and 7 min 8 s,
against 5 min 24 s to 7 min 37 s for the Linux legs and 7 min 43 s for the
workflow. Read from their logs: the baseline 51 to 64 s; the 23 or 24
validator mutations 172 to 235 s, which is 27 to 40 s for each batch of
four and 7.5 to 9.8 s a mutation, so **four processes on that runner do
about the work of one** (by the `windows` job's log a validator mutation
alone is about 8 s there: 2.9 s for a run of the validator through the
harness, 22 s for the environment section's seven copies and eight runs);
and the baseline again in the four processes at once 78 to 109 s. Later that
day the 30 mutations the PowerShell suite judges were added to those legs.
By the `windows` job's log ten more a leg, in three parts, would have put the
slowest at about 8 minutes, so the parts went from three to four, in both
jobs: a Windows leg then owes 17 or 18 of the validator's and 7 or 8 of the
suite's, and a Linux leg 205 or 206 mutations where it had 262. Measured on
pull request 123's first run (commit 4e98979): the Windows legs 4 min 44 s to
6 min 20 s, the Linux legs 4 min 34 s to 5 min 34 s, `linux-environment`
1 min 6 s, `windows` 2 min 39 s and the workflow 6 min 24 s.

A second workflow, `golden-run` (`.github/workflows/golden-run.yml`), does
call a model. It is chained by `workflow_run` to the validate workflow's runs on
`main`, and its one job runs only when such a run was scheduled or dispatched by
hand and succeeded as a whole. The run of a pull request's branch does not start
it, and it never shows on a pull request; after a push to `main` it starts and
its job is skipped. (A fork's branch called `main` would pass the branch filter,
by GitHub's description of it; the job's own condition then skips the job.) It
runs every fixture against the secret `ANTHROPIC_API_KEY`, which belongs in the
environment `model`, limited to `main` (a secret saved for the whole repository is
handed to a workflow of any branch). A full pass
opens a pull request holding the refreshed marker, from the workflow's own
branch `golden-run/marker`, so a stale NOTICE never has to wait on a person
running `record_golden_run.py` by hand; a real fixture failure opens an issue
naming it instead, and touches nothing. It never pushes to `main`, which
requires a pull request and the three required checks, and a test fails on any
workflow that does. Two things about that pull request take a person: the
repository setting "Allow GitHub Actions to create and approve pull requests"
must be on for it to open at all, and GitHub holds its checks until someone
with write access selects "Approve workflows to run". A setup or
credential problem (the runner's exit 2) fails the job without an issue; until
the secret is added, that is every week. This is a second, narrower path to
the same mechanism the weekly Routine in issue #44 already drives with
subagents, not a replacement for it.

A third workflow, `morpheus-snapshot` (`.github/workflows/morpheus-snapshot.yml`),
checks out kj299/Morpheus beside this repository once a week, or by hand, and
runs the two tests that compare something here with it: the snapshot of its
agent hunts (`examples/agentic-ai-attacks/morpheus-agent-hunts.json`) and the
agent folders H-AGT-097 reads. Both skip without a Morpheus checkout, which no
job had until 2027-01-02: the snapshot was behind Morpheus's main with every
check green. `MORPHEUS_REQUIRED=1` turns that skip into a failure there. It
runs on no pull request and nothing waits for it. When it is red, take a new
snapshot as the README says under "Keeping the files current". **A new test
that needs a Morpheus checkout goes into that workflow's `run` line**; a test
compares the two lists.

## Hard rules

- **No file that makes an agent or editor run something unasked.** The "AI
  Hulud" campaign committed session-start hooks, a folder-open task and an
  always-on Cursor rule to victims' repositories, each running one script.
  [scripts/check_agent_startup.py](scripts/check_agent_startup.py) reads every
  tracked file and fails on those carriers: agent settings holding anything
  but a permission list, or allowing any command or a `git push` without
  asking, a `tasks.json` task that runs when the folder opens,
  a rule or instruction file for another agent (`.cursorrules`,
  `.windsurfrules`, `AGENTS.md`), an MCP server or plugin hook, and
  `.github/setup.js`. It also fails on the shape of the skills.sh campaign
  (SafeDep and JFrog, 2026-12-21), whose skills told the agent to run a script
  they shipped: a skill the allow file does not list, a file in a listed skill
  that is not a document and is not listed for it, `SKILL.md` front matter
  beyond a name, a description and a license, a `SKILL.md` or `CLAUDE.md` that
  has the agent run a script from an agent's folder, run a JavaScript file or
  install a skill, and a committed `node_modules`. It looks for shapes, not
  names or hosts: the reports differ on both from one copy to the next.

  Since 2027-01-01 it works from what may pass, not from what is refused: three
  reviews found some seventy files and permission entries that a list of bad
  names let through. Outside the dot folders it went on working from such a
  list for one more day, and a fourth review planted 199 files that an agent,
  an editor, Python or a tool acts on by its name, one at a time: 179 passed.
  **So every folder here is closed: a file passes only if
  [scripts/agent-startup-allow.json](scripts/agent-startup-allow.json) lists it
  for the folder it stands in, under `folders`, and a new file needs its line
  there in the same pull request.** A line is a file, the files of one kind in
  one folder (`references/*.md`), or a folder with a slash after it, which has
  a list of its own. The root and `.github` must be closed and take no line of
  the second kind: that is where a tool looks for a file by its name. A test
  fails on a folder with no list of its own and on a line that no file needs,
  since a line left over from a file that is gone would let another file of
  that name in with nothing said.

  A file under a folder whose name starts with a dot, or
  whose own name starts with a dot, passes only if the check knows that kind
  of file, it is one of the few names that make nothing run (`.gitignore`,
  `.env.example`), or the allow file lists its digest. An entry that
  [.claude/settings.json](.claude/settings.json) pre-approves passes only if
  the allow file lists it for that file, and some are refused even then: a
  shell or an interpreter with anything after it, every tool of an MCP server,
  a `gh` command that can post, a git command that can write, a command with
  a variable set in front of it or a second command joined to it, and writing
  outside the repository or in a dot folder.
  **`git log *` and `git diff *` are of that kind.** Both take
  `--output=<file>`, that file can be `.git/config`, and the next git command
  runs what the configuration names. This repository pre-approved both, and
  `gh issue *`, until that day. Pre-approve the exact command instead
  (`git log --oneline -20`). A submodule, a symbolic link that the allow file
  does not list with where it leads (and any link under one of these names), a
  `CLAUDE.md` below the root (an agent reads it when it opens a file there),
  characters that do not show in a page or a skill's document (a model reads a
  sentence written in tag characters, and a reviewer sees nothing), a
  `.gitattributes` line that folds a file's change out of a diff, a key written
  twice, a plugin manifest key beyond a description, a
  `CLAUDE.md` or a skill that imports a file from outside the repository or an
  untracked one under a dot (`@.env`), and a document of a skill that writes
  out one of the refused commands are refused too; a document that describes
  an attack is listed under `describes_attacks`.

  Three more kinds of file are each a way to
  replace the check or a command without touching either. **A Python file
  named as a module of the standard library** (`scripts/argparse.py`) is
  imported in place of that module by any script started in its folder, which
  made it this check's own argument reader; the check now takes its folder
  off the import path before it imports anything, and refuses such a file
  anywhere, with a compiled `.pyc`. A file with an ending Windows runs
  (`python.cmd`, `uv.exe`) is what a shell there runs in place of the command.
  A file named `HEAD` is what makes a folder a git repository, whose `config`
  git then reads: the check asked for `objects` and `refs` beside it until
  2027-01-02, and git takes those from the folder a `commondir` file names.
  A file the check reads for its text is refused when it is a Git LFS pointer
  or not UTF-8: with `CLAUDE.md filter=lfs` in `.gitattributes`, a checkout
  without LFS holds a pointer that says nothing and the same commit with LFS
  holds the file. **Do not name a file here after a standard module, and do
  not put these files under LFS.** The script's docstring lists everything
  refused and, in its last paragraph, what the check does not see.
  The `python` job runs it right after the checkout, before anything of the
  tree, and its test runs with the rest of `scripts/tests`. Until 2027-01-02
  the test was the only run in CI: it starts Python at the root, where a
  planted `unittest.py` was imported first, took itself out of the index, and
  left the check nothing to find. If such a file is ever meant, list it in
  [scripts/agent-startup-allow.json](scripts/agent-startup-allow.json) in the
  same pull request, where a reviewer sees it. The check reads the tree; it
  does not stop a push. Only a branch rule requiring a pull request and the
  `python` job does that.
- **No third-party packages in new code.** New scripts and tests use the
  standard library and this repository's own modules only. A guard against
  planted code must not itself pull code in, and every dependency is a path
  for someone else's release to run here. A test reads the imports of every
  Python file and lists the one exception, the model's client in
  `scripts/run_golden_prompts.py`.
- **Every GitHub Action is pinned to a full commit**, with its release in a
  comment (`uses: actions/checkout@<40 hex> # vX.Y.Z`). A tag can be moved to
  other code; a commit cannot. A test in `scripts/tests` fails on any other
  form. To update one, read the commit of the new release's tag at its source
  (`git ls-remote https://github.com/actions/checkout refs/tags/vX.Y.Z`) and
  change the commit and the comment together.
- **No checkout leaves its token on the disk, and no script holds an
  expression.** `actions/checkout` writes the job's token into a file for the
  steps after it unless it is given `persist-credentials: false`, and every
  checkout here is: the golden run's token can write, and packages from outside
  run in that job. Its one step that pushes runs `gh auth setup-git` first,
  which has git ask `gh` for the token in that step's environment. And GitHub
  writes the value of an expression into a `run:` text before a shell reads it,
  so text a stranger writes would be commands there: pass every value through
  the step's `env:` and write `"$NAME"` (`"$env:NAME"` under PowerShell). Tests
  in `scripts/tests` hold both for every workflow file, and what the golden
  run's token may do and what starts that workflow.
- **A workflow installs nothing at "the newest release".** The golden run,
  the job that holds the API key, installs
  [.github/golden-run/requirements.txt](.github/golden-run/requirements.txt):
  one version of each package with the digests of its files, which pip is told
  to require, and built files only (`--only-binary :all:`): the lock lists the
  digest of each source archive too, and installing from one runs that
  package's build script, digest or no digest. The `python` job installs the
  same file into a scratch
  environment, so an update that cannot be installed fails on its pull request
  and not on a Monday. `powershell-yaml` is one file held to its SHA-256:
  [scripts/install-powershell-yaml.ps1](scripts/install-powershell-yaml.ps1)
  downloads the version it names and unpacks nothing unless the digest is the
  one it carries. Until 2027-01-02 it was `Install-Module` with a version, in
  four CI jobs and in the instructions here, and a version says what was asked
  for and not what came. README.md, this file and the validator's hint name the
  script, and a test fails on any place that tells a person or a job to take
  the module from the Gallery by its name.
  [.github/dependabot.yml](.github/dependabot.yml) proposes updates to the
  actions and the packages once a release is seven days old; the PowerShell
  module moves by hand. The `apt-get` packages of the `waf-engines` job are the
  runner image's distribution packages and are not pinned.
- **ASCII only.** Every tracked file must contain only tab, LF, CR, and
  printable ASCII (32-126). The validator fails otherwise. In practice: no em
  dashes, curly quotes, arrows, or accented characters, in prose or in code.
- **Never commit secrets.** `.env` is gitignored; `.env.example` is the
  template. Never ask the user to paste a token or password into chat -- the
  dictionary builder reads credentials from environment variables or CLI
  arguments only. The validator enforces two halves of this: `.gitignore` must
  keep its bare `.env` entry, and no tracked file may contain a high-precision
  credential shape (AWS key id, GitHub/Slack token, a fine-grained GitHub
  token, an Anthropic API key, private key block, or a Splunk/Bearer value of
  40+ base64 characters). Generic `password=` patterns
  are deliberately not matched -- a check that fires on docs discussing
  credentials gets switched off rather than fixed. A test that needs a literal
  credential shape must split it (`"AKIA" + "..."`) so the file does not trip
  the check it is testing.
- **Never invent Splunk or Sentinel identifiers.** Sourcetypes and table names
  in reference docs must be real: they are vendor-defined, so an invented one
  names something that does not exist. Index names are the exception, and this
  rule used to be worded as though they were not: indexes are customer-defined,
  so `index=firewall` in an example is a placeholder for whatever a deployment
  calls it, not a claim, and the validator deliberately does not register them
  (see below). If a schema is uncertain, the skills are supposed to emit a
  discovery query instead of guessing, and the docs should model that.

  **Field names are deliberately looser, and this file used to contradict the
  skills on it.** `splunk-sentinel-query-builder/SKILL.md` states the rule the
  pack actually ships: the dataset rule covers indexes, sourcetypes and tables,
  *not* fields, and a well-known field of a named dataset may be used even when
  it is absent from a supplied field list, provided it is named in
  `Assumptions` so the user can drop it (`EventCode=1` on a Sysmon sourcetype is
  the usual case). Fields are therefore not mechanically checked: there is no
  exhaustive per-dataset field registry to check against, and the catalogues
  list *key* fields as a highlight rather than a schema, so a check built on
  them would reject correct queries. The lookup `OUTPUT` rule below is the one
  field-level case that *is* decidable, because there the doc supplies both
  halves itself.

  Two parts of the identifier rule are mechanical:
  - **Sourcetypes** must be catalogued in
    [splunkbase-app-catalog.md](splunk-enrichment-query-builder/references/splunkbase-app-catalog.md)
    or [cim-vendor-alignment.md](splunk-sentinel-query-builder/references/cim-vendor-alignment.md).
    Two checks cover this, and they differ in what they read. The **shape**
    check harvests every colon-delimited token (`cisco:asa`) from any prose and
    requires it to be catalogued; it cannot see colon-free or hyphenated names
    (`WinEventLog`, `fgt_traffic`, `zscalernss-web`) because the token pattern
    needs a colon. The **positional** check reads every value written after
    `sourcetype=` or inside `sourcetype IN (...)`, whatever its shape, and
    requires it to be catalogued too; placeholders (`YOUR_*`, `<name>`, `...`,
    wildcards) are skipped because they make no claim. The residual gap is a
    colon-free name mentioned in prose but never written in query position:
    real or invented, nothing reads it.

    The positional registry is deliberately tighter than the shape one: it is
    every backticked name in the column the catalogue *labels* `Sourcetype`,
    plus the opening name of each CIM alignment bullet, kept in its own set,
    and the positional check accepts nothing else. **Read the column by its
    header, never by its position.** The catalogue's tables do not agree on
    column order: most lead with the sourcetype, the CrowdStrike, Carbon
    Black and NetFlow tables lead with the add-on name as plain prose, and the
    index-naming table leads with index globs. Taking the first cell of each
    row therefore registered 11 index globs as sourcetypes and left out 9 real
    ones, so a documented sourcetype written in query position was reported as
    invented. A table with no `Sourcetype` header contributes nothing, which
    is what cim-vendor-alignment.md's one table should contribute.

    The shape set must not be used as a fallback: it holds every colon token
    in the registry files, which includes *sources* the catalogue lists next
    to their sourcetype (`okta:im2` is the source whose sourcetype is
    `OktaIM2:log`), and the first version of the check accepted it, so a query
    naming that source as its sourcetype passed and would return nothing. That
    sentence cannot write the offending query literally: this file is scanned
    too. The shape check keeps its wider set on purpose, because
    `WinEventLog:Security` in a second catalogue column must still be accepted
    from prose.
  - **Sentinel tables** named in table position in a `kql` block (or one
    fenced `kusto`, as Microsoft Learn writes KQL, or `KQL`: the label is
    lower-cased and the alias mapped, as the grader reads it) must be
    catalogued in [sentinel-table-catalog.md](splunk-sentinel-query-builder/references/sentinel-table-catalog.md),
    which cites Microsoft's own documentation per table. **KQL table names are
    case-sensitive**: `SignInLogs` names a different, non-existent table to
    `SigninLogs` and the query fails, so the comparison is case-sensitive too.
    That exact mistake was already in the docs.

    The check is positional, not shape-based: it reads the source of each
    statement, the value of each `let`, `union`, `join` and `lookup` operands,
    and the source of a query inside another (`materialize(T | ...)`,
    `in ((T | ...))`, the body of a function), statement by statement with
    comments and string contents dropped, wherever the line breaks fall. Until
    2027-01-02 it read no table inside another query, so an invented one
    written there passed. CamelCase alone is far too common a shape -- field
    names, vendor names, and this repo's own class names all match it. Index names are deliberately not registered: they are
    customer-defined, so `index=firewall` is a placeholder, not a claim.

## Invariants the validator enforces

Breaking any of these fails CI, so change them deliberately:

- `agents/claude-opus.yaml` and `agents/codex-gpt-5.4.yaml` in a skill must
  carry identical `prompt_shape`, `default_sections`, `short_sections`,
  `optimization_sections`, `discovery_sections`, `token_rules`, `truth_order`,
  and `stop_conditions`. Comparison is case-sensitive and order-sensitive. Edit
  both files together. (The enrichment skill has no `optimization_sections`;
  each skill's compared set is declared in `$helperChecks`.)
  - Query-builder skills additionally need `behavior.trigger_tuning` in the
    claude helper and `behavior.packaging_rules` in the codex helper.
  - `splunk-data-dictionary-builder` uses a simpler shape: only `token_rules`
    and `stop_conditions` are compared, and it has neither tuning section.
- Per skill, `openai.yaml` `interface.default_prompt` must be byte-identical to
  `invocation.preferred_prompt` in both helpers. This has drifted before.
- `openai.yaml` must set `policy.allow_implicit_invocation` to `false`, and must
  carry non-empty `interface.display_name`, `interface.short_description`, and
  `interface.default_prompt`.
- Every helper's `references:` map must match the files in `references/`, so
  adding a reference file means editing the helpers; both layout trees must name
  every tracked file; a table row must have as many cells as its header; every
  catalogue row needs a `Reference` cell; every skill description says when not
  to use it; and every skill needs a fixture.
- No tracked file may contain a git conflict marker.
- Every tracked file must be ASCII on disk. The check reads BYTES, so a UTF-8
  BOM or a UTF-16 re-encode fails even though it would decode to clean text.
- Every `CIM_SOURCETYPE_HINTS` key in the dictionary builder must be documented
  in [cim-vendor-alignment.md](splunk-sentinel-query-builder/references/cim-vendor-alignment.md).
- Relative markdown links must resolve. Links inside fenced code blocks are
  ignored, so illustrative examples are safe.
- Adding a file that must not disappear? Add it to `$requiredFiles` in the
  validator.
- Every `Add-Issue` message must be listed verbatim in
  [scripts/required-checks.txt](scripts/required-checks.txt), and every line
  there must match a live `Add-Issue`. Cross-checked in both directions on every
  run, so **adding a check means adding a line, and rewording a message means
  editing one.** This exists because a check can be deleted together with the
  mutation that covered it, which leaves the mutation suite self-consistent and
  the run green while the check is simply gone. Not hypothetical: a merge
  resolution dropped 81 of the 82 lines of the KQL provenance feature and
  validation still passed, because the catalogue it read was still a required
  file. Section `[E]` of the mutation script cannot catch that -- it only proves
  the checks that *exist* have mutations.
- Golden-prompt fixtures assert output shapes. A section named in backticks on a
  fixture's "shape" bullet must be declared by some `SKILL.md`. Checked against
  the union across skills, because a fixture does not record which skill it
  exercises and inferring that from its prose would be guesswork.
- Every fixture in [examples/golden-prompts.md](examples/golden-prompts.md)
  carries exactly one fenced `json` grader spec under its prose bullets, and
  the grader's tests fail otherwise. The spec is what runs against a model's
  answer; the bullets are for a reader. They sit next to each other so a
  bullet changed without its spec shows in the same diff, but nothing checks
  that they agree: reviewer's job. A spec may only require sections a
  `SKILL.md` declares, and where a regular expression in it writes
  `sourcetype=`, a plain catalogued name must follow and no pattern
  characters, because the positional provenance check reads the fixture file
  too.

## SPL in reference docs

The rules in this section, and the identifier provenance above, are checked
in tracked `*.md` files only; the byte-level checks (ASCII, conflict markers,
credential shapes) run on every tracked file. The query assets under
[examples/agentic-ai-attacks/](examples/agentic-ai-attacks/) -- Splunk `.conf`
saved searches, `sentinel-rules.yaml`, `hunting.kql` -- therefore get only the
byte-level checks, plus
[scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py),
which keeps `iocs.csv`, the ATT&CK Navigator layer and the reference doc's
technique table consistent, and pins what can be pinned in the rule and hunt
files without running them: unique identifiers, catalogued Sentinel tables
(read with the grader's own `kql_tables`), a time bound on every table a hunt
reads (at every place its name stands, not only at the start of a line),
unbroken line continuations, a Splunk hunt for each Sentinel hunt from
H-AGT-032 with the same lists and thresholds (H-AGT-045, which reads a
published list live, is the one hunt allowed on one platform only), an answer
in the Splunk search to each empty test its Sentinel twin makes, or a listed
reason none is needed (by a community reading of the CIM app, not checked
against a Splunk install, a data model holds the word `unknown` for a value
an event did not carry, so a null test never fires there), the same
thresholds in a rule
written for both platforms (a difference the platform forces is listed with
its reason), hunts unscheduled and writing nothing, a block action only on an
indicator whose row says it was read at its source, and every cited technique
ID live in ATT&CK 20.1, which is vendored as
[scripts/tests/attack-enterprise-20.1.tsv](scripts/tests/attack-enterprise-20.1.tsv)
(IDs, names, tactics and what replaced each revoked ID). The same test pins
the WAF rule pack under `waf/` there (F5, Akamai, ModSecurity) to `iocs.csv`: only block-action
addresses may be denied, and no legitimate service may appear in a rule file.
It also holds the indicator sweep's two lookup files to `iocs.csv` (only rows the
rule has a leg for and may alert on), requires the sweep to match an address as
a source as well as a destination, and requires every saved search to read one
schedule period unless it is listed there as sliding: **ask of a rule which way
the traffic runs, who reads each row, and how often one event is counted**,
because every review of syntax and names had passed all three.
None of that runs a rule. [scripts/tests/test_waf_engines.py](scripts/tests/test_waf_engines.py)
does: it loads the SecLang file in Apache with ModSecurity v2 and in nginx
with ModSecurity v3, alone and after the OWASP Core Rule Set, sends each rule
a request that should match and one that should not, and runs the F5 iRule's
logic in a Tcl stand-in (`scripts/tests/waf/irule_runtime.tcl`). Test a rule
beside the software it is deployed beside: two defects showed only with the
Core Rule Set loaded first. The engine suites skip when the
engines are absent, and the `waf-engines` CI job sets `WAF_ENGINES_REQUIRED=1`
so a skip there is a failure. **Change a WAF rule, add a request case, and run
it in an engine**: the pack shipped with a file that did not load, because
every check on it compared documents. A sourcetype or table written only in those files
is not provenance-checked. Two things a markdown-style check would get wrong
there: a saved search is time-bounded by `dispatch.earliest_time` in its
stanza, or for the baselines and R-P-AGT-010 by an `earliest=` in the search
string, and `splunk-morpheus-native.conf`
reads the Morpheus pipeline's per-layer score sourcetypes, which that
pipeline's own TA defines and the Splunkbase catalogue does not list. (They
cannot be written literally here: their colon shape would trip the prose
provenance check on this file.)

- In `| where`, quote boolean comparisons: `noise="true"`, not `noise=true`.
  `where` uses eval semantics, so a bare `true` is a *field reference* and the
  filter silently matches nothing. The validator checks markdown for this
  case-insensitively (`riot=TRUE` has the identical bug) across three input
  sets: fenced blocks of any language, inline code spans -- which is how table
  cells carry queries, and how splunk-to-kql-mapping.md writes every one of
  them -- and raw lines beginning with `| where`. Scanning per code snippet
  rather than per file is what lets the pattern be unanchored without flagging
  prose that names `| where` and `noise=true` in two separate spans, as the
  bullet above does. Unquoted values are fine in the `search` command.
- Every field named by `| lookup <name> ... OUTPUT` must appear in that lookup's
  documented field list in the same file. The validator enforces this. The join
  KEY is deliberately exempt: these docs treat the key field name as
  version-dependent and tell the reader to confirm it with `inputlookup`, so
  requiring it to be listed would contradict them.
- Lookup joins leave nulls for unmatched rows. A filter meant to keep unmatched
  rows needs `isnull(...)` or `coalesce(field, "")`, or it silently drops them.
  **Not machine-checked, and deliberately so:** whether a filter is *meant* to
  keep unmatched rows cannot be read off the text, so any check would be
  guessing at intent. Reviewer's job, not the validator's.
- Prefer `index IN (a, b)` over `OR` chains. The validator reports three or more
  **bare** `index=` terms chained with `OR`. It does not report
  `((index=firewall sourcetype=cisco:asa) OR (index=proxy sourcetype=...))`,
  which is the documented correct pattern when schemas differ per index and is
  something `index IN (...)` cannot express.
- Always bound time first. The validator reports an `spl` block whose first line
  is a raw-event search carrying no `earliest=` or `latest=`, no comparison on
  `_time` (a mention such as `latest(_time)` is not a bound), and no `| head`.
  Blocks starting with a generating command (`| tstats ...`) are exempt: that is
  the documented discovery shape and runs unbounded on purpose.

## Language traps that have actually broken this repo

Each of these shipped and had to be fixed. Test locally rather than assuming.

**PowerShell**

- `@(@("a","b"))` unwraps to `@("a","b")`. An outer `@()` around a *single*
  inner array is discarded, so `foreach` iterates the strings, not the pair.
- `-eq`, `-ne`, `-match`, `-notmatch` are case-insensitive. Use `-ceq`, `-cne`,
  `-cmatch`, `-cnotmatch` when case matters.
- `"$name:"` in a double-quoted string parses as a scope-qualified variable and
  is a parse error. Write `"${name}:"`.
- Returning an empty array unrolls to nothing, so the caller sees `$null`. Use
  `return , $items`, and decide key presence with `.Contains()` rather than by
  testing the returned value for `$null`.
- `Get-Content -Raw` returns `$null` for an empty file; calling a method on it
  throws.
- `ConvertFrom-Json` gives a `PSCustomObject` only for a JSON *object*. An
  array parses to `Object[]`, a string to `String`, a number to `Int64`, a
  bool to `Boolean` -- all of them non-null, so a guard that only checks a
  property "exists and is not `$null`" accepts every one of them where the
  invariant actually needs a map. Test with
  `-is [System.Management.Automation.PSCustomObject]`.

**Python**

- `$` in a regex also matches before a trailing newline, so
  `re.match(r"^\w+$", "x\n")` succeeds. Use `fullmatch` with no anchors.
- `bool("0")` is `True`. Splunk REST returns booleans as strings in places;
  normalize through `parse_bool`.
- `urllib` sends a header set with `Request.add_header` again to wherever a
  redirect leads, another host included. The dictionary builder sent its
  Splunk token that way. A credential goes in `add_unredirected_header`, and
  the builder now follows no redirect at all: with the header held back it
  still read the redirect's target and wrote its answer out as Splunk's.
- `http.client` refuses a header value holding a control character with a
  `ValueError` whose text is the whole header. For `Authorization` that is the
  credential, in a traceback. Catch it where the request is made and raise
  something that does not repeat it, `from None`.
- `json.loads` reads `NaN`, `Infinity` and `1e999`, and `json.dumps` writes
  them back as bare words that are not JSON. Read what comes from a network
  with `parse_float` and `parse_constant` set, and write with
  `allow_nan=False`. A body of brackets nested deep enough raises
  `RecursionError`, which is not a `ValueError`.
- A pattern that looks from a keyword to the end of its line or its text is
  tried again from every repeat of the keyword: `re.finditer` over `union `
  written 16,000 times cost the square of its length. Four of the grader's
  readers were of that kind, the one that reads fenced blocks among them.
  Find the keyword, then the end, each once. Two runs of the same characters
  side by side with something optional between them (`[ \t]*(\()?[ \t]*`)
  cost the same: one run of blanks is shared out between them every way.
- `json.loads` returns whatever the text holds: a list, a string, a number or
  `null` as readily as an object. Test `isinstance(value, dict)` where an
  object is what the code goes on to use; the dictionary builder now does, and
  turns an answer of another kind into a warning.
- A name on `sys.path` wins over the standard library. `python script.py`
  puts the script's folder first, `python -m` the folder it is started in, so
  a file there named `argparse.py` or `unittest.py` is what gets imported.
  `scripts/check_agent_startup.py` refuses such a file; do not add one.
- `@dataclass` looks its class's module up in `sys.modules`, and a class made
  by `exec` in a bare scope has none: the decorator raises `AttributeError`
  on `None`. `HarnessTests` lifts code out of `mutation-check.py` that way, so
  what it may need to lift is written as a plain class.

**GitHub Actions**

- A job's `needs:` only implies waiting on their success when the job has no
  `if:` of its own. Adding an `if:` replaces that implicit `success()` check
  rather than joining it, so a job with both `needs` and an `if` that only
  tests something else (an event type, a branch name) runs even after a
  needed job failed. Write `success() && <condition>` explicitly whenever a
  job combines `needs` with its own `if`.
- A job's `if:` is evaluated only after every job it `needs` has finished. A
  job gated to some events (schedule, dispatch) but needing slow jobs therefore
  shows on every other run as waiting for those jobs and is then skipped:
  `golden-run` sat behind the half-hour mutation harness on every pull request.
  Gate it before it is queued instead, in a separate workflow chained by
  `workflow_run`, as `golden-run.yml` now is.
- A pull request that a workflow opens with `GITHUB_TOKEN` does not get its
  checks by itself: GitHub holds the `pull_request` runs until someone with
  write access selects "Approve workflows to run". A manual run of the same
  workflow on the head branch is no substitute, because a required check is
  satisfied only by a run that a `pull_request` or `push` event started. Read
  from GitHub's documentation on 2026-12-21, not yet seen on a run here.
- Dependabot's first pull request for the hash-locked package file (#104,
  2026-12-24) moved two packages. For one it wrote the new version and the new
  digests; for the other it wrote the new version and left the old version's
  digests. pip refused the file in the `python` job, which is what the digests
  are for, and the package index showed the new files unchanged: the pull
  request was wrong, not the package. When one of its pull requests fails that
  job, read which digests moved before reading anything else, and rebuild the
  file by hand as its header says.
- A plain YAML value may not hold a colon followed by a blank: `run: pip
  install --only-binary :all: -r x` is read as a key inside the value and the
  whole workflow fails to parse. Write the command in a `run: |` block.
- A mutation that names a line Dependabot moves fails the pull request that
  moves it. Three in `mutation-check.py` named an action's commit or a
  package's version, so the first update of either (#103, #104) went red in
  `validate` on a setup failure, with nothing wrong in the update. Write such a
  mutation with `pattern_mutation`, which finds its line by shape.
  `test_mutation_setups.py` counts every text mutation's text in the `python`
  job, so a text that is gone or doubled shows in seconds, not half an hour in.
- A step that two jobs share is written once, in a script both call. A text
  mutation's text must stand exactly once in its file, and one names the line
  that fetches the PowerShell module. When the mutations moved to a second
  job that needs the same module (2027-01-01), the step went into
  `scripts/install-powershell-yaml.ps1` and not into `validate.yml` a second
  time; `test_mutation_setups.py` named the mutation within a second of the
  line leaving the workflow, and the mutation now names the script.
- A test that finds a command somewhere in a workflow passes when the step
  does not run it. The test of the `mutations` job read its command from the
  words `mutation-check.py` to the end of the line, so `run: echo python
  scripts/tests/mutation-check.py ...` passed it, as did the command inside a
  block that went on after it failed: a part that is green with no mutation
  run, found by a review on 2027-01-01 and not by a run. Compare a step's
  whole `run:` value, and the `shell:` of every step of the job.
- Most of the mutation run's time was the platform, not the work: the same
  699 mutations took 97 minutes on windows-latest and 34 minutes 41 seconds
  here on Linux, both one after another. On Linux a third of it is the 71
  validator mutations (about 10 s each: two runs of the validator and a copy
  of the repository), and the 628 others average 2 s. Measure on the platform
  before splitting further.
- The cores a runner reports are not the speed-up it gives. On
  windows-latest four processes ran the validator mutations at 7.5 to 9.8 s
  each, and one process runs one in about 8 s: copies of the tree and of
  PowerShell starting at once share a disk and whatever scans it. The first
  estimate of a Windows leg divided the work by four and said 4 minutes; the
  legs took 5 min 24 s to 7 min 8 s. On ubuntu-latest the same four processes
  do help. Estimate a leg from a log of that leg's platform run with that
  many processes, and until there is one, count the processes as one.
- A job that must run on one platform is held to it by a test, and so is what
  it runs. The Windows legs of the mutations PowerShell judges are green on
  ubuntu-latest too, and green with `--powershell` replaced by `--environment`;
  either would leave the check named after Windows proving nothing about it.
  The same holds the other way for `linux-environment`, which is green on
  windows-latest, where the section runs already.
  The test of that job compares `runs-on`, each step's whole `run:` and
  `shell:`, the list of parts against the number in the command and against
  the Linux legs' number, and the gate's `needs`.

## Testing policy

- Two suites, both dependency-free on purpose: stdlib `unittest` for Python,
  and a few assertion helpers for PowerShell. Do not add pytest or Pester --
  the suites must run anywhere the scripts themselves run.
- Tests tagged `REGRESSION` pin behavior that a shipped defect got wrong. Keep
  them passing rather than adjusting the expectation, and read the comment
  before touching one.
- Fix a bug in the validator or the dictionary builder, add a case.
- `MainEndToEndTests` drives `main()` against a stubbed `SplunkClient.request`,
  which is the single network chokepoint (`get` and `search_oneshot` both funnel
  through it): argument handling, the `discover_*` sequence, CIM hint attachment,
  the sampling slice, and the assembled JSON. `MainOverLoopbackTests` runs
  `main()` with nothing stubbed, over HTTP against a server on 127.0.0.1. Most
  other tests of the builder cover one function or one request. CI never runs the
  builder against a Splunk.
- Section `[E]` of the mutation script asserts that every `Add-Issue` message in
  the validator is reachable by some registered mutation. Section `[C]` is
  hand-maintained, so a new check could otherwise ship with nothing proving it
  fires -- which is exactly how the `$requiredFiles` guard shipped uncovered. A
  message whose literal text is too generic to match automatically goes in
  `COVERED_BY_NAME` pointing at the mutation that covers it, and that mutation
  is asserted to be registered and, by the run that owns it, to have run; one
  with genuinely no mutation goes in
  `UNMUTATED_MESSAGES` with a reason. Both are checked for staleness. The
  section is held over every mutation registered, not over the ones a run
  ran: a part of the list (below) runs a share of them, and a coverage check
  cut down to the share would miss a message that no part covers.
- When a test is meant to catch a specific bug, reintroduce that bug and
  confirm the test fails. Several tests here looked correct but proved nothing
  until that check was run. `scripts/tests/mutation-check.py` automates this and
  runs in CI: it covers every REGRESSION test in both suites, every check the
  validator performs, and the CI-only environment cases. Add a case to it when
  you add a REGRESSION test or a validator check; if a test genuinely cannot be
  mutated, record it in that script's `NOT_MUTATABLE` with the reason rather
  than leaving a silent gap.

  Two things keep its several hundred unit mutations affordable, and a new
  case gets both for free through `unit_mutation`. Between cases the scratch
  repo is put back with `git reset --hard` and `git clean`, not rebuilt; the
  validator sections still rebuild it, because their breakers stage, rename
  and re-encode files. And `grader_suite` runs the `scripts/tests` modules one
  at a time, fail-fast, those that name the mutated file first, and stops at
  the first red one. That changes the order and the stopping, never the
  verdict: a case is CAUGHT exactly when some module fails, so a test that
  only an unexpected module catches costs time, not a catch. **One module is
  left out of that, `test_mutation_setups.py`.** It counts each mutation's
  text in its file, and a mutation that has just been applied has taken its
  text out: the module was red on every text mutation, whatever the tests of
  the mutated file did, so from 2026-12-24 to 2027-01-01 no mutation run by
  `grader_suite` could be reported MISSED. It runs whole at the baseline; for
  a mutation of the harness only its `HarnessTests` run, and the one mutation
  aimed at the count is run by `count_suite`. A second test decided verdicts
  the same way: `test_export_behaviors.py` holds the committed behavior list
  to its export, so it was red on 185 of 329 mutations whatever they broke,
  and for 176 it was where the run stopped. The harness now writes the list
  again in the scratch copy before it tests a mutated file of
  `examples/agentic-ai-attacks/`, and before every function mutation, which
  names no file, so a test of what was mutated has to catch the mutation.
  **A test that is red on every mutation of a kind must never decide one**:
  when a new test compares a committed file with something generated, ask
  what it does under every mutation of the source. The scratch copy now
  stands in a private directory from `mkdtemp`, not at one fixed name under
  the shared temporary directory, so two runs at once no longer share it.
- **The mutations run in parts, on Linux, and nothing decides a part but a
  mutation's place.** A call of `unit_mutation`, `check_mutation` and the rest
  runs nothing: it puts the mutation on a list, and the end of the script runs
  the ones the run owns. `--part I/K` owns the mutations whose place on that
  list, counted from 0, leaves I when divided by K (`--list` prints place and
  part). Adding a mutation therefore takes nothing more than adding it. Three
  things keep a split from losing one without a word, and each has a mutation
  of the harness behind it. A part counts what ran, after it ran, against the
  places the rule gives it, and fails on a mutation it did not run, one it ran
  twice and one that is another part's. Every part runs the baseline first and
  stops on a red one, and each process runs it again after its mutations,
  because a mutation reads CAUGHT when a suite is red for any reason: on
  2027-01-01 a baseline here read validator FAILED and grader FAILED on a
  fresh clone where both passed three minutes later, and the harness said
  only "not green". The likely cause came out the same day and was not
  reproduced: a second program at work on the machine had copied a folder of
  its own into that clone for about a minute while the baseline ran. A red
  baseline now prints what the red command printed, which would have shown
  it at once. And a test in `scripts/tests`
  holds the list of parts in `validate.yml` to the number in its command, and
  `validate` to needing every job that is not its own check. **To change the
  number of parts, change the list and the number together, in both jobs that
  run in parts**: a test holds the two to the same number. `--jobs N` runs a run's share in
  N processes, each with its own scratch copy; a process that dies, or
  reports less than it was handed, fails the run that started it.
- **The mutations PowerShell judges run a second time, on Windows, and the
  choice that picks them cannot pick nothing, or one group of them, and be
  green.** What judges a mutation is recorded on it when it is registered:
  the validator for a check and a notice, and for a unit mutation the suite
  its registration names (`SUITE_JUDGES`; a suite that is not in that table
  raises where it is named, so a new one cannot be added without saying
  whether it runs PowerShell). `--powershell` leaves out every mutation whose
  judge does not run PowerShell, and `--list` prints the judge. Two groups are
  left: the mutations of the repository that the validator must report, and
  the mutations of the validator's own code and of the script that installs its
  module, which the PowerShell suite must catch (`PS_MUTS`, `INSTALLER_MUTS`,
  and the shared corpus emptied for the PowerShell reader).
  With `--part I/K` the rule is the same one, so the restricted part is the
  whole part with the other mutations taken out. Four things hold it, each
  with a mutation of the harness behind it. The count of what ran is held
  against the restricted share, so a unit mutation of the same part that ran
  all the same is refused like one of another part. The run says, before it
  runs anything, how many mutations of each group are registered and how many
  it owes, and **fails if it owes none, or if a group that has mutations
  registered has none in the choice**: a rule that picked nothing would owe
  nothing, run nothing and find nothing missing, and one that picked the
  validator's alone is how things stood for a day. It also holds what the
  rule picked against the groups by the name of their judge, and the
  validator's against the ones written under section `[C]`, which is decided
  by where a mutation stands in the file and not by the function that
  registered it. And a test in `scripts/tests` reads `--list` and shows that
  over all K restricted parts, for several K, every mutation of the two
  groups is owned exactly once and nothing else is, with each group found by
  a second road (section and kind for the validator's, the harness's own list
  for the suite's). Section `[E]` and the `COVERED_BY_NAME` rule hold in a
  restricted run as in any part, over everything registered. **The choice was
  called `--validator` until 2027-01-01 and took the first group only; that
  name is refused**, so a command still written with it stops.
- **Nothing in the harness was run on Windows with several processes before
  CI ran it**, so what differs there was read, and each place written in the
  form that cannot fail, with a test standing in for the failure. A worker's
  lines are JSON in ASCII (`ensure_ascii`), and the pipe is read as ASCII
  with `backslashreplace`: with `text=True` a pipe is read in the machine's
  encoding, which on the Windows runner is a code page and not UTF-8, and a
  byte it lacks raised in the thread that read the pipe, which then ended
  without a word while the run waited for it. That thread now reports its
  process ended whatever became of the reading. `sh()` reads a command's
  output with `backslashreplace` for the same reason, and the run's own
  output is reconfigured to take any character, since what it prints holds
  what other programs printed. A scratch copy that cannot be removed is tried
  again after a wait, five times in all, because on Windows a file another
  program holds cannot be removed and four processes now copy and remove a
  tree at once; the fifth refusal is raised as before. **The workers are not
  put in UTF-8 mode** (`-X utf8`): that would change how each reads files and
  commands from what one process does, which is the path that ran on Windows
  until 2026-12-31. Read and not run: whether four copies of PowerShell
  starting at once disturb each other through the module analysis cache they
  share. By Microsoft's documentation that cache is written on a background
  thread after a module is imported and a write that fails returns no error
  (about_Environment_Variables, read 2027-01-01). By PowerShell's source
  (`AnalysisCache.cs` under `engine/Modules`, a copy of its master branch
  that a reviewer downloaded and this change read on 2027-01-01, not the
  version on the runner), a cache file that cannot be read is tried three
  times, 25 ms apart, and one that is truncated or corrupt is given up on at
  once; either way the copy goes on with an empty cache in memory, and an
  error while writing is caught and traced. So what a collision costs, by
  that reading, is a module analysed again and not a failed run. The first
  run of the legs is the only test of it. Nothing here writes a file under a
  fixed name: every scratch copy is under `mkdtemp`, and the PowerShell
  suite's fixtures are under a GUID.
- **That a mutation a Python test judges is caught is proven on Linux; what
  PowerShell judges is proven on Windows too.** Until
  2027-01-01 the harness ran on windows-latest
  and nowhere else in CI, and three mutations added that day were CAUGHT on
  Linux and MISSED there: one whose test runs a step's script and so skips
  without a POSIX shell, one whose test compares a file mode that `chmod`
  does not change on Windows, and one whose test makes a file name holding a
  line feed, which Windows refuses. The rule then was to give such a mutation
  a second test that reads the text or stubs the call (`os.chmod`,
  `os.path.islink`); the tests written under it stay.
  Every mutation now runs on ubuntu-latest, so a test that skips on Windows can
  carry a unit mutation, and a local run on Linux shows what the `mutations`
  job will show. What Windows proves: every suite passes there at baseline,
  on a CRLF checkout, with the environment section (the `windows` job); each
  check of the validator fires there, under both line endings; and each
  mutation of the validator's own code is caught there by its PowerShell
  suite (both in the `windows-powershell-mutations` job). Without that job a
  check that went quiet on Windows for a reason other than line endings (a
  path separator, say) would pass CI: there the validator would only be seen
  to pass, and the first draft of the split had every mutation on Linux. The
  second draft brought back the validator's mutations and left the suite's 30
  on Linux, though they had run on Windows with everything else until that
  day; they are back. What Windows still does not
  prove: that a mutation a PYTHON test judges is caught by a test that runs
  there. The tests themselves pass there at baseline, so a test that is green
  on Windows because it skips, or because what it compares does not change
  there, is not found by CI. One mutation of the validator's own file is of
  that kind: the command in its install hint, which a test of `scripts/tests`
  reads. A new test must still
  pass or skip on Windows: read it for a mode, a shell, a link, a file
  name, a path separator or a line end, since a text stream that is given no
  `newline` writes CR LF there for each line feed: a test of the split
  compared the bytes of such a stream with a literal, passed every run on
  Linux, and would have failed the baseline of all four Windows jobs. A
  review found it by running
  the suite under the pure-Python `io` with the line separator set to CR LF.
  A new validator check needs nothing more than its `check_mutation`, and a
  new mutation of the validator's code nothing more than its place in
  `PS_MUTS`, or `INSTALLER_MUTS` for the script that installs its module: what
  judges it puts it in a Windows leg.
- **What a suite mutation executes was read for Windows, since it cannot be
  run there first.** The 30 and the list they stand in are byte for byte what
  ran on Windows, in one process, on the last push of pull request 119 (all
  30 CAUGHT in that job's log), and the suite itself already runs in four
  processes at once there, in each leg's second baseline. What is new is a
  unit mutation in a worker. It puts the tree back with git
  (`reset()`), replaces one text (read and written as text, so the file keeps
  the CR LF of the checkout and a text holding a line feed still finds its
  place), and runs the suite by the command the baseline uses; the verdict is
  one ASCII line. **The one thing changed: a git command that failed while
  the tree was put back now rebuilds the copy.** Only the lines of
  `git status` were read, and a status that could not be asked prints none,
  as a clean tree does; a tree still holding the last mutation would then
  have made the next one read CAUGHT. On Windows git cannot replace a file
  another program holds, and four processes now put trees back at once.
  Nothing else needed changing: each process has its own copy and its own
  `.git`, and the suite's fixtures are under a GUID.
- The `windows` job runs on windows-latest, which checks out CRLF while
  your tree is almost certainly LF. Three checks have now been silently no-ops
  on CI for exactly this reason. The mutation-check script exercises a CRLF
  checkout, an LF checkout, a UTF-8 BOM, a UTF-16 file and a wildcard filename
  (`--environment`, which the `windows` job runs, and since 2027-01-01 the
  `linux-environment` job too: the section makes each condition itself, so
  it shows the same cases on either platform, and it had been the one thing
  the harness does that CI ran on Windows alone); keep those passing.
- The golden-prompt grader (`scripts/grade_golden_output.py`) applies the
  validator's rules to model OUTPUT (unquoted `| where` booleans, unbounded
  raw searches, invented identifiers read by position) and two of its own that
  nothing checks in the reference docs: KQL without `TimeGenerated`, and a
  request to paste a credential. Its checks are registered in
  `GRADER_MUTS` in the mutation script, so a grader check that stops firing
  goes red the same way a validator check does.

  **Port those rules from the validator, do not re-derive them, and add a case
  to [scripts/tests/shared-rule-cases.json](scripts/tests/shared-rule-cases.json).**
  The grader is a second implementation of the same rules in a second language,
  and it drifted behind on three of them at once: it exempted every leading
  pipe, so `| search index=...` was graded by no rule at all; it accepted any
  mention of `_time` as a time bound, so a query whose only `_time` sat inside
  `stats latest(_time)` passed; and it read KQL tables a line at a time, so a
  table bound by `let` or a join operand on the next line was invisible to a
  fixture's `tables` allowlist. The validator caught all three and had mutations
  for them; CI was green, the mutation harness was green, and a review bot found
  it.

  That is why the instruction above is no longer only an instruction. The
  shared corpus is one JSON file read by BOTH suites -- `ConvertFrom-Json` in
  the PowerShell tests, `json` in the Python ones, so neither suite gains a
  dependency. A rule that holds in one tool and not the other now fails a suite
  instead of surviving until somebody reads both implementations.

  The two tools split at different seams, and the corpus is deliberately
  written at the level of the RULE rather than of either function:
  - `kql_tables` expects a set of table names. The grader filters the
    documented placeholders itself because it has no registry; the validator
    returns them and lets the catalogue accept them. Each reader subtracts the
    corpus's own `placeholders` list before comparing.
  - `spl_time_bound` expects `reported`, meaning "this block is a violation".
    The validator returns early for a generating command while the grader runs
    no check at all; both agree on what counts as a violation, which is the
    part worth pinning.

  The model run is not in CI's `validate` or `python` jobs because a
  pull_request or a push holds no credential, and running a paid model call
  on every PR would be wasteful anyway. Run it locally after changing a
  `SKILL.md` or a reference file rather than waiting for the weekly
  `golden-run` job, and record what it found in
  [QUERY_SKILL_PLAN.md](QUERY_SKILL_PLAN.md). Whether that re-run
  happened is no longer trusted: `examples/golden-run.json` holds a hash of
  every file the run depends on, and the validator prints a NOTICE naming any
  that changed since. The API runner writes the marker after a full passing
  run; after a run by subagents, write it with `scripts/record_golden_run.py`.
  The hash folds CRLF to LF, so the marker written on Linux agrees with the
  CRLF checkout on windows-latest; a raw-bytes hash would have made the notice
  fire on every CI run. Of the first eight model runs, each one that failed did
  so on a fixture that contradicted the skill, never on a skill that was wrong
  -- fixture 8, then 4, then 9, then 8 again, then 6, then 2 -- and only a model run
  could have shown that. The ninth was the first to find a gap in skill
  content: new fixture 11 caught an answer writing a guessed user-agent
  pattern for a framework that has none, because agentic-ai-attacks.md never
  said so. The tenth and eleventh added six more fixtures against the same
  reference and found nothing, in eighteen samples. The twelfth found a second
  gap of the same kind: the reference named the canary-then-admin rule without
  the canary values, so every answer guessed at what a canary is. The
  thirteenth failed on a fixture again (18, a time window demanded as a
  literal when the answer bound it through a variable). The fifteenth (21, a
  word order) and the seventeenth (12, a table name anchored to the start of
  the block) did the same. When a fixture fails, read the skill before
  assuming the answer is at fault -- and before assuming the fixture is. The
  thirty-first found the third gap: the skill never said that a blocked
  translation must name the source fields it needs mapped.
- **A review finding is a class until a search says otherwise.** When a review
  finds a defect in one query, search every asset file for the same shape
  before fixing it, fix every instance in the same commit, and add a test that
  fails on the shape, or an allowlist entry giving the reason an instance is
  meant. Five shapes in the agentic pack were fixed where the reviewer was
  looking and left elsewhere: a rule reading further back than it runs (the
  new rules fixed, nine older ones left for three days), a statistics command
  grouping by a field that can be empty (four hunts fixed, seven searches
  left), file events read without their action (fixed in one pull request,
  written again in the next), an error number read from one of two columns
  (the hunt fixed, its scheduled twin left for three days), and a pattern
  corrected in one platform's copy only.
- **A commit that corrects a review's findings names them**: which detection,
  what was wrong, how it was found, one line each. Two commits that changed 258
  lines in fourteen hunts said only "after review", and the run log had to be
  rebuilt from the diffs.
- **Edit reference files last, once per pull request, then run the golden
  prompts once.** The marker hashes every file a run depends on, so each edit
  to a reference file sends every fixture that loads it back to a model. Runs
  12 to 17 were six full re-runs of eighteen fixtures in four days, two of them
  second runs inside one pull request; none found a defect in a skill, a
  reference or a detection, and three found a fixture that graded syntax. Two of
  the three content gaps in the log were found by the first samples of a new
  fixture, the third by an old one (7, in run 31). A
  change to a fixture's spec alone is re-graded, not re-run, and files under
  `examples/agentic-ai-attacks/` are not hashed by the marker, so asset and
  test fixes need no run.
- **A reader that covers more can hide that an older one is broken.** When both
  tools learned to read a table inside another query (2027-01-02), four older
  mutations stopped failing any test: each broke one reader, and the new one
  found the same table. CI said so and the suites did not. Give each form one
  reader where that is possible, give the corpus a case that only the older
  reader can read where it is not, and run every mutation of the rule, not
  only the new ones, before pushing a change to either tool.
- **Every validator mutation runs under both line endings**, normalised
  explicitly rather than inherited from the checkout. Without that the harness
  tests a different thing on each platform: a Linux run only ever exercises LF,
  so a pattern ending in a bare `$` is a no-op on CRLF while every mutation
  still reports CAUGHT. That is not hypothetical -- the golden-prompt shape check
  did nothing at all on Windows, every local run was green, and only CI caught
  it. It roughly doubles the validator-mutation time and is worth it.

## Adding a new skill

1. `SKILL.md` with frontmatter (`name` matching the directory, `description`
   stating when to use and when not to), plus `## Important` and `## Inputs`.
   The validator compares `name` to the directory case-sensitively: skills are
   loaded by that name, so a mismatch is a live routing break rather than a
   cosmetic one.
2. `agents/openai.yaml`, `agents/claude-opus.yaml`, `agents/codex-gpt-5.4.yaml`
   following the parity rules above.
3. `references/` for detail; keep `SKILL.md` short and link out.
4. Register it in the validator: add the directory to `$skills` (every per-skill
   check iterates that list), its files to `$requiredFiles`, and an entry to
   `$helperChecks` declaring which sections its helper pair must share. The
   validator cross-checks `$skills` against `$helperChecks`, against
   `$requiredFiles`, and against the directories on disk that hold a SKILL.md,
   in both directions -- so a skill registered nowhere is reported rather than
   silently receiving zero checks.
5. List the skill under `skills` in
   [scripts/agent-startup-allow.json](scripts/agent-startup-allow.json), with
   every file in it that is not a document (its scripts and tests), and under
   `folders`: its folder in the root's list, and a list of its own.
6. Update the layout trees and file lists in [README.md](README.md) and
   [QUERY_SKILL_PLAN.md](QUERY_SKILL_PLAN.md).
7. Add fixtures to [examples/golden-prompts.md](examples/golden-prompts.md).
