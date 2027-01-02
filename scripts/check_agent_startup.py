#!/usr/bin/env python3
"""
Fail when the repository carries a file that makes an AI agent or an editor run something nobody asked for.

A repository can carry files that an agent or an editor acts on as soon as the folder is opened: a session-start
hook in agent settings, a task that runs when the folder opens, a rule file the model reads before every request,
an MCP server it launches. The "AI Hulud" campaign (AIR Security, 2026-12-10) used stolen GitHub tokens to commit
exactly these to victims' repositories, each running one script. The skills.sh campaign (SafeDep and JFrog,
2026-12-21) did the same through agent skills: a skill whose text tells the agent to run a script it ships, a fake
package committed under the skill's own `node_modules`, and instruction files at the root that say it again. This
check reads every tracked file and refuses those carriers unless the allow file beside it names them, so that one
arriving in a commit turns the build red. It looks for the shape and not for names: JFrog found the script and the
package named differently from one copy to the next.

It uses the standard library only, on purpose: a guard against planted code must not itself pull code in.

Two kinds of rule do that. The first says what may be here: the allow file lists what may stand at the root of the
repository, in `.github` and in every other folder it closes, and a file that is not listed is refused whatever it is
called. The second knows names and shapes, and refuses them wherever they stand, listed in a folder or not.

What is refused:

- a file in a folder the allow file closes, under `folders`, that it does not list there. The root and `.github` must
  be closed, and each file in them listed by its name, because that is where most tools look for a file by its name
  and no list of such names is complete: the instruction file of an agent nobody here has heard of, a `yaml.py`
  beside a workflow step that imports `yaml`, a `package.json`, a new workflow. A repository closes the other folders
  it starts something in, such as the one its scripts lie in, where `httpx.py` is the library to a script beside it;
- agent settings (`.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`) holding
  anything but a permission list, which includes every hook;
- a permission entry the allow file does not list for that settings file, and, listed or not, one that allows any
  command, a shell or an interpreter with anything after it, a `git push`, a git or `gh` command with anything
  allowed after it that can write (`git log *` takes `--output`, and the file it writes can be the repository's
  own git configuration, which the next git command runs), every tool of an MCP server, a command with a variable
  set in front of it or a second command joined to it, and writing outside the repository or in a dot folder. A
  command written in full with nothing allowed after it (`Bash(gh pr merge 12)`) passes when it is listed: it is
  what the reviewer of the allow file read;
- a `tasks.json` with a task that runs when the folder opens, wherever in the file the task stands;
- a rule file for Cursor, Windsurf, Cline or Roo (`.cursorrules`, a `.mdc` file, `.windsurfrules`, `.clinerules`,
  a file under their rules folders), and an instruction file for other agents (`AGENTS.md`, `GEMINI.md`,
  `.github/copilot-instructions.md`, `.goosehints` and the like);
- any other file in a folder whose name starts with a dot (`.claude/agents`, `.cursor`, `.vscode`, `.devcontainer`,
  `.idea`, `.kiro` and whatever comes next), and in the folders of `.github` that an agent reads: subagents,
  commands, rules, hooks and editor settings all live there, and a list of their names is out of date as soon as
  it is written. A name this check reads clears a file only where that kind of file belongs: `.claude/agents/
  CLAUDE.md` is a subagent, whatever it is called;
- a file whose own name starts with a dot, other than the few known to make nothing run (`.gitignore`,
  `.env.example` and the rest of `PLAIN_DOT`): `.envrc`, `.lsp.json`, `.pre-commit-config.yaml` and `.npmrc` are
  each acted on by a tool because of what they are called; and a `.gitattributes` with an attribute beyond line
  ends, archives and Git LFS, since others fold a file's change away where a reviewer reads it;
- a `CLAUDE.md` below the root, which an agent reads when it opens a file in that folder, and a `CLAUDE.local.md`,
  which is a reader's own and not for a commit, unless the allow file lists its digest;
- a file without a dot that an agent, an editor or Python acts on by its name (`opencode.json`, a
  `.code-workspace`, `sitecustomize.py`); a Python file named as a module of the standard library, which is
  imported in place of it by a script started in its folder, and a compiled Python file; a file with an ending
  that Windows runs (`uv.exe`, `git.cmd`), which a shell there runs in place of the command; and a file named
  `HEAD`, which is what makes a folder a git repository, whose `config` git then reads when run there;
- a symbolic link that the allow file does not list, under `links`, with where it leads;
- characters that do not show (zero-width, direction, tag and control characters, variation selectors) in a page
  (`.md`, `.txt`, `.rst`), in a document of a listed skill and in a file either imports: a model reads them, and a
  reviewer sees a line that looks unchanged;
- a submodule, since only its pointer is tracked, and a Windows short name (`CLAUDE~1`), which can stand for an
  agent's folder on a disk that keeps short names; names are compared as a disk that folds them would, without
  letter case (by the table of capitals, so the long s is S), trailing dots or the characters HFS+ ignores;
- a skill (a folder with a `SKILL.md`, or any folder under an agent's `skills/`) that the allow file does not list,
  and a file in a listed skill that is not a document, unless the allow file lists it for that skill;
- a `SKILL.md` with front matter beyond a name, a description and a license, read as its loosest reader reads it
  (however it is indented, whatever ends its lines, whatever follows the dashes), or that runs a command as it
  loads;
- a `SKILL.md` or `CLAUDE.md`, or a file either imports with `@`, that writes out a command running a script
  from an agent's folder, running a JavaScript or TypeScript file, or installing a skill;
- the same commands in any other document of a listed skill, whatever its kind, and in any of these a command
  that has a runtime run a document (`python3 notes.txt`): a script passes for a document by its name alone;
- any of those files that is not the text an agent would be given: a Git LFS pointer, which stands for the file
  only where LFS is not installed, and text that is not UTF-8. Of any other page too, since a diff shows it as a
  binary file, but for the pointer;
- a `CLAUDE.md` or a skill that imports a file from outside the repository, a file under a dot that nobody
  tracks (`@.env`), or a file through a symbolic link: each brings a file of the reader's own into the session.
  An import is read wherever it stands, inside code too;
- a file whose path differs from a listed skill's only in letter case;
- a committed `node_modules` folder, or a link of that name;
- a symbolic link under any of the names above, or inside a skill;
- a settings or server file that writes a key twice, since readers differ on which of the two they take;
- an MCP server registration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, a
  plugin manifest) that the allow file does not list with the same command and arguments, under whichever key it
  stands or at the top level of the file, and one given as a path to another file;
- a plugin's hooks (`hooks/hooks.json` beside a plugin manifest, or a `hooks` key in the manifest), any other key
  of the manifest that is not a description of the plugin, and a file under the plugin's `agents`, `commands`,
  `hooks`, `monitors`, `output-styles`, `workflows`, `themes` or `bin` folder;
- `.github/setup.js`, the script the campaign's files ran;
- any of the above that is a symbolic link or cannot be read, since it cannot be cleared.

What it does not see, so that nobody takes a pass for more than it is: a change to a file that the allow file lists
by its name and not by its digest (a workflow, a script, the `CLAUDE.md` at the root), which is for a reviewer to
read; in a folder that is closed by kind of file (`docs/*.md`) or not at all, an instruction file of an agent whose
file names this check has not been told, and a file that a tool started there acts on (`conftest.py`); and a command
in a document other than the shapes named above (`npm run setup`, a download piped to a shell).

A file the allow file lists under `files` by its SHA-256 passes whatever it holds; where its folder is closed, it is
listed there too. The digest is taken over the file with CRLF line ends folded to LF, so one digest holds for a Linux
and a Windows checkout.

The allow file lists what may stand in a folder under `folders`, by the folder's path (the root's is empty). An entry
is a file, by its path from there; the files of one kind in a folder (`docs/*.md`, which is no file of a folder below
it, and which the root and `.github` may not use); or a folder with a slash after it, for all that is in it, which a
list of its own can close in turn. It lists a symbolic link under `links` with where it leads, a submodule under
`submodules`, the entries a settings file may pre-approve under `permissions`, by the file's path, and a skill under
`skills` as its folder and the files in it that are not documents. It lists those files by name and not by content, so
a change to a listed script is for a reviewer to read, as any code change is. Under `describes_attacks` stands a
document of a listed skill that writes such commands out to describe them. A key it does not know, or one of the wrong
kind, is a problem of its own.

A list of what may pass is the only complete one. Three reviews found some seventy entries and files that a list of
what is refused let through (2027-01-01). Outside the dot folders this check went on working from such a list, and a
fourth planted 199 carriers, most of them there, one at a time: 179 passed (2027-01-02). So the names and shapes
refused above are a second check on what is listed, not the first.

The check proves what is in the tree it is run on. It does not stop a push: only a branch rule that requires a
pull request and this check does that.
"""

import sys

# Run as a script, Python puts this file's folder first on its path, and `import argparse` below would take a file
# of that name from the folder: a planted one replaces this check and reports nothing. `sys` is built into the
# interpreter and cannot be replaced that way, so the folder comes off the path before anything else is imported.
# With -P or -I it was never put there.
if (__name__ == "__main__" and sys.path and not (getattr(sys.flags, "safe_path", False) or sys.flags.isolated)):
    del sys.path[0]

import argparse  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import posixpath  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

ALLOW_FILE = "agent-startup-allow.json"

SETTINGS = re.compile(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json)$")
TASKS = re.compile(r"(?:^|/)tasks\.json$")
RULES = re.compile(r"(?:^|/)(?:\.(?:cursor|windsurf|cline|roo)rules|[^/]+\.mdc|\.(?:cursor|windsurf)/rules/.+|"
                   r"\.clinerules/.+)$")
UNEXPECTED = re.compile(r"(?:^|/)(?:agents?(?:\.override)?\.md|gemini\.md|\.github/copilot-instructions\.md|"
                        r"\.goosehints|\.rules)$")
UNEXPECTED_MORE = re.compile(r"(?:^|/)(?:qwen|crush(?:\.local)?|warp|iflow|codebuddy|opencode|replit|amazonq)\.md$")
# Files without a dot that an agent, an editor or Python acts on by their name alone, wherever they lie. Python
# imports sitecustomize from the folder it is started in when that folder is on its path, as with `python -m`.
NAMED = re.compile(r"(?:^|/)(?:opencode\.jsonc?|crush\.json|firebender\.json|[^/]+\.code-workspace|"
                   r"mise(?:\.[^/]+)?\.toml|mise/config(?:\.[^/]+)?\.toml|sitecustomize\.py|usercustomize\.py)$")
# A Python file named as a module of the standard library is imported in place of that module by any script
# started in its folder: `scripts/argparse.py` would be this check's own argument reader, and `unittest.py` at the
# root the test runner's. A compiled file is run in place of the source beside it, and says nothing in a diff.
STANDARD_MODULES = frozenset(getattr(sys, "stdlib_module_names", None) or """
    abc argparse ast base64 codecs collections contextlib copy csv dataclasses datetime enum fnmatch functools
    genericpath glob hashlib importlib inspect io itertools json logging math operator os pathlib posixpath random
    re shlex shutil signal site stat string struct subprocess tempfile textwrap threading time traceback types
    typing unittest urllib uuid warnings zipfile""".split()) - {"__main__"}
PYTHON_FILE = re.compile(r"(?:^|/)([^/.]+)(?:\.[^/]*)?\.(?:py[cdow]?|so)$")
PYTHON_PACKAGE = re.compile(r"(?:^|/)([^/.]+)/__init__(?:\.[^/]*)?\.(?:py[cdow]?|so)$")
COMPILED = re.compile(r"(?:^|/)__pycache__/|\.py[co]$")
# A shell on Windows looks in the folder it is started in before the search path, so `python.cmd` at the root is
# what `python` runs there, and `uv.exe` what `uv` does. Which commands a reader types is not known, so the ending
# decides. A PowerShell script is refused under a command's name only.
COMMAND_FILE = re.compile(r"\.(?:cmd|bat|com|exe|scr|pif|cpl|vbs|vbe|jse|wsf|wsh|msc|hta|lnk|url|dll)$|"
                          r"(?:^|/)(?:python[0-9.]*|py|pip[0-9.]*|git|gh|node|npm|npx|pwsh|powershell|bash|sh|cmd|curl|"
                          r"pytest)\.ps1$|(?:^|/)(?:autorun\.inf|desktop\.ini)$")
# git takes a folder for a repository by the HEAD in it and reads a `config`, whose `core.fsmonitor` and the like
# name a command that the next git command there runs. The rest need not stand beside it: `objects` and `refs` may
# be files or links, and `commondir` names another folder that holds them and the config. HEAD is always there.
GIT_LAYOUT = re.compile(r"(?:^|/)head$")
INSTRUCTIONS = re.compile(r"(?:^|/)(?:skill\.md|claude(?:\.local)?\.md)$")
# An agent reads the CLAUDE.md of a folder when it opens a file there, and CLAUDE.local.md is a reader's own file,
# which is not tracked. Only the one at the root passes by what it says.
NESTED = re.compile(r"/claude\.md$|(?:^|/)claude\.local\.md$")
# Characters that do not show and that a model reads: the tag characters spell out a sentence nobody sees, and the
# variation selectors can carry any bytes. These are the ones Unicode tells a program to show nothing for, and the
# control characters a terminal acts on. U+FE0F makes an emoji of the sign before it, and passes there only.
HIDDEN = re.compile("[\x01-\x08\x0b\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
                    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0e\ufeff\uffa0\ufff0-\ufffb"
                    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]|"
                    "(?<![^\\w\\s\ufe0f])(?<![0-9\u2139])\ufe0f")
# What is written to be read: an agent at work in a repository opens its pages as well as its own instructions.
PROSE = re.compile(r"\.(?:md|markdown|mdx|rst|txt)$")
MODULES = re.compile(r"^(?:.*?/)?node_modules(?=/)")
ATTRIBUTES = re.compile(r"(?:^|/)\.gitattributes$")
MCP = re.compile(r"(?:^|/)(?:\.mcp\.json|\.(?:cursor|vscode)/mcp\.json|claude_desktop_config\.json|"
                 r"\.claude-plugin/plugin\.json)$")
PLUGIN_HOOKS = re.compile(r"(?:^|/)hooks/hooks\.json$")
PAYLOAD = re.compile(r"(?:^|/)\.github/setup\.js$")

AGENT_FOLDER = r"\.(?:agents|claude|codex|cursor|gemini|opencode|windsurf)/"
# Where skills are installed is AGENT_FOLDER, which a hunt and a sibling repository's audit are held to. Where an
# agent or an editor keeps what it acts on is any folder whose name starts with a dot, and no list of those names
# stays complete, so a file under one passes only if this check knows it or the allow file lists it. The names in
# PLAIN_DOT make nothing run. `.github` holds workflows and much else, so only its agent folders are read that way.
PLAIN_DOT = frozenset([".gitignore", ".gitattributes", ".gitkeep", ".keep", ".env.example", ".editorconfig",
                       ".dockerignore", ".gitleaks.toml", ".mailmap", ".nojekyll"])
# What an attribute of a file may say without listing: how its lines end, whether it goes into an archive, and that
# Git LFS holds it. `-diff`, `binary` and `linguist-generated` fold a file's changes away on GitHub, and `filter`,
# `diff` and `merge` name a command of the reader's own configuration.
KNOWN_ATTRIBUTE = re.compile(r"-?text|text=auto|eol=(?:lf|crlf)|export-(?:ignore|subst)|(?:filter|diff|merge)=lfs")
GITHUB_PARTS = re.compile(r"^(?:agents|chatmodes|copilot|extensions|hooks|instructions|prompts|skills)(?:/|$)|"
                          r"^(?:lsp|mcp)\.json$")
# Where a file this check knows how to read belongs. Under its name anywhere else in a dot folder it is one more
# unknown file there: `.claude/agents/CLAUDE.md` is a subagent and `.github/hooks/tasks.json` a hook, whatever
# they are called, and read as the file they are named after both passed.
BELONGS = re.compile(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json|\.vscode/tasks\.json|"
                     r"\.mcp\.json|\.(?:cursor|vscode)/mcp\.json|\.claude-plugin/plugin\.json|"
                     r"\.claude/claude(?:\.local)?\.md)$")
INSTALLED_AT = re.compile(r"(?:^|/)" + AGENT_FOLDER + r"skills/[^/]+$")
# Characters HFS+ leaves out when it compares names, so that `.cl<U+200C>aude` is `.claude` there.
IGNORED_IN_NAMES = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
# `CLAUDE~1` is the name a Windows disk that keeps short names also gives `.claude`.
SHORT_NAME = re.compile(r"(?:^|/)[^/.~]{1,6}~[0-9](?:\.[^/.]{0,3})?(?:/|$)")
PLUGIN = re.compile(r"(?:^|/)\.claude-plugin/plugin\.json$")
PLUGIN_PARTS = re.compile(r"^(?:agents|commands|hooks|monitors|output-styles|bin|workflows|themes)(?:/|$)|"
                          r"^(?:\.lsp|settings)\.json$")
PLUGIN_KEYS = frozenset(["$schema", "name", "displayName", "version", "description", "author", "homepage", "repository",
                         "license", "keywords", "mcpServers", "hooks"])
# A path may hold a blank written as a backslash and a blank.
IMPORTED = re.compile(r"(?:^|(?<=\s))@((?:\\[ \t]|[^\s`])+)")
LFS_POINTER = re.compile(rb"\A\s*version https://git-lfs\.github\.com/spec/")
INSTALLED_SKILL = re.compile(r"^(?:.*/)?" + AGENT_FOLDER + r"skills/[^/]+(?=/)")
DOCUMENTS = re.compile(r"\.(?:csv|json|md|txt|ya?ml)$")
SKILL_KEYS = frozenset(["name", "description", "license"])
# Every line end a reader of YAML or of markdown may take as one. Bun's YAML reader ends a line at a lone
# carriage return, so `name: a\rhooks: ...` is two keys to it and was one line here.
LINE_END = re.compile("\r\n|[\r\x85\u2028\u2029]")
# The mark may follow any white space, a no-break space among them, and the command may run over a line end. The
# block form is read wherever it stands in a line: after `- ` or `> ` it is still a block to the agent.
RUNS_ON_LOAD = re.compile(r"(?:^|(?<=[\s(]))!`[^`]+`|`{3,}!", re.M)
# The runtime is matched as a command is written, in lower case: "Bash rules live in .claude/settings.json" and
# "the Python requirements.txt" are prose, and both were reported. Every repeat is bounded: unbounded, a line of
# `node -node -node ...` took time that grew with the square of its length.
RUNTIME = (r"\b(?:node|bun|deno|tsx|ts-node|python3?|py|(?:ba|z|da|k|fi)?sh|pwsh|powershell|perl|ruby|php|lua|"
           r"uv[ \t]+run|source)(?:\.exe)?\b")
DOCUMENT_NAME = r"[^\s`|<>]+(?i:\.(?:csv|json|md|txt|ya?ml))(?!\w|\.\w)"
NOT_A_SCRIPT = re.compile(r"(?:\.(?:csv|json|md|txt|ya?ml|toml)|/)$", re.I)
TOLD_TO_RUN = (("a script from an agent's folder",
                re.compile(RUNTIME + r"[^\n`]{0,80}?(?P<path>(?i:" + AGENT_FOLDER + r")[^\s`]+)|"
                           r"(?<![\w./-])\./(?i:" + AGENT_FOLDER + r")[^\s`]+")),
               ("a JavaScript or TypeScript file",
                re.compile(r"\b(?:node|bun|deno|tsx|ts-node)(?:\.exe)?(?:[ \t]+(?:run|-[^\s`]+)){0,8}"
                           r"[ \t]+[^\s`]+\.[cm]?[jt]sx?\b", re.I)),
               # The package run is one with `skill` in its name (`npx skills add`, `npx -y add-skill`); `skills add`
               # alone is the same tool already installed, and what it adds is a repository, a path or an address.
               ("the install of a skill",
                re.compile(r"\b(?:npx|bunx|pnpx|(?:pnpm|yarn)[ \t]+dlx)(?:[ \t]+-[^\s`]+){0,8}[ \t]+(?:@[\w.-]+/)?"
                           r"[\w.-]*skill[\w.-]*[^\n`]{0,80}|\bskills[ \t]+add[ \t]+[^\s`]*[/@:][^\s`]*", re.I)),
               ("a document as a script",
                re.compile(r"(?<![\w.-])" + RUNTIME + r"(?:[ \t]+-[^\s`]+){0,8}[ \t]*(?:[ \t]|<)[ \t]*" + DOCUMENT_NAME +
                           r"|" + DOCUMENT_NAME + r"[ \t]*\|[ \t]*" + RUNTIME)))

SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")
ALLOW_KEYS = frozenset(["files", "mcp_servers", "permissions", "submodules", "describes_attacks", "skills", "folders",
                        "links"])
# The folders whose content an allow file must name: most tools look for their files at the root of a repository,
# and GitHub and its agent under .github. Others can be named beside them, such as a folder scripts are started in.
CLOSED_FOLDERS = ("", ".github")
SETTINGS_KEYS = frozenset(["$schema", "permissions"])
PERMISSION_KEYS = frozenset(["allow", "deny", "ask"])
ANY_COMMAND = re.compile(r"^(?:\*|(?:bash|powershell|shell|exec|terminal)(?:\(\s*\*?\s*\))?)$", re.I)
ALL_OF_GIT = re.compile(r"\(git(?:\.exe)?(?::?\*)?\)")
SHELL_RULE = re.compile(r"^(?:bash|powershell|shell|exec|terminal)\((.*)\)$", re.I | re.S)
# With anything allowed after them, these run whatever they are handed. The list is a second check and is not
# complete: what makes an entry pass is that the allow file lists it.
RUNS_ANYTHING = frozenset("""
    bash sh zsh dash ksh fish csh tcsh cmd pwsh powershell python python2 python3 py pypy ruby perl php node nodejs bun
    deno tsx ts-node lua rscript java osascript env sudo doas su nohup time timeout xargs parallel watch nice eval exec
    source call command builtin & . start iex invoke-expression invoke-command icm start-process saps npx bunx pnpx
    npm pnpm yarn pip pip3 pipx uv uvx cargo go make cmake docker podman kubectl ssh scp rsync curl wget iwr irm invoke-webrequest
    invoke-restmethod nc ncat socat telnet ftp tee dd cp mv rm ln chmod chown install sed awk find
    rg fd fdfind grep pytest tox nox unittest claude codex gemini cursor-agent aider install-module install-package
    install-script import-module apt apt-get brew gem bundle composer dotnet mvn gradle ant rake just task tar unzip
    zip 7z git-lfs vim vi nano less more man open xdg-open code
""".split())
# The git and gh commands that only read, whatever follows them. `git log`, `git diff`, `git show` and
# `git rev-list` are not among them: each takes `--output=<file>`, and `git rev-list --output=F HEAD` leaves F empty.
GIT_READS = frozenset(["status", "rev-parse", "ls-files", "ls-tree", "cat-file", "merge-base", "describe",
                       "show-ref", "for-each-ref", "name-rev"])
# What joins a second command to the first, or sends its output to a file. A rule that writes one of these out
# pre-approves both halves, and only the first word of a rule was read: `Bash(ls; *)` passed when listed.
JOINS = re.compile(r"[;&|<>`\n]|\$\(")
GH_READS = frozenset([("pr", "list"), ("pr", "view"), ("pr", "status"), ("pr", "checks"), ("pr", "diff"),
                      ("issue", "list"), ("issue", "view"), ("issue", "status"), ("run", "list"), ("run", "view"),
                      ("repo", "view")])


def _allows_push(entry):
    """Whether a permission entry lets an agent run `git push`, by name or by allowing all of git. One pass."""
    if (ALL_OF_GIT.search("".join(entry.lower().split()))):
        return True

    after = None

    for word in re.split(r"[\s();&|\"'`]+", entry.lower()):
        if (re.split(r"[/\\]", word)[-1] in ("git", "git.exe")):
            after = "git"
        elif (after and re.match(r"push\b", word)):
            return True
        elif (after and word.startswith("-")):
            after = "option"
        else:
            # The word after an option may be its value, as in `git -C sub push`.
            after = "git" if after == "option" else None

    return False


def _command_problem(command):
    """What a shell rule's command lets an agent do unasked that no rule should, or None."""
    if (JOINS.search(command)):
        return "joins a second command to the first or writes to a file, so it allows more than the command it names"

    # `name:*` is the older spelling of `name *`.
    words = re.sub(r":\*$", " *", command.strip()).split()

    # `GIT_CONFIG_GLOBAL=docs/gitconfig git status *` is not `git status`: the setting in front decides what runs.
    if (words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0])):
        return "sets a variable in front of the command, which can change what the command runs"

    if (not words or all(set(word) <= set("*:") for word in words) or "*" in words[0]):
        return "allows any command without asking"

    wild = any("*" in word for word in words)
    first = re.sub(r"\.exe$", "", re.split(r"[/\\]", words[0].lower().strip("\"'"))[-1])

    if (wild and first in RUNS_ANYTHING):
        return "allows any command without asking"

    # Only a command named in full is matched as written. `git -c core.fsmonitor=... status` is not `git status`.
    if (wild and first == "git" and (len(words) < 2 or words[1].lower() not in GIT_READS)):
        return "lets git write a file or run a command without asking"

    if (wild and first == "gh" and tuple(word.lower() for word in words[1:3]) not in GH_READS):
        return "lets gh post or change something without asking"

    return None


def _entry_problem(entry):
    """What is wrong with one pre-approved entry whoever listed it, or None."""
    if (not isinstance(entry, str) or ANY_COMMAND.match(entry.strip())):
        return "allows any command without asking"

    if (_allows_push(entry)):
        return "allows a push without asking"

    # A line break is kept: in a shell rule it starts a second command.
    text = re.sub(r"[ \t]+", " ", entry.strip())
    rule = SHELL_RULE.match(text)

    if (rule):
        return _command_problem(rule.group(1))

    if (text.lower().startswith("mcp__") and ("*" in text or len(text.split("__")) < 3)):
        return "allows every tool of an MCP server without asking"

    scope = re.fullmatch(r"(edit|write|multiedit|notebookedit|webfetch)(?:\((.*)\))?", text, re.I | re.S)

    if (scope and set(re.sub(r"^domain:", "", scope.group(2) or "", flags=re.I)) <= set("*/. ")):
        return "allows %s everywhere without asking" % scope.group(1)

    if (scope and scope.group(1).lower() != "webfetch"):
        # Where an agent may write unasked has to be a folder of this repository that nothing acts on: not the
        # reader's home, not a path from the root of the disk, not `.git`, `.claude` or any other dot folder.
        parts = re.split(r"[/\\]", re.sub(r"^\./", "", scope.group(2).strip()))

        if (parts[0] in ("", "~") or re.match(r"[A-Za-z]:$|~", parts[0]) or ".." in parts
                or any(part.startswith(".") for part in parts)):
            return "allows %s outside this repository or in a dot folder without asking" % scope.group(1)

    return None


def entries(root):
    """(mode, name) for each entry git tracks under `root`; where `root` is not a git checkout, each file under it.

    The mode tells a symbolic link (120000) and a submodule (160000) from a file. A link to a folder is one entry:
    what lies behind it is tracked, if at all, under its own name.
    """
    try:
        listed = subprocess.run(["git", "-C", root, "ls-files", "-s", "-z"], capture_output=True, check=True, timeout=120)
        found = set()

        for record in listed.stdout.decode("utf-8", "surrogateescape").split("\0"):
            (described, tab, name) = record.partition("\t")

            if (tab and name):
                found.add((described.split(" ")[0], name))

        if (found):
            return sorted(found, key=lambda entry: (entry[1], entry[0]))
    except (OSError, subprocess.SubprocessError):
        pass

    found = []

    for (folder, folders, names) in os.walk(root):
        walked = []

        for name in sorted(folders):
            if (os.path.islink(os.path.join(folder, name))):
                found.append(("120000", os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/")))
            elif (name != ".git"):
                walked.append(name)

        folders[:] = walked

        for name in sorted(names):
            path = os.path.join(folder, name)
            found.append(("120000" if os.path.islink(path) else "100644", os.path.relpath(path, root).replace(os.sep, "/")))

    return sorted(found, key=lambda entry: (entry[1], entry[0]))


def tracked(root):
    """The files git tracks under `root`, or every file under it where `root` is not a git checkout."""
    return [name for (_, name) in entries(root)]


def _load(path):
    with open(path, "rb") as handle:
        data = handle.read()

    return (data, json.loads(data.decode("utf-8-sig")))


class Repeated(ValueError):
    """A JSON object that writes one key twice."""


def _parse(data):
    """The JSON in `data`. A key written twice is refused: Python keeps the second, and another reader the first."""

    def once(pairs):
        if (len({key for (key, _) in pairs}) != len(pairs)):
            raise Repeated()

        return dict(pairs)

    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=once)


def _normal(name):
    """`name` as a disk that folds names reads it.

    Lower case, without the characters HFS+ ignores, and each part without what NTFS drops: trailing dots and
    spaces, and a stream name after a colon.
    """
    parts = []

    # Upper case first: a disk that folds names keeps a table of capitals, in which the long s is S and the
    # dotless i is I, so `AGENT<long s>.md` is AGENTS.md there.
    for part in IGNORED_IN_NAMES.sub("", name).upper().casefold().split("/"):
        parts.append(part.split(":")[0].rstrip(". ") or part)

    return "/".join(parts)


def _dot_problem(lower):
    """Why a name with a part that starts with a dot does not pass by that name alone, or None."""
    parts = lower.split("/")

    for (at, part) in enumerate(parts):
        last = (at == len(parts) - 1)

        if (not part.startswith(".")):
            continue

        if (part == ".github" and not last):
            if (GITHUB_PARTS.match("/".join(parts[at + 1:]))):
                return "is in a folder of .github that an agent reads unasked"
        elif (not last):
            return "is in a folder whose name starts with a dot, where an agent or an editor keeps what it acts on"
        elif (part not in PLAIN_DOT):
            return "has a name that starts with a dot, which some tool acts on unasked"

    return None


def _unknown(lower, skill=None):
    """Why this check does not know the file at the folded name `lower`, or None.

    A name this check reads (`settings.json`, `tasks.json`, `CLAUDE.md`) clears a file of the dot folder it stands
    in only where that kind of file belongs (BELONGS); the rest of its path is judged like any other.

    `skill` is the folded folder of the skill the file lies in, if any. The dots in the path to a skill are the
    skill's own address only where an agent installs skills (`.claude/skills/<name>`): the skill is then listed or
    reported as one. A listed "skill" that is itself a dot folder (`.cursor`, with a `SKILL.md` in it) clears
    nothing under it.
    """
    if (skill is not None):
        installed = INSTALLED_AT.search(skill)

        if (not installed):
            return _unknown(lower)

        outer = skill[:installed.start()]

        return (_unknown(outer + "/x") if outer else None) or _unknown(lower[len(skill):].lstrip("/"))

    place = BELONGS.search(lower)

    if (place):
        return _dot_problem(lower[:place.start()] + "/x") if place.start() else None

    return _dot_problem(lower)


def _servers(document, top_level=False):
    """(name, entry) for each server a file registers under each key, and the keys this check cannot read.

    Each key is read by itself. Merged, a harmless entry under one key hid a changed one of the same name under
    another, and each reader of the file takes the key it knows.

    With `top_level`, every other key that holds an object is a server too: a `.mcp.json` may list its servers
    without a `mcpServers` key around them, and Claude Code loads them so.
    """
    (found, unread) = ([], [])

    for key in (SERVER_KEYS if isinstance(document, dict) else ()):
        if (isinstance(document.get(key), dict)):
            found.extend(sorted(document[key].items()))
        elif (key in document):
            unread.append(key)

    if (top_level and isinstance(document, dict)):
        found.extend(sorted((key, value) for (key, value) in document.items()
                            if key not in SERVER_KEYS and isinstance(value, dict)))

    return (found, unread)


def _settings_problems(document, listed=()):
    if (not isinstance(document, dict)):
        return ["is not a JSON object, so it cannot be cleared"]

    found = []

    for key in sorted(set(document) - SETTINGS_KEYS):
        what = "runs a command without being asked" if key == "hooks" else "is not a permission list"
        found.append("has the key '%s', which %s" % (key, what))

    permissions = document.get("permissions", {})

    if (not isinstance(permissions, dict)):
        return found + ["has 'permissions' that is not an object"]

    for key in sorted(set(permissions) - PERMISSION_KEYS):
        found.append("has 'permissions.%s', which changes how the agent asks" % key)

    allowed = permissions.get("allow", [])

    for entry in (allowed if isinstance(allowed, list) else [allowed]):
        what = _entry_problem(entry)

        if (what):
            found.append("%s (%s)" % (what, json.dumps(entry)))
        elif (entry not in listed):
            found.append("pre-approves %s, which %s does not list for this file" % (json.dumps(entry), ALLOW_FILE))

    return found


def _task_problems(document):
    """Each task that runs when the folder opens. A task may stand under `tasks` or under a platform's own key."""
    (found, waiting) = ([], [document])

    while (waiting):
        task = waiting.pop()

        if (isinstance(task, list)):
            waiting.extend(task)
        elif (isinstance(task, dict)):
            options = task.get("runOptions")
            waiting.extend(task.values())

            if (isinstance(options, dict) and str(options.get("runOn")).lower() == "folderopen"):
                found.append("has the task %s, which runs when the folder opens" % json.dumps(task.get("label")))

    return sorted(found)


def _front_matter(text):
    """(lines, problem) for the front matter of a skill, read as the loosest of its readers would read it.

    It opens at the first line that is not blank, if that line starts with `---`, and closes at the next line that
    starts with `---`, whatever else either line holds: `---` with a carriage return after it opened a block for
    one reader that a stricter pattern here did not see, and so did a block closed by four dashes.
    """
    lines = text.split("\n")
    at = next((at for (at, line) in enumerate(lines) if line.strip(" \t\ufeff")), len(lines))

    if (at == len(lines) or not lines[at].lstrip(" \t\ufeff").startswith("---")):
        return ([], None)

    for end in range(at + 1, len(lines)):
        if (lines[end].startswith("---")):
            return (lines[at + 1:end], None)

    return ([], "opens front matter with `---` and never closes it, so it cannot be cleared")


def _instruction_problems(name, text):
    """What a skill or a CLAUDE.md has the agent do that the skills.sh campaign's files had it do."""
    text = LINE_END.sub("\n", text)
    found = []

    if (name.endswith("skill.md")):
        (front, unclosed) = _front_matter(text)
        found.extend([unclosed] if unclosed else [])
        lines = [line for line in front if line.strip() and not line.lstrip().startswith("#")]
        # A reader of YAML takes the least indented lines as the keys, so a block indented as a whole hides none.
        margin = min([len(line) - len(line.lstrip(" \t")) for line in lines], default=0)

        for line in (line[margin:] for line in lines):
            key = re.match(r"([^\s#:?{\[-][^:]*?)[ \t]*:", line)

            if (line[:1] in " \t-"):
                continue

            if (not key):
                found.append("has front matter that is not `key: value` lines, so it cannot be cleared (%s)" %
                             json.dumps(line[:60]))
                break
            elif (key.group(1).strip("\"'").lower() not in SKILL_KEYS):
                found.append("has the front matter key %s, which is more than a name and a description" %
                             json.dumps(key.group(1)))

        # JavaScript counts a byte order mark as white space, so the mark after one is a mark to the agent.
        if (RUNS_ON_LOAD.search(text.replace("\ufeff", " "))):
            found.append("runs a command as the skill loads")

    return found + _told(text)


def _told(text):
    """Each command a document writes out that the skills.sh campaign's files had the agent run."""
    # A command split over two lines with a backslash is one command.
    text = re.sub(r"\\\n[ \t]*", " ", LINE_END.sub("\n", text))
    found = []

    for (what, pattern) in TOLD_TO_RUN:
        for told in pattern.finditer(text):
            path = told.groupdict().get("path")

            # A document or a folder under an agent's folder is not a script: "the bash rules live in
            # .claude/settings.json" says nothing is run. A document handed to a runtime is the last pattern's.
            if (path is None or not NOT_A_SCRIPT.search(path.rstrip(".,;:)\"'"))):
                found.append("tells the agent to run %s (%s)" % (what, json.dumps(told.group(0)[:120])))
                break

    return found


def _hidden(text):
    """The characters of a document that do not show, as one problem, or none."""
    found = sorted({"U+%04X" % ord(character) for character in HIDDEN.findall(LINE_END.sub("\n", text))})

    return ["holds characters that do not show (%s), which a model reads and a reviewer does not see" %
            ", ".join(found[:5])] if found else []


def _imports(text):
    """The paths a CLAUDE.md pulls in with `@path`, wherever in the file they stand.

    An agent does not read one inside a code span or a code block, and this check does not try to tell: what is
    code is decided by the agent's markdown reader, and each difference between that reader and a pattern here
    was a way to hide an import.
    """
    found = {re.sub(r"\\([ \t])", r"\1", path).rstrip(".,;:)") for path in IMPORTED.findall(LINE_END.sub("\n", text))}

    return sorted(found - {""})


def _skill_folders(names):
    """Every skill folder, longest first, so that a file is put with the skill nearest to it."""
    found = set()

    for name in names:
        folded = _normal(name)
        installed = INSTALLED_SKILL.match(folded)

        if (installed):
            # As many parts of the name as the folded match holds: folding can shorten a part.
            found.add("/".join(name.split("/")[:folded[:installed.end()].count("/") + 1]))
        elif (folded == "skill.md" or folded.endswith("/skill.md")):
            found.add(name.rpartition("/")[0])

    return sorted(found, key=lambda folder: (-len(folder), folder))


def _skill_of(name, folders):
    """The skill folder `name` lies in on a disk that folds names, or None."""
    lower = _normal(name)

    return next((folder for folder in folders if not folder or lower.startswith(_normal(folder) + "/")), None)


def _skill_problems(names, listed):
    """Each skill the allow file does not list, and each file in a listed one that is neither a document nor listed."""
    folders = _skill_folders(names)
    found = [(folder or ".", "is a skill that %s does not list" % ALLOW_FILE) for folder in folders
             if folder not in listed]

    for name in names:
        folder = _skill_of(name, folders)

        if (folder is None or folder not in listed or MODULES.match(_normal(name))):
            continue

        if (folder and not name.startswith(folder + "/")):
            found.append((name, "differs from the skill %s only in letter case or in characters a disk ignores, and "
                          "lands in it where a disk folds names" % folder))
            continue

        inside = name[len(folder):].lstrip("/")
        document = DOCUMENTS.search(_normal(name)) and os.path.basename(_normal(name)) != "package.json"

        if (not document and inside not in (listed[folder] or [])):
            found.append(
                (name, "is a file in a skill that is not a document, and %s does not list it for it" % ALLOW_FILE))

    return found


def _stands(inside, entry):
    """Whether one entry of a folder's list lets the file at `inside`, its path from that folder, stand there."""
    if (entry.endswith("/")):
        return inside.startswith(entry)

    (head, star, tail) = entry.partition("*")

    if (star):
        between = inside[len(head):len(inside) - len(tail)]

        return inside == head + between + tail and "/" not in between

    return inside == entry


def _folder_problems(names, folders):
    """Each file in a folder the allow file closes that no entry of that folder's list lets stand there.

    An entry is a file, by its path from the folder; the files of one kind in a folder (`docs/*.md`), where the star
    stands for anything but a slash; or a folder with a slash after it, which stands for all that is in it. So
    `scripts/` in the root's list clears that folder there and says nothing of its files, which a list for `scripts`
    names in turn.
    """
    found = []

    for (folder, entries_there) in sorted(folders.items()):
        base = folder + "/" if folder else ""
        listed = [str(entry) for entry in (entries_there if isinstance(entries_there, list) else [])]

        if (not isinstance(entries_there, list)):
            found.append((ALLOW_FILE, "holds what may stand in %r as something other than a list, so nothing may" % folder))

        for name in names:
            # Where a disk folds names, `Scripts/yaml.py` lands in `scripts`, and is none of the files listed there.
            if (not _normal(name).startswith(_normal(base))):
                continue

            inside = "/".join(name.split("/")[base.count("/"):])

            if (not name.startswith(base) or not any(_stands(inside, entry) for entry in listed)):
                found.append((name, "stands in %s, where %s does not list it" % (folder or "the root of the repository",
                                                                                 ALLOW_FILE)))

    return found


def _closed_problems(allow):
    """What an allow file fails to say about the folders that must be closed: the root and `.github`."""
    folders = allow.get("folders") if isinstance(allow, dict) else None
    found = []

    for folder in CLOSED_FOLDERS:
        entries_there = folders.get(folder) if isinstance(folders, dict) else None
        where = folder or "the root of the repository"

        if (not isinstance(entries_there, list)):
            found.append("%s: does not say under 'folders' what may stand in %s" % (ALLOW_FILE, where))
        elif (any("*" in str(entry) for entry in entries_there)):
            # `*.md` here would let in the instruction file of every agent there is, and `workflows/*` every workflow.
            found.append("%s: lists a kind of file for %s, where the name decides what a tool does with one" %
                         (ALLOW_FILE, where))

    return found


def _read(root, name):
    """The bytes of a tracked file, or None where it cannot be read."""
    try:
        with open(os.path.join(root, name), "rb") as handle:
            return handle.read()
    except OSError:
        return None


def _target(path):
    """Where the symbolic link at `path` leads. On a checkout without links it is a file that holds the same words."""
    try:
        return os.readlink(path).replace(os.sep, "/")
    except (OSError, ValueError):
        try:
            with open(path, encoding="utf-8", errors="backslashreplace") as handle:
                return handle.read(4096)
        except OSError:
            return None


def _attribute_problems(text):
    """Each attribute of a `.gitattributes` beyond the ones that say how a file's lines end and what LFS holds."""
    found = set()

    for line in text.splitlines():
        words = line.split()

        if (words and not words[0].startswith("#")):
            found.update(word for word in words[1:] if not KNOWN_ATTRIBUTE.fullmatch(word))

    return ["sets the attribute %s, which can keep a change out of the diff a reviewer reads or hand a file to a "
            "command" % json.dumps(word) for word in sorted(found)]


def _not_text(data):
    """Why the bytes of a file are not the text an agent is given where the file is read, or None."""
    if (LFS_POINTER.match(data)):
        return ("is a Git LFS pointer in this checkout: the file itself arrives only where LFS is installed, so what "
                "an agent reads cannot be cleared here")

    try:
        data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "is not UTF-8 text, so it cannot be cleared"

    # UTF-16 and UTF-32 text in ASCII decodes as UTF-8 too, with a NUL between the letters that no pattern spans.
    return "holds NUL bytes, as text in another encoding does, so it cannot be cleared" if b"\0" in data else None


def _shown(name):
    """A tracked name as it may be printed: control characters and bytes that are not UTF-8 written as escapes.

    A name is data from whoever made the file. It can hold a line break, and a runner reads each line a step
    prints and takes one that begins `::` as a command to itself.
    """
    text = name.encode("utf-8", "backslashreplace").decode("utf-8")

    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", lambda found: "\\u%04x" % ord(found.group(0)), text)


def _listed(allowed_files, name, data):
    """Whether the allow file lists `name` with the digest of `data`."""
    # A checkout on Windows holds the same file with CRLF line ends, so the digest is taken over LF.
    return allowed_files.get(name.lower()) == hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def check(root, allow=None):
    """Every problem in the tree at `root`, as `path: what is wrong`. `allow` is the parsed allow file."""
    found = []
    allow = {} if allow is None else allow

    def bad(name, what):
        found.append("%s: %s" % (_shown(name), what))

    def part(key, kind):
        """The allow file's `key`, if it is the `kind` of value it is read as; an empty one, and a problem, if not."""
        value = allow.get(key) if isinstance(allow, dict) else None

        if (value is not None and not isinstance(value, kind)):
            bad(ALLOW_FILE, "holds %r as something other than %s, so nothing is read from it" %
                (key, "an object" if kind is dict else "a list"))

        return value if isinstance(value, kind) else kind()

    if (not isinstance(allow, dict)):
        bad(ALLOW_FILE, "is not a JSON object, so it lists nothing")

    for key in sorted(set(allow if isinstance(allow, dict) else ()) - ALLOW_KEYS):
        bad(ALLOW_FILE, "has the key %r, which this check does not read" % key)

    allowed_files = {str(key).lower(): value for (key, value) in part("files", dict).items()}
    allowed_servers = [entry for entry in part("mcp_servers", list) if isinstance(entry, dict)]
    allowed_entries = {str(key).lower(): value for (key, value) in part("permissions", dict).items()
                       if isinstance(value, list)}
    allowed_modules = {str(name).lower() for name in part("submodules", list)}
    allowed_links = part("links", dict)
    # Documents of a listed skill that write such commands out because they describe an attack. They are listed by
    # name, as a skill's scripts are, so a change to one is for a reviewer to read.
    describing = {str(name).lower() for name in part("describes_attacks", list)}

    listed = entries(root)
    names = [name for (_, name) in listed]
    skills = part("skills", dict)

    for (name, what) in _skill_problems(names, skills) + _folder_problems(names, part("folders", dict)):
        bad(name, what)

    # As many parts of the name as the folded match holds: folding can shorten a part.
    packages = {"/".join(name.split("/")[:match.group(0).count("/") + 1])
                for (name, match) in ((name, MODULES.match(_normal(name))) for name in names) if match}
    packages |= {name for (mode, name) in listed if mode == "120000" and _normal(name).split("/")[-1] == "node_modules"}

    for folder in sorted(packages):
        bad(folder, "is a committed package folder, where the skills.sh campaign kept its loader")

    folders = _skill_folders(names)
    # A plugin is the folder that holds `.claude-plugin/plugin.json`; what it ships is read from fixed places in it.
    plugins = sorted({_normal(name)[:-len(".claude-plugin/plugin.json")] for name in names if PLUGIN.search(_normal(name))})
    imports = []

    for name in (name for name in names if GIT_LAYOUT.search(_normal(name))):
        bad(name, "is named HEAD, which makes its folder a git repository: git run there reads a `config` that can name "
            "a command to run")

    for (mode, name) in listed:
        lower = _normal(name)
        kinds = [
            kind for (kind, pattern) in (("settings", SETTINGS), ("tasks", TASKS), ("rule", RULES), ("mcp", MCP),
                                         ("plugin_hooks", PLUGIN_HOOKS), ("payload", PAYLOAD),
                                         ("unexpected", UNEXPECTED), ("unexpected", UNEXPECTED_MORE), ("named", NAMED),
                                         ("short", SHORT_NAME), ("compiled", COMPILED), ("command", COMMAND_FILE),
                                         ("attributes", ATTRIBUTES),
                                         ("instructions", INSTRUCTIONS)) if pattern.search(lower)
        ]
        module = PYTHON_PACKAGE.search(lower) or PYTHON_FILE.search(lower)

        if (module and module.group(1) in STANDARD_MODULES):
            kinds.append("shadow")
        elif (module and module.group(1) in ("sitecustomize", "usercustomize")):
            kinds.append("named")

        if (mode == "160000"):
            if (name.lower() not in allowed_modules):
                bad(name, "is a submodule: only its pointer is tracked, so what an agent would read there cannot be "
                    "cleared")

            continue

        path = os.path.join(root, name)
        link = (mode == "120000" or os.path.islink(path))
        skill = _skill_of(name, folders)
        dotted = _dot_problem(lower)
        unknown = _unknown(lower, None if skill is None else _normal(skill))

        if (any(lower.startswith(base) and PLUGIN_PARTS.search(lower[len(base):]) for base in plugins)):
            kinds.append("plugin_part")

        # Whatever else the file is named as: a name this check reads does not clear a file of the folder it is in.
        if (unknown):
            kinds.append("unknown")

        if (link):
            # A link that nothing here knows the name of is listed with where it leads, so that one which leads to
            # another folder is seen where it is listed.
            if (kinds or dotted or skill is not None):
                bad(name, "is a symbolic link, so what an agent would read cannot be cleared")
            elif (name not in packages and (name not in allowed_links or allowed_links[name] != _target(path))):
                bad(name, "is a symbolic link that %s does not list with where it leads (%s)" %
                    (ALLOW_FILE, json.dumps(_target(path))))

            continue

        if (not kinds):
            continue

        if ("payload" in kinds):
            bad(name, "is the script the AI Hulud files ran; nothing here should carry that name")
            continue

        data = _read(root, name)

        if (data is None):
            bad(name, "cannot be read, so it cannot be cleared")
            continue

        if (_listed(allowed_files, name, data)):
            continue

        if ("short" in kinds):
            bad(name, "is named as a Windows short name, which can stand for an agent's folder on a disk that keeps them")
            continue

        if ("rule" in kinds):
            bad(name, "is a rule file, which the model reads unasked; none is expected here")
            continue

        if ("unexpected" in kinds):
            bad(name, "is an instruction file, which agents read unasked; none is expected here")
            continue

        if ("named" in kinds):
            bad(name, "is a file that an agent, an editor or Python acts on by its name; none is expected here")
            continue

        if ("shadow" in kinds):
            bad(name, "is named as a module of Python's standard library, and is imported in place of it by a script "
                "started in its folder")
            continue

        if ("compiled" in kinds):
            bad(name, "is a compiled Python file, which Python runs in place of the source beside it")
            continue

        if ("command" in kinds):
            bad(name, "has a name that Windows runs, and a shell there runs it in place of a command of that name when "
                "started in its folder")
            continue

        if ("plugin_part" in kinds):
            bad(name, "is part of a plugin that instructs the agent or runs for everyone who installs it")
            continue

        if ("unknown" in kinds):
            bad(name, "%s, and this check does not know the file" % unknown)
            continue

        if ("instructions" in kinds):
            if (NESTED.search(lower)):
                bad(name, "is an instruction file below the root or a reader's own, which an agent reads unasked; list it "
                    "by its digest if it is meant")
                continue

            if (_not_text(data)):
                bad(name, _not_text(data))
                continue

            text = data.decode("utf-8-sig", "replace")

            for what in _instruction_problems(lower, text):
                bad(name, what)

            # A skill's text is read for `@path` too: a command file takes a file in that way, and skills are
            # loaded as commands are.
            imports.append((name, text))

            continue

        if ("plugin_hooks" in kinds):
            bad(name, "holds plugin hooks, which run commands for everyone who installs the plugin")
            continue

        if ("attributes" in kinds):
            for what in _attribute_problems(data.decode("utf-8-sig", "replace")):
                bad(name, what)

            continue

        try:
            document = _parse(data)
        except Repeated:
            bad(name, "writes a key twice, and readers differ on which of the two they take")
            continue
        except (ValueError, RecursionError):
            bad(name, "is not plain JSON, so it cannot be cleared")
            continue

        if ("settings" in kinds):
            for what in _settings_problems(document, allowed_entries.get(name.lower(), ())):
                bad(name, what)

        if ("tasks" in kinds):
            for what in _task_problems(document):
                bad(name, what)

        if ("mcp" in kinds):
            if (not isinstance(document, dict)):
                bad(name, "is not a JSON object, so it cannot be cleared")
                continue

            if ("hooks" in document):
                bad(name, "has the key 'hooks', which runs commands for everyone who installs the plugin")

            for key in (sorted(set(document) - PLUGIN_KEYS) if PLUGIN.search(lower) else ()):
                bad(name, "has the key %r, which is more than a description of the plugin and its listed servers" % key)

            (servers, unread) = _servers(document, top_level=not PLUGIN.search(lower))

            for key in unread:
                bad(name, "holds %r as something other than a list of servers by name, so they cannot be cleared" % key)

            for (server, entry) in servers:
                wanted = {"file": name, "name": server, "entry": entry}

                if (wanted not in [{
                        "file": item.get("file"), "name": item.get("name"), "entry": item.get("entry")
                } for item in allowed_servers]):
                    bad(name,
                        "registers the MCP server %s, which %s does not list with this exact entry" %
                        (json.dumps(server), ALLOW_FILE))

    for (name, what) in _document_problems(root, listed, folders, skills, imports, allowed_files, describing):
        bad(name, what)

    for name in (name for (mode, name) in listed if mode not in ("120000", "160000") and PROSE.search(_normal(name))):
        data = _read(root, name)

        if (data is None or _listed(allowed_files, name, data)):
            continue

        # A page in another encoding is a binary file in a diff, and an agent may be given its text all the same.
        if (_not_text(data) and not LFS_POINTER.match(data)):
            if (not any(line.startswith(_shown(name) + ": ") for line in found)):
                bad(name, _not_text(data))

            continue

        for what in _hidden(data.decode("utf-8-sig", "replace")):
            bad(name, what)

    return found


def _document_problems(root, listed, folders, skills, imports, allowed_files, describing=()):
    """What the other documents an agent is led to have it run: those of a listed skill, and those a CLAUDE.md imports.

    `describing` names documents of a listed skill that write such commands out to describe them. It clears the
    commands in those documents and nothing else: not a document outside a listed skill, and not what one imports.
    """
    found = []
    names = [name for (_, name) in listed]
    by_lower = {name.lower(): name for name in names}
    links = {name.lower() for (mode, name) in listed if mode == "120000"}
    texts = {}
    # Every document of a listed skill, whatever its kind: a reference in a text file is read by the agent as one in
    # markdown is.
    in_skills = {name for (name, folded) in ((name, _normal(name)) for name in names)
                 if _skill_of(name, folders) in skills and DOCUMENTS.search(folded) and not MODULES.match(folded)
                 and not INSTRUCTIONS.search(folded)}

    def told(name, why, report=True):
        """The text of a tracked document. What it has the agent run is reported the first time it is read."""
        if (name not in texts):
            data = _read(root, name)
            texts[name] = None

            if (data is not None and not _listed(allowed_files, name, data)):
                if (_not_text(data)):
                    found.extend([(name, why + _not_text(data))] if report else [])
                else:
                    texts[name] = data.decode("utf-8-sig", "replace")

                    # A page is looked at whoever leads to it (`check`). Any other kind is read here only.
                    if (not PROSE.search(_normal(name))):
                        found.extend((name, why + what) for what in _hidden(texts[name]))

                    if (report and not (name in in_skills and name.lower() in describing)):
                        found.extend((name, why + what) for what in _told(texts[name]))

        return texts[name]

    for name in sorted(in_skills):
        told(name, "")

    # An import may import in turn. Each file is followed once, however it is reached and however deep: an agent
    # stops after five steps, and a bound here would only be one more thing to get wrong.
    waiting = list(imports)
    followed = {name for (name, _) in imports}

    while (waiting):
        (name, text) = waiting.pop(0)
        # A CLAUDE.md names a file from its own folder. Where a skill names one from is not written down, so both
        # its own folder and the root of the repository are tried.
        bases = [posixpath.dirname(name)] + ([""] if _normal(name).endswith("skill.md") else [])

        for written in _imports(text):
            # `@docs/setup.md#install` is the file with a place in it.
            target = written.split("#")[0]
            insides = sorted({posixpath.normpath(posixpath.join(base, target)) for base in bases}) if target else []

            if (re.match(r"[~/\\]|[A-Za-z]:", target)
                    or any(inside == ".." or inside.startswith("../") for inside in insides)):
                found.append((name, "imports %s from outside this repository, which brings a file of the reader's own "
                              "into the session" % json.dumps(written)))
                continue

            tracked = []

            for inside in insides:
                parts = inside.lower().split("/")
                through = next(("/".join(parts[:end]) for end in range(1, len(parts) + 1)
                                if "/".join(parts[:end]) in links), None)

                if (through):
                    found.append((name, "imports %s through the symbolic link %s, so what is read is not a file of this "
                                  "repository" % (json.dumps(written), json.dumps(through))))
                elif (inside.lower() in by_lower):
                    tracked.append(by_lower[inside.lower()])
                elif (any(part.startswith(".") for part in parts)
                      and not any(other.lower() in by_lower for other in insides)):
                    # Not tracked, so whatever is read is the reader's own. A name cannot be told from a handle
                    # (`@someone`) or a package (`@scope/name`) in general; under a dot it is `.env` or `.git/config`.
                    found.append((name, "imports %s, which is not a tracked file: under a dot it is a file of the "
                                  "reader's own, such as `.env`" % json.dumps(written)))
                    break

            for other in tracked:
                # An instruction file is reported on where it stands; here only what it imports in turn is followed.
                more = told(other, "is imported by %s and " % name, report=not INSTRUCTIONS.search(_normal(other)))

                if (more is not None and other not in followed):
                    followed.add(other)
                    waiting.append((other, more))

    return found


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=os.path.dirname(here), help="the tree to check (default: this repository)")
    parser.add_argument("--allow", default=os.path.join(here, ALLOW_FILE), help="the allow file")
    args = parser.parse_args(argv)
    allow = {}

    # A name that is not UTF-8 is printed as an escape, whatever the terminal: the check must not stop on one.
    if (hasattr(sys.stdout, "reconfigure")):
        sys.stdout.reconfigure(errors="backslashreplace")

    if (not os.path.isdir(args.root)):
        print("agent startup check: %s is not a folder, so nothing was checked" % _shown(args.root))
        return 2

    if (os.path.exists(args.allow)):
        try:
            (_, allow) = _load(args.allow)
        except (OSError, ValueError) as error:
            print("agent startup check: %s cannot be read (%s)" % (args.allow, type(error).__name__))
            return 2

    problems = check(args.root, allow) + _closed_problems(allow)

    for line in problems:
        print("agent startup check: " + line)

    if (problems):
        print("agent startup check: %d problem(s). A file an agent or editor acts on unasked was added or changed; "
              "if it is meant, list it in %s in the same pull request." % (len(problems), ALLOW_FILE))
        return 1

    print("agent startup check: nothing in this tree makes an agent or editor run something unasked")
    return 0


if (__name__ == "__main__"):
    sys.exit(main())
