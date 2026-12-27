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

What is refused:

- agent settings (`.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`) holding
  anything but a permission list, which includes every hook, and a permission entry that allows any shell command
  or a `git push` without asking;
- a `tasks.json` with a task that runs when the folder opens;
- a rule file for Cursor, Windsurf or Cline (`.cursorrules`, a `.mdc` file, `.windsurfrules`, `.clinerules`, a file
  under their rules folders), and an instruction file for other agents (`AGENTS.md`, `GEMINI.md`,
  `.github/copilot-instructions.md`);
- a skill (a folder with a `SKILL.md`, or any folder under an agent's `skills/`) that the allow file does not list,
  and a file in a listed skill that is not a document, unless the allow file lists it for that skill;
- a `SKILL.md` with front matter beyond a name, a description and a license, or that runs a command as it loads;
- a `SKILL.md` or `CLAUDE.md` that writes out a command running a script from an agent's folder, running a
  JavaScript or TypeScript file, or installing a skill;
- a committed `node_modules` folder;
- a symbolic link inside an agent's folder;
- an MCP server registration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, a
  plugin manifest) that the allow file does not list with the same command and arguments;
- a plugin's hooks (`hooks/hooks.json` beside a plugin manifest, or a `hooks` key in the manifest);
- `.github/setup.js`, the script the campaign's files ran;
- any of the above that is a symbolic link or cannot be read, since it cannot be cleared.

A file the allow file lists under `files` by its SHA-256 passes whatever it holds. The digest is taken over the
file with CRLF line ends folded to LF, so one digest holds for a Linux and a Windows checkout.

The allow file lists a skill under `skills` as its folder and the files in it that are not documents. It lists those
files by name and not by content, so a change to a listed script is for a reviewer to read, as any code change is.

The check proves what is in the tree it is run on. It does not stop a push: only a branch rule that requires a
pull request and this check does that.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

ALLOW_FILE = "agent-startup-allow.json"

SETTINGS = re.compile(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json)$")
TASKS = re.compile(r"(?:^|/)tasks\.json$")
RULES = re.compile(r"(?:^|/)(?:\.(?:cursor|windsurf|cline)rules|[^/]+\.mdc|\.(?:cursor|windsurf)/rules/.+|"
                   r"\.clinerules/.+)$")
UNEXPECTED = re.compile(r"(?:^|/)(?:agents\.md|gemini\.md|\.github/copilot-instructions\.md)$")
INSTRUCTIONS = re.compile(r"(?:^|/)(?:skill\.md|claude(?:\.local)?\.md)$")
MODULES = re.compile(r"^(?:.*?/)?node_modules(?=/)")
MCP = re.compile(r"(?:^|/)(?:\.mcp\.json|\.(?:cursor|vscode)/mcp\.json|claude_desktop_config\.json|"
                 r"\.claude-plugin/plugin\.json)$")
PLUGIN_HOOKS = re.compile(r"(?:^|/)hooks/hooks\.json$")
PAYLOAD = re.compile(r"(?:^|/)\.github/setup\.js$")

AGENT_FOLDER = r"\.(?:agents|claude|codex|cursor|gemini|opencode|windsurf)/"
IN_AGENT_FOLDER = re.compile(r"(?:^|/)" + AGENT_FOLDER)
INSTALLED_SKILL = re.compile(r"^(?:.*/)?" + AGENT_FOLDER + r"skills/[^/]+(?=/)")
DOCUMENTS = re.compile(r"\.(?:csv|json|md|txt|ya?ml)$")
SKILL_KEYS = frozenset(["name", "description", "license"])
FRONT_MATTER = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|\Z)", re.S)
RUNS_ON_LOAD = re.compile(r"(?:^|[ \t(])!`[^`\n]+`|^[ \t]*`{3,}!", re.M)
RUNTIME = r"\b(?:node|bun|deno|tsx|ts-node|python3?|py|ba?sh|zsh|pwsh|powershell)(?:\.exe)?\b"
TOLD_TO_RUN = (("a script from an agent's folder",
                re.compile(RUNTIME + r"[^\n`]{0,80}?" + AGENT_FOLDER + r"[^\s`]+", re.I)),
               ("a JavaScript or TypeScript file",
                re.compile(r"\b(?:node|bun|deno|tsx|ts-node)(?:\.exe)?(?:[ \t]+(?:run|-[^\s`]+))*"
                           r"[ \t]+[^\s`]+\.[cm]?[jt]s\b", re.I)),
               ("the install of a skill", re.compile(r"\b(?:npx|bunx|pnpx|dlx)[ \t][^\n`]{0,60}\bskills?\b[^\n`]*|"
                                                     r"\bskills[ \t]+add[ \t]+[^\s`]+", re.I)))

SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")
SETTINGS_KEYS = frozenset(["$schema", "permissions"])
PERMISSION_KEYS = frozenset(["allow", "deny", "ask"])
ANY_COMMAND = re.compile(r"^(?:\*|(?:bash|powershell|shell|exec|terminal)(?:\(\s*\*?\s*\))?)$", re.I)
ALL_OF_GIT = re.compile(r"\(git(?:\.exe)?(?::?\*)?\)")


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


def tracked(root):
    """The files git tracks under `root`, or every file under it where `root` is not a git checkout."""
    try:
        listed = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True, timeout=120)
        names = [name for name in listed.stdout.decode("utf-8", "surrogateescape").split("\0") if name]

        if (names):
            return sorted(names)
    except (OSError, subprocess.SubprocessError):
        pass

    found = []

    for (folder, folders, names) in os.walk(root):
        folders[:] = sorted(name for name in folders if name != ".git")

        for name in sorted(names):
            found.append(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/"))

    return found


def _load(path):
    with open(path, "rb") as handle:
        data = handle.read()

    return (data, json.loads(data.decode("utf-8-sig")))


def _servers(document):
    found = {}

    if (isinstance(document, dict)):
        for key in SERVER_KEYS:
            if (isinstance(document.get(key), dict)):
                found.update(document[key])

    return found


def _settings_problems(document):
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
        if (not isinstance(entry, str) or ANY_COMMAND.match(entry.strip())):
            found.append("allows any command without asking (%s)" % json.dumps(entry))
        elif (_allows_push(entry)):
            found.append("allows a push without asking (%s)" % json.dumps(entry))

    return found


def _task_problems(document):
    tasks = document.get("tasks") if isinstance(document, dict) else None
    found = []

    for task in (tasks if isinstance(tasks, list) else []):
        options = task.get("runOptions") if isinstance(task, dict) else None

        if (isinstance(options, dict) and str(options.get("runOn")).lower() == "folderopen"):
            found.append("has the task %s, which runs when the folder opens" % json.dumps(task.get("label")))

    return found


def _instruction_problems(name, text):
    """What a skill or a CLAUDE.md has the agent do that the skills.sh campaign's files had it do."""
    text = text.replace("\r\n", "\n")
    found = []

    if (name.endswith("skill.md")):
        front = FRONT_MATTER.match(text)

        for line in (front.group(1).split("\n") if front else []):
            key = re.match(r"([^\s#:][^:]*?)[ \t]*:", line)

            if (key and key.group(1).strip("\"'").lower() not in SKILL_KEYS):
                found.append("has the front matter key %s, which is more than a name and a description" %
                             json.dumps(key.group(1)))

        if (RUNS_ON_LOAD.search(text)):
            found.append("runs a command as the skill loads")

    for (what, pattern) in TOLD_TO_RUN:
        told = pattern.search(text)

        if (told):
            found.append("tells the agent to run %s (%s)" % (what, json.dumps(told.group(0)[:120])))

    return found


def _skill_folders(names):
    """Every skill folder, longest first, so that a file is put with the skill nearest to it."""
    found = set()

    for name in names:
        installed = INSTALLED_SKILL.match(name.lower())

        if (installed):
            found.add(name[:installed.end()])
        elif (name.lower() == "skill.md" or name.lower().endswith("/skill.md")):
            found.add(name[:-len("/SKILL.md")])

    return sorted(found, key=lambda folder: (-len(folder), folder))


def _skill_problems(names, listed):
    """Each skill the allow file does not list, and each file in a listed one that is neither a document nor listed."""
    folders = _skill_folders(names)
    found = [(folder or ".", "is a skill that %s does not list" % ALLOW_FILE) for folder in folders
             if folder not in listed]

    for name in names:
        folder = next((folder for folder in folders if not folder or name.startswith(folder + "/")), None)

        if (folder is None or folder not in listed or MODULES.match(name.lower())):
            continue

        inside = name[len(folder):].lstrip("/")
        document = DOCUMENTS.search(name.lower()) and os.path.basename(name).lower() != "package.json"

        if (not document and inside not in (listed[folder] or [])):
            found.append(
                (name, "is a file in a skill that is not a document, and %s does not list it for it" % ALLOW_FILE))

    return found


def check(root, allow=None):
    """Every problem in the tree at `root`, as `path: what is wrong`. `allow` is the parsed allow file."""
    allow = allow if isinstance(allow, dict) else {}
    allowed_files = {str(key).lower(): value for (key, value) in (allow.get("files") or {}).items()}
    allowed_servers = [entry for entry in (allow.get("mcp_servers") or []) if isinstance(entry, dict)]
    found = []

    def bad(name, what):
        found.append("%s: %s" % (name, what))

    names = tracked(root)
    skills = allow.get("skills")

    for (name, what) in _skill_problems(names, skills if isinstance(skills, dict) else {}):
        bad(name, what)

    modules = [(name, MODULES.match(name.lower())) for name in names]

    for folder in sorted({name[:match.end()] for (name, match) in modules if match}):
        bad(folder, "is a committed package folder, where the skills.sh campaign kept its loader")

    for name in names:
        lower = name.lower()
        kinds = [
            kind for (kind, pattern) in (("settings", SETTINGS), ("tasks", TASKS), ("rule", RULES), ("mcp", MCP),
                                         ("plugin_hooks", PLUGIN_HOOKS), ("payload", PAYLOAD),
                                         ("unexpected", UNEXPECTED),
                                         ("instructions", INSTRUCTIONS)) if pattern.search(lower)
        ]

        if (not kinds and IN_AGENT_FOLDER.search(lower) and os.path.islink(os.path.join(root, name))):
            kinds = ["link"]

        if (not kinds):
            continue

        path = os.path.join(root, name)

        if (os.path.islink(path)):
            bad(name, "is a symbolic link, so what an agent would read cannot be cleared")
            continue

        if ("payload" in kinds):
            bad(name, "is the script the AI Hulud files ran; nothing here should carry that name")
            continue

        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            bad(name, "cannot be read, so it cannot be cleared")
            continue

        # A checkout on Windows holds the same file with CRLF line ends, so the digest is taken over LF.
        if (allowed_files.get(lower) == hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()):
            continue

        if ("rule" in kinds):
            bad(name, "is a rule file, which the model reads unasked; none is expected here")
            continue

        if ("unexpected" in kinds):
            bad(name, "is an instruction file, which agents read unasked; none is expected here")
            continue

        if ("instructions" in kinds):
            for what in _instruction_problems(lower, data.decode("utf-8-sig", "replace")):
                bad(name, what)

            continue

        if ("plugin_hooks" in kinds):
            bad(name, "holds plugin hooks, which run commands for everyone who installs the plugin")
            continue

        try:
            document = json.loads(data.decode("utf-8-sig"))
        except (ValueError, RecursionError):
            bad(name, "is not plain JSON, so it cannot be cleared")
            continue

        if ("settings" in kinds):
            for what in _settings_problems(document):
                bad(name, what)

        if ("tasks" in kinds):
            for what in _task_problems(document):
                bad(name, what)

        if ("mcp" in kinds):
            if (isinstance(document, dict) and "hooks" in document):
                bad(name, "has the key 'hooks', which runs commands for everyone who installs the plugin")

            for (server, entry) in sorted(_servers(document).items()):
                wanted = {"file": name, "name": server, "entry": entry}

                if (wanted not in [{
                        "file": item.get("file"), "name": item.get("name"), "entry": item.get("entry")
                } for item in allowed_servers]):
                    bad(name,
                        "registers the MCP server %s, which %s does not list with this exact entry" %
                        (json.dumps(server), ALLOW_FILE))

    return found


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=os.path.dirname(here), help="the tree to check (default: this repository)")
    parser.add_argument("--allow", default=os.path.join(here, ALLOW_FILE), help="the allow file")
    args = parser.parse_args(argv)
    allow = {}

    if (os.path.exists(args.allow)):
        try:
            (_, allow) = _load(args.allow)
        except (OSError, ValueError) as error:
            print("agent startup check: %s cannot be read (%s)" % (args.allow, type(error).__name__))
            return 2

    problems = check(args.root, allow)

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
