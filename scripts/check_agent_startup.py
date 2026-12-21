#!/usr/bin/env python3
"""
Fail when the repository carries a file that makes an AI agent or an editor run something nobody asked for.

A repository can carry files that an agent or an editor acts on as soon as the folder is opened: a session-start
hook in agent settings, a task that runs when the folder opens, a rule file the model reads before every request,
an MCP server it launches. The "AI Hulud" campaign (AIR Security, 2026-12-10) used stolen GitHub tokens to commit
exactly these to victims' repositories, each running one script. This check reads every tracked file and refuses
those carriers unless the allow file beside it names them, so that one arriving in a commit turns the build red.

It uses the standard library only, on purpose: a guard against planted code must not itself pull code in.

What is refused:

- agent settings (`.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`) holding
  anything but a permission list, which includes every hook, and a permission entry that allows any shell command;
- a `tasks.json` with a task that runs when the folder opens;
- a Cursor rule file (`.cursorrules`, a `.mdc` file, a file under `.cursor/rules/`);
- an MCP server registration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, a
  plugin manifest) that the
  allow file does not list with the same command and arguments;
- a plugin's hooks (`hooks/hooks.json` beside a plugin manifest, or a `hooks` key in the manifest);
- `.github/setup.js`, the script the campaign's files ran;
- any of the above that is a symbolic link or cannot be read, since it cannot be cleared.

A file the allow file lists under `files` by its SHA-256 passes whatever it holds. The digest is taken over the
file with CRLF line ends folded to LF, so one digest holds for a Linux and a Windows checkout.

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
RULES = re.compile(r"(?:^|/)(?:\.cursorrules|[^/]+\.mdc|\.cursor/rules/.+)$")
MCP = re.compile(r"(?:^|/)(?:\.mcp\.json|\.(?:cursor|vscode)/mcp\.json|claude_desktop_config\.json|"
                 r"\.claude-plugin/plugin\.json)$")
PLUGIN_HOOKS = re.compile(r"(?:^|/)hooks/hooks\.json$")
PAYLOAD = re.compile(r"(?:^|/)\.github/setup\.js$")

SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")
SETTINGS_KEYS = frozenset(["$schema", "permissions"])
PERMISSION_KEYS = frozenset(["allow", "deny", "ask"])
ANY_COMMAND = re.compile(r"^(?:\*|(?:bash|powershell|shell|exec|terminal)(?:\(\s*\*?\s*\))?)$", re.I)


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

    return found


def _task_problems(document):
    tasks = document.get("tasks") if isinstance(document, dict) else None
    found = []

    for task in (tasks if isinstance(tasks, list) else []):
        options = task.get("runOptions") if isinstance(task, dict) else None

        if (isinstance(options, dict) and str(options.get("runOn")).lower() == "folderopen"):
            found.append("has the task %s, which runs when the folder opens" % json.dumps(task.get("label")))

    return found


def check(root, allow=None):
    """Every problem in the tree at `root`, as `path: what is wrong`. `allow` is the parsed allow file."""
    allow = allow if isinstance(allow, dict) else {}
    allowed_files = {str(key).lower(): value for (key, value) in (allow.get("files") or {}).items()}
    allowed_servers = [entry for entry in (allow.get("mcp_servers") or []) if isinstance(entry, dict)]
    found = []

    def bad(name, what):
        found.append("%s: %s" % (name, what))

    for name in tracked(root):
        lower = name.lower()
        kinds = [
            kind for (kind, pattern) in (("settings", SETTINGS), ("tasks", TASKS), ("rule", RULES), ("mcp", MCP),
                                         ("plugin_hooks", PLUGIN_HOOKS), ("payload", PAYLOAD)) if pattern.search(lower)
        ]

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
            bad(name, "is a Cursor rule file, which the model reads unasked; none is expected here")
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
