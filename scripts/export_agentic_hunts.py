#!/usr/bin/env python3
"""Export the agentic-AI hunts as JSON, for an agent or a tool that wants them as data.

The hunts live in two files a person reads: examples/agentic-ai-attacks/hunting.kql
(Microsoft Sentinel) and examples/agentic-ai-attacks/splunk-hunting.conf (Splunk).
This script reads both and writes one record per hunt, so a custom hunting agent can
load the catalogue without parsing either format itself:

    python3 scripts/export_agentic_hunts.py --list
    python3 scripts/export_agentic_hunts.py -o hunts.json
    python3 scripts/export_agentic_hunts.py --id H-AGT-085 --platform splunk

It changes nothing in the two files and adds nothing to them: a query is exported as
written, with its placeholders named so the caller knows what to fill in. Four things
the caller must keep, because the files keep them and a bare query string does not:

- The window of a Splunk hunt is the stanza's dispatch.earliest_time and
  dispatch.latest_time, exported as "earliest" and "latest". Some searches also write
  the same earliest= into the search string; the rest hold no bound of their own. Pass
  both when a search is run, so that the window is the hunt's and not whatever the tool
  that runs it defaults to.
- A Splunk search that reads a data model does so with tstats summariesonly=true, and
  its record names the models in "accelerated_data_models". Such a search reads only
  the acceleration summaries of those models: it sees no further back than a model's
  summary range, whatever window is passed, and where a model is not accelerated there
  is no summary to read.
- A placeholder such as <AWS_INDEX> names something only the deployment knows. A query
  with one left in does not run.
- Every hunt is unscheduled, writes nothing, and has not been run on live data. A
  threshold is the source's figure where the hunt's text says so and a starting value
  otherwise.

A hunt file that has lost its shape stops the export with a message and exit status 2.
The shapes it can tell are listed where each is read (sentinel_hunts, conf_stanzas,
splunk_hunts, build). One it cannot: a hunt whose header line is gone altogether reads as
part of the hunt above it. The tests pin the list of hunts for that reason.

Standard library only, like the rest of the tooling here.
"""
import argparse
import json
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
KQL_FILE = "examples/agentic-ai-attacks/hunting.kql"
SPL_FILE = "examples/agentic-ai-attacks/splunk-hunting.conf"

PLATFORMS = ("sentinel", "splunk", "both")
HUNT_ID = re.compile(r"H-AGT-\d{3}")
KQL_HEADER = re.compile(r"^// --- (H-AGT-\d{3})(?!\d)(.*)$", re.M)
# A comment that opens with dashes and then the hunts' prefix is a header, or was one.
KQL_HEADER_LIKE = re.compile(r"^\s*//\s*-+\s*H-AGT")
SPL_STANZA = re.compile(r"(H-AGT-\d{3}) - (.+)")
# The models a search reads from their acceleration summaries only.
SUMMARIES_ONLY = re.compile(r"\btstats\s+summariesonly=true\b[^|\]]*?\bfrom\s+datamodel=([A-Za-z_]+)")
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# <AWS_INDEX>, <N>. Not the name of a capture group: (?<name>...) and (?P<name>...).
PLACEHOLDER = re.compile(r"(?<![?P])<[A-Z][A-Z0-9_]*>")

NOTES = [
    "Hunts are run ad hoc. None is scheduled and none writes anything.",
    "No hunt has been run on live data. A threshold is the source's figure where the hunt's text says so "
    "and a starting value otherwise: tune it.",
    "Replace every placeholder before running. A query with one left in does not run.",
    "The time window of a Splunk search is the record's earliest and latest: run it with both. Where a search "
    "also holds an earliest= of its own, it is the same value.",
    "A Splunk search whose record names accelerated_data_models reads only the acceleration summaries of those "
    "data models (tstats summariesonly=true): it sees no further back than a model's summary range, and where a "
    "model is not accelerated there is no summary to read.",
    "A Sentinel query carries its time bound inside the query.",
    "A hunt with no splunk entry exists for Sentinel only.",
]


class ExportError(Exception):
    """The export cannot be made: a hunt file has lost its shape, or what was asked for is not there."""


def _placeholders(text):
    return sorted(set(PLACEHOLDER.findall(text)))


def _techniques(*texts):
    found = []
    for text in texts:
        for tid in TECHNIQUE_ID.findall(text or ""):
            if tid not in found:
                found.append(tid)
    return found


def sentinel_hunts(text):
    """{id: {title, notes, query, placeholders}} from hunting.kql.

    A hunt starts at its '// --- H-AGT-NNN' line. The comment lines directly under that
    line are its notes; the query is what follows, up to the next hunt. Comment and
    blank lines left at the end belong to whatever comes next in the file, not to the
    query, and are dropped. A comment inside the query is kept: KQL accepts it.

    A header that has gained or lost a dash, or whose id is not three digits, would no
    longer start a hunt: its query would be read as part of the hunt above it and the
    hunt would be gone from the export without a word. Such a line stops the export.
    """
    for number, line in enumerate(text.splitlines(), 1):
        if KQL_HEADER_LIKE.match(line) and not KQL_HEADER.fullmatch(line):
            raise ExportError(f"{KQL_FILE}: line {number} looks like a hunt header and is not written "
                              f"'// --- H-AGT-NNN  title': {line[:60]!r}")
    parts = KQL_HEADER.split(text)
    hunts = {}
    for i in range(1, len(parts), 3):
        hunt_id, header, body = parts[i], parts[i + 1], parts[i + 2]
        if hunt_id in hunts:
            raise ExportError(f"{KQL_FILE}: {hunt_id} appears twice")
        lines = body.splitlines()
        while lines and not lines[0].strip():
            lines.pop(0)
        notes = []
        while lines and lines[0].lstrip().startswith("//"):
            notes.append(re.sub(r"^\s*// ?", "", lines.pop(0)).rstrip())
        while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("//")):
            lines.pop()
        query = "\n".join(line.rstrip() for line in lines)
        if not query.strip():
            raise ExportError(f"{KQL_FILE}: {hunt_id} has no query under its header")
        title = header.strip(" -")
        if not title:
            raise ExportError(f"{KQL_FILE}: {hunt_id} has no title on its header line")
        hunts[hunt_id] = {
            "title": title,
            "notes": "\n".join(notes),
            "query": query,
            "placeholders": _placeholders(query),
        }
    return hunts


def conf_stanzas(text, source=SPL_FILE):
    """[(name, {key: value})]. A value continues while its line ends in a backslash.

    Stricter than Splunk is, because a slip here must not pass. A stanza header that has
    lost a bracket is no header: the keys under it would be read as the stanza above,
    and one hunt's search would be exported under another's id. So a line that is not a
    header, a key, a comment or blank stops the export, and so does a key given twice
    under one name, where Splunk would take the second.
    """
    out, name, keys, key, cont = [], None, {}, None, False
    for number, line in enumerate(text.splitlines(), 1):
        if cont:
            keys[key] += "\n" + line
            cont = line.endswith("\\")
            continue
        if not line.strip() or line.startswith("#"):
            continue
        m = re.match(r"^\[(.+)\]\s*$", line)
        if m:
            if name is not None:
                out.append((name, keys))
            name, keys = m.group(1), {}
            continue
        m = re.match(r"^([A-Za-z_.0-9]+)\s*=\s?(.*)$", line)
        if not m or name is None:
            raise ExportError(f"{source}: line {number} is not a stanza header, a key or a comment: {line[:60]!r}")
        key = m.group(1)
        if key in keys:
            raise ExportError(f"{source}: [{name}] has {key} twice (line {number}); "
                              "a stanza below it may have lost its header")
        keys[key] = m.group(2)
        cont = line.endswith("\\")
    if name is not None:
        out.append((name, keys))
    return out


def splunk_hunts(text):
    """{id: {title, description, earliest, latest, search, placeholders, accelerated_data_models}}
    from splunk-hunting.conf.

    The search is written the way a search bar or the REST API takes it: the backslash
    that continues a line in a .conf file is not part of the search and is removed.
    accelerated_data_models names, in the order the search reads them, the data models it
    reads with tstats summariesonly=true; it is empty for a raw-event search.
    """
    hunts = {}
    for name, keys in conf_stanzas(text):
        m = SPL_STANZA.fullmatch(name)
        if not m:
            raise ExportError(f"{SPL_FILE}: stanza [{name}] is not named 'H-AGT-NNN - title'")
        hunt_id, title = m.group(1), m.group(2)
        if hunt_id in hunts:
            raise ExportError(f"{SPL_FILE}: {hunt_id} appears twice")
        for key in ("description", "search", "dispatch.earliest_time", "dispatch.latest_time"):
            if not keys.get(key, "").strip():
                raise ExportError(f"{SPL_FILE}: [{name}] has no {key}")
        search = "\n".join(re.sub(r"\s*\\$", "", line) for line in keys["search"].split("\n"))
        hunts[hunt_id] = {
            "title": title.strip(),
            "description": keys["description"].strip(),
            "earliest": keys["dispatch.earliest_time"].strip(),
            "latest": keys["dispatch.latest_time"].strip(),
            "search": search,
            "placeholders": _placeholders(search),
            "accelerated_data_models": list(dict.fromkeys(SUMMARIES_ONLY.findall(search))),
        }
    return hunts


def build(repo=REPO, ids=None, platform="both"):
    """The catalogue as a dict. ids narrows it; platform is 'sentinel', 'splunk' or 'both'.

    A hunt written for Sentinel only is left out of a Splunk export. Asked for by id with
    platform 'splunk', it is an error: an empty catalogue would say nothing of why.
    """
    if platform not in PLATFORMS:
        raise ExportError(f"platform is {platform!r}; it must be one of: {', '.join(PLATFORMS)}")
    repo = pathlib.Path(repo)
    sentinel = sentinel_hunts((repo / KQL_FILE).read_text(encoding="ascii"))
    splunk = splunk_hunts((repo / SPL_FILE).read_text(encoding="ascii"))
    orphans = sorted(set(splunk) - set(sentinel))
    if orphans:
        raise ExportError(f"{SPL_FILE} has hunts {KQL_FILE} does not: {', '.join(orphans)}")
    wanted = sorted(sentinel)
    if ids:
        unknown = sorted(set(ids) - set(sentinel))
        if unknown:
            raise ExportError(f"no such hunt: {', '.join(unknown)}")
        sentinel_only = sorted(set(ids) - set(splunk))
        if platform == "splunk" and sentinel_only:
            raise ExportError(f"written for Sentinel only, with no Splunk search to export: {', '.join(sentinel_only)}")
        wanted = sorted(set(ids))
    hunts = []
    for hunt_id in wanted:
        kql, spl = sentinel[hunt_id], splunk.get(hunt_id)
        if platform == "splunk" and spl is None:
            continue
        record = {
            "id": hunt_id,
            "title": spl["title"] if spl else kql["title"],
            "attack_techniques": _techniques(spl["description"] if spl else "", kql["title"], kql["notes"]),
        }
        if platform in ("sentinel", "both"):
            record["sentinel"] = kql
        if platform in ("splunk", "both") and spl is not None:
            record["splunk"] = spl
        hunts.append(record)
    return {
        "pack": "siem_fun agentic-ai-attacks hunts",
        "status": "needs_validation",
        "source_files": {"sentinel": KQL_FILE, "splunk": SPL_FILE},
        "notes": NOTES,
        "count": len(hunts),
        "hunts": hunts,
    }


def listing(catalogue):
    """One line per hunt: id, the sides of it this catalogue holds, title.

    With platform 'both' those are the platforms the hunt is written for. A catalogue
    built for one platform holds that side only, and the line says no more than that.
    """
    lines = []
    for hunt in catalogue["hunts"]:
        platforms = "+".join(p for p in ("sentinel", "splunk") if p in hunt)
        lines.append(f"{hunt['id']}  {platforms:<15}  {hunt['title']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Export the agentic-AI hunts as JSON.")
    parser.add_argument("--repo", default=str(REPO), help="repository root (default: this checkout)")
    parser.add_argument("--id", action="append", dest="ids", metavar="H-AGT-NNN",
                        help="export only this hunt; repeat for several")
    parser.add_argument("--platform", choices=PLATFORMS, default="both",
                        help="which side of each hunt to export (default: both)")
    parser.add_argument("--list", action="store_true", help="print one line per hunt instead of JSON")
    parser.add_argument("-o", "--output", help="write to this file instead of standard output")
    args = parser.parse_args(argv)

    for hunt_id in args.ids or []:
        if not HUNT_ID.fullmatch(hunt_id):
            print(f"error: {hunt_id!r} is not a hunt id (H-AGT-NNN)", file=sys.stderr)
            return 2
    try:
        catalogue = build(args.repo, args.ids, args.platform)
    except (ExportError, OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = listing(catalogue) if args.list else json.dumps(catalogue, indent=2, ensure_ascii=True)
    if args.output:
        try:
            with open(args.output, "w", encoding="ascii", newline="\n") as handle:
                handle.write(text + "\n")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
