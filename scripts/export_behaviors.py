#!/usr/bin/env python3
"""Write every behavior the agentic-AI pack looks for to one portable file, CSV or JSON.

A behavior is one thing the pack can look for, under one id, whatever platforms it is
written for:

- a hunt (H-AGT-NNN), run by hand: examples/agentic-ai-attacks/hunting.kql and
  splunk-hunting.conf;
- a scheduled rule (R-x-AGT-NNN), one record for the Sentinel rule and the Splunk saved
  search of the same id: sentinel-rules.yaml and splunk-savedsearches.conf;
- a Morpheus-native rule (R-x-AGT-NNN-M): splunk-morpheus-native.conf, which reads the
  score sourcetypes of the kj299/Morpheus pipeline and runs only where that pipeline
  feeds Splunk;
- a WAF rule (W-AGT-NNN), as waf/README.md describes it, with the engines whose rule file
  carries it;
- an agent hunt (AAH-NNN) from kj299/Morpheus, which reads your own agents' telemetry
  (prompts, tool calls and results, MCP listings and configurations, the processes, files,
  connections and sign-ins of an agent). These are read from a pinned snapshot of
  Morpheus's catalogue, examples/agentic-ai-attacks/morpheus-agent-hunts.json, which
  names the Morpheus commit it was taken from. Refresh it from a Morpheus checkout with:

      python3 scripts/export_behaviors.py --refresh-morpheus /path/to/Morpheus

The baseline searches the scheduled rules depend on are not behaviors and are not rows;
each rule names the lookups it reads and the baseline that writes each one, and the JSON
carries the baselines in full.

The committed copies, examples/agentic-ai-attacks/behaviors.csv and behaviors.json, are
this script's output, and a test fails when they fall behind the files they are read
from. To refresh them:

    python3 scripts/export_behaviors.py --write

Other uses:

    python3 scripts/export_behaviors.py --format csv -o behaviors.csv
    python3 scripts/export_behaviors.py --kind hunt --kind waf_rule --format json
    python3 scripts/export_behaviors.py --list

Every query is exported as written, placeholders included; nothing here has been run on
live data. Standard library only, like the rest of the tooling here.
"""
import argparse
import csv
import io
import json
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import export_agentic_hunts as hunts_export  # noqa: E402

REPO = hunts_export.REPO
ASSETS = "examples/agentic-ai-attacks"
SENTINEL_RULES = f"{ASSETS}/sentinel-rules.yaml"
SPLUNK_RULES = f"{ASSETS}/splunk-savedsearches.conf"
MORPHEUS_RULES = f"{ASSETS}/splunk-morpheus-native.conf"
WAF_README = f"{ASSETS}/waf/README.md"
WAF_FILES = {
    "modsecurity": (f"{ASSETS}/waf/modsecurity-agentic.conf",),
    "f5": (f"{ASSETS}/waf/f5-irule-agentic.tcl", f"{ASSETS}/waf/f5-data-groups.tmsh"),
    "akamai": (f"{ASSETS}/waf/akamai-custom-rules.json",),
}
MORPHEUS_SNAPSHOT = f"{ASSETS}/morpheus-agent-hunts.json"
MORPHEUS_HUNT_CLI = "examples/agentic_ai_hunting/hunt.py"
MORPHEUS_CATALOG_URL = ("https://github.com/kj299/Morpheus/blob/{commit}/"
                        ".claude/skills/agentic-ai-threat-hunt/references/hunt-catalog.md")
MORPHEUS_HUNT_KEYS = ("id", "title", "hypothesis", "data", "atlas", "attack", "owasp", "severity", "triage",
                      "false_positives", "grading")
# OWASP's Top 10 for LLM Applications of 2025 (genai.owasp.org/llm-top-10, read 2027-01-02), which the agent hunts
# are mapped to. The 2026 list gives the same numbers to other entries: LLM06 is Excessive Agency here and Unbounded
# Consumption there. So every entry is written out with its year, as OWASP writes it.
OWASP_2025 = {"LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
              "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
              "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
              "LLM10": "Unbounded Consumption"}
OUT_CSV = f"{ASSETS}/behaviors.csv"
OUT_JSON = f"{ASSETS}/behaviors.json"

KINDS = ("hunt", "rule", "morpheus_rule", "waf_rule", "agent_hunt")
FORMATS = ("csv", "json")
RULE_ID = re.compile(r"R-[A-Z]-AGT-\d{3}")
RULE_STANZA = re.compile(r"(R-[A-Z]-AGT-\d{3})(-M)? - (.+)")
BASELINE_STANZA = re.compile(r"AGT baseline - (.+)")
WAF_ID = re.compile(r"W-AGT-\d{3}")
LOOKUP_READ = re.compile(r"\b(?:input)?lookup\s+([A-Za-z0-9_]+\.csv)\b")
LOOKUP_WRITE = re.compile(r"\boutputlookup\s+(?:append=\w+\s+)?([A-Za-z0-9_]+\.csv)\b")
RISK_SCORE = re.compile(r"\brisk_score\s*=\s*(\d+)")

# The log sources a behavior needs, named so that an institution on any SIEM can tell whether it
# collects them. Each is recognised from what a query reads: a Splunk CIM data model, a sourcetype
# or index placeholder, a Microsoft Sentinel table or ASIM parser. The order here is the order in
# which they are listed. A query that reads nothing on this list is an export error, and so is one
# that reads a placeholder table, an ASIM parser, a placeholder index, a sourcetype or a data model
# that is not on it, whatever else it reads. Two hunts read a placeholder table no entry held: one
# went out without that log, and the other had it from its Splunk search alone. A catalogued
# Sentinel table is held to this list by a test, because the export does not read the catalogue.
DATA_SOURCES = (
    ("web access logs (web server, reverse proxy, load balancer or WAF)",
     (r"datamodel=Web\.", r"<WAF_INDEX>", r"<NETSCALER_", r"netscaler"),
     ("_Im_WebSession",)),
    ("authentication logs (sign-in successes and failures)",
     (r"datamodel=Authentication\.",), ("_Im_Authentication", "SigninLogs", "AADNonInteractiveUserSignInLogs")),
    ("workload identity sign-ins (service principals)",
     (r"<AAD_SP_SIGNIN_SOURCETYPE>",), ("AADServicePrincipalSignInLogs",)),
    ("identity provider audit logs (directory and application changes)",
     (r"<AAD_AUDIT_SOURCETYPE>", r"<AAD_SIGNIN_SOURCETYPE>", r"sourcetype=\*aad\*", r"<AAD_INDEX>"),
     ("AuditLogs",)),
    ("Microsoft Graph activity logs", (r"<GRAPH_ACTIVITY_SOURCETYPE>",), ("MicrosoftGraphActivityLogs",)),
    ("Windows Security event log (domain controllers and servers)",
     (r"sourcetype=XmlWinEventLog\b(?!:)", r"<WINDOWS_INDEX>"), ("SecurityEvent",)),
    ("endpoint process events (EDR or Sysmon)",
     (r"datamodel=Endpoint\.Processes", r"Sysmon/Operational", r"<EDR_INDEX>"), ("DeviceProcessEvents",)),
    ("endpoint file events (EDR or Sysmon)", (r"datamodel=Endpoint\.Filesystem",),
     ("DeviceFileEvents", "AppServiceFileAuditLogs")),
    ("endpoint registry events", (r"datamodel=Endpoint\.Registry",), ("DeviceRegistryEvents",)),
    ("endpoint module loads", (), ("DeviceImageLoadEvents",)),
    ("endpoint inventory (device and network adapter details)", (), ("DeviceInfo", "DeviceNetworkInfo")),
    ("forward proxy logs that record request headers", (), ("<PROXY_HEADERS_TABLE>",)),
    ("network and firewall logs (connections, firewall audit events, CEF, NDR or EDR network events)",
     (r"datamodel=Network_Traffic\.", r"<FIREWALL_INDEX>", r"sourcetype=cp_log"),
     ("_Im_NetworkSession", "DeviceNetworkEvents", "AZFWApplicationRule", "AZFWNetworkRule", "CommonSecurityLog")),
    ("DNS query logs", (r"datamodel=Network_Resolution\.",), ()),
    ("TLS client fingerprints (JA4 from Zeek, NDR or a TLS-inspecting proxy)", (r"<TLS_INDEX>",),
     ("<TLS_LOG_TABLE>",)),
    ("AWS CloudTrail", (r"aws:cloudtrail", r"<AWS_INDEX>"), ("AWSCloudTrail",)),
    ("AWS GuardDuty findings", (r"aws:cloudwatch:guardduty",), ("AWSGuardDuty",)),
    ("Azure activity log (control plane)", (r"<AZURE_ACTIVITY_SOURCETYPE>",), ("AzureActivity",)),
    ("Azure resource logs (App Service, Storage, AI services, Azure Firewall)",
     (r"<AZURE_RESOURCE_LOG_SOURCETYPE>", r"sourcetype=\*azure\*"),
     ("AzureDiagnostics", "StorageBlobLogs", "AppServiceAuditLogs")),
    ("Azure Key Vault audit logs", (), ("AZKVAuditLogs",)),
    ("Microsoft 365 audit log (Exchange, SharePoint, Teams activity)", (), ("OfficeActivity",)),
    ("Kubernetes API server audit logs", (r"<K8S_AUDIT_SOURCETYPE>", r"<K8S_INDEX>"), ("AKSAudit", "AKSAuditAdmin")),
    ("Azure DevOps audit log", (), ("AzureDevOpsAuditing",)),
    ("database query logs", (r"<MYSQL_",), ()),
    ("FTP and SFTP server logs (syslog)", (r"<FTP_INDEX>",), ()),
    ("Linux syslog", (), ("Syslog",)),
    ("help-desk application logs (Zammad)", (r"<ZAMMAD_",), ("<ZAMMAD_TABLE>",)),
    ("Morpheus behavioral pipeline scores (kj299/Morpheus)", (r"morpheus:score:", r"index=behavior_(?:events|risk)"), ()),
    ("this pack's own rule findings (the risk index the rules write)", (r"(?<!collect )index=<RISK_INDEX>",), ()),
)

# What each Morpheus telemetry type is, named as a log source. Shared names are used where the
# record is the same thing a SIEM collects (an agent's processes are process events), so one
# filter on data_sources finds every behavior a source feeds. A type not listed here stops the
# export rather than leave a hunt's needs unstated.
AGENT_TELEMETRY = {
    "prompt": "agent prompts (the person's turns, as the agent logs them)",
    "model_output": "agent model output (what the agent says or writes)",
    "tool_call": "agent tool calls (tool name and arguments, from the agent or an MCP transcript)",
    "tool_result": "agent tool results (what tools returned to the model)",
    "document": "content an agent retrieved (fetched pages, documents, MCP resources and prompts)",
    "tool_manifest": "MCP tool listings (tools/list, prompts/list, resources/list and initialize results)",
    "config": "agent and MCP configuration files (.mcp.json, claude_desktop_config.json, agent settings, tasks.json, "
              "and rule, instruction and skill files)",
    "process": "endpoint process events (EDR or Sysmon)",
    "file": "endpoint file events (EDR or Sysmon)",
    "network": "network and firewall logs (connections, firewall audit events, CEF, NDR or EDR network events)",
    "auth": "agent identity sign-ins (tokens and service accounts an agent uses)",
}

CSV_COLUMNS = (
    "id", "kind", "title", "description", "data_sources", "attack_techniques", "platforms",
    "severity", "risk_score", "placeholders", "lookups", "baselines", "sentinel_query", "sentinel_frequency",
    "sentinel_period", "splunk_search", "splunk_earliest", "splunk_latest", "splunk_schedule",
    "waf_engines", "waf_where", "waf_threshold", "evidence", "false_positive_risk",
    "atlas", "owasp_llm", "triage", "grading", "source_files",
)

NOTES = [
    "Status: needs_validation. No hunt or rule here has been run on live data. A threshold is the "
    "source's figure where the description says so and a starting value otherwise: tune it.",
    "Replace every placeholder (<LIKE_THIS>) before running. A query with one left in does not run.",
    "Hunts are run by hand: none is scheduled and none writes anything. Rules are scheduled detections; "
    "the Splunk rules write to a risk index you name (<RISK_INDEX>).",
    "Run a Splunk search with its splunk_earliest and splunk_latest as the time window. "
    "A Sentinel query carries its time bound inside the query; a Sentinel rule also runs every "
    "sentinel_frequency over sentinel_period.",
    "A Splunk rule that reads a lookup needs it first: lookups names each, and baselines names the "
    "baseline search that writes it. A lookup no baseline writes ships in examples/agentic-ai-attacks/lookups/ "
    "or is yours to fill (see that folder's README).",
    "Morpheus-native rules (kind morpheus_rule) read the score sourcetypes of the kj299/Morpheus pipeline "
    "and run only where that pipeline feeds Splunk.",
    "Agent hunts (kind agent_hunt) come from kj299/Morpheus and read your own agents' telemetry, not the "
    "logs of an attacker's agent. Morpheus runs them with examples/agentic_ai_hunting/hunt.py over JSON lines "
    "in its telemetry schema, the session logs Claude Code and Codex CLI keep, and Microsoft Defender XDR or "
    "Elastic Common Schema exports; elsewhere, rebuild each from its description (the hypothesis), data_sources and "
    "grading. They are taken from the Morpheus commit named in the catalogue's morpheus field, and their text is "
    "Morpheus's, under the Apache License 2.0.",
    "A WAF rule is described here, not shipped: the rule itself is in the engine files under "
    "examples/agentic-ai-attacks/waf/ named in waf_engines. Run it log-only for a week before it denies.",
]


class ExportError(hunts_export.ExportError):
    """A source file has lost its shape, or what was asked for is not there."""


def _techniques(*texts):
    return hunts_export._techniques(*texts)


def _unique(items):
    return list(dict.fromkeys(item for item in items if item))


def sentinel_rules(text):
    """{id: {name, description, severity, tactics, techniques, frequency, period, query, placeholders}}.

    The file is one YAML document per rule, in the Azure-Sentinel repository's shape. Only
    the keys read here are parsed, by their column-0 lines, so no YAML library is needed:
    a single-quoted description (folded as YAML folds it), two lists and a literal query block.
    """
    rules = {}
    for doc in re.split(r"^---$", text, flags=re.M)[1:]:
        lines = doc.strip("\n").splitlines()
        top = {}
        index = 0
        while index < len(lines):
            line = lines[index]
            m = re.match(r"^([A-Za-z]+):\s?(.*)$", line)
            index += 1
            if not m:
                continue
            key, rest = m.group(1), m.group(2)
            block = []
            while index < len(lines) and not re.match(r"^[A-Za-z]+:", lines[index]):
                block.append(lines[index])
                index += 1
            top[key] = (rest, block)
        name = top.get("name", ("", []))[0].strip()
        m = re.match(r"^(R-[A-Z]-AGT-\d{3})\s+(.+)$", name)
        if not m:
            raise ExportError(f"{SENTINEL_RULES}: a rule's name does not start with its id: {name[:60]!r}")
        rule_id = m.group(1)
        if rule_id in rules:
            raise ExportError(f"{SENTINEL_RULES}: {rule_id} appears twice")
        rest, block = top.get("description", ("", []))
        raw = " ".join([rest.strip()] + [b.strip() for b in block])
        if not (raw.startswith("'") and raw.endswith("'") and len(raw) > 1):
            raise ExportError(f"{SENTINEL_RULES}: {rule_id}'s description is not a single-quoted string")
        description = raw[1:-1].replace("''", "'")
        rest, block = top.get("query", ("", []))
        if rest.strip() != "|" or not block:
            raise ExportError(f"{SENTINEL_RULES}: {rule_id}'s query is not a literal block (query: |)")
        query = "\n".join(b[2:] if b.startswith("  ") else b for b in block).rstrip()

        def listed(key):
            return [b[2:].strip() for b in top.get(key, ("", []))[1] if b.startswith("- ")]

        rules[rule_id] = {
            "name": m.group(2).strip(),
            "description": description,
            "severity": top.get("severity", ("", []))[0].strip(),
            "tactics": listed("tactics"),
            "techniques": listed("relevantTechniques"),
            "frequency": top.get("queryFrequency", ("", []))[0].strip(),
            "period": top.get("queryPeriod", ("", []))[0].strip(),
            "query": query,
            "placeholders": hunts_export._placeholders(query),
        }
    return rules


def _splunk_search(keys):
    return "\n".join(re.sub(r"\s*\\$", "", line) for line in keys["search"].split("\n"))


def splunk_rules(text, source, suffix):
    """({id: rule}, {name: baseline}) from a savedsearches.conf of the pack.

    A rule's stanza is 'R-x-AGT-NNN - title', with '-M' after the id in the Morpheus file;
    a baseline's is 'AGT baseline - title'. Any other stanza stops the export, because a
    stanza that lost its name would otherwise drop out of the list without a word.
    """
    rules, baselines = {}, {}
    for name, keys in hunts_export.conf_stanzas(text, source=source):
        for key in ("description", "search"):
            if not keys.get(key, "").strip():
                raise ExportError(f"{source}: [{name}] has no {key}")
        search = _splunk_search(keys)
        # A search is bounded by its stanza's dispatch times, or by an earliest= of its own (the
        # baselines and R-P-AGT-010); one with neither would run over all time.
        inline = re.search(r"\bearliest=(\S+)", search)
        earliest = keys.get("dispatch.earliest_time", "").strip() or (inline.group(1) if inline else "")
        if not earliest:
            raise ExportError(f"{source}: [{name}] has no dispatch.earliest_time and no earliest= in its search")
        common = {
            "description": keys["description"].strip(),
            "earliest": earliest,
            "latest": keys.get("dispatch.latest_time", "").strip() or "now",
            "schedule": keys.get("cron_schedule", "").strip(),
            "search": search,
            "placeholders": hunts_export._placeholders(search),
            "lookups_read": _unique(LOOKUP_READ.findall(search)),
            "lookups_written": _unique(LOOKUP_WRITE.findall(search)),
        }
        m = RULE_STANZA.fullmatch(name)
        b = BASELINE_STANZA.fullmatch(name)
        if m and bool(m.group(2)) == bool(suffix):
            rule_id = m.group(1) + (m.group(2) or "")
            if rule_id in rules:
                raise ExportError(f"{source}: {rule_id} appears twice")
            score = RISK_SCORE.search(search)
            rules[rule_id] = dict(common, title=m.group(3).strip(), risk_score=score.group(1) if score else "")
        elif b and not suffix:
            baselines[name] = dict(common, title=b.group(1).strip())
        else:
            raise ExportError(f"{source}: stanza [{name}] is neither a rule nor a baseline of this file")
    return rules, baselines


def _cells(line):
    """The cells of a markdown table row; a pipe escaped as '\\|' stays inside its cell."""
    cells = re.split(r"(?<!\\)\|", line.strip())[1:-1]
    return [cell.strip().replace("\\|", "|") for cell in cells]


def waf_rules(text, engine_texts):
    """{id: rule} from waf/README.md: the rows of its two rule tables and its W-AGT bullets.

    A table is read by its header, so a column moved or renamed stops the export rather
    than filing evidence under false-positive risk. W-AGT-008 has two rows, one per shape;
    they become one record. Each record names the engines whose rule file carries its id
    (W-AGT-021 counts W-AGT-021a and the other lettered parts of it).
    """
    rules, header = {}, None
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("| Rule |"):
            header = [cell.lower() for cell in _cells(line)]
            if header not in (["rule", "matches", "where", "evidence", "false-positive risk"],
                              ["rule", "control", "starting threshold", "evidence"]):
                raise ExportError(f"{WAF_README}: line {number}: a rule table's columns are not the ones "
                                  f"this export reads: {header}")
            continue
        if not line.startswith("|"):
            header = None if not line.strip() else header
            continue
        if header is None or not line.startswith("| W-AGT-"):
            continue
        row = dict(zip(header, _cells(line)))
        m = re.match(r"^(W-AGT-\d{3})(.*)$", row["rule"])
        rule_id, extra = m.group(1), m.group(2).strip()
        matches = row.get("matches") or row.get("control")
        if row.get("starting threshold"):
            threshold = row["starting threshold"]
            matches = f"{matches.rstrip('.')}. Starting threshold: {threshold[:1].lower()}{threshold[1:]}."
        if extra:
            matches = f"{extra}: {matches}"
        rule = rules.setdefault(rule_id, {"matches": [], "where": [], "threshold": "", "evidence": [],
                                          "false_positive_risk": []})
        rule["matches"].append(matches)
        rule["where"].append(row.get("where", ""))
        rule["threshold"] = row.get("starting threshold", rule["threshold"])
        rule["evidence"].append(row["evidence"])
        rule["false_positive_risk"].append(row.get("false-positive risk", ""))
    for m in re.finditer(r"^- \*\*(W-AGT-\d{3})\*\*: (.+?)(?=^- |^\S|\Z)", text, flags=re.M | re.S):
        rule_id = m.group(1)
        if rule_id in rules:
            raise ExportError(f"{WAF_README}: {rule_id} is both a table row and a bullet")
        body = " ".join(m.group(2).split())
        body = body[:1].upper() + body[1:]
        evidence = ""
        split = re.search(r"\bEvidence, stated plainly: ", body)
        if split:
            body, evidence = body[:split.start()].strip(), body[split.end():].strip()
        rules[rule_id] = {"matches": [body], "where": ["Path"], "threshold": "", "evidence": [evidence],
                          "false_positive_risk": [""]}
    out = {}
    for rule_id in sorted(rules):
        rule = rules[rule_id]
        pattern = re.compile(re.escape(rule_id) + r"[a-z]?\b")
        engines = [engine for engine, texts in engine_texts.items() if any(pattern.search(t) for t in texts)]
        if not engines:
            raise ExportError(f"{WAF_README}: {rule_id} is described but no engine file carries it")
        out[rule_id] = {
            "matches": "\n".join(rule["matches"]),
            "where": ", ".join(_unique(w.strip() for cell in rule["where"] for w in cell.split(","))),
            "threshold": rule["threshold"],
            "evidence": "\n".join(_unique(rule["evidence"])),
            "false_positive_risk": "\n".join(_unique(rule["false_positive_risk"])),
            "engines": engines,
        }
    for engine, texts in engine_texts.items():
        for t in texts:
            for found in set(WAF_ID.findall(t)) - set(out):
                raise ExportError(f"a {engine} rule file carries {found}, which {WAF_README} does not describe")
    return out


KQL_STAND_IN = re.compile(r"\b_Im_[A-Za-z]+|<[A-Z][A-Z0-9_]*_TABLE>")
SPL_STAND_IN = re.compile(r"\bindex=<[A-Z][A-Z0-9_]*>|\bsourcetype=[^\s()\\]+|\bdatamodel=[A-Za-z_]+(?:\.[A-Za-z_]+)?")
# An index that holds several of the logs above. It names none of them; the sourcetype beside it does.
SHARED_INDEXES = ("index=<AZURE_INDEX>",)


def unnamed_sources(splunk_search="", kql_query=""):
    """What a behavior's queries read that no entry of DATA_SOURCES recognises, as written."""
    kql_names = {name for _, _, names in DATA_SOURCES for name in names}
    spl_patterns = [p for _, patterns, _ in DATA_SOURCES for p in patterns]
    return _unique([x for x in KQL_STAND_IN.findall(kql_query) if x not in kql_names]
                   + [x for x in SPL_STAND_IN.findall(splunk_search)
                      if x not in SHARED_INDEXES and not any(re.search(p, x) for p in spl_patterns)])


def data_sources(splunk_search="", kql_query=""):
    """The DATA_SOURCES a behavior's queries read, in DATA_SOURCES order."""
    from grade_golden_output import kql_tables
    tables = kql_tables(kql_query) if kql_query else set()
    tables |= set(KQL_STAND_IN.findall(kql_query))
    found = []
    for name, spl_patterns, kql_names in DATA_SOURCES:
        if any(re.search(p, splunk_search) for p in spl_patterns) or tables & set(kql_names):
            found.append(name)
    return found


def _short_title(text, limit=90):
    """A WAF rule's title: its description up to the first colon or full stop, or its first words."""
    first = text.split("\n")[0]
    m = re.match(r"^(.{8,%d}?)(?::\s|\.\s|$)" % limit, first)
    title = m.group(1) if m else first[:limit].rsplit(" ", 1)[0] + " ..."
    return title[:1].upper() + title[1:]


def morpheus_snapshot(text):
    """{"source": {...}, "hunts": [...]} from the snapshot file, its shape checked.

    A snapshot that lost a hunt's field, names no commit, or holds a telemetry type this
    export cannot name stops the export.
    """
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ExportError(f"{MORPHEUS_SNAPSHOT} is not JSON: {exc}") from None
    source = data.get("source") if isinstance(data, dict) else None
    hunts = data.get("hunts") if isinstance(data, dict) else None
    if not isinstance(source, dict) or not re.fullmatch(r"[0-9a-f]{40}", str(source.get("commit", ""))):
        raise ExportError(f"{MORPHEUS_SNAPSHOT} does not name the Morpheus commit it was taken from")
    if not isinstance(hunts, list) or not hunts:
        raise ExportError(f"{MORPHEUS_SNAPSHOT} holds no hunts")
    seen = set()
    for hunt in hunts:
        if not isinstance(hunt, dict) or tuple(hunt) != MORPHEUS_HUNT_KEYS:
            raise ExportError(f"{MORPHEUS_SNAPSHOT}: a hunt does not have the fields {', '.join(MORPHEUS_HUNT_KEYS)}")
        if not re.fullmatch(r"AAH-\d{3}", hunt["id"]) or hunt["id"] in seen:
            raise ExportError(f"{MORPHEUS_SNAPSHOT}: hunt id {hunt['id']!r} is malformed or appears twice")
        seen.add(hunt["id"])
        unknown = [t for t in hunt["data"] if t not in AGENT_TELEMETRY]
        if not hunt["data"] or unknown:
            raise ExportError(f"{MORPHEUS_SNAPSHOT}: {hunt['id']} needs telemetry this export cannot name: "
                              f"{', '.join(unknown) or 'none listed'}; add it to AGENT_TELEMETRY")
    return data


def morpheus_from_checkout(path):
    """The snapshot, made by running a Morpheus checkout's own hunt.py: its list, then each hunt."""
    path = pathlib.Path(path).resolve()
    cli = path / MORPHEUS_HUNT_CLI
    if not cli.is_file():
        raise ExportError(f"{path} is not a Morpheus checkout: {MORPHEUS_HUNT_CLI} is not there")

    def run(*args):
        done = subprocess.run([sys.executable, "-I", str(cli), *args], cwd=cli.parent, capture_output=True,
                              text=True, encoding="utf-8", check=False)
        if done.returncode:
            raise ExportError(f"hunt.py {' '.join(args)} exited {done.returncode}: {done.stderr.strip()[:200]}")
        return json.loads(done.stdout)

    commit = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=False).stdout.strip()
    ids = [h["id"] for h in run("catalog")["hunts"]]
    hunts = [{k: run("catalog", "--hunt", hunt_id)[k] for k in MORPHEUS_HUNT_KEYS} for hunt_id in ids]
    snapshot = {
        "source": {
            "repository": "kj299/Morpheus",
            "commit": commit,
            "module": "python/morpheus/morpheus/utils/agentic_hunt/catalog.py",
            "made_with": "python3 scripts/export_behaviors.py --refresh-morpheus <Morpheus checkout>, which runs "
                         f"{MORPHEUS_HUNT_CLI} catalog and catalog --hunt <id> there",
        },
        "hunts": hunts,
    }
    text = json.dumps(snapshot, indent=2, ensure_ascii=True) + "\n"
    morpheus_snapshot(text)
    if any(ord(c) > 126 for c in json.dumps(snapshot, ensure_ascii=False)):
        raise ExportError("the Morpheus catalogue holds characters outside printable ASCII")
    return text


def owasp_entry(entry):
    """An OWASP entry with the year of its list: `LLM06:2025 Excessive Agency`. One that carries its year stays as
    it is. One that does not gets 2025 only where its number and its name are that list's own."""
    if re.fullmatch(r"LLM\d\d:20\d\d \S.*", entry):
        return entry
    number, _, name = entry.partition(" ")
    if OWASP_2025.get(number) != name:
        raise ExportError(f"{MORPHEUS_SNAPSHOT}: {entry!r} names no year and is not an entry of OWASP's 2025 list, "
                          "so a reader cannot tell which list it is from")
    return f"{number}:2025 {name}"


def _read(repo, rel):
    return (repo / rel).read_text(encoding="ascii")


def _waf_rule_text(repo, rel):
    """The part of a WAF rule file that carries rules. The Akamai file is JSON whose notes also name
    the rules it does not ship, so only the names of its rules and policies count."""
    text = _read(repo, rel)
    if not rel.endswith(".json"):
        return text
    doc = json.loads(text)
    return "\n".join([entry["rule"]["name"] for entry in doc["customRules"]]
                     + [entry["policy"]["name"] for entry in doc["ratePolicies"]])


def build(repo=REPO, kinds=None):
    """The catalogue as a dict, every behavior one record, in id order within each kind."""
    repo = pathlib.Path(repo)
    kinds = list(kinds or KINDS)
    for kind in kinds:
        if kind not in KINDS:
            raise ExportError(f"kind is {kind!r}; it must be one of: {', '.join(KINDS)}")
    hunts = hunts_export.build(repo)["hunts"]
    sentinel = sentinel_rules(_read(repo, SENTINEL_RULES))
    splunk, baselines = splunk_rules(_read(repo, SPLUNK_RULES), SPLUNK_RULES, suffix=False)
    morpheus, _ = splunk_rules(_read(repo, MORPHEUS_RULES), MORPHEUS_RULES, suffix=True)
    orphans = sorted(set(sentinel) - set(splunk))
    if orphans:
        raise ExportError(f"{SENTINEL_RULES} has rules {SPLUNK_RULES} does not: {', '.join(orphans)}")
    engine_texts = {e: [_waf_rule_text(repo, f) for f in files] for e, files in WAF_FILES.items()}
    waf = waf_rules(_read(repo, WAF_README), engine_texts)

    writers = {}
    for name, base in baselines.items():
        for lookup in base["lookups_written"]:
            writers.setdefault(lookup, []).append(name)

    def needs(search_record):
        lookups = [x for x in search_record["lookups_read"] if x not in search_record["lookups_written"]]
        return lookups, _unique(w for x in lookups for w in writers.get(x, []))

    records = []
    if "hunt" in kinds:
        for hunt in hunts:
            kql, spl = hunt["sentinel"], hunt.get("splunk")
            record = {
                "id": hunt["id"], "kind": "hunt", "title": hunt["title"],
                "platforms": ["sentinel"] + (["splunk"] if spl else []),
                "attack_techniques": hunt["attack_techniques"],
                "description": spl["description"] if spl else " ".join(kql["notes"].split()),
                "source_files": [hunts_export.KQL_FILE] + ([hunts_export.SPL_FILE] if spl else []),
                "sentinel": {"query": kql["query"], "notes": kql["notes"], "placeholders": kql["placeholders"]},
            }
            if spl:
                lookups, needed = needs(dict(spl, lookups_read=_unique(LOOKUP_READ.findall(spl["search"])),
                                             lookups_written=[]))
                record["splunk"] = {
                    "search": spl["search"], "earliest": spl["earliest"], "latest": spl["latest"],
                    "placeholders": spl["placeholders"], "accelerated_data_models": spl["accelerated_data_models"],
                    "lookups": lookups, "baselines": needed,
                }
            records.append(record)
    if "rule" in kinds:
        for rule_id in sorted(splunk):
            spl, kql = splunk[rule_id], sentinel.get(rule_id)
            lookups, needed = needs(spl)
            record = {
                "id": rule_id, "kind": "rule", "title": spl["title"],
                "platforms": (["sentinel"] if kql else []) + ["splunk"],
                "attack_techniques": _unique((kql["techniques"] if kql else []) + _techniques(spl["description"])),
                "description": spl["description"],
                "source_files": ([SENTINEL_RULES] if kql else []) + [SPLUNK_RULES],
            }
            if kql:
                record["sentinel"] = {k: kql[k] for k in ("description", "severity", "tactics", "frequency",
                                                         "period", "query", "placeholders")}
            record["splunk"] = {"search": spl["search"], "earliest": spl["earliest"], "latest": spl["latest"],
                                "schedule": spl["schedule"], "risk_score": spl["risk_score"],
                                "placeholders": spl["placeholders"], "lookups": lookups, "baselines": needed}
            records.append(record)
    if "morpheus_rule" in kinds:
        for rule_id in sorted(morpheus):
            spl = morpheus[rule_id]
            lookups, needed = needs(spl)
            records.append({
                "id": rule_id, "kind": "morpheus_rule", "title": spl["title"], "platforms": ["splunk"],
                "attack_techniques": _techniques(spl["description"]), "description": spl["description"],
                "source_files": [MORPHEUS_RULES],
                "splunk": {"search": spl["search"], "earliest": spl["earliest"], "latest": spl["latest"],
                           "schedule": spl["schedule"], "risk_score": spl["risk_score"],
                           "placeholders": spl["placeholders"], "lookups": lookups, "baselines": needed},
            })
    if "waf_rule" in kinds:
        for rule_id, rule in waf.items():
            records.append({
                "id": rule_id, "kind": "waf_rule", "title": _short_title(rule["matches"]),
                "platforms": rule["engines"], "attack_techniques": _techniques(rule["matches"], rule["evidence"]),
                "description": rule["matches"],
                "source_files": [WAF_README] + [f for e in rule["engines"] for f in WAF_FILES[e]],
                "waf": {k: rule[k] for k in ("where", "threshold", "evidence", "false_positive_risk", "engines")},
            })
    morpheus_source = None
    if "agent_hunt" in kinds:
        snapshot = morpheus_snapshot(_read(repo, MORPHEUS_SNAPSHOT))
        morpheus_source = dict(snapshot["source"], catalog=MORPHEUS_CATALOG_URL.format(commit=snapshot["source"]["commit"]))
        for hunt in snapshot["hunts"]:
            records.append({
                "id": hunt["id"], "kind": "agent_hunt", "title": hunt["title"], "platforms": ["morpheus"],
                "attack_techniques": _unique(_techniques(*hunt["attack"])),
                "description": hunt["hypothesis"],
                "data_sources": _unique(AGENT_TELEMETRY[t] for t in hunt["data"]),
                "source_files": [MORPHEUS_SNAPSHOT, morpheus_source["catalog"]],
                "agent_hunt": {k: hunt[k] for k in ("severity", "data", "atlas", "attack", "owasp", "triage",
                                                    "false_positives", "grading")}
                              | {"owasp": [owasp_entry(entry) for entry in hunt["owasp"]]},
            })
    for r in records:
        if r["kind"] == "agent_hunt":
            continue
        if r["kind"] == "waf_rule":
            r["data_sources"] = ["HTTP requests, inline at a WAF or reverse proxy"]
            continue
        queries = (r.get("splunk", {}).get("search", ""), r.get("sentinel", {}).get("query", ""))
        r["data_sources"] = data_sources(*queries)
        if not r["data_sources"]:
            raise ExportError(f"{r['id']} reads no log source this export can name: add it to DATA_SOURCES")
        unnamed = unnamed_sources(*queries)
        if unnamed:
            raise ExportError(f"{r['id']} reads {', '.join(unnamed)}, which no log source this export can name holds: "
                              "add it to DATA_SOURCES")
    records = [{k: r[k] for k in ("id", "kind", "title", "description", "data_sources", "attack_techniques",
                                  "platforms", "source_files")} | {k: v for k, v in r.items() if k in
                                  ("sentinel", "splunk", "waf", "agent_hunt")} for r in records]
    counts = {kind: sum(1 for r in records if r["kind"] == kind) for kind in kinds}
    catalogue = {
        "pack": "siem_fun agentic-ai-attacks behaviors",
        "status": "needs_validation",
        "notes": NOTES,
        "count": len(records),
        "counts": counts,
        "behaviors": records,
    }
    if morpheus_source:
        catalogue["morpheus"] = morpheus_source
    if "rule" in kinds:
        catalogue["baselines"] = [
            {"name": name, "title": b["title"], "description": b["description"], "search": b["search"],
             "earliest": b["earliest"], "latest": b["latest"], "schedule": b["schedule"],
             "placeholders": b["placeholders"], "writes": b["lookups_written"]}
            for name, b in baselines.items()
        ]
    return catalogue


def to_csv(catalogue):
    """One row per behavior. Multi-valued cells are joined with '; ', so no value may hold that separator.

    A query keeps its line breaks, and an agent hunt's triage steps and benign causes are one per line.
    """
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for r in catalogue["behaviors"]:
        kql, spl, waf, agent = r.get("sentinel", {}), r.get("splunk", {}), r.get("waf", {}), r.get("agent_hunt", {})
        writer.writerow({
            "id": r["id"], "kind": r["kind"], "title": r["title"],
            "platforms": "; ".join(r["platforms"]),
            "attack_techniques": "; ".join(r["attack_techniques"]),
            "severity": kql.get("severity", "") or agent.get("severity", ""), "risk_score": spl.get("risk_score", ""),
            "description": r["description"], "data_sources": "; ".join(r["data_sources"]),
            "placeholders": "; ".join(_unique(kql.get("placeholders", []) + spl.get("placeholders", []))),
            "lookups": "; ".join(spl.get("lookups", [])), "baselines": "; ".join(spl.get("baselines", [])),
            "sentinel_query": kql.get("query", ""), "sentinel_frequency": kql.get("frequency", ""),
            "sentinel_period": kql.get("period", ""),
            "splunk_search": spl.get("search", ""), "splunk_earliest": spl.get("earliest", ""),
            "splunk_latest": spl.get("latest", ""), "splunk_schedule": spl.get("schedule", ""),
            "waf_engines": "; ".join(waf.get("engines", [])), "waf_where": waf.get("where", ""),
            "waf_threshold": waf.get("threshold", ""), "evidence": waf.get("evidence", ""),
            "false_positive_risk": waf.get("false_positive_risk", "") or "\n".join(agent.get("false_positives", [])),
            "atlas": "; ".join(agent.get("atlas", [])), "owasp_llm": "; ".join(agent.get("owasp", [])),
            "triage": "\n".join(agent.get("triage", [])), "grading": agent.get("grading", ""),
            "source_files": "; ".join(r["source_files"]),
        })
    return out.getvalue()


def render(catalogue, fmt):
    if fmt == "csv":
        return to_csv(catalogue)
    return json.dumps(catalogue, indent=2, ensure_ascii=True) + "\n"


def listing(catalogue):
    return "\n".join(f"{r['id']:<15} {r['kind']:<14} {'+'.join(r['platforms']):<26} {r['title']}"
                     for r in catalogue["behaviors"])


def _write(path, text):
    with open(path, "w", encoding="ascii", newline="\n") as handle:
        handle.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Export every behavior of the agentic-AI pack as CSV or JSON.")
    parser.add_argument("--repo", default=str(REPO), help="repository root (default: this checkout)")
    parser.add_argument("--kind", action="append", dest="kinds", choices=KINDS,
                        help="export only this kind; repeat for several (default: all)")
    parser.add_argument("--format", choices=FORMATS, default="json")
    parser.add_argument("--list", action="store_true", help="print one line per behavior")
    parser.add_argument("-o", "--output", help="write to this file instead of standard output")
    parser.add_argument("--write", action="store_true",
                        help=f"refresh the committed {OUT_CSV} and {OUT_JSON} (all kinds)")
    parser.add_argument("--refresh-morpheus", metavar="MORPHEUS_CHECKOUT",
                        help=f"rewrite {MORPHEUS_SNAPSHOT} from that checkout's hunt.py, then do what --write does")
    args = parser.parse_args(argv)
    if args.refresh_morpheus is not None:
        try:
            text = morpheus_from_checkout(args.refresh_morpheus)
            _write(pathlib.Path(args.repo) / MORPHEUS_SNAPSHOT, text)
        except (ExportError, OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        args.write = True
    try:
        catalogue = build(args.repo, None if args.write else args.kinds)
    except (ExportError, OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.write:
            repo = pathlib.Path(args.repo)
            _write(repo / OUT_CSV, render(catalogue, "csv"))
            _write(repo / OUT_JSON, render(catalogue, "json"))
            print(f"wrote {catalogue['count']} behaviors to {OUT_CSV} and {OUT_JSON}")
            return 0
        text = listing(catalogue) + "\n" if args.list else render(catalogue, args.format)
        if args.output:
            _write(args.output, text)
        else:
            sys.stdout.write(text)
    except OSError as exc:
        print(f"error: cannot write: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
