# siem_fun

`siem_fun` is a skill pack that makes a language model produce Splunk SPL and
Microsoft Sentinel KQL that runs correctly in *your* environment -- and that
refuses to guess when it cannot.

## The problem it exists to solve

A model asked for a SIEM query will produce something plausible. The danger is
that in SPL and KQL, plausible-but-wrong usually fails **silently**: a
sourcetype that does not exist, a Sentinel table with the wrong casing
(`SignInLogs` for `SigninLogs`), an unquoted boolean in `| where`, or a Cisco
message ID mislabelled as an ACL deny all return an empty or wrong result set
with no error. The analyst sees "no matches" and concludes the threat is absent.

This pack is built around two commitments that address that directly:

1. **Never invent an identifier.** Every sourcetype and Sentinel table name in
   the reference documents is real and vendor-defined. Index names are the
   deliberate exception: they are customer-defined, so the `index=firewall` and
   `index=proxy` in the examples are placeholders for whatever your deployment
   calls them, never claims about a real system. And when the schema is
   unknown, each skill is instructed to emit a *discovery query* -- something
   that enumerates what the environment actually has -- rather than guess.
2. **Verify the content mechanically.** Because a model reads these files at
   runtime, a wrong fact here becomes a wrong query there. Every sourcetype
   written in query position (`sourcetype=...`, whatever its shape) and every
   colon-delimited sourcetype named anywhere in prose must resolve to the
   Splunkbase catalogue, where every row says where the sourcetype was read:
   the vendor or Splunk page that names it, a third-party listing for three
   Proofpoint names, or `unconfirmed` for the one (`duo`) with neither; every Sentinel table must resolve to a catalogue that
   cites Microsoft's own documentation per table;
   SPL patterns are linted for the silent-failure bugs above; and every one of
   those checks is mutation-tested, so it is known to fire rather than assumed
   to. See [How the content is kept correct](#how-the-content-is-kept-correct).

## What this repo gives you

Three skills that form a pipeline from "what is in this Splunk?" to "here is
the query":

- **`splunk-data-dictionary-builder`**: a local script that discovers accessible
  indexes, sourcetypes, fields, installed CIM data models, and live CIM coverage
  by sourcetype, and writes it as JSON. Run it first when the schema is unknown;
  its output is the schema context the other two skills consume.
- **`splunk-sentinel-query-builder`**: builds, optimizes, and translates SPL and
  KQL against real schema context, and returns a discovery query instead of a
  production query when that context is missing.
- **`splunk-enrichment-query-builder`**: builds queries spanning multiple
  user-provided indexes using a catalogue of 30+ Splunkbase add-ons and their
  CIM mappings, with optional GreyNoise IP enrichment and Splunk Cloud index
  guidance.

Supporting all three:

- Splunk Common Information Model (CIM) alignment for common vendor sources; see the coverage table below for the vendor list and depth
- support for internal data dictionaries that describe indexes, sourcetypes, tables, connectors, and fields
- lower-token guidance optimized for Claude Opus 4.6 and Codex GPT-5.4
- helper metadata for both Codex/OpenAI and Claude-style prompting, with parity of detail enforced by the validator

## Repository layout

```text
siem_fun/
|-- .github/
|   |-- dependabot.yml
|   |-- golden-run/
|   |   `-- requirements.txt
|   `-- workflows/
|       |-- golden-run.yml
|       |-- morpheus-snapshot.yml
|       `-- validate.yml
|-- .claude/
|   `-- settings.json
|-- .env.example
|-- .gitignore
|-- examples/
|   |-- agentic-ai-attacks/
|   |   |-- lookups/
|   |   |   |-- README.md
|   |   |   |-- agt_asset_ip.csv
|   |   |   |-- agt_host_history.csv
|   |   |   |-- agt_host_llm_seen.csv
|   |   |   |-- agt_host_roles.csv
|   |   |   |-- agt_iocs.csv
|   |   |   |-- agt_scheduled_clients.csv
|   |   |   |-- agt_sp_change_actors.csv
|   |   |   |-- agt_web_proc_pairs.csv
|   |   |   |-- llm_api_domains.csv
|   |   |   `-- sentinel_watchlist.csv
|   |   |-- attack-navigator-layer.json
|   |   |-- behaviors.csv
|   |   |-- behaviors.json
|   |   |-- hunting.kql
|   |   |-- iocs.csv
|   |   |-- morpheus-agent-hunts.json
|   |   |-- sentinel-rules.yaml
|   |   |-- splunk-hunting.conf
|   |   |-- splunk-morpheus-native.conf
|   |   |-- splunk-savedsearches.conf
|   |   `-- waf/
|   |       |-- README.md
|   |       |-- akamai-custom-rules.json
|   |       |-- blocklist-ipv4.txt
|   |       |-- f5-data-groups.tmsh
|   |       |-- f5-irule-agentic.tcl
|   |       |-- modsecurity-agentic.conf
|   |       |-- ua-alert.txt
|   |       `-- ua-block.txt
|   |-- golden-prompts.md
|   `-- golden-run.json
|-- CLAUDE.md
|-- README.md
|-- QUERY_SKILL_PLAN.md
|-- SECURITY.md
|-- scripts/
|   |-- tests/
|   |   |-- attack-enterprise-20.1.tsv
|   |   |-- mutation-check.py
|   |   |-- nonweb-hunt-log-lines.txt
|   |   |-- shared-rule-cases.json
|   |   |-- test_addon_catalogue.py
|   |   |-- test_agentic_ai_attacks.py
|   |   |-- test_check_agent_startup.py
|   |   |-- test_export_agentic_hunts.py
|   |   |-- test_export_behaviors.py
|   |   |-- test_grade_golden_output.py
|   |   |-- test_imports.py
|   |   |-- test_mutation_setups.py
|   |   |-- test_record_golden_run.py
|   |   |-- test_waf_engines.py
|   |   |-- waf/
|   |   |   |-- f5labs-artex-user-agents.txt
|   |   |   |-- irule_cases.tcl
|   |   |   |-- irule_runtime.tcl
|   |   |   `-- waf-hunt-log-lines.txt
|   |   `-- validate-skill-pack.tests.ps1
|   |-- agent-startup-allow.json
|   |-- check_agent_startup.py
|   |-- export_agentic_hunts.py
|   |-- export_behaviors.py
|   |-- grade_golden_output.py
|   |-- install-powershell-yaml.ps1
|   |-- record_golden_run.py
|   |-- required-checks.txt
|   |-- run_golden_prompts.py
|   `-- validate-skill-pack.ps1
|-- splunk-data-dictionary-builder/
|   |-- agents/
|   |   |-- claude-opus.yaml
|   |   |-- codex-gpt-5.4.yaml
|   |   `-- openai.yaml
|   |-- references/
|   |   `-- workflow.md
|   |-- scripts/
|   |   `-- build_splunk_dictionary.py
|   |-- tests/
|   |   `-- test_build_splunk_dictionary.py
|   `-- SKILL.md
|-- splunk-enrichment-query-builder/
|   |-- agents/
|   |   |-- claude-opus.yaml
|   |   |-- codex-gpt-5.4.yaml
|   |   `-- openai.yaml
|   |-- references/
|   |   |-- greynoise-integration.md
|   |   |-- multi-index-patterns.md
|   |   |-- splunk-cloud-index-management.md
|   |   `-- splunkbase-app-catalog.md
|   `-- SKILL.md
`-- splunk-sentinel-query-builder/
    |-- agents/
    |   |-- claude-opus.yaml
    |   |-- codex-gpt-5.4.yaml
    |   `-- openai.yaml
    |-- SKILL.md
    `-- references/
        |-- agentic-ai-attacks.md
        |-- cim-vendor-alignment.md
        |-- data-dictionary-integration.md
        |-- examples-and-troubleshooting.md
        |-- model-guidance.md
        |-- query-workflow.md
        |-- sentinel-table-catalog.md
        `-- splunk-to-kql-mapping.md
```

## Best way to use it

The query builder skill works best when your prompt includes three things:

1. The platform: `Splunk`, `Sentinel`, or `both`
2. The task: hunt, detection, triage, dashboard, translation, or optimization
3. The environment context: index names, table names, or an internal data-dictionary URL

The model performs better when you give it the real schema instead of asking it to guess.

If your client supports named skills, the best path is to invoke it explicitly:

```text
Use $splunk-sentinel-query-builder to ...
```

Use the data dictionary builder first when you do not yet know the local Splunk schema:

```text
Use $splunk-data-dictionary-builder to discover accessible Splunk indexes, sourcetypes, fields, sample values, and CIM data model coverage.
```

Use the enrichment query builder when the user provides a list of indexes to cover, names a vendor product or Splunkbase add-on, or needs GreyNoise IP enrichment:

```text
Use $splunk-enrichment-query-builder to build a hunt across index=firewall, index=proxy, and index=endpoint that enriches source IPs with GreyNoise classification.
```

## What the hunts took from kj299/Morpheus

Some of the agentic-intrusion rules in
[examples/agentic-ai-attacks/](examples/agentic-ai-attacks/) were built on the
behavioral-analytics pipeline in
[kj299/Morpheus](https://github.com/kj299/Morpheus), and the header of
[splunk-savedsearches.conf](examples/agentic-ai-attacks/splunk-savedsearches.conf)
says so. Morpheus gave the pack three things.

**A way of judging an entity.** Each rule judges a host, client or principal
against its own history, not against one threshold for the whole estate:

| Method | Where Morpheus has it | What it became here |
| --- | --- | --- |
| Judge against the entity's own baseline | `tc3_baseline`, the busiest-day ratio of `tc7_http` | the baseline builders, such as the HTTP client's busiest window that R-D-AGT-001 compares with |
| A warm-up before an entity is judged | the `_mature` flags | the 7-day warm-up gate on the novelty rules |
| First-seen novelty per entity | `ValueNoveltyTracker`, `tc7_endpoint` | R-B-AGT-004 and R-B-AGT-005 |
| Distinct counts in a window | `DistinctWindowTracker` | R-D-AGT-003, ten principals failing from one source |
| Timing regularity as a coefficient of variation | `ArrivalRegularityTracker` (below 0.15 over at least 12 intervals) | R-B-AGT-002 |
| User-agent family, not the raw header | `utils/user_agent.py` | R-D-AGT-001 |
| Ordered, value-joined chains over a risk index | the R-C rules and `behavior_risk` | the R-C-AGT chains |
| External context pinned, never fetched live | the pipeline's rule on reference data | the versioned snapshot in `lookups/llm_api_domains.csv` |

**Rules ported one for one.** Each of these is a Morpheus rule (defined in
Morpheus's guide 11) rewritten for CIM data and Sentinel tables, with the
differences given in the rule's own description:

| Here | Morpheus original |
| --- | --- |
| R-D-AGT-001, agent-shaped enumeration | R-D-L7-005, enumeration, plus the user-agent family |
| R-B-AGT-002, machine-regular request cadence | R-B-L3-002, beaconing, moved onto request timing |
| R-B-AGT-005, a web server starting a process it never has | R-B-L7-004, process ancestry novelty, narrowed to web-server parents |
| R-B-AGT-008, identity writes beyond the actor's envelope | the bulk-access envelope of `tc7_saas` (more than 5x its own 99th percentile) |
| R-P-AGT-010 and hunt H-AGT-010, slow enumeration trajectory | R-P-L7-010, path count trajectory |
| H-AGT-011, off-hours concentration | the idea of `tc5_cadence` |
| H-AGT-080, a log-on that ends a run of failures | R-D-L5-009, failed authentication run ending in success |

**Variants for an estate that runs Morpheus.**
[splunk-morpheus-native.conf](examples/agentic-ai-attacks/splunk-morpheus-native.conf)
holds four rules (R-D-AGT-001-M, R-B-AGT-002-M, R-B-AGT-005-M and
R-C-AGT-003-M, the last after Morpheus's R-C-002) that read the per-layer
score sourcetypes of Morpheus's `TA-morpheus-lineage` app instead of raw
logs. Every field they read is one that app's Splunk contract
(`python/morpheus/morpheus/utils/siem_sourcetypes.py`) requires. Two on
layer 3, `dst_port` and `flow_role`, are required since
[kj299/Morpheus#188](https://github.com/kj299/Morpheus/pull/188), so the file
says to check for them first on an older version. They write to
`behavior_risk` with the fields the app's own "Chain assembly - cross-layer
risk" search reads, `lineage_id` among them, so that search picks them up.

What this does not give you. The saved-search header records that the rule
logic was tested with Morpheus's trackers against a seeded corpus (11 of 11
planted attacks found, 22 of 22 mutations caught). Neither repository holds
that corpus, so the figure cannot be re-derived from either. It validated the
logic, not thresholds for your estate. The rules and hunts not named in this
section do not cite Morpheus; they cite public reporting. Morpheus's own agentic hunting package (AAH-001 and on) is a
separate thing: it reads your own agents' telemetry, and
[The other half: your own agents](#the-other-half-your-own-agents) below says
how to load it beside these.

## Download the behaviors and port them to your own environment

Every behavior this pack looks for, and every agent hunt of kj299/Morpheus,
is in one file, so an
institution on any SIEM, EDR or WAF can take the patterns and rebuild them
in its own tools. A behavior is one thing to look for, under one id: 93
hunts (`H-AGT-`), 32 scheduled rules (`R-x-AGT-`), 4 rules for estates
running the kj299/Morpheus pipeline (`-M`), 24 WAF rules (`W-AGT-`), and
12 agent hunts from kj299/Morpheus (`AAH-`), 165 in all. The first four
kinds read your estate's logs, mostly for an attacker's agent working
against you; six hunts (H-AGT-085 and H-AGT-097 to H-AGT-101) look there
for what your own coding agent was led to do. The
agent hunts read your own agents' telemetry for an agent that has been
turned (prompt injection it acted on, poisoned MCP tools, a credential
read followed by egress). The same list comes in two formats:

- [behaviors.csv](examples/agentic-ai-attacks/behaviors.csv): one row per
  behavior, for a spreadsheet, a ticket queue or a detection backlog. A
  query cell keeps its line breaks, so read it with a CSV parser. In a
  spreadsheet, import every column as text: a cell that begins with `-`,
  `@`, `=` or `+` is otherwise read as a formula, and the start of every
  Splunk window here (`-30d@d`) is such a cell.
- [behaviors.json](examples/agentic-ai-attacks/behaviors.json): the same
  records with each platform's details nested, plus the five baseline
  searches the Splunk rules depend on, for a script or an agent.

Download them without cloning anything:

```bash
COMMIT=$(git ls-remote https://github.com/kj299/siem_fun.git refs/heads/main | cut -f1)
mkdir -p "behaviors-$COMMIT" && cd "behaviors-$COMMIT"
curl -fsSLO "https://raw.githubusercontent.com/kj299/siem_fun/$COMMIT/examples/agentic-ai-attacks/behaviors.csv"
curl -fsSLO "https://raw.githubusercontent.com/kj299/siem_fun/$COMMIT/examples/agentic-ai-attacks/behaviors.json"
```

The addresses name a commit and not `main`, which moves: both files are then of
one state, and the directory says which. For an update, run the same lines
beside the old directory and read the difference between the two
(`diff -r behaviors-<old> behaviors-<new>`) before you load it. These files hold
searches you will run, so a change in them is read like a change to code.

### What a record holds

The first columns describe the behavior without reference to a SIEM, EDR or
WAF product, which is what makes it portable; the rest are worked versions for the
platforms this pack ships.

| Column | What it holds |
| --- | --- |
| `id`, `kind`, `title` | The behavior's id; `hunt`, `rule`, `morpheus_rule`, `waf_rule` or `agent_hunt`; a short name. |
| `description` | The pattern in prose: what is counted, over what window, against what threshold, and for most hunts and rules the source that reported it; for an agent hunt, its hypothesis. This is what you rebuild from on a platform the pack does not ship. |
| `data_sources` | The log sources the behavior needs, named so any SOC can tell whether it collects them: `web access logs`, `authentication logs`, `endpoint process events`, `AWS CloudTrail`, and so on. Worked out from what each query reads (data models, sourcetypes, Sentinel tables), not typed by hand. |
| `attack_techniques` | MITRE ATT&CK technique IDs, for mapping against the coverage you already have. Empty for a WAF rule, for a rule on the Morpheus pipeline, for some hunts and for one scheduled rule, so select by `data_sources` as well. |
| `platforms` | The platforms with a ready query or rule: `sentinel`, `splunk`, the WAF engines `modsecurity`, `f5`, `akamai`, or `morpheus` for an agent hunt, which Morpheus's `hunt.py` runs over agent telemetry: JSON lines, the session logs Claude Code and Codex CLI keep, and process, network and file events exported from Microsoft Defender XDR or in the Elastic Common Schema. |
| `sentinel_query`, `splunk_search`, `splunk_earliest`, `splunk_latest` | The query as written in the pack. A Splunk search runs over its `splunk_earliest` to `splunk_latest` window; a Sentinel query holds its own time bound. |
| `placeholders` | Names such as `<AWS_INDEX>` that only your deployment knows. Replace each one; a query with one left in does not run. |
| `lookups`, `baselines` | The lookup files a Splunk rule or hunt reads, and the baseline search that writes each one. Run the baselines first. |
| `sentinel_frequency`, `sentinel_period`, `splunk_schedule` | For a scheduled rule: how often it runs, and for Sentinel how far back it reads. |
| `risk_score` | For a Splunk rule: the score it writes to the risk index; empty where the search works the score out. |
| `waf_engines` | For a WAF rule: the engines that carry it. |
| `waf_where`, `waf_threshold`, `evidence`, `false_positive_risk` | For a WAF rule: which part of the request it reads, its starting threshold, the reporting behind it, and what it can catch by mistake. |
| `severity`, `atlas`, `owasp_llm`, `triage`, `grading` | For an agent hunt: its default severity, its OWASP Top 10 for LLM Applications mapping (the 2025 list; each entry carries the year, because the 2026 list gives the same numbers to other entries) and the triage steps for what it finds, and, where the hunt has them, its MITRE ATLAS mapping and how a finding's severity is set. `false_positive_risk` holds its known benign causes. A Sentinel rule's severity is in `severity` too. |
| `source_files` | Where the behavior lives, for the full context: a file in this repository, or for an agent hunt the snapshot and Morpheus's catalog at the commit it was taken from. |

### Porting the behaviors to a new environment

1. **Start from your log sources.** List the behaviors whose `data_sources`
   you collect, and treat the rest as a collection gap to close or accept.
   For example, with only web and authentication logs:

   ```python
   import csv

   have = {"web access logs (web server, reverse proxy, load balancer or WAF)",
           "authentication logs (sign-in successes and failures)"}
   with open("behaviors.csv", newline="", encoding="ascii") as handle:
       for row in csv.DictReader(handle):
           needs = set(row["data_sources"].split("; "))
           if needs <= have:
               print(row["id"], row["title"])
   ```

2. **Use the shipped query where your platform matches.** On Splunk or
   Microsoft Sentinel, start from `splunk_search` or `sentinel_query`.
   On anything else (Elastic, Google SecOps, QRadar, a data lake),
   rebuild the logic from `description`, using the shipped query as a
   worked example of the same condition: the fields it groups by, the
   window, and the threshold.
3. **Replace the placeholders and load the lookups** a rule names, running
   its baselines first. [lookups/README.md](examples/agentic-ai-attacks/lookups/README.md)
   says which lookups ship and which are yours to fill. On Splunk, create the
   index you name for `<RISK_INDEX>`: the rules write to it.
4. **Run hunts by hand before you schedule anything.** Run each one over
   two to four weeks of your own data, then set the thresholds from what
   you see. A threshold here is the source's figure where the description
   says so and a starting value otherwise. Schedule only the `rule` and
   `morpheus_rule` behaviors, and only once they are quiet on your data.
5. **WAF rules: log first.** The rule files under
   [waf/](examples/agentic-ai-attacks/waf/README.md) are for ModSecurity,
   F5 and Akamai. For another WAF, rebuild from `description` and
   `waf_where`, then run it log-only for a week before it denies anything.
6. **Indicators are a separate list.** The addresses, domains and user
   agents are in [iocs.csv](examples/agentic-ai-attacks/iocs.csv) (see
   [The indicators](#the-indicators)). They age faster than the
   behaviors: block only rows whose `action` begins with `block`, within
   the limit the rest of the action gives, and re-check them on every
   update.
7. **Agent hunts: map your agents' telemetry first.** The `agent_hunt`
   behaviors need records most SIEMs do not hold yet: prompts, tool calls
   and results, MCP tool listings and client configurations, and agent
   settings, rule and skill files, as their `data_sources` name. Collect those from your agents or an MCP gateway,
   then either run them with kj299/Morpheus's
   [hunting package](https://github.com/kj299/Morpheus/blob/main/examples/agentic_ai_hunting/README.md),
   which reads them as JSON lines, from the session logs Claude Code and
   Codex CLI keep, or from a Microsoft Defender XDR or Elastic Common Schema
   export, or rebuild each from its `description`, `grading` and `triage` in
   your own tools. Their `process`, `file` and
   `network` needs are the same endpoint and network logs the other kinds
   read.

The list is `status: needs_validation` as a whole: the JSON says so once,
at the top, and no record carries a field for it. No behavior has been run on a
live tenant, and the queries were checked by tests and by hand, not
against real data. Treat a behavior as a tested hypothesis to tune, not as a
finished detection.

### Keeping the files current

The two files are generated from the hunt, rule and WAF files by
[scripts/export_behaviors.py](scripts/export_behaviors.py), and a test fails
when they fall behind. The agent hunts come from
[morpheus-agent-hunts.json](examples/agentic-ai-attacks/morpheus-agent-hunts.json),
a snapshot of Morpheus's catalog that names the Morpheus commit it was taken
from; the JSON's `morpheus` field carries that commit to whoever downloads
the list. The text of those records (`AAH-`) is from
[kj299/Morpheus](https://github.com/kj299/Morpheus), which is under the
[Apache License 2.0](https://github.com/kj299/Morpheus/blob/main/LICENSE).
When Morpheus's hunts change, take a new snapshot from a Morpheus
checkout with `--refresh-morpheus`, which runs that checkout's own `hunt.py`
and then rewrites both files; with `MORPHEUS_DIR` set to the checkout, the
tests also fail while the snapshot differs from it. A workflow,
`morpheus-snapshot`, makes that comparison every Wednesday with Morpheus's
main and fails when the two differ. It runs on no pull request, since what
changes then is the other repository. After changing any of
the files here, refresh the two files (`$SIEM_FUN` is this checkout and
`$MORPHEUS_DIR` a Morpheus checkout):

```bash
python3 "$SIEM_FUN/scripts/export_behaviors.py" --write
python3 "$SIEM_FUN/scripts/export_behaviors.py" --list
python3 "$SIEM_FUN/scripts/export_behaviors.py" --kind hunt --kind waf_rule --format csv -o my-behaviors.csv
python3 "$SIEM_FUN/scripts/export_behaviors.py" --refresh-morpheus "$MORPHEUS_DIR"
```

## Importing the hunts into your own agentic hunter

A hunting agent you built yourself can take four things from this repository:
the three skills (how to write a query without inventing a dataset), the
hunts for agentic AI attack frameworks, the indicators those hunts and rules
read, and the rules that keep all of it honest. Every command below was run
from outside this checkout before it was written down, and so was each block
of Python, the last of them with a stand-in for `run_search`, the one
function in it that is yours to write. Two things were not done, and each is
said again where it applies: the skill links were checked as files on disk
and not by loading them in a running agent, and no hunt was run against a
Splunk or a Sentinel. Nothing here needs a package installed: the scripts
are standard-library Python 3. The exporter, the function that builds the
system prompt and the exporter's tests were run here under Python 3.8, 3.9,
3.10 and 3.13; the repository's CI runs 3.11 on Linux, and on Windows the
version that is on the runner (3.12.10 on 2027-01-01).

Clone the repository somewhere the agent can read and note the path. The
commands below call it `$SIEM_FUN`:

```bash
git clone https://github.com/kj299/siem_fun.git
export SIEM_FUN="$PWD/siem_fun"
```

What you import from the clone is what your agent obeys and what it runs
against your SIEM, and the next update changes it. So update in three steps,
and read what the second one prints before you take the third:

```bash
git -C "$SIEM_FUN" fetch origin
git -C "$SIEM_FUN" diff HEAD...origin/main -- splunk-data-dictionary-builder splunk-sentinel-query-builder splunk-enrichment-query-builder scripts examples/agentic-ai-attacks
git -C "$SIEM_FUN" merge --ff-only origin/main
```

A `git pull` takes the first and the third at once. To stay where you are,
take none of them.

### The skills, for an agent that loads skills

Each of the three skill directories is a self-contained skill: a `SKILL.md`
with `name` and `description` frontmatter, and a `references/` directory it
loads from on demand. Link each one into the directory your agent reads
skills from. For Claude Code that is `.claude/skills/` in a project, or
`~/.claude/skills/` for every project, and its
[skills documentation](https://code.claude.com/docs/en/skills) says an entry
in either place "can be a symlink to a directory elsewhere on disk" (read
2026-12-12):

```bash
mkdir -p .claude/skills
for skill in splunk-data-dictionary-builder splunk-sentinel-query-builder splunk-enrichment-query-builder; do
  ln -sfn "$SIEM_FUN/$skill" ".claude/skills/$skill"
done
```

Run it from the root of the agent's project, in the shell where `$SIEM_FUN`
is set. The `-n` is there for a second run: without it `ln` follows the link
that is already in place and writes a new one inside the clone's own skill
directory, and says nothing. That was checked here, on Linux, as far as the
file system goes: each link resolves to a directory with its `SKILL.md`, and
a second run changes nothing in the clone. It was not loaded in a running
agent, so confirm that yours lists the three skills after you link them.

Link, do not copy. Through a link the agent reads what the clone holds, so
it follows the clone when you update it and not before. A copy goes stale the
day a hunt or a reference is corrected, and the agentic reference names the hunt, rule and indicator files
by a path that only exists in the clone (`../../examples/agentic-ai-attacks/`
from the skill's `references/` directory). Through a link the operating
system resolves that path to the clone. A tool that tidies the `..` out of a
path as text before opening it lands in the skills directory instead and
finds nothing, so if your agent reports those files missing, tell it where
the clone is, or hand it the hunts as data (below), which does not depend on
the links.

The agent then needs one thing from you on each request: the real schema.
The skills return a discovery query instead of a guess when they do not have
it. See [Best way to use it](#best-way-to-use-it).

### The skills, for a model loop of your own

An agent that does not load skills takes the same text as a system prompt.
[scripts/run_golden_prompts.py](scripts/run_golden_prompts.py) assembles it
the way this repository's own model runs do, so what the golden prompts
measure is what your agent is given:

```python
import sys
sys.path.insert(0, "/path/to/siem_fun/scripts")
import run_golden_prompts as runner

system = runner.build_system("splunk-sentinel-query-builder")
```

`build_system` takes one of the three skill names and returns a short
preamble followed by `SKILL.md` and every markdown file under `references/`,
each inside a `<file path="...">` element. That is long: the agentic reference
alone is most of it. `runner.skill_files(name)` returns the same files as
`(path, text)` pairs if you would rather send `SKILL.md` and let the agent
ask for a reference when the skill tells it to. Importing the module calls no
model and needs no credential.

### The hunts, as data

The hunts are written for people, in
[hunting.kql](examples/agentic-ai-attacks/hunting.kql) (Microsoft Sentinel)
and [splunk-hunting.conf](examples/agentic-ai-attacks/splunk-hunting.conf)
(Splunk). [scripts/export_agentic_hunts.py](scripts/export_agentic_hunts.py)
reads both and writes one JSON record per hunt:

```bash
python3 "$SIEM_FUN/scripts/export_agentic_hunts.py" --list
python3 "$SIEM_FUN/scripts/export_agentic_hunts.py" -o hunts.json
python3 "$SIEM_FUN/scripts/export_agentic_hunts.py" --id H-AGT-085 --platform splunk
```

`--list` prints one line per hunt. `--id` may be repeated. `--platform` is
`sentinel`, `splunk` or `both` (the default); a hunt written for Sentinel
only is left out of a Splunk export, and asking for one by `--id` with
`--platform splunk` is an error. The exit status is 0, or 2 with a message
when an id names no hunt, when the output file cannot be written, or when a
hunt file has lost its shape: a header or a stanza name that is no longer
written the way the others are, a stanza whose header is gone, a hunt with
no query or no title, a Splunk hunt with no Sentinel hunt of its number. One
loss it cannot tell. When the header line of a hunt written for Sentinel
only is deleted outright, the query under it is read as part of the hunt
above, and the export comes out one hunt short with status 0. The tests pin
the list of those hunts for that reason, so run them after a hunt file is
edited ([Check the import](#check-the-import)). A record looks like this,
with the long strings cut short or described here:

```text
{
  "id": "H-AGT-085",
  "title": "A Git remote added and every branch or tag pushed to it within 30 minutes",
  "attack_techniques": ["T1567.001"],
  "sentinel": {
    "title": "... (Unit 42 2026-12-05)",
    "notes": "what the source says, what the hunt reads, what it misses",
    "query": "let adds = DeviceProcessEvents ...",
    "placeholders": []
  },
  "splunk": {
    "title": "...",
    "description": "the same account, for Splunk",
    "earliest": "-14d@d",
    "latest": "now",
    "search": "| tstats summariesonly=true count from datamodel=Endpoint.Processes ...",
    "placeholders": [],
    "accelerated_data_models": ["Endpoint"]
  }
}
```

The same catalogue is one call from Python, with no file in between:

```python
import re
import sys
sys.path.insert(0, "/path/to/siem_fun/scripts")
import export_agentic_hunts

names = {"<AWS_INDEX>": "aws"}  # your deployment's names, from your data dictionary
# The commands Splunk warns about, and a macro, which can hide one. No hunt here holds either.
risky = re.compile(r"(?i)`|\|\s*(collect|delete|dump|map|mcollect|meventcollect|outputcsv|outputlookup"
                   r"|run|runshellscript|script|sendalert|sendemail|tscollect)\b")

catalogue = export_agentic_hunts.build(platform="splunk")
for hunt in catalogue["hunts"]:
    spl = hunt["splunk"]
    if any(placeholder not in names for placeholder in spl["placeholders"]):
        continue  # a name only your deployment knows: ask for it, never guess
    search = spl["search"]
    for placeholder in spl["placeholders"]:
        search = search.replace(placeholder, names[placeholder])
    if not search.lstrip().startswith("|"):
        search = "search " + search
    if risky.search(search):
        raise ValueError(hunt["id"] + " writes, sends or runs something, or holds a macro: read it first")
    run_search(search, earliest=spl["earliest"], latest=spl["latest"])  # your own Splunk tool
```

A hunt only reads. The loop stops at a search that holds one of
[the commands Splunk classes as risky](https://help.splunk.com/en/splunk-cloud-platform/administer/manage-users-and-security/10.7/best-practices-for-splunk-platform-security/spl-safeguards-for-risky-commands/commands-that-trigger-spl-safeguards)
(read 2027-01-02) or a macro, whose text it cannot see: such a search is not
one of the hunts as they stand, whoever put it there. It reads the text only,
so it is the second bound. The first is the account: let your tool sign in to
Splunk as a user that may search and may not write.

A bare query string does not carry the following, and the record does:

- **The time window of a Splunk hunt.** The stanza's
  `dispatch.earliest_time` and `dispatch.latest_time` are the window, and the
  record carries them as `earliest` and `latest`. Some searches also write
  the same `earliest=` into the search string, so that the bound holds when
  the string is pasted; the rest hold no bound of their own. Pass both values
  whenever a search is run, so that the window is the hunt's and not the
  default of the tool that runs it. A Sentinel query carries its window
  inside the query.
- **Acceleration.** A Splunk search that reads a data model does so with
  `tstats summariesonly=true`, and its record names the models in
  `accelerated_data_models`. Such a search reads only the acceleration
  summaries of those models: it sees no further back than a model's summary
  range, whatever window is passed, and where a model is not accelerated
  there is no summary to read. An empty result from one of these is not a
  clean result until you have checked both.
- **Placeholders.** `<AWS_INDEX>`, `<WAF_INDEX>`, `<ZAMMAD_TABLE>` and the
  rest name something only your deployment knows, because index names are
  yours and some logs have no standard table. `placeholders` lists the ones
  in each query. The comment at the top of `splunk-hunting.conf` names every
  one on the Splunk side and says what it stands for, or which hunt's
  description does. On the Sentinel side there is no such list: the notes of
  the hunt, or a comment inside its query, say which table or column is
  meant. Fill them from your data dictionary; a query with one left in does
  not run.
- **The `search` command.** A Splunk search that does not begin with a pipe is
  a raw-event search. Over Splunk's REST API it needs the `search` command in
  front, which is how
  [the dictionary builder](splunk-data-dictionary-builder/scripts/build_splunk_dictionary.py)
  writes its own. A search bar adds it for you.
- **The account of each hunt.** `notes` and `description` say which report
  the hunt rests on, what it reads and what it cannot see. Give them to the
  agent with the query, so a result is reported with its limits.

Four hunts read a list that is not in the query, so the list has to be
in place before the agent runs them. On Splunk, H-AGT-055 reads
`agt_asset_ip.csv`, a lookup of address to host name that you fill
([lookups/README.md](examples/agentic-ai-attacks/lookups/README.md) says
with what), H-AGT-063 reads a lookup you build from Cisco Talos's address
list and name in the placeholder `<TALOS_ARTEX_LOOKUP>`, and H-AGT-100 reads
`agt_iocs.csv`, the shipped list the scheduled sweep reads. On Sentinel,
H-AGT-045 and H-AGT-063 fetch their lists from GitHub with `externaldata`
each time they run, so they depend on those two files staying where they
are and holding what their publishers wrote: an emptied file reads as a clean
result. Count the rows of the list first, and for a fixed date put a commit
in the address in place of `main`. H-AGT-100 reads the watchlist
`ArtexCairnIocs`, which you upload from `lookups/sentinel_watchlist.csv`. No
other hunt reads a lookup.

This repository ships no client that runs a hunt: the agent runs the query
with whatever search tool you have given it, and the dictionary builder is
the only script here that talks to Splunk.

### The indicators

[iocs.csv](examples/agentic-ai-attacks/iocs.csv) is the full list, one row
per indicator, with the columns `type`, `value`, `framework`, `context`,
`source`, `source_url`, `confidence`, `action` and `status`. Read it with a
CSV parser, not by splitting on commas: user agents and contexts contain
them.

- `action` is an instruction, written per row, and its first word says what
  the row is for: `alert`, `hunt`, `block`, `quarantine`, `retro-hunt`,
  `review`, `scan`, `disable`, `cluster`, `monitor`, `baseline` or `deny`.
  An agent may propose a block only for a row whose `action` begins with
  `block`. The words after the first give the limit and the reason, and on
  some rows that limit is never to block (shared egress, an address the
  source says to vet first, a header the attacker's agent changes).
- `status` says how the row was checked. A row whose status begins
  `verified-in-source` was checked against the primary source or the
  framework's own source code; one of them adds `(indicator file only)`. A
  row whose status begins `primary-reported` or `reported-secondary` is
  carried as reported, by the primary source or by a secondary one, and a
  note in brackets says more where there is more to say, `(fetch tool)` for
  a page that was read through a fetch tool. Every `block` row is
  `verified-in-source` with nothing added.
- `lookups/agt_iocs.csv` (Splunk) and `lookups/sentinel_watchlist.csv`
  (Sentinel) are the rows the scheduled indicator sweep may alert on, under
  each platform's column names. They are a subset: use `iocs.csv` when the
  agent needs the action, the status or the source link.

### What to deploy instead of import

The scheduled rules
([splunk-savedsearches.conf](examples/agentic-ai-attacks/splunk-savedsearches.conf),
[sentinel-rules.yaml](examples/agentic-ai-attacks/sentinel-rules.yaml)) and
the WAF rule pack ([waf/](examples/agentic-ai-attacks/waf/README.md)) are
written in the formats their platforms load, and belong in the SIEM and the
WAF, deployed by the people who run those. An agent can read them: every
rule carries its own description, the WAF pack's README goes through its
rules one by one, and
[the agentic reference](splunk-sentinel-query-builder/references/agentic-ai-attacks.md)
says what the detections rest on. The exporter leaves them out: a hunt is
run once and read by a person, a rule runs on a schedule and raises alerts.

### Rules to carry with the hunts

These are the rules the skills hold a model to. An agent that takes the
queries without them will sooner or later break one:

- Never invent a sourcetype or a table. When the schema is unknown, return a
  discovery query and say so.
- Bound time first, on every query.
- Never ask a person to paste a token or a password into a chat. The
  scripts here read credentials from environment variables (the dictionary
  builder also takes them on its command line), never from a conversation.
- Report a hunt's result as a lead for a person to read. The pack's status
  is `needs_validation`: no hunt here has been run on live data. A threshold
  is the source's figure where the hunt's text says so and a starting value
  otherwise.
- Hunts write nothing and none is scheduled. Keep them that way: no
  `outputlookup`, no `collect`, no schedule.
- Block only what a row says may be blocked.

### Check the import

```bash
python3 "$SIEM_FUN/scripts/export_agentic_hunts.py" --id H-AGT-085 --platform splunk
python3 -m unittest discover -s "$SIEM_FUN/scripts/tests" -p "test_export_agentic_hunts.py"
```

The first prints one record whose `earliest` is `-14d@d`. The second reads
the two hunt files again with the parsers the pack's own tests use and
compares: every hunt exported, each query as written, each Splunk window
kept. It then breaks a copy of the two files one way at a time and requires
the export to stop, and it runs the commands and the Python this section
shows. It ends in `OK`.

### The other half: your own agents

The hunts here read your estate's logs, mostly for someone else's agent
working against you. Six of them (H-AGT-085 and H-AGT-097 to H-AGT-101) look
there for commands, files and traffic your own coding agent was led into, but
none reads the agent's own telemetry (sessions, tool calls, MCP
configurations). That is the job of
the agentic hunting package in
[kj299/Morpheus](https://github.com/kj299/Morpheus/blob/main/examples/agentic_ai_hunting/README.md#importing-the-hunts-into-your-own-agentic-hunter),
which hunts that telemetry and has its own import instructions. A hunter that
watches both sides loads both. For reports on current threats, with the
indicators to look for next,
[kj299/threat-intel](https://github.com/kj299/threat-intel) is the third part.

## Local Setup

The repo includes shared Claude Code defaults in [.claude/settings.json](.claude/settings.json). Per-user Claude settings stay ignored in `.claude/settings.local.json`.

If you use the Splunk data dictionary helper script, copy [.env.example](.env.example) to `.env`, fill in local values and export them into your shell: the scripts read environment variables and do not load `.env` themselves. The `.env` file is ignored and should never be committed.

Build a local Splunk data dictionary with:

```powershell
python .\splunk-data-dictionary-builder\scripts\build_splunk_dictionary.py --base-url https://splunk.example.com:8089 --output .\out\splunk-data-dictionary.json
```

The script takes the token from `SPLUNK_TOKEN`, or the user name and password from `SPLUNK_USERNAME` and `SPLUNK_PASSWORD`, in the environment. Keep them off the command line: an argument, even one the shell fills in from a variable, can be read by every other user of the host while the script runs. The base URL must begin `https://` and hold no user name or password. An `http://` URL is refused unless you add `--allow-http`, and `--no-verify-ssl` turns certificate checking off; each prints a warning and is recorded in the file. A redirect is not followed, so nothing in the file comes from a server other than the one named. A line break at the end of a credential or of the URL is removed, a credential holding any other control character is refused, and a credential the server repeats anywhere in its answers is replaced before the file is written.

The script writes one JSON file describing the instance:

- `indexes` and `sourcetypes`: what is accessible, with `cim_datamodel_hints` on recognized vendor sourcetypes
- `cim_datamodels`: installed data models with their root datasets and acceleration status, enough to build `datamodel=MODEL.ROOT_DATASET` queries
- `cim_coverage`: which sourcetypes actually feed each data model, queried live from the instance as ground truth that supersedes the static hints
- `field_samples`: sampled fields, observed types, and example values per index/sourcetype
- `warnings` and `permission_notes`: gaps that may reflect role permissions rather than true absence
- `tls_verified`: `true` when the connection was HTTPS with the certificate checked; when it is `false`, nothing proves the file describes the server it names

The coverage pass runs extra `tstats` searches; add `--no-cim-coverage` to skip it on large or slow instances. Pass the JSON, or a relevant excerpt, to the query builder as the internal data dictionary.

Validation parses the helper YAML with the `powershell-yaml` module, so install it
once first. The script downloads one version from the PowerShell Gallery and
installs it only if the file has the SHA-256 the script names, which
`Install-Module` cannot be told:

```powershell
pwsh -NoProfile -File ./scripts/install-powershell-yaml.ps1
```

Then run validation locally with:

```powershell
pwsh -NoProfile -File .\scripts\validate-skill-pack.ps1
```

Run the validator's own unit tests (no test framework required):

```powershell
pwsh -NoProfile -File .\scripts\tests\validate-skill-pack.tests.ps1
```

Run the dictionary builder unit tests (stdlib only, nothing to install):

```bash
python -m unittest discover -s splunk-data-dictionary-builder/tests
```

Mutation-check the suites and the validator (reintroduces each bug and asserts
it is caught; also runs in CI):

```bash
python3 scripts/tests/mutation-check.py
```

That is every mutation, one after another. CI runs the same list in four
parts, on Linux, each part in as many processes as the runner has cores, and
the harness's environment section on Windows and on Linux; the parts and that
section together are the one command above:

```bash
python3 scripts/tests/mutation-check.py --part 0/4 --jobs auto
python3 scripts/tests/mutation-check.py --environment
python3 scripts/tests/mutation-check.py --list
```

CI also runs the mutations that PowerShell judges a second time on Windows, in
the same parts, because three of the validator's checks have been silent there
while Linux was green, and only a run there shows that each check fires there
and that the suite's tests catch there what they are for. `--powershell` leaves out every
mutation a Python test judges; what judges a mutation is recorded where it is
registered, and `--list` prints it:

```bash
python3 scripts/tests/mutation-check.py --powershell --part 0/4 --jobs auto
```

Run the remaining unit tests under `scripts/tests` -- the golden-prompt grader
and runner, the golden-run marker recorder, the agentic-AI asset
consistency suite, the add-on catalogue's names and links, the hunt exporter's
tests, the behavior list's tests, the agent startup guard's tests, the mutation
list's own test and the WAF engine tests, which skip where the engines are
absent (stdlib only, also in CI):

```bash
python -m unittest discover -s scripts/tests -p "test_*.py"
```

That command also runs [scripts/tests/test_waf_engines.py](scripts/tests/test_waf_engines.py),
the only tests that execute the WAF rule pack rather than compare its files
with each other. Its engine suites skip unless Apache with mod_security2,
nginx with the ModSecurity v3 connector, the OWASP Core Rule Set and `tclsh` are installed; the
CI job `waf-engines` installs them and treats a skip as a failure:

```bash
sudo apt-get install apache2 libapache2-mod-security2 nginx libnginx-mod-http-modsecurity modsecurity-crs tcl
WAF_ENGINES_REQUIRED=1 python -m unittest discover -s scripts/tests -p "test_waf_engines.py" -v
```

Run the golden prompts against a model and grade the answers. `validate`,
`python` and `waf-engines`, the checks every pull request has to pass, cannot
run this: a pull_request or a push holds no model credential. A separate
workflow, `golden-run`, runs it after each scheduled (or manually dispatched)
validate run on `main` that passed, with a saved secret instead, opening
a pull request with the refreshed marker on a full pass or an issue on a real
failure. It needs two things from the repository's owner first: the secret
`ANTHROPIC_API_KEY`, without which the job fails and files no issue (Settings,
Environments: make `model`, allow only the branch `main` to use it, and add the
secret there; saved for the whole repository it is handed to any branch), and the
setting "Allow GitHub Actions to create and approve pull requests". GitHub then
holds that pull request's checks until a person approves them. Run
it locally too after changing a `SKILL.md` or reference file rather than
waiting for Monday. The SDK reads the key from the environment; the script
never takes it as an argument.

```bash
# The versions the weekly job runs, as built files: a source archive runs its package's build script.
pip install --only-binary :all: --require-hashes -r .github/golden-run/requirements.txt
export ANTHROPIC_API_KEY=...            # or `ant auth login`; never paste it into chat
python3 scripts/run_golden_prompts.py   # answers land in out/golden/NN.md, gitignored
python3 scripts/grade_golden_output.py --all out/golden
```

Tests tagged `REGRESSION` pin behavior that a shipped defect got wrong. Keep them
passing rather than adjusting the expectation, and add a case whenever a bug is
fixed in the builder.

## How the content is kept correct

A large part of this repository is verification tooling, and that is
deliberate. The reference documents are read by a model at query time, so an
error in them is not a documentation bug -- it is a wrong query, and in SPL and
KQL a wrong query usually returns nothing rather than an error. The tooling
exists to make that class of mistake fail the build instead.

What the validator enforces on every run:

- **Identifier provenance.** Sourcetypes are checked two ways. Every value
  written in query position, after `sourcetype=` or inside
  `sourcetype IN (...)`, must be catalogued in the Splunkbase catalogue or the
  CIM alignment reference, whatever its shape: `WinEventLog`, `fgt_traffic`
  and `zscalernss-web` are read by position, the same way the Sentinel check
  below reads tables. Separately, every colon-delimited token (`cisco:asa`)
  named anywhere in prose must be catalogued, which catches a sourcetype
  mentioned in a sentence or a table cell rather than a query. The gap between
  the two is a colon-free name mentioned in prose but never written in query
  position; that one is still unread. The registry the positional check reads
  is built from the column the catalogue labels `Sourcetype`, found by its
  header rather than by its position, because the catalogue's tables do not
  agree on column order. Placeholders (`YOUR_SOURCETYPE`,
  `<name>`, `...`, wildcards) make no claim and are skipped. Every row of
  that catalogue must carry a `Reference` cell, a link to the page that names
  the sourcetype or the word `unconfirmed`, and the validator fails a row whose
  cell is empty. Every
  Sentinel table named in table position in a KQL block must be catalogued in
  the Sentinel table catalogue, where each entry cites Microsoft's own
  documentation. The Sentinel comparison is case-sensitive, because the tables
  are. A block fenced `kusto`, as Microsoft Learn writes KQL, or `KQL` is read
  as KQL, the same way the golden-prompt grader reads it.
- **SPL correctness.** Unquoted booleans in `| where`, bare `index=` chains
  that should be `index IN (...)`, raw-event searches with no time bound, and
  `| lookup ... OUTPUT` fields that the same document does not list.
- **Structural integrity.** Helper YAML parity across the Claude and Codex
  files, relative links that resolve, markdown tables whose rows match their
  header, ASCII-only bytes on disk, and no conflict markers.
- **Its own completeness.** Every check the validator performs is listed in
  [scripts/required-checks.txt](scripts/required-checks.txt) and cross-checked
  in both directions, so a check cannot be deleted quietly.

What the mutation harness proves: each of those checks is broken on purpose,
under both CRLF and LF line endings, and the validator is asserted to fail
*and name the right reason*. A check that exists but never fires is
indistinguishable from no check at all, and three checks in this repository's
history were exactly that on Windows, then the only system CI ran them on. The
harness runs in CI on every pull request, and the mutations of the validator's
checks run there on Windows and on Linux.

What the golden prompts prove, when run: the checks above verify the documents
agree with each other; only a model run verifies that a model reading them
produces a good query. Each fixture in
[examples/golden-prompts.md](examples/golden-prompts.md) carries a grader
spec, [scripts/run_golden_prompts.py](scripts/run_golden_prompts.py) drives a
model through all of them with the skill loaded exactly as a client would load
it, and [scripts/grade_golden_output.py](scripts/grade_golden_output.py)
grades each answer against its spec and against general rules: no unquoted
`| where` boolean and time bound first, which the validator holds the documents
to as well, and two of the grader's own, that a KQL block names `TimeGenerated`
and that the answer never asks for a credential to be pasted. The grader's checks are mutation-tested like
the validator's. The first run passed all ten of the fixtures that existed then, after one
correction, and that one real
finding was in a fixture, not a skill: it asserted `index IN (firewall,
proxy)` and failed an answer that had correctly followed the skill's rule to
filter per index when the sourcetypes' schemas differ. By 2027-01-01,
thirty-eight runs had found sixteen fixture defects and three gaps in what the
skills say. Details are in
[QUERY_SKILL_PLAN.md](QUERY_SKILL_PLAN.md).

What is deliberately **not** checked, and why, is recorded in
[CLAUDE.md](CLAUDE.md): field names, because no exhaustive per-dataset
registry exists; and lookup-null handling, because whether a filter *means* to
keep unmatched rows cannot be read off the text.

The checks above read the markdown documents. The detection assets in
[examples/agentic-ai-attacks/](examples/agentic-ai-attacks/) (Splunk saved
searches, Sentinel rules, hunting KQL) are outside them: they get the
ASCII and credential checks, and
[scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py)
keeps the IOC list, the ATT&CK layer and the reference doc consistent, and
reads the queries for what can be told without running them (catalogued
tables, a time bound on every table a hunt reads wherever its name stands,
unbroken line continuations, hunts that write nothing, the same lists,
expressions and thresholds on both platforms for hunts and for rules,
technique IDs live in ATT&CK 20.1, and a block action only on an indicator
read at its source); no check runs one. They ship marked
`needs_validation`.

## Security

To report a security problem without making it public, see [SECURITY.md](SECURITY.md).

This public repo has GitHub secret scanning, push protection, Dependabot alerts, and Dependabot security updates enabled. Local secret-like files are ignored by `.gitignore`; use `.env.example` as the documented template and keep real credentials in `.env`. Every GitHub Action is pinned to a commit, and the golden run's packages to versions and digests; [.github/dependabot.yml](.github/dependabot.yml) proposes updates once a release is seven days old.

A repository can carry files that an AI agent or an editor acts on as soon as the folder is opened: a session-start hook in agent settings, a task that runs when the folder opens, a rule file the model reads before every request, an MCP server it launches. The "AI Hulud" campaign committed exactly these to victims' repositories with stolen tokens, and the skills.sh campaign did the same through skills that told the agent to run a script they shipped. [scripts/check_agent_startup.py](scripts/check_agent_startup.py) reads every tracked file and fails on them, and CI runs it before anything else of the tree. It uses the standard library only. Run it yourself after a pull, before opening the folder with an agent:

```bash
python3 -I scripts/check_agent_startup.py
```

It works from what may pass, not from a list of bad names. [scripts/agent-startup-allow.json](scripts/agent-startup-allow.json) says what may stand in each folder, and a file that is not listed there fails the check whatever it is called, so **a pull request that adds a file adds its line there**. On top of that, a file in a folder whose name starts with a dot, or whose own name does, must be a kind the check knows (agent settings, a task file, an MCP file), one of the few names that make nothing run (`.gitignore`, `.env.example`), or listed by digest in the same file. A command that agent settings pre-approve must be listed there too, and some are refused even when listed: a shell or an interpreter with anything after it, a `git push`, a `gh` command that can post, every tool of an MCP server, and a git command that can write a file. `git log *` and `git diff *` are of that last kind: both take `--output=<file>`, and written to `.git/config` that file names a command the next `git status` runs. Pre-approve the exact command instead. If you add a skill, or a script to one, list it in the same file in the same pull request, or the check fails.

It also refuses a few kinds of file that replace a command or the check itself without touching either: a Python file named as a module of the standard library (`scripts/argparse.py` would be imported in place of the module by any script started in that folder), a compiled `.pyc`, a file with an ending Windows runs (`python.cmd`), a file named `HEAD`, which makes its folder a git repository, and a `CLAUDE.md` or skill file that is a Git LFS pointer or not UTF-8, since what an agent reads could then differ from what was checked. A `CLAUDE.md` or a skill may not import (`@path`) a file from outside the repository, through a link, or an untracked one under a dot such as `.env`. A `CLAUDE.md` below the root, a link that is not listed with where it leads, and characters that do not show in a page are refused as well. The script's opening comment lists everything refused and what the check does not see.

The check reads the tree it is run on; it does not stop a push. A branch rule does that: `main` here takes changes only through a pull request that passes `validate`, `python` and `waf-engines`. A copy of this repository needs its own rule.

## Splunk CIM and vendor integration coverage

The query builder is aligned with the Splunk Common Information Model so hunts and detections can target shared data models instead of per-vendor sourcetypes. The mapping lives in [splunk-sentinel-query-builder/references/cim-vendor-alignment.md](splunk-sentinel-query-builder/references/cim-vendor-alignment.md). The data dictionary builder complements it from the live instance: it tags recognized vendor sourcetypes with CIM hints, reports installed data models with their root datasets and acceleration status, and queries actual CIM coverage by sourcetype so query generation can rely on ground truth rather than assumed mappings.

Degree of detail per integration:

| Integration | Coverage level | What is documented |
| --- | --- | --- |
| Zscaler (ZIA and ZPA) | Mapped | NSS/LSS sourcetypes, Web / Network_Traffic / Network_Resolution / Network_Sessions models, key CIM fields, feed-configuration caveats |
| CrowdStrike Falcon | Mapped | FDR sensor sourcetype with the Endpoint model (CIM covers a subset of events) and the Event Streams alerts sourcetype with the Alerts model, plus the field-divergence caveat between the two feeds |
| Palo Alto Networks (PAN-OS) | Mapped | pan:traffic / pan:threat / pan:globalprotect sourcetypes and their Network_Traffic, Intrusion_Detection, Malware, Web, Authentication models |
| Cisco (ASA, Firepower/FTD, Umbrella, ISE) | Mapped | Per-product sourcetypes and their Network_Traffic, Intrusion_Detection, Network_Resolution, Authentication, Network_Sessions models |
| Microsoft Windows Defender / Defender for Endpoint | Mapped | Both the Defender for Endpoint alert feed and the on-host operational log path, with Alerts / Malware / Endpoint models and key fields |
| Proofpoint (TAP, PPS and PoD) | Mapped | TAP and mail gateway sourcetypes with Email / Malware models and key fields |
| Web proxy infrastructure (ProxySG, Squid, generic) | Mapped | The Web data model as the shared proxy contract, with the canonical field set and cross-proxy query strategy |
| Cloudflare | Partial | HTTP, firewall, and Gateway DNS log mappings to Web / Intrusion_Detection / Network_Resolution; field availability flagged as dependent on app version and Logpush field selection |
| Akamai App & API Protector | Mapped | akamaisiem sourcetype with Web / Intrusion_Detection models and key fields |
| Akamai Noname (API Security) | Outline | Guidance only: no standard CIM add-on exists, so events are treated as Alerts with locally verified field aliases |
| Other vendors | Procedure | A generic four-step process: find the add-on, check its tags, verify model coverage with tstats, fall back to the dictionary builder |

What "Mapped" means here: typical add-on sourcetypes, target CIM data models, key normalized fields, tstats query patterns, and coverage-verification queries are documented at the query-guidance level. These mappings come with no add-on configurations (props/transforms) and no index names; the only detection content in this repo is the agentic-AI pack under [examples/agentic-ai-attacks/](examples/agentic-ai-attacks/). Index naming is deployment-specific and should come from discovery or the data dictionary builder.

## Quick-start prompt patterns

Use prompts shaped like these:

```text
Use $splunk-sentinel-query-builder to build a Splunk hunt query for suspicious PowerShell execution in index=windows earliest=-24h.
```

```text
Build a Splunk hunt query for suspicious PowerShell execution in index=windows earliest=-24h.
```

```text
Optimize this Sentinel query for speed and explain the tuning changes:
[paste query]
```

```text
Translate this SPL to KQL and preserve the detection logic:
[paste query]
```

```text
Use this internal data dictionary URL and build a Splunk detection for failed admin logons:
https://internal.example/data-dictionary
```

```text
I do not know the right indexes yet. Give me a discovery query and tell me the smallest missing schema facts.
```

## Best prompt format

If you want the most reliable output, use this template:

```text
Platform: Splunk | Sentinel | Both
Task: hunt | detection | triage | dashboard | translation | optimization
Objective: what you want to find or detect
Time range: last 1h | 24h | 7d
Data dictionary URL or schema notes: optional but strongly recommended
Known datasets: indexes, sourcetypes, tables, connectors
Known fields: user, host, src, dest, process, hash, url, action
Output style: short | full
```

## Internal data dictionary workflow

This repo is especially useful when your environment has internal documentation that explains:

- which Splunk indexes are authoritative
- which sourcetypes or sources are preferred
- which Sentinel tables or normalized schemas should be used
- which field names are canonical
- which datasets are deprecated, delayed, or expensive

When you provide an internal URL or excerpt, the skill should use that as the source of truth for schema decisions.

If the model cannot directly access the URL, the best fallback is to provide:

- a pasted excerpt
- a table export
- a screenshot converted to text
- a short list of the relevant indexes, tables, and fields

For lower token use, paste only the relevant section of the data dictionary instead of the whole page.

## What good output should look like

The exact sections are declared in each skill's `SKILL.md`, which is the single
source of truth; this is a reader's summary, not a second definition. For the
query builder the default shape is:

1. `Objective`
2. `Query`
3. `Why efficient`
4. `Assumptions`
5. `Data dictionary notes`
6. `Tuning`
7. `Validate`

For short prompts (`Output style: short`), the answer is just:

- `Objective`
- `Query`
- `Assumptions`

## Tips for better results

- Give exact index names and sourcetypes for Splunk whenever possible.
- Give exact table names and connectors for Sentinel whenever possible.
- Provide a time range so the model can optimize for performance.
- Ask for a discovery query when you are unsure of the schema.
- Ask for translation only after clarifying the source dataset mapping.
- Ask for tuning if you already have a working query and want it faster or cleaner.

## Model guidance

This repo has been tuned for:

- Claude Opus 4.6
- Codex GPT-5.4

To get the best results with either model:

- invoke the skill explicitly when possible
- ask for a structured answer
- keep the objective narrow
- give real schema context
- avoid asking for tutorials unless you actually want explanation
- ask for short output when you only need a working query

## Common use cases

- build a Splunk data dictionary from accessible indexes and sourcetypes
- hunt across multi-vendor sources through one CIM data model query
- build a new hunt query from a detection idea
- turn a hunt into a detection
- optimize a slow Splunk or Sentinel query
- translate SPL to KQL
- translate KQL to SPL
- use internal schema documentation to avoid bad assumptions
- generate discovery queries when the environment is unclear
- build a hunt across multiple user-provided indexes with Splunkbase-aware field knowledge
- enrich query results with GreyNoise noise and threat-intelligence classification
- look up Splunkbase add-on sourcetypes and CIM field mappings for a named vendor product

## Files to read

- [CLAUDE.md](CLAUDE.md): conventions, enforced invariants, and language traps for anyone (human or agent) changing this repo
- [SECURITY.md](SECURITY.md): what to report as a security problem, and how without making it public
- [QUERY_SKILL_PLAN.md](QUERY_SKILL_PLAN.md): the design record -- why each part was built, and what the model runs found
- [.claude/settings.json](.claude/settings.json): shared Claude Code defaults
- [.env.example](.env.example): optional local helper environment variables
- [examples/golden-prompts.md](examples/golden-prompts.md): golden prompt fixtures, each with the grader spec that runs against a model's answer
- [scripts/run_golden_prompts.py](scripts/run_golden_prompts.py): drives a model through every fixture with the skill loaded as a client would load it, then grades
- [scripts/grade_golden_output.py](scripts/grade_golden_output.py): grades a model's answer against a fixture's spec and the general rules, two of which are the validator's
- [scripts/tests/test_grade_golden_output.py](scripts/tests/test_grade_golden_output.py): unit tests for the grader and the runner's request shape, the model call stubbed
- [scripts/tests/test_addon_catalogue.py](scripts/tests/test_addon_catalogue.py): holds the add-on folder names in the skills to the ones read on Splunkbase, and a link to docs.splunk.com, which serves no page any more, to saying where the page was read
- [scripts/record_golden_run.py](scripts/record_golden_run.py): writes [examples/golden-run.json](examples/golden-run.json), a content hash of every file the model run depends on, taken at the moment of the run; the validator compares it to the tree and prints a NOTICE naming what changed since; `--result` must record every fixture passing, so a partial or failing run cannot silence the notice
- [scripts/tests/test_imports.py](scripts/tests/test_imports.py): fails on a Python file that imports a third-party package, other than the model's client in the golden run
- [scripts/tests/test_record_golden_run.py](scripts/tests/test_record_golden_run.py): unit tests for the marker: line endings do not change the hash, the watched set is a rule rather than a list, and only a run of every fixture with every fixture passing is recorded, by the runner or by hand; also reads the workflows as text: actions and packages pinned, Dependabot's waiting period, no push to `main`, the parts the mutations run in and the jobs the `validate` check stands for
- [scripts/check_agent_startup.py](scripts/check_agent_startup.py): fails on a tracked file that makes an agent or editor run something unasked; [scripts/agent-startup-allow.json](scripts/agent-startup-allow.json) lists what may stand in each folder, so a new file needs its line there
- [scripts/tests/test_check_agent_startup.py](scripts/tests/test_check_agent_startup.py): plants each kind of file that guard refuses, and runs the guard over this repository
- [scripts/tests/test_waf_engines.py](scripts/tests/test_waf_engines.py): runs the WAF rules, in Apache and nginx with ModSecurity where they are installed and through stand-ins for the F5 iRule and the Akamai file
- [scripts/validate-skill-pack.ps1](scripts/validate-skill-pack.ps1): local validation for metadata, links, helpers, and encoding
- [scripts/tests/validate-skill-pack.tests.ps1](scripts/tests/validate-skill-pack.tests.ps1): unit tests for the validator's helper functions, including regression coverage for past defects
- [scripts/tests/mutation-check.py](scripts/tests/mutation-check.py): reintroduces each bug the tests exist for and asserts it is caught, and proves every validator and grader check fires; runs whole, or one part of its list (`--part`) in several processes (`--jobs`), which is how CI runs it on Linux, and the mutations that PowerShell judges alone (`--powershell`: the validator's, and those of the validator's own code and its module's installer that the PowerShell suite judges), which is how CI runs the same parts a second time on Windows
- [scripts/install-powershell-yaml.ps1](scripts/install-powershell-yaml.ps1): installs the validator's one PowerShell module, for you and for the CI jobs that run the validator: one version, held to its SHA-256, with retries
- [scripts/tests/test_mutation_setups.py](scripts/tests/test_mutation_setups.py): reads the mutation list without running it and fails when a mutation's text is gone from its file or stands there twice, which the harness itself reports only when that mutation's turn comes; also holds the harness to what a run in parts must not lose: every mutation in exactly one part, a part that counts what it ran, a baseline before and after
- [scripts/required-checks.txt](scripts/required-checks.txt): the inventory of checks the validator must perform, cross-checked against it in both directions
- [scripts/tests/shared-rule-cases.json](scripts/tests/shared-rule-cases.json): the cases for the rules the validator and the grader both implement, read by both suites so a rule that drifts between the two tools fails one of them
- [splunk-data-dictionary-builder/scripts/build_splunk_dictionary.py](splunk-data-dictionary-builder/scripts/build_splunk_dictionary.py): the helper script the Local Setup section runs
- [splunk-data-dictionary-builder/SKILL.md](splunk-data-dictionary-builder/SKILL.md): skill for building Splunk data dictionaries, including the JSON output shape
- [splunk-data-dictionary-builder/references/workflow.md](splunk-data-dictionary-builder/references/workflow.md): discovery strategy, CIM coverage, and query-builder handoff
- [splunk-data-dictionary-builder/tests/test_build_splunk_dictionary.py](splunk-data-dictionary-builder/tests/test_build_splunk_dictionary.py): unit tests for the dictionary builder helpers, including regression coverage for past defects
- [splunk-sentinel-query-builder/agents/openai.yaml](splunk-sentinel-query-builder/agents/openai.yaml): UI metadata and default skill prompt
- [splunk-sentinel-query-builder/agents/codex-gpt-5.4.yaml](splunk-sentinel-query-builder/agents/codex-gpt-5.4.yaml): detailed Codex/OpenAI companion helper
- [splunk-sentinel-query-builder/agents/claude-opus.yaml](splunk-sentinel-query-builder/agents/claude-opus.yaml): companion helper for Claude-style prompting
- [splunk-sentinel-query-builder/SKILL.md](splunk-sentinel-query-builder/SKILL.md): main skill instructions
- [references/query-workflow.md](splunk-sentinel-query-builder/references/query-workflow.md): query workflow
- [references/cim-vendor-alignment.md](splunk-sentinel-query-builder/references/cim-vendor-alignment.md): CIM data models and vendor sourcetype mappings
- [references/splunk-to-kql-mapping.md](splunk-sentinel-query-builder/references/splunk-to-kql-mapping.md): translation support
- [references/sentinel-table-catalog.md](splunk-sentinel-query-builder/references/sentinel-table-catalog.md): the provenance registry for Sentinel table names
- [references/data-dictionary-integration.md](splunk-sentinel-query-builder/references/data-dictionary-integration.md): internal URL usage
- [references/examples-and-troubleshooting.md](splunk-sentinel-query-builder/references/examples-and-troubleshooting.md): prompt patterns and failure handling
- [references/model-guidance.md](splunk-sentinel-query-builder/references/model-guidance.md): model-specific prompt tuning
- [references/agentic-ai-attacks.md](splunk-sentinel-query-builder/references/agentic-ai-attacks.md): agentic AI attack frameworks (ARTEX, CAIRN, CyberStrikeAI, PentAGI, STRIX, HexStrike-AI): what they are, the MITRE ATT&CK techniques their operators were observed using, verified IOCs, and detection starters, plus a section of 2026-12-10 written from the public source code of two tools (ARTEX as distributed at github.com/failsafe-security/artex, and CyberStrike at github.com/CyberStrikeus/CyberStrike, which is a different code base from CyberStrikeAI and is not one of the six), and dated sections of newer reporting to 2026-12-23, among them the skills.sh campaign of malicious agent skills; the assets live in [examples/agentic-ai-attacks/](examples/agentic-ai-attacks/) (IOC CSV, ATT&CK Navigator layer, Splunk saved searches and unscheduled hunts, Sentinel rules, hunting KQL, lookups, and [WAF rules](examples/agentic-ai-attacks/waf/README.md) for F5, Akamai and ModSecurity)
- [scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py): keeps the IOC CSV, the Navigator layer and the reference doc's technique table consistent with each other, and the WAF rule pack consistent with the IOC CSV; and pins what can be pinned in the rule and hunt files without running them (unique identifiers, catalogued Sentinel tables, a time bound on every table a hunt reads, a Splunk hunt for each Sentinel hunt from H-AGT-032 with the same lists and thresholds, the same thresholds in a rule written for both platforms, hunts unscheduled and bounded, every cited technique live in the vendored ATT&CK 20.1 list `scripts/tests/attack-enterprise-20.1.tsv`, and a block action only on an indicator read at its source)
- [scripts/export_agentic_hunts.py](scripts/export_agentic_hunts.py): writes the agentic-AI hunts as JSON, one record per hunt with its Sentinel query, its Splunk search and time window, its placeholders and the ATT&CK techniques it cites, for an agent or tool that wants the hunts as data; see [Importing the hunts into your own agentic hunter](#importing-the-hunts-into-your-own-agentic-hunter)
- [scripts/tests/test_export_agentic_hunts.py](scripts/tests/test_export_agentic_hunts.py): reads the two hunt files again with the pack suite's own parsers and compares (every hunt exported, each query and each Splunk window as written), pins the list of Sentinel-only hunts, breaks a copy of the two files one way at a time and requires the export to stop, and runs the commands and the Python this README shows; the one loss the exporter cannot tell, a Sentinel-only hunt whose header line is deleted outright, has a test that says so by name
- [scripts/export_behaviors.py](scripts/export_behaviors.py): writes the downloadable behavior list, `behaviors.csv` and `behaviors.json`, one record per hunt, rule, WAF rule and Morpheus agent hunt; see [Download the behaviors and port them to your own environment](#download-the-behaviors-and-port-them-to-your-own-environment)
- [scripts/tests/test_export_behaviors.py](scripts/tests/test_export_behaviors.py): holds the committed list to what the exporter writes today, reads every id in the source files a second way, requires each behavior to name its log sources, runs the commands and the Python this README shows, and holds the lookups README's "used by" column to the lookups each search reads
- [splunk-enrichment-query-builder/SKILL.md](splunk-enrichment-query-builder/SKILL.md): multi-index enrichment skill instructions
- [splunk-enrichment-query-builder/references/splunkbase-app-catalog.md](splunk-enrichment-query-builder/references/splunkbase-app-catalog.md): Splunkbase add-on sourcetypes, key fields, and CIM mappings
- [splunk-enrichment-query-builder/references/multi-index-patterns.md](splunk-enrichment-query-builder/references/multi-index-patterns.md): SPL patterns for multi-index search and iteration
- [splunk-enrichment-query-builder/references/greynoise-integration.md](splunk-enrichment-query-builder/references/greynoise-integration.md): GreyNoise SPL commands, lookups, and enrichment patterns
- [splunk-enrichment-query-builder/references/splunk-cloud-index-management.md](splunk-enrichment-query-builder/references/splunk-cloud-index-management.md): Splunk Cloud index properties, stack types, and REST API

## Practical note

This repo does not replace knowledge of your own environment. The best results come from combining the skill with:

- real indexes or tables
- real field names
- real detection goals
- real internal documentation

That combination is what turns the output from "generic SIEM prompt" into something operational.
