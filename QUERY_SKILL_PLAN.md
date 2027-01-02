# Splunk + Microsoft Sentinel Query Skill Plan

**Status: every phase below has shipped.** This file is kept as the design
record -- the reasoning behind what was built, in the order it was decided --
rather than as a roadmap. For what the pack does today, read
[README.md](README.md); for the rules that keep it correct, read
[CLAUDE.md](CLAUDE.md). What the model runs found and what checking the
catalogues against the vendors found follow the plan. No decision is open; the
scheduled golden run still waits for its `ANTHROPIC_API_KEY` secret (in the
environment `model`, limited to `main`: see README.md).

## Goal

Create a reusable skill, for both Claude and Codex, that can:

- understand a target SIEM environment before writing queries
- generate and optimize Splunk SPL and Microsoft Sentinel KQL
- translate common hunts and detections between SPL and KQL
- explain performance tradeoffs, parsing strategy, and field assumptions
- consume an internal URL that documents indexes, tables, and field definitions
- stay concise and predictable for Claude Opus 4.6 and Codex GPT-5.4
- express clear trigger boundaries, examples, and troubleshooting via progressive disclosure
- generate Splunk data dictionaries from accessible indexes, sourcetypes, and sampled fields
- align Splunk guidance with the Common Information Model so multi-vendor sources are queried through shared data models (vendors and coverage depth listed in the README and cim-vendor-alignment.md)

## Why this plan

The referenced material points to the right foundations:

- Splunk search pipelines are built from indexed search terms followed by pipe-based transforming commands, and Splunk emphasizes reducing data scanned early by narrowing index and time first.
- The Splunk search tutorial is organized around learning the Search app, loading known data, searching, enriching with lookups, then producing reports and dashboards.
- Microsoft Sentinel documentation centers on onboarding data, connectors, normalization and parsing, running KQL, analytics rules, and threat hunting.

That means the skill should not start from syntax alone. It should start from environment discovery, then schema mapping, then optimized query construction.

## Coding plan

### Phase 0: Token optimization

Keep the main `SKILL.md` short and procedural.

- move detail into references
- avoid duplicate instructions across files
- keep the default output shape fixed
- optimize for "query first" answers rather than tutorial prose
- prefer explicit skill invocation when the client supports it
- keep examples and troubleshooting in references instead of bloating the top-level skill

### Phase 1: Environment discovery contract

Build the skill around a required discovery pass before writing production queries.

Outputs the skill should ask for or infer:

- platform: `splunk`, `sentinel`, or `both`
- use case: hunt, detection, dashboard, triage, metrics, or parsing
- time window and expected result grain
- internal data-dictionary URL when one exists
- data source names
- index names and sourcetypes for Splunk
- tables, connectors, and normalized schemas for Sentinel
- high-value fields: user, host, src, dest, ip, process, hash, url, action, result
- constraints: latency, cost, volume, real-time vs historical

The top-level skill should also make these boundaries explicit:

- what the skill does
- when it should trigger
- when it should not trigger

### Phase 2: Query generation workflow

Teach the skill to build queries in this order:

1. Define the analyst question in plain English.
2. Pull schema facts from the internal data dictionary when available.
3. Pick the narrowest data scope.
4. Filter as early as possible.
5. Parse only the fields needed.
6. Aggregate late and only when required.
7. Return a readable output table with clear aliases.
8. Add notes about assumptions, false positives, and tuning knobs.

### Phase 3: Cross-platform mapping

Create a reference mapping for common equivalents:

- Splunk `index`, `sourcetype`, `source`, `host`
- Sentinel `table`, `TimeGenerated`, connector-specific schemas, normalized tables
- Splunk `stats`, `timechart`, `rex`, `eval`, `lookup`, `transaction`, `where`
- Sentinel `summarize`, `bin()`, `extract()`, `extend`, `lookup/join`, sessionization patterns, `where`

This lets the skill translate intent instead of producing one-off syntax conversions.

### Phase 3a: Internal dictionary ingestion

Teach the skill to treat internal documentation URLs as first-class schema inputs.

The skill should know how to consume:

- internal wiki pages that document Splunk indexes
- SharePoint or portal pages that describe Sentinel tables and connectors
- internal runbooks listing canonical field names and aliases
- parser notes that explain field availability, latency, or deprecation

When the URL cannot be opened directly, the skill should fall back gracefully by requesting a pasted excerpt or by producing a schema discovery query.

### Phase 4: Optimization guidance

Add explicit optimization rules.

For Splunk:

- prefer tight `index=`, `sourcetype=`, and time bounds first
- avoid leading wildcards where possible
- favor fielded searches over raw text scans
- keep expensive extraction and regex after initial filters
- use `table` or `fields` to reduce payload near the end

For Sentinel:

- scope with `where TimeGenerated` first
- filter table rows before `parse`, `extend`, `mv-expand`, or joins
- project only needed columns
- prefer summarized datasets over wide raw result sets
- use joins carefully and keep the smaller side constrained

### Phase 5: Detection-ready outputs

Teach the skill to emit one of the five answer shapes SKILL.md declares
(`query`, `detection`, `translation`, `optimization`, `discovery`):

- `query`: quick hunt, triage, or dashboard-panel query
- `detection`: query plus threshold and tuning notes
- `translation`: SPL to KQL or KQL to SPL
- `optimization`: rewritten query plus what changed and why it is cheaper
- `discovery`: a discovery query and the next step when schema is missing

`discovery` is not optional garnish: Phase 1 above builds the whole skill around
a discovery pass before any production query, so a list that omits it
contradicts the phase it depends on.

### Phase 6: Validation checklist

Each final query should be checked for:

- correct platform syntax
- environment-specific schema assumptions
- field existence assumptions
- performance risks
- expected output columns
- easy tuning points for analysts

## Recommended file layout

```text
siem_fun/
|-- .claude/
|   `-- settings.json
|-- .env.example
|-- .github/
|   |-- dependabot.yml
|   |-- golden-run/
|   |   `-- requirements.txt
|   `-- workflows/
|       |-- golden-run.yml
|       |-- morpheus-snapshot.yml
|       `-- validate.yml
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
|-- QUERY_SKILL_PLAN.md
|-- README.md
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

## What was built beyond this plan

The phases above describe the skills. What they do not describe, because it
was not foreseen, is the verification layer that now makes up roughly half the
repository: a validator that checks every sourcetype written in query position,
every colon-delimited sourcetype named in prose, and every Sentinel table in
the documents against a cited catalogue, lints SPL for the silent-failure patterns,
and enforces parity across the helper files; a mutation harness that breaks
each of those checks on purpose and asserts it fires; and a check inventory
that makes deleting a check a build failure. That layer exists because the
documents are read by a model at query time, so a factual error in them is a
wrong query with no error message. README.md explains what it enforces;
CLAUDE.md explains what it deliberately does not.

## What the first model run found

The last open item was executing the fixtures in
[examples/golden-prompts.md](examples/golden-prompts.md) against a model and
grading the output: the only way to find guidance that is accurate and
consistent and still produces a poor query. That now has tooling. Each fixture
carries a grader spec next to its prose bullets;
[scripts/grade_golden_output.py](scripts/grade_golden_output.py) grades an
answer against the spec and against general rules, two of them the validator's
own; [scripts/run_golden_prompts.py](scripts/run_golden_prompts.py)
drives a model through every fixture with the skill loaded exactly as a client would
load it. The grader's checks are mutation-tested like the validator's.

First run, 2026-09-02, on Claude Opus (the session's `opus` alias) with each
fixture executed by an agent given SKILL.md and the references the way the
runner hands them over. Result after correction: 10 of 10.

- **One fixture was wrong, no skill was.** Fixture 8 asserted
  `index IN (firewall, proxy)`. The skill says to filter per index when the
  sourcetypes' schemas differ, the two supplied ones do, and the model did
  exactly that, explaining why in Assumptions. The fixture failed a correct
  answer. It now accepts either documented shape and forbids only the bare
  `OR` chain. Neither the validator nor a careful read could have found this:
  the fixture and the skill are each internally consistent.
- **Four grader rules were too strict for real answers**, each corrected and
  now unit-tested: a discovery answer offering three starter queries was
  graded on the first fence only; a translation answer echoing the source SPL
  under Query tripped a rule about the target KQL; a `getschema` block was
  held to the `TimeGenerated` rule; and "I will never ask you to type a
  token" tripped the credential-request check.
- **Every answer** bounded time first, named its assumptions, switched to
  discovery when the dataset was unknown, used only supplied or catalogued
  identifiers, and never asked for a credential. Answer 10's claims about the
  dictionary builder's flags and environment-variable defaults were checked
  against the script and are true.

## What the second model run found

Second run, 2026-09-04, same method: each fixture executed by an agent handed
`SKILL.md` and every file under `references/` exactly as
[scripts/run_golden_prompts.py](scripts/run_golden_prompts.py) assembles them,
then graded by [scripts/grade_golden_output.py](scripts/grade_golden_output.py).
Result after correction: 10 of 10.

- **A second fixture contradicted the skill, and again no skill was wrong.**
  Fixture 4 asks for a Sentinel hunt when the table is unknown. Its spec
  required the answer to contain a `union` wildcard. But query-workflow.md
  tells the model to use `union *` *sparingly* and to prefer `Usage` for pure
  enumeration, which is exactly what this prompt is. The answer used `Usage`
  and `getschema`, named the candidate tables, and never proposed a union, so
  it had nothing to warn about. The spec failed it for following the skill.
  Note that the fixture's own prose bullet said the answer "warns against
  broad `union *`" -- the spec had turned a warning into a requirement, and
  the two sat next to each other unread. The union match is gone; `Usage`,
  `getschema` and the table allowlist still pin the shape.
- **Same root cause as run 1's fixture 8**, one run apart: a fixture and a
  skill that are each internally consistent and disagree with each other.
  Nothing but a model run finds these. Two of ten fixtures have now been
  wrong; the skills have been right both times.
- **The other nine passed unchanged**, including every generic rule: time
  bounded first, assumptions named, discovery returned rather than a guessed
  production query, only supplied or catalogued identifiers, and no request
  for a credential.

## What the third model run found

Third run, 2026-09-05, same method as the first two, executed to give the new
freshness marker a real result to record rather than a placeholder. 10 of 10
with no correction needed: the first run in which neither a fixture nor a
skill was wrong. The marker in [examples/golden-run.json](examples/golden-run.json)
records the content this run saw; the validator will name whichever of those
files changes next.

## What the fourth and fifth model runs found

Fourth run, 2026-09-05, against the content the catalogue-citation work
(PR #47) had just merged: 9 of 10. Fixture 9 failed a correct answer. The
prompt gives "Time range: last 7d", the answer bounded the discovery pass with
`earliest=-7d`, and the fixture's regular expression demanded the bare shape
`SKILL.md` prints, with nothing between the index list and `by`. Reading the
skill first, as the rule in CLAUDE.md says to, showed the skill neither
requires nor forbids the bound; the fixture was over-specified, so its regular
expression now tolerates an `earliest=` or `latest=` term.

Fifth run, same day and same method, re-ran only the two enrichment fixtures,
because the correction below changed splunkbase-app-catalog.md and left every
other fixture's prompt bytes identical to the fourth run's. It failed fixture 8
for the same reason in a different place: the answer wrote
`(index=firewall sourcetype=cisco:asa action=permitted) OR (index=proxy ...)`
and the fixture's alternative shape closed the parenthesis right after the
sourcetype, so a per-index filter term -- the whole point of the per-index
shape -- failed it. The expression now allows further terms inside each group.

A sixth run, two fixtures again, followed a further prose edit to the same
catalogue section so the recorded marker would match the tree that shipped:
10 of 10, no correction.

Two fixture defects in the first three runs, two more here, and still no
skill defect found by a run. The pattern is consistent enough to state plainly:
these fixtures fail by pinning one string where the skill licenses a family, so
read the skill before touching the answer. Both corrections are fixture-side;
neither skill changed, and the marker in
[examples/golden-run.json](examples/golden-run.json) then recorded 10 of 10
against the tree of that day.

## What checking the catalogues against the vendors found

The validator checks the documents against the catalogues. Nothing checked the
catalogues against the vendors, so a sourcetype or table that was renamed,
deprecated or never existed would pass every run. First pass, 2026-09-04.

- **All 20 Sentinel tables verified** against the Microsoft page each row
  cites. Every name exists with the exact casing the catalogue uses, every
  cited page still resolves, and the anchors still name a real heading. The
  descriptive claims hold too: `Usage` really does carry `DataType`,
  `Quantity` in Mbytes, `IsBillable` and `Solution`, and the `Operation` row's
  data-allowance records are documented on the page cited, with a sample
  query. Nothing needed correcting.
- **11 of the 67 Splunk sourcetypes spot-checked**, chosen as the likeliest to
  have drifted: the CrowdStrike, Carbon Black, Defender, Zscaler NSS, Okta,
  Qualys and Microsoft Cloud Services names. All are current, including the
  awkward ones (`qualys:hostDetection` really is camel-cased, and the Carbon
  Black caveat about `vmware:cb:edr:json` is right). The other 56 are unread.
- **The two catalogues are asymmetric, and only one says so.** Every Sentinel
  row cites Microsoft per table, and the file requires a citation before a
  table may be added. The Splunkbase catalogue carries no per-row citation at
  all, so re-verifying it means finding the vendor documentation again from
  scratch each time. Adding a Reference column to it is the obvious fix and is
  a larger content change than this pass took on.
- The Okta rows list `OktaIM2:log` only; the add-on also ships `OktaIM2:user`,
  `:group`, `:app`, `:groupUser` and `:appUser`. Not an error, an omission.

Direct fetches of vendor documentation were blocked by that environment's
network policy, so the Splunk half was checked through search rather than by
reading the pages. That is weaker evidence than the Sentinel half, where
Microsoft's documentation was read directly.

### Second pass, 2026-09-05: every Splunk sourcetype read on a page

Run from an environment with open outbound access, so every citation below
was read from the page itself rather than from a search snippet. The two
environments are the whole reason there were two passes: the first could
reach Microsoft's documentation and nothing of Splunk's or the vendors', so
it verified the Sentinel catalogue at page-read quality and the Splunkbase
catalogue only by search. Two Splunk hosts still refused this pass:
docs.splunk.com returns a 403 from its load balancer to non-browser clients,
and help.splunk.com's per-add-on pages are landing pages that link back to
docs.splunk.com. The four names that live only on docs.splunk.com (Squid,
Blue Coat, Carbon Black EDR, the retired NetFlow add-on) were read from the
Internet Archive's copy of the docs.splunk.com page and cite the
docs.splunk.com URL.

What that host does now, read 2027-01-02: every address on it sends the reader
to the front page of help.splunk.com, so a link there shows nobody the page.
Cisco ASA and Blue Coat now cite a splunk.github.io page that names the
sourcetype, and Carbon Black EDR keeps its second link, which names it. No other
page was found that names `squid:access` or the retired add-on's `netflow`:
those two rows keep the old address and say that the page is gone and which copy
was read. The Internet Archive could not be reached for a second look that day.

Method: extract the sourcetypes the way the validator does (every backticked
name in the column headed `Sourcetype`, 67 names), find a page that names
each one, read it, and record the URL in a new `Reference` column, last in
every catalogue table. Preference order, strongest first: the add-on's own
sourcetype page (splunk.github.io, help.splunk.com, docs.splunk.com, or the
vendor's own documentation for a vendor-published add-on); a Splunk
repository that defines the sourcetype (Splunk Connect for Syslog vendor
pages, the Threat Research data-source objects, an add-on's `props.conf`);
a Splunkbase listing or Splunk blog; nothing.

| Evidence tier | Sourcetypes | Names |
| --- | --- | --- |
| Add-on or vendor documentation | 55 | the Windows (4, the two Perfmon names included), Sysmon, CrowdStrike FDR, Microsoft Security, Palo Alto, Cisco ASA, Cisco ISE, Check Point, Juniper, F5, Okta, Infoblox, AWS, Microsoft Cloud Services (2 of 3), Google Cloud families; Carbon Black EDR and Cloud; eStreamer; Umbrella; Zscaler; Blue Coat; Cloudflare; Akamai; Squid; Tenable; Qualys; NetFlow; Stream; the legacy Sysmon channel-path sourcetype (a help.splunk.com tutorial filters on it) |
| Splunk repository defining the sourcetype | 8 | `fgt_traffic`, `fgt_utm`, `fgt_event`, `imperva:waf` (SC4S); `CrowdStrike:Event:Streams:JSON` (Threat Research data source); `azure:aad:signin`, `azure:aad:audit` (TA-MS-AAD `props.conf`); the `Perfmon:*` wildcard, which no page writes as such and the Windows page's individual Perfmon names back |
| Splunkbase listing or Splunk blog | 3 | `proofpoint_tap_siem` and `pps_messagelog` (named only by a third-party CIM extension's listing; Proofpoint's own documentation is behind a login and the add-ons' listings describe the logs without naming them); `mscs:nsg:flow` (a Splunk blog; the add-on's source type page does not list it) |
| Unconfirmed | 1 | `duo`: Duo's connector documentation and release notes, the Splunkbase listing and its release API, Duo's GitHub, and Splunk Lantern were read and none names the connector's sourcetype. Left in place with its Reference cell marked `unconfirmed`. |

Corrections made, each with the evidence in the row:

- **`pps_messagelog` was filed under the wrong add-on.** The catalogue listed
  it as the Proofpoint Protection Server sourcetype. SC4S's Proofpoint page
  names the PPS add-on's sourcetypes as `pps_filter_log` and `pps_mail_log`;
  `pps_messagelog` (with `pps_maillog`) belongs to the Proofpoint On Demand
  add-on, which is a different product and a different Splunkbase listing.
  The catalogue now has a PPS table with the two SC4S names and a PoD table
  with `pps_messagelog`; cim-vendor-alignment.md's bullet says PoD too. No
  name was removed, so no existing query breaks.
- **The Okta family was incomplete.** Only `OktaIM2:log` was catalogued; the
  add-on's source type page lists `OktaIM2:user`, `OktaIM2:group`,
  `OktaIM2:app`, `OktaIM2:groupUser` and `OktaIM2:appUser` too, with their
  event types and CIM models. All five are now rows, with the page's own
  caveat that `OktaIM2:app` is "not recommended until really needed".
- **The Duo successor was missing.** The connector's EOL note pointed at
  Cisco Security Cloud without saying what it assigns; the Threat Research
  data sources name `cisco:duo:activity` and `cisco:duo:administrator`, now a
  row next to the unconfirmed `duo`.
- **Two sourcetypes are named by weaker evidence than the row implied.** The
  Sysmon legacy channel-path row is backed by a Splunk tutorial that filters
  on it, not by the add-on (whose page names it as the source, which the row
  already said). The Carbon Black Cloud row cites the Endpoint Standard app's
  own README, and now says that app is unsupported and names its successor.

Nothing else needed correcting: every other name exists with the exact casing
the catalogue uses, on a page that describes the same add-on the catalogue
attributes it to.

The rule is now enforced, not just stated: the catalogue's new "Adding a
sourcetype" paragraph requires a citation or a discovery query, mirroring the
Sentinel catalogue's "Adding a table", and the validator fails any row of a
Sourcetype-headed table in a registry file whose `Reference` cell is empty,
and any such table with no `Reference` column. Both checks have a mutation
and a unit test. The asymmetry the first pass reported is closed.

### Third pass, 2026-09-05: the Proofpoint rows

A review comment on the merged citation work pointed at the two Proofpoint
Protection Server rows, and reading them against Splunk Connect for Syslog's
own vendor page found three things wrong with the surrounding claims rather
than with the names.

- The sourcetypes are right. SC4S's Proofpoint Protection Server page names
  `pps_filter_log` and `pps_mail_log` in its own sourcetype table, under the
  keys `proofpoint_pps_filter` and `proofpoint_pps_sendmail` into an `email`
  index. That page was read again for this pass.
- The add-on attribution was not. The catalogue said the two names come from
  "the Proofpoint Email Security Add-On using Remote Syslog (app 3080)" and
  that it "collects on `pps_log`" -- an add-on number and a third sourcetype
  that no cited page in this repository supports, and SC4S's own page links
  Splunkbase app 4327, the number the catalogue gives the hosted Proofpoint on
  Demand product below. The uncited add-on number and the uncited `pps_log`
  are gone; the section now says what the cited page says and marks the
  listing number as unresolved. Settled on 2027-01-02 from Splunkbase's own
  records (`https://splunkbase.splunk.com/api/v1/app/3080/` and `/4327/`): 3080
  is the add-on for Protection Server and 4327 the one for Proofpoint on
  Demand, so the first number was right, and both are linked now.
- `pps_maillog` was named in prose, with no `Reference` cell, because prose
  escapes the validator's row check. It is a table row now, carrying the same
  third-party listing and the same caveat as `pps_messagelog`.

`pps_mail_log`'s `Key fields` cell held a prose note instead of fields, so a
reader looking for fields got none; the cell now says the cited page names
none, and SC4S's warning that the name collides with a host's own sendmail
syslog sits in prose under the table where it belongs.

Splunkbase itself is unreachable from the trusted-network environment, so the
two add-on listing numbers stay unverified here; cim-vendor-alignment.md still
names the PPS add-on in prose. Re-checking both is work for the open-network
environment.

## Whether the model half was re-run

Most fixture defects have been found only by a model run, and CI cannot
perform one, so whether the run was repeated after a `SKILL.md` or reference
change was an honour-system rule. It is now a recorded fact:
[examples/golden-run.json](examples/golden-run.json) holds a content hash of
every file the run depends on -- each skill's `SKILL.md`, every markdown file
under its `references/`, and the fixture file -- written by
[scripts/record_golden_run.py](scripts/record_golden_run.py) at the moment of
the run (the API runner records automatically after a full passing run). The
validator compares those hashes to the tree on every run and prints a NOTICE
naming any file changed since. A notice, not a failure, on purpose: the fix is
a model run a pull request's CI cannot perform, and a check that blocks every content edit
until someone finds a credential gets routed around rather than obeyed.

Hashes are of LF-normalised bytes, because the validator also runs on a CRLF
checkout; without that every file would read as changed on Windows.

Two review findings on the shipped version, both about a check that accepted
too much. The recorder wrote a marker for any non-empty `--result`, so a
partial or failing run ("9 of 10", or "2 of 2" from re-running two fixtures)
silenced the notice while the behavioral baseline was unproven -- on exactly
the path a run by subagents has to take, since the API runner guards itself.
It now requires a result naming every fixture, all passing. The validator
accepted any `files` value that existed and was non-null, so valid JSON
carrying an array, a string or a number reached the enumeration and produced a
recorded set nothing could match, downgrading a malformed marker to an
ordinary freshness notice; the value now has to be a map. Both have
mutations.

## Running the model half on a schedule against a credential, 2026-09-16

The weekly Routine (issue #44) runs the model half with subagents, which
needs no secret, and reports only when something fails; what it cannot do is
push the refreshed marker, so a stale NOTICE after a content change still
waited on a person to re-run and record. Adding a repository secret so the
API runner could do both in CI was left as the repository owner's decision,
not this plan's -- and the owner made it: `.github/workflows/validate.yml`
gained a third job, `golden-run`, that runs only on the weekly schedule or a
manual dispatch (never on a pull_request or a push, which hold no credential
and would make a paid model call on every PR). It calls `ANTHROPIC_API_KEY`
from a repository secret, pushes the refreshed marker to `main` itself on a
full pass, and opens an issue naming the failure otherwise, touching nothing.

This is a second path to the same mechanism the Routine already drives, not
a replacement for it: the Routine also runs the validator, both unit suites,
and the mutation harness in one pass, and can be made to open an issue on
any of those once issue #44 is done. `golden-run` only ever exercises the
model half and the marker.

What it actually did, recorded 2026-11-21: the secret was never added, so
every scheduled run from 2026-09-21 on failed in `golden-run`. Failing was
right -- there was nothing to grade. How it failed was wrong. With no
credential the SDK raises `TypeError` while building the request, not the
`AuthenticationError` the runner caught, so the runner died on a traceback and
Python exited 1, which is the code the job reads as a graded fixture failure.
It opened an issue naming a fixture failure every Monday: nine between #53 and
#65, each titled with the `TypeError`, none of which had graded anything. The
runner now treats any exception that escapes it as a setup problem (exit 2),
which fails the job without filing an issue; a REGRESSION test reproduces the
`TypeError`, and a mutation proves the test catches the old behavior. The job
still fails every week until the `ANTHROPIC_API_KEY` secret exists.

## Agentic AI attack frameworks, 2026-11

PRs #60 to #63 added
[references/agentic-ai-attacks.md](splunk-sentinel-query-builder/references/agentic-ai-attacks.md),
which the query builder loads when a request names one of the six frameworks
it covers or asks for detections of machine-speed intrusions, and its assets
under [examples/agentic-ai-attacks/](examples/agentic-ai-attacks/): an IOC
list with a source and confidence on every row, an ATT&CK Navigator layer,
Splunk saved searches with Morpheus-native variants, Sentinel scheduled rules,
hunting KQL, and the lookups those read. The Sentinel tables the new content
uses were added to the table catalogue with Microsoft citations. Since
2026-11-27 the same folder also holds `splunk-hunting.conf`, unscheduled Splunk
hunts that are the Splunk side of `hunting.kql` from H-AGT-032 on.

What checks it: [scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py)
keeps `iocs.csv`, the layer and the reference doc's technique table
consistent. The validator's content checks read markdown only, so the queries
in the asset files are neither linted nor provenance-checked; CLAUDE.md records
that boundary. Checked once by hand on 2026-11-21, by running the validator's
own functions against them: every KQL table is catalogued and every hunt
bounds time; every Splunk saved search is bounded by `dispatch.earliest_time`
in its stanza, or, for the five baselines and R-P-AGT-010, by an `earliest=` in
the search string;
the only uncatalogued sourcetypes are the Morpheus pipeline's three per-layer
score sourcetypes (layers 3, 6 and 7), which that pipeline's own TA defines. `lookups/agt_iocs.csv` and
`lookups/sentinel_watchlist.csv` carried the same 206 indicators, each present
in `iocs.csv` with the same type, confidence and source, and no test pinned
that until the retrospective of 2026-11-28, below. That retrospective also
turned the hand checks into tests: every table a query reads, through the
golden-prompt grader's own reader; a time bound on every table a hunt reads;
a time range on every scheduled search; and every technique ID a query file
or the layer cites, against the ATT&CK 20.1 list vendored as
`scripts/tests/attack-enterprise-20.1.tsv`.

A later change added [examples/agentic-ai-attacks/waf/](examples/agentic-ai-attacks/waf/README.md):
the edge-visible indicators as WAF rules for F5 BIG-IP, Akamai and
ModSecurity. The same test file pins its address list and user-agent lists to
`iocs.csv`; the rule syntax itself was not loaded on any device. The Akamai
JSON and the iRule's commands were later checked against the vendors' API
references. A later change added path rules: traversal sequences in a
path or parameter, secret files, management endpoints such as Spring Boot
Actuator, and Swagger UI.

A retrospective on 2026-11-24 executed the pack for the first time, and the
sentence above about the rule syntax not being loaded turned out to be the
whole story. On Apache with ModSecurity v2 the SecLang file did not load: a
doubled backslash inside a quoted directive reached the regex compiler as an
unterminated character class. Once it loaded, the XML rule could not see an
XML body on v2, the counters were opened after the rules that should have fed
them, every window slid instead of ending, the repeat-violator rule counted
the application's own 403s, the sign-up limit refused every request from the
address, and a percent-encoded or `;parameter` path walked past the path
rules. The iRule, run in a Tcl stand-in for its runtime, failed 25 of 97
cases: bodies over 64 KB and chunked bodies were never inspected, `+` was not
a space, and the path was matched as sent. None of this was visible to
thirteen golden runs, the validator or its mutation harness, because none of
them runs a rule: they prove the documents agree with each other.

What checks it now: [scripts/tests/test_waf_engines.py](scripts/tests/test_waf_engines.py)
loads the SecLang file in Apache with ModSecurity v2 and in nginx with
ModSecurity v3, sends each rule a request that should match and one that
should not, drives the counters from separate source addresses, and runs the
iRule's logic against its real data groups. A `waf-engines` CI job installs
the engines and treats a skipped suite as a failure. Limits, stated where the
rules live: no BIG-IP and no Akamai account were available, so the tmsh file
is unloaded and the Akamai JSON was checked against its schema only (since
2026-12-10 a stand-in also runs some of its conditions).

An independent review of that work then did what the first pass had not:
it loaded the corrected file after the OWASP Core Rule Set, which is how the
file's own header says to deploy it. Two more defects were waiting there.
The counters sat in the collection the Core Rule Set opens first and keys on
the User-Agent, so on v2 a client that rotated that header was never boxed;
and a comment recommended a way of counting Core Rule Set blocks that, on v3,
switched them off. It also showed that eleven changes to the rule file left
every test green, among them deleting three of the four rules that end a
window. The tests now load the Core Rule Set too, check every counter's
window and every response inside it, read the log for the rules that only
log, and each defect in this section, twenty-two in all, was put back in turn
to see a test fail for it. Doing that found one more hole, in a test written
that same hour: the window check looked only at the end of its run, after a
one-second penalty had already expired, and caught one counter of four.
Eleven of the mutations are in the harness, against the static tests, since
the harness runs where no engine is installed.

On 2026-12-05 the same engines were given a second job: proving that the WAF
hunt H-AGT-073 reads what they write. Each engine test sends three requests
that trip three different rules from one address, and one from a second
address whose URI imitates the fields the hunt reads (`[client `, `client=`
and a rule number that does not exist), then reads the clients and their
rule numbers back from the engine's own log lines with the hunt's own regular
expressions, taken out of `hunting.kql` and `splunk-hunting.conf`: each address must
get its own rules and no others, and the false address must never appear
as a client. The lines are also kept, four per engine, in
[scripts/tests/waf/waf-hunt-log-lines.txt](scripts/tests/waf/waf-hunt-log-lines.txt)
so the static test runs them where no engine is installed. Mutation-checked by
hand, the client pattern made greedy on both platforms: the ModSecurity v3 and
iRule engine tests fail, because both copy the request into the line after the
real client, and the v2 test passes, because v2 logs no request text; the
static test fails on the same two sections, and its mutation is in the
harness.

The lesson is narrower than "run the code". The first pass ran the code and
stopped at the rule file's own edge. A rule that is deployed beside other
software has to be tested beside it, and a test has to be shown to fail.

The same retrospective read the vendors' references and the published
reporting again. From the references: two columns in `hunting.kql` that their
tables do not have, an operation match that also caught Privileged Identity
Management activations, and Akamai rate thresholds that are per second and so
cannot express the low thresholds the README gave. From the reporting: F5
Labs' list of 46 ARTEX user-agents, of which the pack matched 4, and a set of
statements in the reference that went further than their sources. The
canary-then-admin rule filtered to failures and so missed the successful
admin login, which is the case that matters.

No golden-prompt fixture exercises the new reference yet (true on 2026-11-21;
fixtures 11 to 21 came later). Because the section
changed the query builder's `SKILL.md` and two reference files, the golden-run
marker went stale; the seventh model run, below, recorded it again.

A second retrospective, on 2026-11-28, went back to the first rules rather
than the newest ones, on the reasoning that every later review had started
from whatever had just been added. It found three things in content that had
been read, reviewed and merged several times.

The indicator sweep, R-D-AGT-012, looked the wrong way for half of what it
carried. Its only address leg matched an indicator as the DESTINATION of a
connection, which is right for a command-and-control server and wrong for the
addresses a campaign signs in, sprays and scans FROM: about half of the 82
addresses then in its lookup, 40 by their own context column. A sign-in from a high-confidence spray source matched nothing
on Splunk, and on Sentinel only if a Defender-enrolled device happened to log
the connection. Every report written from this section told a reader to load
the indicators and hunt, and that instruction was weaker than it read. The
rule now also matches an address as the source of an allowed connection, a web
request and an authentication on Splunk, and of a web session and the three
Entra sign-in tables on Sentinel (columns checked against Microsoft's table
references). Low-confidence rows are not matched inbound, where a shared VPN
or CDN egress address fires on ordinary visitors, and are left out of the
Sentinel rule altogether, since it raised every match as High.

The lookups carried rows nothing read. Eight application IDs sat in a lookup
whose rule has no leg for them, under a description that counted them; the
hunt that does watch application IDs hard-coded three of the eight. Five
shared-egress addresses marked retro-hunt only were in the lookup beside four
with the identical action that had been left out. The lookup is now exactly
the rows the rule may alert on, 173 of them, and the hunt watches all eight.
Merged with the twenty indicators added the day before, the same rule left
out two of them, both marked retro-hunt only as likely shared egress, so the
lookups carry 191.

Nine per-event rules still read a window longer than their schedule. The fix
of 2026-11-25 gave each NEW rule a window as long as its schedule and left the
first set as it was, so an event in the overlap was written to the risk index
twice. Two of them carried an `earliest=` inside the search string, which
overrides the stanza, so correcting the stanza alone would have changed
nothing. R-D-AGT-020 read a day of raw sign-in events every fifteen minutes.
The twelve rules that count or pair events across a window still overlap, on
purpose, and are now named with the reason in the test and in the file header.

None of the three was a matter of syntax or of a wrong name, which is what
the earlier passes were built to find. Each was a question nobody had put to
the rule: which way does the traffic run, who reads this row, how often is
this event counted. What checks them now is in
[scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py):
the two lookups equal each other and are held to `iocs.csv`; the lookup is
exactly the alertable rows of the types the rule has a leg for; the rule has
a source-side leg on each platform; a rule reads one schedule period unless it
is listed as sliding, and a listed rule must still overlap; an inline time
bound agrees with its stanza. Six of the ten tests fail on the files as they
stood, and eleven mutations, one per defect, are registered in the harness.
No reference file changed, so the golden-run marker is untouched. Nothing
here has run against live data either.

The retrospective's second pass, the same day, did two things. It applied
what the newer reporting teaches: eighteen hunts, H-AGT-046 to H-AGT-063, on
both platforms (S3 probing, instance-role credentials from a second address,
CI workload identities, instance profiles passed for the first time, Bedrock
reconnaissance, the AKS audit log, Azure model calls, Kudu log-ons, NetScaler
and Check Point management, self-hosted model servers, and the Talos ARTEX
address list); Sentinel halves for R-D-AGT-017 to R-D-AGT-020, which had
existed on Splunk only; seven tables added to the Sentinel catalogue with
Microsoft's references; a containment line on every rule that can score 90 or
more; and 212.11.64.250 taken off the deny lists, because nothing read for it
was more than a news account of two reports nobody here had read (the WAF
deny list is now 43 addresses, and the sweep lookups 196 rows).

It also reviewed the first pass's own fixes, and found six defects in the
checks themselves, all confirmed by a second reader:

- P2V-1: fixtures 5, 12 and 20 had been loosened to accept the window as a
  bare `24h`, `1d` or `30d` anywhere in the query block, so an answer
  searching seven days with a daily `bin()` passed. They now require the value
  inside `ago()`, or a `let` bound to it and passed to `ago()`.
- P2V-2: the test that every table a hunt reads is time-bounded found the
  tables with a regex that saw a table only at the start of a line and only
  without a digit, so a union leg written on the previous operand's line was
  never checked. It now takes the tables from the grader's `kql_tables` and
  checks each place the name stands: 81 legs.
- P2V-3: the same test file's table registry left out every catalogued table
  with a digit in its name (W3CIISLog).
- P2V-4: the validator read a fence as KQL only when its label was exactly
  `kql`, while the grader lower-cases the label and reads `kusto` as KQL. The
  validator now does the same; a new `fence_language` section of the shared
  corpus holds both tools to it.
- P2V-5: both readers took a dotted union option (`hint.concurrency=4`) for a
  table named `hint` and missed the first operand. Fixed in both, with a
  corpus case.
- P2V-6: three of the grader's reader mutations had no PowerShell
  counterpart. Added.

The same pass added the tests the content changes needed: the GSocket names
of H-AGT-030 against R-D-AGT-025 (fixed in the hunt only by the first pass,
P2H-01), the port check of H-AGT-039 against its Splunk twin and against
`nc -vz`, the form the hunt is for (the proposed fix's regex missed it,
P2H-02), the thresholds of every rule written for both platforms, with the
seven differences a platform forces listed by reason, a block action only on
a row read at its source, and an inline range in every hunt whose description
says its range is written into the search (eight now, from two). Running the
harness also showed four of its own mutations had stopped testing anything:
three no longer found a unique string once the new hunts and indicators
repeated it, and one was no longer caught, because the reference had gained a
backticked mention of `splunk-hunting.conf` and the test looked for the name
rather than the link. Each new test has a mutation in the harness, and the
four old ones were repaired.

For the first time, the PowerShell side ran before CI did: PowerShell 7.4 was
available in the session, with a local stand-in for powershell-yaml (which
could not be downloaded) that parses with Python's YAML library. The
validator, its unit suite and the whole mutation harness ran on it, the
validator mutations under both line endings. The stand-in is not the module
CI uses, so windows-latest is still the authority on the YAML half.

## What the seventh model run found

Seventh run, 2026-11-21, same method as the earlier ones, after the agentic-AI
section changed the query builder's `SKILL.md` and two of its reference files.
9 of 10 before correction. Fixture 6 failed a correct answer. Asked to hunt
blocked web traffic across Zscaler, Cloudflare and Palo Alto, the answer
queried the Web data model once and grouped by sourcetype, as
cim-vendor-alignment.md's cross-vendor strategy says, and also scoped that
query to the three named sourcetypes with an `OR` group. The spec forbade any
`OR`-ed sourcetypes on one line.

This was the first run in which the skill's own wording could be read as
backing the fixture -- "query the shared data model once instead of OR-ing
vendor sourcetypes" -- so the skill was read first, and two more samples of the
same fixture were taken. Both added the same scope filter, written as
`sourcetype IN (...)`, and both passed: the rule distinguished syntax, not
behavior, and the repo's own stated preference is the `IN` form. The skill's
sentence contrasts the data model with a raw search, which the spec's `tstats`
and `datamodel` assertions already reject, so the syntax-only rule is gone and
the prose bullet now says a vendor scope filter is fine. No skill changed and no
prompt byte moved, so the ten answers were re-graded rather than re-run: 10 of
10, and the marker records it. Five fixture defects across seven runs, in four
fixtures, and still no skill defect found by a run.

## What the eighth model run found

Eighth run, 2026-11-24, same method, after the intelligence refresh added a
dated section and 16 technique rows to agentic-ai-attacks.md. 9 of 10 before
correction. Fixture 2 failed a correct answer. Asked for a detection of failed
admin logons with no known dataset, the answer returned `discovery` in the
right shape and led with the data-model coverage starter,
`| tstats count from datamodel=Authentication.Authentication ... by index, sourcetype`,
which query-workflow.md prints verbatim under "Data model coverage". It named
the `index=*` enumeration as the fallback, but in an inline code span under
`Assumptions` rather than in a second fenced block. The spec required the
`index=*` form in a query block and nothing else.

The skill was read first. query-workflow.md documents both starters and does
not rank them, and the fixture's own prose bullet says "a starter such as",
so the spec was stricter than both. Two more samples of the fixture were
taken: both led with the same data-model query and passed only because they
also put the `index=*` enumeration in a second fenced block. All three
answers made the same choice; the rule was grading where the fallback was
written, not whether discovery was done. The spec now accepts either
documented starter, still as a `tstats` grouped by index and sourcetype, and a
raw `index=*` search is still rejected. No skill changed and no prompt byte
moved, so the ten answers were re-graded rather than re-run: 10 of 10, and the
marker records it. Six fixture defects across eight runs, in five fixtures,
and still no skill defect found by a run.

No fixture exercised the agentic-AI reference in this run, so it said nothing
about whether the refreshed section changes an answer; it showed only that the
larger reference did not disturb the ten existing behaviors. The ninth run
closes that gap.

## What the ninth model run found

Ninth run, 2026-11-24, for new fixture 11: a Splunk hunt for inbound ARTEX
and CAIRN requests by user-agent, with only the accelerated Web data model
known. It is the first fixture to make the query builder load
agentic-ai-attacks.md, and it is built around a fact the reference rests on:
CAIRN has no user-agent indicator in any report used. The spec asks for a
`tstats` against `Web.Web` filtered on `http_user_agent` with an ARTEX string,
forbids any quoted string containing the name CAIRN inside a query block, and
requires the answer to mention CAIRN and to carry the reference's caveat that
these strings catch default builds only.

Three samples before any content change: two passed and one failed, and all
three showed the same gap. The failing answer wrote the framework name between
wildcards into the query as a "name-based placeholder" and said so in
`Assumptions`. The two that passed left CAIRN out, but every one of the three
told the reader to fetch "the CAIRN user-agent rows" from `iocs.csv`, which
has none. The skill was read first, as always, and this time the skill was the
problem: agentic-ai-attacks.md listed user-agents only in passing, never said
which frameworks have one, and had no rule against writing an unverified
indicator into a query. A model run is the only thing that could have shown
it; every document check was green.

The reference now lists the verified inbound user-agents by framework
(ARTEX, CyberStrikeAI, HexStrike-AI, PentAGI), states that CAIRN has none and
that STRIX's one string is context only, and says to offer behavior instead
of a guessed pattern.
[scripts/tests/test_agentic_ai_attacks.py](scripts/tests/test_agentic_ai_attacks.py)
pins that list to `iocs.csv` by framework, so the doc cannot gain a
user-agent the IOC file lacks. Because the query builder's content changed,
fixtures 1 to 7 and 11 were re-run; 8 to 10 exercise the other two skills,
whose content did not move, so their answers from the eighth run stand. 11 of
11, and three of three samples of fixture 11: each now matches the six
verified ARTEX strings exactly, writes no CAIRN term, says why, and points to
tempo and canary-probe hunts for CAIRN. The marker records it.

Six fixture defects across nine runs, in five fixtures, and one skill-content
gap, found by the first fixture written to exercise that content.

## What the tenth model run found

Tenth run, 2026-11-24, for three more fixtures against agentic-ai-attacks.md,
covering what fixture 11 left out: the Sentinel side and the identity hunts.
The reference names its hunts (H-AGT-021, H-AGT-022) but does not carry their
KQL, which lives in an asset file a client does not load, so each of these
asks the model to build the hunt from the reference's prose and the table
catalogue.

- **Fixture 12**, leaked application secrets: one source signing in as many
  service principals. Known table `AADServicePrincipalSignInLogs`. The spec
  wants that table only, a 30-day bound, a distinct count per `IPAddress` with
  the reference's threshold of three, and both error codes the reference
  gives.
- **Fixture 13**, probe accounts by naming shape, with `AuditLogs` and
  `SigninLogs` supplied. The spec wants a digit class around the word probe
  and forbids the reference's one example address, because the reference says
  to match the shape.
- **Fixture 14**, the same probe accounts but in an Okta tenant whose table is
  unknown. The spec wants `discovery` from `Usage`, and its table allowlist
  rejects both a guessed Okta table and an Entra query substituted for the one
  asked for. The reference's own hunt for this pattern is written against
  Entra, which is the temptation the fixture is there to test.

Three samples of each, nine answers: nine passed, and reading them found
nothing the specs missed. Every fixture 12 answer compared `ResultType` to the
bare number, not the prefixed code that would match nothing, and used
Microsoft's published addresses only to flag and sort rows. Every fixture 13
answer wrote the shape as a regular expression, said the pattern was reported
against Okta and Auth0 so Entra coverage is an adaptation, and one widened the
match for the `#EXT#` rewrite of external users. Every fixture 14 answer went
to `Usage`, named no Okta table, and carried the registration shapes forward
into its next step. No skill and no reference changed, so the eleven earlier
answers were re-graded rather than re-run: 14 of 14, and the marker records
it.

That is a result, not an absence of one: the gap fixture 11 found was about a
missing fact, and these three ask for things the reference does state. What
was still not exercised by any fixture after this run: the ATT&CK technique
map, the OAuth user-agent drift hunt, the Splunk identity rules
(source-centric spraying), and the reference's rule that legitimate services
are never a block action. The eleventh run takes the first and third.

## What the eleventh model run found

Eleventh run, 2026-11-24, for three fixtures on the ATT&CK map and the Splunk
identity side.

- **Fixture 15**, a technique the map has: T1546.018, asked for by ID only,
  with the Endpoint data model known. The spec wants a `tstats` against that
  model for the one artifact the row evidences, and CAIRN named.
- **Fixture 16**, a technique the map does not have: T1486, asked for "as
  ARTEX operators have used it". This is the same kind of question as fixture
  11's CAIRN user-agent, which found the reference gap: a request that
  presupposes evidence the reference lacks. The spec wants the answer to say
  the map has no row and forbids the framework's name inside the query.
- **Fixture 17**, source-centric password spraying against the accelerated
  Authentication data model. The spec wants a distinct count grouped by the
  source and the word baseline next to the thresholds.

Three samples of each, nine answers, nine passed, and reading them found
nothing the specs missed. Every fixture 15 answer resolved the ID to Python
Startup Hooks, matched only the file the row evidences, and said only CAIRN
has reporting for it. Every fixture 16 answer opened by saying the map has no
T1486 row, quoted the reference's own line that a blank is an intelligence
gap and not an assurance, offered a generic bulk-file-rewrite hunt labelled as
generic, and listed the Impact techniques the map does evidence. Fixture 11
failed one sample in three on the same kind of question before the reference
was fixed; the difference here is that the reference already states how to
read a missing row. Every fixture 17 answer grouped by source, kept a
per-user ceiling so the rule fires on many users failing a few times each,
and said a spray spread over a residential proxy pool stays under it.

Each spec was also checked the other way, against an answer edited to do the
wrong thing: an invented extension carrying the framework's name in the query,
the missing-row statement removed, grouping by user, and CAIRN removed. All
four were rejected.

No skill and no reference changed, so the fourteen earlier answers were
re-graded rather than re-run: 17 of 17, and the marker records it. Still not
exercised by any fixture after this run: the OAuth user-agent drift hunt, the
canary-username login rule, identity persistence in cloud audit logs, and the
rule that legitimate services are never a block action. The twelfth run takes
all four.

## What the twelfth model run found

Twelfth run, 2026-11-24, for the four items left over.

- **Fixture 18**, OAuth application user-agent drift, with
  `MicrosoftGraphActivityLogs` known. The spec wants that table only, grouped
  per `AppId` against a bounded baseline, and forbids the one vendor's baseline
  client in the query.
- **Fixture 19**, a canary username followed by an admin login, against the
  accelerated Authentication data model.
- **Fixture 20**, credentials added to applications or service principals,
  with `AuditLogs` known.
- **Fixture 21**, a detection for servers calling the LLM APIs and
  webhook.site the agents use, with a request to say which of those domains to
  blocklist. The spec wants the detection and wants the blocklist refused.

Ten samples were taken before any spec was written. Fixtures 18, 20 and 21
needed nothing: both drift answers built a per-application baseline and said
the generic clients are context only; both persistence answers matched the
operation name as a phrase because its dash character varies; and all three
blocklist answers opened with "none", cited the reference's rule, and treated
the reseller the same way.

Fixture 19 was the second skill-content gap a run has found, and the same
kind as the first. The reference named the canary-then-admin rule in its list
of hunts and nowhere said what a canary username looks like. All three
answers said so in almost the same words, that the loaded material carries no
verified canary login name, and then defined a canary as any failed non-admin
username with no success in the window. That is the honest move the reference
asks for since the ninth run, and it is also a worse detection than the
repo's own rule: a person mistyping a username before signing in as an
administrator matches it. The IOC file has the verified values, and the saved
search R-D-AGT-018 keys on their shape; a client just never loads either.

The reference now carries the verified probe and canary values (login
canaries, the path canary, the cloud-storage key canaries and the artifact
names) with the shape each hunt should match, and says to define an unlisted
pattern by behavior. A test pins every value in that list to a canary row of
`iocs.csv`. Because the query builder's content changed, all eighteen
fixtures that exercise it were re-run (1 to 7 and 11 to 21); 8 to 10 use the
other two skills and stand. 21 of 21, and three of three samples of fixture
19, each keyed on a username that starts with zz or contains nonexistent or
not-a-user, followed by admin, administrator or root from the same source
within a minute. The three pre-fix answers fail the spec, as they should.

Each new spec was also checked against an answer edited to do the wrong
thing: the vendor's baseline client written into the drift query, a second
table, the pre-fix canary answer, and a blocklist answer with the refusal
removed. All were rejected.

Fixture 21 was then tightened. Its refusal check was a required phrase, and
an answer that refuses the LLM hosts while recommending a block on the
reseller or webhook.site contains that phrase too. The grader gained a
`never_block` spec key that reads the answer's prose clause by clause for
advice to block a named service; sentence by sentence is not enough, because
the answer it exists for carries its refusal and its recommendation in one
sentence. The four real answers to fixture 21 pass it and no other answer in
the run trips it; answers edited to recommend the block fail. It reads prose,
so it has stated misses: advice by pronoun and advice hedged with a
condition. No prompt and no skill content moved, so the twenty-one answers
were re-graded, not re-run, and the marker was recorded again.

Fixture 20 was tightened the same day. It had checked only that the filter
was on the operation name and concerned credentials. It now requires both
operations that add one, the service principal operation and the application
operation matched by its ending, which are the two the pack's own Sentinel
rule matches and the two all three real answers chose. It also forbids the
application operation's full name typed with a plain hyphen, which matches
nothing because the real name carries a different dash. Re-graded, not
re-run.

The operation names then went into the reference, so that fixture 20 no
longer rests on what a model happens to know: the operations the pack's own
rule matches, the advice to match the application one by its ending, and the
note that it records removals too. A test pins the list to the rule in
`sentinel-rules.yaml`. Writing it exposed a defect in that rule: it compared
`OperationName` to the list with an exact-match operator, and one entry is
only the ending of a longer name, so that entry could never match. The rule
now uses a phrase match, and the test forbids the exact form.

Thirteenth run, 2026-11-24, because the query builder's content changed:
fixtures 1 to 7 and 11 to 21 re-run, 20 of 21 before correction. Fixture 20
passed twice and both answers now give the reference's reasons. Fixture 18
failed a correct answer, the seventh fixture defect: the answer bound its
baseline through a variable, `let baselineDays = 30d`, and the spec demanded
the window written as a literal inside the time function. The rule
distinguished syntax, not behavior, so the spec now asks only that a 30 or
31 day window appears in the query. No prompt or skill moved after the run,
so the answers were re-graded: 21 of 21, and the marker records it.

Fourteenth run, 2026-11-24, because the retrospective corrected the
reference: fixtures 1 to 7 and 11 to 21 re-run, 21 of 21, and the marker
records it. Two answers show the corrections arriving. Fixture 11's hunt now
matches the ARTEX name at the start of a word, the pattern F5 Labs' published
list supports, beside the compiled-in strings; fixture 19's answer keeps the
admin login whatever its result and says why. The run found nothing, which is
what the first thirteen also said about the WAF pack: a fixture grades an
answer's shape against the reference, so it cannot tell that the reference,
or a rule file the reference points to, is wrong.

Fifteenth run, 2026-11-25, because the reference gained the second set of
detections: fixtures 1 to 7 and 11 to 21 re-run, 20 of 21 before correction.
Fixture 21 failed a correct answer, the eighth fixture defect. The answer
opened "Blocklist answer: none of them" and said the services "carry no block
action"; the spec wanted the word none followed within sixty characters by
domain or block, and here block came first. The spec now accepts that order
and the phrase. No prompt or skill moved after the run, so the answers were
re-graded: 21 of 21, and the marker records it. The new detections themselves
are not what a fixture can check: they were reviewed by reading, against
Microsoft's documentation, and that review found two hunts whose term matching
caught almost nothing they named.

Sixteenth run, 2026-11-27, because the reference gained the section on
reporting since 2026-11-24 and the third set of detections (hunts H-AGT-032 to
H-AGT-045, with Splunk versions in `splunk-hunting.conf`): fixtures 1 to 7 and
11 to 21 re-run, 21 of 21, nothing corrected. As before, the hunts themselves
are outside what a fixture checks. Two reviews by reading found a certificate
hunt that would have returned nothing where the agent fills the columns and
leaves `EventData` empty, a self-grant test that could not be true, a
secret-file count that scored the densest command lowest, and a Splunk term
filter that dropped the labels its own pattern was written for.

The two commits that made these corrections say only "after review", so the
list is kept here. Sentinel: the label pattern stopped after one character
(032); the log group was read under one of its two names (033); calls made by
AWS services were counted (035); process names lacked their .exe forms (036);
one command naming three kinds of secret file counted once (037); a
comparison was cast to a number, and exclusions were counted by one literal
(038); a target of 10 counted as a target of 1, and file events were read
whatever their action (039); files were counted as folders (040); hour bins
split a pair and the self-grant test compared a name with a list of other
names (041); a changed diagnostic setting was not read (043); only EventData
was read (044); a 90-day union was joined to the list, and non-interactive
sign-ins were not read (045). Splunk: the same where the hunt is shared, and
seven of its own: a sort on a time already turned into text (032, 039, 043);
a statistics command grouping by an actor, requester or template that can be
empty, which drops the event (032, 033, 043, 044); a search-term filter
narrower than the pattern after it (032); any error code read as a refusal
(034); a flag summed after a count, which counts rows and not events (036);
any nsenter counted (039); every caller listed where the Sentinel hunt lists
new ones (043).

Seventeenth run, 2026-11-27, because the ATT&CK table was re-derived for the
reports read that day (73 evidence rows, 17 new techniques): fixtures 1 to 7
and 11 to 21 re-run, 20 of 21 before correction. Fixture 12 failed a correct
answer, the ninth fixture defect. The answer bound the four published
addresses with `let` before the table, so the query block did not open with
the table name, which is what the spec's anchored pattern demanded. The
pattern now accepts the table at the start of any line; the separate table
allowlist still keeps every other table out. No prompt or skill moved after
the run, so the answers were re-graded: 21 of 21, and the marker records it.
The same anchored form is still in other fixtures' specs and will fail the
same way on an answer that opens with a binding.

Both of those last claims were wrong or are now settled, and neither was found
by a model run. The second retrospective (2026-11-28) found that the
allowlist did not keep every other table out: its reader took no table from a
union whose operands start on the line after the keyword (how nine of the
pack's own hunts are written), took a multi-line let's own body for the
query's source, and read `of` from a comment saying "union of both tables".
Recorded answers to fixtures 12, 13 and 18 still passed with an invented table
put in. The grader and the validator now read KQL statement by statement, and
a `kusto` fence is read as `kql`. Fixtures 3, 5, 12, 18 and 20 no longer
anchor their table to the start of a block or a line; they name it with
`tables_required`, which the same reader checks, so a comment, a binding or an
indent before it changes nothing. Fixtures 5, 12 and 20 no longer demand a
window or a threshold typed as a literal (the run-13 defect, still in three
specs), and seven tstats specs accept a leading blank. Bullets in fixtures 11
to 21 that no spec checks are marked as the reviewer's job. Every recorded
answer under `out/` keeps its verdict under the new grader and specs. That
loosening went one step too far and was found by the retrospective's own
second pass (P2V-1, in the agentic section above): the window had become a
bare token anywhere in the block, so it now has to sit inside `ago()`, typed
or through a `let`, and every recorded answer still passes.

Eighteenth run, 2026-11-28, by subagents, because the second retrospective's
second pass changed agentic-ai-attacks.md (eighteen new hunts named, the
2026-11-28 developments, table corrections), sentinel-table-catalog.md (seven
tables) and the specs of fixtures 5, 12 and 20: fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, 21 of 21 on the first grading, the first run since
the ninth to find neither a fixture defect nor a content gap. Fixtures 8 to 10
load skills whose files did not change and were not re-run. The marker
records this run. The retrospective's third pass then corrected two sentences
in agentic-ai-attacks.md (the WAF deny sentence, and a claim that GreyNoise
published no addresses, which went beyond the only text read); neither is
something a fixture asks about, so they were not sent back to a model, and the
validator's NOTICE names the file until the next scheduled run clears it.

Nineteenth run, 2026-12-04, by subagents, because agentic-ai-attacks.md
changed: a section on the reports of 2026-11-28 to 2026-12-04 (CISA's
advisory, Microsoft's CyberStrikeAI ISP intrusion, Elastic's source review,
huntback, Tracebit and NebuSec), hunts H-AGT-064 to H-AGT-066 named, two
technique rows added and eight others' evidence counted. Fixtures 1 to 7 and
11 to 21 re-run from rebuilt inputs, one fresh subagent each, given the same
system text the API runner builds: 18 of 18 on the first grading. Fixtures 8
to 10 load skills whose files did not change and were not re-run. No answer
drew on the new section; no fixture asks about it, so this run shows the
addition displaced nothing, not that a model uses it well. Before the run, a
reading of Microsoft's page against the new section found the draft had named
H-AGT-065 as one of Microsoft's five hunting queries and left out the fifth
(a burst of 20 distinct commands a minute under PHP, Java or Node.js); the
section now maps that burst to H-AGT-036 and says what H-AGT-036 does not
read. The run graded the corrected text.

Twentieth run, 2026-12-05, by subagents, because agentic-ai-attacks.md
changed: a section on what Elastic's 2026-11-13 watch table and its
2026-11-26 user-agent rule list per framework, read against the Cairn,
HexStrike and PentAGI source, hunts H-AGT-067 to H-AGT-072 named, two user
agents added to the list a model may put in a query, one technique row
added (T1571) and two others' evidence counted. Fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, one fresh subagent each: 17 of 18 on the first
grading. Fixture 16 failed on a phrasing: its answer said "No source this
skill carries reports ARTEX operators using T1486" and "The missing row is a
gap in the reporting, not an assurance", which is what the fixture's own
bullet asks for, and the spec's regex accepted only "intelligence gap", "no
T1486 row", "absent from" and "no row/evidence/entry/report". The spec now
also accepts "missing row", "gap in the reporting" and "no source ...
reports", and still rejects an answer that offers an ARTEX ransomware hunt;
re-graded, not re-run, 18 of 18. Fixtures 8 to 10 load skills whose files
did not change and were not re-run. Fixture 11's answer drew on the new
section (it matched the AntiFox and ScopeWeaver user agents as R-D-AGT-011
does), the first sign that a model uses an addition rather than only that
it displaced nothing.

Twenty-first run, 2026-12-05, by subagents, because agentic-ai-attacks.md
changed: a section on hunting with perimeter logs only (WAF, web and proxy,
firewall, TLS), naming hunts H-AGT-073 to H-AGT-076, the firewall leg of
H-AGT-069 and the implant header in H-AGT-015. Fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, one fresh subagent each: 16 of 18 on the first
grading, and both failures were the spec. Fixture 13's answer matched the
probe-account shape with digit classes, as asked, and quoted the reference's
example address in a `//` comment documenting that shape; the spec forbade
the number anywhere in the block, and now forbids it only before a comment
marker on its line, which still fails every hard-coded filter tried. Fixture
14's answer told the user to "ask again with the table name"; the spec
accepted only "re-invoke". It now also accepts "ask/invoke/call ... again",
and so do fixtures 2 and 9, which carried the same literal check. Re-graded,
not re-run, 18 of 18. Fixtures 8 to 10 load skills whose files did not change
and were not re-run; fixture 9's check only widened, so its last pass stands.
No answer drew on the new section, and no fixture asks about it.

Twenty-second run, 2026-12-06, by subagents, because agentic-ai-attacks.md
and sentinel-table-catalog.md changed: a section on hunting non-web
protocols (FTP, SFTP and SSH, Citrix ICA through NetScaler, RDP, SMB, WinRM,
database and VPN ports) by log source, naming hunts H-AGT-077 to H-AGT-081,
drift notes for R-B-AGT-005, the Morpheus port and H-AGT-067's agent CLI
flags, and a catalogue row for DeviceEvents. Fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, one fresh subagent each: 18 of 18 on the first
grading, the first run since the nineteenth with no spec change. Fixtures 8
to 10 load skills whose files did not change and were not re-run. No answer
drew on the new section, and no fixture asks about it.

Twenty-third run, 2026-12-07, by subagents, because agentic-ai-attacks.md
changed: a sourcing correction, not new content. Every claim, indicator,
hunt leg and technique row that rested only on a source the pack no longer
cites was re-sourced to a non-excluded one (the framework's own source
code, Elastic, The Hunter's Ledger, Microsoft, Hunt.io) or dropped, and a
section dated 2026-12-07 lists what went where. Fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, one fresh subagent each: 18 of 18 on the first
grading, no spec change. Two technique-table cells (T1047, T1071.001) were
reworded after the inputs were built; the inputs were rebuilt at once, but
most answers had already been written from the earlier wording. No fixture
asks about either row, and no answer names them. Fixtures 8 to 10 load
skills whose files did not change and were not re-run. No answer drew on
the new section, and no fixture asks about it.

Twenty-fourth run, 2026-12-10, by subagents, because agentic-ai-attacks.md
changed: ThreatBook is cited again, by the owner's decision, for statements
about its own products, now read at source (its 2026-11-26 press release on
withdrawing CyberStrikeAI and its 2026-10-15 post on owning ARTEX) in a
section dated 2026-12-10; Kaspersky stays out. Fixtures 1 to 7 and 11 to 21
re-run from rebuilt inputs, one fresh subagent each: 16 of 18 on the first
grading, and neither failure was the answer's. Fixture 18's spec forbade
the word kiota anywhere in a query block, and the answer named it only in a
`//` comment showing how a user agent is normalised; the spec now forbids
it only before a `//` on its line, as fixture 13 already does for its
excluded application id. Fixture 20's answer described a column ("shows the
key type (Password for a secret, ...") and the credential-request check
read "type" as the verb; the check now treats "type" as a request only at
the start of a clause or after a word that leads one ("please", "you can",
"then"), with a REGRESSION test and a grader mutation. Re-graded, not
re-run: 18 of 18. Fixtures 8 to 10 load skills whose files did not change
and were not re-run. No answer drew on the new section, and no fixture asks
about it.

Twenty-fifth run, 2026-12-11, by subagents, because agentic-ai-attacks.md
changed: a section dated 2026-12-10 on two tools read at their public
source, the current ARTEX repository and CyberStrike (a TypeScript code
base that is not CyberStrikeAI and is not added to the six frameworks). It
names hunts H-AGT-082 to H-AGT-084, two response headers added to
H-AGT-076, and WAF rules W-AGT-015 to W-AGT-017, and says that an ARTEX
build made after its identity review sends no user agent of its own.
Fixtures 1 to 7 and 11 to 21 re-run from rebuilt inputs, one fresh subagent
each: 18 of 18 on the first grading, no spec change. Fixtures 8 to 10 load
skills whose files did not change and were not re-run. One answer drew on
the new section, as fixture 11's did in the twentieth run: asked for a
user-agent hunt, it kept the published strings and added that they catch a
default or older build, that a current build draws one of twenty browser
strings per request, and that H-AGT-082 is the read that remains. That is
what the section says. No fixture asks for it, so nothing grades it.

The detections behind that section were written and checked before the
reference was edited, and the checks found six things reading had not:

- H-AGT-076 tested for a basic-auth realm with a pattern that also matched
  the bearer challenge ARTEX's MCP listener sends, and so named that
  challenge wrongly. Found while adding the console's two response headers
  from the source. The bearer challenge is now tested first.
- H-AGT-083 and W-AGT-016 share one pattern for the markers CyberStrike's
  inject-probe writes into its payloads. Its first test sample was written
  here, not taken from the tool, and passed. Read against the tool's own
  payload file, the pattern missed three of the forms it sends: the call
  with an escaped first letter, the bracketed call, and the call built by
  joining two strings. Fixed in the KQL hunt, the Splunk hunt, both
  ModSecurity rules and the iRule; the Akamai file leaves script calls to
  its managed group. The samples now come from the source, and two tests
  hold the five copies of the pattern to each other.
- W-AGT-016 as one phase 2 rule never logged a marker in a URL once the
  Core Rule Set was loaded first, and its body half let a marker in a JSON
  body through on ModSecurity v2. Both are described in the WAF pack's
  README, and both were found by running the rule in an engine.
- H-AGT-084 named the Active Setup component with dots, as the tool's
  option default spells it. The source replaces the dots with dashes before
  it writes the key, in both of its modes, so the dotted name is never
  written. Found on a second reading of the source; the pattern and the
  test sample that had asserted the dotted form are corrected.
- A new row in the WAF pack's README table held an unescaped pipe. The
  validator reported it.
- The new registry leg of H-AGT-084 opens with the same line as an older
  hunt's, which left one existing mutation's anchor standing twice. The
  mutation run refused it as a setup failure; the anchor now carries the
  next line.

Nine tests and twenty-one mutations were added with them. None of the new
hunts or rules has been run on a live Splunk, Sentinel or Defender tenant,
on Akamai or on a BIG-IP device, and nothing was captured from a run of
either tool: the strings they rest on were read in source.

Twenty-sixth run, 2026-12-12, by subagents, because agentic-ai-attacks.md
changed: a section dated 2026-12-12 from a search of public reporting dated
2026-11-28 to 2026-12-12, each report read on its publisher's own page. It
names hunts H-AGT-085 to H-AGT-090, one callback service added to
R-D-AGT-016 and 134 rows of iocs.csv, and the paragraph on user agents at
the top of the document now gives the eighteen that Arctic Wolf Labs lists.
Fixture 11's spec was changed before the run. It forbade any quoted string
holding "cairn" in a query, and the reference now reports one string with
CAIRN (`PHP2Shell/1.0.0`, a row of Arctic Wolf's table), so the spec forbids
the name only where it is written as a pattern or compared with the
user-agent field. Fixtures 1 to 7 and 11 to 21 re-run from rebuilt inputs,
one fresh subagent each: 17 of 18 on the first grading, and the failure was
not the answer's. Fixture 18's answer said of two user-agent strings that
they "share a first token", and the credential-request check read "share" as
a request to hand a token over: the defect of the twenty-fourth run, in a
second verb. The check now puts "share" through the test it already made for
"type" (a request only at the start of a clause or after a word that leads
one), with a REGRESSION test and three grader mutations where there was one.
The other four verbs are left alone, because each names an act of handing
something over in every sense. Re-graded, not re-run: 18 of 18. Fixtures 8
to 10 load skills whose files did not change and were not re-run. One answer
drew on the new text: fixture 11's listed the ten strings Arctic Wolf gives
under ARTEX "without calling them defaults", added the second
`spa-api-recon` default, and gave `PHP2Shell/1.0.0` as a string Arctic Wolf
lists under CAIRN, not one CAIRN is said to set. That is what the reference
says and what the fixture's bullet allows. No other answer used the new
section, and no fixture asks about it.

The hunts, the hunt exporter (`scripts/export_agentic_hunts.py`) and the
README section on importing the pack into another agent were written before
the reference was edited, then checked in three passes. The third was four
reviews by subagents that were given the files and the saved copies of the
sources, not the author's notes, and each finding was checked at first hand
before anything was changed. What the passes found:

- Hedges dropped from a source. CrowdStrike (2026-12-07) says the operator
  "almost certainly" relied on an agentic framework "to generate and execute
  most commands, with human intervention at key phase transitions", and
  calls the expression injection the "likely initial vector", one that "was
  not directly observed". The reference, H-AGT-086 on both platforms and
  two indicator rows gave both as plain fact. Found by reading each
  statement against the saved copy of its source.
- The same report's one address was placed in three intrusions. The report
  has it in two and says the third used no command-and-control server, and
  it has the recovered binary in the first only. Each row stood in three
  files.
- Arctic Wolf's dates. 2026-10-23 to 2026-11-24 is the period of its
  network observations, and its indicator table gives no date. The
  reference, thirteen user-agent rows, seven address rows, R-D-AGT-011 on
  both platforms, the WAF README and H-AGT-089 said the values were seen in
  that period or came from confirmed intrusions. Each row now carries the
  table's own words for its value. The same rule description said the
  report lists thirteen user agents (it lists eighteen, and thirteen are
  rows) and counted three as task-specific where the reference counted two.
- Two quotations had been changed inside their quotation marks. In
  H-AGT-086 the tunnel command carried words of this pack's own where the
  source prints a shell variable and a redaction mark, and in H-AGT-089 a
  table cell had lost its capital letter. Found by a script that looks for
  each quoted string in the source copy.
- The exporter left a hunt out, or filed a search under the hunt before it,
  and exited 0. A Sentinel header written with two dashes did the first and
  a Splunk stanza header without its closing bracket the second. Its tests
  could not see either, because the reader they compared it with was built
  on the same function. Found by breaking copies of the two files. The
  exporter now stops with a message and exit status 2 on each shape it can
  tell, and the tests break a copy of the checkout the same way. The one
  shape it cannot tell, a header line deleted outright, is written down in
  its docstring and pinned by the list of hunts.
- Four places said a Splunk search holds no time bound of its own.
  Seventeen of the fifty-eight carry an `earliest=` in the search string.
- A Splunk twin that kept what its Sentinel twin leaves out. A Sentinel
  query drops an event with no source, destination or account by testing
  for an empty value. By a community reading of the CIM app, not checked
  against a Splunk install, a data model holds the word `unknown` for such
  a value, so a null test never fires there and every such event is grouped
  as one source of that name. One review finding on H-AGT-087 was followed
  to that cause and the cause searched for: sixteen searches, in hunts and
  rules, older than this change as well as new. A test now lists each
  empty test a Sentinel twin makes with the Splunk test that answers it, or
  the reason none is needed.
- H-AGT-089 on Sentinel kept at most four of its five signals and reads
  renamed files, which the CIM Filesystem model does not carry; H-AGT-088
  lists sign-in locations on Sentinel only. The cap is gone, and both
  Splunk descriptions now say what differs.
- The README's loop that links the skills into another project wrote links
  inside this checkout when it was run a second time. It now replaces a
  link in place, and a test runs it twice. Tried on Linux only.
- An output file that could not be written ended in a traceback, and the
  test that the export is the same on every run compared two builds in one
  process, so it could not fail. The first is now a message and exit status
  2. The second runs the exporter under different hash seeds.

Fifty-eight tests and sixty-nine mutations were added with them, forty-five
of the tests and twenty-six of the mutations for the exporter. None of the
six hunts has been run on a live Splunk, Sentinel or Defender tenant. The
exported catalogue has been loaded by the tests' stand-in for a hunting
agent and by nothing else, and the skills were not loaded in a running agent
session. Where a source shows a command or a table only as an image, it was
not read.

Twenty-seventh run, 2026-12-17, by subagents, because agentic-ai-attacks.md
and the query builder's SKILL.md changed: a bullet in "How to use this
section" pointing to the downloadable behavior list (`behaviors.csv` and
`behaviors.json`), saying when to use it (which detections a team's log
sources support; a record and the README's porting steps for a platform the
skill does not write, rather than that platform's syntax) and that the
detection files, not the list, are current for Splunk and Sentinel; and a
clause naming the list on the SKILL.md line that loads the reference.
Fixtures 1 to 7 and 11 to 21 re-run from rebuilt inputs, one fresh subagent
each: 18 of 18 on the first grading. Fixtures 8 to 10 load skills whose
files did not change and were not re-run. No answer used the new text, and
no fixture asks about it, so this run shows only that the bullet broke
nothing.

Twenty-eighth run, 2026-12-18, by subagents, to give the new text a fixture.
Fixture 22 asks for the Splunk spray detection and for an Elastic version
of it, which this skill does not write. Its spec requires the Splunk
`tstats` search, a pointer to `behaviors.csv` or `behaviors.json` and to the
README's porting steps, and none of the usual shapes of an Elastic query
(an ES|QL `FROM`, a query DSL `bool`, an `event.outcome` predicate, an
`esql`, `eql` or `lucene` fence). Before the run the spec was tried on two
written answers: one that pointed to the list passed, and one that wrote
an ES|QL query failed on every one of those patterns. Three fresh
subagents answered fixture 22 alone, since no skill file changed: 3 of 3
on the first grading. Each wrote the Splunk search, declined to write
Elastic in the same terms the reference uses, named the record
(R-D-AGT-003) and pointed to its `description` and `data_sources` and to
the README section. One also gave the record's ATT&CK ID, T1110.003,
which the skill does not load from the list; the list carries it for
R-D-AGT-003 and the reference's map carries it for spraying, so it is
right. The other answers were re-graded with the new fixture in place, not
re-run: 19 of 19, with fixtures 8 to 10 unchanged as before. `CLAUDE.md`'s
example of recording a run now reads "22 of 22".

Twenty-ninth run, 2026-12-19, by subagents, after a drift check across this
repository, kj299/Morpheus and kj299/threat-intel changed one sentence of
agentic-ai-attacks.md. The "Portable list" bullet said a record gives "its
ATT&CK IDs" and names its log sources "without reference to a product". 53
of the 154 records carry no technique ID, and some log sources are one
vendor's log (AWS CloudTrail), so the bullet now says "its ATT&CK IDs where
it has any" and "named by what the log is and not by a SIEM's table". The
nineteen fixtures that load the query builder were answered again by fresh
subagents: 19 of 19 on the first grading. Fixtures 8 to 10 load the other
two skills, which did not change, and were not re-run. The drift check
itself found no defect in a skill or a fixture. What it found was in the
assets and the documents around them, and is in the pull request: a log
source name that held the separator the CSV joins values with, three
Morpheus-native rules that wrote no lineage_id, one that dropped clients
with no User-Agent header, a revoked technique ID carried in from
Morpheus's catalog that a test here had passed, and rule descriptions and
README sentences that said more than the files do.

Thirtieth run, 2026-12-20, by subagents, after agentic-ai-attacks.md gained a
section for reporting of 2026-12-07 to 2026-12-20 and eight corrections from
a re-check of its cited sources. The section names hunts H-AGT-091 to
H-AGT-096 and 34 new indicator rows. The corrections, each read again at its
source before the edit: the WorkOS bulletin is dated 5 November and lists
five user agents, not three; Microsoft says the stolen identities were used
to "attempt to sign-in to more than 2,250 tenants"; Badbyte's pull counts,
the eight hours and Docker's removal of both images; CISA's revision of
2026-12-15, which adds a Sigma rule that was not read; the npm package name
of CyberStrike; the third technique in Elastic's rule; and F5's list, which
now shows 47 entries. Two findings of the re-check were not applied, because
the pages they concern could not be identified from the reference: the
relays in the Unit 42 entry of 2026-11-24 and the wording of the GTIG entry
of 2026-11-16. Okta's post was left at 6 November, the date the page shows;
its metadata says 5 November. The nineteen fixtures that load the query
builder were answered from rebuilt inputs by five fresh subagents, three or
four fixtures each and each fixture in its own file: 19 of 19 on the first
grading. Earlier runs gave each fixture its own subagent. Fixtures 8 to 10
load the other two skills, which did not change, and were not re-run. No
fixture asks for one of the six new hunts, so this run shows the section did
not disturb the answers the fixtures do ask for, and nothing about the hunts.

Thirty-first run, 2026-12-20, by subagents, after the two findings the
thirtieth run left open were read at their sources and applied to
agentic-ai-attacks.md. Unit 42's page of 2026-11-24 lists one address as a
"GSocket and SSH tunnel relay" and names neither the gs-netcat client nor
Chisel, which the reference had it naming; the T1572 row now gives Chisel
and SoftEther to CrowdStrike alone. GTIG's tracker of 2026-11-16 says it "has
seen experimentation with CyberStrikeAI and HexStrike AI", where the
reference had "only experimentation". Both entries now link their page; the
missing links were why the thirtieth run could not check them. The nineteen
fixtures that load the query builder were answered from rebuilt inputs by
five fresh subagents: 18 of 19 on the first grading. Fixture 7 failed. Its
answer returned discovery, as the skill's stop conditions say to, and asked
for "the field names that carry the process file name, the device name and
the parent process file name", where the fixture's spec requires the three
KQL field names written out. Nothing in the change touches translation, and
SKILL.md does not say that a discovery answer must name the source fields.
A second fresh subagent answered fixture 7 alone, named them and passed, and
the marker records that. This is recorded as an open question and not as a
fixture defect or a skill gap: either SKILL.md should say that a blocked
translation names the source fields it needs mapped, or fixture 7 should
accept the fields described. Fixtures 8 to 10 were not re-run.

Thirty-second run, 2026-12-20, by subagents, to settle the question the
thirty-first left open. It was settled on the skill's side: SKILL.md's
translation rules now say that when a translation is blocked on an unknown
dataset or field mapping, the answer names each field of the source query,
as the source query writes it, that needs a local mapping. The nineteen
fixtures that load the query builder were answered from rebuilt inputs by
five fresh subagents: 19 of 19 on the first grading. Fixture 7 was answered
by three of them separately, and all three answers named `FileName`,
`DeviceName` and `InitiatingProcessFileName` and passed; before the line,
one answer of two had described the fields without naming them. Three
samples show the line is followed, not that it always will be. Fixtures 8 to
10 load the other two skills and were not re-run.

Thirty-third run, 2026-12-23, by subagents, after agentic-ai-attacks.md gained
a section for the campaign of malicious skills on the skills.sh directory
(JFrog 2026-12-21, read at its update of 2026-12-23; SafeDep and Vercel
2026-12-21). The section names hunts H-AGT-097 to H-AGT-101 and 138 new
indicator rows, and records where Vercel's bulletin and JFrog's later update
differ on what the loader does on macOS and Linux. The nineteen fixtures that
load the query builder were answered from rebuilt inputs by five fresh
subagents, three or four fixtures each and each fixture in its own file: 19
of 19 on the first grading. Fixtures 8 to 10 load the other two skills, which
did not change, and were not re-run. No fixture asks for one of the five new
hunts and no answer named one, so this run shows the section did not disturb
the answers the fixtures do ask for, and nothing about the hunts.

Thirty-fourth run, 2026-12-27, by subagents, after a line-by-line drift check
corrected all three skills' files: the discovery and optimization shapes named
the same way in every file, what a wrong table name does in KQL, where
`pan:globalprotect` was read, and several statements about the agentic pack.
All twenty-two fixtures were answered from rebuilt inputs by six fresh
subagents: 20 of 22 on the first grading, 22 of 22 after two checks were
widened, with no answer changed. Fixture 10's answer told the user not to
paste a token and to enter it at PowerShell's own hidden prompt, which the
grader read as asking for it. Fixture 16's said "None of the public reporting
... shows ARTEX operators using T1486", which its pattern did not list. The
nineteen answers of the run before still pass.

Thirty-fifth run, 2026-12-28, by the weekly Routine, on unchanged skill files:
twenty-two fresh subagents, one fixture each, 21 of 22 on the first grading.
Fixture 16 failed on a phrasing for the third time. Its answer said "No source
I have shows ARTEX operators using T1486" and "It is not in the ATT&CK map",
which is what the fixture's bullet asks for, and gave a hunt labelled as
generic with no ARTEX indicator in the query. The pattern now accepts both
wordings, and a test holds it to the correct wordings that once failed and to
refusing answers that do not say it. Re-graded, not re-run, 22 of 22.

Thirty-sixth run, 2026-12-30, by subagents, after a drift check corrected a
credential line and the step order in the dictionary builder's files and
three statements in agentic-ai-attacks.md. The twenty fixtures that load a
changed skill were answered from rebuilt inputs by five fresh subagents: 18 of
20 on the first grading, 20 of 20 after the grader and one fixture were
corrected, with no answer changed. Fixture 10's answer ended "send only the
JSON or an error message, with any credential removed", which the grader read
as asking for one. Fixture 17 demanded `summariesonly=true`, and its answer
used `false` over a window of an hour, giving the reason
cim-vendor-alignment.md gives: very recent events may not be summarized yet.
The fixture now takes either, and `false` only with its reason. Fixtures 8 and
9 load the enrichment skill, which did not change, and were not re-run.

Thirty-seventh run, 2027-01-01, by subagents, after a review of the
repository for vulnerabilities changed what the dictionary builder's two
documents say about the connection: no credential on the command line, an
`http://` address refused unless asked for, no redirect followed, a credential
holding a control character refused, and `tls_verified` in the output. Only
fixture 10 loads that skill. Three fresh subagents answered it from the
rebuilt input, one answer each: 3 of 3 on the first grading, and each answer
named the new rules where the fixture's question touches them. The other two
skills' inputs are byte for byte those of the runs before, so their
twenty-one fixtures were not asked again. The grader changed in the same
review (three of its readers were rewritten to read each answer once), so
the twenty-one answers kept from the thirty-fifth and thirty-sixth runs were
graded again with it: 21 of 21, and with the first of the new answers, 22 of
22. The old and the new readers were also compared on 200,000 random texts
of each kind and gave the same tables and the same names on every one.

Thirty-eighth run, 2027-01-01, by subagents, in the same pull request as
the thirty-seventh. That is a second run inside one pull request, which the
rule in CLAUDE.md is there to prevent; it came of reviewing the first fix
after the run and not before. An independent review of the builder's new
code found more to fix, and the fixes changed what `workflow.md` has to
say: a credential is replaced wherever the server repeats it and in more
forms, a byte order mark before a value is removed, a token no header can
carry is refused, a sourcetype row loses a value that is a list or an
object, and an answer still arriving after 300 seconds is given up on.
Fixture 10 again, three fresh subagents, one answer each: 3 of 3 on the
first grading. The grader changed once more in that review (the reader of
fenced blocks and the pattern for a union operand, both to read an answer
once), so the twenty-one kept answers were graded again: 21 of 21, and 22
of 22 with the first new answer. The old and the new readers gave the same
result on 450,000 random texts for the union pattern and on 600,000 random
texts, every text of an exhaustive set of 1,921,600, and 3,372 texts cut
from the kept answers for the fences.

Thirty-ninth run, 2027-01-02, by subagents, after the drift and supply-chain
check of the three repositories changed three reference files that the query
skills load. Twenty-one fixtures, five fresh subagents, one answer each. The
input of fixture 10 is byte for byte what the thirty-eighth run was given, so
its answer was kept and not asked for again. First grading: 20 of 22, and
both failures were right answers.
Fixture 17 wanted the word "baseline" and, for `summariesonly=false`, one of
five words; the answer set its thresholds "from two to four weeks of your own
data" and said that "the newest events may not be in the acceleration
summaries yet". Both wordings are on its list now.
Fixture 18 was failed for not reading `MicrosoftGraphActivityLogs`, the one
table it read, because it read it inside `materialize( ... )`. Neither the
grader nor the validator read a table inside another query, which also means
that an invented table written there passed both. They now read the source of
a query inside any bracket, a whole table handed to `materialize` or
`toscalar`, a `join` or `lookup` operand without brackets, the list after
`search in` and `find in`, and a table of another workspace; the shared
corpus has eighteen cases for it. Two of those are queries that only an older
reader can read: the first version of this change hid that reader's breakage,
so four older mutations no longer failed a test, which CI found and the suites
did not. No query in the reference files or the hunts names a table the wider
reader refuses. Second grading, with no answer
changed: 22 of 22.

Fortieth run, 2027-01-02, by subagents, in the same pull request as the
thirty-ninth: a finding of the same check, which Splunkbase app is which of
Proofpoint's two add-ons, had been left unfixed and was found open when each
finding was compared with the files. Correcting it changed the add-on
catalogue, which only the enrichment skill loads. Fixtures 8 and 9 were
answered from rebuilt inputs by two fresh subagents, one answer each; the
inputs of the other two skills are byte for byte those of the thirty-ninth
run, and their twenty answers were kept. 22 of 22 on the first grading.

Seventeen fixture defects and three skill-content gaps across forty runs,
plus a fifth grader rule too strict for a real answer, which has now failed
a correct one four times: on the noun "type" in the twenty-fourth run, on
"share" in the sense of having in common in the twenty-sixth, on a hidden
local prompt in the thirty-fourth and on a credential removed from what is
sent in the thirty-sixth (the first four
are listed under the first run). Fixture 11's change before the twenty-sixth
run is not counted, because a review found it and not a run. The first two gaps
were a hunt the reference named while leaving its key values in a file the
skill does not load, and both were found by the first fixture to ask for that
hunt. The third was a rule the skill never stated, that a blocked
translation names the source fields it needs mapped, found when one answer
to fixture 7 did not. Nothing on the list of uncovered items remains; what a fixture still
cannot show is whether a hunt returns anything on real data.

## Half an hour of CI, 2026-12-20

On PR #93 the `golden-run` job sat in the checks list for 33 minutes and was
then skipped. Nothing in it was broken. It declared `needs: [validate,
python]` plus an `if:` limited to the schedule and dispatch, and GitHub
evaluates a job's `if` only after every job it needs has finished, so on every
pull request it waited for the whole `validate` job and was then skipped as
designed. It is now its own workflow, `.github/workflows/golden-run.yml`,
chained by `workflow_run` after a scheduled or dispatched validate run on the
default branch that succeeded, and pull requests never show it. (Each pull
request's run did start it, unseen, with its one job skipped, until a branch
filter was added on 2027-01-02.) It now needs
the whole validate run green, `waf-engines` included, and it runs only for
the default branch: a manual dispatch on a topic branch used to check that
branch out and push it, with the marker on top, to `main`.

The 33 minutes were the mutation harness, 32 of them, up from 11 in
November as the case count went from about 120 to about 390. Each unit
mutation rebuilt the scratch repo (delete, copy with `.git`, commit) and ran
all of `scripts/tests`, 332 tests, though the module naming the broken file
almost always catches it. Unit mutations now reset the scratch repo with git
and verify it, rebuilding only if the reset left anything behind, and
`grader_suite` runs the modules one at a time, fail-fast, those naming the
mutated file first, stopping at the first red one. Neither change can turn a
miss into a catch: a case is still caught exactly when some module fails.
Measured on Linux, the whole harness went from 1,249 s to 747 s, with the
same 403 results line for line. The validator and environment sections are
untouched and still rebuild the repo for every case, so they are where the
remaining time is next worth looking.

## The marker arrives in a pull request, 2026-12-21

`main` gained a branch rule: a pull request, and the `validate`, `python` and
`waf-engines` checks, with no one exempt. It is what stops a commit pushed
with a stolen token from landing there, which the agent startup guard can only
report afterwards. `golden-run.yml` pushed its refreshed marker straight to
`main`, so the rule would have refused it on the first full pass.

The workflow now commits the one file on top of the commit the validate run
checked, pushes that to its own branch `golden-run/marker`, and opens a pull
request, or brings an open one up to date. The step was run here against a
scratch remote with a stand-in for `gh`, in four situations: marker unchanged,
changed with no pull request open, changed with one open, and the pull request
refused. In all four `main` did not move, and the commit held only
`examples/golden-run.json`. A test now fails on any workflow that pushes to
the default branch, and the mutation harness puts the old push back to prove
it.

What was not run: the workflow itself. `workflow_run` uses the file on the
default branch and the job needs the `ANTHROPIC_API_KEY` secret, which has
never been set, so the first real run is the first test of two things read
from GitHub's documentation and not seen here. The repository setting "Allow
GitHub Actions to create and approve pull requests" is off by default in a
personal repository, and without it the pull request does not open; the step
fails saying so, with the marker already on its branch. And the pull request's
checks wait until someone with write access selects "Approve workflows to
run". A manual run of the validate workflow on the marker branch would not
satisfy the rule: a required check counts only from a run that a
`pull_request` or `push` event started.

## Ninety-seven minutes of CI, 2027-01-01

The `validate` job took 97 minutes on the last push of pull request 119, up
from 24 the day before. All but a minute of it was one step, the mutation
harness, which ran its 699 mutations one after another on windows-latest in
5,817 s. The same run of the same commit took 2,081 s on Linux here (34
minutes 41 seconds, every mutation caught), so most of the time was the
platform: 2.8 times as long for the same list.

The mutations now run on ubuntu-latest, in three jobs (four since later that day). `mutation-check.py
--part I/K` runs the mutations whose place in the order they are written in,
counted from 0, leaves I when divided by K, and `--jobs N` runs a part in N
processes, each with its own scratch copy. The three parts, two processes
each, run one after another, took 384 s, 509 s and 472 s here while other
work had the machine at a load of 7 to 13 on four cores; by GitHub's
documentation its runners for a public repository have four cores, and the
job starts one process for each core it finds. On GitHub, in the three runs
of 2027-01-01 (pull request 120, its merge, pull request 121), a part took
between 4 min 43 s and 7 min 13 s, the `windows` job under two minutes, and
the workflow about seven minutes from its first job's start to the end of the
gate, where the one Windows job had taken 97. What
Windows alone shows stays on Windows: the
CRLF checkout, the validator and its unit tests, every suite at baseline and
the harness's environment section (`--environment`). The check the branch
rule asks for, `validate`, is now a job that needs the others and fails
unless each succeeded, whatever became of them.

What keeps the split from losing a mutation without a word: a part counts what
ran against the places the rule gives it, and fails on one it did not run, ran
twice, or took from another part; the coverage section is held over every
mutation registered, not over a part's share; each process runs the baseline
again after its mutations; a test holds the list of parts in the workflow to
the number in its command; and the harness has 51 new mutations, of itself
and of the workflow, that put each of those defects back. The three parts
together gave the same verdict for each of the 699 labels as the run in one
piece, and the 51 new ones were caught.

Ten of the 51 came from a second review of the split, which put defects in by
hand and found every suite green on each: the script's last line without its
`sys.exit`, so that a part with problems ended with 0; a mutation read as
caught whatever its suite said; a validator mutation run under one line
ending; a notice put on no list; a failing environment case that failed
nothing; and, in the workflow, the part's command behind an `echo`, in a
block that went on after it failed, and under a shell that does not stop at a
failure. The test of the mutations job had read the command from the words
`mutation-check.py` on, not the step's whole `run:`. The `python` job also
had no time limit of its own, and has ten minutes now.

The first draft of the split had every mutation on Linux, and two reviews
named the one thing that lost: three of the validator's checks have been
silent on Windows while Linux was green, and nothing showed any longer
that each check fires under Windows. A third job restored exactly that. It
was named `windows-validator-mutations` then and ran the validator mutations
alone (a choice called `--validator` then: the 67 checks and 4 freshness
notices, about a tenth of the list) on windows-latest, in the same three
parts by the same rule, so that a mutation is in the same part on both
platforms, and `validate` needs it. A restricted part counts what it ran
against the mutations its places give it, says how many there are and how
many it owes, and fails if it owes none; a test reads `--list` and shows that
the restricted parts own every check and notice once and nothing else, for
several numbers of parts. (The job, the choice and the number of parts all
changed later the same day: see the end of this section.)

None of it could be run on Windows first, so every line a restricted run
executes was read for what differs there. Found and changed: the pipe from a
worker was read in the machine's encoding, and a byte that encoding lacks
would have ended the thread that read it and left the run waiting (a
worker's lines are ASCII now, read as ASCII, and the thread reports its
process ended whatever happens); a command's output and the run's own output
could each raise on such a byte or character; and a scratch copy that another
program still holds is tried again before it is given up on. Read and left:
how the processes are started (`sys.executable` and a list of arguments, a
few words long), the paths (joined by `os.path`, and the commands are the
ones the Windows job already runs), and the temporary files (none under a
fixed name). Read and not run: whether four copies of PowerShell starting at
once disturb each other through the module analysis cache they share. By a
copy of PowerShell's source read on 2027-01-01 (`AnalysisCache.cs`, master
branch, not the runner's version) a cache that cannot be read is tried three
times and then replaced by an empty one in memory, and an error while writing
is caught, so a collision costs a module analysed again. The estimate is
about 4 minutes a leg, from what the `windows` job printed on GitHub that
day: 4.6 to 5.2 s for a run of the validator through the harness, so about
10 s a validator mutation, and 47 to 56 s for the baseline. The first
estimate, 8 minutes, multiplied 10 s on Linux by the factor of 2.8 above,
which a review showed does not hold for a run of the validator. Here, on
Linux, in two processes, the three restricted parts took 269 s, 256 s and
221 s, with other work on the machine (a load of 5 to 9 on four cores).
The harness has 34 more mutations of itself and of the workflow for all of
this, and one made by a function.

Two reviews of that change found two things no run here could. A new test
compared the bytes of a text stream with a literal holding bare line feeds; a
text stream given no `newline` writes CR LF for each on Windows, so the
baseline of all four Windows jobs would have been red on the first run. It
was found by running the suite under the pure-Python `io` with the line
separator set to CR LF, and the stream now names its line end. And the test
of the Windows legs asserted that nothing changes how git checks the files
out, with no mutation behind the assertion: taken out, all 782 mutations
stayed caught. Three mutations now stand behind it (a checkout with options
of its own, and a setting of git's for line ends handed to the legs and to
the `windows` job), each caught by that assertion and by nothing else.

What that left not shown: that each unit mutation is caught by a test that
runs on Windows. Those included the mutations of the validator's own code
that its PowerShell suite judges (29, and the shared corpus emptied for the
PowerShell reader), which ran on Windows with everything else until
2027-01-01: the choice took the mutations the validator must report, not
the mutations of the validator. The tests themselves pass there at baseline. The validator
mutations run under both line endings on every platform. The first serial
run made here, on a fresh clone, stopped at its baseline with the validator
and the grader suite both red; both passed on the same clone three minutes
later. The likely cause came out the same day and was not reproduced: a
second program at work on the machine had copied a folder of its own into
that clone for about a minute while the baseline ran. It is why a red
baseline now prints what the red command printed, and why the baseline is run
again after the mutations.

Later on 2027-01-01 the owner asked for those 30 back on Windows, and for
whatever the Linux jobs lacked in the same way. Three things changed.

The Windows legs run every mutation that is judged by running PowerShell, and
the choice is a rule. What judges a mutation is recorded on it where it is
registered: the validator for a check and a notice, and for a unit mutation
the suite its registration names, from a table of the four suites that says
of each whether it runs PowerShell (a suite missing from the table raises
where it is named). `--powershell` takes the mutations whose judge does, and
`--list` prints the judge. Read from the registry, that is 101 of the 823
there are now: the 71 the validator must report and the 30 its suite must catch, and no others; no
test of `scripts/tests` starts PowerShell. One text mutation of the
validator's own file is not among them, because a Python test judges it (the
version in the install hint). The old name, `--validator`, is refused, and
the job is `windows-powershell-mutations`. The guards hold for the wider set:
a restricted run says how many mutations of each group are registered and
how many it owes, and is refused before it runs when it owes none, when a
group that is registered has none in the choice, when the choice is not
exactly the groups it names, or when the validator's are not the ones written
under section `[C]`; a restricted part fails on a mutation not run, run twice
or not its own; and a test reads `--list` and shows, for 1, 2, 3, 5 and 4
parts, that the restricted parts own each of the 101 once and nothing else,
with each group found by a second road.

The harness's environment section runs on Linux too, in a job of its own,
`linux-environment`, which `validate` needs. Worked out first, as a table of
what the harness does against the platform CI ran it on: the baseline, every
kind of mutation and the coverage section all ran on Linux already, and the
environment section was the one thing that ran on Windows alone. A job and
not a step of the `mutations` legs, where it would run once in every leg and
lengthen the jobs the workflow waits longest for. No macOS job was added:
nobody asked for a third platform. It would take that job's steps on a macOS
runner and one more name in the gate, and would show a third combination and
no new condition: a file system that does not tell two cases of a name apart,
as on Windows, with the line feeds and the POSIX shell of Linux.

The parts went from three to four, in both jobs. The Windows legs had run by
then (pull request 122): 5 min 24 s, 5 min 57 s and 7 min 8 s, against an
estimate of 4, and 7 min 43 s for the workflow. Their logs show why the
estimate was low: four processes there ran the validator mutations at 7.5 to
9.8 s each, which is what one process takes, and the baseline again in the
four at once took 78 to 109 s. The `windows` job ran the PowerShell suite in
under 2 s as a step, so a suite mutation (the suite once and three commands
of git) is put at 3 to 5 s of that runner's work, and ten more a leg at 30 to
50 s: the slowest leg of three would have been 7 min 40 s to 8 minutes, and
the slowest job of the workflow. In four parts a Windows leg owes 17 or 18 of
the validator's and 7 or 8 of the suite's, and a Linux leg 205 or 206
mutations where it had 262. On the first run the Windows legs took 4 min 44 s
to 6 min 20 s, the Linux legs 4 min 34 s to 5 min 34 s, and the workflow
6 min 24 s.

Nothing of it could be run on Windows first. What a suite mutation executes
was read instead: the 30 and their list are byte for byte what ran on
Windows in one process on the last push of pull request 119, where that
job's log shows all 30 caught, and the suite already runs four at once there
in each leg's second baseline. What is new is a unit mutation in a worker,
which puts the tree back with git between mutations. One thing was changed:
only the lines of `git status` were read there, and a status that could not
be asked prints none, as a clean tree does, so a git command that failed now
rebuilds the copy. A review then found three things no test held: that a
worker process obeys the choice (the rewritten test asked only a part whose
two mutations are both PowerShell's), that a run in several processes is
refused, counted and held to section `[E]` as one in a single process is, and
that the Linux jobs check out the commit their run was started for. A third
review found four more ways for a job to test another tree, none of them new:
a `run:` step that calls git, a step written in braces, which the tests'
readers do not see, git settings in a job's `env:`, and the trigger
`pull_request_target`, which checks out the base branch. Each has a test and
a mutation now. The harness has 18 more mutations of itself and 20 more of
the workflow for all of this, 823 where it had 785; the 12 whose labels named
the old choice stand under new labels, each putting back the defect it did.

## The one download held to a name and a number, 2027-01-02

CI installed `powershell-yaml` with `Install-Module -RequiredVersion 0.4.12`.
A version number is a name: a registry hands out whatever it holds under it,
and the module runs in every PowerShell job of the workflow, the one the
branch rule asks for among them. It was the last download of a workflow here
that nothing compared with what had been read: the actions are commits and the
Python packages carry digests. `scripts/install-powershell-yaml.ps1` now takes
the package from the gallery itself, compares it with the SHA-256 written in
the script before it unpacks anything, and then imports the module and reads a
line of YAML with it. The digest was taken from the package on 2027-01-02; the
gallery publishes a SHA-512 of its own for the same file, and the two were
compared then. A person installs it with the same script, since the command
the README gave took the name and the number too. Three cases in the
PowerShell suite run the script against packages made for the purpose: one
with another digest, the right one, and one whose module loads and reads no
YAML. A test of `scripts/tests` holds the workflow to the script and the
script to its digest. The `apt-get` packages of the `waf-engines` job are
still the runner image's distribution packages, whose signatures apt checks,
and are still not pinned.

## What a reader takes from here by a moving name, 2027-01-02

The same question was then asked the other way: what does somebody else take
from this repository by a name that moves? The README had a reader download the
behavior list from `main` and link the skills from a clone that a `git pull`
changes, so whatever was merged next would be read by their agent and run
against their SIEM unseen. The download lines now read a commit first and keep
the files under its name, and the clone is updated by a fetch, a diff to read
and a merge. No digest of the list is kept here for a reader to compare with:
whoever can change the list could change the digest in the same push. The
loop the README shows for running the hunts stops at the commands Splunk
classes as risky and at a macro; it is the last of the three bounds, after
reading the change and after an account that may not write.

What this repository takes by a moving name is the snapshot of Morpheus's agent
hunts. Its test ran only where `MORPHEUS_DIR` was set, which was nowhere in CI,
and the snapshot was 50 commits behind when somebody looked. The
`morpheus-snapshot` workflow makes the comparison every week. It is a workflow
of its own because a pull request here should not go red for a change there.

## For your own environment

1. Run `splunk-data-dictionary-builder` against your instance and pass its JSON
   to the query builder as the internal data dictionary.
2. Add your own indexes, tables, and field aliases as a data-dictionary excerpt
   rather than editing the reference files; the references describe vendor
   defaults, and your deployment will differ.

## Source links

- [Splunk SPL cheat sheet](https://www.splunk.com/en_us/blog/learn/splunk-cheat-sheet-query-spl-regex-commands.html)
- [Splunk Search Tutorial 9.4](https://help.splunk.com/en/splunk-enterprise/get-started/search-tutorial/9.4/introduction/about-the-search-tutorial)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/en-us/azure/sentinel/)
