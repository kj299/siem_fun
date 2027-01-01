---
name: splunk-data-dictionary-builder
description: Build a structured data dictionary for a Splunk instance by discovering accessible indexes, sourcetypes, fields, sample values, and permission limits. Use when the user wants to inventory Splunk data, generate data dictionary JSON, or prepare schema context for SIEM query generation. Do not use for writing hunt queries unless the goal is first to discover Splunk schema.
---

# Splunk Data Dictionary Builder

Use this skill to generate schema context from a Splunk instance before authoring SPL or translating queries.

## Important

- Never ask the user to paste secrets into chat.
- Take credentials from environment variables, which the script reads by default. It accepts them as CLI arguments too, but an argument is visible to other users of the host: prefer the environment. The script does not read a `.env` file: load one into the shell first.
- Report permission gaps instead of treating missing indexes or fields as absent.
- Keep output structured so it can feed `splunk-sentinel-query-builder`.

## Inputs

Expect these when available:

- Splunk management API URL
- username/password or token
- target indexes or allowlist
- time window for sampling
- maximum events per index/sourcetype
- output path

## Workflow

1. Confirm the connection method and target scope.
2. Run [scripts/build_splunk_dictionary.py](scripts/build_splunk_dictionary.py) when local execution is appropriate.
3. If connection fails, explain whether the failure is auth, TLS, network, or permission related.
4. Summarize discovered indexes, sourcetypes, CIM data models, fields, and sampling limits.
5. Note which sourcetypes carry CIM data model hints so the output can drive CIM-first queries.
6. Save or return structured JSON.

## Output Shape

Return or write JSON with:

- `generated_at`
- `splunk_base_url`
- `tls_verified` (`false` when the connection was `http://` or certificate checking was off: nothing then proves the dictionary describes the server it names)
- `indexes`
- `sourcetypes` (rows include `cim_datamodel_hints` for recognized vendor sourcetypes)
- `cim_datamodels` (installed data models with root dataset names and acceleration status, enough to build `datamodel=MODEL.ROOT_DATASET` queries)
- `cim_coverage` (per model root dataset: the sourcetypes actually feeding it with event counts; ground truth that supersedes `cim_datamodel_hints`)
- `field_samples` (per index/sourcetype: `fields` with `sample_values` and `observed_types`)
- `warnings`
- `permission_notes`

## Script Usage

The script reads the credentials from the environment: `SPLUNK_TOKEN`, or
`SPLUNK_USERNAME` and `SPLUNK_PASSWORD`. Copy `.env.example` to `.env`, fill it
in, export the values into the shell, and run the script with no credential on
the command line:

```powershell
python .\splunk-data-dictionary-builder\scripts\build_splunk_dictionary.py --base-url $env:SPLUNK_BASE_URL --output .\out\splunk-data-dictionary.json
```

The same command serves both kinds of credential: the token is used when
`SPLUNK_TOKEN` is set, the user name and password otherwise. A password or
token given as an argument, a literal one or one the shell fills in from a
variable, is visible to every other user on the host through `ps` while the
script runs, and a literal one lands in shell history as well.

The base URL must begin `https://` and hold no user name or password. See
[references/workflow.md](references/workflow.md) for `--allow-http`,
`--no-verify-ssl` and what the script records when either is used.

## References

- Read [references/workflow.md](references/workflow.md) for discovery strategy, permissions handling, and output interpretation.
