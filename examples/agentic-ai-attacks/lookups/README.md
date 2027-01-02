# Lookups for the Splunk searches and the Sentinel watchlist

| file | who fills it | used by |
|---|---|---|
| llm_api_domains.csv | shipped; a versioned snapshot (Morpheus rule: external context is pinned, never fetched live) - add your providers, bump `snapshot` | R-B-AGT-004, R-C-AGT-003-M, baseline |
| agt_scheduled_clients.csv | you: uptime monitors, authorized scanners | R-B-AGT-002, R-B-AGT-002-M, R-B-AGT-030, R-D-AGT-028, R-D-AGT-029 |
| agt_host_roles.csv | you / CMDB export: `server` or other | R-B-AGT-004, R-D-AGT-016, R-D-AGT-025 |
| agt_asset_ip.csv | you / CMDB: IP to hostname, so network-keyed and host-keyed rules join in the chain | R-B-AGT-002, R-B-AGT-004, R-B-AGT-030, R-D-AGT-001, R-D-AGT-011, R-D-AGT-015, R-D-AGT-016, R-D-AGT-017, R-D-AGT-018, R-D-AGT-019, R-D-AGT-029; hunt H-AGT-055 in splunk-hunting.conf |
| agt_sp_change_actors.csv | you: automation identities allowed to change credentials, keys, roles and accounts (app credentials, AWS keys, Azure and Active Directory changes). Matched exactly: the comment above R-D-AGT-021 in splunk-savedsearches.conf gives the form each rule looks up | R-B-AGT-008, R-D-AGT-009, R-D-AGT-021, R-D-AGT-022, R-D-AGT-023, R-D-AGT-024, R-D-AGT-027 |
| agt_iocs.csv | shipped; the rows of iocs.csv that R-D-AGT-012 may alert on, under Splunk column names (`ioc,ioc_type,confidence,context,source`): the five types the rule has a leg for (domain, ipv4, user_agent, sha256, md5), less any row whose action says hunt, monitor or retro-hunt only, baseline, signup deny-list or legitimate service. Application IDs are not here; hunt H-AGT-016 watches them. The same rows as sentinel_watchlist.csv; a test holds both to iocs.csv | R-D-AGT-012; hunt H-AGT-100 in splunk-hunting.conf |
| sentinel_watchlist.csv | shipped; generated from iocs.csv (columns `Ioc,IocType,Confidence,Context,Source`). Upload as a Sentinel watchlist with alias `ArtexCairnIocs`, search key `Ioc`. | R-D-AGT-012 and hunt H-AGT-100 (Sentinel) |
| agt_host_history.csv, agt_host_llm_seen.csv, agt_web_proc_pairs.csv | **header-only seeds, shipped**: the baselines read them back with `inputlookup`, which errors on a missing file, so upload these before the first run; then the `AGT baseline - *` searches accumulate them nightly | detections |
| agt_http_client_peak.csv, agt_identity_op_envelope.csv | generated fresh by their baseline searches; run the baselines for 7+ days before enabling the behavioral detections (warm-up) | detections |

Only api.deepseek.com, open.bigmodel.cn, api.x.ai, api.anthropic.com and xcai.pro are named in the reporting. The rest are coverage choices: ARTEX takes any OpenAI-compatible endpoint. All are legitimate services, so never use this list as a blocklist.
