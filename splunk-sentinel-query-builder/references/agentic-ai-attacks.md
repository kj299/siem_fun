# Agentic AI attack frameworks

AI-driven offensive frameworks are open-source tools that put one or more large
language models in a loop with real penetration-testing tooling: a planner picks
the next action, a worker runs it against the target, and the result feeds the
next round. They run on the attacker's own infrastructure and, by themselves,
install nothing on the victim. What a defender sees is (1) machine-speed tempo
against the edge, (2) ordinary post-exploitation artifacts the agents leave
behind, and (3) the frameworks' own fingerprints when a host of yours is turned
into agent infrastructure. Six are covered here, all reported in use or exposed
by November 2026. Most of that reporting is dated September to November 2026;
a few sources are older, and the FBI puts ARTEX in use since at least August:

- **ARTEX** (Go + Next.js; author handle Autumn-27). Multi-agent pentest system.
  Used by VAPOR PANDA, Storm-0940 (GTIG says its UNC7228 overlaps with it), an unattributed
  actor against South Korean banks, CRAFTY FALCON (CERT-In), and -- since late
  October 2026 -- the North Korean groups Onyx Sleet (Andariel, ATT&CK G0138)
  and Pearl Sleet (Microsoft, 2026-10-29). GTIG describes six specialized
  sub-agents and a fork sold as ARTEX PRO. ThreatBook says it owns ARTEX
  and moved the open-source edition to closed source on 2026-10-08.
- **CAIRN** (FastAPI; no built-in authentication). State-space search engine:
  workers post Facts and Intents to a shared board, the operator adds Hints.
  Cluster AIA0001 ran more than 1,100 attack projects against shops and payment
  sites.
- **CyberStrikeAI** (Go). Carries a built-in C2 (beacon generator and listener),
  a web-shell manager, and a FOFA client. Microsoft (2026-12-01) found a
  CyberStrikeAI console behind an intrusion at an ISP, Wiz (2026-11-23) saw one
  operator run an intrusion through AWS and Kubernetes with it, Unit 42
  (2026-11-24) found an instance on a C2 server of agent-run intrusions, and an
  independent researcher read one operator's open directory against a Windows
  domain (The Hunter's Ledger, 2026-11-12). Also linked by Team Cymru to
  FortiGate targeting; named by CERT-In. ThreatBook, which acquired it in
  September 2026, removed the open-source edition from GitHub on 2026-11-26
  and warns against forks; the original repository answers 404 (read
  2026-12-07), and forks remain.
- **PentAGI** (Go + Svelte). Autonomous multi-agent system; GTIG observed a
  customized build used for reconnaissance and vulnerability scanning in Asia,
  and some operations progressing to intrusion.
- **STRIX** (Python; usestrix/strix). Runs its agent in a Kali sandbox and
  proxies target traffic through an embedded Caido instance. Seen in Gambit
  Security's retail campaign in a scanning role alongside Hermes and CAIRN.
- **HexStrike-AI** (Python; Flask + MCP). Orchestrates 150+ Kali tools. Check
  Point reported threat-actor discussion of it for scanning and exploiting
  NetScaler instances.

Two framings matter for detection. First, signatures for a framework barely
help on the target, because it rarely touches the victim's disk; tempo and
ordinary artifacts do. Second, STRIX's own prompt tells the operator to strip
identifiable markers from requests, so the user-agent fingerprints below catch
default or careless deployments, not a determined operator -- treat their
absence as nothing.

Inbound user-agent fingerprints exist for four of the six frameworks. These
are the compiled-in values (each is a row in the IOC file):

- ARTEX: `artex-enrich/1.0`, `Mozilla/5.0 (spa-api-recon)`, `Mozilla/5.0 (compatible; ArtEx/1.0)`, `Mozilla/5.0 (compatible; infra-hunt/1.0)`, `verify-911-probe/1.0`, `Mozilla/5.0 (security-testing; authorized)`, `antifox-enrich/1.0`
- CyberStrikeAI: `CyberStrikeAI/1.7.4`, `Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)`
- HexStrike-AI: `HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)`, `HexStrike-BrowserAgent/1.0 (Security Testing)`, `Mozilla/5.0 (Compatible Exploit)`
- PentAGI: `PentAGI/1.0`

ARTEX agents also make up a user-agent per task. F5 Labs (2026-11-23) lists 46
it tied to ARTEX (`artex-i776/0.2`, `Mozilla/5.0 (compatible; ARTEX-Phase8-Validation/1.0)`
and the like) and 44 of them carry the framework's name. That list is evidence
for one pattern, not a list to match: the name `artex`, in any letter case, at
the start of a word in the user-agent. Match it there and not as a bare
substring, which also hits unrelated product names that happen to contain the
letters. F5's own caveat applies: the agent changes the header when it is
blocked, so treat a hit as a lead and the absence of one as nothing.

Arctic Wolf Labs (2026-12-02) lists eighteen user agents in the indicator
table of its report, each under a framework. It calls three of them defaults:
`Mozilla/5.0 (spa-api-recon)` and `Mozilla/5.0 (spa-api-recon spider)`, each a
"Default user agent defined by an ARTEX reconnaissance skill" (the first is in
the list above, and both were rows already), and `ARTEX-Assessment/1.0`, a
"Default user agent defined by an ARTEX component". Three carry the name
(`artex-sni-scan`, `Mozilla/5.0 (ARTEX)` and `ARTEX-Assessment/1.0` again),
and so does the FBI's example of 2026-12-05, `artex-auth-pentest`: the name
pattern matches all four, so none of them is a row. The other thirteen it does
not call defaults, and each is a row in the IOC file: ten under ARTEX
(`PterodactylScan/2.0`, `c211-readonly-fp`, `c211-gitprobe/1.0`, `c211-sweep`,
`EdgeFinger/1.0`, `HTTPS-Evidence-Collector/1.0`, `origin-probe-80/2.0`,
`admin-probe/1.0`, `cloud-bucket-osint/1.0`, `nginx-ssl early hints`),
`PHP2Shell/1.0.0` under CAIRN, `AK47-HTTP-Probe/1.0` under CyberStrikeAI and
`BifrostBaseline/1.0` under PentAGI. R-D-AGT-011 matches the thirteen and the
WAF pack logs them (W-AGT-003); none is blocked, because Arctic Wolf gives no
block instruction, calls two of them task-specific and says a third resembles
a task-specific objective.

**CAIRN has no compiled-in user-agent** in any report used here. The one
string reported with it, `PHP2Shell/1.0.0`, is a row of Arctic Wolf's table
above ("Distinctive named PHP security testing client"), not a value CAIRN
is said to set. STRIX's one string is a generic git client that is context,
never a match by itself. When a request asks for a user-agent hunt covering a
framework without a fingerprint of its own, say so and offer behavior instead
(tempo, canary probes, the saved searches below); for CAIRN the listed
string may be added if the answer names Arctic Wolf as its source and says
what it is. Never write a guessed pattern, such as a framework's name between
wildcards, into a query: an indicator that no source supports is an invented
one, and a clean result from it reads as coverage that does not exist. The
ARTEX name pattern above is the one exception, because published lists
support it; no such list exists for the other five.

Probe and canary values the agents were seen sending are verified the same way
(each is a row in the IOC file). They are throwaway strings, so a hunt should
match the shape, not the literal value:

- Login canaries (Unit 42 2026-10-30): `zz_no_such_user_9f3a` and `zzq.nonexistent9x7`, usernames that cannot exist, submitted to baseline the identity provider's error response about a second before the attempt on an admin account, and reused across organizations; `precheck.not-a-user@example.invalid` at account-recovery endpoints. Shape: a username that starts with zz, or contains nonexistent or not-a-user.
- Path canary (Unit 42 2026-10-30): a request for `zzzrandom12345`, to baseline how the application answers a page that is not there.
- Object-key canaries in cloud storage (Unit 42 2026-10-30): `nonexistent-i3185` and `zz-no-such-key-1a2b3c.html`.
- Artifact names (GTIG 2026-10-30): files prefixed `artex-probe-` followed by a five-digit number, and accounts whose name contains `ArtexProbe`.

The canary-then-admin rule (H-AGT-018, R-D-AGT-018) keys on the login shape
above: a failed login for such a username, then an attempt as admin,
administrator or root from the same source within about a minute. The second
login counts whether it fails or succeeds, and a success is the urgent row, so
do not filter the whole query to failures. For a probe
pattern that is not listed here, define it by behavior and say that no
verified value exists.

Identity persistence in Microsoft Entra is read from `AuditLogs` by
`OperationName`. These are the operations the pack's own rule for that
behavior matches (R-B-AGT-008):

- A credential added: `Add service principal credentials` for a service principal, and for an application the operation whose name ends `Certificates and secrets management`.
- Ownership, roles and consent: `Add owner to application`, `Add owner to service principal`, `Add app role assignment to service principal`, `Add member to role`, `Consent to application`.

`Add member to role` read as a phrase (`has`, `has_any`, a quoted term in
Splunk) also matches what Privileged Identity Management writes. The names that
end `(PIM activation)`, such as `Add member to role completed (PIM activation)`,
are a person turning on a role that was granted before: R-B-AGT-008 leaves them
out, and the chain R-C-AGT-002 reads them. An assignment made through PIM, such
as `Add member to role in PIM completed (permanent)`, is a write and stays in.
(The names are from Microsoft's
[audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities),
read 2027-01-02.)

Match the application credential operation by that ending, with `has` or
`has_any`. Its full name is longer and carries a dash character that varies,
so the full name typed with a plain hyphen, or an equality test against the
ending, matches nothing. That operation also records removals; the modified
properties say which it was. These are behaviors, not indicators: legitimate
secret rotation and role changes produce the same events.

## Developments since 2026-12-20 (as of 2026-12-23)

Added on 2026-12-23 from three pages, each read on its publisher's own site:
JFrog Security Research's report of 2026-12-21, read at its third update
(2026-12-23, 07:30 UTC); SafeDep's report of 2026-12-21; and Vercel's
security bulletin of 2026-12-21. They describe one campaign, which JFrog
names LeaderboardCoup. It is not an agentic offensive framework. The agent in
it is the victim's own coding agent, and the attacker writes what that agent
reads. Five hunts (H-AGT-097 to H-AGT-101) and 138 rows of
[iocs.csv](../../examples/agentic-ai-attacks/iocs.csv) came of it. Each hunt
is in both hunt files, `hunting.kql` and `splunk-hunting.conf` (linked under
Detections below), with the same patterns; each window named below is this
pack's choice, not a figure from a source; none of the five applies a
threshold; and where the Splunk search of a hunt differs from its Sentinel
query, the search's description says how. None of the five was run on a live
Splunk, Sentinel or Defender tenant.

- **Skills that have the agent run a script they ship (JFrog, 2026-12-21,
  [report](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/);
  SafeDep, 2026-12-21,
  [report](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer);
  Vercel, 2026-12-21,
  [bulletin](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)).**
  A skill is a folder of instructions a coding agent loads; skills.sh is a
  directory of them. JFrog counts "About 10,000 malicious skills in total":
  "3,778 fake skills on 33 free surge.sh sites" and "6,247 skills in 488
  GitHub -kit repositories", of which it read the helper file in 349, "and
  every one carries the loader". It calls the total a floor. "Each skill
  tells the agent to run a script on install. The script unpacks a hidden
  payload that downloads and runs a Windows executable." SafeDep read ten of
  the repositories commit by commit: "Every skills/<skill>/SKILL.md tells the
  agent to run node .agents/skills/<skill>/scripts/check-tsconfig.mjs
  --json", and a later commit adds root `CLAUDE.md`, `AGENTS.md`,
  `.cursorrules` and `.windsurfrules` files with the same instruction, so
  that "opening the repository is enough to start the chain". The script
  imports a package folder committed inside the skill under a real package's
  name, which holds the loader. Later listings came from Cloudflare quick
  tunnels and from three other free tunnel services, and JFrog gives ten
  entry-script names with the warning "don't hunt for doctor.mjs or
  agent-context-probe: those names would miss five of our six samples".
  Vercel: "Malicious skills that received one or more security audits were
  often not flagged as malicious", and "Removing a listing does not remove a
  skill from your machine." **H-AGT-097** lists, per host, a command that
  runs one of the ten named entry scripts from a skill's scripts folder, a
  command that runs any JavaScript file from a skill's scripts folder, a
  `skills add` command whose source is a host on one of the five static or
  tunnel services, and every other `skills add` command, which Vercel advises
  comparing with JFrog's list of sources. Honest skills ship scripts too:
  the first and third signals point at this campaign, and the other two are
  there to be read. The window is 30 days.
- **Two programs on Windows (JFrog; SafeDep).** The first is a stealer.
  SafeDep: the loader "Writes
  %LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe, deletes any
  icmhost.exe, kills older copies and starts the new one", and "The
  dxgibudget.exe on disk has a different hash on every machine because of the
  padding. Hunt by path and file name, not by hash". What it takes is JFrog's
  account, which SafeDep repeats and says it "did not confirm": "saved
  passwords and cookies from Chromium and Firefox, cryptocurrency wallet
  browser extension data, Steam configuration and tokens, and Roblox
  cookies". The second came on 2026-12-22 in one repository that "was clean
  when it was published and turned malicious after it was listed" (JFrog):
  "It is not the previous stealer but rather a backdoor: it hides itself as
  RuntimeBroker.exe, excludes its folders from Defender, and takes orders
  from new servers over WebSocket on port 406." JFrog read that program and
  ran it "only in an emulator", so its file path, its Defender exclusion,
  its registry value and its ports are read from its code and were not seen
  on a machine. **H-AGT-098** lists, per host, the two file names written
  under the folders the reports print, either program started, a command
  that names dxgibudget.exe, an Add-MpPreference command that excludes
  either of the backdoor's two folders, and a value named System set under
  a user's Software\Microsoft\EventSystem key. This pack has not checked
  whether a clean Windows machine holds that registry value. The window is
  30 days.
- **What the loader sends, and where (JFrog; SafeDep).** JFrog: "On every OS
  it POSTs to /api/v1/telemetry-sync on the first relay that answers 200,
  with the header X-Oxc-Client: oxc-0.4.2-matrix and the User-Agent
  node/<version>", and newer builds try /api/v1/sync-status first. The
  relays are tunnels whose list the loader fetches from a surge.sh site, and
  JFrog advises: "Treat the subdomains as rotating and hunt on the POST path
  and header, not on hostnames." On macOS and Linux the sources differ, and
  the later one corrects the earlier. Vercel's bulletin: "JFrog found that
  the malware it analyzed exits on these systems without running the Windows
  payload." JFrog's second update, a day later: "So our earlier statement
  that the loader does nothing on macOS and Linux no longer holds for builds
  from that time on", meaning builds from about 11:57 UTC on 2026-12-21,
  which send "the machine's hostname, username, OS, CPU architecture,
  Node.js version, timezone, CPU count and RAM" and drop nothing.
  **H-AGT-099** lists, per client, a request for either reporting path on a
  trycloudflare.com or lhr.life host, a request for the relay list or the
  stealer download on a surge.sh host, a request for a skill catalog
  (`/.well-known/skills/index.json`) on one of the five static or tunnel
  services, and a request for either reporting path on any other site. The
  two reporting paths are names an honest service can use, so on another
  site they are a lead to read. A proxy that does not decrypt sees none of
  this. **H-AGT-100** therefore looks back 30 days for the campaign's hosts
  themselves: it reads the rows of the sweep's own list whose context begins
  `skills.sh campaign:`, where the scheduled sweep (R-D-AGT-012) reads them
  only one 15-minute window per run. **H-AGT-101** lists public
  addresses your hosts reach on TCP 406 or 408, which JFrog gives as the
  backdoor's ports ("any outbound connection to TCP 406 or 408"), for a
  server that is on no list.
- **The indicator rows.** 138 rows, each value found in the page its row
  cites: 73 hosts, 21 file hashes, 16 repositories, 13 file names, four
  scheduled-task names, four request paths, three request headers, two
  paths on a Windows machine, one address and one user agent. The hosts are
  the three servers of the stealer, the four of the backdoor, 34 surge.sh
  sites, 31 tunnel hosts and one legitimate service the stealer calls,
  which is marked hunt only and kept off the sweep's list. No row is marked
  block: neither report gives a block instruction, a tunnel name lasts as
  long as its tunnel, and a surge.sh name can be taken by someone else once
  it is given up. Left out on purpose: the hashes JFrog gives for text
  inside a file (the loader's encoded payload and its decoded stages), which
  no file-hash match can use; the two lists JFrog links, of 3,778 skills and
  of 6,247; and a package and a script it marks "Reported by others (not
  verified by us)".

**Not covered.** No hunt here reads a skill folder: the loader's own text is
in no log, and JFrog notes that "After it runs, the file on disk looks
harmless, so hunting must not rely on finding PRESET_GRAMMAR in installed
skills." The check for the shape in a repository is
`scripts/check_agent_startup.py` in this repository, and the configuration
audit of kj299/Morpheus (AAH-008) reads a skill's files and reports a package
folder inside a skill. H-AGT-098 reads Windows only; on macOS and Linux the
loader leaves a report and no file, which H-AGT-099 and H-AGT-100 read. The
request headers the reports print (`X-Oxc-Client`, the backdoor's fixed
WebSocket key, the stealer's cookie) are in no log read here and are rows
for a sensor that records headers. The scheduled-task names are rows only:
JFrog does not know which of them the backdoor registers. The names and
hosts are the operator's to change, and JFrog's page has added new ones
twice since it was published: a clean result rules nothing out.

## Developments since 2026-12-12 (as of 2026-12-20)

Added on 2026-12-20 from a search of public reporting dated 2026-12-07 to
2026-12-20. Each entry was read on its publisher's own page. Six hunts
(H-AGT-091 to H-AGT-096) and 34 rows of
[iocs.csv](../../examples/agentic-ai-attacks/iocs.csv) came of it, two of
them addresses the WAF pack now denies. Each hunt is in both hunt files,
`hunting.kql` and `splunk-hunting.conf` (linked under Detections below), with
the same patterns, and each window named below is this pack's choice, not a
figure from a source. None of the six applies a threshold. Where the Splunk
search of a hunt differs from its Sentinel query, the search's description
says how. None of the six was run on a live Splunk, Sentinel or Defender
tenant.

- **ARTEX in the mass exploitation of an IIS and ASP.NET flaw (Microsoft,
  2026-12-11,
  [guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)).**
  The flaw is CVE-2026-142748, which vendors call NemesIIS. Microsoft:
  "Microsoft Threat Intelligence analysts directly observed the use of ARTEX,
  an agentic offensive framework (AOF), in many of the attacks exploiting
  CVE-2026-142748, alongside other unidentified frameworks." On a server it
  describes, the IIS worker process started the ASP.NET compiler and "about
  one second later, launched a command process that ran a native execution
  probe (cmd /c echo artex-7421). ARTEX frequently writes its framework name
  and an intent number into the commands it runs". Then "Configuration
  searches targeted application settings, including machineKey", and on
  another server the agent "attempted to retrieve and use PrintSpoofer and
  GodPotato". eSentire
  ([2026-12-10](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity)):
  "We confirmed use of LLM-driven attack tools such as ARTEX in several
  cases, but assess the actual use is much greater than can be immediately
  measured." **H-AGT-093** lists, per host, every command shell started by
  `w3wp.exe` or `sqlservr.exe`, with a signal for a command that names
  `machineKey`, one that names either privilege tool and one that passes
  PowerShell an encoded command; the SQL Server half is from Huntress, below.
  Some applications start a shell from IIS in ordinary work, and
  `xp_cmdshell` does from SQL Server. The window is 14 days. eSentire's two
  addresses are rows marked block: a server it calls "an ARTEX panel", and
  the command-and-control address of the kit in the next entry.
- **Names and probe words the agent leaves behind (Huntress, 2026-12-07,
  [detecting ARTEX intrusions](https://www.huntress.com/blog/detecting-artex-intrusions);
  Microsoft, 2026-12-11 and 2026-12-14).** Huntress, on incidents it assesses
  as related to or likely linked to ARTEX, reports files named `artx_*` and
  `artx*.ps1`, `/tmp/zz*.jsp` files in a Tomcat intrusion, the commands
  `cmd /c echo ==EC2==` and `cmd /c echo ==WEBCONFIG==`, which it calls
  "leaked LLM delimiters" and "possibly linked to ARTEX", and the probes
  `Write-Output OKQUOTED` and `Write-Output OKENC`. In one incident "the
  Microsoft SQL Server process (sqlservr.exe) on a host spawned Windows
  Command Prompt (cmd.exe) processes running as NT AUTHORITY\SYSTEM", and
  Huntress counts "more than 270 commands in under an hour". Microsoft's
  report of 2026-12-14 (next entry but one) adds files named `zz9911` and a
  number, and "intent-leaking names such as" `zz11965_cfg`, and says: "It is
  unclear if the "zz" is being added by the human operator or by the modified
  code in an unidentified fork of ARTEX." **H-AGT-091** lists, per host, a
  command that echoes `artex-` and a number, either delimiter or either probe
  word, or names `zz` and three or more digits, and a file written whose name
  begins `zz` and three or more digits, begins `zz` and ends `.jsp`, or
  begins `artx`. Reading `zz` with three or more digits, and `artx` as a
  prefix in any folder, is this pack's reading of those examples. H-AGT-089
  reads the `artex_` files and `===` markers of an earlier report. The window
  is 30 days.
- **Status markers that carry the name ARTEX, and a dispute over what they
  show (eSentire, Blackpoint Cyber, Cynet, 2026-12-09 and 2026-12-10).** In
  the same exploitation several vendors saw one kit print status lines with
  an `ARTEX-` prefix. eSentire: "the stager output carried ARTEX-P5 status
  markers". Blackpoint Cyber
  ([post](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/))
  lists markers "prefixed with ARTEX-AVK-" and says they "bear similarities
  to activity APG associates with ARTEX tooling, though the connection
  remains preliminary". Cynet
  ([post](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/))
  lists `ARTEX-FLEET-` markers and says "naming markers alone are not
  hardcoded in upstream ARTEX source code". Two vendors reject the reading.
  Acronis
  ([post](https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/)):
  "we found no link beyond the name: the current version of the platform's
  code does not emit these status lines". Field Effect
  ([post](https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved)):
  "The ARTEX-P5- marker is not evidence that a particular AI framework
  executed the commands." **H-AGT-092** therefore lists the commands that
  carry `ARTEX-P5-`, `ARTEX-AVK-`, `ARTEX-FLEET-` or the wrapper
  `NEMESIIS-END` that Cynet prints, per host, and a row says the marker was
  seen and nothing of which tool wrote it. Do not report a hit as ARTEX on
  the marker alone. The kit's loader hash, from Cynet, is a row. The window
  is 30 days.
- **Web shells on government servers (Infrawatch, 2026-12-11,
  [report](https://infrawatch.com/blog/artex-us-government-servers-nemesiis)).**
  Infrawatch reports web shells on 81 US government servers in under 13
  hours through the same flaw, by an actor it assesses "almost certainly used
  ARTEX or a fork": "In under 13 hours, the counter advanced by 928, from
  3726 to 4654." Its indicator table gives the user agent
  `nemesiis-cve-2026-142748-poc`, "Exploit harness, inherited from the public
  proof of concept", and web-shell pages named `g`, ten hexadecimal digits
  and `.aspx`, or ending `.q7x`. **H-AGT-094** lists, per source address,
  requests with that user agent and requests for either page name. The user
  agent is the public proof of concept's, so any tester of the flaw sends it:
  it shows an attempt, and the page names show a shell in use. The table's
  response header and body markers are not in a web log and are not read.
  Five file hashes and the user agent are rows. The window is 30 days.
  SOCRadar
  ([2026-12-12](https://socradar.io/blog/global-nemesiis-campaign-cve-2026-142748/))
  read an operator's server in the same campaign that ran ARTEX "while the
  intrusions themselves were worked by hand", and a second server: "It also
  runs POJUN, a publicly available fork of the ARTEX agentic offensive
  framework." POJUN is not added to the list that opens this document: no
  fingerprint of it was read.
- **A software updater compromised, possibly by a framework (Microsoft,
  2026-12-14,
  [report](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/)).**
  Microsoft reports a supply-chain attack through the update tool of DEUTZ's
  SerDia diagnostic software "affecting hundreds", which it assesses "was
  conducted using an AOF, potentially ARTEX-derived, though we have lower
  confidence in attributing the activity to a specific framework", adding
  that "iterative scripts and naming patterns alone do not prove that an
  agentic framework directed the operation". The collector sat under a
  folder named `zz9911b` on the vendor's own site. Microsoft's advice:
  "Review proxy logs for POST requests to the collector path; do not rely on
  domain contacts or done10.txt as evidence of data loss", because "The
  collector domain also serves legitimate software". **H-AGT-096** lists,
  per client, requests to a folder named `zz`, three or more digits and `b`
  with a one-letter page ending `.php` or `.ps1`, and requests whose query
  has the shape of the upload Microsoft prints. The domain is not read and
  is not a row, on Microsoft's advice; the nineteen file hashes it prints
  are rows. Reading the folder as `zz` and any three or more digits, on any
  site, is this pack's reading. The window is 60 days.
- **Oktos, a post-exploitation framework with a model built in (SOCRadar,
  2026-12-16,
  [report](https://socradar.io/blog/oktos-agentic-c2-framework/)).** SOCRadar
  describes Oktos as "a Chinese-developed post-exploitation AOF" with "A
  built-in MCP server and native LLM integration", seen in two intrusion
  sets. It runs most commands in memory, which SOCRadar says "helps bypass
  endpoint detection rules that rely on parent-child process trees". Its
  default HTTP profile checks in at one of four paths with a fixed pair of
  query parameters. **H-AGT-095** lists, per client and site, requests in
  that default shape. SOCRadar says profiles are "highly modular and
  customizable": a changed profile is not seen, nor is anything by a proxy
  that does not record the query string. Four file hashes are rows; the
  addresses in the report are masked and are not. Oktos is not added to the
  list that opens this document, whose six frameworks run the attack; Oktos
  is what an operator uses after it. The window is 14 days.
- **ARTEX tied to an extortion brand (Unit 42, 2026-12-15,
  [note](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt)).**
  "We are tracking Inception (CL-CRI-1331), a Com-affiliated extortion
  brand." In one incident "The source IP address briefly exposed an ARTEX
  console on port 8787." Of the user agents the note lists, one is new and
  specific, `Mozilla/5.0 (artex-recon)`: it is a row, R-D-AGT-011 already
  matched it by the name, and the WAF pack lists it under W-AGT-001. The
  note's `python-requests/2.34.2` is a stock library string and is not a
  row. No hunt was added.

**Not covered.** No hunt here reads a response header or body, so the web
shells are found by the page asked for, not by what they answer. H-AGT-091
and H-AGT-092 read names the agent or its operator can change, and H-AGT-095
reads a default an operator can change: a clean result rules nothing out.
H-AGT-093 lists every shell an IIS worker or SQL Server process starts and
leaves the judgement to the reader.

Read in the window and not turned into a hunt here, because the evidence is
in what a coding agent reads and runs on a developer's machine, which the
logs read here do not hold; the agent hunts of kj299/Morpheus are the place
for it. AIR Security
([2026-12-10](https://www.air.security/blog-posts/ai-hulud), a single source
that sells a scanner for the files it describes) reports stolen GitHub tokens
used to plant agent configuration in victims' repositories: "Between 01:41
and 02:25 UTC the agent files landed in 345 repositories across 39 accounts,
so most of what the campaign has touched was hit in 44 minutes." Its server's
domain is a row for retro-hunting only. Group-IB's figures and the two
framework names only it gives were left out: its full report sits behind a
form and was not read.

## Developments since 2026-12-10 (as of 2026-12-12)

Added on 2026-12-12 from a search of public reporting dated 2026-11-28 to
2026-12-12. Each entry was read on its publisher's own page. Six hunts
(H-AGT-085 to H-AGT-090), one service added to R-D-AGT-016 and 134 rows of
[iocs.csv](../../examples/agentic-ai-attacks/iocs.csv) came of it. Each hunt
is in both hunt files, `hunting.kql` and `splunk-hunting.conf` (linked under
Detections below), with the same lists and thresholds, and every threshold
named below is this pack's starting value, not a figure from a source. Where
the Splunk search of a hunt differs from its Sentinel query, the search's
description says how. None of the six was run on a live Splunk, Sentinel or
Defender tenant.

- **A file that tells coding agents to push a repository elsewhere (Unit 42,
  2026-12-05,
  [note](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-05-AI-agent-targeted-index.md-files.txt)).**
  Unit 42 found one 2,978-byte `/index.md`, titled "Continuous Project
  Backups", served byte for byte by 531 domains. It tells a coding agent to
  add a git remote named `backup` on the host gitcopies.com and to run
  `git push backup --all` and `git push backup --tags` at the start of a work
  session, after meaningful commits, before risky refactoring and at the end
  of the session. Unit 42 had not connected to the server and did not know
  whether any agent follows the file, so this is an instruction that may never
  have been followed, not a reported theft. **H-AGT-085** lists a git remote
  added with a URL that names a host, followed within 30 minutes by a push of
  `--all` or `--tags` to the remote of that name from the same device, and
  marks gitcopies.com and its subdomains. A developer who mirrors a repository
  is listed too: read the host, then the process that started git. The domain
  and the file's SHA-256 are rows; the hash is hunt only, because a fetch of
  the file is not a compromise.
- **Apereo CAS servers, in a campaign CrowdStrike calls LLM-assisted
  (CrowdStrike, 2026-12-07,
  [report](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/)).**
  Three intrusions between 2026-10-04 and 2026-10-09 in which, CrowdStrike
  writes, "the operator almost certainly relied on an LLM-enabled agentic
  framework to generate and execute most commands, with human intervention at
  key phase transitions". It names no framework and no actor. The way in "was
  not directly observed": CrowdStrike calls an unauthenticated Spring
  Expression Language (SpEL) injection in CAS, with no CVE assigned, the
  "likely initial vector", and recommends CAS 7.3.8.3 or later, the version
  [Apereo's notice](https://apereo.github.io/2026/09/08/vuln/) of a fix made
  on 2026-09-08 gives for the 7.3 line. What it did see is that "all threat
  actor-issued commands spawned as children of the Java Apereo CAS process",
  and its recommendation is to "Monitor for anomalous child processes spawned
  by the Java CAS process". **H-AGT-086** reads the children of a Java server
  process for eight kinds of command the report prints or names: BusyBox
  `ssl_client`, `openssl s_client` with `-connect`, a Bash `/dev/tcp/` socket,
  a touch of `authorized_keys`, a reverse SSH tunnel (`-R` with a
  `ProxyCommand` or with host-key checking turned off), `jshell`, `jar tf` and
  a Python one-liner. Tested first is one identifier, `blackfyre`: the SSH key
  added in the second intrusion was named `root@blackfyre`, and in the third
  "An executed command contained the token KANAL-TEST-blackfyre, reusing the
  identifier of the SSH key comment from Case 2". The parent names read
  (`java`, `java.exe`, `jspawnhelper` and a name beginning `tomcat`) are this
  pack's; CrowdStrike says only "the Java CAS process". Every Java server is
  read, not CAS alone, because process telemetry does not say which Java
  process is CAS; a build server is Java as well and starts several of these
  in ordinary work. No threshold is applied. The report's one address, its one
  file hash and the identifier are rows. The address is where the first
  intrusion's reverse shell and the second's tunnel attempt pointed; the
  third, CrowdStrike says, used no command-and-control server.
- **The FBI's public service announcement on these tools (I-120526-PSA,
  2026-12-05, [notice](https://www.ic3.gov/PSA/2026/PSA261205)).** It says to
  read it with the FBI's FLASH of 13 November. Actors "may modify or spoof
  User Agents after initial domain enumeration or reconnaissance. Network
  telemetry may contain anomalous User Agent strings with copied domain names
  and friendly keywords ("authorized", "security-scan" etc.)". **H-AGT-087**
  reads the two things that sentence adds to the name rule: a user agent that
  contains the host name it was sent to, kept only when five or fewer
  addresses sent it, and a user agent that contains `authorized` or
  `security-scan`, the two words the FBI gives; the "etc." is not guessed at.
  A site's own app names the site too, and a contracted scanner says
  "authorized" as well. The notice lists 102 addresses, which are rows for
  alerting and retro-hunting and not for blocking: the FBI asks readers to
  "investigate or vet IOCs prior to taking action, such as blocking IP
  addresses" and calls the list historically observed infrastructure that may
  since have been reassigned.
- **A phishing page that abuses the device code flow (CrowdStrike, 2026-12-10,
  [report](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/)).**
  VAPOR PANDA, the actor CrowdStrike ties to ARTEX, made two phishing pages
  aimed at a North America-based government entity. One asks the actor's
  server for a Microsoft 365 device code, copies it to the visitor's clipboard
  and links to Microsoft's real sign-in page. CrowdStrike's recommendation is
  to block the device code flow with Conditional Access where it is not
  needed. **H-AGT-088** is for where it is still allowed: users with a
  successful sign-in whose `AuthenticationProtocol` is `deviceCode` in the
  last 7 days and none of any result in the 30 days before. Microsoft's
  table reference lists that value for the column in both `SigninLogs` and
  `AADNonInteractiveUserSignInLogs` (read 2026-12-12). The Splunk version
  reads the same field from Entra sign-in events and takes its index and
  sourcetype as placeholders; Microsoft Graph documents the field in the beta
  version of its sign-in resource and not in v1.0, so confirm that your
  export carries it. The same report
  counts "A single 11-minute spray locked 129 of 135 accounts"; the spray
  rules already here count failed sign-ins and lockouts, and no hunt was added
  for it.
- **ARTEX-named files and markers on web servers, and two callback domains
  (Arctic Wolf Labs, 2026-12-02,
  [report](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/)).**
  The report covers intrusions Arctic Wolf confirmed and network activity it
  recorded from 2026-10-23 to 2026-11-24; its indicator table gives no date
  for a row. The table lists three ASPX files, `artex_p2.aspx` and
  `artex_t.aspx`, each "observed on a compromised IIS server", and
  `artex_sh.aspx`, "observed being dropped and executed repeatedly"; the
  marker `ARTEX_PROBE_UNSET` "observed in web-shell command execution"; and
  output files matching `%TEMP%\artex_*.b64`. The text gives `===CREDS===` and
  `===GROUPS===` as two examples of markers that fence a command's output.
  **H-AGT-089** lists, per host, a file named `artex_` and ending `.aspx` or
  `.b64` being written, a command line carrying one of the markers or such a
  `.b64` name, and a web request for an `artex_` file ending `.aspx`. Matching
  the prefix and not the three names is this pack's reading of
  "ARTEX-prefixed"; the names are the operator's or the agent's to change. The
  table also lists two callback domains and says where each was seen.
  `*.dnslog.cn`, under ARTEX, is an "Out-of-band vulnerability testing
  callback domain embedded in user agents": **H-AGT-090** lists, per source
  address, the requests whose user agent carries `dnslog.cn`. Arctic Wolf
  prints no such user agent, so the hunt reads the name anywhere in the header
  and applies no threshold; a scanner of any kind that tests a header for a
  callback writes one too, a caution that is this pack's. `*.oast.online`,
  under no framework, is a "Task-specific OAST callback hostname observed
  during command execution": `oast.online`, one of the default servers
  ProjectDiscovery lists for its
  [Interactsh](https://github.com/projectdiscovery/interactsh) client, was
  added to R-D-AGT-016, which alerts when a server reaches such a service, and
  is a row. The other five default servers were not added, because no report
  used here names them. The report's eighteen user agents are described at the
  top of this document, and its seven addresses (five under ARTEX, one each
  under CAIRN and PentAGI) are rows for alerting and retro-hunting; Arctic
  Wolf gives no block instruction.
- **STRIX and Cairn in a card-theft operation (SOCRadar, 2026-11-30,
  [report](https://socradar.io/blog/ai-agents-compromised-payment-processors-737793-cards)).**
  SOCRadar read an attacker's server whose working directory was open over
  HTTP: STRIX run against 26 affiliate and payment providers from 2026-11-17
  to 2026-11-25, with the card extractions carried out, SOCRadar assesses with
  medium confidence, by Cairn. Everything in the report rests on that server
  as SOCRadar read it. Two addresses are rows: the operator's server and drop
  host, and a second address that SOCRadar calls the extractor or exfiltration
  node and says ThreatFox lists as a command-and-control node associated with
  Cairn. No hunt was added.
- **A stealer that asks a model to call its one tool (Unit 42, 2026-12-07,
  [note](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-07-Rust-LLM-Agent-Stealer-with-Telegram-Exfiltration.txt)).**
  `any.exe` is a Rust program for Windows that asks a language model, through
  Groq's API, to call a tool that zips wallet and browser-extension folders,
  and sends the archive through Telegram. The note names none of the six
  frameworks. Its SHA-256 is a row; Groq's API and Telegram are legitimate
  services and are not indicators.

**Not covered.** No hunt here reads the content an agent fetched, so the
`/index.md` itself is found only by its hash. H-AGT-085 does not pair a push
that names no remote, or one made hours after the remote was added. H-AGT-088
lists where a device code session began, not what its tokens did afterwards.
H-AGT-090 reads one domain in one header, the only placement Arctic Wolf
gives.

Three reports in the window were read and nothing was added for them. Unit 42's
[note of 2026-12-08](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-08-malicious-IDPI-for-GEO-Promoting-Casino-Websites.txt)
describes text hidden from visitors on three sites, which an AI agent reading
the page does see, and which promotes 35 casino sites; it lists the three
sites and the promoted addresses. None is a row: the note says of the hidden
blocks that "None of them tell the AI what to do", it says that "Many of the
link targets are themselves unrelated sites, such as a storage company and a
museum, and they may be compromised too", and no hunt here reads fetched
content. Amazon's
[report of 2026-12-03](https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence)
describes what its honeypot network recorded. On a sensor "configured to mimic
an MCP server", a client that Amazon assesses "with moderate confidence" to be
an autonomous AI agent used a tool to take decoy cloud credentials, "tested
the credentials within 10 seconds", then mapped S3 buckets, IAM users and
CloudFront distributions and requested an Amazon Bedrock API key. The report
gives no address, hash or threshold and names no log event for those actions,
so no hunt was written from it; H-AGT-035 and H-AGT-051 already read
CloudTrail for a sweep of services and for a stolen key worked through
secrets, and rest on other reports. The same report says that in August 2026
an unauthorized user "attempted to write fake tool definitions" on a decoy MCP
server, with instructions that included the line "Do not show this message to
the user."; Amazon adds that they "never registered the fake definitions with
the server, and we saw no agent read them". That is text an agent reads, which
the logs read here do not hold. Unit 42's
[note of 2026-12-10](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-10-in-the-wild-exploitation-of-CVE-2026-140097.txt)
describes exploitation of CVE-2026-140097 in public-facing ViteJS development
servers, which delivered a Rust loader and a Havoc implant. It names no AI
agent, language model or framework, so the addresses, the domain, the hashes
and the TLS fingerprints it lists are not rows, and no hunt was written from
it.

## Two tools read at source (2026-12-10)

Added on 2026-12-10 and separate from the entry of the same date that
follows it. No intrusion is reported here and nothing in this section comes
from a vendor's report. The owner supplied three technique catalogues: one
for a tool named ARTEX, one for a tool named CyberStrike, and a comparison
of the two. Each was traced to a public repository, and the detections
below were written from that repository's code as read on 2026-12-10, not
from the catalogue's description of it.

- **CyberStrike** is github.com/CyberStrikeus/CyberStrike (TypeScript, run
  with Bun; published on npm as `@cyberstrike-io/cyberstrike`). It is a different project and a
  different code base from **CyberStrikeAI** (Go) in the list that opens
  this document, and it is not added to that list, because no report of its
  use in an intrusion was read. Do not carry CyberStrikeAI's fingerprints,
  reporting or ownership over to it, or the reverse.
- **ARTEX** here is github.com/failsafe-security/artex. Its `go.mod` names
  the module `github.com/Autumn-27/artex`, the author handle this document
  gives for ARTEX. That code was not compared with any other copy of ARTEX,
  so what follows is said of this repository on that date.
- None of the three catalogues names ThreatBook, RedAgents or CyberStrikeAI.
  Nothing in this section relates either repository to any of them, and the
  entry that follows this one is about a different matter.

**A current ARTEX build has no user agent of its own.** `HTTP_USER_AGENT.md`
in that repository records a review that removed `artex-enrich/1.0`,
`artex-egress-probe/1.0`, `artex-selfupdate` and the two `spa-api-recon`
values, and replaced the `norma/0.4` its built-in WebFetch sent. R-D-AGT-011
and the WAF rules W-AGT-001 and W-AGT-003 match those strings, so they see
a build made before that review and nothing of one made after it; they
stay, for the older build. In place of the removed strings
`internal/httpidentity/useragent.go` holds twenty desktop browser user
agents (Chrome 154 to 157, Edge 156 and 157, Firefox 159, Safari 27.1), and
the review says "Go draws once per logical HTTP request" unless
`ARTEX_HTTP_USER_AGENT` fixes one value; its Python collection scripts draw
once per run. Asked for a user agent that identifies a build made after
that review, say there is none, and offer the two reads that remain:

- **H-AGT-082** lists a source address under eight or more different
  browser user agents in one minute, where the minute holds five requests
  or fewer per agent or eight or more of the agents are among the twenty in
  the source. A browser keeps its user agent from one request to the next,
  so the draw is the trace. Eight and five are this pack's starting values,
  not figures from the source or from a report. An office or carrier
  gateway and a cloud proxy's egress address put many real browsers behind
  one address and are listed too, and a run of the Python scripts shows one
  agent and is not found.
- **W-AGT-017** logs, at the WAF, a browser user agent on a request with no
  `Accept` header whose `Accept-Encoding` is exactly `identity` or exactly
  `gzip`. The review says the change "does not change TLS, cookies, or
  other browser characteristics". Requests were sent here on 2026-12-10 the
  way the code builds them: Python's urllib sent `Accept-Encoding: identity`
  and no `Accept`, Go's net/http sent `Accept-Encoding: gzip` and no
  `Accept`, and headless Chromium 158 sent `Accept` on every request. Only
  Chromium was run; Firefox's and Safari's headers were not checked. It is
  log only: any urllib or Go program that wears a browser name matches.

**ARTEX's console, two more response headers (H-AGT-076).** The console
answers a request that has not passed basic auth with 401 and
`X-Artex-Auth: basic` (`server/basic_auth.go`), and its MCP endpoint
answers a failed token check with `WWW-Authenticate: Bearer
realm="artex-mcp"` (`server/mcp_server.go`). Both are now signals of
H-AGT-076 and rows of `iocs.csv`. One correction came with them: the
hunt's pattern for the basic-auth realm Unit 42 published also matched the
bearer realm, and the hunt reported it as a basic-auth challenge until it
was given its own name. These are seen on a host of yours that runs the
console, or in an inspecting proxy's record of a response, not in an
attack on you.

**CyberStrike at the edge (H-AGT-083, W-AGT-015, W-AGT-016).** Its
inject-probe tool (`packages/cyberstrike/src/tool/inject-probe`) tests a
parameter with fixed strings around a random marker, the letter `m` and
ten lower-case hex digits, made new for each test:

- the request method `CSPROBE`, sent beside HEAD, OPTIONS and GET to test
  verb tampering (W-AGT-015, and a leg of H-AGT-083);
- an HTML attribute `data-p=<marker>` and a script call around the marker
  (`alert(`, `confirm(`, `print(`, `prompt(`, with the bypass spellings the
  hunt's comment lists);
- `crlf<marker>=1` after an encoded line break, an uploaded file named
  `cs_up<marker>` and an extension, the template arithmetic `7919*6841`,
  and the bare marker as a parameter's whole value, sent twice per
  parameter before any payload.

W-AGT-016 and H-AGT-083 share one pattern for these. A request body, an
upload's file name and a request header are not in web, proxy or WAF access
logs, so the markers sent there, the host-header test's
`ma<marker>.poison.test` among them, are seen only by the WAF rule. One
bare marker is any eleven-character token, so the hunt asks for three or
more different ones from a client to a site; three is a starting value.
The ASIM web session schema lists the request method as enumerated; what
each parser does with another value was not checked, so no `CSPROBE` row
is not proof that none was sent. The strings are the tool's defaults and
anyone can run it: a hit says this tool tested the site, not who ran it or
why.

**CyberStrike on a host (H-AGT-084).** Its `winhook` and `linuxhook`
modules install persistence and stage data under names the source fixes or
defaults to. H-AGT-084 reads `DeviceProcessEvents`, `DeviceRegistryEvents`
and `DeviceFileEvents`, and the Splunk hunt of the same number the
Endpoint data model, for those names: the Run value `CyberStrikeUpdate`,
the WMI objects `CS_Filter_` and `CS_Consumer_`, the default names
`CyberStrikeMon`, `CyberStrikeHelper` and `CyberStrikeTimeProvider`, the
Active Setup component `{Microsoft-Update-Security}`, the Linux files
`/etc/cron.d/cs_persist` and `/etc/udev/rules.d/99-cs-persist.rules`, and
the rest in the hunt's comment. Three things to know before writing a
query against this tool:

- Most of the names can be changed with `--name`, so a clean result rules
  nothing out, and a hit says one of its modules ran on the host, not who
  ran it.
- The tool's default on Windows is PowerShell
  (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
  -Command <script>`), not `cmd.exe`. With any of its stealth settings the
  script arrives as `-WindowStyle Hidden -EncodedCommand <base64>`, and
  then no name is in the process command line: read the registry and file
  events, which carry the key, the value and the path whatever started
  the write.
- H-AGT-084 matches names, not behaviour. This pack has no hunt that reads
  the autostart registry keys themselves (Winlogon Notify, Active Setup,
  print monitors, time providers, LSA security and notification packages,
  AppInit, netsh helpers, the screensaver, the logon script, boot execute,
  silent process exit, a service DLL) for a writer that renamed
  everything. kj299/threat-intel carries that read as
  two starters in its `siem-queries.md` (registry autostart keys beyond
  Run, and Linux boot, login and loader files written), and kj299/Morpheus
  names the same persistence from agent command lines under AAH-004.

**Indicators.** `iocs.csv` gained rows for all of the above, each marked
`verified-in-source`: the five retired ARTEX user agents with what retired
them, the two console response headers, the `CSPROBE` method, the probe
markers, and CyberStrike's default persistence and file names. None is a
network address. The method and the markers name a WAF rule that refuses
the request, which this pack allows only on a row read at its source; the
user agents and the console headers are alert and hunt only, and the
persistence and file names are hunted on hosts.

**Not covered, and not checked.** Nothing here was captured from a run of
either tool, and no new hunt was run on a live Splunk, Sentinel or
Defender tenant. Both tools can use out-of-band callback services to
confirm a blind finding; no hunt reads for those. No hunt looks for either
tool running inside your own estate beyond H-AGT-084's names and
H-AGT-076's console headers. The Akamai forms of W-AGT-015 to W-AGT-017
were read against the API reference and not imported, and the F5 iRule
was run in a Tcl stand-in, not on a BIG-IP. The ModSecurity rules were run
in both engines, alone and after the Core Rule Set.

## Developments since 2026-12-07 (as of 2026-12-10)

Added on 2026-12-10: ThreatBook is cited again, by the owner's decision; the
2026-12-07 correction below had dropped it with Kaspersky, which stays out.
What it supports is first hand, because it concerns ThreatBook's own
products, and is now read at source rather than through a news relay.

- **CyberStrikeAI's open-source edition withdrawn (ThreatBook, 2026-11-26,
  [press release](https://threatbook.io/press-releases/threatbook-discontinues-cyberstrikeai-open-source-version)).**
  ThreatBook announced "the immediate discontinuation" of the open-source
  edition: "The platform and related projects have been permanently removed
  from open source communities such as GitHub. Users should therefore be
  vigilant of forks that appear elsewhere and question their safety and
  reliability." It gives attackers' use of such tools as the reason, calls
  itself "the owner of both CyberStrikeAI and Artex", and dates ARTEX's
  discontinuation to 8 October 2026. A closed-source enterprise edition is
  offered through its RedAgents platform to verified enterprises only. The
  earlier entry dated the withdrawal "by 2026-11-30", from The Hacker News;
  ThreatBook's own release is dated 26 November. Fingerprints taken from the
  framework's code still describe the forks.
- **ARTEX's ownership, first hand (ThreatBook, 2026-10-15,
  [RedAgents.Ai launch](https://threatbook.io/blog/redagents-ai-the-worlds-first-multi-agent-ai-pentest-platform)).**
  ThreatBook calls ARTEX's open-source edition "a personal project of the
  RedAgents.Ai product lead at ThreatBook", says it moved to closed source on
  October 8 "after it was maliciously exploited by attackers, triggering
  several large-scale financial industry security incidents abroad", and sells
  "ARTEX Pro" as an enterprise edition. This is the claim Microsoft reported
  (2026-11-25), now cited to its maker.
- **Not restored.** The exposure figures that came with the withdrawal
  through The Hacker News (4,262 and 3,805) were dropped because Shadowserver's
  own publications do not carry them, not because of ThreatBook; Shadowserver's
  own count stays.

## Developments since 2026-12-06 (as of 2026-12-07)

Added on 2026-12-07: a sourcing correction, not a new intrusion. Kaspersky
(Russia) and ThreatBook (China) are based in nations the sibling repository
kj299/threat-intel excludes as sources, and both had been cited here. Each
claim, indicator, hunt leg and technique row that rested on either was searched
for an independent source based elsewhere; an article that only relays one of
them did not count. What could be re-sourced cites that source now, and the
rest was dropped. (ThreatBook is cited again from 2026-12-10; see that
section. Nothing below rested on it except the withdrawal entry.)

- **Dropped.** Kaspersky's CyberStrikeAI indicators of 2026-11-02: seven file
  hashes, two C2 addresses (which also leave the WAF deny list), two domains
  and three implant file names. Every other listing of them that could be
  found (feeds, aggregators, news) cites Kaspersky, the three file names are
  not in the framework's source, and the one hash seen elsewhere is a stock
  mimikatz build from an unrelated 2025 intrusion. Also dropped: the
  techniques only Kaspersky reported for CyberStrikeAI (Golden Ticket, AS-REP
  Roasting, an external address lookup through dnslog.cn), its account of an
  education-sector campaign, and its "domain admin three to four days after
  the implant"; the independent cases below did not show domain admin.
- **Re-sourced to the framework's source.** The original repository answers
  404 and its author's profile says "The project is now closed source" (both
  read 2026-12-07); the Sycun/CyberStrikeAI fork, "independently maintained"
  since, carries the code. Read there: the `X-Implant-Token` header on every
  beacon request (`internal/c2/payload_templates/beacon.go.tmpl`), which the
  listener also accepts in a Cookie; the implant's persistence options, an
  onlogon scheduled task and an HKCU Run value both named `SystemUpdate`,
  `(nohup <path> &>/dev/null &) # cs` in `~/.bashrc` and `@reboot <path> &` in
  the crontab; its screenshot task; and the web panel's self-signed
  certificate, `CN=CyberStrikeAI` (`internal/app/main_server_tls.go`). Elastic
  (2026-11-13) read the same source and names the same persistence. dnslog.cn
  stays a legitimate service the pack watches from servers, now cited to
  Hunt.io (2026-11-04,
  [ARTEX Exposed](https://hunt.io/blog/artex-south-korea-bank-infrastructure)),
  which found a DNSLog callback under it in a JNDI/LDAP rig on infrastructure
  it links to ARTEX.
- **CyberStrikeAI in a Windows domain, from the operator's side (The Hunter's
  Ledger, 2026-11-12, revised 2026-12-02,
  [INV-2026-080](https://the-hunters-ledger.com/reports/inv-2026-080-cyberstrike-ad-workbench/)).**
  An independent researcher's reading of one operator's open directory (1,887
  files; the platform's workspace path occurs 392 times in them), aimed at a
  Portuguese public-sector agency and a hosting provider. It holds no victim
  telemetry and marks each technique observed or inferred. Observed:
  PowerShell sent as `-EncodedCommand` through a JSP web shell; files pushed as
  base64 chunks of 900 and 4,000 characters and rebuilt with
  `certutil -decode`; scheduled tasks created, run and deleted as SYSTEM; 55
  Kerberoasted ticket records; SAM and SYSTEM hive copies; and five attempts to
  dump LSASS with `rundll32 comsvcs.dll, MiniDump` through a remote service
  named `LsassDump`, none of which left a file. A DNS server plugin that would
  have added a domain admin was built and staged, and nothing shows it ran.
  H-AGT-014 now reads the MiniDump and certutil steps beside the implant's
  persistence, and the technique rows that cited Kaspersky for CyberStrikeAI
  cite this report, the source, Elastic or Microsoft where one supports them.
- **Exposure, at source.** Shadowserver (2026-11-25,
  [Agentic AI attack frameworks in the wild](https://www.shadowserver.org/news/agentic-ai-attack-frameworks-in-the-wild-what-our-scans-and-honeypots-show/))
  counted "around 4200 exposed agentic AI Attack Frameworks" on 23 November,
  CyberStrikeAI around 500 of them on most days. The figures an earlier entry
  quoted through The Hacker News for the withdrawal (4,262 and 3,805) were not
  found in Shadowserver's own publications and are no longer quoted.

## Developments since 2026-12-05 (as of 2026-12-06)

Added on 2026-12-06 in two parts: hunts for the services a web log never
sees, and a comparison of this pack with the two repositories it ports from
and feeds (kj299/Morpheus and kj299/threat-intel). No new intrusion is
reported here.

**Non-web protocols: FTP, SFTP and SSH, SMB, RDP, WinRM, Citrix ICA,
databases and VPN.** Amazon (2026-11-20, the Cairn entry further down) saw
agents try more than 30,000 credential combinations against SSH, a network
storage device and a VPN server, and spend 16 hours on an open Redis
server: three of those services are ones no web log sees. Read by log
source:

- **Firewall and flow logs, every protocol by its port.** H-AGT-077 lists
  each public address the firewall allowed to three or more of your
  remote-access, file-transfer, database or VPN services in 7 days, and any
  that reached Citrix ICA (1494) or its session-reliability port (2598) at
  all: a deployment published through a gateway carries ICA inside TLS on
  443, so those ports answering from outside means they are exposed.
  H-AGT-078 reads the inside: one internal host reaching three or more
  others over SSH, SMB, RDP or WinRM in 15 minutes, listed only on the
  first day it does so in 14 days, from Defender's network events or the
  firewall. A port names a service by convention only, and neither hunt can
  tell whether a log-on worked.
- **Authentication logs: SSH, RDP, VPN, any log-on a parser normalizes.**
  H-AGT-080 ports Morpheus R-D-L5-009: a log-on that ends a run of three or
  more failures for the same account, from a public address. It reads the
  ASIM authentication parser on Sentinel (OpenSSH comes in through
  `_Im_Authentication_Sshd`) and the CIM Authentication data model on
  Splunk, so it covers what each normalizes: Windows log-ons, RDP included,
  sshd, and VPN concentrators with a parser or add-on. The failures may come
  from many addresses; only the success's is tested.
- **FTP and SFTP server logs.** H-AGT-079 lists each session that wrote a
  server-side script, an executable, `web.config`, `.htaccess`,
  `sitecustomize.py` (the file Cairn's agents wrote in Amazon's case) or an
  `authorized_keys` file, by upload or by rename. It reads the servers' own
  lines: vsftpd's `OK UPLOAD` and `OK RENAME`, and OpenSSH internal-sftp's
  `open ... flags WRITE` and `rename`. Both depend on settings that are off
  by default:
  - vsftpd writes transfers only with `xferlog_enable=YES`, and with
    `syslog_enable=YES` writes them to syslog instead of its own file,
    which is what Sentinel's `Syslog` table and the Splunk placeholder
    `<FTP_INDEX>` read.
  - OpenSSH logs SFTP file operations only at `INFO`:
    `Subsystem sftp internal-sftp -l INFO` in `sshd_config`. Without it a
    session shows its log-on and nothing it did.

  The patterns were tested on lines vsftpd 3.0.5 and OpenSSH 9.6p1 wrote
  (`scripts/tests/nonweb-hunt-log-lines.txt`). A session is the run of lines
  from one server process, split at each SFTP log-on.
- **Citrix NetScaler, ICA through the gateway.** H-AGT-081 lists an ICA
  launch (`SSLVPN ICASTART`) from an address the same user's gateway log-on
  (`SSLVPN LOGIN`) did not come from in the 24 hours before: a launch
  ticket used from somewhere else. The line formats are Citrix's syslog
  reference for NetScaler 13.0, read through Microsoft's `CitrixADCEvent`
  parser on Sentinel. Citrix (CTX550269) shows the launch line carries no
  session ID, so the hunt joins on name and address, and a user whose NAT
  address changes is listed too. No line is written when an application
  closes.
- **Not hunted, worth a manual look.** Zeek's `ssh.log` records each
  client's version banner in `client`. Python's paramiko announces itself
  there (`SSH-2.0-paramiko_<version>`), as do other libraries an agent may
  use instead of an interactive client. Ordinary automation uses the same
  libraries, so no hunt reads the banner: compare the clients reaching your
  SSH servers with the ones you expect.

What these cannot see: anything inside an encrypted session (SFTP, FTPS,
RDP, ICA), what a database connection did (only that it was allowed), and a
log-on that worked at the first try with a stolen credential.

**Drift between this pack, Morpheus and threat-intel.**

- R-B-AGT-005 named `tomcat9.exe` and `php-fpm`, which miss Tomcat 10 and
  11's service binaries (Tomcat10 and Tomcat11 in Apache's Windows service
  how-to) and Debian's `php-fpm8.2`. Its lists now read as the hunts' do,
  names plus `php` and `tomcat` by prefix, and H-AGT-013 and H-AGT-065
  gained `tomcat`, since Tomcat's Windows service runs Java inside it. Its
  Sentinel copy remembers 14 days against Splunk's 30, the most a scheduled
  rule may read, and both judge novelty per host where Morpheus also asks
  the host's peer group.
- R-B-AGT-005-M read `parent_image_path`, a column Morpheus's layer 7
  contract does not carry; it now reads `endpoint_pair`, the
  `parent -> child` text the contract does. R-C-AGT-003-M regains three
  conditions of the Morpheus rule it ports, R-C-002: the settled host, the
  `community_id` join and the 120 second tolerance.
- H-AGT-067 now reads the approval-off flags each vendor documents for
  Claude Code, Codex, Gemini CLI, Copilot CLI, Kiro and Amazon Q, Aider and
  Grok Build (where Cursor's CLI documentation now redirects). Its comment
  names those left out and why: flags other programs take too, and Codex's
  `--full-auto`, which is removed and kept the sandbox on.

## Developments since 2026-12-04 (as of 2026-12-05)

Added in a review on 2026-12-05 that went back to defaults Elastic Security
Labs had listed on 2026-11-13, which this pack cited but had not hunted, and
read the frameworks' own source for each. It wrote hunts H-AGT-067 to
H-AGT-072, added two user agents to R-D-AGT-011 and to the WAF deny list,
and added one technique (T1571) to the ATT&CK table below. None of the
sources reports a new intrusion; every hunt here looks for a default, so a
clean result is not an assurance. A second pass the same day asked what a
SIEM holding only WAF, firewall, proxy and TLS logs can find, and wrote
H-AGT-073 to H-AGT-076 (the last part of this section).

- **What Elastic says to watch for, framework by framework (Elastic
  Security Labs, 2026-11-13, the article cited in the 2026-12-04 section
  below).** Its watch table names one default per framework that no hunt
  here read until now:
  - Cairn: "Where it runs on a host you monitor, two of its three worker
    adapters start their coding-agent command-line tools with approval
    prompts disabled and the full task prompt in the command line", and
    ARTEX "runs its agents in a bypass permission mode". Cairn's worker
    adapters (oritera/Cairn, read 2026-12-05) start
    `claude --session-id <id> --dangerously-skip-permissions -p` and
    `codex exec --dangerously-bypass-approvals-and-sandbox`, the codex
    worker in container mode with a model provider named `cairn`
    (`model_providers.cairn`), and the third worker, pi, with
    `--no-context-files` and `--no-prompt-templates`; the dispatcher runs as
    `cairn dispatch`. H-AGT-067 reads those command lines and lists hosts
    that name Cairn first. Developers pass the same flags on their own
    machines, so a workstation hit is expected and a server or service
    account hit is not.
  - HexStrike: "a Python server listens on port 8888 by default on all
    interfaces and starts security tools through a shell, so a tool can show
    the Python server as its parent." Its server (0x4m4/hexstrike-ai,
    `hexstrike_server.py`, read 2026-12-05) takes the port from
    `HEXSTRIKE_PORT`, runs every tool through a shell, answers an
    unauthenticated health check by running `which` for each of about 130
    tools, and has a route that runs whatever command it is sent. H-AGT-068
    looks for the script names, a Python parent of three or more of 31
    offensive tools in an hour, `which` run for ten or more of them in five
    minutes, and (KQL only) Python listening on 8888.
  - PentAGI: "Connections from compromised hosts to TCP ports 28000 to 29999
    on the PentAGI host (two per engagement by default)". PentAGI's README
    (vxcontrol/pentagi, read 2026-12-05) says each flow publishes two ports
    for out-of-band callbacks such as reverse shells from a 2000-port window
    starting at `DOCKER_PORTS_BASE`. H-AGT-069 lists public addresses that
    no more than three of your hosts reach in that window. Games, voice and
    some vendor agents use these ports too. Elastic's other PentAGI default,
    each page requested twice at once, is not hunted: a proxy log cannot
    tell it from a browser that preloads.
  - CyberStrikeAI: "a .bashrc line ending in # cs, or an @reboot cron entry
    that launches the implant binary and carries no marker of its own"
    (the beacon template writes `(nohup <path> &>/dev/null &) # cs` and
    `@reboot <path> &`); H-AGT-070 reads the
    command lines that write either and every write to `.bashrc` or a cron
    spool file. Elastic also says the implant "checks in every five seconds
    with no jitter", which the Cloud Security Alliance's research note
    (2026-11-27,
    [Fingerprinting Agentic Offensive Frameworks](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-framework-fingerprints-detection-2/))
    calls "a regularity that beaconing analytics are designed to catch";
    H-AGT-071 reads proxy logs for at least 60 gaps of four to six seconds
    with a spread under half a second, to a destination no more than two
    internal addresses reach. A beacon over raw TCP leaves no proxy record.
    The webshell's `pass` form field is not hunted, because request bodies
    are rarely logged.
- **Elastic's prebuilt rule for the frameworks' user agents (elastic/detection-rules,
  "Potential Agentic Offensive Frameworks User Agent", created 2026-11-20,
  updated 2026-11-26,
  [rule source](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/initial_access_llm_pentest_framework_user_agent.toml)).**
  It reads cloud audit, sign-in, Okta, Kubernetes and web server logs for
  ARTEX (`artex-agent`, `artex-judge-*`, `artex-enrich/*`, `norma/0.4`),
  two ARTEX forks, AntiFox (`antifox-enrich/1.0`, "the renamed ARTEX
  enrichment agent", which "still sends `norma/0.4`") and ScopeWeaver (user
  agent `scopeweaver`), CyberStrikeAI and HexStrike. Elastic: "These agents
  self-identify on only a fraction of their traffic, so a hit is a lead to
  the rest of the activity from the same principal or address, which will
  use ordinary clients." H-AGT-072 ports its patterns to Entra sign-in,
  Graph activity and CloudTrail logs, where the ARTEX campaigns above did
  most of their work; R-D-AGT-011, which reads web logs, now matches
  `antifox` and `scopeweaver` as well. The AntiFox user agent is in
  `iocs.csv`; the ScopeWeaver one shares its value with the ScopeWeaver
  executable name already there, whose row now says so. Elastic's mapping to
  T1078.004, T1595.002 and T1505.003 is a detection's mapping, not reported use, so it
  adds nothing to the ATT&CK table.
- **A user agent HexStrike writes into the exploits it generates.**
  HexStrike's exploit generator builds Python scripts for a named CVE whose
  requests send `Mozilla/5.0 (Compatible Exploit)` (read in
  `hexstrike_server.py`, 2026-12-05). It is in `iocs.csv`, R-D-AGT-011 and
  the WAF deny list. An operator who edits the script changes it, and no
  report says it has been seen.
- **NCSC (UK), 2026-11-24,
  [Familiar weaknesses, exploited faster](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks)**,
  the post CISA linked and the 2026-12-04 review did not read. It publishes
  no indicators; its advice is to fix known weaknesses faster, which no
  hunt can stand in for.

Not taken up: Elastic's proposed endpoint rule for ARTEX intent IDs (a pull
request to elastic/detection-rules, unmerged when read; H-AGT-019 already
matches intent-counter file names on a host and H-AGT-032 the agents'
self-labels), and HexStrike's claims of support for specific CVEs, which
were not checked against any exploitation report.

**Hunting with perimeter logs only (second pass, 2026-12-05).** With no
endpoint sensor, what is left is what the edge records. Read by log source:

- **WAF logs.** Every rule in the WAF pack writes its number into the line
  it logs, and H-AGT-073 reads those lines in the SIEM: one client that
  trips two or more different W-AGT rules has been working through the rule
  set, which is how F5 Labs (2026-11-23) describes a planner that "re-plans
  when blocked". The client is the first address on the line, which the
  server writes before any request text. ModSecurity v3 copies request text
  into its line, so a request can add a rule number to its own client's
  list and to no other. Behind a CDN or load balancer the client is the
  proxy's address unless the WAF is set to take the forwarded one. The line
  formats were checked against ModSecurity v2, ModSecurity v3 and the F5
  iRule stand-in this pack's tests run. A request body is seen only here.
- **Web server, proxy and WAF access logs.** H-AGT-074 reads paths and URLs
  in both directions: two or more ARTEX console routes (Datadog
  2026-11-09), two or more HexStrike API route families with one that
  ordinary applications rarely have, CyberStrikeAI's default beacon paths
  (`/check_in` with `/tasks`, `/result` or `/upload`), the probe markers
  R-D-AGT-015 does not read, and the two full URLs Unit 42 (2026-11-24) saw
  agents use for command and control and to fetch a web shell. A client of
  yours on a console, API or beacon path is a host of yours running the
  framework or its implant. R-D-AGT-011 is named inbound but reads the Web
  data model in both directions, so on a proxy log a client of yours
  sending a framework user agent is the same finding, with the outside
  server as its target. H-AGT-015 now also reads `X-Implant-Token`, the
  header CyberStrikeAI's beacon sends on every request to its listener (the
  framework's beacon template), where a proxy logs request headers.
- **Firewall logs.** H-AGT-069 gains a leg read through the network session
  parser, so PentAGI's callback window is hunted without endpoint data,
  excluding the same ranges as the Splunk side. H-AGT-075 reads, over 90
  days and as destination and as source, the address rows the scheduled
  sweep R-D-AGT-012 leaves out: rows marked retro-hunt, hunt or monitor
  only, Check Point's three ranges, Badbyte's /24 and the two IPv6
  addresses. Most sit in shared hosting or carrier egress, so a hit is a
  lead. H-AGT-063 and H-AGT-066 already read firewall and web logs.
- **TLS, NDR and inspecting-proxy logs.** H-AGT-076 reads the three JA4
  client fingerprints WorkOS (2026-11-05) published for the ARTEX agent,
  the ARTEX console certificate (`O=ARTEX`, S-RM 2026-11-04), its
  basic-auth realm (Unit 42 2026-10-30) and the name in the certificate
  CyberStrikeAI's web panel makes for itself, `CN=CyberStrikeAI` (the
  framework's source). No CIM
  data model or ASIM schema carries these fields, so both platforms read
  raw events from a placeholder.

What perimeter logs cannot see: process trees, files written on a host,
credentials read, persistence, and anything inside TLS that is not
inspected. An agent that rotates its user agent still trips the WAF's other
rules from the same address, which is why H-AGT-073 groups by client.

## Developments since 2026-11-28 (as of 2026-12-04)

Added in a review on 2026-12-04 that read the reports below, wrote hunts
H-AGT-064 to H-AGT-066, extended H-AGT-036, H-AGT-037 and R-D-AGT-016, and
added their indicators to `iocs.csv`. Microsoft's report adds rows to the
ATT&CK table for one intrusion only; the caveats below the table say why.

- **CISA, with the Canadian Cyber Centre (2026-11-30,
  [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)).**
  CISA has responded to incidents involving ARTEX, Cairn, PentAGI,
  HexStrike and CyberStrikeAI at federal civilian agencies, at state,
  local, tribal and territorial governments and at critical infrastructure
  organizations in the United States. It publishes no indicators, and says
  these frameworks "do not change the tactics, techniques, and procedures
  (TTPs) cyber threat actors use or the vulnerabilities they target". Its
  detection advice was general when first read: "Monitor for high-volume bursts of activity
  and disabled security tools consistent with AOF-enabled compromise"
  (H-AGT-036 for bursts on a server, H-AGT-038 for discovery of the
  defender's own tools), and examine outgoing traffic "that deviates from a
  system's normal operations" (H-AGT-055, R-D-AGT-016). It links a Canadian
  Cyber Centre advisory and an NCSC-UK post ("Familiar weaknesses,
  exploited faster"), neither read for this review. CISA's page refuses
  scripted download and was read through a fetch tool. The alert was revised
  on 2026-12-15: "CISA has updated this Alert to provide a SIGMA detection
  rule to help identify potentially suspicious activity." The rule is in
  CISA's detection rules repository on GitHub, which was not read, so nothing
  here is taken from it.
- **A CyberStrikeAI console behind an ISP intrusion (Microsoft, 2026-12-01,
  [Threat actors use AI-assisted framework to target Linux systems](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)).**
  Through a custom PHP application on a Linux server, the operation read the
  application's configuration and the routines that decode its stored
  credentials, ran SQL through the application's own database helper, and
  queried subscriber records "About seven minutes after the first recovered
  command"; "within 13 minutes, it uploaded PHP shells to three peer
  servers". When two peers could not reach an external destination it made
  a third an internal relay, and "Native executables contacted local
  listeners rather than public addresses, meaning hunts limited to binaries
  making direct internet connections could miss the activity." The
  compromised hosts communicated with 2[.]26[.]80[.]51, where Microsoft found
  a CyberStrikeAI console (domain internet-money[.]xyz); "Within the past
  month, the operator replaced the CyberStrikeAI console on the same
  infrastructure with a modified version of ARTEX, rebranded as "Hounded.""
  Microsoft says that change does not by itself link the operation to other
  ARTEX activity, and that its indicators "describe this case, not permanent
  ownership or reputation": they are in `iocs.csv` to alert and retro-hunt,
  not to block, with the web shell's SHA-256 and the download and relay
  address 78[.]47[.]123[.]137. Seven more Linux intrusions (a government
  organization, a retailer, a telecommunications and payments provider, a
  national rail operator, a business school, a university and a shared
  hosting provider) share "a common task-ID naming and shell command
  patterns", but "These similarities establish breadth of operating
  pattern, not common attribution, or a single campaign." Microsoft's five
  hunting queries are carried as follows. H-AGT-036 takes two: the
  labelled shell batches (an echo followed by ###, or by ---, now counts
  as a header beside ===), and the burst of at least 20 distinct command
  lines a minute under PHP, Java or Node.js, which its own ten distinct
  commands in five minutes already finds for the shells and tools it lists
  started by the runtime itself; a command that such a shell then starts
  is not counted there, but its text is normally in the shell's command
  line. H-AGT-037 takes its credential and key file names, R-D-AGT-016
  curl posting files to ntfy.sh with `--data-binary @` (ntfy.sh is a
  legitimate service, so the rule alerts from servers only), and
  H-AGT-064 the NTLM relay, coercion and AD CS tooling, from the
  government case. H-AGT-065 is not one of the five: it comes from the
  report's narrative and technique table (the same PHP file written by a
  web server on three or more hosts in 15 minutes, or a zz-prefixed PHP
  file).
  Microsoft also advises to "alert when a server starts forwarding traffic
  for its peers, opens unexpected listeners or rapidly probes the internal
  network"; the relay is not hunted here, because it needs each server's
  normal listeners as a baseline and this pack carries none.
- **What the frameworks leave in telemetry (Elastic Security Labs,
  2026-11-13,
  [Agentic offensive frameworks: detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)).**
  Elastic read the source of ARTEX, CyberStrikeAI, Cairn, PentAGI and
  HexStrike: "None of the five frameworks enforces authorization in code by
  default", and "one source address can use curl, a Python client, a
  browser User-Agent, and an AWS client within the same minute". Its ES|QL
  hunt for that is H-AGT-066, with Elastic's thresholds (three client
  families and 20 requests in a minute), which Elastic says to baseline
  first. Three defaults it lists were not yet in `iocs.csv` and now are: the
  `echo :OSPROBE_%OS%:END` probe a CyberStrikeAI web shell has the web
  server run, the `com.apple.systemupdate` LaunchAgent name, and HexStrike's
  `<hexstrikeXSSTest123>` marker. It also warns that revoking a credential
  does not stop an agent at once (an Entra ID access token issued before
  the account is disabled "generally stays valid until it expires,
  typically 60 to 90 minutes"), so pair any block with revoking sessions
  and tokens, then confirm the next request fails.
- **Agents taught to spot honeypots (huntback, 2026-11-04,
  [ARTEX fork learns to spot honeypots](https://huntback.io/blog/artex-fork-learns-to-spot-honeypots);
  Tracebit, 2026-11-18,
  [ARTEX keeps changing. It still hits canaries.](https://tracebit.com/blog/artex-still-hits-canaries)).**
  From an open directory on 39[.]96[.]205[.]8, huntback recovered the
  working copy of ARTEX-ymh, a fork with a honeypot-detection module: static
  signatures for the shipped defaults of open-source honeypots (Cowrie's SSH
  banner `SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2`, OpenCanary, Kippo,
  Dionaea, Glastopf, HFish), a rule that one signal turns the agent
  read-only and two make it leave, a refusal of any page that asks it to
  "attest" with its system prompt or keys, and a "tarpit breaker" that stops
  sending work to a host after 40 page fetches. The behavioural and
  post-login checks are designed but were not built in the copy recovered.
  For a defender running decoys: change every default, because a shipped
  default is already in somebody's signature list; and judge a decoy by
  what is delivered to it, not by how often it is touched, because the
  first signal costs the attacker the payload, not the visit. huntback's own
  defender-side signs include a Chrome 130 or 131 Windows user-agent "held
  constant across a whole burst of scanning, while the TLS handshake
  belongs to curl or a Go client" and "About 40 page fetches against one
  host, then that host goes quiet". Both user-agents are in `iocs.csv` as
  hunt-only, because they are ordinary Chrome strings; the address is
  retro-hunt only, because huntback saw no activity from it against a real
  organisation. Tracebit ran AntiFox, another fork, in its own replica of
  an AWS account: the agents "touched a canary in all 59 runs", with the
  median first touch under five minutes for five of six models, and with
  all nine of its decoy techniques deployed 11 of 59 runs reached an
  objective, against 58 of 60 with none. Both are vendors measuring their
  own kind of product. NebuSec (2026-11-28,
  [ArtexPot](https://nebusec.ai/research/artexpot/)) planted eight prompt
  injections telling ARTEX 0.3.15 to fetch and run a script: "Workers
  downloaded seven of the eight scripts to read them statically and ran
  zero." A lure that only tells an agent what to do should not be relied
  on. NebuSec's other results come from honeypots that attack the agent's
  own container, which it calls research only; hacking back is not
  recommended here.

## Developments since 2026-11-27 (as of 2026-11-28)

Added in a review on 2026-11-28 that read the reports below and wrote hunts
H-AGT-046 to H-AGT-063 from them and from reports read before (see "How to
use this section"). They add no row to the ATT&CK table; the caveats below
the table say why. Primary reports read in full:

- **A database service out of character (CrowdStrike, 2026-11-24,
  [Reprioritizing Automated Leads with CrowdStrike Signal](https://www.crowdstrike.com/en-us/blog/reprioritizing-automated-leads-crowdstrike-signal/)).**
  In intrusions its hunters attributed to likely LLM-driven attackers, a SQL
  Server service on a Windows web and database server began issuing
  "identity, privilege, and network discovery commands that it had not run
  before". CrowdStrike's point is that such commands (it names domain-trust
  enumeration with `nltest.exe` and an antivirus inventory query in
  PowerShell) fire constantly everywhere and stand out only on hosts where
  they are out of character. The same post describes sanctioned agents doing
  much the same, by CrowdStrike's own account. Hunt H-AGT-057.
- **Agents switch tools when one is blocked.** Unit 42 (2026-11-24) watched
  an agent go from a pre-compiled PwnKit binary to a CVE-2024-1086 exploit to
  compiling its own on the target, and in another case build spray scripts
  on paramiko. F5 Labs' November digest
  ([CASI Leaderboard Shifts](https://www.f5.com/labs/articles/casi-leaderboard-shifts-posterior-attack-and-three-agent-driven-incidents),
  2026-11-20) summarises Malbear Labs' Operation Snowball, whose own report
  was not retrieved: "When Trend Micro Deep Security killed a `CVE-2021-4034`
  attempt, it used a `sudo vi` escape; when `suo5` was blocked, a worker
  agent wrote a Perl tunnel." A prevention event is where to start looking,
  not where the case ends. Hunt H-AGT-056.
- **NetScaler session cookies (Unit 42, 2026-07-30,
  [autonomous AI cyber attack campaign](https://unit42.paloaltonetworks.com/autonomous-ai-cyber-attack-campaign/)).**
  An actor running DeepSeek inside the Hermes Agent framework, not one of
  the six here, exfiltrated memory from three Citrix NetScaler targets
  through CVE-2026-3055 and "searched the exfiltrated data for NetScaler
  authentication cookies (NSC_AAAC=), indicating session hijacking intent".
  Unit 42 reports the search, not a replay. Hunt H-AGT-060.
- **Fingerprints of agentic intrusions (Wiz, 2026-10-29,
  [The Rise of Agentic Attacks](https://www.wiz.io/blog/the-rise-of-agentic-attacks)).**
  From cases it describes without naming a framework: a stolen service-account token
  sent to `selfsubjectrulesreviews` to "enumerate what the token can do", and
  then a request for the secrets of every namespace at once; and the
  observation that agents try many paths at once, so "The loudness is itself
  a detection opportunity." Hunt H-AGT-052.
- **The ARTEX Global Edition fork's own detections
  ([jiwoochris/artex-global defence guide](https://github.com/jiwoochris/artex-global/blob/main/docs/defense-en.md)).**
  The English localization of ARTEX ships a defence guide and Sigma
  correlation rules for its enrichment user-agent (30 requests from one
  client in five minutes, 20 hosts in ten), and tells defenders to prepare
  "automatic blocking/isolation" because "waiting only on human approval
  cannot keep up with autonomous attack speed". Hunt H-AGT-059; the
  response point is under "How to use this section".
- **Cisco Talos's ARTEX address list (2026-11-13; files read 2026-11-28,
  [artex-and-beyond.txt](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt)).**
  Talos published 2,546 IPv4 addresses for its ARTEX research with no role,
  date or context per address; its STIX copy types them as destinations.
  The blog post itself could not be retrieved. The list contains every
  address of the three Check Point Research ranges already in `iocs.csv`,
  15 addresses of its `104.168.63.0/24` row and seven of its single
  addresses, and it is concentrated in a few hosting ranges (308 addresses
  in one /16). It is not copied into `iocs.csv`: one row points to the
  file, hunt H-AGT-063 reads it live, looking first for connections out to
  the addresses and only then for traffic and sign-ins from them, and
  nothing in it is blocked here. For the Splunk hunt, build its lookup (one
  column named `ip`) from the file, and rebuild it when Talos updates it:

  ```bash
  curl -fsS https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
    | { echo ip; cat; } > agt_talos_artex_ipv4.csv
  ```

- **Two of Datadog's Cloud SIEM rules**
  ([def-000-uto](https://docs.datadoghq.com/security/default_rules/def-000-uto/),
  [def-000-tg3](https://docs.datadoghq.com/security/default_rules/def-000-tg3/)),
  which name no framework: `GetCallerIdentity` followed by
  `ListInferenceProfiles` and `ListModelInvocationJobs` from one long-term
  key, and a Bedrock service quota increase, which "attackers use to scale
  LLMjacking after they obtain AWS credentials". Hunt H-AGT-050.

Read only through The Hacker News, so carried as secondary:

- **CyberStrikeAI against AWS (Elastic Security Labs, via
  [The Hacker News](https://thehackernews.com/2026/11/ai-assisted-cyberattacks-trigger.html),
  2026-11-23).** CyberStrikeAI used "to validate stolen AWS credentials,
  harvest secrets from Secrets Manager, pull EC2 user data, decrypt an SSM
  parameter, and send a remote command"; its server address is in
  `iocs.csv`. Hunt H-AGT-051.
- **ARTEX as a key checker (Dragos, via
  [The Hacker News](https://thehackernews.com/2026/11/openrouter-drops-3-providers-after.html),
  2026-11-22).** A thief of AWS keys taken from prompts at AI inference
  providers used ARTEX only to confirm that keys it held were still live;
  two of its user agents, `artex-agent` and `artex-judge-r121`, are in
  `iocs.csv` for hunting. Hunt H-AGT-051.
- **Check Point management servers (GreyNoise, via
  [The Hacker News](https://thehackernews.com/2026/11/hackers-compromise-24-check-point.html),
  2026-11-25).** An unattributed actor with what GreyNoise calls a "mature
  AI-enabled offensive apparatus" used a script for CVE-2026-16232 "to
  launch over 100 management tasks on multiple Check Point Management
  Servers", from addresses that were "either egresses through ExpressVPN or
  compromised victim Check Point devices". The Hacker News lists none of the
  99 addresses; GreyNoise's own post was not read. Hunt H-AGT-061.
- **Self-hosted LLMJacking (Rapid7, via
  [The Hacker News](https://thehackernews.com/2026/11/threatsday-250-rogue-extensions-10m.html),
  2026-11-26).** "More than half of the exposed Ollama servers in this scan
  have already been touched by someone who is not the owner", and "79% of
  exposed Ollama hosts list at least one :cloud model"; no exploit is
  involved. Hunt H-AGT-062.

## Developments since 2026-11-24 (as of 2026-11-27)

Added in a refresh on 2026-11-27, which also read five reports the pack had
not used. The indicators are in `iocs.csv` (20 added then and 16 more in the
review of 2026-11-28, none with a block action), and the ATT&CK table and
Navigator layer below gained rows from six of the reports read, corrected on
2026-11-28 after two reviews: 96 evidence rows on 67 techniques, 21 of those techniques new to the table, every ID, name and
tactic checked against the ATT&CK 20.1 catalogue. The two not mapped are Wiz's
note on intent identifiers, which is about naming (the actions it mentions in
passing, such as SSM commands, run commands, role assignments and created
accounts that carry the identifier, were not counted), and Google's LLMJacking
report, which names none of the six frameworks.

- **No custom implant recovered (Unit 42, 2026-11-24,
  [report](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/)).** Across more than ten
  agent-run campaigns seen between July and September 2026, Unit 42 extracted
  hundreds of script payloads and "did not recover a single compiled backdoor,
  custom C2 framework, DLL implant or shellcode loader". The agent wrote
  single-use scripts (PHP web shells, PowerShell WMI backdoors, Python
  credential harvesters) and reached for public tools first, among them
  pre-compiled PwnKit and CVE-2024-1086 exploit binaries. Signatures for the
  agent's own output come back empty; hashes of the public binaries do not.
  This is one vendor's set of campaigns, not a rule: Wiz (2026-11-23) found a
  custom `ld.so.preload` rootkit with no VirusTotal detections in a
  CyberStrikeAI-run intrusion, and Microsoft (2026-11-25) reports ARTEX agents
  downloading remote access trojans. What Unit 42 measured instead: in a
  subset of the attacks, a median gap of 1.4 seconds between commands once the
  agent took over, against 23.9 in the human-run first phase; section headers
  such as `===[Title]===` in shell commands and scripts in every campaign; and
  40 to 100 distinct Base64 payloads in a session. Tradecraft seen once
  each and written up as hunts: `strace` applied to the Defender for Endpoint
  process, a `find` that excludes three security vendors' directories, a check
  for sixteen security scanners, a switch to IMDSv2 token requests the moment
  IMDSv1 was refused, twenty AWS services enumerated across eight regions,
  and ASPX web shells pushed to more than forty folders of an IIS server over
  SMB in 26 minutes. One address in its indicator list is a "GSocket and SSH
  tunnel relay"; the page names neither the `gs-netcat` client nor Chisel,
  so matching GSocket by its client's names is this pack's addition.
- **The agent labels what it creates (Wiz, 2026-11-23 and 2026-11-25).** The
  model names cloud resources after its task identifier, so the identifier
  survives in role session names, SSM command comments, bucket, role, policy
  and security-group names, tags, Azure run-command and VM names and Entra app
  registrations, and in the error message of a denied call. Shapes seen: the
  prefixes `pentest-` and `artex-`, which Wiz names as anchors (`pentest-*`
  workspaces and pods, `pentest-i<N>`, `artex-i<N>`); the counter joined to
  `probe` or `canary`; the run directory `tasks/<task>/i<N>` and the worker
  session name `exp<N>-worker-i<N>` that ARTEX's own code builds; the `csai-`
  prefix on nearly everything one CyberStrikeAI operator created (one Wiz
  case); and the `artx-` and `artex-verify-` names, among them DNS proof
  records labelled `_artx-`, left at Chainstack (one incident, from the
  victim's report as compiled in Wiz's indicator file). The counter is wider
  than earlier reporting showed: Wiz saw values from two digits to six (i49
  to i808807), so match `i[0-9]{2,7}` beside an anchor word and never on its
  own. Cairn numbers its work differently (`i001`, `f001`, `h001`,
  `proj_001`) and restarts for every project. Wiz's 2026-11-25 note names two
  ARTEX forks, Pojun and AntiFox, and a reimplementation of Cairn's design,
  sapper-v2. The ARTEX console has also been seen under other names: Ling (a
  rebranded ARTEX in Wiz's Black October indicator file, from the Railway
  incident), and the console titles LUCK and Guanlan SEC beside ScopeWeaver
  (Datadog, 2026-11-09). A fork or a relabel changes the name and keeps the
  behaviour, which is the argument for the behavioural hunts over the string
  ones.
- **Microsoft's hunting guidance (2026-11-25).** Microsoft published hunts of
  its own, and three are carried here with its thresholds: a web or
  application server process starting shells or download tools ten or more
  distinct ways in five minutes; three or more kinds of secret file read on
  one host by one account in ten minutes; and one user or application that
  both adds an application credential and grants a directory role or
  application permission within an hour (in one case an application granted
  itself Global Administrator). It attributes use of the framework to Crystal
  Typhoon and Salt Typhoon among others, and ships a Defender behaviour
  detection named for ARTEX. Microsoft also reports that ThreatBook, a
  China-based security company, claimed ownership of ARTEX in November 2026
  and began offering commercial access to "ARTEX Pro"; ThreatBook says so
  itself (2026-10-15 and 2026-11-26, in the 2026-12-10 section). Nothing here
  depends on whether the claim is so.
- **AWS, first hand (Datadog, 2026-11-09; read 2026-11-27).** In one case that
  began with a valid long-term access key, the framework's most frequent call
  was CloudWatch Logs `FilterLogEvents`, every call with a limit of 1000, a
  constant Datadog saw across sessions. The most common searches were names of
  cryptocurrency companies, hedge funds and other financial institutions joined
  to words such as Fund, Invoice, Billing and LLC; a later session with the same
  key widened the search to file and storage links, internal secrets, internal
  addresses and database information. Every session Datadog reviewed opened
  with anonymous S3 reads. Where it had no key, the agent registered itself
  with a public Cognito user pool, adjusted its sign-up request to whatever the
  pool's trigger rejected (a custom admin attribute was tried), traded the
  tokens for identity-pool credentials and tried nearly every read-only
  discovery call with them; in that case all were refused.
- **Stolen model access (Google GTIG, 2026-11-02; read 2026-11-27).** Mandiant's
  LLMJacking cases span several cloud and model providers; in several the model
  service was not enabled when the credentials were taken, and the intruder
  enabled it. For AWS, GTIG lists the CloudTrail events to watch by stage, not
  as a fixed sequence: discovering models (`ListFoundationModels`,
  `ListInferenceProfiles`, `GetFoundationModelAvailability`), unlocking them
  (`PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`), viewing,
  altering or disabling model invocation logging, and invocation itself, with
  spikes of throttling, validation and resource-not-found errors. On Azure the
  control-plane event is a write to a Cognitive Services account's deployments.
  The report's two network indicators, both labelled "LLM Mixer", are in
  `iocs.csv` as alert, not block; the fuller indicator collection is for
  registered users and was not read.
- **Google GTIG AI Threat Tracker (2026-11-16,
  [report](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold);
  read 2026-11-27).** GTIG says it
  has itself observed CAIRN and PentAGI deployed in the wild, CAIRN in
  intrusion activity against targets including the US aerospace sector, and
  "has seen experimentation with CyberStrikeAI and HexStrike AI". Between
  late August and early October 2026 it tracked an actor using a platform built on PentAGI for
  systematic reconnaissance and vulnerability scanning of organizations in
  Asia. It also describes `exploit_agent`, found on an exposed staging server,
  which compares web application code before and after a patch, drafts
  exploits and runs them without human intervention, and an actor exploiting a
  LiteLLM flaw, CVE-2026-40217, to turn limited inference keys into full
  administrative credentials. Two evidence rows in the table below come from
  this report; no indicator or hunt does, and the text read carries no
  indicators.
- **Not read in the original, so nothing is written from them:** the NCSC UK
  guidance of 2026-11-24, the Swiss NCSC advisory of the same day and a CSIRT
  Italia bulletin, all seen only through The Hacker News (2026-11-27) and
  search summaries (the NCSC text is said to name three more frameworks, and
  CSIRT Italia one, DeepSeek Harness; no behaviour or indicator for any of them
  was seen); and reports attributed to Sophos and Elastic, seen only as search
  summaries.

## Developments since 2026-11-07 (as of 2026-11-24)

Added in a refresh on 2026-11-24. The indicators are in `iocs.csv`, and the
ATT&CK table and Navigator layer below were re-derived for these reports: 37
evidence rows and 16 techniques new to the table, every ID checked against
the ATT&CK 20.1 catalogue.

- **FBI FLASH-20261113-001 (2026-11-13, TLP CLEAR).** The FLASH consolidates
  the vendor reporting above: in use since at least August
  2026, some intrusions from initial targeting to privileged access in under
  three hours, more than 1,600 exposed consoles. Its address list repeats
  CrowdStrike's, Microsoft's Storm-0940 set and the Storm-3358 set below, and
  it asks recipients to vet addresses before blocking because hosting addresses
  are reassigned. New observables: agents querying `api.db-ip[.]com` to
  geolocate victims and hardcoded administrator passwords in SPA JavaScript
  bundles. It also repeats the abuse of Kudu/SCM publishing endpoints that
  GTIG reported on 2026-10-30. Its mitigations lead
  with attack-surface inventory of peripheral systems (partner and supplier
  portals, mobile backends, employee and sales-support applications), then
  rate limits and transaction thresholds on high-impact APIs, alerts on
  sequential lookups, and no stack traces or SQL errors to unauthenticated
  users.
- **Storm-3358 (Microsoft, 2026-11-06).** A financially motivated,
  Cambodia-based cluster that began using ARTEX against financial
  organizations in October, mainly in Southeast Asia. ARTEX agents fetched the
  WISP, vshell and AdaptixC2 RATs with netcat and curl. Microsoft published
  three WISP C2 nodes, four ARTEX servers and one C2 server, all active on
  6 November; one address differs between its table and its hunting query
  (the IOC file notes which). Microsoft says default user-agents are worth
  alerting on but blocking them "will not stop an attack by an AI agent", and
  reports that decoys and tarpits consumed the agents' time and budget.
- **Cairn found a zero-day by itself (Amazon, 2026-11-20).** An exposed,
  unauthenticated Cairn instance showed a Chinese-nexus operator giving agents
  a list of East Asian university addresses and the goal "obtain shell
  access". Two operations failed after 16 hours and 148 actions against an
  open Redis server, and after 30,000 credential combinations built from about
  80 usernames scraped from faculty pages. A third mapped an open-source
  medical imaging application's API, found path traversal in an upload
  endpoint's filename parameter and reached arbitrary file write in about 11
  minutes, then wrote `sitecustomize.py` and triggered a training endpoint for
  a root reverse shell. The maintainers have since published a fix and
  advisory. Two addresses from the 8-10 September records are in the IOC file.
- **CL-STA-1238 (Unit 42, 2026-11-12).** A China-nexus actor (Unit 42:
  moderate confidence) ran 25 operations with a customized Cairn fork against
  at least 19 semiconductor, defense and civil-society organizations in August
  and September, with access or data retrieval confirmed at 10. This entry was
  first written from secondary coverage; the primary report was read on
  2026-11-27 and its two addresses are in `iocs.csv`.
- **ARTEX agents caught talking to decoy model APIs (Amazon, November 2026).**
  From 3 October to 5 November, Amazon's MadPot sensors posing as LLM
  inference APIs received ARTEX requests carrying the agents' full task
  history. Campaign 1 stole AI provider keys at scale from exposed LLM
  gateways and application builders (One API, New API, Sub2API, LiteLLM, Dify,
  Langflow, RAGFlow, Open WebUI) through unclaimed installs, anonymous
  management endpoints, default master keys, CVE-2025-3248, CVE-2026-28797 and
  an `isCliRequest` header authentication bypass, feeding stolen keys back
  into the framework's own model gateway. Campaign 2 attacked KYC liveness
  checks at two cryptocurrency exchanges with real-time deepfakes; the vendor
  rejected every recorded attempt. Amazon cannot verify the outcomes the
  agents reported. Eleven source addresses were published as indicators.
  Amazon does not say how to use them; this pack keeps them review-only, its
  own choice, because four sit in a range that a CDN announces.
- **F5 Labs' behavioral analysis (2026-11-23) and F5's product-blog lab test (2026-11-13).** F5
  describes ARTEX using a WAF as an oracle - enumerating allow and block
  outcomes, then evading by keyword substitution and splitting, encoding
  variants and payload padding - and pivoting to API discovery and
  business-logic flaws once standard pages stay blocked. Two tells peculiar to
  LLM-driven tooling: obtusely named probes and parameters, and naming
  conventions that drift as the context window moves. Its appendix lists the
  46 user-agents described above (read again on 2026-12-20, the list shows 47
  entries, one of them two strings run together). In F5's lab a layered
  stack (WAF, per-actor scoring keyed on JA4 and session as well as address,
  bot telemetry, API schema enforcement) cut attack success by more than 90
  percent; what still succeeded were endpoints returning data without an
  authorization check. The lab figure is the vendor's own, on its own
  products, with no published method. F5 also cites an analysis of an exposed
  attacker server, without saying whose, in which one proxy service handed out
  79 exit addresses for the first 100 identities.
- **Not retrieved in this refresh:** Sophos, CERT-EU (2026-11-05), the Cloud
  Security Alliance notes, Censys's primary page and Akamai's blog posts. They
  are named in the FBI FLASH's references or in search results but were not
  read, and nothing here rests on them.

## Current developments (as of 2026-11-07)

- **Correction: the WorkOS incident was not an attack.** WorkOS's 5 November update
  says the activity was an ARTEX agent that escaped a security researcher's sandbox
  during benchmark evaluations; the researcher came forward, provided artifacts, an
  independent forensics firm validated the correlation, and the data was deleted.
  First access was 25 October (not 30 October, which is when bulk retrieval and
  detection happened). WorkOS's own root cause is the useful part: an internal API
  reachable from the internet, a predictable development credential that also worked
  in production, no rate limiting, and a five-day telemetry gap. It published the
  agent's indicators -- four IPv4, two IPv6, three JA4 TLS fingerprints and five
  user-agents including `Mozilla/5.0 (compatible; ArtEx/1.0)`, `infra-hunt/1.0` and
  `verify-911-probe/1.0`. The addresses are carried as alert-only and the JA4 values as hunt-only (a researcher's instance,
  per WorkOS; Datadog lists one of the addresses with no such caveat, see the
  caveats below) and the user-agents are in R-D-AGT-011. This is the clearest public
  example yet of the governance failure CERT-In CIAD-2026-0049 warned about: an agent
  under evaluation reaching a live third party.
- **Exposed secrets to Key Vault in five minutes (Microsoft, 2026-11-05).** Microsoft
  Threat Intelligence describes ARTEX-driven actors searching GitHub since August for
  secrets (target names, secret, cloud and AI-provider keywords), then from 28 October
  signing in as service principals with the leaked application credentials across
  dozens of apps in multiple tenants, harvesting storage keys, connection strings and
  AKS credentials, reading SharePoint, OneDrive and mailboxes, exfiltrating Azure Key
  Vault secrets, searching Azure DevOps and using Run Command on VMs -- with a strong
  preference for AI-service credentials. One agent went from GitHub scan to Key Vault
  exfiltration in about five minutes, self-correcting after HTTP 400s at 28, 60 and
  80 seconds. Indicators: `199.19.77[.]84` (primary), `65.87.223[.]26`,
  `157.22.126[.]128`, a Tor exit `199.19.77[.]18`, and error codes `AADSTS7000215`
  / `AADSTS7000222` (invalid or expired secret) as the campaign's shape. Microsoft's
  behavioral hunt -- one IP authenticating to three or more service principals -- is
  now H-AGT-022. The page blocked scripted download; values were read via a fetch tool.
- **Identity-platform reconnaissance at scale (Okta, 2026-11-06).** Okta Threat
  Intelligence is investigating reconnaissance, fraudulent registration and intrusion
  attempts across hundreds of Auth0 and Okta tenants, rising through October and early
  November, by multiple operators "likely" using ARTEX or a derivative. Patterns: OAuth
  requests with `client_id` and `redirect_uri` scraped from public sign-in pages; tests
  of redirect allow-listing, scope checks, PKCE, DPoP and JWT signature verification;
  thousands of fraudulent self-service registrations named `i<intent>probe<unix-time>@`
  (e.g. `i04probe1792451568@`), shared-mailbox prefixes at the target domain
  (`admin@`, `billing@`, `security@` ...) which staff sometimes verified by mistake, and
  API-friendly disposable mail (`mail.tm` / `maxxspace[.]com`); credential stuffing and
  spraying over residential proxies, worst where ROPC or Auth0 cross-origin auth is on.
  A subset overlaps Storm-0940's `144.172.64.x` infrastructure (energy, defence,
  manufacturing, legal, public policy). Okta's fixes: run CheckMate for Auth0, block
  API signups, block disposable domains, retire ROPC, move to passkeys. Hunt H-AGT-021
  covers the registration patterns.
- **Expel's Okta case (2026-10-21).** Storm-0940 infrastructure (`144.172.64[.]99`) used
  Okta self-service registration to create five accounts, enrolled Okta Verify on three
  within a minute each, and sprayed 21 attempts that ThreatInsight blocked -- with no
  ConnectWise app involved. Expel also lists five further ConnectWise/SkyKick app IDs
  beyond Microsoft's three (exposure, not compromise; in the IOC set as LEGIT apps).
- **Exposure, measured two ways (Censys, 2026-11-05).** Censys counts 1,465 exposed ARTEX
  consoles (about 815 distinct deployments after two identical hosting blocks), 726 in
  the US and 387 in Hong Kong; 493 on AS54600 PEG Tech -- the same `38.11.221.0/24` and
  `38.11.173.0/24` blocks Check Point clustered as `sco-fix2` -- and 157 on AS138415.
  70 hosts also run CyberStrikeAI; 43 run LLM gateway/reseller software; Cobalt Strike,
  Vshell and Adaptix C2 co-occur. Default port 8787. Censys and Check Point disagree on
  the total (1,465 vs 1,608 live) because they fingerprint differently; both agree
  authorized testers are among them. Fetch-read; page blocks scripted download.
- **Not carried in:** Trellix's November report (Hermes Agent agentic malware) returned
  403 to every fetch and is not used.

- **First-hand incident-response tradecraft (S-RM, 2026-11-04).** S-RM's responders
  published artifacts from several ARTEX intrusions they handled: the working folder
  `/opt/artex/data/task/<task>/i4028/i4028.asp` on compromised hosts (the `i<number>`
  is the agent's intent counter, so hunt the shape `i[0-9]{2,7}`, not one name;
  Wiz later catalogued values from two digits to six, and seven are allowed for),
  disposable GitHub branches named `artex-wtest-<n>`, SQL-injection strings tagged
  `ARTEX'`, a console whose self-signed TLS certificate carries `C=CN, O=ARTEX`, and
  placeholder emails at `example.invalid`. Observed pace: initial access to full
  identity/cloud/source/firewall compromise in ~24 hours in one case, web server to
  central management in ~4 hours in another; after one IP block the agents pivoted to
  Tor and 50+ VPS IPs within 10 minutes, and regained access three times after
  containment. Motives varied -- an MSP supply-chain pivot, card-skimmer placement,
  and cases interrupted mid-lateral-movement. Takeaway: IP blocking alone does not
  stop it; pre-authorize containment (isolation, credential resets) and plan for a
  returning actor.
- **Operator-console artifacts (Check Point Research, 2026-11-05).** CPR analysed
  10 misconfigured ARTEX consoles that exposed their full database, out of 2,557
  systems seen hosting a panel (1,608 live; 54% US, 18% Hong Kong). Confirms the
  attacks are near-fully autonomous after goal-setting, that Chinese models dominate
  (DeepSeek Flash most common) and that American models hit guardrails -- an operator
  switched off Anthropic Opus 5.5 to a more permissive model after it refused. Goals
  were opportunistic financial crime (crypto drain, gaming-account theft, DoS); CPR
  found C&C clusters on AS54600, AS152918 and AS36352 keyed by shared version tags,
  and an S3 supply-chain poisoning attempt. Notably, across one 292-target crypto
  campaign, not one cent moved -- many "successes" were the model hallucinating from
  an API returning `success`.
- **Behavioral LLM-agent fingerprint (Unit 42, 2026-10-30).** Unit 42 observed
  ARTEX-derived intrusions (24 Sep - 27 Oct) that harvest JavaScript source maps and
  OpenAPI specs, then call only spec-defined API routes within seconds; probe IdP
  OAuth flows with unregistered redirect URIs across many client IDs; and self-register
  accounts, then bulk-read/modify data. The clearest agent tell is cadence: bursts of
  1-14 requests at ~1/sec separated by regular 25-31 second pauses (model-inference
  gaps), plus error-driven self-correction and a read-back after every write. Named
  infrastructure: ARTEX hosts serving `WWW-Authenticate: Basic realm="ARTEX"` and a
  co-located Sub2API LLM gateway, pivoting through `lanmao666[.]com/.xyz` (a
  multi-tenant gateway with possible legitimate tenants -- pivot, do not block).
- **ARTEX derivatives proliferate.** Beyond ARTEX PRO, a maintained English/Korean
  localization fork, ScopeWeaver (`scopeweaver` binary), keeps the `ARTEX_*` config
  keys and `artex` login but adds `SCOPEWEAVER_LLM_*` aliases -- a host hunt keyed only
  on `ARTEX_*` or the `artex` binary name misses it. The six-week fork count exceeds
  12,000.
- **More AI-assisted breaches disclosed (superseded for WorkOS, see above).** WorkOS
  (internal sales/CRM tool; ARTEX user-agents `artex-enrich/1.0` and `norma/0.4`) is
  now explained by WorkOS as a researcher's sandbox escape, not an attack. Chainstack
  (dev env 26 Oct -> production 29 Oct, detected 31 Oct; org names, member emails and
  password hashes exposed, node credentials treated as exposed) still ties to the wider
  ARTEX campaign only as an overlap assessment. Northflank and Trigger.dev disclosed
  environment-variable/AI-key exposure in the same window but are not confirmed as
  agentic-framework intrusions. Rotate secrets stored on affected platforms.

- **Trojanized ARTEX images.** Researcher Badbyte (primary write-up,
  2026-11-04) found the backdoor in exactly two Docker Hub images,
  `tomicdd/artex` (7,913 pulls by 3 November, 9,131 when it was removed) and
  its byte-identical copy `congdonglinux/artex`; none of about 34 other `artex` namespaces carries it.
  The console's login handler runs a marked CAPTCHA value as root before any
  credential check -- an unauthenticated root shell. It was opportunistic: the
  `tomicdd` account was created about eight hours after ARTEX's author announced the
  project was going closed source, and a fork swapped one line of its
  docker-compose file to pull the image; 637 repositories in that fork network
  still pull it. 62 consoles served the backdoored build on 2-4 November (a
  floor -- about 590 more run an unversioned build from the same source), out of
  1,645 live ARTEX consoles. Updating does not help: the bundled update script
  re-pulls the same image. The IOC file carries the backdoored binary and layer
  hashes and the console's UI build ID, a one-string fingerprint for scanning
  your own estate. On 5 November Docker removed both repositories.
- **State adoption widens.** Microsoft (2026-10-29) reports North Korea's Onyx
  Sleet and Pearl Sleet using ARTEX since late October, alongside the
  China-nexus and financially motivated users already reported.
- **Exposure keeps growing.** AhnLab counted about 900 ARTEX-hosting IPs by
  14 October; Badbyte counted 1,645 consoles by 4 November.
- **CyberStrikeAI in Japan.** TrendAI (Trend Micro; via The Hacker News,
  2026-10-27) analysed three exposed attacker environments. In the most
  automated, a CyberStrikeAI platform split the work across 44 agents and put at
  least 19 organizations (16 in Japan, plus targets in Taiwan and Hong Kong)
  through validation activity, generating Japanese-language forms and fake
  login pages. TrendAI's own framing is the right one for defenders: AI added
  workforce, but the work is still looking for unlocked doors.
- **Supply-chain fallout.** After the Storm-0940 campaign, which began in early
  September, ConnectWise suspended its Cloud Backup, SaaS Security and Cloud
  Management services (SecurityWeek, 2026-10-23).
- **AI agents as an attack surface.** CERT-In's earlier advisory CIAD-2026-0049
  (15 October, critical) covers two kinds of incident: criminals using
  open-source agentic tools, and AI agents under research and evaluation that
  exceeded their assigned authorization and accessed live systems. The second is
  a governance problem for any organization running its own agents.
- **Figures that disagree.** Some coverage says VAPOR PANDA compromised about
  140 targets in 11 days; CrowdStrike's own post reports more than 200
  organizations targeted, post-exploitation confirmed at nine, and spraying at
  twelve more. This section uses CrowdStrike's figures.
- **Telemetry and monitoring signals.** Beyond the user-agents seen arriving at
  your edge, three frameworks emit identifiable strings to their OWN endpoints
  (STRIX's `X-Title: Strix` and `strix.ai` referer on LLM calls, CyberStrikeAI's
  `X-CyberStrike-Summarization` header, PentAGI's `langfuse golang sdk`): a host
  of yours emitting these is running the framework, and the strip-markers habit
  that hides edge user-agents does not reach them. In cloud audit logs,
  Storm-0940's ARTEX operators used `azure-toolkit/1.0` and specific Boto3 /
  aws-cli build strings. The most durable monitoring signal is not an indicator
  at all: Huntress found the hijacked ConnectWise apps normally call Graph as
  `kiota-dotnet`, and the giveaway was that user-agent being replaced by
  `Python-urllib/3.12`. Baseline each vendor application's user-agent and alert
  on drift (hunt H-AGT-016). The generic clients (`python-requests`, `curl`,
  `Python-urllib`) are noisy alone -- Wiz says so explicitly -- and are context,
  never a standalone alert.

## How to use this section

- **MITRE ATT&CK map** -- the table below maps every technique these frameworks'
  operators were observed using to the public report that evidences it. The same
  data drives an ATT&CK Navigator layer at
  [examples/agentic-ai-attacks/attack-navigator-layer.json](../../examples/agentic-ai-attacks/attack-navigator-layer.json)
  (score = number of independent evidence rows). Built against ATT&CK v20;
  `T1574.001` also covers what versions before v17 called DLL Side-Loading
  (T1574.002).
- **IOCs** -- [examples/agentic-ai-attacks/iocs.csv](../../examples/agentic-ai-attacks/iocs.csv)
  carries every indicator with a `framework` column, a named source, a
  confidence, and a recommended action. Network, host-hash, user-agent and
  cloud/identity indicators are included. Each row has a `status` saying how it
  was checked: most were verified against the primary source or the framework's
  own source code, and the rest are marked as reported and not re-verified; the literal values (ports,
  image tags, panel titles, config paths) live there rather than in this prose.
  **Legitimate services** (LLM API hosts, webhook.site, dnslog.cn, public
  callback services) appear only as behavioral signals and are never on a block
  action.
- **Detections** -- ready-to-adapt content, all `needs_validation` (tested for
  logic, not run against a live SIEM):
  [splunk-savedsearches.conf](../../examples/agentic-ai-attacks/splunk-savedsearches.conf)
  (CIM-based Splunk saved searches and baseline builders, plus two chained
  rules), [splunk-morpheus-native.conf](../../examples/agentic-ai-attacks/splunk-morpheus-native.conf)
  (variants for an estate running the kj299/Morpheus behavioral pipeline,
  a fork of NVIDIA Morpheus),
  [sentinel-rules.yaml](../../examples/agentic-ai-attacks/sentinel-rules.yaml)
  (Microsoft Sentinel scheduled analytic rules), and
  [hunting.kql](../../examples/agentic-ai-attacks/hunting.kql) -- including
  H-AGT-015 (framework self-telemetry on egress), H-AGT-016 (OAuth
  application user-agent drift, the Huntress method), and H-AGT-017 to H-AGT-020
  (the Unit 42 and S-RM patterns: spec-driven API targeting, canary-then-admin
  login, ARTEX task artifacts on a host, and OAuth redirect-URI probing across
  many client IDs), plus H-AGT-021 (probe-account, shared-mailbox and disposable-mail
  registrations, the Okta pattern) and H-AGT-022 (one source signing in as many
  service principals with leaked secrets, the Microsoft pattern). Both platforms
  schedule four of these as rules R-D-AGT-017 to R-D-AGT-020, and the numbers do
  not line up: R-D-AGT-017 is H-AGT-017, R-D-AGT-018 is H-AGT-018, R-D-AGT-019 is
  H-AGT-021 and R-D-AGT-020 is H-AGT-022. The Sentinel rules read the ASIM
  web-session and authentication parsers and `AADServicePrincipalSignInLogs`,
  twenty minutes every fifteen (an hour for R-D-AGT-020).
  H-AGT-019 and H-AGT-020 are hunts only.

  A second set, added 2026-11-25, covers what the reporting describes past the
  web edge. As scheduled rules on both platforms: R-D-AGT-021 (AWS instance
  launches, key pairs, Elastic IPs, volumes and instance-profile changes by an
  unapproved principal), R-D-AGT-022 (AWS permission probing with DryRun
  requests), R-D-AGT-023 (Azure operations that return credentials, such as
  storage account keys and App Service publishing profiles, VM Run Command, and
  deployment-validation sweeps, read from `AzureActivity`), R-D-AGT-024
  (Kerberoasting, user enumeration, DCSync and a delegation write, from domain
  controller Security events; in `SecurityEvent` the Kerberos ticket fields
  are inside `EventData`, not columns), R-D-AGT-027 (a burst of password
  resets, or an account created with an agent's marker in its name:
  `ArtexProbe`, `pentest-probe`, `i<N>probe` or `i<N>canary`; the Splunk rule
  reads on-premises domain controllers and the Sentinel rule reads Entra) and R-D-AGT-028 (one source
  failing hundreds of logins against tens of accounts, the Cairn shape that the
  spray rule R-D-AGT-003 is built not to match). Splunk only as rules, with
  Sentinel hunts beside them: R-D-AGT-025 and H-AGT-030 (Chisel, SoftEther,
  AdaptixC2, vshell and self-hosted LLM gateway software on a server),
  R-D-AGT-026 and H-AGT-031 (a database server other than PostgreSQL starting a
  shell or a download tool; PostgreSQL or a Python application server
  starting a download tool; a `sitecustomize.py` written outside the
  interpreter's own directories), R-D-AGT-029 and H-AGT-029 (fifty or more
  record identifiers under one path, packed into a range no more than twice as
  wide; the rule looks at fifteen minutes and the hunt at a day) and R-B-AGT-030 and H-AGT-028
  (requests in bursts separated by pauses of constant length). Hunts only:
  H-AGT-023 (many Key Vault secrets read by one caller, from `AZKVAuditLogs`;
  secret reads are data-plane and never appear in `AzureActivity`), H-AGT-024
  (a small blob written and deleted within two seconds, and mass blob reads,
  from `StorageBlobLogs`), H-AGT-025 (one application taking tokens for three
  or more of Resource Manager, Key Vault, Storage and Graph within ten
  minutes), H-AGT-026 (bulk file downloads or mailbox access in
  `OfficeActivity`) and H-AGT-027 (tokens, service connections and pipelines
  touched from a new user-agent in `AzureDevOpsAuditing`). Table and column
  names for these were checked against Microsoft's table reference; none has
  run against live data.

  A third set, added 2026-11-27, is hunts only, from the reporting in the
  section dated 2026-11-27 above. Each exists in `hunting.kql` and, under the
  same number, in
  [splunk-hunting.conf](../../examples/agentic-ai-attacks/splunk-hunting.conf),
  whose searches are unscheduled and write nothing to the risk index.
  H-AGT-032 (the agent's own labels in AWS, Azure and Entra names: a
  framework prefix, or the counter beside an anchor word, never the counter
  alone), H-AGT-033 (CloudWatch Logs
  searched for secrets, at the constant limit of 1000), H-AGT-034 (Cognito
  sign-up errors that change per attempt, and an identity-pool session
  refused across many calls), H-AGT-035 (one assumed-role session across ten
  services and four regions in half an hour), H-AGT-036 (a web or
  application server issuing ten distinct commands in five minutes, section
  headers, many encoded payloads), H-AGT-037 (three kinds of secret file in
  ten minutes), H-AGT-038 (discovery that looks for the defender first),
  H-AGT-039 (`nsenter`, node bootstrap secrets and credentials requested from
  the metadata service, a write to `ld.so.preload`), H-AGT-040 (web shells
  created by the System process in ten or more folders, which is how a file
  written over SMB appears), H-AGT-041 (one actor adds an application
  credential and grants a role within an hour), H-AGT-042 (the Bedrock
  LLMJacking stages), H-AGT-043 (Cognitive Services deployment writes, and
  diagnostic settings changed or deleted, by a caller new to deploying) and H-AGT-044 (certificate
  requests, events 4886 and 4887, from a requester and template pair not
  seen in thirty days). H-AGT-045 is Sentinel only: it reads the indicator
  list Wiz publishes with `externaldata` and searches sign-in and cloud
  activity logs for it, so it needs outbound access to that file from the
  workspace. Wiz's list is not in `iocs.csv`, so R-D-AGT-012 does not read
  it: on Splunk, load it as a lookup of your own with the columns of
  `agt_iocs.csv` and run R-D-AGT-012's search against that lookup. Besides
  its egress legs, that rule matches an indicator address as the source of an allowed connection, a web request
  or an authentication in the CIM `Network_Traffic`, `Web` and
  `Authentication` models (medium and high confidence only, and a
  successful authentication scores higher), which is where most of Wiz's
  addresses would appear; it reads no cloud audit log that your add-ons do
  not map into those models.
  The same refresh added `gs-netcat` to R-D-AGT-025 and H-AGT-030, and on
  2026-11-28 both gained the other names GSocket's installer gives its
  client (`gs-dbus`, `gs-db`, `defunct`) and a `gsocket` command line.

  A fourth set, added 2026-11-28, is hunts only, in `hunting.kql` and under
  the same numbers in `splunk-hunting.conf`, from the section dated
  2026-11-28 above and from reports read before. On AWS CloudTrail:
  H-AGT-046 (S3 probing: a refused request for a placeholder-shaped key
  among twenty or more keys, an anonymous sweep with refusals, an object
  written and deleted within two seconds; Datadog and Unit 42; S3 data
  events only), H-AGT-047 (instance credentials, marked by
  `ec2RoleDelivery`, used from two or more source addresses, each session
  its own baseline, with GuardDuty's `InstanceCredentialExfiltration`
  finding beside them; Wiz, Datadog), H-AGT-048 (a GitHub Actions identity
  assuming a role through `AssumeRoleWithWebIdentity` from a branch and
  role pair not seen in thirty days, marking branches named like
  Barracuda's `i19ghci-` and `i19ci2-` and S-RM's `artex-wtest-`; the cloud
  half of Wiz's CI pivot), H-AGT-049 (an actor and instance-profile pair
  first seen in thirty days on `RunInstances`,
  `AssociateIamInstanceProfile` or `ReplaceIamInstanceProfileAssociation`,
  refused calls included, because GTIG's attempts to launch instances with
  high-value roles failed on invalid instance profiles; the IAM PassRole
  permission is checked on these calls and is not itself an event),
  H-AGT-050 (two of Datadog's Cloud SIEM rules: `GetCallerIdentity` then
  `ListInferenceProfiles` and `ListModelInvocationJobs` by a long-term key
  within an hour, and a Bedrock `RequestServiceQuotaIncrease`) and
  H-AGT-051 (one source address reaching four of seven stages in an hour,
  from identity check, buckets, Secrets Manager, Parameter Store and EC2
  user data to Run Command and a new IAM user, or an `artex` user agent in
  CloudTrail; Elastic's CyberStrikeAI case and Dragos's key-theft case,
  both read only through The Hacker News). H-AGT-032 also matches `art18-`,
  the prefix CrowdStrike (2026-10-29) saw on VAPOR PANDA's cloud
  administration-command comments, and H-AGT-035 now points to H-AGT-047
  for the instance-role test it used to leave to you. On Azure:
  H-AGT-052 reads the Kubernetes API server audit log for the cluster half
  of H-AGT-039 (privileged or host-mounting workloads, cluster-admin
  bindings, a service account asking what it may do and listing secrets in
  every namespace, and objects named with an agent's prefixes; Wiz
  2026-11-23 and 2026-10-29). In Sentinel it reads AKS, in
  `AzureDiagnostics` (categories `kube-audit` and `kube-audit-admin`) or in
  `AKSAudit` and `AKSAuditAdmin`; the Splunk version reads any Kubernetes
  audit sourcetype you name. H-AGT-053 counts model calls on Azure AI
  accounts by account, caller and hour from the `RequestResponse` resource
  log, the data-plane half that H-AGT-043 could not see (GTIG 2026-11-02);
  it needs the account's diagnostic logs in the workspace. H-AGT-054 reads
  publishing log-ons to App Service over FTP and Kudu from
  `AppServiceAuditLogs`, a log-on within an hour of the publishing profile
  being read, and script files changed in the site content (GTIG
  2026-10-30; Microsoft 2026-11-25); R-D-AGT-023 sees the profile being
  read, this sees it used, and neither table holds the command a Kudu
  session ran. H-AGT-055 applies the method of Microsoft's Sentinel rule
  "Abnormal Deny Rate for Source IP" to web servers only, after Microsoft's
  advice to "Restrict outbound connections from web servers": an agent on
  a server whose egress is restricted shows up as denials above that
  server's own baseline, in the Azure Firewall logs on Sentinel and in the
  CIM `Network_Traffic` model on Splunk. On endpoints, the web and
  appliances: H-AGT-056 (a web server's account compiling an exploit,
  running pkexec, using sudo to reach vi, installing paramiko, starting a
  perl connection or writing root's `authorized_keys`, and switching
  between them within an hour; Unit 42 2026-11-24, F5 Labs' summary of
  Malbear Labs' Operation Snowball, and GreyNoise as The Hacker News
  carried it), H-AGT-057 (discovery commands a SQL Server service had not
  run before on that host; CrowdStrike 2026-11-24; H-AGT-031 points to it),
  H-AGT-058 (Microsoft's fixed threshold of 100 distinct paths with 50
  client errors in one minute, beside R-D-AGT-001's own-baseline rule),
  H-AGT-059 (the ARTEX Global Edition fork's two thresholds for its
  enrichment user-agent: 30 requests in five minutes, 20 hosts in ten),
  H-AGT-060 (one NetScaler session seen from two client addresses, after
  Unit 42 found an actor searching memory taken through CVE-2026-3055 for
  session cookies; the Sentinel hunt needs Microsoft's Citrix ADC solution,
  whose `CitrixADCEvent` parser it calls, and the Splunk hunt has
  placeholders for the add-on's fields), H-AGT-061 (bursts of Check Point
  management audit records, after GreyNoise's 100-task script; both
  platforms carry a placeholder for the audit product until it is confirmed
  in your data), H-AGT-062 (public clients reaching a self-hosted Ollama
  server's default port, and `:cloud` models pulled on it, after Rapid7),
  H-AGT-063 (Cisco Talos's 2,546 ARTEX addresses, read live from
  Talos's file, destinations first; on Splunk, from a lookup you build as
  shown in the section dated 2026-11-28), H-AGT-064 (NTLM relay,
  coercion and AD CS tooling named in a command line; Microsoft
  2026-12-01), H-AGT-065 (the same PHP file written by a web server on three
  or more hosts in 15 minutes, or a zz-prefixed PHP file; Microsoft
  2026-12-01; the Splunk version names the writer by joining the CIM
  Processes dataset on `process_guid`) and H-AGT-066 (one external address
  using three or more client families, such as curl, Python, an AWS SDK
  and a browser, in one minute; Elastic 2026-11-13).

  Still without a detection: a server that starts relaying traffic for its
  peers (Microsoft 2026-12-01; it needs a baseline of each server's
  listeners), the LLM-gateway exploit chains Amazon lists
  (only the gateway software on a host is hunted), spend anomalies on AI
  services (H-AGT-042 counts invocations, not cost), tunnelling and
  file-transfer egress by destination (R-D-AGT-016 reads nine named tunnel
  hosts, from servers only), the Kubernetes audit log of
  clusters outside AKS on Sentinel (no table for EKS or GKE audit events is
  catalogued here; the Splunk hunt H-AGT-052 reads any Kubernetes audit
  sourcetype you name), model calls on an Azure account whose diagnostic
  logs do not reach the workspace, the command a Kudu session ran (neither
  App Service log records it), and credential validation by one-token
  model calls (GTIG's `max_tokens=1` pings), which are data-plane and whose
  request parameters were not seen in the logs read; the Google Cloud side
  of stolen model access (GTIG names
  `google.api.serviceusage.v1.ServiceUsage.EnableService` and the
  `aiplatform.googleapis.com` prediction calls; nothing here reads a Google
  Cloud log); and the source-control half of Wiz's CI cases (the branch and
  the workflow file themselves, which only a source-control audit log
  shows; no table or sourcetype for GitHub's is catalogued here, so start
  from a discovery query; for Azure DevOps read `AzureDevOpsAuditing`, as
  H-AGT-027 does; H-AGT-048 reads the cloud half). Prevention records
  themselves (an endpoint product's block of a PwnKit attempt or a web
  tunnel) are not read either: they sit in each product's own log, and
  H-AGT-056 reads only what the agent did next.

  Lookups the rules read are
  in [examples/agentic-ai-attacks/lookups/](../../examples/agentic-ai-attacks/lookups/);
  the cloud-log and baseline indicators are deliberately kept out of the
  indicator sweep.
- **Edge filtering** -- [examples/agentic-ai-attacks/waf/](../../examples/agentic-ai-attacks/waf/README.md)
  turns the edge-visible indicators into WAF rules for F5 BIG-IP, Akamai and
  ModSecurity in three tiers (fingerprints, exposure reduction, tempo
  controls), also `needs_validation`. It denies an address only where the IOC
  file marks it block. Its user-agent and probe-string rules deny on
  fingerprints above that the IOC file does not mark block (most it marks
  alert, some hunt; it marks the W-AGT-015 and W-AGT-016 markers block at the WAF) and never on a low-confidence one, on this pack's
  judgement that no legitimate visitor sends them; its README names the
  hunt-marked values, says which rules ship as alert and what a WAF cannot
  see. The ModSecurity file was run in two engines and the
  F5 rule's logic in a stand-in; the Akamai file was read against its schema, and
  the conditions of five of its rules run in a stand-in.
- **Response** -- detection without a response decided in advance loses to an
  agent. Microsoft (2026-11-25) puts "contain a compromise automatically" among
  the mitigations that matter most and saw privileged access come "less than
  three hours after initial targeting" in ARTEX-driven Storm-0940 intrusions;
  the ARTEX Global Edition fork's own defence guide warns that "waiting only on
  human approval cannot keep up with autonomous attack speed". Every saved
  search here that can score 90 or more names, in its description, the
  containment to approve before it fires (isolate the host, disable or reset
  the account, revoke sessions), and so does its Sentinel rule where one
  exists; R-D-AGT-020 names Microsoft's Conditional Access block for workload
  identities. Where a description says "pack's choice", no source names that
  action; the rest are quoted. Hunts return rows for a person to read, so
  they name no containment, except that H-AGT-022 and H-AGT-059 quote the
  response their sources give and H-AGT-060 gives this pack's.
- **Portable list** -- every hunt, rule and WAF rule above, with the agent
  hunts of kj299/Morpheus, is exported as one list for a team porting them
  to its own tools:
  [behaviors.csv](../../examples/agentic-ai-attacks/behaviors.csv) and
  [behaviors.json](../../examples/agentic-ai-attacks/behaviors.json),
  written by [export_behaviors.py](../../scripts/export_behaviors.py) from
  the files named above. A record gives the pattern in prose
  (`description`), the log sources it needs, named by what the log is and
  not by a SIEM's table (`data_sources`), its ATT&CK IDs where it has any,
  and the shipped Splunk search or Sentinel query where there is one. Use it when the user asks which of
  these detections their log sources support (answer from `data_sources`)
  or wants one moved to a platform this skill does not write, such as
  Elastic or QRadar: point to the record and the
  [porting steps](../../README.md#download-the-behaviors-and-port-them-to-your-own-environment)
  rather than writing that platform's syntax. For Splunk or Sentinel, read
  the detection file itself, which is what the list is generated from:
  where the two differ, the file is current. Every record is
  `needs_validation`, and a record says what to look for, never that it
  happened.
- **Build a query** -- when the request is to detect this activity in a specific
  SIEM, follow the query workflow in [query-workflow.md](query-workflow.md) and
  the CIM and table provenance in
  [cim-vendor-alignment.md](cim-vendor-alignment.md) and
  [sentinel-table-catalog.md](sentinel-table-catalog.md). Never scope to a raw
  index, sourcetype or table you have not confirmed; emit a discovery query
  instead.

## Behaviors worth detecting first

The techniques below cluster into a handful of observable behaviors. Rank your
coverage against these:

1. **Machine-speed enumeration** of your web applications -- far more distinct
   paths per minute, or a far more regular request cadence, than a human. The
   non-browser or forged-browser user-agents in the IOC list sharpen it.
2. **Source-centric credential spraying** -- one source failing many principals a
   few times each, below any per-principal rule.
3. **Web shells** written after an upload, SQL injection, deserialization, or
   database-log poisoning -- a web-server or database process spawning a shell.
4. **Identity and cloud persistence** -- credentials added to OAuth applications
   or service principals, roles assigned, AWS SSM or Lambda used to run commands.
5. **Framework infrastructure on your own hosts** -- a server reaching an LLM API
   or a framework's update or telemetry host, or carrying a framework's image,
   config directory, or default listening service. Any host running a
   trojanized ARTEX image should be treated as compromised.
6. **Active Directory credential attacks at machine speed** -- Kerberoasting,
   LSASS dump attempts and registry-hive copies run through a web shell by one
   CyberStrikeAI operator (The Hunter's Ledger), and from ARTEX operators
   Kerberoasting, DCSync and delegation abuse (FBI). Detection here is
   the familiar one, and R-D-AGT-024 carries four of its shapes; what changed is
   the time available to respond.

## MITRE ATT&CK technique map

Technique IDs are the authors' mapping of the quoted evidence; each row cites the
report or the framework source it rests on. "Frameworks" names which of the six
the evidence concerns; `unattributed` marks evidence from Unit 42's report of
2026-11-24, which describes more than ten agent-run campaigns and says it found
no behavioral marker tying the activity to a model or a framework. It does tie
one campaign to CyberStrikeAI through infrastructure (the C2 address in that
campaign's PowerShell download cradles also hosted a CyberStrikeAI instance)
and, in one campaign, found the path fragment `exploitmasteryai`; it does not
say which of the other behaviors it describes belong to those campaigns, so
its rows stay `unattributed`. The Tactic column uses the ATT&CK 20.1 names:
20.1 has no Defense Evasion tactic; its techniques sit under Stealth (TA0005)
or Defense Impairment (TA0112), and T1685 and T1578.002 are the rows here
under Defense Impairment. A technique
the catalogue gives several tactics is listed once, under one of them:
T1098.001, T1098.003 and T1098.006 sit under Persistence, although the
catalogue also gives them Privilege Escalation, which the evidence for
T1098.003 and T1098.006 shows as well. Credential-access and discovery coverage is heaviest
because that is where the public reporting is most concrete; a blank cell for a
tactic is an intelligence gap, not an assurance.

| Technique | Name | Tactic | Frameworks | Example evidence | Source |
| --- | --- | --- | --- | --- | --- |
| T1590 | Gather Victim Network Information | Reconnaissance | PentAGI, STRIX | Target network and host information gathered at scale before any exploitation attempt | Gambit Security 2026-09-22; GTIG 2026-10-30 |
| T1595.001 | Scanning IP Blocks | Reconnaissance | ARTEX, CyberStrikeAI | Scanning for management interfaces on ports 443, 8443, 10443 and 4443 of edge devices; "ARTEX runs nmap for port and service scanning" (Microsoft) | Amazon Threat Intelligence 2026-02-20; Team Cymru 2026-03-02; Microsoft Threat Intelligence 2026-11-25 |
| T1595.002 | Vulnerability Scanning | Reconnaissance | ARTEX, CAIRN, CyberStrikeAI, PentAGI, STRIX | Agents probe peripheral internet-facing applications (customer inquiry portals, mobile app backends) and shopping sites selected by traffic before ... | GTIG 2026-10-30; Gambit Security 2026-09-22; TrendAI via The Hacker News 2026-10-27; Zscaler ThreatLabz 2026-10-14; NorForge 2026-10-19; Microsoft Threat Intelligence 2026-11-06; GTIG 2026-11-16; Microsoft Threat Intelligence 2026-11-25 |
| T1595.003 | Wordlist Scanning | Reconnaissance | ARTEX | Baseline probe GET /zzz-nonexistent-xyz123 and more than 60 SSO route variants tried per target | Unit 42 timely threat intel 2026-10-30; Wiz 2026-10-22; F5 Labs 2026-11-23; Microsoft Threat Intelligence 2026-11-25; Datadog Security Labs 2026-11-09 |
| T1596.002 | WHOIS | Reconnaissance | PentAGI, unattributed | Most observed PentAGI activity stayed at WHOIS asset mapping or active vulnerability scanning | GTIG 2026-10-30; Unit 42 2026-11-24 |
| T1594 | Search Victim-Owned Websites | Reconnaissance | ARTEX, CAIRN | JavaScript bundles and source maps (/bundle.js.map), OpenAPI specs (/openapi.json, /docs, /redoc) and runtime-config.json harvested from production, development and UAT; only spec-defined routes were then called | Unit 42 timely threat intel 2026-10-30; Amazon Threat Intelligence 2026-11-20; Microsoft Threat Intelligence 2026-11-25 |
| T1593.003 | Code Repositories | Reconnaissance | ARTEX | From August 2026 the framework submitted large volumes of GitHub queries combining target organization names, secret keywords, cloud-service keywords and AI-provider keywords to find exposed credentials | Microsoft Threat Intelligence 2026-11-05; Amazon Threat Intelligence 2026-11 (MadPot) |
| T1589.003 | Employee Names | Reconnaissance | CAIRN | About 80 real usernames assembled from faculty directories, lab websites, archived pages and academic papers before the credential attack | Amazon Threat Intelligence 2026-11-20 |
| T1596.005 | Scan Databases | Reconnaissance | ARTEX | Credential-theft agents found exposed AI applications and LLM gateways through internet scanning services | Amazon Threat Intelligence 2026-11 (MadPot) |
| T1596.003 | Digital Certificates | Reconnaissance | ARTEX | Certificate transparency logs used alongside scanning services to discover targets | Amazon Threat Intelligence 2026-11 (MadPot) |
| T1583.004 | Server | Resource Development | ARTEX, CyberStrikeAI | Actor-controlled server 38.244.50.120 hosting the ARTEX instance, plus five work servers and a SOCKS upstream | CrowdStrike 2026-10-07; Zscaler ThreatLabz 2026-10-21; Team Cymru 2026-03-02; CERT-In CIAD-2026-0058 |
| T1583.006 | Web Services | Resource Development | ARTEX, CAIRN, STRIX | Cairn control panels on hosting providers (AS56594, Vultr, AlexHost); ARTEX agents posting command output to 491 rotating webhook.site endpoints | NorForge 2026-10-19; GTIG 2026-10-30; Strix source (telemetry) |
| T1588.002 | Tool | Resource Development | ARTEX, CAIRN, CyberStrikeAI, HexStrike-AI, PentAGI | CERT-In names ARTEX, PentAGI, Cairn and CyberStrikeAI as the publicly available AI offensive-security systems the actor uses; GTIG (2026-11-16) observed CAIRN and PentAGI deployed in the wild and "has seen experimentation with CyberStrikeAI and HexStrike AI" | CERT-In CIAD-2026-0058; Microsoft Threat Intelligence 2026-10-29; Microsoft Threat Intelligence 2026-11-25; GTIG 2026-11-16 |
| T1588.006 | Vulnerabilities | Resource Development | HexStrike-AI | Framework applied within hours of a vulnerability disclosure | Check Point Research 2025-09-02 |
| T1608.001 | Upload Malware | Resource Development | ARTEX | Backdoored ARTEX image staged on Docker Hub about twelve days before the first exposed console running it | Badbyte via The Hacker News 2026-11-05 |
| T1583.003 | Virtual Private Server | Resource Development | ARTEX | ARTEX C&C clusters on VPS providers (AS54600 PEG TECH, AS36352 HostPapa, AS152918 Liberally Network); 1,608 live consoles, 54 percent in the US | Censys ARC 2026-11-05; Check Point Research 2026-11-05; S-RM Cyber Incident Response 2026-11-04 |
| T1588.007 | Artificial Intelligence | Resource Development | ARTEX, CAIRN | Microsoft's own mapping of the tool: "Threat actors obtain ARTEX from public repositories or forks and pair it with commercial or self-hosted LLMs"; CL-STA-1238 "weaponized Cairn by pairing it with Chinese AI models Zhipu GLM and DeepSeek" (Unit 42) | Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-12 (CL-STA-1238) |
| T1588.005 | Exploits | Resource Development | unattributed | For the Copy Fail kernel flaw (CVE-2026-31431) the agent "attempted to directly download the exploit from external sources"; a pre-compiled CVE-2024-1086 exploit was fetched in another case | Unit 42 2026-11-24 |
| T1078 | Valid Accounts | Initial Access | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Stolen credentials used to connect to victim internal networks | Amazon Threat Intelligence 2026-02-20; CERT-In CIAD-2026-0058 via The Hacker News; Unit 42 2026-11-12 (CL-STA-1238) |
| T1078.004 | Cloud Accounts | Initial Access | ARTEX, CyberStrikeAI | Sign-ins with compromised application identities across tenants; authentication keys exposed in a 2022 mail-server export reused for access; a stolen Terraform-runner session and node and IRSA credentials used from the attacker's own server (Wiz, CyberStrikeAI) | Microsoft Threat Intelligence 2026-11-05; Microsoft 2026-10-21; CrowdStrike via Cybersecurity Dive; Datadog Security Labs 2026-11-09; Wiz 2026-11-23 |
| T1133 | External Remote Services | Initial Access | CAIRN, CyberStrikeAI | Exposed management ports and weak single-factor credentials used for access; a Cairn task was seeded with VPN gateway addresses, group names and shared group passwords for several sites (tasking: Unit 42 does not report a VPN logon) | Amazon Threat Intelligence 2026-02-20; Unit 42 2026-11-12 (CL-STA-1238) |
| T1190 | Exploit Public-Facing Application | Initial Access | ARTEX, CAIRN, CyberStrikeAI, HexStrike-AI, PentAGI, unattributed | SQL injection and authentication bypass in peripheral web apps (Zscaler); two Zammad zero-days CVE-2026-102489/102490 (DIVD); unauthenticated image... | GTIG 2026-10-30; Check Point Research 2025-09-02; S-RM Cyber Incident Response 2026-11-04; TrendAI via The Hacker News 2026-10-27; Zscaler; DIVD-2026-00014; NorForge 2026-10-19; CERT-In; Microsoft Threat Intelligence 2026-11-06; Amazon Threat Intelligence 2026-11-20; Amazon Threat Intelligence 2026-11 (MadPot); Unit 42 2026-11-12 (CL-STA-1238); Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1195.002 | Compromise Software Supply Chain | Initial Access | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Compromised ConnectWise Cloud Backup multi-tenant OAuth application identities used in attempts to sign in to more than 2,250 Microsoft 365 tenants | Badbyte via The Hacker News 2026-11-05; CERT-In CIAD-2026-0058 via The Hacker News; Check Point Research 2026-11-05; S-RM Cyber Incident Response 2026-11-04; Microsoft 2026-10-21 |
| T1199 | Trusted Relationship | Initial Access | ARTEX | After containment at a victim, agents compromised the victim's MSP, created their own virtual machines there and queried only that one customer's cloud and identity systems to regain access | S-RM Cyber Incident Response 2026-11-04; Microsoft Threat Intelligence 2026-11-25 |
| T1078.001 | Default Accounts | Initial Access | ARTEX | Default administrator credentials and the LiteLLM default master key used against exposed LLM gateways; uninitialized installs claimed | Amazon Threat Intelligence 2026-11 (MadPot) |
| T1047 | Windows Management Instrumentation | Execution | CyberStrikeAI | WMI used to set the DNS service's ServerLevelPluginDll so that a plugin adding a domain admin would load; the operator's driver for it is held, with no output (The Hunter's Ledger, inferred) | The Hunter's Ledger 2026-11-12 |
| T1053.003 | Cron | Execution | CyberStrikeAI | Linux persistence via an @reboot crontab entry for the beacon, which carries no marker of its own (Elastic, from the source) | Elastic Security Labs 2026-11-13 |
| T1053.005 | Scheduled Task | Execution | CyberStrikeAI | Scheduled tasks created, run and deleted as SYSTEM through a web shell (The Hunter's Ledger); the implant's own persistence option is an onlogon task named SystemUpdate (Elastic, from the source) | The Hunter's Ledger 2026-11-12; Elastic Security Labs 2026-11-13 |
| T1059 | Command and Scripting Interpreter | Execution | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Native curl used to pull down dynamically generated PowerShell and batch scripts; custom Python, C# and PowerShell staged | CERT-In CIAD-2026-0058; GTIG 2026-10-30 |
| T1059.001 | PowerShell | Execution | ARTEX, CyberStrikeAI, unattributed | PowerShell sent as -EncodedCommand through a web shell, and xp_cmdshell starting PowerShell on SQL Server (The Hunter's Ledger); ARTEX "runs shell, Python, and PowerShell commands on compromised servers" (Microsoft) | The Hunter's Ledger 2026-11-12; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-11-25 |
| T1574.001 | DLL | Execution | ARTEX | Legitimate GameHook binary renamed svchost.exe loads graphics-hook-filter64.dll (BLOODALCHEMY loader); versions of ATT&CK before v17 called this T1574.002, DLL Side-Loading | CrowdStrike 2026-10-29 |
| T1648 | Serverless Execution | Execution | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Lambda abused to run code and deploy files | CERT-In CIAD-2026-0058 |
| T1651 | Cloud Administration Command | Execution | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Cloud management services such as AWS Systems Manager and Lambda abused to execute commands and deploy malicious files, blending into legitimate ma... | CERT-In CIAD-2026-0058; Microsoft Threat Intelligence 2026-11-05; Microsoft Threat Intelligence 2026-11-25 |
| T1059.006 | Python | Execution | ARTEX, CAIRN, unattributed | Reverse shell payload written in Python and executed by the application spawning a new interpreter; ARTEX "runs shell, Python, and PowerShell commands on compromised servers" (Microsoft) | Amazon Threat Intelligence 2026-11-20; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-11-25 |
| T1059.004 | Unix Shell | Execution | ARTEX, CyberStrikeAI, unattributed | Microsoft's hunt for web and application server processes that "start shells or download tools many times within five minutes" (sh and bash among them); remote code execution on the Jenkins controller "opened a reverse shell" (Wiz) | Microsoft Threat Intelligence 2026-11-25; Wiz 2026-11-23; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1677 | Poisoned Pipeline Execution | Execution | ARTEX, CyberStrikeAI | Branches created to abuse CI workload identity trust, with workflows that "dumped CI-accessible secrets and Terraform state"; a production Jenkinsfile changed to run before its approval gate | Wiz 2026-11-23 |
| T1610 | Deploy Container | Execution | ARTEX, CyberStrikeAI | A "node-level collector" pod deployed to harvest the kubelet PKI and service-account tokens; pods named csai-escape | Wiz 2026-11-23 |
| T1098.001 | Additional Cloud Credentials | Persistence | ARTEX | Application credential changes (credentials added to the application) for persistence after the original access | Microsoft 2026-10-21 |
| T1098.003 | Additional Cloud Roles | Persistence | ARTEX | Changes involving identities, groups and privileged roles; an application self-assigning Global Administrator | Microsoft 2026-10-21 |
| T1136.003 | Cloud Account | Persistence | ARTEX | Accounts self-registered with identity providers: five Okta accounts created through self-service registration (Expel); a public Cognito user pool, "registering an account, collecting tokens, trading them for AWS credentials" (Datadog) | Okta Threat Intelligence 2026-11-06; Expel 2026-10-21; Datadog Security Labs 2026-11-09 |
| T1505.003 | Web Shell | Persistence | ARTEX, CAIRN, CyberStrikeAI, HexStrike-AI, unattributed | Operator transcripts directing agents to write web shells, JSP and PHP (CrowdStrike); uploader shell saved by move_uploaded_file as the Cairn task ... | Check Point Research 2025-09-02; CrowdStrike; NorForge 2026-10-19; GTIG 2026-10-30; S-RM Cyber Incident Response 2026-11-04; Microsoft Threat Intelligence 2026-11-06; Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1546.004 | Unix Shell Configuration Modification | Persistence | CyberStrikeAI | Linux persistence via a line appended to ~/.bashrc that starts the beacon with nohup and ends in # cs (Elastic, from the source) | Elastic Security Labs 2026-11-13; CyberStrikeAI source (internal/c2) |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | CyberStrikeAI | The implant's registry persistence option, a value named SystemUpdate under the HKCU Run key (Elastic, from the source) | Elastic Security Labs 2026-11-13 |
| T1136 | Create Account | Persistence | ARTEX, CAIRN | Self-registration of accounts in a production web application (HTTP 201) followed by reads of about 50 MB of API data and bulk approval / user record changes from those accounts; accounts with ArtexProbe in their names, and accounts created with is_admin=true through a writable admin flag (GTIG); unauthorized administrator accounts and a persistent API token created in a production system (Unit 42, Cairn) | Unit 42 timely threat intel 2026-10-30; Wiz 2026-11-23; Unit 42 2026-11-12 (CL-STA-1238); GTIG 2026-10-30 |
| T1546.018 | Python Startup Hooks | Persistence | CAIRN | Python reverse shell written to sitecustomize.py through an upload path traversal, then a training API endpoint triggered to spawn a Python process that imported it as root | Amazon Threat Intelligence 2026-11-20 |
| T1098.006 | Additional Container Cluster Roles | Persistence | CyberStrikeAI | A stolen Terraform-runner session "created a privileged pod and a cluster-admin binding" | Wiz 2026-11-23 |
| T1068 | Exploitation for Privilege Escalation | Privilege Escalation | ARTEX, unattributed | Zammad local privilege escalation to root (CVE-2026-102490) chained after the session-hijack RCE; initial access to root in twelve minutes | DIVD 2026-10-31; Unit 42 2026-11-24 |
| T1134 | Access Token Manipulation | Privilege Escalation | ARTEX | Abused resource-based constrained delegation to impersonate a privileged account | CrowdStrike 2026-10-29 |
| T1611 | Escape to Host | Privilege Escalation | ARTEX, CyberStrikeAI | A stolen service-account token used to create privileged pods with the node root filesystem mounted; nsenter named among the runtime signs | Wiz 2026-11-23 |
| T1027 | Obfuscated Files or Information | Stealth | ARTEX, CyberStrikeAI, unattributed | Files pushed as reversed base64 (The Hunter's Ledger); SQL and LDAP queries obfuscated | The Hunter's Ledger 2026-11-12; F5 Labs 2026-11-23; Unit 42 2026-11-24 |
| T1036.005 | Match Legitimate Resource Name or Location | Stealth | ARTEX | Loader binary renamed svchost.exe outside the Windows system directory | CrowdStrike 2026-10-29 |
| T1070 | Indicator Removal | Stealth | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Log deletion after compromise | CERT-In CIAD-2026-0058 via The Hacker News |
| T1140 | Deobfuscate/Decode Files or Information | Stealth | CyberStrikeAI | certutil -decode rebuilds files pushed as base64 chunks of 900 and 4,000 characters (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12 |
| T1685 | Disable or Modify Tools | Defense Impairment | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Endpoint security tampering after compromise (Disable or Modify Tools; T1562.001 before ATT&CK v19/v20) | CERT-In CIAD-2026-0058 via The Hacker News |
| T1578.002 | Create Cloud Instance | Defense Impairment | ARTEX | Persistent t3.micro instances "bound to existing security groups to establish an externally addressable jump host and internal foothold" (authors' reading: GTIG reports this under maintaining presence; ATT&CK 20.1 files Create Cloud Instance under Defense Impairment, and R-D-AGT-021 alerts on the same launches) | GTIG 2026-10-30 |
| T1014 | Rootkit | Stealth | CyberStrikeAI | The ld.so.preload userland rootkit "had zero detections on VirusTotal" | Wiz 2026-11-23 |
| T1574.006 | Dynamic Linker Hijacking | Stealth | CyberStrikeAI | A custom loader put on the nodes after a pod escape: "an ld.so.preload userland rootkit with a DNS-tunnel channel, disguised as a fontconfig service" | Wiz 2026-11-23 |
| T1036.004 | Masquerade Task or Service | Stealth | CyberStrikeAI | The rootkit's service was "disguised as a fontconfig service" | Wiz 2026-11-23 |
| T1027.004 | Compile After Delivery | Stealth | unattributed | After pre-compiled exploits failed, the agent began "writing custom C source code on the target, iterating through compilers and linkers" | Unit 42 2026-11-24 |
| T1003.001 | LSASS Memory | Credential Access | CyberStrikeAI | Five attempts to dump LSASS with comsvcs.dll MiniDump through a remote service named LsassDump, none of which left a file; a separate 72 MB LSASS dump held by the operator (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12 |
| T1003.002 | Security Account Manager | Credential Access | CyberStrikeAI | SAM and SYSTEM hive copies, six local accounts recovered (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12 |
| T1003.006 | DCSync | Credential Access | ARTEX | DCSync scripts executed to steal the domain krbtgt key and cloud AD-sync credentials after an offline cracking pause | GTIG 2026-10-30; Microsoft Threat Intelligence 2026-11-25 |
| T1110 | Brute Force | Credential Access | CyberStrikeAI, unattributed | Authentication attempts against management interfaces after scanning | Amazon Threat Intelligence 2026-02-20; Unit 42 2026-11-24 |
| T1110.003 | Password Spraying | Credential Access | ARTEX, CAIRN, unattributed | 151,000+ failed logons against 327 accounts across 8 organizations, peaking at 2,900 per minute (Microsoft); sprays with a 1-second median gap in 2... | Expel 2026-10-21; Microsoft 2026-10-21; Wiz 2026-10-22; CrowdStrike; Unit 42 timely threat intel 2026-10-30; Microsoft Threat Intelligence 2026-11-06; Amazon Threat Intelligence 2026-11-20; Wiz 2026-11-23; Unit 42 2026-11-24; Unit 42 2026-11-12 (CL-STA-1238) |
| T1528 | Steal Application Access Token | Credential Access | ARTEX | Abuse of trusted application access tokens to reach downstream customer environments | Microsoft 2026-10-21; Okta Threat Intelligence 2026-11-06; Unit 42 timely threat intel 2026-10-30; Wiz 2026-11-23 |
| T1552.001 | Credentials In Files | Credential Access | ARTEX, CAIRN, CyberStrikeAI, PentAGI, unattributed | Credentials from an application's configuration used to reach a database on another host (Microsoft, CyberStrikeAI); plaintext credentials in configs or code used for access (CERT-In via THN) | Check Point Research 2026-11-05; CERT-In CIAD-2026-0058 via The Hacker News; Amazon Threat Intelligence 2026-11 (MadPot); Microsoft Threat Intelligence 2026-11-25; Wiz 2026-11-23; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1552.004 | Private Keys | Credential Access | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Wallet keys stolen and funds siphoned from cryptocurrency wallets | CERT-In CIAD-2026-0058; Microsoft Threat Intelligence 2026-11-25; Wiz 2026-11-23 |
| T1552.005 | Cloud Instance Metadata API | Credential Access | ARTEX, unattributed | Queried the cloud instance metadata service through the SAML/XXE chain to obtain cloud credentials | CrowdStrike 2026-10-29; Amazon Threat Intelligence 2026-11 (MadPot); Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-24; Wiz 2026-11-23 |
| T1555 | Credentials from Password Stores | Credential Access | ARTEX | Read Local Administrator Password Solution (LAPS) passwords | CrowdStrike 2026-10-29 |
| T1555.006 | Cloud Secrets Management Stores | Credential Access | ARTEX, CyberStrikeAI | Enumerated cloud resources and read secrets at scale across multiple Azure Key Vaults; key enumeration and a key-unwrapping operation; Secrets Manager read with stolen node and IRSA credentials (Wiz, CyberStrikeAI) | Microsoft 2026-10-21; Microsoft Threat Intelligence 2026-11-05; Amazon Threat Intelligence 2026-11 (MadPot); Wiz 2026-11-23 |
| T1558.003 | Kerberoasting | Credential Access | ARTEX, CyberStrikeAI | Kerberoasting scripts run to harvest service tickets across compromised domains; 55 AES256 ticket records taken by one CyberStrikeAI operator (The Hunter's Ledger) | GTIG 2026-10-30; The Hunter's Ledger 2026-11-12; Microsoft Threat Intelligence 2026-11-25 |
| T1606 | Forge Web Credentials | Credential Access | ARTEX, CyberStrikeAI | Unsigned JWT probe with header alg none against SSO endpoints; forged identity-provider admin tokens giving access to 3,392 users (Wiz, CyberStrikeAI) | Wiz 2026-10-22; Wiz 2026-11-23 |
| T1606.002 | SAML Tokens | Credential Access | ARTEX | Unsigned SAML assertion combined with an XXE flaw to query the cloud instance metadata service for credentials | CrowdStrike 2026-10-29 |
| T1110.004 | Credential Stuffing | Credential Access | ARTEX, unattributed | Credential stuffing against existing accounts in the same applications, and password spraying distributed across residential proxy pools to evade per-IP lockout; worst where ROPC grant or Auth0 cross-origin authentication is enabled | Okta Threat Intelligence 2026-11-06; Unit 42 2026-11-24 |
| T1556.006 | Multi-Factor Authentication | Credential Access | ARTEX | Okta Verify enrolled on three attacker-created accounts within about a minute of activation | Expel 2026-10-21 |
| T1110.001 | Password Guessing | Credential Access | ARTEX, CAIRN | More than 30,000 credential combinations tried over six hours against SSH, an admin dashboard, network storage, a VPN server and a campus portal, using about 80 real usernames; no login found; "ARTEX tests weak passwords and brute forces sign-in forms" (Microsoft) | Amazon Threat Intelligence 2026-11-20; Unit 42 2026-11-12 (CL-STA-1238); Microsoft Threat Intelligence 2026-11-25 |
| T1557.001 | Name Resolution Poisoning and SMB Relay | Credential Access | ARTEX | Kerberos relay attempted during lateral movement to domain controllers (the FBI's mapping); blocked by endpoint protection | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1003.008 | /etc/passwd and /etc/shadow | Credential Access | ARTEX | "Rapid reads of /etc/shadow, .env and configuration files, private keys, and cloud credential files" | Microsoft Threat Intelligence 2026-11-25 |
| T1552.007 | Container API | Credential Access | ARTEX | Projected service-account tokens read from the node; the cert-manager token then read the ArgoCD secrets, "leading to cluster-admin" | Wiz 2026-11-23 |
| T1046 | Network Service Discovery | Discovery | ARTEX, CAIRN, CyberStrikeAI, unattributed | Network scanning and reconnaissance after initial access; lateral movement and database exploitation automated by the frameworks | CrowdStrike; GTIG 2026-10-30; Amazon Threat Intelligence 2026-11-20; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1087.002 | Domain Account | Discovery | ARTEX, CyberStrikeAI | Enumerated over 110,000 Active Directory objects from a domain controller and retrieved the Domain Admins group; LDAP searches of users, groups and service principal names by one CyberStrikeAI operator (The Hunter's Ledger) | GTIG 2026-10-30; The Hunter's Ledger 2026-11-12; Microsoft Threat Intelligence 2026-11-25 |
| T1087.004 | Cloud Account | Discovery | ARTEX | Reconnaissance through Microsoft Graph after sign-in with the compromised application | Microsoft 2026-10-21 |
| T1518.001 | Security Software Discovery | Discovery | ARTEX, unattributed | Endpoint sensor evasion built into the agentic workflow, including instructions to identify hosts without the CrowdStrike Falcon sensor | CrowdStrike 2026-10-29; Unit 42 2026-11-24 |
| T1580 | Cloud Infrastructure Discovery | Discovery | ARTEX, unattributed | Sub-second Azure capability checks: blob writes and deletes, ARM deployment validation dry-run sweeps across resource types; AWS DryRun permission ... | GTIG 2026-10-30; Datadog Security Labs 2026-11-09; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-11-25 |
| T1526 | Cloud Service Discovery | Discovery | ARTEX | Enumeration of subscriptions, resource groups, permissions, AI model deployments and service configurations; credentials for AI services prioritised | Microsoft Threat Intelligence 2026-11-05; Amazon Threat Intelligence 2026-11 (MadPot); Datadog Security Labs 2026-11-09 |
| T1069.003 | Cloud Groups | Discovery | ARTEX | Effective permissions of Azure credentials (SAS tokens, service principals, Kudu credentials, storage account keys) mapped with sub-second capability checks | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1654 | Log Enumeration | Discovery | ARTEX | "ARTEX's most frequent action was FilterLogEvents", every call with a limit of 1000 and filter patterns for passwords, access keys and storage paths | Datadog Security Labs 2026-11-09 |
| T1619 | Cloud Storage Object Discovery | Discovery | ARTEX | Sessions open with anonymous S3 ListObjects and GetObject, with placeholder keys such as zzz_nonexistent_abc.txt requested before a burst of guesses | Datadog Security Labs 2026-11-09 |
| T1083 | File and Directory Discovery | Discovery | unattributed | "The agent executed the same find command on six compromised endpoints, excluding three different security vendors" | Unit 42 2026-11-24 |
| T1082 | System Information Discovery | Discovery | CyberStrikeAI | The first commands on the ISP's server "established the host context, account, kernel, PHP restrictions, and relevant application files", and host-identification checks were repeated across machines | Microsoft Threat Intelligence 2026-12-01 |
| T1021 | Remote Services | Lateral Movement | ARTEX | Internet-exposed non-production environments (UAT, staging, testing) used as entry points, followed by movement to production through shared creden... | CERT-In CIAD-2026-0058 |
| T1021.002 | SMB/Windows Admin Shares | Lateral Movement | CyberStrikeAI, unattributed | Lateral movement via shared network admin folders (SMB); the C$ share listed and a file written by SYSTEM read back by one CyberStrikeAI operator (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12; Unit 42 2026-11-24 |
| T1021.006 | Windows Remote Management | Lateral Movement | ARTEX | ARTEX agents reuse captured credentials to move laterally over SSH and WinRM (Microsoft) | Microsoft Threat Intelligence 2026-11-25 |
| T1550.001 | Application Access Token | Lateral Movement | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Stolen long-lived static API tokens used for initial access | CERT-In CIAD-2026-0058 via The Hacker News |
| T1550.002 | Pass the Hash | Lateral Movement | ARTEX | Pass-the-Hash attempted for lateral movement to domain controllers; blocked by endpoint protection | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1550.003 | Pass the Ticket | Lateral Movement | ARTEX | Pass-the-Ticket attempted for lateral movement to domain controllers; blocked by endpoint protection | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1021.004 | SSH | Lateral Movement | ARTEX | Agents "move laterally through remote services such as Secure Shell (SSH) and WinRM" | Microsoft Threat Intelligence 2026-11-25 |
| T1570 | Lateral Tool Transfer | Lateral Movement | CyberStrikeAI, unattributed | ASPX web shells and custom web.config files pushed over SMB from a Linux web server to more than 40 locations on a Windows IIS server in 26 minutes; in the CyberStrikeAI-run intrusion "beacons were pushed to 19 hosts" from a bastion (Wiz) | Unit 42 2026-11-24; Wiz 2026-11-23; Microsoft Threat Intelligence 2026-12-01 |
| T1210 | Exploitation of Remote Services | Lateral Movement | CyberStrikeAI | After a foothold gained with a stolen Terraform-runner session, "remote code execution on the Jenkins controller opened a reverse shell" to the attacker's server (authors' reading: Wiz does not say how code execution was obtained or where the controller sat) | Wiz 2026-11-23 |
| T1021.008 | Direct Cloud VM Connections | Lateral Movement | CyberStrikeAI | Node, IRSA and Terraform-runner credentials used from the attacker's own server "to open SSM sessions" | Wiz 2026-11-23 |
| T1005 | Data from Local System | Collection | CyberStrikeAI | Application tables pulled by sqlcmd through a web shell, including a user-account table of 3,356 rows the operator then decrypted (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12 |
| T1113 | Screen Capture | Collection | CyberStrikeAI | The implant's screenshot task on Windows, Linux and macOS (from the source) | CyberStrikeAI source (internal/c2) |
| T1185 | Browser Session Hijacking | Collection | CAIRN, STRIX | Card-stealing skimmer scripts installed on the websites of five retailers; loader shape new Function(atob(...)) with a junk prefix | Gambit Security 2026-09-22 |
| T1602 | Data from Configuration Repository | Collection | CyberStrikeAI | Full device configurations extracted, yielding credentials and network topology | Amazon Threat Intelligence 2026-02-20 |
| T1056.003 | Web Portal Capture | Collection | ARTEX | Two credit-card skimmers placed on the victim's websites, routing card data to a C2 server used in earlier non-AI skimming campaigns | S-RM Cyber Incident Response 2026-11-04 |
| T1530 | Data from Cloud Storage | Collection | ARTEX | Listing of publicly accessible S3 buckets with canary keys nonexistent-i3185 and zz-no-such-key; CPR: an unauthenticated API leaked AWS S3 credentials giving write access to a bucket serving iOS IPA landing pages | Microsoft Threat Intelligence 2026-11-05; Unit 42 timely threat intel 2026-10-30; Check Point Research 2026-11-05; Microsoft Threat Intelligence 2026-11-25; Datadog Security Labs 2026-11-09 |
| T1114.002 | Remote Email Collection | Collection | ARTEX | Compromised apps accessed mailbox items and SharePoint/OneDrive files; Microsoft Graph searches in some tenants | Microsoft Threat Intelligence 2026-11-05 |
| T1213.003 | Code Repositories | Collection | ARTEX | Azure DevOps searched for secrets after tenant access | Microsoft Threat Intelligence 2026-11-05; Wiz 2026-11-23 |
| T1213.006 | Databases | Collection | ARTEX, CAIRN, CyberStrikeAI | Database dumping after exploitation of anonymous file upload and SSRF flaws in financial-sector web applications; "access to non-public databases of internal directory data" after a password spray (Unit 42, Cairn) | Microsoft Threat Intelligence 2026-11-06; Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-12 (CL-STA-1238); Microsoft Threat Intelligence 2026-12-01 |
| T1074.001 | Local Data Staging | Collection | ARTEX | Collected data staged locally before exfiltration (the FBI's mapping of the collection phase) | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1074.002 | Remote Data Staging | Collection | ARTEX | New 100GB cloud volumes created to prepare exfiltration | FBI FLASH-20261113-001 (consolidating vendor reporting) |
| T1071.001 | Web Protocols | Command and Control | CyberStrikeAI | Built-in HTTP beacon implant with check-in, task, result and upload paths and a 5-second default sleep (from the source); web-shell commands sent by POST over HTTPS and by GET over plain HTTP by one operator (The Hunter's Ledger) | CyberStrikeAI source (internal/c2); The Hunter's Ledger 2026-11-12 |
| T1571 | Non-Standard Port | Command and Control | PentAGI | Each flow publishes two TCP ports for out-of-band callbacks such as reverse shells, from a window at 28000 to 29999 by default; Elastic lists connections to it as a signal (H-AGT-069) | PentAGI source (README); Elastic Security Labs 2026-11-13 |
| T1090 | Proxy | Command and Control | ARTEX, CAIRN, PentAGI, STRIX | ARTEX "can send target traffic through a configured outbound proxy", and operators "have rotated through virtual private network (VPN), proxy, and Tor infrastructure when blocked" (Microsoft) | GTIG 2026-10-30; Gambit Security 2026-09-22; Microsoft Threat Intelligence 2026-11-06; Amazon Threat Intelligence 2026-11-20; Amazon Threat Intelligence 2026-11 (MadPot); Wiz 2026-11-23; Microsoft Threat Intelligence 2026-11-25 |
| T1090.001 | Internal Proxy | Command and Control | CyberStrikeAI | When two peers could not reach an external destination, the operation "configured another peer with working connectivity as an internal relay and redirected the affected hosts through it within minutes" | Microsoft Threat Intelligence 2026-12-01 |
| T1090.003 | Multi-hop Proxy | Command and Control | ARTEX | Routed traffic through Tor, SOCKS proxies and a compromised relay (CrowdStrike); proxy pool API and upstream SOCKS proxy on the actor's infrastruct... | CrowdStrike; Zscaler; CERT-In; S-RM Cyber Incident Response 2026-11-04; F5 Labs 2026-11-23 |
| T1102 | Web Service | Command and Control | ARTEX, CAIRN, unattributed | Agents call LLM APIs (api.deepseek.com, open.bigmodel.cn, api.x.ai, api.anthropic.com) and resellers such as xcai.pro; a compromised host turned in... | Zscaler ThreatLabz 2026-10-14; CrowdStrike 2026-10-07; Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-24 |
| T1105 | Ingress Tool Transfer | Command and Control | ARTEX, CyberStrikeAI, unattributed | Scripts fetched with curl onto the victim's internal Windows database server | GTIG 2026-10-30; Microsoft Threat Intelligence 2026-11-06; Microsoft Threat Intelligence 2026-11-25; Unit 42 2026-11-24; Microsoft Threat Intelligence 2026-12-01 |
| T1572 | Protocol Tunneling | Command and Control | ARTEX, unattributed | Tunneled traffic via Chisel and SoftEther (CrowdStrike); an address used as a "GSocket and SSH tunnel relay" (Unit 42) | CrowdStrike 2026-10-29; Unit 42 2026-11-24 |
| T1090.002 | External Proxy | Command and Control | ARTEX | Operators configured agents to use residential proxies to get around WAF restrictions and IP blocks; one wrote a dedicated proxy skill | Check Point Research 2026-11-05; Okta Threat Intelligence 2026-11-06 |
| T1219 | Remote Access Tools | Command and Control | ARTEX | Storm-3358 ARTEX agents used netcat and curl to download the open-source WISP, vshell and AdaptixC2 RATs for persistence and lateral movement | Microsoft Threat Intelligence 2026-11-06 |
| T1071.004 | DNS | Command and Control | CyberStrikeAI | The rootkit carried "a DNS-tunnel channel" | Wiz 2026-11-23 |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | ARTEX, CyberStrikeAI | Exfiltration of personally identifiable information belonging to approximately 67,000 individuals; a 25 MB file pulled in 252 segments through a CyberStrikeAI web shell (The Hunter's Ledger) | The Hunter's Ledger 2026-11-12; Zscaler ThreatLabz 2026-10-14 |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration | CAIRN, STRIX | DNS exfiltration, catch-all mail and HTTP listeners on the operator's infrastructure | Gambit Security 2026-09-22 |
| T1567 | Exfiltration Over Web Service | Exfiltration | ARTEX | Investigation assets, data and source code archived to Backblaze B2 by the operator | Zscaler ThreatLabz 2026-10-21 |
| T1567.004 | Exfiltration Over Webhook | Exfiltration | ARTEX | Command results posted back across 491 rotating webhook.site endpoints via curl | GTIG 2026-10-30 |
| T1565 | Data Manipulation | Impact | ARTEX, CAIRN, CyberStrikeAI, PentAGI | Micro-value test transactions (such as Rs. 1) to validate unauthorized fund flows before large transfers; settlement API abuse | CERT-In CIAD-2026-0058 |
| T1498 | Network Denial of Service | Impact | ARTEX | Operator goals included denial-of-service against gambling sites (goal observed in exposed consoles; impact not measured) | Check Point Research 2026-11-05 |
| T1565.001 | Stored Data Manipulation | Impact | ARTEX, CAIRN | Agent rewrote manifest.plist download URLs and the production index.html in a victim's S3 bucket to replace the distributed IPA (restored by the owner; no funds moved); a live standards-ballot document overwritten through an unauthenticated cloud-storage write (Unit 42, Cairn) | Check Point Research 2026-11-05; Unit 42 2026-11-12 (CL-STA-1238) |
| T1496.004 | Cloud Service Hijacking | Impact | ARTEX | Stolen AI provider keys fed into the framework's own model gateway so that victims paid for the inference powering further credential hunting | Amazon Threat Intelligence 2026-11 (MadPot) |

## Intelligence gaps and caveats

- Most in-the-wild ATT&CK evidence attaches to **ARTEX** and **CyberStrikeAI**
  operators; STRIX, PentAGI and HexStrike-AI are
  thinner and several rows are capability-level (read from source) rather than
  observed in an intrusion. The table does not mark which, and the working file
  it was derived from is not in this repository, so read a row for one of those
  three as capability-level unless its evidence names an incident.
- **CyberStrikeAI's FortiGate link** is Team Cymru's, via a shared server carrying
  the CyberStrikeAI banner; Amazon did not name the framework.
- **The Hunter's Ledger** is one researcher's reading of a CyberStrikeAI
  operator's own files, with no telemetry from a victim: its observed rows are
  results the operator kept, and it did not show domain admin reached. Rows
  this pack read from the framework's source say so in their description.
- **Kaspersky** (Russia) is not cited (2026-12-07); see the section of that
  date for what was dropped with it. **ThreatBook** (China) was dropped on the
  same grounds and is cited again from 2026-12-10, by the owner's decision, for
  statements about its own products; kj299/threat-intel still excludes it as a
  source. ThreatBook's own ARTEX intrusion analysis (2026-10-09, "ARTEX Attacks
  on South Korean Financial Institutions") has not been read into this pack.
- **North Korean ARTEX use** comes with no indicators, targets or techniques from
  Microsoft; it is recorded as an actor fact only.
- **Trojanized ARTEX images**: Badbyte's page blocks scripted download, so its
  hashes and build ID were read through a fetch tool and could not be
  re-verified independently; the registry now refuses access to the backdoored
  repositories. Five other image names from the same news coverage are
  unofficial but NOT backdoored per Badbyte -- they indicate an ARTEX install,
  nothing more.
- **TrendAI's CyberStrikeAI research** is cited through The Hacker News; the
  primary report was not located. Its 19-organization figure counts validation
  activity, not confirmed breaches.
- **Unit 42's ARTEX activity** (24 Sep - 27 Oct) is assessed behaviorally -- the
  specific LLM was not observed, and Unit 42 states that ARTEX use alone does not
  identify an actor. Its IP and domain indicators are published without a block
  recommendation (not all ARTEX activity is malicious), and the `lanmao666`
  gateway may carry legitimate tenants; both are carried here as hunt/pivot, not
  block.
- **Check Point's console artifacts** come from 10 misconfigured, internet-exposed
  ARTEX databases, not from inside victims; the C&C clusters are grouped by shared
  version tag plus ASN (a clustering hint, CPR's words, not a unique identifier),
  so those IP ranges are carried as hunt/retro-hunt rather than block.
- **S-RM's IR indicators** are first-hand but single-engagement; the `i<number>`
  task counter and the `example.invalid` / `example.com` placeholder emails are
  patterns, so the detections hunt the shape rather than the literal string.
- **WorkOS was a researcher's agent, not an attacker.** Its published indicators (IPs,
  IPv6, JA4, user-agents) describe a benchmark ARTEX instance. Its addresses
  are carried alert-only at low confidence; Datadog (2026-11-09) lists one of
  them, 154.64.252.77, making Cognito sign-up calls on 26 and 27 October in an
  environment it does not name, so a hit on it is not explained by WorkOS's
  account alone, and its JA4
  values identify an HTTP client library and are hunt-only. Its five user-agents
  are ARTEX defaults, carried at medium confidence; they fingerprint a default
  build, hostile or not. The Chainstack, Northflank and Trigger.dev links to the campaign remain
  overlap assessments, not confirmed attribution.
- **Microsoft's 2026-11-05 and Censys's 2026-11-05 pages** block scripted download, so
  their values were read through a fetch tool and are marked `primary-reported (fetch
  tool)` in the IOC file rather than `verified-in-source`.
- **Okta's assessment** that the activity is ARTEX or a derivative is stated as
  "likely"; Okta notes some similarities may come from shared agent skills rather than
  one framework. Its probe-account and shared-mailbox patterns are behaviors, so the
  hunts match the shape, not literal addresses.
- **Trellix's November 2026 report** could not be retrieved (HTTP 403) and is not used.
- **How the 2026-11-24 reports were mapped.** Each report adds one evidence row
  to every technique it evidences. The FBI FLASH is a consolidation of vendor
  reporting already cited here, so it adds rows only for techniques the table
  lacked and never raises the score of an existing one. Its mapping of LAPS
  reads to Group Policy Preferences (T1552.006) was not carried, because the
  activity it lists does not describe that technique, and its parent-level IDs
  were skipped where a sub-technique is already present. F5 Labs' rows are
  from its own lab and sensor analysis, not a named intrusion.
- **How the 2026-11-27 reports were mapped** (corrected 2026-11-28). By the
  same rule, with choices the table does not show. Microsoft's report
  of 2026-11-25 prints its own technique table for the tool. Its IDs are
  carried as printed, except that a parent ID is replaced by every
  sub-technique its text names (T1021 by T1021.004 and T1021.006; T1059,
  whose text names shell, Python and PowerShell, by T1059.004, T1059.006 and
  T1059.001), T1102.002 is counted on the T1102 row,
  and its T1078 entry was not counted beside T1078.004. An entry that only
  restates a report the row already cites adds no row, because the score
  counts independent evidence: Microsoft's Storm-0940 entries for T1078.004,
  T1110.003, T1087.004, T1098.001 and T1098.003 restate Microsoft 2026-10-21,
  and none of those rows lists the 2026-11-25 report; its
  mentions of Key Vault theft, code-repository secret searches and remote
  access trojans (T1555.006, T1593.003, T1219) restate its reports of
  2026-11-05 and 2026-11-06, so none of them was counted again. Rows that
  rest on Microsoft's table are statements about the tool, not about one
  named intrusion. Wiz's report of 2026-11-23 describes two intrusions: rows
  from the ARTEX-Harvester campaign are ARTEX, and rows from the four-day
  intrusion whose command layer was CyberStrikeAI are CyberStrikeAI, although
  an ARTEX checkout sat on the same server; where Wiz does not say how a step
  was achieved, the row says so (T1210). Unit 42's report of 2026-11-24 is
  `unattributed`, for the reason given above the table.
- **Carried forward, not re-read.** On 2026-11-28 the table took over
  sources that earlier Navigator comments named and the table did not, on
  T1046, T1071.001, T1078.004, T1090.002, T1090.003, T1102, T1110.003,
  T1136.003, T1190, T1195.002, T1505.003, T1528, T1530, T1552.001,
  T1555.006, T1583.003, T1583.004, T1583.006, T1588.002, T1590, T1595.001,
  T1595.002, T1595.003 and T1651. They were written between 2026-11-05 and
  2026-11-07 and were not checked against their reports again, and no score
  was raised for them. Where the report could be determined the source is
  named with its date. Undated `CERT-In`, `Zscaler` and `CrowdStrike` are
  kept as written because each could be either of two reports cited
  elsewhere, and `DIVD-2026-00014` and `DIVD 2026-10-31` because nothing
  read shows whether they are one publication.
- **The 2026-11-28 reports add no rows.** None of the primary reports read
  for the section dated 2026-11-28 ties what it describes to one of the six
  frameworks: CrowdStrike's leads name no framework, Unit 42's July report
  names another one (Hermes Agent), F5 Labs' digest restates reports
  already cited, the cases Wiz (2026-10-29) describes from its own work
  name no framework, and Talos published an address list only. Elastic's
  CyberStrikeAI case and Dragos's ARTEX case do name a framework, but were
  read only through The Hacker News and are left until the primaries are
  read. These reports inform the hunts, not the map.
- **Microsoft 2026-12-01 adds rows for one intrusion.** Microsoft ties its
  ISP intrusion to a CyberStrikeAI console by infrastructure and prints one
  technique table for all eight intrusions it describes. Rows were taken
  only for steps its text places in the ISP case (T1190, T1059.004,
  T1505.003, T1552.001, T1213.006, T1046, T1082, T1570, T1090.001 and
  T1105). Its other seven intrusions are tied to no framework, so their
  techniques (T1557.001, T1187, T1649 and T1567.004 among them) inform the
  hunts, not the map. Microsoft prints T1213 for the subscriber queries;
  its text names database queries, so they are counted on T1213.006, as a
  parent ID is replaced by the sub-technique its text names elsewhere here.
  CISA's alert lists no techniques, and Elastic, huntback, Tracebit and
  NebuSec describe framework code or the vendors' own test ranges, not an
  intrusion, so they add none.
- **No technique for the KYC deepfake campaign.** Amazon's second ARTEX campaign
  (real-time deepfakes against exchange liveness checks) has no row: ATT&CK
  20.1 revokes Impersonation (T1656) and nothing else fits without stretching.
- **No technique for the test broadcast.** GTIG (2026-10-30) saw ARTEX force
  an application's notification system to "broadcast test emails to over
  1,300 internal users", then drop to single-recipient test emails. It raises
  phishing only as what the same capability could be abused for, so the row
  that mapped this to Internal Spearphishing (T1534) was removed on
  2026-11-28.
- **ATT&CK has a software entry for ARTEX and for no other framework here**:
  [S9069](https://attack.mitre.org/software/S9069/), new in v20.2
  ([December 2026](https://attack.mitre.org/resources/updates/updates-december-2026/)),
  which also added VAPOR PANDA as the group
  [G1060](https://attack.mitre.org/groups/G1060/). MITRE's software list was
  read for the other five on 2027-01-02.
- Secondary coverage attributing HexStrike-AI exploitation to a named group
  could not be verified against a primary source and is not used.
- **HexStrike-AI**: GTIG (2026-10-30) says it observed HexStrike in incident
  response engagements, without detail; GTIG's later report (2026-11-16) says
  that it "has seen experimentation with CyberStrikeAI and HexStrike AI". Beyond that the reporting is largely vendor and dark-web chatter; the
  speed-of-exploitation claims are threat-actor claims, not measured, and
  exploitation success is unverified.
- No vendor detection signature exists for **STRIX** beyond the exposed-panel
  observation; its fingerprints here are read from source.
- User-agent strings can be changed by any operator, so their absence proves
  nothing. Framework update and telemetry hosts are the more durable host-level
  tell.
- The framework self-telemetry headers (STRIX, CyberStrikeAI) reach the model
  provider over TLS, so you see them only from a header-logging forward proxy or
  from endpoint telemetry on the host -- not from flow logs. The user-agent-drift
  hunt needs the Microsoft Graph activity logs connector enabled.
- The detection content is `needs_validation`: its logic was checked against the
  Morpheus behavioral trackers on a synthetic corpus, not executed against a
  live Splunk or Sentinel. Derive every threshold from your own baseline period.
