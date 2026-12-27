# Sentinel / Log Analytics Table Catalog

## Use this file when

- writing or reviewing a KQL query and you need the real name of a table
- translating an SPL `index=` / `sourcetype=` scope into a Sentinel table scope
- you are about to name a table you have not seen in this file

This file is the provenance registry for Sentinel table names. The validator
checks every table-position identifier in a `kql` block against it, so a table
named in a query but absent here fails validation. That is deliberate: inventing
a table name is the KQL equivalent of inventing a sourcetype: the query fails, or,
inside `union isfuzzy=true`, runs without that leg and says so only in a
[warning](https://learn.microsoft.com/en-us/kusto/query/union-operator).

**Table names are case-sensitive in KQL.** `SigninLogs` is correct;
`SignInLogs` names a different table, which does not exist
([Microsoft](https://learn.microsoft.com/en-us/kusto/query/schema-entities/entity-names)).

## Adding a table

Only add a table you have confirmed in Microsoft's own documentation, and cite
the page. If you cannot confirm it, emit a discovery query instead:

```kql
search *
| distinct $table
| sort by $table asc
```

## Identity (Microsoft Entra ID)

| Table | Contents | Reference |
| --- | --- | --- |
| `SigninLogs` | Interactive user sign-ins, where a user supplied an authentication factor. Note the lowercase `i` in `in`. | [Entra ID connector data types](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory#microsoft-entra-id-data-connector-data-types) |
| `AADNonInteractiveUserSignInLogs` | Sign-ins performed by a client on behalf of a user with no user interaction. Note that this name does capitalise the `I`. | [Entra ID connector data types](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory#microsoft-entra-id-data-connector-data-types) |
| `AuditLogs` | Directory activity: user and group management, application and directory changes. | [Entra ID connector data types](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory#microsoft-entra-id-data-connector-data-types) |
| `AADServicePrincipalSignInLogs` | Sign-ins by service principals (applications), as opposed to users. Needed for OAuth-application abuse hunts. | [AADServicePrincipalSignInLogs table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) |
| `MicrosoftGraphActivityLogs` | Microsoft Graph API request telemetry (AppId, IPAddress, UserAgent, request URI). Needed to baseline a vendor application's normal user-agent and alert on drift. | [MicrosoftGraphActivityLogs table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs) |

## Azure platform and workspace operations

| Table | Contents | Reference |
| --- | --- | --- |
| `AzureActivity` | Azure subscription-level control-plane events. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |
| `AZKVAuditLogs` | Key Vault audit events in resource-specific mode: secret, key and certificate operations (`OperationName` such as `SecretGet`), with `CallerIpAddress` and the object `Id`. A vault still in Azure diagnostics mode writes the same events to `AzureDiagnostics`. | [AZKVAuditLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azkvauditlogs) |
| `StorageBlobLogs` | Blob storage data-plane requests: `OperationName` (`GetBlob`, `PutBlob`, `DeleteBlob`), `CallerIpAddress` (with port), `RequesterObjectId`, `ObjectKey`, body sizes. | [StorageBlobLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/storagebloblogs) |
| `AzureDevOpsAuditing` | Azure DevOps organization audit events: `OperationName`, `ActorUPN`, `IpAddress`, `UserAgent`, `ProjectName`. | [AzureDevOpsAuditing](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azuredevopsauditing) |
| `AzureDiagnostics` | Resource diagnostic logs, including Logic Apps actions behind a playbook. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |
| `AKSAudit` | AKS API server audit events in resource-specific mode, every verb including get and list: `Verb`, `Stage`, `ObjectRef`, `RequestObject`, `RequestUri`, `User`, `SourceIps`, `ResponseStatus`, `AuditId`. A cluster in Azure diagnostics mode writes the same events to `AzureDiagnostics` under `Category` `kube-audit`, the event as JSON in `log_s`. | [AKSAudit table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aksaudit) |
| `AKSAuditAdmin` | As `AKSAudit`, without the get and list events; in Azure diagnostics mode, `Category` `kube-audit-admin` in `AzureDiagnostics`. | [AKSAuditAdmin table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aksauditadmin) |
| `AppServiceAuditLogs` | Log-ons by App Service publishing users over FTP and Kudu: `User`, `UserDisplayName`, `UserAddress`, `Protocol`, `OperationName`. Written only when a diagnostic setting sends it. | [AppServiceAuditLogs table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/appserviceauditlogs) |
| `AppServiceFileAuditLogs` | Changes to App Service site content: `Path`, `Process`, `OperationName`. Premium tier and above only. | [AppServiceFileAuditLogs table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/appservicefileauditlogs) |
| `AZFWApplicationRule` | Azure Firewall application rule matches in resource-specific mode: `SourceIp`, `Fqdn`, `TargetUrl`, `DestinationPort`, `Action` (`Allow`, `Deny`), `ActionReason`, `Policy`, `Rule`. A firewall in Azure diagnostics mode writes these to `AzureDiagnostics` as text in `msg_s`. | [AZFWApplicationRule table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwapplicationrule) |
| `AZFWNetworkRule` | Azure Firewall network rule matches in resource-specific mode: `SourceIp`, `DestinationIp`, `DestinationPort`, `Protocol`, `Action`, `ActionReason`, `Policy`, `Rule`. | [AZFWNetworkRule table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwnetworkrule) |
| `Usage` | Hourly ingestion volume per table. Key columns: `DataType`, `Quantity` (Mbytes), `IsBillable`, `Solution`. | [Usage table columns](https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage#columns) |
| `Operation` | Daily records of data-allowance benefit used. | [Azure Monitor cost and usage](https://learn.microsoft.com/azure/azure-monitor/fundamentals/cost-usage#view-data-allocation-benefits) |
| `Heartbeat` | Agent check-in records; the usual basis for "is this source still reporting". | [Entity insights data sources](https://learn.microsoft.com/azure/sentinel/entity-pages#entity-insights) |

## Host and network

| Table | Contents | Reference |
| --- | --- | --- |
| `SecurityEvent` | Windows security event log. | [Entity insights data sources](https://learn.microsoft.com/azure/sentinel/entity-pages#entity-insights) |
| `Syslog` | Linux syslog. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |
| `CommonSecurityLog` | CEF-formatted firewall, VPN, and web proxy events. | [UEBA data sources](https://learn.microsoft.com/azure/sentinel/ueba-reference#ueba-data-sources) |
| `W3CIISLog` | IIS web server logs. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |
| `VMConnection` | VM Insights network connection records. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |
| `AWSCloudTrail` | AWS CloudTrail management and data events via the Amazon Web Services connector. Fields such as `EventName`, `UserIdentityArn`, `SessionIssuerArn`. | [AWSCloudTrail table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/awscloudtrail) |
| `AWSGuardDuty` | Amazon GuardDuty findings via the Amazon Web Services connector: `ActivityType` (the finding type), `Title`, `Severity`, `Region`, `ResourceDetails`, `TimeCreated`. The table's `Type` column is the table name, not the finding type. | [AWSGuardDuty table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/awsguardduty) |

## Office 365

| Table | Contents | Reference |
| --- | --- | --- |
| `OfficeActivity` | Office 365 management activity, including Exchange and SharePoint operations. | [Data source schema reference](https://learn.microsoft.com/azure/sentinel/data-source-schema-reference) |

## Sentinel operational

| Table | Contents | Reference |
| --- | --- | --- |
| `SentinelHealth` | Health events for connectors, analytics rules, automation rules, and playbooks. Not billable. | [Health and audit data storage](https://learn.microsoft.com/azure/sentinel/health-audit#health-and-audit-data-storage) |
| `SentinelAudit` | Audit events: rule create, update, delete. Billable. | [Health and audit data storage](https://learn.microsoft.com/azure/sentinel/health-audit#health-and-audit-data-storage) |
| `BehaviorAnalytics` | UEBA entity enrichment used by entity pages. | [Entity insights data sources](https://learn.microsoft.com/azure/sentinel/entity-pages#entity-insights) |

Prefer the prebuilt functions `_SentinelHealth()` and `_SentinelAudit()` over
querying those two tables directly. Microsoft maintains the functions across
schema changes, so a query built on them keeps working when the underlying
table changes.

These are **functions, not tables**, so they are not registered above and the
validator does not treat a query leading with one as a table reference. An
identifier followed by `(` is a call, wherever it appears.

## Microsoft Defender XDR (via the Defender XDR connector)

These stream into purpose-built tables only when the Defender XDR connector is
enabled. Confirm the connector is on before scoping a query to them.

| Table | Contents | Reference |
| --- | --- | --- |
| `DeviceProcessEvents` | Process creation and related endpoint events. | [DeviceProcessEvents table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/deviceprocessevents) |
| `DeviceNetworkInfo` | Device network properties: adapters, IP and MAC addresses, connected networks. | [Advanced hunting schema tables](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables#learn-the-schema-tables) |
| `DeviceRegistryEvents` | Registry key and value creation and modification. | [Advanced hunting schema tables](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables#learn-the-schema-tables) |
| `DeviceNetworkEvents` | Network connections and related events from the endpoint, including `RemoteUrl` and `RemoteIP`. | [DeviceNetworkEvents table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/devicenetworkevents) |
| `DeviceFileEvents` | File creation, modification and other file system events, with `SHA256` and `MD5`. | [DeviceFileEvents table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/devicefileevents) |
| `DeviceEvents` | Miscellaneous endpoint events, including those raised by security controls such as Microsoft Defender Antivirus and exploit protection; the `ActionType` names the kind (named pipes, WMI bindings and others). | [DeviceEvents table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/deviceevents) |
| `DeviceImageLoadEvents` | DLL loading events; the table for side-loading hunts. | [DeviceImageLoadEvents table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/deviceimageloadevents) |
| `DeviceInfo` | Machine inventory including `DeviceType` (for example `Server`, `DomainController`). | [DeviceInfo table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/deviceinfo) |

## Placeholders

These are not real tables. They stand in for a name the user supplies, and the
validator accepts them in table position for that reason. Use one of these
rather than inventing a plausible-looking table name in an example.

| Placeholder | Use |
| --- | --- |
| `TableName` | any table, where the example is about the operator rather than the data |
| `YOUR_TABLE` | a table the user must name before the query can run |

## Discovering what a workspace actually has

Never guess when the workspace is reachable. List the tables that carry data:

```kql
Usage
| where TimeGenerated > ago(7d)
| summarize TotalGB = sum(Quantity) / 1024 by DataType
| sort by TotalGB desc
```

Inspect one table's schema before naming its columns:

```kql
TableName
| getschema
```
