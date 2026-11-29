# TH-2026-0004: Entra service principal sign-ins from new IPs

**Date:** 2026-11-28 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `AADServicePrincipalSignInLogs`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

## Why hunt for this

Todyl investigated unauthorized Microsoft Entra application sign-ins using existing service principal credentials. This hunt finds successful sign-ins from a source IP absent from that service principal’s preceding 14-day baseline. It compares identities within each Entra tenant and normalizes IPv4 and IPv6 before comparison. A new source IP is a lead to verify with the application owner.

## Query (KQL)

```kql
// TH-2026-0004 Entra service principal sign-ins from new IPs
// Platform: Microsoft Sentinel / Azure Monitor Logs using TimeGenerated.
// MITRE ATT&CK: T1078.004
let HuntStart = ago(1d);
let BaselineStart = HuntStart - 14d;
let PriorSources =
    AADServicePrincipalSignInLogs
    | where TimeGenerated >= BaselineStart and TimeGenerated < HuntStart
    | where ResultType in~ ("0", "Success")
    | where isnotempty(AADTenantId) and isnotempty(ServicePrincipalId)
    | extend SourceKey = parse_ipv6(IPAddress)
    | where isnotempty(SourceKey)
    | distinct AADTenantId, ServicePrincipalId, SourceKey;
let RecentSources =
    AADServicePrincipalSignInLogs
    | where TimeGenerated >= HuntStart
    | where ResultType in~ ("0", "Success")
    | where isnotempty(AADTenantId) and isnotempty(ServicePrincipalId)
    | extend SourceKey = parse_ipv6(IPAddress)
    | where isnotempty(SourceKey)
    | summarize FirstSeen=min(TimeGenerated), SignIns=count(),
        arg_max(TimeGenerated, IPAddress, ServicePrincipalName, AppId,
            ResourceDisplayName, ServicePrincipalCredentialKeyId, CorrelationId)
        by AADTenantId, ServicePrincipalId, SourceKey;
RecentSources
| join kind=leftanti (PriorSources) on AADTenantId, ServicePrincipalId, SourceKey
| join kind=inner (
    PriorSources
    | summarize BaselineSourceCount=count() by AADTenantId, ServicePrincipalId
    ) on AADTenantId, ServicePrincipalId
| project FirstSeen, LastSeen=TimeGenerated, SignIns, IPAddress, BaselineSourceCount,
    AADTenantId, ServicePrincipalId, ServicePrincipalName, AppId,
    ResourceDisplayName, ServicePrincipalCredentialKeyId, CorrelationId
| order by LastSeen desc
```

## When it fires

1. Use the Entra tenant and service principal IDs to identify the app owner and verify the source IP against expected workload egress and recent change records.
2. Review the underlying sign-ins during the returned time window. Compare target resources and credential key IDs against the principal’s normal use.
3. Check Entra audit logs and application ownership records for unexpected recent credential or permission changes. Escalate unexplained access through the identity incident response process.

## Known false positives

- CI runners, automation services, or integration partners with rotating outbound addresses.
- A planned NAT change, regional failover, migration, or replacement of a self-hosted runner.

## Tuning

Requires Microsoft Entra service principal sign-in logs routed to a Sentinel or Log Analytics workspace with at least 15 days of representative history. Use a longer baseline for infrequent jobs and exclude verified egress ranges per service principal where appropriate. The hunt requires a prior successful sign-in from that service principal and a parseable source IP. Managed identities use separate telemetry. Treat the most recent resource, credential key, and correlation ID as pivots and inspect the individual sign-in events.

## Sources

- <https://www.todyl.com/blog/stolen-app-credentials-real-access-an-actor-is-signing-into-entra-id-and-azure-devops-as-your-workloads>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/aadserviceprincipalsigninlogs>
- <https://learn.microsoft.com/en-us/kusto/query/parse-ipv6-function?view=microsoft-fabric>
- <https://attack.mitre.org/techniques/T1078/004/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
