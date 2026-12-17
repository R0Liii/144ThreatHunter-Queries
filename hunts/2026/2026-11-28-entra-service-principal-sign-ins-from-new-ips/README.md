[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0004) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0004 · Entra service principal sign-ins from new IPs

2026-11-28 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`AADServicePrincipalSignInLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Todyl investigated unauthorized Microsoft Entra application sign-ins using existing service principal credentials. This hunt finds successful sign-ins from a source IP absent from that service principal’s preceding 14-day baseline. It compares identities within each Entra tenant and normalizes IPv4 and IPv6 before comparison. A new source IP is a lead to verify with the application owner.

## Investigation question

Which established service principals have a new successful source IP in the last day?

A principal needs a successful sign-in during the preceding 14 days. Each result groups a new address within a single tenant and principal. Investigate egress changes before escalating.

## Reproduce the checks

The [synthetic events](examples.json) cover a 15-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Two new sign-ins from one new address | 1 | — |
| Address present in baseline | 0 | — |
| No baseline for this tenant | 0 | — |
| No baseline for this identity | 0 | — |
| Failed sign-in | 0 | — |
| IPv4 and mapped IPv6 are one address | 0 | — |
| Malformed source | 0 | — |
| Outside the 15-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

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

## Investigate a match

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

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
