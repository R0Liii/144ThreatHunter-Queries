[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0044) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0044 · Storm-3429 service-principal sign-ins from published IPs

2026-12-25 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`AADServicePrincipalSignInLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft published IP addresses used by Storm-3429 for successful service-principal sign-ins while targeting Ivanti ITSM integrations. This Sentinel hunt identifies successful service-principal sign-ins from those published addresses during a bounded 30-day window. A match is an investigation lead and must be checked with the application, source, and follow-on activity.

## Threat

- Storm-3429 Ivanti ITSM credential targeting
- **Actors** · Storm-3429

## Investigation question

Which service principals successfully signed in from IP addresses Microsoft associated with Storm-3429?

A result is a lead to verify against the application owner, known integration egress, and related Entra activity. An IP match alone does not establish compromise.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| matching-published-ip-success | 1 | — |
| nonmatching-ip-success | 0 | — |
| published-ip-failure-boundary | 0 | — |
| stale-published-ip-success | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0044 Storm-3429 service-principal sign-ins from published IPs
// Platform: Microsoft Sentinel
// MITRE ATT&CK: T1078.004
let Lookback = 30d;
let Storm3429IPs = dynamic(["43.162.217.241", "43.162.133.89", "119.28.10.96", "101.32.76.2", "43.132.115.221", "43.132.131.52", "43.162.132.81", "101.32.72.225", "43.132.193.105", "43.154.207.124", "101.32.207.229", "43.135.19.148", "43.129.162.44", "43.132.192.10", "101.32.202.214", "43.132.198.185", "43.135.41.35", "43.135.15.21", "43.135.87.132", "43.159.193.195", "129.226.120.225", "150.109.104.46", "124.156.107.54"]);
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType in~ ("0", "Success")
| where IPAddress in (Storm3429IPs)
| summarize SignIns = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    Resources = make_set(ResourceDisplayName, 20)
    by AADTenantId, ServicePrincipalName, ServicePrincipalId, AppId, IPAddress
| order by LastSeen desc
| take 100
```

## Investigate a match

1. Confirm the service principal, source IP, sign-in result, and accessed resources against the application's expected integration behavior.
2. Review related service-principal sign-ins and Entra audit activity for unauthorized credentials, owners, consent grants, or role changes.
3. Preserve relevant sign-in and audit evidence, then follow the vendor and identity-response guidance before changing application access.

## Known false positives

- A NAT, proxy, or cloud-hosted address can be reassigned or shared; an IP match alone does not establish compromise.
- Historical retained events can predate the current campaign response and require time-context validation.

## Tuning

Restrict the lookback to the documented campaign window when investigating the December 2026 activity. Do not exclude a published address solely because it resolves to a cloud provider; validate the service principal, resource, and ownership first.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AADServicePrincipalSignInLogs>
- <https://attack.mitre.org/techniques/T1078/004/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
