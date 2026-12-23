[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0043) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0043 · Ivanti-linked service principal failures across applications

2026-12-23 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`AADServicePrincipalSignInLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft documented Storm-3429 attempting service-principal authentication across Ivanti-linked applications while using compromised or invalid credentials. This Sentinel hunt identifies one source IP with failed sign-ins to three or more Ivanti-named service-principal applications in seven days. A result is an investigation lead, not proof of compromise.

## Threat

- Storm-3429 Ivanti ITSM credential targeting
- **Actors** · Storm-3429

## Investigation question

Which source IPs have recently failed to sign in to three or more Ivanti-linked service-principal applications?

A result highlights a concentrated authentication pattern requiring validation of the applications, source IP, and credential-rotation context. It does not establish compromise.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| matching-failures-across-three-applications | 1 | — |
| nonmatching-successful-signins | 0 | — |
| boundary-two-distinct-applications | 0 | — |
| stale-failures-outside-lookback | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0043 Ivanti-linked service principal failures across applications
// Platform: Microsoft Sentinel
// MITRE ATT&CK: T1078.004
let Lookback = 7d;
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType =~ "Failure"
| where ServicePrincipalName has "Ivanti"
| summarize FailedSignIns = count(), DistinctApplications = dcount(AppId),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by IPAddress
| where DistinctApplications >= 3
| project IPAddress, FailedSignIns, DistinctApplications, FirstSeen, LastSeen
| order by FailedSignIns desc
| take 100
```

## Investigate a match

1. Validate the source IP, service-principal owners, affected application IDs, and credential-rotation history.
2. Review successful service-principal sign-ins and Entra audit activity for unauthorized credentials, owners, consent grants, or role changes.
3. If compromise is suspected, preserve relevant sign-in and audit logs and follow the vendor and identity-response guidance before changing application access.

## Known false positives

- An administrator may retry a rotated, expired, or mistyped integration credential across multiple Ivanti registrations.
- A shared proxy, NAT gateway, or integration-testing host can aggregate independent failures under one IP address.

## Tuning

Confirm the expected Ivanti registration names and exclude known integration egress IP addresses only after review. Raise the distinct-application threshold for tenants with many legitimate Ivanti test registrations.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AADServicePrincipalSignInLogs>
- <https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory>
- <https://attack.mitre.org/techniques/T1078/004/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
