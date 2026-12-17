[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0007) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0007 · Device-code sign-ins across users from one IP

2026-12-01 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`SigninLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1528](https://attack.mitre.org/techniques/T1528/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Hornetsecurity observed payment-themed device-code phishing in November 2026. Huntress observed repeated successful device-code sign-ins associated with shared hosting infrastructure. This hunt groups successful Microsoft Entra device-code sign-ins by tenant and source IP over 24 hours. It surfaces IPs used by three or more distinct users for review against approved shared networks and apps.

## Investigation question

Does a single tenant and IP have successful device-code sign-ins for at least three different users in 24 hours?

One row summarizes a tenant and source IP. Compare the number of distinct users with total sign-ins. A shared proxy can concentrate unrelated activity.

## Reproduce the checks

The [synthetic events](examples.json) cover a 1-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Three users and one repeat | 1 | Match |
| Three sign-ins but two users | 0 | No match |
| Third sign-in in a different tenant | 0 | No match |
| Third user failed | 0 | No match |
| Missing identity | 0 | No match |
| Third sign-in 25 hours ago | 0 | No match |
| Outside the 1-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0007 Device-code sign-ins across users from one IP
// Platform: Microsoft Sentinel, using Microsoft Entra SigninLogs.
// MITRE ATT&CK: T1528
let MinimumUsers = 3;
SigninLogs
| where TimeGenerated >= ago(24h)
| where AuthenticationProtocol =~ "deviceCode" and ResultType == "0"
| where isnotempty(AADTenantId) and isnotempty(IPAddress) and isnotempty(UserId)
| summarize DistinctUsers = dcount(UserId), SignIns = count(),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    UserNames = make_set_if(UserPrincipalName, isnotempty(UserPrincipalName), 20),
    AppIds = make_set_if(AppId, isnotempty(AppId), 20),
    AutonomousSystems = make_set_if(AutonomousSystemNumber, isnotempty(AutonomousSystemNumber), 5)
    by AADTenantId, IPAddress
| where DistinctUsers >= MinimumUsers
| order by DistinctUsers desc, LastSeen desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Open the underlying sign-in records for the tenant, IP and time range. Review the user IDs, apps and the network owner or ASN.
2. Verify the expected client and business purpose with the affected people through a trusted channel. Check for a shared VPN, proxy or approved rollout.
3. If activity is unexpected, correlate the sign-ins with phishing reports and subsequent session activity. If unauthorized access is confirmed, follow your identity incident response process and revoke affected sessions.

## Known false positives

- A rollout or training session where several users legitimately authenticate to the same approved device-code client from a corporate proxy or VPN.
- Shared lab, kiosk or build-host egress where multiple named users are expected to use device-code sign-ins.

## Tuning

Ingest Microsoft Entra user sign-in logs into Sentinel and confirm that SigninLogs records AuthenticationProtocol, ResultType, AADTenantId, UserId and IPAddress. Start with a 24-hour lookback and three distinct users, then compare with normal device-code usage. Scope documented exceptions to the approved app and known egress together. UserNames and AppIds are bounded triage samples. The result cannot confirm session theft by itself. This hunt focuses on one recorded IP and misses single-account incidents and campaigns that distribute sign-ins across different IPs. The Sigma version requires raw SigninLogs field mappings and backend support for value_count correlation. Confirm how your backend applies its 24-hour window.

## Sources

- <https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/>
- <https://www.huntress.com/blog/device-code-phishing-evolving-threats>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs>
- <https://learn.microsoft.com/en-us/kusto/query/dcount-aggregation-function>
- <https://attack.mitre.org/techniques/T1528/>
- <https://sigmahq.io/docs/meta/correlations.html>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
