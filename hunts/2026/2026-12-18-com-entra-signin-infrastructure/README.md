[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0028) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0028 · Entra user sign-ins from Com campaign infrastructure

2026-12-18 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`SigninLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed Com-affiliated extortion operators use three reported remote infrastructure addresses to access Microsoft 365 cloud services with compromised identities. This hunt identifies successful Entra user sign-ins from those addresses in Sentinel SigninLogs. A match is an investigation lead: validate the user, application, source-address ownership, and related identity changes before attributing activity.

## Investigation question

Which successful Entra user sign-ins used the Com-affiliated campaign infrastructure reported by Unit 42?

Each returned row is a successful sign-in from one of the three reported addresses in the last 30 days. Confirm ownership, business purpose, tenant context, and related identity changes before escalation.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching successful sign-in | 1 | — |
| Nonmatching source address | 0 | — |
| Boundary event inside lookback | 1 | — |
| Stale campaign address event | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0028 Entra user sign-ins from Com campaign infrastructure
// Platform: Microsoft Sentinel.
// MITRE ATT&CK: T1078.004
let Lookback = 30d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType == "0"
| where IPAddress in ("179.43.185.226", "72.128.36.36", "213.210.58.97")
| project TimeGenerated, AADTenantId, UserPrincipalName, UserId, IPAddress,
    AutonomousSystemNumber, AuthenticationProtocol, AppId
| order by TimeGenerated desc
```

## Investigate a match

1. Confirm the source address, user principal, target application, and whether the sign-in was expected.
2. Review adjacent sign-ins, MFA-method changes, role assignments, and mailbox or cloud-storage access for the affected identity.
3. Contain and reset the identity according to incident procedures if unauthorized access is confirmed; preserve relevant sign-in and audit evidence.

## Known false positives

- An organization may legitimately route approved remote access or testing through a listed address after the report period.
- A third-party network could be reassigned, so confirm current ownership and tenant allowlists before escalation.

## Tuning

Remove addresses documented as approved tenant egress after independent verification. Prioritize privileged, break-glass, contractor, or otherwise high-value identities and enrich results with sign-in risk, application, and Conditional Access context where retained.

## Sources

- <https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/>
- <https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs>
- <https://attack.mitre.org/techniques/T1078/004/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
