[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0021) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0021 · vCenter SSO directory entries created by vmdird

2026-12-16 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`Syslog`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1098](https://attack.mitre.org/techniques/T1098/), [T1136.003](https://attack.mitre.org/techniques/T1136/003/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

CISA added CVE-2026-123903 to the Known Exploited Vulnerabilities catalog after evidence of active exploitation. The vCenter Directory Service issue can enable unauthorized privileged directory operations, including administrator account creation. This hunt surfaces vmdird directory-entry writes for review against approved SSO user and administrator-group changes.

## Threat

- VMware vCenter Directory Service authentication bypass exploitation
- **CVEs** · CVE-2026-123903

## Investigation question

Which vCenter directory service entries were added under Users or Administrators?

The scope label describes the directory text. Verify the change record, actor and final membership independently. This does not detect all modifications to existing entries.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| User directory | 1 | Match |
| Different service | 0 | No match |
| Administrator directory | 1 | Match |
| A read operation | 0 | No match |
| Unrelated directory | 0 | No match |
| Outside the 30-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0021 vCenter SSO directory entries created by vmdird
// Platform: Microsoft Sentinel.
// MITRE ATT&CK: T1098, T1136.003
let Lookback = 30d;
Syslog
| where TimeGenerated >= ago(Lookback)
| where ProcessName =~ "vmdird"
| where SyslogMessage has "Add Entry"
| where SyslogMessage has_any ("cn=Users", "cn=Administrators")
| extend ChangeScope = case(
    SyslogMessage has "cn=Administrators", "Administrator-group directory entry",
    "User-directory entry")
| project TimeGenerated, Computer, HostName, HostIP, ProcessName, ProcessID,
    SeverityLevel, ChangeScope, SyslogMessage
| order by TimeGenerated desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Identify the affected vCenter appliance and compare the entry timestamp with approved SSO account, group-membership, migration, or recovery changes.
2. Review the created or modified SSO object and its effective privileges. Disable or remove unauthorized administrator access according to incident-response procedures while preserving relevant logs.
3. Correlate nearby vmdir authentication events and vCenter administrative activity. Confirm the appliance version and patch status, then assess exposure of vCenter SSO credentials and signing material.

## Known false positives

- Approved vCenter SSO user provisioning, service-account onboarding, or administrator-group changes.
- Identity synchronization, migration, or recovery procedures that write directory entries through vmdird.

## Tuning

Requires vCenter Server Appliance vmdir logs forwarded into the Microsoft Sentinel Syslog table with ProcessName and SyslogMessage retained. Begin with a 30-day lookback and scope to known vCenter appliances. Baseline approved SSO provisioning and administrator-group maintenance from change records before excluding any event. The query identifies log evidence of directory writes; it does not establish the initiating network client, prove an exploit, or detect activity when vmdir logging is unavailable.

## Sources

- <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
- <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog>
- <https://attack.mitre.org/techniques/T1136/003/>
- <https://attack.mitre.org/techniques/T1098/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
