# TH-2026-0021: vCenter SSO directory entries created by vmdird

**Date:** 2026-12-16 · **Severity:** high · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `Syslog`

**MITRE ATT&CK:** [T1098](https://attack.mitre.org/techniques/T1098/), [T1136.003](https://attack.mitre.org/techniques/T1136/003/)

## Why hunt for this

CISA added CVE-2026-123903 to the Known Exploited Vulnerabilities catalog after evidence of active exploitation. The vCenter Directory Service issue can enable unauthorized privileged directory operations, including administrator account creation. This hunt surfaces vmdird directory-entry writes for review against approved SSO user and administrator-group changes.

## Threat

- **Name:** VMware vCenter Directory Service authentication bypass exploitation
- **CVEs:** CVE-2026-123903

## Query (KQL)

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

## When it fires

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
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
