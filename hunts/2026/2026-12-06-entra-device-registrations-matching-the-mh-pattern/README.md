# TH-2026-0012: Entra device registrations matching the MH pattern

**Date:** 2026-12-06 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `AuditLogs`

**MITRE ATT&CK:** [T1098.005](https://attack.mitre.org/techniques/T1098/005/)

## Why hunt for this

Huntress documented a November 2026 device-code phishing campaign linked to 468 rogue Entra device registrations across 305 organizations. This Sentinel hunt surfaces successful device additions and registrations whose device target has the campaign's MH- naming pattern. Use each match to verify the registered device and its owner against the approved enrollment record.

## Query (KQL)

```kql
// TH-2026-0012 Entra device registrations matching the MH pattern
// Platform: Microsoft Sentinel, using Microsoft Entra AuditLogs.
// MITRE ATT&CK: T1098.005
let lookback = 30d;
let deviceNamePattern = @"^MH-[0-9A-F]{16}$";
AuditLogs
| where TimeGenerated >= ago(lookback)
| where Result =~ "success"
| where OperationName in~ ("Register device", "Add device")
    or ActivityDisplayName in~ ("Register device", "Add device")
| mv-expand DeviceTarget = TargetResources
| where tostring(DeviceTarget.type) =~ "Device"
| extend DeviceName = tostring(DeviceTarget.displayName)
| where toupper(DeviceName) matches regex deviceNamePattern
| order by TimeGenerated desc
| project TimeGenerated, ActivityDateTime, AADTenantId, AuditEventId = Id, CorrelationId,
          OperationName, ActivityDisplayName, LoggedByService, DeviceName,
          DeviceObjectId = tostring(DeviceTarget.id),
          InitiatingUser = tostring(InitiatedBy.user.userPrincipalName),
          InitiatingUserId = tostring(InitiatedBy.user.id),
          InitiatingUserIP = tostring(InitiatedBy.user.ipAddress),
          DeviceProperties = DeviceTarget.modifiedProperties, AdditionalDetails
```

## When it fires

1. Open the audit event by ID. Confirm the device's creation time, registered owner, and management status in Entra. Compare the device against Intune inventory or the approved enrollment ticket.
2. Review the initiating user's nearby interactive and non-interactive sign-ins, including any authentication broker use and subsequent Microsoft 365 resource access. Check the device properties for corroborating evidence.
3. If incident response confirms an unauthorized registration, follow the account and device containment process. Review other registered devices, authentication methods, and mailbox changes for the affected user.

## Known false positives

- A managed workstation or VDI image that receives an MH-prefixed inventory name with a 16-character hexadecimal identifier.
- Authorized device-enrollment testing that uses a name matching the campaign pattern.

## Tuning

Requires Microsoft Entra audit logs forwarded to Sentinel and a named Device entry in TargetResources. Compare the target type and display name to a known registration in your workspace before scheduling the query.

The default lookback is 30 days. Adjust it to the incident window and your available retention. Keep both documented operations unless local audit samples show that only one is relevant.

If a legitimate naming convention collides, verify the specific device object and its associated enrollment record before excluding it. Keep the device properties and audit details for optional review of the reported build and hardware information when those fields are present.

Coverage is specific to this naming pattern and to records with a typed, named device target. The match alone cannot establish device-code phishing, payload execution, or unauthorized access.

## Sources

- <https://www.huntress.com/blog/device-code-phishing-m365-registrations>
- <https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs>
- <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities>
- <https://learn.microsoft.com/en-us/graph/api/resources/targetresource?view=graph-rest-1.0>
- <https://learn.microsoft.com/en-us/graph/api/resources/useridentity?view=graph-rest-1.0>
- <https://attack.mitre.org/techniques/T1098/005/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
