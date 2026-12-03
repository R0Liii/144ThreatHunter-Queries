# TH-2026-0009: App-added credentials on Entra service principals

**Date:** 2026-12-03 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `AuditLogs`

**MITRE ATT&CK:** [T1098.001](https://attack.mitre.org/techniques/T1098/001/)

## Why hunt for this

Microsoft reported application credential additions during Storm-0940 intrusions. This Sentinel hunt surfaces successful service principal credential additions where Entra recorded an app identifier and no user identifier. It keeps the actor, target resources, audit ID, and correlation ID together so analysts can distinguish expected credential rotation from changes that need investigation.

## Threat

- **Name:** Additional cloud credentials on Entra service principals
- **Actors:** Storm-0940

## Query (KQL)

```kql
// TH-2026-0009 App-added credentials on Entra service principals
// Platform: Microsoft Sentinel / Log Analytics. AuditLogs uses TimeGenerated.
// MITRE ATT&CK: T1098.001 Additional Cloud Credentials
// Prerequisite: Send Microsoft Entra AuditLogs to the workspace.
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where ActivityDisplayName =~ "Add service principal credentials" and Result =~ "success"
| extend InitiatingAppId = tostring(InitiatedBy.app.appId),
         InitiatingServicePrincipalId = tostring(InitiatedBy.app.servicePrincipalId),
         InitiatingAppName = tostring(InitiatedBy.app.displayName)
| where isnotempty(InitiatingAppId) or isnotempty(InitiatingServicePrincipalId)
| where isempty(tostring(InitiatedBy.user.id)) and isempty(tostring(InitiatedBy.user.userPrincipalName))
| project TimeGenerated, ActivityDateTime, AADTenantId, AuditId = Id, CorrelationId,
          InitiatingAppId, InitiatingServicePrincipalId, InitiatingAppName, TargetResources
| order by TimeGenerated desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Open the source event using AuditId or CorrelationId. In TargetResources, identify the changed service principal and inspect its modified properties for the new credential's metadata where present.
2. Compare the actor object ID and target object ID with the approved change record and confirm the rotation with the application owner. Prioritize privileged targets and changes outside the established window.
3. Review subsequent service principal sign-ins in the same Entra tenant. If the audit and sign-in records both provide a credential key ID, compare the IDs before attributing a sign-in to the added credential.

## Known false positives

- Approved certificate or secret rotation performed by the app itself or a dedicated rotation identity.
- Infrastructure deployment or provisioning pipelines registering a credential for an enterprise application.

## Tuning

Ingest Microsoft Entra AuditLogs into the Sentinel workspace. The query searches the last seven days based on TimeGenerated and displays ActivityDateTime for event sequencing.

Baseline known rotation identities against exact target object IDs in each Entra tenant and the approved rotation window. Keep changes to other targets from the same identity visible.

The hunt covers the exact Add service principal credentials audit activity with an identifiable app and no recorded user identifier. Review other audit operations separately for changes to application registrations and user-initiated credential updates.

For Sigma, map the event and result fields plus the four nested InitiatedBy identity fields to the SIEM parser. Preserve null or absent values and apply the time window in the backend.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/>
- <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs>
- <https://learn.microsoft.com/en-us/graph/api/resources/auditactivityinitiator?view=graph-rest-1.0>
- <https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications>
- <https://attack.mitre.org/techniques/T1098/001/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
