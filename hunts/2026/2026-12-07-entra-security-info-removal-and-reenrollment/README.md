# TH-2026-0013: Entra security info removal and reenrollment

**Date:** 2026-12-07 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `AuditLogs`

**MITRE ATT&CK:** [T1556.006](https://attack.mitre.org/techniques/T1556/006/)

## Why hunt for this

Huntress observed attackers remove authentication methods from compromised Microsoft 365 accounts and register a new authenticator minutes later. This Sentinel hunt finds successful Entra security info removals followed by a successful registration for the same user in the same tenant within 30 minutes. Each result ties the registration to the nearest earlier removal and includes the audit IDs and initiators for review.

## Query (KQL)

```kql
// TH-2026-0013 Entra security info removal and reenrollment
// Platform: Microsoft Sentinel (Entra AuditLogs).
// MITRE ATT&CK: T1556.006
let registrationLookback = 24h;
let sequenceWindow = 30m;
let removalActivities = dynamic(["User deleted security info", "Admin deleted security info"]);
let registrationActivities = dynamic(["User registered security info", "Admin registered security info"]);
let Changes = materialize(
    AuditLogs
    | where TimeGenerated >= ago(registrationLookback + sequenceWindow)
    | where ActivityDateTime >= ago(registrationLookback + sequenceWindow)
    | where Result =~ "success"
    | where ActivityDisplayName in~ (removalActivities) or ActivityDisplayName in~ (registrationActivities)
    | where isnotempty(AADTenantId) and isnotempty(Id)
    | mv-expand Target = TargetResources
    | where tostring(Target.type) =~ "User"
    | extend UserObjectId = tolower(tostring(Target.id))
    | where isnotempty(UserObjectId)
    | project DirectoryTenantId = tolower(AADTenantId), UserObjectId,
        UserPrincipalName = tostring(Target.userPrincipalName), ActivityDateTime, ActivityDisplayName,
        Id, InitiatedBy, AdditionalDetails
);
let Removals = Changes
    | where ActivityDisplayName in~ (removalActivities)
    | project DirectoryTenantId, UserObjectId, RemovedAt = ActivityDateTime,
        RemovalAuditId = Id, RemovalActivity = ActivityDisplayName,
        RemovalInitiator = InitiatedBy, RemovalDetails = AdditionalDetails,
        RemovalUserPrincipalName = UserPrincipalName;
Changes
| where ActivityDisplayName in~ (registrationActivities)
| where ActivityDateTime >= ago(registrationLookback)
| project DirectoryTenantId, UserObjectId, UserPrincipalName, RegisteredAt = ActivityDateTime,
    RegistrationAuditId = Id, RegistrationActivity = ActivityDisplayName,
    RegistrationInitiator = InitiatedBy, RegistrationDetails = AdditionalDetails
| join kind=inner (Removals) on DirectoryTenantId, UserObjectId
| where RegisteredAt > RemovedAt and RegisteredAt - RemovedAt <= sequenceWindow
| summarize arg_max(RemovedAt, RemovalAuditId, RemovalActivity, RemovalInitiator, RemovalDetails,
    RemovalUserPrincipalName, UserPrincipalName, RegistrationActivity, RegistrationInitiator, RegistrationDetails)
    by DirectoryTenantId, UserObjectId, RegistrationAuditId, RegisteredAt
| project RegisteredAt, RemovedAt, Gap = RegisteredAt - RemovedAt, DirectoryTenantId, UserObjectId,
    UserPrincipalName = coalesce(UserPrincipalName, RemovalUserPrincipalName),
    RemovalAuditId, RegistrationAuditId, RemovalActivity, RegistrationActivity,
    RemovalInitiator, RegistrationInitiator, RemovalDetails, RegistrationDetails
| order by RegisteredAt desc
```

## When it fires

1. Open both audit events using the audit IDs. Compare timestamps, initiators, client addresses where available, and any recorded authentication method details.
2. Verify the change with the account owner through a known contact channel or against an approved help-desk ticket. Review the user's Entra sign-ins around both events for unfamiliar sessions or changes in device and client context.
3. If the change is unauthorized, follow identity incident response procedures and review the user's current authentication methods and registered devices.

## Known false positives

- An employee removes an old authentication method while switching to a new phone or security key.
- An approved help-desk recovery removes an outdated method and the user completes fresh enrollment shortly afterward.

## Tuning

Requires Entra directory audit logs routed to the Sentinel workspace and populated tenant, user target, audit ID, and activity time fields. Set the query time range to cover the 24-hour registration lookback plus the 30-minute pairing window. Start with privileged or high-impact users if volume is high. Compare expected enrollments against tickets and verified user activity before excluding a pattern. The selected audit activities can include security info used for self-service password reset. Review the event details to identify the method.

## Sources

- <https://www.huntress.com/blog/token-replay-spray>
- <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs>
- <https://learn.microsoft.com/en-us/graph/api/resources/targetresource?view=graph-rest-1.0>
- <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-integrate-activity-logs-with-azure-monitor-logs>
- <https://learn.microsoft.com/en-us/entra/backup/recover-user-secrets>
- <https://attack.mitre.org/techniques/T1556/006/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
