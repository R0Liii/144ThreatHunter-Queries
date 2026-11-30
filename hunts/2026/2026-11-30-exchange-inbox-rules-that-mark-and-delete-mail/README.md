# TH-2026-0006: Exchange inbox rules that mark and delete mail

**Date:** 2026-11-30 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Sentinel · **Tables:** `OfficeActivity`

**MITRE ATT&CK:** [T1564.008](https://attack.mitre.org/techniques/T1564/008/)

## Why hunt for this

Huntress documented mailbox rules that marked messages as read and deleted them during a Microsoft 365 account-compromise campaign. This Microsoft Sentinel hunt looks for successful Exchange inbox-rule changes where the same audit event explicitly enables both actions. Review the rule and affected mailbox before treating a match as malicious.

## Query (KQL)

```kql
// TH-2026-0006 Exchange inbox rules that mark and delete mail
// Platform: Microsoft Sentinel, using Exchange audit events from OfficeActivity.
// MITRE ATT&CK: T1564.008
OfficeActivity
| where TimeGenerated >= ago(7d)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule")
| where ResultStatus in~ ("True", "Success", "Succeeded")
| where Parameters has_all ("MarkAsRead", "DeleteMessage")
| mv-apply Parameter = parse_json(Parameters) on (
    extend ParameterName = tostring(Parameter.Name), ParameterValue = tostring(Parameter.Value)
    | summarize ReadActionCount = countif(ParameterName =~ "MarkAsRead" and ParameterValue =~ "True"),
        DeleteActionCount = countif(ParameterName =~ "DeleteMessage" and ParameterValue =~ "True"),
        RuleNames = make_set_if(ParameterValue, ParameterName in~ ("Name", "Identity") and isnotempty(ParameterValue), 8),
        Mailboxes = make_set_if(ParameterValue, ParameterName =~ "Mailbox" and isnotempty(ParameterValue), 8)
)
| where ReadActionCount > 0 and DeleteActionCount > 0
| project TimeGenerated, OrganizationId, OfficeId, Operation, UserId,
    MailboxOwnerUPN, Mailboxes, RuleNames, ClientIP, ResultStatus
| order by TimeGenerated desc
```

## When it fires

1. Use OfficeId and OrganizationId to locate the original Exchange audit event. Determine which mailbox was affected using the recorded mailbox, rule identity, or original audit payload. UserId identifies the actor and may be a delegate.
2. Inspect the current rule and its conditions with the mailbox owner or support team. Check the change record and whether the affected messages are routinely discarded.
3. Review the actor’s sign-ins, delegation changes, and other mailbox-rule changes around the event. If activity is unauthorized, preserve the audit record and follow your organization’s account-compromise response.

## Known false positives

- A mailbox owner or authorized delegate uses an approved rule to clear routine system or mailing-list notifications.
- A documented shared-mailbox cleanup change made by an administrator or an approved automation identity.

## Tuning

Collect Exchange audit events through the Microsoft 365 data connector and verify that OfficeActivity contains the command parameters. Start with seven days and verify expected result-status strings in your tenant. Narrow exclusions to a reviewed actor, mailbox, and rule rather than suppressing an entire identity. This hunt needs both true-valued actions in the same audit event. It does not cover changes that set the actions in separate events, folder moves, other mailbox-rule event shapes, or rules that were already present before the lookback.

## Sources

- <https://www.huntress.com/blog/token-replay-spray>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity>
- <https://learn.microsoft.com/en-us/purview/audit-log-exchange-properties>
- <https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema>
- <https://attack.mitre.org/techniques/T1564/008/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
