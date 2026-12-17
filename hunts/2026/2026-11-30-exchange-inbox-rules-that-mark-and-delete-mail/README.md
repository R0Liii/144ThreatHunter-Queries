[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0006) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0006 · Exchange inbox rules that mark and delete mail

2026-11-30 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Sentinel |
| Telemetry | [`OfficeActivity`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity) |
| Time field in this query | `TimeGenerated` |
| MITRE ATT&CK | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Huntress documented mailbox rules that marked messages as read and deleted them during a Microsoft 365 account-compromise campaign. This Microsoft Sentinel hunt looks for successful Exchange inbox-rule changes where the same audit event explicitly enables both actions. Review the rule and affected mailbox before treating a match as malicious.

## Investigation question

Did a single successful inbox-rule change enable both read and delete actions?

Inspect the actor, mailbox, client IP and exact rule. The two enabled values have to come from the same audit event. A partial update can omit an existing action.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

The Microsoft parser checks the original query. The local replay expands parameters and groups by a unique input row to emulate `mv-apply`.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| One rule enables both actions | 1 | — |
| Delete explicitly disabled | 0 | — |
| Split actions in separate events | 0 | — |
| Failed operation | 0 | — |
| Successful update | 1 | — |
| Unparseable parameters | 0 | — |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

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

## Investigate a match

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

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
