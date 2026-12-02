# TH-2026-0008: Phishing link clicks before email auto-purge

**Date:** 2026-12-02 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `EmailPostDeliveryEvents`, `UrlClickEvents`

**MITRE ATT&CK:** [T1566.002](https://attack.mitre.org/techniques/T1566/002/)

## Why hunt for this

Microsoft documented a November 2026 phishing campaign that impersonated Microsoft 365 outage notices. This Defender XDR hunt looks for email link clicks that Safe Links allowed or that continued past a warning before a successful phishing purge. It pairs the click and purge by message ID and mailbox to help prioritize account triage after automatic cleanup.

## Query (KQL)

```kql
// TH-2026-0008 Phishing link clicks before email auto-purge
// Platform: Microsoft Defender XDR, using Defender for Office 365 telemetry.
// MITRE ATT&CK: T1566.002
let PurgeLookback = 7d;
let PrePurgeWindow = 48h;
let PhishPurges =
    EmailPostDeliveryEvents
    | where Timestamp >= ago(PurgeLookback + PrePurgeWindow)
    | where ActionType == "Phish ZAP" and ActionResult == "Success"
    | where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
    | extend Mailbox = tolower(RecipientEmailAddress)
    | summarize PurgedAt = min(Timestamp) by NetworkMessageId, Mailbox
    | where PurgedAt >= ago(PurgeLookback);
UrlClickEvents
| where Timestamp >= ago(PurgeLookback + PrePurgeWindow)
| where Workload == "Email" and (ActionType == "ClickAllowed" or IsClickedThrough == true)
| where isnotempty(NetworkMessageId) and isnotempty(AccountUpn)
| project NetworkMessageId, Mailbox = tolower(AccountUpn), ClickedAt = Timestamp,
    ClickReportId = ReportId, ClickAction = ActionType, ContinuedPastWarning = IsClickedThrough
| join kind=inner (PhishPurges) on NetworkMessageId, Mailbox
| where ClickedAt < PurgedAt and ClickedAt >= PurgedAt - PrePurgeWindow
| distinct Mailbox, NetworkMessageId, ClickReportId, ClickedAt, PurgedAt, ClickAction, ContinuedPastWarning
| order by PurgedAt desc, ClickedAt desc
```

## When it fires

1. Use the message ID and recipient to open the email in Threat Explorer.
2. Check the click time, Safe Links action, and destination in the security portal.
3. Review sign-ins and session changes after the click. Establish whether the user entered credentials or approved a prompt.
4. Confirm whether the message was sanctioned training before escalating.

## Known false positives

- An approved security simulation or analyst inspection that produces an allowed click on a message later purged.
- A legitimate message later misclassified as phishing. Confirm the verdict and destination in Threat Explorer.

## Tuning

Use Defender for Office 365 with Advanced Hunting access to both tables and verify that Safe Links click tracking and Phish ZAP events are populated. Start with seven days of purge activity and a 48-hour pre-purge click window. The query uses the first successful purge in the searched history for each message and mailbox. It matches the click UPN to the recipient address case-insensitively. Map approved aliases or shared mailboxes to verified identities before extending the correlation. Missing message IDs, alias mismatches, and unobserved clicks limit coverage. Successful purge status describes message remediation. Review the click and subsequent account activity to determine exposure.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailpostdeliveryevents-table>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table>
- <https://learn.microsoft.com/en-us/defender-office-365/reports-mdo-email-collaboration-dashboard>
- <https://learn.microsoft.com/en-us/defender-office-365/zero-hour-auto-purge>
- <https://attack.mitre.org/techniques/T1566/002/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
