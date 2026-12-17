[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0017) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0017 · Quick Assist followed by MSI from Downloads

2026-12-12 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1219.002](https://attack.mitre.org/techniques/T1219/002/), [T1218.007](https://attack.mitre.org/techniques/T1218/007/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 reported that a fake Teams support call led to Quick Assist and the launch of two unsigned MSI packages from Downloads. This hunt pairs a Quick Assist process start with msiexec referencing a Downloads MSI within 10 minutes on the same device, account SID and Windows logon. It requires Defender for Endpoint Windows process creation events with populated command lines, SIDs and logon IDs. Use the results to confirm the support ticket, package origin and installation outcome.

## Investigation question

Did an installer reference an MSI in Downloads within ten minutes after Quick Assist in the same Windows logon?

Each returned installer is paired with its most recent qualifying support start. Temporal proximity is only a lead. Confirm the support ticket and the installer origin.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Most recent support start wins | 1 | Match |
| Another logon | 0 | No match |
| Another host | 0 | No match |
| Exactly ten minutes | 1 | Match |
| One second late | 0 | No match |
| Installer first | 0 | No match |
| Not an MSI | 0 | No match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0017 Quick Assist followed by MSI from Downloads
// Microsoft Defender XDR (Defender for Endpoint advanced hunting).
// For Microsoft Sentinel, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1219.002, T1218.007
let Lookback = 7d;
let FollowUpWindow = 10m;
let QuickAssistStarts =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback + FollowUpWindow)
    | where ActionType == "ProcessCreated" and FileName =~ "QuickAssist.exe"
    | where isnotempty(DeviceId) and isnotempty(AccountSid) and LogonId > 0
    | project DeviceId, AccountSid, LogonId, QuickAssistTime = Timestamp,
              QuickAssistPath = FolderPath;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated" and FileName =~ "msiexec.exe"
| where ProcessCommandLine contains @"\Downloads\"
| where ProcessCommandLine matches regex @'(?i)\\downloads\\[^"\r\n]*?\.msi(?:["\s]|$)'
| where isnotempty(DeviceId) and isnotempty(AccountSid) and LogonId > 0
| project Timestamp, DeviceId, DeviceName, ReportId, AccountSid, AccountName,
          AccountUpn, LogonId, ProcessCommandLine, InitiatingProcessFileName,
          InitiatingProcessCommandLine, ProcessUniqueId
| join kind=inner (QuickAssistStarts) on DeviceId, AccountSid, LogonId
| where Timestamp > QuickAssistTime and Timestamp <= QuickAssistTime + FollowUpWindow
| summarize arg_max(QuickAssistTime, *) by DeviceId, DeviceName, Timestamp, ReportId
| project Timestamp, DeviceId, DeviceName, ReportId, AccountSid, AccountName,
          AccountUpn, LogonId, QuickAssistTime, QuickAssistPath,
          TimeSinceQuickAssist = Timestamp - QuickAssistTime, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine, ProcessUniqueId
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Match the endpoint and event timestamps to a help desk ticket. Confirm with the user who initiated the contact and whether the support request was expected.
2. Use the installer command line and nearby DeviceFileEvents to identify the MSI, its origin and hash. Check the package signature and provenance against the approved software catalog.
3. Pivot on the recorded process IDs and times to inspect follow-on process, registry and network activity. Escalate unexplained activity using the incident response process.

## Known false positives

- An authorized technician assists a user with a vendor installer downloaded for an open support ticket.
- Desktop engineering staff validate packages manually in a support or packaging lab.
- A user launches an installer independently while Quick Assist is open or within 10 minutes of closing it.

## Tuning

- Start with the seven-day lookback. Review matched process command lines and corroborate approved activity with ticket records before suppressing it.
- If routine support dominates, scope exclusions to verified support windows and exact approved package hashes after resolving the MSI from file telemetry. Keep first-time and unknown packages visible.
- The default filter requires an explicit Downloads path and the same logon. Review missing SIDs, alternate staging folders and installers started under another account separately.
- For Sigma, map Computer, User, LogonId, Image and CommandLine to collected Windows process creation fields such as Sysmon Event ID 1. Require nonempty group keys and an ordered sliding 10-minute window in the backend.

## Sources

- <https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-09-Fake-IT-Support-for-Mister-Shell-RAT-and-EtherRAT-Dropper.txt>
- <https://www.microsoft.com/en-us/security/blog/2026/03/16/help-on-the-line-how-a-microsoft-teams-support-call-led-to-compromise/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1219/002/>
- <https://attack.mitre.org/techniques/T1218/007/>
- <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
