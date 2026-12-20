[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0037) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0037 · Headless console launching PowerShell download commands

2026-12-20 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Huntress documented a TerminalFix intrusion in which a fake Cloudflare check led a user to Windows Terminal; a headless conhost.exe then launched PowerShell to retrieve attacker content. This hunt identifies PowerShell directly launched by conhost.exe when the parent command line includes the observed headless-console marker and the PowerShell command line contains a download primitive. A match is an investigation lead: validate the user workflow, the full parent and child command lines, downloaded artifacts, network activity, and subsequent persistence before attributing it to TerminalFix.

## Investigation question

Did a headless Windows console launch PowerShell with a download command?

Review the complete process lineage and command lines, downloaded artifacts, network activity, and any follow-on persistence. Approved deployment or developer automation can use headless consoles, so validate the parent workflow, account, and device role before treating a result as malicious.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Headless console PowerShell web request | 1 | Match |
| Interactive console PowerShell web request | 0 | No match |
| Headless console PowerShell without download | 0 | No match |
| Case boundary headless PowerShell download | 1 | Match |
| Stale headless PowerShell download | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0037 Headless console launching PowerShell download commands
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1059.001, T1105
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "conhost.exe"
| where InitiatingProcessCommandLine has_all ("--headless", "powershell")
| where ProcessCommandLine has_any ("iwr", "invoke-webrequest", "webrequest", "downloadstring", "downloadfile")
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, SHA1, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Review the complete conhost.exe and PowerShell command lines, process lineage, user account, integrity level, and execution path; verify whether the process originated from Windows Terminal or another approved automation path.
2. Inspect nearby DeviceFileEvents and DeviceNetworkEvents for retrieved files, destinations, hashes, and follow-on processes; preserve the relevant command lines and artifacts under the incident-response process.
3. Check for persistence, credential-access, remote-access, or security-control changes after the event. If the activity is unapproved, isolate the endpoint as appropriate and investigate the user's browser and PowerShell history for the initial lure.

## Known false positives

- Approved automation or software-installation workflows that intentionally use conhost.exe in headless mode to launch PowerShell download commands.
- Endpoint-management or developer tooling that invokes PowerShell through a headless console with an approved web retrieval action.

## Tuning

Retain both the headless conhost.exe parent and PowerShell download-command predicates. Baseline approved endpoint-management, packaging, and developer workflows; then scope exclusions by reviewed parent command line, signed publisher, device group, or management account rather than broadly excluding PowerShell or conhost.exe.

## Sources

- <https://www.huntress.com/blog/terminalfix-lure-hands-on-keyboard-intrusion>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1059/001/>
- <https://attack.mitre.org/techniques/T1105/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
