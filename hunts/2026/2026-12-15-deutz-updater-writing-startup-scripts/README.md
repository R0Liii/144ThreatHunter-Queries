[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0020) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0020 · Deutz updater writing scripts to Windows Startup

2026-12-15 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1059.005](https://attack.mitre.org/techniques/T1059/005/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft investigated a supply-chain attack in which the legitimate DeutzUpdateTool updater wrote zz9911-named script and launcher components into global Windows Startup locations. This hunt identifies the directly observable file-write behavior. A match is an investigation lead: confirm the affected updater version and release history before attributing activity to the campaign.

## Investigation question

Which updater writes put matching file names in a global Startup location?

Check both the updater release and the created file. Review deployment records and signatures. The query covers four extensions and two Windows paths.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching script in Startup | 1 | Match |
| Wrong directory | 0 | No match |
| Policy Startup shortcut | 1 | Match |
| Wrong filename prefix | 0 | No match |
| Different updater | 0 | No match |
| Unsupported file type | 0 | No match |
| Similarly named folder | 0 | No match |
| Prefix belongs to a directory | 0 | No match |
| Outside the 30-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0020 Deutz updater writing scripts to Windows Startup
// Platform: Microsoft Defender XDR advanced hunting.
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if the ingested table uses it.
// MITRE ATT&CK: T1059.005, T1547.001
let Lookback = 30d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "FileCreated"
| where InitiatingProcessFileName =~ "DeutzUpdateTool.exe"
| where FileName startswith "zz9911"
| where FileName endswith ".vbs" or FileName endswith ".ps1" or FileName endswith ".lnk" or FileName endswith ".exe"
| where FolderPath endswith @"\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    or FolderPath contains @"\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\"
    or FolderPath endswith @"\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup"
    or FolderPath contains @"\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup\"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Isolate the affected device according to incident-response policy and preserve the updater, created files, hashes, and the endpoint timeline before making changes.
2. Verify the DeutzUpdateTool path, signature, version, and update-source history. Determine whether the device received the affected release or an internal mirror of it.
3. Review Startup-folder and Group Policy Startup entries, then correlate script-host, PowerShell, and outbound network activity after the file-write time. Assess credentials and sessions that were accessible on the device.

## Known false positives

- A verified DeutzUpdateTool release or an approved internal deployment that intentionally writes zz9911-named components into the monitored Startup locations.
- Forensic reproduction or incident-response preservation activity that deliberately restores the reported files.

## Tuning

Requires Microsoft Defender for Endpoint file creation telemetry. Use the Sentinel variant only where DeviceFileEvents is ingested. Start with a 30-day lookback because the reported scripts can run at a later sign-in. Keep the initiating updater, zz9911 name prefix, and global Startup-path constraints together. Validate the updater path, signer, software-distribution record, and expected release version before allowlisting. The hunt does not find renamed components, indirect writes by another process, or execution without retained file events.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/advanced-hunting-devicefileevents-table>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents>
- <https://attack.mitre.org/techniques/T1547/001/>
- <https://attack.mitre.org/techniques/T1059/005/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
