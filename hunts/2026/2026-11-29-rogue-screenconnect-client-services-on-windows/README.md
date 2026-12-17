[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0005) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0005 · Rogue ScreenConnect client services on Windows

2026-11-29 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1219.002](https://attack.mitre.org/techniques/T1219/002/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Huntress documented a rogue ScreenConnect client installed as a service that posed as a Windows update component. This hunt surfaces the observed executable name, or a client-service executable running from a Windows Update Agent lookalike directory. Check matches against your approved remote support inventory.

## Investigation question

Where is a remote support client service starting under a lookalike name or path?

Use the full path and file hash to compare the installation with your approved support inventory. Both a specific product name and an alternate location are covered.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Observed name | 1 | Match |
| Unrelated client in approved folder | 0 | No match |
| Client in alternate directory | 1 | Match |
| Non-service file in same directory | 0 | No match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0005 Rogue ScreenConnect client services on Windows
// Platform: Microsoft Defender XDR
// For Microsoft Sentinel, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1219.002
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where FileName =~ "UpdateConnect.ClientService.exe"
    or (FileName endswith ".ClientService.exe"
        and (FolderPath endswith @"\ProgramData\Windows Update Agent"
             or FolderPath contains "\\ProgramData\\Windows Update Agent\\"
             or FolderPath contains @"\ProgramData\Windows Update Agent ("))
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName, FileName, FolderPath,
    SHA1, InitiatingProcessFileName, ProcessVersionInfoCompanyName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Review strong identity signals such as the executable hash, package provenance, and signing information. Compare them with the approved remote support package for that device.
2. Find the associated Windows service in the device timeline and compare its configured executable and account with the device’s expected configuration.
3. Review related support installation and connection events. Escalate unapproved clients through your incident response process.

## Known false positives

- Authorized detection exercises or remote support packaging tests using the same names.
- A custom support utility that uses the same ProgramData directory and executable suffix.

## Tuning

Requires Windows process creation data. Use DeviceProcessEvents in Microsoft Defender XDR, or a Sentinel workspace ingesting that table. The Sigma rule expects a full process path in Image. Begin with seven days and compare hits with approved support software before making exceptions. Confirm sanctioned exceptions by device and package. This hunt covers the documented image and folder pattern.

## Sources

- <https://www.huntress.com/blog/sckit-worm-rogue-screenconnect>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents>
- <https://attack.mitre.org/techniques/T1219/002/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
