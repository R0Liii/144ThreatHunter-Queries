[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0031) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0031 · Sorry ransomware encrypted file extension

2026-12-19 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1486](https://attack.mitre.org/techniques/T1486/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed active NemesIIS exploitation deploy Sorry ransomware, which renamed encrypted files with the exact .sorry extension. This hunt identifies endpoint file-system events for that extension. A match is an investigation lead: validate affected paths, initiating process, encryption scope, and any approved recovery activity before attribution.

## Threat

- Sorry ransomware delivered through NemesIIS
- **CVEs** · CVE-2026-142748

## Investigation question

Which recent endpoint file-system events involve the exact .sorry extension reported for Sorry ransomware?

A matching extension is an investigation lead, not proof of encryption. Review the initiating process, affected paths, event action, and approved recovery activity; multiple events on one host increase priority.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Recent file renamed with reported extension | 1 | Match |
| Unrelated file extension | 0 | No match |
| Case-insensitive suffix matching | 1 | Match |
| Filename only contains extension text | 0 | No match |
| Stale matching file event | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0031 Sorry ransomware encrypted file extension
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1486
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where FileName endswith ".sorry"
| project Timestamp, DeviceId, DeviceName, ReportId, ActionType, FileName, FolderPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the affected device, folder paths, file count, timestamps, and whether the extension is appearing across user or application data.
2. Review the initiating process and its parent lineage, nearby process and service events, and any related ransom-note file creation.
3. Assess the host for scope and business impact, preserve relevant evidence, and follow incident-response and recovery procedures if the activity is unapproved.

## Known false positives

- Authorized incident-response, restoration, or malware-analysis work that deliberately creates files using the .sorry extension.
- A non-malicious internal archive or test convention that independently uses the exact .sorry suffix.

## Tuning

Requires Defender for Endpoint file-system telemetry with FileName, FolderPath, and initiating-process fields. Retain the exact .sorry suffix and begin with the seven-day lookback. Prioritize multiple affected files, user or application data paths, unusual initiating processes, and correlated service disruption. Validate approved restoration, recovery, or malware-analysis activity before allowlisting.

## Sources

- <https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table>
- <https://attack.mitre.org/techniques/T1486/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
